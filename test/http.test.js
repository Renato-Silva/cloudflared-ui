// End-to-end tests of the HTTP layer (routing, auth, CSRF guard, input checks, static files) and of startup
// recovery from a corrupt state.json. Runs the real server on a random port with temp data/config dirs;
// nothing here talks to Docker or Cloudflare.
import { test, describe, before, after, mock } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cfui-http-'));
const DATA = path.join(root, 'data'), CF = path.join(root, 'cf');
fs.mkdirSync(DATA); fs.mkdirSync(CF);
// server.js reads its configuration at import time.
Object.assign(process.env, { DATA_DIR: DATA, CLOUDFLARED_DIR: CF, UI_PASSWORD: 'pw' });
delete process.env.UI_ALLOWED_HOSTS;

// Startup fixtures: a truncated state.json, and a config.yml (as the last apply left it) to recover from.
fs.writeFileSync(path.join(DATA, 'state.json'), '{"rules": [');
fs.writeFileSync(path.join(CF, 'config.yml'), `
tunnel: 11111111-2222-3333-4444-555555555555
retries: 5
ingress:
  - hostname: a.example.com
    service: http://a:80
    originRequest:
      proxyAddress: 127.0.0.1
  - hostname: b.example.com
    service: http://b:80
  - service: http_status:404
`);

const { loadState, server } = await import('../server.js');

describe('startup with a corrupt state.json', () => {
  let errors, warnings;
  before(async () => {
    const err = mock.method(console, 'error', () => {});
    const warn = mock.method(console, 'warn', () => {});
    const log = mock.method(console, 'log', () => {});
    try { await loadState(); } finally {
      errors = err.mock.calls.map((c) => c.arguments.join(' '));
      warnings = warn.mock.calls.map((c) => c.arguments.join(' '));
      err.mock.restore(); warn.mock.restore(); log.mock.restore();
    }
  });

  test('does not throw, moves the bad file aside and says so', () => {
    const files = fs.readdirSync(DATA);
    const moved = files.find((f) => f.startsWith('state.json.corrupt-'));
    assert.ok(moved, files.join());
    assert.equal(fs.readFileSync(path.join(DATA, moved), 'utf8'), '{"rules": [');
    assert.match(errors.join('\n'), /state\.json is unusable \(not valid JSON.*Moved it to .*state\.json\.corrupt-/);
  });
  test('re-imports services from config.yml and writes a fresh state.json', () => {
    const s = JSON.parse(fs.readFileSync(path.join(DATA, 'state.json'), 'utf8'));
    assert.deepEqual(s.rules.map((r) => r.hostname), ['a.example.com', 'b.example.com']);
  });
  test('logs the config.yml options it could not import', () =>
    assert.match(warnings.join('\n'), /NOT imported.*retries, ingress\[a\.example\.com\]\.originRequest\.proxyAddress/));
});

describe('HTTP API', () => {
  let base, cookie = '';
  before(async () => {
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    base = `http://127.0.0.1:${server.address().port}`;
  });
  after(() => { server.close(); fs.rmSync(root, { recursive: true, force: true }); });

  const req = async (method, url, { body, type = 'application/json', headers = {}, raw } = {}) => {
    const h = { ...headers };
    if (cookie) h.Cookie = cookie;
    if (type && method !== 'GET') h['Content-Type'] = type;
    const res = await fetch(base + url, { method, headers: h, body: raw ?? (body === undefined ? (method === 'GET' ? undefined : '{}') : JSON.stringify(body)) });
    const text = await res.text();
    let json; try { json = JSON.parse(text); } catch {}
    return { status: res.status, json, text, headers: res.headers };
  };
  const login = async () => {
    const r = await req('POST', '/api/login', { body: { password: 'pw' } });
    assert.equal(r.status, 200);
    cookie = r.headers.get('set-cookie').split(';')[0];
    return r;
  };

  describe('auth', () => {
    test('session endpoint is open and reports that a login is needed', async () => {
      const r = await req('GET', '/api/session');
      assert.equal(r.status, 200);
      assert.deepEqual(r.json, { authRequired: true, authenticated: false });
    });
    test('API calls without a session get 401', async () => assert.equal((await req('GET', '/api/state')).status, 401));
    test('a wrong password gets 401', async () => assert.equal((await req('POST', '/api/login', { body: { password: 'nope' } })).status, 401));
    test('login sets an HttpOnly, SameSite=Strict cookie (Secure only behind HTTPS)', async () => {
      const r = await login();
      const c = r.headers.get('set-cookie');
      assert.match(c, /^cfui_sid=[0-9a-f]{64}; HttpOnly; SameSite=Strict; Path=\//);
      assert.doesNotMatch(c, /Secure/);
      const viaProxy = await req('POST', '/api/login', { body: { password: 'pw' }, headers: { 'X-Forwarded-Proto': 'https' } });
      assert.match(viaProxy.headers.get('set-cookie'), /; Secure/);
    });
    test('with the session cookie the API answers', async () => {
      const r = await req('GET', '/api/state');
      assert.equal(r.status, 200);
      assert.equal(r.json.authEnabled, true);
    });
  });

  describe('CSRF guard and request parsing', () => {
    for (const type of ['text/plain; x=application/json', 'text/plain', 'application/x-www-form-urlencoded', '']) {
      test(`a write with Content-Type "${type}" is refused (415) and changes nothing`, async () => {
        const r = await req('PUT', '/api/settings', { body: { loglevel: 'debug' }, type });
        assert.equal(r.status, 415);
        assert.equal((await req('GET', '/api/state')).json.settings.loglevel, 'info');
      });
    }
    test('JSON with a charset is accepted', async () => {
      const r = await req('PUT', '/api/settings', { body: { loglevel: 'warn' }, type: 'application/json; charset=utf-8' });
      assert.equal(r.status, 200);
      assert.equal(r.json.settings.loglevel, 'warn');
    });
    test('invalid JSON gets 400', async () => assert.equal((await req('PUT', '/api/settings', { raw: '{nope' })).status, 400));
    test('a body over 1 MB gets 413, and the connection is closed rather than reused', async () => {
      // The rest of the upload is never read, so reusing the connection used to hang the next request
      // until the 5 s keep-alive timeout reset it (the next test then failed with ECONNRESET).
      const r = await req('PUT', '/api/settings', { raw: JSON.stringify({ x: 'a'.repeat(1.1e6) }) });
      assert.equal(r.status, 413);
      assert.equal(r.headers.get('connection'), 'close');
      assert.equal((await req('GET', '/api/session')).status, 200);
    });
    test('an unknown API route gets 404', async () => assert.equal((await req('GET', '/api/nope')).status, 404));
    test('a malformed URL parameter gets 400', async () => assert.equal((await req('DELETE', '/api/rules/%E0')).status, 400));
    test('the API token is never sent to the browser', async () => {
      await req('PUT', '/api/settings', { body: { cfApiToken: 'secret-token-value' } });
      const r = await req('GET', '/api/state');
      assert.doesNotMatch(r.text, /secret-token-value/);
      assert.equal(r.json.settings.hasApiToken, true);
      await req('PUT', '/api/settings', { body: { cfApiToken: '' } });
    });
  });

  describe('rules', () => {
    const hosts = async () => (await req('GET', '/api/state')).json.rules.map((r) => r.hostname);
    const ids = async () => (await req('GET', '/api/state')).json.rules.map((r) => r.id);

    test('reorder with a duplicate id is refused and keeps every rule', async () => {
      const [a] = await ids();
      const before = await hosts();
      const r = await req('POST', '/api/rules/reorder', { body: { ids: [a, a] } });
      assert.equal(r.status, 400);
      assert.deepEqual(await hosts(), before);
    });
    test('a valid reorder works', async () => {
      const [a, b] = await ids();
      const r = await req('POST', '/api/rules/reorder', { body: { ids: [b, a] } });
      assert.equal(r.status, 200);
      assert.deepEqual(r.json.rules.map((x) => x.id), [b, a]);
    });
    test('a negative index inserts at the top, a huge one at the end', async () => {
      await req('POST', '/api/rules', { body: { hostname: 'top.example.com', service: 'http://t:80', index: -5 } });
      await req('POST', '/api/rules', { body: { hostname: 'end.example.com', service: 'http://e:80', index: 999 } });
      const h = await hosts();
      assert.equal(h[0], 'top.example.com');
      assert.equal(h.at(-1), 'end.example.com');
    });
    test('wrong types get 400 instead of a crash or a silently enabled rule', async () => {
      for (const extra of [{ enabled: 'false' }, { hostname: 5 }]) {
        const r = await req('POST', '/api/rules', { body: { hostname: 'x.example.com', service: 'http://x:80', ...extra } });
        assert.equal(r.status, 400, JSON.stringify(extra));
      }
    });
    test('an invalid rule gets 400 with the reason', async () => {
      const r = await req('POST', '/api/rules', { body: { hostname: 'x.example.com', service: 'ftp://x' } });
      assert.equal(r.status, 400);
      assert.match(r.json.error, /Invalid service/);
    });
  });

  describe('tunnel token', () => {
    test('a malformed token gets 400 with a readable message', async () => {
      const r = await req('PUT', '/api/tunnel', { body: { token: '{bad' } });
      assert.equal(r.status, 400);
      assert.match(r.json.error, /Credentials JSON is not valid JSON/);
    });
    test('a valid token is accepted and only a masked preview comes back', async () => {
      const token = Buffer.from(JSON.stringify({ a: 'acc', t: '11111111-2222-3333-4444-555555555555', s: 'c2VjcmV0c2VjcmV0' })).toString('base64');
      const r = await req('PUT', '/api/tunnel', { body: { token } });
      assert.equal(r.status, 200);
      assert.equal(r.json.tunnel.tunnelId, '11111111-2222-3333-4444-555555555555');
      assert.doesNotMatch(r.text, new RegExp(token));
    });
  });

  describe('static files', () => {
    test('serves the UI with security headers', async () => {
      const r = await req('GET', '/');
      assert.equal(r.status, 200);
      assert.match(r.headers.get('content-type'), /text\/html/);
      assert.equal(r.headers.get('x-frame-options'), 'DENY');
      assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
    });
    for (const p of ['/nope.js', '/..%2fserver.js', '/%2e%2e/server.js']) {
      test(`${p} gets 404`, async () => assert.equal((await req('GET', p)).status, 404));
    }
  });

  describe('logout and lockout', () => {
    test('logout ends the session', async () => {
      const r = await req('POST', '/api/logout');
      assert.match(r.headers.get('set-cookie'), /Max-Age=0/);
      assert.equal((await req('GET', '/api/state')).status, 401);
      cookie = '';
    });
    test('repeated wrong passwords lock the client out with 429 and Retry-After', async () => {
      let r;
      for (let i = 0; i < 6; i++) r = await req('POST', '/api/login', { body: { password: 'wrong' } });
      assert.equal(r.status, 429);
      assert.ok(Number(r.headers.get('retry-after')) >= 1);
      // even the right password is refused while locked
      assert.equal((await req('POST', '/api/login', { body: { password: 'pw' } })).status, 429);
    });
  });
});
