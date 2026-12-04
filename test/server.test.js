// Unit tests for the pure parts of server.js. Run with `npm test` (node:test, no dependencies).
import { test, describe, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import YAML from 'yaml';
import { createHash } from 'node:crypto';
import {
  parseTunnelInput, tokenOf, cleanOrigin, fromCfOrigin, toCfOrigin, parseDuration, goRegexError,
  buildIngress, buildConfigYml, buildRemoteConfig, buildCredentials, validateRule, validateAll,
  samplePath, demuxLogs, DEFAULT_SETTINGS, _setStateForTests, changeSummary, lineDiff,
} from '../server.js';

const TUNNEL_ID = '11111111-2222-3333-4444-555555555555';
const CREDS = { AccountTag: 'acc123', TunnelID: TUNNEL_ID, TunnelSecret: 'c2VjcmV0' };
const TOKEN = Buffer.from(JSON.stringify({ a: 'acc123', t: TUNNEL_ID, s: 'c2VjcmV0' })).toString('base64');
const rule = (r) => ({ id: r.id || r.hostname || r.path, enabled: true, hostname: '', path: '', service: 'http://app:80', note: '', originRequest: {}, ...r });

describe('parseTunnelInput', () => {
  const expected = { accountTag: 'acc123', tunnelId: TUNNEL_ID, secret: 'c2VjcmV0', endpoint: '' };
  test('accepts a bare token', () => assert.deepEqual(parseTunnelInput(TOKEN), expected));
  test('accepts the dashboard install command', () =>
    assert.deepEqual(parseTunnelInput(`sudo cloudflared service install ${TOKEN}`.replace('install', 'run --token')), expected));
  test('accepts --token=X', () => assert.deepEqual(parseTunnelInput(`cloudflared tunnel run --token=${TOKEN}`), expected));
  test('accepts a credentials JSON file', () => assert.deepEqual(parseTunnelInput(JSON.stringify(CREDS)), expected));
  test('trims whitespace', () => assert.deepEqual(parseTunnelInput(`\n  ${TOKEN}  \n`), expected));
  test('rejects garbage', () => assert.throws(() => parseTunnelInput('not a token'), /Not a valid tunnel token/));
  test('rejects a token without secret', () =>
    assert.throws(() => parseTunnelInput(JSON.stringify({ a: 'x', t: TUNNEL_ID })), /missing/));
  test('rejects a non-UUID tunnel id', () =>
    assert.throws(() => parseTunnelInput(JSON.stringify({ a: 'x', t: 'nope', s: 'y' })), /UUID/));
  test('tokenOf round-trips', () => assert.deepEqual(parseTunnelInput(tokenOf(parseTunnelInput(TOKEN))), expected));
});

describe('cleanOrigin', () => {
  test('drops empty, false and non-positive values', () =>
    assert.deepEqual(cleanOrigin({ noTLSVerify: false, httpHostHeader: '', connectTimeout: '0', caPool: null }), {}));
  test('coerces types and trims', () =>
    assert.deepEqual(cleanOrigin({ noTLSVerify: 'yes', httpHostHeader: ' h.local ', connectTimeout: '15', keepAliveConnections: 50 }),
      { noTLSVerify: true, httpHostHeader: 'h.local', connectTimeout: 15, keepAliveConnections: 50 }));
  test('ignores unknown fields', () => assert.deepEqual(cleanOrigin({ bogus: 1 }), {}));
  test('keeps access with team name and AUD tag', () =>
    assert.deepEqual(cleanOrigin({ access: { teamName: 'team', audTag: 'aud1' } }),
      { access: { required: true, teamName: 'team', audTag: ['aud1'] } }));
  test('drops access without an AUD tag', () => assert.deepEqual(cleanOrigin({ access: { teamName: 'team' } }), {}));
  test('access required:false is not turned into enforcement', () =>
    assert.deepEqual(cleanOrigin({ access: { required: false, teamName: 'team', audTag: ['a'] } }), {}));
});

describe('durations (#6)', () => {
  for (const [input, secs] of [['30s', 30], ['1m30s', 90], ['1.5s', 1.5], ['500ms', 0.5], ['2h', 7200],
    ['1h2m3.5s', 3723.5], ['.5s', 0.5], ['300us', 0.0003], ['0', 0]]) {
    test(`parseDuration(${input}) = ${secs}`, () => assert.equal(parseDuration(input), secs));
  }
  for (const bad of ['90', 'abc', '10 s', '1m30', '']) {
    test(`parseDuration(${JSON.stringify(bad)}) is invalid`, () => assert.equal(parseDuration(bad), null));
  }
  test('fromCfOrigin: sub-second rounds up instead of becoming minutes', () =>
    assert.deepEqual(fromCfOrigin({ connectTimeout: '500ms', tlsTimeout: '1.5s', keepAliveTimeout: '1m30s' }),
      { connectTimeout: 1, tlsTimeout: 2, keepAliveTimeout: 90 }));
  test('fromCfOrigin: invalid durations are dropped', () => assert.deepEqual(fromCfOrigin({ connectTimeout: 'bogus' }), {}));
  test('fromCfOrigin: plain numbers are seconds', () => assert.deepEqual(fromCfOrigin({ connectTimeout: 30 }), { connectTimeout: 30 }));
  test('toCfOrigin: strings for config.yml, integers for the API', () => {
    assert.deepEqual(toCfOrigin({ connectTimeout: 30, noTLSVerify: true }, true), { connectTimeout: '30s', noTLSVerify: true });
    assert.deepEqual(toCfOrigin({ connectTimeout: 30, noTLSVerify: true }, false), { connectTimeout: 30, noTLSVerify: true });
  });
});

describe('goRegexError (#8: cloudflared uses Go regexp)', () => {
  for (const ok of ['^/api', '/api/.*', '^/(v1|v2)/users/[0-9]+$', '(?i)^/admin', '(?P<v>v\\d+)', '\\A/api\\z',
    '\\Q/a.b\\E', '[[:alpha:]]+', '[]a]', '\\x{263a}', '\\pL+', 'a{1000}', '\\.php$']) {
    test(`accepts ${ok}`, () => assert.equal(goRegexError(ok), null));
  }
  for (const [bad, why] of [['(?=x)', /lookahead/], ['(?<!a)b', /lookahead/], ['(a)\\1', /backreference/],
    ['\\k<n>', /backreference/], ['\\u0041', /not supported/], ['[\\b]', /inside/], ['a{1001}', /1000/],
    ['(', /.+/], ['a**', /.+/], ['\\', /trailing/], ['(?x)a', /flag/]]) {
    test(`rejects ${bad}`, () => assert.match(goRegexError(bad) || '', why));
  }
});

describe('validateRule', () => {
  const errs = (r) => validateRule(rule(r));
  test('a normal rule is valid', () => assert.deepEqual(errs({ hostname: 'app.example.com' }), []));
  test('wildcard only as first label', () => {
    assert.deepEqual(errs({ hostname: '*.example.com' }), []);
    assert.match(errs({ hostname: 'a.*.example.com' }).join(), /Invalid hostname/);
  });
  test('needs a hostname or a path', () => assert.match(errs({}).join(), /hostname or a path/));
  test('path must be a Go regexp', () => assert.match(errs({ hostname: 'a.example.com', path: '(?!/x)' }).join(), /lookahead/));
  for (const svc of ['http://app:8080', 'https://10.0.0.5', 'tcp://db:5432', 'ssh://h:22', 'unix:/run/a.sock', 'http_status:404', 'hello_world']) {
    test(`service ${svc} is valid`, () => assert.deepEqual(errs({ hostname: 'a.example.com', service: svc }), []));
  }
  for (const svc of ['app:8080', 'http://app:8080/path', 'ftp://x', 'http_status:42']) {
    test(`service ${svc} is invalid`, () => assert.match(errs({ hostname: 'a.example.com', service: svc }).join(), /service/i));
  }
});

describe('config building', () => {
  const tunnel = parseTunnelInput(TOKEN);
  beforeEach(() => _setStateForTests({
    tunnel,
    settings: { ...DEFAULT_SETTINGS, originRequest: { connectTimeout: 20 } },
    rules: [
      rule({ hostname: 'a.example.com', originRequest: { noTLSVerify: true, keepAliveTimeout: 90 } }),
      rule({ hostname: 'off.example.com', enabled: false }),
      rule({ hostname: 'b.example.com', path: '^/api', service: 'http://api:3000' }),
    ],
    lastApplied: null,
  }));

  test('buildIngress: enabled rules in order, catch-all last, durations as strings locally', () =>
    assert.deepEqual(buildIngress(true), [
      { hostname: 'a.example.com', service: 'http://app:80', originRequest: { noTLSVerify: true, keepAliveTimeout: '90s' } },
      { hostname: 'b.example.com', path: '^/api', service: 'http://api:3000' },
      { service: 'http_status:404' },
    ]));

  test('buildConfigYml (local mode) is valid YAML with tunnel, credentials and ingress', () => {
    const c = YAML.parse(buildConfigYml());
    assert.equal(c.tunnel, TUNNEL_ID);
    assert.match(c['credentials-file'], /credentials\.json$/);
    assert.deepEqual(c.originRequest, { connectTimeout: '20s' });
    assert.equal(c.ingress.length, 3);
    assert.equal(c.ingress.at(-1).service, 'http_status:404');
  });

  test('buildConfigYml (remote mode) leaves ingress to the API', () => {
    _setStateForTests({ tunnel, settings: { ...DEFAULT_SETTINGS, mode: 'remote' }, rules: [rule({ hostname: 'a.example.com' })] });
    const c = YAML.parse(buildConfigYml());
    assert.equal(c.ingress, undefined);
    assert.deepEqual(buildRemoteConfig().ingress, [{ hostname: 'a.example.com', service: 'http://app:80' }, { service: 'http_status:404' }]);
  });

  test('buildRemoteConfig: integer seconds for the API', () =>
    assert.deepEqual(buildRemoteConfig().ingress[0].originRequest, { noTLSVerify: true, keepAliveTimeout: 90 }));

  test('buildCredentials matches the credentials file format', () =>
    assert.deepEqual(JSON.parse(buildCredentials()), { ...CREDS, Endpoint: '' }));

  test('validateAll flags duplicates and a missing tunnel', () => {
    _setStateForTests({ tunnel: null, settings: { ...DEFAULT_SETTINGS }, rules: [rule({ id: '1', hostname: 'a.example.com' }), rule({ id: '2', hostname: 'a.example.com' })] });
    const errs = validateAll().join('\n');
    assert.match(errs, /Duplicate rule/);
    assert.match(errs, /No tunnel/);
  });
});

describe('samplePath', () => {
  for (const [rx, p] of [['', '/'], ['^/api', '/api'], ['/api/.*', '/api/'], ['^/static/', '/static/'],
    ['^/a\\.b$', '/a.b'], ['/files/.*$', '/files/'], ['(v1|v2)/', null], ['^/api/.+', null], ['\\.php$', null]]) {
    test(`${JSON.stringify(rx)} -> ${p}`, () => assert.equal(samplePath(rx), p));
  }
});

describe('demuxLogs', () => {
  const frame = (stream, text) => {
    const body = Buffer.from(text);
    const h = Buffer.alloc(8); h[0] = stream; h.writeUInt32BE(body.length, 4);
    return Buffer.concat([h, body]);
  };
  test('joins stdout and stderr frames', () =>
    assert.equal(demuxLogs(Buffer.concat([frame(1, 'out\n'), frame(2, 'err\n')])), 'out\nerr\n'));
  test('passes TTY (un-multiplexed) output through', () => assert.equal(demuxLogs(Buffer.from('plain text\n')), 'plain text\n'));
});

describe('changeSummary (#7)', () => {
  const tunnel = parseTunnelInput(TOKEN);
  const base = () => ({
    tunnel, settings: { ...DEFAULT_SETTINGS },
    rules: [rule({ id: 'a', hostname: 'a.example.com' }), rule({ id: 'b', hostname: 'b.example.com' }), rule({ id: 'c', hostname: 'c.example.com' })],
  });
  // snapshot = what the last apply saw
  const withSnapshot = (applied, now) => {
    const { cfApiToken, ...settings } = applied.settings;
    _setStateForTests({ ...now, lastApplied: { at: 'x', snapshot: {
      rules: structuredClone(applied.rules), settings, tunnelId: applied.tunnel.tunnelId,
      tokenHash: createHash('sha256').update(tokenOf(applied.tunnel)).digest('hex') } } });
  };

  test('nothing changed', () => { const s = base(); withSnapshot(s, base()); assert.deepEqual(changeSummary(), []); });
  test('added, changed, disabled, removed, reordered, settings', () => {
    const applied = base(), now = base();
    now.rules = [now.rules[2], now.rules[0], now.rules[1]];         // c a b
    now.rules[1].service = 'http://new:1';                          // a changed
    now.rules[2].enabled = false;                                   // b disabled
    now.rules = now.rules.filter((r) => r.id !== 'c');             // c removed → a b
    now.rules.push(rule({ id: 'd', hostname: 'd.example.com' }));   // d added
    now.settings = { ...now.settings, loglevel: 'debug', warpRouting: true };
    withSnapshot(applied, now);
    assert.deepEqual(changeSummary(), ['changed a.example.com', 'disabled b.example.com', 'added d.example.com',
      'removed c.example.com', 'log level info → debug', 'WARP routing on']);
  });
  test('pure reorder is reported', () => {
    const applied = base(), now = base(); now.rules.reverse(); withSnapshot(applied, now);
    assert.deepEqual(changeSummary(), ['services reordered']);
  });
  test('no snapshot (never applied, or applied by an older version) gives no details', () => {
    _setStateForTests({ ...base(), lastApplied: { at: 'x', hash: 'h' } });
    assert.deepEqual(changeSummary(), []);
  });
});

describe('lineDiff (#7)', () => {
  test('marks added and removed lines', () =>
    assert.deepEqual(lineDiff('a\nb\nc', 'a\nB\nc\nd'), [[' ', 'a'], ['-', 'b'], ['+', 'B'], [' ', 'c'], ['+', 'd']]));
  test('no file yet: everything is added, nothing removed', () => assert.deepEqual(lineDiff(null, 'x\ny'), [['+', 'x'], ['+', 'y']]));
  test('identical: all context', () => assert.ok(lineDiff('a\nb', 'a\nb').every(([t]) => t === ' ')));
});
