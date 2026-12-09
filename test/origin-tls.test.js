// Origin health check against real HTTPS servers: certificates must be verified the way cloudflared
// does (unless noTLSVerify), or a broken origin shows as healthy. Certificates are generated per run
// with openssl, so no keys live in the repo; the suite is skipped where openssl is missing.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import https from 'node:https';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cfui-tls-'));
// server.js reads these at import time: the shared config dir as this process sees it, and as cloudflared does.
process.env.CLOUDFLARED_DIR = dir;
process.env.CLOUDFLARED_CONTAINER_DIR = '/etc/cloudflared';
const { checkOrigin, _setStateForTests, DEFAULT_SETTINGS } = await import('../server.js');

let hasOpenssl = true;
try { execFileSync('openssl', ['version'], { stdio: 'ignore' }); } catch { hasOpenssl = false; }

describe('checkOrigin TLS verification', { skip: !hasOpenssl && 'openssl not available' }, () => {
  let server, port;
  before(async () => {
    const ossl = (...a) => execFileSync('openssl', a, { cwd: dir, stdio: 'ignore' });
    ossl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'ca.key', '-out', 'ca.pem', '-days', '2', '-subj', '/CN=cfui test CA');
    ossl('req', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', '/CN=localhost');
    fs.writeFileSync(path.join(dir, 'ext.cnf'), 'subjectAltName=DNS:localhost,IP:127.0.0.1\n');
    ossl('x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'leaf.pem', '-days', '2', '-extfile', 'ext.cnf');
    const read = (f) => fs.readFileSync(path.join(dir, f));
    server = https.createServer({ key: read('leaf.key'), cert: read('leaf.pem') }, (req, res) => res.end('ok'));
    await new Promise((r) => server.listen(0, '127.0.0.1', r));
    port = server.address().port;
  });
  after(() => { server?.close(); fs.rmSync(dir, { recursive: true, force: true }); });

  const check = (originRequest, host = 'localhost') => {
    const r = { id: 'r1', enabled: true, hostname: '', path: '/x', service: `https://${host}:${port}`, note: '', originRequest };
    _setStateForTests({ tunnel: null, settings: { ...DEFAULT_SETTINGS }, rules: [r], lastApplied: null });
    return checkOrigin(r);
  };

  test('untrusted certificate: degraded, with a hint (it used to say "up")', async () => {
    const res = await check({});
    assert.equal(res.state, 'degraded');
    assert.match(res.detail, /not trusted.*cloudflared will refuse.*No TLS verify/);
  });
  test('noTLSVerify: up, like cloudflared', async () => assert.equal((await check({ noTLSVerify: true })).state, 'up'));
  test('caPool in the shared config dir is used', async () =>
    assert.equal((await check({ caPool: '/etc/cloudflared/ca.pem' })).state, 'up'));
  test('IP origin is verified against the certificate\'s IP SAN', async () =>
    assert.equal((await check({ caPool: '/etc/cloudflared/ca.pem' }, '127.0.0.1')).state, 'up'));
  test('originServerName is the name checked', async () => {
    const res = await check({ caPool: '/etc/cloudflared/ca.pem', originServerName: 'other.example.com' });
    assert.equal(res.state, 'degraded');
    assert.match(res.detail, /name mismatch/i);
  });
  test('caPool outside the shared dir: not verifiable, so not flagged, and says so', async () => {
    const res = await check({ caPool: '/somewhere/else/ca.pem' });
    assert.equal(res.state, 'up');
    assert.match(res.detail, /certificate not checked/);
  });
  test('a caPool path escaping the shared dir is not read', async () =>
    assert.match((await check({ caPool: '/etc/cloudflared/../cloudflared-other/ca.pem' })).detail, /certificate not checked/));
});
