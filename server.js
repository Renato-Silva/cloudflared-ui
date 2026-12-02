// cloudflared-ui — a small web UI that manages a cloudflared tunnel container.
// State lives in DATA_DIR/state.json; the generated config.yml / credentials.json
// are written into CLOUDFLARED_DIR, which the cloudflared container mounts read-only.

import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import { Resolver } from 'node:dns/promises';
import fs from 'node:fs/promises';
import { existsSync, createReadStream } from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';

const env = process.env;
const PORT = Number(env.PORT || 8080);
const DATA_DIR = env.DATA_DIR || '/data';
const CF_DIR = env.CLOUDFLARED_DIR || '/etc/cloudflared';
// Where the cloudflared container sees that same directory (used inside config.yml).
const CF_DIR_REMOTE = env.CLOUDFLARED_CONTAINER_DIR || '/etc/cloudflared';
const CONTAINER = env.CLOUDFLARED_CONTAINER || 'cloudflared';
const DOCKER_HOST = env.DOCKER_HOST || 'unix:///var/run/docker.sock';
const METRICS_URL = (env.METRICS_URL || 'http://cloudflared:2000').replace(/\/$/, '');
const METRICS_LISTEN = env.METRICS_LISTEN || '0.0.0.0:2000';
const UI_PASSWORD = env.UI_PASSWORD || '';
const CF_UID = Number(env.CLOUDFLARED_UID ?? 65532);
const CF_GID = Number(env.CLOUDFLARED_GID ?? 65532);
const PUBLIC_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), 'public');
const STATE_FILE = path.join(DATA_DIR, 'state.json');
const CF_API = 'https://api.cloudflare.com/client/v4';

// ---------------------------------------------------------------- state ----

const DEFAULT_SETTINGS = {
  mode: 'local',            // local: ingress in config.yml | remote: pushed via Cloudflare API
  loglevel: 'info',
  protocol: 'auto',
  catchAll: 'http_status:404',
  warpRouting: false,
  autoDns: true,
  cfApiToken: '',
  originRequest: {},        // global defaults
};

let state = { tunnel: null, settings: { ...DEFAULT_SETTINGS }, rules: [], lastApplied: null };

async function loadState() {
  await fs.mkdir(DATA_DIR, { recursive: true });
  if (existsSync(STATE_FILE)) {
    const s = JSON.parse(await fs.readFile(STATE_FILE, 'utf8'));
    state = { ...state, ...s, settings: { ...DEFAULT_SETTINGS, ...(s.settings || {}) } };
    return;
  }
  await importExisting();
  await saveState();
}

async function saveState() {
  const tmp = STATE_FILE + '.tmp';
  await fs.writeFile(tmp, JSON.stringify(state, null, 2), { mode: 0o600 });
  await fs.rename(tmp, STATE_FILE);
}

// First run: adopt an existing hand-written config.yml + credentials file.
async function importExisting() {
  const cfgPath = path.join(CF_DIR, 'config.yml');
  if (!existsSync(cfgPath)) return;
  try {
    const cfg = YAML.parse(await fs.readFile(cfgPath, 'utf8')) || {};
    if (cfg.loglevel) state.settings.loglevel = cfg.loglevel;
    if (cfg.protocol) state.settings.protocol = cfg.protocol;
    if (cfg['warp-routing']?.enabled) state.settings.warpRouting = true;
    if (cfg.originRequest) state.settings.originRequest = fromCfOrigin(cfg.originRequest);
    const ingress = Array.isArray(cfg.ingress) ? cfg.ingress : [];
    for (const r of ingress) {
      if (!r.hostname && !r.path) { state.settings.catchAll = r.service; continue; }
      state.rules.push(newRule({
        hostname: r.hostname || '', path: r.path || '', service: r.service,
        originRequest: fromCfOrigin(r.originRequest || {}),
      }));
    }
    // credentials file → token
    let credPath = cfg['credentials-file'];
    if (credPath) {
      credPath = path.join(CF_DIR, path.basename(credPath));
      if (existsSync(credPath)) {
        const c = JSON.parse(await fs.readFile(credPath, 'utf8'));
        state.tunnel = parseTunnelInput(JSON.stringify(c));
      }
    }
    console.log(`Imported existing config.yml (${state.rules.length} rules)`);
  } catch (e) {
    console.warn('Could not import existing config.yml:', e.message);
  }
}

function newRule(r) {
  return {
    id: crypto.randomUUID(),
    enabled: r.enabled ?? true,
    hostname: (r.hostname || '').trim().toLowerCase(),
    path: (r.path || '').trim(),
    service: (r.service || '').trim(),
    note: (r.note || '').trim(),
    originRequest: cleanOrigin(r.originRequest || {}),
  };
}

// ------------------------------------------------------------- tunnel ----

// Accepts a tunnel token (base64 JSON {a,t,s}), a `cloudflared tunnel run --token X`
// command line, or the contents of a credentials JSON file.
function parseTunnelInput(input) {
  let s = String(input || '').trim();
  const m = s.match(/--token[ =](\S+)/);
  if (m) s = m[1];
  let obj;
  if (s.startsWith('{')) {
    obj = JSON.parse(s);
  } else {
    try { obj = JSON.parse(Buffer.from(s, 'base64').toString('utf8')); }
    catch { throw new Error('Not a valid tunnel token or credentials JSON'); }
  }
  const accountTag = obj.a || obj.AccountTag;
  const tunnelId = obj.t || obj.TunnelID;
  const secret = obj.s || obj.TunnelSecret;
  if (!accountTag || !tunnelId || !secret) throw new Error('Token is missing account, tunnel ID or secret');
  if (!/^[0-9a-f-]{36}$/i.test(tunnelId)) throw new Error('Tunnel ID in token is not a UUID');
  return { accountTag, tunnelId, secret, endpoint: obj.e || obj.Endpoint || '' };
}

const tokenOf = (t) => Buffer.from(JSON.stringify({ a: t.accountTag, t: t.tunnelId, s: t.secret })).toString('base64');

// ------------------------------------------------------- config build ----

const ORIGIN_FIELDS = {
  noTLSVerify: 'bool', http2Origin: 'bool', disableChunkedEncoding: 'bool', noHappyEyeballs: 'bool',
  httpHostHeader: 'str', originServerName: 'str', caPool: 'str', proxyType: 'str',
  connectTimeout: 'sec', tlsTimeout: 'sec', keepAliveTimeout: 'sec', tcpKeepAlive: 'sec',
  keepAliveConnections: 'int',
};

function cleanOrigin(o) {
  const out = {};
  for (const [k, t] of Object.entries(ORIGIN_FIELDS)) {
    const v = o?.[k];
    if (v === undefined || v === null || v === '' || v === false) continue;
    if (t === 'bool') out[k] = !!v;
    else if (t === 'str') out[k] = String(v).trim();
    else { const n = parseInt(v, 10); if (Number.isFinite(n) && n > 0) out[k] = n; }
  }
  if (o?.access?.teamName && o?.access?.audTag) {
    out.access = { required: true, teamName: String(o.access.teamName).trim(), audTag: [].concat(o.access.audTag).map(String).filter(Boolean) };
  }
  return out;
}

// Parse durations like "30s"/"1m30s" coming from an imported config.yml.
function fromCfOrigin(o) {
  const out = { ...o };
  for (const [k, t] of Object.entries(ORIGIN_FIELDS)) {
    if (t === 'sec' && typeof o[k] === 'string') {
      let secs = 0;
      for (const [, n, u] of o[k].matchAll(/(\d+)(h|m|s)/g)) secs += n * ({ h: 3600, m: 60, s: 1 })[u];
      out[k] = secs || undefined;
    }
  }
  if (o.access?.audTag && !Array.isArray(o.access.audTag)) out.access = { ...o.access, audTag: [o.access.audTag] };
  return cleanOrigin(out);
}

// Local config.yml wants durations as strings; the remote API wants integer seconds.
function toCfOrigin(o, local) {
  const out = {};
  for (const [k, v] of Object.entries(cleanOrigin(o))) {
    out[k] = local && ORIGIN_FIELDS[k] === 'sec' ? `${v}s` : v;
  }
  return out;
}

function buildIngress(local) {
  const rules = state.rules.filter((r) => r.enabled).map((r) => {
    const o = {};
    if (r.hostname) o.hostname = r.hostname;
    if (r.path) o.path = r.path;
    o.service = r.service;
    const or = toCfOrigin(r.originRequest, local);
    if (Object.keys(or).length) o.originRequest = or;
    return o;
  });
  rules.push({ service: state.settings.catchAll || 'http_status:404' });
  return rules;
}

function buildRemoteConfig() {
  const c = { ingress: buildIngress(false), 'warp-routing': { enabled: !!state.settings.warpRouting } };
  const or = toCfOrigin(state.settings.originRequest, false);
  if (Object.keys(or).length) c.originRequest = or;
  return c;
}

function buildConfigYml() {
  const s = state.settings;
  const c = {};
  if (state.tunnel) {
    c.tunnel = state.tunnel.tunnelId;
    c['credentials-file'] = `${CF_DIR_REMOTE}/credentials.json`;
  }
  c.metrics = METRICS_LISTEN;
  c.loglevel = s.loglevel;
  if (s.protocol && s.protocol !== 'auto') c.protocol = s.protocol;
  if (s.mode === 'local') {
    const or = toCfOrigin(s.originRequest, true);
    if (Object.keys(or).length) c.originRequest = or;
    if (s.warpRouting) c['warp-routing'] = { enabled: true };
    c.ingress = buildIngress(true);
  }
  return '# Generated by cloudflared-ui — manual edits will be overwritten.\n' + YAML.stringify(c);
}

function buildCredentials() {
  if (!state.tunnel) return null;
  const t = state.tunnel;
  return JSON.stringify({ AccountTag: t.accountTag, TunnelSecret: t.secret, TunnelID: t.tunnelId, Endpoint: t.endpoint || '' }, null, 2) + '\n';
}

function desiredHash() {
  const parts = [buildConfigYml(), buildCredentials() || ''];
  if (state.settings.mode === 'remote') parts.push(JSON.stringify(buildRemoteConfig()));
  return crypto.createHash('sha256').update(parts.join('\0')).digest('hex');
}

// --------------------------------------------------------- validation ----

const HOST_RE = /^(\*\.)?([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]{2,}$/;
const SERVICE_RE = /^((https?|tcp|ssh|rdp|smb):\/\/[^\s/]+\/?|unix(\+tls)?:\/\S+|http_status:[1-5]\d\d|hello_world|bastion|socks5)$/;

function validateRule(r) {
  const errs = [];
  if (r.hostname && !HOST_RE.test(r.hostname)) errs.push(`Invalid hostname "${r.hostname}" (a wildcard is only allowed as the first label, e.g. *.example.com)`);
  if (!r.hostname && !r.path) errs.push('A rule needs a hostname or a path (the catch-all is configured in Settings)');
  if (r.path) { try { new RegExp(r.path); } catch { errs.push(`Path "${r.path}" is not a valid regular expression`); } }
  if (!r.service) errs.push('Service is required');
  else if (!SERVICE_RE.test(r.service)) errs.push(`Invalid service "${r.service}" — use e.g. http://app:8080, https://10.0.0.5, tcp://db:5432, ssh://host:22, unix:/path.sock, http_status:404, hello_world`);
  return errs;
}

function validateAll() {
  const errs = [];
  const seen = new Set();
  for (const r of state.rules.filter((x) => x.enabled)) {
    for (const e of validateRule(r)) errs.push(`${r.hostname || r.path}: ${e}`);
    const key = `${r.hostname}|${r.path}`;
    if (seen.has(key)) errs.push(`Duplicate rule for ${r.hostname}${r.path ? ' ' + r.path : ''} — only the first one will ever match`);
    seen.add(key);
  }
  if (!SERVICE_RE.test(state.settings.catchAll)) errs.push(`Invalid catch-all service "${state.settings.catchAll}"`);
  if (!state.tunnel) errs.push('No tunnel token configured');
  if (state.settings.mode === 'remote' && !state.settings.cfApiToken) errs.push('Remote mode needs a Cloudflare API token (Settings)');
  return errs;
}

// ------------------------------------------------------------- docker ----

function dockerRequest(method, p, { raw = false, timeout = 30000 } = {}) {
  return new Promise((resolve, reject) => {
    const opts = { method, path: p, timeout, headers: { Host: 'docker' } };
    if (DOCKER_HOST.startsWith('unix://')) opts.socketPath = DOCKER_HOST.slice(7);
    else { const u = new URL(DOCKER_HOST.replace(/^tcp:/, 'http:')); opts.hostname = u.hostname; opts.port = u.port || 2375; }
    const req = http.request(opts, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const buf = Buffer.concat(chunks);
        if (res.statusCode >= 400) {
          let msg = buf.toString();
          try { msg = JSON.parse(msg).message; } catch {}
          return reject(Object.assign(new Error(`Docker: ${msg}`), { status: res.statusCode }));
        }
        if (raw) return resolve(buf);
        try { resolve(buf.length ? JSON.parse(buf.toString()) : null); } catch { resolve(buf.toString()); }
      });
    });
    req.on('timeout', () => req.destroy(new Error('Docker API timed out')));
    req.on('error', (e) => reject(new Error(`Docker API unreachable (${e.code || e.message}) — is the socket mounted?`)));
    req.end();
  });
}

// Docker log streams for non-TTY containers are multiplexed with 8-byte frame headers.
function demuxLogs(buf) {
  if (buf.length < 8 || buf[0] > 2 || buf[1] !== 0) return buf.toString('utf8');
  let out = '', i = 0;
  while (i + 8 <= buf.length) {
    const len = buf.readUInt32BE(i + 4);
    out += buf.subarray(i + 8, i + 8 + len).toString('utf8');
    i += 8 + len;
  }
  return out;
}

const restartContainer = () => dockerRequest('POST', `/containers/${encodeURIComponent(CONTAINER)}/restart?t=10`, { timeout: 60000 });

// --------------------------------------------------------- cloudflare ----

async function cf(method, p, body) {
  const token = state.settings.cfApiToken;
  if (!token) throw new Error('No Cloudflare API token configured');
  const res = await fetch(CF_API + p, {
    method,
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined,
    signal: AbortSignal.timeout(20000),
  });
  const j = await res.json().catch(() => ({}));
  if (!j.success) throw new Error('Cloudflare API: ' + ((j.errors || []).map((e) => `${e.message} (${e.code})`).join('; ') || res.statusText));
  return j;
}

let zoneCache = { at: 0, zones: [] };
async function listZones() {
  if (Date.now() - zoneCache.at < 5 * 60e3) return zoneCache.zones;
  const zones = [];
  for (let page = 1; page < 50; page++) {
    const j = await cf('GET', `/zones?per_page=50&page=${page}`);
    zones.push(...j.result.map((z) => ({ id: z.id, name: z.name, accountId: z.account?.id })));
    if (page >= (j.result_info?.total_pages || 1)) break;
  }
  zoneCache = { at: Date.now(), zones };
  return zones;
}

async function zoneFor(hostname) {
  const h = hostname.replace(/^\*\./, '');
  return (await listZones())
    .filter((z) => h === z.name || h.endsWith('.' + z.name))
    .sort((a, b) => b.name.length - a.name.length)[0];
}

async function dnsCheck(hostname, create) {
  const target = `${state.tunnel.tunnelId}.cfargotunnel.com`;
  try {
    const zone = await zoneFor(hostname);
    if (!zone) return { hostname, status: 'nozone', detail: 'No zone matching this hostname is visible to the API token. Add the domain to Cloudflare or grant the token access to it.' };
    // A CNAME to <id>.cfargotunnel.com only works inside the tunnel's own account (else error 1014).
    if (zone.accountId && zone.accountId !== state.tunnel.accountTag) {
      return { hostname, status: 'conflict', detail: `${zone.name} is in a different Cloudflare account than the tunnel, so a tunnel CNAME would fail with error 1014. Move the domain into the tunnel's account or use a tunnel from that account.` };
    }
    const j = await cf('GET', `/zones/${zone.id}/dns_records?name=${encodeURIComponent(hostname)}`);
    const recs = j.result;
    if (recs.length === 0) {
      if (!create) return { hostname, status: 'missing', detail: `No DNS record — needs CNAME → ${target}` };
      await cf('POST', `/zones/${zone.id}/dns_records`, { type: 'CNAME', name: hostname, content: target, proxied: true, ttl: 1, comment: 'Managed by cloudflared-ui' });
      return { hostname, status: 'created', detail: `Created CNAME → ${target}` };
    }
    const ok = recs.find((r) => r.type === 'CNAME' && r.content === target);
    if (ok) return { hostname, status: 'ok', detail: ok.proxied ? 'CNAME points to this tunnel' : 'CNAME points here but is not proxied (orange cloud off)' };
    const r = recs[0];
    return { hostname, status: 'conflict', detail: `Existing ${r.type} record → ${r.content} (not changed)` };
  } catch (e) {
    return { hostname, status: 'error', detail: e.message };
  }
}

// Without an API token we can still tell whether a hostname resolves, via Cloudflare's public resolver.
// (Proxied tunnel CNAMEs are flattened to Cloudflare IPs, so the target itself can't be verified this way.)
const publicResolver = new Resolver({ timeout: 3000, tries: 2 });
publicResolver.setServers(['1.1.1.1', '1.0.0.1']);
async function dnsPublicCheck(hostname) {
  if (hostname.startsWith('*.')) return { hostname, status: 'unknown', detail: 'Wildcard: add a Cloudflare API token to check it' };
  const hint = ' (add a Cloudflare API token in Settings to verify it points to this tunnel)';
  try {
    const ips = await publicResolver.resolve4(hostname).catch(async (e) => {
      if (e.code === 'ENODATA') return publicResolver.resolve6(hostname);
      throw e;
    });
    return { hostname, status: 'resolves', detail: `Resolves to ${ips.slice(0, 2).join(', ')}${hint}` };
  } catch (e) {
    if (['ENOTFOUND', 'ENODATA'].includes(e.code)) {
      return { hostname, status: 'missing', detail: 'No DNS record exists for this hostname. Create a CNAME to the tunnel, or add an API token and use Sync DNS' };
    }
    return { hostname, status: 'error', detail: `DNS lookup failed: ${e.code || e.message}` };
  }
}

const dnsHostnames = () => [...new Set(state.rules.filter((r) => r.enabled && r.hostname).map((r) => r.hostname))];

// --------------------------------------------------------------- apply ----

async function writeIfChanged(name, content, mode) {
  const p = path.join(CF_DIR, name);
  const current = existsSync(p) ? await fs.readFile(p, 'utf8') : null;
  if (content === null) {
    if (current !== null) { await fs.unlink(p); return true; }
    return false;
  }
  if (current === content) return false;
  const tmp = p + '.tmp';
  await fs.writeFile(tmp, content, { mode });
  if (process.getuid?.() === 0) {
    // cloudflared (hardened image) runs as a non-root user and must be able to read these.
    try { await fs.chown(tmp, CF_UID, CF_GID); } catch { await fs.chmod(tmp, 0o644); }
  } else {
    await fs.chmod(tmp, 0o644);
  }
  await fs.rename(tmp, p);
  return true;
}

let applying = false;
async function apply() {
  if (applying) throw new Error('An apply is already in progress');
  applying = true;
  const steps = [];
  const step = (ok, msg) => steps.push({ ok, msg });
  try {
    const errs = validateAll();
    if (errs.length) throw Object.assign(new Error('Validation failed'), { status: 400, details: errs });

    await fs.mkdir(CF_DIR, { recursive: true });
    const credChanged = await writeIfChanged('credentials.json', buildCredentials(), 0o600);
    const cfgChanged = await writeIfChanged('config.yml', buildConfigYml(), 0o644);
    step(true, cfgChanged || credChanged
      ? `Wrote ${[cfgChanged && 'config.yml', credChanged && 'credentials.json'].filter(Boolean).join(' and ')}`
      : 'Local files already up to date');

    if (state.settings.mode === 'remote') {
      const { accountTag, tunnelId } = state.tunnel;
      await cf('PUT', `/accounts/${accountTag}/cfd_tunnel/${tunnelId}/configurations`, { config: buildRemoteConfig() });
      step(true, 'Pushed ingress to Cloudflare (applied live, no restart needed)');
    }

    if (state.settings.autoDns && state.settings.cfApiToken) {
      for (const h of dnsHostnames()) {
        const r = await dnsCheck(h, true);
        step(['ok', 'created'].includes(r.status), `DNS ${h}: ${r.detail}`);
      }
    }

    if (cfgChanged || credChanged) {
      try { await restartContainer(); step(true, `Restarted container "${CONTAINER}"`); }
      catch (e) { step(false, `Could not restart "${CONTAINER}": ${e.message} — restart it manually`); }
    }

    state.lastApplied = { at: new Date().toISOString(), hash: desiredHash() };
    await saveState();
    return { ok: steps.every((s) => s.ok), steps };
  } catch (e) {
    e.steps = steps;
    throw e;
  } finally {
    applying = false;
  }
}

// ---------------------------------------------------------------- auth ----

const sessions = new Map();
const SESSION_TTL = 7 * 24 * 3600e3;

function getSid(req) {
  const m = (req.headers.cookie || '').match(/(?:^|;\s*)cfui_sid=([a-f0-9]{64})/);
  return m ? m[1] : null;
}
function isAuthed(req) {
  if (!UI_PASSWORD) return true;
  const sid = getSid(req);
  const exp = sid && sessions.get(sid);
  if (!exp || exp < Date.now()) { if (sid) sessions.delete(sid); return false; }
  return true;
}
function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

// ------------------------------------------------------------ http api ----

const mask = (s) => (s ? s.slice(0, 4) + '…' + s.slice(-4) : '');

function publicState() {
  const s = state.settings;
  return {
    tunnel: state.tunnel ? { tunnelId: state.tunnel.tunnelId, accountTag: state.tunnel.accountTag, tokenPreview: mask(tokenOf(state.tunnel)) } : null,
    settings: { ...s, cfApiToken: undefined, hasApiToken: !!s.cfApiToken, apiTokenPreview: mask(s.cfApiToken) },
    rules: state.rules,
    pending: !state.lastApplied || state.lastApplied.hash !== desiredHash(),
    lastApplied: state.lastApplied,
    validation: validateAll(),
    container: CONTAINER,
    authEnabled: !!UI_PASSWORD,
  };
}

const routes = [];
const route = (method, pattern, handler, { open = false } = {}) => {
  const keys = [];
  const re = new RegExp('^' + pattern.replace(/:(\w+)/g, (_, k) => (keys.push(k), '([^/]+)')) + '$');
  routes.push({ method, re, keys, handler, open });
};

route('GET', '/api/session', (req) => ({ authRequired: !!UI_PASSWORD, authenticated: isAuthed(req) }), { open: true });

let lastFail = 0;
route('POST', '/api/login', async (req, res, { body }) => {
  if (!UI_PASSWORD) return { ok: true };
  if (Date.now() - lastFail < 1000) await new Promise((r) => setTimeout(r, 1000));
  if (!safeEqual(body.password || '', UI_PASSWORD)) {
    lastFail = Date.now();
    throw Object.assign(new Error('Wrong password'), { status: 401 });
  }
  const sid = crypto.randomBytes(32).toString('hex');
  sessions.set(sid, Date.now() + SESSION_TTL);
  res.setHeader('Set-Cookie', `cfui_sid=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL / 1000}`);
  return { ok: true };
}, { open: true });

route('POST', '/api/logout', (req, res) => {
  const sid = getSid(req);
  if (sid) sessions.delete(sid);
  res.setHeader('Set-Cookie', 'cfui_sid=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');
  return { ok: true };
}, { open: true });

route('GET', '/api/state', () => publicState());

route('GET', '/api/preview', () => ({
  configYml: buildConfigYml(),
  remote: state.settings.mode === 'remote' ? YAML.stringify(buildRemoteConfig()) : null,
}));

route('PUT', '/api/tunnel', async (req, res, { body }) => {
  state.tunnel = parseTunnelInput(body.token);
  await saveState();
  return publicState();
});

route('GET', '/api/tunnel/token', () => ({ token: state.tunnel ? tokenOf(state.tunnel) : null }));

route('DELETE', '/api/tunnel', async () => { state.tunnel = null; await saveState(); return publicState(); });

route('PUT', '/api/settings', async (req, res, { body }) => {
  const s = state.settings;
  if (['local', 'remote'].includes(body.mode)) s.mode = body.mode;
  if (['debug', 'info', 'warn', 'error', 'fatal'].includes(body.loglevel)) s.loglevel = body.loglevel;
  if (['auto', 'quic', 'http2'].includes(body.protocol)) s.protocol = body.protocol;
  if (typeof body.catchAll === 'string') {
    if (!SERVICE_RE.test(body.catchAll.trim())) throw Object.assign(new Error('Invalid catch-all service'), { status: 400 });
    s.catchAll = body.catchAll.trim();
  }
  if (typeof body.warpRouting === 'boolean') s.warpRouting = body.warpRouting;
  if (typeof body.autoDns === 'boolean') s.autoDns = body.autoDns;
  if (typeof body.cfApiToken === 'string') { s.cfApiToken = body.cfApiToken.trim(); zoneCache.at = 0; }
  if (body.originRequest) s.originRequest = cleanOrigin(body.originRequest);
  await saveState();
  return publicState();
});

route('POST', '/api/cf/verify', async () => {
  const j = await cf('GET', '/user/tokens/verify');
  const out = { status: j.result.status };
  if (state.tunnel) {
    try {
      const t = await cf('GET', `/accounts/${state.tunnel.accountTag}/cfd_tunnel/${state.tunnel.tunnelId}`);
      out.tunnel = { name: t.result.name, remoteConfig: t.result.remote_config, status: t.result.status };
    } catch (e) {
      out.tunnelError = /not authorized|authentication|10000|1001\b/i.test(e.message)
        ? `The token is missing the account-level permission "Cloudflare Tunnel" (Read or Edit) for account ${state.tunnel.accountTag}. Zone permissions don't cover tunnels; add an Account policy with Cloudflare Tunnel to the token.`
        : e.message;
    }
    try { out.zones = (await listZones()).map((z) => z.name); } catch (e) { out.zonesError = e.message; }
  }
  return out;
});

function ruleFromBody(body, base = {}) {
  const r = newRule({ ...base, ...body, originRequest: body.originRequest ?? base.originRequest });
  r.id = base.id || r.id;
  const errs = validateRule(r);
  if (errs.length) throw Object.assign(new Error(errs.join('\n')), { status: 400 });
  return r;
}

route('POST', '/api/rules', async (req, res, { body }) => {
  const r = ruleFromBody(body);
  if (Number.isInteger(body.index)) state.rules.splice(body.index, 0, r); else state.rules.push(r);
  await saveState();
  return publicState();
});

route('PUT', '/api/rules/:id', async (req, res, { body, params }) => {
  const i = state.rules.findIndex((r) => r.id === params.id);
  if (i < 0) throw Object.assign(new Error('Rule not found'), { status: 404 });
  state.rules[i] = ruleFromBody(body, state.rules[i]);
  await saveState();
  return publicState();
});

route('DELETE', '/api/rules/:id', async (req, res, { params }) => {
  state.rules = state.rules.filter((r) => r.id !== params.id);
  await saveState();
  return publicState();
});

route('POST', '/api/rules/reorder', async (req, res, { body }) => {
  const byId = new Map(state.rules.map((r) => [r.id, r]));
  const ordered = (body.ids || []).map((id) => byId.get(id)).filter(Boolean);
  if (ordered.length !== state.rules.length) throw Object.assign(new Error('Reorder list does not match rules'), { status: 400 });
  state.rules = ordered;
  await saveState();
  return publicState();
});

route('POST', '/api/apply', async () => apply());

route('POST', '/api/restart', async () => { await restartContainer(); return { ok: true }; });

// Tunnel name + connected Cloudflare data centers (needs an API token), cached briefly.
let edgeCache = { at: 0, key: '', data: null };
async function edgeInfo() {
  if (!state.settings.cfApiToken || !state.tunnel) return null;
  const key = state.tunnel.tunnelId;
  if (edgeCache.key === key && Date.now() - edgeCache.at < 30000) return edgeCache.data;
  const t = (await cf('GET', `/accounts/${state.tunnel.accountTag}/cfd_tunnel/${state.tunnel.tunnelId}`)).result;
  const data = {
    name: t.name, status: t.status, remoteConfig: t.remote_config,
    colos: [...new Set((t.connections || []).map((c) => c.colo_name))],
  };
  edgeCache = { at: Date.now(), key, data };
  return data;
}

route('GET', '/api/status', async () => {
  const out = { container: null, ready: null };
  await Promise.all([
    dockerRequest('GET', `/containers/${encodeURIComponent(CONTAINER)}/json`, { timeout: 5000 })
      .then((c) => {
        out.container = {
          name: c.Name.replace(/^\//, ''), image: c.Config.Image, status: c.State.Status,
          running: c.State.Running, startedAt: c.State.StartedAt, restartCount: c.RestartCount,
          exitCode: c.State.ExitCode, error: c.State.Error || null,
        };
      })
      .catch((e) => { out.containerError = e.status === 404 ? `Container "${CONTAINER}" not found` : e.message; }),
    fetch(`${METRICS_URL}/ready`, { signal: AbortSignal.timeout(3000) })
      .then(async (r) => { out.ready = await r.json().catch(() => ({ status: r.status })); })
      .catch(() => { out.readyError = `Metrics endpoint ${METRICS_URL} not reachable`; }),
    edgeInfo().then((e) => { out.edge = e; }).catch(() => {}),
  ]);
  return out;
});

// ------------------------------------------------------------- health ----

const PROBE_TIMEOUT = 5000;
const DEFAULT_PORTS = { 'http:': 80, 'https:': 443, 'ssh:': 22, 'rdp:': 3389, 'smb:': 445 };

function probeHttp(urlStr, { insecure = false, hostHeader, servername } = {}) {
  return new Promise((resolve) => {
    const u = new URL(urlStr);
    const mod = u.protocol === 'https:' ? https : http;
    const t0 = performance.now();
    const ms = () => Math.round(performance.now() - t0);
    const headers = { 'User-Agent': 'cloudflared-ui-healthcheck', Accept: '*/*' };
    if (hostHeader) headers.Host = hostHeader;
    const req = mod.request(u, {
      method: 'GET', timeout: PROBE_TIMEOUT, headers, rejectUnauthorized: !insecure,
      ...(servername ? { servername } : {}),
    }, (res) => {
      resolve({ code: res.statusCode, ms: ms(), cfRay: res.headers['cf-ray'] || null });
      res.destroy();
    });
    req.on('timeout', () => req.destroy(Object.assign(new Error('timeout'), { code: 'TIMEOUT' })));
    req.on('error', (e) => resolve({ error: e.code || e.message, ms: ms() }));
    req.end();
  });
}

function probeTcp(host, port) {
  return new Promise((resolve) => {
    const t0 = performance.now();
    const s = net.connect({ host, port, timeout: PROBE_TIMEOUT });
    const done = (r) => { s.destroy(); resolve({ ...r, ms: Math.round(performance.now() - t0) }); };
    s.on('connect', () => done({ open: true }));
    s.on('timeout', () => done({ error: 'TIMEOUT' }));
    s.on('error', (e) => done({ error: e.code || e.message }));
  });
}

const ERR_TEXT = {
  ECONNREFUSED: 'Connection refused', ENOTFOUND: 'Host not found', EAI_AGAIN: 'DNS lookup failed',
  TIMEOUT: 'Timed out', EHOSTUNREACH: 'Host unreachable', ECONNRESET: 'Connection reset',
  CERT_HAS_EXPIRED: 'Certificate expired', DEPTH_ZERO_SELF_SIGNED_CERT: 'Self-signed certificate',
  ERR_TLS_CERT_ALTNAME_INVALID: 'Certificate name mismatch',
};
const errText = (e) => ERR_TEXT[e] || e;

// Health of the origin, probed from this container (same Docker network as cloudflared in the default compose).
async function checkOrigin(r) {
  const svc = r.service;
  if (/^(http_status:|hello_world|bastion|socks5)/.test(svc)) return { state: 'na', detail: 'Built-in service' };
  if (/^unix/.test(svc)) return { state: 'na', detail: 'Unix sockets can only be checked from inside cloudflared' };
  const u = new URL(svc);
  const or = { ...state.settings.originRequest, ...r.originRequest };
  const note = /^(localhost|127\.|\[?::1)/.test(u.hostname) ? ' (localhost is checked from the UI container, not cloudflared)' : '';
  if (u.protocol === 'http:' || u.protocol === 'https:') {
    const res = await probeHttp(svc, { insecure: true, hostHeader: or.httpHostHeader, servername: or.originServerName });
    if (res.error) return { state: 'down', detail: errText(res.error) + note, ms: res.ms };
    return { state: res.code >= 500 ? 'degraded' : 'up', code: res.code, ms: res.ms, detail: `HTTP ${res.code}${note}` };
  }
  const port = Number(u.port) || DEFAULT_PORTS[u.protocol];
  if (!port) return { state: 'na', detail: 'No port to check' };
  const res = await probeTcp(u.hostname.replace(/^\[|\]$/g, ''), port);
  return res.open
    ? { state: 'up', ms: res.ms, detail: `Port ${port} open${note}` }
    : { state: 'down', ms: res.ms, detail: errText(res.error) + note };
}

// End-to-end: the public hostname through Cloudflare's edge and the tunnel.
async function checkPublic(r) {
  if (!r.hostname) return { state: 'na', detail: 'No hostname' };
  if (r.hostname.startsWith('*.')) return { state: 'na', detail: 'Wildcard hostname' };
  if (!/^(https?|unix)/.test(r.service)) return { state: 'na', detail: 'Non-HTTP service (needs cloudflared access on the client)' };
  const p = r.path && /^\^?\/[\w./-]*$/.test(r.path) ? r.path.replace(/^\^/, '') : '/';
  const res = await probeHttp(`https://${r.hostname}${p}`);
  if (res.error) return { state: 'down', detail: errText(res.error), ms: res.ms };
  const c = res.code;
  // 502/503/504/530 from Cloudflare = tunnel or origin unreachable (error 1033 etc.)
  let st = 'up', detail = `HTTP ${c}`;
  if ([502, 503, 504, 530].includes(c) && res.cfRay) { st = 'down'; detail = `HTTP ${c}: Cloudflare can't reach the origin through the tunnel`; }
  else if (c >= 500) st = 'degraded';
  else if (c === 401 || c === 403 || (c >= 300 && c < 400)) detail += ' (redirect/auth, reachable)';
  return { state: st, code: c, ms: res.ms, detail };
}

function overallState(o, p) {
  const s = [o.state, p.state];
  if (s.includes('down')) return 'down';
  if (s.includes('degraded')) return 'degraded';
  if (s.includes('up')) return 'up';
  return 'na';
}

const healthCache = new Map(); // key -> { at, result }
route('GET', '/api/health', async (req, res, { query }) => {
  const force = query.get('force') === '1';
  const rules = state.rules.filter((r) => r.enabled);
  const results = await Promise.all(rules.map(async (r) => {
    const key = `${r.id}|${r.hostname}|${r.path}|${r.service}|${JSON.stringify(r.originRequest)}`;
    const c = healthCache.get(key);
    if (!force && c && Date.now() - c.at < 20000) return c.result;
    const [origin, pub] = await Promise.all([checkOrigin(r).catch((e) => ({ state: 'down', detail: e.message })), checkPublic(r)]);
    const result = { id: r.id, origin, public: pub, state: overallState(origin, pub), checkedAt: new Date().toISOString() };
    healthCache.set(key, { at: Date.now(), result });
    return result;
  }));
  return { results };
});

route('GET', '/api/logs', async (req, res, { query }) => {
  const tail = Math.min(Math.max(parseInt(query.get('tail') || '300', 10) || 300, 10), 5000);
  const buf = await dockerRequest('GET', `/containers/${encodeURIComponent(CONTAINER)}/logs?stdout=1&stderr=1&timestamps=1&tail=${tail}`, { raw: true });
  return { logs: demuxLogs(buf) };
});

route('GET', '/api/dns', async () => {
  if (!state.settings.cfApiToken || !state.tunnel) {
    return { available: true, mode: 'public', records: await Promise.all(dnsHostnames().map(dnsPublicCheck)) };
  }
  return { available: true, mode: 'api', records: await Promise.all(dnsHostnames().map((h) => dnsCheck(h, false))) };
});

route('POST', '/api/dns/sync', async () => {
  if (!state.tunnel) throw Object.assign(new Error('No tunnel configured'), { status: 400 });
  if (!state.settings.cfApiToken) throw Object.assign(new Error('Creating DNS records needs a Cloudflare API token. Add one in Settings → Cloudflare API.'), { status: 400 });
  const records = [];
  for (const h of dnsHostnames()) records.push(await dnsCheck(h, true));
  return { available: true, records };
});

// ------------------------------------------------------------- server ----

const MIME = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.css': 'text/css; charset=utf-8', '.svg': 'image/svg+xml', '.ico': 'image/x-icon' };

function send(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
  res.end(body);
}

async function readBody(req) {
  const chunks = [];
  let size = 0;
  for await (const c of req) {
    size += c.length;
    if (size > 1e6) throw Object.assign(new Error('Body too large'), { status: 413 });
    chunks.push(c);
  }
  if (!chunks.length) return {};
  try { return JSON.parse(Buffer.concat(chunks).toString()); }
  catch { throw Object.assign(new Error('Invalid JSON'), { status: 400 }); }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');

  if (url.pathname.startsWith('/api/')) {
    const r = routes.find((x) => x.method === req.method && x.re.test(url.pathname));
    if (!r) return send(res, 404, { error: 'Not found' });
    if (!r.open && !isAuthed(req)) return send(res, 401, { error: 'Not logged in' });
    // CSRF guard: state-changing requests must be JSON (not sendable cross-site without CORS).
    if (req.method !== 'GET' && !(req.headers['content-type'] || '').includes('application/json')) {
      return send(res, 415, { error: 'Content-Type must be application/json' });
    }
    try {
      const m = url.pathname.match(r.re);
      const params = Object.fromEntries(r.keys.map((k, i) => [k, decodeURIComponent(m[i + 1])]));
      const body = req.method === 'GET' ? {} : await readBody(req);
      send(res, 200, await r.handler(req, res, { body, params, query: url.searchParams }));
    } catch (e) {
      if (!e.status || e.status >= 500) console.error(e);
      send(res, e.status || 500, { error: e.message, details: e.details, steps: e.steps });
    }
    return;
  }

  // static files
  const rel = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
  const file = path.normalize(path.join(PUBLIC_DIR, rel));
  if (!file.startsWith(PUBLIC_DIR) || !existsSync(file) || !(await fs.stat(file)).isFile()) {
    res.writeHead(404); return res.end('Not found');
  }
  res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
  createReadStream(file).pipe(res);
});

await loadState();
server.listen(PORT, () => {
  console.log(`cloudflared-ui listening on :${PORT}`);
  console.log(`  managing container "${CONTAINER}", writing to ${CF_DIR}`);
  if (!UI_PASSWORD) console.warn('  WARNING: UI_PASSWORD is not set — the UI is open to anyone who can reach it.');
});
