// cloudflared-ui — a small web UI that manages a cloudflared tunnel container.
// State lives in DATA_DIR/state.json; the generated config.yml / credentials.json
// are written into CLOUDFLARED_DIR, which the cloudflared container mounts read-only.

import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { Resolver } from 'node:dns/promises';
import fs from 'node:fs/promises';
import { existsSync, createReadStream, readFileSync } from 'node:fs';
import os from 'node:os';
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
// Same TLS settings as the docker CLI: DOCKER_TLS_VERIFY (any non-empty value) = TLS + verify the
// daemon's certificate against ca.pem; DOCKER_TLS = TLS without verification; certs in DOCKER_CERT_PATH.
const DOCKER_TLS_VERIFY = !!env.DOCKER_TLS_VERIFY;
const DOCKER_TLS = DOCKER_TLS_VERIFY || !!env.DOCKER_TLS;
const DOCKER_CERT_PATH = env.DOCKER_CERT_PATH || path.join(os.homedir(), '.docker');
const METRICS_URL = (env.METRICS_URL || 'http://cloudflared:2000').replace(/\/$/, '');
const METRICS_LISTEN = env.METRICS_LISTEN || '0.0.0.0:2000';
const UI_PASSWORD = env.UI_PASSWORD || '';
// Host names the UI may be reached under (comma-separated; "*.example.com" wildcards; "*" = any).
const UI_ALLOWED_HOSTS = (env.UI_ALLOWED_HOSTS || '').split(',').map((h) => h.trim().toLowerCase()).filter(Boolean);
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

// restartPending: config files were written but cloudflared hasn't been restarted with them yet.
// Persisted so a failed/interrupted apply retries the restart even though the files no longer change.
let state = { tunnel: null, settings: { ...DEFAULT_SETTINGS }, rules: [], lastApplied: null, restartPending: false };

// What's wrong with a parsed state.json, or null if it is usable.
function stateFileProblem(s) {
  if (!s || typeof s !== 'object' || Array.isArray(s)) return 'not a JSON object';
  if (s.rules !== undefined && !Array.isArray(s.rules)) return '"rules" is not a list';
  if (s.settings !== undefined && (!s.settings || typeof s.settings !== 'object')) return '"settings" is not an object';
  return null;
}

async function loadState() {
  await fs.mkdir(DATA_DIR, { recursive: true });
  if (existsSync(STATE_FILE)) {
    let s, problem;
    try { s = JSON.parse(await fs.readFile(STATE_FILE, 'utf8')); problem = stateFileProblem(s); }
    catch (e) { problem = `not valid JSON: ${e.message}`; }
    if (!problem) {
      state = { ...state, ...s, settings: { ...DEFAULT_SETTINGS, ...(s.settings || {}) } };
      return;
    }
    // Crashing here would put the container in a restart loop. Keep the bad file for inspection and
    // recover what config.yml / credentials.json (written by the last apply) still hold.
    const moved = `${STATE_FILE}.corrupt-${new Date().toISOString().replace(/[:.]/g, '-')}`;
    await fs.rename(STATE_FILE, moved);
    console.error(`ERROR: ${STATE_FILE} is unusable (${problem}). Moved it to ${moved} and starting over: ` +
      `services and the tunnel token are re-imported from ${CF_DIR}/config.yml if it exists. ` +
      `The Cloudflare API token, notes, disabled services and unapplied changes are not recovered; the moved file may still contain them.`);
  }
  await importExisting();
  await saveState();
}

// Saves are queued so two requests never write/rename the same temp file at once (which made
// the second rename fail with ENOENT) and an older snapshot can never land after a newer one.
// Each save serializes the state when its turn comes, so it always writes the latest version.
let saveQueue = Promise.resolve();
function saveState() {
  const run = saveQueue.then(async () => {
    const tmp = STATE_FILE + '.tmp';
    await fs.writeFile(tmp, JSON.stringify(state, null, 2), { mode: 0o600 });
    await fs.rename(tmp, STATE_FILE);
  });
  saveQueue = run.catch(() => {}); // one failed save must not block later ones
  return run;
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
    const dropped = unsupportedImportKeys(cfg);
    if (dropped.length) {
      console.warn(`config.yml options cloudflared-ui doesn't manage were NOT imported and will be gone after the first apply: ${dropped.join(', ')}`);
    }
  } catch (e) {
    console.warn('Could not import existing config.yml:', e.message);
  }
}

// Settings in an imported config.yml that the UI has no place for, as readable paths (e.g.
// "ingress[app.example.com].originRequest.proxyAddress"). The importer drops them, so they get logged.
const IMPORTED_TOP = new Set(['tunnel', 'credentials-file', 'metrics', 'loglevel', 'protocol', 'ingress', 'warp-routing', 'originRequest']);
const IMPORTED_RULE = new Set(['hostname', 'path', 'service', 'originRequest']);
function unsupportedImportKeys(cfg) {
  const out = [];
  const origin = (o, where, keepNone = false) => {
    if (!o || typeof o !== 'object') return;
    for (const k of Object.keys(o)) if (keepNone || !(k in ORIGIN_FIELDS || k === 'access')) out.push(`${where}originRequest.${k}`);
  };
  for (const k of Object.keys(cfg || {})) if (!IMPORTED_TOP.has(k)) out.push(k);
  origin(cfg?.originRequest, '');
  for (const r of Array.isArray(cfg?.ingress) ? cfg.ingress : []) {
    if (!r || typeof r !== 'object') continue;
    const catchAll = !r.hostname && !r.path;
    const where = `ingress[${catchAll ? 'catch-all' : r.hostname || r.path}].`;
    for (const k of Object.keys(r)) if (!IMPORTED_RULE.has(k)) out.push(where + k);
    origin(r.originRequest, where, catchAll);   // the catch-all keeps only its service
  }
  return out;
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
// Errors carry status 400: they describe bad user input, not a server fault.
function parseTunnelInput(input) {
  const bad = (msg) => Object.assign(new Error(msg), { status: 400 });
  let s = String(input || '').trim();
  const m = s.match(/--token[ =](\S+)/);
  if (m) s = m[1];
  let obj;
  if (s.startsWith('{')) {
    try { obj = JSON.parse(s); }
    catch (e) { throw bad(`Credentials JSON is not valid JSON (${e.message})`); }
  } else {
    try { obj = JSON.parse(Buffer.from(s, 'base64').toString('utf8')); }
    catch { throw bad('Not a valid tunnel token or credentials JSON'); }
  }
  // Valid JSON that isn't an object (e.g. a token decoding to "null" or "5") would crash the field reads.
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw bad('Not a valid tunnel token or credentials JSON');
  const accountTag = obj.a || obj.AccountTag;
  const tunnelId = obj.t || obj.TunnelID;
  const secret = obj.s || obj.TunnelSecret;
  if (!accountTag || !tunnelId || !secret) throw bad('Token is missing account, tunnel ID or secret');
  if (typeof tunnelId !== 'string' || !/^[0-9a-f-]{36}$/i.test(tunnelId)) throw bad('Tunnel ID in token is not a UUID');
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
  // required: false means "don't enforce" in cloudflared, so it must not become an enforced block.
  if (o?.access?.teamName && o?.access?.audTag && o.access.required !== false) {
    out.access = { required: true, teamName: String(o.access.teamName).trim(), audTag: [].concat(o.access.audTag).map(String).filter(Boolean) };
  }
  return out;
}

// Go duration string (time.ParseDuration syntax: "30s", "1m30s", "1.5s", "500ms") → seconds, or null if invalid.
const DURATION_UNITS = { ns: 1e-9, us: 1e-6, 'µs': 1e-6, 'μs': 1e-6, ms: 1e-3, s: 1, m: 60, h: 3600 };
function parseDuration(str) {
  const s = str.trim();
  if (s === '0') return 0;
  if (!/^((\d+\.?\d*|\.\d+)(ns|us|µs|μs|ms|s|m|h))+$/.test(s)) return null;
  let secs = 0;
  for (const [, n, u] of s.matchAll(/(\d+\.?\d*|\.\d+)(ns|us|µs|μs|ms|s|m|h)/g)) secs += parseFloat(n) * DURATION_UNITS[u];
  return secs;
}

// Convert durations coming from an imported config.yml. The UI stores whole seconds, so
// sub-second values are rounded up (dropping them would fall back to cloudflared's default).
function fromCfOrigin(o) {
  const out = { ...o };
  for (const [k, t] of Object.entries(ORIGIN_FIELDS)) {
    if (t === 'sec' && typeof o[k] === 'string') {
      const secs = parseDuration(o[k]);
      if (secs === null) console.warn(`Ignoring originRequest.${k}: "${o[k]}" is not a valid duration`);
      else if (secs > 0 && !Number.isInteger(secs)) console.warn(`originRequest.${k}: "${o[k]}" rounded up to ${Math.ceil(secs)}s`);
      out[k] = secs ? Math.ceil(secs) : undefined;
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

// Everything an apply writes/pushes, built synchronously from the current state.
function buildDesired() {
  const configYml = buildConfigYml();
  const credentials = buildCredentials();
  const remote = state.settings.mode === 'remote' ? buildRemoteConfig() : null;
  const parts = [configYml, credentials || ''];
  if (remote) parts.push(JSON.stringify(remote));
  const hash = crypto.createHash('sha256').update(parts.join('\0')).digest('hex');
  return { configYml, credentials, remote, hash };
}

const desiredHash = () => buildDesired().hash;

// --------------------------------------------------------- validation ----

const HOST_RE = /^(\*\.)?([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9-]{2,}$/;
const SERVICE_RE = /^((https?|tcp|ssh|rdp|smb):\/\/[^\s/]+\/?|unix(\+tls)?:\/\S+|http_status:[1-5]\d\d|hello_world|bastion|socks5)$/;

// cloudflared compiles `path` with Go's regexp package (RE2 syntax), which differs from JS RegExp
// both ways: JS accepts lookarounds/backreferences that make cloudflared fail to start, and rejects
// Go-only syntax like (?i). So: reject what Go refuses, translate Go-only syntax to a JS equivalent,
// then let JS RegExp check the overall structure (groups, quantifiers, classes).
//
// Returns { error } when Go would reject the pattern. Otherwise { error: null, js, flags }: a JS pattern
// that matches what Go matches, or js = null when the pattern is valid Go but has no exact JS equivalent
// (scoped or mid-pattern flags, (?U), \p classes, negated POSIX classes, code points above U+FFFF).
// Leading flags like (?i) become JS flags. The rule-matching code must then treat such a path as unknown.
const POSIX_CLASSES = {
  alnum: '0-9A-Za-z', alpha: 'A-Za-z', ascii: '\\x00-\\x7F', blank: '\\t ', cntrl: '\\x00-\\x1F\\x7F', digit: '0-9',
  graph: '!-~', lower: 'a-z', print: ' -~', punct: '!-\\/:-@\\[-`{-~', space: '\\t\\n\\v\\f\\r ', upper: 'A-Z',
  word: '0-9A-Za-z_', xdigit: '0-9A-Fa-f',
};
function translateGoRegex(p) {
  const HEX = /^[0-9a-fA-F]+$/;
  const fail = (error) => ({ error, js: null, flags: '' });
  let js = '', inClass = false, exact = true, flags = '';
  for (let i = 0; i < p.length; i++) {
    const c = p[i];
    if (c === '\\') {
      const n = p[i + 1];
      if (n === undefined) return fail('trailing backslash');
      if (n === 'Q' && !inClass) {                                  // \Q...\E literal text
        const end = p.indexOf('\\E', i + 2);
        js += p.slice(i + 2, end < 0 ? p.length : end).replace(/[\\^$.*+?()[\]{}|/-]/g, '\\$&');
        i = end < 0 ? p.length : end + 1;
        continue;
      }
      if (n === 'x') {                                             // \xHH or \x{HHHH}
        let hex;
        if (p[i + 2] === '{') {
          const end = p.indexOf('}', i + 3);
          if (end < 0 || !HEX.test(p.slice(i + 3, end))) return fail('invalid escape \\x{…}');
          hex = p.slice(i + 3, end);
          i = end;
        } else {
          hex = p.slice(i + 2, i + 4);
          if (!HEX.test(hex) || hex.length < 2) return fail('invalid escape \\x (needs two hex digits)');
          i += 3;
        }
        const cp = parseInt(hex, 16);
        if (cp > 0x10FFFF) return fail('invalid escape \\x{…}');
        if (cp <= 0xFFFF) js += '\\u' + cp.toString(16).padStart(4, '0');
        else { js += 'x'; exact = false; }                          // would need the u flag, which changes other escapes
        continue;
      }
      if (/[1-7]/.test(n) && !/[0-7]/.test(p[i + 2] || '')) return fail(`backreference \\${n} is not supported by cloudflared`);
      if (/[89]/.test(n)) return fail(`backreference \\${n} is not supported by cloudflared`);
      if (n === 'k') return fail('named backreferences (\\k) are not supported by cloudflared');
      if ('AzbB'.includes(n)) {
        if (inClass) return fail(`\\${n} is not allowed inside [ ]`);
        js += n === 'A' ? '^' : n === 'z' ? '$' : '\\' + n;
        i++;
        continue;
      }
      if (/[a-zA-Z]/.test(n) && !'afnrtvpPdDsSwW'.includes(n)) return fail(`\\${n} is not supported by cloudflared (Go regexp)`);
      if (n.charCodeAt(0) > 127) return fail(`invalid escape \\${n}`);
      if (n === 'a') { js += '\\x07'; i++; continue; }               // bell; in JS \a is just "a"
      if (n === 'p' || n === 'P') exact = false;                    // Unicode classes need the u flag in JS
      // Go's \s is ASCII whitespace only; JS's also matches Unicode spaces.
      if (n === 's') { js += inClass ? '\\t\\n\\f\\r ' : '[\\t\\n\\f\\r ]'; i++; continue; }
      if (n === 'S') { if (inClass) exact = false; else { js += '[^\\t\\n\\f\\r ]'; i++; continue; } }
      js += c + n;
      i++;
      continue;
    }
    if (inClass) {
      if (p.startsWith('[:', i)) {                                 // POSIX class like [[:alpha:]]
        const end = p.indexOf(':]', i + 2);
        if (end < 0) return fail('unterminated [: :] class');
        const name = p.slice(i + 2, end);
        const neg = name.startsWith('^');
        const range = POSIX_CLASSES[neg ? name.slice(1) : name];
        if (!range) return fail(`unknown character class [:${name}:]`);
        if (neg) { js += 'a'; exact = false; } else js += range;
        i = end + 1;
        continue;
      }
      if (c === ']') inClass = false;
      js += c;
      continue;
    }
    if (c === '[') {
      inClass = true;
      js += c;
      if (p[i + 1] === '^') { js += '^'; i++; }
      if (p[i + 1] === ']') { js += '\\]'; i++; }                   // leading ] is a literal in Go
      continue;
    }
    if (c === '(' && p[i + 1] === '?') {
      const rest = p.slice(i + 2);
      if (/^(=|!|<=|<!)/.test(rest)) return fail('lookahead/lookbehind ((?=, (?!, (?<=, (?<!) is not supported by cloudflared');
      if (rest.startsWith('P=') || rest.startsWith('P>')) return fail('named backreferences are not supported by cloudflared');
      const pn = rest.match(/^P<(\w+)>/);
      if (pn) { js += `(?<${pn[1]}>`; i += 1 + pn[0].length; continue; }
      const fl = rest.match(/^([a-zA-Z]*)(?:-([a-zA-Z]*))?([):])/);
      if (fl && (fl[1] || fl[2] !== undefined)) {                  // inline flags (?i) / (?i:…) / (?-s)
        if (!/^[imsU]*$/.test(fl[1] + (fl[2] || ''))) return fail(`unsupported flag in (?${fl[0]}`);
        // Flags set at the very start, for the whole pattern, map to JS flags; anything else has no JS equivalent.
        const whole = js === '' && fl[3] === ')' && fl[2] === undefined && !fl[1].includes('U');
        if (whole) { for (const f of fl[1]) if (!flags.includes(f)) flags += f; } else exact = false;
        js += fl[3] === ':' ? '(?:' : '';
        i += 1 + fl[0].length;
        continue;
      }
    }
    // Go's . excludes only \n (nothing with the s flag); JS's also excludes \r, U+2028 and U+2029.
    if (c === '.') { js += flags.includes('s') ? '[^]' : '[^\\n]'; continue; }
    if (c === '{') {
      const m = p.slice(i).match(/^\{(\d+)(?:,(\d*))?\}/);
      if (m && (Number(m[1]) > 1000 || Number(m[2] || 0) > 1000)) return fail('repeat count above 1000');
    }
    js += c;
  }
  try { new RegExp(js, flags); } catch (e) { return fail(e.message.replace(/^Invalid regular expression: \/.*\/[a-z]*: /, '')); }
  return { error: null, js: exact ? js : null, flags };
}

// Error message if Go would reject the pattern, or null if it is valid.
const goRegexError = (p) => translateGoRegex(p).error;

// A JS RegExp that matches like cloudflared's Go regexp, or null if the pattern is invalid or can't be
// translated exactly. Never compile the raw path with new RegExp(): (?i) throws there, (?s) is rejected,
// and [[:alpha:]] means something else.
function goRegExp(p) {
  const t = translateGoRegex(p);
  return t.js === null ? null : new RegExp(t.js, t.flags);
}

function validateRule(r) {
  const errs = [];
  if (r.hostname && !HOST_RE.test(r.hostname)) errs.push(`Invalid hostname "${r.hostname}" (a wildcard is only allowed as the first label, e.g. *.example.com)`);
  if (!r.hostname && !r.path) errs.push('A rule needs a hostname or a path (the catch-all is configured in Settings)');
  if (r.path) { const e = goRegexError(r.path); if (e) errs.push(`Path "${r.path}" is not a valid regular expression: ${e}`); }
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

// Client certificate + CA for a TLS DOCKER_HOST, read once. ca.pem is required when verifying;
// cert.pem/key.pem are needed when the daemon requires client certificates (the usual --tlsverify setup).
let dockerTlsOpts = null;
function dockerTlsOptions() {
  if (dockerTlsOpts) return dockerTlsOpts;
  const read = (f) => { try { return readFileSync(path.join(DOCKER_CERT_PATH, f)); } catch { return undefined; } };
  const o = { ca: read('ca.pem'), cert: read('cert.pem'), key: read('key.pem'), rejectUnauthorized: DOCKER_TLS_VERIFY };
  if (DOCKER_TLS_VERIFY && !o.ca) throw new Error(`DOCKER_TLS_VERIFY is set but ${DOCKER_CERT_PATH}/ca.pem is missing (set DOCKER_CERT_PATH)`);
  if (!o.cert !== !o.key) throw new Error(`${DOCKER_CERT_PATH} has only one of cert.pem / key.pem; both are needed for a client certificate`);
  return (dockerTlsOpts = o);
}

function dockerRequest(method, p, { raw = false, timeout = 30000 } = {}) {
  return new Promise((resolve, reject) => {
    const opts = { method, path: p, timeout };
    let mod = http;
    if (DOCKER_HOST.startsWith('unix://')) {
      opts.socketPath = DOCKER_HOST.slice(7);
      opts.headers = { Host: 'docker' };
    } else {
      // No custom Host header here: Node derives the TLS server name from it, and the daemon's
      // certificate must be checked against the real host name.
      const u = new URL(DOCKER_HOST.replace(/^tcp:/, 'http:'));
      opts.hostname = u.hostname.replace(/^\[|\]$/g, '');
      opts.port = u.port || (DOCKER_TLS ? 2376 : 2375);
      if (DOCKER_TLS) {
        try { Object.assign(opts, dockerTlsOptions()); } catch (e) { return reject(e); }
        mod = https;
      }
    }
    const req = mod.request(opts, (res) => {
      const chunks = [];
      res.on('data', (c) => chunks.push(c));
      res.on('end', () => {
        const buf = Buffer.concat(chunks);
        if (res.statusCode >= 400) {
          let msg = buf.toString(), fromDocker = false;
          try { msg = JSON.parse(msg).message; fromDocker = true; } catch {}
          // A socket proxy answers 403/405 in plain text for calls outside its allowlist.
          if (!DOCKER_HOST.startsWith('unix://') && [403, 405].includes(res.statusCode) && !fromDocker) {
            msg = `the socket proxy at ${DOCKER_HOST} refused ${method} ${p.split('?')[0]} (${msg.trim()}). ` +
              `Check its allowlist matches container "${CONTAINER}" and that it allows connections from this container`;
          }
          return reject(Object.assign(new Error(`Docker: ${msg}`), { status: res.statusCode }));
        }
        if (raw) return resolve(buf);
        try { resolve(buf.length ? JSON.parse(buf.toString()) : null); } catch { resolve(buf.toString()); }
      });
    });
    req.on('timeout', () => req.destroy(new Error('Docker API timed out')));
    req.on('error', (e) => {
      const code = e.code || e.message;
      const tlsError = /CERT|TLS|SSL/.test(code);
      const hint = DOCKER_HOST.startsWith('unix://') ? 'is the socket mounted?'
        : tlsError ? `TLS handshake failed: check the certificates in ${DOCKER_CERT_PATH} and that the host in DOCKER_HOST matches the daemon's certificate`
        : code === 'ECONNRESET' && !DOCKER_TLS ? 'if the daemon uses TLS (usually port 2376), set DOCKER_TLS_VERIFY=1 and DOCKER_CERT_PATH'
        : 'is the Docker daemon / socket proxy running and reachable from this container?';
      reject(new Error(`Docker API unreachable at ${DOCKER_HOST} (${code}) — ${hint}`));
    });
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

// Cloudflare API caches. resetCfCaches() runs whenever the API token or the tunnel changes; the
// generation counter keeps a request that was already in flight with the old token/tunnel from
// writing its (now stale) result back into the cache after the reset.
let cfGen = 0;
let zoneCache = { at: 0, zones: [] };
let edgeCache = { at: 0, key: '', data: null };
function resetCfCaches() {
  cfGen++;
  zoneCache = { at: 0, zones: [] };
  edgeCache = { at: 0, key: '', data: null };
}

async function listZones() {
  if (Date.now() - zoneCache.at < 5 * 60e3) return zoneCache.zones;
  const gen = cfGen;
  const zones = [];
  for (let page = 1; page < 50; page++) {
    const j = await cf('GET', `/zones?per_page=50&page=${page}`);
    zones.push(...j.result.map((z) => ({ id: z.id, name: z.name, accountId: z.account?.id })));
    if (page >= (j.result_info?.total_pages || 1)) break;
  }
  if (gen === cfGen) zoneCache = { at: Date.now(), zones };
  return zones;
}

async function zoneFor(hostname) {
  const h = hostname.replace(/^\*\./, '');
  return (await listZones())
    .filter((z) => h === z.name || h.endsWith('.' + z.name))
    .sort((a, b) => b.name.length - a.name.length)[0];
}

async function dnsCheck(hostname, create, tunnel = state.tunnel) {
  const target = `${tunnel.tunnelId}.cfargotunnel.com`;
  try {
    const zone = await zoneFor(hostname);
    if (!zone) return { hostname, status: 'nozone', detail: 'No zone matching this hostname is visible to the API token. Add the domain to Cloudflare or grant the token access to it.' };
    // A CNAME to <id>.cfargotunnel.com only works inside the tunnel's own account (else error 1014).
    if (zone.accountId && zone.accountId !== tunnel.accountTag) {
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

// Whether Cloudflare holds the tunnel's configuration. config_src replaces the deprecated remote_config.
const isRemotelyManaged = (t) => (t?.config_src ? t.config_src === 'cloudflare' : !!t?.remote_config);

// A remotely-managed tunnel in Local mode silently ignores config.yml: cloudflared starts its config at
// version -1 and replaces the local ingress wholesale with any configuration the edge sends (version >= 0).
// That happens after a Remote-mode apply too, since pushing a configuration makes the tunnel remotely managed.
function localModeConflict(mode, remotelyManaged) {
  if (mode !== 'local' || !remotelyManaged) return null;
  return 'This tunnel is remotely managed: Cloudflare holds a configuration for it (from the dashboard or an earlier ' +
    'Remote-mode apply), and cloudflared uses that instead of the services in config.yml. Changes made in Local mode ' +
    'have no effect. Switch to Remote mode, or use a new tunnel created with "cloudflared tunnel create".';
}

const dnsHostnames = () =>[...new Set(state.rules.filter((r) => r.enabled && r.hostname).map((r) => r.hostname))];

// --------------------------------------------------------------- apply ----

// cloudflared (the hardened image runs as CLOUDFLARED_UID, not root) must be able to read the files,
// but credentials.json holds the tunnel secret and must never end up world-readable:
//   we are root          → chown to cloudflared's uid:gid, mode 0600
//   we are cloudflared's uid → mode 0600
//   another user         → group-share via CLOUDFLARED_GID, mode 0640
// If none of that works, fail the apply with an explanation instead of falling back to 0644.
async function setAccess(file, secret) {
  const uid = process.getuid?.();
  if (!secret) {
    if (uid === 0) await fs.chown(file, CF_UID, CF_GID).catch(() => {});
    return fs.chmod(file, 0o644);
  }
  try {
    if (uid === undefined || uid === CF_UID) return await fs.chmod(file, 0o600);
    if (uid === 0) { await fs.chown(file, CF_UID, CF_GID); return await fs.chmod(file, 0o600); }
    await fs.chown(file, uid, CF_GID);   // only works if this process is in group CF_GID
    return await fs.chmod(file, 0o640);
  } catch (e) {
    const fix = uid === 0
      ? `Changing its owner failed even as root; the mounted directory may not support ownership changes (some network or Docker Desktop mounts). Use a local directory, or`
      : `Run cloudflared-ui as root or as uid ${CF_UID}, add it to group ${CF_GID}, or`;
    throw new Error(`Can't make ${path.basename(file).replace(/\.tmp$/, '')} readable by cloudflared (uid ${CF_UID}, gid ${CF_GID}) without making it ` +
      `world-readable (${e.code || e.message}). ${fix} set CLOUDFLARED_UID/CLOUDFLARED_GID to match the cloudflared container.`);
  }
}

async function writeIfChanged(name, content, { secret = false } = {}) {
  const p = path.join(CF_DIR, name);
  const current = existsSync(p) ? await fs.readFile(p, 'utf8') : null;
  if (content === null) {
    if (current !== null) { await fs.unlink(p); return true; }
    return false;
  }
  if (current === content) {
    // Repair a secret left world-readable (e.g. by an older version) even when the content is unchanged.
    if (secret && (await fs.stat(p)).mode & 0o007) await setAccess(p, true);
    return false;
  }
  const tmp = p + '.tmp';
  try {
    await fs.writeFile(tmp, content, { mode: 0o600 });   // start private; setAccess widens as needed
    await setAccess(tmp, secret);
    await fs.rename(tmp, p);
  } catch (e) {
    await fs.unlink(tmp).catch(() => {});
    throw e;
  }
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

    // Snapshot before the first await: edits made while this apply runs must neither leak
    // into it halfway nor be recorded as applied — they stay pending for the next apply.
    const desired = buildDesired();
    const snapshot = appliedSnapshot(desired);
    const tunnel = { ...state.tunnel };
    const hostnames = state.settings.autoDns && state.settings.cfApiToken ? dnsHostnames() : [];

    await fs.mkdir(CF_DIR, { recursive: true });
    const credChanged = await writeIfChanged('credentials.json', desired.credentials, { secret: true });
    const cfgChanged = await writeIfChanged('config.yml', desired.configYml);
    step(true, cfgChanged || credChanged
      ? `Wrote ${[cfgChanged && 'config.yml', credChanged && 'credentials.json'].filter(Boolean).join(' and ')}`
      : 'Local files already up to date');
    if (cfgChanged || credChanged) { state.restartPending = true; await saveState(); }

    // Local mode on a remotely-managed tunnel: the files are written, but cloudflared won't use their ingress.
    // Only knowable with an API token; a failed lookup just skips the check.
    if (!desired.remote && state.settings.cfApiToken) {
      const edge = await edgeInfo().catch(() => null);
      const conflict = localModeConflict('local', edge?.remoteConfig);
      if (conflict) step(false, conflict);
    }

    if (desired.remote) {
      await cf('PUT', `/accounts/${tunnel.accountTag}/cfd_tunnel/${tunnel.tunnelId}/configurations`, { config: desired.remote });
      step(true, 'Pushed ingress to Cloudflare (applied live, no restart needed)');
    }

    for (const h of hostnames) {
      const r = await dnsCheck(h, true, tunnel);
      step(['ok', 'created'].includes(r.status), `DNS ${h}: ${r.detail}`);
    }

    if (state.restartPending) {
      try {
        await restartContainer();
        state.restartPending = false;
        step(true, `Restarted container "${CONTAINER}"`);
      } catch (e) {
        step(false, `Could not restart "${CONTAINER}": ${e.message} — apply again or restart it manually`);
      }
    }

    state.lastApplied = { at: new Date().toISOString(), hash: desired.hash, snapshot };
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
// Secure cookie flag when the browser is on HTTPS: TLS here, or a TLS-terminating proxy in front
// (cloudflared, Traefik, nginx…) saying so in X-Forwarded-Proto. Trusting that header unchecked is
// fine here: a forged "https" only adds Secure, and a browser on plain HTTP then just drops the cookie.
function cookieAttrs(req) {
  const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  const secure = req.socket.encrypted || proto === 'https';
  return `HttpOnly; SameSite=Strict; Path=/${secure ? '; Secure' : ''}`;
}

function safeEqual(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

// ------------------------------------------------------------ http api ----

const mask = (s) => (s ? s.slice(0, 4) + '…' + s.slice(-4) : '');

// ------------------------------------------------------ change summary ----

// What an apply put in place, to describe later edits ("2 services changed · loglevel info → debug").
// No secrets: the tunnel is reduced to its ID plus a hash of the token.
function appliedSnapshot(desired) {
  const { cfApiToken, ...settings } = state.settings;
  return {
    rules: structuredClone(state.rules),
    settings: structuredClone(settings),
    tunnelId: state.tunnel?.tunnelId || null,
    tokenHash: state.tunnel ? crypto.createHash('sha256').update(tokenOf(state.tunnel)).digest('hex') : null,
    remoteYaml: desired.remote ? YAML.stringify(desired.remote) : null,
  };
}

const ruleName = (r) => (r.hostname || '*') + (r.path ? ` ${r.path}` : '');
const SETTING_LABELS = { mode: 'mode', loglevel: 'log level', protocol: 'protocol', catchAll: 'catch-all', warpRouting: 'WARP routing' };

// Human-readable list of what changed since the last apply. Empty when unknown (never applied, or
// applied by a version that didn't keep a snapshot) — the UI then shows its generic text.
function changeSummary() {
  const snap = state.lastApplied?.snapshot;
  if (!snap) return [];
  const out = [];
  const tokenHash = state.tunnel ? crypto.createHash('sha256').update(tokenOf(state.tunnel)).digest('hex') : null;
  if ((state.tunnel?.tunnelId || null) !== snap.tunnelId) out.push(state.tunnel ? 'tunnel changed' : 'tunnel removed');
  else if (tokenHash !== snap.tokenHash) out.push('tunnel token replaced');

  const before = new Map(snap.rules.map((r) => [r.id, r]));
  const now = new Map(state.rules.map((r) => [r.id, r]));
  const sig = (r) => JSON.stringify([r.hostname, r.path, r.service, r.originRequest]);
  for (const r of state.rules) {
    const b = before.get(r.id);
    if (!b) out.push(`added ${ruleName(r)}`);
    else if (sig(b) !== sig(r)) out.push(`changed ${ruleName(r)}`);
    else if (b.enabled !== r.enabled) out.push(`${r.enabled ? 'enabled' : 'disabled'} ${ruleName(r)}`);
  }
  for (const b of snap.rules) if (!now.has(b.id)) out.push(`removed ${ruleName(b)}`);
  const kept = (list, other) => list.filter((r) => other.has(r.id)).map((r) => r.id).join();
  if (kept(snap.rules, now) !== kept(state.rules, before)) out.push('services reordered');

  for (const [k, label] of Object.entries(SETTING_LABELS)) {
    const a = snap.settings[k], b = state.settings[k];
    if (a !== b) out.push(typeof b === 'boolean' ? `${label} ${b ? 'on' : 'off'}` : `${label} ${a} → ${b}`);
  }
  if (JSON.stringify(snap.settings.originRequest || {}) !== JSON.stringify(state.settings.originRequest || {})) out.push('default origin settings changed');
  return out;
}

// Line diff (longest common subsequence) for the config preview. Configs are small: a few hundred lines at most.
function lineDiff(oldText, newText) {
  const a = oldText == null ? [] : oldText.split('\n'), b = newText.split('\n');   // no file yet: every line is new
  const n = a.length, m = b.length;
  if (n * m > 4e6) return null;                       // absurdly large: skip rather than burn CPU
  const L = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) L[i][j] = a[i] === b[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
  const out = [];
  let i = 0, j = 0;
  while (i < n || j < m) {
    if (i < n && j < m && a[i] === b[j]) { out.push([' ', a[i]]); i++; j++; }
    else if (i < n && (j >= m || L[i + 1][j] >= L[i][j + 1])) out.push(['-', a[i++]]);   // removals first, like diff -u
    else out.push(['+', b[j++]]);
  }
  return out;
}

function publicState() {
  const s = state.settings;
  return {
    tunnel: state.tunnel ? { tunnelId: state.tunnel.tunnelId, accountTag: state.tunnel.accountTag, tokenPreview: mask(tokenOf(state.tunnel)) } : null,
    settings: { ...s, cfApiToken: undefined, hasApiToken: !!s.cfApiToken, apiTokenPreview: mask(s.cfApiToken) },
    rules: state.rules,
    pending: !state.lastApplied || state.lastApplied.hash !== desiredHash() || !!state.restartPending,
    restartPending: !!state.restartPending,
    lastApplied: state.lastApplied ? { at: state.lastApplied.at } : null,
    changes: changeSummary(),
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

// Login throttling per client IP (the socket address; X-Forwarded-For is spoofable, so behind a
// reverse proxy all clients share one counter). After LOGIN_FREE_FAILS failures in a row the IP
// is locked out for 1s, 2s, 4s … up to 15 min per further failure. Check, compare and count all
// run synchronously (no await), so parallel requests can't slip past the lockout.
const LOGIN_FREE_FAILS = 5;
const LOGIN_MAX_LOCK = 15 * 60e3;
const LOGIN_FORGET_AFTER = 60 * 60e3;   // a quiet hour resets the counter
const loginFails = new Map();           // ip -> { n, last, until }

route('POST', '/api/login', (req, res, { body }) => {
  if (!UI_PASSWORD) return { ok: true };
  const ip = req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  let f = loginFails.get(ip);
  if (f && now - f.last > LOGIN_FORGET_AFTER) { loginFails.delete(ip); f = null; }
  if (f?.until > now) {
    const secs = Math.ceil((f.until - now) / 1000);
    res.setHeader('Retry-After', String(secs));
    throw Object.assign(new Error(`Too many failed attempts. Try again in ${secs} s.`), { status: 429 });
  }
  if (!safeEqual(body.password || '', UI_PASSWORD)) {
    f ??= { n: 0 };
    f.n++;
    f.last = now;
    if (f.n >= LOGIN_FREE_FAILS) f.until = now + Math.min(1000 * 2 ** (f.n - LOGIN_FREE_FAILS), LOGIN_MAX_LOCK);
    loginFails.set(ip, f);
    if (loginFails.size > 10000) {      // bound memory: drop entries that are quiet and unlocked
      for (const [k, v] of loginFails) if (now - v.last > LOGIN_FORGET_AFTER || !(v.until > now)) loginFails.delete(k);
    }
    if (f.n >= LOGIN_FREE_FAILS) console.warn(`Failed login from ${ip} (${f.n} in a row), locked for ${Math.round((f.until - now) / 1000)} s`);
    throw Object.assign(new Error('Wrong password'), { status: 401 });
  }
  loginFails.delete(ip);
  const sid = crypto.randomBytes(32).toString('hex');
  for (const [k, exp] of sessions) if (exp < now) sessions.delete(k); // drop expired sessions
  sessions.set(sid, now + SESSION_TTL);
  res.setHeader('Set-Cookie', `cfui_sid=${sid}; ${cookieAttrs(req)}; Max-Age=${SESSION_TTL / 1000}`);
  return { ok: true };
}, { open: true });

route('POST', '/api/logout', (req, res) => {
  const sid = getSid(req);
  if (sid) sessions.delete(sid);
  res.setHeader('Set-Cookie', `cfui_sid=; ${cookieAttrs(req)}; Max-Age=0`);
  return { ok: true };
}, { open: true });

route('GET', '/api/state', () => publicState());

route('GET', '/api/preview', async () => {
  const configYml = buildConfigYml();
  const remote = state.settings.mode === 'remote' ? YAML.stringify(buildRemoteConfig()) : null;
  const onDisk = await fs.readFile(path.join(CF_DIR, 'config.yml'), 'utf8').catch(() => null);
  const lastRemote = state.lastApplied?.snapshot?.remoteYaml ?? null;
  return {
    configYml,
    remote,
    // config.yml: compared with the file cloudflared actually reads. Remote: with what the last apply pushed.
    configDiff: onDisk === configYml ? [] : lineDiff(onDisk, configYml),
    configOnDisk: onDisk !== null,
    remoteDiff: remote && lastRemote !== remote ? lineDiff(lastRemote, remote) : [],
  };
});

route('PUT', '/api/tunnel', async (req, res, { body }) => {
  state.tunnel = parseTunnelInput(body.token);
  resetCfCaches();
  await saveState();
  return publicState();
});

route('GET', '/api/tunnel/token', () => ({ token: state.tunnel ? tokenOf(state.tunnel) : null }));

route('DELETE', '/api/tunnel', async () => { state.tunnel = null; resetCfCaches(); await saveState(); return publicState(); });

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
  if (typeof body.cfApiToken === 'string') { s.cfApiToken = body.cfApiToken.trim(); resetCfCaches(); }
  // Merge: the form only shows some fields; keep the others (e.g. imported from config.yml).
  // Fields it does send as ''/false are cleared by cleanOrigin.
  if (body.originRequest) s.originRequest = cleanOrigin({ ...s.originRequest, ...body.originRequest });
  await saveState();
  return publicState();
});

route('POST', '/api/cf/verify', async () => {
  const j = await cf('GET', '/user/tokens/verify');
  const out = { status: j.result.status };
  if (state.tunnel) {
    try {
      const t = await cf('GET', `/accounts/${state.tunnel.accountTag}/cfd_tunnel/${state.tunnel.tunnelId}`);
      out.tunnel = { name: t.result.name, remoteConfig: isRemotelyManaged(t.result), status: t.result.status };
      out.modeConflict = localModeConflict(state.settings.mode, out.tunnel.remoteConfig);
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
  // Wrong types used to crash (hostname: 5 → .trim is not a function → 500) or slip through
  // (enabled: "false" is truthy, so the rule stayed on).
  const typeErrs = ['hostname', 'path', 'service', 'note'].filter((k) => body[k] !== undefined && typeof body[k] !== 'string').map((k) => `${k} must be a string`);
  if (body.enabled !== undefined && typeof body.enabled !== 'boolean') typeErrs.push('enabled must be true or false');
  if (body.originRequest != null && (typeof body.originRequest !== 'object' || Array.isArray(body.originRequest))) typeErrs.push('originRequest must be an object');
  if (typeErrs.length) throw Object.assign(new Error(typeErrs.join('\n')), { status: 400 });
  const r = newRule({ ...base, ...body, originRequest: body.originRequest ?? base.originRequest });
  r.id = base.id || r.id;
  const errs = validateRule(r);
  if (errs.length) throw Object.assign(new Error(errs.join('\n')), { status: 400 });
  return r;
}

route('POST', '/api/rules', async (req, res, { body }) => {
  const r = ruleFromBody(body);
  // Undo of a delete sends the old id back: keep it, so health/DNS state and the change summary line up.
  if (typeof body.id === 'string' && /^[0-9a-f-]{36}$/i.test(body.id) && !state.rules.some((x) => x.id === body.id)) r.id = body.id;
  // index: where to insert (Duplicate puts the copy after the original, Undo restores the old position).
  // Clamped: splice() counts a negative index from the end, and an undo after other deletes may be past it.
  if (Number.isInteger(body.index)) state.rules.splice(Math.min(Math.max(body.index, 0), state.rules.length), 0, r);
  else state.rules.push(r);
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

// The rules in the order given by ids, which must name every rule exactly once. Checking only the
// length let [A, A] through for rules [A, B]: B was dropped and A stored twice under one id.
function reorderRules(rules, ids) {
  const byId = new Map(rules.map((r) => [r.id, r]));
  const ok = Array.isArray(ids) && ids.length === rules.length && new Set(ids).size === ids.length && ids.every((id) => byId.has(id));
  if (!ok) throw Object.assign(new Error('Reorder list must name every rule exactly once'), { status: 400 });
  return ids.map((id) => byId.get(id));
}

route('POST', '/api/rules/reorder', async (req, res, { body }) => {
  state.rules = reorderRules(state.rules, body.ids);
  await saveState();
  return publicState();
});

route('POST', '/api/apply', async () => apply());

route('POST', '/api/restart', async () => {
  await restartContainer();
  if (state.restartPending) { state.restartPending = false; await saveState(); }
  return { ok: true };
});

// Tunnel name + connected Cloudflare data centers (needs an API token), cached briefly.
async function edgeInfo() {
  if (!state.settings.cfApiToken || !state.tunnel) return null;
  const key = state.tunnel.tunnelId;
  if (edgeCache.key === key && Date.now() - edgeCache.at < 30000) return edgeCache.data;
  const gen = cfGen;
  const t = (await cf('GET', `/accounts/${state.tunnel.accountTag}/cfd_tunnel/${state.tunnel.tunnelId}`)).result;
  const data = {
    name: t.name, status: t.status, remoteConfig: isRemotelyManaged(t),
    colos: [...new Set((t.connections || []).map((c) => c.colo_name))],
  };
  if (gen === cfGen) edgeCache = { at: Date.now(), key, data };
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
      .catch((e) => {
        out.containerError = e.status === 404 ? `Docker has no container named "${CONTAINER}" (set CLOUDFLARED_CONTAINER if it has another name).` : e.message;
        // not_found: Docker answered 404 · refused: Docker or the socket proxy answered with another error
        // · unreachable: no answer at all (not running, wrong DOCKER_HOST, network, TLS, timeout)
        out.containerErrorKind = e.status === 404 ? 'not_found' : e.status ? 'refused' : 'unreachable';
      }),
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

function probeHttp(urlStr, { insecure = false, hostHeader, servername, ca } = {}) {
  return new Promise((resolve) => {
    const u = new URL(urlStr);
    const mod = u.protocol === 'https:' ? https : http;
    const t0 = performance.now();
    const ms = () => Math.round(performance.now() - t0);
    const headers = { 'User-Agent': 'cloudflared-ui-healthcheck', Accept: '*/*' };
    if (hostHeader) headers.Host = hostHeader;
    const req = mod.request(u, {
      method: 'GET', timeout: PROBE_TIMEOUT, headers, rejectUnauthorized: !insecure,
      // servername '' = no SNI (IP origins). Left undefined, Node derives it from the Host header.
      ...(servername !== undefined ? { servername } : {}),
      ...(ca ? { ca } : {}),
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
  ERR_TLS_CERT_ALTNAME_INVALID: 'Certificate name mismatch', CERT_NOT_YET_VALID: 'Certificate not yet valid',
  SELF_SIGNED_CERT_IN_CHAIN: 'Self-signed certificate in chain', UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'Certificate issuer not trusted',
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: 'Certificate issuer not trusted', UNABLE_TO_GET_ISSUER_CERT: 'Certificate issuer not trusted',
  CERT_UNTRUSTED: 'Certificate not trusted', CERT_REVOKED: 'Certificate revoked',
};
const errText = (e) => ERR_TEXT[e] || e;

// Certificate verification failures: the origin answers, but cloudflared (which verifies unless
// noTLSVerify is set) refuses it, so visitors get a 502.
const TLS_CERT_ERRORS = new Set([
  'CERT_HAS_EXPIRED', 'CERT_NOT_YET_VALID', 'DEPTH_ZERO_SELF_SIGNED_CERT', 'SELF_SIGNED_CERT_IN_CHAIN',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE', 'UNABLE_TO_GET_ISSUER_CERT_LOCALLY', 'UNABLE_TO_GET_ISSUER_CERT',
  'ERR_TLS_CERT_ALTNAME_INVALID', 'CERT_UNTRUSTED', 'CERT_REVOKED', 'CERT_SIGNATURE_FAILURE', 'CERT_CHAIN_TOO_LONG',
]);

// TLS settings that make the probe verify the origin the way cloudflared does: against the public CAs
// plus caPool, using originServerName (else the service URL's host) as the name. caPool is a path inside
// the cloudflared container; it can be read here only if it lies in the shared config directory.
async function originTls(u, or) {
  if (or.noTLSVerify) return { insecure: true };
  const host = u.hostname.replace(/^\[|\]$/g, '');
  const servername = or.originServerName || (net.isIP(host) ? '' : host);
  if (!or.caPool) return { servername };
  const rel = path.posix.relative(CF_DIR_REMOTE, or.caPool);
  const local = rel && !rel.startsWith('..') && !path.posix.isAbsolute(rel) ? path.join(CF_DIR, rel) : null;
  const pem = local && await fs.readFile(local, 'utf8').catch(() => null);
  if (!pem) return { insecure: true, servername, unchecked: `certificate not checked: the CA pool ${or.caPool} isn't readable from the UI container` };
  return { servername, ca: [...tls.rootCertificates, pem] };
}

// Health of the origin, probed from this container (same Docker network as cloudflared in the default compose).
async function checkOrigin(r) {
  const svc = r.service;
  if (/^(http_status:|hello_world|bastion|socks5)/.test(svc)) return { state: 'na', detail: 'Built-in service' };
  if (/^unix/.test(svc)) return { state: 'na', detail: 'Unix sockets can only be checked from inside cloudflared' };
  const u = new URL(svc);
  const or = { ...state.settings.originRequest, ...r.originRequest };
  const note = /^(localhost|127\.|\[?::1)/.test(u.hostname) ? ' (localhost is checked from the UI container, not cloudflared)' : '';
  if (u.protocol === 'http:' || u.protocol === 'https:') {
    const t = u.protocol === 'https:' ? await originTls(u, or) : {};
    const res = await probeHttp(svc, { insecure: t.insecure, hostHeader: or.httpHostHeader, servername: t.servername, ca: t.ca });
    if (TLS_CERT_ERRORS.has(res.error)) {
      return { state: 'degraded', ms: res.ms, detail: `${errText(res.error)}: cloudflared will refuse this origin (visitors get a 502). ` +
        `Fix the certificate, set a CA pool or origin server name, or turn on "No TLS verify" for this service.${note}` };
    }
    if (res.error) return { state: 'down', detail: errText(res.error) + note, ms: res.ms };
    const extra = t.unchecked ? ` (${t.unchecked})` : '';
    return { state: res.code >= 500 ? 'degraded' : 'up', code: res.code, ms: res.ms, detail: `HTTP ${res.code}${extra}${note}` };
  }
  const port = Number(u.port) || DEFAULT_PORTS[u.protocol];
  if (!port) return { state: 'na', detail: 'No port to check' };
  const res = await probeTcp(u.hostname.replace(/^\[|\]$/g, ''), port);
  return res.open
    ? { state: 'up', ms: res.ms, detail: `Port ${port} open${note}` }
    : { state: 'down', ms: res.ms, detail: errText(res.error) + note };
}

// End-to-end: the public hostname through Cloudflare's edge and the tunnel.
// Path regex → a concrete URL path that it matches, or null. Handles the common shapes
// (^/api, /api/.*, ^/static/, \.php$-free literals); anything fancier is not guessed.
function samplePath(rx) {
  if (!rx) return '/';
  const lit = rx.replace(/^(\(\?[ims]+\))+/, '').replace(/^\^/, '').replace(/(\.\*)?\$?$/, '').replace(/\\([./-])/g, '$1');
  if (!/^\/[\w./~-]*$/.test(lit)) return null;
  return goRegExp(rx)?.test(lit) ? lit : null;
}

const hostMatches = (pattern, host) => !pattern || pattern === host || (pattern.startsWith('*.') && host.endsWith(pattern.slice(1)));

// The rule cloudflared would actually pick for host+path (first match wins): { rule }, or {} if none.
// If a rule whose path can't be evaluated here comes first, the answer isn't known: { rule, unsure: true }.
function firstMatchingRule(host, p) {
  for (const x of state.rules) {
    if (!x.enabled || !hostMatches(x.hostname, host)) continue;
    if (!x.path) return { rule: x };
    const re = goRegExp(x.path);
    if (!re) return { rule: x, unsure: true };
    if (re.test(p)) return { rule: x };
  }
  return {};
}

async function checkPublic(r) {
  if (!r.hostname) return { state: 'na', detail: 'No hostname' };
  if (r.hostname.startsWith('*.')) return { state: 'na', detail: 'Wildcard hostname' };
  if (!/^(https?:|unix|http_status:|hello_world)/.test(r.service)) return { state: 'na', detail: 'Non-HTTP service (needs cloudflared access on the client)' };
  const p = samplePath(r.path);
  if (p === null) return { state: 'na', detail: `Can't derive a URL from path regex "${r.path}" to check` };
  const { rule: winner, unsure } = firstMatchingRule(r.hostname, p);
  if (winner && winner.id !== r.id) {
    const name = `${winner.hostname || '*'}${winner.path ? ' ' + winner.path : ''}`;
    return { state: 'na', detail: unsure
      ? `Can't tell whether the earlier rule ${name} handles https://${r.hostname}${p}: its path regex has no exact JavaScript equivalent to test it with`
      : `https://${r.hostname}${p} is handled by an earlier rule (${name} → ${winner.service}); move this rule up?` };
  }
  const res = await probeHttp(`https://${r.hostname}${p}`);
  if (res.error) return { state: 'down', detail: errText(res.error), ms: res.ms };
  const c = res.code;
  // 502/503/504/530 from Cloudflare = tunnel or origin unreachable (error 1033 etc.)
  let st = 'up', detail = `HTTP ${c}`;
  const fixed = r.service.match(/^http_status:(\d+)/);
  if (fixed && c === Number(fixed[1])) detail += ' (the configured status, reachable)';
  else if ([502, 503, 504, 530].includes(c) && res.cfRay) { st = 'down'; detail = `HTTP ${c}: Cloudflare can't reach the origin through the tunnel`; }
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

const healthCache = new Map(); // rule id -> { at, sig, result }; only enabled rules are kept

// Cache key for a rule's health result: everything the result depends on. Besides the rule itself that is
// the default origin settings (merged into the origin probe) and, for "handled by an earlier rule", which
// rules are enabled, in what order, with what host and path. Keying on rule ids alone kept that verdict
// for up to 20 s after an earlier rule was disabled or edited.
function healthSig(r) {
  return JSON.stringify([
    r.hostname, r.path, r.service, r.originRequest, state.settings.originRequest,
    state.rules.filter((x) => x.enabled).map((x) => [x.id, x.hostname, x.path]),
  ]);
}
route('GET', '/api/health', async (req, res, { query }) => {
  const force = query.get('force') === '1';
  const rules = state.rules.filter((r) => r.enabled);
  const results = await Promise.all(rules.map(async (r) => {
    const sig = healthSig(r);
    const c = healthCache.get(r.id);
    if (!force && c && c.sig === sig && Date.now() - c.at < 20000) return c.result;
    const [origin, pub] = await Promise.all([checkOrigin(r).catch((e) => ({ state: 'down', detail: e.message })), checkPublic(r)]);
    const result = { id: r.id, origin, public: pub, state: overallState(origin, pub), checkedAt: new Date().toISOString() };
    healthCache.set(r.id, { at: Date.now(), sig, result });
    return result;
  }));
  const live = new Set(rules.map((r) => r.id));
  for (const id of healthCache.keys()) if (!live.has(id)) healthCache.delete(id);
  return { results };
});

route('GET', '/api/logs', async (req, res, { query }) => {
  const tail = Math.min(Math.max(parseInt(query.get('tail') || '300', 10) || 300, 10), 5000);
  // since: the RFC3339Nano timestamp of the newest line the browser has. Docker wants "<unix secs>.<nanos>";
  // converted by hand because a JS Date would drop the nanoseconds.
  let since = '';
  if (query.get('since')) {
    const m = query.get('since').match(/^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?Z$/);
    const secs = m && Date.parse(m[1] + 'Z') / 1000;
    if (!Number.isFinite(secs)) throw Object.assign(new Error('Invalid since timestamp'), { status: 400 });
    since = `&since=${secs}.${(m[2] || '').padEnd(9, '0')}`;
  }
  const buf = await dockerRequest('GET', `/containers/${encodeURIComponent(CONTAINER)}/logs?stdout=1&stderr=1&timestamps=1&tail=${tail}${since}`, { raw: true });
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

const MAX_BODY = 1e6;

// Too large: answer 413 at once, but keep draining (and discarding) the rest of the upload. Throwing out of
// a `for await` over req used to tear the request stream down mid-upload while the connection stayed
// keep-alive, so the client's next request on that connection hung until the 5 s keep-alive timeout reset
// it. The 413 also carries Connection: close (see tooLarge in handle) so that connection is never reused.
function readBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0, tooLarge = false;
    req.on('data', (c) => {
      if (tooLarge) return;
      size += c.length;
      if (size > MAX_BODY) {
        tooLarge = true;
        chunks.length = 0;
        return reject(Object.assign(new Error('Body too large'), { status: 413, closeConnection: true }));
      }
      chunks.push(c);
    });
    req.on('error', reject);
    req.on('end', () => {
      if (tooLarge) return;
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString())); }
      catch { reject(Object.assign(new Error('Invalid JSON'), { status: 400 })); }
    });
  });
}

const server = http.createServer((req, res) => {
  // An exception escaping this async handler would be an unhandled rejection, which exits Node:
  // one malformed request (e.g. `GET http://[`) used to take the whole server down.
  handle(req, res).catch((e) => {
    console.error(e);
    if (!res.headersSent) send(res, 500, { error: 'Internal error' }); else res.destroy();
  });
});

// DNS-rebinding guard. A rebinding attack makes the victim's browser send the attacker's domain in
// the Host header, so checking Host blocks it. Enforced when UI_ALLOWED_HOSTS is set, and by default
// when there is no password (then only IPs and localhost are accepted). With a password and no list,
// a rebound page has no session cookie anyway, so the check is skipped to keep existing setups working.
const HOST_CHECK = UI_ALLOWED_HOSTS.includes('*') ? false : UI_ALLOWED_HOSTS.length > 0 || !UI_PASSWORD;

function hostAllowed(hostHeader) {
  if (!HOST_CHECK || hostHeader === undefined) return true;   // no Host header: not a browser
  const h = hostHeader.toLowerCase().replace(/:\d+$/, '').replace(/^\[(.*)\]$/, '$1');
  if (net.isIP(h) || h === 'localhost' || h.endsWith('.localhost')) return true;
  return UI_ALLOWED_HOSTS.some((a) => a === h || (a.startsWith('*.') && h.endsWith(a.slice(1))));
}

const isJsonContentType = (ct) => String(ct || '').split(';')[0].trim().toLowerCase() === 'application/json';

async function handle(req, res) {
  if (!hostAllowed(req.headers.host)) {
    res.writeHead(403, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end(`Host "${req.headers.host}" is not allowed. Add it to UI_ALLOWED_HOSTS (comma-separated), ` +
      `or set UI_PASSWORD. This protects the UI against DNS rebinding.\n`);
  }
  let url;
  try { url = new URL(req.url, 'http://x'); } catch { res.writeHead(400); return res.end('Bad request'); }
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');

  if (url.pathname.startsWith('/api/')) {
    const r = routes.find((x) => x.method === req.method && x.re.test(url.pathname));
    if (!r) return send(res, 404, { error: 'Not found' });
    if (!r.open && !isAuthed(req)) return send(res, 401, { error: 'Not logged in' });
    // CSRF guard: state-changing requests must be JSON (not sendable cross-site without CORS).
    // Compare the media type itself: "text/plain; x=application/json" is still text/plain to the
    // browser, which sends it cross-site without a preflight.
    if (req.method !== 'GET' && !isJsonContentType(req.headers['content-type'])) {
      return send(res, 415, { error: 'Content-Type must be application/json' });
    }
    try {
      const m = url.pathname.match(r.re);
      const params = Object.fromEntries(r.keys.map((k, i) => {
        try { return [k, decodeURIComponent(m[i + 1])]; }
        catch { throw Object.assign(new Error('Malformed URL'), { status: 400 }); }
      }));
      const body = req.method === 'GET' ? {} : await readBody(req);
      send(res, 200, await r.handler(req, res, { body, params, query: url.searchParams }));
    } catch (e) {
      if (!e.status || e.status >= 500) console.error(e);
      if (e.closeConnection) res.setHeader('Connection', 'close');   // tooLarge: the rest of the upload is unread
      send(res, e.status || 500, { error: e.message, details: e.details, steps: e.steps });
    }
    return;
  }

  // static files
  const rel = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
  const file = path.normalize(path.join(PUBLIC_DIR, rel));
  // Compare with the separator: a bare prefix check would also accept a sibling like public-old/.
  if (!file.startsWith(PUBLIC_DIR + path.sep) || !existsSync(file) || !(await fs.stat(file)).isFile()) {
    res.writeHead(404); return res.end('Not found');
  }
  res.writeHead(200, { 'Content-Type': MIME[path.extname(file)] || 'application/octet-stream', 'Cache-Control': 'no-cache' });
  createReadStream(file).on('error', () => res.destroy()).pipe(res);
}

// --------------------------------------------------------------- main ----

// Start only when run as `node server.js`; tests import this module for its pure functions.
const isMain = !!process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  await loadState();
  server.listen(PORT, () => {
    console.log(`cloudflared-ui listening on :${PORT}`);
    console.log(`  managing container "${CONTAINER}", writing to ${CF_DIR}`);
    if (!UI_PASSWORD) console.warn('  WARNING: UI_PASSWORD is not set — the UI is open to anyone who can reach it.');
    console.log(HOST_CHECK
      ? `  Accepting requests for: IP addresses, localhost${UI_ALLOWED_HOSTS.length ? ', ' + UI_ALLOWED_HOSTS.join(', ') : ''} (UI_ALLOWED_HOSTS)`
      : '  Host header check: off' + (UI_ALLOWED_HOSTS.includes('*') ? ' (UI_ALLOWED_HOSTS=*)' : ' (password set; set UI_ALLOWED_HOSTS to enable)'));
  });

  // Node as PID 1 in a container gets no default SIGTERM handling, so `docker stop` used to wait 10 s
  // and then SIGKILL — possibly mid-write. Shut down cleanly instead: stop accepting connections,
  // let pending state saves reach disk, then exit. (An interrupted apply is safe: restartPending is
  // persisted and the next apply finishes the job.)
  let shuttingDown = false;
  for (const sig of ['SIGTERM', 'SIGINT']) {
    process.on(sig, async () => {
      if (shuttingDown) return;
      shuttingDown = true;
      console.log(`${sig} received, shutting down`);
      setTimeout(() => { console.warn('Shutdown timed out, exiting'); process.exit(1); }, 5000).unref();
      server.close();
      server.closeIdleConnections();          // keep-alive sockets would otherwise hold close() open
      await saveQueue.catch(() => {});
      process.exit(0);
    });
  }
}

export {
  parseTunnelInput, tokenOf, cleanOrigin, fromCfOrigin, toCfOrigin, parseDuration, goRegexError,
  buildIngress, buildConfigYml, buildRemoteConfig, buildCredentials, validateRule, validateAll,
  samplePath, demuxLogs, DEFAULT_SETTINGS, changeSummary, lineDiff, isJsonContentType, reorderRules,
  isRemotelyManaged, localModeConflict, checkOrigin, healthSig,
  translateGoRegex, goRegExp, firstMatchingRule, unsupportedImportKeys, stateFileProblem, ruleFromBody,
  loadState, server,
};
// Test hook: the build/validate functions read the module-level `state`.
export const _setStateForTests = (s) => { state = s; };
