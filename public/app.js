'use strict';

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

let S = null;          // server state
let dns = {};          // hostname -> dns status
let dnsError = null;   // message if the last DNS check request failed (badges would otherwise say "Checking" forever)
let editingId = null;
let logTimer = null;
let statusTimer = null;

// ---------------------------------------------------------------- api ----

async function api(method, url, body) {
  const res = await fetch(url, {
    method,
    headers: body !== undefined || method !== 'GET' ? { 'Content-Type': 'application/json' } : {},
    body: body !== undefined ? JSON.stringify(body) : method !== 'GET' ? '{}' : undefined,
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && url !== '/api/login') { showLogin(); throw new Error('Not logged in'); }
  if (!res.ok) throw Object.assign(new Error(data.error || res.statusText), data);
  return data;
}

// action: optional { label, run } shown as a button in the toast (e.g. Undo); such toasts stay longer.
function toast(msg, err = false, action = null) {
  const t = document.createElement('div');
  t.className = 'toast' + (err ? ' err' : '');
  const text = document.createElement('span');
  text.textContent = msg;
  t.append(text);
  if (action) {
    const b = document.createElement('button');
    b.type = 'button';
    b.className = 'toast-action';
    b.textContent = action.label;
    b.onclick = async () => { t.remove(); try { await action.run(); } catch (e) { fail(e); } };
    t.append(b);
  }
  $('#toasts').append(t);
  setTimeout(() => t.remove(), action ? 10000 : err ? 7000 : 3500);
}

const fail = (e) => toast(e.message + (e.details ? '\n' + e.details.join('\n') : ''), true);

// Wraps an async event handler so a failed request shows an error toast instead of vanishing as an
// unhandled rejection. A 401 already switched to the login screen inside api(), so no toast then.
const guarded = (fn) => async (...args) => {
  try { await fn(...args); } catch (e) { if (!loggedOut()) fail(e); }
};

// --------------------------------------------------------------- auth ----

const loggedOut = () => $('#app').classList.contains('hidden');

function showLogin() {
  // Stop every poll. Late 401s from requests already in flight call this again: don't refocus then,
  // or it would yank focus/selection while the user is typing the password.
  stopPolling();
  if (loggedOut() && !$('#login').classList.contains('hidden')) return;
  $('#app').classList.add('hidden');
  $('#login').classList.remove('hidden');
  $('#login-password').focus();
}

$('#login-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  $('#login-error').textContent = '';
  try {
    await api('POST', '/api/login', { password: $('#login-password').value });
    $('#login-password').value = '';
    start();
  } catch (err) { $('#login-error').textContent = err.message; }
});

// The session cookie is HttpOnly, so only the server can end the session. If the request fails, say so
// and stay: showing the login screen while the session is still valid would only look like a logout.
$('#logout').addEventListener('click', guarded(async () => { await api('POST', '/api/logout'); showLogin(); }));

// ------------------------------------------------------------- render ----

function setState(s) {
  S = s;
  render();
}

function render() {
  $('#pending').classList.toggle('hidden', !S.pending);
  const changes = S.changes || [];
  $('#pending-detail').textContent = [
    S.restartPending && 'cloudflared has not been restarted with the latest config yet.',
    changes.length && `Changed: ${changes.slice(0, 4).join(' · ')}${changes.length > 4 ? ` · and ${changes.length - 4} more` : ''}.`,
    !S.lastApplied && 'Nothing has been applied yet.',
    S.settings.mode === 'remote' ? 'Apply pushes the services to Cloudflare.' : 'Apply writes config.yml and restarts cloudflared.',
  ].filter(Boolean).join(' ');
  const v = S.validation.filter((x) => S.pending || !/^No tunnel/.test(x));
  $('#validation').classList.toggle('hidden', !(S.pending && v.length));
  $('#validation').innerHTML = `<strong>Fix before applying:</strong><ul>${v.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>`;
  $('#apply-btn').disabled = v.length > 0;
  $('#logout').classList.toggle('hidden', !S.authEnabled);
  renderRules();
  renderOverviewStatic();
  renderTunnel();
  renderSettings();
  sizeLogs();
  if (currentView() === 'config') loadConfig();
}

// Origin options as readable lines for the +opts details.
const OR_LABEL = { noTLSVerify: 'No TLS verify', http2Origin: 'HTTP/2 to origin', disableChunkedEncoding: 'Chunked encoding disabled',
  noHappyEyeballs: 'Happy Eyeballs disabled', httpHostHeader: 'Host header', originServerName: 'SNI', caPool: 'CA pool',
  proxyType: 'Proxy type', connectTimeout: 'Connect timeout', tlsTimeout: 'TLS timeout', keepAliveTimeout: 'Keep-alive timeout',
  tcpKeepAlive: 'TCP keep-alive', keepAliveConnections: 'Keep-alive connections' };
const SECONDS = new Set(['connectTimeout', 'tlsTimeout', 'keepAliveTimeout', 'tcpKeepAlive']);
function fmtOrigin(or) {
  return 'Origin settings:\n' + Object.entries(or).map(([k, v]) => {
    if (k === 'access') return `Access enforced: team ${v.teamName}, AUD ${[].concat(v.audTag).join(', ')}`;
    return `${OR_LABEL[k] || k}${v === true ? '' : `: ${v}${SECONDS.has(k) ? ' s' : ''}`}`;
  }).join('\n');
}

function dnsBadge(r) {
  const h = r.hostname;
  if (!h) return '<span class="badge" aria-label="No hostname, no DNS record needed">—</span>';
  // the server only checks enabled services, so a disabled one would otherwise say "Checking" forever
  if (!r.enabled) return '<span class="badge" aria-label="Disabled, DNS not checked">—</span>';
  const d = dns[h];
  if (!d && dnsError) return `<button type="button" class="badge err" data-detail="${esc(`DNS check failed: ${dnsError}`)}">Unavailable</button>`;
  if (!d) return '<span class="badge checking">Checking</span>';
  const cls = { ok: 'ok', created: 'ok', resolves: 'ok', missing: 'warn', conflict: 'err', nozone: 'err', error: 'err' }[d.status] || '';
  // "unknown" is only returned for wildcards, which a public DNS lookup can't check
  const label = { ok: 'OK', created: 'Created', resolves: 'Resolves', missing: 'Missing', conflict: 'Conflict', nozone: 'No zone', error: 'Error', unknown: 'Wildcard' }[d.status] || d.status;
  return `<button type="button" class="badge ${cls}" data-detail="${esc(`DNS for ${h}: ${d.detail}`)}">${label}</button>`;
}

function hostLink(r) {
  if (!r.hostname) return '<span class="note">(any host)</span>';
  if (r.hostname.startsWith('*.') || !/^https?:|^unix|^http_status|^hello/.test(r.service)) return esc(r.hostname);
  return `<a href="https://${esc(r.hostname)}${r.path && /^\^?\/[\w/-]*$/.test(r.path) ? esc(r.path.replace(/^\^/, '')) : ''}" target="_blank" rel="noopener">${esc(r.hostname)}</a>`;
}

function renderRules() {
  const tb = $('#rules-body');
  $('#dns-hint').classList.toggle('hidden', !!S.settings.hasApiToken);
  if (!S.rules.length) {
    tb.innerHTML = `<tr><td colspan="6" class="empty">No services yet. Click <b>+ Add service</b> to publish one.</td></tr>`;
  } else {
    tb.innerHTML = S.rules.map((r, i) => { const n = esc(ruleName(r)); return `
      <tr data-id="${r.id}" class="${r.enabled ? '' : 'disabled'}">
        <td class="col-order">
          <span class="drag-handle" draggable="true" aria-hidden="true" title="Drag to reorder">⠿</span><button class="icon-btn" data-act="up" ${i === 0 ? 'disabled' : ''} title="Move up" aria-label="Move ${n} up">▲</button><button class="icon-btn" data-act="down" ${i === S.rules.length - 1 ? 'disabled' : ''} title="Move down" aria-label="Move ${n} down">▼</button>
        </td>
        <td class="col-on"><label class="switch"><input type="checkbox" data-act="toggle" ${r.enabled ? 'checked' : ''} aria-label="${n} enabled"><span></span></label></td>
        <td><div class="host">${hostLink(r)}</div>${r.path ? `<div class="path">path: ${esc(r.path)}</div>` : ''}${r.note ? `<div class="note">${esc(r.note)}</div>` : ''}</td>
        <td class="svc">${esc(r.service)}${Object.keys(r.originRequest || {}).length ? ` <button type="button" class="badge" data-detail="${esc(fmtOrigin(r.originRequest))}">+opts</button>` : ''}</td>
        <td>${dnsBadge(r)}</td>
        <td class="col-act">
          <button class="icon-btn" data-act="edit" title="Edit" aria-label="Edit ${n}">✎</button>
          <button class="icon-btn" data-act="dup" title="Duplicate" aria-label="Duplicate ${n}">⧉</button>
          <button class="icon-btn" data-act="del" title="Delete" aria-label="Delete ${n}">✕</button>
        </td>
      </tr>`; }).join('');
  }
  tb.insertAdjacentHTML('beforeend', `
    <tr class="catchall"><td></td><td></td><td>Everything else <span class="note">(catch-all)</span></td>
      <td class="svc">${esc(S.settings.catchAll)}</td><td></td>
      <td class="col-act"><a href="#settings" class="icon-btn" title="Change in Settings" aria-label="Change the catch-all service in Settings">✎</a></td></tr>`);
}

const ruleName = (r) => (r.hostname || '(any host)') + (r.path ? ` ${r.path}` : '');

// ----------------------------------------------------------- overview ----

let lastStatus = null;
let health = {};          // rule id -> health result
let healthAt = null;
let healthLoading = false;
let healthTimer = null;

const ago = (iso) => {
  if (!iso) return '';
  const s = Math.max(0, (Date.now() - new Date(iso)) / 1000);
  if (s < 60) return 'just now';
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
};
const uptime = (iso) => {
  const s = (Date.now() - new Date(iso)) / 1000;
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
};
const STATE_LABEL = { up: 'Healthy', degraded: 'Degraded', down: 'Down', na: 'Not checked' };
const DOT = { up: 'ok', degraded: 'warn', down: 'err', na: '' };

function avatarColor(s) {
  let h = 0;
  for (const ch of s) h = (h * 31 + ch.charCodeAt(0)) % 360;
  return `hsl(${h} 55% 48%)`;
}

function renderOverviewStatic() {
  const a = S.lastApplied;
  $('#ov-applied').textContent = a ? ago(a.at) : 'Never';
  $('#ov-applied-sub').textContent = S.pending ? 'Unapplied changes pending' : a ? new Date(a.at).toLocaleString() : 'Nothing applied yet';
  renderServiceCards();
  renderHero();
}

function renderServiceCards() {
  const on = S.rules.filter((r) => r.enabled);
  const off = S.rules.length - on.length;
  if (!on.length) {
    $('#ov-services').innerHTML = `<div class="empty-card">No services published yet.<br><br><a class="btn primary" href="#services">+ Add a service</a></div>`;
  } else {
    $('#ov-services').innerHTML = on.map((r) => {
      const h = health[r.id];
      const st = h ? h.state : 'na';
      const name = (r.hostname || r.path || '?').replace(/^\*\./, '');
      const chk = (label, c) => {
        if (!h) return `<div class="chk"><span class="chk-label"><span class="dot"></span>${label}</span><span class="chk-val muted">…</span></div>`;
        const val = c.state === 'na' ? '—' : c.code ? c.code : STATE_LABEL[c.state];
        return `<button type="button" class="chk" data-detail="${esc(`${label} check for ${r.hostname || r.path}: ${c.detail || STATE_LABEL[c.state]}`)}">
          <span class="chk-label"><span class="dot ${DOT[c.state]}"></span>${label}</span>
          <span class="chk-val">${esc(val)}${c.ms != null && c.state !== 'na' ? `<span class="ms">${c.ms} ms</span>` : ''}</span></button>`;
      };
      const problem = h && [h.origin, h.public].find((c) => c.state === 'down' || c.state === 'degraded');
      return `<div class="svc-card state-${st}" data-id="${r.id}">
        <div class="svc-top">
          <div class="avatar" style="background:${avatarColor(name)}">${esc(name[0])}</div>
          <div class="svc-main">
            <div class="host">${hostLink(r)}${r.path ? ` <span class="path">${esc(r.path)}</span>` : ''}</div>
            <div class="svc">→ ${esc(r.service)}</div>
          </div>
          <span class="pill ${h ? '' : 'checking'}">${h ? STATE_LABEL[st] : 'Checking'}</span>
        </div>
        <div class="svc-checks">${chk('Origin', h?.origin)}${chk('Public', h?.public)}</div>
        <div class="svc-foot">
          <span class="note clamp">${esc(problem ? problem.detail : r.note || '')}</span>
          <span class="svc-actions">
            ${problem ? `<a class="btn small ghost" href="#logs">Logs</a>` : ''}
            <button type="button" class="btn small ghost" data-card-act="edit" aria-label="Edit ${esc(ruleName(r))}">Edit</button>
          </span>
        </div>
      </div>`;
    }).join('');
  }

  // health summary card
  const res = on.map((r) => health[r.id]).filter(Boolean);
  const counted = res.filter((x) => x.state !== 'na');
  const up = counted.filter((x) => x.state === 'up').length;
  if (!on.length) {
    $('#ov-health').textContent = '—';
    $('#ov-health-bar').innerHTML = '';
    $('#ov-health-sub').textContent = off ? `${off} disabled` : 'No services';
  } else if (!res.length) {
    $('#ov-health').textContent = '…';
    $('#ov-health-bar').innerHTML = '';
    $('#ov-health-sub').textContent = 'Checking services…';
  } else {
    const bad = counted.length - up;
    $('#ov-health').innerHTML = `${up}<span class="muted" style="font-size:15px;font-weight:500">/ ${counted.length}</span>`;
    $('#ov-health-bar').innerHTML = res.map((x) => `<span class="${x.state}" style="flex:1"></span>`).join('');
    $('#ov-health-sub').textContent = [bad ? `${bad} with problems` : 'All checked services OK', off && `${off} disabled`].filter(Boolean).join(' · ');
  }
  $('#ov-checked').textContent = healthLoading ? 'Checking…' : healthAt ? `Checked ${ago(healthAt)}` : '';
}

function renderHero() {
  const st = lastStatus;
  const hero = $('#ov-hero');
  let state = 'na', title = 'Checking…', detail = '';
  const sub = [];
  if (!S.tunnel) {
    state = 'na'; title = 'No tunnel configured';
    sub.push('<span><a href="#tunnel">Add your tunnel token →</a></span>');
  } else if (st) {
    const c = st.container;
    const n = st.ready?.readyConnections ?? 0;
    const bad = Object.values(health).filter((h) => S.rules.some((r) => r.enabled && r.id === h.id) && h.state !== 'up' && h.state !== 'na').length;
    // Without container info, say why: "not found" only when Docker actually answered 404.
    const noDocker = { unreachable: "Can't reach Docker", refused: 'Docker refused the request', not_found: 'cloudflared container not found' }[st.containerErrorKind];
    if (!c && !st.ready) {
      // No Docker and no metrics: the tunnel itself may be fine, we just can't see it, so warn rather than say "down".
      state = st.containerErrorKind === 'not_found' ? 'down' : 'degraded';
      title = noDocker || 'cloudflared container not found';
      detail = st.containerError || '';
    } else if (!c?.running && !st.ready) {
      state = 'down'; title = 'cloudflared is not running';
      detail = `The container exited with code ${c.exitCode}${c.error ? `: ${c.error}` : ''}. Check the Logs page.`;
    } else if (st.ready && n === 0) { state = 'degraded'; title = 'Connecting to Cloudflare…'; }
    else if (!st.ready) { state = 'degraded'; title = 'Running, but status unknown'; }
    else if (bad) { state = 'degraded'; title = `Connected, ${bad} service${bad > 1 ? 's' : ''} with problems`; }
    else { state = 'up'; title = 'Tunnel is healthy'; }
    if (st.edge?.name) sub.push(`<span><b>${esc(st.edge.name)}</b></span>`);
    sub.push(`<span><code>${esc(S.tunnel.tunnelId)}</code></span>`);
    if (st.edge?.colos?.length) sub.push(`<span>Edge: ${st.edge.colos.map(esc).join(', ')}</span>`);
    if (c?.running) sub.push(`<span>Up ${uptime(c.startedAt)}</span>`);
    // Tunnel looks fine via metrics, but restarts and logs won't work without Docker: say so.
    if (!c && st.ready && st.containerError) detail = `${noDocker || "Can't reach Docker"}, so restarting cloudflared and reading its logs won't work: ${st.containerError}`;
    // Local mode on a remotely-managed tunnel: it may run fine, but with Cloudflare's services, not ours.
    if (S.settings.mode === 'local' && st.edge?.remoteConfig) {
      if (state === 'up') { state = 'degraded'; title = 'Connected, but ignoring config.yml'; }
      detail = [detail, LOCAL_MODE_CONFLICT].filter(Boolean).join(' ');
    }
  }
  if (S.tunnel) {
    sub.push(`<span><button type="button" class="chip" data-detail="${S.settings.mode === 'remote'
      ? 'Remote mode: ingress rules are pushed to Cloudflare via the API and apply live, without a restart. Change it in Settings → Ingress management mode.'
      : 'Local mode: ingress rules are written to config.yml and cloudflared restarts on apply. Change it in Settings → Ingress management mode.'}">Services from ${S.settings.mode === 'remote' ? 'Cloudflare API' : 'config.yml'}</button></span>`);
  }
  hero.className = `hero state-${state}`;
  $('#ov-hero-title').textContent = title;
  setTabStatus(state, title);
  // #14: restart can't work without Docker (or without a container); the detail line says why.
  const noDockerNow = !!(st && !st.container && st.containerErrorKind);
  $('#restart-btn').disabled = noDockerNow;
  if (noDockerNow) $('#restart-btn').setAttribute('aria-describedby', 'ov-hero-detail'); else $('#restart-btn').removeAttribute('aria-describedby');
  $('#ov-hero-detail').textContent = detail;
  $('#ov-hero-detail').classList.toggle('hidden', !detail);
  $('#ov-hero-sub').innerHTML = sub.join('');
}

const LOCAL_MODE_CONFLICT = 'This tunnel is remotely managed, so cloudflared uses the configuration stored on Cloudflare ' +
  'and ignores the services in config.yml. Switch to Remote mode in Settings, or use a tunnel created with "cloudflared tunnel create".';

// Status in the browser tab (title + favicon colour), so a problem shows even in a background tab.
const TAB_MARK = { up: '✓', degraded: '⚠', down: '✕', na: '' };
const FAVICON_COLOR = { up: '#1a7f4b', degraded: '#d97706', down: '#c0362c', na: '#f6821f' };
function setTabStatus(state, title) {
  document.title = `${TAB_MARK[state] ? TAB_MARK[state] + ' ' : ''}${title} · cloudflared-ui`;
  const svg = `<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'><path fill='${FAVICON_COLOR[state]}' d='M24 13a8 8 0 0 0-15.4-2.6A6 6 0 0 0 9 22h15a4.5 4.5 0 0 0 0-9z'/></svg>`;
  $('#favicon').href = 'data:image/svg+xml,' + encodeURIComponent(svg);
}

// Stat-card subtitle. Problems (detail=true) can be long: they wrap to 3 lines and open in full on click/Enter.
function setSub(sel, text, detail = false) {
  const el = $(sel);
  el.textContent = text;
  el.classList.toggle('clamp', detail);
  if (detail && text) {
    Object.assign(el.dataset, { detail: text });
    el.tabIndex = 0;
    el.setAttribute('role', 'button');
  } else {
    delete el.dataset.detail;
    el.removeAttribute('tabindex');
    el.removeAttribute('role');
  }
}

async function refreshStatus() {
  try {
    const st = await api('GET', '/api/status');
    lastStatus = st;
    const c = st.container;
    let dot = 'err', side = 'Unknown';
    if (c) {
      $('#ov-container').innerHTML = `<span class="dot ${c.running ? 'ok' : 'err'}"></span> ${esc(c.status[0].toUpperCase() + c.status.slice(1))}`;
      setSub('#ov-container-sub', c.running
        ? `Up ${uptime(c.startedAt)} · ${c.restartCount} restart${c.restartCount === 1 ? '' : 's'}`
        : `Exit code ${c.exitCode}${c.error ? ' · ' + c.error : ''}`, !c.running);
    } else {
      $('#ov-container').innerHTML = '<span class="dot err"></span> Unavailable';
      setSub('#ov-container-sub', st.containerError || '', true);
    }
    if (st.ready) {
      const n = st.ready.readyConnections ?? 0;
      $('#ov-conn').innerHTML = `<span class="dot ${n > 0 ? 'ok' : 'warn'}"></span> ${n}`;
      setSub('#ov-conn-sub', n > 0
        ? (st.edge?.colos?.length ? `via ${st.edge.colos.join(', ')}` : `Connector ${String(st.ready.connectorId || '').slice(0, 8)}`)
        : 'No edge connections yet');
      dot = n > 0 ? 'ok' : 'warn'; side = n > 0 ? `Connected (${n})` : 'Connecting…';
    } else {
      $('#ov-conn').innerHTML = '<span class="dot err"></span> —';
      setSub('#ov-conn-sub', st.readyError || '', true);
      side = c?.running ? 'Running, no metrics' : c ? 'Down' : st.containerErrorKind === 'not_found' ? 'Not found' : 'No Docker access';
      dot = c?.running ? 'warn' : 'err';
    }
    $('#side-status').innerHTML = `<span class="dot ${dot}"></span> ${esc(side)}`;
    renderHero();
  } catch (e) { /* ignore transient */ }
}

async function refreshHealth(force = false) {
  if (healthLoading || !S) return;
  healthLoading = true;
  renderServiceCards();
  try {
    const { results } = await api('GET', `/api/health${force ? '?force=1' : ''}`);
    health = Object.fromEntries(results.map((r) => [r.id, r]));
    healthAt = new Date().toISOString();
  } catch (e) { /* ignore */ }
  healthLoading = false;
  renderServiceCards();
  renderHero();
}
$('#health-refresh').onclick = () => refreshHealth(true);

async function refreshDns() {
  if (!S) return;
  try {
    const d = await api('GET', '/api/dns');
    dns = Object.fromEntries(d.records.map((r) => [r.hostname, r]));
    dnsError = null;
  } catch (e) {
    dnsError = e.message;
  }
  renderRules();
}

function renderTunnel() {
  const el = $('#tunnel-current');
  if (!S.tunnel) {
    el.innerHTML = `<h3>No tunnel configured</h3><p class="hint">Create a tunnel in the Cloudflare Zero Trust dashboard
      (<em>Networks → Tunnels → Create a tunnel → Cloudflared</em>) and paste its token below.</p>`;
    $('#token-form-title').textContent = 'Set tunnel token';
    return;
  }
  $('#token-form-title').textContent = 'Replace / rotate token';
  el.innerHTML = `
    <h3>Current tunnel</h3>
    <dl class="kv">
      <dt>Tunnel ID</dt><dd>${esc(S.tunnel.tunnelId)}</dd>
      <dt>Account</dt><dd>${esc(S.tunnel.accountTag)}</dd>
      <dt>DNS target</dt><dd>${esc(S.tunnel.tunnelId)}.cfargotunnel.com</dd>
      <dt>Token</dt><dd><span id="token-val">${esc(S.tunnel.tokenPreview)}</span></dd>
    </dl>
    <div class="actions">
      <button class="btn small" id="reveal-token">Reveal</button>
      <button class="btn small" id="copy-token">Copy token</button>
      <button class="btn small danger" id="remove-tunnel">Remove</button>
    </div>`;
  // guarded(): these awaited api() calls used to fail silently (unhandled rejection, no message).
  $('#reveal-token').onclick = guarded(async (e) => {
    const btn = e.currentTarget;
    const { token } = await api('GET', '/api/tunnel/token');
    $('#token-val').innerHTML = `<div class="token-box">${esc(token)}</div>`;
    btn.remove();
  });
  $('#copy-token').onclick = guarded(async () => {
    const { token } = await api('GET', '/api/tunnel/token');
    await copy(token);
  });
  $('#remove-tunnel').onclick = guarded(async () => {
    if (!confirm('Remove the tunnel token? cloudflared will stop working after the next apply.')) return;
    setState(await api('DELETE', '/api/tunnel'));
  });
}

function renderSettings() {
  const f = $('#settings-form');
  if (f.dataset.dirty) return; // unsaved edits: don't overwrite them (see the leave-page warning below)
  const s = S.settings;
  $$('input[name=mode]', f).forEach((r) => (r.checked = r.value === s.mode));
  f.loglevel.value = s.loglevel;
  f.protocol.value = s.protocol;
  f.catchAll.value = s.catchAll;
  f.warpRouting.checked = s.warpRouting;
  f.autoDns.checked = s.autoDns;
  f.cfApiToken.value = '';
  f.cfApiToken.placeholder = s.hasApiToken ? `saved (${s.apiTokenPreview}), leave empty to keep` : 'not set';
  const or = s.originRequest || {};
  f['or.connectTimeout'].value = or.connectTimeout || '';
  f['or.keepAliveTimeout'].value = or.keepAliveTimeout || '';
  f['or.noTLSVerify'].checked = !!or.noTLSVerify;
  f['or.http2Origin'].checked = !!or.http2Origin;
  setSettingsDirty(false);
}

function setSettingsDirty(on) {
  const f = $('#settings-form');
  if (on) f.dataset.dirty = '1'; else delete f.dataset.dirty;
  $('#settings-unsaved').classList.toggle('hidden', !on);
}
const settingsDirty = () => !!$('#settings-form').dataset.dirty;
addEventListener('beforeunload', (e) => { if (settingsDirty()) { e.preventDefault(); e.returnValue = ''; } });

// --------------------------------------------------------------- details ----

// Click/tap/Enter on anything with data-detail shows that text next to it. Replaces title tooltips,
// which only appear on mouse hover: not on phones, not with the keyboard.
const pop = $('#detail-pop');
const popSupported = typeof pop.showPopover === 'function';
if (!popSupported) pop.removeAttribute('popover');   // fallback shows/hides it with the .open class
let popFor = null;

function hideDetail({ refocus = false } = {}) {
  if (!popFor) return;
  if (popSupported) { try { pop.hidePopover(); } catch {} } else pop.classList.remove('open');
  popFor.setAttribute('aria-expanded', 'false');
  if (refocus && popFor.isConnected) popFor.focus();
  popFor = null;
}

function showDetail(t) {
  if (popFor) hideDetail();
  pop.textContent = t.dataset.detail;
  if (popSupported) pop.showPopover(); else pop.classList.add('open');
  const r = t.getBoundingClientRect(), w = pop.offsetWidth, h = pop.offsetHeight;
  let top = r.bottom + 6;
  if (top + h > innerHeight - 8) top = Math.max(8, r.top - h - 6);       // no room below: open above
  pop.style.top = `${top}px`;
  pop.style.left = `${Math.min(Math.max(8, r.left), innerWidth - w - 8)}px`;
  t.setAttribute('aria-expanded', 'true');
  popFor = t;
}

document.addEventListener('click', (e) => {
  const t = e.target.closest('[data-detail]');
  if (t) { e.preventDefault(); return t === popFor ? hideDetail() : showDetail(t); }
  if (!e.target.closest('#detail-pop')) hideDetail();
});
document.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && popFor) { hideDetail({ refocus: true }); return; }
  // non-button elements with details (stat subtitles) act like buttons
  const t = e.target.closest?.('[data-detail]:not(button)');
  if (t && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); t === popFor ? hideDetail() : showDetail(t); }
});
addEventListener('resize', () => hideDetail());
addEventListener('scroll', () => hideDetail(), true);

// ------------------------------------------------------------- events ----

$('#rules-body').addEventListener('click', async (e) => {
  const btn = e.target.closest('[data-act]');
  if (!btn) return;
  const id = btn.closest('tr').dataset.id;
  const i = S.rules.findIndex((r) => r.id === id);
  const rule = S.rules[i];
  try {
    switch (btn.dataset.act) {
      case 'edit': return openRule(rule);
      case 'dup': return openRule({ ...rule, id: null, hostname: '' }, i + 1);
      case 'del': {
        // No confirm(): delete at once and offer Undo, which restores the rule (same id) at the same position.
        setState(await api('DELETE', `/api/rules/${id}`));
        return toast(`Deleted ${ruleName(rule)}`, false, {
          label: 'Undo',
          run: async () => { setState(await api('POST', '/api/rules', { ...rule, index: i })); refreshDns(); },
        });
      }
      case 'up': case 'down': {
        const ids = S.rules.map((r) => r.id);
        const j = btn.dataset.act === 'up' ? i - 1 : i + 1;
        [ids[i], ids[j]] = [ids[j], ids[i]];
        return setState(await api('POST', '/api/rules/reorder', { ids }));
      }
    }
  } catch (err) { fail(err); }
});

// Drag and drop reordering (mouse). The ▲▼ buttons stay for keyboard and touch.
let dragId = null;
const tbody = $('#rules-body');
const clearDrop = () => $$('tr.drop-before, tr.drop-after, tr.dragging', tbody).forEach((tr) => tr.classList.remove('drop-before', 'drop-after', 'dragging'));
tbody.addEventListener('dragstart', (e) => {
  const tr = e.target.closest?.('tr[data-id]');
  if (!tr || !e.target.classList.contains('drag-handle')) return;
  dragId = tr.dataset.id;
  e.dataTransfer.effectAllowed = 'move';
  e.dataTransfer.setData('text/plain', dragId);
  e.dataTransfer.setDragImage(tr, 20, 20);
  tr.classList.add('dragging');
});
tbody.addEventListener('dragover', (e) => {
  const tr = e.target.closest('tr[data-id]');
  if (!dragId || !tr) return;
  e.preventDefault();
  const after = e.clientY > tr.getBoundingClientRect().top + tr.offsetHeight / 2;
  $$('tr.drop-before, tr.drop-after', tbody).forEach((x) => x.classList.remove('drop-before', 'drop-after'));
  if (tr.dataset.id !== dragId) tr.classList.add(after ? 'drop-after' : 'drop-before');
});
tbody.addEventListener('drop', async (e) => {
  const tr = e.target.closest('tr[data-id]');
  if (!dragId || !tr) return;
  e.preventDefault();
  const after = tr.classList.contains('drop-after');
  const ids = S.rules.map((r) => r.id).filter((x) => x !== dragId);
  if (tr.dataset.id !== dragId) ids.splice(ids.indexOf(tr.dataset.id) + (after ? 1 : 0), 0, dragId);
  const moved = dragId;
  dragId = null; clearDrop();
  if (tr.dataset.id === moved || ids.join() === S.rules.map((r) => r.id).join()) return;
  try { setState(await api('POST', '/api/rules/reorder', { ids })); } catch (err) { fail(err); }
});
tbody.addEventListener('dragend', () => { dragId = null; clearDrop(); });

// Overview cards: Edit button, or a click anywhere on the card that isn't a link/button.
$('#ov-services').addEventListener('click', (e) => {
  const card = e.target.closest('.svc-card[data-id]');
  if (!card) return;
  const onControl = e.target.closest('a, button');
  if (onControl && onControl.dataset.cardAct !== 'edit') return;
  const rule = S.rules.find((r) => r.id === card.dataset.id);
  if (rule) openRule(rule);
});

$('#rules-body').addEventListener('change', async (e) => {
  if (e.target.dataset.act !== 'toggle') return;
  const id = e.target.closest('tr').dataset.id;
  const rule = S.rules.find((r) => r.id === id);
  try { setState(await api('PUT', `/api/rules/${id}`, { ...rule, enabled: e.target.checked })); }
  catch (err) { fail(err); e.target.checked = !e.target.checked; }
});

$('#add-rule-btn').addEventListener('click', () => openRule(null));
// Cancel is type=button so Enter in a field submits via Save (the first submit button), not Cancel.
$('#rule-cancel').addEventListener('click', () => $('#rule-dialog').close());

let insertIndex = null;
let baseOrigin = {};   // originRequest of the rule being edited/duplicated, incl. fields the dialog doesn't show
function openRule(rule, index = null) {
  editingId = rule?.id || null;
  insertIndex = index;
  baseOrigin = { ...(rule?.originRequest || {}) };
  const f = $('#rule-form');
  f.reset();
  $('#rule-title').textContent = editingId ? 'Edit service' : 'Add service';
  $('#rule-error').textContent = '';
  const r = rule || { enabled: true, originRequest: {} };
  f.hostname.value = r.hostname || '';
  f.path.value = r.path || '';
  f.service.value = r.service || '';
  f.note.value = r.note || '';
  f.enabled.checked = r.enabled !== false;
  const or = r.originRequest || {};
  for (const el of $$('[name^="or."]', f)) {
    const k = el.name.slice(3);
    if (el.type === 'checkbox') el.checked = !!or[k]; else el.value = or[k] ?? '';
  }
  f['access.teamName'].value = or.access?.teamName || '';
  f['access.audTag'].value = (or.access?.audTag || []).join(', ');
  $$('details', f).forEach((d) => (d.open = $$('input', d).some((x) => (x.type === 'checkbox' ? x.checked : x.value))));
  $('#rule-dialog').showModal();
  (editingId ? f.service : f.hostname).focus();
}

$('#rule-form').addEventListener('submit', async (e) => {
  if (e.submitter?.value !== 'save') return;
  e.preventDefault();
  const f = e.target;
  // Start from the rule's existing options so fields without an input here (tlsTimeout,
  // keepAliveConnections, proxyType, … e.g. from an imported config.yml) survive the save.
  const originRequest = { ...baseOrigin };
  delete originRequest.access;
  for (const el of $$('[name^="or."]', f)) {
    const k = el.name.slice(3);
    originRequest[k] = el.type === 'checkbox' ? el.checked : el.value.trim();
  }
  if (f['access.teamName'].value.trim()) {
    originRequest.access = { teamName: f['access.teamName'].value.trim(), audTag: f['access.audTag'].value.split(/[\s,]+/).filter(Boolean) };
  }
  const body = {
    hostname: f.hostname.value, path: f.path.value, service: f.service.value,
    note: f.note.value, enabled: f.enabled.checked, originRequest,
  };
  try {
    if (editingId) setState(await api('PUT', `/api/rules/${editingId}`, body));
    else setState(await api('POST', '/api/rules', { ...body, index: insertIndex ?? undefined }));
    $('#rule-dialog').close();
    refreshDns();
    refreshHealth(true);
  } catch (err) { $('#rule-error').textContent = err.message; }
});

$('#token-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    setState(await api('PUT', '/api/tunnel', { token: $('#token-input').value }));
    $('#token-input').value = '';
    toast('Token saved. Apply to activate it.');
  } catch (err) { fail(err); }
});

$('#settings-form').addEventListener('input', () => setSettingsDirty(true));
$('#settings-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = e.target;
  const body = {
    mode: $('input[name=mode]:checked', f)?.value,
    loglevel: f.loglevel.value, protocol: f.protocol.value, catchAll: f.catchAll.value,
    warpRouting: f.warpRouting.checked, autoDns: f.autoDns.checked,
    originRequest: {
      connectTimeout: f['or.connectTimeout'].value, keepAliveTimeout: f['or.keepAliveTimeout'].value,
      noTLSVerify: f['or.noTLSVerify'].checked, http2Origin: f['or.http2Origin'].checked,
    },
  };
  if (f.cfApiToken.value.trim()) body.cfApiToken = f.cfApiToken.value.trim();
  // Pushing a config in Remote mode made the tunnel remotely managed; cloudflared keeps using that config.
  if (S.settings.mode === 'remote' && body.mode === 'local' && S.lastApplied && !confirm(
    'Switch to Local mode?\n\nIf this tunnel already has a configuration on Cloudflare (from an earlier Remote-mode apply ' +
    'or the dashboard), cloudflared keeps using that and ignores config.yml, so your services won\'t change. ' +
    'Local mode only works with tunnels created by "cloudflared tunnel create" that were never managed remotely.')) return;
  try {
    setSettingsDirty(false);
    setState(await api('PUT', '/api/settings', body));
    toast(S.pending ? 'Settings saved. Apply to activate them.' : 'Settings saved');
    refreshDns();
  } catch (err) { setSettingsDirty(true); fail(err); }
});

$('#clear-api-btn').addEventListener('click', async () => {
  if (!confirm('Remove the saved Cloudflare API token?')) return;
  try { setState(await api('PUT', '/api/settings', { cfApiToken: '' })); dns = {}; renderRules(); } catch (err) { fail(err); }
});

$('#verify-btn').addEventListener('click', async () => {
  const f = $('#settings-form');
  const out = $('#verify-result');
  try {
    if (f.cfApiToken.value.trim()) {
      setState(await api('PUT', '/api/settings', { cfApiToken: f.cfApiToken.value.trim() }));
    }
    out.textContent = 'Checking…';
    const r = await api('POST', '/api/cf/verify');
    const parts = [`Token ${r.status}.`];
    if (r.tunnel) {
      parts.push(`Tunnel "${esc(r.tunnel.name)}" (${esc(r.tunnel.status)}) is ${r.tunnel.remoteConfig ? '<b>remotely managed</b>, so use Remote mode' : '<b>locally managed</b>, so use Local mode'}.`);
      if (r.modeConflict) parts.push(`<br><strong class="i-err">⚠ ${esc(r.modeConflict)}</strong>`);
    } else if (r.tunnelError) parts.push(`Tunnel lookup failed: ${esc(r.tunnelError)}`);
    if (r.zones) parts.push(`Zones: ${r.zones.map(esc).join(', ') || 'none'}.`);
    else if (r.zonesError) parts.push(`Zone listing failed: ${esc(r.zonesError)}`);
    out.innerHTML = parts.join(' ');
  } catch (err) { out.textContent = err.message; }
});

$('#apply-btn').addEventListener('click', async () => {
  const btn = $('#apply-btn');
  btn.disabled = true; btn.textContent = 'Applying…';
  try {
    const r = await api('POST', '/api/apply');
    showResult(r.ok ? 'Applied' : 'Applied with warnings', r.steps);
  } catch (err) {
    showResult('Apply failed', [...(err.steps || []), ...(err.details || [err.message]).map((m) => ({ ok: false, msg: m }))]);
  } finally {
    btn.textContent = 'Apply changes';
    try { setState(await api('GET', '/api/state')); } catch (err) { fail(err); btn.disabled = false; }
    refreshDns();
    setTimeout(refreshStatus, 1500);
  }
});

function showResult(title, steps) {
  $('#result-title').textContent = title;
  $('#result-steps').innerHTML = steps.map((s) => `<li><span class="${s.ok ? 'i-ok' : 'i-err'}">${s.ok ? '✓' : '✕'}</span><span>${esc(s.msg)}</span></li>`).join('');
  $('#result-dialog').showModal();
}

$('#restart-btn').addEventListener('click', async () => {
  if (!confirm('Restart the cloudflared container? Connections will drop briefly.')) return;
  try {
    await api('POST', '/api/restart'); toast('Restarted');
    setState(await api('GET', '/api/state'));
    setTimeout(refreshStatus, 1500);
  } catch (err) { fail(err); }
});

$('#dns-sync-btn').addEventListener('click', async () => {
  try {
    const d = await api('POST', '/api/dns/sync');
    dns = Object.fromEntries(d.records.map((r) => [r.hostname, r]));
    renderRules();
    showResult('DNS sync', d.records.map((r) => ({ ok: ['ok', 'created'].includes(r.status), msg: `${r.hostname}: ${r.detail}` })));
  } catch (err) { fail(err); }
});

// --------------------------------------------------------------- logs ----

// Lines are cached here; the filter only re-renders them. Follow mode asks the server only for
// lines newer than the last one we have (Docker's `since`), instead of the whole tail every 3 s.
let logLines = [];          // raw "<RFC3339Nano timestamp> <text>" lines, oldest first
let logFetching = false;

const lineTs = (l) => l.slice(0, l.indexOf(' ') >>> 0);
// Docker trims trailing zeros from the fraction ("…:05.1Z"), so pad it to compare timestamps as strings.
const tsKey = (ts) => ts.replace(/(?:\.(\d+))?Z$/, (_, f = '') => '.' + f.padEnd(9, '0') + 'Z');

// level of a cloudflared log line: 0 debug, 1 info, 2 warning, 3 error/fatal
const lineLevel = (rest) => /\b(ERR|FTL|error|fatal)\b/.test(rest) ? 3 : /\b(WRN|warn)\b/.test(rest) ? 2 : /\b(DBG|debug)\b/.test(rest) ? 0 : 1;
let logMinLevel = 0;
let logNewLines = 0;        // lines that arrived while scrolled up (shown on the Jump button)
const logAtBottom = () => { const pre = $('#logs'); return pre.scrollHeight - pre.scrollTop - pre.clientHeight < 40; };
function updateLogJump() {
  const show = !logAtBottom() && logLines.length > 0;
  if (!show) logNewLines = 0;
  $('#log-jump').classList.toggle('hidden', !show);
  $('#log-jump').textContent = logNewLines ? `↓ ${logNewLines} new line${logNewLines === 1 ? '' : 's'}` : '↓ Jump to latest';
}

async function loadLogs({ incremental = false } = {}) {
  if (logFetching) return;
  logFetching = true;
  try {
    const tail = Number($('#log-tail').value);
    const last = incremental && logLines.length ? lineTs(logLines[logLines.length - 1]) : '';
    const { logs } = await api('GET', `/api/logs?tail=${tail}${last ? `&since=${encodeURIComponent(last)}` : ''}`);
    const fresh = logs.split('\n').filter(Boolean);
    if (!last) {
      logLines = fresh;
    } else {
      // `since` is inclusive: drop lines we already have (same timestamp as our last line, or older).
      const lastKey = tsKey(last);
      const have = new Set(logLines.filter((l) => tsKey(lineTs(l)) === lastKey));
      const added = fresh.filter((l) => { const k = tsKey(lineTs(l)); return k > lastKey || (k === lastKey && !have.has(l)); });
      if (!added.length) return;   // nothing new: don't re-render
      logLines = logLines.concat(added).slice(-tail);
      if (!logAtBottom()) logNewLines += added.length;
    }
    renderLogs();
    updateLogJump();
  } catch (err) { $('#logs').textContent = err.message; }
  finally { logFetching = false; }
}

// The log box fills the window below wherever it starts (the pending/validation bars above it come and go),
// so its bottom edge — and the Jump button — stay on screen.
function sizeLogs() {
  const pre = $('#logs');
  if (!pre.offsetParent) return;
  pre.style.setProperty('--logs-top', `${Math.round(pre.getBoundingClientRect().top + scrollY)}px`);
}
addEventListener('resize', sizeLogs);

function renderLogs() {
  sizeLogs();
  const q = $('#log-filter').value.toLowerCase();
  const pre = $('#logs');
  const atBottom = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 40;
  const shown = [];
  for (const l of logLines) {
    if (q && !l.toLowerCase().includes(q)) continue;
    const m = l.match(/^(\S+)\s(.*)$/);
    const [ts, rest] = m ? [m[1], m[2]] : ['', l];
    const lvl = lineLevel(rest);
    if (lvl < logMinLevel) continue;
    shown.push([ts, rest, lvl]);
  }
  pre.innerHTML = shown.map(([ts, rest, lvl]) => {
    const cls = ['log-dbg', '', 'log-warn', 'log-err'][lvl];
    const t = ts ? `<span class="log-ts">${esc(ts.replace('T', ' ').replace(/\.\d+Z$/, 'Z'))}</span> ` : '';
    return `${t}<span class="${cls}">${esc(rest)}</span>`;
  }).join('\n');
  if (atBottom || !pre.dataset.loaded) pre.scrollTop = pre.scrollHeight;
  pre.dataset.loaded = '1';
}
$('#log-refresh').onclick = () => loadLogs();
$('#log-tail').onchange = () => loadLogs();
$('#log-filter').oninput = renderLogs;
$$('#log-level button').forEach((b) => (b.onclick = () => {
  logMinLevel = Number(b.dataset.level);
  $$('#log-level button').forEach((x) => x.setAttribute('aria-pressed', String(x === b)));
  renderLogs();
  updateLogJump();
}));
$('#logs').addEventListener('scroll', updateLogJump);
$('#log-jump').onclick = () => { const pre = $('#logs'); pre.scrollTop = pre.scrollHeight; updateLogJump(); };
$('#log-follow').onchange = () => syncPolling();

// ------------------------------------------------------------- config ----

async function loadConfig() {
  let p;
  try { p = await api('GET', '/api/preview'); }
  catch (err) { $('#config-yml').textContent = `Could not load the preview: ${err.message}`; return; }
  $('#config-yml').textContent = p.configYml;
  $('#remote-wrap').classList.toggle('hidden', !p.remote);
  $('#config-remote').textContent = p.remote || '';
  renderDiff('#config-diff', p.configDiff, p.configOnDisk
    ? 'config.yml on disk already matches. Nothing to write.'
    : null, p.configOnDisk ? 'Changes to config.yml on disk' : 'No config.yml on disk yet: the whole file is new');
  renderDiff('#remote-diff', p.remote ? p.remoteDiff : [], p.remote ? 'Cloudflare already has this configuration (as of the last apply).' : '', 'Changes to the remote configuration since the last apply');
}

// Unified-style diff with 3 lines of context; long unchanged stretches are folded.
function renderDiff(sel, diff, sameText, title) {
  const el = $(sel);
  if (!diff) { el.innerHTML = '<p class="hint">The config is too large to diff here.</p>'; return; }
  if (!diff.length) { el.innerHTML = sameText ? `<p class="hint">${esc(sameText)}</p>` : ''; return; }
  const near = diff.map((_, i) => diff.slice(Math.max(0, i - 3), i + 4).some(([t]) => t !== ' '));
  const out = [];
  for (let i = 0; i < diff.length; i++) {
    if (near[i]) { const [t, line] = diff[i]; out.push(`<span class="${t === '+' ? 'diff-add' : t === '-' ? 'diff-del' : ''}">${t} ${esc(line)}</span>`); continue; }
    let j = i; while (j < diff.length && !near[j]) j++;
    out.push(`<span class="diff-fold">⋯ ${j - i} unchanged line${j - i === 1 ? '' : 's'}</span>`);
    i = j - 1;
  }
  el.innerHTML = `<h2>${esc(title)}</h2><pre class="code diff">${out.join('\n')}</pre>`;
}
$('#copy-config').onclick = () => copy($('#config-yml').textContent);

async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast('Copied'); }
  catch { prompt('Copy:', text); }
}

// ------------------------------------------------------------ routing ----

const currentView = () => { const v = location.hash.slice(1); return v && $(`#view-${v}`) ? v : 'overview'; };
let shownView = null;
function route() {
  if (loggedOut()) return;   // e.g. Back button on the login screen must not restart the polls
  const v = currentView();
  if (shownView === 'settings' && v !== 'settings' && settingsDirty()) {
    if (!confirm('You have unsaved settings. Leave this page and discard them?')) {
      history.replaceState(null, '', '#settings');   // stay; replaceState doesn't fire hashchange
      return;
    }
    setSettingsDirty(false);
    renderSettings();
  }
  shownView = v;
  $$('.view').forEach((el) => el.classList.toggle('active', el.id === `view-${v}`));
  $$('nav a').forEach((a) => a.classList.toggle('active', a.dataset.view === v));
  if (v === 'logs') { $('#logs').dataset.loaded = ''; sizeLogs(); loadLogs(); }
  if (v === 'config') loadConfig();
  if (v === 'services') refreshDns();
  if (v === 'overview') refreshHealth();
  syncPolling();
}
window.addEventListener('hashchange', route);

// ------------------------------------------------------------ polling ----

// All periodic refreshes live here. They only run while logged in and while the tab is visible;
// a hidden tab costs the server nothing (each health poll probes every service, logs hit Docker).
function stopPolling() {
  clearInterval(statusTimer); clearInterval(healthTimer); clearInterval(logTimer);
  statusTimer = healthTimer = logTimer = null;
}

function syncPolling() {
  stopPolling();
  if (loggedOut() || document.hidden) return;
  const v = currentView();
  statusTimer = setInterval(() => { refreshStatus(); if (currentView() === 'overview') renderServiceCards(); }, 10000);
  if (v === 'overview') healthTimer = setInterval(refreshHealth, 30000);
  if (v === 'logs' && $('#log-follow').checked) logTimer = setInterval(() => loadLogs({ incremental: true }), 3000);
}

document.addEventListener('visibilitychange', () => {
  if (loggedOut()) return;
  if (!document.hidden) {
    // Catch up at once instead of waiting a full interval after coming back.
    refreshStatus();
    if (currentView() === 'overview') refreshHealth();
    if (currentView() === 'logs' && $('#log-follow').checked) loadLogs({ incremental: true });
  }
  syncPolling();
});

// -------------------------------------------------------------- start ----

async function start() {
  $('#login').classList.add('hidden');
  $('#app').classList.remove('hidden');
  setState(await api('GET', '/api/state'));
  route();             // also starts the polls via syncPolling()
  refreshStatus();
  refreshDns();
}

(async () => {
  try {
    const s = await api('GET', '/api/session');
    if (s.authRequired && !s.authenticated) showLogin(); else start();
  } catch (e) { showLogin(); }
})();
