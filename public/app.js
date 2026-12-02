'use strict';

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

let S = null;          // server state
let dns = {};          // hostname -> dns status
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

function toast(msg, err = false) {
  const t = document.createElement('div');
  t.className = 'toast' + (err ? ' err' : '');
  t.textContent = msg;
  $('#toasts').append(t);
  setTimeout(() => t.remove(), err ? 7000 : 3500);
}

const fail = (e) => toast(e.message + (e.details ? '\n' + e.details.join('\n') : ''), true);

// --------------------------------------------------------------- auth ----

function showLogin() {
  $('#app').classList.add('hidden');
  $('#login').classList.remove('hidden');
  clearInterval(statusTimer); clearInterval(logTimer);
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

$('#logout').addEventListener('click', async () => { await api('POST', '/api/logout'); showLogin(); });

// ------------------------------------------------------------- render ----

function setState(s) {
  S = s;
  render();
}

function render() {
  $('#pending').classList.toggle('hidden', !S.pending);
  $('#pending-detail').textContent = S.settings.mode === 'remote'
    ? 'Apply to push the ingress to Cloudflare.'
    : 'Apply to write config.yml and restart cloudflared.';
  const v = S.validation.filter((x) => S.pending || !/^No tunnel/.test(x));
  $('#validation').classList.toggle('hidden', !(S.pending && v.length));
  $('#validation').innerHTML = `<strong>Fix before applying:</strong><ul>${v.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>`;
  $('#apply-btn').disabled = v.length > 0;
  $('#logout').classList.toggle('hidden', !S.authEnabled);
  renderRules();
  renderOverviewStatic();
  renderTunnel();
  renderSettings();
  if (currentView() === 'config') loadConfig();
}

function dnsBadge(h) {
  if (!h) return '<span class="badge">—</span>';
  const d = dns[h];
  if (!d) return S.settings.hasApiToken ? '<span class="badge">…</span>' : '<span class="badge" title="Add a Cloudflare API token in Settings to check DNS">n/a</span>';
  const cls = { ok: 'ok', created: 'ok', missing: 'warn', conflict: 'err', nozone: 'err', error: 'err' }[d.status] || '';
  const label = { ok: 'OK', created: 'Created', missing: 'Missing', conflict: 'Conflict', nozone: 'No zone', error: 'Error' }[d.status] || d.status;
  return `<span class="badge ${cls}" title="${esc(d.detail)}">${label}</span>`;
}

function hostLink(r) {
  if (!r.hostname) return '<span class="note">(any host)</span>';
  if (r.hostname.startsWith('*.') || !/^https?:|^unix|^http_status|^hello/.test(r.service)) return esc(r.hostname);
  return `<a href="https://${esc(r.hostname)}${r.path && /^\^?\/[\w/-]*$/.test(r.path) ? esc(r.path.replace(/^\^/, '')) : ''}" target="_blank" rel="noopener">${esc(r.hostname)}</a>`;
}

function renderRules() {
  const tb = $('#rules-body');
  if (!S.rules.length) {
    tb.innerHTML = `<tr><td colspan="6" class="empty">No services yet. Click <b>+ Add service</b> to publish one.</td></tr>`;
  } else {
    tb.innerHTML = S.rules.map((r, i) => `
      <tr data-id="${r.id}" class="${r.enabled ? '' : 'disabled'}">
        <td class="col-order">
          <button class="icon-btn" data-act="up" ${i === 0 ? 'disabled' : ''} title="Move up">▲</button><button class="icon-btn" data-act="down" ${i === S.rules.length - 1 ? 'disabled' : ''} title="Move down">▼</button>
        </td>
        <td class="col-on"><label class="switch"><input type="checkbox" data-act="toggle" ${r.enabled ? 'checked' : ''}><span></span></label></td>
        <td><div class="host">${hostLink(r)}</div>${r.path ? `<div class="path">path: ${esc(r.path)}</div>` : ''}${r.note ? `<div class="note">${esc(r.note)}</div>` : ''}</td>
        <td class="svc">${esc(r.service)}${Object.keys(r.originRequest || {}).length ? ` <span class="badge" title="${esc(JSON.stringify(r.originRequest))}">+opts</span>` : ''}</td>
        <td>${dnsBadge(r.hostname)}</td>
        <td class="col-act">
          <button class="icon-btn" data-act="edit" title="Edit">✎</button>
          <button class="icon-btn" data-act="dup" title="Duplicate">⧉</button>
          <button class="icon-btn" data-act="del" title="Delete">✕</button>
        </td>
      </tr>`).join('');
  }
  tb.insertAdjacentHTML('beforeend', `
    <tr class="catchall"><td></td><td></td><td>Everything else <span class="note">(catch-all)</span></td>
      <td class="svc">${esc(S.settings.catchAll)}</td><td></td>
      <td class="col-act"><a href="#settings" class="icon-btn" title="Change in Settings">✎</a></td></tr>`);
}

function renderOverviewStatic() {
  const on = S.rules.filter((r) => r.enabled);
  $('#ov-rules').textContent = on.length;
  $('#ov-rules-sub').textContent = `${S.rules.length - on.length} disabled · mode: ${S.settings.mode}`;
  $('#ov-tunnel').textContent = S.tunnel ? S.tunnel.tunnelId : 'Not configured';
  $('#ov-tunnel-sub').innerHTML = S.tunnel
    ? (S.lastApplied ? `Last applied ${new Date(S.lastApplied.at).toLocaleString()}` : 'Never applied')
    : '<a href="#tunnel">Add your tunnel token →</a>';
  $('#ov-services').innerHTML = on.length
    ? on.map((r) => `<div class="ov-svc"><div class="host">${hostLink(r)}${r.path ? ` <span class="path">${esc(r.path)}</span>` : ''}</div><div class="svc">→ ${esc(r.service)}</div></div>`).join('')
    : '<div class="hint">No enabled services.</div>';
}

async function refreshStatus() {
  try {
    const st = await api('GET', '/api/status');
    const c = st.container;
    let dot = 'err', side = 'Unknown';
    if (c) {
      $('#ov-container').innerHTML = `<span class="dot ${c.running ? 'ok' : 'err'}"></span> ${esc(c.status)}`;
      $('#ov-container-sub').textContent = c.running
        ? `Up since ${new Date(c.startedAt).toLocaleString()} · ${c.restartCount} restarts`
        : `Exit code ${c.exitCode}${c.error ? ' · ' + c.error : ''}`;
    } else {
      $('#ov-container').innerHTML = '<span class="dot err"></span> unavailable';
      $('#ov-container-sub').textContent = st.containerError || '';
    }
    if (st.ready) {
      const n = st.ready.readyConnections ?? 0;
      $('#ov-conn').innerHTML = `<span class="dot ${n > 0 ? 'ok' : 'warn'}"></span> ${n}`;
      $('#ov-conn-sub').textContent = n > 0 ? `Healthy · connector ${String(st.ready.connectorId || '').slice(0, 8)}` : 'No edge connections yet';
      dot = n > 0 ? 'ok' : 'warn'; side = n > 0 ? `Connected (${n})` : 'Connecting…';
    } else {
      $('#ov-conn').innerHTML = '<span class="dot err"></span> —';
      $('#ov-conn-sub').textContent = st.readyError || '';
      side = c?.running ? 'Running, no metrics' : 'Down';
      dot = c?.running ? 'warn' : 'err';
    }
    $('#side-status').innerHTML = `<span class="dot ${dot}"></span> ${esc(side)}`;
  } catch (e) { /* ignore transient */ }
}

async function refreshDns() {
  if (!S?.settings.hasApiToken || !S.tunnel) { dns = {}; return; }
  try {
    const d = await api('GET', '/api/dns');
    dns = Object.fromEntries(d.records.map((r) => [r.hostname, r]));
    renderRules();
  } catch (e) { /* ignore */ }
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
  $('#reveal-token').onclick = async (e) => {
    const { token } = await api('GET', '/api/tunnel/token');
    $('#token-val').innerHTML = `<div class="token-box">${esc(token)}</div>`;
    e.target.remove();
  };
  $('#copy-token').onclick = async () => {
    const { token } = await api('GET', '/api/tunnel/token');
    await copy(token);
  };
  $('#remove-tunnel').onclick = async () => {
    if (!confirm('Remove the tunnel token? cloudflared will stop working after the next apply.')) return;
    setState(await api('DELETE', '/api/tunnel'));
  };
}

function renderSettings() {
  const f = $('#settings-form');
  if (f.contains(document.activeElement) && f.dataset.dirty) return; // don't clobber edits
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
  delete f.dataset.dirty;
}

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
      case 'del':
        if (!confirm(`Delete ${rule.hostname || rule.path}?`)) return;
        return setState(await api('DELETE', `/api/rules/${id}`));
      case 'up': case 'down': {
        const ids = S.rules.map((r) => r.id);
        const j = btn.dataset.act === 'up' ? i - 1 : i + 1;
        [ids[i], ids[j]] = [ids[j], ids[i]];
        return setState(await api('POST', '/api/rules/reorder', { ids }));
      }
    }
  } catch (err) { fail(err); }
});

$('#rules-body').addEventListener('change', async (e) => {
  if (e.target.dataset.act !== 'toggle') return;
  const id = e.target.closest('tr').dataset.id;
  const rule = S.rules.find((r) => r.id === id);
  try { setState(await api('PUT', `/api/rules/${id}`, { ...rule, enabled: e.target.checked })); }
  catch (err) { fail(err); e.target.checked = !e.target.checked; }
});

$('#add-rule-btn').addEventListener('click', () => openRule(null));

let insertIndex = null;
function openRule(rule, index = null) {
  editingId = rule?.id || null;
  insertIndex = index;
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
  const originRequest = {};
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

$('#settings-form').addEventListener('input', (e) => { e.currentTarget.dataset.dirty = '1'; });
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
  try {
    delete f.dataset.dirty;
    setState(await api('PUT', '/api/settings', body));
    toast('Settings saved');
    refreshDns();
  } catch (err) { fail(err); }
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
      parts.push(`Tunnel "${r.tunnel.name}" (${r.tunnel.status}) is ${r.tunnel.remoteConfig ? '<b>remotely managed</b>, so use Remote mode' : '<b>locally managed</b>, so use Local mode'}.`);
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
    setState(await api('GET', '/api/state'));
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
  try { await api('POST', '/api/restart'); toast('Restarted'); setTimeout(refreshStatus, 1500); } catch (err) { fail(err); }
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

async function loadLogs() {
  try {
    const { logs } = await api('GET', `/api/logs?tail=${$('#log-tail').value}`);
    const q = $('#log-filter').value.toLowerCase();
    const pre = $('#logs');
    const atBottom = pre.scrollHeight - pre.scrollTop - pre.clientHeight < 40;
    pre.innerHTML = logs.split('\n').filter((l) => l && (!q || l.toLowerCase().includes(q))).map((l) => {
      const m = l.match(/^(\S+)\s(.*)$/);
      const [ts, rest] = m ? [m[1], m[2]] : ['', l];
      const cls = /\b(ERR|FTL|error|fatal)\b/.test(rest) ? 'log-err' : /\b(WRN|warn)\b/.test(rest) ? 'log-warn' : /\b(DBG|debug)\b/.test(rest) ? 'log-dbg' : '';
      const t = ts ? `<span class="log-ts">${esc(ts.replace('T', ' ').replace(/\.\d+Z$/, 'Z'))}</span> ` : '';
      return `${t}<span class="${cls}">${esc(rest)}</span>`;
    }).join('\n');
    if (atBottom || !pre.dataset.loaded) pre.scrollTop = pre.scrollHeight;
    pre.dataset.loaded = '1';
  } catch (err) { $('#logs').textContent = err.message; }
}
$('#log-refresh').onclick = loadLogs;
$('#log-tail').onchange = loadLogs;
$('#log-filter').oninput = loadLogs;
$('#log-follow').onchange = () => syncLogTimer();
function syncLogTimer() {
  clearInterval(logTimer);
  if (currentView() === 'logs' && $('#log-follow').checked) logTimer = setInterval(loadLogs, 3000);
}

// ------------------------------------------------------------- config ----

async function loadConfig() {
  const p = await api('GET', '/api/preview');
  $('#config-yml').textContent = p.configYml;
  $('#remote-wrap').classList.toggle('hidden', !p.remote);
  $('#config-remote').textContent = p.remote || '';
}
$('#copy-config').onclick = () => copy($('#config-yml').textContent);

async function copy(text) {
  try { await navigator.clipboard.writeText(text); toast('Copied'); }
  catch { prompt('Copy:', text); }
}

// ------------------------------------------------------------ routing ----

const currentView = () => (location.hash.slice(1) || 'overview');
function route() {
  const v = $(`#view-${currentView()}`) ? currentView() : 'overview';
  $$('.view').forEach((el) => el.classList.toggle('active', el.id === `view-${v}`));
  $$('nav a').forEach((a) => a.classList.toggle('active', a.dataset.view === v));
  if (v === 'logs') { $('#logs').dataset.loaded = ''; loadLogs(); }
  if (v === 'config') loadConfig();
  if (v === 'services') refreshDns();
  syncLogTimer();
}
window.addEventListener('hashchange', route);

// -------------------------------------------------------------- start ----

async function start() {
  $('#login').classList.add('hidden');
  $('#app').classList.remove('hidden');
  setState(await api('GET', '/api/state'));
  route();
  refreshStatus();
  refreshDns();
  clearInterval(statusTimer);
  statusTimer = setInterval(refreshStatus, 10000);
}

(async () => {
  try {
    const s = await api('GET', '/api/session');
    if (s.authRequired && !s.authenticated) showLogin(); else start();
  } catch (e) { showLogin(); }
})();
