// app-aihunt.js — the AI hunt tab of the Threat Intel page (8.0.4): what the hunt found, and for the platform operator its settings. Buildless classic script; every symbol is
// global like the rest of the client JS, and it is fetched on first use (the lazy map in app.js) when the tab shows.
//
//   aiHuntEnter()       the tab was opened (app.js calls it whenever the tab shows): draw the cards, at most every few seconds
//   loadAiHunt()        fetch the findings and the settings and draw them (the Refresh button)
//   aiHuntSave()        send the settings as they stand
//   aiHuntRun()         make every host due now
//   aiHuntIgnore(i)     put an address of a finding on the ignore list and lift its block
//   aiHuntDismiss(id)   remove one finding and close its alert
//   aiHuntClear(what)   remove every finding, or empty the debug log
//
// Host names, log lines, addresses and the model's sentences came from a host or from a model that read one, so they are only ever put in the page with escHtml. A host id
// never travels through data-arg (the dispatcher turns a number-looking value into a number): addresses are named by their place in a list.

let _ahSeq = 0;               // the newest load: an older answer that lands after it is dropped
let _ahAt = 0;                // when the tab was last drawn (ms)
let _ahRows = [];             // the findings
let _ahAddresses = [];        // the addresses the Ignore buttons name by index
let _ahRegistered = false;
let _ahDirty = false;         // the operator changed a setting and has not saved: an answer that lands now does not draw over it

const _AH_SEV = { critical: ['Critical', 'crit', 0], high: ['High', 'crit', 1], medium: ['Medium', 'warn', 2], low: ['Low', '', 3] };

const _AH_OUTCOMES = {
  ok: 'Lines read', failed: 'Failed', blocked: 'Cannot run', capped: 'Daily cap reached', idle: 'No host to read', sweep: 'Log sweep requested',
  nothing: 'Nothing new', requested: 'Run requested',
};

// [element id, settings key, kind]
const _AH_FIELDS = [
  ['aihunt-enabled', 'enabled', 'bool'], ['aihunt-provider', 'provider', 'text'], ['aihunt-model', 'model', 'text'], ['aihunt-local-kind', 'local_kind', 'text'],
  ['aihunt-base-url', 'base_url', 'text'], ['aihunt-interval', 'interval_minutes', 'int'], ['aihunt-cap', 'daily_cap', 'int'], ['aihunt-alerts', 'alerts', 'bool'],
  ['aihunt-alert-min', 'alert_min_severity', 'text'], ['aihunt-autoblock', 'auto_block', 'bool'], ['aihunt-block-min', 'block_min_severity', 'text'],
  ['aihunt-block-where', 'block_where', 'text'], ['aihunt-block-hours', 'block_hours', 'int'], ['aihunt-block-max', 'max_blocks_per_run', 'int'],
  ['aihunt-corroborate', 'require_corroboration', 'bool'],
];

function _ahSevBadge(sev) {
  const s = _AH_SEV[sev] || [sev || '', '', 9];
  return `<span class="patch-badge ${s[1]}">${escHtml(s[0])}</span>`;
}

function _ahAddressHtml(f, editable) {
  return (f.ips || []).map(ip => {
    const act = (f.actions || []).find(a => a.ip === ip) || {};
    const i = _ahAddresses.push(ip) - 1;
    const state = act.done ? `<div class="hint"><span>Blocked</span>: ${escHtml(act.done)}</div>` : '';
    const why = act.why ? `<div class="hint">${escHtml(act.why)}</div>` : '';
    const btn = editable ? ` <button class="btn-icon" data-action="aiHuntIgnore" data-arg="${i}">Ignore</button>` : '';
    return `<div><span class="mono-12">${escHtml(ip)}</span>${btn}${state}${why}</div>`;
  }).join('');
}

function _ahRow(f) {
  const lines = (f.evidence || []).map(e => `<div class="mono-12 text-break">${escHtml(e.source)}: ${escHtml(e.line)}</div>`).join('');
  return `<tr>
    <td>${_ahSevBadge(f.severity)}</td>
    <td class="fw-500">${escHtml(f.name || f.device_id)}</td>
    <td><div class="fw-500">${escHtml(f.title || '')}</div><div>${escHtml(f.why || '')}</div><details><summary>Log lines</summary>${lines}</details>${f._editable ? `<button class="btn-icon mt-8" data-action="aiHuntDismiss" data-arg="${escAttr(f.id)}">Dismiss</button>` : ''}</td>
    <td>${_ahAddressHtml(f, f._editable)}</td>
    <td class="hint-nowrap">${f.ts ? timeAgoHtml(f.ts) : '—'}</td>
  </tr>`;
}

function _ahLogDetail(r) {
  const out = [];
  if (r.why) out.push(`<div>${escHtml(r.why)}</div>`);
  if (r.lines !== undefined) {
    out.push(`<div class="hint">${escHtml(r.provider || '')} ${escHtml(r.model || '')} · ${escHtml(String(r.seconds))} s</div>`);
    out.push(`<div class="hint"><span>Lines sent</span>: ${escHtml(String(r.lines))} / ${escHtml(String(r.held))}</div>`);
  }
  if ((r.files || []).length) {
    const rows = r.files.map(f => `<div class="mono-12 text-break">${escHtml(String(f[0]))}: ${escHtml(String(f[1]))} / ${escHtml(String(f[2]))}</div>`).join('');
    out.push(`<details><summary>Logs read</summary><div class="scroll-cap-sm">${rows}</div></details>`);
  }
  if (r.reported !== undefined) {
    out.push(`<div class="hint"><span>Findings in the answer</span>: ${escHtml(String(r.reported))} · <span>kept</span>: ${escHtml(String(r.kept ?? '—'))} · <span>alerts</span>: ${escHtml(String(r.alerts ?? '—'))}</div>`);
    if (!r.auto_block) out.push('<div class="hint">Auto-block is off.</div>');
  }
  for (const b of r.blocks || []) out.push(`<div class="hint"><span class="mono-12">${escHtml(b.ip || '')}</span> ${escHtml(b.done || '')} ${escHtml(b.why || '')}</div>`);
  if (r.answer) out.push(`<details><summary>Answer</summary><div class="mono-12 text-break scroll-cap">${escHtml(r.answer)}</div></details>`);
  if (r.sent) out.push(`<details><summary>Prompt</summary>${r.cut ? '<div class="hint">Only the start of an older prompt is kept.</div>' : ''}<div class="mono-12 text-break scroll-cap">${r.sent.split('\n').map(escHtml).join('<br>')}</div></details>`);
  return out.join('');
}

function _ahLogRow(r) {
  const cls = r.outcome === 'failed' || r.outcome === 'blocked' ? ' c-amber' : '';
  return `<tr>
    <td class="hint-nowrap">${r.at ? timeAgoHtml(r.at) : '—'}</td>
    <td class="fw-500">${escHtml(r.name || '—')}</td>
    <td class="fw-500${cls}">${escHtml(_AH_OUTCOMES[r.outcome] || r.outcome || '')}</td>
    <td>${_ahLogDetail(r)}</td>
  </tr>`;
}

function _ahRegister() {
  if (_ahRegistered) return;
  _ahRegistered = true;
  tableCtl.register({
    name: 'aihunt', tbody: 'aihunt-tbody', sortHeaders: 'aihunt-thead', filterInput: 'aihunt-filter', colspan: 5,
    columns: ['severity', 'host', 'what', 'address', 'raised'],
    getColumns: (f) => ({ severity: (_AH_SEV[f.severity] || [0, 0, 9])[2], host: f.name || '', what: f.title || '', address: (f.ips || []).join(' '), raised: f.ts || 0 }),
    match: (f, q) => [f.name, f.title, f.why, (f.ips || []).join(' ')].join(' ').toLowerCase().includes(q),
    row: _ahRow,
    emptyMsg: 'Nothing found.',
  });
  tableCtl.register({
    name: 'aihunt-log', tbody: 'aihunt-log-tbody', sortHeaders: 'aihunt-log-thead', filterInput: 'aihunt-log-filter', colspan: 4,
    columns: ['when', 'host', 'result', 'detail'],
    getColumns: (r) => ({ when: r.at || 0, host: r.name || '', result: _AH_OUTCOMES[r.outcome] || r.outcome || '', detail: r.why || '' }),
    match: (r, q) => [r.name, _AH_OUTCOMES[r.outcome], r.why].join(' ').toLowerCase().includes(q),
    row: _ahLogRow,
    emptyMsg: 'No runs yet.',
  });
  const box = document.getElementById('aihunt-settings');
  // typing in the host filter changes no setting
  const changed = (e) => { if (e.target.id === 'aihunt-host-filter') return; _ahDirty = true; _ahShowRows(); };
  if (box) box.addEventListener('input', changed);
  if (box) box.addEventListener('change', changed);
}

// The rows that belong to one provider only.
function _ahShowRows() {
  const provider = (document.getElementById('aihunt-provider') || {}).value;
  const local = document.getElementById('aihunt-local-row');
  const key = document.getElementById('aihunt-key-row');
  if (local) local.classList.toggle('d-none', provider !== 'local');
  if (key) key.classList.toggle('d-none', provider === 'assistant');
}

function _ahStatus(d) {
  const el = document.getElementById('aihunt-status');
  if (!el) return;
  const bits = [];
  if (!d.enabled) bits.push('<div>The hunt is switched off.</div>');
  else if (d.blocked_by) bits.push(`<div class="c-amber">${escHtml(d.blocked_by)}</div>`);
  bits.push(`<div><span>Last run</span> ${d.last_run ? timeAgoHtml(d.last_run) : escHtml('—')}</div>`);
  if (d.calls_today !== undefined) bits.push(`<div><span>Model calls today</span> ${escHtml(String(d.calls_today))}</div>`);
  if (d.last_error) bits.push(`<div class="c-amber"><span>Last error</span>: ${escHtml(d.last_error.error || '')}</div>`);
  el.innerHTML = bits.join('');
}

function _ahEdgeNote(edge) {
  const el = document.getElementById('aihunt-edge-note');
  if (!el) return;
  if (!edge || !edge.ready) {
    el.innerHTML = '<span>Cloudflare is not set up. Switch on the Edge blocklist under Settings on this page, with a token that can edit lists and your account id. Then add one custom rule in Cloudflare that blocks the list.</span>';
    return;
  }
  const state = edge.state ? ` <span>Last sync</span>: ${escHtml(edge.state)}${edge.why ? ' — ' + escHtml(edge.why) : ''}` : '';
  el.innerHTML = `<span>Cloudflare is set up. Your zone needs one custom rule with the action Block and this expression:</span> <code>(ip.src in $${escHtml(edge.list)})</code>${state}`;
}

function _ahPaintSettings(d) {
  const box = document.getElementById('aihunt-settings');
  if (!box) return;
  box.hidden = !d.editable;
  if (!d.editable || !d.settings) return;
  _ahEdgeNote(d.edge);
  if (_ahDirty) return;
  const s = d.settings;
  for (const [id, key, kind] of _AH_FIELDS) {
    const el = document.getElementById(id);
    if (!el) continue;
    if (kind === 'bool') el.checked = !!s[key];
    else el.value = s[key] === undefined ? '' : s[key];
  }
  const ignore = document.getElementById('aihunt-ignore');
  if (ignore) ignore.value = (s.ignore || []).join('\n');
  const keyBox = document.getElementById('aihunt-api-key');
  if (keyBox) keyBox.value = '';
  const note = document.getElementById('aihunt-key-note');
  if (note) note.textContent = s.api_key_set ? 'A key is saved. Leave the box empty to keep it.' : '';
  const hosts = document.getElementById('aihunt-hosts');
  if (hosts) {
    const wanted = new Set(s.hosts || []);
    hosts.innerHTML = (d.hosts || []).map(h =>
      `<label class="form-label"><input type="checkbox" data-aihunt-host="${escAttr(h.id)}"${wanted.has(h.id) ? ' checked' : ''}> <span>${escHtml(h.name)}</span></label> `).join('');
    const find = document.getElementById('aihunt-host-filter');
    if (find) filterRows(find);                  // a redraw keeps the filter that is typed
  }
  _ahShowRows();
}

async function loadAiHunt() {
  if (!document.getElementById('aihunt-wrap')) return;
  _ahRegister();
  const seq = ++_ahSeq;
  const d = await api('GET', '/ai-hunt').catch(() => null);
  if (seq !== _ahSeq) return;
  if (!d || d.error) {
    const el = document.getElementById('aihunt-status');
    if (el) el.textContent = 'The AI hunt could not be loaded.';
    return;
  }
  _ahAddresses = [];
  _ahRows = (d.findings || []).map(f => Object.assign({ _editable: d.editable }, f));
  _ahStatus(d);
  tableCtl.render('aihunt', _ahRows);
  const clearAll = document.getElementById('aihunt-clear-findings');
  if (clearAll) clearAll.classList.toggle('d-none', !d.editable || !_ahRows.length);
  const debug = document.getElementById('aihunt-debug');
  if (debug) debug.hidden = !d.editable;
  if (d.editable) tableCtl.render('aihunt-log', d.log || []);
  _ahPaintSettings(d);
}

function aiHuntEnter() {
  if (Date.now() - _ahAt < 4000) return;     // showPage and the module gate both pass through here
  _ahAt = Date.now();
  loadAiHunt();
}

async function aiHuntSave() {
  const settings = {};
  for (const [id, key, kind] of _AH_FIELDS) {
    const el = document.getElementById(id);
    if (!el) continue;
    if (kind === 'bool') settings[key] = !!el.checked;
    else if (kind === 'int') { if (el.value !== '') settings[key] = Number(el.value); }
    else settings[key] = el.value;
  }
  settings.ignore = document.getElementById('aihunt-ignore').value;
  settings.api_key = document.getElementById('aihunt-api-key').value;
  settings.hosts = [...document.querySelectorAll('#aihunt-hosts [data-aihunt-host]')].filter(el => el.checked).map(el => el.dataset.aihuntHost);
  if (settings.enabled && settings.auto_block) {
    const ok = await uiConfirm({ title: 'Block addresses automatically?', message: 'The hunt will block addresses without asking you. A model can be wrong, and log lines are partly written by whoever attacks. Check your ignore list first.', confirmText: 'Save', danger: true });
    if (!ok) return;
  }
  const r = await api('POST', '/ai-hunt/settings', { settings });
  if (!r || r.error) { failToast(r); return; }
  _ahDirty = false;
  toast('Saved', 'success');
  await loadAiHunt();
}

async function aiHuntRun() {
  const r = await api('POST', '/ai-hunt/run', {});
  if (!r || r.error) { failToast(r); return; }
  toast('The scheduler reads one host at a time. Findings appear here.', 'success');
}

async function aiHuntIgnore(i) {
  const ip = _ahAddresses[Number(i)];
  if (!ip) return;
  const ok = await uiConfirm({ title: ip, message: 'This address goes on the ignore list, and what the hunt blocked for it is lifted.', confirmText: 'Ignore' });
  if (!ok) return;
  const r = await api('POST', '/ai-hunt/ignore', { ip });
  if (!r || r.error) { failToast(r); return; }
  _ahDirty = false;
  toast(r.kept ? 'Saved. A host did not accept the unblock command, so its block stays listed.' : 'Saved', r.kept ? 'warning' : 'success');
  await loadAiHunt();
}

async function _ahClear(body, title, message, confirmText) {
  const ok = await uiConfirm({ title, message, confirmText, danger: true });
  if (!ok) return;
  const r = await api('POST', '/ai-hunt/clear', body);
  if (!r || r.error) { failToast(r); return; }
  await loadAiHunt();
}

function aiHuntDismiss(id) {
  return _ahClear({ id: String(id) }, 'Dismiss this finding?', 'The finding is removed and its alert is closed. A block it made stays until it expires.', 'Dismiss');
}

function aiHuntClear(what) {
  if (what === 'log') return _ahClear({ what }, 'Clear the debug log?', 'Every entry of the debug log is removed.', 'Clear');
  return _ahClear({ what: 'findings' }, 'Clear all findings?', 'Every finding is removed and its alert is closed. Blocks stay until they expire.', 'Clear all');
}
