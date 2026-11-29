// ══════════════════════════════════════════════════════════════════════════════
//  Custom monitoring scripts + host configuration management
//  Split out of app.js (v3.13.0). Classic script — shares the global scope with
//  app.js (loaded first); calls core helpers (api, escHtml, toast, openModal, …)
//  at runtime. Not a module — do not wrap in an IIFE.
// ══════════════════════════════════════════════════════════════════════════════

// ─── v2.5.0: Custom Monitoring Scripts ────────────────────────────────────────

let _csData = null;       // {results: [...], scripts: [...]} from server
let _csDevices = null;    // device list for the device picker

// Called by showPage('custom-scripts', ...)
function loadCustomScripts() {
  renderCustomScriptsLoading();
  Promise.all([
    api('GET', '/custom-scripts/results'),
    api('GET', '/devices?slim=1'),
  ]).then(([resultsData, devicesData]) => {
    if (!resultsData) return;
    _csData = resultsData;
    _csDevices = devicesData ? (devicesData.devices || devicesData) : [];
    renderCustomScriptsPage();
    loadMonitoringProfiles();
  }).catch(() => {
    const tbody = document.getElementById('cs-results-tbody');
    if (tbody) tbody.innerHTML = '<tr><td colspan="8" class="empty-state-error">Failed to load. Refresh to retry.</td></tr>';
  });
}

// ── #1: monitoring profiles — named bundles of scripts applied to assets ──────
async function loadMonitoringProfiles() {
  const el = document.getElementById('cs-profiles-list');
  if (!el) return;
  const data = await api('GET', '/monitoring-profiles');
  const profiles = (data && data.profiles) || [];
  const nameById = {}; (_csData?.scripts || []).forEach(s => { nameById[s.id] = s.name; });
  if (!profiles.length) { el.innerHTML = '<div class="empty-state"><div class="empty-icon">' + _icon('layers', 28) + '</div><div class="empty-title">No profiles yet</div><div class="empty-text">Bundle a set of scripts into a reusable host profile, then apply it to a host, group, or tag.</div></div>'; return; }
  el.innerHTML = profiles.map(p => {
    const names = (p.script_ids || []).map(id => nameById[id] || id).join(', ');
    return `<div class="row-8-center mb-6 flex-between">
      <div><strong>${escHtml(p.name)}</strong> <span class="fs-12 c-muted">${plural((p.script_ids||[]).length, 'script', 'scripts')}: ${escHtml(names)}</span></div>
      <div class="row-6">
        <button class="btn-icon cell-sm" data-action="openProfileApply" data-arg="${escAttr(p.id)}" data-arg2="${escAttr(p.name)}">Apply</button>
        <button class="btn-icon cell-sm c-danger-outline" data-action="deleteProfile" data-arg="${escAttr(p.id)}" data-arg2="${escAttr(p.name)}">Delete</button>
      </div></div>`;
  }).join('');
}
function openProfileCreate() {
  document.getElementById('cs-profile-name').value = '';
  const box = document.getElementById('cs-profile-scripts');
  const scripts = _csData?.scripts || [];
  box.innerHTML = scripts.length
    ? scripts.map(s => `<label class="row-6-center"><input type="checkbox" class="cs-prof-script" value="${escAttr(s.id)}"> ${escHtml(s.name)}</label>`).join('')
    : '<div class="meta-sm-nm">No scripts yet — create scripts first.</div>';
  openModal('cs-profile-create-modal');
}
async function saveProfile() {
  const name = document.getElementById('cs-profile-name').value.trim();
  if (!name) { toast('Name required', 'error', {transient: true}); return; }
  const ids = Array.from(document.querySelectorAll('.cs-prof-script:checked')).map(c => c.value);
  if (!ids.length) { toast('Select at least one script', 'error', {transient: true}); return; }
  const r = await api('POST', '/monitoring-profiles', { name, script_ids: ids });
  if (r?.ok) { toast('Profile created', 'success'); closeModal('cs-profile-create-modal'); loadMonitoringProfiles(); }
  else failToast(r);
}
let _csProfileSelDevs = new Set();   // selected device ids for apply
function openProfileApply(pid, name) {
  document.getElementById('cs-profile-apply-id').value = pid;
  document.getElementById('cs-profile-apply-sub').textContent = `Assign every script in "${name}" to the selected assets.`;
  document.getElementById('cs-profile-dev-search').value = '';
  document.getElementById('cs-profile-dev-results').innerHTML = '';
  _csProfileSelDevs = new Set();
  _renderProfileChips();
  openModal('cs-profile-apply-modal');
  const inp = document.getElementById('cs-profile-dev-search');
  inp.oninput = () => _renderProfileDevResults(inp.value);
}
function _renderProfileDevResults(term) {
  const q = (term || '').toLowerCase().trim();
  const box = document.getElementById('cs-profile-dev-results');
  if (!q) { box.innerHTML = ''; return; }
  const matches = (_csDevices || []).filter(d =>
    (d.name||'').toLowerCase().includes(q) || (d.ip||'').toLowerCase().includes(q) ||
    (d.group||'').toLowerCase().includes(q) || (d.hostname||'').toLowerCase().includes(q)
  ).slice(0, 25);
  box.innerHTML = matches.map(d =>
    `<div class="pointer p-6" data-action="pickProfileDev" data-arg="${escAttr(d.id)}" data-arg2="${escAttr(d.name)}" tabindex="0">${escHtml(d.name)} <span class="meta-sm-nm">${escHtml(d.ip||'')} ${escHtml(d.group||'')}</span></div>`
  ).join('') || '<div class="meta-sm-nm">No matches.</div>';
}
function pickProfileDev(id) {
  _csProfileSelDevs.add(String(id));
  document.getElementById('cs-profile-dev-search').value = '';
  document.getElementById('cs-profile-dev-results').innerHTML = '';
  _renderProfileChips();
}
function _renderProfileChips() {
  const box = document.getElementById('cs-profile-dev-chips');
  const byId = {}; (_csDevices || []).forEach(d => { byId[String(d.id)] = d.name; });
  if (!_csProfileSelDevs.size) { box.innerHTML = '<span class="meta-sm-nm">No assets selected yet.</span>'; return; }
  box.innerHTML = Array.from(_csProfileSelDevs).map(id =>
    `<span class="group-badge">${escHtml(byId[id] || id)} <button aria-label="Remove" class="btn-icon cell-sm" data-action="unpickProfileDev" data-arg="${escAttr(id)}"><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="12" height="12" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button></span>`).join('');
}
function unpickProfileDev(id) { _csProfileSelDevs.delete(String(id)); _renderProfileChips(); }
async function applyProfile() {
  const pid = document.getElementById('cs-profile-apply-id').value;
  const ids = Array.from(_csProfileSelDevs);
  if (!ids.length) { toast('Select at least one asset', 'error', {transient: true}); return; }
  const r = await api('POST', '/monitoring-profiles/apply', { profile_id: pid, device_ids: ids });
  if (r?.ok) { toast(`Applied ${plural(r.scripts_applied, 'script', 'scripts')} to ${plural(r.devices, 'host', 'hosts')}`, 'success'); closeModal('cs-profile-apply-modal'); }
  else failToast(r);
}
async function deleteProfile(id, name) {
  // v6.3.0 (UX): undoable deferred delete — assigned scripts stay assigned, so
  // the profile record is safe to defer-commit with Undo.
  undoableDelete({
    label: name ? `Profile “${name}” deleted` : 'Profile deleted',
    hide: () => _hideRowByAction('deleteProfile', id),
    commit: () => api('DELETE', '/monitoring-profiles/' + encodeURIComponent(id)),
    undo: () => loadMonitoringProfiles(),
    after: () => loadMonitoringProfiles(),
  });
}

function renderCustomScriptsLoading() {
  const tbody = document.getElementById('cs-results-tbody');
  if (tbody) tbody.innerHTML = _skeletonRows(8);   // v6.2.2: skeleton, not bare text
}

function renderCustomScriptsPage() {
  if (!_csData) return;
  const filterText = (document.getElementById('cs-filter')?.value || '').toLowerCase();
  const statusFilter = document.getElementById('cs-status-filter')?.value || 'all';

  let rows = _csData.results || [];
  if (filterText) {
    rows = rows.filter(r =>
      r.script_name.toLowerCase().includes(filterText) ||
      r.device_name.toLowerCase().includes(filterText) ||
      (r.group || '').toLowerCase().includes(filterText) ||
      (r.output || '').toLowerCase().includes(filterText)
    );
  }
  if (statusFilter === 'fail') rows = rows.filter(r => !r.ok);
  if (statusFilter === 'ok')   rows = rows.filter(r => r.ok);
  if (statusFilter === 'warning') rows = rows.filter(r => r.state === 'warning');

  tableCtl.wireSortOnly('cs-results-thead', 'cs_results', renderCustomScriptsPage);
  rows = tableCtl.sortRows('cs_results', rows, (r) => ({
    script_name: (r.script_name || '').toLowerCase(),
    device_name: (r.device_name || '').toLowerCase(),
    group:       (r.group || '').toLowerCase(),
    ok:          _csStateRank(r),
    output:      (r.output || '').toLowerCase(),
    ran_at:      r.ran_at || 0,
    duration_ms: r.duration_ms || 0,
  }));

  // Stats
  const allRows = _csData.results || [];
  const failing = allRows.filter(r => !r.ok).length;
  const allOk   = allRows.filter(r => r.ok).length;
  const scripts  = _csData.scripts || [];

  document.getElementById('cs-stat-total').textContent   = scripts.length;
  document.getElementById('cs-stat-running').textContent = allRows.length;
  document.getElementById('cs-stat-fail').textContent    = failing;
  document.getElementById('cs-stat-ok').textContent      = allOk;

  const tbody = document.getElementById('cs-results-tbody');
  if (!tbody) return;

  // Also show scripts that have never run (no results yet) — always visible and deletable
  const allScripts = _csData.scripts || [];
  const scriptIdsWithResults = new Set(rows.map(r => r.script_id));
  const noResultRows = allScripts
    .filter(s => s.id && !scriptIdsWithResults.has(s.id))
    .filter(s => {
      const n = s.name || '';
      return !filterText || n.toLowerCase().includes(filterText);
    })
    .filter(() => statusFilter === 'all');

  const noResultHtml = noResultRows.map(s => {
    const sid = escAttr(s.id);   // safe: IDs are cs_hexhex, no special chars
    return `<tr class="isl-598" data-placeholder="1">
      <td class="fw-500">${escHtml(s.name)}</td>
      <td colspan="5" class="isl-599">No results yet — waiting for next run cycle</td>
      <td></td>
      <td class="nowrap">
        <button class="btn-icon isl-600"
            data-action="openCustomScriptModal" data-arg="${sid}" >Edit</button>
        <button class="btn-icon isl-601"
            data-action="csDeleteScript" data-arg="${sid}" >Delete</button>
      </td>
    </tr>`;
  }).join('');

  if (!rows.length && !noResultRows.length) {
    tbody.innerHTML = `<tr><td colspan="8" class="empty-state">${
      filterText || statusFilter !== 'all' ? 'No results match the filter.' : 'No custom script results yet. Assign a script to a host and wait one run cycle (5 min).'
    }</td></tr>`;
    return;
  }

  tbody.innerHTML = noResultHtml + rows.map(r => {
    const statusBadge = _csStateBadge(r);
    const output = (r.output || '').trim();
    // a script read as a plugin shows the line it printed, not the whole output, and its performance values
    const shown = (r.mode === 'nagios' && r.status_text) ? r.status_text : output;
    const outputSnippet = (shown.length > 80
      ? escHtml(shown.slice(0, 80)) + '<span class="c-muted">…</span>'
      : escHtml(shown || '—')) + _csPerfHtml(r);
    const ranAt = timeAgoHtml(r.ran_at, {empty: '—'});
    const dur   = r.duration_ms ? `${r.duration_ms} ms` : '—';
    const changedAgo = r.changed_at
      ? `<span title="Status changed ${_fmtAbsTs(r.changed_at)}" class="isl-602">changed ${_reltime(r.changed_at)}</span>`
      : '';
    return `<tr>
      <td class="fw-500">${escHtml(r.script_name)}</td>
      <td>${escHtml(r.device_name)}</td>
      <td class="hint">${r.group ? `<span class="group-badge">${escHtml(r.group)}</span>` : '—'}</td>
      <td class="ta-center">${statusBadge}<br>${changedAgo}</td>
      <td class="isl-603"><a href="#" data-action-btn="_csOutputFromStore" data-prevent-default
          data-store-key="${_storeEvtData([r.script_name, r.device_name, output])}"
          title="Click for full output">${outputSnippet}</a></td>
      <td class="meta-sm-nm">${ranAt}</td>
      <td class="isl-604">${dur}</td>
      <td class="nowrap">
        <button class="btn-icon isl-600"
            data-action="openCustomScriptModal" data-arg="${escAttr(r.script_id)}" >Edit</button>
        <button class="btn-icon isl-601"
            data-action="csDeleteScript" data-arg="${escAttr(r.script_id)}" >Delete</button>
      </td>
    </tr>`;
  }).join('');
}

// 7.4.9: a script read as a Nagios plugin has four states; a pass-or-fail script keeps OK and FAIL.
function _csStateRank(r) {
  return ({ ok: 3, warning: 2, unknown: 1, critical: 0 })[r.state] ?? (r.ok ? 3 : 0);
}
function _csStateBadge(r) {
  const plugin = r.mode === 'nagios';
  const st = r.state || (r.ok ? 'ok' : 'critical');
  if (st === 'ok') return '<span class="c-green-bold">● OK</span>';
  if (st === 'warning') return '<span class="c-amber-bold">● WARN</span>';
  if (st === 'unknown') return '<span class="c-muted">● UNKNOWN</span>';
  return `<span class="c-red-bold">● ${plugin ? 'CRIT' : 'FAIL'}</span>`;
}
function _csPerfHtml(r) {
  const perf = Array.isArray(r.perf) ? r.perf : [];
  if (!perf.length) return '';
  const first = perf.slice(0, 3).map(p => {
    const v = (p.value === null || p.value === undefined) ? 'U' : String(p.value);
    return `${escHtml(p.label)}=${escHtml(v)}${escHtml(p.uom || '')}`;
  }).join(' · ');
  const more = perf.length > 3 ? ` +${perf.length - 3}` : '';
  return `<div class="meta-sm-nm" data-no-i18n>${first}${more}</div>`;
}

function openCsOutput(scriptName, deviceName, output) {
  document.getElementById('cs-output-title').textContent = `${scriptName} — ${deviceName}`;
  document.getElementById('cs-output-body').textContent = output || '(no output)';
  // v5.8.0: offer an AI "Explain output" button when there's real output. The
  // output can be large, so we stash the context + read the text from the DOM at
  // click time rather than stuffing KB into a data-arg. CSP-safe (data-action).
  window._csOutputCtx = { scriptName, deviceName };
  const ai = document.getElementById('cs-output-ai');
  if (ai) ai.innerHTML = (output && output.trim())
    ? `<button class="btn-secondary btn-xs" data-action="aiExplainOutputBtn" title="AI: explain this command output">${_icon('sparkles', 14)} Explain output</button>`
    : '';
  openModal('cs-output-modal');
}
function aiExplainOutputBtn() {
  const ctx = window._csOutputCtx || {};
  const output = document.getElementById('cs-output-body')?.textContent || '';
  aiExplainOutput(ctx.deviceName || '', ctx.scriptName || 'command', output);
}

// ── Script create / edit modal ─────────────────────────────────────────────

async function openCustomScriptModal(scriptId) {
  // Reset modal
  document.getElementById('cs-modal-title').textContent = scriptId ? 'Edit script' : 'New script';
  document.getElementById('cs-modal-id').value   = scriptId || '';
  document.getElementById('cs-modal-name').value  = '';
  document.getElementById('cs-modal-desc').value  = '';
  document.getElementById('cs-modal-body').value  = '';
  document.getElementById('cs-modal-mode').value  = 'exit';
  document.getElementById('cs-ai-prompt').value   = '';
  document.getElementById('cs-ai-status').textContent = '';
  document.getElementById('cs-modal-delete-btn').style.display = scriptId ? 'block' : 'none';

  // If editing, fetch the script body (list view omits it)
  if (scriptId) {
    const s = await api('GET', `/custom-scripts/${scriptId}`);
    if (s) {
      document.getElementById('cs-modal-name').value = s.name || '';
      document.getElementById('cs-modal-desc').value = s.description || '';
      document.getElementById('cs-modal-body').value = s.body || '';
      document.getElementById('cs-modal-mode').value = s.mode === 'nagios' ? 'nagios' : 'exit';
    }
  }

  await _buildCsDevicePicker(scriptId);

  openModal('custom-script-modal');
}

async function _buildCsDevicePicker(scriptId) {
  const container = document.getElementById('cs-device-picker');
  if (!container) return;
  container.innerHTML = '<span class="hint">Loading hosts…</span>';

  // Get assigned_devices for this script (if editing) — always fetch so
  // we don't need _csData to be loaded first.
  let assigned = [];
  if (scriptId) {
    try {
      const full = await api('GET', `/custom-scripts/${scriptId}`);
      if (full) assigned = full.assigned_devices || [];
    } catch (_) {}
  }

  // Use cached device list if available; otherwise fetch fresh.
  let devs = _csDevices;
  let fetchFailed = false;
  if (!devs || !devs.length) {
    try {
      const fetched = await api('GET', '/devices?slim=1');
      devs = Array.isArray(fetched) ? fetched : (fetched && fetched.devices) ? fetched.devices : [];
      if (devs.length) _csDevices = devs; // cache for next time
    } catch (_) {
      devs = [];
      fetchFailed = true;  // distinguish a load error from an empty fleet
    }
  }

  const agentDevs = (devs || []).filter(d => !d.agentless);
  if (!agentDevs.length) {
    container.innerHTML = fetchFailed
      ? '<span class="hint">Could not load hosts — check your connection and reopen.</span>'
      : '<span class="hint">No hosts enrolled.</span>';
    return;
  }

  container.innerHTML = agentDevs.map(d => {
    const devId  = d.device_id || d.id;
    const checked = assigned.includes(devId) ? 'checked' : '';
    const grp = d.group || '';
    // data-search carries name+group lowercased so the filter is one cheap
    // substring test per row (no re-reading the DOM text each keystroke).
    const hay = ((d.name || devId) + ' ' + grp).toLowerCase();
    return `<label class="isl-605 cs-device-row" data-search="${escAttr(hay)}">
      <input type="checkbox" class="cs-device-cb isl-606" value="${escAttr(devId)}" ${checked}>
      ${escHtml(d.name || devId)}
      ${grp ? `<span class="group-badge fs-10">${escHtml(grp)}</span>` : ''}
    </label>`;
  }).join('');

  // Wire the search box + live count (idempotent — reset value, (re)bind).
  const search = document.getElementById('cs-device-search');
  if (search) {
    search.value = '';
    search.oninput = _filterCsDevices;
  }
  container.onchange = _updateCsDeviceCount; // keep count live on box toggles
  _updateCsDeviceCount();
}

// Filter the assign-devices list by name/group as the operator types, and
// keep the "N of M selected" count live. Hidden rows stay checked — filtering
// is a view, not a deselect.
function _filterCsDevices() {
  const search = document.getElementById('cs-device-search');
  const q = (search ? search.value : '').trim().toLowerCase();
  document.querySelectorAll('#cs-device-picker .cs-device-row').forEach(row => {
    const hit = !q || (row.dataset.search || '').includes(q);
    row.classList.toggle('d-none', !hit);
  });
  _updateCsDeviceCount();
}

function _updateCsDeviceCount() {
  const el = document.getElementById('cs-device-count');
  if (!el) return;
  const all = document.querySelectorAll('#cs-device-picker .cs-device-cb');
  const sel = document.querySelectorAll('#cs-device-picker .cs-device-cb:checked').length;
  const vis = document.querySelectorAll('#cs-device-picker .cs-device-row:not(.d-none)').length;
  const filtered = vis !== all.length;
  el.textContent = `${sel} of ${all.length} selected` + (filtered ? ` · ${vis} shown` : '');
}

// Select-all / Clear act on the *visible* (filtered) rows only — so you can
// search "web", Select all, search "db", Select all, etc.
function csDeviceSelectAll() {
  document.querySelectorAll('#cs-device-picker .cs-device-row:not(.d-none) .cs-device-cb')
    .forEach(cb => { cb.checked = true; });
  _updateCsDeviceCount();
}
function csDeviceClear() {
  document.querySelectorAll('#cs-device-picker .cs-device-row:not(.d-none) .cs-device-cb')
    .forEach(cb => { cb.checked = false; });
  _updateCsDeviceCount();
}
window.csDeviceSelectAll = csDeviceSelectAll;
window.csDeviceClear = csDeviceClear;

async function saveCustomScript() {
  const sid   = document.getElementById('cs-modal-id').value;
  const name  = document.getElementById('cs-modal-name').value.trim();
  const desc  = document.getElementById('cs-modal-desc').value.trim();
  const body  = document.getElementById('cs-modal-body').value.trim();
  const assigned = [...document.querySelectorAll('.cs-device-cb:checked')].map(cb => cb.value);

  if (!name) { toast('Script name is required', 'error', {transient: true}); return; }
  if (!body) { toast('Script body is required', 'error', {transient: true}); return; }

  const mode = document.getElementById('cs-modal-mode').value === 'nagios' ? 'nagios' : 'exit';
  const payload = { name, description: desc, body, assigned_devices: assigned, mode };
  let result;
  if (sid) {
    result = await api('PUT', `/custom-scripts/${sid}`, payload);
  } else {
    result = await api('POST', '/custom-scripts', payload);
  }
  if (!result) return;
  closeModal('custom-script-modal');
  toast(sid ? 'Script updated' : 'Script created', 'success');
  loadCustomScripts();
}

async function deleteCustomScript() {
  const sid  = document.getElementById('cs-modal-id').value;
  const name = document.getElementById('cs-modal-name').value;
  if (!sid) return;
  if (!await uiConfirm(`Delete script "${name}"? This removes it from all hosts.`)) return;
  const r = await api('DELETE', `/custom-scripts/${sid}`);
  if (!r) return;
  closeModal('custom-script-modal');
  toast('Script deleted', 'success');
  loadCustomScripts();
}

// Standalone delete — called from table row buttons. Looks up name from cache.
async function csDeleteScript(sid) {
  const script = (_csData && _csData.scripts || []).find(s => s.id === sid);
  const name   = script ? script.name : sid;
  if (!await uiConfirm(`Delete script "${name}"? This removes it from all hosts.`)) return;
  const r = await api('DELETE', `/custom-scripts/${sid}`);
  if (!r) return;
  toast('Script deleted', 'success');
  loadCustomScripts();
}

// ── AI generation ──────────────────────────────────────────────────────────

async function csGenerateWithAI() {
  const prompt = document.getElementById('cs-ai-prompt').value.trim();
  if (!prompt) { toast('Describe what the script should check', 'error'); return; }

  // No hand-rolled disable: the delegated dispatcher's _btnInflight already
  // disables #cs-ai-btn, shows the spinner + aria-busy and restores on BOTH
  // resolve and reject. Setting it here suppressed all of that — _btnInflight
  // bails when the button is already disabled by the time the handler yields.
  const status = document.getElementById('cs-ai-status');
  status.textContent = 'Generating…';
  status.style.color = 'var(--accent)';

  try {
    const resp = await api('POST', '/ai/chat', {
      system:     'generate_script',
      messages:   [{ role: 'user', content:
        `Write a bash monitoring script for RemotePower custom script checks.\n\n` +
        `Monitoring contract (MUST follow):\n` +
        `- Exit code 0 = OK (check passed)\n` +
        `- Exit code non-zero = FAIL (check failed)\n` +
        `- Runs as root on the agent host\n` +
        `- Hard timeout: 30 seconds — finish well within that\n` +
        `- stdout + stderr are merged and captured (max 4 KB shown)\n` +
        `- Print one clear status line so the operator knows what happened\n\n` +
        `Task: ${prompt}\n\n` +
        `Return ONLY the bash script. No markdown, no explanation, no code fences.`
      }],
      max_tokens: 1500,
      context:    'custom_script_generate',
    });
    if (!resp) throw new Error('No response');
    // A refusal RESOLVES with {error}, so this used to fall through to "Empty
    // response from AI" — blaming the model for something the server declined.
    if (resp.error) throw new Error(resp.error);
    const text = (resp.text || resp.content || '').trim();
    if (!text) throw new Error('Empty response from AI');

    // Strip markdown code fences if the model wrapped despite instructions
    const cleaned = text.replace(/^```(?:bash|sh)?\n?/m, '').replace(/\n?```$/m, '').trim();
    document.getElementById('cs-modal-body').value = cleaned;
    status.textContent = '✓ Script generated — review before saving';
    status.style.color = 'var(--green-ink)';
  } catch (e) {
    status.textContent = `✗ ${e.message || 'AI generation failed'}`;
    status.style.color = 'var(--red-ink)';
  }
}

// v7.4.0: was a private copy of timeAgo (English "just now", and the
// operator's absolute-time setting never reached it).
function _reltime(ts) { return timeAgo(ts, { empty: '', clamp: true }); }

// ─── v2.6.0: Host Configuration Management ────────────────────────────────────

let _hcData    = null;   // {desired, current, drift, desired_at, current_collected_at}
let _hcDevId   = null;
let _hcDevName = null;
const HC_TEXT_SECTIONS    = ['repos','netplan','nmcli','resolv_conf','hosts','sudoers','motd','logrotate','cron'];

// ── Open modal ─────────────────────────────────────────────────────────────

async function openHostConfigModal(devId, devName) {
  _hcDevId   = devId;
  _hcDevName = devName;
  document.getElementById('hc-device-name').textContent = devName;
  document.getElementById('hc-device-id').value         = devId;

  hcShowTab('repos', document.querySelector('.hc-tab'));
  _hcData = null;
  _hcClearAll();
  openModal('host-config-modal');

  const data = await api('GET', `/devices/${devId}/host-config`);
  if (!data) return;
  _hcData = data;

  // v3.4.0: reflect the per-device enforce opt-in + its warning banner.
  const applyCb = document.getElementById('hc-apply-enabled');
  if (applyCb) { applyCb.checked = !!data.apply_enabled; _hcToggleApplyWarn(); }
  const enfCb = document.getElementById('hc-enforce-drift');
  if (enfCb) enfCb.checked = !!data.enforce;

  const desired = data.desired || {};
  const current = data.current || {};

  // For each section: use desired if set, otherwise fall back to current
  // so the editor is always pre-filled if we have any data at all.
  const merged = {};
  const ALL_SECTIONS = ['repos','netplan','nmcli','resolv_conf','hosts',
                        'sudoers','motd','logrotate','cron','services','users','groups'];
  ALL_SECTIONS.forEach(s => {
    const d = desired[s];
    const c = current[s];
    const hasDesired = d !== undefined && d !== null &&
                       (Array.isArray(d) ? d.length > 0 : d !== '');
    merged[s] = hasDesired ? d : (c !== undefined ? c : d);
  });
  _hcPopulateAll(merged);
  _hcShowDrift(data.drift || {});

  // Show a subtle info note if we're showing current (no desired saved yet)
  const hasAnyDesired = Object.keys(desired).length > 0;
  if (!hasAnyDesired && Object.keys(current).length > 0) {
    const ts = data.current_collected_at
      ? timeAgo(data.current_collected_at)
      : 'unknown time';
    const infoBanner = document.getElementById('hc-info-banner');
    if (infoBanner) {
      infoBanner.style.display = 'block';
      // 8.0.2: one sentence, written whole, so the translation can put the time wherever its language wants it (a time written into the middle of a sentence cannot be moved)
      const infoLine = document.getElementById('hc-info-line');
      if (infoLine) infoLine.textContent = 'ℹ Showing live data from agent (collected ' + ts + ') — no desired config saved yet.';
    }
  }
}

function _hcClearAll() {
  HC_TEXT_SECTIONS.forEach(s => {
    const el = document.getElementById(`hc-text-${s}`);
    if (el) el.value = '';
    const d = document.getElementById(`hc-drift-${s}`);
    if (d) d.textContent = '';
  });
  document.getElementById('hc-text-services').value = '';
  document.getElementById('hc-drift-services').textContent = '';
  document.getElementById('hc-users-list').innerHTML = '';
  document.getElementById('hc-drift-users').textContent = '';
  document.getElementById('hc-groups-list').innerHTML = '';
  document.getElementById('hc-drift-groups').textContent = '';
  document.getElementById('hc-drift-banner').style.display = 'none';
  const infoBanner = document.getElementById('hc-info-banner');
  if (infoBanner) infoBanner.style.display = 'none';
}

function _hcPopulateAll(desired) {
  HC_TEXT_SECTIONS.forEach(s => {
    const el = document.getElementById(`hc-text-${s}`);
    if (el) el.value = desired[s] || '';
  });
  // Services: list → textarea (one per line)
  const svcEl = document.getElementById('hc-text-services');
  if (svcEl) svcEl.value = (desired.services || []).join('\n');
  _hcRenderUsers(desired.users || []);
  _hcRenderGroups(desired.groups || []);
}

function _hcShowDrift(drift) {
  const sections = drift.sections || [];
  const banner   = document.getElementById('hc-drift-banner');
  if (sections.length) {
    banner.style.display = 'block';
    document.getElementById('hc-drift-sections').textContent = sections.join(', ');
    sections.forEach(s => {
      const el = document.getElementById(`hc-drift-${s}`);
      if (el) el.textContent = 'drift detected';
    });
  } else {
    banner.style.display = 'none';
  }
}

// ── Tab switching ──────────────────────────────────────────────────────────

function hcShowTab(section, btn) {
  document.querySelectorAll('.hc-tab').forEach(t => t.classList.remove('active'));
  document.querySelectorAll('.hc-panel').forEach(p => p.style.display = 'none');
  if (btn) btn.classList.add('active');
  const panel = document.getElementById(`hc-panel-${section}`);
  // CSP L1 fallout: hc-panel-* (except the default) have `d-none`
  // in markup so they're hidden on initial paint. `style.display = ''`
  // would only clear the inline attribute; the d-none class would
  // keep the panel hidden. Use explicit 'block' to beat the class.
  if (panel) panel.style.display = 'block';
}

// ── Fetch current from agent ───────────────────────────────────────────────

async function hcFetchCurrent(section) {
  if (!_hcDevId) return;
  const data = await api('GET', `/devices/${_hcDevId}/host-config/current`);
  if (!data) return;
  const current = data.current || {};
  const val = current[section];
  if (val === undefined || val === null) {
    toast(`No current ${section} data yet — press Collect all current and try again in a minute`, 'info');
    return;
  }
  // Populate the appropriate editor
  if (HC_TEXT_SECTIONS.includes(section)) {
    document.getElementById(`hc-text-${section}`).value =
      typeof val === 'string' ? val : JSON.stringify(val, null, 2);
  } else if (section === 'services') {
    document.getElementById('hc-text-services').value =
      Array.isArray(val) ? val.join('\n') : '';
  } else if (section === 'users') {
    _hcRenderUsers(Array.isArray(val) ? val : []);
  } else if (section === 'groups') {
    _hcRenderGroups(Array.isArray(val) ? val : []);
  }
  const ts = data.current_collected_at
    ? _fmtAbsTime(data.current_collected_at)
    : 'unknown time';
  toast(`Loaded current ${section} from agent (collected ${ts})`, 'success');
}

// ── Users editor ───────────────────────────────────────────────────────────

function _hcRenderUsers(users) {
  const container = document.getElementById('hc-users-list');
  if (!container) return;
  container.innerHTML = '';
  (users || []).forEach((u, i) => {
    container.appendChild(_hcUserCard(u, i));
  });
}

function _hcUserCard(u, i) {
  const div = document.createElement('div');
  div.className = 'hc-user-card';
  div.dataset.idx = i;
  div.style.cssText = 'background:var(--surface2);border:1px solid var(--border);border-radius:8px;padding:14px;position:relative';
  div.innerHTML = `
    <button data-action="hcRemoveUser" data-arg="${i}" title="Remove user" class="isl-607"><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="12" height="12" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
    <div class="isl-608">
      <div><label class="isl-609">Username</label>
        <input class="form-input fs-12" value="${escAttr(u.name||'')}" data-field="name"></div>
      <div><label class="isl-609">Shell</label>
        <input class="form-input fs-12" value="${escAttr(u.shell||'/bin/bash')}" data-field="shell"></div>
    </div>
    <div class="isl-610"><label class="isl-609">Groups (comma-separated)</label>
      <input class="form-input fs-12" value="${escAttr((u.groups||[]).join(', '))}" data-field="groups"></div>
    <div><label class="isl-609">authorized_keys</label>
      <textarea class="form-textarea isl-611" data-field="authorized_keys">${escHtml(u.authorized_keys||'')}</textarea></div>`;
  return div;
}

function hcAddUser() {
  const container = document.getElementById('hc-users-list');
  const idx = container.querySelectorAll('.hc-user-card').length;
  container.appendChild(_hcUserCard({name:'',shell:'/bin/bash',groups:[],authorized_keys:''}, idx));
}

function hcRemoveUser(idx) {
  const cards = document.querySelectorAll('.hc-user-card');
  if (cards[idx]) cards[idx].remove();
  // Re-index remaining cards. After CSP L1, the remove button uses
  // data-action="hcRemoveUser" data-arg="${i}" instead of an inline
  // onclick, so re-indexing means updating the dataset arg, not the
  // attribute.
  document.querySelectorAll('.hc-user-card').forEach((c, i) => {
    c.dataset.idx = i;
    const btn = c.querySelector('button[data-action="hcRemoveUser"]');
    if (btn) btn.dataset.arg = i;
  });
}

function _hcCollectUsers() {
  const users = [];
  document.querySelectorAll('.hc-user-card').forEach(card => {
    const get = (field) => {
      const el = card.querySelector(`[data-field="${field}"]`);
      return el ? el.value : '';
    };
    const name = get('name').trim();
    if (!name) return;
    const groupsRaw = get('groups').split(',').map(g => g.trim()).filter(Boolean);
    users.push({
      name,
      shell:           get('shell').trim() || '/bin/bash',
      groups:          groupsRaw,
      authorized_keys: get('authorized_keys'),
    });
  });
  return users;
}

// ── Groups editor ──────────────────────────────────────────────────────────

function _hcRenderGroups(groups) {
  const container = document.getElementById('hc-groups-list');
  if (!container) return;
  container.innerHTML = '';
  (groups || []).forEach((g, i) => container.appendChild(_hcGroupRow(g, i)));
}

function _hcGroupRow(g, i) {
  const div = document.createElement('div');
  div.className = 'hc-group-row';
  div.style.cssText = 'display:flex;gap:10px;align-items:center';
  div.innerHTML = `
    <input class="form-input isl-612" placeholder="groupname"
           value="${escAttr(g.name||'')}" data-field="name">
    <input class="form-input isl-613" placeholder="GID (opt)"
           value="${g.gid != null ? escAttr(g.gid) : ''}" data-field="gid" type="number">
    <button aria-label="Remove" data-remove-closest=".hc-group-row" class="isl-614"><svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" width="12" height="12" stroke-linecap="round" stroke-linejoin="round"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>`;
  return div;
}

function hcAddGroup() {
  const container = document.getElementById('hc-groups-list');
  container.appendChild(_hcGroupRow({name:'', gid: null}, container.children.length));
}

function _hcCollectGroups() {
  const groups = [];
  document.querySelectorAll('.hc-group-row').forEach(row => {
    const name = row.querySelector('[data-field="name"]').value.trim();
    if (!name) return;
    const gidRaw = row.querySelector('[data-field="gid"]').value;
    groups.push({ name, gid: gidRaw ? parseInt(gidRaw) : null });
  });
  return groups;
}

// ── Save ───────────────────────────────────────────────────────────────────

async function saveHostConfig() {
  if (!_hcDevId) return;
  const desired = {};

  HC_TEXT_SECTIONS.forEach(s => {
    const el = document.getElementById(`hc-text-${s}`);
    if (el && el.value.trim()) desired[s] = el.value;
  });

  // Services: textarea → list
  const svcEl = document.getElementById('hc-text-services');
  if (svcEl && svcEl.value.trim()) {
    desired.services = svcEl.value.split('\n').map(l => l.trim()).filter(Boolean);
  }

  const users = _hcCollectUsers();
  if (users.length) desired.users = users;

  const groups = _hcCollectGroups();
  if (groups.length) desired.groups = groups;

  // v3.4.0: carry the enforce opt-in. The server only pushes the config for
  // the agent to APPLY when this is on; otherwise it's a drift-monitoring
  // baseline only.
  const enforce = !!document.getElementById('hc-apply-enabled')?.checked;
  desired.apply_enabled = enforce;
  // v3.7.0: corrective enforcement — re-apply only when drift is detected.
  desired.enforce = !!document.getElementById('hc-enforce-drift')?.checked;

  const r = await api('PUT', `/devices/${_hcDevId}/host-config`, desired);
  if (!r) return;
  closeModal('host-config-modal');
  // v6.4.3: the server answers `supported:false` + a `note` when the target is
  // a Windows/macOS host — desired-state APPLY is implemented in the Linux
  // agent only. That refusal shipped in v6.4.2 and was thrown away here, so
  // the operator still read "enforcement ON, agent will apply it" about a
  // machine that ignores the whole feature. Say what actually happened.
  if (r.supported === false) {
    toast(r.note || 'Saved as a policy record — this platform does not apply host config.',
          'warning');
    return;
  }
  toast(enforce
    ? 'Host config saved — enforcement ON, agent will apply it on next poll (~60s).'
    : 'Host config saved as a drift baseline (monitor only — not applied).', 'success');
}

// Show/hide the enforcement warning as the operator toggles it.
function _hcToggleApplyWarn() {
  const on = !!document.getElementById('hc-apply-enabled')?.checked;
  const warn = document.getElementById('hc-apply-warn');
  if (warn) warn.classList.toggle('d-none', !on);
}

// Trigger agent to collect and send all current config sections via exec command
async function hcFetchAllCurrent() {
  if (!_hcDevId) return;
  const btn = document.getElementById('hc-fetch-all-btn');
  btn.disabled = true;
  btn.textContent = 'Requesting…';
  // Queue command via the standard exec endpoint
  const r = await api('POST', '/exec', {
    device_id: _hcDevId,
    cmd: 'remotepower-agent send_current_configs',
  });
  if (!r || !r.ok) {
    toast(r?.error || 'Failed to queue command', 'error');
    btn.disabled = false;
    btn.textContent = 'Collect all current';
    return;
  }
  btn.textContent = 'Queued — refreshing in 75s…';
  toast('Command queued — agent will collect and send config in ~60s', 'success');
  // After one full poll cycle the agent should have run and sent back the data
  setTimeout(async () => {
    const data = await api('GET', `/devices/${_hcDevId}/host-config`);
    if (data) {
      _hcData = data;
      // Populate from current data (what the agent just collected)
      const current = data.current || {};
      if (Object.keys(current).length > 0) {
        _hcPopulateAll(current);
        toast('Current config loaded — review and click Save to apply as desired', 'success');
      } else {
        _hcPopulateAll(data.desired || {});
        toast('Current config loaded from agent', 'success');
      }
      _hcShowDrift(data.drift || {});
    }
    btn.disabled = false;
    btn.textContent = 'Collect all current';
  }, 75000);
}

