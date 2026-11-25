// app-winupdates.js — what Windows Update offers a Windows host and what it has done (8.0.2). Buildless classic script; every symbol is global like the rest of the client JS,
// and it is fetched when the host drawer opens (the lazy map in app.js).
//
//   loadDrawerWinUpdates(id)  fills the drawer's Windows Update section for the host that is open: when the last search ran and how it went, the updates that wait to be
//                             installed (KB numbers, how serious Microsoft rates each one, category, size) and the history Windows Update keeps, newest first
//
// The titles, categories and KB numbers in the answer came from a host, so they are only ever put in the page with escHtml; the server has already cut them and taken the control
// characters out, and a link to a KB article is made of digits and nothing else. A host id never travels through data-arg: the drawer's own host is `_drawerDeviceId`. The section is
// not drawn for a host that is not a Windows one (no request is made) and stays hidden for one that has sent no detail yet.

let _wuSeq = 0;           // the newest request of the drawer: an older answer arrives late and is dropped

const _WU_SEVERITY = {
  critical: ['Critical', 'crit'], important: ['Important', 'warn'], moderate: ['Moderate', ''], low: ['Low', 'ok'], unspecified: ['Unspecified', ''],
};
const _WU_RESULT = {
  succeeded: ['Installed', 'ok'], succeeded_with_errors: ['Installed with errors', 'warn'], failed: ['Failed', 'crit'], aborted: ['Cancelled', 'warn'],
  in_progress: ['In progress', ''], not_started: ['Not started', ''], unknown: ['Unknown', ''],
};
const _WU_WHY = {
  timeout: 'Ran out of time', access: 'Access refused', service: 'Update service not running', network: 'Update server not reachable', unknown: 'Cause not given',
};

// a word from the server is looked up as its own key and nothing else: a word that is not in the table reads as the fallback
function _wuPick(table, key, fallback) {
  return typeof key === 'string' && Object.prototype.hasOwnProperty.call(table, key) ? table[key] : table[fallback];
}

function _wuKbHtml(kbs) {
  return (Array.isArray(kbs) ? kbs : []).filter(k => typeof k === 'string' && /^[0-9]{5,8}$/.test(k)).map(k => {
    const href = _safeHttpHref('https://support.microsoft.com/help/' + k);
    return href
      ? `<a href="${href}" target="_blank" rel="noopener noreferrer" class="mono-12" data-no-i18n>KB${escHtml(k)}</a>`
      : `<span class="mono-12" data-no-i18n>KB${escHtml(k)}</span>`;
  }).join(' ');
}

function _wuPendingHtml(u) {
  const [label, cls] = _wuPick(_WU_SEVERITY, u.severity, 'unspecified');
  const cats = (Array.isArray(u.categories) ? u.categories : []).filter(c => typeof c === 'string' && c).join(', ');
  const size = Number.isFinite(u.size) ? _fmtBytes(u.size) : '';
  const meta = [cats ? `<span data-no-i18n>${escHtml(cats)}</span>` : '', size ? `<span data-no-i18n>${escHtml(size)}</span>` : '',
                u.downloaded === true ? '<span>Downloaded</span>' : ''].filter(Boolean).join(' · ');
  const kb = _wuKbHtml(u.kb);
  return `<div class="app-row"><span class="patch-badge${cls ? ' ' + cls : ''}">${label}</span> <span class="app-name" data-no-i18n>${escHtml(u.title)}</span>`
    + `${kb ? ' ' + kb : ''}${meta ? ` <span class="hint">${meta}</span>` : ''}</div>`;
}

function _wuHistoryHtml(h) {
  const [label, cls] = _wuPick(_WU_RESULT, h.result, 'unknown');
  const removed = h.operation === 'uninstall' ? ' <span class="hint">Removed</span>' : '';
  const kb = _wuKbHtml(h.kb);
  return `<div class="app-row"><span class="hint">${Number.isFinite(h.at) && h.at > 0 ? timeAgoHtml(h.at) : '—'}</span> `
    + `<span class="patch-badge${cls ? ' ' + cls : ''}">${label}</span>${removed} <span class="app-name" data-no-i18n>${escHtml(h.title)}</span>${kb ? ' ' + kb : ''}</div>`;
}

// when the last search ran, how it went, and how many of the pending updates are of each severity
function _wuWhenHtml(search, updates) {
  let html = '';
  if (search && typeof search === 'object' && Number.isFinite(search.at)) {
    const ok = search.ok === true;
    html += `<span class="hint">Last search</span> ${timeAgoHtml(search.at)} <span class="patch-badge ${ok ? 'ok' : 'crit'}">${ok ? 'Worked' : 'Failed'}</span>`;
    if (!ok) html += ` <span class="hint">${_wuPick(_WU_WHY, search.error_class, 'unknown')}</span>`;
    if (search.source === 'wsus') html += ' <span class="hint" data-no-i18n>WSUS</span>';
  }
  const counts = {};
  updates.forEach(u => { const k = Object.prototype.hasOwnProperty.call(_WU_SEVERITY, u.severity) ? u.severity : 'unspecified'; counts[k] = (counts[k] || 0) + 1; });
  Object.keys(_WU_SEVERITY).filter(k => counts[k]).forEach(k => {
    const [label, cls] = _WU_SEVERITY[k];
    html += ` <span class="patch-badge${cls ? ' ' + cls : ''}"><span data-no-i18n>${escHtml(String(counts[k]))}</span> <span>${label}</span></span>`;
  });
  return html;
}

async function loadDrawerWinUpdates(id) {
  const sec = document.getElementById('drawer-winupdates-section');
  if (!sec) return;
  sec.hidden = true;
  const isWindows = /windows/i.test(String((typeof _drawerDeviceData !== 'undefined' && _drawerDeviceData ? _drawerDeviceData.os : '') || ''));
  if (!isWindows) return;
  const seq = ++_wuSeq;
  const r = await api('GET', '/devices/' + encodeURIComponent(id) + '/sysinfo').catch(() => null);
  if (seq !== _wuSeq || (typeof _drawerDeviceId !== 'undefined' && _drawerDeviceId !== id)) return;
  const si = r && !r.error && r.sysinfo && typeof r.sysinfo === 'object' ? r.sysinfo : null;
  const d = si && si.wu_detail && typeof si.wu_detail === 'object' ? si.wu_detail : null;
  if (!d) return;
  const updates = (Array.isArray(d.updates) ? d.updates : []).filter(u => u && typeof u === 'object' && typeof u.title === 'string');
  const history = (Array.isArray(d.history) ? d.history : []).filter(h => h && typeof h === 'object' && typeof h.title === 'string');
  document.getElementById('drawer-winupdates-when').innerHTML = _wuWhenHtml(si.wu_search, updates);
  document.getElementById('drawer-winupdates-pending').innerHTML = updates.length
    ? updates.map(_wuPendingHtml).join('')
    : '<div class="hint">No updates are waiting to be installed.</div>';
  document.getElementById('drawer-winupdates-history').innerHTML = history.length
    ? history.map(_wuHistoryHtml).join('')
    : '<div class="hint">Windows Update has no history on record.</div>';
  sec.hidden = false;
}
