// app-winappcve.js — the CVEs the NVD lists for the Windows applications of a host (8.0.2). Buildless classic script; every symbol is global like the rest of the client JS, and it is
// fetched when the host drawer opens (the lazy map in app.js).
//
//   loadDrawerWinAppCve(id)  fills the drawer's Application CVEs section for the host that is open: how many of its applications were checked and why the others were not, the CVEs found
//                            (the most serious first, each linked to its page at the NVD) and the applications of the host that the check knows
//
// The names and versions in the answer came from a host, so they are only ever put in the page with escHtml; the server has already cut them and kept only ids that look like a CVE id.
// A host id never travels through data-arg: the drawer's own host is `_drawerDeviceId`. The section is not drawn for a host that is not a Windows one (no request is made) and stays
// hidden for one with no list of applications. It never says that nothing was found without saying how much was checked: "none found" is only said of what was checked.

let _wcSeq = 0;           // the newest request of the drawer: an older answer arrives late and is dropped

const _WC_SEV = { critical: ['Critical', 'crit'], high: ['High', 'crit'], medium: ['Medium', 'warn'], low: ['Low', ''], unknown: ['Unknown', ''] };
const _WC_STATE = { checked: ['Checked', 'ok'], no_version: ['No version', ''], no_feed: ['Waiting for NVD data', ''] };
// why an application was not checked, as the end of a sentence that starts with how many
const _WC_WHY = {
  no_catalog: 'not in the list of applications this check knows',
  no_version: 'without a version this check can read',
  no_feed: 'waiting for the first download from the NVD',
};

// a word from the server is looked up as its own key and nothing else: a word that is not in the table reads as the fallback
function _wcPick(table, key, fallback) {
  return typeof key === 'string' && Object.prototype.hasOwnProperty.call(table, key) ? table[key] : table[fallback];
}

function _wcNum(n) {
  return `<span class="fw-500" data-no-i18n>${escHtml(String(Number.isFinite(n) ? n : 0))}</span>`;
}

// the page of a CVE at the NVD; an id that is not shaped like one is shown as text
function _wcCveHtml(id) {
  const text = typeof id === 'string' ? id : '';
  const href = /^CVE-[0-9]{4}-[0-9]{4,19}$/.test(text) ? _safeHttpHref('https://nvd.nist.gov/vuln/detail/' + text) : '';
  return href
    ? `<a href="${href}" target="_blank" rel="noopener noreferrer" class="mono-12" data-no-i18n>${escHtml(text)}</a>`
    : `<span class="mono-12" data-no-i18n>${escHtml(text)}</span>`;
}

function _wcFindingHtml(f) {
  const [label, cls] = _wcPick(_WC_SEV, f.sev, 'unknown');
  const fix = f.fixed_in ? ` <span class="hint">Fixed in</span> <span data-no-i18n>${escHtml(f.fixed_in)}</span>` : '';
  return `<div class="app-row"><span class="patch-badge${cls ? ' ' + cls : ''}">${label}</span> ${_wcCveHtml(f.id)} `
    + `<span class="app-name" data-no-i18n>${escHtml(f.app)}</span>${fix}</div>`;
}

function _wcAppHtml(a) {
  const [label, cls] = _wcPick(_WC_STATE, a.state, 'no_feed');
  const meta = a.state === 'checked' && a.cves > 0 ? ` <span class="hint">CVEs</span> ${_wcNum(a.cves)}` : '';
  return `<div class="app-row"><span class="app-name" data-no-i18n>${escHtml(a.name)}</span> <span class="hint" data-no-i18n>${escHtml(a.version || '')}</span> `
    + `<span class="patch-badge${cls ? ' ' + cls : ''}">${label}</span>${meta}</div>`;
}

// how many of the applications were checked, how many findings of each severity, and when the NVD was last asked
function _wcWhenHtml(res) {
  let html = `<span class="hint">Applications checked</span> <span class="fw-500" data-no-i18n>${escHtml(String(res.checked))} / ${escHtml(String(res.listed))}</span>`;
  Object.keys(_WC_SEV).forEach(k => {
    const n = res.counts && Number.isFinite(res.counts[k]) ? res.counts[k] : 0;
    if (!n) return;
    const [label, cls] = _WC_SEV[k];
    html += ` <span class="patch-badge${cls ? ' ' + cls : ''}"><span data-no-i18n>${escHtml(String(n))}</span> <span>${label}</span></span>`;
  });
  if (res.feed_at) html += ` <span class="hint">Last NVD download</span> ${timeAgoHtml(res.feed_at)}`;
  return html;
}

// what the result says and does not say: the count that was not checked and why, the records that were not matched, a cut list, a download that failed
function _wcNoteHtml(res, feed) {
  let html = '';
  if (res.checked === 0) html += '<div class="hint">None of the applications on this host could be checked, so nothing is said about their vulnerabilities.</div>';
  else if (res.findings_total === 0) html += '<div class="hint">None found in the applications that could be checked.</div>';
  Object.keys(_WC_WHY).forEach(k => {
    const n = res.reasons && Number.isFinite(res.reasons[k]) ? res.reasons[k] : 0;
    if (n) html += `<div class="hint">${_wcNum(n)} <span>${_WC_WHY[k]}</span></div>`;
  });
  const left = res.left_out ? Object.values(res.left_out).reduce((s, n) => s + (Number.isFinite(n) ? n : 0), 0) : 0;
  if (left) html += `<div class="hint"><span>Records that could not be matched, because they depend on something this check does not read or give no version range:</span> ${_wcNum(left)}</div>`;
  if (res.cut === true) html += '<div class="hint">The list of applications is cut: the host has more applications than it sent.</div>';
  if (feed && typeof feed.last_error === 'string' && feed.last_error) {
    html += `<div class="hint c-amber"><span>The last download from the NVD failed. The results come from the last answer that was received.</span> <span data-no-i18n>${escHtml(feed.last_error)}</span></div>`;
  }
  return html;
}

async function loadDrawerWinAppCve(id) {
  const sec = document.getElementById('drawer-winappcve-section');
  if (!sec) return;
  sec.hidden = true;
  const isWindows = /windows/i.test(String((typeof _drawerDeviceData !== 'undefined' && _drawerDeviceData ? _drawerDeviceData.os : '') || ''));
  if (!isWindows) return;
  const seq = ++_wcSeq;
  const r = await api('GET', '/devices/' + encodeURIComponent(id) + '/winapp-cves').catch(() => null);
  if (seq !== _wcSeq || (typeof _drawerDeviceId !== 'undefined' && _drawerDeviceId !== id)) return;
  if (!r || r.error || (r.state !== 'ready' && r.state !== 'pending')) return;
  const when = document.getElementById('drawer-winappcve-when');
  const note = document.getElementById('drawer-winappcve-note');
  const list = document.getElementById('drawer-winappcve-list');
  const apps = document.getElementById('drawer-winappcve-apps');
  const appsHead = document.getElementById('drawer-winappcve-appshead');
  const res = r.state === 'ready' && r.result && typeof r.result === 'object' ? r.result : null;
  if (!res) {
    when.innerHTML = '';
    note.innerHTML = '<div class="hint">The first result for this host is not ready yet. It is worked out about once an hour.</div>';
    list.innerHTML = '';
    apps.innerHTML = '';
    appsHead.hidden = true;
    sec.hidden = false;
    return;
  }
  when.innerHTML = _wcWhenHtml(res);
  note.innerHTML = _wcNoteHtml(res, r.feed);
  const findings = Array.isArray(res.findings) ? res.findings.filter(f => f && typeof f === 'object') : [];
  list.innerHTML = findings.map(_wcFindingHtml).join('')
    + (res.findings_total > findings.length ? '<div class="hint">The list is cut: this host has more findings than are listed here.</div>' : '');
  const known = Array.isArray(res.apps) ? res.apps.filter(a => a && typeof a === 'object') : [];
  appsHead.hidden = !known.length;
  apps.innerHTML = known.map(_wcAppHtml).join('');
  sec.hidden = false;
}
