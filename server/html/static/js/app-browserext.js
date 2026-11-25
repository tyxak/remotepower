// app-browserext.js — the browser extensions of the hosts (8.0.2). Buildless classic script; every symbol is global like the rest of the client JS, and it is fetched when a host
// drawer opens and when a button of the search card is used (the lazy map in app.js).
//
//   loadDrawerBrowserExt(id)  fills the drawer's Browser extensions section for the host that is open: each extension of each account's browsers, whether it is on, and what it may do
//   browserExtSearch()        the card of the Patches page: the extensions of the hosts you can see, one entry for each, found by a part of a name or an id
//
// The names, ids and permissions came from a host, so they are only ever put in the page with escHtml. What each extension may do (the `flags`, and `risky`) is worked out by the
// server and stored with the row, so this page has no copy of that rule. A host id never travels through data-arg: the drawer's own host is `_drawerDeviceId`. The section is not drawn for
// a host that has sent no list.

let _beSeq = 0;           // the newest request of the drawer: an older answer arrives late and is dropped
let _beFindSeq = 0;       // and of the search card

const _BE_BROWSER = { chrome: 'Chrome', edge: 'Edge', brave: 'Brave', chromium: 'Chromium', vivaldi: 'Vivaldi', firefox: 'Firefox', other: 'Other browser' };   // product names: not translated
const _BE_FLAG = {
  all_sites: 'Reads every site', cookies: 'Cookies', native_messaging: 'Talks to a program on the host', request_control: 'Controls traffic',
  debugger: 'Debugs pages', management: 'Manages extensions', history: 'History',
};

// a word from the server is looked up as its own key and nothing else
function _bePick(table, key, fallback) {
  return typeof key === 'string' && Object.prototype.hasOwnProperty.call(table, key) ? table[key] : table[fallback];
}

function _beFlagsHtml(flags, risky) {
  return (Array.isArray(flags) ? flags : []).filter(f => typeof f === 'string' && Object.prototype.hasOwnProperty.call(_BE_FLAG, f))
    .map(f => `<span class="patch-badge${risky ? ' warn' : ''}">${_BE_FLAG[f]}</span>`).join(' ');
}

function _beRowHtml(r) {
  const meta = [_bePick(_BE_BROWSER, r.browser, 'other'), r.user, r.profile, r.version].filter(x => typeof x === 'string' && x).join(' · ');
  const off = r.enabled === false ? ' <span class="hint">Off</span>' : '';
  const flags = _beFlagsHtml(r.flags, r.risky === true);
  return `<div class="app-row"><span class="app-name" data-no-i18n>${escHtml(r.name || r.id)}</span>${off} <span class="hint" data-no-i18n>${escHtml(meta)}</span>${flags ? ' ' + flags : ''}</div>`;
}

async function loadDrawerBrowserExt(id) {
  const sec = document.getElementById('drawer-browserext-section');
  if (!sec) return;
  sec.hidden = true;
  const seq = ++_beSeq;
  const r = await api('GET', '/devices/' + encodeURIComponent(id) + '/sysinfo').catch(() => null);
  if (seq !== _beSeq || (typeof _drawerDeviceId !== 'undefined' && _drawerDeviceId !== id)) return;
  const si = r && !r.error && r.sysinfo && typeof r.sysinfo === 'object' ? r.sysinfo : null;
  const list = si && si.browser_extensions && typeof si.browser_extensions === 'object' ? si.browser_extensions : null;
  if (!list || !Array.isArray(list.items)) return;
  const rows = list.items.filter(x => x && typeof x === 'object' && typeof x.id === 'string');
  const risky = rows.filter(x => x.risky === true).length;
  document.getElementById('drawer-browserext-when').innerHTML =
    `<span class="fw-500" data-no-i18n>${escHtml(String(rows.length))}</span> <span class="hint">Extensions</span>`
    + (risky ? ` <span class="patch-badge warn"><span data-no-i18n>${escHtml(String(risky))}</span> <span>Deserve a look</span></span>` : '')
    + (list.cut === true ? ' <span class="hint">A list was cut: a host has more extensions than it sent.</span>' : '');
  const sorted = rows.slice().sort((a, b) => (b.risky === true) - (a.risky === true) || String(a.name || a.id).toLowerCase().localeCompare(String(b.name || b.id).toLowerCase()));
  document.getElementById('drawer-browserext-list').innerHTML = sorted.length
    ? sorted.map(_beRowHtml).join('')
    : '<div class="hint">This host has no browser extensions.</div>';
  sec.hidden = false;
}

function _beGroupHtml(g) {
  const browsers = (Array.isArray(g.browsers) ? g.browsers : []).map(b => _bePick(_BE_BROWSER, b, 'other')).join(', ');
  const hosts = (Array.isArray(g.sample) ? g.sample : []).map(h => (h && typeof h.name === 'string' ? h.name : '')).filter(Boolean).join(', ');
  const n = Number.isFinite(g.hosts) ? g.hosts : 0;
  const shown = Array.isArray(g.sample) ? g.sample.length : 0;
  const more = n > shown ? ` <span>and</span> <span data-no-i18n>${escHtml(String(n - shown))}</span> <span>more</span>` : '';
  const flags = _beFlagsHtml(g.flags, g.risky === true);
  return `<div class="app-row"><span class="app-name" data-no-i18n>${escHtml(g.name || g.id)}</span> <span class="hint mono-12" data-no-i18n>${escHtml(g.id)}</span>`
    + ` <span class="hint" data-no-i18n>${escHtml(browsers)}</span>${flags ? ' ' + flags : ''}`
    + ` <span class="fw-500" data-no-i18n>${escHtml(String(n))}</span> <span class="hint">Hosts</span>`
    + (hosts ? ` <span class="hint" data-no-i18n>${escHtml(hosts)}</span>${more}` : '') + '</div>';
}

async function browserExtSearch() {
  const out = document.getElementById('be-results');
  if (!out) return;
  const q = (document.getElementById('be-q')?.value || '').trim();
  const risky = !!document.getElementById('be-risky')?.checked;
  const seq = ++_beFindSeq;
  out.innerHTML = '<div class="c-muted">Searching…</div>';
  const r = await api('GET', '/browser-extensions?' + new URLSearchParams({ q, risky: risky ? '1' : '0' }).toString()).catch(() => null);
  if (seq !== _beFindSeq) return;
  if (!r || r.error || !Array.isArray(r.groups)) { out.innerHTML = '<div class="c-red">Search failed.</div>'; return; }
  if (!r.hosts) { out.innerHTML = '<div class="c-muted">No host has reported its extensions yet.</div>'; return; }
  out.innerHTML = (r.cut === true ? '<div class="hint mb-8">A list was cut: a host has more extensions than it sent.</div>' : '')
    + (r.groups.length ? r.groups.map(_beGroupHtml).join('') : '<div class="c-muted">No host has a matching extension.</div>');
}
