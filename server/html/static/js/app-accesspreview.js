// app-accesspreview.js — the Access preview dialog of the Users page (8.0.2): what an account, or a role on its own, can do and see. Buildless classic script; every symbol is global
// like the rest of the client JS, and it is fetched when a button asks for it (the lazy list in app.js).
//
//   accessPreviewUser(arg)   opens the dialog for an account (arg is "au-<name>": a name of digits must not be read as a number)
//   accessPreviewRole(arg)   opens it for a role ("ar-<name>")
//   accessPreviewPick()      shows the role chosen in the dialog, so one dialog moves between roles
//
// The server works the answer out with the functions that refuse a request (GET /api/access/preview), so the dialog says what would happen. Every word that comes from the server (an
// account's name, a group, a host) is put in the page as text, never as markup: nothing here turns a string into elements, and a test holds that.

let _apSeq = 0;               // the newest request: an older answer that lands after it is dropped
let _apRoles = null;          // the names of the roles the dialog can switch to

function _apNode(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = text;
  return n;
}
function _apData(tag, cls, text) {                // text that came from the server or from an account: not a sentence, so it is not translated
  const n = _apNode(tag, cls, text);
  n.setAttribute('data-no-i18n', '');
  return n;
}

const _AP_OVERSIGHT = { audit_log: 'Audit log', evidence_pack: 'Evidence pack', security_posture: 'Security posture', billing: 'Billing' };

function _apRow(label, ...content) {
  const row = _apNode('div', 'mb-8');
  const l = _apNode('div', 'hint', label);
  row.append(l, ...content);
  return row;
}

function _apDraw(d) {
  const body = document.getElementById('access-preview-body');
  if (!body) return;
  body.textContent = '';
  if (!d || !d.ok) {
    body.appendChild(_apNode('div', 'hint', 'Could not work out the access preview.'));
    if (d && typeof d.error === 'string') body.appendChild(_apData('div', 'hint', d.error));
    return;
  }
  const who = _apNode('div', 'mb-12');
  if (typeof d.user === 'string') who.append(_apData('strong', '', d.user), ' · ');
  who.append(_apNode('span', 'hint', 'Role'), ' ', _apData('strong', '', String(d.role || '')));
  if (typeof d.tenant === 'string' && d.tenant) who.append(' · ', _apNode('span', 'hint', 'Tenant'), ' ', _apData('span', '', d.tenant));
  body.appendChild(who);

  body.appendChild(_apRow('Can change settings, accounts and keys', _apNode('strong', d.admin ? 'c-green' : '', d.admin ? 'Yes' : 'No')));
  if (d.read_only) body.appendChild(_apNode('div', 'hint mb-8', 'Read only: no action is granted.'));
  const reads = (Array.isArray(d.oversight) ? d.oversight : []).filter(k => Object.prototype.hasOwnProperty.call(_AP_OVERSIGHT, k));
  if (reads.length) {
    const chips = _apNode('div', 'row-6');
    reads.forEach(k => chips.appendChild(_apNode('span', 'wiz-chip', _AP_OVERSIGHT[k])));
    body.appendChild(_apRow('Can also read', chips));
  }
  const perms = Array.isArray(d.permissions) ? d.permissions.filter(p => p && typeof p.name === 'string') : [];
  const can = _apNode('div', 'row-6'), cannot = _apNode('div', 'row-6');
  perms.forEach(p => (p.granted ? can : cannot).appendChild(_apData('span', p.granted ? 'wiz-chip' : 'hint', p.name)));
  body.appendChild(_apRow('Can start', can.childNodes.length ? can : _apNode('div', 'hint', 'None')));
  if (cannot.childNodes.length) body.appendChild(_apRow('Cannot start', cannot));

  const sc = d.scope && typeof d.scope === 'object' ? d.scope : {};
  const scopeText = sc.type && sc.type !== 'all' ? `${sc.type}: ${typeof _scopeValuesText === 'function' ? _scopeValuesText(sc) : (Array.isArray(sc.values) ? sc.values : []).join(', ')}` : '';
  const hosts = d.hosts && typeof d.hosts === 'object' ? d.hosts : {};
  const num = v => String(Number.isFinite(v) ? v : 0);
  const reach = _apNode('div', 'mb-6');
  reach.append(_apData('strong', '', num(hosts.count)), ' ', _apNode('span', '', 'of'), ' ', _apData('span', '', num(hosts.of)), ' ', _apNode('span', 'hint', 'hosts you can see'));
  const hostsRow = _apRow('Hosts it reaches', scopeText ? _apData('div', 'mb-6', scopeText) : _apNode('div', 'mb-6', 'All hosts'), reach);
  const names = Array.isArray(hosts.names) ? hosts.names.filter(n => typeof n === 'string') : [];
  if (names.length) {
    const list = _apNode('div', 'scroll-cap-sm');
    names.forEach(n => list.appendChild(_apData('div', 'mono-12', n)));
    hostsRow.appendChild(list);
  }
  if (Number.isFinite(hosts.more) && hosts.more > 0) {
    const more = _apNode('div', 'hint');
    more.append(_apNode('span', '', 'and'), ' ', _apData('span', '', String(hosts.more)), ' ', _apNode('span', '', 'more'));
    hostsRow.appendChild(more);
  }
  body.appendChild(hostsRow);
}

async function _apRoleNames() {
  if (_apRoles) return _apRoles;
  const r = await api('GET', '/roles').catch(() => null);
  const names = r && Array.isArray(r.roles) ? r.roles.map(x => x && x.name).filter(n => typeof n === 'string') : [];
  _apRoles = [...new Set(names.concat(['mcp']))];
  return _apRoles;
}

async function _apOpen(selected) {
  const sel = document.getElementById('access-preview-role');
  if (sel) {
    sel.textContent = '';
    (await _apRoleNames()).forEach(n => {
      const o = document.createElement('option');
      o.value = n;
      o.textContent = n;
      sel.appendChild(o);
    });
    if (selected) sel.value = selected;
  }
  const body = document.getElementById('access-preview-body');
  if (body) body.textContent = '';
  openModal('access-preview-modal');
}

async function _apLoad(query) {
  const seq = ++_apSeq;
  const d = await api('GET', '/access/preview?' + query).catch(() => null);
  if (seq !== _apSeq) return;
  _apDraw(d);
}

async function accessPreviewUser(arg) {
  const name = String(arg || '').replace(/^au-/, '');
  if (!name) return;
  await _apOpen('');
  await _apLoad('user=' + encodeURIComponent(name));
}

async function accessPreviewRole(arg) {
  const name = String(arg || '').replace(/^ar-/, '');
  if (!name) return;
  await _apOpen(name);
  await _apLoad('role=' + encodeURIComponent(name));
}

async function accessPreviewPick() {
  const sel = document.getElementById('access-preview-role');
  if (sel && sel.value) await _apLoad('role=' + encodeURIComponent(sel.value));
}
