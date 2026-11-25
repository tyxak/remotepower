// app-enrol.js — the install commands that are still open, at the foot of the Enroll dialog. Buildless classic script; every symbol is global like the
// rest of the client JS, and it is fetched when the dialog opens (the lazy map in app.js). The wizards are a separate module that the dialog does not fetch.
//
//   enrolOpenList()   what GET /enrollment-tokens lists: each command that can still enroll a host, as "used 2 of 10" with the time it has left and
//                     a Revoke. A token is never shown beyond the prefix the server sends.
//   enrolRevoke(arg)  asks, then DELETE /enrollment-tokens/<prefix>, then draws the list again.
//
// 8.0.2: hosts that enrolled with a command that asks for approval (the box in the Enroll dialog) wait in the Hosts list. The banner above the list opens a dialog that lists them:
//   pendingApprovalsOpen()   opens it, drawn from the list of hosts the page already holds
//   pendingApprove(arg)      POST /devices/<id>/approve for one host; pendingReject(arg) asks, then POST /devices/<id>/reject, which deletes it
//   pendingApproveAll()      asks, then approves each host that is waiting, one after the other
//
// The words are separate text nodes so that the translation engine can match them; the prefix, the label and the numbers are set as text, never as markup.

function _enrolNode(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined && text !== null) n.textContent = text;
  return n;
}

async function enrolOpenList() {
  const box = document.getElementById('enroll-open-list');
  if (!box) return;
  const rows = await api('GET', '/enrollment-tokens').catch(() => null);
  if (document.getElementById('enroll-open-list') !== box) return;       // the dialog was redrawn while this waited
  box.textContent = '';
  if (!Array.isArray(rows)) return;                                       // not allowed to list them: the section stays empty
  if (!rows.length) { box.appendChild(_enrolNode('div', 'hint', 'No install commands are open.')); return; }
  rows.forEach(r => {
    const row = _enrolNode('div', 'enroll-open-row');
    const main = _enrolNode('div', 'enroll-open-main');
    const prefix = _enrolNode('span', 'ff-mono', String(r.prefix || ''));
    prefix.setAttribute('data-no-i18n', '');
    main.appendChild(prefix);
    if (r.label) {
      const label = _enrolNode('span', 'wiz-chip', String(r.label));
      label.setAttribute('data-no-i18n', '');
      main.append(' ', label);
    }
    const used = _enrolNode('div', 'hint');
    used.append(_enrolNode('span', '', 'used'), ' ', _enrolNode('span', 'ff-mono', String(r.uses)), ' ', _enrolNode('span', '', 'of'), ' ', _enrolNode('span', 'ff-mono', String(r.max_uses)));
    const left = _enrolNode('div', 'hint');
    left.append(_enrolNode('span', '', 'Expires in'), ' ', _enrolNode('span', 'ff-mono', _fmtDuration(r.remaining_seconds)));
    const revoke = _enrolNode('button', 'btn-icon btn-xs c-danger-outline', 'Revoke');
    revoke.type = 'button';
    revoke.setAttribute('data-action', 'enrolRevoke');
    revoke.setAttribute('data-arg', 'tk-' + String(r.prefix || '').replace(/…$/, ''));     // marked so that a prefix of digits is not read as a number
    row.append(main, used, left, revoke);
    box.appendChild(row);
  });
}

async function enrolRevoke(arg) {
  const prefix = String(arg || '').replace(/^tk-/, '');
  if (!prefix) return;
  if (!await uiConfirm({ message: 'Revoke this install command? It stops working at once, for hosts that have not enrolled with it yet.', confirmText: 'Revoke', danger: true })) return;
  const r = await api('DELETE', '/enrollment-tokens/' + encodeURIComponent(prefix));
  if (r && r.ok) toast('Install command revoked', 'success');
  else toast((r && r.error) || 'Could not revoke the install command', 'error');
  enrolOpenList();
}

// ── hosts waiting for approval (8.0.2) ──────────────────────────────────────

function _pendingHosts() {
  return (window._devicesCache || []).filter(d => d && d.pending_approval === true && typeof d.id === 'string');
}

function pendingApprovalsDraw() {
  const box = document.getElementById('pending-approval-list');
  if (!box) return;
  const hosts = _pendingHosts();
  box.textContent = '';
  const all = document.getElementById('pending-approval-all');
  if (all) all.hidden = hosts.length < 2;
  if (!hosts.length) { box.appendChild(_enrolNode('div', 'hint', 'No host is waiting for approval.')); return; }
  hosts.forEach(d => {
    const row = _enrolNode('div', 'enroll-open-row');
    const main = _enrolNode('div', 'enroll-open-main');
    const name = _enrolNode('strong', '', String(d.name || d.id));
    name.setAttribute('data-no-i18n', '');
    main.appendChild(name);
    const what = _enrolNode('div', 'hint');
    [d.ip, d.os, d.version ? 'agent ' + d.version : ''].filter(Boolean).forEach((t, i) => {
      const span = _enrolNode('span', 'ff-mono', String(t));
      span.setAttribute('data-no-i18n', '');
      what.append(i ? ' · ' : '', span);
    });
    const when = _enrolNode('div', 'hint');
    when.append(_enrolNode('span', '', 'Enrolled'), ' ', _enrolNode('span', '', timeAgo(d.enrolled)));
    const approve = _enrolNode('button', 'btn-primary btn-xs', 'Approve');
    approve.type = 'button';
    approve.setAttribute('data-action', 'pendingApprove');
    approve.setAttribute('data-arg', 'ph-' + d.id);         // marked so that an id of digits is not read as a number
    const reject = _enrolNode('button', 'btn-icon btn-xs c-danger-outline', 'Reject');
    reject.type = 'button';
    reject.setAttribute('data-action', 'pendingReject');
    reject.setAttribute('data-arg', 'ph-' + d.id);
    row.append(main, what, when, approve, reject);
    box.appendChild(row);
  });
}

function pendingApprovalsOpen() {
  pendingApprovalsDraw();
  openModal('pending-approval-modal');
}

// the page's list of hosts is read again, the banner and the dialog are drawn from it, and the dialog closes when nothing is left to decide
async function _pendingRefresh() {
  await loadDevices();
  if (_pendingHosts().length) pendingApprovalsDraw();
  else if (typeof closeModal === 'function') closeModal('pending-approval-modal');
}

function _pendingId(arg) { return String(arg || '').replace(/^ph-/, ''); }

async function pendingApprove(arg) {
  const id = _pendingId(arg);
  if (!id) return;
  const r = await api('POST', '/devices/' + encodeURIComponent(id) + '/approve', {});
  if (r && r.ok) toast('Host approved', 'success');
  else toast((r && r.error) || 'Could not approve the host', 'error');
  _pendingRefresh();
}

async function pendingReject(arg) {
  const id = _pendingId(arg);
  if (!id) return;
  if (!await uiConfirm({ message: 'Reject this host? It is deleted, and its agent can no longer report to this server.', confirmText: 'Reject', danger: true })) return;
  const r = await api('POST', '/devices/' + encodeURIComponent(id) + '/reject', {});
  if (r && r.ok) toast('Host rejected', 'success');
  else toast((r && r.error) || 'Could not reject the host', 'error');
  _pendingRefresh();
}

async function pendingApproveAll() {
  const hosts = _pendingHosts();
  if (!hosts.length) return;
  if (!await uiConfirm({ message: 'Approve every host that is waiting? Commands can be sent to them, and they are monitored, from then on.', confirmText: 'Approve all' })) return;
  let failed = 0;
  for (const d of hosts) {
    const r = await api('POST', '/devices/' + encodeURIComponent(d.id) + '/approve', {});
    if (!(r && r.ok)) failed++;
  }
  if (failed) toast('Some hosts could not be approved', 'error');
  else toast('Hosts approved', 'success');
  _pendingRefresh();
}
