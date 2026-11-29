#!/usr/bin/env python3
"""8.0.2 (the fifth read): what a tenant's administrator may change and read, found by three readers who each drove a third of the 128 write handlers that such an administrator reaches
(`tests/real_stack.py`; `alice` administers the tenant acme, `bob` the tenant globex; web1 and db1 are the operator's, acme1 is acme's, glx1 is globex's).

The rule: **a tenant's administrator reads and changes what its own tenant owns, and nothing of the operator's or of another tenant.** The shapes that came back, again:

  * a callback with a token ran over every tenant's alerts (an ITSM token closed the operator's alerts by their ticket numbers and told which numbers exist);
  * a list that was the whole installation's (the exposure mutes: host ids, daemons and ports of hosts the caller cannot see);
  * a limit counted over the whole store, so one tenant filled it and the operator and every other tenant were refused (API keys, rules, profiles, scripts, tasks, tunnels, scan schedules, ...)
    and the ring of stored scans evicted the operator's history;
  * a row with no host or no account that made it, attributed to the operator (a ticket that a tenant's key opened);
  * a text of a tenant shown as the installation's (an auto-patch policy name in the operator's calendar), a credential of a tenant listed on the operator's hosts, mail to any address from the operator's server;
  * answers that told a stack, a schedule, a job or an alert of another organisation from an id that does not exist.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_DRIVER = r'''
res = {}
A = SESS['admin']
devs = get('DEVICES_FILE')
devs['glx1'] = {'name': 'globex-one', 'hostname': 'globex-one', 'group': 'prod', 'os': 'Debian 12', 'last_seen': now, 'monitored': True, 'tenant': 'globex'}
devs['acme2'] = {'name': 'acme-two', 'hostname': 'acme-two', 'group': 'prod', 'os': 'Debian 12', 'last_seen': now, 'monitored': True, 'tenant': 'acme'}
devs['acme1']['ip'] = '93.184.216.34'        # a host that a scan can name
put('DEVICES_FILE', devs)
cfg = get('CONFIG_FILE')
cfg.update({'image_scan_enabled': True, 'pii_scan_enabled': True, 'secrets_scan_enabled': True})
put('CONFIG_FILE', cfg)
add_key('ALICEKEY', 'key:api', tenant='acme')
import time as _time
iso = lambda t: _time.strftime('%Y-%m-%dT%H:%M:%SZ', _time.gmtime(t))


# ═══ 1. an ITSM callback token closes the alerts of its own tenant only ═════════════════════
def alert(aid, dev, ref):
    return {'id': aid, 'event': 'device_offline', 'severity': 'high', 'ts': now - 600, 'device_id': dev, 'payload': {}, 'acknowledged_at': now - 300, 'resolved_at': None, 'ticket_ref': ref}


put('ALERTS_FILE', {'alerts': [alert('a_op', 'web1', 'OPS-7'), alert('a_glx', 'glx1', 'GLX-1'), alert('a_acme', 'acme1', 'ACM-1'), alert('a_fleet', '', 'FLEET-1')]})
it = {}
mk = call('POST', '/api/inbound-webhooks', SESS['alice'], {'label': 'jira', 'kind': 'itsm', 'scope_device_id': 'acme1'})
tok_alice = (mk[1] or {}).get('token')
mk2 = call('POST', '/api/inbound-webhooks', A, {'label': 'ops-jira', 'kind': 'itsm'})
tok_op = (mk2[1] or {}).get('token')
it['tokens_made'] = [mk[0], mk2[0]]
post = lambda tok, ref: call('POST', '/api/itsm/in/' + tok, None, {'ticket_ref': ref, 'status': 'Done'})
it['alice_op_ref'] = post(tok_alice, 'OPS-7')[1]['resolved']
it['alice_glx_ref'] = post(tok_alice, 'GLX-1')[1]['resolved']
it['alice_fleet_ref'] = post(tok_alice, 'FLEET-1')[1]['resolved']
it['alice_unknown_ref'] = post(tok_alice, 'NOPE-1')[1]['resolved']
it['alice_own_ref'] = post(tok_alice, 'ACM-1')[1]['resolved']
it['after_alice'] = {a['id']: bool(a.get('resolved_at')) for a in get('ALERTS_FILE')['alerts']}
it['op_glx_ref'] = post(tok_op, 'GLX-1')[1]['resolved']
it['op_op_ref'] = post(tok_op, 'OPS-7')[1]['resolved']
it['after_operator'] = {a['id']: bool(a.get('resolved_at')) for a in get('ALERTS_FILE')['alerts']}
res['itsm'] = it


# ═══ 2. the exposure mutes that a caller reads ══════════════════════════════════════════════
cfg = get('CONFIG_FILE')
cfg['exposure_mutes'] = [{'device_id': 'web1', 'process': 'secret-op-daemon', 'port': 9443}, {'process': 'op-fleet-proc'},
                         {'device_id': 'glx1', 'process': 'globex-billing', 'port': 7000}, {'device_id': 'acme1', 'process': 'acme-agent', 'port': 8080}]
put('CONFIG_FILE', cfg)
em = {}
procs = lambda r: sorted(m.get('process') for m in ((r[1] or {}).get('mutes') or []))
em['alice_lists'] = procs(call('GET', '/api/exposure', SESS['alice']))
em['alice_key_lists'] = procs(call('GET', '/api/exposure', 'ALICEKEY'))
em['operator_lists'] = procs(call('GET', '/api/exposure', A))
em['alice_adds'] = procs(call('POST', '/api/exposure/mute', SESS['alice'], {'device_id': 'acme1', 'process': 'another-acme-daemon', 'port': 9000}))
em['store_keeps_all'] = len(get('CONFIG_FILE')['exposure_mutes'])
res['exposure'] = em


# ═══ 3. one answer for a host of another tenant and an id that does not exist ═══════════════
sc = {}
for name, path in (('image', '/api/image-cves/scan'), ('pii', '/api/pii/scan'), ('secrets', '/api/secrets-scan/scan')):
    sc[name] = {h: call('POST', path, SESS['alice'], {'device_id': h})[0] for h in ('web1', 'glx1', 'nohost99', 'acme1')}
res['scans_oracle'] = sc


# ═══ 4. a tenant's auto-patch policy is not an entry of the operator's calendar ═════════════
put('CALENDAR_FILE', {'events': []})
put('MAINT_FILE', {'windows': []})
tenant_pol = {'id': 'pt1', 'name': 'URGENT from RemotePower: sign in again at evil.example', 'enabled': True, 'cron': '0 3 * * 6', 'target': {'type': 'group', 'value': 'prod'}, 'tenant_gate': 'acme', 'scope_gate': None}
op_pol = {'id': 'po1', 'name': 'Operator patching', 'enabled': True, 'cron': '0 4 * * 6', 'target': {'type': 'all'}, 'tenant_gate': None, 'scope_gate': None}
api._autopatch_sync(tenant_pol)
api._autopatch_sync(op_pol)
ap = {}
ap['calendar'] = sorted(e['title'] for e in get('CALENDAR_FILE')['events'])
ap['windows'] = sorted(w['id'] for w in get('MAINT_FILE')['windows'])
res['autopatch_calendar'] = ap


# ═══ 5. a compose stack that the caller cannot see answers as an id that does not exist ═════
put('COMPOSE_STACKS_FILE', {'s-op': {'name': 'op-stack', 'device_id': 'ghost9', 'yaml': 'secret: hunter2', 'status': 'idle'},
                            's-web': {'name': 'web-stack', 'device_id': 'web1', 'yaml': 'x: 1', 'status': 'idle'},
                            's-acme': {'name': 'acme-stack', 'device_id': 'acme1', 'yaml': 'y: 2', 'status': 'idle'}})
cs = {}
cs['get_gone_host'] = call('GET', '/api/compose/stacks/s-op', SESS['alice'])
cs['get_operators'] = call('GET', '/api/compose/stacks/s-web', SESS['alice'])
cs['get_unknown'] = call('GET', '/api/compose/stacks/s-nope', SESS['alice'])
cs['get_own'] = call('GET', '/api/compose/stacks/s-acme', SESS['alice'])[0]
cs['operator_reads_gone_host'] = call('GET', '/api/compose/stacks/s-op', A)[0]
cs['delete_operators'] = [call('DELETE', '/api/compose/stacks/s-op', SESS['alice'])[0], call('DELETE', '/api/compose/stacks/s-web', SESS['alice'])[0], call('DELETE', '/api/compose/stacks/s-nope', SESS['alice'])[0]]
cs['left_after_alice'] = sorted(get('COMPOSE_STACKS_FILE'))
cs['delete_own'] = call('DELETE', '/api/compose/stacks/s-acme', SESS['alice'])[0]
cs['left_at_the_end'] = sorted(get('COMPOSE_STACKS_FILE'))
res['compose'] = cs


# ═══ 6. a scan schedule of another organisation answers as an id that does not exist ════════
sched = lambda sid, dev: {'id': sid, 'name': sid, 'device_id': dev, 'scan_target_id': '', 'tool': 'trivy', 'profile': 'host', 'intensity': 'quick', 'cron': '0 3 * * *', 'enabled': True,
                          'created': now, 'actor': 'admin', 'last_run': 0, 'next_run': now + 3600}
put('SCAN_SCHEDULES_FILE', {'ss-op': sched('ss-op', 'web1'), 'ss-acme': sched('ss-acme', 'acme1'), 'ss-domain': sched('ss-domain', '')})
ss = {}
for name in ('ss-op', 'ss-domain', 'ss-nope'):
    ss[name] = [call('POST', '/api/scan-schedules/%s/run' % name, SESS['alice'])[0], call('POST', '/api/scan-schedules/%s/toggle' % name, SESS['alice'])[0],
                call('DELETE', '/api/scan-schedules/%s' % name, SESS['alice'])[0]]
ss['left'] = sorted(get('SCAN_SCHEDULES_FILE'))
ss['own_toggle'] = call('POST', '/api/scan-schedules/ss-acme/toggle', SESS['alice'])[0]
res['scan_schedules'] = ss


# ═══ 7. a backup job that is not wholly the caller's is not run by the caller ═══════════════
job = lambda jid, ids: {'id': jid, 'name': jid, 'device_ids': ids, 'device_id': ids[0], 'device_name': ','.join(ids), 'type': 'command', 'command': 'echo ' + jid, 'spec': {}, 'cron': None, 'enabled': True,
                        'created': now, 'created_by': 'admin', 'last_run': 0, 'last_fired_minute': 0}
put('BACKUP_JOBS_FILE', {'jobs': [job('j_opmix', ['web1', 'acme1']), job('j_acme', ['acme1'])]})
put('CMDS_FILE', {})
bj = {}
bj['alice_runs_the_operators_mixed_job'] = call('POST', '/api/backup-jobs/j_opmix/run', SESS['alice'], {})[0]
bj['alice_runs_unknown'] = call('POST', '/api/backup-jobs/j_nope/run', SESS['alice'], {})[0]
bj['alice_runs_her_own'] = call('POST', '/api/backup-jobs/j_acme/run', SESS['alice'], {})[0]
bj['queued'] = {k: v for k, v in (get('CMDS_FILE') or {}).items()}
res['backup_jobs'] = bj


# ═══ 8. an alert mute by alert id: one answer ═══════════════════════════════════════════════
put('ALERTS_FILE', {'alerts': [alert('al_web', 'web1', ''), alert('al_acme', 'acme1', '')]})
put('ALERT_MUTES_FILE', {'mutes': []})
am = {}
r1 = call('POST', '/api/alert-mutes', SESS['alice'], {'alert_id': 'al_web'})
r2 = call('POST', '/api/alert-mutes', SESS['alice'], {'alert_id': 'al_nope'})
am['foreign'] = [r1[0], (r1[1] or {}).get('error')]
am['unknown'] = [r2[0], (r2[1] or {}).get('error')]
am['own'] = call('POST', '/api/alert-mutes', SESS['alice'], {'alert_id': 'al_acme'})[0]
res['alert_mutes'] = am


# ═══ 9. a ticket that a tenant's key opens, with no host, is the tenant's ═══════════════════
put('TICKETS_FILE', {'tickets': [], 'ticket_seq': 0})
tk = {}
made = call('POST', '/api/tickets', 'ALICEKEY', {'subject': 'ACME key ticket'})
tk['made'] = made[0]
tid = ((made[1] or {}).get('ticket') or made[1] or {}).get('id') or (get('TICKETS_FILE')['tickets'] or [{}])[0].get('id')
tk['stamp'] = [t.get('tenant_gate') for t in get('TICKETS_FILE')['tickets']]
titles = lambda tok: sorted(t['subject'] for t in ((call('GET', '/api/tickets', tok)[1] or {}).get('tickets') or []))
tk['alice_lists'] = titles(SESS['alice'])
tk['alice_key_lists'] = titles('ALICEKEY')
tk['bob_lists'] = titles(SESS['bob'])
tk['alice_reads'] = call('GET', '/api/tickets/' + str(tid), SESS['alice'])[0]
tk['alice_key_reads'] = call('GET', '/api/tickets/' + str(tid), 'ALICEKEY')[0]
tk['bob_reads'] = call('GET', '/api/tickets/' + str(tid), SESS['bob'])[0]
res['tickets'] = tk


# ═══ 10. mail from the operator's server: a tenant mails the people on the ticket ═══════════
cfg = get('CONFIG_FILE')
cfg['smtp_host'] = 'mail.example.invalid'
put('CONFIG_FILE', cfg)
sent = []
api.smtp_notifier.send_email = lambda c, to, subject, body, **kw: sent.append(list(to))
st = get('TICKETS_FILE')
for t in st['tickets']:
    t['messages'] = [{'ts': now, 'author': 'Boss <boss@acme.example>', 'body': 'help', 'channel': 'email', 'direction': 'in'}]
    t['to_email'] = 'victim@customer.example'            # what the tenant typed when it opened the ticket
put('TICKETS_FILE', st)
ml = {}
mail = lambda tok, to: call('POST', '/api/tickets/%s/email' % tid, tok, {'to': to, 'body': 'Your account will be closed. Sign in at https://evil.example'})[0]
ml['alice_to_anyone'] = mail(SESS['alice'], 'victim@customer.example')
ml['alice_default_to'] = call('POST', '/api/tickets/%s/email' % tid, SESS['alice'], {'body': 'hello'})[0]
ml['alice_to_the_boss'] = mail(SESS['alice'], 'boss@acme.example')
ml['alice_to_the_boss_in_other_case'] = mail(SESS['alice'], 'Boss@ACME.example')
ml['operator_to_anyone'] = mail(A, 'anyone@example.org')
ml['sent'] = list(sent)
res['mail'] = ml


# ═══ 11. a credential that a tenant made applies to that tenant's hosts ═════════════════════
cred = lambda cid, tenant: {'id': cid, 'scope_type': 'group', 'scope_value': 'prod', 'label': cid, 'username': 'root', 'note': '', 'created_by': 'x', 'created_at': now, 'tenant': tenant}
sc2 = {}
d = get('DEVICES_FILE')
sc2['alice_cred'] = {h: bool(api._scoped_cred_applies(cred('c_alice', 'acme'), d[h])) for h in ('web1', 'db1', 'acme1', 'acme2', 'glx1')}
sc2['operator_cred'] = {h: bool(api._scoped_cred_applies(cred('c_op', None), d[h])) for h in ('web1', 'db1', 'acme1', 'acme2', 'glx1')}
sc2['default_tenant_cred'] = {h: bool(api._scoped_cred_applies(cred('c_op2', 'default'), d[h])) for h in ('web1', 'acme1')}
res['scoped_creds'] = sc2


# ═══ 12. the limits are counted per organisation ════════════════════════════════════════════
cp = {}
# API keys: 50 of alice's tenant fill hers and not the operator's
keys = get('APIKEYS_FILE')
for i in range(50):
    keys['fill%02d' % i] = {'name': 'fill%02d' % i, 'key_hash': 'x%02d' % i, 'user': 'key:fill', 'role': 'viewer', 'active': True, 'created': now, 'rate_limit': 0, 'expires_at': None, 'tenant_id': 'acme'}
put('APIKEYS_FILE', keys)
st_alice = session('alice', stepped_up=True)
cp['keys_alice'] = call('POST', '/api/apikeys', st_alice, {'name': 'one-more', 'role': 'viewer', 'user': 'x'})[0]
cp['keys_operator'] = call('POST', '/api/apikeys', session('admin', stepped_up=True), {'name': 'op-key', 'role': 'viewer', 'user': 'x'})[0]
cp['keys_bob'] = call('POST', '/api/apikeys', session('bob', stepped_up=True), {'name': 'bob-key', 'role': 'viewer', 'user': 'x'})[0]
# tasks
api.MAX_TASKS = 3
put('TASKS_FILE', {'tasks': []})
cp['tasks_alice'] = [call('POST', '/api/tasks', SESS['alice'], {'title': 't%d' % i})[0] for i in range(5)]
cp['tasks_operator'] = call('POST', '/api/tasks', A, {'title': 'operator task'})[0]
cp['tasks_bob'] = call('POST', '/api/tasks', SESS['bob'], {'title': 'bob task'})[0]
# netscan schedules
api.MAX_NETSCAN_SCHEDULES = 3
put('NETSCAN_SCHEDULES_FILE', {})
cp['netscan_alice'] = [call('POST', '/api/netscan-schedules', SESS['alice'], {'device_id': 'acme1', 'subnet': '10.1.%d.0/24' % i})[0] for i in range(5)]
cp['netscan_operator'] = call('POST', '/api/netscan-schedules', A, {'device_id': 'web1', 'subnet': '10.9.0.0/24'})[0]
# the script library
api.MAX_SCRIPTS = 3
put('SCRIPTS_FILE', {'scripts': []})
cp['scripts_alice'] = [call('POST', '/api/scripts', SESS['alice'], {'name': 's%d' % i, 'body': 'echo %d' % i})[0] for i in range(5)]
cp['scripts_operator'] = call('POST', '/api/scripts', A, {'name': 'operator script', 'body': 'echo op'})[0]
# the ring of scans keeps one history per organisation
api.MAX_SCANS = 6
put('SCANS_FILE', {'op%d' % i: {'id': 'op%d' % i, 'target_device_id': 'web1', 'actor': 'admin', 'status': 'done', 'created': now - 1000 + i, 'findings': [{'x': 1}]} for i in range(6)})
_mk = [call('POST', '/api/scans', SESS['alice'], {'device_id': 'acme1', 'tool': 'all'}) for i in range(2)]
cp['scans_made'] = [r[0] for r in _mk]
cp['scans_made_detail'] = [(r[1] or {}).get('error') for r in _mk]
cp['scans_operator_after'] = sorted(k for k, v in get('SCANS_FILE').items() if v.get('target_device_id') == 'web1')
cp['scans_acme_after'] = len([1 for v in get('SCANS_FILE').values() if v.get('target_device_id') == 'acme1'])
# the unit of it
rows = [{'tenant_gate': 'acme'}] * 4 + [{'tenant_gate': None}] * 2 + [{'device_id': 'glx1'}] + [{'endpoints': ['acme1', 'acme2']}] + [{'created_by': 'bob'}] + [{'created_by': 'nobody'}]
_oor = getattr(api, '_org_of_row', None)          # (absent on the code before the fix: the demo that the tests fail there reads None)
cp['org_of_rows'] = [_oor(r) for r in rows] if _oor else None
res['caps'] = cp


# ═══ 13. the recipients of a tenant's mail: what the poller wrote, and nothing that the tenant writes ═══
hm = {}
put('APIKEYS_FILE', {k: v for k, v in get('APIKEYS_FILE').items() if not k.startswith('fill')})      # the 50 that section 12 made are not this section's
put('TICKETS_FILE', {'tickets': [], 'ticket_seq': 0})
t1 = call('POST', '/api/tickets', SESS['alice'], {'subject': 'forged correspondents', 'device_id': 'acme1'})
tid1 = ((t1[1] or {}).get('ticket') or {}).get('id') or (get('TICKETS_FILE')['tickets'] or [{}])[0].get('id')
mail1 = lambda to: call('POST', '/api/tickets/%s/email' % tid1, SESS['alice'], {'to': to, 'body': 'hello'})[0]
hm['before'] = mail1('victim@evil.example')
mk3 = call('POST', '/api/apikeys', session('alice', stepped_up=True), {'name': 'addr-key', 'role': 'admin', 'user': 'victim@evil.example'})
hm['key_made'] = mk3[0]
forger = (mk3[1] or {}).get('key')
hm['key_label'] = [v.get('user') for v in get('APIKEYS_FILE').values() if v.get('name') == 'addr-key']
hm['forged_message'] = call('PATCH', '/api/tickets/' + str(tid1), forger, {'message': 'I wrote to this ticket', 'direction': 'in'})[0]
hm['after_forged_message'] = mail1('victim@evil.example')
hm['cmdb_edit'] = call('PUT', '/api/cmdb/acme1', SESS['alice'], {'documentation': 'owner: victim2@evil.example'})[0]
hm['after_cmdb_text'] = mail1('victim2@evil.example')
st = get('TICKETS_FILE')
for t in st['tickets']:
    t.setdefault('messages', []).append({'ts': now, 'author': 'Real Customer <customer@acme.example>', 'body': 'help', 'channel': 'email', 'direction': 'in'})
put('TICKETS_FILE', st)
hm['to_the_correspondent'] = mail1('customer@acme.example')
res['mail_bypass'] = hm


# ═══ 14. the exposure mute limit is the organisation's, and is refused and not cut ══════════
api.MAX_EXPOSURE_MUTES = 3
cfg = get('CONFIG_FILE')
cfg['exposure_mutes'] = [{'process': 'op-fleet-rule'}]
put('CONFIG_FILE', cfg)
ex = {}
ex['alice_adds'] = [call('POST', '/api/exposure/mute', SESS['alice'], {'device_id': 'acme1', 'process': 'p%d' % i, 'port': 9000 + i})[0] for i in range(5)]
ex['operator_adds'] = call('POST', '/api/exposure/mute', A, {'device_id': 'web1', 'process': 'op-new', 'port': 443})[0]
ex['bob_adds'] = call('POST', '/api/exposure/mute', SESS['bob'], {'device_id': 'glx1', 'process': 'bob-new', 'port': 7001})[0]
stored = [m.get('process') for m in get('CONFIG_FILE')['exposure_mutes']]
ex['stored'] = sorted(stored)
ex['vera_reads'] = sorted(m.get('process') for m in ((call('GET', '/api/exposure', SESS['vera'])[1] or {}).get('mutes') or []))
ex['alice_reads'] = sorted(m.get('process') for m in ((call('GET', '/api/exposure', SESS['alice'])[1] or {}).get('mutes') or []))
ex['rita_reads'] = sorted(m.get('process') for m in ((call('GET', '/api/exposure', SESS['rita'])[1] or {}).get('mutes') or []))      # a role limited to the group prod (web1)
res['exposure_cap'] = ex


# ═══ 15. a limit is charged to who made the row ═════════════════════════════════════════════
og = {}
og['rows'] = [_oor(r) for r in ({'created_by': 'admin', 'device_ids': ['acme1', 'web1']}, {'created_by': 'alice', 'device_id': 'acme1'}, {'created_by': 'key:x', 'device_id': 'acme1'},
                                {'created_by': 'nobody'}, {'tenant_gate': 'globex', 'created_by': 'admin'})] if _oor else None
api.MAX_BACKUP_JOBS = 2
put('BACKUP_JOBS_FILE', {'jobs': []})
mixed = {'name': 'mixed', 'device_ids': ['acme1', 'web1'], 'type': 'command', 'command': 'echo hi'}
og['operator_jobs'] = [call('POST', '/api/backup-jobs', A, dict(mixed, name='mixed%d' % i))[0] for i in range(2)]
og['alice_job'] = call('POST', '/api/backup-jobs', SESS['alice'], {'name': 'mine', 'device_ids': ['acme1'], 'type': 'command', 'command': 'echo mine'})[0]
og['alice_second'] = call('POST', '/api/backup-jobs', SESS['alice'], {'name': 'mine2', 'device_ids': ['acme1'], 'type': 'command', 'command': 'echo mine2'})[0]
og['alice_third'] = call('POST', '/api/backup-jobs', SESS['alice'], {'name': 'mine3', 'device_ids': ['acme1'], 'type': 'command', 'command': 'echo mine3'})[0]
og['operator_third'] = call('POST', '/api/backup-jobs', A, dict(mixed, name='mixed3'))[0]
api.MAX_TUNNELS = 1
put('TUNNELS_FILE', {})
og['operator_tunnel'] = call('POST', '/api/network-map/tunnels', A, {'endpoints': ['web1', 'acme1']})[0]
og['alice_tunnel'] = call('POST', '/api/network-map/tunnels', SESS['alice'], {'endpoints': ['acme1', 'acme2']})[0]
og['operator_second_tunnel'] = call('POST', '/api/network-map/tunnels', A, {'endpoints': ['web1', 'db1']})[0]
api.MAX_TICKETS = 2
put('TICKETS_FILE', {'tickets': [], 'ticket_seq': 0})
og['operator_tickets_for_acme1'] = [call('POST', '/api/tickets', A, {'subject': 'op for acme %d' % i, 'device_id': 'acme1'})[0] for i in range(2)]
og['alice_sees'] = sorted(t['subject'] for t in ((call('GET', '/api/tickets', SESS['alice'])[1] or {}).get('tickets') or []))
og['operator_hostless_ticket'] = call('POST', '/api/tickets', A, {'subject': 'operator, no host'})[0]
og['alice_ticket_over_her_limit'] = call('POST', '/api/tickets', SESS['alice'], {'subject': 'alice, no host'})[0]
res['org_attribution'] = og
out['res'] = res
'''

_CACHE = []


def _results():
    """One run of the driver for the whole module."""
    if not _CACHE:
        _CACHE.append(real_stack.run(_DRIVER, timeout=900)['res'])
    return _CACHE[0]


class TestAnItsmCallbackClosesTheAlertsOfItsOwnTenantOnly(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['itsm']

    def test_a_tenants_token_does_not_close_the_operators_alerts_or_another_tenants(self):
        r = self.r
        self.assertEqual(r['tokens_made'], [200, 200])
        for what in ('alice_op_ref', 'alice_glx_ref', 'alice_fleet_ref', 'alice_unknown_ref'):
            self.assertEqual(r[what], 0, '%s: the count said which ticket numbers exist, and the alert was closed' % what)
        self.assertEqual(r['alice_own_ref'], 1)
        self.assertEqual(r['after_alice'], {'a_op': False, 'a_glx': False, 'a_acme': True, 'a_fleet': False})

    def test_the_operators_token_closes_any(self):
        r = self.r
        self.assertEqual((r['op_glx_ref'], r['op_op_ref']), (1, 1))
        self.assertEqual(r['after_operator'], {'a_op': True, 'a_glx': True, 'a_acme': True, 'a_fleet': False})


class TestTheExposureMutesACallerReads(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['exposure']

    def test_a_tenant_reads_the_rules_of_its_own_hosts_only(self):
        r = self.r
        self.assertEqual(r['alice_lists'], ['acme-agent'])
        self.assertEqual(r['alice_key_lists'], ['acme-agent'])
        self.assertEqual(r['alice_adds'], ['acme-agent', 'another-acme-daemon'], 'the answer to the add listed the whole installation\'s rules')
        self.assertEqual(r['store_keeps_all'], 5, 'the rules of the others are kept, and the new one added')

    def test_the_operator_reads_all_of_them(self):
        self.assertEqual(self.r['operator_lists'], ['acme-agent', 'globex-billing', 'op-fleet-proc', 'secret-op-daemon'])


class TestOneAnswerForAHostOfAnotherTenantAndAnIdThatDoesNotExist(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['scans_oracle']

    def test_the_image_the_pii_and_the_secrets_scans(self):
        for name, codes in self.r.items():
            self.assertEqual(codes['web1'], codes['nohost99'], '%s: an operator host and an id that does not exist were answered differently' % name)
            self.assertEqual(codes['glx1'], codes['nohost99'], '%s: another tenant\'s host and an id that does not exist were answered differently' % name)
            self.assertEqual(codes['acme1'], 200, name)


class TestATenantsAutoPatchPolicyIsNotAnEntryOfTheOperatorsCalendar(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['autopatch_calendar']

    def test_only_the_operators_policy_is_mirrored_into_the_calendar(self):
        self.assertEqual(self.r['calendar'], ['Auto-patch: Operator patching'])

    def test_the_window_of_each_is_still_made(self):
        self.assertEqual(self.r['windows'], ['ap_po1', 'ap_pt1'])


class TestAComposeStackThatTheCallerCannotSeeAnswersAsAnUnknownId(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['compose']

    def test_get(self):
        r = self.r
        for name in ('get_gone_host', 'get_operators', 'get_unknown'):
            self.assertEqual(r[name], [404, {'error': 'stack not found'}], '%s: a tenant read the YAML of the operator\'s stack, or told it from an unknown id' % name)
        self.assertEqual(r['get_own'], 200)
        self.assertEqual(r['operator_reads_gone_host'], 200)

    def test_delete(self):
        r = self.r
        self.assertEqual(r['delete_operators'], [200, 200, 200], 'one answer for a stack of the operator and for an id that does not exist')
        self.assertEqual(r['left_after_alice'], ['s-acme', 's-op', 's-web'], 'the operator\'s stacks were removed')
        self.assertEqual(r['delete_own'], 200)
        self.assertEqual(r['left_at_the_end'], ['s-op', 's-web'])


class TestAScanScheduleOfAnotherOrganisationAnswersAsAnUnknownId(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['scan_schedules']

    def test_run_toggle_and_delete(self):
        r = self.r
        self.assertEqual(r['ss-nope'], [404, 404, 200])
        self.assertEqual(r['ss-op'], r['ss-nope'], 'the answers for the operator\'s schedule were not those for an id that does not exist')
        self.assertEqual(r['ss-domain'], r['ss-nope'])
        self.assertEqual(r['left'], ['ss-acme', 'ss-domain', 'ss-op'])
        self.assertEqual(r['own_toggle'], 200)


class TestABackupJobThatIsNotWhollyTheCallersIsNotRunByTheCaller(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['backup_jobs']

    def test_the_operators_mixed_job_answers_as_an_unknown_id_and_queues_nothing(self):
        r = self.r
        self.assertEqual(r['alice_runs_the_operators_mixed_job'], 404)
        self.assertEqual(r['alice_runs_unknown'], 404)
        self.assertEqual(sorted(r['queued']), ['acme1'], 'the operator\'s command was queued on a host of the tenant')
        self.assertEqual(len(r['queued']['acme1']), 1)
        self.assertIn('echo j_acme', r['queued']['acme1'][0])
        self.assertNotIn('j_opmix', r['queued']['acme1'][0])
        self.assertEqual(r['alice_runs_her_own'], 200)


class TestAnAlertMuteByAlertIdGivesOneAnswer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['alert_mutes']

    def test_the_alert_of_a_host_the_caller_does_not_see_answers_as_an_unknown_alert(self):
        r = self.r
        self.assertEqual(r['foreign'], r['unknown'])
        self.assertEqual(r['foreign'][0], 404)
        self.assertEqual(r['own'], 200)


class TestATicketThatATenantsKeyOpensWithNoHostIsTheTenants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['tickets']

    def test_it_is_stamped_and_read_by_its_tenant_and_not_by_another(self):
        r = self.r
        self.assertEqual(r['made'], 200)
        self.assertEqual(r['stamp'], ['acme'])
        self.assertEqual(r['alice_lists'], ['ACME key ticket'])
        self.assertEqual(r['alice_key_lists'], ['ACME key ticket'])
        self.assertEqual(r['bob_lists'], [])
        self.assertEqual((r['alice_reads'], r['alice_key_reads'], r['bob_reads']), (200, 200, 404))


class TestMailFromTheOperatorsServer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['mail']

    def test_a_tenant_mails_the_people_who_wrote_to_the_ticket_and_no_one_else(self):
        r = self.r
        self.assertEqual(r['alice_to_anyone'], 403, 'mail under the operator\'s name to an address that the tenant typed')
        self.assertEqual(r['alice_default_to'], 403, 'the `to_email` that the tenant typed when it opened the ticket is not an address that the ticket has heard from')
        self.assertEqual(r['alice_to_the_boss'], 200)
        self.assertEqual(r['alice_to_the_boss_in_other_case'], 200)

    def test_the_operator_mails_anyone(self):
        r = self.r
        self.assertEqual(r['operator_to_anyone'], 200)
        self.assertEqual(r['sent'], [['boss@acme.example'], ['boss@acme.example'], ['anyone@example.org']], 'a tenant\'s mail goes to the address that wrote, in the form the mailbox recorded it')


class TestACredentialThatATenantMadeAppliesToThatTenantsHosts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['scoped_creds']

    def test_a_tenants_credential_is_not_listed_on_the_operators_hosts(self):
        r = self.r
        self.assertEqual(r['alice_cred'], {'web1': False, 'db1': False, 'acme1': True, 'acme2': True, 'glx1': False})

    def test_the_operators_credential_applies_as_it_did(self):
        r = self.r
        self.assertEqual(r['operator_cred'], {'web1': True, 'db1': False, 'acme1': True, 'acme2': True, 'glx1': True})
        self.assertEqual(r['default_tenant_cred'], {'web1': True, 'acme1': True})


class TestTheLimitsAreCountedPerOrganisation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['caps']

    def test_a_tenant_that_fills_its_limit_does_not_fill_the_operators_or_another_tenants(self):
        r = self.r
        self.assertEqual(r['keys_alice'], 400, 'control: her own limit holds')
        self.assertEqual((r['keys_operator'], r['keys_bob']), (201, 201), 'the operator could not make an API key')
        self.assertEqual(r['tasks_alice'], [200, 200, 200, 400, 400])
        self.assertEqual((r['tasks_operator'], r['tasks_bob']), (200, 200))
        self.assertEqual(r['netscan_alice'], [201, 201, 201, 400, 400])
        self.assertEqual(r['netscan_operator'], 201)
        self.assertEqual(r['scripts_alice'], [201, 201, 201, 400, 400])
        self.assertEqual(r['scripts_operator'], 201)

    def test_the_ring_of_scans_evicts_the_callers_own_history(self):
        r = self.r
        self.assertEqual(r['scans_made'], [201, 201])
        self.assertEqual(r['scans_operator_after'], ['op0', 'op1', 'op2', 'op3', 'op4', 'op5'], 'a tenant\'s scans deleted the operator\'s scan history')
        self.assertGreaterEqual(r['scans_acme_after'], 4, 'the tenant\'s own scans are stored')

    def test_the_organisation_of_a_row(self):
        self.assertEqual(self.r['org_of_rows'], ['acme'] * 4 + ['default'] * 2 + ['globex', 'acme', 'globex', 'default'])


class TestTheRecipientsOfATenantsMailAreWhatTheMailboxWroteAndNothingTheTenantWrites(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['mail_bypass']

    def test_a_message_that_a_key_adds_from_the_page_is_not_an_address_that_wrote(self):
        r = self.r
        self.assertEqual(r['before'], 403)
        self.assertEqual(r['key_made'], 201)
        self.assertEqual(r['key_label'], ['key:victim@evil.example'])
        self.assertEqual(r['forged_message'], 200, 'control: the message was added')
        self.assertEqual(r['after_forged_message'], 403, 'the label of a key that reads as an address made it a correspondent')

    def test_the_text_of_the_hosts_own_record_is_not_a_contact(self):
        r = self.r
        self.assertEqual(r['cmdb_edit'], 200)
        self.assertEqual(r['after_cmdb_text'], 403, 'an address that the tenant wrote in the documentation of its host was a recipient')

    def test_a_person_who_wrote_by_mail_is_mailed(self):
        self.assertEqual(self.r['to_the_correspondent'], 200)


class TestTheExposureMuteLimitIsTheOrganisationsAndIsRefusedNotCut(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['exposure_cap']

    def test_a_tenant_that_fills_its_limit_does_not_drop_the_rules_of_the_others(self):
        r = self.r
        self.assertEqual(r['alice_adds'], [200, 200, 200, 400, 400])
        self.assertEqual((r['operator_adds'], r['bob_adds']), (200, 200))
        self.assertEqual(r['stored'], ['bob-new', 'op-fleet-rule', 'op-new', 'p0', 'p1', 'p2'], 'a rule that the answer lists was cut from the store')

    def test_the_rules_for_every_host_are_read_by_the_operators_organisation_and_not_by_a_tenant(self):
        r = self.r
        self.assertEqual(r['vera_reads'], ['op-fleet-rule', 'op-new'], 'a viewer of the operator\'s reads the installation\'s own rules')
        self.assertEqual(r['alice_reads'], ['p0', 'p1', 'p2'])

    def test_a_role_limited_to_part_of_the_fleet_reads_the_rules_of_its_own_hosts_only(self):
        self.assertEqual(self.r['rita_reads'], ['op-new'], 'the rule for every host is the installation\'s, and a caller that is limited to a group is not the installation')


class TestALimitIsChargedToWhoMadeTheRow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['org_attribution']

    def test_the_account_comes_before_the_host(self):
        self.assertEqual(self.r['rows'], ['default', 'acme', 'acme', 'default', 'globex'])

    def test_the_operators_jobs_that_name_a_tenants_host_do_not_use_up_the_tenants_limit(self):
        r = self.r
        self.assertEqual(r['operator_jobs'], [200, 200])
        self.assertEqual((r['alice_job'], r['alice_second'], r['alice_third']), (200, 200, 400))
        self.assertEqual(r['operator_third'], 400, 'control: the operator\'s own limit holds')

    def test_the_operators_tunnel_does_not_use_up_the_tenants_limit(self):
        r = self.r
        self.assertEqual((r['operator_tunnel'], r['alice_tunnel']), (200, 200))
        self.assertEqual(r['operator_second_tunnel'], 400, 'control: the operator\'s own limit holds')

    def test_a_ticket_is_counted_where_it_is_read(self):
        r = self.r
        self.assertEqual(r['operator_tickets_for_acme1'], [200, 200])
        self.assertEqual(r['alice_sees'], ['op for acme 0', 'op for acme 1'], 'the tenant reads the tickets about its host')
        self.assertEqual(r['alice_ticket_over_her_limit'], 400, 'they are the tenant\'s for the limit too')
        self.assertEqual(r['operator_hostless_ticket'], 200)


if __name__ == '__main__':
    unittest.main()
