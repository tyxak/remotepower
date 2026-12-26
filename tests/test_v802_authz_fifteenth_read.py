#!/usr/bin/env python3
"""8.0.2 (the fifteenth read): the fourteenth batch of fixes, read by someone who had not written it (`tests/real_stack.py`; `alice` administers the tenant acme, `vic` is a viewer of acme, `bob` administers the
tenant globex, `admin` is the operator; web1 and db1 are the operator's, acme1 is acme's).

What came back (five Medium, one Low, and one question the reader could not drive):

  * the dependency SWEEP still read the conversations of every exporter through one address index for the whole fleet, stored what it saw and showed it to the tenant that had written the addresses (the live read
    had been made per organisation the round before);
  * where somebody signed in from protected the address for EVERY organisation: a viewer of any tenant that signed in once from the address that it attacks from made it unblockable and unreportable for 30 days,
    and signing in from enough addresses pushed the operator's own out of the list;
  * an alert token without a pin took the host of a tenant that carried the name that the alert named, and the tenant read the alert (the operator's monitoring knows more machines than the inventory does);
  * what a tenant's agent says attacked it was read as the truth by the Detections rule that flags a host that calls a bad address (for every host, the operator's included) and was filed as a public abuse
    report under the operator's keys;
  * app discovery compared the address, the host name and the name of a host (all written by the tenant) with the operator's monitors and integrations, and said which of them watch that address and port;
  * the archive list and the restore of a backup job asked only about the chosen host, not the job (Low);
  * and the VPN reach put `/32` after an IPv6 address, which is a network of 2^96 addresses.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_DRIVER = r'''
import json as _json
import ip_intel
import detections as D
res = {}
SA, SV, SB = SESS['alice'], SESS['vic'], SESS['bob']
A = SESS['admin']
adm = session('admin', stepped_up=True)
devs = get('DEVICES_FILE')
devs['web1'].update({'token': 'tok-web1', 'ip': '10.0.0.9', 'last_seen': now, 'os': 'Debian 12', 'poll_interval': 3600})
devs['db1'].update({'token': 'tok-db1', 'ip': '10.0.0.10', 'last_seen': now, 'os': 'Debian 12'})
devs['acme1'].update({'token': 'tok-acme1', 'ip': '8.8.8.8', 'last_seen': now, 'os': 'Debian 12', 'poll_interval': 3600})
devs['glob1'] = {'name': 'globex-one', 'hostname': 'globex-one', 'group': 'prod', 'os': 'Debian 12', 'last_seen': now, 'monitored': True, 'tenant': 'globex', 'ip': '8.8.4.4', 'token': 'tok-glob1', 'poll_interval': 3600}
devs['fw1'] = {'name': 'op-router', 'hostname': 'op-router', 'group': 'net', 'os': 'Debian 12', 'last_seen': now, 'monitored': True, 'ip': '10.0.0.1'}
put('DEVICES_FILE', devs)


def hb(dev, tok, body):
    b = {'device_id': dev, 'token': tok, 'version': '8.0.2', 'hostname': dev, 'sysinfo': {}}
    b.update(body)
    return call('POST', '/api/heartbeat', None, b, ip='198.51.100.77')[0]


# ---- 1. the dependency sweep is one organisation at a time
ids = {}
for tag, ip in (('t1', '10.0.0.70'), ('t2', '10.0.0.71'), ('own1', '8.8.8.1'), ('own2', '8.8.8.2')):
    r = call('POST', '/api/devices/agentless', SA, {'name': 'acme-' + tag, 'ip': ip, 'group': 'prod', 'device_type': 'nas', 'manual_status': True})
    ids[tag] = (r[1] or {}).get('id')
for a, b in (('t1', 't2'), ('own1', 'own2')):
    call('PUT', '/api/devices/%s/depends-on' % ids[a], SA, {'depends_on': [ids[b]]})
call('PUT', '/api/devices/web1/depends-on', adm, {'depends_on': ['db1']})
inv = {v: k for k, v in ids.items()}
conv = lambda a, b: {'src': a, 'dst': b, 'dport': 5432, 'proto': 6, 'bytes': 9, 'pkts': 1}
put('FLOW_FILE', {
    # the operator's router saw the two addresses that alice wrote into her records, and the operator's own two hosts talking
    'fw1': {'latest': {'ts': now, 'total_bytes': 1, 'conversations': [conv('10.0.0.70', '10.0.0.71'), conv('10.0.0.9', '10.0.0.10')], 'talkers': []}, 'history': []},
    # alice's own exporter saw her own two hosts
    'acme1': {'latest': {'ts': now, 'total_bytes': 1, 'conversations': [conv('8.8.8.1', '8.8.8.2')], 'talkers': []}, 'history': []}})
put('FLOW_DEPS_FILE', {})
api._LOAD_CACHE.clear()
api.run_flow_dep_check_if_due()


def dep(tok):
    r = call('GET', '/api/dependency-health', tok)
    rows = (r[1] or {}).get('edges') if isinstance(r[1], dict) else []
    return {(inv.get(e['device_id']) or e['device_id']): {'status': e['status'], 'ever': e.get('ever_observed'), 'last': e.get('last_observed')} for e in rows}


res['dep_alice'] = dep(SA)
res['dep_vic'] = dep(SV)
res['dep_operator'] = dep(A)
res['dep_stored_edges'] = {inv.get(k.split(':')[0], k.split(':')[0]): bool(v.get('ever_observed')) for k, v in (get('FLOW_DEPS_FILE').get('edges') or {}).items()}

# ---- 2. where somebody signed in from protects the decisions of their own organisation
ihm = api.ip_intel_handlers_mod
TARGET, OFFICE, GW, GW2, GW3 = '185.220.101.5', '185.15.56.1', '185.220.101.9', '185.220.101.10', '185.220.101.11'
pol = {'never_block': []}


def reason(addr, orgs=None, fleet=False):
    api._LOAD_CACHE.clear()
    return ip_intel.never_block_reason(addr, ihm._protected_networks(pol, get('DEVICES_FILE'), orgs, fleet))


def shown(addr):
    return {'operator': bool(reason(addr)), 'acme': bool(reason(addr, {'acme'})), 'globex': bool(reason(addr, {'globex'})), 'public_report': bool(reason(addr, None, True))}


res['signin_before'] = shown(TARGET)
res['vic_login'] = call('POST', '/api/login', None, {'username': 'vic', 'password': PW['vic']}, ip=TARGET)[0]
res['signin_vic'] = shown(TARGET)
api.audit_log('admin', 'login', 'ok', source_ip=OFFICE)
res['signin_operator_staff'] = shown(OFFICE)
res['signin_store_orgs'] = {o: sorted(m) for o, m in (get('SIGNIN_SOURCES_FILE') or {}).items()}
put('SSHGW_SESSIONS_FILE', {'sessions': [
    {'session_id': 's1', 'username': 'vic', 'device_id': 'acme1', 'client_ip': GW, 'started': now - 100, 'duration_s': 5},
    {'session_id': 's2', 'username': 'admin', 'device_id': 'acme1', 'client_ip': GW2, 'started': now - 100, 'duration_s': 5},
    {'session_id': 's3', 'username': 'gone-account', 'device_id': 'acme1', 'client_ip': GW3, 'started': now - 100, 'duration_s': 5}]})
res['gw_tenant_user'] = shown(GW)
res['gw_operator_user'] = shown(GW2)
res['gw_deleted_account'] = shown(GW3)
# the routes themselves: a block on the operator's host, on globex's host, and on acme's own host
res['block_operator_web1'] = call('POST', '/api/ip-intel/block', adm, {'device_id': 'web1', 'ip': TARGET, 'hours': 1})[0]
res['block_bob_glob1'] = call('POST', '/api/ip-intel/block', SB, {'device_id': 'glob1', 'ip': TARGET, 'hours': 1})[0]
res['block_alice_acme1'] = call('POST', '/api/ip-intel/block', SA, {'device_id': 'acme1', 'ip': TARGET, 'hours': 1})[0]
res['block_control_other'] = call('POST', '/api/ip-intel/block', adm, {'device_id': 'web1', 'ip': '185.220.101.6', 'hours': 1})[0]
# a tenant cannot push the operator's addresses out by signing in from many
for i in range(260):
    api._note_sign_in_source('2001:db8::%x' % (i + 1), now + i, 'acme')
st = get('SIGNIN_SOURCES_FILE')
res['signin_cap'] = {'acme': len(st.get('acme') or {}), 'operator_kept': OFFICE in (st.get('default') or {})}

# ---- 3. a name that only a tenant's host carries is not the operator's alert token's to resolve
d3 = get('DEVICES_FILE')
d3['acme_ghost'] = {'name': 'billing-db-01', 'hostname': 'billing-db-01', 'group': 'prod', 'os': 'Debian 12', 'last_seen': now, 'monitored': True, 'tenant': 'acme', 'ip': '8.8.8.9', 'token': 'tok-ag'}
put('DEVICES_FILE', d3)
r = call('POST', '/api/inbound-webhooks', adm, {'label': 'grafana-ops', 'kind': 'alert'})
tok = (r[1] or {}).get('token')
SECRET = 'OPERATOR-ONLY-DETAIL: customer invoices'
res['named_tenant_host'] = call('POST', '/api/webhook/in/%s' % tok, None, {'title': 'CRITICAL billing-db-01 disk full', 'severity': 'critical', 'device': 'billing-db-01', 'body': SECRET})[0]
res['named_operator_host'] = call('POST', '/api/webhook/in/%s' % tok, None, {'title': 'WARN web-one load', 'severity': 'high', 'device': 'web-one', 'body': 'load'})[0]
res['named_by_id'] = call('POST', '/api/webhook/in/%s' % tok, None, {'title': 'NOTE acme-one by id', 'severity': 'low', 'device_id': 'acme1', 'body': 'by id'})[0]
rows = get('ALERTS_FILE').get('alerts') or []
res['alert_device'] = {a['title']: a.get('device_id') for a in rows}


def titles(tok_):
    r = call('GET', '/api/alerts', tok_)
    rows_ = (r[1] or {}).get('alerts') if isinstance(r[1], dict) else r[1]
    return sorted(a.get('title') for a in (rows_ or []))


res['alerts_alice'] = titles(SA)
res['alerts_vic'] = titles(SV)
res['alerts_operator'] = titles(A)

# ---- 4. what a tenant's agent says attacked it is the tenant's word
CALLS = []


def _http(req):
    CALLS.append((req['method'], str(req['url']), str(req.get('data') or req.get('body') or '')))
    if req['method'] == 'POST':
        return 200, {'success': True, 'data': {}}
    if 'abuseipdb' in req['url']:
        return 200, {'data': {'abuseConfidenceScore': 0, 'totalReports': 0, 'countryCode': 'US', 'isp': 'Example'}}
    return 200, {'success': True, 'status': 200, 'abuseConfidenceScore': 0}


api._ip_intel_http = _http
cfg = get('CONFIG_FILE')
cfg.update({'abuseipdb_api_key': 'a' * 80, 'sniffcat_api_key': 's' * 40, 'ip_intel': {'lookup_enabled': True, 'report_enabled': True, 'report_min_count': 10},
            'detections_module_enabled': True, 'traffic_module_enabled': True})
put('CONFIG_FILE', cfg)
ONLY_TENANT, ONLY_OPERATOR, BOTH = '93.184.216.34', '93.184.216.35', '93.184.216.36'
api._LOAD_CACHE.clear()
api.ip_intel_note_attack('acme1', 'sshd.service', ONLY_TENANT, 40, 600)
api.ip_intel_note_attack('web1', 'sshd.service', ONLY_OPERATOR, 40, 600)
api.ip_intel_note_attack('acme1', 'sshd.service', BOTH, 40, 600)
api.ip_intel_note_attack('web1', 'sshd.service', BOTH, 40, 600)
cf = get('IPINTEL_FILE')
cf['last_sweep'] = 0
put('IPINTEL_FILE', cf)
api._LOAD_CACHE.clear()
api.run_ip_intel_if_due()
api._LOAD_CACHE.clear()
dh = api.detections_handlers_mod
dv = get('DEVICES_FILE')
mapped = {}
for who, org in (('operator', 'default'), ('acme', 'acme'), ('globex', 'globex'), ('no_tenancy', None)):
    im = dh._intel_map(org, dv)
    mapped[who] = {ip: bool(D._bad(im, ip, 75, now - 14 * 86400)[0]) for ip in (ONLY_TENANT, ONLY_OPERATOR, BOTH)}
res['bad_contact'] = mapped
# the real sweep (`_collect`) hands each host the map of its own organisation: what the rule is given is read off its context
seen = {}
real_eval = D.evaluate


def spy(ctx, rules, errors):
    im = ctx['intel']
    seen[ctx['host']['id']] = {ip: bool(D._bad(im, ip, 75, now - 14 * 86400)[0]) for ip in (ONLY_TENANT, ONLY_OPERATOR, BOTH)}
    return real_eval(ctx, rules, errors)


D.evaluate = spy
try:
    dh._collect(get('CONFIG_FILE'), now)
finally:
    D.evaluate = real_eval
res['collect_seen'] = seen

# ---- 5. app discovery says nothing about the operator's monitors and integrations to a host of a tenant
cfg = get('CONFIG_FILE')
cfg['monitors'] = [{'label': 'op-db', 'type': 'tcp', 'target': '10.0.0.9:3306', 'target_kind': 'host'},
                   {'label': 'op-web', 'type': 'http', 'target': 'http://intranet.op.example:8080/health', 'target_kind': 'host'},
                   {'label': 'acme-own', 'type': 'tcp', 'target': '127.0.0.1:3307', 'target_kind': 'host', 'via_host': 'acme1'}]
cfg['integrations'] = [{'id': 'int1', 'type': 'jellyfin', 'url': 'http://10.0.0.50:8096', 'name': 'op-jellyfin'}]
put('CONFIG_FILE', cfg)


def hb_app(dev, tok, ip, port, app):
    return hb(dev, tok, {'ip': ip, 'sysinfo': {'discovered': [{'id': app, 'via': ['port'], 'port': port, 'scope': 'lan', 'container': ''}]}})


def app_row(dev, tok_):
    r = call('GET', '/api/devices/%s/apps' % dev, tok_)
    rows_ = ((r[1] or {}).get('apps') or []) if isinstance(r[1], dict) else []
    return [{'monitored': a['monitored'], 'connected': (a.get('connector') or {}).get('connected')} for a in rows_]


hb_app('acme1', 'tok-acme1', '10.0.0.9', 3306, 'mariadb')
res['app_tenant_claims_monitored_address'] = app_row('acme1', SA)
res['app_tenant_claims_monitored_address_viewer'] = app_row('acme1', SV)
hb_app('acme1', 'tok-acme1', '10.0.0.50', 8096, 'jellyfin')
res['app_tenant_claims_integration_address'] = app_row('acme1', SA)
hb_app('acme1', 'tok-acme1', '203.0.113.20', 3307, 'mariadb')
res['app_monitor_that_runs_on_it'] = app_row('acme1', SA)
cfg = get('CONFIG_FILE')
cfg['integrations'].append({'id': 'int2', 'type': 'jellyfin', 'url': 'http://elsewhere.example:8096', 'name': 'bound-to-acme', 'device_id': 'acme1'})
put('CONFIG_FILE', cfg)
hb_app('acme1', 'tok-acme1', '203.0.113.20', 9999, 'jellyfin')
res['app_integration_bound_to_it'] = app_row('acme1', SA)
call('POST', '/api/devices/acme1', SA, {'name': 'intranet.op.example'})
hb_app('acme1', 'tok-acme1', '203.0.113.20', 8080, 'jellyfin')
res['app_tenant_claims_monitored_name'] = app_row('acme1', SA)
# the controls: the operator's own host is matched as before
hb_app('web1', 'tok-web1', '10.0.0.9', 3306, 'mariadb')
res['app_operator_host_monitored'] = app_row('web1', A)
hb_app('web1', 'tok-web1', '10.0.0.50', 8096, 'jellyfin')
res['app_operator_host_connected'] = app_row('web1', A)

# ---- 6. the archive list and the restore of a job are the job's owner's
spec = {'paths': ['/srv/acme-data'], 'method': 'tar', 'dest': {'transport': 'ssh', 'host': 'backup.acme-internal.example', 'port': 22, 'user': 'acmebackup', 'remote_path': '/srv/backups/acme-secret-path'}}
# 8.0.5: 31 February, so no job fires by itself. A job written here has no stamp of its last firing, and the scheduler looks back an hour
# for such a record: run between 06:00 and 07:00 local, '0 6 * * *' queued the jobs during the test's own requests.
job = lambda jid, name, ids_, by, gate: {'id': jid, 'name': name, 'device_ids': ids_, 'device_id': ids_[0], 'device_name': name, 'type': 'file', 'command': '', 'spec': spec, 'cron': '0 6 31 2 *', 'enabled': True,
                                         'created': now - 100, 'created_by': by, 'last_run': 0, 'last_fired_minute': 0, 'tenant_gate': gate, 'scope_gate': None}
bj = get('BACKUP_JOBS_FILE')
bj.setdefault('jobs', []).extend([job('remnantF', 'acme-file-remnant', ['glob1'], 'alice', 'acme'),
                                  job('opjobF', 'operator-file-job', ['acme1', 'web1'], 'admin', None),
                                  job('ownF', 'acme-own-job', ['acme1'], 'alice', 'acme')])
put('BACKUP_JOBS_FILE', bj)
put('CMDS_FILE', {})
res['bob_archives_remnant'] = call('POST', '/api/backup-jobs/remnantF/archives', SB, {'device_id': 'glob1'})[0]
res['bob_restore_remnant'] = call('POST', '/api/backup-jobs/remnantF/restore', SB, {'device_id': 'glob1', 'restore_path': '/srv/bob-restore', 'confirm': 'RESTORE', 'archive': 'remnantF-20260101.tar.gz'})[0]
res['alice_archives_operator_job'] = call('POST', '/api/backup-jobs/opjobF/archives', SA, {'device_id': 'acme1'})[0]
res['alice_restore_operator_job'] = call('POST', '/api/backup-jobs/opjobF/restore', SA, {'device_id': 'acme1', 'restore_path': '/srv/alice-restore', 'confirm': 'RESTORE', 'archive': 'opjobF-20260101.tar.gz'})[0]
res['queued_on_glob1_and_acme1'] = [len(get('CMDS_FILE').get('glob1') or []), len(get('CMDS_FILE').get('acme1') or [])]
res['alice_archives_own_job_control'] = call('POST', '/api/backup-jobs/ownF/archives', SA, {'device_id': 'acme1'})[0]
res['alice_restore_own_job_control'] = call('POST', '/api/backup-jobs/ownF/restore', SA, {'device_id': 'acme1', 'restore_path': '/srv/alice-restore', 'confirm': 'RESTORE', 'archive': 'ownF-20260101.tar.gz'})[0]
res['operator_archives_operator_job_control'] = call('POST', '/api/backup-jobs/opjobF/archives', adm, {'device_id': 'web1'})[0]
res['queued_after_controls'] = len(get('CMDS_FILE').get('acme1') or [])

# ---- 7. the prefix of one host is /32 for IPv4 and /128 for IPv6
d7 = get('DEVICES_FILE')
d7['web1']['ip'] = '2606:4700::1111'
d7['db1']['ip'] = '10.0.0.10'
d7['acme1']['ip'] = '2001:4860:4860::8888'
d7['glob1']['ip'] = '8.8.4.4'
for k in ('fw1', 'acme_ghost'):
    d7.get(k, {}).pop('ip', None)
for k in [k for k in d7 if k not in ('web1', 'db1', 'acme1', 'glob1')]:
    d7[k].pop('ip', None)
put('DEVICES_FILE', d7)
api._LOAD_CACHE.clear()
res['vpn_reach'] = sorted(api._vpn_reach_cidrs({'reach_scope_type': 'all'}))
out['res'] = res
'''
_CACHE = {}


def _results():
    if 'r' not in _CACHE:
        _CACHE['r'] = real_stack.run(_DRIVER, timeout=1500)['res']
    return _CACHE['r']


class TestTheDependencySweepIsOneOrganisationAtATime(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()

    def test_the_operators_exporter_does_not_make_a_tenants_edge_observed(self):
        for who in ('dep_alice', 'dep_vic'):
            e = self.r[who]['t1']
            self.assertEqual((e['status'], e['ever'], e['last']), ('unverifiable', False, 0),
                             '%s read, from the sweep, that the operator\'s router had exported a conversation between the two addresses that its tenant wrote: %s' % (who, e))
        self.assertFalse(self.r['dep_stored_edges']['t1'], 'the sweep stored the operator\'s conversation as the tenant\'s edge')

    def test_a_tenants_own_exporter_still_verifies_its_own_edge(self):
        for who in ('dep_alice', 'dep_vic'):
            e = self.r[who]['own1']
            self.assertEqual((e['status'], e['ever']), ('ok', True), '%s: control, an exporter of acme\'s own and two hosts of its own: %s' % (who, e))
        self.assertTrue(self.r['dep_stored_edges']['own1'])

    def test_the_operators_own_edge_is_still_verified(self):
        e = self.r['dep_operator']['web1']
        self.assertEqual((e['status'], e['ever']), ('ok', True), e)


class TestWhereSomebodySignedInFromProtectsTheirOwnOrganisation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()

    def test_a_tenants_sign_in_protects_that_tenants_decisions_and_a_public_report_only(self):
        self.assertEqual(self.r['signin_before'], {'operator': False, 'acme': False, 'globex': False, 'public_report': False}, 'control: nothing protects the address before the sign-in')
        self.assertEqual(self.r['vic_login'], 200, 'control: the sign-in itself')
        self.assertEqual(self.r['signin_vic'], {'operator': False, 'acme': True, 'globex': False, 'public_report': True},
                         'a viewer of acme made the address unblockable for the operator and for globex: %s' % self.r['signin_vic'])

    def test_the_operators_staff_protect_every_decision(self):
        self.assertEqual(self.r['signin_operator_staff'], {'operator': True, 'acme': True, 'globex': True, 'public_report': True})

    def test_the_store_is_kept_for_each_organisation(self):
        self.assertEqual(self.r['signin_store_orgs'].get('acme'), ['185.220.101.5'])
        self.assertEqual(self.r['signin_store_orgs'].get('default'), ['185.15.56.1'])

    def test_the_gateway_sessions_belong_to_the_account_that_opened_them(self):
        self.assertEqual(self.r['gw_tenant_user'], {'operator': False, 'acme': True, 'globex': False, 'public_report': True})
        self.assertEqual(self.r['gw_operator_user'], {'operator': True, 'acme': True, 'globex': True, 'public_report': True})
        self.assertEqual(self.r['gw_deleted_account'], {'operator': False, 'acme': True, 'globex': False, 'public_report': True},
                         'an account that was deleted since is read as the organisation of the host it reached')

    def test_the_routes_agree(self):
        self.assertEqual(self.r['block_operator_web1'], 200, 'the operator could not block an address that a viewer of a tenant signed in from')
        self.assertEqual(self.r['block_bob_glob1'], 200, 'globex could not block an address that a viewer of acme signed in from')
        self.assertEqual(self.r['block_alice_acme1'], 409, 'control: acme\'s own administrator is stopped from blocking where its own people sign in from')
        self.assertEqual(self.r['block_control_other'], 200)

    def test_one_tenant_cannot_push_the_operators_addresses_out(self):
        self.assertEqual(self.r['signin_cap']['acme'], 200, 'a tenant is kept to 200 addresses')
        self.assertTrue(self.r['signin_cap']['operator_kept'], 'the operator\'s own address was pushed out by 260 sign-ins of a tenant')


class TestAnAlertTokenWithoutAPinDoesNotNameATenantsHost(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()

    def test_a_name_that_only_a_tenant_holds_names_nobody(self):
        self.assertEqual(self.r['named_tenant_host'], 200)
        self.assertIsNone(self.r['alert_device']['CRITICAL billing-db-01 disk full'], 'the alert of the operator\'s monitoring was put on the host of the tenant that renamed itself')
        self.assertNotIn('CRITICAL billing-db-01 disk full', self.r['alerts_alice'])
        self.assertNotIn('CRITICAL billing-db-01 disk full', self.r['alerts_vic'])
        self.assertIn('CRITICAL billing-db-01 disk full', self.r['alerts_operator'], 'control: the operator reads it')

    def test_the_operators_hosts_and_an_id_still_work(self):
        self.assertEqual(self.r['alert_device']['WARN web-one load'], 'web1')
        self.assertEqual(self.r['alert_device']['NOTE acme-one by id'], 'acme1')
        self.assertIn('NOTE acme-one by id', self.r['alerts_alice'], 'control: an alert that names the host by its id is the tenant\'s')


class TestATenantsWordIsNotAnotherOrganisationsEvidence(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()

    def test_the_detections_rule_reads_the_evidence_each_organisation_may_vouch_for(self):
        m = self.r['bad_contact']
        self.assertEqual(m['operator']['93.184.216.34'], False, 'a tenant\'s word made an address that the operator\'s hosts call a bad contact of the operator\'s hosts')
        self.assertEqual(m['globex']['93.184.216.34'], False, 'and one of another tenant\'s')
        self.assertEqual(m['acme']['93.184.216.34'], True, 'control: it is the tenant\'s own evidence for its own hosts')
        for who in ('operator', 'acme', 'globex'):
            self.assertEqual(m[who]['93.184.216.35'], True, 'the operator\'s own evidence protects every organisation (%s)' % who)
            self.assertEqual(m[who]['93.184.216.36'], True, who)
        self.assertEqual(m['no_tenancy']['93.184.216.34'], True, 'with no tenancy every host is one organisation')

    def test_the_real_sweep_gives_each_host_the_map_of_its_own_organisation(self):
        s = self.r['collect_seen']
        self.assertTrue({'web1', 'acme1', 'glob1'} <= set(s), 'control: the sweep ran the rules for hosts of all three organisations: %s' % sorted(s))
        self.assertEqual((s['web1']['93.184.216.34'], s['glob1']['93.184.216.34'], s['acme1']['93.184.216.34']), (False, False, True),
                         'the evidence of acme\'s agent reached the rule for the operator\'s host and for globex\'s: %s' % s)
        for host in ('web1', 'acme1', 'glob1'):
            self.assertTrue(s[host]['93.184.216.35'] and s[host]['93.184.216.36'], '%s: the operator\'s own evidence is every host\'s' % host)


class TestAppDiscoverySaysNothingAboutTheOperatorsMonitors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()

    def test_a_tenant_that_writes_the_address_of_a_monitor_learns_nothing(self):
        for k in ('app_tenant_claims_monitored_address', 'app_tenant_claims_monitored_address_viewer', 'app_tenant_claims_monitored_name'):
            self.assertTrue(self.r[k] and all(row['monitored'] is False for row in self.r[k]), '%s: %s' % (k, self.r[k]))
        self.assertTrue(all(row['connected'] is False for row in self.r['app_tenant_claims_integration_address']), self.r['app_tenant_claims_integration_address'])

    def test_what_the_operator_bound_to_the_host_is_still_shown(self):
        self.assertTrue(all(row['monitored'] is True for row in self.r['app_monitor_that_runs_on_it']), 'a monitor that runs on the host is its own')
        self.assertTrue(all(row['connected'] is True for row in self.r['app_integration_bound_to_it']), 'an integration bound to the host is its own')

    def test_the_operators_own_host_is_matched_as_before(self):
        self.assertTrue(all(row['monitored'] is True for row in self.r['app_operator_host_monitored']), self.r['app_operator_host_monitored'])
        self.assertTrue(all(row['connected'] is True for row in self.r['app_operator_host_connected']), self.r['app_operator_host_connected'])


class TestTheArchiveListAndTheRestoreAreTheJobsOwners(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()

    def test_another_tenants_job_is_not_found(self):
        self.assertEqual(self.r['bob_archives_remnant'], 404)
        self.assertEqual(self.r['bob_restore_remnant'], 404)

    def test_an_operators_job_that_also_names_a_host_of_the_caller_is_not_found(self):
        self.assertEqual(self.r['alice_archives_operator_job'], 404)
        self.assertEqual(self.r['alice_restore_operator_job'], 404)
        self.assertEqual(self.r['queued_on_glob1_and_acme1'], [0, 0], 'a command that carried the job\'s destination was queued on the caller\'s host')

    def test_the_controls_still_work(self):
        self.assertEqual(self.r['alice_archives_own_job_control'], 200)
        self.assertEqual(self.r['alice_restore_own_job_control'], 200)
        self.assertEqual(self.r['operator_archives_operator_job_control'], 200)
        self.assertGreaterEqual(self.r['queued_after_controls'], 1)


class TestTheVpnReachIsOneHostPerPrefix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()

    def test_an_ipv6_host_is_a_slash_128(self):
        self.assertEqual(self.r['vpn_reach'], ['10.0.0.10/32', '2001:4860:4860::8888/128', '2606:4700::1111/128', '8.8.4.4/32'],
                         '`/32` after an IPv6 address is a network of 2^96 addresses: %s' % self.r['vpn_reach'])


if __name__ == '__main__':
    unittest.main()
