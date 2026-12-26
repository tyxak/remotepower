#!/usr/bin/env python3
"""8.0.2 (the fourteenth read): the thirteenth batch of fixes, read by someone who had not written it (`tests/real_stack.py`; `alice` administers the tenant acme, `bob` the tenant globex, `admin` is the
operator, web1 and db1 are the operator's, acme1 is acme's).

What came back:

  * **the literal-only rule was bypassed by an IPv6 scope id** (High). `2606:4700::1111%x@192.168.1.252` parses as a public IPv6 address with the scope id `x@192.168.1.252`, the text as typed was handed to
    `ssh` as `user@<text>`, and ssh splits at the LAST `@`: the server connected to the private address, at a port that the tenant chose. The check returns the canonical text of the address that it parsed now
    (and refuses a scope id), and both SSH argv builders refuse a host that is not a plain name or address;
  * the monitor fan-out was bypassed the same way: the sanitiser of a ping target keeps letters, digits, dots and dashes, so `3232:2360:28::` became `3232236028`, which `ping` reads as 192.168.1.252 (Medium);
  * a move left the first owner's compose stack (its YAML and environment) and backup jobs (a command with a repository password, a destination) readable, and the backup jobs runnable, by the second owner (Medium);
  * a tenant's own address claims were read as the truth in four more places: the flow conversations of every exporter (dependency health), the "managed" mark of the network discovery (it hid an address from the
    operator's list and told a tenant which addresses another organisation held), the installation-wide never-block set (a tenant's agent made an address unblockable for everyone), and the first host in the store
    that carried the name that an operator's alert token named (Medium, all four);
  * a host of a tenant whose address the server may not use was shown online for good (Low).
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_DRIVER = r'''
import ssh_agent
import ssh_exec
res = {}
SA = SESS['alice']
SB = SESS['bob']
A = SESS['admin']
adm = session('admin', stepped_up=True)
devs = get('DEVICES_FILE')
devs['web1'].update({'ip': '10.0.0.9', 'last_seen': now})
devs['db1'].update({'ip': '10.0.0.10', 'last_seen': now})
devs['acme1'].update({'token': 'tok-acme1', 'ip': '8.8.8.8', 'last_seen': now})
devs['acme2'] = {'name': 'acme-two', 'hostname': 'acme-two', 'group': 'prod', 'os': 'Debian 12', 'last_seen': now, 'monitored': True, 'tenant': 'acme', 'ip': '8.8.4.4'}
devs['glob1'] = {'name': 'globex-one', 'hostname': 'globex-one', 'group': 'prod', 'os': 'Debian 12', 'last_seen': now, 'monitored': True, 'tenant': 'globex', 'ip': '10.9.9.9', 'token': 'tok-glob1'}
put('DEVICES_FILE', devs)
TX = {'tenant': 'acme'}

# ---- 1. the text of an address is not the address that was parsed
forms = ['2606:4700::1111%x@192.168.1.252', 'fe80::1%eth0', '2606:4700::1111%eth0', '[2606:4700:0:0:0:0:0:1111]', '2606:4700::1111', '8.8.8.8', ' 8.8.8.8 ',
         '2606:4700::1111@192.168.1.252', '8.8.8.8@192.168.1.252', '8.8.8.8/32', '::ffff:8.8.8.8']
res['canonical'] = {f: api._tenant_probe_address(TX, f) for f in forms}
bad = '2606:4700::1111%x@192.168.1.252'
ops = {}
for label, fn in (('ssh_exec', lambda h: ssh_exec._ssh_base_argv(h, 'root', 22)), ('ssh_agent', lambda h: ssh_agent.build_ssh_argv(h, 'root', 22, '/tmp/k', 'id'))):
    for h in (bad, 'host@evil', 'host name', 'a/b', '8.8.8.8', 'nas.example.com', '2606:4700::1111'):
        try:
            fn(h)
            ops[label + ':' + h] = 'ok'
        except Exception as e:
            ops[label + ':' + h] = type(e).__name__
res['argv'] = ops
r = call('POST', '/api/devices/agentless', SA, {'name': 'acme-zone', 'ip': bad, 'group': 'prod', 'device_type': 'nas'})
zid = (r[1] or {}).get('id')
res['zone_host'] = [r[0], get('DEVICES_FILE').get(zid, {}).get('reachability')]
res['zone_ssh_save'] = call('PATCH', '/api/devices/%s/ssh' % zid, SA, {'enabled': True, 'username': 'root', 'password': 'pw', 'port': '22'})[0]
res['zone_icmp_save'] = call('POST', '/api/devices/%s' % zid, adm, {'reachability': 'icmp'})[0]

# ---- 2. the monitor fan-out reads the text that the sanitiser leaves
api._run_monitor_probes = lambda results: results
d2 = get('DEVICES_FILE')
d2['m_digits'] = {'name': 'm-digits', 'tenant': 'acme', 'group': 'mon', 'ip': '3232:2360:28::', 'last_seen': now, 'monitored': True}
d2['m_pub'] = {'name': 'm-pub', 'tenant': 'acme', 'group': 'mon', 'ip': '8.8.4.4', 'last_seen': now, 'monitored': True}
d2['m_op'] = {'name': 'm-op', 'group': 'mon', 'ip': '10.0.0.9', 'last_seen': now, 'monitored': True}
put('DEVICES_FILE', d2)
rows = api._execute_monitor_checks([{'label': 'g-ping', 'type': 'ping', 'target_kind': 'group', 'target': 'mon'}])
res['fanout_ping'] = sorted(r[1] for r in rows if isinstance(r, tuple))
rows = api._execute_monitor_checks([{'label': 'g-tcp', 'type': 'tcp', 'target_kind': 'group', 'target': 'mon', 'port': 22}])
res['fanout_tcp'] = sorted(r[1] for r in rows if isinstance(r, tuple))

# ---- 3. an address that a tenant claims is its own in its own view only
def hb(dev, tok, body):
    b = {'device_id': dev, 'token': tok, 'version': '8.0.2', 'hostname': dev, 'sysinfo': {}}
    b.update(body)
    return call('POST', '/api/heartbeat', None, b, ip='198.51.100.77')[0]


cands = ['10.0.0.9', '10.0.0.10', '10.9.9.9', '10.0.0.77', '10.0.0.78']
hb('acme1', 'tok-acme1', {'cmd_output': {'netscan': {'ok': True, 'method': 'arp', 'hosts': [{'ip': c, 'mac': '', 'hostname': ''} for c in cands]}}})
d = call('GET', '/api/discovery', SA)
res['alice_discovery'] = sorted(h['ip'] for h in ((d[1] or {}).get('hosts') or [])) if isinstance(d[1], dict) else d
# the operator's host reports a scan that holds an address that alice wrote into the record of an agentless host
r = call('POST', '/api/devices/agentless', SA, {'name': 'acme-claim', 'ip': '10.0.0.55', 'group': 'prod', 'device_type': 'nas'})
devs3 = get('DEVICES_FILE')
devs3['web1']['token'] = 'tok-web1'
put('DEVICES_FILE', devs3)
hb('web1', 'tok-web1', {'cmd_output': {'netscan': {'ok': True, 'method': 'arp', 'hosts': [{'ip': c, 'mac': '', 'hostname': ''} for c in ('10.0.0.55', '10.0.0.56', '10.0.0.10')]}}})
d = call('GET', '/api/discovery', A)
res['operator_discovery'] = sorted(h['ip'] for h in ((d[1] or {}).get('hosts') or [])) if isinstance(d[1], dict) else d

# dependency health: the conversations of the operator's exporter are the operator's
put('FLOW_FILE', {'web1': {'latest': {'ts': now, 'total_bytes': 1, 'conversations': [{'src': '10.0.0.9', 'dst': '10.0.0.10', 'dport': 5432, 'proto': 6, 'bytes': 9, 'pkts': 1}], 'talkers': []}, 'history': []}})
ids = {}
for tag, ip in (('t1', '10.0.0.9'), ('t2', '10.0.0.10'), ('t3', '8.8.8.1'), ('t4', '8.8.8.2')):
    r = call('POST', '/api/devices/agentless', SA, {'name': 'acme-' + tag, 'ip': ip, 'group': 'prod', 'device_type': 'nas'})
    ids[tag] = (r[1] or {}).get('id')
for a, b in (('t1', 't2'), ('t3', 't4')):
    call('PUT', '/api/devices/%s/depends-on' % ids[a], SA, {'depends_on': [ids[b]]})
inv = {v: k for k, v in ids.items()}
edges = lambda tok: {e['device_id']: e['status'] for e in ((call('GET', '/api/dependency-health', tok)[1] or {}).get('edges') or [])}
e1 = edges(SA)
res['dep_operators_flow_read_by_alice'] = e1.get(ids['t1'])
# the control: an exporter that alice owns, with the conversation of her own two hosts
put('FLOW_FILE', {'acme1': {'latest': {'ts': now, 'total_bytes': 1, 'conversations': [{'src': '8.8.8.1', 'dst': '8.8.8.2', 'dport': 22, 'proto': 6, 'bytes': 9, 'pkts': 1}], 'talkers': []}, 'history': []}})
res['dep_own_flow_read_by_alice'] = edges(SA).get(ids['t3'])

# ---- 4. the never-block set: a tenant's agent reports what it likes about itself
import ip_intel
ihm = api.ip_intel_handlers_mod
TARGET = '185.220.101.5'
hb('acme1', 'tok-acme1', {'sysinfo': {'network': [{'iface': 'eth0', 'ip': TARGET, 'mac': ''}], 'host_addresses': [TARGET]}})
dv = get('DEVICES_FILE')
pol = {'never_block': []}
res['never_block'] = {'operator': ip_intel.never_block_reason(TARGET, ihm._protected_networks(pol, dv)),
                      'the_tenants_own': ip_intel.never_block_reason(TARGET, ihm._protected_networks(pol, dv, {'acme'})),
                      'another_tenant': ip_intel.never_block_reason(TARGET, ihm._protected_networks(pol, dv, {'globex'})),
                      'operators_own_host_for_everyone': ip_intel.never_block_reason('10.0.0.9', ihm._protected_networks(pol, dv, {'globex'})),
                      'for_a_public_report': ip_intel.never_block_reason(TARGET, ihm._protected_networks(pol, dv, None, True))}

# ---- 5. an alert token without a pin names a host by its name
d5 = get('DEVICES_FILE')
d5['fw1'] = {'name': 'fw-edge-01', 'hostname': 'fw-edge-01', 'group': 'prod', 'last_seen': now, 'monitored': True}
d5['dup_a'] = {'name': 'dup-host', 'hostname': 'dup-host', 'tenant': 'acme', 'last_seen': now, 'monitored': True}
d5['dup_g'] = {'name': 'dup-host', 'hostname': 'dup-host', 'tenant': 'globex', 'last_seen': now, 'monitored': True}
d5['solo'] = {'name': 'solo-host', 'hostname': 'solo-host', 'tenant': 'acme', 'last_seen': now, 'monitored': True}
# a tenant's host with the operator's name comes first in the store
d5 = {'tenant_squat': {'name': 'fw-edge-01', 'hostname': 'fw-edge-01', 'tenant': 'acme', 'last_seen': now, 'monitored': True}, **d5}
put('DEVICES_FILE', d5)
tok = {'kind': 'alert'}
res['names'] = {n: api._resolve_inbound_device(tok, {'device': n})[0] for n in ('fw-edge-01', 'dup-host', 'solo-host', 'nobody')}

# ---- 6. a host of a tenant that the server cannot check
r = call('POST', '/api/devices/agentless', SA, {'name': 'acme-private', 'ip': '10.50.0.5', 'group': 'prod', 'device_type': 'nas'})
pid = (r[1] or {}).get('id')
r = call('POST', '/api/devices/agentless', SA, {'name': 'acme-public', 'ip': '8.8.8.9', 'group': 'prod', 'device_type': 'nas'})
bid = (r[1] or {}).get('id')
r = call('POST', '/api/devices/agentless', A, {'name': 'op-private', 'ip': '10.50.0.6', 'group': 'prod', 'device_type': 'nas'})
xid = (r[1] or {}).get('id')
dz = get('DEVICES_FILE')
res['reachability_at_create'] = {'tenant_private': dz[pid].get('reachability'), 'tenant_public': dz[bid].get('reachability'), 'operator_private': dz[xid].get('reachability')}
res['reachability_icmp_saved'] = {'tenant_private': call('POST', '/api/devices/%s' % pid, adm, {'reachability': 'icmp'})[0],
                                  'tenant_public': call('POST', '/api/devices/%s' % bid, adm, {'reachability': 'icmp'})[0]}
# a host that a tenant made before this release is put in manual mode by the next sweep
dz = get('DEVICES_FILE')
dz[pid].pop('reachability', None)
put('DEVICES_FILE', dz)
api._ping_hosts = lambda probes: {p[0]: True for p in probes}
cfg7 = get('CONFIG_FILE')
cfg7['last_agentless_ping'] = 0
put('CONFIG_FILE', cfg7)
api.run_agentless_reachability_if_due()
res['legacy_host_after_sweep'] = get('DEVICES_FILE')[pid].get('reachability')

# ---- 7. the move leaves a compose stack, backup jobs and links of the first owner
r = call('POST', '/api/backup-jobs', SA, {'name': 'alice-restic', 'type': 'command', 'command': 'RESTIC_PASSWORD=ALICE-RESTIC-PW restic backup /data', 'device_ids': ['acme1'], 'cron': '0 3 * * *'})
r = call('POST', '/api/backup-jobs', SA, {'name': 'alice-two-hosts', 'type': 'command', 'command': 'echo two', 'device_ids': ['acme1', 'acme2'], 'cron': '0 4 * * *'})
r = call('POST', '/api/backup-jobs', A, {'name': 'operator-job', 'type': 'command', 'command': 'echo operator', 'device_ids': ['acme1', 'web1'], 'cron': '0 5 * * *'})
put('COMPOSE_STACKS_FILE', {'st_alice': {'name': 'alice-app', 'device_id': 'acme1', 'yaml': 'environment: ALICE-COMPOSE-SECRET', 'created_by': 'alice', 'created_ts': now - 100},
                            'st_op': {'name': 'op-app', 'device_id': 'acme1', 'yaml': 'x: 1', 'created_by': 'admin', 'created_ts': now - 100},
                            'st_gone': {'name': 'gone-app', 'device_id': 'acme1', 'yaml': 'y: 1', 'created_by': 'someone-deleted', 'created_ts': now - 100},
                            'st_other': {'name': 'other-app', 'device_id': 'web1', 'yaml': 'z: 1', 'created_by': 'alice', 'created_ts': now - 100}})
put('TUNNELS_FILE', {'tun_a': {'endpoints': ['acme1', 'acme2'], 'created_at': now, 'created_by': 'alice', 'tenant_gate': 'acme'},
                     'tun_o': {'endpoints': ['acme1', 'web1'], 'created_at': now, 'created_by': 'admin', 'tenant_gate': None}})
# 8.0.5: 31 February, so no job fires by itself. A job written here has no stamp of its last firing, and the scheduler looks back an hour
# for such a record: run between 06:00 and 07:00 local, '0 6 * * *' queued the jobs during the test's own requests.
bj0 = get('BACKUP_JOBS_FILE')
bj0.setdefault('jobs', []).append({'id': 'remnant1', 'name': 'remnant', 'device_ids': ['glob1'], 'device_id': 'glob1', 'device_name': 'globex-one', 'type': 'command', 'command': 'echo REMNANT-OF-ACME', 'spec': None, 'cron': '0 6 31 2 *', 'enabled': True, 'created': now - 100, 'created_by': 'alice', 'last_run': 0, 'last_fired_minute': 0, 'tenant_gate': 'acme'})
put('BACKUP_JOBS_FILE', bj0)
jobs_before = sorted(j['name'] for j in (get('BACKUP_JOBS_FILE').get('jobs') or []))
res['jobs_before'] = jobs_before
r = call('POST', '/api/devices/acme1', adm, {'tenant': 'globex'})
res['move'] = r[0]
res['stacks_after'] = sorted(get('COMPOSE_STACKS_FILE').keys())
jobs = {j['name']: j for j in (get('BACKUP_JOBS_FILE').get('jobs') or [])}
res['jobs_after'] = {n: sorted(j.get('device_ids') or []) for n, j in jobs.items()}
res['links_after'] = sorted(get('TUNNELS_FILE').keys())
res['bob_lists_jobs'] = sorted(j.get('name') for j in ((call('GET', '/api/backup-jobs', SB)[1] or {}).get('jobs') or [])) if isinstance(call('GET', '/api/backup-jobs', SB)[1], dict) else None
# a job of the first owner that survived on another host (alice's two-host job keeps acme2) is not the second owner's either
if 'alice-two-hosts' in jobs:
    res['bob_runs_alices_job'] = call('POST', '/api/backup-jobs/%s/run' % jobs['alice-two-hosts']['id'], SB, {})[0]
res['bob_runs_the_remnant'] = call('POST', '/api/backup-jobs/remnant1/run', SB, {})[0]
res['operator_runs_the_remnant_control'] = call('POST', '/api/backup-jobs/remnant1/run', A, {})[0]
out['res'] = res
'''

_CACHE = {}


def _results():
    if 'r' not in _CACHE:
        _CACHE['r'] = real_stack.run(_DRIVER, timeout=900)['res']
    return _CACHE['r']


class TestTheTextOfAnAddressIsNotTheAddressThatWasParsed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()

    def test_a_scope_id_and_a_second_address_in_the_text_are_refused(self):
        c = self.r['canonical']
        for refused in ('2606:4700::1111%x@192.168.1.252', 'fe80::1%eth0', '2606:4700::1111%eth0', '2606:4700::1111@192.168.1.252', '8.8.8.8@192.168.1.252', '8.8.8.8/32'):
            self.assertEqual(c[refused], '', '%r was taken for a public address, and ssh read the text after the @ as the host' % refused)

    def test_what_is_returned_is_the_canonical_text_of_the_address_that_was_parsed(self):
        c = self.r['canonical']
        self.assertEqual(c['2606:4700::1111'], '2606:4700::1111')
        self.assertEqual(c['[2606:4700:0:0:0:0:0:1111]'], '2606:4700::1111', 'brackets and zeros are gone: the client gets the one text that was checked')
        self.assertEqual((c['8.8.8.8'], c[' 8.8.8.8 ']), ('8.8.8.8', '8.8.8.8'))

    def test_both_ssh_argv_builders_refuse_a_host_that_is_not_plain(self):
        a = self.r['argv']
        for who in ('ssh_exec', 'ssh_agent'):
            for host in ('2606:4700::1111%x@192.168.1.252', 'host@evil', 'host name', 'a/b'):
                self.assertNotEqual(a['%s:%s' % (who, host)], 'ok', '%s accepted %r' % (who, host))
            for host in ('8.8.8.8', 'nas.example.com', '2606:4700::1111'):
                self.assertEqual(a['%s:%s' % (who, host)], 'ok', '%s refused %r, a plain host' % (who, host))

    def test_the_settings_of_a_host_with_such_an_address_are_refused_at_save(self):
        self.assertEqual(self.r['zone_host'], [200, 'manual'], 'a host of a tenant that the server cannot check starts in manual mode')
        self.assertEqual(self.r['zone_ssh_save'], 400, 'the ssh settings saved and a connection to the private address followed')
        self.assertEqual(self.r['zone_icmp_save'], 400)

    def test_the_monitor_fan_out_probes_the_address_that_was_checked_or_nothing(self):
        self.assertEqual(self.r['fanout_ping'], ['10.0.0.9', '8.8.4.4'], 'the sanitiser turned `3232:2360:28::` into `3232236028`, which ping reads as 192.168.1.252: %s' % self.r['fanout_ping'])
        self.assertEqual(self.r['fanout_tcp'], ['10.0.0.9:22', '8.8.4.4:22'])


class TestAnAddressThatATenantClaimsIsItsOwnInItsOwnViewOnly(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()

    def test_a_tenants_discovery_does_not_say_which_addresses_another_organisation_holds(self):
        self.assertEqual(self.r['alice_discovery'], sorted(['10.0.0.9', '10.0.0.10', '10.9.9.9', '10.0.0.77', '10.0.0.78']),
                         'the list left out the addresses of the operator\'s hosts and of another tenant\'s, as "managed": %s' % self.r['alice_discovery'])

    def test_a_tenant_cannot_hide_an_address_from_the_operators_discovery(self):
        self.assertEqual(self.r['operator_discovery'], ['10.0.0.55', '10.0.0.56', '10.0.0.77', '10.0.0.78'], 'the address that a tenant wrote into its own record was "managed" for the operator (.55 and .56 are its own scan, .77 and .78 the tenant\'s): %s' % self.r['operator_discovery'])

    def test_the_flow_of_an_exporter_is_read_through_the_hosts_of_its_own_organisation(self):
        self.assertNotEqual(self.r['dep_operators_flow_read_by_alice'], 'ok', 'the operator\'s exporter said, to a tenant that claimed its addresses, that the two hosts were talking')
        self.assertEqual(self.r['dep_own_flow_read_by_alice'], 'ok', 'control: an exporter of its own, and two hosts of its own')

    def test_an_address_that_a_tenant_reports_protects_that_tenants_decisions_only(self):
        n = self.r['never_block']
        self.assertEqual(n['operator'], '', 'a tenant\'s agent made an address unblockable, unreportable and unbannable for the operator')
        self.assertTrue(n['the_tenants_own'], 'control: it is on the never-block list for the tenant\'s own hosts')
        self.assertEqual(n['another_tenant'], '')
        self.assertTrue(n['operators_own_host_for_everyone'], 'the operator\'s hosts are protected for every organisation')
        self.assertTrue(n['for_a_public_report'], 'a public report is filed under the operator\'s account: no host of anyone is reported as an attacker')

    def test_an_alert_token_without_a_pin_does_not_take_the_first_host_with_the_name(self):
        names = self.r['names']
        self.assertNotEqual(names['fw-edge-01'], 'tenant_squat', 'the operator\'s critical alert attached to the host of the tenant that registered the name first')
        self.assertEqual(names['fw-edge-01'], 'fw1')
        self.assertEqual(names['dup-host'], '', 'a name that two tenants hold names nobody')
        self.assertEqual(names['solo-host'], '', 'a name that only a tenant holds names nobody (the fifteenth read: the operator\'s token attributes by name among the operator\'s own hosts)')
        self.assertEqual(names['nobody'], '')


class TestAHostThatCannotBeCheckedSaysSo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()

    def test_it_starts_in_manual_mode_and_cannot_be_given_a_check_that_never_runs(self):
        c = self.r['reachability_at_create']
        self.assertEqual(c['tenant_private'], 'manual')
        self.assertIsNone(c['tenant_public'], 'control: a public address is pinged, so the mode is the default')
        self.assertIsNone(c['operator_private'], 'control: the operator\'s own host at a private address is pinged as before')
        s = self.r['reachability_icmp_saved']
        self.assertEqual((s['tenant_private'], s['tenant_public']), (400, 200))

    def test_a_host_that_a_tenant_made_before_is_put_in_manual_mode_by_the_next_sweep(self):
        self.assertEqual(self.r['legacy_host_after_sweep'], 'manual', 'it stayed "up" for good')


class TestWhatTheFirstOwnerSetUpToRunOnAHostDoesNotStayWithIt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()

    def test_the_move_works(self):
        self.assertEqual(self.r['move'], 200)
        self.assertEqual(self.r['jobs_before'], ['alice-restic', 'alice-two-hosts', 'operator-job', 'remnant'])

    def test_the_stack_of_another_organisation_is_dropped_and_the_others_stay(self):
        self.assertEqual(self.r['stacks_after'], ['st_op', 'st_other'], 'the first owner\'s YAML (with its environment) was listed to the second owner, and so was a stack of a deleted account: %s' % self.r['stacks_after'])

    def test_the_backup_jobs_of_the_first_owner_lose_the_host(self):
        j = self.r['jobs_after']
        self.assertNotIn('alice-restic', j, 'a job that named only the host that moved is gone: the command held the repository password')
        self.assertEqual(j['alice-two-hosts'], ['acme2'], 'a job with another host keeps that one')
        self.assertEqual(j['operator-job'], ['acme1', 'web1'], 'the operator\'s own job is not touched')

    def test_the_second_owner_neither_lists_nor_runs_a_job_of_the_first(self):
        self.assertNotIn('alice-two-hosts', self.r['bob_lists_jobs'] or [])
        self.assertIn(self.r.get('bob_runs_alices_job'), (404, 403), 'the second owner ran the first owner\'s job')

    def test_a_job_of_another_tenant_is_not_the_callers_whatever_host_it_names(self):
        self.assertNotIn('remnant', self.r['bob_lists_jobs'] or [], 'a job that acme made, naming only a host of globex, was listed to globex')
        self.assertIn(self.r['bob_runs_the_remnant'], (404, 403), 'and globex ran it, and restored from it')
        self.assertNotIn(self.r['operator_runs_the_remnant_control'], (404, 403), 'control: the operator may run it')

    def test_a_link_to_a_host_of_another_organisation_is_cut(self):
        self.assertEqual(self.r['links_after'], ['tun_o'])


if __name__ == '__main__':
    unittest.main()
