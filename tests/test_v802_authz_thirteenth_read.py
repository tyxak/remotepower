#!/usr/bin/env python3
"""8.0.2 (the thirteenth read): the twelfth batch of fixes, read by someone who had not written it (`tests/real_stack.py`; `alice` administers the tenant acme, `bob` the tenant globex, `admin` is the operator,
web1 is the operator's, acme1 is acme's).

What came back:

  * **a tenant claimed the address of an exporter and read its syslog and flow data** (High). The two receivers know a datagram by its source address and find the host whose `ip` is that address; `ip` is text
    that a host's administrator or its agent writes, and the last host to claim an address won. A tenant made an agentless host with the address of the operator's firewall and a token of its own;
  * the VPN hub put the `ip` of every host in a tunnel's scope in the allowed addresses of its clients, a tenant's among them, and the operator's group and tag monitors probed a tenant's host at whatever
    address it had written, with the result in a count that every caller reads (Medium, both);
  * **a regression of the twelfth batch**: a host of a tenant was looked up by name, one name at a time in the sweeps, and a tenant can make any number of hosts: twenty names behind a slow nameserver stalled the
    sweeps for eight seconds (Medium). A host of a tenant is reached at an address now and a name is never looked up for it;
  * the move left a parked approval that the second owner could approve (it ran the first owner's command on its host), the ignores and cleared log lines of the host, and the credentials that the first owner had
    typed into the host's record, which the second owner could point at a server of its own (Low to Medium); `fec0::/10` passed as a public address (Low).
"""
import importlib.util
import inspect
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

ROOT = pathlib.Path(real_stack.ROOT)

_DRIVER = r'''
import socket
import time as _t
res = {}
A = SESS['admin']
SA = SESS['alice']
SB = SESS['bob']
adm = session('admin', stepped_up=True)

# ---- the fleet: the operator's host at a private address, and hosts of acme at a private address, at a public address, and with a name only
devs = get('DEVICES_FILE')
devs['web1']['ip'] = '10.0.0.9'
devs['t_priv'] = {'name': 't-priv', 'hostname': 't-priv', 'group': 'prod', 'os': 'Debian 12', 'last_seen': now, 'monitored': True, 'tenant': 'acme', 'ip': '10.20.30.40', 'agentless': True}
devs['t_pub'] = {'name': 't-pub', 'hostname': 't-pub', 'group': 'prod', 'os': 'Debian 12', 'last_seen': now, 'monitored': True, 'tenant': 'acme', 'ip': '8.8.4.4', 'agentless': True}
devs['t_name'] = {'name': 't-name', 'hostname': 'slow.example.test', 'group': 'prod', 'os': 'Debian 12', 'last_seen': now, 'monitored': True, 'tenant': 'acme', 'agentless': True}
put('DEVICES_FILE', devs)

# ---- the VPN hub's reach list
res['vpn_reach'] = sorted(d['ip'] for d in api._vpn_reach_devices({'reach_scope_type': 'all'}))

# ---- the operator's group monitor
REC = []
real_sanitize = api._sanitize_monitor_target
api._sanitize_monitor_target = lambda mtype, addr: (REC.append(addr) or None)
api._execute_monitor_checks([{'label': 'prod-ssh', 'type': 'tcp', 'target_kind': 'group', 'target': 'prod', 'port': 22}])
api._sanitize_monitor_target = real_sanitize
res['monitor_fanout'] = sorted(REC)

# ---- twenty names behind a nameserver that is slow: the sweep that pings agentless hosts
LOOKUPS = []
real_gai = socket.getaddrinfo


def slow_gai(host, *a, **k):
    LOOKUPS.append(host)
    _t.sleep(0.4)
    raise socket.gaierror(-2, 'slow')


socket.getaddrinfo = slow_gai
d2 = get('DEVICES_FILE')
for i in range(20):
    d2['n%d' % i] = {'name': 'n%d' % i, 'hostname': 'slow%d.example.test' % i, 'tenant': 'acme', 'agentless': True, 'last_seen': 0, 'monitored': True, 'reachability': 'icmp'}
put('DEVICES_FILE', d2)
cfg = get('CONFIG_FILE')
cfg['last_agentless_ping'] = 0
put('CONFIG_FILE', cfg)
# The sweep also probes the host of acme that has a public address (8.8.4.4). A runner has a network, so the real probe waits for its answer for seconds, where a laptop without a route
# fails at once: the probe is taken out and records what it was asked for, so the time measured is the sweep's own and the test can say which addresses and names were probed.
PROBED = []
real_ping = api._ping_host
api._ping_host = lambda host, *a, **k: (PROBED.append(str(host)) or False)
t0 = _t.time()
api.run_agentless_reachability_if_due()
res['stall'] = {'seconds': round(_t.time() - t0, 2), 'lookups': len([h for h in LOOKUPS if str(h).endswith('.example.test')]), 'names': sorted(set(map(str, LOOKUPS))),
                'probed_names': sorted(h for h in PROBED if h.endswith('.example.test')), 'probed': sorted(set(PROBED))}
api._ping_host = real_ping
socket.getaddrinfo = real_gai

# ---- site-local IPv6 is a private network
res['site_local'] = {'tenant_probe': api._tenant_probe_address({'tenant': 'acme'}, 'fec0::1'), 'tenant_probe_bracketed': api._tenant_probe_address({'tenant': 'acme'}, '[fec0::1]'),
                     'is_private': api._ip_is_private('fec0::1'), 'public_v6_stays': api._tenant_probe_address({'tenant': 'acme'}, '2606:4700::1111')}

# ---- what the move leaves: a parked approval, ignores, cleared log lines and credentials
devs = get('DEVICES_FILE')
devs['acme1']['ssh'] = {'enabled': True, 'username': 'root', 'password': 'ALICE-SSH-PASSWORD'}
devs['acme1']['snmp'] = {'enabled': True, 'version': '2c', 'community': 'ALICE-COMMUNITY'}
devs['acme1']['routeros'] = {'enabled': True, 'username': 'u', 'password': 'ALICE-ROS'}
devs['acme1']['opnsense'] = {'enabled': True, 'api_key': 'ALICE-OPN-KEY', 'api_secret': 'ALICE-OPN-SECRET'}
devs['web1']['ssh'] = {'enabled': True, 'username': 'root', 'password': 'OPERATOR-SSH-PASSWORD'}
put('DEVICES_FILE', devs)
cid = api._create_confirmation('exec', 'acme1', {'command': 'echo ALICE-PARKED'}, 'alice', None, None)
cid_other = api._create_confirmation('exec', 'web1', {'command': 'echo OPERATOR-PARKED'}, 'admin', None, None)
put('IGNORED_ITEMS_FILE', {'devices': [{'id': 'acme1', 'name': 'acme-one'}, {'id': 'web1', 'name': 'web-one'}], 'stale_containers': [{'device_id': 'acme1', 'name': 'x'}], 'needs_attention': []})
put('LOG_ACKS_FILE', {'acks': {'k1': {'device_id': 'acme1', 'line': 'ALICE-LOG-LINE'}, 'k2': {'device_id': 'web1', 'line': 'OPERATOR-LOG-LINE'}}})
r = call('POST', '/api/devices/acme1', adm, {'tenant': 'globex'})
res['move'] = r[0]
conf = {c['id']: c for c in (get('CONFIRMATIONS_FILE').get('confirmations') or [])}
res['approvals'] = {'first_owner': [conf[cid].get('status'), conf[cid].get('decided_by')], 'operators_own': conf[cid_other].get('status')}
ign = get('IGNORED_ITEMS_FILE')
res['ignores'] = {'devices': [e.get('id') for e in ign.get('devices') or []], 'stale_containers': len(ign.get('stale_containers') or [])}
res['log_acks'] = sorted((get('LOG_ACKS_FILE').get('acks') or {}).keys())
d3 = get('DEVICES_FILE')
res['credentials'] = {'acme1_after': sorted(k for k in ('ssh', 'snmp', 'routeros', 'opnsense') if k in d3['acme1']),
                      'operators_host_keeps': sorted(k for k in ('ssh', 'snmp', 'routeros', 'opnsense') if k in d3['web1'])}
r = call('GET', '/api/devices/acme1/opnsense', SB)
res['bob_reads_opnsense'] = [r[0], str(r[1])[:120]]
out['res'] = res
'''

_CACHE = {}


def _driver_results():
    if 'driver' not in _CACHE:
        _CACHE['driver'] = real_stack.run(_DRIVER, timeout=900)['res']
    return _CACHE['driver']


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class _Reader:
    def __init__(self, devices, tokens):
        self._d = {'devices.json': devices, 'inbound_webhooks.json': {'tokens': tokens}}

    def load(self, name):
        return self._d.get(name) or {}


def _tokens(kind, **by_host):
    return [{'kind': kind, 'enabled': True, 'scope_device_id': dev, 'token': tok} for dev, tok in by_host.items()]


class TestAnExporterAddressIsTheOperatorsWhenTheOperatorHoldsIt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.syslog = _load('rp_syslogd', ROOT / 'server' / 'syslog' / 'remotepower-syslogd.py')
        cls.flow = _load('rp_flowd', ROOT / 'server' / 'flow' / 'remotepower-flowd.py')

    def _lookup(self, mod, kind, devices, tokens, ip):
        sm = mod.SourceMap(_Reader(devices, _tokens(kind, **tokens)))
        return sm.token_for(ip)

    def test_a_tenant_that_claims_the_address_of_the_operators_host_gets_none_of_its_datagrams(self):
        devices = {'fw1': {'ip': '10.0.0.9'}, 'a1': {'ip': '10.0.0.9', 'tenant': 'acme'}}
        for mod, kind in ((self.syslog, 'syslog'), (self.flow, 'flow')):
            self.assertEqual(self._lookup(mod, kind, devices, {'fw1': 'rpwi_FW', 'a1': 'rpwi_ALICE'}, '10.0.0.9'), 'rpwi_FW',
                             '%s: the last host to claim the address won, and a tenant read the operator\'s data' % kind)
            # the order of the records does not decide
            swapped = {'a1': devices['a1'], 'fw1': devices['fw1']}
            self.assertEqual(self._lookup(mod, kind, swapped, {'fw1': 'rpwi_FW', 'a1': 'rpwi_ALICE'}, '10.0.0.9'), 'rpwi_FW')

    def test_the_operators_host_without_a_token_does_not_hand_its_address_to_a_tenant(self):
        devices = {'fw1': {'ip': '10.0.0.9'}, 'a1': {'ip': '10.0.0.9', 'tenant': 'acme'}}
        for mod, kind in ((self.syslog, 'syslog'), (self.flow, 'flow')):
            self.assertIsNone(self._lookup(mod, kind, devices, {'a1': 'rpwi_ALICE'}, '10.0.0.9'), '%s: the firewall sends, and nobody has a token for it: the datagram is dropped' % kind)

    def test_an_address_that_two_tenants_claim_belongs_to_nobody(self):
        devices = {'a1': {'ip': '192.168.1.1', 'tenant': 'acme'}, 'b1': {'ip': '192.168.1.1', 'tenant': 'globex'}}
        for mod, kind in ((self.syslog, 'syslog'), (self.flow, 'flow')):
            self.assertIsNone(self._lookup(mod, kind, devices, {'a1': 'rpwi_A', 'b1': 'rpwi_B'}, '192.168.1.1'), '%s: two customers with the same private range read each other\'s data' % kind)

    def test_an_address_that_one_tenant_holds_is_its_own(self):
        devices = {'a1': {'ip': '192.168.1.1', 'tenant': 'acme'}, 'b1': {'ip': '192.168.1.2', 'tenant': 'globex'}}
        for mod, kind in ((self.syslog, 'syslog'), (self.flow, 'flow')):
            self.assertEqual(self._lookup(mod, kind, devices, {'a1': 'rpwi_A', 'b1': 'rpwi_B'}, '192.168.1.1'), 'rpwi_A')
            self.assertEqual(self._lookup(mod, kind, devices, {'a1': 'rpwi_A', 'b1': 'rpwi_B'}, '192.168.1.2'), 'rpwi_B')

    def test_inside_one_organisation_the_last_host_still_wins(self):
        for devices in ({'h1': {'ip': '10.0.0.5'}, 'h2': {'ip': '10.0.0.5'}},
                        {'h1': {'ip': '10.0.0.5', 'tenant': 'acme'}, 'h2': {'ip': '10.0.0.5', 'tenant': 'acme'}}):
            for mod, kind in ((self.syslog, 'syslog'), (self.flow, 'flow')):
                self.assertEqual(self._lookup(mod, kind, devices, {'h1': 'rpwi_1', 'h2': 'rpwi_2'}, '10.0.0.5'), 'rpwi_2', 'no change for one organisation')

    def test_an_address_is_compared_without_case_or_spaces(self):
        devices = {'fw1': {'ip': ' 2001:DB8::1 '}, 'a1': {'ip': '2001:db8::1', 'tenant': 'acme'}}
        for mod, kind in ((self.syslog, 'syslog'), (self.flow, 'flow')):
            self.assertEqual(self._lookup(mod, kind, devices, {'fw1': 'rpwi_FW', 'a1': 'rpwi_ALICE'}, '2001:db8::1'), 'rpwi_FW')

    def test_both_receivers_carry_the_same_rule(self):
        self.assertEqual(inspect.getsource(self.syslog.exporter_hosts), inspect.getsource(self.flow.exporter_hosts), 'one rule in two files: they are kept identical')


class TestWhatAHostOfATenantWritesIsNotTheOperatorsAddress(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _driver_results()

    def test_the_vpn_reach_holds_the_operators_hosts_and_the_public_addresses_of_tenants(self):
        self.assertEqual(self.r['vpn_reach'], ['10.0.0.9', '8.8.4.4'], 'the tunnel put /32 routes of a tenant\'s choosing in the allowed addresses of its clients: %s' % self.r['vpn_reach'])

    def test_the_operators_group_monitor_probes_a_tenant_at_a_public_address_only(self):
        self.assertEqual(self.r['monitor_fanout'], ['10.0.0.9:22', '8.8.4.4:22'], 'the monitor connected to a private address that a tenant wrote: %s' % self.r['monitor_fanout'])

    def test_a_host_of_a_tenant_costs_the_sweeps_no_lookup(self):
        s = self.r['stall']
        # only the names the tenant wrote count (they all end in .example.test): another lookup in the process (a library asking for the machine's own name) is not the sweep's
        self.assertEqual(s['lookups'], 0, 'the resolver was asked for names of a tenant\'s hosts (every name it was asked for: %s)' % s['names'])
        self.assertEqual(s['probed_names'], [], 'a host of a tenant that has only a name was probed by that name')
        self.assertLess(s['seconds'], 1.0, 'twenty hosts of a tenant behind a slow nameserver stalled the sweep for %.1fs (probed: %s)' % (s['seconds'], s['probed']))

    def test_site_local_ipv6_is_a_private_network(self):
        s = self.r['site_local']
        self.assertEqual((s['tenant_probe'], s['tenant_probe_bracketed']), ('', ''), '`fec0::/10` passed as a public address')
        self.assertTrue(s['is_private'], 'and as a public one for the personal webhook check')
        self.assertEqual(s['public_v6_stays'], '2606:4700::1111')


class TestAHostThatIsMovedLeavesNothingThatTheNextOwnerCanUse(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _driver_results()

    def test_the_move_works(self):
        self.assertEqual(self.r['move'], 200)

    def test_an_approval_that_the_first_owner_parked_is_rejected(self):
        a = self.r['approvals']
        self.assertEqual(a['first_owner'], ['rejected', 'system'], 'the second owner approved a request of the first and it ran on its host')
        self.assertEqual(a['operators_own'], 'pending', 'a request for another host is not touched')

    def test_the_ignores_and_cleared_log_lines_of_the_host_go_with_it(self):
        self.assertEqual(self.r['ignores'], {'devices': ['web1'], 'stale_containers': 0})
        self.assertEqual(self.r['log_acks'], ['k2'], 'a cleared log line has no owner and covered the second owner\'s lines')

    def test_the_credentials_that_the_first_owner_typed_into_the_host_are_gone(self):
        c = self.r['credentials']
        self.assertEqual(c['acme1_after'], [], 'the second owner could point the stored SSH password at a server of its own: %s' % c)
        self.assertEqual(c['operators_host_keeps'], ['ssh'], 'the credentials of a host that did not move are not touched')
        self.assertNotIn('ALICE-OPN-KEY', self.r['bob_reads_opnsense'][1], 'the second owner read the access id of the first owner\'s firewall settings')


if __name__ == '__main__':
    unittest.main()
