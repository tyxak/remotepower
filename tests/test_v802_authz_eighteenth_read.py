#!/usr/bin/env python3
"""8.0.2 (the eighteenth read): the seventeenth batch of fixes, read by someone who had not written it (`tests/real_stack.py`; `alice` administers the tenant acme, `vic` is a viewer of acme, `bob`
administers the tenant globex, `admin` is the operator; web1 and db1 are the operator's, acme1 is acme's; `LIM` is a key of the operator limited to the group prod).

What came back (five Medium, three Low):

  * the table of live windows (`live_mode.json`) was only ever added to, by any administrator for any host that it sees, and the heartbeat of every host reads it whole (2 ms with an empty file, 78 to
    107 ms with 100,000 rows); the stores of dismissed suggestions and of the log sweep kept the rows of hosts that were gone; and an ignore of a container took any text (1,500 rows, 633 KB);
  * an inbound token id was 32 bits drawn without asking whether it was taken, and the edit and the revoke asked whether the ID is one that the caller may manage before taking the first row with it: a
    tenant's administrator that drew the id of an operator's token disabled, re-pinned and deleted it. The id of an agentless host (48 bits) was stored the same way and replaced the record;
  * a key limited to one group filled the pools that the operator's own administrators share (inbound tokens, manual blocks), and the schedule and the rollouts counted every organisation's rows in
    one limit (and the rollout that a tenant's policy spawns pushed the oldest rollout of ANY organisation out of the store);
  * the preview of the automatic image updates still listed a row for each image that the operator's credentials could look up and the host's digest differed from, which told a tenant which of the
    operator's private images exist;
  * the ACME issue route put the operator's saved DNS token into a command for a host that a key limited to part of the fleet may run commands on, for a domain that the key writes;
  * (Low) a private registry whose name did not resolve at the second look was taken to be public; the check of the host limit was the square of the fleet for a scope that names a smart group with
    the drift facet; the UPS link of a host had no purge rule.
"""
import copy
import importlib.util
import os
import shutil
import socket
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CGI = ROOT / 'server' / 'cgi-bin'
_MADE = [tempfile.mkdtemp(prefix='rp-authz18-')]        # the data folders that this module makes: removed in tearDownModule
os.environ.setdefault('RP_DATA_DIR', _MADE[0])
sys.path.insert(0, str(CGI))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import real_stack  # noqa: E402
import host_purge as HP  # noqa: E402


def tearDownModule():
    for folder in _MADE:
        shutil.rmtree(folder, ignore_errors=True)


def _api():
    _MADE.append(tempfile.mkdtemp(prefix='rp-authz18-'))
    os.environ['RP_DATA_DIR'] = _MADE[-1]
    spec = importlib.util.spec_from_file_location('api_authz18', CGI / 'api.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_CACHE = {}


def _results(name, driver):
    if name not in _CACHE:
        _CACHE[name] = real_stack.run(driver, timeout=1500)['res']
    return _CACHE[name]


# ── what a deleted host leaves behind, the live windows, the ignore list ─────────────────────────────────────────────────────
_CYCLE_DRIVER = r'''
res = {}
SA = SESS['alice']
adm = session('admin', stepped_up=True)


def agentless(tok, nm, ip):
    r = call('POST', '/api/devices/agentless', tok, {'name': nm, 'ip': ip, 'group': 'prod', 'device_type': 'nas'})
    return (r[1] or {}).get('id')


gone = []
for i in range(6):
    h1 = agentless(SA, 'cyc-a-%d' % i, '203.0.113.%d' % (10 + i))
    h2 = agentless(SA, 'cyc-b-%d' % i, '203.0.113.%d' % (30 + i))
    d1 = call('POST', '/api/dependency-suggestions', SA, {'device_id': h1, 'upstream_id': h2, 'action': 'dismiss'})
    d2 = call('POST', '/api/lldp-suggestions', SA, {'device_id': h1, 'peer_id': h2, 'action': 'dismiss'})
    lv = call('POST', '/api/devices/%s/live' % h1, SA, {})
    ls = call('POST', '/api/devices/%s/log-sweep/run' % h1, SA, {})
    if i == 0:
        res['first_cycle_statuses'] = {'dep_dismiss': d1[0], 'lldp_dismiss': d2[0], 'live': lv[0], 'log_sweep': ls[0]}
        res['rows_while_the_hosts_exist'] = {'dep': len(get('DEP_DISMISS_FILE').get('pairs') or []), 'lldp': len(get('LLDP_DISMISS_FILE').get('pairs') or []),
                                              'live': sorted(get('LIVE_FILE')), 'log_sweep': sorted(get('LOG_SWEEP_FILE'))}
        res['control_h1'] = h1
    call('DELETE', '/api/devices/%s' % h1, SA)
    call('DELETE', '/api/devices/%s' % h2, SA)
    gone += [h1, h2]
res['hosts_of_acme_left'] = sum(1 for d in get('DEVICES_FILE').values() if d.get('tenant') == 'acme' and str(d.get('name', '')).startswith('cyc-'))
res['dep_pairs_left'] = list(get('DEP_DISMISS_FILE').get('pairs') or [])
res['lldp_pairs_left'] = list(get('LLDP_DISMISS_FILE').get('pairs') or [])
res['live_rows_of_deleted_hosts'] = sorted(k for k in get('LIVE_FILE') if k in gone)
res['log_sweep_rows_of_deleted_hosts'] = sorted(k for k in get('LOG_SWEEP_FILE') if k in gone)

# a window that has run out goes at the next write
h = agentless(SA, 'arm-me', '203.0.113.99')
put('LIVE_FILE', {'web1': {'until': now - 500}, 'db1': {'until': now + 500}, 'broken': 'x', h: {'until': now - 5}})
r = call('POST', '/api/devices/%s/live' % h, SA, {})
live = get('LIVE_FILE')
res['arm_status'] = r[0]
res['live_after_arming'] = sorted(live)
res['live_row_of_the_armed_host_is_open'] = int((live.get(h) or {}).get('until') or 0) > now

# an ignore of a container stands for a container that the host reports
put('CONTAINERS_FILE', {'acme1': {'ts': now, 'items': [{'name': 'cache', 'image': 'redis', 'tag': '7'}]}})
codes = []
for i in range(60):
    codes.append(call('POST', '/api/ignored', SA, {'category': 'stale_containers', 'device_id': 'acme1', 'container': 'junk-%d-%s' % (i, 'x' * 150)})[0])
res['junk_codes'] = sorted(set(codes))
res['rows_after_the_junk'] = len(get('IGNORED_ITEMS_FILE').get('stale_containers') or [])
res['the_container_the_host_reports'] = call('POST', '/api/ignored', SA, {'category': 'stale_containers', 'device_id': 'acme1', 'container': 'cache'})[0]
res['the_host_as_a_whole'] = call('POST', '/api/ignored', SA, {'category': 'stale_containers', 'device_id': 'acme1', 'container': ''})[0]
res['the_same_again'] = call('POST', '/api/ignored', SA, {'category': 'stale_containers', 'device_id': 'acme1', 'container': 'cache'})[0]
res['rows_at_the_end'] = sorted((e.get('device_id'), e.get('container')) for e in (get('IGNORED_ITEMS_FILE').get('stale_containers') or []))
out['res'] = res
'''


class TestADeletedHostTakesItsRowsWithIt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('cycle', _CYCLE_DRIVER)

    def test_the_control_the_rows_exist_while_the_hosts_do(self):
        self.assertEqual(self.r['first_cycle_statuses'], {'dep_dismiss': 200, 'lldp_dismiss': 200, 'live': 200, 'log_sweep': 200})
        rows = self.r['rows_while_the_hosts_exist']
        self.assertEqual((rows['dep'], rows['lldp']), (1, 1), rows)
        self.assertIn(self.r['control_h1'], rows['live'], rows)
        self.assertIn(self.r['control_h1'], rows['log_sweep'], rows)

    def test_the_hosts_are_gone(self):
        self.assertEqual(self.r['hosts_of_acme_left'], 0)

    def test_the_dismissed_suggestions_that_name_a_deleted_host_go_with_it(self):
        self.assertEqual(self.r['dep_pairs_left'], [])
        self.assertEqual(self.r['lldp_pairs_left'], [])

    def test_the_live_window_and_the_log_sweep_of_a_deleted_host_go_with_it(self):
        self.assertEqual(self.r['live_rows_of_deleted_hosts'], [])
        self.assertEqual(self.r['log_sweep_rows_of_deleted_hosts'], [])


class TestTheLiveWindowsThatHaveRunOutGoAtTheNextWrite(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('cycle', _CYCLE_DRIVER)

    def test_a_window_that_has_run_out_is_dropped_and_one_that_is_open_stays(self):
        self.assertEqual(self.r['arm_status'], 200)
        live = self.r['live_after_arming']
        self.assertNotIn('web1', live, 'a window that ended 500 seconds ago was kept: the store only grows')
        self.assertIn('db1', live, 'control: a window that is still open is kept')
        self.assertNotIn('broken', live, 'a row that is not a window is not kept')

    def test_the_host_that_was_armed_has_an_open_window(self):
        self.assertTrue(self.r['live_row_of_the_armed_host_is_open'])


class TestAnIgnoreOfAContainerStandsForAContainerTheHostReports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('cycle', _CYCLE_DRIVER)

    def test_text_that_names_no_container_is_refused_and_stores_nothing(self):
        self.assertEqual(self.r['junk_codes'], [404], 'a tenant added any text it liked: 1,500 rows, every page that lists the ignores reads them all')
        self.assertEqual(self.r['rows_after_the_junk'], 0)

    def test_the_container_the_host_reports_and_the_host_as_a_whole_are_taken_once(self):
        self.assertEqual(self.r['the_container_the_host_reports'], 200)
        self.assertEqual(self.r['the_host_as_a_whole'], 200)
        self.assertEqual(self.r['the_same_again'], 200)
        self.assertEqual(self.r['rows_at_the_end'], [['acme1', ''], ['acme1', 'cache']])


# ── an id that is taken is not drawn again ──────────────────────────────────────────────────────────────────────────────────
_ID_DRIVER = r'''
res = {}
import copy
import secrets as _s
adm = session('admin', stepped_up=True)
SA = SESS['alice']
_real = _s.token_hex


def force(values, nbytes):
    seq = list(values)

    def f(n=32):
        if n == nbytes and seq:
            return seq.pop(0)
        return _real(n)
    return f


# an agentless host: the operator's, then alice's with the same draw
r = call('POST', '/api/devices/agentless', adm, {'name': 'op-nas', 'ip': '203.0.113.50', 'group': 'prod', 'device_type': 'nas', 'notes': 'the operators'})
op_id = (r[1] or {}).get('id')
_s.token_hex = force([op_id[3:]], 6)
try:
    r = call('POST', '/api/devices/agentless', SA, {'name': 'acme-nas', 'ip': '203.0.113.51', 'group': 'prod', 'device_type': 'nas'})
finally:
    _s.token_hex = _real
al_id = (r[1] or {}).get('id')
devs = get('DEVICES_FILE')
res['agentless'] = {'made': [r[0], bool(al_id)], 'same_id': al_id == op_id, 'operator_record': [devs.get(op_id, {}).get('name'), devs.get(op_id, {}).get('tenant')],
                    'alice_record': [devs.get(al_id, {}).get('name'), devs.get(al_id, {}).get('tenant')]}

# an inbound token: the operator's, then alice's with the same draw
r = call('POST', '/api/inbound-webhooks', adm, {'label': 'op-alert', 'scope_device_id': 'web1', 'kind': 'alert'})
op_tid, op_secret = (r[1] or {}).get('id'), (r[1] or {}).get('token')
_s.token_hex = force([op_tid[4:]], 8)
try:
    r = call('POST', '/api/inbound-webhooks', SA, {'label': 'acme-alert', 'scope_device_id': 'acme1', 'kind': 'alert'})
finally:
    _s.token_hex = _real
al_tid = (r[1] or {}).get('id')
toks = get('INBOUND_WEBHOOKS_FILE').get('tokens') or []
res['token'] = {'operator_id_bits': len(op_tid) - 4, 'alice_made': [r[0], bool(al_tid)], 'same_id': al_tid == op_tid, 'rows': sorted((t.get('label'), t.get('scope_device_id')) for t in toks),
                'alice_id_bits': len(al_tid or '') - 4}

# rows of an older release that carry ONE id (made before the draw was asked about): alice acts on hers, and the operator's is not touched
op_row = next(t for t in toks if t['label'] == 'op-alert')
al_row = dict(next(t for t in toks if t['label'] == 'acme-alert'))
al_row['id'] = op_row['id']
put('INBOUND_WEBHOOKS_FILE', {'tokens': [copy.deepcopy(op_row), al_row]})
r = call('PATCH', '/api/inbound-webhooks/%s' % op_row['id'], SA, {'label': 'changed by alice', 'enabled': False, 'scope_device_id': 'acme1'})
rows = {t['token']: t for t in get('INBOUND_WEBHOOKS_FILE')['tokens']}
res['legacy_patch'] = {'status': r[0], 'operator_row': [rows[op_row['token']]['label'], rows[op_row['token']]['enabled'], rows[op_row['token']]['scope_device_id']],
                       'alice_row': [rows[al_row['token']]['label'], rows[al_row['token']]['enabled']]}
r = call('DELETE', '/api/inbound-webhooks/%s' % op_row['id'], SA)
left = get('INBOUND_WEBHOOKS_FILE')['tokens']
res['legacy_delete'] = {'status': r[0], 'left': [t['label'] for t in left]}
r = call('PATCH', '/api/inbound-webhooks/%s' % op_row['id'], SA, {'label': 'again'})
res['legacy_patch_when_only_the_operators_is_left'] = r[0]
r = call('DELETE', '/api/inbound-webhooks/%s' % op_row['id'], SA)
res['legacy_delete_when_only_the_operators_is_left'] = [r[0], [t['label'] for t in get('INBOUND_WEBHOOKS_FILE')['tokens']]]

# a tunnel: the operator's between web1 and db1, then alice's between two hosts of hers, with the same draw
r = call('POST', '/api/network-map/tunnels', adm, {'endpoints': ['web1', 'db1']})
op_tun = (r[1] or {}).get('id')
a1 = (call('POST', '/api/devices/agentless', SA, {'name': 'acme-t1', 'ip': '203.0.113.61', 'group': 'prod', 'device_type': 'nas'})[1] or {}).get('id')
a2 = (call('POST', '/api/devices/agentless', SA, {'name': 'acme-t2', 'ip': '203.0.113.62', 'group': 'prod', 'device_type': 'nas'})[1] or {}).get('id')
_s.token_hex = force([op_tun[4:]], 6)
try:
    r = call('POST', '/api/network-map/tunnels', SA, {'endpoints': [a1, a2]})
finally:
    _s.token_hex = _real
al_tun = (r[1] or {}).get('id')
tuns = get('TUNNELS_FILE')
res['tunnel'] = {'made': [r[0], bool(al_tun)], 'same_id': al_tun == op_tun, 'operator_endpoints': sorted((tuns.get(op_tun) or {}).get('endpoints') or []),
                 'alice_endpoints_are_hers': sorted((tuns.get(al_tun) or {}).get('endpoints') or []) == sorted([a1, a2])}

# a compose stack: the operator's on web1, then alice's on acme1, with the same draw
yaml = 'services:\n  app:\n    image: nginx:1.27\n'
r = call('POST', '/api/compose/stacks', adm, {'name': 'opstack', 'device_id': 'web1', 'yaml': yaml})
op_stack = (r[1] or {}).get('id')
_s.token_hex = force([op_stack[2:]], 6)
try:
    r = call('POST', '/api/compose/stacks', SA, {'name': 'acmestack', 'device_id': 'acme1', 'yaml': yaml})
finally:
    _s.token_hex = _real
al_stack = (r[1] or {}).get('id')
stacks = get('COMPOSE_STACKS_FILE')
res['stack'] = {'made': [r[0], bool(al_stack)], 'same_id': al_stack == op_stack, 'operator_stack': [(stacks.get(op_stack) or {}).get('name'), (stacks.get(op_stack) or {}).get('device_id')],
                'alice_stack': [(stacks.get(al_stack) or {}).get('name'), (stacks.get(al_stack) or {}).get('device_id')]}
out['res'] = res
'''


class TestAnIdThatIsTakenIsDrawnAgain(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('ids', _ID_DRIVER)

    def test_an_agentless_host_does_not_take_the_place_of_another(self):
        a = self.r['agentless']
        self.assertEqual(a['made'], [200, True])
        self.assertFalse(a['same_id'], 'the draw of a tenant was the id of the operator\'s host and replaced its record')
        self.assertEqual(a['operator_record'], ['op-nas', None], 'the record of the operator\'s host is no longer the operator\'s')
        self.assertEqual(a['alice_record'], ['acme-nas', 'acme'])

    def test_an_inbound_token_does_not_take_the_id_of_another_and_is_64_bits(self):
        t = self.r['token']
        self.assertEqual(t['alice_made'], [200, True])
        self.assertFalse(t['same_id'])
        self.assertEqual(t['rows'], [['acme-alert', 'acme1'], ['op-alert', 'web1']])
        self.assertEqual((t['operator_id_bits'], t['alice_id_bits']), (16, 16), 'a token id is 8 bytes, 16 hex digits after the prefix')

    def test_a_tunnel_does_not_take_the_id_of_another(self):
        t = self.r['tunnel']
        self.assertEqual(t['made'], [200, True])
        self.assertFalse(t['same_id'], 'a second tunnel with the id of the first replaced it')
        self.assertEqual(t['operator_endpoints'], ['db1', 'web1'])
        self.assertTrue(t['alice_endpoints_are_hers'])

    def test_a_compose_stack_does_not_take_the_id_of_another(self):
        s = self.r['stack']
        self.assertEqual(s['made'], [200, True])
        self.assertFalse(s['same_id'], 'a stack with the id of the operator\'s replaced it')
        self.assertEqual(s['operator_stack'], ['opstack', 'web1'])
        self.assertEqual(s['alice_stack'], ['acmestack', 'acme1'])


class TestTwoRowsOfOneIdAreToldApart(unittest.TestCase):
    """Rows of an older release can carry one id. The edit and the revoke asked whether the id is one the caller may manage and took the first row with it."""

    @classmethod
    def setUpClass(cls):
        cls.r = _results('ids', _ID_DRIVER)

    def test_alices_edit_changes_her_row_and_not_the_operators(self):
        p = self.r['legacy_patch']
        self.assertEqual(p['status'], 200)
        self.assertEqual(p['operator_row'], ['op-alert', True, 'web1'], 'the operator\'s token was disabled, relabelled and re-pinned by a tenant: %s' % (p,))
        self.assertEqual(p['alice_row'], ['changed by alice', False])

    def test_alices_revoke_removes_her_row_and_not_the_operators(self):
        d = self.r['legacy_delete']
        self.assertEqual(d['status'], 200)
        self.assertEqual(d['left'], ['op-alert'], 'the operator\'s token was deleted by a tenant: %s' % (d,))

    def test_when_only_the_operators_row_is_left_alice_finds_nothing(self):
        self.assertEqual(self.r['legacy_patch_when_only_the_operators_is_left'], 404)
        status, left = self.r['legacy_delete_when_only_the_operators_is_left']
        self.assertEqual(status, 404)
        self.assertEqual(left, ['op-alert'])


class TestTheFreshIdHelper(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = _api()
        cls._real = staticmethod(cls.api.secrets.token_hex)

    @classmethod
    def tearDownClass(cls):
        cls.api.secrets.token_hex = cls._real      # whatever a test left in the module that every api instance shares

    def _forced(self, hexes, nbytes):
        seq = list(hexes)
        real = self._real

        def f(n=32):
            if n == nbytes and seq:
                return seq.pop(0)
            return real(n)
        return f

    def test_a_taken_id_in_a_map_is_drawn_again(self):
        store = {'al_aabbccddeeff': {}, 'x': {}}
        self.api.secrets.token_hex = self._forced(['aabbccddeeff', 'aabbccddeeff', '001122334455'], 6)
        try:
            self.assertEqual(self.api._fresh_id('al_', 6, store), 'al_001122334455')
        finally:
            self.api.secrets.token_hex = self._real

    def test_a_taken_id_in_a_list_is_drawn_again(self):
        rows = [{'id': 'tk_0011223344'}, 'not a row', {'name': 'no id'}]
        self.api.secrets.token_hex = self._forced(['0011223344', '5566778899'], 5)
        try:
            self.assertEqual(self.api._fresh_id('tk_', 5, rows), 'tk_5566778899')
        finally:
            self.api.secrets.token_hex = self._real

    def test_eight_draws_that_are_all_taken_give_a_longer_id_that_is_free(self):
        store = {'iwh_' + '11' * 8: {}}
        self.api.secrets.token_hex = self._forced(['11' * 8] * 8, 8)
        try:
            new = self.api._fresh_id('iwh_', 8, store)
        finally:
            self.api.secrets.token_hex = self._real
        self.assertNotIn(new, store)
        self.assertEqual(len(new), len('iwh_') + 2 * (8 + 8))

    def test_the_answer_is_never_an_id_in_the_store(self):
        store = {'al_%012x' % i: {} for i in range(2000)}
        for _ in range(200):
            self.assertNotIn(self.api._fresh_id('al_', 6, store), store)

    def test_the_helper_takes_the_ids_of_a_map_from_its_keys_and_of_a_list_from_the_field(self):
        self.assertTrue(self.api._fresh_id('p-', 2, []).startswith('p-'))
        self.assertEqual(len(self.api._fresh_id('', 1, {})), 2)


# ── a key limited to part of the fleet holds a fifth of a pool; an organisation's pool is its own ──────────────────────────────
_SHARE_DRIVER = r'''
res = {}
adm = session('admin', stepped_up=True)
SA = SESS['alice']
add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})
devs = get('DEVICES_FILE')
for k in ('web1', 'db1', 'acme1'):
    devs[k].update({'last_seen': now, 'os': 'Debian 12', 'version': '8.0.2'})
for k in ('web2', 'web3'):
    devs[k] = {'name': k, 'hostname': k, 'group': 'prod', 'os': 'Debian 12', 'last_seen': now, 'monitored': True, 'version': '8.0.2'}
put('DEVICES_FILE', devs)

# 1 inbound tokens: the limit of an organisation is 20 here, so a key limited to a group holds 10
api.MAX_INBOUND_TOKENS_PER_ORG = 20
made, refusal = 0, None
for i in range(30):
    r = call('POST', '/api/inbound-webhooks', 'LIM', {'label': 'lim%d' % i, 'scope_device_id': 'web1', 'kind': 'alert'})
    if r[0] == 200:
        made += 1
    else:
        refusal = [r[0], (r[1] or {}).get('error')]
        break
res['tokens_LIM'] = {'made': made, 'refusal': refusal}
r = call('POST', '/api/inbound-webhooks', adm, {'label': 'operator-one', 'scope_device_id': 'db1', 'kind': 'alert'})
res['tokens_operator_after'] = [r[0], (r[1] or {}).get('error')]
r = call('POST', '/api/inbound-webhooks', SA, {'label': 'alice-one', 'scope_device_id': 'acme1', 'kind': 'alert'})
res['tokens_alice_after'] = [r[0], (r[1] or {}).get('error')]
# the operator's own administrator is held to the organisation's limit and not to a fifth of it
made_op = 0
for i in range(30):
    r = call('POST', '/api/inbound-webhooks', adm, {'label': 'op%d' % i, 'scope_device_id': 'db1', 'kind': 'alert'})
    if r[0] != 200:
        break
    made_op += 1
res['tokens_operator_total_rows'] = len([t for t in get('INBOUND_WEBHOOKS_FILE')['tokens'] if not t.get('tenant_gate')])

# 2 manual blocks: three for a host and five for the organisation (the scope's share lowered to two)
_iih = api.ip_intel_handlers_mod
_iih.MAX_MANUAL_BLOCKS_PER_HOST = 3
_iih.MAX_MANUAL_BLOCKS_PER_ORG = 50
_iih.MAX_MANUAL_BLOCKS_PER_SCOPE = 4


def block(tok, dev, n):
    put('CMDS_FILE', {})
    return call('POST', '/api/ip-intel/block', tok, {'device_id': dev, 'ip': '45.9.%d.%d' % (n // 250, n % 250 + 1), 'hours': 24})


made = []
for dev in ('web1', 'web2', 'web3'):
    for i in range(3):
        r = block('LIM', dev, len(made) + 100)
        made.append((dev, r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None))
res['blocks_LIM'] = made
r = block(adm, 'db1', 900)
res['block_operator_on_db1'] = [r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None]

# 3 the schedule: the limit of an organisation is its own, and a key limited to a group holds a fifth of it
api.MAX_SCHEDULE_JOBS = 3
put('SCHEDULE_FILE', {'jobs': []})


def job(tok, dev):
    return call('POST', '/api/schedule', tok, {'device_id': dev, 'command': 'reboot', 'cron': '0 3 * * *'})


ops = [job(adm, 'web1')[0] for _ in range(4)]
res['schedule_operator_four'] = ops
r = job(SA, 'acme1')
res['schedule_alice_when_the_operator_filled_the_limit'] = [r[0], (r[1] or {}).get('error')]
jobs = get('SCHEDULE_FILE')['jobs']
res['schedule_ids_are_free'] = len({j['id'] for j in jobs}) == len(jobs)
api.MAX_SCHEDULE_JOBS = 20
put('SCHEDULE_FILE', {'jobs': []})
lim_jobs = [job('LIM', 'web1')[0] for _ in range(14)]
res['schedule_LIM_fourteen'] = lim_jobs
res['schedule_operator_after_LIM'] = job(adm, 'web1')[0]

# 4 rollouts: the operator's 100 fill the store and a tenant still makes its own; a key limited to a group holds a fifth of the 100
put('ROLLOUTS_FILE', {'rollouts': [{'id': 'o%03d' % i, 'state': 'done', 'tenant_gate': None, 'created_by': 'admin', 'name': 'x'} for i in range(100)]})
r = call('POST', '/api/rollouts', SA, {'name': 'acme roll', 'action': 'upgrade', 'rings': [{'name': 'r1', 'selector': {'type': 'ids', 'ids': ['acme1']}}]})
res['rollout_alice_when_the_operator_filled_the_store'] = [r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None]
r = call('POST', '/api/rollouts', adm, {'name': 'operator roll', 'action': 'upgrade', 'rings': [{'name': 'r1', 'selector': {'type': 'group', 'value': 'prod'}}]})
res['rollout_operator_when_it_filled_its_own'] = [r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None]
put('ROLLOUTS_FILE', {'rollouts': []})
lim_rolls = [call('POST', '/api/rollouts', 'LIM', {'name': 'lim %d' % i, 'action': 'upgrade', 'rings': [{'name': 'r1', 'selector': {'type': 'group', 'value': 'prod'}}]})[0] for i in range(24)]
res['rollout_LIM'] = lim_rolls
res['rollout_operator_after_LIM'] = call('POST', '/api/rollouts', adm, {'name': 'operator roll', 'action': 'upgrade', 'rings': [{'name': 'r1', 'selector': {'type': 'group', 'value': 'prod'}}]})[0]

# 5 scripts (the limit of an organisation lowered to 20, so a key limited to a group holds 10) and rules (200, so 40)
api.MAX_SCRIPTS = 20
put('SCRIPTS_FILE', {'scripts': []})
lim_scripts = [call('POST', '/api/scripts', 'LIM', {'name': 'lim-script-%d' % i, 'body': 'echo hi\n'})[0] for i in range(14)]
res['scripts_LIM'] = lim_scripts
res['scripts_operator_after_LIM'] = call('POST', '/api/scripts', adm, {'name': 'operator-script', 'body': 'echo hi\n'})[0]
put('RULES_FILE', {'rules': []})
lim_rules = [call('POST', '/api/automation/rules', 'LIM', {'name': 'lim-rule-%d' % i, 'match': {'events': ['device_offline']}, 'actions': [{'type': 'mute_alert'}]})[0] for i in range(44)]
res['rules_LIM'] = lim_rules
res['rules_operator_after_LIM'] = call('POST', '/api/automation/rules', adm, {'name': 'operator-rule', 'match': {'events': ['device_offline']}, 'actions': [{'type': 'mute_alert'}]})[0]
out['res'] = res
'''


class TestAKeyLimitedToPartOfTheFleetHoldsAFifthOfAPool(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('shares', _SHARE_DRIVER)

    def test_inbound_tokens_of_a_limited_key_stop_at_a_fifth(self):
        t = self.r['tokens_LIM']
        self.assertEqual(t['made'], 10, 'a limit of 20 gives a key limited to a group 10: %s' % (t,))
        self.assertEqual(t['refusal'], [400, 'inbound token limit reached'])

    def test_the_operator_and_a_tenant_still_get_theirs(self):
        self.assertEqual(self.r['tokens_operator_after'], [200, None], 'the key filled the pool of the operator and the operator was refused')
        self.assertEqual(self.r['tokens_alice_after'], [200, None])

    def test_the_operators_own_administrator_is_held_to_the_organisations_limit(self):
        self.assertEqual(self.r['tokens_operator_total_rows'], 20, 'control: the share is for the key, the limit of the organisation is 20')

    def test_manual_blocks_of_a_limited_key_stop_at_its_share_and_the_operator_can_still_block(self):
        rows = self.r['blocks_LIM']
        ok = [r for r in rows if r[1] == 200]
        self.assertEqual(len(ok), 4, rows)
        self.assertEqual({r[2] for r in rows if r[1] != 200}, {'block limit reached'})
        self.assertEqual(self.r['block_operator_on_db1'][0], 200, 'the operator was refused after the key filled the pool')

    def test_the_schedule_is_counted_for_each_organisation(self):
        self.assertEqual(self.r['schedule_operator_four'], [201, 201, 201, 400])
        self.assertEqual(self.r['schedule_alice_when_the_operator_filled_the_limit'], [201, None], 'a tenant was refused because the operator filled the whole schedule')
        self.assertTrue(self.r['schedule_ids_are_free'])

    def test_the_jobs_of_a_limited_key_stop_at_a_fifth_of_the_limit(self):
        made = [s for s in self.r['schedule_LIM_fourteen'] if s == 201]
        self.assertEqual(len(made), 10, self.r['schedule_LIM_fourteen'])
        self.assertEqual(self.r['schedule_operator_after_LIM'], 201)

    def test_the_rollouts_are_counted_for_each_organisation(self):
        status, err = self.r['rollout_alice_when_the_operator_filled_the_store']
        self.assertEqual(status, 200, 'a tenant was refused because the operator\'s rollouts filled the whole store: %s' % err)
        self.assertEqual(self.r['rollout_operator_when_it_filled_its_own'][0], 400, 'control: the operator is held to its own 100')

    def test_the_rollouts_of_a_limited_key_stop_at_a_fifth_of_the_limit(self):
        made = [s for s in self.r['rollout_LIM'] if s == 200]
        self.assertEqual(len(made), 20, self.r['rollout_LIM'])
        self.assertEqual(self.r['rollout_operator_after_LIM'], 200)

    def test_the_scripts_of_a_limited_key_stop_at_a_fifth_of_the_limit(self):
        made = [s for s in self.r['scripts_LIM'] if s == 201]
        self.assertEqual(len(made), 10, self.r['scripts_LIM'])
        self.assertEqual(self.r['scripts_operator_after_LIM'], 201)

    def test_the_rules_of_a_limited_key_stop_at_a_fifth_of_the_limit(self):
        made = [s for s in self.r['rules_LIM'] if s == 201]
        self.assertEqual(len(made), 40, self.r['rules_LIM'])
        self.assertEqual(self.r['rules_operator_after_LIM'], 201)


class TestTheLedgerOfTimeEntriesHasAShareToo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = _api()

    def test_a_caller_with_a_scope_stops_at_a_fifth_of_the_ledger_and_the_others_do_not(self):
        a = self.api
        a.save(a.TIME_ENTRIES_FILE, {})
        a._LOAD_CACHE.clear()
        a.MAX_TIME_ENTRIES = 20
        stamp = {'type': 'groups', 'values': ['prod']}
        a._caller_scope_stamp = lambda: copy.deepcopy(stamp)
        made = 0
        with self.assertRaises(a.HTTPError) as refused:
            for i in range(30):
                a._te_store({'minutes': 5, 'note': 'k%d' % i})
                made += 1
        self.assertEqual((made, refused.exception.status), (10, 400), 'a limit of 20 gives a key limited to a group 10')
        a._caller_scope_stamp = lambda: None
        row = a._te_store({'minutes': 5, 'note': 'operator'})
        self.assertNotIn('scope_gate', row, 'a row of a caller that nothing limits carries no stamp')
        rows = a.load(a.TIME_ENTRIES_FILE)['entries']
        self.assertEqual((len(rows), sum(1 for r in rows if r.get('scope_gate') == stamp)), (11, 10))


class TestTheScopeShareHelper(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = _api()

    def test_nothing_is_counted_for_a_caller_that_nothing_limits(self):
        self.api._caller_scope_stamp = lambda: None
        rows = [{'scope_gate': {'type': 'groups', 'values': ['prod']}}] * 500
        self.assertFalse(self.api._scope_share_reached(rows, 200))

    def test_a_caller_with_a_scope_holds_a_fifth_of_the_limit_and_at_least_ten(self):
        stamp = {'type': 'groups', 'values': ['prod']}
        self.api._caller_scope_stamp = lambda: copy.deepcopy(stamp)
        mine, other = {'scope_gate': copy.deepcopy(stamp)}, {'scope_gate': {'type': 'groups', 'values': ['dev']}}
        self.assertFalse(self.api._scope_share_reached([mine] * 39 + [other] * 100, 200))
        self.assertTrue(self.api._scope_share_reached([mine] * 40, 200))
        self.assertFalse(self.api._scope_share_reached([mine] * 9, 20), 'never fewer than ten')
        self.assertTrue(self.api._scope_share_reached([mine] * 10, 20))
        self.assertFalse(self.api._scope_share_reached(['x', None, {'no': 'stamp'}] * 50, 200), 'rows that are not stamped with the scope do not count')


# ── the rollouts that a policy spawns, per organisation ────────────────────────────────────────────────────────────────────
class TestARolloutThatAPolicySpawnsDoesNotPushOutAnotherOrganisations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = _api()

    def setUp(self):
        a = self.api
        a.save(a.CONFIG_FILE, {'tenancy_enforced': True})
        a._LOAD_CACHE.clear()

    def _store(self, operator_running, acme_state, acme_n):
        rows = [{'id': 'o%03d' % i, 'state': 'running', 'tenant_gate': None, 'created_by': 'admin'} for i in range(operator_running)]
        rows += [{'id': 'a%03d' % i, 'state': acme_state, 'tenant_gate': 'acme', 'created_by': 'alice'} for i in range(acme_n)]
        return rows

    def _policy(self):
        return {'id': 'p-acme', 'name': 'acme patch', 'rings': [{'name': 'all', 'kind': 'ids', 'ids': ['acme1']}], 'tenant_gate': 'acme', 'scope_gate': None, 'reboot': False}

    def test_the_cap_is_the_organisations_own_and_what_goes_is_its_oldest_finished_rollout(self):
        a = self.api
        a.save(a.ROLLOUTS_FILE, {'rollouts': self._store(40, 'done', 60)})
        a._LOAD_CACHE.clear()
        rid = a._autopatch_spawn_rollout(self._policy(), 'alice')
        self.assertTrue(rid)
        rows = a.load(a.ROLLOUTS_FILE)['rollouts']
        self.assertEqual(sum(1 for r in rows if r.get('tenant_gate') is None), 40, 'the operator\'s rollouts went to make room for a tenant\'s')
        self.assertEqual(sum(1 for r in rows if r.get('tenant_gate') == 'acme'), 61, 'the organisation holds 60 and its own cap of 100 is not reached')
        self.assertIn(rid, [r['id'] for r in rows])

    def test_with_the_organisation_at_its_cap_its_oldest_finished_rollout_goes_and_the_operators_stay(self):
        a = self.api
        a.save(a.ROLLOUTS_FILE, {'rollouts': self._store(40, 'done', 100)})
        a._LOAD_CACHE.clear()
        rid = a._autopatch_spawn_rollout(self._policy(), 'alice')
        self.assertTrue(rid)
        rows = a.load(a.ROLLOUTS_FILE)['rollouts']
        self.assertEqual(sum(1 for r in rows if r.get('tenant_gate') is None), 40)
        self.assertEqual(sum(1 for r in rows if r.get('tenant_gate') == 'acme'), 100)
        self.assertNotIn('a000', [r['id'] for r in rows], 'the oldest finished rollout of the organisation is the one that goes')
        self.assertIn(rid, [r['id'] for r in rows])

    def test_with_nothing_finished_to_make_room_nothing_is_spawned_and_nothing_is_dropped(self):
        a = self.api
        a.save(a.ROLLOUTS_FILE, {'rollouts': self._store(40, 'running', 100)})
        a._LOAD_CACHE.clear()
        before = [r['id'] for r in a.load(a.ROLLOUTS_FILE)['rollouts']]
        self.assertIsNone(a._autopatch_spawn_rollout(self._policy(), 'alice'))
        self.assertEqual([r['id'] for r in a.load(a.ROLLOUTS_FILE)['rollouts']], before)


# ── the preview of the automatic image updates, and a private registry ──────────────────────────────────────────────────────────
_DIGEST_DRIVER = r'''
res = {}
SA, SV = SESS['alice'], SESS['vic']
adm = session('admin', stepped_up=True)
devs = get('DEVICES_FILE')
for k in ('web1', 'acme1'):
    devs[k].update({'last_seen': now, 'os': 'Debian 12', 'poll_interval': 3600})
put('DEVICES_FILE', devs)
import socket as _socket

PRIVATE, PUBLIC = 'ghcr.io/operator-org/private-app', 'ghcr.io/public-org/tool'
LOCAL_A, LOCAL_D = 'sha256:' + 'a' * 64, 'sha256:' + 'd' * 64
SECRET_DIGEST = 'sha256:' + 'b' * 64


def fake_remote_digest(registry, repository, tag, creds=None, timeout=4.0, opener=None, url_guard=None):
    if repository == 'operator-org/private-app' and tag in ('v1', 'v2'):
        return SECRET_DIGEST if creds else ''
    if repository == 'public-org/tool':
        return 'sha256:' + 'c' * 64
    return ''


api.image_registry_mod.remote_digest = fake_remote_digest
api._url_targets_local_or_meta = lambda *a, **k: False
_real_private = api._url_resolves_private
api._url_resolves_private = lambda *a, **k: False          # ghcr.io is public
cfg = get('CONFIG_FILE')
cfg.update({'registry_credentials': {'ghcr.io': {'username': 'operator', 'password': 'ghp_operator_secret'}}, 'image_updates_enabled': True})
put('CONFIG_FILE', cfg)


def box(name, image, tag, digest, d='/srv/app'):
    return {'name': name, 'image': image, 'tag': tag, 'repo_digest': digest, 'status': 'running', 'state': 'running', 'compose_dir': d}


put('CONTAINERS_FILE', {
    'acme1': {'ts': now, 'items': [box('exists-v1', PRIVATE, 'v1', LOCAL_A, '/srv/exists'), box('exists-v2', PRIVATE, 'v2', LOCAL_A, '/srv/exists2'),
                                  box('no-such-tag-v9', PRIVATE, 'v9', LOCAL_A, '/srv/notag'), box('no-such-repo', 'ghcr.io/operator-org/nope', 'v1', LOCAL_A, '/srv/norepo'),
                                  box('pub', PUBLIC, 'v1', LOCAL_A, '/srv/pub')]},
    'web1': {'ts': now, 'items': [box('op-p-v1', PRIVATE, 'v1', LOCAL_D, '/opt/op'), box('op-p-v2', PRIVATE, 'v2', LOCAL_D, '/opt/op2')]},
})
put('IMAGE_UPDATES_FILE', {})
api._LOAD_CACHE.clear()
r = call('POST', '/api/image-updates/auto', adm, {'mode': 'shadow', 'include': ['ghcr.io/public-org/*', 'ghcr.io/operator-org/*'], 'exclude': ['ghcr.io/operator-org/private-app:v2'], 'max_hosts_per_run': 9})
res['policy'] = r[0]
cfg = get('CONFIG_FILE')
cfg['last_image_autoupdate'] = now + 7200      # the sweep that runs with any request would record a receipt before the page is read
put('CONFIG_FILE', cfg)
fleet = api._collect_fleet_images()
api._scan_images(list(fleet.keys()), fleet, api.load(api.CONFIG_FILE), force=True)
api._LOAD_CACHE.clear()
cache = get('IMAGE_UPDATES_FILE').get('images') or {}
res['authed'] = {k.split('/', 1)[1]: v.get('authed') for k, v in cache.items() if 'operator-org' in k or 'public-org' in k}
for who, tok in (('alice', SA), ('vic', SV), ('operator', adm)):
    r = call('GET', '/api/image-updates/auto', tok)
    b = r[1] if isinstance(r[1], dict) else {}
    res['preview_' + who] = [r[0], sorted((p.get('device_name'), p.get('dir')) for p in (b.get('preview') or []))]
    res['digests_in_' + who] = SECRET_DIGEST in str(b)
# the sweep records receipts and what it held back
st = get('IMAGE_UPDATES_FILE'); st.pop('autoupdate', None); put('IMAGE_UPDATES_FILE', st)
cfg = get('CONFIG_FILE')
cfg['last_image_autoupdate'] = 0
put('CONFIG_FILE', cfg)
api._LOAD_CACHE.clear()
api.run_image_autoupdate_if_due()
api._LOAD_CACHE.clear()
for who, tok in (('alice', SA), ('operator', adm)):
    b = (call('GET', '/api/image-updates/auto', tok)[1]) or {}
    res['receipts_' + who] = sorted((x.get('device_name'), x.get('dir')) for x in (b.get('receipts') or []))
    res['held_' + who] = sorted((x.get('device'), x.get('dir')) for x in ((b.get('last_run') or {}).get('held') or []))

# a registry on a private network, and a lookup that fails at the second look
api._url_resolves_private = _real_private
real_gai = _socket.getaddrinfo
state = {'fail': False}


def gai(host, *a, **k):
    if state['fail'] and host == 'registry.corp.lan':
        raise _socket.gaierror(-2, 'Name or service not known')
    if host == 'registry.corp.lan':
        return [(_socket.AF_INET, _socket.SOCK_STREAM, 6, '', ('10.9.8.7', 0))]
    return real_gai(host, *a, **k)


_socket.getaddrinfo = gai


def fake2(registry, repository, tag, creds=None, timeout=4.0, opener=None, url_guard=None):
    return 'sha256:' + 'e' * 64 if registry == 'registry.corp.lan' else ''


api.image_registry_mod.remote_digest = fake2


def flags(tok, dev):
    r = call('GET', '/api/devices/%s/containers' % dev, tok)
    items = (r[1] or {}).get('items') if isinstance(r[1], dict) else None
    return {c['name']: c.get('update_available') for c in (items or [])}


put('CONTAINERS_FILE', {'acme1': {'ts': now, 'items': [box('corp', 'registry.corp.lan/team/app', 'v1', LOCAL_A, '/srv/corp')]},
                        'web1': {'ts': now, 'items': [box('corp-op', 'registry.corp.lan/team/app', 'v1', LOCAL_D, '/opt/corp')]}})
for label, fail in (('resolves', False), ('fails', True)):
    state['fail'] = fail
    put('IMAGE_UPDATES_FILE', {})
    fleet = api._collect_fleet_images()
    api._scan_images(list(fleet.keys()), fleet, api.load(api.CONFIG_FILE), force=True)
    api._LOAD_CACHE.clear()
    row = (get('IMAGE_UPDATES_FILE').get('images') or {}).get('registry.corp.lan/team/app:v1') or {}
    res['private_registry_' + label] = {'authed': row.get('authed'), 'flag_for_the_tenant': flags(SA, 'acme1').get('corp')}
_socket.getaddrinfo = real_gai
out['res'] = res
'''


class TestThePreviewOfTheAutomaticUpdatesDoesNotTellWhichPrivateImagesExist(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('digests', _DIGEST_DRIVER)

    def test_the_control_the_operator_sees_a_row_for_each_image_it_runs_and_for_the_tenants_public_one(self):
        self.assertEqual(self.r['policy'], 200)
        dirs = {d for _n, d in self.r['preview_operator'][1]}
        self.assertTrue({'/opt/op', '/opt/op2', '/srv/pub'} <= dirs, self.r['preview_operator'])

    def test_the_images_that_only_the_operators_credentials_could_look_up_are_marked(self):
        a = self.r['authed']
        self.assertTrue(a['operator-org/private-app:v1'] and a['operator-org/private-app:v2'], a)
        self.assertFalse(a['public-org/tool:v1'], a)

    def test_a_tenant_gets_a_row_for_a_public_image_and_for_none_of_the_operators_private_ones(self):
        for who in ('alice', 'vic'):
            status, rows = self.r['preview_' + who]
            self.assertEqual(status, 200)
            self.assertEqual([d for _n, d in rows], ['/srv/pub'],
                             'the preview of %s listed a row for an image that exists in the operator\'s private registry (a tag or a repository that does not exist gave none): %s' % (who, rows))

    def test_no_digest_that_the_operators_credentials_fetched_reaches_a_tenant(self):
        self.assertFalse(self.r['digests_in_alice'])
        self.assertFalse(self.r['digests_in_vic'])
        self.assertTrue(self.r['digests_in_operator'], 'control: the operator reads them')

    def test_the_receipts_and_the_held_rows_of_a_tenant_hold_nothing_that_rests_on_such_a_digest(self):
        self.assertEqual([d for _n, d in self.r['receipts_alice']], ['/srv/pub'], 'control: the receipt of the public project is there, and only that')
        self.assertEqual(self.r['held_alice'], [], 'the project that the policy held back rests on the private image: a tenant is told nothing of it')
        self.assertTrue({'/opt/op2', '/srv/exists2'} <= {d for _n, d in self.r['held_operator']}, 'control: the operator reads what was held back: %s' % (self.r['held_operator'],))
        self.assertTrue({'/opt/op', '/srv/exists', '/srv/pub'} <= {d for _n, d in self.r['receipts_operator']}, 'control: the operator has the receipts of every project that the policy did not hold back: %s' % (self.r['receipts_operator'],))


class TestAPrivateRegistryIsNotTakenToBePublic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('digests', _DIGEST_DRIVER)

    def test_a_registry_on_a_private_address_is_the_operators_to_read(self):
        row = self.r['private_registry_resolves']
        self.assertTrue(row['authed'])
        self.assertFalse(row['flag_for_the_tenant'])

    def test_a_name_that_does_not_resolve_at_the_second_look_is_not_taken_to_be_public(self):
        row = self.r['private_registry_fails']
        self.assertTrue(row['authed'], 'the lookup failed and the digest was marked as readable by everybody')
        self.assertFalse(row['flag_for_the_tenant'])

    def test_the_resolver_answers_private_for_a_name_that_fails_only_when_asked_to_fail_closed(self):
        a = _api()
        real = socket.getaddrinfo

        def boom(*args, **kwargs):
            raise socket.gaierror(-2, 'Name or service not known')
        socket.getaddrinfo = boom
        try:
            u = urllib.parse.urlparse('https://registry.nowhere.invalid/v2/')
            self.assertFalse(a._url_resolves_private(u), 'the default answer for a name that does not resolve is unchanged (the request fails later on its own)')
            self.assertTrue(a._url_resolves_private(u, fail_closed=True))
            self.assertTrue(a._url_resolves_private(urllib.parse.urlparse('https:///x'), fail_closed=True), 'no host name at all')
            self.assertFalse(a._url_resolves_private(urllib.parse.urlparse('https:///x')))
        finally:
            socket.getaddrinfo = real


# ── the saved DNS token, and a key limited to part of the fleet ───────────────────────────────────────────────────────────────
_ACME_DRIVER = r'''
res = {}
adm = session('admin', stepped_up=True)
SA = SESS['alice']
add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})
cfg = get('CONFIG_FILE')
cfg['acme_dns_credentials'] = {'dns_cf': {'CF_Token': 'cf-operator-dns-token-SECRET'}}
put('CONFIG_FILE', cfg)
devs = get('DEVICES_FILE')
for k in ('web1', 'db1', 'acme1'):
    devs[k].update({'last_seen': now, 'os': 'Debian 12'})
put('DEVICES_FILE', devs)
put('ACME_STATE_FILE', {})


def issue(tok, dev, domain='mail.some-other-zone.example'):
    put('CMDS_FILE', {})
    r = call('POST', '/api/acme/%s/issue' % dev, tok, {'domain': domain, 'dns_provider': 'dns_cf', 'key_length': '2048'})
    q = [str(x) for x in (get('CMDS_FILE').get(dev) or [])]
    return {'status': r[0], 'queued': len(q), 'token_in_command': any('SECRET' in x for x in q), 'is_the_issue_command': any('--issue' in x and 'some-other-zone' in x for x in q)}


res['operator_on_web1'] = issue(adm, 'web1')
res['LIM_on_web1'] = issue('LIM', 'web1')
res['LIM_on_db1_out_of_scope'] = issue('LIM', 'db1')
res['alice_on_acme1'] = issue(SA, 'acme1')
out['res'] = res
'''


class TestTheOperatorsSavedDnsTokenIsNotSentForAKeyLimitedToPartOfTheFleet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('acme', _ACME_DRIVER)

    def test_the_control_the_operator_issues_with_its_saved_token(self):
        o = self.r['operator_on_web1']
        self.assertEqual((o['status'], o['queued'], o['token_in_command']), (200, 1, True))

    def test_a_key_limited_to_a_group_issues_with_what_acme_finds_on_the_host(self):
        k = self.r['LIM_on_web1']
        self.assertEqual((k['status'], k['queued'], k['is_the_issue_command']), (200, 1, True), 'the command is queued: the key may act on the host')
        self.assertFalse(k['token_in_command'], 'the operator\'s DNS token was put into a command for a domain the key wrote, on a host the key may read')

    def test_a_host_outside_the_scope_is_refused_as_before(self):
        self.assertEqual((self.r['LIM_on_db1_out_of_scope']['status'], self.r['LIM_on_db1_out_of_scope']['queued']), (403, 0))

    def test_a_tenant_still_issues_without_it(self):
        a = self.r['alice_on_acme1']
        self.assertEqual((a['status'], a['token_in_command']), (200, False))


# ── what deleting a host takes with it, and the cost of a scope that names a smart group ──────────────────────────────────────
class TestTheRulesOfTheHostPurge(unittest.TestCase):
    def test_a_dismissed_suggestion_goes_when_either_host_does(self):
        data = {'pairs': ['h1:h2', 'h3:h1', 'h3:h4', 'h10:h11', 7, None]}
        self.assertEqual(HP.apply('dep_dismissed.json', data, 'h1'), 2)
        self.assertEqual(data['pairs'], ['h3:h4', 'h10:h11', 7, None], 'a host id inside a longer id is not the host, and what is not text stays')
        data = {'pairs': ['a:b']}
        self.assertEqual(HP.apply('lldp_dismissed.json', data, 'b'), 1)
        self.assertEqual(data['pairs'], [])

    def test_the_rule_reads_without_writing_when_asked_to(self):
        data = {'pairs': ['h1:h2']}
        self.assertTrue(HP.affects('dep_dismissed.json', data, 'h2'))
        self.assertEqual(data['pairs'], ['h1:h2'])
        self.assertFalse(HP.affects('dep_dismissed.json', data, 'zz'))

    def test_the_live_window_and_the_log_sweep_are_keyed_by_host(self):
        for name in ('live_mode.json', 'log_sweep.json'):
            data = {'h1': {'until': 5}, 'h2': {'until': 6}}
            self.assertEqual(HP.apply(name, data, 'h1'), 1, name)
            self.assertEqual(sorted(data), ['h2'], name)

    def test_a_host_that_was_told_to_shut_down_with_a_ups_host_that_is_gone_loses_the_link(self):
        devices = {'ups1': {'name': 'ups'}, 'srv1': {'name': 's1', 'ups_dependency': {'source_device_id': 'ups1', 'ups_name': 'main'}},
                   'srv2': {'name': 's2', 'ups_dependency': {'source_device_id': 'ups9', 'ups_name': 'other'}}, 'srv3': {'name': 's3'}}
        self.assertGreaterEqual(HP.apply('devices.json', devices, 'ups1'), 1)
        self.assertEqual(devices['srv1'].get('ups_dependency'), {}, 'reads as no dependency everywhere')
        self.assertEqual(devices['srv2']['ups_dependency']['source_device_id'], 'ups9', 'the link to another UPS host stays')

    def test_the_four_stores_have_a_shape(self):
        import store_shapes
        for name in ('live_mode.json', 'dep_dismissed.json', 'lldp_dismissed.json', 'log_sweep.json'):
            self.assertIn(name, store_shapes.SHAPES, name)
        fixed = store_shapes.normalize('dep_dismissed.json', {'pairs': ['a:b', ['x'], {'y': 1}, None, 4]})
        self.assertEqual(fixed['pairs'], ['a:b', '4'], 'a list, a map and null are left out (set() of the list raised on a list), a number is read as its text')
        fixed = store_shapes.normalize('live_mode.json', {'h1': {'until': '1700000000'}, 'h2': 'x', 'h3': {'until': 'soon'}})
        self.assertEqual(fixed['h1']['until'], 1700000000)
        self.assertNotIn('h2', fixed)


class _CountingStore(dict):
    """The host store as the lookups read it, counting how often it is walked."""
    passes = 0

    def items(self):
        type(self).passes += 1
        return super().items()


class TestAScopeThatNamesASmartGroupCostsTheFleetOnce(unittest.TestCase):
    """The drift facet looked up the host's own record in the whole store for each host, and worked out the set of drifted hosts again for each one: the square of the fleet, under the
    lock of the host store (one agentless host took 92 ms at 1,205 hosts and 278 ms at 2,408)."""

    @classmethod
    def setUpClass(cls):
        cls.api = _api()

    def setUp(self):
        a = self.api
        a._LOAD_CACHE.clear()
        self.hosts = {'h%04d' % i: {'name': 'n%04d' % i, 'hostname': 'n%04d' % i, 'group': 'prod' if i % 3 == 0 else 'dev', 'token_hash': 'th%04d' % i, 'tags': [], 'sysinfo': {}}
                      for i in range(400)}
        a.save(a.DEVICES_FILE, self.hosts)
        a.save(a.SMART_GROUPS_FILE, {'drifty': {'rules': {'drift': True}, 'members': []}})
        a.save(a.DRIFT_STATE_FILE, {'h0001': {'files': {'/etc/x': {'baseline_hash': 'aaaa', 'current_hash': 'bbbb'}}}})
        a._LOAD_CACHE.clear()

    def test_a_copy_of_a_record_is_found_by_its_credential_without_a_scan_of_the_store(self):
        a = self.api
        calls = {'n': 0}
        real = a._device_tenant

        def counting(dev):
            calls['n'] += 1
            return real(dev)
        real_ro, held = a._load_ro, {}

        def counting_ro(path):
            store = real_ro(path)
            if path == a.DEVICES_FILE:
                if held.get('src') is not store:
                    held['src'], held['dict'] = store, _CountingStore(store)
                return held['dict']
            return store
        a._device_tenant = counting
        a._load_ro = counting_ro
        _CountingStore.passes = 0
        try:
            for did, rec in list(self.hosts.items()):
                self.assertEqual(a._device_id_for_record(copy.deepcopy(rec)), did)
        finally:
            a._device_tenant = real
            a._load_ro = real_ro
        self.assertLess(calls['n'], 6 * len(self.hosts), '%d host lookups cost %d tenant reads: a scan of the store for each one is the square' % (len(self.hosts), calls['n']))
        self.assertLessEqual(_CountingStore.passes, 3, 'the store was walked %d times for %d lookups: the index is built once' % (_CountingStore.passes, len(self.hosts)))

    def test_the_lookup_still_answers_as_before(self):
        a = self.api
        store = a._load_ro(a.DEVICES_FILE)
        rec = store['h0005']
        self.assertEqual(a._device_id_for_record(rec), 'h0005', 'the very object')
        self.assertEqual(a._device_id_for_record(copy.deepcopy(rec)), 'h0005', 'the credential')
        self.assertIsNone(a._device_id_for_record({'name': 'nobody', 'hostname': 'nobody'}))
        self.assertIsNone(a._device_id_for_record('not a record'))
        twin = {'name': 'dup', 'hostname': 'dup', 'token_hash': 'same'}
        a.save(a.DEVICES_FILE, dict(self.hosts, twin1=dict(twin), twin2=dict(twin)))
        a._LOAD_CACHE.clear()
        self.assertIsNone(a._device_id_for_record(dict(twin)), 'two hosts fit: the answer is none, as it was')
        a.save(a.DEVICES_FILE, dict(self.hosts, bare1={'name': 'x', 'hostname': 'x', 'tenant': 'acme'}, bare2={'name': 'x', 'hostname': 'x', 'tenant': 'globex'}))
        a._LOAD_CACHE.clear()
        a.save(a.CONFIG_FILE, {'tenancy_enforced': True})
        a._LOAD_CACHE.clear()
        self.assertEqual(a._device_id_for_record({'name': 'x', 'hostname': 'x', 'tenant': 'acme'}), 'bare1', 'the same name in two organisations is two hosts')
        self.assertEqual(a._device_id_for_record({'name': 'x', 'hostname': 'x', 'tenant': 'globex'}), 'bare2')

    def test_the_index_follows_the_store_when_it_is_loaded_again(self):
        a = self.api
        self.assertIsNone(a._device_id_for_record({'name': 'late', 'hostname': 'late', 'token_hash': 'tlate'}))
        a.save(a.DEVICES_FILE, dict(self.hosts, late={'name': 'late', 'hostname': 'late', 'token_hash': 'tlate'}))
        a._LOAD_CACHE.clear()
        self.assertEqual(a._device_id_for_record({'name': 'late', 'hostname': 'late', 'token_hash': 'tlate'}), 'late')

    def test_the_drifted_hosts_are_worked_out_once_for_a_request(self):
        a = self.api
        first = a._drifted_device_ids()
        self.assertEqual(set(first), {'h0001'})
        self.assertIs(a._drifted_device_ids(), first, 'worked out again for each host')
        self.assertIsInstance(first, frozenset, 'a shared answer cannot be changed by a caller')
        a._LOAD_CACHE.clear()
        self.assertEqual(set(a._drifted_device_ids()), {'h0001'})

    def test_a_scope_that_names_the_group_gives_the_same_hosts_as_before(self):
        a = self.api
        scope = {'type': 'groups', 'values': ['smart:drifty']}
        got = sorted(k for k, v in self.hosts.items() if a._device_in_scope(scope, a._load_ro(a.DEVICES_FILE)[k]))
        self.assertEqual(got, ['h0001'])


if __name__ == '__main__':
    unittest.main()
