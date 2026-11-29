#!/usr/bin/env python3
"""8.0.2 (the sixteenth read): what came back from listing, by syntax tree, the places that join hosts by a name or an address, and from the sixteenth reader.

  * a scope that names a smart group with a `drift` rule looked a host up by its NAME or its HOSTNAME in the store of every organisation and took the first record that carried it
    (`_device_id_for_record`), so two hosts of two organisations that share a name read one drift state: a tenant that registered a name before the operator enrolled a host of that
    name decided whether the operator's host counted as drifted for a role scoped to the group, and a tenant's host named like a drifted host of the operator was inside that scope;
  * the image-update scan looked up every image that a host reports with the operator's registry credentials, and the container list of a tenant's own host showed the result as "update available":
    an agent of a tenant could ask the operator's account whether a private image of the operator's exists, and which of its tags the operator's own hosts run;
  * (the sixteenth reader) the IP and MAC conflict sweep compared the hosts of every organisation, so a tenant that wrote an address or a MAC of the operator's raised high-severity alerts in the operator's
    inbox, again each time that it let the address go and took it back; a session of the SSH gateway was read as the account of its name at the time of reading, so a tenant that took the name of a deleted
    account of the operator's moved the address that the session came from out of the operator's protection; and the day's Threat Intel limits were divided among the hosts of every organisation, so a
    tenant's hosts lowered the share of each of the operator's;
  * the suggestions of dependencies built one address index over every host that the caller sees, and the operator sees every organisation's: a tenant that wrote the address of one of the operator's
    hosts before the operator gave it to the host was offered to the operator as that host's upstream;
  * the cap of the installation (`max_devices`) was checked when a host enrolled and nowhere else: a tenant's administrator made 300 agentless hosts in two seconds against a cap of 20, and a store at
    its cap refuses the next enrolment of the operator and of every other tenant.
"""
import copy
import importlib.util
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CGI = ROOT / 'server' / 'cgi-bin'
_MADE = [tempfile.mkdtemp(prefix='rp-authz16-')]        # the data folders that this module makes: removed in tearDownModule (the temp folder is memory on a machine that has no disk there)
os.environ.setdefault('RP_DATA_DIR', _MADE[0])
sys.path.insert(0, str(CGI))

sys.path.insert(0, str(Path(__file__).resolve().parent))
import real_stack  # noqa: E402

SCOPE = {'type': 'groups', 'values': ['smart:drifted']}
DRIFTED = {'files': {'/etc/ssh/sshd_config': {'baseline_hash': 'a', 'current_hash': 'b'}}}
CLEAN = {'files': {'/etc/ssh/sshd_config': {'baseline_hash': 'a', 'current_hash': 'a'}}}


def tearDownModule():
    for folder in _MADE:
        shutil.rmtree(folder, ignore_errors=True)


def _api():
    _MADE.append(tempfile.mkdtemp(prefix='rp-authz16-'))
    os.environ['RP_DATA_DIR'] = _MADE[-1]
    spec = importlib.util.spec_from_file_location('api_authz16', CGI / 'api.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _host(name, tenant=None, agent=None, **extra):
    rec = {'name': name, 'hostname': name, 'group': 'prod', 'os': 'Debian 12', 'last_seen': 2_000_000_000, 'monitored': True}
    if tenant:
        rec['tenant'] = tenant
    if agent:
        rec['token_hash'] = 'sha256:' + agent       # a record keeps the hash of the agent's token (5.4.1); the plaintext `token` is for one legacy record below
    rec.update(extra)
    return rec


class TestARecordIsFoundByItsIdentityNotByItsName(unittest.TestCase):
    def setUp(self):
        self.api = _api()
        api = self.api
        # the tenant's host is the FIRST record of its name in the store, the operator's host (drifted) comes second; and the other way round for the second pair
        devs = {
            'ten_first': _host('shared-a', 'acme', 'tok-tf'),
            'op_second': _host('shared-a', None, 'tok-os'),
            'op_first': _host('shared-b', None, 'tok-of'),
            'ten_second': _host('shared-b', 'acme', 'tok-ts'),
            # agentless hosts carry no token
            'nas_ten': _host('nas', 'acme', agentless=True),
            'nas_op': _host('nas', None, agentless=True),
            # a name that only one host carries
            'solo': _host('solo', None, token='tok-solo'),      # a record from before 5.4.1 carries the plaintext token
            # two clones of one organisation (a template that was copied): the name and the hostname are the same, the agents' tokens are not
            'clone_1': _host('clone', None, 'tok-c1'),
            'clone_2': _host('clone', None, 'tok-c2'),
        }
        api.save(api.DEVICES_FILE, devs)
        api.save(api.DRIFT_STATE_FILE, {'op_second': DRIFTED, 'op_first': DRIFTED, 'nas_op': DRIFTED, 'solo': DRIFTED, 'clone_2': DRIFTED,
                                        'ten_first': CLEAN, 'ten_second': CLEAN, 'nas_ten': CLEAN, 'clone_1': CLEAN})
        api.save(api.SMART_GROUPS_FILE, {'drifted': {'rules': {'drift': True}, 'members': []}})
        api._LOAD_CACHE.clear()
        self.devs = devs

    def in_scope(self, dev_id):
        """A scope test on a COPY of the record, as a caller that read the store with `load()` makes it (no id is handed over)."""
        self.api._LOAD_CACHE.clear()
        return bool(self.api._device_in_scope(SCOPE, copy.deepcopy(self.devs[dev_id])))

    def test_the_operators_drifted_host_is_not_hidden_by_a_tenants_host_of_the_same_name(self):
        self.assertTrue(self.in_scope('op_second'), 'the tenant registered the name first and decided that the operator\'s drifted host was not drifted')

    def test_a_tenants_host_does_not_inherit_the_drift_of_the_operators_host(self):
        self.assertFalse(self.in_scope('ten_second'), 'a tenant\'s clean host was inside the scope of drifted hosts because the operator\'s host of that name is drifted')
        self.assertTrue(self.in_scope('op_first'), 'control: the operator\'s own drifted host is inside it')

    def test_a_host_without_a_token_is_told_from_another_by_its_organisation(self):
        self.assertFalse(self.in_scope('nas_ten'), 'a tenant\'s agentless host read the drift state of the operator\'s agentless host of the same name')
        self.assertTrue(self.in_scope('nas_op'))

    def test_a_clean_host_with_its_own_name_still_resolves(self):
        self.assertFalse(self.in_scope('ten_first'), 'control: a clean host is not in the scope of drifted hosts')
        self.assertTrue(self.in_scope('solo'), 'control: a drifted host with a name of its own is')

    def test_the_very_record_of_the_store_resolves_to_its_own_id(self):
        self.api._LOAD_CACHE.clear()
        store = self.api._load_ro(self.api.DEVICES_FILE)
        for did in ('op_second', 'ten_second', 'nas_ten'):
            self.assertEqual(self.api._device_id_for_record(store[did]), did, did)

    def test_two_clones_of_one_organisation_are_told_apart_by_their_tokens(self):
        self.assertTrue(self.in_scope('clone_2'), 'the clone that is drifted was read as the first clone of the name')
        self.assertFalse(self.in_scope('clone_1'), 'the clone that is clean was read as drifted')

    def test_a_record_that_two_hosts_fit_has_no_id(self):
        api = self.api
        devs = {'a': _host('twin', None, agentless=True), 'b': _host('twin', None, agentless=True)}
        api.save(api.DEVICES_FILE, devs)
        api._LOAD_CACHE.clear()
        self.assertIsNone(api._device_id_for_record(copy.deepcopy(devs['a'])), 'two hosts of one organisation with the same name and no token: neither can be told from the other, so neither has an id')
        store = api._load_ro(api.DEVICES_FILE)
        self.assertEqual(api._device_id_for_record(store['b']), 'b', 'the very record of the store is its own id, whatever else carries its name')


_IMAGE_DRIVER = r'''
res = {}
SA, SV, VERA = SESS['alice'], SESS['vic'], SESS['vera']
adm = session('admin', stepped_up=True)
devs = get('DEVICES_FILE')
for k in ('web1', 'acme1'):
    devs[k].update({'last_seen': now, 'os': 'Debian 12', 'poll_interval': 3600})
put('DEVICES_FILE', devs)

CALLS = []
PRIVATE, MISSING, PUBLIC = 'ghcr.io/operator-org/private-app', 'ghcr.io/operator-org/no-such-app', 'ghcr.io/public-org/tool'
LOCAL_A, LOCAL_D = 'sha256:' + 'a' * 64, 'sha256:' + 'd' * 64


def fake_remote_digest(registry, repository, tag, creds=None, timeout=4.0, opener=None, url_guard=None):
    """A registry with one private repository: a request without the operator's credentials is answered with nothing."""
    CALLS.append((registry, repository, tag, bool(creds)))
    if repository == 'operator-org/private-app':
        return ('sha256:' + 'b' * 64) if creds else ''
    if repository == 'public-org/tool':
        return 'sha256:' + 'c' * 64
    return ''


api.image_registry_mod.remote_digest = fake_remote_digest
api._url_targets_local_or_meta = lambda *a, **k: False       # no DNS in a test: the question here is whose credentials a lookup carries
api._url_resolves_private = lambda *a, **k: False

cfg = get('CONFIG_FILE')
cfg.update({'registry_credentials': {'ghcr.io': {'username': 'operator', 'password': 'ghp_operator_secret'}}, 'image_updates_enabled': True})
put('CONFIG_FILE', cfg)


def box(name, image, tag, digest):
    return {'name': name, 'image': image, 'tag': tag, 'repo_digest': digest, 'status': 'running', 'state': 'running'}


put('CONTAINERS_FILE', {
    # the tenant's agent reports what it likes: a private image of the operator's, one that does not exist, a public one, and one that the operator's own host runs too
    'acme1': {'ts': now, 'items': [box('p-v2', PRIVATE, 'v2', LOCAL_A), box('missing', MISSING, 'v1', LOCAL_A), box('pub', PUBLIC, 'v1', LOCAL_A), box('p-v1', PRIVATE, 'v1', LOCAL_A), box('pub-shared', PUBLIC, 'v2', LOCAL_A)]},
    'web1': {'ts': now, 'items': [box('op-p-v1', PRIVATE, 'v1', LOCAL_D), box('op-p-v3', PRIVATE, 'v3', LOCAL_D), box('op-pub', PUBLIC, 'v2', LOCAL_D)]},
})
put('IMAGE_UPDATES_FILE', {})
api._LOAD_CACHE.clear()
fleet = api._collect_fleet_images()
res['refs_scanned'] = sorted(fleet)
api._scan_images(list(fleet.keys()), fleet, api.load(api.CONFIG_FILE), force=True)
api._LOAD_CACHE.clear()
res['lookups'] = sorted(['%s:%s %s' % (r, t, 'with the operator\'s credentials' if c else 'anonymous') for (_reg, r, t, c) in CALLS])


def update_flags(tok, dev):
    r = call('GET', '/api/devices/%s/containers' % dev, tok)
    items = (r[1] or {}).get('items') if isinstance(r[1], dict) else None
    return {c['name']: c.get('update_available') for c in (items or [])}


res['tenant_admin_sees'] = update_flags(SA, 'acme1')
res['tenant_viewer_sees'] = update_flags(SV, 'acme1')
res['operator_sees_tenant_host'] = update_flags(adm, 'acme1')
res['operator_sees_own_host'] = update_flags(adm, 'web1')
res['operator_staff_sees_own_host'] = update_flags(VERA, 'web1')
res['operator_staff_sees_tenant_host'] = update_flags(VERA, 'acme1')
r = call('GET', '/api/image-updates', SA)
res['tenant_fleet_page'] = [r[0], len((r[1] or {}).get('images') or []) if isinstance(r[1], dict) else r[1]]
r = call('GET', '/api/image-updates', adm)
res['operator_fleet_page_rows'] = [r[0], len((r[1] or {}).get('images') or []) if isinstance(r[1], dict) else r[1]]
# the rows of the cache that an earlier release wrote have no `authed` flag: for a tenant they read as an image that needs the operator's credentials, until the next scan writes the flag
st = get('IMAGE_UPDATES_FILE')
for row in (st.get('images') or {}).values():
    row.pop('authed', None)
put('IMAGE_UPDATES_FILE', st)
api._LOAD_CACHE.clear()
res['tenant_sees_rows_from_before_the_flag'] = update_flags(SA, 'acme1')
res['operator_sees_rows_from_before_the_flag'] = update_flags(adm, 'acme1')
res['tenant_page_carries_no_digest'] = [row.get('registry_digest') for row in ((call('GET', '/api/image-updates', SA)[1] or {}).get('images') or []) if row.get('ref', '').endswith('private-app:v1') or row.get('ref', '').endswith('private-app:v2')]
out['res'] = res
'''
_IMAGE_CACHE = {}


def _image_results():
    if 'r' not in _IMAGE_CACHE:
        _IMAGE_CACHE['r'] = real_stack.run(_IMAGE_DRIVER, timeout=1500)['res']
    return _IMAGE_CACHE['r']


class TestARegistryCredentialIsNotLentToATenantsImage(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _image_results()

    def test_an_image_that_only_tenants_hosts_run_is_looked_up_without_the_operators_credentials(self):
        lookups = self.r['lookups']
        for ref in ('operator-org/private-app:v2', 'operator-org/no-such-app:v1'):
            self.assertIn(ref + ' anonymous', lookups, ref)
            self.assertNotIn(ref + " with the operator's credentials", lookups, 'the credentials of the operator were sent for an image that a tenant wrote')

    def test_a_tenant_cannot_ask_the_operators_account_whether_a_private_image_exists(self):
        for who in ('tenant_admin_sees', 'tenant_viewer_sees'):
            seen = self.r[who]
            self.assertFalse(seen['p-v2'], '%s: the private repository of the operator answered "update available" to a tag that a tenant had written: %s' % (who, seen))
            self.assertEqual(seen['p-v2'], seen['missing'], '%s: a repository that exists and one that does not look the same to the tenant' % who)

    def test_a_tenant_cannot_learn_which_tags_the_operators_hosts_run(self):
        for who in ('tenant_admin_sees', 'tenant_viewer_sees'):
            self.assertFalse(self.r[who]['p-v1'], '%s: the tag that one of the operator\'s own hosts runs read "update available" on the tenant\'s host: %s' % (who, self.r[who]))

    def test_a_public_image_still_shows_a_tenant_its_update(self):
        for who in ('tenant_admin_sees', 'tenant_viewer_sees'):
            self.assertTrue(self.r[who]['pub'], '%s: control, an image that anyone can read, run by a tenant\'s host only' % who)
            self.assertTrue(self.r[who]['pub-shared'], '%s: control, a public image that one of the operator\'s hosts runs too (the operator saved credentials for the registry)' % who)

    def test_the_operators_hosts_and_people_read_what_the_scan_found(self):
        self.assertEqual(self.r['operator_sees_own_host'], {'op-p-v1': True, 'op-p-v3': True, 'op-pub': True})
        self.assertEqual(self.r['operator_staff_sees_own_host'], {'op-p-v1': True, 'op-p-v3': True, 'op-pub': True}, 'a person of the operator\'s organisation that is not the superadmin was read as a tenant')
        self.assertTrue(self.r['operator_sees_tenant_host']['p-v1'], 'the operator reads the staleness of a tenant\'s host against the digest that its own credentials fetched')
        self.assertEqual(self.r['operator_staff_sees_tenant_host'], {}, 'control: a person of the operator\'s organisation that is not the superadmin does not see a tenant\'s host at all')

    def test_a_row_from_before_the_flag_is_not_read_by_a_tenant_until_it_is_scanned_again(self):
        self.assertEqual(set(self.r['tenant_sees_rows_from_before_the_flag'].values()), {False}, self.r['tenant_sees_rows_from_before_the_flag'])
        self.assertTrue(self.r['operator_sees_rows_from_before_the_flag']['pub'], 'the operator is not held back by it')

    def test_the_page_of_a_tenant_carries_no_digest_of_a_private_image(self):
        self.assertEqual([d for d in self.r['tenant_page_carries_no_digest'] if d], [], 'a digest that the operator\'s credentials fetched reached a tenant\'s page')


_IPAM_DRIVER = r'''

res = {}
adm = session('admin', stepped_up=True)
SA, SB = SESS['alice'], SESS['bob']
res['subnet'] = call('POST', '/api/ipam/subnets', adm, {'cidr': '10.1.0.0/24', 'site': ''})[0]
devs = get('DEVICES_FILE')
devs['web1'].update({'ip': '10.1.0.5', 'mac': 'aa:bb:cc:00:00:01'})
devs['db1'].update({'ip': '10.1.0.6', 'mac': 'aa:bb:cc:00:00:02'})
put('DEVICES_FILE', devs)


def agentless(tok, name, ip):
    r = call('POST', '/api/devices/agentless', tok, {'name': name, 'ip': ip, 'group': 'prod', 'device_type': 'nas', 'manual_status': True})
    return (r[1] or {}).get('id')


def sweep():
    st = get('IPAM_STATE_FILE') or {}
    st['last_run'] = 0
    put('IPAM_STATE_FILE', st)
    api._LOAD_CACHE.clear()
    api.run_ipam_conflicts_if_due()
    api._LOAD_CACHE.clear()


def rows():
    al = get('ALERTS_FILE').get('alerts') or []
    return sorted((a.get('event'), (a.get('payload') or {}).get('name')) for a in al if a.get('event') in ('ip_conflict', 'mac_conflict'))


def state():
    s = get('IPAM_STATE_FILE') or {}
    return {'conflicts': sorted(s.get('conflicts') or []), 'mac_conflicts': sorted(s.get('mac_conflicts') or [])}


# 1. a tenant writes the operator's addresses and the MAC of one of the operator's hosts
ids = {tag: agentless(SA, 'acme-' + tag, ip) for tag, ip in (('c5', '10.1.0.5'), ('c6', '10.1.0.6'))}
devs = get('DEVICES_FILE')
devs['acme1']['mac'] = 'AA-BB-CC-00-00-01'
put('DEVICES_FILE', devs)
sweep()
res['claims_state'], res['claims_alerts'] = state(), rows()
cycles = []
for cyc in range(3):          # it lets the addresses go and takes them back
    devs = get('DEVICES_FILE')
    for k, v in enumerate(ids.values()):
        devs[v]['ip'] = '10.1.0.%d' % (200 + cyc * 2 + k)       # two addresses of its own: only the operator's are the question
    put('DEVICES_FILE', devs)
    sweep()
    devs = get('DEVICES_FILE')
    devs[ids['c5']]['ip'], devs[ids['c6']]['ip'] = '10.1.0.5', '10.1.0.6'
    put('DEVICES_FILE', devs)
    sweep()
    cycles.append(len(rows()))
res['claims_rows_after_each_cycle'] = cycles
# 2. two hosts of the operator's own that hold one address: a conflict, told once
devs = get('DEVICES_FILE')
devs['db1']['ip'] = '10.1.0.5'
put('DEVICES_FILE', devs)
sweep()
res['operator_state'], res['operator_alerts'] = state(), rows()
sweep()
res['operator_alerts_after_another_sweep'] = rows()
# 3. two hosts of one tenant on one address and one MAC: the operator is told, as it always was
d1, d2 = agentless(SA, 'acme-d1', '10.1.0.77'), agentless(SA, 'acme-d2', '10.1.0.77')
devs = get('DEVICES_FILE')
devs[d1]['mac'] = devs[d2]['mac'] = 'aa:bb:cc:00:00:99'
put('DEVICES_FILE', devs)
sweep()
res['tenant_state'], res['tenant_alerts'] = state(), rows()
# 4. two tenants whose private ranges overlap
agentless(SA, 'acme-o', '10.1.0.88')
agentless(SB, 'globex-o', '10.1.0.88')
sweep()
res['overlap_state'], res['overlap_alerts'] = state(), rows()
out['res'] = res
'''
_GATEWAY_DRIVER = r'''

res = {}
import ip_intel
ihm = api.ip_intel_handlers_mod
cfg = get('CONFIG_FILE')
cfg['sshgw_daemon_secret'] = 's' * 32
cfg['sshgw_enabled'] = True          # the module is off by default, and its whole prefix answers 404
put('CONFIG_FILE', cfg)
NEW, OLD, LEGACY, TEN = '185.220.101.31', '185.220.101.32', '185.220.101.33', '185.220.101.34'


def audit(user, ip, dev):
    return call('POST', '/api/sshgw/audit', None, {'session_id': 'ss' + ip[-2:], 'username': user, 'device_id': dev, 'target': dev, 'client_ip': ip, 'started': now - 100, 'duration_s': 5},
                headers={'X-Sshgw-Secret': 's' * 32})[0]


def shown(addr):
    def one(orgs, fleet=False):
        api._LOAD_CACHE.clear()
        return bool(ip_intel.never_block_reason(addr, ihm._protected_networks({'never_block': []}, get('DEVICES_FILE'), orgs, fleet)))
    return {'operator': one(None), 'acme': one({'acme'}), 'globex': one({'globex'}), 'public_report': one(None, True)}


# an account of the operator's opens a session on a host of acme's; the row says whose it is
add_user('opsguy', 'viewer')
res['audit_operator_account'] = audit('opsguy', OLD, 'acme1')
res['audit_tenant_account'] = audit('vic', TEN, 'acme1')
rows = get('SSHGW_SESSIONS_FILE').get('sessions') or []
res['stamps'] = {r['username']: r.get('tenant') for r in rows}
# the account is deleted and a tenant's administrator registers the name
users = get('USERS_FILE')
users.pop('opsguy', None)
put('USERS_FILE', users)
add_user('opsguy', 'viewer', tenant='acme')
users = get('USERS_FILE')
users['opsguy']['created'] = now          # the name is taken now, after the sessions below started (100 seconds ago)
put('USERS_FILE', users)
res['stamped_row_of_a_name_that_a_tenant_took'] = shown(OLD)
res['stamped_row_of_a_tenant_account'] = shown(TEN)
# a row that was written before the stamp existed, on a host of the operator's, by a name that a tenant registered AFTER the row: the account is not the person who opened it, so the host decides
st = get('SSHGW_SESSIONS_FILE')
st['sessions'].append({'session_id': 'legacy', 'username': 'opsguy', 'device_id': 'web1', 'client_ip': LEGACY, 'started': now - 100, 'duration_s': 5})
put('SSHGW_SESSIONS_FILE', st)
res['legacy_row_of_a_name_that_a_tenant_took'] = shown(LEGACY)
out['res'] = res
'''
_OTHER_CACHE = {}


def _other(name, driver):
    if name not in _OTHER_CACHE:
        _OTHER_CACHE[name] = real_stack.run(driver, timeout=1500)['res']
    return _OTHER_CACHE[name]


class TestADuplicateAddressOrMacIsOneOrganisationsConflict(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _other('ipam', _IPAM_DRIVER)

    def test_a_tenant_that_writes_the_operators_address_or_mac_raises_nothing(self):
        self.assertEqual(self.r['subnet'], 201, 'control: the operator\'s subnet exists')
        self.assertEqual(self.r['claims_state'], {'conflicts': [], 'mac_conflicts': []}, 'the sweep compared the hosts of two organisations')
        self.assertEqual(self.r['claims_alerts'], [], 'a tenant raised high-severity alerts in the operator\'s inbox with its own text in them')
        self.assertEqual(self.r['claims_rows_after_each_cycle'], [0, 0, 0], 'letting the address go and taking it back raised the alert again')

    def test_two_hosts_of_the_operators_own_that_hold_one_address_are_still_a_conflict_told_once(self):
        self.assertEqual(self.r['operator_state']['conflicts'], ['10.1.0.5'], 'the key of the operator\'s own conflict is the address, as it always was (no alert again after an upgrade)')
        self.assertIn(['ip_conflict', 'db-one, web-one'], self.r['operator_alerts'])
        self.assertEqual(self.r['operator_alerts_after_another_sweep'], self.r['operator_alerts'])

    def test_two_hosts_of_one_tenant_on_one_address_or_mac_are_still_told_to_the_operator(self):
        self.assertIn('acme|10.1.0.77', self.r['tenant_state']['conflicts'])
        self.assertIn('acme|aa:bb:cc:00:00:99', self.r['tenant_state']['mac_conflicts'])
        self.assertIn(['ip_conflict', 'acme-d1, acme-d2'], self.r['tenant_alerts'])
        self.assertIn(['mac_conflict', 'acme-d1, acme-d2'], self.r['tenant_alerts'])

    def test_two_tenants_whose_ranges_overlap_are_nobodys_conflict(self):
        self.assertEqual([k for k in self.r['overlap_state']['conflicts'] if '10.1.0.88' in k], [])
        self.assertEqual([a for a in self.r['overlap_alerts'] if 'globex-o' in (a[1] or '') or 'acme-o' in (a[1] or '')], [])


class TestAGatewaySessionIsTheAccountThatOpenedIt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _other('gateway', _GATEWAY_DRIVER)

    def test_the_row_says_whose_it_is_when_it_is_written(self):
        self.assertEqual((self.r['audit_operator_account'], self.r['audit_tenant_account']), (200, 200), 'control: the daemon reports its two streams')
        self.assertEqual(self.r['stamps'], {'opsguy': 'default', 'vic': 'acme'})

    def test_a_name_that_a_tenant_takes_later_does_not_move_the_address_out_of_the_operators_protection(self):
        self.assertEqual(self.r['stamped_row_of_a_name_that_a_tenant_took'], {'operator': True, 'acme': True, 'globex': True, 'public_report': True},
                         'the session of a deleted account of the operator\'s protected a tenant\'s decisions in place of the operator\'s')

    def test_the_session_of_a_tenants_account_protects_that_tenant_and_the_public_report(self):
        self.assertEqual(self.r['stamped_row_of_a_tenant_account'], {'operator': False, 'acme': True, 'globex': False, 'public_report': True})

    def test_a_row_without_the_stamp_is_not_given_to_a_name_that_was_taken_after_it(self):
        self.assertEqual(self.r['legacy_row_of_a_name_that_a_tenant_took'], {'operator': True, 'acme': True, 'globex': True, 'public_report': True},
                         'a row from before the stamp, on a host of the operator\'s, by a name that a tenant took later: the host that it reached decides, not the account that has the name now')


class TestTheDaysLimitsAreSharedOutPerOrganisation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from test_ip_intel import _fresh_api
        import ip_intel
        cls.api = _fresh_api()
        cls.h = cls.api.ip_intel_handlers_mod
        cls.ip_intel = ip_intel

    def shares(self, operator=5, tenants=None, enforced=True, edge=None):
        devices = {'op%d' % i: {'os': 'Ubuntu 24.04'} for i in range(operator)}
        for org, n in (tenants or {}).items():
            devices.update({'%s%d' % (org, i): {'os': 'Ubuntu 24.04', 'tenant': org} for i in range(n)})
        p = dict(self.ip_intel.DEFAULTS, keys={'abuseipdb': 'k' * 80, 'sniffcat': 's' * 40}, edge_enabled=bool(edge), **(edge or {}))
        saved = self.api._tenancy_enforced
        self.api._tenancy_enforced = lambda: enforced
        try:
            return self.h._HostShares(p, {}, devices, {}, set())
        finally:
            self.api._tenancy_enforced = saved

    def test_a_tenants_host_count_does_not_change_the_share_of_the_operators_hosts(self):
        few, many = self.shares(tenants={'acme': 1}), self.shares(tenants={'acme': 100})
        self.assertEqual(few.share('abuseipdb', 'reports', 'op0'), 90, 'a slice of 450 for five hosts')
        self.assertEqual(many.share('abuseipdb', 'reports', 'op0'), 90, 'ten hosts of a tenant took a host of the operator from 300 to 69, a hundred took it to 8')

    def test_each_organisation_divides_its_own_slice(self):
        s = self.shares(operator=5, tenants={'acme': 10, 'globex': 20})
        self.assertEqual([s.share('abuseipdb', 'lookups', d) for d in ('op0', 'acme0', 'globex0')], [60, 30, 15])

    def test_one_tenant_with_many_hosts_still_has_a_few_each(self):
        self.assertEqual(self.shares(operator=1, tenants={'acme': 1000}).share('abuseipdb', 'reports', 'acme0'), self.h.HOST_SHARE_MIN)

    def test_without_tenancy_there_is_one_organisation_and_nothing_changes(self):
        s = self.shares(operator=5, tenants={'acme': 10}, enforced=False)
        self.assertEqual((s.share('abuseipdb', 'reports', 'op0'), s.share('abuseipdb', 'reports', 'acme0'), s.n), (60, 60, 15))

    def test_the_edge_feeds_are_hosts_of_the_operator(self):
        s = self.shares(operator=2, tenants={'acme': 2}, edge={'edge_cf_events': True, 'edge_trap': True})
        self.assertEqual((s.share('abuseipdb', 'reports', 'op0'), s.share('abuseipdb', 'reports', 'acme0'), s.share('abuseipdb', 'reports', 'cloudflare-edge')), (112, 225, 112),
                         'a slice of 450 for four (two hosts and two feeds) and 450 for two hosts of a tenant')

    def test_a_host_that_nothing_knows_is_the_operators(self):
        s = self.shares(operator=2, tenants={'acme': 2})
        self.assertEqual(s.share('abuseipdb', 'reports', 'gone-host'), s.share('abuseipdb', 'reports', 'op0'))


_DEPSUG_DRIVER = r'''

res = {}
adm = session('admin', stepped_up=True)
SA = SESS['alice']
CLAIM = '10.5.5.5'
r = call('POST', '/api/devices/agentless', SA, {'name': 'acme-claim', 'ip': CLAIM, 'group': 'prod', 'device_type': 'nas', 'manual_status': True})
claim_id = (r[1] or {}).get('id')
devs = get('DEVICES_FILE')
devs['db1']['ip'] = CLAIM            # the operator gives the address to its own host AFTER the tenant wrote it into the tenant's record
ordered = {claim_id: devs[claim_id]}
ordered.update({k: v for k, v in devs.items() if k != claim_id})      # the tenant's record is the first of the address in the store
put('DEVICES_FILE', ordered)
put('PEER_CONNS_FILE', {'web1': {'ts': now, 'peers': [{'ip': CLAIM, 'port': 5432, 'count': 9}]},
                        'acme1': {'ts': now, 'peers': [{'ip': CLAIM, 'port': 5432, 'count': 4}]}})
res['first_record_of_the_address'] = list(get('DEVICES_FILE'))[0] == claim_id


def suggestions(tok):
    r = call('GET', '/api/dependency-suggestions', tok)
    rows = (r[1] or {}).get('suggestions') if isinstance(r[1], dict) else None
    return [r[0], sorted((s['device_name'], s['upstream_name']) for s in (rows or []))]


res['operator_is_offered'] = suggestions(adm)
res['alice_is_offered'] = suggestions(SA)
out['res'] = res
'''


class TestADependencyIsSuggestedWithinOneOrganisation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _other('depsug', _DEPSUG_DRIVER)

    def test_the_address_that_a_tenant_wrote_first_is_not_the_upstream_of_the_operators_host(self):
        if os.environ.get('RP_STORAGE_BACKEND', 'json') == 'json':        # a SQL backend does not keep the order that the driver gives the store; the answer below must not depend on it
            self.assertTrue(self.r['first_record_of_the_address'], 'control: the tenant\'s record is the first of the address in the store')
        status, rows = self.r['operator_is_offered']
        self.assertEqual(status, 200)
        self.assertIn(['web-one', 'db-one'], rows, 'the operator\'s host depends on the operator\'s own host that holds the address')
        self.assertNotIn(['web-one', 'acme-claim'], rows, 'a tenant that wrote the address of a host of the operator\'s was offered to the operator as its upstream')

    def test_a_tenant_is_offered_nothing_about_the_operators_hosts(self):
        self.assertEqual(self.r['alice_is_offered'], [200, [['acme-one', 'acme-claim']]],
                         'control: the tenant is offered the dependencies among its own hosts only (its host and its own claim)')


_HOSTCAP_DRIVER = r'''

res = {}
adm = session('admin', stepped_up=True)
SA, SB = SESS['alice'], SESS['bob']
cfg = get('CONFIG_FILE')
cfg['max_devices'] = 20            # an operator that counts its hosts: the installation holds web1, db1 and acme1 already
put('CONFIG_FILE', cfg)


def agentless(tok, tag, i):
    r = call('POST', '/api/devices/agentless', tok, {'name': 'h-%s-%d' % (tag, i), 'ip': '8.8.%d.%d' % (i // 250, i % 250 + 1), 'group': 'prod', 'device_type': 'nas', 'manual_status': True})
    return r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None


def fill(tok, tag, upto=40):
    made, refused = 0, None
    for i in range(upto):
        st, err = agentless(tok, tag, i)
        if st == 200:
            made += 1
        else:
            refused = [st, err]
            break
    return made, refused


def enrol(tok_owner, name):
    r = call('POST', '/api/enrollment-tokens', tok_owner, {'default_group': 'prod', 'label': 'cap-' + name, 'max_uses': 50})
    token = (r[1] or {}).get('token') if isinstance(r[1], dict) else None
    rr = call('POST', '/api/enroll/register', None, {'enrollment_token': token, 'hostname': name, 'name': name, 'os': 'Debian 12', 'ip': '203.0.113.9', 'version': '8.0.2'}, ip='198.51.100.77')
    return rr[0], (rr[1] or {}).get('error') if isinstance(rr[1], dict) else None


res['alice_made_then_refused'] = fill(SA, 'a')
res['alice_enrolling_at_her_limit'] = enrol(SA, 'acme-late')
res['operator_makes_two_after_alice_is_full'] = [agentless(adm, 'op', i)[0] for i in range(2)]
res['bob_made_then_refused'] = fill(SB, 'b')
res['bob_enrolling_at_the_cap'] = enrol(SB, 'globex-late')
res['operator_at_the_cap'] = agentless(adm, 'op', 9)
res['hosts_in_the_store'] = len(get('DEVICES_FILE'))
res['hosts_of_acme'] = sum(1 for d in get('DEVICES_FILE').values() if d.get('tenant') == 'acme')
out['res'] = res
'''


class TestOneTenantCannotFillTheInstallation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _other('hostcap', _HOSTCAP_DRIVER)

    def test_a_tenant_may_hold_a_fifth_of_the_cap_at_most_and_is_told_so(self):
        made, refused = self.r['alice_made_then_refused']
        self.assertEqual(made, 9, 'acme holds acme1 already: ten hosts is its share of a cap of 20 (a fifth is 4, and a tenant is never held to fewer than 10)')
        self.assertEqual(refused, [403, 'host limit of your organisation reached'])
        self.assertEqual(self.r['hosts_of_acme'], 10)

    def test_the_same_limit_stops_a_host_that_enrols(self):
        self.assertEqual(self.r['alice_enrolling_at_her_limit'], [403, 'host limit of your organisation reached'])

    def test_the_operator_and_the_other_tenants_still_have_room(self):
        self.assertEqual(self.r['operator_makes_two_after_alice_is_full'], [200, 200], 'one tenant that is full left the operator no room')
        made, refused = self.r['bob_made_then_refused']
        self.assertEqual(made, 6, 'the other tenant fills what is left of the cap of the installation')

    def test_the_cap_of_the_installation_stops_every_way_of_making_a_host(self):
        made, refused = self.r['bob_made_then_refused']
        self.assertEqual(refused, [403, 'host limit reached'])
        self.assertEqual(self.r['operator_at_the_cap'], [403, 'host limit reached'], 'the operator is held to the cap of the installation as well')
        status, error = self.r['bob_enrolling_at_the_cap']
        self.assertEqual(status, 403)
        self.assertIn('Host limit reached', error)
        self.assertEqual(self.r['hosts_in_the_store'], 20, 'the cap was passed')


class TestTheHostCapIsOneCheckForEveryWayOfMakingAHost(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = _api()

    def refusal(self, devices, org, cap=20, enforced=True):
        api = self.api
        api.save(api.CONFIG_FILE, {'max_devices': cap})
        api._LOAD_CACHE.clear()
        saved = api._tenancy_enforced
        api._tenancy_enforced = lambda: enforced
        try:
            return api._host_cap_refusal(devices, org)
        finally:
            api._tenancy_enforced = saved

    @staticmethod
    def hosts(operator=0, **tenants):
        d = {'op%d' % i: {'name': 'op%d' % i} for i in range(operator)}
        for org, n in tenants.items():
            d.update({'%s%d' % (org, i): {'name': 'x', 'tenant': org} for i in range(n)})
        return d

    def test_the_cap_of_the_installation(self):
        self.assertEqual(self.refusal(self.hosts(operator=20), ''), ('fleet', 20))
        self.assertIsNone(self.refusal(self.hosts(operator=19), ''))

    def test_a_tenants_share_is_a_fifth_of_the_cap_and_never_fewer_than_ten(self):
        self.assertEqual(self.refusal(self.hosts(acme=10), 'acme', cap=20), ('organisation', 10))
        self.assertIsNone(self.refusal(self.hosts(acme=9), 'acme', cap=20))
        self.assertEqual(self.refusal(self.hosts(acme=10000), 'acme', cap=50000), ('organisation', 10000))
        self.assertIsNone(self.refusal(self.hosts(acme=9999), 'acme', cap=50000))

    def test_the_operators_own_organisation_is_held_to_the_cap_only(self):
        self.assertIsNone(self.refusal(self.hosts(operator=19), '', cap=20))
        self.assertIsNone(self.refusal(self.hosts(operator=19), 'default', cap=20))

    def test_the_hosts_of_the_others_do_not_count_against_a_tenants_share(self):
        self.assertIsNone(self.refusal(self.hosts(operator=5, globex=9, acme=1), 'acme', cap=50))

    def test_with_no_tenancy_there_is_the_cap_and_nothing_else(self):
        self.assertIsNone(self.refusal(self.hosts(acme=15), 'acme', cap=20, enforced=False))
        self.assertEqual(self.refusal(self.hosts(acme=20), 'acme', cap=20, enforced=False), ('fleet', 20))


if __name__ == '__main__':
    unittest.main()
