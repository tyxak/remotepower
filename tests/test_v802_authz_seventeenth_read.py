#!/usr/bin/env python3
"""8.0.2 (the seventeenth read): the sixteenth batch of fixes, read by someone who had not written it (`tests/real_stack.py`; `alice` administers the tenant acme, `vic` is a viewer of acme, `bob`
administers the tenant globex, `admin` is the operator; web1 and db1 are the operator's, acme1 is acme's).

What came back (one High, five Medium, one Low):

  * a PIN for enrolling a machine was drawn first and stored under its hash without asking whether the digits were in use: a second PIN with the same digits took the place of the first, and the machine
    that enrolled with the PIN it had been shown joined the organisation of whoever minted the second one (a tenant's administrator mints about 180 a second, so one in a million became 1.6% for each
    PIN that lives 90 seconds), after which that administrator could queue a command on it;
  * a hand-over did not cut `ups_dependency`, so the new owner's UPS host could shut down the first owner's host;
  * the preview and the receipts of the automatic image updates carried the registry digest that the operator's credentials had fetched, to a tenant;
  * a key limited to one group could make hosts until the whole cap of the installation was used, and the tenants together could use the last fifth of it;
  * inbound webhook tokens, the manual blocks of Threat Intel and the web terminal's tickets had no limit in front of them, and the first two are read whole;
  * the playbooks of the operator, secret variables included, were read by every administrator of a tenant;
  * a registry on a private network that answers anyone was read as public, and the digest of its images told a tenant which of them the operator runs;
  * (read and left unconfirmed by the reader, driven here) a host of a tenant named like a host of the operator's was measured against the operator's SLA target for that name, and a tenant that named its
    hosts to sort first took the slots of every run of the automatic image updates.
"""
import importlib.util
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CGI = ROOT / 'server' / 'cgi-bin'
_MADE = [tempfile.mkdtemp(prefix='rp-authz17-')]        # the data folders that this module makes: removed in tearDownModule
os.environ.setdefault('RP_DATA_DIR', _MADE[0])
sys.path.insert(0, str(CGI))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import real_stack  # noqa: E402


def tearDownModule():
    for folder in _MADE:
        shutil.rmtree(folder, ignore_errors=True)


def _api():
    _MADE.append(tempfile.mkdtemp(prefix='rp-authz17-'))
    os.environ['RP_DATA_DIR'] = _MADE[-1]
    spec = importlib.util.spec_from_file_location('api_authz17', CGI / 'api.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_CACHE = {}


def _results(name, driver):
    if name not in _CACHE:
        _CACHE[name] = real_stack.run(driver, timeout=1500)['res']
    return _CACHE[name]


_PIN_DRIVER = r'''
res = {}
import secrets as _s
adm = session('admin', stepped_up=True)
SA = SESS['alice']
r = call('POST', '/api/enroll/pin', adm, {})
victim = (r[1] or {}).get('pin')
res['operator_mints'] = [r[0], bool(victim)]
# alice's first draw has the digits of the operator's PIN (one in a million for each of her mints: forced here), her second draw is another number
seq = iter([int(c) for c in victim] + [9, 9, 9, 9, 9, 9])
_real = _s.randbelow
_s.randbelow = lambda n: next(seq)
try:
    r = call('POST', '/api/enroll/pin', SA, {})
finally:
    _s.randbelow = _real
res['alice_mints'] = [r[0], (r[1] or {}).get('pin'), (r[1] or {}).get('pin') == victim]
pins = get('PINS_FILE')
res['live_pins'] = len(pins)
res['operators_entry'] = {k: v for k, v in (pins.get(api._hash_device_token(victim)) or {'missing': True}).items() if k != 'created'}
res['alices_entry'] = {k: v for k, v in (pins.get(api._hash_device_token('999999')) or {'missing': True}).items() if k != 'created'}
rr = call('POST', '/api/enroll/register', None, {'pin': victim, 'hostname': 'operator-new-server', 'name': 'operator-new-server', 'os': 'Debian 12', 'ip': '198.51.100.40', 'version': '8.0.2'}, ip='198.51.100.41')
did = (rr[1] or {}).get('device_id')
res['operators_machine_enrols'] = [rr[0], bool(did)]
res['the_machine_belongs_to'] = (get('DEVICES_FILE').get(did) or {}).get('tenant') or 'default (the operator)'
r = call('POST', '/api/exec', SA, {'device_ids': [did], 'cmd': 'id'}) if did else [None, None]
res['alice_exec_status'] = r[0]
res['queue_of_the_machine'] = get('CMDS_FILE').get(did) or []
# the limit of one organisation, counted among its own PINs
made, first = 0, None
for i in range(40):
    r = call('POST', '/api/enroll/pin', SA, {})
    if r[0] == 200:
        made += 1
    else:
        first = [r[0], (r[1] or {}).get('error')]
        break
res['alice_made_then_refused'] = [made, first]
res['operator_can_still_mint'] = call('POST', '/api/enroll/pin', adm, {})[0]
res['bob_can_still_mint'] = call('POST', '/api/enroll/pin', SESS['bob'], {})[0]
out['res'] = res
'''


class TestAnEnrolmentPinIsNeverTakenOverByAnotherOrganisation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('pin', _PIN_DRIVER)

    def test_a_second_pin_with_the_same_digits_is_drawn_again(self):
        self.assertEqual(self.r['operator_mints'], [200, True], 'control')
        status, pin, same = self.r['alice_mints']
        self.assertEqual(status, 200)
        self.assertFalse(same, 'the tenant\'s PIN had the digits of the operator\'s and was stored under them')
        self.assertEqual(pin, '999999', 'it is drawn again, so it is the next number in the sequence of this driver')
        self.assertEqual(self.r['live_pins'], 2, 'both PINs are live')

    def test_the_operators_pin_is_still_the_operators(self):
        self.assertNotIn('tenant', self.r['operators_entry'], 'the entry of the operator\'s PIN was overwritten by one of a tenant: %s' % self.r['operators_entry'])
        self.assertEqual(self.r['alices_entry'], {'tenant': 'acme'})

    def test_the_machine_that_enrols_with_it_joins_the_operator_and_no_tenant_can_command_it(self):
        self.assertEqual(self.r['operators_machine_enrols'], [201, True])
        self.assertEqual(self.r['the_machine_belongs_to'], 'default (the operator)')
        self.assertEqual(self.r['queue_of_the_machine'], [], 'a tenant\'s administrator queued a command on the operator\'s new host')

    def test_an_organisation_holds_a_few_pins_at_a_time_and_the_others_are_not_held_back(self):
        made, first = self.r['alice_made_then_refused']
        self.assertEqual(made, 19, 'twenty live PINs for acme, one of them made above')
        self.assertEqual(first, [429, 'too many enrolment PINs are waiting'])
        self.assertEqual((self.r['operator_can_still_mint'], self.r['bob_can_still_mint']), (200, 200), 'one tenant used up the PINs of the others')


_UPS_DRIVER = r'''

res = {}
adm = session('admin', stepped_up=True)
SA = SESS['alice']
cfg = get('CONFIG_FILE')
cfg['ups_auto_shutdown_enabled'] = True
put('CONFIG_FILE', cfg)
devs = get('DEVICES_FILE')
devs['acme1'].update({'last_seen': now, 'os': 'Debian 12'})
put('DEVICES_FILE', devs)
r = call('POST', '/api/devices/agentless', SA, {'name': 'acme-ups-host', 'ip': '203.0.113.9', 'group': 'prod', 'device_type': 'ups'})
ups1 = (r[1] or {}).get('id')
res['wired'] = call('PATCH', '/api/devices/acme1/ups-dependency', SA, {'source_device_id': ups1, 'ups_name': 'ups0'})[0]


def critical(source, name):
    """The agent of `source` reports a UPS at 2 % battery (the real ingest that a heartbeat runs); what is queued as a result."""
    put('CMDS_FILE', {})
    put('HARDWARE_FILE', {})
    api._LOAD_CACHE.clear()
    api._ingest_hardware(source, name, {'ups': [{'name': 'ups0', 'status': 'OB LB', 'battery_pct': 2, 'runtime_s': 5}]}, int(time.time()), dev=get('DEVICES_FILE')[source])
    api._LOAD_CACHE.clear()
    return {k: v for k, v in get('CMDS_FILE').items() if v}


res['same_organisation'] = critical(ups1, 'acme-ups-host')
# the operator hands the UPS host to globex
res['moved'] = call('POST', '/api/devices/%s' % ups1, adm, {'tenant': 'globex'})[0]
res['link_after_the_move'] = get('DEVICES_FILE')['acme1'].get('ups_dependency')
res['after_the_move'] = critical(ups1, 'acme-ups-host')
# a link that is in the store all the same (a restore, a row from before the move): it is not used either
devs = get('DEVICES_FILE')
devs['acme1']['ups_dependency'] = {'source_device_id': ups1, 'ups_name': 'ups0'}
put('DEVICES_FILE', devs)
res['stale_link'] = critical(ups1, 'acme-ups-host')
# the other direction: the operator moves the DEPENDENT to globex while its UPS host stays with acme
devs = get('DEVICES_FILE')
devs[ups1]['tenant'] = 'acme'
devs['acme1']['ups_dependency'] = {'source_device_id': ups1, 'ups_name': 'ups0'}
put('DEVICES_FILE', devs)
res['moved_dependent'] = call('POST', '/api/devices/acme1', adm, {'tenant': 'globex'})[0]
res['dependent_link_after_the_move'] = get('DEVICES_FILE')['acme1'].get('ups_dependency')
res['after_the_dependent_moved'] = critical(ups1, 'acme-ups-host')
# the operator's own UPS host stops the host that the operator wired, whatever the organisation of that host
devs = get('DEVICES_FILE')
devs['acme1']['ups_dependency'] = {'source_device_id': 'web1', 'ups_name': 'ups0'}
devs['acme1']['tenant'] = 'acme'
put('DEVICES_FILE', devs)
res['operators_ups'] = critical('web1', 'web-one')
out['res'] = res
'''


class TestAUpsLinkIsOneOrganisationsOwn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('ups', _UPS_DRIVER)

    def test_the_intended_use_still_works(self):
        self.assertEqual(self.r['wired'], 200)
        self.assertEqual(self.r['same_organisation'], {'acme1': ['shutdown']}, 'a host of acme wired to the UPS host of acme')

    def test_a_hand_over_cuts_the_link_and_the_new_owners_ups_does_not_stop_the_first_owners_host(self):
        self.assertEqual(self.r['moved'], 200)
        self.assertIsNone(self.r['link_after_the_move'], 'the link to a UPS host of another organisation stayed in the record')
        self.assertEqual(self.r['after_the_move'], {}, 'the UPS report of the new owner queued a shutdown on a host of the first owner')

    def test_a_link_that_is_in_the_store_all_the_same_is_not_used(self):
        self.assertEqual(self.r['stale_link'], {}, 'the point of use does not ask which organisation each host belongs to')

    def test_moving_the_dependent_cuts_the_link_as_well(self):
        self.assertEqual(self.r['moved_dependent'], 200)
        self.assertIsNone(self.r['dependent_link_after_the_move'])
        self.assertEqual(self.r['after_the_dependent_moved'], {})

    def test_the_operators_ups_stops_the_host_that_the_operator_wired(self):
        self.assertEqual(self.r['operators_ups'], {'acme1': ['shutdown']}, 'the operator\'s organisation is the one that reaches across')


_AUTOUPDATE_DRIVER = r'''

res = {}
SA, SV = SESS['alice'], SESS['vic']
adm = session('admin', stepped_up=True)
devs = get('DEVICES_FILE')
for k in ('web1', 'acme1'):
    devs[k].update({'last_seen': now, 'os': 'Debian 12', 'poll_interval': 3600})
put('DEVICES_FILE', devs)
PRIVATE, PUBLIC = 'ghcr.io/operator-org/private-app', 'ghcr.io/public-org/tool'
LOCAL_A, LOCAL_D = 'sha256:' + 'a' * 64, 'sha256:' + 'd' * 64
SECRET, PUBLIC_DIGEST = 'sha256:' + 'b' * 64, 'sha256:' + 'c' * 64


def fake_remote_digest(registry, repository, tag, creds=None, timeout=4.0, opener=None, url_guard=None):
    if repository == 'operator-org/private-app':
        return SECRET if creds else ''
    if repository == 'public-org/tool':
        return PUBLIC_DIGEST
    return ''


api.image_registry_mod.remote_digest = fake_remote_digest
api._url_targets_local_or_meta = lambda *a, **k: False
api._url_resolves_private = lambda *a, **k: False
cfg = get('CONFIG_FILE')
cfg.update({'registry_credentials': {'ghcr.io': {'username': 'operator', 'password': 'ghp_operator_secret'}}, 'image_updates_enabled': True})
put('CONFIG_FILE', cfg)


def box(name, image, tag, digest, d):
    return {'name': name, 'image': image, 'tag': tag, 'repo_digest': digest, 'status': 'running', 'state': 'running', 'compose_dir': d}


put('CONTAINERS_FILE', {
    'acme1': {'ts': now, 'items': [box('p-v1', PRIVATE, 'v1', LOCAL_A, '/srv/p'), box('pub', PUBLIC, 'v1', LOCAL_A, '/srv/pub')]},
    'web1': {'ts': now, 'items': [box('op-p-v1', PRIVATE, 'v1', LOCAL_D, '/opt/op')]},
})
put('IMAGE_UPDATES_FILE', {})
res['policy'] = call('POST', '/api/image-updates/auto', adm, {'mode': 'shadow', 'include': ['ghcr.io/public-org/*', 'ghcr.io/operator-org/*'], 'max_hosts_per_run': 5})[0]      # room for both projects of the tenant's host: the receipt of the public one is the control
fleet = api._collect_fleet_images()
api._scan_images(list(fleet.keys()), fleet, api.load(api.CONFIG_FILE), force=True)
st = get('IMAGE_UPDATES_FILE')
st.pop('autoupdate', None)
put('IMAGE_UPDATES_FILE', st)
api._LOAD_CACHE.clear()
api.run_image_autoupdate_if_due()
api._LOAD_CACHE.clear()


def page(tok):
    r = call('GET', '/api/image-updates/auto', tok)
    b = r[1] if isinstance(r[1], dict) else {}
    return {'status': r[0], 'text': json.dumps([b.get('preview'), b.get('receipts')]), 'receipts': len(b.get('receipts') or []), 'preview': len(b.get('preview') or [])}


res['alice'], res['vic'], res['operator'] = page(SA), page(SV), page(adm)
res['secret'], res['public_digest'] = SECRET, PUBLIC_DIGEST
out['res'] = res
'''


class TestTheAutomaticUpdatePageHidesWhatTheContainerListHides(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('autoupdate', _AUTOUPDATE_DRIVER)

    def test_a_tenant_does_not_read_the_digest_that_the_operators_credentials_fetched(self):
        self.assertEqual(self.r['policy'], 200, 'control: the operator\'s policy is saved')
        for who in ('alice', 'vic'):
            page = self.r[who]
            self.assertEqual(page['status'], 200)
            self.assertNotIn(self.r['secret'], page['text'], '%s read the digest of a private image of the operator\'s in the receipts or the preview' % who)

    def test_a_tenant_still_reads_the_digest_of_a_public_image_and_has_its_receipts(self):
        for who in ('alice', 'vic'):
            self.assertGreaterEqual(self.r[who]['receipts'], 1, 'control: the page of the tenant has the receipts of its own host')
            self.assertIn(self.r['public_digest'], self.r[who]['text'], '%s: control, the digest of an image that anyone can read' % who)

    def test_the_operator_reads_both(self):
        text = self.r['operator']['text']
        self.assertIn(self.r['secret'], text)
        self.assertIn(self.r['public_digest'], text)


_LIMKEY_DRIVER = r'''
res = {}

adm = session('admin', stepped_up=True)
SA, SB = SESS['alice'], SESS['bob']


def make(tok, tag, i, group='prod'):
    r = call('POST', '/api/devices/agentless', tok, {'name': 'h-%s-%d' % (tag, i), 'ip': '8.8.%d.%d' % (i // 250, i % 250 + 1), 'group': group, 'device_type': 'nas', 'manual_status': True})
    return r[0], ((r[1] or {}).get('error') if isinstance(r[1], dict) else None)


def fill(tok, tag, upto=40):
    made, refused = 0, None
    for i in range(upto):
        st, err = make(tok, tag, i)
        if st == 200:
            made += 1
        else:
            refused = [st, err]
            break
    return made, refused

add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})       # the operator's key, limited to the group prod
cfg = get('CONFIG_FILE')
cfg['max_devices'] = 24
put('CONFIG_FILE', cfg)
res['hosts_of_the_group_before'] = sum(1 for d in get('DEVICES_FILE').values() if d.get('group') == 'prod')
res['lim_made_then_refused'] = fill('LIM', 'lim')
res['hosts_in_the_store'] = len(get('DEVICES_FILE'))
res['bob_can_make_one'] = make(SB, 'bob', 0)[0]
res['alice_can_make_one'] = make(SA, 'alice', 0)[0]
res['the_operator_can_make_one'] = make(adm, 'op', 0)[0]
res['the_operator_makes_a_host_in_another_group'] = make(adm, 'op', 1, group='dev')[0]
out['res'] = res
'''
_JOINT_DRIVER = r'''
res = {}

adm = session('admin', stepped_up=True)
SA, SB = SESS['alice'], SESS['bob']


def make(tok, tag, i, group='prod'):
    r = call('POST', '/api/devices/agentless', tok, {'name': 'h-%s-%d' % (tag, i), 'ip': '8.8.%d.%d' % (i // 250, i % 250 + 1), 'group': group, 'device_type': 'nas', 'manual_status': True})
    return r[0], ((r[1] or {}).get('error') if isinstance(r[1], dict) else None)


def fill(tok, tag, upto=40):
    made, refused = 0, None
    for i in range(upto):
        st, err = make(tok, tag, i)
        if st == 200:
            made += 1
        else:
            refused = [st, err]
            break
    return made, refused

cfg = get('CONFIG_FILE')
cfg['max_devices'] = 20
put('CONFIG_FILE', cfg)
res['alice'] = fill(SA, 'alice')
res['bob'] = fill(SB, 'bob')
res['hosts_after_the_tenants'] = len(get('DEVICES_FILE'))
res['tenant_hosts'] = sum(1 for d in get('DEVICES_FILE').values() if d.get('tenant'))
res['the_operator_then'] = fill(adm, 'op')
res['hosts_at_the_end'] = len(get('DEVICES_FILE'))
out['res'] = res
'''


class TestAKeyThatAScopeLimitsHoldsAFifthOfTheCapAtMost(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('limkey', _LIMKEY_DRIVER)

    def test_the_key_stops_at_its_share_inside_its_scope(self):
        made, refused = self.r['lim_made_then_refused']
        self.assertEqual(self.r['hosts_of_the_group_before'], 2, 'control: web1 and acme1 are in the group prod already')
        self.assertEqual(made, 8, 'ten hosts in the group of the key is its share of a cap of 24 (a fifth is 4, and nobody is held to fewer than 10)')
        self.assertEqual(refused, [403, 'host limit reached'])
        self.assertLess(self.r['hosts_in_the_store'], 24, 'the key used the whole cap of the installation')

    def test_the_operator_and_the_tenants_still_have_room(self):
        for who in ('bob_can_make_one', 'alice_can_make_one', 'the_operator_can_make_one', 'the_operator_makes_a_host_in_another_group'):
            self.assertEqual(self.r[who], 200, '%s: a limited key left no room for this' % who)


class TestTheTenantsTogetherLeaveTheLastFifthOfTheCap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('joint', _JOINT_DRIVER)

    def test_two_tenants_that_each_fill_their_share_stop_where_the_reserve_begins(self):
        self.assertEqual(self.r['alice'], [9, [403, 'host limit of your organisation reached']])
        made, refused = self.r['bob']
        self.assertEqual(made, 6, 'sixteen hosts of tenants is the cap of 20 less its last fifth')
        self.assertEqual(refused, [403, 'host limit reached'])
        self.assertEqual((self.r['tenant_hosts'], self.r['hosts_after_the_tenants']), (16, 18))

    def test_the_operator_keeps_the_last_fifth(self):
        made, refused = self.r['the_operator_then']
        self.assertEqual(made, 2, 'the tenants used what the operator was to keep')
        self.assertEqual(refused, [403, 'host limit reached'])
        self.assertEqual(self.r['hosts_at_the_end'], 20)


_LIMITS_DRIVER = r'''

res = {}
SA, SB = SESS['alice'], SESS['bob']
adm = session('admin', stepped_up=True)
devs = get('DEVICES_FILE')
for k in ('web1', 'acme1'):
    devs[k].update({'last_seen': now, 'os': 'Debian 12', 'version': '8.0.2'})
put('DEVICES_FILE', devs)


def fill(make, upto):
    made, refused = 0, None
    for i in range(upto):
        r = make(i)
        if r[0] in (200, 201):
            made += 1
        else:
            refused = [r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None]
            break
    return made, refused


# 1. inbound webhook tokens, for each organisation
res['alice_tokens'] = fill(lambda i: call('POST', '/api/inbound-webhooks', SA, {'label': 't%d' % i, 'scope_device_id': 'acme1', 'kind': 'alert'}), 260)
res['operator_token_after'] = call('POST', '/api/inbound-webhooks', adm, {'label': 'op-alerts', 'scope_device_id': 'web1', 'kind': 'alert'})[0]
res['tokens_in_the_store'] = len(get('INBOUND_WEBHOOKS_FILE').get('tokens') or [])
res['alice_sees_only_hers'] = len((call('GET', '/api/inbound-webhooks', SA)[1] or {}).get('tokens') or [])

# 2. blocks that a person makes by hand, for one host and for one organisation
api.ip_intel_handlers_mod.MAX_MANUAL_BLOCKS_PER_HOST = 12          # the limit of the product is 200: a few of them make the same point
api.ip_intel_handlers_mod.MAX_MANUAL_BLOCKS_PER_ORG = 15


def block(who, dev, i):
    put('CMDS_FILE', {})
    return call('POST', '/api/ip-intel/block', who, {'device_id': dev, 'ip': '45.%d.%d.%d' % (10 + i // 60000, i // 250 % 240, i % 250 + 1), 'hours': 24})


res['alice_blocks'] = fill(lambda i: block(SA, 'acme1', i), 40)
res['the_same_address_again'] = block(SA, 'acme1', 0)[0]
res['the_operator_can_still_block'] = block(adm, 'web1', 100)[0]
res['rows_for_acme1'] = len((get('IPINTEL_FILE').get('blocks') or {}).get('acme1') or {})
# the automatic blocks have a limit of their own and do not count: a ledger full of them does not stop a person
st = get('IPINTEL_FILE')
st.setdefault('blocks', {}).setdefault('db1', {}).update({'9.9.%d.%d' % (i // 250, i % 250 + 1): {'at': now, 'until': now + 3600, 'by': 'threat-intel', 'kind': 'auto'} for i in range(300)})
put('IPINTEL_FILE', st)
res['after_300_automatic_blocks_on_another_host'] = block(adm, 'web1', 101)[0]
out['res'] = res
'''


class TestTwoMoreStoresHaveALimitInFrontOfThem(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('limits', _LIMITS_DRIVER)

    def test_the_inbound_tokens_of_an_organisation_are_limited_and_the_others_are_not_held_back(self):
        made, refused = self.r['alice_tokens']
        self.assertEqual(made, 200, 'a tenant made 5,900 of them, and every intake request reads them all')
        self.assertEqual(refused, [400, 'inbound token limit reached'])
        self.assertEqual(self.r['operator_token_after'], 200, 'one tenant used up the limit of the operator')
        self.assertEqual(self.r['alice_sees_only_hers'], 200)

    def test_the_blocks_that_a_person_makes_by_hand_are_limited_for_a_host_and_for_an_organisation(self):
        made, refused = self.r['alice_blocks']
        self.assertEqual(made, 12, 'the limit of one host (set to 12 for this test: the organisation\'s is 15)')
        self.assertEqual(refused, [400, 'block limit reached'])
        self.assertEqual(self.r['rows_for_acme1'], 12, 'a refused block left a row in the ledger')

    def test_blocking_an_address_that_is_blocked_already_adds_nothing(self):
        self.assertEqual(self.r['the_same_address_again'], 200)

    def test_the_operator_and_the_automatic_blocks_are_not_held_back(self):
        self.assertEqual(self.r['the_operator_can_still_block'], 200)
        self.assertEqual(self.r['after_300_automatic_blocks_on_another_host'], 200, 'the automatic blocks of a host were counted among the blocks that people make')


_PRIVATE_REGISTRY_DRIVER = r'''

res = {}
SA = SESS['alice']
adm = session('admin', stepped_up=True)
devs = get('DEVICES_FILE')
for k in ('web1', 'acme1'):
    devs[k].update({'last_seen': now, 'os': 'Debian 12', 'poll_interval': 3600})
put('DEVICES_FILE', devs)
REG = '10.9.8.7:5000'
LOCAL_A, LOCAL_D = 'sha256:' + 'a' * 64, 'sha256:' + 'd' * 64


def fake_remote_digest(registry, repository, tag, creds=None, timeout=4.0, opener=None, url_guard=None):
    return ('sha256:' + 'e' * 64) if repository == 'team/billing-api' else ''     # a registry on the operator's network that answers anyone who can reach it


api.image_registry_mod.remote_digest = fake_remote_digest
api._url_targets_local_or_meta = lambda *a, **k: False
api._url_resolves_private = lambda parsed: str(getattr(parsed, 'hostname', '') or '').startswith('10.')


def box(name, image, tag, digest):
    return {'name': name, 'image': image, 'tag': tag, 'repo_digest': digest, 'status': 'running', 'state': 'running'}


put('CONTAINERS_FILE', {
    # the operator's host runs billing-api; the tenant's agent writes the image text of a guess and of the same image
    'acme1': {'ts': now, 'items': [box('guess-runs', REG + '/team/billing-api', 'v1', LOCAL_A), box('guess-not', REG + '/team/never-deployed', 'v1', LOCAL_A)]},
    'web1': {'ts': now, 'items': [box('op-billing', REG + '/team/billing-api', 'v1', LOCAL_D)]},
})
put('IMAGE_UPDATES_FILE', {})
cfg = get('CONFIG_FILE')
cfg['image_updates_enabled'] = True
put('CONFIG_FILE', cfg)
fleet = api._collect_fleet_images()
api._scan_images(list(fleet.keys()), fleet, api.load(api.CONFIG_FILE), force=True)
api._LOAD_CACHE.clear()
r = call('GET', '/api/devices/acme1/containers', SA)
res['tenant_container_list'] = {c['name']: c.get('update_available') for c in ((r[1] or {}).get('items') or [])}
r = call('GET', '/api/devices/web1/containers', adm)
res['operator_container_list'] = {c['name']: c.get('update_available') for c in ((r[1] or {}).get('items') or [])}
res['cache_rows'] = {k: {'authed': v.get('authed'), 'has_digest': bool(v.get('registry_digest'))} for k, v in (get('IMAGE_UPDATES_FILE').get('images') or {}).items()}
out['res'] = res
'''


class TestARegistryOnAPrivateNetworkIsTheOperatorsToRead(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('private_registry', _PRIVATE_REGISTRY_DRIVER)

    def test_a_tenant_cannot_tell_which_images_of_a_private_registry_the_operator_runs(self):
        seen = self.r['tenant_container_list']
        self.assertEqual(seen, {'guess-runs': False, 'guess-not': False}, 'an image that the operator runs, on a registry that only the server can reach, read "update available": %s' % seen)

    def test_the_operator_reads_it(self):
        self.assertTrue(self.r['operator_container_list']['op-billing'])
        self.assertTrue(self.r['cache_rows']['10.9.8.7:5000/team/billing-api:v1']['authed'], 'a digest from a private address is marked as the operator\'s')


_ORDER_DRIVER = r'''

res = {}
adm = session('admin', stepped_up=True)
devs = get('DEVICES_FILE')
devs['web1'].update({'name': 'zzz-operator', 'last_seen': now, 'os': 'Debian 12', 'poll_interval': 3600})
devs['acme1'].update({'name': 'aaa-tenant', 'last_seen': now, 'os': 'Debian 12', 'poll_interval': 3600})
put('DEVICES_FILE', devs)
PUBLIC = 'ghcr.io/public-org/tool'
api.image_registry_mod.remote_digest = lambda registry, repository, tag, creds=None, timeout=4.0, opener=None, url_guard=None: 'sha256:' + 'c' * 64
api._url_targets_local_or_meta = lambda *a, **k: False
api._url_resolves_private = lambda *a, **k: False
cfg = get('CONFIG_FILE')
cfg['image_updates_enabled'] = True
put('CONFIG_FILE', cfg)


def box(name, tag, digest, d):
    return {'name': name, 'image': PUBLIC, 'tag': tag, 'repo_digest': digest, 'status': 'running', 'state': 'running', 'compose_dir': d}


put('CONTAINERS_FILE', {'acme1': {'ts': now, 'items': [box('t', 'v1', 'sha256:' + 'a' * 64, '/srv/t')]},
                        'web1': {'ts': now, 'items': [box('o', 'v1', 'sha256:' + 'd' * 64, '/opt/o')]}})
put('IMAGE_UPDATES_FILE', {})
r = call('POST', '/api/image-updates/auto', adm, {'mode': 'shadow', 'include': ['ghcr.io/public-org/*'], 'max_hosts_per_run': 1})
res['policy'] = [r[0], (r[1] or {}).get('error')]
fleet = api._collect_fleet_images()
api._scan_images(list(fleet.keys()), fleet, api.load(api.CONFIG_FILE), force=True)
st = get('IMAGE_UPDATES_FILE')
st.pop('autoupdate', None)
put('IMAGE_UPDATES_FILE', st)
api._LOAD_CACHE.clear()
api.run_image_autoupdate_if_due()
api._LOAD_CACHE.clear()
rec = (get('IMAGE_UPDATES_FILE').get('autoupdate') or {}).get('receipts') or []
res['receipts'] = [[x.get('device_name'), x.get('state')] for x in rec]
out['res'] = res
'''


class TestTheOperatorsHostsComeFirstInTheAutomaticUpdates(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('order', _ORDER_DRIVER)

    def test_a_tenant_that_names_its_hosts_to_sort_first_does_not_take_the_slot_of_the_run(self):
        self.assertEqual(self.r['policy'][0], 200, 'control')
        self.assertEqual(self.r['receipts'], [['zzz-operator', 'shadow']], 'one host a run: the host of the tenant (named aaa-tenant) was the one that was chosen: %s' % self.r['receipts'])


class TestAnSlaTargetThatIsKeyedByANameIsTheOperatorsHostsOnly(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = _api()

    def resolve(self, dev, dev_id, enforced=True, targets=None):
        api = self.api
        saved = api._tenancy_enforced
        api._tenancy_enforced = lambda: enforced
        try:
            return api._resolve_sla_target(targets or {'devices': {'db-prod': 99.99, 'ten1': 90.0}, 'tags': {'gold': 99.5}, 'groups': {'prod': 99.0}, 'default': 95.0}, dev_id, dev)
        finally:
            api._tenancy_enforced = saved

    def test_a_host_of_a_tenant_named_like_the_operators_does_not_get_its_target(self):
        self.assertEqual(self.resolve({'name': 'db-prod', 'tenant': 'acme'}, 'x'), 95.0, 'the target of the operator\'s host of that name was shown to the tenant')

    def test_the_operators_host_of_that_name_does(self):
        self.assertEqual(self.resolve({'name': 'db-prod'}, 'y'), 99.99)

    def test_a_tenants_host_is_still_matched_by_its_id_its_tags_and_its_group(self):
        self.assertEqual(self.resolve({'name': 'anything', 'tenant': 'acme'}, 'ten1'), 90.0, 'by id')
        self.assertEqual(self.resolve({'name': 'a', 'tenant': 'acme', 'tags': ['gold']}, 'z'), 99.5, 'by a tag')
        self.assertEqual(self.resolve({'name': 'b', 'tenant': 'acme', 'group': 'prod'}, 'z'), 99.0, 'by a group')

    def test_with_no_tenancy_a_name_is_matched_as_it_was(self):
        self.assertEqual(self.resolve({'name': 'db-prod', 'tenant': 'acme'}, 'x', enforced=False), 99.99)


class TestThePinIsDrawnUntilItIsFree(unittest.TestCase):
    """The primitive, on its own: a store in which every PIN but one is taken."""

    @classmethod
    def setUpClass(cls):
        cls.api = _api()

    def test_a_pin_stored_under_its_digits_by_an_older_release_is_not_drawn_either(self):
        api = self.api
        api.save(api.PINS_FILE, {'123456': {'created': 2_000_000_000}})
        api._LOAD_CACHE.clear()
        digits = iter([1, 2, 3, 4, 5, 6, 6, 5, 4, 3, 2, 1])
        saved = api.secrets.randbelow
        api.secrets.randbelow = lambda n: next(digits)
        try:
            with self.assertRaises(api.HTTPError) as caught:
                self.mint_as_operator()
        finally:
            api.secrets.randbelow = saved
        self.assertEqual(caught.exception.status, 200, 'it answers with the PIN that it drew the second time')
        self.assertEqual(caught.exception.body.get('pin'), '654321')

    def mint_as_operator(self):
        api = self.api
        api.require_admin_auth = lambda: 'admin'
        api._enrol_tenant = lambda: ''
        api._refuse_instance_wide_for_limited_caller = lambda: None
        api.method = lambda: 'POST'
        api.handle_enroll_pin()


if __name__ == '__main__':
    unittest.main()
