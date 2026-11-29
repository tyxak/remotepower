#!/usr/bin/env python3
"""8.0.2 (the nineteenth read): the eighteenth batch of fixes, read by someone who had not written it (`tests/real_stack.py`; `alice` administers the tenant acme, `vic` is a viewer of the operator,
`admin` is the operator; web1 and db1 are the operator's, acme1 is acme's; `LIM` is a key of the operator limited to the group prod).

What came back (four Medium, and a Low beside them):

  * the ledger of parked changes (the four-eyes approvals) was cut to the newest 200 rows of every organisation together, pending ones included: a tenant's administrator that parked 230 changes on its
    own host pushed the operator's pending request out of the ledger, and a second administrator's approve answered 404;
  * the share of a key limited to part of the fleet counted the rows of every organisation that carried an equal stamp, so a tenant's key limited to a group called prod and the operator's key limited to
    prod refused each other;
  * nine more pools that such a key reaches had no share (API keys, backup jobs, the two kinds of schedule, tasks, alert mutes, tickets, smart groups, device profiles), and so had the saved query
    templates that a viewer can fill: the key (or the viewer) filled the pool and an administrator of the operator was refused;
  * the ignores of a container were bounded by what a host reports at one moment (100), and the list of containers is overwritten by every heartbeat, so a host that reports other names each time left
    one row for every name ever ignored (1,000 rows after ten rounds; 100,000 rows cost half a second on every read);
  * (Low) a policy that found no room for its rollout skipped the run without a word, and a draft was one of the rollouts that could be removed to make room.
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
_MADE = [tempfile.mkdtemp(prefix='rp-authz19-')]        # the data folders that this module makes: removed in tearDownModule
os.environ.setdefault('RP_DATA_DIR', _MADE[0])
sys.path.insert(0, str(CGI))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import real_stack  # noqa: E402


def tearDownModule():
    for folder in _MADE:
        shutil.rmtree(folder, ignore_errors=True)


def _api():
    _MADE.append(tempfile.mkdtemp(prefix='rp-authz19-'))
    os.environ['RP_DATA_DIR'] = _MADE[-1]
    spec = importlib.util.spec_from_file_location('api_authz19', CGI / 'api.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_CACHE = {}


def _results(name, driver):
    if name not in _CACHE:
        _CACHE[name] = real_stack.run(driver, timeout=1500)['res']
    return _CACHE[name]


# ── the ledger of parked changes ────────────────────────────────────────────────────────────────────────────────────────────
_LEDGER_DRIVER = r'''
res = {}
adm = session('admin', stepped_up=True)
SA = SESS['alice']
cfg = get('CONFIG_FILE')
cfg['change_approval_enabled'] = True
put('CONFIG_FILE', cfg)
devs = get('DEVICES_FILE')
for k in ('web1', 'db1', 'acme1'):
    devs[k].update({'last_seen': now, 'os': 'Debian 12', 'version': '8.0.2', 'last_ip': '198.51.100.9'})
put('DEVICES_FILE', devs)
put('CONFIRMATIONS_FILE', {'confirmations': []})
r = call('POST', '/api/reboot', adm, {'device_id': 'web1', 'reason': 'kernel update'})
cid = (r[1] or {}).get('confirmation_id')
res['operator_parks'] = [r[0], bool(cid)]
codes = {}
for i in range(230):
    r = call('POST', '/api/reboot', SA, {'device_id': 'acme1', 'reason': 'x%d' % i})
    codes[r[0]] = codes.get(r[0], 0) + 1
res['alice_230'] = codes
rows = get('CONFIRMATIONS_FILE').get('confirmations') or []
mine = [c for c in rows if c.get('device_id') == 'acme1']
res['ledger'] = {'rows': len(rows), 'alices': len(mine), 'alices_pending': sum(1 for c in mine if c.get('status') == 'pending'),
                 'alices_newest_is_there': any(c.get('reason') == 'x229' for c in mine), 'alices_oldest_is_gone': not any(c.get('reason') == 'x0' for c in mine)}
op = [c for c in rows if c.get('id') == cid]
res['operators_row'] = [bool(op), (op[0].get('status') if op else None)]
r = call('GET', '/api/confirmations', adm)
res['operator_list_has_it'] = any(c.get('id') == cid for c in ((r[1] or {}).get('confirmations') or []))
add_user('admin2', 'admin')
adm2 = session('admin2', stepped_up=True)
r = call('POST', '/api/confirmations/%s/approve' % cid, adm2, {})
res['second_admin_approves'] = [r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None]
out['res'] = res
'''


class TestAPendingRequestOfAnotherOrganisationIsNeverPushedOut(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('ledger', _LEDGER_DRIVER)

    def test_the_control_every_change_was_parked(self):
        self.assertEqual(self.r['operator_parks'], [202, True])
        self.assertEqual(self.r['alice_230'], {'202': 230})

    def test_the_operators_pending_request_is_still_in_the_ledger_and_in_its_list(self):
        self.assertEqual(self.r['operators_row'], [True, 'pending'], 'the request of the operator was pushed out of the ledger by a tenant that parked 230 of its own')
        self.assertTrue(self.r['operator_list_has_it'])

    def test_a_second_administrator_can_still_approve_it(self):
        status, err = self.r['second_admin_approves']
        self.assertNotEqual(status, 404, 'confirmation not found: %s' % err)
        self.assertEqual(status, 200, err)

    def test_the_tenants_own_ledger_is_cut_to_its_own_cap_and_what_goes_is_its_oldest(self):
        ledger = self.r['ledger']
        self.assertLessEqual(ledger['alices'], 201, 'the cap is applied before a row is added, so the ledger rests at the cap and one')
        self.assertEqual(ledger['rows'], ledger['alices'] + 1, 'the operator\'s one row and the tenant\'s')
        self.assertTrue(ledger['alices_newest_is_there'])
        self.assertTrue(ledger['alices_oldest_is_gone'], 'the cap is the tenant\'s own, so its oldest requests are the ones that make room')


class TestThePruneOfTheLedger(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = _api()

    def setUp(self):
        a = self.api
        a.save(a.CONFIG_FILE, {'tenancy_enforced': True})
        a.save(a.DEVICES_FILE, {'web1': {'name': 'web1'}, 'acme1': {'name': 'acme1', 'tenant': 'acme'}, 'glob1': {'name': 'glob1', 'tenant': 'globex'}})
        a._LOAD_CACHE.clear()
        self.now = int(a.time.time())

    def _row(self, i, host, status):
        return {'id': 'cf_%s_%03d' % (host, i), 'device_id': host, 'status': status, 'requested_at': self.now, 'action': 'reboot', 'requested_by': 'x'}

    def test_the_oldest_rows_that_nobody_waits_on_go_first_and_pending_ones_stay(self):
        a = self.api
        rows = [self._row(0, 'web1', 'pending')] + [self._row(i, 'acme1', 'expired') for i in range(150)] + [self._row(i + 150, 'acme1', 'pending') for i in range(100)]
        store = {'confirmations': rows}
        expired = a._prune_confirmations(store)
        kept = store['confirmations']
        self.assertEqual([c['id'] for c in kept if c['device_id'] == 'web1'], ['cf_web1_000'], 'the operator\'s row stays')
        mine = [c for c in kept if c['device_id'] == 'acme1']
        self.assertEqual(len(mine), 200)
        self.assertEqual(sum(1 for c in mine if c['status'] == 'pending'), 100, 'every pending row of the tenant is kept while there are rows that nobody waits on')
        self.assertEqual(expired, [], 'nothing waiting was given up')

    def test_when_every_row_waits_the_oldest_of_the_organisations_own_are_expired_and_told(self):
        a = self.api
        rows = [self._row(0, 'web1', 'pending')] + [self._row(i, 'acme1', 'pending') for i in range(230)]
        store = {'confirmations': rows}
        expired = a._prune_confirmations(store)
        kept = store['confirmations']
        self.assertEqual(sum(1 for c in kept if c['device_id'] == 'web1'), 1)
        mine = [c for c in kept if c['device_id'] == 'acme1']
        self.assertEqual(len(mine), 200)
        self.assertEqual([p['confirmation_id'] for p in expired], ['cf_acme1_%03d' % i for i in range(30)], 'the thirty oldest of the tenant\'s, in order, are told as expired')
        self.assertTrue(all(p['device_id'] == 'acme1' for p in expired))

    def test_each_organisation_has_a_cap_of_its_own(self):
        a = self.api
        rows = [self._row(i, 'acme1', 'pending') for i in range(200)] + [self._row(i, 'glob1', 'pending') for i in range(200)] + [self._row(i, 'web1', 'pending') for i in range(150)]
        store = {'confirmations': rows}
        expired = a._prune_confirmations(store)
        self.assertEqual(len(store['confirmations']), 550, 'three organisations, none over its own 200')
        self.assertEqual(expired, [])

    def test_without_tenants_it_is_one_ledger_of_200_as_before(self):
        a = self.api
        a.save(a.CONFIG_FILE, {'tenancy_enforced': False})
        a._LOAD_CACHE.clear()
        rows = [self._row(i, 'web1', 'approved') for i in range(230)]
        store = {'confirmations': rows}
        a._prune_confirmations(store)
        self.assertEqual([c['id'] for c in store['confirmations']][0], 'cf_web1_030')
        self.assertEqual(len(store['confirmations']), 200)


# ── the share of a key limited to part of the fleet, inside one organisation ────────────────────────────────────────────────
_CROSS_DRIVER = r'''
import json
res = {}
adm = session('admin', stepped_up=True)
SAs = session('alice', stepped_up=True)
add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})            # the operator's key, limited to prod
devs = get('DEVICES_FILE')
for k in ('web1', 'db1', 'acme1'):
    devs[k].update({'last_seen': now, 'os': 'Debian 12', 'version': '8.0.2'})
put('DEVICES_FILE', devs)
r = call('POST', '/api/apikeys', SAs, {'name': 'acme-lim', 'role': 'admin', 'user': 'svc', 'scope': {'type': 'groups', 'values': ['prod']}})
res['alice_makes_a_limited_key'] = [r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None]
ALK = (r[1] or {}).get('key')
keys = get('APIKEYS_FILE')
res['stamps_of_the_two_keys_are_equal'] = len({json.dumps(v.get('scope'), sort_keys=True) for v in keys.values() if v.get('name') in ('LIM', 'acme-lim')}) == 1
api.MAX_INBOUND_TOKENS_PER_ORG = 20      # a key holds a fifth of 20, and never fewer than 10
api.MAX_SCRIPTS = 20
api.MAX_SCHEDULE_JOBS = 20


def fill(tok, make, n=30):
    made, refusal = 0, None
    for i in range(n):
        r = make(tok, i)
        if r[0] in (200, 201):
            made += 1
        else:
            refusal = [r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None]
            break
    return {'made': made, 'refusal': refusal}


def tokens(tok, host, tag):
    return fill(tok, lambda t, i: call('POST', '/api/inbound-webhooks', t, {'label': '%s%d' % (tag, i), 'scope_device_id': host, 'kind': 'alert'}), 12)


def jobs(tok, host):
    return fill(tok, lambda t, i: call('POST', '/api/schedule', t, {'device_id': host, 'command': 'reboot', 'cron': '0 3 * * *'}), 12)


def scripts(tok, tag):
    return fill(tok, lambda t, i: call('POST', '/api/scripts', t, {'name': '%s-script-%d' % (tag, i), 'body': 'echo hi\n'}), 12)


# the tenant's key fills ITS share (ten), and the operator's key, whose scope is the same text, still has all of its own
res['tokens_tenant_key'] = tokens(ALK, 'acme1', 'al')
res['tokens_operator_key_after'] = tokens('LIM', 'web1', 'op')
put('SCHEDULE_FILE', {'jobs': []})
res['jobs_tenant_key'] = jobs(ALK, 'acme1')
res['jobs_operator_key_after'] = jobs('LIM', 'web1')
put('SCRIPTS_FILE', {'scripts': []})
res['scripts_tenant_key'] = scripts(ALK, 'al')
res['scripts_operator_key_after'] = scripts('LIM', 'op')
# and the other way round: the operator's key first, then the tenant's
put('INBOUND_WEBHOOKS_FILE', {'tokens': []})
res['tokens_operator_key_first'] = tokens('LIM', 'web1', 'op2')
res['tokens_tenant_key_after'] = tokens(ALK, 'acme1', 'al2')
out['res'] = res
'''


class TestTheShareOfAKeyIsCountedInsideItsOwnOrganisation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('cross', _CROSS_DRIVER)

    def test_the_control_a_tenants_administrator_made_a_key_with_the_same_scope_as_the_operators(self):
        self.assertEqual(self.r['alice_makes_a_limited_key'], [201, None])
        self.assertTrue(self.r['stamps_of_the_two_keys_are_equal'])

    def test_each_key_holds_ten_in_its_own_organisation_and_the_other_key_is_not_refused(self):
        for tenant_key, operator_key in (('tokens_tenant_key', 'tokens_operator_key_after'), ('jobs_tenant_key', 'jobs_operator_key_after'), ('scripts_tenant_key', 'scripts_operator_key_after')):
            self.assertEqual(self.r[tenant_key]['made'], 10, (tenant_key, self.r[tenant_key]))
            self.assertEqual(self.r[operator_key]['made'], 10, 'the operator\'s key counted the rows of the tenant\'s key and was refused: %s' % (self.r[operator_key],))

    def test_the_other_way_round_the_tenants_key_is_not_refused_by_the_operators_rows(self):
        self.assertEqual(self.r['tokens_operator_key_first']['made'], 10)
        self.assertEqual(self.r['tokens_tenant_key_after']['made'], 10, 'the tenant\'s key counted the operator\'s rows: %s' % (self.r['tokens_tenant_key_after'],))


class TestTheShareHelper(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = _api()

    def setUp(self):
        a = self.api
        a.save(a.CONFIG_FILE, {'tenancy_enforced': True})
        a.save(a.DEVICES_FILE, {'web1': {'name': 'web1', 'group': 'prod'}, 'db1': {'name': 'db1', 'group': 'dev'}, 'acme1': {'name': 'acme1', 'tenant': 'acme', 'group': 'prod'}})
        a._LOAD_CACHE.clear()
        self.stamp = {'type': 'groups', 'values': ['prod']}
        a._caller_scope_stamp = lambda: copy.deepcopy(self.stamp)
        a._caller_scope = lambda: copy.deepcopy(self.stamp)
        a._tenant_gate = lambda: None

    def test_only_the_rows_of_the_callers_organisation_count(self):
        a = self.api
        rows = [{'scope_gate': self.stamp, 'tenant_gate': 'acme'}] * 40 + [{'scope_gate': self.stamp, 'tenant_gate': None}] * 9
        self.assertFalse(a._scope_share_reached(rows, 200), 'forty rows of another organisation and nine of its own')
        a._tenant_gate = lambda: 'acme'
        self.assertTrue(a._scope_share_reached(rows, 200), 'the same rows, counted for the organisation that made forty of them')

    def test_the_organisation_of_a_new_row_is_the_one_it_is_counted_in(self):
        a = self.api
        rows = [{'scope_gate': self.stamp, 'tenant_gate': 'acme'}] * 10
        self.assertFalse(a._scope_share_reached(rows, 20), 'the operator\'s own count')
        self.assertTrue(a._scope_share_reached(rows, 20, org='acme'))

    def test_the_share_is_what_the_stamp_names_and_not_what_a_row_says_about_a_host(self):
        a = self.api
        # 8.0.2 (the twentieth read): the count by the host that a row names took the operator's own rows of that host for the key's share; both mute stores carry the stamp now
        rows = [{'device_id': 'web1'}] * 30 + [{'device_id': 'web1', 'scope_gate': {'type': 'groups', 'values': ['dev']}}] * 30
        self.assertFalse(a._scope_share_reached(rows, 20), 'rows that name a host of the scope and carry no stamp of it are not its share')
        self.assertTrue(a._scope_share_reached(rows + [{'device_id': 'web1', 'scope_gate': self.stamp}] * 10, 20), 'ten rows that carry its stamp are')

    def test_the_pool_is_full_for_the_organisation_or_for_the_share(self):
        a = self.api
        a._tenant_gate = lambda: None
        own = [{'tenant_gate': None}] * 20
        self.assertTrue(a._pool_full(own, 20), 'the organisation\'s own limit')
        self.assertFalse(a._pool_full([{'tenant_gate': 'acme'}] * 40, 20), 'another organisation\'s rows are not this one\'s')
        mine = [{'scope_gate': self.stamp, 'tenant_gate': None}] * 10
        self.assertTrue(a._pool_full(mine, 20), 'ten of its own with the scope: the share of a limit of 20')
        a._caller_scope_stamp = lambda: None
        self.assertFalse(a._pool_full(mine, 20), 'a caller that nothing limits is held to the limit of the organisation only')

    def test_a_row_that_is_about_to_be_made_is_counted_where_it_will_be_read(self):
        a = self.api
        rows = [{'scope_gate': self.stamp, 'tenant_gate': 'acme'}] * 10
        self.assertTrue(a._pool_full(rows, 20, {'tenant_gate': 'acme', 'scope_gate': self.stamp}))
        self.assertFalse(a._pool_full(rows, 20, {'tenant_gate': None, 'scope_gate': self.stamp}), 'the operator\'s row is counted in the operator\'s pool')


# ── the pools that no share stood in front of ───────────────────────────────────────────────────────────────────────────────
_POOLS_DRIVER = r'''
res = {}
adm = session('admin', stepped_up=True)
SV = SESS['vic']
add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})
devs = get('DEVICES_FILE')
for k in ('web1', 'db1', 'acme1'):
    devs[k].update({'last_seen': now, 'os': 'Debian 12', 'version': '8.0.2'})
for n in range(10, 19):
    devs['web%d' % n] = {'name': 'web%d' % n, 'hostname': 'web%d' % n, 'group': 'prod', 'os': 'Debian 12', 'last_seen': now, 'monitored': True, 'version': '8.0.2'}
put('DEVICES_FILE', devs)
api.MAX_TUNNELS = 12
api.MAX_BACKUP_JOBS = 12
api.MAX_NETSCAN_SCHEDULES = 12
api.MAX_TASKS = 12
api.MAX_ALERT_MUTES = 12
api.MAX_TICKETS = 12
api.MAX_EXPOSURE_MUTES = 12


def fill(tok, make, n):
    made, refusal = 0, None
    for i in range(n):
        r = make(tok, i)
        if r[0] in (200, 201):
            made += 1
        else:
            refusal = [i, r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else str(r[1])[:80]]
            break
    return made, refusal


def pool(label, make, n):
    made, refusal = fill('LIM', make, n)
    r = make(adm, 9999)
    res[label] = {'LIM_made': made, 'LIM_refused': bool(refusal), 'operator_after': r[0]}


pool('apikeys', lambda t, i: call('POST', '/api/apikeys', t, {'name': 'v%d' % i, 'role': 'viewer', 'user': 'svc'}), 60)
pool('backup_jobs', lambda t, i: call('POST', '/api/backup-jobs', t, {'name': 'b%d' % i, 'command': 'echo hi', 'device_id': 'web1', 'cron': '0 3 * * *'}), 30)
pool('netscan_schedules', lambda t, i: call('POST', '/api/netscan-schedules', t, {'device_id': 'web1', 'subnet': '10.0.%d.0/24' % (i % 250), 'interval_minutes': 60}), 30)
pool('scan_schedules', lambda t, i: call('POST', '/api/scan-schedules', t, {'device_id': 'web1', 'tool': 'nuclei', 'profile': 'passive', 'cron': '0 3 * * *', 'name': 's%d' % i}), 120)
pool('tasks', lambda t, i: call('POST', '/api/tasks', t, {'title': 't%d' % i, 'device_id': 'web1'}), 30)
pool('alert_mutes', lambda t, i: call('POST', '/api/alert-mutes', t, {'device_id': 'web1', 'container': 'c%d' % i}), 30)
pool('exposure_mutes', lambda t, i: call('POST', '/api/exposure/mute', t, {'action': 'add', 'device_id': 'web1', 'port': 1000 + i}), 30)
pool('tickets', lambda t, i: call('POST', '/api/tickets', t, {'subject': 'subject %d' % i, 'device_id': 'web1', 'type': 'request'}), 30)
pool('smart_groups', lambda t, i: call('POST', '/api/smart-groups', t, {'name': 'g%d' % i, 'rules': {'group': 'prod'}}), 110)
pool('device_profiles', lambda t, i: call('POST', '/api/device-profiles', t, {'name': 'p%d' % i}), 110)
pairs = [('web%d' % a if a != 9 else 'web1', 'web%d' % b) for a in range(9, 19) for b in range(a + 1, 19)]
pool('tunnels', lambda t, i: call('POST', '/api/network-map/tunnels', t, {'endpoints': list(pairs[i] if i < len(pairs) else ('web1', 'db1'))}), 30)

# the saved query templates: a VIEWER of the operator saves private queries
made_v, refusal_v = fill(SV, lambda t, i: call('POST', '/api/query/templates', t, {'name': 'vq%d' % i, 'entity': 'devices'}), 60)
res['templates_viewer'] = {'made': made_v, 'refused': bool(refusal_v)}
r = call('POST', '/api/query/templates', adm, {'name': 'admin-query', 'entity': 'devices'})
res['templates_operator_after'] = r[0]
out['res'] = res
'''


class TestNoPoolIsFilledByAKeyLimitedToPartOfTheFleet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('pools', _POOLS_DRIVER)

    def test_each_pool_stops_the_key_at_its_share_and_the_operator_can_still_add(self):
        # the limit that each pool had in this run, and the share of it (a fifth, never fewer than 10)
        expected = {'apikeys': 10, 'backup_jobs': 10, 'netscan_schedules': 10, 'scan_schedules': 20, 'tasks': 10, 'alert_mutes': 10, 'exposure_mutes': 10, 'tickets': 10,
                    'smart_groups': 20, 'device_profiles': 20}
        for name, share in expected.items():
            row = self.r[name]
            self.assertEqual(row['LIM_made'], share, '%s: the key made %s, its share is %s: %s' % (name, row['LIM_made'], share, row))
            self.assertTrue(row['LIM_refused'], name)
            self.assertIn(row['operator_after'], (200, 201), '%s: the operator was refused after the key filled the pool' % name)

    def test_the_tunnels_of_a_key_stop_at_its_share_too(self):
        row = self.r['tunnels']
        self.assertEqual(row['LIM_made'], 10, row)
        self.assertEqual(row['operator_after'], 200, 'the operator was refused after the key filled the pool of tunnels')

    def test_a_viewer_saves_a_fifth_of_the_templates_and_the_administrator_can_still_save_one(self):
        t = self.r['templates_viewer']
        self.assertEqual(t['made'], 40, 'a limit of 200 gives a viewer 40')
        self.assertTrue(t['refused'])
        self.assertEqual(self.r['templates_operator_after'], 201)


# ── what an ignore of a container may name ──────────────────────────────────────────────────────────────────────────────────
_IGNORE_DRIVER = r'''
import json as _j
res = {}
SA = SESS['alice']
devs = get('DEVICES_FILE')
devs['acme1']['token_hash'] = api._hash_device_token('tok-acme1')
devs['acme1'].update({'last_seen': now - 5, 'hostname': 'acme-one', 'name': 'acme-one'})
put('DEVICES_FILE', devs)


def beat(names):
    body = {'device_id': 'acme1', 'token': 'tok-acme1', 'version': '8.0.2', 'hostname': 'acme-one',
            'sysinfo': {'hostname': 'acme-one', 'os': 'Debian 12'},
            'containers': [{'name': n, 'image': 'redis', 'tag': '7', 'status': 'Up 2 hours', 'state': 'running', 'id': 'abc%06d' % i} for i, n in enumerate(names)]}
    api._LOAD_CACHE.clear()
    return call('POST', '/api/heartbeat', None, body, ip='198.51.100.77')


rounds = []
for rnd in range(4):
    names = ['ctr-r%02d-%03d' % (rnd, i) for i in range(100)]
    b = beat(names)
    reported = [i.get('name') for i in (get('CONTAINERS_FILE').get('acme1') or {}).get('items') or []]
    codes = {}
    for n in reported:
        r = call('POST', '/api/ignored', SA, {'category': 'stale_containers', 'device_id': 'acme1', 'container': n})
        codes[r[0]] = codes.get(r[0], 0) + 1
    rows = [e.get('container') for e in (get('IGNORED_ITEMS_FILE').get('stale_containers') or []) if e.get('device_id') == 'acme1']
    rounds.append({'beat': b[0], 'reported': len(reported), 'codes': codes, 'rows': len(rows), 'rows_of_this_round': sum(1 for n in rows if n.startswith('ctr-r%02d-' % rnd)),
                   'rows_of_older_rounds': sum(1 for n in rows if not n.startswith('ctr-r%02d-' % rnd))})
res['rounds'] = rounds
# the host as a whole stays
r = call('POST', '/api/ignored', SA, {'category': 'stale_containers', 'device_id': 'acme1', 'container': ''})
rows = [e.get('container') for e in (get('IGNORED_ITEMS_FILE').get('stale_containers') or []) if e.get('device_id') == 'acme1']
# and it is still there after the next ignore of a container (which drops the names the host does not report)
r2 = call('POST', '/api/ignored', SA, {'category': 'stale_containers', 'device_id': 'acme1', 'container': reported[0]})
rows = [e.get('container') for e in (get('IGNORED_ITEMS_FILE').get('stale_containers') or []) if e.get('device_id') == 'acme1']
res['whole_host'] = [r[0], '' in rows, len(rows), r2[0]]
res['bytes_of_the_store'] = len(_j.dumps(get('IGNORED_ITEMS_FILE')))
out['res'] = res
'''


class TestAnIgnoreOfAContainerDoesNotOutliveTheContainer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('ignore', _IGNORE_DRIVER)

    def test_the_control_the_host_reports_a_hundred_names_each_round_and_every_ignore_is_taken(self):
        for rnd in self.r['rounds']:
            self.assertEqual((rnd['beat'], rnd['reported'], rnd['codes']), (200, 100, {'200': 100}), rnd)

    def test_the_rows_of_names_that_are_not_reported_any_more_go_at_the_next_ignore(self):
        for i, rnd in enumerate(self.r['rounds']):
            self.assertEqual(rnd['rows_of_this_round'], 100, rnd)
            self.assertLessEqual(rnd['rows'], 101, 'round %d: %d rows for one host: the names of the rounds before were kept (%s)' % (i, rnd['rows'], rnd))
            self.assertEqual(rnd['rows_of_older_rounds'], 0, rnd)

    def test_the_host_as_a_whole_is_kept_and_the_store_stays_small(self):
        status, kept, rows, status_after = self.r['whole_host']
        self.assertEqual((status, kept, status_after), (200, True, 200), 'the ignore of the host as a whole must survive the next ignore of a container')
        self.assertLessEqual(rows, 101)
        self.assertLess(self.r['bytes_of_the_store'], 40000)


# ── a policy that finds no room ─────────────────────────────────────────────────────────────────────────────────────────────
class TestAPolicyThatFindsNoRoomForItsRolloutSaysSo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = _api()

    def setUp(self):
        a = self.api
        a.save(a.CONFIG_FILE, {'tenancy_enforced': True})
        a._LOAD_CACHE.clear()
        self.audited = []
        self._audit = a.audit_log
        a.audit_log = lambda *args, **kw: self.audited.append((args, kw))
        a._AUTOPATCH_SKIP_AUDITED.clear()      # 8.0.2 (the twentieth read): the line is written once an hour for a policy, and these tests use one policy

    def tearDown(self):
        self.api.audit_log = self._audit

    def _store(self, operator_running, acme_state, acme_n):
        rows = [{'id': 'o%03d' % i, 'state': 'running', 'tenant_gate': None, 'created_by': 'admin'} for i in range(operator_running)]
        rows += [{'id': 'a%03d' % i, 'state': acme_state, 'tenant_gate': 'acme', 'created_by': 'alice'} for i in range(acme_n)]
        return rows

    def _policy(self):
        return {'id': 'p-acme', 'name': 'acme patch', 'rings': [{'name': 'all', 'kind': 'ids', 'ids': ['acme1']}], 'tenant_gate': 'acme', 'scope_gate': None, 'reboot': False}

    def test_a_draft_is_somebodys_work_and_is_not_removed_to_make_room(self):
        a = self.api
        a.save(a.ROLLOUTS_FILE, {'rollouts': self._store(40, 'draft', 100)})
        a._LOAD_CACHE.clear()
        before = [r['id'] for r in a.load(a.ROLLOUTS_FILE)['rollouts']]
        self.assertIsNone(a._autopatch_spawn_rollout(self._policy(), 'alice'))
        self.assertEqual([r['id'] for r in a.load(a.ROLLOUTS_FILE)['rollouts']], before, 'a draft was removed')

    def test_when_nothing_is_spawned_the_audit_log_says_why(self):
        a = self.api
        a.save(a.ROLLOUTS_FILE, {'rollouts': self._store(0, 'running', 100)})
        a._LOAD_CACHE.clear()
        self.assertIsNone(a._autopatch_spawn_rollout(self._policy(), 'alice'))
        self.assertEqual([args[1] for args, _kw in self.audited], ['autopatch_rollout_skipped'])
        self.assertIn('p-acme', self.audited[0][0][2])

    def test_a_finished_rollout_still_makes_room(self):
        a = self.api
        a.save(a.ROLLOUTS_FILE, {'rollouts': self._store(40, 'done', 100)})
        a._LOAD_CACHE.clear()
        self.assertTrue(a._autopatch_spawn_rollout(self._policy(), 'alice'))
        self.assertEqual(self.audited, [])


if __name__ == '__main__':
    unittest.main()
