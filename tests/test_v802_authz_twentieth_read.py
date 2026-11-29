#!/usr/bin/env python3
"""8.0.2 (the twentieth read): the nineteenth batch of fixes, read by someone who had not written it (`tests/real_stack.py`; `alice` administers the tenant acme, `vera` is a viewer of the operator,
`admin` is the operator; web1 and db1 are the operator's, acme1 is acme's; `LIM` is a key of the operator limited to the group prod).

What came back (six Medium, five Low):

  * the ledger of parked changes counted a row that names no host (the start of a rollout is parked with none) in the operator's pool, whoever parked it, and a key limited to a group could still push
    the operator's pending request out of the ledger from inside the operator's own organisation;
  * saved query templates, roles and SNMP trap rules went round the pool helper (the templates carried no stamp of a scope, the other two counted the whole file), and so did the enrolment tokens;
  * "a ticket keeps 1,000 messages" held for the mailbox only: a reply from the page, a mail sent from it, a customer's reply in the portal and the note of a recovered alert were not held to it;
  * nothing bounded the accounts that a tenant's administrator makes (20,000 of them made every request 50 times slower), and the 2,000 acknowledged log lines were one list for the installation,
    cut at the oldest row whoever it belonged to;
  * (Low) the share counted other people's rows of the host (alert and exposure mutes), the audit line of a policy without room was written at every cron fire, the limit of the scan schedules was
    counted before the lock, and the debug log, which any signed-in account may write to, was never rotated.
"""
import ast
import importlib.util
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CGI = ROOT / 'server' / 'cgi-bin'
_MADE = [tempfile.mkdtemp(prefix='rp-authz20-')]        # the data folders that this module makes: removed in tearDownModule
os.environ.setdefault('RP_DATA_DIR', _MADE[0])
sys.path.insert(0, str(CGI))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import real_stack  # noqa: E402


def tearDownModule():
    # the folder that is the process's data folder is left (a module that runs after this one in the same process would find it gone); every other one goes
    for folder in _MADE:
        if folder != os.environ.get('RP_DATA_DIR'):
            shutil.rmtree(folder, ignore_errors=True)


def _api():
    _MADE.append(tempfile.mkdtemp(prefix='rp-authz20-'))
    os.environ['RP_DATA_DIR'] = _MADE[-1]
    spec = importlib.util.spec_from_file_location('api_authz20', CGI / 'api.py')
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
add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})
cfg = get('CONFIG_FILE'); cfg['change_approval_enabled'] = True; put('CONFIG_FILE', cfg)
devs = get('DEVICES_FILE')
for k in ('web1', 'db1', 'acme1'):
    devs[k].update({'last_seen': now, 'os': 'Debian 12', 'version': '8.0.2', 'last_ip': '198.51.100.9'})
put('DEVICES_FILE', devs)
add_user('admin2', 'admin'); adm2 = session('admin2', stepped_up=True)


def err(r):
    return [r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None]


def operator_parks():
    put('CONFIRMATIONS_FILE', {'confirmations': []})
    r = call('POST', '/api/reboot', adm, {'device_id': 'db1', 'reason': 'kernel update on db1'})
    return (r[1] or {}).get('confirmation_id')


def verdict(cid, extra):
    rows = get('CONFIRMATIONS_FILE').get('confirmations') or []
    out_ = dict(extra)
    out_['operators_row'] = [bool([c for c in rows if c.get('id') == cid]), ([c for c in rows if c.get('id') == cid] or [{}])[0].get('status')]
    out_['second_admin_approves'] = err(call('POST', '/api/confirmations/%s/approve' % cid, adm2, {}))
    out_['ledger_rows'] = len(rows)
    return out_


# 1 a tenant's administrator starts its own draft rollout 230 times: each start is parked with no host
cid = operator_parks()
put('ROLLOUTS_FILE', {'rollouts': []})
r = call('POST', '/api/rollouts', SA, {'name': 'mine', 'action': 'reboot', 'rings': [{'name': 'r1', 'selector': {'type': 'ids', 'ids': ['acme1']}}]})
rid = ((r[1] or {}).get('rollout') or {}).get('id')
codes = {}
for i in range(230):
    rr = call('POST', '/api/rollouts/%s/start' % rid, SA, {'reason': 'x%d' % i})
    codes[rr[0]] = codes.get(rr[0], 0) + 1
rows = get('CONFIRMATIONS_FILE').get('confirmations') or []
res['hostless_tenant'] = verdict(cid, {'codes': codes, 'hostless_rows': sum(1 for c in rows if not c.get('device_id')),
                                       'stamped_with_the_tenant': sum(1 for c in rows if c.get('tenant_gate') == 'acme')})

# 2 a key limited to prod parks 230 reboots of web1, a host of its own scope
cid = operator_parks()
codes = {}
for i in range(230):
    rr = call('POST', '/api/reboot', 'LIM', {'device_id': 'web1', 'reason': 'k%d' % i})
    codes[rr[0]] = codes.get(rr[0], 0) + 1
rows = get('CONFIRMATIONS_FILE').get('confirmations') or []
res['limited_key'] = verdict(cid, {'codes': codes, 'keys_rows': sum(1 for c in rows if c.get('device_id') == 'web1')})
# 3 a tenant's own start of a rollout is seen by its administrators and by the operator, and by no other tenant
put('CONFIRMATIONS_FILE', {'confirmations': []})
put('ROLLOUTS_FILE', {'rollouts': []})
r = call('POST', '/api/rollouts', SA, {'name': 'mine', 'action': 'reboot', 'rings': [{'name': 'r1', 'selector': {'type': 'ids', 'ids': ['acme1']}}]})
rid = ((r[1] or {}).get('rollout') or {}).get('id')
r = call('POST', '/api/rollouts/%s/start' % rid, SA, {'reason': 'x'})
cid = (r[1] or {}).get('confirmation_id')
count = lambda who: len((call('GET', '/api/confirmations', who)[1] or {}).get('confirmations') or [])
BOB = session('bob', stepped_up=True)
res['own_start_visible'] = {'park': r[0], 'alice': count(SA), 'operator': count(adm), 'other_tenant': count(BOB), 'limited_key': count('LIM'),
                            'other_tenant_approve': err(call('POST', '/api/confirmations/%s/approve' % cid, BOB, {})),
                            'limited_key_approve': err(call('POST', '/api/confirmations/%s/approve' % cid, 'LIM', {}))}
out['res'] = res
'''


class TestTheLedgerKeepsEveryRowToItsOwner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('ledger', _LEDGER_DRIVER)

    def test_the_control_every_change_was_parked(self):
        self.assertEqual(self.r['hostless_tenant']['codes'], {'202': 230})
        self.assertEqual(self.r['limited_key']['codes'], {'202': 230})

    def test_a_row_that_names_no_host_is_counted_in_the_pool_of_whoever_parked_it(self):
        t = self.r['hostless_tenant']
        self.assertEqual(t['operators_row'], [True, 'pending'], 'the operator\'s pending request was pushed out by 230 hostless rows of a tenant')
        self.assertEqual(t['second_admin_approves'][0], 200, t['second_admin_approves'])
        self.assertEqual(t['stamped_with_the_tenant'], t['hostless_rows'], 'every hostless row carries the tenant that parked it')
        self.assertLessEqual(t['ledger_rows'], 202)

    def test_a_key_limited_to_a_group_cannot_push_the_operators_request_out(self):
        k = self.r['limited_key']
        self.assertEqual(k['operators_row'], [True, 'pending'], 'a key limited to prod erased the operator\'s pending request for a host outside its scope')
        self.assertEqual(k['second_admin_approves'][0], 200, k['second_admin_approves'])
        # The prune runs before a row is added, and only when the ledger holds more than 200 rows. The operator's row and 200 of the key's make 201 at the key's 201st park: the key is cut to a fifth
        # (40) then, and the 30 parks that follow are added to those 40 (each park of the 230 is answered 202, see the control above).
        self.assertEqual(k['keys_rows'], 40 + 30, 'a scope is cut to a fifth of the ledger (40) when the ledger overflows, and the 30 parks after it are the key\'s own')


    def test_a_tenants_own_start_of_a_rollout_is_seen_by_its_administrators_and_the_operator_only(self):
        v = self.r['own_start_visible']
        self.assertEqual(v['park'], 202)
        self.assertEqual((v['alice'], v['operator']), (1, 1), 'the tenant\'s administrator did not see the request that it parked: no second administrator of the tenant could decide on it')
        self.assertEqual((v['other_tenant'], v['limited_key']), (0, 0), 'another tenant and a key limited to part of the fleet see no row that names no host of theirs')
        self.assertEqual(v['other_tenant_approve'][0], 404)
        self.assertIn(v['limited_key_approve'][0], (403, 404), 'a key limited to part of the fleet is refused')


class TestThePruneOfTheLedgerHoldsAScopeToAFifth(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = _api()

    def setUp(self):
        a = self.api
        a.save(a.CONFIG_FILE, {'tenancy_enforced': True})
        a.save(a.DEVICES_FILE, {'web1': {'name': 'web1'}, 'db1': {'name': 'db1'}, 'acme1': {'name': 'acme1', 'tenant': 'acme'}})
        a._LOAD_CACHE.clear()
        self.now = int(a.time.time())
        self.stamp = {'type': 'groups', 'values': ['prod']}

    def _row(self, i, host, status, stamp=None, **extra):
        row = {'id': 'cf_%s_%03d' % (host, i), 'device_id': host, 'status': status, 'requested_at': self.now, 'action': 'reboot', 'requested_by': 'x'}
        if stamp is not None:
            row['scope_gate'] = stamp
        row.update(extra)
        return row

    def test_the_rows_of_one_scope_stop_at_a_fifth_when_the_ledger_overflows(self):
        a = self.api
        rows = [self._row(0, 'db1', 'pending')] + [self._row(i, 'web1', 'pending', self.stamp) for i in range(230)]
        store = {'confirmations': rows}
        expired = a._prune_confirmations(store)
        kept = store['confirmations']
        self.assertEqual([c['id'] for c in kept if c['device_id'] == 'db1'], ['cf_db1_000'], 'the operator\'s row stays')
        self.assertEqual(sum(1 for c in kept if c['device_id'] == 'web1'), 40)
        self.assertEqual([p['confirmation_id'] for p in expired][:2], ['cf_web1_000', 'cf_web1_001'], 'the oldest of the scope\'s own rows are expired, in order')
        self.assertEqual(len(expired), 190)

    def test_a_scope_that_is_under_its_fifth_loses_nothing(self):
        a = self.api
        rows = [self._row(i, 'db1', 'pending') for i in range(170)] + [self._row(i, 'web1', 'pending', self.stamp) for i in range(40)]
        store = {'confirmations': rows}
        a._prune_confirmations(store)
        self.assertEqual(sum(1 for c in store['confirmations'] if c['device_id'] == 'web1'), 40)

    def test_a_row_that_names_no_host_belongs_to_the_organisation_that_stamped_it(self):
        a = self.api
        rows = [self._row(0, 'db1', 'pending')] + [self._row(i, '', 'pending', tenant_gate='acme') for i in range(230)]
        store = {'confirmations': rows}
        expired = a._prune_confirmations(store)
        kept = store['confirmations']
        self.assertEqual(sum(1 for c in kept if c['device_id'] == 'db1'), 1)
        self.assertEqual(sum(1 for c in kept if c['device_id'] == ''), 200)
        self.assertTrue(all(p['device_id'] == '' for p in expired))


# ── pools that went round the helper ────────────────────────────────────────────────────────────────────────────────────────
_POOLS_DRIVER = r'''
res = {}
adm = session('admin', stepped_up=True)
SAs = session('alice', stepped_up=True)
add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})
devs = get('DEVICES_FILE')
for k in ('web1', 'db1', 'acme1'):
    devs[k].update({'last_seen': now, 'os': 'Debian 12', 'version': '8.0.2'})
put('DEVICES_FILE', devs)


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


# saved query templates: an ADMINISTRATOR key limited to a group (the owner test of a viewer does not apply to it)
pool('templates', lambda t, i: call('POST', '/api/query/templates', t, {'name': 'lq%d' % i, 'entity': 'devices'}), 60)
# roles: 50 for the installation
pool('roles', lambda t, i: call('POST', '/api/roles', t, {'name': 'lim-role-%d' % i, 'permissions': [], 'scope': {'type': 'groups', 'values': ['prod']}}), 30)
# SNMP trap rules: 200
pool('trap_rules', lambda t, i: call('POST', '/api/snmp/trap-rules', t, {'oid_prefix': '1.3.6.1.4.1.%d' % (i + 1), 'severity': 'low', 'device_id': 'web1'}), 60)
# enrolment tokens: the limit lowered to 12
api.MAX_OPEN_ENROLL_TOKENS = 12
pool('enrol_tokens', lambda t, i: call('POST', '/api/enrollment-tokens', t, {'default_group': 'prod', 'label': 'l%d' % i}), 30)

# the share counts the key's OWN rows: the operator's ten mutes of the host do not use it up
api.MAX_ALERT_MUTES = 12
api.MAX_EXPOSURE_MUTES = 12
ops = [call('POST', '/api/alert-mutes', adm, {'device_id': 'web1', 'container': 'op%d' % i})[0] for i in range(10)]
res['alert_mutes_operator_ten'] = ops
r = call('POST', '/api/alert-mutes', 'LIM', {'device_id': 'web1', 'container': 'lim-first'})
res['alert_mutes_LIM_first_after_the_operators_ten'] = [r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None]
ops = [call('POST', '/api/exposure/mute', adm, {'action': 'add', 'device_id': 'web1', 'port': 2000 + i})[0] for i in range(10)]
res['exposure_mutes_operator_ten'] = ops
r = call('POST', '/api/exposure/mute', 'LIM', {'action': 'add', 'device_id': 'web1', 'port': 3000})
res['exposure_mutes_LIM_first_after_the_operators_ten'] = [r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None]
# an exposure mute that is added twice is one rule, and a rule that the key stamped is removed by the same words
r1 = call('POST', '/api/exposure/mute', 'LIM', {'action': 'add', 'device_id': 'web1', 'port': 3000})
before = len([m for m in (get('CONFIG_FILE').get('exposure_mutes') or []) if m.get('port') == 3000])
r2 = call('POST', '/api/exposure/mute', 'LIM', {'action': 'remove', 'device_id': 'web1', 'port': 3000})
after = len([m for m in (get('CONFIG_FILE').get('exposure_mutes') or []) if m.get('port') == 3000])
res['exposure_mute_twice_then_removed'] = [before, r2[0], after]

# accounts of a tenant: the limit lowered to 8. The accounts that single sign-on provisioned (a hash that never matches) are the provider's to bound and do not count.
users = get('USERS_FILE')
for i in range(30):
    users['sso-%d' % i] = {'password_hash': '!' + 'x' * 64, 'role': 'viewer', 'tenant_id': 'acme', 'created': now}
put('USERS_FILE', users)
api.MAX_ACCOUNTS_PER_ORG = 8
base = sum(1 for u in get('USERS_FILE').values() if isinstance(u, dict) and u.get('tenant_id') == 'acme' and not str(u.get('password_hash') or '!').startswith('!'))
made, first = 0, None
for i in range(12):
    r = call('POST', '/api/users', SAs, {'username': 'acme-extra-%d' % i, 'password': 'Correct-Horse-9-Battery-%d!' % i, 'role': 'viewer'})
    if r[0] == 201:
        made += 1
    elif first is None:
        first = [i, r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None]
res['accounts_alice'] = {'made': made, 'first_refusal': first, 'base': base}
r = call('POST', '/api/users', adm, {'username': 'operator-extra', 'password': 'Correct-Horse-9-Battery-op!', 'role': 'viewer'})
res['accounts_operator_after'] = [r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None]

# a key limited to a group makes accounts of the role that is limited to its scope: a fifth of the limit (100: twenty), and the account carries the stamp
api.MAX_ACCOUNTS_PER_ORG = 100
made, first = 0, None
for i in range(25):
    r = call('POST', '/api/users', 'LIM', {'username': 'lim-acct-%d' % i, 'password': 'Correct-Horse-9-Battery-L%d!' % i, 'role': 'ro-prod'})
    if r[0] == 201:
        made += 1
    elif first is None:
        first = [i, r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None]
stamped = sum(1 for u in get('USERS_FILE').values() if isinstance(u, dict) and u.get('scope_gate') == {'type': 'groups', 'values': ['prod']})
r = call('POST', '/api/users', adm, {'username': 'operator-after-lim', 'password': 'Correct-Horse-9-Battery-op2!', 'role': 'viewer'})
res['accounts_limited_key'] = {'made': made, 'first_refusal': first, 'stamped': stamped, 'operator_after': r[0]}

# the stamp stays with a role and with a trap rule when it is edited: an edit that dropped it took the row out of the key's share
put('ROLES_FILE', {'roles': []})
r = call('POST', '/api/roles', 'LIM', {'name': 'edit-me', 'permissions': [], 'scope': {'type': 'groups', 'values': ['prod']}})
r2 = call('PUT', '/api/roles/edit-me', 'LIM', {'permissions': ['patch'], 'scope': {'type': 'groups', 'values': ['prod']}})
row = [x for x in (get('ROLES_FILE').get('roles') or []) if x.get('name') == 'edit-me']
res['role_edit'] = {'create': r[0], 'edit': r2[0], 'stamp_after_edit': (row[0].get('scope_gate') if row else None), 'permissions_after_edit': (row[0].get('permissions') if row else None)}
put('SNMP_TRAP_RULES_FILE', {'rules': []})
r = call('POST', '/api/snmp/trap-rules', 'LIM', {'oid_prefix': '1.3.6.1.4.1.77', 'severity': 'low', 'device_id': 'web1'})
rid = ((r[1] or {}).get('rule') or {}).get('id') or (r[1] or {}).get('id')
r2 = call('PATCH', '/api/snmp/trap-rules/%s' % rid, 'LIM', {'oid_prefix': '1.3.6.1.4.1.77', 'severity': 'high', 'device_id': 'web1'})
row = (get('SNMP_TRAP_RULES_FILE').get('rules') or [{}])
res['trap_rule_edit'] = {'create': r[0], 'edit': r2[0], 'stamp_after_edit': row[0].get('scope_gate'), 'severity_after_edit': row[0].get('severity')}

# accepted risks: a key limited to a group holds a fifth of the organisation's limit (lowered to 50: ten)
api.cve_handlers_mod.MAX_IGNORES_PER_OWNER = 50
made = 0
for i in range(15):
    r = call('POST', '/api/cve/ignore', 'LIM', {'vuln_id': 'CVE-2024-%04d' % (1000 + i), 'scope': 'web1', 'reason': 'accepted'})
    if r[0] == 200:
        made += 1
r2 = call('POST', '/api/cve/ignore', adm, {'vuln_id': 'CVE-2024-9999', 'scope': 'global', 'reason': 'operator'})
# the same id again by the same key replaces its own record and is not a new row
r3 = call('POST', '/api/cve/ignore', 'LIM', {'vuln_id': 'CVE-2024-1000', 'scope': 'web1', 'reason': 'accepted again'})
res['accepted_risks'] = {'LIM_made': made, 'operator': r2[0], 'LIM_replaces_its_own': r3[0]}
out['res'] = res
'''


class TestNoPoolGoesRoundTheHelper(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('pools', _POOLS_DRIVER)

    def test_templates_roles_trap_rules_and_enrolment_tokens_stop_a_limited_key_at_its_fifth(self):
        expected = {'templates': 40, 'roles': 10, 'trap_rules': 40, 'enrol_tokens': 10}
        for name, share in expected.items():
            row = self.r[name]
            self.assertEqual(row['LIM_made'], share, '%s: %s' % (name, row))
            self.assertTrue(row['LIM_refused'], name)
            self.assertIn(row['operator_after'], (200, 201), '%s: the operator was refused after the key filled the pool' % name)

    def test_the_stamp_stays_with_a_role_and_a_trap_rule_when_it_is_edited(self):
        r = self.r['role_edit']
        self.assertEqual((r['create'], r['edit']), (200, 200), r)
        self.assertEqual(r['permissions_after_edit'], ['patch'], 'the edit was applied')
        self.assertEqual(r['stamp_after_edit'], {'type': 'groups', 'values': ['prod']}, 'the edit of a role took its stamp off, and the role left the share of the key that made it')
        t = self.r['trap_rule_edit']
        self.assertIn(t['create'], (200, 201), t)
        self.assertEqual(t['edit'], 200, t)
        self.assertEqual(t['severity_after_edit'], 'high', 'the edit was applied')
        self.assertEqual(t['stamp_after_edit'], {'type': 'groups', 'values': ['prod']}, 'the edit of a rule took its stamp off, and the rule left the share of the key that made it')

    def test_the_share_of_the_mutes_counts_the_keys_own_rows_and_not_the_operators(self):
        self.assertEqual(self.r['alert_mutes_operator_ten'], [200] * 10)
        self.assertEqual(self.r['alert_mutes_LIM_first_after_the_operators_ten'][0], 200, 'the operator\'s ten mutes of the host used up the share of a key that had made none')
        self.assertEqual(self.r['exposure_mutes_operator_ten'], [200] * 10)
        self.assertEqual(self.r['exposure_mutes_LIM_first_after_the_operators_ten'][0], 200)

    def test_a_stamped_exposure_mute_is_still_the_same_rule_when_it_is_added_twice_and_removed(self):
        before, status, after = self.r['exposure_mute_twice_then_removed']
        self.assertEqual(before, 1, 'the same rule twice is one rule')
        self.assertEqual((status, after), (200, 0), 'a rule that carries a stamp is removed by the words that made it')

    def test_a_key_limited_to_a_group_holds_a_fifth_of_the_accepted_risks_and_the_operator_is_not_refused(self):
        a = self.r['accepted_risks']
        self.assertEqual(a['LIM_made'], 10, a)
        self.assertEqual(a['operator'], 200, 'the key\'s records used up the operator\'s limit')
        self.assertEqual(a['LIM_replaces_its_own'], 200, 'a record that replaces the key\'s own is not a new row, so it is not refused at the share')

    def test_a_key_limited_to_a_group_holds_a_fifth_of_the_accounts_and_its_accounts_carry_the_stamp(self):
        a = self.r['accounts_limited_key']
        self.assertEqual((a['made'], a['stamped']), (20, 20), a)
        self.assertEqual(a['first_refusal'][1:], [400, 'account limit of your organisation reached'])
        self.assertEqual(a['operator_after'], 201, 'the key\'s accounts used up the operator\'s')

    def test_the_accounts_of_a_tenant_stop_at_the_limit_of_its_organisation(self):
        a = self.r['accounts_alice']
        self.assertGreaterEqual(a['base'], 1, 'the tenant has accounts of its own already')
        self.assertEqual(a['made'], 8 - a['base'], 'the 30 accounts of single sign-on do not count: the limit is met by the accounts that were made here')
        self.assertEqual(a['first_refusal'][1:], [400, 'account limit of your organisation reached'])
        self.assertEqual(self.r['accounts_operator_after'][0], 201, 'the operator was refused because a tenant filled its own limit')


# ── what a ticket may hold ──────────────────────────────────────────────────────────────────────────────────────────────────
_TICKET_DRIVER = r'''
res = {}
SA = SESS['alice']
adm = session('admin', stepped_up=True)
devs = get('DEVICES_FILE')
for k in ('web1', 'db1', 'acme1'):
    devs[k].update({'last_seen': now, 'os': 'Debian 12', 'version': '8.0.2'})
put('DEVICES_FILE', devs)
put('TICKETS_FILE', {'tickets': [], 'ticket_seq': 0})
api.MAX_TICKET_MESSAGES = 30
api.MAX_TICKET_CHARS = 5000
r = call('POST', '/api/tickets', SA, {'subject': 'acme ticket', 'device_id': 'acme1', 'type': 'request'})
tid = (r[1] or {}).get('id')
codes, first = {}, None
for i in range(34):
    rr = call('PATCH', '/api/tickets/%s' % tid, SA, {'message': 'm%04d ' % i + 'x' * 40})
    codes[rr[0]] = codes.get(rr[0], 0) + 1
    if rr[0] != 200 and first is None:
        first = [i, rr[0], (rr[1] or {}).get('error') if isinstance(rr[1], dict) else None]
tk = [t for t in get('TICKETS_FILE')['tickets'] if t['id'] == tid][0]
res['by_count'] = {'codes': codes, 'first_refusal': first, 'kept': len(tk.get('messages') or [])}
# a second ticket, by the size of the text
r = call('POST', '/api/tickets', SA, {'subject': 'long ticket', 'device_id': 'acme1', 'type': 'request'})
tid2 = (r[1] or {}).get('id')
codes2 = []
for i in range(4):
    codes2.append(call('PATCH', '/api/tickets/%s' % tid2, SA, {'message': 'long %d ' % i + 'y' * 1900})[0])
res['by_size'] = codes2
# the mail that a full ticket sends: refused BEFORE it is sent
cfg = get('CONFIG_FILE'); cfg['smtp_host'] = 'smtp.invalid'; put('CONFIG_FILE', cfg)
r = call('POST', '/api/tickets/%s/email' % tid, SA, {'body': 'hello', 'to': 'someone@example.org'})
res['email_on_a_full_ticket'] = [r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None]
# the operator's own tickets are as bounded
r = call('POST', '/api/tickets', adm, {'subject': 'operator ticket', 'device_id': 'web1', 'type': 'request'})
tid3 = (r[1] or {}).get('id')
res['operator_ticket'] = [call('PATCH', '/api/tickets/%s' % tid3, adm, {'message': 'ok'})[0]]
out['res'] = res
'''


class TestATicketKeepsABoundedNumberOfMessagesWhoeverAddsOne(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('tickets', _TICKET_DRIVER)

    def test_the_messages_of_one_ticket_stop_at_the_cap_and_the_refusal_says_why(self):
        c = self.r['by_count']
        self.assertEqual(c['kept'], 30, c)
        self.assertEqual(c['first_refusal'], [30, 400, 'this ticket holds as many messages as it can: open a new one'])

    def test_the_text_of_one_ticket_is_bounded_too(self):
        self.assertEqual(self.r['by_size'], [200, 200, 400, 400], 'two messages of 1,900 characters fit in 5,000; the third does not')

    def test_a_mail_is_refused_before_it_is_sent_when_the_ticket_cannot_keep_it(self):
        status, err = self.r['email_on_a_full_ticket']
        self.assertEqual((status, err), (400, 'this ticket holds as many messages as it can: open a new one'))

    def test_another_ticket_is_not_affected(self):
        self.assertEqual(self.r['operator_ticket'], [200])


class TestTheRoomOfATicket(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = _api()

    def test_count_and_characters(self):
        a = self.api
        a.MAX_TICKET_MESSAGES, a.MAX_TICKET_CHARS = 3, 100
        self.assertTrue(a._ticket_has_room({'messages': []}, 100))
        self.assertFalse(a._ticket_has_room({'messages': []}, 101))
        self.assertTrue(a._ticket_has_room({'messages': [{'body': 'x' * 50}, {'body': 'y' * 20}]}, 30))
        self.assertFalse(a._ticket_has_room({'messages': [{'body': 'x' * 50}, {'body': 'y' * 20}]}, 31))
        self.assertFalse(a._ticket_has_room({'messages': [{'body': ''}] * 3}, 0), 'three messages is the cap')
        self.assertTrue(a._ticket_has_room({}, 5), 'a ticket with no messages at all')
        a.MAX_TICKET_MESSAGES = 10
        self.assertTrue(a._ticket_has_room({'messages': ['not a row', None, {'body': None}]}, 5), 'rows that are not messages do not count their text')
        self.assertTrue(a._ticket_has_room('not a ticket', 5), 'a ticket that is not a map holds nothing')


# ── the acknowledged log lines, the debug log ─────────────────────────────────────────────────────────────────────────────
_LOG_DRIVER = r'''
res = {}
adm = session('admin', stepped_up=True)
SA = SESS['alice']
SVERA = SESS['vera']
add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})
devs = get('DEVICES_FILE')
for k in ('web1', 'db1', 'acme1'):
    devs[k].update({'last_seen': now, 'os': 'Debian 12', 'version': '8.0.2'})
put('DEVICES_FILE', devs)


def err(r):
    return [r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None]


lg = api.logack_handlers_mod
lg.MAX_LOG_ACKS = 40
put('LOG_ACKS_FILE', {'acks': {}})
r = call('POST', '/api/logs/ack', adm, {'line': 'kernel: operator line that was acknowledged for web1', 'device_id': 'web1', 'unit': 'kern', 'scope': 'device', 'note': 'operator'})
res['operator_ack'] = err(r)
key = (r[1] or {}).get('key')
_acks = get('LOG_ACKS_FILE'); _acks['acks'][key]['ts'] = now - 3600; put('LOG_ACKS_FILE', _acks)
codes = {}
for i in range(60):
    word = ''.join(chr(97 + (i * 7 + j * 11 + (i // 26) * 3) % 26) for j in range(10)) + chr(97 + i % 26) + chr(97 + (i // 26) % 26)
    r = call('POST', '/api/logs/ack', SA, {'line': 'app: could not reach %s upstream while sending' % word, 'device_id': 'acme1', 'unit': 'app', 'scope': 'device'})
    codes[r[0]] = codes.get(r[0], 0) + 1
acks = (get('LOG_ACKS_FILE') or {}).get('acks') or {}
mine = [a for a in acks.values() if a.get('device_id') == 'acme1']
# the tenant deletes the host that it acknowledged lines of, and the operator acknowledges three more: the rows of the host stay (history), and they stay the tenant's
devs = get('DEVICES_FILE')
devs.pop('acme1')
put('DEVICES_FILE', devs)
for i in range(3):
    word = ''.join(chr(97 + (i * 11 + j * 5) % 26) for j in range(12))
    call('POST', '/api/logs/ack', adm, {'line': 'kernel: another operator line %s on web1 that was cleared' % word, 'device_id': 'web1', 'unit': 'kern', 'scope': 'device', 'note': 'operator'})
acks_after = (get('LOG_ACKS_FILE') or {}).get('acks') or {}
res['after_the_host_is_deleted'] = {'operator_rows': sum(1 for a in acks_after.values() if a.get('device_id') == 'web1'), 'tenant_rows': sum(1 for a in acks_after.values() if a.get('tenant') == 'acme'),
                                    'operators_first_ack_still_there': key in acks_after}
res['tenant'] = {'codes': codes, 'rows_of_the_tenant': len(mine), 'operators_ack_still_there': key in acks}
# a key limited to a group holds a fifth of the operator's own 40 (never fewer than 10): ten
put('LOG_ACKS_FILE', {'acks': {}})
codes = {}
for i in range(25):
    word = ''.join(chr(97 + (i * 5 + j * 3 + (i // 26)) % 26) for j in range(10)) + chr(97 + i % 26)
    r = call('POST', '/api/logs/ack', 'LIM', {'line': 'db: lost connection to %s replica during sync' % word, 'device_id': 'web1', 'unit': 'db', 'scope': 'device'})
    codes[r[0]] = codes.get(r[0], 0) + 1
acks = (get('LOG_ACKS_FILE') or {}).get('acks') or {}
res['limited_key'] = {'codes': codes, 'rows': len(acks), 'stamped': sum(1 for a in acks.values() if a.get('scope_gate'))}

# the debug log: moved aside at a size, whoever writes to it
cfg = get('CONFIG_FILE'); cfg['debug_logging'] = True; put('CONFIG_FILE', cfg)
api.MAX_DEBUG_LOG_BYTES = 3000
codes = {}
for i in range(8):
    r = call('POST', '/api/debug-log', SVERA, {'entries': [{'tag': 'ui', 'msg': 'line %d %s' % (i, 'z' * 600)} for _ in range(3)]})
    codes[r[0]] = codes.get(r[0], 0) + 1
res['debug_log'] = {'codes': codes, 'size': api.DEBUG_LOG_FILE.stat().st_size, 'older_file': api.DEBUG_LOG_FILE.with_name(api.DEBUG_LOG_FILE.name + '.1').exists()}
out['res'] = res
'''


class TestTheAcknowledgedLogLinesAreEachOrganisationsOwn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('logs', _LOG_DRIVER)

    def test_a_tenants_acknowledgements_do_not_evict_the_operators(self):
        t = self.r['tenant']
        self.assertEqual(t['codes'], {'200': 60})
        self.assertTrue(t['operators_ack_still_there'], 'the tenant\'s 60 acknowledgements pushed the operator\'s out, and the line that it had cleared alerted again')
        self.assertEqual(t['rows_of_the_tenant'], 40, 'the tenant holds its own 40 (the limit lowered to 40 here)')

    def test_the_acknowledgements_of_a_host_that_is_deleted_stay_the_tenants_and_do_not_use_up_the_operators(self):
        d = self.r['after_the_host_is_deleted']
        self.assertEqual(d['operator_rows'], 4, d)
        self.assertEqual(d['tenant_rows'], 40, d)
        self.assertTrue(d['operators_first_ack_still_there'], d)

    def test_a_key_limited_to_a_group_holds_a_fifth(self):
        k = self.r['limited_key']
        self.assertEqual((k['rows'], k['stamped']), (10, 10), k)


class TestTheDebugLogIsMovedAsideAtASize(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('logs', _LOG_DRIVER)

    def test_the_file_does_not_grow_without_a_bound_and_the_older_one_is_kept(self):
        d = self.r['debug_log']
        self.assertEqual(d['codes'], {'200': 8})
        self.assertTrue(d['older_file'], 'the debug log was never rotated')
        self.assertLessEqual(d['size'], 3000 + 3 * 700, 'the file is at most the size at which it is moved aside and one batch')


# ── smaller things ──────────────────────────────────────────────────────────────────────────────────────────────────────────
class TestAPolicyThatFindsNoRoomSaysSoOnceAnHour(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = _api()

    def test_the_audit_line_is_written_once_for_a_policy_and_not_at_every_cron_fire(self):
        a = self.api
        a.save(a.CONFIG_FILE, {'tenancy_enforced': True})
        a._LOAD_CACHE.clear()
        a.save(a.ROLLOUTS_FILE, {'rollouts': [{'id': 'a%03d' % i, 'state': 'running', 'tenant_gate': 'acme', 'created_by': 'alice'} for i in range(100)]})
        a._LOAD_CACHE.clear()
        audited = []
        real = a.audit_log
        a.audit_log = lambda *args, **kw: audited.append(args[1])
        a._AUTOPATCH_SKIP_AUDITED.clear()
        pol = {'id': 'p-acme', 'name': 'acme patch', 'rings': [{'name': 'all', 'kind': 'ids', 'ids': ['acme1']}], 'tenant_gate': 'acme', 'scope_gate': None, 'reboot': False}
        try:
            for _ in range(5):
                self.assertIsNone(a._autopatch_spawn_rollout(pol, 'alice'))
            self.assertEqual(audited, ['autopatch_rollout_skipped'], 'five cron fires wrote %d lines' % len(audited))
            a._AUTOPATCH_SKIP_AUDITED['p-acme'] -= 4000
            a._autopatch_spawn_rollout(pol, 'alice')
            self.assertEqual(len(audited), 2, 'an hour later it says so again')
            other = dict(pol, id='p-other')
            a._autopatch_spawn_rollout(other, 'alice')
            self.assertEqual(len(audited), 3, 'a second policy is a second line')
        finally:
            a.audit_log = real


class TestTheLimitOfTheScanSchedulesIsCountedUnderTheLock(unittest.TestCase):
    def test_the_count_of_the_pool_sits_inside_the_block_that_adds_the_row(self):
        tree = ast.parse((CGI / 'api.py').read_text())
        fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == 'handle_scan_schedules_create')
        inside = False
        for n in ast.walk(fn):
            if isinstance(n, ast.With) and any(isinstance(i.context_expr, ast.Call) and ast.unparse(i.context_expr.func).endswith('_LockedUpdate')
                                               and 'SCAN_SCHEDULES_FILE' in ast.unparse(i.context_expr) for i in n.items):
                inside = any(isinstance(c, ast.Call) and ast.unparse(c.func) == '_pool_full' for c in ast.walk(n))
        self.assertTrue(inside, 'the limit was counted on a copy that was read before the lock (16 creates at once at 99 of 100 gave 111 to 114)')
        outside = [c for c in ast.walk(fn) if isinstance(c, ast.Call) and ast.unparse(c.func) == 'load' and 'SCAN_SCHEDULES_FILE' in ast.unparse(c)]
        self.assertEqual(outside, [], 'a read of the schedules that is not under the lock is a count that can be stale')


class TestAStoreThatIsCutIsCutForEachOrganisation(unittest.TestCase):
    """`_trim_per_org`: the newest `cap` rows of each organisation, in the order they were in."""

    @classmethod
    def setUpClass(cls):
        cls.api = _api()

    def setUp(self):
        a = self.api
        a.save(a.CONFIG_FILE, {'tenancy_enforced': True})
        a.save(a.DEVICES_FILE, {'web1': {'name': 'web1'}, 'db1': {'name': 'db1'}, 'acme1': {'name': 'acme1', 'tenant': 'acme'}, 'beta1': {'name': 'beta1', 'tenant': 'beta'}})
        a._LOAD_CACHE.clear()

    def test_a_tenant_that_adds_a_lot_does_not_push_the_operators_rows_out(self):
        a = self.api
        rows = [{'n': 0, 'device_id': 'web1'}] + [{'n': i, 'device_id': 'acme1'} for i in range(1, 31)] + [{'n': 31, 'device_id': 'db1'}] + [{'n': i, 'device_id': 'beta1'} for i in range(32, 36)]
        a._trim_per_org(rows, 10)
        self.assertEqual([r['n'] for r in rows if r['device_id'] == 'web1'], [0], 'the operator\'s oldest row is kept')
        self.assertEqual([r['n'] for r in rows if r['device_id'] == 'acme1'], list(range(21, 31)), 'the tenant keeps its newest ten')
        self.assertEqual([r['n'] for r in rows if r['device_id'] == 'beta1'], [32, 33, 34, 35], 'a third organisation is not touched')
        self.assertEqual([r['n'] for r in rows], sorted(r['n'] for r in rows), 'the order is the one the rows were in')

    def test_the_rows_of_one_organisation_that_overflow_are_cut_oldest_first(self):
        a = self.api
        rows = [{'n': i, 'device_id': 'web1'} for i in range(25)]
        self.assertIs(a._trim_per_org(rows, 10), rows, 'the list itself is cut, and returned')
        self.assertEqual([r['n'] for r in rows], list(range(15, 25)))

    def test_nothing_is_done_to_a_list_under_the_cap_and_with_no_tenants_it_is_the_one_list_it_was(self):
        a = self.api
        rows = [{'n': i, 'device_id': 'acme1'} for i in range(5)]
        a._trim_per_org(rows, 10)
        self.assertEqual(len(rows), 5)
        a.save(a.CONFIG_FILE, {})
        a._LOAD_CACHE.clear()
        rows = [{'n': i, 'device_id': 'web1' if i % 2 else 'acme1'} for i in range(30)]
        a._trim_per_org(rows, 10)
        self.assertEqual([r['n'] for r in rows], list(range(20, 30)))

    def test_a_store_that_has_its_own_rule_for_whose_a_row_is_uses_it(self):
        a = self.api
        rows = [{'n': 0, 'who': 'op'}] + [{'n': i, 'who': 'acme'} for i in range(1, 21)]
        a._trim_per_org(rows, 5, owner_of=lambda r, hosts: 'acme' if r['who'] == 'acme' else None)
        self.assertEqual([r['n'] for r in rows], [0] + list(range(16, 21)))

    def test_the_ledger_that_the_guards_of_a_rule_read_is_cut_for_each_organisation(self):
        a = self.api
        mod = a.remediation_handlers_mod
        mod._LEDGER_MAX = 20
        a.save(a.REMEDIATIONS_FILE, {'attempts': []})
        a._LOAD_CACHE.clear()
        rule = {'id': 'op-rule', 'name': 'operator rule'}
        a._record_remediation_attempt(rule, 'web1', 'service_down', 's1', 'queued')
        theirs = {'id': 'acme-rule', 'name': 'acme rule'}
        for i in range(60):
            a._record_remediation_attempt(theirs, 'acme1', 'service_down', 's2', 'suppressed', 'host_cooldown')
        rows = (a.load(a.REMEDIATIONS_FILE) or {}).get('attempts') or []
        self.assertEqual(sum(1 for r in rows if r['rule_id'] == 'op-rule'), 1, 'the attempt of the operator\'s rule is still in the ledger that its cooldown is read from')
        self.assertEqual(sum(1 for r in rows if r['rule_id'] == 'acme-rule'), 20)
        a._LOAD_CACHE.clear()
        ok, why = mod._remediation_guard_ok(dict(rule, host_cooldown_seconds=3600), 'web1', int(a.time.time()))
        self.assertEqual((ok, why), (False, 'host_cooldown'), 'the guard still remembers that the host was fixed a minute ago')

    def test_the_attempts_of_a_host_that_is_deleted_stay_in_the_pool_of_the_organisation_that_made_them(self):
        a = self.api
        mod = a.remediation_handlers_mod
        mod._LEDGER_MAX = 10
        a.save(a.REMEDIATIONS_FILE, {'attempts': []})
        a._LOAD_CACHE.clear()
        rule = {'id': 'op-rule', 'name': 'operator rule'}
        theirs = {'id': 'acme-rule', 'name': 'acme rule'}
        a._record_remediation_attempt(rule, 'web1', 'service_down', 's1', 'queued')
        for i in range(12):
            a._record_remediation_attempt(theirs, 'acme1', 'service_down', 's2', 'suppressed', 'host_cooldown')
        # the tenant deletes the host: the rows of the host are history and stay (host_purge keeps them), and they have to stay the tenant's
        devs = a.load(a.DEVICES_FILE)
        devs.pop('acme1')
        a.save(a.DEVICES_FILE, devs)
        a._LOAD_CACHE.clear()
        for i in range(3):
            a._record_remediation_attempt(rule, 'web1', 'service_down', 's1', 'queued')
        rows = (a.load(a.REMEDIATIONS_FILE) or {}).get('attempts') or []
        self.assertEqual(sum(1 for r in rows if r['rule_id'] == 'op-rule'), 4, 'the operator\'s four attempts are all there')
        self.assertEqual(sum(1 for r in rows if r['rule_id'] == 'acme-rule'), 10)
        self.assertTrue(all(r.get('tenant') == 'acme' for r in rows if r['rule_id'] == 'acme-rule'), 'the organisation is written with the row')

    def test_the_receipts_of_the_autonomy_loop_are_cut_for_each_organisation(self):
        a = self.api
        mod = a.autonomy_ops_handlers_mod
        mod._RECEIPT_MAX = 10
        a.save(a.AUTONOMY_RECEIPTS_FILE, {'receipts': []})
        a._LOAD_CACHE.clear()
        mod._append_receipt({'ts': 1, 'verdict': 'act', 'device_id': 'web1', 'alert_id': 'op-1', 'tenant': 'default', 'action': 'restart'})
        for i in range(30):
            mod._append_receipt({'ts': 10 + i, 'verdict': 'act', 'device_id': 'acme1', 'alert_id': 'ac-%d' % i, 'tenant': 'acme', 'action': 'restart'})
        rows = (a.load(a.AUTONOMY_RECEIPTS_FILE) or {}).get('receipts') or []
        self.assertEqual([r['alert_id'] for r in rows if r['tenant'] == 'default'], ['op-1'], 'the operator\'s receipt is kept')
        self.assertEqual(sum(1 for r in rows if r['tenant'] == 'acme'), 10)


_SECRETS_DRIVER = r'''
res = {}
adm = session('admin', stepped_up=True)
SA = session('alice', stepped_up=True)
devs = get('DEVICES_FILE')
for k in ('web1', 'db1', 'acme1'):
    devs[k].update({'last_seen': now, 'os': 'Debian 12', 'version': '8.0.2'})
put('DEVICES_FILE', devs)


def err(r):
    return [r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None]


cfg = get('CONFIG_FILE')
cfg['secrets_mutes'] = ['f%04d' % i for i in range(1999)]
put('CONFIG_FILE', cfg)
r = call('POST', '/api/secrets/mute', adm, {'fingerprint': 'last-one'})
res['mute_2000th'] = err(r)
r = call('POST', '/api/secrets/mute', adm, {'fingerprint': 'one-too-many'})
res['mute_2001st'] = err(r)
res['mutes_kept'] = len(get('CONFIG_FILE').get('secrets_mutes') or [])
res['mutes_has_the_last_one'] = 'last-one' in (get('CONFIG_FILE').get('secrets_mutes') or [])
r = call('POST', '/api/secrets/mute', adm, {'fingerprint': 'f0001', 'unmute': True})
res['unmute_when_full'] = err(r)

# host mutes: the limit is the organisation's own: the tenant holds 1,000 of them, the operator one
devs = get('DEVICES_FILE')
for i in range(1000):
    devs['ah%04d' % i] = {'name': 'ah%d' % i, 'tenant': 'acme', 'last_seen': now, 'os': 'Debian 12', 'version': '8.0.2'}
put('DEVICES_FILE', devs)
cfg = get('CONFIG_FILE')
cfg['secrets_host_mutes'] = ['ah%04d' % i for i in range(1000)] + ['db1']
put('CONFIG_FILE', cfg)
r = call('POST', '/api/secrets/host-mute', adm, {'device_id': 'web1'})
res['host_mute_operator'] = err(r)
r = call('POST', '/api/secrets/host-mute', SA, {'device_id': 'acme1'})
res['host_mute_tenant'] = err(r)
now_list = get('CONFIG_FILE').get('secrets_host_mutes') or []
res['host_mutes_now'] = [len(now_list), 'web1' in now_list, 'acme1' in now_list]
out['res'] = res
'''


class TestTheMutesOfSecretsAreRefusedAtTheLimitAndNotCut(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('secrets', _SECRETS_DRIVER)

    def test_the_2001st_fingerprint_is_refused_and_the_2000th_is_kept(self):
        self.assertEqual(self.r['mute_2000th'], [200, None])
        self.assertEqual(self.r['mute_2001st'], [400, 'secret mute limit reached'], 'it was answered muted and dropped')
        self.assertEqual(self.r['mutes_kept'], 2000)
        self.assertTrue(self.r['mutes_has_the_last_one'])
        self.assertEqual(self.r['unmute_when_full'][0], 200, 'a full list can still be emptied')

    def test_the_limit_of_host_mutes_is_the_organisations_own(self):
        self.assertEqual(self.r['host_mute_operator'], [200, None], 'the tenant\'s 1,000 mutes used up the operator\'s')
        self.assertEqual(self.r['host_mute_tenant'], [400, 'secret mute limit reached'], 'the tenant\'s own 1,000: refused, and not answered muted and cut')
        self.assertEqual(self.r['host_mutes_now'], [1002, True, False])


def _message_adders(source, filename):
    """`file:function` of each function that adds a message to a ticket: a call of `.append(...)` on something that names 'messages'."""
    tree = ast.parse(source)
    out = {}
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        for n in ast.walk(fn):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == 'append' and "'messages'" in ast.unparse(n.func.value):
                asks = any(isinstance(c, ast.Call) and ast.unparse(c.func).split('.')[-1] == '_ticket_has_room' for c in ast.walk(fn))
                out['%s:%s' % (filename, fn.name)] = out.get('%s:%s' % (filename, fn.name), True) and asks
    return out


class TestEveryAdderOfAMessageAsksForRoom(unittest.TestCase):
    def test_the_scan_finds_a_function_that_adds_a_message_and_whether_it_asks(self):
        asks = "def f(t):\n    if _ticket_has_room(t, 1):\n        t.setdefault('messages', []).append({})\n"
        silent = "def g(t):\n    t.setdefault('messages', []).append({})\n"
        self.assertEqual(_message_adders(asks, 'x.py'), {'x.py:f': True})
        self.assertEqual(_message_adders(silent, 'x.py'), {'x.py:g': False})
        self.assertEqual(_message_adders("def h(rows):\n    rows.append({})\n", 'x.py'), {})

    def test_every_function_that_adds_a_message_to_a_ticket_asks_whether_it_holds_one_more(self):
        found = {}
        for name in ('api.py', 'tickets_handlers.py'):
            found.update(_message_adders((CGI / name).read_text(), name))
        self.assertGreaterEqual(len(found), 5, 'the scan found %d functions that add a message: it measures nothing' % len(found))
        self.assertEqual(sorted(k for k, v in found.items() if not v), [],
                         'these add a message to a ticket and do not ask `_ticket_has_room`: a ticket keeps a bounded number of messages whoever adds one')


class TestEveryWriterOfTheDebugLogRotates(unittest.TestCase):
    def test_nothing_opens_the_file_but_the_helper_that_moves_it_aside(self):
        opened = []
        for path in sorted(CGI.glob('*.py')):
            tree = ast.parse(path.read_text())
            for fn in ast.walk(tree):
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn.name != '_debug_log_open':
                    for n in ast.walk(fn):
                        if isinstance(n, ast.Call) and ast.unparse(n.func) == 'open' and n.args and 'DEBUG_LOG_FILE' in ast.unparse(n.args[0]) and any(
                                isinstance(a, ast.Constant) and a.value in ('a', 'ab', 'w') for a in n.args[1:]):
                            opened.append('%s:%s' % (path.name, fn.name))
        self.assertEqual(sorted(set(opened)), [], 'these open the debug log for writing and go round the rotation')


class TestTheEnrolmentTokensKeepRoomForTheOperator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = _api()

    def test_the_tenants_together_leave_the_last_fifth_of_the_total(self):
        a = self.api
        a.save(a.CONFIG_FILE, {'tenancy_enforced': True})
        a._LOAD_CACHE.clear()
        a.MAX_OPEN_ENROLL_TOKENS, a.MAX_OPEN_ENROLL_TOKENS_TOTAL = 50, 100
        now = int(a.time.time())
        rows = {('h%03d' % i): {'created': now, 'expires': now + 3600, 'tenant': 't%d' % (i % 4)} for i in range(80)}
        a.save(a.ENROLL_TOKENS_FILE, rows)
        a._LOAD_CACHE.clear()
        a._enrol_tenant = lambda: 't9'
        with self.assertRaises(a.HTTPError) as refused:
            a._mint_enroll_token('alice', 3600)
        self.assertEqual(refused.exception.status, 409, 'a tenant is refused when the tenants hold 80 of 100')
        a._enrol_tenant = lambda: ''            # what the real function answers for the operator
        token, _now = a._mint_enroll_token('admin', 3600)
        self.assertTrue(token, 'the operator still has its room')
        a._enrol_tenant = lambda: None
        token, _now = a._mint_enroll_token('admin', 3600)
        self.assertTrue(token, 'and for a caller that has no tenant at all')


if __name__ == '__main__':
    unittest.main()
