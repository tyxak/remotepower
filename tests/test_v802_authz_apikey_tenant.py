#!/usr/bin/env python3
"""8.0.2: an API key that was made before the tenant stamp existed keeps its tenant when the account it names is deleted, renamed or made again.

Keys made since 6.1.1 carry the tenant of the administrator who made them. A key made before that carries none, and its tenant was worked out at every request from its free-text `user` label: the tenant
of the account that has that name at the moment, and the DEFAULT tenant (which is the platform operator's, and an administrator in it sees every tenant) when no account has it. So an account that was
deleted turned its key into an operator's key, an account of the same name made in another tenant (by hand, or by a first sign-in through single sign-on) moved the key there, and the default label `api`
(which no account bears) made every legacy administrator key of a tenant's administrator an operator's key. The management routes told another story: they treated the same key as the default tenant's.

The first use of such a key ties it to a tenant and stores that (`tenant_id`): the tenant of the account its label names at that moment. When tenancy is enforced and no account has that name, nothing says who
made the key, so it is refused: switched off, with the reason on its record (`disabled_reason`) and in the audit log, and the owner makes a new one. With tenancy off nothing changes (every key is the one
organisation's).

What this holds, through the real routes with real keys:

* a legacy key named after an account of a tenant is confined to that tenant, and still is after the account is deleted, and after an account of that name is made in another tenant;
* a legacy key whose label names no account is refused on a tenancy-enforced install (401), is stored as off with the reason, and works on an install without tenancy;
* a legacy key named after an operator account stays the operator's;
* the key list shows the tenant that was stored;
* the ratchet: every function that builds a key record stamps the tenant, and the resolver is the only reader that works out a tenant from a label.
"""
import ast
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_CGI = real_stack.CGI

_DRIVER = r'''
def legacy_key(secret, label, role='admin'):
    kid = add_key(secret, label, role=role, tenant=None)
    keys = get('APIKEYS_FILE')
    keys[kid].pop('tenant_id', None)              # a key made before 6.1.1 has no tenant_id
    put('APIKEYS_FILE', keys)
    return kid

def host_ids(token):
    st, b = call('GET', '/api/devices', token)
    rows = b if isinstance(b, list) else (b or {}).get('devices') or []
    return [st, sorted((r.get('id') or r.get('device_id')) for r in rows if isinstance(r, dict))]

k_bob = legacy_key('K_BOB', 'bob')                 # bob administers the tenant globex (no hosts in the seed)
k_vic = legacy_key('K_VIC', 'vic', role='viewer')  # vic is a viewer of the tenant acme (acme1)
k_api = legacy_key('K_API', 'api')                 # the default label: no account has this name
k_op = legacy_key('K_OP', 'admin')                 # the operator's own account
out['first'] = {'bob': host_ids('K_BOB'), 'vic': host_ids('K_VIC'), 'api': host_ids('K_API'), 'admin': host_ids('K_OP')}
keys = get('APIKEYS_FILE')
out['stored'] = {n: {k: keys[kid].get(k) for k in ('tenant_id', 'active', 'disabled_reason')} for n, kid in (('bob', k_bob), ('vic', k_vic), ('api', k_api), ('admin', k_op))}
# the account bob is deleted; vic is deleted and an account of that name is made in the other tenant
users = get('USERS_FILE')
users.pop('bob', None)
users.pop('vic', None)
users['vic'] = dict(users.get('alice'), tenant_id='globex', role='viewer')
put('USERS_FILE', users)
out['after_the_accounts_change'] = {'bob': host_ids('K_BOB'), 'vic': host_ids('K_VIC')}
st, b = call('GET', '/api/apikeys', SESS['admin'])
out['list'] = {r.get('name'): [r.get('tenant_id'), r.get('active'), r.get('disabled_reason')] for r in (b if isinstance(b, list) else (b or {}).get('keys') or [])}
# an install without tenancy: the default label works and is stamped default
cfg_ = get('CONFIG_FILE')
cfg_['tenancy_enforced'] = False
put('CONFIG_FILE', cfg_)
k_api2 = legacy_key('K_API2', 'api')
out['single_tenant'] = {'status': host_ids('K_API2')[0], 'stored': get('APIKEYS_FILE')[k_api2].get('tenant_id'), 'active': get('APIKEYS_FILE')[k_api2].get('active')}
'''


class TestALegacyKeyKeepsItsTenant(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = real_stack.run(_DRIVER)

    def test_the_operators_own_key_is_the_operators(self):
        """Control: a legacy key named after the operator's account sees every host, so a narrower answer below is the tenant and not a blind instrument."""
        st, ids = self.out['first']['admin']
        self.assertEqual(st, 200)
        self.assertEqual(ids, ['acme1', 'db1', 'web1'])
        self.assertEqual(self.out['stored']['admin']['tenant_id'], 'default')

    def test_a_key_named_after_a_tenants_account_is_that_tenants(self):
        self.assertEqual(self.out['first']['vic'], [200, ['acme1']])
        self.assertEqual(self.out['stored']['vic']['tenant_id'], 'acme')
        self.assertEqual(self.out['first']['bob'][0], 200)
        self.assertEqual(self.out['first']['bob'][1], [])
        self.assertEqual(self.out['stored']['bob']['tenant_id'], 'globex')

    def test_it_stays_that_tenants_when_the_account_is_deleted(self):
        st, ids = self.out['after_the_accounts_change']['bob']
        self.assertEqual((st, ids), (200, []), 'the key of a deleted account of a tenant became the platform operator\'s')

    def test_it_stays_that_tenants_when_an_account_of_the_same_name_is_made_elsewhere(self):
        self.assertEqual(self.out['after_the_accounts_change']['vic'], [200, ['acme1']], 'the key moved to the tenant of the account that now bears its label')

    def test_a_key_whose_label_names_no_account_is_refused_and_switched_off_when_tenancy_is_enforced(self):
        self.assertEqual(self.out['first']['api'][0], 401)
        stored = self.out['stored']['api']
        self.assertEqual((stored['tenant_id'], stored['active']), ('default', False))
        self.assertIn('tenant unknown', stored['disabled_reason'])

    def test_the_key_list_shows_what_was_stored(self):
        lst = self.out['list']
        self.assertEqual(lst['K_BOB'][0], 'globex')
        self.assertEqual(lst['K_VIC'][0], 'acme')
        self.assertEqual(lst['K_API'][1:], [False, self.out['stored']['api']['disabled_reason']])

    def test_with_tenancy_off_the_default_label_works_as_before(self):
        self.assertEqual(self.out['single_tenant'], {'status': 200, 'stored': 'default', 'active': True})


class TestEveryKeyIsMadeWithATenant(unittest.TestCase):
    def test_every_function_that_builds_a_key_record_stamps_the_tenant(self):
        tree = ast.parse((_CGI / 'api.py').read_text(encoding='utf-8'))
        builders = {}
        for fn in ast.walk(tree):
            if isinstance(fn, ast.FunctionDef):
                for d in ast.walk(fn):
                    if isinstance(d, ast.Dict):
                        keys = {k.value for k in d.keys if isinstance(k, ast.Constant)}
                        if 'key_hash' in keys:
                            builders[fn.name] = 'tenant_id' in keys
        print('\nfunctions that build an API key record: %d, %d stamp the tenant' % (len(builders), len([b for b in builders.values() if b])), file=sys.stderr)
        self.assertEqual(sorted(builders), ['handle_apikeys_create', 'handle_apikeys_rotate'])
        self.assertEqual([k for k, v in builders.items() if not v], [], 'a key record is built without a tenant_id')

    def test_the_resolver_ties_a_key_without_a_stamp_to_a_tenant_and_nothing_else_reads_the_label(self):
        tree = ast.parse((_CGI / 'api.py').read_text(encoding='utf-8'))
        fns = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
        names = {n.id for n in ast.walk(fns['verify_token']) if isinstance(n, ast.Name)}
        self.assertTrue({'_legacy_key_tenant', '_stamp_legacy_apikey'} <= names)
        # the fallback of `_caller_effective_tenant` through the label stays for sessions, whose label is the account itself
        self.assertIn('_user_tenant', {n.id for n in ast.walk(fns['_caller_effective_tenant']) if isinstance(n, ast.Name)})

    def test_the_survey_finds_a_planted_builder(self):
        d = ast.parse("def f():\n    return {'key_hash': 1, 'user': 'x'}\n")
        found = {fn.name: 'tenant_id' in {k.value for dd in ast.walk(fn) if isinstance(dd, ast.Dict) for k in dd.keys if isinstance(k, ast.Constant)} for fn in ast.walk(d) if isinstance(fn, ast.FunctionDef)}
        self.assertEqual(found, {'f': False})


if __name__ == '__main__':
    unittest.main()
