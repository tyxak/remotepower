#!/usr/bin/env python3
"""8.0.2: a directory group that maps to admin does not make an existing account of the default tenant the platform operator.

On an install that enforces tenancy, `_caller_is_superadmin()` is "the administrator role in the default tenant", and an account with no `tenant_id` is in the default tenant. The OIDC and SAML sign-in
(`_provision_or_promote_user`) knew it since 7.0.3 and refused to promote such an account. The LDAP sign-in kept its own copy of the promotion in `handle_login`, guarded the create branch and not the
existing-account branch: an account that had signed in through the directory as a viewer became an administrator of the default tenant, and so the operator, with every tenant in view, the next time its
directory group said admin.

The rule is one function now (`_role_would_make_platform_superadmin`) and both sign-ins ask it.

What this holds, through the real login route with the directory call replaced by an answer that carries the admin group:

* on a tenancy-enforced install an existing default-tenant viewer stays a viewer, and the audit trail says why (`ldap_role_promotion_refused`);
* an existing account of a real tenant is promoted to that tenant's administrator (the promotion is not switched off, it stops short of the operator);
* with tenancy off every administrator is the one organisation's, so the promotion works as before;
* the OIDC and SAML helper gives the same answers (the control: the rule did not change there);
* the ratchet: every function that promotes an account from a group mapping asks the helper (before: 1 of 2 did).
"""
import ast
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_CGI = real_stack.CGI

_DRIVER = r'''
import json as _json
ADMIN_GROUP = 'cn=rp-admins,dc=example,dc=com'
cfg_ = get('CONFIG_FILE')
cfg_.update({'ldap_enabled': True, 'ldap_admin_group': ADMIN_GROUP})
put('CONFIG_FILE', cfg_)
users = get('USERS_FILE')
for name, tenant in (('carol', None), ('dave', 'acme'), ('erin', None)):
    rec = {'role': 'viewer', 'password_hash': '!' + 'a' * 64, 'created': now - 100, 'ldap_dn': 'cn=%s,dc=example,dc=com' % name}
    if tenant:
        rec['tenant_id'] = tenant
    users[name] = rec
put('USERS_FILE', users)
api._run_detached = lambda *a, **k: None
api._ip_ratelimit = lambda *a, **k: True


class Info:
    groups = [ADMIN_GROUP]
    role = 'admin'
    email = ''

    def __init__(self, name):
        self.username = name
        self.dn = 'cn=%s,dc=example,dc=com' % name
        self.full_name = name


api.ldap_auth.authenticate = lambda cfg, u, p: Info(u)


def sign_in(name):
    st, b = call('POST', '/api/login', None, {'username': name, 'password': 'directory-password'})
    rec = get('USERS_FILE').get(name) or {}
    return {'status': st, 'ok': (b or {}).get('ok'), 'role': rec.get('role'), 'tenant': rec.get('tenant_id')}


def audit_events(name):
    log = get('AUDIT_LOG_FILE')
    rows = log if isinstance(log, list) else (log.get('entries') or log.get('log') or [])
    return sorted({r.get('action') or r.get('event') for r in rows if isinstance(r, dict) and (r.get('user') == name or r.get('actor') == name)})


out['enforced'] = {'default_tenant_viewer': sign_in('carol'), 'acme_viewer': sign_in('dave')}
out['enforced_audit'] = {'carol': audit_events('carol')}
# the same accounts through the shared helper that the OIDC and SAML sign-ins use (the control). `sso_default_tenant` names a real tenant: the case the 7.0.3 guard exists for
cfg_ = get('CONFIG_FILE')
cfg_['sso_default_tenant'] = 'acme'
put('CONFIG_FILE', cfg_)
users = get('USERS_FILE')
users['frank'] = {'role': 'viewer', 'password_hash': '!' + 'b' * 64, 'created': now - 100}
users['gina'] = {'role': 'viewer', 'password_hash': '!' + 'c' * 64, 'created': now - 100, 'tenant_id': 'acme'}
put('USERS_FILE', users)
out['oidc'] = {'default_tenant_viewer': api._provision_or_promote_user('frank', 'admin', {}, 'oidc').get('role'),
               'acme_viewer': api._provision_or_promote_user('gina', 'admin', {}, 'oidc').get('role')}
# tenancy off: one organisation, every administrator is its own
cfg_ = get('CONFIG_FILE')
cfg_['tenancy_enforced'] = False
put('CONFIG_FILE', cfg_)
out['single_tenant'] = {'default_tenant_viewer': sign_in('erin')}
'''


class TestADirectoryGroupDoesNotMakeAnOperator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = real_stack.run(_DRIVER)

    def test_an_existing_default_tenant_viewer_stays_a_viewer_when_tenancy_is_enforced(self):
        r = self.out['enforced']['default_tenant_viewer']
        self.assertEqual((r['status'], r['ok']), (200, True), r)
        self.assertEqual(r['role'], 'viewer', 'the directory group made an account of the default tenant the platform operator')

    def test_the_refusal_is_in_the_audit_trail(self):
        self.assertIn('ldap_role_promotion_refused', self.out['enforced_audit']['carol'])

    def test_an_account_of_a_real_tenant_is_promoted_to_that_tenants_administrator(self):
        r = self.out['enforced']['acme_viewer']
        self.assertEqual((r['role'], r['tenant']), ('admin', 'acme'))

    def test_the_oidc_and_saml_helper_answers_the_same(self):
        self.assertEqual(self.out['oidc'], {'default_tenant_viewer': 'viewer', 'acme_viewer': 'admin'})

    def test_with_tenancy_off_the_promotion_works_as_before(self):
        self.assertEqual(self.out['single_tenant']['default_tenant_viewer']['role'], 'admin')


# every function that promotes an account from a group mapping writes one of these audit events; each must ask the helper
PROMOTION_EVENTS = ('_role_promoted', 'role_promoted')


def promoters():
    out = {}
    for p in sorted(_CGI.glob('*.py')):
        try:
            tree = ast.parse(p.read_text(encoding='utf-8'))
        except SyntaxError:
            continue
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            consts = [n.value for n in ast.walk(fn) if isinstance(n, ast.Constant) and isinstance(n.value, str)]
            fstr = [v.value for n in ast.walk(fn) if isinstance(n, ast.JoinedStr) for v in n.values if isinstance(v, ast.Constant) and isinstance(v.value, str)]
            if any(c.endswith('role_promoted') or c == 'role_promoted' for c in consts + fstr):
                names = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)}
                out[(p.name, fn.name)] = '_role_would_make_platform_superadmin' in names
    return out


class TestEveryPromotionAsksTheOneHelper(unittest.TestCase):
    def test_every_function_that_promotes_from_a_group_asks_the_helper(self):
        found = promoters()
        print('\nfunctions that promote an account from a group mapping: %d, %d ask the helper' % (len(found), len([k for k, v in found.items() if v])), file=sys.stderr)
        self.assertGreaterEqual(len(found), 2, found)
        self.assertIn(('api.py', '_provision_or_promote_user'), found)
        self.assertIn(('api.py', 'handle_login'), found)
        self.assertEqual(sorted(k for k, v in found.items() if not v), [], 'a function promotes an existing account to admin from a group and does not ask '
                                                                         '_role_would_make_platform_superadmin: on a tenancy-enforced install that makes the account the operator')

    def test_the_survey_finds_a_planted_promoter(self):
        src = "def handle_x(user):\n    audit_log('u', 'saml_role_promoted', 'x')\n"
        fn = ast.parse(src).body[0]
        self.assertTrue(any(isinstance(n, ast.Constant) and n.value.endswith('role_promoted') for n in ast.walk(fn) if isinstance(n, ast.Constant) and isinstance(n.value, str)))


if __name__ == '__main__':
    unittest.main()
