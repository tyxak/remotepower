#!/usr/bin/env python3
"""8.0.2: a key limited to part of the fleet is not the platform operator. The settings of the whole installation are not its to change.

The scope of an administrator's key confines what the key reaches: the hosts it sees, the keys and roles it makes, the rollouts and rules it sets going. The settings of the installation were left out:
the Threat Intel page refused such a key its settings on the read side (`_is_operator` asks `_caller_scope() is None`) while `POST /api/ip-intel/settings`, `lookup`, `ignore`, `edge-test` and the
edge list's `preview` and `sync` answered it 200 (they asked for an administrator and for the platform operator on a multi-tenant install, and no more), so a key limited to one group changed the
provider keys, switched blocking and reporting on for every host and synced the account's Cloudflare list. The same key could save `POST /api/config` (the destinations of every alert and report,
the proxy trust, maintenance mode) and every handler behind `_require_platform_operator` and `require_instance_admin_auth`: where reports go, the AI provider and its key, the signing key, the
metrics push target, the Terraform run on the server. A destination of its own choosing is how a key limited to one group reads the data of every host.

The question was asked in seven places and answered differently: five modules kept a copy of "is this the operator" (three left out the scope), twelve more asked the tenancy half inline, and the two
shared helpers asked only that. Now `_caller_is_platform_operator` is the one yes/no, `_refuse_instance_wide_for_limited_caller` the one refusal (a 403 with `code: beyond_key_scope`, as for every
other request for more than the key has), `_require_platform_operator` (and so `require_instance_admin_auth`) calls it, and each inline asker adds it after its own tenancy test.

What this holds, with real sessions and keys through the real route table (`tests/real_stack.py`):

* the operator and an administrator key with no scope still reach every route below (they are past the gate: whatever they get is not the refusal);
* a key limited to the group `prod` gets 403 `beyond_key_scope` on every one of them, and a tenant's administrator gets 403 as before;
* the settings of the Threat Intel page are unchanged after the key's attempt;
* a read is not touched: the key still opens the Threat Intel page (without the settings);
* the ratchets, with their ratios: every function that tests the tenancy and the platform operator inline also asks the scope question or is listed with the reason; the five copies of the operator
  question are one call; the shared helper calls the refusal.
"""
import ast
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_CGI = real_stack.CGI

# (method, path, body): instance-wide writers that answer without side effects outside the scratch directory when the gate lets the caller in
ROUTES = [
    ('POST', '/api/ip-intel/settings', {'block_enabled': True, 'report_enabled': True}),      # a change the page keeps, so "changed nothing" means something
    ('POST', '/api/ip-intel/lookup', {'ip': '203.0.113.9'}),
    ('POST', '/api/ip-intel/ignore', {'ip': '203.0.113.9'}),
    ('POST', '/api/ip-intel/edge-test', {}),
    ('POST', '/api/ip-intel/edge-list/preview', {}),
    ('POST', '/api/ip-intel/edge-list/sync', {}),
    ('POST', '/api/config', {}),
    ('POST', '/api/ai/config', {}),
    ('PUT', '/api/metrics/push/config', {}),
    ('POST', '/api/detections/rules', {}),
    ('POST', '/api/traffic/config', {}),
    ('POST', '/api/news-watch/config', {}),
    ('POST', '/api/tickets/sla', {}),
    ('POST', '/api/status-token', {}),
    ('POST', '/api/provisioning/blueprints/none/run', {}),
]

_DRIVER = r'''
import json as _json
ROUTES = %s
cfg_ = get('CONFIG_FILE')
cfg_.update({'traffic_module_enabled': True, 'detections_module_enabled': True})      # two modules that are off by default hide their handlers behind a 404
put('CONFIG_FILE', cfg_)
add_key('SKEY', 'svc', scope={'type': 'groups', 'values': ['prod']})      # an administrator key limited to the group prod
add_key('WIDE', 'boss')                                                  # an administrator key with no scope
# the callers that must change nothing go first: what the operator saves is read back as the key's doing otherwise
who = {'scoped_key': 'SKEY', 'tenant_admin': SESS['alice'], 'operator': SESS['admin'], 'unscoped_key': 'WIDE'}
res = {}
for name, tok in who.items():
    if name == 'operator':
        pol = (get('CONFIG_FILE') or {}).get('ip_intel') or {}
        out['ip_intel_after_the_refused'] = {k: pol.get(k) for k in ('block_enabled', 'report_enabled')}
    rows = {}
    for method, path, body in ROUTES:
        st, b = call(method, path, tok, body)
        rows['%%s %%s' %% (method, path)] = [st, (b or {}).get('code') if isinstance(b, dict) else None]
    res[name] = rows
out['res'] = res
st, b = call('GET', '/api/ip-intel', 'SKEY')
out['key_reads_the_page'] = [st, (b or {}).get('operator'), bool((b or {}).get('settings'))]
pol = (get('CONFIG_FILE') or {}).get('ip_intel') or {}
out['ip_intel_after_the_operator'] = {k: pol.get(k) for k in ('block_enabled', 'report_enabled')}
''' % repr(ROUTES)


class TestAKeyLimitedToPartOfTheFleetIsNotTheOperator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = real_stack.run(_DRIVER)
        cls.res = cls.out['res']

    def test_the_operator_and_an_unscoped_key_are_past_the_gate(self):
        """Control: what they get is not the refusal, so a refusal elsewhere is not a blind instrument."""
        for who in ('operator', 'unscoped_key'):
            for route, (status, code) in self.res[who].items():
                self.assertNotEqual(code, 'beyond_key_scope', (who, route))
                self.assertNotEqual(status, 401, (who, route))
            # at least the settings save answers 200 for both
            self.assertEqual(self.res[who]['POST /api/ip-intel/settings'][0], 200, who)

    def test_a_key_limited_to_a_group_is_refused_on_every_route(self):
        for route, (status, code) in self.res['scoped_key'].items():
            self.assertEqual((status, code), (403, 'beyond_key_scope'), (route, 'a key limited to part of the fleet changed the settings of the whole installation'))

    def test_a_tenants_administrator_is_still_refused(self):
        for route, (status, _code) in self.res['tenant_admin'].items():
            self.assertEqual(status, 403, route)

    def test_the_key_changed_nothing_on_the_threat_intel_page(self):
        after = self.out['ip_intel_after_the_refused']
        self.assertFalse(after.get('block_enabled'), after)
        self.assertFalse(after.get('report_enabled'), after)

    def test_the_instrument_can_see_a_change(self):
        """Control: the same request from the operator is kept, so "nothing changed" above is not an empty body."""
        after = self.out['ip_intel_after_the_operator']
        self.assertTrue(after.get('block_enabled') and after.get('report_enabled'), after)

    def test_a_read_is_not_touched(self):
        st, operator, has_settings = self.out['key_reads_the_page']
        self.assertEqual(st, 200)
        self.assertFalse(operator)
        self.assertFalse(has_settings)


# ── the ratchets ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

# a function that asks the tenancy question inline (`_tenancy_enforced` and `_caller_is_superadmin`) without asking whether the caller is limited to part of the fleet: listed with the reason
READS_AND_THE_QUESTION_ITSELF = {
    ('api.py', '_tenant_gate'): 'the tenant helper itself: it gates reads of hosts, not instance settings',
    ('api.py', 'handle_integrations_list'): 'a read: what a tenant sees of the integrations is cut down, a limited key of the organisation keeps the organisation\'s page',
    ('api.py', 'handle_config_get'): 'a read: the settings with the secrets removed, cut down for a tenant; the organisation\'s own page',
}
ASKS_SCOPE = {'_caller_scope', '_refuse_instance_wide_for_limited_caller', '_refuse_beyond_caller_scope', '_refuse_beyond_scope', '_caller_is_platform_operator'}


def inline_askers():
    """{(module, function): asks the scope question too} for every function of the server that names `_tenancy_enforced` and `_caller_is_superadmin`."""
    out = {}
    for p in sorted(_CGI.glob('*.py')):
        try:
            tree = ast.parse(p.read_text(encoding='utf-8'))
        except SyntaxError:
            continue
        for fn in ast.walk(tree):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)}
                if '_tenancy_enforced' in names and '_caller_is_superadmin' in names:
                    out[(p.name, fn.name)] = bool(names & ASKS_SCOPE)
    return out


class TestEveryAskerOfTheOperatorQuestionAsksItWhole(unittest.TestCase):
    def test_every_inline_asker_asks_the_scope_question_or_is_listed(self):
        askers = inline_askers()
        missing = sorted(k for k, asks in askers.items() if not asks and k not in READS_AND_THE_QUESTION_ITSELF)
        print('\nfunctions that ask the tenancy question inline: %d, %d ask the scope question too, %d listed with the reason' % (
            len(askers), len([k for k, a in askers.items() if a]), len([k for k in askers if k in READS_AND_THE_QUESTION_ITSELF and not askers[k]])), file=sys.stderr)
        self.assertEqual(missing, [], 'these functions ask whether the caller is a tenant\'s user and not whether the key is limited to part of the fleet: add '
                                      '`_refuse_instance_wide_for_limited_caller()` after the tenancy test (or call `_caller_is_platform_operator()`), or list the function with the reason')
        for k in READS_AND_THE_QUESTION_ITSELF:
            self.assertIn(k, askers, f'{k} no longer asks the tenancy question inline: take it off the list')
            self.assertFalse(askers[k], f'{k} asks the scope question now: take it off the list')

    def test_the_copies_of_the_operator_question_are_one_call(self):
        copies = []
        for p in sorted(_CGI.glob('*.py')):
            tree = ast.parse(p.read_text(encoding='utf-8'))
            for fn in ast.walk(tree):
                if isinstance(fn, ast.FunctionDef) and fn.name in ('_is_operator', '_caller_is_operator'):
                    calls = {n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)}
                    copies.append((p.name, fn.name, '_caller_is_platform_operator' in calls))
        print('\ncopies of the operator question: %d, %d call the one helper' % (len(copies), len([c for c in copies if c[2]])), file=sys.stderr)
        self.assertGreaterEqual(len(copies), 5, copies)
        self.assertEqual([c for c in copies if not c[2]], [], 'a module keeps its own copy of "is this the platform operator": call A._caller_is_platform_operator()')

    def test_the_shared_helper_calls_the_refusal(self):
        tree = ast.parse((_CGI / 'api.py').read_text(encoding='utf-8'))
        fns = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
        names = lambda f: {n.id for n in ast.walk(f) if isinstance(n, ast.Name)}  # noqa: E731
        self.assertIn('_refuse_instance_wide_for_limited_caller', names(fns['_require_platform_operator']))
        self.assertIn('_refuse_instance_wide_for_limited_caller', names(fns['handle_config_save']))
        self.assertIn('require_instance_admin_auth', {n.name for n in fns.values()})
        self.assertIn('_require_platform_operator', names(fns['require_instance_admin_auth']))

    def test_the_survey_finds_a_planted_asker(self):
        src = 'def handle_x():\n    if A._tenancy_enforced() and not A._caller_is_superadmin():\n        A.respond(403, {})\n'
        fn = ast.parse(src).body[0]
        names = {n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)}
        self.assertTrue({'_tenancy_enforced', '_caller_is_superadmin'} <= names)
        self.assertFalse(names & ASKS_SCOPE)


if __name__ == '__main__':
    unittest.main()
