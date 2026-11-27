#!/usr/bin/env python3
"""8.0.2: the rules and settings that belong to the whole installation are the platform operator's, not a tenant's and not those of a key limited to part of the fleet.

SNMP trap rules. A rule maps an OID prefix (and optionally a value) to a severity, or to `ignore`, and a rule with no host id applies to the traps of EVERY host of every tenant. The routes asked for
an administrator and nothing more (the handler's own comment said "instance-wide, so admin-gated rather than tenant-scoped"), so a tenant's administrator made a rule that silenced the operator's
`linkDown` traps (201), changed or deleted the operator's rules, and read the whole rule set. The global log rules, the custom checks and `/api/config` answer such a caller with a 403; the trap rules
were the one instance-wide rule store without it. Now the route table (`_PLATFORM_ROUTES`) refuses a tenant's users on every method, and a key or role limited to part of the fleet makes, changes and
deletes only a rule that names one host of its own (a rule with no host id is a 403 `beyond_key_scope`).

What this holds, with real sessions and keys through the real route table (`tests/real_stack.py`):

* the operator makes, lists, tests, changes and deletes rules (the control);
* a tenant's administrator, a tenant's viewer and another tenant's administrator get 403 on the list, create, dry run, change and delete, and the store afterwards holds exactly the operator's rules;
* a key limited to the group `prod` makes a rule for a host of that group, is refused a rule with no host id and a rule for a host outside its scope, and may not change or delete a rule that applies to
  every host;
* the route table covers every route that writes the trap rule store (a route added later that does is on the list or fails the build).
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_DRIVER = r'''
add_key('SKEY', 'svc', scope={'type': 'groups', 'values': ['prod']})      # an administrator key limited to the group prod (web1 and acme1)
FLEET = {'oid_prefix': '1.3.6.1.6.3.1.1.5', 'severity': 'ignore', 'name': 'op-fleet'}                    # no host id: every host's traps
r = call('POST', '/api/snmp/trap-rules', SESS['admin'], FLEET)
fleet_id = (r[1] or {}).get('rule', {}).get('id')
r2 = call('POST', '/api/snmp/trap-rules', SESS['admin'], {'oid_prefix': '1.3.6.1.4.1.318', 'severity': 'high', 'device_id': 'web1', 'name': 'op-web1'})
web1_id = (r2[1] or {}).get('rule', {}).get('id')
out['operator_made'] = [r[0], r2[0]]
res = {}
for who, tok in (('tenant_admin', SESS['alice']), ('tenant_viewer', SESS['vic']), ('other_tenant_admin', SESS['bob'])):
    res[who] = {
        'list': call('GET', '/api/snmp/trap-rules', tok)[0],
        'create': call('POST', '/api/snmp/trap-rules', tok, {'oid_prefix': '1.3.6.1.6.3.1.1.5', 'severity': 'ignore', 'name': 'mine'})[0],
        'create_for_own_host': call('POST', '/api/snmp/trap-rules', tok, {'oid_prefix': '1.3.6.1.6.3.1.1.5', 'severity': 'ignore', 'device_id': 'acme1', 'name': 'mine1'})[0],
        'test': call('POST', '/api/snmp/trap-rules/test', tok, {'oid': '1.3.6.1.6.3.1.1.5.3'})[0],
        'patch': call('PATCH', '/api/snmp/trap-rules/%s' % fleet_id, tok, {'oid_prefix': '1.3', 'severity': 'ignore', 'name': 'taken'})[0],
        'delete': call('DELETE', '/api/snmp/trap-rules/%s' % fleet_id, tok)[0],
    }
out['tenant'] = res
SK = 'SKEY'
mine = call('POST', '/api/snmp/trap-rules', SK, {'oid_prefix': '1.3.6.1.4.1.318', 'severity': 'low', 'device_id': 'web1', 'name': 'key-web1'})
mine_id = ((mine[1] or {}).get('rule') or {}).get('id')
out['key'] = {
    'create_for_a_host_in_scope': mine[0],
    'create_fleet_wide': [call('POST', '/api/snmp/trap-rules', SK, {'oid_prefix': '1.3', 'severity': 'ignore', 'name': 'k-fleet'})[0],
                          (call('POST', '/api/snmp/trap-rules', SK, {'oid_prefix': '1.3', 'severity': 'ignore', 'name': 'k-fleet'})[1] or {}).get('code')],
    'create_for_a_host_outside': call('POST', '/api/snmp/trap-rules', SK, {'oid_prefix': '1.3', 'severity': 'ignore', 'device_id': 'db1', 'name': 'k-db1'})[0],
    'patch_a_fleet_wide_rule': call('PATCH', '/api/snmp/trap-rules/%s' % fleet_id, SK, {'oid_prefix': '1.3', 'severity': 'ignore', 'name': 'taken'})[0],
    'delete_a_fleet_wide_rule': call('DELETE', '/api/snmp/trap-rules/%s' % fleet_id, SK)[0],
    'widen_its_own_rule_to_every_host': call('PATCH', '/api/snmp/trap-rules/%s' % mine_id, SK, {'oid_prefix': '1.3.6.1.4.1.318', 'severity': 'low', 'name': 'key-web1'})[0],
    'change_its_own_rule': call('PATCH', '/api/snmp/trap-rules/%s' % mine_id, SK, {'oid_prefix': '1.3.6.1.4.1.318', 'severity': 'medium', 'device_id': 'web1', 'name': 'key-web1'})[0],
    'delete_its_own_rule': call('DELETE', '/api/snmp/trap-rules/%s' % mine_id, SK)[0],
}
out['rules_after'] = sorted(r.get('name') for r in (get('SNMP_TRAP_RULES_FILE') or {}).get('rules', []))
# the operator, the control: list, dry run, change, delete
out['operator'] = {
    'list': call('GET', '/api/snmp/trap-rules', SESS['admin'])[0],
    'test': call('POST', '/api/snmp/trap-rules/test', SESS['admin'], {'oid': '1.3.6.1.6.3.1.1.5.3'})[0],
    'patch': call('PATCH', '/api/snmp/trap-rules/%s' % web1_id, SESS['admin'], {'oid_prefix': '1.3.6.1.4.1.318', 'severity': 'critical', 'device_id': 'web1', 'name': 'op-web1'})[0],
    'delete': call('DELETE', '/api/snmp/trap-rules/%s' % web1_id, SESS['admin'])[0],
}
# every route that is routed to a handler that writes the trap rule store, and what the platform table says of it
import ast as _ast
rows = []
for (method, path), fn in api._build_exact_routes().items():
    if 'trap_rule' in fn.__name__:
        rows.append([method or '*', path, api._platform_route(path, method or 'GET')])
for kind, methods, a, b, name, _src in api._PATTERN_ROUTE_DEFS:
    if 'trap_rule' in name:
        path = a + ('{}' + b if kind == 'pat' else '')
        for m in (methods or ('GET', 'POST', 'PATCH', 'DELETE')):
            rows.append([m, path, api._platform_route(path.replace('{}', 'x'), m)])
out['routes'] = rows
'''


class TestTheTrapRulesAreThePlatformOperators(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = real_stack.run(_DRIVER)

    def test_the_operator_still_manages_the_rules(self):
        """Control: the instrument can make a rule, list it, test it, change it and delete it."""
        self.assertEqual(self.out['operator_made'], [201, 201])
        self.assertEqual(self.out['operator'], {'list': 200, 'test': 200, 'patch': 200, 'delete': 200})

    def test_a_tenants_user_is_refused_on_every_route(self):
        for who, rows in self.out['tenant'].items():
            for action, status in rows.items():
                self.assertEqual(status, 403, (who, action, 'a tenant read or changed the rules that classify every tenant\'s traps'))

    def test_the_store_holds_what_the_operator_made_and_nothing_a_tenant_tried(self):
        left = self.out['rules_after']
        self.assertIn('op-fleet', left)
        for tenant_name in ('mine', 'mine1', 'taken'):
            self.assertNotIn(tenant_name, left)

    def test_a_key_limited_to_a_group_makes_rules_for_its_own_hosts_only(self):
        k = self.out['key']
        self.assertEqual(k['create_for_a_host_in_scope'], 201)
        self.assertEqual(k['create_fleet_wide'], [403, 'beyond_key_scope'])
        self.assertEqual(k['create_for_a_host_outside'], 403)      # a host of its own tenant that its scope does not reach (another tenant's host is a 404)
        self.assertEqual(k['change_its_own_rule'], 200)
        self.assertEqual(k['delete_its_own_rule'], 200)

    def test_a_key_limited_to_a_group_cannot_widen_or_take_a_fleet_wide_rule(self):
        k = self.out['key']
        self.assertEqual(k['patch_a_fleet_wide_rule'], 403)
        self.assertEqual(k['delete_a_fleet_wide_rule'], 403)
        self.assertEqual(k['widen_its_own_rule_to_every_host'], 403)
        self.assertIn('op-fleet', self.out['rules_after'], 'the operator\'s rule that applies to every host was changed or deleted')

    def test_every_route_of_the_trap_rules_is_a_platform_route(self):
        rows = self.out['routes']
        self.assertGreaterEqual(len(rows), 5, rows)
        uncovered = [r for r in rows if r[2] is None]
        print('\ntrap-rule routes: %d, %d in the platform table' % (len(rows), len(rows) - len(uncovered)), file=sys.stderr)
        self.assertEqual(uncovered, [], 'a route of the trap rules is outside _PLATFORM_ROUTES: a tenant\'s administrator reaches it')


if __name__ == '__main__':
    unittest.main()
