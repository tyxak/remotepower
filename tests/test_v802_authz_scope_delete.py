#!/usr/bin/env python3
"""8.0.2: a key limited to part of the fleet removes only what stays inside that part. The delete of a rule, a policy, a window and a rollout asked nothing.

Four kinds of object are made now and act later, on the hosts a stored selector names, so each carries the scope of the key that made it (`scope_gate`). The edit and the run of each asked it
(`_refuse_object_beyond_scope`): a key limited to the group prod could not change or run the rule, the auto-patch policy, the maintenance window or the rollout that a person with no limit made.
The delete of the same four did not. The same key removed the rule that pages for every host, the policy that patches the fleet, the window that holds the alerts of a change, and the record of a
rollout: the integrity of the operator's configuration, from a key that is confined to one group. Pausing and cancelling a rollout stay open on purpose (they only stop it).

What this holds, with real keys and sessions through the real route table (`tests/real_stack.py`):

* a key limited to the group prod deletes the four objects that carry no stamp (a person's, which reach every host) with 403 `beyond_key_scope` and every one of them is still there;
* the same key deletes the four objects it made itself (they carry its stamp, inside its scope), and a key with no scope and a person delete anything;
* the cancel of a rollout that reaches more stays open to the key, as it was;
* the class, read from the syntax tree: every function that writes one of the four stores of stamped objects stamps the scope (it makes the object), asks it (`_refuse_object_beyond_scope`), or is
  listed with its reason. The ratio is in the failure message; the list can only shrink.
"""
import ast
import collections
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_CGI = real_stack.CGI

_DRIVER = r'''
GROUPS = lambda *v: {'type': 'groups', 'values': list(v)}
add_key('SKEY', 'svc', scope=GROUPS('prod'))          # an administrator key limited to the group prod
add_key('WIDE', 'boss')                                # an administrator key with no scope
find = lambda attr, key, ident: next((r for r in (get(attr).get(key) or []) if isinstance(r, dict) and r.get('id') == ident), None)
code = lambda r: (r[1] or {}).get('code') if isinstance(r[1], dict) else None

mk_rule = lambda tok, name: call('POST', '/api/automation/rules', tok, {'name': name, 'match': {'events': ['device_offline']}, 'actions': [{'type': 'mute_alert'}], 'cooldown_seconds': 0})[1]['id']
mk_policy = lambda tok, name, group: call('POST', '/api/autopatch', tok, {'name': name, 'cron': '* * * * *', 'target': {'type': 'group', 'value': group}})[1]['id']
mk_window = lambda tok: call('POST', '/api/maintenance', tok, {'scope': 'global', 'reason': 'probe', 'cron': '* * * * *', 'duration': 3600})[1]['window']['id']
mk_roll = lambda tok, name: call('POST', '/api/rollouts', tok, {'name': name, 'action': 'upgrade', 'rings': [{'name': 'one', 'selector': {'type': 'ids', 'ids': ['web1', 'db1']}}]})[1]['rollout']['id']

# kind: (store, list key, delete path, maker of one that a person with no limit made, maker of one that the key made)
KINDS = {
    'rule':    ('RULES_FILE', 'rules', '/api/automation/rules/%s', lambda tok: mk_rule(tok, 'rule')),
    'policy':  ('AUTOPATCH_FILE', 'policies', '/api/autopatch/%s', lambda tok: mk_policy(tok, 'policy', 'prod' if tok == 'SKEY' else 'dev')),
    'window':  ('MAINT_FILE', 'windows', '/api/maintenance/%s', lambda tok: mk_window(tok)),
    'rollout': ('ROLLOUTS_FILE', 'rollouts', '/api/rollouts/%s', lambda tok: mk_roll(tok, 'rollout')),
}
res = {}
for kind, (store, key, path, make) in KINDS.items():
    person = make(SESS['admin'])           # a person's: no stamp, reaches every host
    wide = make('WIDE')
    own = make('SKEY')                     # the key's: stamped with its scope
    row = {'stamps': [find(store, key, person).get('scope_gate'), find(store, key, own).get('scope_gate')]}
    r = call('DELETE', path % person, 'SKEY')
    row['key_deletes_a_persons'] = [r[0], code(r), bool(find(store, key, person))]
    r = call('DELETE', path % wide, 'SKEY')
    row['key_deletes_an_unscoped_keys'] = [r[0], code(r), bool(find(store, key, wide))]
    r = call('DELETE', path % own, 'SKEY')
    row['key_deletes_its_own'] = [r[0], bool(find(store, key, own))]
    r = call('DELETE', path % wide, 'WIDE')
    row['unscoped_key_deletes_its_own'] = [r[0], bool(find(store, key, wide))]
    r = call('DELETE', path % person, SESS['admin'])
    row['person_deletes_a_persons'] = [r[0], bool(find(store, key, person))]
    res[kind] = row
# the cancel of a rollout that reaches more stays open to the key
roll = mk_roll(SESS['admin'], 'to cancel')
r = call('POST', '/api/rollouts/%s/cancel' % roll, 'SKEY', {})
out['cancel_open'] = [r[0], (find('ROLLOUTS_FILE', 'rollouts', roll) or {}).get('state')]
out['res'] = res
'''


class TestAKeyRemovesOnlyWhatStaysInsideItsScope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = real_stack.run(_DRIVER)
        cls.res = cls.out['res']

    def test_the_driver_made_the_objects_with_and_without_a_stamp(self):
        """Control: a person's objects carry no stamp and the key's carry its scope, so the refusals below are about the stamp and not about an object that was never made."""
        self.assertEqual(sorted(self.res), ['policy', 'rollout', 'rule', 'window'])
        for kind, row in self.res.items():
            person, own = row['stamps']
            self.assertIsNone(person, kind)
            self.assertEqual(own, {'type': 'groups', 'values': ['prod']}, kind)

    def test_a_key_limited_to_a_group_cannot_delete_what_reaches_every_host(self):
        for kind, row in self.res.items():
            status, code, still_there = row['key_deletes_a_persons']
            self.assertEqual((status, code), (403, 'beyond_key_scope'), (kind, 'a key limited to one group deleted what reaches every host'))
            self.assertTrue(still_there, kind)
            status, code, still_there = row['key_deletes_an_unscoped_keys']
            self.assertEqual((status, code), (403, 'beyond_key_scope'), kind)
            self.assertTrue(still_there, kind)

    def test_a_key_deletes_what_it_made_itself(self):
        for kind, row in self.res.items():
            status, still_there = row['key_deletes_its_own']
            self.assertEqual(status, 200, kind)
            self.assertFalse(still_there, kind)

    def test_a_key_with_no_limit_and_a_person_delete_anything(self):
        for kind, row in self.res.items():
            self.assertEqual(row['unscoped_key_deletes_its_own'], [200, False], kind)
            self.assertEqual(row['person_deletes_a_persons'], [200, False], kind)

    def test_cancelling_a_rollout_that_reaches_more_is_refused_to_the_key_too(self):
        # 8.0.2 (the readers' round): it stayed open on the ground that cancelling only stops a rollout, and a key limited to a group then cancelled the operator's fleet-wide one, which is not resumed
        status, state = self.out['cancel_open']
        self.assertEqual(status, 403)
        self.assertNotEqual(state, 'cancelled')


# ── the class, from the syntax tree ──────────────────────────────────────────────────────────────────────────────────────────────────

STORES = ('RULES_FILE', 'AUTOPATCH_FILE', 'MAINT_FILE', 'ROLLOUTS_FILE')

# (file, function) -> why it writes a store of stamped objects without making one or asking the stamp
LISTED = {
    ('api.py', 'handle_maintenance_list'): 'drops the windows that have ended while it lists the rest; nothing that a person chose changes',
}

def population(sources=None):
    """{(file, handler): 'stamps' | 'asks' | None} for every handler that writes one of the stores of stamped objects."""
    if sources is None:
        sources = {p.name: p.read_text(encoding='utf-8') for p in sorted(_CGI.glob('*.py'))}
    out = {}
    for fname, text in sources.items():
        for fn in ast.parse(text).body:
            if not isinstance(fn, ast.FunctionDef) or not fn.name.startswith('handle_'):
                continue
            names, calls = set(), collections.Counter()
            for n in ast.walk(fn):
                if isinstance(n, ast.Name):
                    names.add(n.id)
                elif isinstance(n, ast.Attribute):
                    names.add(n.attr)
                if isinstance(n, ast.Call):
                    f = n.func
                    calls[f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else '')] += 1
            if not (names & set(STORES)) or not (calls['_LockedUpdate'] or calls['save'] or calls['_locked_update']):
                continue
            out[(fname, fn.name)] = 'stamps' if calls['_caller_scope_stamp'] else ('asks' if calls['_refuse_object_beyond_scope'] else None)
    return out


class TestEveryHandlerOfAStampedObjectStampsOrAsks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pop = population()

    def test_the_survey_looked_at_the_code(self):
        """Control: a survey that found nothing would make the assertion below pass."""
        self.assertGreaterEqual(len(self.pop), 13, sorted(self.pop))
        self.assertGreaterEqual(sum(1 for v in self.pop.values() if v == 'stamps'), 4)
        self.assertGreaterEqual(sum(1 for v in self.pop.values() if v == 'asks'), 8)
        for name in ('handle_automation_rule_delete', 'handle_autopatch_delete', 'handle_maintenance_delete', 'handle_rollout_delete'):
            self.assertIn(name, {n for (_f, n) in self.pop}, name)

    def test_every_handler_stamps_or_asks_or_is_listed(self):
        missing = sorted(k for k, v in self.pop.items() if v is None and k not in LISTED)
        done = sum(1 for v in self.pop.values() if v)
        self.assertEqual(missing, [], 'a handler writes a store of objects that carry the scope of the key that made them and neither stamps it nor asks it: call '
                                      '`_refuse_object_beyond_scope(obj, _caller_scope())` before it changes or removes the object, or list it in LISTED with the reason. '
                                      '%d of %d stamp or ask, %d are listed.' % (done, len(self.pop), len(LISTED)))

    def test_every_listed_handler_is_still_unasked(self):
        stale = sorted(k for k in LISTED if self.pop.get(k) is not None or k not in self.pop)
        self.assertEqual(stale, [], 'these handlers ask now, or are gone: remove them from LISTED')

    def test_a_planted_delete_that_asks_nothing_is_found(self):
        src = 'def handle_x_delete(i):\n    require_admin_auth()\n    with _LockedUpdate(RULES_FILE) as st:\n        st["rules"] = []\n'
        self.assertEqual(population({'planted.py': src}), {('planted.py', 'handle_x_delete'): None})

    def test_a_planted_delete_that_asks_is_not(self):
        src = 'def handle_x_delete(i):\n    require_admin_auth()\n    with _LockedUpdate(RULES_FILE) as st:\n        _refuse_object_beyond_scope(st, _caller_scope())\n'
        self.assertEqual(population({'planted.py': src}), {('planted.py', 'handle_x_delete'): 'asks'})


if __name__ == '__main__':
    unittest.main()
