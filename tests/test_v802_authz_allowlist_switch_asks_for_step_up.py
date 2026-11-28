#!/usr/bin/env python3
"""8.0.2: switching the IP allowlist off asks for a step-up, as emptying its entries has since 6.4.2.

The governance switches (four-eyes approval, the second factor, single sign-on only, the allowlist, the audit sinks, tenant isolation) ask the caller to have re-entered their own password before a
save changes them, and an API key can never do that. `_GOVERNANCE_CONFIG_KEYS` listed `ip_allowlist` (the entries) and not `ip_allowlist_enabled` (the switch that makes the list count), so an
administrator key, or a stolen administrator session on an allowed address, answered 403 `step_up_required` to `{"ip_allowlist": []}` and 200 to `{"ip_allowlist_enabled": false}`: the same
control dropped with one save, and in the settings document that a declarative import or a restore of a saved revision may carry as well.

What this holds, with real sessions and keys through the real route table (`tests/real_stack.py`): the allowlist is on and holds the test network (a request from another address is refused, which
is the control that the switch is a switch);

* a key and an administrator who has not stepped up are refused with `step_up_required` when they switch it off (`false`, `0` and `""` are read as off by the save, and all three ask), and the
  switch stays on; an administrator who has stepped up switches it off, and the audit trail names the key;
* the gate asks only where it must: a save that repeats the off state, a save of something else, a form that posts the unticked box on an install that never stored the key, and switching the list on
  (which tightens) go through without a step-up;
* restoring a saved revision that has it off asks as well (a restore swaps the whole document);
* the key is in the list of governance switches, which is what a declarative import refuses, and what names it in the audit trail.
"""
import ast
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_CGI = real_stack.CGI

_DRIVER = r'''
cfg = get('CONFIG_FILE')
cfg.update({'ip_allowlist': ['203.0.113.0/24'], 'ip_allowlist_enabled': True})
put('CONFIG_FILE', cfg)
add_key('CI-KEY', 'ci')
add_user('admin2', 'admin'); session('admin2')
add_user('admin3', 'admin'); session('admin3')
state = lambda: bool(get('CONFIG_FILE').get('ip_allowlist_enabled'))
audit = lambda: [r for r in (lambda a: a.get('entries', a) if isinstance(a, dict) else a)(get('AUDIT_LOG_FILE')) if isinstance(r, dict)]

out['control_allowed_address'] = call('GET', '/api/me', SESS['admin2'])[0]
out['control_other_address'] = call('GET', '/api/me', SESS['admin2'], ip='198.51.100.9')[0]
out['control_emptying_the_list'] = call('POST', '/api/config', 'CI-KEY', {'ip_allowlist': []})

forms = {'false': False, 'zero': 0, 'empty': ''}
out['key_switches_it_off'] = {name: call('POST', '/api/config', 'CI-KEY', {'ip_allowlist_enabled': v}) for name, v in forms.items()}
out['after_the_key'] = state()
out['admin_without_a_step_up'] = call('POST', '/api/config', SESS['admin2'], {'ip_allowlist_enabled': False})
out['after_the_admin_without_a_step_up'] = state()
out['step_up'] = call('POST', '/api/auth/step-up', SESS['admin2'], {'password': PW['admin2']})
out['admin_with_a_step_up'] = call('POST', '/api/config', SESS['admin2'], {'ip_allowlist_enabled': False})
out['after_the_admin_with_a_step_up'] = state()
out['named_in_the_audit_trail'] = [r['detail'] for r in audit() if r.get('action') == 'governance_config_change']

# the gate asks only where it must
out['key_repeats_the_off_state'] = call('POST', '/api/config', 'CI-KEY', {'ip_allowlist_enabled': False})
out['key_saves_something_else'] = call('POST', '/api/config', 'CI-KEY', {'brand_name': 'Acme Operations'})
c = get('CONFIG_FILE'); c.pop('ip_allowlist_enabled', None); put('CONFIG_FILE', c)
out['key_posts_the_unticked_box_on_an_install_that_never_stored_it'] = call('POST', '/api/config', 'CI-KEY', {'ip_allowlist_enabled': False})
out['key_switches_it_on'] = call('POST', '/api/config', 'CI-KEY', {'ip_allowlist_enabled': True})
out['after_the_key_switched_it_on'] = state()
out['key_posts_nothing_for_it'] = call('POST', '/api/config', 'CI-KEY', {'ip_allowlist_enabled': None, 'brand_name': 'Acme Operations 2'})      # null is not a request to change it
out['after_the_null'] = state()

# a restore swaps the whole document
revision = dict(get('CONFIG_FILE'), ip_allowlist_enabled=False)
put('CONFIG_REVS_FILE', {'revisions': [{'id': 'rev-al1', 'ts': now, 'user': 'someone', 'changed_keys': ['ip_allowlist_enabled'], 'config': revision}]})
out['key_restores_the_off_state'] = call('POST', '/api/config/revisions/restore', 'CI-KEY', {'id': 'rev-al1'})
out['admin_without_a_step_up_restores_it'] = call('POST', '/api/config/revisions/restore', SESS['admin3'], {'id': 'rev-al1'})
out['after_the_refused_restores'] = state()
'''

_STEP_UP = 'step_up_required'


class TestOnTheRealStack(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        try:
            import flask  # noqa: F401
        except ImportError:
            raise unittest.SkipTest('flask is not installed')
        cls.out = real_stack.run(_DRIVER)

    def asks(self, answer, what):
        st, body = answer
        self.assertEqual((st, (body or {}).get('code')), (403, _STEP_UP), (what, st, body))

    def test_the_controls_the_allowlist_is_on_and_a_switch(self):
        self.assertEqual(self.out['control_allowed_address'], 200)
        self.assertEqual(self.out['control_other_address'], 403, 'the allowlist is on: another address is refused')
        self.asks(self.out['control_emptying_the_list'], 'ip_allowlist: [] (asked since 6.4.2)')

    def test_a_key_cannot_switch_the_allowlist_off_in_any_form_the_save_reads_as_off(self):
        for name, answer in self.out['key_switches_it_off'].items():
            with self.subTest(form=name):
                self.asks(answer, 'ip_allowlist_enabled=' + name)
        self.assertTrue(self.out['after_the_key'], 'and it is still on')

    def test_an_administrator_who_has_not_stepped_up_cannot_either(self):
        self.asks(self.out['admin_without_a_step_up'], 'administrator session without a step-up')
        self.assertTrue(self.out['after_the_admin_without_a_step_up'])

    def test_an_administrator_who_has_stepped_up_can_and_the_audit_trail_names_the_switch(self):
        self.assertEqual(self.out['step_up'][0], 200)
        self.assertEqual(self.out['admin_with_a_step_up'][0], 200, self.out['admin_with_a_step_up'])
        self.assertFalse(self.out['after_the_admin_with_a_step_up'])
        self.assertIn('keys=ip_allowlist_enabled', self.out['named_in_the_audit_trail'])

    def test_the_gate_asks_only_where_it_must(self):
        for what in ('key_repeats_the_off_state', 'key_saves_something_else', 'key_posts_the_unticked_box_on_an_install_that_never_stored_it', 'key_posts_nothing_for_it'):
            with self.subTest(what=what):
                self.assertEqual(self.out[what][0], 200, (what, self.out[what]))
        self.assertTrue(self.out['after_the_null'], 'a null leaves it as it was (it was on)')

    def test_switching_it_on_tightens_the_control_and_goes_through(self):
        self.assertEqual(self.out['key_switches_it_on'][0], 200, self.out['key_switches_it_on'])
        self.assertTrue(self.out['after_the_key_switched_it_on'])

    def test_a_restore_of_a_revision_that_has_it_off_asks_as_well(self):
        self.asks(self.out['key_restores_the_off_state'], 'restore by a key')
        self.asks(self.out['admin_without_a_step_up_restores_it'], 'restore by an administrator without a step-up')
        self.assertTrue(self.out['after_the_refused_restores'])


class TestTheKeyIsInTheListOfSwitches(unittest.TestCase):
    def test_it_is_a_governance_switch_so_that_the_audit_trail_and_the_declarative_import_know_it(self):
        tree = ast.parse((_CGI / 'api.py').read_text(encoding='utf-8'))
        keys = None
        for node in tree.body:
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == '_GOVERNANCE_CONFIG_KEYS' for t in node.targets):
                keys = [e.value for e in node.value.elts if isinstance(e, ast.Constant)]
        self.assertIsNotNone(keys)
        self.assertGreater(len(keys), 20, 'the list was read')
        self.assertIn('ip_allowlist', keys)
        self.assertIn('ip_allowlist_enabled', keys)


if __name__ == '__main__':
    unittest.main()
