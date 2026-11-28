#!/usr/bin/env python3
"""8.0.2: four small places where a name, a flag or a line said something else than the code did.

* POST /api/roles refused a custom role named admin, viewer or mcp, and accepted finance and auditor, which _resolve_role answers from the built-in table before it reads roles.json:
  the role was created and its permissions never applied.
* The detection self-test counted a webhook destination that is switched off as somewhere to deliver, while the sender skips it, so its "nowhere to go" warnings stayed silent.
* The history line of a rollout that its health gate halted said "rollout paused", though the rollout is failed and cannot be resumed.
* `rp status`, `rp doctor`, the board and a stack-wide restart left out remotepower-sshgw, which --with-sshgw installs.
"""
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-smalllows-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CGI = ROOT / 'server' / 'cgi-bin'


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


class TestARoleCannotTakeABuiltInName(RequestCase):

    def create(self, name):
        return self.request('/api/roles', 'POST', body={'name': name, 'permissions': ['command'], 'scope': {'type': 'all'}})

    def test_all_five_built_in_names_are_refused(self):
        for name in ('admin', 'viewer', 'mcp', 'auditor', 'finance'):
            status, body = self.create(name)
            self.assertEqual(status, 400, name)
            self.assertIn('built-in', str(body), name)

    def test_the_names_the_roles_resolver_knows_are_the_names_that_are_reserved(self):
        for name in self.api.VALID_ROLES:
            self.assertEqual(self.create(name)[0], 400, name)

    def test_another_name_still_works_and_its_permissions_apply(self):
        status, body = self.create('deployer')
        self.assertEqual(status, 200, body)
        self.assertEqual(set(self.api._resolve_role('deployer').get('permissions')), {'command'})

    def test_a_role_that_was_saved_before_keeps_reading_as_the_built_in_one(self):
        """Nothing is migrated: a stored role named finance is as it was, and the new rule only stops a new one."""
        self.api.save(self.api.ROLES_FILE, {'roles': [{'name': 'finance', 'permissions': ['command'], 'scope': {'type': 'all'}}]})
        self.api._LOAD_CACHE.clear()
        self.assertFalse((self.api._resolve_role('finance') or {}).get('permissions'), 'the built-in table answers first, as before')


class TestTheSelfTestReadsEnabledLikeTheSender(unittest.TestCase):

    def check(self, cfg):
        import detection_selftest_handlers as H
        return H._external_delivery_configured(cfg)

    def test_a_switched_off_destination_is_not_somewhere_to_deliver(self):
        self.assertFalse(self.check({'webhook_urls': [{'url': 'https://hooks.example.com/a', 'enabled': False}]}))

    def test_an_enabled_destination_and_one_without_the_flag_are(self):
        self.assertTrue(self.check({'webhook_urls': [{'url': 'https://hooks.example.com/a', 'enabled': True}]}))
        self.assertTrue(self.check({'webhook_urls': [{'url': 'https://hooks.example.com/a'}]}), 'the sender treats a missing flag as on')

    def test_one_that_is_on_among_ones_that_are_off_is_enough(self):
        self.assertTrue(self.check({'webhook_urls': [{'url': 'https://a.example.com', 'enabled': False}, {'url': 'https://b.example.com', 'enabled': True}]}))

    def test_the_sender_and_the_check_agree_on_the_flag(self):
        sender = (CGI / 'api.py').read_text(encoding='utf-8')
        self.assertIn("e.get('url') and e.get('enabled', True)", sender)


class TestARolloutThatTheGateHaltedSaysSo(unittest.TestCase):

    def test_the_history_line_says_failed_and_not_resumable(self):
        src = (CGI / 'provisioning_handlers.py').read_text(encoding='utf-8')
        i = src.index("HALTED — health dropped below")
        line = src[i:i + 400]
        self.assertIn('the rollout has failed and cannot be resumed', line)
        self.assertNotIn('rollout paused', line)
        self.assertIn("roll['state'] = 'failed'", src[i - 600:i], 'the state it sets two lines above is the one the line names')

    def test_only_a_paused_rollout_can_be_resumed(self):
        src = (CGI / 'provisioning_handlers.py').read_text(encoding='utf-8')
        self.assertIn("only a paused rollout can be resumed", src)


class TestTheRpToolKnowsTheGateway(unittest.TestCase):

    def setUp(self):
        self.text = (ROOT / 'server' / 'rp').read_text(encoding='utf-8')

    def units(self):
        m = re.search(r'^UNITS=\(([^)]*)\)', self.text, re.M)
        self.assertTrue(m)
        return m.group(1).split()

    def test_the_gateway_is_a_unit_in_start_order(self):
        units = self.units()
        self.assertIn('remotepower-sshgw', units)
        self.assertLess(units.index('remotepower-push'), units.index('remotepower-sshgw'))
        self.assertLess(units.index('remotepower-sshgw'), units.index('remotepower-webterm'))

    def test_the_order_is_the_one_of_the_restart_command_of_server_status(self):
        t = (ROOT / 'tests' / 'test_v800_restart_stack.py').read_text(encoding='utf-8')
        m = re.search(r"ALL_IN_ORDER = BASE \+ \[([^\]]*)\]", t)
        self.assertTrue(m)
        want = re.findall(r"'(remotepower-[a-z]+)'", m.group(1))
        self.assertEqual([u for u in self.units() if u in want], want)

    def test_the_gateway_is_probed_on_its_port(self):
        m = re.search(r'declare -A PORT=\(([^)]*)\)', self.text, re.S)
        self.assertTrue(m)
        self.assertIn('[remotepower-sshgw]=2222', m.group(1))

    def test_the_guide_names_the_component(self):
        self.assertIn('`sshgw`', (ROOT / 'docs' / 'cli.md').read_text(encoding='utf-8'))


if __name__ == '__main__':
    unittest.main()
