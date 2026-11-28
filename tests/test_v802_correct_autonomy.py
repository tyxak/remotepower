#!/usr/bin/env python3
"""8.0.2: five things the autonomy ledger and its blast radius said that were not true.

  * A command the agent never reported was stored as `verified: true`. Verified means the agent reported the command with exit code 0 and the host's checks did not
    get worse; a command nobody saw run is unverified now, with the note "no result from the agent", and it raises no `remediation_failed` (nothing ran that could fail).
  * A decision that touches nothing (a shadow verdict, a refusal) was written as a new receipt on every pass of the loop, five minutes apart, for as long as the alert
    stayed open, so one alert filled the ledger of 2,000. The receipt of the alert is kept and counts the passes; a changed decision and every action are receipts of their own.
  * The sibling count of the blast radius treated two hosts of one group with no function as siblings (empty equals empty) and counted a sibling that was down. A sibling
    does the same named job and is up.
  * A comment and a page comment typed the number of action classes (25) where the registry has 26: the number is derived from the registry, and a test fails on a typed one.
  * An automation rule whose script was already waiting in the host's queue queued nothing the second time, but the ledger recorded a second "queued" attempt and started a
    second verify window for a fix that had not run, which could fail it. It is a suppressed attempt now.
"""
import importlib.util
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-autonomy-'))
_ROOT = Path(__file__).resolve().parent.parent
_CGI = _ROOT / 'server' / 'cgi-bin'
sys.path.insert(0, str(_CGI))

_spec = importlib.util.spec_from_file_location('api_v802_autonomy', _CGI / 'api.py')
api = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api)
ops = api.autonomy_ops_handlers_mod

import autonomy  # noqa: E402


class _Base(unittest.TestCase):

    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix='rp-v802-aut-'))
        self._saved = {}
        for n in ('DEVICES_FILE', 'ALERTS_FILE', 'CONFIG_FILE', 'SERVICES_FILE', 'LLDP_NEIGHBORS_FILE', 'BACKUP_JOBS_FILE', 'AUTONOMY_POLICY_FILE', 'AUTONOMY_RECEIPTS_FILE',
                  'CMDS_FILE', 'CMD_OUTPUT_FILE', 'INCIDENT_MEMORY_FILE', 'TENANTS_FILE', 'USERS_FILE', 'CONTAINERS_FILE', 'REMEDIATIONS_FILE', 'SCRIPTS_FILE', 'RULES_FILE',
                  'AUDIT_LOG_FILE'):
            if hasattr(api, n):
                self._saved[n] = getattr(api, n)
                setattr(api, n, self.d / self._saved[n].name)
        api._LOAD_CACHE.clear()
        api.save(api.CONFIG_FILE, {'autonomy_enabled': True})
        self.fired = []
        self._real_fire = api.fire_webhook
        api.fire_webhook = lambda ev, payload=None, **k: self.fired.append(ev)

    def tearDown(self):
        api.fire_webhook = self._real_fire
        for n, v in self._saved.items():
            setattr(api, n, v)
        api._LOAD_CACHE.clear()

    def receipts(self):
        api._LOAD_CACHE.clear()
        return (api.load(api.AUTONOMY_RECEIPTS_FILE) or {}).get('receipts') or []

    def policy(self, mode, **over):
        pol = autonomy.default_policy()
        pol['mode'] = mode
        pol.update(over)
        api.save(api.AUTONOMY_POLICY_FILE, {'tenants': {'default': pol}})


class TestAReceiptIsVerifiedOnlyWhenTheAgentReportedTheCommand(_Base):

    CMD = 'svc:restart:nginx.service'

    def acted(self, before_failing=0):
        now = int(time.time())
        api.save(api.DEVICES_FILE, {'d1': {'name': 'web01', 'group': 'prod', 'last_seen': now}})
        api.save(api.AUTONOMY_RECEIPTS_FILE, {'receipts': [{
            'id': 'rcpt_1', 'ts': now - 5000, 'tenant': 'default', 'device_id': 'd1', 'device_name': 'web01', 'trigger': 'failed_unit', 'alert_id': 'a1',
            'action': 'restart_service', 'command': self.CMD, 'verdict': autonomy.ACT, 'reason': 'ok', 'outcome': 'queued', 'verified': None,
            'verify_due': now - 1, 'before_checks': {'failing': before_failing}}], 'last_run': 0})
        api._LOAD_CACHE.clear()
        return now

    def reported(self, rc):
        api.save(api.CMD_OUTPUT_FILE, {'d1': [{'ts': int(time.time()), 'cmd': self.CMD, 'output': 'ok', 'rc': rc}]})
        api._LOAD_CACHE.clear()

    def verify(self, worse=False):
        real = ops._check_summary_for
        ops._check_summary_for = lambda dev_id, dev: {'failing': 3 if worse else 0, 'total': 10}
        try:
            api._verify_due_receipts(int(time.time()))
        finally:
            ops._check_summary_for = real
        return self.receipts()[0]

    def test_a_command_nobody_saw_run_is_not_verified_and_raises_nothing(self):
        self.acted()
        r = self.verify()
        self.assertIs(r['verified'], False)
        self.assertIsNone(r['rc'])
        self.assertIn('no result from the agent', r['outcome'])
        self.assertEqual(self.fired, [], 'nothing ran, so nothing failed')

    def test_exit_zero_and_checks_not_worse_is_verified(self):
        self.acted()
        self.reported(0)
        r = self.verify()
        self.assertIs(r['verified'], True)
        self.assertEqual(r['rc'], 0)
        self.assertNotIn('no result', r['outcome'])
        self.assertEqual(self.fired, [])

    def test_a_non_zero_exit_is_unverified_and_raises_the_event(self):
        self.acted()
        self.reported(127)
        self.assertIs(self.verify()['verified'], False)
        self.assertEqual(self.fired, ['remediation_failed'])

    def test_worse_checks_are_unverified_and_raise_the_event_even_when_the_command_exited_zero(self):
        self.acted(before_failing=0)
        self.reported(0)
        r = self.verify(worse=True)
        self.assertIs(r['verified'], False)
        self.assertIn('verification failed', r['outcome'])
        self.assertEqual(self.fired, ['remediation_failed'])

    def test_a_host_that_is_gone_is_unverified(self):
        self.acted()
        api.save(api.DEVICES_FILE, {})
        api._LOAD_CACHE.clear()
        self.assertIs(self.verify()['verified'], False)

    def test_a_command_nobody_saw_run_is_swept_once(self):
        self.acted()
        self.verify()
        again = ops._verify_due_receipts
        again(int(time.time()))
        self.assertEqual(len(self.receipts()), 1)
        self.assertIs(self.receipts()[0]['verified'], False)


class TestARepeatedQuietDecisionIsOneReceipt(_Base):

    def setUp(self):
        super().setUp()
        api.save(api.DEVICES_FILE, {'d1': {'name': 'web01', 'group': 'prod'}})
        api.save(api.ALERTS_FILE, {'alerts': [{'id': 'a1', 'event': 'failed_unit', 'device_id': 'd1', 'severity': 'high', 'payload': {'unit': 'nginx.service'}}]})
        api._LOAD_CACHE.clear()

    def shadow(self):
        """A policy under which the decision is the shadow verdict, not a refusal for want of an allowed action."""
        self.policy('shadow', allowed_actions=['restart_service'], max_blast_radius=99, require_window=False, require_verified_backup=False,
                    approval_for_destructive=False, require_precedent=False)

    def sweep(self):
        st = api.load(api.AUTONOMY_RECEIPTS_FILE) or {}
        st['last_run'] = 0
        api.save(api.AUTONOMY_RECEIPTS_FILE, st)
        api._LOAD_CACHE.clear()
        api.run_autonomy_if_due()

    def test_a_shadow_tenant_gets_one_receipt_for_an_alert_however_many_passes(self):
        self.shadow()
        for _ in range(4):
            self.sweep()
        rows = self.receipts()
        self.assertEqual(len(rows), 1, rows)
        self.assertEqual(rows[0]['verdict'], 'shadow')
        self.assertEqual(rows[0]['repeats'], 4)
        self.assertGreaterEqual(rows[0]['last_seen'], rows[0]['ts'])

    def test_a_refusal_is_one_receipt_too(self):
        self.policy('enabled', allowed_actions=[])
        self.sweep()
        self.sweep()
        rows = self.receipts()
        self.assertEqual([r['verdict'] for r in rows], ['refuse'], rows)
        self.assertEqual(rows[0]['repeats'], 2)

    def test_a_changed_decision_is_a_receipt_of_its_own(self):
        self.shadow()
        self.sweep()
        self.policy('enabled', allowed_actions=[])
        self.sweep()
        self.sweep()
        rows = self.receipts()
        self.assertEqual([r['verdict'] for r in rows], ['shadow', 'refuse'])
        self.assertEqual([r.get('repeats', 1) for r in rows], [1, 2])

    def test_the_loop_stands_down_while_the_alerts_module_is_off(self):
        """8.0.2: the inbox is the Alerts module's. With it switched off the rows that are left are history: the loop neither acts on one nor judges an earlier action by one."""
        self.shadow()
        api.save(api.CONFIG_FILE, {'autonomy_enabled': True, 'alerts_enabled': False})
        api._LOAD_CACHE.clear()
        self.sweep()
        self.assertEqual(self.receipts(), [], 'the loop took a decision about an alert while Alerts was off')
        api.save(api.CONFIG_FILE, {'autonomy_enabled': True, 'alerts_enabled': True})
        api._LOAD_CACHE.clear()
        self.sweep()
        self.assertEqual([r['verdict'] for r in self.receipts()], ['shadow'], 'the control: the same alert is judged once the module is back on')

    def test_two_alerts_are_two_receipts(self):
        api.save(api.ALERTS_FILE, {'alerts': [
            {'id': 'a1', 'event': 'failed_unit', 'device_id': 'd1', 'severity': 'high', 'payload': {'unit': 'nginx.service'}},
            {'id': 'a2', 'event': 'failed_unit', 'device_id': 'd1', 'severity': 'high', 'payload': {'unit': 'cron.service'}}]})
        api._LOAD_CACHE.clear()
        self.shadow()
        self.sweep()
        self.sweep()
        self.assertEqual(sorted(r['alert_id'] for r in self.receipts()), ['a1', 'a2'])

    def test_every_action_is_a_receipt_of_its_own(self):
        rec = {'id': 'r1', 'ts': 1, 'tenant': 'default', 'device_id': 'd1', 'alert_id': 'a1', 'action': 'restart_service', 'command': 'svc:restart:x', 'verdict': 'act',
               'reason': 'ok'}
        ops._append_receipt(dict(rec))
        ops._append_receipt(dict(rec, id='r2', ts=2))
        self.assertEqual([r['id'] for r in self.receipts()], ['r1', 'r2'])

    def test_a_decision_that_names_no_alert_is_never_merged(self):
        rec = {'id': 'r1', 'ts': 1, 'tenant': 'default', 'device_id': 'd1', 'alert_id': None, 'action': 'x', 'command': 'c', 'verdict': 'shadow', 'reason': 'ok'}
        ops._append_receipt(dict(rec))
        ops._append_receipt(dict(rec, id='r2'))
        self.assertEqual(len(self.receipts()), 2)

    def test_the_ledger_cap_still_holds(self):
        for i in range(ops._RECEIPT_MAX + 5):
            ops._append_receipt({'id': f'r{i}', 'ts': i, 'tenant': 'default', 'device_id': 'd1', 'alert_id': f'a{i}', 'verdict': 'shadow', 'reason': 'ok'})
        rows = self.receipts()
        self.assertEqual(len(rows), ops._RECEIPT_MAX)
        self.assertEqual(rows[-1]['id'], f'r{ops._RECEIPT_MAX + 4}')


class TestASiblingDoesTheSameNamedJobAndIsUp(_Base):

    def radius(self, devices, dev_id='d1'):
        api.save(api.DEVICES_FILE, devices)
        api.save(api.CONFIG_FILE, {'autonomy_enabled': True, 'monitors': [{'id': f'm{i}', 'device_id': dev_id} for i in range(4)]})
        api._LOAD_CACHE.clear()
        devs = api.load(api.DEVICES_FILE)
        return api._blast_radius_for(dev_id, devs[dev_id], devs)

    def host(self, function='web', **extra):
        d = {'name': 'h', 'group': 'prod', 'last_seen': int(time.time())}
        if function:
            d['cmdb'] = {'function': function}
        d.update(extra)
        return d

    def test_three_hosts_doing_the_same_job_are_redundant(self):
        r = self.radius({f'd{i}': self.host() for i in (1, 2, 3)})
        self.assertTrue(r['redundant'])
        self.assertEqual((r['group_size'], r['raw'], r['score']), (3, 4, 1))

    def test_hosts_of_a_group_with_no_function_are_not_siblings(self):
        r = self.radius({f'd{i}': self.host(function='') for i in (1, 2, 3)})
        self.assertFalse(r['redundant'])
        self.assertEqual((r['group_size'], r['score']), (1, r['raw']))

    def test_a_different_function_is_not_a_sibling(self):
        r = self.radius({'d1': self.host('web'), 'd2': self.host('db'), 'd3': self.host('')})
        self.assertFalse(r['redundant'])

    def test_a_sibling_that_is_down_does_not_count(self):
        r = self.radius({'d1': self.host(), 'd2': self.host(last_seen=int(time.time()) - 10 * 86400), 'd3': self.host(last_seen=0)})
        self.assertFalse(r['redundant'], 'two of the three are offline: this host is the only one doing the job')
        self.assertEqual(r['group_size'], 1)

    def test_an_unmonitored_or_quarantined_sibling_does_not_count(self):
        r = self.radius({'d1': self.host(), 'd2': self.host(monitored=False), 'd3': self.host(quarantined=True)})
        self.assertFalse(r['redundant'])

    def test_one_online_sibling_makes_two(self):
        r = self.radius({'d1': self.host(), 'd2': self.host(), 'd3': self.host(last_seen=0)})
        self.assertEqual((r['redundant'], r['group_size']), (True, 2))

    def test_another_group_is_not_a_sibling(self):
        r = self.radius({'d1': self.host(), 'd2': self.host(group='stage')})
        self.assertFalse(r['redundant'])

    def test_the_host_itself_is_counted_even_when_its_own_clock_is_stale(self):
        r = self.radius({'d1': self.host(last_seen=0), 'd2': self.host(), 'd3': self.host()})
        self.assertEqual(r['group_size'], 3)


class TestTheNumberOfClassesIsNeverTyped(unittest.TestCase):

    def test_no_comment_or_page_types_the_number_of_classes(self):
        n = len(autonomy.ACTION_CLASSES)
        self.assertGreater(n, 20)
        files = [_CGI / 'autonomy.py', _CGI / 'autonomy_ops_handlers.py', _ROOT / 'server' / 'html' / 'static' / 'js' / 'app-autonomy.js']
        pattern = re.compile(r'\b(\d+)\s+(?:rows|machine names|action classes|classes|action names)\b')
        typed = []
        for path in files:
            for m in pattern.finditer(path.read_text()):
                if int(m.group(1)) != n:
                    typed.append(f'{path.name}: "{m.group(0)}"')
        self.assertEqual(typed, [], f'the registry has {n} classes: derive the number, do not type it')

    def test_the_guide_counts_the_registry_if_it_counts_at_all(self):
        n = len(autonomy.ACTION_CLASSES)
        doc = (_ROOT / 'docs' / 'autonomy.md').read_text()
        for m in re.finditer(r'\b(\d+)\s+(?:action classes|classes of action|action types)\b', doc):
            self.assertEqual(int(m.group(1)), n, m.group(0))


class TestARuleScriptAlreadyWaitingIsNotQueuedTwice(_Base):

    def setUp(self):
        super().setUp()
        now = int(time.time())
        api.save(api.DEVICES_FILE, {'d1': {'name': 'web01', 'last_seen': now - 9999}})
        api.save(api.SCRIPTS_FILE, {'scripts': [{'id': 's1', 'name': 'fix', 'body': 'systemctl restart nginx'}]})
        api.save(api.CMDS_FILE, {})
        api.save(api.REMEDIATIONS_FILE, {})
        api._LOAD_CACHE.clear()
        self.rule = {'id': 'r1', 'name': 'Restart nginx', 'verify_seconds': 600, 'host_cooldown_seconds': 0}
        self._guard = api._remediation_guard_ok
        api._remediation_guard_ok = lambda rule, dev_id, now: (True, '')     # the cooldown would hide the second pass: it is the case after the cooldown

    def tearDown(self):
        api._remediation_guard_ok = self._guard
        super().tearDown()

    def fire(self):
        api._run_automation_action({'type': 'run_script', 'script_id': 's1'}, 'failed_unit', {'unit': 'nginx.service'}, 'd1', {}, self.rule)
        api._LOAD_CACHE.clear()
        return (api.load(api.REMEDIATIONS_FILE) or {}).get('attempts') or []

    def test_the_second_pass_is_a_suppressed_attempt_with_no_second_window(self):
        first = self.fire()
        self.assertEqual([(a['status'], a['verify_at'] is not None) for a in first], [('queued', True)])
        second = self.fire()
        self.assertEqual([a['status'] for a in second], ['queued', 'suppressed'])
        self.assertEqual(second[1]['reason'], 'already_queued')
        self.assertIsNone(second[1]['verify_at'])
        self.assertEqual(api.load(api.CMDS_FILE)['d1'], ['exec:systemctl restart nginx'], 'one copy in the queue')

    def test_a_script_that_was_collected_is_queued_again(self):
        self.fire()
        api.save(api.CMDS_FILE, {'d1': []})          # the host collected it
        api._LOAD_CACHE.clear()
        rows = self.fire()
        self.assertEqual([a['status'] for a in rows], ['queued', 'queued'])

    def test_the_ledger_page_names_the_reason(self):
        js = (_ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text()
        self.assertIn("already_queued: 'already waiting in the host queue'", js)
        i18n = (_ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text()
        line = [ln for ln in i18n.splitlines() if ln.lstrip().startswith('"already waiting in the host queue":')]
        self.assertEqual(len(line), 1)
        for lang in ('fr', 'de', 'zh', 'hi', 'es', 'ar'):
            self.assertIn(f'"{lang}"', line[0])


class TestTheGuideSaysWhatTheCodeDoes(unittest.TestCase):

    def test_autonomy_guide(self):
        doc = (_ROOT / 'docs' / 'autonomy.md').read_text()
        self.assertNotIn('Two hosts of one group that both have no function set count as siblings', doc)
        self.assertNotIn('each pass writes a\nnew receipt for it', doc)
        self.assertIn('`repeats` and `last_seen`', doc)
        self.assertIn('A command the agent\n   never reported is marked unverified too', doc)
        self.assertIn('A host with no\nfunction set has no siblings', doc)

    def test_automations_guide(self):
        doc = (_ROOT / 'docs' / 'automations.md').read_text()
        self.assertIn("already waiting in the host's\nqueue", doc)


if __name__ == '__main__':
    unittest.main()
