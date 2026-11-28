#!/usr/bin/env python3
"""8.0.2: the summary alert of a host that broke many software rules closes when the host is clean.

A host that breaks more than five rules in one push is told in five events and one summary (`(more rules)`), which is one open alert for the host. The event that closes every policy alert of
the host (a `policy_compliant` with no rule) was only told when ONE push cleared more than five rules and left none. A host that recovered in steps of five or fewer ended with 0 rows in the
Current violations table, while the inbox said "N more rules are violated" for ever. The stored row of the host remembers that a summary was told (`summary_open`), and the closing
event is told whenever the host ends clean while one is open.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-policy-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402

RULES = ['pkg%02d' % i for i in range(8)]


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


class TestTheTeller(RequestCase):

    def told(self, prev, now_rules, summary_open=False):
        viol = [{'rule_id': 'banned:' + r, 'type': 'banned', 'package': r, 'detail': 'd'} for r in now_rules]
        return [(e, p.get('rule'), p.get('detail')) for e, p in self.api._policy_events_to_tell('d1', 'web01', {'banned:' + r for r in prev}, viol, 1_700_000_000, summary_open=summary_open)]

    def test_without_a_summary_a_small_recovery_is_told_rule_by_rule_as_before(self):
        out = self.told(RULES[:3], [])
        self.assertEqual([e for e, _r, _d in out], ['policy_compliant'] * 3)
        self.assertTrue(all(r for _e, r, _d in out))

    def test_with_a_summary_open_the_last_step_closes_it(self):
        out = self.told(RULES[:4], [], summary_open=True)
        self.assertEqual(len(out), 5)
        self.assertEqual(out[-1][:2], ('policy_compliant', None), 'the event with no rule closes every policy alert of the host')

    def test_a_step_that_leaves_violations_does_not_close_it(self):
        out = self.told(RULES[:8], RULES[4:8], summary_open=True)
        self.assertEqual([e for e, _r, _d in out], ['policy_compliant'] * 4)
        self.assertNotIn(None, [r for _e, r, _d in out])

    def test_a_clean_host_with_nothing_before_tells_nothing(self):
        self.assertEqual(self.told([], [], summary_open=True), [])

    def test_one_push_that_clears_more_than_five_still_closes_without_the_flag(self):
        out = self.told(RULES[:8], [])
        self.assertEqual(out[-1][:2], ('policy_compliant', None))


class TestTheRealEvaluation(RequestCase):
    """`_eval_software_policy` with the rules in the store, the events the host tells, and the row it keeps."""

    def setUp(self):
        super().setUp()
        self.api.save(self.api.SOFTWARE_POLICY_FILE, {'rules': [{'type': 'banned', 'package': r} for r in RULES]})
        self.api._LOAD_CACHE.clear()
        self.events = []
        self.api.fire_webhook = lambda ev, p=None, *a, **k: self.events.append((ev, dict(p or {})))

    def push(self, installed):
        self.events.clear()
        self.api._eval_software_policy('d1', 'web01', [{'name': n, 'version': '1.0'} for n in installed] or [{'name': 'coreutils', 'version': '9'}], [])
        self.api._LOAD_CACHE.clear()
        return [(e, p.get('rule')) for e, p in self.events]

    def row(self):
        return (self.api.load(self.api.SOFTWARE_VIOLATIONS_FILE) or {}).get('d1')

    def test_a_host_that_recovers_in_two_steps_ends_with_the_summary_closed(self):
        first = self.push(RULES)                                     # eight at once: five one by one and the summary
        self.assertIn(('software_policy_violation', '(more rules)'), first)
        self.assertEqual(len([e for e in first if e[0] == 'software_policy_violation']), 6)
        self.assertTrue(self.row()['summary_open'], 'the row remembers that a summary was told')
        second = self.push(RULES[4:])                                # four are fixed: told one by one
        self.assertEqual(sorted(second), sorted([('policy_compliant', 'banned:' + r) for r in RULES[:4]]))
        self.assertTrue(self.row()['summary_open'], 'the host still breaks four rules: the summary stays open')
        third = self.push([])                                        # the last four are fixed: the summary has to close
        self.assertIn(('policy_compliant', None), third, 'the closing event, the one with no rule')
        self.assertEqual(len([e for e in third if e[1]]), 4)
        self.assertIsNone(self.row(), 'the row of a clean host is gone')

    def test_a_host_that_never_had_a_summary_is_told_as_before(self):
        self.push(RULES[:3])
        self.assertFalse(self.row().get('summary_open'))
        out = self.push([])
        self.assertEqual(sorted(out), sorted([('policy_compliant', 'banned:' + r) for r in RULES[:3]]), 'no extra event for a small host')

    def test_the_alert_inbox_ends_with_nothing_open(self):
        """The inbox, not the page: the alerts the events open and close, through the real recorder."""
        real = self.api.fire_webhook
        self.api.fire_webhook = lambda ev, p=None, *a, **k: None
        self.addCleanup(setattr, self.api, 'fire_webhook', real)
        # the recorder itself: each event is recorded and auto-resolved the way the product does it
        self.api.fire_webhook = lambda ev, p=None, *a, **k: (self.api._record_alert(ev, dict(p or {})) if ev == 'software_policy_violation' else self.api._auto_resolve_alerts(ev, dict(p or {})))
        self.api.save(self.api.DEVICES_FILE, {'d1': {'id': 'd1', 'name': 'web01', 'last_seen': 1, 'monitored': True}})
        self.api.save(self.api.ALERTS_FILE, {'alerts': []})
        self.api._LOAD_CACHE.clear()
        for installed in (RULES, RULES[4:], []):
            self.api._eval_software_policy('d1', 'web01', [{'name': n, 'version': '1.0'} for n in installed] or [{'name': 'coreutils', 'version': '9'}], [])
            self.api._LOAD_CACHE.clear()
        open_rules = sorted((a.get('payload') or {}).get('rule') for a in (self.api.load(self.api.ALERTS_FILE) or {}).get('alerts', [])
                            if a.get('event') == 'software_policy_violation' and not a.get('resolved_at'))
        self.assertEqual(open_rules, [], 'nothing is left open, the (more rules) alert included')


if __name__ == '__main__':
    unittest.main()
