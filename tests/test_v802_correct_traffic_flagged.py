#!/usr/bin/env python3
"""8.0.2: Detections are not blind on a busy host.

The Linux agent sent the 100 busiest rows of a traffic sample and added the rest into `other`, and the server kept the 100 busiest again. A reverse shell moves a few bytes, so on a
host with more than 100 busier rows its row was never sent and every rule that reads rows (a shell on the Internet, a database calling a new address, a known-bad address, a first
connection after a way back in, a port that opened lately) found nothing; anyone with a shell could add busy rows to hide their own.

The agent now sends the rows beyond the busiest that a rule reads in `flagged` (up to 100: a shell, a network tool, a database or mail service, a public address it first saw in the
last day, an inbound row to a port it first saw listening in the last day), the server keeps them next to the busiest ones, and the totals still add up. The agent is driven with a
stand-in for the `ss` binary only; the sample goes through the real ingest, the real sweep and the real alert.
"""
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-flagged-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
import traffic as T  # noqa: E402
from request_harness import RequestCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
AGENT = ROOT / 'client' / 'remotepower-agent'


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


def load_agent():
    loader = importlib.machinery.SourceFileLoader('rp_agent_flagged', str(AGENT))
    spec = importlib.util.spec_from_loader('rp_agent_flagged', loader)
    mod = importlib.util.module_from_spec(spec)             # type: ignore[arg-type]
    loader.exec_module(mod)
    return mod


def sock(local, remote, prog, acked, received):
    return ('ESTAB 0 0 %s %s users:(("%s",pid=100,fd=3))\n\t cubic wscale:7,7 bytes_acked:%d bytes_received:%d\n' % (local, remote, prog, acked, received))


class FakeHost:
    """The real traffic_sample over a fake `ss`: step 0 is the baseline reading, step 1 adds one window of bytes."""

    def __init__(self):
        self.agent = load_agent()
        self.agent._set_traffic_every(60)
        self.agent._which = lambda name: '/usr/bin/ss'
        self.box = {'plan': [], 'step': 0, 'listen': ['0.0.0.0:443']}
        self.agent._ss_run = self.fake_run

    def fake_run(self, args):
        if '-l' in args:
            return ''.join('LISTEN 0 511 %s 0.0.0.0:*\n' % a for a in self.box['listen'])
        return ''.join(sock(l, r, p, b * self.box['step'], b * self.box['step']) for (l, r, p, b) in self.box['plan'])

    def sample(self, plan, listen=None, t0=0.0, t1=60.0):
        """Baseline at t0 with `plan`, then the sample at t1 (one window of bytes more)."""
        self.box.update(plan=plan, step=0)
        if listen is not None:
            self.box['listen'] = listen
        assert self.agent.traffic_sample(t0) is None
        self.box['step'] = 1
        return self.agent.traffic_sample(t1)


def busy_nginx(n=120):
    return [('10.0.0.5:443', '10.2.%d.%d:40000' % (i // 200, i % 200), 'nginx', 5000) for i in range(1, n + 1)]


SHELL = ('10.0.0.5:51000', '8.8.8.8:4444', 'bash', 150)       # a shell, a little data both ways


class _Sampler(unittest.TestCase):

    def setUp(self):
        self.host = FakeHost()
        self.agent, self.box, self.sample = self.host.agent, self.host.box, self.host.sample
        self.busy_nginx, self.SHELL = busy_nginx, SHELL


class TestTheAgentFlagsTheRowsTheRulesRead(_Sampler):

    def test_a_shell_among_120_busier_rows_is_sent(self):
        s = self.sample([self.SHELL] + self.busy_nginx())
        self.assertEqual(len(s['rows']), self.agent.TRAFFIC_ROWS)
        self.assertNotIn('bash', {r['proc'] for r in s['rows']}, 'it is not among the busiest, which is the whole problem')
        self.assertEqual([r['proc'] for r in s['flagged']], ['bash'])
        self.assertEqual((s['flagged'][0]['ip'], s['flagged'][0]['d']), ('8.8.8.8', 'out'))
        self.assertEqual(s['other']['rows'], 20, 'the other 20 rows beyond the busiest are added up as before, the flagged one is not counted twice')

    def test_nothing_is_flagged_on_a_quiet_host(self):
        s = self.sample([self.SHELL] + self.busy_nginx(9))
        self.assertNotIn('flagged', s)
        self.assertIn('bash', {r['proc'] for r in s['rows']})

    def test_a_first_sighting_of_a_public_address_is_flagged_and_an_old_one_is_not(self):
        base = self.busy_nginx() + [('10.0.0.5:52000', '203.0.113.9:443', 'curl', 10)]
        # the address was there at the baseline: it is not new
        s = self.sample(base)
        self.assertNotIn('flagged', s)
        # a second address appears after the baseline
        self.setUp()
        self.box.update(plan=base, step=0)
        self.assertIsNone(self.agent.traffic_sample(0.0))
        self.box.update(plan=base + [('10.0.0.5:52001', '203.0.113.10:443', 'curl', 10)], step=1)
        s = self.agent.traffic_sample(60.0)
        self.assertEqual([(r['ip'], r['proc']) for r in s['flagged']], [('203.0.113.10', 'curl')])

    def test_the_address_stays_flagged_for_a_day_and_then_is_old(self):
        base = self.busy_nginx() + [('10.0.0.5:52000', '203.0.113.9:443', 'curl', 10)]
        self.agent.TRAFFIC_NEW_FOR = 100                          # a day, shortened so the test does not need a day of samples
        self.box.update(plan=base, step=0)
        self.assertIsNone(self.agent.traffic_sample(0.0))
        plan = base + [('10.0.0.5:52001', '203.0.113.10:443', 'curl', 10)]
        self.box.update(plan=plan, step=1)
        self.assertEqual(len(self.agent.traffic_sample(60.0)['flagged']), 1)
        self.box.update(plan=plan, step=2)
        self.assertEqual(len(self.agent.traffic_sample(120.0)['flagged']), 1, 'sixty seconds after the first sighting it is still new')
        self.box.update(plan=plan, step=3)
        self.assertNotIn('flagged', self.agent.traffic_sample(180.0), 'past the day it is an old address')

    def test_a_private_address_is_not_a_new_destination(self):
        base = self.busy_nginx()
        self.box.update(plan=base, step=0)
        self.assertIsNone(self.agent.traffic_sample(0.0))
        self.box.update(plan=base + [('10.0.0.5:52001', '10.9.9.9:443', 'curl', 10)], step=1)
        self.assertNotIn('flagged', self.agent.traffic_sample(60.0))

    def test_visitors_of_a_port_that_opened_lately_are_flagged(self):
        base = [('10.0.0.5:443', '10.1.0.%d:40000' % i, 'nginx', 5000) for i in range(1, 121)]
        self.box.update(plan=base, step=0, listen=['0.0.0.0:443'])
        self.assertIsNone(self.agent.traffic_sample(0.0))
        plan = base + [('10.0.0.5:8080', '198.51.100.7:51000', 'node', 10)]
        self.box.update(plan=plan, step=1, listen=['0.0.0.0:443', '0.0.0.0:8080'])
        s = self.agent.traffic_sample(60.0)
        self.assertEqual([(r['d'], r['port'], r['ip']) for r in s['flagged']], [('in', 8080, '198.51.100.7')])

    def test_the_services_that_the_rules_name_are_flagged(self):
        plan = self.busy_nginx() + [('10.0.0.5:53000', '8.8.4.4:3306', 'mysqld', 10), ('10.0.0.5:53001', '8.8.4.5:22', 'sshd', 10), ('10.0.0.5:53002', '8.8.4.6:443', 'curl', 10)]
        self.box.update(plan=plan, step=0)
        # baseline held every address, so none of them is new: only the program decides
        self.assertIsNone(self.agent.traffic_sample(0.0))
        self.box.update(step=1)
        s = self.agent.traffic_sample(60.0)
        self.assertEqual(sorted(r['proc'] for r in s['flagged']), ['mysqld', 'sshd'])

    def test_the_flagged_list_is_capped_and_the_program_rows_come_first(self):
        many = [('10.0.0.5:5%04d' % i, '8.8.%d.%d:4444' % (i // 250, i % 250 + 1), 'bash', 150) for i in range(1, 161)]
        s = self.sample(many + self.busy_nginx())
        self.assertEqual(len(s['flagged']), self.agent.TRAFFIC_FLAGGED_ROWS)
        self.assertTrue(all(r['proc'] == 'bash' for r in s['flagged']))

    def test_a_program_row_wins_a_place_over_a_busier_new_address(self):
        """More rows are flagged than the list holds: the rows of the programs the rules name stay, the busier new addresses give way."""
        base = [('10.0.0.5:443', '10.2.%d.%d:40000' % (i // 200, i % 200), 'nginx', 50000) for i in range(1, 101)]     # the 100 busiest rows
        self.box.update(plan=base, step=0)
        self.assertIsNone(self.agent.traffic_sample(0.0))
        fresh = [('10.0.0.5:6%04d' % i, '203.0.%d.%d:443' % (i // 250, i % 250 + 1), 'curl', 9000) for i in range(1, 121)]
        shells = [('10.0.0.5:5%04d' % i, '198.51.100.%d:4444' % i, 'bash', 1) for i in range(1, 6)]
        self.box.update(plan=base + fresh + shells, step=1)
        s = self.agent.traffic_sample(60.0)
        self.assertEqual(len(s['flagged']), self.agent.TRAFFIC_FLAGGED_ROWS)
        self.assertEqual(sum(1 for r in s['flagged'] if r['proc'] == 'bash'), 5, 'a shell that moved one byte is not pushed out by a busier address')

    def test_a_restart_flags_nothing_at_its_first_reading(self):
        """What is there when sampling starts is the baseline: the first measured sample flags only what appeared after it."""
        plan = self.busy_nginx() + [self.SHELL]
        self.box.update(plan=plan, step=0)
        self.assertIsNone(self.agent.traffic_sample(0.0))
        self.assertTrue(all(t < 0 for t in self.agent._TRAFFIC_SEEN.values()), 'the baseline marks what is there as old')
        self.assertTrue(all(t < 0 for t in self.agent._TRAFFIC_LISTEN.values()))

    def test_the_memory_of_addresses_is_bounded(self):
        a = self.agent
        a.TRAFFIC_MEMORY = 50
        rows = {('out', '203.0.113.%d' % (i % 250 + 1) if i < 250 else '198.51.%d.%d' % (i // 250, i % 250 + 1), 443, 'curl'): [1, 1, 1] for i in range(300)}
        a._traffic_remember(rows, set(), 10.0)
        self.assertLessEqual(len(a._TRAFFIC_SEEN), 50)

    def test_turning_sampling_off_forgets_what_was_seen(self):
        self.sample([self.SHELL] + self.busy_nginx())
        self.assertTrue(self.agent._TRAFFIC_SEEN)
        self.agent._set_traffic_every(0)
        self.assertEqual((self.agent._TRAFFIC_SEEN, self.agent._TRAFFIC_LISTEN), ({}, {}))


def row(d='out', ip='8.8.8.8', port=4444, proc='bash', n=1, tx=10, rx=10):
    return {'d': d, 'ip': ip, 'port': port, 'proc': proc, 'n': n, 'tx': tx, 'rx': rx}


class TestTheServerKeepsThem(unittest.TestCase):

    def clean(self, rows, flagged=None, **extra):
        raw = {'win': 60, 'rows': rows, 'conns': len(rows), 'other': {'n': 0, 'tx': 0, 'rx': 0, 'rows': 0}}
        if flagged is not None:
            raw['flagged'] = flagged
        raw.update(extra)
        return T.clean_sample(raw, 1_000)

    def busy(self, n=100):
        return [row('in', '10.2.%d.%d' % (i // 200, i % 200 + 1), 443, 'nginx', 1, 5000, 5000) for i in range(n)]

    def test_the_flagged_row_is_kept_next_to_the_busiest(self):
        s = self.clean(self.busy(), [row()])
        self.assertEqual(len(s['rows']), 101)
        self.assertIn('bash', {r['proc'] for r in s['rows']})

    def test_the_totals_count_the_flagged_rows_once(self):
        s = self.clean(self.busy(), [row(tx=7, rx=9)])
        self.assertEqual((s['tx'], s['rx']), (100 * 5000 + 7, 100 * 5000 + 9))
        self.assertEqual(s['other']['rows'], 0)
        dup = self.clean(self.busy(), [self.busy()[0]])
        self.assertEqual(len(dup['rows']), 100, 'a row that is already among the busiest is not added twice')
        self.assertEqual(dup['tx'], 100 * 5000)

    def test_the_list_is_held_to_its_limit_whatever_the_host_sent(self):
        flood = [row(ip='8.8.%d.%d' % (i // 250, i % 250 + 1)) for i in range(T.MAX_FLAGGED * 3)]
        s = self.clean(self.busy(), flood)
        self.assertEqual(len(s['rows']), 100 + T.MAX_FLAGGED)

    def test_rows_that_are_not_rows_are_dropped_like_any_other(self):
        s = self.clean(self.busy(5), ['x', None, {'d': 'sideways', 'ip': '8.8.8.8', 'port': 1, 'n': 1, 'tx': 1, 'rx': 1}, {'d': 'out', 'ip': '127.0.0.1', 'port': 1, 'n': 1, 'tx': 1, 'rx': 1},
                                       row(proc='nc')])
        self.assertEqual([r['proc'] for r in s['rows'] if r['d'] == 'out'], ['nc'])

    def test_a_list_that_is_not_a_list_and_an_old_agent_change_nothing(self):
        for bad in ('flagged', {'a': 1}, 7, True):
            s = self.clean(self.busy(5), bad)
            self.assertEqual(len(s['rows']), 5, repr(bad))
        s = self.clean(self.busy(5))
        self.assertEqual(len(s['rows']), 5)

    def test_the_busiest_cut_is_as_before(self):
        s = self.clean(self.busy(130))
        self.assertEqual((len(s['rows']), s['other']['rows']), (100, 30))


class TestADetectionOnABusyHost(RequestCase):
    """The agent's own sample through the real ingest, the real sweep and the real alert (the finding's reproduction)."""
    FAKE_FIRE = False               # the alert is recorded by the real fan-out; no destination is configured, so nothing leaves

    def setUp(self):
        super().setUp()
        self.now = int(time.time())
        self.put(devices={'lin3': {'name': 'web02', 'os': 'Ubuntu 22.04', 'token': 't', 'monitored': True, 'last_seen': self.now, 'poll_interval': 60}},
                 detections_module_enabled=True, traffic_module_enabled=True, traffic_every=60)

    def run_sample(self, plan):
        return FakeHost().sample(plan)

    def findings(self):
        self.api._LOAD_CACHE.clear()
        self.api.run_detections_if_due()
        self.api._LOAD_CACHE.clear()
        rec = (self.api.load(self.api.DETECTIONS_FILE) or {}).get('lin3') or {}
        return rec.get('found') or []

    def test_a_shell_on_a_busy_host_is_found(self):
        sample = self.run_sample([SHELL] + busy_nginx())
        self.assertEqual([r['proc'] for r in sample['flagged']], ['bash'])
        self.api.traffic_handlers_mod.ingest('lin3', sample, self.now)
        found = self.findings()
        self.assertEqual([f.get('rule') for f in found], ['interpreter_egress'], found)
        alerts = [a for a in (self.api.load(self.api.ALERTS_FILE) or {}).get('alerts', []) if a.get('device_id') == 'lin3']
        self.assertEqual(len(alerts), 1)

    def test_the_same_host_without_the_flagged_rows_finds_nothing(self):
        """The control: what the host sent before 8.0.2."""
        sample = self.run_sample([SHELL] + busy_nginx())
        sample.pop('flagged')
        self.api.traffic_handlers_mod.ingest('lin3', sample, self.now)
        self.assertEqual(self.findings(), [])


class TestTheGuides(unittest.TestCase):

    def test_the_guides_say_what_is_kept(self):
        traffic = (ROOT / 'docs' / 'traffic.md').read_text(encoding='utf-8')
        self.assertIn('except up to 100 rows that the Detections rules read', traffic)
        det = (ROOT / 'docs' / 'detections.md').read_text(encoding='utf-8')
        self.assertIn('**A busy host.**', det)

    def test_the_two_agent_files_are_the_same_file(self):
        self.assertEqual((ROOT / 'client' / 'remotepower-agent').read_bytes(), (ROOT / 'client' / 'remotepower-agent.py').read_bytes())


if __name__ == '__main__':
    unittest.main()
