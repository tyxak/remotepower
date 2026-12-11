#!/usr/bin/env python3
"""8.0.4: the AI hunt inside the rest of Threat Intel, and the hostile count of the Log sources table.

The count read 0 almost always: the newest report of a host replaced the one before, an agent reports every ten minutes with nothing new, and a look
that counted one or two hostile requests (no address reached the minimum) was not sent at all."""

import json
import sys
import time
import unittest
from pathlib import Path

_TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS))

from test_v749_agent_threat_regex import run_child  # noqa: E402
from test_v804_ai_hunt import LOG, PUB, _Hunt  # noqa: E402


def _src(events):
    return [{'kind': 'web', 'path': '/var/log/nginx/access.log', 'state': 'ok', 'lines': 4, 'parsed': 4, 'events': events}]


class TestTheAgentSendsWhatItCounted(unittest.TestCase):

    def test_a_quiet_pass_with_hostile_requests_is_sent(self):
        out, timed_out = run_child('''
            now = 1_000_000
            state = {'sig': 'same', 'status_at': now - 60}
            quiet = [{'events': 0}]
            print(agent._ts_should_report([], quiet, 'same', state, now),
                  agent._ts_should_report([], [{'events': 0}, {'events': 2}], 'same', state, now),
                  agent._ts_should_report([], quiet, 'other', state, now),
                  agent._ts_should_report([], quiet, 'same', state, now + 600))
        ''', 60)
        self.assertFalse(timed_out)
        self.assertEqual(out.split(), ['False', 'True', 'True', 'True'])


class TestTheServerAddsItUp(_Hunt):

    def note(self, events, now):
        self.api.ip_intel_note_evidence('web01', [], {'sources': _src(events)}, now)
        self.api._LOAD_CACHE.clear()

    def shown(self):
        _, got = self.call(self.api.handle_ip_intel)
        return got['sensors'][0]['sources'][0]

    def test_a_report_with_nothing_new_keeps_the_count(self):
        now = int(time.time())
        self.note(3, now - 1200)
        self.note(2, now - 600)
        self.note(0, now)
        row = self.shown()
        self.assertEqual((row['events'], row['events_day']), (0, 5))
        self.assertNotIn('day', row, 'the hourly counts are the server\'s own')

    def test_what_is_older_than_a_day_leaves(self):
        now = int(time.time())
        self.note(7, now - 25 * 3600)
        self.note(1, now)
        self.assertEqual(self.shown()['events_day'], 1)

    def test_a_host_cannot_send_its_own_total(self):
        clean = self.api.threat_sensor_handlers_mod._clean_sources([dict(_src(1)[0], day=[[1, 99]], events_day=99)])
        self.assertEqual(sorted(clean[0]), ['events', 'kind', 'lines', 'parsed', 'path', 'state'])


class TestWebLogsReachTheHunt(unittest.TestCase):

    def test_a_noisy_journal_does_not_crowd_out_the_access_log(self):
        import aihunt as H
        journal = [f'sshd[{i}]: Failed password for root' for i in range(600)]
        access = [f'93.184.216.34 "GET /page/{i} HTTP/1.1" 200' for i in range(300)]
        got = H.select_lines([('journal', journal), ('/var/log/nginx/access.log', access)], [])
        per = {name: sum(1 for n, _t in got if n == name) for name in ('journal', '/var/log/nginx/access.log')}
        self.assertEqual(sum(per.values()), H.LINES_PER_RUN)
        self.assertEqual(per, {'journal': H.LINES_PER_RUN // 2, '/var/log/nginx/access.log': H.LINES_PER_RUN // 2})

    def test_a_line_no_keyword_matches_is_sent_from_a_log_full_of_failures(self):
        import aihunt as H
        failed = [f'93.184.216.{i % 200} "GET /wp-login.php?{i} HTTP/1.1" 404' for i in range(600)]
        routine = [f'93.184.216.34 "GET /page/{i} HTTP/1.1" 200' for i in range(600)]
        odd = '93.184.216.35 "POST /uploads/avatar.php HTTP/1.1" 200'
        got = [t for _n, t in H.select_lines([('access', routine[:50] + [odd] + routine[50:] + failed)], [])]
        self.assertIn(odd, got)
        self.assertEqual(sum(' 404' in t for t in got), H.LINES_PER_RUN // 2)

    def test_a_known_address_waits_and_is_named_to_the_model(self):
        import aihunt as H
        known = [f'93.184.216.34 sshd: Failed password {i}' for i in range(300)]
        fresh = [f'93.184.216.35 sshd: Failed password {i}' for i in range(300)]
        got = [t for _n, t in H.select_lines([('journal', fresh + known)], [], {'93.184.216.34'})]
        self.assertEqual({t.split()[0] for t in got}, {'93.184.216.35'})
        self.assertIn('other detections', H.prompt([('journal', 'x')], ['IP1 x'], ['IP1']))
        self.assertNotIn('other detections', H.prompt([('journal', 'x')], ['x']))

    def test_the_sweep_takes_a_quiet_access_log_before_the_error_files(self):
        out, timed_out = run_child('''
            files = [{'path': f'/var/log/app{i}/error.log', 'score': 11.0} for i in range(45)]
            files += [{'path': '/var/log/nginx/shop.access.log', 'score': 2.0}, {'path': '/var/log/apache2/access.log', 'score': 1.0},
                      {'path': '/var/log/nginx/access.log', 'score': 1.5}]
            print(' '.join(c['path'] for c in agent._log_sweep_order(files)[:3]))
        ''', 60)
        self.assertFalse(timed_out)
        self.assertEqual(out.split(), ['/var/log/nginx/shop.access.log', '/var/log/nginx/access.log', '/var/log/apache2/access.log'])


class TestTheHuntInThreatIntel(_Hunt):

    def test_a_finding_is_in_the_attackers_table(self):
        self.run_once()
        att = self.ipintel()['attackers'][PUB]
        self.assertEqual(att['devices']['web01']['unit'], 'ai-hunt')
        _, got = self.call(self.api.handle_ip_intel)
        row = [a for a in got['attackers'] if a['ip'] == PUB][0]
        self.assertEqual([(f['severity'], f['title'] != '') for f in row['ai']], [('high', True)])

    def test_the_models_word_alone_puts_nothing_on_the_cloudflare_list(self):
        self.run_once()
        got = self.mod.edge_blocklist.own_candidates(self.ipintel()['attackers'], int(time.time()), 75, 30)
        self.assertEqual(got, [])

    def test_an_ignored_or_protected_address_gets_no_row(self):
        for extra in ({'ai_hunt': {'enabled': True, 'ignore': [PUB]}}, {'ip_intel': {'never_block': [PUB]}}):
            with self.subTest(**extra):
                self.hunt(extra.get('ai_hunt', {'enabled': True}), ip_intel=extra.get('ip_intel', {}))
                self.api.save(self.api.AIHUNT_FILE, {})
                self.api.save(self.api.IPINTEL_FILE, {})
                self.run_once()
                self.assertNotIn(PUB, self.ipintel().get('attackers') or {})

    def test_the_hunts_host_block_expires_and_is_lifted(self):
        self.hunt({'enabled': True, 'auto_block': True, 'require_corroboration': False, 'block_where': 'host'})
        self.run_once()
        self.assertEqual(self.ipintel()['blocks']['web01'][PUB]['by'], 'ai-hunt')
        with self.api._LockedUpdate(self.api.IPINTEL_FILE) as st:
            st['blocks']['web01'][PUB]['until'] = int(time.time()) - 1
            st['last_sweep'] = 0
        with self.api._LockedUpdate(self.api.CMDS_FILE) as cmds:
            cmds.clear()                      # the block ran on the host
        self.api._LOAD_CACHE.clear()
        self.api.run_ip_intel_if_due()
        self.assertNotIn('web01', self.ipintel().get('blocks') or {})
        self.assertIn(json.dumps('exec:' + self.mod.ip_intel.unblock_command(PUB))[1:-1], self.queued())


if __name__ == '__main__':
    unittest.main()
