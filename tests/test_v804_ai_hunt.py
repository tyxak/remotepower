#!/usr/bin/env python3
"""8.0.4: the AI hunt -- a model reads a host's new log lines, a finding raises an alert, and an address may be blocked.

The model call is the only stand-in. The alert goes through `fire_webhook` and `_record_alert`, the block through the real command queue and the ban through the Threat Intel
store, and each claim about what is NOT done (a line sent twice, an ignored address, a quote the model made up, a block without the switch) has its own case.
"""

import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-aihunt-'))
_TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_TESTS.parent / 'server' / 'cgi-bin'))

import aihunt as H  # noqa: E402
from test_v800_detections_sweep import PUB, PUB2, _Server, device  # noqa: E402

AI = {'enabled': True, 'provider': 'ollama', 'model': 'm1', 'base_url': 'http://localhost:11434/v1', 'privacy': {'send_journal': True}}
LOG = [f'sshd[1]: Failed password for root from {PUB} port 40000 ssh2', f'sshd[2]: Accepted password for root from {PUB} port 40001 ssh2', 'systemd[1]: Started backup']


def answer(**kw):
    f = {'title': 'Password guessed', 'severity': 'high', 'why': 'IP1 failed and then got in.', 'lines': [1, 2], 'attackers': ['IP1']}
    f.update(kw)
    return {'ok': True, 'text': json.dumps({'findings': [f]}), 'model': 'm1'}


class TestThePureRules(unittest.TestCase):

    def test_every_address_is_a_placeholder_and_a_clock_is_not_an_address(self):
        lines = [('a', f'10:22:31 from {PUB} to 10.0.0.7 and 2001:db8::1'), ('a', f'again {PUB}')]
        out, names = H.tokenise(lines)
        self.assertNotIn(PUB, ' '.join(out))
        self.assertNotIn('2001:db8::1', ' '.join(out))
        self.assertIn('10:22:31', out[0])
        self.assertEqual(len(names), 3)
        self.assertEqual(out[1], 'again ' + [k for k, v in names.items() if v == PUB][0])

    def test_a_line_is_sent_once(self):
        first = H.select_lines([('j', ['a', 'b', 'a'])], [])
        self.assertEqual([t for _s, t in first], ['a', 'b'])
        self.assertEqual(H.select_lines([('j', ['a', 'b', 'c'])], [H.line_key('a'), H.line_key('b')]), [('j', 'c')])

    def test_a_run_is_bounded_and_keeps_the_suspicious_lines(self):
        lines = ['quiet line %d' % i for i in range(1000)] + ['Failed password for root']
        picked = H.select_lines([('j', ['Failed password for admin'] + lines)], [])
        self.assertLessEqual(len(picked), H.LINES_PER_RUN)
        self.assertIn(('j', 'Failed password for admin'), picked)

    def test_a_finding_must_point_at_real_lines_and_name_addresses_that_stand_in_them(self):
        lines = [('j', f'from {PUB} fail'), ('j', f'from {PUB2} ok')]
        tok, names = H.tokenise(lines)
        self.assertEqual(H.findings([{'title': 't', 'lines': [9]}, {'title': 't', 'lines': ['1']}, {'title': 't'}], lines, tok, names), [])
        got = H.findings([{'title': 't', 'severity': 'nonsense', 'lines': [1], 'attackers': ['IP1', 'IP2', 'IP9', '8.8.8.8']}], lines, tok, names)
        self.assertEqual((got[0]['ips'], got[0]['severity'], got[0]['evidence'][0]['line']), ([PUB], 'medium', f'from {PUB} fail'))

    def test_an_answer_that_is_not_json_is_not_an_empty_answer(self):
        self.assertIsNone(H.parse_answer('I found nothing.'))
        self.assertEqual(H.parse_answer('```json\n{"findings": []}\n```'), [])

    def test_the_ignore_list_takes_addresses_and_networks_only(self):
        self.assertEqual(H.parse_ignore('203.0.113.7\n198.51.100.9/24, 203.0.113.7'), (['203.0.113.7', '198.51.100.0/24'], None))
        for bad in (['host.example'], ['0.0.0.0/0'], 7):
            self.assertIsNotNone(H.parse_ignore(bad)[1], bad)

    def test_one_bad_setting_refuses_the_body(self):
        for body in ({'enabled': 'yes'}, {'interval_minutes': 1}, {'provider': 'x'}, {'block_min_severity': 'low'}, {'hosts': ['../x']}):
            self.assertIsNotNone(H.clean_update(body, {})[1], body)
        new, err = H.clean_update({'api_key': ''}, {'api_key': 'k1'})
        self.assertEqual((err, new['api_key']), (None, 'k1'))

    def test_who_is_not_blocked(self):
        cfg = H.settings({'auto_block': True})
        f = {'severity': 'high'}
        known = {PUB: {'score': 90, 'last': None}}

        def ok(ip=PUB, c=cfg, fd=f, ig=(), pr=(), intel=known):
            return H.block_refusal(ip, fd, c, list(ig), list(pr), intel, 1000)

        self.assertEqual(ok(), '')
        self.assertEqual(ok(c=H.settings({})), 'auto-block is off')
        self.assertTrue(ok(fd={'severity': 'medium'}))
        self.assertTrue(ok(ip='10.0.0.7'))
        self.assertEqual(ok(ig=H.ip_intel.parse_cidrs([PUB])), 'on the ignore list')
        self.assertEqual(ok(pr=H.ip_intel.parse_cidrs([PUB])), 'on the never-block list')
        self.assertTrue(ok(intel={}), 'a log line is partly the attacker\'s: nothing else vouches for this address')
        self.assertEqual(ok(c=H.settings({'auto_block': True, 'require_corroboration': False}), intel={}), '')


class _Hunt(_Server):

    def setUp(self):
        super().setUp()
        self.api._external_scheduler_active = lambda: True
        self.mod = self.api.aihunt_handlers_mod
        self.calls = []
        self.reply = answer()
        real = self.mod.ai_provider.chat
        self.addCleanup(setattr, self.mod.ai_provider, 'chat', real)

        def chat(cfg, messages, system=None, **kw):
            self.calls.append((cfg, messages[0]['content'], system))
            return self.reply
        self.mod.ai_provider.chat = chat
        self.hunt({'enabled': True})

    def hunt(self, settings, journal=LOG, **cfg):
        now = int(time.time())
        self.put({'web01': device(journal=list(journal))}, ai=AI, ai_hunt=settings, **cfg)
        self.api.save(self.api.LOG_SWEEP_FILE, {'web01': {'ts': now, 'files': []}})
        self.api._LOAD_CACHE.clear()

    def run_once(self):
        """A run of the cadence with this host due."""
        with self.api._LockedUpdate(self.api.AIHUNT_FILE) as st:
            st['last_call'] = 0
            for h in (st.get('hosts') or {}).values():
                h['last'] = 0
        self.api._LOAD_CACHE.clear()
        self.api.run_ai_hunt_if_due()
        self.api._LOAD_CACHE.clear()

    def store(self):
        self.api._LOAD_CACHE.clear()
        return self.api.load(self.api.AIHUNT_FILE) or {}

    def raised(self):
        self.api._LOAD_CACHE.clear()
        got = self.api.load(self.api.ALERTS_FILE) or {}
        return [a for a in got.get('alerts') or [] if a.get('event') == 'ai_hunt_finding']

    def ipintel(self):
        self.api._LOAD_CACHE.clear()
        return self.api.load(self.api.IPINTEL_FILE) or {}

    def queued(self):
        self.api._LOAD_CACHE.clear()
        return json.dumps(self.api.load(self.api.CMDS_FILE) or {})


class TestTheHunt(_Hunt):

    def test_off_means_no_model_call(self):
        self.hunt({})
        self.run_once()
        self.assertEqual(self.calls, [])

    def test_without_the_journal_privacy_switch_nothing_is_sent(self):
        self.put({'web01': device(journal=LOG)}, ai=dict(AI, privacy={}), ai_hunt={'enabled': True})
        self.run_once()
        self.assertEqual(self.calls, [])

    def test_a_finding_raises_an_alert_with_its_severity_and_address(self):
        self.run_once()
        self.assertEqual(len(self.calls), 1)
        self.assertNotIn(PUB, self.calls[0][1], 'the address leaves the server as a placeholder')
        self.assertIn('IP1', self.calls[0][1])
        rows = self.raised()
        self.assertEqual(len(rows), 1, self.store())
        self.assertEqual((rows[0]['severity'], rows[0]['device_id'], rows[0]['payload']['ip']), ('high', 'web01', PUB))
        self.assertIn(PUB + ' failed and then got in', rows[0]['payload']['detail'])
        found = self.store()['findings'][0]
        self.assertEqual((found['evidence'][0]['line'], found['actions']), (LOG[0], []))

    def test_the_same_lines_are_not_read_twice(self):
        self.run_once()
        self.run_once()
        self.assertEqual(len(self.calls), 1)
        self.assertEqual(len(self.raised()), 1)

    def test_a_failed_call_leaves_the_lines_unread(self):
        self.reply = {'ok': False, 'error': 'no model'}
        self.run_once()
        self.assertEqual((self.store()['last_error']['error'], self.raised()), ('no model', []))
        self.reply = answer()
        self.run_once()
        self.assertEqual(len(self.raised()), 1)

    def test_the_daily_cap_holds(self):
        self.hunt({'enabled': True, 'daily_cap': 1})
        self.run_once()
        self.hunt({'enabled': True, 'daily_cap': 1}, journal=['a new failed line'])
        self.run_once()
        self.assertEqual(len(self.calls), 1)

    def test_below_the_alert_severity_there_is_a_finding_and_no_alert(self):
        self.reply = answer(severity='low')
        self.run_once()
        self.assertEqual((len(self.store()['findings']), self.raised()), (1, []))


class TestBlocking(_Hunt):

    def on(self, **kw):
        self.hunt(dict({'enabled': True, 'auto_block': True, 'require_corroboration': False}, **kw))

    def test_nothing_is_blocked_without_the_switch(self):
        self.run_once()
        self.assertNotIn(PUB, self.queued())
        self.assertEqual(self.ipintel().get('blocks'), None)

    def test_the_host_firewall(self):
        self.on(block_where='host')
        self.run_once()
        rec = self.ipintel()['blocks']['web01'][PUB]
        self.assertEqual((rec['kind'], rec['until'] - rec['at']), ('ai', 24 * 3600))
        self.assertIn(PUB, self.queued())
        self.assertEqual(self.store()['findings'][0]['actions'][0]['done'], 'host firewall')

    def test_an_ignored_address_is_not_blocked_or_reported(self):
        self.on(ignore=[PUB])
        self.run_once()
        self.assertNotIn(PUB, self.queued())
        self.assertEqual((self.raised(), self.store()['findings']), ([], []))

    def test_cloudflare(self):
        self.hunt({'enabled': True, 'auto_block': True, 'require_corroboration': False, 'block_where': 'edge'},
                  ip_intel={'edgelist_enabled': True, 'edge_account_id': 'a' * 32}, edge_list_token='t' * 40)
        self.run_once()
        self.assertIn(PUB, self.ipintel()['edgeban'], self.store())
        self.assertNotIn(PUB, self.queued())
        self.assertEqual(self.store()['edge'], [PUB])

    def test_cloudflare_that_is_not_set_up_is_said(self):
        self.on(block_where='edge')
        self.run_once()
        act = self.store()['findings'][0]['actions'][0]
        self.assertEqual(act['done'], '')
        self.assertIn('Cloudflare edge blocklist is not set up', act['why'])

    def test_ignoring_an_address_lifts_what_the_hunt_blocked(self):
        self.on(block_where='host')
        self.run_once()
        st, got = self.call(self.api.handle_ai_hunt_ignore, body={'ip': PUB}, method='POST')
        self.assertEqual((st, got), (200, {'ok': True, 'lifted': 1}))
        self.assertFalse(self.ipintel().get('blocks'))
        self.assertIn(PUB, self.cfg()['ai_hunt']['ignore'])


class TestTheDebugLog(_Hunt):

    def log(self):
        return self.store().get('log') or []

    def test_a_run_says_what_was_sent_what_came_back_and_what_followed(self):
        self.run_once()
        row = self.log()[-1]
        self.assertEqual((row['outcome'], row['device_id'], row['reported'], row['kept'], row['alerts']), ('ok', 'web01', 1, 1, 1))
        self.assertEqual((row['lines'], row['held']), (len(LOG), len(LOG)))
        self.assertIn('IP1', row['sent'])
        self.assertNotIn(PUB, row['sent'], 'the entry holds the prompt as it left')
        self.assertTrue(row['answer'])

    def test_it_says_what_each_log_gave_and_only_the_newest_keep_the_whole_prompt(self):
        for i in range(5):
            self.hunt({'enabled': True, 'daily_cap': 50}, journal=[f'a failed line number {i} ' + 'x' * 300] + [f'run {i} failed {n} ' + 'y' * 300 for n in range(20)])
            self.run_once()
        rows = [r for r in self.log() if r.get('sent')]
        self.assertEqual(rows[-1]['files'][0], ['journal', 21, 21])
        self.assertEqual([bool(r.get('cut')) for r in rows], [True, True, False, False, False])
        self.assertGreater(len(rows[-1]['sent']), self.mod.LOG_TEXT_CHARS)

    def test_a_dismissed_finding_leaves_no_trace_but_the_read_lines(self):
        self.hunt({'enabled': True, 'daily_cap': 50, 'alerts': True, 'alert_min_severity': 'low'}, journal=[f'sshd: Failed password for root from {PUB}'])
        self.run_once()
        found = self.mod._store_ro()['findings']
        self.assertTrue(found)
        st, got = self.call(self.api.handle_ai_hunt_clear, body={'id': 'h-nothing'}, method='POST')
        self.assertEqual(st, 404)
        st, got = self.call(self.api.handle_ai_hunt_clear, body={'id': found[0]['id']}, method='POST')
        self.assertEqual((st, got['findings']), (200, 1))
        self.assertEqual(len(self.mod._store_ro()['findings']), len(found) - 1)
        self.assertNotIn(PUB, (self.api.load(self.api.IPINTEL_FILE) or {}).get('attackers') or {})
        open_alerts = [a for a in (self.api.load(self.api.ALERTS_FILE) or {}).get('alerts', []) if a.get('event') == 'ai_hunt_finding' and not a.get('resolved_at')]
        self.assertEqual(open_alerts, [])
        self.assertTrue(any(h.get('seen') for h in self.mod._store_ro()['hosts'].values()))
        st, got = self.call(self.api.handle_ai_hunt_clear, body={'what': 'log'}, method='POST')
        self.assertEqual((st, self.mod._store_ro()['log']), (200, []))
        st, got = self.call(self.api.handle_ai_hunt_clear, body={}, method='POST')
        self.assertEqual(st, 400)

    def test_a_failed_call_and_a_run_with_nothing_new_are_entries(self):
        self.reply = {'ok': False, 'error': 'no model'}
        self.run_once()
        self.assertEqual((self.log()[-1]['outcome'], self.log()[-1]['why']), ('failed', 'no model'))
        self.reply = answer()
        self.run_once()
        self.run_once()
        self.assertEqual(self.log()[-1]['outcome'], 'nothing')

    def test_a_hunt_that_cannot_run_says_why_and_does_not_fill_the_log(self):
        self.put({'web01': device(journal=LOG)}, ai=dict(AI, privacy={}), ai_hunt={'enabled': True})
        self.run_once()
        self.run_once()
        self.run_once()
        self.assertEqual([r['outcome'] for r in self.log()], ['blocked'])
        self.assertIn('Send journal / log content', self.log()[0]['why'])

    def test_only_the_operator_reads_it(self):
        self.run_once()
        _, got = self.call(self.api.handle_ai_hunt_get)
        self.assertEqual(got['log'][0]['outcome'], 'ok')
        _, got = self.call(self.api.handle_ai_hunt_get, token='v')
        self.assertNotIn('log', got)


class TestTheRoutes(_Hunt):

    def test_only_the_operator_changes_settings_and_the_key_is_never_sent(self):
        st, _ = self.call(self.api.handle_ai_hunt_settings, body={'settings': {'enabled': True}}, method='POST', token='v')
        self.assertEqual(st, 403)
        st, got = self.call(self.api.handle_ai_hunt_settings, body={'settings': {'provider': 'claude', 'api_key': 'sk-ant-test-1234'}}, method='POST')
        self.assertEqual(st, 200, got)
        st, got = self.call(self.api.handle_ai_hunt_get)
        self.assertEqual((st, got['settings']['api_key_set'], 'api_key' in got['settings']), (200, True, False))
        self.assertNotIn('sk-ant-test-1234', json.dumps(got))
        st, got = self.call(self.api.handle_ai_hunt_get, token='v')
        self.assertEqual((st, 'settings' in got, got['editable']), (200, False, False))

    def test_claude_uses_the_hunts_own_key_and_the_assistants_privacy_switches(self):
        self.hunt({'enabled': True, 'provider': 'claude', 'api_key': 'sk-ant-test-1234'})
        self.run_once()
        cfg = self.calls[0][0]
        self.assertEqual((cfg['provider'], cfg['api_key'], cfg['model']), ('anthropic', 'sk-ant-test-1234', H.CLAUDE_MODEL))
        self.assertEqual((cfg['privacy']['send_journal'], cfg['privacy']['send_ips']), (True, False))

    def test_a_local_model_needs_an_address_and_a_name(self):
        st, got = self.call(self.api.handle_ai_hunt_settings, body={'settings': {'enabled': True, 'provider': 'local'}}, method='POST')
        self.assertEqual(st, 400, got)


if __name__ == '__main__':
    unittest.main()
