#!/usr/bin/env python3
"""8.0.4 sweep: what the AI hunt did with a block, with the model's word and with what it sends.

The model call is the only stand-in, as in tests/test_v804_ai_hunt.py.
"""

import json
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-aihunt-sweep-'))
_TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_TESTS.parent / 'server' / 'cgi-bin'))

import ai_provider  # noqa: E402
import aihunt as H  # noqa: E402
from test_v800_detections_sweep import PUB, PUB2, device  # noqa: E402
from test_v804_ai_hunt import AI, LOG, _Hunt, answer  # noqa: E402

# `_Hunt` carries no test of its own; the classes of test_v804_ai_hunt that do are not imported.


def reply(*rows):
    return {'ok': True, 'text': json.dumps({'findings': list(rows)}), 'model': 'm1'}


def row(line, ip='IP1', title='Password guessed', severity='high'):
    return {'title': title, 'severity': severity, 'why': 'w', 'lines': [line], 'attackers': [ip]}


class TestWhatLeavesTheServer(unittest.TestCase):

    def test_a_file_name_and_a_clock_are_not_a_hostname_and_an_address(self):
        text = '[11/Dec/2026:10:22:31 +0000] "POST /uploads/upload.php HTTP/1.1" 200 5123 Started backup.service 09:05:07'
        got = ai_provider.redact(text, {})
        self.assertEqual(got, text)

    def test_hostnames_addresses_and_hardware_addresses_still_go(self):
        got = ai_provider.redact('db.example.com mail.example.sh 2001:db8::1 52:54:00:ab:cd:ef fe80:1:2:3:4 192.0.2.9 http://web.example.org/index.html', {})
        for secret in ('db.example.com', 'mail.example.sh', '2001:db8::1', '52:54:00:ab:cd:ef', '192.0.2.9', 'web.example.org'):
            self.assertNotIn(secret, got)

    def test_a_placeholder_written_in_a_log_line_is_not_a_placeholder(self):
        lines = [('j', f'Invalid user IP2 from {PUB}'), ('j', f'Accepted password for deploy from {PUB2}')]
        tok, names = H.tokenise(lines)
        other = [k for k, v in names.items() if v == PUB2][0]
        got = H.findings([row(1, ip=other)], lines, tok, names)
        self.assertEqual(got[0]['ips'], [], 'the line it points at does not hold that address')

    def test_a_mapped_address_is_the_ipv4_address(self):
        _tok, names = H.tokenise([('j', f'from ::ffff:{PUB} and {PUB}')])
        self.assertEqual(list(names.values()), [PUB])

    def test_a_thinking_block_before_the_answer_is_not_the_answer(self):
        text = '<think>The line {looks} odd.</think>\n{"findings": []}'
        self.assertEqual(H.parse_answer(text), [])

    def test_a_key_stays_with_the_service_it_was_given_for(self):
        claude, err = H.clean_update({'provider': 'claude', 'api_key': 'sk-ant-1'}, {})
        self.assertIsNone(err)
        local, err = H.clean_update({'provider': 'local', 'base_url': 'http://192.0.2.5:11434/v1', 'model': 'm'}, claude)
        self.assertEqual((err, local['api_key']), (None, ''))
        moved, err = H.clean_update({'base_url': 'http://192.0.2.6:11434/v1'}, dict(local, api_key='k-local', key_for='local http://192.0.2.5:11434/v1'))
        self.assertEqual((err, moved['api_key']), (None, ''))
        # to the assistant and back keeps it
        away, _ = H.clean_update({'provider': 'assistant'}, claude)
        back, _ = H.clean_update({'provider': 'claude'}, away)
        self.assertEqual(back['api_key'], 'sk-ant-1')


class TestTheHuntsBlocks(_Hunt):

    def on(self, journal=LOG, **kw):
        self.hunt(dict({'enabled': True, 'auto_block': True, 'require_corroboration': False, 'block_where': 'host', 'daily_cap': 50}, **kw), journal=journal)

    def test_the_hunt_does_not_vouch_for_an_address_itself(self):
        self.on(require_corroboration=True)
        self.run_once()
        self.assertNotIn(PUB, self.queued())
        self.on(require_corroboration=True, journal=[f'sshd: Failed password for admin from {PUB}'])
        self.reply = reply(row(1))
        self.run_once()
        self.assertNotIn(PUB, self.queued(), 'the only other word for it is the hunt\'s own, from the run before')

    def test_it_does_not_make_an_old_sighting_of_a_sensor_new(self):
        old = int(time.time()) - 40 * 86400
        self.api.save(self.api.IPINTEL_FILE, {'attackers': {PUB: {'first_seen': old, 'last_seen': old, 'devices': {'web01': {'count': 3, 'unit': 'sshd', 'at': old}}}}})
        self.on(require_corroboration=True)
        self.run_once()
        self.assertEqual(self.ipintel()['attackers'][PUB]['devices']['web01']['at'], old)

    def test_a_block_made_by_hand_stays_a_block_made_by_hand(self):
        until = int(time.time()) + 90 * 86400
        self.api.save(self.api.IPINTEL_FILE, {'blocks': {'web01': {PUB: {'at': 1, 'until': until, 'by': 'admin', 'kind': 'manual'}}}})
        self.on()
        self.run_once()
        rec = self.ipintel()['blocks']['web01'][PUB]
        self.assertEqual((rec['kind'], rec['until']), ('manual', until))
        self.assertEqual(self.store()['findings'][0]['actions'][0]['why'], 'already blocked')
        self.call(self.api.handle_ai_hunt_ignore, body={'ip': PUB}, method='POST')
        self.assertEqual(self.ipintel()['blocks']['web01'][PUB]['kind'], 'manual')

    def test_the_block_limit_is_for_the_run_and_not_for_each_finding(self):
        self.reply = reply(row(1, title='one'), row(2, ip='IP2', title='two'))
        self.on(journal=[f'Failed password from {PUB}', f'Failed password from {PUB2}'], max_blocks_per_run=1)
        self.run_once()
        self.assertEqual(len(self.ipintel()['blocks']['web01']), 1, self.store()['findings'])

    def test_a_server_in_maintenance_mode_keeps_the_finding(self):
        self.hunt({'enabled': True, 'auto_block': True, 'require_corroboration': False, 'block_where': 'host'}, maintenance_mode=True)
        self.run_once()
        st = self.store()
        self.assertEqual(len(st.get('findings') or []), 1, st)
        self.assertIn('maintenance', st['findings'][0]['actions'][0]['why'].lower())
        self.assertEqual(len(self.raised()), 1)

    def test_ignore_keeps_the_record_of_a_rule_it_could_not_lift(self):
        self.on()
        self.run_once()
        self.api.save(self.api.CMDS_FILE, {})          # the host has taken the block: the rule is in its firewall
        with self.api._LockedUpdate(self.api.CONFIG_FILE) as c:
            c['maintenance_mode'] = True
        self.api._LOAD_CACHE.clear()
        st, got = self.call(self.api.handle_ai_hunt_ignore, body={'ip': PUB}, method='POST')
        self.assertEqual((st, got.get('lifted'), got.get('kept')), (200, 0, 1), got)
        self.assertIn(PUB, self.ipintel()['blocks']['web01'], 'the firewall rule is still on the host')

    def test_ignore_takes_back_a_block_that_has_not_run_yet(self):
        self.on()
        self.run_once()
        self.call(self.api.handle_ai_hunt_ignore, body={'ip': PUB}, method='POST')
        self.assertNotIn(PUB, self.queued(), 'neither the block nor an unblock is left in the queue')


class TestWhatIsRememberedAsRead(_Hunt):

    def test_a_host_with_more_lines_than_the_floor_is_not_read_round_and_round(self):
        # 4000 held lines, 220 a run: after every one is read, nothing is sent again
        journal = []
        files = [{'path': f'/var/log/app{i}.log', 'lines': [f'app{i} line {n}' for n in range(200)]} for i in range(20)]
        self.hunt({'enabled': True, 'daily_cap': 500}, journal=journal)
        self.api.save(self.api.LOG_SWEEP_FILE, {'web01': {'ts': int(time.time()), 'files': files}})
        self.reply = reply()
        for _ in range(4000 // H.LINES_PER_RUN + 3):
            self.run_once()
        self.assertEqual(len(self.calls), -(-4000 // H.LINES_PER_RUN))


class TestAModelThatTakesLong(_Hunt):

    def test_the_tick_does_not_wait_for_it_and_a_later_one_takes_the_answer(self):
        gate = threading.Event()
        self.addCleanup(gate.set)
        quick = self.mod.ai_provider.chat

        def slow(*a, **k):
            gate.wait(10)
            return quick(*a, **k)
        self.mod.ai_provider.chat = slow
        self.mod.CALL_WAIT_S = 0.05
        started = time.monotonic()
        self.run_once()
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(self.raised(), [])
        self.run_once()                                 # still running: no second call
        gate.set()
        self.mod._job['thread'].join(10)
        self.run_once()
        self.assertEqual((len(self.calls), len(self.raised())), (1, 1))
        self.assertTrue(self.store()['hosts']['web01']['seen'])


class TestAnExpiredBlockThatCannotBeLifted(_Hunt):

    def test_the_record_stays_while_the_rule_does(self):
        now = int(time.time())
        self.put({'web01': device()}, maintenance_mode=True)
        self.api.save(self.api.IPINTEL_FILE, {'blocks': {'web01': {PUB: {'at': now - 100, 'until': now - 1, 'by': 'auto', 'kind': 'web'}}}})
        self.api._LOAD_CACHE.clear()
        self.api.run_ip_intel_if_due()
        rec = (self.ipintel().get('blocks') or {}).get('web01', {}).get(PUB)
        self.assertTrue(rec, 'the unblock was refused, so the rule is still on the host')
        self.assertGreater(rec['until'], now, 'it is tried again later, not on every sweep')


if __name__ == '__main__':
    unittest.main()
