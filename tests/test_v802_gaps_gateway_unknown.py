#!/usr/bin/env python3
"""A gateway whose ping could not run is unknown, not down (8.0.2, gaps).

The Linux agent's `get_network_gateway` says `reachable: None` when the ping command could not run, and its own comment says the server treats that as "unknown, not an outage". The
heartbeat read it with `bool(...)`, so None became False, the host raised `gateway_unreachable` and the Checks row went critical, for every host that has no ping command (a minimal
container image is one). The Checks engine, the Data Explorer, the roll-ups and the risk score already read the answer as three states, and only an explicit False counts.

What this module holds, through the real heartbeat handler: None is stored as unknown (the Checks row says so and nothing is raised), the state the host last said for certain survives an
unknown answer (an outage that is open when the ping stops running closes when the gateway is known to answer again, and an unknown answer is never a recovery), a certain answer
behaves as it did (False once raises the outage and True the recovery), and the Fleet Query criterion lists the hosts whose gateway answered "no" and not those that could not ask.
"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-gaps-gwunknown-'))
_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

import checks  # noqa: E402
import win_host_support as S  # noqa: E402
from test_ip_intel import _fresh_api  # noqa: E402

TOKEN = 'b' * 64
GW = '192.0.2.1'


class _Gateway(unittest.TestCase):

    def setUp(self):
        self.api = _fresh_api()
        now = int(time.time())
        self.api.save(self.api.DEVICES_FILE, {'d1': {'name': 'web01', 'hostname': 'web01', 'os': 'Debian GNU/Linux 12', 'token': TOKEN, 'last_seen': now, 'enrolled': now, 'tags': [], 'group': '',
                                                     'sysinfo': {}, 'agentless': False}})
        self.api._LOAD_CACHE.clear()
        self.events = []
        real = self.api.fire_webhook
        self.addCleanup(setattr, self.api, 'fire_webhook', real)
        self.api.fire_webhook = lambda ev, payload=None, *a, **k: self.events.append(ev)

    def beat(self, reachable, **gw):
        status, body = S.beat(self.api, 'd1', TOKEN, {'hostname': 'web01', 'cpu': 'x', 'gateway': dict({'ip': GW, 'reachable': reachable}, **gw)})
        self.assertEqual(status, 200, body)
        return self.stored()

    def stored(self):
        self.api._LOAD_CACHE.clear()
        return (self.api.load(self.api.DEVICES_FILE)['d1'].get('sysinfo') or {}).get('gateway') or {}

    def gateway_events(self):
        return [e for e in self.events if e.startswith('gateway_')]

    def row(self):
        si = {'gateway': self.stored()}
        return next((r for r in checks._host_checks('d1', {'name': 'web01', 'last_seen': int(time.time()), 'sysinfo': si}, now=int(time.time())) if r['key'] == 'gateway'), None)


class TestAnUnknownAnswer(_Gateway):

    def test_none_is_stored_as_unknown_and_raises_nothing(self):
        got = self.beat(None)
        self.assertIsNone(got['reachable'])
        self.assertEqual(got['ip'], GW)
        self.assertEqual(self.gateway_events(), [])

    def test_the_checks_row_says_unknown_and_the_data_explorer_has_no_answer(self):
        self.beat(None)
        row = self.row()
        self.assertEqual((row['status'], row['output']), ('unknown', GW + ': unknown'))
        self.beat(False)
        self.assertEqual((self.row()['status'], self.row()['output']), ('critical', GW + ': unreachable'), 'the control: a certain no is still critical')
        self.beat(None)
        self.assertEqual(self.row()['status'], 'unknown', 'and an unknown after it says so again')

    def test_a_host_that_could_not_ask_is_not_in_the_fleet_query_for_an_unreachable_gateway(self):
        self.beat(None)
        self.assertEqual(self.query_names(), [])
        self.beat(False)
        self.assertEqual(self.query_names(), ['web01'])
        self.beat(True)
        self.assertEqual(self.query_names(), [])

    def query_names(self):
        status, body = S.call(self.api, self.api.handle_fleet_query, role='admin', query='gateway_unreachable=1')
        self.assertEqual(status, 200, body)
        return sorted(d['name'] for d in body.get('devices') or [])

    def test_the_explorer_has_no_answer_for_an_unknown_gateway(self):
        self.beat(None)
        status, got = S.call(self.api, lambda: self.api.respond(200, {'rows': self.api._qe_devices_rows()}), role='admin')
        self.assertEqual(status, 200)
        self.assertIsNone(next(r for r in got['rows'] if r['device_id'] == 'd1')['gateway_reachable'])
        self.beat(False)
        status, got = S.call(self.api, lambda: self.api.respond(200, {'rows': self.api._qe_devices_rows()}), role='admin')
        self.assertIs(next(r for r in got['rows'] if r['device_id'] == 'd1')['gateway_reachable'], False)


class TestACertainAnswerIsWhatItWas(_Gateway):

    def test_down_raises_the_outage_once_and_up_raises_the_recovery_once(self):
        self.beat(True)
        self.assertEqual(self.gateway_events(), [])
        self.beat(False)
        self.assertEqual(self.gateway_events(), ['gateway_unreachable'])
        self.beat(False)
        self.assertEqual(self.gateway_events(), ['gateway_unreachable'], 'held, not raised again')
        got = self.beat(True)
        self.assertEqual(self.gateway_events(), ['gateway_unreachable', 'gateway_reachable'])
        self.assertTrue(got['reachable'] and got['last_known'])

    def test_a_host_that_sends_no_answer_key_is_reachable_as_before(self):
        status, body = S.beat(self.api, 'd1', TOKEN, {'hostname': 'web01', 'cpu': 'x', 'gateway': {'ip': GW}})
        self.assertEqual(status, 200, body)
        self.assertIs(self.stored()['reachable'], True)
        self.assertEqual(self.gateway_events(), [])


class TestAnUnknownAnswerBetweenTwoCertainOnes(_Gateway):

    def test_an_outage_that_is_open_when_the_ping_stops_closes_when_the_gateway_answers_again(self):
        self.beat(False)
        self.assertEqual(self.gateway_events(), ['gateway_unreachable'])
        got = self.beat(None)
        self.assertIsNone(got['reachable'])
        self.assertIs(got['last_known'], False, 'what the host last said for certain')
        self.assertEqual(self.gateway_events(), ['gateway_unreachable'], 'unknown is not a recovery and not a second outage')
        self.beat(None)
        self.beat(True)
        self.assertEqual(self.gateway_events(), ['gateway_unreachable', 'gateway_reachable'])

    def test_a_gateway_that_was_up_stays_quiet_through_an_unknown_answer(self):
        self.beat(True)
        self.beat(None)
        self.beat(True)
        self.assertEqual(self.gateway_events(), [], 'an unknown answer is not an outage, and the answer after it is not a recovery')

    def test_a_gateway_that_was_up_and_then_cannot_be_asked_and_then_is_down_raises_the_outage(self):
        self.beat(True)
        self.beat(None)
        self.assertEqual(self.gateway_events(), [])
        self.beat(False)
        self.assertEqual(self.gateway_events(), ['gateway_unreachable'])

    def test_a_record_stored_before_the_field_existed_is_read_by_its_reachable_answer(self):
        """The stored gateway of a host that last reported before 8.0.2 has `reachable` and no `last_known`."""
        self.api.save(self.api.DEVICES_FILE, {'d1': dict(self.api.load(self.api.DEVICES_FILE)['d1'], sysinfo={'gateway': {'ip': GW, 'reachable': False}})})
        self.api._LOAD_CACHE.clear()
        self.beat(True)
        self.assertEqual(self.gateway_events(), ['gateway_reachable'])
        self.api.save(self.api.DEVICES_FILE, {'d1': dict(self.api.load(self.api.DEVICES_FILE)['d1'], sysinfo={'gateway': {'ip': GW, 'reachable': True}})})
        self.api._LOAD_CACHE.clear()
        self.beat(None)
        self.assertEqual(self.gateway_events(), ['gateway_reachable'])

    def test_the_backend_under_test_is_the_one_asked_for(self):
        self.assertEqual(self.api._storage_backend(), os.environ.get('RP_STORAGE_BACKEND') or 'json')


if __name__ == '__main__':
    unittest.main()
