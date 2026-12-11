#!/usr/bin/env python3
"""8.0.4: what reads an AI hunt finding besides its own tab: the risk score, the Data Explorer, Fleet Query, the fleet report, the
host attack flags and fleet knowledge, as for a Detections finding. The Detections module is off here, so every row seen comes from
the hunt. The hunt switched off is the control: nothing reads its findings.
"""

import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-gaps-hunt-'))
_TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_TESTS.parent / 'server' / 'cgi-bin'))

import rag_index  # noqa: E402
from test_v800_detections_sweep import _Server, device  # noqa: E402
from test_v800_push_mark import _run  # noqa: E402

ADDR = '45.9.9.9'
TITLE = 'Web shell planted by the visitor'


def finding(dev, severity, ts, fid, title=TITLE):
    return {'id': fid, 'ts': ts, 'device_id': dev, 'severity': severity, 'title': title, 'why': 'A POST wrote upload.php and then ran it.',
            'ips': [ADDR], 'evidence': [], 'actions': [], 'model': 'm'}


class _Hunted(_Server):

    def setUp(self):
        super().setUp()
        self.configure(True)
        now = int(time.time())
        self.api.save(self.api.AIHUNT_FILE, {'findings': [
            finding('web02', 'high', now - 10 * 86400, 'h-old', 'An old attempt'),     # older than the score's seven days
            finding('web01', 'low', now - 60, 'h-low', 'A scan'),
            finding('web01', 'critical', now - 30, 'h-crit'),
        ]})
        self.api._LOAD_CACHE.clear()

    def configure(self, hunt, **extra):
        self.put({'web01': device(), 'web02': device(id='web02', name='web02', token='t2')}, ai_hunt={'enabled': hunt},
                 detections_module_enabled=False, **extra)

    def ask(self, qs):
        return _run(self.api, self.api.handle_fleet_query, None, method='GET', env={'HTTP_AUTHORIZATION': 'Bearer k', 'QUERY_STRING': qs})

    def factors(self, dev):
        self.api._LOAD_CACHE.clear()
        return {f['kind']: f for r in self.api._compute_fleet_risk() if r['device_id'] == dev for f in r['factors']}


class TestTheRiskScore(_Hunted):

    def test_a_serious_finding_of_the_week_scores(self):
        f = self.factors('web01')['detections']
        self.assertEqual(f['points'], 2 * self.api._RISK_WEIGHTS['detections'])
        self.assertIn('1 serious finding from the AI hunt (' + TITLE, f['detail'])

    def test_an_older_finding_does_not_and_neither_does_a_hunt_that_is_off(self):
        self.assertNotIn('detections', self.factors('web02'))
        self.configure(False)
        self.assertNotIn('detections', self.factors('web01'))


class TestTheDataExplorer(_Hunted):

    def test_the_rows_carry_the_columns_of_a_detection(self):
        self.assertIn('detections', self.api._qe_entity_names())
        st, got = self.call(self.api.handle_query, body={'entity': 'detections'}, method='POST')
        self.assertEqual((st, got['meta']['total']), (200, 3), got)
        r = [x for x in got['rows'] if x['severity'] == 'critical'][0]
        self.assertEqual(set(r), set(self.api._QE_DETECTIONS_FIELDS))
        self.assertEqual((r['rule'], r['rule_title'], r['address'], r['device_name']), ('ai_hunt', 'AI hunt', ADDR, 'web01'))
        self.assertTrue(r['detail'].startswith(TITLE + '. '))
        self.assertIsInstance(r['raised_at'], int)
        self.assertIsNone([x for x in got['rows'] if x['severity'] == 'low'][0]['raised_at'], 'below the alert threshold')

    def test_only_the_hosts_the_caller_sees_and_nothing_while_off(self):
        self.api._scope_filter_devices = lambda devs: {k: v for k, v in devs.items() if k == 'web02'}
        self.assertEqual([r['device_id'] for r in self.api._qe_detections_rows()], ['web02'])
        self.configure(False)
        self.assertEqual(self.api._qe_detections_rows(), [])
        self.assertNotIn('detections', self.api._qe_entity_names())


class TestFleetQuery(_Hunted):

    def test_detected_matches_the_hunt(self):
        for needle, want in (('ai%20hunt', ['web01', 'web02']), ('upload.php', ['web01', 'web02']), ('web%20shell', ['web01']), (ADDR, ['web01', 'web02']), ('nothing-here', [])):
            st, got = self.ask('detected=' + needle)
            self.assertEqual((st, sorted(r['device_id'] for r in got['devices'])), (200, want), needle)
        self.configure(False)
        st, got = self.ask('detected=ai%20hunt')
        self.assertEqual((st, got['devices']), (200, []))


class TestTheReportAndTheAssistant(_Hunted):

    def threats(self, days=30):
        self.api._LOAD_CACHE.clear()
        return self.api.reports_handlers_mod._threats_section(self.api._load_ro(self.api.DEVICES_FILE), int(time.time()), days=days)

    def test_the_report_counts_the_findings_of_its_period(self):
        self.assertEqual(self.threats()['detections'], {'hosts': 2, 'critical': 1, 'high': 1, 'medium': 0})
        self.assertEqual(self.threats(days=7)['detections'], {'hosts': 1, 'critical': 1, 'high': 0, 'medium': 0})
        self.configure(False)
        self.assertIsNone(self.threats()['detections'])

    def test_a_host_flag_gives_a_count_and_not_the_model_text(self):
        self.api._LOAD_CACHE.clear()
        out = {d['name']: d for d in self.api._ai_fleet_with_attack_flags(self.api._load_ro(self.api.DEVICES_FILE))}
        self.assertEqual(out['web01'].get('_extra_flags'), ['1 serious AI hunt finding'])
        self.assertNotIn('_extra_flags', out['web02'])

    def test_fleet_knowledge_gets_counts_only(self):
        self.api._LOAD_CACHE.clear()
        facets = self.api.aihunt_handlers_mod.facets(self.api._load_ro(self.api.DEVICES_FILE))
        self.assertEqual(facets['web01'], 'AI hunt findings: 2 (1 critical, 1 low).')


class TestTheAttackerDocument(unittest.TestCase):

    def test_a_row_of_the_hunt_is_not_called_failed_logins(self):
        now = int(time.time())
        intel = {'attackers': {ADDR: {'devices': {'web01': {'count': 3, 'unit': 'ai-hunt', 'at': now}}}}}
        docs = rag_index.build_threats_corpus({'web01': {'name': 'web01'}}, intel=intel, sessions=[], now=now)
        text = '\n'.join(d['text'] for d in docs)
        self.assertIn(ADDR + ': named in an AI hunt finding', text)
        self.assertNotIn('failed logins', text)


if __name__ == '__main__':
    unittest.main()
