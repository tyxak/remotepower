#!/usr/bin/env python3
"""8.0.2: the hardware pages rate a disk by its worst finding, keep only temperatures a drive can have, and say what they cover.

  * `_disk_health_view` raised a disk's rating only while it was still low, so the first rule that fired set it and a later rule could not: a disk with growing reallocated sectors and
    growing interface errors read medium (the interface rule comes first) and the same disk without the interface errors read high. The rating is the highest of its rules now;
  * a SMART temperature of 255 or 0 (a USB bridge that answers for a drive) was stored, shown on the Thermal page as the hottest sensor of the host and flagged critical, and the risk score
    counted it, while the history sample, the drive-line alert and the board-sensor rule had always skipped it. The ingest keeps a SMART temperature only when it is a measurement
    (the board-sensor rule and the lower bound of the drive-temperature lines), a GPU temperature only when it is a measurement, and the readers apply the same rule to what was stored before;
  * the Thermal trend sparkline is the newest 48 readings, about four hours, and the header and the empty state said about 24; the Frequently restarting hosts card printed 3 restarts in 7
    days whatever Alert parameters say; the Thresholds button was drawn for roles that are refused and titled as if it set the board sensors.
"""
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-hardware-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
HTML = ROOT / 'server' / 'html'
POWER_JS = (HTML / 'static' / 'js' / 'app-power.js').read_text(encoding='utf-8')
APP_JS = (HTML / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
INDEX = (HTML / 'index.html').read_text(encoding='utf-8')


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


DAY = 86400


def samples(now, field, vals, **more):
    out = []
    for i, v in enumerate(vals):
        s = {'date': str(i), 'ts': now - (len(vals) - i) * DAY, field: v}
        for k, series in more.items():
            s[k] = series[i]
        out.append(s)
    return out


def disk(serial, **kw):
    d = {'device': '/dev/' + serial, 'serial': serial, 'health': 'PASSED', 'failed': False, 'model': 'M'}
    d.update(kw)
    return d


class TestADiskIsRatedByItsWorstFinding(RequestCase):

    def setUp(self):
        super().setUp()
        now = int(time.time())
        self.put(devices={'nas01': {'id': 'nas01', 'name': 'nas01', 'last_seen': now}})
        self.api.save(self.api.HARDWARE_FILE, {'nas01': {'ts': now, 'smart': [
            disk('sda', reallocated_sectors=8),
            disk('sdb', reallocated_sectors=8, crc_errors=9),
            disk('sdc', wear_pct=92),
            disk('sdd', wear_pct=92, crc_errors=9),
            disk('sde', selftest_result='Completed: read failure', selftest_type='Short offline', selftest_hours=10),
            disk('sdf', selftest_result='Completed: read failure', selftest_type='Short offline', selftest_hours=10, crc_errors=9),
            disk('sdg', crc_errors=9),
            disk('sdh', reallocated_sectors=0),
        ]}})
        crc = [1, 3, 5, 7, 9]
        self.api.save(self.api.SMART_HIST_FILE, {'nas01': {
            'sda': {'samples': samples(now, 'realloc', [0, 2, 4, 6, 8])},
            'sdb': {'samples': samples(now, 'realloc', [0, 2, 4, 6, 8], crc=crc)},
            'sdc': {'samples': samples(now, 'wear', [88, 89, 90, 91, 92])},
            'sdd': {'samples': samples(now, 'wear', [88, 89, 90, 91, 92], crc=crc)},
            'sde': {'samples': samples(now, 'realloc', [0, 0, 0])},
            'sdf': {'samples': samples(now, 'realloc', [0, 0, 0, 0, 0], crc=crc)},
            'sdg': {'samples': samples(now, 'realloc', [0, 0, 0, 0, 0], crc=crc)},
            'sdh': {'samples': samples(now, 'realloc', [0, 0, 0])},
        }})
        self.api._LOAD_CACHE.clear()

    def risks(self):
        return {r['disk'].split('/')[-1]: r['risk'] for r in self.api._disk_health_view()}

    def test_a_disk_with_a_bad_sector_trend_is_high_with_or_without_interface_errors(self):
        risks = self.risks()
        self.assertEqual(risks['sda'], 'high')
        self.assertEqual(risks['sdb'], 'high', 'growing interface errors must not hold a bad sector trend at medium')

    def test_a_worn_disk_is_high_with_or_without_interface_errors(self):
        risks = self.risks()
        self.assertEqual(risks['sdc'], 'high')
        self.assertEqual(risks['sdd'], 'high')

    def test_a_failed_self_test_is_high_with_or_without_interface_errors(self):
        risks = self.risks()
        self.assertEqual(risks['sde'], 'high')
        self.assertEqual(risks['sdf'], 'high')

    def test_interface_errors_alone_are_medium_and_a_healthy_disk_is_not_listed(self):
        risks = self.risks()
        self.assertEqual(risks['sdg'], 'medium', 'a cable fault is not a dying drive')
        self.assertNotIn('sdh', risks)

    def test_a_rule_cannot_lower_what_another_set(self):
        self.assertEqual(self.api._disk_risk_raise('critical', 'medium'), 'critical')
        self.assertEqual(self.api._disk_risk_raise('high', 'medium'), 'high')
        self.assertEqual(self.api._disk_risk_raise('low', 'medium'), 'medium')
        self.assertEqual(self.api._disk_risk_raise('medium', 'high'), 'high')


class TestOnlyATemperatureADriveCanHaveIsKept(RequestCase):

    def setUp(self):
        super().setUp()
        self.now = int(time.time())
        self.put(devices={'h1': {'id': 'h1', 'name': 'web01', 'last_seen': self.now}})

    def ingest(self, smart=None, gpus=None):
        body = {'hardware': {}, 'smart': smart or [], 'gpus': gpus or []}
        self.api._ingest_hardware('h1', 'web01', body, self.now, dev=self.api.load(self.api.DEVICES_FILE)['h1'])
        self.api._LOAD_CACHE.clear()
        return self.api.load(self.api.HARDWARE_FILE)['h1']

    def test_a_smart_temperature_that_a_bridge_makes_up_is_not_stored(self):
        rec = self.ingest(smart=[disk('sda', temperature_c=255), disk('sdb', temperature_c=0), disk('sdc', temperature_c=36), disk('sdd', temperature_c=127)])
        by = {d['serial']: d for d in rec['smart']}
        for serial in ('sda', 'sdb', 'sdd'):
            self.assertNotIn('temperature_c', by[serial], serial)
        self.assertEqual(by['sdc']['temperature_c'], 36)

    def test_a_gpu_temperature_outside_what_a_sensor_reads_is_not_stored(self):
        rec = self.ingest(gpus=[{'name': 'g1', 'temp_c': 255}, {'name': 'g2', 'temp_c': 71}])
        by = {g['name']: g for g in rec['gpus']}
        self.assertNotIn('temp_c', by['g1'])
        self.assertEqual(by['g2']['temp_c'], 71)

    def test_the_thermal_page_does_not_show_a_value_that_was_stored_before(self):
        """A report from before this release holds the 255. The page and the risk score read it with the same rule."""
        self.api.save(self.api.HARDWARE_FILE, {'h1': {'ts': self.now, 'smart': [disk('sda', temperature_c=255), disk('sdb', temperature_c=41)], 'gpus': [{'name': 'g1', 'temp_c': 255}]}})
        self.api._LOAD_CACHE.clear()
        status, body = self.request('/api/fleet/thermal')
        self.assertEqual(status, 200, body)
        host = [h for h in body['hosts'] if h['device_id'] == 'h1'][0]
        self.assertEqual(host['max_temp'], 41.0)
        self.assertFalse(host.get('critical'))
        self.assertEqual(sorted(d['temp'] for d in host['detail']), [41.0])

    def test_the_risk_score_does_not_count_a_value_that_was_stored_before(self):
        self.api.save(self.api.HARDWARE_FILE, {'h1': {'ts': self.now, 'smart': [disk('sda', temperature_c=255)], 'gpus': [{'name': 'g1', 'temp_c': 255}]}})
        self.api._LOAD_CACHE.clear()
        dev = self.api.load(self.api.DEVICES_FILE)['h1']
        hw = self.api.load(self.api.HARDWARE_FILE)['h1']
        factors = self.api._device_risk('h1', dev, {}, {}, {}, self.now, 300, hw_rec=hw).get('factors') or []
        self.assertEqual([f for f in factors if f.get('kind') == 'overheating'], [], 'a bridge that answers 255 is not a fire')
        hw['smart'][0]['temperature_c'] = 95
        factors = self.api._device_risk('h1', dev, {}, {}, {}, self.now, 300, hw_rec=hw).get('factors') or []
        self.assertTrue([f for f in factors if f.get('kind') == 'overheating'], 'the control: a real reading of 95 is counted')

    def test_the_helper_rules(self):
        for v, ok in ((255, False), (0, False), (0.5, False), (1, True), (36, True), (127, False), (150, True), (151, False), (-1, False), (True, False), (None, False), ('40', False)):
            with self.subTest(v=v):
                self.assertEqual(bool(self.api._smart_temp_is_measurement(v)), ok)


class TestTheTextsSayWhatTheyCover(unittest.TestCase):

    def test_the_trend_says_four_hours(self):
        self.assertIn('<th scope="col">Trend (~4h)</th>', INDEX)
        self.assertNotIn('Trend (~24h)', INDEX)
        self.assertIn('newest ~4h of live samples', POWER_JS)
        self.assertNotIn('live ~24h sample window', POWER_JS)

    def test_the_sparkline_is_the_newest_48_readings(self):
        src = (ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8')
        self.assertIn("(temp_hist.get(dev_id) or {}).get('samples') or [])[-48:]", src)
        for doc in ('thermal.md', 'features.md'):
            text = (ROOT / 'docs' / doc).read_text(encoding='utf-8')
            self.assertNotIn('~24h trend', text)
        self.assertIn('about four hours', (ROOT / 'docs' / 'thermal.md').read_text(encoding='utf-8'))

    def test_the_thresholds_button_is_for_administrators_and_says_the_drives(self):
        row = POWER_JS[POWER_JS.index('data-action="openMetricThresholds"') - 200:POWER_JS.index('data-action="openMetricThresholds"') + 400]
        self.assertIn('_canSetLines ?', row)
        self.assertIn('Set the warning and critical temperatures for the drives of this host', row)
        self.assertNotIn('Set warning / critical temperature thresholds', POWER_JS)

    def test_the_restart_card_names_the_lines_it_was_cut_at(self):
        self.assertNotIn('(≥3 restarts in 7 days)', APP_JS)
        self.assertIn('unstable_returns_min', APP_JS)


class TestTheRestartCardGetsItsLines(RequestCase):

    def test_the_answer_carries_the_two_numbers_of_alert_parameters(self):
        self.put(devices={}, unstable_host_returns_min=5, unstable_host_window_days=14)
        status, body = self.request('/api/fleet/disk-health')
        self.assertEqual(status, 200, body)
        self.assertEqual((body['unstable_returns_min'], body['unstable_window_days']), (5, 14))
        self.put(devices={})
        status, body = self.request('/api/fleet/disk-health')
        self.assertEqual((body['unstable_returns_min'], body['unstable_window_days']), (3, 7))


if __name__ == '__main__':
    unittest.main()
