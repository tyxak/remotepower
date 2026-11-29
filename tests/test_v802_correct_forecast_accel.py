#!/usr/bin/env python3
"""8.0.2: the disk forecast follows a climb that sped up.

The Forecast page and the Needs attention list read forecast.forecast_mounts, which fits a line over the daily history (up to 185 days). It already followed the recent rate when that
was slower than the long-run line, and never when it was faster: a disk that grew 0.2 GB a day for 170 days and 12 GB a day for the last ten read ">2 yr" there while the Checks row,
which fits the last 14 days, said 30. The harder the climb the lower the long-run R2 (60 GB a day for a week: 0.23), so the sharpest accelerations read "fluctuating" and got no date at all.

The date follows the recent rate now when the last seven days are a steady climb (three samples over two days or more, a clean fit, a typical day that grew by half the fitted rate) that
is faster than the long-run line and starts at the highest usage the mount has had. A one-off jump, the climb back after a clean-up and the rising half of a cycle are not that, and the
date stays where it was. The page names the rate behind the date and the chart's dashed line ends where the date says.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-fcaccel-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
import forecast  # noqa: E402
from request_harness import RequestCase  # noqa: E402
from srcpin import js_function  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
APP = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
NODE = shutil.which('node')
DAY = 86400
NOW = 0     # the clock of the first test, taken in setUpModule (discover imports every module before it runs one)


def setUpModule():
    global NOW
    NOW = int(time.time())
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


def samples(fn, n=180, total=1000.0, step_days=1):
    """Daily samples of one mount, the newest today: fn(i) is the used GB on day i (0 is the oldest)."""
    return [{'ts': NOW - (n - 1 - i) * DAY, 'mounts': [{'path': '/', 'used_gb': round(fn(i), 2), 'total_gb': total}]} for i in range(0, n, step_days)]


def row(fn, **kw):
    return forecast.forecast_mounts(samples(fn, **kw))[0]


def kink(quiet=0.2, fast=12.0, last=10, n=180, start=600.0):
    cut = n - last

    def fn(i):
        return start + quiet * i if i < cut else start + quiet * cut + fast * (i - cut)
    return fn


class TestTheDateFollowsAClimbThatSpedUp(unittest.TestCase):

    def test_a_disk_that_began_filling_fast_reads_weeks_and_not_more_than_two_years(self):
        r = row(kink())
        self.assertFalse(r['beyond_horizon'], 'it read ">2 yr" from the long-run rate of 0.3 GB a day')
        self.assertIsNotNone(r['days_to_full'])
        # 258 GB left at the recent 12 GB a day
        self.assertAlmostEqual(r['days_to_full'], (r['total_gb'] - r['current_gb']) / 12.0, delta=1.0)
        self.assertEqual(r['projected_gb_per_day'], 12.0)
        self.assertLess(r['trend_gb_per_day'], 0.5, 'the Trend column keeps the long-run rate; the page names the rate behind the date')

    def test_the_sharpest_acceleration_is_not_called_fluctuating(self):
        """60 GB a day for a week: the long-run R2 is 0.23, which is below the 0.5 floor, and the old gate called it noise."""
        r = row(kink(fast=60.0, last=7), total=2000.0)
        self.assertLess(r['r2'], 0.5, 'the long-run fit alone would not pass')
        self.assertFalse(r['noisy'])
        self.assertIsNotNone(r['days_to_full'])
        self.assertLess(r['days_to_full'], 25)

    def test_a_flat_disk_that_began_to_climb_gets_a_date(self):
        r = row(kink(quiet=0.0, fast=5.0, last=7))
        self.assertIsNotNone(r['days_to_full'])
        self.assertAlmostEqual(r['projected_gb_per_day'], 5.0, delta=0.6, msg='the window holds one flat day before the climb')

    def test_the_date_is_the_one_the_recent_rate_gives(self):
        r = row(kink(fast=8.0, last=9))
        self.assertAlmostEqual(r['days_to_full'] * 8.0, r['total_gb'] - r['current_gb'], delta=8.0)
        self.assertAlmostEqual(r['fill_date_ts'], NOW + r['days_to_full'] * DAY, delta=0.06 * DAY, msg='the fill date moves with it')


class TestWhatIsNotASteadyClimb(unittest.TestCase):

    def assertNotFollowed(self, r, why):
        self.assertNotEqual(r['projected_gb_per_day'], r['recent_gb_per_day'], why)

    def test_a_one_off_jump_five_days_ago_does_not_move_the_date(self):
        """A restore of 100 GB: the recent window fits a line (R2 0.6) but the typical day grew nothing."""
        r = row(lambda i: 600.0 + 0.2 * i + (100.0 if i >= 175 else 0.0))
        self.assertIsNone(r['days_to_full'], 'the date this series had before (none)')
        self.assertNotFollowed(r, 'a jump is not a rate')

    def test_a_jump_with_a_clean_long_run_fit_keeps_the_long_run_date(self):
        """The same restore on a disk whose long-run fit passes: the date stays the long-run one."""
        r = row(lambda i: 300.0 + 1.0 * i + (60.0 if i >= 176 else 0.0), total=800.0)
        self.assertGreaterEqual(r['r2'], 0.5)
        self.assertIsNotNone(r['days_to_full'])
        self.assertEqual(r['projected_gb_per_day'], r['trend_gb_per_day'])

    def test_the_climb_back_after_a_clean_up_is_not_a_new_high(self):
        """800 GB, cleaned down to 300 twenty days ago, back up at 10 GB a day for the last week: the window opens far below the old peak."""
        def fn(i):
            if i < 160:
                return 500.0 + 300.0 * i / 160.0
            if i < 173:
                return 300.0
            return 300.0 + 10.0 * (i - 173)
        r = row(fn)
        self.assertNotFollowed(r, 'the window does not open at a new high')

    def test_the_rising_half_of_a_cycle_is_not_a_new_high(self):
        """A log directory that grows 4 GB a day for 14 days and is emptied: its window sits in the rising half, below the last peak."""
        r = row(lambda i: 300.0 + 4.0 * (i % 14))
        self.assertNotFollowed(r, 'the rising half of a cycle is not growth')

    def test_two_samples_in_the_window_are_not_a_line(self):
        """Samples every four days: the last seven days hold two of them."""
        s = samples(kink(fast=12.0, last=12), step_days=4)
        r = forecast.forecast_mounts(s)[0]
        self.assertNotFollowed(r, 'two points always make a line')

    def test_a_sawtooth_in_the_last_week_is_not_a_climb(self):
        """Up 40, down 40, up 40 ... : a typical step near zero and a poor fit."""
        pattern = [0, 40, 0, 40, 0, 40, 5]

        def fn(i):
            if i < 173:
                return 600.0 + 0.2 * i
            return 600.0 + 0.2 * 173 + pattern[i - 173]
        r = row(fn)
        self.assertNotFollowed(r, 'a sawtooth in the last week is not a climb')

    def test_a_window_that_swings_around_a_rising_line_is_not_a_line(self):
        """The typical day grew 30 GB, but one day dropped 100: the median step passes and the fit does not (R2 0.13)."""
        pattern = [0, 30, 60, 90, -10, 20, 50, 80]
        r = row(lambda i: 600.0 if i < 172 else 600.0 + pattern[i - 172])
        self.assertGreater(r['recent_gb_per_day'], 5.0, 'the window does rise, on average')
        self.assertNotFollowed(r, 'a poor fit is not a rate to date a fill from')


class TestTheOtherCasesAreAsTheyWere(unittest.TestCase):

    def test_steady_growth_projects_from_its_own_rate(self):
        r = row(lambda i: 600.0 + 0.5 * i)
        self.assertEqual(r['projected_gb_per_day'], r['trend_gb_per_day'])

    def test_a_slowing_climb_still_follows_the_gentler_recent_rate(self):
        r = row(lambda i: 300.0 + 2.0 * i if i < 150 else 600.0 + 0.5 * (i - 150), total=800.0)
        self.assertLess(r['recent_gb_per_day'], r['trend_gb_per_day'])
        self.assertIsNotNone(r['days_to_full'])
        self.assertEqual(r['projected_gb_per_day'], r['recent_gb_per_day'])

    def test_growth_that_stopped_is_still_stalled(self):
        r = row(lambda i: 600.0 + 1.0 * min(i, 170))
        self.assertTrue(r['stalled'])
        self.assertIsNone(r['days_to_full'])
        self.assertIsNone(r['projected_gb_per_day'])

    def test_a_row_without_a_date_has_no_projected_rate(self):
        r = row(lambda i: 600.0 + 0.0 * i)
        self.assertIsNone(r['days_to_full'])
        self.assertIsNone(r['projected_gb_per_day'])

    def test_a_full_disk_gets_no_date(self):
        r = row(kink(), total=742.0)       # the last sample (600 + 34 + 12 * 9) is at capacity
        self.assertEqual(r['current_gb'], r['total_gb'])
        self.assertIsNone(r['days_to_full'])


class TestTheHandlers(RequestCase):
    """The page and the Needs attention list, through the dispatcher."""

    def setUp(self):
        super().setUp()
        self.put(devices={'d1': {'id': 'd1', 'name': 'web01', 'os': 'Debian 12', 'last_seen': int(time.time()), 'monitored': True, 'token': 't'}})
        self.api.save(self.api.METRICS_HIST_FILE, {'d1': {'samples': samples(kink(fast=14.0))}})
        self.api._LOAD_CACHE.clear()

    def test_the_forecast_page_row_carries_the_rate_behind_the_date(self):
        status, body = self.request('/api/forecast')
        self.assertEqual(status, 200, body)
        m = [r for r in body['mounts'] if r['device_id'] == 'd1'][0]
        self.assertEqual(m['projected_gb_per_day'], 14.0)
        self.assertLess(m['days_to_full'], 20)
        self.assertFalse(m['beyond_horizon'])

    def test_the_hosts_own_forecast_agrees(self):
        status, body = self.request('/api/devices/d1/forecast')
        self.assertEqual(status, 200, body)
        self.assertEqual(body['mounts'][0]['projected_gb_per_day'], 14.0)

    def test_needs_attention_lists_the_disk(self):
        status, body = self.request('/api/attention')
        self.assertEqual(status, 200, body)
        disk = [i for i in body['items'] if i['kind'] == 'disk' and i['device'] == 'web01']
        self.assertEqual(len(disk), 1, body['items'])
        self.assertRegex(disk[0]['summary'], r'fills in ~1[0-9] days')
        self.assertEqual(disk[0]['severity'], 'warning')


@unittest.skipUnless(NODE, 'node is needed to run the page script')
class TestThePage(unittest.TestCase):

    def run_node(self, code):
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / 'run.js'
            f.write_text(code, encoding='utf-8')
            r = subprocess.run([NODE, str(f)], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout.strip().splitlines()[-1])

    def trend(self, m):
        code = '%s\nconsole.log(JSON.stringify(_fcTrend(%s)));' % (js_function(APP, '_fcTrend'), json.dumps(m))
        return self.run_node(code)

    def test_the_trend_cell_names_the_recent_rate_when_the_date_follows_it(self):
        self.assertEqual(self.trend({'trend_gb_per_day': 0.295, 'projected_gb_per_day': 12}), '0.295 GB/day (recent 12)')

    def test_the_trend_cell_is_plain_when_the_date_follows_the_line(self):
        self.assertEqual(self.trend({'trend_gb_per_day': 0.5, 'projected_gb_per_day': 0.5}), '0.5 GB/day')
        self.assertEqual(self.trend({'trend_gb_per_day': 0.5, 'projected_gb_per_day': None}), '0.5 GB/day')
        self.assertEqual(self.trend({'trend_gb_per_day': 0.5}), '0.5 GB/day', 'an older server that sends no such field')

    def chart(self, mount):
        code = r"""
const host = {innerHTML: ''};
const window = {};      // the chart words its labels through window.RPi18n when the page has loaded it (8.0.2); with none they stay as written
const document = {getElementById: (id) => (id === 'forecast-chart' ? host : null)};
const _forecastRows = [%(row)s]; const _forecastSel = 0; let _forecastGradSeq = 0;
const escHtml = (s) => String(s), escAttr = (s) => String(s), _fmtIsoDay = (t) => 'D' + t, _fmtDays = (d) => d + ' d';
%(fn)s
_renderForecastChart();
console.log(JSON.stringify(host.innerHTML));
""" % {'row': json.dumps(mount), 'fn': js_function(APP, '_renderForecastChart')}
        return self.run_node(code)

    def test_the_dashed_line_ends_on_the_capacity_at_the_fill_date(self):
        r = row(kink())
        mount = dict(r, device_name='web01')
        svg = self.chart(mount)
        dashed = re.search(r'<line x1="([\d.]+)" y1="([\d.]+)" x2="([\d.]+)" y2="([\d.]+)" stroke="var\(--accent\)" stroke-width="2" stroke-dasharray="6 5"/>', svg)
        self.assertTrue(dashed, 'the projection is drawn')
        capacity = re.search(r'<line x1="[\d.]+" y1="([\d.]+)" x2="[\d.]+" y2="[\d.]+" stroke="var\(--red\)" stroke-width="1" stroke-dasharray="5 4"/>', svg)
        marker = re.search(r'<line x1="([\d.]+)" y1="[\d.]+" x2="[\d.]+" y2="[\d.]+" stroke="var\(--red\)" stroke-width="1" stroke-dasharray="2 3"/>', svg)
        self.assertTrue(capacity and marker)
        self.assertAlmostEqual(float(dashed.group(4)), float(capacity.group(1)), delta=0.2, msg='it ends on the capacity line')
        self.assertAlmostEqual(float(dashed.group(3)), float(marker.group(1)), delta=0.2, msg='and on the fill date')
        last_dot = re.findall(r'<circle cx="([\d.]+)" cy="([\d.]+)" r="2.5"', svg)[-1]
        self.assertAlmostEqual(float(dashed.group(2)), float(last_dot[1]), delta=0.2, msg='and starts at the last sample')


class TestTheGuide(unittest.TestCase):

    def test_the_guide_names_the_two_estimates_and_the_rule(self):
        text = (ROOT / 'docs' / 'forecast.md').read_text(encoding='utf-8')
        self.assertIn('Which rate the date follows', text)
        self.assertIn('Growth that sped up', text)
        self.assertIn('`projected_gb_per_day`', text)
        self.assertNotIn('drives one verdict everywhere', text, 'the Checks row reads a different estimate')
        self.assertIn('a shorter estimate of its own', text)


if __name__ == '__main__':
    unittest.main()
