#!/usr/bin/env python3
"""8.0.2: small things that a page said and the code did not do.

* The Power page's monthly figure used a 30-day month while the Cost allocation card on the same page uses 30.44 days.
* The btrfs button of the Storage maintenance dialog ran `btrfs device stats` (the error counters of each member disk) under the label "Host stats".
* The Evidence pack toast blamed the role ("admin only") for every failure, though an auditor may create it too.
* Renaming a Fleet Query somebody else saved said "Renamed" while only a copy was made (the delete of the original is refused, and the page did not read the answer), and the save
  dialog said Private "keeps it to your account" and that it can be changed later: administrators see every private query, and a shared one cannot be made private again.
* Server Status: the Maintenance sweeps row said "no alert event fires" (sweep_failing fires after three failed runs in a row), the Recurring jobs row gave one window for every job
  (a scheduled scan is wedged after 8 days), the Restart the stack command named the scan worker whenever one was enrolled (it may run on another host), and the Mute link was drawn
  for a viewer, who got a refusal.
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
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-pagetexts-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402
from srcpin import js_function  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JS = ROOT / 'server' / 'html' / 'static' / 'js'
APP = (JS / 'app.js').read_text(encoding='utf-8')
POWER = (JS / 'app-power.js').read_text(encoding='utf-8')
STORAGE = (JS / 'app-storage.js').read_text(encoding='utf-8')
SELF = (JS / 'app-self.js').read_text(encoding='utf-8')
TRENDS = (JS / 'app-trends.js').read_text(encoding='utf-8')
NODE = shutil.which('node')
DAY = 86400


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


def run_node(code):
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / 'run.js'
        f.write_text(code, encoding='utf-8')
        r = subprocess.run([NODE, str(f)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


@unittest.skipUnless(NODE, 'node is needed to run the page script')
class TestThePowerMonth(unittest.TestCase):

    def test_the_header_uses_the_month_of_the_cost_allocation_card(self):
        code = r"""
const _powerResp = {total_watts: 1000, count: 2, on_battery: 0};
const _costKwh = () => 0.2;
const el = {textContent: ''};
const document = {getElementById: () => el};
%s
_renderPowerSummary();
console.log(JSON.stringify(el.textContent));
""" % js_function(POWER, '_renderPowerSummary')
        text = run_node(code)
        self.assertIn('~4.80/day', text)
        self.assertIn('~146/mo', text, 'a day of 4.80 over 30.44 days; it read ~144 over 30')

    def test_the_server_uses_the_same_month(self):
        self.assertIn('hours_month = 24 * 30.44', (ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8'))


class TestTheBtrfsLabel(unittest.TestCase):

    def test_the_button_that_runs_device_stats_says_disk(self):
        m = re.search(r"\{ a: 'devstats',\s*l: '([^']+)'", STORAGE)
        self.assertTrue(m)
        self.assertEqual(m.group(1), 'Disk error counts')
        self.assertIn('"Disk error counts"', (JS / 'i18n.js').read_text(encoding='utf-8'), 'six languages')


@unittest.skipUnless(NODE, 'node is needed to run the page script')
class TestTheEvidencePackToast(unittest.TestCase):

    def toast_for(self, response):
        code = r"""
const toasts = [];
const toast = (m, k) => toasts.push([m, k]);
const getToken = () => 't';
const URL = {createObjectURL: () => 'blob:x', revokeObjectURL: () => {}};
const document = {createElement: () => ({click() {}})};
const fetch = () => %s;
%s
downloadEvidencePack();
setTimeout(() => console.log(JSON.stringify(toasts)), 20);
""" % (response, js_function(APP, 'downloadEvidencePack'))
        return run_node(code)

    def test_a_refusal_names_the_roles_that_may_create_it(self):
        t = self.toast_for("Promise.resolve({ok: false, status: 403, blob: () => Promise.resolve({})})")
        self.assertEqual(t, [['Only administrators and auditors can create the evidence pack', 'error']])

    def test_any_other_failure_does_not_blame_the_role(self):
        for resp in ("Promise.resolve({ok: false, status: 500, blob: () => Promise.resolve({})})", "Promise.reject(new Error('network'))"):
            self.assertEqual(self.toast_for(resp), [['Evidence pack failed', 'error']], resp)

    def test_the_two_messages_are_in_six_languages(self):
        i18n = (JS / 'i18n.js').read_text(encoding='utf-8')
        for key in ('"Evidence pack failed"', '"Only administrators and auditors can create the evidence pack"'):
            self.assertIn(key, i18n)
        self.assertNotIn('Evidence pack failed (admin only)', i18n)


@unittest.skipUnless(NODE, 'node is needed to run the page script')
class TestFleetQueryEdits(unittest.TestCase):

    def resave(self, delete_answer):
        code = r"""
const toasts = [];
const toast = (m, k) => toasts.push([m, k]);
const failToast = () => {};
const loadFleetQuery = () => {};
async function api(method, path, body) { return method === 'POST' ? {ok: true} : %s; }
%s
const q = {id: 'q1', name: 'Old', params: {a: 1}, visibility: 'shared'};
_fqResave(q, {name: 'New'}, 'Renamed to "New"').then(() => console.log(JSON.stringify(toasts)));
""" % (delete_answer, 'async ' + js_function(APP, '_fqResave'))
        return run_node(code)

    def test_a_rename_of_your_own_query_says_renamed(self):
        self.assertEqual(self.resave("{ok: true}"), [['Renamed to "New"', 'success']])

    def test_a_rename_of_somebody_elses_query_says_it_made_a_copy(self):
        t = self.resave("{error: 'forbidden'}")
        self.assertEqual(len(t), 1)
        self.assertEqual(t[0][1], 'info')
        self.assertIn('Saved as a copy', t[0][0])
        self.assertNotIn('Renamed', t[0][0])

    def test_a_delete_that_did_not_answer_is_not_a_rename_either(self):
        self.assertIn('Saved as a copy', self.resave('null')[0][0])

    def test_the_save_dialog_says_what_private_means(self):
        for src in (APP, TRENDS):
            self.assertNotIn('Private keeps it to your account', src)
            self.assertIn('administrators can see it', src)
            self.assertIn('cannot be made private again', src)
        self.assertIn('"Saved as a copy in your queries. The original is not yours to change, so it stays as it is."', (JS / 'i18n.js').read_text(encoding='utf-8'))

    def test_the_guide_says_the_same(self):
        text = (ROOT / 'docs' / 'fleet-query.md').read_text(encoding='utf-8')
        self.assertIn('administrators can see it', text)
        self.assertIn('saves a copy under your name', ' '.join(text.split()))


class TestServerStatusTexts(RequestCase):

    def test_the_sweep_row_names_the_alert_and_its_streak(self):
        label = self.api.EVENT_REGISTRY['sweep_failing']['label']
        streak = self.api._SWEEP_FAIL_STREAK
        self.assertNotIn('no alert event fires', SELF)
        self.assertNotIn('without paging anyone', SELF)
        self.assertIn(label.replace('"', '\\"'), SELF, 'the row names the alert as the registry labels it')
        self.assertIn('after %d failed runs in a row' % streak, SELF)

    def test_the_recurring_jobs_window_is_three_times_the_interval_and_eight_days_for_a_scan(self):
        self.api.save(self.api.SCAN_SCHEDULES_FILE, {'s1': {'enabled': True, 'last_run': int(time.time()) - 7 * DAY}})
        self.api._LOAD_CACHE.clear()
        self.assertFalse(self.api._cadence_job_status(int(time.time()))['scheduled_scans']['stale'], '7 days is inside the window')
        self.api.save(self.api.SCAN_SCHEDULES_FILE, {'s1': {'enabled': True, 'last_run': int(time.time()) - 9 * DAY}})
        self.api._LOAD_CACHE.clear()
        self.assertTrue(self.api._cadence_job_status(int(time.time()))['scheduled_scans']['stale'], '9 days is outside it')
        self.assertIn('3× the interval (8 days for a scheduled scan)', SELF)

    def status(self, systemctl_says):
        def fake_run(args, **kw):
            return subprocess.CompletedProcess(args, 0, stdout=systemctl_says + '\n', stderr='')
        self.api.save(self.api.SATELLITES_FILE, {'sat1': {'scanner': True, 'last_seen': int(time.time())}})
        self.api._LOAD_CACHE.clear()
        with mock.patch.object(self.api.shutil, 'which', lambda n: '/usr/bin/systemctl'), mock.patch.object(self.api.subprocess, 'run', fake_run):
            return self.api._subsystems_status(int(time.time()))

    def test_the_status_says_whether_the_scan_worker_of_this_install_runs_here(self):
        self.assertEqual(self.status('active')['satellites']['scanner_unit'], 'active')
        self.assertEqual(self.status('inactive')['satellites']['scanner_unit'], 'inactive')

    def test_without_systemd_the_unit_is_unavailable(self):
        self.api.save(self.api.SATELLITES_FILE, {})
        self.api._LOAD_CACHE.clear()
        with mock.patch.object(self.api.shutil, 'which', lambda n: None):
            self.assertEqual(self.api._subsystems_status(int(time.time()))['satellites']['scanner_unit'], 'unavailable')


@unittest.skipUnless(NODE, 'node is needed to run the page script')
class TestServerStatusPage(unittest.TestCase):

    def units(self, sub):
        code = r"""
%s
console.log(JSON.stringify(_selfRestartUnits(%s).map(u => u.unit)));
""" % (js_function(SELF, '_selfRestartUnits'), json.dumps(sub))
        return run_node(code)

    def test_the_restart_command_names_the_scan_worker_only_when_it_runs_here(self):
        remote_only = {'satellites': {'scanners': {'total': 2, 'online': 2}, 'scanner_unit': 'inactive'}}
        local = {'satellites': {'scanners': {'total': 2, 'online': 2}, 'scanner_unit': 'active'}}
        self.assertNotIn('remotepower-scanner', self.units(remote_only))
        self.assertNotIn('remotepower-scanner', self.units({'satellites': {'scanners': {'total': 1}}}), 'an older server that sends no unit state')
        self.assertIn('remotepower-scanner', self.units(local))
        self.assertEqual(self.units({})[:2], ['remotepower-wsgi', 'remotepower-scheduler'])

    def actions(self, me, row):
        code = r"""
let _meCache = %s;
const escAttr = (s) => String(s), escHtml = (s) => String(s);
%s
console.log(JSON.stringify(_selfRowActions(%s)));
""" % (json.dumps(me), js_function(SELF, '_selfRowActions'), json.dumps(row))
        return run_node(code)

    def test_a_viewer_is_not_offered_a_mute_it_cannot_save(self):
        row = {'key': 'maintenance-sweeps', 'state': 'bad'}
        self.assertEqual(self.actions({'admin': False}, row), '')
        self.assertIn('selfReadinessMute', self.actions({'admin': True}, row))
        self.assertIn('selfReadinessUnmute', self.actions({'admin': True}, {'key': 'x', 'state': 'off'}))
        self.assertEqual(self.actions(None, {'key': 'x', 'state': 'off'}), '')

    def test_a_link_to_the_settings_is_still_offered_to_everyone(self):
        row = {'key': 'k', 'state': 'bad', 'link': {'action': 'goto', 'href': '#', 'label': 'Open'}}
        self.assertIn('>Open</a>', self.actions({'admin': False}, row))


if __name__ == '__main__':
    unittest.main()
