#!/usr/bin/env python3
"""The verdict on a host's operating system is a row of the Checks page (8.0.2, gaps).

The Needs-attention digest, the compliance report, the risk score, the advisory, the Data Explorer and the reports all say whether the vendor still issues security updates for a
host's operating system. The page that lists a host's posture row by row did not. The row `os_support` (group patch, named "Operating system support") is critical once support has
ended, a warning inside the window the operator sets (`os_eol_soon_days`, 90 by default) and ok before that; a release the table has no date for has no row.

`_host_checks` is a pure module and the table is api's, so the verdict is passed in. Four callers build the rows (the host's page, the fleet's page, the threshold preview and
the autonomy loop) and every one of them passes it: a syntax-tree test lists the callers and prints the ratio. The module also holds that the row agrees with the `devices` entity of
the Data Explorer, that a change of the window shows at once on the fleet's page (the page is cached for 15 seconds, keyed on the settings that change a row), that the row joins the
Needs-attention item of its kind on the Problems page, and that its name is a text the page translates.

The hosts come from the real producers: the Windows build is what the agent's registry reader makes of a stand-in registry. The requests go through the real dispatcher.
"""
import ast
import datetime
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-gaps-ossup-'))
_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

import checks  # noqa: E402
import win_host_support as S  # noqa: E402
import windows_host as wh  # noqa: E402
from request_harness import RequestCase  # noqa: E402

NOW = 0     # taken in setUpModule, when the tests start: a clock read at import is up to an hour old when discover gets to this module
_AGENT = S.load_agent('rp_gaps_ossup_agent')
ROW = 'os_support'


def win_build(build, ubr, display, product):
    values = {'CurrentBuildNumber': (str(build), S.SZ), 'CurrentBuild': (str(build), S.SZ), 'UBR': (ubr, S.DWORD), 'DisplayVersion': (display, S.SZ), 'ProductName': (product, S.SZ)}
    with mock.patch.dict(sys.modules, {'winreg': S.FakeWinreg({S.NT_KEY: S.nt_values(**values)})}):
        return wh.clean_win_build(_AGENT.get_win_build())


def host(name, os_text, group='prod', **si):
    return {'name': name, 'group': group, 'os': os_text, 'monitored': True, 'last_seen': NOW, 'sysinfo': si}


DEVICES = {
    'u2410': host('u2410', 'Ubuntu 24.10'),                                    # over in every year to come (2025-07-10)
    'deb11': host('deb11', 'Debian GNU/Linux 11 (bullseye)'),                  # over (2026-08-31)
    'u2604': host('u2604', 'Ubuntu 26.04 LTS'),                                # 2031-05-29
    'deb13': host('deb13', 'Debian GNU/Linux 13 (trixie)'),                    # 2030-06-30
    'ubuntu-soon': host('ubuntu-soon', 'Ubuntu 99.04'),                        # a release the test adds to the table, 30 days from today
    'w10': host('w10', 'Windows 10 Pro', win_build=win_build(19045, 4291, '22H2', 'Windows 10 Pro')),
    'w11': host('w11', 'Windows 11 Pro', win_build=win_build(26100, 2314, '24H2', 'Windows 11 Pro')),
    'gentoo': host('gentoo', 'Gentoo Linux 2.17'),                             # no date in the table
    'bare': host('bare', ''),                                                  # no operating system text at all
}


def setUpModule():
    global NOW
    NOW = int(time.time())
    for h in DEVICES.values():
        h['last_seen'] = NOW


class _Fleet(RequestCase):
    SOON_IN = 30

    def setUp(self):
        super().setUp()
        self.soon_date = (datetime.date.today() + datetime.timedelta(days=self.SOON_IN)).isoformat()
        self.api._OS_EOL['ubuntu']['99.04'] = self.soon_date       # this module of api is the test's own, so the table change stays here
        self.put(DEVICES)

    def row(self, dev_id, token='k'):
        st, out = self.request('/api/devices/%s/checks' % dev_id, token=token)
        self.assertEqual(st, 200, out)
        return next((r for r in out['checks'] if r['key'] == ROW), None)

    def fleet_row(self, dev_id, token='k'):
        st, out = self.request('/api/checks', token=token)
        self.assertEqual(st, 200, out)
        (h,) = [h for h in out['hosts'] if h['device_id'] == dev_id]
        return next((r for r in h['checks'] if r['key'] == ROW), None)

    def verdict(self, dev_id):
        return self.api._device_os_eol(DEVICES[dev_id], None)


class TestTheRow(_Fleet):

    def test_a_release_whose_support_has_ended_is_critical_and_says_when(self):
        for dev_id in ('u2410', 'deb11', 'w10'):
            with self.subTest(host=dev_id):
                v = self.verdict(dev_id)
                self.assertEqual(v['status'], 'eol', 'control: a release that is over in every year to come')
                r = self.row(dev_id)
                self.assertEqual((r['key'], r['name'], r['group'], r['status'], r['enabled']), (ROW, 'Operating system support', 'patch', 'critical', True))
                self.assertEqual(r['output'], '%s reached end of life on %s: its vendor issues no more security updates for it' % (v['label'], v['eol_date']))

    def test_a_release_that_ends_inside_the_window_is_a_warning_with_the_days_left(self):
        v = self.verdict('ubuntu-soon')
        self.assertEqual((v['status'], v['days'], v['eol_date']), ('soon', self.SOON_IN, self.soon_date), 'control: the table entry of this test is inside the window')
        r = self.row('ubuntu-soon')
        self.assertEqual((r['status'], r['output']), ('warning', 'Ubuntu 99.04 reaches end of life on %s, in 30 days' % self.soon_date))

    def test_a_release_that_is_supported_for_long_is_ok(self):
        for dev_id in ('u2604', 'deb13'):
            with self.subTest(host=dev_id):
                v = self.verdict(dev_id)
                self.assertEqual(v['status'], 'ok')
                r = self.row(dev_id)
                self.assertEqual((r['status'], r['output']), ('ok', '%s, security updates until %s' % (v['label'], v['eol_date'])))

    def test_a_release_the_table_has_no_date_for_has_no_row(self):
        for dev_id in ('gentoo', 'bare'):
            with self.subTest(host=dev_id):
                self.assertIsNone(self.verdict(dev_id))
                self.assertIsNone(self.row(dev_id))
                self.assertIsNone(self.fleet_row(dev_id))

    def test_the_row_follows_the_verdict_of_every_host_and_the_fleets_page_holds_the_same_rows(self):
        for dev_id in DEVICES:
            with self.subTest(host=dev_id):
                v = self.verdict(dev_id)
                want = None if v is None else {'eol': 'critical', 'soon': 'warning', 'ok': 'ok'}[v['status']]
                r = self.row(dev_id)
                self.assertEqual(r['status'] if r else None, want)
                self.assertEqual(self.fleet_row(dev_id), r)

    def test_it_agrees_with_the_data_explorer(self):
        """The devices entity says supported, soon, ended or unknown for the same verdict."""
        explorer = {r['name']: r['os_support'] for r in self.api._qe_devices_rows()}
        want = {'supported': 'ok', 'soon': 'warning', 'ended': 'critical'}
        for dev_id in DEVICES:
            r = self.row(dev_id)
            self.assertEqual(r['status'] if r else 'unknown', want.get(explorer[dev_id], 'unknown'), dev_id)

    def test_a_row_the_operator_switched_off_leaves_the_count_of_the_host(self):
        st, before = self.request('/api/devices/u2410/checks')
        self.assertEqual(st, 200, before)
        st, out = self.request('/api/checks/toggle', 'POST', body={'device_id': 'u2410', 'check': ROW, 'enabled': False})
        self.assertEqual(st, 200, out)
        st, after = self.request('/api/devices/u2410/checks')
        self.assertFalse(next(r for r in after['checks'] if r['key'] == ROW)['enabled'], 'a row can be switched off like every other one')
        self.assertEqual(after['summary']['counts']['critical'], before['summary']['counts']['critical'] - 1)

    def test_the_window_the_operator_sets_decides_between_ok_and_a_warning_and_shows_at_once_on_the_fleets_page(self):
        self.assertEqual(self.fleet_row('ubuntu-soon')['status'], 'warning')       # warms the 15 second cache of the fleet's page
        self.put(DEVICES, os_eol_soon_days=10)
        self.assertEqual(self.row('ubuntu-soon')['status'], 'ok', 'the host\'s page reads the window')
        self.assertEqual(self.fleet_row('ubuntu-soon')['status'], 'ok', 'the fleet\'s page is cached for 15 seconds, and the window is part of its key')
        self.put(DEVICES, os_eol_soon_days=45)
        self.assertEqual(self.fleet_row('ubuntu-soon')['status'], 'warning')

    def test_a_tenant_reads_the_rows_of_its_own_hosts_only(self):
        mine = {k: dict(d, tenant=('acme' if k in ('u2410', 'u2604') else 'globex')) for k, d in DEVICES.items()}
        self.put(mine, tenancy_enforced=True)
        st, out = self.request('/api/checks', token='ta')
        self.assertEqual(st, 200, out)
        self.assertEqual(sorted(h['device_id'] for h in out['hosts']), ['u2410', 'u2604'])
        self.assertEqual({h['device_id']: [c['status'] for c in h['checks'] if c['key'] == ROW] for h in out['hosts']}, {'u2410': ['critical'], 'u2604': ['ok']})


class TestEveryCallerPassesTheVerdict(unittest.TestCase):
    """Four callers build the rows. One that leaves `os_eol` out shows a page without the row and fails nothing."""

    @staticmethod
    def callers():
        found = []
        for path in sorted((_ROOT / 'server' / 'cgi-bin').glob('*.py')):
            tree = ast.parse(path.read_text(encoding='utf-8'))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                f = node.func
                name = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else ''
                if name == '_host_checks':
                    found.append((path.name, node.lineno, any(k.arg == 'os_eol' for k in node.keywords), any(k.arg is None for k in node.keywords)))
        return found

    def test_the_four_callers_are_found_and_every_one_passes_the_verdict(self):
        found = self.callers()
        self.assertEqual(sorted(f[0] for f in found), ['api.py', 'api.py', 'attention_handlers.py', 'autonomy_ops_handlers.py'],
                         'control: the population is the host\'s page, the fleet\'s page, the threshold preview and the autonomy check (%s)' % found)
        without = [f for f in found if not f[2]]
        self.assertEqual(without, [], 'callers of _host_checks that do not pass os_eol (%d of %d do): %s' % (len(found) - len(without), len(found), without))

    def test_the_engine_has_the_parameter(self):
        tree = ast.parse((_ROOT / 'server' / 'cgi-bin' / 'checks.py').read_text(encoding='utf-8'))
        (fn,) = [n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == '_host_checks']
        self.assertIn('os_eol', [a.arg for a in fn.args.args + fn.args.kwonlyargs])


class TestThePreviewAndTheAutonomyLoopSeeTheRow(_Fleet):

    def test_the_threshold_preview_builds_the_row_for_every_host_with_a_verdict(self):
        devices = self.api.load(self.api.DEVICES_FILE)
        out = self.api._preview_check_map(devices, {}, [], {}, {}, {}, NOW, 180)
        for dev_id in DEVICES:
            with self.subTest(host=dev_id):
                self.assertEqual(ROW in out[dev_id], self.verdict(dev_id) is not None)
        self.assertEqual(out['u2410'][ROW], 'critical')
        self.assertEqual(out['u2604'][ROW], 'ok')

    def test_the_autonomy_check_counts_the_row_as_the_page_does(self):
        """Its summary is what a fix is verified against, so it must hold the row the operator sees."""
        devices = self.api.load(self.api.DEVICES_FILE)
        critical = {k: self.api._check_summary_for(k, devices[k])['counts'].get('critical', 0) for k in ('u2410', 'u2604')}
        self.assertEqual(critical['u2410'], critical['u2604'] + 1, critical)


class TestTheProblemsPageJoinsTheRowToItsKind(_Fleet):

    def test_the_check_and_the_needs_attention_item_are_one_problem(self):
        st, out = self.request('/api/problems', query='state=all')
        self.assertEqual(st, 200, out)
        rows = [r for r in out['problems'] if r.get('device_id') == 'u2410' and r.get('family') == 'os_eol']
        self.assertEqual(len(rows), 1, [(r.get('device_id'), r.get('family'), r.get('sources')) for r in out['problems'] if r.get('device_id') == 'u2410'])
        self.assertEqual(sorted(rows[0]['sources']), ['attention', 'check'])
        self.assertEqual([c['id'] for c in rows[0]['checks']], [ROW])

    def test_the_map_names_the_row(self):
        src = (_ROOT / 'server' / 'cgi-bin' / 'problems_handlers.py').read_text(encoding='utf-8')
        self.assertIn("'os_support': 'os_eol'", src)


class TestTheBuilder(unittest.TestCase):
    """`os_support_row` on what a caller may hand it."""

    def test_it_never_raises_and_has_no_row_for_what_is_no_verdict(self):
        for bad in (None, {}, [], 'eol', 5, {'status': 'eol'}, {'label': 'X', 'eol_date': '2020-01-01'}, {'label': '', 'eol_date': '2020-01-01', 'status': 'eol'},
                    {'label': 'X', 'eol_date': '', 'status': 'ok'}, {'label': 'X', 'eol_date': '2020-01-01', 'status': 'weird'},
                    {'label': 'X', 'eol_date': '2020-01-01', 'status': 'soon'}, {'label': 'X', 'eol_date': '2020-01-01', 'status': 'soon', 'days': True},
                    {'label': 5, 'eol_date': '2020-01-01', 'status': 'eol'}):
            with self.subTest(bad=bad):
                self.assertIsNone(checks.os_support_row(bad))

    def test_each_status_maps_to_one_colour(self):
        v = {'label': 'Debian 11', 'eol_date': '2026-08-31', 'days': -88}
        self.assertEqual(checks.os_support_row(dict(v, status='eol'))[0], 'critical')
        self.assertEqual(checks.os_support_row(dict(v, status='soon', days=1))[1], 'Debian 11 reaches end of life on 2026-08-31, in 1 day')
        self.assertEqual(checks.os_support_row(dict(v, status='soon', days=1))[0], 'warning')
        self.assertEqual(checks.os_support_row(dict(v, status='ok'))[0], 'ok')

    def test_the_engine_without_a_verdict_has_no_row(self):
        rows = checks._host_checks('d1', {'name': 'd1', 'last_seen': NOW, 'sysinfo': {}}, now=NOW)
        self.assertNotIn(ROW, [r['key'] for r in rows])
        rows = checks._host_checks('d1', {'name': 'd1', 'last_seen': NOW, 'sysinfo': {}}, now=NOW, os_eol={'label': 'X 1', 'eol_date': '2020-01-01', 'days': -5, 'status': 'eol'})
        self.assertEqual([(r['status'], r['group']) for r in rows if r['key'] == ROW], [('critical', 'patch')])


class TestTheNameAndTheGuide(unittest.TestCase):

    def test_the_name_of_the_row_is_translated_into_the_six_languages(self):
        i18n = (_ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text(encoding='utf-8')
        m = re.search(r'^\s*"Operating system support": \{(.*?)\},?\s*$', i18n, re.M)
        self.assertIsNotNone(m, 'the name is a key of the dictionary')
        self.assertEqual(sorted(re.findall(r'"(zh|hi|es|ar|de|fr)":', m.group(1))), ['ar', 'de', 'es', 'fr', 'hi', 'zh'])

    def test_the_guide_describes_the_row_and_its_window(self):
        text = (_ROOT / 'docs' / 'checks.md').read_text(encoding='utf-8')
        self.assertTrue('`os_support`' in text and '**Operating system support**' in text, 'the Checks guide names the row')
        self.assertTrue('OS end-of-life soon (days)' in text, 'and the setting that moves its amber window')


if __name__ == '__main__':
    unittest.main()
