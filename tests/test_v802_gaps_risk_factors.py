#!/usr/bin/env python3
"""Browser extensions that deserve a look and services that run replaced code are factors of a host's risk score (8.0.2, gaps).

The risk score weighed the operating system's end of life, a SQL Server release that is no longer patched and about forty other signals. The two lists that the Checks page, the digest, the
Data Explorer and the advisory read about a host's software, the browser extensions that deserve a look and the services that still run code an update replaced, scored nothing. Both are
factors now (`ext_risky`, `restart_services`), counted the way every other surface counts them (`counts` of each module).

They are weighed low on purpose and the module holds the reason in numbers. A workstation with a password manager and an ad blocker has two extensions that read every site, and every
package update leaves a few services on old code until the next restart, so a factor that moved a level would be noise: 2 points an extension capped at 6, 1 point a service capped at 3. At
the caps the two together add 9 of 100 and the lowest level starts at 20, so they nudge a host and never decide its level. Each weight is tunable like the others (0 turns it off).

The producers are the real ones: the extension list and the service list go through the server's own cleaning, the risk is the real `_device_risk`, the weights are read from the real
settings and saved through the real handler.
"""
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-gaps-risk-'))
_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

import browser_extensions as be  # noqa: E402
import service_restarts as sr  # noqa: E402
from request_harness import RequestCase  # noqa: E402

NOW = 0     # taken in setUpModule, when the tests start: a clock read at import is up to an hour old when discover gets to this module


def setUpModule():
    global NOW
    NOW = int(time.time())


LABELS = {'ext_risky': 'Browser extensions that deserve a look', 'restart_services': 'Services to restart'}


def ext(i, risky=True):
    ident = ('%032x' % i).translate(str.maketrans('0123456789abcdef', 'abcdefghijklmnop'))
    return {'browser': 'chrome', 'user': 'alice', 'profile': 'Default', 'id': ident, 'name': 'Extension %d' % i,
            'permissions': ['proxy', 'cookies'] if risky else ['storage'], 'hosts': ['<all_urls>'] if risky else []}


def host(name, **si):
    return {'name': name, 'group': 'prod', 'os': 'Debian GNU/Linux 12 (bookworm)', 'monitored': True, 'last_seen': NOW, 'sysinfo': si}


class _Risk(RequestCase):

    def risk(self, dev):
        return self.api._device_risk('d1', dev, {}, {}, {}, NOW, 180)

    def factors(self, dev):
        return {f['kind']: f for f in self.risk(dev)['factors']}


class TestTheExtensionFactor(_Risk):

    def test_each_extension_that_deserves_a_look_adds_its_weight_with_the_count_in_the_detail(self):
        f = self.factors(host('d1', browser_extensions=be.clean({'items': [ext(1), ext(2), ext(3, risky=False)]})))['ext_risky']
        self.assertEqual(f['points'], 2 * self.api._RISK_WEIGHTS['ext_risky'])
        self.assertEqual(f['detail'], '2 browser extensions that deserve a look')
        f = self.factors(host('d1', browser_extensions=be.clean({'items': [ext(1)]})))['ext_risky']
        self.assertEqual((f['points'], f['detail']), (self.api._RISK_WEIGHTS['ext_risky'], '1 browser extension that deserves a look'))

    def test_the_cap_holds(self):
        f = self.factors(host('d1', browser_extensions=be.clean({'items': [ext(i) for i in range(1, 12)]})))['ext_risky']
        self.assertEqual(f['points'], self.api._RISK_CAPS['ext_risky'])
        self.assertEqual(f['detail'], '11 browser extensions that deserve a look')

    def test_plain_extensions_an_empty_list_a_silent_host_and_a_list_that_is_not_one_score_nothing(self):
        for si in ({'browser_extensions': be.clean({'items': [ext(1, risky=False)]})}, {'browser_extensions': be.clean({'items': []})}, {}, {'browser_extensions': 5},
                   {'browser_extensions': {'items': 'x'}}):
            with self.subTest(si=si):
                self.assertNotIn('ext_risky', self.factors(host('d1', **si)))

    def test_the_count_is_the_one_of_the_checks_row_and_the_data_explorer(self):
        dev = host('d1', browser_extensions=be.clean({'items': [ext(1), ext(2), ext(3, risky=False)]}))
        self.put({'d1': dev})
        explorer = {r['name']: r['extensions_risky'] for r in self.api._qe_devices_rows()}['d1']
        self.assertEqual(explorer, 2)
        self.assertEqual(self.factors(dev)['ext_risky']['points'], explorer * self.api._RISK_WEIGHTS['ext_risky'])


class TestTheServiceFactor(_Risk):

    def test_each_service_on_replaced_code_adds_one_point_and_the_cap_holds(self):
        for n, want in ((1, 1), (2, 2), (3, 3), (4, 3), (40, 3)):
            with self.subTest(services=n):
                dev = host('d1', restart_services=sr.clean({'services': ['s%d.service' % i for i in range(n)], 'count': n}))
                f = self.factors(dev)['restart_services']
                self.assertEqual(f['points'], min(self.api._RISK_CAPS['restart_services'], n * self.api._RISK_WEIGHTS['restart_services']))
                self.assertEqual(f['points'], want)
                self.assertEqual(f['detail'], '%d service%s still running code an update replaced' % (n, '' if n == 1 else 's'))

    def test_the_total_the_agent_saw_counts_when_the_list_was_cut(self):
        dev = host('d1', restart_services=sr.clean({'services': ['a.service'], 'count': 9}))
        self.assertEqual(sr.count(dev['sysinfo']['restart_services']), 9, 'control: the stored total')
        f = self.factors(dev)['restart_services']
        self.assertEqual(f['detail'], '9 services still running code an update replaced')

    def test_none_listed_a_silent_host_and_junk_score_nothing(self):
        for si in ({'restart_services': sr.clean({'services': [], 'count': 0})}, {}, {'restart_services': 'x'}, {'restart_services': {'services': 'x'}}):
            with self.subTest(si=si):
                self.assertNotIn('restart_services', self.factors(host('d1', **si)))


class TestTheyNudgeAndNeverDecideALevel(_Risk):

    def test_the_most_the_two_add_is_below_the_lowest_level(self):
        api = self.api
        top = api._RISK_CAPS['ext_risky'] + api._RISK_CAPS['restart_services']
        self.assertEqual(top, 9)
        crit, high, med = api._risk_level_cuts()
        self.assertLess(top, med, 'the two together can never move a host out of the lowest level on their own')
        dev = host('d1', browser_extensions=be.clean({'items': [ext(i) for i in range(1, 12)]}), restart_services=sr.clean({'services': ['a.service'], 'count': 50}))
        r = self.risk(dev)
        self.assertEqual(r['score'], top)
        self.assertEqual(r['level'], 'low')

    def test_they_sit_in_the_fleet_view_among_the_other_factors(self):
        self.put({'d1': host('d1', browser_extensions=be.clean({'items': [ext(1)]}), restart_services=sr.clean({'services': ['a.service'], 'count': 1}))})
        (row,) = [r for r in self.api._compute_fleet_risk() if r['device_id'] == 'd1']
        self.assertEqual(sorted(f['kind'] for f in row['factors']), ['ext_risky', 'restart_services'])


class TestTunable(_Risk):

    def test_each_weight_is_saved_through_the_settings_handler_and_read_back(self):
        st, out = self.request('/api/config', 'POST', body={'risk_weight_ext_risky': '5', 'risk_weight_restart_services': '2'})
        self.assertEqual(st, 200, out)
        self.api._invalidate_load_cache(self.api.CONFIG_FILE)
        weights = self.api._risk_weights()
        self.assertEqual((weights['ext_risky'], weights['restart_services']), (5, 2))
        dev = host('d1', browser_extensions=be.clean({'items': [ext(1)]}), restart_services=sr.clean({'services': ['a.service'], 'count': 1}))
        f = {x['kind']: x for x in self.api._device_risk('d1', dev, {}, {}, {}, NOW, 180, weights=weights)['factors']}
        self.assertEqual((f['ext_risky']['points'], f['restart_services']['points']), (5, 2))

    def test_zero_turns_a_factor_off_and_a_blank_gives_the_default_back(self):
        st, out = self.request('/api/config', 'POST', body={'risk_weight_ext_risky': '0', 'risk_weight_restart_services': '0'})
        self.assertEqual(st, 200, out)
        self.api._invalidate_load_cache(self.api.CONFIG_FILE)
        dev = host('d1', browser_extensions=be.clean({'items': [ext(1)]}), restart_services=sr.clean({'services': ['a.service'], 'count': 1}))
        self.assertEqual(self.factors(dev), {})
        st, out = self.request('/api/config', 'POST', body={'risk_weight_ext_risky': '', 'risk_weight_restart_services': ''})
        self.assertEqual(st, 200, out)
        self.api._invalidate_load_cache(self.api.CONFIG_FILE)
        self.assertEqual(sorted(self.factors(dev)), ['ext_risky', 'restart_services'])

    def test_a_weight_above_the_limit_is_refused(self):
        st, out = self.request('/api/config', 'POST', body={'risk_weight_ext_risky': '5000'})
        self.assertEqual(st, 400, out)


class TestThePageAndTheGuide(unittest.TestCase):
    JS = (_ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
    HTML = (_ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
    I18N = (_ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text(encoding='utf-8')

    @classmethod
    def setUpClass(cls):
        import ast
        tree = ast.parse((_ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8'))
        cls.weights = {n.targets[0].id: ast.literal_eval(n.value) for n in tree.body
                       if isinstance(n, ast.Assign) and len(n.targets) == 1 and getattr(n.targets[0], 'id', '') in ('_RISK_WEIGHTS', '_RISK_CAPS')}

    def test_the_factor_list_names_each_factor_and_the_defaults_are_the_servers(self):
        for factor, label in LABELS.items():
            with self.subTest(factor=factor):
                self.assertRegex(self.JS, r"%s:\s*'%s'" % (factor, re.escape(label)))
                self.assertIn('%s: %d' % (factor, self.weights['_RISK_WEIGHTS'][factor]), self.JS)

    def test_the_settings_page_has_an_input_for_each_with_the_default_as_its_placeholder_and_a_translated_label(self):
        for factor, label in LABELS.items():
            with self.subTest(factor=factor):
                m = re.search(r'<label for="ap-rw-%s" class="form-label">%s</label>\s*<input type="number" id="ap-rw-%s" class="form-input isl-80" min="0" max="1000" placeholder="(\d+)">'
                              % (factor, re.escape(label), factor), self.HTML)
                self.assertIsNotNone(m)
                self.assertEqual(int(m.group(1)), self.weights['_RISK_WEIGHTS'][factor])
                row = re.search(r'^\s*"%s": \{(.*?)\},?\s*$' % re.escape(label), self.I18N, re.M)
                self.assertIsNotNone(row, 'the label is a key of the dictionary')
                self.assertEqual(sorted(re.findall(r'"(zh|hi|es|ar|de|fr)":', row.group(1))), ['ar', 'de', 'es', 'fr', 'hi', 'zh'])

    def test_the_guide_describes_both_with_their_weights_and_caps(self):
        text = (_ROOT / 'docs' / 'risk.md').read_text(encoding='utf-8')
        for token in ('Browser extensions that deserve a look count a little', 'Services that still run code an update replaced count a little too',
                      'Each one adds %d points, capped at %d' % (self.weights['_RISK_WEIGHTS']['ext_risky'], self.weights['_RISK_CAPS']['ext_risky']),
                      'Each adds %d point, capped at %d' % (self.weights['_RISK_WEIGHTS']['restart_services'], self.weights['_RISK_CAPS']['restart_services'])):
            self.assertTrue(token in text, token)


if __name__ == '__main__':
    unittest.main()
