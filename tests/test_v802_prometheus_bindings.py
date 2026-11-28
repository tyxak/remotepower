#!/usr/bin/env python3
"""The scrape carries what the newest agents report (8.0.2, data binding).

A Grafana user could alert on a stale backup, a UPS on battery and a failing disk and could not alert on the updates that are security fixes, an operating system whose vendor has
stopped patching it, the services that still run replaced code, the browser extensions that deserve a look or a SQL Server on a release nobody patches. Seven families carry them:
`remotepower_device_security_updates`, `_os_eol_days`, `_services_to_restart`, `_browser_extensions`, `_browser_extensions_risky`, `_sql_server_instances` and
`_sql_server_unsupported_instances`. A series exists only for a host that reported the thing: a missing series is "never said", and an empty answer ("needrestart found nothing") is 0.

The context is the real `_build_metrics_ctx` over hosts stored through the storage layer (JSON and SQLite), the exposition is the real `generate_metrics`, and the lists go through the
server's own cleaning. The rules are the ones of the entities, the Checks rows and the digest, so the figures here are the figures there.
"""
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-prom-bind-'))
_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_HERE.parent / 'server' / 'cgi-bin'))

import browser_extensions as be  # noqa: E402
import prometheus_export as pe  # noqa: E402
import service_restarts as sr  # noqa: E402
import sql_server as sq  # noqa: E402
from request_harness import RequestCase  # noqa: E402

NOW = 0     # taken in setUpModule, when the tests start: a clock read at import is up to an hour old when discover gets to this module
RISKY = {'browser': 'chrome', 'user': 'alice', 'profile': 'Default', 'id': 'a' * 32, 'name': 'Proxy tool', 'permissions': ['proxy', 'cookies'], 'hosts': ['<all_urls>']}
PLAIN = {'browser': 'firefox', 'user': 'bob', 'profile': 'x', 'id': 'plain@example.org', 'name': 'Dark mode', 'permissions': ['storage'], 'hosts': []}
FAMILIES = ('remotepower_device_security_updates', 'remotepower_device_os_eol_days', 'remotepower_device_services_to_restart', 'remotepower_device_browser_extensions',
            'remotepower_device_browser_extensions_risky', 'remotepower_device_sql_server_instances', 'remotepower_device_sql_server_unsupported_instances')


def host(name, os_text, packages=None, group='prod', **si):
    if packages is not None:
        si['packages'] = packages
    return {'name': name, 'os': os_text, 'group': group, 'monitored': True, 'last_seen': NOW, 'sysinfo': si}


DEVICES = {
    'u2404': host('u2404', 'Ubuntu 24.04.1 LTS', {'manager': 'apt', 'upgradable': 6, 'security_updates': 2},
                  restart_services=sr.clean({'services': ['nginx.service'], 'count': 3}), browser_extensions=be.clean({'items': [RISKY, PLAIN]})),
    'u2410': host('u2410', 'Ubuntu 24.10', {'manager': 'apt', 'upgradable': 0, 'security_updates': 0}, restart_services=sr.clean({'services': [], 'count': 0})),
    'win01': host('win01', 'Windows Server 2022', group='db', sql_server=sq.clean({'instances': [
        {'name': 'MSSQLSERVER', 'edition': 'Standard', 'build': '12.0.2000.8'}, {'name': 'SQL2022', 'edition': 'Developer', 'build': '16.0.4125.3'}]})),
    'gentoo': host('gentoo', 'Gentoo Linux 2.17'),
    'junk': host('junk', 'Ubuntu 24.04', {'manager': 'apt', 'upgradable': 'many', 'security_updates': True}, restart_services='x', browser_extensions=5, sql_server=[]),
}


def setUpModule():
    global NOW
    NOW = int(time.time())
    for h in DEVICES.values():
        h['last_seen'] = NOW


def samples(text):
    """{(family, device): value} for every sample line, and the order the lines came in."""
    out, order = {}, []
    for line in text.splitlines():
        m = re.match(r'^(remotepower_\w+)\{([^}]*)\} (\S+)$', line)
        if not m:
            continue
        dev = re.search(r'device="([^"]*)"', m.group(2))
        out[(m.group(1), dev.group(1) if dev else '')] = float(m.group(3))
        order.append(m.group(1))
    return out, order


class _Scrape(RequestCase):

    def setUp(self):
        super().setUp()
        self.put(DEVICES)

    def scrape(self, visible=None):
        text = pe.generate_metrics(self.api._build_metrics_ctx(visible))
        return text, samples(text)[0]


class TestTheSeries(_Scrape):

    def test_each_family_has_its_series_for_the_hosts_that_reported(self):
        _text, s = self.scrape()
        self.assertEqual(s[('remotepower_device_security_updates', 'u2404')], 2)
        self.assertEqual(s[('remotepower_device_security_updates', 'u2410')], 0, 'an explicit 0 is an answer')
        self.assertEqual(s[('remotepower_device_services_to_restart', 'u2404')], 3, 'the count the agent saw, not the names kept')
        self.assertEqual(s[('remotepower_device_services_to_restart', 'u2410')], 0, 'needrestart found nothing: that is an answer')
        self.assertEqual((s[('remotepower_device_browser_extensions', 'u2404')], s[('remotepower_device_browser_extensions_risky', 'u2404')]), (2, 1))
        self.assertEqual((s[('remotepower_device_sql_server_instances', 'win01')], s[('remotepower_device_sql_server_unsupported_instances', 'win01')]), (2, 1))
        self.assertLess(s[('remotepower_device_os_eol_days', 'u2410')], 0, 'Ubuntu 24.10 is over')
        self.assertEqual(s[('remotepower_device_os_eol_days', 'u2404')], self.api._device_os_eol(DEVICES['u2404'], {})['days'])

    def test_a_host_that_never_said_has_no_series_and_a_hostile_one_has_none_either(self):
        _text, s = self.scrape()
        for dev in ('gentoo', 'junk'):
            have = sorted(f for f in FAMILIES if (f, dev) in s)
            if dev == 'gentoo':
                self.assertEqual(have, [], 'a host that reported nothing has no series (and a release the table does not know has no end date)')
            else:
                self.assertEqual(have, ['remotepower_device_os_eol_days'], 'values of the wrong kind are not read as numbers: only the release of the host is known')
        self.assertNotIn(('remotepower_device_security_updates', 'u2404-none'), s)

    def test_the_hosts_that_are_silent_are_missing_and_never_zero(self):
        _text, s = self.scrape()
        for f in ('remotepower_device_browser_extensions', 'remotepower_device_sql_server_instances', 'remotepower_device_services_to_restart'):
            self.assertNotIn((f, 'gentoo'), s)
        self.assertNotIn(('remotepower_device_browser_extensions', 'u2410'), s)
        self.assertNotIn(('remotepower_device_sql_server_instances', 'u2404'), s)

    def test_the_exposition_is_well_formed_each_family_declared_once_and_its_samples_together(self):
        text, _s = self.scrape()
        for f in FAMILIES:
            self.assertEqual(text.count('# HELP %s ' % f), 1, f)
            self.assertEqual(text.count('# TYPE %s gauge' % f), 1, f)
        order = samples(text)[1]
        for f in FAMILIES:
            idx = [i for i, n in enumerate(order) if n == f]
            self.assertTrue(idx, f)
            self.assertEqual(idx, list(range(idx[0], idx[-1] + 1)), 'the samples of %s are one run' % f)
        # a family's declaration comes before its first sample
        for f in FAMILIES:
            self.assertLess(text.index('# TYPE %s ' % f), text.index('\n%s{' % f), f)

    def test_the_values_are_the_numbers_of_the_rows_the_entities_list(self):
        _text, s = self.scrape()
        self.assertEqual(s[('remotepower_device_browser_extensions', 'u2404')], len([r for r in self.api._qe_browser_extensions_rows() if r['device_id'] == 'u2404']))
        self.assertEqual(s[('remotepower_device_sql_server_instances', 'win01')], len([r for r in self.api._qe_sql_servers_rows() if r['device_id'] == 'win01']))


class TestADamagedStoreCostsASeriesAndNeverTheScrape(_Scrape):
    """Prometheus drops the whole scrape on one line it cannot parse. A host record that holds text where a number belongs (a damaged or hand-edited store) used to print
    `remotepower_device_cpu_percent{...} many`, and with it every other metric of the instance was lost."""

    NUMBER = re.compile(r'^[-+]?(\d+(\.\d*)?|\.\d+)([eE][-+]?\d+)?$|^[-+]?Inf$|^NaN$')

    def test_every_sample_of_the_exposition_has_a_number_for_a_value(self):
        hostile = {k: dict(d) for k, d in DEVICES.items()}
        hostile['junk'] = host('junk', 'Ubuntu 24.04', {'manager': 'apt', 'upgradable': 'many', 'security_updates': 'x'}, cpu_percent='high', mem_percent=[1], disk_percent={'a': 1},
                               swap_percent=True, loadavg_1m='x', cpu_count='four', mem_total_mb='big', disk_total_gb=None)
        self.put(hostile)
        text, _s = self.scrape()
        bad = []
        for line in text.splitlines():
            if line.startswith('#') or not line.strip():
                continue
            value = line.rsplit(' ', 1)[-1]
            if not self.NUMBER.match(value):
                bad.append(line[:100])
        self.assertEqual(bad, [], 'lines a scraper rejects')
        self.assertGreater(text.count('\n'), 100, 'control: the exposition was read')

    def test_the_series_of_the_host_with_numbers_are_still_there(self):
        self.put(dict(DEVICES, bad=host('bad', 'Ubuntu 24.04', {'manager': 'apt', 'upgradable': 'many'}, cpu_percent='high'),
                      good=host('good', 'Ubuntu 24.04', {'manager': 'apt', 'upgradable': 4}, cpu_percent=12.5)))
        text, _s = self.scrape()
        self.assertIn('remotepower_device_upgradable_packages{device="good",name="good",group="prod",manager="apt"} 4', text)
        self.assertIn('remotepower_device_cpu_percent{device="good",name="good",group="prod"} 12.5', text)
        self.assertNotIn('device="bad"', ''.join(l for l in text.splitlines() if l.startswith('remotepower_device_cpu_percent') or l.startswith('remotepower_device_upgradable')))


class TestWhoScrapes(_Scrape):

    def test_a_scoped_scrape_has_the_series_of_its_hosts_only(self):
        _text, s = self.scrape(visible={'u2404', 'win01'})
        devices = {dev for (f, dev) in s if f in FAMILIES}
        self.assertEqual(devices, {'u2404', 'win01'}, devices)
        self.assertNotIn(('remotepower_device_os_eol_days', 'u2410'), s, 'the end-of-life days of a host outside the scope are not in the context either')

    def test_an_instance_wide_scrape_has_all_of_them(self):
        _text, s = self.scrape()
        self.assertEqual({dev for (f, dev) in s if f in FAMILIES}, {'u2404', 'u2410', 'win01', 'junk'})


class TestTheDocs(unittest.TestCase):

    def test_the_sample_and_the_docs_name_the_families(self):
        root = _HERE.parent
        sample = (root / 'docs' / 'prometheus-metrics-sample.txt').read_text()
        doc = (root / 'docs' / 'monitors.md').read_text()
        for f in FAMILIES:
            self.assertIn('# HELP %s ' % f, sample)
        for needle in ('remotepower_device_security_updates', 'remotepower_device_os_eol_days', 'remotepower_device_services_to_restart', 'remotepower_device_browser_extensions',
                       'remotepower_device_sql_server_unsupported_instances'):
            self.assertIn(needle, doc)


if __name__ == '__main__':
    unittest.main()
