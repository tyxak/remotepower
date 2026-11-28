#!/usr/bin/env python3
"""The `devices` entity of the Data Explorer says whether a host's operating system is still supported, and counts the lists a host reported (8.0.2, data binding).

The verdict `_device_os_eol` (the one the digest, the compliance report, the risk score and the advisory read) was no question a query could ask: "which hosts run an
operating system its vendor no longer patches" had to be read off the compliance report. `os_support` (supported, soon, ended or unknown), `os_eol_date` and `os_eol_days`
carry it for Linux and Windows hosts alike. The counts of the lists that have entities of their own (browser extensions and the ones that deserve a look, services on replaced
code, SQL Server instances and the ones out of support) are fields too, empty for a host that never sent the list.

The producers are the real ones: the extension list, the service list and the SQL Server report go through the server's own cleaning, and the Windows build is what the agent's
registry reader makes of a stand-in registry. The questions go through the real dispatcher.
"""
import datetime
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-os-support-'))
_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_HERE.parent / 'server' / 'cgi-bin'))

import browser_extensions as be  # noqa: E402
import explorer_rows as er  # noqa: E402
import service_restarts as sr  # noqa: E402
import sql_server as sq  # noqa: E402
import win_host_support as S  # noqa: E402
import windows_host as wh  # noqa: E402
from request_harness import RequestCase  # noqa: E402

NOW = 0     # taken in setUpModule, when the tests start: a clock read at import is up to an hour old when discover gets to this module
_AGENT = S.load_agent('rp_os_support_agent')


def win_build(build, ubr, display, product):
    values = {'CurrentBuildNumber': (str(build), S.SZ), 'CurrentBuild': (str(build), S.SZ), 'UBR': (ubr, S.DWORD), 'DisplayVersion': (display, S.SZ), 'ProductName': (product, S.SZ)}
    with mock.patch.dict(sys.modules, {'winreg': S.FakeWinreg({S.NT_KEY: S.nt_values(**values)})}):
        return wh.clean_win_build(_AGENT.get_win_build())


def host(name, os_text, group='prod', **si):
    return {'name': name, 'group': group, 'os': os_text, 'monitored': True, 'last_seen': NOW, 'sysinfo': si}


RISKY = {'browser': 'chrome', 'user': 'alice', 'profile': 'Default', 'id': 'a' * 32, 'name': 'Proxy tool', 'permissions': ['proxy', 'cookies'], 'hosts': ['<all_urls>']}
PLAIN = {'browser': 'firefox', 'user': 'bob', 'profile': 'x', 'id': 'plain@example.org', 'name': 'Dark mode', 'permissions': ['storage'], 'hosts': []}
SQL_OLD = {'instances': [{'name': 'MSSQLSERVER', 'edition': 'Standard', 'build': '12.0.2000.8'}, {'name': 'SQL2022', 'edition': 'Developer', 'build': '16.0.4125.3'}]}

DEVICES = {
    'u2404': host('u2404', 'Ubuntu 24.04.1 LTS', restart_services=sr.clean({'services': ['nginx.service'], 'count': 3}),
                  browser_extensions=be.clean({'items': [RISKY, PLAIN]})),
    'u2410': host('u2410', 'Ubuntu 24.10'),
    'deb13': host('deb13', 'Debian GNU/Linux 13 (trixie)', restart_services=sr.clean({'services': [], 'count': 0})),
    'deb11': host('deb11', 'Debian GNU/Linux 11 (bullseye)'),
    'gentoo': host('gentoo', 'Gentoo Linux 2.17'),
    'w10': host('w10', 'Windows 10 Pro', win_build=win_build(19045, 4291, '22H2', 'Windows 10 Pro'), sql_server=sq.clean(SQL_OLD)),
    'w11': host('w11', 'Windows 11 Pro', win_build=win_build(26100, 2314, '24H2', 'Windows 11 Pro'), sql_server=sq.clean({'instances': []})),
    'bare': host('bare', ''),
}


def setUpModule():
    global NOW
    NOW = int(time.time())
    for h in DEVICES.values():
        h['last_seen'] = NOW


class _Fleet(RequestCase):

    def setUp(self):
        super().setUp()
        self.put(DEVICES)

    def rows(self, where=None, token='k', **kw):
        body = {'entity': 'devices', 'limit': 2000}
        if where:
            body['where'] = where
        body.update(kw)
        st, out = self.request('/api/query', 'POST', token=token, body=body)
        self.assertEqual(st, 200, out)
        return out['rows']

    def ask_fleet_query(self, query):
        st, out = self.request('/api/fleet/query', query=query)
        self.assertEqual(st, 200, out)
        return out

    def by_name(self):
        return {r['name']: r for r in self.rows()}


class TestTheVerdictOfTheOperatingSystem(_Fleet):

    def test_each_host_has_the_verdict_the_digest_reads(self):
        rows = self.by_name()
        got = {n: (r['os_support'], r['os_eol_date']) for n, r in rows.items()}
        self.assertEqual(got['u2404'], ('supported', '2029-05-31'))
        self.assertEqual(got['u2410'], ('ended', '2025-07-10'))
        self.assertEqual(got['deb13'], ('supported', '2030-06-30'))   # the end of the long-term support: the last day a security update comes
        self.assertEqual(got['deb11'], ('ended', '2026-08-31'))
        self.assertEqual(got['w10'], ('ended', '2025-10-14'))
        for name in ('gentoo', 'bare'):
            self.assertEqual((rows[name]['os_support'], rows[name]['os_eol_date'], rows[name]['os_eol_days']), ('unknown', '', None), name)
        for name, d in DEVICES.items():
            v = self.api._device_os_eol(d, {})
            if v:
                self.assertEqual((rows[name]['os_eol_date'], rows[name]['os_eol_days']), (v['eol_date'], v['days']), name)
        self.assertLess(rows['u2410']['os_eol_days'], 0)
        self.assertEqual(rows['u2404']['os_eol_days'], (datetime.date(2029, 5, 31) - datetime.date.today()).days)

    def verdicts(self):
        return {n: self.api._device_os_eol(d, {}) for n, d in DEVICES.items()}

    def test_the_questions_a_person_asks_are_answered_as_the_verdict_answers_them(self):
        """The expected hosts come from the verdict of each host (a date moves under a test that names the hosts)."""
        v = self.verdicts()
        ended = sorted(n for n, x in v.items() if x and x['status'] == 'eol')
        self.assertTrue({'deb11', 'u2410', 'w10'} <= set(ended), 'control: the three releases that are over in every year to come')
        self.assertEqual(sorted(r['name'] for r in self.rows({'field': 'os_support', 'op': 'eq', 'value': 'ended'})), ended)
        self.assertEqual(sorted(r['name'] for r in self.rows({'field': 'os_eol_days', 'op': 'lt', 'value': 0})), ended)
        self.assertEqual(sorted(r['name'] for r in self.rows({'field': 'os_support', 'op': 'eq', 'value': 'unknown'})), ['bare', 'gentoo'])
        limit = v['deb13']['days'] + 1
        window = sorted(n for n, x in v.items() if x and 0 <= x['days'] < limit)
        self.assertIn('deb13', window)
        got = self.rows({'and': [{'field': 'os_eol_days', 'op': 'gte', 'value': 0}, {'field': 'os_eol_days', 'op': 'lt', 'value': limit}]})
        self.assertEqual(sorted(r['name'] for r in got), window)
        self.assertEqual([r['name'] for r in self.rows({'field': 'os_eol_date', 'op': 'contains', 'value': '2025-10'})], ['w10'])

    def test_a_release_that_ends_soon_is_soon(self):
        end = (datetime.date.today() + datetime.timedelta(days=30)).isoformat()
        with mock.patch.dict(self.api._OS_EOL['ubuntu'], {'99.04': end}):
            self.put({'edge': host('edge', 'Ubuntu 99.04')})
            (row,) = self.rows()
        self.assertEqual((row['os_support'], row['os_eol_date'], row['os_eol_days']), ('soon', end, 30))

    def submit(self, dev_id, hint):
        """The agent's package report through the real handler, as the producer sends it (the hint is its os-release)."""
        body = {'device_id': dev_id, 'token': 'tok-' + dev_id, 'pkg_manager': 'apt', 'packages': [{'name': 'bash', 'version': '5.2'}], 'ecosystem_hint': hint}
        st, out = self.call(self.api.handle_packages_submit, body=body, method='POST')
        self.assertEqual(st, 200, out)

    def test_the_release_of_a_package_report_is_kept_on_the_host_and_decides_its_verdict(self):
        rec = host('pk', 'Some Linux')
        rec['token'] = 'tok-pk'
        self.put({'pk': rec})
        self.assertEqual(self.rows()[0]['os_support'], 'unknown', 'control: the text of the host names no release')
        self.submit('pk', {'ID': 'ubuntu', 'VERSION_ID': '25.04', 'ID_LIKE': 'debian'})
        self.api._LOAD_CACHE.clear()
        self.assertEqual(self.api.load(self.api.DEVICES_FILE)['pk']['os_release'], {'id': 'ubuntu', 'version_id': '25.04'})
        (row,) = self.rows()
        self.assertEqual((row['os_support'], row['os_eol_date']), ('ended', '2026-01-17'))

    def test_a_report_without_a_release_takes_it_off_the_record(self):
        rec = host('pk', 'Ubuntu 24.04')
        rec['token'] = 'tok-pk'
        rec['os_release'] = {'id': 'ubuntu', 'version_id': '25.04'}
        self.put({'pk': rec})
        self.submit('pk', {})
        self.api._LOAD_CACHE.clear()
        self.assertNotIn('os_release', self.api.load(self.api.DEVICES_FILE)['pk'])
        self.assertEqual(self.rows()[0]['os_support'], 'supported', 'the text of the host decides again')

    def test_the_release_on_the_record_is_read_first_and_the_store_entry_is_the_fallback(self):
        """A caller that holds the package entry (the digest, the compliance facts, the advisory) and one that does not (a query, a report, a scrape) must say the same of a host."""
        rec = host('pk', 'Ubuntu 24.04')
        rec['os_release'] = {'id': 'ubuntu', 'version_id': '25.04'}
        entry = {'os_id': 'ubuntu', 'version_id': '24.04'}
        for given in (entry, None, {}):
            self.assertEqual(self.api._device_os_eol(rec, given)['version'], '25.04', given)
        old = host('old', 'Some Linux')                    # a host that has not reported since the upgrade: no release on the record
        self.assertEqual(self.api._device_os_eol(old, {'os_id': 'ubuntu', 'version_id': '25.04'})['version'], '25.04')
        self.assertIsNone(self.api._device_os_eol(old, None))

    def test_a_record_hint_of_the_wrong_kind_is_not_read(self):
        for bad in (5, 'x', ['ubuntu'], {'id': 5, 'version_id': '25.04'}, {'id': 'ubuntu', 'version_id': None}, {'id': 'ubuntu'}, {}):
            with self.subTest(bad=bad):
                rec = host('pk', 'Ubuntu 24.04')
                rec['os_release'] = bad
                self.assertEqual(self.api._device_os_eol(rec, None)['version'], '24.04', 'the text of the host decides')

    def test_the_data_explorer_the_facet_and_the_scrape_do_not_read_the_package_store(self):
        """Called as functions: a request through main() also runs the maintenance sweeps, and one of them reads the store for its own reasons."""
        self.api.save(self.api.PACKAGES_FILE, {'u2404': {'os_id': 'ubuntu', 'version_id': '24.04', 'packages': [{'name': 'bash', 'version': '5.2'}]}})   # a store that exists, or a read has nothing to see
        self.api._LOAD_CACHE.clear()
        self.assertTrue(self.api.backend_exists(self.api.PACKAGES_FILE), 'control: there is a store to read')
        reads = []
        real_load, real_ro = self.api.load, self.api._load_ro

        def spy(real):
            def inner(path, *a, **k):
                if path == self.api.PACKAGES_FILE:
                    reads.append(1)
                return real(path, *a, **k)
            return inner
        self.api.load, self.api._load_ro = spy(real_load), spy(real_ro)
        self.addCleanup(setattr, self.api, 'load', real_load)
        self.addCleanup(setattr, self.api, '_load_ro', real_ro)
        rows = self.api._qe_devices_rows()
        self.assertEqual(len(rows), len(DEVICES), 'control: the rows were built')
        st, out = self.call(self.api.handle_fleet_query, query='os_eol_within=0')
        self.assertEqual(st, 200, out)
        self.assertTrue(out['devices'], 'control: the facet matched hosts')
        self.assertTrue(self.api._metrics_os_eol_days(DEVICES), 'control: the scrape has days')
        self.assertEqual(reads, [], 'two words a host would have cost the parse of the largest store the server keeps (1.3 s for 200 hosts of 2,000 packages)')


class TestTheCounts(_Fleet):

    def test_each_count_is_the_one_of_the_rows_it_counts(self):
        rows = self.by_name()
        u = rows['u2404']
        self.assertEqual((u['extensions'], u['extensions_risky'], u['restart_services'], u['sql_instances'], u['sql_unsupported']), (2, 1, 3, None, None))
        self.assertEqual(self.api._qe_browser_extensions_rows().__len__(), sum(r['extensions'] or 0 for r in rows.values()))
        self.assertEqual(len(self.api._qe_service_restarts_rows()), 1, 'one row for each listed name; the count is how many the agent saw')
        w = rows['w10']
        self.assertEqual((w['sql_instances'], w['sql_unsupported']), (2, 1), 'SQL Server 2014 is out of support, 2022 is not')
        self.assertEqual((rows['w11']['sql_instances'], rows['w11']['sql_unsupported']), (0, 0), 'an answer of none is a zero')

    def test_a_host_that_never_sent_a_list_has_an_empty_cell_and_a_zero_is_an_answer(self):
        rows = self.by_name()
        for name in ('u2410', 'deb11', 'gentoo', 'bare', 'w11'):
            self.assertEqual((rows[name]['extensions'], rows[name]['extensions_risky'], rows[name]['restart_services']), (None, None, None), name)
        self.assertEqual(rows['deb13']['restart_services'], 0, 'needrestart found nothing: that is an answer')
        self.assertEqual([r['name'] for r in self.rows({'field': 'restart_services', 'op': 'gt', 'value': 0})], ['u2404'])
        self.assertEqual([r['name'] for r in self.rows({'field': 'extensions_risky', 'op': 'gt', 'value': 0})], ['u2404'])
        self.assertEqual([r['name'] for r in self.rows({'field': 'sql_unsupported', 'op': 'gt', 'value': 0})], ['w10'])

    def test_hostile_lists_count_what_a_reader_of_the_entities_would_find(self):
        for si in ({'browser_extensions': 5, 'restart_services': 'x', 'sql_server': []},
                   {'browser_extensions': {'items': [5, None, {'id': 'bad id'}, {'id': 'ok', 'flags': 'x'}]}, 'restart_services': {'services': [1, 'a.service'], 'count': 'many'}},
                   {'sql_server': {'instances': [None, {'build': 'x'}, {'name': 'a', 'build': '12.0.2000.8'}]}}, 7, None, []):
            with self.subTest(si=si):
                got = er.host_counts(si)
                self.assertEqual(sorted(got), sorted(er.HOST_COUNT_FIELDS))
                self.assertTrue(all(v is None or (isinstance(v, int) and not isinstance(v, bool) and v >= 0) for v in got.values()), got)
        self.assertEqual(er.host_counts({'browser_extensions': {'items': [5, {'id': 'bad id'}, {'id': 'ok'}]}})['extensions'], 1)

    def test_the_fields_are_listed_in_the_registry_of_the_page(self):
        st, out = self.request('/api/query/fields')
        self.assertEqual(st, 200)
        for f in ('os_support', 'os_eol_date', 'os_eol_days', 'extensions', 'extensions_risky', 'restart_services', 'sql_instances', 'sql_unsupported'):
            self.assertIn(f, out['entities']['devices'])


class TestWhoReadsWhat(_Fleet):

    def setUp(self):
        super().setUp()
        tenanted = {k: dict(d, tenant=('acme' if k in ('u2404', 'u2410', 'w10') else 'globex')) for k, d in DEVICES.items()}
        self.put(tenanted, tenancy_enforced=True)

    def test_a_tenant_administrator_asks_about_its_own_hosts_only(self):
        ended = {'field': 'os_support', 'op': 'eq', 'value': 'ended'}
        v = {n: self.api._device_os_eol(d, {}) for n, d in DEVICES.items()}
        over = {n for n, x in v.items() if x and x['status'] == 'eol'}
        acme = {'u2404', 'u2410', 'w10'}
        self.assertEqual(sorted(r['name'] for r in self.rows(ended, token='ta')), sorted(over & acme))
        self.assertEqual(sorted(r['name'] for r in self.rows(ended, token='tb')), sorted(over - acme))
        self.assertEqual(sorted(r['name'] for r in self.rows(ended, token='k')), sorted(over))
        self.assertTrue(over & acme and over - acme, 'control: each tenant has a host that is over, so the split means something')


class TestTheFleetQueryFacet(_Fleet):
    """`os_eol_within=<days>` of the Fleet Query page and API: the hosts whose operating system loses its vendor's updates within so many days."""

    def ask(self, query, token='k'):
        st, out = self.request('/api/fleet/query', token=token, query=query)
        self.assertEqual(st, 200, out)
        return sorted(r['name'] for r in out['devices'])

    def verdicts(self):
        return {n: self.api._device_os_eol(d, {}) for n, d in DEVICES.items()}

    def test_zero_finds_the_hosts_whose_support_has_ended(self):
        ended = sorted(n for n, v in self.verdicts().items() if v and v['days'] <= 0)
        self.assertTrue({'deb11', 'u2410', 'w10'} <= set(ended), 'control: three releases that are over in every year to come')
        self.assertEqual(self.ask('os_eol_within=0'), ended)

    def test_a_number_of_days_adds_the_hosts_that_end_inside_it(self):
        v = self.verdicts()
        for n in (30, 400, 700, 100000):
            with self.subTest(days=n):
                self.assertEqual(self.ask('os_eol_within=%d' % n), sorted(k for k, x in v.items() if x and x['days'] <= n))
        self.assertNotIn('gentoo', self.ask('os_eol_within=100000'), 'a release the table has no date for never matches')
        self.assertNotIn('bare', self.ask('os_eol_within=100000'))

    def test_it_agrees_with_the_data_explorer(self):
        for n in (0, 365, 2000):
            by_query = sorted(r['name'] for r in self.rows({'field': 'os_eol_days', 'op': 'lte', 'value': n}))
            self.assertEqual(self.ask('os_eol_within=%d' % n), by_query, n)

    def test_a_value_that_is_not_a_number_is_no_filter_as_for_every_other_facet(self):
        self.assertEqual(self.ask('os_eol_within=soon'), self.ask(''))

    def test_it_combines_with_the_other_facets_and_with_a_tenant(self):
        v = self.verdicts()
        self.assertEqual(self.ask('os_eol_within=0&group=prod'), sorted(n for n, x in v.items() if x and x['days'] <= 0 and DEVICES[n]['group'] == 'prod'))
        self.put({k: dict(d, tenant=('acme' if k in ('u2404', 'u2410', 'w10') else 'globex')) for k, d in DEVICES.items()}, tenancy_enforced=True)
        self.assertEqual(self.ask('os_eol_within=0', token='ta'), sorted(n for n, x in v.items() if x and x['days'] <= 0 and n in ('u2404', 'u2410', 'w10')))
        self.assertEqual(self.ask('os_eol_within=0', token='tb'), sorted(n for n, x in v.items() if x and x['days'] <= 0 and n not in ('u2404', 'u2410', 'w10')))

    def test_a_saved_fleet_query_keeps_the_facet(self):
        st, out = self.request('/api/query/templates', 'POST', body={'name': 'ending', 'kind': 'fleet', 'params': {'os_eol_within': 90}})
        self.assertEqual(st, 201, out)
        st, out = self.request('/api/query/templates', query='kind=fleet')
        (t,) = [t for t in out['templates'] if t['name'] == 'ending']
        self.assertEqual(t['params'], {'os_eol_within': 90})

    def test_the_page_and_the_whitelist_name_the_same_facets(self):
        js = (_HERE.parent / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
        html = (_HERE.parent / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
        self.assertIn("os_eol_within: 'fq-oseol'", js)
        self.assertIn('id="fq-oseol"', html)
        self.assertIn('os_eol_within', self.api._FQ_PARAMS)


if __name__ == '__main__':
    unittest.main()
