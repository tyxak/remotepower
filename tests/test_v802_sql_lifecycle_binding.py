#!/usr/bin/env python3
"""A SQL Server release that Microsoft no longer patches, and browser extensions that deserve a look, reach the advisory, the digest and the risk score (8.0.2, data binding).

The Checks row of a Windows host said in red that an instance runs a release whose security updates have ended, and the Data Explorer and the AI knowledge could say it. The
Needs-attention digest (which reads the same verdict for an operating system past its end of life), the advisory (the page that says what to do) and the risk score did not:
a host with SQL Server 2014 read as clean everywhere but its own Checks page. `sql_server.lifecycle` is the one rule; the digest item, the advisory finding `app.sqleol` and the
risk factor `sql_eol` read it. The browser extensions that deserve a look were a card on the Patches page and a count in the AI knowledge, and are one low advisory finding for
the host now.

The producers are the real ones: the report goes through the server's own cleaning (`sql_server.clean`, `browser_extensions.clean`), and each reader runs as the page runs it
(`_compute_attention`, `advisory.build`, `_compute_fleet_risk`). A date moves under a test, so the cases use SQL Server 2014 (over since 2024-07-09) and 2022 (supported to 2033);
the case of a release that ends soon patches the table with a date relative to today.
"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-sql-life-'))
_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_HERE.parent / 'server' / 'cgi-bin'))

import advisory  # noqa: E402
import browser_extensions as be  # noqa: E402
import sql_server as sq  # noqa: E402

import api  # noqa: E402

DEV = 'sql01'
OLD = {'name': 'MSSQLSERVER', 'edition': 'Standard', 'build': '12.0.2000.8'}
OLD2 = {'name': 'REPORTS', 'edition': 'Express', 'build': '12.0.6024.0'}
NEW = {'name': 'SQL2022', 'edition': 'Developer', 'build': '16.0.4125.3'}
RISKY = {'browser': 'chrome', 'user': 'alice', 'profile': 'Default', 'id': 'a' * 32, 'name': 'Proxy tool', 'permissions': ['proxy', 'cookies'], 'hosts': ['<all_urls>']}
PLAIN = {'browser': 'firefox', 'user': 'bob', 'profile': 'x', 'id': 'plain@example.org', 'name': 'Dark mode', 'permissions': ['storage'], 'hosts': []}
NOW = 0     # taken in setUpModule, when the tests start: a clock read at import is up to an hour old when discover gets to this module


def setUpModule():
    global NOW
    NOW = int(time.time())


def sql(*instances):
    return sq.clean({'instances': list(instances)})


class _Case(unittest.TestCase):

    def setUp(self):
        for f in (api.CVE_FINDINGS_FILE, api.AV_FILE, api.IMAGE_CVE_FILE, api.SECRETS_FILE, api.CVE_IGNORE_FILE, api.PACKAGES_FILE, api.SOFTWARE_VIOLATIONS_FILE,
                  api.HARDWARE_FILE, api.KEV_EPSS_FILE, api.DATA_DIR / 'backup_state.json'):
            api.save(f, {})
            api._invalidate_load_cache(f)
        self.host({})
        self.cfg({})

    def host(self, si, **over):
        rec = {'name': 'sqlhost', 'os': 'Windows Server 2022', 'last_seen': int(time.time()), 'sysinfo': si}
        rec.update(over)
        api.save(api.DEVICES_FILE, {DEV: rec})
        api._invalidate_load_cache(api.DEVICES_FILE)
        return rec

    def cfg(self, cfg):
        api.save(api.CONFIG_FILE, cfg)
        api._invalidate_load_cache(api.CONFIG_FILE)


class TestTheLifecycleRule(unittest.TestCase):

    def test_a_release_is_listed_once_with_how_many_instances_run_it(self):
        got = sq.lifecycle(sql(OLD, OLD2, NEW), NOW)
        self.assertEqual([(g['product'], g['support'], g['support_end'], g['instances']) for g in got], [('SQL Server 2014', 'ended', '2024-07-09', 2)])
        self.assertLess(got[0]['days'], 0)

    def test_a_supported_release_and_an_unknown_one_say_nothing(self):
        self.assertEqual(sq.lifecycle(sql(NEW), NOW), [])
        self.assertEqual(sq.lifecycle(sql({'name': 'X', 'edition': 'y', 'build': '99.9.1.1'}), NOW), [])

    def test_a_release_that_ends_soon_comes_after_the_ones_that_ended_and_counts_its_days(self):
        end = time.strftime('%Y-%m-%d', time.gmtime(NOW + 40 * 86400))
        table = {**sq.RELEASES, (99, 0): ('SQL Server 2099', end)}
        with mock.patch.object(sq, 'RELEASES', table):
            got = sq.lifecycle(sql(NEW, OLD, {'name': 'F', 'edition': 'y', 'build': '99.0.100.0'}), NOW)
        self.assertEqual([(g['product'], g['support']) for g in got], [('SQL Server 2014', 'ended'), ('SQL Server 2099', 'soon')])
        self.assertIn(got[1]['days'], (39, 40))

    def test_what_is_not_a_report_lists_nothing(self):
        for stored in (None, 5, 'x', [], {}, {'instances': 'x'}, {'instances': [None, 5, {'build': 'x'}]}):
            with self.subTest(stored=stored):
                self.assertEqual(sq.lifecycle(stored, NOW), [])

    def test_no_instance_name_leaves_the_rule(self):
        self.assertNotIn('MSSQLSERVER', repr(sq.lifecycle(sql(OLD), NOW)))


class TestTheDigest(_Case):

    def items(self):
        return [i for i in api._compute_attention() if i.get('kind') == 'os_eol']

    def test_an_instance_on_a_release_that_ended_is_an_item_of_the_host(self):
        self.host({'sql_server': sql(OLD, OLD2, NEW)})
        (item,) = self.items()
        self.assertEqual((item['severity'], item['device'], item['summary']), ('warning', 'sqlhost', 'SQL Server 2014 reached end-of-life 2024-07-09'))

    def test_a_supported_release_a_host_without_a_report_and_one_that_said_none_have_no_item(self):
        for si in ({'sql_server': sql(NEW)}, {}, {'sql_server': sql()}, {'sql_server': 'x'}, {'sql_server': {'instances': 5}}):
            with self.subTest(si=si):
                self.host(si)
                self.assertEqual(self.items(), [])

    def test_a_host_the_digest_does_not_watch_has_no_item(self):
        for over in ({'monitored': False}, {'agentless': True}):
            with self.subTest(over=over):
                self.host({'sql_server': sql(OLD)}, **over)
                self.assertEqual(self.items(), [])

    def test_a_release_that_ends_soon_is_an_info_item(self):
        end = time.strftime('%Y-%m-%d', time.gmtime(time.time() + 40 * 86400))
        table = {**sq.RELEASES, (99, 0): ('SQL Server 2099', end)}
        with mock.patch.object(sq, 'RELEASES', table):
            self.host({'sql_server': sql({'name': 'F', 'edition': 'y', 'build': '99.0.100.0'})})
            (item,) = self.items()
        self.assertEqual(item['severity'], 'info')
        self.assertRegex(item['summary'], r'^SQL Server 2099 end-of-life in ~(39|40)d \(%s\)$' % end)

    def test_the_item_has_no_investigate_playbook_for_a_windows_host(self):
        """The playbook of the kind reads /etc/os-release: the digest offers it for a Linux host only."""
        self.host({'sql_server': sql(OLD)})
        payload = api._attention_payload(use_cache=False)
        rows = [i for i in payload['items'] if i.get('kind') == 'os_eol']
        self.assertEqual(len(rows), 1)
        self.assertFalse(rows[0].get('mitigate'), rows[0])


class TestTheAdvisory(unittest.TestCase):

    def host(self, **si):
        return {DEV: {'name': 'sqlhost', 'os': 'Windows Server 2022', 'sysinfo': si}}

    def ids(self, devices):
        return {f['id']: f for f in advisory.build(devices, now=NOW)['findings']}

    def test_an_instance_on_a_release_that_ended_is_a_high_finding_in_the_application_layer(self):
        found = self.ids(self.host(sql_server=sql(OLD, OLD2, NEW)))
        f = found['app.sqleol']
        self.assertEqual((f['layer'], f['severity'], f['device_count']), ('application', 'high', 1))
        self.assertEqual(f['evidence'], ['sqlhost: SQL Server 2014 (security updates ended 2024-07-09)'])
        self.assertNotIn('MSSQLSERVER', repr(f))
        self.assertTrue(f['fix'] and f['why'])
        self.assertNotIn('sqlhost', f['title'] + f['why'] + f['fix'], 'the title and the text name no host')

    def test_nothing_for_a_supported_release_or_a_report_that_is_not_one(self):
        for si in ({'sql_server': sql(NEW)}, {}, {'sql_server': 5}, {'sql_server': {'instances': 'x'}}):
            with self.subTest(si=si):
                self.assertNotIn('app.sqleol', self.ids(self.host(**si)))

    def test_hosts_with_the_same_problem_are_one_group(self):
        devices = {'a': dict(self.host(sql_server=sql(OLD))[DEV], name='a'), 'b': dict(self.host(sql_server=sql(OLD))[DEV], name='b')}
        f = self.ids(devices)['app.sqleol']
        self.assertEqual(f['device_count'], 2)

    def test_browser_extensions_that_deserve_a_look_are_one_low_finding_of_the_host(self):
        found = self.ids(self.host(browser_extensions=be.clean({'items': [RISKY, PLAIN]})))
        f = found['app.browserext']
        self.assertEqual((f['layer'], f['severity'], f['device_count']), ('application', 'low', 1))
        self.assertEqual(f['evidence'], ['sqlhost: 1 of 2 extensions deserve a look'])
        self.assertNotIn('Proxy tool', repr(f), 'what a person installed is not in the advisory')

    def test_no_finding_when_none_deserves_a_look_or_the_host_sent_no_list(self):
        for si in ({'browser_extensions': be.clean({'items': [PLAIN]})}, {'browser_extensions': be.clean({'items': []})}, {}, {'browser_extensions': 5}):
            with self.subTest(si=si):
                self.assertNotIn('app.browserext', self.ids(self.host(**si)))

    def test_a_padded_manifest_is_found_by_the_verdict_stored_with_the_row(self):
        padded = dict(RISKY, id='p' * 32, permissions=['pad%d' % i for i in range(100)] + ['debugger'], hosts=[])
        self.assertIn('app.browserext', self.ids(self.host(browser_extensions=be.clean({'items': [padded]}))))

    def test_the_ask_ai_brief_carries_no_host_and_no_instance(self):
        adv = advisory.build(self.host(sql_server=sql(OLD), browser_extensions=be.clean({'items': [RISKY]})), now=NOW)
        brief = repr(advisory.summarize_for_ai(adv, 'the fleet'))
        for word in ('sqlhost', 'MSSQLSERVER', 'Proxy tool'):
            self.assertNotIn(word, brief)
        self.assertIn('SQL Server runs a release that Microsoft no longer patches', brief)


class TestTheRiskScore(_Case):

    def factors(self):
        api._invalidate_load_cache(api.CONFIG_FILE)
        (row,) = [r for r in api._compute_fleet_risk() if r['device_id'] == DEV]
        return {f['kind']: f for f in row['factors']}, row

    def test_an_instance_on_a_release_that_ended_scores_per_release(self):
        self.host({'sql_server': sql(OLD, OLD2, NEW)})
        factors, _row = self.factors()
        self.assertEqual(factors['sql_eol']['points'], api._RISK_WEIGHTS['sql_eol'], 'two instances of one release are one release')
        self.assertIn('SQL Server 2014 security updates ended 2024-07-09', factors['sql_eol']['detail'])
        self.assertNotIn('MSSQLSERVER', factors['sql_eol']['detail'])

    def test_two_releases_score_twice_and_the_cap_holds(self):
        table = {**sq.RELEASES, (98, 0): ('SQL Server 2098', '2020-01-01'), (97, 0): ('SQL Server 2097', '2020-01-01'), (96, 0): ('SQL Server 2096', '2020-01-01')}
        with mock.patch.object(sq, 'RELEASES', table):
            self.host({'sql_server': sql(OLD, {'name': 'a', 'edition': 'y', 'build': '98.0.1.0'})})
            self.assertEqual(self.factors()[0]['sql_eol']['points'], 2 * api._RISK_WEIGHTS['sql_eol'])
            self.host({'sql_server': sql(OLD, {'name': 'a', 'edition': 'y', 'build': '98.0.1.0'}, {'name': 'b', 'edition': 'y', 'build': '97.0.1.0'}, {'name': 'c', 'edition': 'y', 'build': '96.0.1.0'})})
            self.assertEqual(self.factors()[0]['sql_eol']['points'], api._RISK_CAPS['sql_eol'])

    def test_a_supported_release_and_a_silent_host_score_nothing(self):
        for si in ({'sql_server': sql(NEW)}, {}, {'sql_server': 'x'}):
            with self.subTest(si=si):
                self.host(si)
                self.assertNotIn('sql_eol', self.factors()[0])

    def test_the_weight_is_the_operators(self):
        self.host({'sql_server': sql(OLD)})
        self.cfg({'risk_weight_sql_eol': 20})
        self.assertEqual(self.factors()[0]['sql_eol']['points'], 20)
        self.cfg({'risk_weight_sql_eol': 0})
        self.assertNotIn('sql_eol', self.factors()[0], 'a weight of 0 switches the factor off')


class TestTheRegistriesAgree(unittest.TestCase):

    def test_the_factor_is_in_the_server_the_settings_page_and_the_script(self):
        html = (_HERE.parent / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
        js = (_HERE.parent / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
        self.assertIn('sql_eol', api._RISK_WEIGHTS)
        self.assertGreaterEqual(api._RISK_CAPS['sql_eol'], api._RISK_WEIGHTS['sql_eol'])
        self.assertEqual(html.count('id="ap-rw-sql_eol"'), 1)
        self.assertIn('sql_eol: %d' % api._RISK_WEIGHTS['sql_eol'], js)
        self.assertIn("sql_eol: 'SQL Server out of support'", js)


if __name__ == '__main__':
    unittest.main()
