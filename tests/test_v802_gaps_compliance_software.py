#!/usr/bin/env python3
"""The compliance report asks about the support of software where the framework asks about it (8.0.2, gaps).

Only PCI DSS 6.3.3b counted SQL Server. Two more rows read it now:

* SOC 2 CC7.1b reads the software control of PCI (operating systems and SQL Server): CC7.1 is about monitoring infrastructure and software, so software the vendor no longer patches is
  the same finding as an operating system it no longer patches. Its title is "Run supported (non-EOL) software".
* Essential Eight E8-2c, "Patch applications - unsupported SQL Server releases removed". The maturity model asks for applications that the vendor no longer supports to be removed (ISM-0304,
  ISM-1704 and ISM-1905 in the ISM mapping). SQL Server is the one application whose support RemotePower reads, so the row reads it alone: operating systems keep their row (E8-6), a pass
  says nothing about other applications, and a fleet that reports no SQL Server reads N/A.

HIPAA and SMB1001 stay with operating systems: the Security Rule names no support of software, and the clause text of SMB1001:2026 is not public. The module holds the verdicts through the
real `_compliance_facts` over hosts stored through the storage layer, the two titles in the six languages, the Fix link of the three end-of-life controls and the sentences of the guide.
The counts of the guide are held by tests/test_v802_docs_match_the_product.py.
"""
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-gaps-compsw-'))
_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

import compliance  # noqa: E402
import sql_server as sq  # noqa: E402
from request_harness import RequestCase  # noqa: E402

NOW = 0     # taken in setUpModule, when the tests start: a clock read at import is up to an hour old when discover gets to this module


def setUpModule():
    global NOW
    NOW = int(time.time())


OLD = {'name': 'MSSQLSERVER', 'edition': 'Standard', 'build': '12.0.2000.8'}      # SQL Server 2014, security updates ended 2024-07-09
NEW = {'name': 'SQL2022', 'edition': 'Developer', 'build': '16.0.4125.3'}          # SQL Server 2022, supported to 2033
_I18N = (_ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text(encoding='utf-8')


def host(name, os_text, monitored=True, **si):
    return {'name': name, 'os': os_text, 'monitored': monitored, 'last_seen': NOW, 'sysinfo': si}


def sql(*instances):
    return sq.clean({'instances': list(instances)})


class _Case(RequestCase):

    def run_with(self, devices):
        self.put(devices)
        facts = self.api._compliance_facts(devices)
        return facts, self.api.compliance.build_report(facts)['frameworks']

    @staticmethod
    def control(frameworks, framework, control_id):
        return next(c for c in frameworks[framework]['controls'] if c['id'] == control_id)


class TestTheFacts(_Case):

    def test_the_run_is_on_the_backend_that_was_asked_for(self):
        self.assertEqual(self.api._storage_backend(), os.environ.get('RP_STORAGE_BACKEND') or 'json')

    def test_the_hosts_that_run_sql_server_are_counted_for_the_hosts_that_are_monitored(self):
        facts, _fw = self.run_with({
            'w1': host('win01', 'Windows Server 2022', sql_server=sql(NEW)),
            'w2': host('win02', 'Windows Server 2022', sql_server=sql(OLD, NEW)),
            'w3': host('win03', 'Windows Server 2022', monitored=False, sql_server=sql(NEW)),
            'w4': host('win04', 'Windows Server 2022', sql_server=sql()),          # reported, and runs none
            'u1': host('web01', 'Ubuntu 24.04'),                                   # never sent a list
        })
        self.assertEqual(facts['sql_hosts'], 2)
        self.assertEqual(facts['eol_sql'], ['win02 (SQL Server 2014)'])


class TestSoc2Cc71b(_Case):

    ID = ('soc2', 'CC7.1b')

    def test_it_is_the_software_control_of_pci_and_has_the_software_title(self):
        by_id = {(r[0], r[1]): r for r in compliance._CONTROLS}
        self.assertIs(by_id[self.ID][3], by_id[('pci', '6.3.3b')][3])
        self.assertIs(by_id[self.ID][3], compliance._eol_software_control)
        self.assertEqual(by_id[self.ID][2], 'Run supported (non-EOL) software')
        self.assertIn('SQL Server', by_id[self.ID][4], 'the remediation names what to do for an instance')

    def test_an_instance_on_a_release_that_ended_fails_it_and_names_the_host_and_the_release(self):
        _facts, fw = self.run_with({'w1': host('win01', 'Windows Server 2022', sql_server=sql(OLD, NEW))})
        c = self.control(fw, *self.ID)
        self.assertEqual(c['status'], 'fail')
        self.assertEqual(c['evidence'], '1 host with SQL Server on a release that is no longer patched: win01 (SQL Server 2014)')
        self.assertNotIn('MSSQLSERVER', c['evidence'])
        self.assertEqual(c['topic'], 'eol')

    def test_it_gives_the_verdict_of_pci_for_the_same_hosts(self):
        for devices in ({'w1': host('win01', 'Windows Server 2022', sql_server=sql(OLD)), 'u1': host('web01', 'Ubuntu 24.10')},
                        {'w1': host('win01', 'Windows Server 2022', sql_server=sql(NEW)), 'u1': host('web02', 'Ubuntu 24.04')},
                        {'u1': host('web01', 'Ubuntu 24.10')},
                        {'w1': host('win01', '')}):
            with self.subTest(devices=sorted(devices)):
                _facts, fw = self.run_with(devices)
                a, b = self.control(fw, 'soc2', 'CC7.1b'), self.control(fw, 'pci', '6.3.3b')
                self.assertEqual((a['status'], a['evidence']), (b['status'], b['evidence']))

    def test_an_operating_system_past_its_end_of_life_still_fails_it(self):
        _facts, fw = self.run_with({'u1': host('web01', 'Ubuntu 24.10')})
        c = self.control(fw, *self.ID)
        self.assertEqual(c['status'], 'fail')
        self.assertIn('1 host on an end-of-life OS: web01 (Ubuntu 24.10)', c['evidence'])

    def test_a_supported_release_passes_it(self):
        _facts, fw = self.run_with({'w1': host('win01', 'Windows Server 2022', sql_server=sql(NEW)), 'u1': host('web02', 'Ubuntu 24.04')})
        self.assertEqual(self.control(fw, *self.ID)['status'], 'pass')


class TestEssentialEightE82c(_Case):

    ID = ('e8', 'E8-2c')

    def test_the_row_exists_with_its_title_and_is_not_the_operating_system_row(self):
        by_id = {(r[0], r[1]): r for r in compliance._CONTROLS}
        row = by_id[self.ID]
        self.assertEqual(row[2], 'Patch applications — unsupported SQL Server releases removed')
        self.assertIs(row[3], compliance._eol_applications_control)
        self.assertIsNot(row[3], by_id[('e8', 'E8-6')][3], 'the operating systems have their own row')
        self.assertIn('SQL Server', row[4])

    def test_an_instance_on_a_release_that_ended_fails_it(self):
        _facts, fw = self.run_with({'w1': host('win01', 'Windows Server 2022', sql_server=sql(OLD))})
        c = self.control(fw, *self.ID)
        self.assertEqual(c['status'], 'fail')
        self.assertEqual(c['evidence'], '1 host with SQL Server on a release that is no longer patched: win01 (SQL Server 2014)')
        self.assertEqual(c['topic'], 'eol')
        self.assertIn('SQL Server', c['remediation'])

    def test_supported_releases_pass_it_and_the_text_says_what_a_pass_does_not_cover(self):
        _facts, fw = self.run_with({'w1': host('win01', 'Windows Server 2022', sql_server=sql(NEW)), 'w2': host('win02', 'Windows Server 2022', sql_server=sql(NEW))})
        c = self.control(fw, *self.ID)
        self.assertEqual(c['status'], 'pass')
        self.assertEqual(c['evidence'], '2 hosts run SQL Server, and every release still gets security updates. The vendor support of other applications is not assessed.')
        _facts, fw = self.run_with({'w1': host('win01', 'Windows Server 2022', sql_server=sql(NEW))})
        self.assertTrue(self.control(fw, *self.ID)['evidence'].startswith('1 host runs SQL Server, and every release'))

    def test_a_fleet_that_reports_no_sql_server_reads_na_never_pass(self):
        for devices in ({'u1': host('web01', 'Ubuntu 24.04')},
                        {'w1': host('win01', 'Windows Server 2022', sql_server=sql())},
                        {'w1': host('win01', 'Windows Server 2022', monitored=False, sql_server=sql(OLD))}):
            with self.subTest(devices=sorted(devices)):
                _facts, fw = self.run_with(devices)
                c = self.control(fw, *self.ID)
                self.assertEqual(c['status'], 'na')
                self.assertIn('No host reports SQL Server', c['evidence'])

    def test_an_end_of_life_operating_system_does_not_fail_it(self):
        _facts, fw = self.run_with({'u1': host('web01', 'Ubuntu 24.10'), 'w1': host('win01', 'Windows Server 2022', sql_server=sql(NEW))})
        self.assertEqual(self.control(fw, 'e8', 'E8-6')['status'], 'fail')
        self.assertEqual(self.control(fw, *self.ID)['status'], 'pass')

    def test_na_is_left_out_of_the_score(self):
        report = compliance.build_report({'devices': 1})
        e8 = report['frameworks']['e8']
        self.assertEqual(next(c for c in e8['controls'] if c['id'] == 'E8-2c')['status'], 'na')
        self.assertEqual(e8['pass'] + e8['fail'] + e8['na'] + e8['not_assessed'], len(e8['controls']))

    def test_a_long_list_is_cut_after_ten_hosts(self):
        devices = {'w%02d' % i: host('win%02d' % i, 'Windows Server 2022', sql_server=sql(OLD)) for i in range(12)}
        _facts, fw = self.run_with(devices)
        c = self.control(fw, *self.ID)
        self.assertTrue(c['evidence'].startswith('12 hosts with SQL Server on a release that is no longer patched: '))
        self.assertTrue(c['evidence'].endswith('…'))
        self.assertEqual(c['evidence'].count('SQL Server 2014'), 10)


class TestTheOtherFrameworksStayWithOperatingSystems(_Case):

    CONTROLS = (('hipaa', '164.308(a)(5)(ii)(B)-eol'), ('e8', 'E8-6'), ('smb1001', 'S-os'))

    def test_they_do_not_read_the_instances(self):
        _facts, fw = self.run_with({'w1': host('win01', 'Windows Server 2022', sql_server=sql(OLD)), 'u1': host('web02', 'Ubuntu 24.04')})
        for framework, control_id in self.CONTROLS:
            with self.subTest(framework=framework):
                c = self.control(fw, framework, control_id)
                self.assertEqual(c['status'], 'pass', c)
                self.assertNotIn('SQL', c['evidence'])

    def test_the_software_controls_are_the_two_rows_that_say_so(self):
        """Every row that reads the software verdict, listed from the registry: a framework that is added to this list is a decision, and its guide sentence moves with it."""
        got = sorted((r[0], r[1]) for r in compliance._CONTROLS if r[3] in (compliance._eol_software_control, compliance._eol_applications_control))
        self.assertEqual(got, [('e8', 'E8-2c'), ('pci', '6.3.3b'), ('soc2', 'CC7.1b')])


class TestTheFixLinkTitlesAndGuide(unittest.TestCase):

    def test_the_three_end_of_life_checks_have_a_topic_and_the_page_it_names_exists(self):
        for fn in (compliance._eol_control, compliance._eol_software_control, compliance._eol_applications_control):
            self.assertEqual(compliance._TOPICS.get(fn), 'eol', fn.__name__)
        app = (_ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
        i = app.index('const _COMPLIANCE_FIX_PAGE')
        region = app[i:app.index('}', i)]
        self.assertRegex(region, r"\beol:\s*'advisory'")
        html = (_ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
        self.assertIn('id="page-advisory"', html)

    def test_the_two_titles_are_translated_into_the_six_languages(self):
        for title in ('Run supported (non-EOL) software', 'Patch applications — unsupported SQL Server releases removed'):
            with self.subTest(title=title):
                m = re.search(r'^\s*"' + re.escape(title) + r'": \{(.*?)\},?\s*$', _I18N, re.M)
                self.assertIsNotNone(m, 'the title is a key of the dictionary')
                self.assertEqual(sorted(re.findall(r'"(zh|hi|es|ar|de|fr)":', m.group(1))), ['ar', 'de', 'es', 'fr', 'hi', 'zh'])

    def test_the_title_that_was_replaced_is_not_left_in_the_dictionary(self):
        self.assertNotIn('"Run supported (non-EOL) operating systems"', _I18N)

    def test_the_guide_says_which_rows_read_software_and_which_stay_with_operating_systems(self):
        text = (_ROOT / 'docs' / 'compliance.md').read_text(encoding='utf-8')
        self.assertIn('**Vendor-supported software** (PCI 6.3.3b and SOC 2 CC7.1b', text)
        self.assertIn('**Unsupported applications** (Essential Eight E8-2c', text)
        self.assertIn('HIPAA and SMB1001 are about operating systems only', ' '.join(text.split()))


if __name__ == '__main__':
    unittest.main()
