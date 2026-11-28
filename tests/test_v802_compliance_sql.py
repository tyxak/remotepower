#!/usr/bin/env python3
"""A SQL Server on a release that Microsoft no longer patches fails the PCI DSS control for vendor-supported software (8.0.2, data binding).

PCI DSS 6.3.3b is titled "Run vendor-supported (non-EOL) software" and read the operating system of each host and nothing else, so a host with SQL Server 2014 passed it. The control
counts the instances now (`eol_sql`, a host with the release; the release and no instance name). SOC 2 CC7.1b reads the same software control (tests/test_v802_gaps_compliance_software.py),
and the end-of-life controls of HIPAA, the Essential Eight's operating system row and SMB1001 are titled for operating systems and keep reading the operating systems alone.

The facts are the real `_compliance_facts` over hosts stored through the storage layer (JSON and SQLite), the instances go through the server's own cleaning, and the report is the real
`compliance.build_report`.
"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-comp-sql-'))
_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_HERE.parent / 'server' / 'cgi-bin'))

import sql_server as sq  # noqa: E402
from request_harness import RequestCase  # noqa: E402

NOW = 0     # taken in setUpModule, when the tests start: a clock read at import is up to an hour old when discover gets to this module


def setUpModule():
    global NOW
    NOW = int(time.time())


OLD = {'name': 'MSSQLSERVER', 'edition': 'Standard', 'build': '12.0.2000.8'}
NEW = {'name': 'SQL2022', 'edition': 'Developer', 'build': '16.0.4125.3'}


def host(name, os_text, monitored=True, **si):
    return {'name': name, 'os': os_text, 'monitored': monitored, 'last_seen': NOW, 'sysinfo': si}


class _Case(RequestCase):

    def run_with(self, devices):
        self.put(devices)
        facts = self.api._compliance_facts(devices)
        report = self.api.compliance.build_report(facts)
        return facts, report['frameworks']

    @staticmethod
    def control(frameworks, framework, control_id):
        return next(c for c in frameworks[framework]['controls'] if c['id'] == control_id)


class TestThePciControl(_Case):

    def test_an_instance_on_a_release_that_ended_fails_it_and_names_the_host_and_the_release(self):
        facts, fw = self.run_with({'w1': host('win01', 'Windows Server 2022', sql_server=sq.clean({'instances': [OLD, NEW]}))})
        self.assertEqual(facts['eol_sql'], ['win01 (SQL Server 2014)'])
        c = self.control(fw, 'pci', '6.3.3b')
        self.assertEqual(c['status'], 'fail')
        self.assertEqual(c['evidence'], '1 host with SQL Server on a release that is no longer patched: win01 (SQL Server 2014)')
        self.assertNotIn('MSSQLSERVER', c['evidence'])
        self.assertIn('SQL Server', c['remediation'])

    def test_a_host_on_an_end_of_life_os_and_one_with_an_old_sql_server_are_both_named(self):
        facts, fw = self.run_with({'w1': host('win01', 'Windows Server 2022', sql_server=sq.clean({'instances': [OLD]})), 'u1': host('web01', 'Ubuntu 24.10')})
        c = self.control(fw, 'pci', '6.3.3b')
        self.assertEqual(c['status'], 'fail')
        self.assertIn('1 host on an end-of-life OS: web01 (Ubuntu 24.10)', c['evidence'])
        self.assertIn('; 1 host with SQL Server on a release that is no longer patched: win01 (SQL Server 2014)', c['evidence'])

    def test_a_supported_release_a_host_that_is_not_monitored_and_a_host_that_sent_no_report_do_not_fail_it(self):
        for devices in ({'w1': host('win01', 'Windows Server 2022', sql_server=sq.clean({'instances': [NEW]})), 'u1': host('web02', 'Ubuntu 24.04')},
                        {'w1': host('win01', 'Windows Server 2022', monitored=False, sql_server=sq.clean({'instances': [OLD]})), 'u1': host('web02', 'Ubuntu 24.04')},
                        {'w1': host('win01', 'Windows Server 2022'), 'u1': host('web02', 'Ubuntu 24.04')}):
            with self.subTest(devices=sorted(devices)):
                facts, fw = self.run_with(devices)
                self.assertEqual(facts['eol_sql'], [])
                self.assertEqual(self.control(fw, 'pci', '6.3.3b')['status'], 'pass')

    def test_without_any_known_os_the_control_stays_not_assessed_unless_an_instance_fails_it(self):
        facts, fw = self.run_with({'w1': host('win01', '')})
        self.assertEqual(self.control(fw, 'pci', '6.3.3b')['status'], 'not_assessed')
        facts, fw = self.run_with({'w1': host('win01', '', sql_server=sq.clean({'instances': [OLD]}))})
        self.assertEqual(self.control(fw, 'pci', '6.3.3b')['status'], 'fail')

    def test_a_long_list_is_cut_after_ten_hosts(self):
        devices = {'w%02d' % i: host('win%02d' % i, 'Windows Server 2022', sql_server=sq.clean({'instances': [OLD]})) for i in range(12)}
        facts, fw = self.run_with(devices)
        c = self.control(fw, 'pci', '6.3.3b')
        self.assertTrue(c['evidence'].startswith('12 hosts with SQL Server on a release that is no longer patched: '))
        self.assertTrue(c['evidence'].endswith('…'))
        self.assertEqual(c['evidence'].count('SQL Server 2014'), 10)


class TestTheOtherFrameworksAreForOperatingSystems(_Case):

    CONTROLS = (('hipaa', '164.308(a)(5)(ii)(B)-eol'), ('e8', 'E8-6'), ('smb1001', 'S-os'))

    def test_their_end_of_life_controls_do_not_read_the_instances(self):
        _facts, fw = self.run_with({'w1': host('win01', 'Windows Server 2022', sql_server=sq.clean({'instances': [OLD]})), 'u1': host('web02', 'Ubuntu 24.04')})
        for framework, control_id in self.CONTROLS:
            with self.subTest(framework=framework):
                c = self.control(fw, framework, control_id)
                self.assertEqual(c['status'], 'pass', c)
                self.assertNotIn('SQL', c['evidence'])


if __name__ == '__main__':
    unittest.main()
