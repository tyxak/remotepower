#!/usr/bin/env python3
"""The posture report carries the figures the summary asked for and the three findings the digest and the advisory already had (8.0.2, data binding).

`_report_summary_context` has asked the report for `patches.security_pending` and `cve.kev_count` since 7.5.0, and `_build_fleet_report` never built either: the covering
paragraph of a report was written without the two numbers an auditor reads first. The report also had no row for an operating system past its end of life (the verdict the digest,
the compliance report and the risk score read), a SQL Server on a release Microsoft no longer patches, or the browser extensions that deserve a look.

The report is built by the real `_build_fleet_report` over hosts stored through the storage layer (JSON and SQLite), and each writer is the real one: the rows (which are the CSV, the
workbook and the PDF), the CSV bytes, the workbook, the PDF, the email text and the summary projection. A host that is not monitored, a finding that was accepted as a risk and a host
that never sent the list are the controls: none of them belongs in a count.
"""
import io
import os
import re
import sys
import tempfile
import time
import unittest
import zipfile
import zlib
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-report-bind-'))
_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_HERE.parent / 'server' / 'cgi-bin'))

import browser_extensions as be  # noqa: E402
import sql_server as sq  # noqa: E402
from request_harness import RequestCase  # noqa: E402

NOW = 0     # taken in setUpModule, when the tests start: a clock read at import is up to an hour old when discover gets to this module
RISKY = {'browser': 'chrome', 'user': 'alice', 'profile': 'Default', 'id': 'a' * 32, 'name': 'Proxy tool', 'permissions': ['proxy', 'cookies'], 'hosts': ['<all_urls>']}
PLAIN = {'browser': 'firefox', 'user': 'bob', 'profile': 'x', 'id': 'plain@example.org', 'name': 'Dark mode', 'permissions': ['storage'], 'hosts': []}
OLD_SQL = {'name': 'MSSQLSERVER', 'edition': 'Standard', 'build': '12.0.2000.8'}
NEW_SQL = {'name': 'SQL2022', 'edition': 'Developer', 'build': '16.0.4125.3'}


def host(name, os_text, packages=None, monitored=True, **si):
    if packages is not None:
        si['packages'] = packages
    return {'name': name, 'os': os_text, 'monitored': monitored, 'last_seen': NOW, 'sysinfo': si}


DEVICES = {
    'web01': host('web01', 'Ubuntu 24.10', {'manager': 'apt', 'upgradable': 5, 'security_updates': 3}),
    'web02': host('web02', 'Ubuntu 24.04.1 LTS', {'manager': 'apt', 'upgradable': 2, 'security_updates': 0}),
    'win01': host('win01', 'Windows Server 2022', {'manager': 'windows-update', 'upgradable': 4, 'security_updates': 2},
                  sql_server=sq.clean({'instances': [OLD_SQL, NEW_SQL]}), browser_extensions=be.clean({'items': [RISKY, PLAIN]})),
    'win02': host('win02', 'Windows Server 2022', None, sql_server=sq.clean({'instances': [NEW_SQL]}), browser_extensions=be.clean({'items': [PLAIN]})),
    'silent': host('silent', 'Debian GNU/Linux 11 (bullseye)', {'manager': 'apt', 'upgradable': 1, 'security_updates': 1}, monitored=False,
                   sql_server=sq.clean({'instances': [OLD_SQL]}), browser_extensions=be.clean({'items': [RISKY]})),
    'gentoo': host('gentoo', 'Gentoo Linux 2.17'),
}


def setUpModule():
    global NOW
    NOW = int(time.time())
    for h in DEVICES.values():
        h['last_seen'] = NOW


FINDINGS = {
    'web01': {'findings': [{'vuln_id': 'CVE-2024-3094', 'severity': 'critical', 'package': 'xz-utils'},
                           {'vuln_id': 'CVE-2024-0001', 'severity': 'high', 'package': 'openssl'},
                           {'vuln_id': 'CVE-2024-7777', 'severity': 'high', 'package': 'bash'}]},
    'web02': {'findings': [{'vuln_id': 'CVE-2024-3094', 'severity': 'critical', 'package': 'xz-utils'}]},
}


def pdf_text(data):
    """The text of every page of a PDF the writer made: its streams are Flate, the strings literal."""
    out = b''
    for m in re.finditer(rb'stream\n(.*?)\nendstream', data, re.S):
        try:
            out += zlib.decompress(m.group(1))
        except zlib.error:
            pass
    return out.decode('cp1252', 'replace')


class _Report(RequestCase):

    def setUp(self):
        super().setUp()
        self.put(DEVICES)
        self.api.save(self.api.CVE_FINDINGS_FILE, FINDINGS)
        # CVE-2024-3094 and CVE-2024-0001 are on CISA's list; the one on web02 was accepted as a risk for that host
        self.api.save(self.api.KEV_EPSS_FILE, {'kev': ['CVE-2024-3094', 'CVE-2024-0001'], 'epss': {}})
        self.api.save(self.api.CVE_IGNORE_FILE, {'CVE-2024-3094': {'scope': 'web02', 'reason': 'not reachable', 'actor': 'admin'}})
        self.api._LOAD_CACHE.clear()
        self.report = self.api._build_fleet_report()

    def rows(self):
        return self.api._fleet_report_rows(self.report)

    def figure(self, section, metric):
        got = [r[2] for r in self.rows() if r[:2] == [section, metric]]
        self.assertEqual(len(got), 1, (section, metric, got))
        return got[0]


class TestTheFigures(_Report):

    def test_security_updates_are_counted_for_the_hosts_that_have_them(self):
        p = self.report['patches']
        self.assertEqual((p['security_devices'], p['security_pending']), (3, 6), 'web01 3, win01 2 and the host that is not monitored 1: the patch figures count every host the caller sees')
        self.assertEqual((p['devices_with_patches'], p['total_pending']), (4, 12), 'control: the existing figures are as they were (web01 5, web02 2, win01 4 and the host that is not monitored 1)')

    def test_known_exploited_findings_are_counted_and_an_accepted_one_is_not(self):
        c = self.report['cve']
        self.assertEqual((c['kev_count'], c['kev_hosts']), (2, 1), 'web01 has two findings CISA lists; the one of web02 was accepted')
        self.assertEqual((c['critical'], c['high'], c['devices_affected']), (1, 2, 1), 'control: the severity counts leave the accepted one out as they did')

    def test_without_the_feed_nothing_is_known_exploited(self):
        self.api.save(self.api.KEV_EPSS_FILE, {})
        self.api._LOAD_CACHE.clear()
        c = self.api._build_fleet_report()['cve']
        self.assertEqual((c['kev_count'], c['kev_hosts']), (0, 0))

    def test_the_three_posture_findings_count_monitored_hosts_with_their_own_denominators(self):
        pos = self.report['posture']
        self.assertEqual((pos['os_eol_count'], pos['os_eol_reporting']), (1, 2), 'web01 is over; web02 is supported; the Windows hosts name no release and Gentoo is not in the table')
        self.assertEqual(pos['os_eol'], ['web01'])
        self.assertEqual((pos['sql_eol_count'], pos['sql_reporting']), (1, 2), 'win01 runs SQL Server 2014; win02 only 2022; the host that is not monitored is outside both')
        self.assertEqual(pos['sql_eol'], ['win01'])
        self.assertEqual((pos['ext_risky_count'], pos['ext_reporting']), (1, 2))
        self.assertEqual(pos['ext_risky'], ['win01'])

    def test_a_host_that_is_not_monitored_is_in_no_posture_count(self):
        for key in ('os_eol', 'sql_eol', 'ext_risky'):
            self.assertNotIn('silent', self.report['posture'][key])

    def test_a_site_report_is_the_same_builder(self):
        self.api.save(self.api.SITES_FILE, {'s1': {'name': 'Site one'}})
        self.put({k: dict(d, site='s1' if k in ('web01', 'win01') else '') for k, d in DEVICES.items()})
        rep = self.api._build_fleet_report(site_id='s1')
        self.assertEqual((rep['patches']['security_pending'], rep['posture']['os_eol_count'], rep['posture']['sql_eol_count'], rep['cve']['kev_count']), (5, 1, 1, 2))


class TestEveryWriterHasThem(_Report):

    LABELS = ('Hosts with security updates', 'Security updates pending', 'Known exploited (CISA KEV)', 'Hosts with a known exploited CVE',
              'Operating system past its end of life', 'SQL Server on a release that is no longer patched', 'Browser extensions that deserve a look')

    def test_the_rows_hold_them(self):
        self.assertEqual(self.figure('Patches', 'Security updates pending'), 6)
        self.assertEqual(self.figure('Patches', 'Hosts with security updates'), 3)
        self.assertEqual(self.figure('CVE', 'Known exploited (CISA KEV)'), 2)
        self.assertEqual(self.figure('CVE', 'Hosts with a known exploited CVE'), 1)
        self.assertEqual(self.figure('Posture', 'Operating system past its end of life'), 1)
        self.assertEqual(self.figure('Posture', 'Operating system past its end of life (hosts reporting)'), 2)
        self.assertEqual(self.figure('Posture', 'SQL Server on a release that is no longer patched'), 1)
        self.assertEqual(self.figure('Posture', 'Browser extensions that deserve a look'), 1)

    def test_the_csv_the_workbook_and_the_pdf_are_written_from_them(self):
        data, ctype, _ext = self.api._fleet_report_file(self.report, 'csv', title='t')
        text = data.decode('utf-8')
        self.assertEqual(ctype.split(';')[0], 'text/csv')
        for label in self.LABELS:
            self.assertIn(label, text, 'csv')
        data, _t, _e = self.api._fleet_report_file(self.report, 'xlsx', title='t')
        sheet = zipfile.ZipFile(io.BytesIO(data)).read('xl/worksheets/sheet1.xml').decode('utf-8')
        for label in self.LABELS:
            self.assertIn(label, sheet, 'xlsx')
        data, _t, _e = self.api._fleet_report_file(self.report, 'pdf', title='t')
        pdf = pdf_text(data).replace('\\(', '(').replace('\\)', ')')      # the writer escapes a parenthesis of a string
        for label in ('Security updates pending', 'Known exploited (CISA KEV)', 'Operating system past its end of life', 'Browser extensions that deserve a look'):
            self.assertIn(label, pdf, 'pdf')

    def test_the_email_text_holds_them(self):
        _subject, body = self.api._render_report_email(self.report)[:2]
        self.assertIn('Security updates   : 6 updates on 3 hosts', body)
        self.assertIn('Known exploited    : 2 CVE findings listed by CISA on 1 host', body)
        for label, n, den in (('OS past end of life', 1, 2), ('SQL Server unpatched', 1, 2), ('Risky extensions', 1, 2)):
            self.assertRegex(body, r'  %s\s*: %d of %d reporting' % (re.escape(label), n, den))

    def test_the_summary_model_is_given_the_two_numbers_it_asked_for_and_the_counts_of_the_findings_only(self):
        ctx = self.api._report_summary_context(self.report)
        self.assertEqual(ctx['patches']['security_pending'], 6)
        self.assertEqual(ctx['cve']['kev_count'], 2)
        self.assertEqual((ctx['posture']['os_eol_count'], ctx['posture']['sql_eol_count'], ctx['posture']['ext_risky_count']), (1, 1, 1))
        for name in ('web01', 'win01', 'MSSQLSERVER', 'Proxy tool'):
            self.assertNotIn(name, repr(ctx), 'a host name stays out of what the summary model reads')

    def test_a_custom_report_with_the_posture_section_carries_them_and_one_without_does_not(self):
        with_posture = self.api._filter_report_sections(self.report, ['posture'])
        self.assertEqual(with_posture['posture']['os_eol_count'], 1)
        without = self.api._filter_report_sections(self.report, ['devices', 'cve'])
        self.assertNotIn('posture', without)
        self.assertEqual(without['cve']['kev_count'], 2)


class TestThePrintPage(unittest.TestCase):
    """report.html draws the document in the browser from the same JSON: its script names the figures."""

    def test_the_script_draws_the_security_figure_the_known_exploited_figure_and_the_three_rows(self):
        js = (_HERE.parent / 'server' / 'html' / 'static' / 'js' / 'report.js').read_text(encoding='utf-8')
        self.assertIn("p.security_pending ? ' · ' + p.security_pending + ' security'", js)
        self.assertIn("c.kev_count ? ' · ' + c.kev_count + ' known exploited'", js)
        for needle in ("'Operating system past its end of life', pos.os_eol, pos.os_eol_count, pos.os_eol_reporting",
                       "'SQL Server on a release that is no longer patched', pos.sql_eol, pos.sql_eol_count, pos.sql_reporting",
                       "'Browser extensions that deserve a look', pos.ext_risky, pos.ext_risky_count, pos.ext_reporting"):
            self.assertIn(needle, js)


if __name__ == '__main__':
    unittest.main()
