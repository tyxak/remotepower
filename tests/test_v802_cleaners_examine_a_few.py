#!/usr/bin/env python3
"""8.0.2: the cleaners of what a host reports look at a few rows more than they keep, and no more.

The readers of the release found three cleaners that built the whole list a host sent before they cut it: the history of Windows Update (3.7 million rows took 3.9 seconds and 1.77 GB),
the services that need a restart (a report of a million names stored a count above its own ceiling) and the SQL Server instances. The request may be 50 MB, so what a host sends
beyond what is kept must cost nothing. Each cleaner reads `EXAMINED` times what it keeps, the rows it drops for being no rows included.
The planted faults are in `<scratchpad>/spec_examined.py`.
"""
import sys
import unittest
from pathlib import Path
from unittest import mock

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

import service_restarts  # noqa: E402
import sql_server  # noqa: E402
import windows_host  # noqa: E402

MILLION = 1_000_000


class _Counting:
    """A compiled pattern that counts how often it is asked."""

    def __init__(self, rx):
        self.rx, self.calls = rx, 0

    def fullmatch(self, text):
        self.calls += 1
        return self.rx.fullmatch(text)


class TestTheWindowsUpdateReport(unittest.TestCase):
    def counted(self, report):
        with mock.patch.object(windows_host, '_text', wraps=windows_host._text) as spy:
            out = windows_host.clean_wu_detail(report)
        return out, spy.call_count

    def test_a_million_rows_of_each_cost_what_the_kept_rows_cost(self):
        update = {'title': 'Security Update', 'kb': ['KB5030211'], 'categories': ['a', 'b', 'c', 'd', 'e', 'f'], 'severity': 'critical'}
        history = {'title': 'Cumulative Update', 'at': 1_700_000_000, 'result': 'succeeded', 'operation': 'install'}
        out, calls = self.counted({'updates': [update] * MILLION, 'history': [history] * MILLION})
        self.assertEqual((len(out['updates']), len(out['history'])), (windows_host.MAX_UPDATES, windows_host.MAX_HISTORY))
        self.assertLess(calls, 20_000, 'it was a call for each of two million rows')

    def test_rows_that_are_no_rows_cost_nothing_either(self):
        out, calls = self.counted({'updates': [{'title': ''}] * MILLION, 'history': [{'title': ''}] * MILLION})
        self.assertEqual(out, {'updates': [], 'history': []})
        self.assertLess(calls, 20_000)

    def test_a_row_with_a_million_categories_and_a_million_kb_numbers(self):
        row = {'title': 'x', 'kb': ['junk'] * MILLION, 'categories': ['c'] * MILLION}
        regex = _Counting(windows_host._KB_NUMBER)
        with mock.patch.object(windows_host, '_KB_NUMBER', regex), mock.patch.object(windows_host, '_text', wraps=windows_host._text) as spy:
            out = windows_host.clean_wu_detail({'updates': [row]})
        self.assertEqual(len(out['updates']), 1)
        self.assertLessEqual(regex.calls, windows_host.EXAMINED * windows_host.MAX_KB)
        self.assertLessEqual(spy.call_count, 1 + windows_host.EXAMINED * windows_host.MAX_CATEGORIES)

    def test_an_honest_report_is_read_whole_and_the_newest_history_comes_first(self):
        updates = [{'title': 'U%d' % n, 'severity': 'important'} for n in range(windows_host.MAX_UPDATES)]
        history = [{'title': 'H%d' % n, 'at': 1_700_000_000 + n, 'result': 'succeeded', 'operation': 'install'} for n in range(windows_host.MAX_HISTORY)]
        out = windows_host.clean_wu_detail({'updates': updates, 'history': history})
        self.assertEqual([u['title'] for u in out['updates']], ['U%d' % n for n in range(windows_host.MAX_UPDATES)])
        self.assertEqual(out['history'][0]['title'], 'H%d' % (windows_host.MAX_HISTORY - 1), 'newest first')
        self.assertEqual(len(out['history']), windows_host.MAX_HISTORY)

    def test_definition_updates_among_the_rows_do_not_use_up_the_look(self):
        """A few rows that are dropped (Defender definitions) before the rows that are kept are the ordinary case."""
        rows = [{'title': 'Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.1.1.1)'}] * 5 + [{'title': 'Real %d' % n} for n in range(10)]
        out = windows_host.clean_wu_detail({'updates': rows})
        self.assertEqual(len(out['updates']), 10)

    def test_the_shares_a_million_admin_shares(self):
        with mock.patch.object(windows_host, '_text', wraps=windows_host._text) as spy:
            out = windows_host.clean_shares({'items': [{'name': 'C$'}] * MILLION, 'count': 7})
        self.assertEqual((out['items'], out['count']), ([], 7))
        self.assertLessEqual(spy.call_count, windows_host.EXAMINED * windows_host.MAX_SHARES)


class TestTheRestartReport(unittest.TestCase):
    def test_a_million_names_are_not_all_looked_at_and_the_count_is_honest(self):
        regex = _Counting(service_restarts._UNIT)
        names = ['svc%07d.service' % n for n in range(MILLION)]
        with mock.patch.object(service_restarts, '_UNIT', regex):
            out = service_restarts.clean({'services': names, 'count': 5000})
        self.assertLessEqual(regex.calls, service_restarts.EXAMINED * service_restarts.MAX_SERVICES)
        self.assertEqual(len(out['services']), service_restarts.MAX_SERVICES)
        self.assertEqual(out['count'], 5000, 'what the host says it counted')
        self.assertLessEqual(out['count'], service_restarts.MAX_COUNT)

    def test_with_no_count_given_the_count_is_what_was_looked_at_and_never_over_the_ceiling(self):
        out = service_restarts.clean({'services': ['a%d.service' % n for n in range(MILLION)]})
        self.assertEqual(out['count'], service_restarts.EXAMINED * service_restarts.MAX_SERVICES)
        self.assertLessEqual(out['count'], service_restarts.MAX_COUNT)

    def test_an_ordinary_report_is_unchanged(self):
        out = service_restarts.clean({'services': ['b.service', 'a.service', 'a.service', 'junk name', 5, None], 'count': 9})
        self.assertEqual(out, {'services': ['a.service', 'b.service'], 'count': 9})
        self.assertEqual(service_restarts.clean({'services': [], 'count': 0}), {'services': [], 'count': 0})


class TestTheSqlServerReport(unittest.TestCase):
    def test_a_hundred_thousand_instances(self):
        rows = [{'name': 'INST%d' % n, 'build': '15.0.2000.5', 'edition': 'Standard'} for n in range(100_000)]
        with mock.patch.object(sql_server, 'clean_instance', wraps=sql_server.clean_instance) as spy:
            out = sql_server.clean({'instances': rows})
        self.assertLessEqual(spy.call_count, sql_server.EXAMINED * sql_server.MAX_INSTANCES)
        self.assertEqual(len(out['instances']), sql_server.MAX_INSTANCES)
        self.assertEqual([r['name'] for r in out['instances']], sorted(r['name'] for r in out['instances']), 'by name')

    def test_the_ordinary_report_is_unchanged(self):
        out = sql_server.clean({'instances': [{'name': 'MSSQLSERVER', 'build': '15.0.4153.1', 'edition': 'Standard'}, {'name': 'mssqlserver', 'build': '14.0.1.1'}, {'name': 'X'}]})
        self.assertEqual([r['name'] for r in out['instances']], ['MSSQLSERVER'], 'a name once, whatever its case, and a row with no build is no instance')


if __name__ == '__main__':
    unittest.main()
