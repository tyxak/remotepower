#!/usr/bin/env python3
"""8.0.2: the DMARC monitor holds what a sender can put in it, and says what it could not find out.

  * source table: `_accumulate_dmarc_report` added one entry per distinct `source_ip` of every report (any string of up to 45 characters), nothing cut the table, and the rua address is public:
    20 reports of 5000 invented rows made 100,000 sources and 12 MB, and every read loaded all of it. A source is an address now, the table holds 2000, a source not seen for 90 days is
    dropped before a fetch, and one fetch reads for at most 25 seconds (the rest waits for the next poll);
  * the parse built the whole element tree and then sliced the first 5000 records out of it, so a crafted report cost memory in proportion to its unpacked XML (8 MB of tiny elements, 7.9 KB
    gzipped, took 187 MB). The cap of the unpacked size is 5 MB and the parse keeps only the record it is reading;
  * a lookup that failed (a timeout, SERVFAIL) left the record empty and the grade read that as "no DMARC record": fail, and the compliance controls said the domain was spoofable because a
    resolver was slow. The check says unknown and names the lookup, and a scan keeps the answer of the check before;
  * SPF: `include:mail-all.example.net +all` graded ok (the `-all` of a host name was read) and `v=spf1 redirect=...` graded weak. The record is read term by term;
  * the scan is bounded in time and saved as it goes; a failed fetch shows its error; the setting called "DMARC min pass %" compares the `pct=` of the record and is called that.
"""
import gzip
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-dmarc-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import dmarc_monitor as dm  # noqa: E402
import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


def report(rows, rid='r1', domain='example.com'):
    from xml.sax.saxutils import escape
    rows = [escape(r) for r in rows]
    recs = ''.join('<record><row><source_ip>%s</source_ip><count>1</count><policy_evaluated><disposition>none</disposition><dkim>pass</dkim><spf>fail</spf></policy_evaluated></row>'
                   '<identifiers><header_from>%s</header_from></identifiers></record>' % (ip, domain) for ip in rows)
    return ('<?xml version="1.0"?><feedback><report_metadata><org_name>big.example</org_name><report_id>%s</report_id><date_range><begin>1</begin><end>2</end></date_range></report_metadata>'
            '<policy_published><domain>%s</domain><p>reject</p></policy_published>%s</feedback>' % (rid, domain, recs)).encode()


class TestTheSourceTable(RequestCase):

    def fold(self, rep, reports=None, sources=None):
        reports, sources = reports if reports is not None else [], sources if sources is not None else {}
        parsed = dm.parse_aggregate_report(rep)
        self.api._accumulate_dmarc_report(parsed, reports, sources, set())
        return sources

    def test_only_an_address_is_a_source(self):
        sources = self.fold(report(['192.0.2.7', 'not an ip', '', '2001:db8::1', '<script>', '300.1.1.1', '2001:DB8:0:0:0:0:0:2']))
        self.assertEqual(sorted(sources), ['192.0.2.7', '2001:db8::1', '2001:db8::2'])

    def test_an_address_is_kept_in_its_canonical_form(self):
        sources = self.fold(report(['2001:DB8:0:0:0:0:0:2', '2001:db8::2']))
        self.assertEqual(list(sources), ['2001:db8::2'])
        self.assertEqual(sources['2001:db8::2']['pass'], 2)

    def test_the_table_has_a_size_and_an_old_source_keeps_its_place(self):
        sources = {'10.%d.%d.%d' % (i // 65536, (i // 256) % 256, i % 256): {'pass': 1, 'fail': 0, 'domains': [], 'last_seen': 5} for i in range(2000)}
        before = dict(sources)
        self.fold(report(['198.51.100.%d' % i for i in range(1, 50)]), sources=sources)
        self.assertEqual(len(sources), 2000, 'a full table takes no new source')
        self.assertEqual(sources, before)
        self.fold(report(['10.0.0.1']), sources=sources)
        self.assertEqual(sources['10.0.0.1']['pass'], 2, 'a source that is in the table is still counted')

    def test_the_number_of_sources_one_report_can_add_is_the_table_size(self):
        rows = ['%d.%d.%d.%d' % (10, i // 65536, (i // 256) % 256, i % 256) for i in range(3000)]
        sources = self.fold(report(rows))
        self.assertEqual(len(sources), 2000)

    def test_a_fetch_drops_what_was_not_seen_for_ninety_days_and_what_is_not_an_address(self):
        now = int(time.time())
        old = {'192.0.2.1': {'pass': 1, 'fail': 0, 'domains': [], 'last_seen': now - 91 * 86400},
               '192.0.2.2': {'pass': 1, 'fail': 0, 'domains': [], 'last_seen': now - 3600},
               'junk': {'pass': 1, 'fail': 0, 'domains': [], 'last_seen': now}}
        self.api.save(self.api.DMARC_REPORTS_FILE, {'reports': [], 'sources': old})
        self.api.save(self.api.CONFIG_FILE, {'dmarc_imap': {'enabled': True, 'host': '192.0.2.99'}})
        self.api._LOAD_CACHE.clear()

        class _Down:
            def __init__(self, *a, **k):
                raise OSError('no route')
        import imaplib
        real = imaplib.IMAP4_SSL
        imaplib.IMAP4_SSL = _Down
        self.addCleanup(setattr, imaplib, 'IMAP4_SSL', real)
        r = self.api._fetch_dmarc_reports()
        self.assertFalse(r['ok'])
        self.api._LOAD_CACHE.clear()
        state = self.api.load(self.api.DMARC_REPORTS_FILE)
        self.assertEqual(sorted(state['sources']), ['192.0.2.2'])
        self.assertIn('no route', r['error'], 'the error is at the top of the answer, where the page looks for it')
        self.assertEqual(r['error'], r['mailbox']['error'])


class TestTheParseKeepsLittleMemory(unittest.TestCase):

    def test_the_cap_of_the_unpacked_size_is_five_megabytes(self):
        self.assertEqual(dm.MAX_REPORT_XML_BYTES, 5 * 1024 * 1024)
        big = b'<?xml version="1.0"?><feedback>' + b'<x/>' * (3 * 1024 * 1024)
        self.assertEqual(len(dm.extract_report_xml(gzip.compress(big), 'r.xml.gz')), dm.MAX_REPORT_XML_BYTES)

    def test_a_report_of_many_tiny_elements_costs_little_memory(self):
        """A valid report of 1.2 million `<x/>` under the 5 MB cap: the tree used to hold every one of them (97 MB traced; 1.6 MB now). Measured with tracemalloc in a child
        interpreter: the peak RSS of this process holds every earlier test's copy of the application, and a child inherits that mark, so a peak measured by size would not move."""
        code = r"""
import sys, tracemalloc
sys.path.insert(0, %r)
import dmarc_monitor as dm
xml = b'<?xml version="1.0"?><feedback>' + b'<x/>' * 1200000 + b'</feedback>'
assert len(xml) < dm.MAX_REPORT_XML_BYTES
tracemalloc.start()
rep = dm.parse_aggregate_report(xml)
cur, peak = tracemalloc.get_traced_memory()
print(round(peak / 1e6, 1), rep is not None and rep['records'] == [])
""" % str(ROOT / 'server' / 'cgi-bin')
        import subprocess
        r = subprocess.run([sys.executable, '-I', '-B', '-c', code], capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stderr)
        peak, ok = r.stdout.split()
        self.assertEqual(ok, 'True')
        self.assertLess(float(peak), 20, 'the parse held %s MB' % peak)

    def test_the_parse_stops_at_the_5000th_record_and_keeps_the_metadata(self):
        rows = ['192.0.2.%d' % (i % 250 + 1) for i in range(6000)]
        rep = dm.parse_aggregate_report(report(rows))
        self.assertEqual(len(rep['records']), 5000)
        self.assertEqual(rep['summary']['sources'], 5000)
        self.assertEqual((rep['meta']['org_name'], rep['meta']['report_id'], rep['meta']['domain'], rep['meta']['policy']), ('big.example', 'r1', 'example.com', 'reject'))
        self.assertEqual((rep['meta']['date_begin'], rep['meta']['date_end']), (1, 2))

    def test_the_result_for_a_normal_report_is_what_it_was(self):
        rep = dm.parse_aggregate_report(report(['192.0.2.1', '192.0.2.2']))
        self.assertEqual(rep['summary'], {'total': 2, 'pass': 2, 'fail': 0, 'sources': 2})
        self.assertEqual(rep['records'][0], {'source_ip': '192.0.2.1', 'count': 1, 'disposition': 'none', 'dkim': 'pass', 'spf': 'fail', 'header_from': 'example.com', 'pass': True})

    def test_a_doctype_or_the_wrong_root_is_still_refused(self):
        self.assertIsNone(dm.parse_aggregate_report(b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><feedback/>'))
        self.assertIsNone(dm.parse_aggregate_report(b'<?xml version="1.0"?><other><record/></other>'))
        self.assertIsNone(dm.parse_aggregate_report(b'<?xml version="1.0"?><feedback><record>'))


class TestALookupThatFailedIsNotAMissingRecord(RequestCase):

    def check(self, answers):
        """check_domain with the DNS answers given: a list for a name, or an exception to raise."""
        real = dm._txt_records

        def fake(name):
            a = answers.get(name, [])
            if isinstance(a, Exception):
                raise a
            return a
        dm._txt_records = fake
        self.addCleanup(setattr, dm, '_txt_records', real)
        return dm.check_domain('example.com')

    def test_two_lookups_that_time_out_are_unknown_and_say_why(self):
        out = self.check({'_dmarc.example.com': TimeoutError('The DNS operation timed out'), 'example.com': TimeoutError('The DNS operation timed out')})
        self.assertEqual(out['status'], 'unknown')
        self.assertEqual(sorted(out['errors']), ['dmarc', 'spf'])
        self.assertTrue(all('lookup failed' in r for r in out['reasons']), out['reasons'])
        self.assertNotIn('no DMARC record', ' '.join(out['reasons']))

    def test_a_record_that_really_is_missing_is_still_a_fail(self):
        out = self.check({})
        self.assertEqual(out['status'], 'fail')
        self.assertIn('no DMARC record', out['reasons'])

    def test_one_lookup_failing_is_unknown_even_when_the_other_answered(self):
        out = self.check({'_dmarc.example.com': ['v=DMARC1; p=reject; rua=mailto:a@example.com'], 'example.com': TimeoutError('slow')})
        self.assertEqual(out['status'], 'unknown')
        self.assertEqual(out['dmarc']['policy'], 'reject')

    def scan(self, answers, stored):
        self.api.save(self.api.DMARC_TARGETS_FILE, {'dmarc_t1': {'domain': 'example.com', 'dkim_selector': '', 'label': ''}})
        self.api.save(self.api.DMARC_RESULTS_FILE, stored)
        self.api._LOAD_CACHE.clear()
        real = dm._txt_records

        def fake(name):
            a = answers.get(name, [])
            if isinstance(a, Exception):
                raise a
            return a
        dm._txt_records = fake
        self.addCleanup(setattr, dm, '_txt_records', real)
        status, body = self.request('/api/dmarc/scan', 'POST', body={})
        self.api._LOAD_CACHE.clear()
        return status, body, self.api.load(self.api.DMARC_RESULTS_FILE).get('dmarc_t1')

    def test_a_scan_that_cannot_look_the_records_up_keeps_the_answer_of_the_check_before(self):
        good = {'domain': 'example.com', 'status': 'ok', 'reasons': [], 'dmarc': {'policy': 'reject'}, 'spf': {'all': '-'}, 'dkim': {}, 'errors': {}, 'checked_at': 5}
        status, body, kept = self.scan({'_dmarc.example.com': TimeoutError('slow'), 'example.com': TimeoutError('slow')}, {'dmarc_t1': good})
        self.assertEqual(status, 200, body)
        self.assertEqual(kept['status'], 'ok', 'a slow resolver does not turn a good domain into a spoofable one')
        self.assertEqual(kept['dmarc'], {'policy': 'reject'})
        self.assertEqual(sorted(kept['lookup_errors']), ['dmarc', 'spf'])
        self.assertTrue(any('lookup failed' in r for r in kept['reasons']))

    def test_a_scan_with_nothing_to_keep_stores_the_unknown(self):
        status, body, stored = self.scan({'_dmarc.example.com': TimeoutError('slow'), 'example.com': TimeoutError('slow')}, {})
        self.assertEqual(stored['status'], 'unknown')

    def test_a_scan_that_works_replaces_the_answer(self):
        stored = {'dmarc_t1': {'domain': 'example.com', 'status': 'fail', 'reasons': ['x'], 'checked_at': 5}}
        status, body, new = self.scan({'_dmarc.example.com': ['v=DMARC1; p=reject; rua=mailto:a@example.com'], 'example.com': ['v=spf1 -all']}, stored)
        self.assertEqual(new['status'], 'ok')


class TestSpfIsReadTermByTerm(unittest.TestCase):

    def test_a_host_name_with_all_in_it_is_not_an_all_term(self):
        spf = dm.parse_spf(['v=spf1 include:mail-all.example.net +all'])
        self.assertEqual(spf['all'], '+')
        status, reasons = dm.grade({'policy': 'reject', 'pct': 100, 'rua': 'mailto:a@b.c'}, spf, {}, False)
        self.assertNotEqual(status, 'ok', 'a +all lets anyone send')
        self.assertTrue(any("'+'" in r for r in reasons), reasons)

    def test_a_record_that_only_redirects_is_not_graded_for_all(self):
        spf = dm.parse_spf(['v=spf1 redirect=_spf.example.net'])
        self.assertEqual(spf, {'record': 'v=spf1 redirect=_spf.example.net', 'all': '', 'redirect': '_spf.example.net'})
        status, reasons = dm.grade({'policy': 'reject', 'pct': 100, 'rua': 'mailto:a@b.c'}, spf, {}, False)
        self.assertEqual((status, reasons), ('ok', []))

    def test_the_qualifiers(self):
        for record, want in (('v=spf1 -all', '-'), ('v=spf1 ~all', '~'), ('v=spf1 ?all', '?'), ('v=spf1 all', '+'), ('v=spf1 mx a -all', '-'), ('v=SPF1 MX ~ALL', '~'), ('v=spf1 mx', '')):
            with self.subTest(record=record):
                self.assertEqual(dm.parse_spf([record])['all'], want)

    def test_all_wins_over_a_redirect_and_the_first_all_term_counts(self):
        self.assertEqual(dm.parse_spf(['v=spf1 redirect=x.example -all'])['all'], '-')
        self.assertNotIn('redirect', dm.parse_spf(['v=spf1 redirect=x.example -all']))
        self.assertEqual(dm.parse_spf(['v=spf1 ~all -all'])['all'], '~')

    def test_no_record_is_still_nothing(self):
        self.assertEqual(dm.parse_spf(['something else']), {})


class TestTheScanIsBounded(RequestCase):

    def test_the_scan_stops_when_its_time_is_up_and_saves_what_it_did(self):
        targets = {'dmarc_t%d' % i: {'domain': 'd%d.example.com' % i, 'dkim_selector': '', 'label': ''} for i in range(6)}
        self.api.save(self.api.DMARC_TARGETS_FILE, targets)
        self.api.save(self.api.DMARC_RESULTS_FILE, {})
        self.api._LOAD_CACHE.clear()
        import dmarc_handlers
        calls = []
        real_check, real_budget = dm.check_domain, dmarc_handlers.DMARC_FETCH_BUDGET_S

        def slow(domain, selector='', pct_min=100):
            calls.append(domain)
            time.sleep(0.12)
            return real_check.__wrapped__(domain, selector, pct_min) if hasattr(real_check, '__wrapped__') else {'domain': domain, 'status': 'ok', 'reasons': [], 'errors': {}, 'checked_at': 1}
        dm.check_domain = slow
        self.addCleanup(setattr, dm, 'check_domain', real_check)
        # the handler module this api instance bound is a private copy: its constant is the one that counts
        mod = self.api.dmarc_handlers_mod
        saved_budget = mod.DMARC_FETCH_BUDGET_S
        mod.DMARC_FETCH_BUDGET_S = 0.3
        self.addCleanup(setattr, mod, 'DMARC_FETCH_BUDGET_S', saved_budget)
        status, body = self.request('/api/dmarc/scan', 'POST', body={})
        self.assertEqual(status, 200, body)
        self.assertLess(body['scanned'], 6)
        self.assertEqual(body['scanned'] + body['remaining'], 6)
        self.assertGreaterEqual(body['scanned'], 1)
        self.api._LOAD_CACHE.clear()
        self.assertEqual(len(self.api.load(self.api.DMARC_RESULTS_FILE)), body['scanned'], 'each result was saved')


class TestTheTexts(unittest.TestCase):

    def test_the_setting_is_called_what_it_reads(self):
        html = (ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
        self.assertIn('<label for="ap-dmarc-pct-min" class="form-label">DMARC min pct</label>', html)
        self.assertNotIn('DMARC min pass', html)
        self.assertNotIn('DMARC min pass', (ROOT / 'docs' / 'alert-parameters.md').read_text(encoding='utf-8'))
        src = (ROOT / 'server' / 'cgi-bin' / 'dmarc_monitor.py').read_text(encoding='utf-8')
        self.assertIn("dmarc.get('pct', 100) < pct_min", src, 'the setting is compared with the pct= tag of the record')

    def test_a_failed_fetch_shows_the_error_and_reloads(self):
        js = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app-dmarc.js').read_text(encoding='utf-8')
        i = js.index('async function dmarcFetch()')
        fn = js[i:js.index('\n}\n', i)]
        self.assertIn('r.mailbox.error', fn)
        self.assertIn('loadDmarcReports()', fn[fn.index('else {'):])


if __name__ == '__main__':
    unittest.main()
