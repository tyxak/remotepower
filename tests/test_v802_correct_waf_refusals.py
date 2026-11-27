#!/usr/bin/env python3
"""8.0.2: "Report after WAF refusals" counts the requests the WAF refused, not every request a rule matched.

The agent counts each request on which a ModSecurity rule matched in `src["waf"]`, and a request it refused also in `blk`. `threat_evidence.qualifies` read `src["waf"]` alone, so one
non-blocking warning on a harmless request (CRS rule 920350, a host header that is an address) reported the address to AbuseIPDB and SniffCat as "requests blocked by a web
application firewall", reason "blocked by the WAF 1 times", although nothing was refused. A rule that only warns and a WAF in detection mode never refuse, so they report nothing on
this route now. The refusals of an address (`blk`, whatever refused them) bound the WAF's own: they are no more than the smaller of the two numbers, which is exact for an address that
only the WAF saw and never more than what was refused at all.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-waf-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import threat_evidence as te  # noqa: E402
from test_v720_threat_evidence import ev  # noqa: E402

CRS_WARNING = {'crs:920350': 1}      # "Host header is a numeric IP address": a rule that warns, on a request that was answered


class TestOnlyARefusalCounts(unittest.TestCase):

    def test_one_warning_on_a_harmless_request_is_not_a_report(self):
        e = ev(src={'waf': 1}, blk=0, tok={'waf': CRS_WARNING})
        ok, why = te.qualifies(e, 10, waf_min=1)          # the server's own default: one refusal
        self.assertFalse(ok, why)
        self.assertNotIn('blocked by the WAF', why)

    def test_the_same_request_refused_is_one_refusal(self):
        ok, why = te.qualifies(ev(src={'waf': 1}, blk=1, tok={'waf': CRS_WARNING}), 10, waf_min=1)
        self.assertEqual((ok, why), (True, 'blocked by the WAF 1 times'))

    def test_a_detection_only_waf_never_reports_on_this_route(self):
        e = ev(src={'waf': 40}, blk=0, tok={'waf': {'crs:942100': 40}})
        self.assertFalse(te.qualifies(e, 100)[0])
        self.assertFalse(te.qualifies(e, 100, waf_min=1)[0])

    def test_the_other_routes_still_report_such_an_address(self):
        """The hostile-request route is the operator's own number, and a ban is a ban."""
        e = ev(src={'waf': 12, 'web': 12}, blk=0, tok={'waf': {'crs:942100': 12}, 'web': {'req:sqli': 12}})
        ok, why = te.qualifies(e, 10)
        self.assertEqual((ok, why), (True, '12 hostile requests'))

    def test_the_operators_number_is_a_number_of_refusals(self):
        e = ev(src={'waf': 5}, blk=2, tok={'waf': {'crs:942100': 5}})
        self.assertFalse(te.qualifies(e, 100, waf_min=3)[0])
        self.assertEqual(te.qualifies(e, 100, waf_min=2), (True, 'blocked by the WAF 2 times'))

    def test_the_refusals_are_never_more_than_the_matches(self):
        """Refusals of other sources (an access log's 403s) are not WAF refusals: the smaller number is the bound."""
        e = ev(src={'waf': 1, 'web': 9}, blk=9, tok={'waf': CRS_WARNING, 'web': {'req:probe': 9}})
        ok, why = te.qualifies(e, 100, waf_min=3)
        self.assertFalse(ok)
        self.assertEqual(why, '1 of 3 WAF refusals so far', 'one request was matched, so at most one refusal is the WAF\'s')

    def test_the_reason_for_not_reporting_names_refusals_and_not_matches(self):
        e = ev(src={'waf': 2}, blk=1, tok={'waf': {'crs:942100': 2}})
        self.assertEqual(te.qualifies(e, 10, waf_min=3), (False, '1 of 3 WAF refusals so far'))


class TestTheGuideSaysSo(unittest.TestCase):

    def test_the_guide_no_longer_says_a_waf_that_only_logs_counts(self):
        guide = (Path(__file__).resolve().parent.parent / 'docs' / 'ip-intel.md').read_text(encoding='utf-8')
        self.assertNotIn('A WAF that only logs counts too', guide)
        self.assertNotIn('whether or not the WAF refused it', guide)
        self.assertIn('a WAF in detection mode reports nothing on this route', guide)


if __name__ == '__main__':
    unittest.main()
