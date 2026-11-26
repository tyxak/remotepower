#!/usr/bin/env python3
"""8.0.2 (G20): the CVEs of the Windows applications a host reports, matched against the NVD -- the pure half (`winapp_cve`).

The records here are synthetic: they have the shape of the NVD's CVE API 2.0 (`configurations` > `nodes` > `cpeMatch`, `vulnStatus`, `metrics`), the ids are CVE-2099-nnnn and the
vendor and product of most are made up, so that no record can be taken for a real finding. Real records were used once, to read the shapes this module has to meet: the
platform node of an AND configuration, `target_sw`, `sw_edition`, `update`, ranges with one bound of each end, versions that carry a letter.

What this holds, each with a control that fails when the code is changed:

* a version is a dotted number or nothing: "Beta 3", "2.43.0.windows.1", a superscript digit and an empty field are no version, and an application without one is not checked;
* a record applies by the vendor, the product and the version range of a `vulnerable` entry, never by a name, and never when the record holds no version, a bound that cannot be read,
  a platform that is not Windows or a condition the module does not read: those are left out and counted, and a record that is Rejected is never a finding;
* what the cache keeps of a record (`reduce_cve`) gives the same answer as the whole record for every version;
* a host says how many of its applications were checked and why the others were not, and an answer of the NVD with no record in it is never read as "checked and clean";
* every name of the catalog matches its application in full and nothing else, and every vendor and product is written as the CPE dictionary writes it.
"""
import copy
import json
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-winappcve-'))
_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

import winapp_cve as W  # noqa: E402

V, P = 'examplevendor', 'exampleapp'          # a product that does not exist: a record of it is a record of nobody's application


def cpe(version='*', vendor=V, product=P, part='a', update='*', edition='*', language='*', sw_edition='*', target_sw='*', target_hw='*', other='*'):
    return f'cpe:2.3:{part}:{vendor}:{product}:{version}:{update}:{edition}:{language}:{sw_edition}:{target_sw}:{target_hw}:{other}'


def entry(criteria=None, vulnerable=True, **bounds):
    out = {'vulnerable': vulnerable, 'criteria': criteria if criteria is not None else cpe(), 'matchCriteriaId': '00000000-0000-0000-0000-000000000000'}
    out.update(bounds)
    return out


def node(*entries, operator='OR', negate=False):
    return {'operator': operator, 'negate': negate, 'cpeMatch': list(entries)}


def config(*nodes, operator=None):
    out = {'nodes': list(nodes)}
    if operator:
        out['operator'] = operator
    return out


WINDOWS = node(entry(cpe(vendor='microsoft', product='windows', part='o', version='-'), vulnerable=False))
LINUX = node(entry(cpe(vendor='linux', product='linux_kernel', part='o', version='-'), vulnerable=False))
WIN10 = node(entry(cpe(vendor='microsoft', product='windows_10', part='o', version='-'), vulnerable=False))


def cve(ident, *configs, status='Analyzed', metrics=None, descriptions=None):
    """A record shaped as the NVD API 2.0 sends one (synthetic)."""
    return {
        'id': ident,
        'sourceIdentifier': 'cve@example.invalid',
        'published': '2099-01-01T00:00:00.000',
        'lastModified': '2099-01-02T00:00:00.000',
        'vulnStatus': status,
        'descriptions': descriptions or [{'lang': 'en', 'value': 'A synthetic record for a test.'}],
        'metrics': metrics if metrics is not None else {},
        'configurations': list(configs),
    }


def v3(severity, key='cvssMetricV31', kind='Primary', score=7.5):
    return {key: [{'source': 'nvd@nist.gov', 'type': kind, 'cvssData': {'version': '3.1', 'baseScore': score, 'baseSeverity': severity}}]}


def simple(**bounds):
    """A record with one entry of the product and the given range, on its own."""
    return cve('CVE-2099-0001', config(node(entry(**bounds))))


def match(record, installed, vendor=V, product=P):
    return W.match_cve(record, vendor, product, installed)


class TestAVersionIsADottedNumberOrNothing(unittest.TestCase):
    def test_what_is_a_version(self):
        for text in ('1', '1.2', '10.0.19045.3693', '0.80.0.0', '2.43.0', '124.0.6367.78', '23.01', '1.2.3.4.5.6'):
            with self.subTest(text=text):
                self.assertEqual(W.dotted(text), text)

    def test_what_is_not(self):
        for text in ('', '0', '0.0', '0.0.0.0', 'v1.2', '1.2.3.4.5.6.7', '1.2b', '2.43.0.windows.1', 'Beta 3', 'N/A', '1,2', '1..2', '.1', '1.', ' 1.2', '1.2 ', '1.2\n',
                     '\u00b2', '1.\u00b2', '\u0661\u0662', '1234567890', '1.2-rc1', '1.2_beta', None, 5, 1.5, ['1'], {'v': '1'}, True):
            with self.subTest(text=text):
                self.assertEqual(W.dotted(text), '')

    def test_a_number_of_any_length_is_never_converted(self):
        self.assertEqual(W.dotted('9' * 400), '')
        self.assertEqual(W.dotted('.'.join(['9' * 9] * 6)), '.'.join(['9' * 9] * 6))

    def test_the_order_is_the_one_the_software_views_use(self):
        c = W._cmp
        self.assertEqual(c('0.80.0.0', '0.80'), 0)
        self.assertEqual(c('1.2', '1.2.0'), 0)
        self.assertLess(c('10.0.9', '10.0.19045'), 0)
        self.assertLess(c('2.43.0', '2.100'), 0)
        self.assertLess(c('2.9', '2.43.0'), 0)
        self.assertGreater(c('2.100', '2.43.0'), 0)
        self.assertEqual(c('3.0.20', '3.0.20'), 0)

    def test_the_version_of_a_row_is_cut_out_by_the_pattern_of_its_entry(self):
        plain = W._app('X', 'X', None, V, P)
        self.assertEqual(W.installed_version('23.01', plain), '23.01')
        self.assertEqual(W.installed_version('  23.01 ', plain), '23.01')                   # white space is not part of a version
        for bad in ('23.01 (64-bit)', 'ad 8.0.8', '', None, 23.01, '0.0.0', 'x'):
            with self.subTest(bad=bad):
                self.assertEqual(W.installed_version(bad, plain), '')
        with_build = W._app('X', 'X', None, V, P, r'([0-9]+(?:\.[0-9]+){1,3})(?: \([0-9]+\))?')
        self.assertEqual(W.installed_version('5.17.11 (31580)', with_build), '5.17.11')
        self.assertEqual(W.installed_version('5.17.11', with_build), '5.17.11')
        self.assertEqual(W.installed_version('5.17.11 (x)', with_build), '')


class TestCpeNames(unittest.TestCase):
    def test_a_name_is_read_in_eleven_fields_in_lower_case(self):
        got = W.parse_cpe('cpe:2.3:a:7-Zip:7-Zip:23.01:*:*:*:*:windows:x64:*')
        self.assertEqual(tuple(got), ('a', '7-zip', '7-zip', '23.01', '*', '*', '*', '*', 'windows', 'x64', '*'))
        self.assertEqual(got.target_sw, 'windows')
        self.assertEqual(got.target_hw, 'x64')

    def test_the_backslashes_that_quote_a_mark_are_taken_out(self):
        got = W.parse_cpe(r'cpe:2.3:a:notepad-plus-plus:notepad\+\+:8.6.4:*:*:*:*:*:*:*')
        self.assertEqual((got.vendor, got.product, got.version), ('notepad-plus-plus', 'notepad++', '8.6.4'))
        colon = W.parse_cpe(r'cpe:2.3:a:v:a\:b:1:*:*:*:*:*:*:*')
        self.assertEqual(colon.product, 'a:b')                                                     # an escaped colon is not a separator

    def test_what_is_not_a_cpe(self):
        for text in ('', 'cpe:2.3:a:v:p', 'cpe:2.2:a:v:p:1:*:*:*:*:*:*:*', 'cpe:/a:v:p:1', 'cpe:2.3:a:v:p:1:*:*:*:*:*:*:*:*', 'x' * 600, None, 5, ['cpe'], {}):
            with self.subTest(text=str(text)[:30]):
                self.assertIsNone(W.parse_cpe(text))

    def test_a_vendor_and_a_product_are_written_as_the_dictionary_writes_them(self):
        self.assertEqual(W.cpe_component('notepad++'), 'notepad\\+\\+')
        self.assertEqual(W.cpe_component('7-zip'), '7-zip')
        self.assertEqual(W.cpe_component('node.js'), 'node.js')
        self.assertEqual(W.cpe_component('a:b c'), 'a\\:b\\ c')
        for e in W.APP_CPES:
            with self.subTest(entry=e.key):
                got = W.parse_cpe(W.match_string(e) + ':*:*:*:*:*:*:*:*')
                self.assertEqual((got.vendor, got.product), (e.vendor, e.product), 'the string the NVD is asked with names the vendor and product of the entry')

    def test_the_question_to_the_nvd_names_the_product_and_nothing_else(self):
        e = next(x for x in W.APP_CPES if x.product == 'notepad++')
        self.assertEqual(W.match_string(e), 'cpe:2.3:a:notepad-plus-plus:notepad\\+\\+')


class TestARecordApplies(unittest.TestCase):
    """Each case is a record of a product that does not exist, one entry, and a version that the entry's range holds or does not."""

    def test_a_range_holds_the_version_between_its_bounds(self):
        cases = [
            # (bounds, installed, applies)
            ({'versionEndExcluding': '2.0'}, '1.9', True),
            ({'versionEndExcluding': '2.0'}, '2.0', False),
            ({'versionEndExcluding': '2.0'}, '2.0.1', False),
            ({'versionEndIncluding': '2.0'}, '2.0', True),
            ({'versionEndIncluding': '2.0'}, '2.0.0.0', True),
            ({'versionEndIncluding': '2.0'}, '2.0.1', False),
            ({'versionStartIncluding': '1.0', 'versionEndExcluding': '2.0'}, '1.0', True),
            ({'versionStartIncluding': '1.0', 'versionEndExcluding': '2.0'}, '0.9.9', False),
            ({'versionStartExcluding': '1.0', 'versionEndExcluding': '2.0'}, '1.0', False),
            ({'versionStartExcluding': '1.0', 'versionEndExcluding': '2.0'}, '1.0.1', True),
            ({'versionStartIncluding': '1.0', 'versionEndIncluding': '1.0'}, '1.0', True),
            ({'versionStartIncluding': '3.0'}, '3.0', True),                                      # only a start: every later version
            ({'versionStartIncluding': '3.0'}, '2.99', False),
            ({'versionStartExcluding': '3.0'}, '3.0', False),
            ({'versionEndExcluding': '10.0.19045'}, '10.0.9', True),                              # as numbers, not as text
            ({'versionEndExcluding': '2.100'}, '2.43.0', True),
            ({'versionEndExcluding': '2.9'}, '2.43.0', False),
        ]
        for bounds, installed, applies in cases:
            with self.subTest(bounds=bounds, installed=installed):
                got = match(simple(**bounds), installed)
                self.assertEqual(got.state, 'match' if applies else 'no', got)

    def test_the_fix_is_the_end_excluded_when_the_range_gives_one(self):
        self.assertEqual(match(simple(versionEndExcluding='2.5'), '2.0').fixed_in, '2.5')
        self.assertEqual(match(simple(versionStartIncluding='1.0', versionEndExcluding='2.5'), '2.0').fixed_in, '2.5')
        self.assertEqual(match(simple(versionEndIncluding='2.5'), '2.0').fixed_in, '', 'an included end is not a fix: the next version is not named')
        self.assertEqual(match(simple(versionStartIncluding='1.0'), '2.0').fixed_in, '')

    def test_one_version_is_one_version(self):
        rec = simple(criteria=cpe('2.5'))
        self.assertEqual(match(rec, '2.5').state, 'match')
        self.assertEqual(match(rec, '2.5.0').state, 'match')
        self.assertEqual(match(rec, '2.5.1').state, 'no')
        self.assertEqual(match(rec, '2.4').state, 'no')
        self.assertEqual(match(rec, '2.5').fixed_in, '')

    def test_a_version_that_carries_a_letter_is_a_release_of_its_own(self):
        rec = simple(criteria=cpe('0.53b'))
        self.assertEqual(match(rec, '0.53').state, 'left_out', 'the same number: it cannot be said whether 0.53 is 0.53b')
        self.assertEqual(match(rec, '0.53').why, 'unreadable')
        self.assertEqual(match(rec, '0.80').state, 'no', 'another number: it is not the same release, whatever the letter')
        self.assertEqual(match(simple(criteria=cpe('3.5.5_beta')), '3.0.20').state, 'no')
        self.assertEqual(match(simple(criteria=cpe('beta')), '3.0.20').state, 'left_out')

    def test_a_bound_that_cannot_be_read_leaves_the_record_out_unless_another_bound_settles_it(self):
        rec = simple(versionStartIncluding='1.0', versionEndExcluding='2.0-rc1')
        self.assertEqual((match(rec, '1.5').state, match(rec, '1.5').why), ('left_out', 'unreadable'))
        self.assertEqual(match(rec, '0.5').state, 'no', 'below the start: outside the range whatever the end says')
        rec2 = simple(versionStartIncluding='1.0a', versionEndExcluding='2.0')
        self.assertEqual(match(rec2, '3.0').state, 'no', 'above the end')
        self.assertEqual(match(rec2, '1.5').state, 'left_out')
        for junk in ('', 'x', None, 5, ['1'], '1.2.3.4.5.6.7', '1,2'):
            with self.subTest(junk=junk):
                got = match(simple(versionEndExcluding=junk), '1.0') if junk is not None else match(simple(), '1.0')
                self.assertNotEqual(got.state, 'match')

    def test_a_range_that_contradicts_itself_is_not_read(self):
        both_starts = simple(versionStartIncluding='1.0', versionStartExcluding='1.0', versionEndExcluding='3.0')
        both_ends = simple(versionStartIncluding='1.0', versionEndIncluding='3.0', versionEndExcluding='3.0')
        for rec in (both_starts, both_ends):
            self.assertEqual((match(rec, '2.0').state, match(rec, '2.0').why), ('left_out', 'unreadable'))
        self.assertEqual(match(simple(versionStartIncluding='3.0', versionEndExcluding='2.0'), '2.5').state, 'no', 'start after end holds nothing')

    def test_a_range_goes_with_the_wildcard_version_only(self):
        rec = simple(criteria=cpe('2.5'), versionEndExcluding='3.0')
        self.assertEqual((match(rec, '2.5').state, match(rec, '2.5').why), ('left_out', 'unreadable'))

    def test_no_version_at_all_is_not_a_reason_to_match(self):
        for criteria in (cpe('*'), cpe('-')):
            with self.subTest(criteria=criteria):
                got = match(simple(criteria=criteria), '1.0')
                self.assertEqual((got.state, got.why), ('left_out', 'unversioned'))

    def test_the_name_alone_never_matches(self):
        rec = cve('CVE-2099-0002', config(node(entry(cpe('*', vendor='othervendor', product=P), versionEndExcluding='9'))))
        self.assertEqual(match(rec, '1.0').state, 'no', 'the product is the same and the vendor is another')
        rec = cve('CVE-2099-0002', config(node(entry(cpe('*', product='otherapp'), versionEndExcluding='9'))))
        self.assertEqual(match(rec, '1.0').state, 'no')
        rec = cve('CVE-2099-0002', config(node(entry(cpe('*', product='exampleapp_plugin'), versionEndExcluding='9'))))
        self.assertEqual(match(rec, '1.0').state, 'no', 'a longer name is another product')
        rec = cve('CVE-2099-0002', config(node(entry(cpe('*', part='o'), versionEndExcluding='9'))))
        self.assertEqual(match(rec, '1.0').state, 'no', 'an operating system of that name is not the application')
        self.assertEqual(match(simple(versionEndExcluding='9'), '1.0', vendor='examplevendor2').state, 'no')

    def test_an_entry_that_is_not_vulnerable_is_not_a_finding(self):
        rec = cve('CVE-2099-0003', config(node(entry(vulnerable=False, versionEndExcluding='9'))))
        self.assertEqual(match(rec, '1.0').state, 'no')
        for not_true in ('true', 1, None, 'yes', [True]):
            rec = cve('CVE-2099-0003', config(node(entry(vulnerable=not_true, versionEndExcluding='9'))))
            with self.subTest(vulnerable=not_true):
                self.assertEqual(match(rec, '1.0').state, 'no', 'only the boolean true says it')

    def test_a_rejected_record_is_never_a_finding(self):
        for status in ('Rejected', 'rejected', 'REJECTED', ' Rejected ', 'Reject'):
            with self.subTest(status=status):
                rec = simple(versionEndExcluding='9')
                rec['vulnStatus'] = status
                self.assertEqual(match(rec, '1.0').state, 'no')
        rec = simple(versionEndExcluding='9')
        rec['descriptions'] = [{'lang': 'en', 'value': '** REJECT ** DO NOT USE THIS CANDIDATE NUMBER.'}]
        self.assertEqual(match(rec, '1.0').state, 'no')
        self.assertEqual(match(simple(versionEndExcluding='9'), '1.0').state, 'match', 'control: the same record, not rejected')

    def test_what_is_not_a_record_is_no_match(self):
        for junk in (None, 5, 'CVE-2099-1', [], {}, {'configurations': None}, {'configurations': 'x'}, {'configurations': [None, 5, 'x', {}]}, {'configurations': [{'nodes': 'x'}]},
                     {'configurations': [{'nodes': [None, {'cpeMatch': 'x'}, {'cpeMatch': [None, 5]}]}]}):
            with self.subTest(junk=str(junk)[:40]):
                self.assertEqual(match(junk, '1.0').state, 'no')

    def test_a_version_that_is_not_one_is_matched_against_nothing(self):
        rec = simple(versionEndExcluding='9')
        for bad in ('', 'x', '0.0', '1.2b', None, 5, '2.43.0.windows.1'):
            with self.subTest(bad=bad):
                self.assertEqual(match(rec, bad).state, 'no')

    def test_several_entries_apply_when_any_does_and_the_fix_is_the_last_one_named(self):
        rec = cve('CVE-2099-0004', config(node(entry(versionStartIncluding='1.0', versionEndExcluding='1.5'), entry(versionStartIncluding='2.0', versionEndExcluding='2.5'))))
        self.assertEqual(match(rec, '1.2').fixed_in, '1.5')
        self.assertEqual(match(rec, '2.2').fixed_in, '2.5')
        self.assertEqual(match(rec, '1.7').state, 'no')
        both = cve('CVE-2099-0004', config(node(entry(versionEndExcluding='1.5'), entry(versionEndExcluding='1.9'))))
        self.assertEqual(match(both, '1.2').fixed_in, '1.9', 'the version that leaves every range it is in')
        mixed = cve('CVE-2099-0004', config(node(entry(versionEndExcluding='1.5'), entry(versionEndIncluding='1.9'))))
        self.assertEqual(match(mixed, '1.2').fixed_in, '', 'one of the ranges names no fix, so none is named')

    def test_a_match_beats_what_was_left_out(self):
        rec = cve('CVE-2099-0005', config(node(entry(versionEndExcluding='9'), entry(cpe('*'), versionEndExcluding='9x'), entry(cpe('*')))))
        self.assertEqual(match(rec, '1.0').state, 'match')


class TestWhatThePlatformAndTheOtherFieldsSay(unittest.TestCase):
    def test_target_sw(self):
        for target, state in (('*', 'match'), ('-', 'match'), ('windows', 'match'), ('Windows', 'match'), ('macos', 'no'), ('linux', 'no'), ('android', 'no'), ('iphone_os', 'no'),
                              ('mac_os_x', 'no'), ('windows_10', 'no'), ('chrome', 'no')):
            with self.subTest(target_sw=target):
                got = match(simple(criteria=cpe('*', target_sw=target), versionEndExcluding='9'), '1.0')
                self.assertEqual(got.state, state, got)

    def test_a_condition_the_module_does_not_read_leaves_the_record_out(self):
        for field, value in (('update', 'beta'), ('update', 'rc1'), ('edition', 'pro'), ('language', 'en'), ('sw_edition', 'esr'), ('sw_edition', 'continuous'),
                             ('target_hw', 'x64'), ('other', 'x')):
            with self.subTest(field=field, value=value):
                got = match(simple(criteria=cpe('*', **{field: value}), versionEndExcluding='9'), '1.0')
                self.assertEqual((got.state, got.why), ('left_out', 'conditional'))
        self.assertEqual(match(simple(criteria=cpe('1.0', update='beta')), '1.0').why, 'conditional', 'a beta of 1.0 is not 1.0')
        self.assertEqual(match(simple(criteria=cpe('1.0', update='beta')), '2.0').state, 'no', 'and a version that is not 1.0 is out of it whatever the condition')

    def test_a_dash_and_a_star_are_no_condition(self):
        for value in ('*', '-'):
            with self.subTest(value=value):
                rec = simple(criteria=cpe('*', update=value, edition=value, language=value, sw_edition=value, target_hw=value, other=value), versionEndExcluding='9')
                self.assertEqual(match(rec, '1.0').state, 'match')

    def test_a_record_that_holds_on_windows(self):
        rec = cve('CVE-2099-0006', config(node(entry(versionEndExcluding='9')), WINDOWS, operator='AND'))
        self.assertEqual(match(rec, '1.0').state, 'match')
        rec = cve('CVE-2099-0006', config(WINDOWS, node(entry(versionEndExcluding='9')), operator='AND'))
        self.assertEqual(match(rec, '1.0').state, 'match', 'the order of the nodes is not what says it')
        both = node(entry(cpe(vendor='apple', product='macos', part='o', version='-'), vulnerable=False), entry(cpe(vendor='microsoft', product='windows', part='o', version='-'), vulnerable=False))
        rec = cve('CVE-2099-0006', config(node(entry(versionEndExcluding='9')), both, operator='AND'))
        self.assertEqual(match(rec, '1.0').state, 'match', 'Windows is one of the systems listed')

    def test_a_record_that_holds_on_another_system_is_not_for_a_host_of_windows(self):
        rec = cve('CVE-2099-0007', config(node(entry(versionEndExcluding='9')), LINUX, operator='AND'))
        self.assertEqual(match(rec, '1.0').state, 'no', 'ignored, and not counted as left out')
        two = cve('CVE-2099-0007', config(node(entry(versionEndExcluding='9')), WINDOWS, LINUX, operator='AND'))
        self.assertEqual(match(two, '1.0').state, 'no', 'every node of an AND has to hold, and the host is not on Linux')

    def test_a_release_of_windows_is_a_condition_this_module_does_not_read(self):
        rec = cve('CVE-2099-0008', config(node(entry(versionEndExcluding='9')), WIN10, operator='AND'))
        got = match(rec, '1.0')
        self.assertEqual((got.state, got.why), ('left_out', 'conditional'))

    def test_a_record_that_holds_only_with_another_product_is_left_out(self):
        other = node(entry(cpe('*', product='otherapp'), versionEndExcluding='9'))
        rec = cve('CVE-2099-0009', config(node(entry(versionEndExcluding='9')), other, operator='AND'))
        self.assertEqual((match(rec, '1.0').state, match(rec, '1.0').why), ('left_out', 'conditional'))
        rec = cve('CVE-2099-0009', config(node(entry(versionEndExcluding='9')), node(entry(cpe('*', part='o', vendor='microsoft', product='windows'), vulnerable=True)), operator='AND'))
        self.assertEqual(match(rec, '1.0').why, 'conditional', 'a platform that is itself vulnerable is not the plain "runs on" of the other')
        twin = cve('CVE-2099-0009', config(node(entry(versionEndExcluding='9')), node(entry(versionEndExcluding='9')), operator='AND'))
        self.assertEqual(match(twin, '1.0').why, 'conditional', 'two nodes of the product that must both hold')

    def test_a_configuration_with_no_operator_and_several_nodes_is_not_read(self):
        rec = cve('CVE-2099-0010', config(node(entry(versionEndExcluding='9')), WINDOWS))
        self.assertEqual((match(rec, '1.0').state, match(rec, '1.0').why), ('left_out', 'conditional'))

    def test_an_or_configuration_holds_each_node_alone(self):
        rec = cve('CVE-2099-0011', config(node(entry(versionEndExcluding='9')), node(entry(cpe('*', product='otherapp'), versionEndExcluding='9')), operator='OR'))
        self.assertEqual(match(rec, '1.0').state, 'match')

    def test_a_negated_configuration_or_node_is_left_out(self):
        rec = cve('CVE-2099-0012', config(node(entry(versionEndExcluding='9'), negate=True)))
        self.assertEqual((match(rec, '1.0').state, match(rec, '1.0').why), ('left_out', 'conditional'))
        rec = cve('CVE-2099-0012', {'negate': True, 'nodes': [node(entry(versionEndExcluding='9'))]})
        self.assertEqual(match(rec, '1.0').why, 'conditional')

    def test_an_and_node_with_several_entries_is_left_out(self):
        rec = cve('CVE-2099-0013', config(node(entry(versionEndExcluding='9'), entry(cpe('*', product='otherapp'), versionEndExcluding='9'), operator='AND')))
        self.assertEqual((match(rec, '1.0').state, match(rec, '1.0').why), ('left_out', 'conditional'))
        alone = cve('CVE-2099-0013', config(node(entry(versionEndExcluding='9'), operator='AND')))
        self.assertEqual(match(alone, '1.0').state, 'match', 'control: an AND of one entry is that entry')

    def test_a_record_that_does_not_name_the_version_wins_nothing_over_one_that_does(self):
        rec = cve('CVE-2099-0014', config(node(entry(cpe('*')))), config(node(entry(versionEndExcluding='9'))))
        self.assertEqual(match(rec, '1.0').state, 'match')


class TestSeverity(unittest.TestCase):
    def test_the_base_severity_of_cvss_v3(self):
        for sev in ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW'):
            with self.subTest(sev=sev):
                self.assertEqual(W.severity_of(cve('CVE-2099-0020', metrics=v3(sev))), sev.lower())

    def test_v31_before_v30_and_the_nvds_own_score_before_another_source(self):
        both = {**v3('LOW', 'cvssMetricV30'), **v3('HIGH', 'cvssMetricV31')}
        self.assertEqual(W.severity_of(cve('CVE-2099-0021', metrics=both)), 'high')
        two = {'cvssMetricV31': [v3('LOW', kind='Secondary')['cvssMetricV31'][0], v3('CRITICAL', kind='Primary')['cvssMetricV31'][0]]}
        self.assertEqual(W.severity_of(cve('CVE-2099-0021', metrics=two)), 'critical')
        only_v30 = v3('MEDIUM', 'cvssMetricV30')
        self.assertEqual(W.severity_of(cve('CVE-2099-0021', metrics=only_v30)), 'medium')

    def test_no_v3_score_is_unknown(self):
        v2 = {'cvssMetricV2': [{'type': 'Primary', 'cvssData': {'baseScore': 9.0}, 'baseSeverity': 'HIGH'}]}
        v4 = {'cvssMetricV40': [{'type': 'Primary', 'cvssData': {'baseSeverity': 'CRITICAL'}}]}
        for metrics in ({}, v2, v4, v3('NONE'), v3('Urgent'), v3(None), {'cvssMetricV31': 'x'}, {'cvssMetricV31': [None, 5]}, {'cvssMetricV31': [{'cvssData': 'x'}]}, None, 'x'):
            with self.subTest(metrics=str(metrics)[:50]):
                self.assertEqual(W.severity_of(cve('CVE-2099-0022', metrics=metrics)), 'unknown')
        self.assertEqual(W.severity_of(None), 'unknown')
        self.assertEqual(W.severity_of('x'), 'unknown')

    def test_an_id_is_one_that_looks_like_a_cve_id(self):
        for ok in ('CVE-2099-0001', 'CVE-2024-12345', 'CVE-2024-1234567'):
            self.assertEqual(W.cve_id({'id': ok}), ok)
        for bad in ('', 'cve-2099-0001', 'CVE-2099-001', 'CVE-99-0001', 'CVE-2099-0001 ', 'CVE-2099-0001/../x', '<b>CVE-2099-0001</b>', None, 5, 'CVE-\u0662\u0660\u0662\u0664-12345'):
            with self.subTest(bad=bad):
                self.assertEqual(W.cve_id({'id': bad}), '')
        self.assertEqual(W.cve_id(None), '')


class TestWhatTheCacheKeeps(unittest.TestCase):
    """`reduce_cve` keeps the part of a record the matching reads, and the matching of the reduced record is the matching of the whole one."""

    def records(self):
        return [
            cve('CVE-2099-0101', config(node(entry(versionEndExcluding='2.0'))), metrics=v3('HIGH')),
            cve('CVE-2099-0102', config(node(entry(versionStartIncluding='1.0', versionEndIncluding='3.0'))), config(node(entry(cpe('*', product='otherapp'), versionEndExcluding='9'))), metrics=v3('LOW', 'cvssMetricV30')),
            cve('CVE-2099-0103', config(node(entry(versionEndExcluding='2.0')), WINDOWS, operator='AND')),
            cve('CVE-2099-0104', config(node(entry(versionEndExcluding='2.0')), LINUX, operator='AND')),
            cve('CVE-2099-0105', config(node(entry(versionEndExcluding='2.0')), WIN10, operator='AND')),
            cve('CVE-2099-0106', config(node(entry(cpe('2.5')), entry(cpe('2.6')), entry(cpe('0.53b')), entry(cpe('2.7', update='beta'))))),
            cve('CVE-2099-0107', config(node(entry(cpe('*'))))),
            cve('CVE-2099-0108', config(node(entry(versionEndExcluding='2.0-rc1')))),
            cve('CVE-2099-0109', config(node(entry(versionEndExcluding='4.0'), negate=True))),
            cve('CVE-2099-0110', config(node(entry(cpe('*', target_sw='macos'), versionEndExcluding='9')))),
            cve('CVE-2099-0111', config(node(entry(versionEndExcluding='5.0'), entry(cpe('*', product='otherapp'), versionEndExcluding='9'), operator='AND'))),
            cve('CVE-2099-0112', config(node(entry(versionEndExcluding='2.0'))), status='Rejected'),
        ]

    def test_the_reduced_record_answers_as_the_whole_one_for_every_version(self):
        versions = ['0.1', '0.53', '0.9', '1.0', '1.5', '1.9.9', '2.0', '2.5', '2.6', '2.7', '3.0', '3.0.1', '4.0', '4.9', '5.0', '9', '100.2.3']
        kept = 0
        for rec in self.records():
            red = W.reduce_cve(rec, V, P)
            if red is None:
                for v in versions:
                    self.assertEqual(W.match_cve(rec, V, P, v).state, 'no', (rec['id'], v))
                continue
            kept += 1
            self.assertEqual(W.severity_of(red), W.severity_of(rec), rec['id'])
            for v in versions:
                with self.subTest(id=rec['id'], version=v):
                    self.assertEqual(W.match_cve(red, V, P, v), W.match_cve(rec, V, P, v))
        self.assertGreater(kept, 8, 'the control: most of these records are kept, or the loop above compares nothing')

    def test_what_is_dropped(self):
        recs = {r['id']: W.reduce_cve(r, V, P) for r in self.records()}
        self.assertIsNone(recs['CVE-2099-0112'], 'rejected')
        self.assertIsNone(W.reduce_cve(cve('CVE-2099-0113', config(node(entry(cpe('*', product='otherapp'), versionEndExcluding='9')))), V, P), 'no entry of the product')
        self.assertIsNone(W.reduce_cve(cve('CVE-2099-0114', config(node(entry(vulnerable=False, versionEndExcluding='9')))), V, P), 'the product only as what is not vulnerable')
        self.assertIsNone(W.reduce_cve(cve('not an id', config(node(entry(versionEndExcluding='9')))), V, P))
        self.assertIsNone(W.reduce_cve(None, V, P))
        self.assertIsNone(W.reduce_cve({'id': 'CVE-2099-0115'}, V, P), 'no configuration')
        self.assertEqual(len(recs['CVE-2099-0102']['configurations']), 1, 'the configuration of another product is not kept')
        self.assertTrue(all('matchCriteriaId' not in e for r in recs.values() if r for c in r['configurations'] for n in c['nodes'] for e in n['cpeMatch']))
        for r in recs.values():
            if r:
                self.assertEqual(set(r) - {'id', 'configurations', 'vulnStatus', 'metrics'}, set(), 'nothing of the description, the references or the dates')

    def test_the_reduced_record_is_much_smaller(self):
        rec = self.records()[0]
        rec['descriptions'] = [{'lang': 'en', 'value': 'x' * 2000}]
        rec['references'] = [{'url': 'https://example.invalid/%d' % i} for i in range(40)]
        self.assertLess(len(json.dumps(W.reduce_cve(rec, V, P))) * 5, len(json.dumps(rec)))

    def test_the_record_it_is_given_is_not_changed(self):
        rec = self.records()[1]
        before = copy.deepcopy(rec)
        W.reduce_cve(rec, V, P)
        self.assertEqual(rec, before)

    def test_the_cache_holds_json(self):
        for rec in self.records():
            red = W.reduce_cve(rec, V, P)
            if red:
                self.assertEqual(json.loads(json.dumps(red)), red)


# ── the catalog ──────────────────────────────────────────────────────────────────────────────────────────────────────────

# the names an installer writes in the Uninstall key, for each product of the catalog: every one is matched by its own entry and by no other
NAMES = {
    '7-zip:7-zip': ['7-Zip 23.01 (x64)', '7-Zip 23.01 (x64 edition)', '7-Zip 9.20', '7-Zip', '7-zip 24.07 (arm64)'],
    'notepad-plus-plus:notepad++': ['Notepad++ (64-bit x64)', 'Notepad++ (32-bit x86)', 'Notepad++'],
    'videolan:vlc_media_player': ['VLC media player', 'VLC media player 3.0.20', 'VLC media player (64-bit)'],
    'putty:putty': ['PuTTY release 0.80 (64-bit)', 'PuTTY release 0.85', 'PuTTY release 0.85 (64-bit Arm)', 'PuTTY version 0.74'],
    'winscp:winscp': ['WinSCP 6.3.3', 'WinSCP'],
    'filezilla-project:filezilla_client': ['FileZilla Client 3.66.5', 'FileZilla Client', 'FileZilla'],
    'filezilla-project:filezilla_server': ['FileZilla Server 1.8.1', 'FileZilla Server'],
    'mozilla:firefox': ['Mozilla Firefox (x64 en-US)', 'Mozilla Firefox (x86 de)', 'Mozilla Firefox 52.0 (x86 en-US)', 'Mozilla Firefox (arm64 pt-BR)', 'Mozilla Firefox (x64 ast)'],
    'google:chrome': ['Google Chrome'],
    'microsoft:edge_chromium': ['Microsoft Edge'],
    'rarlab:winrar': ['WinRAR 6.24 (64-bit)', 'WinRAR 6.24 (32-bit)', 'WinRAR'],
    'wireshark:wireshark': ['Wireshark 4.2.4 x64', 'Wireshark 3.6.7 64-bit', 'Wireshark 4.4.0 (64-bit)', 'Wireshark'],
    'microsoft:visual_studio_code': ['Microsoft Visual Studio Code', 'Microsoft Visual Studio Code (System)'],
    'docker:docker_desktop': ['Docker Desktop'],
    'oracle:vm_virtualbox': ['Oracle VM VirtualBox 7.0.14', 'Oracle VirtualBox 7.2.22', 'Oracle VM VirtualBox'],
    'keepass:keepass': ['KeePass Password Safe 2.56', 'KeePass Password Safe'],
    'libreoffice:libreoffice': ['LibreOffice 24.2.1.2', 'LibreOffice'],
    'gimp:gimp': ['GIMP 2.10.36', 'GIMP 3.2.6', 'GIMP'],
    'qbittorrent:qbittorrent': ['qBittorrent 4.6.3', 'qBittorrent 5.0.0 (64-bit)', 'qBittorrent'],
    'idrix:veracrypt': ['VeraCrypt', 'VeraCrypt 1.26.31'],
    'nmap:nmap': ['Nmap 7.94', 'Nmap'],
    'teamviewer:teamviewer': ['TeamViewer'],
    'openvpn:openvpn': ['OpenVPN 2.6.12-I001', 'OpenVPN 2.5.9-I601 amd64', 'OpenVPN 2.4.9-I601', 'OpenVPN'],
    'anydesk:anydesk': ['AnyDesk', 'AnyDesk 9.0.1'],
}
# the entries whose version field holds more than a number, and what they cut out of it (the other entries read the whole field)
VERSIONS = {
    'openvpn:openvpn': [('2.6.12-I001', '2.6.12'), ('2.5.9-I601', '2.5.9'), ('2.6.12', '2.6.12'), ('2.6', '2.6'), ('2.6.12-I001 amd64', ''), ('2.6.12-I', ''), ('2.6.12-X001', ''), ('v2.6.12', '')],
    'anydesk:anydesk': [('ad 8.0.8', '8.0.8'), ('9.0.1', '9.0.1'), ('ad8.0.8', ''), ('ad ', ''), ('AD 8.0.8', ''), ('8', ''), ('beta 8.0.8', ''), ('adx 8.0.8', ''), ('ad:8.0.8', '')],
    'libreoffice:libreoffice': [('24.2.1.2', '24.2.1'), ('24.2.1', '24.2.1'), ('7.6.4.1', '7.6.4'), ('24.2', ''), ('24.2.1.2.5', ''), ('24.2.1b', ''), ('', '')],
    'oracle:vm_virtualbox': [('7.0.14', '7.0.14'), ('7.0.14.161095', '7.0.14'), ('7.0', ''), ('7.0.14.1.2', ''), ('7.0.14 r161095', '')],
}
GIT = 'The Git Development Community'
# names of other applications that look like one of the catalog: a name has to match in full, so none of these is an entry
NOT_THE_APPLICATION = [
    '7-Zip ZS 1.5.5', '7-Zip File Manager', 'Notepad++ Plugin Admin', 'Notepad++ Team', 'VLC media player Skin', 'PuTTY', 'PuTTYgen', 'PuTTY release', 'WinSCP Extension',
    'FileZilla Pro', 'FileZilla Server Admin', 'Mozilla Firefox ESR (x64 en-US)', 'Mozilla Firefox Developer Edition (x64 en-US)', 'Mozilla Firefox', 'Mozilla Firefox (x64)',
    'Mozilla Maintenance Service', 'Mozilla Thunderbird (x64 en-US)', 'Google Chrome Beta', 'Google Chrome Canary', 'Google Chrome Remote Desktop Host', 'Chrome', 'Google Update Helper',
    'Microsoft Edge WebView2 Runtime', 'Microsoft Edge Update', 'Microsoft Edge Dev', 'WinRAR beta 7.00', 'WinRAR 7.00 beta 1 (64-bit)', 'WinRAR SFX', 'Wireshark Npcap', 'Npcap',
    'Nmap Npcap', 'Microsoft Visual Studio Code Insiders', 'Microsoft Visual Studio 2022', 'Docker Desktop Extension', 'Docker', 'Oracle VM VirtualBox Guest Additions 7.0.14',
    'Oracle VM VirtualBox Extension Pack', 'KeePassXC', 'KeePass Password Safe Plugin', 'LibreOffice 24.2 Help Pack (English)', 'LibreOffice 24.2 Language Pack (German)',
    'GIMP Plugin', 'GIMP 2.10 Help', 'qBittorrent Updater', 'VeraCrypt Portable', 'Nmap Scripts', 'TeamViewer Host', 'TeamViewer QuickSupport', 'TeamViewer 15', 'Git Extensions',
    'Git LFS', 'GitHub Desktop', 'Git for Windows SDK', 'Zoom Workplace', 'Adobe Acrobat Reader', 'OpenVPN Connect', 'OpenVPN GUI', 'OpenVPN TAP-Windows', 'AnyDesk MSI', 'AnyDesk Remote Print', 'Python 3.12.2 (64-bit)', '', ' ',
]


class TestTheCatalog(unittest.TestCase):
    def test_the_catalog_is_there_and_each_entry_is_written_as_the_dictionary_writes_it(self):
        self.assertGreaterEqual(len(W.APP_CPES), 20, 'a catalog that is empty makes every other test of it pass')
        keys = [e.key for e in W.APP_CPES]
        self.assertEqual(len(keys), len(set(keys)), 'one entry for each vendor and product: the answer of the NVD is kept under that key')
        for e in W.APP_CPES:
            with self.subTest(entry=e.key):
                self.assertRegex(e.vendor, r'^[a-z0-9][a-z0-9._+-]*$')
                self.assertRegex(e.product, r'^[a-z0-9.][a-z0-9._+-]*$')
                self.assertTrue(e.label.strip())
                self.assertTrue(e.name.flags & re.IGNORECASE)
                self.assertEqual(e.key, f'{e.vendor}:{e.product}')
                if e.key in VERSIONS:
                    self.assertNotEqual(e.version.pattern, W.DEFAULT_VERSION.pattern)
                else:
                    self.assertEqual(e.version.pattern, W.DEFAULT_VERSION.pattern, 'a version is cut out as a dotted number unless an entry says it writes it otherwise')

    def test_the_names_this_catalog_knows_are_the_catalog(self):
        self.assertEqual(set(NAMES) | {'git-scm:git'}, {e.key for e in W.APP_CPES}, 'this list and the catalog name the same products')

    def test_every_name_is_matched_by_its_own_entry_and_by_no_other(self):
        for key, names in NAMES.items():
            for name in names:
                with self.subTest(name=name):
                    self.assertEqual([e.key for e in W.APP_CPES if e.name.fullmatch(name)], [key])
                    got = W.catalog_entry(name, 'Somebody')
                    self.assertIsNotNone(got)
                    self.assertEqual(got.key, key)
                    self.assertEqual(W.catalog_entry(name.upper(), '').key, key, 'the case of a name is not part of it')

    def test_what_looks_like_an_application_of_the_catalog_and_is_not_matches_nothing(self):
        for name in NOT_THE_APPLICATION:
            with self.subTest(name=name):
                self.assertIsNone(W.catalog_entry(name, GIT), 'not even with the publisher git has')

    def test_the_version_of_an_entry_that_writes_more_than_a_number_is_cut_out_of_the_field(self):
        for key, cases in VERSIONS.items():
            entry = next(e for e in W.APP_CPES if e.key == key)
            for field, want in cases:
                with self.subTest(entry=key, field=field):
                    self.assertEqual(W.installed_version(field, entry), want)

    def test_the_rows_of_the_demo_windows_host_are_read_as_their_programs(self):
        # the names, versions and publishers the demo seeder writes for the Windows host (packaging/seed-demo-data.py, _DEMO_WINDOWS_PROGRAMS), which are what the agent reads
        rows = [('7-Zip 24.08 (x64)', '24.08', 'Igor Pavlov'), ('AnyDesk', '9.0.1', 'philandro Software GmbH'), ('Docker Desktop', '4.35.1', 'Docker Inc.'),
                ('Git', '2.47.1', GIT), ('Google Chrome', '130.0.6723.92', 'Google LLC'), ('Microsoft Edge', '130.0.2849.80', 'Microsoft Corporation'),
                ('Microsoft Visual Studio Code', '1.95.3', 'Microsoft Corporation'), ('Notepad++ (64-bit x64)', '8.7.1', 'Notepad++ Team'), ('OpenVPN 2.6.12-I001', '2.6.12-I001', 'OpenVPN Inc.'),
                ('PuTTY release 0.82 (64-bit)', '0.82.0.0', 'Simon Tatham'), ('VLC media player', '3.0.21', 'VideoLAN'), ('WinSCP 6.3.5', '6.3.5', 'Martin Prikryl')]
        for name, version, publisher in rows:
            with self.subTest(name=name):
                entry = W.catalog_entry(name, publisher)
                self.assertIsNotNone(entry)
                self.assertNotEqual(W.installed_version(version, entry), '')
        for name, version, publisher in [('Python 3.12.7 (64-bit)', '3.12.7150.0', 'Python Software Foundation'), ('Microsoft Edge WebView2 Runtime', '130.0.2849.80', 'Microsoft Corporation'),
                                         ('Zoom Workplace (64-bit)', '6.2.11.46951', 'Zoom Communications, Inc.'), ('Adobe Acrobat (64-bit)', '24.005.20320', 'Adobe')]:
            with self.subTest(name=name):
                self.assertIsNone(W.catalog_entry(name, publisher), 'not on the list, and therefore not checked')

    def test_git_needs_its_publisher(self):
        self.assertEqual(W.catalog_entry('Git', GIT).key, 'git-scm:git')
        self.assertEqual(W.catalog_entry('Git', GIT.upper()).key, 'git-scm:git')
        for publisher in ('', None, 'Somebody Else', 'The Git Development Community Inc', 5, ['The Git Development Community']):
            with self.subTest(publisher=publisher):
                self.assertIsNone(W.catalog_entry('Git', publisher))
        self.assertIsNone(W.catalog_entry('Git'), 'no publisher at all')
        self.assertEqual(W.catalog_entry('7-Zip 23.01 (x64)', '').key, '7-zip:7-zip', 'an entry that names no publisher asks for none')

    def test_a_name_is_read_after_it_is_cleaned_as_the_lists_clean_it(self):
        self.assertEqual(W.catalog_entry('7-Zip\u202e 23.01 (x64)', '').key, '7-zip:7-zip', 'a bidirectional override is taken out first')
        self.assertEqual(W.catalog_entry('Google  Chrome', '').key, 'google:chrome', 'white space is collapsed')
        self.assertIsNone(W.catalog_entry('G\u043eogle Chrome', ''), 'a Cyrillic o is another letter')
        for junk in (None, 5, [], {}, b'7-Zip'):
            self.assertIsNone(W.catalog_entry(junk, ''))

    def test_the_patterns_cannot_be_made_to_take_long(self):
        t0 = time.monotonic()
        nasty = ['7-Zip ' + '1' * 190, 'Mozilla Firefox ' + '(' * 180, 'PuTTY release ' + '9.' * 90, 'Wireshark ' + '1 ' * 90 + 'x64', 'Oracle ' + 'VM ' * 60,
                 'WinRAR ' + '(' * 100 + ')' * 90, 'Mozilla Firefox 1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1.1 (x64 ' + 'a' * 150 + '-']
        for text in nasty:
            for _ in range(200):
                W.catalog_entry(text, 'x' * 150)
        self.assertLess(time.monotonic() - t0, 3.0, 'a name of at most 200 characters is matched in linear time')


# ── a host ───────────────────────────────────────────────────────────────────────────────────────────────────────────────

NOW = 1_800_000_000
ZIP = ('7-zip', '7-zip')


def zip_feed(*records, total=None, fetched=NOW, error=''):
    """The cache entry of 7-Zip as the sweep stores it: the records reduced for the product."""
    reduced = [W.reduce_cve(r, *ZIP) for r in records]
    return {'vendor': '7-zip', 'product': '7-zip', 'fetched_at': fetched, 'tried_at': fetched, 'error': error,
            'total': len(records) if total is None else total, 'cves': [r for r in reduced if r]}


def zrec(ident, severity=None, **bounds):
    return cve(ident, config(node(entry(cpe('*', vendor='7-zip', product='7-zip'), **bounds))), metrics=v3(severity) if severity else {})


def row(name, version='1.0', publisher='', arch='x64', **extra):
    out = {'name': name, 'version': version, 'arch': arch, 'manager': 'windows'}
    if publisher:
        out['publisher'] = publisher
    out.update(extra)
    return out


class TestAHostIsSaidToBeCheckedOrNot(unittest.TestCase):
    FEEDS = {'7-zip:7-zip': zip_feed(zrec('CVE-2099-0201', 'HIGH', versionEndExcluding='24.07'), zrec('CVE-2099-0202', 'CRITICAL', versionEndExcluding='30.0'),
                                     zrec('CVE-2099-0203', None, versionEndExcluding='20.0'))}

    def host(self, *rows, feeds=None):
        return W.evaluate_host(list(rows), self.FEEDS if feeds is None else feeds)

    def test_what_is_checked_and_what_is_not_adds_up(self):
        got = self.host(row('7-Zip 23.01 (x64)', '23.01'), row('Google Chrome', 'Beta 3'), row('Mozilla Firefox (x64 en-US)', '125.0.1'), row('Contoso Tool', '1.2'),
                        row('Fabrikam Suite'), row('Wingtip Reader', '9'), {'version': '3'}, 'x', None, row('   '))
        self.assertEqual((got['listed'], got['checked'], got['not_checked']), (6, 1, 5))
        self.assertEqual(got['reasons'], {'no_catalog': 3, 'no_version': 1, 'no_feed': 1})
        self.assertEqual(got['checked'] + got['not_checked'], got['listed'], 'every application is one or the other')
        self.assertEqual([a['state'] for a in got['apps']], ['checked', 'no_version', 'no_feed'], 'the applications of the catalog, in the order of the list')
        self.assertEqual(got['products'], ['7-zip:7-zip', 'google:chrome', 'mozilla:firefox'])

    def test_a_host_with_no_application_of_the_catalog_has_nothing_checked_and_says_it(self):
        got = self.host(row('Contoso Tool'), row('Fabrikam Suite'))
        self.assertEqual((got['listed'], got['checked'], got['not_checked'], got['findings_total']), (2, 0, 2, 0))
        self.assertEqual(got['reasons'], {'no_catalog': 2})
        self.assertEqual(self.host()['listed'], 0)
        for junk in (None, 'x', 5, {}, {'name': 'x'}):
            self.assertEqual(W.evaluate_host(junk, self.FEEDS)['listed'], 0)

    def test_the_findings_are_those_of_the_checked_application_with_the_fix_and_the_most_serious_first(self):
        got = self.host(row('7-Zip 23.01 (x64)', '23.01'))
        self.assertEqual([(f['id'], f['sev'], f['fixed_in']) for f in got['findings']],
                         [('CVE-2099-0202', 'critical', '30.0'), ('CVE-2099-0201', 'high', '24.07')])
        self.assertEqual(got['findings'][0]['app'], '7-Zip 23.01 (x64)')
        self.assertEqual(got['findings'][0]['version'], '23.01')
        self.assertEqual(got['counts'], {'critical': 1, 'high': 1, 'medium': 0, 'low': 0, 'unknown': 0})
        self.assertEqual(got['findings_total'], 2)
        newer = self.host(row('7-Zip 19.00 (x64)', '19.00'))
        self.assertEqual([f['id'] for f in newer['findings']], ['CVE-2099-0202', 'CVE-2099-0201', 'CVE-2099-0203'], 'severity first, then the unknown one last')
        self.assertEqual(newer['counts']['unknown'], 1)
        self.assertEqual(self.host(row('7-Zip 40.0 (x64)', '40.0'))['findings'], [])

    def test_a_version_that_cannot_be_read_is_not_checked_whatever_the_feed_says(self):
        for bad in ('', 'Beta 3', '23.01 (x64)', '2.43.0.windows.1', '0.0.0.0', None):
            with self.subTest(version=bad):
                got = self.host(row('7-Zip', bad))
                self.assertEqual((got['checked'], got['reasons'], got['findings']), (0, {'no_version': 1}, []))
                self.assertEqual(got['apps'][0]['state'], 'no_version')

    def test_the_version_is_shown_as_the_host_wrote_it(self):
        got = self.host(row('7-Zip', 'Beta 3'))
        self.assertEqual(got['apps'][0]['version'], 'Beta 3')

    def test_an_answer_of_the_nvd_with_nothing_in_it_is_not_clean(self):
        empty = {'7-zip:7-zip': zip_feed(total=0)}
        got = self.host(row('7-Zip', '23.01'), feeds=empty)
        self.assertEqual((got['checked'], got['reasons'], got['findings']), (0, {'no_feed': 1}, []), 'a product that the NVD knows no record of is not "checked, and nothing found"')
        for feed in (None, {}, {'cves': []}, {'cves': [], 'total': 3}, {'cves': [], 'fetched_at': NOW}, {'cves': 'x', 'total': 1, 'fetched_at': NOW},
                     {'cves': [], 'total': True, 'fetched_at': NOW}, {'cves': [], 'total': 1, 'fetched_at': 0}, {'cves': [], 'total': -1, 'fetched_at': NOW}, 'x', 5, []):
            with self.subTest(feed=str(feed)[:40]):
                self.assertFalse(W.feed_usable(feed))
                self.assertEqual(self.host(row('7-Zip', '23.01'), feeds={'7-zip:7-zip': feed})['reasons'], {'no_feed': 1})
        self.assertTrue(W.feed_usable({'cves': [], 'total': 3, 'fetched_at': NOW}), 'an answer that held records, none of which applies, is an answer')

    def test_a_download_that_failed_since_is_said_beside_the_answer_that_is_used(self):
        got = self.host(row('7-Zip', '23.01'), feeds={'7-zip:7-zip': zip_feed(zrec('CVE-2099-0204', versionEndExcluding='24.07'), error='the NVD answered HTTP 503')})
        self.assertEqual(got['checked'], 1)
        self.assertTrue(got['apps'][0]['feed_error'])
        self.assertEqual(got['apps'][0]['feed_at'], NOW)
        ok = self.host(row('7-Zip', '23.01'))
        self.assertNotIn('feed_error', ok['apps'][0])

    def test_the_same_record_of_the_same_application_is_one_finding(self):
        got = self.host(row('7-Zip 23.01 (x64)', '23.01', arch='x64'), row('7-Zip 23.01 (x64)', '23.01', arch='x86'), row('7-Zip 19.00 (x64)', '19.00'))
        ids = [(f['id'], f['version']) for f in got['findings']]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(sum(1 for f in got['findings'] if f['version'] == '23.01'), 2)
        self.assertEqual(got['checked'], 3)

    def test_what_a_record_left_out_is_counted_and_a_record_that_matched_is_not_one_of_them(self):
        conditional = cve('CVE-2099-0205', config(node(entry(cpe('*', vendor='7-zip', product='7-zip', edition='pro'), versionEndExcluding='99.0'))))
        unversioned = cve('CVE-2099-0206', config(node(entry(cpe('*', vendor='7-zip', product='7-zip')))))
        unreadable = cve('CVE-2099-0207', config(node(entry(cpe('*', vendor='7-zip', product='7-zip'), versionEndExcluding='99.0b'))))
        feeds = {'7-zip:7-zip': zip_feed(conditional, unversioned, unreadable, zrec('CVE-2099-0208', versionEndExcluding='99.0'))}
        got = self.host(row('7-Zip', '23.01'), feeds=feeds)
        self.assertEqual(got['left_out'], {'conditional': 1, 'unversioned': 1, 'unreadable': 1})
        self.assertEqual(got['apps'][0]['left_out'], 3)
        self.assertEqual([f['id'] for f in got['findings']], ['CVE-2099-0208'])

    def test_the_answer_for_a_version_is_worked_out_once_for_the_hosts_that_run_it(self):
        calls = []
        real = W.match_cve
        W.match_cve = lambda *a, **k: (calls.append(a[3]), real(*a, **k))[1]
        try:
            memo = {}
            first = W.evaluate_host([row('7-Zip', '23.01')], self.FEEDS, memo)
            n = len(calls)
            second = W.evaluate_host([row('7-Zip', '23.01')], self.FEEDS, memo)
            self.assertEqual(len(calls), n, 'the second host asked for nothing')
            self.assertEqual(first, second)
            W.evaluate_host([row('7-Zip', '19.00')], self.FEEDS, memo)
            self.assertGreater(len(calls), n, 'another version is another question')
        finally:
            W.match_cve = real
        self.assertEqual(len(calls), 6)

    def test_a_host_with_very_many_findings_is_cut_and_says_how_many_there_are(self):
        many = [zrec('CVE-2099-%04d' % i, 'MEDIUM', versionEndExcluding='99.0') for i in range(1, W.MAX_FINDINGS + 101)]
        got = self.host(row('7-Zip', '23.01'), feeds={'7-zip:7-zip': zip_feed(*many)})
        self.assertEqual((len(got['findings']), got['findings_total'], got['counts']['medium']), (W.MAX_FINDINGS, W.MAX_FINDINGS + 100, W.MAX_FINDINGS + 100))
        self.assertEqual(got['findings'][0]['id'], 'CVE-2099-%04d' % (W.MAX_FINDINGS + 100), 'the newest first')

    def test_the_applications_listed_are_capped_and_the_numbers_are_not(self):
        rows = [row('7-Zip', '23.%d' % i) for i in range(W.MAX_APPS + 20)]
        got = self.host(*rows)
        self.assertEqual((len(got['apps']), got['listed'], got['checked']), (W.MAX_APPS, W.MAX_APPS + 20, W.MAX_APPS + 20))

    def test_the_input_is_not_changed(self):
        rows = [row('7-Zip 23.01 (x64)', '23.01'), row('Contoso Tool')]
        feeds = copy.deepcopy(self.FEEDS)
        before = copy.deepcopy(rows)
        W.evaluate_host(rows, feeds)
        self.assertEqual((rows, feeds), (before, self.FEEDS))

    def test_the_result_is_json(self):
        got = self.host(row('7-Zip 23.01 (x64)', '23.01'), row('Contoso Tool'))
        self.assertEqual(json.loads(json.dumps(got)), got)


# ── what a page is given ─────────────────────────────────────────────────────────────────────────────────────────────────

def stored(**kw):
    base = {'at': NOW, 'feed_at': NOW, 'name': 'host one', 'cut': False, 'listed': 3, 'checked': 1, 'not_checked': 2, 'reasons': {'no_catalog': 2},
            'apps': [{'name': '7-Zip 23.01 (x64)', 'label': '7-Zip', 'state': 'checked', 'version': '23.01', 'cves': 1, 'left_out': 0, 'feed_at': NOW}],
            'findings': [{'id': 'CVE-2099-0301', 'sev': 'high', 'app': '7-Zip 23.01 (x64)', 'version': '23.01', 'fixed_in': '24.07'}], 'findings_total': 1,
            'counts': {'critical': 0, 'high': 1, 'medium': 0, 'low': 0, 'unknown': 0}, 'left_out': {'conditional': 0, 'unversioned': 0, 'unreadable': 0}}
    base.update(kw)
    return base


class TestWhatAPageIsGiven(unittest.TestCase):
    EVIL = '<img src=x onerror=alert(1)>'

    def test_a_stored_result_is_read_back_as_it_is(self):
        got = W.view_result(stored())
        self.assertEqual(got['findings'][0], {'id': 'CVE-2099-0301', 'sev': 'high', 'app': '7-Zip 23.01 (x64)', 'version': '23.01', 'fixed_in': '24.07'})
        self.assertEqual((got['listed'], got['checked'], got['not_checked']), (3, 1, 2))
        self.assertEqual(got['apps'][0]['state'], 'checked')

    def test_what_is_not_a_result(self):
        for junk in (None, 5, 'x', [], {}, {'listed': 1}, {'at': 0}, {'at': -1}, {'at': True}, {'at': 'x'}, {'at': 1.5}):
            with self.subTest(junk=str(junk)):
                self.assertIsNone(W.view_result(junk))

    def test_a_field_of_the_wrong_kind_is_read_as_nothing(self):
        got = W.view_result(stored(listed='9', checked=-4, not_checked='x', reasons={'no_catalog': '2', 'bogus': 5, 'no_version': -1, 'no_feed': True}, counts={'high': 'x', 'critical': -1, 'low': 2.5},
                                   left_out='x', cut='yes', findings_total='x', feed_at='x', name=5))
        self.assertEqual((got['checked'], got['reasons']), (0, {}))
        self.assertEqual((got['listed'], got['not_checked']), (0, 0))
        self.assertEqual(set(got['counts'].values()), {0})
        self.assertEqual(got['left_out'], {'conditional': 0, 'unversioned': 0, 'unreadable': 0})
        self.assertIs(got['cut'], False)
        self.assertEqual((got['feed_at'], got['name']), (None, ''))
        self.assertEqual(got['findings_total'], 1)

    def test_listed_is_what_checked_and_not_checked_add_up_to_at_least(self):
        got = W.view_result(stored(listed=1, checked=4, reasons={'no_catalog': 3}))
        self.assertEqual((got['listed'], got['checked'], got['not_checked']), (7, 4, 3))

    def test_a_finding_is_a_cve_id_and_four_words(self):
        findings = [{'id': 'CVE-2099-0302', 'sev': 'URGENT', 'app': self.EVIL, 'version': 5, 'fixed_in': '2.0 (x64)'},
                    {'id': 'not an id'}, {'id': '<b>CVE-2099-0303</b>'}, {'id': 5}, {}, None, 'x', {'id': 'CVE-2099-0304', 'sev': 'critical', 'fixed_in': '2.0'}]
        got = W.view_result(stored(findings=findings))
        self.assertEqual([f['id'] for f in got['findings']], ['CVE-2099-0302', 'CVE-2099-0304'])
        first = got['findings'][0]
        self.assertEqual((first['sev'], first['version'], first['fixed_in']), ('unknown', '', ''))
        self.assertEqual(first['app'], self.EVIL, 'text stays text: the page writes it with escHtml')
        self.assertEqual(set(first), {'id', 'sev', 'app', 'version', 'fixed_in'})

    def test_an_application_is_a_name_and_a_state_the_page_has_a_word_for(self):
        apps = [{'name': 'ok', 'state': 'checked'}, {'name': 'two', 'state': 'bogus'}, {'name': '', 'state': 'checked'}, {'state': 'checked'}, None, 5, {'name': 'x' * 900, 'state': 'no_version'}]
        got = W.view_result(stored(apps=apps))
        self.assertEqual([a['state'] for a in got['apps']], ['checked', 'no_feed', 'no_version'])
        self.assertLessEqual(len(got['apps'][2]['name']), W.MAX_NAME)

    def test_the_lists_are_capped_whatever_was_stored(self):
        apps = [{'name': 'a%d' % i, 'state': 'checked'} for i in range(W.MAX_APPS + 50)]
        findings = [{'id': 'CVE-2099-%04d' % i, 'sev': 'low'} for i in range(1, W.MAX_FINDINGS + 50)]
        got = W.view_result(stored(apps=apps, findings=findings, findings_total=1))
        self.assertEqual((len(got['apps']), len(got['findings'])), (W.MAX_APPS, W.MAX_FINDINGS))
        self.assertEqual(got['findings_total'], W.MAX_FINDINGS, 'never less than what is listed')

    def test_the_fleet_list_holds_the_hosts_it_is_given_and_no_other(self):
        results = {
            'a': stored(findings=[{'id': 'CVE-2099-0401', 'sev': 'critical', 'app': 'x', 'version': '1', 'fixed_in': ''}], findings_total=1, counts={'critical': 1}),
            'b': stored(findings=[{'id': 'CVE-2099-0402', 'sev': 'low', 'app': 'x', 'version': '1', 'fixed_in': ''}], findings_total=1, counts={'low': 1}),
            'c': stored(findings=[{'id': 'CVE-2099-0499', 'sev': 'critical', 'app': 'x', 'version': '1', 'fixed_in': ''}], findings_total=1, counts={'critical': 1}),
            'd': 'not a result',
            'g': stored(findings=[{'id': 'CVE-2099-0498', 'sev': 'critical', 'app': 'x', 'version': '1', 'fixed_in': ''}], findings_total=1, counts={'critical': 1}),
        }
        devices = {'a': {'name': 'alpha', 'group': 'prod'}, 'b': {'name': 'bravo'}, 'd': {'name': 'delta'}, 'e': {'name': 'echo'}, 'f': 'not a host', 'g': 'a host that is not a map'}
        got = W.fleet_view(devices, results, 10)
        self.assertEqual([h['device_id'] for h in got['hosts']], ['a', 'b'], 'the most serious first; c is not in the set the caller may see, d and e have no result')
        self.assertEqual([f['id'] for f in got['findings']], ['CVE-2099-0401', 'CVE-2099-0402'])
        self.assertNotIn('CVE-2099-0499', json.dumps(got))
        self.assertNotIn('CVE-2099-0498', json.dumps(got), 'a host that is not a map is not a host, whatever result is stored under its id')
        self.assertEqual((got['hosts_total'], got['findings_total']), (2, 2))
        self.assertEqual((got['counts']['critical'], got['counts']['low']), (1, 1))
        self.assertEqual((got['coverage']['listed'], got['coverage']['checked'], got['coverage']['reasons']), (6, 2, {'no_catalog': 4}))
        self.assertEqual(got['hosts'][0]['name'], 'alpha')
        self.assertEqual(got['hosts'][0]['group'], 'prod')
        self.assertEqual(got['findings'][0]['host'], 'alpha')
        self.assertEqual(W.fleet_view({}, results, 10)['hosts'], [])

    def test_the_fleet_list_does_not_read_the_applications_of_any_host(self):
        class Watched(list):
            reads = 0

            def __iter__(self):
                type(self).reads += 1
                return super().__iter__()

        apps = Watched({'name': 'a%d' % i, 'state': 'checked'} for i in range(W.MAX_APPS))
        res = stored(apps=apps)
        got = W.fleet_view({'a': {'name': 'alpha'}}, {'a': res}, 10)
        self.assertEqual(len(got['hosts']), 1)
        self.assertEqual(Watched.reads, 0, 'the list of all hosts shows no application, so it does not read the eighty of each host')
        self.assertEqual(W.view_result(res, with_apps=False)['apps'], [])
        self.assertEqual(Watched.reads, 0)
        self.assertEqual(len(W.view_result(res)['apps']), W.MAX_APPS, 'the control: the host\'s own view reads them')
        self.assertEqual(Watched.reads, 1)

    def test_the_findings_of_all_hosts_are_merged_most_serious_first_and_cut_at_the_cap(self):
        results = {}
        devices = {}
        for i, sev in enumerate(('low', 'critical', 'medium', 'high')):
            results['h%d' % i] = stored(findings=[{'id': 'CVE-2099-%04d' % (500 + i), 'sev': sev, 'app': 'x', 'version': '1', 'fixed_in': ''},
                                                  {'id': 'CVE-2099-%04d' % (600 + i), 'sev': sev, 'app': 'x', 'version': '1', 'fixed_in': ''}], findings_total=2)
            devices['h%d' % i] = {'name': 'host %d' % i}
        got = W.fleet_view(devices, results, 5)
        self.assertEqual([f['sev'] for f in got['findings']], ['critical', 'critical', 'high', 'high', 'medium'])
        self.assertEqual(got['findings_total'], 8, 'the total is of all of them, not of what is listed')
        self.assertEqual(len(W.fleet_view(devices, results, 0)['findings']), 0)
        self.assertEqual(len(W.fleet_view(devices, results, -3)['findings']), 0)


class TestTheNvdAnswer(unittest.TestCase):
    def page(self, total, *records):
        return json.dumps({'resultsPerPage': 2000, 'startIndex': 0, 'totalResults': total, 'format': 'NVD_CVE', 'version': '2.0', 'timestamp': '2099-01-01T00:00:00.000',
                           'vulnerabilities': [{'cve': r} for r in records]}).encode()

    def test_a_page_is_read(self):
        total, items = W.parse_page(self.page(7, simple(versionEndExcluding='2.0'), simple(versionEndExcluding='3.0')))
        self.assertEqual((total, len(items)), (7, 2))
        self.assertEqual(items[0]['id'], 'CVE-2099-0001')
        self.assertEqual(W.parse_page(self.page(0)), (0, []))

    def test_what_is_not_a_page(self):
        good = json.loads(self.page(1, simple()))
        bad = [b'', b'not json', b'\xff\xfe', b'[]', b'null', b'5', b'"x"', json.dumps({**good, 'totalResults': True}).encode(), json.dumps({**good, 'totalResults': -1}).encode(),
               json.dumps({**good, 'totalResults': '1'}).encode(), json.dumps({**good, 'totalResults': 1.5}).encode(), json.dumps({**good, 'vulnerabilities': None}).encode(),
               json.dumps({**good, 'vulnerabilities': {}}).encode(), json.dumps({'message': 'Request forbidden'}).encode(), b'[' * 200000]
        for raw in bad:
            with self.subTest(raw=raw[:30]):
                with self.assertRaises(ValueError):
                    W.parse_page(raw)

    def test_a_record_that_is_not_a_map_is_left_out(self):
        raw = json.dumps({'totalResults': 4, 'vulnerabilities': [{'cve': simple()}, None, 5, 'x', {'cve': 'x'}, {'cve': None}, {}, {'cve': simple()}]}).encode()
        self.assertEqual(len(W.parse_page(raw)[1]), 2)


if __name__ == '__main__':
    unittest.main()
