#!/usr/bin/env python3
"""8.0.2 (G20): the Application CVEs section of the host drawer (`app-winappcve.js`), run under node against answers of the real shape, and what it needs from the rest of the page.

The page is the one place where "no CVE found" could be read as "clean", so what it says is held here: it never says none were found without saying how much was checked, it says
nothing about vulnerabilities for a host of which nothing could be checked, and a record that was not matched is counted on the page and not hidden. Everything a host wrote (an
application name, a version) and everything the server says about the NVD goes into the page through escHtml, a link to the NVD is made only of an id that looks like one, and every
sentence is in the dictionary in six languages.
"""
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
sys.path.insert(0, str(_HERE))
from i18n_engine import dict_rows  # noqa: E402
from srcpin import js_function  # noqa: E402

_JS = _ROOT / 'server' / 'html' / 'static' / 'js'
_SRC = (_JS / 'app-winappcve.js').read_text(encoding='utf-8')
_APP = (_JS / 'app.js').read_text(encoding='utf-8')
_HTML = (_ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
_NODE = shutil.which('node')
_TMP = []

# every sentence the section writes that is not a name, a number or a CVE id: the key of the dictionary is the sentence as written
SENTENCES = [
    'Application CVEs',
    'The CVEs the NVD lists for the Windows applications on this host that this server can tell apart. It is for information only: it raises no alert and adds nothing to the alerts inbox.',
    'Applications checked',
    'not in the list of applications this check knows',
    'without a version this check can read',
    'waiting for the first download from the NVD',
    'Last NVD download',
    'None of the applications on this host could be checked, so nothing is said about their vulnerabilities.',
    'None found in the applications that could be checked.',
    'Records that could not be matched, because they depend on something this check does not read or give no version range:',
    'The last download from the NVD failed. The results come from the last answer that was received.',
    'The first result for this host is not ready yet. It is worked out about once an hour.',
    'The list of applications is cut: the host has more applications than it sent.',
    'No version',
    'Waiting for NVD data',
    'Known applications on this host',
    'The list is cut: this host has more findings than are listed here.',
    'Fixed in',
    # words that were in the dictionary before and are used here
    'Critical', 'High', 'Medium', 'Low', 'Unknown', 'Checked', 'CVEs', 'Documentation',
]
NEW = 18          # the first NEW sentences of the list are the ones this change added to the dictionary
LANGS = ('zh', 'hi', 'es', 'ar', 'de', 'fr')


class TestWhatThePageNeedsFromTheRest(unittest.TestCase):
    def test_the_module_is_fetched_when_a_drawer_opens(self):
        lazy = re.search(r"const _LAZY_NON_PAGE_MODULES = \[([^\]]*)\]", _APP).group(1)
        self.assertIn("'app-winappcve.js'", lazy)
        self.assertEqual(lazy.count("'app-winappcve.js'"), 1, 'listed once: a second entry would load the file twice')
        self.assertRegex(_APP, r"_loadJsModule\('app-winappcve\.js'\)\.then\(\(\) => \{ if \(typeof loadDrawerWinAppCve === 'function'\) loadDrawerWinAppCve\(id\); \}\)")
        self.assertNotIn('app-winappcve.js', ''.join(re.findall(r"_LAZY_PAGE_MODULES = \{.*?\n\};", _APP, re.S)), 'not also page-scoped: it would load twice')
        self.assertNotRegex(_HTML, r'<script[^>]*app-winappcve\.js', 'not an eager script of index.html either')

    def test_the_markup_has_what_the_module_fills_once_each(self):
        ids = set(re.findall(r"getElementById\('(drawer-winappcve-[a-z]+)'\)", _SRC))
        self.assertEqual(ids, {'drawer-winappcve-section', 'drawer-winappcve-when', 'drawer-winappcve-note', 'drawer-winappcve-list', 'drawer-winappcve-apps', 'drawer-winappcve-appshead'})
        for i in ids:
            self.assertEqual(len(re.findall(r'id="%s"' % i, _HTML)), 1, i)
        self.assertRegex(_HTML, r'<div class="drawer-section mt-16" id="drawer-winappcve-section" hidden>')
        self.assertIn('id="drawer-winappcve-doc"', _HTML)

    def test_the_section_is_in_the_drawer_and_not_in_the_container_of_the_page(self):
        section = _HTML.index('id="drawer-winappcve-section"')
        self.assertLess(_HTML.index('id="drawer-browserext-section"'), section)
        self.assertGreater(_HTML.index('id="drawer-services-section"'), section)

    def test_the_two_lists_are_capped_and_scroll_inside_their_box(self):
        block = _HTML[_HTML.index('id="drawer-winappcve-section"'):_HTML.index('id="drawer-services-section"')]
        for ident in ('drawer-winappcve-list', 'drawer-winappcve-apps'):
            with self.subTest(list=ident):
                tag = re.search(r'<div id="%s" class="([^"]*)"' % ident, block)
                self.assertTrue(tag, ident)
                self.assertRegex(tag.group(1), r'(^| )scroll-cap(-sm|-lg)?( |$)', 'a list of a variable number of rows is capped and scrolls inside its box (up to 300 findings and 80 applications)')

    def test_the_documentation_link_lands_on_a_heading_of_the_guide(self):
        href = re.search(r'id="drawer-winappcve-doc"', _HTML)
        self.assertTrue(href)
        link = re.search(r'<a href="(docs/cve\.md)#([a-z-]+)" id="drawer-winappcve-doc"', _HTML)
        self.assertTrue(link, 'the link is to a heading of docs/cve.md')
        headings = {re.sub(r'[^a-z0-9 -]', '', h.lower()).strip().replace(' ', '-') for h in re.findall(r'^#+ (.*)$', (_ROOT / 'docs' / 'cve.md').read_text(encoding='utf-8'), re.M)}
        self.assertIn(link.group(2), headings)

    def test_no_inline_handler_and_no_inline_style_in_the_module_or_its_markup(self):
        self.assertNotRegex(_SRC, r'\bon[a-z]+\s*=\s*["\']')
        self.assertNotRegex(_SRC, r'style\s*=\s*["\']')
        block = _HTML[_HTML.index('id="drawer-winappcve-section"'):_HTML.index('id="drawer-services-section"')]
        self.assertNotRegex(block, r'\bon[a-z]+\s*=\s*["\']')
        self.assertNotRegex(block, r'style\s*=\s*["\']')
        self.assertNotIn('data-action', _SRC, 'a section that only reads has no button to click')

    def test_every_interpolation_is_a_table_a_number_or_escaped(self):
        safe = re.compile(r"^(escHtml\(|label$|cls$|href$|fix$|meta$|_wcNum\(|_wcCveHtml\(|_wcFindingHtml|_wcAppHtml|timeAgoHtml\(|_WC_WHY\[k\]$|html$|cls \? ' ' \+ cls : ''$|"
                          r"String\(|text\b)")
        for m in re.finditer(r'\$\{([^{}]*(?:\{[^{}]*\}[^{}]*)*)\}', _SRC):
            expr = m.group(1).strip()
            with self.subTest(expr=expr[:60]):
                self.assertRegex(expr, safe)

    def test_the_words_the_server_sends_are_looked_up_as_their_own_key(self):
        self.assertIn('hasOwnProperty.call(table, key)', _SRC)
        self.assertNotIn('innerHTML +=', _SRC)

    def test_every_sentence_is_in_the_dictionary_in_six_languages_and_written_as_the_dictionary_has_it(self):
        rows = dict_rows((_JS / 'i18n.js').read_text(encoding='utf-8'))
        for text in SENTENCES:
            with self.subTest(text=text[:60]):
                self.assertIn(text, rows)
                self.assertEqual(set(LANGS) - set(rows[text]), set())
        written = _SRC + _HTML[_HTML.index('id="drawer-winappcve-section"'):_HTML.index('id="drawer-services-section"')]
        for text in SENTENCES[:NEW]:
            self.assertIn(text, written, 'the sentence of the dictionary is in the page: a reworded sentence would leave the translation behind')

    def test_the_translations_are_written_in_the_scripts_of_their_languages(self):
        script = {'zh': r'[\u4e00-\u9fff]', 'hi': r'[\u0900-\u097f]', 'ar': r'[\u0600-\u06ff]'}
        raw = (_JS / 'i18n.js').read_text(encoding='utf-8')
        for text in SENTENCES[:NEW]:
            line = next(ln for ln in raw.splitlines() if ln.strip().startswith('"' + text + '":'))
            for lang, pattern in script.items():
                value = re.search(r'"%s":\s*"((?:[^"\\]|\\.)*)"' % lang, line).group(1)
                with self.subTest(text=text[:40], lang=lang):
                    self.assertRegex(value, pattern)
            for lang in ('es', 'de', 'fr'):
                value = re.search(r'"%s":\s*"((?:[^"\\]|\\.)*)"' % lang, line).group(1)
                self.assertNotEqual(value, text, f'{lang} is not English left as it was')
                self.assertTrue(value.strip())

    def test_no_dictionary_entry_of_the_page_is_cut_short(self):
        raw = (_JS / 'i18n.js').read_text(encoding='utf-8')
        for text in SENTENCES[:NEW]:
            line = next(ln for ln in raw.splitlines() if ln.strip().startswith('"' + text + '":'))
            if text.endswith(('.', ':')):
                for lang in ('de', 'es', 'fr'):
                    value = re.search(r'"%s":\s*"((?:[^"\\]|\\.)*)"' % lang, line).group(1)
                    self.assertTrue(value.rstrip().endswith(('.', ':', '\u3002', '\uff1a')), (lang, value[-20:]))


@unittest.skipUnless(_NODE, 'node not installed')
class TestThePage(unittest.TestCase):
    EVIL = '<img src=x onerror=alert(1)>'

    @classmethod
    def setUpClass(cls):
        one = re.search(r'^function escHtml\(s\) \{.*\}$', _APP, re.M).group(0)
        safe = js_function(_APP, '_safeHttpHref')
        cls.script = (
            "const window = {location: {origin: 'https://rp.example.invalid'}};\n"
            "const timeAgoHtml = t => '<time>' + t + '</time>';\n"
            "const els = {}; const el = id => els[id] || (els[id] = {hidden: false, innerHTML: '', value: '', checked: false});\n"
            "const document = {getElementById: el};\n"
            "let answers = {}, calls = [], delays = {}; async function api(m, p) { calls.push(p); if (delays[p]) await delays[p](); return p in answers ? answers[p] : null; }\n"
            "var _drawerDeviceId = 'w1'; var _drawerDeviceData = {os: 'Windows 11 Pro'};\n" + one + "\n" + safe + "\n" + _SRC + "\n")

    def run_js(self, tail):
        d = Path(tempfile.mkdtemp(prefix='rp-wcve-js-'))
        _TMP.append(d)
        f = d / 'run.js'
        f.write_text(self.script + tail)
        r = subprocess.run([_NODE, str(f)], capture_output=True, text=True, timeout=60)
        shutil.rmtree(d, ignore_errors=True)
        if r.returncode != 0:
            raise AssertionError('node failed: ' + r.stderr[-900:])
        return json.loads(r.stdout)

    def show(self, answer, os_name='Windows 11 Pro', path='/devices/w1/winapp-cves'):
        got = self.run_js("(async () => { _drawerDeviceData = {os: %s}; answers[%s] = %s; await loadDrawerWinAppCve('w1'); console.log(JSON.stringify({calls, "
                          "sec: el('drawer-winappcve-section').hidden, when: el('drawer-winappcve-when').innerHTML, note: el('drawer-winappcve-note').innerHTML, "
                          "list: el('drawer-winappcve-list').innerHTML, apps: el('drawer-winappcve-apps').innerHTML, head: el('drawer-winappcve-appshead').hidden})); })();"
                          % (json.dumps(os_name), json.dumps(path), json.dumps(answer)))
        return got

    @staticmethod
    def result(**kw):
        base = {'at': 1, 'feed_at': 1700000000, 'name': 'w1', 'cut': False, 'listed': 5, 'checked': 2, 'not_checked': 3, 'reasons': {'no_catalog': 2, 'no_version': 1},
                'apps': [{'name': '7-Zip 23.01 (x64)', 'label': '7-Zip', 'state': 'checked', 'version': '23.01', 'cves': 2, 'left_out': 0, 'feed_at': 1700000000, 'feed_error': False},
                         {'name': 'Google Chrome', 'label': 'Google Chrome', 'state': 'no_version', 'version': 'Beta 3', 'cves': 0, 'left_out': 0, 'feed_at': None, 'feed_error': False}],
                'findings': [{'id': 'CVE-2099-0001', 'sev': 'critical', 'app': '7-Zip 23.01 (x64)', 'version': '23.01', 'fixed_in': '24.07'},
                             {'id': 'CVE-2099-0002', 'sev': 'low', 'app': '7-Zip 23.01 (x64)', 'version': '23.01', 'fixed_in': ''}],
                'findings_total': 2, 'counts': {'critical': 1, 'high': 0, 'medium': 0, 'low': 1, 'unknown': 0}, 'left_out': {'conditional': 0, 'unversioned': 0, 'unreadable': 0}}
        base.update(kw)
        return base

    def ready(self, result=None, feed=None):
        return {'ok': True, 'device_id': 'w1', 'windows': True, 'state': 'ready', 'result': result or self.result(), 'feed': feed or {'last_error': ''}}

    def test_the_findings_are_listed_with_a_link_to_the_nvd_and_the_fix(self):
        got = self.show(self.ready())
        self.assertFalse(got['sec'])
        self.assertEqual(got['calls'], ['/devices/w1/winapp-cves'])
        self.assertIn('<a href="https://nvd.nist.gov/vuln/detail/CVE-2099-0001" target="_blank" rel="noopener noreferrer" class="mono-12" data-no-i18n>CVE-2099-0001</a>', got['list'])
        self.assertIn('<span class="patch-badge crit">Critical</span>', got['list'])
        self.assertIn('<span class="patch-badge">Low</span>', got['list'])
        self.assertIn('<span class="hint">Fixed in</span> <span data-no-i18n>24.07</span>', got['list'])
        self.assertEqual(got['list'].count('<span class="hint">Fixed in</span>'), 1, 'a finding with no fix names none')
        self.assertLess(got['list'].index('CVE-2099-0001'), got['list'].index('CVE-2099-0002'), 'the order the server gave')

    def test_how_much_was_checked_is_said_beside_the_counts_and_the_time_of_the_download(self):
        got = self.show(self.ready())
        self.assertIn('<span class="hint">Applications checked</span> <span class="fw-500" data-no-i18n>2 / 5</span>', got['when'])
        self.assertIn('<span class="patch-badge crit"><span data-no-i18n>1</span> <span>Critical</span></span>', got['when'])
        self.assertIn('<span class="patch-badge"><span data-no-i18n>1</span> <span>Low</span></span>', got['when'])
        self.assertNotIn('>High<', got['when'], 'a severity with none is not drawn')
        self.assertIn('<span class="hint">Last NVD download</span> <time>1700000000</time>', got['when'])

    def test_what_was_not_checked_is_said_with_its_reason_and_its_count(self):
        got = self.show(self.ready())
        self.assertIn('<div class="hint"><span class="fw-500" data-no-i18n>2</span> <span>not in the list of applications this check knows</span></div>', got['note'])
        self.assertIn('<div class="hint"><span class="fw-500" data-no-i18n>1</span> <span>without a version this check can read</span></div>', got['note'])
        self.assertNotIn('waiting for the first download', got['note'])
        self.assertNotIn('None found', got['note'], 'there are findings')

    def test_none_found_is_only_said_of_what_was_checked_and_with_the_numbers_beside_it(self):
        clean = self.result(findings=[], findings_total=0, counts={}, apps=[])
        got = self.show(self.ready(clean))
        self.assertIn('None found in the applications that could be checked.', got['note'])
        self.assertIn('2 / 5', got['when'])
        self.assertEqual(got['list'], '')

    def test_a_host_of_which_nothing_could_be_checked_gets_no_none_found(self):
        nothing = self.result(checked=0, not_checked=5, reasons={'no_feed': 3, 'no_catalog': 2}, findings=[], findings_total=0, counts={}, apps=[])
        got = self.show(self.ready(nothing))
        self.assertIn('None of the applications on this host could be checked, so nothing is said about their vulnerabilities.', got['note'])
        self.assertNotIn('None found', got['note'])
        self.assertNotIn('None found', got['when'] + got['list'])
        self.assertIn('0 / 5', got['when'])
        self.assertIn('<span>waiting for the first download from the NVD</span>', got['note'])

    def test_the_records_that_were_not_matched_are_counted_on_the_page(self):
        left = self.result(left_out={'conditional': 2, 'unversioned': 1, 'unreadable': 4})
        got = self.show(self.ready(left))
        self.assertIn('<div class="hint"><span>Records that could not be matched, because they depend on something this check does not read or give no version range:</span> '
                      '<span class="fw-500" data-no-i18n>7</span></div>', got['note'])
        self.assertNotIn('Records that could not be matched', self.show(self.ready())['note'], 'none left out: nothing said')

    def test_a_cut_list_of_applications_and_a_cut_list_of_findings_say_so(self):
        got = self.show(self.ready(self.result(cut=True, findings_total=300, findings=self.result()['findings'])))
        self.assertIn('The list of applications is cut: the host has more applications than it sent.', got['note'])
        self.assertIn('<div class="hint">The list is cut: this host has more findings than are listed here.</div>', got['list'])
        whole = self.show(self.ready())
        self.assertNotIn('is cut', whole['note'] + whole['list'])

    def test_a_download_that_failed_is_said_with_its_reason_and_the_results_stay(self):
        got = self.show(self.ready(feed={'last_error': 'the NVD answered HTTP 503'}))
        self.assertIn('<span>The last download from the NVD failed. The results come from the last answer that was received.</span> <span data-no-i18n>the NVD answered HTTP 503</span>', got['note'])
        self.assertIn('CVE-2099-0001', got['list'])
        self.assertNotIn('The last download from the NVD failed', self.show(self.ready())['note'])

    def test_the_applications_of_the_catalog_are_listed_with_their_state(self):
        got = self.show(self.ready())
        self.assertFalse(got['head'])
        self.assertIn('<span class="patch-badge ok">Checked</span> <span class="hint">CVEs</span> <span class="fw-500" data-no-i18n>2</span>', got['apps'])
        self.assertIn('<span class="patch-badge">No version</span>', got['apps'])
        self.assertIn('Beta 3', got['apps'], 'the version as the host wrote it')
        waiting = self.result(apps=[{'name': 'WinSCP', 'label': 'WinSCP', 'state': 'no_feed', 'version': '6.3', 'cves': 0, 'left_out': 0}])
        self.assertIn('<span class="patch-badge">Waiting for NVD data</span>', self.show(self.ready(waiting))['apps'])
        none = self.show(self.ready(self.result(apps=[])))
        self.assertTrue(none['head'], 'no heading over nothing')

    def test_a_host_with_a_list_and_no_result_yet_is_told_when_it_is_worked_out(self):
        got = self.show({'ok': True, 'device_id': 'w1', 'windows': True, 'state': 'pending', 'result': None, 'feed': {}})
        self.assertFalse(got['sec'])
        self.assertIn('The first result for this host is not ready yet. It is worked out about once an hour.', got['note'])
        self.assertEqual((got['when'], got['list'], got['apps']), ('', '', ''))
        self.assertTrue(got['head'])

    def test_the_section_stays_hidden_for_a_host_with_no_list_for_an_error_and_for_what_is_not_an_answer(self):
        for answer in ({'ok': True, 'state': 'none', 'result': None, 'windows': False}, {'error': 'Host not found'}, None, {'ok': True, 'state': 'ready'}, {'state': 'bogus'}, 'x', 5):
            with self.subTest(answer=str(answer)[:40]):
                got = self.show(answer)
                self.assertTrue(got['sec'] if answer != {'ok': True, 'state': 'ready'} else True)
        got = self.show({'ok': True, 'state': 'ready'})
        self.assertFalse(got['sec'], 'ready with no result is treated as the one that is not ready yet')

    def test_a_host_that_is_not_a_windows_one_makes_no_request(self):
        got = self.show(self.ready(), os_name='Ubuntu 24.04')
        self.assertEqual(got['calls'], [])
        self.assertTrue(got['sec'])
        got = self.show(self.ready(), os_name='')
        self.assertEqual(got['calls'], [])

    def test_a_late_answer_for_another_host_is_dropped(self):
        got = self.run_js("(async () => { answers['/devices/w1/winapp-cves'] = %s; delays['/devices/w1/winapp-cves'] = () => new Promise(r => setTimeout(r, 30)); "
                          "const first = loadDrawerWinAppCve('w1'); _drawerDeviceId = 'w2'; await first; console.log(JSON.stringify({sec: el('drawer-winappcve-section').hidden, list: el('drawer-winappcve-list').innerHTML})); })();"
                          % json.dumps(self.ready()))
        self.assertTrue(got['sec'])
        self.assertEqual(got['list'], '')

    def test_hostile_text_never_becomes_markup(self):
        evil = self.EVIL
        result = self.result(apps=[{'name': evil, 'label': evil, 'state': 'bogus', 'version': evil, 'cves': 1, 'left_out': 0}],
                             findings=[{'id': evil, 'sev': 'constructor', 'app': evil, 'version': evil, 'fixed_in': evil},
                                       {'id': 'CVE-2099-0003" onmouseover="x', 'sev': '__proto__', 'app': 'a', 'version': '1', 'fixed_in': ''},
                                       {'id': 'CVE-2099-0004', 'sev': 'toString', 'app': 'a', 'version': '1', 'fixed_in': '1.0<b>'}],
                             findings_total=3)
        got = self.show(self.ready(result, feed={'last_error': evil}))
        for part in ('list', 'apps', 'note', 'when'):
            with self.subTest(part=part):
                self.assertNotIn('<img', got[part])
                self.assertNotIn('onmouseover="', got[part], 'a quote in a name is &quot;, so it cannot end an attribute')
        self.assertIn('&lt;img src=x onerror=alert(1)&gt;', got['list'])
        self.assertEqual(got['list'].count('<a '), 1, 'only the id that looks like a CVE id is a link')
        self.assertNotIn('function', got['list'] + got['apps'])
        self.assertNotIn('[object', got['list'] + got['apps'])
        self.assertEqual(got['list'].count('>Unknown<'), 3, 'a severity that is not one of the five is Unknown, whatever object property it is')
        self.assertIn('No version', got['apps'].replace('Waiting for NVD data', 'No version'), 'a state that is not one of the three reads as a state the page has a word for')
        self.assertIn('&lt;b&gt;', got['list'])

    def test_numbers_of_the_wrong_kind_are_zero_and_not_nan(self):
        odd = self.result(checked='x', listed=None, counts={'critical': 'x', 'high': None, 'low': 1.5}, reasons={'no_catalog': 'x', 'no_version': float('inf')} if False else {'no_catalog': 'x'},
                          left_out={'conditional': 'x'}, findings=[], findings_total=0, apps=[])
        got = self.show(self.ready(odd))
        text = got['when'] + got['note']
        self.assertNotIn('NaN', text)
        self.assertNotIn('undefined', text)
        self.assertNotIn('[object', text)


if __name__ == '__main__':
    unittest.main()
