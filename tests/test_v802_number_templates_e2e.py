#!/usr/bin/env python3
"""8.0.2: the engine translates a text that carries a number through a template, in a real browser.

"15 hosts offline" is not a dictionary key (the count changes), so it stayed English in every language: it is the most common English text on a
translated Home page and on the pages' count strips. The engine cuts the numbers out in order ("{1} hosts offline"), looks the rest up in NUMDICT and
puts the same digits into the translation, which may move them ("5 个中有 3 个生效"). Measured on a bare page that loads the engine's own source:

  * a text with a template is translated in all six languages, digits unchanged ("1.104 GB/day", "02:30");
  * a translation that puts the numbers in another order is filled the right way round;
  * a text that has a number and no template, and a text without a number, are left alone;
  * a text a script writes later, and an attribute, are translated too;
  * switching back to English restores the exact English text.

The expected texts are read from NUMDICT itself, so a reworded translation does not break this file. The control is the old engine: a copy of the
source with the lookup cut out must keep the English.

Self-skips without playwright and chromium, like its siblings (RP_BROWSER_REQUIRE turns a skip into a failure).
"""
import sys
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import browser_required  # noqa: E402
from e2e_harness import SKIP_REASON, browser_available  # noqa: E402

# RP_BROWSER_REQUIRE turns "no browser here" from a silent pass into a failure, so it is part of the class condition
# (tests/test_ci_green_parity.py holds the shape).
_GATE = browser_available() or browser_required.required()
import test_v802_number_templates_i18n as nt  # noqa: E402
from i18n_engine import I18N_JS  # noqa: E402

try:
    from playwright.sync_api import sync_playwright
except ImportError:                                     # pragma: no cover
    sync_playwright = None

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>t</title></head><body>
<p id="offline">15 hosts offline</p>
<p id="one">1 host offline</p>
<p id="sel">0 of 14 selected</p>
<p id="active">3 active of 5</p>
<p id="rate">1.104 GB/day</p>
<p id="cron">Mondays at 02:30</p>
<p id="nothing">7 gadgets frobnicated</p>
<p id="plain">Settings</p>
<p id="late"></p>
<p id="attr" title="2 hosts affected">x</p>
<p id="cve">CVE Findings: gitea.lab</p>
<p id="inv">Investigate: CVE findings</p>
<p id="note">Note: nothing here</p>
</body></html>"""

_STATE = {}
SETTLE = "() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(r, 60))))"


def setUpModule():
    if sync_playwright is None:
        browser_required.skip_or_fail('playwright not installed')
    if not nt.NODE:
        raise unittest.SkipTest('node is not installed')
    pw = sync_playwright().start()
    try:
        browser = pw.chromium.launch()
    except Exception as exc:                            # pragma: no cover - environment
        pw.stop()
        browser_required.skip_or_fail('chromium cannot launch: %s' % str(exc)[:120])
    _STATE.update(pw=pw, browser=browser, src=I18N_JS.read_text(encoding='utf-8'), table=nt.load(), pref=nt.load('PREFDICT'))


def tearDownModule():
    for k in ('browser', 'pw'):
        try:
            _STATE[k].close() if k == 'browser' else _STATE[k].stop()
        except Exception:                               # pragma: no cover
            pass


def _page(lang='de', src=None):
    page = _STATE['browser'].new_page()
    page.set_content(PAGE)
    page.add_script_tag(content=src if src is not None else _STATE['src'])
    page.evaluate("l => RPi18n.setLang(l, false)", lang)
    page.evaluate(SETTLE)
    return page


def _text(page, el_id):
    return page.evaluate("i => document.getElementById(i).textContent", el_id)


def _fill(lang, key, *digits):
    out = _STATE['table'][key][lang]
    for i, d in enumerate(digits, 1):
        out = out.replace('{%d}' % i, d)
    return out


@unittest.skipUnless(_GATE, SKIP_REASON)
class TestNumberTemplatesInTheBrowser(unittest.TestCase):

    def test_control_the_dictionary_holds_what_these_tests_read(self):
        for key in ('{1} hosts offline', '{1} host offline', '{1} of {2} selected', '{1} active of {2}', '{1} GB/day', 'Mondays at {1}:{2}', '{1} hosts affected'):
            self.assertIn(key, _STATE['table'], '%r is not in NUMDICT: this test measures nothing' % key)

    def test_a_count_text_is_translated_in_every_language(self):
        for lang in nt.LANGS:
            page = _page(lang)
            try:
                self.assertEqual(_text(page, 'offline'), _fill(lang, '{1} hosts offline', '15'), lang)
                self.assertEqual(_text(page, 'one'), _fill(lang, '{1} host offline', '1'), lang)
                self.assertEqual(_text(page, 'sel'), _fill(lang, '{1} of {2} selected', '0', '14'), lang)
                self.assertNotEqual(_text(page, 'offline'), '15 hosts offline', '%s stayed English' % lang)
            finally:
                page.close()

    def test_the_digits_are_kept_exactly(self):
        page = _page('de')
        try:
            self.assertEqual(_text(page, 'rate'), _fill('de', '{1} GB/day', '1.104'))
            self.assertIn('1.104', _text(page, 'rate'))
            self.assertEqual(_text(page, 'cron'), _fill('de', 'Mondays at {1}:{2}', '02', '30'))
            self.assertIn('02:30', _text(page, 'cron'))
        finally:
            page.close()

    def test_a_translation_that_moves_the_numbers_is_filled_the_right_way_round(self):
        row = _STATE['table']['{1} active of {2}']
        moved = [l for l in nt.LANGS if row[l].index('{1}') > row[l].index('{2}')]
        self.assertTrue(moved, 'no language puts {2} first in "{1} active of {2}": pick another template for this control')
        page = _page(moved[0])
        try:
            self.assertEqual(_text(page, 'active'), _fill(moved[0], '{1} active of {2}', '3', '5'))
            self.assertTrue(_text(page, 'active').index('5') < _text(page, 'active').index('3'), 'the 5 should come first in %s' % moved[0])
        finally:
            page.close()

    def test_a_text_without_a_template_and_a_text_without_a_number_are_left_alone(self):
        page = _page('fr')
        try:
            self.assertEqual(_text(page, 'nothing'), '7 gadgets frobnicated')
        finally:
            page.close()

    def test_a_text_a_script_writes_later_is_translated(self):
        page = _page('es')
        try:
            page.evaluate("() => { document.getElementById('late').textContent = '7 hosts offline'; }")
            page.evaluate(SETTLE)
            self.assertEqual(_text(page, 'late'), _fill('es', '{1} hosts offline', '7'))
        finally:
            page.close()

    def test_an_attribute_is_translated(self):
        page = _page('de')
        try:
            self.assertEqual(page.evaluate("() => document.getElementById('attr').getAttribute('title')"), _fill('de', '{1} hosts affected', '2'))
        finally:
            page.close()

    def test_english_restores_the_exact_text(self):
        page = _page('de')
        try:
            page.evaluate("() => RPi18n.setLang('en', false)")
            page.evaluate(SETTLE)
            self.assertEqual(_text(page, 'offline'), '15 hosts offline')
            self.assertEqual(_text(page, 'rate'), '1.104 GB/day')
            self.assertEqual(page.evaluate("() => document.getElementById('attr').getAttribute('title')"), '2 hosts affected')
        finally:
            page.close()


@unittest.skipUnless(_GATE, SKIP_REASON)
class TestLabelAndNameInTheBrowser(unittest.TestCase):
    """A dialog title is a fixed label and a name: the label is translated, the name is kept (PREFDICT)."""

    def test_the_label_is_translated_and_the_name_kept_in_every_language(self):
        for lang in nt.LANGS:
            page = _page(lang)
            try:
                want = _STATE['pref']['CVE Findings: '][lang] + 'gitea.lab'
                self.assertEqual(_text(page, 'cve'), want, lang)
                self.assertTrue(_text(page, 'cve').endswith('gitea.lab'))
                self.assertNotEqual(_text(page, 'cve'), 'CVE Findings: gitea.lab', '%s stayed English' % lang)
            finally:
                page.close()

    def test_a_known_rest_is_translated_too(self):
        page = _page('de')
        try:
            rest = page.evaluate("() => RPi18n.t('CVE findings')")
            self.assertNotEqual(rest, 'CVE findings', 'CVE findings has no German text: this control measures nothing')
            self.assertEqual(_text(page, 'inv'), _STATE['pref']['Investigate: ']['de'] + rest)
        finally:
            page.close()

    def test_a_text_with_a_label_that_is_not_in_the_table_is_left_alone(self):
        page = _page('fr')
        try:
            self.assertEqual(_text(page, 'note'), 'Note: nothing here')
        finally:
            page.close()

    def test_english_restores_the_exact_text(self):
        page = _page('es')
        try:
            page.evaluate("() => RPi18n.setLang('en', false)")
            page.evaluate(SETTLE)
            self.assertEqual(_text(page, 'cve'), 'CVE Findings: gitea.lab')
        finally:
            page.close()

    def test_without_the_lookup_the_label_stays_english(self):
        src = _STATE['src']
        cut = src.replace("return _translateNumbers(src) || _translatePrefix(src) || _translateSlots(src) || src;", "return _translateNumbers(src) || _translateSlots(src) || src;")
        self.assertNotEqual(cut, src, 'the engine no longer holds the text this control cuts out: update the control')
        page = _page('de', cut)
        try:
            self.assertEqual(_text(page, 'cve'), 'CVE Findings: gitea.lab')
        finally:
            page.close()


@unittest.skipUnless(_GATE, SKIP_REASON)
class TestTheDetectorSeesTheOldEngine(unittest.TestCase):
    """The same page against a copy of the engine with the template lookup cut out keeps the English, or the tests above could never have failed."""

    def test_without_the_lookup_the_count_text_stays_english(self):
        src = _STATE['src']
        cut = src.replace("return _translateNumbers(src) || _translatePrefix(src) || _translateSlots(src) || src;", "return _translatePrefix(src) || _translateSlots(src) || src;")
        self.assertNotEqual(cut, src, 'the engine no longer holds the text this control cuts out: update the control')
        page = _page('de', cut)
        try:
            self.assertEqual(_text(page, 'offline'), '15 hosts offline')
        finally:
            page.close()


if __name__ == '__main__':
    unittest.main()
