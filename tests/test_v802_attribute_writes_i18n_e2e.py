#!/usr/bin/env python3
"""8.0.2: a placeholder, a title or an aria-label that a script sets after the page is drawn is translated.

The translation engine watched one thing after the first paint: nodes added to the page. A script that
writes `input.placeholder = '(inherit / none)'` or `button.title = 'Pin to favorites'` on an element that
is already there adds no node, so the new text stayed English in every language although the dictionary
holds it. The rendered census found three such strings on the Spanish pages alone (the RAG embedding key
box in app-ai.js, the stored-token boxes of Threat Intel and DNS) and the same code pattern sits in many
more places: the title of a favorite star, the "Reset to default" tooltip, the progress texts.

A second defect hid behind the first. The engine kept the FIRST English text of every attribute and
translated that one for good, so a script that wrote a second text would have had the first one's
translation put back over it. The engine now remembers what it wrote itself, and a value that is neither
the stored original nor its own last write is a new English text.

Measured in a real browser on a bare page that loads the engine's own source, the way a page of the
product does. The detector is shown the old engine (the attribute watch cut out of a copy of the source)
and must see the English stay.

Self-skips without playwright and chromium, like its siblings (RP_BROWSER_REQUIRE turns a skip into a
failure).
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
from i18n_engine import I18N_JS  # noqa: E402

try:
    from playwright.sync_api import sync_playwright
except ImportError:                                     # pragma: no cover
    sync_playwright = None

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><title>t</title></head><body>
<input id="static" placeholder="Password">
<input id="late" type="text">
<button id="star" title="Close dialog">x</button>
<div data-no-i18n><input id="kept" type="text"></div>
</body></html>"""

# Two progress texts and a placeholder that the dictionary holds; the test reads their translation from the
# engine (RPi18n.t), so a reworded German text does not break it.
FIRST = 'Reset to default'
SECOND = 'Pin to favorites'
PLACEHOLDER = '(inherit / none)'
UNKNOWN = 'No dictionary entry exists for this sentence 7431'

SETTLE = ("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(r, 60))))")

_STATE = {}


def setUpModule():
    if sync_playwright is None:
        browser_required.skip_or_fail('playwright not installed')
    pw = sync_playwright().start()
    try:
        browser = pw.chromium.launch()
    except Exception as exc:                            # pragma: no cover - environment
        pw.stop()
        browser_required.skip_or_fail('chromium cannot launch: %s' % str(exc)[:120])
    _STATE.update(pw=pw, browser=browser, src=I18N_JS.read_text(encoding='utf-8'))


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


def _attr(page, el_id, name):
    return page.evaluate("([i, n]) => document.getElementById(i).getAttribute(n)", [el_id, name])


def _t(page, text):
    return page.evaluate("s => RPi18n.t(s)", text)


@unittest.skipUnless(_GATE, SKIP_REASON)
class TestAttributesWrittenAfterThePageIsDrawn(unittest.TestCase):

    def setUp(self):
        self.page = _page('de')
        self.addCleanup(self.page.close)

    def test_control_an_attribute_in_the_markup_is_translated(self):
        want = _t(self.page, 'Password')
        self.assertNotEqual(want, 'Password', 'the dictionary has no German text for Password: the control is void')
        self.assertEqual(_attr(self.page, 'static', 'placeholder'), want)

    def test_the_texts_used_here_have_translations(self):
        for text in (FIRST, SECOND, PLACEHOLDER):
            self.assertNotEqual(_t(self.page, text), text, '%r has no German text, so this test measures nothing' % text)

    def test_a_placeholder_set_by_a_script_is_translated(self):
        self.page.evaluate("t => { document.getElementById('late').placeholder = t; }", PLACEHOLDER)
        self.page.evaluate(SETTLE)
        self.assertEqual(_attr(self.page, 'late', 'placeholder'), _t(self.page, PLACEHOLDER))

    def test_a_title_set_by_a_script_is_translated(self):
        self.page.evaluate("t => { document.getElementById('star').title = t; }", FIRST)
        self.page.evaluate(SETTLE)
        self.assertEqual(_attr(self.page, 'star', 'title'), _t(self.page, FIRST))

    def test_an_aria_label_set_by_a_script_is_translated(self):
        self.page.evaluate("t => document.getElementById('late').setAttribute('aria-label', t)", SECOND)
        self.page.evaluate(SETTLE)
        self.assertEqual(_attr(self.page, 'late', 'aria-label'), _t(self.page, SECOND))

    def test_a_second_text_is_not_overwritten_by_the_translation_of_the_first(self):
        """The favorite star writes 'Pin to favorites' and later 'Unpin from favorites' on the same
        button. The old original must not win."""
        self.page.evaluate("t => { document.getElementById('star').title = t; }", FIRST)
        self.page.evaluate(SETTLE)
        self.page.evaluate("t => { document.getElementById('star').title = t; }", SECOND)
        self.page.evaluate(SETTLE)
        self.assertEqual(_attr(self.page, 'star', 'title'), _t(self.page, SECOND))
        self.assertNotEqual(_attr(self.page, 'star', 'title'), _t(self.page, FIRST))

    def test_switching_the_language_translates_the_latest_text_and_english_restores_it(self):
        self.page.evaluate("t => { document.getElementById('star').title = t; }", FIRST)
        self.page.evaluate(SETTLE)
        self.page.evaluate("t => { document.getElementById('star').title = t; }", SECOND)
        self.page.evaluate(SETTLE)
        self.page.evaluate("RPi18n.setLang('fr', false)")
        self.page.evaluate(SETTLE)
        self.assertEqual(_attr(self.page, 'star', 'title'), _t(self.page, SECOND))
        self.assertNotEqual(_t(self.page, SECOND), SECOND)
        self.page.evaluate("RPi18n.setLang('en', false)")
        self.page.evaluate(SETTLE)
        self.assertEqual(_attr(self.page, 'star', 'title'), SECOND)

    def test_a_text_without_an_entry_is_left_as_written(self):
        self.page.evaluate("t => { document.getElementById('star').title = t; }", UNKNOWN)
        self.page.evaluate(SETTLE)
        self.assertEqual(_attr(self.page, 'star', 'title'), UNKNOWN)
        self.page.evaluate("RPi18n.setLang('es', false)")
        self.page.evaluate(SETTLE)
        self.assertEqual(_attr(self.page, 'star', 'title'), UNKNOWN)

    def test_an_element_marked_not_to_translate_is_left_alone(self):
        self.page.evaluate("t => { document.getElementById('kept').placeholder = t; }", PLACEHOLDER)
        self.page.evaluate(SETTLE)
        self.assertEqual(_attr(self.page, 'kept', 'placeholder'), PLACEHOLDER)

    def test_the_engine_settles_after_one_pass_and_does_not_chase_its_own_writes(self):
        """The observer is off while the engine writes, so its own setAttribute adds no record to chase.
        A second observer counts what happens after the script's write."""
        self.page.evaluate("""() => {
          window.__n = 0;
          new MutationObserver(m => { window.__n += m.length; })
            .observe(document.body, {attributes: true, subtree: true, attributeFilter: ['placeholder', 'title', 'aria-label']});
        }""")
        self.page.evaluate("t => { document.getElementById('late').placeholder = t; }", PLACEHOLDER)
        self.page.evaluate(SETTLE)
        first = self.page.evaluate("window.__n")
        self.page.wait_for_timeout(400)
        self.assertEqual(self.page.evaluate("window.__n"), first, 'the engine kept writing after its pass')
        self.assertLessEqual(first, 3)


@unittest.skipUnless(_GATE, SKIP_REASON)
class TestTheDetectorSeesTheOldEngine(unittest.TestCase):
    """The same scenario against a copy of the engine with the attribute watch cut out must keep the
    English, or the tests above could never have failed."""

    def test_without_the_attribute_watch_the_script_text_stays_english(self):
        src = _STATE['src']
        cut = src.replace(', attributes: true, attributeFilter: I18N_ATTRS', '')
        self.assertNotEqual(cut, src, 'the engine no longer holds the text this control cuts out: update the control')
        page = _page('de', cut)
        self.addCleanup(page.close)
        page.evaluate("t => { document.getElementById('late').placeholder = t; }", PLACEHOLDER)
        page.evaluate(SETTLE)
        self.assertEqual(_attr(page, 'late', 'placeholder'), PLACEHOLDER)
        self.assertNotEqual(_t(page, PLACEHOLDER), PLACEHOLDER)


if __name__ == '__main__':
    unittest.main()
