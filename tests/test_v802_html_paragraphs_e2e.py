#!/usr/bin/env python3
"""8.0.2: a paragraph marked data-i18n-html is translated whole, with its inline markup, through HTMLDICT.

A sentence that goes on around an <em>, a <strong> or a link cannot be translated one text node at a time ("Get alerts on your" / "own" / "webhook or email ..."): the order of the pieces
is the English order, and each piece needs a key of its own that no gate asks for. The Account page had five such hints and two Settings texts, all English in every language. The engine
reads an element with data-i18n-html the way it reads a page subtitle (the normalised innerHTML is the HTMLDICT key), skips the text nodes inside it, and puts the English back when the
language is English again.

Measured in a real browser on a bare page that loads the engine's own source. The detector is shown the old engine (the attribute no longer selects the element) and must see the English stay.

Self-skips without playwright and chromium, like its siblings (RP_BROWSER_REQUIRE turns a skip into a failure).
"""
import re
import sys
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import browser_required  # noqa: E402
from e2e_harness import SKIP_REASON, browser_available  # noqa: E402

_GATE = browser_available() or browser_required.required()
from i18n_engine import I18N_JS  # noqa: E402

try:
    from playwright.sync_api import sync_playwright
except ImportError:                                     # pragma: no cover
    sync_playwright = None

# the paragraph the Account page shows as its team-name hint; the key is the normalised markup, as the engine builds it
KEY = ('Your team name — used by the Tickets <strong>"My team\'s open tickets"</strong> view to group tickets assigned to your teammates. '
       'Everyone who types the same team name is on that team.')
PAGE = ('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>t</title></head><body>'
        '<p id="p" class="hint" data-i18n-html>' + KEY + '</p>'
        '<p id="plain" class="hint">Your team name</p>'
        '<p id="nokey" data-i18n-html>Delete <strong>Save</strong> now</p>'
        '<template id="t"><li id="late" data-i18n-html>' + KEY + '</li></template>'
        '</body></html>')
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


def _html(page, el_id):
    return page.evaluate("i => document.getElementById(i).innerHTML", el_id)


def _plain(html):
    return re.sub(r'<[^>]+>', '', html)


@unittest.skipUnless(_GATE, SKIP_REASON)
class TestAParagraphIsTranslatedWhole(unittest.TestCase):

    def test_the_paragraph_is_translated_with_its_markup(self):
        page = _page('de')
        self.addCleanup(page.close)
        got = _html(page, 'p')
        self.assertNotIn('Your team name', got, 'the English text is gone')
        self.assertIn('<strong>', got, 'the inline element is still there')
        self.assertIn('Teamname', got)

    def test_a_node_inside_it_is_not_translated_on_its_own(self):
        """The element is translated through its innerHTML; the text walk must not also translate the pieces and then be overwritten (or overwrite the whole)."""
        page = _page('de')
        self.addCleanup(page.close)
        first = _html(page, 'p')
        page.evaluate(SETTLE)
        page.wait_for_timeout(300)
        self.assertEqual(_html(page, 'p'), first, 'the paragraph does not change again after the first pass')

    def test_switching_back_to_english_restores_the_markup(self):
        page = _page('de')
        self.addCleanup(page.close)
        page.evaluate("RPi18n.setLang('en', false)")
        page.evaluate(SETTLE)
        self.assertEqual(_html(page, 'p'), KEY)

    def test_every_language_translates_it(self):
        for lang in ('zh', 'hi', 'es', 'ar', 'de', 'fr'):
            page = _page(lang)
            try:
                self.assertNotEqual(_html(page, 'p'), KEY, lang)
            finally:
                page.close()

    def test_a_paragraph_that_is_inserted_later_is_translated(self):
        """The two Settings texts sit in a <template> that the page clones when a pane opens."""
        page = _page('de')
        self.addCleanup(page.close)
        page.evaluate("() => { document.body.appendChild(document.getElementById('t').content.cloneNode(true)); }")
        page.evaluate(SETTLE)
        self.assertNotIn('Your team name', _html(page, 'late'))
        self.assertIn('<strong>', _html(page, 'late'))

    def test_a_marked_paragraph_without_a_key_stays_english_whole(self):
        """Its pieces ("Delete", "Save") have entries of their own; the text walk must not put them into a sentence the dictionary never translated."""
        page = _page('de')
        self.addCleanup(page.close)
        self.assertNotEqual(page.evaluate("s => RPi18n.t(s)", 'Save'), 'Save', 'the control word has a German text')
        self.assertEqual(_html(page, 'nokey'), 'Delete <strong>Save</strong> now')

    def test_an_element_without_the_attribute_is_left_to_the_text_walk(self):
        page = _page('de')
        self.addCleanup(page.close)
        self.assertEqual(_plain(_html(page, 'plain')), page.evaluate("s => RPi18n.t(s)", 'Your team name'))


@unittest.skipUnless(_GATE, SKIP_REASON)
class TestTheDetectorSeesTheOldEngine(unittest.TestCase):
    """The same page against a copy of the engine that no longer selects [data-i18n-html] must keep the English."""

    def test_without_the_attribute_the_paragraph_stays_english(self):
        src = _STATE['src']
        cut = src.replace(".page-subtitle, [data-i18n-html]", ".page-subtitle", 1)
        self.assertNotEqual(cut, src, 'the engine no longer holds the text this control cuts out: update the control')
        page = _page('de', cut)
        self.addCleanup(page.close)
        self.assertIn('Your team name', _html(page, 'p'))


if __name__ == '__main__':
    unittest.main()
