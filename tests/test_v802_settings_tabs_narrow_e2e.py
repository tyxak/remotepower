#!/usr/bin/env python3
"""8.0.2: a Settings tab holds its label at phone width in every language.

The narrow stylesheet gave every `.settings-tab` `flex: 1 1 30%` and `min-width: 100px`. An explicit `min-width` replaces the automatic minimum of a flex item (the width of its
text), and the label does not wrap (`white-space: nowrap`), so a label wider than the button drew past its edge: "Ignorierte Elemente" and "Benachrichtigungen" by 6 and 8 px in German,
"Moniteur de boîte mail" and "Paramètres des alertes" by 22 and 19 px in French, at 390 px. English fitted, which is why no walk in English saw it.

Measured in a real browser on a bare page: the real strip (cut out of index.html), the real stylesheet and the real engine, one language at a time. The detector is shown a button that is
too narrow for its label and must flag it.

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

_HTML = _HERE.parent / 'server' / 'html'
_CSS = _HTML / 'static' / 'css' / 'styles.css'
LANGS = ('en', 'de', 'fr', 'es', 'ar', 'zh', 'hi')
WIDTHS = (390, 360)
SETTLE = ("() => new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => setTimeout(r, 60))))")
MEASURE = ("() => Array.from(document.querySelectorAll('.settings-tab')).map(b => ({id: b.id, text: b.textContent.trim(), need: b.scrollWidth, have: b.clientWidth}))")

_STATE = {}


def settings_strip(html):
    """The `div.settings-tabs` of the Settings page, cut out by counting its divs."""
    start = html.index('<div class="settings-tabs" role="tablist"')
    depth = 0
    for m in re.finditer(r'<div\b|</div>', html[start:]):
        depth += -1 if m.group(0) == '</div>' else 1
        if depth == 0:
            return html[start:start + m.end()]
    raise ValueError('the Settings tab strip is not closed')


def spilled(items):
    return [(i['id'], i['text'], i['need'], i['have']) for i in items if i['need'] > i['have'] + 1]


def setUpModule():
    if sync_playwright is None:
        browser_required.skip_or_fail('playwright not installed')
    pw = sync_playwright().start()
    try:
        browser = pw.chromium.launch()
    except Exception as exc:                            # pragma: no cover - environment
        pw.stop()
        browser_required.skip_or_fail('chromium cannot launch: %s' % str(exc)[:120])
    _STATE.update(pw=pw, browser=browser, strip=settings_strip((_HTML / 'index.html').read_text(encoding='utf-8')),
                  engine=I18N_JS.read_text(encoding='utf-8'))


def tearDownModule():
    for k in ('browser', 'pw'):
        try:
            _STATE[k].close() if k == 'browser' else _STATE[k].stop()
        except Exception:                               # pragma: no cover
            pass


def _page(lang, width, css_path=_CSS):
    ctx = _STATE['browser'].new_context(viewport={'width': width, 'height': 844})
    page = ctx.new_page()
    page.set_content('<!doctype html><html lang="en"><head><meta charset="utf-8"><title>t</title></head><body><div class="container">%s</div></body></html>' % _STATE['strip'])
    page.add_style_tag(path=str(css_path))
    page.add_script_tag(content=_STATE['engine'])
    page.evaluate("l => RPi18n.setLang(l, false)", lang)
    page.evaluate(SETTLE)
    return ctx, page


@unittest.skipUnless(_GATE, SKIP_REASON)
class TestASettingsTabHoldsItsLabel(unittest.TestCase):

    def test_the_strip_is_the_real_one(self):
        """Control: the strip cut out of index.html has the tabs of the page, so a clean walk below is not a walk of nothing."""
        n = len(re.findall(r'class="settings-tab[ "]', _STATE['strip']))
        self.assertGreaterEqual(n, 14, 'the Settings page had 15 tabs at 8.0.2; the cut found %d' % n)

    def test_no_label_is_drawn_past_its_button_in_any_language(self):
        bad = {}
        measured = 0
        for width in WIDTHS:
            for lang in LANGS:
                ctx, page = _page(lang, width)
                try:
                    items = page.evaluate(MEASURE)
                finally:
                    page.close()
                    ctx.close()
                measured += len(items)
                found = spilled(items)
                if found:
                    bad['%s at %d px' % (lang, width)] = found
        self.assertGreater(measured, 14 * len(LANGS) * len(WIDTHS) - 1, 'control: every tab of every language was measured (%d)' % measured)
        self.assertEqual(bad, {}, 'a Settings tab label that is wider than its button: let the button grow to the text (no explicit min-width on .settings-tab at phone width)')

    def test_the_detector_sees_a_label_that_is_too_wide(self):
        ctx = _STATE['browser'].new_context(viewport={'width': 390, 'height': 844})
        page = ctx.new_page()
        try:
            page.set_content('<button class="settings-tab" id="t" style="width:50px;white-space:nowrap;padding:0">Benachrichtigungen</button>')
            page.evaluate(SETTLE)
            self.assertEqual(len(spilled(page.evaluate(MEASURE))), 1)
            page.set_content('<button class="settings-tab" id="t" style="white-space:nowrap">Alerts</button>')
            self.assertEqual(spilled(page.evaluate(MEASURE)), [])
        finally:
            page.close()
            ctx.close()


if __name__ == '__main__':
    unittest.main()
