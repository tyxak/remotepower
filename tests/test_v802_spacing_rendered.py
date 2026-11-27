"""8.0.2 — one size, one gap and one radius for the same component, measured in a browser on the seeded demo.

A stylesheet can be right rule by rule and still draw the same button at two heights, because the box is the sum of rules in several places:
the padding of the class, the line height of an icon, the wrapper that stretches or does not stretch, the toolbar list that forces 34px for the
rows someone remembered to add. At 8.0.1, on the demo at 1440px:

* a standard button (`.btn-primary`, `.btn-secondary`, `.enroll-btn`, a plain `.btn-icon`) was 34px in the toolbar rows and 32px in 28 other
  kinds of row: "Refresh" was 34px on Alerts and 32px on Self (201 of 541 buttons);
* the buttons of a table row were 24px on 21 pages and 32px on 25 (Users, API keys, Tags & Groups, Patches, Containers, ...), so the rows of
  those tables were 8px taller;
* every pager had 32px buttons beside a 24px rows-per-page select;
* the Self page put its cards 30px apart (a 16px margin on a 14px flex gap) and the compliance cards 14px; every other stack is 16px or, for
  the documentation and advisory cards, 12px;
* the documentation cards were 10px round, three table cards 6px, a textarea 8px, a select 6px, where the rest of the product is 11px and 7px.

`test_v643_icon_label_gap` holds the icon gap and the heights of buttons side by side; this file holds the sizes across pages. The measurement
is the page as drawn (computed box, not the stylesheet), one walk of every sidebar page, and the rules are on sets of values (a height below 34,
a gap that is neither 12 nor 16), not on counts, so a page that loads a row more or less changes nothing. Arabic is measured as well: in
8.0.1 two cell rules doubled their button gap there (12px for 6px) because a physical `margin-left: 0` does not reach a logical margin.
"""
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import browser_required  # noqa: E402
import rendered_walk  # noqa: E402

try:
    from playwright.sync_api import sync_playwright
except ImportError:                                     # pragma: no cover
    sync_playwright = None

STANDARD_H = 34          # a standard button, outside a table row and a pager
CELL_H = 24              # a button in a table row (a row stretches it to 26 beside a .btn-sm; the fault is 32)
CARD_GAPS = {12, 16, 22}  # stacked cards: 16, the dense stacks (doc, advisory, day cards) 12, the Home grid 22
CARD_RADIUS = {'11px'}
CONTROL_RADIUS = {'7px'}

# Classes that set their own size: a button that names one of them is not a standard button.
COMPACT = ('btn-sm', 'btn-xs', 'cell-sm', 'dash-size')

_MEASURE = """(opts) => {
  const root = document.querySelector(opts.root || '#app .page.active');
  if (!root) return {error: 'no root'};
  const vis = el => { const s = getComputedStyle(el); return s.display !== 'none' && s.visibility !== 'hidden' && el.getBoundingClientRect().height > 0; };
  const sig = el => el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') + '.' + [...el.classList].slice(0, 3).join('.');
  const out = {btn: [], rows: [], gaps: [], cards: [], radii: []};
  const BASE = ['btn-primary', 'btn-secondary', 'enroll-btn', 'btn-icon'];
  for (const b of root.querySelectorAll('button')) {
    if (!vis(b) || b.closest('svg')) continue;
    const base = BASE.find(c => b.classList.contains(c));
    if (!base) continue;
    const r = b.getBoundingClientRect();
    out.btn.push({h: Math.round(r.height * 10) / 10, cls: b.className.toString().slice(0, 60), base, cell: !!b.closest('td'), pager: !!b.closest('.table-pager'),
                  compact: opts.compact.some(c => b.classList.contains(c)) || /(^|\\s)isl-/.test(b.className.toString()), t: (b.textContent || '').trim().slice(0, 14)});
  }
  // controls on one line: the spread of their heights (a listbox, which is tall on purpose, is left out)
  const CTL = el => el.tagName === 'BUTTON' || el.tagName === 'SELECT' || (el.tagName === 'INPUT' && !['checkbox', 'radio', 'hidden', 'range', 'file', 'color'].includes(el.type))
    || (el.tagName === 'A' && /(^|\\s)btn/.test(el.className.toString())) || el.classList.contains('rp-ddwrap');
  for (const par of [root, ...root.querySelectorAll('*')]) {
    if (!vis(par) || par.closest('svg')) continue;
    const kids = [...par.children].filter(k => vis(k) && CTL(k) && k.getBoundingClientRect().height > 12 && !(k.classList.contains('rp-ddwrap') && k.getBoundingClientRect().height > 40));
    if (kids.length < 2) continue;
    const rows = new Map();
    kids.forEach(k => { const r = k.getBoundingClientRect(); const key = Math.round((r.top + r.height / 2) / 6); (rows.get(key) || rows.set(key, []).get(key)).push({h: r.height, s: sig(k).slice(0, 30), x: r.left, w: r.width}); });
    rows.forEach(row => {
      if (row.length < 2) return;
      const hs = row.map(x => x.h), spread = Math.max(...hs) - Math.min(...hs);
      if (spread >= 1.5) out.rows.push({par: sig(par).slice(0, 44), spread: Math.round(spread * 10) / 10, items: row.map(x => x.s + ':' + Math.round(x.h)).join(' | ')});
      // the gap between neighbours that are buttons (small gaps only: a bigger one is a spread-out row)
      const bs = row.filter(x => /^button/.test(x.s)).sort((a, b) => a.x - b.x);
      for (let i = 1; i < bs.length; i++) { const g = Math.round((bs[i].x - (bs[i - 1].x + bs[i - 1].w)) * 10) / 10; if (g >= 0 && g <= 14) out.gaps.push({k: sig(par).replace(/#[^.]*/, '').slice(0, 40), g}); }
    });
  }
  const CARD = '.dash-card, .settings-section, .table-card, .stat-card, details.doc-card, details.dash-card, .doc-card';
  for (const el of root.querySelectorAll(CARD)) {
    if (!vis(el)) continue;
    const cs = getComputedStyle(el);
    out.radii.push({f: 'card', rad: cs.borderRadius, k: sig(el).slice(0, 40)});
    let n = el.nextElementSibling;
    while (n && (n.tagName === 'SCRIPT' || n.tagName === 'STYLE' || !vis(n))) n = n.nextElementSibling;
    if (!n || !n.matches(CARD)) continue;
    const a = el.getBoundingClientRect(), b = n.getBoundingClientRect();
    if (Math.abs(b.left - a.left) < 4 && b.top >= a.bottom - 1) out.cards.push({gap: Math.round((b.top - a.bottom) * 10) / 10, a: sig(el).slice(0, 40), par: sig(el.parentElement).slice(0, 40)});
  }
  for (const el of root.querySelectorAll('input, select, textarea')) {
    if (!vis(el)) continue;
    const t = el.tagName === 'INPUT' ? el.type : el.tagName.toLowerCase();
    if (['checkbox', 'radio', 'hidden', 'range', 'color', 'file'].includes(t)) continue;
    out.radii.push({f: 'control', rad: getComputedStyle(el).borderRadius, k: sig(el).slice(0, 40)});
  }
  return out;
}"""


# ── the rules, over the records the page walk returns, so a control can feed them a planted record ──────────────────────────────────────
def standard_buttons_too_short(btns):
    return [b for b in btns if not b['compact'] and not b['cell'] and not b['pager'] and b['h'] < STANDARD_H - 0.5]


def cell_buttons_not_compact(btns):
    return [b for b in btns if b['cell'] and b['base'] == 'btn-icon' and not b['compact'] and b['h'] > CELL_H + 2.5]   # 26 is a neighbour's .btn-sm stretching the row


def pager_buttons_off(btns, select_h=24):
    return [b for b in btns if b['pager'] and abs(b['h'] - select_h) > 0.5]


def odd_card_gaps(cards):
    return [c for c in cards if c['gap'] not in CARD_GAPS]


def odd_radii(radii):
    bad = []
    for r in radii:
        want = CARD_RADIUS if r['f'] == 'card' else CONTROL_RADIUS
        if r['rad'] not in want:
            bad.append(r)
    return bad


class TestSpacingRendered(unittest.TestCase):
    _walked = {}

    @classmethod
    def setUpClass(cls):
        if sync_playwright is None:
            browser_required.skip_or_fail('playwright not installed')
        if os.environ.get('RP_STORAGE_BACKEND') == 'sqlite':
            raise unittest.SkipTest('layout is backend-agnostic: measured once')
        seeder = _ROOT / 'packaging' / 'seed-demo-data.py'
        if not seeder.is_file():
            raise unittest.SkipTest('demo seeder not in this tree')
        cls.data_dir = tempfile.mkdtemp(prefix='rp-spacing-')
        proc = subprocess.run([sys.executable, str(seeder), '--data-dir', cls.data_dir, '--apply', '--quiet'],
                              capture_output=True, cwd=str(_ROOT), timeout=900)
        if proc.returncode != 0:
            raise unittest.SkipTest('demo seeder failed: ' + proc.stderr.decode(errors='replace')[-300:])
        from e2e_harness import start_stack
        cls._pw = sync_playwright().start()
        try:
            cls.browser = cls._pw.chromium.launch()
        except Exception as exc:
            cls._pw.stop()
            browser_required.skip_or_fail(f'chromium not available: {exc}')
        try:
            cls.base, cls._shutdown = start_stack(data_dir=cls.data_dir)
        except Exception as exc:
            cls.browser.close()
            cls._pw.stop()
            raise unittest.SkipTest(f'app stack not available: {exc}')

    @classmethod
    def tearDownClass(cls):
        try:
            cls.browser.close()
            cls._pw.stop()
        finally:
            cls._shutdown()
            import shutil
            shutil.rmtree(cls.data_dir, ignore_errors=True)

    def _walk(self, lang, pages=None):
        """{page: measurement} of the sidebar pages (all, or the given ones) in `lang` at 1440px; made once per key."""
        key = (lang, tuple(pages or ()))
        cls = type(self)
        if key in cls._walked:
            return cls._walked[key]
        ctx, page = rendered_walk.signed_in(self.browser, self.base, 1440, 900, lang=lang)
        res = {}
        try:
            if lang == 'ar':
                self.assertEqual(page.evaluate("() => document.documentElement.dir"), 'rtl', 'Arabic did not switch the document to rtl')
            for name in (pages or rendered_walk.nav_pages()):
                rendered_walk.show(page, name)
                res[name] = page.evaluate(_MEASURE, {'compact': list(COMPACT)})
        finally:
            page.close()
            ctx.close()
        cls._walked[key] = res
        return res

    @staticmethod
    def _flat(walk, part):
        out = []
        for name, r in walk.items():
            for it in r.get(part, []):
                out.append(dict(it, page=name))
        return out

    def test_the_walk_measured_the_product(self):
        """Control: every rule below reads `nothing odd was found`, which an empty walk also says."""
        walk = self._walk('en')
        self.assertGreaterEqual(len(walk), 80)
        self.assertFalse([n for n, r in walk.items() if 'error' in r], 'pages with no root')
        self.assertGreater(len(self._flat(walk, 'btn')), 1500)
        self.assertGreater(len(self._flat(walk, 'cards')), 200)
        self.assertGreater(len(self._flat(walk, 'radii')), 700)
        self.assertGreater(sum(1 for b in self._flat(walk, 'btn') if b['cell']), 400)
        self.assertGreater(sum(1 for b in self._flat(walk, 'btn') if b['pager']), 20)

    def test_a_standard_button_is_never_shorter_than_34px(self):
        bad = standard_buttons_too_short(self._flat(self._walk('en'), 'btn'))
        self.assertEqual([], ['%s .%s %spx %r' % (b['page'], b['cls'], b['h'], b['t']) for b in bad][:12],
                         'standard buttons below 34px (one that sets its own size names .btn-sm, .btn-xs, .cell-sm or an isl- class)')

    def test_a_button_in_a_table_row_is_compact(self):
        bad = cell_buttons_not_compact(self._flat(self._walk('en'), 'btn'))
        self.assertEqual([], ['%s .%s %spx %r' % (b['page'], b['cls'], b['h'], b['t']) for b in bad][:12],
                         'icon buttons in a table cell that are not the 24px of .cell-sm')

    def test_a_pager_is_one_row_of_one_height(self):
        bad = pager_buttons_off(self._flat(self._walk('en'), 'btn'))
        self.assertEqual([], ['%s .%s %spx' % (b['page'], b['cls'], b['h']) for b in bad][:8], 'pager buttons that differ from the 24px select')

    def test_controls_on_one_line_share_a_height(self):
        bad = self._flat(self._walk('en'), 'rows')
        self.assertEqual([], ['%s %s spread %s: %s' % (b['page'], b['par'], b['spread'], b['items'][:90]) for b in bad][:10],
                         'a row of controls whose heights differ by 1.5px or more')

    def test_stacked_cards_are_16_or_12px_apart(self):
        bad = odd_card_gaps(self._flat(self._walk('en'), 'cards'))
        self.assertEqual([], ['%s %spx %s in %s' % (c['page'], c['gap'], c['a'], c['par']) for c in bad][:10], 'cards stacked at another gap')

    def test_a_component_has_one_radius(self):
        bad = odd_radii(self._flat(self._walk('en'), 'radii'))
        self.assertEqual([], ['%s %s %s %s' % (r['page'], r['f'], r['rad'], r['k']) for r in bad][:12],
                         'cards are 11px round and inputs, selects and textareas 7px')

    def test_arabic_keeps_the_button_gaps_english_has(self):
        pages = ['alerts', 'users', 'exposure', 'software-policy', 'devices', 'apikeys', 'patches', 'checks', 'problems', 'cve', 'monitor', 'scripts']
        # English over EVERY page, not only these twelve: which row a page draws at the moment of the measurement (a problem with two
        # buttons, one with three) decides which gaps it shows, and a container that has a gap anywhere in English may have it here.
        en = {}
        for g in self._flat(self._walk('en'), 'gaps'):
            en.setdefault(g['k'], set()).add(g['g'])
        ar = {}
        for g in self._flat(self._walk('ar', pages), 'gaps'):
            ar.setdefault(g['k'], set()).add(g['g'])
        self.assertGreater(sum(len(v) for v in en.values()), 5, 'English measured almost no button gaps')
        self.assertGreater(sum(len(v) for v in ar.values()), 5, 'Arabic measured almost no button gaps')
        extra = {k: sorted(v - en.get(k, set())) for k, v in ar.items() if k in en and v - en[k]}
        self.assertEqual({}, extra, 'gaps that Arabic has and English does not, by container (a physical margin that a logical one adds to)')


class TestTheRulesSeeAPlantedFault(unittest.TestCase):
    """No browser: each rule, fed one record that breaks it and one that does not."""

    def test_each_rule_catches_its_fault_and_passes_the_good_record(self):
        good = {'h': 34, 'cls': 'btn-primary', 'base': 'btn-primary', 'cell': False, 'pager': False, 'compact': False, 't': 'Save'}
        self.assertEqual(standard_buttons_too_short([good]), [])
        self.assertEqual(standard_buttons_too_short([dict(good, h=32)]), [dict(good, h=32)])
        self.assertEqual(standard_buttons_too_short([dict(good, h=24, compact=True)]), [])
        cell = {'h': 24, 'cls': 'btn-icon', 'base': 'btn-icon', 'cell': True, 'pager': False, 'compact': False, 't': ''}
        self.assertEqual(cell_buttons_not_compact([cell]), [])
        self.assertEqual(len(cell_buttons_not_compact([dict(cell, h=32)])), 1)
        self.assertEqual(cell_buttons_not_compact([dict(cell, h=26)]), [])
        pager = {'h': 24, 'cls': 'btn-icon', 'base': 'btn-icon', 'cell': False, 'pager': True, 'compact': False, 't': 'Next'}
        self.assertEqual(pager_buttons_off([pager]), [])
        self.assertEqual(len(pager_buttons_off([dict(pager, h=32)])), 1)
        self.assertEqual(odd_card_gaps([{'gap': 16}, {'gap': 12}]), [])
        self.assertEqual(odd_card_gaps([{'gap': 30}]), [{'gap': 30}])
        self.assertEqual(odd_radii([{'f': 'card', 'rad': '11px'}, {'f': 'control', 'rad': '7px'}]), [])
        self.assertEqual(len(odd_radii([{'f': 'card', 'rad': '10px'}, {'f': 'control', 'rad': '6px'}])), 2)


class TestTheStylesheetKeepsTheRules(unittest.TestCase):
    """Source half, cheap: the three size rules are in the stylesheet and say what they exclude."""

    def setUp(self):
        self.css = (_ROOT / 'server' / 'html' / 'static' / 'css' / 'styles.css').read_text(encoding='utf-8')

    def test_the_stylesheet_is_read(self):
        self.assertGreater(len(self.css), 200000)

    def test_the_default_button_height_is_there_and_leaves_the_phone_block_alone(self):
        m = re.search(r'@media \(min-width: 721px\) \{\s*\.btn-primary:not\(\.btn-sm\)[^{]*\{ min-height: 34px; \}', self.css)
        self.assertTrue(m, 'the min-height: 34px rule of the standard buttons (desktop block) is gone')

    def test_a_table_row_button_and_a_pager_button_are_compact(self):
        self.assertRegex(self.css, r'td \.btn-icon:not\(\.btn-sm\):not\(\.btn-xs\):not\(\.cell-sm\)[^{]*\{ padding: 4px 8px; font-size: 11px; \}')
        self.assertRegex(self.css, r'\.table-pager \.btn-icon \{ padding: 4px 8px; font-size: 11px; \}')


if __name__ == '__main__':
    unittest.main()
