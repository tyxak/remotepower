#!/usr/bin/env python3
"""v4.3.0: typography guardrail — mechanically enforce the CLAUDE.md scale.

The canonical scale is {28,16,14,13,12,11,10}px (page title, section heading,
body, table cells, hints, badges, tiny badges). Off-scale sizes and fractional
px keep creeping in through new cards and get swept in follow-up releases —
this pins the rule so review doesn't have to catch it.

v6.0.0 "ClarityMatters": the chosen design (design/v6-claritymatters/
chosen-design.html) carries half-px stops — 12.5 nav rows, 9.5 mono eyebrows/
kbd (later 13.5 body, 11.5 sub-sub, 19 pane headings). Surfaces adopt them as
they migrate; each newly-used stop is added to CANONICAL here, deliberately,
per surface — anything NOT on the design scale still fails.

Display numerals (big stat digits, the enrollment PIN, icon glyph boxes) are
deliberate exceptions, enumerated below WITH their allowed occurrence count —
adding another use of an exception size fails until it's consciously listed.
"""
import os
import re
import subprocess
import sys
import tempfile
import unittest
from collections import Counter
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

_CSS_DIR = Path(__file__).parent.parent / "server" / "html" / "static" / "css"

# v6.4.3: this read styles.css and nothing else, while five stylesheets ship and
# four of them are linked by live pages (report, fleet-query, status, portal,
# swagger). Two real off-scale sizes were sitting in the unread ones — a 15px
# heading on the public status page, and a 14px body size in the report, 14
# being a stop this scale deliberately RETIRED so it could not creep back. The
# gate could not see either.
#
# swagger.css is vendored, so it is excluded rather than reformatted.
_VENDORED = {"swagger.css"}
_CSS_FILES = sorted(f for f in _CSS_DIR.glob("*.css") if f.name not in _VENDORED)
CSS = "\n".join(f.read_text() for f in _CSS_FILES)

# ints = the original scale; halves = v6 Clarity stops adopted so far
# (sidebar: 12.5 nav rows, 9.5 eyebrows/count pills; topbar: 11.5 health;
#  frame: 13.5 body, 19 page title — 28 stays for display numerals).
# 14 was a legacy stop that predated the v6 scale (whose body anchor is 13.5). It
# lingered on ~9 selectors — device names, the status board, a mono code, a score
# numeral — so 13.5px body text sat next to 14px body text. Folded onto the scale
# (body → 13.5, headings/chrome/numerals → 13) and dropped here so it can't creep back.
# v7.1.0: one body size. 13.5 (prose), 12.5 (fields, nav rows, subtitles) and
# 11.5 (the top-bar health chip) folded onto 13 / 13 / 12 — body text sat at
# three sizes a half-pixel apart, which reads as a mistake rather than a
# hierarchy. Dropped here so none of them can creep back.
CANONICAL = {28, 19, 16, 13, 12, 11, 10, 9.5}

# Deliberate display-size exceptions: size → max occurrences.
# .status-num 64 / .hh-num 48 (big stat digits), .pin-code 36 (enrollment PIN),
# .isl-286/.isl-326 24 (emoji-glyph pickers), .isl-313 22 (device icon glyph),
# .isl-1 20 (TOTP input).
# v6.4.3, when this gate started reading the other stylesheets: 22 goes 1 -> 2
# for `.status-card-v` (status.css), a big stat digit on the public status page —
# the same role as .status-num, which is already excepted. report.css's
# `.card .v` (24px) is the same kind of numeral and fits inside the existing
# budget of 2. Both are display digits, not body copy: they are excepted rather
# than folded onto the scale because shrinking them to 13.5px would make the
# headline figure smaller than the label under it.
EXCEPTIONS = {64: 1, 48: 1, 36: 1, 24: 2, 22: 2, 20: 1}

# `font-size: 0` rules: the cell of buttons in styles.css (see test_no_offscale_fraction_or_relative_font_sizes).
ZERO_SIZE_RULES = 1


class TestTypographyScale(unittest.TestCase):
    def _sizes(self):
        # `!important` is not a size: the print sheet needs it to beat the screen rules (7.4.0).
        return [re.sub(r'\s*!important$', '', s.strip()) for s in re.findall(r'font-size:\s*([^;}]+)', CSS)]

    def test_no_offscale_fraction_or_relative_font_sizes(self):
        # px only; halves allowed ONLY where the v6 design scale has a .5 stop
        # (checked against CANONICAL below) — no other fractions, no em/rem/%.
        # 8.0.2: `font-size: 0` is not a text size. A table cell that holds only buttons sets it so that the space the template puts between two inline buttons
        # has no width (the td:has(...) rule of styles.css: the gap was 9.6px in 12 tables, 6px where the cell is a flex row). The buttons keep their own sizes
        # and the rule covers only a cell with no other element and no text beside the buttons. One rule is allowed.
        zero = [s for s in self._sizes() if s == '0']
        self.assertLessEqual(len(zero), ZERO_SIZE_RULES, 'font-size: 0 is allowed once, for the cell of buttons: %d found' % len(zero))
        bad = [s for s in self._sizes() if s != '0' and not re.fullmatch(r'\d+(?:\.5)?px', s)]
        self.assertEqual(bad, [],
                         f"font-size values must be whole or half px (no other "
                         f"fractions, no em/rem/%%): {bad}")

    def test_sizes_stay_on_the_canonical_scale(self):
        counts = Counter(float(s[:-2]) for s in self._sizes()
                         if re.fullmatch(r'\d+(?:\.5)?px', s))
        offenders = {}
        for size, n in counts.items():
            if size in CANONICAL:
                continue
            if size in EXCEPTIONS and n <= EXCEPTIONS[size]:
                continue
            offenders[f'{size:g}px'] = n
        self.assertEqual(offenders, {},
                         "font sizes off the canonical scale (and not a listed "
                         "display exception): "
                         f"{offenders}. Fold onto the scale, or if genuinely a "
                         "display numeral, add it to EXCEPTIONS with a comment.")

    def test_no_bare_monospace(self):
        # the mono stack lives in var(--font-mono); a bare `font-family:
        # monospace` forks the typography (user-flagged regression class)
        bad = [m for m in re.findall(r'font-family:\s*([^;}]+)', CSS)
               if re.fullmatch(r'monospace', m.strip())]
        self.assertEqual(bad, [], "bare `font-family: monospace` — use var(--font-mono)")


def _rules(css):
    """[(selector list, declarations, line)] of every innermost rule (an @media block's rules are found inside it)."""
    return [(m.group(1).strip(), re.sub(r'/\*.*?\*/', '', m.group(2), flags=re.S), css[:m.start()].count('\n') + 1)
            for m in re.finditer(r'([^{}]+)\{([^{}]*)\}', css)]


class TestTheStylesheetKeepsOneLookForTextAndHeads(unittest.TestCase):
    """Source half of the rendered census below: it names the rule, the census names the element."""

    def setUp(self):
        self.rules = _rules(re.sub(r'/\*.*?\*/', '', CSS, flags=re.S))

    def test_the_rules_are_read(self):
        self.assertGreater(len(self.rules), 3000, 'the stylesheet reader found almost no rules')

    def test_no_rule_sets_uppercase_on_text_of_12px_and_larger(self):
        """The v6 design retired the uppercase, letter-spaced label ("do NOT reintroduce uppercase eyebrow headers"). What is left
        of it is table heads, badges and counts at 11px and below, and the 9.5px mono eyebrows. At 8.0.1 nine rules still set it on
        12px and 13px text (the Billing tabs, the IaC labels, the chart captions, the health grade, the report keys)."""
        bad = []
        for sel, body, line in self.rules:
            if not re.search(r'text-transform:\s*uppercase', body):
                continue
            m = re.search(r'font-size:\s*(\d+(?:\.\d+)?)px', body)
            if m and float(m.group(1)) >= 12:
                bad.append(f'{line}: {sel[-60:]!r} {m.group(1)}px')
        self.assertEqual(bad, [], 'uppercase text of 12px or more: %s' % bad)

    def test_every_table_head_rule_agrees_on_weight_and_tracking(self):
        """`th` has one style: weight 600, .05em tracking (11px uppercase). A head outside a .table-card used to fall back to the
        UA's bold 700 and 0.5px: 166 heads on 16 pages beside 513 on 47."""
        th = re.compile(r'(^|[\s>+~,])th([\s:\[.#,>+~]|$)')
        bad = []
        for sel, body, line in self.rules:
            if sel.startswith('@') or not any(th.search(s.strip()) for s in sel.split(',')):
                continue
            w = re.search(r'font-weight:\s*([^;]+)', body)
            ls = re.search(r'letter-spacing:\s*([^;]+)', body)
            if w and w.group(1).strip() != '600':
                bad.append(f'{line}: {sel[-50:]!r} font-weight {w.group(1).strip()}')
            if ls and ls.group(1).strip() not in ('0.05em', '.05em'):
                bad.append(f'{line}: {sel[-50:]!r} letter-spacing {ls.group(1).strip()}')
        self.assertEqual(bad, [], 'table-head rules that restate a different weight or tracking: %s' % bad)

    def test_the_base_th_rule_carries_the_one_style(self):
        # the app's stylesheet: the report page (report.css) is a printed document with a `th` of its own
        app = _rules(re.sub(r'/\*.*?\*/', '', (_CSS_DIR / 'styles.css').read_text(), flags=re.S))
        base = [b for s, b, _ in app if s == 'th']
        self.assertEqual(len(base), 1)
        self.assertRegex(base[0], r'font-weight:\s*600')
        self.assertRegex(base[0], r'letter-spacing:\s*0?\.05em')

    def test_the_check_sees_a_planted_fault(self):
        """Control: the same regexes, on a rule that breaks each of the two rules."""
        planted = _rules('.x { font-size: 12px; text-transform: uppercase; } .y th { font-weight: 700; letter-spacing: 0.5px; }')
        self.assertTrue(any(re.search(r'text-transform:\s*uppercase', b) and re.search(r'font-size:\s*12px', b) for _, b, _ in planted))
        self.assertEqual([s for s, b, _ in planted if s.endswith('th') and re.search(r'font-weight:\s*700', b)], ['.y th'])


# ── the rendered census ──────────────────────────────────────────────────────────────────────────────────────────────
#
# The CSS above says what a rule asks for; only the page says what a text node gets. The census boots the seeded stack, signs in
# as alice and reads the computed style of every visible text node on every sidebar page and in every dialog (150 opened with
# openModal), and holds it to the scale:
#
#   * one page-title style (19px/640), one section-title style (13px/620), one modal-title style (16px/640);
#   * one table-head style (11px/600, .55px, uppercase);
#   * no uppercase text above 11px;
#   * body text is 13px. Text at another size has to come through a size utility (.hint, .fs-12, .mono-12, .meta-sm ...) or be
#     a badge, chip, button, code, label or heading. The rest, 75 components that set their own 10, 11 or 12px (timestamps, meta
#     lines, a table's secondary column), is frozen in tests/data/typography_offscale_baseline.txt: a NEW group fails, and the file
#     only shrinks.
#
# The groups are (font size, the element that SETS the size: the nearest ancestor whose size differs from its parent's).
# Keying on the setter and not on the text node keeps the list independent of how many rows the data has.
_BASELINE = _ROOT / 'tests' / 'data' / 'typography_offscale_baseline.txt'

# Classes that are the sanctioned way to ask for hint-size text. A setter that carries one of them is not listed in the baseline.
SIZE_UTILITIES = {'hint', 'fs-12', 'fs-11', 'fs-10', 'mono-12', 'mono-11', 'meta-sm', 'meta-sm-nm', 'hint-nowrap', 'form-label'}
# Display sizes with a role of their own (numerals, the modal and empty titles), counted by the CSS test above.
DISPLAY_SIZES = {'28px', '48px', '36px', '16px', '9.5px'}

_CENSUS_JS = """(opts) => {
  const roots = [...document.querySelectorAll(opts.roots)];
  const vis = el => el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden';
  const EXCL = 'button, .btn, [role=button], th, thead, script, style, svg, code, pre, kbd, samp, input, select, textarea, option, label[for], ' +
    '.modal-title, .page-title, .section-title, .page-subtitle, .modal-subtitle, [class*="badge"], [class*="pill"], [class*="chip"], ' +
    '.mon-status, .tile, .stat-card, .nav-btn, .sidebar';
  const sig = e => e.tagName.toLowerCase() + (e.classList.length ? '.' + [...e.classList].filter(c =>
    !/^(active|on|open|selected|hidden|pointer|mt-|mb-|ml-|mr-|mx-|my-|pad-|w-|flex)/.test(c)).slice(0, 2).join('.') : '');
  const st = (el, extra) => { const c = getComputedStyle(el); return [c.fontSize, c.fontWeight].concat(extra ? [c.letterSpacing, c.textTransform] : []).join('|'); };
  const out = {page: new Set(), section: new Set(), modal: new Set(), th: new Set(), upper: new Set(), prose: new Set(), groups: {}, nodes: 0};
  for (const root of roots) {
    root.querySelectorAll('.page-title').forEach(e => { if (vis(e) && e.textContent.trim()) out.page.add(st(e)); });
    root.querySelectorAll('.section-title').forEach(e => { if (vis(e) && e.textContent.trim()) out.section.add(st(e)); });
    root.querySelectorAll('.modal-title').forEach(e => { if (vis(e) && e.textContent.trim()) out.modal.add(st(e)); });
    root.querySelectorAll('th').forEach(e => { if (vis(e) && e.textContent.trim()) out.th.add(st(e, true)); });
    const tw = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    let n;
    while ((n = tw.nextNode())) {
      if (!n.nodeValue.trim()) continue;
      const el = n.parentElement;
      if (!el || !vis(el) || el.closest('script, style, svg')) continue;
      out.nodes++;
      const cs = getComputedStyle(el);
      if (cs.textTransform === 'uppercase' && parseFloat(cs.fontSize) > 11) out.upper.add(cs.fontSize + '|' + sig(el) + '|' + n.nodeValue.trim().slice(0, 24));
      if (cs.fontSize === '13px' || el.closest(EXCL)) continue;
      let setter = el;
      for (let a = el; a && a.parentElement; a = a.parentElement) {
        if (getComputedStyle(a).fontSize !== getComputedStyle(a.parentElement).fontSize) { setter = a; break; }
        setter = a.parentElement;
      }
      const key = cs.fontSize + '|' + sig(setter);
      out.groups[key] = (out.groups[key] || 0) + 1;
      // a sentence (six words of letters only, 36 characters or more) set below the 12px of a hint, outside a table cell (a cell holds data: a
      // timestamp, a check's output line). A list of paths or a title of one line is not a sentence: its tokens are not all letters.
      if (parseFloat(cs.fontSize) < 12 && !el.closest('td') && n.nodeValue.trim().length >= 36
          && n.nodeValue.trim().split(/\\s+/).filter(w => /^[("'\u201c]?\\p{L}{2,}[.,;:!?)"'\u201d]*$/u.test(w)).length >= 6) out.prose.add(key + '|' + n.nodeValue.trim().slice(0, 40));
    }
  }
  return {page: [...out.page], section: [...out.section], modal: [...out.modal], th: [...out.th], upper: [...out.upper], prose: [...out.prose], groups: out.groups, nodes: out.nodes};
}"""


_nav_pages = rendered_walk.nav_pages
_modal_ids = rendered_walk.modal_ids


def _baseline():
    """{group key: reason} of the frozen list; a line is `size|setter  # reason`."""
    out = {}
    for line in _BASELINE.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith('#'):
            key, _, why = line.partition('  #')
            out[key.strip()] = why.strip()
    return out


def _not_in_baseline(keys, baseline):
    """The keys the baseline does not name. A baseline line ending in `.*` names every key that starts with it (`10px|span.up-kind.*`
    covers the tag of an upcoming item whatever kind it carries: the kind is a class of the element)."""
    wild = [k[:-1] for k in baseline if k.endswith('.*')]
    return sorted(k for k in keys if k not in baseline and not any(k.startswith(w) for w in wild))


def _unsanctioned(groups):
    """The off-13 groups that no size utility and no display role explains."""
    out = {}
    for key, n in groups.items():
        size, _, sig = key.partition('|')
        if size in DISPLAY_SIZES or set(sig.split('.')[1:]) & SIZE_UTILITIES:
            continue
        out[key] = n
    return out


class TestRenderedTypography(unittest.TestCase):
    _census_cache = None

    @classmethod
    def setUpClass(cls):
        if sync_playwright is None:
            browser_required.skip_or_fail('playwright not installed')
        if os.environ.get('RP_STORAGE_BACKEND') == 'sqlite':
            raise unittest.SkipTest('layout is backend-agnostic — measured once')
        seeder = _ROOT / 'packaging' / 'seed-demo-data.py'
        if not seeder.is_file():
            raise unittest.SkipTest('demo seeder not in this tree')
        cls.data_dir = tempfile.mkdtemp(prefix='rp-typo-')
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

    def _signed_in(self, width=1440, height=900):
        return rendered_walk.signed_in(self.browser, self.base, width, height)

    def _walk(self):
        """One walk of every page and every dialog."""
        agg = {'page': set(), 'section': set(), 'modal': set(), 'th': set(), 'upper': set(), 'prose': set(), 'groups': Counter(), 'nodes': 0,
               'pages': 0, 'dialogs': 0}

        def fold(res):
            for k in ('page', 'section', 'modal', 'th', 'upper', 'prose'):
                agg[k].update(res[k])
            agg['groups'].update(res['groups'])
            agg['nodes'] += res['nodes']

        ctx, page = self._signed_in()
        try:
            for name in _nav_pages():
                rendered_walk.show(page, name)
                fold(page.evaluate(_CENSUS_JS, {'roots': '#app .page.active'}))
                agg['pages'] += 1
            for mid in _modal_ids():
                page.evaluate("(() => { document.querySelectorAll('.modal-overlay.active').forEach(e => e.classList.remove('active')); })()")
                page.evaluate(f"typeof openModal === 'function' && openModal({mid!r})")
                page.wait_for_timeout(200)
                if page.evaluate("m => { const e = document.getElementById(m); return !!e && e.classList.contains('active'); }", mid):
                    fold(page.evaluate(_CENSUS_JS, {'roots': '#' + mid}))
                    agg['dialogs'] += 1
        finally:
            page.close()
            ctx.close()
        return agg

    def _census(self):
        """The walk, made once and shared by the assertions below."""
        cls = type(self)
        if cls._census_cache is None:
            cls._census_cache = self._walk()
        return cls._census_cache

    def test_the_census_measured_the_product(self):
        """Control: every assertion below is 'nothing odd was found', which is also what an empty census says."""
        agg = self._census()
        self.assertGreaterEqual(agg['pages'], 80, 'the walk visited %d pages' % agg['pages'])
        self.assertGreaterEqual(agg['dialogs'], 120, 'only %d dialogs opened' % agg['dialogs'])
        self.assertGreater(agg['nodes'], 20000, 'only %d text nodes were read' % agg['nodes'])
        self.assertGreater(len(agg['groups']), 100, 'only %d size groups were seen' % len(agg['groups']))

    def test_each_heading_level_has_one_style(self):
        agg = self._census()
        self.assertEqual(sorted(agg['page']), ['19px|640'], 'page titles: size|weight')
        self.assertEqual(sorted(agg['section']), ['13px|620'], 'card and section titles: size|weight')
        self.assertEqual(sorted(agg['modal']), ['16px|640'], 'dialog titles: size|weight')

    def test_every_table_head_has_one_style(self):
        self.assertEqual(sorted(self._census()['th']), ['11px|600|0.55px|uppercase'], 'table heads: size|weight|tracking|case')

    def test_no_text_is_uppercase_above_11px(self):
        self.assertEqual(sorted(self._census()['upper']), [], 'uppercase text of 12px or more (size|element|text)')

    def test_no_sentence_is_set_below_12px(self):
        """Text of 11px and below is for badges, counts and table heads. A sentence (six words of letters only) is a hint, and a hint is 12px.
        8.0.1 had dozens: the help under the fields of the dialogs and Settings cards (.meta-sm, 11px), the notes of the Install software
        card, the help of the thresholds and TLS target dialogs. A list of paths or the one-line title of an article is not a sentence."""
        self.assertEqual(sorted(self._census()['prose']), [], 'a sentence under 12px (size|element|text)')

    def test_off_13px_body_text_stays_inside_the_baseline(self):
        agg = self._census()
        found = _unsanctioned(agg['groups'])
        baseline = _baseline()
        new = _not_in_baseline(found, baseline)
        if new:
            # A component that draws late (a loader that answered after the wait) shows in one walk and not in the next. Only a group
            # that is new in a second walk as well is a finding.
            again = _unsanctioned(self._walk()['groups'])
            new = sorted(set(new) & set(_not_in_baseline(again, baseline)))
        self.assertEqual(new, [], 'body text that sets its own size and is not in tests/data/typography_offscale_baseline.txt. '
                                  'Use a size utility (hint, fs-12, mono-12, meta-sm ...), or add the group with a reason: %s' % new)
        # Control: the walk reached the components the baseline names (a census that read half the product would pass the line above).
        seen = len([k for k in baseline if k in found or (k.endswith('.*') and any(f.startswith(k[:-1]) for f in found))])
        self.assertGreaterEqual(seen, int(0.85 * len(baseline)),
                                'only %d of the %d baseline groups were seen: the walk measured too little' % (seen, len(baseline)))

    def test_rendered_markdown_has_one_leading_and_one_size(self):
        """The in-app viewer (docs/*.md through renderMarkdown) and the Documentation page: p, li and td share one size and
        one line height. 8.0.1 had 1.55 on the paragraphs, 1.5 on the lists and 1.8 on the Documentation page's own lists."""
        ctx, page = self._signed_in()
        js = """(sel) => {
          const out = {size: new Set(), lh: new Set(), n: 0, h1: new Set()};
          for (const e of document.querySelectorAll(sel)) {
            if (!e.getClientRects().length || e.classList.contains('hint') || ![...e.childNodes].some(n => n.nodeType === 3 && n.nodeValue.trim())) continue;   // a hint line (the "See docs/..." of a release card) is 12px on purpose
            const c = getComputedStyle(e); out.size.add(c.fontSize); out.lh.add(c.lineHeight); out.n++;
          }
          return {size: [...out.size], lh: [...out.lh], n: out.n};
        }"""
        try:
            for doc in ('alerts.md', 'api.md', 'security.md'):
                page.evaluate("h => openDocViewer(h, h)", 'docs/' + doc)
                page.wait_for_timeout(1500)
                res = page.evaluate(js, '#doc-viewer-body p, #doc-viewer-body li, #doc-viewer-body td')
                with self.subTest(viewer=doc):
                    self.assertGreater(res['n'], 20, 'the viewer rendered no text of %s' % doc)
                    self.assertEqual(res['size'], ['13px'])
                    self.assertEqual(len(res['lh']), 1, 'p, li and td of %s have different leadings: %s' % (doc, res['lh']))
                page.evaluate("document.querySelectorAll('.modal-overlay.active').forEach(m => m.classList.remove('active'))")
            page.evaluate("n => { try { showPage(n) } catch (e) {} }", 'docs')
            page.wait_for_timeout(1500)
            page.evaluate("document.querySelectorAll('#docs-container details').forEach(d => { d.open = true; })")
            page.wait_for_timeout(300)
            res = page.evaluate(js, '#docs-container .doc-body p, #docs-container .doc-body li, #docs-container .doc-body td')
            self.assertGreater(res['n'], 200, 'the Documentation page rendered almost no text')
            self.assertEqual(res['size'], ['13px'])
            self.assertEqual(len(res['lh']), 1, 'p, li and td of the Documentation page have different leadings: %s' % res['lh'])
        finally:
            page.close()
            ctx.close()


class TestTheBaselineIsHonest(unittest.TestCase):
    """No browser: the frozen list cannot rot into a place to hide a new component."""

    def test_every_line_has_a_size_a_setter_and_a_reason(self):
        base = _baseline()
        self.assertGreater(len(base), 40)
        for key, why in base.items():
            with self.subTest(group=key):
                self.assertRegex(key, r'^\d+(\.\d)?px\|[a-z]+(\.[A-Za-z0-9_-]+){0,2}(\.\*)?$')
                self.assertGreater(len(why), 6, 'no reason beside %s' % key)

    def test_no_line_is_one_a_size_utility_already_explains(self):
        self.assertEqual(_unsanctioned({k: 1 for k in _baseline()}).keys(), _baseline().keys(),
                         'a baseline line that a size utility already sanctions is dead weight')

    def test_the_classifier_sees_a_planted_group(self):
        found = _unsanctioned({'12px|td.hint': 5, '12px|span.brand-new-meta': 2, '28px|div.stat-value': 1, '11px|div.fs-11.c-amber': 3})
        self.assertEqual(list(found), ['12px|span.brand-new-meta'])

    def test_a_wildcard_line_covers_its_family_and_nothing_else(self):
        base = {'10px|span.up-kind.*': 'kind tag'}
        self.assertEqual(_not_in_baseline(['10px|span.up-kind.up-job', '10px|span.up-kind.up-backup', '10px|span.up-kind'], base), ['10px|span.up-kind'])
        self.assertEqual(_not_in_baseline(['10px|span.up-other.up-job'], base), ['10px|span.up-other.up-job'])


if __name__ == '__main__':
    unittest.main()
