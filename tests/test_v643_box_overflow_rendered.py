#!/usr/bin/env python3
"""Does a box actually render taller than the rule allows? Only the DOM knows.

CLAUDE.md's rule is that every panel with a variable row count caps at about
15 lines and scrolls internally. The existing guards are static: they check that
a `<table>` sits inside a wrapper class. That catches a missing wrapper and
cannot catch the case that actually shipped — a table that IS wrapped, by code
whose threshold is wrong.

The device list wrapped itself only above TWENTY rows while the documented cap
is fifteen, so any fleet of 16-20 devices rendered a table five rows past the
rule. Three separate copies of that threshold existed and all three disagreed
with the documentation. No amount of reading the markup finds this: the markup
is correct at any threshold. Rendering it and measuring is what finds it.

So this boots the real stack against the DEMO SEEDER's data — an empty install
renders every table's empty state, which is the blind spot that made the a11y
walk useless until v6.4.3 — logs in, visits every sidebar page, and measures.

A box is a violation when it is tall, holds many children, and NEITHER it nor
any ancestor scrolls. The ancestor walk is load-bearing: a `<tbody>` never
scrolls, its wrapper does, and a first version of this measurement without it
reported all nine correctly-wrapped tables as broken.
"""
import json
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

import browser_required
import rendered_walk

try:
    from playwright.sync_api import sync_playwright
except ImportError:                                     # pragma: no cover
    sync_playwright = None

# Page-level containers that legitimately grow with the page rather than
# scrolling inside a panel. Each needs a reason: an undeclared exemption is
# indistinguishable from a box nobody has looked at.
EXEMPT = {
    'aihunt-settings': 'the settings form of the AI hunt: rows of fields, not of data; its one list, the host picker, scrolls (`scroll-cap-sm`)',
    'docs-container': 'the Documentation page IS a document — it scrolls at '
                      'page level, like every other long-form page',
    'dash-grid': 'the dashboard widget grid is the page layout, not a list; '
                 'capping it would put the page inside a box',
    'self-status-body': 'a vertical stack of distinct status CARDS, not rows — '
                        'each card caps its own content',
    'containers-panel-agent': 'three stacked sections (hosts, image updates, '
                              'compose stacks), each its own table; the 7.4.0 CSV '
                              'bars took the wrapper past 12 children',
    'ipintel-limits-card': 'a settings form of fixed fields: the general limits, each '
                           'service\'s own limits (8.0.1, which took it to 14 children), '
                           'the report message, one switch and two text boxes. No row in '
                           'it comes from data, and a form that scrolls inside a box hides '
                           'its Save button',
}

# Containers whose WHOLE subtree is exempt, not only the box with that id: the Documentation page is a document, and the body of one of its
# cards (the open "What's new" card, 12 paragraphs and lists) is a box with no id of its own. 8.0.2 gave that card a twelfth child and the
# walk reported the body of a release note as an uncapped list.
EXEMPT_SUBTREE = ('docs-container',)


def _exempt(box):
    return box['id'] in EXEMPT or bool(set(box.get('anc', [])) & set(EXEMPT_SUBTREE))


# ~15 rows at the app's row height, plus header and padding.
_TALL_PX = 620
_MANY_CHILDREN = 12

_MEASURE = """() => {
  const out = [], seen = new Set();
  document.querySelectorAll('#app .page.active *').forEach(el => {
    const st = getComputedStyle(el);
    if (st.display === 'none' || st.visibility === 'hidden') return;
    const sh = el.scrollHeight;
    if (sh < %d) return;
    if (el.children.length < %d) return;
    if (el.id && /^page-/.test(el.id)) return;
    for (let a = el; a && a !== document.body; a = a.parentElement) {
      const as = getComputedStyle(a);
      if (['auto','scroll'].includes(as.overflowY) && a.clientHeight > 0
          && a.clientHeight < sh) return;
      const c = a.classList;
      if (c && (c.contains('scrollable-table-wrap') || c.contains('scroll-cap')
          || c.contains('scroll-cap-sm') || c.contains('audit-scroll')
          || c.contains('table-card'))) return;
    }
    const key = (el.id || '') + '|' + el.className;
    if (seen.has(key)) return;
    seen.add(key);
    const anc = [];
    for (let a = el.parentElement; a && a !== document.body; a = a.parentElement) if (a.id) anc.push(a.id);
    out.push({id: el.id || '', cls: String(el.className).slice(0, 60),
              tag: el.tagName, h: sh, kids: el.children.length, anc});
  });
  return out;
}""" % (_TALL_PX, _MANY_CHILDREN)


# A table that declares itself `data-rows="fixed"` (see test_v630_ui_ratchets)
# is exempt from the scroll cap on the claim that it holds a handful of rows.
# The static ratchet can only check that the claim is MADE; this checks that it
# is TRUE, on the seeded fleet: a "fixed" table past the 15-row rule is a
# variable-row table that was declared its way out of the cap.
_FIXED_MAX_ROWS = 15

_MEASURE_FIXED = """() => {
  const out = [];
  document.querySelectorAll('#app .page.active table[data-rows="fixed"]').forEach(t => {
    const st = getComputedStyle(t);
    if (st.display === 'none' || st.visibility === 'hidden') return;
    out.push({rows: t.rows.length, cls: String(t.className).slice(0, 40)});
  });
  return out;
}"""


def _too_long(fixed):
    """The declared-fixed tables that render past the cap."""
    return [f for f in fixed if f['rows'] > _FIXED_MAX_ROWS]


# ── 8.0.2: the same question with MANY rows ─────────────────────────────────
#
# The walk above sees the seeded fleet: 18 hosts, 36 alerts, a handful of everything else. A box that is not
# capped shows its fault only when the data is long, and a box that is capped by a wrapper chosen in
# JavaScript shows it only past the threshold. Measured with every list the pages fetch extended to 40 rows,
# six boxes had no scroll ancestor and grew to 300 to 1,900 px: the Virtualization platform bar, the
# security-news feeds, the Threat Intel source notes, two lists on the Self page and the ACME credentials
# dialog (test_v643_box_overflow_modals has the dialog half).
#
# The extension happens in the browser: a route answers every GET under /api/ with the same JSON in which each
# list of records, each map of records and each list of strings has been repeated up to 40 entries. The
# server and its stores are not touched, and the page's own renderers build the rows, so a wrapper that
# JavaScript adds only above 15 rows is exercised as well.
MANY_ROWS = rendered_walk.MANY_ROWS
_MANY_ROWS = MANY_ROWS
_extend = rendered_walk.extend
_extend_route = rendered_walk.extend_route

# The panes a page keeps hidden until a tab is pressed: Settings has 14 (switchSettingsTab), and four pages switch panes with a tab-like button (Logs rules,
# Problems views, IaC and Billing). The page walk reads what is visible, so without this it read the General tab of Settings and the first pane of each.
# `pgTab` buttons are left out: the walk turns the page-section tabs off (every card is on the page).
_SETTINGS_TABS_JS = "() => [...document.querySelectorAll('#page-settings .settings-tab[data-tab]')].map(b => b.getAttribute('data-tab'))"
_PANE_ACTIONS_JS = (
    "() => [...document.querySelectorAll('#app .page.active [data-action]')]"
    ".filter(b => b.getClientRects().length && /(Tab|View)$/.test(b.getAttribute('data-action')) && !/^(gotoSettingsTab|pgTab|switchSettingsTab)$/.test(b.getAttribute('data-action')))"
    ".map(b => [b.getAttribute('data-action'), b.getAttribute('data-arg') || ''])"
)
_PANE_CLICK_JS = (
    "([a, g]) => { const b = [...document.querySelectorAll('#app .page.active [data-action]')]"
    ".find(x => x.getAttribute('data-action') === a && (x.getAttribute('data-arg') || '') === g && x.getClientRects().length); if (b) b.click(); }"
)
_PANE_PAGES = ('logs', 'problems', 'iac', 'billing')


# A list of CARDS is a page layout, not a list of rows: one card per supported framework, per day of a week, per
# widget. Capping it would put the page inside a box. Keyed on the first class of the repeated child.
CARD_ROWS = {
    'DIV.dash-card': 'a stack of cards: each card caps its own content',
    'DIV.settings-section': 'a stack of cards: one per framework, step or group, each caps its own content',
    'DIV.stat-card': 'a row of KPI tiles, a handful by design',
    'DIV.table-card': 'a stack of table cards: each is capped at 480px on its own',
    'DETAILS.doc-card': 'the Documentation page IS a document, it scrolls with the page',
    'DETAILS.dash-card': 'a stack of cards: each card caps its own content',
    'DIV.cal-day': 'the month grid: 42 cells, whatever the data',
    'DIV.alert-heat-cell': 'a 10px heat strip of 42 cells, a picture and not rows',
    'SPAN.cis-spark-bar': 'a 28px sparkline of 40 bars, a picture and not rows',
}
# Boxes (by id) that hold many rows on purpose, and the reason. An undeclared exemption is indistinguishable from a
# box nobody has looked at.
MANY_ROWS_EXEMPT = {
    'aihunt-settings': 'the settings form of the AI hunt, rows of fields and not of data; its one list, the host picker, scrolls (`scroll-cap-sm`)',
    'docs-container': 'the Documentation page IS a document: it scrolls at page level like every long-form page',
    'cal-grid': 'the month grid of the Calendar: 42 cells whatever the data, a layout and not a list',
    'reports-capacity': 'three top-5 lists (Top CPU, memory, disk): the server cuts each at five, `_top(lst, n=5)` in api.py, '
                        'so the forty rows this walk makes of them cannot reach the page (a test below holds the five)',
}

# A box holds variable rows when a script drew it; it is uncapped when no ancestor up to the page scrolls it and
# it is more than 15 rows or taller than the cap the shared utilities give (about 15 lines of 19.5px). A page's
# own text blocks and its forms are not rows: only the pre-formatted areas (logs, results) count as text.
_MEASURE_MANY = """(opts) => {
  const page = document.querySelector(opts.root || '#app .page.active');
  if (!page) return {error: 'no active page'};
  const LINE = 19.5, CAP_PX = 15 * LINE;
  const vis = el => el.getClientRects().length > 0 && getComputedStyle(el).visibility !== 'hidden';
  const path = el => { const p = []; for (let a = el, i = 0; a && a !== document.body && i < 4; a = a.parentElement, i++) {
    p.unshift(a.tagName.toLowerCase() + (a.id ? '#' + a.id : '') + (a.className && a.className.toString ? '.' + a.className.toString().trim().split(/\\s+/).slice(0, 2).join('.') : '')); } return p.join(' > '); };
  const sig = el => el.tagName + '.' + (el.classList[0] || '');
  const capped = el => { for (let a = el; a; a = a.parentElement) {
    const cs = getComputedStyle(a);
    if ((cs.overflowY === 'auto' || cs.overflowY === 'scroll') && a.clientHeight > 0 && (cs.maxHeight !== 'none' || a.scrollHeight > a.clientHeight + 1)) return true;
    if (a === page) break; } return false; };
  const exempt = el => { for (let a = el; a; a = a.parentElement) { if (a.id && opts.exemptIds.includes(a.id)) return true; if (a === page) break; } return false; };
  const out = [];
  let measured = 0, widest = 0;
  for (const el of [page, ...page.querySelectorAll('*')]) {
    if (el.closest('svg') || ['SCRIPT', 'STYLE', 'OPTION', 'SELECT', 'THEAD', 'TFOOT', 'TR', 'TD', 'TH', 'TABLE', 'COLGROUP'].includes(el.tagName)) continue;
    if (!vis(el)) continue;
    let rows = 0, kind = '', rowSig = '';
    if (el.tagName === 'TBODY') { rows = [...el.rows].filter(r => r.getClientRects().length).length; kind = 'table'; rowSig = 'TR'; }
    else {
      const kids = [...el.children].filter(k => !['SCRIPT', 'STYLE', 'BR'].includes(k.tagName) && k.getClientRects().length > 0);
      const groups = {};
      kids.forEach(k => { const s = sig(k); groups[s] = (groups[s] || 0) + 1; });
      let best = 0, bs = '';
      for (const s in groups) if (groups[s] > best) { best = groups[s]; bs = s; }
      if (best >= 5) { rows = best; kind = 'rows'; rowSig = bs; }
      else if (getComputedStyle(el).whiteSpace.startsWith('pre') && el.textContent.trim()) {
        const lh = parseFloat(getComputedStyle(el).lineHeight) || LINE; rows = Math.round(el.scrollHeight / lh); kind = 'text'; rowSig = 'lines'; }
    }
    if (!kind) continue;
    measured++; widest = Math.max(widest, rows);
    const isTb = el.tagName === 'TBODY', tbl = isTb ? el.closest('table') : null;
    const h = Math.round(isTb ? tbl.getBoundingClientRect().height : el.scrollHeight);
    if (opts.cardRows.includes(rowSig) || exempt(el)) continue;
    if (capped(isTb ? tbl : el)) continue;
    if ((rows > 15 && h > CAP_PX) || (rows >= 5 && h > 620)) out.push({p: path(el), kind, rows, rowSig, h});
  }
  return {boxes: out, measured, widest};
}"""


# ── panels that do not exist until an operator interacts ────────────────────
#
# _MEASURE returns early on `display: none`, and the walk drives each page with
# showPage() and nothing else. So a panel revealed only by a click — the class
# removed by a handler — was outside the measurement for its whole life. That is
# the modal blind spot test_v643_box_overflow_modals was written to close, one
# level down: not a dialog, an in-page panel.
#
# DERIVED, like the dialog walk's target set, rather than hand-listed: a new
# reveal-and-fill panel is picked up the moment it exists, and a deleted one
# stops being clicked. A maintained list would rot in exactly the direction that
# makes a gate look clean.
_REVEALS = re.compile(r"classList\.remove\(\s*'(?:hidden|d-none)'|\.hidden\s*=\s*false")

# Clicking runs the real handler against a live seeded stack, so the set is
# narrowed to READ verbs. This is a safety constraint, not a measurement one:
# `runSelfUpdate`, `dockerPruneRun`, `storageRunAction`, `saveScim` and
# `sendExecCmd` all reveal a panel and all of them DO something first.
_SAFE_VERB = re.compile(r'^(view|open|pick|select|toggle|load)|Preview$')


def _reveal_actions():
    """`data-action` names whose handler un-hides a panel, read verbs only."""
    html = (_ROOT / 'server' / 'html' / 'index.html').read_text()
    js_dir = _ROOT / 'server' / 'html' / 'static' / 'js'
    js = ''.join(p.read_text() for p in sorted(js_dir.glob('app*.js')))
    names = set(re.findall(r'data-action="([A-Za-z_][\w]*)"', html))
    names |= set(re.findall(r"data-action=[\\]?['\"]([A-Za-z_][\w]*)[\\]?['\"]", js))
    out = set()
    for name in sorted(names):
        if not _SAFE_VERB.search(name):
            continue
        m = re.search(rf'(?:async\s+)?function {re.escape(name)}\s*\(', js)
        if not m:
            continue
        body = js[m.start():]
        nxt = re.search(r'\n(?:async )?function ', body[10:])
        body = body[:nxt.start() + 10] if nxt else body[:4000]
        if _REVEALS.search(body):
            out.add(name)
    return out


_REVEAL_ACTIONS = _reveal_actions()

# Total clicks across the whole walk. This file has no 'e2e' in its name, so it
# runs in make test-fast AND the serial gate — its wall clock is charged to
# every gate run, forever. The derived set is small (about a dozen actions) and
# this bounds the tail if a page ever renders many rows of one.
_MAX_REVEAL_CLICKS = 40


class TestNoBoxGrowsUnbounded(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if sync_playwright is None:
            browser_required.skip_or_fail('playwright not installed')
        if os.environ.get('RP_STORAGE_BACKEND') == 'sqlite':
            raise unittest.SkipTest('layout is backend-agnostic — measured once')
        seeder = _ROOT / 'packaging' / 'seed-demo-data.py'
        if not seeder.is_file():
            raise unittest.SkipTest('demo seeder not in this tree')
        cls.data_dir = tempfile.mkdtemp(prefix='rp-boxes-')
        proc = subprocess.run(
            [sys.executable, str(seeder), '--data-dir', cls.data_dir, '--apply'],
            capture_output=True, cwd=str(_ROOT), timeout=900)
        if proc.returncode != 0:
            raise unittest.SkipTest(
                'demo seeder failed: ' + proc.stderr.decode(errors='replace')[-300:])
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
            cls.browser.close(); cls._pw.stop()
            raise unittest.SkipTest(f'app stack not available: {exc}')

    @classmethod
    def tearDownClass(cls):
        try:
            cls.browser.close(); cls._pw.stop()
        finally:
            cls._shutdown()

    def _pages(self):
        html = (_ROOT / 'server' / 'html' / 'index.html').read_text()
        seen, out = set(), []
        for m in re.finditer(r'class="nav-btn[^"]*"[^>]*\sdata-page="([a-z-]+)"', html):
            if m.group(1) not in seen:
                seen.add(m.group(1)); out.append(m.group(1))
        return out

    def test_every_page_caps_its_variable_row_boxes(self):
        pages = self._pages()
        # v6.4.3: was `> 50`, which passed at 74 while SIX real pages were
        # being silently excluded by the enumeration regex (tickets,
        # contacts, virtualization, provisioning, billing, kb — all of them
        # row-heavy, and none ever measured). A floor that low cannot tell
        # 'the walk works' from 'the walk lost a tenth of the product', so
        # it pins the real number: raise it deliberately when a page is
        # added, and a silent drop fails here.
        self.assertGreaterEqual(len(pages), 80, 'page enumeration lost pages')
        ctx = self.browser.new_context(viewport={'width': 1440, 'height': 900})
        ctx.add_init_script("try { localStorage.setItem('rp_pagetabs', 'stacked'); } catch (e) {}")  # one long page: every card is in this walk
        page = ctx.new_page()
        findings, measured, clicked = {}, 0, 0
        fixed_seen, fixed_long = 0, []
        self._reveal_budget = _MAX_REVEAL_CLICKS
        try:
            page.goto(self.base + '/index.html')
            # The seeder builds its own operator accounts; there is no 'admin'.
            page.fill('#login-user', 'alice')
            page.fill('#login-pass', 'demo')
            page.click('#login-form button[type="submit"]')
            page.wait_for_selector('#app', state='visible', timeout=90000)
            page.wait_for_timeout(6000)
            for name in pages:
                page.evaluate("n => { try { showPage(n) } catch (e) {} }", name)
                page.wait_for_timeout(1200)
                if name == 'self':
                    # The Self page fills its key/value tables after a fetch that
                    # can outlast the fixed settle above; without this the control
                    # below measured an empty page and read as 'no declarations'.
                    try:
                        page.wait_for_selector('#app .page.active table[data-rows="fixed"]', timeout=10000)
                    except Exception:
                        pass
                measured += 1
                bad = [b for b in page.evaluate(_MEASURE) if not _exempt(b)]
                if bad:
                    findings[name] = bad
                fx = page.evaluate(_MEASURE_FIXED)
                fixed_seen += len(fx)
                fixed_long.extend((name, f) for f in _too_long(fx))
                clicked += self._reveal_and_remeasure(page, name, findings)
        finally:
            page.close(); ctx.close()

        self.assertGreaterEqual(measured, 80, 'the walk visited fewer pages than exist')
        # Control on the reveal pass. If nothing was ever clicked, the pass
        # measured nothing and its absence of findings means nothing — the same
        # shape as a filter that empties the population it was meant to widen.
        self.assertGreater(
            clicked, 0,
            'the reveal pass clicked no control on any of the %d pages — either '
            'the derived action set (%s) no longer matches the markup, or the '
            'seeded fleet renders none of them'
            % (measured, sorted(_REVEAL_ACTIONS)))
        # Control for the declaration check: if no fixed table was ever on screen
        # the claim was never tested, and `fixed_long == []` means nothing.
        self.assertGreater(
            fixed_seen, 0,
            'the walk saw no data-rows="fixed" table on any page — either the '
            'declarations are gone or the pages that hold them did not render')
        self.assertEqual(
            fixed_long, [],
            'these tables are declared data-rows="fixed" but render more than '
            '%d rows — cap them in a scrollable-table-wrap instead: %s'
            % (_FIXED_MAX_ROWS, fixed_long))
        self.assertEqual(findings, {}, 'These boxes render past the ~15-line cap '
                         'and neither they nor any ancestor scroll:\n' +
                         json.dumps(findings, indent=2))

    def _reveal_and_remeasure(self, page, name, findings):
        """Click the page's reveal controls, then measure again.

        Returns how many controls were clicked, because the caller has to be
        able to tell 'nothing was hidden' from 'nothing was tried'.
        """
        if not _REVEAL_ACTIONS:
            return 0
        # Scoped to the ACTIVE page: a trigger sitting in some other page's
        # markup reveals a panel that is still display:none, which _MEASURE
        # skips — clicking it costs time and measures nothing.
        sel = ', '.join('.page.active [data-action="%s"]' % a
                        for a in sorted(_REVEAL_ACTIONS))
        clicked = 0
        seen = set()
        for handle in page.query_selector_all(sel):
            if self._reveal_budget <= 0:
                break
            try:
                act = handle.get_attribute('data-action')
                if act in seen:
                    continue    # one per panel per page is enough to reveal it
                seen.add(act)
                # el.click(), not Playwright's click(): actionability is the
                # wrong question here. A control that is off-screen, covered or
                # zero-box is exactly the population this pass exists for — an
                # is_visible() filter left it empty, and the actionability
                # timeout then swallowed the five controls that did pass it.
                # The dispatcher is delegated on document, so a programmatic
                # click runs the real handler with the element's data-arg.
                handle.evaluate('el => el.click()')
            except Exception:
                continue        # a control that refuses to click is not a finding
            self._reveal_budget -= 1
            clicked += 1
            page.wait_for_timeout(500)
            bad = [b for b in page.evaluate(_MEASURE) if not _exempt(b)]
            if bad:
                findings.setdefault(name + ' (after reveal)', []).extend(bad)
            # A reveal control can also open a dialog; leave the page as we
            # found it so the next click is not measured through an overlay.
            try:
                page.keyboard.press('Escape')
                page.wait_for_timeout(150)
            except Exception:
                pass
        return clicked

    def test_the_measurement_can_actually_see_a_violation(self):
        """Positive control. Every assertion above is 'nothing was found', which
        is exactly the shape that passes when the instrument is broken — a bad
        selector, a failed login, a page that never rendered. Force a tall
        uncapped box into a live page and require the measurement to report it."""
        ctx = self.browser.new_context(viewport={'width': 1440, 'height': 900})
        ctx.add_init_script("try { localStorage.setItem('rp_pagetabs', 'stacked'); } catch (e) {}")  # one long page: every card is in this walk
        page = ctx.new_page()
        try:
            page.goto(self.base + '/index.html')
            page.fill('#login-user', 'alice')
            page.fill('#login-pass', 'demo')
            page.click('#login-form button[type="submit"]')
            page.wait_for_selector('#app', state='visible', timeout=90000)
            page.wait_for_timeout(4000)
            page.evaluate("""() => {
              const p = document.querySelector('#app .page.active');
              const d = document.createElement('div');
              d.id = 'rp-probe-tall-box';
              for (let i = 0; i < 40; i++) {
                const r = document.createElement('div');
                r.style.height = '40px'; r.textContent = 'row ' + i;
                d.appendChild(r);
              }
              p.appendChild(d);
            }""")
            found = [b['id'] for b in page.evaluate(_MEASURE)]
            self.assertIn('rp-probe-tall-box', found,
                          'the measurement cannot see a 1600px 40-child box — '
                          'it would report a clean sweep no matter what shipped')
        finally:
            page.close(); ctx.close()

    def test_the_fixed_row_check_can_see_a_long_table(self):
        """Positive control for the data-rows="fixed" check. A declaration that
        lies — a 20-row table that claims to be fixed — must be reported, or the
        zero-ceiling ratchet would let any variable table declare its way out of
        the cap."""
        ctx = self.browser.new_context(viewport={'width': 1440, 'height': 900})
        ctx.add_init_script("try { localStorage.setItem('rp_pagetabs', 'stacked'); } catch (e) {}")  # one long page: every card is in this walk
        page = ctx.new_page()
        try:
            page.goto(self.base + '/index.html')
            page.fill('#login-user', 'alice')
            page.fill('#login-pass', 'demo')
            page.click('#login-form button[type="submit"]')
            page.wait_for_selector('#app', state='visible', timeout=90000)
            page.wait_for_timeout(4000)
            page.evaluate("""() => {
              const p = document.querySelector('#app .page.active');
              const t = document.createElement('table');
              t.setAttribute('data-rows', 'fixed');
              t.id = 'rp-probe-long-fixed';
              for (let i = 0; i < 20; i++) {
                const r = t.insertRow(); r.insertCell().textContent = 'row ' + i;
              }
              p.appendChild(t);
            }""")
            seen = page.evaluate(_MEASURE_FIXED)
            self.assertTrue(any(f['rows'] == 20 for f in seen),
                            'the check did not see a visible 20-row fixed table')
            self.assertTrue(_too_long(seen),
                            'a 20-row table declared fixed was not reported')
        finally:
            page.close(); ctx.close()

    def _many_rows_page(self, extended=True):
        """A signed-in page of a browser whose /api/ GET answers carry 40-row lists (`extended`), or the seed's own answers."""
        ctx = self.browser.new_context(viewport={'width': 1440, 'height': 900})
        ctx.add_init_script("try { localStorage.setItem('rp_pagetabs', 'stacked'); localStorage.setItem('rp_tour_done', '1'); } catch (e) {}")  # one long page: every card is in this walk
        if extended:
            ctx.route('**/api/**', _extend_route)
        page = ctx.new_page()
        page.goto(self.base + '/index.html')
        page.fill('#login-user', 'alice')
        page.fill('#login-pass', 'demo')
        page.click('#login-form button[type="submit"]')
        page.wait_for_selector('#app', state='visible', timeout=90000)
        page.wait_for_timeout(6000)
        return ctx, page

    @staticmethod
    def _open_settings_tab(page, tab):
        try:
            page.click('#settings-tab-btn-' + tab, timeout=3000)
        except Exception:
            page.evaluate("t => { try { switchSettingsTab(t) } catch (e) {} }", tab)
        page.evaluate(rendered_walk.SETTLE_JS, {'root': '#settings-pane-' + tab, 'quiet': 500, 'max': 5000})

    def _natural_settings_boxes(self, tabs, opts):
        """{'settings:<tab>': boxes} of the same panes with the answers as the seed gives them, without the 40-row extension."""
        ctx, page = self._many_rows_page(extended=False)
        out = {}
        try:
            page.evaluate("n => { try { showPage(n) } catch (e) {} }", 'settings')
            page.evaluate(rendered_walk.SETTLE_JS, {'quiet': 500, 'max': 6000})
            for tab in tabs:
                self._open_settings_tab(page, tab)
                res = page.evaluate(_MEASURE_MANY, dict(opts, root='#settings-pane-' + tab))
                out['settings:' + tab] = res.get('boxes', [])
        finally:
            page.close(); ctx.close()
        return out

    def test_every_page_caps_its_lists_when_they_grow_to_forty_rows(self):
        """A list of 40 rows, on every page, still scrolls inside a box: see the block above _MANY_ROWS."""
        pages = self._pages()
        self.assertGreaterEqual(len(pages), 80, 'page enumeration lost pages')
        ctx, page = self._many_rows_page()
        findings, measured, widest, n_panes = {}, 0, 0, 0
        opts = {'cardRows': sorted(CARD_ROWS), 'exemptIds': sorted(MANY_ROWS_EXEMPT)}
        try:
            for name in pages:
                page.evaluate("n => { try { showPage(n) } catch (e) {} }", name)
                page.evaluate(rendered_walk.SETTLE_JS, {'quiet': 500, 'max': 6000})      # the page's loaders have drawn: no DOM change for half a second
                res = page.evaluate(_MEASURE_MANY, opts)
                if 'error' in res:
                    findings[name] = [res]
                    continue
                measured += res['measured']
                widest = max(widest, res['widest'])
                if res['boxes']:
                    findings[name] = res['boxes']
                if name == 'settings':
                    for tab in page.evaluate(_SETTINGS_TABS_JS):
                        self._open_settings_tab(page, tab)
                        pane_res = page.evaluate(_MEASURE_MANY, dict(opts, root='#settings-pane-' + tab))
                        n_panes += 1
                        if 'error' not in pane_res:
                            measured += pane_res['measured']
                            widest = max(widest, pane_res['widest'])
                            if pane_res['boxes']:
                                findings['settings:' + tab] = pane_res['boxes']
                elif name in _PANE_PAGES:
                    for act, arg in page.evaluate(_PANE_ACTIONS_JS)[:10]:
                        page.evaluate(_PANE_CLICK_JS, [act, arg])
                        page.evaluate(rendered_walk.SETTLE_JS, {'quiet': 400, 'max': 4000})
                        pane_res = page.evaluate(_MEASURE_MANY, opts)
                        n_panes += 1
                        if 'error' not in pane_res:
                            measured += pane_res['measured']
                            widest = max(widest, pane_res['widest'])
                            if pane_res['boxes']:
                                findings['%s:%s:%s' % (name, act, arg)] = pane_res['boxes']
        finally:
            page.close(); ctx.close()
        self.assertGreaterEqual(n_panes, 20, 'the walk opened %d tab panes (14 of Settings and the tabs of four pages): it measured the first pane of each' % n_panes)
        # A Settings pane is mostly a form: its rows come from the product (46 alert parameters, 17 switches of the security card), not from the
        # fleet, and a scroll box inside a card would hide fields. Such a box holds the same rows when the answers are NOT extended. A list holds 40
        # with the extension and its own few without, so a box that was flagged in both walks with the same rows is a form; one that grew is a list.
        flagged = sorted(k.split(':', 1)[1] for k in findings if k.startswith('settings:'))
        forms = 0
        if flagged:
            natural = self._natural_settings_boxes(flagged, opts)
            for k in ['settings:' + tab for tab in flagged]:
                same = {(b['p'], b['rowSig'], b['rows']) for b in natural.get(k, [])}
                left = [b for b in findings[k] if (b['p'], b['rowSig'], b['rows']) not in same]
                forms += len(findings[k]) - len(left)
                if left:
                    findings[k] = left
                else:
                    del findings[k]
        self.assertGreaterEqual(forms, 6, 'the walk without the extension recognised %d form boxes (11 at 8.0.2): it did not see the panes' % forms)
        # Control: the extension reached the renderers. On the seeded fleet the widest list is the 42-cell calendar
        # and the alert table; with the route working at least one box per ten pages holds the full 40.
        self.assertGreaterEqual(measured, 150, 'the walk found almost no list box: %d' % measured)
        self.assertGreaterEqual(widest, _MANY_ROWS, 'no list reached %d rows, so the route did not extend the answers' % _MANY_ROWS)
        self.assertEqual(findings, {}, 'These boxes hold more than 15 rows (or are taller than ~15 lines) with no ancestor that '
                                       'scrolls them once the lists are 40 rows long:\n' + json.dumps(findings, indent=2))

    def test_the_many_rows_measurement_sees_an_uncapped_list_and_not_a_capped_one(self):
        """Controls of the walk above, on the same instrument: an uncapped 40-row list is reported, the same list inside
        .scroll-cap is not, and a list of cards is not a list of rows."""
        ctx = self.browser.new_context(viewport={'width': 1440, 'height': 900})
        ctx.add_init_script("try { localStorage.setItem('rp_pagetabs', 'stacked'); localStorage.setItem('rp_tour_done', '1'); } catch (e) {}")
        page = ctx.new_page()
        try:
            page.goto(self.base + '/index.html')
            page.fill('#login-user', 'alice')
            page.fill('#login-pass', 'demo')
            page.click('#login-form button[type="submit"]')
            page.wait_for_selector('#app', state='visible', timeout=90000)
            page.wait_for_timeout(4000)
            page.evaluate("""() => {
              const p = document.querySelector('#app .page.active');
              const mk = (id, cls, child) => { const d = document.createElement('div'); d.id = id; if (cls) d.className = cls;
                for (let i = 0; i < 40; i++) { const r = document.createElement('div'); r.className = child; r.style.height = '30px'; r.textContent = 'row ' + i; d.appendChild(r); }
                p.appendChild(d); };
              mk('rp-probe-open', '', 'probe-row');
              mk('rp-probe-capped', 'scroll-cap', 'probe-row');
              mk('rp-probe-cards', '', 'dash-card');
            }""")
            res = page.evaluate(_MEASURE_MANY, {'cardRows': sorted(CARD_ROWS), 'exemptIds': sorted(MANY_ROWS_EXEMPT)})
            ids = [b['p'] for b in res['boxes']]
            self.assertTrue(any('rp-probe-open' in p for p in ids), 'an uncapped 40-row list was not reported: %s' % ids)
            self.assertFalse(any('rp-probe-capped' in p for p in ids), 'a list inside .scroll-cap was reported: %s' % ids)
            self.assertFalse(any('rp-probe-cards' in p for p in ids), 'a stack of cards was reported as a list of rows: %s' % ids)
        finally:
            page.close(); ctx.close()

    def test_the_extension_makes_forty_rows_out_of_a_short_list(self):
        """The helper itself, no browser: a list of records, a map of records and a list of strings reach 40, the
        records stay distinct, and a scalar or a short mixed list is left alone."""
        out = _extend({'items': [{'id': 'a', 'name': 'x'}, {'id': 'b', 'name': 'y'}], 'by_id': {'p': {'v': 1}, 'q': {'v': 2}},
                       'tags': ['t1', 't2'], 'n': 3, 'mixed': [1, 'a']})
        self.assertEqual(len(out['items']), _MANY_ROWS)
        self.assertEqual(len({r['id'] for r in out['items']}), _MANY_ROWS)
        self.assertEqual(len(out['by_id']), _MANY_ROWS)
        self.assertEqual(len(out['tags']), _MANY_ROWS)
        self.assertEqual((out['n'], out['mixed']), (3, [1, 'a']))


class TestTheExemptionsAreHonest(unittest.TestCase):
    """No browser needed — cheap checks that keep the exemption list from
    rotting into a place to hide a real box."""

    def test_every_exemption_states_a_reason(self):
        for eid, why in EXEMPT.items():
            with self.subTest(box=eid):
                self.assertGreater(len(why), 30, f'{eid} has no real reason')

    def test_every_exempt_id_still_exists(self):
        html = (_ROOT / 'server' / 'html' / 'index.html').read_text()
        for eid in EXEMPT:
            with self.subTest(box=eid):
                self.assertIn(f'id="{eid}"', html,
                              f'{eid} is exempt but no longer in the markup')

    def test_the_subtree_exemption_is_a_declared_exemption_that_exists(self):
        """A subtree exemption hides every box inside the container, so the container has to be one the rest of the file already exempts
        with a reason, still in the markup, and the rule has to stop at it (a box inside the Home grid is still measured)."""
        html = (_ROOT / 'server' / 'html' / 'index.html').read_text()
        for eid in EXEMPT_SUBTREE:
            self.assertIn(eid, EXEMPT)
            self.assertIn(f'id="{eid}"', html)
        self.assertTrue(_exempt({'id': '', 'anc': ['page-docs', 'docs-container']}))
        self.assertTrue(_exempt({'id': 'dash-grid', 'anc': []}))
        self.assertFalse(_exempt({'id': 'feed', 'anc': ['dash-grid']}), 'the Home grid is exempt as a box, not as a subtree')

    def test_the_capacity_top_lists_are_cut_at_five_by_the_server(self):
        """The reason the Reports capacity box is exempt from the forty-row walk: the claim is checked, not trusted."""
        src = (_ROOT / 'server' / 'cgi-bin' / 'api.py').read_text()
        self.assertRegex(src, r'def _top\(lst, n=5\):\n\s+return \[\{[^\n]*\n[^\n]*\[:n\]\]',
                         'the capacity top lists are no longer cut at five in api.py: cap the three lists of loadReportsCapacity '
                         'with .scroll-cap and drop reports-capacity from MANY_ROWS_EXEMPT')

    def test_the_many_rows_exemptions_state_a_reason_and_still_exist(self):
        html = (_ROOT / 'server' / 'html' / 'index.html').read_text()
        for eid, why in MANY_ROWS_EXEMPT.items():
            with self.subTest(box=eid):
                self.assertGreater(len(why), 30, f'{eid} has no real reason')
                self.assertIn(f'id="{eid}"', html, f'{eid} is exempt but no longer in the markup')
        for sig, why in CARD_ROWS.items():
            with self.subTest(rows=sig):
                self.assertGreater(len(why), 20, f'{sig} has no real reason')
                self.assertRegex(sig, r'^[A-Z]+\.[a-z-]+$')

    def test_the_reveal_derivation_is_not_empty(self):
        """A derived target set can break silently: the regex stops matching,
        the set is empty, the reveal pass clicks nothing and the walk still
        reports a clean sweep. Assert the derivation, not just its result."""
        self.assertGreaterEqual(
            len(_REVEAL_ACTIONS), 8,
            'only %d reveal actions derived (%s) — the extraction is broken, '
            'or every reveal-and-fill panel left the product at once'
            % (len(_REVEAL_ACTIONS), sorted(_REVEAL_ACTIONS)))

    def test_the_reveal_set_excludes_the_destructive_openers(self):
        """Negative control on the safety filter. These five un-hide a panel
        AND act first — a self-update, a docker prune, a storage action, a SCIM
        save, a command exec — so the walk must never click them."""
        for name in ('runSelfUpdate', 'dockerPruneRun', 'storageRunAction',
                     'saveScim', 'sendExecCmd'):
            with self.subTest(action=name):
                self.assertNotIn(name, _REVEAL_ACTIONS)

    def test_every_reveal_action_still_exists_in_the_sources(self):
        js = ''.join(
            q.read_text() for q in
            sorted((_ROOT / 'server' / 'html' / 'static' / 'js').glob('app*.js')))
        for name in sorted(_REVEAL_ACTIONS):
            with self.subTest(action=name):
                self.assertRegex(js, rf'function {re.escape(name)}\s*\(')

    def test_the_row_threshold_matches_the_documented_rule(self):
        """The bug this file was written for: three copies of the threshold,
        all disagreeing with the ~15-line rule. One constant now, and it has to
        stay 15 or the measurement above is checking a different policy than
        the code applies."""
        js = (_ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text()
        self.assertIn('const ROW_SCROLL_THRESHOLD = 15', js)
        self.assertEqual(js.count('const SCROLL_THRESHOLD = ROW_SCROLL_THRESHOLD'), 3,
                         'a call site stopped using the shared threshold')


if __name__ == '__main__':
    unittest.main()
