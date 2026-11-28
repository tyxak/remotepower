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

The walk also reads the gap between a field label and its field, the gap between an icon and its text (on every element that has one, not only a button), the gap
between two buttons of a table cell, the gap between a host's icon and its name, whether a table head sits on the side of its cells
(in Arabic too: the Settings panes, the host drawer and every dialog are in that walk), and, at 390px, the card gap, the pager and the 44px tap target (the
Settings panes included). One rule needs no page: it makes an element of every control the templates can draw and reads its radius, because the walk only sees the
controls the demo seed puts on a page (the filter of a host drawer section and the search of the sidebar were 6px and 8px round and no walk read them).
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

LABEL_GAP = 6            # a field label above its field
ICON_GAP = 5             # an icon beside the text it belongs to
CELL_GAP = 6             # two buttons in one table cell
STANDARD_H = 34          # a standard button, outside a table row and a pager
PHONE_H = 44             # the same button at 390px: the phone block asks for a 44px tap target
CELL_H = 24              # a button in a table row (a row stretches it to 26 beside a .btn-sm; the fault is 32)
CARD_GAPS = {12, 16, 22}  # stacked cards: 16, the dense stacks (doc, advisory, day cards) 12, the Home grid 22
CARD_RADIUS = {'11px'}
CONTROL_RADIUS = {'7px'}

# Classes that set their own size: a button that names one of them is not a standard button.
COMPACT = ('btn-sm', 'btn-xs', 'cell-sm', 'dash-size')

# Input types that are not a box with text in it: the rule of a text-like control does not reach them (the page walk leaves the same ones out).
NOT_TEXT_LIKE = {'checkbox', 'radio', 'hidden', 'range', 'color', 'file', 'button', 'submit', 'reset', 'image'}

# One table cell per run of buttons of the templates (the cell's classes, the buttons' tags and classes, the white space between them), made in the document, and the
# gaps between the buttons.
_CELL_RUN_GAPS = """(items) => items.map(([tdc, buttons, glues]) => {
  const card = document.createElement('div'); card.className = 'table-card';
  const tbl = document.createElement('table'), tb = document.createElement('tbody'), tr = document.createElement('tr'), td = document.createElement('td');
  td.className = tdc.join(' '); tr.appendChild(td); tb.appendChild(tr); tbl.appendChild(tb); card.appendChild(tbl); document.body.appendChild(card);
  const els = buttons.map(([tag, classes], i) => {
    if (i > 0 && glues[i - 1] === ' ') td.appendChild(document.createTextNode(' '));
    const b = document.createElement(tag); b.className = classes.join(' '); b.textContent = 'Label'; td.appendChild(b); return b;
  });
  const rs = els.map(b => b.getBoundingClientRect());
  const gaps = rs.slice(1).map((r, i) => Math.round((r.left - rs[i].right) * 10) / 10);
  card.remove();
  return gaps;
})"""

# One element per [tag, type, classes] of the templates, made in the document, and its computed border radius.
_CONTROL_RADII = """(items) => items.map(([tag, typ, classes]) => {
  const el = document.createElement(tag);
  if (tag === 'input') el.type = typ;
  el.className = classes.join(' ');
  document.body.appendChild(el);
  const r = getComputedStyle(el).borderRadius;
  el.remove();
  return r;
})"""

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
                  // a setting row of the host drawer holds compact inputs, so its buttons are compact too (.drawer-setting-row .btn-icon: 26px)
                  compact: opts.compact.some(c => b.classList.contains(c)) || /(^|\\s)isl-/.test(b.className.toString()) || !!b.closest('.drawer-setting-row'), t: (b.textContent || '').trim().slice(0, 14)});
  }
  // controls on one line: the spread of their heights (a listbox, which is tall on purpose, is left out)
  const CTL = el => el.tagName === 'BUTTON' || el.tagName === 'SELECT' || (el.tagName === 'INPUT' && !['checkbox', 'radio', 'hidden', 'range', 'file', 'color'].includes(el.type))
    || (el.tagName === 'A' && /(^|\\s)btn/.test(el.className.toString())) || el.classList.contains('rp-ddwrap');
  for (const par of [root, ...root.querySelectorAll('*')]) {
    if (!vis(par) || par.closest('svg')) continue;
    const kids = [...par.children].filter(k => vis(k) && CTL(k) && k.getBoundingClientRect().height > 12 && !(k.classList.contains('rp-ddwrap') && k.getBoundingClientRect().height > 40));
    if (kids.length < 2) continue;
    // the controls of one line are the ones whose boxes overlap in height (a bucket of the centres put a 40px and a 44px control on two lines when a boundary fell between them)
    const lines = [];
    kids.map(k => { const r = k.getBoundingClientRect(); return {h: r.height, s: sig(k).slice(0, 30), x: r.left, w: r.width, top: r.top, bottom: r.bottom}; })
      .sort((a, b) => a.top - b.top).forEach(it => { const ln = lines[lines.length - 1]; if (ln && it.top < ln.bottom - 2) { ln.items.push(it); ln.bottom = Math.max(ln.bottom, it.bottom); } else lines.push({items: [it], bottom: it.bottom}); });
    lines.map(ln => ln.items).forEach(row => {
      if (row.length < 2) return;
      const hs = row.map(x => x.h), spread = Math.max(...hs) - Math.min(...hs);
      if (spread >= 1.5) out.rows.push({par: sig(par).slice(0, 44), spread: Math.round(spread * 10) / 10, items: row.map(x => x.s + ':' + Math.round(x.h)).join(' | ')});
      // the gap between neighbours that are buttons (small gaps only: a bigger one is a spread-out row)
      const bs = row.filter(x => /^button/.test(x.s)).sort((a, b) => a.x - b.x);
      for (let i = 1; i < bs.length; i++) { const g = Math.round((bs[i].x - (bs[i - 1].x + bs[i - 1].w)) * 10) / 10; if (g >= 0 && g <= 14) out.gaps.push({k: sig(par).replace(/#[^.]*/, '').slice(0, 40), g}); }
    });
  }
  // the field label of a form group (a label that does not hold its own checkbox) and the gap to the field right below it
  out.labels = [];
  for (const lb of root.querySelectorAll('.form-group > label')) {
    if (!vis(lb) || lb.querySelector('input[type=checkbox], input[type=radio]') || lb.classList.contains('wiz-switch')) continue;
    const f = lb.nextElementSibling;
    if (!f || !vis(f) || !f.matches('input, select, textarea, .rp-ddwrap, .dev-combo')) continue;
    const a = lb.getBoundingClientRect(), b = f.getBoundingClientRect();
    if (b.top < a.bottom - 1) continue;
    out.labels.push({gap: Math.round((b.top - a.bottom) * 10) / 10, cls: lb.className.toString().slice(0, 30), p: sig(lb.parentElement).slice(0, 40)});
  }
  // a host name next to its icon (the Devices table, the roster): the gap between the icon and the text of the name
  out.names = [];
  for (const a of root.querySelectorAll('a, span, div')) {
    const svg = a.querySelector(':scope > svg.distro-icon');
    if (!svg || !vis(a)) continue;
    const tn = [...a.childNodes].find(n => n.nodeType === 3 && n.textContent.trim());
    if (!tn) continue;
    const rg = document.createRange(); rg.selectNodeContents(tn);
    const tr = rg.getBoundingClientRect(), sr = svg.getBoundingClientRect();
    if (tr.width === 0) continue;
    out.names.push({gap: Math.round(Math.max(tr.left - sr.right, sr.left - tr.right) * 10) / 10, p: sig(a).slice(0, 40)});
  }
  // the text alignment of each table head cell against the cells under it (the physical side: start follows the direction of the document)
  out.tables = 0; out.cols = 0; out.align = [];
  const rtl = getComputedStyle(document.documentElement).direction === 'rtl';
  const side = el => { let a = getComputedStyle(el).textAlign; if (a === 'start' || a === 'justify') a = rtl ? 'right' : 'left'; else if (a === 'end') a = rtl ? 'left' : 'right'; return a; };
  for (const tbl of root.querySelectorAll('table')) {
    if (!vis(tbl) || tbl.closest('svg') || !tbl.tHead || !tbl.tHead.rows.length || !tbl.tBodies[0]) continue;
    const rows = [...tbl.tBodies[0].rows].filter(r => vis(r) && !r.querySelector('td[colspan]')).slice(0, 12);
    if (!rows.length) continue;
    out.tables++;
    [...tbl.tHead.rows[tbl.tHead.rows.length - 1].cells].forEach((th, i) => {
      if (!vis(th) || !th.textContent.trim()) return;
      const cells = rows.map(r => r.cells[i]).filter(c => c && vis(c) && c.textContent.trim());
      if (!cells.length) return;
      out.cols++;
      const n = {}; cells.forEach(c => { const s = side(c); n[s] = (n[s] || 0) + 1; });
      const dom = Object.keys(n).sort((a, b) => n[b] - n[a])[0];
      if (dom !== side(th)) out.align.push({t: sig(tbl).slice(0, 40), col: i, th: th.textContent.trim().slice(0, 16), head: side(th), body: dom});
    });
  }
  // an icon beside its text: any element (not only a button) with an svg as a direct child and text next to it. The gap runs from the icon to the first character
  // that is not a space (the space after an inline icon is part of the text node's box and would read as part of the text). A sparkline or a chart is not an icon.
  out.icons = [];
  for (const el of root.querySelectorAll('*')) {
    if (el.closest('svg') || el.tagName.toLowerCase() === 'svg' || !vis(el)) continue;
    const svg = [...el.children].find(k => k.tagName.toLowerCase() === 'svg' && vis(k));
    if (!svg) continue;
    const sr = svg.getBoundingClientRect();
    if (sr.width < 6 || sr.width > 24 || /spark|chart|trend/.test(svg.getAttribute('class') || '') || svg.getAttribute('preserveAspectRatio') === 'none') continue;
    let tr = null;
    for (const n of el.childNodes) {
      if (n === svg) continue;
      if (n.nodeType === 3 && n.textContent.trim()) {
        // the box of the text without the spaces around it, on the line that holds the icon (text of the other direction, a name in Latin letters on an Arabic page, stands
        // the other way round, so the nearest edge is the gap and not the first character)
        const s = n.textContent, from = s.search(/\\S/), to = s.replace(/\\s+$/, '').length;
        const rg = document.createRange(); rg.setStart(n, from); rg.setEnd(n, to);
        const mid = sr.top + sr.height / 2;
        let best = null, bestGap = Infinity;
        for (const q of rg.getClientRects()) {
          if (q.width <= 0 || Math.abs(q.top + q.height / 2 - mid) > Math.max(sr.height, q.height)) continue;      // a box on another line
          const g = Math.max(q.left - sr.right, sr.left - q.right);
          if (g >= -1 && g < bestGap) { best = q; bestGap = g; }
        }
        if (best) { tr = best; break; }
      } else if (n.nodeType === 1 && n.tagName.toLowerCase() !== 'svg' && n.textContent.trim() && vis(n)) { tr = n.getBoundingClientRect(); break; }
    }
    if (!tr || tr.width <= 0) continue;
    const gap = Math.max(tr.left - sr.right, sr.left - tr.right);
    if (gap < -1 || Math.abs(tr.top + tr.height / 2 - (sr.top + sr.height / 2)) > Math.max(sr.height, tr.height)) continue;    // stacked, not side by side
    out.icons.push({gap: Math.round(gap * 10) / 10, k: sig(el).slice(0, 44), cls: el.className.toString().slice(0, 80), sz: Math.round(sr.width), t: (el.textContent || '').trim().slice(0, 18)});
  }
  const CARD = '.dash-card, .settings-section, .table-card, .stat-card, details.doc-card, details.dash-card, .doc-card';
  for (const el of root.querySelectorAll(CARD)) {
    if (!vis(el)) continue;
    const cs = getComputedStyle(el);
    out.radii.push({f: 'card', rad: cs.borderRadius, k: sig(el).slice(0, 40)});
    let n = el.nextElementSibling;
    while (n && (n.tagName === 'SCRIPT' || n.tagName === 'STYLE' || !vis(n))) n = n.nextElementSibling;
    if (!n || !n.matches(CARD) || el.parentElement.closest('.scroll-cap, .scroll-cap-sm, .scroll-cap-lg')) continue;   // a list of compact cards in a scroll box (the incidents of the status page) is a list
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


# At phone width (390px) the phone block of the stylesheet sets its own larger boxes (40px buttons, 44px fields), so the rules above do not apply; what must
# hold there is that nothing scrolls sideways, that stacked cards keep the card gap (the grid gap of a two-column grid once stacked on the card's margin:
# 28px) and that the pager's controls share a height.
_MEASURE_PHONE = """(opts) => {
  const root = document.querySelector(opts.root || '#app .page.active');
  if (!root) return {error: 'no root'};
  const vis = el => { const s = getComputedStyle(el); return s.display !== 'none' && s.visibility !== 'hidden' && el.getBoundingClientRect().height > 0; };
  const sig = el => el.tagName.toLowerCase() + (el.id ? '#' + el.id : '') + '.' + [...el.classList].slice(0, 3).join('.');
  const out = {over: document.documentElement.scrollWidth - document.documentElement.clientWidth, cards: [], pagers: [], btn: []};
  const CARD = '.dash-card, .settings-section, .table-card, .stat-card, details.doc-card, details.dash-card, .doc-card';
  for (const b of root.querySelectorAll('button')) {
    if (!vis(b) || b.closest('svg')) continue;
    const base = ['btn-primary', 'btn-secondary', 'enroll-btn', 'btn-icon'].find(c => b.classList.contains(c));
    if (!base) continue;
    out.btn.push({h: Math.round(b.getBoundingClientRect().height * 10) / 10, cls: b.className.toString().slice(0, 60), base, cell: !!b.closest('td'), pager: !!b.closest('.table-pager'),
                  compact: opts.compact.some(c => b.classList.contains(c)) || /(^|\\s)isl-/.test(b.className.toString()), t: (b.textContent || '').trim().slice(0, 14)});
  }
  for (const el of root.querySelectorAll(CARD)) {
    if (!vis(el)) continue;
    let n = el.nextElementSibling;
    while (n && (n.tagName === 'SCRIPT' || n.tagName === 'STYLE' || !vis(n))) n = n.nextElementSibling;
    if (!n || !n.matches(CARD) || el.parentElement.closest('.scroll-cap, .scroll-cap-sm, .scroll-cap-lg')) continue;   // a list of compact cards in a scroll box (the incidents of the status page) is a list
    const a = el.getBoundingClientRect(), b = n.getBoundingClientRect();
    if (Math.abs(b.left - a.left) < 4 && b.top >= a.bottom - 1) out.cards.push({gap: Math.round((b.top - a.bottom) * 10) / 10, a: sig(el).slice(0, 40), par: sig(el.parentElement).slice(0, 40)});
  }
  for (const pg of root.querySelectorAll('.table-pager')) {
    if (!vis(pg)) continue;
    const hs = [...pg.querySelectorAll('button, select')].filter(vis).map(c => Math.round(c.getBoundingClientRect().height));
    if (hs.length > 1) out.pagers.push({spread: Math.max(...hs) - Math.min(...hs), id: pg.id});
  }
  // controls on one line: the spread of their heights. The host chip and the replay button of the timeline were 40px and 44px apart when the icon button went to 44px.
  out.chiprows = [...root.querySelectorAll('.tl-head')].filter(h => vis(h) && h.querySelector('.tl-devchip') && h.querySelector('.btn-icon')).length;
  out.rows = [];
  const CTL = el => el.tagName === 'BUTTON' || el.tagName === 'SELECT' || (el.tagName === 'INPUT' && !['checkbox', 'radio', 'hidden', 'range', 'file', 'color'].includes(el.type))
    || (el.tagName === 'A' && /(^|\\s)btn/.test(el.className.toString())) || el.classList.contains('rp-ddwrap');
  for (const par of [root, ...root.querySelectorAll('*')]) {
    if (!vis(par) || par.closest('svg')) continue;
    const kids = [...par.children].filter(k => vis(k) && CTL(k) && k.getBoundingClientRect().height > 12 && !(k.classList.contains('rp-ddwrap') && k.getBoundingClientRect().height > 40));
    if (kids.length < 2) continue;
    const lines = [];
    kids.map(k => { const r = k.getBoundingClientRect(); return {h: r.height, s: sig(k).slice(0, 30), top: r.top, bottom: r.bottom}; })
      .sort((a, b) => a.top - b.top).forEach(it => { const ln = lines[lines.length - 1]; if (ln && it.top < ln.bottom - 2) { ln.items.push(it); ln.bottom = Math.max(ln.bottom, it.bottom); } else lines.push({items: [it], bottom: it.bottom}); });
    lines.map(ln => ln.items).forEach(line => {
      if (line.length < 2) return;
      const hs = line.map(x => x.h), spread = Math.max(...hs) - Math.min(...hs);
      if (spread >= 1.5) out.rows.push({par: sig(par).slice(0, 44), spread: Math.round(spread * 10) / 10, items: line.map(x => x.s + ':' + Math.round(x.h)).join(' | ')});
    });
  }
  return out;
}"""


# ── the rules, over the records the page walk returns, so a control can feed them a planted record ──────────────────────────────────────
def standard_buttons_too_short(btns, floor=STANDARD_H):
    return [b for b in btns if not b['compact'] and not b['cell'] and not b['pager'] and b['h'] < floor - 0.5]


def cell_buttons_not_compact(btns):
    return [b for b in btns if b['cell'] and b['base'] == 'btn-icon' and not b['compact'] and b['h'] > CELL_H + 2.5]   # 26 is a neighbour's .btn-sm stretching the row


def pager_buttons_off(btns, select_h=24):
    return [b for b in btns if b['pager'] and abs(b['h'] - select_h) > 0.5]


def labels_off(labels):
    return [l for l in labels if abs(l['gap'] - LABEL_GAP) > 0.6]


def names_off(names):
    return [n for n in names if abs(n['gap'] - ICON_GAP) > 1]


def cell_gaps_off(gaps):
    return [g for g in gaps if g['k'].startswith('td') and abs(g['g'] - CELL_GAP) > 0.5]


# Icons that sit closer than the 5px on purpose: the count badge is flush by design, and the 10px icon of a micro tag ("Reboot" in the patch table) has the 2px of
# a tag that is 10px high. Anything else with an icon beside its text, a button or not, is 5px from it.
ICON_EXEMPT_CLASSES = ('patch-badge',)
ICON_MICRO = 10


def icons_off(icons):
    return [i for i in icons if abs(i['gap'] - ICON_GAP) > 0.6 and i['sz'] > ICON_MICRO and not any(c in i['cls'] for c in ICON_EXEMPT_CLASSES)]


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
    maxDiff = None          # a failure prints the whole list of what the walk found
    _walked = {}
    # the pages of the Arabic walk: those with a table of centred columns, the Devices table and the button rows of the gap rule, and Settings (its
    # 14 panes hold the channel matrix, whose head sat on the physical left over cells on the right). The walk takes the dialogs and the host drawer too.
    AR_PAGES = ['alerts', 'users', 'exposure', 'software-policy', 'devices', 'apikeys', 'patches', 'checks', 'problems', 'cve', 'monitor', 'scripts',
                'cmdb', 'forecast', 'power', 'disk-health', 'ssh-keys', 'scans', 'services', 'maintenance', 'home', 'settings']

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

    def _walk(self, lang, pages=None, dialogs=False):
        """{page: measurement} of the sidebar pages (all, or the given ones) in `lang` at 1440px, and with `dialogs` the static dialogs as `modal:<id>`; made once per key."""
        key = (lang, tuple(pages or ()), dialogs)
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
                if name == 'settings':
                    # the 14 panes of Settings: the page walk reads the General pane, the rest are hidden until a tab is pressed
                    for tab in page.evaluate("() => [...document.querySelectorAll('#page-settings .settings-tab[data-tab]')].map(b => b.getAttribute('data-tab'))"):
                        try:
                            page.click('#settings-tab-btn-' + tab, timeout=3000)
                        except Exception:
                            page.evaluate("t => { try { switchSettingsTab(t) } catch (e) {} }", tab)
                        page.evaluate(rendered_walk.SETTLE_JS, {'root': '#settings-pane-' + tab, 'quiet': 500, 'max': 5000})
                        res['settings:' + tab] = page.evaluate(_MEASURE, {'compact': list(COMPACT), 'root': '#settings-pane-' + tab})
            if dialogs:
                # the host drawer of an agent host and of an agentless host (its SSH row is the one with compact inputs), both tabs, every section open
                import json as _json
                with open(os.path.join(self.data_dir, 'devices.json'), encoding='utf-8') as fh:
                    devs = _json.load(fh)
                agent_ids = [k for k, v in devs.items() if isinstance(v, dict) and not v.get('agentless')][:1]
                agentless_ids = [k for k, v in devs.items() if isinstance(v, dict) and v.get('agentless')][:1]
                for hid in agent_ids + agentless_ids:
                    page.evaluate("id => { try { openDeviceDrawer(id, 'x', 'actions') } catch (e) {} }", hid)
                    page.wait_for_timeout(1200)
                    page.evaluate(rendered_walk.SETTLE_JS, {'root': '#device-drawer .drawer-content', 'quiet': 500, 'max': 5000})
                    for tab in ('actions', 'audit'):
                        page.evaluate("t => { try { switchDrawerTab(t) } catch (e) {} }", tab)
                        page.wait_for_timeout(250)
                        page.evaluate("() => document.querySelectorAll('#device-drawer details').forEach(d => { d.open = true; })")
                        page.evaluate(rendered_walk.SETTLE_JS, {'root': '#device-drawer .drawer-content', 'quiet': 500, 'max': 5000})
                        res['drawer:%s:%s' % (hid, tab)] = page.evaluate(_MEASURE, {'compact': list(COMPACT), 'root': '#device-drawer .drawer-panel'})
                    page.evaluate("() => { try { closeDeviceDrawer() } catch (e) {} document.querySelectorAll('.device-drawer.open').forEach(d => d.classList.remove('open')); }")
                # the static dialogs, opened as openModal does: the forms are where the labels and the radii are
                for mid in rendered_walk.modal_ids():
                    page.evaluate("(() => { document.querySelectorAll('.modal-overlay.active').forEach(e => e.classList.remove('active')); })()")
                    page.evaluate(f"typeof openModal === 'function' && openModal({mid!r})")
                    page.wait_for_timeout(120)
                    if page.evaluate("m => { const e = document.getElementById(m); return !!e && e.classList.contains('active'); }", mid):
                        res['modal:' + mid] = page.evaluate(_MEASURE, {'compact': list(COMPACT), 'root': '#' + mid + ' .modal'})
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
        walk = self._walk('en', dialogs=True)
        self.assertGreaterEqual(len([n for n in walk if n.startswith('settings:')]), 12, 'the Settings panes were not opened')
        self.assertGreaterEqual(len([n for n in walk if n.startswith('drawer:')]), 4, 'the host drawer was not opened')
        self.assertGreaterEqual(len([n for n in walk if not n.startswith(('modal:', 'settings:'))]), 80)
        self.assertGreaterEqual(len([n for n in walk if n.startswith('modal:')]), 120, 'few dialogs opened')
        self.assertFalse([n for n, r in walk.items() if 'error' in r], 'surfaces with no root')
        self.assertGreater(len(self._flat(walk, 'labels')), 100, 'few field labels measured')
        self.assertGreater(sum(r.get('tables', 0) for r in walk.values()), 40, 'few tables measured')
        self.assertGreater(sum(r.get('cols', 0) for r in walk.values()), 200, 'few table columns measured')
        self.assertGreater(len(self._flat(walk, 'btn')), 1500)
        self.assertGreater(len(self._flat(walk, 'cards')), 200)
        self.assertGreater(len(self._flat(walk, 'radii')), 700)
        self.assertGreater(sum(1 for b in self._flat(walk, 'btn') if b['cell']), 400)
        self.assertGreater(sum(1 for b in self._flat(walk, 'btn') if b['pager']), 20)

    def test_a_standard_button_is_never_shorter_than_34px(self):
        bad = standard_buttons_too_short(self._flat(self._walk('en', dialogs=True), 'btn'))
        self.assertEqual([], ['%s .%s %spx %r' % (b['page'], b['cls'], b['h'], b['t']) for b in bad][:12],
                         'standard buttons below 34px (one that sets its own size names .btn-sm, .btn-xs, .cell-sm or an isl- class)')

    def test_a_button_in_a_table_row_is_compact(self):
        bad = cell_buttons_not_compact(self._flat(self._walk('en', dialogs=True), 'btn'))
        self.assertEqual([], ['%s .%s %spx %r' % (b['page'], b['cls'], b['h'], b['t']) for b in bad][:12],
                         'icon buttons in a table cell that are not the 24px of .cell-sm')

    def test_a_pager_is_one_row_of_one_height(self):
        bad = pager_buttons_off(self._flat(self._walk('en', dialogs=True), 'btn'))
        self.assertEqual([], ['%s .%s %spx' % (b['page'], b['cls'], b['h']) for b in bad][:8], 'pager buttons that differ from the 24px select')

    def test_controls_on_one_line_share_a_height(self):
        bad = self._flat(self._walk('en', dialogs=True), 'rows')
        self.assertEqual([], ['%s %s spread %s: %s' % (b['page'], b['par'], b['spread'], b['items'][:90]) for b in bad][:10],
                         'a row of controls whose heights differ by 1.5px or more')

    def test_a_field_label_sits_6px_above_its_field(self):
        bad = labels_off(self._flat(self._walk('en', dialogs=True), 'labels'))
        self.assertEqual([], ['%s .%s %spx in %s' % (l['page'], l['cls'] or '(bare label)', l['gap'], l['p']) for l in bad][:10],
                         'field labels not 6px above their field (a bare <label> in a .form-group had 2.5px)')

    def test_a_table_head_is_aligned_with_its_column(self):
        bad = self._flat(self._walk('en', dialogs=True), 'align')
        self.assertEqual([], ['%s %s col %s %r head %s, cells %s' % (a['page'], a['t'], a['col'], a['th'], a['head'], a['body']) for a in bad][:12],
                         'table heads whose text sits on another side than the cells below them (16 columns on 7 tables at 8.0.1: a left head over centred cells)')

    def test_an_icon_sits_5px_from_its_text_in_english_and_in_arabic(self):
        """The icon gap of a button is held by test_v643_icon_label_gap. This reads every other element that has an icon beside its text (a card title, a list row, a tag, a
        label), because those had a gap of their own: 6px on the Home roster and the blueprint list, 9.6px on two card titles (a 6px margin and the space after the
        icon) and, in Arabic, a physical margin on the wrong side of the icon."""
        en = self._flat(self._walk('en', dialogs=True), 'icons')
        ar = self._flat(self._walk('ar', self.AR_PAGES, dialogs=True), 'icons')
        self.assertGreater(len(en), 500, 'English measured few icon and text pairs')
        self.assertGreater(len(ar), 200, 'Arabic measured few icon and text pairs (252 at 8.0.2)')
        bad = icons_off(en) + icons_off(ar)
        self.assertEqual([], ['%s %spx %s %r' % (i['page'], i['gap'], i['k'], i['t']) for i in bad][:40], 'icons that are not 5px from their text')

    def test_a_host_name_sits_5px_from_its_icon_in_english_and_in_arabic(self):
        """In Arabic the "unmon" tag after a host name joined the name's left-to-right run and sat between the icon and the name: 47px of gap on one row of the
        Devices table. The name link is its own bidi unit now (unicode-bidi: isolate)."""
        en = self._flat(self._walk('en', dialogs=True), 'names')
        ar = self._flat(self._walk('ar', self.AR_PAGES, dialogs=True), 'names')
        self.assertGreaterEqual(len(en), 10, 'English measured few host names')
        self.assertGreaterEqual(len(ar), 10, 'Arabic measured few host names')
        bad = names_off(en) + names_off(ar)
        self.assertEqual([], ['%s %spx %s' % (n['page'], n['gap'], n['p']) for n in bad][:8], 'a host name that is not 5px from its icon')

    def test_a_table_head_follows_its_cells_in_arabic(self):
        """In Arabic every head with the default alignment was right and every `.ta-center` head was right over centred cells (the `[dir=rtl] th` rule had a
        higher specificity than the utility), and the Devices table kept its heads on the left. `th` is `start` now."""
        walk = self._walk('ar', self.AR_PAGES, dialogs=True)
        self.assertGreater(sum(r.get('cols', 0) for r in walk.values()), 40, 'few Arabic table columns measured')
        bad = self._flat(walk, 'align')
        self.assertEqual([], ['%s %s col %s head %s, cells %s' % (a['page'], a['t'], a['col'], a['head'], a['body']) for a in bad][:10],
                         'table heads that sit on another side than their cells in Arabic')

    def test_stacked_cards_are_16_or_12px_apart(self):
        bad = odd_card_gaps(self._flat(self._walk('en', dialogs=True), 'cards'))
        self.assertEqual([], ['%s %spx %s in %s' % (c['page'], c['gap'], c['a'], c['par']) for c in bad][:10], 'cards stacked at another gap')

    def test_a_component_has_one_radius(self):
        bad = odd_radii(self._flat(self._walk('en', dialogs=True), 'radii'))
        self.assertEqual([], ['%s %s %s %s' % (r['page'], r['f'], r['rad'], r['k']) for r in bad][:12],
                         'cards are 11px round and inputs, selects and textareas 7px')

    def test_every_control_a_template_can_draw_is_7px_round(self):
        """The walk above reads the controls that the demo seed puts on a page. A control that no page of the demo draws is not in it: the filter of a
        drawer section (6px until 8.0.2, and the walk could not see it), the search box of the sidebar (8px; it is outside the page the walk reads), the
        fields of a dialog that opens only in a rare state. This takes every <input>, <select> and <textarea> of index.html and of the app*.js templates
        (235 distinct ones at 8.0.2, 201 of them text-like), makes one with the same type and classes and reads its computed radius."""
        sigs = rendered_walk.control_signatures()
        todo = sorted(s for s in sigs if s[1] not in NOT_TEXT_LIKE)
        self.assertGreater(len(sigs), 200, 'the scan found %d control signatures, 235 at 8.0.2: the pattern lost them' % len(sigs))
        self.assertGreater(len(todo), 170, 'only %d text-like signatures, 201 at 8.0.2' % len(todo))
        ctx = self.browser.new_context(viewport={'width': 1440, 'height': 900})
        ctx.add_init_script("try { localStorage.setItem('rp_pagetabs', 'stacked'); } catch (e) {}")  # one long page, as every walker has it (this read is of the sign-in page)
        page = ctx.new_page()
        try:
            page.goto(self.base + '/index.html')
            page.wait_for_selector('#login-user', timeout=60000)
            radii = page.evaluate(_CONTROL_RADII, [list(s) for s in todo])
        finally:
            page.close()
            ctx.close()
        bad = [(s, r) for s, r in zip(todo, radii) if odd_radii([{'f': 'control', 'rad': r, 'k': ''}])]
        self.assertEqual([], ['%s %s %s.%s (%d tags, first at %s)' % (r, s[1], s[0], '.'.join(s[2]), sigs[s][0], sigs[s][1]) for s, r in bad],
                         'controls that are not 7px round')

    def test_two_buttons_in_a_table_cell_are_6px_apart(self):
        """The cells of 12 tables had 9.6px between two buttons (the 6px margin and the space the template puts between them) and the cells that are flex rows 6px. A cell
        that holds only buttons sets no font size of its own now, so the space has no width."""
        en = self._flat(self._walk('en', dialogs=True), 'gaps')
        ar = self._flat(self._walk('ar', self.AR_PAGES, dialogs=True), 'gaps')
        self.assertGreater(len([g for g in en if g['k'].startswith('td')]), 300, 'English measured few gaps between buttons of a cell')
        self.assertGreater(len([g for g in ar if g['k'].startswith('td')]), 100, 'Arabic measured few gaps between buttons of a cell')
        bad = cell_gaps_off(en) + cell_gaps_off(ar)
        self.assertEqual([], ['%s %s %spx' % (g['page'], g['k'], g['g']) for g in bad][:40], 'two buttons of a table cell that are not 6px apart')

    def test_every_run_of_buttons_a_template_can_draw_in_a_cell_is_6px_apart(self):
        """The rule above reads the cells the demo draws. The Revert and Delete buttons of a virtual machine's snapshot, the Edit and Delete of a host configuration, the
        Ignore and Show diff of the Drift table are drawn only when a host has such a row, and a button class that kept a margin of its own (4px on its right, from before the
        cell rule) was 10px from its neighbour. This makes a cell of every run of buttons that the templates put side by side (24 kinds at 8.0.2) and reads the gaps."""
        sigs = rendered_walk.button_cell_signatures()
        self.assertGreater(len(sigs), 15, 'the scan found %d runs of buttons in a cell, 24 at 8.0.2: the pattern lost them' % len(sigs))
        todo = sorted(sigs, key=str)
        ctx = self.browser.new_context(viewport={'width': 1440, 'height': 900})
        ctx.add_init_script("try { localStorage.setItem('rp_pagetabs', 'stacked'); } catch (e) {}")  # one long page, as every walker has it (this read is of the sign-in page)
        page = ctx.new_page()
        try:
            page.goto(self.base + '/index.html')
            page.wait_for_selector('#login-user', timeout=60000)
            gaps = page.evaluate(_CELL_RUN_GAPS, [[list(k[0]), [[t, list(n)] for t, n in k[1]], list(k[2])] for k in todo])
        finally:
            page.close()
            ctx.close()
        bad = [(k, g) for k, g in zip(todo, gaps) if any(abs(x - CELL_GAP) > 0.5 for x in g)]
        self.assertEqual([], ['%s: cell %s, buttons %s, glue %r (%d runs, first at %s)' % (g, ' '.join(k[0]) or '(plain)', [' '.join(n) for t, n in k[1]], k[2], sigs[k][0], sigs[k][1])
                              for k, g in bad], 'two buttons of a cell that are not 6px apart')

    def test_arabic_keeps_the_button_gaps_english_has(self):
        pages = self.AR_PAGES
        # English over EVERY page, not only these twelve: which row a page draws at the moment of the measurement (a problem with two
        # buttons, one with three) decides which gaps it shows, and a container that has a gap anywhere in English may have it here.
        en = {}
        for g in self._flat(self._walk('en', dialogs=True), 'gaps'):
            en.setdefault(g['k'], set()).add(g['g'])
        ar = {}
        for g in self._flat(self._walk('ar', pages, dialogs=True), 'gaps'):
            ar.setdefault(g['k'], set()).add(g['g'])
        self.assertGreater(sum(len(v) for v in en.values()), 5, 'English measured almost no button gaps')
        self.assertGreater(sum(len(v) for v in ar.values()), 5, 'Arabic measured almost no button gaps')
        # Arabic never has a bigger gap than English's biggest for the same container. A set comparison failed on rows that hold two buttons with a
        # space between them in one language and the same buttons without a space in the other (6px or 9.6px); the fault that matters doubles a gap.
        bigger = {k: max(v) for k, v in ar.items() if k in en and max(v) > max(en[k]) + 0.5}
        self.assertEqual({}, bigger, 'containers whose button gap is bigger in Arabic than anywhere in English (a physical margin that a logical one adds to: 12px for 6px)')

    def _phone_walk(self):
        """{page: measurement} at 390px in English, and in Arabic as `ar:<page>`: Arabic wraps a page differently (the host chip and the replay button of the timeline
        share a line there and take two in English), so a rule at 390px reads both."""
        out = dict(self._phone_walk_in('en'))
        out.update({'ar:' + n: r for n, r in self._phone_walk_in('ar').items()})
        return out

    def _phone_walk_in(self, lang):
        key = ('phone', lang)
        cls = type(self)
        if key in cls._walked:
            return cls._walked[key]
        ctx, page = rendered_walk.signed_in(self.browser, self.base, 390, 844, lang=lang)
        res = {}
        try:
            for name in rendered_walk.nav_pages():
                rendered_walk.show(page, name)
                if name == 'timeline':
                    # the first call of the timeline answers after the page has gone quiet: wait for the rows with a host chip, which sit beside the replay button
                    try:
                        page.wait_for_selector('#page-timeline .tl-devchip', timeout=20000)
                    except Exception:
                        pass
                res[name] = page.evaluate(_MEASURE_PHONE, {'compact': list(COMPACT)})
                if name == 'settings':
                    # the 14 panes: a phone reaches them through the strip of tabs, and the page walk reads only the one that is open
                    for tab in page.evaluate("() => [...document.querySelectorAll('#page-settings .settings-tab[data-tab]')].map(b => b.getAttribute('data-tab'))"):
                        page.evaluate("t => { try { switchSettingsTab(t) } catch (e) {} }", tab)
                        page.evaluate(rendered_walk.SETTLE_JS, {'root': '#settings-pane-' + tab, 'quiet': 500, 'max': 5000})
                        res['settings:' + tab] = page.evaluate(_MEASURE_PHONE, {'compact': list(COMPACT), 'root': '#settings-pane-' + tab})
        finally:
            page.close()
            ctx.close()
        cls._walked[key] = res
        return res

    def test_the_phone_walk_measured_the_product(self):
        """Control: the rules below read `nothing odd was found`, which an empty walk also says."""
        walk = self._phone_walk()
        self.assertGreaterEqual(len([n for n in walk if not n.startswith(('settings:', 'ar:'))]), 80)
        self.assertGreaterEqual(len([n for n in walk if n.startswith('settings:')]), 12, 'the Settings panes were not opened at 390px')
        self.assertGreaterEqual(len([n for n in walk if n.startswith('ar:') and not n.startswith('ar:settings:')]), 80, 'the Arabic walk at 390px lost pages')
        self.assertGreaterEqual(len([n for n in walk if n.startswith('ar:settings:')]), 12, 'the Settings panes were not opened at 390px in Arabic')
        self.assertFalse([n for n, r in walk.items() if 'error' in r], 'pages with no root')
        self.assertGreater(sum(len(r['cards']) for r in walk.values()), 100, 'few card pairs measured at 390px')
        self.assertGreater(sum(len(r['pagers']) for r in walk.values()), 5, 'few pagers measured at 390px')
        self.assertGreater(sum(len(r['btn']) for r in walk.values()), 200, 'few buttons measured at 390px')
        self.assertGreater(sum(r.get('chiprows', 0) for r in walk.values()), 0, 'the timeline drew no host chip beside a replay button: the rule of controls on one line has nothing to read there')

    def test_at_phone_width_nothing_scrolls_sideways(self):
        wide = {n: r['over'] for n, r in self._phone_walk().items() if r['over'] > 1}
        self.assertEqual({}, wide, 'pages wider than the 390px viewport (px)')

    def test_at_phone_width_stacked_cards_keep_the_card_gap(self):
        gaps = [(n, c) for n, r in self._phone_walk().items() for c in r['cards'] if c['gap'] not in CARD_GAPS]
        self.assertEqual([], ['%s %spx in %s' % (n, c['gap'], c['par']) for n, c in gaps][:8], 'cards stacked at another gap at 390px')

    def test_at_phone_width_the_pager_is_level(self):
        pagers = [(n, p) for n, r in self._phone_walk().items() for p in r['pagers'] if p['spread'] > 1.5]
        self.assertEqual([], ['%s %s spread %s' % (n, p['id'], p['spread']) for n, p in pagers][:6], 'pager controls of different heights at 390px')

    def test_at_phone_width_controls_on_one_line_share_a_height(self):
        bad = self._flat(self._phone_walk(), 'rows')
        self.assertEqual([], ['%s %s spread %s: %s' % (b['page'], b['par'], b['spread'], b['items'][:90]) for b in bad][:40],
                         'a row of controls whose heights differ by 1.5px or more at 390px (the host chip and the replay button of the timeline were 40px and 44px)')

    def test_at_phone_width_a_standard_button_is_a_44px_tap_target(self):
        short = [(n, b) for n, r in self._phone_walk().items() for b in standard_buttons_too_short(r['btn'], PHONE_H)]
        self.assertEqual([], ['%s %s %spx' % (n, b['cls'], b['h']) for n, b in short][:8], 'standard buttons below the 44px tap target at 390px')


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
        self.assertEqual(standard_buttons_too_short([dict(good, h=44)], PHONE_H), [])
        self.assertEqual(standard_buttons_too_short([dict(good, h=34)], PHONE_H), [dict(good, h=34)])      # 34px is right at 1440 and short at 390
        self.assertEqual(cell_gaps_off([{'k': 'td.nowrap', 'g': 6}, {'k': 'div.toolbar', 'g': 10}]), [])        # a toolbar has its own gap
        self.assertEqual(cell_gaps_off([{'k': 'td.nowrap', 'g': 9.6}]), [{'k': 'td.nowrap', 'g': 9.6}])         # the margin and the space between two buttons
        icon = {'gap': 5, 'k': 'div.section-title', 'cls': 'section-title', 'sz': 16, 't': 'Storage backend'}
        self.assertEqual(icons_off([icon]), [])
        self.assertEqual(icons_off([dict(icon, gap=6)]), [dict(icon, gap=6)])                          # the 6px of the Home roster and the blueprint rows
        self.assertEqual(icons_off([dict(icon, gap=5.4)]), [])                                         # a pixel of rounding is not a fault
        self.assertEqual(icons_off([dict(icon, gap=9.6)]), [dict(icon, gap=9.6)])                      # a 6px margin and the space after the icon
        self.assertEqual(icons_off([dict(icon, gap=0)]), [dict(icon, gap=0)])                          # the margin on the wrong side in Arabic
        self.assertEqual(icons_off([dict(icon, gap=0, cls='patch-badge warn')]), [])                    # the count badge is flush by design
        self.assertEqual(icons_off([dict(icon, gap=2, sz=10)]), [])                                    # the 10px icon of a micro tag
        self.assertEqual(names_off([{'gap': 5}]), [])
        self.assertEqual(names_off([{'gap': 47}]), [{'gap': 47}])      # the Arabic fault: the "unmon" tag between the icon and the name
        self.assertEqual(labels_off([{'gap': 6}]), [])
        self.assertEqual(labels_off([{'gap': 2.5}]), [{'gap': 2.5}])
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
