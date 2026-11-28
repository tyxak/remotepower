#!/usr/bin/env python3
"""A table head sits on the same side as the cells below it, read from the templates.

The rendered walk in test_v802_spacing_rendered measures the tables that the demo seed fills. The host drawer has 21 sections and the seed fills
three of them, so the Disk-fill forecast, the Resource headroom, the Metrics and the Helm tables of the drawer had centred cells under heads on
the start side, and no rendered test could see them. This reads every <table> of index.html and of the app*.js templates and compares the
alignment class of each <th> with the <td> of the first body row.

A `${...}` expression is blanked first (a `>` inside one ended the start tag early and made a centred cell look like a plain one). A table whose
head and first row have a different number of cells (a colspan, a conditional column) is skipped, and so is a column whose head holds no text.

The population, measured at 8.0.2: 268 tables, 233 with a head, 60 compared. Of the other 173, 86 draw their rows in another function (the
template holds the head and an empty body) and 87 have a first row with another number of cells.

The 109 tables of index.html that have a head and a body id are the biggest share of the 86: the page holds the head and the loader of the page
draws the rows. `paired_misaligned` takes each one to the function of app*.js that names its body id and reads the first row template after the
name that has as many cells as the head has columns (91 of the 109 at 8.0.2; the 18 left are filled by helpers that build the cells in pieces and
are read by the rendered walk, which sees them when the demo seed holds rows for them). The rendered walk cannot see a table the seed leaves
empty, and this is the one that found "Restarts (7d)" on the Disk health page: a head on the start side over centred counts.
"""
import re
import sys
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
_HTML = _ROOT / 'server' / 'html'
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import rendered_walk  # noqa: E402

ALIGN = {'ta-center': 'center', 'ta-right': 'right', 'ta-left': 'left'}


def _kind(tag):
    m = re.search(r'class="([^"]*)"', tag)
    cls = m.group(1).split() if m else []
    for c in cls:
        if c in ALIGN:
            return ALIGN[c]
    s = re.search(r'style="[^"]*text-align:\s*(center|right|left)', tag)
    if s:
        return s.group(1)
    if any(re.fullmatch(r'isl-\d+', c) for c in cls):
        return 'isl'                     # an extracted inline style: the stylesheet decides, and the rendered walk reads it
    return 'start'


_blank = rendered_walk.blank_expressions        # `${...}` blanked, so a `>` inside an expression does not end a tag early


def misaligned(text, is_js=True):
    """[(line, column, head text, head side, cell side)] for the tables of `text`, and how many tables were compared."""
    if is_js:
        text = _blank(text)
    found, compared = [], 0
    for m in re.finditer(r'<table\b[^>]*>(.*?)</table>', text, flags=re.S):
        body = m.group(1)
        head = re.search(r'<thead\b[^>]*>(.*?)</thead>', body, flags=re.S)
        if not head:
            continue
        ths = re.findall(r'<th\b[^>]*>.*?(?=<th\b|</tr>|$)', head.group(1), flags=re.S)
        row = re.search(r'<tr\b[^>]*>(.*?)</tr>', body[head.end():], flags=re.S)
        if not row:
            continue
        tds = re.findall(r'<td\b[^>]*>', row.group(1))
        if not ths or len(ths) != len(tds):
            continue
        compared += 1
        line = text[:m.start()].count('\n') + 1
        for i, (th, td) in enumerate(zip(ths, tds)):
            label = re.sub(r'<[^>]+>', '', th).strip()
            kh, kd = _kind(re.match(r'<th\b[^>]*>', th).group(0)), _kind(td)
            if not label or 'isl' in (kh, kd) or kh == kd:
                continue
            found.append((line, i + 1, label[:24], kh, kd))
    return found, compared


_FUNCTION = re.compile(r'^(?:async\s+)?function\s+(\w+)\s*\(', re.M)


def _functions(js_texts):
    """[(file, name, text)] of every top-level function of {file: text}: one starts at column 0 and runs to the next one."""
    out = []
    for fn, text in js_texts.items():
        text = _blank(text)
        ms = list(_FUNCTION.finditer(text))
        for i, m in enumerate(ms):
            out.append((fn, m.group(1), text[m.start():ms[i + 1].start() if i + 1 < len(ms) else len(text)]))
    return out


def paired_misaligned(html, js_texts):
    """[(body id, column, head text, head side, cell side, function)] for the tables of `html` whose rows a function of `js_texts` draws, and (paired, total).

    A table counts when it has a head and a body with an id. It is paired when a function names that id between quotes and holds, after the name,
    a row with as many cells as the head has columns (a row with a colspan is an empty-state line, not a data row)."""
    funcs = _functions(js_texts)
    found, paired, total = [], 0, 0
    for m in re.finditer(r'<table\b[^>]*>(.*?)</table>', html, flags=re.S):
        body = m.group(1)
        head = re.search(r'<thead\b[^>]*>(.*?)</thead>', body, flags=re.S)
        tb = re.search(r'<tbody\b[^>]*\bid="([^"]+)"', body)
        if not head or not tb:
            continue
        total += 1
        ths = re.findall(r'<th\b[^>]*>.*?(?=<th\b|</tr>|$)', head.group(1), flags=re.S)
        named = re.compile(r'''['"]%s['"]''' % re.escape(tb.group(1)))
        hit = None
        for fn, name, text in funcs:
            first = named.search(text)
            for row in (re.finditer(r'<tr\b[^>]*>(.*?)</tr>', text[first.end():], flags=re.S) if first else ()):
                tds = re.findall(r'<td\b[^>]*>', row.group(1))
                if ths and len(tds) == len(ths) and 'colspan' not in row.group(1):
                    hit = (name, tds)
                    break
            if hit:
                break
        if not hit:
            continue
        paired += 1
        for i, (th, td) in enumerate(zip(ths, hit[1])):
            label = re.sub(r'<[^>]+>', '', th).strip()
            kh, kd = _kind(re.match(r'<th\b[^>]*>', th).group(0)), _kind(td)
            if not label or 'isl' in (kh, kd) or kh == kd:
                continue
            found.append((tb.group(1), i + 1, label[:24], kh, kd, hit[0]))
    return found, paired, total


class TestTableHeadAlignment(unittest.TestCase):

    def test_every_table_template_has_its_heads_on_the_side_of_its_cells(self):
        files = rendered_walk.template_files()
        total, bad = 0, []
        for f in files:
            found, compared = misaligned(f.read_text(encoding='utf-8'), f.suffix == '.js')
            total += compared
            bad += ['%s:%d column %d %r: head %s, cells %s' % ((f.name,) + x) for x in found]
        self.assertGreater(total, 50, 'the scan compared %d tables, 60 at 8.0.2: the pattern lost them' % total)
        self.assertEqual([], bad, 'a head on one side over cells on another: add ta-center (or ta-right) to the <th>')

    def test_the_scan_sees_a_planted_fault_and_passes_a_good_table(self):
        good = ('<table><thead><tr><th>Mount</th><th class="ta-center">Used</th></tr></thead>'
                '<tbody><tr><td>${a}</td><td class="ta-center ${b > 1 ? "c-red" : ""}">1</td></tr></tbody></table>')
        self.assertEqual(misaligned(good), ([], 1))
        bad = good.replace('<th class="ta-center">Used</th>', '<th>Used</th>')
        self.assertEqual(misaligned(bad), ([(1, 2, 'Used', 'start', 'center')], 1))
        right = good.replace('ta-center ${', 'ta-right ${')
        self.assertEqual(misaligned(right), ([(1, 2, 'Used', 'center', 'right')], 1))
        two_lines = '\n\n' + bad
        self.assertEqual(misaligned(two_lines)[0][0][0], 3)
        empty_head = good.replace('<th class="ta-center">Used</th>', '<th></th>')
        self.assertEqual(misaligned(empty_head), ([], 1))
        # `left` is the physical side: the same as the start in English and the opposite one in Arabic, so it is a fault over a plain cell
        left = good.replace('<th>Mount</th>', '<th class="ta-left">Mount</th>')
        self.assertEqual(misaligned(left), ([(1, 1, 'Mount', 'left', 'start')], 1))

    def test_a_head_of_index_html_matches_the_row_template_that_fills_its_body(self):
        html = (_HTML / 'index.html').read_text(encoding='utf-8')
        js = {f.name: f.read_text(encoding='utf-8') for f in sorted((_HTML / 'static' / 'js').glob('app*.js'))}
        found, paired, total = paired_misaligned(html, js)
        self.assertGreater(total, 90, 'index.html has %d tables with a head and a body id, 109 at 8.0.2: the pattern lost them' % total)
        self.assertGreater(paired, 80, 'the scan paired %d of %d tables with a row template, 91 of 109 at 8.0.2: the pairing lost them' % (paired, total))
        self.assertEqual([], ['%s column %d %r: head %s, cells %s (rows drawn by %s)' % x for x in found],
                         'a head on one side over cells on another: add ta-center (or ta-right) to the <th> in index.html')

    def test_no_table_cell_is_pinned_to_the_physical_left(self):
        """`ta-left` is `text-align: left`, the same side as the start in English and the far side from the cells in Arabic. A head is on the start side
        without a class, and so is a cell. The one `<th class="ta-left">` of the product (the Kind column of the channel matrix in Settings) sat on
        the left of a right-to-left page, over cells on the right: the old `[dir=rtl] th` rule hid it by outranking the class."""
        files = rendered_walk.template_files()
        bad = []
        for f in files:
            for m in re.finditer(r'<(?:th|td)\b[^>]*\bclass="[^"]*\bta-left\b', f.read_text(encoding='utf-8')):
                bad.append('%s: %s' % (f.name, m.group(0)[:60]))
        self.assertEqual([], bad, 'a table cell with ta-left: leave the class off, the cell is on the start side without it')
        self.assertEqual(1, len(re.findall(r'<(?:th|td)\b[^>]*\bclass="[^"]*\bta-left\b', '<tr><th class="x ta-left">Kind</th><td>a</td></tr>')))

    def test_the_pairing_sees_a_planted_fault_and_leaves_an_unpaired_table_alone(self):
        html = ('<table><thead id="x-thead"><tr><th>Host</th><th class="ta-center">Restarts</th></tr></thead>'
                '<tbody id="x-tbody"><tr><td colspan="2">-</td></tr></tbody></table>')
        js = {'app.js': ("function _renderX() {\n  const tbody = document.getElementById('x-tbody');\n"
                         "  tbody.innerHTML = '<tr><td colspan=\"2\">none</td></tr>';\n"
                         "  tbody.innerHTML = rows.map(r => `<tr><td>${r.a}</td><td class=\"ta-center ${r.n > 5 ? 'c-red' : ''}\">${r.n}</td></tr>`).join('');\n}\n"
                         "function _other() {\n  return 1;\n}\n")}
        self.assertEqual(paired_misaligned(html, js), ([], 1, 1))
        bad = html.replace('<th class="ta-center">Restarts</th>', '<th>Restarts</th>')
        self.assertEqual(paired_misaligned(bad, js), ([('x-tbody', 2, 'Restarts', 'start', 'center', '_renderX')], 1, 1))
        # a row that sits before the name belongs to something else, and a function that does not name the id is not asked
        before = {'app.js': js['app.js'].replace("const tbody = document.getElementById('x-tbody');", "const tbody = document.getElementById('y-tbody');")}
        self.assertEqual(paired_misaligned(bad, before), ([], 0, 1))
        later = {'app.js': "function _a() {\n  return '<tr><td>1</td><td>2</td></tr>';\n}\nfunction _b() {\n  const t = document.getElementById('x-tbody');\n}\n"}
        self.assertEqual(paired_misaligned(bad, later), ([], 0, 1))


if __name__ == '__main__':
    unittest.main()
