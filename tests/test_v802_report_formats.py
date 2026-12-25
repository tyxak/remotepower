#!/usr/bin/env python3
"""8.0.2 (G17): the posture report as an Excel workbook and as a PDF.

`report_formats.py` writes both with the standard library only, from the same rows the CSV is written from. A report can be downloaded in either format (fleet, one site, one
archived delivery) and a custom report can be emailed in either. The tests hold:

  * the workbook against a reader: every part is well-formed XML, the content types and relationships name parts that exist, a number is a number, text is text and never a formula,
    and what is not XML, too long or too wide for a cell is dealt with;
  * the PDF against a reader of the file format itself, written here: the cross-reference table points at each object, the page tree adds up, every stream is the length it says, and the
    text of each page is read back;
  * the three formats and the CSV against each other, for a host whose name is a spreadsheet formula;
  * the routes (who may ask, what a download is called and says it is) and the scheduled email (what is attached, and that a writer that fails costs the email nothing);
  * the page code under node: only the four formats can be asked for, and the other names an object has are not among them.
"""
import csv
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-repfmt-'))
_TESTS = Path(__file__).resolve().parent
_ROOT = _TESTS.parent
_JS = _ROOT / 'server' / 'html' / 'static' / 'js'
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

import report_formats as rf  # noqa: E402
import srcpin  # noqa: E402
from test_ip_intel import _fresh_api  # noqa: E402
from test_v800_push_mark import _run  # noqa: E402

_NODE = shutil.which('node')
NS = {'m': 'http://schemas.openxmlformats.org/spreadsheetml/2006/main', 'ct': 'http://schemas.openxmlformats.org/package/2006/content-types',
      'rel': 'http://schemas.openxmlformats.org/package/2006/relationships'}
WHEN = 1_790_000_000   # 2026-09-21 in UTC


def setUpModule():
    import api_guard

    api_guard.save(__name__)


def tearDownModule():
    import api_guard

    api_guard.restore(__name__)


# ── readers ──────────────────────────────────────────────────────────────────

def read_xlsx(data):
    """(the parts of the workbook, the rows of its sheet as [[cell]], the style of each cell). A number is read as an int or float, an inline string as its text."""
    z = zipfile.ZipFile(io.BytesIO(data))
    parts = {n: z.read(n) for n in z.namelist()}
    for name, raw in parts.items():
        ET.fromstring(raw)                                   # every part is well-formed XML
    sheet = ET.fromstring(parts['xl/worksheets/sheet1.xml'])
    rows, styles = [], []
    for row in sheet.find('m:sheetData', NS).findall('m:row', NS):
        r = int(row.get('r'))
        while len(rows) < r - 1:
            rows.append([])
            styles.append([])
        cells, sty = [], []
        for c in row.findall('m:c', NS):
            col = re.match(r'[A-Z]+', c.get('r')).group(0)
            idx = 0
            for ch in col:
                idx = idx * 26 + ord(ch) - 64
            while len(cells) < idx - 1:
                cells.append('')
                sty.append(0)
            if c.get('t') == 'inlineStr':
                cells.append(''.join(t.text or '' for t in c.iter('{%s}t' % NS['m'])))
            else:
                v = c.find('m:v', NS).text
                cells.append(float(v) if ('.' in v or 'e' in v.lower()) else int(v))
            sty.append(int(c.get('s') or 0))
        rows.append(cells)
        styles.append(sty)
    return parts, rows, styles


def _literal(buf, i):
    """The PDF string literal that starts at buf[i] == '(' : (its bytes, the index after it)."""
    assert buf[i:i + 1] == b'('
    out, i = bytearray(), i + 1
    while True:
        ch = buf[i:i + 1]
        if ch == b')':
            return bytes(out), i + 1
        if ch == b'\\':
            nxt = buf[i + 1:i + 2]
            if nxt in (b'(', b')', b'\\'):
                out += nxt
                i += 2
            elif nxt.isdigit():
                m = re.match(rb'[0-7]{1,3}', buf[i + 1:i + 4])
                out.append(int(m.group(0), 8))
                i += 1 + len(m.group(0))
            else:
                raise AssertionError('an escape the writer does not make: %r' % nxt)
        else:
            out += ch
            i += 1


def read_pdf(data):
    """Check the file against the format and return {'pages': [[text item]], 'info': bytes, 'objects': {n: body}}. Every check here is a way a reader would refuse the file."""
    assert data.startswith(b'%PDF-1.4\n'), data[:12]
    assert data.endswith(b'%%EOF\n')
    m = re.search(rb'startxref\n(\d+)\n%%EOF\n$', data)
    xref_at = int(m.group(1))
    assert data[xref_at:xref_at + 5] == b'xref\n', 'startxref does not point at the table'
    head = re.match(rb'xref\n0 (\d+)\n', data[xref_at:])
    size = int(head.group(1))
    base = xref_at + head.end()
    objects = {}
    for n in range(size):
        e = data[base + 20 * n: base + 20 * n + 20]
        assert len(e) == 20 and e[10:17] == (b' 65535 ' if n == 0 else b' 00000 ') and e[17:20] in (b'f \n', b'n \n'), (n, e)
        if n:
            off = int(e[:10])
            assert data[off:].startswith(b'%d 0 obj\n' % n), 'the offset of object %d is wrong' % n
            end = data.index(b'\nendobj\n', off)
            objects[n] = data[off + len(b'%d 0 obj\n' % n): end]
    trailer = re.search(rb'trailer\n<< /Size (\d+) /Root (\d+) 0 R /Info (\d+) 0 R >>\nstartxref', data)
    assert int(trailer.group(1)) == size == len(objects) + 1
    assert b'/Type /Catalog' in objects[int(trailer.group(2))]
    pages_obj = re.search(rb'/Pages (\d+) 0 R', objects[int(trailer.group(2))]).group(1)
    tree = objects[int(pages_obj)]
    kids = [int(k) for k in re.findall(rb'(\d+) 0 R', re.search(rb'/Kids \[(.*?)\]', tree).group(1))]
    assert int(re.search(rb'/Count (\d+)', tree).group(1)) == len(kids)
    pages, contents = [], []
    for k in kids:
        page = objects[k]
        assert b'/Type /Page ' in page and b'/MediaBox [0 0 595 842]' in page
        c = int(re.search(rb'/Contents (\d+) 0 R', page).group(1))
        body = objects[c]
        length = int(re.match(rb'<< /Length (\d+) /Filter /FlateDecode >>\nstream\n', body).group(1))
        start = body.index(b'stream\n') + len(b'stream\n')
        raw = body[start:-len(b'\nendstream')]
        assert len(raw) == length, 'the stream is not the length it says'
        content = zlib.decompress(raw)
        contents.append(content)
        items = []
        for mt in re.finditer(rb'BT /F(\d) ([\d.]+) Tf ([\d.]+) g 1 0 0 1 (-?[\d.]+) (-?[\d.]+) Tm \(', content):
            text, _ = _literal(content, mt.end() - 1)
            items.append({'bold': mt.group(1) == b'2', 'size': float(mt.group(2)), 'gray': float(mt.group(3)), 'x': float(mt.group(4)), 'y': float(mt.group(5)), 'text': text.decode('cp1252')})
        pages.append(items)
    return {'pages': pages, 'info': objects[int(trailer.group(3))], 'objects': objects, 'contents': contents}


def page_text(pdf):
    return [[it['text'] for it in page] for page in pdf['pages']]


ROWS = [['Section', 'Metric', 'Value'], ['Hosts', 'Total', 30], ['Hosts', 'Online', 28], ['Health', 'Fleet score', 91.5], ['Health', 'Grade', 'good'],
        ['SLA', 'Fleet uptime (30d) %', 'N/A'], [], ['Worst hosts', 'Score', 'Critical/Warning'], ['web01', 72, '1/2'], ['db01', 80, '0/1']]


# ── the workbook ─────────────────────────────────────────────────────────────

class TestTheWorkbook(unittest.TestCase):

    def test_every_part_is_there_is_xml_and_is_named_by_the_content_types_and_the_relationships(self):
        parts, _, _ = read_xlsx(rf.xlsx_bytes(ROWS, title='T', created=WHEN))
        self.assertEqual(list(zipfile.ZipFile(io.BytesIO(rf.xlsx_bytes(ROWS, created=WHEN))).namelist())[0], '[Content_Types].xml')
        types = ET.fromstring(parts['[Content_Types].xml'])
        overrides = {o.get('PartName').lstrip('/') for o in types.findall('ct:Override', NS)}
        for name in parts:
            if name not in ('[Content_Types].xml',) and not name.endswith('.rels'):
                self.assertIn(name, overrides, name + ' has no content type')
        self.assertEqual(overrides - set(parts), set(), 'a content type for a part that is not there')
        for rels, base in (('_rels/.rels', ''), ('xl/_rels/workbook.xml.rels', 'xl/')):
            for r in ET.fromstring(parts[rels]).findall('rel:Relationship', NS):
                self.assertIn(base + r.get('Target'), parts, rels)
        self.assertEqual(ET.fromstring(parts['xl/workbook.xml']).find('m:sheets', NS)[0].get('name'), 'Posture report')

    def test_the_cells_read_back_as_the_rows_with_numbers_as_numbers(self):
        _, rows, _ = read_xlsx(rf.xlsx_bytes(ROWS, created=WHEN))
        self.assertEqual(rows[:6], [r for r in ROWS[:6]])
        self.assertEqual(rows[6], [])
        self.assertEqual(rows[8:], ROWS[8:])
        self.assertIsInstance(rows[1][2], int)
        self.assertIsInstance(rows[3][2], float)
        self.assertEqual(rows[5][2], 'N/A', 'a value that is text stays text')

    def test_the_header_of_each_block_is_bold_and_the_first_row_stays_in_view(self):
        parts, _, styles = read_xlsx(rf.xlsx_bytes(ROWS, created=WHEN))
        self.assertEqual(styles[0], [1, 1, 1])
        self.assertEqual(styles[1], [0, 0, 0])
        self.assertEqual(styles[7], [1, 1, 1], 'the hosts block has its own header')
        self.assertEqual(styles[8], [0, 0, 0])
        sheet = ET.fromstring(parts['xl/worksheets/sheet1.xml'])
        pane = sheet.find('m:sheetViews/m:sheetView/m:pane', NS)
        self.assertEqual((pane.get('ySplit'), pane.get('state')), ('1', 'frozen'))
        bold = ET.fromstring(parts['xl/styles.xml']).findall('m:cellXfs/m:xf', NS)[1]
        self.assertEqual(bold.get('fontId'), '1')

    def test_text_is_never_a_formula(self):
        hostile = ['=cmd|\' /C calc\'!A0', '+1+1', '-2+3', '@SUM(A1)', '=HYPERLINK("http://x","y")', '\t=1']
        parts, rows, _ = read_xlsx(rf.xlsx_bytes([['Name', 'Value']] + [[h, 1] for h in hostile], created=WHEN))
        sheet = parts['xl/worksheets/sheet1.xml'].decode()
        self.assertNotIn('<f>', sheet)
        self.assertNotIn('<f ', sheet)
        self.assertEqual([r[0] for r in rows[1:]], hostile, 'the text is kept exactly, as text')
        self.assertEqual(sheet.count('t="inlineStr"'), len(hostile) + 2)

    def test_what_xml_cannot_hold_is_removed_and_the_markup_is_escaped(self):
        nasty = 'a\x00b\x0bc\x1fd￾e\ud800f<g>&h"i\'j'
        _, rows, _ = read_xlsx(rf.xlsx_bytes([['x'], [nasty]], title='<T> & "q"', sheet='A/B:C?*[D]', created=WHEN))
        self.assertEqual(rows[1][0], 'abcdef<g>&h"i\'j')
        parts, _, _ = read_xlsx(rf.xlsx_bytes([['x']], sheet='A/B:C?*[D]', title='<T> & "q"', created=WHEN))
        self.assertEqual(ET.fromstring(parts['xl/workbook.xml']).find('m:sheets', NS)[0].get('name'), 'A B C   D')
        core = ET.fromstring(parts['docProps/core.xml'])
        self.assertEqual(core.find('{http://purl.org/dc/elements/1.1/}title').text, '<T> & "q"')

    def test_a_sheet_name_has_at_most_31_characters_and_is_never_empty(self):
        for name, want in (('x' * 40, 'x' * 31), ('', 'Report'), (None, 'Report'), ('  ', 'Report'), ('[]:*?/\\', 'Report'), ('é' * 5, 'é' * 5)):
            with self.subTest(name=name):
                parts, _, _ = read_xlsx(rf.xlsx_bytes([['x']], sheet=name, created=WHEN))
                self.assertEqual(ET.fromstring(parts['xl/workbook.xml']).find('m:sheets', NS)[0].get('name'), want)

    def test_a_cell_is_cut_where_a_sheet_cuts_it_and_a_long_number_is_text(self):
        _, rows, _ = read_xlsx(rf.xlsx_bytes([['x'], ['y' * 40000], [10**15], [10**15 - 1], [-5], [0], [2.5], [1e-07]], created=WHEN))
        self.assertEqual(len(rows[1][0]), rf.MAX_CELL_CHARS)
        self.assertEqual(rows[2][0], str(10**15), 'a whole number of 16 digits would lose digits as a number')
        self.assertEqual([r[0] for r in rows[3:]], [10**15 - 1, -5, 0, 2.5, 1e-07])

    def test_what_is_not_a_finite_number_or_text_is_an_empty_cell(self):
        _, rows, _ = read_xlsx(rf.xlsx_bytes([['a', 'b', 'c', 'd', 'e', 'f'], [float('nan'), float('inf'), None, '', True, False]], created=WHEN))
        self.assertEqual(rows[1], ['', '', '', '', 'yes', 'no'])

    def test_whitespace_and_line_breaks_in_a_cell_are_kept(self):
        parts, rows, _ = read_xlsx(rf.xlsx_bytes([['x'], ['  two spaces  '], ['a\nb']], created=WHEN))
        self.assertEqual((rows[1][0], rows[2][0]), ('  two spaces  ', 'a\nb'))
        self.assertIn('xml:space="preserve"', parts['xl/worksheets/sheet1.xml'].decode())

    def test_columns_are_as_wide_as_what_they_hold_within_limits(self):
        parts, _, _ = read_xlsx(rf.xlsx_bytes([['a', 'b'], ['x' * 200, 'y']], created=WHEN))
        cols = [float(c.get('width')) for c in ET.fromstring(parts['xl/worksheets/sheet1.xml']).findall('m:cols/m:col', NS)]
        self.assertEqual(cols, [float(rf.MAX_COLUMN_WIDTH), 10.0])

    def test_column_letters(self):
        self.assertEqual([rf._column(n) for n in (0, 1, 25, 26, 27, 51, 52, 701, 702, 16383)], ['A', 'B', 'Z', 'AA', 'AB', 'AZ', 'BA', 'ZZ', 'AAA', 'XFD'])

    def test_no_rows_is_a_sheet_with_no_data_and_rows_over_the_limit_are_dropped(self):
        _, rows, _ = read_xlsx(rf.xlsx_bytes([], created=WHEN))
        self.assertEqual(rows, [])
        _, rows, _ = read_xlsx(rf.xlsx_bytes([['x']] * (rf.MAX_ROWS + 5), created=WHEN))
        self.assertEqual(len(rows), rf.MAX_ROWS)
        _, rows, _ = read_xlsx(rf.xlsx_bytes(['not a row', None, ['ok']], created=WHEN))
        self.assertEqual(rows[-1], ['ok'], 'a row that is not a list is an empty row')

    def test_the_same_rows_and_time_are_the_same_bytes_and_the_time_is_the_archives(self):
        a, b = rf.xlsx_bytes(ROWS, title='T', created=WHEN), rf.xlsx_bytes(ROWS, title='T', created=WHEN)
        self.assertEqual(a, b)
        self.assertNotEqual(a, rf.xlsx_bytes(ROWS, title='T', created=WHEN + 86400))
        stamps = {i.date_time for i in zipfile.ZipFile(io.BytesIO(a)).infolist()}
        self.assertEqual(stamps, {tuple(time.gmtime(WHEN))[:6]})
        parts, _, _ = read_xlsx(a)
        created = ET.fromstring(parts['docProps/core.xml']).find('{http://purl.org/dc/terms/}created').text
        self.assertEqual(created, time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(WHEN)))


# ── the PDF ──────────────────────────────────────────────────────────────────

class TestThePdf(unittest.TestCase):

    def make(self, rows=None, title='Fleet posture report', subtitle='Created today', created=WHEN):
        return rf.pdf_bytes(title, ROWS if rows is None else rows, subtitle=subtitle, created=created)

    def test_the_file_is_what_a_reader_wants_and_its_text_reads_back(self):
        pdf = read_pdf(self.make())
        self.assertEqual(len(pdf['pages']), 1)
        text = page_text(pdf)[0]
        for want in ('Fleet posture report', 'Created today', 'Hosts', 'Total', '30', 'Fleet score', '91.5', 'Grade', 'good', 'Fleet uptime (30d) %', 'N/A', 'Worst hosts', 'Score', 'Critical/Warning', 'web01', '72', '1/2', 'db01', 'Page 1 of 1', 'RemotePower'):
            self.assertIn(want, text)
        self.assertEqual(text.count('Hosts'), 1, 'a section is named once, over its figures')

    def test_the_title_and_the_date_are_in_the_document_information(self):
        pdf = read_pdf(self.make(title='Q3 (draft) \\ final'))
        self.assertIn(b'/Title (Q3 \\(draft\\) \\\\ final)', pdf['info'])
        self.assertIn(b'/CreationDate (D:' + time.strftime('%Y%m%d%H%M%S', time.gmtime(WHEN)).encode() + b'Z)', pdf['info'])
        self.assertIn(b'/Producer (RemotePower)', pdf['info'])

    def test_a_string_with_the_characters_that_end_a_literal_reads_back_as_it_was(self):
        awkward = 'a(b)c\\d (nested (parens)) \\\\ end\\'
        pdf = read_pdf(self.make(rows=[['Section', 'Metric', 'Value'], ['S', awkward, 1]]))
        self.assertIn(awkward, page_text(pdf)[0])

    def test_the_encoding_of_the_fonts_is_kept_and_the_rest_is_a_question_mark(self):
        pdf = read_pdf(self.make(rows=[['Section', 'Metric', 'Value'], ['S', 'café résumé € … ©', 1], ['S', '日本語 😀 mixed', 2], ['S', 'tab\there\x00nul\nnl', 3]]))
        text = page_text(pdf)[0]
        self.assertIn('café résumé € … ©', text)
        self.assertIn('??? ? mixed', text)
        self.assertIn('tab here nul nl', text, 'a control character is a space')
        self.assertTrue(all(b < 128 for c in pdf['contents'] for b in c), 'the content is 7-bit: a byte above 126 is an octal escape, so a tool that reads the file as text cannot change it')

    def test_a_host_named_like_a_formula_is_text(self):
        pdf = read_pdf(self.make(rows=[['Worst hosts', 'Score', 'Critical/Warning'], ['=cmd|calc', 1, '0/0']]))
        self.assertIn('=cmd|calc', page_text(pdf)[0])

    def test_everything_stays_inside_the_margins_and_a_name_does_not_run_into_its_value(self):
        long_name = 'a very long metric name ' * 12
        rows = [['Section', 'Metric', 'Value'], ['S', long_name, 123456789], ['S', 'short', 'right']] + [[], ['Worst hosts', 'Score', 'Critical/Warning'], ['h' * 200, 100, '12/34']]
        pdf = read_pdf(self.make(rows=rows, title='T' * 300, subtitle='s' * 300))
        for page in pdf['pages']:
            for it in page:
                width = rf._width(it['text'], it['bold'], it['size'])
                self.assertGreaterEqual(it['x'], rf.MARGIN - 0.01, it)
                self.assertLessEqual(it['x'] + width, rf.RIGHT_EDGE + 0.01, it)
                self.assertTrue(0 < it['y'] < rf.PAGE_H, it)
        items = {it['text']: it for it in pdf['pages'][0]}
        name = next(t for t in items if t.startswith('a very long'))
        self.assertTrue(name.endswith('…'), 'a name that does not fit is cut with an ellipsis')
        self.assertLess(items[name]['x'] + rf._width(name, False, 10), items['123456789']['x'], 'the name ends before its value starts')

    def test_figures_are_aligned_to_the_right_edge(self):
        pdf = read_pdf(self.make())
        values = [it for it in pdf['pages'][0] if it['text'] in ('30', '28', '91.5', 'good', 'N/A')]
        self.assertEqual(len(values), 5)
        for it in values:
            self.assertAlmostEqual(it['x'] + rf._width(it['text'], False, 10), rf.RIGHT_EDGE, delta=0.02)

    def test_many_rows_run_over_to_more_pages_each_numbered_and_a_small_group_is_not_split(self):
        rows = [['Section', 'Metric', 'Value']]
        for g in range(1, 14):
            rows += [['Group %d' % g, 'Metric %d' % i, i] for i in range(1, 6 if g % 3 else 20)]
        pdf = read_pdf(self.make(rows=rows))
        n = len(pdf['pages'])
        self.assertGreater(n, 2)
        for i, page in enumerate(pdf['pages'], 1):
            self.assertIn('Page %d of %d' % (i, n), [it['text'] for it in page])
        # walk the items in the order they were drawn: the heading of a group, then its rows. A group of five rows is on one page.
        group, pages_of = None, {}
        for i, page in enumerate(pdf['pages']):
            for it in page:
                if it['bold'] and re.match(r'Group \d+$', it['text']):
                    group = it['text']
                    pages_of[group] = {i}
                elif group and re.match(r'Metric \d+$', it['text']):
                    pages_of[group].add(i)
        self.assertEqual(len(pages_of), 13)
        for g in range(1, 14):
            if g % 3:
                self.assertEqual(len(pages_of['Group %d' % g]), 1, 'the five rows of group %d are on the page of its heading' % g)
        one = read_pdf(self.make(rows=[['Section', 'Metric', 'Value']] + [['Big', 'Metric %d' % i, i] for i in range(1, 121)]))
        self.assertGreater(len(one['pages']), 1)
        self.assertEqual(sum(1 for page in one['pages'] for it in page if it['text'] == 'Big'), 1, 'control: a group of 120 rows runs over the page break, under one heading')

    def test_a_row_that_is_not_a_row_and_a_block_with_no_rows_do_no_harm(self):
        pdf = read_pdf(self.make(rows=['x', None, [], [], ['Section', 'Metric', 'Value'], ['Only', 'one']]))
        self.assertIn('Only', page_text(pdf)[0])
        self.assertEqual(len(read_pdf(self.make(rows=[]))['pages']), 1, 'no rows is a title page')

    def test_the_same_input_and_time_are_the_same_bytes(self):
        self.assertEqual(self.make(), self.make())
        self.assertNotEqual(self.make(), self.make(created=WHEN + 1))

    def test_the_width_tables_are_the_standard_ones(self):
        self.assertEqual((len(rf._HELV), len(rf._HELV_BOLD)), (95, 95))
        w = lambda ch, bold=False: (rf._HELV_BOLD if bold else rf._HELV)[ord(ch) - 32]            # noqa: E731
        self.assertEqual([w(c) for c in ' 0Wiil'], [278, 556, 944, 222, 222, 222])
        self.assertEqual([w(c, True) for c in ' 0Wi'], [278, 556, 944, 278])
        self.assertAlmostEqual(rf._width('Hello', False, 10), (722 + 556 + 222 + 222 + 556) / 100.0)


# ── the three formats and the CSV, from one list of rows ─────────────────────

class _Case(unittest.TestCase):

    def setUp(self):
        self.api = _fresh_api()
        self.api._run_detached = lambda fn: None
        self.now = int(time.time())
        self.api.save(self.api.USERS_FILE, {'alice': {'role': 'admin', 'tenant_id': 'default'}, 'bob': {'role': 'viewer', 'tenant_id': 'default'},
                                            'cora': {'role': 'auditor', 'tenant_id': 'default'}})
        self.tok = {u: self.api._mint_session(u) for u in ('alice', 'bob', 'cora')}
        self.api.save(self.api.SITES_FILE, {'acme': {'id': 'acme', 'name': 'Acme Corp', 'slug': 'acme'}})
        self.devices({'d1': ('web01', 'acme'), 'd2': ('=cmd|calc', 'acme'), 'd3': ('db01', '')})

    def devices(self, spec):
        self.api.save(self.api.DEVICES_FILE, {k: {'id': k, 'name': n, 'site': site, 'last_seen': self.now, 'sysinfo': {}} for k, (n, site) in spec.items()})
        self.api._LOAD_CACHE.clear()

    def download(self, handler, who, qs='', *args):
        """Run a download handler as a signed-in person: (the status line and headers as a dict, the body)."""
        buf, head = io.BytesIO(), []

        class Out:
            buffer = buf

            def write(self, s, *a, **k):
                head.append(s)

            def flush(self):
                pass
        real, got = sys.stdout, {}
        self.api._LOAD_CACHE.clear()
        sys.stdout = Out()
        try:
            try:
                st, ans = _run(self.api, lambda: handler(*args), None, method='GET', env={'HTTP_AUTHORIZATION': 'Bearer ' + self.tok[who], 'QUERY_STRING': qs})
            except SystemExit:
                st, ans = 'download', None
        finally:
            sys.stdout = real
        text = ''.join(head)
        for line in text.split('\n'):
            if ': ' in line:
                k, _, v = line.partition(': ')
                got[k] = v
        return (st, ans, got, buf.getvalue())

    def report(self, **kw):
        self.api._LOAD_CACHE.clear()
        return self.api._build_fleet_report(**kw)


class TestOneListOfRows(_Case):

    def test_csv_workbook_and_pdf_carry_the_same_figures(self):
        report = self.report()
        rows = self.api._fleet_report_rows(report)
        csv_rows = list(csv.reader(io.StringIO(self.api._fleet_report_csv_bytes(report).decode())))
        _, xlsx_rows, _ = read_xlsx(self.api._fleet_report_file(report, 'xlsx', title='T', when=WHEN)[0])
        pdf = read_pdf(self.api._fleet_report_file(report, 'pdf', title='T', when=WHEN)[0])
        self.assertGreater(len(rows), 30)
        self.assertEqual(len(csv_rows), len(rows))
        self.assertEqual(len(xlsx_rows), len(rows))
        text = ' '.join(t for page in page_text(pdf) for t in page)
        for n, (row, c_row, x_row) in enumerate(zip(rows, csv_rows, xlsx_rows)):
            for cell, c_cell, x_cell in zip(row, c_row, x_row + [''] * 3):
                shown = rf._text_of(cell)
                if isinstance(cell, (int, float)) and not isinstance(cell, bool):
                    self.assertEqual(float(c_cell), float(cell), 'a figure is the same number in the CSV and in the rows')
                else:
                    self.assertEqual(c_cell.lstrip("'") if shown.startswith(('=', '+', '-', '@')) else c_cell, shown)
                self.assertEqual(x_cell, cell if cell != '' else '', (row, x_row))
                if shown and n:                      # the first header names columns that the PDF shows as the heading of each section instead
                    self.assertIn(shown, text, row)

    def test_a_host_named_as_a_formula_is_neutralised_in_the_csv_and_plain_text_in_the_others(self):
        report = self.report()
        self.assertIn('=cmd|calc', [h.get('device_name') for h in report['health']['worst']], 'the fixture reaches the hosts block')
        csv_text = self.api._fleet_report_csv_bytes(report).decode()
        self.assertIn("'=cmd|calc", csv_text)
        parts, rows, _ = read_xlsx(self.api._fleet_report_file(report, 'xlsx', title='T', when=WHEN)[0])
        self.assertIn('=cmd|calc', [r[0] for r in rows if r])
        self.assertNotIn('<f>', parts['xl/worksheets/sheet1.xml'].decode())
        pdf = read_pdf(self.api._fleet_report_file(report, 'pdf', title='T', when=WHEN)[0])
        self.assertIn('=cmd|calc', page_text(pdf)[0] + (page_text(pdf)[1] if len(pdf['pages']) > 1 else []))

    def test_the_csv_is_what_it_was_before_the_rows_were_shared(self):
        """A pinned sample: the first lines and the shape of the rest. (The old function wrote these rows straight to the writer.)"""
        csv_text = self.api._fleet_report_csv_bytes(self.report()).decode()
        self.assertTrue(csv_text.startswith('Section,Metric,Value\r\nHosts,Total,3\r\nHosts,Online,3\r\nHosts,Offline,0\r\nHealth,Fleet score,'))
        self.assertIn('\r\n\r\nWorst hosts,Score,Critical/Warning\r\n', csv_text)

    def test_the_formats_are_the_four_and_the_file_says_what_it_is(self):
        self.assertEqual(sorted(self.api.REPORT_FORMATS), ['csv', 'json', 'pdf', 'xlsx'])
        report = self.report()
        for fmt, ctype, ext in (('csv', 'text/csv', 'csv'), ('xlsx', rf.XLSX_TYPE, 'xlsx'), ('pdf', 'application/pdf', 'pdf'), ('json', 'application/json', 'json')):
            data, got_type, got_ext = self.api._fleet_report_file(report, fmt, title='T', when=WHEN)
            self.assertEqual((got_type, got_ext), (ctype, ext))
            self.assertTrue(data)
        self.assertEqual(self.api._fleet_report_file(report, 'docx', title='T', when=WHEN)[2], 'json', 'a format that is not one of the four is JSON')
        self.assertEqual(self.api._fleet_report_file(report, 'xlsx', title='T', when=WHEN)[0][:2], b'PK')
        self.assertEqual(self.api._fleet_report_file(report, 'pdf', title='T', when=WHEN)[0][:8], b'%PDF-1.4')


class TestTheRoutes(_Case):

    def test_the_fleet_report_downloads_as_a_workbook_and_as_a_pdf(self):
        for fmt, ctype, magic in (('xlsx', rf.XLSX_TYPE, b'PK'), ('pdf', 'application/pdf', b'%PDF-1.4'), ('csv', 'text/csv', b'Section')):
            with self.subTest(fmt=fmt):
                st, _, h, body = self.download(self.api.handle_fleet_report, 'alice', 'format=' + fmt)
                self.assertEqual(st, 'download')
                self.assertEqual(h['Status'], '200 OK')
                self.assertEqual(h['Content-Type'], ctype)
                self.assertRegex(h['Content-Disposition'], r'^attachment; filename=fleet-report-\d{8}-\d{6}\.' + fmt + '$')
                self.assertEqual(int(h['Content-Length']), len(body))
                self.assertEqual((h['Cache-Control'], h['X-Content-Type-Options']), ('no-store', 'nosniff'))
                self.assertTrue(body.startswith(magic))
        _, rows, _ = read_xlsx(self.download(self.api.handle_fleet_report, 'alice', 'format=xlsx')[3])
        self.assertEqual(rows[0], ['Section', 'Metric', 'Value'])
        self.assertEqual(rows[1], ['Hosts', 'Total', 3])
        self.assertIn('Fleet posture report', page_text(read_pdf(self.download(self.api.handle_fleet_report, 'alice', 'format=pdf')[3]))[0])

    def test_the_sections_that_were_asked_for_are_the_ones_in_the_file(self):
        _, rows, _ = read_xlsx(self.download(self.api.handle_fleet_report, 'alice', 'format=xlsx&sections=devices')[3])
        self.assertEqual({r[0] for r in rows[1:] if r and r[0] != 'Worst hosts'}, {'Hosts'})
        text = page_text(read_pdf(self.download(self.api.handle_fleet_report, 'alice', 'format=pdf&sections=devices')[3]))[0]
        self.assertIn('Hosts', text)
        self.assertNotIn('CVE', text)

    def test_an_unknown_format_is_the_json_it_always_was(self):
        st, ans, h, body = self.download(self.api.handle_fleet_report, 'alice', 'format=docx')
        self.assertEqual((st, ans['devices']['total'], h, body), (200, 3, {}, b''))

    def test_nobody_without_a_session_is_given_a_file(self):
        for fmt in ('xlsx', 'pdf'):
            got = []
            real = sys.stdout
            sys.stdout = io.StringIO()
            sys.stdout.buffer = io.BytesIO()
            try:
                st, ans = _run(self.api, lambda: self.api.handle_fleet_report(), None, method='GET', env={'QUERY_STRING': 'format=' + fmt, 'HTTP_AUTHORIZATION': 'Bearer nonsense'})
                got.append(sys.stdout.buffer.getvalue())
            finally:
                sys.stdout = real
            self.assertEqual(st, 401, fmt)
            self.assertEqual(got, [b''])

    def test_the_report_of_one_site_in_both_formats_and_a_site_that_is_not_there(self):
        for fmt in ('xlsx', 'pdf'):
            st, _, h, body = self.download(self.api.handle_site_report, 'alice', 'format=' + fmt, 'acme')
            self.assertEqual(st, 'download', fmt)
            self.assertRegex(h['Content-Disposition'], r'^attachment; filename=site-report-acme-corp-\d{8}-\d{6}\.' + fmt + '$')
        _, rows, _ = read_xlsx(self.download(self.api.handle_site_report, 'alice', 'format=xlsx', 'acme')[3])
        self.assertEqual(rows[1], ['Hosts', 'Total', 2], 'the two hosts of the site, and not the third')
        self.assertIn('Posture report: Acme Corp', page_text(read_pdf(self.download(self.api.handle_site_report, 'alice', 'format=pdf', 'acme')[3]))[0])
        st, ans, h, body = self.download(self.api.handle_site_report, 'alice', 'format=xlsx', 'nosuchsite')
        self.assertEqual((st, h, body), (404, {}, b''))

    def test_an_archived_delivery_is_a_file_with_the_figures_that_were_sent(self):
        report = self.report()
        report['generated_ts'] = WHEN
        rid = self.api._archive_report(report, 'schedule')
        self.devices({'d1': ('web01', 'acme')})                         # the fleet is smaller now: the archive says what it said then
        for fmt in ('xlsx', 'pdf'):
            st, _, h, body = self.download(self.api.handle_report_archive_entry, 'alice', 'format=' + fmt, rid)
            self.assertEqual(st, 'download', fmt)
            self.assertRegex(h['Content-Disposition'], r'^attachment; filename=report-\d{8}-\d{6}\.' + fmt + '$')
        _, rows, _ = read_xlsx(self.download(self.api.handle_report_archive_entry, 'alice', 'format=xlsx', rid)[3])
        self.assertEqual(rows[1], ['Hosts', 'Total', 3], 'three hosts, as delivered')
        pdf = read_pdf(self.download(self.api.handle_report_archive_entry, 'cora', 'format=pdf', rid)[3])
        self.assertIn('Posture report delivered ' + time.strftime('%Y-%m-%d', time.gmtime(WHEN)), page_text(pdf)[0])
        self.assertIn(b'/CreationDate (D:' + time.strftime('%Y%m%d%H%M%S', time.gmtime(WHEN)).encode(), pdf['info'], 'the date of the delivery, not of the download')
        st, ans, h, body = self.download(self.api.handle_report_archive_entry, 'bob', 'format=xlsx', rid)
        self.assertEqual((st, h, body), (403, {}, b''), 'a viewer is not given a delivered report in any format')
        st, ans, h, body = self.download(self.api.handle_report_archive_entry, 'alice', 'format=json', rid)
        self.assertEqual(st, 200, 'the plain answer is still the entry itself')


class TestTheDefinitionsAndTheEmail(_Case):

    def test_a_definition_keeps_one_of_the_four_formats(self):
        for given, kept in (('json', 'json'), ('csv', 'csv'), ('xlsx', 'xlsx'), ('pdf', 'pdf'), ('XLSX', 'xlsx'), ('Pdf', 'pdf'), ('docx', 'json'), ('', 'json'), (None, 'json'), (5, 'json'),
                            (['pdf'], 'json')):
            with self.subTest(given=given):
                self.assertEqual(self.api._clean_report_def({'name': 'x', 'format': given})['format'], kept)

    def send(self, fmt, **extra):
        """Run the sweep for one definition that is due, and return what the email carried: (attachments, the mail)."""
        sent = []
        self.addCleanup(setattr, self.api.smtp_notifier, 'send_email', self.api.smtp_notifier.send_email)    # the module is shared by every test of the process
        self.api.smtp_notifier.send_email = lambda cfg, recipients, subject, body, **kw: sent.append((recipients, subject, kw)) or {'ok': True}
        self.api._cron_due_since = lambda *a, **k: True
        self.api._log_email = lambda *a, **k: None
        d = {'id': 'r1', 'name': 'Monthly: Acme (all)', 'sections': ['devices', 'health'], 'format': fmt, 'cron': '* * * * *', 'enabled': True, 'recipients': ['a@example.org'], 'destinations': [], 'site': ''}
        d.update(extra)
        self.api.save(self.api.DATA_DIR / 'report_schedule_state.json', {})        # the sweep claims each minute once
        cfg = dict(self.api.load(self.api.CONFIG_FILE) or {})
        cfg['report_definitions'] = [d]
        self.api.save(self.api.CONFIG_FILE, cfg)
        self.api._LOAD_CACHE.clear()
        self.api._maybe_send_report_definitions()
        return sent

    def test_each_format_is_attached_with_the_name_the_type_and_the_content_of_that_format(self):
        for fmt, ctype, ext in (('xlsx', rf.XLSX_TYPE, 'xlsx'), ('pdf', 'application/pdf', 'pdf'), ('csv', 'text/csv', 'csv'), ('json', 'application/json', 'json')):
            with self.subTest(fmt=fmt):
                sent = self.send(fmt)
                self.assertEqual(len(sent), 1)
                (name, got_type, data), = sent[0][2]['attachments']
                self.assertRegex(name, r'^monthly-acme-all-\d{8}\.' + ext + '$')
                self.assertEqual(got_type, ctype)
                if fmt == 'xlsx':
                    _, rows, _ = read_xlsx(data)
                    self.assertEqual({r[0] for r in rows[1:rows.index([])]}, {'Hosts', 'Health'}, 'the sections the definition names')
                    self.assertTrue(ET.fromstring(zipfile.ZipFile(io.BytesIO(data)).read('docProps/core.xml')).find('{http://purl.org/dc/elements/1.1/}title').text == 'Monthly: Acme (all)')
                if fmt == 'pdf':
                    self.assertIn('Monthly: Acme (all)', page_text(read_pdf(data))[0])

    def test_a_writer_that_fails_costs_the_email_nothing(self):
        real = rf.xlsx_bytes
        rf.xlsx_bytes = lambda *a, **k: (_ for _ in ()).throw(RuntimeError('boom'))
        try:
            sent = self.send('xlsx')
        finally:
            rf.xlsx_bytes = real
        self.assertEqual(len(sent), 1)
        self.assertIsNone(sent[0][2]['attachments'], 'the mail goes without the file, and says what it says')
        self.assertIn('[Monthly: Acme (all)]', sent[0][1])
        self.assertIn('fleet posture report', sent[0][2]['html_body'], 'the readable summary is in the mail whatever happens to the file')

    def test_the_archive_keeps_what_was_sent_whatever_the_format(self):
        self.send('pdf')
        self.api._LOAD_CACHE.clear()
        entries = (self.api.load(self.api.REPORT_ARCHIVE_FILE) or {}).get('entries') or []
        self.assertEqual([e['kind'] for e in entries], ['definition'])


# ── the page ─────────────────────────────────────────────────────────────────

class TestThePageSide(unittest.TestCase):

    def test_the_server_and_the_page_offer_the_same_four(self):
        src = (_JS / 'app.js').read_text()
        body = re.search(r'const _REPORT_FILES = \{(.*?)\};', src).group(1)
        keys = re.findall(r'(\w+):', body)
        import importlib.util
        spec = importlib.util.spec_from_file_location('api_v802_repfmt_lists', _ROOT / 'server' / 'cgi-bin' / 'api.py')
        api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(api)
        self.assertEqual(sorted(keys), sorted(api.REPORT_FORMATS))

    def test_the_buttons_the_select_and_the_site_row_offer_them(self):
        html = (_ROOT / 'server' / 'html' / 'index.html').read_text()
        for fmt in ('xlsx', 'pdf'):
            self.assertIn('data-action="downloadFleetReport" data-arg="%s"' % fmt, html)
            self.assertIn('<option value="%s">' % fmt, html.split('id="rdef-format"', 1)[1].split('</select>', 1)[0])
        app = (_JS / 'app.js').read_text()
        for fmt in ('xlsx', 'pdf'):
            self.assertIn('data-arg3="%s"' % fmt, app)

    def test_no_download_goes_by_a_format_name_of_its_own(self):
        app = (_JS / 'app.js').read_text()
        for fn in ('downloadFleetReport', 'downloadSiteReport', 'downloadReportDef'):
            self.assertIn('_reportFile(', srcpin.js_function(app, fn), fn)
            self.assertNotIn("=== 'csv' ? 'csv' : 'json'", srcpin.js_function(app, fn), fn)


@unittest.skipUnless(_NODE, 'node not installed')
class TestThePageCode(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        app = (_JS / 'app.js').read_text()
        files = re.search(r'const _REPORT_FILES = \{.*?\};', app).group(0)
        parts = [files] + [srcpin.js_function(app, n) for n in ('_reportFile', 'downloadFleetReport', 'downloadSiteReport', 'downloadReportDef')]
        cls.script = (
            'const calls = [], toasts = [], clicks = [];\n'
            'function getToken() { return "tok"; }\nfunction toast(m, t) { toasts.push([m, t]); }\n'
            'let _reportDefs = [{id: "r1", name: "My Report", format: "xlsx", sections: ["devices", "cve"]}, {id: "r2", name: "Odd", format: "constructor", sections: []}];\n'
            'const URL = { createObjectURL: () => "blob:x", revokeObjectURL: () => {} };\n'
            'const document = { createElement: () => { const a = { click() { clicks.push([a.download, a.href]); }, remove() {} }; return a; }, body: { appendChild() {} } };\n'
            'function fetch(u) { calls.push(u); return Promise.resolve({ ok: true, blob: () => Promise.resolve("B") }); }\n'
            + '\n'.join(parts) + '\n')

    def run_js(self, tail):
        d = Path(tempfile.mkdtemp(prefix='rp-repfmt-js-'))
        try:
            f = d / 'run.js'
            f.write_text(self.script + tail)
            r = subprocess.run([_NODE, str(f)], capture_output=True, text=True, timeout=60)
        finally:
            shutil.rmtree(d, ignore_errors=True)
        if r.returncode != 0:
            raise AssertionError('node failed: ' + r.stderr[-800:])
        return json.loads(r.stdout)

    def test_the_four_formats_are_asked_for_and_named_and_toasted_as_what_they_are(self):
        got = self.run_js('''(async () => {
  for (const f of ['json', 'csv', 'xlsx', 'pdf']) { downloadFleetReport(f); await new Promise(r => setTimeout(r, 5)); }
  console.log(JSON.stringify({calls, toasts, clicks}));
})();''')
        self.assertEqual(got['calls'], ['/api/report/fleet?format=' + f for f in ('json', 'csv', 'xlsx', 'pdf')])
        self.assertEqual([t[0] for t in got['toasts']], ['JSON downloaded', 'CSV downloaded', 'Excel downloaded', 'PDF downloaded'])
        self.assertEqual([re.sub(r'\d{4}-\d\d-\d\d', 'DATE', c[0]) for c in got['clicks']], ['fleet-report-DATE.' + e for e in ('json', 'csv', 'xlsx', 'pdf')])

    def test_a_name_that_is_not_one_of_the_four_is_json_including_the_names_an_object_has(self):
        got = self.run_js('''(async () => {
  for (const f of ['docx', 'PDF', 'XLSX', '', undefined, null, 'constructor', '__proto__', 'toString', 'hasOwnProperty', 'valueOf', 5, ['pdf'], {}]) { downloadFleetReport(f); }
  await new Promise(r => setTimeout(r, 10));
  console.log(JSON.stringify({calls}));
})();''')
        self.assertEqual(set(got['calls']), {'/api/report/fleet?format=json'})
        self.assertEqual(len(got['calls']), 14)

    def test_a_site_report_and_a_saved_report_ask_for_their_own_format(self):
        got = self.run_js('''(async () => {
  downloadSiteReport('acme', 'Acme Corp', 'pdf'); downloadSiteReport('acme', 'Acme Corp', 'xlsx'); downloadSiteReport('acme', 'Acme Corp', 'zip');
  downloadReportDef('r1'); downloadReportDef('r2');
  await new Promise(r => setTimeout(r, 10));
  console.log(JSON.stringify({calls, toasts, clicks}));
})();''')
        self.assertEqual(got['calls'], ['/api/report/site/acme?format=pdf', '/api/report/site/acme?format=xlsx', '/api/report/site/acme?format=json',
                                        '/api/report/fleet?format=xlsx&sections=devices%2Ccve', '/api/report/fleet?format=json&sections='])
        self.assertEqual([t[0] for t in got['toasts']], ['Site report (PDF) downloaded', 'Site report (Excel) downloaded', 'Site report (JSON) downloaded'], 'a saved report says nothing on success and "Export failed" on failure')
        names = [re.sub(r'\d{4}-\d\d-\d\d', 'DATE', c[0]) for c in got['clicks']]
        self.assertEqual(names, ['site-report-acme-corp-DATE.pdf', 'site-report-acme-corp-DATE.xlsx', 'site-report-acme-corp-DATE.json', 'my-report.xlsx', 'odd.json'])


if __name__ == '__main__':
    unittest.main()
