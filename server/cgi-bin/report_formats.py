"""The posture report as an Excel workbook and as a PDF (8.0.2), written with the standard library only.

Both start from the rows of the CSV export (`reports_handlers._fleet_report_rows`): one list of rows, three file formats, so the figures in them cannot differ.
A row is a list of cells (text, a number or nothing); an empty row ends a block; the first row of a block names its columns.

  xlsx_bytes(rows, ...)   one worksheet with the rows as they are: numbers are numbers (a sum or a sort works), text is text and is never read as a formula, the
                          header rows are bold, the first row stays in view and the columns are as wide as what they hold.
  pdf_bytes(title, ...)   an A4 document: a title, the figures grouped under the name of their section, a table for the hosts with the lowest score, and a page
                          number on every page. It uses the two fonts every PDF reader has (Helvetica and its bold), so nothing is embedded; a character outside the
                          Western European alphabets prints as ?.

Nothing here reads a file, the network or the clock: the time of the document is an argument.
"""

import io
import math
import re
import time
import zipfile
import zlib

XLSX_TYPE = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
PDF_TYPE = "application/pdf"

MAX_CELL_CHARS = 32767  # what one cell of a workbook can hold
MAX_ROWS = 100000  # far more than a report has, and well under the 1,048,576 rows of a sheet
MAX_COLUMN_WIDTH = 60
SAFE_INT = (
    10**15
)  # a whole number of more than 15 digits loses digits as a number in a sheet, so it is written as text

# a character that XML 1.0 cannot carry (the control characters except tab, newline and carriage return, lone surrogates and the two non-characters).
# A raw string, so the class reads as escapes: written as a normal string the range holds real control characters, which CodeQL reports as
# py/overly-large-range. The set is the same one (2,079 code points).
_NOT_XML = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff￾￿]")


def _xml_text(value):
    s = _NOT_XML.sub("", str(value))
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _column(index):
    """0 -> A, 25 -> Z, 26 -> AA."""
    letters = ""
    n = index + 1
    while n:
        n, rem = divmod(n - 1, 26)
        letters = chr(65 + rem) + letters
    return letters


def _is_number(value):
    if isinstance(value, bool):
        return False
    if isinstance(value, int):
        return abs(value) < SAFE_INT
    return isinstance(value, float) and math.isfinite(value)


def _text_of(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, float):
        return ("%.2f" % value).rstrip("0").rstrip(".") if math.isfinite(value) else ""
    return str(value)


# ── Excel ────────────────────────────────────────────────────────────────────

_NS_MAIN = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
_NS_REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_XML_HEAD = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'

_CONTENT_TYPES = (
    _XML_HEAD + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
    '<Default Extension="xml" ContentType="application/xml"/>'
    '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
    '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
    '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
    '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
    "</Types>"
)
_ROOT_RELS = (
    _XML_HEAD
    + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
    '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
    "</Relationships>"
)
_WORKBOOK_RELS = (
    _XML_HEAD
    + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>'
    '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
    "</Relationships>"
)
# style 0 is the default, style 1 is bold (a header row)
_STYLES = (
    _XML_HEAD + f'<styleSheet xmlns="{_NS_MAIN}">'
    '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
    '<fills count="2"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill></fills>'
    '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>'
    '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>'
    '<cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>'
    '<xf numFmtId="0" fontId="1" fillId="0" borderId="0" xfId="0" applyFont="1"/></cellXfs>'
    '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>'
    "</styleSheet>"
)


def _sheet_name(name):
    """A sheet name is at most 31 characters and has none of []:*?/\\ ; an empty one is not allowed."""
    clean = re.sub(r"[\[\]:*?/\\]", " ", _NOT_XML.sub("", str(name or ""))).strip()[:31].strip()
    return clean or "Report"


def _header_rows(rows):
    """The rows that name columns: the first, and the first after each empty row."""
    heads, at_start = set(), True
    for i, row in enumerate(rows):
        if not row:
            at_start = True
        elif at_start:
            heads.add(i)
            at_start = False
    return heads


def _cell_xml(ref, value, style):
    s = ' s="1"' if style else ""
    if value is None or value == "":
        return ""
    if _is_number(value):
        return f'<c r="{ref}"{s}><v>{value!r}</v></c>'
    text = _text_of(value)[:MAX_CELL_CHARS]
    if not text:  # a number that is not finite has no text either
        return ""
    keep = ' xml:space="preserve"' if text != text.strip() or "\n" in text else ""
    return f'<c r="{ref}"{s} t="inlineStr"><is><t{keep}>{_xml_text(text)}</t></is></c>'


def _sheet_xml(rows):
    heads = _header_rows(rows)
    widths = []
    out = []
    for r, row in enumerate(rows):
        cells = []
        for c, value in enumerate(row):
            cells.append(_cell_xml(f"{_column(c)}{r + 1}", value, r in heads))
            width = min(
                MAX_COLUMN_WIDTH,
                max((len(line) for line in _text_of(value).splitlines() or [""]), default=0) + 2,
            )
            if c >= len(widths):
                widths.append(width)
            else:
                widths[c] = max(widths[c], width)
        body = "".join(cells)
        out.append(f'<row r="{r + 1}">{body}</row>' if body else f'<row r="{r + 1}"/>')
    cols = "".join(
        f'<col min="{i + 1}" max="{i + 1}" width="{max(10, w)}" customWidth="1"/>'
        for i, w in enumerate(widths)
    )
    pane = (
        '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>' if rows else ""
    )
    return (
        _XML_HEAD + f'<worksheet xmlns="{_NS_MAIN}" xmlns:r="{_NS_REL}">'
        f'<sheetViews><sheetView workbookViewId="0">{pane}</sheetView></sheetViews>'
        '<sheetFormatPr defaultRowHeight="15"/>'
        + (f"<cols>{cols}</cols>" if cols else "")
        + f'<sheetData>{"".join(out)}</sheetData></worksheet>'
    )


def xlsx_bytes(rows, sheet="Posture report", title="", created=None):
    """The rows as a workbook with one worksheet. `created` is a UNIX time (the document's date, and the date of every part of the archive); it must be given."""
    rows = [list(r) if isinstance(r, (list, tuple)) else [] for r in list(rows)[:MAX_ROWS]]
    stamp = time.gmtime(int(created or 0))
    iso = time.strftime("%Y-%m-%dT%H:%M:%SZ", stamp)
    core = (
        _XML_HEAD
        + '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        f"<dc:title>{_xml_text(title)}</dc:title><dc:creator>RemotePower</dc:creator>"
        f'<dcterms:created xsi:type="dcterms:W3CDTF">{iso}</dcterms:created></cp:coreProperties>'
    )
    workbook = (
        _XML_HEAD + f'<workbook xmlns="{_NS_MAIN}" xmlns:r="{_NS_REL}"><sheets>'
        f'<sheet name="{_xml_text(_sheet_name(sheet)).replace(chr(34), "&quot;")}" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    date_time = (
        max(stamp.tm_year, 1980),
        stamp.tm_mon,
        stamp.tm_mday,
        stamp.tm_hour,
        stamp.tm_min,
        stamp.tm_sec,
    )
    parts = (
        ("[Content_Types].xml", _CONTENT_TYPES),
        ("_rels/.rels", _ROOT_RELS),
        ("docProps/core.xml", core),
        ("xl/workbook.xml", workbook),
        ("xl/_rels/workbook.xml.rels", _WORKBOOK_RELS),
        ("xl/styles.xml", _STYLES),
        ("xl/worksheets/sheet1.xml", _sheet_xml(rows)),
    )
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, xml in parts:
            info = zipfile.ZipInfo(name, date_time=date_time)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, xml.encode("utf-8"))
    return buf.getvalue()


# ── PDF ──────────────────────────────────────────────────────────────────────

PAGE_W, PAGE_H = 595, 842  # A4 in points
MARGIN = 50
TOP = PAGE_H - 56
BOTTOM = 60
LEFT_COL = MARGIN + 10  # the name of a figure
RIGHT_EDGE = PAGE_W - MARGIN  # where a value ends
KEEP_TOGETHER = (
    8  # a group of this many rows or fewer starts on a new page rather than run over a page break
)

# Widths of the characters 32..126 in thousandths of the font size, from the Adobe font metrics of the two standard fonts. They are only used to right-align a value and to cut a name
# that would run into it, so a width that is a little off moves a character by a fraction of a point.
_HELV = (
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 278, 278, 584, 584, 584, 556,
    1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778,
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556,
    333, 556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556,
    556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500, 334, 260, 334, 584,
)  # fmt: skip
_HELV_BOLD = (
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278,
    556, 556, 556, 556, 556, 556, 556, 556, 556, 556, 333, 333, 584, 584, 584, 611,
    975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722, 611, 833, 722, 778,
    667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556,
    333, 556, 611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611,
    611, 611, 389, 556, 333, 611, 556, 778, 556, 556, 500, 389, 280, 389, 584,
)  # fmt: skip
_ELLIPSIS = "…"


def _winansi(text):
    """The bytes of `text` in the encoding the two fonts use. A control character is a space and a character that the encoding does not have is a ?."""
    clean = "".join(" " if ord(ch) < 32 or ord(ch) == 127 else ch for ch in str(text))
    return clean.encode("cp1252", "replace")


def _width(text, bold, size):
    table = _HELV_BOLD if bold else _HELV
    total = 0
    for b in _winansi(text):
        total += table[b - 32] if 32 <= b <= 126 else (1000 if b == 0x85 else 556)
    return total * size / 1000.0


def _units(byte, table):
    """The width of one byte of the encoding in thousandths of the font size."""
    return table[byte - 32] if 32 <= byte <= 126 else (1000 if byte == 0x85 else 556)


def _fit(text, bold, size, room):
    """`text`, cut with an ellipsis if it is wider than `room` points. The longest start of the text that leaves room for the ellipsis, found in one pass over it (the encoding gives one byte for
    each character, so the nth byte is the nth character)."""
    text = str(text)
    if _width(text, bold, size) <= room:
        return text
    table = _HELV_BOLD if bold else _HELV
    ellipsis = _units(0x85, table)
    total, kept = 0, 0
    for b in _winansi(text):
        w = _units(b, table)
        if (total + w + ellipsis) * size / 1000.0 > room:
            break
        total += w
        kept += 1
    return text[:kept].rstrip() + _ELLIPSIS


def _lit(text):
    """A PDF string literal for `text`: the bytes of the encoding, with the three characters that end a literal and every byte above 126 written as an octal escape."""
    out = bytearray(b"(")
    for b in _winansi(text):
        if b in (0x28, 0x29, 0x5C):
            out += b"\\" + bytes([b])
        elif b > 126:
            out += b"\\%03o" % b
        else:
            out.append(b)
    return bytes(out + b")")


def _num(v):
    s = ("%.2f" % v).rstrip("0").rstrip(".")
    return s or "0"


class _Page:
    def __init__(self):
        self.ops = []

    def text(self, x, y, s, size=10, bold=False, gray=0.0, right=False):
        if right:
            x = x - _width(s, bold, size)
        self.ops.append(
            b"BT /F%d %s Tf %s g 1 0 0 1 %s %s Tm %s Tj ET"
            % (
                2 if bold else 1,
                _num(size).encode(),
                _num(gray).encode(),
                _num(x).encode(),
                _num(y).encode(),
                _lit(s),
            )
        )

    def rule(self, y, gray=0.75):
        self.ops.append(
            b"%s G 0.5 w %d %s m %d %s l S"
            % (_num(gray).encode(), MARGIN, _num(y).encode(), RIGHT_EDGE, _num(y).encode())
        )


def _blocks(rows):
    """[(header, body)]: the rows split at each empty row, the first row of a block naming its columns."""
    blocks, cur = [], []
    for row in rows:
        if row:
            cur.append(list(row))
        elif cur:
            blocks.append(cur)
            cur = []
    if cur:
        blocks.append(cur)
    return [(b[0], b[1:]) for b in blocks]


def _layout(title, subtitle, rows):
    """The pages (lists of drawing operations) of the report."""
    pages = [_Page()]
    y = TOP

    def need(height):
        nonlocal y
        if y - height < BOTTOM:
            pages.append(_Page())
            y = TOP

    pages[0].text(MARGIN, y, _fit(title, True, 16, PAGE_W - 2 * MARGIN), 16, True)
    y -= 20
    if subtitle:
        pages[0].text(MARGIN, y, _fit(subtitle, False, 9, PAGE_W - 2 * MARGIN), 9, False, 0.4)
        y -= 14
    y -= 8
    for header, body in _blocks(rows):
        if str(header[0]) == "Section":
            groups, order = {}, []
            for row in body:
                name = _text_of(row[0] if row else "")
                if name not in groups:
                    groups[name] = []
                    order.append(name)
                groups[name].append(row)
            for name in order:
                need(
                    6 + 17 + 13 * min(len(groups[name]), KEEP_TOGETHER)
                )  # a small group is not split by a page break
                y -= 6
                pages[-1].text(MARGIN, y, _fit(name, True, 11, PAGE_W - 2 * MARGIN), 11, True)
                pages[-1].rule(y - 4)
                y -= 17
                for row in groups[name]:
                    need(13)
                    value = _text_of(row[2] if len(row) > 2 else "")
                    room = RIGHT_EDGE - LEFT_COL - _width(value, False, 10) - 16
                    pages[-1].text(
                        LEFT_COL, y, _fit(_text_of(row[1] if len(row) > 1 else ""), False, 10, room)
                    )
                    pages[-1].text(RIGHT_EDGE, y, value, right=True)
                    y -= 13
        else:
            need(6 + 17 + 13 + 13 * min(len(body), KEEP_TOGETHER))
            y -= 6
            pages[-1].text(
                MARGIN, y, _fit(_text_of(header[0]), True, 11, PAGE_W - 2 * MARGIN), 11, True
            )
            pages[-1].rule(y - 4)
            y -= 17
            second_x, third_x = RIGHT_EDGE - 110, RIGHT_EDGE
            pages[-1].text(
                second_x,
                y,
                _text_of(header[1] if len(header) > 1 else ""),
                9,
                False,
                0.4,
                right=True,
            )
            pages[-1].text(
                third_x,
                y,
                _text_of(header[2] if len(header) > 2 else ""),
                9,
                False,
                0.4,
                right=True,
            )
            y -= 13
            for row in body:
                need(13)
                cells = [_text_of(c) for c in row] + ["", "", ""]
                pages[-1].text(
                    LEFT_COL,
                    y,
                    _fit(
                        cells[0], False, 10, second_x - LEFT_COL - _width(cells[1], False, 10) - 16
                    ),
                )
                pages[-1].text(second_x, y, cells[1], right=True)
                pages[-1].text(third_x, y, cells[2], right=True)
                y -= 13
    return pages


def pdf_bytes(title, rows, subtitle="", created=None):
    """The rows as a PDF of A4 pages. `created` is a UNIX time (the document's date); it must be given."""
    rows = [list(r) if isinstance(r, (list, tuple)) else [] for r in list(rows)[:MAX_ROWS]]
    pages = _layout(title, subtitle, rows)
    total = len(pages)
    for n, page in enumerate(pages, 1):
        page.rule(BOTTOM - 14)
        page.text(MARGIN, BOTTOM - 28, "RemotePower", 8, False, 0.4)
        page.text(RIGHT_EDGE, BOTTOM - 28, "Page %d of %d" % (n, total), 8, False, 0.4, right=True)
    stamp = time.strftime("D:%Y%m%d%H%M%SZ", time.gmtime(int(created or 0)))
    objs = {}  # object number -> body bytes
    objs[1] = b"<< /Type /Catalog /Pages 2 0 R >>"
    first_page = 6
    kids = b" ".join(b"%d 0 R" % (first_page + 2 * i) for i in range(total))
    objs[2] = b"<< /Type /Pages /Kids [%s] /Count %d >>" % (kids, total)
    objs[3] = b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
    objs[4] = (
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>"
    )
    objs[5] = b"<< /Title %s /Producer (RemotePower) /CreationDate (%s) >>" % (
        _lit(title),
        stamp.encode(),
    )
    for i, page in enumerate(pages):
        pno, cno = first_page + 2 * i, first_page + 2 * i + 1
        objs[pno] = (
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> /Contents %d 0 R >>"
            % (PAGE_W, PAGE_H, cno)
        )
        data = zlib.compress(b"\n".join(page.ops))
        objs[cno] = b"<< /Length %d /Filter /FlateDecode >>\nstream\n%s\nendstream" % (
            len(data),
            data,
        )
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = {}
    for n in sorted(objs):
        offsets[n] = len(out)
        out += b"%d 0 obj\n%s\nendobj\n" % (n, objs[n])
    xref_at = len(out)
    size = max(objs) + 1
    out += b"xref\n0 %d\n0000000000 65535 f \n" % size
    for n in range(1, size):
        out += b"%010d 00000 n \n" % offsets[n]
    out += b"trailer\n<< /Size %d /Root 1 0 R /Info 5 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
        size,
        xref_at,
    )
    return bytes(out)
