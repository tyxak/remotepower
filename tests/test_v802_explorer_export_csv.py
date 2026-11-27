#!/usr/bin/env python3
"""The Data Explorer's results can be saved as a CSV file (8.0.2, data binding).

The page kept the rows of the last run in `_qeLastRows` and nothing read them: a person who asked "which volumes are nearly full" could look at the table and had to copy it
by hand. The Results card has an Export CSV button now, and `qeExportCsv` writes the rows the table shows, with the columns of the entity, through the page's `_csvCell`, so a
cell a host sent (a program name, a path) that starts with = + - or @ is quoted and a spreadsheet does not run it. The real functions run under node over a small stand-in for
the document, so what is held is what the code does: the file's text, its name, and what an empty result says.
"""
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

_ROOT = pathlib.Path(__file__).resolve().parent.parent
_APP = (_ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
_HTML = (_ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
sys.path.insert(0, str(pathlib.Path(__file__).parent))
import srcpin  # noqa: E402

_NODE = shutil.which('node')

_STUB = r'''
const els = {};
const document = {
  getElementById: id => els[id] || null,
  createElement: () => { const a = {click() { downloads.push({name: a.download, href: a.href}); }, remove() {}}; return a; },
  body: {appendChild() {}},
};
const downloads = [], blobs = [], toasts = [];
const URL = {createObjectURL: b => { blobs.push(b); return 'blob:test'; }, revokeObjectURL() {}};
function toast(msg, kind) { toasts.push([msg, kind]); }
function plural(n, one, many) { return n + ' ' + (n === 1 ? one : many); }
'''


def _run(cases):
    """Each case: {entity, rows}. Returns, for each, the text of the file written (or None), the file name, and the toasts."""
    script = (_STUB + srcpin.js_function(_APP, '_csvCell') + '\nlet _qeLastRows = [];\n' + srcpin.js_function(_APP, 'qeExportCsv') + '\n'
              'const cases = ' + json.dumps(cases) + ';\n'
              '(async () => {\n'
              '  const out = [];\n'
              '  for (const c of cases) {\n'
              '    downloads.length = 0; blobs.length = 0; toasts.length = 0;\n'
              '    for (const k of Object.keys(els)) delete els[k];\n'
              '    if (c.entity !== null) els["qe-entity"] = {value: c.entity};\n'
              '    _qeLastRows = c.rows;\n'
              '    qeExportCsv();\n'
              '    out.push({text: blobs.length ? await blobs[0].text() : null, type: blobs.length ? blobs[0].type : null, name: downloads.length ? downloads[0].name : null, toasts: toasts.slice()});\n'
              '  }\n'
              '  console.log(JSON.stringify(out));\n'
              '})();\n')
    d = pathlib.Path(tempfile.mkdtemp(prefix='rp-qe-csv-'))
    try:
        f = d / 'qe.js'
        f.write_text(script)
        r = subprocess.run([_NODE, str(f)], capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            raise AssertionError('node failed: ' + r.stderr[-600:])
        return json.loads(r.stdout)
    finally:
        shutil.rmtree(d, ignore_errors=True)


class TestTheButton(unittest.TestCase):

    def test_the_results_card_has_the_button_and_the_page_has_the_function(self):
        card = _HTML[_HTML.index('<div class="section-title">Results</div>'):]
        card = card[:card.index('</table>')]
        self.assertIn('data-action="qeExportCsv"', card)
        self.assertIn('>Export CSV</button>', card, 'the words are the ones the dictionary already translates')
        self.assertIn('function qeExportCsv()', _APP)

    def test_the_rows_of_the_last_run_are_read(self):
        self.assertGreaterEqual(_APP.count('_qeLastRows'), 4, 'written by qeRun and qeRunTemplate, read by the export')
        self.assertIn('_qeLastRows || []', srcpin.js_function(_APP, 'qeExportCsv'))


@unittest.skipUnless(_NODE, 'node not installed')
class TestTheFile(unittest.TestCase):

    ROWS = [
        {'device_id': 'a1', 'device_name': 'web01', 'path': '/', 'percent': 81.5, 'read_only': False, 'server': '', 'used_gb': None},
        {'device_id': 'a2', 'device_name': 'web, "two"', 'path': '=HYPERLINK("http://example.com","x")', 'percent': 0, 'read_only': True, 'server': 'nas01', 'used_gb': 12},
        {'device_id': 'a3', 'device_name': 'line\nbreak', 'path': '-2+3', 'percent': -1, 'read_only': None, 'server': '@SUM(1,1)', 'used_gb': 1.25},
    ]

    def test_the_columns_are_the_entitys_and_each_cell_is_one_value(self):
        (got,) = _run([{'entity': 'volumes', 'rows': self.ROWS}])
        self.assertEqual(got['type'], 'text/csv')
        self.assertEqual(got['name'], 'remotepower-volumes.csv')
        lines = got['text'].split('\n')
        self.assertEqual(lines[0], 'device_id,device_name,path,percent,read_only,server,used_gb')
        self.assertEqual(lines[1], 'a1,web01,/,81.5,false,,')
        self.assertEqual(lines[2], 'a2,"web, ""two""","\'=HYPERLINK(""http://example.com"",""x"")",0,true,nas01,12')
        self.assertEqual(got['text'].endswith('\n'), True)
        self.assertEqual(got['toasts'], [['Exported 3 rows', 'success']])

    def test_a_cell_that_would_run_as_a_formula_is_quoted(self):
        (got,) = _run([{'entity': 'volumes', 'rows': self.ROWS}])
        text = got['text']
        self.assertIn("'=HYPERLINK(", text)
        self.assertIn(",'-2+3,", text)
        self.assertIn(",'@SUM(1,1)", text.replace('"', ''), 'a comma in a quoted cell stays inside it')
        for line in text.split('\n')[1:]:
            for cell in line.split(','):
                self.assertFalse(cell[:1] in ('=', '@'), 'a cell starts as a formula: %r' % cell)

    def test_an_empty_result_exports_nothing_and_says_so(self):
        (got,) = _run([{'entity': 'volumes', 'rows': []}])
        self.assertEqual((got['text'], got['name']), (None, None))
        self.assertEqual(got['toasts'], [['Nothing to export', 'info']])

    def test_the_name_of_the_file_holds_only_the_letters_of_the_entity(self):
        got = _run([{'entity': 'a/b c..\\d', 'rows': self.ROWS[:1]}, {'entity': None, 'rows': self.ROWS[:1]}, {'entity': '', 'rows': self.ROWS[:1]}])
        self.assertEqual([g['name'] for g in got], ['remotepower-abcd.csv', 'remotepower-query.csv', 'remotepower-query.csv'])


if __name__ == '__main__':
    unittest.main()
