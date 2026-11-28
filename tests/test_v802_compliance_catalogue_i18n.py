#!/usr/bin/env python3
"""8.0.2: the compliance catalogue reads in all six languages.

`server/cgi-bin/compliance.py` holds the controls of the Compliance page as a list of tuples (framework, id, title, check, remediation). The page writes the title as a text node and the
remediation hint of a failing control after an arrow (`&rarr; <hint>`, one text node). Neither is markup, so no gate that reads the HTML or the scripts ever saw them: 14 of the 65 titles and
21 of the 43 hints were English in every language at 8.0.2 (the registries of tests/test_v702_server_labels_i18n.py were the five the first audit listed; this one was not among them).

The population is read from the source with the syntax tree, so a control added to the list is in the gate the moment it is added. Each title, and each hint with its arrow, has to have a DICT
entry in all six languages and has to come back changed from the real engine. The reader and the page's writing of the hint are pinned: if the page stops writing the arrow in front of the hint,
the keys here would be the wrong text.

Planted fault (recorded, run by hand): a control added to `_CONTROLS` with a new title and hint is named by both tests; with the 35 entries removed from DICT the same two tests name 35 texts.
"""
import ast
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from i18n_engine import LANGS, dict_rows, unchanged_by_engine  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / 'server' / 'cgi-bin' / 'compliance.py'
APP = ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js'
ARROW = '→ '


def controls(source):
    """[(framework, id, title, remediation)] of the `_CONTROLS` list, by syntax tree; a part that is not a plain string is None."""
    out = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == '_CONTROLS' for t in node.targets) and isinstance(node.value, (ast.List, ast.Tuple)):
            for el in node.value.elts:
                if isinstance(el, ast.Tuple) and len(el.elts) >= 5:
                    parts = [e.value if isinstance(e, ast.Constant) and isinstance(e.value, str) else None for e in el.elts]
                    out.append((parts[0], parts[1], parts[2], parts[4]))
    return out


def texts(rows):
    """(titles, hints as the page writes them): the title is a text node, the hint follows an arrow in the same node."""
    titles = sorted({c[2] for c in rows if c[2]})
    hints = sorted({ARROW + c[3] for c in rows if c[3]})
    return titles, hints


class TestComplianceCatalogue(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.rows = controls(SRC.read_text(encoding='utf-8'))
        cls.titles, cls.hints = texts(cls.rows)
        cls.dict_rows = dict_rows()

    def test_the_reader_finds_the_controls_and_not_more(self):
        planted = ("_CONTROLS = [\n    ('pci', '1.1', 'A title', _fn,\n     'A hint.'),\n    ('cis', '2.2', 'Another', _fn, ''),\n    ('x', '3', make_title(), _fn, 'Not a string literal title'),\n]\n"
                   "OTHER = [('no', 'no', 'Not a control', _fn, 'ignored')]\n")
        got = controls(planted)
        self.assertEqual(got, [('pci', '1.1', 'A title', 'A hint.'), ('cis', '2.2', 'Another', ''), ('x', '3', None, 'Not a string literal title')], 'control: the reader takes the five-part tuples of _CONTROLS only')
        titles, hints = texts(got)
        self.assertEqual(titles, ['A title', 'Another'])
        self.assertEqual(hints, [ARROW + 'A hint.', ARROW + 'Not a string literal title'])

    def test_the_population_is_the_catalogue(self):
        self.assertGreater(len(self.rows), 60, 'the catalogue holds about 65 controls (%d read)' % len(self.rows))
        self.assertGreater(len(self.titles), 55)
        self.assertGreater(len(self.hints), 35)
        self.assertIn('pci', {c[0] for c in self.rows}, 'the PCI controls are read')
        self.assertIn(ARROW + 'Renew expiring certificates.', self.hints)

    def test_the_page_writes_the_hint_after_an_arrow_and_the_title_as_text(self):
        app = APP.read_text(encoding='utf-8')
        self.assertTrue(re.search(r'&rarr; \$\{escHtml\(c\.remediation\)\}', app), 'the Compliance table writes "&rarr; " and the hint in one text node: the keys of this gate carry that arrow; update ARROW if the page changes')
        self.assertTrue(re.search(r'\$\{escHtml\(c\.title\)\}', app), 'the Compliance table writes the title as text')

    def test_every_title_and_hint_has_an_entry_in_six_languages(self):
        missing = [t for t in self.titles + self.hints if not set(LANGS) <= self.dict_rows.get(t, set())]
        self.assertEqual(missing, [], '%d texts of the compliance catalogue have no DICT entry with all six languages (add them to DICT in i18n.js; a hint is keyed with its arrow, "→ ", '
                         'and Arabic writes the arrow the other way round):\n%s' % (len(missing), '\n'.join('  ' + t[:150] for t in missing[:25])))

    def test_the_engine_changes_each_one_in_every_language(self):
        left = unchanged_by_engine(self.titles + self.hints)
        if left is None:
            self.skipTest('node is not installed')
        stuck = {lang: [t for t in left.get(lang, [])] for lang in LANGS if left.get(lang)}
        self.assertEqual(stuck, {}, 'the engine hands these back in English: %s' % {k: v[:5] for k, v in stuck.items()})


if __name__ == '__main__':
    unittest.main()
