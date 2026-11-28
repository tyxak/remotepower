#!/usr/bin/env python3
"""8.0.2: the sidebar shows the order that tests/test_v643_nav_ordering.py declares, escapes included.

6.4.3 declared the order of each sidebar group, alphabetical with three escapes that carry a meaning (the entry point that leads its group, the trailing conventions, and a group whose
order is a workflow), and held index.html to it. The page sorts each group at load (`_sortSidebarGroups`, from 6.0.1), and that sort put every group back in alphabetical order:
Needs Attention, the page where triage starts, sat among the M's of Monitoring, About was first in Admin, and the patch workflow read Auto-patch, Patches, Rollouts. The docs said "alphabetically
by name", which was true of what the page did and not of what was declared.

This runs the real function under node on the real markup of index.html (a stub of the few DOM calls it makes) and holds the result to the declared order, group by group, and the
page ids that the function pins to the labels that the ordering test names.
"""
import json
import pathlib
import re
import shutil
import subprocess
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from srcpin import js_function  # noqa: E402
import test_v643_nav_ordering as nav  # noqa: E402

ROOT = pathlib.Path(__file__).resolve().parent.parent
_NODE = shutil.which('node')

_DRIVER = r'''
const GROUPS = %s;
const _SIDEBAR_PIN_FIRST = %s;
const _SIDEBAR_PIN_LAST = %s;
const _SIDEBAR_SEQUENCE = %s;
const mkBtn = (e) => ({ dataset: { page: e.page }, textContent: e.label,
  querySelectorAll: (sel) => (sel === 'span' ? [{ classList: { contains: () => false }, textContent: e.label }] : []) });
const containers = Object.keys(GROUPS).map(g => {
  const kids = GROUPS[g].map(mkBtn);
  return { id: 'sbg-' + g, kids, order: null,
    querySelectorAll: () => kids.slice(),
    appendChild: function (b) { this._seen = (this._seen || []).concat([b]); } };
});
const document = { querySelectorAll: (sel) => (sel === '.sidebar-group-items' ? containers : []) };
%s
_sortSidebarGroups();
const result = {};
containers.forEach(c => { result[c.id.replace(/^sbg-/, '')] = (c._seen || c.kids).map(b => b.dataset.page); });
process.stdout.write(JSON.stringify(result));
'''


def _markup():
    """{group: [{page, label}, ...]} in document order, from index.html."""
    html = (ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
    out = {}
    for gm in re.finditer(r'<div class="sidebar-group" data-group="([a-z0-9-]+)">(.*?)\n    </div>', html, re.S):
        items = []
        for page, inner in re.findall(r'<button class="nav-btn"[^>]*data-page="([a-z0-9-]+)"[^>]*>(.*?)</button>', gm.group(2), re.S):
            text = ' '.join(re.sub(r'<[^>]+>', '', inner).split())
            text = re.sub(r'\s+\d+$', '', text).strip()
            if text:
                items.append({'page': page, 'label': text})
        out[gm.group(1)] = items
    return out


def _consts(src):
    """The three tables of the page, as the page writes them."""
    got = {}
    for name in ('_SIDEBAR_PIN_FIRST', '_SIDEBAR_PIN_LAST', '_SIDEBAR_SEQUENCE'):
        m = re.search(r'const %s = (\{[^;]*\});' % name, src)
        assert m, name + ' is not in app.js'
        got[name] = m.group(1)
    return got


def run_sort(groups):
    src = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
    c = _consts(src)
    prog = _DRIVER % (json.dumps(groups), c['_SIDEBAR_PIN_FIRST'], c['_SIDEBAR_PIN_LAST'], c['_SIDEBAR_SEQUENCE'], js_function(src, '_sortSidebarGroups'))
    out = subprocess.run([_NODE, '-e', prog], capture_output=True, timeout=60)
    assert out.returncode == 0, out.stderr.decode()[-900:]
    return json.loads(out.stdout.decode())


@unittest.skipUnless(_NODE, 'node not installed')
class TestThePageKeepsTheDeclaredOrder(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.markup = _markup()
        cls.result = run_sort(cls.markup)

    def test_the_survey_read_the_sidebar(self):
        self.assertGreaterEqual(len(self.markup), 11, sorted(self.markup))
        self.assertEqual(sorted(self.result), sorted(self.markup))

    def test_each_group_comes_out_in_the_declared_order(self):
        for group, items in self.markup.items():
            with self.subTest(group=group):
                label_of = {e['page']: e['label'] for e in items}
                shown = [label_of[p] for p in self.result[group]]
                self.assertEqual(shown, nav._expected(group, [e['label'] for e in items]),
                                 'the page shows %s in an order that the declared one (tests/test_v643_nav_ordering.py) does not allow' % group)

    def test_the_three_escapes_of_the_ordering_test_are_the_ones_the_page_pins(self):
        label_of = {g: {e['page']: e['label'] for e in items} for g, items in self.markup.items()}
        src = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
        c = _consts(src)
        js_object = lambda table: json.loads(re.sub(r'([A-Za-z_]\w*)\s*:', r'"\1":', table.replace("'", '"')))     # `{ monitoring: ['attention'] }` as the page writes it
        as_labels = lambda table: {g: [label_of[g][p] for p in pages] for g, pages in js_object(table).items()}
        self.assertEqual(as_labels(c['_SIDEBAR_PIN_FIRST']), nav._PIN_FIRST)
        self.assertEqual(as_labels(c['_SIDEBAR_PIN_LAST']), nav._PIN_LAST)
        self.assertEqual(as_labels(c['_SIDEBAR_SEQUENCE']), nav._SEQUENCE)

    def test_the_old_sort_would_have_failed_this(self):
        """Control: with the pins taken out, the page puts Needs Attention among the M's and About first, and the check above reports it."""
        groups = self.markup
        src = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
        c = _consts(src)
        prog = _DRIVER % (json.dumps(groups), '{}', '{}', '{}', js_function(src, '_sortSidebarGroups'))
        out = subprocess.run([_NODE, '-e', prog], capture_output=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr.decode()[-500:])
        plain = json.loads(out.stdout.decode())
        mon = [e['page'] for e in groups['monitoring']]
        self.assertNotEqual(plain['monitoring'][0], 'attention', 'without the pin Needs Attention does not lead Monitoring')
        self.assertEqual(self.result['monitoring'][0], 'attention')
        self.assertEqual(self.result['admin'][-2:], ['docs', 'about'])
        self.assertTrue(c and mon)


if __name__ == '__main__':
    unittest.main()
