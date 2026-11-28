#!/usr/bin/env python3
"""8.0.2: a scope of sites shows the names of the sites in the boxes of Settings, and still saves.

A scope of sites stores ids, and the save accepts a name or an id (`_resolve_sites`). The boxes that a person edits (the role, the API key, the notification destinations, the e-mail
routes, the recipient list, the personal notification scope, the check baselines and the backup monitor) were filled with the stored values, so after a save the box that had
taken "Berlin" showed `st_8f3a`. One helper, `_scopeValuesText(scope)`, makes the text of a scope for every one of them: names for a scope of sites, the values as they are for a group
or a tag. A name that two sites share stays an id, because a shared name is refused at the save.

What this holds: the helper run under node (names, a shared name, an id that no site has, a scope of groups, nothing at all), and the census of the page: no box is filled from
`.values.join(...)` any more, every one asks the helper, and the names load once after sign-in.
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

JS = pathlib.Path(__file__).resolve().parent.parent / 'server' / 'html' / 'static' / 'js'
_NODE = shutil.which('node')

_DRIVER = r'''
let _siteNameById = %s;
%s
const cases = %s;
process.stdout.write(JSON.stringify(cases.map(c => _scopeValuesText(c))));
'''


def run(names, cases):
    src = (JS / 'app.js').read_text(encoding='utf-8')
    fn = js_function(src, '_scopeValuesText')
    out = subprocess.run([_NODE, '-e', _DRIVER % (json.dumps(names), fn, json.dumps(cases))], capture_output=True, timeout=60)
    assert out.returncode == 0, out.stderr.decode()[-800:]
    return json.loads(out.stdout.decode())


@unittest.skipUnless(_NODE, 'node not installed')
class TestTheHelper(unittest.TestCase):
    NAMES = {'st_1': 'Berlin', 'st_2': 'Oslo', 'st_3': 'Twin', 'st_4': 'Twin'}

    def test_a_scope_of_sites_shows_names(self):
        self.assertEqual(run(self.NAMES, [{'type': 'sites', 'values': ['st_1', 'st_2']}]), ['Berlin, Oslo'])

    def test_a_name_two_sites_share_stays_an_id(self):
        self.assertEqual(run(self.NAMES, [{'type': 'sites', 'values': ['st_3', 'st_1']}]), ['st_3, Berlin'], 'a shared name is refused at the save, so the id must stay')

    def test_an_id_no_site_has_stays_as_it_is(self):
        self.assertEqual(run(self.NAMES, [{'type': 'sites', 'values': ['gone', 'st_2']}]), ['gone, Oslo'])

    def test_before_the_names_have_loaded_the_ids_show(self):
        self.assertEqual(run({}, [{'type': 'sites', 'values': ['st_1']}]), ['st_1'])

    def test_a_group_or_a_tag_scope_is_untouched(self):
        self.assertEqual(run(self.NAMES, [{'type': 'groups', 'values': ['st_1', 'prod']}, {'type': 'tags', 'values': ['web']}]), ['st_1, prod', 'web'],
                         'a group called like a site id must not be renamed')

    def test_nothing_is_an_empty_box(self):
        self.assertEqual(run(self.NAMES, [None, {}, {'type': 'all'}, {'type': 'sites'}, {'type': 'sites', 'values': 'st_1'}]), ['', '', '', '', ''])


class TestThePage(unittest.TestCase):
    """The census: every box that holds a scope is filled through the helper."""

    @classmethod
    def setUpClass(cls):
        cls.files = {p.name: p.read_text(encoding='utf-8') for p in sorted(JS.glob('app*.js'))}

    def test_every_filled_box_asks_the_helper(self):
        # a box is set from a stored scope: `...values.join(` on the same line as a scope word, outside the helper itself
        helper = js_function(self.files['app.js'], '_scopeValuesText')
        bad = []
        for name, text in self.files.items():
            text = text.replace(helper, '')
            for n, line in enumerate(text.splitlines(), 1):
                if re.search(r'scope|sf\.values|_bsc\.values|role\.scope', line) and re.search(r'\.values\b[^;]{0,40}\.join\(', line) and '_scopeValuesText' not in line:
                    # the scope badge of the backup monitors list maps the ids itself
                    if "_siteNameById[v]" in line:
                        continue
                    bad.append(f'{name}:{n}: {line.strip()[:120]}')
        self.assertEqual(bad, [], 'a stored scope is written into a box or a text without `_scopeValuesText`')

    def test_the_helper_is_called_by_the_nine_boxes_and_the_three_texts(self):
        n = sum(t.count('_scopeValuesText(') for t in self.files.values())
        self.assertGreaterEqual(n, 13, 'the helper (1) and the boxes and texts that ask it (12)')

    def test_the_names_load_once_after_sign_in(self):
        src = self.files['app.js']
        body = js_function(src, 'showApp')
        self.assertIn('_ensureSiteNames()', body)


if __name__ == '__main__':
    unittest.main()
