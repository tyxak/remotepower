#!/usr/bin/env python3
"""8.0.2: the script editor says why its text box is empty for a role that may not read the text.

Since 8.0.2 (the stored-code rule) `GET /api/scripts/<id>` answers a role that may not read the text with the record and `body: ''`, `redacted: true`. The editor put the empty body into the box and
said nothing, so a viewer who opened a script read an empty script. Now the editor shows one sentence under the box ("The text of this script is shown only to administrators and to roles that may
run scripts, so this box is empty for you."), in the six languages, and the box is read-only. A script whose text was answered shows no sentence, and the next editor that opens (a new script) is not
left read-only by the one before it.

Held here: the sentence in the page, in the dictionary with all six languages (the real engine translates it), the two functions that open the editor, and the behaviour of those functions run under node
on a small DOM, with a script that was redacted and one that was not.
"""
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from i18n_engine import LANGS, dict_rows, unchanged_by_engine  # noqa: E402
from srcpin import js_function  # noqa: E402

SENTENCE = 'The text of this script is shown only to administrators and to roles that may run scripts, so this box is empty for you.'
_HTML = (_ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
_APP = (_ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')


class TestTheSentenceIsInThePageAndInSixLanguages(unittest.TestCase):
    def test_the_page_has_the_sentence_hidden_under_the_box_inside_the_editor(self):
        start = _HTML.index('id="script-edit-modal"')
        end = _HTML.index('id="script-run-modal"', start)
        editor = _HTML[start:end]
        m = re.search(r'<p class="hint d-none" id="script-edit-redacted-note">(.*?)</p>', editor, re.S)
        self.assertIsNotNone(m, 'the sentence is a hidden paragraph of the editor')
        self.assertEqual(m.group(1), SENTENCE)
        self.assertLess(editor.index('id="script-edit-body"'), editor.index('id="script-edit-redacted-note"'), 'under the box')
        self.assertLess(editor.index('id="script-edit-redacted-note"'), editor.index('id="script-edit-lint"'), 'before the lint box')

    def test_the_dictionary_has_it_in_all_six_languages(self):
        self.assertEqual(dict_rows().get(SENTENCE), set(LANGS))

    def test_the_real_engine_translates_it_in_every_language(self):
        unchanged = unchanged_by_engine([SENTENCE])
        if unchanged is None:
            self.skipTest('node is not installed')
        self.assertEqual({lang: v for lang, v in unchanged.items() if v}, {}, 'a language in which the sentence comes back in English')


_NODE = r'''
const fs = require('fs');
const src = JSON.parse(fs.readFileSync(0, 'utf8'));
function el() { return { value: '', textContent: '', readOnly: false, style: {}, classList: { set: new Set(['d-none']), toggle(c, force) { if (force) this.set.add(c); else this.set.delete(c); }, contains(c) { return this.set.has(c); } } }; }
const dom = {};
for (const id of ['script-edit-id', 'script-edit-title', 'script-edit-name', 'script-edit-desc', 'script-edit-body', 'script-edit-lint', 'script-edit-redacted-note']) dom[id] = el();
const document = { getElementById: (id) => dom[id] || null };
let answer = null, opened = 0, drafts = 0, failed = 0;
const api = async () => answer;
const openModal = () => { opened++; };
const _maybeOfferScriptDraft = () => { drafts++; };
const _renderLintIntoBox = () => {};
const failToast = () => { failed++; };
const setTimeout = () => {};
const factory = new Function('document', 'api', 'openModal', '_maybeOfferScriptDraft', '_renderLintIntoBox', 'failToast', 'setTimeout',
  src.hide + '\n' + src.add + '\n' + src.edit + '\nreturn {openScriptAdd, openScriptEdit};');
const f = factory(document, api, openModal, _maybeOfferScriptDraft, _renderLintIntoBox, failToast, setTimeout);
(async () => {
  const out = {};
  const state = () => ({ hidden: dom['script-edit-redacted-note'].classList.contains('d-none'), readOnly: dom['script-edit-body'].readOnly, body: dom['script-edit-body'].value, drafts, opened, failed });
  answer = { id: 's1', name: 'rotate', description: 'd', body: '', redacted: true, size: 120 };
  await f.openScriptEdit('s1'); out.redacted = state();
  answer = { id: 's2', name: 'rotate2', description: 'd', body: 'echo hi\n' };
  await f.openScriptEdit('s2'); out.readable = state();
  answer = { id: 's1', name: 'rotate', description: 'd', body: '', redacted: true };
  await f.openScriptEdit('s1');
  f.openScriptAdd(); out.after_add = state();
  console.log(JSON.stringify(out));
})();
'''


class TestTheEditorRunsUnderNode(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = shutil.which('node')
        if not cls.node:
            raise unittest.SkipTest('node is not installed')

    def run_editor(self):
        payload = {name: js_function(_APP, name) for name in ('openScriptAdd', 'openScriptEdit', '_scriptEditTextHidden')}
        # srcpin returns the text from the word `function`: the `async` before it is part of the definition
        self.assertIn('async function openScriptEdit(', _APP)
        payload['openScriptEdit'] = 'async ' + payload['openScriptEdit']
        work = pathlib.Path(tempfile.mkdtemp(prefix='rp-script-note-'))
        try:
            (work / 'run.js').write_text(_NODE, encoding='utf-8')
            r = subprocess.run([self.node, str(work / 'run.js')], input=json.dumps({'hide': payload['_scriptEditTextHidden'], 'add': payload['openScriptAdd'], 'edit': payload['openScriptEdit']}),
                               capture_output=True, text=True, timeout=60)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        self.assertEqual(r.returncode, 0, r.stderr[-1500:])
        return json.loads(r.stdout)

    def test_a_script_whose_text_was_left_out_shows_the_sentence_and_a_read_only_box(self):
        out = self.run_editor()
        self.assertFalse(out['redacted']['hidden'], 'the sentence is visible')
        self.assertTrue(out['redacted']['readOnly'], 'the empty box is read-only')
        self.assertEqual(out['redacted']['body'], '')
        self.assertEqual(out['redacted']['drafts'], 0, 'no unsaved draft is offered beside a text the person cannot see')

    def test_a_script_whose_text_was_answered_shows_no_sentence_and_an_editable_box(self):
        out = self.run_editor()
        self.assertTrue(out['readable']['hidden'])
        self.assertFalse(out['readable']['readOnly'])
        self.assertEqual(out['readable']['body'], 'echo hi\n')
        self.assertEqual(out['readable']['drafts'], 1, 'control: the draft offer still happens for a readable script')

    def test_the_new_script_editor_after_a_hidden_one_is_not_left_read_only(self):
        out = self.run_editor()
        self.assertTrue(out['after_add']['hidden'])
        self.assertFalse(out['after_add']['readOnly'])

    def test_the_two_openers_call_the_helper(self):
        self.assertIn('_scriptEditTextHidden(!!data.redacted)', js_function(_APP, 'openScriptEdit'))
        self.assertIn('_scriptEditTextHidden(false)', js_function(_APP, 'openScriptAdd'))
        helper = js_function(_APP, '_scriptEditTextHidden')
        self.assertIn("classList.toggle('d-none', !hidden)", helper)
        self.assertIn('readOnly = !!hidden', helper)


if __name__ == '__main__':
    unittest.main()
