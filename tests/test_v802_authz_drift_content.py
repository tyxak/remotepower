#!/usr/bin/env python3
"""8.0.2: the text that a host's watched files were captured with goes to an administrator and to a role that may run commands, and to nobody else.

`GET /api/devices/<id>/drift/content?path=...` answers the stored captures of a file the host watches (the text of /etc/ssh/sshd_config, of an application's settings, of a file with a token in it).
Fetching that text takes the `command` permission (`POST .../drift/fetch_content` queues a `cat` on the host), but reading what was fetched asked for nothing more than a signed-in session, so a viewer,
an auditor, the finance account and the MCP key read the text of every file that anyone had fetched. A body is where addresses, variables and credentials end up, so it is read as the text of stored code is
(`_caller_may_read_code_text`, the rule of 7.5.0 and 8.0.2 for scripts, playbooks and commands): an administrator, and a role that holds the permission to run commands. The others get
`{path, captures: [], redacted: true}` and the page says why the box is empty; the hashes that tell that a file changed stay on the drift page.

What this holds, through the real route table with real sessions and keys (`tests/real_stack.py`):

* an administrator, a custom role with `command`, and a tenant's administrator for its own host read the text (the instrument works, and the rule is not over-tight);
* a viewer, a role with no action, a tenant's viewer, an API key of the viewer role and one of the mcp role read none of it, and the marker line is in no byte of what they get;
* the denylist (`/etc/shadow`) and the path check still come first, and a tenant's administrator still reads nothing about another tenant's host (404);
* the drift page: run under node on a small DOM, the redacted answer shows the sentence and hides the fetch button, and an answer with a capture shows the capture (the other branch still works).
"""
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402
from i18n_engine import LANGS, dict_rows, unchanged_by_engine  # noqa: E402
from srcpin import js_function  # noqa: E402

_ROOT = pathlib.Path(__file__).resolve().parent.parent
_DRIFT_JS = (_ROOT / 'server' / 'html' / 'static' / 'js' / 'app-drift.js').read_text(encoding='utf-8')
MARKER = 'DB_PASSWORD=marker-that-must-not-reach-a-viewer'
PATH = '/etc/app/settings.conf'
TITLE = 'The text of this file is hidden for your role'
SENTENCE = 'The text of a watched file is shown only to administrators and to roles that may run commands.'

_DRIVER = r'''
caps = [{'ts': now - 600, 'rc': 0, 'content': 'listen 8080\n'}, {'ts': now - 60, 'rc': 0, 'content': 'listen 8080\nMARKER_LINE\n'}]
put('DRIFT_CONTENTS_FILE', {'web1': {'PATH': caps}, 'acme1': {'PATH': caps}})
add_key('VKEY', 'svc-viewer', role='viewer')
add_key('MKEY', 'svc-mcp', role='mcp')
add_key('AKEY', 'svc-admin', role='admin')
who = {'admin': SESS['admin'], 'olga_command_role': SESS['olga'], 'vera_viewer': SESS['vera'], 'rita_no_actions': SESS['rita'], 'alice_tenant_admin': SESS['alice'],
       'vic_tenant_viewer': SESS['vic'], 'viewer_key': 'VKEY', 'mcp_key': 'MKEY', 'admin_key': 'AKEY'}
res = {}
for name, tok in who.items():
    host = 'acme1' if name.startswith(('alice', 'vic')) else 'web1'
    st, b = call('GET', '/api/devices/%s/drift/content?path=PATH' % host, tok)
    res[name] = {'status': st, 'body': b, 'text': json.dumps(b)}
st, b = call('GET', '/api/devices/web1/drift/content?path=PATH', SESS['alice'])
res['alice_other_tenants_host'] = {'status': st, 'text': json.dumps(b)}
for who_name in ('admin', 'vera'):
    st, b = call('GET', '/api/devices/web1/drift/content?path=/etc/shadow', SESS[who_name])
    res['shadow_' + who_name] = {'status': st, 'body': b}
    st, b = call('GET', '/api/devices/web1/drift/content?path=relative', SESS[who_name])
    res['relative_' + who_name] = {'status': st}
    st, b = call('GET', '/api/devices/nosuchhost/drift/content?path=PATH', SESS[who_name])
    res['unknown_host_' + who_name] = {'status': st}
out['res'] = res
'''.replace('PATH', PATH).replace('MARKER_LINE', MARKER)


class TestTheStoredTextGoesToThoseWhoMayFetchIt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = real_stack.run('import json\n' + _DRIVER)['res']

    def _text_of(self, who):
        body = self.res[who]['body']
        self.assertEqual(self.res[who]['status'], 200, who)
        return body

    def test_an_administrator_reads_both_captures(self):
        body = self._text_of('admin')
        self.assertEqual(body['path'], PATH)
        self.assertEqual(len(body['captures']), 2)
        self.assertIn(MARKER, body['captures'][1]['content'])
        self.assertTrue(body['captures'][1]['sha256'].startswith('sha256:'))
        self.assertNotIn('redacted', body)

    def test_a_role_that_may_run_commands_reads_them_too(self):
        """The permission that fetches the text reads it: the rule is not tighter than the one that put the text there."""
        body = self._text_of('olga_command_role')
        self.assertEqual(len(body['captures']), 2)
        self.assertIn(MARKER, self.res['olga_command_role']['text'])

    def test_a_tenants_administrator_reads_its_own_hosts_text(self):
        body = self._text_of('alice_tenant_admin')
        self.assertEqual(len(body['captures']), 2)

    def test_an_api_key_of_the_admin_role_reads_it(self):
        body = self._text_of('admin_key')
        self.assertEqual(len(body['captures']), 2)

    def test_the_viewer_the_role_with_no_action_the_tenants_viewer_and_the_two_keys_read_none_of_it(self):
        for who in ('vera_viewer', 'rita_no_actions', 'vic_tenant_viewer', 'viewer_key', 'mcp_key'):
            body = self._text_of(who)
            self.assertEqual(body, {'path': PATH, 'captures': [], 'redacted': True}, who)
            self.assertNotIn(MARKER, self.res[who]['text'], who)
            self.assertNotIn('listen 8080', self.res[who]['text'], who)
            self.assertNotIn('sha256', self.res[who]['text'], who)

    def test_a_tenants_administrator_reads_nothing_about_another_tenants_host(self):
        self.assertEqual(self.res['alice_other_tenants_host']['status'], 404)
        self.assertNotIn(MARKER, self.res['alice_other_tenants_host']['text'])

    def test_the_denylist_and_the_path_check_come_before_the_rule(self):
        for who in ('admin', 'vera'):
            self.assertEqual(self.res['shadow_' + who]['status'], 403, who)
            self.assertTrue((self.res['shadow_' + who]['body'] or {}).get('denied'), who)
            self.assertEqual(self.res['relative_' + who]['status'], 400, who)
            self.assertEqual(self.res['unknown_host_' + who]['status'], 404, who)


class TestThePageSaysWhyTheTextIsHidden(unittest.TestCase):
    def test_the_two_sentences_are_in_the_dictionary_in_six_languages(self):
        rows = dict_rows()
        for text in (TITLE, SENTENCE):
            self.assertEqual(rows.get(text), set(LANGS), text)

    def test_the_real_engine_translates_both_in_every_language(self):
        unchanged = unchanged_by_engine([TITLE, SENTENCE])
        if unchanged is None:
            self.skipTest('node is not installed')
        self.assertEqual({lang: v for lang, v in unchanged.items() if v}, {}, 'a language in which a sentence comes back in English')

    def test_the_page_carries_both_sentences_where_the_dictionary_keys_are(self):
        fn = js_function(_DRIFT_JS, '_refreshDriftDiff')
        self.assertIn(TITLE, fn)
        self.assertIn(SENTENCE, fn)


_NODE = r'''
const fs = require('fs');
const src = JSON.parse(fs.readFileSync(0, 'utf8'));
function el() { return { innerHTML: '', textContent: '', style: {}, disabled: false }; }
const dom = { 'drift-diff-body': el(), 'drift-diff-fetch-btn': el() };
const document = { getElementById: (id) => dom[id] || null };
let answer = null;
const api = async () => answer;
const _icon = () => '<svg></svg>';
const escHtml = (s) => String(s);
const _fmtAbsTs = (t) => 'T' + t;
const factory = new Function('document', 'api', '_icon', 'escHtml', '_fmtAbsTs',
  'let _driftDiffCurrent = {devId: "web1", path: "/etc/app/settings.conf"};\n' + src.fn + '\nreturn _refreshDriftDiff;');
const run = factory(document, api, _icon, escHtml, _fmtAbsTs);
(async () => {
  const out = {};
  const snap = () => ({ html: dom['drift-diff-body'].innerHTML, fetchDisplay: dom['drift-diff-fetch-btn'].style.display || '' });
  answer = { path: '/etc/app/settings.conf', captures: [], redacted: true };
  await run(); out.redacted = snap();
  dom['drift-diff-fetch-btn'].style.display = '';
  answer = { path: '/etc/app/settings.conf', captures: [{ ts: 7, rc: 0, content: 'a\nb', sha256: 'sha256:' + 'ab'.repeat(32) }] };
  await run(); out.one = snap();
  dom['drift-diff-fetch-btn'].style.display = '';
  answer = { path: '/etc/app/settings.conf', captures: [] };
  await run(); out.none = snap();
  console.log(JSON.stringify(out));
})();
'''


class TestThePageRunsUnderNode(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = shutil.which('node')
        if not cls.node:
            raise unittest.SkipTest('node is not installed')
        fn = js_function(_DRIFT_JS, '_refreshDriftDiff')
        assert 'async function _refreshDriftDiff(' in _DRIFT_JS      # srcpin returns the text from the word `function`
        work = pathlib.Path(tempfile.mkdtemp(prefix='rp-drift-note-'))
        try:
            (work / 'run.js').write_text(_NODE, encoding='utf-8')
            r = subprocess.run([cls.node, str(work / 'run.js')], input=json.dumps({'fn': 'async ' + fn}), capture_output=True, text=True, timeout=60)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        if r.returncode != 0:
            raise AssertionError(r.stderr[-1500:])
        cls.out = json.loads(r.stdout)

    def test_a_redacted_answer_shows_the_sentence_and_hides_the_fetch_button(self):
        o = self.out['redacted']
        self.assertIn(TITLE, o['html'])
        self.assertIn(SENTENCE, o['html'])
        self.assertEqual(o['fetchDisplay'], 'none')
        self.assertNotIn('No content captured yet', o['html'], 'the redacted answer is not read as an empty one')

    def test_an_answer_with_a_capture_still_shows_it_and_keeps_the_button(self):
        o = self.out['one']
        self.assertIn('One capture so far', o['html'])
        self.assertIn('a', o['html'])
        self.assertNotIn(TITLE, o['html'])
        self.assertEqual(o['fetchDisplay'], '')

    def test_an_answer_with_no_capture_for_a_role_that_may_read_still_offers_the_fetch(self):
        o = self.out['none']
        self.assertIn('No content captured yet', o['html'])
        self.assertNotIn(TITLE, o['html'])
        self.assertEqual(o['fetchDisplay'], '')


if __name__ == '__main__':
    unittest.main()
