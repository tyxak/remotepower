#!/usr/bin/env python3
"""8.0.2: the drift page and the drawer say what the server does, and saving a host's settings does not stop drift monitoring.

  * the drawer form posted the list of watched files on every save. A host that follows the default list or a profile has no list of its own and the box is empty, and an empty list that
    was sent back is a list of its own that watches nothing: changing the group of a host turned drift monitoring off for it, with no alert. The form sends the list only when it was
    changed, an emptied box sends null (the host follows its profile or the default again), and the server takes null as that;
  * ignoring a drifted file takes it out of the drift counts, the host checks, Needs attention, the fleet query and the smart groups, and wrote no audit entry;
  * a dormant file (absent on purpose) counted as Missing in the overview and the detail page tested missing before dormant, so the Dormant status never showed;
  * the default list is Linux paths and went to every host: a Windows host showed Missing 13 from its first report;
  * the drift card named 8 of the 13 default files and a history of 20 changes that the page cut to 10; the enforcement hint said a host's own setting wins, but the heartbeat joins them.

The client part runs the real `_drawerSaveSettings` in node with the page stubbed, and records what it posts.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-drift-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402
from srcpin import js_function  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
HTML = ROOT / 'server' / 'html'
APP = (HTML / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
DRIFT_JS = (HTML / 'static' / 'js' / 'app-drift.js').read_text(encoding='utf-8')
INDEX = (HTML / 'index.html').read_text(encoding='utf-8')
NODE = shutil.which('node')


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


def _hosts():
    return {
        'd1': {'id': 'd1', 'name': 'web01', 'os': 'Debian 12', 'last_seen': 1},                                           # follows the default
        'd2': {'id': 'd2', 'name': 'db01', 'os': 'Debian 12', 'last_seen': 1, 'watched_files': ['/etc/hosts']},          # a list of its own
        'w1': {'id': 'w1', 'name': 'win01', 'os': 'Windows 11 Pro', 'last_seen': 1},
    }


@unittest.skipUnless(NODE, 'node is needed to run the page script')
class TestTheFormSendsTheListOnlyWhenItWasChanged(unittest.TestCase):
    """The real `_drawerSaveSettings` and `_parseWatchList`, with a page that is a few stubs."""

    HARNESS = r"""
const els = {};
const document = { getElementById: (id) => (id in els ? els[id] : null) };
let _drawerDeviceId = 'd1';
let _drawerSettingsLoaded = true;
let _drawerDeviceData = %(data)s;
const toast = () => {};
let posted = null;
async function api(method, path, body) { posted = {method, path, body}; throw new Error('stop'); }
%(parse)s
%(save)s
const form = %(form)s;
for (const k of Object.keys(form)) els[k] = {value: form[k], checked: false};
els['ds-monitored'] = {checked: true, value: ''};
_drawerSaveSettings().catch(() => {}).then(() => { console.log(JSON.stringify(posted)); });
"""

    def run_form(self, stored, box, **form):
        fields = dict({'ds-group': 'prod', 'ds-tags': '', 'ds-icon': '', 'ds-poll': '60', 'ds-services': '', 'ds-logrules': '', 'ds-drift': box, 'ds-allowlist': '', 'ds-name': 'web01',
                       'ds-alert-delay': '0'}, **form)
        code = self.HARNESS % {
            'data': json.dumps({'name': 'web01', 'watched_files': stored}),
            'parse': js_function(APP, '_parseWatchList'),
            'save': 'async ' + js_function(APP, '_drawerSaveSettings'),         # the extractor starts at `function`, and the body awaits
            'form': json.dumps(fields),
        }
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / 'run.js'
            f.write_text(code, encoding='utf-8')
            r = subprocess.run([NODE, str(f)], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        posted = json.loads(r.stdout.strip().splitlines()[-1])
        self.assertEqual((posted['method'], posted['path']), ('POST', '/devices/d1'))
        return posted['body']

    def test_a_host_that_follows_the_default_keeps_following_it(self):
        body = self.run_form([], '')
        self.assertNotIn('watched_files', body, 'an empty list that is sent back is a list of its own that watches nothing')
        self.assertEqual(body['group'], 'prod', 'the setting that was changed is still sent')

    def test_a_list_that_was_not_touched_is_not_sent(self):
        body = self.run_form(['/etc/hosts', '/etc/ssh/sshd_config'], '/etc/hosts\n/etc/ssh/sshd_config')
        self.assertNotIn('watched_files', body)

    def test_a_list_that_was_changed_is_sent(self):
        body = self.run_form(['/etc/hosts'], '/etc/hosts\n/etc/fstab')
        self.assertEqual(body['watched_files'], ['/etc/hosts', '/etc/fstab'])
        body = self.run_form([], '/etc/fstab')
        self.assertEqual(body['watched_files'], ['/etc/fstab'], 'a first list for a host that followed the default')

    def test_an_emptied_box_sends_null_so_the_host_follows_its_profile_again(self):
        body = self.run_form(['/etc/hosts'], '')
        self.assertIn('watched_files', body)
        self.assertIsNone(body['watched_files'])


class TestTheServerTakesNullAsFollowTheDefault(RequestCase):

    def setUp(self):
        super().setUp()
        self.put(devices=_hosts())

    def resolved(self, dev_id):
        self.api._LOAD_CACHE.clear()
        dev = self.api.load(self.api.DEVICES_FILE)[dev_id]
        files, source, _profile = self.api._drift_resolve(dev_id, dev, {})
        return files, source

    def test_saving_another_setting_leaves_a_followed_default_alone(self):
        status, body = self.request('/api/devices/d1', 'POST', body={'group': 'prod'})
        self.assertEqual(status, 200, body)
        files, source = self.resolved('d1')
        self.assertEqual(source, 'default')
        self.assertEqual(len(files), len(self.api.DEFAULT_WATCHED_FILES))

    def test_null_takes_the_list_of_the_host_away(self):
        self.assertEqual(self.resolved('d2'), (['/etc/hosts'], 'device-override'))
        status, body = self.request('/api/devices/d2', 'POST', body={'watched_files': None})
        self.assertEqual(status, 200, body)
        self.assertEqual(body['updated'], ['watched_files'])
        self.api._LOAD_CACHE.clear()
        self.assertNotIn('watched_files', self.api.load(self.api.DEVICES_FILE)['d2'])
        files, source = self.resolved('d2')
        self.assertEqual(source, 'default')
        self.assertEqual(len(files), len(self.api.DEFAULT_WATCHED_FILES))

    def test_an_empty_list_is_still_a_list_of_its_own(self):
        """The contract of the API is unchanged: [] watches nothing. It is the form that no longer sends one by accident."""
        status, body = self.request('/api/devices/d1', 'POST', body={'watched_files': []})
        self.assertEqual(status, 200, body)
        self.assertEqual(self.resolved('d1'), ([], 'device-override'))

    def test_a_list_is_checked_as_before(self):
        status, body = self.request('/api/devices/d1', 'POST', body={'watched_files': 'not a list'})
        self.assertEqual(status, 400, body)
        status, body = self.request('/api/devices/d1', 'POST', body={'watched_files': ['/etc/hosts', 'relative/path']})
        self.assertEqual(status, 200, body)
        self.assertEqual(self.resolved('d1')[0], ['/etc/hosts'])


class TestIgnoringAFileIsAudited(RequestCase):

    def setUp(self):
        super().setUp()
        self.put(devices=_hosts())
        self.api.save(self.api.DRIFT_STATE_FILE, {'d1': {'files': {'/etc/sudoers': {'exists': True, 'baseline_hash': 'a', 'current_hash': 'b'}}}})
        self.audits = []
        self.api.audit_log = lambda actor, action, detail='', **k: self.audits.append((actor, action, detail))

    def test_ignoring_and_showing_again_write_an_entry_each(self):
        status, body = self.request('/api/devices/d1/drift/ignore', 'POST', body={'path': '/etc/sudoers', 'ignored': True, 'reason': 'managed by the config tool'})
        self.assertEqual(status, 200, body)
        status, body = self.request('/api/devices/d1/drift/ignore', 'POST', body={'path': '/etc/sudoers', 'ignored': False})
        self.assertEqual(status, 200, body)
        self.assertEqual(self.audits, [
            ('admin', 'drift_ignore', 'device=d1 path=/etc/sudoers reason=managed by the config tool'),
            ('admin', 'drift_unignore', 'device=d1 path=/etc/sudoers'),
        ])

    def test_the_entry_is_one_line(self):
        self.request('/api/devices/d1/drift/ignore', 'POST', body={'path': '/etc/sudoers', 'ignored': True, 'reason': 'one\nforged: line\r\nand another'})
        detail = self.audits[0][2]
        self.assertNotIn('\n', detail)
        self.assertNotIn('\r', detail)

    def test_a_file_that_is_not_watched_writes_no_entry(self):
        status, body = self.request('/api/devices/d1/drift/ignore', 'POST', body={'path': '/etc/not-watched', 'ignored': True})
        self.assertEqual(status, 404, body)
        self.assertEqual(self.audits, [])


class TestDormantAndDefaults(RequestCase):

    def setUp(self):
        super().setUp()
        self.put(devices=_hosts())

    def test_a_dormant_file_is_counted_as_dormant_and_not_as_missing(self):
        self.api.save(self.api.DRIFT_STATE_FILE, {'d1': {'files': {
            '/etc/a': {'exists': False, 'dormant': True, 'baseline_hash': 'x'},
            '/etc/b': {'exists': False, 'baseline_hash': 'x'},
            '/etc/c': {'exists': False, 'ignored': True, 'baseline_hash': 'x'},
            '/etc/d': {'exists': True, 'baseline_hash': 'x', 'current_hash': 'x'},
        }}})
        status, body = self.request('/api/drift')
        self.assertEqual(status, 200, body)
        row = body['devices'][0]
        self.assertEqual((row['total'], row['missing'], row['dormant'], row['ignored'], row['drifted']), (4, 1, 1, 1, 0))

    def test_the_detail_page_tests_dormant_before_missing(self):
        start = DRIFT_JS.index('let statusHtml;')
        block = DRIFT_JS[start:DRIFT_JS.index('const acceptBtn', start)]
        self.assertLess(block.index('dormant'), block.index('Missing'), 'a dormant file is a missing one: the page that tests missing first never shows Dormant')

    def test_a_windows_host_gets_no_list_of_etc_paths(self):
        self.assertEqual(self.api._drift_resolve('w1', _hosts()['w1'], {}), ([], 'default', None))
        files, source, _ = self.api._drift_resolve('d1', _hosts()['d1'], {})
        self.assertEqual((len(files), source), (len(self.api.DEFAULT_WATCHED_FILES), 'default'))

    def test_a_windows_host_keeps_a_list_of_its_own(self):
        dev = dict(_hosts()['w1'], watched_files=['/c/test'])
        self.assertEqual(self.api._drift_resolve('w1', dev, {})[:2], (['/c/test'], 'device-override'))


class TestTheTextSaysWhatTheCodeDoes(unittest.TestCase):

    def test_the_card_names_every_default_file(self):
        import api
        start = INDEX.index('<strong>Default watched list:</strong>')
        paragraph = INDEX[start:INDEX.index('</p>', start)]
        named = re.findall(r'<code>(/etc/[^<]+)</code>', paragraph)
        listed = [p for p in named if not p.startswith('cfg')]
        self.assertEqual(sorted(listed), sorted(api.DEFAULT_WATCHED_FILES))

    def test_the_detail_shows_as_many_changes_as_the_server_keeps(self):
        import api
        self.assertIn('.reverse().slice(0, %d)' % api.DRIFT_HISTORY_CAP, DRIFT_JS)
        self.assertIn('history of the last %d changes' % api.DRIFT_HISTORY_CAP, INDEX)

    def test_the_policy_hint_does_not_say_the_host_wins(self):
        start = INDEX.index('id="drift-policy-card"')
        hint = INDEX[start:INDEX.index('</p>', start)]
        self.assertNotIn('still wins', hint)
        self.assertIn('cannot switch the policy off', hint)

    def test_the_heartbeat_joins_the_host_setting_and_the_policy(self):
        """What the hint now says. If the combination ever becomes 'the host wins', the hint has to change with it."""
        src = (ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8')
        self.assertIn("_apply_on = bool(_hc.get('apply_enabled')) or _pol_mode == 'apply'", src)
        self.assertIn("(_hc.get('enforce') or _pol_mode == 'enforce')", src)


if __name__ == '__main__':
    unittest.main()
