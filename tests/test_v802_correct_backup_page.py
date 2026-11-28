#!/usr/bin/env python3
"""8.0.2: the Backup card and the Backups page say what the backup did.

  * a hollow PostgreSQL archive told the reader to look under Internal health for the export error, but the export swallowed its error (a line in the log) and the backup run finished
    without one, so there was nothing there. The error is kept in the backup state (`export_errors`) and the card prints it;
  * the files the server could not read while it wrote an archive were kept in the state (`skipped_unreadable`), with a comment that says the page shows them, and no page did;
  * three texts: the Backup card said the scheduled job runs "via the heartbeat hook" (it runs from the maintenance cycle), the host drawer sent the reader to Settings → Advanced →
    Backup monitors (the card is Settings → Alerting → Backup file monitoring), and the Proxmox Backup Server card coloured a status from a map keyed warn and crit while the
    connector answers warning and critical, so a warning datastore showed in the muted colour.
The two functions of the card run in node with the page stubbed.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-backuppage-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402
from srcpin import js_function  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JS = ROOT / 'server' / 'html' / 'static' / 'js'
SELF = (JS / 'app-self.js').read_text(encoding='utf-8')
BACKUPS = (JS / 'app-backups.js').read_text(encoding='utf-8')
APP = (JS / 'app.js').read_text(encoding='utf-8')
NODE = shutil.which('node')


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


class _FakeStore:
    """What the SQL backend modules look like to the export: a list of stores, each one readable or not."""

    def __init__(self, names, broken=(), list_fails=False):
        self.names, self.broken, self.list_fails = names, set(broken), list_fails

    def iter_files(self, _d):
        if self.list_fails:
            raise RuntimeError('storage backend detection failed')
        return list(self.names)

    def load(self, p):
        if Path(p).name in self.broken:
            raise ValueError('row is not json')
        return {'k': 1}

    def mtime(self, _p):
        return 1


class TestTheExportKeepsItsErrors(RequestCase):

    def export(self, store):
        self.api._dbmod = lambda: store
        errors = []
        import io
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w:gz') as tar:
            n = self.api._tar_add_logical_stores(tar, 'remotepower/', errors)
        return n, errors

    def test_a_list_of_stores_that_cannot_be_read_is_an_error_and_no_store(self):
        n, errors = self.export(_FakeStore(['a.json'], list_fails=True))
        self.assertEqual(n, 0)
        self.assertEqual(len(errors), 1)
        self.assertIn('storage backend detection failed', errors[0])

    def test_a_store_that_cannot_be_read_is_named_and_the_others_are_kept(self):
        n, errors = self.export(_FakeStore(['a.json', 'b.json', 'c.json'], broken=['b.json']))
        self.assertEqual(n, 2)
        self.assertEqual(len(errors), 1)
        self.assertTrue(errors[0].startswith('b.json: ValueError'), errors)

    def test_a_clean_export_has_no_errors_and_the_argument_is_optional(self):
        n, errors = self.export(_FakeStore(['a.json']))
        self.assertEqual((n, errors), (1, []))
        import io
        with tarfile.open(fileobj=io.BytesIO(), mode='w:gz') as tar:
            self.assertEqual(self.api._tar_add_logical_stores(tar, ''), 1)        # the callers that pass no list still work

    def test_the_backup_run_records_what_the_export_said(self):
        self.put(devices={}, backup={'enabled': True})
        real_export, real_dbmod, fake = self.api._tar_add_logical_stores, self.api._dbmod, _FakeStore(['a.json'], list_fails=True)

        def export(tar, arc_prefix='', errors=None):
            self.api._dbmod = lambda: fake          # the fake store is what the export sees; saving the state still uses the real one
            try:
                return real_export(tar, arc_prefix, errors)
            finally:
                self.api._dbmod = real_dbmod
        self.api._tar_add_logical_stores = export
        r = self.api._run_data_backup(triggered_by='manual')
        self.assertTrue(r.get('ok'), r)
        self.assertEqual(r['stores'], 0)
        self.api._LOAD_CACHE.clear()
        state = self.api.load(self.api.DATA_DIR / 'self_backup_state.json')
        self.assertEqual(state['stores'], 0)
        self.assertEqual(len(state['export_errors']), 1)
        self.assertIn('storage backend detection failed', state['export_errors'][0])


@unittest.skipUnless(NODE, 'node is needed to run the page script')
class TestTheCardSaysIt(unittest.TestCase):

    def run_fn(self, fn, arg):
        code = r"""
const escHtml = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const plural = (n, a, b) => n + ' ' + (n === 1 ? a : b);
const _selfDbBackend = (s) => (s && s.db_backend) || 'json';
%s
console.log(JSON.stringify(%s(%s)));
""" % (js_function(SELF, fn), fn, json.dumps(arg))
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / 'run.js'
            f.write_text(code, encoding='utf-8')
            r = subprocess.run([NODE, str(f)], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout.strip().splitlines()[-1])

    def test_the_hollow_warning_prints_the_error_of_the_export(self):
        out = self.run_fn('_selfHollowArchiveWarning', {'db_backend': 'postgres', 'backup': {'stores': 0, 'export_errors': ['storage backend detection failed', 'b.json: ValueError: x']}})
        self.assertIn('The export said: storage backend detection failed; b.json: ValueError: x.', out)
        self.assertNotIn('maintenance sweeps', out, 'the sweeps show nothing for it')

    def test_the_hollow_warning_without_an_error_sends_the_reader_to_the_log(self):
        out = self.run_fn('_selfHollowArchiveWarning', {'db_backend': 'postgres', 'backup': {'stores': 0}})
        self.assertIn('The export recorded no error, so look in the server log.', out)

    def test_the_warning_is_for_a_hollow_postgres_archive_only(self):
        self.assertEqual(self.run_fn('_selfHollowArchiveWarning', {'db_backend': 'postgres', 'backup': {'stores': 12}}), '')
        self.assertEqual(self.run_fn('_selfHollowArchiveWarning', {'db_backend': 'json', 'backup': {'stores': 0}}), '')

    def test_the_error_of_the_export_is_escaped(self):
        out = self.run_fn('_selfHollowArchiveWarning', {'db_backend': 'postgres', 'backup': {'stores': 0, 'export_errors': ['<img src=x onerror=1>']}})
        self.assertNotIn('<img', out)
        self.assertIn('&lt;img', out)

    def test_the_skipped_files_are_shown(self):
        row = self.run_fn('_selfSkippedFilesRow', {'skipped_unreadable': ['secrets_scan_last.json']})
        self.assertIn('Skipped files', row)
        self.assertIn('1 file', row)
        self.assertIn('secrets_scan_last.json', row)
        many = self.run_fn('_selfSkippedFilesRow', {'skipped_unreadable': ['a', 'b', 'c', 'd', 'e']})
        self.assertIn('5 files', many)
        self.assertIn('…', many)
        self.assertNotIn('<code class="fs-11">e</code>', many, 'the first three are named')

    def test_nothing_is_shown_when_nothing_was_skipped(self):
        self.assertEqual(self.run_fn('_selfSkippedFilesRow', {'skipped_unreadable': []}), '')
        self.assertEqual(self.run_fn('_selfSkippedFilesRow', {}), '')

    def test_a_file_name_is_escaped(self):
        row = self.run_fn('_selfSkippedFilesRow', {'skipped_unreadable': ['<b>x</b>']})
        self.assertNotIn('<b>x</b>', row)


class TestTheTexts(unittest.TestCase):

    def test_the_empty_state_does_not_name_the_heartbeat_hook(self):
        self.assertNotIn('via the heartbeat hook', SELF)
        self.assertIn("once a day from the server\\'s maintenance cycle", SELF)

    def test_the_drawer_names_the_card_that_exists(self):
        self.assertNotIn('Settings → Advanced → Backup monitors', APP)
        self.assertIn('Settings → Alerting → Backup file monitoring', APP)
        html = (ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
        self.assertIn('<div class="section-title">Backup file monitoring</div>', html)

    def test_the_pbs_card_colours_the_statuses_the_connector_answers(self):
        import integrations
        m = re.search(r"const stCls = \{([^}]*)\}", BACKUPS)
        self.assertTrue(m)
        keys = set(re.findall(r"(\w+):\s*'c-", m.group(1)))
        for status in (integrations.OK, integrations.WARN, integrations.CRIT):
            self.assertIn(status, keys, status + ' has no colour: it showed in the muted one')


if __name__ == '__main__':
    unittest.main()
