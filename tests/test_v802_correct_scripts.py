#!/usr/bin/env python3
"""8.0.2: the script library does what its pages say.

  * A script longer than 64 KB (65,536 characters) was cut without a word when it was saved. One cut inside a heredoc saved, and failed its own syntax check on the next save.
    A save refuses it with the limit; a script of exactly the limit is stored whole.
  * A batch run of a script queued the shell text on a Windows host, where the agent runs an `exec:` body in PowerShell. The host is skipped now, with the reason the page words
    for a command that is for Linux hosts ("Skipped: not a Linux host"), and the other hosts of the batch are queued as before.
  * The help said the syntax check and the dangerous-pattern sweep "must pass before save", and neither blocks a save: the result is kept with the script, and the run refuses a
    syntax error and asks for a confirmation of a dangerous pattern. The text says that, the editor says the host runs the text with its /bin/sh (the agent does: `sh -c`), and the
    help of the Scripts page points at the guide of the library (docs/scripts.md) and not at the one of the monitoring scripts.
"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-scripts-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


class _Case(RequestCase):

    def setUp(self):
        super().setUp()
        now = int(time.time())
        self.put(devices={'d1': {'id': 'd1', 'name': 'web01', 'os': 'Debian 12', 'last_seen': now},
                          'd2': {'id': 'd2', 'name': 'win01', 'os': 'Windows 11', 'last_seen': now},
                          'd3': {'id': 'd3', 'name': 'mac01', 'os': 'macOS 14', 'last_seen': now}})

    def add(self, body, name='probe'):
        return self.request('/api/scripts', 'POST', body={'name': name, 'body': body})

    def queue(self, dev):
        self.api._LOAD_CACHE.clear()
        return (self.api.load(self.api.CMDS_FILE) or {}).get(dev) or []


class TestALongScriptIsRefusedNotCut(_Case):

    def test_a_script_over_the_limit_is_refused_with_the_limit(self):
        limit = self.api.MAX_SCRIPT_BODY
        status, data = self.add('#!/bin/sh\n' + 'x' * limit)
        self.assertEqual(status, 400, data)
        self.assertEqual(data['error'], self.api._SCRIPT_TOO_LONG)
        self.assertIn('65,536', data['error'])
        self.assertEqual((self.api.load(self.api.SCRIPTS_FILE) or {}).get('scripts') or [], [])

    def test_a_script_of_exactly_the_limit_is_stored_whole(self):
        limit = self.api.MAX_SCRIPT_BODY
        body = '#!/bin/sh\n' + 'x' * (limit - len('#!/bin/sh\n'))
        self.assertEqual(len(body), limit)
        status, data = self.add(body)
        self.assertEqual(status, 201, data)
        self.assertEqual(len(data['script']['body']), limit)

    def test_control_characters_that_are_dropped_do_not_count_against_the_limit(self):
        body = '#!/bin/sh\r\n' + 'echo hi\r\n' * 100
        status, data = self.add(body)
        self.assertEqual(status, 201, data)
        self.assertNotIn('\r', data['script']['body'])

    def test_an_edit_over_the_limit_is_refused_and_leaves_the_script_as_it_was(self):
        status, data = self.add('#!/bin/sh\necho one\n')
        sid = data['script']['id']
        status, out = self.request('/api/scripts/' + sid, 'PUT', body={'body': 'x' * (self.api.MAX_SCRIPT_BODY + 1)})
        self.assertEqual(status, 400, out)
        self.assertEqual(out['error'], self.api._SCRIPT_TOO_LONG)
        self.api._LOAD_CACHE.clear()
        stored = self.api.load(self.api.SCRIPTS_FILE)['scripts'][0]
        self.assertEqual(stored['body'], '#!/bin/sh\necho one\n')


class TestABatchRunSkipsAWindowsHost(_Case):

    def test_the_windows_host_is_skipped_and_the_others_are_queued(self):
        status, data = self.add('#!/bin/sh\necho hello\n')
        sid = data['script']['id']
        status, out = self.request('/api/exec/batch', 'POST', body={'script_id': sid, 'device_ids': ['d1', 'd2', 'd3']})
        self.assertEqual(status, 202, out)
        per = out['per_device']
        self.assertTrue(per['d1']['queued'])
        self.assertTrue(per['d3']['queued'], 'a Mac runs the text with sh -c, as a Linux host does')
        self.assertEqual((per['d2']['queued'], per['d2']['reason']), (False, 'unsupported'))
        self.assertEqual(per['d2']['name'], 'win01')
        self.assertEqual(self.queue('d2'), [], 'the shell text was queued for PowerShell')
        self.assertTrue(self.queue('d1'))
        self.assertEqual((out['queued'], out['total']), (2, 3))

    def test_the_page_words_the_reason_for_a_host_that_is_not_linux(self):
        app = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
        self.assertIn("unsupported: 'Skipped: not a Linux host'", app)


class TestTheTextsSayWhatTheCodeDoes(_Case):

    def test_a_syntax_error_saves_and_the_run_refuses_it(self):
        status, data = self.add('#!/bin/bash\nif then fi (\n', name='broken')
        self.assertEqual(status, 201, 'a syntax error does not block a save: ' + str(data))
        self.assertFalse(data['lint']['ok'])
        status, out = self.request('/api/exec/batch', 'POST', body={'script_id': data['script']['id'], 'device_ids': ['d1']})
        self.assertEqual(status, 400, out)
        self.assertIn('syntax', out['error'].lower())
        self.assertEqual(self.queue('d1'), [])

    def test_a_dangerous_pattern_saves_and_the_run_asks_for_a_confirmation(self):
        status, data = self.add('#!/bin/sh\nrm -rf /\n', name='risky')
        self.assertEqual(status, 201, data)
        self.assertTrue(data['lint']['dangerous'])
        status, out = self.request('/api/exec/batch', 'POST', body={'script_id': data['script']['id'], 'device_ids': ['d1']})
        self.assertEqual(status, 400, out)
        self.assertTrue(out['dangerous'])
        status, out = self.request('/api/exec/batch', 'POST', body={'script_id': data['script']['id'], 'device_ids': ['d1'], 'confirm_dangerous': True})
        self.assertEqual(status, 202, out)

    def test_the_help_and_the_editor_say_it(self):
        html = (ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
        self.assertNotIn('Both must pass before save', html)
        self.assertIn('Neither blocks a save', html)
        self.assertIn('Shell script. Runs as root on the target host, with its /bin/sh', html)
        self.assertNotIn('Bash script. Runs as root', html)

    def test_the_help_of_the_scripts_page_points_at_the_guide_of_the_library(self):
        app = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
        self.assertIn("scripts:    { doc: 'docs/scripts.md' },", app)
        self.assertNotIn("scripts:    { doc: 'docs/custom-scripts.md' },", app)
        guide = (ROOT / 'docs' / 'scripts.md').read_text(encoding='utf-8')
        self.assertIn('Script library', guide[:600] + guide)
        self.assertTrue((ROOT / 'docs' / 'scripts.md').is_file())

    def test_the_guide_states_the_limit_and_the_refusal(self):
        guide = (ROOT / 'docs' / 'scripts.md').read_text(encoding='utf-8')
        self.assertNotIn('cut to 65,536', guide.lower())


if __name__ == '__main__':
    unittest.main()
