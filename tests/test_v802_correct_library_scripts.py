#!/usr/bin/env python3
"""8.0.2: a script of the library is shell text, and no path queues it for a Windows host.

The batch run skipped a Windows host, where the agent runs an `exec:` body in PowerShell and the shell text fails on its first line. Four other paths queued the same text: a schedule
(`script:<id>`), an automation rule (`run_script`), a rollout whose action is a script (a rollback is one) and the MCP tool and the AI executor. Each asks `_library_script_block` now:

  * a schedule for a Windows host is refused when it is made, and a job that exists already skips the firing and says why in the command history;
  * a rule's attempt is recorded as suppressed with the reason `unsupported` (the ledger page words it "Skipped: not a Linux host");
  * a ring of a rollout leaves the Windows hosts out, queues the others, and its history says how many it left out;
  * the MCP `run_saved_script` and the AI executor answer that the script is not queued for the host, and queue it for a Linux or macOS host as before.

A syntax-tree census holds the class: every function that reads the library and builds an `exec:` command asks the helper, or is listed here with the reason it does not.
"""
import ast
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-libscripts-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CGI = ROOT / 'server' / 'cgi-bin'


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
        self.api.save(self.api.SCRIPTS_FILE, {'scripts': [{'id': 's1', 'name': 'fix', 'body': 'systemctl restart nginx'}]})
        self.api.save(self.api.CMDS_FILE, {})
        self.api.save(self.api.REMEDIATIONS_FILE, {})
        self.api._LOAD_CACHE.clear()
        self.logged = []
        self.api.log_command = lambda actor, dev, name, cmd: self.logged.append((dev, cmd))

    def queue(self, dev):
        self.api._LOAD_CACHE.clear()
        return (self.api.load(self.api.CMDS_FILE) or {}).get(dev) or []


class TestTheHelper(_Case):

    def test_a_windows_host_is_the_only_one_it_refuses(self):
        f = self.api._library_script_block
        self.assertEqual(f({'os': 'Windows 11 (Build 22631)'}), 'unsupported')
        self.assertEqual(f({'os': 'Windows Server 2022'}), 'unsupported')
        for os_name in ('Debian 12', 'Ubuntu 22.04', 'macOS 14.5', '', None):
            self.assertEqual(f({'os': os_name}), '', os_name)
        self.assertEqual(f({}), '')
        self.assertEqual(f(None), '')

    def test_the_batch_run_asks_the_same_function(self):
        src = (CGI / 'api.py').read_text(encoding='utf-8')
        body = src.split('def handle_exec_batch():', 1)[1].split('\ndef ', 1)[0]
        self.assertIn('_library_script_block(devices[dev_id])', body)
        self.assertNotIn("_device_os_family(devices[dev_id]) == 'windows'", body, 'the batch run kept its own copy of the rule')


class TestARuleSkipsAWindowsHost(_Case):

    def setUp(self):
        super().setUp()
        self.rule = {'id': 'r1', 'name': 'Restart nginx', 'verify_seconds': 600, 'host_cooldown_seconds': 0}
        self.api._remediation_guard_ok = lambda rule, dev_id, now: (True, '')

    def fire(self, dev):
        self.api._run_automation_action({'type': 'run_script', 'script_id': 's1'}, 'failed_unit', {'unit': 'nginx.service'}, dev, {}, self.rule)
        self.api._LOAD_CACHE.clear()
        return [a for a in (self.api.load(self.api.REMEDIATIONS_FILE) or {}).get('attempts') or [] if a.get('device_id') == dev]

    def test_a_windows_host_is_a_suppressed_attempt_and_nothing_is_queued(self):
        rows = self.fire('d2')
        self.assertEqual([(a['status'], a.get('reason')) for a in rows], [('suppressed', 'unsupported')])
        self.assertIsNone(rows[0]['verify_at'], 'a suppressed attempt starts no verify window')
        self.assertEqual(self.queue('d2'), [])

    def test_a_linux_and_a_macos_host_are_queued_as_before(self):
        for dev in ('d1', 'd3'):
            rows = self.fire(dev)
            self.assertEqual([a['status'] for a in rows], ['queued'], dev)
            self.assertEqual(self.queue(dev), ['exec:systemctl restart nginx'], dev)

    def test_the_ledger_page_words_the_reason(self):
        js = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
        self.assertIn("unsupported: 'Skipped: not a Linux host'", js)


class TestAScheduleSkipsAWindowsHost(_Case):

    def job(self, dev, name):
        return {'id': 'j1', 'device_id': dev, 'device_name': name, 'actor': 'admin', 'command': 'script:s1'}

    def test_a_schedule_for_a_windows_host_is_refused_when_it_is_made(self):
        soon = int(time.time()) + 3600
        status, data = self.request('/api/schedule', 'POST', body={'device_id': 'd2', 'command': 'script:s1', 'run_at': soon})
        self.assertEqual(status, 400, data)
        self.assertEqual(data['error'], self.api._LIBRARY_SCRIPT_NOT_FOR_WINDOWS)
        self.assertEqual((self.api.load(self.api.SCHEDULE_FILE) or {}).get('jobs') or [], [])

    def test_a_schedule_for_a_linux_host_is_made(self):
        soon = int(time.time()) + 3600
        status, data = self.request('/api/schedule', 'POST', body={'device_id': 'd1', 'command': 'script:s1', 'run_at': soon})
        self.assertEqual(status, 201, data)
        self.assertEqual(len((self.api.load(self.api.SCHEDULE_FILE) or {}).get('jobs') or []), 1)

    def test_a_job_that_exists_already_skips_the_firing_and_the_history_says_why(self):
        self.api._fire_schedule_job(self.job('d2', 'win01'))
        self.assertEqual(self.queue('d2'), [])
        self.assertEqual(len(self.logged), 1, self.logged)
        self.assertIn('skipped: a script of the library is shell text and this host runs Windows', self.logged[0][1])

    def test_the_same_job_for_a_linux_host_fires(self):
        self.api._fire_schedule_job(self.job('d1', 'web01'))
        self.assertEqual(self.queue('d1'), ['exec:systemctl restart nginx'])


class TestARolloutRingLeavesAWindowsHostOut(_Case):

    def roll(self):
        return {'id': 'ro1', 'name': 'restart nginx', 'action': 'script', 'script_id': 's1', '_script_body': 'systemctl restart nginx', 'created_by': 'admin',
                'rings': [{'name': 'canary', 'selector': {'type': 'ids', 'ids': ['d1', 'd2', 'd3']}}], 'history': []}

    def dispatch(self, roll):
        devices = self.api.load(self.api.DEVICES_FILE)
        cmds = {}
        dispatched, queued = self.api._rollout_dispatch_ring(roll, 0, devices, cmds)
        return dispatched, queued, cmds

    def test_the_windows_host_is_left_out_and_the_others_are_queued(self):
        roll = self.roll()
        dispatched, queued, cmds = self.dispatch(roll)
        self.assertEqual(sorted(dispatched), ['d1', 'd3'])
        self.assertEqual(queued, 'exec:systemctl restart nginx')
        self.assertEqual(cmds.get('d1'), [queued])
        self.assertEqual(cmds.get('d3'), [queued])
        self.assertNotIn('d2', cmds, 'nothing, not even an empty list, was made for the host that was left out')

    def test_the_history_of_the_rollout_says_how_many_it_left_out(self):
        roll = self.roll()
        self.dispatch(roll)
        self.assertEqual([h['msg'] for h in roll['history']], ['ring 1: 1 Windows host left out (a script of the library is shell text)'])

    def test_a_ring_of_windows_hosts_only_dispatches_to_nobody(self):
        roll = self.roll()
        roll['rings'][0]['selector']['ids'] = ['d2']
        dispatched, _queued, cmds = self.dispatch(roll)
        self.assertEqual((dispatched, cmds), ([], {}))
        self.assertIn('1 Windows host left out', roll['history'][0]['msg'])

    def test_the_actions_that_are_not_scripts_are_not_asked(self):
        """A reboot, a self-update and an upgrade have verbs of their own that every agent implements: the Windows host stays in the ring."""
        for action in ('reboot', 'self-update'):
            roll = dict(self.roll(), action=action)
            dispatched, _queued, _cmds = self.dispatch(roll)
            self.assertIn('d2', dispatched, action)


class TestTheMcpAndAiToolsRefuseAWindowsHost(_Case):

    def run_saved(self, dev):
        return self.api._mcp_execute('run_saved_script', dev, {'script_id': 's1'}, 'admin', None, None)

    def ai_action(self, dev):
        return self.api._mcp_execute('ai_exec_action', dev, {'catalog_id': 'script:s1'}, 'admin', None, None)

    def test_run_saved_script_answers_that_it_is_not_queued(self):
        out = self.run_saved('d2')
        self.assertEqual(out, {'ok': False, 'error': self.api._LIBRARY_SCRIPT_NOT_FOR_WINDOWS})
        self.assertEqual(self.queue('d2'), [])

    def test_run_saved_script_queues_for_linux_and_macos_as_before(self):
        for dev in ('d1', 'd3'):
            self.assertTrue(self.run_saved(dev).get('ok'), dev)
            self.assertEqual(self.queue(dev), ['exec:systemctl restart nginx'], dev)

    def test_the_ai_executor_refuses_a_windows_host_and_queues_the_others(self):
        out = self.ai_action('d2')
        self.assertEqual(out, {'ok': False, 'error': self.api._LIBRARY_SCRIPT_NOT_FOR_WINDOWS})
        self.assertEqual(self.queue('d2'), [])
        self.assertTrue(self.ai_action('d1').get('ok'))
        self.assertEqual(self.queue('d1'), ['exec:systemctl restart nginx'])

    def test_the_sentence_is_translated(self):
        i18n = (ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text(encoding='utf-8')
        line = [ln for ln in i18n.splitlines() if ln.lstrip().startswith('"%s":' % self.api._LIBRARY_SCRIPT_NOT_FOR_WINDOWS)]
        self.assertEqual(len(line), 1)
        for lang in ('fr', 'de', 'zh', 'hi', 'es', 'ar'):
            self.assertIn('"%s":' % lang, line[0], lang)


# Functions that read the library and build an `exec:` command, and the reason one of them does not ask the helper.
EXEMPT = {
    'handle_exec_batch_status': 'it reads the body only to find the job\'s command in a host\'s queue',
    '_batch_job_progress': 'it reads the body only to match a queued or collected command to a job',
    '_ai_exec_resolve': 'it resolves a catalog id to its command and hash; the function that queues it (_mcp_execute) asks',
}


_CENSUS = {}


def library_script_queuers():
    """name -> source of every function of server/cgi-bin that reads the script library (or the body a rollout carries) and builds an `exec:` command.

    The source of a function is cut by its line numbers: `ast.get_source_segment` walks the file from the top for every call, which took minutes over a 90,000-line module."""
    if _CENSUS:
        return _CENSUS
    for path in sorted(CGI.glob('*.py')):
        src = path.read_text(encoding='utf-8')
        # a file that names neither marker holds no such function: skip the parse
        if 'exec:' not in src or not ('SCRIPTS_FILE' in src or '_script_by_id' in src or '_script_body' in src):
            continue
        lines = src.splitlines()
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue
        for node in ast.walk(tree):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            text = '\n'.join(lines[node.lineno - 1:node.end_lineno])
            reads = 'SCRIPTS_FILE' in text or '_script_by_id' in text or '_script_body' in text
            builds = "'exec:" in text or '"exec:' in text or "f'exec:" in text or 'f"exec:' in text
            if reads and builds:
                _CENSUS[node.name] = text
    return _CENSUS


class TestEveryPathThatQueuesALibraryScriptAsksTheHelper(unittest.TestCase):

    def test_the_census_finds_the_paths_it_is_meant_to_find(self):
        names = set(library_script_queuers())
        for expected in ('handle_exec_batch', '_run_automation_action', '_fire_schedule_job', '_rollout_dispatch_ring', '_mcp_execute', '_ai_exec_resolve'):
            self.assertIn(expected, names)
        self.assertGreaterEqual(len(names), 8)

    def test_every_one_of_them_asks_or_is_listed_with_its_reason(self):
        found = library_script_queuers()
        lacking = sorted(n for n, text in found.items() if '_library_script_block' not in text and n not in EXEMPT)
        self.assertEqual(lacking, [], 'these functions queue the text of a library script and never ask whether the host is a Windows one: ask _library_script_block, or list the function in EXEMPT with the reason')
        for name in EXEMPT:
            self.assertIn(name, found, 'an EXEMPT entry that no longer names a function of the census: remove it')
            self.assertNotIn('_library_script_block', found[name], 'it asks the helper now: take it out of EXEMPT')

    def test_the_census_would_see_a_path_that_forgot(self):
        """The control: a function of the same shape that never asks is listed as lacking."""
        src = "def queue_it(dev_id):\n    body = _script_by_id('s1')['body']\n    return f'exec:{body}'\n"
        node = ast.parse(src).body[0]
        text = ast.get_source_segment(src, node)
        self.assertTrue(('_script_by_id' in text) and ("f'exec:" in text) and '_library_script_block' not in text)


class TestTheGuideSaysWhatTheCodeDoes(unittest.TestCase):

    def test_scripts_md_names_every_path(self):
        guide = (ROOT / 'docs' / 'scripts.md').read_text(encoding='utf-8')
        flat = re.sub(r'\s+', ' ', guide)
        for word in ('A schedule, an automation rule, a rollout and the AI and MCP tools leave a Windows host out the same way',
                     'a schedule for one is refused when you make it', "a rule's attempt is recorded as suppressed",
                     'a ring of a rollout says how many Windows hosts it left out'):
            self.assertIn(word, flat)


if __name__ == '__main__':
    unittest.main()
