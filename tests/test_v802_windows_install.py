#!/usr/bin/env python3
"""8.0.2 (G08): software is installed and removed on a Windows host, through winget or Chocolatey.

The Install software card queued a shell script for apt, dnf, yum, zypper, pacman and apk, and refused every host that was not a Linux one. A Windows host now takes the typed command
`pkg_install:<manager>:<id>[,<id>...]` (or `pkg_remove:`) that its agent runs with an argument list and no shell, one process for each id. The manager is winget, or Chocolatey when
the operator chooses it and it is on the host.

The agent cannot run on Windows here: its functions run with a stand-in for `subprocess.run` that answers as winget and choco do, and the programs it would start are given paths. The server
side runs the real handlers. The planted faults are in `<scratchpad>/spec_g08.py`.
"""
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

_TMP = []


def _tmp(prefix):
    d = tempfile.mkdtemp(prefix=prefix)
    _TMP.append(d)
    return d


_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
_CGI = _ROOT / 'server' / 'cgi-bin'
_JS = _ROOT / 'server' / 'html' / 'static' / 'js'
for _p in (str(_CGI), str(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)
os.environ.setdefault('RP_DATA_DIR', _tmp('rp-wininstall-'))

import srcpin  # noqa: E402
import win_host_support as S  # noqa: E402

_spec = importlib.util.spec_from_file_location('api_wininstall', _CGI / 'api.py')
api = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api)

agent = S.load_agent('rp_wininstall_agent')
_NODE = shutil.which('node')


def setUpModule():
    import api_guard

    api_guard.save(__name__)


def tearDownModule():
    import api_guard

    api_guard.restore(__name__)
    for d in _TMP:
        if os.environ.get('RP_DATA_DIR') != d:
            shutil.rmtree(d, ignore_errors=True)


# ── the agent ────────────────────────────────────────────────────────────────────────────────────────────────────────────

class TestTheAgentReadsTheCommand(unittest.TestCase):
    parse = staticmethod(agent.parse_pkg_command)

    def test_what_it_accepts(self):
        self.assertEqual(self.parse('pkg_install:winget:Google.Chrome'), ('install', 'winget', ['Google.Chrome']))
        self.assertEqual(self.parse('pkg_remove:choco:git,7zip'), ('remove', 'choco', ['git', '7zip']))
        self.assertEqual(self.parse('pkg_install:winget:Notepad++.Notepad++'), ('install', 'winget', ['Notepad++.Notepad++']))
        self.assertEqual(self.parse('pkg_install:choco:' + ','.join('p%d' % n for n in range(30)))[2][-1], 'p29')

    def test_what_it_refuses_whole(self):
        for bad in ('pkg_install:winget:', 'pkg_install:winget', 'pkg_install:', 'pkg_install', 'pkg_install:apt:nginx', 'pkg_install:WINGET:x', 'pkg_install::x',
                    'pkg_install:winget:a b', 'pkg_install:winget:a;b', 'pkg_install:winget:a&b', 'pkg_install:winget:a|b', 'pkg_install:winget:a$b', 'pkg_install:winget:a`b',
                    'pkg_install:winget:a\n', 'pkg_install:winget:a\nb', 'pkg_install:winget:-x', 'pkg_install:winget:.x', 'pkg_install:winget:--id', 'pkg_install:winget:a,,b',
                    'pkg_install:winget:a,', 'pkg_install:winget:,a', 'pkg_install:winget:a,A', 'pkg_install:winget:' + 'x' * 129,
                    'pkg_install:winget:' + ','.join('p%d' % n for n in range(31)), 'pkg_install:winget:a:b', 'pkg_install:winget:a/b', 'pkg_install:winget:a@1',
                    'pkg_install:winget:²', 'pkg_install:winget:é', 'pkg_x:winget:a', 'install:winget:a', None, 5, ['pkg_install:winget:a']):
            with self.subTest(bad=bad):
                self.assertIsNone(self.parse(bad))

    def test_a_package_id_of_128_characters_is_the_longest(self):
        self.assertEqual(self.parse('pkg_install:winget:' + 'x' * 128)[2], ['x' * 128])


class TestTheArguments(unittest.TestCase):
    def test_winget_install_and_remove(self):
        self.assertEqual(agent.pkg_argv('install', 'winget', 'Google.Chrome', winget='W:\\winget.exe'),
                         ['W:\\winget.exe', 'install', '--id', 'Google.Chrome', '--exact', '--accept-package-agreements', '--accept-source-agreements',
                          '--disable-interactivity', '--silent'])
        self.assertEqual(agent.pkg_argv('remove', 'winget', 'Google.Chrome', winget='W:\\winget.exe'),
                         ['W:\\winget.exe', 'uninstall', '--id', 'Google.Chrome', '--exact', '--accept-source-agreements', '--disable-interactivity', '--silent'])

    def test_chocolatey_install_and_remove(self):
        self.assertEqual(agent.pkg_argv('install', 'choco', 'git', choco='C:\\choco.exe'), ['C:\\choco.exe', 'install', 'git', '-y', '--no-progress', '--limit-output'])
        self.assertEqual(agent.pkg_argv('remove', 'choco', 'git', choco='C:\\choco.exe'), ['C:\\choco.exe', 'uninstall', 'git', '-y', '--no-progress', '--limit-output'])

    def test_chocolatey_that_is_not_on_the_host_has_no_arguments_and_a_name_is_never_searched_for(self):
        self.assertIsNone(agent.pkg_argv('install', 'choco', 'git', choco=''))
        self.assertIsNone(agent.pkg_argv('install', 'apt', 'git'))
        self.assertIsNone(agent.pkg_argv('install', 'winget', 'git', winget='W') and agent.pkg_argv('install', 'nope', 'git'))

    def test_the_id_is_one_argument_whatever_it_holds(self):
        for pkg in ('x.y', 'a+b', 'a_b-c'):
            argv = agent.pkg_argv('install', 'winget', pkg, winget='W')
            self.assertEqual(argv[argv.index('--id') + 1], pkg)
            self.assertEqual(sum(1 for a in argv if pkg in a), 1)

    def test_chocolatey_is_found_where_it_puts_itself_and_nowhere_else(self):
        with tempfile.TemporaryDirectory() as d:
            exe = Path(d) / 'bin' / 'choco.exe'
            exe.parent.mkdir()
            exe.write_text('')
            with mock.patch.dict(os.environ, {'ChocolateyInstall': d, 'ProgramData': '/nonexistent'}), mock.patch.object(agent, '_CHOCO_PATH', None):
                self.assertEqual(agent._choco_bin(), str(exe))
            with mock.patch.dict(os.environ, {'ChocolateyInstall': '', 'ProgramData': d}), mock.patch.object(agent, '_CHOCO_PATH', None):
                self.assertIsNone(agent._choco_bin(), 'ProgramData\\chocolatey, and not a folder of PATH')
            (Path(d) / 'chocolatey' / 'bin').mkdir(parents=True)
            (Path(d) / 'chocolatey' / 'bin' / 'choco.exe').write_text('')
            with mock.patch.dict(os.environ, {'ChocolateyInstall': '', 'ProgramData': d}), mock.patch.object(agent, '_CHOCO_PATH', None):
                self.assertEqual(agent._choco_bin(), str(Path(d) / 'chocolatey' / 'bin' / 'choco.exe'))
        with mock.patch.dict(os.environ, {'ChocolateyInstall': '/nonexistent', 'ProgramData': '/nonexistent'}), mock.patch.object(agent, '_CHOCO_PATH', None):
            self.assertIsNone(agent._choco_bin())


class _Run:
    """A stand-in for subprocess.run that answers for each program it is asked to start."""

    def __init__(self, answers=None, raises=None):
        self.answers, self.raises, self.calls = answers or {}, raises or {}, []

    def __call__(self, argv, capture_output=True, text=True, timeout=None, **kw):
        self.calls.append((list(argv), timeout))
        key = argv[argv.index('--id') + 1] if '--id' in argv else argv[2]
        if key in self.raises:
            raise self.raises[key]
        rc, out, err = self.answers.get(key, (0, f'ok {key}', ''))
        return type('R', (), {'returncode': rc, 'stdout': out, 'stderr': err})()


class TestTheAgentRunsIt(unittest.TestCase):
    def run_cmd(self, cmd, run, choco='C:\\choco.exe', clock=None):
        with mock.patch.object(agent, '_winget_bin', lambda: 'W:\\winget.exe'), mock.patch.object(agent, '_choco_bin', lambda: choco):
            return agent._run_pkg_command_win(cmd, run=run, clock=clock)

    def test_one_process_for_each_id_in_the_order_given(self):
        run = _Run()
        got = self.run_cmd('pkg_install:winget:Google.Chrome,7zip.7zip', run)
        self.assertEqual([c[0][c[0].index('--id') + 1] for c in run.calls], ['Google.Chrome', '7zip.7zip'])
        self.assertEqual((got['cmd'], got['rc']), ('pkg_install:winget:Google.Chrome,7zip.7zip', 0))
        self.assertIn('== install Google.Chrome (winget): rc=0\nok Google.Chrome', got['output'])
        self.assertIn('== install 7zip.7zip (winget): rc=0', got['output'])
        self.assertTrue(all(isinstance(c[0], list) for c in run.calls), 'an argument list and no shell')

    def test_a_failure_does_not_stop_the_rest_and_the_first_code_is_the_answer(self):
        run = _Run({'a': (5, 'no such package', ''), 'c': (7, '', 'worse')})
        got = self.run_cmd('pkg_remove:winget:a,b,c', run)
        self.assertEqual(got['rc'], 5)
        self.assertEqual(len(run.calls), 3)
        self.assertIn('== remove a (winget): rc=5\nno such package', got['output'])
        self.assertIn('== remove c (winget): rc=7\nworse', got['output'])

    def test_what_is_already_installed_is_not_a_failure_for_winget_install_only(self):
        for code in (0x8A150061, 0x8A150061 - (1 << 32)):
            got = self.run_cmd('pkg_install:winget:a', _Run({'a': (code, 'Found an existing package already installed.', '')}))
            self.assertEqual(got['rc'], 0, code)
            self.assertIn('already installed', got['output'])
        got = self.run_cmd('pkg_remove:winget:a', _Run({'a': (0x8A150061, 'x', '')}))
        self.assertEqual(got['rc'], 0x8A150061, 'for a removal the same code means something else')
        got = self.run_cmd('pkg_install:choco:a', _Run({'a': (0x8A150061, 'x', '')}))
        self.assertEqual(got['rc'], 0x8A150061)

    def test_chocolatey_that_is_not_there_is_127_and_says_so(self):
        run = _Run()
        got = self.run_cmd('pkg_install:choco:git', run, choco=None)
        self.assertEqual((got['rc'], run.calls), (127, []))
        self.assertIn('Chocolatey is not installed on this host', got['output'])

    def test_a_timeout_is_124_and_the_next_id_still_runs(self):
        run = _Run(raises={'a': subprocess.TimeoutExpired('x', 1)})
        got = self.run_cmd('pkg_install:winget:a,b', run)
        self.assertEqual(got['rc'], 124)
        self.assertIn('== install a (winget): timed out', got['output'])
        self.assertIn('== install b (winget): rc=0', got['output'])

    def test_an_error_names_its_kind_and_not_its_text(self):
        got = self.run_cmd('pkg_install:winget:a', _Run(raises={'a': OSError(r'C:\Users\someone\secret path')}))
        self.assertEqual(got['rc'], 1)
        self.assertIn('error: OSError', got['output'])
        self.assertNotIn('secret', got['output'])

    def test_each_package_has_a_time_and_all_of_them_have_a_total(self):
        run = _Run()
        self.run_cmd('pkg_install:winget:a', run)
        self.assertEqual(run.calls[0][1], agent.PKG_EACH_TIMEOUT_S)
        ticks = iter([0, 0, 2900, 3000, 3000, 3001])
        run2 = _Run()
        got = self.run_cmd('pkg_install:winget:a,b,c', run2, clock=lambda: next(ticks))
        self.assertEqual(len(run2.calls), 2, 'the id the time did not reach was not started')
        self.assertEqual(run2.calls[1][1], 100, 'the second had what was left of the total, not a time of its own')
        self.assertIn('== c: not run, the time for this command was used up', got['output'])
        self.assertEqual(got['rc'], 124)

    def test_the_output_is_cut(self):
        got = self.run_cmd('pkg_install:winget:' + ','.join('p%d' % n for n in range(30)), _Run({f'p{n}': (0, 'x' * 5000, '') for n in range(30)}))
        self.assertLessEqual(len(got['output']), agent.MAX_OUTPUT)

    def test_a_command_it_cannot_read_is_unsupported_and_runs_nothing(self):
        run = _Run()
        got = self.run_cmd('pkg_install:winget:a;b', run)
        self.assertEqual((got['rc'], run.calls), (1, []))
        self.assertIn('unsupported command', got['output'])

    def test_handle_command_sends_it_here_and_audit_mode_refuses_it(self):
        with mock.patch.object(agent, '_run_pkg_command_win', lambda cmd: {'cmd': cmd, 'output': 'ran', 'rc': 0}), mock.patch.object(agent, '_audit_mode', lambda: False):
            self.assertEqual(agent.handle_command('pkg_remove:winget:a')['output'], 'ran')
            self.assertEqual(agent.handle_command('pkg_install:choco:a')['output'], 'ran')
        with mock.patch.object(agent, '_audit_mode', lambda: True):
            got = agent.handle_command('pkg_install:winget:a')
            self.assertEqual((got['rc'], 'audit' in got['output']), (126, True))


# ── the server ───────────────────────────────────────────────────────────────────────────────────────────────────────────

class _Captured(Exception):
    def __init__(self, status, body):
        super().__init__(status)
        self.status, self.body = status, body


def _device(name, os_name, **extra):
    return dict({'id': name, 'name': name, 'tenant': 'default', 'os': os_name, 'token': 'tok-' + name, 'monitored': True, 'group': '', 'tags': [],
                 'last_seen': 2_000_000_000}, **extra)


WIN1, WIN2, MAC1, LNX1, LNXQ = 'wiw1', 'wiw2', 'wimac', 'wilnx', 'wilnxq'


class _Fleet(unittest.TestCase):
    def setUp(self):
        def respond(status, data=None, headers=None):
            raise _Captured(status, data)
        self._patches = [mock.patch.object(api, 'respond', respond), mock.patch.object(api, 'audit_log', lambda *a, **k: self.audits.append(a)),
                         mock.patch.object(api, 'fire_webhook', lambda *a, **k: None), mock.patch.object(api, 'log_command', lambda *a, **k: None),
                         mock.patch.object(api, 'get_token_from_request', lambda: 'x')]
        self.audits = []
        for p in self._patches:
            p.start()
        self.addCleanup(self._stop)
        api.save(api.CONFIG_FILE, {})
        api.save(api.TENANTS_FILE, {})
        api.save(api.USERS_FILE, {'root': {'tenant_id': 'default', 'role': 'admin'}})
        api.save(api.DEVICES_FILE, {WIN1: _device(WIN1, 'Windows 11 (Build 22631)'), WIN2: _device(WIN2, 'Windows Server 2022'), MAC1: _device(MAC1, 'macOS 14.5 (23F79)'),
                                    LNX1: _device(LNX1, 'Ubuntu 22.04'), LNXQ: _device(LNXQ, 'Ubuntu 22.04', quarantined=True)})
        for store in (api.CMDS_FILE, api.BATCH_JOBS_FILE, api.CMD_OUTPUT_FILE):
            api.save(store, {})
        api._LOAD_CACHE.clear()

    def _stop(self):
        for p in reversed(self._patches):
            p.stop()
        for store in (api.DEVICES_FILE, api.CMDS_FILE, api.BATCH_JOBS_FILE, api.CMD_OUTPUT_FILE, api.CONFIG_FILE, api.USERS_FILE, api.TENANTS_FILE):
            api.save(store, {})
        api._LOAD_CACHE.clear()

    def post(self, handler, ids, packages='Google.Chrome', user=('root', 'admin'), **extra):
        api._LOAD_CACHE.clear()
        body = dict({'device_ids': ids, 'packages': packages}, **extra)
        with mock.patch.object(api, 'method', lambda: 'POST'), mock.patch.object(api, 'get_json_obj', lambda: body), \
                mock.patch.object(api, 'verify_token', lambda tok=None: user):
            try:
                getattr(api, handler)()
            except _Captured as c:
                api._LOAD_CACHE.clear()
                return c.status, c.body
        self.fail('the handler did not answer')

    def queue(self):
        api._LOAD_CACHE.clear()
        return {d: q for d, q in (api.load(api.CMDS_FILE) or {}).items() if q}

    def job(self, job_id):
        api._LOAD_CACHE.clear()
        return api.load(api.BATCH_JOBS_FILE)['jobs'][job_id]


class TestWhatTheServerQueues(_Fleet):
    def test_a_windows_host_gets_the_typed_command_for_winget_by_default(self):
        status, a = self.post('handle_install_packages', [WIN1, WIN2], 'Google.Chrome 7zip.7zip')
        self.assertEqual(status, 202, a)
        self.assertEqual(self.queue(), {WIN1: ['pkg_install:winget:Google.Chrome,7zip.7zip'], WIN2: ['pkg_install:winget:Google.Chrome,7zip.7zip']})
        self.assertEqual((a['queued'], a['total'], a['manager']), (2, 2, 'winget'))

    def test_chocolatey_when_it_is_asked_for_and_the_removal_is_a_remove(self):
        status, a = self.post('handle_uninstall_packages', [WIN1], 'git', manager='choco')
        self.assertEqual(status, 202, a)
        self.assertEqual(self.queue(), {WIN1: ['pkg_remove:choco:git']})
        self.assertEqual(a['manager'], 'choco')

    def test_the_manager_is_read_without_regard_to_case_and_a_blank_is_the_default(self):
        self.post('handle_install_packages', [WIN1], 'git', manager=' Choco ')
        self.assertEqual(self.queue()[WIN1], ['pkg_install:choco:git'])
        api.save(api.CMDS_FILE, {})
        self.post('handle_install_packages', [WIN1], 'git', manager='')
        self.assertEqual(self.queue()[WIN1], ['pkg_install:winget:git'])

    def test_a_manager_that_is_not_one_is_refused_before_anything_is_queued(self):
        for bad in ('apt', 'winget;rm', 5, ['winget'], {'a': 1}, 'choco '):
            status, a = self.post('handle_install_packages', [WIN1], 'git', manager=bad)
            if bad == 'choco ':
                self.assertEqual(status, 202, 'a space around a good one is trimmed')
                api.save(api.CMDS_FILE, {})
                continue
            self.assertEqual((status, a), (400, {'error': 'manager must be winget or choco'}), bad)
            self.assertEqual(self.queue(), {})

    def test_a_linux_host_keeps_its_shell_script_and_the_manager_means_nothing_to_it(self):
        status, a = self.post('handle_install_packages', [LNX1], 'htop', manager='choco')
        self.assertEqual(status, 202, a)
        (cmd,) = self.queue()[LNX1]
        self.assertTrue(cmd.startswith('exec:') and 'apt-get' in cmd and 'htop' in cmd, cmd)
        self.assertNotIn('manager', a, 'no Windows host was addressed')

    def test_a_mixed_request_queues_each_host_its_own_command_in_one_job(self):
        status, a = self.post('handle_install_packages', [WIN1, LNX1, MAC1], 'git')
        self.assertEqual(status, 202, a)
        q = self.queue()
        self.assertEqual(q[WIN1], ['pkg_install:winget:git'])
        self.assertTrue(q[LNX1][0].startswith('exec:'))
        self.assertNotIn(MAC1, q)
        self.assertEqual((a['queued'], a['total']), (2, 3))
        self.assertEqual(a['per_device'][MAC1]['reason'], 'unsupported_pkg')
        job = self.job(a['job_id'])
        self.assertEqual(job['match_cmds'], {WIN1: 'pkg_install:winget:git', LNX1: q[LNX1][0]})
        self.assertEqual(job['match_cmd'], q[LNX1][0], 'the job-wide command is the Linux one, as it always was')
        self.assertEqual(job['manager'], 'winget')

    def test_a_job_of_one_kind_of_host_has_no_per_host_commands(self):
        _status, a = self.post('handle_install_packages', [WIN1, WIN2], 'git')
        job = self.job(a['job_id'])
        self.assertNotIn('match_cmds', job)
        self.assertEqual(job['match_cmd'], 'pkg_install:winget:git')
        _status, b = self.post('handle_install_packages', [LNX1], 'htop')
        self.assertNotIn('match_cmds', self.job(b['job_id']))
        self.assertNotIn('manager', self.job(b['job_id']))

    def test_hold_and_unhold_still_run_on_linux_only(self):
        for handler in ('handle_hold_packages', 'handle_unhold_packages'):
            status, a = self.post(handler, [WIN1], 'git')
            self.assertEqual((status, a['error']), (400, 'Hold and unhold run on Linux hosts only. Nothing was queued.'), handler)
            self.assertEqual(a['per_device'][WIN1]['reason'], 'unsupported')
            self.assertEqual(self.queue(), {})

    def test_a_mac_host_alone_gets_the_sentence_that_names_both_systems(self):
        status, a = self.post('handle_install_packages', [MAC1], 'git')
        self.assertEqual((status, a['error']), (400, 'Install and uninstall run on Linux and Windows hosts only. Nothing was queued.'))
        self.assertEqual(a['per_device'][MAC1]['reason'], 'unsupported_pkg')

    def test_a_quarantined_windows_host_is_refused_like_any_other(self):
        api.save(api.DEVICES_FILE, {WIN1: _device(WIN1, 'Windows 11', quarantined=True)})
        status, a = self.post('handle_install_packages', [WIN1], 'git')
        self.assertEqual(status, 400, a)
        self.assertEqual(a['per_device'][WIN1]['reason'], 'quarantined')
        self.assertEqual(self.queue(), {})

    def test_the_audit_line_names_the_manager_for_a_windows_host_only(self):
        self.post('handle_install_packages', [WIN1], 'git', manager='choco')
        self.assertIn('manager=choco', self.audits[-1][2])
        self.post('handle_install_packages', [LNX1], 'htop')
        self.assertNotIn('manager', self.audits[-1][2])


class TestTheNamesAWindowsHostTakes(_Fleet):
    def test_an_id_is_letters_digits_and_four_marks(self):
        for good in ('Google.Chrome', '7zip', 'Notepad++.Notepad++', 'a_b-c', 'x' * 128):
            api.save(api.CMDS_FILE, {})
            status, a = self.post('handle_install_packages', [WIN1], good)
            self.assertEqual(status, 202, (good, a))

    def test_a_name_a_linux_host_takes_and_a_windows_host_does_not_is_refused_when_a_windows_host_is_named(self):
        for name in ('lib:amd64', 'pkg@1.2', 'repo/pkg'):
            status, a = self.post('handle_install_packages', [WIN1], name)
            self.assertEqual(status, 400, name)
            self.assertIn('A Windows package id holds letters, digits and . + _ - only', a['error'])
            self.assertEqual(self.queue(), {})
        status, a = self.post('handle_install_packages', [LNX1], 'lib:amd64')
        self.assertEqual(status, 202, 'a Linux host takes it, as it did')

    def test_a_name_that_no_host_takes_is_refused_as_before(self):
        for name in ('a;b', 'x' * 129):
            status, a = self.post('handle_install_packages', [WIN1], name)
            self.assertEqual(status, 400, name)
            self.assertTrue(a['error'].startswith('invalid package name: '), name)

    def test_the_same_id_twice_is_named_once_in_the_command(self):
        self.post('handle_install_packages', [WIN1], 'Git.Git git.git GIT.GIT 7zip.7zip')
        self.assertEqual(self.queue()[WIN1], ['pkg_install:winget:Git.Git,7zip.7zip'])

    def test_more_than_thirty_names_are_cut_at_thirty(self):
        status, a = self.post('handle_install_packages', [WIN1], ' '.join('p%d' % n for n in range(40)))
        self.assertEqual(status, 202, a)
        self.assertEqual(len(a['packages']), 30)
        self.assertEqual(len(self.queue()[WIN1][0].split(':', 2)[2].split(',')), 30)


class TestApprovalAndRoles(_Fleet):
    def test_the_command_is_an_exec_for_the_approval_gate(self):
        for cmd in ('pkg_install:winget:a', 'pkg_remove:choco:a,b'):
            self.assertEqual(api._command_kind(cmd), 'exec', cmd)

    def test_parked_for_approval_like_the_linux_script_and_with_the_reason(self):
        api.save(api.CONFIG_FILE, {'change_approval_enabled': True, 'approval_gated_kinds': ['exec']})
        api._LOAD_CACHE.clear()
        parked = []
        with mock.patch.object(api, '_park_for_approval', lambda dev, cmd, actor, kind, **kw: (parked.append((dev, cmd, kind, kw.get('reason'))), 'c-1')[1]):
            status, a = self.post('handle_install_packages', [WIN1, LNX1], 'git', reason='ticket 5')
        self.assertEqual(status, 202, a)
        self.assertEqual((a['queued'], a['parked'], a['approval_required']), (0, 2, True))
        self.assertEqual({(d, c.split(':')[0], k) for d, c, k, _r in parked}, {(WIN1, 'pkg_install', 'exec'), (LNX1, 'exec', 'exec')})
        self.assertEqual({r for *_x, r in parked}, {'ticket 5'})
        self.assertEqual(self.queue(), {})

    def test_a_read_only_user_is_refused_and_nothing_is_recorded(self):
        for handler in ('handle_install_packages', 'handle_uninstall_packages'):
            status, a = self.post(handler, [WIN1], 'git', user=('carol', 'viewer'))
            self.assertEqual(status, 403, (handler, a))
        self.assertEqual(self.queue(), {})
        api._LOAD_CACHE.clear()
        self.assertEqual((api.load(api.BATCH_JOBS_FILE) or {}).get('jobs') or {}, {})

    def test_the_verb_is_not_for_a_linux_or_a_mac_agent(self):
        for fam, want in (('windows', True), ('linux', False), ('darwin', False)):
            dev = {'os': {'windows': 'Windows 11', 'linux': 'Ubuntu 22.04', 'darwin': 'macOS 14'}[fam]}
            for verb in ('pkg_install:winget:a', 'pkg_remove:choco:a'):
                self.assertEqual(api._verb_unsupported_on(dev, verb) is None, want, (fam, verb))


class TestTheJobFollowsEachHostAgainstItsOwnCommand(_Fleet):
    def output(self, dev, cmd, rc, ts=None):
        # the agent's answer is stored with the command cut to 512 characters, as the job compares it
        api.save(api.CMD_OUTPUT_FILE, dict(api.load(api.CMD_OUTPUT_FILE) or {}, **{dev: [{'cmd': api._sanitize_str(cmd, 512), 'output': 'o', 'rc': rc, 'ts': ts or int(time.time()) + 5}]}))
        api._LOAD_CACHE.clear()

    def status(self, job_id):
        with mock.patch.object(api, 'verify_token', lambda tok=None: ('root', 'admin')):
            try:
                api.handle_exec_batch_status(job_id)
            except _Captured as c:
                return c.body
        self.fail('no answer')

    def progress(self, job_id):
        job = self.job(job_id)
        with mock.patch.object(api, 'verify_token', lambda tok=None: ('root', 'admin')):
            return api._batch_job_progress(job, api.load(api.CMD_OUTPUT_FILE) or {}, cmds=api.load(api.CMDS_FILE) or {})

    def test_a_mixed_job_is_done_when_each_host_has_answered_its_own_command(self):
        _s, a = self.post('handle_install_packages', [WIN1, LNX1], 'git')
        jid = a['job_id']
        linux_cmd = self.queue()[LNX1][0]
        self.assertEqual(self.progress(jid), (0, 0, 2, 2))
        self.output(WIN1, 'pkg_install:winget:git', 0)
        self.assertEqual(self.progress(jid), (1, 0, 1, 2))
        self.output(LNX1, linux_cmd, 3)
        self.assertEqual(self.progress(jid), (1, 1, 0, 2))
        per = self.status(jid)['per_device']
        self.assertEqual((per[WIN1]['status'], per[WIN1]['rc'], per[LNX1]['status'], per[LNX1]['rc']), ('done', 0, 'done', 3))

    def test_an_answer_to_the_other_hosts_command_is_not_this_hosts_answer(self):
        _s, a = self.post('handle_install_packages', [WIN1, LNX1], 'git')
        self.output(WIN1, self.queue()[LNX1][0], 0)           # the Windows host "answered" with the Linux script: not its command
        self.assertEqual(self.progress(a['job_id']), (0, 0, 2, 2))
        self.assertEqual(self.status(a['job_id'])['per_device'][WIN1]['status'], 'pending')

    def test_a_job_of_windows_hosts_alone_is_followed_by_the_command_of_the_job(self):
        _s, a = self.post('handle_install_packages', [WIN1, WIN2], 'git')
        self.output(WIN1, 'pkg_install:winget:git', 0)
        self.output(WIN2, 'pkg_install:winget:git', 1)
        self.assertEqual(self.progress(a['job_id']), (1, 1, 0, 2))

    def test_the_list_of_jobs_counts_them_too(self):
        _s, a = self.post('handle_install_packages', [WIN1, LNX1], 'git')
        self.output(WIN1, 'pkg_install:winget:git', 0)
        with mock.patch.object(api, 'verify_token', lambda tok=None: ('root', 'admin')):
            try:
                api.handle_batch_jobs_list()
            except _Captured as c:
                rows = c.body['jobs'] if isinstance(c.body, dict) else c.body
        row = next(r for r in rows if r.get('id') == a['job_id'])
        self.assertEqual((row.get('done'), row.get('total')), (1, 2))


# ── the page ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

class TestThePage(unittest.TestCase):
    def test_the_card_has_the_manager_and_says_what_it_is_for(self):
        html = (_ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
        m = re.search(r'<select id="install-manager"[^>]*>(.*?)</select>', html, re.S)
        self.assertIsNotNone(m)
        self.assertEqual(re.findall(r'<option value="([^"]+)">([^<]+)</option>', m.group(1)), [('winget', 'winget'), ('choco', 'Chocolatey')])
        self.assertIn('aria-label="Package manager on Windows hosts"', m.group(0))
        self.assertIn('A Windows host takes package ids', html)

    def test_install_and_uninstall_send_the_choice_and_hold_does_not(self):
        src = (_JS / 'app-compliance.js').read_text(encoding='utf-8')
        for fn in ('runInstall', 'runUninstall'):
            self.assertIn("body.manager = document.getElementById('install-manager')?.value || 'winget';", srcpin.js_function(src, fn), fn)
        self.assertNotIn('install-manager', srcpin.js_function(src, '_runHold'))

    def test_the_job_list_has_a_sentence_for_each_reason_the_server_gives(self):
        app = (_JS / 'app.js').read_text(encoding='utf-8')
        table = re.search(r'const _JOB_REASON_TEXT = \{([^}]*)\}', app).group(1)
        self.assertEqual(sorted(re.findall(r"(\w+): '", table)), ['unsupported', 'unsupported_pkg'])
        self.assertIn("'Skipped: not a Linux or Windows host'", table)

    @unittest.skipUnless(_NODE, 'node not installed')
    def test_the_body_the_page_sends(self):
        src = (_JS / 'app-compliance.js').read_text(encoding='utf-8')
        fns = '\n'.join(('async ' if re.search(r'^async function %s\(' % n, src, re.M) else '') + srcpin.js_function(src, n) for n in ('runInstall', 'runUninstall'))
        script = r'''
const els = {'install-pkgs': {value: ' git '}, 'install-target-type': {value: 'device'}, 'install-target-value': {value: 'h1'}, 'install-manager': {value: MGR}};
const document = {getElementById: id => els[id] || null};
const calls = [];
const toast = () => {}; const uiConfirm = async () => true; const failToast = () => {}; const parkedForApproval = () => false; const plural = (n) => n + ' hosts';
async function _fleetTargetBody() { return {device_ids: ['h1']}; }
async function api(m, p, b) { calls.push([m, p, b]); return {ok: true, packages: ['git'], queued: 1}; }
''' + fns + r'''
(async () => { await runInstall(); await runUninstall(); els['install-manager'] = null; await runInstall(); console.log(JSON.stringify(calls)); })();'''
        out = subprocess.run([_NODE, '-e', script.replace('MGR', "'choco'")], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        calls = json.loads(out.stdout)
        self.assertEqual([(c[1], c[2].get('manager'), c[2]['packages']) for c in calls], [('/install', 'choco', 'git'), ('/uninstall', 'choco', 'git'), ('/install', 'winget', 'git')])

    def test_the_gate_knows_the_two_product_names(self):
        gate = (_HERE / 'test_v430_i18n_gate.py').read_text(encoding='utf-8')
        self.assertRegex(gate, r'"Chocolatey",\s+"winget",')


if __name__ == '__main__':
    unittest.main()
