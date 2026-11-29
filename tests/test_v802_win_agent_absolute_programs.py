#!/usr/bin/env python3
"""8.0.2: the Windows agent starts every program by an absolute path.

The agent runs as SYSTEM. A program started by a bare name is searched for in the folder of the interpreter, the current folder and every folder of PATH, and a folder that a user can write
to makes whatever is dropped there run as SYSTEM. The agent had the rule written down (`_system_bin`, `_winget_bin`, `_powershell_bin`) and four collectors added after the penetration
test broke it (`route`, `ping`, `quser`, `w32tm`), beside two older ones (`nvidia-smi`, and the `gpg` that decides whether a signed update or command may run, which was found with
`shutil.which`). A tool that an edition does not have (`quser` is not on every one) must be skipped, not searched for: `_system_bin` falls back to the bare name when the file is absent,
so the collectors ask `_strict_system_bin`, which answers None.

Held here: the lookups answer an absolute path, or None, from a folder that stands in for System32 and for Program Files; a program in a folder a user can write to is not taken;
no collector starts a program when the lookup says None; and a syntax tree of the agent finds no `subprocess` call whose program is a string literal.
"""
import ast
import importlib.util
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-win-abs-'))
_ROOT = pathlib.Path(__file__).resolve().parent.parent
_AGENT = _ROOT / 'client' / 'remotepower-agent-win.py'


def _load(name):
    spec = importlib.util.spec_from_file_location(name, _AGENT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


WIN = _load('rp_win_abs_agent')


class _Folders(unittest.TestCase):
    """A System32 and a Program Files of this machine's own, made of empty files, and a folder a user can write to."""

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix='rp-win-abs-tree-'))
        self.sys32 = self.tmp / 'Windows' / 'System32'
        self.pf = self.tmp / 'Program Files'
        self.users = self.tmp / 'Tools'
        for d in (self.sys32, self.pf, self.users):
            d.mkdir(parents=True)
        env = {'SystemRoot': str(self.tmp / 'Windows'), 'windir': str(self.tmp / 'Windows'), 'ProgramFiles': str(self.pf), 'ProgramW6432': str(self.pf)}
        self.patches = [mock.patch.object(WIN, '_SYS32', str(self.sys32)), mock.patch.dict(os.environ, env)]
        for p in self.patches:
            p.start()

    def tearDown(self):
        for p in self.patches:
            p.stop()
        import shutil
        shutil.rmtree(self.tmp, ignore_errors=True)

    def touch(self, path):
        path = pathlib.Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b'MZ')
        os.chmod(path, 0o755)
        return str(path)


class TestTheLookups(_Folders):
    def test_a_system_tool_is_an_absolute_path_in_system32_or_none(self):
        quser = self.touch(self.sys32 / 'quser.exe')
        self.assertEqual(WIN._strict_system_bin('quser'), quser)
        self.assertEqual(WIN._strict_system_bin('quser.exe'), quser)
        self.assertTrue(os.path.isabs(WIN._strict_system_bin('quser')))
        self.assertIsNone(WIN._strict_system_bin('route'), 'a tool this edition does not have is None, not the bare name')

    def test_the_older_helper_would_have_answered_the_bare_name_which_is_why_the_collectors_do_not_use_it(self):
        self.assertEqual(WIN._system_bin('quser'), 'quser', 'the control: the fallback of _system_bin is the bare name')

    def test_nvidia_smi_is_taken_from_system32_or_program_files_and_from_nowhere_else(self):
        self.assertIsNone(WIN._nvidia_smi_bin())
        planted = self.touch(self.users / 'nvidia-smi.exe')
        with mock.patch.dict(os.environ, {'PATH': str(self.users)}):
            self.assertIsNone(WIN._nvidia_smi_bin(), 'a folder on PATH is not searched')
        self.assertTrue(os.path.exists(planted))
        old = self.touch(self.pf / 'NVIDIA Corporation' / 'NVSMI' / 'nvidia-smi.exe')
        self.assertEqual(WIN._nvidia_smi_bin(), old)
        new = self.touch(self.sys32 / 'nvidia-smi.exe')
        self.assertEqual(WIN._nvidia_smi_bin(), new, 'System32 first')

    def test_gpg_is_taken_from_program_files_and_a_gpg_on_the_path_of_a_user_is_not(self):
        planted = self.touch(self.users / 'gpg.exe')
        with mock.patch.dict(os.environ, {'PATH': str(self.users)}):
            self.assertIsNone(WIN._gpg_bin(), 'gpg.exe in a folder a user can write to says "valid" to anything')
        real = self.touch(self.pf / 'GnuPG' / 'bin' / 'gpg.exe')
        with mock.patch.dict(os.environ, {'PATH': str(self.users)}):
            self.assertEqual(WIN._gpg_bin(), real)
        with mock.patch.dict(os.environ, {'PATH': str(self.users) + os.pathsep + str(self.pf / 'GnuPG' / 'bin')}):
            self.assertEqual(WIN._gpg_bin(), real, 'the one on PATH under Program Files is the same file')
        self.assertTrue(os.path.exists(planted))

    def test_a_signature_is_refused_when_there_is_no_gpg_in_a_trusted_folder(self):
        self.touch(self.users / 'gpg.exe')
        with mock.patch.dict(os.environ, {'PATH': str(self.users)}), mock.patch.object(WIN.subprocess, 'run') as run:
            ok, detail = WIN._verify_detached_sig_win(b'data', 'sig', 'key')
        self.assertFalse(ok)
        self.assertIn('gpg not available', detail)
        run.assert_not_called()


class TestNoCollectorSearchesForATool(_Folders):
    def _run_all(self):
        run = mock.Mock(side_effect=AssertionError('a program was started'))
        with mock.patch.object(WIN.sys, 'platform', 'win32'), mock.patch.object(WIN.subprocess, 'run', run):
            got = (WIN.get_network_gateway(), WIN.get_logged_in(), WIN.get_clock_status(), WIN.get_gpu_status())
        return got, run

    def test_a_host_with_none_of_the_tools_sends_nothing_and_starts_nothing(self):
        got, run = self._run_all()
        self.assertEqual(got, ({}, None, {}, []))
        run.assert_not_called()

    def test_with_the_tools_in_system32_each_is_started_by_its_absolute_path(self):
        for n in ('route', 'ping', 'quser', 'w32tm', 'nvidia-smi'):
            self.touch(self.sys32 / (n + '.exe'))
        seen = []

        def fake(argv, **kw):
            seen.append(list(argv))
            return subprocess.CompletedProcess(argv, 1, '', '')

        with mock.patch.object(WIN.sys, 'platform', 'win32'), mock.patch.object(WIN.subprocess, 'run', fake):
            WIN.get_network_gateway()
            WIN.get_logged_in()
            WIN.get_clock_status()
            WIN.get_gpu_status()
        names = sorted(os.path.basename(a[0]) for a in seen)
        self.assertEqual(names, ['nvidia-smi.exe', 'quser.exe', 'route.exe', 'w32tm.exe'], 'route fails first, so ping is not reached')
        for a in seen:
            self.assertTrue(os.path.isabs(a[0]) and a[0].startswith(str(self.sys32)), a[0])


def _literal_programs(tree):
    """The `subprocess` calls whose program is a string literal (a bare name): [(line, name)]."""
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not isinstance(node.func, ast.Attribute):
            continue
        f = node.func
        if not (isinstance(f.value, ast.Name) and f.value.id == 'subprocess' and f.attr in ('run', 'Popen', 'check_output', 'check_call', 'call')):
            continue
        if not node.args:
            continue
        a = node.args[0]
        first = a.elts[0] if isinstance(a, (ast.List, ast.Tuple)) and a.elts else a
        if isinstance(first, ast.Constant) and isinstance(first.value, str):
            out.append((node.lineno, first.value))
    return out


class TestTheClassIsHeldAtZero(unittest.TestCase):
    def test_no_subprocess_call_of_the_agent_names_its_program_as_a_literal(self):
        tree = ast.parse(_AGENT.read_text(encoding='utf-8'))
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and isinstance(n.func.value, ast.Name)
                 and n.func.value.id == 'subprocess' and n.func.attr in ('run', 'Popen', 'check_output', 'check_call', 'call')]
        self.assertGreaterEqual(len(calls), 30, 'the control: the agent has about 40 launches, the census found %d' % len(calls))
        self.assertEqual(_literal_programs(tree), [], 'a program started by a bare name is searched for in PATH by a SYSTEM service: use _strict_system_bin / _system_bin / _powershell_bin / _winget_bin')

    def test_the_census_sees_a_planted_bare_name(self):
        planted = ast.parse("import subprocess\nsubprocess.run(['quser'])\nsubprocess.Popen('route print')\nsubprocess.run([exe, 'x'])\n")
        self.assertEqual(_literal_programs(planted), [(2, 'quser'), (3, 'route print')])

    def test_the_agent_finds_gpg_and_nvidia_smi_through_the_trusted_helpers_only(self):
        src = _AGENT.read_text(encoding='utf-8')
        self.assertNotIn("_shutil.which('gpg')", src.replace("cands = [_shutil.which('gpg'), _shutil.which('gpg.exe')]", ''), 'gpg is looked up in _gpg_bin only, and the answer is filtered')
        self.assertIn('_under(c, roots)', src)


if __name__ == '__main__':
    sys.path.insert(0, str(_ROOT / 'tests'))
    unittest.main()
