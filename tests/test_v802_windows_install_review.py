#!/usr/bin/env python3
"""8.0.2: what the independent readers of the release found by reading the Windows software code, each run again before it was fixed.

  * `_winget_bin()` fell back to the bare name `winget` when `where.exe` found nothing, and accepted any path `where.exe` printed. The agent runs as SYSTEM, and a bare name is searched for
    in the current folder and in PATH; a path from `where.exe` can be in a folder a user writes to. winget is found now in the App Installer package under Program Files (the newest version of
    it, by number) or by an answer of `where.exe` that is under Program Files or the Windows folder, and is None otherwise; every caller says "not installed" for None;
  * the id of a package let `all` and a name that ends like a file (packages.config, a .nupkg) through to Chocolatey, which reads those as something other than a package. The agent and the
    server refuse them, with the same pattern;
  * a SQL Server build of 99999 in a part that holds 65535 at most became the newest build, and every other host of the release was "behind". A build that Windows cannot have is no build.
The planted faults are in `<scratchpad>/spec_wininst.py`.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))

import test_v802_windows_install as W  # noqa: E402

agent, api = W.agent, W.api


def setUpModule():
    import api_guard

    api_guard.save(__name__)


def tearDownModule():
    import api_guard

    api_guard.restore(__name__)


class TestWingetIsFoundOnlyWhereOnlyAnAdministratorWrites(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix='rp-winget-'))
        self.addCleanup(__import__('shutil').rmtree, str(self.d), True)
        self.pf, self.win, self.users = self.d / 'Program Files', self.d / 'Windows', self.d / 'Users'
        for p in (self.pf, self.win, self.users):
            p.mkdir()
        env = {'ProgramFiles': str(self.pf), 'ProgramW6432': str(self.pf), 'SystemRoot': str(self.win), 'windir': str(self.win)}
        self.env = mock.patch.dict(os.environ, env)
        self.env.start()
        self.addCleanup(self.env.stop)
        self.saved = agent._WINGET_PATH
        agent._WINGET_PATH = None
        self.addCleanup(setattr, agent, '_WINGET_PATH', self.saved)
        self.where = []                                   # what where.exe prints, and how often it was asked
        self.asked = []

        def run(argv, **kw):
            self.asked.append(argv)
            return mock.Mock(stdout='\n'.join(self.where) + '\n', returncode=0)

        self.run = mock.patch.object(agent.subprocess, 'run', run)
        self.run.start()
        self.addCleanup(self.run.stop)

    def app_installer(self, version):
        p = self.pf / 'WindowsApps' / ('Microsoft.DesktopAppInstaller_%s_x64__8wekyb3d8bbwe' % version) / 'winget.exe'
        p.parent.mkdir(parents=True)
        p.write_text('x')
        return str(p)

    def test_the_newest_app_installer_is_the_one_and_by_number(self):
        self.app_installer('1.9.25200.0')
        newest = self.app_installer('1.22.10861.0')
        self.assertEqual(agent._winget_bin(), newest, '1.22 is newer than 1.9, which a sort of the names does not know')
        self.assertEqual(self.asked, [], 'no need to ask where.exe')

    def test_where_exe_is_asked_when_the_package_is_not_there_and_its_answer_counts_under_program_files_or_the_windows_folder(self):
        ok = self.win / 'System32' / 'winget.exe'
        ok.parent.mkdir()
        ok.write_text('x')
        self.where = [str(ok)]
        self.assertEqual(agent._winget_bin(), str(ok))

    def test_an_answer_outside_the_folders_only_an_administrator_writes_is_not_taken(self):
        planted = self.users / 'alice' / 'bin' / 'winget.exe'
        planted.parent.mkdir(parents=True)
        planted.write_text('x')
        self.where = [str(planted), 'winget.exe', '']
        self.assertIsNone(agent._winget_bin())
        self.assertEqual(agent._WINGET_PATH, '', 'and the answer is kept, so the next call asks nobody')
        self.assertIsNone(agent._winget_bin())
        self.assertEqual(len(self.asked), 1)

    def test_the_second_entry_of_the_answer_is_taken_when_the_first_is_not(self):
        planted = self.users / 'winget.exe'
        planted.write_text('x')
        ok = self.pf / 'Tools' / 'winget.exe'
        ok.parent.mkdir()
        ok.write_text('x')
        self.where = [str(planted), str(ok)]
        self.assertEqual(agent._winget_bin(), str(ok))

    def test_a_program_in_the_current_folder_is_never_run(self):
        (self.users / 'winget.exe').write_text('x')
        old = os.getcwd()
        os.chdir(self.users)
        self.addCleanup(os.chdir, old)
        self.assertIsNone(agent._winget_bin(), 'no bare name is left to be found in the current folder or in PATH')

    def test_without_winget_every_caller_says_so(self):
        self.assertIsNone(agent._winget_bin())
        self.assertIsNone(agent.pkg_argv('install', 'winget', 'Git.Git'))
        self.assertIsNone(agent.command_argv('winget:Git.Git'))
        self.assertIsNone(agent.command_argv('winget:'))
        agent._WINGET_PATH = None
        before = len(self.asked)
        with mock.patch.object(agent.sys, 'platform', 'win32'):
            self.assertEqual(agent.get_winget_updates(), {})
        self.assertEqual(len(self.asked) - before, 1, 'where.exe was asked and that was all: nothing was run in the place of winget')
        out = agent._run_pkg_command_win('pkg_install:winget:Git.Git')
        self.assertEqual(out['rc'], 127)
        self.assertIn('winget is not installed on this host', out['output'])

    def test_with_winget_given_the_caller_is_not_stopped(self):
        self.assertEqual(agent.pkg_argv('install', 'winget', 'Git.Git', winget='W:\\winget.exe')[:2], ['W:\\winget.exe', 'install'])


class TestNamesThatAreNotPackages(unittest.TestCase):
    SPECIAL = ('all', 'ALL', 'All', 'packages.config', 'a.b.config', 'x.nupkg', 'x.NUPKG', 'y.nuspec', 'run.ps1', 'm.psm1', 'setup.exe', 'setup.msi', 'a.msix', 'a.zip', 'a.json', 'a.xml', 'a.bat',
               'a.cmd', 'a.lnk', 'a.dll', 'a.txt')
    PACKAGES = ('Git.Git', '7zip.7zip', '7zip.install', 'googlechrome', 'Python.Python.3.12', 'Microsoft.VisualStudio.2022.Community', 'Notepad++.Notepad++', 'allegro', 'overall', 'all.in.one',
                'config', 'x.configuration', 'tool.exe.portable', 'nupkg-tools', 'Mozilla.Firefox', 'a_b-c', 'x' * 128)

    def test_the_agent_refuses_each_whole_command(self):
        for name in self.SPECIAL:
            for manager in ('winget', 'choco'):
                with self.subTest(name=name, manager=manager):
                    self.assertIsNone(agent.parse_pkg_command('pkg_install:%s:Git.Git,%s' % (manager, name)))
                    self.assertIsNone(agent.parse_pkg_command('pkg_remove:%s:%s' % (manager, name)))

    def test_the_agent_still_takes_every_package(self):
        for name in self.PACKAGES:
            with self.subTest(name=name):
                self.assertEqual(agent.parse_pkg_command('pkg_install:choco:%s' % name), ('install', 'choco', [name]))

    def test_the_server_refuses_them_with_the_message_it_has(self):
        for name in self.SPECIAL:
            with self.subTest(name=name):
                fleet = W._Fleet('setUp')
                fleet.setUp()
                try:
                    status, a = fleet.post('handle_install_packages', [W.WIN1], name)
                    self.assertEqual(status, 400, a)
                    self.assertIn('A Windows package id holds letters, digits and . + _ - only', a['error'])
                    self.assertEqual(fleet.queue(), {})
                finally:
                    fleet._stop()

    def test_the_server_still_queues_every_package(self):
        fleet = W._Fleet('setUp')
        fleet.setUp()
        try:
            for name in self.PACKAGES:
                api.save(api.CMDS_FILE, {})
                status, a = fleet.post('handle_install_packages', [W.WIN1], name)
                self.assertEqual(status, 202, (name, a))
        finally:
            fleet._stop()

    def test_a_linux_host_is_not_held_to_it(self):
        fleet = W._Fleet('setUp')
        fleet.setUp()
        try:
            status, a = fleet.post('handle_install_packages', [W.LNX1], 'all')
            self.assertEqual(status, 202, 'a Linux host takes a package called `all` as it always did')
        finally:
            fleet._stop()

    def test_the_two_sides_say_the_same(self):
        self.assertEqual(agent._PKG_SPECIAL_RE.pattern, api._WIN_PKG_SPECIAL.pattern)
        self.assertEqual(agent._PKG_ID_RE.pattern, api._WIN_PKG_RE.pattern)


class TestABuildWindowsCannotHaveIsNoBuild(unittest.TestCase):
    def test_the_parts_have_the_size_of_a_version_of_windows(self):
        import sql_server

        self.assertEqual(sql_server.parse_build('16.0.4135.4'), (16, 0, 4135, 4))
        self.assertEqual(sql_server.parse_build('16.0.65535.65535'), (16, 0, 65535, 65535))
        for bad in ('16.0.65536.0', '16.0.4135.99999', '16.0.99999', '16.0.99999.99999'):
            self.assertIsNone(sql_server.parse_build(bad), bad)

    def test_a_host_that_reports_one_does_not_make_the_others_behind(self):
        import sql_server

        def dev(build):
            return {'name': 'h', 'sysinfo': {'sql_server': {'instances': [{'name': 'MSSQLSERVER', 'build': build, 'edition': 'Standard'}]}}}

        devices = {'a': dev('16.0.4135.4'), 'b': dev('16.0.4135.4'), 'liar': dev('16.0.99999.99999')}
        rows = {r['device_id']: r for r in sql_server.explorer_rows(devices)}
        self.assertNotIn('liar', rows, 'its report is no report of an instance')
        self.assertEqual([rows['a']['behind'], rows['b']['behind']], [False, False])
        self.assertEqual(rows['a']['newest_build'], '16.0.4135.4')


if __name__ == '__main__':
    unittest.main()
