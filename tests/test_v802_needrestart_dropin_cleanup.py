#!/usr/bin/env python3
"""8.0.2: the agent takes away what a killed patch run left in needrestart's folder.

The upgrade script of a Debian or Ubuntu host puts `zz-remotepower-run-<number of its shell>.conf` there for the length of the run, so that needrestart does not restart the agent's own
service in the middle of it, and removes it when the run ends (and the next run removes the files of runs that are over). A run that is killed leaves its file, and from then on needrestart
never restarts the agent's service after an update replaced its code, until somebody runs another patch. The readers of the release found it; the agent removes stale files when it starts
and once an hour, with the look at the services that run old code.

  * a file whose number is no process, a file with no number, a number that is not a number and a number that no process can have are removed;
  * the file of a run that is still going is left alone, and so is every other file of the folder, one that looks like the agent's included (a different name, a different suffix);
  * an agent that is not root, one in a container and a host without needrestart remove nothing and raise nothing;
  * it runs when the agent starts and in the hourly look.
The planted faults are in `<scratchpad>/spec_dropin.py`.
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-dropin-'))
_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

import srcpin  # noqa: E402
import win_host_support as S  # noqa: E402

AGENT_PATH = _ROOT / 'client' / 'remotepower-agent.py'
agent = S.load_agent('rp_dropin_agent', AGENT_PATH)


class _Case(unittest.TestCase):
    def setUp(self):
        self.dir = Path(tempfile.mkdtemp(prefix='rp-dropin-'))
        self.addCleanup(__import__('shutil').rmtree, str(self.dir), True)
        self.root = mock.patch.object(agent.os, 'geteuid', lambda: 0)
        self.root.start()
        self.addCleanup(self.root.stop)
        self.in_container = mock.patch.object(agent, 'IN_CONTAINER', False)
        self.in_container.start()
        self.addCleanup(self.in_container.stop)

    def dead_pid(self):
        p = subprocess.Popen(['/bin/sh', '-c', 'exit 0'])
        p.wait()
        return p.pid

    def put(self, name, text='x\n'):
        (self.dir / name).write_text(text)

    def left(self):
        return sorted(p.name for p in self.dir.iterdir())


class TestTheStaleFilesGo(_Case):
    def test_what_a_killed_run_left_goes_and_everything_else_stays(self):
        dead = self.dead_pid()
        self.put('zz-remotepower-run-%d.conf' % dead)
        self.put('zz-remotepower-run-x9.conf')
        self.put('zz-remotepower-run-.conf')
        self.put('zz-remotepower-run-99999999999999.conf')
        self.put('zz-remotepower-run-².conf')                     # a superscript is not a digit that int() reads
        self.put('50-keep.conf', "$nrconf{restart} = 'l';\n")
        self.put('zz-remotepower-run-notes.txt')
        self.put('zz-remotepower-run-1234.conf.bak')
        self.put('zz-other-run-%d.conf' % dead)
        self.put('zz-remotepower-run-%d.CONF' % dead)
        got = agent._clean_needrestart_dropins(str(self.dir))
        self.assertEqual(got, 5)
        self.assertEqual(self.left(), sorted(['50-keep.conf', 'zz-remotepower-run-notes.txt', 'zz-remotepower-run-1234.conf.bak', 'zz-other-run-%d.conf' % dead, 'zz-remotepower-run-%d.CONF' % dead]))
        self.assertEqual((self.dir / '50-keep.conf').read_text(), "$nrconf{restart} = 'l';\n")

    def test_the_file_of_a_run_that_is_still_going_stays(self):
        sleeper = subprocess.Popen(['/bin/sh', '-c', 'sleep 30'])
        self.addCleanup(sleeper.kill)
        self.put('zz-remotepower-run-%d.conf' % sleeper.pid)
        self.put('zz-remotepower-run-%d.conf' % os.getpid())          # this very process is there
        self.assertEqual(agent._clean_needrestart_dropins(str(self.dir)), 0)
        self.assertEqual(len(self.left()), 2)

    def test_a_process_of_another_user_is_a_process(self):
        self.put('zz-remotepower-run-4242.conf')
        with mock.patch.object(agent.os, 'kill', side_effect=PermissionError):
            self.assertEqual(agent._clean_needrestart_dropins(str(self.dir)), 0)
        self.assertEqual(self.left(), ['zz-remotepower-run-4242.conf'])

    def test_a_file_that_cannot_be_removed_does_not_stop_the_others(self):
        dead = self.dead_pid()
        self.put('zz-remotepower-run-%d.conf' % dead)
        self.put('zz-remotepower-run-%d.conf' % (dead + 1) if dead + 1 != os.getpid() else 'zz-remotepower-run-x.conf')
        real = os.remove
        calls = []

        def remove(path):
            calls.append(path)
            if len(calls) == 1:
                raise PermissionError(path)
            return real(path)

        with mock.patch.object(agent.os, 'remove', remove):
            got = agent._clean_needrestart_dropins(str(self.dir))
        self.assertEqual((len(calls), got), (2, 1))

    def test_a_folder_that_is_not_there_is_nothing_to_clean(self):
        self.assertEqual(agent._clean_needrestart_dropins(str(self.dir / 'no' / 'such')), 0)

    def test_it_asks_nobody_to_be_root_when_it_is_not_and_does_nothing_in_a_container(self):
        dead = self.dead_pid()
        self.put('zz-remotepower-run-%d.conf' % dead)
        with mock.patch.object(agent.os, 'geteuid', lambda: 1000):
            self.assertEqual(agent._clean_needrestart_dropins(str(self.dir)), 0)
        with mock.patch.object(agent, 'IN_CONTAINER', True):
            self.assertEqual(agent._clean_needrestart_dropins(str(self.dir)), 0)
        self.assertEqual(len(self.left()), 1, 'neither touched it')
        self.assertEqual(agent._clean_needrestart_dropins(str(self.dir)), 1, 'the control: as root on the host it goes')

    def test_the_folder_of_the_script_is_the_folder_of_the_agent(self):
        import re

        import api

        self.assertEqual(agent.NEEDRESTART_CONFD, '/etc/needrestart/conf.d')
        self.assertIn('${RP_NEEDRESTART_CONFD:-%s}' % agent.NEEDRESTART_CONFD, api._UPGRADE_CMD)
        self.assertTrue(re.fullmatch(agent._NR_DROPIN.pattern, 'zz-remotepower-run-123.conf'))


class TestItRunsWhenItShould(_Case):
    def test_in_the_hourly_look_at_the_services(self):
        dead = self.dead_pid()
        self.put('zz-remotepower-run-%d.conf' % dead)
        state = {'at': 0.0, 'value': None, 'busy': False}
        out = mock.Mock(returncode=0, stdout='NEEDRESTART-VER: 3.6\nNEEDRESTART-SVC: ssh.service\n')
        with mock.patch.object(agent, '_restart_state', state), mock.patch.object(agent, 'NEEDRESTART_CONFD', str(self.dir)), \
                mock.patch.object(agent, '_capability_find', lambda *a, **k: '/usr/sbin/needrestart'):
            got = agent.collect_restart_services(now=1000.0, run=lambda *a, **k: out, wait=True)
        self.assertEqual(got, {'services': ['ssh.service'], 'count': 1})
        self.assertEqual(self.left(), [], 'the stale file went with the look')

    def test_when_the_agent_starts(self):
        src = AGENT_PATH.read_text(encoding='utf-8')
        body = srcpin.py_function(src, 'main')
        i = body.index('_clean_needrestart_dropins()')
        self.assertLess(body.index('creds = load_credentials()\n    if not creds:\n        print("Not enrolled. Starting enrollment wizard...")'), i)
        self.assertLess(i, body.index('heartbeat(creds, interval=args.interval)'), 'before the first heartbeat')
        self.assertEqual(src.count('_clean_needrestart_dropins('), 3, 'its definition, the hourly look and the start')

    def test_the_linux_copies_are_the_same_file(self):
        self.assertEqual((_ROOT / 'client' / 'remotepower-agent').read_bytes(), AGENT_PATH.read_bytes())


if __name__ == '__main__':
    unittest.main()
