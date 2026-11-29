#!/usr/bin/env python3
"""8.0.2: the small findings of the independent read after the penetration test that a line of shell or of unit file closes.

* The container agent's entrypoint enrols with the token in the environment of the enrol command and then starts the agent, which runs as root: the token stayed in the environment of the agent
  and of every program it starts. It is dropped before the agent starts, and the run is held (a real `sh` runs the entrypoint's last lines with a stand-in agent that prints its environment).
* The public demo runs as the production app user. Its two long-running units see the system read-only and have no way to the production data folder, if the two share a machine.
"""
import os
import pathlib
import re
import shutil
import stat
import subprocess
import tempfile
import unittest

_ROOT = pathlib.Path(__file__).resolve().parent.parent


class TestTheEnrolmentTokenDoesNotStayInTheAgentsEnvironment(unittest.TestCase):
    def test_the_variables_are_unset_before_the_agent_is_started(self):
        text = (_ROOT / 'docker' / 'agent-entrypoint.sh').read_text(encoding='utf-8')
        unset = text.index('unset RP_ENROLL_TOKEN REMOTEPOWER_ENROLL_TOKEN')
        start = text.index('exec "$AGENT" run')
        enroll = text.index('"$AGENT" enroll-token')
        self.assertLess(enroll, unset, 'the token is used first')
        self.assertLess(unset, start, 'and gone before the agent runs')

    @unittest.skipUnless(shutil.which('sh'), 'sh is not installed')
    def test_a_stand_in_agent_sees_neither_variable(self):
        text = (_ROOT / 'docker' / 'agent-entrypoint.sh').read_text(encoding='utf-8')
        tail = text[text.index('# Self-signed CA also needed by the run loop.'):]
        d = pathlib.Path(tempfile.mkdtemp(prefix='rp-entry-'))
        self.addCleanup(shutil.rmtree, d, True)
        agent = d / 'agent'
        agent.write_text('#!/bin/sh\nenv | grep -E "ENROLL_TOKEN" || echo "no token in the environment"\n')
        agent.chmod(agent.stat().st_mode | stat.S_IEXEC)
        script = d / 'tail.sh'
        script.write_text('log() { :; }\nHOST_ROOT=/\nAGENT=%s\n%s' % (agent, tail))
        env = dict(os.environ, RP_ENROLL_TOKEN='tok-secret-1', REMOTEPOWER_ENROLL_TOKEN='tok-secret-2')
        out = subprocess.run(['sh', str(script)], env=env, capture_output=True, text=True, timeout=30)
        self.assertEqual(out.stdout.strip(), 'no token in the environment', out.stdout + out.stderr)
        # the control: without the unset line the stand-in sees both
        script.write_text('log() { :; }\nHOST_ROOT=/\nAGENT=%s\n%s' % (agent, tail.replace('unset RP_ENROLL_TOKEN REMOTEPOWER_ENROLL_TOKEN', ':')))
        out = subprocess.run(['sh', str(script)], env=env, capture_output=True, text=True, timeout=30)
        self.assertIn('RP_ENROLL_TOKEN=tok-secret-1', out.stdout, 'the control: the stand-in does read the environment')


class TestTheDemoUnitsCannotReachProductionData(unittest.TestCase):
    def test_the_two_long_running_units_are_sandboxed_from_the_production_folder(self):
        text = (_ROOT / 'packaging' / 'install-demo.sh').read_text(encoding='utf-8')
        units = re.findall(r'^(?:UNIT_BODY|SCHEDULER_UNIT_BODY)=\$\(cat <<EOF\n(.*?)\nEOF\n\)', text, re.S | re.M)
        self.assertEqual(len(units), 2, 'the control: the demo has two long-running units (%d)' % len(units))
        for u in units:
            self.assertIn('ProtectSystem=full', u)
            self.assertIn('InaccessiblePaths=-/var/lib/remotepower', u)
            self.assertNotIn('/var/lib/remotepower-demo', re.search(r'InaccessiblePaths=.*', u).group(0), 'the demo\'s own folder is not hidden from it')


if __name__ == '__main__':
    unittest.main()
