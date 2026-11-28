#!/usr/bin/env python3
"""8.0.2: a daemon that runs on another host is not a sidecar that is down here.

`run_sidecar_watch_if_due` asked this server's systemd `is-active` for the unit of each enabled sidecar and fired the high-priority `sidecar_down` for `inactive` and `failed`. A unit that is
not installed answers `inactive` exactly as a stopped one does, and a syslog or flow receiver, the key server, the push daemon and the SSH gateway can run on another host and post here
over the network: Server status calls that "Not detected locally" and never a fault, and the sweep paged someone for it. The sweep asks the unit's load state now: a unit that is not found
here cannot be down here. A unit that is installed and stopped, and a unit in the failed state, are reported as before.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-sidecar-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


class _Shutil:
    def which(self, x):
        return '/usr/bin/systemctl'

    def __getattr__(self, n):
        import shutil
        return getattr(shutil, n)


class _R:
    def __init__(self, out):
        self.stdout = out


class TestAUnitThatIsNotHereIsNotDownHere(RequestCase):

    def setUp(self):
        super().setUp()
        self.api.fire_webhook = lambda ev, p=None, *a, **k: self.fired.append((ev, dict(p or {})))
        self.api.get_server_name = lambda: 'rp'
        self.api.shutil = _Shutil()
        self.active, self.load = {}, {}
        self.asked = []

        def run(cmd, **k):
            self.asked.append(list(cmd))
            if cmd[1] == 'show':
                return _R(self.load.get(cmd[-1], 'loaded'))
            return _R(self.active.get(cmd[-1], 'inactive'))
        self.api.subprocess = type('P', (), {'run': staticmethod(run)})()
        self.api.save(self.api.CONFIG_FILE, {})
        self.api.save(self.api.KMIP_FILE, {})
        self.api.save(self.api.INBOUND_WEBHOOKS_FILE, {'tokens': [{'id': 't1', 'kind': 'syslog', 'label': 'router', 'enabled': True}]})
        self.api.save(self.api.SIDECAR_STATE_FILE, {})
        self.api._LOAD_CACHE.clear()

    def sweep(self):
        self.fired.clear()
        cfg = self.api.load(self.api.CONFIG_FILE) or {}
        cfg['last_sidecar_watch'] = 0
        self.api.save(self.api.CONFIG_FILE, cfg)
        self.api._LOAD_CACHE.clear()
        self.api.run_sidecar_watch_if_due()
        return [(e, p.get('unit')) for e, p in self.fired if e.startswith('sidecar_')]

    def test_a_receiver_that_runs_on_another_host_is_silent(self):
        self.load['remotepower-syslogd'] = 'not-found'          # the finding: a syslog token is enrolled and the receiver lives elsewhere
        self.assertEqual(self.sweep(), [])
        state = self.api.load(self.api.SIDECAR_STATE_FILE)
        self.assertFalse((state.get('down') or {}).get('remotepower-syslogd'), 'no mark that would later report a recovery')

    def test_a_receiver_that_is_installed_here_and_stopped_is_reported(self):
        self.assertEqual(self.sweep(), [('sidecar_down', 'remotepower-syslogd')])

    def test_a_unit_in_the_failed_state_is_reported_whatever_the_load_state_says(self):
        self.active['remotepower-syslogd'] = 'failed'
        self.assertEqual(self.sweep(), [('sidecar_down', 'remotepower-syslogd')])
        self.assertNotIn(['systemctl', 'show', '-p', 'LoadState', '--value', 'remotepower-syslogd'], self.asked, 'a failed unit exists: nothing to ask')

    def test_a_running_unit_is_not_asked_and_not_reported(self):
        self.active['remotepower-syslogd'] = 'active'
        self.assertEqual(self.sweep(), [])
        self.assertEqual([c for c in self.asked if c[1] == 'show'], [])

    def test_the_other_enabled_sidecars_follow_the_same_rule(self):
        self.api.save(self.api.KMIP_FILE, {'enabled': True})
        self.api.save(self.api.CONFIG_FILE, {'push_enabled': True})
        self.api._LOAD_CACHE.clear()
        for unit in ('remotepower-syslogd', 'remotepower-kmipd', 'remotepower-push'):
            self.load[unit] = 'not-found'
        self.assertEqual(self.sweep(), [], 'the key server and the push daemon may run on another host too')
        self.load['remotepower-kmipd'] = 'loaded'
        self.api.save(self.api.SIDECAR_STATE_FILE, {})
        self.assertEqual(self.sweep(), [('sidecar_down', 'remotepower-kmipd')])

    def test_when_systemctl_cannot_answer_the_load_state_nothing_is_said(self):
        def run(cmd, **k):
            if cmd[1] == 'show':
                raise OSError('no systemd bus')
            return _R('inactive')
        self.api.subprocess = type('P', (), {'run': staticmethod(run)})()
        self.assertEqual(self.sweep(), [])


if __name__ == '__main__':
    unittest.main()
