"""8.0.3: post-quantum readiness of a host's own crypto: sshd's key exchange and the host's OpenSSL.

- the Linux agent reads `kexalgorithms` from `sshd -T`, the OpenSSH version from `ssh -V` and the OpenSSL version from
  `openssl version` (driven with the real output lines of those programs);
- a real heartbeat keeps the three fields and drops a version that is not one;
- `checks.ssh_pq_kex` and `checks.openssl_pq` decide from the list when there is one and from the version otherwise;
- with Security hardening on, the Checks engine adds the two rows; with it off, neither.
"""
import sys as _rp_sys, pathlib as _rp_pl  # noqa: E402
_rp_sys.path.insert(0, str(_rp_pl.Path(__file__).resolve().parent))
import importlib.machinery
import importlib.util
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("RP_DATA_DIR", tempfile.mkdtemp())
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'server' / 'cgi-bin'))

import api      # noqa: E402
import checks   # noqa: E402

# Lines as the programs print them (OpenSSH 9.9 / 10.0, OpenSSL 3.5 / 3.0 / 1.1.1).
SSHD_T = """port 22
permitrootlogin prohibit-password
passwordauthentication no
kexalgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org
"""
SSHD_T_CLASSICAL = "permitrootlogin no\nkexalgorithms curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256\n"


def _agent():
    loader = importlib.machinery.SourceFileLoader('agent_v803_pq', str(ROOT / 'client' / 'remotepower-agent.py'))
    spec = importlib.util.spec_from_loader('agent_v803_pq', loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestAgentCollects(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ag = _agent()

    def run_with(self, sshd_t, ssh_v, openssl_v):
        def fake_run(cmd, **kw):
            name = os.path.basename(cmd[0])
            if name == 'sshd':
                return subprocess.CompletedProcess(cmd, 0, sshd_t, '')
            if name == 'ssh':
                return subprocess.CompletedProcess(cmd, 0, '', ssh_v)
            if name == 'openssl':
                return subprocess.CompletedProcess(cmd, 0, openssl_v, '')
            raise AssertionError(cmd)
        with mock.patch.object(self.ag, '_which', lambda n: '/usr/bin/' + n), \
                mock.patch.object(self.ag.subprocess, 'run', fake_run):
            return self.ag.get_ssh_config(), self.ag.get_openssl_version()

    def test_a_current_host(self):
        sc, osv = self.run_with(SSHD_T, 'OpenSSH_10.0p2, OpenSSL 3.5.0 8 Apr 2025\n', 'OpenSSL 3.5.0 8 Apr 2025 (Library: OpenSSL 3.5.0 8 Apr 2025)\n')
        self.assertTrue(sc['kex_algorithms'].startswith('mlkem768x25519-sha256,'))
        self.assertEqual(sc['openssh_version'], '10.0p2')
        self.assertEqual(osv, '3.5.0')
        self.assertEqual(checks.ssh_pq_kex(sc)[0], True)

    def test_an_older_host(self):
        sc, osv = self.run_with(SSHD_T_CLASSICAL, 'OpenSSH_8.9p1 Ubuntu-3ubuntu0.10, OpenSSL 3.0.2 15 Mar 2022\n', 'OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)\n')
        self.assertEqual(sc['openssh_version'], '8.9p1')
        self.assertEqual(osv, '3.0.2')
        self.assertEqual(checks.ssh_pq_kex(sc)[0], False)
        self.assertEqual(checks.openssl_pq(osv)[0], False)

    def test_openssl_1_1_and_no_programs(self):
        _sc, osv = self.run_with(SSHD_T, '', 'OpenSSL 1.1.1w  11 Sep 2023\n')
        self.assertEqual(osv, '1.1.1w')
        with mock.patch.object(self.ag, '_which', lambda n: None):
            self.assertEqual(self.ag.get_openssl_version(), '')
            self.assertEqual(self.ag._openssh_version(), '')


class TestHeartbeatKeepsThem(unittest.TestCase):
    def setUp(self):
        self._orig = {k: getattr(api, k) for k in ('respond', 'method', 'get_json_body')}
        api.save(api.DEVICES_FILE, {'pq1': {'id': 'pq1', 'name': 'web01', 'token': 'tok', 'poll_interval': 60}})
        api._invalidate_load_cache(api.DEVICES_FILE)

    def tearDown(self):
        for k, v in self._orig.items():
            setattr(api, k, v)

    def beat(self, si):
        api.method = lambda: 'POST'
        api.get_json_body = lambda: {'device_id': 'pq1', 'token': 'tok', 'sysinfo': si}
        api.respond = lambda status, body: (_ for _ in ()).throw(api.HTTPError(status, body))
        try:
            api.handle_heartbeat()
        except (api.HTTPError, SystemExit):
            pass
        api._invalidate_load_cache(api.DEVICES_FILE)
        return ((api.load(api.DEVICES_FILE) or {}).get('pq1') or {}).get('sysinfo') or {}

    def test_fields_survive(self):
        si = self.beat({'ssh_config': {'permit_root_login': 'no', 'kex_algorithms': 'mlkem768x25519-sha256,curve25519-sha256',
                                       'openssh_version': '10.0p2'}, 'openssl_version': '3.5.0'})
        self.assertEqual(si['ssh_config']['kex_algorithms'], 'mlkem768x25519-sha256,curve25519-sha256')
        self.assertEqual(si['ssh_config']['openssh_version'], '10.0p2')
        self.assertEqual(si['openssl_version'], '3.5.0')

    def test_a_version_that_is_not_one_is_dropped(self):
        si = self.beat({'openssl_version': '<script>'})
        self.assertNotIn('openssl_version', si)
        si = self.beat({'openssl_version': ['3.5.0']})
        self.assertNotIn('openssl_version', si)


class TestDecisions(unittest.TestCase):
    def test_ssh(self):
        f = checks.ssh_pq_kex
        self.assertEqual(f({'kex_algorithms': 'sntrup761x25519-sha512@openssh.com,curve25519-sha256'})[0], True)
        self.assertEqual(f({'kex_algorithms': 'curve25519-sha256', 'openssh_version': '10.0p2'})[0], False,
                         'an explicit list without a PQ entry is no, whatever the version')
        self.assertEqual(f({'openssh_version': '9.0p1'})[0], True)
        self.assertEqual(f({'openssh_version': '8.9p1'})[0], False)
        self.assertEqual(f({'permit_root_login': 'no'}), (None, ''))
        self.assertEqual(f({}), (None, ''))
        self.assertEqual(f(None), (None, ''))

    def test_openssl(self):
        f = checks.openssl_pq
        self.assertEqual(f('3.5.0')[0], True)
        self.assertEqual(f('4.1.1')[0], True)
        self.assertEqual(f('3.4.1')[0], False)
        self.assertEqual(f('1.1.1w')[0], False)
        self.assertEqual(f(''), (None, ''))
        self.assertEqual(f('x'), (None, ''))


class TestCheckRows(unittest.TestCase):
    SI = {'ssh_config': {'kex_algorithms': 'curve25519-sha256', 'openssh_version': '8.9p1'}, 'openssl_version': '3.0.2'}

    def rows(self, hardening):
        dev = {'id': 'pq1', 'name': 'web01', 'sysinfo': self.SI, 'last_seen': 0}
        out = checks._host_checks('pq1', dev, security_hardening=hardening)
        return {r['key']: r for r in out}

    def test_on(self):
        rows = self.rows(True)
        self.assertEqual(rows['linux_ssh_pq_kex']['status'], 'warning')
        self.assertEqual(rows['linux_openssl_pq']['status'], 'warning')
        self.assertIn('3.5', rows['linux_openssl_pq']['output'])

    def test_off(self):
        rows = self.rows(False)
        self.assertNotIn('linux_ssh_pq_kex', rows)
        self.assertNotIn('linux_openssl_pq', rows)


if __name__ == '__main__':
    unittest.main()
