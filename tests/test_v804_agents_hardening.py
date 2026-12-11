"""8.0.4 sweep, agents and installers.

* A host that refuses unsigned server input (require-signed-commands or require-pq-signatures) still let the server read
  root-only files through a `file_contains` check (a yes/no answer per pattern) and still sent the DNS API keys saved by
  acme.sh when asked.
* `log_watch` could read WireGuard and NetworkManager secrets, and the log sweep followed a link that an unprivileged
  account had put in a log folder.
* Root scripts wrote into the data folder, which the app account owns, and followed a symbolic link there: the container's
  gateway and web-terminal secrets and its certificate folder, the bare-metal installers' users.json and satellites.json,
  the Postgres storage marker.

RP_V804_ROOT points the tests at another copy of the tree (used to show them failing on the old code).
"""
import importlib.machinery
import importlib.util
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(os.environ.get('RP_V804_ROOT') or Path(__file__).resolve().parent.parent)


def _load(rel, name):
    loader = importlib.machinery.SourceFileLoader(name, str(ROOT / rel))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


AGENT = _load('client/remotepower-agent.py', 'agent_v804_hard')


class _Tmp(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(prefix='rp-v804-hard-')
        self.addCleanup(t.cleanup)
        self.d = Path(os.path.realpath(t.name))

    def flags(self, signed=False, pq=False, audit=False):
        for attr, name, on in (('REQUIRE_SIGNED_CMDS_FILE', 'require-signed-commands', signed),
                               ('REQUIRE_PQ_FILE', 'require-pq-signatures', pq),
                               ('AUDIT_MODE_FILE', 'audit-mode', audit)):
            if not hasattr(AGENT, attr):
                continue
            p = self.d / name
            if on:
                p.write_text('')
            patcher = mock.patch.object(AGENT, attr, p)
            patcher.start()
            self.addCleanup(patcher.stop)


class TestFileContainsIsNotAnOracle(_Tmp):
    def check(self):
        (self.d / 'etc').mkdir(exist_ok=True)
        (self.d / 'etc' / 'server.key').write_text('SECRET-ab12')
        return AGENT._eval_one_agent_check(
            {'id': 'c', 'type': 'file_contains', 'param': f'{self.d}/etc::*.key', 'pattern': 'SECRET-a'})

    def test_a_refusing_host_does_not_answer_about_a_key_file(self):
        for kw in ({'signed': True}, {'pq': True}, {'audit': True}):
            with self.subTest(**kw):
                self.setUp()
                self.flags(**kw)
                status, out = self.check()
                self.assertEqual(status, 'ok', out)
                self.assertIn('0 file(s) scanned', out)

    def test_a_link_to_a_denied_file_is_not_read_either(self):
        self.flags(signed=True)
        (self.d / 'web').mkdir()
        (self.d / 'x.key').write_text('SECRET-ab12')
        os.symlink(self.d / 'x.key', self.d / 'web' / 'page.php')
        status, out = AGENT._eval_one_agent_check(
            {'id': 'c', 'type': 'file_contains', 'param': f'{self.d}/web', 'pattern': 'SECRET-a'})
        self.assertEqual(status, 'ok', out)

    def test_without_a_flag_the_check_reads_what_it_was_given(self):
        self.flags()
        self.assertEqual(self.check()[0], 'critical')


class TestDnsCredentialsNeedTrust(_Tmp):
    def harvest(self):
        (self.d / 'account.conf').write_text("SAVED_CF_Token='tok-123'\n")
        with mock.patch.object(AGENT, 'ACME_HOME_CANDIDATES', (self.d,)):
            return AGENT.collect_acme_dns_creds()

    def test_refused_when_unsigned_input_is_refused(self):
        for kw in ({'signed': True}, {'pq': True}):
            with self.subTest(**kw):
                self.setUp()
                self.flags(**kw)
                self.assertEqual(self.harvest(), {})

    def test_sent_otherwise(self):
        self.flags()
        self.assertEqual(self.harvest(), {'CF_Token': 'tok-123'})


class TestLogReadsStayOffCredentials(_Tmp):
    def test_vpn_and_network_secrets_are_denied(self):
        for p in ('/etc/wireguard/wg0.conf', '/etc/NetworkManager/system-connections/home.nmconnection',
                  '/etc/security/opasswd', '/var/backups/shadow.bak'):
            with self.subTest(p=p):
                self.assertFalse(AGENT._file_log_path_allowed(p))
        mac = _load('client/remotepower-agent-mac.py', 'agent_v804_hard_mac')
        self.assertFalse(mac._file_log_path_allowed('/etc/wireguard/wg0.conf'))
        self.assertTrue(AGENT._file_log_path_allowed('/var/log/syslog'))

    @unittest.skipIf(os.getuid() == 0, 'the link must belong to an account other than root')
    def test_the_sweep_does_not_follow_a_users_link_out_of_var_log(self):
        logs = self.d / 'var' / 'log'
        (logs / 'app').mkdir(parents=True)
        (self.d / 'root').mkdir()
        (self.d / 'root' / 'history').write_text('mysql -pHUNTER2\n')
        (logs / 'app' / 'real.log').write_text('error: real line\n')
        os.symlink('../../../root/history', logs / 'app' / 'evil.log')
        os.symlink('real.log', logs / 'app' / 'inside.log')
        os.symlink('../../root', logs / 'away')
        with mock.patch.object(AGENT, 'HOST_ROOT', str(self.d)):
            got = AGENT.collect_log_sweep()
        text = json.dumps(got)
        self.assertNotIn('HUNTER2', text)
        self.assertIn('real line', text)
        self.assertIn('inside.log', text)


def _between(text, start, end):
    i = text.index(start)
    return text[i:text.index(end, i)]


class TestEntrypointDoesNotFollowLinks(_Tmp):
    ENTRY = (ROOT / 'docker' / 'entrypoint.sh').read_text()

    def run_block(self, block, **env):
        script = f'set -e\nDATA_DIR="{self.d}"\n{block}\necho "GOT=[${{RP_SSHGW_SECRET:-}}${{RP_WEBTERM_SECRET:-}}]"'
        return subprocess.run(['bash', '-c', script], env={'PATH': os.environ['PATH'], **env},
                              capture_output=True, text=True, timeout=60)

    def victim(self):
        v = self.d / 'victim'
        v.write_text('root only\nsecond line\n')
        return v

    def test_secret_files(self):
        cases = (('SSHGW_ON=0\n', 'WEBTERM_ON=0\n', 'sshgw', 'RP_WITH_SSHGW'),
                 ('WEBTERM_ON=0\n', '# ── Persistent gunicorn', 'webterm', 'RP_WITH_WEBTERM'))
        for start, end, folder, switch in cases:
            with self.subTest(folder):
                self.setUp()
                v = self.victim()
                (self.d / folder).mkdir()
                os.symlink(v, self.d / folder / 'secret')
                r = self.run_block(_between(self.ENTRY, start, end), **{switch: '1'})
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertNotIn('rootonly', r.stdout)
                self.assertEqual(v.read_text(), 'root only\nsecond line\n')

    def test_secret_folder(self):
        for start, end, folder, switch in (('SSHGW_ON=0\n', 'WEBTERM_ON=0\n', 'sshgw', 'RP_WITH_SSHGW'),
                                           ('WEBTERM_ON=0\n', '# ── Persistent gunicorn', 'webterm-sessions',
                                            'RP_WITH_WEBTERM')):
            with self.subTest(folder):
                self.setUp()
                away = self.d / 'away'
                away.mkdir(mode=0o755)
                os.symlink(away, self.d / folder)
                r = self.run_block(_between(self.ENTRY, start, end), **{switch: '1'})
                self.assertNotEqual(r.returncode, 0, r.stdout)
                self.assertEqual(away.stat().st_mode & 0o777, 0o755)

    def test_certificates_are_not_generated_through_a_link(self):
        block = _between(self.ENTRY, 'if [ "${RP_TLS_SELFSIGNED:-}"', '# ── SSH gateway secret')
        gen = self.d / 'gen'
        gen.write_text('#!/bin/sh\necho generated > "$0.ran"\nexit 1\n')
        gen.chmod(0o755)
        block = block.replace('/var/lib/remotepower/tls', str(self.d / 'tls')).replace('/usr/local/bin/rp-gen-ca', str(gen))
        (self.d / 'tls').mkdir()
        os.symlink(self.victim(), self.d / 'tls' / 'ca.key')
        r = self.run_block(block, RP_TLS_SELFSIGNED='1')
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse(Path(str(gen) + '.ran').exists(), 'the generator ran over a folder that holds a link')


class TestBareMetalInstallers(_Tmp):
    def heredoc(self, rel, needle, tag):
        for m in re.finditer(r"<<'%s'\n(.*?)\n%s\n" % (tag, tag), (ROOT / rel).read_text(), re.S):
            if needle in m.group(1):
                return m.group(1)
        self.fail(f'no heredoc with {needle} in {rel}')

    def run_py(self, code, **env):
        return subprocess.run(['python3', '-c', code], env={'PATH': os.environ['PATH'], **env},
                              capture_output=True, text=True, timeout=60)

    def test_scanner_token_is_not_written_through_a_link(self):
        code = self.heredoc('packaging/scanner-setup.sh', 'satellites.json', 'PYEOF')
        os.symlink(self.d / 'target', self.d / 'satellites.json')
        r = self.run_py(code, RP_DATA_DIR=str(self.d))
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.d / 'target').exists())

    def test_admin_account_is_not_written_through_a_link(self):
        code = self.heredoc('install.sh', 'RP_USERS', 'PY')
        os.symlink(self.d / 'target', self.d / 'users.json')
        r = self.run_py(code, RP_ADMIN_USER='a', RP_ADMIN_PASS='x' * 80, RP_USERS=str(self.d / 'users.json'))
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.d / 'target').exists())
        code = self.heredoc('install-server.sh', 'users.json', 'PYEOF')
        code = code.replace('/var/lib/remotepower/users.json', str(self.d / 'users.json'))
        r = self.run_py(code, RP_ADMIN_USER='a', RP_ADMIN_PASS='x' * 80)
        self.assertNotEqual(r.returncode, 0)
        self.assertFalse((self.d / 'target').exists())

    def test_storage_marker_replaces_a_link(self):
        text = (ROOT / 'packaging' / 'postgres-setup.sh').read_text()
        block = _between(text, '  mkdir -p "$WRITE_MARKER"', '  echo "   → this only points')
        victim = self.d / 'victim'
        victim.write_text('keep')
        os.symlink(victim, self.d / 'storage_backend.json')
        r = subprocess.run(['bash', '-c', f'set -eu\nlog() {{ :; }}\nWRITE_MARKER="{self.d}"\nDSN=postgresql://x\n{block}'],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(victim.read_text(), 'keep')
        marker = self.d / 'storage_backend.json'
        self.assertFalse(marker.is_symlink())
        self.assertEqual(json.loads(marker.read_text())['dsn'], 'postgresql://x')
        self.assertEqual(marker.stat().st_mode & 0o777, 0o600)

    def test_ownership_changes_name_the_link_not_its_target(self):
        """`chown user file` follows a link; every one on a file in the data folder says -h."""
        bad = []
        for rel in ('install.sh', 'install-server.sh', 'packaging/install-webterm.sh', 'packaging/install-demo.sh'):
            for n, line in enumerate((ROOT / rel).read_text().splitlines(), 1):
                m = re.search(r'\bchown\s+(?!-h\b|-R\b|--reference)[^#]*(/var/lib/remotepower/|\$DATA/|DATA_DIR/)', line)
                if m and not line.lstrip().startswith('#'):
                    bad.append(f'{rel}:{n}')
        self.assertEqual(bad, [])

    def test_webterm_sessions_folder_that_is_a_link_is_refused(self):
        text = (ROOT / 'packaging' / 'install-webterm.sh').read_text()
        block = _between(text, 'echo "── Setting up directories', 'run mkdir -p "$ETC_DIR"')
        away = self.d / 'away'
        away.mkdir(mode=0o755)
        os.symlink(away, self.d / 'webterm-sessions')
        script = (f'set -e\nrun() {{ [ "$1" = chown ] || "$@"; }}\ndie() {{ echo "$*"; exit 3; }}\n'
                  f'DATA_DIR="{self.d}"\nDAEMON_USER=nobody\n{block}')
        r = subprocess.run(['bash', '-c', script], capture_output=True, text=True, timeout=60)
        self.assertNotEqual(r.returncode, 0, r.stdout)
        self.assertEqual(away.stat().st_mode & 0o777, 0o755)


class TestWgApplyTakesWholeValues(unittest.TestCase):
    def test_a_trailing_newline_is_not_a_name_a_key_or_an_address(self):
        wg = _load('packaging/remotepower-wg-apply', 'wg_apply_v804')
        key = 'A' * 43 + '='
        with mock.patch.object(wg, 'emit', lambda obj: None):
            self.assertEqual(wg.v_iface('rp-wg1'), 'rp-wg1')
            self.assertEqual(wg.v_cidr('fd00::1/64'), 'fd00::1/64')
            for fn, value in ((wg.v_iface, 'rp-wg1\n'), (wg.v_pubkey, key + '\n'),
                              (wg.v_cidr, 'fd00::1\n/64'), (wg.v_cidr, '10.0.0.1/²'),
                              (wg.v_cidr, '².0.0.1/24')):
                with self.subTest(value=value), self.assertRaises(SystemExit):
                    fn(value)


if __name__ == '__main__':
    unittest.main()
