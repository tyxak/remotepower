#!/usr/bin/env python3
"""The asyncssh the installers ask for is the first release without the 2026 advisories, and the version gates are run, not read.

asyncssh below 2.24.0 freezes its whole event loop when the other end of a channel open sends a maximum packet size of 0 (CVE-2026-62949, CVSS 6.5). Both daemons are
affected: the SSH gateway is a server that any signed-in user can freeze, and the web terminal is a client that a managed host can freeze without credentials. 2.23.1
and earlier also carry an scp path traversal and an AuthorizedKeysFile `%u` traversal; the gateway turns scp off and uses neither, so those two do not apply here.
The floor was 2.14.2 (Terrapin and the rogue-session flaws), which let pip keep any older asyncssh that was already installed, because a bare `>=` is satisfied by what is there.

What is held, and how:

  * each installer's version gate is extracted from the script and run against a stand-in `asyncssh` of every interesting version, so a gate that is wrong in either
    direction fails here (the older tests compared a copy of the rule written in Python with a source string);
  * no install line that names asyncssh asks for the old floor first: the old floor is allowed only as the fallback of a `||` chain (a Python 3.9 host cannot install 2.24.0, which needs 3.10);
  * the image names the new floor for asyncssh and for cryptography (50.0.0 closes the PKCS#7 decryption oracle CVE-2026-69247 and the path-building and bundled-OpenSSL advisories before it).

The daemons keep their own, lower floor on purpose (the gateway refuses to start below 2.14.2, the web terminal warns): turning an advisory into an outage on a host whose distro ships an
older asyncssh is worse than the advisory, so the installers raise the library and the daemons only stop at the flaws an attacker on the network path can use.
"""
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent

_VERSIONS = {
    '2.14.1': (False, False),     # (what the daemon starts on, the release without the 2026 advisories)
    '2.14.2': (True, False),
    '2.21.1': (True, False),      # the newest a Python 3.9 host can install
    '2.23.1': (True, False),
    '2.24.0': (True, True),
    '2.24.1': (True, True),
    '2.25.0': (True, True),
    '3.0.0': (True, True),
}


def _text(rel):
    p = _ROOT / rel
    return p.read_text(encoding='utf-8') if p.is_file() else None


def _function(text, name):
    """The source of shell function `name`: a one-line definition, or the lines up to the closing brace on a line of its own."""
    m = re.search(r'^[ \t]*' + re.escape(name) + r'\(\)[ \t]*\{[^\n]*\}[ \t]*$', text, re.M)
    if m:
        return m.group(0)
    m = re.search(r'^[ \t]*' + re.escape(name) + r'\(\)[ \t]*\{[ \t]*\n.*?^[ \t]*\}[ \t]*$', text, re.S | re.M)
    if not m:
        raise AssertionError(f'function {name} is not in the script: has the gate been renamed?')
    return m.group(0)


class _Stub:
    """A directory holding a stand-in asyncssh of one version and an empty websockets, first on PYTHONPATH."""

    def __init__(self, version=None):
        self.dir = tempfile.TemporaryDirectory(prefix='rp-asyncssh-stub-')
        d = Path(self.dir.name)
        (d / 'websockets.py').write_text('')
        if version is not None:
            (d / 'asyncssh.py').write_text(f"__version__ = {version!r}\n")
        else:
            # "Not installed": a module of the name that cannot be imported, so a copy of asyncssh further along the path (this machine has one) is not reached.
            (d / 'asyncssh.py').write_text("raise ImportError('asyncssh is not installed')\n")

    def run(self, shell):
        env = dict(os.environ, PYTHONPATH=self.dir.name, PYTHONDONTWRITEBYTECODE='1')
        # -I would drop PYTHONPATH, and the scripts do not use it; a path that holds no real asyncssh is what makes the stand-in the only one.
        return subprocess.run(['bash', '-c', shell], env=env, capture_output=True, text=True, timeout=60).returncode

    def close(self):
        self.dir.cleanup()


def _real_asyncssh_is_hidden():
    """The stand-in must be the module the gate sees. A real asyncssh earlier on sys.path would answer instead and the matrix would measure this machine."""
    s = _Stub('9.9.9')
    try:
        r = subprocess.run(['python3', '-c', 'import asyncssh; print(asyncssh.__version__)'],
                           env=dict(os.environ, PYTHONPATH=s.dir.name), capture_output=True, text=True, timeout=60)
        return r.stdout.strip() == '9.9.9'
    finally:
        s.close()


class TestTheInstallersGatesAreRun(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if _text('packaging/install-sshgw.sh') is None:
            raise unittest.SkipTest('installers are not in this tree')
        if not _real_asyncssh_is_hidden():
            raise AssertionError('a real asyncssh comes before PYTHONPATH: the stand-in would not be the module under test')

    def _matrix(self, shell_for, which, label):
        for version, expected in sorted(_VERSIONS.items()):
            with self.subTest(script=label, version=version):
                s = _Stub(version)
                try:
                    self.assertEqual(s.run(shell_for(which)) == 0, expected[which], f'{label} {version}')
                finally:
                    s.close()

    def test_the_gateway_installer_has_both_floors(self):
        text = _text('packaging/install-sshgw.sh')
        defs = '\n'.join(_function(text, n) for n in ('asyncssh_at_least', 'deps_ok', 'fixed_ok'))
        self._matrix(lambda w: defs + '\n' + ('fixed_ok' if w else 'deps_ok'), 0, 'install-sshgw.sh deps_ok')
        self._matrix(lambda w: defs + '\n' + ('fixed_ok' if w else 'deps_ok'), 1, 'install-sshgw.sh fixed_ok')

    def test_the_web_terminal_installer_gate(self):
        defs = _function(_text('packaging/install-webterm.sh'), '_asyncssh_ok')
        self._matrix(lambda w: defs + '\n_asyncssh_ok', 1, 'install-webterm.sh _asyncssh_ok')

    def test_the_server_installers_gateway_gate(self):
        defs = _function(_text('install-server.sh'), '_asyncssh_fixed')
        self._matrix(lambda w: defs + '\n_asyncssh_fixed', 1, 'install-server.sh _asyncssh_fixed')

    def test_a_missing_library_fails_every_gate(self):
        """No asyncssh at all is not "old enough to pass"."""
        s = _Stub(None)
        try:
            text_sshgw = _text('packaging/install-sshgw.sh')
            defs = '\n'.join(_function(text_sshgw, n) for n in ('asyncssh_at_least', 'deps_ok', 'fixed_ok'))
            gates = [defs + '\ndeps_ok', defs + '\nfixed_ok',
                     _function(_text('packaging/install-webterm.sh'), '_asyncssh_ok') + '\n_asyncssh_ok',
                     _function(_text('install-server.sh'), '_asyncssh_fixed') + '\n_asyncssh_fixed']
            for g in gates:
                self.assertNotEqual(s.run(g), 0, g[-40:])
        finally:
            s.close()


class TestNoInstallLineAsksForTheOldFloorFirst(unittest.TestCase):
    """Population: every file that can carry a pip line for asyncssh, found by walking the install paths of the tree."""

    def _files(self):
        out = []
        for pattern in ('install*.sh', 'deploy-server.sh', 'packaging/*.sh', 'docker/*.sh', 'Dockerfile*', 'server/conf/*.service', 'packaging/aur/*/PKGBUILD'):
            out.extend(sorted(_ROOT.glob(pattern)))
        return out

    def test_the_old_floor_appears_only_as_a_fallback(self):
        files = self._files()
        self.assertGreaterEqual(len(files), 12, 'the install paths were not found')
        lines_seen = 0
        offenders = []
        for f in files:
            for no, line in enumerate(f.read_text(encoding='utf-8', errors='replace').splitlines(), 1):
                if 'asyncssh>=' not in line or 'pip' not in line:
                    continue
                if re.match(r'\s*#', line) and 'pip3 install' not in line and 'pip install' not in line:
                    continue
                lines_seen += 1
                specs = re.findall(r"asyncssh>=([0-9.]+)", line)
                # A fallback sits after `||` (continuing a chain started on an earlier line) or is the second spec of a chain on one line.
                if specs and specs[0] == '2.14.2' and not line.lstrip().startswith('||'):
                    offenders.append(f'{f.relative_to(_ROOT)}:{no}: {line.strip()[:110]}')
        self.assertGreaterEqual(lines_seen, 6, 'too few pip lines for asyncssh were found: the scan measures nothing')
        self.assertEqual(offenders, [], 'an install line asks for asyncssh>=2.14.2 first; the target is >=2.24.0')

    def test_the_image_names_the_new_floors(self):
        df = _text('Dockerfile')
        pip = re.search(r"pip install --no-cache-dir ([^\n]+?)(?: && | \\\n)", df)
        self.assertTrue(pip)
        self.assertIn("asyncssh>=2.24.0", pip.group(1))
        self.assertIn("cryptography>=50.0.0", pip.group(1))
        self.assertNotIn("cryptography>=44", df)


if __name__ == '__main__':
    unittest.main()
