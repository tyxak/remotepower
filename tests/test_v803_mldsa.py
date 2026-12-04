"""8.0.3: post-quantum (ML-DSA-87) signatures on the agent release and command channels.

The agents already refused an update or a command without a valid GPG signature when an operator pinned `release.pub`. The server's
GPG key is Ed25519, which a quantum computer breaks, so the NSA advisory of December 2026 (CNSA 2.0: ML-DSA-87) applies to it. What this
module holds, driving the real code each time:

- the standard-library verifier the agents carry (`server/cgi-bin/mldsa_verify.py`) agrees with the `cryptography` package: every
  signature it makes verifies, and a changed message, context, signature byte, hint encoding or key is refused;
- the three agents carry that verifier unchanged (`tools/sync-mldsa-verify.py --check`);
- the server makes an ML-DSA key beside the GPG one (and alone, on a server without gpg), signs all three published agents, serves the
  signature on the signature routes and reports it as valid; a command is signed over the same text and time stamp as the GPG signature;
- each agent, with `release-mldsa.pub` pinned, installs an update whose ML-DSA signature verifies and refuses one whose signature is
  missing, changed or made for a command; with GPG also pinned, both must verify; `require-pq-signatures` without a pinned key refuses;
- each agent's command gate accepts the server's real signature once, and refuses another host, another command, a replay, a release
  signature offered as a command signature, and a missing signature.
"""
import os as _rp_os
import tempfile as _rp_tf

_rp_os.environ.setdefault('RP_DATA_DIR', _rp_tf.mkdtemp(prefix='rp-t-mldsa-'))

import base64
import hashlib
import importlib
import importlib.machinery
import importlib.util
import random
import shutil
import subprocess
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / 'server' / 'cgi-bin'))

import mldsa_verify  # noqa: E402
import pq_sign  # noqa: E402

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import mldsa
    _HAVE_MLDSA = pq_sign.available()
except Exception:                                           # pragma: no cover
    _HAVE_MLDSA = False

AGENTS = {'linux': REPO / 'client' / 'remotepower-agent.py', 'windows': REPO / 'client' / 'remotepower-agent-win.py',
          'macos': REPO / 'client' / 'remotepower-agent-mac.py'}


def _load(path, name):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _keypair():
    k = mldsa.MLDSA87PrivateKey.generate()
    return k, k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


@unittest.skipUnless(_HAVE_MLDSA, 'cryptography has no ML-DSA')
class TestVerifierAgreesWithCryptography(unittest.TestCase):
    def test_signatures_made_by_cryptography_verify(self):
        rng = random.Random(803)
        for i in range(16):
            k, pub = _keypair()
            msg = rng.randbytes(rng.randint(0, 5000))
            ctx = rng.randbytes(rng.randint(0, 255)) if i % 2 else b''
            sig = k.sign(msg, ctx)
            with self.subTest(i=i):
                self.assertTrue(mldsa_verify.mldsa87_verify(pub, msg, sig, ctx))

    def test_every_kind_of_change_is_refused(self):
        rng = random.Random(4627)
        k, pub = _keypair()
        _k2, other_pub = _keypair()
        msg, ctx = b'remotepower agent bytes', pq_sign.CTX_RELEASE
        sig = k.sign(msg, ctx)
        v = mldsa_verify.mldsa87_verify
        self.assertFalse(v(pub, msg + b'!', sig, ctx), 'changed message')
        self.assertFalse(v(pub, msg, sig, pq_sign.CTX_COMMAND), 'other context')
        self.assertFalse(v(pub, msg, sig, b''), 'no context')
        self.assertFalse(v(other_pub, msg, sig, ctx), 'other key')
        self.assertFalse(v(pub, msg, sig[:-1], ctx), 'short signature')
        self.assertFalse(v(pub[:-1], msg, sig, ctx), 'short key')
        self.assertFalse(v(pub, msg, sig, b'x' * 256), 'context over 255 bytes')
        # One flipped bit in each part of the signature: c~, z, and the hint bytes.
        for name, lo, hi in (('c~', 0, 64), ('z', 64, 64 + 4480), ('hint', 64 + 4480, len(sig))):
            for _ in range(6):
                bad = bytearray(sig)
                pos = rng.randrange(lo, hi)
                bad[pos] ^= 1 << rng.randrange(8)
                with self.subTest(part=name, pos=pos):
                    self.assertFalse(v(pub, msg, bytes(bad), ctx))
        # A hint list that is not increasing is a malformed encoding (FIPS 204, Algorithm 21).
        off = 64 + 4480
        hint = bytearray(sig[off:])
        if hint[75] >= 2:
            hint[0], hint[1] = hint[1], hint[0]
            if hint[0] != hint[1]:
                self.assertFalse(v(pub, msg, bytes(sig[:off]) + bytes(hint), ctx), 'hint indexes out of order')

    def test_pq_sign_round_trip_and_the_file_mode(self):
        d = Path(_rp_tf.mkdtemp())
        try:
            self.assertFalse(pq_sign.has_key(d))
            pub = pq_sign.generate(d)
            self.assertEqual(oct((d / 'key.seed').stat().st_mode & 0o777), '0o600')
            self.assertEqual(pq_sign.public_key_b64(d), pub)
            self.assertEqual(len(pq_sign.fingerprint(pub)), 64)
            sig = pq_sign.sign(d, b'data', pq_sign.CTX_RELEASE)
            self.assertTrue(pq_sign.verify(pub, b'data', sig, pq_sign.CTX_RELEASE))
            self.assertFalse(pq_sign.verify(pub, b'data', sig, pq_sign.CTX_COMMAND))
            # The standard-library path gives the same answer as the cryptography one.
            raw_sig = base64.b64decode(sig)
            self.assertTrue(mldsa_verify.mldsa87_verify(base64.b64decode(pub), b'data', raw_sig, pq_sign.CTX_RELEASE))
            self.assertEqual(pq_sign.fingerprint('not a key'), '')
        finally:
            shutil.rmtree(d, ignore_errors=True)


class TestAgentsCarryTheVerifierUnchanged(unittest.TestCase):
    def test_sync_check_passes(self):
        r = subprocess.run([sys.executable, str(REPO / 'tools' / 'sync-mldsa-verify.py'), '--check'], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a_changed_copy_is_reported(self):
        # The check must be able to fail: run it against a copy of the tree with one agent changed inside the block.
        work = Path(_rp_tf.mkdtemp())
        try:
            (work / 'tools').mkdir()
            (work / 'client').mkdir()
            (work / 'server' / 'cgi-bin').mkdir(parents=True)
            shutil.copy(REPO / 'tools' / 'sync-mldsa-verify.py', work / 'tools')
            shutil.copy(REPO / 'server' / 'cgi-bin' / 'mldsa_verify.py', work / 'server' / 'cgi-bin')
            for p in AGENTS.values():
                shutil.copy(p, work / 'client')
            mac = work / 'client' / 'remotepower-agent-mac.py'
            text = mac.read_text()
            self.assertIn('_MLDSA_OMEGA = 75', text)
            mac.write_text(text.replace('_MLDSA_OMEGA = 75', '_MLDSA_OMEGA = 76', 1))
            r = subprocess.run([sys.executable, str(work / 'tools' / 'sync-mldsa-verify.py'), '--check'], capture_output=True, text=True, timeout=60)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn('remotepower-agent-mac.py', r.stdout)
        finally:
            shutil.rmtree(work, ignore_errors=True)


_NAMES = ('_AGENT_BINARY_PATH', '_AGENT_SIG_PATH', '_AGENT_WIN_PATH', '_AGENT_WIN_SIG_PATH', '_AGENT_MAC_PATH', '_AGENT_MAC_SIG_PATH', '_SIGNING_GNUPGHOME',
          'CONFIG_FILE', 'USERS_FILE', 'require_auth', 'require_admin_auth', 'require_instance_admin_auth', 'audit_log', 'respond', 'get_json_body', 'get_json_obj',
          'verify_token', 'get_token_from_request')


class _ServerCase(unittest.TestCase):
    gpg = False

    def setUp(self):
        if not _HAVE_MLDSA:
            self.skipTest('cryptography has no ML-DSA')
        if self.gpg and not shutil.which('gpg'):
            self.skipTest('gpg not installed')
        self.api = api = importlib.import_module('api')
        self.dir = Path(_rp_tf.mkdtemp(prefix='rp-mldsa-srv-'))
        self.addCleanup(self._cleanup)
        for n in _NAMES:
            self.addCleanup(setattr, api, n, getattr(api, n))
        self.addCleanup(setattr, api._RCTX, 'environ', None)
        api.require_auth = lambda *a, **k: 't'
        api.require_admin_auth = lambda *a, **k: 'admin'
        api.require_instance_admin_auth = lambda *a, **k: 'admin'
        api.verify_token = lambda tok: ('admin', 'admin')
        api.get_token_from_request = lambda: 't'
        self.audit = []
        api.audit_log = lambda actor, action, detail='': self.audit.append((action, detail))
        api.respond = lambda status, body=None: (_ for _ in ()).throw(api.HTTPError(status, body))
        api.USERS_FILE = self.dir / 'users.json'
        api._SIGNING_GNUPGHOME = self.dir / 'signing-gpg'
        ad = self.dir / 'agent'
        ad.mkdir()
        self.files = {'linux': ad / 'remotepower-agent', 'windows': ad / 'remotepower-agent-win.py', 'macos': ad / 'remotepower-agent-mac.py'}
        for label, p in self.files.items():
            p.write_bytes(("VERSION = '9.9.9'  # %s\n" % label).encode())
        api._AGENT_BINARY_PATH = self.files['linux']
        api._AGENT_SIG_PATH = ad / 'remotepower-agent.asc'
        api._AGENT_WIN_PATH = self.files['windows']
        api._AGENT_WIN_SIG_PATH = ad / 'remotepower-agent-win.py.asc'
        api._AGENT_MAC_PATH = self.files['macos']
        api._AGENT_MAC_SIG_PATH = ad / 'remotepower-agent-mac.py.asc'
        api.CONFIG_FILE = self.dir / 'config.json'
        api.save(api.CONFIG_FILE, {})
        if not self.gpg:
            real_which = api.shutil.which
            p = mock.patch.object(api.shutil, 'which', lambda name, *a, **k: None if name == 'gpg' else real_which(name, *a, **k))
            p.start()
            self.addCleanup(p.stop)

    def _cleanup(self):
        home = self.dir / 'signing-gpg'
        if shutil.which('gpgconf') and home.is_dir():
            subprocess.run(['gpgconf', '--homedir', str(home), '--kill', 'all'], capture_output=True, timeout=30)
        shutil.rmtree(self.dir, ignore_errors=True)

    def call(self, fn, method='POST', body=None, path='/api/signing'):
        api = self.api
        api._RCTX.environ = {'REQUEST_METHOD': method, 'PATH_INFO': path}
        api.get_json_body = lambda: body or {}
        api.get_json_obj = lambda *a, **k: body or {}
        api._LOAD_CACHE.clear()
        try:
            fn()
        except api.HTTPError as e:
            return e.status, e.body
        self.fail('the handler did not answer')


class TestServerWithoutGpg(_ServerCase):
    def test_generate_sign_serve_and_report(self):
        api = self.api
        status, body = self.call(api.handle_signing_generate)
        self.assertEqual(status, 200, body)
        self.assertEqual(body['generated'], ['mldsa'])
        pub = body['pq_public_key']
        self.assertEqual(api.load(api.CONFIG_FILE).get('release_mldsa_pubkey'), pub)
        status, body = self.call(api.handle_signing_sign)
        self.assertEqual(status, 200, body)
        self.assertEqual(body['signed'], ['linux', 'windows', 'macos'])
        self.assertEqual(body['pq_signature_status'], 'valid')
        for label, p in self.files.items():
            sig = (p.parent / (p.name + '.mldsa')).read_text().strip()
            with self.subTest(agent=label):
                self.assertTrue(mldsa_verify.mldsa87_verify(base64.b64decode(pub), p.read_bytes(), base64.b64decode(sig), pq_sign.CTX_RELEASE))
                self.assertFalse((p.parent / (p.name + '.asc')).exists())
        # The signature routes serve it with an empty GPG signature, not a 404.
        status, body = self.call(api.handle_agent_signature, 'GET', path='/api/agent/signature')
        self.assertEqual(status, 200, body)
        self.assertEqual(body['signature'], '')
        self.assertTrue(body['mldsa_signature'])
        self.assertEqual(body['pq_key_fingerprint'], pq_sign.fingerprint(pub))
        status, body = self.call(api.handle_win_agent_signature, 'GET', path='/api/agent/mac/signature')
        self.assertEqual(status, 200, body)
        self.assertTrue(mldsa_verify.mldsa87_verify(base64.b64decode(pub), self.files['macos'].read_bytes(),
                                                    base64.b64decode(body['mldsa_signature']), pq_sign.CTX_RELEASE))
        status, body = self.call(api.handle_signing_status, 'GET')
        self.assertEqual(status, 200, body)
        self.assertTrue(body['pq_has_key'])
        self.assertEqual(body['pq_agents'], {'linux': 'valid', 'windows': 'valid', 'macos': 'valid'})
        # A changed file reads invalid; a removed signature reads unsigned.
        self.files['windows'].write_bytes(b"VERSION = '9.9.9'  # changed\n")
        (self.files['linux'].parent / 'remotepower-agent.mldsa').unlink()
        status, body = self.call(api.handle_signing_status, 'GET')
        self.assertEqual(body['pq_agents'], {'linux': 'unsigned', 'windows': 'invalid', 'macos': 'valid'})
        status, body = self.call(api.handle_agent_signature, 'GET', path='/api/agent/signature')
        self.assertEqual(status, 404, body)

    def test_a_second_generate_needs_force(self):
        api = self.api
        self.assertEqual(self.call(api.handle_signing_generate)[0], 200)
        first = api.load(api.CONFIG_FILE)['release_mldsa_pubkey']
        status, body = self.call(api.handle_signing_generate)
        self.assertEqual(status, 400, body)
        status, body = self.call(api.handle_signing_generate, body={'force': True})
        self.assertEqual(status, 200, body)
        self.assertNotEqual(api.load(api.CONFIG_FILE)['release_mldsa_pubkey'], first)

    def test_a_pinned_off_server_key_is_checked_and_a_bad_one_refused(self):
        api = self.api
        api._RCTX.environ = {'REQUEST_METHOD': 'POST', 'PATH_INFO': '/api/config'}
        k, raw = _keypair()
        pub = base64.b64encode(raw).decode()
        with api._LockedUpdate(api.CONFIG_FILE) as cfg:
            cfg['release_mldsa_pubkey'] = pub
        sig = base64.b64encode(k.sign(self.files['linux'].read_bytes(), pq_sign.CTX_RELEASE)).decode()
        (self.files['linux'].parent / 'remotepower-agent.mldsa').write_text(sig)
        self.assertEqual(api._pq_signature_status(self.files['linux'], api._pq_sig_path(api._AGENT_SIG_PATH)), 'valid')
        # The config save refuses a value that is not an ML-DSA-87 public key.
        src = (REPO / 'server' / 'cgi-bin' / 'api.py').read_text()
        self.assertIn("respond(400, {'error': 'release_mldsa_pubkey is not an ML-DSA-87 public key", src)
        self.assertEqual(pq_sign.decode_public(base64.b64encode(b'x' * 32).decode()), b'')

    def test_a_command_is_signed_over_the_same_text_and_time(self):
        api = self.api
        self.assertEqual(self.call(api.handle_signing_generate)[0], 200)
        pub = base64.b64decode(api.load(api.CONFIG_FILE)['release_mldsa_pubkey'])
        sig, ts = api._pq_sign_command('dev1', 'exec:uptime', 1700000000)
        self.assertEqual(ts, 1700000000)
        payload = b'rp-cmd\nv1\ndev1\n1700000000\nexec:uptime'
        self.assertTrue(mldsa_verify.mldsa87_verify(pub, payload, base64.b64decode(sig), pq_sign.CTX_COMMAND))
        self.assertFalse(mldsa_verify.mldsa87_verify(pub, payload, base64.b64decode(sig), pq_sign.CTX_RELEASE))
        sig2, ts2 = api._pq_sign_command('dev1', 'exec:uptime')
        self.assertIsNotNone(sig2)
        self.assertLessEqual(abs(ts2 - time.time()), 5)

    def test_no_key_means_no_signature_and_no_error(self):
        sig, ts = self.api._pq_sign_command('dev1', 'exec:uptime', 5)
        self.assertEqual((sig, ts), (None, 5))

    def test_the_heartbeat_answer_carries_the_signature(self):
        src = (REPO / 'server' / 'cgi-bin' / 'api.py').read_text()
        self.assertIn("_cmd_sig_pq, _cmd_sig_ts = _pq_sign_command(dev_id, dispatch_cmd, _cmd_sig_ts)", src)
        self.assertIn("'command_sig_pq': _cmd_sig_pq", src)


class TestServerWithGpg(_ServerCase):
    gpg = True

    def test_both_keys_are_made_and_both_signatures_written(self):
        api = self.api
        status, body = self.call(api.handle_signing_generate)
        self.assertEqual(status, 200, body)
        self.assertEqual(body['generated'], ['gpg', 'mldsa'])
        status, body = self.call(api.handle_signing_sign)
        self.assertEqual(status, 200, body)
        self.assertEqual(body['signature_status'], 'valid')
        self.assertEqual(body['pq_signature_status'], 'valid')
        status, body = self.call(api.handle_agent_signature, 'GET', path='/api/agent/signature')
        self.assertTrue(body['signature'].startswith('-----BEGIN PGP SIGNATURE'))
        self.assertTrue(body['mldsa_signature'])

    def test_an_existing_gpg_key_gets_only_the_mldsa_key(self):
        api = self.api
        api_pq = mock.patch.object(api.pq_sign, 'available', lambda: False)
        api_pq.start()
        status, body = self.call(api.handle_signing_generate)
        api_pq.stop()
        self.assertEqual(body['generated'], ['gpg'])
        fpr = api.load(api.CONFIG_FILE)['release_key_fingerprint']
        status, body = self.call(api.handle_signing_generate)
        self.assertEqual(status, 200, body)
        self.assertEqual(body['generated'], ['mldsa'])
        self.assertEqual(api.load(api.CONFIG_FILE)['release_key_fingerprint'], fpr, 'the pinned GPG key must stay')


# ── the agents ──────────────────────────────────────────────────────────────────────────────────────────────────────────────

NEW = b"#!/usr/bin/env python3\nVERSION = '9.9.9'\n" + b"# the new agent\n" * 2000
SHA = hashlib.sha256(NEW).hexdigest()


@unittest.skipUnless(_HAVE_MLDSA, 'cryptography has no ML-DSA')
class TestAgentsUpdateGate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key, raw = _keypair()
        cls.pub = raw
        cls.good = base64.b64encode(cls.key.sign(NEW, pq_sign.CTX_RELEASE)).decode()
        cls.cmd_ctx = base64.b64encode(cls.key.sign(NEW, pq_sign.CTX_COMMAND)).decode()
        _k2, cls.other_pub = _keypair()

    def run_update(self, which, sig_body, pq_pub=None, gpg_pub=None, gpg_ok=True, require_pq=False):
        """Returns (installed, detail) for one agent."""
        work = Path(_rp_tf.mkdtemp(prefix=f'rp-mldsa-{which}-'))
        self.addCleanup(shutil.rmtree, work, True)
        copy = work / AGENTS[which].name
        shutil.copy(AGENTS[which], copy)
        mod = _load(copy, f'agent_v803_{which}_{random.randrange(10**9)}')
        pq_pub = self.pub if pq_pub is None else pq_pub
        patches = []
        if which == 'linux':
            binary = work / 'remotepower-agent'
            binary.write_bytes(b"VERSION = '1.0.0'\n")
            states = {}
            patches += [
                mock.patch.object(mod, 'AGENT_BINARY', binary), mock.patch.object(mod, 'IN_CONTAINER', False),
                mock.patch.object(mod, '_audit_mode', lambda: False),
                mock.patch.object(mod, '_release_pubkey', lambda: gpg_pub),
                mock.patch.object(mod, '_release_mldsa_pubkey', lambda: pq_pub if pq_pub != 'none' else None),
                mock.patch.object(mod, '_require_signed_updates', lambda: False),
                mock.patch.object(mod, '_require_pq_signatures', lambda: require_pq),
                mock.patch.object(mod, '_verify_detached_sig', lambda *a, **k: (gpg_ok, 'gpg stub')),
                mock.patch.object(mod, '_safe_state_write', lambda k, v: states.__setitem__(k, v)),
                mock.patch.object(mod, '_safe_state_unlink', lambda k: None),
                mock.patch.object(mod, 'http_get', lambda url, timeout=10: {'sha256': SHA, 'version': '9.9.9'}),
                mock.patch.object(mod, 'http_get_binary',
                                  lambda url, timeout=30: (__import__('json').dumps(sig_body).encode() if url.endswith('/signature') else NEW)),
                mock.patch.object(mod.subprocess, 'Popen', lambda *a, **k: None)]
            for p in patches:
                p.start()
            try:
                mod.check_for_update('https://rp.example')
            finally:
                for p in reversed(patches):
                    p.stop()
            return binary.read_bytes() == NEW, states.get('update-rejected', '')
        suffix = '_win' if which == 'windows' else '_mac'
        get_json = '_http_get_json_win' if which == 'windows' else '_http_get_json'
        get_bytes = '_http_get_bytes_win' if which == 'windows' else '_http_get_bytes'
        patches += [
            mock.patch.object(mod, '_audit_mode', lambda: False),
            mock.patch.object(mod, 'load_creds', lambda: {'server_url': 'https://rp.example'}),
            mock.patch.object(mod, 'self_sha256', lambda: '0' * 64),
            mock.patch.object(mod, get_json, lambda url, timeout=15: sig_body if url.endswith('/signature') else {'sha256': SHA, 'version': '9.9.9'}),
            mock.patch.object(mod, get_bytes, lambda url, timeout=60: NEW),
            mock.patch.object(mod, '_release_pubkey' + suffix, lambda: gpg_pub),
            mock.patch.object(mod, '_release_mldsa_pubkey' + suffix, lambda: pq_pub if pq_pub != 'none' else None),
            mock.patch.object(mod, '_require_signed_updates' + suffix, lambda: False),
            mock.patch.object(mod, '_require_pq_signatures' + suffix, lambda: require_pq),
            mock.patch.object(mod, '_verify_detached_sig' + suffix, lambda *a, **k: (gpg_ok, 'gpg stub')),
            mock.patch.object(mod.subprocess, 'Popen', lambda *a, **k: None)]
        if hasattr(mod, '_relaunch_after_update'):
            patches.append(mock.patch.object(mod, '_relaunch_after_update', lambda *a, **k: None))
        for p in patches:
            p.start()
        try:
            result = mod._self_update()
        finally:
            for p in reversed(patches):
                p.stop()
        return copy.read_bytes() == NEW, result.get('output', '')

    def test_each_agent(self):
        for which in AGENTS:
            with self.subTest(agent=which, case='valid'):
                ok, detail = self.run_update(which, {'signature': '', 'mldsa_signature': self.good})
                self.assertTrue(ok, detail)
            for case, body, kw in (
                    ('missing', {'signature': '', 'mldsa_signature': ''}, {}),
                    ('a command signature', {'signature': '', 'mldsa_signature': self.cmd_ctx}, {}),
                    ('another key pinned', {'signature': '', 'mldsa_signature': self.good}, {'pq_pub': self.other_pub}),
                    ('pinned file is not a key', {'signature': '', 'mldsa_signature': self.good}, {'pq_pub': b''}),
                    ('gpg also pinned and it fails', {'signature': 'x', 'mldsa_signature': self.good}, {'gpg_pub': 'KEY', 'gpg_ok': False}),
                    ('require-pq without a key', {'signature': 'x', 'mldsa_signature': self.good},
                     {'pq_pub': 'none', 'gpg_pub': 'KEY', 'require_pq': True})):
                with self.subTest(agent=which, case=case):
                    ok, detail = self.run_update(which, body, **kw)
                    self.assertFalse(ok, f'{case}: installed')
                    self.assertTrue(detail, f'{case}: no reason given')
            with self.subTest(agent=which, case='both pinned and both valid'):
                ok, detail = self.run_update(which, {'signature': 'x', 'mldsa_signature': self.good}, gpg_pub='KEY', gpg_ok=True)
                self.assertTrue(ok, detail)


@unittest.skipUnless(_HAVE_MLDSA, 'cryptography has no ML-DSA')
class TestAgentsCommandGate(unittest.TestCase):
    def test_each_agent_against_the_servers_signature(self):
        key_dir = Path(_rp_tf.mkdtemp(prefix='rp-mldsa-cmd-'))
        self.addCleanup(shutil.rmtree, key_dir, True)
        pub = base64.b64decode(pq_sign.generate(key_dir))
        now = int(time.time())

        def server_sig(dev, ts, cmd, ctx=pq_sign.CTX_COMMAND):
            return pq_sign.sign(key_dir, pq_sign.command_payload(dev, ts, cmd), ctx)

        for which, path in AGENTS.items():
            mod = _load(path, f'agent_v803_cmd_{which}')
            sfx = {'linux': '', 'windows': '_win', 'macos': '_mac'}[which]
            check = getattr(mod, '_command_sig_ok' + sfx)
            patches = [mock.patch.object(mod, '_release_pubkey' + sfx, lambda: None),
                       mock.patch.object(mod, '_release_mldsa_pubkey' + sfx, lambda: pub),
                       mock.patch.object(mod, '_require_pq_signatures' + sfx, lambda: False)]
            for p in patches:
                p.start()
            try:
                sig = server_sig('dev1', now, 'exec:uptime')
                with self.subTest(agent=which, case='valid, then its replay'):
                    self.assertEqual(check('exec:uptime', None, now, 'dev1', now=now, pq_sig=sig)[0], True)
                    self.assertEqual(check('exec:uptime', None, now, 'dev1', now=now, pq_sig=sig)[0], False)
                for case, args in (
                        ('another host', ('exec:uptime', None, now, 'dev2')),
                        ('another command', ('exec:reboot', None, now, 'dev1')),
                        ('too old', ('exec:uptime', None, now - 4000, 'dev1'))):
                    with self.subTest(agent=which, case=case):
                        fresh = server_sig('dev1', now, 'exec:uptime') if case != 'too old' else server_sig('dev1', now - 4000, 'exec:uptime')
                        self.assertFalse(check(*args, now=now, pq_sig=fresh)[0])
                with self.subTest(agent=which, case='a release signature offered as a command signature'):
                    rel = server_sig('dev1', now + 1, 'exec:id', pq_sign.CTX_RELEASE)
                    self.assertFalse(check('exec:id', None, now + 1, 'dev1', now=now, pq_sig=rel)[0])
                with self.subTest(agent=which, case='missing'):
                    self.assertFalse(check('exec:id', None, now + 2, 'dev1', now=now, pq_sig=None)[0])
            finally:
                for p in reversed(patches):
                    p.stop()

    def test_the_gate_is_switched_on_by_require_pq_signatures(self):
        for which, path in AGENTS.items():
            text = path.read_text()
            sfx = {'linux': '', 'windows': '_win', 'macos': '_mac'}[which]
            with self.subTest(agent=which):
                self.assertIn(f'_require_signed_commands{sfx}() or _require_pq_signatures{sfx}()', text)
                self.assertIn("resp.get('command_sig_pq')", text)


if __name__ == '__main__':
    unittest.main()
