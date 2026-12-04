"""8.0.3: the post-quantum readiness view on the Release Signing page.

- each of the three agents reports which update and command keys it pins (names only), through its real helpers;
- a real heartbeat stores the names it knows and drops the rest; an old agent sends nothing and the host reads "not reported";
- `pqc_handlers.readiness` counts hosts by pinned keys, sshd and OpenSSL, and TLS targets by hybrid key exchange, and lists the
  ones to act on;
- the route answers an administrator, refuses a viewer, and sits under /api/signing, so a tenant's principal never reaches it.
"""
import sys as _rp_sys, pathlib as _rp_pl  # noqa: E402
_rp_sys.path.insert(0, str(_rp_pl.Path(__file__).resolve().parent))
import importlib.machinery
import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("RP_DATA_DIR", tempfile.mkdtemp())
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'server' / 'cgi-bin'))

import api              # noqa: E402
import route_tables     # noqa: E402

AGENTS = {'': ROOT / 'client' / 'remotepower-agent.py', '_win': ROOT / 'client' / 'remotepower-agent-win.py',
          '_mac': ROOT / 'client' / 'remotepower-agent-mac.py'}


def _load(path, name):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class TestAgentsReportPins(unittest.TestCase):
    def test_each_agent(self):
        for sfx, path in AGENTS.items():
            mod = _load(path, f'agent_v803_pins{sfx or "_linux"}')
            f = getattr(mod, '_release_pins' + sfx)
            cases = (
                ((None, None, False, False, False), ''),
                (('KEY', b'x' * 2592, False, False, True), 'gpg,mldsa,require-pq'),
                ((None, b'', True, True, False), 'mldsa-unusable,require-signed-updates,require-signed-commands'),
            )
            for (gpg, pq, rsu, rsc, rpq), want in cases:
                with self.subTest(agent=sfx or 'linux', want=want), \
                        mock.patch.object(mod, '_release_pubkey' + sfx, lambda g=gpg: g), \
                        mock.patch.object(mod, '_release_mldsa_pubkey' + sfx, lambda p=pq: p), \
                        mock.patch.object(mod, '_require_signed_updates' + sfx, lambda v=rsu: v), \
                        mock.patch.object(mod, '_require_signed_commands' + sfx, lambda v=rsc: v), \
                        mock.patch.object(mod, '_require_pq_signatures' + sfx, lambda v=rpq: v):
                    self.assertEqual(f(), want)
            self.assertIn("'agent_release_pins'", path.read_text(), 'the heartbeat sends it')


class TestHeartbeatStoresPins(unittest.TestCase):
    def setUp(self):
        self._orig = {k: getattr(api, k) for k in ('respond', 'method', 'get_json_body')}
        api.save(api.DEVICES_FILE, {'rp1': {'id': 'rp1', 'name': 'web01', 'token': 'tok', 'poll_interval': 60}})
        api._invalidate_load_cache(api.DEVICES_FILE)

    def tearDown(self):
        for k, v in self._orig.items():
            setattr(api, k, v)

    def beat(self, extra):
        api.method = lambda: 'POST'
        api.get_json_body = lambda: dict({'device_id': 'rp1', 'token': 'tok'}, **extra)
        api.respond = lambda status, body: (_ for _ in ()).throw(api.HTTPError(status, body))
        try:
            api.handle_heartbeat()
        except (api.HTTPError, SystemExit):
            pass
        api._invalidate_load_cache(api.DEVICES_FILE)
        return (api.load(api.DEVICES_FILE) or {}).get('rp1') or {}

    def test_known_names_kept_unknown_dropped(self):
        dev = self.beat({'agent_release_pins': 'require-pq,gpg,<b>,mldsa'})
        self.assertEqual(dev['agent_release_pins'], 'gpg,mldsa,require-pq')

    def test_nothing_pinned_and_an_old_agent(self):
        self.assertEqual(self.beat({'agent_release_pins': ''})['agent_release_pins'], '')
        dev = self.beat({})
        self.assertEqual(dev.get('agent_release_pins'), '', 'a beat without the field keeps what was reported')


class TestReadiness(unittest.TestCase):
    def test_counts_and_rows(self):
        mod = api.pqc_handlers_mod
        devices = {
            'a': {'name': 'alpha', 'agent_release_pins': 'gpg,mldsa,require-pq',
                  'sysinfo': {'ssh_config': {'kex_algorithms': 'mlkem768x25519-sha256'}, 'openssl_version': '3.5.0'}},
            'b': {'name': 'bravo', 'agent_release_pins': 'gpg',
                  'sysinfo': {'ssh_config': {'openssh_version': '8.9p1'}, 'openssl_version': '3.0.2'}},
            'c': {'name': 'charlie', 'agent_release_pins': '', 'sysinfo': {}},
            'd': {'name': 'delta', 'sysinfo': {}},
        }
        targets = {'t1': {'host': 'www.example.com', 'port': 443}, 't2': {'host': 'mail.example.com', 'port': 25}, 't3': {'host': 'x', 'port': 1}}
        results = {'t1': {'pq_kex': 'yes', 'kex_group': 'X25519MLKEM768'}, 't2': {'pq_kex': 'no', 'kex_group': 'X25519'}}
        r = mod.readiness(devices, targets, results, {'mldsa_key': True})
        h = r['hosts']
        self.assertEqual(h['total'], 4)
        self.assertEqual(h['update_keys'], {'mldsa': 1, 'gpg': 1, 'none': 1, 'not_reported': 1})
        self.assertEqual(h['require_pq'], 1)
        self.assertEqual(h['ssh_pq_kex'], {'yes': 1, 'no': 1, 'unknown': 2})
        self.assertEqual(h['openssl_mlkem'], {'yes': 1, 'no': 1, 'unknown': 2})
        self.assertEqual([x['name'] for x in r['host_rows']], ['bravo', 'charlie', 'delta'], 'alpha is ready')
        self.assertEqual(r['tls'], {'total': 3, 'yes': 1, 'no': 1, 'unknown': 1})
        self.assertEqual([x['id'] for x in r['tls_rows']], ['t2', 't3'])


class TestRoute(unittest.TestCase):
    def setUp(self):
        self._orig = {k: getattr(api, k) for k in ('verify_token', 'get_token_from_request', 'respond')}
        self.addCleanup(lambda: [setattr(api, k, v) for k, v in self._orig.items()])
        self.addCleanup(setattr, api._RCTX, 'environ', None)
        api._RCTX.environ = {'REQUEST_METHOD': 'GET', 'PATH_INFO': '/api/signing/pq-readiness'}
        api.get_token_from_request = lambda: 't'
        api.respond = lambda status, body=None: (_ for _ in ()).throw(api.HTTPError(status, body))

    def call(self, role):
        api.verify_token = lambda tok: ('someone', role)
        try:
            api.handle_pq_readiness()
        except api.HTTPError as e:
            return e.status, e.body
        self.fail('no answer')

    def test_admin_gets_it_viewer_does_not(self):
        status, body = self.call('admin')
        self.assertEqual(status, 200, body)
        for k in ('signing', 'hosts', 'host_rows', 'tls', 'tls_rows'):
            self.assertIn(k, body)
        self.assertIn('server_openssl_mlkem', body['signing'])
        status, _ = self.call('viewer')
        self.assertEqual(status, 403)

    def test_under_the_operator_organisation_prefix(self):
        self.assertIn(('GET', '/api/signing/pq-readiness'), route_tables.exact_routes())
        self.assertTrue(route_tables.operator_org_covers('/api/signing/pq-readiness'))


if __name__ == '__main__':
    unittest.main()
