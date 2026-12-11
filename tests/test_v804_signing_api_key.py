"""8.0.4: an API key cannot do what the signing page asks a password for. The check was `if the actor has a password hash`, and a
key's actor is a label with no account, so a key replaced the release key, signed the published agents and switched signing off."""
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v804-sk-'))
_CGI = Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'
sys.path.insert(0, str(_CGI))
_spec = importlib.util.spec_from_file_location('api_v804_sk', _CGI / 'api.py')
api = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api)

KEY = 'k' * 40


class _Case(unittest.TestCase):
    def setUp(self):
        api.save(api.USERS_FILE, {'alice': {'role': 'admin', 'password_hash': api.hash_password('correct horse battery')}})
        api.save(api.APIKEYS_FILE, {'k1': {'key_hash': api._apikey_hash(KEY), 'user': 'ci', 'name': 'ci', 'role': 'admin', 'active': True}})
        self.addCleanup(setattr, api._RCTX, 'environ', None)

    def post(self, path, body, token, method='POST'):
        raw = json.dumps(body).encode()
        api._RCTX.environ = {'REQUEST_METHOD': method, 'PATH_INFO': path, 'HTTP_X_TOKEN': token, 'REMOTE_ADDR': '127.0.0.1',
                             'CONTENT_TYPE': 'application/json', 'CONTENT_LENGTH': str(len(raw))}
        api._LOAD_CACHE.clear() if hasattr(api._LOAD_CACHE, 'clear') else None
        with mock.patch.object(api.sys, 'stdin', io.TextIOWrapper(io.BytesIO(raw))), \
             mock.patch.object(api.pq_sign, 'available', lambda: True), mock.patch.object(api.pq_sign, 'has_key', lambda d: True), \
             mock.patch.object(api.shutil, 'which', lambda n: None):
            try:
                api.main()
            except api.HTTPError as e:
                return e.status, e.body
        return None, None


class TestAKeyIsRefused(_Case):
    def test_replace_sign_and_switch_off(self):
        for path, body in (('/api/signing/generate', {'force': True}), ('/api/signing/sign', {}), ('/api/signing/toggle', {'enabled': False})):
            with self.subTest(path=path):
                status, answer = self.post(path, body, KEY)
                self.assertEqual(status, 403, answer)
                self.assertIn('signed-in', answer['error'])

    def test_switching_on_stays_open_to_a_key(self):
        self.assertEqual(self.post('/api/signing/toggle', {'enabled': True}, KEY)[0], 200)


class TestTheOtherPasswordPromptsRefuseAKey(_Case):
    """Every other place that asks "who are you again": a key, with no password to give or a wrong one, gets none of them. The
    key's label is tried as a name of nobody and as the name of a real account."""

    CALLS = (('POST', '/api/users/passwd', {'username': 'alice', 'new_password': 'an0ther long passphrase', 'old_password': ''}),
             ('POST', '/api/totp/recovery-codes', {'password': ''}), ('POST', '/api/totp/disable', {'password': ''}),
             ('DELETE', '/api/audit-log', {'password': ''}), ('POST', '/api/webterm/auth', {'device_id': 'web01', 'admin_password': 'x'}),
             ('POST', '/api/sshgw/keys', {'public_key': 'ssh-ed25519 AAAA', 'password': ''}))

    def test_nothing_changes(self):
        api.save(api.DEVICES_FILE, {'web01': {'name': 'web01', 'token': 't1'}})
        api.save(api.CONFIG_FILE, {**(api.load(api.CONFIG_FILE) or {}), 'sshgw_enabled': True})
        for label in ('ci', 'alice'):
            api.save(api.APIKEYS_FILE, {'k1': {'key_hash': api._apikey_hash(KEY), 'user': label, 'name': label, 'role': 'admin', 'active': True}})
            before = api.load(api.USERS_FILE)
            for method, path, body in self.CALLS:
                with self.subTest(label=label, path=path):
                    status, answer = self.post(path, body, KEY, method)
                    self.assertIn(status, (400, 401, 403, 404, 429), answer)
            self.assertEqual(api.load(api.USERS_FILE)['alice']['password_hash'], before['alice']['password_hash'])


if __name__ == '__main__':
    unittest.main()
