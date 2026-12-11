#!/usr/bin/env python3
"""8.0.4: replacing the server's signing key asks for the administrator's password, as signing the release does. Making the first
key replaces nothing and asks for none.
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-gaps-sign-'))
_TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_TESTS.parent / 'server' / 'cgi-bin'))

import test_v803_mldsa as base  # noqa: E402


class TestReplacingTheKey(base._ServerCase):

    def setUp(self):
        super().setUp()
        api = self.api
        saved = (api.require_instance_admin_auth, api.reauth_check)
        self.addCleanup(lambda: (setattr(api, 'require_instance_admin_auth', saved[0]), setattr(api, 'reauth_check', saved[1])))
        api.require_instance_admin_auth = lambda *a, **k: 'admin'
        api.reauth_check = lambda user, password=None, stored_hash=None, *a, **k: password == 'right'
        api.save(api.USERS_FILE, {'admin': {'role': 'admin', 'password_hash': 'a-hash'}})

    def key(self):
        self.api._LOAD_CACHE.clear()
        return (self.api.load(self.api.CONFIG_FILE) or {}).get('release_mldsa_pubkey')

    def test_the_first_key_asks_for_nothing(self):
        status, body = self.call(self.api.handle_signing_generate)
        self.assertEqual(status, 200, body)

    def test_force_without_the_password_changes_nothing(self):
        self.assertEqual(self.call(self.api.handle_signing_generate)[0], 200)
        first = self.key()
        for body in ({'force': True}, {'force': True, 'password': 'wrong'}):
            status, got = self.call(self.api.handle_signing_generate, body=body)
            self.assertEqual(status, 403, got)
            self.assertEqual(self.key(), first)

    def test_force_with_the_password_replaces_it(self):
        self.assertEqual(self.call(self.api.handle_signing_generate)[0], 200)
        first = self.key()
        status, body = self.call(self.api.handle_signing_generate, body={'force': True, 'password': 'right'})
        self.assertEqual(status, 200, body)
        self.assertNotEqual(self.key(), first)


class TestTheToolText(unittest.TestCase):

    def test_it_names_the_api_call_and_no_settings_field(self):
        doc = (_TESTS.parent / 'tools' / 'pq-sign.py').read_text().split('"""')[1]
        self.assertNotIn('into Settings', doc)
        self.assertIn('POST /api/config', doc)


if __name__ == '__main__':
    unittest.main()
