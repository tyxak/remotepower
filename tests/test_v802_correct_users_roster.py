#!/usr/bin/env python3
"""8.0.2: the account roster is for the people who review accounts.

GET /api/users answered every signed-in role (a viewer, a read-only key, finance) with every account of its tenant: role, MFA state, last sign-in, source and the creation time. The
pickers that read it (assign an alert, assign a ticket, mention) need the name, the team and whether the account is switched off. A read-only key got a list of which accounts are
administrators and which of them have no second factor. Administrators and the auditor role get the full row, as the access review reads it; everyone else gets the three
fields of a picker.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-roster-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
FULL = {'username', 'created', 'role', 'mfa', 'team', 'last_login', 'disabled', 'source'}
PICKER = {'username', 'team', 'disabled'}


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


class TestTheRosterRow(RequestCase):

    def setUp(self):
        super().setUp()
        self.api.save(self.api.USERS_FILE, {
            'admin': {'role': 'admin', 'created': 1, 'totp_secret': 'x', 'last_login': 99, 'ui_prefs': {'team': 'ops'}},
            'vera': {'role': 'viewer', 'created': 2, 'last_login': 5},
            'audie': {'role': 'auditor', 'created': 3},
            'olga': {'role': 'ops', 'created': 4, 'disabled': True, 'oidc_subject': 'sub-1'},
        })
        self.api._LOAD_CACHE.clear()

    def rows(self, token):
        status, body = self.request('/api/users', 'GET', token=token)
        self.assertEqual(status, 200, body)
        return {r['username']: r for r in body}

    def test_an_administrator_gets_the_full_row(self):
        rows = self.rows('k')
        self.assertEqual(set(rows['admin']), FULL)
        self.assertEqual((rows['admin']['mfa'], rows['admin']['last_login'], rows['admin']['team']), ('totp', 99, 'ops'))
        self.assertEqual(rows['olga']['source'], 'oidc')

    def test_the_auditor_gets_the_full_row_for_the_access_review(self):
        self.assertEqual(set(self.rows('au')['admin']), FULL)

    def test_a_viewer_a_read_only_key_and_a_finance_user_get_the_picker_fields_only(self):
        for token in ('v', 'mc', 'fi'):
            with self.subTest(token=token):
                rows = self.rows(token)
                self.assertEqual(sorted(rows), ['admin', 'audie', 'olga', 'vera'], 'the same accounts, fewer fields')
                for name, row in rows.items():
                    self.assertEqual(set(row), PICKER, name)
                self.assertEqual((rows['olga']['disabled'], rows['admin']['team']), (True, 'ops'))

    def test_a_custom_role_without_the_admin_flag_gets_the_picker_fields(self):
        self.assertEqual(set(self.rows('ops')['admin']), PICKER)

    def test_no_secret_field_is_in_any_row(self):
        for token in ('k', 'v'):
            for row in self.rows(token).values():
                for banned in ('totp_secret', 'password', 'hash', 'oidc_subject', 'webauthn_credentials'):
                    self.assertNotIn(banned, row)

    def test_the_tenant_filter_still_applies_to_the_narrow_row(self):
        self.put(tenancy_enforced=True)
        self.api._LOAD_CACHE.clear()
        status, body = self.request('/api/users', 'GET', token='tv')
        self.assertEqual(status, 200, body)
        self.assertTrue(all(set(r) == PICKER for r in body))


class TestTheGuides(unittest.TestCase):

    def test_the_guides_say_who_gets_the_full_row(self):
        review = (ROOT / 'docs' / 'access-review.md').read_text(encoding='utf-8')
        roles = (ROOT / 'docs' / 'users-and-roles.md').read_text(encoding='utf-8')
        self.assertIn('administrators and the auditor role', review)
        self.assertIn('username', roles[roles.index('`GET /api/users`'):roles.index('`GET /api/users`') + 600])
        self.assertNotIn('any signed-in role sees the accounts of its own', roles)


if __name__ == '__main__':
    unittest.main()
