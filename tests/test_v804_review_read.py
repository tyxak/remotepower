"""8.0.4: a read-only API key could acknowledge and resolve alerts, and GET /api/config told users who are not administrators
where the model server is and which hosts the AI hunt reads."""
import importlib.util
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v804-rr-'))
_CGI = Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'
sys.path.insert(0, str(_CGI))
_spec = importlib.util.spec_from_file_location('api_v804_rr', _CGI / 'api.py')
api = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api)

KEY = 'r' * 40


class _Case(unittest.TestCase):
    def setUp(self):
        api.save(api.CONFIG_FILE, {'viewers_can_ack_alerts': True, 'ai': {'base_url': 'http://model.internal:11434/v1'},
                                   'ai_hunt': {'enabled': True, 'ignore': ['203.0.113.9']}})
        api.save(api.ALERTS_FILE, {'alerts': [{'id': 'a1', 'event': 'x', 'severity': 'low', 'payload': {}}]})
        self.addCleanup(setattr, api._RCTX, 'environ', None)

    def call(self, role, method, path, body=None):
        api.save(api.APIKEYS_FILE, {'k1': {'key_hash': api._apikey_hash(KEY), 'user': 'ci', 'name': 'ci', 'role': role, 'active': True}})
        raw = json.dumps(body or {}).encode()
        api._RCTX.environ = {'REQUEST_METHOD': method, 'PATH_INFO': path, 'HTTP_X_TOKEN': KEY, 'REMOTE_ADDR': '127.0.0.1',
                             'CONTENT_TYPE': 'application/json', 'CONTENT_LENGTH': str(len(raw))}
        with mock.patch.object(api.sys, 'stdin', io.TextIOWrapper(io.BytesIO(raw))):
            try:
                api.main()
            except api.HTTPError as e:
                return e.status, e.body
        return None, None


class TestReadOnlyKeysLeaveAlertsAlone(_Case):
    def test_refused_for_the_read_only_roles(self):
        for role in ('viewer', 'mcp', 'auditor'):
            for action in ('ack', 'resolve'):
                with self.subTest(role=role, action=action):
                    self.assertEqual(self.call(role, 'POST', f'/api/alerts/a1/{action}')[0], 403)

    def test_an_administrator_key_still_may(self):
        self.assertEqual(self.call('admin', 'POST', '/api/alerts/a1/ack')[0], 200)


class TestTheSettingsAnswer(_Case):
    def test_a_viewer_gets_neither_block(self):
        status, body = self.call('viewer', 'GET', '/api/config')
        self.assertEqual(status, 200)
        self.assertNotIn('ai_hunt', body)
        self.assertNotIn('ai', body)

    def test_an_administrator_keeps_the_ai_settings(self):
        status, body = self.call('admin', 'GET', '/api/config')
        self.assertEqual(status, 200)
        self.assertIn('ai', body)
        self.assertNotIn('ai_hunt', body)


if __name__ == '__main__':
    unittest.main()
