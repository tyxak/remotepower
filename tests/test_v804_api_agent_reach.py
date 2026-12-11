#!/usr/bin/env python3
"""8.0.4: two things an agent or satellite asks for with no user session.

The signature routes asked for a sign-in the agents never send, so a host with a pinned release key refused every
self-update. With the IP allowlist on, a satellite outside it was refused its monitor and scan work.
"""

import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v804-reach-'))

_CGI = Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'
sys.path.insert(0, str(_CGI))

_spec = importlib.util.spec_from_file_location('api_v804_reach', _CGI / 'api.py')
api = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api)

OUTSIDE = '203.0.113.9'


class _Case(unittest.TestCase):
    def call(self, fn, path, method='GET'):
        api._RCTX.environ = {'REQUEST_METHOD': method, 'PATH_INFO': path, 'REMOTE_ADDR': OUTSIDE}
        self.addCleanup(setattr, api._RCTX, 'environ', None)
        try:
            fn()
        except api.HTTPError as e:
            return e.status
        return None


class TestSignaturesNeedNoSignIn(_Case):
    def test_all_three_platforms(self):
        for fn, path in ((api.handle_agent_signature, '/api/agent/signature'),
                         (api.handle_win_agent_signature, '/api/agent/win/signature'),
                         (api.handle_win_agent_signature, '/api/agent/mac/signature')):
            with self.subTest(path=path):
                # 200 when the release is signed, 404 when it is not; never 401
                self.assertIn(self.call(fn, path), (200, 404))


class TestSatelliteWorkPassesTheAllowlist(_Case):
    def setUp(self):
        before = api.load(api.CONFIG_FILE) or {}
        self.addCleanup(api.save, api.CONFIG_FILE, before)
        api.save(api.CONFIG_FILE, {**before, 'ip_allowlist_enabled': True, 'ip_allowlist': ['198.51.100.0/24']})

    def test_the_four_satellite_routes_pass(self):
        for method, path in (('GET', '/api/satellite/monitor-work'), ('POST', '/api/satellite/monitor-results'),
                             ('POST', '/api/scans/claim'), ('POST', '/api/scans/abc123/results')):
            with self.subTest(path=path):
                self.assertIsNone(self.call(api._enforce_ip_allowlist, path, method))

    def test_the_operators_routes_stay_closed(self):
        for path in ('/api/scans', '/api/scans/abc123', '/api/scans/clear', '/api/satellites',
                     '/api/custom-scripts/results', '/api/scans/claim/x'):
            with self.subTest(path=path):
                self.assertEqual(self.call(api._enforce_ip_allowlist, path), 403)


if __name__ == '__main__':
    unittest.main()
