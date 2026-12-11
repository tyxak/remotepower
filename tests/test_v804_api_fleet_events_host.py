"""8.0.4: GET /api/fleet/events?device_id= lists that host's events. The host drawer sent the parameter and got the whole fleet's."""
import importlib.util
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v804-fe-'))
_CGI = Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'
sys.path.insert(0, str(_CGI))
_spec = importlib.util.spec_from_file_location('api_v804_fe', _CGI / 'api.py')
api = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api)


class TestHostFilter(unittest.TestCase):
    def setUp(self):
        now = int(time.time())
        api.save(api.DEVICES_FILE, {i: {'name': i, 'token': 't' + i, 'last_seen': now} for i in ('web01', 'web02')})
        api.save(api.FLEET_EVENTS_FILE, {'events': [{'ts': now, 'event': 'device_offline', 'payload': {'device_id': d, 'name': d}}
                                                    for d in ('web01', 'web02')]})
        old = api.require_auth
        api.require_auth = lambda *a, **k: 'admin'
        self.addCleanup(setattr, api, 'require_auth', old)

    def _hosts(self, query):
        api._RCTX.environ = {'REQUEST_METHOD': 'GET', 'PATH_INFO': '/api/fleet/events', 'QUERY_STRING': query}
        self.addCleanup(setattr, api._RCTX, 'environ', None)
        try:
            api.handle_fleet_events()
        except api.HTTPError as e:
            return sorted((x.get('payload') or {}).get('device_id') for x in e.body)
        self.fail('no answer')

    def test_one_host(self):
        self.assertEqual(self._hosts('device_id=web02'), ['web02'])

    def test_without_it_the_fleet(self):
        self.assertEqual(self._hosts(''), ['web01', 'web02'])


if __name__ == '__main__':
    unittest.main()
