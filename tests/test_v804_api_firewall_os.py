"""8.0.4: the firewall action is ufw or firewalld, so a Windows or macOS host is refused and nothing is queued."""
import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v804-fw-'))
_CGI = Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'
sys.path.insert(0, str(_CGI))
_spec = importlib.util.spec_from_file_location('api_v804_fw', _CGI / 'api.py')
api = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api)


class TestFirewallActionIsForLinux(unittest.TestCase):
    def setUp(self):
        api.save(api.DEVICES_FILE, {'web01': {'name': 'web01', 'token': 't1', 'os': 'Ubuntu 24.04'},
                                    'pc01': {'name': 'pc01', 'token': 't2', 'os': 'Windows 11 (Build 22631)'},
                                    'mac01': {'name': 'mac01', 'token': 't3', 'os': 'macOS 14.5'}})
        self.queued = []
        for name, fake in (('require_perm', lambda *a, **k: 'admin'), ('_queue_command', lambda d, c, a: self.queued.append(d)),
                           ('_read_valid', lambda model: {'action': 'allow', 'port': 22})):
            self.addCleanup(setattr, api, name, getattr(api, name))
            setattr(api, name, fake)

    def _status(self, dev):
        api._RCTX.environ = {'REQUEST_METHOD': 'POST', 'PATH_INFO': f'/api/devices/{dev}/firewall-action'}
        self.addCleanup(setattr, api._RCTX, 'environ', None)
        try:
            api.handle_device_firewall_action(dev)
        except api.HTTPError as e:
            return e.status
        return None

    def test_windows_and_mac_are_refused(self):
        for dev in ('pc01', 'mac01'):
            with self.subTest(dev=dev):
                self.assertEqual(self._status(dev), 400)
        self.assertEqual(self.queued, [])

    def test_linux_is_queued(self):
        self._status('web01')
        self.assertEqual(self.queued, ['web01'])


class TestARefusedWakeIsNotAServerError(unittest.TestCase):
    def test_the_tenant_refusal_answers_400(self):
        api.save(api.DEVICES_FILE, {'web01': {'name': 'web01', 'token': 't1'}})
        for name, fake in (('require_admin_auth', lambda *a, **k: 'admin'), ('_read_valid', lambda model: {'device_id': 'web01'}),
                           ('_scope_block_device', lambda *a, **k: None), ('_send_wol', lambda dev: (False, api._TENANT_HOST_PRIVATE))):
            self.addCleanup(setattr, api, name, getattr(api, name))
            setattr(api, name, fake)
        api._RCTX.environ = {'REQUEST_METHOD': 'POST', 'PATH_INFO': '/api/wol'}
        self.addCleanup(setattr, api._RCTX, 'environ', None)
        with self.assertRaises(api.HTTPError) as c:
            api.handle_wol()
        self.assertEqual(c.exception.status, 400)


if __name__ == '__main__':
    unittest.main()
