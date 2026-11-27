#!/usr/bin/env python3
"""8.0.2: a tunnel that an older helper synced is synced once more, so that it gets the hub's input chain.

The helper builds an input chain for the hub host now (`tests/test_v802_authz_wg_input.py`). A tunnel only reaches the helper when it is made, edited or changed in its clients, or when the fleet
hosts of its reach drift, and a tunnel with no fleet reach (the "dashboard only" tunnel, the one the finding is about) is never synced by the drift test. After an upgrade such a tunnel kept the old rules
until the host rebooted. The stats sweep (`run_vpn_stats_if_due`) syncs every enabled tunnel whose record does not carry the current generation of the rules (`_hub_rules`), and writes the marker only when
the helper took the sync, so a sync that failed is tried again at the next poll.

What this holds: the tunnel with no reach is synced once, the marker is set, the next poll syncs nothing; a failed sync leaves no marker and is repeated; a disabled tunnel is left alone; with no helper
nothing is marked.
"""
import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp())

_ROOT = Path(__file__).parent.parent
_CGI = _ROOT / 'server' / 'cgi-bin'
sys.path.insert(0, str(_CGI))

import wg_access as W  # noqa: E402

_spec = importlib.util.spec_from_file_location('api_v802_wg_resync', _CGI / 'api.py')
api = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api)


class TestATunnelIsSyncedOnceMoreForTheInputChain(unittest.TestCase):
    def setUp(self):
        self._orig = {k: getattr(api, k) for k in ('_wg_helper_available', '_wg_run', 'audit_log', 'fire_webhook')}
        api.audit_log = lambda *a, **k: None
        api.fire_webhook = lambda *a, **k: None
        api._wg_helper_available = lambda: True
        api.save(api.CONFIG_FILE, {})
        api.save(api.VPN_STATS_HIST_FILE, {})
        self.calls = []
        self.sync_rc = 0

        def run(argv, **kw):
            self.calls.append(list(argv))
            if argv[0] == 'sync':
                return (self.sync_rc, '{}', '')
            return (0, '', '')

        api._wg_run = run
        self.tunnel = {'id': 'wgt_r', 'name': 'dashboard only', 'iface': 'rp-wg0', 'listen_port': 51820, 'pool': '10.97.0.0/24', 'endpoint': '', 'dns': '', 'hub_pubkey': 'hub',
                       'allow_internet': False, 'reach_scope_type': 'none', 'reach_scope_value': '', 'enabled': True, 'expires_at': None, 'clients': []}
        api.save(api.VPN_FILE, {'tunnels': [self.tunnel]})

    def tearDown(self):
        for k, v in self._orig.items():
            setattr(api, k, v)

    def _poll(self):
        cfg = api.load(api.CONFIG_FILE)
        cfg['last_vpn_stats_run'] = 0
        api.save(api.CONFIG_FILE, cfg)
        api.run_vpn_stats_if_due()

    def _syncs(self):
        return [c for c in self.calls if c[0] == 'sync']

    def _marker(self):
        return api.load(api.VPN_FILE)['tunnels'][0].get('_hub_rules')

    def test_the_generation_is_two(self):
        self.assertEqual(W.HUB_RULES_VERSION, 2)

    def test_a_tunnel_with_no_reach_is_synced_once_and_marked(self):
        self._poll()
        self.assertEqual(self._syncs(), [['sync', 'rp-wg0']])
        self.assertEqual(self._marker(), W.HUB_RULES_VERSION)
        self._poll()
        self.assertEqual(len(self._syncs()), 1, 'the second poll synced the tunnel again')

    def test_a_sync_the_helper_refused_is_tried_again(self):
        self.sync_rc = 5
        self._poll()
        self.assertIsNone(self._marker())
        self.sync_rc = 0
        self._poll()
        self.assertEqual(len(self._syncs()), 2)
        self.assertEqual(self._marker(), W.HUB_RULES_VERSION)

    def test_a_disabled_tunnel_is_left_alone(self):
        self.tunnel['enabled'] = False
        api.save(api.VPN_FILE, {'tunnels': [self.tunnel]})
        self._poll()
        self.assertEqual(self._syncs(), [])
        self.assertIsNone(self._marker())

    def test_with_no_helper_nothing_is_marked(self):
        api._wg_helper_available = lambda: False
        self._poll()
        self.assertEqual(self._syncs(), [])
        self.assertIsNone(self._marker())

    def test_the_marker_is_not_in_what_the_pages_read(self):
        api.save(api.VPN_FILE, {'tunnels': [dict(self.tunnel, _hub_rules=W.HUB_RULES_VERSION)]})
        self._poll()
        self.assertEqual(self._syncs(), [], 'a tunnel that carries the current generation is not synced again')


if __name__ == '__main__':
    unittest.main()
