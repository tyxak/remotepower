#!/usr/bin/env python3
"""8.0.2: an automatic block that the command queue refuses is taken back out of the table.

The sweep of the Threat Intel page decides a block, writes it into the table of active blocks, and queues the command after it. When the queue refused the command (server
maintenance mode, a quarantined host, an agent in audit mode, a full queue) the record stayed: the page said "blocked on 1" for an address that nothing blocked, the sweeps
that followed answered "already blocked" until the entry ran out 24 hours later, and the audit line said only `refused=`. The manual ban already took its records back when the
command was refused (edge_blocklist_handlers.handle_ip_intel_ban); the sweep does the same now, and the host's row says why nothing was blocked.
"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-ipblocks-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from test_ip_intel import _Case, ATTACKER  # noqa: E402


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


class _Blocks(_Case):

    def setUp(self):
        super().setUp()
        self.policy(block_enabled=True, lookup_enabled=True)

    def host(self, **extra):
        devs = self.api.load(self.api.DEVICES_FILE)
        devs['d1'].update(extra)
        self.api.save(self.api.DEVICES_FILE, devs)
        self.api._LOAD_CACHE.clear()

    def config(self, **kw):
        cfg = self.api.load(self.api.CONFIG_FILE)
        cfg.update(kw)
        self.api.save(self.api.CONFIG_FILE, cfg)
        self.api._LOAD_CACHE.clear()

    def blocks(self, st):
        return (st.get('blocks') or {}).get('d1') or {}

    def why(self, st):
        return ((st.get('attackers') or {}).get(ATTACKER) or {}).get('devices', {}).get('d1', {}).get('not_blocked', '')

    def refused_lines(self):
        return [a[2] for a in self.audit if a[1] == 'ip_intel_block' and 'refused=' in a[2]]


class TestAnAutomaticBlockTheQueueRefused(_Blocks):

    def test_a_block_the_queue_took_is_recorded_and_queued(self):
        """The control: the same sweep with nothing in the way leaves the record and the command."""
        self.attack(count=25)
        st = self.sweep()
        self.assertIn(ATTACKER, self.blocks(st))
        self.assertTrue(self.queued('d1'))
        self.assertEqual(self.refused_lines(), [])
        self.assertEqual(self.why(st), '')

    def test_maintenance_mode_leaves_no_record_and_says_why(self):
        self.config(maintenance_mode=True)
        self.attack(count=25)
        st = self.sweep()
        self.assertEqual(self.blocks(st), {}, 'a block the queue refused is still on the page')
        self.assertEqual(self.queued('d1'), [])
        self.assertEqual(len(self.refused_lines()), 1)
        self.assertEqual(self.why(st), self.api.ip_intel_handlers_mod.BLOCK_REFUSED_WHY)

    def test_an_agent_in_audit_mode_leaves_no_record(self):
        self.host(sysinfo={'audit_mode': True})
        self.attack(count=25)
        st = self.sweep()
        self.assertEqual(self.blocks(st), {})
        self.assertEqual(self.why(st), self.api.ip_intel_handlers_mod.BLOCK_REFUSED_WHY)

    def test_a_quarantined_host_leaves_no_record(self):
        self.host(quarantined=True)
        self.attack(count=25)
        st = self.sweep()
        self.assertEqual(self.blocks(st), {})

    def test_a_full_queue_leaves_no_record(self):
        self.api.save(self.api.CMDS_FILE, {'d1': [f'exec:echo {i}' for i in range(self.api.MAX_QUEUED_PER_DEVICE)]})
        self.api._LOAD_CACHE.clear()
        self.attack(count=25)
        st = self.sweep()
        self.assertEqual(self.blocks(st), {})
        self.assertEqual(len(self.queued('d1')), self.api.MAX_QUEUED_PER_DEVICE)

    def test_the_next_sweep_blocks_once_the_way_is_clear(self):
        """The sweep answered "already blocked" for a day. It tries again now, and the record stays this time."""
        self.config(maintenance_mode=True)
        self.attack(count=25)
        self.assertEqual(self.blocks(self.sweep()), {})
        self.config(maintenance_mode=False)
        self.attack(count=25)
        st = self.sweep()
        self.assertIn(ATTACKER, self.blocks(st))
        self.assertTrue(self.queued('d1'))
        self.assertNotEqual(self.why(st), 'already blocked')

    def test_a_block_that_waits_for_approval_stays(self):
        """A command parked for a second administrator was taken (ok), so its record stays: the block runs once it is approved."""
        self.config(change_approval_enabled=True, approval_gated_kinds=['exec'])
        self.attack(count=25)
        st = self.sweep()
        lines = [a[2] for a in self.audit if a[1] == 'ip_intel_block']
        self.assertTrue(any('awaiting-approval' in ln for ln in lines), lines)
        self.assertEqual(self.refused_lines(), [])
        self.assertIn(ATTACKER, self.blocks(st))


class TestTheTakeBackIsCareful(_Blocks):

    def seed(self, rec):
        st = self.api.load(self.api.IPINTEL_FILE) or {}
        st['blocks'] = {'d1': {ATTACKER: rec}}
        self.api.save(self.api.IPINTEL_FILE, st)
        self.api._LOAD_CACHE.clear()

    def test_a_block_set_by_hand_on_the_same_address_stays(self):
        now = int(time.time())
        self.seed({'at': now, 'until': now + 3600, 'by': 'alice', 'kind': 'manual'})
        self.api.ip_intel_handlers_mod._take_back_blocks([('d1', ATTACKER)], now)
        self.assertIn(ATTACKER, (self.api.load(self.api.IPINTEL_FILE).get('blocks') or {}).get('d1', {}))

    def test_an_automatic_block_of_an_earlier_sweep_stays(self):
        now = int(time.time())
        self.seed({'at': now - 600, 'until': now + 3600, 'by': 'auto', 'kind': 'ssh'})
        self.api.ip_intel_handlers_mod._take_back_blocks([('d1', ATTACKER)], now)
        self.assertIn(ATTACKER, (self.api.load(self.api.IPINTEL_FILE).get('blocks') or {}).get('d1', {}))

    def test_the_entry_this_sweep_wrote_goes_and_an_empty_host_goes_with_it(self):
        now = int(time.time())
        self.seed({'at': now, 'until': now + 3600, 'by': 'auto', 'kind': 'ssh'})
        self.api.ip_intel_handlers_mod._take_back_blocks([('d1', ATTACKER)], now)
        self.assertNotIn('d1', self.api.load(self.api.IPINTEL_FILE).get('blocks') or {})

    def test_a_table_that_cannot_be_written_does_not_stop_the_sweep(self):
        real = self.api._LockedUpdate

        def boom(*a, **k):
            raise OSError('disk full')
        self.api._LockedUpdate = boom
        try:
            self.api.ip_intel_handlers_mod._take_back_blocks([('d1', ATTACKER)], int(time.time()))
        finally:
            self.api._LockedUpdate = real


if __name__ == '__main__':
    unittest.main()
