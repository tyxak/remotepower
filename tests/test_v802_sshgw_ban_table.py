#!/usr/bin/env python3
"""8.0.2 (the twenty-third read): the table of bans of the SSH gateway is bounded.

The gateway throttles an address that fails to sign in `FAIL_LIMIT` times, and keeps the address in `Gateway._banned` until the ban is over. A ban was taken out of the table only when the same address came
back, so the table held every address that had ever been banned for as long as the daemon ran; the gateway takes connections from anywhere, and a prefix of 2^64 addresses fills it. It holds `MAX_BANNED`
addresses now: the bans whose time is over go first, and when every ban is running the half that ends soonest.
"""
import importlib.util
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-sshgw-ban-'))
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'server' / 'cgi-bin'))


def _load():
    spec = importlib.util.spec_from_file_location('rp_sshgw_ban', ROOT / 'server' / 'sshgw' / 'remotepower-sshgw.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestTheTableOfBansIsBounded(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = _load()

    def ban(self, gw, ip):
        for _ in range(self.mod.FAIL_LIMIT):
            gw.note_failure(ip)

    def test_an_address_that_fails_enough_is_banned_and_the_ban_ends(self):
        gw = self.mod.Gateway(api=None)
        self.ban(gw, '203.0.113.7')
        self.assertTrue(gw.banned('203.0.113.7'))
        gw._banned['203.0.113.7'] = 0.0
        self.assertFalse(gw.banned('203.0.113.7'))
        self.assertNotIn('203.0.113.7', gw._banned)

    def test_the_bans_that_are_over_go_first(self):
        gw = self.mod.Gateway(api=None)
        gw._banned.update({'2001:db8::%x' % i: 1.0 for i in range(self.mod.MAX_BANNED)})
        self.ban(gw, '203.0.113.9')
        self.assertEqual(sorted(gw._banned), ['203.0.113.9'], 'what was over is dropped, and the address that was banned now is kept')

    def test_when_every_ban_is_running_the_half_that_ends_soonest_goes(self):
        gw = self.mod.Gateway(api=None)
        now = time.monotonic()
        gw._banned.update({'ip-%d' % i: now + 1000 + i for i in range(self.mod.MAX_BANNED)})
        self.ban(gw, '203.0.113.10')
        self.assertLessEqual(len(gw._banned), self.mod.MAX_BANNED // 2 + 1)
        self.assertIn('203.0.113.10', gw._banned)
        self.assertIn('ip-%d' % (self.mod.MAX_BANNED - 1), gw._banned, 'the bans that end last stay')
        self.assertNotIn('ip-0', gw._banned, 'the ban that ends soonest is the one given up')

    def test_a_table_below_the_limit_is_left_alone(self):
        gw = self.mod.Gateway(api=None)
        now = time.monotonic()
        gw._banned.update({'ip-%d' % i: now + 1000 for i in range(50)})
        self.ban(gw, '203.0.113.11')
        self.assertEqual(len(gw._banned), 51)


if __name__ == '__main__':
    unittest.main()
