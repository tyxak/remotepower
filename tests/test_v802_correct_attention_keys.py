#!/usr/bin/env python3
"""8.0.2: what a snooze, an ignore and a mute hold on the Needs attention list.

A snooze or an ignore is stored under the key of the item, and the key hashed the whole summary. Most summaries carry a figure that moves ("Offline for 12 min", "83% used",
"last reported 7 min ago", "expires in 12 days", "3 pending package updates"), so the offline item came back a minute after a 24 hour snooze and an ignore stopped holding as soon as
the memory moved by a point. The key leaves out the numbers that move now, and keeps the ones that name a thing (a mount, a port, a version, a date).

The mute table had two holes. The kernel notice (kind hardware, warning) was keyed to temp_high, so muting the kernel event for a host left it standing and muting the temperature alert
took it away; and the items of the metric loop for inodes, file descriptors and the connection table had no row at all (and no routing switch, no page, and no value in their text).
"""
import hashlib
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-nakeys-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
APP = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
DAY = 86400


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


def item(summary, kind='memory', device='web01'):
    return {'kind': kind, 'device': device, 'summary': summary, 'severity': 'warning'}


class TestTheKeyLeavesOutTheNumbersThatMove(RequestCase):

    def key(self, summary, **kw):
        return self.api._attention_item_key(item(summary, **kw))

    def same(self, a, b, **kw):
        self.assertEqual(self.key(a, **kw), self.key(b, **kw), '%r and %r are the same item' % (a, b))

    def differ(self, a, b, **kw):
        self.assertNotEqual(self.key(a, **kw), self.key(b, **kw), '%r and %r are two items' % (a, b))

    def test_an_age_a_share_a_load_and_a_count_do_not_change_the_key(self):
        self.same('Offline for 12 min — last seen 14:05', 'Offline for 40 min — last seen 14:05', kind='offline')
        self.same('memory: 83% used (warning ≥ 80%)', 'memory: 84% used (warning ≥ 80%)')
        self.same('cpu: load 1.23 (ratio 0.31) (warning ≥ 2)', 'cpu: load 3.05 (ratio 0.76) (warning ≥ 2)', kind='cpu')
        self.same('Container data stale — last reported 7 min ago', 'Container data stale — last reported 31 min ago', kind='container')
        self.same('Certificate expires in 12 days', 'Certificate expires in 11 days', kind='tls')
        self.same('3 pending package updates', '4 pending package updates', kind='patches')
        self.same('3 critical CVEs · 2 fixable', '5 critical CVEs · 4 fixable', kind='cve')
        self.same('Likely to fail (reliability 71/100) — SMART', 'Likely to fail (reliability 70/100) — SMART', kind='reliability')
        self.same('/ fills in ~21 days at current growth (74.2% now)', '/ fills in ~20 days at current growth (74.9% now)', kind='disk')
        self.same('Mailbox /var/mail at 14 (over threshold)', 'Mailbox /var/mail at 15 (over threshold)', kind='mailbox')
        self.same('ClamAV reported 3 infected files', 'ClamAV reported 4 infected files', kind='av_posture')
        self.same('Debian 11 end-of-life in ~120d (2026-08-31)', 'Debian 11 end-of-life in ~119d (2026-08-31)', kind='os_eol')

    def test_a_number_that_names_the_thing_stays_in_the_key(self):
        self.differ('New listening port tcp/8080 — nginx', 'New listening port tcp/22 — sshd', kind='new_port')
        self.differ('/: 83% used (critical ≥ 90%)', '/data: 83% used (critical ≥ 90%)', kind='disk')
        self.differ('Agent v7.4.9 — server is v8.0.2', 'Agent v7.4.8 — server is v8.0.2', kind='agent_version')
        self.differ('Newer kernel installed (6.12.1-arch1) — reboot to apply', 'Newer kernel installed (6.12.2-arch1) — reboot to apply', kind='hardware')
        self.differ('New SSH key for root — fingerprint SHA256:ab12cd34', 'New SSH key for root — fingerprint SHA256:ab12cd35', kind='ssh_key')
        self.differ('Debian 11 end-of-life in ~120d (2026-08-31)', 'Debian 12 end-of-life in ~120d (2026-08-31)', kind='os_eol')
        self.differ('5 failed login attempts from 203.0.113.9 on sshd (last 5 min)', '5 failed login attempts from 203.0.113.10 on sshd (last 5 min)', kind='brute_force')

    def test_a_worse_level_is_a_new_item(self):
        self.differ('memory: 91% used (warning ≥ 80%)', 'memory: 91% used (critical ≥ 90%)')

    def test_another_host_or_kind_is_another_item(self):
        self.assertNotEqual(self.key('Offline for 5 min', device='web01'), self.key('Offline for 5 min', device='web02'))
        self.assertNotEqual(self.key('83% used', kind='memory'), self.key('83% used', kind='swap'))

    def test_the_old_key_is_the_hash_of_the_whole_text(self):
        i = item('Offline for 12 min', kind='offline')
        raw = 'offline|web01|Offline for 12 min'
        self.assertEqual(self.api._attention_item_key_legacy(i), hashlib.sha1(raw.encode(), usedforsecurity=False).hexdigest()[:16])

    def test_an_item_without_a_moving_number_has_the_same_key_as_before(self):
        i = item('Pending reboot — /run/reboot-required exists', kind='reboot')
        self.assertEqual(self.api._attention_item_key(i), self.api._attention_item_key_legacy(i), 'no ignore made before 8.0.2 is lost for these')


class _Fleet(RequestCase):
    """A host that is offline, over its memory line and has updates waiting, read through the digest itself."""

    def setUp(self):
        super().setUp()
        self.now = int(time.time())
        self.set_host(minutes_offline=60, mem=83)

    def set_host(self, minutes_offline, mem, **extra):
        si = {'mem_percent': mem, 'swap_percent': 10, 'packages': {'upgradable': 3}}
        si.update(extra.pop('sysinfo', {}))
        dev = {'id': 'd1', 'name': 'web01', 'os': 'Debian 12', 'monitored': True, 'token': 't', 'last_seen': self.now - minutes_offline * 60,
               'sysinfo': si, 'metric_state': {'memory:': 'warning'}}
        dev.update(extra)
        self.put(devices={'d1': dev})
        self.api._ALERT_MUTE_SET_CACHE.update(mtime=None, checked=0)

    def digest(self):
        self.api._LOAD_CACHE.clear()
        return {i['kind']: i for i in self.api._compute_attention()}

    def rows(self):
        self.api._LOAD_CACHE.clear()
        return self.api._compute_attention()

    def store_old_ignore(self, key):
        """An entry as an earlier version stored it: the route takes only the key of an item in the digest now, so this is written to the store, with no host (it hides every item of its key)."""
        with self.api._LockedUpdate(self.api.IGNORED_ITEMS_FILE) as data:
            data.setdefault('needs_attention', []).append({'key': key, 'ts': self.now, 'last_seen': self.now, 'label': 'old'})
        self.api._LOAD_CACHE.clear()

    def ignore(self, key, **extra):
        body = {'category': 'needs_attention', 'key': key, 'label': 'x', 'device_id': 'd1'}
        body.update(extra)
        status, resp = self.request('/api/ignored', 'POST', body=body)
        self.assertEqual(status, 200, resp)


class TestASnoozeHoldsWhileTheFigureMoves(_Fleet):

    def test_the_offline_and_memory_items_stay_snoozed_when_their_numbers_move(self):
        items = self.digest()
        self.assertEqual(sorted(k for k in ('offline', 'memory', 'patches') if k in items), ['memory', 'offline', 'patches'])
        for kind in ('offline', 'memory', 'patches'):
            self.ignore(items[kind]['_ignore_key'], expires_at=self.now + DAY)
        self.assertEqual([k for k in self.digest() if k in ('offline', 'memory', 'patches')], [], 'snoozed')
        # an hour later, the memory moved by a point and three more updates arrived
        self.set_host(minutes_offline=125, mem=84, sysinfo={'packages': {'upgradable': 6}})
        left = self.digest()
        self.assertEqual([k for k in left if k in ('offline', 'memory', 'patches')], [], 'the snooze holds: %s' % {k: v['summary'] for k, v in left.items()})

    def test_a_permanent_ignore_holds_too(self):
        items = self.digest()
        self.ignore(items['memory']['_ignore_key'])
        self.set_host(minutes_offline=90, mem=87)
        self.assertNotIn('memory', self.digest())

    def test_a_worse_level_comes_back(self):
        items = self.digest()
        self.ignore(items['memory']['_ignore_key'], expires_at=self.now + DAY)
        self.set_host(minutes_offline=60, mem=95, metric_state={'memory:': 'critical'})
        back = self.digest()
        self.assertIn('memory', back, 'a critical item is not the warning that was snoozed')
        self.assertEqual(back['memory']['severity'], 'critical')

    def test_an_ignore_made_under_the_old_key_still_holds_for_the_text_it_was_made_for(self):
        items = self.digest()
        legacy = self.api._attention_item_key_legacy(items['memory'])
        self.assertNotEqual(legacy, items['memory']['_ignore_key'])
        self.store_old_ignore(legacy)
        self.assertNotIn('memory', self.digest())

    def test_an_old_ignore_is_not_collected_while_its_text_is_live(self):
        items = self.digest()
        legacy = self.api._attention_item_key_legacy(items['memory'])
        self.store_old_ignore(legacy)
        self.digest()
        self.api._LOAD_CACHE.clear()
        with self.api._LockedUpdate(self.api.IGNORED_ITEMS_FILE) as data:
            for e in data['needs_attention']:
                e['last_seen'] = self.now - 30 * DAY          # seen long ago: only a live key refreshes it
        self.digest()
        self.assertEqual(self.api._prune_ignored_items(), 0, 'the item is live under its old key: nothing is collected')


class TestTheMuteTable(_Fleet):

    def mute(self, *events):
        self.api.save(self.api.ALERT_MUTES_FILE, {'mutes': [{'device_id': 'd1', 'event': e} for e in events]})
        self.api._ALERT_MUTE_SET_CACHE.update(mtime=None, checked=0)

    def kernel_host(self):
        self.put(devices={'d1': {'id': 'd1', 'name': 'web01', 'os': 'Debian 12', 'monitored': True, 'token': 't', 'last_seen': self.now, 'sysinfo': {}}})
        self.api.save(self.api.HARDWARE_FILE, {'d1': {'kernel': {'reboot_for_kernel': True, 'latest_installed': '6.12.1-arch1', 'running': '6.11.0'}}})
        self.api._LOAD_CACHE.clear()

    def test_the_kernel_notice_is_muted_by_the_event_that_raises_it(self):
        self.kernel_host()
        self.assertIn('hardware', self.digest())
        self.mute('kernel_outdated')
        self.assertNotIn('hardware', self.digest(), 'muting kernel_outdated for the host takes the notice (and its deduction) away')

    def test_muting_the_temperature_alert_does_not_take_the_kernel_notice_away(self):
        self.kernel_host()
        self.mute('temp_high')
        self.assertIn('hardware', self.digest())

    def metric_host(self):
        sysinfo = {'mem_percent': 10, 'swap_percent': 1, 'fd_percent': 97, 'conntrack_percent': 88,
                   'mounts': [{'path': '/var', 'percent': 40, 'total_gb': 100, 'inode_percent': 91}, {'path': '/data', 'percent': 30, 'total_gb': 100, 'inode_percent': 93}]}
        self.put(devices={'d1': {'id': 'd1', 'name': 'web01', 'os': 'Debian 12', 'monitored': True, 'token': 't', 'last_seen': self.now, 'sysinfo': sysinfo,
                                 'metric_state': {'inode:/var': 'warning', 'inode:/data': 'warning', 'fd:': 'critical', 'conntrack:': 'warning'}}})
        self.api._LOAD_CACHE.clear()

    def test_the_inode_fd_and_conntrack_items_say_what_they_measure(self):
        self.metric_host()
        rows = [i for i in self.api._compute_attention() if i['kind'] in ('inode', 'fd', 'conntrack')]
        text = sorted(i['summary'] for i in rows)
        self.assertEqual(len(rows), 4, text)
        self.assertEqual(len(set(text)), 4, 'two mounts over the line are two different items: %s' % text)
        self.assertTrue(any(re.fullmatch(r'inode /var: 91% used \(warning ≥ \d+%\)', t) for t in text), text)
        self.assertTrue(any(re.fullmatch(r'inode /data: 93% used \(warning ≥ \d+%\)', t) for t in text), text)
        self.assertTrue(any(re.fullmatch(r'fd: 97% used \(critical ≥ \d+%\)', t) for t in text), text)
        self.assertTrue(any(re.fullmatch(r'conntrack: 88% used \(warning ≥ \d+%\)', t) for t in text), text)

    def test_muting_the_metric_events_takes_the_three_kinds_away(self):
        self.metric_host()
        kinds = lambda: sorted({i['kind'] for i in self.rows() if i['kind'] in ('inode', 'fd', 'conntrack')})  # noqa: E731
        self.assertEqual(kinds(), ['conntrack', 'fd', 'inode'])
        self.mute('metric_warning')
        self.assertEqual(kinds(), ['fd'], 'the warnings are muted, the critical one is not')
        self.mute('metric_warning', 'metric_critical')
        self.assertEqual(kinds(), [])

    def test_a_maintenance_window_that_raises_no_alerts_holds_them(self):
        self.metric_host()
        events = self.api._NA_MUTE_EVENTS
        for kind in ('inode', 'fd', 'conntrack'):
            for sev in ('warning', 'critical'):
                self.assertIn((kind, sev), events, 'the hold of a maintenance window reads the same table')

    def test_the_three_kinds_have_a_routing_switch_and_a_page(self):
        kinds = {k for k, _l, _g in self.api.CHANNEL_KIND_DEFS}
        for kind in ('inode', 'fd', 'conntrack'):
            self.assertIn(self.api.NA_KIND_ALIAS.get(kind, kind), kinds, '%s has a row in Channel routing' % kind)
            self.assertRegex(APP, r"PAGE_FOR = \{[^}]*\b%s: 'devices'" % kind)
        for kind in ('warranty_expiry', 'license_expiry', 'support_expiry'):
            self.assertRegex(APP, r"PAGE_FOR = \{[^}]*\b%s: 'cmdb'" % kind)

    def test_a_routing_switch_holds_back_the_item(self):
        self.metric_host()
        routing = {'fd': {'needs_attention': False}}
        self.put(devices=self.api.load(self.api.DEVICES_FILE), channel_routing={'system_limits': {'needs_attention': False}})
        kinds = {i['kind'] for i in self.rows()}
        self.assertNotIn('fd', kinds)
        self.assertNotIn('conntrack', kinds)
        self.assertIn('inode', kinds, 'inodes are routed with the disk rows')
        self.assertTrue(routing)


class TestTheTextsOfTheDigest(_Fleet):

    def test_the_brute_force_item_names_the_window_that_is_set(self):
        self.api.save(self.api.BRUTE_FORCE_FILE, {'d1': {'sshd': {'203.0.113.9': [self.now - 10 * i for i in range(8)]}}})
        self.put(devices=self.api.load(self.api.DEVICES_FILE), brute_force_window_seconds=600, brute_force_threshold=3)
        rows = [i for i in self.api._compute_attention() if i['kind'] == 'brute_force']
        self.assertEqual(len(rows), 1)
        self.assertIn('(last 10 min)', rows[0]['summary'])
        self.put(devices=self.api.load(self.api.DEVICES_FILE), brute_force_window_seconds=90, brute_force_threshold=3)
        rows = [i for i in self.api._compute_attention() if i['kind'] == 'brute_force']
        self.assertIn('(last 90 s)', rows[0]['summary'])

    def reboot_text(self, os_name):
        si = {'reboot_required': True}
        self.put(devices={'d1': {'id': 'd1', 'name': 'web01', 'os': os_name, 'monitored': True, 'token': 't', 'last_seen': self.now, 'sysinfo': si}})
        return [i['summary'] for i in self.digest().values() if i['kind'] == 'reboot']

    def test_the_reboot_item_names_what_the_host_reports(self):
        self.assertEqual(self.reboot_text('Debian 12'), ['Pending reboot — /run/reboot-required exists'])
        self.assertEqual(self.reboot_text('Windows 11 (Build 22631)'), ['Pending reboot — Windows reports a restart is pending'])
        self.assertEqual(self.reboot_text('macOS 14.5'), ['Pending reboot — the host reports one is pending'])

    def test_the_page_hint_and_the_guide_say_which_items_come_from_stored_events(self):
        html = (ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
        self.assertNotIn('never read from a stored queue', html)
        self.assertIn('log lines, new listening ports and new SSH keys', html)
        doc = (ROOT / 'docs' / 'attention.md').read_text(encoding='utf-8')
        self.assertIn('Items that come from events', doc)
        self.assertIn('A snooze or an ignore belongs to the item, not to its figures', doc)

    def test_contracts_and_licenses_use_the_windows_of_the_settings(self):
        today = time.strftime('%Y-%m-%d', time.gmtime(self.now + 20 * DAY))
        rec = {'contracts': [{'vendor': 'Acme', 'expiry': today}], 'licenses': [{'product': 'Suite', 'expiry': today}]}
        self.put(devices={}, contract_warn_days=10, contract_soon_days=15)
        self.assertEqual(self.api._device_contract_status(rec), [], '20 days is past both lines the operator set')
        self.put(devices={}, contract_warn_days=25, contract_soon_days=90)
        self.assertEqual({r['status'] for r in self.api._device_contract_status(rec)}, {'warn'})


if __name__ == '__main__':
    unittest.main()
