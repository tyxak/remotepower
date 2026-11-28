#!/usr/bin/env python3
"""8.0.2: the file manager tells a Windows or macOS host at once that it has none, for a list or a read as well as for a write.

handle_device_files ran the per-OS verb check only for a write (through _preflight_command), so a list or a read was queued for an agent that has no file manager: the macOS agent
answered "unsupported command", the Windows agent a path error, and the page showed "agent returned a malformed result". A read stays allowed under quarantine and audit mode (an
investigation needs it); only the check of the verb is added.
"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-filesreads-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


class TestFileManagerReads(RequestCase):

    def setUp(self):
        super().setUp()
        now = int(time.time())
        self.put(devices={
            'lin1': {'id': 'lin1', 'name': 'web01', 'os': 'Ubuntu 22.04', 'token': 't', 'monitored': True, 'last_seen': now},
            'win1': {'id': 'win1', 'name': 'win01', 'os': 'Windows 11 (Build 22631)', 'token': 't', 'monitored': True, 'last_seen': now},
            'mac1': {'id': 'mac1', 'name': 'mac01', 'os': 'macOS 14.5 (23F79)', 'token': 't', 'monitored': True, 'last_seen': now},
        })
        self.api._longpoll_wait = lambda dev_id, secs: ('timeout', None)       # nothing waits for an agent
        self.api._longpoll_put = lambda *a, **k: None

    def queued(self, dev_id):
        self.api._LOAD_CACHE.clear()
        return (self.api.load(self.api.CMDS_FILE) or {}).get(dev_id) or []

    def read(self, dev_id, op, path='/var/log/syslog'):
        return self.request('/api/devices/%s/files' % dev_id, 'GET', query='path=%s&op=%s' % (path, op))

    def test_a_list_and_a_read_for_a_windows_or_macos_host_are_refused_and_not_queued(self):
        for dev_id in ('win1', 'mac1'):
            for op in ('list', 'read'):
                status, body = self.read(dev_id, op)
                self.assertEqual(status, 409, (dev_id, op, body))
                self.assertIn('agent does not implement "files"', str(body), (dev_id, op))
                self.assertEqual(self.queued(dev_id), [], 'nothing was queued for an agent that has no file manager')

    def test_the_message_names_the_family_and_where_it_is_available(self):
        _status, body = self.read('win1', 'list')
        self.assertIn('Windows', str(body))
        self.assertIn('Linux', str(body))

    def test_a_linux_host_is_queued_as_before(self):
        status, body = self.read('lin1', 'list')
        self.assertEqual(status, 200, body)
        self.assertTrue(body.get('timeout'), 'the stand-in wait times out: the command was queued and waited for')
        self.assertEqual(len(self.queued('lin1')), 1)

    def test_reads_stay_allowed_under_quarantine(self):
        devs = self.api.load(self.api.DEVICES_FILE)
        devs['lin1']['quarantined'] = True
        self.api.save(self.api.DEVICES_FILE, devs)
        self.api._LOAD_CACHE.clear()
        status, body = self.read('lin1', 'read')
        self.assertEqual(status, 200, body)

    def test_writes_are_still_refused_for_the_two_hosts(self):
        for dev_id in ('win1', 'mac1'):
            status, body = self.request('/api/devices/%s/files' % dev_id, 'POST', body={'op': 'mkdir', 'path': '/var/log/x'})
            self.assertEqual(status, 409, (dev_id, body))

    def test_the_shared_check_gives_the_same_sentence_to_both_paths(self):
        dev = self.api.load(self.api.DEVICES_FILE)['win1']
        sentence = self.api._verb_unsupported_message(dev, 'files:list:abc')
        self.assertTrue(sentence)
        self.assertEqual(self.api._command_block_reason(dev, 'files:list:abc'), (409, sentence))
        self.assertIsNone(self.api._verb_unsupported_message(self.api.load(self.api.DEVICES_FILE)['lin1'], 'files:list:abc'))
        self.assertIsNone(self.api._verb_unsupported_message(dev, 'reboot'), 'a verb the table does not name is not refused here')


if __name__ == '__main__':
    unittest.main()
