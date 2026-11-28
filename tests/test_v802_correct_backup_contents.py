#!/usr/bin/env python3
"""8.0.2: what a backup archive holds.

  * the scheduled archive left out every file that ends in `.gz`. That was meant for the archives of the backup folder and the restore snapshots, which are left out by folder name since
    6.4.1, and it also dropped `audit_log_archive.jsonl.gz`, `command_history_archive.jsonl.gz` and `fleet_events_archive.jsonl.gz`: the only copy of the older entries of those logs. A
    rebuild from a scheduled archive lost the older audit trail, while the downloadable full backup kept it. Only the backup tarballs are left out now;
  * the full backup download and the snapshot that a restore takes carried the folder of the scheduled archives (every archive of the last 14 days, nested in the new one). The scheduled
    run has always left that folder out; the include rule leaves it out now too.
"""
import io
import os
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-backupcontents-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


class _Data(RequestCase):

    def setUp(self):
        super().setUp()
        os.environ.pop('RP_BACKUP_PASSPHRASE', None)
        d = self.api.DATA_DIR
        import gzip
        for name in ('audit_log_archive.jsonl.gz', 'command_history_archive.jsonl.gz', 'fleet_events_archive.jsonl.gz'):
            with gzip.open(d / name, 'wb') as f:
                f.write(b'{"ts": 1}\n')
        (d / 'backups').mkdir(exist_ok=True)
        (d / 'backups' / 'remotepower_data_20260101_020000.tar.gz').write_bytes(b'x' * 100)
        (d / 'backups' / 'remotepower_data_20260102_020000.tar.gz.enc').write_bytes(b'y' * 100)
        (d / 'restore-snapshots').mkdir(exist_ok=True)
        (d / 'restore-snapshots' / 'pre-restore-x.tar.gz').write_bytes(b'z' * 10)
        (d / 'kmip_master.key').write_text('secret')
        (d / 'stray.tar.gz').write_bytes(b'w' * 10)
        self.put(devices={'d1': {'id': 'd1', 'name': 'web01'}}, backup={'enabled': True})


class TestTheScheduledArchiveKeepsTheLogArchives(_Data):

    def members(self):
        r = self.api._run_data_backup(triggered_by='manual')
        self.assertFalse(r.get('skipped'), r)
        with tarfile.open(r['file'], 'r:gz') as tar:
            return sorted(m.name for m in tar.getmembers())

    def test_the_archives_of_the_logs_are_in(self):
        names = self.members()
        for n in ('audit_log_archive.jsonl.gz', 'command_history_archive.jsonl.gz', 'fleet_events_archive.jsonl.gz'):
            self.assertIn('remotepower/' + n, names, n + ' is the only copy of the older entries')

    def test_the_backup_folder_the_snapshots_the_key_and_a_stray_tarball_are_out(self):
        names = self.members()
        self.assertFalse([n for n in names if '/backups' in n or 'restore-snapshots' in n], names)
        self.assertNotIn('remotepower/kmip_master.key', names)
        self.assertNotIn('remotepower/stray.tar.gz', names)

    def test_the_stores_are_in_too(self):
        names = self.members()
        self.assertTrue(any(n.endswith('devices.json') for n in names), names)


class TestTheFullBackupLeavesOutTheScheduledArchives(_Data):

    def members(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode='w:gz') as tar:
            self.api._write_data_dir_tar(tar)
        buf.seek(0)
        with tarfile.open(fileobj=buf, mode='r:gz') as tar:
            return sorted(m.name for m in tar.getmembers())

    def test_the_folder_of_the_scheduled_archives_is_not_in_it(self):
        names = self.members()
        self.assertFalse([n for n in names if n.startswith('backups') or '/backups/' in n], names)
        self.assertFalse([n for n in names if n.startswith('restore-snapshots')], names)
        self.assertNotIn('kmip_master.key', names)

    def test_the_logs_the_stores_and_the_vault_are_in_it(self):
        names = self.members()
        for n in ('audit_log_archive.jsonl.gz', 'command_history_archive.jsonl.gz', 'fleet_events_archive.jsonl.gz'):
            self.assertIn(n, names)
        self.assertTrue(any(n.endswith('devices.json') for n in names), names)

    def test_the_include_rule_by_path(self):
        inc = self.api._backup_include
        self.assertFalse(inc('backups/remotepower_data_20260101_020000.tar.gz'))
        self.assertFalse(inc('backups/sub/x'))
        self.assertFalse(inc('deep/backups/x.json'), 'the scheduled run leaves out a folder of that name at any depth')
        self.assertTrue(inc('backups.json'), 'a store whose name starts with it is a store')
        self.assertTrue(inc('mybackups/x.json'))
        self.assertTrue(inc('audit_log_archive.jsonl.gz'))
        self.assertTrue(inc('devices.json'))


if __name__ == '__main__':
    unittest.main()
