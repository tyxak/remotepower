#!/usr/bin/env python3
"""8.0.2: a schedule is accepted when the matcher that runs it can read it.

`_valid_cron` took `*`, `*/N` or one number per field. The matcher that runs the schedule reads ranges (`1-5`), lists (`1,3`), steps (`*/15`, `10-50/10`) and the names of days and months, and
a maintenance window has always been checked against that grammar. A backup job, a scheduled report, a ticket schedule and an auto-patch policy were refused with "invalid cron
expression" for `0 2 * * 1-5` or `0 2 * * SUN`. One grammar now: a field passes when the matcher can read it.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-cron-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


class TestOneGrammar(RequestCase):

    def test_what_the_matcher_reads_is_accepted(self):
        for expr in ('0 2 * * 1-5', '0 2 * * SUN', '0 9 * * mon-fri', '*/15 * * * *', '0,30 8-18 * * *', '0 3 1 JAN,JUL *', '10-50/10 * * * *', '0 0 * * 7', '5 4 * * *'):
            with self.subTest(expr=expr):
                self.assertTrue(self.api._valid_cron(expr))
                self.assertIsNone(self.api._cron_unreadable_field(expr))

    def test_what_it_cannot_read_is_refused_as_before(self):
        for expr in ('', '* * * *', '* * * * * *', '61 * * * *', '* 24 * * *', '* * 0 * *', '* * * 13 *', '* * * * 8', '*/0 * * * *', '*/90 * * * *', 'a b c d e', '5-1 * * * *', '0 2 * * FUNDAY', None):
            with self.subTest(expr=expr):
                self.assertFalse(self.api._valid_cron(expr))

    def test_a_valid_expression_is_one_the_schedule_walk_can_use(self):
        """The two share one matcher: a day-range schedule has a next run."""
        import time
        self.assertTrue(self.api._valid_cron('0 2 * * 1-5'))
        nxt = self.api._cron_next('0 2 * * 1-5', int(time.time()))
        self.assertIsNotNone(nxt)

    def test_a_backup_job_is_saved_with_a_day_range(self):
        now = 1
        self.put(devices={'d1': {'id': 'd1', 'name': 'db01', 'os': 'Debian 12', 'last_seen': now}})
        status, body = self.request('/api/backup-jobs', 'POST', body={'name': 'weekday dump', 'cron': '0 2 * * 1-5', 'command': 'tar -czf /tmp/x.tgz /etc', 'device_ids': ['d1']})
        self.assertEqual(status, 200, body)
        status, body = self.request('/api/backup-jobs', 'POST', body={'name': 'sunday dump', 'cron': '0 2 * * SUN', 'command': 'tar -czf /tmp/y.tgz /etc', 'device_ids': ['d1']})
        self.assertEqual(status, 200, body)
        status, body = self.request('/api/backup-jobs', 'POST', body={'name': 'broken', 'cron': '0 2 * * FUNDAY', 'command': 'tar -czf /tmp/z.tgz /etc', 'device_ids': ['d1']})
        self.assertEqual(status, 400, body)
        self.assertEqual(body['error'], 'invalid cron expression')


if __name__ == '__main__':
    unittest.main()
