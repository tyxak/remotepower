#!/usr/bin/env python3
"""8.0.2: a one-shot command cannot be set so far ahead that the calendar feed stops building.

The feed of the schedule (GET /api/schedule.ics) turns the time of each job into a date. A one-shot job only had to be later than now: a time
beyond the year 9999 was accepted when the job was added or edited, and the next request for the feed raised ValueError, OSError or OverflowError
(the error depends on how far: 253402300800 is year 10000, 10**18 is too large for the system, 10**19 is too large for a time_t). The feed then failed
for everybody who subscribes to it until somebody deleted the job. A NaN passed the check too, since every comparison with it is false.

The time of a one-shot job is held to 20 years ahead now, and the date helper of the feed is total: a time outside the years 1 to 9999 is shown at the
edge of the range and a value that is not a number as 1970, so a stored time that got in by another way cannot stop the feed either.
"""
import contextlib
import io
import os
import re
import sys
import tempfile
import time
import unittest

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-far-'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_v802_every_store_is_read_and_saved_under_its_lock import _Harness, api  # noqa: E402

FAR = [253402300800, 10 ** 12, 10 ** 18, 10 ** 19, 10 ** 25, 1e30]


class TestTheDateHelperOfTheFeedIsTotal(unittest.TestCase):
    def test_every_number_gives_a_date(self):
        for ts in [0, -1, -62135596800, 253402300799] + FAR + [float('inf'), float('-inf'), float('nan'), None, 'x', '12', 2 ** 63, -2 ** 63, -10 ** 25]:
            with self.subTest(ts=ts):
                self.assertRegex(api._ics_dt(ts), r'^\d{8}T\d{6}Z$')

    def test_a_time_in_range_is_unchanged(self):
        self.assertEqual(api._ics_dt(0), '19700101T000000Z')
        self.assertEqual(api._ics_dt(1700000000), '20231114T221320Z')
        self.assertEqual(api._ics_dt(253402300799), '99991231T235959Z')
        self.assertEqual(api._ics_dt(253402300800), '99991231T235959Z')


class TestAFarTimeIsRefused(_Harness):
    DEV = 'dev1234567890'

    def setUp(self):
        super().setUp()
        api.save(api.DEVICES_FILE, {self.DEV: {'name': 'web01', 'ip': '192.0.2.10'}})

    def add(self, run_at):
        return self.together(api.handle_schedule_add, [{'device_id': self.DEV, 'command': 'reboot', 'run_at': run_at}])[0]

    def jobs(self):
        return (self.fresh('SCHEDULE_FILE') or {}).get('jobs') or []

    def test_a_time_beyond_the_limit_is_refused(self):
        for run_at in [int(time.time()) + 30 * 366 * 86400] + FAR:
            with self.subTest(run_at=run_at):
                self.assertEqual(self.add(run_at), 400)
        self.assertEqual(self.jobs(), [])

    def test_a_time_within_the_limit_is_kept(self):
        for run_at in (int(time.time()) + 3600, int(time.time()) + 19 * 366 * 86400):
            with self.subTest(run_at=run_at):
                self.assertEqual(self.add(run_at), 201)
        self.assertEqual(len(self.jobs()), 2)

    def test_a_time_in_the_past_a_text_and_a_boolean_are_still_refused(self):
        for run_at in (int(time.time()) - 5, 0, -1, '2030-01-01', True, None, [1]):
            with self.subTest(run_at=run_at):
                self.assertEqual(self.add(run_at), 400)

    def test_an_edit_is_held_to_the_same_limit(self):
        self.assertEqual(self.add(int(time.time()) + 3600), 201)
        jid = self.jobs()[0]['id']
        api.method = lambda: 'PUT'          # the harness restores it
        for run_at in (10 ** 19, 253402300800):
            with self.subTest(run_at=run_at):
                got = self.together(api.handle_schedule_update, [{'device_id': self.DEV, 'command': 'reboot', 'run_at': run_at}], jid)
                self.assertEqual(got, [400])
        self.assertLess(self.jobs()[0]['run_at'], int(time.time()) + 86400, 'the job was moved to the far time')


class TestTheFeedBuildsWithAStoredFarTime(_Harness):
    DEV = 'dev1234567890'

    def test_the_feed_is_built_whatever_time_a_job_holds(self):
        cfg = api.load(api.CONFIG_FILE) or {}
        cfg['status_token'] = 'feedtoken1234567890'
        api.save(api.CONFIG_FILE, cfg)
        api.save(api.SCHEDULE_FILE, {'jobs': [
            {'id': 'ok1', 'device_id': self.DEV, 'device_name': 'web01', 'command': 'reboot', 'run_at': int(time.time()) + 3600, 'cron': None, 'recurring': False},
            {'id': 'far', 'device_id': self.DEV, 'device_name': 'web01', 'command': 'reboot', 'run_at': 10 ** 19, 'cron': None, 'recurring': False}]})
        api._LOAD_CACHE.clear()
        real_env = api._env
        api._env = lambda key, default='': 'token=feedtoken1234567890' if key == 'QUERY_STRING' else real_env(key, default)
        out = io.TextIOWrapper(io.BytesIO(), encoding='utf-8')
        try:
            with contextlib.redirect_stdout(out):
                try:
                    api.handle_schedule_ics()
                except SystemExit:
                    pass
            text = out.buffer.getvalue().decode('utf-8', 'replace')
        finally:
            api._env = real_env
        self.assertIn('BEGIN:VCALENDAR', text)
        self.assertEqual(len(re.findall(r'UID:job-', text)), 2, 'both jobs have an event in the feed')
        self.assertIn('END:VCALENDAR', text)


if __name__ == '__main__':
    unittest.main()
