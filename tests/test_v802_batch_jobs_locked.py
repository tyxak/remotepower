#!/usr/bin/env python3
"""8.0.2: the batch job store is written under its lock (a reader's find: the installer file route read, added and saved the store without one).

The Rollouts page follows what a batch did through one store of jobs. Four routes added a job to it by reading the store, adding to the copy and saving the copy, and the two polls that every open
Rollouts page makes wrote back the copy they had read after dropping the expired jobs. A request that added a job between the read and the write lost it: the page then showed nothing for a command that
had been queued, and the install that was queued ran with nobody following it.

Now one helper adds a job under the lock (`_add_batch_job`), one helper gives a poll the store with the expired jobs dropped and writes only when there are some, under the lock
(`_batch_jobs_current`), and a ratchet holds every other write of the store to the one that replaces it whole (the Clear button).
The planted faults are in `<internal docs>/dev-tools/sweep-8.0.2/specs/spec_batchjobs.py`.
"""
import ast
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-batchjobs-'))
_TESTS = Path(__file__).resolve().parent
_CGI = _TESTS.parent / 'server' / 'cgi-bin'
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_CGI))

from request_harness import RequestCase  # noqa: E402


def setUpModule():
    import api_guard
    import env_guard

    api_guard.save(__name__)
    env_guard.save(__name__)


def tearDownModule():
    import api_guard
    import env_guard

    env_guard.restore(__name__)
    api_guard.restore(__name__)


def _job(job_id, created=None):
    return {'id': job_id, 'kind': 'install', 'label': 'install ' + job_id, 'actor': 'a', 'created': int(time.time()) if created is None else created, 'targets': [], 'per_device': {}}


class TestAJobIsAddedUnderTheLock(RequestCase):
    def jobs(self):
        self.api._LOAD_CACHE.clear()
        return sorted((self.api.load(self.api.BATCH_JOBS_FILE) or {}).get('jobs', {}))

    def test_a_job_is_added_and_the_expired_ones_go(self):
        self.api._add_batch_job(_job('old', created=int(time.time()) - self.api.BATCH_JOB_TTL_SEC - 10))
        self.api._add_batch_job(_job('one'))
        self.api._add_batch_job(_job('two'))
        self.assertEqual(self.jobs(), ['one', 'two'])

    def test_jobs_added_at_the_same_time_are_all_kept(self):
        """Eight requests add twenty-five jobs each, as fast as they can. A job written from a copy that was read before another one was added is gone: with the old pair of load and save a run of this kind lost some."""
        errors = []

        def add(n):
            try:
                for k in range(25):
                    self.api._add_batch_job(_job('t%d-%02d' % (n, k)))
            except Exception as exc:                          # the thread's own failure is the test's
                errors.append(exc)

        threads = [threading.Thread(target=add, args=(n,)) for n in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(120)
        self.assertEqual(errors, [])
        self.assertEqual(len(self.jobs()), 200)

    def test_a_poll_that_finds_an_expired_job_drops_it_and_keeps_a_job_added_in_between(self):
        stale = {'jobs': {'old': _job('old', created=int(time.time()) - self.api.BATCH_JOB_TTL_SEC - 10)}}
        self.api.save(self.api.BATCH_JOBS_FILE, stale)
        self.api._LOAD_CACHE.clear()
        real_load = self.api.load
        fired = []

        def load_then_another_request_adds(path, *a, **k):
            data = real_load(path, *a, **k)
            if path == self.api.BATCH_JOBS_FILE and not fired:
                fired.append(1)
                self.api._add_batch_job(_job('added-between'))
            return data

        with mock.patch.object(self.api, 'load', load_then_another_request_adds):
            seen = self.api._batch_jobs_current()
        self.assertEqual(fired, [1], 'control: the other request ran')
        self.assertEqual(self.jobs(), ['added-between'], 'the expired one is gone and the new one was not written over')
        self.assertIn('added-between', seen['jobs'])

    def test_a_poll_with_nothing_expired_writes_nothing_and_takes_no_lock(self):
        self.api._add_batch_job(_job('one'))
        taken = []
        real = self.api._LockedUpdate

        def watch(path, *a, **k):
            taken.append(path)
            return real(path, *a, **k)

        with mock.patch.object(self.api, '_LockedUpdate', watch):
            seen = self.api._batch_jobs_current()
        self.assertEqual((taken, sorted(seen['jobs'])), ([], ['one']))

    def test_the_two_polls_and_the_four_adding_routes_use_the_helpers(self):
        src = (_CGI / 'api.py').read_text(encoding='utf-8')
        for name in ('handle_exec_batch_status', 'handle_batch_jobs_list'):
            body = _function(src, name)
            self.assertIn('_batch_jobs_current()', body, name)
            self.assertNotIn('BATCH_JOBS_FILE', body, name + ' does not touch the store itself')
        for name in ('_handle_pkg_action', 'handle_exec_batch'):
            body = _function(src, name)
            self.assertIn('_add_batch_job(', body, name)
            self.assertNotIn('BATCH_JOBS_FILE', body, name)
        self.assertIn('A._add_batch_job(', (_CGI / 'installer_file_handlers.py').read_text(encoding='utf-8'))


def _function(src, name):
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.FunctionDef) and node.name == name:
            return ast.get_source_segment(src, node) or ''
    raise AssertionError(name + ' not found')


class TestNoOtherWriteOfTheStoreIsFromACopy(unittest.TestCase):
    """The class, enumerated: every save of BATCH_JOBS_FILE in the server is the one that writes a whole new store (an empty one), and every other write goes through the lock."""

    def sites(self):
        found = []
        for path in sorted(_CGI.glob('*.py')):
            tree = ast.parse(path.read_text(encoding='utf-8'))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call) or not node.args:
                    continue
                func = node.func
                name = func.attr if isinstance(func, ast.Attribute) else getattr(func, 'id', '')
                first = node.args[0]
                target = first.attr if isinstance(first, ast.Attribute) else getattr(first, 'id', '')
                if target == 'BATCH_JOBS_FILE' and name in ('save', '_LockedUpdate'):
                    found.append((path.name, node.lineno, name, len(node.args) > 1 and isinstance(node.args[1], ast.Dict)))
        return found

    def test_every_save_of_the_store_replaces_it_whole_and_the_rest_take_the_lock(self):
        sites = self.sites()
        saves = [s for s in sites if s[2] == 'save']
        locks = [s for s in sites if s[2] == '_LockedUpdate']
        self.assertGreaterEqual(len(locks), 2, 'control: the derivation sees the writes that take the lock (' + repr(sites) + ')')
        self.assertEqual([s for s in saves if not s[3]], [], 'a save of the job store from a copy that was read before: use _add_batch_job, _batch_jobs_current or _LockedUpdate')
        self.assertEqual(len(saves), 1, 'the Clear button is the one that replaces the store whole: %r' % (saves,))


if __name__ == '__main__':
    unittest.main()
