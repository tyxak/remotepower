#!/usr/bin/env python3
"""8.0.2: Postgres through PgBouncer in transaction mode (the default of packaging/pgbouncer-setup.sh).

Two places used a SESSION advisory lock, which belongs to one server connection and which a transaction pooler does not keep on one:

1. storage_pg._ensure_schema took pg_advisory_lock, ran the DDL and called pg_advisory_unlock on an autocommit connection. Through the pooler the lock and the unlock could reach two
   different server connections: the unlock answered false and the lock stayed with an idle pooled connection until the pooler closed it, and the next process to start blocked in its
   own pg_advisory_lock (a start-up stall after a deploy). The DDL runs in one explicit transaction under pg_advisory_xact_lock now, which goes with the transaction.
2. scheduler.acquire_pg_leader_lock held pg_try_advisory_lock on one connection for the life of the process, so through the pooler a second node could take the same lock on another
   server connection and two schedulers each believed they were the leader. The leader is a lease row now (storage_pg.lease), taken and renewed with one statement every tick.

There is no Postgres on the machine that runs these tests, so the statements the code sends are read from a stand-in connection, and the SQL of the lease is run on SQLite (which
reads `ON CONFLICT ... DO UPDATE ... WHERE ... RETURNING` the way Postgres does) with the clock function swapped for SQLite's own.
"""
import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-pgpool-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
import scheduler  # noqa: E402
import storage_pg  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


class FakeConn:
    """Records what is sent. `status` is psycopg's transaction status (0 idle, 2 in a transaction), moved by BEGIN, COMMIT, ROLLBACK."""

    class _Info:
        def __init__(self, outer):
            self.outer = outer

        @property
        def transaction_status(self):
            return self.outer.status

    CURRENT = object()

    def __init__(self, version=CURRENT, kv=None, fail_on=None):
        self.log = []
        self.status = 0
        self.version = storage_pg.SCHEMA_VERSION if version is FakeConn.CURRENT else version      # None: the schema_meta row is not there yet
        self.kv = kv or {}
        self.fail_on = fail_on
        self.info = FakeConn._Info(self)
        self._row = None

    def execute(self, sql, params=None):
        s = ' '.join(str(sql).split())
        self.log.append(s)
        if self.fail_on and self.fail_on in s:
            raise RuntimeError('simulated failure on ' + self.fail_on)
        if s == 'BEGIN':
            self.status = 2
        elif s in ('COMMIT', 'ROLLBACK'):
            self.status = 0
        self._row = None
        if s.startswith('SELECT value FROM schema_meta'):
            self._row = {'value': str(self.version)} if self.version is not None else None
        elif s.startswith('SELECT doc FROM kv WHERE path='):
            doc = self.kv.get(params[0])
            self._row = {'doc': json.dumps(doc)} if doc is not None else None
        return self

    def fetchone(self):
        return self._row


class TestTheSchemaStepKeepsItsLockOnOneConnection(unittest.TestCase):

    def setUp(self):
        self.addCleanup(storage_pg._SCHEMA_OK.update, dict(storage_pg._SCHEMA_OK))
        storage_pg._SCHEMA_OK.update(pid=None, gen=None)

    def test_the_ddl_runs_in_one_transaction_under_a_transaction_scoped_lock(self):
        conn = FakeConn()
        storage_pg._ensure_schema(conn)
        log = conn.log
        self.assertEqual(log[0], 'BEGIN')
        self.assertEqual(log[1], 'SELECT pg_advisory_xact_lock(%s)')
        self.assertEqual(log[-1], 'COMMIT')
        self.assertEqual(log.count('BEGIN'), 1, 'one transaction for the whole schema step')
        self.assertEqual(log.count('COMMIT'), 1)
        self.assertTrue(any(s.startswith('CREATE TABLE IF NOT EXISTS kv') for s in log[2:-1]), 'the DDL is between the lock and the commit')
        self.assertEqual(storage_pg._SCHEMA_OK['pid'], os.getpid())

    def test_no_session_advisory_lock_is_taken_or_released(self):
        conn = FakeConn()
        storage_pg._ensure_schema(conn)
        text = '\n'.join(conn.log)
        self.assertNotIn('pg_advisory_lock(', text)
        self.assertNotIn('pg_advisory_unlock', text, 'there is no unlock to send to the wrong server connection')
        src = (ROOT / 'server' / 'cgi-bin' / 'storage_pg.py').read_text(encoding='utf-8')
        for call in ('pg_advisory_lock(', 'pg_advisory_unlock(', 'pg_try_advisory_lock('):
            self.assertNotIn('"SELECT ' + call, src)
            self.assertNotIn("'SELECT " + call, src)

    def test_a_failure_in_the_ddl_rolls_the_transaction_back_and_is_raised(self):
        conn = FakeConn(fail_on='CREATE TABLE IF NOT EXISTS entity')
        with self.assertRaises(RuntimeError):
            storage_pg._ensure_schema(conn)
        self.assertEqual(conn.log[-1], 'ROLLBACK')
        self.assertNotIn('COMMIT', conn.log)
        self.assertIsNone(storage_pg._SCHEMA_OK['pid'], 'the step is not marked done')

    def test_it_runs_once_for_a_process(self):
        conn = FakeConn()
        storage_pg._ensure_schema(conn)
        n = len(conn.log)
        storage_pg._ensure_schema(conn)
        self.assertEqual(len(conn.log), n)

    def test_the_cold_blob_migrations_join_the_transaction_with_savepoints(self):
        """An older schema runs the migrations inside the same transaction: a savepoint for each file, and no BEGIN or COMMIT of their own that would end the lock early."""
        orig = storage_pg._save_wrapped
        storage_pg._save_wrapped = lambda conn, n, blob: conn.execute('-- wrapped ' + n)
        self.addCleanup(setattr, storage_pg, '_save_wrapped', orig)
        first_entity = storage_pg.storage._COLD_TO_ENTITY_V3[0]
        first_wrapped = storage_pg.storage._COLD_TO_WRAPPED_V6[0]
        conn = FakeConn(version=None, kv={first_entity: {'a': {'x': 1}}, first_wrapped: {'#meta': {}, 'rows': []}})
        storage_pg._ensure_schema(conn)
        log = conn.log
        self.assertEqual((log.count('BEGIN'), log.count('COMMIT')), (1, 1), 'the migrations did not open or close a transaction: %s' % [s for s in log if s in ('BEGIN', 'COMMIT', 'ROLLBACK')])
        self.assertIn('SAVEPOINT rp_cold', log)
        self.assertIn('RELEASE SAVEPOINT rp_cold', log)
        self.assertGreater(log.index('SAVEPOINT rp_cold'), log.index('SELECT pg_advisory_xact_lock(%s)'))
        self.assertLess(log.index('RELEASE SAVEPOINT rp_cold'), len(log) - 1 - log[::-1].index('COMMIT') + 1)
        self.assertIn('DELETE FROM kv WHERE path=%s', log)

    def test_a_file_that_fails_rolls_back_to_its_savepoint_and_the_step_goes_on(self):
        first_entity = storage_pg.storage._COLD_TO_ENTITY_V3[0]
        conn = FakeConn(version=None, kv={first_entity: {'a': {'x': 1}}}, fail_on='INSERT INTO entity')
        storage_pg._ensure_schema(conn)
        self.assertIn('ROLLBACK TO SAVEPOINT rp_cold', conn.log)
        self.assertNotIn('ROLLBACK', conn.log, 'the whole transaction is not rolled back for one file')
        self.assertEqual(conn.log[-1], 'COMMIT')
        self.assertNotIn('DELETE FROM kv WHERE path=%s', conn.log, 'the blob stays where load() still finds it')

    def test_called_on_its_own_a_migration_still_owns_its_transaction(self):
        first_entity = storage_pg.storage._COLD_TO_ENTITY_V3[0]
        conn = FakeConn(kv={first_entity: {'a': {'x': 1}}})
        storage_pg._migrate_cold_to_entity_pg(conn, [first_entity])
        self.assertEqual([s for s in conn.log if s in ('BEGIN', 'COMMIT') or 'SAVEPOINT' in s], ['BEGIN', 'COMMIT'])


# the SQL of the lease, run on SQLite: the clock function of Postgres swapped for SQLite's, the placeholders for question marks
class Clock:
    now = 1_000_000.0


def _sqlite_lease(db, sql, params):
    """Run the lease statement on SQLite with `now` fixed by Clock."""
    stmt = sql.replace('extract(epoch from now())', '%d' % Clock.now).replace('%s', '?')
    return db.execute(stmt, params).fetchone()


class TestTheLeaseIsOneStatement(unittest.TestCase):

    def setUp(self):
        self.db = sqlite3.connect(':memory:')
        self.db.execute('CREATE TABLE scheduler_lease (name TEXT PRIMARY KEY, holder TEXT NOT NULL, expires DOUBLE PRECISION NOT NULL)')
        self.sent = []

        class Conn:
            def __init__(inner):
                pass

            def execute(inner, sql, params=None):
                self.sent.append(' '.join(sql.split()))
                row = _sqlite_lease(self.db, sql, params) if sql.lstrip().startswith('INSERT') else None
                if sql.lstrip().startswith('UPDATE'):
                    self.db.execute(sql.replace('%s', '?'), params)
                    row = None

                class R:
                    def fetchone(r):
                        return {'holder': row[0]} if row else None
                return R()
        self._orig = storage_pg._connect
        storage_pg._connect = lambda data_dir=None: Conn()
        self.addCleanup(setattr, storage_pg, '_connect', self._orig)
        Clock.now = 1_000_000.0

    def test_the_first_node_takes_a_free_lease_and_the_second_is_refused(self):
        self.assertTrue(storage_pg.lease('scheduler', 'node-a', 180))
        self.assertFalse(storage_pg.lease('scheduler', 'node-b', 180), 'two nodes asking get one True')

    def test_the_holder_renews_and_the_lease_moves_forward(self):
        self.assertTrue(storage_pg.lease('scheduler', 'node-a', 180))
        Clock.now += 100
        self.assertTrue(storage_pg.lease('scheduler', 'node-a', 180))
        Clock.now += 100                    # 200 s after the first take: past the first lease, inside the renewed one
        self.assertFalse(storage_pg.lease('scheduler', 'node-b', 180))

    def test_a_lapsed_lease_is_taken_over_and_the_old_holder_is_then_refused(self):
        self.assertTrue(storage_pg.lease('scheduler', 'node-a', 180))
        Clock.now += 181
        self.assertTrue(storage_pg.lease('scheduler', 'node-b', 180))
        self.assertFalse(storage_pg.lease('scheduler', 'node-a', 180), 'node-a was away longer than its lease and must find that out')

    def test_a_released_lease_is_free_at_once(self):
        self.assertTrue(storage_pg.lease('scheduler', 'node-a', 180))
        storage_pg.release_lease('scheduler', 'node-a')
        self.assertTrue(storage_pg.lease('scheduler', 'node-b', 180))

    def test_another_nodes_release_changes_nothing(self):
        self.assertTrue(storage_pg.lease('scheduler', 'node-a', 180))
        storage_pg.release_lease('scheduler', 'node-b')
        self.assertFalse(storage_pg.lease('scheduler', 'node-b', 180))

    def test_it_is_one_statement_on_the_database_clock(self):
        storage_pg.lease('scheduler', 'node-a', 180)
        self.assertEqual(len(self.sent), 1)
        self.assertIn('extract(epoch from now())', self.sent[0], 'the database decides when a lease lapsed, not the node')
        self.assertIn('ON CONFLICT (name) DO UPDATE', self.sent[0])

    def test_the_table_is_created_with_the_schema(self):
        conn = FakeConn()
        storage_pg._SCHEMA_OK.update(pid=None, gen=None)
        storage_pg._ensure_schema(conn)
        self.assertTrue(any(s.startswith('CREATE TABLE IF NOT EXISTS scheduler_lease (') for s in conn.log))


class TestTheSchedulerAsksEveryTick(unittest.TestCase):

    def setUp(self):
        self.saved = os.environ.get('RP_STORAGE_BACKEND')
        os.environ['RP_STORAGE_BACKEND'] = 'postgres'
        self.calls = []
        # the scheduler imports storage_pg when it asks, so the copy to patch is the one sys.modules holds now (a module that popped it earlier leaves a newer one)
        import importlib
        self.pg = importlib.import_module('storage_pg')
        self._orig = (self.pg.lease, self.pg.release_lease)
        self.answer = [True]
        self.pg.lease = lambda name, holder, ttl: (self.calls.append(('lease', name, holder, ttl)) or self.answer[0])
        self.pg.release_lease = lambda name, holder: self.calls.append(('release', name, holder))
        self.addCleanup(self.restore)

    def restore(self):
        self.pg.lease, self.pg.release_lease = self._orig
        if self.saved is None:
            os.environ.pop('RP_STORAGE_BACKEND', None)
        else:
            os.environ['RP_STORAGE_BACKEND'] = self.saved

    def test_the_node_that_wins_gets_its_own_name_back(self):
        got = scheduler.acquire_pg_leader_lock()
        self.assertEqual(got, scheduler._pg_node_id())
        self.assertEqual(self.calls[0][:2], ('lease', 'scheduler'))

    def test_a_node_that_loses_gets_none_and_is_idle(self):
        self.answer[0] = False
        self.assertIsNone(scheduler.acquire_pg_leader_lock())

    def test_a_database_that_cannot_be_reached_falls_back_to_the_host_lock(self):
        def boom(*a, **k):
            raise RuntimeError('no database')
        self.pg.lease = boom
        self.assertEqual(scheduler.acquire_pg_leader_lock(), 'n/a')

    def test_without_postgres_there_is_nothing_to_elect(self):
        os.environ.pop('RP_STORAGE_BACKEND', None)
        self.assertEqual(scheduler.acquire_pg_leader_lock(), 'n/a')
        self.assertEqual(self.calls, [])

    def test_the_lease_outlives_a_slow_tick(self):
        self.assertGreaterEqual(scheduler._pg_lease_ttl(60), 180)
        self.assertGreaterEqual(scheduler._pg_lease_ttl(5), 90, 'never under a minute and a half')
        self.assertEqual(scheduler._pg_lease_ttl(600), 1800)

    def test_the_lease_is_given_back_on_the_way_out(self):
        scheduler.release_pg_leader_lock('node-a')
        self.assertEqual(self.calls, [('release', 'scheduler', 'node-a')])
        scheduler.release_pg_leader_lock('n/a')
        scheduler.release_pg_leader_lock(None)
        self.assertEqual(len(self.calls), 1, 'nothing was held, so nothing is given back')

    def test_the_loop_asks_on_every_tick_and_a_sigterm_ends_it_through_the_release(self):
        src = (ROOT / 'server' / 'cgi-bin' / 'scheduler.py').read_text(encoding='utf-8')
        main = src[src.index('def main('):src.index("if __name__ == '__main__'")]
        self.assertIn('pg_lock = acquire_pg_leader_lock()', main)
        self.assertNotIn('if pg_lock is None:\n            pg_lock = acquire_pg_leader_lock()', main, 'once held, a lease is renewed, so it is asked for on every tick')
        self.assertIn('signal.SIGTERM', main)
        self.assertIn('release_pg_leader_lock', main)


class TestTheGuidesSayWhatTheCodeDoes(unittest.TestCase):

    def test_the_guides_name_the_lease_and_the_transaction_lock(self):
        scaling = (ROOT / 'docs' / 'scaling.md').read_text(encoding='utf-8')
        self.assertIn('a lease row in the database', scaling)
        self.assertNotIn('a `pg_advisory_lock` make it', scaling)
        self.assertIn('transaction-scoped advisory lock', scaling)
        self.assertIn('not a session lock', scaling)
        for name in ('wsgi.md', 'architecture.md', 'internals.md'):
            text = (ROOT / 'docs' / name).read_text(encoding='utf-8')
            self.assertNotIn('pg_advisory_lock', text, name)


if __name__ == '__main__':
    unittest.main()
