#!/usr/bin/env python3
"""8.0.2 performance: a per-host transaction that changed nothing writes nothing (SQLite and PostgreSQL).

A check-in opens the per-host transaction (`_DeviceUpdate`) twice on a fleet that has custom checks: once for the beat itself and once to evaluate the checks against
the sysinfo it just stored. The second one read the row, changed nothing in the steady state, and wrote the same row back with a new write stamp, on every beat of every
host: a second transaction, a second serialisation of the row and a second `devices.json` stamp. It leaves the row and the stamp alone when the text it would store is the text
that is already stored and `last_seen` is the same.

Held here (the JSON backend rewrites its one file for any block, so these tests need a SQL backend and skip on JSON):
  * a block that changes nothing leaves the stored row and the store's write stamp as they were;
  * a block that changes a field writes it and moves the stamp;
  * a `last_seen` lower than the stored one is still lifted to it, and that alone writes nothing;
  * a row stored in another layout (spaces, another key order) is rewritten once, in the layout the product writes, and is left alone after that;
  * the real producer: the custom-check evaluation a check-in runs writes the host row once to seed its state and not again while nothing moves.
Run with RP_STORAGE_BACKEND=sqlite, or postgres with RP_PG_DSN set.
"""
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-perf-unchanged-'))
_TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_TESTS.parent / 'server' / 'cgi-bin'))

from test_ip_intel import _fresh_api  # noqa: E402

NOW = 0     # taken in setUpModule, when the tests start: a clock read at import is up to an hour old when discover gets to this module


def setUpModule():
    global NOW
    NOW = int(time.time())


class TestAnUnchangedBlockWritesNothing(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.api = _fresh_api()
        cls.db = cls.api._dbmod()
        if cls.db is None:
            raise unittest.SkipTest('the JSON backend rewrites its one file for any block')

    def setUp(self):
        api = self.api
        # the hosts of an earlier module or test stay in a database that is shared (PostgreSQL), and a save never lowers a stored `last_seen`: start from no hosts, so that `last_seen` is what this test stores
        api.save(api.DEVICES_FILE, {})
        api.save(api.DEVICES_FILE, {
            'h1': {'name': 'web01', 'last_seen': NOW - 60, 'sysinfo': {'proc_names': ['sshd', 'nginx'], 'cpu_percent': 12.5}},
            'h2': {'name': 'db01', 'last_seen': NOW - 60},
        })
        api.save(api.CONFIG_FILE, {})
        api._begin_request()
        self.addCleanup(api._end_request)

    # the stored row and the stamp, read from the backend itself
    def raw(self, dev_id):
        conn = self.db._connect(self.api.DATA_DIR)
        mark = '%s' if self.db.__name__.endswith('_pg') else '?'
        row = conn.execute('SELECT doc, last_seen FROM devices WHERE id=' + mark, (dev_id,)).fetchone()
        return row['doc'], int(row['last_seen'])

    def put_raw(self, dev_id, text):
        conn = self.db._connect(self.api.DATA_DIR)
        mark = '%s' if self.db.__name__.endswith('_pg') else '?'
        conn.execute('UPDATE devices SET doc=' + mark + ' WHERE id=' + mark, (text, dev_id))

    def stamp(self):
        return self.api.backend_mtime(self.api.DEVICES_FILE)

    def test_a_block_that_changes_nothing_leaves_the_row_and_the_stamp_alone(self):
        api = self.api
        before_row, before_stamp = self.raw('h1'), self.stamp()
        time.sleep(0.02)
        with api._DeviceUpdate('h1') as d:
            self.assertEqual(d['h1']['name'], 'web01')
        self.assertEqual(self.raw('h1'), before_row)
        self.assertEqual(self.stamp(), before_stamp, 'the write stamp of the hosts store moved for a block that wrote nothing')

    def test_a_block_that_changes_a_field_writes_it_and_moves_the_stamp(self):
        """Control: the same instrument sees a write when there is one."""
        api = self.api
        before_stamp = self.stamp()
        time.sleep(0.02)
        with api._DeviceUpdate('h1') as d:
            d['h1']['name'] = 'web01-renamed'
        self.assertEqual(json.loads(self.raw('h1')[0])['name'], 'web01-renamed')
        self.assertGreater(self.stamp(), before_stamp)

    def test_a_new_last_seen_is_a_change(self):
        api = self.api
        before_stamp = self.stamp()
        time.sleep(0.02)
        with api._DeviceUpdate('h1') as d:
            d['h1']['last_seen'] = NOW
        self.assertEqual(self.raw('h1')[1], NOW)
        self.assertGreater(self.stamp(), before_stamp)

    def test_a_lower_last_seen_is_lifted_to_the_stored_one_and_writes_nothing(self):
        api = self.api
        before_row, before_stamp = self.raw('h1'), self.stamp()
        time.sleep(0.02)
        with api._DeviceUpdate('h1') as d:
            d['h1']['last_seen'] = 5                          # a stale writer: the stored value wins, as it always has
        self.assertEqual(self.raw('h1'), before_row)
        self.assertEqual(self.raw('h1')[1], NOW - 60)
        self.assertEqual(self.stamp(), before_stamp)

    def test_a_row_stored_in_another_layout_is_rewritten_once_and_then_left_alone(self):
        api = self.api
        doc = json.loads(self.raw('h2')[0])
        self.put_raw('h2', json.dumps(doc, indent=2))         # spaces and newlines: the same document, another text
        self.assertNotEqual(self.raw('h2')[0], self.db._dumps(doc))
        with api._DeviceUpdate('h2') as d:
            self.assertEqual(d['h2']['name'], 'db01')
        self.assertEqual(self.raw('h2')[0], self.db._dumps(doc), 'the row was not rewritten in the layout the product writes')
        again = self.stamp()
        time.sleep(0.02)
        with api._DeviceUpdate('h2') as d:
            self.assertEqual(d['h2']['name'], 'db01')
        self.assertEqual(self.stamp(), again)

    def test_a_host_that_does_not_exist_is_still_not_created(self):
        api = self.api
        with api._DeviceUpdate('nobody') as d:
            self.assertEqual(d, {})
        conn = self.db._connect(api.DATA_DIR)
        mark = '%s' if self.db.__name__.endswith('_pg') else '?'
        self.assertIsNone(conn.execute('SELECT id FROM devices WHERE id=' + mark, ('nobody',)).fetchone())

    def test_the_custom_check_evaluation_of_a_check_in_writes_the_row_once(self):
        api = self.api
        api.save(api.CONFIG_FILE, {'custom_checks': [{'id': 'c1', 'name': 'sshd up', 'type': 'process', 'param': 'sshd', 'target_kind': 'all'}]})
        api._begin_request()
        api._ingest_custom_check_results('h1', 'web01')       # seeds the state of the check: the row changes
        seeded_row, seeded_stamp = self.raw('h1'), self.stamp()
        self.assertEqual(json.loads(seeded_row[0])['custom_check_state']['c1']['status'], 'ok')
        time.sleep(0.02)
        for _ in range(3):                                    # beat after beat, with nothing moving
            api._begin_request()
            api._ingest_custom_check_results('h1', 'web01')
        self.assertEqual(self.raw('h1'), seeded_row)
        self.assertEqual(self.stamp(), seeded_stamp, 'the check evaluation rewrote an unchanged row')
        # and when the host stops running the process the state moves and is written
        with api._DeviceUpdate('h1') as d:
            d['h1']['sysinfo']['proc_names'] = ['nginx']
        api._begin_request()
        api._ingest_custom_check_results('h1', 'web01')
        self.assertEqual(json.loads(self.raw('h1')[0])['custom_check_state']['c1']['status'], 'critical')
        self.assertGreater(self.stamp(), seeded_stamp)


if __name__ == '__main__':
    unittest.main()
