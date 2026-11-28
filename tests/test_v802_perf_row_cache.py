#!/usr/bin/env python3
"""8.0.2 performance: the stores of a SQL backend keep their parsed rows from one request to the next.

A request read every store it needed from its stored text: the hosts store, which nearly every request asks first (800 rows parsed one by one, then each checked against the
store's shape, 55 ms of CPU at 800 hosts), and the thirty stores the dashboard pages read. A row changes when its host checks in, so between two requests most rows are the text they
were. `api._load_uncached` now keeps, for each row, the text it was read from and the row it made, and parses a row again only when the stored text differs. A store kept as one
document (64 KB or more) is kept the same way, as one text and one parse.

Held here (the JSON backend has one file and no row to compare, so these skip there; run with RP_STORAGE_BACKEND=sqlite, or postgres with RP_PG_DSN set):
  * the result is what the whole-store read made of the store: the same rows in the same order, the repair of the shape registry applied, a row the registry leaves out left out;
  * counts, never time: the second read of an unchanged store parses no row, a changed row is parsed once and read as changed, a deleted row is gone, a new row is there;
  * an unchanged row is the SAME object at the next read (that is the saving), and `load()` still hands out a copy that a caller may write into;
  * a caller that writes into a row it was handed to read is found: each read checks one kept row against its text and starts over, and the strict mode of the tests checks all of them;
  * what is kept is bounded by the size of the stored text: the stores read longest ago leave first, a store over the whole allowance is not kept and costs the others nothing;
  * the switches: RP_ROW_CACHE_MB=0, and an opted-in row-level-security connection, read the whole store as before; the settings document is never kept;
  * the registry's repair of a batch of rows equals its repair of the store only for a store whose shape is row by row, and the population of the entity stores is held to that.
"""
import io
import json
import os
import sys
import tempfile
import time
import unittest
from contextlib import redirect_stderr
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-perf-rowcache-'))
_TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_TESTS.parent / 'server' / 'cgi-bin'))

from test_ip_intel import _fresh_api  # noqa: E402


def _fleet(now):
    return {
        'h1': {'name': 'web01', 'group': 'web', 'last_seen': now - 5, 'tags': ['prod', 'eu'], 'sysinfo': {'proc_names': ['sshd', 'nginx'], 'cpu_count': 4}},
        'h2': {'name': 'db01', 'group': 'db', 'last_seen': now - 9, 'sysinfo': {'packages': {'manager': 'apt', 'count': 412}}},
        'h3': {'name': 'cache01', 'group': 'web', 'last_seen': now - 20},
        'h4': {'name': 'mail01', 'group': 'mail', 'last_seen': now - 31, 'sysinfo': {'proc_names': ['postfix']}},
    }


class _Base(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.api = _fresh_api()
        cls.db = cls.api._dbmod()
        if cls.db is None:
            raise unittest.SkipTest('the JSON backend reads one file: there is no row to compare')
        cls.mark = '%s' if cls.db.__name__.endswith('_pg') else '?'

    def setUp(self):
        api = self.api
        self.now = int(time.time())
        api.save(api.DEVICES_FILE, _fleet(self.now))
        api._row_cache_forget()
        for k in api._ROW_CACHE_STATS:
            api._ROW_CACHE_STATS[k] = 0
        for name in ('RP_ROW_CACHE_VERIFY', 'RP_ROW_CACHE_MB'):
            self.addCleanup(os.environ.pop, name, None)

    def conn(self):
        return self.db._connect(self.api.DATA_DIR)

    def read(self, path=None):
        """One request's cold read of a store: what `_load_ro` gets."""
        self.api._LOAD_CACHE.clear()
        return self.api._load_uncached(path or self.api.DEVICES_FILE)

    def reference(self, path=None):
        """What the whole-store read made of the store before the cache: the backend's load and the registry's repair of the whole document."""
        path = path or self.api.DEVICES_FILE
        return self.api._shape_fix(path, self.db.load(path))

    def stats(self):
        return dict(self.api._ROW_CACHE_STATS)

    def key(self, path=None):
        path = path or self.api.DEVICES_FILE
        return (self.db.__name__, str(path.parent), path.name)

    # raw rows of the hosts store
    def put_raw(self, host_id, text):
        self.conn().execute('UPDATE devices SET doc=' + self.mark + ' WHERE id=' + self.mark, (text, host_id))

    def insert_raw(self, host_id, text):
        self.conn().execute('INSERT INTO devices(id, doc, last_seen) VALUES(' + self.mark + ',' + self.mark + ',0)', (host_id, text))

    def delete_raw(self, host_id):
        self.conn().execute('DELETE FROM devices WHERE id=' + self.mark, (host_id,))


class TestTheResultIsTheWholeStoreRead(_Base):

    def test_the_same_hosts_in_the_same_order_as_the_whole_store_read(self):
        got = self.read()
        want = self.reference()
        self.assertEqual(got, want)
        self.assertEqual(list(got), list(want))

    def test_the_same_again_from_the_kept_rows(self):
        self.read()
        got = self.read()
        want = self.reference()
        self.assertEqual(got, want)
        self.assertEqual(list(got), list(want))

    def test_the_repair_of_the_registry_is_applied_to_a_row_that_needs_it(self):
        """`sysinfo.packages` is a map; a row that stores a text there is repaired when the store is read, and that holds for the kept row too."""
        broken = dict(_fleet(self.now)['h2'])
        broken['sysinfo'] = {'packages': 'apt', 'proc_names': ['sshd', 5]}
        self.put_raw('h2', json.dumps(broken, sort_keys=True))
        got = self.read()
        want = self.reference()
        self.assertEqual(got, want)
        self.assertNotEqual(got['h2'], broken, 'the registry left a wrong field in the row: the test would prove nothing')
        self.assertEqual(self.read()['h2'], want['h2'], 'the kept row differs from the repaired one')

    def test_a_row_the_registry_leaves_out_is_left_out_and_stays_out(self):
        self.insert_raw('hbad', 'null')
        self.insert_raw('hlist', '[1, 2]')
        self.insert_raw('hnum', '42')
        want = self.reference()
        self.assertNotIn('hbad', want)
        got = self.read()
        self.assertEqual(got, want)
        for h in ('hbad', 'hlist', 'hnum'):
            self.assertNotIn(h, got)
        before = self.stats()
        self.assertEqual(self.read(), want)
        self.assertEqual(self.stats()['parsed'], before['parsed'], 'a row that was left out was parsed again')

    def test_a_row_that_does_not_parse_raises_as_the_whole_store_read_did(self):
        self.insert_raw('hjunk', '{not json')
        with self.assertRaises(ValueError):
            self.read()
        with self.assertRaises(ValueError):
            self.reference()

    def test_an_empty_store_reads_as_empty(self):
        for h in list(_fleet(self.now)):
            self.delete_raw(h)
        self.assertEqual(self.read(), {})
        self.assertEqual(self.read(), {})


class TestRowsAreParsedOnlyWhenTheirTextChanged(_Base):

    def test_the_first_read_parses_every_row_and_the_second_none(self):
        self.read()
        self.assertEqual(self.stats()['parsed'], 4)
        self.assertEqual(self.stats()['reused'], 0)
        self.read()
        self.assertEqual(self.stats()['parsed'], 4)
        self.assertEqual(self.stats()['reused'], 4)

    def test_a_row_that_changed_is_read_as_changed_and_parsed_once(self):
        api = self.api
        before = self.read()
        self.assertEqual(before['h3']['name'], 'cache01')
        with api._DeviceUpdate('h3') as d:
            d['h3']['name'] = 'cache01-renamed'
            d['h3']['last_seen'] = self.now
        mark = self.stats()
        after = self.read()
        self.assertEqual(after['h3']['name'], 'cache01-renamed')
        self.assertEqual(after['h3']['last_seen'], self.now)
        self.assertEqual(self.stats()['parsed'] - mark['parsed'], 1)
        self.assertEqual(self.stats()['reused'] - mark['reused'], 3)
        self.assertEqual(after, self.reference())

    def test_a_row_that_changed_back_is_the_old_row_again(self):
        api = self.api
        self.read()
        with api._DeviceUpdate('h1') as d:
            d['h1']['name'] = 'temporary'
        self.assertEqual(self.read()['h1']['name'], 'temporary')
        with api._DeviceUpdate('h1') as d:
            d['h1']['name'] = 'web01'
        self.assertEqual(self.read()['h1']['name'], 'web01')

    def test_a_deleted_host_is_gone_and_a_new_host_is_there(self):
        api = self.api
        self.read()
        self.delete_raw('h4')
        self.assertNotIn('h4', self.read())
        mark = self.stats()
        api.save(api.DEVICES_FILE, dict(_fleet(self.now), h9={'name': 'new01', 'last_seen': self.now}))
        after = self.read()
        self.assertIn('h9', after)
        self.assertIn('h4', after)
        self.assertEqual(after, self.reference())
        self.assertEqual(self.stats()['parsed'] - mark['parsed'], 2, 'only the two new rows should have been parsed (h4 came back, h9 is new)')

    def test_a_write_by_another_process_is_read_at_once(self):
        """The stored text is compared on every read: there is no write path to tell the cache about, so a write from anywhere is seen."""
        self.read()
        doc = dict(self.db.load(self.api.DEVICES_FILE)['h2'])
        doc['name'] = 'written-behind-the-cache'
        self.put_raw('h2', json.dumps(doc, indent=2))             # another layout of the text: still a different text
        self.assertEqual(self.read()['h2']['name'], 'written-behind-the-cache')

    def test_the_same_document_in_another_layout_is_a_new_row_not_a_stale_one(self):
        self.read()
        doc = self.db.load(self.api.DEVICES_FILE)['h1']
        self.put_raw('h1', json.dumps(doc, sort_keys=False, indent=1))
        mark = self.stats()
        after = self.read()
        self.assertEqual(after['h1'], doc)
        self.assertEqual(self.stats()['parsed'] - mark['parsed'], 1)


class TestTheRowsAreSharedAndLoadStillCopies(_Base):

    def test_an_unchanged_row_is_the_same_object_at_the_next_read(self):
        a = self.read()
        b = self.read()
        self.assertIsNot(a, b, 'each read returns a new outer dict, so a caller that adds or drops a host does not change what the next request reads')
        for h in a:
            self.assertIs(a[h], b[h], 'host %s was parsed again although its text did not change' % h)

    def test_a_changed_row_is_a_new_object_and_the_others_stay(self):
        api = self.api
        a = self.read()
        with api._DeviceUpdate('h2') as d:
            d['h2']['name'] = 'db01-renamed'
        b = self.read()
        self.assertIsNot(a['h2'], b['h2'])
        for h in ('h1', 'h3', 'h4'):
            self.assertIs(a[h], b[h])

    def test_a_caller_that_changes_the_outer_dict_does_not_change_the_next_read(self):
        a = self.read()
        a.pop('h1')
        a['h99'] = {'name': 'ghost'}
        b = self.read()
        self.assertIn('h1', b)
        self.assertNotIn('h99', b)

    def test_load_hands_out_a_copy_that_a_caller_may_write_into(self):
        api = self.api
        shared = self.read()
        api._LOAD_CACHE.clear()
        mine = api.load(api.DEVICES_FILE)
        self.assertEqual(mine, shared)
        for h in mine:
            self.assertIsNot(mine[h], shared[h])
        mine['h1']['name'] = 'changed by a caller of load()'
        mine['h1']['sysinfo']['proc_names'].append('extra')
        again = self.read()
        self.assertEqual(again['h1']['name'], 'web01')
        self.assertEqual(again['h1']['sysinfo']['proc_names'], ['sshd', 'nginx'])
        self.assertEqual(api._row_cache_corrupted(self.key()), [])


class TestEntityStores(_Base):
    """An entity store is one row per host too; its rows are kept the same way."""

    def setUp(self):
        super().setUp()
        api = self.api
        self.path = api.UPTIME_FILE
        api.save(self.path, {'h1': {'events': [{'ts': 100}, {'ts': 200}]}, 'h2': {'events': [{'ts': 300}]}, 'h3': {'events': []}})
        api._row_cache_forget()

    def test_the_rows_are_what_the_whole_store_read_made_of_them(self):
        got = self.read(self.path)
        self.assertEqual(got, self.reference(self.path))
        self.assertEqual(list(got), list(self.reference(self.path)))

    def test_the_second_read_parses_nothing_and_a_changed_row_is_parsed_once(self):
        api = self.api
        self.read(self.path)
        self.assertEqual(self.stats()['parsed'], 3)
        self.read(self.path)
        self.assertEqual(self.stats()['parsed'], 3)
        api._entity_write_one(self.path, 'h2', {'events': [{'ts': 300}, {'ts': 400}]}, non_blocking=False)
        got = self.read(self.path)
        self.assertEqual(got['h2'], {'events': [{'ts': 300}, {'ts': 400}]})
        self.assertEqual(self.stats()['parsed'], 4)

    def test_a_row_the_registry_repairs_is_repaired_and_a_row_it_leaves_out_is_left_out(self):
        self.conn().execute('INSERT INTO entity(file, k, doc) VALUES(' + ','.join([self.mark] * 3) + ')',
                            (self.path.name, 'h4', json.dumps({'events': [{'ts': '123'}, 5, {'ts': 7}]})))
        self.conn().execute('INSERT INTO entity(file, k, doc) VALUES(' + ','.join([self.mark] * 3) + ')', (self.path.name, 'h5', '"just a text"'))
        want = self.reference(self.path)
        self.assertEqual(want['h4'], {'events': [{'ts': 123}, {'ts': 7}]})
        self.assertNotIn('h5', want)
        self.assertEqual(self.read(self.path), want)
        self.assertEqual(self.read(self.path), want)

    def test_the_stores_are_kept_apart(self):
        api = self.api
        api.save(api.HARDWARE_FILE, {'h1': {'smart': []}})
        self.read(self.path)
        self.read(api.HARDWARE_FILE)
        self.read(api.DEVICES_FILE)
        self.assertEqual(len(api._ROW_CACHE), 3)
        self.assertEqual(set(k[2] for k in api._ROW_CACHE), {'uptime.json', 'hardware.json', 'devices.json'})

    def test_a_store_promoted_from_a_document_is_served_from_the_document(self):
        """An entity store whose rows are not split yet answers from the document it was promoted from: the cache must not read it as empty."""
        name = 'containers.json'
        self.conn().execute('DELETE FROM entity WHERE file=' + self.mark, (name,))
        self.conn().execute('DELETE FROM kv WHERE path=' + self.mark, (name,))
        self.conn().execute('INSERT INTO kv(path, doc, updated) VALUES(' + ','.join([self.mark] * 3) + ')', (name, json.dumps({'h1': {'items': []}}), time.time()))
        self.assertEqual(self.read(self.api.CONTAINERS_FILE), {'h1': {'items': []}})


class TestDocumentsKeptAsOneText(_Base):

    def big(self, n=600):
        return {'h%04d' % i: {'cut': ['openssl', 'bash'], 'packages_at': self.now - i, 'findings': [{'id': 'CVE-2026-%04d' % j, 'sev': 'high'} for j in range(4)]} for i in range(n)}

    def setUp(self):
        super().setUp()
        self.api.save(self.api.CVE_FINDINGS_FILE, self.big())
        self.api._row_cache_forget()

    def test_a_document_of_64_kb_is_parsed_once_and_then_shared(self):
        api = self.api
        path = api.CVE_FINDINGS_FILE
        self.assertGreaterEqual(len(self.db.blob_text(path)), api._ROW_CACHE_BLOB_MIN, 'the fixture is too small to be kept: the test would prove nothing')
        a = self.read(path)
        self.assertEqual(a, self.reference(path))
        self.assertEqual(self.stats()['parsed'], 1)
        b = self.read(path)
        self.assertIs(a, b, 'the document was parsed again although its text did not change')
        self.assertEqual(self.stats()['parsed'], 1)

    def test_a_changed_document_is_read_as_changed(self):
        api = self.api
        path = api.CVE_FINDINGS_FILE
        self.read(path)
        doc = self.big()
        doc['h0001']['cut'] = ['changed']
        api.save(path, doc)
        after = self.read(path)
        self.assertEqual(after['h0001']['cut'], ['changed'])
        self.assertEqual(self.stats()['parsed'], 2)

    def test_a_document_is_repaired_as_the_whole_store_read_repairs_it(self):
        api = self.api
        path = api.CVE_FINDINGS_FILE
        doc = self.big()
        doc['h0003']['cut'] = ['openssl', 5, None, 'bash']        # a number is read as its text, null is not a package name
        doc['h0004'] = 'not a row'                                # the registry leaves a row that is not a map out
        api.save(path, doc)
        want = self.reference(path)
        self.assertEqual(want['h0003']['cut'], ['openssl', '5', 'bash'], 'the registry no longer repairs this row: the test would prove nothing')
        self.assertNotIn('h0004', want)
        self.assertEqual(self.read(path), want)
        self.assertEqual(self.read(path), want)

    def test_a_small_document_is_read_as_before_and_not_kept(self):
        api = self.api
        api.save(api.CVE_FINDINGS_FILE, {'h1': {'cut': ['a']}})
        self.assertLess(len(self.db.blob_text(api.CVE_FINDINGS_FILE)), api._ROW_CACHE_BLOB_MIN)
        self.assertEqual(self.read(api.CVE_FINDINGS_FILE), {'h1': {'cut': ['a']}})
        self.assertEqual(api._ROW_CACHE, {})

    def test_a_missing_document_reads_as_empty(self):
        api = self.api
        self.conn().execute('DELETE FROM kv WHERE path=' + self.mark, (api.CVE_FINDINGS_FILE.name,))
        self.assertEqual(self.read(api.CVE_FINDINGS_FILE), {})

    def test_the_settings_document_is_never_kept(self):
        api = self.api
        api.save(api.CONFIG_FILE, {'filler': ['x' * 40] * 3000, 'server_name': 'perf'})
        self.assertGreaterEqual(len(self.db.blob_text(api.CONFIG_FILE)), api._ROW_CACHE_BLOB_MIN)
        self.assertEqual(self.read(api.CONFIG_FILE).get('server_name'), 'perf')
        self.assertFalse([k for k in api._ROW_CACHE if k[2] == 'config.json'])

    def test_a_write_into_the_shared_document_is_found(self):
        api = self.api
        path = api.CVE_FINDINGS_FILE
        self.read(path)['h0002']['cut'].append('written by a reader')
        self.assertEqual(api._row_cache_corrupted(self.key(path)), [None])
        os.environ['RP_ROW_CACHE_VERIFY'] = '1'
        with self.assertRaises(RuntimeError):
            self.read(path)


class TestAWriteIntoASharedRowIsFound(_Base):

    def test_the_check_names_a_row_that_was_written_into(self):
        api = self.api
        self.read()
        self.assertEqual(api._row_cache_corrupted(self.key()), [])
        self.read()['h3']['name'] = 'written by a reader'
        self.assertEqual(api._row_cache_corrupted(self.key()), ['h3'])

    def test_a_nested_write_is_found_too(self):
        api = self.api
        self.read()['h1']['sysinfo']['proc_names'].append('injected')
        self.assertEqual(api._row_cache_corrupted(self.key()), ['h1'])

    def test_a_read_checks_one_kept_row_and_starts_over_when_it_was_written_into(self):
        api = self.api
        self.read()['h3']['name'] = 'written by a reader'
        order = [k for k, _ in self.db.row_texts(api.DEVICES_FILE)]
        api._ROW_CACHE_SAMPLE[0] = order.index('h3') - 1          # the row the next read checks
        err = io.StringIO()
        with redirect_stderr(err):
            again = self.read()
        self.assertIn('h3', err.getvalue())
        self.assertIn('were dropped', err.getvalue())
        self.assertEqual(again['h3']['name'], 'cache01', 'the row that was written into was served again')
        self.assertEqual(again, self.reference())
        self.assertEqual(self.stats()['dropped'], 1)

    def test_a_row_that_was_not_the_one_checked_is_found_when_its_turn_comes(self):
        self.read()['h4']['name'] = 'written by a reader'
        got = None
        for _ in range(8):
            with redirect_stderr(io.StringIO()):
                got = self.read()
            if self.stats()['dropped']:
                break
        self.assertTrue(self.stats()['dropped'], 'eight reads over four rows never looked at the row that was written into')
        self.assertEqual(got['h4']['name'], 'mail01')

    def test_the_strict_mode_raises_for_any_row_written_into(self):
        os.environ['RP_ROW_CACHE_VERIFY'] = '1'
        self.read()['h2']['group'] = 'written by a reader'
        with self.assertRaises(RuntimeError) as cm:
            self.read()
        self.assertIn('h2', str(cm.exception))

    def test_the_strict_mode_is_quiet_when_nothing_was_written(self):
        os.environ['RP_ROW_CACHE_VERIFY'] = '1'
        self.read()
        self.assertEqual(self.read(), self.reference())


class TestWhatIsKeptIsBounded(_Base):

    def fill(self, path, n, size):
        self.api.save(path, {'h%03d' % i: {'events': [{'ts': j} for j in range(size)]} for i in range(n)})

    def test_of_three_stores_the_one_read_longest_ago_goes_first(self):
        api = self.api
        paths = [api.UPTIME_FILE, api.HARDWARE_FILE, api.CONTAINERS_FILE]
        for p in paths:
            self.fill(p, 12, 40)
        size = [sum(len(t) for _, t in self.db.row_texts(p)) for p in paths]
        os.environ['RP_ROW_CACHE_MB'] = str((sum(size) * 2 / 3.0 + 200) / 1048576.0)       # room for two of the three
        api._row_cache_forget()
        for p in paths:
            self.read(p)
        self.assertEqual(sorted(k[2] for k in api._ROW_CACHE), ['containers.json', 'hardware.json'], 'the first store read should be the one that left')
        self.read(paths[1])                                        # hardware is read again: it is now the newest, containers is the oldest
        self.read(paths[0])                                        # uptime comes back and one of the two must go
        self.assertEqual(sorted(k[2] for k in api._ROW_CACHE), ['hardware.json', 'uptime.json'], 'the store that was read longest ago should be the one that left')

    def test_a_store_over_half_the_allowance_is_not_kept_and_costs_the_others_nothing(self):
        api = self.api
        self.read()                                                # the hosts store is kept
        self.fill(api.UPTIME_FILE, 40, 40)
        size = sum(len(t) for _, t in self.db.row_texts(api.UPTIME_FILE))
        os.environ['RP_ROW_CACHE_MB'] = str(size * 0.9 / 1048576.0)    # a store of rows is kept up to half of the allowance: this one is more than that
        self.assertFalse(self.stats()['evicted'])
        self.assertEqual(self.read(api.UPTIME_FILE), self.reference(api.UPTIME_FILE))
        self.assertEqual([k[2] for k in api._ROW_CACHE], ['devices.json'], 'the big store is kept, or it pushed the hosts store out')
        self.assertEqual(self.stats()['evicted'], 0)

    def test_a_store_of_rows_is_kept_up_to_half_of_the_allowance_and_a_document_up_to_a_quarter(self):
        api = self.api
        self.fill(api.UPTIME_FILE, 40, 40)
        rows = sum(len(t) for _, t in self.db.row_texts(api.UPTIME_FILE))
        for factor, kept in ((2.2, True), (1.8, False)):
            os.environ['RP_ROW_CACHE_MB'] = str(rows * factor / 1048576.0)
            api._row_cache_forget()
            self.read(api.UPTIME_FILE)
            self.assertEqual(bool(api._ROW_CACHE), kept, 'rows of %d bytes with an allowance of %.1f times that' % (rows, factor))
        api.save(api.CVE_FINDINGS_FILE, {'h%04d' % i: {'cut': ['openssl', 'bash'], 'packages_at': self.now - i} for i in range(1200)})
        doc = len(self.db.blob_text(api.CVE_FINDINGS_FILE))
        self.assertGreaterEqual(doc, api._ROW_CACHE_BLOB_MIN)
        for factor, kept in ((4.5, True), (3.5, False)):
            os.environ['RP_ROW_CACHE_MB'] = str(doc * factor / 1048576.0)
            api._row_cache_forget()
            self.read(api.CVE_FINDINGS_FILE)
            self.assertEqual(bool(api._ROW_CACHE), kept, 'a document of %d bytes with an allowance of %.1f times that' % (doc, factor))

    def test_the_default_allowance_holds_the_hosts_of_a_large_fleet(self):
        self.assertGreater(self.api._row_cache_budget(), 16 * 1048576)

    def test_the_default_allowance_keeps_the_package_lists_of_800_hosts(self):
        """At 800 hosts the stores a page reads come to 48 MB and the package lists, one document, to 11 MB: a document is kept up to a quarter of the allowance, so 32 MB left the pages that
        read them (metrics, compliance, CVE findings, inventory, the SBOM) parsing and repairing 11 MB on every request, and pushed eight other stores out again. With the default (no
        RP_ROW_CACHE_MB) a document of 12 MB is kept and the second read parses nothing."""
        api = self.api
        self.assertEqual(api._row_cache_budget(), 64 * 1048576, 'the default allowance is 64 MB (docs/environment-variables.md says so)')
        api.save(api.PACKAGES_FILE, {'h%04d' % i: {'hash': 'x%d' % i, 'collected_at': self.now, 'ecosystem': 'debian', 'pkg_manager': 'apt', 'count': 280, 'os_id': 'ubuntu',
                                                   'version_id': '24.04', 'packages': [{'name': 'pkg-%03d' % j, 'version': '1.%d.%d-0ubuntu1' % (i % 50, j)} for j in range(280)]}
                                     for i in range(800)})
        text = len(self.db.blob_text(api.PACKAGES_FILE))
        self.assertGreater(text, 10 * 1048576, 'the fixture should be about the size of the package lists of 800 hosts')
        self.assertLess(text, 16 * 1048576)
        self.read(api.PACKAGES_FILE)
        parsed = self.stats()['parsed']
        self.read(api.PACKAGES_FILE)
        self.assertEqual(self.stats()['parsed'], parsed, 'the package lists were parsed again: they were not kept')
        self.assertIn(self.key(api.PACKAGES_FILE), api._ROW_CACHE)


class TestTheSwitches(_Base):

    def test_the_cache_can_be_turned_off(self):
        os.environ['RP_ROW_CACHE_MB'] = '0'
        a = self.read()
        b = self.read()
        self.assertEqual(a, self.reference())
        self.assertEqual(b, a)
        self.assertEqual(self.stats()['reads'], 0, 'the cache read the store although it was turned off')
        self.assertEqual(self.api._ROW_CACHE, {})
        for h in a:
            self.assertIsNot(a[h], b[h])

    def test_zero_a_negative_value_and_not_a_number_all_turn_it_off(self):
        for value in ('0', '-1', '-0.5', 'nan'):
            os.environ['RP_ROW_CACHE_MB'] = value
            self.assertEqual(self.api._row_cache_budget(), 0, value)
            before = self.stats()['reads']
            self.read()
            self.assertEqual(self.stats()['reads'], before, 'the cache read the store with RP_ROW_CACHE_MB=%s' % value)

    def test_a_value_that_is_not_a_number_means_the_default(self):
        os.environ['RP_ROW_CACHE_MB'] = 'lots'
        self.assertEqual(self.api._row_cache_budget(), int(self.api._ROW_CACHE_DEFAULT_MB * 1048576))
        os.environ['RP_ROW_CACHE_MB'] = 'inf'
        self.assertLessEqual(self.api._row_cache_budget(), 65536 * 1048576)

    def test_a_connection_with_row_level_security_reads_the_whole_store(self):
        """A tenant's connection sees some rows only: two requests do not read the same set, so nothing is kept for it."""
        api = self.api
        self.addCleanup(lambda: setattr(self.db, 'RLS_ACTIVE', False))
        self.db.RLS_ACTIVE = True
        a = self.read()
        self.read()
        self.assertEqual(a, self.reference())
        self.assertEqual(self.stats()['reads'], 0)
        self.assertEqual(api._ROW_CACHE, {})

    def test_a_backend_without_the_row_functions_is_read_as_before(self):
        api = self.api

        class _NoRows:
            __name__ = 'norows'

        self.assertIsNone(api._row_cache_mode(_NoRows(), api.DEVICES_FILE))
        self.assertEqual(api._row_cache_mode(self.db, api.DEVICES_FILE), 'rows')
        self.assertEqual(api._row_cache_mode(self.db, api.UPTIME_FILE), 'rows')
        self.assertEqual(api._row_cache_mode(self.db, api.CVE_FINDINGS_FILE), 'blob')
        self.assertIsNone(api._row_cache_mode(self.db, api.CONFIG_FILE))
        self.assertIsNone(api._row_cache_mode(self.db, api.ALERTS_FILE), 'a list store is read as before')


class TestBothDatabaseBackendsOfferTheRows(unittest.TestCase):

    def test_the_two_functions_exist_in_both_modules_and_take_a_path(self):
        import inspect
        import storage
        import storage_pg
        for mod in (storage, storage_pg):
            for name in ('row_texts', 'blob_text'):
                fn = getattr(mod, name, None)
                self.assertTrue(callable(fn), '%s has no %s' % (mod.__name__, name))
                self.assertEqual(list(inspect.signature(fn).parameters), ['path'])

    def test_every_entity_store_has_a_shape_that_is_checked_row_by_row(self):
        """The cache repairs the rows that are new as a batch, and the whole-store read repairs the store. They are the same thing only when the registry's shape for the store
        is `dict_of` (each value is checked on its own), a plain `dict`, or absent. A document-level shape (`fields(need=...)`) on an entity store would make a batch of rows read as
        a document with its needed keys missing."""
        import store_shapes
        import storage
        names = sorted(storage.ENTITY_FILES)
        self.assertGreater(len(names), 30, 'the population of entity stores is empty: the test would prove nothing')
        bad = []
        for n in names:
            spec = store_shapes.SHAPES.get(n)
            if spec is None or spec == store_shapes.DICT:
                continue
            if not (isinstance(spec, tuple) and spec[0] == 'dict_of'):
                bad.append('%s: %r' % (n, spec if not isinstance(spec, tuple) else spec[0]))
        self.assertEqual(bad, [], 'give the entity store a row-by-row shape, or read it as before (api._row_cache_mode)')

    def test_the_cache_is_used_by_the_one_function_every_read_goes_through(self):
        import ast
        src = (_TESTS.parent / 'server' / 'cgi-bin' / 'api.py').read_text()
        tree = ast.parse(src)
        fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == '_load_uncached')
        text = ast.get_source_segment(src, fn)
        self.assertIn('_row_cache_read(_m, path)', text)


if __name__ == '__main__':
    unittest.main()
