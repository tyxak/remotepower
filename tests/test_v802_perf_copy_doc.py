#!/usr/bin/env python3
"""8.0.2 performance: `load()` copies a store with `_copy_doc`, and the copy is the one `copy.deepcopy` made.

A request starts with a cold cache and `load()` hands every caller a private copy of the store, so a request that reads the hosts store ten times copies 800 hosts ten
times: `copy.deepcopy` of that document took 86 ms and was the largest single cost of the GET routes. `_copy_doc` copies the dicts and lists and shares the immutable
leaves (34 ms for the same document); anything it does not know goes to `copy.deepcopy` unchanged.

Held here:
  * the copy equals what `copy.deepcopy` makes, type for type and in key order (a bool is still a bool, a float keeps its sign and a NaN stays one), for random documents
    of every JSON type and for stores that went through `save()` and `load()` on the active backend (`RP_STORAGE_BACKEND=sqlite` runs the same file);
  * the copy shares no dict or list with the original, so a caller that writes into what `load()` gave it cannot reach the cache;
  * a type the stores never hold (a dict subclass, a tuple, a set, an object with its own `__deepcopy__`) is copied as `copy.deepcopy` copies it;
  * `load()`, `device_get()` and the cache peeks no longer call `copy.deepcopy` for a store document (counted, never timed), and the counter can see the call when it happens.
"""
import collections
import copy
import datetime
import os
import random
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-perf-copy-'))
_TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_TESTS.parent / 'server' / 'cgi-bin'))

from test_ip_intel import _fresh_api  # noqa: E402


def strict_equal(a, b):
    """Equal, and of the same type all the way down, in the same key order. `1 == 1.0 == True` and `0.0 == -0.0` in Python, and none of those is the same document."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        if len(a) != len(b):
            return False
        for (ka, va), (kb, vb) in zip(a.items(), b.items()):
            if type(ka) is not type(kb) or ka != kb or not strict_equal(va, vb):
                return False
        return True
    if isinstance(a, (list, tuple)):
        return len(a) == len(b) and all(strict_equal(x, y) for x, y in zip(a, b))
    if isinstance(a, float):
        return repr(a) == repr(b)
    return a == b


def containers(doc, out=None):
    """The id of every dict and list in a document."""
    out = set() if out is None else out
    if isinstance(doc, dict):
        out.add(id(doc))
        for v in doc.values():
            containers(v, out)
    elif isinstance(doc, list):
        out.add(id(doc))
        for v in doc:
            containers(v, out)
    return out


LEAVES = (0, 1, -1, 2 ** 70, -(2 ** 70), 0.5, -0.0, 0.0, 1e300, 5e-324, float('nan'), float('inf'), True, False, None, '', 'web01', 'é', '日本', 'a\u0000b', 'x' * 300)


def random_doc(rnd, depth=0):
    kind = rnd.random()
    if depth >= 6 or kind < 0.35:
        return rnd.choice(LEAVES)
    if kind < 0.70:
        return {rnd.choice(['a', 'b', 'name', 'ü', '', '0', 'k%d' % rnd.randint(0, 40)]): random_doc(rnd, depth + 1) for _ in range(rnd.randint(0, 6))}
    return [random_doc(rnd, depth + 1) for _ in range(rnd.randint(0, 6))]


class _CountDeepcopy:
    """Counts the calls of `copy.deepcopy` for as long as it is installed."""

    def __enter__(self):
        self.calls = 0
        self.orig = copy.deepcopy
        outer = self

        def counted(*a, **k):
            outer.calls += 1
            return outer.orig(*a, **k)
        copy.deepcopy = counted
        return self

    def __exit__(self, *exc):
        copy.deepcopy = self.orig


class TestTheCopyIsTheOneDeepcopyMade(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.api = _fresh_api()

    def test_random_documents_of_every_json_type(self):
        rnd = random.Random(802)
        docs = [random_doc(rnd) for _ in range(600)]
        containers_seen = sum(len(containers(d)) for d in docs)
        self.assertGreater(containers_seen, 3000, 'the documents are too small to mean much (%d containers)' % containers_seen)
        for doc in docs:
            got = self.api._copy_doc(doc)
            self.assertTrue(strict_equal(got, copy.deepcopy(doc)), repr(doc)[:200])
            self.assertTrue(strict_equal(got, doc))

    def test_the_comparison_can_tell_the_documents_apart(self):
        """Control: a comparison that cannot see int against float, or bool against int, would pass anything."""
        self.assertFalse(strict_equal({'a': 1}, {'a': 1.0}))
        self.assertFalse(strict_equal({'a': True}, {'a': 1}))
        self.assertFalse(strict_equal([0.0], [-0.0]))
        self.assertFalse(strict_equal({'a': 1, 'b': 2}, {'b': 2, 'a': 1}))
        self.assertTrue(strict_equal([float('nan')], [float('nan')]))

    def test_the_copy_shares_no_container_with_the_original(self):
        rnd = random.Random(2802)
        for _ in range(200):
            doc = random_doc(rnd)
            got = self.api._copy_doc(doc)
            self.assertEqual(containers(got) & containers(doc), set(), 'the copy reuses a dict or a list of the original')

    def test_writing_into_the_copy_leaves_the_original_alone(self):
        doc = {'h1': {'name': 'web01', 'sysinfo': {'disks': [{'mount': '/', 'pct': 41.5}], 'tags': ['a']}}, 'h2': {'name': 'db01', 'sysinfo': {}}}
        snapshot = copy.deepcopy(doc)
        got = self.api._copy_doc(doc)
        got['h1']['name'] = 'changed'
        got['h1']['sysinfo']['disks'][0]['pct'] = 99
        got['h1']['sysinfo']['disks'].append({'mount': '/x'})
        got['h1']['sysinfo']['tags'].clear()
        got['h2']['sysinfo']['new'] = 1
        del got['h2']
        self.assertTrue(strict_equal(doc, snapshot))

    def test_a_type_the_stores_never_hold_is_copied_as_deepcopy_copies_it(self):
        api = self.api

        class Own:
            def __init__(self):
                self.copied = 0

            def __deepcopy__(self, memo):
                clone = Own()
                clone.copied = self.copied + 1
                return clone

        stamp = datetime.datetime(2026, 11, 27, 12, 0, 0)
        inner = [1, 2]
        doc = {'ordered': collections.OrderedDict(a=[1], b={'c': 2}), 'tuple': (inner, 'x'), 'set': {1, 2, 3}, 'when': stamp, 'own': Own(), 'bytes': b'ab'}
        with _CountDeepcopy() as counter:
            got = api._copy_doc(doc)
        self.assertEqual(counter.calls, 6, 'a dict subclass, a tuple, a set, a datetime, an object and a bytes value each go to deepcopy (which hands bytes back as it is)')
        self.assertIsInstance(got['ordered'], collections.OrderedDict)
        self.assertEqual(got['ordered'], doc['ordered'])
        self.assertIsNot(got['ordered']['a'], doc['ordered']['a'])
        self.assertEqual(got['tuple'], doc['tuple'])
        self.assertIsNot(got['tuple'][0], inner, 'a list inside a tuple is copied too')
        self.assertEqual(got['set'], {1, 2, 3})
        self.assertEqual(got['when'], stamp)
        self.assertEqual(got['own'].copied, 1, 'the object was copied by its own __deepcopy__')
        self.assertEqual(got['bytes'], b'ab')

    def test_the_counter_can_see_a_deepcopy(self):
        """Control for the next tests: the same counter reports 1 when something does call it."""
        with _CountDeepcopy() as counter:
            copy.deepcopy({'a': [1]})
        self.assertEqual(counter.calls, 1)


class TestTheStoreReadsNoLongerCallDeepcopy(unittest.TestCase):

    HOSTS = {'h%03d' % i: {'name': 'web%03d' % i, 'last_seen': 1000 + i, 'tags': ['a', 'b'], 'sysinfo': {'cpu_percent': 12.5, 'disks': [{'mount': '/', 'pct': 40 + i % 10}], 'ok': True, 'note': None}}
             for i in range(60)}

    @classmethod
    def setUpClass(cls):
        cls.api = _fresh_api()

    def setUp(self):
        self.api.save(self.api.DEVICES_FILE, copy.deepcopy(self.HOSTS))
        self.api._LOAD_CACHE.clear()

    def test_load_equals_what_deepcopy_made_on_the_active_backend(self):
        api = self.api
        got = api.load(api.DEVICES_FILE)
        cached = api._load_ro(api.DEVICES_FILE)
        self.assertEqual(len(got), 60)
        self.assertTrue(strict_equal(got, copy.deepcopy(cached)))
        self.assertIsNot(got, cached)
        self.assertEqual(containers(got) & containers(cached), set())

    def test_load_does_not_call_deepcopy(self):
        api = self.api
        api.load(api.DEVICES_FILE)                    # warm
        with _CountDeepcopy() as counter:
            for _ in range(5):
                api.load(api.DEVICES_FILE)
        self.assertEqual(counter.calls, 0, 'load() went to copy.deepcopy %d times for a store of plain JSON' % counter.calls)

    def test_device_get_and_the_cache_peeks_do_not_call_deepcopy(self):
        api = self.api
        api._load_ro(api.DEVICES_FILE)                # the document is in the request's cache
        with _CountDeepcopy() as counter:
            one = api.device_get('h007')
            part = api._peek_load_cache_key(api.DEVICES_FILE, 'h008', None)
            whole = api._peek_load_cache(api.DEVICES_FILE)
        self.assertEqual(counter.calls, 0, 'a copy of one host or of the cached document went to copy.deepcopy')
        self.assertEqual(one['name'], 'web007')
        self.assertEqual(part['name'], 'web008')
        self.assertEqual(len(whole), 60)
        self.assertIsNot(one, api._load_ro(api.DEVICES_FILE)['h007'], 'device_get must keep handing back a private copy')

    def test_one_row_of_a_cold_store_is_copied_without_deepcopy(self):
        api = self.api
        api._LOAD_CACHE.clear()
        with _CountDeepcopy() as counter:
            one = api.device_get('h009')                           # JSON: the shared read and a copy of the row; SQL: one row from the database
            api._LOAD_CACHE.clear()
            row = api._entity_read_one(api.DEVICES_FILE, 'h010')    # the same for a store that is read as a whole
        self.assertEqual(counter.calls, 0, 'one row of a store went to copy.deepcopy')
        self.assertEqual(one['name'], 'web009')
        self.assertEqual(row['name'], 'web010')
        one['name'] = 'changed'
        row['tags'].append('mine')
        again = api._load_ro(api.DEVICES_FILE)
        self.assertEqual((again['h009']['name'], again['h010']['tags']), ('web009', ['a', 'b']))

    def test_a_caller_that_writes_into_the_loaded_copy_cannot_reach_the_cache(self):
        api = self.api
        mine = api.load(api.DEVICES_FILE)
        mine['h001']['sysinfo']['disks'][0]['pct'] = 1000
        mine['h001']['tags'].append('mine')
        mine['h002']['name'] = 'renamed'
        again = api._load_ro(api.DEVICES_FILE)
        self.assertEqual(again['h001']['sysinfo']['disks'][0]['pct'], 41)
        self.assertEqual(again['h001']['tags'], ['a', 'b'])
        self.assertEqual(again['h002']['name'], 'web002')


if __name__ == '__main__':
    unittest.main()
