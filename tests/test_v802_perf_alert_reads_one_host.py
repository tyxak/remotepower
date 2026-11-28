#!/usr/bin/env python3
"""8.0.2 performance: an alert raised by a check-in reads the host and its upstreams, not the whole hosts store.

`fire_webhook` asks `_upstream_down` whether a host's upstream is down (to mark the alert as collateral and hold the notification), and it used to hand it the whole
hosts document. A check-in starts a request with a cold cache, so every alert it raised parsed and repaired 800 rows (85 ms of the 135 ms the alert cost) to look at the
host and the one or two hosts it depends on. `_HostRows` answers `.get(host id)` with `device_get`, which is one row on the SQL backends.

Held here, on JSON, SQLite and PostgreSQL alike:
  * the answer is what the whole-store lookup gave, for every host of a fleet with online, offline, agentless, missing and malformed upstreams;
  * an alert still carries the name of the offline upstream it is collateral of (the end-to-end half is in test_v642_incident_correlation.py);
  * on a SQL backend the alert reads no whole hosts document (counted at the backend and at the request cache), and the JSON backend still reads its one file at most once.
Counts of reads only, never time.
"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-perf-alert-'))
_TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_TESTS.parent / 'server' / 'cgi-bin'))

from test_ip_intel import _fresh_api  # noqa: E402

def fleet(now, n=120):
    """n hosts: most with no upstream, and a spread of the cases `_upstream_down` has to tell apart. `now` is read when the test starts, not when the module is
    imported: `unittest discover` imports every module of a run first and starts the tests an hour later, and a `last_seen` of `now - 3` taken at import reads as
    offline by then (the 'core-switch' failure of a run that shared one process)."""
    hosts = {'h%03d' % i: {'name': 'web%03d' % i, 'last_seen': now - 5, 'monitored': True} for i in range(n)}
    hosts['sw-down'] = {'name': 'rack-switch', 'last_seen': now - 99999}
    hosts['sw-up'] = {'name': 'core-switch', 'last_seen': now - 3}
    hosts['ap-agentless-up'] = {'name': 'ap-up', 'agentless': True, 'reachable': True, 'last_seen': now - 10}
    hosts['ap-agentless-down'] = {'name': 'ap-down', 'agentless': True, 'reachable': False, 'reach_fails': 9, 'last_seen': now - 99999}
    hosts['on-down'] = {'name': 'db-on-down-switch', 'last_seen': now - 5, 'depends_on': ['sw-down']}
    hosts['on-up'] = {'name': 'db-on-up-switch', 'last_seen': now - 5, 'depends_on': ['sw-up']}
    hosts['on-both'] = {'name': 'db-on-both', 'last_seen': now - 5, 'depends_on': ['sw-up', 'sw-down']}
    hosts['on-ap-down'] = {'name': 'cam-on-ap-down', 'last_seen': now - 5, 'depends_on': ['ap-agentless-down']}
    hosts['on-ap-up'] = {'name': 'cam-on-ap-up', 'last_seen': now - 5, 'depends_on': ['ap-agentless-up']}
    hosts['on-missing'] = {'name': 'orphan', 'last_seen': now - 5, 'depends_on': ['no-such-host']}
    hosts['on-nothing'] = {'name': 'plain', 'last_seen': now - 5, 'depends_on': []}
    hosts['on-junk'] = {'name': 'junk', 'last_seen': now - 5, 'depends_on': [7, None, 'sw-down']}
    return hosts


class _Base(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.api = _fresh_api()

    def setUp(self):
        api = self.api
        self.now = int(time.time())
        api.save(api.DEVICES_FILE, fleet(self.now))
        api.save(api.ALERTS_FILE, {'alerts': [], 'alert_seq': 0})
        api.save(api.CONFIG_FILE, {})
        api._begin_request()
        self.addCleanup(api._end_request)


class TestTheAnswerIsTheWholeStoresAnswer(_Base):

    def test_every_host_of_the_fleet(self):
        api = self.api
        ttl = api.get_online_ttl()
        whole = api.load(api.DEVICES_FILE)
        self.assertGreater(len(whole), 120)
        found = set()
        for dev_id in sorted(whole):
            api._begin_request()
            want = api._upstream_down(dev_id, whole, self.now, ttl)
            api._begin_request()
            got = api._upstream_down(dev_id, api._HostRows(), self.now, ttl)
            self.assertEqual(got, want, dev_id)
            if want:
                found.add(want)
        # the control: the fleet really holds both an offline switch and an offline access point, so an answer that is always None would be seen
        self.assertEqual(found, {'rack-switch', 'ap-down'})

    def test_a_host_that_does_not_exist_has_no_upstream(self):
        api = self.api
        self.assertIsNone(api._upstream_down('no-such-host', api._HostRows(), self.now, api.get_online_ttl()))

    def test_an_alert_is_still_marked_as_collateral_of_the_offline_upstream(self):
        api = self.api
        api.fire_webhook('metric_warning', {'device_id': 'on-down', 'name': 'db-on-down-switch', 'metric': 'cpu', 'value': 97, 'threshold': 90})
        api.fire_webhook('metric_warning', {'device_id': 'on-up', 'name': 'db-on-up-switch', 'metric': 'cpu', 'value': 97, 'threshold': 90})
        rows = {r['device_id']: r for r in (api.load(api.ALERTS_FILE) or {}).get('alerts') or []}
        self.assertEqual((rows['on-down'].get('payload') or {}).get('upstream_down'), 'rack-switch')
        self.assertIsNone((rows['on-up'].get('payload') or {}).get('upstream_down'))


class TestAnAlertDoesNotReadTheWholeStore(_Base):

    def counted_fire(self, dev_id):
        """Fire one event in a request that starts cold, and say how many times the hosts store was read whole (at the request cache and at the backend) and how many
        single hosts were read."""
        api = self.api
        db = api._dbmod()
        whole, backend_whole, rows = [], [], []
        orig_unc = api._load_uncached
        orig_get = db.device_get if db is not None else None
        orig_load = db.load if db is not None else None

        def unc(path):
            cached = api._LOAD_CACHE.get(path)
            if not (cached is not None and cached[1]) and Path(str(path)).name == 'devices.json':
                whole.append(1)
            return orig_unc(path)
        api._load_uncached = unc
        if db is not None:
            db.device_get = lambda path, dev_id, *a, **k: (rows.append(dev_id), orig_get(path, dev_id, *a, **k))[1]
            db.load = lambda path: (backend_whole.append(1) if Path(str(path)).name == 'devices.json' else None, orig_load(path))[1]
        try:
            api._begin_request()
            api.fire_webhook('metric_warning', {'device_id': dev_id, 'name': dev_id, 'metric': 'cpu', 'value': 97, 'threshold': 90})
        finally:
            api._load_uncached = orig_unc
            if db is not None:
                db.device_get, db.load = orig_get, orig_load
        return len(whole), len(backend_whole), rows

    def test_a_sql_backend_reads_the_host_and_its_upstreams(self):
        if self.api._dbmod() is None:
            self.skipTest('the JSON backend has the one file: see the next test')
        whole, backend_whole, rows = self.counted_fire('on-both')
        self.assertEqual(whole, 0, 'the alert read the whole hosts store at the request cache')
        self.assertEqual(backend_whole, 0, 'the alert read the whole hosts store at the backend')
        self.assertIn('on-both', rows)
        self.assertIn('sw-up', rows)
        self.assertIn('sw-down', rows, 'the first upstream that is down is found by reading it')
        self.assertLessEqual(len(rows), 8, 'the alert read %d single hosts: %r' % (len(rows), rows))

    def test_a_host_with_no_upstream_reads_one_host_not_the_fleet(self):
        if self.api._dbmod() is None:
            self.skipTest('the JSON backend has the one file: see the next test')
        whole, backend_whole, rows = self.counted_fire('h007')
        self.assertEqual((whole, backend_whole), (0, 0))
        self.assertLessEqual(len(rows), 4, rows)

    def test_the_json_backend_reads_its_one_file_at_most_once(self):
        if self.api._dbmod() is not None:
            self.skipTest('a SQL backend: see the tests above')
        whole, _backend_whole, _rows = self.counted_fire('on-both')
        self.assertLessEqual(whole, 1, 'the one file was parsed %d times for one alert' % whole)

    def test_the_counter_sees_a_whole_read_when_there_is_one(self):
        """Control: the same instrument reports a whole read when something asks for the whole store."""
        api = self.api
        whole = []
        orig_unc = api._load_uncached

        def unc(path):
            cached = api._LOAD_CACHE.get(path)
            if not (cached is not None and cached[1]) and Path(str(path)).name == 'devices.json':
                whole.append(1)
            return orig_unc(path)
        api._load_uncached = unc
        try:
            api._begin_request()
            api._load_ro(api.DEVICES_FILE)
        finally:
            api._load_uncached = orig_unc
        self.assertEqual(len(whole), 1)


if __name__ == '__main__':
    unittest.main()
