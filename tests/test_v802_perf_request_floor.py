#!/usr/bin/env python3
"""8.0.2 performance: what every request reads before its handler runs, and the one question the fleet caches ask.

Two things are held here, on the JSON and the SQLite backend alike (`RP_STORAGE_BACKEND=sqlite`):

  * The gates that run for every request (the IP allowlist, the forced password change, the MFA enrolment gate, and `verify_token`, which a request
    asks five or six times) read the settings, the sessions and the users without copying them. `load()` deep-copies the whole store on every read;
    a trivial authenticated request made nine of those, and a request under /api/devices/<id>/ made seventeen. The tests count the `load()` calls
    of the gates and check that each gate still answers what it answered before.
  * `_device_set_fingerprint()`, which the nav-counts poll of every open tab, the attention digest, the risk roll-up and the fleet checks ask on every
    call, is the hash of the SET of host ids. On a SQL backend it is one column of one table: no host document is read or parsed. A host added or
    removed changes it at once, a heartbeat does not.

Counts are of calls, never of time.
"""
import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-perf-floor-'))
_TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_TESTS.parent / 'server' / 'cgi-bin'))

from test_ip_intel import _fresh_api  # noqa: E402


class _Spy:
    """Counts load() calls by store name, and the cold reads of one store, for as long as it is installed."""

    def __init__(self, api):
        self.api = api
        self.loads = {}
        self._orig = api.load

    def __enter__(self):
        def load(path):
            name = Path(str(path)).name
            self.loads[name] = self.loads.get(name, 0) + 1
            return self._orig(path)
        self.api.load = load
        return self

    def __exit__(self, *exc):
        self.api.load = self._orig


class _Base(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.api = _fresh_api()          # one import of api.py per class (it is 5 MB); setUp puts the stores back

    def setUp(self):
        self.addCleanup(self.api._end_request)
        api = self.api
        api.save(api.USERS_FILE, {'alice': {'role': 'admin', 'password_hash': 'x'}, 'vera': {'role': 'viewer', 'password_hash': 'x'}})
        api.save(api.CONFIG_FILE, {})
        api.save(api.TOKENS_FILE, {})
        api.save(api.DEVICES_FILE, {})
        api._LOAD_CACHE.clear()
        self.env = {'REQUEST_METHOD': 'GET', 'PATH_INFO': '/api/devices', 'REMOTE_ADDR': '203.0.113.9', 'QUERY_STRING': ''}
        api._RCTX.environ = dict(self.env)
        api._RCTX.stdin = b''
        self.token = api._mint_session('alice')
        self.env['HTTP_AUTHORIZATION'] = 'Bearer ' + self.token
        api._RCTX.environ = dict(self.env)
        api._LOAD_CACHE.clear()

    def tearDown(self):
        self.api._RCTX.environ = None        # the next module of the process reads the process environment again (tests/test_v800_test_state_restored.py)

    def new_request(self, **env):
        self.api._begin_request()
        e = dict(self.env)
        e.update(env)
        self.api._RCTX.environ = e

    def refused(self, fn):
        """The HTTP status a gate answers with, or None when it lets the request through."""
        try:
            fn()
        except self.api.HTTPError as e:
            return e.status
        return None


class TestTheGatesReadWithoutCopying(_Base):

    def test_the_four_per_request_gates_copy_none_of_the_three_stores(self):
        api = self.api
        self.new_request()
        with _Spy(api) as spy:
            self.assertIsNone(self.refused(api._enforce_ip_allowlist))
            self.assertIsNone(self.refused(api._enforce_password_change))
            self.assertIsNone(self.refused(api._enforce_mfa_enrollment))
            self.assertEqual(api.verify_token(self.token), ('alice', 'admin'))
        for store in ('config.json', 'tokens.json', 'users.json'):
            self.assertEqual(spy.loads.get(store, 0), 0, 'a gate copied %s through load(): %r' % (store, spy.loads))

    def test_asking_who_the_caller_is_again_still_copies_nothing(self):
        api = self.api
        self.new_request()
        with _Spy(api) as spy:
            for _ in range(6):                      # the gates, the scope, the tenant and the handler each ask
                self.assertEqual(api.verify_token(self.token), ('alice', 'admin'))
        self.assertEqual({k: v for k, v in spy.loads.items() if k in ('tokens.json', 'users.json')}, {}, spy.loads)

    def test_a_cold_settings_read_is_shared_not_copied(self):
        api = self.api
        api.save(api.CONFIG_FILE, {'server_name': 'perf'})
        self.new_request()
        with _Spy(api) as spy:
            first = api._config_ro()
            second = api._config_ro()
        self.assertEqual(first.get('server_name'), 'perf')
        self.assertIs(first, second, 'the second read of a request must hand back the object the first one did')
        self.assertEqual(spy.loads.get('config.json', 0), 0, 'a cold _config_ro() went through load(), which copies the document')

    def test_a_session_that_must_change_its_password_is_still_stopped(self):
        api = self.api
        api.save(api.USERS_FILE, {'alice': {'role': 'admin', 'password_hash': 'x', 'must_change_password': True}})
        self.new_request(PATH_INFO='/api/devices')
        self.assertEqual(self.refused(api._enforce_password_change), 403)
        self.new_request(PATH_INFO='/api/users/passwd')       # the one route that ends the obligation
        self.assertIsNone(self.refused(api._enforce_password_change))

    def test_a_role_that_owes_mfa_is_still_stopped_until_it_has_it(self):
        api = self.api
        api.save(api.CONFIG_FILE, {'mfa_required_roles': ['admin']})
        self.new_request()
        self.assertEqual(self.refused(api._enforce_mfa_enrollment), 403)
        api.save(api.USERS_FILE, {'alice': {'role': 'admin', 'password_hash': 'x', 'totp_secret': 'JBSWY3DPEHPK3PXP'}})
        self.new_request()
        self.assertIsNone(self.refused(api._enforce_mfa_enrollment))

    def test_the_ip_allowlist_still_refuses_an_address_that_is_not_listed(self):
        api = self.api
        api.save(api.CONFIG_FILE, {'ip_allowlist_enabled': True, 'ip_allowlist': ['198.51.100.0/24']})
        self.new_request(REMOTE_ADDR='203.0.113.9')
        self.assertEqual(self.refused(api._enforce_ip_allowlist), 403)
        self.new_request(REMOTE_ADDR='198.51.100.7')
        self.assertIsNone(self.refused(api._enforce_ip_allowlist))
        self.new_request(REMOTE_ADDR='127.0.0.1')                # the loopback safety net
        self.assertIsNone(self.refused(api._enforce_ip_allowlist))

    def test_an_expired_session_and_a_disabled_user_are_still_refused(self):
        api = self.api
        self.new_request()
        with api._LockedUpdate(api.TOKENS_FILE) as toks:
            for rec in toks.values():
                rec['created'] = 1                                   # long past any ttl
        self.new_request()
        self.assertEqual(api.verify_token(self.token), (None, None))
        token2 = api._mint_session('vera')
        self.env['HTTP_AUTHORIZATION'] = 'Bearer ' + token2
        self.new_request()
        self.assertEqual(api.verify_token(token2), ('vera', 'viewer'))
        with api._LockedUpdate(api.USERS_FILE) as users:
            users['vera']['disabled'] = True
        self.new_request()
        self.assertEqual(api.verify_token(token2), (None, None))


class TestTheFleetFingerprintReadsNoDocument(_Base):

    HOSTS = {'h1': {'name': 'web01', 'last_seen': 100}, 'h2': {'name': 'db01', 'last_seen': 100}, 'h3': {'name': 'bk01', 'last_seen': 100}}

    def setUp(self):
        super().setUp()
        self.api.save(self.api.DEVICES_FILE, dict(self.HOSTS))

    @staticmethod
    def legacy(ids):
        return hashlib.sha256('|'.join(sorted(ids)).encode()).hexdigest()[:16]

    def sql_backend(self):
        return self.api._dbmod()

    def test_it_is_the_hash_of_the_sorted_ids(self):
        self.new_request()
        self.assertEqual(self.api._device_set_fingerprint(), self.legacy(self.HOSTS))

    def test_a_host_added_or_removed_changes_it_and_a_heartbeat_does_not(self):
        api = self.api
        self.new_request()
        before = api._device_set_fingerprint()
        with api._DeviceUpdate('h1') as d:
            d['h1']['last_seen'] = 999                                   # what a heartbeat writes
            d['h1']['sysinfo'] = {'cpu_percent': 12.5}
        self.new_request()
        self.assertEqual(api._device_set_fingerprint(), before)
        with api._LockedUpdate(api.DEVICES_FILE) as d:
            d['h4'] = {'name': 'new01', 'last_seen': 5}
        self.new_request()
        self.assertEqual(api._device_set_fingerprint(), self.legacy(['h1', 'h2', 'h3', 'h4']))
        with api._LockedUpdate(api.DEVICES_FILE) as d:
            del d['h2']
        self.new_request()
        self.assertEqual(api._device_set_fingerprint(), self.legacy(['h1', 'h3', 'h4']))

    def test_on_a_sql_backend_no_host_document_is_read_for_it(self):
        db = self.sql_backend()
        if db is None:
            self.skipTest('the JSON backend has one file: the set is read from it')
        calls = []
        orig_load, orig_get = db.load, db.device_get
        db.load = lambda p: (calls.append(('load', Path(str(p)).name)), orig_load(p))[1]
        db.device_get = lambda *a, **k: (calls.append(('device_get', a[1] if len(a) > 1 else '')), orig_get(*a, **k))[1]
        try:
            self.new_request()
            self.assertEqual(self.api._device_set_fingerprint(), self.legacy(self.HOSTS))
        finally:
            db.load, db.device_get = orig_load, orig_get
        self.assertEqual([c for c in calls if c[1] in ('devices.json', 'h1', 'h2', 'h3')], [], 'the set of hosts was built from their documents: %r' % (calls,))

    def test_a_store_already_read_in_the_request_is_used_as_it_is(self):
        api = self.api
        self.new_request()
        api._load_ro(api.DEVICES_FILE)
        db = self.sql_backend()
        if db is not None:
            orig = db.device_ids
            db.device_ids = lambda p: self.fail('the ids were asked of the database although the whole store was in hand')
        try:
            self.assertEqual(api._device_set_fingerprint(), self.legacy(self.HOSTS))
        finally:
            if db is not None:
                db.device_ids = orig

    def test_a_backend_that_fails_falls_back_to_reading_the_store(self):
        db = self.sql_backend()
        if db is None:
            self.skipTest('JSON backend')
        orig = db.device_ids
        db.device_ids = lambda p: (_ for _ in ()).throw(RuntimeError('connection dropped'))
        try:
            self.new_request()
            self.assertEqual(self.api._device_set_fingerprint(), self.legacy(self.HOSTS))
        finally:
            db.device_ids = orig


if __name__ == '__main__':
    unittest.main()
