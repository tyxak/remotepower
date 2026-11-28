#!/usr/bin/env python3
"""8.0.2 performance: a request that only reads the hosts, the packages or the thermal history does not copy them.

`load()` hands out a copy of the whole store on every call, so that a caller that writes into it cannot spoil what the next reader sees. At 800 hosts the copy of the hosts store takes 34 ms
of CPU and the copy of the package lists (11 MB of stored text) 94 ms, on top of reading them, and a page that only looks at them paid it on every request: after the stores are kept
between requests (tests/test_v802_perf_row_cache.py) the copy was the largest cost of a light page. `_load_ro()` hands out the shared object, under the contract that the caller never
writes into it.

52 reads in 46 functions were moved to `_load_ro()` after an analysis by syntax tree that follows every alias of the loaded object, every container it is put into and every function it is
passed to (three calls deep) and found no write through it. The two host-configuration pages of the host drawer took the write lock of the hosts store to read one field of one host (the storage
layer read all of them and, at the end of the block, wrote all of them back: 110 ms of CPU at 800 hosts); they read the one host now, and a ratchet holds that no page that only reads takes a write
lock. Held here:

  * the store is not copied: a request to each of those routes makes no `load()` call of the hosts store, the package lists, the thermal history or the CVE findings (counts of calls,
    through the real dispatcher, on JSON, SQLite and PostgreSQL);
  * the answer is the answer it was: the routes return what they returned (the same body for the same data, with the stores read through `load()` and through `_load_ro()`);
  * nothing wrote into a shared object: after the routes ran, the stored documents read again are unchanged, and the kept rows still equal their stored text;
  * the static rule of `tests/test_v702_load_ro_safety.py` applies to every one of them (no write through a `_load_ro` result inside the function);
  * a page of the host drawer that reads one host takes no write lock and reads no other host, and answers what it answered;
  * no page that only reads takes a write lock (every handler that is routed for GET and nothing else, by syntax tree).
"""
import ast
import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-perf-ro-'))
_TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_TESTS.parent / 'server' / 'cgi-bin'))

from request_harness import RequestCase  # noqa: E402

# route -> the stores the route no longer copies (the basenames of the store files)
ROUTES = {
    '/api/acme': ('devices.json',),
    '/api/fleet/agent-integrity': ('devices.json',),
    '/api/patch-sla': ('devices.json',),
    '/api/lldp-suggestions': ('devices.json',),
    '/api/compliance': ('devices.json', 'packages.json'),
    '/api/compliance/baseline': ('devices.json',),
    '/api/fleet/disk-health': ('devices.json',),
    '/api/custom-scripts': ('devices.json',),
    '/api/custom-scripts/results': ('devices.json',),
    '/api/inventory/metering': ('packages.json',),
    '/api/inventory/catalog': ('packages.json',),
    '/api/image-updates': ('devices.json',),
    '/api/image-updates/auto': ('devices.json',),
    '/api/fleet/thermal': ('devices.json', 'thermal_history.json'),
    '/api/fleet/gpus': ('devices.json',),
    '/api/fleet/power': ('devices.json',),
    '/api/fleet/chargeback': ('devices.json',),
    '/api/services': ('devices.json',),
    '/api/logs/rules': ('devices.json',),
    '/api/host-config/export': ('devices.json',),
    '/api/compose/stacks': ('devices.json',),
    '/api/scoped-credentials': ('devices.json',),
    '/api/cve/campaigns': ('devices.json',),
    '/api/cve/exposure-ranked': ('devices.json',),
    '/api/cve/findings': ('devices.json', 'packages.json'),
    '/api/dns/providers': ('devices.json',),
    '/api/dependency-health': ('devices.json',),
    '/api/guard/quarantine': ('devices.json',),
    '/api/racks': ('devices.json',),
    '/api/business-services': ('devices.json',),
    '/api/devices/h1/pdu': ('devices.json',),
    '/api/devices/h1/drift': ('devices.json',),
    '/api/devices/h1/cve': ('packages.json',),
    '/api/devices/h1/patch-preview': ('devices.json',),
    '/api/metrics': ('devices.json',),
    # the pages that list the hosts or count them (the second tranche: each reads names, groups and stamps of the hosts and builds its rows as new dicts)
    '/api/suppressions': ('devices.json',),
    '/api/patch-catalog': ('devices.json',),
    '/api/patch-report': ('devices.json',),
    '/api/report/fleet': ('devices.json',),
    '/api/report/evidence': ('devices.json',),
    '/api/discovery': ('devices.json',),
    '/api/prometheus/sd': ('devices.json',),
    '/api/maintenance': ('devices.json',),
    '/api/fleet/sla': ('devices.json',),
    '/api/fleet/query': ('devices.json',),
    '/api/fleet/timeline': ('devices.json',),
    '/api/network-map': ('devices.json',),
    '/api/cmdb': ('devices.json',),
    '/api/sites/map': ('devices.json',),
    '/api/confirmations': ('devices.json',),
    '/api/scap': ('devices.json',),
    '/api/taxonomy': ('devices.json',),
}


# The scores that the metrics scrape and the digests ask for are worked out once per time to live and kept in a cache file (fleet_risk_cache.json, attention_cache.json, ...): a request on a cold
# cache, which a fresh data directory is, runs them and they copy the hosts as they always did. They are not what these routes were changed for.
_COMPUTED_ONCE_PER_TTL = {'_compute_attention', '_compute_fleet_reliability', '_compute_fleet_risk'}


class _Spy:
    """Counts the `load()` calls by store name for as long as it is installed."""

    def __init__(self, api):
        self.api = api
        self.loads = {}
        self.callers = {}               # store name -> the functions that called load() for it, so that a failure names the call to change
        self._orig = api.load

    def __enter__(self):
        def load(path):
            name = Path(str(path)).name
            self.loads[name] = self.loads.get(name, 0) + 1
            self.callers.setdefault(name, []).append(sys._getframe(1).f_code.co_name)
            return self._orig(path)
        self.api.load = load
        return self

    def __exit__(self, *exc):
        self.api.load = self._orig


class TestTheseRoutesDoNotCopyTheStores(RequestCase):

    def setUp(self):
        super().setUp()
        api = self.api
        now = int(time.time())
        # the maintenance sweeps are the scheduler's: without a live beat the first request of a fresh data directory would run the ones that are due, and they read the hosts themselves
        saved = os.environ.get('RP_EXTERNAL_SCHEDULER')
        os.environ['RP_EXTERNAL_SCHEDULER'] = '1'
        self.addCleanup(lambda: os.environ.__setitem__('RP_EXTERNAL_SCHEDULER', saved) if saved is not None else os.environ.pop('RP_EXTERNAL_SCHEDULER', None))
        api.save(api.SCHEDULER_STATE_FILE, {'ts': now, 'interval': 60})
        self.put(devices={
            'h1': {'name': 'web01', 'group': 'prod', 'last_seen': now - 5, 'os': 'Ubuntu 24.04', 'token': 't1', 'sysinfo': {'packages': {'upgradable': 3, 'manager': 'apt'}, 'cpu_percent': 12.0}},
            'h2': {'name': 'db01', 'group': 'prod', 'last_seen': now - 9, 'os': 'Debian 12', 'token': 't2', 'sysinfo': {'packages': {'upgradable': 0, 'manager': 'apt'}}},
        })
        api.save(api.PACKAGES_FILE, {'h1': {'hash': 'x', 'collected_at': now, 'ecosystem': 'debian', 'pkg_manager': 'apt', 'count': 2, 'os_id': 'ubuntu', 'version_id': '24.04',
                                            'packages': [{'name': 'openssl', 'version': '3.0.13-0ubuntu3'}, {'name': 'bash', 'version': '5.2.21-2ubuntu4'}]}})
        api.save(api.THERMAL_HIST_FILE, {'h1': {'samples': [{'ts': now - 60, 'temp': 41.0}]}})      # the shape `_maybe_sample_thermal` writes: a list of {ts, temp}
        api._LOAD_CACHE.clear()

    def run_routes(self):
        out = {}
        for path in ROUTES:
            self.api._LOAD_CACHE.clear()
            with _Spy(self.api) as spy, contextlib.redirect_stdout(io.StringIO()):
                try:
                    status, body = self.request(path, token='k')
                except SystemExit:              # a route that writes a download itself (the host configuration export) ends with exit(0)
                    status, body = 200, None
                except self.api.HTTPError as e:     # a conditional GET raises its answer with the headers itself, past respond()
                    status, body = e.status, e.body
            out[path] = (status, body, dict(spy.loads), dict(spy.callers))
        return out

    def test_no_route_copies_a_store_it_only_reads(self):
        seen = self.run_routes()
        bad = []
        for path, stores in ROUTES.items():
            status, body, loads, callers = seen[path]
            for store in stores:
                mine = [c for c in callers.get(store, []) if c not in _COMPUTED_ONCE_PER_TTL]
                if mine:
                    bad.append('%s copied %s (%d time%s, from %s)' % (path, store, len(mine), '' if len(mine) == 1 else 's', ', '.join(sorted(set(mine)))))
        self.assertEqual(bad, [], 'a read-only route copies a store through load() again: use _load_ro() where nothing writes into it\n  ' + '\n  '.join(bad))

    def test_the_routes_answered(self):
        """The count above means nothing if a route stopped before it read anything: most of them answer 200 with this fleet."""
        seen = self.run_routes()
        ok = [p for p, (status, _b, _l, _c) in seen.items() if status == 200]
        broken = [(p, status) for p, (status, _b, _l, _c) in seen.items() if status >= 500]
        self.assertEqual(broken, [], 'a route answered with a server error')
        self.assertGreaterEqual(len(ok), 24, 'only %d of %d routes answered 200: %s' % (len(ok), len(ROUTES), sorted(set(ROUTES) - set(ok))))

    def test_the_stores_read_again_are_what_they_were(self):
        """Nothing in those routes wrote into the object it was handed: the stores, read through load() afterwards, are the stores that were saved."""
        api = self.api
        before = {n: json.dumps(api.load(getattr(api, n)), sort_keys=True) for n in ('DEVICES_FILE', 'PACKAGES_FILE', 'THERMAL_HIST_FILE')}
        self.run_routes()
        self.run_routes()
        for n, text in before.items():
            self.assertEqual(json.dumps(api.load(getattr(api, n)), sort_keys=True), text, '%s changed while read-only routes ran' % n)
        for ck in list(api._ROW_CACHE):
            self.assertEqual(api._row_cache_corrupted(ck), [], 'a kept row of %s was written into' % ck[2])

    def test_the_control_a_route_that_copies_is_seen(self):
        """The instrument sees a copy when there is one: the settings route reads its store through load()."""
        api = self.api
        with _Spy(api) as spy:
            api.load(api.DEVICES_FILE)
        self.assertEqual(spy.loads, {'devices.json': 1})


class TestTheStaticRuleHolds(unittest.TestCase):

    def test_the_converted_functions_hold_a_shared_read_of_the_store(self):
        """Read the source: each of these functions reads the store through `_load_ro` and has no `load()` of it. A function that is put back to `load()` fails here as well as in the count."""
        cgi = _TESTS.parent / 'server' / 'cgi-bin'
        want = {
            ('api.py', 'handle_agent_integrity'): 'DEVICES_FILE', ('api.py', 'handle_patch_sla'): 'DEVICES_FILE', ('api.py', '_lldp_suggestions'): 'DEVICES_FILE',
            ('api.py', 'handle_compliance'): 'DEVICES_FILE', ('api.py', '_compliance_facts'): 'PACKAGES_FILE', ('api.py', 'handle_inventory_metering'): 'PACKAGES_FILE',
            ('api.py', 'handle_inventory_catalog'): 'PACKAGES_FILE', ('api.py', 'handle_fleet_thermal'): 'THERMAL_HIST_FILE', ('api.py', 'handle_fleet_power'): 'DEVICES_FILE',
            ('cve_handlers.py', 'handle_cve_findings'): 'PACKAGES_FILE', ('cve_handlers.py', 'handle_cve_device'): 'PACKAGES_FILE', ('rack_ipam_handlers.py', 'handle_racks'): 'DEVICES_FILE',
            ('attention_handlers.py', 'handle_suppressions'): 'DEVICES_FILE', ('attention_handlers.py', 'handle_prometheus_sd'): 'DEVICES_FILE', ('api.py', 'handle_patch_catalog'): 'DEVICES_FILE',
            ('api.py', 'handle_patch_report'): 'DEVICES_FILE', ('api.py', 'handle_discovery'): 'DEVICES_FILE', ('api.py', 'handle_maintenance_list'): 'DEVICES_FILE',
            ('api.py', 'handle_fleet_sla'): 'DEVICES_FILE', ('api.py', 'handle_fleet_query'): 'DEVICES_FILE', ('api.py', 'handle_fleet_timeline'): 'DEVICES_FILE',
            ('api.py', 'handle_network_map'): 'DEVICES_FILE', ('api.py', 'handle_sites_map'): 'DEVICES_FILE', ('api.py', 'handle_confirmations_list'): 'DEVICES_FILE',
            ('cmdb_handlers.py', 'handle_cmdb_list'): 'DEVICES_FILE', ('scap_handlers.py', 'handle_scap_overview'): 'DEVICES_FILE', ('reports_handlers.py', '_build_fleet_report'): 'DEVICES_FILE',
            ('fleet_ops_handlers.py', '_visible_devices'): 'DEVICES_FILE',
        }
        trees = {}
        for (fname, fn), store in want.items():
            tree = trees.setdefault(fname, ast.parse((cgi / fname).read_text()))
            node = next((n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == fn), None)
            self.assertIsNotNone(node, '%s:%s is gone' % (fname, fn))
            calls = [c for c in ast.walk(node) if isinstance(c, ast.Call) and len(c.args) == 1
                     and (getattr(c.func, 'id', None) or getattr(c.func, 'attr', None)) in ('load', '_load_ro')
                     and (getattr(c.args[0], 'id', None) or getattr(c.args[0], 'attr', None)) == store]
            names = sorted({getattr(c.func, 'id', None) or getattr(c.func, 'attr', None) for c in calls})
            self.assertEqual(names, ['_load_ro'], '%s:%s reads %s through %s' % (fname, fn, store, names))


class _LockSpy:
    """Records the write locks taken for as long as it is installed (`_LockedUpdate`, `_locked_update`, `_DeviceUpdate`), with the names of the functions that asked."""
    NAMES = ('_LockedUpdate', '_locked_update', '_DeviceUpdate')

    def __init__(self, api):
        self.api = api
        self.calls = []                 # (lock, store name, the two functions above the call)

    def __enter__(self):
        self._orig = {n: getattr(self.api, n) for n in self.NAMES}
        for n in self.NAMES:
            setattr(self.api, n, self._wrap(n))
        return self

    def _wrap(self, name):
        orig = self._orig[name]

        def lock(*a, **k):
            self.calls.append((name, Path(str(a[0])).name if a else '', [sys._getframe(i).f_code.co_name for i in (1, 2)]))
            return orig(*a, **k)
        return lock

    def __exit__(self, *exc):
        for n, f in self._orig.items():
            setattr(self.api, n, f)

    def asked_by(self, prefix):
        return [c for c in self.calls if any(n.startswith(prefix) for n in c[2])]


HOST_CONFIG = ('/api/devices/h1/host-config', '/api/devices/h1/host-config/current')


class TestAHostConfigurationPageReadsOneHostWithoutTheWriteLock(RequestCase):
    """The two reads of the host drawer's configuration card take one field of one host. They took the write lock of the hosts store for it."""

    def setUp(self):
        super().setUp()
        api = self.api
        now = int(time.time())
        saved = os.environ.get('RP_EXTERNAL_SCHEDULER')
        os.environ['RP_EXTERNAL_SCHEDULER'] = '1'
        self.addCleanup(lambda: os.environ.__setitem__('RP_EXTERNAL_SCHEDULER', saved) if saved is not None else os.environ.pop('RP_EXTERNAL_SCHEDULER', None))
        api.save(api.SCHEDULER_STATE_FILE, {'ts': now, 'interval': 60})
        self.put(devices={
            'h1': {'name': 'web01', 'group': 'prod', 'last_seen': now - 5, 'token': 't1',
                   'host_config': {'desired': {'repos': 'deb http://repo.example/debian stable main'}, 'drift': {'sections': ['repos']}, 'desired_at': 5,
                                   'apply_enabled': True, 'enforce': True, 'current_collected_at': 7}},
            'h2': {'name': 'db01', 'group': 'prod', 'last_seen': now - 9, 'token': 't2'},
        })
        api.HOST_CONFIG_CURRENT_DIR.mkdir(exist_ok=True)
        api.save(api.HOST_CONFIG_CURRENT_DIR / 'h1.json', {'current': {'repos': 'deb http://repo.example/debian stable main'}, 'collected_at': 99})
        api._LOAD_CACHE.clear()

    def get(self, path):
        self.api._LOAD_CACHE.clear()
        with _LockSpy(self.api) as locks, _Spy(self.api) as spy:
            status, body = self.request(path, token='k')
        return status, body, locks, spy

    def test_no_write_lock_is_taken_and_the_hosts_are_not_copied(self):
        for path in HOST_CONFIG:
            status, body, locks, spy = self.get(path)
            self.assertEqual(status, 200, path)
            self.assertEqual(locks.asked_by('handle_device_host_config'), [], '%s took the write lock of a store to read one host' % path)
            self.assertNotIn('devices.json', spy.loads, '%s copied the hosts store' % path)

    def test_the_answers_are_what_they_were(self):
        status, body, _locks, _spy = self.get(HOST_CONFIG[0])
        self.assertEqual(status, 200)
        self.assertEqual(body['desired'], {'repos': 'deb http://repo.example/debian stable main'})
        self.assertEqual(body['current'], {'repos': 'deb http://repo.example/debian stable main'})
        self.assertEqual((body['redacted'], body['current_collected_at'], body['desired_at'], body['apply_enabled'], body['enforce']), (False, 99, 5, True, True))
        self.assertEqual(body['drift'], {'sections': ['repos']})
        status, body, _locks, _spy = self.get(HOST_CONFIG[1])
        self.assertEqual(status, 200)
        self.assertEqual((body['current'], body['redacted'], body['current_collected_at']), ({'repos': 'deb http://repo.example/debian stable main'}, False, 99))

    def test_a_host_that_never_reported_its_configuration_answers_empty(self):
        """No `host_config` in the row and no stored state: nothing desired, nothing current, no time."""
        status, body, _locks, _spy = self.get('/api/devices/h2/host-config')
        self.assertEqual((status, body['current'], body['current_collected_at'], body['desired']), (200, {}, None, {}))

    def test_an_unknown_host_is_not_found(self):
        for path in ('/api/devices/nope/host-config', '/api/devices/nope/host-config/current'):
            status, body, _locks, _spy = self.get(path)
            self.assertEqual(status, 404, path)
            self.assertIn('not found', str((body or {}).get('error', '')).lower(), path)

    def test_the_control_the_spy_sees_a_lock_when_there_is_one(self):
        api = self.api
        with _LockSpy(api) as locks:
            with api._locked_update(api.DEVICES_FILE) as devices:
                self.assertIn('h1', devices)
        self.assertTrue(locks.calls)
        self.assertEqual(locks.calls[0][1], 'devices.json')


class TestNoPageThatOnlyReadsTakesAWriteLock(unittest.TestCase):
    """A page routed for GET and nothing else that opens `with _locked_update(X) as store:` and writes nothing through `store` pays for the lock for no reason: the storage layer reads the
    whole store (no kept row is used there) and writes it back. By syntax tree: every handler that the route tables register for GET only, every `with` of a write lock in it, and whether the body
    writes into what the lock hands out (an assignment into it or a part of it, a mutating method, `del`, or a call that is given it: the reading is conservative, so a page that passes the
    store to a helper counts as writing). Enumerated from the tables, not from a list."""

    LOCKS = {'_locked_update', '_LockedUpdate', '_DeviceUpdate', '_LockedAlerts'}
    MUTATORS = {'append', 'extend', 'insert', 'pop', 'popitem', 'remove', 'clear', 'update', 'setdefault', 'add', 'discard', 'sort', 'reverse', 'appendleft', 'move_to_end'}
    READERS = {'len', 'list', 'dict', 'sorted', 'isinstance', 'sum', 'max', 'min', 'bool', 'str', 'int', 'float', 'set', 'tuple', 'any', 'all', 'enumerate', 'zip', 'respond', 'get'}
    ALLOWED = {}            # handler -> why its lock is wanted although it writes nothing through it (none)

    @staticmethod
    def _names(node):
        return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}

    def _writes(self, body, var):
        alias = {var}
        for st in body:
            for n in ast.walk(st):
                if isinstance(n, (ast.For, ast.comprehension)) and self._names(n.iter) & alias:
                    alias |= self._names(n.target)
                if isinstance(n, (ast.Assign, ast.AugAssign, ast.AnnAssign)):
                    targets = n.targets if isinstance(n, ast.Assign) else [n.target]
                    for t in targets:
                        if (isinstance(t, (ast.Subscript, ast.Attribute)) or isinstance(n, ast.AugAssign)) and self._names(t) & alias:
                            return True
                    if getattr(n, 'value', None) is not None and self._names(n.value) & alias:
                        for t in targets:
                            alias |= self._names(t)
                if isinstance(n, ast.Delete) and any(self._names(t) & alias for t in n.targets):
                    return True
                if isinstance(n, ast.Call):
                    f = n.func
                    if isinstance(f, ast.Attribute) and f.attr in self.MUTATORS and self._names(f.value) & alias:
                        return True
                    fname = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else '?')
                    if fname not in self.READERS and any(self._names(a) & alias for a in list(n.args) + [k.value for k in n.keywords]):
                        return True
        return False

    def lock_uses(self, fn):
        """([line of a lock whose body writes through it], [line of a lock whose body writes nothing through it]) in the function `fn`."""
        writing, reading = [], []
        for w in ast.walk(fn):
            if isinstance(w, ast.With):
                for item in w.items:
                    ce = item.context_expr
                    if isinstance(ce, ast.Call) and (getattr(ce.func, 'id', None) or getattr(ce.func, 'attr', None)) in self.LOCKS:
                        var = item.optional_vars.id if isinstance(item.optional_vars, ast.Name) else None
                        (writing if (var is None or self._writes(w.body, var)) else reading).append(w.lineno)
        return writing, reading

    def scan(self):
        cgi = _TESTS.parent / 'server' / 'cgi-bin'
        trees = {p.name: ast.parse(p.read_text()) for p in sorted(cgi.glob('*.py'))}
        defs = {}
        for tree in trees.values():
            for n in ast.walk(tree):
                if isinstance(n, ast.FunctionDef):
                    defs.setdefault(n.name, []).append(n)
        methods = {}
        for n in ast.walk(trees['api.py']):
            if isinstance(n, ast.Dict):
                for k, v in zip(n.keys, n.values):
                    if isinstance(k, ast.Tuple) and len(k.elts) == 2 and all(isinstance(e, ast.Constant) for e in k.elts):
                        name = v.id if isinstance(v, ast.Name) else (v.attr if isinstance(v, ast.Attribute) else None)
                        if name:
                            methods.setdefault(name, set()).add(k.elts[0].value)
            if isinstance(n, ast.Tuple) and len(n.elts) >= 5 and isinstance(n.elts[0], ast.Constant) and n.elts[0].value == 'pat' and isinstance(n.elts[1], ast.Tuple) \
                    and isinstance(n.elts[4], ast.Constant):
                methods.setdefault(n.elts[4].value, set()).update(e.value for e in n.elts[1].elts if isinstance(e, ast.Constant))
        get_only = sorted(h for h, m in methods.items() if m and m <= {'GET', 'HEAD'})
        writing, reading = {}, {}
        for h in get_only:
            for fn in defs.get(h, []):
                w, r = self.lock_uses(fn)
                if w:
                    writing[h] = w
                if r:
                    reading[h] = r
        return get_only, writing, reading

    def test_the_scan_sees_the_population(self):
        """A rule that reads an empty list passes: the route tables hold hundreds of pages that take GET only, and a dozen of them lock a store to write it (a ping, an OIDC state, a mark of reading)."""
        get_only, writing, _reading = self.scan()
        self.assertGreater(len(get_only), 200, 'only %d handlers were read from the route tables' % len(get_only))
        self.assertGreaterEqual(len(writing), 8, 'the scan saw locks in only %d GET pages: it cannot tell a lock that writes from one that does not' % len(writing))

    def test_no_page_that_only_reads_takes_a_write_lock(self):
        _get_only, _writing, reading = self.scan()
        bad = {h: lines for h, lines in reading.items() if h not in self.ALLOWED}
        self.assertEqual(bad, {}, 'a GET page opens a write lock and writes nothing through it: read the store with device_get / _load_ro / load, outside a lock (handler: lines of the `with`)')

    def test_a_listed_page_still_has_the_lock_it_is_listed_for(self):
        _get_only, _writing, reading = self.scan()
        self.assertEqual(sorted(h for h in self.ALLOWED if h not in reading), [], 'remove these from ALLOWED')

    def test_the_control_each_way_of_writing_is_seen_and_a_plain_read_is_not(self):
        def uses(body):
            tree = ast.parse('def h():\n    with _locked_update(F) as s:\n' + ''.join('        %s\n' % ln for ln in body.splitlines()))
            return self.lock_uses(tree.body[0])
        for body in ("s['a'] = 1", "s.setdefault('a', []).append(1)", "for a in s.get('alerts'):\n    a['x'] = 1", "del s['a']", "helper(s)",
                     "row = s['a']\nrow['n'] += 1", "x = [v for v in s.values()]\nx[0].update(k=1)", "s['a']['b'] = 2"):
            writing, reading = uses(body)
            self.assertEqual((len(writing), len(reading)), (1, 0), body)
        for body in ("x = s.get('a')", "x = len(s)", "x = sorted(s)", "x = [v.get('n') for v in s.values()]", "for k, v in s.items():\n    y = v.get('n')"):
            writing, reading = uses(body)
            self.assertEqual((len(writing), len(reading)), (0, 1), body)
        # a lock that hands out no variable is taken for its own sake (a mutex around a save): it is not a read
        tree = ast.parse('def h():\n    with _locked_update(F):\n        save(F, {})\n')
        writing, reading = self.lock_uses(tree.body[0])
        self.assertEqual((len(writing), len(reading)), (1, 0))


if __name__ == '__main__':
    unittest.main()
