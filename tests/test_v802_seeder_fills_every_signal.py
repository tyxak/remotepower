#!/usr/bin/env python3
"""8.0.2: the demo holds every signal the agents send, and every field the Data Explorer lists.

The pages, the checks, the reports and the browser gates all read the SEEDED instance. A signal that no seeded host carries is a card that always shows its empty state, and an
entity column that is empty for every row is a column nobody sees working. Two holes of this kind were found by counting instead of looking: the Windows laptop and the Mac had no
`network` list (so the interfaces entity had no row for them), and the volumes of a host never carried `inode_percent` or `ro`, which every Linux agent sends.

Two derived populations, so a new signal or a new column is caught by the next run:

* each top-level `sysinfo` key an agent sends (read from the agents' syntax trees: the dict a heartbeat builds and the collectors whose result is merged into it) is on at least
  one seeded host of the system that agent runs on, or is listed in EXEMPT with the reason;
* each field of each Data Explorer entity (read from the server's registry) has a value in at least one row for an administrator, and each entity has rows.

An EXEMPT entry that stops being true fails the run, so the list only shrinks. The seeder runs once per module, in a child process, and the server is read in another.
"""
import ast
import collections
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_CGI = _ROOT / 'server' / 'cgi-bin'
_SEEDER = _ROOT / 'packaging' / 'seed-demo-data.py'
AGENTS = {
    'linux': (_ROOT / 'client' / 'remotepower-agent.py', 'heartbeat', None),
    'windows': (_ROOT / 'client' / 'remotepower-agent-win.py', 'build_heartbeat', 'collect_sysinfo'),
    'macos': (_ROOT / 'client' / 'remotepower-agent-mac.py', 'build_heartbeat', 'collect_sysinfo'),
}

# (system, key): why no seeded host of that system carries the key in its record. Each is true today and is checked.
EXEMPT = {
    ('linux', 'repo_files'): 'read at the heartbeat into the repository inventory (repo_inventory.json), which the seeder fills; the record keeps no copy',
    ('linux', 'battery'): 'a battery is a laptop: the demo has no Linux laptop (the Windows laptop and the Mac carry theirs)',
    ('windows', 'persistence'): 'read at the heartbeat into its own store (persistence.json), which the seeder fills; the record keeps no copy',
}
# the stores the exemptions above point to must hold rows, or the reason is not true
EXEMPT_STORES = ('repo_inventory.json', 'persistence.json')
# (entity, field): why no row has a value. Empty: every field of every entity has one.
EXEMPT_FIELDS: dict = {}


def _const(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _dict_keys(node):
    return {_const(k) for k in node.keys if k is not None and _const(k)}


def _result_keys(fn, funcs, depth=0, seen=None):
    """The top-level keys of the dict a function returns: a literal, a name it fills (`out[k] =`, `out.update(...)`), or the result of another function of the file."""
    seen = seen if seen is not None else set()
    keys: set = set()
    if fn.name in seen or depth > 5:
        return keys
    seen.add(fn.name)
    returned = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Return) and n.value is not None:
            parts = [n.value.body, n.value.orelse] if isinstance(n.value, ast.IfExp) else [n.value]
            for v in parts:
                if isinstance(v, ast.Dict):
                    keys |= _dict_keys(v)
                elif isinstance(v, ast.Name):
                    returned.add(v.id)
                elif isinstance(v, ast.Call) and isinstance(v.func, ast.Name) and v.func.id in funcs:
                    keys |= _result_keys(funcs[v.func.id], funcs, depth + 1, seen)
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name) and t.id in returned and isinstance(n.value, ast.Dict):
                    keys |= _dict_keys(n.value)
                if isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name) and t.value.id in returned and _const(t.slice):
                    keys.add(_const(t.slice))
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == 'update' and isinstance(n.func.value, ast.Name) and n.func.value.id in returned:
            for a in n.args:
                if isinstance(a, ast.Dict):
                    keys |= _dict_keys(a)
                elif isinstance(a, ast.Call) and isinstance(a.func, ast.Name) and a.func.id in funcs:
                    keys |= _result_keys(funcs[a.func.id], funcs, depth + 1, seen)
    return keys


def _is_sysinfo(base):
    return (isinstance(base, ast.Name) and base.id == 'sysinfo') or (isinstance(base, ast.Subscript) and _const(base.slice) == 'sysinfo')


def agent_keys(path, host_fn, build_fn):
    """The top-level `sysinfo` keys an agent's heartbeat carries. Only the top level: a field nested inside a key is the key's own business."""
    tree = ast.parse(path.read_text())
    funcs: dict = {}
    for n in ast.walk(tree):
        if isinstance(n, ast.FunctionDef):
            funcs.setdefault(n.name, n)
    keys: set = set()
    for n in ast.walk(funcs[host_fn]):
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name) and t.id == 'sysinfo' and isinstance(n.value, ast.Dict):
                    keys |= _dict_keys(n.value)
                if isinstance(t, ast.Subscript) and _is_sysinfo(t.value) and _const(t.slice):
                    keys.add(_const(t.slice))
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == 'update' and _is_sysinfo(n.func.value):
            for a in n.args:
                if isinstance(a, ast.Dict):
                    keys |= _dict_keys(a)
                elif isinstance(a, ast.Call) and isinstance(a.func, ast.Name) and a.func.id in funcs:
                    keys |= _result_keys(funcs[a.func.id], funcs)
    if build_fn:
        keys |= _result_keys(funcs[build_fn], funcs)
    return keys


_PROBE = r"""
import json, os, sys, importlib.util
os.environ['RP_DATA_DIR'] = sys.argv[1]
cgi = sys.argv[2]
sys.path.insert(0, cgi)
spec = importlib.util.spec_from_file_location('api_seedfields', cgi + '/api.py')
api = importlib.util.module_from_spec(spec)
sys.modules['api'] = api
spec.loader.exec_module(api)
api.verify_token = lambda *a, **k: ('demo', 'admin')       # the entities that answer an administrator only
out = {}
for name, ent in sorted(api._QE_ENTITIES.items()):
    rows = ent[0]()
    fields = list(ent[1])
    out[name] = {'rows': len(rows), 'fields': fields,
                 'filled': [f for f in fields if any(isinstance(r, dict) and r.get(f) not in (None, '') for r in rows)]}
print(json.dumps(out))
"""

_STATE: dict = {}


def setUpModule():
    if not _SEEDER.is_file():
        raise unittest.SkipTest('seeder not in this tree')
    seed_dir = tempfile.mkdtemp(prefix='rp-seedsig2-')
    _STATE['dir'] = seed_dir
    env = dict(os.environ, RP_STORAGE_BACKEND='json', PYTHONDONTWRITEBYTECODE='1')
    p = subprocess.run([sys.executable, str(_SEEDER), '--data-dir', seed_dir, '--apply'], capture_output=True, cwd=str(_ROOT), timeout=900, env=env)
    if p.returncode != 0:
        raise AssertionError('the seeder failed: ' + p.stderr.decode(errors='replace')[-400:])
    _STATE['devices'] = json.loads((Path(seed_dir) / 'devices.json').read_text())
    q = subprocess.run([sys.executable, '-c', _PROBE, seed_dir, str(_CGI)], capture_output=True, cwd=str(_ROOT), timeout=900, env=env)
    if q.returncode != 0:
        raise AssertionError('the probe failed: ' + q.stderr.decode(errors='replace')[-600:])
    _STATE['entities'] = json.loads(q.stdout.decode().strip().splitlines()[-1])


def tearDownModule():
    shutil.rmtree(_STATE.get('dir', ''), ignore_errors=True)


def system_of(dev):
    text = str(dev.get('os') or '').lower()
    return 'windows' if 'windows' in text else 'macos' if ('macos' in text or 'mac os' in text) else 'linux'


class TestTheSignalsOfEachAgent(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.keys = {name: agent_keys(*spec) for name, spec in AGENTS.items()}
        cls.hosts = {k: d for k, d in _STATE['devices'].items() if not d.get('agentless')}

    def test_the_extraction_found_what_the_agents_send(self):
        """The control: a derivation that finds nothing makes every assertion below pass for no reason."""
        for name, floor in (('linux', 70), ('windows', 30), ('macos', 25)):
            self.assertGreaterEqual(len(self.keys[name]), floor, name)
            self.assertLess(len(self.keys[name]), 130, name + ' over-matches')
        anchors = {'linux': {'packages', 'restart_services', 'browser_extensions', 'capabilities', 'pkg_refresh'},
                   'windows': {'sql_server', 'wu_detail', 'wu_search', 'win_build', 'shares', 'tpm', 'browser_extensions'},
                   'macos': {'browser_extensions', 'mac_posture'}}
        for name, want in anchors.items():
            self.assertEqual(sorted(want - self.keys[name]), [], name)

    def test_the_seed_has_a_host_of_each_system(self):
        have = collections.Counter(system_of(d) for d in self.hosts.values())
        self.assertGreaterEqual(have['linux'], 10, have)
        self.assertGreaterEqual(have['windows'], 1, have)
        self.assertGreaterEqual(have['macos'], 1, have)

    def test_each_key_an_agent_sends_is_on_a_seeded_host_of_that_system(self):
        missing = []
        for name, keys in self.keys.items():
            of_system = [d for d in self.hosts.values() if system_of(d) == name]
            for key in sorted(keys):
                if (name, key) in EXEMPT:
                    continue
                if not any((d.get('sysinfo') or {}).get(key) not in (None, '', [], {}) for d in of_system):
                    missing.append(f'{name}: {key}')
        self.assertEqual(missing, [], 'signals an agent sends that no seeded host of its system carries. Seed them in packaging/seed-demo-data.py, or exempt them with the reason:\n  ' + '\n  '.join(missing))

    def test_the_exemptions_are_still_true(self):
        for (name, key), why in EXEMPT.items():
            with self.subTest(system=name, key=key):
                self.assertIn(key, self.keys[name], 'no ' + name + ' agent sends it any more: ' + why)
                seeded = [d.get('name') for d in self.hosts.values() if system_of(d) == name and (d.get('sysinfo') or {}).get(key) not in (None, '', [], {})]
                self.assertEqual(seeded, [], 'a host carries it now, so the exemption is stale: ' + why)

    def test_the_stores_the_exemptions_point_to_hold_rows(self):
        for fname in EXEMPT_STORES:
            with self.subTest(store=fname):
                data = json.loads((Path(_STATE['dir']) / fname).read_text())
                self.assertTrue(data, fname + ' is empty, so the reason given in EXEMPT is not true')


class TestTheFieldsOfTheDataExplorer(unittest.TestCase):

    def test_the_entities_are_the_registrys(self):
        """The control: the probe read the server's registry (twenty entities at 8.0.2), and each entity answers with rows."""
        ents = _STATE['entities']
        self.assertGreaterEqual(len(ents), 20, sorted(ents))
        self.assertEqual(sorted(n for n, e in ents.items() if not e['rows']), [], 'entities with no row on the demo')
        self.assertGreater(sum(len(e['fields']) for e in ents.values()), 250)

    def test_every_field_of_every_entity_has_a_value_in_some_row(self):
        empty = []
        for name, e in sorted(_STATE['entities'].items()):
            for f in e['fields']:
                if f not in e['filled'] and (name, f) not in EXEMPT_FIELDS:
                    empty.append(f'{name}.{f}')
        self.assertEqual(empty, [], 'columns of the Data Explorer that are empty in every row of the demo:\n  ' + '\n  '.join(empty))

    def test_the_field_exemptions_are_still_true(self):
        for (name, f), why in EXEMPT_FIELDS.items():
            with self.subTest(entity=name, field=f):
                e = _STATE['entities'].get(name)
                self.assertIsNotNone(e, 'no such entity any more')
                self.assertIn(f, e['fields'])
                self.assertNotIn(f, e['filled'], 'a row has a value now, so the exemption is stale: ' + why)


class TestTheVersionsOfTheDemo(unittest.TestCase):
    """The agents of the demo say the version of the server it is built from, and the older ones are older."""

    def test_the_current_agents_are_the_servers_version_and_none_is_newer(self):
        src = (_CGI / 'api.py').read_text()
        server = re.search(r"^SERVER_VERSION\s*=\s*'([0-9]+\.[0-9]+\.[0-9]+)'", src, re.M).group(1)
        versions = [d.get('version') for d in _STATE['devices'].values() if not d.get('agentless')]
        self.assertTrue(all(isinstance(v, str) and re.fullmatch(r'[0-9]+\.[0-9]+\.[0-9]+', v) for v in versions), versions)

        def tup(v):
            return tuple(int(x) for x in v.split('.'))
        self.assertIn(server, versions, 'no host runs the version of the server, so every host would raise an upgrade notice')
        self.assertEqual([v for v in versions if tup(v) > tup(server)], [], 'a host runs an agent newer than its server')
        current = sum(1 for v in versions if v == server)
        self.assertGreaterEqual(current * 2, len(versions), 'most of the fleet runs the current agent; a minority lags, so the upgrade notice has something to show')
        self.assertTrue(any(tup(v) < tup(server) for v in versions), 'one host at least runs an older agent')


if __name__ == '__main__':
    unittest.main()
