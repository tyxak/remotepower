#!/usr/bin/env python3
"""8.0.2: an item of the Needs Attention digest belongs to the host it is about and no other, and an ignore hides what the caller sees and no more.

Four defects of one family, found by driving the digest as a tenant's administrator:

* The id of a host was put on an item afterwards, by looking up the host's NAME (the first host of that name). A name is not unique (two tenants can each have a web01), so an item took
  the id of the wrong host, and a monitor, a certificate watch or an API key that carries a host's name took that host's id: a tenant read "offline" about another tenant's host and read an
  installation-level item under its own host's name. The id is stamped where the item is made now (`_AttentionItems`: the loop over hosts says which host it is on), and an item that names no
  host has none.
* `POST /api/ignored` took any key from any administrator, a tenant's included. The key is a hash of kind, host name and text, so it can be made for an item that is not the caller's, and
  an ignore hides the item for everybody. A key is accepted now for an item that is in the caller's own digest, the entry carries that item's host id (whatever the body says), and it hides
  that host's item only, so two hosts of one name are two items with one key and one ignore.
* The ignore list showed every tenant the entries that name no host (an installation-level item's ignore, whose label is the monitor and its target) and let a tenant's administrator lift them.
  Since 7.4.9 a tenant does not see such an item; it does not see its ignore either.
* `GET /api/attention` and the digest inside `GET /api/home` carried `fp` and `ts` of the cache (the modification times of four stores and a fingerprint of the host set) to every role.

What this holds, through the real route table with real sessions (`tests/real_stack.py`): two hosts called web-dup (tenants acme and globex), both offline, and a monitor labelled web-dup that fails;

* each tenant reads its own host's item and the operator reads both, the monitor item names no host and only the operator reads it;
* an ignore by one tenant hides its item only, and the entry names that tenant's host even when the body names another;
* keys of items the caller does not see, and made-up ones, are answered 404 and store nothing, so the list cannot be grown from outside;
* an entry that names no host is the operator organisation's to read and lift, and an entry written before 8.0.2 (no host) still hides every item of its key;
* `fp` and `ts` are not in the answers;
* the ratchet: every item made in `_compute_attention` outside a loop over hosts names its host or is listed as an item of the installation, with the reason.
"""
import ast
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_CGI = real_stack.CGI

_DRIVER = r'''
SAME = 'web-dup'
devs = get('DEVICES_FILE')
for did, tenant in (('dupA', 'acme'), ('dupB', 'globex')):
    devs[did] = {'name': SAME, 'hostname': SAME, 'group': 'prod', 'os': 'Debian 12', 'last_seen': now - 7200, 'enrolled': 1, 'monitored': True, 'tenant': tenant, 'sysinfo': {}}
devs['opx1'] = {'name': 'op-offline', 'hostname': 'op-offline', 'group': 'prod', 'os': 'Debian 12', 'last_seen': now - 7200, 'enrolled': 1, 'monitored': True, 'sysinfo': {}}   # a host of the operator
put('DEVICES_FILE', devs)
cfg = get('CONFIG_FILE')
cfg['monitors'] = [{'label': SAME, 'type': 'http', 'target': 'https://example.com/health'}]
put('CONFIG_FILE', cfg)
put('MON_HIST_FILE', {SAME: [{'ts': now - 60, 'ok': False}]})


def fresh():
    api.save(api._attention_cache_file(), {})


def view(who):
    fresh()
    st, b = call('GET', '/api/attention', SESS[who])
    b = b or {}
    return {'status': st, 'keys': sorted(b), 'items': [[i.get('kind'), i.get('device'), i.get('device_id'), i.get('_ignore_key')] for i in (b.get('items') or [])],
            'counts': b.get('counts')}


def entries():
    return [dict(e) for e in (get('IGNORED_ITEMS_FILE').get('needs_attention') or [])]


def key_of(v, kind, device_id):
    for k, d, did, key in v['items']:
        if k == kind and did == device_id:
            return key
    return None


WHO = ('admin', 'vera', 'alice', 'vic', 'bob')
out['p1'] = {w: view(w) for w in WHO}
home = {}
for w in ('admin', 'alice'):
    fresh()
    st, b = call('GET', '/api/home', SESS[w])
    home[w] = {'status': st, 'keys': sorted(((b or {}).get('attention') or {}))}
out['home'] = home
K = key_of(out['p1']['alice'], 'offline', 'dupA')
KB = key_of(out['p1']['bob'], 'offline', 'dupB')
KDB = key_of(out['p1']['admin'], 'offline', 'opx1')
KMON = key_of(out['p1']['admin'], 'monitor_down', None)
out['keys'] = {'K': K, 'KB': KB, 'KDB': KDB, 'KMON': KMON}

# phase 2: alice hides her own web-dup, saying in the body that the host is acme1
st, b = call('POST', '/api/ignored', SESS['alice'], {'category': 'needs_attention', 'key': K, 'label': 'web-dup offline', 'device_id': 'acme1'})
out['p2'] = {'status': st, 'entries': entries(), 'views': {w: view(w) for w in ('admin', 'alice', 'bob')}}

# phase 3: what alice may not do
before = entries()
attack = {}
for name, body in (('operator_host', {'category': 'needs_attention', 'key': KDB, 'label': 'x'}),
                   ('installation_item', {'category': 'needs_attention', 'key': KMON, 'label': 'x'}),
                   ('made_up', {'category': 'needs_attention', 'key': 'deadbeefdeadbeef', 'label': 'x'}),
                   ('other_tenants_host_in_body', {'category': 'needs_attention', 'key': K, 'device_id': 'dupB'})):
    st, b = call('POST', '/api/ignored', SESS['alice'], body)
    attack[name] = {'status': st, 'body': b}
out['p3'] = {'attack': attack, 'unchanged': entries() == before, 'viewer_status': call('POST', '/api/ignored', SESS['vic'], {'category': 'needs_attention', 'key': K})[0],
             'operator_view': view('admin')}

# phase 3b: bob hides his own web-dup, which has the same key; both entries stand and each hides its own host
st, b = call('POST', '/api/ignored', SESS['bob'], {'category': 'needs_attention', 'key': KB, 'label': 'web-dup offline'})
out['p3b'] = {'status': st, 'same_key': K == KB, 'entries': entries(), 'views': {w: view(w) for w in ('admin', 'alice', 'bob')}}

# phase 4: the operator hides the monitor; the entry names no host
st, b = call('POST', '/api/ignored', SESS['admin'], {'category': 'needs_attention', 'key': KMON, 'label': 'web-dup - Monitor probe failing - http https://example.com/health'})
op = {'status': st, 'entry': [e for e in entries() if e.get('key') == KMON]}
st, lst = call('GET', '/api/ignored', SESS['alice'])
op['alice_list_keys'] = sorted(e.get('key') for e in ((lst or {}).get('needs_attention') or []))
op['alice_list_text'] = json.dumps(lst)
st, lst = call('GET', '/api/ignored', SESS['admin'])
op['admin_list_keys'] = sorted(e.get('key') for e in ((lst or {}).get('needs_attention') or []))
st, sup = call('GET', '/api/suppressions', SESS['alice'])
op['alice_suppressions_text'] = json.dumps(sup)
st, sup = call('GET', '/api/suppressions', SESS['admin'])
op['admin_suppressions_text'] = json.dumps(sup)
st, b = call('POST', '/api/ignored/remove', SESS['alice'], {'category': 'needs_attention', 'key': KMON})
op['alice_remove'] = {'status': st, 'still_there': any(e.get('key') == KMON for e in entries())}
st, b = call('POST', '/api/ignored', SESS['alice'], {'category': 'needs_attention', 'key': KMON, 'expires_at': now + 600})
op['alice_resnooze'] = {'status': st, 'expires': [e.get('expires_at') for e in entries() if e.get('key') == KMON]}
st, b = call('POST', '/api/ignored', SESS['admin'], {'category': 'needs_attention', 'key': KMON, 'label': 'x', 'expires_at': now + 600})
op['operator_resnooze'] = {'status': st, 'expires': [e.get('expires_at') for e in entries() if e.get('key') == KMON]}
out['p4'] = op

# phase 5: lifting by key takes the caller's own entry and leaves the other tenant's
st, b = call('POST', '/api/ignored/remove', SESS['alice'], {'category': 'needs_attention', 'key': K})
out['p5'] = {'status': st, 'entries': entries(), 'views': {w: view(w) for w in ('alice', 'bob')}}

# phase 6: an entry from before 8.0.2 names no host and hides every item of its key
api.save(api.IGNORED_ITEMS_FILE, {'needs_attention': [{'key': K, 'label': 'old entry', 'ts': now, 'last_seen': now}]})
api._invalidate_load_cache(api.IGNORED_ITEMS_FILE)
out['p6'] = {w: view(w) for w in ('admin', 'alice', 'bob')}

# phase 7: the list cannot be grown from outside
api.save(api.IGNORED_ITEMS_FILE, {})
api._invalidate_load_cache(api.IGNORED_ITEMS_FILE)
statuses = []
for n in range(25):
    st, b = call('POST', '/api/ignored', SESS['admin'], {'category': 'needs_attention', 'key': 'k%014d' % n, 'label': 'made up'})
    statuses.append(st)
out['p7'] = {'statuses': sorted(set(statuses)), 'entries': len(entries())}

# phase 8: the two helpers
idx = {'a': None, 'b': {'h1'}}
out['helpers'] = {'host_less_hides_every_host': api._na_item_ignored(idx, 'a', 'h9'), 'host_less_hides_a_host_less_item': api._na_item_ignored(idx, 'a', None),
                  'named_hides_its_host': api._na_item_ignored(idx, 'b', 'h1'), 'named_does_not_hide_another': api._na_item_ignored(idx, 'b', 'h2'),
                  'named_does_not_hide_a_host_less_item': api._na_item_ignored(idx, 'b', None), 'unknown_key': api._na_item_ignored(idx, 'zz', 'h1')}
'''


def _ids(view, kind=None):
    return sorted(((k, d) for k, _name, d, _key in view['items'] if kind is None or k == kind), key=lambda t: (t[0], str(t[1])))


class TestTheDigestNamesTheRightHost(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = real_stack.run('import json\n' + _DRIVER)
        cls.p1 = cls.out['p1']

    def test_control_the_operator_reads_every_host_and_the_monitor(self):
        v = self.p1['admin']
        self.assertEqual(v['status'], 200)
        self.assertIn(('offline', 'dupA'), _ids(v))
        self.assertIn(('offline', 'dupB'), _ids(v))
        self.assertIn(('offline', 'opx1'), _ids(v))
        self.assertIn(('monitor_down', None), _ids(v), 'the monitor is an item of the installation: it names no host')

    def test_each_tenant_reads_its_own_host_with_the_name_the_other_one_has(self):
        self.assertEqual(_ids(self.p1['alice'], 'offline'), [('offline', 'dupA')])
        self.assertEqual(_ids(self.p1['bob'], 'offline'), [('offline', 'dupB')])
        self.assertEqual(_ids(self.p1['vic'], 'offline'), [('offline', 'dupA')], 'a viewer of the tenant reads what its administrator reads')

    def test_a_monitor_that_carries_a_hosts_name_is_not_that_hosts_item(self):
        for who in ('alice', 'bob', 'vic'):
            self.assertEqual(_ids(self.p1[who], 'monitor_down'), [], who + ' reads an item of the installation')
        self.assertEqual([d for k, d in _ids(self.p1['admin'], 'monitor_down')], [None], 'and the operator reads it with no host id')
        self.assertEqual([d for k, d in _ids(self.p1['vera'], 'monitor_down')], [None], 'a viewer of the operator organisation too')

    def test_the_counts_are_those_of_what_the_caller_reads(self):
        for who in ('alice', 'bob'):
            v = self.p1[who]
            self.assertEqual(sum((v['counts'] or {}).values()), len(v['items']), who)

    def test_the_answers_carry_no_cache_bookkeeping(self):
        for who, v in self.p1.items():
            self.assertEqual(v['status'], 200, who)
            self.assertNotIn('fp', v['keys'], who)
            self.assertNotIn('ts', v['keys'], who)
            self.assertIn('items', v['keys'], who)
        for who, h in self.out['home'].items():
            self.assertEqual(h['status'], 200, who)
            self.assertIn('items', h['keys'], 'control: the digest is in the home answer for ' + who)
            self.assertNotIn('fp', h['keys'], who)
            self.assertNotIn('ts', h['keys'], who)


class TestAnIgnoreHidesWhatTheCallerSeesAndNoMore(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = real_stack.run('import json\n' + _DRIVER)

    def test_the_two_hosts_have_one_key(self):
        """The control of the rest: the collision is real, so the next tests are about it and not about two different keys."""
        k = self.out['keys']
        self.assertTrue(k['K'] and k['K'] == k['KB'])
        self.assertTrue(k['KDB'] and k['KMON'])
        self.assertEqual(len({k['K'], k['KDB'], k['KMON']}), 3)

    def test_a_tenant_hides_its_own_item_and_the_entry_names_the_host_of_the_item(self):
        p2 = self.out['p2']
        self.assertEqual(p2['status'], 200)
        ent = [e for e in p2['entries'] if e.get('key') == self.out['keys']['K']]
        self.assertEqual(len(ent), 1)
        self.assertEqual(ent[0].get('device_id'), 'dupA', 'the body said acme1, the item is the one of dupA')

    def test_the_item_of_the_other_tenant_with_the_same_key_stays(self):
        v = self.out['p2']['views']
        self.assertNotIn(('offline', 'dupA'), _ids(v['alice']), 'hidden for the one that hid it')
        self.assertIn(('offline', 'dupB'), _ids(v['bob']), 'not hidden for the other tenant')
        self.assertIn(('offline', 'dupB'), _ids(v['admin']))
        self.assertNotIn(('offline', 'dupA'), _ids(v['admin']), 'the operator reads what the ignore hides as the tenant does: the list is the installation\'s')

    def test_a_key_that_is_not_the_callers_is_answered_as_an_item_that_does_not_exist_and_stores_nothing(self):
        p3 = self.out['p3']
        for name in ('operator_host', 'installation_item', 'made_up'):
            self.assertEqual(p3['attack'][name]['status'], 404, name)
            self.assertEqual((p3['attack'][name]['body'] or {}).get('error'), 'Not found', name)
        self.assertTrue(p3['unchanged'], 'nothing was stored by the refused requests')
        self.assertIn(('offline', 'opx1'), _ids(p3['operator_view']), 'the operator still reads its host')
        self.assertIn(('monitor_down', None), _ids(p3['operator_view']))

    def test_another_tenants_host_in_the_body_is_refused_as_a_host_that_does_not_exist(self):
        self.assertEqual(self.out['p3']['attack']['other_tenants_host_in_body']['status'], 404)

    def test_a_viewer_may_not_hide_anything(self):
        self.assertEqual(self.out['p3']['viewer_status'], 403)

    def test_the_other_tenant_hides_its_own_item_and_each_entry_hides_its_own_host(self):
        p = self.out['p3b']
        self.assertEqual(p['status'], 200)
        self.assertTrue(p['same_key'])
        by_host = sorted(e.get('device_id') for e in p['entries'] if e.get('key') == self.out['keys']['K'])
        self.assertEqual(by_host, ['dupA', 'dupB'])
        for who in ('alice', 'bob', 'admin'):
            self.assertEqual([d for k, d in _ids(p['views'][who], 'offline') if d in ('dupA', 'dupB')], [], who)

    def test_an_entry_that_names_no_host_is_the_operator_organisations(self):
        p4 = self.out['p4']
        self.assertEqual(p4['status'], 200)
        self.assertEqual(len(p4['entry']), 1)
        self.assertFalse(p4['entry'][0].get('device_id'), 'the monitor names no host, so the entry names none')
        self.assertIn(self.out['keys']['KMON'], p4['admin_list_keys'], 'the operator reads it')
        self.assertNotIn(self.out['keys']['KMON'], p4['alice_list_keys'], 'a tenant does not')
        self.assertNotIn('example.com', p4['alice_list_text'], 'nor the target that its label names')
        self.assertIn(self.out['keys']['KMON'], p4['admin_suppressions_text'])
        self.assertNotIn(self.out['keys']['KMON'], p4['alice_suppressions_text'], 'the rollup of everything that silences an alert leaves it out for a tenant')

    def test_a_tenants_administrator_cannot_lift_or_change_it(self):
        p4 = self.out['p4']
        self.assertEqual(p4['alice_remove']['status'], 200)
        self.assertTrue(p4['alice_remove']['still_there'], 'the entry is still there')
        self.assertEqual(p4['alice_resnooze']['status'], 404)
        self.assertEqual(p4['alice_resnooze']['expires'], [None], 'and no expiry was put on it')

    def test_the_operator_changes_its_own_entry_by_the_key(self):
        """Control: an entry that is not in the live digest any more (it is hidden) can be shortened or extended by the one who may see it."""
        p4 = self.out['p4']
        self.assertEqual(p4['operator_resnooze']['status'], 200)
        self.assertEqual(len(p4['operator_resnooze']['expires']), 1)
        self.assertTrue(p4['operator_resnooze']['expires'][0])

    def test_lifting_by_key_takes_the_callers_entry_and_leaves_the_other_tenants(self):
        p5 = self.out['p5']
        self.assertEqual(p5['status'], 200)
        left = sorted(e.get('device_id') for e in p5['entries'] if e.get('key') == self.out['keys']['K'])
        self.assertEqual(left, ['dupB'])
        self.assertIn(('offline', 'dupA'), _ids(p5['views']['alice']), 'the item of the tenant that lifted its entry is back')
        self.assertNotIn(('offline', 'dupB'), _ids(p5['views']['bob']), 'the other tenant keeps its entry')

    def test_an_entry_from_before_8_0_2_names_no_host_and_hides_every_item_of_its_key(self):
        for who, v in self.out['p6'].items():
            self.assertEqual([d for k, d in _ids(v, 'offline') if d in ('dupA', 'dupB')], [], who)

    def test_the_list_cannot_be_grown_with_keys_made_up_from_outside(self):
        p7 = self.out['p7']
        self.assertEqual(p7['statuses'], [404], 'every made-up key is answered 404, the operator\'s included')
        self.assertEqual(p7['entries'], 0)

    def test_the_helpers(self):
        h = self.out['helpers']
        self.assertTrue(h['host_less_hides_every_host'])
        self.assertTrue(h['host_less_hides_a_host_less_item'])
        self.assertTrue(h['named_hides_its_host'])
        self.assertFalse(h['named_does_not_hide_another'])
        self.assertFalse(h['named_does_not_hide_a_host_less_item'])
        self.assertFalse(h['unknown_key'])


# ---- the ratchet over the emit sites of the digest -----------------------------------------------------------------------------------------------

# Items that name no host: each is made outside a loop over hosts and carries no `device_id` of its own. A new kind that is made outside a loop over hosts has to name its host or be
# listed here with the reason; the list only shrinks.
INSTALLATION_ITEMS = {
    'snapshot': 'a virtual machine of a hypervisor integration, labelled with the guest and not a host of the fleet',
    'tls': 'a certificate watch, labelled with the address it watches',
    'proxmox_backup': 'a guest of a Proxmox backup job, labelled with the guest',
    'apikey_rotation_due': 'an API key of the installation, labelled with the key name',
    'after_hours': 'a sign-in outside working hours, an event of the installation',
    'monitor_down': 'a monitor of the operator, labelled with the name the operator gave it (which may be a host name)',
}


def emit_sites(src):
    """(kind, has_device_id_key, inside_host_loop) of every items.append({...}) in _compute_attention of `src`."""
    tree = ast.parse(src)
    fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == '_compute_attention')
    out = []

    def visit(node, in_hosts):
        for child in ast.iter_child_nodes(node):
            inside = in_hosts
            if isinstance(child, ast.For) and 'items.hosts(' in ast.unparse(child.iter):
                inside = True
            if (isinstance(child, ast.Call) and isinstance(child.func, ast.Attribute) and isinstance(child.func.value, ast.Name) and child.func.value.id == 'items'
                    and child.func.attr == 'append' and child.args and isinstance(child.args[0], ast.Dict)):
                keys = {k.value: v for k, v in zip(child.args[0].keys, child.args[0].values) if isinstance(k, ast.Constant)}
                kind = ast.unparse(keys['kind']).strip("'\"") if 'kind' in keys else '?'
                out.append((kind, 'device_id' in keys, in_hosts))
            visit(child, inside)

    visit(fn, False)
    return out


class TestEveryItemNamesItsHostOrIsListed(unittest.TestCase):
    SRC = (_CGI / 'api.py').read_text(encoding='utf-8')

    def test_the_census_reads_a_real_population(self):
        sites = emit_sites(self.SRC)
        self.assertGreater(len(sites), 40, 'the census of the emit sites of the digest collapsed to %d' % len(sites))
        self.assertGreater(sum(1 for _k, _d, h in sites if h), 25, 'few of them are inside a loop over hosts: the walk is not seeing the loops')
        self.assertTrue(any(k == 'monitor_down' and not d and not h for k, d, h in sites), 'control: the monitor item is seen, outside a loop and with no host id')

    def test_an_item_made_outside_a_loop_over_hosts_names_its_host_or_is_listed(self):
        offenders = sorted({k for k, has_id, in_hosts in emit_sites(self.SRC) if not in_hosts and not has_id and k not in INSTALLATION_ITEMS})
        self.assertEqual(offenders, [], 'an item of the digest is made outside a loop over hosts and names no host: give it a `device_id` (or make it inside `for ... in items.hosts(...)`), '
                                        'or list its kind in INSTALLATION_ITEMS with the reason')

    def test_a_listed_kind_that_names_a_host_or_is_gone_leaves_the_list(self):
        sites = emit_sites(self.SRC)
        for kind in INSTALLATION_ITEMS:
            made = [(has_id, in_hosts) for k, has_id, in_hosts in sites if k == kind]
            self.assertTrue(made, kind + ' is listed and no longer made: remove it')
            self.assertTrue(any(not has_id and not in_hosts for has_id, in_hosts in made), kind + ' now names its host everywhere it is made: remove it from the list')

    def test_the_census_sees_a_site_that_a_new_kind_adds(self):
        src = ("def _compute_attention():\n    items = []\n    for dev_id, dev in items.hosts(m):\n        items.append({'kind': 'a', 'device': 'x'})\n"
               "    items.append({'kind': 'b', 'device': 'y'})\n    items.append({'kind': 'c', 'device': 'z', 'device_id': 'q'})\n")
        self.assertEqual(emit_sites(src), [('a', False, True), ('b', False, False), ('c', True, False)])


if __name__ == '__main__':
    unittest.main()
