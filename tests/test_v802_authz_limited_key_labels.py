#!/usr/bin/env python3
"""8.0.2: a key limited to part of the fleet writes only labels that its own scope names.

A scope is a label. A key limited to the group prod reaches the hosts that carry that group, a key limited to the tag web those that carry that tag, a key limited to a site the hosts of
that site. Every route that writes the group, the tags or the site of a host took any value, so such a key gave a host it reaches (or one it made) a group or a tag that belongs to
another scope: a machine that the key controls then sat inside the group that a rollout, a script run, a host-configuration push or another key's scope selects, and received what is sent
to that group. The writes were: the edit of a host's group, tags and site, the save of a host's form, the three bulk edits, the rename and the merge of a group, the agentless host that
a key makes (which also carried no tenant when a tenant's administrator made it: the administrator could not see it and the operator found it in its own list), the enrolment token's
default group and tags, and the tag that an automation rule puts on the host of an event.

What this holds, with real keys and sessions through the real route table (`tests/real_stack.py`): a key limited to a group, a tag or a site is refused (403 `beyond_key_scope`) when it
writes a label that its scope does not name, and nothing changes; it writes the labels its scope names; what a host carries already is not asked (the page sends every field on a save), and
taking a label off is not asked; a key with no limit and a person are not asked at all; a host that a tenant's administrator makes belongs to that tenant. The class is read from the syntax
tree: every function that writes the host store and sets one of the three labels asks the question or is listed with its reason.
"""
import ast
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import credential_scan  # noqa: E402
import real_stack  # noqa: E402

_DRIVER = r'''
GROUPS = lambda *v: {'type': 'groups', 'values': list(v)}
TAGS = lambda *v: {'type': 'tags', 'values': list(v)}
SITES = lambda *v: {'type': 'sites', 'values': list(v)}
code = lambda r: (r[1] or {}).get('code') if isinstance(r[1], dict) else None
refused = lambda r: [r[0], code(r)]
BEYOND = [403, 'beyond_key_scope']
res = {}

oslo = call('POST', '/api/sites', SESS['admin'], {'name': 'oslo', 'note': '', 'lat': '', 'lng': ''})[1]['id']
berlin = call('POST', '/api/sites', SESS['admin'], {'name': 'berlin', 'note': '', 'lat': '', 'lng': ''})[1]['id']
add_key('SKEY', 'svc', scope=GROUPS('prod'))
add_key('S2KEY', 'svc2', scope=GROUPS('prod', 'prod2'))
add_key('TKEY', 'team', scope=TAGS('web'))
add_key('T2KEY', 'team2', scope=TAGS('web', 'web2'))
add_key('OKEY', 'oslo-lead', scope=SITES(oslo))
add_key('WIDE', 'boss')
dev = get('DEVICES_FILE')
mk = lambda name, group, tags, site='': {'name': name, 'hostname': name, 'group': group, 'tags': list(tags), 'site': site, 'os': 'Debian 12', 'last_seen': now, 'monitored': True}
dev['web1'] = mk('web-one', 'prod', ['web'])
dev['web2'] = mk('web-two', 'prod', ['web'])
dev['web3'] = mk('web-three', 'prod', [])
dev['web4'] = mk('web-four', 'prod', ['web'])
dev['web5'] = mk('web-five', 'prod', [])
dev['oslo1'] = mk('oslo-one', 'dev', [], oslo)
put('DEVICES_FILE', dev)
of = lambda hid, field: get('DEVICES_FILE')[hid].get(field)

# ── the edit of one host: group, tags, site ─────────────────────────────────────────────────────────────────────────────────────────
g = {}
g['group_beyond'] = refused(call('PATCH', '/api/devices/web1/group', 'SKEY', {'group': 'payments'}))
g['group_still'] = of('web1', 'group')
g['group_unchanged'] = call('PATCH', '/api/devices/web1/group', 'SKEY', {'group': 'prod'})[0]
g['group_named'] = [call('PATCH', '/api/devices/web1/group', 'S2KEY', {'group': 'prod2'})[0], of('web1', 'group')]
g['tag_key_names_a_group'] = refused(call('PATCH', '/api/devices/web2/group', 'TKEY', {'group': 'dev'}))
g['tag_key_keeps_the_group'] = call('PATCH', '/api/devices/web2/group', 'TKEY', {'group': 'prod'})[0]
g['wide'] = [call('PATCH', '/api/devices/web2/group', 'WIDE', {'group': 'payments'})[0], of('web2', 'group')]
call('PATCH', '/api/devices/web2/group', SESS['admin'], {'group': 'prod'})
g['clearing_is_not_asked'] = [call('PATCH', '/api/devices/web3/group', 'SKEY', {'group': ''})[0], of('web3', 'group')]
res['group'] = g

t = {}
t['tag_beyond'] = refused(call('PATCH', '/api/devices/web4/tags', 'SKEY', {'tags': ['web', 'x']}))
t['tags_still'] = of('web4', 'tags')
t['tag_key_adds_another'] = refused(call('PATCH', '/api/devices/web4/tags', 'TKEY', {'tags': ['web', 'db']}))
t['tag_key_adds_one_that_only_the_wider_key_names'] = refused(call('PATCH', '/api/devices/web4/tags', 'TKEY', {'tags': ['web', 'web2']}))
t['tag_key_adds_its_own'] = [call('PATCH', '/api/devices/web4/tags', 'T2KEY', {'tags': ['web', 'web2']})[0], of('web4', 'tags')]
t['tag_key_resends_what_the_host_has'] = call('PATCH', '/api/devices/web4/tags', 'TKEY', {'tags': ['web', 'web2']})[0]
call('PATCH', '/api/devices/web4/tags', SESS['admin'], {'tags': ['web']})
t['tag_key_keeps_what_it_has'] = call('PATCH', '/api/devices/web4/tags', 'TKEY', {'tags': ['web']})[0]
t['group_key_takes_one_off'] = [call('PATCH', '/api/devices/web4/tags', 'SKEY', {'tags': []})[0], of('web4', 'tags')]
t['wide'] = [call('PATCH', '/api/devices/web4/tags', 'WIDE', {'tags': ['anything']})[0], of('web4', 'tags')]
res['tags'] = t

s = {}
s['site_beyond'] = refused(call('PATCH', '/api/devices/web2/site', 'SKEY', {'site': oslo}))
s['site_still'] = of('web2', 'site')
s['site_key_names_another'] = refused(call('PATCH', '/api/devices/oslo1/site', 'OKEY', {'site': berlin}))
s['site_key_keeps_its_own'] = call('PATCH', '/api/devices/oslo1/site', 'OKEY', {'site': oslo})[0]
s['wide'] = [call('PATCH', '/api/devices/web2/site', 'WIDE', {'site': berlin})[0], of('web2', 'site')]
res['site'] = s

# ── the save of a host's form ─────────────────────────────────────────────────────────────────────────────────────────────────────
dev = get('DEVICES_FILE'); dev['web2']['group'] = 'prod'; dev['web2']['tags'] = ['web']; put('DEVICES_FILE', dev)
f = {}
f['unchanged_and_a_rename'] = call('POST', '/api/devices/web2', 'SKEY', {'group': 'prod', 'tags': ['web'], 'name': 'web-two-renamed'})[0]
f['name_kept'] = of('web2', 'name')
f['group_beyond'] = refused(call('POST', '/api/devices/web2', 'SKEY', {'group': 'payments'}))
f['tag_beyond'] = refused(call('POST', '/api/devices/web2', 'SKEY', {'tags': ['web', 'z']}))
f['wide'] = call('POST', '/api/devices/web2', 'WIDE', {'group': 'prod', 'tags': ['web', 'z']})[0]
f['tenant_beyond'] = refused(call('POST', '/api/devices/web5', 'SKEY', {'tenant': 'acme'}))
f['tenant_still'] = of('web5', 'tenant')
f['wide_moves_it'] = [call('POST', '/api/devices/web5', 'WIDE', {'tenant': 'acme'})[0], of('web5', 'tenant')]
res['form'] = f

# ── the bulk edits ────────────────────────────────────────────────────────────────────────────────────────────────────────────────
dev = get('DEVICES_FILE'); dev['web2']['tags'] = ['web']; put('DEVICES_FILE', dev)
b = {}
b['bulk_tags_add_beyond'] = refused(call('POST', '/api/devices/bulk-tags', 'SKEY', {'device_ids': ['web2'], 'add': ['x']}))
b['bulk_tags_remove'] = call('POST', '/api/devices/bulk-tags', 'SKEY', {'device_ids': ['web2'], 'remove': ['web']})[0]
b['bulk_tags_tag_key_adds_its_own'] = call('POST', '/api/devices/bulk-tags', 'TKEY', {'device_ids': ['web1'], 'add': ['web']})[0]
b['bulk_tags_tag_key_adds_another'] = refused(call('POST', '/api/devices/bulk-tags', 'TKEY', {'device_ids': ['web1'], 'add': ['db']}))
b['attrs_group_beyond'] = refused(call('POST', '/api/devices/bulk-attrs', 'SKEY', {'device_ids': ['web2'], 'group': 'payments'}))
b['attrs_site_beyond'] = refused(call('POST', '/api/devices/bulk-attrs', 'SKEY', {'device_ids': ['web2'], 'site': oslo}))
b['attrs_tags_beyond'] = refused(call('POST', '/api/devices/bulk-attrs', 'SKEY', {'device_ids': ['web2'], 'tags': ['x']}))
b['attrs_tags_add_beyond'] = refused(call('POST', '/api/devices/bulk-attrs', 'SKEY', {'device_ids': ['web2'], 'tags_add': ['x']}))
b['attrs_notes'] = call('POST', '/api/devices/bulk-attrs', 'SKEY', {'device_ids': ['web2'], 'notes': 'bulk note'})[0]
b['attrs_tags_remove'] = call('POST', '/api/devices/bulk-attrs', 'SKEY', {'device_ids': ['web2'], 'tags_remove': ['web']})[0]
b['attrs_named_group'] = [call('POST', '/api/devices/bulk-attrs', 'S2KEY', {'device_ids': ['web2'], 'group': 'prod2'})[0], of('web2', 'group')]
b['attrs_wide'] = [call('POST', '/api/devices/bulk-attrs', 'WIDE', {'device_ids': ['web2'], 'group': 'payments', 'tags_add': ['x']})[0], of('web2', 'group')]
b['web2_after_the_refusals'] = None
res['bulk'] = b

# ── a host that a key makes, and the tenant of a host that a tenant's administrator makes ────────────────────────────────────────────────
a = {}
a['group_beyond'] = refused(call('POST', '/api/devices/agentless', 'SKEY', {'name': 'sw-bad', 'group': 'payments'}))
a['tag_beyond'] = refused(call('POST', '/api/devices/agentless', 'SKEY', {'name': 'sw-bad2', 'group': 'prod', 'tags': ['x']}))
ok = call('POST', '/api/devices/agentless', 'SKEY', {'name': 'sw-ok', 'group': 'prod'})
a['named_group'] = ok[0]
listing = lambda tok: [d.get('name') for d in ((lambda r: r if isinstance(r, list) else (r or {}).get('devices', []))(call('GET', '/api/devices', tok)[1]))]
a['named_group_visible_to_the_key'] = 'sw-ok' in listing('SKEY')
a['tag_key_names_its_tag'] = call('POST', '/api/devices/agentless', 'TKEY', {'name': 'sw-web', 'tags': ['web']})[0]
a['wide'] = call('POST', '/api/devices/agentless', 'WIDE', {'name': 'sw-wide', 'group': 'payments', 'tags': ['x']})[0]
made = call('POST', '/api/devices/agentless', SESS['alice'], {'name': 'acme-switch', 'group': 'prod'})
a['tenant_admin_creates'] = made[0]
rec = get('DEVICES_FILE').get((made[1] or {}).get('id')) or {}
a['stored_tenant'] = rec.get('tenant')
a['tenant_admin_sees_it'] = 'acme-switch' in listing(SESS['alice'])
a['another_tenant_does_not'] = 'acme-switch' not in listing(SESS['bob'])
a['operator_creates_in_its_own_tenant'] = [call('POST', '/api/devices/agentless', SESS['admin'], {'name': 'op-switch'})[0],
                                           [d for d in get('DEVICES_FILE').values() if d.get('name') == 'op-switch'][0].get('tenant')]
res['agentless'] = a

# ── the tag of a rule and the labels of an enrolment token ────────────────────────────────────────────────────────────────────────────
rule = lambda tag: {'name': 'r', 'match': {'events': ['device_offline']}, 'actions': [{'type': 'add_tag', 'tag': tag}], 'cooldown_seconds': 0}
r = {}
r['group_key_tags'] = refused(call('POST', '/api/automation/rules', 'SKEY', rule('x')))
r['tag_key_its_tag'] = call('POST', '/api/automation/rules', 'TKEY', rule('web'))
r['tag_key_another_tag'] = refused(call('POST', '/api/automation/rules', 'TKEY', rule('db')))
own = r['tag_key_its_tag'][1]['id']
r['tag_key_edits_to_another_tag'] = refused(call('PUT', '/api/automation/rules/' + own, 'TKEY', rule('db')))
r['tag_key_edits_to_its_tag'] = call('PUT', '/api/automation/rules/' + own, 'TKEY', rule('web'))[0]
r['wide'] = call('POST', '/api/automation/rules', 'WIDE', rule('x'))[0]
r['tag_key_its_tag'] = r['tag_key_its_tag'][0]
res['rules'] = r

k = {}
k['group_beyond'] = refused(call('POST', '/api/enrollment-tokens', 'SKEY', {'default_group': 'payments'}))
k['tags_beyond'] = refused(call('POST', '/api/enrollment-tokens', 'SKEY', {'default_group': 'prod', 'default_tags': ['x']}))
k['group_named'] = call('POST', '/api/enrollment-tokens', 'SKEY', {'default_group': 'prod'})[0]
k['no_labels'] = call('POST', '/api/enrollment-tokens', 'SKEY', {})[0]
k['tag_key_its_tag'] = call('POST', '/api/enrollment-tokens', 'TKEY', {'default_tags': ['web']})[0]
k['tag_key_another_tag'] = refused(call('POST', '/api/enrollment-tokens', 'TKEY', {'default_tags': ['db']}))
k['wide'] = call('POST', '/api/enrollment-tokens', 'WIDE', {'default_group': 'payments', 'default_tags': ['x']})[0]
k['person'] = call('POST', '/api/enrollment-tokens', SESS['admin'], {'default_group': 'payments'})[0]
res['tokens'] = k

# ── the rename and the merge of a group (last: they move the hosts that the rest used) ─────────────────────────────────────────────────
dev = get('DEVICES_FILE'); dev['web1']['group'] = 'prod'; dev['web2']['group'] = 'prod'; dev['web3']['group'] = 'prod'; put('DEVICES_FILE', dev)
x = {}
x['rename_beyond'] = refused(call('POST', '/api/taxonomy/groups/rename', 'SKEY', {'from': 'prod', 'to': 'payments'}))
x['merge_beyond'] = refused(call('POST', '/api/taxonomy/groups/merge', 'SKEY', {'from': ['prod'], 'to': 'payments'}))
x['groups_still'] = sorted({of(h, 'group') for h in ('web1', 'web2', 'web3')})
x['rename_named'] = [call('POST', '/api/taxonomy/groups/rename', 'S2KEY', {'from': 'prod', 'to': 'prod2'})[0], sorted({of(h, 'group') for h in ('web1', 'web2', 'web3')})]
x['wide_rename'] = call('POST', '/api/taxonomy/groups/rename', 'WIDE', {'from': 'prod2', 'to': 'payments'})[0]
x['delete_is_not_asked'] = call('POST', '/api/taxonomy/groups/delete', 'SKEY', {'group': 'prod'})[0] in (200, 404)
res['taxonomy'] = x

out['res'] = res
'''


class TestAKeyWritesOnlyLabelsItsScopeNames(unittest.TestCase):
    BEYOND = [403, 'beyond_key_scope']

    @classmethod
    def setUpClass(cls):
        cls.out = real_stack.run(_DRIVER)
        cls.res = cls.out['res']

    def test_the_group_of_a_host(self):
        g = self.res['group']
        self.assertEqual(g['group_beyond'], self.BEYOND, 'a key limited to the group prod gave a host the group payments')
        self.assertEqual(g['group_still'], 'prod')
        self.assertEqual(g['group_unchanged'], 200, 'the group a host carries already is not asked')
        self.assertEqual(g['group_named'], [200, 'prod2'])
        self.assertEqual(g['tag_key_names_a_group'], self.BEYOND)
        self.assertEqual(g['tag_key_keeps_the_group'], 200)
        self.assertEqual(g['wide'], [200, 'payments'])
        self.assertEqual(g['clearing_is_not_asked'], [200, ''])

    def test_the_tags_of_a_host(self):
        t = self.res['tags']
        self.assertEqual(t['tag_beyond'], self.BEYOND, 'a key limited to a group put a tag on a host')
        self.assertEqual(t['tags_still'], ['web'])
        self.assertEqual(t['tag_key_adds_its_own'], [200, ['web', 'web2']], 'a key limited to the tags web and web2 adds web2')
        self.assertEqual(t['tag_key_adds_another'], self.BEYOND, 'a key limited to the tag web put the tag db on a host')
        self.assertEqual(t['tag_key_adds_one_that_only_the_wider_key_names'], self.BEYOND)
        self.assertEqual(t['tag_key_resends_what_the_host_has'], 200, 'a tag the host carries already is not asked')
        self.assertEqual(t['tag_key_keeps_what_it_has'], 200)
        self.assertEqual(t['group_key_takes_one_off'], [200, []])
        self.assertEqual(t['wide'], [200, ['anything']])

    def test_the_site_of_a_host(self):
        s = self.res['site']
        self.assertEqual(s['site_beyond'], self.BEYOND)
        self.assertFalse(s['site_still'])
        self.assertEqual(s['site_key_names_another'], self.BEYOND)
        self.assertEqual(s['site_key_keeps_its_own'], 200)
        self.assertEqual(s['wide'][0], 200)

    def test_the_save_of_a_hosts_form_asks_only_for_what_changes(self):
        f = self.res['form']
        self.assertEqual(f['unchanged_and_a_rename'], 200, 'the page sends every field on a save: what the host carries is not asked')
        self.assertEqual(f['name_kept'], 'web-two-renamed')
        self.assertEqual(f['group_beyond'], self.BEYOND)
        self.assertEqual(f['tag_beyond'], self.BEYOND)
        self.assertEqual(f['wide'], 200)
        self.assertEqual(f['tenant_beyond'], self.BEYOND, 'a key limited to a group handed a host to a tenant')
        self.assertIsNone(f['tenant_still'])
        self.assertEqual(f['wide_moves_it'], [200, 'acme'], 'the operator moves a host to a tenant, as before')

    def test_the_three_bulk_edits(self):
        b = self.res['bulk']
        for name in ('bulk_tags_add_beyond', 'bulk_tags_tag_key_adds_another', 'attrs_group_beyond', 'attrs_site_beyond', 'attrs_tags_beyond', 'attrs_tags_add_beyond'):
            self.assertEqual(b[name], self.BEYOND, name)
        for name in ('bulk_tags_remove', 'bulk_tags_tag_key_adds_its_own', 'attrs_notes', 'attrs_tags_remove'):
            self.assertEqual(b[name], 200, name)
        self.assertEqual(b['attrs_named_group'], [200, 'prod2'])
        self.assertEqual(b['attrs_wide'], [200, 'payments'])

    def test_a_host_that_a_key_makes_carries_labels_its_scope_names(self):
        a = self.res['agentless']
        self.assertEqual(a['group_beyond'], self.BEYOND)
        self.assertEqual(a['tag_beyond'], self.BEYOND)
        self.assertEqual(a['named_group'], 200)
        self.assertTrue(a['named_group_visible_to_the_key'], 'the host the key made is one it can see')
        self.assertEqual(a['tag_key_names_its_tag'], 200)
        self.assertEqual(a['wide'], 200)

    def test_a_host_that_a_tenants_administrator_makes_belongs_to_the_tenant(self):
        a = self.res['agentless']
        self.assertEqual(a['tenant_admin_creates'], 200)
        self.assertEqual(a['stored_tenant'], 'acme', 'the host carried no tenant: it was the operator\'s')
        self.assertTrue(a['tenant_admin_sees_it'], 'the administrator who made the host could not see it')
        self.assertTrue(a['another_tenant_does_not'], 'another tenant\'s administrator saw the host')
        self.assertEqual(a['operator_creates_in_its_own_tenant'], [200, None], 'the operator\'s own host carries no tenant, as before')

    def test_the_tag_of_a_rule(self):
        r = self.res['rules']
        self.assertEqual(r['group_key_tags'], self.BEYOND)
        self.assertEqual(r['tag_key_its_tag'], 201)
        self.assertEqual(r['tag_key_another_tag'], self.BEYOND)
        self.assertEqual(r['tag_key_edits_to_another_tag'], self.BEYOND)
        self.assertEqual(r['tag_key_edits_to_its_tag'], 200)
        self.assertEqual(r['wide'], 201)

    def test_the_labels_of_an_enrolment_token(self):
        k = self.res['tokens']
        self.assertEqual(k['group_beyond'], self.BEYOND)
        self.assertEqual(k['tags_beyond'], self.BEYOND)
        self.assertEqual(k['tag_key_another_tag'], self.BEYOND)
        for name in ('group_named', 'tag_key_its_tag', 'wide', 'person'):
            self.assertEqual(k[name], 201, name)
        # 8.0.2 (the readers' round): taking a label off was never asked, and a token with none made a host that the key limited to a group could not see
        self.assertEqual(k['no_labels'], 400, 'a token with no group, tags or site makes a host that a key limited to part of the fleet cannot see')

    def test_the_rename_and_the_merge_of_a_group(self):
        x = self.res['taxonomy']
        self.assertEqual(x['rename_beyond'], self.BEYOND)
        self.assertEqual(x['merge_beyond'], self.BEYOND)
        self.assertEqual(x['groups_still'], ['prod'], 'a refused request moved hosts')
        self.assertEqual(x['rename_named'], [200, ['prod2']])
        self.assertEqual(x['wide_rename'], 200)
        self.assertTrue(x['delete_is_not_asked'])


# ── the class, from the syntax tree ──────────────────────────────────────────────────────────────────────────────────────────────────

LABELS = {'group', 'tags', 'site'}
ASKS = {'_refuse_labels_beyond_scope'}

# function -> why it sets a label and does not ask
LISTED = {
    '_run_automation_action': 'runs a stored rule. The tag of an add_tag action is asked when a key limited to part of the fleet makes or edits the rule (handle_automation_rule_create and _update)',
    'handle_enroll_register': 'the host that enrols takes the group, tags and site of its token or of the enrolment rules. A key limited to part of the fleet makes a token only inside its scope (handle_enroll_token_create), and the rules are settings of the installation',
    'handle_site_delete': 'takes the site off the hosts that carry it, which clears a label; it asks that the key\'s scope names the site',
}

# the handlers that write a label somewhere other than the host store: they must ask
ASK_TOO = ('handle_enroll_token_create', 'handle_automation_rule_create', 'handle_automation_rule_update')


def _names(fn):
    return {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)}


def label_writers():
    """{function name: {'asks': bool}} for every function that writes the host store and sets a group, tags or site (a subscript store, a key of a dict that it builds, or a setdefault)."""
    found = {}
    for _path, fn in credential_scan.functions():
        if not credential_scan.writes_store(fn, 'DEVICES_FILE'):
            continue
        sets = False
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign):
                sets = sets or any(isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Constant) and t.slice.value in LABELS for t in n.targets)
            elif isinstance(n, ast.Dict):
                sets = sets or any(isinstance(k, ast.Constant) and k.value in LABELS for k in n.keys)
            elif isinstance(n, ast.Call) and credential_scan._name(n.func) == 'setdefault' and n.args and isinstance(n.args[0], ast.Constant) and n.args[0].value in LABELS:
                sets = True
        if sets:
            found[fn.name] = bool(_names(fn) & ASKS)
    return found


class TestEveryWriterOfALabelAsksOrIsListed(unittest.TestCase):
    def test_the_survey_sees_the_writers(self):
        found = label_writers()
        self.assertGreaterEqual(len(found), 10, 'the scan sees nothing: %s' % sorted(found))
        for name in ('handle_device_group', 'handle_device_tags', 'handle_device_site', 'handle_devices_bulk_attrs', 'handle_agentless_create'):
            self.assertIn(name, found, 'the scan no longer sees %s, which it must (the control of this scan)' % name)

    def test_each_asks_or_is_listed_with_its_reason(self):
        found = label_writers()
        unlisted = sorted(n for n, asks in found.items() if not asks and n not in LISTED)
        print('\nfunctions that write the host store and set a group, tags or site: %d, %d ask the scope question, %d are listed with the reason' % (
            len(found), len([1 for a in found.values() if a]), len([1 for n in LISTED if n in found])), file=sys.stderr)
        self.assertEqual(unlisted, [], 'a function sets the group, the tags or the site of a host and never asks whether a key limited to part of the fleet may: call `_refuse_labels_beyond_scope`, or list it with the reason')
        for n in LISTED:
            self.assertIn(n, found, '%s no longer sets a label: take it off the list' % n)
            self.assertFalse(found[n], '%s asks now: take it off the list' % n)

    def test_the_handlers_that_write_a_label_elsewhere_ask(self):
        tree = {}
        for _path, fn in credential_scan.functions():
            tree[fn.name] = fn
        for name in ASK_TOO:
            self.assertIn(name, tree)
            self.assertTrue(_names(tree[name]) & ASKS, name)

    def test_the_survey_finds_a_planted_writer_that_does_not_ask(self):
        src = 'def handle_x():\n    with _LockedUpdate(DEVICES_FILE) as d:\n        d["h"]["group"] = "g"\n'
        fn = ast.parse(src).body[0]
        self.assertTrue(credential_scan.writes_store(fn, 'DEVICES_FILE'))
        self.assertFalse(_names(fn) & ASKS)


if __name__ == '__main__':
    unittest.main()
