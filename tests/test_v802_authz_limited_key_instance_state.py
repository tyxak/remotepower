#!/usr/bin/env python3
"""8.0.2: a key limited to part of the fleet changes only what stays inside that part, and nothing that belongs to the whole installation.

The settings of the installation were closed to such a key first (`_require_platform_operator`). The final run of the authorization matrix, with an administrator key limited to one group,
showed the same key still served on 129 routes that write, and the ones below were not its to change:

* the accounts, keys and roles of other people. Making and editing each of them asks that it stays inside the key's scope, and the delete of an account, a key and a role asked nothing, so
  the key removed an administrator's account, the key that a monitor uses and a role that reaches every host. Ending sessions did not ask either: all of them went, the operator's included;
* the platform routes (`_PLATFORM_ROUTES`): the table says what only the platform operator may touch and it refused a tenant's user, not a key limited to part of the fleet. The server's
  certificate, the audit key, the backup, the logs, the monitored targets and the shared libraries were all written by that key;
* the tenants, the pin of a patch snapshot (it holds back auto-patch on every host with the tag), the delete of a site (it takes the site off every host that carries it) and the saved scripts
  (code that a rule or a rollout runs as root on hosts the key does not reach).

What this holds, with real keys and sessions through the real route table (`tests/real_stack.py`): each is refused with 403 `beyond_key_scope` and nothing changed; what stays inside the key's
scope is still done; a key with no limit and a person are not asked more than before; and the platform table is read from the code, so a row added to it is closed to such a key until it is listed.
"""
import ast
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_CGI = real_stack.CGI

_DRIVER = r'''
GROUPS = lambda *v: {'type': 'groups', 'values': list(v)}
TAGS = lambda *v: {'type': 'tags', 'values': list(v)}
SITES = lambda *v: {'type': 'sites', 'values': list(v)}
add_key('SKEY', 'svc', scope=GROUPS('prod'))          # an administrator key limited to the group prod
add_key('TKEY', 'team', scope=TAGS('web'))            # an administrator key limited to the tag web
add_key('WIDE', 'boss')                                # an administrator key with no limit
code = lambda r: (r[1] or {}).get('code') if isinstance(r[1], dict) else None
refused = lambda r: [r[0], code(r)]
res = {}

# ── accounts ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
add_user('boss2', 'admin')            # an administrator: reaches every host
add_user('boss3', 'admin')
add_user('carol', 'viewer')           # a built-in role: reaches every host
add_user('inside1', 'ro-prod')        # a role limited to the group prod: inside the key's scope
add_user('inside2', 'ro-prod')
a = {}
a['delete_admin'] = refused(call('DELETE', '/api/users/boss2', 'SKEY'))
a['admin_still_there'] = 'boss2' in get('USERS_FILE')
a['delete_viewer'] = refused(call('DELETE', '/api/users/carol', 'SKEY'))
a['viewer_still_there'] = 'carol' in get('USERS_FILE')
a['demote_admin'] = refused(call('PATCH', '/api/users/boss3', 'SKEY', {'role': 'ro-prod'}))
a['boss3_role'] = get('USERS_FILE')['boss3']['role']
a['delete_inside'] = call('DELETE', '/api/users/inside1', 'SKEY')[0]
a['inside_gone'] = 'inside1' not in get('USERS_FILE')
a['patch_inside'] = call('PATCH', '/api/users/inside2', 'SKEY', {'role': 'ro-prod'})[0]
add_user('dave', 'viewer')            # a viewer is moved into a team's role by such a key, as before: the role it is given stays inside the scope
a['move_viewer_inside'] = [call('PATCH', '/api/users/dave', 'SKEY', {'role': 'ro-prod'})[0], get('USERS_FILE')['dave']['role']]
a['unscoped_key_deletes_admin'] = call('DELETE', '/api/users/boss2', 'WIDE')[0]
a['session_deletes_viewer'] = call('DELETE', '/api/users/carol', SESS['admin'])[0]
res['accounts'] = a

# ── keys ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
k = {}
other = add_key('K-OTHER', 'robot')                                   # no scope: a script's or a monitor's key
inside = add_key('K-INSIDE', 'robot2', scope=GROUPS('prod'))          # what the key itself would make
k['delete_unscoped'] = refused(call('DELETE', '/api/apikeys/' + other, 'SKEY'))
k['unscoped_still_there'] = other in get('APIKEYS_FILE')
k['delete_inside'] = call('DELETE', '/api/apikeys/' + inside, 'SKEY')[0]
k['inside_gone'] = inside not in get('APIKEYS_FILE')
k['wide_deletes_unscoped'] = call('DELETE', '/api/apikeys/' + other, 'WIDE')[0]
res['keys'] = k

# ── roles ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
r = {}
roles = get('ROLES_FILE')
roles['roles'] = list(roles['roles']) + [{'name': 'spare-all', 'permissions': [], 'scope': {'type': 'all'}},
                                         {'name': 'spare-prod', 'permissions': [], 'scope': GROUPS('prod')}]
put('ROLES_FILE', roles)
have = lambda n: any(x.get('name') == n for x in get('ROLES_FILE')['roles'])
r['delete_all'] = refused(call('DELETE', '/api/roles/spare-all', 'SKEY'))
r['all_still_there'] = have('spare-all')
r['delete_inside'] = call('DELETE', '/api/roles/spare-prod', 'SKEY')[0]
r['inside_gone'] = not have('spare-prod')
r['wide_deletes_all'] = call('DELETE', '/api/roles/spare-all', 'WIDE')[0]
res['roles'] = r

# ── sessions ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
s = {}
before = len(get('TOKENS_FILE'))
s['revoke_all'] = refused(call('POST', '/api/sessions/revoke', 'SKEY', {}))
s['revoke_admin'] = refused(call('POST', '/api/sessions/revoke', 'SKEY', {'username': 'admin'}))
s['unchanged'] = len(get('TOKENS_FILE')) == before
s['revoke_inside'] = call('POST', '/api/sessions/revoke', 'SKEY', {'username': 'rita'})[0]
s['wide_revokes_all'] = call('POST', '/api/sessions/revoke', 'WIDE', {})[0]
res['sessions'] = s
for _n in ('admin', 'vera', 'olga', 'rita', 'alice', 'vic', 'bob'):
    session(_n)

# ── tenants ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
t = {}
t['create'] = refused(call('POST', '/api/tenants', 'SKEY', {'name': 'zeta'}))
t['update'] = refused(call('PUT', '/api/tenants/acme', 'SKEY', {'name': 'Acme 2'}))
t['delete'] = refused(call('DELETE', '/api/tenants/globex', 'SKEY'))
t['branding'] = refused(call('PUT', '/api/tenants/acme/branding', 'SKEY', {'name': 'x'}))
t['names'] = sorted((v or {}).get('name') for v in get('TENANTS_FILE').values())
t['wide_creates'] = call('POST', '/api/tenants', 'WIDE', {'name': 'zeta'})[0]
t['person_creates'] = call('POST', '/api/tenants', SESS['admin'], {'name': 'eta'})[0]
res['tenants'] = t

# ── the platform routes, read from the table ──────────────────────────────────────────────────────────────────────────────────────────
# every optional module on, so that a module that is off (billing is) does not answer 404 before the gate under test is reached
_cfg = get('CONFIG_FILE')
for _name, _row in api._MODULES.items():
    _cfg[_row[0]] = True
put('CONFIG_FILE', _cfg)
p = {'rows': [], 'open': list(getattr(api, '_PLATFORM_ROUTES_OPEN_TO_LIMITED_ADMINS', ('/api/roles', '/api/snmp/trap-rules')))}
for prefix, methods, _suffixes in api._PLATFORM_ROUTES:
    for m in (methods or api._WRITE_METHODS):
        if m not in api._WRITE_METHODS:
            continue
        path = prefix + '/x'
        limited = call(m, path, 'SKEY', {})
        wide = call(m, path, 'WIDE', {})
        person = call(m, path, SESS['admin'], {})
        p['rows'].append([prefix, m, refused(limited), code(wide), code(person)])
        for _n in ('admin',):
            session(_n)
res['platform'] = p

# ── patch snapshots ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────
n = {}
mk = lambda name: call('POST', '/api/patch-snapshots', SESS['admin'], {'name': name})[1]['id']
tag_of = lambda sid: (get('PATCH_SNAPSHOTS_FILE').get(sid) or {}).get('promoted_tag', 'missing')
s1, s2, s3 = mk('one'), mk('two'), mk('three')
n['group_key_promotes'] = refused(call('POST', '/api/patch-snapshots/%s/promote' % s1, 'SKEY', {'tag': 'web'}))
n['not_promoted'] = tag_of(s1)
n['tag_key_promotes_its_tag'] = [call('POST', '/api/patch-snapshots/%s/promote' % s1, 'TKEY', {'tag': 'web'})[0], tag_of(s1)]
n['tag_key_promotes_another'] = refused(call('POST', '/api/patch-snapshots/%s/promote' % s2, 'TKEY', {'tag': 'db'}))
n['two_unpromoted'] = tag_of(s2)
call('POST', '/api/patch-snapshots/%s/promote' % s2, SESS['admin'], {'tag': 'db'})
n['tag_key_moves_a_pin_of_another_tag'] = refused(call('POST', '/api/patch-snapshots/%s/promote' % s2, 'TKEY', {'tag': 'web'}))
n['tag_key_removes_a_pin_of_another_tag'] = refused(call('POST', '/api/patch-snapshots/%s/promote' % s2, 'TKEY', {}))
n['tag_key_deletes_a_pin_of_another_tag'] = refused(call('DELETE', '/api/patch-snapshots/%s' % s2, 'TKEY'))
n['two_still_there'] = tag_of(s2)
n['tag_key_deletes_its_own_pin'] = [call('DELETE', '/api/patch-snapshots/%s' % s1, 'TKEY')[0], tag_of(s1)]
n['group_key_deletes_an_unpromoted'] = [call('DELETE', '/api/patch-snapshots/%s' % s3, 'SKEY')[0], tag_of(s3)]
n['wide_moves_the_pin'] = [call('POST', '/api/patch-snapshots/%s/promote' % s2, 'WIDE', {'tag': 'web'})[0], tag_of(s2)]
res['snapshots'] = n

# ── sites ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
x = {}
berlin = call('POST', '/api/sites', SESS['admin'], {'name': 'berlin', 'note': '', 'lat': '', 'lng': ''})[1]['id']
oslo = call('POST', '/api/sites', SESS['admin'], {'name': 'oslo', 'note': '', 'lat': '', 'lng': ''})[1]['id']
add_key('OKEY', 'oslo-lead', scope=SITES(oslo))
dev = get('DEVICES_FILE')
dev['web1']['site'] = berlin
dev['db1']['site'] = oslo
put('DEVICES_FILE', dev)
x['group_key_deletes_a_site'] = refused(call('DELETE', '/api/sites/' + berlin, 'SKEY'))
x['site_still_there'] = berlin in get('SITES_FILE')
x['host_keeps_it'] = get('DEVICES_FILE')['web1'].get('site')
x['site_key_deletes_another'] = refused(call('DELETE', '/api/sites/' + berlin, 'OKEY'))
x['site_key_deletes_its_own'] = [call('DELETE', '/api/sites/' + oslo, 'OKEY')[0], oslo in get('SITES_FILE')]
x['wide_deletes'] = call('DELETE', '/api/sites/' + berlin, 'WIDE')[0]
res['sites'] = x

# ── saved scripts ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
y = {}
body = {'name': 'rotate', 'description': 'd', 'body': 'echo hello\n'}
persons = call('POST', '/api/scripts', SESS['admin'], body)[1]['script']['id']
mine = call('POST', '/api/scripts', 'SKEY', dict(body, name='mine'))[1]['script']['id']
wide = call('POST', '/api/scripts', 'WIDE', dict(body, name='wide'))[1]['script']['id']
find = lambda sid: next((s_ for s_ in get('SCRIPTS_FILE').get('scripts', []) if s_.get('id') == sid), None)
y['stamps'] = [find(persons).get('scope_gate'), find(mine).get('scope_gate'), find(wide).get('scope_gate')]
y['edit_a_persons'] = refused(call('PUT', '/api/scripts/' + persons, 'SKEY', {'body': 'echo changed\n'}))
y['persons_body'] = find(persons)['body']
y['delete_a_persons'] = refused(call('DELETE', '/api/scripts/' + persons, 'SKEY'))
y['persons_still_there'] = find(persons) is not None
y['delete_an_unscoped_keys'] = refused(call('DELETE', '/api/scripts/' + wide, 'SKEY'))
y['edit_its_own'] = [call('PUT', '/api/scripts/' + mine, 'SKEY', {'body': 'echo mine\n'})[0], find(mine)['body']]
y['delete_its_own'] = [call('DELETE', '/api/scripts/' + mine, 'SKEY')[0], find(mine) is None]
y['wide_edits_a_persons'] = call('PUT', '/api/scripts/' + persons, 'WIDE', {'body': 'echo wide\n'})[0]
y['person_deletes_an_unscoped_keys'] = [call('DELETE', '/api/scripts/' + wide, SESS['admin'])[0], find(wide) is None]
res['scripts'] = y

out['res'] = res
'''


class TestALimitedKeyChangesOnlyWhatStaysInsideItsScope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = real_stack.run(_DRIVER)
        cls.res = cls.out['res']

    BEYOND = [403, 'beyond_key_scope']

    # ── accounts, keys, roles, sessions, tenants ──
    def test_a_key_limited_to_a_group_does_not_delete_or_demote_an_administrator(self):
        a = self.res['accounts']
        self.assertEqual(a['delete_admin'], self.BEYOND, 'a key limited to one group deleted an administrator')
        self.assertTrue(a['admin_still_there'])
        self.assertEqual(a['delete_viewer'], self.BEYOND)
        self.assertTrue(a['viewer_still_there'])
        self.assertEqual(a['demote_admin'], self.BEYOND, 'a key limited to one group changed the role of an administrator')
        self.assertEqual(a['boss3_role'], 'admin')

    def test_it_still_removes_and_changes_an_account_that_stays_inside_its_scope(self):
        a = self.res['accounts']
        self.assertEqual(a['delete_inside'], 200)
        self.assertTrue(a['inside_gone'])
        self.assertEqual(a['patch_inside'], 200)
        self.assertEqual(a['move_viewer_inside'], [200, 'ro-prod'], 'a viewer is moved into a role that stays inside the scope, as before')

    def test_a_key_with_no_limit_and_a_person_delete_accounts_as_before(self):
        a = self.res['accounts']
        self.assertEqual(a['unscoped_key_deletes_admin'], 200)
        self.assertEqual(a['session_deletes_viewer'], 200)

    def test_a_key_limited_to_a_group_does_not_delete_another_key_and_does_delete_its_own_kind(self):
        k = self.res['keys']
        self.assertEqual(k['delete_unscoped'], self.BEYOND, 'a key limited to one group deleted the key of a script')
        self.assertTrue(k['unscoped_still_there'])
        self.assertEqual(k['delete_inside'], 200)
        self.assertTrue(k['inside_gone'])
        self.assertEqual(k['wide_deletes_unscoped'], 200)

    def test_a_key_limited_to_a_group_does_not_delete_a_role_that_reaches_every_host(self):
        r = self.res['roles']
        self.assertEqual(r['delete_all'], self.BEYOND)
        self.assertTrue(r['all_still_there'])
        self.assertEqual(r['delete_inside'], 200)
        self.assertTrue(r['inside_gone'])
        self.assertEqual(r['wide_deletes_all'], 200)

    def test_a_key_limited_to_a_group_does_not_end_every_session_or_an_administrators(self):
        s = self.res['sessions']
        self.assertEqual(s['revoke_all'], self.BEYOND, 'a key limited to one group ended every session of the installation')
        self.assertEqual(s['revoke_admin'], self.BEYOND)
        self.assertTrue(s['unchanged'], 'a refused request ended sessions')
        self.assertEqual(s['revoke_inside'], 200)
        self.assertEqual(s['wide_revokes_all'], 200)

    def test_a_key_limited_to_a_group_does_not_manage_tenants(self):
        t = self.res['tenants']
        for what in ('create', 'update', 'delete', 'branding'):
            self.assertEqual(t[what], self.BEYOND, what)
        self.assertEqual(t['names'], ['Acme', 'Globex'], 'a refused request changed a tenant')
        self.assertEqual(t['wide_creates'], 200)
        self.assertEqual(t['person_creates'], 200)

    # ── the platform routes ──
    def test_every_write_of_the_platform_table_is_closed_to_a_limited_key_but_the_listed_two(self):
        p = self.res['platform']
        rows = p['rows']
        self.assertGreater(len(rows), 80, 'the table was not read: the population is empty')
        listed = set(p['open'])
        closed = [r for r in rows if r[0] not in listed]
        opened = [r for r in rows if r[0] in listed]
        print('\nplatform routes: %d writes in the table, %d closed to a key limited to part of the fleet, %d left to the handler (%s)' % (
            len(rows), len(closed), len(opened), ', '.join(sorted(listed))), file=sys.stderr)
        bad = [(r[0], r[1], r[2]) for r in closed if r[2] != self.BEYOND]
        self.assertEqual(bad, [], 'writes of the platform table that a key limited to part of the fleet is not refused')
        self.assertEqual({r[0] for r in opened}, listed, 'a listed prefix has no write row in the table: take it off the list')

    def test_a_key_with_no_limit_and_a_person_are_not_refused_by_the_scope_gate_on_any_of_them(self):
        for prefix, method, _limited, wide, person in self.res['platform']['rows']:
            self.assertNotEqual(wide, 'beyond_key_scope', (prefix, method, 'a key with no limit'))
            self.assertNotEqual(person, 'beyond_key_scope', (prefix, method, 'a person'))

    def test_the_two_listed_prefixes_exist_in_the_table_and_the_list_can_only_shrink(self):
        tree = ast.parse((_CGI / 'api.py').read_text(encoding='utf-8'))
        table = None
        listed = None
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                if node.targets[0].id == '_PLATFORM_ROUTES':
                    table = {e.elts[0].value for e in node.value.elts}
                elif node.targets[0].id == '_PLATFORM_ROUTES_OPEN_TO_LIMITED_ADMINS':
                    listed = [e.value for e in node.value.elts]
        self.assertIsNotNone(table)
        self.assertEqual(sorted(listed), ['/api/roles', '/api/snmp/trap-rules'])
        for prefix in listed:
            self.assertIn(prefix, table, '%s is listed as open to a limited key and is not a row of the table any more: take it off the list' % prefix)

    # ── snapshots, sites, scripts ──
    def test_a_key_pins_and_unpins_only_a_tag_that_its_scope_names(self):
        n = self.res['snapshots']
        self.assertEqual(n['group_key_promotes'], self.BEYOND, 'a key limited to a group paused auto-patch on every host with a tag')
        self.assertIsNone(n['not_promoted'])
        # 8.0.2 (the readers' round): every route of the patch snapshots is closed to a caller with a scope, a pin of its own tag included (a snapshot is the package list of hosts, with no stamp)
        self.assertEqual(n['tag_key_promotes_its_tag'], [403, None])
        self.assertEqual(n['tag_key_promotes_another'], self.BEYOND)
        self.assertIsNone(n['two_unpromoted'])
        for what in ('tag_key_moves_a_pin_of_another_tag', 'tag_key_removes_a_pin_of_another_tag', 'tag_key_deletes_a_pin_of_another_tag'):
            self.assertEqual(n[what], self.BEYOND, what)
        self.assertEqual(n['two_still_there'], 'db', 'a refused request changed the pin')

    def test_deleting_a_snapshot_is_the_operators(self):
        n = self.res['snapshots']
        # 8.0.2 (the readers' round): it asked only when the snapshot was pinned, and the key deleted the operator's baselines; a caller with a scope has no snapshot route now
        self.assertEqual(n['tag_key_deletes_its_own_pin'], [403, None])
        self.assertEqual(n['group_key_deletes_an_unpromoted'], [403, None])
        self.assertEqual(n['wide_moves_the_pin'], [200, 'web'])

    def test_a_key_deletes_a_site_only_when_its_scope_names_it(self):
        x = self.res['sites']
        self.assertEqual(x['group_key_deletes_a_site'], self.BEYOND, 'a key limited to a group took a site off hosts it does not reach')
        self.assertTrue(x['site_still_there'])
        self.assertTrue(x['host_keeps_it'], 'the host lost its site although the delete was refused')
        self.assertEqual(x['site_key_deletes_another'], self.BEYOND)
        self.assertEqual(x['site_key_deletes_its_own'], [200, False])
        self.assertEqual(x['wide_deletes'], 200)

    def test_a_key_limited_to_a_group_does_not_rewrite_or_delete_a_script_it_did_not_make(self):
        y = self.res['scripts']
        persons, mine, wide = y['stamps']
        self.assertIsNone(persons, "a person's script reaches every host")
        self.assertEqual(mine, {'type': 'groups', 'values': ['prod']}, "the key's own carries its scope")
        self.assertIsNone(wide)
        self.assertEqual(y['edit_a_persons'], self.BEYOND, 'a key limited to one group rewrote a script that a rule runs as root on other hosts')
        self.assertEqual(y['persons_body'], 'echo hello\n')
        self.assertEqual(y['delete_a_persons'], self.BEYOND)
        self.assertTrue(y['persons_still_there'])
        self.assertEqual(y['delete_an_unscoped_keys'], self.BEYOND)

    def test_it_changes_and_deletes_the_script_it_made_and_the_unlimited_are_not_asked(self):
        y = self.res['scripts']
        self.assertEqual(y['edit_its_own'], [200, 'echo mine\n'])
        self.assertEqual(y['delete_its_own'], [200, True])
        self.assertEqual(y['wide_edits_a_persons'], 200)
        self.assertEqual(y['person_deletes_an_unscoped_keys'], [200, True])


# ── the class, from the syntax tree ──────────────────────────────────────────────────────────────────────────────────────────────────

ASKS_SCOPE = {'_refuse_beyond_scope', '_refuse_beyond_caller_scope', '_refuse_object_beyond_scope', '_refuse_pin_beyond_scope', '_refuse_instance_wide_for_limited_caller',
              '_require_platform_operator', 'require_instance_admin_auth', '_bound_key_scope'}

# handler -> the helpers it must name. The delete or the change of what other people made, what reaches every host or what belongs to the installation, one handler at a time:
# the sibling that makes or edits each of them asked the question already, and the final matrix run found these asking nothing.
MUST_ASK = {
    'handle_user_delete': {'_refuse_beyond_scope'},
    'handle_user_update': {'_refuse_beyond_scope'},
    'handle_apikeys_delete': {'_refuse_beyond_scope'},
    'handle_role_delete': {'_refuse_beyond_scope'},
    'handle_revoke_sessions': {'_refuse_instance_wide_for_limited_caller', '_refuse_beyond_caller_scope'},
    'handle_tenant_create': {'_refuse_instance_wide_for_limited_caller'},
    'handle_tenant_update': {'_refuse_instance_wide_for_limited_caller'},
    'handle_tenant_delete': {'_refuse_instance_wide_for_limited_caller'},
    'handle_tenant_assign_user': {'_refuse_instance_wide_for_limited_caller'},
    'handle_tenant_branding': {'_refuse_instance_wide_for_limited_caller'},
    'handle_patch_snapshot_promote': {'_refuse_pin_beyond_scope'},
    'handle_patch_snapshot_delete': {'_refuse_pin_beyond_scope'},
    'handle_site_delete': {'_refuse_beyond_scope'},
    'handle_scripts_update': {'_refuse_object_beyond_scope'},
    'handle_scripts_delete': {'_refuse_object_beyond_scope'},
}


class TestTheHandlersThatHoldItAskTheQuestion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tree = ast.parse((_CGI / 'api.py').read_text(encoding='utf-8'))
        cls.fns = {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef)}

    @staticmethod
    def names(fn):
        return {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)}

    def test_each_handler_names_the_helper(self):
        missing = {}
        for h, need in MUST_ASK.items():
            self.assertIn(h, self.fns, '%s is not a function of api.py any more: take it off the list' % h)
            gone = need - self.names(self.fns[h])
            if gone:
                missing[h] = sorted(gone)
        print('\nhandlers that ask whether the caller is limited to part of the fleet: %d of %d listed' % (len(MUST_ASK) - len(missing), len(MUST_ASK)), file=sys.stderr)
        self.assertEqual(missing, {}, 'these handlers no longer ask the scope question')

    def test_a_saved_script_carries_the_scope_of_the_key_that_made_it(self):
        src = ast.get_source_segment((_CGI / 'api.py').read_text(encoding='utf-8'), self.fns['handle_scripts_add'])
        self.assertIn("'scope_gate':  _caller_scope_stamp()", src)

    def test_the_survey_finds_a_planted_handler_that_does_not_ask(self):
        """Control: the check above reads names from the syntax tree, so a handler without the helper must come out as missing."""
        fn = ast.parse('def handle_x():\n    actor = require_admin_auth()\n    with _LockedUpdate(F) as d:\n        del d["k"]\n').body[0]
        self.assertFalse({'_refuse_beyond_scope'} <= self.names(fn))


if __name__ == '__main__':
    unittest.main()
