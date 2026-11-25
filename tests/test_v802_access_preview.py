#!/usr/bin/env python3
"""8.0.2 (D-G): "view as" an account or a role: what it can do and see.

`GET /api/access/preview?user=<name>` and `?role=<name>` answer the question an administrator asks before they give someone a role: what will this person be able to do, and
which hosts will they see? The answer is worked out with the functions that enforce access, and these tests hold it to the enforcement itself and not to a copy of its rules:

  * every action permission it reports as granted is one `require_perm` lets the account through, and every one it reports as not granted is refused; the administrator, auditor and
    finance gates (`require_admin_auth`, `require_admin_or_auditor_auth`, `require_admin_or_finance_auth`) say the same as `admin` and `oversight`;
  * the hosts it counts and names are the hosts the account is actually given by `GET /api/devices`, for every kind of scope (groups, tags, sites, a smart group) with tenancy on and off;
  * a caller never learns more than they can see: a tenant's administrator previews inside their own tenant, an account of another tenant is answered as one that does not exist, and a key
    with a host scope previews over that scope;
  * the answer holds nothing but what it documents, a damaged record does no harm, and who may ask is an administrator;
  * the dialog code runs under node and turns no string into markup.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-preview-'))
_TESTS = Path(__file__).resolve().parent
_ROOT = _TESTS.parent
_JS = _ROOT / 'server' / 'html' / 'static' / 'js'
sys.path.insert(0, str(_TESTS))

import srcpin  # noqa: E402
from test_enrol_list_draws_text import sinks_in  # noqa: E402
from test_ip_intel import _fresh_api  # noqa: E402
from test_v800_push_mark import _run  # noqa: E402

_NODE = shutil.which('node')
KEYS = {'ok', 'role', 'admin', 'read_only', 'oversight', 'permissions', 'scope', 'tenant', 'hosts', 'user'}


def setUpModule():
    import api_guard

    api_guard.save(__name__)


def tearDownModule():
    import api_guard

    api_guard.restore(__name__)


class _Case(unittest.TestCase):
    tenancy = True

    def setUp(self):
        self.api = a = _fresh_api()
        a._run_detached = lambda fn: None
        a.save(a.TENANTS_FILE, {'default': {'name': 'Default', 'status': 'active', 'builtin': True}, 'tenantB': {'name': 'B', 'status': 'active'}})
        a.save(a.ROLES_FILE, {'roles': [
            {'name': 'ops', 'permissions': ['command', 'reboot'], 'scope': {'type': 'groups', 'values': ['web']}},
            {'name': 'tagged', 'permissions': ['scan'], 'scope': {'type': 'tags', 'values': ['prod']}},
            {'name': 'acme', 'permissions': ['patch', 'packages'], 'scope': {'type': 'sites', 'values': ['acme']}},
            {'name': 'smart', 'permissions': ['services'], 'scope': {'type': 'groups', 'values': ['smart:prodweb']}},
            {'name': 'everywhere', 'permissions': list(a._RBAC_PERMS), 'scope': {'type': 'all'}},
            {'name': 'legacy', 'permissions': ['exec'], 'scope': {'type': 'all'}},
        ]})
        a.save(a.SMART_GROUPS_FILE, {'prodweb': {'name': 'prodweb', 'rules': {'group': 'web', 'tag': 'prod'}, 'owner': 'alice'}})
        users = {
            'alice': {'role': 'admin', 'tenant_id': 'default'}, 'tina': {'role': 'admin', 'tenant_id': 'tenantB'},
            'ola': {'role': 'ops', 'tenant_id': 'default'}, 'tom': {'role': 'tagged', 'tenant_id': 'default'}, 'ann': {'role': 'acme', 'tenant_id': 'default'},
            'sam': {'role': 'smart', 'tenant_id': 'default'}, 'eve': {'role': 'everywhere', 'tenant_id': 'default'}, 'lee': {'role': 'legacy', 'tenant_id': 'default'},
            'vera': {'role': 'viewer', 'tenant_id': 'default'}, 'audra': {'role': 'auditor', 'tenant_id': 'default'}, 'fin': {'role': 'finance', 'tenant_id': 'default'},
            'mica': {'role': 'mcp', 'tenant_id': 'default'}, 'bob': {'role': 'tagged', 'tenant_id': 'tenantB'}, 'oli': {'role': 'ops', 'tenant_id': 'tenantB'},
            'nora': {'tenant_id': 'default'},
        }
        a.save(a.USERS_FILE, users)
        now = int(time.time())
        spec = {'d1': ('web01', 'web', ['prod'], 'acme', 'default'), 'd2': ('db01', 'db', ['prod'], '', 'default'), 'd3': ('web03', 'web', [], 'acme', 'tenantB'),
                'd4': ('db04', 'db', ['prod', 'x'], '', 'tenantB'), 'd5': ('lone05', '', [], '', 'default'), 'd6': ('web06', 'web', ['prod'], 'other', 'default')}
        a.save(a.DEVICES_FILE, {k: {'id': k, 'name': n, 'group': g, 'tags': t, 'site': s, 'tenant': tn if tn != 'default' else '', 'last_seen': now, 'sysinfo': {}}
                                for k, (n, g, t, s, tn) in spec.items()})
        cfg = dict(a.load(a.CONFIG_FILE) or {})
        cfg['tenancy_enforced'] = self.tenancy
        a.save(a.CONFIG_FILE, cfg)
        self.tok = {u: a._mint_session(u) for u in users}
        a._LOAD_CACHE.clear()

    def call(self, fn, who, qs='', path='/api/x', method='GET', token=None):
        got = []
        env = {'HTTP_AUTHORIZATION': 'Bearer ' + (token or self.tok[who]), 'QUERY_STRING': qs, 'PATH_INFO': path}
        self.api._LOAD_CACHE.clear()
        try:
            st, body = _run(self.api, lambda: got.append(fn()), None, method=method, env=env)
        except self.api.HTTPError as e:
            return e.status, e.body
        return (st, body) if not got else (200, got[0])

    def preview(self, who, **q):
        qs = '&'.join('%s=%s' % kv for kv in q.items())
        return self.call(self.api.main, who, qs=qs, path='/api/access/preview')

    def devices_of(self, who):
        st, rows = self.call(self.api.main, who, path='/api/devices')
        self.assertEqual(st, 200, rows)
        return rows

    def passes(self, who, gate, *args):
        """Whether a real gate lets this account through."""
        st, _ = self.call(lambda: gate(*args), who)
        return st != 403 and st != 401


class TestItAgreesWithTheGates(_Case):

    def test_every_permission_it_grants_is_one_the_gate_lets_through_and_the_rest_are_refused(self):
        checked = 0
        for who in ('ola', 'tom', 'ann', 'sam', 'eve', 'lee', 'vera', 'audra', 'fin', 'mica', 'nora', 'alice'):
            st, got = self.preview('alice', user=who)
            self.assertEqual(st, 200, (who, got))
            for p in got['permissions']:
                allowed = self.passes(who, self.api.require_perm, p['name'])
                self.assertEqual(p['granted'], allowed, (who, p['name']))
                checked += 1
        self.assertGreater(checked, 100)
        st, got = self.preview('alice', user='lee')
        self.assertEqual([p['name'] for p in got['permissions'] if p['granted']], ['command', 'script', 'packages', 'containers', 'services', 'ssh', 'mitigate'],
                         'control: an old umbrella permission is expanded, as the gate expands it')

    def test_admin_oversight_and_read_only_are_what_the_three_gates_say(self):
        for who in ('alice', 'tina', 'ola', 'vera', 'audra', 'fin', 'mica', 'eve', 'nora'):
            st, got = self.preview('alice' if who != 'tina' else 'tina', user=who) if who != 'tina' else self.preview('alice', user='tina')
            self.assertEqual(st, 200, (who, got))
            self.assertEqual(got['admin'], self.passes(who, self.api.require_admin_auth), who)
            self.assertEqual(got['admin'] or 'audit_log' in got['oversight'], self.passes(who, self.api.require_admin_or_auditor_auth), who)
            self.assertEqual(got['admin'] or 'billing' in got['oversight'], self.passes(who, self.api.require_admin_or_finance_auth), who)
            self.assertEqual(got['read_only'], not got['admin'] and not any(p['granted'] for p in got['permissions']), who)
        st, got = self.preview('alice', user='audra')
        self.assertEqual((got['oversight'], got['read_only'], got['admin']), (['audit_log', 'evidence_pack', 'security_posture'], True, False))
        st, got = self.preview('alice', user='fin')
        self.assertEqual(got['oversight'], ['billing'])
        st, got = self.preview('alice', user='ola')
        self.assertEqual((got['oversight'], got['read_only']), ([], False), 'a custom role reads no oversight page')

    def test_an_account_with_no_role_is_an_administrator_as_it_is_everywhere_else(self):
        st, got = self.preview('alice', user='nora')
        self.assertEqual((st, got['role'], got['admin']), (200, 'admin', True))
        self.assertTrue(self.passes('nora', self.api.require_admin_auth))


class TestTheHostsAreTheHostsTheAccountIsGiven(_Case):

    def check(self, who):
        st, got = self.preview('alice', user=who)
        self.assertEqual(st, 200, (who, got))
        real = self.devices_of(who)
        self.assertEqual(got['hosts']['count'], len(real), who)
        self.assertEqual(sorted(got['hosts']['names']), sorted(r['name'] for r in real), who)
        return got, real

    def test_every_scope_with_tenancy_on(self):
        # the default tenant has d1 d2 d5 d6 (four hosts); tenantB has d3 d4. The operator (an administrator of the default tenant) sees every tenant.
        expected = {'ola': 2, 'tom': 3, 'ann': 1, 'sam': 2, 'eve': 4, 'lee': 4, 'vera': 4, 'audra': 4, 'fin': 4, 'mica': 4, 'nora': 6, 'alice': 6, 'tina': 2, 'bob': 1, 'oli': 1}
        for who, n in expected.items():
            with self.subTest(account=who):
                got, real = self.check(who)
                self.assertEqual(got['hosts']['count'], n, (who, [r['name'] for r in real]))

    def test_the_operator_is_confined_to_no_tenant_and_a_tenants_administrator_to_their_own(self):
        st, got = self.preview('alice', user='alice')
        self.assertEqual((got['hosts']['count'], got['hosts']['of'], got['tenant']), (6, 6, None))
        st, got = self.preview('alice', user='tina')
        self.assertEqual((got['hosts']['count'], got['tenant'], sorted(got['hosts']['names'])), (2, 'tenantB', ['db04', 'web03']))
        self.assertEqual(sorted(r['name'] for r in self.devices_of('tina')), ['db04', 'web03'])

    def test_a_smart_group_scope_follows_the_group_live(self):
        got, real = self.check('sam')
        self.assertEqual(sorted(got['hosts']['names']), ['web01', 'web06'])
        devs = self.api.load(self.api.DEVICES_FILE)
        devs['d5']['group'] = 'web'
        devs['d5']['tags'] = ['prod']
        self.api.save(self.api.DEVICES_FILE, devs)
        got, real = self.check('sam')
        self.assertEqual(sorted(got['hosts']['names']), ['lone05', 'web01', 'web06'], 'a host that now matches the rules is reached, in the preview as in the list')

    def test_a_scope_of_a_kind_nobody_knows_reaches_no_host_in_either(self):
        roles = self.api.load(self.api.ROLES_FILE)
        roles['roles'].append({'name': 'odd', 'permissions': ['scan'], 'scope': {'type': 'planets', 'values': ['mars']}})
        self.api.save(self.api.ROLES_FILE, roles)
        users = self.api.load(self.api.USERS_FILE)
        users['olga'] = {'role': 'odd', 'tenant_id': 'default'}
        self.api.save(self.api.USERS_FILE, users)
        self.tok['olga'] = self.api._mint_session('olga')
        got, real = self.check('olga')
        self.assertEqual(got['hosts']['count'], 0)
        self.assertEqual(got['scope'], {'type': 'planets', 'values': ['mars']})

    def test_a_scope_that_was_damaged_by_hand_is_read_as_the_checks_read_it(self):
        roles = self.api.load(self.api.ROLES_FILE)
        roles['roles'].append({'name': 'bad1', 'permissions': 'scan', 'scope': 'everything'})
        roles['roles'].append({'name': 'bad2', 'permissions': ['scan', 5, None], 'scope': {'type': 'groups', 'values': 'web'}})
        roles['roles'].append({'name': 'bad3', 'permissions': ['scan'], 'scope': {'type': ['groups'], 'values': [{'a': 1}, 7, 'web']}})
        self.api.save(self.api.ROLES_FILE, roles)
        users = self.api.load(self.api.USERS_FILE)
        for n in ('bad1', 'bad2', 'bad3'):
            users['u_' + n] = {'role': n, 'tenant_id': 'default'}
        self.api.save(self.api.USERS_FILE, users)
        for n in ('bad1', 'bad2', 'bad3'):
            self.tok['u_' + n] = self.api._mint_session('u_' + n)
            with self.subTest(role=n):
                st, got = self.preview('alice', user='u_' + n)
                self.assertEqual(st, 200, got)
                self.assertEqual(set(got), KEYS)
                self.assertTrue(all(isinstance(p['granted'], bool) for p in got['permissions']))
                st, rows = self.call(self.api.main, 'u_' + n, path='/api/devices')
                self.assertEqual(st, 200, 'a role that was damaged by hand is no reason for a 500 at every request of the account that holds it')
                self.assertEqual(got['hosts']['count'], len(rows), 'what the account is given is what the preview says')
        st, got = self.preview('alice', user='u_bad1')
        self.assertEqual((got['hosts']['count'], got['scope']['type']), (0, 'invalid'), 'a scope that is not a map admits no host')

    def test_a_long_list_is_cut_and_says_how_many_are_left(self):
        devs = {'x%03d' % i: {'id': 'x%03d' % i, 'name': 'bulk%03d' % i, 'group': 'web', 'tags': [], 'site': '', 'last_seen': int(time.time()), 'sysinfo': {}} for i in range(40)}
        cur = self.api.load(self.api.DEVICES_FILE)
        cur.update(devs)
        self.api.save(self.api.DEVICES_FILE, cur)
        st, got = self.preview('alice', user='ola')
        self.assertEqual(got['hosts']['count'], 42)
        self.assertEqual(len(got['hosts']['names']), 15)
        self.assertEqual(got['hosts']['more'], 27)
        self.assertEqual(got['hosts']['names'], sorted(got['hosts']['names']))
        self.assertEqual(len(self.devices_of('ola')), 42)

    def test_without_tenancy_the_scope_alone_decides(self):
        self.api.save(self.api.CONFIG_FILE, dict(self.api.load(self.api.CONFIG_FILE), tenancy_enforced=False))
        self.api._LOAD_CACHE.clear()
        for who in ('ola', 'tom', 'ann', 'sam', 'eve', 'vera', 'bob', 'oli', 'tina', 'alice'):
            with self.subTest(account=who):
                got, real = self.check(who)
                self.assertIsNone(got['tenant'])
        st, got = self.preview('alice', user='oli')
        self.assertEqual(sorted(got['hosts']['names']), ['web01', 'web03', 'web06'], 'a role scoped to a group reaches it in every tenant when isolation is off')


class TestACallerLearnsNothingBeyondTheirOwnView(_Case):

    def test_a_tenants_administrator_previews_inside_their_tenant(self):
        st, got = self.preview('tina', role='ops')
        self.assertEqual(st, 200, got)
        self.assertEqual((got['hosts']['count'], got['hosts']['of'], got['hosts']['names']), (1, 2, ['web03']), 'only hosts of their own tenant are counted or named')
        st, got = self.preview('alice', role='ops')
        self.assertEqual((got['hosts']['count'], got['hosts']['of']), (3, 6))

    def test_an_account_of_another_tenant_is_answered_as_one_that_does_not_exist(self):
        a = self.preview('tina', user='ola')
        b = self.preview('tina', user='nobodyatall')
        self.assertEqual(a, b)
        self.assertEqual(a[0], 404)
        self.assertEqual(self.preview('tina', user='alice')[0], 404, 'the platform operator is not a tenant administrator\'s to preview')
        self.assertEqual(self.preview('tina', user='bob')[0], 200)
        self.assertEqual(self.preview('alice', user='bob')[0], 200, 'the operator previews every tenant')

    def test_a_key_with_a_host_scope_previews_over_its_scope(self):
        raw = 'k' * 40
        self.api.save(self.api.APIKEYS_FILE, {'k1': {'key_hash': self.api._apikey_hash(raw), 'user': 'ci', 'role': 'admin', 'active': True, 'name': 'ci',
                                                      'scope': {'type': 'groups', 'values': ['db']}, 'tenant_id': 'default'}})
        st, got = self.call(self.api.main, None, qs='role=everywhere', path='/api/access/preview', token=raw)
        self.assertEqual(st, 200, got)
        self.assertEqual(sorted(got['hosts']['names']), ['db01', 'db04'], 'the hosts of the group the key may reach: a key of the platform operator is confined to no tenant')
        self.assertEqual(got['hosts']['of'], 2, 'and not the four hosts of other groups')
        self.assertEqual(sorted(r['name'] for r in self.call(self.api.main, None, path='/api/devices', token=raw)[1]), ['db01', 'db04'], 'which is what the key is given by the host list')

    def test_who_may_ask(self):
        for who, want in (('vera', 403), ('audra', 403), ('fin', 403), ('ola', 403), ('mica', 403)):
            with self.subTest(who=who):
                self.assertEqual(self.preview(who, user='ola')[0], want)
        st, body = self.call(self.api.main, None, qs='user=ola', path='/api/access/preview', token='nonsense')
        self.assertEqual(st, 401)
        self.assertEqual(self.preview('alice', user='ola')[0], 200)
        self.assertEqual(self.preview('tina', role='viewer')[0], 200)


class TestTheQuestion(_Case):

    def test_either_a_user_or_a_role_and_not_both_or_neither(self):
        self.assertEqual(self.preview('alice')[1], {'error': 'Give either user or role'})
        self.assertEqual(self.preview('alice', user='ola', role='ops')[0], 400)
        self.assertEqual(self.preview('alice', user='')[0], 400)
        self.assertEqual(self.preview('alice', role='')[0], 400)

    def test_a_role_that_is_not_there_is_a_404_and_the_built_ins_and_custom_roles_are_found(self):
        for role in ('admin', 'viewer', 'mcp', 'auditor', 'finance', 'ops', 'tagged', 'legacy'):
            self.assertEqual(self.preview('alice', role=role)[0], 200, role)
        for role in ('nope', 'Admin', '../etc/passwd', 'a' * 500, '%00', 'x%20y', '<script>'):
            st, got = self.preview('alice', role=role.replace(' ', '%20'))
            self.assertEqual((st, got), (404, {'error': 'Role not found'}), role)
        self.assertEqual(self.preview('alice', user='no%20such')[1], {'error': 'User not found'})

    def test_the_answer_holds_what_it_documents_and_nothing_of_the_account(self):
        st, got = self.preview('alice', user='ola')
        self.assertEqual(set(got), KEYS)
        self.assertEqual(set(got['hosts']), {'count', 'of', 'names', 'more'})
        self.assertEqual(set(got['scope']), {'type', 'values'})
        dump = json.dumps(got)
        for secret in ('password', 'hash', 'totp', 'token', 'secret', 'email'):
            self.assertNotIn(secret, dump.lower().replace('"tenant"', ''), secret)
        st, got = self.preview('alice', role='ops')
        self.assertEqual(set(got), KEYS - {'user'})
        self.assertEqual(self.preview('alice', user='ola')[1]['permissions'][0], {'name': 'command', 'granted': True})

    def test_a_record_with_a_role_of_the_wrong_kind_fails_closed(self):
        users = self.api.load(self.api.USERS_FILE)
        users['weird'] = {'role': ['admin'], 'tenant_id': 'default'}
        users['weird2'] = {'role': {'a': 1}, 'tenant_id': 'default'}
        users['weird3'] = 'not a record'
        self.api.save(self.api.USERS_FILE, users)
        for who in ('weird', 'weird2'):
            st, got = self.preview('alice', user=who)
            self.assertEqual(st, 200, got)
            self.assertFalse(got['admin'])
            self.assertFalse(any(p['granted'] for p in got['permissions']), who)
        self.assertEqual(self.preview('alice', user='weird3')[0], 404)

    def test_a_stored_scope_of_any_shape_resolves_to_a_map_that_admits_what_it_names(self):
        a = self.api
        for stored, want in ((None, {'type': 'all'}), ('', {'type': 'all'}), ({}, {'type': 'all'}), ('everything', {'type': 'invalid'}), (5, {'type': 'invalid'}), (['all'], {'type': 'invalid'}),
                             (True, {'type': 'invalid'}), ({'type': 'groups', 'values': ['web']}, {'type': 'groups', 'values': ['web']})):
            with self.subTest(stored=stored):
                roles = a.load(a.ROLES_FILE)
                roles['roles'] = [{'name': 'x', 'permissions': ['scan'], 'scope': stored}]
                a.save(a.ROLES_FILE, roles)
                a._LOAD_CACHE.clear()
                got = a._resolve_role('x')['scope']
                self.assertEqual(got, want)
                self.assertEqual(a._device_in_scope(got, {'group': 'web'}), want['type'] in ('all',) or want == {'type': 'groups', 'values': ['web']}, 'a scope that is not a map admits no host')

    def test_the_handler_itself_refuses_a_method_that_is_not_get(self):
        st, body = self.call(self.api.handle_access_preview, 'alice', method='POST')
        self.assertEqual(st, 405)


class TestTheDialog(unittest.TestCase):

    def test_the_module_turns_no_string_into_markup(self):
        self.assertEqual(sinks_in((_JS / 'app-accesspreview.js').read_text()), [])

    def test_the_buttons_the_markup_and_the_lazy_list(self):
        app = (_JS / 'app.js').read_text()
        self.assertIn('data-action="accessPreviewUser" data-arg="${escAttr(\'au-\' + u.username)}"', app)
        self.assertIn('data-action="accessPreviewRole" data-arg="${escAttr(\'ar-\' + role.name)}"', app)
        self.assertIn('app-accesspreview.js', app.split('const _LAZY_NON_PAGE_MODULES = [', 1)[1].split('];', 1)[0])
        html = (_ROOT / 'server' / 'html' / 'index.html').read_text()
        modal = html.split('id="access-preview-modal"', 1)[1].split('<!-- v5.6.0: Provisioning', 1)[0]
        for want in ('id="access-preview-body"', 'id="access-preview-role"', 'data-action="accessPreviewPick"', 'data-arg="access-preview-modal"'):
            self.assertIn(want, modal)

    def test_the_overview_keys_the_dialog_knows_are_the_ones_the_server_sends(self):
        js = (_JS / 'app-accesspreview.js').read_text()
        known = set(re.findall(r"(\w+): '[A-Z]", re.search(r'const _AP_OVERSIGHT = \{(.*?)\};', js).group(1)))
        server = (_ROOT / 'server' / 'cgi-bin' / 'access_preview_handlers.py').read_text()
        sent = set(re.findall(r"'(\w+)'", re.search(r'_OVERSIGHT = \{(.*?)\n\}', server + '\n}', re.S).group(1)))
        self.assertTrue({'audit_log', 'evidence_pack', 'security_posture', 'billing'} <= known)
        self.assertTrue({'audit_log', 'evidence_pack', 'security_posture', 'billing'} <= sent)
        self.assertEqual(known, {'audit_log', 'evidence_pack', 'security_posture', 'billing'})


@unittest.skipUnless(_NODE, 'node not installed')
class TestTheDialogCode(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        src = (_JS / 'app-accesspreview.js').read_text()
        cls.script = (
            'class El { constructor(tag) { this.tag = tag; this.className = ""; this.attrs = {}; this._t = ""; this.kids = []; this.value = ""; }\n'
            '  setAttribute(k, v) { this.attrs[k] = v; }\n'
            '  appendChild(c) { this.kids.push(c); return c; }\n'
            '  append(...xs) { xs.forEach(x => this.kids.push(typeof x === "string" ? {text: x} : x)); }\n'
            '  set textContent(v) { this._t = v; this.kids = []; } get textContent() { return this._t; }\n'
            '  get childNodes() { return this.kids; } }\n'
            'const els = {}; const el = id => els[id] || (els[id] = new El("div"));\n'
            'const document = { getElementById: el, createElement: t => new El(t) };\n'
            'const modals = [], calls = []; function openModal(id) { modals.push(id); }\n'
            'let replies = {}, delays = {};\n'
            'async function api(m, p) { calls.push(p); await new Promise(r => setTimeout(r, delays[p] || 0)); return p in replies ? replies[p] : { ok: false, error: "none" }; }\n'
            'const walk = n => n ? [n].concat((n.kids || []).flatMap(walk)) : [];\n'
            'const texts = n => walk(n).map(x => x.text !== undefined ? x.text : (x._t || "")).filter(Boolean);\n'
            + src + '\n')

    def run_js(self, tail):
        d = Path(tempfile.mkdtemp(prefix='rp-preview-js-'))
        try:
            f = d / 'run.js'
            f.write_text(self.script + tail)
            r = subprocess.run([_NODE, str(f)], capture_output=True, text=True, timeout=60)
        finally:
            shutil.rmtree(d, ignore_errors=True)
        if r.returncode != 0:
            raise AssertionError('node failed: ' + r.stderr[-900:])
        return json.loads(r.stdout)

    ANSWER = {'ok': True, 'user': 'ola', 'role': 'ops', 'admin': False, 'read_only': False, 'oversight': [], 'tenant': 'default',
              'permissions': [{'name': 'command', 'granted': True}, {'name': 'script', 'granted': False}, {'name': 'reboot', 'granted': True}],
              'scope': {'type': 'groups', 'values': ['web']}, 'hosts': {'count': 3, 'of': 6, 'names': ['web01', 'web03'], 'more': 1}}

    def test_the_answer_is_drawn_from_text(self):
        got = self.run_js('_apDraw(%s); console.log(JSON.stringify(texts(el("access-preview-body"))));' % json.dumps(self.ANSWER))
        for want in ('ola', 'Role', 'ops', 'Tenant', 'default', 'Can change settings, accounts and keys', 'No', 'Can start', 'command', 'reboot', 'Cannot start', 'script',
                     'groups: web', 'web01', 'web03', 'and', '1', 'more', 'hosts you can see'):
            self.assertIn(want, got)

    def test_hostile_text_never_becomes_markup(self):
        evil = '<img src=x onerror=alert(1)>'
        d = dict(self.ANSWER, user=evil, role=evil, tenant=evil, scope={'type': evil, 'values': [evil]}, hosts={'count': 1, 'of': 2, 'names': [evil], 'more': 0},
                 permissions=[{'name': evil, 'granted': True}], oversight=[evil, 'audit_log'])
        got = self.run_js('_apDraw(%s); const body = el("access-preview-body"); console.log(JSON.stringify({texts: texts(body), nodes: walk(body).filter(n => n.tag && n.tag !== "div" && n.tag !== "span" && n.tag !== "strong").length,'
                          ' html: walk(body).filter(n => n.innerHTML).length}));' % json.dumps(d))
        self.assertIn(evil, got['texts'], 'it is shown, as text')
        self.assertEqual((got['nodes'], got['html']), (0, 0), 'and no element other than a div, a span or a strong was made, and none was given markup')

    def test_an_error_answer_and_a_missing_answer_say_so_and_do_not_draw_a_half_answer(self):
        got = self.run_js('''
_apDraw({ok: false, error: "User not found"}); const a = texts(el("access-preview-body"));
_apDraw(null); const b = texts(el("access-preview-body"));
_apDraw({ok: true}); const c = texts(el("access-preview-body"));
console.log(JSON.stringify({a, b, c: c.slice(0, 4)}));''')
        self.assertEqual(got['a'], ['Could not work out the access preview.', 'User not found'])
        self.assertEqual(got['b'], ['Could not work out the access preview.'])
        self.assertIn('Can change settings, accounts and keys', got['c'])

    def test_a_name_of_digits_goes_through_with_its_prefix_and_is_asked_for_as_text(self):
        got = self.run_js('''(async () => {
replies = {"/roles": {roles: [{name: "admin"}, {name: "ops"}, {name: 5}, null]}};
replies["/access/preview?user=123"] = %s; replies["/access/preview?role=ops"] = %s;
await accessPreviewUser("au-123"); await accessPreviewRole("ar-ops"); await accessPreviewUser(""); await accessPreviewRole(undefined);
console.log(JSON.stringify({calls, modals, options: el("access-preview-role").kids.map(o => o.value), selected: el("access-preview-role").value}));
})();''' % (json.dumps(self.ANSWER), json.dumps(self.ANSWER)))
        self.assertEqual([c for c in got['calls'] if c.startswith('/access')], ['/access/preview?user=123', '/access/preview?role=ops'])
        self.assertEqual(got['options'], ['admin', 'ops', 'mcp'])
        self.assertEqual(got['selected'], 'ops')
        self.assertEqual(got['modals'], ['access-preview-modal', 'access-preview-modal'])

    def test_a_name_made_of_the_characters_of_a_query_is_sent_encoded_on_all_three_paths(self):
        # An account is named by whoever created it. A name that carried `&role=admin` and went into the address as it was would ask the server a different question than the one the
        # button stands for, so the account, the role and the dialog's own pick each send the name through encodeURIComponent.
        got = self.run_js('''(async () => {
await accessPreviewUser("au-a&b=c d#e%f");
await accessPreviewRole("ar-x&role=admin");
el("access-preview-role").value = "p&q=r s"; await accessPreviewPick();
console.log(JSON.stringify(calls.filter(c => c.startsWith("/access"))));
})();''')
        self.assertEqual(got, ['/access/preview?user=a%26b%3Dc%20d%23e%25f',
                               '/access/preview?role=x%26role%3Dadmin',
                               '/access/preview?role=p%26q%3Dr%20s'])

    def test_an_answer_that_lands_after_a_newer_request_is_dropped(self):
        got = self.run_js('''(async () => {
replies["/access/preview?role=slow"] = %s; replies["/access/preview?role=fast"] = %s;
replies["/access/preview?role=slow"] = Object.assign({}, replies["/access/preview?role=slow"], {role: "SLOW"});
delays["/access/preview?role=slow"] = 60; delays["/access/preview?role=fast"] = 5;
const a = _apLoad("role=slow"); const b = _apLoad("role=fast"); await a; await b;
console.log(JSON.stringify(texts(el("access-preview-body")).includes("SLOW")));
})();''' % (json.dumps(self.ANSWER), json.dumps(self.ANSWER)))
        self.assertFalse(got, 'the slow answer to the older request did not overwrite the newer one')

    def test_the_pick_asks_for_the_role_chosen(self):
        got = self.run_js('''(async () => {
replies["/access/preview?role=ops"] = %s; el("access-preview-role").value = "ops";
await accessPreviewPick(); el("access-preview-role").value = ""; await accessPreviewPick();
console.log(JSON.stringify(calls));
})();''' % json.dumps(self.ANSWER))
        self.assertEqual(got, ['/access/preview?role=ops'])


if __name__ == '__main__':
    unittest.main()
