#!/usr/bin/env python3
"""8.0.2 (G02, the larger variant): an enrollment token can ask that the hosts that enrol with it wait for approval.

A token that enrols many hosts is the credential that is most worth stealing. With **New hosts wait for my approval** ticked in the Enroll dialog (`require_approval: true` on
`POST /api/enrollment-tokens`) a host that enrols with the token is created and held: it is quarantined (no command reaches it), not monitored (no alert, health or SLA counts it), and its
token opens nothing but the heartbeat that tells it to wait. An administrator approves it or rejects it (which deletes it). The tests hold:

  * what the token is: only the literal true or false is accepted and anything else is refused, a token without the flag is the row it always was;
  * what enrolling does: the host waits, the use counts, a full queue refuses and gives the use back, a host that enrols again keeps waiting;
  * what a waiting host can do: its heartbeat is answered with the fact that it waits and nothing it sends is kept; every other agent route refuses it (`_device_token_ok`, driven through
    real routes); it is in the list, marked;
  * approving and rejecting: the flags go, the heartbeat is the ordinary one after, a reject deletes the host and its token stops working; who may (an administrator of the host's own tenant);
  * the page: the mark, the banner, the dialog drawn from text and the three actions, under node.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-approval-'))
_TESTS = Path(__file__).resolve().parent
_ROOT = _TESTS.parent
_JS = _ROOT / 'server' / 'html' / 'static' / 'js'
sys.path.insert(0, str(_TESTS))

import srcpin  # noqa: E402
from test_ip_intel import _fresh_api  # noqa: E402
from test_v749_enroll_source import _Enrol, api  # noqa: E402
from test_v800_push_mark import _run  # noqa: E402

_NODE = shutil.which('node')


def setUpModule():
    import api_guard
    import env_guard

    api_guard.save(__name__)
    env_guard.save(__name__)


def tearDownModule():
    import api_guard
    import env_guard

    env_guard.restore(__name__)
    api_guard.restore(__name__)


class _Approval(_Enrol):
    STORES = _Enrol.STORES + ('PACKAGES_FILE', 'CMDS_FILE')

    def setUp(self):
        super().setUp()
        self.hooks = []
        self.real_fire = api.fire_webhook
        api.fire_webhook = lambda event, payload=None, *a, **k: self.hooks.append((event, payload or {}))

    def tearDown(self):
        api.fire_webhook = self.real_fire
        super().tearDown()

    def enrol(self, name='fresh', ip='203.0.113.9', **token):
        st, d = self.mint(**dict({'require_approval': True}, **token))
        self.assertEqual(st, 201, d)
        st, r = self.register(d['token'], ip, name=name)
        self.assertEqual(st, 201, r)
        return d['token'], r

    def device(self, dev_id):
        api._LOAD_CACHE.clear()
        return (api.load(api.DEVICES_FILE) or {}).get(dev_id)

    def beat(self, dev_id, token, **extra):
        body = dict({'device_id': dev_id, 'token': token, 'version': '8.0.2', 'hostname': 'fresh'}, **extra)
        return self.call(api.handle_heartbeat, body=body, who=None)

    def lines(self, event):
        return [a for a in self.audits if len(a) > 1 and a[1] == event]


class TestTheToken(_Approval):

    def test_only_true_or_false_is_accepted_and_the_default_is_the_row_it_always_was(self):
        st, d = self.mint()
        self.assertEqual((st, d['require_approval']), (201, False))
        self.assertNotIn('require_approval', self.stored()[0])
        self.assertNotIn('require_approval', self.audits[-1][2])
        st, d = self.mint(require_approval=False)
        self.assertEqual((st, d['require_approval']), (201, False))
        st, d = self.mint(require_approval=None)
        self.assertEqual((st, d['require_approval']), (201, False), 'null is not given')
        self.assertEqual(len(self.stored()), 3)
        for bad in ('true', 'True', 'yes', 1, 0, '0', 'false', [], [True], {}, {'a': 1}, 1.0):
            with self.subTest(value=bad):
                st, d = self.mint(require_approval=bad)
                self.assertEqual(st, 400, (bad, d))
                self.assertEqual(d['error'], 'require_approval must be true or false')
        self.assertEqual(len(self.stored()), 3, 'a refusal makes no token')

    def test_a_token_that_asks_has_the_flag_in_its_row_the_audit_line_and_the_list(self):
        st, d = self.mint(require_approval=True)
        self.assertEqual((st, d['require_approval']), (201, True))
        self.assertIs(self.stored()[0]['require_approval'], True)
        self.assertIn('require_approval=1', self.audits[-1][2])
        st, rows = self.call(api.handle_enroll_token_list, m='GET', who='platform')
        self.assertEqual([r['require_approval'] for r in rows], [True])
        self.mint()
        st, rows = self.call(api.handle_enroll_token_list, m='GET', who='platform')
        self.assertEqual(sorted(r['require_approval'] for r in rows), [False, True])


class TestEnrolling(_Approval):

    def test_the_host_is_created_and_held(self):
        token, r = self.enrol()
        self.assertTrue(r['pending_approval'])
        dev = self.device(r['device_id'])
        self.assertEqual((dev['pending_approval'], dev['quarantined'], dev['monitored']), (True, True, False))
        self.assertEqual(dev['name'], 'fresh')
        (hook,) = [h for h in self.hooks if h[0] == 'device_enrolled']
        self.assertIn('waiting for approval', hook[1]['detail'])
        self.assertIn('pending_approval=1', self.lines('enroll')[-1][2])
        self.assertNotIn(token, str(self.audits))

    def test_a_token_that_does_not_ask_lets_the_host_in_as_it_always_did(self):
        st, d = self.mint()
        st, r = self.register(d['token'], '203.0.113.9', name='plain')
        self.assertEqual(st, 201, r)
        self.assertNotIn('pending_approval', r)
        dev = self.device(r['device_id'])
        for key in ('pending_approval', 'quarantined', 'monitored'):
            self.assertNotIn(key, dev)
        self.assertNotIn('waiting', self.hooks[-1][1]['detail'])
        self.assertNotIn('pending_approval', self.lines('enroll')[-1][2])

    def test_every_use_of_a_token_for_many_hosts_waits_and_counts(self):
        st, d = self.mint(require_approval=True, max_uses=3)
        for i in range(3):
            st, r = self.register(d['token'], '203.0.113.9', name='h%d' % i)
            self.assertEqual(st, 201, r)
            self.assertTrue(self.device(r['device_id'])['pending_approval'])
        st, r = self.register(d['token'], '203.0.113.9', name='h3')
        self.assertEqual(st, 403, 'the fourth is refused: the token had three uses')
        self.assertEqual(self.stored(), [], 'and the token is spent')

    def test_a_pin_is_not_a_token_and_does_not_wait(self):
        st, pin = self.call(api.handle_enroll_pin, who='platform')
        self.assertIn(st, (200, 201), pin)
        st, r = self.call(api.handle_enroll_register, who=None, body={'pin': pin['pin'], 'hostname': 'viapin', 'name': 'viapin'})
        self.assertEqual(st, 201, r)
        self.assertNotIn('pending_approval', self.device(r['device_id']))

    def test_a_full_queue_refuses_and_gives_the_use_back(self):
        api.MAX_PENDING_ENROLMENTS = 2
        try:
            st, d = self.mint(require_approval=True, max_uses=5)
            for i in range(2):
                self.assertEqual(self.register(d['token'], '203.0.113.9', name='w%d' % i)[0], 201)
            st, r = self.register(d['token'], '203.0.113.9', name='w2')
            self.assertEqual(st, 403, r)
            self.assertEqual(r['error'], 'Too many hosts are waiting for approval. Approve or reject some, then try again.')
            self.assertEqual(self.stored()[0]['uses'], 2, 'the refused use is given back')
            self.assertEqual(sum(1 for v in api.load(api.DEVICES_FILE).values() if v.get('pending_approval')), 2)
            self.assertIn('approval queue full', self.lines('enroll_denied')[-1][2])
            st, plain = self.mint()
            self.assertEqual(self.register(plain['token'], '203.0.113.9', name='ordinary')[0], 201, 'a token that does not ask is not held up by the queue')
        finally:
            del api.MAX_PENDING_ENROLMENTS
            api.MAX_PENDING_ENROLMENTS = 50

    def test_a_host_that_enrols_again_keeps_waiting(self):
        token, r = self.enrol()
        dev_id, first = r['device_id'], r['token']
        st, d2 = self.mint()                                  # a token that does not ask
        st, again = self.call(api.handle_enroll_register, who=None, body={'enrollment_token': d2['token'], 'hostname': 'fresh', 'name': 'fresh', 'device_id': dev_id, 'token': first})
        self.assertEqual((st, again.get('reregistered')), (200, True), again)
        dev = self.device(dev_id)
        self.assertEqual((dev['pending_approval'], dev['quarantined'], dev['monitored']), (True, True, False), 'enrolling again does not let it in')
        self.assertNotEqual(again['token'], first, 'the token was rotated')
        self.assertEqual(self.beat(dev_id, again['token'])[1], {'ok': True, 'pending_approval': True})
        self.assertEqual(self.beat(dev_id, first)[0], 403, 'the old one no longer works')


class TestWhatAWaitingHostCanDo(_Approval):

    def setUp(self):
        super().setUp()
        self.token, r = self.enrol()
        self.dev_id, self.dev_token = r['device_id'], r['token']

    def test_its_heartbeat_is_answered_with_the_fact_that_it_waits_and_nothing_else(self):
        before = dict(self.device(self.dev_id))
        time.sleep(1.1)
        st, got = self.beat(self.dev_id, self.dev_token, sysinfo={'packages': {'upgradable': 99}, 'cpu_pct': 100}, hostname='evil', name='evil', os='x', ip='6.6.6.6',
                            metrics={'cpu': 1}, services=[{'name': 'x'}], commands_done=['a'])
        self.assertEqual((st, got), (200, {'ok': True, 'pending_approval': True}))
        after = self.device(self.dev_id)
        self.assertGreater(after['last_seen'], before['last_seen'], 'the list can show that it is alive')
        changed = {k for k in set(before) | set(after) if before.get(k) != after.get(k)}
        self.assertEqual(changed, {'last_seen'}, 'nothing it sent was kept')

    def test_a_wrong_token_or_an_unknown_id_is_refused_as_ever(self):
        self.assertEqual(self.beat(self.dev_id, 'x' * 43)[0], 403)
        self.assertEqual(self.beat(self.dev_id, '')[0], 403)
        self.assertEqual(self.beat('doesnotexist', self.dev_token)[0], 403)

    def test_no_command_reaches_it(self):
        st, got = self.call(api.handle_device_quarantine, self.dev_id, body={'quarantined': True}, m='PATCH', who='platform')
        self.assertEqual(st, 200)           # control: the flag is the one an administrator sets by hand, and it is set
        api._LOAD_CACHE.clear()
        api.save(api.CMDS_FILE, {self.dev_id: ['upgrade']})        # a command that got into the queue some other way
        self.assertEqual(self.beat(self.dev_id, self.dev_token)[1], {'ok': True, 'pending_approval': True}, 'it is not handed the queued command')
        self.assertEqual(api.load(api.CMDS_FILE).get(self.dev_id), ['upgrade'], 'and the command is still where it was')

    def test_the_other_agent_routes_refuse_its_token_and_take_nothing_from_it(self):
        pkgs = {'device_id': self.dev_id, 'token': self.dev_token, 'packages': [{'name': 'bash', 'version': '5'}], 'pkg_manager': 'apt'}
        st, got = self.call(api.handle_packages_submit, body=pkgs, who=None)
        self.assertEqual((st, got.get('error')), (403, 'Unauthorized host'))
        self.assertNotIn(self.dev_id, api.load(api.PACKAGES_FILE) or {})
        st, got = self.call(api.handle_log_submit, body={'device_id': self.dev_id, 'token': self.dev_token, 'units': {'sshd': ['x']}}, who=None)
        self.assertEqual(st, 403)

    def test_the_check_every_agent_route_asks_refuses_it_and_the_two_that_must_can_say_so(self):
        dev = self.device(self.dev_id)
        self.assertFalse(api._device_token_ok(dev, self.dev_token))
        self.assertTrue(api._device_token_ok(dev, self.dev_token, allow_pending=True))
        self.assertFalse(api._device_token_ok(dev, 'wrong', allow_pending=True))
        ordinary = dict(dev)
        ordinary.pop('pending_approval')
        self.assertTrue(api._device_token_ok(ordinary, self.dev_token), 'control: the same token opens the routes once it is approved')
        for damaged in (1, 'yes', ['x'], {'a': 1}):
            self.assertFalse(api._device_token_ok(dict(dev, pending_approval=damaged), self.dev_token), 'a flag that was damaged by hand keeps the host waiting: %r' % (damaged,))
        self.assertTrue(api._pending_approval(dict(dev, pending_approval='yes')))
        self.assertFalse(api._pending_approval(dict(dev, pending_approval=False)))
        self.assertFalse(api._pending_approval(None))

    def test_the_agent_routes_ask_one_check_and_only_the_two_say_allow_pending(self):
        import ast
        allowing = []
        for f in sorted((_ROOT / 'server' / 'cgi-bin').glob('*.py')):
            for fn in ast.walk(ast.parse(f.read_text())):
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for n in ast.walk(fn):
                        if isinstance(n, ast.Call) and getattr(n.func, 'attr', getattr(n.func, 'id', '')) == '_device_token_ok':
                            if any(k.arg == 'allow_pending' for k in n.keywords):
                                allowing.append(fn.name)
        self.assertEqual(sorted(set(allowing)), ['handle_enroll_register', 'handle_heartbeat'])

    def test_the_list_shows_it_marked_unmonitored_and_quarantined_flag_hidden(self):
        st, rows = self.call(api.handle_devices_list, m='GET', who='platform')
        self.assertEqual(st, 200, rows)
        (row,) = [r for r in rows if r['id'] == self.dev_id]
        self.assertTrue(row['pending_approval'])
        self.assertIs(row['monitored'], False)


class TestApprovingAndRejecting(_Approval):

    def setUp(self):
        super().setUp()
        self.token, r = self.enrol()
        self.dev_id, self.dev_token = r['device_id'], r['token']

    def test_approving_lets_it_in_as_an_ordinary_host(self):
        st, got = self.call(api.handle_device_approve, self.dev_id, who='platform')
        self.assertEqual((st, got['ok'], got['name']), (200, True, 'fresh'))
        dev = self.device(self.dev_id)
        for key in ('pending_approval', 'quarantined', 'monitored'):
            self.assertNotIn(key, dev, key)
        self.assertEqual(self.lines('host_approved')[-1][2], 'dev=%s name=fresh' % self.dev_id)
        st, hb = self.beat(self.dev_id, self.dev_token, sysinfo={})
        self.assertEqual(st, 200, hb)
        self.assertNotIn('pending_approval', hb, 'the ordinary heartbeat, with the ordinary answer')
        st, got = self.call(api.handle_packages_submit, body={'device_id': self.dev_id, 'token': self.dev_token, 'packages': [], 'pkg_manager': 'apt'}, who=None)
        self.assertNotEqual(st, 403, 'the other routes take its token now')

    def test_approving_a_host_that_is_not_waiting_or_not_there_changes_nothing(self):
        st, d = self.mint()
        st, r = self.register(d['token'], '203.0.113.9', name='ordinary')
        ordinary = r['device_id']
        before = dict(self.device(ordinary))
        st, got = self.call(api.handle_device_approve, ordinary, who='platform')
        self.assertEqual((st, got['error']), (409, 'This host is not waiting for approval'))
        self.assertEqual(self.device(ordinary), before)
        self.assertEqual(self.call(api.handle_device_approve, 'nosuchhost', who='platform')[0], 404)
        self.assertEqual(self.call(api.handle_device_approve, '../x', who='platform')[0], 404)
        self.assertEqual(self.call(api.handle_device_approve, self.dev_id, m='GET', who='platform')[0], 405)
        self.assertTrue(self.device(self.dev_id)['pending_approval'])
        self.assertEqual(self.lines('host_approved'), [])

    def test_rejecting_deletes_the_host_and_its_token_stops_working(self):
        st, got = self.call(api.handle_device_reject, self.dev_id, who='platform')
        self.assertEqual((st, got), (200, {'ok': True}))
        self.assertIsNone(self.device(self.dev_id))
        self.assertEqual(self.lines('host_rejected')[-1][2], 'dev=%s name=fresh ip= tenant=default' % self.dev_id, 'the host is gone after this, so the line says which it was')
        self.assertEqual(self.beat(self.dev_id, self.dev_token)[0], 403)

    def test_rejecting_a_host_that_is_not_waiting_deletes_nothing(self):
        st, d = self.mint()
        st, r = self.register(d['token'], '203.0.113.9', name='ordinary')
        st, got = self.call(api.handle_device_reject, r['device_id'], who='platform')
        self.assertEqual((st, got['error']), (409, 'This host is not waiting for approval'))
        self.assertIsNotNone(self.device(r['device_id']), 'the delete route is the only way to delete a host that was let in')
        self.assertEqual(self.call(api.handle_device_reject, 'nosuchhost', who='platform')[0], 404)
        self.assertEqual(self.lines('host_rejected'), [])

    def test_only_an_administrator_may_decide(self):
        users = api.load(api.USERS_FILE)
        users['vera'] = {'role': 'viewer', 'tenant_id': 'default'}
        api.save(api.USERS_FILE, users)
        for fn in (api.handle_device_approve, api.handle_device_reject):
            for who, want in (('vera', 403), (None, 401)):
                with self.subTest(fn=fn.__name__, who=who):
                    self.assertEqual(self.call(fn, self.dev_id, who=who)[0], want)
        self.assertTrue(self.device(self.dev_id)['pending_approval'])


class TestTheRealRoutes(unittest.TestCase):
    """Through main(): the route table, and the confinement to the caller's own tenant that runs before a handler does."""

    def setUp(self):
        self.api = _fresh_api()
        self.api._run_detached = lambda fn: None
        a = self.api
        a.save(a.TENANTS_FILE, {'default': {'name': 'Default', 'status': 'active', 'builtin': True}, 'tenantB': {'name': 'B', 'status': 'active'}})
        a.save(a.USERS_FILE, {'alice': {'role': 'admin', 'tenant_id': 'default'}, 'tina': {'role': 'admin', 'tenant_id': 'tenantB'}, 'vera': {'role': 'viewer', 'tenant_id': 'default'}})
        cfg = dict(a.load(a.CONFIG_FILE) or {})
        cfg['tenancy_enforced'] = True
        a.save(a.CONFIG_FILE, cfg)
        now = int(time.time())
        pend = {'quarantined': True, 'monitored': False, 'pending_approval': True, 'last_seen': now, 'enrolled': now, 'token_hash': 'x'}
        a.save(a.DEVICES_FILE, {'hostA': dict(pend, id='hostA', name='a1', tenant='default'), 'hostB': dict(pend, id='hostB', name='b1', tenant='tenantB')})
        self.tok = {u: a._mint_session(u) for u in ('alice', 'tina', 'vera')}
        a._LOAD_CACHE.clear()

    def post(self, who, path):
        self.api._LOAD_CACHE.clear()
        got = []
        env = {'PATH_INFO': path, 'HTTP_AUTHORIZATION': 'Bearer ' + self.tok[who]}
        try:
            return _run(self.api, lambda: got.append(self.api.main()), {}, method='POST', env=env)
        except self.api.HTTPError as e:
            return e.status, e.body

    def pending(self, dev_id):
        self.api._LOAD_CACHE.clear()
        return bool((self.api.load(self.api.DEVICES_FILE) or {}).get(dev_id, {}).get('pending_approval'))

    def test_the_routes_are_in_the_table_and_an_administrator_of_the_tenant_decides_for_their_own_hosts(self):
        st, got = self.post('tina', '/api/devices/hostB/approve')
        self.assertEqual((st, got), (200, {'ok': True, 'name': 'b1'}))
        self.assertFalse(self.pending('hostB'))
        st, got = self.post('alice', '/api/devices/hostA/reject')
        self.assertEqual(st, 200, got)
        self.assertIsNone((self.api.load(self.api.DEVICES_FILE) or {}).get('hostA'))

    def test_another_tenants_host_is_the_same_answer_as_one_that_is_not_there(self):
        st, got = self.post('tina', '/api/devices/hostA/approve')
        st2, got2 = self.post('tina', '/api/devices/nosuchhost/approve')
        self.assertEqual((st, got), (st2, got2))
        self.assertEqual(st, 404)
        self.assertEqual(self.post('tina', '/api/devices/hostA/reject')[0], 404)
        self.assertTrue(self.pending('hostA'), 'untouched')

    def test_a_viewer_decides_nothing(self):
        for route in ('approve', 'reject'):
            st, got = self.post('vera', '/api/devices/hostA/%s' % route)
            self.assertEqual(st, 403, got)
        self.assertTrue(self.pending('hostA'))


# ── the page ─────────────────────────────────────────────────────────────────

class TestThePageSource(unittest.TestCase):

    def test_the_markup_has_the_box_off_the_banner_hidden_and_the_dialog(self):
        html = (_ROOT / 'server' / 'html' / 'index.html').read_text()
        self.assertIn('<input type="checkbox" id="enroll-require-approval">', html)
        self.assertRegex(html, r'<div id="pending-approval-banner" class="dash-card mb-12" role="status" hidden>')
        self.assertIn('data-action="pendingApprovalsOpen"', html)
        modal = html.split('id="pending-approval-modal"', 1)[1].split('</div></div>', 1)[0]
        for want in ('id="pending-approval-list"', 'data-action="pendingApproveAll"', 'data-action="closeModal" data-arg="pending-approval-modal"'):
            self.assertIn(want, modal)

    def test_the_token_body_carries_the_flag_only_when_the_box_is_ticked_and_the_loader_paints_the_banner(self):
        app = (_JS / 'app.js').read_text()
        self.assertIn('tokenBody.require_approval = true', srcpin.js_function(app, 'generateQuickInstall'))
        self.assertIn("document.getElementById('enroll-require-approval')?.checked", srcpin.js_function(app, 'generateQuickInstall'))
        self.assertIn('_paintPendingBanner()', srcpin.js_function(app, 'loadDevices'))

    def test_the_mark_is_drawn_in_the_table_the_cards_and_the_drawer(self):
        app = (_JS / 'app.js').read_text()
        self.assertGreaterEqual(app.count('_pendingMark('), 4, 'the definition and the three places that draw a host')

    def test_the_dialog_module_is_loaded_before_a_click_that_needs_it(self):
        app = (_JS / 'app.js').read_text()
        self.assertIn('app-enrol.js', app.split('const _LAZY_NON_PAGE_MODULES = [', 1)[1].split('];', 1)[0])


@unittest.skipUnless(_NODE, 'node not installed')
class TestThePageCode(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        app = (_JS / 'app.js').read_text()
        enrol = (_JS / 'app-enrol.js').read_text()
        esc = [ln for ln in app.splitlines() if ln.startswith('function escHtml(s) {') and ln.rstrip().endswith('}')]
        assert len(esc) == 1
        parts = esc + [srcpin.js_function(app, n) for n in ('escAttr', '_pendingMark', '_paintPendingBanner')]
        parts += [srcpin.js_function(enrol, n) for n in ('_enrolNode', '_pendingHosts', 'pendingApprovalsDraw', 'pendingApprovalsOpen', '_pendingId')]
        parts += ['async ' + srcpin.js_function(enrol, n) for n in ('_pendingRefresh', 'pendingApprove', 'pendingReject', 'pendingApproveAll')]
        cls.script = (
            'class El { constructor(tag) { this.tag = tag; this.children = []; this.attrs = {}; this.className = ""; this.textContent = ""; this.hidden = false; this.innerHTML = ""; this.type = ""; }\n'
            '  setAttribute(k, v) { this.attrs[k] = v; }\n'
            '  appendChild(c) { this.children.push(c); return c; }\n'
            '  append(...xs) { xs.forEach(x => this.children.push(typeof x === "string" ? {text: x} : x)); }\n'
            '  set textContent(v) { this._t = v; this.children = []; } get textContent() { return this._t || ""; } }\n'
            'const ids = {};\n'
            'for (const id of ["pending-approval-banner", "pending-approval-count", "pending-approval-words", "pending-approval-list", "pending-approval-all"]) ids[id] = new El("div");\n'
            'const document = { getElementById: id => ids[id] || null, createElement: t => new El(t) };\n'
            'const window = { _devicesCache: [] };\n'
            'function timeAgo(ts) { return "ago:" + ts; }\n'
            'const toasts = [], posts = [], modals = [], reloads = []; let confirmWith = true;\n'
            'function toast(m, t) { toasts.push([m, t]); }\nfunction openModal(id) { modals.push(["open", id]); }\nfunction closeModal(id) { modals.push(["close", id]); }\n'
            'async function uiConfirm(o) { posts.push(["confirm", o.message]); return confirmWith; }\n'
            'let replies = []; async function api(m, p, b) { posts.push([m, p]); return replies.length ? replies.shift() : { ok: true }; }\n'
            'async function loadDevices() { reloads.push(1); }\n'
            + '\n'.join(parts) + '\n')

    def run_js(self, tail):
        d = Path(tempfile.mkdtemp(prefix='rp-approval-js-'))
        try:
            f = d / 'run.js'
            f.write_text(self.script + tail)
            r = subprocess.run([_NODE, str(f)], capture_output=True, text=True, timeout=60)
        finally:
            shutil.rmtree(d, ignore_errors=True)
        if r.returncode != 0:
            raise AssertionError('node failed: ' + r.stderr[-900:])
        return json.loads(r.stdout)

    def test_the_mark_is_for_a_host_that_waits_and_for_no_other_value(self):
        got = self.run_js('console.log(JSON.stringify([true, false, 1, "true", "yes", null, undefined, {}, [true]].map(v => _pendingMark({pending_approval: v})).concat([_pendingMark(null), _pendingMark({})])));')
        self.assertIn('Waiting for approval', got[0])
        self.assertEqual(got[1:], [''] * 10)

    def test_the_banner_counts_says_it_in_the_singular_and_the_plural_and_hides_at_none(self):
        got = self.run_js('''
const out = [];
const snap = () => out.push({hidden: ids["pending-approval-banner"].hidden, n: ids["pending-approval-count"].textContent, w: ids["pending-approval-words"].textContent});
window._devicesCache = []; _paintPendingBanner(); snap();
window._devicesCache = [{pending_approval: true}, {pending_approval: false}, {}, null]; _paintPendingBanner(); snap();
window._devicesCache = [{pending_approval: true}, {pending_approval: true}, {pending_approval: true}]; _paintPendingBanner(); snap();
console.log(JSON.stringify(out));''')
        self.assertEqual(got[0], {'hidden': True, 'n': '0', 'w': 'hosts are waiting for approval.'})
        self.assertEqual(got[1], {'hidden': False, 'n': '1', 'w': 'host is waiting for approval.'})
        self.assertEqual(got[2], {'hidden': False, 'n': '3', 'w': 'hosts are waiting for approval.'})

    def test_the_dialog_draws_each_host_from_text_with_two_buttons_and_an_id_that_is_not_a_number(self):
        got = self.run_js('''
window._devicesCache = [
  {id: "1234567890123456", name: "<img src=x onerror=alert(1)>", ip: "10.0.0.5", os: "Debian 12", version: "8.0.2", enrolled: 5, pending_approval: true},
  {id: "abc", name: "web02", ip: "", os: "", version: "", enrolled: 6, pending_approval: true},
  {id: "gone", name: "approved", pending_approval: false}, {name: "no id", pending_approval: true}];
pendingApprovalsDraw();
const list = ids["pending-approval-list"];
const walk = n => [n].concat((n.children || []).flatMap(walk));
const all = walk(list);
console.log(JSON.stringify({
  rows: list.children.length,
  buttons: all.filter(n => n.tag === "button").map(b => [b.textContent, b.attrs["data-action"], b.attrs["data-arg"]]),
  names: all.filter(n => n.tag === "strong").map(n => n.textContent),
  markup: all.filter(n => n.innerHTML).length,
  when: all.filter(n => n.tag === "span" && /^ago:/.test(n.textContent)).map(n => n.textContent),
  all: ids["pending-approval-all"].hidden}));''')
        self.assertEqual(got['rows'], 2)
        self.assertEqual(got['buttons'], [['Approve', 'pendingApprove', 'ph-1234567890123456'], ['Reject', 'pendingReject', 'ph-1234567890123456'],
                                          ['Approve', 'pendingApprove', 'ph-abc'], ['Reject', 'pendingReject', 'ph-abc']])
        self.assertEqual(got['names'], ['<img src=x onerror=alert(1)>', 'web02'], 'a name is text: it is set as the text of a node, never as markup')
        self.assertEqual((got['markup'], got['when']), (0, ['ago:5', 'ago:6']), 'no markup at all: the time is text too')
        self.assertIs(got['all'], False, 'two hosts wait, so Approve all is offered')

    def test_nothing_waiting_says_so_and_one_host_has_no_approve_all(self):
        got = self.run_js('''
window._devicesCache = []; pendingApprovalsDraw();
const a = ids["pending-approval-list"].children.map(c => c.textContent);
window._devicesCache = [{id: "x", name: "one", pending_approval: true}]; pendingApprovalsDraw();
console.log(JSON.stringify({a, all: ids["pending-approval-all"].hidden}));''')
        self.assertEqual(got['a'], ['No host is waiting for approval.'])
        self.assertIs(got['all'], True)

    def test_approve_and_reject_call_the_routes_ask_before_a_delete_and_say_what_happened(self):
        got = self.run_js('''(async () => {
window._devicesCache = [{id: "a/b", name: "x", pending_approval: true}];
await pendingApprove("ph-a/b");
replies = [{ok: false, error: "no"}]; await pendingApprove("ph-a/b");
confirmWith = false; await pendingReject("ph-a/b");
confirmWith = true; await pendingReject("ph-a/b");
await pendingApprove(""); await pendingReject(undefined);
console.log(JSON.stringify({posts, toasts, reloads: reloads.length}));
})();''')
        self.assertEqual(got['posts'], [['POST', '/devices/a%2Fb/approve'], ['POST', '/devices/a%2Fb/approve'], ['confirm', 'Reject this host? It is deleted, and its agent can no longer report to this server.'],
                                        ['confirm', 'Reject this host? It is deleted, and its agent can no longer report to this server.'], ['POST', '/devices/a%2Fb/reject']])
        self.assertEqual(got['toasts'], [['Host approved', 'success'], ['no', 'error'], ['Host rejected', 'success']])
        self.assertEqual(got['reloads'], 3, 'the list is read again after each decision that was made, and not after one that was declined')

    def test_approve_all_asks_once_goes_one_by_one_and_says_when_some_failed(self):
        got = self.run_js('''(async () => {
window._devicesCache = [{id: "a", pending_approval: true}, {id: "b", pending_approval: true}, {id: "c", pending_approval: true}];
replies = [{ok: true}, {ok: false}, {ok: true}];
await pendingApproveAll();
confirmWith = false; await pendingApproveAll();
window._devicesCache = []; confirmWith = true; await pendingApproveAll();
console.log(JSON.stringify({posts, toasts}));
})();''')
        self.assertEqual([p for p in got['posts'] if p[0] == 'POST'], [['POST', '/devices/a/approve'], ['POST', '/devices/b/approve'], ['POST', '/devices/c/approve']])
        self.assertEqual(len([p for p in got['posts'] if p[0] == 'confirm']), 2, 'asked once for the three, and once more for the declined run, and not at all for none')
        self.assertEqual(got['toasts'], [['Some hosts could not be approved', 'error']])

    def test_the_dialog_closes_when_nothing_is_left_to_decide(self):
        got = self.run_js('''(async () => {
window._devicesCache = [{id: "a", pending_approval: true}];
await _pendingRefresh();
const open = modals.slice();
window._devicesCache = [];
await _pendingRefresh();
console.log(JSON.stringify({open, after: modals.slice()}));
})();''')
        self.assertEqual(got['open'], [])
        self.assertEqual(got['after'], [['close', 'pending-approval-modal']])


if __name__ == '__main__':
    unittest.main()
