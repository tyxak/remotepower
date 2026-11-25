#!/usr/bin/env python3
"""8.0.2 (G26): the render of a blueprint can make the enrollment token the machine it provisions enrols with.

A cloud-init blueprint with `${rp_agent_install}` rendered to a command that ended in the text `<enrollment-token>`, which the operator had to replace by hand with a token made in the Enroll
dialog. The render dialog has a box now, **Create an enrollment token for this render**, that makes one: a token that enrols one host and then stops working, valid for an hour, a day or a
week, put in `${rp_enroll_token}` and `${rp_agent_install}`. The tests hold:

  * a token is made when the request says `mint_token: true` and for no other value, never for a Terraform blueprint (it is returned unchanged), never for a caller who may not render, and never
    when the lifetime is refused (a refusal makes no token and leaves no line on the audit log);
  * the token is the same kind of row as the Enroll route makes (one helper makes both), it enrols one host and then is refused, and the audit line names what asked for it and never the token;
  * the answer says when the token expires and its first eight characters, and never repeats it;
  * the dialog code under node: the box is off when the dialog opens, a request carries the flag only when it is ticked, and the box is cleared once a token was made.
"""
import hashlib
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

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-bptoken-'))
_TESTS = Path(__file__).resolve().parent
_ROOT = _TESTS.parent
_JS = _ROOT / 'server' / 'html' / 'static' / 'js'
sys.path.insert(0, str(_TESTS))

import srcpin  # noqa: E402
from test_v749_enroll_source import _Enrol, api  # noqa: E402

_NODE = shutil.which('node')
TOKEN_RE = re.compile(r'[A-Za-z0-9_-]{43}')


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


CLOUD_INIT = '#cloud-config\nruncmd:\n  - ${rp_agent_install}\n  - echo "server ${rp_server_url} token ${rp_enroll_token} host ${hostname}"\n'


class _Render(_Enrol):
    STORES = _Enrol.STORES + ('PROVISION_FILE',)

    def setUp(self):
        super().setUp()
        users = api.load(api.USERS_FILE)
        users['vera'] = {'role': 'viewer', 'tenant_id': 'default'}
        api.save(api.USERS_FILE, users)
        self.blueprint(kind='cloud-init')

    def blueprint(self, kind='cloud-init', content=CLOUD_INIT, name='Web "server"'):
        self.bp = {'id': 'bp1', 'name': name, 'kind': kind, 'folder': '', 'content': content, 'variables': [{'name': 'hostname', 'label': 'Host', 'default': 'web01'}],
                   'created': int(time.time()), 'updated': int(time.time()), 'created_by': 'platform'}
        api.save(api.PROVISION_FILE, {'blueprints': [self.bp]})
        api._LOAD_CACHE.clear()

    def render(self, who='platform', **body):
        return self.call(api.handle_blueprint_render, 'bp1', body=body, who=who)

    def token_of(self, rendered):
        found = TOKEN_RE.findall(rendered)
        self.assertEqual(len(set(found)), 1, rendered)
        return found[0]

    def made(self):
        return [a for a in self.audits if len(a) > 1 and a[1] == 'enrollment_token_created']


class TestNothingIsMadeUnlessAsked(_Render):

    def test_a_plain_render_makes_no_token_and_keeps_the_placeholder(self):
        st, d = self.render(vars={'hostname': 'db01'})
        self.assertEqual(st, 200, d)
        self.assertEqual(self.stored(), [])
        self.assertNotIn('enroll_token', d)
        self.assertEqual(d['rendered'].count('<enrollment-token>'), 2, 'the placeholder stays in the command and in the macro of the token')
        self.assertIn('--token <enrollment-token>', d['rendered'])
        self.assertIn('host db01', d['rendered'])
        self.assertEqual(self.made(), [])

    def test_only_the_literal_true_makes_one(self):
        for value in ('true', 'True', 1, 'yes', 'on', {}, [], [True], 'false', False, None, 0, '', 1.0):
            with self.subTest(value=value):
                st, d = self.render(mint_token=value)
                self.assertEqual(st, 200, d)
                self.assertNotIn('enroll_token', d)
        self.assertEqual(self.stored(), [])
        self.assertEqual(self.made(), [])
        st, d = self.render(mint_token=True)
        self.assertIn('enroll_token', d, 'control: the literal true makes one')
        self.assertEqual(len(self.stored()), 1)

    def test_a_lifetime_without_the_flag_is_not_read(self):
        st, d = self.render(token_ttl=12345)
        self.assertEqual(st, 200, 'nothing is made, so there is no lifetime to refuse')
        self.assertEqual(self.stored(), [])

    def test_a_terraform_blueprint_is_returned_unchanged_and_makes_no_token(self):
        hcl = 'resource "x" "y" { token = "${rp_enroll_token}" }\n'
        self.blueprint(kind='terraform', content=hcl)
        st, d = self.render(mint_token=True, token_ttl=3600)
        self.assertEqual((st, d['rendered']), (200, hcl))
        self.assertNotIn('enroll_token', d)
        self.assertEqual((self.stored(), self.made()), ([], []))

    def test_who_may_not_render_makes_no_token(self):
        for who, want in (('vera', 403), (None, 401)):
            with self.subTest(who=who):
                st, d = self.render(who=who, mint_token=True)
                self.assertEqual(st, want, d)
        self.assertEqual((self.stored(), self.made()), ([], []))

    def test_a_blueprint_that_is_not_there_makes_no_token(self):
        st, d = self.call(api.handle_blueprint_render, 'nope', body={'mint_token': True}, who='platform')
        self.assertEqual(st, 404, d)
        self.assertEqual(self.stored(), [])

    def test_a_lifetime_that_is_refused_makes_no_token_and_no_audit_line(self):
        for bad in (0, 60, 7200, 604801, -1, 86400 * 30, '3600', 3600.0, True, None, [3600], {}, '', 'a day', 'nan'):
            with self.subTest(ttl=bad):
                st, d = self.render(mint_token=True, token_ttl=bad)
                self.assertEqual(st, 400, (bad, d))
                self.assertIn('token_ttl', d['error'])
        self.assertEqual((self.stored(), self.made()), ([], []))


class TestMakingOne(_Render):

    def test_the_token_is_in_the_text_and_the_answer_says_when_it_ends_and_never_repeats_it(self):
        t0 = int(time.time())
        st, d = self.render(mint_token=True, vars={'hostname': 'web07'})
        self.assertEqual(st, 200, d)
        token = self.token_of(d['rendered'])
        self.assertIn('--token ' + token, d['rendered'])
        self.assertIn('token %s host web07' % token, d['rendered'])
        self.assertNotIn('<enrollment-token>', d['rendered'])
        e = d['enroll_token']
        self.assertEqual(sorted(e), ['expires', 'max_uses', 'prefix'])
        self.assertEqual((e['max_uses'], e['prefix']), (1, token[:8]))
        self.assertAlmostEqual(e['expires'], t0 + 86400, delta=10)
        self.assertNotIn(token, json.dumps({k: v for k, v in d.items() if k != 'rendered'}), 'the token is in the rendered text and nowhere else in the answer')
        self.assertEqual(d['missing'], [])

    def test_the_lifetimes_and_the_day_it_has_when_none_is_given(self):
        for ttl, want in ((3600, 3600), (86400, 86400), (604800, 604800), (None, 86400)):
            with self.subTest(ttl=ttl):
                body = {'mint_token': True} if ttl is None else {'mint_token': True, 'token_ttl': ttl}
                st, d = self.render(**body)
                self.assertEqual(st, 200, d)
                row = next(r for r in self.stored() if r['prefix'] == d['enroll_token']['prefix'])
                self.assertEqual(row['expires'] - row['created'], want)

    def test_it_is_the_row_the_enroll_route_makes(self):
        st, route = self.mint()
        self.assertEqual(st, 201, route)
        st, d = self.render(mint_token=True)
        rows = {r['prefix']: r for r in self.stored()}
        a, b = rows[route['token'][:8]], rows[d['enroll_token']['prefix']]
        self.assertEqual(set(a), set(b), 'one helper makes both, so a token made either way has the same fields')
        self.assertNotIn('max_uses', b, 'a single-use token keeps the row it always had')
        self.assertEqual((b['actor'], b['label'], b['default_group'], b['default_tags']), ('platform', 'Blueprint: Web "server"', '', []))
        self.assertEqual(b.get('tenant'), a.get('tenant'))
        key = hashlib.sha256(self.token_of(d['rendered']).encode()).hexdigest()
        self.assertIn(key, api.load(api.ENROLL_TOKENS_FILE), 'kept as a hash, not as the token')
        self.assertNotIn(self.token_of(d['rendered']), json.dumps(api.load(api.ENROLL_TOKENS_FILE)))

    def test_a_tenant_administrators_token_is_stamped_with_their_tenant(self):
        st, route = self.call(api.handle_enroll_token_create, body={'label': 'x'}, who='badmin')
        st, d = self.render(who='badmin', mint_token=True)
        self.assertEqual(st, 200, d)
        rows = {r['prefix']: r for r in self.stored()}
        self.assertEqual(rows[d['enroll_token']['prefix']].get('tenant'), 'tenantB')
        self.assertEqual(rows[route['token'][:8]].get('tenant'), 'tenantB')

    def test_it_enrols_one_host_and_then_is_refused(self):
        st, d = self.render(mint_token=True)
        token = self.token_of(d['rendered'])
        before = set((api.load(api.DEVICES_FILE) or {}))
        st, r = self.register(token, '203.0.113.9', name='fresh')
        self.assertIn(st, (200, 201), r)
        self.assertEqual(len(set(api.load(api.DEVICES_FILE)) - before), 1)
        st, r = self.register(token, '203.0.113.9', name='second')
        self.assertEqual(st, 403, r)
        self.assertEqual(self.stored(), [], 'a used single-use token is gone')

    def test_each_render_that_asks_makes_its_own_token(self):
        t1 = self.token_of(self.render(mint_token=True)[1]['rendered'])
        t2 = self.token_of(self.render(mint_token=True)[1]['rendered'])
        self.assertNotEqual(t1, t2)
        self.assertEqual(len(self.stored()), 2)
        self.render()
        self.assertEqual(len(self.stored()), 2, 'a render that does not ask makes none')

    def test_the_audit_line_names_what_asked_and_never_holds_the_token(self):
        st, d = self.render(mint_token=True, token_ttl=3600)
        token = self.token_of(d['rendered'])
        (line,) = self.made()
        self.assertEqual(line[0], 'platform')
        self.assertIn('source=blueprint=bp1', line[2])
        self.assertIn('expires_in=3600s', line[2])
        self.assertIn('label="Blueprint: Web \\"server\\""'.replace('\\"', '"'), line[2].replace('\\"', '"'))
        self.assertTrue(all(token not in str(part) for a in self.audits for part in a))
        self.assertNotIn('max_uses', line[2])

    def test_the_enroll_route_still_writes_the_line_it_wrote(self):
        self.mint(label='t', expires_in=86400)
        self.assertEqual(self.made()[-1][2], 'label="t" expires_in=86400s group="" tags=[]')

    def test_the_list_never_shows_the_token(self):
        st, d = self.render(mint_token=True)
        token = self.token_of(d['rendered'])
        st, rows = self.call(api.handle_enroll_token_list, m='GET', who='platform')
        self.assertEqual(st, 200)
        self.assertNotIn(token, json.dumps(rows))
        self.assertIn(token[:8], json.dumps(rows), 'the prefix is what the list shows, and what the answer gave')

    def test_a_value_a_person_supplied_still_wins_over_a_macro(self):
        st, d = self.render(mint_token=True, vars={'rp_server_url': 'https://mine.example'})
        self.assertIn('server https://mine.example token', d['rendered'])
        self.assertIn(self.token_of(d['rendered']), d['rendered'])


class TestTheDialog(unittest.TestCase):

    def test_the_markup_has_the_box_off_and_the_lifetimes_the_server_accepts(self):
        html = (_ROOT / 'server' / 'html' / 'index.html').read_text()
        modal = html.split('id="blueprint-render-modal"', 1)[1].split('</div></div>', 1)[0]
        self.assertRegex(modal, r'<input type="checkbox" id="blueprint-render-mint">')
        values = re.findall(r'<option value="(\d+)"( selected)?>', modal.split('id="blueprint-render-ttl"', 1)[1].split('</select>', 1)[0])
        self.assertEqual([int(v) for v, _ in values], list(api.BLUEPRINT_TOKEN_TTLS), 'the page offers what the server accepts')
        self.assertEqual([int(v) for v, sel in values if sel], [api.DEFAULT_ENROLL_TOKEN_TTL])

    def test_the_lifetimes_are_inside_what_a_token_can_have(self):
        self.assertTrue(all(60 <= t <= api.MAX_ENROLL_TOKEN_TTL for t in api.BLUEPRINT_TOKEN_TTLS))
        self.assertEqual(max(api.BLUEPRINT_TOKEN_TTLS), api.MAX_ENROLL_TOKEN_TTL)

    def test_the_route_and_the_render_make_tokens_by_one_helper(self):
        src = (_ROOT / 'server' / 'cgi-bin' / 'api.py').read_text()
        self.assertIn('_mint_enroll_token(', srcpin.py_function(src, 'handle_enroll_token_create'))
        self.assertNotIn('secrets.token_urlsafe(32)', srcpin.py_function(src, 'handle_enroll_token_create'))
        prov = (_ROOT / 'server' / 'cgi-bin' / 'provisioning_handlers.py').read_text()
        self.assertIn('A._mint_enroll_token(', srcpin.py_function(prov, 'handle_blueprint_render'))
        self.assertNotIn('secrets.token_urlsafe(32)', srcpin.py_function(prov, 'handle_blueprint_render'))


@unittest.skipUnless(_NODE, 'node not installed')
class TestTheDialogCode(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        src = (_JS / 'app-provisioning.js').read_text()
        cls.script = (
            'const toasts = [], calls = [];\nlet _bpRenderState = null; let _provisioningCache = [];\n'
            'function toast(m, t) { toasts.push([m, t]); }\n'
            'function escHtml(s) { return String(s); }\nfunction escAttr(s) { return String(s); }\nfunction openModal() {}\n'
            'const els = {};\nfunction el(id) { return els[id] || (els[id] = { id, value: "", checked: false, hidden: false, textContent: "", innerHTML: "", dataset: {} }); }\n'
            'const document = { getElementById: el, querySelectorAll: () => [] };\n'
            'let reply = { ok: true, rendered: "R", missing: [], filename: "f" };\n'
            'async function api(m, p, b) { calls.push({m, p, b: JSON.parse(JSON.stringify(b || null))}); return reply; }\n'
            + srcpin.js_function(src, '_blueprintRenderBtn') + '\n' + 'async ' + srcpin.js_function(src, 'renderBlueprint') + '\n')     # srcpin starts at the word function: the async before it is put back

    def run_js(self, tail):
        d = Path(tempfile.mkdtemp(prefix='rp-bptoken-js-'))
        try:
            f = d / 'run.js'
            f.write_text(self.script + tail)
            r = subprocess.run([_NODE, str(f)], capture_output=True, text=True, timeout=60)
        finally:
            shutil.rmtree(d, ignore_errors=True)
        if r.returncode != 0:
            raise AssertionError('node failed: ' + r.stderr[-800:])
        return json.loads(r.stdout)

    OPEN = ('_provisioningCache = [{id: "b1", name: "Web", kind: "cloud-init", variables: []}, {id: "t1", name: "Infra", kind: "terraform", variables: []}];\n'
            'const open = id => _blueprintRenderBtn({dataset: {id}});\n')

    def test_the_dialog_opens_with_the_box_off_the_day_chosen_and_no_box_for_terraform(self):
        got = self.run_js(self.OPEN + '''
el('blueprint-render-mint').checked = true; el('blueprint-render-ttl').value = '3600';
open('b1');
const a = {checked: el('blueprint-render-mint').checked, ttl: el('blueprint-render-ttl').value, hidden: el('blueprint-render-mint-group').hidden};
el('blueprint-render-mint').checked = true;
open('t1');
const b = {checked: el('blueprint-render-mint').checked, hidden: el('blueprint-render-mint-group').hidden};
console.log(JSON.stringify({a, b}));''')
        self.assertEqual(got['a'], {'checked': False, 'ttl': '86400', 'hidden': False})
        self.assertEqual(got['b'], {'checked': False, 'hidden': True})

    def test_a_request_carries_the_flag_only_when_the_box_is_ticked(self):
        got = self.run_js(self.OPEN + '''(async () => {
open('b1'); await renderBlueprint();
el('blueprint-render-mint').checked = true; el('blueprint-render-ttl').value = '3600';
await renderBlueprint();
el('blueprint-render-mint').checked = true; el('blueprint-render-ttl').value = 'garbage';
await renderBlueprint();
console.log(JSON.stringify(calls.map(c => c.b)));
})();''')
        self.assertEqual(got[0], {'vars': {}})
        self.assertEqual(got[1], {'vars': {}, 'mint_token': True, 'token_ttl': 3600})
        self.assertEqual(got[2], {'vars': {}, 'mint_token': True, 'token_ttl': 86400}, 'a lifetime that is not a number is a day')

    def test_the_box_is_cleared_once_a_token_was_made_and_not_before(self):
        got = self.run_js(self.OPEN + '''(async () => {
open('b1');
const out = {};
el('blueprint-render-mint').checked = true;
reply = { ok: false, error: 'no' }; await renderBlueprint(); out.afterError = el('blueprint-render-mint').checked;
reply = { ok: true, rendered: 'R', missing: [], filename: 'f' }; await renderBlueprint(); out.afterNoToken = el('blueprint-render-mint').checked;
reply = { ok: true, rendered: 'R', missing: [], filename: 'f', enroll_token: { expires: 1, max_uses: 1, prefix: 'abcdefgh' } }; await renderBlueprint();
out.afterToken = el('blueprint-render-mint').checked; out.toasts = toasts.slice();
console.log(JSON.stringify(out));
})();''')
        self.assertEqual((got['afterError'], got['afterNoToken'], got['afterToken']), (True, True, False))
        self.assertEqual([t for t in got['toasts'] if t[1] == 'success'], [['Enrollment token made for one host. Tick the box again to make another.', 'success']])


if __name__ == '__main__':
    unittest.main()
