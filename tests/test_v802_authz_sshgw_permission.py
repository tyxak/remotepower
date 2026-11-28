#!/usr/bin/env python3
"""8.0.2: reaching hosts through the SSH gateway has a permission of its own, `sshgw`, and `ssh` (the accounts and keys of a host) is not what a support role needs to connect.

One permission did two jobs. The gateway admitted a role that held `ssh` (`_user_may_reach`), and so did the host account handler (`POST /api/devices/<id>/user-action`: add, lock, unlock and delete
an account, add and revoke an authorized key, as root through the agent). The role editor said only "Manage host accounts and SSH keys". An administrator who followed the gateway guide and ticked
`ssh` so that a support role could connect also let that role plant its own key for any account, root included, on every host in its scope, which makes the gateway's promise ("the host's own sshd
decides who may log in") untrue for that role.

`sshgw` reaches hosts through the gateway and nothing else. A role that holds `ssh` keeps its gateway access (it could already put a key on the host, and a role saved before 8.0.2 works as it did).

What this holds, with real sessions through the real route table (`tests/real_stack.py`) and the gateway's own reach rule (`_user_may_reach`, which the gateway daemon asks for every connection):

* a role with `sshgw` only can connect, sees the gateway flag of an opted-in host, and gets 403 from the host account handler; a role with `ssh` only can do both; a viewer and an operator role with
  other permissions can do neither, and the reason the gateway gives names `sshgw`;
* the scope of the role still limits the hosts it reaches;
* a role saved with `sshgw` keeps it (the save used to drop a name it did not know), and an administrator holds it;
* the role editor has a checkbox for every permission the server knows, with a tooltip that is in the dictionary in six languages (the tooltip of `ssh` now says that it also reaches hosts through the gateway).
"""
import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402
from i18n_engine import LANGS, dict_rows, unchanged_by_engine  # noqa: E402

_ROOT = pathlib.Path(__file__).resolve().parent.parent
_HTML = (_ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')

_DRIVER = r'''
import json
cfg = get('CONFIG_FILE')
cfg['sshgw_enabled'] = True
put('CONFIG_FILE', cfg)
devs = get('DEVICES_FILE')
devs['web1']['sshgw_enabled'] = True
put('DEVICES_FILE', devs)
roles = get('ROLES_FILE')
roles['roles'] += [{'name': 'gw-only', 'permissions': ['sshgw'], 'scope': {'type': 'all'}},
                   {'name': 'acct-only', 'permissions': ['ssh'], 'scope': {'type': 'all'}},
                   {'name': 'gw-prod', 'permissions': ['sshgw'], 'scope': {'type': 'groups', 'values': ['prod']}}]
put('ROLES_FILE', roles)
for n, r in (('gwuser', 'gw-only'), ('acctuser', 'acct-only'), ('gwprod', 'gw-prod')):
    add_user(n, r)
    session(n)
users = get('USERS_FILE')
devs = get('DEVICES_FILE')
res = {}
for name in ('admin', 'gwuser', 'acctuser', 'gwprod', 'vera', 'olga', 'rita'):
    r = {}
    st, b = call('GET', '/api/sshgw/status', SESS[name])
    r['status_code'] = st
    r['can_connect'] = (b or {}).get('can_connect')
    st, rows = call('GET', '/api/devices', SESS[name])
    r['flag_web1'] = next((x.get('sshgw_enabled') for x in (rows or []) if x.get('id') == 'web1'), 'absent')
    st, b = call('POST', '/api/devices/web1/user-action', SESS[name], {'action': 'lock', 'username': 'bob'})
    r['user_action'] = st
    r['reach_web1'] = list(api.sshgw_handlers_mod._user_may_reach(name, users.get(name), devs['web1']))
    r['reach_db1'] = list(api.sshgw_handlers_mod._user_may_reach(name, users.get(name), devs['db1']))
    res[name] = r
out['res'] = res
# a role saved with the new permission keeps it
session('admin', stepped_up=True)
st, b = call('POST', '/api/roles', SESS['admin'], {'name': 'gw-new', 'permissions': ['sshgw', 'bogus'], 'scope': {'type': 'all'}})
out['create'] = {'status': st, 'body': b}
st, b = call('GET', '/api/roles', SESS['admin'])
out['listed'] = [r for r in ((b or {}).get('roles') or []) if r.get('name') == 'gw-new']
out['all_permissions'] = (b or {}).get('permissions')
'''


class TestTheGatewayHasAPermissionOfItsOwn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = real_stack.run(_DRIVER)
        cls.res = cls.out['res']

    def test_control_an_administrator_reaches_and_manages(self):
        r = self.res['admin']
        self.assertEqual((r['status_code'], r['can_connect']), (200, True))
        self.assertEqual(r['user_action'], 200)
        self.assertTrue(r['reach_web1'][0])

    def test_a_role_with_sshgw_only_connects_and_manages_no_account(self):
        for who in ('gwuser', 'gwprod'):
            r = self.res[who]
            self.assertTrue(r['can_connect'], who)
            self.assertTrue(r['reach_web1'][0], who)
            self.assertIs(r['flag_web1'], True, who + ' reads which hosts allow the gateway')
            self.assertEqual(r['user_action'], 403, who + ' would plant its own key on a host')

    def test_a_role_with_ssh_keeps_its_gateway_access_and_still_manages_accounts(self):
        r = self.res['acctuser']
        self.assertTrue(r['can_connect'])
        self.assertTrue(r['reach_web1'][0])
        self.assertIs(r['flag_web1'], True)
        self.assertEqual(r['user_action'], 200, 'the permission that manages accounts still does')

    def test_a_viewer_and_roles_with_other_permissions_do_neither_and_the_reason_names_sshgw(self):
        for who in ('vera', 'olga', 'rita'):
            r = self.res[who]
            self.assertEqual(r['status_code'], 200, who)
            self.assertFalse(r['can_connect'], who)
            self.assertFalse(r['reach_web1'][0], who)
            self.assertIn('sshgw', r['reach_web1'][1], who)
            self.assertNotIn(r['flag_web1'], (True,), who + ' never learns which hosts allow the gateway')
            self.assertEqual(r['user_action'], 403, who)

    def test_the_scope_of_the_role_still_limits_the_hosts(self):
        r = self.res['gwprod']
        self.assertTrue(r['reach_web1'][0], 'web1 is in the group prod')
        self.assertFalse(r['reach_db1'][0], 'db1 is in the group dev')
        self.assertIn('scope', r['reach_db1'][1])
        self.assertTrue(self.res['gwuser']['reach_db1'][0], 'a role of every host reaches both')

    def test_a_role_saved_with_sshgw_keeps_it_and_the_unknown_name_is_dropped(self):
        self.assertEqual(self.out['create']['status'], 200, self.out['create'])
        self.assertEqual(len(self.out['listed']), 1)
        self.assertEqual(self.out['listed'][0]['permissions'], ['sshgw'])

    def test_the_server_lists_the_permission(self):
        self.assertIn('sshgw', self.out['all_permissions'])
        self.assertIn('ssh', self.out['all_permissions'])


class TestTheRoleEditorOffersEveryPermission(unittest.TestCase):
    TITLES = ('Manage host accounts and SSH keys. Also reaches hosts through the SSH gateway.',
              'Reach hosts through the SSH gateway with your own key. Does not manage accounts or keys on hosts.')

    def test_every_permission_of_the_server_has_a_checkbox_in_the_editor(self):
        src = (_ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8')
        m = re.search(r'^_RBAC_PERMS = \((.*?)\)', src, re.S | re.M)
        self.assertIsNotNone(m)
        perms = re.findall(r"'([a-z]+)'", re.sub(r'#.*', '', m.group(1)))
        self.assertGreaterEqual(len(perms), 12, 'the permission list was read: %r' % perms)
        boxes = set(re.findall(r'class="role-perm" value="([a-z]+)"', _HTML))
        self.assertEqual(sorted(set(perms) - boxes), [], 'a permission the server knows that the role editor cannot tick')
        self.assertEqual(sorted(boxes - set(perms)), [], 'a checkbox for a permission the server does not know (the save drops it)')

    def test_the_two_tooltips_are_on_the_two_checkboxes(self):
        ssh = re.search(r'<label[^>]*title="([^"]*)"[^>]*><input type="checkbox" class="role-perm" value="ssh">', _HTML)
        gw = re.search(r'<label[^>]*title="([^"]*)"[^>]*><input type="checkbox" class="role-perm" value="sshgw">', _HTML)
        self.assertEqual(ssh.group(1), self.TITLES[0])
        self.assertEqual(gw.group(1), self.TITLES[1])

    def test_the_tooltips_and_the_gateway_note_are_in_the_dictionary_in_six_languages(self):
        rows = dict_rows()
        note = 'Your role has neither the sshgw nor the ssh permission, so the gateway will refuse your connections.'
        for text in self.TITLES + (note,):
            self.assertEqual(rows.get(text), set(LANGS), text)

    def test_the_real_engine_translates_them_in_every_language(self):
        note = 'Your role has neither the sshgw nor the ssh permission, so the gateway will refuse your connections.'
        unchanged = unchanged_by_engine(list(self.TITLES) + [note])
        if unchanged is None:
            self.skipTest('node is not installed')
        self.assertEqual({lang: v for lang, v in unchanged.items() if v}, {}, 'a language in which a sentence comes back in English')

    def test_the_gateway_page_says_which_permissions_open_it(self):
        js = (_ROOT / 'server' / 'html' / 'static' / 'js' / 'app-sshgw.js').read_text(encoding='utf-8')
        self.assertIn('Your role has neither the sshgw nor the ssh permission, so the gateway will refuse your connections.', js)
        self.assertNotIn('Your role does not have the ssh permission', js)


if __name__ == '__main__':
    unittest.main()
