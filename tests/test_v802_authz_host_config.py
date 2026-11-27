#!/usr/bin/env python3
"""8.0.2: the text of a host's configuration is read by administrators, not by every signed-in role.

The host configuration holds what a host really has and what an administrator wants it to have: repository lines with the credentials in their URLs, a netplan file with the passwords of its wireless
networks, sudoers, cron and the account list. `GET /api/devices/<id>/host-config` and `.../host-config/current` asked for a signed-in user and no more, so a viewer, an auditor, a finance account, a
custom role without the administrator flag and a role limited to one group read the text of every host their scope shows (the export did too: it is masked by its own change). The editor and the
drawer's configuration card keep working: both reads still answer 200 with the verdict (which sections drift, when the state was collected), and `redacted` says the text was left out.

What this holds, with real sessions through the real route table (`tests/real_stack.py`):

* the operator and the administrator of the host's own tenant read the text of both sections (the control: the instrument sees the marker);
* a viewer, a custom role (patch and command rights) and a role limited to the group of the host get 200, the drift verdict, `redacted: true` and no text, from both routes;
* a user of another tenant is answered "host not found", as before;
* the ratchet: every function that reads the stored configuration of a host is classified, and the two editor reads name the one helper.
"""
import ast
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_CGI = real_stack.CGI

_DRIVER = r'''
MARK = 'sup3rsecret'
text = 'deb https://deploy:%s@repo.example.com/debian stable main' % MARK
net = 'wifis: {wlan0: {access-points: {corp: {password: "%s"}}}}' % MARK
api.HOST_CONFIG_CURRENT_DIR.mkdir(exist_ok=True)
for dev in ('web1', 'acme1'):
    st, b = call('PUT', '/api/devices/%s/host-config' % dev, SESS['admin'] if dev == 'web1' else SESS['alice'], {'repos': text})
    out['saved_' + dev] = st
    api.save(api.HOST_CONFIG_CURRENT_DIR / ('%s.json' % dev), {'current': {'repos': text, 'netplan': net}, 'collected_at': now})
    api._invalidate_load_cache(api.HOST_CONFIG_CURRENT_DIR / ('%s.json' % dev))
# the verdict a viewer may read: the host drifts in its repos section
devs = get('DEVICES_FILE')
devs['web1'].setdefault('host_config', {})['drift'] = {'sections': ['repos'], 'checked_at': now, 'clean': False}
put('DEVICES_FILE', devs)
who = {'operator': ('web1', SESS['admin']), 'tenant_admin_own_host': ('acme1', SESS['alice']), 'viewer': ('web1', SESS['vera']), 'custom_role_ops': ('web1', SESS['olga']),
       'role_limited_to_prod': ('web1', SESS['rita']), 'tenant_admin_other_host': ('web1', SESS['alice'])}
res = {}
for name, (dev, tok) in who.items():
    r = {}
    for key, path in (('get', '/api/devices/%s/host-config' % dev), ('current', '/api/devices/%s/host-config/current' % dev)):
        api._LOAD_CACHE.clear()
        resp = client.open(path, method='GET', headers={'X-Token': tok}, environ_overrides={'REMOTE_ADDR': '203.0.113.5'})
        raw = resp.get_data(as_text=True)
        try:
            body = __import__('json').loads(raw)
        except ValueError:
            body = {}
        r[key] = {'status': resp.status_code, 'marker': MARK in raw, 'redacted': (body or {}).get('redacted'), 'drift': ((body or {}).get('drift') or {}).get('sections'),
                  'collected': (body or {}).get('current_collected_at') is not None}
    res[name] = r
out['res'] = res
'''


class TestTheTextOfAHostConfigurationIsTheAdministrators(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = real_stack.run(_DRIVER)
        cls.res = cls.out['res']

    def test_the_instrument_sees_the_marker(self):
        """Control: both administrators read the text of both sections, so an answer without it is the redaction."""
        self.assertEqual((self.out['saved_web1'], self.out['saved_acme1']), (200, 200))
        for who in ('operator', 'tenant_admin_own_host'):
            for key in ('get', 'current'):
                r = self.res[who][key]
                self.assertEqual((r['status'], r['marker'], r['redacted']), (200, True, False), (who, key))

    def test_a_viewer_a_custom_role_and_a_group_role_read_no_text_from_either_route(self):
        for who in ('viewer', 'custom_role_ops', 'role_limited_to_prod'):
            for key in ('get', 'current'):
                r = self.res[who][key]
                self.assertEqual(r['status'], 200, (who, key))
                self.assertFalse(r['marker'], (who, key, 'the text of the host configuration reached a role that is not an administrator'))
                self.assertTrue(r['redacted'], (who, key))

    def test_they_still_read_the_verdict(self):
        for who in ('viewer', 'custom_role_ops', 'role_limited_to_prod'):
            self.assertEqual(self.res[who]['get']['drift'], ['repos'], who)
            self.assertTrue(self.res[who]['current']['collected'], who)

    def test_a_user_of_another_tenant_is_answered_host_not_found(self):
        for key in ('get', 'current'):
            r = self.res['tenant_admin_other_host'][key]
            self.assertEqual((r['status'], r['marker']), (404, False), key)


# every function of the server that reads or writes the stored configuration of a host (the per-host folder or the `host_config` key), and why it may
EDITOR_READS = ('handle_device_host_config_get', 'handle_device_host_config_current')
LISTED = {
    'handle_host_config_export': 'the fleet export: its text is masked by the secret helper in its own change (the editor reads above keep the raw text, since the editor copies it into the desired state)',
    'handle_device_host_config_put': 'a write: administrators only (require_admin_auth)',
    '_ingest_host_config_current': 'the agent channel: what the host itself reports, stored under the host\'s own token',
    'handle_heartbeat': 'the agent channel: the desired state goes back to the host that owns it',
    '_purge_device': 'a delete: the host and what is stored about it go together',
    '_iac_collect_server_side': 'the infrastructure-as-code export: its answer goes through `_iac_mask_secrets` (secret_mask.py)',
}


def readers():
    tree = ast.parse((_CGI / 'api.py').read_text(encoding='utf-8'))
    out = set()
    for fn in ast.walk(tree):
        if isinstance(fn, ast.FunctionDef):
            names = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)}
            consts = {n.value for n in ast.walk(fn) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
            if 'HOST_CONFIG_CURRENT_DIR' in names or 'host_config' in consts:
                out.add(fn.name)
    return out, {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}


class TestEveryReaderOfAHostConfigurationIsClassified(unittest.TestCase):
    def test_every_function_has_a_decision(self):
        found, _fns = readers()
        undecided = sorted(found - set(EDITOR_READS) - set(LISTED))
        print('\nfunctions that touch the stored configuration of a host: %d (%d editor reads that ask the helper, %d listed with a reason)' % (
            len(found), len(found & set(EDITOR_READS)), len(found & set(LISTED))), file=sys.stderr)
        self.assertEqual(undecided, [], 'a function reads the text of a host\'s configuration: it must give it to administrators only (`_host_config_text_for_caller`) or be listed with the reason')
        for name in list(EDITOR_READS) + list(LISTED):
            self.assertIn(name, found, f'{name} no longer touches the stored configuration: remove it from the list')

    def test_the_editor_reads_name_the_helper(self):
        _found, fns = readers()
        for name in EDITOR_READS:
            names = {n.id for n in ast.walk(fns[name]) if isinstance(n, ast.Name)}
            self.assertIn('_host_config_text_for_caller', names, name)


if __name__ == '__main__':
    unittest.main()
