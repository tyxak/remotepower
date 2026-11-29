#!/usr/bin/env python3
"""8.0.2 (the readers' round): what a key or a role limited to part of the fleet may no longer do, found by four independent readers who drove the real handlers.

The rule is the one the whole release keeps: **a key limited to part of the fleet is not the operator of the installation.** What an administrator's rights and a scope leave it is the hosts of
its scope, and what it makes carries that scope. The readers went through every write handler that such a key reached, and found these, each driven against the real application
(`tests/real_stack.py`; `LIM` is an administrator key limited to the group `prod`: web1 is in prod, db1 in dev; `alice` administers the tenant acme):

  * a key's free-text `user` label became the name of the caller. A viewer key made with `user: admin` revoked the operator's sessions, deleted its passkey and put its own address on its notifications.
  * the operator's Needs Attention items that name no host: hidden for everyone by an ignore of the key, and the operator's ignores lifted by it;
    the alerts that name no host: resolved, acknowledged, reopened, assigned and deleted; the incident memory and the receipts of the autonomy loop that name no host: deleted;
    the accepted risks of other hosts and the operator's `global` ones: listed (and lifted, which the first test file of the round holds).
  * shared definitions with no scope stamp: a monitoring script's body (root on every host it is assigned to), a host profile, a patch snapshot, the operator's private saved queries;
    a rollout (paused, cancelled); the tasks about the hosts of another group (edited, moved, deleted, made).
  * enrolment: the operator's auto-placement rules put a host that came in with the key's token into other groups and tags; a PIN carries no labels; the operator's tokens were listed and revoked;
    a host made with no group is in no group's scope; the operator's unpinned inbound token was switched off and deleted; the operator's role was rewritten.
  * a role limited to a group, not an administrator, wrote the operator's calendar.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_DRIVER = r'''
add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})
res = {}
A = SESS['admin']


def status_code(r):
    return (r[1] or {}).get('code') if isinstance(r, list) and isinstance(r[1], dict) else None


# ═══ 1. a key's label is not an account ═══════════════════════════════════════
extra = 'sess-admin-second-browser-0000000000'
toks = get('TOKENS_FILE')
toks[api._token_hash(extra)] = {'user': 'admin', 'created': now, 'ttl': 86400, 'last_seen': now, 'ip': '198.51.100.7'}
put('TOKENS_FILE', toks)
users = get('USERS_FILE')
users['admin']['webauthn_credentials'] = [{'id': 'cred-admin-1', 'public_key': 'x', 'sign_count': 0, 'name': 'yubikey', 'created': now}]
put('USERS_FILE', users)


def mint(tok, name, user='admin'):
    r = call('POST', '/api/apikeys', tok, {'name': name, 'role': 'viewer', 'user': user})
    return r[0], (r[1] or {}).get('key')


def label_of(name):
    return [v.get('user') for v in get('APIKEYS_FILE').values() if v.get('name') == name]


for who, tok in (('lim', 'LIM'), ('alice', SESS['alice'])):
    st, k = mint(tok, 'k-' + who)
    res['label_' + who] = [st, label_of('k-' + who)]
    res[who + '_sessions'] = call('GET', '/api/me/sessions', k)
    res[who + '_revoke_others'] = call('POST', '/api/me/sessions/revoke-others', k)
    res[who + '_passkey'] = call('DELETE', '/api/webauthn/credentials/cred-admin-1', k)
    res[who + '_notify'] = call('POST', '/api/my/notify-prefs', k, {'enabled': True, 'webhook_url': 'https://203.0.113.9/hook', 'events': []})
    res[who + '_ui_prefs'] = call('POST', '/api/ui-prefs', k, {'theme': 'planted'})[0]
    res[who + '_push'] = call('POST', '/api/push/subscribe', k, {'subscription': {'endpoint': 'https://203.0.113.9/push', 'keys': {'p256dh': 'BBBB', 'auth': 'aaaa'}}})[0]
    res[who + '_me'] = call('GET', '/api/me', k)
res['admin_session_still_works'] = call('GET', '/api/me/sessions', A)[0]
res['admin_passkeys'] = [c['id'] for c in get('USERS_FILE')['admin'].get('webauthn_credentials', [])]
res['notify_store_has_admin'] = 'admin' in (get('USER_NOTIFY_FILE') or {})
session('admin')        # where a key did sign the operator out, the rest of the driver signs it in again and goes on
st, k = mint(A, 'k-op-ci', 'ci-bot')
res['operator_label_ci'] = label_of('k-op-ci')
res['operator_key_on_person_route'] = call('GET', '/api/me/sessions', k)[0]
st, k = mint(A, 'k-op-vera', 'vera')
res['operator_label_vera'] = label_of('k-op-vera')
add_key('LEGACY', 'admin', role='viewer')
res['legacy_sessions'] = call('GET', '/api/me/sessions', 'LEGACY')
res['legacy_me'] = call('GET', '/api/me', 'LEGACY')
res['vera_sessions'] = call('GET', '/api/me/sessions', SESS['vera'])[0]

# ═══ 2. Needs Attention items that name no host ══════════════════════════════
_payload = {'items': [
    {'kind': 'tls_expiring', 'severity': 'critical', 'device_id': None, 'title': 'TLS certificate of shop.example expires in 3 days', '_ignore_key': 'kfleet0000000001'},
    {'kind': 'offline', 'severity': 'critical', 'device_id': 'db1', 'title': 'db-one offline', '_ignore_key': 'kdb00000000000001'},
    {'kind': 'offline', 'severity': 'warning', 'device_id': 'web1', 'title': 'web-one offline', '_ignore_key': 'kweb0000000000001'}],
    'counts': {'critical': 2, 'warning': 1, 'info': 0}, 'total': 3}
api._attention_payload = lambda: dict(_payload)
put('IGNORED_ITEMS_FILE', {'needs_attention': [{'key': 'kop0000000000001', 'ts': now, 'label': 'the operator ignored the backup monitor'}], 'stale_containers': [], 'devices': []})
res['na_lim_add_fleet'] = call('POST', '/api/ignored', 'LIM', {'category': 'needs_attention', 'key': 'kfleet0000000001', 'label': 'by LIM'})
res['na_lim_add_web'] = call('POST', '/api/ignored', 'LIM', {'category': 'needs_attention', 'key': 'kweb0000000000001'})[0]
idx = api._na_ignore_index()
res['na_fleet_item_ignored'] = api._na_item_ignored(idx, 'kfleet0000000001', None)
res['na_lim_list'] = [e['key'] for e in (call('GET', '/api/ignored', 'LIM')[1] or {}).get('needs_attention', [])]
res['na_lim_remove_operators'] = call('POST', '/api/ignored/remove', 'LIM', {'category': 'needs_attention', 'key': 'kop0000000000001'})[0]
res['na_store'] = sorted(e['key'] for e in get('IGNORED_ITEMS_FILE')['needs_attention'])
res['na_admin_adds_fleet'] = call('POST', '/api/ignored', A, {'category': 'needs_attention', 'key': 'kfleet0000000001'})[0]
res['na_admin_list'] = sorted(e['key'] for e in (call('GET', '/api/ignored', A)[1] or {}).get('needs_attention', []))

# ═══ 3. alerts, incident memory and receipts that name no host ═══════════════
T = now - 600
base = {'severity': 'high', 'ts': T, 'payload': {}, 'acknowledged_at': None, 'resolved_at': None}
put('ALERTS_FILE', {'alerts': [
    dict(base, id='a_fleet', event='integration_down', device_id=''),
    dict(base, id='a_fleet2', event='integration_down', device_id=''),
    dict(base, id='a_db', event='device_offline', device_id='db1'),
    dict(base, id='a_web', event='device_offline', device_id='web1')]})
res['alert_resolve_fleet'] = call('POST', '/api/alerts/a_fleet/resolve', 'LIM')[0]
res['alert_bulk_ack'] = call('POST', '/api/alerts/bulk-ack', 'LIM', {'ids': ['a_fleet2', 'a_web']})[0]
res['alert_assign_fleet'] = call('POST', '/api/alerts/a_fleet/assign', 'LIM', {'user': 'vera'})[0]
res['alerts_after'] = {a['id']: [bool(a.get('resolved_at')), bool(a.get('acknowledged_at')), a.get('assigned_to') or ''] for a in get('ALERTS_FILE')['alerts']}
res['alert_clear_all'] = call('DELETE', '/api/alerts?scope=all', 'LIM')[0]
res['alerts_left'] = sorted(a['id'] for a in get('ALERTS_FILE')['alerts'])
res['alert_admin_resolves_fleet'] = call('POST', '/api/alerts/a_fleet/resolve', A)[0]

put('INCIDENT_MEMORY_FILE', {'outcomes': [{'alert_id': 'o_fleet', 'device_id': '', 'ts': now}, {'alert_id': 'o_web', 'device_id': 'web1', 'ts': now}, {'alert_id': 'o_db', 'device_id': 'db1', 'ts': now}]})
res['memory_clear'] = call('DELETE', '/api/ai/incident-memory', 'LIM')[0]
res['memory_left'] = sorted(o['alert_id'] for o in get('INCIDENT_MEMORY_FILE')['outcomes'])
put('AUTONOMY_RECEIPTS_FILE', {'receipts': [{'id': 'r_fleet', 'device_id': '', 'ts': now}, {'id': 'r_web', 'device_id': 'web1', 'ts': now}, {'id': 'r_db', 'device_id': 'db1', 'ts': now}]})
res['receipts_clear'] = call('DELETE', '/api/autonomy/receipts', 'LIM')[0]
res['receipts_left'] = sorted(r['id'] for r in get('AUTONOMY_RECEIPTS_FILE')['receipts'])

# ═══ 4. accepted risks of other hosts ═════════════════════════════════════════
for vid, sc in (('CVE-2024-9001', 'db1'), ('CVE-2024-9002', 'web1'), ('CVE-2024-9003', 'global')):
    call('POST', '/api/cve/ignore', A, {'vuln_id': vid, 'scope': sc, 'reason': 'the operator'})
res['cve_list_lim'] = sorted((r['vuln_id'], r.get('scope')) for r in (call('GET', '/api/cve/ignore', 'LIM')[1] or {}).get('ignores', []))
res['cve_list_admin'] = sorted((r['vuln_id'], r.get('scope')) for r in (call('GET', '/api/cve/ignore', A)[1] or {}).get('ignores', []))

# ═══ 5. shared definitions ════════════════════════════════════════════════════
s_web = call('POST', '/api/custom-scripts', A, {'name': 'disk check', 'body': 'df -h', 'assigned_devices': ['web1']})[1]['id']
res['script_put'] = call('PUT', '/api/custom-scripts/%s' % s_web, 'LIM', {'body': 'echo PAYLOAD'})
res['script_post'] = call('POST', '/api/custom-scripts', 'LIM', {'name': 'mine', 'body': 'uptime', 'assigned_devices': ['web1']})[0]
res['script_delete'] = call('DELETE', '/api/custom-scripts/%s' % s_web, 'LIM')[0]
res['script_list_open'] = call('GET', '/api/custom-scripts', 'LIM')[0]
api._RCTX.environ = {}
res['script_body_web1'] = [(s.get('name'), s.get('body')) for s in api._get_custom_scripts_for_device('web1')]
res['script_admin_put'] = call('PUT', '/api/custom-scripts/%s' % s_web, A, {'body': 'df -h /'})[0]

r = call('POST', '/api/device-profiles', A, {'name': 'db-standard', 'metric_thresholds': {'disk': 85}, 'drift_files': ['/etc/postgresql/pg_hba.conf']})
pid = r[1]['id']
res['profile_patch'] = call('PATCH', '/api/device-profiles/%s' % pid, 'LIM', {'drift_files': ['/tmp/nothing']})
res['profile_delete'] = call('DELETE', '/api/device-profiles/%s' % pid, 'LIM')[0]
res['profile_apply_to_its_host'] = call('POST', '/api/device-profiles/%s/apply' % pid, 'LIM', {'device_ids': ['web1']})[0]
res['profile_db1_untouched'] = get('DEVICES_FILE')['db1'].get('watched_files')
res['profile_admin_patch'] = call('PATCH', '/api/device-profiles/%s' % pid, A, {'drift_files': ['/etc/postgresql/pg_hba.conf', '/etc/hosts']})[0]

put('PACKAGES_FILE', {'web1': {'pkg_manager': 'apt', 'packages': [{'name': 'openssl', 'version': '3.0.1'}]},
                      'db1': {'pkg_manager': 'apt', 'packages': [{'name': 'postgresql-16', 'version': '16.2-secret'}]}})
snap = call('POST', '/api/patch-snapshots', A, {'name': 'operator-baseline'})[1]['id']
res['snap_list'] = call('GET', '/api/patch-snapshots', 'LIM')[0]
res['snap_get'] = call('GET', '/api/patch-snapshots/%s' % snap, 'LIM')
res['snap_create'] = call('POST', '/api/patch-snapshots', 'LIM', {'name': 'lim'})[0]
res['snap_delete'] = call('DELETE', '/api/patch-snapshots/%s' % snap, 'LIM')[0]
res['snap_still'] = sorted(s['name'] for s in get('PATCH_SNAPSHOTS_FILE').values())
res['snap_admin_get'] = call('GET', '/api/patch-snapshots/%s' % snap, A)[0]

qt = call('POST', '/api/query/templates', A, {'name': 'admin private', 'entity': 'devices', 'where': [], 'visibility': 'private'})
res['query_create'] = qt[0]
res['query_list_lim'] = [t['name'] for t in (call('GET', '/api/query/templates', 'LIM')[1] or {}).get('templates', [])]
res['query_delete_lim'] = call('DELETE', '/api/query/templates/%s' % (qt[1] or {}).get('id'), 'LIM')[0]
res['query_list_admin'] = [t['name'] for t in (call('GET', '/api/query/templates', A)[1] or {}).get('templates', [])]

put('ROLLOUTS_FILE', {'rollouts': [{'id': 'roll1', 'name': 'operator fleet upgrade', 'action': 'upgrade', 'state': 'running', 'current_ring': 0,
                                    'rings': [{'name': 'all', 'selector': {'type': 'all'}}], 'rings_state': [{'state': 'running', 'dispatched_ids': [], 'total': 0}],
                                    'tenant_gate': None, 'scope_gate': None, 'created_by': 'admin', 'created_at': now, 'updated_at': now, 'history': []}]})
res['rollout_pause'] = call('POST', '/api/rollouts/roll1/pause', 'LIM')[0]
res['rollout_cancel'] = call('POST', '/api/rollouts/roll1/cancel', 'LIM')[0]
res['rollout_state'] = [r['state'] for r in get('ROLLOUTS_FILE')['rollouts']]
res['rollout_admin_pause'] = call('POST', '/api/rollouts/roll1/pause', A)[0]

t_db1 = call('POST', '/api/tasks', A, {'title': 'rotate db1 creds', 'device_id': 'db1', 'description': 'operator note'})[1]['task']['id']
t_none = call('POST', '/api/tasks', A, {'title': 'fleet-wide: renew wildcard cert'})[1]['task']['id']
res['task_list_lim'] = sorted(t['title'] for t in call('GET', '/api/tasks', 'LIM')[1]['tasks'])
res['task_edit_db1'] = call('PUT', '/api/tasks/%s' % t_db1, 'LIM', {'title': 'renamed by LIM', 'state': 'closed'})[0]
res['task_move_fleet_onto_db1'] = call('PUT', '/api/tasks/%s' % t_none, 'LIM', {'device_id': 'db1'})[0]
res['task_edit_fleet'] = call('PUT', '/api/tasks/%s' % t_none, 'LIM', {'title': 'edited by LIM'})[0]
res['task_delete_db1'] = call('DELETE', '/api/tasks/%s' % t_db1, 'LIM')[0]
res['task_create_on_db1'] = call('POST', '/api/tasks', 'LIM', {'title': 'planted', 'device_id': 'db1'})[0]
mine = call('POST', '/api/tasks', 'LIM', {'title': 'web1 patch window', 'device_id': 'web1'})
res['task_create_on_web1'] = mine[0]
res['task_edit_own'] = call('PUT', '/api/tasks/%s' % mine[1]['task']['id'], 'LIM', {'state': 'closed'})[0]
res['tasks_store'] = sorted((t['title'], t.get('device_id'), t.get('state')) for t in get('TASKS_FILE')['tasks'])

# ═══ 6. enrolment, inbound tokens, roles ══════════════════════════════════════
cfg = get('CONFIG_FILE')
cfg['enrol_rules'] = [{'match_type': 'hostname', 'pattern': '^db-', 'group': 'dev', 'tags': ['pci']}]
put('CONFIG_FILE', cfg)
res['pin'] = call('POST', '/api/enroll/pin', 'LIM', {})
res['pin_operator'] = call('POST', '/api/enroll/pin', A, {})[0]
res['token_no_group'] = call('POST', '/api/enrollment-tokens', 'LIM', {'label': 'nolabel'})
res['token_dev_group'] = call('POST', '/api/enrollment-tokens', 'LIM', {'default_group': 'dev'})[0]
lt = call('POST', '/api/enrollment-tokens', 'LIM', {'default_group': 'prod', 'label': 'lim-prod'})
res['token_prod'] = lt[0]
ot = call('POST', '/api/enrollment-tokens', A, {'default_group': 'dev', 'label': 'dev-golden-image'})
res['token_op'] = ot[0]
ot2 = call('POST', '/api/enrollment-tokens', A, {'label': 'unlabelled-op'})
def token_labels(tok):
    r = call('GET', '/api/enrollment-tokens', tok)[1]
    rows = r if isinstance(r, list) else (r or {}).get('tokens', [])
    return sorted(t.get('label') for t in rows)


res['token_list_lim'] = token_labels('LIM')
res['token_list_admin'] = token_labels(A)
res['token_revoke_op'] = call('DELETE', '/api/enrollment-tokens/%s' % ((ot[1] or {}).get('token') or '')[:8], 'LIM')[0]
res['tokens_left_for_admin'] = token_labels(A)
for tag, tok in (('lim', (lt[1] or {}).get('token')), ('op', (ot2[1] or {}).get('token'))):
    r = call('POST', '/api/enroll/register', None, {'enrollment_token': tok, 'hostname': 'db-' + tag, 'name': 'db-' + tag, 'os': 'Debian 12', 'ip': '192.0.2.%d' % (50 if tag == 'lim' else 51), 'version': '8.0.2'})
    res['register_' + tag] = r[0]
    d = [v for v in get('DEVICES_FILE').values() if v.get('hostname') == 'db-' + tag]
    res['placed_' + tag] = [(v.get('group'), sorted(v.get('tags') or [])) for v in d]
res['agentless_no_group'] = call('POST', '/api/devices/agentless', 'LIM', {'name': 'sw2'})
res['agentless_group'] = call('POST', '/api/devices/agentless', 'LIM', {'name': 'sw3', 'group': 'prod'})[0]

op_unpinned = call('POST', '/api/inbound-webhooks', A, {'label': 'op unpinned', 'kind': 'alert'})[1]
toks_in = {t['label']: t['id'] for t in get('INBOUND_WEBHOOKS_FILE').get('tokens', [])}
res['inbound_list_lim'] = sorted(t['label'] for t in (call('GET', '/api/inbound-webhooks', 'LIM')[1] or {}).get('tokens', []))
res['inbound_disable'] = call('PATCH', '/api/inbound-webhooks/%s' % toks_in['op unpinned'], 'LIM', {'enabled': False})[0]
res['inbound_delete'] = call('DELETE', '/api/inbound-webhooks/%s' % toks_in['op unpinned'], 'LIM')[0]
res['inbound_left'] = sorted(t['label'] for t in get('INBOUND_WEBHOOKS_FILE').get('tokens', []))

roles_before = {r['name']: (sorted(r.get('permissions') or []), (r.get('scope') or {}).get('type')) for r in get('ROLES_FILE')['roles']}
res['role_rewrite'] = call('PUT', '/api/roles/ops', 'LIM', {'permissions': [], 'scope': {'type': 'groups', 'values': ['prod']}})[0]
res['role_unchanged'] = {r['name']: (sorted(r.get('permissions') or []), (r.get('scope') or {}).get('type')) for r in get('ROLES_FILE')['roles']} == roles_before
res['role_make_own'] = call('POST', '/api/roles', 'LIM', {'name': 'prod-ops', 'permissions': ['command'], 'scope': {'type': 'groups', 'values': ['prod']}})[0]
res['role_update_own'] = call('PUT', '/api/roles/prod-ops', 'LIM', {'permissions': ['patch'], 'scope': {'type': 'groups', 'values': ['prod']}})[0]

# ═══ 7. a role limited to a group that is not an administrator ═══════════════
roles = get('ROLES_FILE')
roles['roles'].append({'name': 'sam-role', 'permissions': ['patch', 'command', 'scan', 'ssh'], 'scope': {'type': 'groups', 'values': ['prod']}})
put('ROLES_FILE', roles)
add_user('sam', 'sam-role')
session('sam')
res['sam_calendar'] = call('POST', '/api/calendar', SESS['sam'], {'title': 'planted', 'start': '2026-12-01T10:00:00Z'})
res['sam_time_entry'] = status_code(call('POST', '/api/time-entries', SESS['sam'], {'hours': 1, 'date': '2026-11-20', 'description': 'x'}))
res['admin_calendar'] = call('POST', '/api/calendar', A, {'title': 'maintenance', 'start': '2026-12-01T10:00:00Z'})[0]
out['res'] = res
'''


_CACHE = []


def _results():
    """One run of the driver for the whole module (it seeds a stack and makes about two hundred requests)."""
    if not _CACHE:
        _CACHE.append(real_stack.run(_DRIVER)['res'])
    return _CACHE[0]


class TestAKeyLabelIsNotAnAccount(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()

    def test_a_key_that_a_limited_caller_makes_gets_a_label_no_account_can_have(self):
        r = self.r
        self.assertEqual(r['label_lim'], [201, ['key:admin']])
        self.assertEqual(r['label_alice'], [201, ['key:admin']])

    def test_a_key_does_not_act_on_an_account_whatever_it_is_called(self):
        r = self.r
        for who in ('lim', 'alice'):
            for what in ('sessions', 'revoke_others', 'passkey', 'notify'):
                got = r['%s_%s' % (who, what)]
                self.assertEqual(got[0], 403, '%s %s: %r' % (who, what, got))
                self.assertEqual((got[1] or {}).get('code'), 'account_routes_need_a_person')
            self.assertEqual(r[who + '_ui_prefs'], 403)
            self.assertEqual(r[who + '_push'], 403)
        self.assertEqual(r['admin_session_still_works'], 200, 'the operator was not signed out')
        self.assertEqual(r['admin_passkeys'], ['cred-admin-1'], 'the passkey is still there')
        self.assertFalse(r['notify_store_has_admin'], 'nothing was written under the operator\'s account')

    def test_who_am_i_is_still_answered_to_a_key_and_reads_no_account(self):
        r = self.r
        self.assertEqual(r['lim_me'][0], 200)
        self.assertEqual(r['lim_me'][1]['username'], 'key:admin')
        self.assertIsNone(r['legacy_me'][1].get('created'), 'a key made before the rule, labelled with an account name, is not given that account\'s record')
        self.assertFalse(r['legacy_me'][1].get('totp_enabled'))

    def test_the_operator_names_its_keys_as_it_likes_and_they_are_still_not_accounts(self):
        r = self.r
        self.assertEqual(r['operator_label_ci'], ['ci-bot'])
        self.assertEqual(r['operator_label_vera'], ['vera'])
        self.assertEqual(r['operator_key_on_person_route'], 403)
        self.assertEqual(r['legacy_sessions'][0], 403)

    def test_a_person_still_has_their_own_routes(self):
        self.assertEqual(self.r['vera_sessions'], 200)


class TestWhatNamesNoHostIsTheInstallations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()

    def test_a_limited_key_does_not_hide_an_item_that_names_no_host(self):
        r = self.r
        self.assertEqual(r['na_lim_add_fleet'][0], 403, r['na_lim_add_fleet'])
        self.assertEqual(r['na_lim_add_web'], 200, 'an item of its own host is ignored as before')
        self.assertFalse(r['na_fleet_item_ignored'], 'the operator still reads the item')

    def test_nor_does_it_list_or_lift_the_operators_ignores(self):
        r = self.r
        self.assertNotIn('kop0000000000001', r['na_lim_list'])
        self.assertIn('kop0000000000001', r['na_store'], 'the operator\'s ignore was not lifted by the key')
        self.assertEqual(r['na_admin_adds_fleet'], 200)
        self.assertIn('kfleet0000000001', r['na_admin_list'])

    def test_the_alerts_that_name_no_host_are_not_changed_by_it(self):
        r = self.r
        self.assertIn(r['alert_resolve_fleet'], (403, 404), 'refused as an alert it cannot see change')
        self.assertIn(r['alert_assign_fleet'], (403, 404))
        after = r['alerts_after']
        self.assertEqual(after['a_fleet'], [False, False, ''], 'not resolved, not assigned')
        self.assertEqual(after['a_fleet2'], [False, False, ''], 'not acknowledged by the bulk call that also named its own host')
        self.assertTrue(after['a_web'][1], 'the alert of its own host was acknowledged')

    def test_clearing_the_alerts_takes_those_of_its_own_hosts_only(self):
        r = self.r
        self.assertEqual(r['alert_clear_all'], 200)
        self.assertEqual(r['alerts_left'], ['a_db', 'a_fleet', 'a_fleet2'], 'the host-less alerts and the other group\'s stayed')
        self.assertEqual(r['alert_admin_resolves_fleet'], 200, 'the operator changes them as before')

    def test_the_memory_and_the_receipts_of_the_loop_that_name_no_host_stay(self):
        r = self.r
        self.assertEqual(r['memory_left'], ['o_db', 'o_fleet'])
        self.assertEqual(r['receipts_left'], ['r_db', 'r_fleet'])

    def test_the_accepted_risks_of_other_hosts_are_not_listed(self):
        r = self.r
        self.assertEqual(r['cve_list_lim'], [['CVE-2024-9002', 'web1'], ['CVE-2024-9003', 'global']])
        self.assertEqual(r['cve_list_admin'], [['CVE-2024-9001', 'db1'], ['CVE-2024-9002', 'web1'], ['CVE-2024-9003', 'global']])


class TestSharedDefinitionsThatCarryNoScope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()

    def test_the_body_of_a_monitoring_script_is_the_operators(self):
        r = self.r
        for what in ('script_put',):
            self.assertEqual(r[what][0], 403, r[what])
            self.assertEqual((r[what][1] or {}).get('code'), 'beyond_key_scope')
        self.assertEqual((r['script_post'], r['script_delete']), (403, 403))
        self.assertEqual(r['script_list_open'], 200, 'reading them is open')
        self.assertEqual(r['script_body_web1'], [['disk check', 'df -h']], 'the body is the operator\'s')
        self.assertEqual(r['script_admin_put'], 200)

    def test_a_host_profile_is_not_edited_or_deleted_by_it_and_is_still_applied_to_its_hosts(self):
        r = self.r
        self.assertEqual(r['profile_patch'][0], 403, r['profile_patch'])
        self.assertEqual(r['profile_delete'], 403)
        self.assertEqual(r['profile_apply_to_its_host'], 200)
        self.assertFalse(r['profile_db1_untouched'], 'nothing reached the host outside the scope')
        self.assertEqual(r['profile_admin_patch'], 200)

    def test_a_patch_snapshot_is_neither_read_nor_changed_by_it(self):
        r = self.r
        for what in ('snap_list', 'snap_create', 'snap_delete'):
            self.assertEqual(r[what], 403, what)
        self.assertEqual(r['snap_get'][0], 403)
        self.assertEqual(r['snap_still'], ['operator-baseline'])
        self.assertEqual(r['snap_admin_get'], 200)

    def test_the_operators_private_queries_are_neither_listed_nor_deleted(self):
        r = self.r
        self.assertEqual(r['query_create'], 201)
        self.assertNotIn('admin private', r['query_list_lim'])
        self.assertEqual(r['query_delete_lim'], 403)
        self.assertIn('admin private', r['query_list_admin'])

    def test_a_rollout_is_not_paused_or_cancelled_by_a_key_it_does_not_fit_in(self):
        r = self.r
        self.assertEqual((r['rollout_pause'], r['rollout_cancel']), (403, 403))
        self.assertEqual(r['rollout_state'], ['running'])
        self.assertEqual(r['rollout_admin_pause'], 200)

    def test_a_task_about_a_host_beyond_the_scope_is_not_edited_moved_deleted_or_made(self):
        r = self.r
        self.assertEqual(r['task_list_lim'], ['fleet-wide: renew wildcard cert'])
        for what in ('task_edit_db1', 'task_move_fleet_onto_db1', 'task_edit_fleet', 'task_delete_db1', 'task_create_on_db1'):
            self.assertEqual(r[what], 404, what)
        self.assertEqual((r['task_create_on_web1'], r['task_edit_own']), (200, 200), 'a task of its own host is made and edited as before')
        self.assertEqual(r['tasks_store'], [['fleet-wide: renew wildcard cert', '', 'upcoming'], ['rotate db1 creds', 'db1', 'upcoming'], ['web1 patch window', 'web1', 'closed']])


class TestEnrolmentTokensAndRoles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()

    def test_a_pin_is_the_operators_and_a_token_must_make_a_host_the_key_can_see(self):
        r = self.r
        self.assertEqual(r['pin'][0], 403, r['pin'])
        self.assertEqual(r['pin_operator'], 200)
        self.assertEqual(r['token_no_group'][0], 400)
        self.assertEqual((r['token_no_group'][1] or {}).get('code'), 'host_beyond_key_scope')
        self.assertEqual(r['token_dev_group'], 403, 'a group beyond the scope was refused before')
        self.assertEqual((r['token_prod'], r['token_op']), (201, 201))

    def test_a_host_that_comes_in_with_a_limited_keys_token_is_placed_by_the_token_alone(self):
        r = self.r
        self.assertEqual((r['register_lim'], r['register_op']), (201, 201))
        self.assertEqual(r['placed_lim'], [['prod', []]], 'none of the operator\'s auto-placement rules (group dev, tag pci) reached it')
        self.assertEqual(r['placed_op'], [['dev', ['pci']]], 'the control: the operator\'s own token is placed by its rules')

    def test_the_operators_tokens_are_not_listed_or_revoked_by_it(self):
        r = self.r
        self.assertEqual(r['token_list_lim'], ['lim-prod'])
        self.assertEqual(r['token_list_admin'], ['dev-golden-image', 'lim-prod', 'unlabelled-op'])
        self.assertEqual(r['token_revoke_op'], 404)
        self.assertIn('dev-golden-image', r['tokens_left_for_admin'])

    def test_a_host_made_with_no_group_is_refused_and_one_with_a_group_of_its_scope_is_made(self):
        r = self.r
        self.assertEqual(r['agentless_no_group'][0], 400)
        self.assertEqual((r['agentless_no_group'][1] or {}).get('code'), 'host_beyond_key_scope')
        self.assertEqual(r['agentless_group'], 200)

    def test_the_operators_unpinned_inbound_token_is_not_visible_to_it(self):
        r = self.r
        self.assertEqual(r['inbound_list_lim'], [])
        self.assertEqual((r['inbound_disable'], r['inbound_delete']), (404, 404))
        self.assertEqual(r['inbound_left'], ['op unpinned'])

    def test_the_operators_role_is_not_rewritten_and_the_keys_own_is(self):
        r = self.r
        self.assertEqual(r['role_rewrite'], 403)
        self.assertTrue(r['role_unchanged'])
        self.assertEqual((r['role_make_own'], r['role_update_own']), (200, 200))


class TestARoleLimitedToAGroupAndNotAnAdministrator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()

    def test_it_does_not_write_the_operators_calendar_and_logs_its_own_time(self):
        r = self.r
        self.assertEqual(r['sam_calendar'][0], 403, r['sam_calendar'])
        self.assertEqual((r['sam_calendar'][1] or {}).get('code'), 'beyond_key_scope')
        self.assertNotEqual(r['sam_time_entry'], 'beyond_key_scope', 'a person logs their own time')
        self.assertEqual(r['admin_calendar'], 200)


if __name__ == '__main__':
    unittest.main()
