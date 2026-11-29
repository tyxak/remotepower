#!/usr/bin/env python3
"""8.0.2 (the second independent read): a key limited to part of the fleet does not change what other people's reach, alerts or findings are made of.

The read of the fixes found four places where the rule "a key limited to part of the fleet is not the operator" was missed, each in a family that the author had marked as reviewed:

  * `PATCH` and `DELETE` of a smart group. A role, a key, a rollout or an auto-patch policy can name a smart group (`smart:<name>`), which means whatever its rules match now. A key limited to the
    group `prod` that rewrote the rules of the operator's group `canary` widened the scope of every principal that names it: a role limited to `smart:canary` then ran a command on a host outside it.
  * `POST /api/cve/ignore` with `scope: "global"` and `POST /api/logs/ack` with `scope: "fleet"`. Both silence a finding on every host of the organisation, and both were refused for one host outside
    the key's scope. The two `delete` routes lifted the operator's fleet-wide records the same way.
  * `PATCH /api/inbound-webhooks/<id>` with `scope_device_id: ""`. The create refuses an unpinned token to such a key; the key made one pinned to its own host and took the pin off, and a payload
    that named another host then put an alert on it.
  * `POST /api/tickets` with the `alert_id` of an alert about a host outside the scope: the ticket was made on that host, with the alert's whole text as its internal note.

The driver is the real WSGI application (`tests/real_stack.py`); `LIM` is an administrator key limited to the group `prod` (web1 is in prod, db1 is in dev).
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_DRIVER = r'''
add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})
res = {}


def ids(tok):
    r = call('GET', '/api/devices', tok)[1]
    if isinstance(r, dict):
        r = r.get('devices', r)
    if isinstance(r, list):
        return sorted(d.get('id') or d.get('device_id') for d in r)
    return sorted(r.keys())


# ── smart groups ──────────────────────────────────────────────────────────
res['operator_makes_canary'] = call('POST', '/api/smart-groups', SESS['admin'], {'name': 'canary', 'rules': {'group': 'prod'}})[0]
roles = get('ROLES_FILE')
roles['roles'].append({'name': 'canary-ops', 'permissions': ['command'], 'scope': {'type': 'groups', 'values': ['smart:canary']}})
put('ROLES_FILE', roles)
add_user('carl', 'canary-ops')
session('carl')
res['carl_before'] = ids(SESS['carl'])
res['lim_patch'] = call('PATCH', '/api/smart-groups/canary', 'LIM', {'rules': {'os_contains': 'Debian'}})
res['carl_after_patch'] = ids(SESS['carl'])
res['carl_exec_db1_after_patch'] = call('POST', '/api/exec', SESS['carl'], {'device_id': 'db1', 'cmd': 'id'})[0]
res['lim_delete'] = call('DELETE', '/api/smart-groups/canary', 'LIM')
res['canary_after'] = (get('SMART_GROUPS_FILE').get('canary') or {}).get('rules')
res['lim_creates_its_own'] = call('POST', '/api/smart-groups', 'LIM', {'name': 'mine', 'rules': {'group': 'prod'}})[0]
res['lim_patch_its_own'] = call('PATCH', '/api/smart-groups/mine', 'LIM', {'rules': {'group': 'prod'}})[0]
res['lim_delete_its_own'] = call('DELETE', '/api/smart-groups/mine', 'LIM')[0]
res['lim_reads_members'] = call('GET', '/api/smart-groups/canary/members', 'LIM')[0]
res['operator_patch'] = call('PATCH', '/api/smart-groups/canary', SESS['admin'], {'rules': {'os_contains': 'Debian'}})[0]
res['operator_delete'] = call('DELETE', '/api/smart-groups/canary', SESS['admin'])[0]
res['operator_delete_mine'] = call('DELETE', '/api/smart-groups/mine', SESS['admin'])[0]

# ── accepted risks and acknowledged log lines ────────────────────────────
res['ignore_global'] = call('POST', '/api/cve/ignore', 'LIM', {'vuln_id': 'CVE-2024-0001', 'scope': 'global', 'reason': 'x'})
res['global_record_stored'] = 'CVE-2024-0001' in get('CVE_IGNORE_FILE')
res['ignore_in_scope'] = call('POST', '/api/cve/ignore', 'LIM', {'vuln_id': 'CVE-2024-0002', 'scope': 'web1', 'reason': 'x'})[0]
res['ignore_out_of_scope'] = call('POST', '/api/cve/ignore', 'LIM', {'vuln_id': 'CVE-2024-0005', 'scope': 'db1', 'reason': 'x'})[0]
call('POST', '/api/cve/ignore', SESS['admin'], {'vuln_id': 'CVE-2024-0003', 'scope': 'global', 'reason': 'the operator'})
call('POST', '/api/cve/ignore', SESS['admin'], {'vuln_id': 'CVE-2024-0004', 'scope': 'db1', 'reason': 'the operator'})
res['lim_lifts_global'] = call('DELETE', '/api/cve/ignore/CVE-2024-0003', 'LIM')
res['global_still_there'] = 'CVE-2024-0003' in get('CVE_IGNORE_FILE')
res['lim_lifts_db1'] = call('DELETE', '/api/cve/ignore/CVE-2024-0004', 'LIM')[0]
res['db1_still_there'] = 'CVE-2024-0004' in get('CVE_IGNORE_FILE')
res['lim_lifts_its_own'] = call('DELETE', '/api/cve/ignore/CVE-2024-0002', 'LIM')[0]
res['its_own_gone'] = 'CVE-2024-0002' not in get('CVE_IGNORE_FILE')
res['operator_lifts_global'] = call('DELETE', '/api/cve/ignore/CVE-2024-0003', SESS['admin'])[0]
res['operator_global_gone'] = 'CVE-2024-0003' not in get('CVE_IGNORE_FILE')

res['ack_fleet'] = call('POST', '/api/logs/ack', 'LIM', {'line': 'kernel: Out of memory: Killed process 1234 (java)', 'scope': 'fleet'})
res['ack_out_of_scope'] = call('POST', '/api/logs/ack', 'LIM', {'line': 'kernel: Out of memory: Killed process 1234 (java)', 'device_id': 'db1'})[0]
res['ack_in_scope'] = call('POST', '/api/logs/ack', 'LIM', {'line': 'kernel: Out of memory: Killed process 1234 (java)', 'device_id': 'web1'})
op = call('POST', '/api/logs/ack', SESS['admin'], {'line': 'sshd: error: maximum authentication attempts exceeded', 'scope': 'fleet'})
res['operator_fleet_ack'] = op[0]
opkey = (op[1] or {}).get('key')
res['lim_lifts_fleet_ack'] = call('POST', '/api/logs/ack/delete', 'LIM', {'key': opkey})
res['fleet_ack_still_there'] = opkey in (get('LOG_ACKS_FILE').get('acks') or {})
inkey = (res['ack_in_scope'][1] or {}).get('key')
res['lim_lifts_its_own_ack'] = call('POST', '/api/logs/ack/delete', 'LIM', {'key': inkey})[0]
res['operator_lifts_fleet_ack'] = call('POST', '/api/logs/ack/delete', SESS['admin'], {'key': opkey})[0]

# ── inbound webhook tokens ────────────────────────────────────────────────
res['create_unpinned'] = call('POST', '/api/inbound-webhooks', 'LIM', {'label': 'unpinned'})[0]
r = call('POST', '/api/inbound-webhooks', 'LIM', {'label': 'pinned', 'scope_device_id': 'web1'})
res['create_pinned'] = r[0]
tk = [t for t in get('INBOUND_WEBHOOKS_FILE').get('tokens', []) if t.get('label') == 'pinned'][0]
tid, secret = tk['id'], tk['token']
res['unpin'] = call('PATCH', '/api/inbound-webhooks/%s' % tid, 'LIM', {'scope_device_id': ''})
res['pin_after_unpin'] = [t.get('scope_device_id') for t in get('INBOUND_WEBHOOKS_FILE')['tokens'] if t.get('id') == tid]
res['repin_to_db1'] = call('PATCH', '/api/inbound-webhooks/%s' % tid, 'LIM', {'scope_device_id': 'db1'})[0]
res['disable_own'] = call('PATCH', '/api/inbound-webhooks/%s' % tid, 'LIM', {'enabled': False, 'label': 'renamed'})[0]
res['relabel_keeps_pin'] = [t.get('scope_device_id') for t in get('INBOUND_WEBHOOKS_FILE')['tokens'] if t.get('id') == tid]
res['operator_unpin'] = call('PATCH', '/api/inbound-webhooks/%s' % tid, SESS['admin'], {'scope_device_id': ''})[0]

# ── a ticket from an alert ────────────────────────────────────────────────
alerts = [
    {'id': 'al0001', 'alertid': 'ALR-1', 'device_id': 'db1', 'device_name': 'db-one', 'event': 'disk_full', 'title': 'db-one disk full on /srv/customer', 'severity': 'critical', 'ts': now, 'created': now},
    {'id': 'al0002', 'alertid': 'ALR-2', 'device_id': 'web1', 'device_name': 'web-one', 'event': 'disk_full', 'title': 'web-one disk full', 'severity': 'high', 'ts': now, 'created': now},
    {'id': 'al0003', 'alertid': 'ALR-3', 'device_id': '', 'event': 'monitor_down', 'title': 'a monitor of the operator', 'severity': 'medium', 'ts': now, 'created': now},
]
put('ALERTS_FILE', {'alerts': alerts})
res['alert_list_of_lim'] = sorted(a.get('id') for a in ((call('GET', '/api/alerts', 'LIM')[1] or {}).get('alerts') or []))
res['ticket_from_db1_alert'] = call('POST', '/api/tickets', 'LIM', {'alert_id': 'al0001'})[0]
res['tickets_after_db1_alert'] = len((get('TICKETS_FILE') or {}).get('tickets', []))
res['db1_alert_untouched'] = {k: v for k, v in get('ALERTS_FILE')['alerts'][0].items() if k in ('acknowledged', 'acknowledged_by', 'ticket_id', 'ticket')}
res['ticket_from_web1_alert'] = call('POST', '/api/tickets', 'LIM', {'alert_id': 'al0002'})[0]
res['ticket_from_operator_alert'] = call('POST', '/api/tickets', 'LIM', {'alert_id': 'al0003'})[0]
res['operator_ticket_from_db1_alert'] = call('POST', '/api/tickets', SESS['admin'], {'alert_id': 'al0001'})[0]
out['res'] = res
'''


class TestAKeyLimitedToPartOfTheFleetDoesNotChangeWhatOthersReachIsMadeOf(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = real_stack.run(_DRIVER)['res']

    # smart groups
    def test_the_rules_of_a_smart_group_that_a_role_names_cannot_be_rewritten(self):
        r = self.r
        self.assertEqual(r['operator_makes_canary'], 201)
        self.assertEqual(r['carl_before'], ['web1'], 'the role limited to smart:canary reaches the hosts of prod that the group matches')
        self.assertEqual(r['lim_patch'][0], 403, r['lim_patch'])
        self.assertEqual((r['lim_patch'][1] or {}).get('code'), 'beyond_key_scope')
        self.assertEqual(r['carl_after_patch'], ['web1'], 'what the role reaches did not move')
        self.assertIn(r['carl_exec_db1_after_patch'], (400, 403, 404), 'and it cannot run a command on a host outside the group (400: no valid host target)')

    def test_a_smart_group_cannot_be_deleted_by_such_a_key(self):
        r = self.r
        self.assertEqual(r['lim_delete'][0], 403, r['lim_delete'])
        self.assertEqual(r['canary_after'], {'group': 'prod'}, 'the group and its rules are as the operator made them')

    def test_such_a_key_makes_a_group_and_the_operator_changes_it(self):
        r = self.r
        self.assertEqual(r['lim_creates_its_own'], 201, 'making a group of a new name is open: nothing names it yet')
        self.assertEqual(r['lim_patch_its_own'], 403, 'changing one is the operator\'s, the key\'s own included, since a scope may name it by now')
        self.assertEqual(r['lim_delete_its_own'], 403)
        self.assertEqual(r['lim_reads_members'], 200)
        self.assertEqual((r['operator_patch'], r['operator_delete'], r['operator_delete_mine']), (200, 200, 200))

    # accepted risks
    def test_a_fleet_wide_accepted_risk_is_the_operators(self):
        r = self.r
        self.assertEqual(r['ignore_global'][0], 403, r['ignore_global'])
        self.assertEqual((r['ignore_global'][1] or {}).get('code'), 'beyond_key_scope')
        self.assertFalse(r['global_record_stored'], 'nothing was written')
        self.assertEqual(r['ignore_in_scope'], 200, 'a host of its own is accepted as before')
        self.assertEqual(r['ignore_out_of_scope'], 403, 'a host beyond the scope is refused, as before')

    def test_such_a_key_does_not_lift_the_operators_acceptance(self):
        r = self.r
        self.assertEqual(r['lim_lifts_global'][0], 403, r['lim_lifts_global'])
        self.assertTrue(r['global_still_there'])
        self.assertEqual(r['lim_lifts_db1'], 403)
        self.assertTrue(r['db1_still_there'])
        self.assertEqual(r['lim_lifts_its_own'], 200, 'a record for a host of its own is lifted as before')
        self.assertTrue(r['its_own_gone'])
        self.assertEqual(r['operator_lifts_global'], 200)
        self.assertTrue(r['operator_global_gone'])

    # acknowledged log lines
    def test_a_fleet_wide_acknowledgement_of_a_log_line_is_the_operators(self):
        r = self.r
        self.assertEqual(r['ack_fleet'][0], 403, r['ack_fleet'])
        self.assertEqual((r['ack_fleet'][1] or {}).get('code'), 'beyond_key_scope')
        self.assertEqual(r['ack_out_of_scope'], 403)
        self.assertEqual(r['ack_in_scope'][0], 200, 'a host of its own is acknowledged as before')

    def test_such_a_key_does_not_lift_a_fleet_wide_acknowledgement(self):
        r = self.r
        self.assertEqual(r['operator_fleet_ack'], 200)
        self.assertEqual(r['lim_lifts_fleet_ack'][0], 403, r['lim_lifts_fleet_ack'])
        self.assertTrue(r['fleet_ack_still_there'])
        self.assertEqual(r['lim_lifts_its_own_ack'], 200)
        self.assertEqual(r['operator_lifts_fleet_ack'], 200)

    # inbound tokens
    def test_a_token_that_such_a_key_made_keeps_its_pin(self):
        r = self.r
        self.assertEqual(r['create_unpinned'], 403, 'the create was already refused')
        self.assertEqual(r['create_pinned'], 200)
        self.assertEqual(r['unpin'][0], 403, r['unpin'])
        self.assertEqual((r['unpin'][1] or {}).get('code'), 'beyond_key_scope')
        self.assertEqual(r['pin_after_unpin'], ['web1'])
        self.assertEqual(r['repin_to_db1'], 403)
        self.assertEqual(r['disable_own'], 200, 'the rest of the edit is the key\'s as before')
        self.assertEqual(r['relabel_keeps_pin'], ['web1'])
        self.assertEqual(r['operator_unpin'], 200, 'the operator may unpin')

    # tickets
    def test_a_ticket_is_not_made_from_an_alert_about_a_host_outside_the_scope(self):
        r = self.r
        self.assertEqual(r['alert_list_of_lim'], ['al0002', 'al0003'], 'the key reads the alert of its own host and the one that names no host')
        self.assertEqual(r['ticket_from_db1_alert'], 404, 'the answer of an alert that does not exist')
        self.assertEqual(r['tickets_after_db1_alert'], 0)
        self.assertEqual(r['db1_alert_untouched'], {}, 'and the alert was not acknowledged in its name')
        self.assertIn(r['ticket_from_web1_alert'], (200, 201), 'an alert of its own host is as before')
        self.assertIn(r['ticket_from_operator_alert'], (200, 201), 'so is one that names no host: the key reads it in the list')
        self.assertIn(r['operator_ticket_from_db1_alert'], (200, 201))


if __name__ == '__main__':
    unittest.main()
