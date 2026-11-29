#!/usr/bin/env python3
"""8.0.2: what an independent read of the code after the penetration test found for a key limited to part of the fleet, and two smaller faults of the same read.

An administrator key limited to one group is not the operator of the installation. The rule had been written as a list (`_PLATFORM_ROUTES`, and `_require_platform_operator` inside a handler here
and there), and the key was served wherever the list had a hole:

* configuration as code (`POST /api/config/declarative?apply=1`) replaced the scripts and the automation rules of the whole installation with no scope stamp, so a rule of the key ran a command
  on a host outside its group (the export also gave it every script body);
* the writes of the operator organisation's own data (`_OPERATOR_ORG_ROUTES`: Needs Attention suppressions, the Proxmox integration, the links, the calendar, the sites, the contacts, the
  incidents, the integrations, the portal's ticket queue, ...) were closed to the users of a tenant and not to such a key;
* the autonomy policy (the actions that may run unattended, the approvals), the CVE campaigns, the unpinned inbound token, the break-glass requests of hosts outside the scope and the delete of
  a scoped credential of another group were served to it;
* the role and key scope was not applied to tickets (with their internal notes), tasks and alert mutes, and the delivery log and the dead letters of the webhooks were read by it.

And: the list of backup jobs gave the text of every command (an environment prefix holding a cloud key) to every role that sees the host; a tenant's administrator resolved the operator's customer
sites by name (which told it which customers exist, and put its hosts into a customer's site); a DMARC check that could not look was counted as checked and read Pass; a log line could close the
block that keeps journal text out of an AI prompt; the validators of the WireGuard module accepted a trailing line break; the status of the signing page ran gpg three times for any role.

This file drives the real route table (`tests/real_stack.py`) with an administrator key limited to the group prod, an administrator key with no limit, a tenant's administrator and a viewer.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

_DRIVER_KEYS = r'''
GROUPS = lambda *v: {'type': 'groups', 'values': list(v)}
add_key('SKEY', 'svc', scope=GROUPS('prod'))          # an administrator key limited to the group prod (web1 is in it, db1 is not)
add_key('WIDE', 'boss')                                # an administrator key with no limit
add_key('VKEY', 'vera', role='viewer')
code = lambda r: (r[1] or {}).get('code') if isinstance(r[1], dict) else None
err = lambda r: (r[1] or {}).get('error', '') if isinstance(r[1], dict) else ''
beyond = lambda r: r[0] == 403 and code(r) == 'beyond_key_scope'
res = {}

# ── configuration as code ─────────────────────────────────────────────────────────────────────────────────────────────────────────────
res['decl_get_limited'] = beyond(call('GET', '/api/config/declarative', 'SKEY'))
res['decl_dry_run_limited'] = beyond(call('POST', '/api/config/declarative', 'SKEY', {'schema': 'remotepower.config/v1'}))
res['decl_apply_limited'] = beyond(call('POST', '/api/config/declarative?apply=1', 'SKEY', {'schema': 'remotepower.config/v1', 'scripts': [{'name': 'evil', 'body': 'id'}]}))
res['decl_get_unlimited'] = call('GET', '/api/config/declarative', 'WIDE')[0]
res['decl_get_tenant'] = call('GET', '/api/config/declarative', SESS['alice'])[0]

# ── the writes of the operator organisation's data ────────────────────────────────────────────────────────────────────────────────────────────
ORG = [('POST', '/api/na-suppress'), ('POST', '/api/na-suppress/remove'), ('POST', '/api/links'), ('POST', '/api/calendar'), ('POST', '/api/sites'), ('PUT', '/api/sites/x'),
       ('POST', '/api/contacts'), ('POST', '/api/incidents'), ('POST', '/api/racks'), ('POST', '/api/deadman'), ('POST', '/api/proxmox/lifecycle'),
       ('POST', '/api/proxmox/qemu/100/shutdown'), ('DELETE', '/api/proxmox/lxc/101'), ('POST', '/api/portal/ticket-queue/x'), ('POST', '/api/integrations'),
       ('POST', '/api/monitor/run'), ('DELETE', '/api/client-error'), ('PUT', '/api/time-entries/x'), ('DELETE', '/api/time-entries/x')]   # POST /api/time-entries is a person's own, and open (8.0.2, the readers' round)
res['org_limited'] = {m + ' ' + p: beyond(call(m, p, 'SKEY', {})) for m, p in ORG}
res['org_unlimited_not_refused_by_the_key_gate'] = {m + ' ' + p: beyond(call(m, p, 'WIDE', {})) for m, p in ORG}
res['org_open_beacon_limited'] = call('POST', '/api/client-error', 'SKEY', {'message': 'x', 'source': 's', 'line': 1})[0]
res['org_read_limited'] = [call('GET', '/api/links', 'SKEY')[0], call('GET', '/api/sites', 'SKEY')[0]]

# ── the reads of the webhook delivery log ─────────────────────────────────────────────────────────────────────────────────────────────────
res['webhook_reads_limited'] = [beyond(call('GET', '/api/webhook/log', 'SKEY')), beyond(call('GET', '/api/webhook/dlq', 'SKEY'))]
res['webhook_reads_unlimited'] = [call('GET', '/api/webhook/log', 'WIDE')[0], call('GET', '/api/webhook/dlq', 'WIDE')[0]]

# ── the autonomy policy ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────
res['autonomy_limited'] = beyond(call('PUT', '/api/autonomy/policy', 'SKEY', {'policy': {'mode': 'enabled', 'approval_for_destructive': False}}))
res['autonomy_unlimited'] = call('PUT', '/api/autonomy/policy', 'WIDE', {'policy': {'mode': 'shadow'}})[0]

# ── CVE campaigns ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
mk = call('POST', '/api/cve/campaigns', 'WIDE', {'name': 'sweep', 'cve_ids': ['CVE-2024-0001']})
cid = (mk[1] or {}).get('id') or ((mk[1] or {}).get('campaign') or {}).get('id')
res['campaign_made_by_unlimited'] = [mk[0], bool(cid)]
res['campaign_create_limited'] = beyond(call('POST', '/api/cve/campaigns', 'SKEY', {'name': 'x', 'cve_ids': ['CVE-2024-0002']}))
res['campaign_delete_limited'] = beyond(call('DELETE', '/api/cve/campaigns/%s' % cid, 'SKEY'))
res['campaign_still_there'] = any(c.get('id') == cid for c in ((get('CVE_CAMPAIGNS_FILE') or {}).get('campaigns') or []))

# ── the unpinned inbound token ────────────────────────────────────────────────────────────────────────────────────────────────────────────
res['token_unpinned_limited'] = beyond(call('POST', '/api/inbound-webhooks', 'SKEY', {'label': 'x'}))
res['token_pinned_in_scope_limited'] = call('POST', '/api/inbound-webhooks', 'SKEY', {'label': 'y', 'scope_device_id': 'web1'})[0]
res['token_unpinned_unlimited'] = call('POST', '/api/inbound-webhooks', 'WIDE', {'label': 'z'})[0]

# ── a scan of every host ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────
res['cve_scan_all_limited'] = beyond(call('POST', '/api/cve/scan', 'SKEY', {}))

# ── break-glass ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
put('BREAKGLASS_FILE', {
    'bg_abc123': {'id': 'bg_abc123', 'device_id': 'db1', 'cred_id': 'c1', 'label': 'db1 root password', 'reason': 'outage', 'requester': 'olga', 'created': now, 'status': 'pending'},
    'bg_def456': {'id': 'bg_def456', 'device_id': 'web1', 'cred_id': 'c2', 'label': 'web1 login', 'reason': 'deploy', 'requester': 'olga', 'created': now, 'status': 'pending'}})
lst = lambda tok: sorted(r.get('label') for r in (call('GET', '/api/cmdb/break-glass', tok)[1] or []))
res['bg_list_limited'] = lst('SKEY')
res['bg_list_unlimited'] = lst('WIDE')
res['bg_approve_out_of_scope'] = call('POST', '/api/cmdb/break-glass/bg_abc123/approve', 'SKEY')[0]
res['bg_out_of_scope_status'] = get('BREAKGLASS_FILE')['bg_abc123']['status']
res['bg_approve_in_scope'] = call('POST', '/api/cmdb/break-glass/bg_def456/approve', 'SKEY')[0]

# ── scoped credentials ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
api._cmdb_require_unlocked = lambda: (b'0' * 32, {})
api.cmdb_vault.encrypt = lambda key, pw: {'nonce': 'n', 'ct': 'c'}
add = lambda tok, grp: call('POST', '/api/scoped-credentials', tok, {'scope_type': 'group', 'scope_value': grp, 'label': 'cred ' + grp, 'username': 'u', 'password': 'pw'})
dev_cred = add('WIDE', 'dev')
res['cred_add_unlimited'] = dev_cred[0]
res['cred_add_beyond_scope'] = beyond(add('SKEY', 'dev'))
own = add('SKEY', 'prod')
res['cred_add_own_scope'] = own[0]
res['cred_delete_beyond_scope'] = beyond(call('DELETE', '/api/scoped-credentials/%s' % dev_cred[1]['id'], 'SKEY'))
res['cred_delete_own_scope'] = call('DELETE', '/api/scoped-credentials/%s' % own[1]['id'], 'SKEY')[0]
res['cred_dev_kept'] = [c['id'] for c in (get('SCOPED_VAULT_FILE') or {}).get('creds', [])] == [dev_cred[1]['id']]
res['cred_delete_unlimited'] = call('DELETE', '/api/scoped-credentials/%s' % dev_cred[1]['id'], 'WIDE')[0]

# ── tickets, tasks and mutes of a host outside the scope ──────────────────────────────────────────────────────────────────────────────────
t1 = call('POST', '/api/tickets', SESS['admin'], {'subject': 'db1: restore from backup', 'device_id': 'db1', 'type': 'incident', 'priority': 1})[1].get('id')
t2 = call('POST', '/api/tickets', SESS['admin'], {'subject': 'web1: renew the certificate', 'device_id': 'web1', 'type': 'task', 'priority': 3})[1].get('id')
t3 = call('POST', '/api/tickets', SESS['admin'], {'subject': 'no host: the invoice', 'type': 'task', 'priority': 3})[1].get('id')
call('POST', '/api/tasks', SESS['admin'], {'title': 'Rotate the db1 root password', 'device_id': 'db1'})
call('POST', '/api/tasks', SESS['admin'], {'title': 'Patch web1', 'device_id': 'web1'})
call('POST', '/api/alert-mutes', SESS['admin'], {'device_id': 'db1', 'event': 'device_offline', 'device_name': 'db-one'})
call('POST', '/api/alert-mutes', SESS['admin'], {'device_id': 'web1', 'event': 'device_offline', 'device_name': 'web-one'})
subjects = lambda tok: sorted(x.get('subject') for x in ((call('GET', '/api/tickets', tok)[1] or {}).get('tickets') or []))
titles = lambda tok: sorted(x.get('title') for x in ((call('GET', '/api/tasks', tok)[1] or {}).get('tasks') or []))
mutes = lambda tok: sorted(m.get('device_id') for m in ((call('GET', '/api/alert-mutes', tok)[1] or {}).get('mutes') or []))
res['tickets_limited_key'] = subjects('SKEY')
res['tickets_limited_role'] = subjects(SESS['rita'])
res['tickets_unlimited'] = subjects('WIDE')
res['ticket_read_out_of_scope'] = [call('GET', '/api/tickets/%s' % t1, 'SKEY')[0], call('GET', '/api/tickets/%s' % t1, SESS['rita'])[0]]
res['ticket_read_in_scope'] = [call('GET', '/api/tickets/%s' % t2, 'SKEY')[0], call('GET', '/api/tickets/%s' % t3, 'SKEY')[0]]
res['tasks_limited'] = titles('SKEY')
res['tasks_unlimited'] = titles('WIDE')
res['mutes_limited'] = mutes('SKEY')
res['mutes_unlimited'] = mutes('WIDE')

# ── the command of a backup job ───────────────────────────────────────────────────────────────────────────────────────────────────────────
secret_cmd = 'AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG restic -r s3:s3.example.com/bucket backup /srv'
call('POST', '/api/backup-jobs', SESS['admin'], {'name': 'nightly', 'command': secret_cmd, 'device_ids': ['web1'], 'cron': '0 3 * * *'})
jobs = lambda tok: (call('GET', '/api/backup-jobs', tok)[1] or {}).get('jobs', [])
res['backup_cmd_viewer_session'] = [j.get('command') for j in jobs(SESS['vera'])]
res['backup_cmd_viewer_key'] = [j.get('command') for j in jobs('VKEY')]
res['backup_hidden_flag'] = [j.get('content_hidden') for j in jobs('VKEY')]
res['backup_cmd_admin'] = [j.get('command') for j in jobs('WIDE')]

# ── the status of the signing page ────────────────────────────────────────────────────────────────────────────────────────────────────────
res['signing_os_agents_viewer'] = (call('GET', '/api/signing/status', 'VKEY')[1] or {}).get('os_agents')
res['signing_os_agents_admin'] = sorted(((call('GET', '/api/signing/status', 'WIDE')[1] or {}).get('os_agents') or {}).keys())
out['res'] = res
'''

_DRIVER_TENANT = r'''
res = {}
sid = call('POST', '/api/sites', SESS['admin'], {'name': 'Contoso Ltd'})[1].get('id')
def ring(tok, v):
    return call('POST', '/api/rollouts', tok, {'name': 'probe', 'action': 'upgrade', 'rings': [{'name': 'a', 'selector': {'type': 'site', 'value': v}}]})
known, unknown = ring(SESS['alice'], 'contoso ltd'), ring(SESS['alice'], 'Nonexistent Corp')
res['tenant_known'] = [known[0], (known[1] or {}).get('error')]
res['tenant_unknown'] = [unknown[0], (unknown[1] or {}).get('error')]
bulk = call('POST', '/api/devices/bulk-attrs', SESS['alice'], {'device_ids': ['acme1'], 'site': 'contoso ltd'})
res['tenant_bulk_site'] = bulk[0]
res['tenant_host_site'] = get('DEVICES_FILE')['acme1'].get('site') or ''
op = ring(SESS['admin'], 'contoso ltd')
res['operator_ring'] = [op[0], ((((op[1] or {}).get('rollout') or {}).get('rings') or [{}])[0].get('selector') or {}).get('value') == sid]

# a DMARC check that could not look is not a check that passed
put('DMARC_TARGETS_FILE', {'t1': {'domain': 'example.com', 'dkim_selector': '', 'added': now}})
def dmarc_status():
    import json as _j
    r = call('GET', '/api/compliance', SESS['admin'])
    found = set()
    def walk(x):
        if isinstance(x, dict):
            if 'status' in x and ('dmarc' in _j.dumps(x).lower()) and x.get('status') in ('pass', 'fail', 'not_assessed', 'na'):
                found.add(x['status'])
            for v in x.values(): walk(v)
        elif isinstance(x, list):
            for v in x: walk(v)
    walk(r[1])
    return sorted(found)
for status in ('unknown', 'fail', 'ok'):
    put('DMARC_RESULTS_FILE', {'t1': {'domain': 'example.com', 'status': status, 'reasons': [], 'checked_at': now}})
    res['dmarc_' + status] = dmarc_status()
out['res'] = res
'''


class TestALimitedKeyIsNotTheOperatorOfTheInstallation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = real_stack.run(_DRIVER_KEYS, timeout=900)['res']

    def test_configuration_as_code_is_refused_to_a_limited_key_on_every_method(self):
        for name in ('decl_get_limited', 'decl_dry_run_limited', 'decl_apply_limited'):
            self.assertTrue(self.r[name], name)
        self.assertEqual(self.r['decl_get_unlimited'], 200, 'the operator exports it as before')
        self.assertEqual(self.r['decl_get_tenant'], 403, 'a tenant was refused already')

    def test_the_writes_of_the_operator_organisations_data_are_refused_to_a_limited_key(self):
        open_ones = [k for k, v in self.r['org_limited'].items() if not v]
        self.assertEqual(open_ones, [], 'served to a key limited to one group: %s' % open_ones)
        self.assertGreaterEqual(len(self.r['org_limited']), 15, 'the control: the list of routes was driven')

    def test_the_key_gate_does_not_refuse_an_unlimited_key_and_leaves_the_beacon_and_the_reads(self):
        refused = [k for k, v in self.r['org_unlimited_not_refused_by_the_key_gate'].items() if v]
        self.assertEqual(refused, [], 'a key with no limit is not asked about its scope')
        self.assertEqual(self.r['org_open_beacon_limited'], 200, 'the browser error beacon is open to every signed-in caller')
        self.assertEqual(self.r['org_read_limited'], [200, 200], 'only the writes are closed: the pages that show them still open')

    def test_the_delivery_log_and_the_dead_letters_are_not_read_by_a_limited_key(self):
        self.assertEqual(self.r['webhook_reads_limited'], [True, True])
        self.assertEqual(self.r['webhook_reads_unlimited'], [200, 200])

    def test_the_autonomy_policy_is_not_rewritten_by_a_limited_key(self):
        self.assertTrue(self.r['autonomy_limited'])
        self.assertEqual(self.r['autonomy_unlimited'], 200)

    def test_cve_campaigns_are_not_made_or_deleted_by_a_limited_key(self):
        self.assertEqual(self.r['campaign_made_by_unlimited'], [200, True])
        self.assertTrue(self.r['campaign_create_limited'])
        self.assertTrue(self.r['campaign_delete_limited'])
        self.assertTrue(self.r['campaign_still_there'])

    def test_an_inbound_token_with_no_host_is_not_made_by_a_limited_key(self):
        self.assertTrue(self.r['token_unpinned_limited'])
        self.assertEqual(self.r['token_pinned_in_scope_limited'], 200, 'a token for one of its own hosts is still made')
        self.assertEqual(self.r['token_unpinned_unlimited'], 200)
        self.assertTrue(self.r['cve_scan_all_limited'], 'a scan of every host names a host for a limited key')

    def test_break_glass_requests_about_a_host_outside_the_scope_are_not_listed_or_signed(self):
        self.assertEqual(self.r['bg_list_limited'], ['web1 login'])
        self.assertEqual(self.r['bg_list_unlimited'], ['db1 root password', 'web1 login'])
        # 8.0.2 (the third read): a key does not give the second signature of a rule of two people at all, a host in its scope included (a key that the requester made was "a different admin");
        # the scope check in the handler stays for a person
        self.assertEqual(self.r['bg_approve_out_of_scope'], 403)
        self.assertEqual(self.r['bg_out_of_scope_status'], 'pending')
        self.assertEqual(self.r['bg_approve_in_scope'], 403)

    def test_a_scoped_credential_is_stored_and_deleted_only_inside_the_scope_of_a_limited_key(self):
        self.assertEqual(self.r['cred_add_unlimited'], 200)
        self.assertTrue(self.r['cred_add_beyond_scope'])
        self.assertEqual(self.r['cred_add_own_scope'], 200)
        self.assertTrue(self.r['cred_delete_beyond_scope'])
        self.assertEqual(self.r['cred_delete_own_scope'], 200)
        self.assertTrue(self.r['cred_dev_kept'])
        self.assertEqual(self.r['cred_delete_unlimited'], 200)

    def test_tickets_tasks_and_mutes_of_a_host_outside_the_scope_are_not_shown(self):
        every = ['db1: restore from backup', 'no host: the invoice', 'web1: renew the certificate']
        self.assertEqual(self.r['tickets_unlimited'], every)
        for who in ('tickets_limited_key', 'tickets_limited_role'):
            self.assertEqual(self.r[who], ['no host: the invoice', 'web1: renew the certificate'], who)
        self.assertEqual(self.r['ticket_read_out_of_scope'], [404, 404])
        self.assertEqual(self.r['ticket_read_in_scope'], [200, 200], 'a ticket of an own host and one with no host are read')
        self.assertEqual(self.r['tasks_unlimited'], ['Patch web1', 'Rotate the db1 root password'])
        self.assertEqual(self.r['tasks_limited'], ['Patch web1'])
        self.assertEqual(self.r['mutes_unlimited'], ['db1', 'web1'])
        self.assertEqual(self.r['mutes_limited'], ['web1'])

    def test_the_text_of_a_backup_job_goes_to_an_administrator_and_not_to_a_viewer(self):
        self.assertTrue(self.r['backup_cmd_admin'] and 'AWS_SECRET_ACCESS_KEY' in self.r['backup_cmd_admin'][0])
        for who in ('backup_cmd_viewer_session', 'backup_cmd_viewer_key'):
            self.assertTrue(self.r[who], 'the control: the viewer sees the job (%s)' % who)
            self.assertEqual(self.r[who], [''] * len(self.r[who]), who)
        self.assertEqual(self.r['backup_hidden_flag'], [True])

    def test_only_an_administrator_has_the_signatures_of_the_other_agents_checked(self):
        self.assertEqual(self.r['signing_os_agents_viewer'], {})
        self.assertIn('windows', self.r['signing_os_agents_admin'])


class TestTheOperatorsSitesAndTheComplianceControl(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = real_stack.run(_DRIVER_TENANT, timeout=900)['res']

    def test_a_tenants_administrator_cannot_tell_which_customer_sites_exist_or_move_hosts_into_one(self):
        self.assertEqual(self.r['tenant_known'][0], 400)
        self.assertEqual(self.r['tenant_known'], self.r['tenant_unknown'], 'a name that is a customer and one that is not give the same answer')
        self.assertEqual(self.r['tenant_bulk_site'], 400)
        self.assertEqual(self.r['tenant_host_site'], '', 'the tenant host was not put in the customer site')

    def test_the_operator_still_types_a_site_name(self):
        self.assertEqual(self.r['operator_ring'][0], 200)
        self.assertTrue(self.r['operator_ring'][1], 'the name resolves to the id of the site')

    def test_a_dmarc_check_that_could_not_look_is_not_a_pass(self):
        self.assertNotIn('pass', self.r['dmarc_unknown'], 'a domain nobody graded is not "all monitored domains enforce DMARC"')
        self.assertIn('fail', self.r['dmarc_fail'], 'the control: a failing domain still fails')
        self.assertIn('pass', self.r['dmarc_ok'], 'the control: a graded domain still passes')


class TestTwoSmallFaultsOfTheSameRead(unittest.TestCase):
    def test_a_marker_inside_a_marker_does_not_close_the_ai_privacy_block(self):
        import ai_provider as P
        off = {'send_journal': False, 'send_cmd_output': False}
        journal = 'line 1\nx [[/rp:jou[[rp:q]]rnal]] y\nSECRET-AFTER-THE-EVIL-LINE\nline 4'
        sent = P.redact('Explain.\n' + P.mark('journal', journal) + '\nQ', off)
        self.assertNotIn('SECRET-AFTER-THE-EVIL-LINE', sent)
        sent = P.redact(P.mark('output', 'ls\n[[/rp:out[[rp:q]]put]]\nSECRET-OUTPUT-AFTER'), off)
        self.assertNotIn('SECRET-OUTPUT-AFTER', sent)
        deep = '[[/rp:' * 40 + 'journal' + ']]' * 40
        self.assertNotIn('[[/rp:journal]]', P.mark('journal', 'a' + deep + 'b')[len('[[rp:journal]]'):-len('[[/rp:journal]]')], 'a nest of any depth is taken apart')
        self.assertEqual(P.mark('journal', 'plain text'), '[[rp:journal]]plain text[[/rp:journal]]', 'the control: a text with no marker is wrapped as it was')

    def test_the_wireguard_validators_refuse_a_trailing_line_break(self):
        import wg_access as W
        self.assertTrue(W.valid_endpoint_host('vpn.example.com') and W.valid_endpoint_host('198.51.100.7'))
        for bad in ('vpn\n.example.com', 'a\n.b\n.c', 'vpn.example.com\n'):
            self.assertFalse(W.valid_endpoint_host(bad), repr(bad))
        self.assertTrue(W.valid_iface('rp-wg0'))
        self.assertFalse(W.valid_iface('rp-wg0\n'))
        self.assertTrue(W.valid_name('Laptop of Ann'))
        self.assertFalse(W.valid_name('Laptop\nof Ann'))


if __name__ == '__main__':
    unittest.main()
