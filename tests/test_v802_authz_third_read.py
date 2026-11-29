#!/usr/bin/env python3
"""8.0.2 (the third read): what two more independent readers found in the fixes of the second read, and in the write handlers that nobody had driven.

The rule is the one the whole release keeps: **a key limited to part of the fleet is not the operator of the installation**, and a tenant's administrator is not either. The readers tried to get round each
fix and drove the handlers that had been read and not driven (`tests/real_stack.py`; `LIM` is an administrator key limited to the group `prod`, `TKEY` one limited by the tag `web`: web1 is in prod
and has the tag, db1 is in dev, acme1 is in prod and belongs to the tenant acme; `alice` administers acme, `bob` the tenant globex, which owns gx1):

  * the fleet-wide acknowledgement of a log line is stored under the key `*|<unit>|<signature>`, which every host of every tenant matches. A tenant's administrator made it (the fix of the second read
    refused only a caller with a scope) and lifted the operator's, and a key limited to one group made it by naming the host `*`, because an id that no host has is not "a host outside the scope".
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_DRIVER = r'''
add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})
add_key('TKEY', 'tk', scope={'type': 'tags', 'values': ['web']})
res = {}
A = SESS['admin']
devs = get('DEVICES_FILE')
devs['web1']['tags'] = ['web']
devs['gx1'] = {'name': 'globex-one', 'hostname': 'globex-one', 'group': 'prod', 'os': 'Debian 12', 'last_seen': now, 'monitored': True, 'tenant': 'globex'}
put('DEVICES_FILE', devs)
import logsig


# ═══ 1. the fleet-wide log acknowledgement is the operator's ═════════════════════════════════
LINE = 'kernel: Out of memory: Killed process 4242 (java) total-vm:9999kB'
SIG = logsig.signature(LINE)


def log_alert(aid, dev):
    return {'id': aid, 'event': 'log_alert', 'severity': 'high', 'ts': now - 600, 'device_id': dev, 'payload': {'sample': [LINE], 'unit': 'kernel'},
            'acknowledged_at': None, 'resolved_at': None}


def acks():
    return sorted((get('LOG_ACKS_FILE') or {}).get('acks', {}))


def open_log_alerts():
    return sorted(a['id'] for a in get('ALERTS_FILE')['alerts'] if not a.get('resolved_at'))


put('ALERTS_FILE', {'alerts': [log_alert('la_db', 'db1'), log_alert('la_gx', 'gx1'), log_alert('la_web', 'web1'), log_alert('la_acme', 'acme1')]})
put('LOG_ACKS_FILE', {'acks': {}})
la = {}
la['alice_fleet'] = call('POST', '/api/logs/ack', SESS['alice'], {'line': LINE, 'scope': 'fleet'})
la['alice_fleet_acks'] = acks()
la['alice_fleet_open'] = open_log_alerts()
la['lim_fleet'] = call('POST', '/api/logs/ack', 'LIM', {'line': LINE, 'scope': 'fleet'})[0]
la['lim_star'] = call('POST', '/api/logs/ack', 'LIM', {'line': LINE, 'device_id': '*'})[0]
la['tkey_star'] = call('POST', '/api/logs/ack', 'TKEY', {'line': LINE, 'device_id': '*'})[0]
la['alice_star'] = call('POST', '/api/logs/ack', SESS['alice'], {'line': LINE, 'device_id': '*'})[0]
la['lim_ghost'] = call('POST', '/api/logs/ack', 'LIM', {'line': LINE, 'device_id': 'nosuchhost'})[0]
la['after_refusals_acks'] = acks()
la['after_refusals_open'] = open_log_alerts()
# what each may still do: the hosts it sees
la['lim_web1'] = call('POST', '/api/logs/ack', 'LIM', {'line': LINE, 'device_id': 'web1'})[0]
la['alice_acme1'] = call('POST', '/api/logs/ack', SESS['alice'], {'line': LINE, 'device_id': 'acme1'})[0]
la['alice_db1'] = call('POST', '/api/logs/ack', SESS['alice'], {'line': LINE, 'device_id': 'db1'})[0]
la['lim_db1'] = call('POST', '/api/logs/ack', 'LIM', {'line': LINE, 'device_id': 'db1'})[0]
la['own_acks'] = acks()
la['own_open'] = open_log_alerts()
# the operator makes the fleet-wide one, and nobody else lifts it
la['op_fleet'] = call('POST', '/api/logs/ack', A, {'line': LINE, 'scope': 'fleet'})
la['op_fleet_open'] = open_log_alerts()
fleet_key = (la['op_fleet'][1] or {}).get('key')
la['fleet_key'] = fleet_key
la['alice_lifts'] = call('POST', '/api/logs/ack/delete', SESS['alice'], {'key': fleet_key})
la['lim_lifts'] = call('POST', '/api/logs/ack/delete', 'LIM', {'key': fleet_key})[0]
la['still_there'] = fleet_key in acks()
la['lim_lifts_own'] = call('POST', '/api/logs/ack/delete', 'LIM', {'key': 'web1|*|' + SIG})[0]
la['op_lifts'] = call('POST', '/api/logs/ack/delete', A, {'key': fleet_key})[0]
la['gone'] = fleet_key not in acks()
res['logack'] = la


# ═══ 2. a key does not give the second signature of a rule of two people ═════════════════════
add_user('amy', 'admin', 'acme')
session('amy')
add_key('ALICEKEY', 'key:alice', tenant='acme')        # the key that alice made: labelled as the key of a person, which no account name is
bgid = 'bg_0123456789abcdef'
put('BREAKGLASS_FILE', {bgid: {'id': bgid, 'device_id': 'acme1', 'cred_id': 'c1', 'label': 'root', 'reason': 'disk full', 'requester': 'alice', 'created': now,
                               'status': 'pending', 'approved_by': None, 'approved_at': None}})
put('CONFIRMATIONS_FILE', {'confirmations': [{'id': 'cf_0123456789ab', 'action': 'reboot_device', 'device_id': 'acme1', 'params': {}, 'requested_by': 'alice', 'requested_at': now,
                                              'ai_host': None, 'ai_prompt': None, 'reason': None, 'ticket_ref': None, 'status': 'pending', 'decided_by': None, 'decided_at': None}]})
sg = {}
sg['bg_own_session'] = call('POST', '/api/cmdb/break-glass/%s/approve' % bgid, SESS['alice'])[0]
sg['bg_own_key'] = call('POST', '/api/cmdb/break-glass/%s/approve' % bgid, 'ALICEKEY')
sg['bg_after_key'] = get('BREAKGLASS_FILE')[bgid]['status']
sg['cf_own_session'] = call('POST', '/api/confirmations/cf_0123456789ab/approve', SESS['alice'])[0]
sg['cf_own_key'] = call('POST', '/api/confirmations/cf_0123456789ab/approve', 'ALICEKEY')
sg['cf_after_key'] = [(c['status'], c.get('decided_by')) for c in get('CONFIRMATIONS_FILE')['confirmations']]
sg['bg_other_person'] = call('POST', '/api/cmdb/break-glass/%s/approve' % bgid, SESS['amy'])[0]
sg['bg_after_person'] = [get('BREAKGLASS_FILE')[bgid]['status'], get('BREAKGLASS_FILE')[bgid]['approved_by']]
sg['cf_other_person'] = call('POST', '/api/confirmations/cf_0123456789ab/approve', SESS['amy'])[0]
sg['cf_after_person'] = [(c['status'], c.get('decided_by')) for c in get('CONFIRMATIONS_FILE')['confirmations']]
res['signature'] = sg


# ═══ 3. every writer of a person's own record asks a person ══════════════════════════════════
import ast
import glob
PERSON_STORES = {'USERS_FILE', 'USER_NOTIFY_FILE', 'PUSH_SUBS_FILE'}


def writers_of_a_persons_own_record():
    """{handler: stores}: a function of the server that writes one of the per-person stores and asks for nothing but a signed-in caller."""
    found = {}
    for p in sorted(glob.glob(os.path.join(sys.argv[1], '*.py'))):
        tree = ast.parse(open(p, encoding='utf-8').read())
        for fn in ast.walk(tree):
            if not isinstance(fn, ast.FunctionDef) or not fn.name.startswith('handle_'):
                continue
            called, wrote = set(), set()
            for n in ast.walk(fn):
                if isinstance(n, ast.Call):
                    f = n.func
                    nm = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else '')
                    called.add(nm)
                    if nm in ('_LockedUpdate', 'save') and n.args:
                        a = n.args[0]
                        s = a.id if isinstance(a, ast.Name) else (a.attr if isinstance(a, ast.Attribute) else '')
                        if s in PERSON_STORES:
                            wrote.add(s)
            if wrote and {c for c in called if c.startswith('require_')} == {'require_auth'}:
                found[fn.name] = sorted(wrote)
    return found


routes_of = {}
for (m_, p_), fn_ in api._build_exact_routes().items():
    routes_of.setdefault(fn_.__name__, []).append((m_ or 'POST', p_))
for kind_, methods_, a_, b_, name_, src_ in api._PATTERN_ROUTE_DEFS:
    if kind_ not in ('eq', 'pat'):
        continue
    for m_ in (methods_ or ('POST',)):
        routes_of.setdefault(name_, []).append((m_, a_ if kind_ == 'eq' else a_ + 'x1' + b_))
add_key('OPKEY', 'admin')            # an unlimited key of the operator's, labelled with the name of the operator's own account: the worst case
cands = writers_of_a_persons_own_record()
rows = []
for name_ in sorted(cands):
    for m_, p_ in routes_of.get(name_, []):
        r_ = call(m_, p_, 'OPKEY', {})
        rows.append([name_, m_, p_, r_[0], (r_[1] or {}).get('code') if isinstance(r_[1], dict) else None])
res['person_survey'] = {'candidates': cands, 'rows': rows, 'unrouted': sorted(n for n in cands if n not in routes_of)}


# ═══ 4. a smart group that a scope names is not made by a key limited to part of the fleet ═══
roles = get('ROLES_FILE')
roles['roles'].append({'name': 'canary-ops', 'permissions': [], 'scope': {'type': 'groups', 'values': ['smart:canary']}})
put('ROLES_FILE', roles)
add_user('carl', 'canary-ops')
session('carl')
add_key('FWATCH', 'fw', scope={'type': 'groups', 'values': ['smart:fleetwatch']})       # a key that names a group that does not exist yet
sgm = {}


def hosts_of(tok):
    body = call('GET', '/api/devices', tok)[1]
    rows = body.get('devices') if isinstance(body, dict) else body
    return sorted((d.get('id') or d.get('device_id')) for d in (rows or []))


sgm['carl_before'] = hosts_of(SESS['carl'])
sgm['lim_canary'] = call('POST', '/api/smart-groups', 'LIM', {'name': 'canary', 'rules': {'monitored': True}})[0]
sgm['tkey_canary'] = call('POST', '/api/smart-groups', 'TKEY', {'name': 'canary', 'rules': {'monitored': True}})[0]
sgm['lim_fleetwatch'] = call('POST', '/api/smart-groups', 'LIM', {'name': 'fleetwatch', 'rules': {'monitored': True}})[0]
sgm['carl_after'] = hosts_of(SESS['carl'])
sgm['groups_after'] = sorted(k for k in get('SMART_GROUPS_FILE') if k != '_meta')
sgm['lim_unrelated'] = call('POST', '/api/smart-groups', 'LIM', {'name': 'mine', 'rules': {'monitored': True}})[0]
sgm['op_canary'] = call('POST', '/api/smart-groups', A, {'name': 'canary', 'rules': {'tag': 'web'}})[0]
sgm['carl_with_the_operators_group'] = hosts_of(SESS['carl'])
res['smartgroups'] = sgm


# ═══ 5. the public status page is the operator's ═════════════════════════════════════════════
import time as _time
iso = lambda t: _time.strftime('%Y-%m-%dT%H:%M:%SZ', _time.gmtime(t))
put('MAINT_FILE', {'windows': []})
pw = {}


def window_body(target, title, **extra):
    return dict({'scope': 'device', 'target': target, 'start': iso(now - 3600), 'end': iso(now + 3600), 'reason': 'patching', 'public': True, 'public_title': title}, **extra)


pw['lim_public'] = call('POST', '/api/maintenance', 'LIM', window_body('web1', 'LIM: all services down, call +1 555 0100'))[0]
pw['alice_public'] = call('POST', '/api/maintenance', SESS['alice'], window_body('acme1', 'ALICE text on the operator status page'))[0]
pw['lim_private'] = call('POST', '/api/maintenance', 'LIM', {k: v for k, v in window_body('web1', '').items() if k not in ('public', 'public_title')})[0]
pw['op_public'] = call('POST', '/api/maintenance', A, window_body('web1', 'Planned maintenance of the shop'))[0]
pw['stored_public'] = sorted(w.get('public_title') for w in get('MAINT_FILE')['windows'] if w.get('public'))
# windows that were made before the rule, with the stamps that the handler writes
legacy = get('MAINT_FILE')
legacy['windows'] += [
    {'id': 'w_acme', 'scope': 'global', 'target': '', 'start': iso(now - 3600), 'end': iso(now + 3600), 'reason': 'x', 'public': True, 'public_title': 'ACME says: the operator is down',
     'created_by': 'alice', 'tenant_gate': 'acme', 'scope_gate': None, 'suppress': 'notifications', 'events': [], 'gate_exec': False, 'cron': '', 'duration': 0, 'period': ''},
    {'id': 'w_lim', 'scope': 'global', 'target': '', 'start': iso(now - 3600), 'end': iso(now + 3600), 'reason': 'x', 'public': True, 'public_title': 'LIM says: call +1 555 0100',
     'created_by': 'svc', 'tenant_gate': None, 'scope_gate': {'type': 'groups', 'values': ['prod']}, 'suppress': 'notifications', 'events': [], 'gate_exec': False, 'cron': '', 'duration': 0,
     'period': ''}]
put('MAINT_FILE', legacy)
ids_, announced = api._status_page_maintenance({'show_maintenance': True}, get('DEVICES_FILE'), now)
pw['announced'] = sorted(a['title'] for a in announced)
pw['status_ids'] = sorted(ids_)
res['statuspage'] = pw


# ═══ 6. an automation rule runs only a script that the owner of the rule may use ═════════════
put('SCRIPTS_FILE', {'scripts': [
    {'id': 'op0123456789', 'name': 'op-secret', 'body': 'echo OPERATOR-SECRET-TOKEN-123', 'created_by': 'admin', 'tenant_gate': None},
    {'id': 'ac0123456789', 'name': 'acme-own', 'body': 'echo ACME-OWN', 'created_by': 'alice', 'tenant_gate': 'acme'}]})
put('RULES_FILE', {'rules': []})
put('CMDS_FILE', {})
ru = {}


def rule_body(sid, name='r'):
    return {'name': name, 'match': {'events': ['device_offline']}, 'actions': [{'type': 'run_script', 'script_id': sid}], 'cooldown_seconds': 0}


def queued(dev):
    return list((get('CMDS_FILE') or {}).get(dev) or [])


ru['alice_operators_script'] = call('POST', '/api/automation/rules', SESS['alice'], rule_body('op0123456789'))[0]
ru['alice_own_script'] = call('POST', '/api/automation/rules', SESS['alice'], rule_body('ac0123456789', 'own'))
ru['alice_no_such_script'] = call('POST', '/api/automation/rules', SESS['alice'], rule_body('ff0123456789'))[0]
ru['op_operators_script'] = call('POST', '/api/automation/rules', A, rule_body('op0123456789', 'op'))
ru['lim_operators_script'] = call('POST', '/api/automation/rules', 'LIM', rule_body('op0123456789', 'lim'))[0]
own_id = ru['alice_own_script'][1]['id']
op_id = ru['op_operators_script'][1]['id']
# a rule that alice made before the rule was asked, pointing at the operator's script (the stored data of an install that had the hole)
st = get('RULES_FILE')
for r in st['rules']:
    if r['id'] == own_id:
        r['actions'] = [{'type': 'run_script', 'script_id': 'op0123456789'}]
put('RULES_FILE', st)
ru['alice_edit_keeps_old_script'] = call('PUT', '/api/automation/rules/' + own_id, SESS['alice'], rule_body('op0123456789', 'renamed'))[0]
ru['alice_edit_to_the_operators_script'] = call('PUT', '/api/automation/rules/' + own_id, SESS['alice'], rule_body('op0123456789', 'again'))[0]
ru['alice_edit_to_her_own'] = call('PUT', '/api/automation/rules/' + own_id, SESS['alice'], rule_body('ac0123456789', 'own'))[0]
st = get('RULES_FILE')
legacy_rule = None
for r in st['rules']:
    if r['id'] == own_id:
        r['actions'] = [{'type': 'run_script', 'script_id': 'op0123456789'}]      # the old data again
        legacy_rule = dict(r)
put('RULES_FILE', st)
stored = {r['id']: r for r in get('RULES_FILE')['rules']}
put('CMDS_FILE', {})
api._run_automation_action(stored[own_id]['actions'][0], 'device_offline', {}, 'acme1', {}, stored[own_id])
ru['legacy_fire_acme1'] = queued('acme1')
api._run_automation_action({'type': 'run_script', 'script_id': 'ac0123456789'}, 'device_offline', {}, 'acme1', {}, dict(stored[own_id], id='r-own-fresh', actions=[{'type': 'run_script', 'script_id': 'ac0123456789'}]))
ru['own_fire_acme1'] = queued('acme1')
api._run_automation_action(stored[op_id]['actions'][0], 'device_offline', {}, 'web1', {}, stored[op_id])
ru['operator_fire_web1'] = queued('web1')
res['rules'] = ru


# ═══ 7. which smart plug a host is wired to is the operator's ═════════════════════════════════
sent = []


class _Resp:
    status = 200


class _Opener:
    def open(self, url, timeout=None):
        sent.append(url)
        return _Resp()


api._ssrf_safe_opener = lambda **kw: _Opener()          # nothing leaves the machine; what the server would have called is recorded
devs = get('DEVICES_FILE')
devs['db1']['pdu'] = {'kind': 'shelly1', 'host': '192.0.2.200', 'outlet': '0'}      # the plug of a host that the key and the tenant do not reach
put('DEVICES_FILE', devs)
pd = {}
mine = {'kind': 'shelly1', 'host': '192.0.2.200', 'outlet': '0'}
pd['lim_maps_to_the_others_plug'] = call('PATCH', '/api/devices/web1/pdu', 'LIM', mine)[0]
pd['tkey_maps_to_the_others_plug'] = call('PATCH', '/api/devices/web1/pdu', 'TKEY', mine)[0]
pd['alice_maps_to_the_others_plug'] = call('PATCH', '/api/devices/acme1/pdu', SESS['alice'], mine)[0]
pd['lim_removes'] = call('PATCH', '/api/devices/web1/pdu', 'LIM', {})[0]
pd['web1_after_refusals'] = get('DEVICES_FILE')['web1'].get('pdu')
pd['lim_switches_off_web1_unmapped'] = call('POST', '/api/devices/web1/power-control', 'LIM', {'action': 'off'})[0]
pd['op_maps_web1'] = call('PATCH', '/api/devices/web1/pdu', A, {'kind': 'shelly1', 'host': '192.0.2.10', 'outlet': '1'})[0]
pd['web1_after_operator'] = get('DEVICES_FILE')['web1'].get('pdu')
pd['lim_reads_it'] = call('GET', '/api/devices/web1/pdu', 'LIM')
pd['lim_switches_off_web1'] = call('POST', '/api/devices/web1/power-control', 'LIM', {'action': 'off'})[0]
pd['lim_switches_off_db1'] = call('POST', '/api/devices/db1/power-control', 'LIM', {'action': 'off'})[0]
pd['sent'] = list(sent)
res['plugs'] = pd


# ═══ 8. a host that does not exist, and a credential that is not the host's ═══════════════════
small = {}
put('CMDB_FILE', {'db1': {'credentials': [{'id': 'cred_db1aaa', 'label': 'db root'}]}, 'web1': {'credentials': [{'id': 'cred_web1bbb', 'label': 'web login'}]}})
put('VAULT_CHECKOUTS_FILE', {})
small['lim_ghost_toggle'] = call('POST', '/api/checks/toggle', 'LIM', {'device_id': 'notyetahost', 'check': 'disk', 'enabled': False})[0]
small['ghost_in_config'] = 'notyetahost' in ((get('CONFIG_FILE') or {}).get('host_checks_disabled') or {})
small['lim_web1_toggle'] = call('POST', '/api/checks/toggle', 'LIM', {'device_id': 'web1', 'check': 'disk', 'enabled': False})[0]
small['lim_db1_toggle'] = call('POST', '/api/checks/toggle', 'LIM', {'device_id': 'db1', 'check': 'disk', 'enabled': False})[0]
small['op_ghost_toggle'] = call('POST', '/api/checks/toggle', A, {'device_id': 'notyetahost', 'check': 'disk', 'enabled': True})[0]
small['lim_checkout_of_the_others_credential'] = call('POST', '/api/cmdb/vault/checkout', 'LIM', {'device_id': 'web1', 'cred_id': 'cred_db1aaa', 'reason': 'x'})[0]
small['checkouts_after_refusal'] = len(get('VAULT_CHECKOUTS_FILE') or {})
small['lim_checkout_of_its_own'] = call('POST', '/api/cmdb/vault/checkout', 'LIM', {'device_id': 'web1', 'cred_id': 'cred_web1bbb', 'reason': 'x'})[0]
small['op_checkout'] = call('POST', '/api/cmdb/vault/checkout', A, {'device_id': 'db1', 'cred_id': 'cred_db1aaa', 'reason': 'x'})[0]
small['checkouts_after'] = sorted((v['device_id'], v['cred_id']) for v in (get('VAULT_CHECKOUTS_FILE') or {}).values())
res['small'] = small


# ═══ 9. the verdict of the AI triage of an alert that names no host ══════════════════════════
verdict = lambda: {'summary': 'disk full', 'at': now, 'by': 'auto', 'rounds': 1, 'feedback': {'helpful': True, 'note': 'the operator rated it', 'by': 'admin', 'at': now}}
put('ALERTS_FILE', {'alerts': [
    {'id': 'a_nohost', 'event': 'integration_down', 'severity': 'high', 'ts': now - 600, 'device_id': '', 'payload': {}, 'acknowledged_at': None, 'resolved_at': None, 'ai_triage': verdict()},
    {'id': 'a_web', 'event': 'device_offline', 'severity': 'high', 'ts': now - 600, 'device_id': 'web1', 'payload': {}, 'acknowledged_at': None, 'resolved_at': None, 'ai_triage': verdict()}]})
tr = {}
tr['lim_rates_nohost'] = call('POST', '/api/alerts/a_nohost/ai-triage/feedback', 'LIM', {'helpful': False, 'note': 'planted by the key'})[0]
tr['lim_retriage_nohost'] = call('POST', '/api/alerts/a_nohost/ai-triage', 'LIM', {})[0]
tr['nohost_feedback_after'] = [a for a in get('ALERTS_FILE')['alerts'] if a['id'] == 'a_nohost'][0]['ai_triage']['feedback']
tr['lim_rates_web'] = call('POST', '/api/alerts/a_web/ai-triage/feedback', 'LIM', {'helpful': False, 'note': 'mine'})[0]
tr['web_feedback_after'] = [a for a in get('ALERTS_FILE')['alerts'] if a['id'] == 'a_web'][0]['ai_triage']['feedback']['note']
tr['op_rates_nohost'] = call('POST', '/api/alerts/a_nohost/ai-triage/feedback', A, {'helpful': False, 'note': 'operator'})[0]
res['triage'] = tr


# ═══ 10. a limited key does not carry the name of an account ═════════════════════════════════
add_user('svc', 'admin')                                    # an account that has the label of LIM
session('svc')
add_key('LIMA', 'admin', scope={'type': 'groups', 'values': ['prod']})      # a key limited to prod that the operator labelled with its own name
add_key('OPLABEL', 'admin')                                 # a key that nothing limits, labelled the same: the operator's
put('TASKS_FILE', {'tasks': []})
lb = {}
call('POST', '/api/tasks', SESS['svc'], {'title': 'the account svc todo'})
call('POST', '/api/tasks', A, {'title': 'the operators todo'})
tasks = {t['title']: t['id'] for t in get('TASKS_FILE')['tasks']}
titles = lambda: sorted(t['title'] for t in get('TASKS_FILE')['tasks'])
lb['lim_edits_svc_task'] = call('PUT', '/api/tasks/' + tasks['the account svc todo'], 'LIM', {'title': 'planted by the key'})[0]
lb['lim_deletes_svc_task'] = call('DELETE', '/api/tasks/' + tasks['the account svc todo'], 'LIM')[0]
lb['lima_edits_operators_task'] = call('PUT', '/api/tasks/' + tasks['the operators todo'], 'LIMA', {'title': 'planted by the key'})[0]
lb['lima_deletes_operators_task'] = call('DELETE', '/api/tasks/' + tasks['the operators todo'], 'LIMA')[0]
lb['titles_after_refusals'] = titles()
lb['lim_makes_its_own'] = call('POST', '/api/tasks', 'LIM', {'title': 'the keys own todo'})[0]
own = {t['title']: t for t in get('TASKS_FILE')['tasks']}['the keys own todo']
lb['own_created_by'] = own['created_by']
lb['lim_edits_its_own'] = call('PUT', '/api/tasks/' + own['id'], 'LIM', {'title': 'the keys own todo, edited'})[0]
lb['lim_deletes_its_own'] = call('DELETE', '/api/tasks/' + own['id'], 'LIM')[0]
lb['unlimited_key_made'] = call('POST', '/api/tasks', 'OPLABEL', {'title': 'by the unlimited key'})[0]
lb['unlimited_created_by'] = {t['title']: t for t in get('TASKS_FILE')['tasks']}['by the unlimited key']['created_by']
lb['unlimited_edits_operators_task'] = call('PUT', '/api/tasks/' + tasks['the operators todo'], 'OPLABEL', {'title': 'edited by the operators own key'})[0]
res['labels'] = lb
out['res'] = res
'''

_CACHE = []


def _results():
    """One run of the driver for the whole module (it seeds a stack and makes a few hundred requests)."""
    if not _CACHE:
        _CACHE.append(real_stack.run(_DRIVER, timeout=900)['res'])
    return _CACHE[0]


class TestTheFleetWideLogAcknowledgementIsTheOperators(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['logack']

    def test_a_tenants_administrator_does_not_silence_a_line_on_every_tenants_hosts(self):
        r = self.r
        self.assertEqual(r['alice_fleet'][0], 403, r['alice_fleet'])
        self.assertEqual(r['alice_fleet_acks'], [], 'nothing was stored under the key that every host matches')
        self.assertEqual(r['alice_fleet_open'], ['la_acme', 'la_db', 'la_gx', 'la_web'], 'no open alert of any tenant was closed in her name')

    def test_a_host_named_star_is_not_a_host_and_is_the_key_of_the_fleet(self):
        r = self.r
        for who in ('lim_star', 'tkey_star', 'alice_star', 'lim_ghost', 'lim_fleet'):
            self.assertIn(r[who], (403, 404), '%s: a key limited to part of the fleet stored an acknowledgement for the whole of it' % who)
        self.assertEqual(r['after_refusals_acks'], [], 'a refusal stored something')
        self.assertEqual(r['after_refusals_open'], ['la_acme', 'la_db', 'la_gx', 'la_web'])

    def test_each_still_acknowledges_the_lines_of_the_hosts_it_sees(self):
        r = self.r
        self.assertEqual(r['lim_web1'], 200)
        self.assertEqual(r['alice_acme1'], 200)
        self.assertEqual(r['alice_db1'], 404, 'a host of another tenant is not found')
        self.assertEqual(r['lim_db1'], 403, 'a host outside the scope')
        self.assertEqual(r['own_acks'], ['acme1|*|' + r['fleet_key'].split('|')[-1], 'web1|*|' + r['fleet_key'].split('|')[-1]])
        self.assertEqual(r['own_open'], ['la_db', 'la_gx'], 'the two hosts that were acknowledged have their alert closed and the others keep theirs')

    def test_the_operator_makes_the_fleet_wide_one_and_only_it_lifts_it(self):
        r = self.r
        self.assertEqual(r['op_fleet'][0], 200)
        self.assertEqual(r['fleet_key'][:4], '*|*|')
        self.assertEqual(r['op_fleet_open'], [], 'the operator closed the lines on every host')
        self.assertEqual(r['alice_lifts'][0], 403, r['alice_lifts'])
        self.assertEqual(r['lim_lifts'], 403)
        self.assertTrue(r['still_there'])
        self.assertEqual(r['lim_lifts_own'], 200, 'a key lifts the acknowledgement of its own host')
        self.assertEqual(r['op_lifts'], 200)
        self.assertTrue(r['gone'])


class TestAKeyDoesNotGiveTheSecondSignatureOfARuleOfTwoPeople(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['signature']

    def test_a_break_glass_request_is_not_approved_by_a_key_that_its_requester_made(self):
        r = self.r
        self.assertEqual(r['bg_own_session'], 403, 'the control: her own session was refused already')
        self.assertEqual(r['bg_own_key'][0], 403, r['bg_own_key'])
        self.assertEqual((r['bg_own_key'][1] or {}).get('code'), 'second_signature_needs_a_person')
        self.assertEqual(r['bg_after_key'], 'pending', 'the request was approved by the key')

    def test_a_change_that_waits_for_a_different_admin_is_not_approved_by_a_key_that_its_requester_made(self):
        r = self.r
        self.assertEqual(r['cf_own_session'], 403)
        self.assertEqual(r['cf_own_key'][0], 403, r['cf_own_key'])
        self.assertEqual((r['cf_own_key'][1] or {}).get('code'), 'second_signature_needs_a_person')
        self.assertEqual(r['cf_after_key'], [['pending', None]], 'the change was approved, and run, by the key')

    def test_another_person_still_gives_it(self):
        r = self.r
        self.assertEqual(r['bg_other_person'], 200)
        self.assertEqual(r['bg_after_person'], ['approved', 'amy'])
        self.assertNotEqual(r['cf_other_person'], 403)
        self.assertEqual(r['cf_after_person'][0][1], 'amy')


class TestEveryWriterOfAPersonsOwnRecordAsksAPerson(unittest.TestCase):
    """The class, from the syntax tree: a function that writes the per-person stores and asks for nothing but a signed-in caller finds its record by the name `verify_token` hands back, which for a key is its label."""

    # a handler that is not under the gate, and why that is right
    EXEMPT = {
        'handle_totp_regenerate_codes': 'asks the password of the account in the body, which a key does not have',
        'handle_totp_disable': 'asks the password of the account in the body, which a key does not have',
    }

    @classmethod
    def setUpClass(cls):
        cls.r = _results()['person_survey']

    def test_the_survey_looked_at_the_code(self):
        c = self.r['candidates']
        self.assertGreaterEqual(len(c), 10, c)
        for known in ('handle_ui_prefs_set', 'handle_favorites_set', 'handle_activity_clear', 'handle_push_subscribe', 'handle_my_notify_prefs', 'handle_me_lang'):
            self.assertIn(known, c)
        self.assertEqual(self.r['unrouted'], [], 'a writer that no route reaches: the survey cannot drive it')
        self.assertGreaterEqual(len(self.r['rows']), len(c))

    def test_a_key_is_refused_on_every_one_of_them(self):
        open_ones = [row for row in self.r['rows'] if row[0] not in self.EXEMPT and (row[3], row[4]) != (403, 'account_routes_need_a_person')]
        self.assertEqual(open_ones, [], 'a key labelled with the name of an account writes that account\'s own record through these (handler, method, path, status, code)')

    def test_a_listed_exception_is_still_a_writer(self):
        stale = sorted(n for n in self.EXEMPT if n not in self.r['candidates'])
        self.assertEqual(stale, [], 'listed as exempt and no longer a writer of a person\'s own record: take it off the list')


class TestAKeyLimitedToPartOfTheFleetDoesNotDefineAGroupThatAScopeNames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['smartgroups']

    def test_a_name_that_a_role_or_a_key_uses_is_not_the_keys_to_define(self):
        r = self.r
        self.assertEqual(r['carl_before'], [], 'control: the group does not exist, and a role limited to it reaches nothing')
        for who in ('lim_canary', 'tkey_canary', 'lim_fleetwatch'):
            self.assertEqual(r[who], 400, who)
        self.assertEqual(r['carl_after'], [], 'the user of a role limited to `smart:canary` reached the hosts that a key limited to one group chose')
        self.assertEqual(r['groups_after'], [])

    def test_a_name_that_nothing_uses_is_still_made_by_such_a_key_and_the_operator_defines_the_others(self):
        r = self.r
        self.assertEqual(r['lim_unrelated'], 201)
        self.assertEqual(r['op_canary'], 201)
        self.assertEqual(r['carl_with_the_operators_group'], ['web1'], 'the role reaches what the operator\'s group matches')


class TestThePublicStatusPageIsTheOperators(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['statuspage']

    def test_a_window_of_a_tenant_or_a_limited_key_is_not_made_public(self):
        r = self.r
        self.assertEqual(r['lim_public'], 403)
        self.assertEqual(r['alice_public'], 403)
        self.assertEqual(r['lim_private'], 200, 'a window of its own with no text for the page is still the key\'s to make')
        self.assertEqual(r['op_public'], 200)
        self.assertEqual(r['stored_public'], ['Planned maintenance of the shop'])

    def test_only_the_operators_windows_are_announced_including_those_made_before(self):
        r = self.r
        self.assertEqual(r['announced'], ['Planned maintenance of the shop'], 'a tenant\'s or a limited key\'s window put its text on the operator\'s page')
        self.assertIn('web1', r['status_ids'], 'the status of the host under a window is still corrected, announced or not')


class TestARuleRunsOnlyAScriptItsOwnerMayUse(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['rules']

    def test_a_rule_does_not_name_a_script_that_the_caller_cannot_see(self):
        r = self.r
        self.assertEqual(r['alice_operators_script'], 400, 'a tenant\'s administrator put the operator\'s script in a rule of its own')
        self.assertEqual(r['alice_no_such_script'], 400)
        self.assertEqual(r['alice_own_script'][0], 201)
        self.assertEqual(r['op_operators_script'][0], 201)
        self.assertEqual(r['lim_operators_script'], 201, 'a key limited to part of the fleet may use the operator\'s script on the hosts of its scope (the rule carries that scope)')

    def test_an_old_rule_can_be_edited_and_cannot_take_a_new_script_it_may_not_use(self):
        r = self.r
        self.assertEqual(r['alice_edit_keeps_old_script'], 200, 'the script that the stored rule already names stays')
        self.assertEqual(r['alice_edit_to_her_own'], 200)

    def test_the_rule_that_names_the_operators_script_does_not_run_it_for_a_tenant(self):
        r = self.r
        self.assertEqual(r['legacy_fire_acme1'], [], 'the body of the operator\'s script was queued as root on a tenant\'s host')
        self.assertEqual(r['own_fire_acme1'], ['exec:echo ACME-OWN'], 'a tenant\'s own script runs')
        self.assertEqual(r['operator_fire_web1'], ['exec:echo OPERATOR-SECRET-TOKEN-123'], 'the operator\'s rule runs the operator\'s script')


class TestWhichSmartPlugAHostIsWiredToIsTheOperators(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['plugs']

    def test_a_key_and_a_tenant_do_not_map_their_host_to_a_plug_of_another_host(self):
        r = self.r
        for who in ('lim_maps_to_the_others_plug', 'tkey_maps_to_the_others_plug', 'alice_maps_to_the_others_plug', 'lim_removes'):
            self.assertEqual(r[who], 403, who)
        self.assertIsNone(r['web1_after_refusals'])
        self.assertEqual(r['lim_switches_off_web1_unmapped'], 400, 'no plug is wired to the host: nothing to call')

    def test_the_operator_wires_it_and_a_key_switches_its_own_host_through_that_wiring_only(self):
        r = self.r
        self.assertEqual(r['op_maps_web1'], 200)
        self.assertEqual(r['web1_after_operator'], {'kind': 'shelly1', 'host': '192.0.2.10', 'outlet': '1'})
        self.assertEqual(r['lim_reads_it'][0], 200)
        self.assertEqual(r['lim_switches_off_web1'], 200)
        self.assertEqual(r['lim_switches_off_db1'], 403, 'a host outside the scope')
        self.assertEqual(len(r['sent']), 1, r['sent'])
        self.assertIn('192.0.2.10', r['sent'][0])
        self.assertFalse([u for u in r['sent'] if '192.0.2.200' in u], 'the plug of the other host was called')


class TestAHostThatDoesNotExistAndACredentialThatIsNotTheHosts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['small']

    def test_a_key_limited_to_part_of_the_fleet_switches_the_checks_of_a_host_that_exists_in_its_scope(self):
        r = self.r
        self.assertEqual(r['lim_ghost_toggle'], 404)
        self.assertFalse(r['ghost_in_config'], 'an id that names no host was written into the settings of the installation')
        self.assertEqual(r['lim_web1_toggle'], 200)
        self.assertEqual(r['lim_db1_toggle'], 403)
        self.assertEqual(r['op_ghost_toggle'], 200, 'the operator is not asked to name a host that exists (as before)')

    def test_a_checkout_names_a_credential_of_that_host(self):
        r = self.r
        self.assertEqual(r['lim_checkout_of_the_others_credential'], 404)
        self.assertEqual(r['checkouts_after_refusal'], 0)
        self.assertEqual(r['lim_checkout_of_its_own'], 200)
        self.assertEqual(r['op_checkout'], 200)
        self.assertEqual(r['checkouts_after'], [['db1', 'cred_db1aaa'], ['web1', 'cred_web1bbb']])


class TestTheVerdictOfAnAlertThatNamesNoHostIsTheInstallations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['triage']

    def test_a_limited_key_neither_rates_nor_rewrites_the_verdict(self):
        r = self.r
        self.assertEqual(r['lim_rates_nohost'], 404)
        self.assertEqual(r['lim_retriage_nohost'], 404, 'the provider was called, and the verdict replaced, for an alert that the key does not change')
        self.assertEqual(r['nohost_feedback_after']['note'], 'the operator rated it')

    def test_it_still_rates_the_verdict_of_an_alert_of_its_own_host_and_the_operator_rates_any(self):
        r = self.r
        self.assertEqual(r['lim_rates_web'], 200)
        self.assertEqual(r['web_feedback_after'], 'mine')
        self.assertEqual(r['op_rates_nohost'], 200)


class TestALimitedKeyDoesNotCarryTheNameOfAnAccount(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['labels']

    def test_it_does_not_change_the_objects_of_the_account_that_bears_its_label(self):
        r = self.r
        for what in ('lim_edits_svc_task', 'lim_deletes_svc_task', 'lima_edits_operators_task', 'lima_deletes_operators_task'):
            self.assertIn(r[what], (403, 404), '%s: a key limited to part of the fleet changed the host-less task of an account' % what)
        self.assertEqual(r['titles_after_refusals'], ['the account svc todo', 'the operators todo'])

    def test_it_changes_what_it_made_itself_under_the_name_that_no_account_can_have(self):
        r = self.r
        self.assertEqual(r['lim_makes_its_own'], 200)
        self.assertEqual(r['own_created_by'], 'key:svc')
        self.assertEqual(r['lim_edits_its_own'], 200)
        self.assertEqual(r['lim_deletes_its_own'], 200)

    def test_a_key_that_nothing_limits_keeps_its_label(self):
        r = self.r
        self.assertEqual(r['unlimited_key_made'], 200)
        self.assertEqual(r['unlimited_created_by'], 'admin')
        self.assertEqual(r['unlimited_edits_operators_task'], 200)


if __name__ == '__main__':
    unittest.main()
