#!/usr/bin/env python3
"""8.0.2 (the twelfth read): the eleventh batch of fixes, read by someone who had not written it (`tests/real_stack.py`; `alice` administers the tenant acme, `bob` the tenant globex, `vic` is a
viewer of acme, `admin` is the operator, web1 is the operator's, acme1 is acme's).

What came back:

  * **a tenant's monitoring script kept running as root on a host that the operator had handed to another tenant** (High). The heartbeat handed the agent every script whose `assigned_devices` named the
    host and asked nothing of the script's owner; after the move the second customer's administrator read, changed and deleted the first one's script, which the first one could no longer see;
  * **the first customer's inbound tokens kept writing on the host** (alerts into the second customer's inbox, lines into the host's log buffer) and its ITSM token closed the second customer's alerts,
    because the callback read the tenant of the host the token was pinned to, which was the second's by then;
  * **jobs and tokens carried no scope**: a key limited to the group prod made a schedule job, a backup job, a network scan schedule, a script and a token on a host of prod; the operator moved the host to
    another group, out of the key's scope, and all of them went on acting on it;
  * **a tenant wrote the address that the server connects to**: an agentless host's `ip` (and `ssh_host`) is free text, and the server pings it, asks it over SNMP, calls the RouterOS and OPNsense clients
    at it, scans it, wakes it, runs a playbook on it, fetches an image manifest from the registry named by an image that it reports and, through the web terminal, opens an SSH session to whatever
    the browser names. The platform's own network is not a tenant's. The server's own SSH key (agentless SSH) was used for the host of a tenant with the `ssh_host` and `ssh_user` that the tenant had
    written, so a tenant's administrator ran commands as any user on any host that trusts the key;
  * what the first owner leaves behind on the host (queued commands, mutes), a ticket that followed the host to the second customer, the answer of an account's deletion that named another tenant's keys,
    and the old jobs whose maker the row does not name (an account that was deleted, a key).
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_HANDOVER = r'''
import time
res = {}
A = SESS['admin']
SA = SESS['alice']
SB = SESS['bob']
adm = session('admin', stepped_up=True)
devs = get('DEVICES_FILE')
devs['acme1']['token'] = 'tok-acme1'
devs['web1']['token'] = 'tok-web1'
devs['glx1'] = {'name': 'globex-one', 'hostname': 'globex-one', 'group': 'prod', 'os': 'Debian 12', 'last_seen': now, 'monitored': True, 'tenant': 'globex', 'token': 'tok-glx1'}
devs['acme2'] = {'name': 'acme-two', 'hostname': 'acme-two', 'group': 'prod', 'os': 'Debian 12', 'last_seen': now, 'monitored': True, 'tenant': 'acme',
                 'depends_on': ['acme1'], 'connected_to': 'acme1'}
devs['acme1']['depends_on'] = ['acme2', 'web1']          # acme-one depends on a host of acme and on one of the operator's; acme-two depends on it, and each is drawn beside the other
devs['acme1']['connected_to'] = 'acme2'
put('DEVICES_FILE', devs)
add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})


def hb(dev, tok):
    r = call('POST', '/api/heartbeat', None, {'device_id': dev, 'token': tok, 'version': '8.0.2', 'hostname': dev, 'sysinfo': {}}, ip='198.51.100.77')
    js = r[1] if isinstance(r[1], dict) else {}
    return [s.get('name') for s in (js.get('custom_scripts') or [])]


def queue(dev):
    return [str(c)[:40] for c in ((get('CMDS_FILE') or {}).get(dev) or [])]


def alerts_titles(tok):
    r = call('GET', '/api/alerts', tok)
    rows = r[1].get('alerts') if isinstance(r[1], dict) else r[1]
    return [str(a.get('title')) for a in (rows or [])]


# ---- what the first customer sets up on acme1 (a host of acme) ---------------------------------------------------------------------
r = call('POST', '/api/custom-scripts', SA, {'name': 'acme-monitor', 'body': 'echo ACME-ROOT-CODE\n', 'assigned_devices': ['acme1']})
res['alice_script'] = [r[0], (r[1] or {}).get('tenant_gate')]
sid_acme = (r[1] or {}).get('id')
r = call('POST', '/api/custom-scripts', A, {'name': 'operator-monitor', 'body': 'echo OPERATOR-CODE\n', 'assigned_devices': ['acme1']})
res['operator_script'] = [r[0], (r[1] or {}).get('tenant_gate')]
toks = {}
for kind in ('alert', 'syslog', 'snmp_trap', 'itsm'):
    r = call('POST', '/api/inbound-webhooks', SA, {'label': 'acme-%s' % kind, 'scope_device_id': 'acme1', 'kind': kind})
    toks[kind] = (r[1] or {}).get('token')
res['token_stamps'] = sorted({(t.get('tenant_gate'), t.get('scope_gate') is None) for t in (get('INBOUND_WEBHOOKS_FILE').get('tokens') or [])}, key=str)
r = call('POST', '/api/tickets', SA, {'subject': 'acme ticket for acme1', 'device_id': 'acme1'})
res['alice_ticket'] = [r[0], (r[1] or {}).get('error')]
tk = [t for t in (get('TICKETS_FILE').get('tickets') or []) if t.get('subject') == 'acme ticket for acme1']
tid = tk[0]['id'] if tk else ''
res['ticket_stamp'] = tk[0].get('tenant_gate') if tk else None
r = call('POST', '/api/alert-mutes', SA, {'device_id': 'acme1', 'event': 'device_offline'})
res['alice_mutes'] = [r[0], (r[1] or {}).get('error')]
cfg = get('CONFIG_FILE')
cfg['exposure_mutes'] = [{'device_id': 'acme1', 'port': 22}, {'device_id': 'web1', 'port': 80}]
put('CONFIG_FILE', cfg)
al = get('ALERTS_FILE')
rows = (al.get('alerts') if isinstance(al, dict) else al) or []
rows.append({'id': 'a-glx', 'event': 'device_offline', 'device_id': 'glx1', 'device_name': 'globex-one', 'ts': now - 50, 'created_at': now - 50, 'severity': 'high', 'title': 'globex-one offline', 'ticket_ref': 'GLX-101', 'payload': {'device_id': 'glx1'}})
put('ALERTS_FILE', {'alerts': rows})
res['before'] = {
    'heartbeat_scripts': hb('acme1', 'tok-acme1'),
    'alert_token': call('POST', '/api/webhook/in/%s' % toks['alert'], None, {'severity': 'critical', 'title': 'BEFORE-MOVE', 'body': 'x'})[0],
    'muted': bool(api._alert_muted('device_offline', {'device_id': 'acme1'})),
    'exposure_rules': [m.get('device_id') for m in (get('CONFIG_FILE').get('exposure_mutes') or [])],
}

# ---- a limited key's objects on web1, before the move of anything ------------------------------------------------------------------
lim = {}
r = call('POST', '/api/schedule', 'LIM', {'device_id': 'web1', 'command': 'upgrade_packages', 'cron': '0 4 * * *'})
lim['job'] = r[0]
r = call('POST', '/api/backup-jobs', 'LIM', {'name': 'lim-backup', 'command': 'echo LIM-BACKUP', 'device_ids': ['web1'], 'cron': '* * * * *'})
lim['backup'] = r[0]
r = call('POST', '/api/custom-scripts', 'LIM', {'name': 'lim-script', 'body': 'echo LIM-ROOT-CODE\n', 'assigned_devices': ['web1']})
lim['script'] = r[0]
r = call('POST', '/api/inbound-webhooks', 'LIM', {'label': 'lim-token', 'scope_device_id': 'web1', 'kind': 'alert'})
lim['token'] = r[0]
lim_tok = (r[1] or {}).get('token')
r = call('POST', '/api/netscan-schedules', 'LIM', {'device_id': 'web1', 'subnet': '10.9.0.0/24', 'interval_minutes': 15})
lim['netscan'] = r[0]
res['limited_made'] = lim
res['limited_stamps'] = {
    'schedule': [j.get('scope_gate') for j in (get('SCHEDULE_FILE').get('jobs') or []) if j.get('device_id') == 'web1'],
    'backup': [j.get('scope_gate') for j in (get('BACKUP_JOBS_FILE').get('jobs') or [])],
    'netscan': [v.get('scope_gate') for v in (get('NETSCAN_SCHEDULES_FILE') or {}).values()],
    'token': [t.get('scope_gate') for t in (get('INBOUND_WEBHOOKS_FILE').get('tokens') or []) if t.get('label') == 'lim-token'],
}


def fire_everything_on_web1():
    """Fire every stored job that names web1 and report what ended up queued for it."""
    put('CMDS_FILE', {})
    for j in (get('SCHEDULE_FILE').get('jobs') or []):
        if j.get('device_id') == 'web1':
            api._fire_schedule_job(dict(j))
    bj = get('BACKUP_JOBS_FILE')
    for j in bj.get('jobs', []):
        j['last_fired_minute'] = int(time.time()) // 60 - 1
    put('BACKUP_JOBS_FILE', bj)
    api.process_backup_jobs()
    put('NETSCAN_SCHEDULES_FILE', {k: dict(v, last_run=0) for k, v in (get('NETSCAN_SCHEDULES_FILE') or {}).items()})
    (api.DATA_DIR / '.netscan_sched_check').unlink(missing_ok=True)
    api.run_netscan_schedules_if_due()
    return sorted({str(c)[:12] for c in (get('CMDS_FILE') or {}).get('web1', [])})


res['limited_before'] = {'queued': fire_everything_on_web1(), 'scripts': hb('web1', 'tok-web1'),
                         'token': call('POST', '/api/webhook/in/%s' % lim_tok, None, {'severity': 'critical', 'title': 'LIM-BEFORE', 'body': 'x'})[0]}
r = call('POST', '/api/devices/web1', adm, {'group': 'dev'})
res['regroup'] = [r[0], get('DEVICES_FILE')['web1'].get('group')]
res['limited_after'] = {'queued': fire_everything_on_web1(), 'scripts': hb('web1', 'tok-web1'),
                        'token': call('POST', '/api/webhook/in/%s' % lim_tok, None, {'severity': 'critical', 'title': 'LIM-AFTER', 'body': 'x'})[0],
                        'operator_job_still_acts': True}
r = call('POST', '/api/devices/web1', adm, {'group': 'prod'})        # back in the scope: the objects of the key act again (nothing was deleted)
res['limited_back_in_scope'] = {'queued': fire_everything_on_web1(), 'token': call('POST', '/api/webhook/in/%s' % lim_tok, None, {'severity': 'critical', 'title': 'LIM-BACK', 'body': 'x'})[0]}

# ---- old rows whose maker the row does not name -------------------------------------------------------------------------------------
sched = get('SCHEDULE_FILE')
jobs = sched.setdefault('jobs', [])
base = {'device_id': 'acme1', 'device_name': 'acme-one', 'command': 'upgrade_packages', 'run_at': None, 'cron': '0 4 * * *', 'created': now - 500, 'recurring': True}
jobs.append(dict(base, id='legacy-unknown', actor='svc-old-key'))               # a key's free-text label, or an account that was deleted
jobs.append(dict(base, id='legacy-operator', actor='admin'))                     # the operator's account (alive, older than the row)
jobs.append(dict(base, id='legacy-alice', actor='alice'))                        # a tenant's account (alive, older than the row)
put('SCHEDULE_FILE', sched)


def fire_legacy():
    out = {}
    for jid in ('legacy-unknown', 'legacy-operator', 'legacy-alice'):
        put('CMDS_FILE', {})
        j = [x for x in (get('SCHEDULE_FILE').get('jobs') or []) if x.get('id') == jid][0]
        api._fire_schedule_job(dict(j))
        out[jid] = bool((get('CMDS_FILE') or {}).get('acme1'))
    return out


res['legacy_before_the_move'] = fire_legacy()

# a command that alice queues for her host (queued after the control heartbeat above, which would have collected it)
r = call('POST', '/api/exec', SA, {'device_id': 'acme1', 'cmd': 'echo ALICE-QUEUED-BEFORE-THE-MOVE'})
res['alice_queues'] = [r[0], (r[1] or {}).get('error')]
res['queue_before'] = queue('acme1')

# ---- the move ----------------------------------------------------------------------------------------------------------------------
r = call('POST', '/api/devices/acme1', adm, {'tenant': 'globex'})
res['move'] = [r[0], (r[1] or {}).get('error')]
rec = get('DEVICES_FILE')['acme1']
res['host_after'] = {'tenant': rec.get('tenant'), 'since_is_recent': isinstance(rec.get('tenant_since'), int) and abs(rec['tenant_since'] - int(time.time())) < 120}
_audit = get('AUDIT_LOG_FILE')
_entries = (_audit.get('entries') if isinstance(_audit, dict) else _audit) or []
res['audit_line'] = [str(e.get('detail')) for e in _entries if isinstance(e, dict) and e.get('action') == 'device_save_bulk' and 'handed_over' in str(e.get('detail'))][-1:]

# scripts
res['after_scripts'] = {
    'heartbeat': hb('acme1', 'tok-acme1'),
    'alice_script_assigned_to': (get('CUSTOM_SCRIPTS_FILE').get(sid_acme) or {}).get('assigned_devices'),
    'bob_get': call('GET', '/api/custom-scripts/%s' % sid_acme, SB)[0],
    'bob_put': call('PUT', '/api/custom-scripts/%s' % sid_acme, SB, {'body': 'echo BOB-CHANGED\n'})[0],
    'bob_delete': call('DELETE', '/api/custom-scripts/%s' % sid_acme, SB)[0],
    'script_body_kept': (get('CUSTOM_SCRIPTS_FILE').get(sid_acme) or {}).get('body', '')[:20],
    'bob_lists': [s.get('name') for s in ((call('GET', '/api/custom-scripts', SB)[1] or {}).get('scripts') or [])],
}
# the operator hands the first customer's script to a host of the second (assigned_devices is the operator's to write): the owner is the test, not the assignment
r = call('PUT', '/api/custom-scripts/%s' % sid_acme, adm, {'assigned_devices': ['glx1']})
res['cross'] = {
    'assign': r[0],
    'assigned_to': (get('CUSTOM_SCRIPTS_FILE').get(sid_acme) or {}).get('assigned_devices'),
    'heartbeat_of_glx1': hb('glx1', 'tok-glx1'),
    'bob_get': call('GET', '/api/custom-scripts/%s' % sid_acme, SB)[0],
    'bob_put': call('PUT', '/api/custom-scripts/%s' % sid_acme, SB, {'body': 'echo BOB-CHANGED\n'})[0],
    'bob_delete': call('DELETE', '/api/custom-scripts/%s' % sid_acme, SB)[0],
    'body_kept': (get('CUSTOM_SCRIPTS_FILE').get(sid_acme) or {}).get('body', '')[:20],
}
_d = get('DEVICES_FILE')
res['links_after'] = {'acme1_depends_on': _d['acme1'].get('depends_on'), 'acme1_connected_to': _d['acme1'].get('connected_to'),
                      'acme2_depends_on': _d['acme2'].get('depends_on'), 'acme2_connected_to': _d['acme2'].get('connected_to')}
# what is queued, muted
res['after_queue_mutes'] = {
    'queue': queue('acme1'),
    'muted': bool(api._alert_muted('device_offline', {'device_id': 'acme1'})),
    'mute_rows': len((get('ALERT_MUTES_FILE') or {}).get('mutes') or []),
    'exposure_rules': [m.get('device_id') for m in (get('CONFIG_FILE').get('exposure_mutes') or [])],
}
# tokens
tk_after = {}
tk_after['alert'] = call('POST', '/api/webhook/in/%s' % toks['alert'], None, {'severity': 'critical', 'title': 'AFTER-MOVE forged', 'body': 'x'})[0]
tk_after['syslog'] = call('POST', '/api/syslog/in/%s' % toks['syslog'], None, {'lines': ['<3>kernel: forged line']})[0]
tk_after['snmp_trap'] = call('POST', '/api/snmp/trap/%s' % toks['snmp_trap'], None, {'traps': [{'oid': '.1.3.6.1.4.1.9', 'value': 'forged', 'agent': '10.1.1.5', 'type': 'trap'}]})[0]
r = call('POST', '/api/itsm/in/%s' % toks['itsm'], None, {'ticket_ref': 'GLX-101', 'status': 'closed'})
tk_after['itsm'] = [r[0], (r[1] or {}).get('resolved')]
res['after_tokens'] = tk_after
ar = get('ALERTS_FILE')
ar = ar.get('alerts') if isinstance(ar, dict) else ar
res['globex_alert_still_open'] = not [a for a in ar if a.get('id') == 'a-glx'][0].get('resolved_at')
res['forged_alert_in_bobs_inbox'] = [t for t in alerts_titles(SB) if 'AFTER-MOVE' in t]
res['token_lists'] = {'bob': [t.get('label') for t in ((call('GET', '/api/inbound-webhooks', SB)[1] or {}).get('tokens') or [])],
                      'alice': [t.get('label') for t in ((call('GET', '/api/inbound-webhooks', SA)[1] or {}).get('tokens') or [])]}
# the ticket stays the first customer's
res['after_ticket'] = {'alice': call('GET', '/api/tickets/%s' % tid, SA)[0], 'bob': call('GET', '/api/tickets/%s' % tid, SB)[0]}
# the legacy rows
res['legacy_after_the_move'] = fire_legacy()
out['res'] = res
'''

_ADDRESSES = r'''
import socket
import threading
import time as _t
res = {}
A = SESS['admin']
SA = SESS['alice']
SB = SESS['bob']
adm = session('admin', stepped_up=True)
UDP = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
UDP.bind(('127.0.0.1', 0))
UDP_PORT = UDP.getsockname()[1]
HITS = []


def udp_loop():
    while True:
        try:
            d, a = UDP.recvfrom(2048)
        except OSError:
            return
        HITS.append(len(d))


threading.Thread(target=udp_loop, daemon=True).start()

# ---- the rule itself, for a host of acme and a host of the operator's organisation
tenant_host = {'name': 't', 'tenant': 'acme'}
operator_host = {'name': 'o'}
names = {'public.example.test': ['8.8.8.8'], 'mixed.example.test': ['8.8.8.8', '10.0.0.7'], 'inside.example.test': ['192.168.4.4'], 'v6.example.test': ['2606:4700::1111']}
real_gai = socket.getaddrinfo


LOOKUPS = []


def fake_gai(host, *a, **k):
    LOOKUPS.append(host)
    if host in names:
        return [(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_STREAM, 6, '', (ip, 0)) for ip in names[host]]
    if host == 'nowhere.example.test':
        raise socket.gaierror(-2, 'not known')
    return real_gai(host, *a, **k)


socket.getaddrinfo = fake_gai
LOOKUPS.clear()
probe = lambda dev, addr: api._tenant_probe_address(dev, addr)
res['rule'] = {
    'tenant': {a: probe(tenant_host, a) for a in ('8.8.8.8', '10.0.0.5', '192.168.1.1', '172.16.0.9', '100.64.0.1', '127.0.0.1', '169.254.169.254', '0.0.0.0', '::1', 'fe80::1', 'fd00::1',
                                                    '::ffff:10.0.0.1', '[::1]', '224.0.0.1', 'localhost', 'public.example.test', 'mixed.example.test', 'inside.example.test',
                                                    'v6.example.test', 'nowhere.example.test', '')},
    'operator': {a: probe(operator_host, a) for a in ('10.0.0.5', '127.0.0.1', 'inside.example.test', 'nowhere.example.test')},
    'agentless_host_of_tenant': api._agentless_host({'tenant': 'acme', 'ip': '10.0.0.5', 'hostname': 'public.example.test'}),
    'agentless_host_of_tenant_name': api._agentless_host({'tenant': 'acme', 'hostname': 'public.example.test'}),
    'agentless_host_of_operator': api._agentless_host({'ip': '10.0.0.5'}),
}
# a name is resolved once and the address that passed is what is used: the second answer of the resolver is not followed
names['rebind.example.test'] = ['8.8.4.4']
first = probe(tenant_host, 'rebind.example.test')
names['rebind.example.test'] = ['10.0.0.9']
res['rebind'] = [first, probe(tenant_host, 'rebind.example.test')]
res['lookups'] = list(LOOKUPS)

# ---- the targets of the clients
snmp = {'enabled': True, 'version': '2c', 'community': 'public', 'port': UDP_PORT}
ops = {'enabled': True, 'api_key': 'k', 'api_secret': 's'}
ros = {'enabled': True, 'username': 'u', 'password': 'p'}
sshc = {'enabled': True, 'username': 'root', 'password': 'pw'}
res['targets'] = {}
for label, dev in (('tenant_private', {'tenant': 'acme', 'ip': '10.0.0.5'}), ('tenant_public', {'tenant': 'acme', 'ip': '8.8.8.8'}), ('operator_private', {'ip': '10.0.0.5'})):
    res['targets'][label] = {'snmp': bool(api._device_snmp_target(dict(dev, snmp=snmp))), 'opnsense': bool(api._opnsense_target(dict(dev, opnsense=ops))),
                             'routeros': bool(api._routeros_target(dict(dev, routeros=ros))), 'ssh': bool(api._ssh_target(dict(dev, ssh=sshc)))}

# ---- an SNMP walk of the server's own loopback, by a tenant and by the operator
r = call('POST', '/api/devices/agentless', SA, {'name': 'acme-nas', 'ip': '127.0.0.1', 'group': 'prod', 'device_type': 'nas'})
nid = (r[1] or {}).get('id')
r = call('PATCH', '/api/devices/%s/snmp' % nid, SA, {'enabled': True, 'version': '2c', 'community': 'public', 'port': str(UDP_PORT)})
res['tenant_snmp_config'] = r[0]
# the settings are in the record all the same (an agent reports its address on every heartbeat, and an older record holds what was saved before): the connection is the second line
d_ = get('DEVICES_FILE')
d_[nid]['snmp'] = {'enabled': True, 'version': '2c', 'community': 'public', 'port': UDP_PORT}
put('DEVICES_FILE', d_)
HITS.clear()
r = call('POST', '/api/devices/%s/snmp/walk' % nid, SA, {'oid': '1.3.6.1.2.1.1', 'max': 5})
_t.sleep(0.6)
res['tenant_snmp_walk'] = [r[0], len(HITS)]
r = call('POST', '/api/devices/agentless', A, {'name': 'op-nas', 'ip': '127.0.0.1', 'group': 'prod', 'device_type': 'nas'})
oid_ = (r[1] or {}).get('id')
call('PATCH', '/api/devices/%s/snmp' % oid_, A, {'enabled': True, 'version': '2c', 'community': 'public', 'port': str(UDP_PORT)})
HITS.clear()
r = call('POST', '/api/devices/%s/snmp/walk' % oid_, A, {'oid': '1.3.6.1.2.1.1', 'max': 5})
_t.sleep(0.6)
res['operator_snmp_walk_control'] = [r[0], len(HITS)]

# ---- a scan, wake-on-LAN and the playbook list of hosts
r = call('POST', '/api/devices/agentless', SA, {'name': 'acme-priv', 'ip': '10.50.0.5', 'mac': 'aa:bb:cc:dd:ee:01', 'group': 'prod', 'device_type': 'nas'})
pid = (r[1] or {}).get('id')
r = call('POST', '/api/devices/agentless', SA, {'name': 'acme-pub', 'ip': '8.8.8.8', 'mac': 'aa:bb:cc:dd:ee:02', 'group': 'prod', 'device_type': 'nas'})
bid = (r[1] or {}).get('id')
r = call('POST', '/api/devices/agentless', A, {'name': 'op-priv', 'ip': '10.50.0.6', 'mac': 'aa:bb:cc:dd:ee:03', 'group': 'prod', 'device_type': 'nas'})
xid = (r[1] or {}).get('id')
devs_now = get('DEVICES_FILE')
res['scan_target'] = {'tenant_private': api._scan_target_for_device(devs_now[pid]), 'tenant_public': api._scan_target_for_device(devs_now[bid]),
                      'operator_private': api._scan_target_for_device(devs_now[xid])}
res['scan_http_private'] = [call('POST', '/api/scans', SA, {'device_id': pid, 'tool': 'nuclei'})[1] or {}][0].get('error')
res['wol'] = {'tenant_private': api._send_wol(devs_now[pid])[0], 'tenant_private_why': str(api._send_wol(devs_now[pid])[1])[:60], 'operator_private': api._send_wol(devs_now[xid])[0]}

# ---- the settings that point the server at the address are refused at save time for a host of a tenant without a public address (the poll would never run, and the page would say it does)
saves = {}
for label, hid, tok in (('tenant_private', pid, SA), ('tenant_public', bid, SA), ('operator_private', xid, A)):
    saves[label] = {
        'snmp': call('PATCH', '/api/devices/%s/snmp' % hid, tok, {'enabled': True, 'version': '2c', 'community': 'public'})[0],
        'routeros': call('PATCH', '/api/devices/%s/routeros' % hid, tok, {'enabled': True, 'username': 'u', 'password': 'p'})[0],
        'opnsense': call('PATCH', '/api/devices/%s/opnsense' % hid, tok, {'enabled': True, 'api_key': 'k', 'api_secret': 's'})[0],
        'ssh': call('PATCH', '/api/devices/%s/ssh' % hid, tok, {'enabled': True, 'username': 'root', 'password': 'pw'})[0],
    }
res['saves'] = saves
res['save_message'] = (call('PATCH', '/api/devices/%s/routeros' % pid, SA, {'enabled': True, 'username': 'u', 'password': 'p'})[1] or {}).get('error')

# ---- the server's own SSH key is not used for a host of a tenant
cfg = get('CONFIG_FILE')
cfg['agentless_ssh_enabled'] = True
cfg['agentless_ssh_key'] = '-----BEGIN KEY-----\nSECRET-OF-THE-OPERATOR\n-----END KEY-----'
put('CONFIG_FILE', cfg)
CALLS = []
import ssh_agent
ssh_agent.run = lambda host, user, command, key, port=22, **kw: (CALLS.append([host, user, key[:20]]) or {'ok': True, 'rc': 0, 'output': 'ran'})
for hid in (pid, xid):
    call('POST', '/api/devices/%s' % hid, adm, {'ssh_user': 'root', 'ssh_host': '10.9.9.9', 'ssh_port': 22})
d_ssh = get('DEVICES_FILE')
res['ssh_fields_of_tenant_host_written'] = [d_ssh[pid].get('ssh_host'), d_ssh[pid].get('ssh_user')]
r = call('POST', '/api/devices/%s/ssh-exec' % pid, SA, {'command': 'id'})
res['ssh_exec_tenant'] = [r[0], (r[1] or {}).get('error')]
r = call('POST', '/api/devices/%s/ssh-exec' % xid, A, {'command': 'id'})
res['ssh_exec_operator_control'] = [r[0], (r[1] or {}).get('ok')]
res['ssh_calls'] = CALLS

# ---- the web terminal: the ticket of a host of a tenant names where the terminal may connect
r = call('POST', '/api/webterm/auth', SA, {'device_id': bid, 'admin_password': PW['alice']})
tk = (get('WEBTERM_TICKETS_FILE') or {}).get((r[1] or {}).get('ticket')) or {}
res['webterm_ticket_public'] = [r[0], tk.get('allowed_hosts')]
r = call('POST', '/api/webterm/auth', SA, {'device_id': pid, 'admin_password': PW['alice']})
res['webterm_ticket_private'] = [r[0], (r[1] or {}).get('error')]
r = call('POST', '/api/webterm/auth', A, {'device_id': xid, 'admin_password': PW['admin']})
tk = (get('WEBTERM_TICKETS_FILE') or {}).get((r[1] or {}).get('ticket')) or {}
res['webterm_ticket_operator'] = [r[0], 'allowed_hosts' in tk]

# ---- the offline sweep pings a host that has gone quiet, to tell a dead agent from a dead host: the address is what the agent reported
cfg2 = get('CONFIG_FILE')
cfg2['offline_pending'] = {'off_t': now - 100000, 'off_o': now - 100000}
put('CONFIG_FILE', cfg2)
d2 = get('DEVICES_FILE')
d2['off_t'] = {'name': 'off-t', 'hostname': 'off-t', 'ip': '10.1.2.3', 'last_seen': now - 90000, 'monitored': True, 'tenant': 'acme', 'os': 'Debian 12'}
d2['off_o'] = {'name': 'off-o', 'hostname': 'off-o', 'ip': '10.1.2.4', 'last_seen': now - 90000, 'monitored': True, 'os': 'Debian 12'}
put('DEVICES_FILE', d2)
PINGED = []
api._icmp_reachable = lambda host, timeout=1: (PINGED.append(host) or False)
api._LOAD_CACHE.clear()
api.check_offline_webhooks()
res['offline_pings'] = sorted(PINGED)

# ---- a playbook runs over SSH on the hosts of its target, at the address in each host's record
import types
api._ansible_available = lambda: True
api._ansible_load = lambda: {'playbooks': [{'id': 'pb1', 'name': 'p', 'content': '- hosts: all\n  tasks: []\n'}]}
real_run = api.subprocess.run
api.subprocess.run = lambda *a, **k: types.SimpleNamespace(returncode=0, stdout='ok', stderr='')
r_t = call('POST', '/api/ansible/playbooks/pb1/run', SA, {'device_ids': [pid], 'ssh_user': 'u', 'ssh_password': 'p'})
r_o = call('POST', '/api/ansible/playbooks/pb1/run', A, {'device_ids': [xid], 'ssh_user': 'u', 'ssh_password': 'p'})
api.subprocess.run = real_run
res['ansible'] = {'tenant': [r_t[0], (r_t[1] or {}).get('error')], 'operator': [r_o[0], (r_o[1] or {}).get('error')]}

# ---- the image registry named by an image that a host reports
ASKED = []
real_digest = api.image_registry_mod.remote_digest
real_opener = api._ssrf_safe_opener
OPEN = []
api.image_registry_mod.remote_digest = lambda registry, repo, tag, **kw: (ASKED.append(registry) or 'sha256:' + 'a' * 64)
api._ssrf_safe_opener = lambda **kw: (OPEN.append(kw.get('allow_private', True)) or real_opener(**kw))
names['registry.example.test'] = ['8.8.8.8']
names['registry.inside.example.test'] = ['10.7.7.7']
cont = {}
for dev, reg in ((bid, '10.7.7.8:5000'), (pid, 'registry.example.test'), (xid, '10.7.7.7:5000')):
    cont[dev] = {'items': [{'image': '%s/team/app' % reg, 'tag': '1', 'repo_digest': 'sha256:' + 'b' * 64}]}
put('CONTAINERS_FILE', cont)
fleet = api._collect_fleet_images()
api._scan_images(list(fleet.keys()), fleet, dict(get('CONFIG_FILE')), force=True)
res['registries_asked'] = sorted(ASKED)
res['opener_allow_private'] = sorted(OPEN)
res['fleet_images'] = {ref: sorted(meta['devices']) for ref, meta in fleet.items()}
api.image_registry_mod.remote_digest = real_digest
api._ssrf_safe_opener = real_opener

# ---- the daemon: the ticket's addresses are the only destination, and the connection is made to the address that was resolved
spec = importlib.util.spec_from_file_location('rp_webterm', '__WEBTERM_PATH__')
wt = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wt)
import asyncio
names['host.example.test'] = ['8.8.8.8']
names['elsewhere.example.test'] = ['8.8.4.4']
names['both.example.test'] = ['8.8.8.8', '8.8.4.4']
res['daemon'] = {h: asyncio.run(wt._pin_allowed_host(h, ['8.8.8.8'])) for h in ('8.8.8.8', 'host.example.test', 'elsewhere.example.test', 'both.example.test', '10.0.0.5', '127.0.0.1')}
res['daemon_no_addresses'] = asyncio.run(wt._pin_allowed_host('8.8.8.8', []))
socket.getaddrinfo = real_gai
out['res'] = res
'''

_CACHE = {}


def _results(name):
    """One run of each driver for the whole module."""
    if name not in _CACHE:
        if name == 'handover':
            _CACHE[name] = real_stack.run(_HANDOVER, timeout=900)['res']
        else:
            daemon = str(pathlib.Path(real_stack.ROOT) / 'server' / 'webterm' / 'remotepower-webterm.py')
            _CACHE[name] = real_stack.run('import importlib.util\n' + _ADDRESSES.replace('__WEBTERM_PATH__', daemon), timeout=900)['res']
    return _CACHE[name]


class TestAHostThatChangesHandsTakesItsOwnerOnlyAsFarAsItGoes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('handover')

    def test_the_setup_works_before_the_move(self):
        r = self.r
        self.assertEqual(r['alice_script'], [201, 'acme'])
        self.assertEqual(r['operator_script'][0], 201)
        self.assertEqual(sorted(r['before']['heartbeat_scripts']), ['acme-monitor', 'operator-monitor'], 'control: the heartbeat hands both scripts to the host while it is acme\'s')
        self.assertEqual(r['before']['alert_token'], 200, 'control: the token of acme writes on a host of acme')
        self.assertTrue(r['before']['muted'])
        self.assertEqual(r['before']['exposure_rules'], ['acme1', 'web1'])
        self.assertTrue(r['queue_before'], 'control: alice queued a command')
        self.assertEqual(r['ticket_stamp'], 'acme')
        self.assertEqual(r['move'][0], 200)
        self.assertEqual(r['host_after']['tenant'], 'globex')
        self.assertTrue(r['host_after']['since_is_recent'], 'the move writes when the host went to the tenant that has it')

    def test_a_script_of_the_first_tenant_no_longer_rides_the_heartbeat_and_the_second_cannot_touch_it(self):
        s = self.r['after_scripts']
        self.assertEqual(s['heartbeat'], ['operator-monitor'], 'the first customer\'s script ran as root on a host that is the second customer\'s now (the operator\'s script still does)')
        self.assertEqual(s['alice_script_assigned_to'], [], 'the move takes the assignment off the script')
        self.assertEqual((s['bob_get'], s['bob_put'], s['bob_delete']), (404, 404, 404), 'the second customer read, changed and deleted the first one\'s script')
        self.assertEqual(s['script_body_kept'], 'echo ACME-ROOT-CODE', 'and the script is the first customer\'s, untouched')
        self.assertNotIn('acme-monitor', s['bob_lists'])

    def test_the_owner_of_a_script_decides_not_the_list_of_hosts_it_is_assigned_to(self):
        c = self.r['cross']
        self.assertEqual((c['assign'], c['assigned_to']), (200, ['glx1']), 'control: the operator may assign the script to a host of any tenant')
        self.assertEqual(c['heartbeat_of_glx1'], [], 'the script of acme was handed to a host of globex and ran there as root')
        self.assertEqual((c['bob_get'], c['bob_put'], c['bob_delete']), (404, 404, 404), 'a host that the second customer sees is not a reason for it to read, change or delete the first one\'s script')
        self.assertEqual(c['body_kept'], 'echo ACME-ROOT-CODE')

    def test_the_links_between_the_host_and_hosts_of_another_organisation_are_cut(self):
        k = self.r['links_after']
        self.assertEqual(k['acme1_depends_on'], ['web1'], 'a link to a host of acme stayed (the first owner took its host down to silence the moved host\'s alerts); the one to the operator\'s host is kept')
        self.assertEqual(k['acme1_connected_to'], '')
        self.assertEqual(k['acme2_depends_on'], [], 'and the first owner\'s host went on depending on the moved one')
        self.assertEqual(k['acme2_connected_to'], '')

    def test_what_was_queued_and_muted_for_the_host_goes_with_the_first_owner(self):
        q = self.r['after_queue_mutes']
        self.assertEqual(q['queue'], [], 'a command that the first customer queued was delivered to the second\'s host by the next heartbeat')
        self.assertFalse(q['muted'], 'the first customer\'s mute silenced the second customer\'s alerts, and could not be lifted by the first')
        self.assertEqual(q['mute_rows'], 0)
        self.assertEqual(q['exposure_rules'], ['web1'], 'the exposure rule of the host goes, the one of another host stays')

    def test_the_inbound_tokens_of_the_first_tenant_write_nothing_and_close_nothing(self):
        t = self.r['after_tokens']
        self.assertEqual((t['alert'], t['syslog'], t['snmp_trap'], t['itsm'][0]), (401, 401, 401, 401),
                         'the first customer\'s tokens went on writing on the host, and the ITSM token closed the second customer\'s alerts: %s' % t)
        self.assertTrue(self.r['globex_alert_still_open'])
        self.assertEqual(self.r['forged_alert_in_bobs_inbox'], [])
        self.assertEqual(self.r['token_lists']['bob'], [], 'the second customer listed the first one\'s tokens, creator and all')
        self.assertEqual(self.r['token_lists']['alice'], [])

    def test_a_tenants_ticket_stays_the_tenants_when_the_host_moves(self):
        self.assertEqual(self.r['after_ticket'], {'alice': 200, 'bob': 404}, 'the ticket followed the host: the second customer read it, notes and all, and the first could not')

    def test_old_rows_whose_maker_is_not_named_stop_when_the_host_has_changed_hands(self):
        before, after = self.r['legacy_before_the_move'], self.r['legacy_after_the_move']
        self.assertEqual(before, {'legacy-unknown': True, 'legacy-operator': True, 'legacy-alice': True}, 'control: every old row acts while the host has never changed hands')
        self.assertFalse(after['legacy-unknown'], 'a job from before the rows carried an owner, made under a label that is no account, acted on a host that another tenant has now')
        self.assertTrue(after['legacy-operator'], 'the operator\'s own old job still acts (its maker is an account of the operator)')
        self.assertFalse(after['legacy-alice'], 'an old job of a live tenant account is held to that tenant')


class TestWhatAKeyLimitedToPartOfTheFleetMadeIsHeldToItsScope(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('handover')

    def test_everything_it_makes_carries_the_scope(self):
        r = self.r
        self.assertEqual(r['limited_made'], {'job': 201, 'backup': 200, 'script': 403, 'token': 200, 'netscan': 201}, 'a key makes no script: it is a shared definition (what the scope stamp on a script covers is a person limited by a role)')
        s = r['limited_stamps']
        scope = {'type': 'groups', 'values': ['prod']}
        self.assertEqual((s['schedule'], s['backup'], s['netscan'], s['token']), ([scope], [scope], [scope], [scope]))

    def test_it_acts_while_the_host_is_in_scope_and_stops_when_the_host_leaves_it(self):
        r = self.r
        self.assertTrue(r['limited_before']['queued'], 'control: the jobs of the key queue their commands while web1 is in prod')
        self.assertEqual(r['limited_before']['token'], 200)
        self.assertEqual(r['regroup'], [200, 'dev'])
        a = r['limited_after']
        self.assertEqual(a['queued'], [], 'the key\'s jobs went on queueing commands on a host outside its scope: %s' % a['queued'])
        self.assertEqual(a['token'], 401, 'its token went on writing there')

    def test_it_acts_again_when_the_host_is_back_in_scope(self):
        b = self.r['limited_back_in_scope']
        self.assertTrue(b['queued'], 'nothing was deleted: the objects act again when the host is back in the scope')
        self.assertEqual(b['token'], 200)


class TestAHostOfATenantIsReachedAtAPublicAddressOnly(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('addresses')

    def test_the_rule(self):
        t = self.r['rule']['tenant']
        for refused in ('10.0.0.5', '192.168.1.1', '172.16.0.9', '100.64.0.1', '127.0.0.1', '169.254.169.254', '0.0.0.0', '::1', 'fe80::1', 'fd00::1', '::ffff:10.0.0.1', '[::1]', '224.0.0.1',
                        'localhost', 'mixed.example.test', 'inside.example.test', 'nowhere.example.test', ''):
            self.assertEqual(t[refused], '', '%r is not an address the server connects to for a host of a tenant' % refused)
        self.assertEqual(t['8.8.8.8'], '8.8.8.8')
        self.assertEqual(t['public.example.test'], '', 'a host of a tenant is reached at an address, never at a name (a name is not looked up: see the thirteenth read)')
        self.assertEqual(t['v6.example.test'], '')
        o = self.r['rule']['operator']
        self.assertEqual((o['10.0.0.5'], o['127.0.0.1'], o['inside.example.test']), ('10.0.0.5', '127.0.0.1', 'inside.example.test'), 'a host of the operator\'s own organisation is reached as before (the LAN is the product)')
        self.assertEqual(o['nowhere.example.test'], 'nowhere.example.test')

    def test_the_address_getter_applies_it(self):
        r = self.r['rule']
        self.assertEqual(r['agentless_host_of_tenant'], '', 'a private ip is refused (the hostname is the fallback only when there is no ip)')
        self.assertEqual(r['agentless_host_of_tenant_name'], '', 'a host with a name and no address is not probed')
        self.assertEqual(r['agentless_host_of_operator'], '10.0.0.5')

    def test_a_name_is_never_looked_up_for_a_host_of_a_tenant(self):
        self.assertEqual(self.r['rebind'], ['', ''], 'a name that answers differently each time is not followed, because it is not asked')
        self.assertEqual(self.r['lookups'], [], 'the resolver was asked for a name of a tenant\'s host (and a tenant can make any number of them): %s' % self.r['lookups'])

    def test_every_client_of_a_hosts_address_refuses_it_for_a_tenant(self):
        t = self.r['targets']
        self.assertEqual(t['tenant_private'], {'snmp': False, 'opnsense': False, 'routeros': False, 'ssh': False})
        self.assertEqual(t['tenant_public'], {'snmp': True, 'opnsense': True, 'routeros': True, 'ssh': True})
        self.assertEqual(t['operator_private'], {'snmp': True, 'opnsense': True, 'routeros': True, 'ssh': True}, 'the operator\'s own hosts keep their LAN addresses')

    def test_an_snmp_walk_of_the_servers_loopback_sends_nothing_for_a_tenant(self):
        self.assertEqual(self.r['tenant_snmp_config'], 400, 'the save is refused (and the connection is refused too: the walk below runs on a record that holds the settings anyway)')
        self.assertEqual(self.r['tenant_snmp_walk'][1], 0, 'the server sent SNMP datagrams to its own loopback for a tenant\'s host')
        self.assertGreater(self.r['operator_snmp_walk_control'][1], 0, 'control: the operator\'s host with the same address is walked')

    def test_a_scan_and_a_wake_up_stay_off_a_tenants_private_address(self):
        s = self.r['scan_target']
        self.assertEqual(s['tenant_private'][0], '', 'a tenant scanned the platform\'s network and read the findings')
        self.assertEqual(s['tenant_private'][1], 'A host of a tenant is reached at a public address only: the server does not connect to a private network on its behalf.')
        self.assertEqual(s['tenant_public'], ['8.8.8.8', ''])
        self.assertEqual(s['operator_private'], ['10.50.0.6', ''])
        self.assertEqual(self.r['scan_http_private'], 'A host of a tenant is reached at a public address only: the server does not connect to a private network on its behalf.')
        w = self.r['wol']
        self.assertFalse(w['tenant_private'])
        self.assertTrue(w['tenant_private_why'].startswith('A host of a tenant is reached at a public address only'))

    def test_the_settings_that_point_the_server_at_a_private_address_are_refused_when_they_are_saved(self):
        s = self.r['saves']
        self.assertEqual(s['tenant_private'], {'snmp': 400, 'routeros': 400, 'opnsense': 400, 'ssh': 400}, 'the page said SNMP, the router, the firewall and SSH were on, and nothing ever polled')
        self.assertEqual(s['tenant_public'], {'snmp': 200, 'routeros': 200, 'opnsense': 200, 'ssh': 200})
        self.assertEqual(s['operator_private'], {'snmp': 200, 'routeros': 200, 'opnsense': 200, 'ssh': 200})
        self.assertEqual(self.r['save_message'], 'A host of a tenant is reached at a public address only: the server does not connect to a private network on its behalf.')

    def test_the_offline_sweep_pings_only_an_address_that_may_be_called(self):
        self.assertEqual(self.r['offline_pings'], ['', '10.1.2.4'], 'the server pinged the private address that a tenant\'s agent reported (the operator\'s own host is pinged at its address, as before)')

    def test_a_playbook_does_not_run_on_a_tenants_private_address(self):
        a = self.r['ansible']
        self.assertEqual(a['tenant'], [400, 'No target hosts with a known IP.'])
        self.assertNotEqual(a['operator'][1], 'No target hosts with a known IP.', 'control: the operator\'s own host at a private address is a target')

    def test_the_servers_ssh_key_is_not_used_for_a_host_of_a_tenant(self):
        self.assertEqual(self.r['ssh_fields_of_tenant_host_written'], ['10.9.9.9', 'root'], 'the fields that pointed the server\'s key at any host are the tenant\'s to write')
        self.assertEqual(self.r['ssh_exec_tenant'][0], 403)
        self.assertEqual(self.r['ssh_exec_tenant'][1], 'The server SSH key belongs to the operator organisation and is not used for the host of a tenant.')
        self.assertEqual(self.r['ssh_exec_operator_control'], [200, True])
        self.assertEqual(len(self.r['ssh_calls']), 1, 'the key went out once, for the operator\'s own host: %s' % self.r['ssh_calls'])

    def test_the_web_terminal_ticket_of_a_tenants_host_names_where_it_may_connect(self):
        self.assertEqual(self.r['webterm_ticket_public'], [200, ['8.8.8.8']])
        self.assertEqual(self.r['webterm_ticket_private'][0], 403)
        self.assertEqual(self.r['webterm_ticket_operator'], [200, False], 'the operator\'s terminal keeps the free choice of host')

    def test_the_daemon_connects_to_the_hosts_own_address_only(self):
        d = self.r['daemon']
        self.assertEqual(d['8.8.8.8'], '8.8.8.8')
        self.assertEqual(d['host.example.test'], '8.8.8.8', 'a name that resolves to the allowed address is connected to by that address')
        for refused in ('elsewhere.example.test', 'both.example.test', '10.0.0.5', '127.0.0.1'):
            self.assertEqual(d[refused], '', refused)
        self.assertEqual(self.r['daemon_no_addresses'], '')

    def test_an_image_that_only_tenants_hosts_run_is_not_fetched_from_a_private_registry(self):
        asked = self.r['registries_asked']
        self.assertNotIn('10.7.7.8:5000', asked, 'a private registry that a tenant\'s host named was fetched from: %s' % asked)
        self.assertIn('10.7.7.7:5000', asked, 'control: the private registry of an image that the operator\'s own host runs is asked, as before')
        self.assertIn('registry.example.test', asked, 'control: a public registry named by a tenant\'s host is asked')
        self.assertIn(False, self.r['opener_allow_private'], 'and the connection to the registry of a tenant\'s image is held to public peers')


class TestTheDeleteAnswerNamesOnlyTheCallersOwnKeys(unittest.TestCase):
    def test_a_tenants_administrator_who_registers_a_deleted_name_reads_none_of_the_operators_keys(self):
        r = _results_keys()
        self.assertEqual(r['operator_deletes'], [200, ['OPERATOR-CI-DEPLOY-KEY']], 'the operator is told which of the keys that its account made are still active')
        self.assertEqual(r['alice_registers'], 201)
        self.assertEqual(r['alice_deletes'], [200, []], 'a tenant read the name of a key of the operator\'s')


_KEYS = r'''
res = {}
adm = session('admin', stepped_up=True)
add_user('ops9', 'admin')
O9 = session('ops9', stepped_up=True)
res['made'] = call('POST', '/api/apikeys', O9, {'name': 'OPERATOR-CI-DEPLOY-KEY', 'role': 'admin'})[0]
r = call('DELETE', '/api/users/ops9', adm)
res['operator_deletes'] = [r[0], (r[1] or {}).get('keys_still_active')]
r = call('POST', '/api/users', session('alice', stepped_up=True), {'username': 'ops9', 'password': 'Zq7#kLm92xPw-ve41', 'role': 'viewer'})
res['alice_registers'] = r[0]
r = call('DELETE', '/api/users/ops9', session('alice', stepped_up=True))
res['alice_deletes'] = [r[0], (r[1] or {}).get('keys_still_active')]
out['res'] = res
'''


def _results_keys():
    if 'keys' not in _CACHE:
        _CACHE['keys'] = real_stack.run(_KEYS, timeout=900)['res']
    return _CACHE['keys']


if __name__ == '__main__':
    unittest.main()
