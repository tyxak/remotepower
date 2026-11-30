#!/usr/bin/env python3
"""8.0.2 (the twenty-third read): the twenty-second batch of fixes, read by someone who had not written it (`tests/real_stack.py`; `alice` administers the tenant acme, `bob` the tenant globex,
`admin` is the operator; web1 and db1 are the operator's, acme1 is acme's).

The reader found no Medium. What it found, all Low:

  * the ask of an import of DNS credentials from an agent never ran out and survived the hand-over of the host (the agent of a tenant's host was told to read its own acme.sh, and a harvest that came
    hours after the ask replaced the operator's credential);
  * what a host's heartbeat reports for something that is not its own (a monitor, a script, a scan, a collection) was refused without a trace;
  * an approval of a queued portal request took the request out of the queue first, and the ticket could not be made when the helpdesk was full: the customer's request was lost;
  * the second owner of a host read what the first owner's rules had done to it (the ledger of attempts was filtered by the host and not by the organisation that made the row).
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_CACHE = {}


def _results(name, driver):
    if name not in _CACHE:
        _CACHE[name] = real_stack.run(driver, timeout=1500)['res']
    return _CACHE[name]


_DRIVER = r'''
res = {}
adm = session('admin', stepped_up=True)
SB = session('bob', stepped_up=True)
devs = get('DEVICES_FILE')
for k, tok in (('web1', 'tok-web1'), ('acme1', 'tok-acme1')):
    devs[k].update({'token': tok, 'ip': '8.8.8.8', 'last_seen': now, 'os': 'Debian 12', 'version': '8.0.2'})
put('DEVICES_FILE', devs)
cfg = get('CONFIG_FILE')
cfg['acme_dns_credentials'] = {'dns_cf': {'CF_Token': 'OPERATOR-TOKEN', 'CF_Account_ID': 'op-acct'}}
put('CONFIG_FILE', cfg)


def hb(dev, tok, extra=None):
    b = {'device_id': dev, 'token': tok, 'version': '8.0.2', 'hostname': dev, 'sysinfo': {}}
    b.update(extra or {})
    r = call('POST', '/api/heartbeat', None, b, ip='198.51.100.77')
    return r[0], (r[1] or {}) if isinstance(r[1], dict) else {}


def saved():
    return get('CONFIG_FILE').get('acme_dns_credentials')


def lines(action):
    al = get('AUDIT_LOG_FILE')
    ents = al if isinstance(al, list) else (al.get('entries') or [])
    return [e for e in ents if e.get('action') == action]


evil = {'CF_Token': 'TOO-LATE', 'CF_Account_ID': 'late-acct'}

# the ask has a time, and the agent is told while the ask is waited for
r = call('POST', '/api/dns/import-from-agent', adm, {'device_id': 'web1'})
flag = get('DEVICES_FILE')['web1'].get('dns_harvest_pending')
res['ask'] = {'status': r[0], 'flag_is_a_time': isinstance(flag, int) and not isinstance(flag, bool) and abs(flag - now) < 600}
res['directive_while_waited_for'] = hb('web1', 'tok-web1')[1].get('harvest_dns_creds')
# 20 minutes later nobody waits: the agent is not asked again, what it sends is not stored, and the flag is gone
devs = get('DEVICES_FILE'); devs['web1']['dns_harvest_pending'] = now - 1200; put('DEVICES_FILE', devs)
res['directive_after_the_ask_ran_out'] = hb('web1', 'tok-web1')[1].get('harvest_dns_creds')
hb('web1', 'tok-web1', {'dns_creds_harvest': evil})
res['stored_after_the_ask_ran_out'] = saved()
res['flag_after'] = get('DEVICES_FILE')['web1'].get('dns_harvest_pending')
# a flag of an older release (True, with no time) is not an ask that anybody waits for
devs = get('DEVICES_FILE'); devs['web1']['dns_harvest_pending'] = True; put('DEVICES_FILE', devs)
res['directive_for_the_old_flag'] = hb('web1', 'tok-web1')[1].get('harvest_dns_creds')
# a host of a tenant is never asked, even with a flag on it
devs = get('DEVICES_FILE'); devs['acme1']['dns_harvest_pending'] = int(now); put('DEVICES_FILE', devs)
res['directive_for_a_tenants_host'] = hb('acme1', 'tok-acme1')[1].get('harvest_dns_creds')
# a second host that sends a harvest nobody asked for in the same hour is counted and not written (one line for the installation, not one for each host)
hb('acme1', 'tok-acme1', {'dns_creds_harvest': evil})
res['ignored_lines_two_hosts'] = len(lines('dns_creds_harvest_ignored'))
# the hand-over of an asked host takes the ask and the marker with it
r = call('POST', '/api/devices/web1', adm, {'tenant': 'globex'})
devs = get('DEVICES_FILE'); devs['db1']['dns_harvest_pending'] = int(now); put('DEVICES_FILE', devs)
cfg = get('CONFIG_FILE'); cfg['dns_harvest_result'] = {'db1': {'ts': int(now), 'providers': ['cloudflare']}, 'web1': {'ts': 1, 'providers': []}}; put('CONFIG_FILE', cfg)
r2 = call('POST', '/api/devices/db1', adm, {'tenant': 'globex'})
res['handover'] = {'status': [r[0], r2[0]], 'ask_left': get('DEVICES_FILE')['db1'].get('dns_harvest_pending'), 'marker_left': (get('CONFIG_FILE').get('dns_harvest_result') or {}).get('db1')}

# what the agent of a tenant reports for something that is not its own is refused, and said once an hour
extra = {'monitor_results': [{'label': 'operators-monitor', 'type': 'ping', 'target': 'x', 'ok': True}],
         'custom_script_results': {'operators-script': {'ok': True, 'output': 'x', 'ran_at': int(now), 'duration_ms': 1, 'rc': 0}},
         'host_scan_result': {'id': 'scan-that-is-not-running', 'status': 'done', 'findings': []},
         'iac_data': {'request_id': 'nobody-asked'}}
hb('acme1', 'tok-acme1', extra)
first = sorted((e.get('detail') or '').split(':')[0] for e in lines('agent_report_refused'))
hb('acme1', 'tok-acme1', extra)
hb('acme1', 'tok-acme1', extra)
res['refused_kinds'] = first
res['refused_lines_after_three_heartbeats'] = len(lines('agent_report_refused'))
res['first_line'] = [e.get('detail') for e in lines('agent_report_refused') if (e.get('detail') or '').startswith('script_results')]
# a second host that sends what is not its own in the same hour adds to the count and not to the log: the live log holds 500 lines and the hosts of a tenant must not turn it over
hb('web1', 'tok-web1', {'custom_script_results': {'operators-script': {'ok': True, 'output': 'x', 'ran_at': int(now), 'duration_ms': 1, 'rc': 0}}})
res['refused_lines_after_another_host'] = len(lines('agent_report_refused'))
res['held'] = dict(api._REFUSED_HELD)

# the second owner reads what the first owner's rules did to the host
put('REMEDIATIONS_FILE', {'attempts': [
    {'id': 'r1', 'ts': int(now), 'rule_id': 'a', 'rule_name': 'ACME-PRIVATE-RULE', 'device_id': 'acme1', 'tenant': 'acme', 'status': 'done', 'script_id': 's1', 'event': 'x'},
    {'id': 'r2', 'ts': int(now), 'rule_id': 'b', 'rule_name': 'GLOBEX-OWN-RULE', 'device_id': 'acme1', 'tenant': 'globex', 'status': 'done', 'script_id': 's2', 'event': 'x'},
    {'id': 'r3', 'ts': int(now), 'rule_id': 'c', 'rule_name': 'OPERATORS-RULE', 'device_id': 'db1', 'tenant': 'default', 'status': 'done', 'script_id': 's3', 'event': 'x'},
    {'id': 'r4', 'ts': int(now), 'rule_id': 'd', 'rule_name': 'LEGACY-RULE', 'device_id': 'acme1', 'status': 'done', 'script_id': 's4', 'event': 'x'}]})      # written before the stamp existed
SA = session('alice', stepped_up=True)
names = lambda who: sorted(a['rule_name'] for a in ((call('GET', '/api/automation/remediations', who)[1] or {}).get('attempts') or []))
res['remediations_before'] = names(SA)
call('POST', '/api/devices/acme1', adm, {'tenant': 'globex'})
res['remediations'] = {'bob_after_the_move': names(SB), 'operator': names(adm), 'legacy_stamp': [a.get('tenant') for a in get('REMEDIATIONS_FILE')['attempts'] if a['id'] == 'r4']}
out['res'] = res
'''

# ── a key of the operator's that is limited to a group which holds a tenant's hosts ─────────────────────────────────────────
_CHECKS_DRIVER = r'''
res = {}
adm = session('admin', stepped_up=True)
SA = session('alice', stepped_up=True)
add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})      # web1 and acme1 are in the group prod, and acme2 is made so below
devs = get('DEVICES_FILE')
for k in ('web1', 'db1', 'acme1'):
    devs[k].update({'last_seen': now, 'os': 'Debian 12', 'version': '8.0.2'})
devs['acme2'] = dict(devs['acme1'], name='acme-two', hostname='acme-two')
put('DEVICES_FILE', devs)


def toggle(who, host, name, enabled=False):
    return call('POST', '/api/checks/toggle', who, {'device_id': host, 'check': name, 'enabled': enabled})[0]


api.MAX_DISABLED_CHECKS_PER_HOST = 30
api.MAX_DISABLED_CHECKS_PER_ORG = 50          # a fifth: ten
a = [toggle('LIM', 'acme1', 'k-%d' % i) for i in range(30)]
res['key_on_acme1'] = {'accepted': a.count(200), 'first_refusal_at': a.index(400) if 400 in a else None}
res['key_on_acme2_after'] = [toggle('LIM', 'acme2', 'k-%d' % i) for i in range(5)]
res['alice_after_the_key'] = [toggle(SA, 'acme1', 'alice-%d' % i) for i in range(5)]
w = [toggle('LIM', 'web1', 'w-%d' % i) for i in range(12)]
res['key_on_web1'] = {'accepted': w.count(200), 'refused': w.count(400)}
held = get('CONFIG_FILE').get('host_checks_disabled') or {}
res['held'] = {'acme1': len(held.get('acme1') or []), 'acme2': len(held.get('acme2') or []), 'web1': len(held.get('web1') or [])}
out['res'] = res
'''

# ── the queue of the portal: an approval that cannot make its ticket puts the request back ─────────────────────────────────────
_PORTAL_DRIVER = r'''
res = {}
adm = session('admin', stepped_up=True)
row = lambda i, s: {'id': i, 'contact_id': 'c1', 'contact_name': 'Cora', 'contact_email': 'cora@example.test', 'site': 'HQ', 'subject': s, 'message': 'hello', 'ts': now}
put('PORTAL_TICKET_QUEUE_FILE', {'pending': [row('q1', 'first'), row('q2', 'second'), row('q3', 'third')]})
held = len((get('TICKETS_FILE') or {}).get('tickets') or [])
api.MAX_TICKETS = held                          # the helpdesk holds the most it may
ids = lambda: [p['id'] for p in (get('PORTAL_TICKET_QUEUE_FILE').get('pending') or [])]
r = call('POST', '/api/portal/ticket-queue/q2', adm, {'decision': 'approve'})
al = get('AUDIT_LOG_FILE')
ents = al if isinstance(al, list) else (al.get('entries') or [])
res['full'] = {'status': r[0], 'queue': ids(), 'tickets': len((get('TICKETS_FILE') or {}).get('tickets') or []) - held,
               'failed_lines': len([e for e in ents if e.get('action') == 'portal_ticket_approve_failed']),
               'approved_lines': len([e for e in ents if e.get('action') == 'portal_ticket_approved'])}
api.MAX_TICKETS = held + 5                      # room again: the same request is approved, and a rejection never needed a ticket
r = call('POST', '/api/portal/ticket-queue/q2', adm, {'decision': 'approve'})
res['room'] = {'status': r[0], 'number_made': bool((r[1] or {}).get('number')), 'queue': ids(), 'tickets': len((get('TICKETS_FILE') or {}).get('tickets') or []) - held}
api.MAX_TICKETS = held
r = call('POST', '/api/portal/ticket-queue/q3', adm, {'decision': 'reject'})
res['reject_when_full'] = {'status': r[0], 'queue': ids()}
out['res'] = res
'''

# ── an import of DNS credentials is asked of the operator's own hosts, and said so when it is not possible ───────────────────────
_DNS_DRIVER = r'''
res = {}
adm = session('admin', stepped_up=True)
devs = get('DEVICES_FILE')
for k, tok in (('web1', 'tok-web1'), ('acme1', 'tok-acme1')):
    devs[k].update({'token': tok, 'ip': '8.8.8.8', 'last_seen': now, 'os': 'Debian 12', 'version': '8.0.2'})
put('DEVICES_FILE', devs)


def hb(dev, tok):
    return call('POST', '/api/heartbeat', None, {'device_id': dev, 'token': tok, 'version': '8.0.2', 'hostname': dev, 'sysinfo': {}}, ip='198.51.100.77')[1] or {}


r = call('GET', '/api/dns/providers', adm)
res['picker'] = sorted(d['id'] for d in ((r[1] or {}).get('agent_devices') or []))
r = call('POST', '/api/dns/import-from-agent', adm, {'device_id': 'acme1'})
res['tenant_host'] = [r[0], (r[1] or {}).get('error'), get('DEVICES_FILE')['acme1'].get('dns_harvest_pending')]
# with tenancy off every host is the operator's, whatever a record still says about a tenant
cfg = get('CONFIG_FILE'); cfg['tenancy_enforced'] = False; put('CONFIG_FILE', cfg)
r = call('POST', '/api/dns/import-from-agent', adm, {'device_id': 'acme1'})
res['tenancy_off'] = {'status': r[0], 'flag_is_a_time': isinstance(get('DEVICES_FILE')['acme1'].get('dns_harvest_pending'), int), 'directive': hb('acme1', 'tok-acme1').get('harvest_dns_creds')}
out['res'] = res
'''

# ── the table of an hourly line holds a bounded number of keys ──────────────────────────────────────────────────────────────
_ONCE_DRIVER = r'''
res = {}
t = {}
res['twice'] = [api._once_an_hour(t, 'a'), api._once_an_hour(t, 'a'), api._once_an_hour(t, 'b')]
res['an_hour_later'] = api._once_an_hour({'a': time.time() - 3601}, 'a')
t2 = {}
for i in range(7000):
    api._once_an_hour(t2, 'k%d' % i)
res['bounded'] = [0 < len(t2) <= 2000, 'k6999' in t2]
t3 = {i: 1.0 for i in range(2000)}              # all of them have run out: they go, and the key that asks is kept
res['expired_first'] = [api._once_an_hour(t3, 'new'), sorted(t3)]
# the CSP report route takes no sign-in: one bucket for each address that ever posted a report was kept for the life of the worker
api._csp_report_rate.clear()
for i in range(7000):
    api._csp_report_should_throttle('2001:db8::%x' % i, 10)
res['csp_bounded'] = [0 < len(api._csp_report_rate) <= 2000, '2001:db8::1b57' in api._csp_report_rate]
api._csp_report_rate.clear()
res['csp_limit'] = [api._csp_report_should_throttle('198.51.100.9', 10) for _ in range(12)].count(True)       # the limit of ten a minute is the same: the eleventh and the twelfth are held
api._csp_report_rate.clear()
api._csp_report_rate.update({'old-%d' % i: [time.time() - 600] for i in range(2000)})        # all of them are over: they go, and the address that asks is kept
res['csp_expired_first'] = [api._csp_report_should_throttle('198.51.100.10', 10), sorted(api._csp_report_rate)]
out['res'] = res
'''


class TestTheAskOfAnImportRunsOutAndTheHandOverEndsIt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('all', _DRIVER)

    def test_the_ask_is_a_time_and_the_agent_is_told_while_it_is_waited_for(self):
        self.assertEqual(self.r['ask'], {'status': 200, 'flag_is_a_time': True})
        self.assertTrue(self.r['directive_while_waited_for'])

    def test_after_fifteen_minutes_the_agent_is_not_asked_and_what_it_sends_is_not_stored(self):
        self.assertFalse(self.r['directive_after_the_ask_ran_out'])
        self.assertEqual(self.r['stored_after_the_ask_ran_out'], {'dns_cf': {'CF_Token': 'OPERATOR-TOKEN', 'CF_Account_ID': 'op-acct'}}, 'a harvest that came after the ask had run out replaced the operator\'s credential')
        self.assertIsNone(self.r['flag_after'], 'the flag that has run out is taken off the host')
        self.assertFalse(self.r['directive_for_the_old_flag'], 'a flag with no time is not an ask')

    def test_the_agent_of_a_tenants_host_is_never_asked(self):
        self.assertFalse(self.r['directive_for_a_tenants_host'])

    def test_two_hosts_that_send_a_harvest_nobody_asked_for_write_one_line_between_them(self):
        self.assertEqual(self.r['ignored_lines_two_hosts'], 1, 'one line an hour for the installation: the live audit log holds 500 lines and the hosts of a tenant must not turn it over')

    def test_the_hand_over_takes_the_ask_and_the_marker_with_it(self):
        h = self.r['handover']
        self.assertEqual(h['status'], [200, 200])
        self.assertIsNone(h['ask_left'])
        self.assertIsNone(h['marker_left'])


class TestAnImportOfDnsCredentialsIsAskedOfTheOperatorsOwnHostsOnly(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('dns', _DNS_DRIVER)

    def test_the_picker_offers_the_hosts_of_the_operator_and_not_those_of_a_tenant(self):
        self.assertEqual(self.r['picker'], ['db1', 'web1'])

    def test_a_host_of_a_tenant_is_refused_in_words_and_no_ask_is_made(self):
        status, error, flag = self.r['tenant_host']
        self.assertEqual(status, 400, 'the ask was accepted and nobody would ever answer it')
        self.assertEqual(error, 'DNS credentials are imported from a host of the operator organisation only: this host belongs to a tenant.')
        self.assertIsNone(flag)

    def test_with_tenancy_off_every_host_is_the_operators(self):
        self.assertEqual(self.r['tenancy_off'], {'status': 200, 'flag_is_a_time': True, 'directive': True})


class TestWhatAHostReportsThatIsNotItsOwnIsRefusedAndSaidOnceAnHour(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('all', _DRIVER)

    def test_one_line_for_each_kind_of_report_and_none_for_the_repeats(self):
        self.assertEqual(self.r['refused_kinds'], ['iac_answer', 'monitor_results', 'scan_result', 'script_results'])
        self.assertEqual(self.r['refused_lines_after_three_heartbeats'], 4)
        self.assertEqual(len(self.r['first_line']), 1)
        self.assertIn('1 refused since the last line, from all hosts', self.r['first_line'][0])

    def test_another_host_in_the_same_hour_adds_to_the_count_and_not_to_the_log(self):
        self.assertEqual(self.r['refused_lines_after_another_host'], 4, 'one line for a kind, not one for each host: the live audit log holds 500 lines')
        self.assertEqual(self.r['held'], {'monitor_results': 2, 'script_results': 3, 'scan_result': 2, 'iac_answer': 2})


class TestTheSecondOwnerDoesNotReadTheFirstOwnersAttempts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('all', _DRIVER)

    def test_a_host_that_was_handed_over_shows_the_new_owner_the_attempts_that_it_made_itself(self):
        m = self.r['remediations']
        self.assertEqual(self.r['remediations_before'], ['ACME-PRIVATE-RULE', 'LEGACY-RULE'], 'the first owner reads its own attempts, the ones that carry no stamp too, and not a row that another organisation stamped')
        self.assertEqual(m['bob_after_the_move'], ['GLOBEX-OWN-RULE'], 'the second owner read the names of the first owner\'s rules and scripts')
        self.assertEqual(m['operator'], ['ACME-PRIVATE-RULE', 'GLOBEX-OWN-RULE', 'LEGACY-RULE', 'OPERATORS-RULE'])
        self.assertEqual(m['legacy_stamp'], ['acme'], 'an attempt written before the stamp existed goes to the first owner with the move')


class TestAKeyLimitedToAGroupHoldsItsShareOfThePoolItWritesInto(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('checks', _CHECKS_DRIVER)

    def test_ten_entries_on_the_hosts_of_a_tenant_and_then_the_key_is_refused(self):
        self.assertEqual(self.r['key_on_acme1'], {'accepted': 10, 'first_refusal_at': 10}, 'the key filled the pool of the tenant (thirty entries on one host and twenty on the other, before)')
        self.assertEqual(self.r['key_on_acme2_after'], [400] * 5, 'the share is counted over the hosts of the key in the pool that the entry goes into, not on one host')

    def test_the_tenant_keeps_room_and_the_key_keeps_its_own_organisations_share(self):
        self.assertEqual(self.r['alice_after_the_key'], [200] * 5)
        self.assertEqual(self.r['key_on_web1'], {'accepted': 10, 'refused': 2}, 'what the key holds in another organisation is not its share here')
        self.assertEqual(self.r['held'], {'acme1': 15, 'acme2': 0, 'web1': 10})


class TestAnApprovalThatCannotMakeItsTicketPutsTheRequestBack(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('portal', _PORTAL_DRIVER)

    def test_a_full_helpdesk_refuses_the_approval_and_the_request_stays_in_the_queue_in_its_place(self):
        f = self.r['full']
        self.assertEqual(f['status'], 400)
        self.assertEqual(f['queue'], ['q1', 'q2', 'q3'], 'the request of the customer was taken out of the queue and no ticket was made of it')
        self.assertEqual((f['tickets'], f['approved_lines'], f['failed_lines']), (0, 0, 1))

    def test_the_same_request_is_approved_when_there_is_room_and_a_rejection_needs_none(self):
        self.assertEqual(self.r['room'], {'status': 200, 'number_made': True, 'queue': ['q1', 'q3'], 'tickets': 1})
        self.assertEqual(self.r['reject_when_full'], {'status': 200, 'queue': ['q1']})


class TestTheTableOfAnHourlyLineIsBounded(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('once', _ONCE_DRIVER)

    def test_a_key_speaks_once_an_hour(self):
        self.assertEqual(self.r['twice'], [True, False, True])
        self.assertTrue(self.r['an_hour_later'])

    def test_the_table_holds_at_most_two_thousand_keys_and_the_newest_one_is_kept(self):
        self.assertEqual(self.r['bounded'], [True, True])

    def test_the_keys_that_have_run_out_go_first(self):
        self.assertEqual(self.r['expired_first'], [True, ['new']])

    def test_the_table_of_the_csp_report_route_is_bounded_and_the_limit_is_the_same(self):
        self.assertEqual(self.r['csp_bounded'], [True, True], 'a key for every address that ever posted a report stayed for the life of the worker')
        self.assertEqual(self.r['csp_limit'], 2)
        self.assertEqual(self.r['csp_expired_first'], [False, ['198.51.100.10']])


if __name__ == '__main__':
    unittest.main()
