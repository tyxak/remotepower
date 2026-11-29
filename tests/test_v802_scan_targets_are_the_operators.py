#!/usr/bin/env python3
"""8.0.2: the ownership-verified scan targets belong to the platform operator.

An external target (a domain or an address the operator proved it owns) is a record of the whole installation: the list of targets, adding one and verifying it are refused to the
account of a tenant. Three other ways to use a verified target were not, because the account of a tenant's administrator has no role scope and the check in each of them was a role scope:

* `POST /api/scans` with `scan_target_id` queued a scan of the operator's target for a tenant's administrator (an active scan too, with the attestation of ownership that the caller cannot make);
* `POST /api/scans` with a `vhost` on the caller's own host scanned the operator's domain, and answered "not an ownership-verified target" for any other name, which told the caller which
  names the operator had verified (a key limited to part of the fleet got the same);
* `POST /api/scan-schedules` with `scan_target_id` made a recurring scan of the operator's target.

Each now answers 403 for a tenant's account and for a key limited to part of the fleet, before it looks the name up, and queues and saves nothing. The operator is not asked.
This file drives the real route table (`tests/real_stack.py`) as the operator, as the administrator of a tenant and as a key limited to a group.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_DRIVER = r'''
now_ts = now
put('SCAN_TARGETS_FILE', {'t1': {'id': 't1', 'target': 'operator-secret.example', 'kind': 'domain', 'token': 'rpscan-OPERATORTOKEN', 'verified': True, 'verified_at': now_ts,
                                 'method': 'dns', 'created': now_ts, 'actor': 'admin'}})
put('SCANS_FILE', {})
put('SCAN_SCHEDULES_FILE', {})
add_key('LKEY', 'svc', scope={'type': 'groups', 'values': ['prod']})
dev = get('DEVICES_FILE')
for hid in ('web1', 'acme1'):
    dev[hid]['ip'] = '93.184.216.34'            # a public address: a host of a tenant is scanned at a public address only
put('DEVICES_FILE', dev)
count = lambda attr: len(get(attr) or {})
code = lambda r: (r[1] or {}).get('code') if isinstance(r[1], dict) else None
err = lambda r: (r[1] or {}).get('error', '') if isinstance(r[1], dict) else ''
ST = {'tool': 'nuclei', 'profile': 'passive', 'scan_target_id': 't1'}
VH = lambda who, host, name: call('POST', '/api/scans', who, {'tool': 'nuclei', 'profile': 'passive', 'device_id': host, 'vhost': name})
SCHED = {'tool': 'nuclei', 'profile': 'passive', 'scan_target_id': 't1', 'cron': '0 3 * * *', 'name': 'weekly'}

# a tenant's administrator
a = {}
a['st'] = call('POST', '/api/scans', SESS['alice'], ST)
a['vhost_known'] = VH(SESS['alice'], 'acme1', 'operator-secret.example')
a['vhost_unknown'] = VH(SESS['alice'], 'acme1', 'nothing-verified.example')
a['sched'] = call('POST', '/api/scan-schedules', SESS['alice'], SCHED)
out['tenant'] = {k: [v[0], err(v)] for k, v in a.items()}
out['tenant_queued'] = [count('SCANS_FILE'), count('SCAN_SCHEDULES_FILE')]

# a key limited to a group, on its own host
k = {}
k['st'] = call('POST', '/api/scans', 'LKEY', ST)
k['vhost_known'] = VH('LKEY', 'web1', 'operator-secret.example')
k['vhost_unknown'] = VH('LKEY', 'web1', 'nothing-verified.example')
k['sched'] = call('POST', '/api/scan-schedules', 'LKEY', SCHED)
out['limited'] = {n: [v[0], code(v), err(v)] for n, v in k.items()}
out['limited_queued'] = [count('SCANS_FILE'), count('SCAN_SCHEDULES_FILE')]

# the operator, with no limit
o = {}
o['st'] = call('POST', '/api/scans', SESS['admin'], ST)
o['vhost_known'] = VH(SESS['admin'], 'web1', 'operator-secret.example')
o['vhost_unknown'] = VH(SESS['admin'], 'web1', 'nothing-verified.example')
o['sched'] = call('POST', '/api/scan-schedules', SESS['admin'], SCHED)
out['operator'] = {n: [v[0], err(v)] for n, v in o.items()}
out['operator_queued'] = [count('SCANS_FILE'), count('SCAN_SCHEDULES_FILE')]

# the tenant's own host still scans, and its own schedule is made
b = {}
b['own_host'] = call('POST', '/api/scans', SESS['alice'], {'tool': 'nuclei', 'profile': 'passive', 'device_id': 'acme1'})
b['own_host_schedule'] = call('POST', '/api/scan-schedules', SESS['alice'], {'tool': 'nuclei', 'profile': 'passive', 'device_id': 'acme1', 'cron': '0 4 * * *', 'name': 'own'})
out['tenant_own'] = {n: [v[0], err(v)] for n, v in b.items()}
'''


class TestScanTargetsAreTheOperators(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = real_stack.run(_DRIVER)

    def test_a_tenants_administrator_cannot_scan_the_operators_target_by_its_id(self):
        r = self.res['tenant']['st']
        self.assertEqual(r[0], 403, r)
        self.assertIn('platform operator', r[1])

    def test_a_tenants_administrator_cannot_name_a_verified_target_as_the_vhost_of_its_own_host(self):
        r = self.res['tenant']['vhost_known']
        self.assertEqual(r[0], 403, r)
        self.assertIn('platform operator', r[1])

    def test_the_answer_for_a_name_that_is_not_a_target_is_the_same_so_it_says_nothing_about_which_names_are(self):
        known, unknown = self.res['tenant']['vhost_known'], self.res['tenant']['vhost_unknown']
        self.assertEqual(known, unknown, 'a tenant must not be able to tell a verified name from any other')
        k, u = self.res['limited']['vhost_known'], self.res['limited']['vhost_unknown']
        self.assertEqual(k, u, 'a key limited to part of the fleet must not either')

    def test_a_tenants_administrator_cannot_schedule_a_scan_of_the_operators_target(self):
        r = self.res['tenant']['sched']
        self.assertEqual(r[0], 403, r)
        self.assertIn('platform operator', r[1])

    def test_nothing_is_queued_or_saved_by_a_refused_request(self):
        self.assertEqual(self.res['tenant_queued'], [0, 0], 'no scan and no schedule after the tenant tried all of them')
        self.assertEqual(self.res['limited_queued'], [0, 0], 'no scan and no schedule after the limited key tried all of them')

    def test_a_key_limited_to_part_of_the_fleet_is_refused_all_four(self):
        for name, row in self.res['limited'].items():
            self.assertEqual(row[0], 403, '%s: %s' % (name, row[2]))
        # the vhost is the one the key's own check did not reach: the new question gives the answer every other request for more than the key has
        self.assertEqual(self.res['limited']['vhost_known'][1], 'beyond_key_scope')
        self.assertEqual(self.res['limited']['vhost_unknown'][1], 'beyond_key_scope')

    def test_the_operator_scans_its_own_target_by_id_by_name_and_on_a_schedule(self):
        for name in ('st', 'vhost_known', 'sched'):
            self.assertEqual(self.res['operator'][name][0], 201, '%s: %r' % (name, self.res['operator'][name]))
        self.assertEqual(self.res['operator']['vhost_unknown'][0], 400, 'a name nobody verified is still refused for the operator, with the reason')
        self.assertIn('not an ownership-verified target', self.res['operator']['vhost_unknown'][1])
        self.assertEqual(self.res['operator_queued'], [2, 1])

    def test_a_tenants_own_host_is_scanned_and_scheduled_as_before(self):
        self.assertEqual(self.res['tenant_own']['own_host'][0], 201, self.res['tenant_own'])
        self.assertEqual(self.res['tenant_own']['own_host_schedule'][0], 201, self.res['tenant_own'])


class TestTheThreeGatesAreInTheSource(unittest.TestCase):
    """The class, read from the source: every place that resolves a scan target id or a vhost to a target asks for the platform operator first."""

    def test_each_handler_that_uses_a_verified_target_asks_the_question(self):
        src = (pathlib.Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8')
        # the sites are the lookups of a target by id or by name that sit in a handler a caller reaches (the scheduler tick reads the stored schedule, which a gate made)
        import re
        sites = [m.start() for m in re.finditer(r"\(load\(SCAN_TARGETS_FILE\) or \{\}\)(?:\.get\(st_id\)|\.values\(\))", src)]
        self.assertGreaterEqual(len(sites), 3, 'the control: the lookups are found (%d)' % len(sites))
        asked = 0
        for pos in sites:
            window = src[max(0, pos - 1400):pos]
            if '_require_platform_operator(' in window:
                asked += 1
        # one lookup belongs to the scheduler tick, which runs a schedule that was made behind the gate, and one to the operator's own list, which a tenant never reaches (403 by route)
        self.assertGreaterEqual(asked, 3, 'the three lookups of a handler that a tenant can call are preceded by the platform operator check (%d of %d)' % (asked, len(sites)))


if __name__ == '__main__':
    unittest.main()
