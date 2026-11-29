#!/usr/bin/env python3
"""8.0.2 (the eleventh read): the tenth batch of fixes, read by someone who had not written it (`tests/real_stack.py`; `alice` administers the tenant acme, `bob` the tenant globex, `vic` is a
viewer of acme, web1 is the operator's, acme1 is acme's).

What came back:

  * **a tenant's jobs went on running on a host after the operator moved it to another customer.** A stored job names its host by id and checked its maker's tenant and scope only when it was made.
    The jobs of the first customer queued their commands on the host, as root, for the second; the second read them in its own list. A job acts on a host that is its maker's NOW (schedule jobs,
    backup jobs, scan and network scan schedules), and a tenant does not read the jobs of another tenant;
  * **the notice for an assigned alert sent the assignee's personal webhook under the operator's rules** (it built the destination without `personal` and `owner`, which is what makes the dispatcher refuse
    a private or loopback address for an account of a tenant, and it checks again when the connection is made, not only when the address was saved);
  * **a tenant stalled a worker with text of its own**: the pattern for an address in the ticket text started at every character of a long run (64 KB of `a` in each of 51 places of a host record
    cost over a minute for one request). It starts at the start of a run now, and a contact is looked for in the first 20,000 characters of each text;
  * deleting an account named nothing of the keys that it had made, which go on working.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_DRIVER = r'''
import time
res = {}
A = SESS['admin']
SA = SESS['alice']
SB = SESS['bob']
devs = get('DEVICES_FILE')
devs['glx1'] = {'name': 'globex-one', 'hostname': 'globex-one', 'group': 'prod', 'os': 'Debian 12', 'last_seen': now, 'monitored': True, 'tenant': 'globex'}
devs['acme1']['ip'] = '10.1.1.5'
put('DEVICES_FILE', devs)
th = api._fetch_ticket_replies.__globals__


def queued(dev):
    return list((get('CMDS_FILE') or {}).get(dev) or [])


def clear_queue():
    put('CMDS_FILE', {})


def rearm_backup_jobs():
    # the sweeps run on every request, so a job that was made a moment ago has been claimed and has queued already: it is made due again
    bj = get('BACKUP_JOBS_FILE')
    for j in bj.get('jobs', []):
        j['last_fired_minute'] = int(time.time()) // 60 - 1
    put('BACKUP_JOBS_FILE', bj)


# ═══ 1. the operator moves a host from one customer to another ═══════════════════════════════
mv = {}
sj = call('POST', '/api/schedule', SA, {'device_id': 'acme1', 'command': 'upgrade_packages', 'cron': '0 4 * * *'})
mv['job_made'] = sj[0]
job = [j for j in (get('SCHEDULE_FILE').get('jobs') or []) if j.get('actor') == 'alice'][0]
mv['job_stamp'] = job.get('tenant_gate')
bk = call('POST', '/api/backup-jobs', SA, {'name': 'acme nightly', 'device_ids': ['acme1'], 'type': 'command', 'command': 'echo ACME-BACKUP-COMMAND', 'cron': '* * * * *'})
mv['backup_made'] = bk[0]
ns = call('POST', '/api/netscan-schedules', SA, {'device_id': 'acme1', 'subnet': '10.1.1.0/24', 'interval_minutes': 15})
mv['netscan_made'] = ns[0]
mv['stamps'] = [(get('NETSCAN_SCHEDULES_FILE') or {}).get(k, {}).get('tenant_gate') for k in (get('NETSCAN_SCHEDULES_FILE') or {})]
clear_queue()
api._fire_schedule_job(dict(job))
mv['job_before_the_move'] = [x[:16] for x in queued('acme1')]
clear_queue()
rearm_backup_jobs()
api.process_backup_jobs()
mv['backup_before_the_move'] = [x[:30] for x in queued('acme1')]
clear_queue()
(api.DATA_DIR / '.netscan_sched_check').unlink(missing_ok=True)
st = get('NETSCAN_SCHEDULES_FILE')
for v in st.values():
    v['last_run'] = 0
put('NETSCAN_SCHEDULES_FILE', st)
api.run_netscan_schedules_if_due()
mv['netscan_before_the_move'] = [x[:20] for x in queued('acme1')]

mv['move'] = call('POST', '/api/devices/acme1', A, {'tenant': 'globex'})[0]
clear_queue()
api._fire_schedule_job(dict(job))
mv['job_after_the_move'] = queued('acme1')
api._LOAD_CACHE.clear()
rearm_backup_jobs()
clear_queue()
api.process_backup_jobs()
mv['backup_after_the_move'] = queued('acme1')
(api.DATA_DIR / '.netscan_sched_check').unlink(missing_ok=True)
st = get('NETSCAN_SCHEDULES_FILE')
for v in st.values():
    v['last_run'] = 0
put('NETSCAN_SCHEDULES_FILE', st)
api.run_netscan_schedules_if_due()
mv['netscan_after_the_move'] = queued('acme1')
lst = lambda tok: [j.get('actor') for j in (call('GET', '/api/schedule', tok)[1] or []) if isinstance(j, dict)]
mv['alice_lists'], mv['bob_lists'], mv['operator_lists'] = lst(SA), lst(SB), lst(A)
mv['operators_job_on_the_tenants_host'] = api._job_may_act_on_host({'actor': 'admin', 'tenant_gate': None}, get('DEVICES_FILE')['acme1'])
mv['tenants_job_on_the_operators_host'] = api._job_may_act_on_host({'actor': 'alice', 'tenant_gate': 'acme'}, get('DEVICES_FILE')['web1'])
res['move'] = mv

# ═══ 2. the notice for an assigned alert is a personal destination ═════════════════════════
notes = []
api._dispatch_one_webhook = lambda event, dest, payload, message, title, prio, **kw: notes.append(dest)
put('USER_NOTIFY_FILE', {'vic': {'enabled': True, 'webhook_url': 'https://hooks.example/vic', 'email': '', 'events': []}})
handler_globals = api.handle_alert_assign.__globals__
handler_globals['_notify_assignee']('vic', 'alice', {'id': 'a1', 'title': 'x', 'device_id': 'acme1', 'device_name': 'acme-one'})
res['assign'] = [[d.get('personal'), d.get('owner'), d.get('url')] for d in notes]

# ═══ 3. text that the owner of a host writes ═════════════════════════════════════════════
t0 = time.time()
api._TICKET_EMAIL_RE.search('a' * 64000)
res['regex_seconds'] = time.time() - t0
cm = get('CMDB_FILE')
cm['acme1'] = {'documentation': 'a' * 64000, 'docs': [{'title': 'd%d' % i, 'body': 'a' * 64000} for i in range(8)], 'contacts': []}
put('CMDB_FILE', cm)
t0 = time.time()
res['contact'] = th['_ticket_contact_email']('acme1')
res['contact_seconds'] = time.time() - t0
cm = get('CMDB_FILE')
cm['acme1'] = {'documentation': 'the owner is ivan@pochta.xn--p1ai, call him', 'docs': [], 'contacts': []}
put('CMDB_FILE', cm)
res['contact_found'] = th['_ticket_contact_email']('acme1')

# ═══ 4. deleting an account names the keys that it made ═══════════════════════════════════
dl = {}
users = get('USERS_FILE')
users['ops3'] = dict(users['alice'], role='viewer', tenant_id='default', created=now - 10)
put('USERS_FILE', users)
add_key('K3', 'svc3', created_by_person='ops3')
add_key('K4', 'svc4', created_by_person='somebody')
adm = session('admin', stepped_up=True)
r = call('DELETE', '/api/users/ops3', adm)
dl['status'] = r[0]
dl['keys'] = (r[1] or {}).get('keys_still_active')
res['delete'] = dl
out['res'] = res
'''

_CACHE = []


def _results():
    """One run of the driver for the whole module."""
    if not _CACHE:
        _CACHE.append(real_stack.run(_DRIVER, timeout=900)['res'])
    return _CACHE[0]


class TestAJobActsOnAHostThatIsItsMakersNow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = _results()['move']

    def test_the_jobs_run_before_the_host_is_moved(self):
        m = self.m
        self.assertEqual((m['job_made'], m['backup_made'], m['netscan_made']), (201, 200, 201))
        self.assertEqual(m['job_stamp'], 'acme')
        self.assertEqual(m['stamps'], ['acme'], 'a network scan schedule carries the tenant of its maker')
        self.assertTrue(m['job_before_the_move'], 'control: the job of the tenant queues its command on the tenant\'s host')
        self.assertTrue(m['backup_before_the_move'], 'control: so does the backup job')
        self.assertTrue(m['netscan_before_the_move'], 'control: and the network scan')

    def test_they_queue_nothing_on_a_host_that_the_operator_moved_to_another_tenant(self):
        m = self.m
        self.assertEqual(m['move'], 200)
        self.assertEqual(m['job_after_the_move'], [], 'a job of acme queued its command, as root, on a host that is globex\'s now')
        self.assertEqual(m['backup_after_the_move'], [])
        self.assertEqual(m['netscan_after_the_move'], [])

    def test_the_new_owner_does_not_read_the_jobs_of_the_old_one(self):
        m = self.m
        self.assertEqual(m['alice_lists'], [], 'the host is not alice\'s any more')
        self.assertEqual(m['bob_lists'], [], 'the new owner of the host read the job that the first customer made, with its command')
        self.assertIn('alice', m['operator_lists'])

    def test_the_operators_jobs_act_on_any_host_and_a_tenants_only_on_its_own(self):
        m = self.m
        self.assertTrue(m['operators_job_on_the_tenants_host'])
        self.assertFalse(m['tenants_job_on_the_operators_host'])


class TestTheNoticeOfAnAssignedAlertIsAPersonalDestination(unittest.TestCase):
    def test_the_destination_carries_personal_and_the_owner(self):
        self.assertEqual(_results()['assign'], [[True, 'vic', 'https://hooks.example/vic']])


class TestTextThatTheOwnerOfAHostWritesCostsOnePass(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()

    def test_a_long_run_without_an_address_is_read_in_one_pass(self):
        r = self.r
        self.assertLess(r['regex_seconds'], 0.3, 'the pattern started at every character of the run: %.2fs for 64,000 characters' % r['regex_seconds'])
        self.assertEqual(r['contact'], '')
        self.assertLess(r['contact_seconds'], 1.0, 'one request spent %.2fs on the documentation of a host' % r['contact_seconds'])

    def test_a_contact_is_still_found(self):
        self.assertEqual(self.r['contact_found'], 'ivan@pochta.xn--p1ai')


class TestDeletingAnAccountNamesTheKeysItMade(unittest.TestCase):
    def test_the_answer_lists_them(self):
        d = _results()['delete']
        self.assertEqual(d['status'], 200)
        self.assertEqual(d['keys'], ['K3'], 'the keys that the deleted account made went on working and the answer did not say so')


if __name__ == '__main__':
    unittest.main()
