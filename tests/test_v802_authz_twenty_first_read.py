#!/usr/bin/env python3
"""8.0.2 (the twenty-first read): the twentieth batch of fixes, read by someone who had not written it (`tests/real_stack.py`; `alice` administers the tenant acme, `vera` is a viewer of the operator,
`admin` is the operator; web1 and db1 are the operator's, acme1 is acme's; `LIM` is a key of the operator limited to the group prod).

What came back (three Medium, two Low):

  * `POST /api/checks/toggle` stored any text as the name of a check that a host has switched off, with no bound, in config.json, which nearly every request reads (3,000 names from a tenant's
    administrator: 393 KB; the state that 40,000 leave: 5.3 MB, a read of 79 ms);
  * the mute of the secrets of a host stayed in the list when the host was deleted (the purge had no rule for it) and was counted for the operator, and the limit counted the pool of the caller and
    not the pool of the organisation that owns the host that is muted;
  * a customer's reply to a ticket that holds as many messages as it can was dropped: the mail was marked as read and nothing was recorded or answered;
  * (Low) an account that is not an administrator could rotate the operator's lines out of the debug log in 53 requests, and the sessions of the SSH gateway, which Threat Intel reads as a reason
    never to block an address, were one list of 2,000 for the installation.
"""
import ast
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import real_stack  # noqa: E402

CGI = real_stack.CGI
_CACHE = {}


def _results(name, driver):
    if name not in _CACHE:
        _CACHE[name] = real_stack.run(driver, timeout=1500)['res']
    return _CACHE[name]


# ── the checks that a host has switched off ───────────────────────────────────────────────────────────────────────────────────
_CHECKS_DRIVER = r'''
res = {}
adm = session('admin', stepped_up=True)
SA = session('alice', stepped_up=True)
add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})
devs = get('DEVICES_FILE')
for k in ('web1', 'db1', 'acme1'):
    devs[k].update({'last_seen': now, 'os': 'Debian 12', 'version': '8.0.2'})
put('DEVICES_FILE', devs)


def toggle(who, host, name, enabled=False):
    r = call('POST', '/api/checks/toggle', who, {'device_id': host, 'check': name, 'enabled': enabled})
    return [r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None]


def disabled_of(host):
    return len((get('CONFIG_FILE').get('host_checks_disabled') or {}).get(host) or [])


# the hosts of one organisation together: 20 for a host and 30 for the organisation
api.MAX_DISABLED_CHECKS_PER_HOST = 20
api.MAX_DISABLED_CHECKS_PER_ORG = 30
codes_web1 = [toggle(adm, 'web1', 'op-%d' % i)[0] for i in range(22)]
codes_db1 = [toggle(adm, 'db1', 'op-%d' % i)[0] for i in range(12)]
res['organisation_limit'] = {'web1': [codes_web1.count(200), codes_web1.count(400)], 'db1': [codes_db1.count(200), codes_db1.count(400)],
                             'tenant_not_affected': toggle(SA, 'acme1', 'tenant-check')}
cfg = get('CONFIG_FILE')
cfg['host_checks_disabled'] = {}
put('CONFIG_FILE', cfg)
# a key limited to a group: a fifth of the organisation's limit (50: ten) over the hosts of its scope
api.MAX_DISABLED_CHECKS_PER_ORG = 50
codes = [toggle('LIM', 'web1', 'lim-%d' % i)[0] for i in range(13)]
res['limited_key'] = {'accepted': codes.count(200), 'refused': codes.count(400), 'first_refusal_at': codes.index(400) if 400 in codes else None}
res['operator_after_the_key'] = toggle(adm, 'web1', 'operator-check')
res['same_name_again'] = toggle('LIM', 'web1', 'lim-0')                 # already switched off: not a new entry, not refused
# a tenant's administrator: the limit of one host
api.MAX_DISABLED_CHECKS_PER_HOST = 5
codes = [toggle(SA, 'acme1', 'junk-%d' % i)[0] for i in range(8)]
res['tenant_one_host'] = {'accepted': codes.count(200), 'refused': codes.count(400), 'stored': disabled_of('acme1')}
res['tenant_other_host_of_the_operator'] = toggle(SA, 'web1', 'x')
res['enable_makes_room'] = [toggle(SA, 'acme1', 'junk-0', enabled=True)[0], toggle(SA, 'acme1', 'junk-new')[0], disabled_of('acme1')]
# the operator's own host is not touched by the tenant's entries
res['operator_other_host'] = toggle(adm, 'db1', 'operator-db1-check')
out['res'] = res
'''


class TestTheChecksThatAHostSwitchesOffAreBounded(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('checks', _CHECKS_DRIVER)

    def test_a_key_limited_to_a_group_holds_a_fifth_over_the_hosts_of_its_scope(self):
        k = self.r['limited_key']
        self.assertEqual((k['accepted'], k['refused']), (10, 3), k)
        self.assertEqual(k['first_refusal_at'], 10)
        self.assertEqual(self.r['operator_after_the_key'], [200, None], 'the key used up the operator\'s limit')

    def test_the_hosts_of_one_organisation_switch_off_at_most_its_limit_together_and_another_organisation_is_not_refused(self):
        o = self.r['organisation_limit']
        self.assertEqual(o['web1'], [20, 2], 'a host: 20 (the limit of a host), then refused')
        self.assertEqual(o['db1'], [10, 2], 'the organisation: 30 in all, so the second host takes 10 and is refused for the rest')
        self.assertEqual(o['tenant_not_affected'], [200, None], 'the operator\'s 30 do not count for acme')

    def test_a_name_that_is_switched_off_already_is_not_a_new_entry(self):
        self.assertEqual(self.r['same_name_again'], [200, None])

    def test_one_host_switches_off_at_most_its_limit_and_the_refusal_says_why(self):
        t = self.r['tenant_one_host']
        self.assertEqual((t['accepted'], t['refused'], t['stored']), (5, 3, 5), t)
        self.assertEqual(self.r['tenant_other_host_of_the_operator'][0], 404, 'a tenant does not reach the operator\'s host (unchanged)')
        self.assertEqual(self.r['enable_makes_room'], [200, 200, 5], 'switching one on frees a place, and the next name takes it')

    def test_the_operators_own_hosts_are_not_refused_because_a_tenant_filled_its_own(self):
        self.assertEqual(self.r['operator_other_host'], [200, None])


# ── the mute of the secrets of a whole host ─────────────────────────────────────────────────────────────────────────────────────
_MUTES_DRIVER = r'''
res = {}
adm = session('admin', stepped_up=True)
SA = session('alice', stepped_up=True)
devs = get('DEVICES_FILE')
for k in ('web1', 'db1', 'acme1'):
    devs[k].update({'last_seen': now, 'os': 'Debian 12', 'version': '8.0.2'})
put('DEVICES_FILE', devs)


def mute(who, host):
    r = call('POST', '/api/secrets/host-mute', who, {'device_id': host})
    return [r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None]


def mutes():
    return (get('CONFIG_FILE').get('secrets_host_mutes') or [])


# the operator's organisation holds 1,000 mutes (ids of hosts that are not there count as its own)
cfg = get('CONFIG_FILE')
cfg['secrets_host_mutes'] = ['gone%04d' % i for i in range(1000)]
put('CONFIG_FILE', cfg)
res['operator_pool_full'] = mute(adm, 'web1')
# the pool that counts is the one of the host that is muted: the operator muting a host of acme is counted for acme
res['operator_mutes_a_host_of_a_tenant'] = mute(adm, 'acme1')
res['tenant_mutes_its_own'] = mute(SA, 'acme1')
# a mute goes with the host that it names: delete a host that has one and the id is not in the list any more
cfg = get('CONFIG_FILE')
cfg['secrets_host_mutes'] = ['db1', 'web1']
put('CONFIG_FILE', cfg)
r = call('DELETE', '/api/devices/db1', adm)
res['delete_host'] = r[0]
res['mutes_after_the_delete'] = mutes()
out['res'] = res
'''


class TestTheMuteOfTheSecretsOfAHostBelongsToTheOrganisationOfTheHost(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('mutes', _MUTES_DRIVER)

    def test_the_operators_own_limit_is_still_the_operators(self):
        self.assertEqual(self.r['operator_pool_full'], [400, 'secret mute limit reached'])

    def test_a_host_of_a_tenant_is_counted_for_the_tenant_whoever_mutes_it(self):
        self.assertEqual(self.r['operator_mutes_a_host_of_a_tenant'], [200, None], 'the operator\'s full list refused a mute that counts for acme')
        self.assertEqual(self.r['tenant_mutes_its_own'], [200, None])

    def test_the_mute_of_a_host_that_is_deleted_goes_with_it(self):
        self.assertEqual(self.r['delete_host'], 200)
        self.assertEqual(self.r['mutes_after_the_delete'], ['web1'])


# ── the reply to a ticket that holds as many messages as it can ─────────────────────────────────────────────────────────────
_MAIL_DRIVER = r'''
import email.message, imaplib
cfg = get('CONFIG_FILE')
cfg['ticket_imap'] = {'enabled': True, 'host': 'imap.example.com', 'username': 'helpdesk', 'password': 'x', 'use_ssl': True}
put('CONFIG_FILE', cfg)
notify = get('USER_NOTIFY_FILE') if hasattr(api, 'USER_NOTIFY_FILE') else {}
notify['vic'] = {'email': 'vic@acme.example'}
put('USER_NOTIFY_FILE', notify)
SA = session('alice', stepped_up=True)
st, mine = call('POST', '/api/tickets', token=SA, body={'subject': 'acme question', 'to_email': 'boss@acme.example'})
number = mine['number']
tag = '#RP%06d' % number
MAILBOX = []


def mail(sender, subject, body='text'):
    m = email.message.EmailMessage()
    m['From'] = sender
    m['To'] = 'helpdesk@example.com'
    m['Subject'] = subject
    m.set_content(body)
    MAILBOX.append(m.as_bytes())


class Fake:
    def __init__(self, *a, **k): pass
    def login(self, u, p): return 'OK', []
    def select(self, f, readonly=False): return 'OK', [b'1']
    def uid(self, cmd, *args):
        if cmd == 'search':
            return 'OK', [b' '.join(str(i + 1).encode() for i in range(len(MAILBOX)))]
        n = int(args[0])
        return 'OK', [(b'%d (RFC822 {%d}' % (n, len(MAILBOX[n - 1])), MAILBOX[n - 1]), b')']
    def logout(self): return 'BYE', []


imaplib.IMAP4_SSL = Fake
imaplib.IMAP4 = Fake


def tickets():
    api._invalidate_load_cache(api.TICKETS_FILE)
    return get('TICKETS_FILE').get('tickets') or []


def poll():
    cur = get('TICKETS_FILE')
    cur['imap_last_fetch'] = 0
    put('TICKETS_FILE', cur)
    api._fetch_ticket_replies()


res = {}
mail('Boss <boss@acme.example>', 'Re: [%s] acme question' % tag, 'the first reply')
poll()
ticket = next(t for t in tickets() if t['number'] == number)
res['before'] = len(ticket['messages'])
# the ticket is full: by characters (the cap lowered so that the next reply does not fit)
api.MAX_TICKET_CHARS = sum(len(m.get('body') or '') for m in ticket['messages']) + 10
before_numbers = {t['number'] for t in tickets()}
mail('Boss <boss@acme.example>', 'Re: [%s] acme question' % tag, 'the second reply that does not fit in the ticket any more')
poll()
now_tickets = tickets()
ticket = next(t for t in now_tickets if t['number'] == number)
res['the_full_ticket_is_as_it_was'] = len(ticket['messages']) == res['before']
new = [t for t in now_tickets if t['number'] not in before_numbers]
res['new_tickets'] = [{'first_line': (t['messages'][0]['body'] or '').split('\n')[0], 'text': (t['messages'][0]['body'] or '').split('\n\n', 1)[-1],
                       'tenant_gate': t.get('tenant_gate'), 'to_email': t.get('to_email')} for t in new]
audits = [e for e in (get('AUDIT_LOG_FILE').get('entries') or []) if e.get('action') == 'ticket_reply_overflow']
res['audit_lines'] = len(audits)
# a second poll does not make a second ticket from the same mail (the mailbox position moved on)
poll()
res['tickets_after_a_second_poll'] = len([t for t in tickets() if t['number'] not in before_numbers])
out['res'] = res
'''


class TestAReplyToAFullTicketIsNotLost(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('mail', _MAIL_DRIVER)

    def test_the_reply_opens_a_ticket_of_its_own_that_says_which_number_it_named(self):
        n = self.r['new_tickets']
        self.assertEqual(len(n), 1, n)
        self.assertTrue(n[0]['first_line'].startswith('[This message named #RP'), n)
        self.assertIn('that ticket holds as many messages as it can', n[0]['first_line'])
        self.assertEqual(n[0]['text'], 'the second reply that does not fit in the ticket any more')

    def test_the_new_ticket_stays_with_the_organisation_of_the_full_one_and_the_sender_is_answered(self):
        n = self.r['new_tickets'][0]
        self.assertEqual(n['tenant_gate'], 'acme', 'a reply to a ticket of the tenant is not moved into the operator\'s helpdesk')
        self.assertEqual(n['to_email'], 'boss@acme.example', 'the one-time acknowledgement goes to the sender')

    def test_the_full_ticket_is_as_it_was_and_the_audit_log_says_what_happened(self):
        self.assertTrue(self.r['the_full_ticket_is_as_it_was'])
        self.assertEqual(self.r['audit_lines'], 1)
        self.assertEqual(self.r['tickets_after_a_second_poll'], 1, 'the mail is read once')


# ── the debug log ────────────────────────────────────────────────────────────────────────────────────────────────────────────────
_DEBUG_DRIVER = r'''
res = {}
adm = session('admin', stepped_up=True)
cfg = get('CONFIG_FILE')
cfg['debug_logging'] = True
put('CONFIG_FILE', cfg)
entries = lambda n: [{'tag': 'ui', 'msg': 'line %d' % i} for i in range(n)]
logged = lambda r: (r[1] or {}).get('logged') if isinstance(r[1], dict) else None
res['viewer_one_request_of_100'] = logged(call('POST', '/api/debug-log', SESS['vera'], {'entries': entries(100)}))
after = [logged(call('POST', '/api/debug-log', SESS['vera'], {'entries': entries(5)})) for _ in range(24)]
res['viewer_requests_after_the_first'] = {'logged_20_requests_in_all': after[:19], 'then': after[19:]}
res['administrator_one_request_of_100'] = logged(call('POST', '/api/debug-log', adm, {'entries': entries(100)}))
res['administrator_not_limited_by_the_viewers_requests'] = logged(call('POST', '/api/debug-log', adm, {'entries': entries(3)}))
out['res'] = res
'''


class TestTheDebugLogIsWrittenToByAnAdministratorAndALittleByTheRest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('debug', _DEBUG_DRIVER)

    def test_an_account_that_is_not_an_administrator_writes_twenty_entries_a_request(self):
        self.assertEqual(self.r['viewer_one_request_of_100'], 20)
        self.assertEqual(self.r['administrator_one_request_of_100'], 100)

    def test_and_twenty_requests_in_ten_minutes_after_which_the_page_is_told_that_nothing_was_logged(self):
        v = self.r['viewer_requests_after_the_first']
        self.assertEqual(v['logged_20_requests_in_all'], [5] * 19, v)
        self.assertEqual(v['then'], [0] * 5, v)
        self.assertEqual(self.r['administrator_not_limited_by_the_viewers_requests'], 3)


# ── the sessions of the SSH gateway ───────────────────────────────────────────────────────────────────────────────────────────
class TestAStampThatIsNotTextIsNobodys(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import importlib.util
        import os
        import tempfile
        cls._dir = tempfile.mkdtemp(prefix='rp-authz21-')
        cls._prev = os.environ.get('RP_DATA_DIR')
        os.environ['RP_DATA_DIR'] = cls._dir
        spec = importlib.util.spec_from_file_location('api_authz21', CGI / 'api.py')
        cls.api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.api)
        if cls._prev is None:
            os.environ.pop('RP_DATA_DIR', None)
        else:
            os.environ['RP_DATA_DIR'] = cls._prev

    @classmethod
    def tearDownClass(cls):
        import shutil
        shutil.rmtree(cls._dir, ignore_errors=True)

    def test_a_list_or_a_map_where_a_tenant_should_be_is_the_operators_and_no_cut_raises(self):
        a = self.api
        for bad in (['acme'], {'x': 1}, 7, 1.5, True):
            self.assertEqual(a._org_of_row({'tenant': bad}, {}, {}), a.DEFAULT_TENANT, repr(bad))
        a.save(a.CONFIG_FILE, {'tenancy_enforced': True})
        a._LOAD_CACHE.clear()
        rows = [{'n': 0, 'tenant': ['acme']}, {'n': 1, 'tenant': {'x': 1}}] + [{'n': i, 'tenant': 'acme'} for i in range(2, 30)]
        a._trim_per_org(rows, 10)
        self.assertEqual([r['n'] for r in rows if r['tenant'] == 'acme'], list(range(20, 30)))
        self.assertEqual(sorted(r['n'] for r in rows if r['tenant'] != 'acme'), [0, 1], 'the rows with a damaged stamp are the operator\'s, and there are two of them')


class TestTheSessionsOfTheGatewayAreCutForEachOrganisation(unittest.TestCase):
    def test_the_audit_route_stamps_the_organisation_and_cuts_by_it(self):
        tree = ast.parse((CGI / 'sshgw_handlers.py').read_text())
        fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == 'handle_sshgw_audit')
        text = ast.unparse(fn)
        self.assertIn("row['tenant'] = A._user_tenant(owner)", text, 'the organisation is written with the session')
        self.assertIn('A._trim_per_org(rows, SESSIONS_CAP)', text)
        self.assertNotIn('rows[-SESSIONS_CAP:]', text, 'the list is cut for the installation again')


if __name__ == '__main__':
    unittest.main()
