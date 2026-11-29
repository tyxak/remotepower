#!/usr/bin/env python3
"""8.0.2 (the ninth read): the eighth batch of fixes, read by someone who had not written it (`tests/real_stack.py`; `alice` administers the tenant acme, `bob` the tenant globex, `vera` is a
viewer of the operator's, web1 is the operator's, acme1 is acme's and glx1 is globex's; `LIM` is a key of the operator that is limited to the group prod).

The class that kept coming back: **a stored label was looked up in the list of accounts to decide who owns a row.** The reserved names closed two readers and the label of every key that the
operator makes (`api`), the name of an account that was deleted and any name that the product passes from one function to another were not on the list: a tenant's administrator that registered
one read the operator's audit trail and its accepted risks, and deleted the risks. A list of names is never complete, so the rule is another one now:

  * a row that is written carries its owner (an audit entry and an accepted risk carry `tenant`, the operator's as an empty string or `default`);
  * a row from before has none, and its label is read as an account only when the account is not newer than the row.

and two smaller things: a key of the operator that a scope limits mails only the people who wrote to the ticket, and an address that two accounts hold in their notification settings is the
operator's when one of them is the operator's.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_DRIVER = r'''
import imaplib, smtplib, uuid, json
res = {}
A = SESS['admin']
SA = SESS['alice']
th = api._fetch_ticket_replies.__globals__
add_key('OPKEY', 'ci-bot', role='admin')                    # a key of the operator, labelled with a name that no list reserves
add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})
devs = get('DEVICES_FILE')
devs['glx1'] = {'name': 'globex-one', 'hostname': 'globex-one', 'group': 'prod', 'os': 'Debian 12', 'last_seen': now, 'monitored': True, 'tenant': 'globex'}
put('DEVICES_FILE', devs)
cfg = get('CONFIG_FILE')
cfg.update({'smtp_host': 'mail.example.invalid', 'smtp_port': 25, 'smtp_tls': 'plain', 'smtp_from': 'support@op.example',
            'ticket_imap': {'enabled': True, 'host': 'imap.example.invalid', 'port': 993, 'username': 'u', 'password': 'p', 'folder': 'INBOX'}})
put('CONFIG_FILE', cfg)
put('TICKETS_FILE', {'tickets': [], 'ticket_seq': 0})


class FakeSMTP:
    log = []

    def __init__(self, host, port, timeout=None, local_hostname=None, **kw):
        pass

    def ehlo(self): pass
    def has_extn(self, n): return True
    def starttls(self, context=None): pass
    def login(self, u, p): pass

    def send_message(self, msg, from_addr=None, to_addrs=None):
        FakeSMTP.log.append({'rcpt': list(to_addrs), 'subject': str(msg['Subject'])})
        return {}

    def quit(self): pass
    def close(self): pass


smtplib.SMTP = FakeSMTP
smtplib.SMTP_SSL = FakeSMTP
MAILBOX = []


class FakeIMAP:
    def __init__(self, *a, **k): pass
    def login(self, u, p): return ('OK', [b'ok'])
    def select(self, folder, readonly=False): return ('OK', [b'1'])
    def logout(self): return ('BYE', [b''])

    def uid(self, cmd, *args):
        if cmd == 'search':
            return ('OK', [' '.join(str(i + 1) for i in range(len(MAILBOX))).encode()])
        if cmd == 'fetch':
            raw = MAILBOX[int(args[0]) - 1]
            return ('OK', [(b'%s (RFC822 {%d}' % (args[0].encode(), len(raw)), raw), b')'])
        raise AssertionError(cmd)


imaplib.IMAP4_SSL = FakeIMAP
imaplib.IMAP4 = FakeIMAP


def raw_head(head, subject, body='hello'):
    return head + b'To: support@op.example\r\nSubject: ' + subject.encode() + b'\r\nMessage-ID: <' + uuid.uuid4().hex.encode() + b'@x.example>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n' + body.encode() + b'\r\n'


def poll(*raws):
    MAILBOX.extend(raws)
    api._fetch_ticket_replies()


def tickets():
    return get('TICKETS_FILE')['tickets']


def flat(x):
    return json.dumps(x)


# ═══ 1. a label that no list reserves, registered by a tenant's administrator afterwards ═══════
nm = {}
nm['operator_accepts_a_risk'] = call('POST', '/api/cve/ignore', 'OPKEY', {'vuln_id': 'CVE-2024-0001', 'scope': 'global', 'reason': 'accepted by the operator, host web1 10.0.0.9'})[0]
nm['alice_registers_the_key_label'] = call('POST', '/api/users', SA, {'username': 'ci-bot', 'password': 'Zq7#kLm92xPw-ve41', 'role': 'viewer'})[0]
call('POST', '/api/users', SA, {'username': 'newbie', 'password': 'Zq7#kLm92xPw-ve41', 'role': 'viewer'})      # an audited action of the tenant's administrator
users = get('USERS_FILE')
users['ci-bot'] = dict(users['alice'], role='viewer', created=now)      # such an account exists all the same (made before the name was refused, or by another path): the rows must not rest on the refusal
put('USERS_FILE', users)
stored = get('CVE_IGNORE_FILE')
nm['risk_is_stamped'] = [r.get('tenant', 'ABSENT') for r in api.checks_mod.cve_ignore_records(stored.get('CVE-2024-0001'))]
nm['alice_lists_risks'] = 'CVE-2024-0001' in flat(call('GET', '/api/cve/ignore', SA)[1])
nm['alice_deletes_the_risk'] = call('DELETE', '/api/cve/ignore/CVE-2024-0001', SA)[0]
nm['risk_still_there'] = 'CVE-2024-0001' in flat(get('CVE_IGNORE_FILE'))
entries = (call('GET', '/api/audit-log', SA)[1] or [])
entries = entries if isinstance(entries, list) else (entries.get('entries') or entries.get('items') or [])
nm['alice_reads_actors'] = sorted({e.get('actor') for e in entries if isinstance(e, dict)})
last = [e for e in get('AUDIT_LOG_FILE').get('entries', []) if e.get('action') == 'cve_ignore_add']
nm['operator_entry_tenant'] = [e.get('tenant', 'ABSENT') for e in last]
nm['alice_entry_tenant'] = [e.get('tenant', 'ABSENT') for e in get('AUDIT_LOG_FILE').get('entries', []) if e.get('actor') == 'alice'][-1:]
nm['key_entry_actor'] = [e.get('actor') for e in last]

# rows from before the stamp: a name that was an account of the operator's and is gone, and one that is registered after the rows
old = now - 100000
put('CVE_IGNORE_FILE', dict(get('CVE_IGNORE_FILE'), **{'CVE-2024-0002': {'scope': 'global', 'reason': 'old operator risk, host db1', 'actor': 'ops1', 'ts': old}}))
al = get('AUDIT_LOG_FILE')
al.setdefault('entries', []).extend([
    {'ts': old, 'actor': 'ops1', 'action': 'script_run', 'detail': 'db-one 10.0.0.9', 'source_ip': '10.0.0.1', 'user_agent': ''},
    {'ts': now - 50, 'actor': 'system', 'action': 'sweep', 'detail': 'the product', 'source_ip': '', 'user_agent': ''},
    {'ts': now - 40, 'actor': 'alice', 'action': 'old_own', 'detail': 'before the stamp', 'source_ip': '', 'user_agent': ''}])
put('AUDIT_LOG_FILE', al)
users = get('USERS_FILE')
users['system'] = dict(users['alice'], role='viewer', created=old - 5)       # an account that exists from before the fix with a name that the product writes
put('USERS_FILE', users)
nm['alice_registers_the_deleted_name'] = call('POST', '/api/users', SA, {'username': 'ops1', 'password': 'Zq7#kLm92xPw-ve41', 'role': 'viewer'})[0]
entries = (call('GET', '/api/audit-log', SA)[1] or [])
entries = entries if isinstance(entries, list) else (entries.get('entries') or entries.get('items') or [])
nm['alice_reads_old_entries'] = sorted((e.get('actor'), e.get('action')) for e in entries if isinstance(e, dict) and e.get('action') in ('script_run', 'sweep', 'old_own'))
nm['alice_lists_old_risk'] = 'CVE-2024-0002' in flat(call('GET', '/api/cve/ignore', SA)[1])
nm['the_label_is_not_an_account_for_a_newer_account'] = [bool(api._account_label('ops1', None, old)), bool(api._account_label('ops1', None, now + 5)), bool(api._account_label('ops1'))]
res['labels'] = nm

# ═══ 2. a key of the operator that a scope limits mails only the people who wrote in ═══════════
mm = {}
call('POST', '/api/tickets', A, {'subject': 'operator ticket', 'device_id': 'web1', 'to_email': 'cust@op-customer.example'})
tk = [x for x in tickets() if x['subject'] == 'operator ticket'][0]


def mail(tok, tid, to):
    FakeSMTP.log.clear()
    r = call('POST', '/api/tickets/%s/email' % tid, tok, {'to': to, 'body': 'hello'})
    return r[0], [x['rcpt'] for x in FakeSMTP.log]


mm['limited_key_to_a_typed_address'] = mail('LIM', tk['id'], 'victim@bank.com')
mm['limited_key_to_the_contact'] = mail('LIM', tk['id'], 'cust@op-customer.example')[0]
mm['operator_to_anyone'] = mail(A, tk['id'], 'victim@bank.com')
poll(raw_head(b'From: Real Customer <cust@op-customer.example>\r\n', '#RP%06d hi' % tk['number']))
mm['limited_key_to_a_person_who_wrote_in'] = mail('LIM', tk['id'], 'cust@op-customer.example')
res['mail'] = mm

# ═══ 3. an address that two accounts hold is the operator's when one of them is ═════════════
st = {}
call('POST', '/api/tickets', SESS['bob'], {'subject': 'globex ticket', 'device_id': 'glx1'})
gt = [x for x in tickets() if x['subject'] == 'globex ticket'][0]
for label, order in (('operator_first', ('vera', 'vic')), ('tenant_first', ('vic', 'vera'))):
    put('USER_NOTIFY_FILE', {u: {'email': 'ops@op.example'} for u in order})
    n_before = len(gt.get('messages') or [])
    poll(raw_head(b'From: ops@op.example\r\n', '#RP%06d hello from the operator staff' % gt['number']))
    gt = [x for x in tickets() if x['id'] == gt['id']][0]
    st[label] = len(gt.get('messages') or []) - n_before
put('USER_NOTIFY_FILE', {'vic': {'email': 'two@acme.example'}, 'bob': {'email': 'two@acme.example'}})
gt = [x for x in tickets() if x['id'] == gt['id']][0]
n_before = len(gt.get('messages') or [])
poll(raw_head(b'From: two@acme.example\r\n', '#RP%06d from an address of two tenants' % gt['number']))
gt = [x for x in tickets() if x['id'] == gt['id']][0]
st['two_tenants_hold_it'] = len(gt.get('messages') or []) - n_before
res['staff'] = st

# ═══ 4. an address with a punycode top-level domain ═══════════════════════════════════════
res['unit'] = {'punycode': th['_sender_address']('x@bank.xn--p1ai'), 'bare_xn': th['_sender_address']('x@bank.xn--'), 'plain': th['_sender_address']('x@bank.com')}
out['res'] = res
'''

_CACHE = []


def _results():
    """One run of the driver for the whole module."""
    if not _CACHE:
        _CACHE.append(real_stack.run(_DRIVER, timeout=900)['res'])
    return _CACHE[0]


class TestAnOwnerIsWrittenWithTheRowAndALabelIsReadAsAnAccountOnlyForAnOlderRow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.n = _results()['labels']

    def test_the_operators_accepted_risk_and_audit_entries_carry_their_owner(self):
        n = self.n
        self.assertEqual(n['operator_accepts_a_risk'], 200)
        self.assertEqual(n['risk_is_stamped'], [''], 'the operator\'s own record says so, as the tenant\'s says its tenant')
        self.assertEqual(n['key_entry_actor'], ['ci-bot'])
        self.assertEqual(n['operator_entry_tenant'], ['default'])
        self.assertEqual(n['alice_entry_tenant'], ['acme'])

    def test_a_tenant_that_registers_the_label_of_the_operators_key_reads_and_deletes_nothing_of_the_operators(self):
        n = self.n
        self.assertEqual(n['alice_registers_the_key_label'], 400, 'a name that a key of the operator has is not given to an account')
        self.assertFalse(n['alice_lists_risks'], 'the accepted risks of the operator were listed to the account that took the label of its key')
        self.assertTrue(n['risk_still_there'], 'and deleted')
        self.assertNotIn('ci-bot', n['alice_reads_actors'], 'the audit trail of the operator was read by the account that took the label of its key')

    def test_an_old_row_is_not_read_as_the_row_of_a_name_that_was_registered_after_it(self):
        n = self.n
        self.assertEqual(n['alice_registers_the_deleted_name'], 201)
        self.assertFalse(n['alice_lists_old_risk'])
        self.assertEqual(n['the_label_is_not_an_account_for_a_newer_account'], [False, True, True])

    def test_an_old_entry_of_the_product_is_not_the_entry_of_an_account_that_has_its_name_and_her_own_old_entry_is_hers(self):
        self.assertEqual(self.n['alice_reads_old_entries'], [['alice', 'old_own']], 'the entries of `ops1` (registered later) and of `system` (a name the product writes) were read, or her own was lost')


class TestAKeyThatAScopeLimitsMailsOnlyThePeopleWhoWroteIn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = _results()['mail']

    def test_it_mails_no_address_that_it_typed_and_the_operator_still_does(self):
        m = self.m
        self.assertEqual(m['limited_key_to_a_typed_address'], [403, []], 'a key limited to one group mailed any address from the operator\'s mail account')
        self.assertEqual(m['limited_key_to_the_contact'], 403, 'the contact that was typed when the ticket was opened is not a person who wrote in')
        self.assertEqual(m['operator_to_anyone'], [200, [['victim@bank.com']]])

    def test_it_mails_a_person_who_wrote_in(self):
        self.assertEqual(self.m['limited_key_to_a_person_who_wrote_in'], [200, [['cust@op-customer.example']]])


class TestAnAddressThatTwoAccountsHoldIsTheOperatorsWhenOneOfThemIs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = _results()['staff']

    def test_the_order_of_the_accounts_does_not_decide(self):
        s = self.s
        self.assertEqual((s['operator_first'], s['tenant_first']), (1, 1), 'the operator\'s staff reaches the ticket of every tenant whichever account came last')

    def test_an_address_of_two_tenants_is_nobodys(self):
        self.assertEqual(self.s['two_tenants_hold_it'], 0)


class TestAnAddressWithAPunycodeTopLevelDomain(unittest.TestCase):
    def test_it_is_read_and_a_bare_prefix_is_not(self):
        u = _results()['unit']
        self.assertEqual(u, {'punycode': 'x@bank.xn--p1ai', 'bare_xn': '', 'plain': 'x@bank.com'})


if __name__ == '__main__':
    unittest.main()
