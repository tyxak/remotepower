#!/usr/bin/env python3
"""8.0.2 (the eighth read): the seventh batch of fixes, read by someone who had not written it (`tests/real_stack.py`; `alice` administers the tenant acme, web1 and db1 are the operator's,
acme1 is acme's).

What came back:

  * **a stored label was read as an account.** The mailbox and the ticket schedule make tickets with `created_by` `email` and `schedule`, and the owner of a ticket that names no host was
    read from the account of that name, so a tenant's administrator that made accounts called `email` and `schedule` read, changed and deleted every ticket that came in by mail. No account
    can have a name that the product writes for its own rows, an account that has one from before is not read as the owner of such a row, and those rows carry a stamp;
  * **the personal e-mail address of an account was a mail relay.** Any account, a viewer of a tenant included, could set the address and be sent e-mail with the names that its tenant
    gave its hosts and tickets in it, from the operator's mail account, to any address. The address of a tenant's account is used only when the platform operator says so;
  * **the From line was read by a reader that is not a mail receiver's.** Python's parser takes a first line `From : x` for the line an mbox file starts a message with, splits a header at
    a bare carriage return, and a control character that `str.split` counts as white space was folded into a space before the check for control characters. A line that the receiver cannot
    read is a line it cannot check (SPF, DKIM and DMARC), so a line with a comma, a colon, a bracket or a comment in its name, or with a control character, names no address.
"""
import ast
import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_CGI = pathlib.Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'

_DRIVER = r'''
import imaplib, smtplib, uuid
res = {}
A = SESS['admin']
SA = SESS['alice']
add_key('ALICEKEY', 'key:api', tenant='acme')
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
th = api._fetch_ticket_replies.__globals__


def raw_head(head, subject, body='hello from the customer'):
    return head + b'To: support@op.example\r\nSubject: ' + subject.encode() + b'\r\nMessage-ID: <' + uuid.uuid4().hex.encode() + b'@x.example>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n' + body.encode() + b'\r\n'


def poll(*raws):
    MAILBOX.extend(raws)
    api._fetch_ticket_replies()


def tickets():
    return get('TICKETS_FILE')['tickets']


def by_id(tid):
    return [x for x in tickets() if x['id'] == tid][0]


def mail(tok, tid, to, body='hello'):
    FakeSMTP.log.clear()
    r = call('POST', '/api/tickets/%s/email' % tid, tok, {'to': to, 'body': body})
    return r[0], [x['rcpt'] for x in FakeSMTP.log]


def new_ticket(subject, to_email, dev='acme1', tok=SA):
    call('POST', '/api/tickets', tok, {'subject': subject, 'device_id': dev, 'to_email': to_email})
    return [x for x in tickets() if x['subject'] == subject][0]


# ═══ 1. the names that the product writes for its own rows ═══════════════════════════════
nm = {}
nm['alice_makes'] = {n: call('POST', '/api/users', SA, {'username': n, 'password': 'Zq7#kLm92xPw-ve41', 'role': 'viewer'})[0]
                     for n in ('email', 'schedule', 'automation', 'System', 'portal', 'agent', 'auto-patch', 'newcomer')}
nm['sso_name_ok'] = {n: api._sso_username_ok(n) for n in ('email', 'schedule', 'carol')}
# an account that has one of these names from before the fix (made when a tenant's administrator could), in the tenant acme
users = get('USERS_FILE')
for n in ('email', 'schedule'):
    users[n] = dict(users['alice'], role='viewer')
put('USERS_FILE', users)
nm['label_is_account'] = {n: bool(api._account_label(n)) for n in ('email', 'schedule', 'alice', 'key:svc', 'nobody')}
poll(raw_head(b'From: Stranger <stranger@elsewhere.example>\r\n', 'invoice question', 'my IBAN is DE00 0000 0000'))
mail_t = [x for x in tickets() if x.get('created_by') == 'email'][0]
th['_create_scheduled_ticket']({'id': 's1', 'subject': 'Monthly: review the restore test', 'body': 'x', 'type': 'request', 'priority': 3})
sched_t = [x for x in tickets() if x.get('created_by') == 'schedule'][0]
nm['stamps'] = [mail_t.get('tenant_gate', 'ABSENT'), sched_t.get('tenant_gate', 'ABSENT')]
nm['owners'] = [api._ticket_tenant(mail_t), api._ticket_tenant(sched_t)]
nm['alice_lists'] = sorted(t['subject'] for t in ((call('GET', '/api/tickets', SA)[1] or {}).get('tickets') or []))
nm['alice_reads'] = call('GET', '/api/tickets/' + mail_t['id'], SA)[0]
nm['alice_edits'] = call('PATCH', '/api/tickets/' + mail_t['id'], SA, {'priority': 1})[0]
nm['alice_deletes'] = call('DELETE', '/api/tickets/' + mail_t['id'], SA)[0]
nm['operator_still_has'] = sorted(t['subject'] for t in tickets())
# the same tickets as an older store holds them: no stamp at all
st = get('TICKETS_FILE')
for t in st['tickets']:
    t.pop('tenant_gate', None)
put('TICKETS_FILE', st)
nm['unstamped_owners'] = sorted(api._ticket_tenant(t) for t in tickets())
nm['alice_lists_unstamped'] = len((call('GET', '/api/tickets', SA)[1] or {}).get('tickets') or [])
put('USERS_FILE', {k: v for k, v in get('USERS_FILE').items() if k not in ('email', 'schedule')})
res['names'] = nm

# ═══ 2. the personal e-mail address of an account ═══════════════════════════════════════
pe = {}
put('TICKETS_FILE', {'tickets': [], 'ticket_seq': 0})
pe['allowed_by_default'] = {u: api._personal_email_allowed(u) for u in ('alice', 'admin', 'vera')}
_r = call('POST', '/api/my/notify-prefs', SA, {'enabled': True, 'email': 'victim@bank.com'})
pe['alice_sets_an_address'] = [_r[0], (_r[1] or {}).get('email_delivery')]
pe['alice_reads_back'] = [(call('GET', '/api/my/notify-prefs', SA)[1] or {}).get(k) for k in ('email', 'email_delivery')]
pe['operator_reads_back'] = (call('GET', '/api/my/notify-prefs', A)[1] or {}).get('email_delivery')
pe['alice_without_one'] = call('POST', '/api/my/notify-prefs', SA, {'enabled': True, 'email': 'victim@bank.com'})[0]
pe['operator_staff_set_one'] = [call('POST', '/api/my/notify-prefs', SESS['vera'], {'enabled': True, 'email': 'vera@op.example'})[0],
                                call('POST', '/api/my/notify-prefs', A, {'enabled': True, 'email': 'admin@op.example'})[0]]
put('USER_NOTIFY_FILE', {'alice': {'enabled': True, 'email': 'victim@bank.com', 'events': [], 'min_priority': 0}, 'admin': {'enabled': True, 'email': 'admin@op.example', 'events': [], 'min_priority': 0}})
FakeSMTP.log.clear()
api._deliver_user_notifications('device_offline', {'device_id': 'acme1', 'name': 'acme-one'}, 'acme-one is offline', get('CONFIG_FILE'))
pe['delivered_off'] = sorted(r for x in FakeSMTP.log for r in x['rcpt'])
pe['tenant_cannot_switch_it_on'] = call('POST', '/api/config', SA, {'tenant_personal_email': True})[0]
pe['operator_switches_it_on'] = call('POST', '/api/config', A, {'tenant_personal_email': True})[0]
pe['saved'] = bool(get('CONFIG_FILE').get('tenant_personal_email'))
pe['read_back'] = (call('GET', '/api/config', A)[1] or {}).get('tenant_personal_email')
FakeSMTP.log.clear()
api._deliver_user_notifications('device_offline', {'device_id': 'acme1', 'name': 'acme-one'}, 'acme-one is offline', get('CONFIG_FILE'))
pe['delivered_on'] = sorted(r for x in FakeSMTP.log for r in x['rcpt'])
pe['alice_sets_an_address_when_on'] = call('POST', '/api/my/notify-prefs', SA, {'enabled': True, 'email': 'alice@acme.example'})[0]
pe['alice_reads_back_when_on'] = (call('GET', '/api/my/notify-prefs', SA)[1] or {}).get('email_delivery')
res['personal_email'] = pe

# ═══ 3. the From header is read from the bytes, and a line that a receiver cannot read names no one ═══════════
fh = {}
put('CONFIG_FILE', dict(get('CONFIG_FILE'), tenant_personal_email=False))
cases = (
    ('first_line_from_space', b'From : m@other.example\r\nFrom: x@bank.com\r\n'),
    ('obsolete_space_before_the_colon', b'X-First: 1\r\nFrom : x@bank.com\r\n'),
    ('obsolete_from_then_a_normal_one', b'X-First: 1\r\nFrom : m@other.example\r\nFrom: x@bank.com\r\n'),
    ('bare_cr_splits_a_header', b'X-A: foo\rFrom: x@bank.com\r\n'),
    ('unit_separator_in_the_address', b'From: Hans <x@bank.com\x1f>\r\n'),
    ('vertical_tab_after_the_address', b'From: x@bank.com\x0b\r\n'),
    ('open_paren_name', b'From: ( <x@bank.com>\r\n'),
    ('group_syntax', b'From: Group: <x@bank.com>\r\n'),
    ('comma_in_the_name', b'From: Smith, Bob <x@bank.com>\r\n'),
    ('close_paren_name', b'From: Bob ) <x@bank.com>\r\n'),
    ('address_as_the_name', b'From: x@bank.com <x@bank.com>\r\n'),
    ('two_from_headers', b'From: x@bank.com\r\nFrom: y@elsewhere.example\r\n'),
    ('folded_into_two_from_lines', b'From: x@bank.com\r\n\t\r\nFrom: z@elsewhere.example\r\n'),
)
for label, head in cases:
    t = new_ticket('refused ' + label, 'x@bank.com')
    n_before = len(tickets())
    poll(raw_head(head, '#RP%06d hi' % t['number']))
    fh[label] = [len(by_id(t['id']).get('messages') or []), len(tickets()) - n_before, mail(SA, t['id'], 'x@bank.com')[0]]
ok = {}
for label, head, addr in (('plain', b'From: hans@acme.example\r\n', 'hans@acme.example'), ('name_with_a_dot', b'From: Dr. Hans Mueller <dr@acme.example>\r\n', 'dr@acme.example'),
                          ('apostrophe', b"From: o'brien@acme.example\r\n", "o'brien@acme.example"), ('quoted_comma', b'From: "Smith, Bob" <bob@acme.example>\r\n', 'bob@acme.example'),
                          ('folded', b'From: "Hans\r\n  Mueller" <fh@acme.example>\r\n', 'fh@acme.example'), ('upper_case_header', b'FROM: hans2@acme.example\r\n', 'hans2@acme.example')):
    t = new_ticket('accepted ' + label, addr)
    poll(raw_head(head, '#RP%06d hi' % t['number']))
    ok[label] = [len(by_id(t['id']).get('messages') or []), mail(SA, t['id'], addr)[0]]
fh['accepted'] = ok
# a message with two From headers opens a ticket of the operator's that no address has written to
t2 = [x for x in tickets() if x['subject'] == 'refused two_from_headers'][0]
new = [x for x in tickets() if x.get('created_by') == 'email' and (x.get('messages') or [{}])[0].get('from_addr') == '' and x['subject'] != t2['subject']]
fh['two_from_new_ticket'] = [[m.get('from_addr') for m in x.get('messages')] for x in new[:1]]
fh['two_from_new_ticket_heard'] = th['_heard_addresses'](new[0]) if new else None
fh['stored_empty_from_addr'] = th['_message_address']({'author': 'first@acme.example', 'from_addr': ''})
res['from_header'] = fh
out['res'] = res
'''

_CACHE = []


def _results():
    """One run of the driver for the whole module."""
    if not _CACHE:
        _CACHE.append(real_stack.run(_DRIVER, timeout=900)['res'])
    return _CACHE[0]


class TestAStoredLabelIsNotAnAccount(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.n = _results()['names']

    def test_no_account_is_made_with_a_name_that_the_product_writes_for_its_own_rows(self):
        n = self.n
        for name in ('email', 'schedule', 'automation', 'System', 'portal', 'agent', 'auto-patch'):
            self.assertEqual(n['alice_makes'][name], 400, name)
        self.assertEqual(n['alice_makes']['newcomer'], 201, 'control: an ordinary name is made')
        self.assertEqual(n['sso_name_ok'], {'email': False, 'schedule': False, 'carol': True})

    def test_an_account_with_such_a_name_from_before_is_not_the_owner_of_the_rows_under_it(self):
        n = self.n
        self.assertEqual(n['label_is_account'], {'email': False, 'schedule': False, 'alice': True, 'key:svc': False, 'nobody': False})
        self.assertEqual(n['owners'], ['default', 'default'])
        self.assertEqual(n['alice_lists'], [], 'a tenant\'s administrator listed the operator\'s tickets that came in by mail and by schedule')
        self.assertEqual((n['alice_reads'], n['alice_edits'], n['alice_deletes']), (404, 404, 404))
        self.assertEqual(len(n['operator_still_has']), 2)

    def test_the_tickets_that_the_product_makes_carry_a_stamp_and_are_safe_without_one(self):
        n = self.n
        self.assertEqual(n['stamps'], [None, 'default'], 'the mailbox stamps the operator\'s helpdesk, and a schedule the organisation of its host (the operator\'s when it names none)')
        self.assertEqual(n['unstamped_owners'], ['default', 'default'])
        self.assertEqual(n['alice_lists_unstamped'], 0)


class TestEveryNameTheProductWritesIsReserved(unittest.TestCase):
    """A population gate: the labels that the source writes as an actor, author or creator are the reserved set, so a new one has to be added to it."""

    def test_the_reserved_set_holds_every_label_that_the_source_writes(self):
        literal = re.compile(r"""\b(?:actor|author|created_by|updated_by|resolved_by|acknowledged_by|requested_by)['"]?\s*[:=]\s*['"]([a-zA-Z][a-zA-Z_-]*)['"]""")
        audit = re.compile(r"""\baudit_log\(\s*['"]([a-z][a-z_-]*)['"]""")
        written = {}
        for path in sorted(_CGI.glob('*.py')):
            text = path.read_text(encoding='utf-8')
            for rx in (literal, audit):
                for m in rx.finditer(text):
                    written.setdefault(m.group(1), set()).add(path.name)
        tree = ast.parse((_CGI / 'api.py').read_text(encoding='utf-8'))
        reserved = None
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and any(getattr(t, 'id', '') == '_SYSTEM_ACTORS' for t in node.targets):
                reserved = {e.value for e in node.value.args[0].elts}
        self.assertTrue(reserved, 'the reserved set was not found: the gate measured nothing')
        self.assertGreater(len(written), 10, 'the scan found fewer labels than the product writes: the gate measured nothing')
        self.assertEqual(sorted(set(written) - reserved), [], 'a label that the product writes for its own rows is not reserved: add it to _SYSTEM_ACTORS in api.py (an account of that name would own the rows)')

    def test_the_gate_sees_a_label_that_is_missing(self):
        """The planted fault: the same scan against a reserved set without `email` finds it."""
        text = (_CGI / 'tickets_handlers.py').read_text(encoding='utf-8')
        self.assertIn("'created_by': 'email'", text)
        found = {m.group(1) for m in re.finditer(r"""\bcreated_by['"]?\s*[:=]\s*['"]([a-zA-Z][a-zA-Z_-]*)['"]""", text)}
        self.assertIn('email', found - {'schedule'})


class TestThePersonalEmailAddressOfATenantsAccountIsOffUntilTheOperatorSaysSo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.p = _results()['personal_email']

    def test_a_tenants_account_keeps_the_address_and_is_told_that_nothing_is_sent_to_it(self):
        p = self.p
        self.assertEqual(p['allowed_by_default'], {'alice': False, 'admin': True, 'vera': True})
        self.assertEqual(p['alice_sets_an_address'], [200, False], 'the address also says which account a mail to the ticket mailbox is from, so it is kept; the answer says that it is not mailed')
        self.assertEqual(p['alice_reads_back'], ['victim@bank.com', False])
        self.assertEqual(p['operator_reads_back'], True)
        self.assertEqual(p['alice_without_one'], 200)
        self.assertEqual(p['operator_staff_set_one'], [200, 200])

    def test_an_address_that_is_stored_already_is_not_used_either(self):
        self.assertEqual(self.p['delivered_off'], ['admin@op.example'], 'the notification was mailed to the address that the tenant\'s account had stored')

    def test_only_the_platform_operator_turns_it_on_and_then_it_is_used(self):
        p = self.p
        self.assertEqual(p['tenant_cannot_switch_it_on'], 403)
        self.assertEqual(p['operator_switches_it_on'], 200)
        self.assertEqual((p['saved'], p['read_back']), (True, True))
        self.assertEqual(p['delivered_on'], ['admin@op.example', 'victim@bank.com'])
        self.assertEqual(p['alice_sets_an_address_when_on'], 200)
        self.assertEqual(p['alice_reads_back_when_on'], True)


class TestTheFromHeaderIsReadFromTheBytesAndAReceiverThatCannotReadItCannotCheckIt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f = _results()['from_header']

    def test_a_header_that_python_reads_differently_from_a_mail_receiver_is_no_sender(self):
        f = self.f
        for label in ('first_line_from_space', 'obsolete_space_before_the_colon', 'obsolete_from_then_a_normal_one', 'bare_cr_splits_a_header', 'two_from_headers', 'folded_into_two_from_lines'):
            joined, opened, mailed = f[label]
            self.assertEqual((joined, mailed), (0, 403), label)
            self.assertEqual(opened, 1, label + ': a message from no one that the ticket knows opens a ticket of its own')

    def test_a_control_character_is_refused_before_white_space_is_folded(self):
        f = self.f
        for label in ('unit_separator_in_the_address', 'vertical_tab_after_the_address'):
            self.assertEqual((f[label][0], f[label][2]), (0, 403), label)

    def test_a_name_that_a_receiver_could_not_read_names_no_address(self):
        f = self.f
        for label in ('open_paren_name', 'group_syntax', 'comma_in_the_name', 'close_paren_name', 'address_as_the_name'):
            self.assertEqual((f[label][0], f[label][2]), (0, 403), label)

    def test_the_ways_to_write_a_from_line_that_a_receiver_reads_still_reach_the_ticket(self):
        for label, (joined, mailed) in self.f['accepted'].items():
            self.assertEqual((joined, mailed), (1, 200), label)

    def test_a_message_with_two_from_headers_has_no_address_and_is_heard_from_no_one(self):
        f = self.f
        self.assertEqual(f['two_from_new_ticket'], [['']])
        self.assertEqual(f['two_from_new_ticket_heard'], [])
        self.assertEqual(f['stored_empty_from_addr'], '', 'a stored from_addr of "" was read as absent and the author text was read instead')


if __name__ == '__main__':
    unittest.main()
