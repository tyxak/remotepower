#!/usr/bin/env python3
"""8.0.2 (the tenth read): the ninth batch of fixes, read by someone who had not written it (`tests/real_stack.py`; `alice` administers the tenant acme, web1 is the operator's, acme1 is acme's;
`LIM` is a key of the operator that is limited to the group prod).

What came back:

  * **a way round the mail rule: the satisfaction survey.** A key limited to part of the fleet opened a ticket with a contact of its own, resolved it, and the operator's mail account sent the survey
    to that address, with links built from the Host header of the request. The survey goes to a person who wrote in when whoever resolves the ticket is not the operator, and there is no survey
    without a public URL then;
  * **the last reader of a label as an account**: the creator of a stored job was looked up in the list of accounts when the job FIRED, so a name that a tenant registered after the operator's
    account of that name was deleted made the operator's job a tenant's (and it was skipped). A job carries its owner (`tenant_gate`), and a job from before reads its label only when the account is
    older than the job;
  * **data keyed by the name of an account outlived the account**: the notification settings (address, webhook) and the push subscriptions went to the next person who registered the name;
  * the pattern for an address in the ticket text skipped a punycode top-level domain (`xn--p1ai` read as `xn`), and the LDAP account that is made at sign-in was not refused a name that a key has.
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402
import srcpin  # noqa: E402

_CGI = pathlib.Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'

_DRIVER = r'''
import imaplib, smtplib, uuid
res = {}
A = SESS['admin']
add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})
cfg = get('CONFIG_FILE')
cfg.update({'smtp_host': 'mail.example.invalid', 'smtp_port': 25, 'smtp_tls': 'plain', 'smtp_from': 'support@op.example', 'ticket_csat_enabled': True,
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
        text = '\n'.join((p.get_payload(decode=True) or b'').decode('utf-8', 'replace') for p in msg.walk() if p.get_content_type() == 'text/plain')
        FakeSMTP.log.append({'rcpt': list(to_addrs), 'subject': str(msg['Subject']), 'body': text})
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


def new_ticket(tok, subject, to_email, dev='web1'):
    call('POST', '/api/tickets', tok, {'subject': subject, 'device_id': dev, 'to_email': to_email})
    return [x for x in tickets() if x['subject'] == subject][0]


def resolve(tok, tid):
    FakeSMTP.log.clear()
    r = call('PATCH', '/api/tickets/' + tid, tok, {'status': 'resolved'})
    return r[0], [(x['rcpt'], x['body']) for x in FakeSMTP.log]


# ═══ 1. the satisfaction survey, for a caller that a scope limits ═══════════════════════════
sv = {}
t = new_ticket('LIM', 'typed by the limited key', 'victim@bank.com')
sv['limited_typed_no_public_url'] = resolve('LIM', t['id'])
cfg = get('CONFIG_FILE'); cfg['public_base_url'] = 'https://rp.example'; put('CONFIG_FILE', cfg)
t = new_ticket('LIM', 'typed by the limited key, with a public url', 'victim2@bank.com')
sv['limited_typed_with_public_url'] = resolve('LIM', t['id'])
t = new_ticket('LIM', 'a person wrote in', 'cust@op-customer.example')
poll(raw_head(b'From: Real Customer <cust@op-customer.example>\r\n', '#RP%06d hi' % t['number']))
sv['limited_heard_with_public_url'] = resolve('LIM', t['id'])
cfg = get('CONFIG_FILE'); cfg['public_base_url'] = ''; put('CONFIG_FILE', cfg)
t = new_ticket('LIM', 'a person wrote in, no public url', 'cust3@op-customer.example')
poll(raw_head(b'From: Real Customer <cust3@op-customer.example>\r\n', '#RP%06d hi' % t['number']))
sv['limited_heard_no_public_url'] = resolve('LIM', t['id'])
t = new_ticket(A, 'typed by the operator', 'cust4@op-customer.example')
sv['operator_typed'] = [resolve(A, t['id'])[0], [r for r, _b in resolve(A, t['id'])[1]]]
FakeSMTP.log.clear()
t = new_ticket(A, 'typed by the operator, resolved for the first time', 'cust5@op-customer.example')
r5 = resolve(A, t['id'])
sv['operator_typed'] = [r5[0], [r for r, _b in r5[1]], r5[1][0][1].count('http') if r5[1] else None]
FakeSMTP.log.clear()
call('POST', '/api/tickets', SESS['alice'], {'subject': 'alice typed', 'device_id': 'acme1', 'to_email': 'victim3@bank.com'})
ta = [x for x in tickets() if x['subject'] == 'alice typed'][0]
sv['tenant_typed'] = resolve(SESS['alice'], ta['id'])
sv['refusal_text'] = (call('POST', '/api/tickets/%s/email' % t['id'], 'LIM', {'to': 'victim@bank.com', 'body': 'x'})[1] or {}).get('error')
res['survey'] = sv

# ═══ 2. the owner of a stored job ═══════════════════════════════════════════════════════
jb = {}
old = now - 100000
users = get('USERS_FILE')
users['ops1'] = dict(users['alice'], role='admin', tenant_id='acme', created=now)      # registered after the job below was made
put('USERS_FILE', users)
jb['old_job_of_a_name_registered_later'] = api._script_gate_of_job({'actor': 'ops1', 'created': old})
jb['job_with_the_operators_stamp'] = [api._script_gate_of_job({'actor': 'ops1', 'created': old, 'tenant_gate': None}), api._script_gate_of_job({'actor': 'ops1', 'tenant_gate': 'default'})]
jb['job_with_a_tenants_stamp'] = api._script_gate_of_job({'actor': 'whoever', 'tenant_gate': 'acme'})
jb['old_job_of_an_older_account'] = api._script_gate_of_job({'actor': 'alice', 'created': now + 5})      # alice's account is older than this job, and it is a tenant's
jb['made_by_the_operator'] = call('POST', '/api/schedule', A, {'device_id': 'web1', 'command': 'upgrade_packages', 'cron': '0 3 * * *'})[0]
jb['made_by_alice'] = call('POST', '/api/schedule', SESS['alice'], {'device_id': 'acme1', 'command': 'upgrade_packages', 'cron': '0 4 * * *'})[0]
jb['stamps'] = sorted(str(j.get('tenant_gate', 'ABSENT')) for j in get('SCHEDULE_FILE').get('jobs', []))
res['jobs'] = jb

# ═══ 3. what is keyed by the name of an account goes with it ═══════════════════════════════
dl = {}
users = get('USERS_FILE')
users['ops2'] = dict(users['alice'], role='viewer', tenant_id='default', created=now - 10)
put('USERS_FILE', users)
put('USER_NOTIFY_FILE', {'ops2': {'enabled': True, 'email': 'old@op.example', 'webhook_url': 'https://old.example/hook', 'events': []}, 'alice': {'enabled': False, 'email': '', 'events': []}})
put('PUSH_SUBS_FILE', {'ops2': [{'endpoint': 'https://push.example/x'}], 'alice': [{'endpoint': 'https://push.example/y'}]})
adm = session('admin', stepped_up=True)
r = call('DELETE', '/api/users/ops2', adm)
dl['status'] = r[0]
dl['also_removed'] = (r[1] or {}).get('also_removed')
dl['notify_keys'] = sorted(get('USER_NOTIFY_FILE'))
dl['push_keys'] = sorted(get('PUSH_SUBS_FILE'))
res['delete'] = dl

# ═══ 4. an address with a punycode top-level domain in the ticket text ════════════════════
res['regex'] = {'punycode': api._TICKET_EMAIL_RE.findall('ivan@pochta.xn--p1ai writes'), 'plain': api._TICKET_EMAIL_RE.findall('x@a.example, y@b.co'),
                'digit_after_the_domain': api._TICKET_EMAIL_RE.findall('x@a.co1'), 'host_part': api._TICKET_EMAIL_RE.findall('x@bank.com.attacker.example')}
out['res'] = res
'''

_CACHE = []


def _results():
    """One run of the driver for the whole module."""
    if not _CACHE:
        _CACHE.append(real_stack.run(_DRIVER, timeout=900)['res'])
    return _CACHE[0]


class TestTheSurveyGoesToAPersonWhoWroteInWhenTheCallerIsNotTheOperator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = _results()['survey']

    def test_a_key_that_a_scope_limits_does_not_have_the_survey_mailed_to_a_contact_it_typed(self):
        s = self.s
        self.assertEqual(s['limited_typed_no_public_url'], [200, []])
        self.assertEqual(s['limited_typed_with_public_url'], [200, []], 'the operator\'s mail account sent a survey to an address that a limited key typed')

    def test_it_goes_to_the_person_who_wrote_in_and_only_with_a_public_url(self):
        s = self.s
        self.assertEqual([r for r, _b in s['limited_heard_with_public_url'][1]], [['cust@op-customer.example']])
        self.assertIn('https://rp.example/api/tickets/csat', s['limited_heard_with_public_url'][1][0][1], 'the links are built from the public url, not from the request')
        self.assertEqual(s['limited_heard_no_public_url'], [200, []], 'without a public url the links would come from the Host header of the caller\'s request')

    def test_the_operators_own_resolve_is_as_before(self):
        self.assertEqual(self.s['operator_typed'][:2], [200, [['cust5@op-customer.example']]])
        self.assertEqual(self.s['tenant_typed'], [200, []])

    def test_the_refusal_to_mail_does_not_say_tenant_to_a_key_that_is_not_one(self):
        self.assertEqual(self.s['refusal_text'], 'You can mail only the people who have written to this ticket by e-mail. Ask the platform operator to mail anyone else.')


class TestAJobCarriesItsOwner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.j = _results()['jobs']

    def test_a_job_is_not_a_tenants_because_a_name_was_registered_after_it(self):
        j = self.j
        self.assertIsNone(j['old_job_of_a_name_registered_later'], 'the operator\'s job was read as the job of the tenant that registered the name of its maker afterwards')
        self.assertEqual(j['job_with_the_operators_stamp'], [None, None])
        self.assertEqual(j['job_with_a_tenants_stamp'], 'acme')
        self.assertEqual(j['old_job_of_an_older_account'], 'acme', 'control: a job from before the stamp of an account that is older than the job is the account\'s tenant\'s')

    def test_a_job_that_is_made_now_carries_the_stamp(self):
        j = self.j
        self.assertEqual((j['made_by_the_operator'], j['made_by_alice']), (201, 201))
        self.assertEqual(j['stamps'], ['None', 'acme'])


class TestWhatIsKeyedByTheNameOfAnAccountGoesWithIt(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.d = _results()['delete']

    def test_the_settings_and_the_push_subscriptions_of_a_deleted_account_are_deleted(self):
        d = self.d
        self.assertEqual(d['status'], 200)
        self.assertEqual(d['notify_keys'], ['alice'])
        self.assertEqual(d['push_keys'], ['alice'])
        self.assertIn('notification settings', d['also_removed'])
        self.assertIn('push subscriptions', d['also_removed'])


class TestAnAddressInTheTicketText(unittest.TestCase):
    def test_a_punycode_top_level_domain_is_read_whole_and_a_digit_after_the_domain_is_no_address(self):
        r = _results()['regex']
        self.assertEqual(r['punycode'], ['ivan@pochta.xn--p1ai'])
        self.assertEqual(r['plain'], ['x@a.example', 'y@b.co'])
        self.assertEqual(r['digit_after_the_domain'], [])
        self.assertEqual(r['host_part'], ['x@bank.com.attacker.example'])


class TestTheAccountThatLdapMakesAtSignInIsNotGivenAKeyLabel(unittest.TestCase):
    def test_the_sign_in_refuses_a_name_that_a_key_has(self):
        src = (_CGI / 'api.py').read_text(encoding='utf-8')
        body = srcpin.py_function(src, 'handle_login')
        self.assertIn('_is_system_actor(username) or _key_label_taken(username)', body, 'the LDAP auto-create is the one path that made accounts and did not refuse a key\'s label')


if __name__ == '__main__':
    unittest.main()
