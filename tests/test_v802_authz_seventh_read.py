#!/usr/bin/env python3
"""8.0.2 (the seventh read): the sixth batch of fixes read by someone who had not written them (`tests/real_stack.py`; `alice` administers the tenant acme, `bob` the tenant globex; web1 and db1
are the operator's, acme1 is acme's; `LIM` is a key of the operator that is limited to the group prod, which acme1 is in).

What came back, in the code that was meant to close the mail relay and the limits:

  * **the address that wrote was read from a cut of the line.** The mailbox poller cut the From line at 200 characters and then found an address in the cut text with a pattern. A sender with
    its own domain, which passes SPF, DKIM and DMARC, wrote `"AAAA..." <x@bank.com.attacker.example>` with the cut right after `x@bank.com`, and a tenant mailed `x@bank.com` from the
    operator's server. A name in quotes that holds an address read as that address. The address is read once now, from the whole line, by a strict reading (`_sender_address`), and every
    later decision uses it;
  * **the operator's own staff were treated as customers.** The test was that the caller has a tenant, and the operator's staff have one too (the default tenant);
  * **a limit was checked against one organisation and the row was counted in another**: rules of a deleted host were counted in the operator's limit (and kept for ever), a ticket that a
    tenant's rule opened for a host that is gone became the operator's, and a key of the operator that reaches a tenant's host was never stopped;
  * **a survey went to any address that a tenant typed** (`ticket_csat_enabled`).
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_DRIVER = r'''
import imaplib, smtplib, uuid
res = {}
A = SESS['admin']
SA = SESS['alice']
add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})
add_key('ALICEKEY', 'key:api', tenant='acme')
devs = get('DEVICES_FILE')
for hid in ('acme2', 'acme3', 'acme4'):
    devs[hid] = {'name': hid, 'hostname': hid, 'group': 'prod', 'os': 'Debian 12', 'last_seen': now, 'monitored': True, 'tenant': 'acme'}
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


def raw_mail(frm, subject, body='hello from the customer', extra_from=None):
    heads = 'From: %s\r\n' % frm + ('From: %s\r\n' % extra_from if extra_from else '')
    return (heads + 'To: support@op.example\r\nSubject: %s\r\nMessage-ID: <%s@x.example>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s\r\n'
            % (subject, uuid.uuid4().hex, body)).encode()


def poll(*raws):
    MAILBOX.extend(raws)
    api._fetch_ticket_replies()


def tickets():
    return get('TICKETS_FILE')['tickets']


def by_id(tid):
    return [x for x in tickets() if x['id'] == tid][0]


def mail(tok, tid, to, body='Your account will be closed. Sign in at https://evil.example'):
    FakeSMTP.log.clear()
    r = call('POST', '/api/tickets/%s/email' % tid, tok, {'to': to, 'body': body})
    return r[0], [x['rcpt'] for x in FakeSMTP.log]


def new_ticket(subject, to_email, dev='acme1', tok=SA):
    call('POST', '/api/tickets', tok, {'subject': subject, 'device_id': dev, 'to_email': to_email})
    return [x for x in tickets() if x['subject'] == subject][0]


th = api._fetch_ticket_replies.__globals__


# ═══ 1. the address that wrote is read from the whole line ═══════════════════════════════
unit = {}
for label, line in (('bare', 'hans@acme.example'), ('angle', '<hans@acme.example>'), ('name', 'Hans <Hans@Acme.example>'), ('quoted_comma', '"Mueller, Hans" <hans@acme.example>'),
                    ('unquoted_comma', 'Mueller, Hans <hans@acme.example>'), ('encoded_word', '=?UTF-8?B?TcO8bGxlcg==?= <hans@acme.example>'),
                    ('quoted_name_with_a_space', '"Hans   Mueller" <hans@acme.example>'),
                    ('name_holds_an_address', '"x@bank.com" <me@attacker.example>'), ('unquoted_name_holds_an_address', 'x@bank.com <me@attacker.example>'),
                    ('two_addresses', 'a@b.example, c@d.example'), ('unclosed_angle', 'Hans <hans@acme.example'), ('unclosed_quote', '"Hans <hans@acme.example>'),
                    ('zero_width_in_the_domain', 'x@bank.com​.attacker.example'), ('control_character', 'hans@acme.example\x00'),
                    ('comment_form', 'hans@acme.example (Hans)'), ('empty', ''), ('too_long', '"' + 'A' * 1200 + '" <hans@acme.example>'),
                    ('cut_in_the_domain', '"' + 'A' * 186 + '" <x@bank.com.attacker.example>')):
    unit[label] = th['_sender_address'](line)
unit['legacy_short_author'] = th['_message_address']({'author': 'Hans <hans@acme.example>'})
unit['legacy_cut_author'] = th['_message_address']({'author': ('"' + 'A' * 186 + '" <x@bank.com')[:200] + 'x'})
unit['recorded'] = th['_message_address']({'author': 'whatever', 'from_addr': 'Hans@Acme.example'})
res['unit'] = unit

# ═══ 2. the poller and the mail rule, with a fake mailbox and a fake mail server ═════════
mm = {}
tk = new_ticket('truncated line', 'x@bank.com')
mm['before'] = mail(SA, tk['id'], 'x@bank.com')[0]
n_before = len(tickets())
poll(raw_mail('"' + 'A' * 186 + '" <x@bank.com.attacker.example>', '#RP%06d please help' % tk['number']))
mm['cut_joined'] = len(by_id(tk['id']).get('messages') or [])
mm['cut_new_tickets'] = len(tickets()) - n_before
mm['cut_mail'] = mail(SA, tk['id'], 'x@bank.com')
mm['cut_mail_the_real_domain'] = mail(SA, tk['id'], 'x@bank.com.attacker.example')[0]

tk = new_ticket('name holds an address', 'x@bank.com')
poll(raw_mail('"x@bank.com" <me@attacker.example>', '#RP%06d hi' % tk['number']))
mm['name_joined'] = len(by_id(tk['id']).get('messages') or [])
mm['name_mail'] = mail(SA, tk['id'], 'x@bank.com')[0]

tk = new_ticket('two from headers', 'customer3@acme.example')
poll(raw_mail('customer3@acme.example', '#RP%06d hi' % tk['number'], extra_from='evil@attacker.example'))
mm['two_from_joined'] = len(by_id(tk['id']).get('messages') or [])

tk = new_ticket('long name', 'customer2@acme.example')
poll(raw_mail('"' + 'B' * 300 + '" <customer2@acme.example>', '#RP%06d hi' % tk['number']))
msgs = by_id(tk['id']).get('messages') or []
mm['long_name_joined'] = len(msgs)
mm['long_name_recorded'] = [msgs[0].get('from_addr'), len(msgs[0].get('author') or '')] if msgs else None
mm['long_name_mail'] = mail(SA, tk['id'], 'customer2@acme.example')

forms = {}
for label, frm, addr in (('plain', 'p@acme.example', 'p@acme.example'), ('quoted', '"Q, Name" <q@acme.example>', 'q@acme.example'),
                         ('encoded', '=?UTF-8?B?TcO8bGxlcg==?= <e@acme.example>', 'e@acme.example'),
                         ('folded', '"Hans\r\n Mueller" <f@acme.example>', 'f@acme.example')):
    t_f = new_ticket('form ' + label, addr)
    poll(raw_mail(frm, '#RP%06d hi' % t_f['number']))
    m_f = by_id(t_f['id']).get('messages') or []
    forms[label] = [len(m_f), mail(SA, t_f['id'], addr)]
mm['forms'] = forms

# a typed form of the recipient: the message goes to the address that wrote, and to nothing else that the text names
t_s = new_ticket('recipient forms', 'customer@acme.example')
poll(raw_mail('Real Customer <customer@acme.example>', '#RP%06d hi' % t_s['number']))
spell = {}
for label, to in (('display', 'Real Customer <customer@acme.example>'), ('upper', 'Customer@ACME.example'), ('two', 'customer@acme.example, evil@attacker.example'),
                  ('semicolon', 'customer@acme.example;evil@attacker.example'), ('name_holds_other', '"customer@acme.example" <evil@attacker.example>')):
    spell[label] = mail(SA, t_s['id'], to)
mm['spellings'] = spell

# the operator's own staff are not customers
op_t = call('POST', '/api/tickets', A, {'subject': 'operator ticket', 'device_id': 'web1', 'to_email': 'cust@op-customer.example'})
tk_op = [x for x in tickets() if x['subject'] == 'operator ticket'][0]
mm['staff'] = {'admin_anyone': mail(A, tk_op['id'], 'anyone@example.org')[0], 'olga_anyone': mail(SESS['olga'], tk_op['id'], 'anyone@example.org')[0],
               'olga_contact': mail(SESS['olga'], tk_op['id'], 'cust@op-customer.example')[0],
               'alice_the_operators': mail(SA, tk_op['id'], 'cust@op-customer.example')[0], 'alice_unheard': mail(SA, tk['id'], 'anyone@example.org')[0],
               'alicekey_unheard': mail('ALICEKEY', t_s['id'], 'anyone@example.org')[0], 'alicekey_heard': mail('ALICEKEY', t_s['id'], 'customer@acme.example')[0]}
res['mail'] = mm

# ═══ 3. the satisfaction survey goes to a person who wrote in, for a tenant's ticket ═════════
cs = {}
cfg = get('CONFIG_FILE'); cfg['ticket_csat_enabled'] = True; cfg['public_base_url'] = 'https://rp.example'; put('CONFIG_FILE', cfg)      # a survey that a tenant sets going needs the public url (the tenth read)
t_typed = new_ticket('csat typed', 'someone@third-party.example')
FakeSMTP.log.clear()
cs['typed_resolve'] = call('PATCH', '/api/tickets/' + t_typed['id'], SA, {'status': 'resolved'})[0]
cs['typed_wire'] = [x['rcpt'] for x in FakeSMTP.log]
t_heard = new_ticket('csat heard', 'customer4@acme.example')
poll(raw_mail('Real Customer <customer4@acme.example>', '#RP%06d hi' % t_heard['number']))
FakeSMTP.log.clear()
cs['heard_resolve'] = call('PATCH', '/api/tickets/' + t_heard['id'], SA, {'status': 'resolved'})[0]
cs['heard_wire'] = [x['rcpt'] for x in FakeSMTP.log]
FakeSMTP.log.clear()
cs['operator_resolve'] = call('PATCH', '/api/tickets/' + tk_op['id'], A, {'status': 'resolved'})[0]
cs['operator_wire'] = [x['rcpt'] for x in FakeSMTP.log]
res['csat'] = cs
MAILBOX.clear()
cfg = get('CONFIG_FILE'); cfg['ticket_imap']['enabled'] = False; put('CONFIG_FILE', cfg)      # the cadence polls the mailbox on every request, and the sections below reset the tickets

# ═══ 4. the rules of a deleted host go with it, and a limit is the one of the organisation that counts the row ═════════
api.MAX_EXPOSURE_MUTES = 3
cfg = get('CONFIG_FILE')
cfg['exposure_mutes'] = [{'process': 'op-fleet'}, {'device_id': 'web1', 'process': 'op-web1', 'port': 80}]
put('CONFIG_FILE', cfg)
cx = {}
cx['alice_adds'] = [call('POST', '/api/exposure/mute', SA, {'device_id': 'acme3', 'process': 'p%d' % i, 'port': 9100 + i})[0] for i in range(3)]
cx['alice_one_for_acme1'] = call('POST', '/api/exposure/mute', SA, {'device_id': 'acme1', 'process': 'keep', 'port': 9150})[0]
cx['alice_over_her_limit'] = call('POST', '/api/exposure/mute', SA, {'device_id': 'acme3', 'process': 'over', 'port': 9199})[0]
cx['delete_host'] = call('DELETE', '/api/devices/acme3', SA)[0]
cx['store_after_delete'] = sorted((m.get('device_id') or '-') + ':' + str(m.get('process')) for m in get('CONFIG_FILE')['exposure_mutes'])
cx['alice_adds_again'] = call('POST', '/api/exposure/mute', SA, {'device_id': 'acme1', 'process': 'again', 'port': 9160})[0]
cx['operator_adds'] = [call('POST', '/api/exposure/mute', A, {'device_id': 'web1', 'process': 'o%d' % i, 'port': 9200 + i})[0] for i in range(3)]
cfg = get('CONFIG_FILE'); cfg['exposure_mutes'] = []; put('CONFIG_FILE', cfg)
cx['lim_adds'] = [call('POST', '/api/exposure/mute', 'LIM', {'device_id': 'acme1', 'process': 'l%d' % i, 'port': 9400 + i})[0] for i in range(5)]
cx['stored_for_acme1'] = len([m for m in get('CONFIG_FILE')['exposure_mutes'] if m.get('device_id') == 'acme1'])
res['exposure'] = cx

api.MAX_TICKETS = 3
put('TICKETS_FILE', {'tickets': [], 'ticket_seq': 0})
co = {}
for hid in ('acme1', 'acme2', 'acme4'):
    api._run_automation_action({'type': 'open_ticket'}, 'device_offline', {}, hid, {}, {'id': 'r_' + hid})
co['made'] = len(tickets())
co['stamps'] = sorted(str(t.get('tenant_gate')) for t in tickets())
co['detail0'] = [[t.get('device_id'), t.get('tenant_gate')] for t in tickets()]
co['delete_hosts'] = [call('DELETE', '/api/devices/acme2', SA)[0], call('DELETE', '/api/devices/acme4', SA)[0]]
co['owners_after'] = sorted(api._ticket_tenant(t) for t in tickets())
co['detail'] = [[t.get('device_id'), t.get('affected_devices'), t.get('tenant_gate'), t.get('created_by'), api._ticket_tenant(t)] for t in tickets()]
co['alice_sees'] = len((call('GET', '/api/tickets', SA)[1] or {}).get('tickets') or [])
co['operator_ticket'] = call('POST', '/api/tickets', A, {'subject': 'op1'})[0]
co['alice_over_her_limit'] = call('POST', '/api/tickets', SA, {'subject': 'alice over'})[0]
put('TICKETS_FILE', {'tickets': [], 'ticket_seq': 0})
co['lim_tickets'] = [call('POST', '/api/tickets', 'LIM', {'subject': 'lim%d' % i, 'device_id': 'acme1'})[0] for i in range(5)]
co['alice_after_lim'] = call('POST', '/api/tickets', SA, {'subject': 'alice after lim', 'device_id': 'acme1'})[0]
put('NETSCAN_SCHEDULES_FILE', {})
api.MAX_NETSCAN_SCHEDULES = 3
co['lim_netscan'] = [call('POST', '/api/netscan-schedules', 'LIM', {'device_id': 'acme1', 'subnet': '10.1.%d.0/24' % i, 'interval_minutes': 60})[0] for i in range(5)]
res['tickets'] = co
out['res'] = res
'''

_CACHE = []


def _results():
    """One run of the driver for the whole module."""
    if not _CACHE:
        _CACHE.append(real_stack.run(_DRIVER, timeout=900)['res'])
    return _CACHE[0]


class TestTheAddressThatWroteIsReadFromTheWholeLine(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.u = _results()['unit']

    def test_a_line_that_names_one_plain_address_gives_it(self):
        u = self.u
        for label in ('bare', 'angle', 'name', 'quoted_comma', 'encoded_word', 'quoted_name_with_a_space'):
            self.assertEqual(u[label], 'hans@acme.example', label)

    def test_a_line_that_names_none_or_two_gives_none(self):
        u = self.u
        for label in ('unquoted_comma', 'unquoted_name_holds_an_address', 'two_addresses', 'unclosed_angle', 'unclosed_quote', 'zero_width_in_the_domain',
                      'control_character', 'comment_form', 'empty', 'too_long'):
            self.assertEqual(u[label], '', label)

    def test_a_quoted_name_is_a_name_and_the_address_is_the_one_in_the_brackets(self):
        self.assertEqual(self.u['name_holds_an_address'], 'me@attacker.example', 'the old reading took the first address that it found in the line: the one in the name')

    def test_a_line_that_is_cut_for_the_page_is_not_cut_for_the_reading(self):
        self.assertEqual(self.u['cut_in_the_domain'], 'x@bank.com.attacker.example', 'the whole address of the sender, not the 200 characters of it that the page shows')

    def test_a_message_from_before_the_fix_counts_only_when_it_cannot_have_been_cut(self):
        u = self.u
        self.assertEqual(u['legacy_short_author'], 'hans@acme.example')
        self.assertEqual(u['legacy_cut_author'], '')
        self.assertEqual(u['recorded'], 'hans@acme.example')


class TestATenantMailsOnlyAnAddressThatWroteByMail(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = _results()['mail']

    def test_a_line_cut_in_the_domain_does_not_make_an_address_of_the_bank(self):
        m = self.m
        self.assertEqual(m['before'], 403)
        self.assertEqual(m['cut_joined'], 0, 'the message came from x@bank.com.attacker.example, which is not on the ticket')
        self.assertEqual(m['cut_new_tickets'], 1, 'a message from an address that is not on the ticket opens a ticket of its own, as it always did')
        self.assertEqual(m['cut_mail'], [403, []], 'the tenant mailed x@bank.com from the operator\'s server: the poller read the address in the first 200 characters of the line')
        self.assertEqual(m['cut_mail_the_real_domain'], 403, 'nobody wrote to this ticket')

    def test_a_name_that_holds_an_address_and_two_from_lines_do_not_join(self):
        m = self.m
        self.assertEqual(m['name_joined'], 0)
        self.assertEqual(m['name_mail'], 403)
        self.assertEqual(m['two_from_joined'], 0, 'two From lines are no sender')

    def test_a_long_name_does_not_stop_a_real_correspondent(self):
        m = self.m
        self.assertEqual(m['long_name_joined'], 1)
        self.assertEqual(m['long_name_recorded'], ['customer2@acme.example', 200], 'the address is whole, and the author the page shows is cut')
        self.assertEqual(m['long_name_mail'], [200, [['customer2@acme.example']]])

    def test_the_usual_ways_to_write_a_from_line_still_reach_the_ticket_and_get_the_reply(self):
        for label, (joined, mailed) in self.m['forms'].items():
            self.assertEqual(joined, 1, label)
            self.assertEqual(mailed[0], 200, label)

    def test_the_text_of_the_recipient_names_one_address_and_the_mail_goes_to_that_address_only(self):
        s = self.m['spellings']
        self.assertEqual(s['display'], [200, [['customer@acme.example']]])
        self.assertEqual(s['upper'], [200, [['customer@acme.example']]])
        for label in ('two', 'semicolon', 'name_holds_other'):
            self.assertEqual(s[label], [403, []], label)

    def test_the_operators_staff_are_not_customers(self):
        s = self.m['staff']
        self.assertEqual((s['admin_anyone'], s['olga_anyone'], s['olga_contact']), (200, 200, 200), 'a role of the operator\'s that may patch and command was refused as if it were a tenant')
        self.assertEqual(s['alice_the_operators'], 404, 'a tenant does not see the operator\'s ticket')
        self.assertEqual(s['alice_unheard'], 403)
        self.assertEqual((s['alicekey_unheard'], s['alicekey_heard']), (403, 200), 'a tenant\'s own API key is a tenant: it mails the people who wrote in and no one else')


class TestTheSurveyGoesToAPersonWhoWroteInForATenantsTicket(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.c = _results()['csat']

    def test_an_address_that_the_tenant_typed_gets_no_survey(self):
        c = self.c
        self.assertEqual(c['typed_resolve'], 200)
        self.assertEqual(c['typed_wire'], [], 'the operator\'s server mailed a survey to an address that the tenant typed')

    def test_the_person_who_wrote_in_gets_it_and_the_operators_own_ticket_is_unchanged(self):
        c = self.c
        self.assertEqual(c['heard_wire'], [['customer4@acme.example']])
        self.assertEqual(c['operator_wire'], [['cust@op-customer.example']])


class TestTheRulesOfADeletedHostGoWithItAndALimitIsTheOneThatCountsTheRow(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()

    def test_the_exposure_rules_of_a_deleted_host_are_gone_and_free_the_limit(self):
        x = self.r['exposure']
        self.assertEqual(x['alice_adds'], [200, 200, 200])
        self.assertEqual((x['alice_one_for_acme1'], x['alice_over_her_limit']), (400, 400), 'a tenant has its own limit of three')
        self.assertEqual(x['delete_host'], 200)
        self.assertEqual(x['store_after_delete'], ['-:op-fleet', 'web1:op-web1'], 'the rules of the host that was deleted outlived it, and were counted in the operator\'s limit')
        self.assertEqual(x['alice_adds_again'], 200)
        self.assertEqual(x['operator_adds'], [200, 400, 400], 'the operator holds two rules of its own already and the limit is three')

    def test_a_key_of_the_operator_that_reaches_a_tenants_host_is_stopped_by_the_tenants_limit(self):
        x = self.r['exposure']
        self.assertEqual(x['lim_adds'], [200, 200, 200, 400, 400])
        self.assertEqual(x['stored_for_acme1'], 3, 'the store held every rule that the key sent: it was never stopped')

    def test_a_ticket_that_a_rule_opened_stays_the_tenants_when_its_host_is_gone(self):
        t = self.r['tickets']
        self.assertEqual(t['made'], 3)
        self.assertEqual(t['stamps'], ['acme', 'acme', 'acme'], repr(t['detail0']))
        self.assertEqual(t['delete_hosts'], [200, 200])
        self.assertEqual(t['owners_after'], ['acme', 'acme', 'acme'], 'two of the three became the operator\'s the moment their hosts were deleted: %r' % (t['detail'],))
        self.assertEqual(t['alice_sees'], 3)
        self.assertEqual(t['operator_ticket'], 200, 'the tenant\'s tickets do not count against the operator')
        self.assertEqual(t['alice_over_her_limit'], 400)

    def test_a_key_of_the_operator_that_reaches_a_tenants_host_cannot_fill_more_than_the_tenants_limit(self):
        t = self.r['tickets']
        self.assertEqual(t['lim_tickets'], [200, 200, 200, 400, 400])
        self.assertEqual(t['lim_netscan'], [201, 201, 201, 400, 400])


if __name__ == '__main__':
    unittest.main()
