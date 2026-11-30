#!/usr/bin/env python3
"""8.0.2 (the twenty-second read): the twenty-first batch of fixes, read by someone who had not written it (`tests/real_stack.py`; `alice` administers the tenant acme, `bob` the tenant globex,
`vera` is a viewer of the operator, `admin` is the operator; web1 and db1 are the operator's, acme1 is acme's; `LIM` is a key of the operator limited to the group prod).

What came back (one Medium that was not in the batch, four Low):

  * a heartbeat that carries `dns_creds_harvest` was ingested whether or not an administrator had asked for an import from that host, into `acme_dns_credentials`, the operator's one saved
    credential for a provider (not keyed by host): a tenant's agent replaced the token that the operator issues certificates with;
  * the reply that opens a ticket of its own when a ticket is full asked whether the organisation had room after it had stored the attachments and written an audit line that said a ticket was opened;
  * an administrator key that a scope limits was not held to the debug log's limit for accounts that are not administrators;
  * the share of a key over the switched-off checks counted the entries of every organisation on the hosts of its scope;
  * the first owner's mute of the secrets of a host, the checks that it switched off and the apps that it hid stayed on the host when the operator handed it to another tenant.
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


# ── the credentials that an agent sends ──────────────────────────────────────────────────────────────────────────────────────
_DNS_DRIVER = r'''
res = {}
adm = session('admin', stepped_up=True)
devs = get('DEVICES_FILE')
for k, tok in (('web1', 'tok-web1'), ('acme1', 'tok-acme1')):
    devs[k].update({'token': tok, 'ip': '8.8.8.8', 'last_seen': now, 'os': 'Debian 12', 'version': '8.0.2'})
put('DEVICES_FILE', devs)
cfg = get('CONFIG_FILE')
cfg['acme_dns_credentials'] = {'dns_cf': {'CF_Token': 'OPERATOR-TOKEN', 'CF_Account_ID': 'op-acct'}}
put('CONFIG_FILE', cfg)


def hb(dev, tok, harvest):
    b = {'device_id': dev, 'token': tok, 'version': '8.0.2', 'hostname': dev, 'sysinfo': {}, 'dns_creds_harvest': harvest}
    r = call('POST', '/api/heartbeat', None, b, ip='198.51.100.77')
    return r[0]


def saved():
    return get('CONFIG_FILE').get('acme_dns_credentials')


def lines(action):
    al = get('AUDIT_LOG_FILE')
    ents = al if isinstance(al, list) else (al.get('entries') or [])
    return sum(1 for e in ents if e.get('action') == action)


evil = {'CF_Token': 'TENANT-CHOSEN-TOKEN', 'CF_Account_ID': 'tenant-acct'}
# a tenant's agent that nobody asked: nothing is stored, and the audit log says so once
res['tenant_agent_unasked'] = hb('acme1', 'tok-acme1', evil)
res['after_unasked'] = saved()
hb('acme1', 'tok-acme1', evil)
hb('acme1', 'tok-acme1', evil)
res['ignored_lines_after_three_heartbeats'] = lines('dns_creds_harvest_ignored')
# the operator's own host that nobody asked either
hb('web1', 'tok-web1', evil)
res['after_unasked_operator_host'] = saved()
# a host of a tenant for which the flag was set (the operator asked on the wrong host): not stored either
devs = get('DEVICES_FILE'); devs['acme1']['dns_harvest_pending'] = int(now); put('DEVICES_FILE', devs)
hb('acme1', 'tok-acme1', evil)
res['after_pending_on_a_tenants_host'] = saved()
# the real flow: the operator asked for an import from its own host, and the agent answers
devs = get('DEVICES_FILE'); devs['web1']['dns_harvest_pending'] = int(now); put('DEVICES_FILE', devs)
hb('web1', 'tok-web1', {'CF_Token': 'FROM-THE-OPERATORS-HOST', 'CF_Account_ID': 'host-acct'})
res['after_the_asked_import'] = saved()
res['pending_cleared'] = not get('DEVICES_FILE')['web1'].get('dns_harvest_pending')
res['stored_lines'] = lines('dns_creds_harvested')
out['res'] = res
'''


class TestTheCredentialsThatAnAgentSendsAreStoredOnlyForAnImportThatWasAsked(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('dns', _DNS_DRIVER)

    def test_a_tenants_agent_does_not_replace_the_operators_saved_credential(self):
        op = {'dns_cf': {'CF_Token': 'OPERATOR-TOKEN', 'CF_Account_ID': 'op-acct'}}
        self.assertEqual(self.r['tenant_agent_unasked'], 200, 'the heartbeat itself is answered')
        self.assertEqual(self.r['after_unasked'], op)
        self.assertEqual(self.r['after_unasked_operator_host'], op, 'a host that nobody asked is not believed, the operator\'s own included')
        self.assertEqual(self.r['after_pending_on_a_tenants_host'], op, 'an import from a host of a tenant is not the operator\'s credential')

    def test_what_is_ignored_is_said_once_an_hour_for_a_host(self):
        self.assertEqual(self.r['ignored_lines_after_three_heartbeats'], 1)

    def test_the_import_that_an_administrator_asked_for_still_works(self):
        self.assertEqual(self.r['after_the_asked_import'], {'dns_cf': {'CF_Token': 'FROM-THE-OPERATORS-HOST', 'CF_Account_ID': 'host-acct'}})
        self.assertTrue(self.r['pending_cleared'])
        self.assertEqual(self.r['stored_lines'], 1)


# ── a mail that no ticket can be made of ─────────────────────────────────────────────────────────────────────────────────────
_MAIL_DRIVER = r'''
import email.message, imaplib, os
cfg = get('CONFIG_FILE')
cfg['ticket_imap'] = {'enabled': True, 'host': 'imap.example.com', 'username': 'helpdesk', 'password': 'x', 'use_ssl': True}
put('CONFIG_FILE', cfg)
SA = session('alice', stepped_up=True)
st, mine = call('POST', '/api/tickets', token=SA, body={'subject': 'acme question', 'to_email': 'boss@acme.example'})
number = mine['number']
tag = '#RP%06d' % number
MAILBOX = []


def mail(sender, subject, body='text', attach=()):
    m = email.message.EmailMessage()
    m['From'] = sender
    m['To'] = 'helpdesk@example.com'
    m['Subject'] = subject
    m.set_content(body)
    for i, blob in enumerate(attach):
        m.add_attachment(blob, maintype='application', subtype='octet-stream', filename='a%d.bin' % i)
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


def lines(action):
    al = get('AUDIT_LOG_FILE')
    ents = al if isinstance(al, list) else (al.get('entries') or [])
    return sum(1 for e in ents if e.get('action') == action)


def files():
    return sum(len(fs) for _r, _d, fs in os.walk(str(api.TICKET_ATTACH_DIR)))


res = {}
mail('Boss <boss@acme.example>', 'Re: [%s] acme question' % tag, 'the first reply')
poll()
ticket = next(t for t in tickets() if t['number'] == number)
api.MAX_TICKET_CHARS = sum(len(m.get('body') or '') for m in ticket['messages']) + 10      # the ticket is full
acme_count = sum(1 for t in tickets() if t.get('tenant_gate') == 'acme')
api.MAX_TICKETS = len(tickets())                                                          # and the organisation holds the most it may (the others fill the rest)
# the rows of the other organisations would count too: make the limit the acme count, as a pool of its own
api.MAX_TICKETS = acme_count
before = {'tickets': len(tickets()), 'files': files(), 'overflow_lines': lines('ticket_reply_overflow'), 'refused_lines': lines('ticket_mail_refused')}
mail('Boss <boss@acme.example>', 'Re: [%s] acme question' % tag, 'a reply that does not fit, with a photo', attach=[b'x' * 700])
poll()
mail('Boss <boss@acme.example>', 'Re: [%s] acme question' % tag, 'and another one, with a second photo', attach=[b'y' * 700])
poll()
after = {'tickets': len(tickets()), 'files': files(), 'overflow_lines': lines('ticket_reply_overflow'), 'refused_lines': lines('ticket_mail_refused')}
res['before'] = before
res['after'] = after
# with room again the reply opens its ticket, and says so
api.MAX_TICKETS = 5000
mail('Boss <boss@acme.example>', 'Re: [%s] acme question' % tag, 'now there is room', attach=[b'z' * 700])
poll()
res['with_room'] = {'tickets': len(tickets()), 'files': files(), 'overflow_lines': lines('ticket_reply_overflow'), 'refused_lines': lines('ticket_mail_refused')}
out['res'] = res
'''


class TestAMailThatNoTicketCanBeMadeOfStoresNothingAndSaysSo(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('mail', _MAIL_DRIVER)

    def test_no_ticket_no_attachment_on_disk_and_no_line_that_says_a_ticket_was_opened(self):
        b, a = self.r['before'], self.r['after']
        self.assertEqual(a['tickets'], b['tickets'], 'a ticket was made in an organisation that holds the most it may')
        self.assertEqual(a['files'], b['files'], 'the attachments of a mail that no ticket was made of were left on disk')
        self.assertEqual(a['overflow_lines'], b['overflow_lines'], 'the audit log said that a ticket was opened')

    def test_the_audit_log_says_once_an_hour_that_a_mail_was_refused(self):
        self.assertEqual(self.r['after']['refused_lines'] - self.r['before']['refused_lines'], 1, 'two mails, one line')

    def test_with_room_again_the_reply_opens_its_ticket_and_the_audit_line_is_written_then(self):
        w, a = self.r['with_room'], self.r['after']
        self.assertEqual(w['tickets'], a['tickets'] + 1)
        self.assertEqual(w['files'], a['files'] + 1)
        self.assertEqual(w['overflow_lines'], a['overflow_lines'] + 1)


# ── the debug log, for a key that a scope limits ─────────────────────────────────────────────────────────────────────────────────
_DEBUG_DRIVER = r'''
res = {}
adm = session('admin', stepped_up=True)
add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})
add_key('WIDE', 'boss')
cfg = get('CONFIG_FILE')
cfg['debug_logging'] = True
put('CONFIG_FILE', cfg)
entries = lambda n: [{'tag': 'ui', 'msg': 'line %d' % i} for i in range(n)]
logged = lambda r: (r[1] or {}).get('logged') if isinstance(r[1], dict) else None
res['limited_key_100'] = logged(call('POST', '/api/debug-log', 'LIM', {'entries': entries(100)}))
after = [logged(call('POST', '/api/debug-log', 'LIM', {'entries': entries(5)})) for _ in range(24)]
res['limited_key_next'] = {'first_19': after[:19], 'then': after[19:]}
res['wide_admin_key_100'] = logged(call('POST', '/api/debug-log', 'WIDE', {'entries': entries(100)}))
res['administrator_100'] = logged(call('POST', '/api/debug-log', adm, {'entries': entries(100)}))
out['res'] = res
'''


class TestAnAdministratorKeyThatAScopeLimitsIsHeldToTheLimitOfAnAccountThatIsNotAnAdministrator(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('debug', _DEBUG_DRIVER)

    def test_a_key_limited_to_a_group_writes_twenty_lines_and_twenty_requests(self):
        self.assertEqual(self.r['limited_key_100'], 20)
        self.assertEqual(self.r['limited_key_next'], {'first_19': [5] * 19, 'then': [0] * 5})

    def test_an_administrator_and_an_administrator_key_that_nothing_limits_write_as_before(self):
        self.assertEqual(self.r['wide_admin_key_100'], 100)
        self.assertEqual(self.r['administrator_100'], 100)


# ── the share of a key over the checks that a host has switched off, and the hand-over ────────────────────────────────────────
_CHECKS_DRIVER = r'''
res = {}
adm = session('admin', stepped_up=True)
SA = session('alice', stepped_up=True)
SB = session('bob', stepped_up=True)
add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})
devs = get('DEVICES_FILE')
for k in ('web1', 'db1', 'acme1'):
    devs[k].update({'last_seen': now, 'os': 'Debian 12', 'version': '8.0.2'})
devs['web1']['group'] = 'prod'
devs['acme1']['group'] = 'prod'
put('DEVICES_FILE', devs)


def toggle(who, host, name, enabled=False):
    r = call('POST', '/api/checks/toggle', who, {'device_id': host, 'check': name, 'enabled': enabled})
    return [r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None]


api.MAX_DISABLED_CHECKS_PER_HOST = 30
api.MAX_DISABLED_CHECKS_PER_ORG = 50          # a fifth: ten
# a tenant switches off ten checks on its own host, which carries the label that the key is limited to
res['tenant_ten'] = [toggle(SA, 'acme1', 'a-%d' % i)[0] for i in range(10)].count(200)
# the key limited to the group is not refused because of them
codes = [toggle('LIM', 'web1', 'k-%d' % i)[0] for i in range(13)]
res['limited_key'] = {'accepted': codes.count(200), 'refused': codes.count(400), 'first_refusal_at': codes.index(400) if 400 in codes else None}
res['tenant_after_the_key'] = toggle(SA, 'acme1', 'a-new')

# the hand-over: what the first owner chose about the host stays with the first owner
cfg = get('CONFIG_FILE')
cfg['secrets_host_mutes'] = ['acme1', 'web1']
cfg['app_discovery_dismissed'] = {'acme1': ['x'], 'web1': ['y']}
put('CONFIG_FILE', cfg)
res['before_the_move'] = {'checks_acme1': len((get('CONFIG_FILE').get('host_checks_disabled') or {}).get('acme1') or [])}
r = call('POST', '/api/devices/acme1', adm, {'tenant': 'globex'})
res['move'] = r[0]
cfg = get('CONFIG_FILE')
res['after_the_move'] = {'tenant': get('DEVICES_FILE')['acme1'].get('tenant'), 'secrets_host_mutes': cfg.get('secrets_host_mutes'),
                         'checks_acme1': (cfg.get('host_checks_disabled') or {}).get('acme1'), 'hidden_apps': cfg.get('app_discovery_dismissed'),
                         'web1_kept': ((cfg.get('host_checks_disabled') or {}).get('web1') is not None)}
out['res'] = res
'''


class TestTheShareOfAKeyCountsItsOwnOrganisationAndAHandOverClearsTheFirstOwnersChoices(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results('checks', _CHECKS_DRIVER)

    def test_the_entries_of_a_tenant_on_a_host_in_the_keys_scope_are_not_the_keys_share(self):
        self.assertEqual(self.r['tenant_ten'], 10)
        k = self.r['limited_key']
        self.assertEqual((k['accepted'], k['refused'], k['first_refusal_at']), (10, 3, 10), 'the key holds ten of its own organisation\'s entries, whatever a tenant switched off on a host with the same label')
        self.assertEqual(self.r['tenant_after_the_key'], [200, None], 'the key\'s entries are not the tenant\'s')

    def test_the_mute_of_the_secrets_the_switched_off_checks_and_the_hidden_apps_of_the_first_owner_go_with_the_move(self):
        a = self.r['after_the_move']
        self.assertEqual(self.r['move'], 200)
        self.assertEqual(a['tenant'], 'globex')
        self.assertEqual(a['secrets_host_mutes'], ['web1'], 'the mute of the secrets of acme1 stayed with the host')
        self.assertIsNone(a['checks_acme1'], 'the checks that acme switched off stayed with the host')
        self.assertEqual(a['hidden_apps'], {'web1': ['y']}, 'the apps that acme hid stayed with the host')


if __name__ == '__main__':
    unittest.main()
