#!/usr/bin/env python3
"""8.0.2: the DMARC mailbox upgrades a plain IMAP connection with STARTTLS before it sends the password, and refuses a server that offers none.

With "Use SSL/TLS" unticked the DMARC mailbox connected with plain IMAP and sent `LOGIN` with the password as text, on every poll: the code never asked for STARTTLS, and the settings took the combination
without a word. The dialog also kept port 993 (the port that speaks TLS from the first byte) when the box was unticked, so the setting worked only after the administrator had changed the port by hand.

Now an unticked box means "plain connection, then STARTTLS": the connection is upgraded when the server offers it (with the certificate checks the other box asks for), a server that does not offer it is
refused before the password is sent (so nobody on the path can strip the offer and read it), unless "Verify TLS certificate" is unticked, which is how an internal server without a certificate worth
checking is declared. The save moves port 993 to 143 when SSL/TLS is off. The dialog says so, in six languages.

What this holds, on the real application with imaplib replaced by a recorder (so the test sees what was sent and in which order, not only what the endpoint answered):

* SSL/TLS off and STARTTLS offered: starttls() comes before login(), with a context that checks the certificate when "Verify" is ticked and does not when it is not;
* SSL/TLS off, no STARTTLS offered, "Verify" ticked: no login, and the mailbox status names STARTTLS;
* SSL/TLS off, no STARTTLS offered, "Verify" unticked: the login goes out as before;
* SSL/TLS on: IMAP4_SSL as before, no STARTTLS;
* the save: port 993 becomes 143 with SSL/TLS off and stays with it on; any other port stays; a missing port with SSL/TLS off is 143.
"""
import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402
from i18n_engine import LANGS, dict_rows, unchanged_by_engine  # noqa: E402

_ROOT = pathlib.Path(__file__).resolve().parent.parent
HINT = 'Without SSL/TLS the connection is upgraded with STARTTLS (port 143). A server that does not offer STARTTLS is refused, unless Verify TLS certificate is unticked.'

_DRIVER = r'''
import imaplib, ssl
LOG = []
OFFERS = {'starttls': True}


class FakeBase:
    kind = 'plain'

    def __init__(self, host, port, *a, **k):
        self.ctx = k.get('ssl_context')
        LOG.append(('connect', self.kind, host, port, 'ctx' if self.ctx is not None else 'noctx'))
        self.capabilities = ('IMAP4REV1', 'STARTTLS') if (OFFERS['starttls'] and self.kind == 'plain') else ('IMAP4REV1',)

    def starttls(self, ssl_context=None):
        LOG.append(('starttls', ssl_context.verify_mode == ssl.CERT_REQUIRED if ssl_context is not None else None,
                    ssl_context.check_hostname if ssl_context is not None else None))
        return ('OK', [b''])

    def login(self, user, password):
        LOG.append(('login', user))
        return ('OK', [b''])

    def select(self, *a, **k):
        return ('OK', [b'0'])

    def status(self, *a, **k):
        return ('OK', [b'"INBOX" (MESSAGES 0 UNSEEN 0)'])

    def uid(self, *a, **k):
        return ('OK', [b''])

    def logout(self):
        LOG.append(('logout',))
        return ('BYE', [b''])


class FakePlain(FakeBase):
    kind = 'plain'


class FakeSsl(FakeBase):
    kind = 'ssl'


imaplib.IMAP4 = FakePlain
imaplib.IMAP4_SSL = FakeSsl
A = SESS['admin']


def save(**kw):
    body = {'enabled': True, 'host': '127.0.0.1', 'username': 'rua@example.com', 'password': 'secret-marker', 'folder': 'INBOX'}
    body.update(kw)
    st, b = call('POST', '/api/dmarc/imap', A, body)
    return st, api._dmarc_imap_cfg()


def run(offers, **kw):
    OFFERS['starttls'] = offers
    st, cfg = save(**kw)
    del LOG[:]
    r = api._fetch_dmarc_reports()
    return {'save_status': st, 'port': cfg.get('port'), 'use_ssl': cfg.get('use_ssl'), 'log': [list(x) for x in LOG], 'ok': r.get('ok'), 'error': (r.get('mailbox') or {}).get('error', '')}


out['off_offered_verify_on'] = run(True, use_ssl=False, verify_tls=True, port=143)
out['off_offered_verify_off'] = run(True, use_ssl=False, verify_tls=False, port=143)
out['off_not_offered_verify_on'] = run(False, use_ssl=False, verify_tls=True, port=143)
out['off_not_offered_verify_off'] = run(False, use_ssl=False, verify_tls=False, port=143)
out['on'] = run(True, use_ssl=True, verify_tls=True, port=993)
ports = {}
for name, kw in (('off_993', dict(use_ssl=False, port=993)), ('on_993', dict(use_ssl=True, port=993)), ('off_1143', dict(use_ssl=False, port=1143)), ('on_1993', dict(use_ssl=True, port=1993)),
                 ('off_none', dict(use_ssl=False))):
    st, cfg = save(**kw)
    ports[name] = [st, cfg.get('port')]
out['ports'] = ports
'''


class TestThePlainConnectionIsUpgradedBeforeThePasswordIsSent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = real_stack.run(_DRIVER, timeout=300)

    @staticmethod
    def _names(r):
        return [x[0] for x in r['log']]

    def test_starttls_comes_before_the_login_when_the_server_offers_it(self):
        r = self.out['off_offered_verify_on']
        self.assertEqual(self._names(r)[:3], ['connect', 'starttls', 'login'], r['log'])
        self.assertEqual(r['log'][0][1], 'plain')
        self.assertEqual(r['error'], '')
        self.assertTrue(r['ok'])

    def test_the_upgrade_checks_the_certificate_when_verify_is_ticked_and_does_not_when_it_is_not(self):
        on = [x for x in self.out['off_offered_verify_on']['log'] if x[0] == 'starttls'][0]
        off = [x for x in self.out['off_offered_verify_off']['log'] if x[0] == 'starttls'][0]
        self.assertEqual(on[1:], [True, True], 'verified: the chain is required and the host name is checked')
        self.assertEqual(off[1:], [False, False], 'unticked: an internal server without a certificate worth checking')
        self.assertEqual(self._names(self.out['off_offered_verify_off'])[:3], ['connect', 'starttls', 'login'], 'and it is still upgraded')

    def test_a_server_that_offers_no_starttls_is_refused_before_the_password_is_sent(self):
        r = self.out['off_not_offered_verify_on']
        self.assertNotIn('login', self._names(r), 'the password went out on a connection that could not be upgraded: %r' % r['log'])
        self.assertNotIn('starttls', self._names(r))
        self.assertFalse(r['ok'])
        self.assertIn('STARTTLS', r['error'])
        self.assertIn('password was not sent', r['error'])

    def test_with_verify_unticked_an_internal_server_without_starttls_is_taken_as_before(self):
        r = self.out['off_not_offered_verify_off']
        self.assertEqual(self._names(r)[:2], ['connect', 'login'])
        self.assertEqual(r['error'], '')
        self.assertTrue(r['ok'])

    def test_with_ssl_on_nothing_changes(self):
        r = self.out['on']
        self.assertEqual(r['log'][0][:2], ['connect', 'ssl'])
        self.assertNotIn('starttls', self._names(r))
        self.assertIn('login', self._names(r))
        self.assertTrue(r['ok'])

    def test_the_save_moves_the_tls_port_to_143_only_when_ssl_is_off(self):
        p = self.out['ports']
        self.assertEqual(p['off_993'], [200, 143])
        self.assertEqual(p['on_993'], [200, 993])
        self.assertEqual(p['off_1143'], [200, 1143], 'another port is the operator\'s')
        self.assertEqual(p['on_1993'], [200, 1993])
        self.assertEqual(p['off_none'], [200, 143], 'a missing port with SSL/TLS off is the plain port')


class TestTheDialogSaysSo(unittest.TestCase):
    def test_the_hint_is_under_the_box_in_the_dialog(self):
        html = (_ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
        m = re.search(r'id="dmarc-imap-ssl">.*?</label>\s*<p class="hint">(.*?)</p>', html, re.S)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), HINT)

    def test_the_hint_is_in_the_dictionary_in_six_languages(self):
        self.assertEqual(dict_rows().get(HINT), set(LANGS))

    def test_the_real_engine_translates_it_in_every_language(self):
        unchanged = unchanged_by_engine([HINT])
        if unchanged is None:
            self.skipTest('node is not installed')
        self.assertEqual({lang: v for lang, v in unchanged.items() if v}, {}, 'a language in which the hint comes back in English')


if __name__ == '__main__':
    unittest.main()
