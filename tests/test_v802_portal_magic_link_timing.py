#!/usr/bin/env python3
"""8.0.2: the portal's sign-in mail is sent after the response, so the time of the answer does not tell a portal contact from any other address.

`POST /api/portal/magic-link` answers every address with the same sentence. For an address that is a portal contact the handler used to wait for the SMTP round trip before it answered, and for
any other it answered at once, so the response time said which addresses are portal contacts (the rate limits make it slow to read, not impossible). It could not be sent from a forked
child (a C-level lock held by another thread at the fork instant deadlocks the child, and the mail is never sent), so it is sent after the body has been written: the handler calls
`api._after_response(fn)`, the WSGI shell hands what was queued to the response's `call_on_close`, and the server runs it when it closes the response, in the same worker thread.

What this holds, through the real route table with the real shell: the answer is the same for a contact and for another address; for a contact the mail is NOT sent when the response is
ready and IS sent when the server closes it; a send that takes 0.4 s does not delay the answer; a send that fails changes nothing the client sees; and a caller that has no shell (a test that calls
the handler, a script) sends at once, as before.
"""
import ast
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_CGI = real_stack.CGI

_DRIVER = r'''
import json as _j, time as _t
cfg = get('CONFIG_FILE'); cfg.update({'portal_enabled': True, 'portal_base_url': 'https://portal.example.com'}); put('CONFIG_FILE', cfg)
put('CONTACTS_FILE', {'contacts': [{'id': 'ct1', 'name': 'ct1', 'email': 'known@example.com', 'site': 's1', 'portal_enabled': True}]})
sent, DELAY = [], [0.0]
def _send(cfg_, to, subj, body, **k):
    _t.sleep(DELAY[0])
    sent.append([list(to), subj])
api.smtp_notifier = type('X', (), {'send_email': staticmethod(_send)})
n = [10]
def post(email):
    n[0] += 1
    api._LOAD_CACHE.clear()
    t0 = _t.time()
    r = client.open('/api/portal/magic-link', method='POST', data=_j.dumps({'email': email}), headers={'Content-Type': 'application/json'},
                    environ_overrides={'REMOTE_ADDR': '203.0.113.%d' % n[0]})
    body = r.get_data(as_text=True)
    return r, body, _t.time() - t0

r, body_known, _ = post('known@example.com')
out['status_known'] = r.status_code
out['sent_when_the_answer_is_ready'] = list(sent)
r.close()
out['sent_when_the_server_closes_it'] = list(sent)
r, body_unknown, _ = post('nobody@example.com')
r.close()
out['same_answer'] = body_known == body_unknown
out['sent_for_the_other_address'] = len(sent)

DELAY[0] = 0.4
r, _b, answered_in = post('known@example.com')
t0 = _t.time(); r.close(); closing = _t.time() - t0
out['slow_send'] = {'answered_in_under_a_fifth_of_a_second': answered_in < 0.2, 'the_close_paid_for_the_send': closing >= 0.35, 'sent': len(sent)}

api.smtp_notifier = type('X', (), {'send_email': staticmethod(lambda *a, **k: (_ for _ in ()).throw(RuntimeError('smtp down')))})
r, body_failing, _ = post('known@example.com')
try:
    r.close()
    out['failing_send'] = [r.status_code, body_failing == body_known]
except Exception as exc:
    out['failing_send'] = ['raised', type(exc).__name__]

# a caller with no shell: the work runs at once
ran = []
if hasattr(api, '_AFTER_RESPONSE'):
    api._AFTER_RESPONSE.pending = None
    api._after_response(lambda: ran.append('now'))
out['no_shell'] = list(ran)
'''


class TestTheMailIsSentAfterTheAnswer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = real_stack.run(_DRIVER)

    def test_the_answer_is_the_same_for_a_contact_and_for_another_address(self):
        self.assertEqual(self.out['status_known'], 200)
        self.assertTrue(self.out['same_answer'])
        self.assertEqual(self.out['sent_for_the_other_address'], 1, 'the control: a mail went for the contact and for nobody else')

    def test_the_mail_waits_for_the_response_to_be_written(self):
        self.assertEqual(self.out['sent_when_the_answer_is_ready'], [], 'the mail was sent before the answer was ready')
        self.assertEqual(self.out['sent_when_the_server_closes_it'], [[['known@example.com'], 'Your RemotePower portal sign-in link']])

    def test_a_slow_send_does_not_delay_the_answer(self):
        s = self.out['slow_send']
        self.assertTrue(s['answered_in_under_a_fifth_of_a_second'], 'a 0.4 s send delayed the answer: its time tells a contact from another address')
        self.assertTrue(s['the_close_paid_for_the_send'], 'the control: the send ran when the response was closed')
        self.assertEqual(s['sent'], 2)

    def test_a_send_that_fails_changes_nothing_the_client_sees(self):
        self.assertEqual(self.out['failing_send'], [200, True])

    def test_a_caller_with_no_shell_runs_the_work_at_once(self):
        self.assertEqual(self.out['no_shell'], ['now'])


class TestTheHandlerUsesIt(unittest.TestCase):
    def test_the_send_is_queued_and_not_made_inline(self):
        tree = ast.parse((_CGI / 'api.py').read_text(encoding='utf-8'))
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'handle_portal_magic_link')
        src = ast.get_source_segment((_CGI / 'api.py').read_text(encoding='utf-8'), fn)
        self.assertIn('_after_response(_send_link)', src)
        inner = [n for n in ast.walk(fn) if isinstance(n, ast.FunctionDef) and n.name == '_send_link']
        self.assertEqual(len(inner), 1)
        # the only call of send_email is inside the queued function
        calls = [n for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == 'send_email']
        in_inner = [n for n in ast.walk(inner[0]) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == 'send_email']
        self.assertEqual(len(calls), len(in_inner), 'send_email is called outside the queued function')


if __name__ == '__main__':
    unittest.main()
