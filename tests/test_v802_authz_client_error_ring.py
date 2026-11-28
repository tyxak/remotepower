#!/usr/bin/env python3
"""8.0.2: a report of a browser error that comes with no sign-in cannot push the errors of real sessions out of the ring that administrators read.

`POST /api/client-error` is the beacon of `window.onerror` and takes a report with no sign-in on purpose (the login page has errors too), limited to 30 a minute for each address. The ring that
Server Status shows holds 200 entries, so any address could fill it in seven minutes, and a few addresses in one, with text of its choosing, and the errors of the sessions that mattered were gone.

A report with no valid session is marked `anon` now. The ring keeps at most 40 of those, and when it is over its size the anonymous ones go first, so a flood fills slots of its own and evicts no
report of a session. The page and the beacon do not change.

What this holds, through the real route table with real sessions (`tests/real_stack.py`): 170 reports from sessions of the operator organisation, then 120 anonymous ones from six addresses (each address
within its limit, so the test sees the ring and not the rate limiter);

* every report of a session is still in the ring, and none of them is marked `anon`;
* the anonymous ones are marked, they are recorded (control: the first of them is there), and there are 40 at most, the newest;
* the ring is never over its size, and when it is full of reports of sessions an anonymous report is not kept at all;
* when sessions fill the ring the oldest of THEM go, as before (the ring is still a ring);
* the rate limit and the shape of the answer are as they were.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_DRIVER = r'''
def post(msg, tok=None, ip='203.0.113.5'):
    return call('POST', '/api/client-error', tok, {'message': msg, 'source': 'app.js', 'line': 1, 'col': 1, 'stack': 'at x', 'url': 'https://example.com/'}, ip=ip)

ring = lambda: [e for e in (get('CLIENT_ERRORS_FILE').get('errors') or []) if isinstance(e, dict)]
statuses = []
for n in range(170):
    st, _b = post('real-%03d' % n, SESS['vera'] if n % 2 else SESS['admin'], ip='198.51.100.%d' % (n // 25 + 1))
    statuses.append(st)
out['signed_statuses'] = sorted(set(statuses))
out['after_real'] = {'total': len(ring()), 'anon': sum(1 for e in ring() if e.get('anon'))}
first = post('anon-first', None, ip='192.0.2.1')
out['first_anon'] = {'status': first[0], 'recorded': any(e['message'] == 'anon-first' and e.get('anon') for e in ring())}
statuses = []
for n in range(120):
    st, _b = post('anon-%03d' % n, None, ip='192.0.2.%d' % (n // 25 + 2))
    statuses.append(st)
out['anon_statuses'] = sorted(set(statuses))
msgs = [e['message'] for e in ring()]
out['after_flood'] = {'total': len(msgs), 'real': sum(1 for m in msgs if m.startswith('real-')), 'anon': sum(1 for e in ring() if e.get('anon')),
                      'anon_marked_only_on_anon': all(bool(e.get('anon')) == e['message'].startswith('anon-') for e in ring()),
                      'newest_anon': sorted(m for m in msgs if m.startswith('anon-'))[-3:], 'oldest_real_present': 'real-000' in msgs, 'newest_real_present': 'real-169' in msgs}
# the ring still rolls for sessions: 60 more reports of sessions push the oldest of the 170 out, and the anonymous ones leave first when the ring is over its size
for n in range(60):
    post('later-%03d' % n, SESS['admin'], ip='198.51.100.%d' % (n // 25 + 9))
msgs = [e['message'] for e in ring()]
out['after_more_real'] = {'total': len(msgs), 'anon': sum(1 for e in ring() if e.get('anon')), 'later': sum(1 for m in msgs if m.startswith('later-')),
                          'oldest_real_present': 'real-000' in msgs, 'real': sum(1 for m in msgs if m.startswith('real-'))}
# the 31st report from one address in a minute is refused, as before
codes = [post('burst-%d' % n, None, ip='203.0.113.77')[0] for n in range(32)]
out['burst'] = {'ok': codes.count(200), 'limited': codes.count(429)}
st, lst = call('GET', '/api/client-error', SESS['admin'])
out['list'] = {'status': st, 'shape_ok': bool(lst and lst.get('ok') and isinstance(lst.get('errors'), list))}
st, b = call('POST', '/api/client-error', None, {'message': ''})
out['empty_message'] = [st, b]
'''


_DRIVER_ROOM = r'''
def post(msg, tok=None, ip='203.0.113.5'):
    return call('POST', '/api/client-error', tok, {'message': msg, 'source': 'app.js', 'line': 1, 'col': 1, 'stack': 'at x', 'url': 'https://example.com/'}, ip=ip)

ring = lambda: [e for e in (get('CLIENT_ERRORS_FILE').get('errors') or []) if isinstance(e, dict)]
for n in range(20):
    post('real-%03d' % n, SESS['admin'], ip='198.51.100.1')
for n in range(120):
    post('anon-%03d' % n, None, ip='192.0.2.%d' % (n // 25 + 1))
msgs = [e['message'] for e in ring()]
out['room'] = {'total': len(msgs), 'real': sum(1 for m in msgs if m.startswith('real-')), 'anon': sum(1 for e in ring() if e.get('anon')),
               'newest_anon': sorted(m for m in msgs if m.startswith('anon-'))[-1], 'oldest_anon': sorted(m for m in msgs if m.startswith('anon-'))[0]}
'''


class TestTheRingKeepsTheReportsOfSessions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            import flask  # noqa: F401
        except ImportError:
            raise unittest.SkipTest('flask is not installed')
        cls.out = real_stack.run(_DRIVER, timeout=600)
        cls.room = real_stack.run(_DRIVER_ROOM, timeout=600)['room']

    def test_when_the_ring_has_room_the_anonymous_reports_are_capped_at_forty_and_the_newest_stay(self):
        r = self.room
        self.assertEqual((r['real'], r['anon'], r['total']), (20, 40, 60))
        self.assertEqual((r['oldest_anon'], r['newest_anon']), ('anon-080', 'anon-119'))

    def test_control_the_reports_of_sessions_are_recorded_and_unmarked(self):
        self.assertEqual(self.out['signed_statuses'], [200])
        self.assertEqual(self.out['after_real'], {'total': 170, 'anon': 0})

    def test_an_anonymous_report_is_recorded_and_marked(self):
        self.assertEqual(self.out['first_anon'], {'status': 200, 'recorded': True})

    def test_a_flood_of_anonymous_reports_evicts_no_report_of_a_session(self):
        a = self.out['after_flood']
        self.assertEqual(self.out['anon_statuses'], [200], 'each address stayed inside its limit, so what limits the ring is the ring')
        self.assertEqual(a['real'], 170, 'every report of a session is still there')
        self.assertTrue(a['oldest_real_present'] and a['newest_real_present'])
        self.assertEqual(a['anon'], 30, 'the ring is full of sessions at 170 + 30; the anonymous ones took the slots that sessions left')
        self.assertEqual(a['total'], 200)

    def test_only_anonymous_reports_carry_the_mark_and_the_newest_are_kept(self):
        a = self.out['after_flood']
        self.assertTrue(a['anon_marked_only_on_anon'])
        self.assertEqual(a['newest_anon'], ['anon-117', 'anon-118', 'anon-119'])

    def test_sessions_still_roll_the_ring_and_the_anonymous_ones_leave_first(self):
        m = self.out['after_more_real']
        self.assertEqual(m['total'], 200)
        self.assertEqual(m['later'], 60)
        self.assertEqual(m['anon'], 0, 'the anonymous reports made room for the sessions that came later')
        self.assertEqual(m['real'], 140, 'and then the oldest of the 170 went, as a ring does')
        self.assertFalse(m['oldest_real_present'])

    def test_the_limit_per_address_and_the_shapes_are_as_they_were(self):
        self.assertEqual(self.out['burst'], {'ok': 30, 'limited': 2})
        self.assertEqual(self.out['list'], {'status': 200, 'shape_ok': True})
        self.assertEqual(self.out['empty_message'][0], 200)


if __name__ == '__main__':
    unittest.main()
