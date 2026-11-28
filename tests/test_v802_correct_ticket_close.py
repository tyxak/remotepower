#!/usr/bin/env python3
"""8.0.2: resolving an alert closes the external ticket it opened, whichever way it is resolved.

An alert that opens a Jira, ServiceNow or Zendesk ticket (on acknowledge) keeps `ticket_ref`; resolving the alert has to close the ticket or it stays open in the help desk for ever. Of the
seventeen places that resolve an alert, two did it (the Resolve button and the recovery event). Resolve selected, the e-mail link, a mute, an inbound resolve, a deleted script or check,
an unmonitored or purged host, an exposure mute, a deleted business service, an acknowledged log line and a resolved internal ticket left the ticket open. They all take their
lock through `_LockedAlerts` now, which closes what the block resolved once the lock is released, and the census below holds the population.

  * the census (by syntax tree): every function of server/cgi-bin that sets `resolved_at` on a row of the alert store takes the store through `_LockedAlerts`, or is listed with its reason;
  * `_LockedAlerts` itself: only an alert that had a ticket and was open and is resolved by the block is closed, once, after the lock; an error closes nothing;
  * the routes named by the finding (Resolve selected, the e-mail link, a mute), the Resolve button as the control, and the e-mail link's acknowledge, which fires the destinations that
    act on one.
"""
import ast
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-tclose-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CGI = ROOT / 'server' / 'cgi-bin'


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


# Functions that set `resolved_at` on an alert and do not close its external ticket, with the reason.
EXEMPT = {
    'handle_itsm_callback': 'the ITSM tool calls it because the ticket is already closed there; closing it again would be a second call for nothing',
}

_CENSUS = {}


def resolvers():
    """name -> source of every function of server/cgi-bin that sets a non-None `resolved_at` on a row and works on the alert store: it names ALERTS_FILE or takes the wrapper.

    The wrapper is part of the population test: a function that already uses it no longer names ALERTS_FILE, and a population that looked for that name alone would lose each
    resolver the moment it was fixed."""
    if _CENSUS:
        return _CENSUS
    for path in sorted(CGI.glob('*.py')):
        src = path.read_text(encoding='utf-8')
        if 'resolved_at' not in src or ('ALERTS_FILE' not in src and '_LockedAlerts' not in src):
            continue
        lines = src.splitlines()
        for node in ast.walk(ast.parse(src)):
            if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            sets = False
            for sub in ast.walk(node):
                if isinstance(sub, ast.Assign) and not (isinstance(sub.value, ast.Constant) and sub.value.value is None):
                    for t in sub.targets:
                        if isinstance(t, ast.Subscript) and isinstance(t.ctx, ast.Store) and isinstance(t.slice, ast.Constant) and t.slice.value == 'resolved_at':
                            sets = True
            text = '\n'.join(lines[node.lineno - 1:node.end_lineno])
            if sets and ('ALERTS_FILE' in text or '_LockedAlerts' in text):
                _CENSUS[node.name] = text
    return _CENSUS


class TestEveryFunctionThatResolvesAnAlertClosesItsTicket(unittest.TestCase):

    def test_the_census_finds_the_resolvers_it_is_meant_to_find(self):
        names = set(resolvers())
        for expected in ('handle_alert_resolve', '_auto_resolve_alerts', 'handle_alerts_bulk_resolve', 'handle_alert_act', 'handle_alert_mutes', '_inbound_resolve',
                         '_resolve_open_alerts_for_device', '_resolve_alerts_for_events', 'handle_custom_script_delete', 'handle_custom_checks_delete', '_purge_device',
                         'handle_secrets_host_mute', '_close_alerts', '_resolve_log_alerts_for_signature', 'handle_ticket_update', 'handle_itsm_callback', '_autoheal_recheck'):
            self.assertIn(expected, names)
        self.assertGreaterEqual(len(names), 17)

    def test_each_takes_the_store_through_the_wrapper_or_is_listed_with_its_reason(self):
        found = resolvers()
        plain = sorted(n for n, text in found.items() if '_LockedAlerts' not in text and n not in EXEMPT)
        self.assertEqual(plain, [], 'these functions resolve an alert under _LockedUpdate(ALERTS_FILE) and never tell the external ticket: use _LockedAlerts(), or list the function in EXEMPT with the reason')
        for name in EXEMPT:
            self.assertIn(name, found, 'an EXEMPT entry that no longer names a resolver: remove it')
            self.assertNotIn('_LockedAlerts', found[name], 'it closes the ticket now: take it out of EXEMPT')

    def test_the_census_sees_a_resolver_that_forgot(self):
        src = "def resolve_it(a):\n    with _LockedUpdate(ALERTS_FILE) as store:\n        for a in store['alerts']:\n            a['resolved_at'] = 1\n"
        fn = ast.parse(src).body[0]
        sets = any(isinstance(s, ast.Assign) and any(isinstance(t, ast.Subscript) and t.slice.value == 'resolved_at' for t in s.targets) for s in ast.walk(fn))
        self.assertTrue(sets and '_LockedAlerts' not in src)


class TestTheWrapper(RequestCase):

    def setUp(self):
        super().setUp()
        self.closed = []
        self.real_close = self.api._close_external_tickets
        self.api._close_external_tickets = lambda alerts: self.closed.append([a['id'] for a in alerts])

    def seed(self, *rows):
        self.api.save(self.api.ALERTS_FILE, {'alerts': [dict({'ts': int(time.time()), 'event': 'device_offline', 'severity': 'high'}, **r) for r in rows]})
        self.api._LOAD_CACHE.clear()

    def resolve(self, ids, error=None):
        try:
            with self.api._LockedAlerts() as store:
                for a in store['alerts']:
                    if a['id'] in ids and not a.get('resolved_at'):
                        a['resolved_at'] = int(time.time())
                if error:
                    raise error
        except RuntimeError:
            pass

    def test_only_an_open_alert_with_a_ticket_that_the_block_resolves_is_closed(self):
        self.seed({'id': 'a1', 'ticket_ref': 'OPS-1', 'ticket_dest': 'wh_j'}, {'id': 'a2'}, {'id': 'a3', 'ticket_ref': 'OPS-3', 'ticket_dest': 'wh_j', 'resolved_at': 5},
                  {'id': 'a4', 'ticket_ref': 'OPS-4', 'ticket_dest': 'wh_j'})
        self.resolve({'a1', 'a2', 'a3'})
        self.assertEqual(self.closed, [['a1']], 'a2 has no ticket, a3 was resolved before the block, a4 was left open')

    def test_a_block_that_fails_closes_nothing(self):
        self.seed({'id': 'a1', 'ticket_ref': 'OPS-1', 'ticket_dest': 'wh_j'})
        self.resolve({'a1'}, error=RuntimeError('boom'))
        self.assertEqual(self.closed, [])
        self.api._LOAD_CACHE.clear()
        self.assertFalse(self.api.load(self.api.ALERTS_FILE)['alerts'][0].get('resolved_at'), 'the save was skipped, so the alert is still open')

    def test_the_close_runs_after_the_lock_is_released(self):
        self.seed({'id': 'a1', 'ticket_ref': 'OPS-1', 'ticket_dest': 'wh_j'})
        seen = []
        self.api._close_external_tickets = lambda alerts: seen.append(self.api._locks_held())
        self.resolve({'a1'})
        self.assertEqual(seen, [False])

    def test_the_close_waits_for_an_outer_lock_and_runs_when_none_is_held(self):
        """`_close_external_tickets` makes outbound requests, so it must not run inside a lock scope (a resolver inside the purge of a host is one): it defers itself, as the three
        recorders do, and runs at once when nothing is held."""
        self.api._close_external_tickets = self.real_close
        calls, deferred = [], []
        self.api._itsm_close_ticket = lambda a: calls.append(a['id'])
        self.api._defer_after_locks = lambda fn, *args: deferred.append((fn, args))
        self.api._locks_held = lambda: True
        snap = [{'id': 'a1', 'ticket_ref': 'OPS-1', 'ticket_dest': 'wh_j'}]
        self.api._close_external_tickets(snap)
        self.assertEqual(calls, [], 'a lock is held: nothing is sent yet')
        self.assertEqual(len(deferred), 1)
        self.assertIs(deferred[0][0], self.api._close_external_tickets)
        self.assertEqual(deferred[0][1][0], snap)
        self.api._locks_held = lambda: False
        self.api._close_external_tickets(snap)
        self.assertEqual(calls, ['a1'])
        self.api._close_external_tickets([])
        self.assertEqual(calls, ['a1'], 'nothing to close, nothing done')


class TestTheRoutesTheFindingNamed(RequestCase):
    FAKE_FIRE = False
    TICKET = {'ticket_ref': 'OPS-7', 'ticket_dest': 'wh_j', 'ticket_id': '10007'}

    def setUp(self):
        super().setUp()
        self.closed = []
        self.api._itsm_close_ticket = lambda a: self.closed.append(a['id'])
        self.put(devices={'d1': {'id': 'd1', 'name': 'web01', 'os': 'Debian 12', 'last_seen': int(time.time())}})
        self.api.save(self.api.ALERTS_FILE, {'alerts': [
            dict({'id': 'a1', 'ts': int(time.time()), 'event': 'device_offline', 'severity': 'high', 'device_id': 'd1', 'device_name': 'web01', 'acknowledged_at': 1}, **self.TICKET),
            dict({'id': 'a2', 'ts': int(time.time()), 'event': 'disk_critical', 'severity': 'high', 'device_id': 'd1', 'device_name': 'web01'}, **self.TICKET)]})
        self.api._LOAD_CACHE.clear()

    def test_resolve_selected_closes_the_tickets(self):
        status, data = self.request('/api/alerts/bulk-resolve', 'POST', body={'ids': ['a1', 'a2']})
        self.assertEqual((status, data.get('resolved')), (200, 2), data)
        self.assertEqual(sorted(self.closed), ['a1', 'a2'])

    def test_the_resolve_button_still_closes_it_once(self):
        status, data = self.request('/api/alerts/a1/resolve', 'POST', body={})
        self.assertEqual(status, 200, data)
        self.assertEqual(self.closed, ['a1'])

    def act(self, aid, op):
        """The signed link of an e-mail, run as the handler runs it (it ends in a page and an exit): the pages it rendered, in order."""
        exp = int(time.time()) + 600
        sig = self.api._alert_act_sig(aid, op, exp)
        self.api._RCTX.environ = {'REQUEST_METHOD': 'GET', 'PATH_INFO': '/api/alerts/act', 'QUERY_STRING': 'a=%s&op=%s&e=%d&s=%s' % (aid, op, exp, sig)}
        self.addCleanup(setattr, self.api._RCTX, 'environ', None)
        pages = []
        self.api._public_action_page = lambda title, text='': pages.append((title, text))
        try:
            self.api.handle_alert_act()
        except (SystemExit, self.api.HTTPError):
            pass
        return pages

    def test_a_resolve_by_the_e_mail_link_closes_it(self):
        pages = self.act('a1', 'resolve')
        self.assertEqual(pages[-1], ('Done', 'Alert resolved. Thank you.'))
        self.assertEqual(self.closed, ['a1'])

    def test_a_mute_that_resolves_the_open_alerts_closes_their_tickets(self):
        status, data = self.request('/api/alert-mutes', 'POST', body={'device_id': 'd1', 'event': 'device_offline'})
        self.assertEqual(status, 200, data)
        self.assertEqual(data.get('resolved'), 1)
        self.assertEqual(self.closed, ['a1'])

    def test_a_host_that_goes_unmonitored_closes_the_tickets_of_its_alerts(self):
        self.api._resolve_open_alerts_for_device('d1', 'unmonitored')
        self.assertEqual(sorted(self.closed), ['a1', 'a2'])

    def test_an_acknowledge_by_the_e_mail_link_fires_the_destinations_that_act_on_it(self):
        fired = []
        self.api._fire_ack_webhooks = lambda alert, user: fired.append((alert['id'], user))
        pages = self.act('a2', 'ack')
        self.assertEqual(pages[-1], ('Done', 'Alert acknowledged. Thank you.'))
        self.assertEqual(fired, [('a2', 'email-link')])
        pages = self.act('a2', 'ack')
        self.assertEqual(pages[-1], ('Done', 'This alert was already acknowledged.'))
        self.assertEqual(fired, [('a2', 'email-link')], 'the second click finds it acknowledged already and fires nothing')


if __name__ == '__main__':
    unittest.main()
