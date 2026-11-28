#!/usr/bin/env python3
"""A host crosses a line of support and the alert inbox and the webhooks hear of it (8.0.2, gaps).

Three things move a host from "in line" to "needs a look" without anyone changing a setting: the vendor's security updates for its operating system end (or are about to, inside
the window the operator set), an instance of SQL Server runs a release that Microsoft no longer patches, and a browser extension that deserves a look appears. The Needs-attention
digest and the Checks page showed all three while they were true, and nothing reached the inbox or a webhook. `lifecycle_events.py` turns the CHANGE into seven events: for each
signal one that raises (the operating system has two, ending and ended) and one recovery. The heartbeat of a host keeps the state on the host's record and compares it on every beat.

What this module holds:

  * the pure rules, both directions: the first look is a baseline and raises nothing, a change raises exactly one event, a second look at the same state raises none, a host that
    is back in line raises the recovery, and one that was never alerted raises no recovery for an alert nobody saw;
  * the real heartbeat: the report is cleaned by the server's own ingest, the state is kept on the host's record, the events are fired for the host and a beat that changes nothing
    writes nothing;
  * the real inbox: each event is an alert row of the severity the registry says, the recovery closes it, a mute keeps it out, a host that is not monitored raises none;
  * the registry and the surfaces a registry entry reaches (routing, defaults, the digest's mute rows, the activity feed, the dictionary), derived from the registry itself.
"""
import ast
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-gaps-life-'))
_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

import browser_extensions as be  # noqa: E402
import lifecycle_events as le  # noqa: E402
import sql_server as sq  # noqa: E402
from request_harness import RequestCase  # noqa: E402

NEW_EVENTS = ('os_support_ending', 'os_support_ended', 'os_support_restored', 'sql_support_ended', 'sql_support_restored', 'browser_extension_risky', 'browser_extension_cleared')
NOW = 0     # taken in setUpModule, when the tests start: a clock read at import is up to an hour old when discover gets to this module


def setUpModule():
    global NOW
    NOW = int(time.time())


def verdict(status, label='Ubuntu 22.04', days=40, date='2027-06-01'):
    return {'status': status, 'label': label, 'days': days, 'eol_date': date}


SQL_OLD = {'instances': [{'name': 'MSSQLSERVER', 'edition': 'Standard', 'build': '12.0.2000.8'}, {'name': 'SQL2022', 'edition': 'Developer', 'build': '16.0.4125.3'}]}
SQL_NEW = {'instances': [{'name': 'SQL2022', 'edition': 'Developer', 'build': '16.0.4125.3'}]}
SQL_TWO_OLD = {'instances': [{'name': 'A', 'build': '12.0.2000.8'}, {'name': 'B', 'build': '11.0.2100.60'}, {'name': 'C', 'build': '10.50.1600.1'}, {'name': 'D', 'build': '9.0.1399.6'}]}


def ext(i, name=None, browser='chrome', risky=True, user='alice', profile='Default'):
    ident = ('%032x' % i).translate(str.maketrans('0123456789abcdef', 'abcdefghijklmnop'))   # a Chromium id is 32 letters a to p
    perms = ['proxy', 'cookies'] if risky else ['storage']
    return {'browser': browser, 'user': user, 'profile': profile, 'id': ident, 'name': name or 'Extension %d' % i, 'permissions': perms, 'hosts': ['<all_urls>'] if risky else []}


def exts(*rows):
    return be.clean({'items': list(rows)})


def sqlr(raw):
    return sq.clean(raw)


def step(prev, os_v=None, sql=None, extl=None):
    return le.step(prev, os_v, sql, extl, NOW)


class TestTheFirstLookIsABaseline(unittest.TestCase):

    def test_a_host_that_holds_everything_raises_nothing_the_first_time(self):
        state, events = step(None, verdict('eol', days=-4), sqlr(SQL_OLD), exts(ext(1), ext(2)))
        self.assertEqual(events, [])
        self.assertEqual(state['os'], {'level': 2, 'alerted': False})
        self.assertEqual(state['sql']['ended'], ['SQL Server 2014'])
        self.assertFalse(state['sql']['alerted'])
        self.assertEqual(len(state['ext']['risky']), 2)
        self.assertFalse(state['ext']['alerted'])

    def test_a_host_with_nothing_to_say_keeps_no_state(self):
        for prev in (None, {}, 'x', 5, []):
            self.assertEqual(step(prev), ({}, []), prev)
        self.assertEqual(step(None, verdict('ok')), ({'os': {'level': 0, 'alerted': False}}, []))

    def test_a_signal_gets_its_baseline_on_the_first_word_it_has(self):
        """A release the table has no date for, no SQL Server report and no list of extensions have no baseline: the first word is the baseline, not a change."""
        state, events = step(None)
        self.assertEqual((state, events), ({}, []))
        state, events = step(state, verdict('eol', days=-1))
        self.assertEqual(events, [], 'the first verdict of the operating system is the baseline')
        state, events = step(state, verdict('eol', days=-1), sqlr(SQL_OLD))
        self.assertEqual(events, [], 'and so is the first SQL Server report')
        state, events = step(state, verdict('eol', days=-1), sqlr(SQL_OLD), exts(ext(1)))
        self.assertEqual(events, [], 'and the first list of extensions')
        self.assertEqual(sorted(state), ['ext', 'os', 'sql'])

    def test_a_state_the_server_does_not_understand_is_read_as_no_state(self):
        for bad in ({'os': 'x'}, {'os': {'level': 7}}, {'os': {'level': True}}, {'os': {'level': None}}, {'sql': {'ended': 'x'}}, {'ext': {'risky': 5}}, {'os': []}):
            with self.subTest(bad=bad):
                state, events = step(bad, verdict('eol', days=-1), sqlr(SQL_OLD), exts(ext(1)))
                self.assertEqual(events, [], 'a damaged state is a baseline again, not a burst of alerts')


class TestTheOperatingSystem(unittest.TestCase):

    def run_levels(self, *statuses, start=None):
        """The events of each look, from a baseline at `start` through the statuses."""
        state, _ = step(None, verdict(start or 'ok'))
        out = []
        for st in statuses:
            state, events = step(state, verdict(st, days=-5 if st == 'eol' else 40))
            out.append([e[0] for e in events])
        return out, state

    def test_a_release_that_enters_the_window_raises_one_event_and_a_second_look_none(self):
        out, state = self.run_levels('soon', 'soon', 'soon')
        self.assertEqual(out, [['os_support_ending'], [], []])
        self.assertEqual(state['os'], {'level': 1, 'alerted': True})

    def test_the_event_carries_the_release_the_date_and_the_days(self):
        state, _ = step(None, verdict('ok'))
        _, events = step(state, verdict('soon', 'Debian 12', 85, '2028-06-30'))
        ((name, payload),) = events
        self.assertEqual(name, 'os_support_ending')
        self.assertEqual(payload, {'label': 'Debian 12', 'days': 85, 'detail': 'Debian 12 reaches end of life on 2028-06-30, in 85 days'})
        state, _ = step(None, verdict('soon'))
        _, events = step(state, verdict('eol', 'Debian 11', -3, '2026-08-31'))
        self.assertEqual(events, [('os_support_ended', {'label': 'Debian 11', 'detail': 'Debian 11 reached end of life on 2026-08-31'})])

    def test_the_whole_way_down_raises_ending_then_ended_then_one_recovery(self):
        out, state = self.run_levels('soon', 'eol', 'eol', 'ok', 'ok')
        self.assertEqual(out, [['os_support_ending'], ['os_support_ended'], [], ['os_support_restored'], []])
        self.assertEqual(state['os'], {'level': 0, 'alerted': False})

    def test_a_release_that_ends_between_two_looks_skips_the_window(self):
        out, _ = self.run_levels('eol')
        self.assertEqual(out, [['os_support_ended']])

    def test_a_host_that_was_out_of_line_at_its_baseline_has_no_recovery_to_raise(self):
        """The alert nobody saw cannot be recovered: it would only be noise in the feed and the webhooks."""
        out, state = self.run_levels('ok', 'ok', start='eol')
        self.assertEqual(out, [[], []])
        self.assertEqual(state['os'], {'level': 0, 'alerted': False})

    def test_it_alerts_again_after_a_recovery_and_not_before(self):
        out, _ = self.run_levels('soon', 'ok', 'ok', 'soon', 'eol')
        self.assertEqual(out, [['os_support_ending'], ['os_support_restored'], [], ['os_support_ending'], ['os_support_ended']])

    def test_a_later_date_in_the_table_turns_ended_into_soon_with_the_recovery_first_and_the_new_alert_after(self):
        out, state = self.run_levels('eol', 'soon', start='ok')
        self.assertEqual(out, [['os_support_ended'], ['os_support_restored', 'os_support_ending']])
        self.assertEqual(state['os'], {'level': 1, 'alerted': True})

    def test_a_host_baselined_out_of_line_is_silent_while_it_improves_and_alerts_when_it_gets_worse_again(self):
        out, state = self.run_levels('soon', 'eol', start='eol')
        self.assertEqual(out, [[], ['os_support_ended']], 'baselined at ended: soon is the table gaining a date (nothing was raised, nothing to recover), and the date passing again is a change')
        self.assertEqual(state['os'], {'level': 2, 'alerted': True})

    def test_a_host_that_moves_to_a_release_the_table_does_not_know_has_left_the_old_one(self):
        state, _ = step(None, verdict('eol', days=-1))
        state, _ = step(state, verdict('ok'))   # baseline at 0 ...
        state, events = step({'os': {'level': 2, 'alerted': True}}, None)
        self.assertEqual([e[0] for e in events], ['os_support_restored'])
        self.assertEqual(state['os'], {'level': 0, 'alerted': False})
        state, events = step(state, None)
        self.assertEqual(events, [], 'and nothing more while the table has no word for it')

    def test_a_verdict_that_is_not_one_is_no_verdict(self):
        for bad in ('eol', 5, [], {}, {'status': 'weird'}, {'status': ['eol']}, {'status': None}):
            with self.subTest(bad=bad):
                self.assertEqual(step(None, bad), ({}, []))
                state, events = step({'os': {'level': 1, 'alerted': True}}, bad)
                self.assertEqual([e[0] for e in events], ['os_support_restored'])

    def test_a_bad_date_or_label_never_breaks_the_event(self):
        state, _ = step(None, verdict('ok'))
        _, events = step(state, {'status': 'soon', 'label': '', 'days': None, 'eol_date': None})
        self.assertEqual([e[0] for e in events], ['os_support_ending'])
        self.assertEqual(events[0][1]['detail'], 'the operating system reaches end of life on , in a few days')


class TestSqlServer(unittest.TestCase):

    def test_a_release_that_falls_out_of_support_raises_one_event_naming_it(self):
        state, _ = step(None, sql=sqlr(SQL_NEW))
        state, events = step(state, sql=sqlr(SQL_OLD))
        ((name, payload),) = events
        self.assertEqual(name, 'sql_support_ended')
        self.assertEqual(payload['label'], 'SQL Server 2014')
        self.assertEqual(payload['count'], 1)
        self.assertEqual(payload['detail'], 'SQL Server 2014 reached end of life on 2024-07-09')
        self.assertEqual(state['sql'], {'ended': ['SQL Server 2014'], 'alerted': True})

    def test_a_second_look_raises_none_and_a_further_release_raises_one_more(self):
        state, _ = step(None, sql=sqlr(SQL_NEW))
        state, events = step(state, sql=sqlr(SQL_OLD))
        state, events = step(state, sql=sqlr(SQL_OLD))
        self.assertEqual(events, [])
        both = {'instances': SQL_OLD['instances'] + [{'name': 'OLDER', 'build': '11.0.2100.60'}]}
        state, events = step(state, sql=sqlr(both))
        self.assertEqual([(e[0], e[1]['label']) for e in events], [('sql_support_ended', 'SQL Server 2012')])
        self.assertEqual(state['sql']['ended'], ['SQL Server 2012', 'SQL Server 2014'])

    def test_several_new_releases_are_one_event_that_names_three(self):
        state, _ = step(None, sql=sqlr(SQL_NEW))
        state, events = step(state, sql=sqlr(SQL_TWO_OLD))
        ((name, payload),) = events
        self.assertEqual(name, 'sql_support_ended')
        self.assertEqual(payload['count'], 4)
        self.assertEqual(payload['label'], 'SQL Server 2005, SQL Server 2008 R2, SQL Server 2012 and 1 more')
        self.assertTrue(payload['detail'].endswith('; and 1 more'), payload['detail'])

    def test_the_recovery_comes_when_none_is_left_and_only_after_an_alert(self):
        state, _ = step(None, sql=sqlr(SQL_NEW))
        state, _ = step(state, sql=sqlr(SQL_OLD))
        state, events = step(state, sql=sqlr(SQL_NEW))
        self.assertEqual(events, [('sql_support_restored', {})])
        self.assertEqual(state['sql'], {'ended': [], 'alerted': False})
        state, events = step(state, sql=sqlr(SQL_NEW))
        self.assertEqual(events, [])
        silent, _ = step(None, sql=sqlr(SQL_OLD))                              # baselined out of line ...
        silent, events = step(silent, sql=sqlr(SQL_NEW))                        # ... and fixed: no alert to recover
        self.assertEqual(events, [])

    def test_a_shorter_list_that_is_not_empty_raises_nothing_and_keeps_the_alert_open(self):
        both = {'instances': SQL_OLD['instances'] + [{'name': 'OLDER', 'build': '11.0.2100.60'}]}
        state, _ = step(None, sql=sqlr(SQL_NEW))
        state, _ = step(state, sql=sqlr(both))
        state, events = step(state, sql=sqlr(SQL_OLD))
        self.assertEqual(events, [])
        self.assertEqual(state['sql'], {'ended': ['SQL Server 2014'], 'alerted': True})

    def test_an_empty_report_is_an_answer_and_no_report_is_not(self):
        state, _ = step(None, sql=sqlr({'instances': []}))
        self.assertEqual(state['sql'], {'ended': [], 'alerted': False})
        state, _ = step(state, sql=sqlr(SQL_OLD))
        self.assertTrue(state['sql']['alerted'])
        kept, events = step(state, sql=None)
        self.assertEqual((kept, events), (state, []), 'a host that sent nothing this time has not moved')
        kept, events = step(state, sql='junk')
        self.assertEqual((kept, events), (state, []))

    def test_a_release_inside_its_window_is_not_out_of_support_yet(self):
        """The digest shows "ends soon" at info level; an alert waits for the end, as the task for SQL Server says: no event before Microsoft stops patching."""
        soon = time.strftime('%Y-%m-%d', time.gmtime(NOW + 60 * 86400))
        with mock.patch.dict(sq.RELEASES, {(14, 0): ('SQL Server 2017', soon)}):
            report = sqlr({'instances': [{'name': 'S', 'build': '14.0.3000.1'}]})
            self.assertEqual(sq.counts(report, NOW), (1, 0), 'control: the release is inside its window, not past it')
            self.assertEqual(sq.lifecycle(report, NOW)[0]['support'], 'soon', 'control: the digest lists it as ending soon')
            state, _ = step(None, sql=sqlr(SQL_NEW))
            state, events = step(state, sql=report)
            self.assertEqual(events, [])
            self.assertEqual(state['sql']['ended'], [])

    def test_a_release_the_table_has_no_date_for_is_never_out_of_support(self):
        state, _ = step(None, sql=sqlr(SQL_NEW))
        state, events = step(state, sql=sqlr({'instances': [{'name': 'X', 'build': '99.0.1.1'}]}))
        self.assertEqual(events, [])


class TestBrowserExtensions(unittest.TestCase):

    def test_a_new_extension_that_deserves_a_look_raises_one_event_naming_it_and_its_browser(self):
        state, _ = step(None, extl=exts(ext(1, 'Proxy tool'), ext(2, 'Dark mode', risky=False)))
        state, events = step(state, extl=exts(ext(1, 'Proxy tool'), ext(2, 'Dark mode', risky=False), ext(3, 'Cookie jar', browser='edge')))
        self.assertEqual(events, [('browser_extension_risky', {'count': 1, 'detail': 'Cookie jar (Edge)'})])
        self.assertTrue(state['ext']['alerted'])
        state, events = step(state, extl=exts(ext(1, 'Proxy tool'), ext(2, 'Dark mode', risky=False), ext(3, 'Cookie jar', browser='edge')))
        self.assertEqual(events, [])

    def test_an_extension_that_does_not_deserve_a_look_raises_nothing(self):
        state, _ = step(None, extl=exts(ext(1)))
        state, events = step(state, extl=exts(ext(1), ext(2, risky=False), ext(3, risky=False)))
        self.assertEqual(events, [])

    def test_the_same_extension_in_two_profiles_or_accounts_is_one(self):
        state, _ = step(None, extl=exts(ext(1)))
        state, events = step(state, extl=exts(ext(1), ext(1, profile='Work'), ext(1, user='bob')))
        self.assertEqual(events, [])
        self.assertEqual(len(state['ext']['risky']), 1)

    def test_the_same_id_in_another_browser_is_another_extension(self):
        state, _ = step(None, extl=exts(ext(1)))
        state, events = step(state, extl=exts(ext(1), ext(1, browser='brave')))
        self.assertEqual([(e[0], e[1]['detail']) for e in events], [('browser_extension_risky', 'Extension 1 (Brave)')])

    def test_several_new_extensions_are_one_event_that_names_three_in_name_order(self):
        state, _ = step(None, extl=exts(ext(1)))
        state, events = step(state, extl=exts(ext(1), ext(2, 'Zeta'), ext(3, 'alpha'), ext(4, 'Beta'), ext(5, 'Gamma')))
        ((name, payload),) = events
        self.assertEqual(payload['count'], 4)
        self.assertEqual(payload['detail'], 'alpha (Chrome), Beta (Chrome), Gamma (Chrome) and 1 more')

    def test_the_recovery_comes_when_none_is_left_and_only_after_an_alert(self):
        state, _ = step(None, extl=exts(ext(1)))
        state, _ = step(state, extl=exts(ext(1), ext(2)))
        state, events = step(state, extl=exts(ext(1)))
        self.assertEqual(events, [], 'one that was on the baseline is still there')
        state, events = step(state, extl=exts())
        self.assertEqual(events, [('browser_extension_cleared', {})])
        self.assertEqual(state['ext'], {'risky': [], 'alerted': False})
        silent, _ = step(None, extl=exts(ext(1)))
        silent, events = step(silent, extl=exts())
        self.assertEqual(events, [], 'baselined out of line and fixed: no alert to recover')

    def test_a_host_that_sent_no_list_has_not_moved_and_a_list_without_items_is_none(self):
        state, _ = step(None, extl=exts(ext(1)))
        self.assertEqual(step(state, extl=None), (state, []))
        self.assertEqual(step(state, extl={'items': 'x'}), (state, []))
        self.assertEqual(step(state, extl=5), (state, []))

    def test_what_a_host_wrote_never_gets_into_the_state_and_a_name_is_one_clean_line(self):
        evil = ext(7, 'Evil\x00\x1b[31m name\nline two')
        state, _ = step(None, extl=exts(ext(1)))
        state, events = step(state, extl=exts(ext(1), evil))
        self.assertTrue(all(re.fullmatch('[0-9a-f]{12}', k) for k in state['ext']['risky']), state['ext']['risky'])
        detail = events[0][1]['detail']
        self.assertNotRegex(detail, r'[\x00-\x1f]')

    def test_the_state_is_bounded_by_what_the_store_keeps(self):
        many = exts(*[ext(i) for i in range(1, 320)])
        state, _ = step(None, extl=many)
        self.assertLessEqual(len(state['ext']['risky']), be.MAX_EXTENSIONS)


class TestTheOrderAndTheShape(unittest.TestCase):

    def test_the_events_come_in_the_order_operating_system_sql_server_extensions(self):
        state, _ = step(None, verdict('ok'), sqlr(SQL_NEW), exts(ext(1)))
        state, events = step(state, verdict('eol', days=-1), sqlr(SQL_OLD), exts(ext(1), ext(2)))
        self.assertEqual([e[0] for e in events], ['os_support_ended', 'sql_support_ended', 'browser_extension_risky'])

    def test_every_event_it_can_raise_is_in_the_registry(self):
        """The pure module names its events in its docstring and its code; the list there is the registry's, found by reading both."""
        text = (_ROOT / 'server' / 'cgi-bin' / 'lifecycle_events.py').read_text(encoding='utf-8')
        named = set(re.findall(r'"((?:os|sql)_support_[a-z]+|browser_extension_[a-z]+)"', text))
        self.assertEqual(named, set(NEW_EVENTS))

    def test_the_state_is_plain_data_that_survives_the_store(self):
        import json
        state, _ = step(None, verdict('soon'), sqlr(SQL_OLD), exts(ext(1)))
        self.assertEqual(json.loads(json.dumps(state)), state)
        self.assertEqual(le.normalize(json.loads(json.dumps(state))), state)


# ── the real heartbeat ───────────────────────────────────────────────────────

class _Beats(RequestCase):
    TOKEN = 'tok-life-1'

    def setUp(self):
        super().setUp()
        self.put({'d1': {'name': 'web01', 'group': 'prod', 'os': 'Debian GNU/Linux 12 (bookworm)', 'token': self.TOKEN, 'monitored': True, 'last_seen': NOW}})

    def beat(self, os_text='Debian GNU/Linux 12 (bookworm)', **si):
        body = {'device_id': 'd1', 'token': self.TOKEN, 'os': os_text, 'version': '8.0.2'}
        if si:
            body['sysinfo'] = si
        st, out = self.call(self.api.handle_heartbeat, body=body, method='POST')
        self.assertEqual(st, 200, out)
        return out

    def raised(self, since=0):
        return [(ev, p) for ev, p in self.fired[since:] if ev in NEW_EVENTS]

    def state(self):
        self.api._LOAD_CACHE.clear()
        return (self.api.load(self.api.DEVICES_FILE).get('d1') or {}).get('lifecycle_state')


class TestTheHeartbeat(_Beats):

    def test_the_first_beat_is_a_baseline_and_a_beat_that_changes_nothing_writes_nothing(self):
        self.beat('Debian GNU/Linux 11 (bullseye)', sql_server=SQL_OLD, browser_extensions={'items': [ext(1)]})
        self.assertEqual(self.raised(), [], 'a host that is out of line on every count raises nothing the first time')
        first = self.state()
        self.assertEqual(first['os']['level'], 2)
        calls = []
        real = self.api._DeviceUpdate

        def spy(dev_id, *a, **k):
            calls.append(dev_id)
            return real(dev_id, *a, **k)

        self.api._DeviceUpdate = spy
        try:
            self.beat('Debian GNU/Linux 11 (bullseye)', sql_server=SQL_OLD, browser_extensions={'items': [ext(1)]})
        finally:
            self.api._DeviceUpdate = real
        self.assertEqual(self.raised(), [])
        self.assertEqual(self.state(), first)
        self.assertEqual(calls.count('d1'), 1, 'only the beat itself locks the host: the state is compared first and left alone when it is the same')

    def test_each_change_raises_its_event_once_with_the_host_in_it(self):
        self.beat('Debian GNU/Linux 12 (bookworm)', sql_server=SQL_NEW, browser_extensions={'items': [ext(1, risky=False)]})
        self.assertEqual(self.raised(), [])
        self.beat('Debian GNU/Linux 11 (bullseye)', sql_server=SQL_NEW, browser_extensions={'items': [ext(1, risky=False)]})
        self.beat('Debian GNU/Linux 11 (bullseye)', sql_server=SQL_NEW, browser_extensions={'items': [ext(1, risky=False)]})
        got = self.raised()
        self.assertEqual([e for e, _p in got], ['os_support_ended'])
        self.assertEqual({k: got[0][1][k] for k in ('device_id', 'name', 'label')}, {'device_id': 'd1', 'name': 'web01', 'label': 'Debian 11'})
        n = len(self.fired)
        self.beat('Debian GNU/Linux 11 (bullseye)', sql_server=SQL_OLD, browser_extensions={'items': [ext(1, risky=False)]})
        self.assertEqual([e for e, _p in self.raised(n)], ['sql_support_ended'])
        n = len(self.fired)
        self.beat('Debian GNU/Linux 11 (bullseye)', sql_server=SQL_OLD, browser_extensions={'items': [ext(1, risky=False), ext(2, 'Proxy tool')]})
        self.assertEqual([(e, p['detail']) for e, p in self.raised(n)], [('browser_extension_risky', 'Proxy tool (Chrome)')])

    def test_the_way_back_raises_one_recovery_for_each_signal(self):
        self.beat('Debian GNU/Linux 12 (bookworm)', sql_server=SQL_NEW, browser_extensions={'items': []})
        self.beat('Debian GNU/Linux 11 (bullseye)', sql_server=SQL_OLD, browser_extensions={'items': [ext(1)]})
        self.assertEqual([e for e, _p in self.raised()], ['os_support_ended', 'sql_support_ended', 'browser_extension_risky'], 'the list was empty at the baseline, so the extension is a new one')
        n = len(self.fired)
        self.beat('Debian GNU/Linux 12 (bookworm)', sql_server=SQL_NEW, browser_extensions={'items': []})
        self.assertEqual(sorted(e for e, _p in self.raised(n)), ['browser_extension_cleared', 'os_support_restored', 'sql_support_restored'])
        n = len(self.fired)
        self.beat('Debian GNU/Linux 12 (bookworm)', sql_server=SQL_NEW, browser_extensions={'items': []})
        self.assertEqual(self.raised(n), [])
        self.assertEqual(self.state(), {'os': {'level': 0, 'alerted': False}, 'sql': {'ended': [], 'alerted': False}, 'ext': {'risky': [], 'alerted': False}})

    def test_a_report_the_server_cleans_away_is_no_report(self):
        """The list goes through the server's own cleaning first: junk is no list and moves nothing."""
        self.beat('Debian GNU/Linux 12 (bookworm)', sql_server=SQL_NEW, browser_extensions={'items': []})
        self.beat('Debian GNU/Linux 12 (bookworm)', sql_server='junk', browser_extensions=7)
        self.assertEqual(self.raised(), [])
        self.assertEqual(self.state()['sql'], {'ended': [], 'alerted': False})

    def test_a_host_the_table_does_not_know_raises_nothing_for_its_operating_system(self):
        self.beat('Gentoo Linux 2.17')
        self.beat('Gentoo Linux 2.17')
        self.assertEqual(self.raised(), [])
        self.assertNotIn('os', self.state() or {})

    def test_the_state_follows_the_host_when_it_is_removed(self):
        """It lives on the host's own record, so deleting the host deletes it (no store of its own to purge)."""
        self.beat('Debian GNU/Linux 11 (bullseye)')
        self.assertIsNotNone(self.state())
        with self.api._LockedUpdate(self.api.DEVICES_FILE) as devices:
            devices.pop('d1')
        self.assertIsNone(self.state())


class TestTheInbox(RequestCase):
    """The real fan-out: the alert rows each event makes, their recovery, a mute, and a host that is not monitored."""
    FAKE_FIRE = False
    TOKEN = 'tok-life-2'

    def setUp(self):
        super().setUp()
        self.put({'d1': {'name': 'web01', 'group': 'prod', 'os': 'Debian GNU/Linux 12 (bookworm)', 'token': self.TOKEN, 'monitored': True, 'last_seen': NOW}})

    def beat(self, os_text, **si):
        body = {'device_id': 'd1', 'token': self.TOKEN, 'os': os_text, 'version': '8.0.2'}
        if si:
            body['sysinfo'] = si
        st, out = self.call(self.api.handle_heartbeat, body=body, method='POST')
        self.assertEqual(st, 200, out)

    def rows(self, status='all'):
        self.api._LOAD_CACHE.clear()
        st, out = self.request('/api/alerts', query='status=%s&limit=500' % status)
        self.assertEqual(st, 200, out)
        return [a for a in out['alerts'] if a['event'] in NEW_EVENTS]

    def test_each_event_is_an_alert_of_the_severity_the_registry_says_and_the_recovery_closes_it(self):
        self.beat('Debian GNU/Linux 12 (bookworm)', sql_server=SQL_NEW, browser_extensions={'items': []})
        self.beat('Debian GNU/Linux 11 (bullseye)', sql_server=SQL_OLD, browser_extensions={'items': [ext(1, 'Proxy tool')]})
        rows = {a['event']: a for a in self.rows('open')}
        self.assertEqual(sorted(rows), ['browser_extension_risky', 'os_support_ended', 'sql_support_ended'])
        for ev, a in rows.items():
            self.assertEqual(a['severity'], self.api.EVENT_REGISTRY[ev]['severity'], ev)
            self.assertEqual((a['device_id'], a['device_name']), ('d1', 'web01'))
        self.assertEqual(rows['os_support_ended']['title'], 'Operating system out of support on web01: Debian 11')
        self.assertEqual(rows['sql_support_ended']['title'], 'SQL Server out of support on web01: SQL Server 2014')
        self.assertEqual(rows['browser_extension_risky']['title'], 'Browser extension to review on web01: Proxy tool (Chrome)')
        self.beat('Debian GNU/Linux 12 (bookworm)', sql_server=SQL_NEW, browser_extensions={'items': []})
        self.assertEqual(self.rows('open'), [], 'every recovery closed its alert')
        self.assertEqual(sorted(a['event'] for a in self.rows('resolved')), ['browser_extension_risky', 'os_support_ended', 'sql_support_ended'])

    def test_one_recovery_closes_both_the_ending_and_the_ended_alert_of_the_operating_system(self):
        day = lambda n: time.strftime('%Y-%m-%d', time.gmtime(NOW + n * 86400))
        self.api._OS_EOL['debian']['12'] = day(30)                      # this module of api is the test's own: twelve ends in 30 days, inside the window of 90
        self.beat('Ubuntu 24.04.1 LTS')                                  # the baseline, a release that is supported for years
        self.beat('Debian GNU/Linux 12 (bookworm)')                     # inside the window
        self.assertEqual([(a['event'], a['severity']) for a in self.rows('open')], [('os_support_ending', 'medium')])
        self.api._OS_EOL['debian']['12'] = day(-1)                      # and now past it
        self.beat('Debian GNU/Linux 12 (bookworm)')
        self.assertEqual(sorted((a['event'], a['severity']) for a in self.rows('open')), [('os_support_ended', 'high'), ('os_support_ending', 'medium')])
        self.beat('Ubuntu 24.04.1 LTS')                                  # upgraded
        self.assertEqual(self.rows('open'), [])
        self.assertEqual(sorted(a['event'] for a in self.rows('resolved')), ['os_support_ended', 'os_support_ending'])

    def test_a_muted_event_stays_out_of_the_inbox_for_that_host(self):
        st, out = self.request('/api/alert-mutes', 'POST', body={'device_id': 'd1', 'event': 'os_support_ended'})
        self.assertEqual(st, 200, out)
        self.beat('Debian GNU/Linux 12 (bookworm)')
        self.beat('Debian GNU/Linux 11 (bullseye)')
        self.assertEqual(self.rows(), [])
        self.api._LOAD_CACHE.clear()
        self.assertIn('os_support_ended', [e['event'] for e in self.api.load(self.api.FLEET_EVENTS_FILE)['events']], 'the activity feed still records what happened')

    def test_a_host_that_is_not_monitored_raises_no_alert(self):
        self.put({'d1': {'name': 'web01', 'os': 'Debian GNU/Linux 12 (bookworm)', 'token': self.TOKEN, 'monitored': False, 'last_seen': NOW}})
        self.beat('Debian GNU/Linux 12 (bookworm)')
        self.beat('Debian GNU/Linux 11 (bullseye)')
        self.assertEqual(self.rows(), [])


# ── the registry and what a registry entry reaches ───────────────────────────

class TestTheRegistry(RequestCase):

    def test_each_event_has_the_fields_the_surfaces_need(self):
        reg = self.api.EVENT_REGISTRY
        for ev in NEW_EVENTS:
            with self.subTest(event=ev):
                self.assertIn(ev, reg)
                spec = reg[ev]
                self.assertTrue(spec.get('label') and spec.get('title'))
                self.assertIn(spec['kind'], {k for k, _l, _g in self.api.CHANNEL_KIND_DEFS})
        self.assertEqual({e: reg[e]['severity'] for e in NEW_EVENTS if 'severity' in reg[e]},
                         {'os_support_ending': 'medium', 'os_support_ended': 'high', 'sql_support_ended': 'high', 'browser_extension_risky': 'low'})
        self.assertEqual({e for e in NEW_EVENTS if 'severity' not in reg[e]}, {'os_support_restored', 'sql_support_restored', 'browser_extension_cleared'})

    def test_every_alert_has_a_way_out_and_nothing_resolves_what_it_should_not(self):
        reg = self.api.EVENT_REGISTRY
        self.assertEqual(reg['os_support_restored']['resolves'], ('os_support_ended', 'os_support_ending'))
        self.assertEqual(reg['sql_support_restored']['resolves'], ('sql_support_ended',))
        self.assertEqual(reg['browser_extension_cleared']['resolves'], ('browser_extension_risky',))
        for ev in NEW_EVENTS:
            if 'severity' in reg[ev]:
                self.assertIn(ev, self.api._AUTO_RESOLVABLE_EVENTS, '%s can clear' % ev)
                self.assertNotEqual(reg[ev].get('lifecycle'), 'point', '%s is a state, not a happening' % ev)
            self.assertNotIn('resolves', reg[ev] if 'severity' in reg[ev] else {}, 'an event that raises never resolves another: the webhook bodies treat every event that resolves as a recovery')

    def test_the_priority_of_the_serious_ones_is_high_and_the_rest_the_default(self):
        reg = self.api.EVENT_REGISTRY
        self.assertEqual({e: reg[e].get('priority', 3) for e in NEW_EVENTS if e in ('os_support_ended', 'sql_support_ended')}, {'os_support_ended': 4, 'sql_support_ended': 4})
        for ev in NEW_EVENTS:
            if ev not in ('os_support_ended', 'sql_support_ended'):
                self.assertNotIn('priority', reg[ev], ev)

    def test_the_routing_rows_and_their_defaults(self):
        kinds = {k: (l, g) for k, l, g in self.api.CHANNEL_KIND_DEFS}
        self.assertEqual(kinds['os_eol'], ('End of support: operating system and SQL Server', 'operational'))
        self.assertEqual(kinds['browser_extensions'], ('Browser extensions that deserve a look', 'security'))
        defaults = self.api.CHANNEL_KIND_DEFAULTS
        self.assertEqual(defaults['browser_extensions'], {'needs_attention': False, 'webhook': False}, 'a new extension does not page by default and has no digest card')
        self.assertNotIn('os_eol', defaults, 'the operating system and SQL Server keep every channel: the digest has their items and an operator who pages on lifecycle expects both')
        routing = self.api._channel_routing()
        self.assertEqual(routing['browser_extensions'], {'needs_attention': False, 'recent_activity': True, 'alerts': True, 'webhook': False})
        self.assertEqual(routing['os_eol'], {'needs_attention': True, 'recent_activity': True, 'alerts': True, 'webhook': True})

    def test_the_digest_items_of_the_kind_have_their_mute_rows_and_each_names_an_event_of_the_registry(self):
        mutes = self.api._NA_MUTE_EVENTS
        self.assertEqual(mutes[('os_eol', 'warning')], ('os_support_ended', 'sql_support_ended'))
        self.assertEqual(mutes[('os_eol', 'info')], ('os_support_ending',))
        for key in (('os_eol', 'warning'), ('os_eol', 'info')):
            for ev in mutes[key]:
                self.assertIn(ev, self.api.EVENT_REGISTRY)

    def test_muting_the_event_takes_the_digest_item_off_the_host(self):
        devices = {'d1': {'name': 'web01', 'os': 'Debian GNU/Linux 11 (bullseye)', 'monitored': True, 'last_seen': NOW, 'sysinfo': {}}}
        self.put(devices)
        items = [i for i in self.api._compute_attention() if i.get('kind') == 'os_eol']
        self.assertEqual([(i['severity'], i['device']) for i in items], [('warning', 'web01')], 'control: the digest has the item')
        st, out = self.request('/api/alert-mutes', 'POST', body={'device_id': 'd1', 'event': 'os_support_ended'})
        self.assertEqual(st, 200, out)
        self.api._LOAD_CACHE.clear()
        items = [i for i in self.api._compute_attention() if i.get('kind') == 'os_eol']
        self.assertEqual(items, [], 'a muted event lifts the item, and with it the score of the host')

    def test_the_title_of_each_alert_names_the_host_and_what_changed(self):
        t = self.api._alert_title
        self.assertEqual(t('os_support_ending', {'name': 'web01', 'label': 'Ubuntu 22.04', 'days': 85}), 'Operating system support ends soon on web01: Ubuntu 22.04 (in 85d)')
        self.assertEqual(t('os_support_ending', {'name': 'web01', 'label': 'Ubuntu 22.04'}), 'Operating system support ends soon on web01: Ubuntu 22.04')
        self.assertEqual(t('os_support_restored', {'name': 'web01'}), 'Operating system supported again on web01')
        self.assertEqual(t('sql_support_restored', {'name': 'web01'}), 'SQL Server supported again on web01')
        self.assertEqual(t('browser_extension_cleared', {'name': 'web01'}), 'No browser extension to review on web01 any more')

    def test_the_webhook_message_reads_well_for_each_event(self):
        def msg(ev, p):
            return self.api._webhook_message(ev, dict(p, name='web01', _server_name='rp'))

        for ev, payload in (('os_support_ending', {'detail': 'Ubuntu 22.04 reaches end of life on 2027-06-01, in 85 days'}),
                            ('os_support_ended', {'detail': 'Debian 11 reached end of life on 2026-08-31'}),
                            ('os_support_restored', {}), ('sql_support_ended', {'detail': 'SQL Server 2014 reached end of life on 2024-07-09'}),
                            ('sql_support_restored', {}), ('browser_extension_risky', {'detail': 'Proxy tool (Chrome)'}), ('browser_extension_cleared', {})):
            with self.subTest(event=ev):
                text = msg(ev, payload)
                self.assertTrue(text.startswith('web01: '), text)
                self.assertNotIn('None', text)
                self.assertNotIn('{', text)
        self.assertIn('Proxy tool (Chrome)', msg('browser_extension_risky', {'detail': 'Proxy tool (Chrome)'}))
        self.assertIn('no more security updates', msg('os_support_ended', {'detail': 'Debian 11 reached end of life on 2026-08-31'}))


class TestTheClientAndTheDictionary(unittest.TestCase):
    JS = (_ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
    I18N = (_ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text(encoding='utf-8')

    def test_the_feed_knows_each_event_gives_it_a_colour_and_routes_it_to_the_host(self):
        feed = re.search(r'const FLEET_EVENTS = new Set\(\[(.*?)\]\);', self.JS, re.S).group(1)
        classes = re.search(r'const EVENT_CLASS = \{(.*?)\n\};', self.JS, re.S).group(1)
        routing = re.search(r'function _homeActivityAttrs\(event, p\) \{(.*?)\n\}\n', self.JS, re.S).group(1)
        for ev in NEW_EVENTS:
            with self.subTest(event=ev):
                self.assertIn("'%s'" % ev, feed)
                self.assertRegex(classes, r"'%s': '(ok|warn|critical)'" % ev)
                self.assertIn("case '%s':" % ev, routing)
        for ev, want in (('os_support_ended', 'critical'), ('sql_support_ended', 'critical'), ('os_support_ending', 'warn'), ('browser_extension_risky', 'warn'),
                         ('os_support_restored', 'ok'), ('sql_support_restored', 'ok'), ('browser_extension_cleared', 'ok')):
            self.assertIn("'%s': '%s'" % (ev, want), classes)

    def test_each_event_lands_on_the_host_page_and_not_in_the_group_that_lost_its_return(self):
        """The routing function is a grouped case block: the events sit among the ones that open the host, before the one `return` of the group."""
        routing = re.search(r'function _homeActivityAttrs\(event, p\) \{(.*?)\n\}\n', self.JS, re.S).group(1)
        group = routing[routing.index("case 'device_offline':"):routing.index('data-home-act="${devId ?')]
        for ev in NEW_EVENTS:
            self.assertIn("case '%s':" % ev, group, ev)

    def test_the_labels_the_titles_and_the_routing_row_are_in_the_dictionary_in_six_languages(self):
        tree = ast.parse((_ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8'))
        reg = next(n.value for n in tree.body if isinstance(n, ast.Assign) and any(getattr(t, 'id', '') == 'EVENT_REGISTRY' for t in n.targets))
        texts = []
        for k, v in zip(reg.keys, reg.values):
            if isinstance(k, ast.Constant) and k.value in NEW_EVENTS:
                for kw in v.keywords:
                    if kw.arg in ('label', 'title'):
                        texts.append(kw.value.value)
        texts.append('End of support: operating system and SQL Server')
        self.assertEqual(len(texts), 2 * len(NEW_EVENTS) + 1)
        for text in texts:
            with self.subTest(text=text):
                m = re.search(r'^\s*%s: \{(.*?)\},?\s*$' % re.escape('"' + text.replace('"', '\\"') + '"'), self.I18N, re.M)
                self.assertIsNotNone(m, 'a key of the dictionary')
                self.assertEqual(sorted(re.findall(r'"(zh|hi|es|ar|de|fr)":', m.group(1))), ['ar', 'de', 'es', 'fr', 'hi', 'zh'])


class TestTheGuides(unittest.TestCase):

    def test_the_inbox_guide_names_the_events_the_window_and_the_baseline(self):
        text = (_ROOT / 'docs' / 'alerts.md').read_text(encoding='utf-8')
        for token in NEW_EVENTS + ('OS end-of-life soon (days)', 'The first time RemotePower looks at a host'):
            self.assertTrue(token in text, 'the Alerts guide holds %r' % token)

    def test_the_event_count_in_the_feature_table_is_the_registry_count(self):
        """tests/test_v702_doc_counts.py holds the number; this holds that the row names the new events."""
        text = (_ROOT / 'docs' / 'features.md').read_text(encoding='utf-8')
        for ev in ('os_support_ending', 'os_support_ended', 'os_support_restored', 'sql_support_ended', 'browser_extension_risky'):
            self.assertTrue('`%s`' % ev in text, ev)


if __name__ == '__main__':
    unittest.main()
