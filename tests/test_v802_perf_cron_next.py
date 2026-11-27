#!/usr/bin/env python3
"""8.0.2 performance: the next run of a cron schedule is found by a lookup, and finds exactly what the minute-by-minute walk found.

The Home dashboard asks for the next run of every scheduled job and maintenance window (up to 45 days ahead). The walk split the expression, rewrote the month
and weekday names with a regular expression and matched five fields again at every one of up to 64,800 minutes: about 100 ms of one request at ten schedules.
`_cron_spec` now turns an expression into the values each field accepts (by asking `_cron_field_match`, the one matcher, about every value), and `_cron_next`
looks them up, going to the next full hour when the day or the hour cannot match.

What is held here is that nothing about the answer changed. The reference below is the walk as it was before 8.0.2, and every answer of the new code is compared
with it:

  * for random expressions built from a moment they accept (so most of them match something): ranges, steps, lists, names, Sunday as 0 and 7, unreadable parts,
    the wrong number of fields, in six zones, one of which is half an hour off UTC and one 45 minutes;
  * for crons derived from each change of the clock in those zones (the minutes just before and just after it), because the jump to the next full hour is wrong when
    the clock changes inside the hour: summer time starts at 02:45 in Pacific/Chatham, so "50 3 * * *" is 03:50 the same day, five minutes after the change.

Counts and values only, never time: the operation counts say how often the field matcher and the clock are asked.
"""
import datetime
import os
import random
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-perf-cron-'))
_TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_TESTS.parent / 'server' / 'cgi-bin'))

from test_ip_intel import _fresh_api  # noqa: E402

ZONES = ('UTC', 'Europe/Copenhagen', 'America/New_York', 'Australia/Lord_Howe', 'Asia/Kolkata', 'Pacific/Chatham')
# the clock goes back at midnight in Lebanon, so the hour before midnight and the date are read twice
CHANGE_ZONES = ('Europe/Copenhagen', 'America/New_York', 'Australia/Lord_Howe', 'Pacific/Chatham', 'Asia/Beirut')


def _zone_installed(name):
    return name == 'UTC' or any(os.path.exists(os.path.join(root, name)) for root in ('/usr/share/zoneinfo', '/usr/lib/zoneinfo', '/usr/share/lib/zoneinfo'))


class _Zone:
    """Runs a block with the process clock in one zone (TZ and tzset), and puts it back."""

    def __init__(self, name):
        self.name = name

    def __enter__(self):
        self.saved = os.environ.get('TZ')
        os.environ['TZ'] = self.name
        time.tzset()
        return self

    def __exit__(self, *exc):
        if self.saved is None:
            os.environ.pop('TZ', None)
        else:
            os.environ['TZ'] = self.saved
        time.tzset()


class _Counted:
    """Counts the calls of `api.<name>` for as long as it is installed."""

    def __init__(self, api, name):
        self.api, self.name, self.calls = api, name, 0

    def __enter__(self):
        self.orig = getattr(self.api, self.name)
        outer = self

        def wrapper(*a, **k):
            outer.calls += 1
            return outer.orig(*a, **k)
        setattr(self.api, self.name, wrapper)
        return self

    def __exit__(self, *exc):
        setattr(self.api, self.name, self.orig)


def reference_matches(api, cron, ts):
    """`_cron_matches` as it was before 8.0.2."""
    parts = cron.split()
    if len(parts) != 5:
        return False
    minute, hour, dom, month, dow = parts
    month = api._cron_names(month, api._CRON_MONTH_NAMES)
    dow = api._cron_names(dow, api._CRON_DOW_NAMES)
    dt = datetime.datetime.fromtimestamp(ts)
    _dow_val = dt.isoweekday() % 7
    return bool(api._cron_field_match(minute, dt.minute, 0, 59) and
                api._cron_field_match(hour, dt.hour, 0, 23) and
                api._cron_field_match(dom, dt.day, 1, 31) and
                api._cron_field_match(month, dt.month, 1, 12) and
                (api._cron_field_match(dow, _dow_val, 0, 6)
                 or (_dow_val == 0 and api._cron_field_match(dow, 7, 0, 7))))


def reference_next(api, cron, after_ts, horizon_days=45):
    """`_cron_next` as it was before 8.0.2: every minute asked in turn."""
    probe = (int(after_ts) // 60 + 1) * 60
    end = int(after_ts) + horizon_days * 86400
    while probe <= end:
        try:
            if reference_matches(api, cron, probe):
                return probe
        except Exception:
            return None
        probe += 60
    return None


def random_field(rnd, lo, hi, names=None):
    """Any field, whether or not it accepts anything in particular."""
    kind = rnd.random()
    if kind < 0.22:
        return '*'
    if kind < 0.40:
        return str(rnd.randint(lo, hi))
    if kind < 0.52:
        a = rnd.randint(lo, hi)
        return '%d-%d' % (a, rnd.randint(a, hi))
    if kind < 0.64:
        return '*/%d' % rnd.randint(1, max(1, hi // 2))
    if kind < 0.72:
        a = rnd.randint(lo, hi)
        return '%d-%d/%d' % (a, rnd.randint(a, hi), rnd.randint(1, 5))
    if kind < 0.84:
        return ','.join(str(rnd.randint(lo, hi)) for _ in range(rnd.randint(2, 4)))
    if kind < 0.90 and names:
        return rnd.choice(sorted(names))
    if kind < 0.94 and names:
        a, b = rnd.sample(sorted(names), 2)
        return '%s-%s' % (a, b)
    if kind < 0.97:
        return str(rnd.randint(lo, hi)) + '/' + str(rnd.randint(2, 20))          # "5/15": from 5 up to the maximum
    return rnd.choice(['foo', '5-1', '*/0', 'a/b', '', '99', '-3', '1-', '/5'])  # unreadable parts: the matcher skips them


def field_accepting(rnd, value, lo, hi, names=None, miss=0.12):
    """A field that accepts `value`, written one of the ways a field can be written. With probability `miss` it is any field instead, so that expressions which do
    not match turn up too."""
    if rnd.random() < miss:
        return random_field(rnd, lo, hi, names)
    kinds = ['star', 'number', 'range', 'step', 'list', 'range-step', 'from-step'] + (['name', 'name-range'] if names else [])
    kind = rnd.choice(kinds)
    inverse = {v: k for k, v in (names or {}).items()}
    if kind == 'star':
        return '*'
    if kind == 'number':
        return '7' if (names and value == 0 and hi == 7 and rnd.random() < 0.4) else str(value)      # Sunday written as 7
    if kind == 'range':
        return '%d-%d' % (rnd.randint(lo, value), rnd.randint(value, hi))
    if kind == 'step':
        return '*/%d' % rnd.choice([s for s in range(1, hi - lo + 2) if (value - lo) % s == 0])      # a step starts at the field's minimum
    if kind == 'list':
        vals = [value] + [rnd.randint(lo, hi) for _ in range(rnd.randint(1, 3))]
        rnd.shuffle(vals)
        return ','.join(str(v) for v in vals)
    if kind == 'range-step':
        s = rnd.randint(1, 5)
        return '%d-%d/%d' % (value - s * rnd.randint(0, (value - lo) // s), rnd.randint(value, hi), s)
    if kind == 'from-step':
        s = rnd.randint(2, 20)
        return '%d/%d' % (value - s * rnd.randint(0, (value - lo) // s), s)
    if kind == 'name':
        return rnd.choice([inverse.get(value, str(value)), inverse.get(value, str(value)).upper()])
    a, b = rnd.randint(lo, value), rnd.randint(value, hi)                                          # name-range
    return '%s-%s' % (inverse.get(a, str(a)), inverse.get(b, str(b)))


def cron_accepting(rnd, api, ts, miss=0.12):
    """A five-field expression built from the local time of `ts`, so that most of them match it. A few have the wrong number of fields."""
    if rnd.random() < 0.03:
        return ' '.join('*' for _ in range(rnd.choice([0, 1, 4, 6])))
    t = datetime.datetime.fromtimestamp(ts)
    return ' '.join((field_accepting(rnd, t.minute, 0, 59, miss=miss), field_accepting(rnd, t.hour, 0, 23, miss=miss),
                     field_accepting(rnd, t.day, 1, 31, miss=miss), field_accepting(rnd, t.month, 1, 12, api._CRON_MONTH_NAMES, miss=miss),
                     field_accepting(rnd, t.isoweekday() % 7, 0, 7, api._CRON_DOW_NAMES, miss=miss)))


def transitions(start_ts, hours):
    """The whole-minute instants at which the process clock's offset from UTC changes: the offset is read every hour, and the hour where it differs is bisected."""
    out = []
    prev = time.localtime(start_ts).tm_gmtoff
    for i in range(1, hours + 1):
        t = start_ts + i * 3600
        cur = time.localtime(t).tm_gmtoff
        if cur == prev:
            continue
        lo, hi = t - 3600, t                      # the offset is `prev` at lo and the new one at hi
        while hi - lo > 1:
            mid = (lo + hi) // 2
            if time.localtime(mid).tm_gmtoff == prev:
                lo = mid
            else:
                hi = mid
        if hi % 60 == 0:
            out.append(hi)
        prev = cur
    return out


class TestTheLookupFindsWhatTheWalkFound(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.api = _fresh_api()

    def zones(self):
        usable = [_Zone(z) for z in ZONES if _zone_installed(z)]
        self.assertTrue(any(z.name == 'UTC' for z in usable))
        return usable

    def test_every_zone_that_is_installed_is_asked(self):
        # a gate that looks at nothing passes: the next tests say how many zones they actually used
        names = [z.name for z in self.zones()]
        self.assertGreaterEqual(len(names), 1)
        self.assertEqual(len(set(names)), len(names))

    def test_matches_equals_the_reference_for_random_expressions_and_moments(self):
        api = self.api
        rnd = random.Random(2802)
        base = int(datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc).timestamp())
        hits = total = 0
        for zone in self.zones():
            with zone:
                for _ in range(450):
                    ts = (base + rnd.randint(0, 400 * 86400)) // 60 * 60 + rnd.choice([0, 0, 0, 17, 59])      # any second of the minute
                    cron = cron_accepting(rnd, api, ts)
                    want = reference_matches(api, cron, ts)
                    self.assertEqual(api._cron_matches(cron, ts), want, '%s: %r at %d' % (zone.name, cron, ts))
                    # a moment next to it, which most of them do not match
                    ts2 = ts + rnd.choice([-3600, -60, 60, 3600, 86400])
                    self.assertEqual(api._cron_matches(cron, ts2), reference_matches(api, cron, ts2), '%s: %r at %d' % (zone.name, cron, ts2))
                    total += 2
                    hits += want
        self.assertGreater(total, 800)
        self.assertGreater(hits, total // 5, 'too few expressions matched for the comparison to mean much (%d of %d)' % (hits, total))
        self.assertLess(hits, total * 9 // 10, 'nearly all of them matched: the expressions are too wide to tell a wrong lookup (%d of %d)' % (hits, total))

    def test_next_run_equals_the_walk_for_random_expressions(self):
        api = self.api
        rnd = random.Random(802)
        base = int(datetime.datetime(2026, 11, 26, 17, 3, 41, tzinfo=datetime.timezone.utc).timestamp())
        asked = found = 0
        for zone in self.zones():
            with zone:
                for _ in range(28):
                    after = base + rnd.randint(0, 400 * 86400)
                    horizon = rnd.choice([1, 2, 3, 3, 7])
                    target = after + rnd.randint(60, horizon * 86400)           # the expression is built to accept a moment inside the horizon
                    cron = cron_accepting(rnd, api, target, miss=0.1)
                    want = reference_next(api, cron, after, horizon)
                    got = api._cron_next(cron, after, horizon)
                    asked += 1
                    found += want is not None
                    self.assertEqual(got, want, '%s: %r after %d (horizon %d)' % (zone.name, cron, after, horizon))
        self.assertGreater(asked, 100)
        self.assertGreater(found, asked // 3, 'too few expressions had a next run for the comparison to mean much (%d of %d)' % (found, asked))

    def test_crons_built_from_each_change_of_the_clock_find_the_same_minute(self):
        api = self.api
        asked = changes = 0
        for name in CHANGE_ZONES:
            if not _zone_installed(name):
                continue
            with _Zone(name):
                found = []
                for start in (datetime.datetime(2026, 1, 1), datetime.datetime(2026, 7, 1)):
                    found += transitions(int(start.replace(tzinfo=datetime.timezone.utc).timestamp()), 190 * 24)
                for tr in sorted(set(found)):
                    changes += 1
                    before, after_ = time.localtime(tr - 60), time.localtime(tr)          # the last minute on the old clock, the first on the new
                    hours = sorted({(before.tm_hour - 1) % 24, before.tm_hour, after_.tm_hour, (after_.tm_hour + 1) % 24})
                    minutes = sorted({0, before.tm_min, after_.tm_min, 59, (after_.tm_min + 5) % 60})
                    crons = ['%d %d * * *' % (m, h) for h in hours for m in minutes] + ['* %d * * *' % h for h in hours]
                    for start_at in (tr - 125 * 60 + 30, tr - 65 * 60 + 30, tr - 31 * 60 + 30, tr - 60 + 30, tr + 30, tr + 50 * 60 + 30):
                        for cron in crons:
                            asked += 1
                            self.assertEqual(api._cron_next(cron, start_at, 1), reference_next(api, cron, start_at, 1),
                                             '%s: %r after %d (the clock changes at %d)' % (name, cron, start_at, tr))
        if any(_zone_installed(n) for n in CHANGE_ZONES):
            self.assertGreaterEqual(changes, 4, 'no change of the clock was found: the test measured nothing')
            self.assertGreater(asked, 200)

    def test_an_hour_that_starts_part_way_through_a_skipped_span_is_not_skipped(self):
        """The case that the first version of the lookup got wrong: it jumped to the next full hour, and in Pacific/Chatham the hour after the change (03:45 CHADT)
        starts 45 minutes into the span it jumped over, so "50 3 * * *" was found a day late."""
        api = self.api
        if not _zone_installed('Pacific/Chatham'):
            self.skipTest('no zone information for Pacific/Chatham on this machine')
        with _Zone('Pacific/Chatham'):
            after = int(time.mktime((2026, 9, 27, 1, 0, 0, 0, 0, -1)))        # 01:00 local on the day summer time starts (02:45 becomes 03:45)
            got = api._cron_next('50 3 * * *', after, 3)
            self.assertIsNotNone(got)
            local = time.localtime(got)
            self.assertEqual((local.tm_mday, local.tm_hour, local.tm_min), (27, 3, 50), 'the next run is on the day of the change, five minutes after it')
            self.assertEqual(got, reference_next(api, '50 3 * * *', after, 3))
        # Lord Howe moves its clock by 30 minutes, so the hour after the change also starts part-way through the span
        if _zone_installed('Australia/Lord_Howe'):
            with _Zone('Australia/Lord_Howe'):
                after = int(time.mktime((2026, 10, 4, 0, 0, 0, 0, 0, -1)))
                self.assertEqual(api._cron_next('45 2 * * *', after, 3), reference_next(api, '45 2 * * *', after, 3))

    def test_the_field_matcher_is_not_asked_once_per_minute(self):
        api = self.api
        cron = '0 0 31 12 *'                       # 31 December, midnight: about 34 days away, so the walk covers most of its 45 days
        now = int(datetime.datetime(2026, 11, 27, 12, 0, 0).timestamp())
        api._cron_spec.cache_clear()
        with _Counted(api, '_cron_field_match') as first:
            got = api._cron_next(cron, now, 45)
        with _Counted(api, '_cron_field_match') as second:
            again = api._cron_next(cron, now, 45)
        self.assertIsNotNone(got)
        self.assertEqual(got, again)
        # building the sets asks about each value of each field once (60 + 24 + 31 + 12 + 8); a second call asks nothing
        self.assertLessEqual(first.calls, 200, 'the sets were built with %d questions' % first.calls)
        self.assertEqual(second.calls, 0, 'a second call asked the matcher %d times: the sets were not kept' % second.calls)
        # the control: the walk as it was asked the matcher at most minutes of the 34 days, which is what this count would be if the lookup were gone
        with _Counted(api, '_cron_field_match') as old:
            self.assertEqual(reference_next(api, cron, now, 45), got)
        self.assertGreater(old.calls, 30000, 'the reference walk asked %d times: the measure cannot see the difference' % old.calls)

    def test_a_schedule_that_never_comes_ends_quickly_and_with_none(self):
        api = self.api
        now = int(time.time())
        calls = []

        class Counting(datetime.datetime):
            @classmethod
            def fromtimestamp(cls, ts, tz=None):
                calls.append(ts)
                return super().fromtimestamp(ts, tz)

        orig = datetime.datetime
        datetime.datetime = Counting
        try:
            self.assertIsNone(api._cron_next('0 0 31 2 *', now, 45))       # the 31st of February
        finally:
            datetime.datetime = orig
        # 45 days is 64,800 minutes; by the hour it is about 1,100 looks (the walk as it was made all 64,800)
        self.assertLess(len(calls), 2500, 'the walk looked at %d moments' % len(calls))
        self.assertIs(datetime.datetime, orig)

    def test_a_field_that_accepts_nothing_is_answered_without_walking(self):
        api = self.api
        calls = []
        orig = datetime.datetime

        class Counting(datetime.datetime):
            @classmethod
            def fromtimestamp(cls, ts, tz=None):
                calls.append(ts)
                return super().fromtimestamp(ts, tz)

        crons = ('99 * * * *', '* 25 * * *', '* * 0 * *', '* * * 13 *', '* * * * 9', '* * * * *foo')
        now = int(time.time())
        datetime.datetime = Counting
        try:
            for cron in crons:
                self.assertIsNone(api._cron_next(cron, now, 45), cron)
        finally:
            datetime.datetime = orig
        self.assertEqual(len(calls), 0, 'a field that accepts nothing was still walked: %d looks' % len(calls))
        for cron in crons:                                           # and the walk as it was reaches the same answer, after a day of looking at every minute
            self.assertIsNone(reference_next(api, cron, now, 1), cron)

    def test_an_expression_is_turned_into_its_values_once(self):
        api = self.api
        api._cron_spec.cache_clear()
        a = api._cron_spec('*/15 3 * * MON-FRI')
        b = api._cron_spec('*/15 3 * * MON-FRI')
        self.assertIs(a, b)
        self.assertEqual(api._cron_spec.cache_info().hits, 1)
        minutes, hours, days, months, weekdays = a
        self.assertEqual(sorted(minutes), [0, 15, 30, 45])
        self.assertEqual(sorted(hours), [3])
        self.assertEqual(len(days), 31)
        self.assertEqual(len(months), 12)
        self.assertEqual(weekdays, (False, True, True, True, True, True, False))
        self.assertIsNone(api._cron_spec('* * *'))
        self.assertIsNone(api._cron_spec(''))

    def test_sunday_is_both_zero_and_seven(self):
        api = self.api
        self.assertEqual(api._cron_spec('0 3 * * 7')[4], api._cron_spec('0 3 * * 0')[4])
        self.assertTrue(api._cron_spec('0 3 * * 7')[4][0])

    def test_a_value_that_is_not_text_is_no_schedule(self):
        api = self.api
        self.assertIsNone(api._cron_next(None, int(time.time()), 3))
        self.assertIsNone(api._cron_next(['* * * * *'], int(time.time()), 3))
        self.assertFalse(api._cron_match('* * *', int(time.time())))
        self.assertTrue(api._cron_match('* * * * *', int(time.time())))
        with self.assertRaises(Exception):
            api._cron_matches(None, int(time.time()))        # as before: a caller that can be handed a non-text value catches this


if __name__ == '__main__':
    unittest.main()
