#!/usr/bin/env python3
"""8.0.2: the records of the whole installation (the delivered-report archive and the daily fleet series) are shown only to a caller who reads the whole installation.

`GET /api/report/archive` refused a tenant's administrator and a role or key limited to some hosts, because a stored report is a snapshot of the whole fleet and carries no host to cut
it down by. The evidence pack (`GET /api/report/evidence`) put the same archive index in the pack for every administrator and auditor: a tenant's administrator read the operator's report
entries (id, time, name, site name, sections and the health score of the whole fleet), and the pack's `compliance_history` was the whole installation's series. The same series reached
every signed-in role through four more readers: the health history (`/api/fleet/health/history`), the Home page, the compliance baseline and the `period` block of the fleet report.

What this holds, with real sessions and keys through the real route table in a process of its own (`tests/real_stack.py`, two tenants and a marker in the operator's stores):

* the operator and an administrator key without a scope read everything as before: the archive index in the pack, the stored compliance and health series;
* a tenant's administrator, a tenant's viewer, an administrator key limited to a group and a role limited to a group read none of the operator's markers in any of the six answers;
  the archive index and the compliance series are empty, the pack carries a `limits` note that says so, and the health series is the one the caller's own hosts make (the mean of their
  scores of each day, as the stored one is the mean of all of them) and not the stored one;
* a ratchet by syntax tree over every module in server/cgi-bin: a function that names one of the three stores of the whole installation must ask `_caller_reads_whole_installation`,
  `_archive_scope_guard` or `_fleet_series_for_caller`, or be listed with the reason (the samplers and the writer). It prints the population; the list can only shrink.
"""
import ast
import collections
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_CGI = real_stack.CGI

_DRIVER = r'''
import datetime
def day(n):
    return datetime.datetime.fromtimestamp(now - n * 86400, datetime.timezone.utc).strftime('%Y-%m-%d')
put('REPORT_ARCHIVE_FILE', {'entries': [{'id': 'rpt-op1', 'ts': now - 100, 'kind': 'definition', 'name': 'OPERATORMARK monthly', 'site': 's1',
                                         'site_name': 'Operator Customer Ltd', 'sections': ['cve', 'health'], 'health': 77, 'report': {'x': 1}}]})
# today's sample is in both series, so that the daily samplers leave them as they are
put('COMPLIANCE_HIST_FILE', {'fleet': [{'date': day(40), 'ts': now - 40 * 86400, 'score': 11}, {'date': day(1), 'ts': now - 86400, 'score': 73},
                                       {'date': day(0), 'ts': now, 'score': 74}]})
put('HEALTH_HIST_FILE', {'fleet': [{'date': day(40), 'ts': now - 40 * 86400, 'score': 30, 'grade': 'F'}, {'date': day(1), 'ts': now - 86400, 'score': 71, 'grade': 'C'},
                                   {'date': day(0), 'ts': now, 'score': 72, 'grade': 'C'}],
                         'devices': {'web1': [{'date': day(40), 'ts': now - 40 * 86400, 'score': 20}, {'date': day(1), 'ts': now - 86400, 'score': 60}, {'date': day(0), 'ts': now, 'score': 64}],
                                     'db1': [{'date': day(40), 'ts': now - 40 * 86400, 'score': 20}, {'date': day(1), 'ts': now - 86400, 'score': 62}, {'date': day(0), 'ts': now, 'score': 60}],
                                     'acme1': [{'date': day(40), 'ts': now - 40 * 86400, 'score': 99}, {'date': day(1), 'ts': now - 86400, 'score': 98}, {'date': day(0), 'ts': now, 'score': 97}]}})
add_key('SKEY', 'svc', scope={'type': 'groups', 'values': ['prod']})
add_key('WIDE', 'boss')
who = {'operator': SESS['admin'], 'unscoped_key': 'WIDE', 'tenant_admin': SESS['alice'], 'tenant_viewer': SESS['vic'], 'other_tenant_admin': SESS['bob'],
       'scoped_key': 'SKEY', 'scoped_role': SESS['rita'], 'operator_viewer': SESS['vera']}
MARKS = ('OPERATORMARK', 'Operator Customer Ltd', 'rpt-op1')
paths = {'evidence': '/api/report/evidence?days=90', 'archive': '/api/report/archive', 'archive_entry': '/api/report/archive/rpt-op1', 'fleet': '/api/report/fleet',
         'health_history': '/api/fleet/health/history', 'compliance': '/api/compliance/baseline', 'home': '/api/home'}
res = {}
for name, tok in who.items():
    r = {}
    marks = []
    for key, path in paths.items():
        st, body = call('GET', path, tok)
        raw = json.dumps(body)
        r[key] = st
        marks += [key + ':' + m for m in MARKS if m in raw]
        if key == 'evidence' and isinstance(body, dict):
            r['pack_archive'] = len(body.get('archived_reports') or [])
            r['pack_compliance'] = [x.get('score') for x in (body.get('compliance_history') or [])]
            r['pack_limits'] = bool(body.get('limits'))
            r['pack_period'] = (body.get('posture') or {}).get('period')
        if key == 'fleet' and isinstance(body, dict):
            r['fleet_period'] = body.get('period')
        if key == 'health_history' and isinstance(body, dict):
            r['health_series'] = [x.get('score') for x in (body.get('series') or [])]
            r['health_grades'] = [x.get('grade') for x in (body.get('series') or [])]
        if key == 'compliance' and isinstance(body, dict):
            r['compliance_series'] = [x.get('score') for x in (body.get('history') or [])]
        if key == 'home' and isinstance(body, dict):
            r['home_series'] = [x.get('score') for x in (body.get('health_history') or [])]
    r['markers'] = marks
    res[name] = r
out['res'] = res
# the scheduled report is built by the server itself, with no signed-in user: it keeps the figures of the whole installation
out['scheduled_period'] = api._build_fleet_report().get('period')
'''

_RESTRICTED = ('tenant_admin', 'tenant_viewer', 'other_tenant_admin', 'scoped_key', 'scoped_role', 'operator_viewer')
_WHOLE = ('operator', 'unscoped_key')


class TestTheWholeInstallationRecordsAreNotShownToALimitedCaller(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = real_stack.run(_DRIVER)
        cls.res = cls.out['res']

    def test_the_instrument_sees_the_markers(self):
        """Control: the operator reads the archive entry and the stored series, so a restricted caller that reads none is not a blind instrument."""
        for who in _WHOLE:
            r = self.res[who]
            self.assertTrue(any(m.startswith('evidence:OPERATORMARK') for m in r['markers']), (who, r['markers']))
            self.assertTrue(any(m.startswith('archive:OPERATORMARK') for m in r['markers']), (who, r['markers']))
            self.assertEqual(r['pack_archive'], 1, who)
            self.assertEqual(r['pack_compliance'], [11, 73, 74], who)
            self.assertEqual(r['health_series'], [30, 71, 72], who)
            self.assertEqual(r['compliance_series'], [11, 73, 74], who)
            self.assertEqual(r['home_series'], [30, 71, 72], who)
            self.assertFalse(r['pack_limits'], who)

    def test_no_limited_caller_reads_a_marker_of_the_operator(self):
        for who in _RESTRICTED:
            self.assertEqual(self.res[who]['markers'], [], who)

    def test_the_archive_and_the_compliance_series_are_empty_for_a_limited_caller(self):
        for who in _RESTRICTED:
            r = self.res[who]
            self.assertEqual(r['archive'], 403, who)
            self.assertEqual(r['archive_entry'], 403, who)
            self.assertEqual(r['compliance_series'], [], who)
            if r['evidence'] == 200:
                self.assertEqual(r['pack_archive'], 0, who)
                self.assertEqual(r['pack_compliance'], [], who)
                self.assertTrue(r['pack_limits'], who + ': the pack says what it left out')
        # the two roles that may ask for the pack
        self.assertEqual(self.res['tenant_admin']['evidence'], 200)
        self.assertEqual(self.res['scoped_key']['evidence'], 200)

    def test_the_period_block_holds_no_compliance_figure_of_the_whole_fleet(self):
        for who in _RESTRICTED:
            per = self.res[who]['fleet_period']
            self.assertEqual(per['previous']['compliance_pct'], None, who)
            self.assertEqual(per['delta']['compliance_pct'], None, who)
        for who in _WHOLE:
            per = self.res[who]['fleet_period']
            self.assertEqual(per['previous']['compliance_pct'], 11, who)
            self.assertEqual(per['previous']['health_score'], 30, who)

    def test_the_scheduled_report_has_no_signed_in_user_and_keeps_the_whole_installation(self):
        """The report the server mails on its own schedule is the operator's: no caller limits it, so its deltas are those of the stored series."""
        per = self.out['scheduled_period']
        self.assertEqual(per['previous'], {'health_score': 30, 'compliance_pct': 11})
        self.assertEqual(per['delta'], {'health_score': 42, 'compliance_pct': 63})

    def test_the_health_series_is_the_one_the_callers_own_hosts_make(self):
        """The tenant acme has one host (acme1: 99, 98, 97), the operator's default tenant two (web1 and db1), the key and the role limited to the group prod web1 (and, for the
        key, acme1 of the same group), and the other tenant none. The mean is taken over the hosts that have a sample that day."""
        want = {'tenant_admin': [99, 98, 97], 'tenant_viewer': [99, 98, 97], 'other_tenant_admin': [],
                'scoped_role': [20, 60, 64], 'scoped_key': [60, 79, 80], 'operator_viewer': [20, 61, 62]}
        for who, series in want.items():
            self.assertEqual(self.res[who]['health_series'], series, who)
            self.assertEqual(self.res[who]['home_series'], series, who)
        # the grade is worked out from the mean, as the sampler works out the stored one
        self.assertEqual(len(self.res['tenant_admin']['health_grades']), 3)
        self.assertTrue(all(isinstance(g, str) and g for g in self.res['tenant_admin']['health_grades']))
        # and the headline of the period block moves with the caller's series
        self.assertEqual(self.res['tenant_admin']['fleet_period']['previous']['health_score'], 99)
        self.assertEqual(self.res['scoped_role']['fleet_period']['previous']['health_score'], 20)


# ── the ratchet ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

STORES = ('REPORT_ARCHIVE_FILE', 'COMPLIANCE_HIST_FILE', 'HEALTH_HIST_FILE')
GUARDS = ('_caller_reads_whole_installation', '_archive_scope_guard', '_fleet_series_for_caller')

# (file, function) -> why it may name a store without asking the question
EXEMPT = {
    ('api.py', '_maybe_sample_health'): 'the daily sampler: it writes the series, it does not answer a caller',
    ('api.py', '_maybe_sample_compliance'): 'the daily sampler: it writes the series, it does not answer a caller',
    ('api.py', '_compute_fleet_reliability'): 'reads only the per-host series (`devices`); the readers of its rows keep the hosts the caller may see',
    ('reports_handlers.py', '_archive_report'): 'the writer of the archive (the scheduled report keeps what it sent)',
    ('reports_handlers.py', '_archive_index'): 'the metadata reader of the archive; both callers ask the question first (the second test below holds that)',
}


def _callee(n):
    f = n.func
    return f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else '')


def _mentions(fn, names):
    found = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Name) and n.id in names:
            found.add(n.id)
        elif isinstance(n, ast.Attribute) and n.attr in names:
            found.add(n.attr)
    return found


def survey(sources=None):
    """{(file, function): (stores named, guarded?)} for every function that names one of the stores of the whole installation or calls `_archive_index`."""
    if sources is None:
        sources = {p.name: p.read_text(encoding='utf-8') for p in sorted(_CGI.glob('*.py'))}
    out = {}
    for fname, text in sources.items():
        try:
            tree = ast.parse(text)
        except SyntaxError:
            continue
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            named = _mentions(fn, set(STORES))
            calls = collections.Counter(_callee(n) for n in ast.walk(fn) if isinstance(n, ast.Call))
            if calls.get('_archive_index'):
                named.add('_archive_index()')
            if not named:
                continue
            out[(fname, fn.name)] = (sorted(named), any(g in calls for g in GUARDS))
    return out


class TestEveryReaderOfTheWholeInstallationAsksTheQuestion(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pop = survey()

    def test_the_survey_looked_at_the_code(self):
        """Control: a survey that finds no reader would make the assertions below pass."""
        self.assertGreater(len(self.pop), 8, sorted(self.pop))
        self.assertGreaterEqual(sum(1 for v in self.pop.values() if v[1]), 4, 'readers that ask the question')
        for k in (('api.py', '_maybe_sample_health'), ('reports_handlers.py', 'handle_evidence_pack'), ('api.py', 'handle_fleet_health_history')):
            self.assertIn(k, self.pop, 'the survey must find ' + str(k))

    def test_every_reader_asks_the_question_or_is_listed(self):
        missing = sorted(k for k, (_s, guarded) in self.pop.items() if not guarded and k not in EXEMPT)
        yes = sum(1 for k, (_s, g) in self.pop.items() if g)
        print('\nreaders of the whole installation (archive, compliance and health series): %d, %d ask the question, %d are listed with a reason' % (len(self.pop), yes, len(EXEMPT)),
              file=sys.stderr)
        self.assertEqual(missing, [], 'a function names the report archive or a daily fleet series and does not ask `_caller_reads_whole_installation()` (or use '
                                      '`_fleet_series_for_caller` / `_archive_scope_guard`): a caller limited to part of the fleet would read the whole installation. Ask it, or '
                                      'list the function in EXEMPT with the reason.')

    def test_every_listed_function_is_still_a_reader_that_does_not_ask(self):
        gone = sorted(k for k in EXEMPT if k not in self.pop or self.pop[k][1])
        self.assertEqual(gone, [], 'these functions ask the question now (or are gone): remove them from EXEMPT')

    def test_the_callers_of_the_archive_index_ask_first(self):
        """`_archive_index` is exempt because its callers are not: every function that calls it asks the question itself."""
        callers = {k: v for k, v in self.pop.items() if '_archive_index()' in v[0]}
        self.assertGreaterEqual(len(callers), 2, sorted(callers))
        self.assertEqual(sorted(k for k, v in callers.items() if not v[1]), [])

    def test_every_reason_is_a_sentence(self):
        for k, why in EXEMPT.items():
            self.assertGreater(len(why), 25, k)


class TestTheSurveyFindsAPlantedReader(unittest.TestCase):
    def test_an_unguarded_reader_is_found(self):
        src = 'def handle_x():\n    require_auth()\n    respond(200, load(COMPLIANCE_HIST_FILE))\n'
        self.assertEqual(survey({'planted.py': src}), {('planted.py', 'handle_x'): (['COMPLIANCE_HIST_FILE'], False)})

    def test_a_guarded_reader_and_an_unrelated_one_are_not_a_finding(self):
        src = ('def handle_x():\n    require_auth()\n    if not _caller_reads_whole_installation():\n        respond(403, {})\n    respond(200, load(A.REPORT_ARCHIVE_FILE))\n'
               'def handle_y():\n    respond(200, load(OTHER_FILE))\n')
        pop = survey({'planted.py': src})
        self.assertEqual(pop, {('planted.py', 'handle_x'): (['REPORT_ARCHIVE_FILE'], True)})

    def test_a_caller_of_the_archive_index_is_found(self):
        src = 'def handle_x():\n    respond(200, _archive_index())\n'
        self.assertEqual(survey({'planted.py': src}), {('planted.py', 'handle_x'): (['_archive_index()'], False)})


if __name__ == '__main__':
    unittest.main()
