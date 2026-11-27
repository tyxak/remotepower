#!/usr/bin/env python3
"""8.0.2: the headline numbers a caller reads (the fleet health score and its grade, the open items by severity, the framework compliance scores) are those of the hosts the caller may see.

Three places cut the fleet health roll-up down to a caller's hosts, and each kept something of the whole installation. `GET /api/fleet/health` and the health block of `GET /api/home` recomputed the
score and the host count and left the grade and the severity counts as they were: a tenant whose own host scored 100 read the grade "fair" and the operator's 18 open warnings. A session scrape of
`GET /api/metrics` cut the host rows down and printed the whole installation's score, its open items and its framework compliance scores (the scores came from the whole fleet's facts, with the operator's
TLS and DMARC monitors in them). One helper cuts the roll-up down now (`_health_for_hosts`: rows, mean score, the grade of that mean, host count and the caller's own digest counts), and the framework
scores of a session scrape are built over the caller's view, as the compliance page builds them.

What this holds, with real sessions and keys through the real route table (`tests/real_stack.py`): the operator has six hosts with open items and a firewall that is off, the tenant's own host is clean.

* the operator reads the figures of its nine hosts (the control: a caller that reads nothing of it is not a blind instrument);
* for every caller the four routes that carry the open-item counts agree (`/api/attention`, `/api/fleet/health`, `/api/home`, the scrape), and so do the three that carry the score;
* a tenant with a clean host reads 100, "good" and no open item; a tenant with no host reads no score, in the pages and in the scrape (and the scrape stays readable);
* the framework scores of the scrape are the ones of the compliance page, for every caller;
* the ratchet: every function of the server that calls `_fleet_health()` is one that cuts it down to the caller, or is listed with the reason (a sweep, a status token, a push), and the headline is
  worked out in one place.
"""
import ast
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_CGI = real_stack.CGI

_DRIVER = r'''
import re
devs = get('DEVICES_FILE')
for did, d in devs.items():
    d.setdefault('sysinfo', {})['firewall'] = {'active': did == 'acme1', 'backend': 'nft'}
for i in range(6):
    devs['opx%d' % i] = {'name': 'op-extra-%d' % i, 'hostname': 'op-extra-%d' % i, 'group': 'prod', 'os': 'Debian 12', 'last_seen': now, 'monitored': True,
                         'sysinfo': {'firewall': {'active': False}, 'failed_units': ['a.service', 'b.service'], 'reboot_required': True,
                                     'packages': {'upgradable': 120, 'security_updates': 40}}}
put('DEVICES_FILE', devs)
add_key('SKEY', 'svc', scope={'type': 'groups', 'values': ['dev']})
who = {'operator': SESS['admin'], 'operator_viewer': SESS['vera'], 'tenant_admin': SESS['alice'], 'tenant_viewer': SESS['vic'], 'other_tenant_admin': SESS['bob'],
       'scoped_key': 'SKEY', 'scoped_role': SESS['rita']}


def scrape(tok):
    api._LOAD_CACHE.clear()
    r = client.open('/api/metrics', method='GET', headers={'X-Token': tok}, environ_overrides={'REMOTE_ADDR': '203.0.113.5'})
    return r.status_code, r.get_data(as_text=True)


res = {}
for name, tok in who.items():
    r = {}
    st, b = call('GET', '/api/fleet/health', tok)
    r['fleet'] = {k: (b or {}).get(k) for k in ('score', 'grade', 'counts', 'total_devices')}
    st, b = call('GET', '/api/home', tok)
    r['home'] = {k: ((b or {}).get('health') or {}).get(k) for k in ('score', 'grade', 'counts', 'total_devices')}
    st, b = call('GET', '/api/attention', tok)
    r['att'] = (b or {}).get('counts')
    st, b = call('GET', '/api/compliance', tok)
    r['comp'] = {fw: v.get('score') for fw, v in ((b or {}).get('frameworks') or {}).items()}
    st, text = scrape(tok)
    r['scrape_status'] = st
    r['scrape_has_none'] = bool(re.search(r'\bNone\b', text))
    m = re.search(r'^remotepower_fleet_health_score (\S+)$', text, re.M)
    r['scrape_score'] = float(m.group(1)) if m else None
    r['scrape_att'] = {sev: int(float(v)) for sev, v in re.findall(r'^remotepower_attention_items\{severity="(\w+)"\} (\S+)$', text, re.M)}
    r['scrape_comp'] = {fw: float(v) for fw, v in re.findall(r'^remotepower_compliance_framework_score\{framework="(\w+)"\} (\S+)$', text, re.M)}
    res[name] = r
out['res'] = res
'''

_LIMITED = ('tenant_admin', 'tenant_viewer', 'other_tenant_admin', 'scoped_key')


def _grade(score, good=90, fair=70, poor=40):
    if score is None:
        return None
    return 'good' if score >= good else 'fair' if score >= fair else 'poor' if score >= poor else 'critical'


class TestTheHeadlineNumbersAreTheCallersOwn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = real_stack.run(_DRIVER)['res']

    def test_the_instrument_sees_the_operators_problems(self):
        """Control: the operator reads nine hosts and the open items of the six that have problems, so a caller that reads none of it is not looking through a blind instrument."""
        r = self.res['operator']
        self.assertEqual(r['fleet']['total_devices'], 9)
        self.assertLess(r['fleet']['score'], 100)
        self.assertGreater(sum((r['att'] or {}).values()), 0)
        self.assertEqual(r['scrape_status'], 200)

    def test_the_routes_that_carry_the_open_item_counts_agree_for_every_caller(self):
        for who, r in self.res.items():
            for route in ('fleet', 'home'):
                self.assertEqual(r[route]['counts'], r['att'], (who, route, 'the health roll-up counts items the attention page does not give this caller'))
            for sev, n in (r['att'] or {}).items():
                self.assertEqual(r['scrape_att'].get(sev, 0), n, (who, sev, 'the scrape'))

    def test_the_routes_that_carry_the_score_agree_for_every_caller(self):
        for who, r in self.res.items():
            self.assertEqual(r['fleet']['score'], r['home']['score'], who)
            self.assertEqual(r['scrape_score'], None if r['fleet']['score'] is None else float(r['fleet']['score']), (who, 'the scrape'))
            self.assertEqual(r['fleet']['total_devices'], r['home']['total_devices'], who)

    def test_the_grade_is_the_grade_of_the_callers_own_score(self):
        for who, r in self.res.items():
            for route in ('fleet', 'home'):
                self.assertEqual(r[route]['grade'], _grade(r[route]['score']), (who, route, 'the grade is the whole installation\'s'))

    def test_a_tenant_with_a_clean_host_reads_a_clean_bill(self):
        for who in ('tenant_admin', 'tenant_viewer'):
            r = self.res[who]
            self.assertEqual((r['fleet']['score'], r['fleet']['grade'], r['fleet']['total_devices']), (100, 'good', 1), who)
            self.assertEqual(r['fleet']['counts'], {'critical': 0, 'warning': 0, 'info': 0}, who)
            self.assertEqual(sum(r['scrape_att'].values()), 0, who)

    def test_a_tenant_with_no_host_reads_no_score_and_a_readable_scrape(self):
        r = self.res['other_tenant_admin']
        self.assertEqual((r['fleet']['score'], r['fleet']['grade'], r['fleet']['total_devices']), (None, None, 0))
        self.assertIsNone(r['scrape_score'])
        for who, r in self.res.items():
            self.assertFalse(r['scrape_has_none'], (who, 'the scrape carries the word None'))

    def test_the_framework_scores_of_the_scrape_are_the_ones_of_the_compliance_page(self):
        for who, r in self.res.items():
            self.assertTrue(r['comp'], who)
            for fw, score in r['comp'].items():
                self.assertAlmostEqual(r['scrape_comp'].get(fw, -1), float(score), places=1, msg=(who, fw, 'the scrape and the page disagree about this caller'))

    def test_a_limited_callers_scores_are_not_the_operators(self):
        """The operator's firewall control fails (six hosts without one); the tenant's own host has one."""
        op = self.res['operator']['scrape_comp']
        for who in ('tenant_admin', 'tenant_viewer'):
            self.assertNotEqual(self.res[who]['scrape_comp'], op, who)
            self.assertGreater(self.res[who]['scrape_comp']['pci'], op['pci'], who)


# ── the ratchet ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

# every function that calls `_fleet_health()`, and why it may
CUTS_IT_DOWN = {
    ('api.py', '_fleet_health_for_caller'): 'the helper: `_health_for_hosts` over the hosts the caller may see',
    ('api.py', '_build_metrics_ctx'): 'builds the scrape context for the machine scrape too; a session scrape goes through `_metrics_scope_ctx`, which calls `_health_for_hosts`',
    ('api.py', 'handle_home'): 'embeds the roll-up and replaces it with `_fleet_health_for_caller()` for a caller with a scope or a tenant',
    ('reports_handlers.py', '_build_fleet_report'): 'recomputes the roll-up over `site_ids`, which is the caller\'s view as soon as the caller is limited',
}
LISTED = {
    ('api.py', '_otlp_fleet_gauges'): 'the metrics push to the operator\'s own collector: instance-wide, no caller',
    ('api.py', '_maybe_sample_health'): 'the daily sampler: instance-wide, no caller (the series are cut down by `_fleet_series_for_caller`)',
    ('api.py', '_check_health_webhooks'): 'a sweep that fires the operator\'s webhooks: no caller',
    ('api.py', 'handle_public_status'): 'the status page the operator chose to publish',
    ('api.py', 'handle_ha_bridge'): 'authenticated by the status token, which is the installation\'s',
    ('provisioning_handlers.py', '_rollout_advance'): 'the rollout tick: a server-started job that looks up scores by host id',
}


def fleet_health_callers():
    out = {}
    for p in sorted(_CGI.glob('*.py')):
        try:
            tree = ast.parse(p.read_text(encoding='utf-8'))
        except SyntaxError:
            continue
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for n in ast.walk(fn):
                if isinstance(n, ast.Call):
                    f = n.func
                    nm = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else '')
                    if nm == '_fleet_health':
                        out.setdefault((p.name, fn.name), set()).add(nm)
    return out


class TestEveryCallerOfTheFleetHealthIsClassified(unittest.TestCase):
    def test_every_caller_has_a_decision(self):
        callers = fleet_health_callers()
        undecided = sorted(k for k in callers if k not in CUTS_IT_DOWN and k not in LISTED)
        print('\nfunctions that call _fleet_health(): %d, %d cut it down to the caller, %d listed with a reason' % (
            len(callers), len([k for k in callers if k in CUTS_IT_DOWN]), len([k for k in callers if k in LISTED])), file=sys.stderr)
        self.assertEqual(undecided, [], 'a function calls _fleet_health(), whose headline is the whole installation\'s: it must go through `_fleet_health_for_caller` / `_health_for_hosts` '
                                        'for a caller, or be listed here with the reason')
        for k in list(CUTS_IT_DOWN) + list(LISTED):
            self.assertIn(k, callers, f'{k} no longer calls _fleet_health(): remove it from the list')

    def test_the_callers_that_cut_it_down_name_the_helper(self):
        src = (_CGI / 'api.py').read_text(encoding='utf-8')
        tree = ast.parse(src)
        fns = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef)}
        names = lambda fn: {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)}  # noqa: E731
        self.assertIn('_health_for_hosts', names(fns['_fleet_health_for_caller']))
        self.assertIn('_health_for_hosts', names(fns['_metrics_scope_ctx']))
        self.assertIn('_fleet_health_for_caller', names(fns['handle_home']))
        self.assertIn('_fleet_health_for_caller', names(fns['handle_fleet_health']))
        self.assertIn('_metrics_scope_ctx', names(fns['_build_metrics_ctx']))
        rep = ast.parse((_CGI / 'reports_handlers.py').read_text(encoding='utf-8'))
        self.assertIn('site_ids', {n.id for f in ast.walk(rep) if isinstance(f, ast.FunctionDef) and f.name == '_build_fleet_report' for n in ast.walk(f) if isinstance(n, ast.Name)})

    def test_the_headline_is_worked_out_in_two_places_only(self):
        """`_fleet_health` makes the whole installation's headline (score, grade, host count), `_health_for_hosts` cuts it down: a third function that builds the same three is a third copy to forget."""
        holders = set()
        for p in sorted(_CGI.glob('*.py')):
            for fn in ast.walk(ast.parse(p.read_text(encoding='utf-8'))):
                if isinstance(fn, ast.FunctionDef):
                    keys = {n.value for n in ast.walk(fn) if isinstance(n, ast.Constant) and isinstance(n.value, str)}
                    if {'total_devices', 'grade', 'score'} <= keys:
                        holders.add((p.name, fn.name))
        self.assertEqual(sorted(holders), [('api.py', '_fleet_health'), ('api.py', '_health_for_hosts')])

    def test_the_survey_finds_a_planted_caller(self):
        tree = ast.parse('def handle_x():\n    h = A._fleet_health()\n    return h\n')
        found = {fn.name for fn in ast.walk(tree) if isinstance(fn, ast.FunctionDef)
                 for n in ast.walk(fn) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == '_fleet_health'}
        self.assertEqual(found, {'handle_x'})


if __name__ == '__main__':
    unittest.main()
