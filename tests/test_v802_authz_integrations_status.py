#!/usr/bin/env python3
"""8.0.2: the stored result of an integration poll reaches a reader through the same whitelist and the same sanitizer on every route.

`GET /api/integrations` copies a short list of fields out of the last poll result of an instance and sanitizes the ones that come from a remote service (the user and address of a WordPress login, the
top lists of a DNS blocker). `GET /api/integrations/status` answered `require_auth` with the stored result as it was written, history included: the WordPress `recent_logins` with whatever the remote
log held (user names, addresses, any other field), the EDR `edr_hosts` (up to 1,000 host names of the endpoints that product covers), and every key a connector returns. Any signed-in role of the
organisation that runs the installation read them (a tenant's users are refused the whole /api/integrations prefix), a role limited to some hosts and a read-only key included.

What this holds, with real sessions and keys through the real route table (`tests/real_stack.py`):

* the status route gives a result the fields the list gives (status, detail, check time, version, the numbers), the PBS datastores with the fields its card reads and no other, and the three lists through the
  one sanitizer: a WordPress login is five fields, an address that is not an address is empty, a field a remote log added is gone, and nothing else a connector returned (the EDR host names, a path) is in the answer;
* an administrator, a viewer, a role limited to a group and a read-only key limited to a group read the same, and the list route and the status route say the same about a login;
* a tenant's users are still refused (the prefix is a route of the operator organisation);
* the ratchet: every function that reads the stored results either projects them through the two helpers, builds its own whitelist (the host card), or is a sweep, and the test prints the ratio.
"""
import ast
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_CGI = real_stack.CGI

_DRIVER = r'''
put('CONFIG_FILE', dict(get('CONFIG_FILE') or {}, last_integrations_run=now + 10 ** 6,        # the sweep that polls the instances runs from every request: held off, so that the stored results stay what this seeds
                      integrations=[
    {'id': 'wp1', 'label': 'Blog', 'type': 'wordpress', 'url': 'https://blog.example.com', 'enabled': True},
    {'id': 'edr1', 'label': 'EDR', 'type': 'crowdstrike', 'url': 'https://edr.example.com', 'enabled': True},
    {'id': 'pbs1', 'label': 'Backups', 'type': 'pbs', 'url': 'https://pbs.example.com:8007', 'enabled': True}]))
put('INTEG_STATE_FILE', {
    'latest': {
        'wp1': {'id': 'wp1', 'label': 'Blog', 'type': 'wordpress', 'status': 'ok', 'detail': 'fine', 'checked': now, 'version': '6.5', 'metrics': {'plugins': 3},
                'recent_logins': [
                    {'user': 'alice@example.com', 'ip': '198.51.100.7', 'ts': now, 'country': 'Sweden', 'country_code': 'SE', 'session_token': 'LEAK-SESSION-TOKEN', 'agent': 'LEAK-AGENT'},
                    {'user': 'bob', 'ip': 'not-an-ip<script>', 'ts': 'x'}],
                'top_blocked': [{'name': 'ads.example.net', 'count': 4}]},
        'edr1': {'id': 'edr1', 'label': 'EDR', 'type': 'crowdstrike', 'status': 'ok', 'detail': '5 hosts', 'checked': now, 'version': '', 'metrics': {'hosts': 5},
                 'edr_hosts': [{'hostname': 'EDRHOST-%d' % i, 'agent_version': '7.1', 'last_seen': now, 'status': 'normal'} for i in range(5)]},
        'pbs1': {'id': 'pbs1', 'label': 'Backups', 'type': 'pbs', 'status': 'warn', 'detail': '1 datastores', 'checked': now, 'version': '3.2', 'metrics': {'datastores': 1, 'fullest_pct': 83.0},
                 'datastores': [{'name': 'main', 'used_pct': 83.0, 'total_gb': 100.0, 'avail_gb': 17.0, 'dedup': 2.5, 'full_eta': now + 86400, 'error': 'x', 'mounted': False, 'bad_chunks': 2,
                                 'internal_path': '/srv/LEAK-PATH'}]}},
    'history': {'wp1': [{'ts': now, 'status': 'ok', 'detail': 'fine'}], 'pbs1': [{'ts': now, 'status': 'warn', 'detail': '1 datastores'}]}})
add_key('SVIEW', 'viewbot', role='viewer', scope={'type': 'groups', 'values': ['prod']})
who = {'admin': SESS['admin'], 'viewer': SESS['vera'], 'scoped_role': SESS['rita'], 'scoped_viewer_key': 'SVIEW', 'tenant_admin': SESS['alice'], 'tenant_viewer': SESS['vic']}
res = {}
for name, tok in who.items():
    st, b = call('GET', '/api/integrations/status', tok)
    raw = json.dumps(b)
    r = {'status': st, 'leaks': [m for m in ('EDRHOST', 'LEAK-SESSION-TOKEN', 'LEAK-AGENT', 'LEAK-PATH', 'edr_hosts', 'script') if m in raw]}
    if st == 200:
        latest = b.get('latest') or {}
        r['keys'] = sorted(latest)
        r['wp_logins'] = (latest.get('wp1') or {}).get('recent_logins')
        r['wp_fields'] = sorted(k for k in (latest.get('wp1') or {}))
        r['edr_fields'] = sorted(k for k in (latest.get('edr1') or {}))
        r['pbs_ds'] = (latest.get('pbs1') or {}).get('datastores')
        r['pbs_version'] = (latest.get('pbs1') or {}).get('version')
        r['history_keys'] = sorted((b.get('history') or {}))
    st2, lst = call('GET', '/api/integrations', tok)
    if st2 == 200:
        row = next((i for i in lst.get('integrations', []) if i.get('id') == 'wp1'), {})
        r['list_logins'] = row.get('last_recent_logins')
        r['list_top_blocked'] = row.get('last_top_blocked')
    res[name] = r
out['res'] = res
'''

_READERS = ('admin', 'viewer', 'scoped_role', 'scoped_viewer_key')


class TestTheStatusRouteGivesWhatTheListGives(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = real_stack.run(_DRIVER)['res']

    def test_nothing_a_connector_returned_beyond_the_whitelist_is_in_the_answer(self):
        for who in _READERS:
            r = self.res[who]
            self.assertEqual(r['status'], 200, who)
            self.assertEqual(r['leaks'], [], who)
            self.assertEqual(r['edr_fields'], ['checked', 'detail', 'id', 'label', 'metrics', 'status', 'type', 'version'], who)

    def test_the_logins_are_the_sanitized_five_fields_and_the_list_says_the_same(self):
        for who in _READERS:
            r = self.res[who]
            first, second = r['wp_logins']
            self.assertEqual(sorted(first), ['country', 'country_code', 'ip', 'ts', 'user'], who)
            self.assertEqual(first['ip'], '198.51.100.7')
            self.assertEqual(second['ip'], '', 'an address that is not one is empty')
            self.assertEqual(r['wp_logins'], r['list_logins'], who + ': one sanitizer for both routes')
            self.assertEqual(r['list_top_blocked'], [{'name': 'ads.example.net', 'count': 4}])

    def test_the_pbs_card_still_gets_its_datastores_and_nothing_else_of_them(self):
        for who in _READERS:
            ds = self.res[who]['pbs_ds']
            self.assertEqual(len(ds), 1, who)
            self.assertEqual(sorted(ds[0]), ['avail_gb', 'bad_chunks', 'dedup', 'error', 'full_eta', 'mounted', 'name', 'total_gb', 'used_pct'], who)
            self.assertEqual(self.res[who]['pbs_version'], '3.2')

    def test_the_history_and_the_three_instances_are_there(self):
        for who in _READERS:
            self.assertEqual(self.res[who]['keys'], ['edr1', 'pbs1', 'wp1'], who)
            self.assertEqual(self.res[who]['history_keys'], ['pbs1', 'wp1'], who)

    def test_a_tenants_users_are_refused_as_before(self):
        for who in ('tenant_admin', 'tenant_viewer'):
            self.assertEqual(self.res[who]['status'], 403, who)


# ── the ratchet ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

PROJECTIONS = {'_integration_result_public', '_integration_result_extras'}
EXEMPT = {
    '_persist_integration_results': 'the sweep that writes the results; it answers no caller',
    'run_integrations_if_due': 'the cadence that polls and persists; it answers no caller',
    'handle_device_integrations': 'builds its own whitelist for the host card: status, detail, the check time, the scalar metrics and the series, never a list a remote service filled',
    '_dashboard_extra_widgets': 'the numbers of the Home widgets for the instances of the operator organisation, read as counts and states',
    '_edr_covered_map': 'maps the hosts of the caller that an EDR instance covers; it joins the EDR names to the caller\'s own hosts and returns nothing else of the result',
    '_rag_build_corpus': 'the assistant\'s index is built for the whole installation and is answered to a caller who reads the whole installation only',
    '_rag_source_files': 'the files whose change makes the index stale; it reads no result',
}


def _names(node):
    out = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            out.add(n.id)
        elif isinstance(n, ast.Attribute):
            out.add(n.attr)
    return out


def readers(sources=None):
    """{function: (projects through a helper)} for every function that names the store of the poll results."""
    if sources is None:
        sources = {p.name: p.read_text(encoding='utf-8') for p in sorted(_CGI.glob('*.py'))}
    out = {}
    for fname, text in sources.items():
        for fn in ast.walk(ast.parse(text)):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and 'INTEG_STATE_FILE' in _names(fn):
                out[fn.name] = bool(PROJECTIONS & _names(fn))
    return out


class TestEveryReaderOfThePollResultsProjectsThemOrIsListed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pop = readers()

    def test_the_survey_looked_at_the_code(self):
        self.assertGreaterEqual(len(self.pop), 8, sorted(self.pop))
        for known in ('handle_integrations_list', 'handle_integrations_status', 'handle_device_integrations', '_persist_integration_results'):
            self.assertIn(known, self.pop)

    def test_every_reader_projects_or_is_listed(self):
        silent = sorted(n for n, projects in self.pop.items() if not projects and n not in EXEMPT)
        print('\nreaders of the stored poll results: %d, %d project them through the helpers, %d are listed with a reason' % (
            len(self.pop), sum(1 for v in self.pop.values() if v), len(EXEMPT)), file=sys.stderr)
        self.assertEqual(silent, [], 'a function reads the stored results of the integrations and neither projects them through `_integration_result_public` / `_integration_result_extras` nor is '
                                     'listed: it would hand a remote service\'s own fields to a reader. Project them, or list the function with the reason.')

    def test_the_listed_readers_still_exist_and_do_not_project(self):
        stale = sorted(n for n in EXEMPT if n not in self.pop)
        self.assertEqual(stale, [], 'listed but no longer reading the results: ' + ', '.join(stale))
        both = sorted(n for n in EXEMPT if self.pop.get(n))
        self.assertEqual(both, [], 'project already, so they need no entry: ' + ', '.join(both))


class TestTheSurveyFindsAPlantedReader(unittest.TestCase):
    def test_a_raw_reader_is_found(self):
        src = 'def handle_x():\n    respond(200, load(INTEG_STATE_FILE))\ndef handle_y():\n    s = load(INTEG_STATE_FILE)\n    return _integration_result_public(s)\n'
        self.assertEqual(readers({'planted.py': src}), {'handle_x': False, 'handle_y': True})


if __name__ == '__main__':
    unittest.main()
