#!/usr/bin/env python3
"""8.0.2: the operator's saved scripts, its orphaned scripts and its unassigned custom scripts belong to the operator organisation, and no tenant reads, runs or changes them.

A saved script is code that runs as root on the hosts it is sent to, and a body routinely carries credentials and internal host names. A script that the platform operator saves carries
no tenant (`tenant_gate` is null), and so does a script whose author has gone. The library listed such a script to every tenant as `unowned` and let every tenant use it:

* any signed-in user of any tenant listed it, read its body (`GET /api/scripts/<id>`), and saw it in the assistant's executor catalog;
* a tenant's administrator put it in a schedule, a batch run and a rollout of its own hosts, and could EDIT it (the body was overwritten) or delete it: the script is the operator's, and its own
  schedules, rollouts and rules then ran the tenant's text as root on the operator's hosts;
* a custom (check) script that is assigned to no host was "reachable by anyone" for the same reason: the operator's spare scripts were listed and read, body included.

One rule now (`_script_visible_to`): a tenant's script is that tenant's, and a script nobody owns is the operator organisation's (the users of the default tenant). Everyone else gets "not found".

What this holds, with real sessions and keys through the real route table (`tests/real_stack.py`), two tenants and the operator:

* each of list, read, dry-run, edit, delete, the executor catalog, a batch run, a schedule, a rollout (and its rollback script) and the custom-script routes answers the operator's and the orphaned script as
  "not found" to a tenant's administrator and viewer, and the operator's script is not changed or removed by them;
* the operator, and a user of the operator organisation, still see and use them, and a tenant still sees and uses its own;
* the ratchet: every function that names a store of scripts asks the rule, or is listed with the reason (a sweep with no caller, a rule only the operator writes, the export of the whole configuration), and the
  readers of the custom scripts that are not listed never name a body.
"""
import ast
import glob
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_CGI = real_stack.CGI

_DRIVER = r'''
put('SCRIPTS_FILE', {'scripts': [
    {'id': 'op0000000001', 'name': 'operator restart', 'body': 'echo OPERATOR-SCRIPT-SECRET', 'created_by': 'admin', 'created': now, 'tenant_gate': None},
    {'id': 'ac0000000001', 'name': 'acme restart', 'body': 'echo ACME-SCRIPT', 'created_by': 'alice', 'created': now, 'tenant_gate': 'acme'},
    {'id': 'gl0000000001', 'name': 'globex restart', 'body': 'echo GLOBEX-SCRIPT', 'created_by': 'bob', 'created': now, 'tenant_gate': 'globex'},
    {'id': 'or0000000001', 'name': 'orphan', 'body': 'echo ORPHAN-SCRIPT', 'created_by': 'someone-who-left', 'created': now},
]})
put('CUSTOM_SCRIPTS_FILE', {
    'cs-op-unassigned': {'id': 'cs-op-unassigned', 'name': 'operator probe', 'body': 'echo OPERATOR-CUSTOM-SECRET', 'assigned_devices': [], 'created_by': 'admin', 'created_at': now},
    'cs-op-host': {'id': 'cs-op-host', 'name': 'operator probe 2', 'body': 'echo OPERATOR-CUSTOM-2', 'assigned_devices': ['web1'], 'created_by': 'admin', 'created_at': now},
    'cs-acme-spare': {'id': 'cs-acme-spare', 'name': 'acme spare', 'body': 'echo ACME-CUSTOM', 'assigned_devices': [], 'created_by': 'alice', 'created_at': now}})
cfg = get('CONFIG_FILE') or {}
cfg['ai_exec_enabled'] = True
put('CONFIG_FILE', cfg)
MARKS = ('OPERATOR-SCRIPT-SECRET', 'ORPHAN-SCRIPT', 'OPERATOR-CUSTOM-SECRET', 'OPERATOR-CUSTOM-2', 'op0000000001', 'or0000000001', 'cs-op-unassigned', 'cs-op-host')
who = {'operator': SESS['admin'], 'operator_viewer': SESS['vera'], 'tenant_admin': SESS['alice'], 'tenant_viewer': SESS['vic'], 'other_tenant_admin': SESS['bob']}
res = {}
for name, tok in who.items():
    r, marks = {}, []
    for key, path in (('list', '/api/scripts'), ('get_operator', '/api/scripts/op0000000001'), ('get_orphan', '/api/scripts/or0000000001'), ('get_own_acme', '/api/scripts/ac0000000001'),
                      ('custom_list', '/api/custom-scripts'), ('custom_get_operator', '/api/custom-scripts/cs-op-unassigned'), ('custom_get_acme', '/api/custom-scripts/cs-acme-spare'),
                      ('catalog', '/api/ai-exec/catalog')):
        st, b = call('GET', path, tok)
        r[key] = st
        raw = json.dumps(b)
        marks += [key + ':' + m for m in MARKS if m in raw]
        if key == 'list' and isinstance(b, list):
            r['list_ids'] = sorted(x.get('id') for x in b)
        if key == 'custom_list' and isinstance(b, dict):
            r['custom_ids'] = sorted(x.get('id') for x in b.get('scripts', []))
        if key == 'catalog' and isinstance(b, dict):
            r['catalog_ids'] = sorted(x.get('id') for x in (b.get('actions') or b.get('catalog') or []) if str(x.get('id')).startswith('script:'))
    r['markers'] = marks
    res[name] = r
out['res'] = res

# use and change, as the administrator of the tenant acme (its own host acme1) on the operator's and the orphaned script
use = {}
cases = [
    ('dry_run_operator', 'POST', '/api/scripts/op0000000001/dry-run', {}, 'alice'),
    ('edit_operator', 'PUT', '/api/scripts/op0000000001', {'body': 'echo TAKEN-OVER-BY-ACME'}, 'alice'),
    ('delete_operator', 'DELETE', '/api/scripts/op0000000001', None, 'alice'),
    ('delete_orphan', 'DELETE', '/api/scripts/or0000000001', None, 'alice'),
    ('exec_batch_operator', 'POST', '/api/exec/batch', {'script_id': 'op0000000001', 'device_ids': ['acme1']}, 'alice'),
    ('schedule_operator', 'POST', '/api/schedule', {'device_id': 'acme1', 'command': 'script:op0000000001', 'run_at': now + 3600}, 'alice'),
    ('rollout_operator', 'POST', '/api/rollouts', {'name': 'r', 'action': 'script', 'script_id': 'op0000000001', 'rings': [{'name': 'all', 'selector': {'type': 'ids', 'ids': ['acme1']}}]}, 'alice'),
    ('rollout_rollback_operator', 'POST', '/api/rollouts', {'name': 'r', 'action': 'script', 'script_id': 'ac0000000001', 'rollback_script_id': 'op0000000001',
                                                            'rings': [{'name': 'all', 'selector': {'type': 'ids', 'ids': ['acme1']}}]}, 'alice'),
    ('custom_edit_operator', 'PUT', '/api/custom-scripts/cs-op-unassigned', {'body': 'echo TAKEN-OVER-BY-ACME'}, 'alice'),
    ('custom_delete_operator', 'DELETE', '/api/custom-scripts/cs-op-unassigned', None, 'alice'),
    ('viewer_dry_run_operator', 'POST', '/api/scripts/op0000000001/dry-run', {}, 'vic'),
    # what a tenant still does with its own, and what the operator does with its own
    ('exec_batch_own', 'POST', '/api/exec/batch', {'script_id': 'ac0000000001', 'device_ids': ['acme1']}, 'alice'),
    ('edit_own', 'PUT', '/api/scripts/ac0000000001', {'description': 'mine'}, 'alice'),
    ('rollout_own', 'POST', '/api/rollouts', {'name': 'r', 'action': 'script', 'script_id': 'ac0000000001', 'rings': [{'name': 'all', 'selector': {'type': 'ids', 'ids': ['acme1']}}]}, 'alice'),
    ('custom_edit_own', 'PUT', '/api/custom-scripts/cs-acme-spare', {'description': 'mine'}, 'alice'),
    ('operator_edit', 'PUT', '/api/scripts/op0000000001', {'description': 'the operator edits its own'}, 'admin'),
    ('operator_dry_run', 'POST', '/api/scripts/op0000000001/dry-run', {}, 'admin'),
    ('operator_rollout', 'POST', '/api/rollouts', {'name': 'r', 'action': 'script', 'script_id': 'op0000000001', 'rings': [{'name': 'all', 'selector': {'type': 'ids', 'ids': ['web1']}}]}, 'admin'),
]
for key, verb, path, body, who_ in cases:
    st, b = call(verb, path, SESS[who_], body)
    use[key] = [st, (b or {}).get('error') if isinstance(b, dict) else None]
out['use'] = use
out['scripts_after'] = {s['id']: s['body'] for s in (get('SCRIPTS_FILE') or {}).get('scripts', [])}
out['custom_after'] = {k: v.get('body') for k, v in (get('CUSTOM_SCRIPTS_FILE') or {}).items()}
out['schedule_after'] = [j.get('command') for j in ((get('SCHEDULE_FILE') or {}).get('jobs') or [])]
out['rollouts_after'] = [[r.get('created_by'), r.get('script_id')] for r in ((get('ROLLOUTS_FILE') or {}).get('rollouts') or [])]

# what the server runs on its own: a job and a rollout that a tenant made while the operator's script was visible to it
put('CMDS_FILE', {})
put('HISTORY_FILE', {})
for job in ({'id': 'j1', 'device_id': 'acme1', 'command': 'script:op0000000001', 'actor': 'alice', 'device_name': 'acme-one'},
            {'id': 'j2', 'device_id': 'acme1', 'command': 'script:ac0000000001', 'actor': 'alice', 'device_name': 'acme-one'},
            {'id': 'j3', 'device_id': 'web1', 'command': 'script:op0000000001', 'actor': 'admin', 'device_name': 'web-one'}):
    api._fire_schedule_job(job)
out['fired'] = get('CMDS_FILE')
out['history'] = [e.get('command') for e in ((get('HISTORY_FILE') or {}).get('entries') or [])]
put('CMDS_FILE', {})
def _roll(rid, script, who, gate, host):
    return {'id': rid, 'name': rid, 'state': 'running', 'action': 'script', 'script_id': script, 'current_ring': 0, 'created_by': who, 'tenant_gate': gate,
            'rings': [{'name': 'all', 'selector': {'type': 'ids', 'ids': [host]}}], 'rings_state': [{'state': 'pending'}], 'history': []}
put('ROLLOUTS_FILE', {'rollouts': [_roll('r-acme-op', 'op0000000001', 'alice', 'acme', 'acme1'), _roll('r-acme-own', 'ac0000000001', 'alice', 'acme', 'acme1'),
                                    _roll('r-op-op', 'op0000000001', 'admin', None, 'web1')]})
api._rollout_tick()
out['tick_queue'] = get('CMDS_FILE')
out['tick_states'] = {r['id']: r['state'] for r in (get('ROLLOUTS_FILE') or {}).get('rollouts', [])}
out['tick_log'] = {r['id']: [h.get('msg') for h in r.get('history', [])] for r in (get('ROLLOUTS_FILE') or {}).get('rollouts', [])}
'''

_OPERATOR_MARKS = ('OPERATOR-SCRIPT-SECRET', 'ORPHAN-SCRIPT', 'OPERATOR-CUSTOM-SECRET', 'OPERATOR-CUSTOM-2', 'op0000000001', 'or0000000001', 'cs-op-unassigned', 'cs-op-host')


class TestTenantsDoNotUseTheOperatorsScripts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = real_stack.run(_DRIVER)
        cls.res = cls.out['res']
        cls.use = cls.out['use']

    def test_the_instrument_sees_the_markers(self):
        """Control: the operator and a user of the operator organisation read the scripts, so a tenant that reads none is not a blind instrument. The body goes to the operator
        (an administrator); a viewer of the operator organisation reads the record and the lists, and not the text (tests/test_v802_authz_code_text.py)."""
        for who in ('operator', 'operator_viewer'):
            r = self.res[who]
            self.assertEqual((r['get_operator'], r['get_orphan'], r['custom_get_operator']), (200, 200, 200), who)
            self.assertIn('op0000000001', r['list_ids'], who)
            self.assertIn('or0000000001', r['list_ids'], who)
            self.assertIn('script:op0000000001', r['catalog_ids'], who)
        r = self.res['operator']
        self.assertTrue(any(m.startswith('get_operator:OPERATOR-SCRIPT-SECRET') for m in r['markers']), r['markers'])
        self.assertTrue(any(m.startswith('custom_get_operator:OPERATOR-CUSTOM-SECRET') for m in r['markers']), r['markers'])
        r = self.res['operator_viewer']
        self.assertFalse(any('SECRET' in m for m in r['markers']), ('the viewer read a body', r['markers']))

    def test_no_tenant_user_reads_a_marker_of_the_operators(self):
        for who in ('tenant_admin', 'tenant_viewer', 'other_tenant_admin'):
            self.assertEqual(self.res[who]['markers'], [], who)
            for key in ('get_operator', 'get_orphan', 'custom_get_operator'):
                self.assertEqual(self.res[who][key], 404, (who, key))

    def test_a_tenant_sees_its_own_scripts_and_only_those(self):
        self.assertEqual(self.res['tenant_admin']['list_ids'], ['ac0000000001'])
        self.assertEqual(self.res['tenant_viewer']['list_ids'], ['ac0000000001'])
        self.assertEqual(self.res['other_tenant_admin']['list_ids'], ['gl0000000001'])
        self.assertEqual(self.res['tenant_admin']['custom_ids'], ['cs-acme-spare'])
        self.assertEqual(self.res['other_tenant_admin']['custom_ids'], [])
        self.assertEqual(self.res['tenant_admin']['get_own_acme'], 200)
        self.assertEqual(self.res['other_tenant_admin']['get_own_acme'], 404)
        self.assertEqual(self.res['tenant_admin']['custom_get_acme'], 200)
        self.assertEqual(self.res['other_tenant_admin']['custom_get_acme'], 404)

    def test_the_executor_catalog_offers_a_tenant_its_own_scripts_only(self):
        self.assertEqual(self.res['tenant_admin']['catalog_ids'], ['script:ac0000000001'])
        self.assertEqual(self.res['other_tenant_admin']['catalog_ids'], ['script:gl0000000001'])
        self.assertEqual(self.res['operator']['catalog_ids'], ['script:ac0000000001', 'script:gl0000000001', 'script:op0000000001', 'script:or0000000001'])
        self.assertEqual(self.res['operator_viewer']['catalog_ids'], ['script:op0000000001', 'script:or0000000001'])

    def test_a_tenant_administrator_cannot_use_or_change_the_operators_script(self):
        for key in ('dry_run_operator', 'edit_operator', 'delete_operator', 'delete_orphan', 'exec_batch_operator', 'schedule_operator', 'custom_edit_operator',
                    'custom_delete_operator', 'viewer_dry_run_operator'):
            self.assertIn(self.use[key][0], (403, 404), (key, self.use[key]))
        for key in ('rollout_operator', 'rollout_rollback_operator'):
            self.assertEqual(self.use[key][0], 400, (key, self.use[key]))
            self.assertIn('not found', self.use[key][1])
        # nothing was changed, scheduled or started
        self.assertEqual(self.out['scripts_after']['op0000000001'], 'echo OPERATOR-SCRIPT-SECRET')
        self.assertIn('or0000000001', self.out['scripts_after'])
        self.assertEqual(self.out['custom_after']['cs-op-unassigned'], 'echo OPERATOR-CUSTOM-SECRET')
        self.assertEqual(self.out['schedule_after'], [])
        self.assertNotIn(['alice', 'op0000000001'], self.out['rollouts_after'])

    def test_a_job_and_a_rollout_a_tenant_made_before_are_held_to_the_same_rule(self):
        """What the server runs on its own: a scheduled firing and a rollout ring read the script by id with no caller, so the owner of the job (its author's tenant) and the
        tenant a rollout was made for decide. The tenant's own script and the operator's own go on as before."""
        fired = self.out['fired']
        self.assertEqual(fired.get('acme1'), ['exec:echo ACME-SCRIPT'], 'the tenant\'s own script runs, the operator\'s does not')
        self.assertEqual(fired.get('web1'), ['exec:echo OPERATOR-SCRIPT-SECRET'], 'the operator\'s job runs the operator\'s script')
        self.assertEqual(len([c for c in self.out['history'] if 'skipped' in str(c)]), 1, self.out['history'])
        self.assertEqual(self.out['tick_states']['r-acme-op'], 'failed')
        self.assertTrue(any('not available' in m for m in self.out['tick_log']['r-acme-op']), self.out['tick_log'])
        self.assertEqual(self.out['tick_states']['r-acme-own'], 'running')
        self.assertEqual(self.out['tick_queue'].get('acme1'), ['exec:echo ACME-SCRIPT'])
        self.assertEqual(self.out['tick_queue'].get('web1'), ['exec:echo OPERATOR-SCRIPT-SECRET'])

    def test_the_operator_and_a_tenant_still_use_their_own(self):
        for key in ('exec_batch_own', 'edit_own', 'custom_edit_own', 'operator_edit', 'operator_dry_run'):
            self.assertIn(self.use[key][0], (200, 201, 202), (key, self.use[key]))
        self.assertEqual(self.use['rollout_own'][0], 200, self.use['rollout_own'])
        self.assertEqual(self.use['operator_rollout'][0], 200, self.use['operator_rollout'])
        self.assertIn(['alice', 'ac0000000001'], self.out['rollouts_after'])
        self.assertIn(['admin', 'op0000000001'], self.out['rollouts_after'])


# ── the ratchet ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

STORES = {'SCRIPTS_FILE', 'CUSTOM_SCRIPTS_FILE'}
ACCESSORS = {'_load_custom_scripts', '_rollout_script_body'}
ASKS = {'_script_by_id', '_visible_scripts', '_script_visible_to', '_custom_script_reachable'}

# a reader that names a store and does not ask the rule: why that is right
EXEMPT = {
    '_script_by_id': 'the lookup itself: it asks `_visible_scripts` unless the caller says visible_only=False',
    'handle_scripts_add': 'creates a script and stamps the tenant of its author on it; it reads nothing of another tenant',
    'handle_custom_script_create': 'creates a script; it reads nothing of another tenant',
    '_rollout_tick': 'asks the rule through `_rollout_script_body(script_id, tenant_gate)`, with the tenant the rollout was made for',
    '_host_changed_hands': 'takes a host off the scripts of another organisation when the operator hands it to a tenant: it reads the owner of each script itself (`_script_owner_tenant`) and returns no body',
    '_batch_job_progress': 'looks up the script a batch job stored by its id, to recognise the job\'s own outputs; the body is never returned',
    'handle_exec_batch_status': 'looks up the script a batch job stored by its id, to recognise the job\'s own outputs; the body is never returned',
    '_declarative_collections': 'the configuration-as-code export: /api/config/declarative is a route of the operator organisation',
    '_declarative_meta': 'the configuration-as-code export: /api/config/declarative is a route of the operator organisation',
    '_iac_collect_server_side': 'the configuration-as-code collection: a route of the operator organisation',
    '_rag_build_corpus': 'the assistant\'s index is built for the whole installation; `_rag_retrieve` answers nothing to a caller confined by a role scope or a tenant, and /api/ai/rag is a route of the operator organisation',
    '_rag_source_files': 'the files whose change makes the assistant\'s index stale; it reads no script',
    '_load_custom_scripts': 'the accessor: its readers ask the rule or never name a body (the second test below)',
    '_get_custom_scripts_for_device': 'the scripts assigned to ONE host, handed to that host\'s own agent at its heartbeat; there is no caller',
}
# readers of the custom scripts that build check rows for hosts the caller may see, from the name and the mode of a definition
NAME_ONLY = {'_build_metrics_ctx', '_check_summary_for', '_clean_body', '_context', '_dashboard_extra_widgets', '_failing_checks', '_ingest_custom_script_results',
             'handle_device_checks', 'handle_fleet_checks', 'handle_monitoring_profiles', 'handle_threshold_preview'}


def _names(node):
    out = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            out.add(n.id)
        elif isinstance(n, ast.Attribute):
            out.add(n.attr)
    return out


def _calls(node):
    out = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            f = n.func
            out.add(f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else ''))
    return out


def survey(sources=None):
    """{(file, function): (named, asks, mentions a body)} for every function that names a store of scripts or one of its accessors."""
    if sources is None:
        sources = {pathlib.Path(p).name: pathlib.Path(p).read_text(encoding='utf-8') for p in sorted(glob.glob(str(_CGI / '*.py')))}
    out = {}
    for fname, text in sources.items():
        for fn in ast.walk(ast.parse(text)):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            names, calls = _names(fn), _calls(fn)
            hit = (STORES & names) | (ACCESSORS & calls)
            if not hit:
                continue
            body = any(isinstance(n, ast.Constant) and n.value == 'body' for n in ast.walk(fn))
            out[(fname, fn.name)] = (sorted(hit), bool(ASKS & (names | calls)), body)
    return out


class TestEveryReaderOfTheScriptStoresAsksTheRule(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pop = survey()
        cls.by_name = {}
        for (f, n), v in cls.pop.items():
            cls.by_name.setdefault(n, []).append(v)

    def test_the_survey_looked_at_the_code(self):
        """Control: a survey that finds no reader makes the assertions below pass."""
        self.assertGreater(len(self.pop), 30, sorted(self.pop))
        for known in ('handle_scripts_list', 'handle_custom_script_get', '_fire_schedule_job', '_rollout_script_body', '_ai_exec_catalog', '_get_custom_scripts_for_device'):
            self.assertIn(known, self.by_name)

    def test_every_reader_asks_the_rule_or_is_listed_or_names_no_body(self):
        silent = sorted(n for n, vs in self.by_name.items() if not any(v[1] for v in vs) and n not in EXEMPT and n not in NAME_ONLY)
        asking = sum(1 for n, vs in self.by_name.items() if any(v[1] for v in vs))
        print('\nreaders of the script stores: %d, %d ask the rule, %d are listed, %d read the name of a custom check and never a body' % (
            len(self.by_name), asking, len(EXEMPT), len(NAME_ONLY)), file=sys.stderr)
        self.assertEqual(silent, [], 'a function reads a store of scripts and asks neither `_script_by_id`, `_visible_scripts`, `_script_visible_to` nor `_custom_script_reachable`: a tenant would read or '
                                     'use the operator\'s script. Ask the rule, or list the function in EXEMPT with the reason.')

    def test_the_name_only_readers_name_no_body(self):
        for n in sorted(NAME_ONLY):
            self.assertIn(n, self.by_name, n)
            self.assertFalse(any(v[2] for v in self.by_name[n]), n + ' mentions a body: it is a reader of bodies and has to ask the rule')

    def test_a_listed_reader_still_reads_and_does_not_ask(self):
        stale = sorted(n for n in set(EXEMPT) | NAME_ONLY if n not in self.by_name)
        self.assertEqual(stale, [], 'listed but no longer reading a store of scripts: ' + ', '.join(stale))
        both = sorted(n for n in EXEMPT if n in self.by_name and any(v[1] for v in self.by_name[n]) and n != '_script_by_id')
        self.assertEqual(both, [], 'ask the rule already, so they need no entry: ' + ', '.join(both))

    def test_the_rollout_create_handler_asks_the_rule_and_not_the_unchecked_lookup(self):
        """`_rollout_script_body` is exempt because the rollout was checked when it was made: this is the check. The create handler asks for the script through
        `_script_by_id` (which asks the rule) and never through the lookup that reads any."""
        tree = ast.parse((_CGI / 'provisioning_handlers.py').read_text(encoding='utf-8'))
        fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == 'handle_rollouts_create')
        calls = _calls(fn)
        self.assertIn('_script_by_id', calls)
        self.assertNotIn('_rollout_script_body', calls)


class TestTheSurveyFindsAPlantedReader(unittest.TestCase):
    def test_an_unasked_reader_of_the_saved_scripts_is_found(self):
        src = 'def handle_x():\n    require_auth()\n    respond(200, load(SCRIPTS_FILE))\n'
        self.assertEqual(survey({'planted.py': src}), {('planted.py', 'handle_x'): (['SCRIPTS_FILE'], False, False)})

    def test_an_asking_reader_and_an_unrelated_one_are_not_a_finding(self):
        src = 'def handle_x(i):\n    return _script_by_id(i)\ndef handle_y():\n    return load(OTHER_FILE)\ndef handle_z():\n    return _load_custom_scripts()[\'body\']\n'
        pop = survey({'planted.py': src})
        self.assertEqual(sorted(k[1] for k in pop), ['handle_z'])
        self.assertEqual(pop[('planted.py', 'handle_z')], (['_load_custom_scripts'], False, True))


if __name__ == '__main__':
    unittest.main()
