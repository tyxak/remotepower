#!/usr/bin/env python3
"""8.0.2: the operator's monitors (the TLS watchlist, the DMARC domains) and the port baseline count are not shown to a tenant's users or to a caller limited to some hosts, in the Security
Advisory, in the brief that Ask AI sends, in the compliance report, in the fleet report or in the evidence pack.

The advisory cuts every finding down to the hosts the caller may see, except one: the TLS findings come from the TLS monitor, which probes targets and not hosts, and `_advisory_tls_expiring` read
that store for every caller. A tenant's administrator, a tenant's viewer and a key limited to one group read the name of the operator's monitored service in the advisory (`TLS certificate for
internal-portal.example expires in 2 days`), and the counts of the brief that Ask AI sends said there was one. The compliance report (`GET /api/compliance`, the fleet report, the evidence pack) listed
the same targets under "certificates expiring soon", and its DMARC control listed the operator's mail domains ("2 domains not enforcing DMARC (spoofable): mail-operator.example"): `/api/tls` and
`/api/dmarc` answer a tenant's user with a 403, and the report was the way round that. The control "listening-port change detection is active" counted the rows of the whole installation's baseline, so a
tenant with no baseline of its own read "active" from the operator's hosts.

The monitors belong to the organisation that runs the installation, so one helper asks the question (`_caller_reads_operators_own_data`: that organisation, and not limited to part of the fleet) and the
readers ask it. A page of the organisation (the TLS list, the DMARC page) stays open to everyone in it, as its guide says; a report states that it is cut down to the caller, so it holds none of it for a
caller who is limited.

What this holds, with real sessions and keys through the real route table (`tests/real_stack.py`):

* the operator, a viewer of the operator organisation and an administrator key with no scope still read the TLS finding and the DMARC domain by name, in the advisory, in the brief's counts and in the reports;
* a tenant's administrator, a tenant's viewer, another tenant, an administrator key limited to a group and a role limited to a group read none of it, and the controls that read them say "not assessed";
* the port control counts the hosts of the caller's own view;
* the ratchets: every store that the advisory reads, and every store that `_compliance_facts` reads, is classified (host-keyed stores are read through the hosts the caller may see, the operator's monitors ask
  the helper), and every function of the server that names one of the nine host-less monitor stores is either one of the monitors' own handlers, behind the operator-organisation routes, or asks the helper,
  or is listed here with the reason. A store or a reader added without a decision fails the build. The ratchets print their ratios.
"""
import ast
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_CGI = real_stack.CGI

_DRIVER = r'''
put('TLS_TARGETS_FILE', {'t1': {'host': 'internal-portal.operator.example', 'port': 443, 'label': '', 'warn_days': 30, 'crit_days': 7}})
put('TLS_RESULTS_FILE', {'t1': {'host': 'internal-portal.operator.example', 'port': 443, 'checked_at': now, 'expires_at': now + 2 * 86400, 'issuer': 'x', 'subject': 'y', 'san': [], 'addresses': ['192.0.2.1']}})
put('DMARC_TARGETS_FILE', {'d1': {'domain': 'mail-operator.example'}})
put('DMARC_RESULTS_FILE', {'d1': {'domain': 'mail-operator.example', 'status': 'fail', 'checked_at': now}})
put('PORT_BASELINE_FILE', {'web1': {'ports': []}})
add_key('SKEY', 'svc', scope={'type': 'groups', 'values': ['prod']})
add_key('WIDE', 'boss')
who = {'operator': SESS['admin'], 'operator_viewer': SESS['vera'], 'unscoped_key': 'WIDE', 'tenant_admin': SESS['alice'], 'tenant_viewer': SESS['vic'], 'other_tenant_admin': SESS['bob'],
       'scoped_key': 'SKEY', 'scoped_role': SESS['rita']}
MARKS = ('internal-portal', 'mail-operator')


def control(body, topic):
    for fw in ((body or {}).get('frameworks') or {}).values():
        for c in fw.get('controls') or []:
            if c.get('topic') == topic:
                return c.get('status')
    return None


res = {}
for name, tok in who.items():
    r = {}
    for key, path in (('advisory', '/api/security/advisory'), ('compliance', '/api/compliance'), ('fleet_report', '/api/report/fleet'), ('evidence', '/api/report/evidence')):
        st, b = call('GET', path, tok)
        text = json.dumps(b)
        r[key] = [st] + [m in text for m in MARKS]
        if key == 'advisory' and isinstance(b, dict):
            r['advisory_tls_ids'] = sorted(f.get('id') for f in (b.get('findings') or []) if str(f.get('id', '')).startswith('exp.tls'))
        if key == 'compliance':
            r['tls_control'] = control(b, 'tls')
            r['dmarc_control'] = control(b, 'dmarc')
            r['ports_control'] = control(b, 'ports')
    st, b = call('POST', '/api/security/advisory/brief', tok, {'scope': 'all'})
    r['brief'] = [st, (b or {}).get('counts') if isinstance(b, dict) else None, 'TLS' in json.dumps(b)]
    res[name] = r
out['res'] = res
'''

_READS = ('operator', 'operator_viewer', 'unscoped_key')
_DOES_NOT = ('tenant_admin', 'tenant_viewer', 'other_tenant_admin', 'scoped_key', 'scoped_role')
_TENANTS = ('tenant_admin', 'tenant_viewer', 'other_tenant_admin')


class TestTheOperatorsMonitorsAreTheOperatorOrganisationsOwn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = real_stack.run(_DRIVER)['res']

    def test_the_instrument_sees_the_markers(self):
        """Control: the operator reads the target and the domain by name everywhere, so a caller that reads none is not a blind instrument."""
        for who in _READS:
            r = self.res[who]
            self.assertEqual(r['advisory'][:2], [200, True], who)
            self.assertEqual(r['advisory_tls_ids'], ['exp.tls'], who)
            self.assertEqual(r['compliance'], [200, True, True], who)
            self.assertEqual(r['fleet_report'], [200, True, True], who)
            self.assertEqual(r['brief'][1].get('high'), 1, who)
            self.assertEqual((r['tls_control'], r['dmarc_control']), ('fail', 'fail'), who)

    def test_nobody_else_reads_the_target_or_the_domain(self):
        for who in _DOES_NOT:
            r = self.res[who]
            for key in ('advisory', 'compliance', 'fleet_report'):
                self.assertEqual(r[key][0], 200, (who, key))
                self.assertEqual(r[key][1:], [False, False], (who, key, 'the answer names the operator\'s monitored service or mail domain'))
            if r['evidence'][0] == 200:
                self.assertEqual(r['evidence'][1:], [False, False], (who, 'the evidence pack names one'))

    def test_the_controls_that_read_the_monitors_say_not_assessed(self):
        for who in _DOES_NOT:
            self.assertEqual((self.res[who]['tls_control'], self.res[who]['dmarc_control']), ('not_assessed', 'not_assessed'), who)

    def test_the_advisory_and_the_brief_of_a_limited_caller_hold_no_tls_finding(self):
        for who in _DOES_NOT:
            r = self.res[who]
            self.assertEqual(r['advisory_tls_ids'], [], who)
            self.assertEqual(r['brief'][0], 200, who)
            self.assertEqual((r['brief'][1] or {}).get('high', 0), 0, (who, r['brief']))
            self.assertFalse(r['brief'][2], who)

    def test_the_port_control_counts_the_hosts_of_the_callers_own_view(self):
        """The baseline holds web1 (the operator's, group prod). It is "active" for whoever sees web1, and for nobody else: a tenant whose own host has no baseline read "active" before."""
        for who in _READS + ('scoped_key', 'scoped_role'):
            self.assertEqual(self.res[who]['ports_control'], 'pass', who)
        for who in _TENANTS:
            self.assertEqual(self.res[who]['ports_control'], 'not_assessed', who)


# ── the ratchets ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

# every store that the advisory reads, and how the read is cut down to the caller
HOST_KEYED = {'CVE_FINDINGS_FILE', 'PACKAGES_FILE', 'SCANS_FILE', 'SECRETS_FILE', 'HARDWARE_FILE', 'AV_FILE', 'IMAGE_CVE_FILE', 'SCAP_FILE', 'BRUTE_FORCE_FILE',
              'SSH_KEY_BASELINE_FILE', 'backup_state.json'}
SCOPED_HOSTS = {'DEVICES_FILE'}          # read, then cut down by `_scope_filter_devices` before anything else runs on it
REFERENCE = {'CVE_IGNORE_FILE'}          # the ignore list: applied host by host, with the tenant of the host
FLEET_LEVEL = {'TLS_TARGETS_FILE': '_advisory_tls_expiring', 'TLS_RESULTS_FILE': '_advisory_tls_expiring'}


def stores_read(source=None, path='advisory_handlers.py', only=None):
    """{store: {functions that read it}} (names of `A.<NAME>_FILE` / `<NAME>_FILE` and of the `.json` files under `A.DATA_DIR`), for the whole module or for the function `only`."""
    text = source if source is not None else (_CGI / path).read_text(encoding='utf-8')
    out = {}
    for fn in ast.walk(ast.parse(text)):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or (only and fn.name != only):
            continue
        for n in ast.walk(fn):
            name = None
            if isinstance(n, ast.Attribute) and n.attr.endswith('_FILE'):
                name = n.attr
            elif isinstance(n, ast.Name) and n.id.endswith('_FILE'):
                name = n.id
            elif isinstance(n, ast.Constant) and isinstance(n.value, str) and n.value.endswith('.json'):
                name = n.value
            if name:
                out.setdefault(name, set()).add(fn.name)
    return out


def _calls(fn):
    out = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Call):
            f = n.func
            out.add(f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else ''))
    return out


class TestEveryStoreTheAdvisoryReadsIsClassified(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.reads = stores_read()
        cls.tree = ast.parse((_CGI / 'advisory_handlers.py').read_text(encoding='utf-8'))
        cls.fns = {n.name: n for n in ast.walk(cls.tree) if isinstance(n, ast.FunctionDef)}

    def test_the_survey_looked_at_the_code(self):
        self.assertGreaterEqual(len(self.reads), 14, sorted(self.reads))
        for known in ('CVE_FINDINGS_FILE', 'TLS_TARGETS_FILE', 'DEVICES_FILE', 'backup_state.json'):
            self.assertIn(known, self.reads)

    def test_every_store_has_a_decision(self):
        known = HOST_KEYED | SCOPED_HOSTS | REFERENCE | set(FLEET_LEVEL)
        undecided = sorted(set(self.reads) - known)
        host = len(set(self.reads) & (HOST_KEYED | SCOPED_HOSTS))
        print('\nstores the advisory reads: %d, %d by the hosts the caller may see, %d reference, %d fleet-level and asked' % (
            len(self.reads), host, len(set(self.reads) & REFERENCE), len(set(self.reads) & set(FLEET_LEVEL))), file=sys.stderr)
        self.assertEqual(undecided, [], 'advisory_handlers.py reads a store that has no decision here: a store that names no host (like the TLS watchlist) must be asked about the caller, one that '
                                        'does is read through the hosts the caller may see. Add it to HOST_KEYED, REFERENCE or FLEET_LEVEL.')

    def test_a_fleet_level_store_is_read_only_after_asking_the_caller(self):
        for store, fn in FLEET_LEVEL.items():
            readers = self.reads.get(store, set())
            self.assertEqual(readers, {fn}, store)
            self.assertIn('_caller_reads_operators_own_data', {n.attr for n in ast.walk(self.fns[fn]) if isinstance(n, ast.Attribute)}, fn)

    def test_a_host_keyed_store_is_read_through_the_host_set(self):
        """Each reader of a host-keyed store takes the set of hosts the caller may see (`ids` or `devs`, both made from `_advisory_scope`'s output) and keeps its rows only."""
        for store in sorted(HOST_KEYED & set(self.reads)):
            for fname in self.reads[store]:
                fn = self.fns[fname]
                names = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)}
                self.assertTrue(names & {'ids', 'devs'}, f'{fname} reads {store} and names neither `ids` nor `devs`')

    def test_the_scope_helper_starts_from_the_scope_filter(self):
        calls = _calls(self.fns['_advisory_scope'])
        self.assertIn('_scope_filter_devices', calls)


# every store `_compliance_facts` reads: the view's hosts cut the rows, or the operator's monitors ask `_org_ok`, or it is the console's own setting
COMPLIANCE_HOST_KEYED = {'DEVICES_FILE', 'HARDWARE_FILE', 'AV_FILE', 'CVE_FINDINGS_FILE', 'IMAGE_CVE_FILE', 'SCAP_FILE', 'SUDO_LOG_FILE', 'PII_FILE', 'PACKAGES_FILE',
                         'PORT_BASELINE_FILE', 'FLEET_EVENTS_FILE', 'backup_state.json'}
COMPLIANCE_REFERENCE = {'CVE_IGNORE_FILE'}              # applied host by host, with the tenant of the host
COMPLIANCE_OPERATORS = {'TLS_TARGETS_FILE', 'TLS_RESULTS_FILE', 'DMARC_TARGETS_FILE', 'DMARC_RESULTS_FILE'}
COMPLIANCE_CONSOLE = {'CONFIG_FILE': 'the settings of the installation: thresholds and windows, no host names', 'USERS_FILE': 'one yes/no for the console: does any account have a second factor'}


_LOADERS = {'load', '_load_ro', '_load', 'load_ro'}


def _load_calls_of(fn_node, store):
    """The `load(STORE)` / `_load_ro(STORE)` call nodes in `fn_node` that name `store` (a `backend_exists(STORE)` test is not a read)."""
    hits = []
    for n in ast.walk(fn_node):
        if not isinstance(n, ast.Call):
            continue
        f = n.func
        fname = f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else '')
        if fname in _LOADERS and any(isinstance(a, ast.Name) and a.id == store for a in n.args):
            hits.append(n)
    return hits


def _guarded_by(fn_node, call, name):
    """True when `call` sits in an IfExp or If whose test names `name`."""
    for parent in ast.walk(fn_node):
        if isinstance(parent, (ast.IfExp, ast.If)):
            body = [parent.body] if isinstance(parent, ast.IfExp) else parent.body
            holders = body + ([parent.orelse] if isinstance(parent, ast.IfExp) else [])
            if any(call is n for h in holders for n in ast.walk(h if isinstance(h, ast.AST) else ast.Module(body=[h], type_ignores=[]))):
                if any(isinstance(t, ast.Name) and t.id == name for t in ast.walk(parent.test)):
                    return True
    return False


class TestEveryStoreTheComplianceFactsReadIsClassified(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        src = (_CGI / 'api.py').read_text(encoding='utf-8')
        cls.reads = stores_read(src, only='_compliance_facts')
        cls.fn = next(n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef) and n.name == '_compliance_facts')

    def test_the_survey_looked_at_the_code(self):
        self.assertGreaterEqual(len(self.reads), 17, sorted(self.reads))
        for known in ('TLS_TARGETS_FILE', 'DMARC_TARGETS_FILE', 'PORT_BASELINE_FILE', 'FLEET_EVENTS_FILE'):
            self.assertIn(known, self.reads)

    def test_every_store_has_a_decision(self):
        known = COMPLIANCE_HOST_KEYED | COMPLIANCE_REFERENCE | COMPLIANCE_OPERATORS | set(COMPLIANCE_CONSOLE)
        undecided = sorted(set(self.reads) - known)
        print('\nstores the compliance facts read: %d, %d by the hosts of the view, %d reference, %d the operator organisation\'s and asked, %d console' % (
            len(self.reads), len(set(self.reads) & COMPLIANCE_HOST_KEYED), len(set(self.reads) & COMPLIANCE_REFERENCE), len(set(self.reads) & COMPLIANCE_OPERATORS),
            len(set(self.reads) & set(COMPLIANCE_CONSOLE))), file=sys.stderr)
        self.assertEqual(undecided, [], '_compliance_facts reads a store that has no decision here. A store that names no host (the TLS watchlist, the DMARC domains) is read only when `_org_ok` is true, '
                                        'one that does is read through the hosts of the view. Add it to COMPLIANCE_HOST_KEYED, COMPLIANCE_REFERENCE or COMPLIANCE_OPERATORS.')

    def test_each_of_the_operators_monitors_is_read_only_under_the_question(self):
        for store in sorted(COMPLIANCE_OPERATORS):
            calls = _load_calls_of(self.fn, store)
            self.assertTrue(calls, f'{store} is no longer read by _compliance_facts: remove it from COMPLIANCE_OPERATORS')
            for c in calls:
                self.assertTrue(_guarded_by(self.fn, c, '_org_ok'), f'`load({store})` in _compliance_facts is not under `_org_ok`')

    def test_org_ok_is_the_helper_or_the_system_path(self):
        assigns = [n for n in ast.walk(self.fn) if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == '_org_ok' for t in n.targets)]
        self.assertEqual(len(assigns), 1)
        names = {n.id for n in ast.walk(assigns[0].value) if isinstance(n, ast.Name)}
        self.assertEqual(names, {'_system_path', '_caller_reads_operators_own_data'})

    def test_the_port_baseline_is_counted_over_the_views_hosts(self):
        calls = _load_calls_of(self.fn, 'PORT_BASELINE_FILE')
        self.assertTrue(calls)
        node = next(n for n in ast.walk(self.fn) if isinstance(n, ast.Assign) and any(isinstance(t, ast.Subscript) and getattr(t.slice, 'value', None) == 'ports_monitored' for t in n.targets))
        self.assertIn('_visible_ids', {n.id for n in ast.walk(node.value) if isinstance(n, ast.Name)})


# every function of the server that names one of the nine host-less monitor stores, outside the monitors' own handler modules, and why it may
MONITOR_STORES = ('TLS_TARGETS_FILE', 'TLS_RESULTS_FILE', 'DMARC_TARGETS_FILE', 'DMARC_RESULTS_FILE', 'DMARC_REPORTS_FILE', 'IP_REP_TARGETS_FILE', 'IP_REP_RESULTS_FILE',
                  'RESOLVER_HEALTH_TARGETS_FILE', 'RESOLVER_HEALTH_RESULTS_FILE')
OWN_MODULES = {'tls_ct_handlers.py', 'dmarc_handlers.py'}          # the handlers of /api/tls and /api/dmarc, behind the operator-organisation routes
ASKS_THE_HELPER = {('advisory_handlers.py', '_advisory_tls_expiring'), ('api.py', '_compliance_facts')}
OWN_ROUTE_FUNCTIONS = {                                           # the monitors' own routes, in api.py: /api/reputation and /api/resolver-health, behind the operator-organisation routes
    '_ip_rep_targets', '_ip_rep_results', 'handle_reputation_add', 'handle_reputation_delete', 'handle_reputation_scan', 'run_reputation_scan_if_due',
    '_resolver_targets', '_resolver_results', 'handle_resolver_health_add', 'handle_resolver_health_delete', 'handle_resolver_health_scan', 'run_resolver_health_if_due'}
LISTED = {
    ('api.py', '_declarative_collections'): 'configuration as code: /api/config/declarative is one of the operator-organisation routes',
    ('api.py', '_declarative_meta'): 'configuration as code: /api/config/declarative is one of the operator-organisation routes',
    ('api.py', '_rag_source_files'): "the assistant's index: the files whose change makes it rebuild; what it holds is withheld from a limited caller by `_rag_retrieve`",
    ('api.py', '_rag_build_corpus'): "the assistant's index (the system path); `_rag_retrieve` answers nothing to a caller with a role scope or a tenant",
    ('api.py', '_compute_attention'): 'the Needs Attention digest; `_attention_for_caller` drops the items that name no host for a tenant (the pages of the organisation keep them for its own roles)',
}


def monitor_readers():
    """{(module, function): {stores}} for the whole server tree."""
    out = {}
    for p in sorted(_CGI.glob('*.py')):
        try:
            tree = ast.parse(p.read_text(encoding='utf-8'))
        except SyntaxError:
            continue
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            names = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)}
            hit = set(MONITOR_STORES) & names
            if hit:
                out[(p.name, fn.name)] = hit
    return out


class TestEveryReaderOfAHostlessMonitorStoreIsClassified(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.readers = monitor_readers()

    def test_every_reader_has_a_decision(self):
        outside = {k: v for k, v in self.readers.items() if k[0] not in OWN_MODULES}
        undecided = sorted(k for k in outside if k not in ASKS_THE_HELPER and k not in LISTED and not (k[0] == 'api.py' and k[1] in OWN_ROUTE_FUNCTIONS))
        own = len(self.readers) - len(outside)
        asks = len([k for k in outside if k in ASKS_THE_HELPER])
        print('\nfunctions that name a host-less monitor store: %d (%d in the monitors\' own handler modules, %d own routes in api.py, %d ask the helper, %d listed with a reason)' % (
            len(self.readers), own, len([k for k in outside if k[1] in OWN_ROUTE_FUNCTIONS]), asks, len([k for k in outside if k in LISTED])), file=sys.stderr)
        self.assertEqual(undecided, [], 'a function names the TLS, DMARC, IP reputation or resolver stores: they belong to the operator organisation and name no host. It must ask '
                                        '`_caller_reads_operators_own_data`, or be one of the monitors\' own handlers (add it to OWN_ROUTE_FUNCTIONS when its route is under _OPERATOR_ORG_ROUTES), '
                                        'or go in LISTED with the reason.')

    def test_a_listed_entry_that_stopped_matching_fails(self):
        for k in list(LISTED) + sorted(ASKS_THE_HELPER):
            self.assertIn(k, self.readers, f'{k} no longer names a monitor store: remove it from the list')
        for fn in OWN_ROUTE_FUNCTIONS:
            self.assertIn(('api.py', fn), self.readers, f'{fn} no longer names a monitor store: remove it from OWN_ROUTE_FUNCTIONS')

    def test_the_functions_that_ask_name_the_helper(self):
        src = {m: ast.parse((_CGI / m).read_text(encoding='utf-8')) for m, _f in ASKS_THE_HELPER}
        for m, f in sorted(ASKS_THE_HELPER):
            fn = next(n for n in ast.walk(src[m]) if isinstance(n, ast.FunctionDef) and n.name == f)
            names = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)}
            self.assertIn('_caller_reads_operators_own_data', names, f)

    def test_the_monitors_own_routes_are_behind_the_operator_organisation_gate(self):
        tree = ast.parse((_CGI / 'api.py').read_text(encoding='utf-8'))
        routes = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == '_OPERATOR_ORG_ROUTES' for t in n.targets))
        for prefix in ('/api/tls', '/api/dmarc', '/api/reputation', '/api/resolver-health', '/api/config/declarative'):
            self.assertIn(prefix, routes)

    def test_the_digest_drops_the_hostless_items_of_a_tenant(self):
        tree = ast.parse((_CGI / 'api.py').read_text(encoding='utf-8'))
        fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == '_attention_for_caller')
        self.assertIn('_caller_in_operator_org', {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)})

    def test_the_index_retrieval_withholds_from_a_limited_caller(self):
        tree = ast.parse((_CGI / 'api.py').read_text(encoding='utf-8'))
        fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == '_rag_retrieve')
        self.assertTrue({'_caller_scope', '_tenant_gate'} <= {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)})


class TestTheSurveysFindAPlantedStore(unittest.TestCase):
    def test_a_new_advisory_store_is_found(self):
        src = 'def _advisory_x():\n    return A._load_ro(A.FLOW_FILE) or {}\ndef _advisory_y():\n    return A._load_ro(A.DATA_DIR / "new_thing.json")\n'
        self.assertEqual(stores_read(src), {'FLOW_FILE': {'_advisory_x'}, 'new_thing.json': {'_advisory_y'}})

    def test_a_plain_name_is_found_in_a_function(self):
        src = 'def _facts():\n    a = load(FLOW_FILE)\n    return load(TLS_TARGETS_FILE) if _org_ok else {}\n'
        self.assertEqual(stores_read(src, only='_facts'), {'FLOW_FILE': {'_facts'}, 'TLS_TARGETS_FILE': {'_facts'}})

    def test_an_unguarded_load_is_told_from_a_guarded_one(self):
        fn = ast.parse('def f():\n    a = load(TLS_TARGETS_FILE) if _org_ok else {}\n    b = load(DMARC_TARGETS_FILE)\n').body[0]
        guarded, bare = _load_calls_of(fn, 'TLS_TARGETS_FILE')[0], _load_calls_of(fn, 'DMARC_TARGETS_FILE')[0]
        self.assertTrue(_guarded_by(fn, guarded, '_org_ok'))
        self.assertFalse(_guarded_by(fn, bare, '_org_ok'))


if __name__ == '__main__':
    unittest.main()
