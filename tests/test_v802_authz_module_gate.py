#!/usr/bin/env python3
"""8.0.2: a module that is switched off is off for the routes that sit outside its prefix and for the work that runs on a timer, not only for `/api/<module>`.

`_enforce_module_gate` 404s a request by its path prefix (`_MODULES`). A route of the module that lives under another prefix never reaches that test, and nor does a sweep. Driven on a real stack
with the Tickets module off, a customer with a portal session opened a ticket (`POST /api/portal/tickets`, 200, a new number), listed and read tickets and replied to one; with Alerts off an inbound
webhook (a token in the URL, no session) wrote a new row into the inbox and the ITSM callback resolved rows; the MCP write tool acknowledged alerts; with Pentest off the scan targets and the scan
schedules answered and a schedule that came due started scans. Each answers 404 with `module_disabled` now, or does nothing, and:

* the portal's ticket routes, the inbound webhook and the ITSM callback, and the scan targets and schedules are in the prefixes of their module (`_MODULES`); the portal's sign-in routes ask the module
  too, so a link to a portal that does nothing is not mailed; the MCP acknowledge tool, which stays open when the MCP module is off, asks the Alerts module itself;
* the sweeps that act for a module stop with it: scheduled scans and the scans an agent is handed (Pentest), the auto-triage that sends open alerts to the AI provider, the escalation that pages
  about unacknowledged rows, the announcement of an incident made of them (Alerts), and the recovery notes written onto tickets (Tickets);
* the class, read from the code: every routed operation outside the prefixes of a module, and every periodic sweep, that can reach a store the module owns without passing that module's switch is a
  site on LISTED with the reason it may, and a listed site that no longer reaches its store fails (the list only shrinks). The ratio is printed by the first test.

The line the list draws: a module that is off stops creating rows and stops answering its pages. What it already holds stays (those are the operator's records, and the module can be switched on
again), and so do the reads and the clean-ups that other pages of the operator make of those rows. What must not happen with a module off is a NEW row, a state change, a notification or an outbound
call made on the module's behalf by somebody who is not looking at it: a customer, an external sender, a timer.
"""
import ast
import collections
import os
import pathlib
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-modgate-'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stores_support as S  # noqa: E402

setUpModule, tearDownModule = S.set_up_module, S.tear_down_module
api = S.api
_CGI = pathlib.Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'

# What each switchable module owns: the stores that it creates and that nothing else of the product needs. A store that two parts of the product keep (the daily fleet series that the health page
# and the compliance page both read; the rates that the always-on time tracking reads) is not listed here.
OWNED = {
    'alerts':     ('ALERTS_FILE', 'ALERT_MUTES_FILE'),
    'tickets':    ('TICKETS_FILE', 'TICKET_SCHED_STATE_FILE', 'TICKET_ATTACH_DIR', 'PORTAL_TICKET_QUEUE_FILE'),
    'billing':    ('INVOICES_FILE', 'INVOICE_REMINDER_STATE_FILE', 'QUOTES_FILE'),
    'kb':         ('KB_FILE',),
    'compliance': ('SCAP_FILE', 'SCAP_REPORTS_DIR'),
    'pentest':    ('SCANS_FILE', 'SCAN_TARGETS_FILE', 'SCAN_SCHEDULES_FILE'),
    'autonomy':   ('AUTONOMY_POLICY_FILE', 'AUTONOMY_RECEIPTS_FILE', 'AUTONOMY_CMD_TTL_FILE'),
    'sshgw':      ('SSHGW_SESSIONS_FILE', 'SSHGW_STATE_FILE'),
    'traffic':    ('TRAFFIC_FILE',),
    'detections': ('DETECTIONS_FILE',),
}
WRAPPERS = {'tickets': {'_tickets_enabled'}, 'billing': {'_billing_enabled'}, 'kb': {'_kb_enabled'}}
# lock classes that name a store inside themselves: opening one is reaching that store
WRAP_STORES = {'_LockedAlerts': 'ALERTS_FILE'}
# every request, and the recorders, pass through these: reaching a store through them says nothing about a module
STOP = {'main', 'audit_log', 'fire_webhook', 'log_command', 'respond', '_begin_request', '_record_fleet_event', 'dispatch', '_dispatch'}
DEPTH = 6


def _call_name(call):
    f = call.func
    return f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else '')


class Tree:
    """The functions of a set of sources (name -> [(file, node)]), what each calls and which names it mentions."""

    def __init__(self, sources):
        self.funcs = collections.defaultdict(list)
        for fname, text in sources.items():
            try:
                tree = ast.parse(text)
            except SyntaxError:
                continue
            for fn in ast.walk(tree):
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    self.funcs[fn.name].append((fname, fn))
        self._calls, self._names = {}, {}

    def calls(self, name):
        if name not in self._calls:
            out = set()
            for _f, fn in self.funcs.get(name, ()):
                out |= {_call_name(n) for n in ast.walk(fn) if isinstance(n, ast.Call)}
            self._calls[name] = out
        return self._calls[name]

    def names(self, name):
        if name not in self._names:
            out = set()
            for _f, fn in self.funcs.get(name, ()):
                for n in ast.walk(fn):
                    if isinstance(n, ast.Name):
                        out.add(n.id)
                    elif isinstance(n, ast.Attribute):
                        out.add(n.attr)
            # a lock class that holds the store's name for its callers: a function that opens it reaches the store as much as one that names the file (the ten resolvers
            # that moved to `_LockedAlerts` stopped being sites for a scan of names, and the list of them read as stale)
            for wrapper, store in WRAP_STORES.items():
                if wrapper in out:
                    out.add(store)
            self._names[name] = out
        return self._names[name]

    def asks(self, name, module):
        """True when the function asks the module's switch itself: `_module_on('<module>')` or the module's own wrapper."""
        wrappers = WRAPPERS.get(module, set())
        for _f, fn in self.funcs.get(name, ()):
            for n in ast.walk(fn):
                if isinstance(n, ast.Call):
                    nm = _call_name(n)
                    if nm in wrappers or (nm == '_module_on' and n.args and isinstance(n.args[0], ast.Constant) and n.args[0].value == module):
                        return True
        return False

    def sweeps(self):
        """The functions that main() runs on a timer: `_safe(fn, 'label')`."""
        out = set()
        for _f, fn in self.funcs.get('main', ()):
            for n in ast.walk(fn):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == '_safe' and n.args and isinstance(n.args[0], ast.Name):
                    out.add(n.args[0].id)
        return out


def inside(path, prefixes):
    return any(path == p or path.startswith(p + '/') for p in prefixes)


def reaching_sites(tree, entries, modules, owned):
    """{(module, site): [entry, ...]}: a site is a function that names a store of the module and does not ask the module's switch; it is listed when an entry point OUTSIDE the module's
    prefixes (a routed operation, or a sweep) reaches it through calls without passing a function that asks. `entries` is [(label, handler name, path or None)]; a path of None is a sweep."""
    out = collections.defaultdict(list)
    for module, stores in owned.items():
        prefixes = modules[module]
        sites = {n for n in tree.funcs if set(stores) & tree.names(n)}
        gated = {n for n in tree.funcs if tree.asks(n, module)}
        for label, handler, path in entries:
            if path is not None and inside(path, prefixes):
                continue
            if handler in gated or handler in STOP:
                continue
            seen = {handler}
            frontier = [handler]
            for _depth in range(DEPTH + 1):
                nxt = []
                for f in frontier:
                    if f in sites:
                        out[(module, f)].append(label)
                    for c in tree.calls(f):
                        if c in tree.funcs and c not in seen and c not in gated and c not in STOP:
                            seen.add(c)
                            nxt.append(c)
                frontier = nxt
                if not frontier:
                    break
    return out


def real_inputs():
    sources = {p.name: p.read_text(encoding='utf-8') for p in sorted(_CGI.glob('*.py'))}
    tree = Tree(sources)
    methods = ('GET', 'POST', 'PUT', 'PATCH', 'DELETE')
    ops = set()
    for (method, path), fn in api._build_exact_routes().items():
        for m in [method] if method else methods:
            ops.add((m, path, fn.__name__))
    for kind, ms, a, b, name, _src in api._PATTERN_ROUTE_DEFS:
        if kind == 'eq':
            path = a
        elif kind == 'pat':
            path = a + '{}' + b
        else:
            continue
        for m in ms or methods:
            ops.add((m, path, name))
    entries = [(f'{m} {p}', h, p) for m, p, h in sorted(ops)]
    sweeps = tree.sweeps()
    entries += [(f'sweep {s}', s, None) for s in sorted(sweeps)]
    modules = {name: tuple(prefixes) for name, (_k, _d, prefixes) in api._MODULES.items()}
    return tree, entries, modules, len(ops), len(sweeps)


# A site that reaches a store of a module without asking its switch, with the reason it may. Keyed (module, function). The sites that were gaps are not here: they ask the switch or sit behind its prefix.
R_CLEANUP = ('closes or removes rows that name the object being deleted, muted, paused or recovered, or that the host\'s own recovery cleared; it creates no row, and the rows are the module\'s records of that object')
R_ROLLUP = ('reads the rows to count or list them in a page, a digest or a report of its own; it writes nothing of the module, and a module that is off keeps its records, which the operator can still count')
R_NAME = ('names the file to fingerprint its change or to list it; it reads and writes nothing of the module (the assistant\'s index asks the switch where it reads)')
R_PURGE = ('removes what a deleted host or the retention window leaves in the store, which has to happen whether or not the module is on')
R_SUBJECT = ('the data-subject routes (access and erasure) read every store that holds a person\'s data, whatever module owns it')
R_LINK = ('an operator links or marks rows the module already holds, from a page of its own; it creates no row')
R_RESULT = ('records the result of work that was asked for while the module was on')
R_MUTES = ('the mutes are the operator\'s own preference and are applied to Needs Attention, the containers page and the digests whether or not the inbox is on')
R_SWEEP_READS = ('reads open rows as one input of a sweep that has its own switch and its own mode, and creates no row of the module')
R_INTEL = ('reads the gateway\'s recent sessions only to keep an address that just signed in through it out of an automatic block')
R_TTL = ('reads the expiry of a queued command, which every heartbeat applies to every command whoever queued it')
R_OWN_GATE = ('asks the module\'s switch through its own gate function (`_gate()` of the traffic module), because the prefix list cannot name /api/devices/<id>/traffic')

LISTED = {}


def _fill(items):
    for module, sites, reason in items:
        for s in sites:
            LISTED[(module, s)] = reason


_fill([
    ('alerts', ('_auto_resolve_alerts', '_autoheal_recheck', '_close_alerts', '_resolve_alerts_for_events', '_resolve_log_alerts_for_signature', '_resolve_open_alerts_for_device',
                'handle_custom_checks_delete', 'handle_custom_script_delete', 'handle_secrets_host_mute'), R_CLEANUP),
    ('alerts', ('_dashboard_extra_widgets', '_dashboard_tickets', '_open_container_stopped_names', '_open_custom_check_alert_keys', '_period_activity', '_rows', '_status_page_projection',
                'handle_ai_stats', 'handle_board', 'handle_nav_counts', 'handle_problems_history'), R_ROLLUP),
    ('alerts', ('_attention_fingerprint', '_reliability_fingerprint', '_declarative_collections', '_declarative_meta', '_rag_source_files'), R_NAME),
    ('alerts', ('_purge_device', '_purge_old_data'), R_PURGE),
    ('alerts', ('handle_incidents', 'handle_tickets', 'handle_ticket_update'), R_LINK),
    ('alerts', ('_alert_mute_set', '_alert_mutes_load'), R_MUTES),
    ('alerts', ('_verify_due_receipts', 'run_autonomy_if_due', 'run_incident_memory_if_due', 'run_mitigate_verify_if_due', 'run_remediation_verify_if_due'), R_SWEEP_READS),
    ('autonomy', ('command_is_stale',), R_TTL),
    ('billing', ('_rag_source_files',), R_NAME),
    ('compliance', ('_build_advisory', '_compliance_facts'), R_ROLLUP),
    ('compliance', ('_rag_source_files',), R_NAME),
    ('detections', ('_purge_device',), R_PURGE),
    ('detections', ('_rag_source_files',), R_NAME),
    ('kb', ('_rag_source_files',), R_NAME),
    ('pentest', ('_apply_scan_results',), R_RESULT),
    ('pentest', ('_build_advisory', '_cadence_job_status'), R_ROLLUP),
    ('sshgw', ('_protected_networks',), R_INTEL),
    ('sshgw', ('_threats_section',), R_ROLLUP),
    ('tickets', ('_rag_source_files',), R_NAME),
    ('tickets', ('_subject_scan',), R_SUBJECT),
    ('traffic', ('_purge_device',), R_PURGE),
    ('traffic', ('handle_device_traffic',), R_OWN_GATE),
])


if __name__ == '__main__' and '--print' in sys.argv:
    _tree, _entries, _modules, _n_ops, _n_sweeps = real_inputs()
    _found = reaching_sites(_tree, _entries, _modules, OWNED)
    print('routed operations:', _n_ops, ' sweeps:', _n_sweeps, ' entries:', len(_entries))
    for (_module, _site), _labels in sorted(_found.items()):
        print(f'{_module:11s} {_site:44s} {len(_labels):3d} entries   e.g. {_labels[0]}   {"listed" if (_module, _site) in LISTED else "NOT LISTED"}')
    print(len(_found), 'sites', sum(1 for k in _found if k in LISTED), 'listed')
    sys.exit(0)


# ── the class, read from the code ─────────────────────────────────────────────────────────────────────────────────────────────────────────

class TestEveryReachingSiteIsGatedOrListed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tree, cls.entries, cls.modules, cls.n_ops, cls.n_sweeps = real_inputs()
        cls.found = reaching_sites(cls.tree, cls.entries, cls.modules, OWNED)

    def test_the_population_is_measured_and_the_ratio_is_printed(self):
        self.assertGreaterEqual(self.n_ops, 1000, 'the routed operations of the route tables')
        self.assertGreaterEqual(self.n_sweeps, 60, 'the periodic sweeps of main()')
        for module, stores in OWNED.items():
            self.assertIn(module, self.modules, module)
            for store in stores:
                self.assertTrue(hasattr(api, store), f'{store} is not a store of api.py any more: {module}')
                self.assertTrue(any(store in self.tree.names(n) for n in self.tree.funcs), f'nothing names {store}')
        outside = sum(1 for _l, _h, path in self.entries if path is not None and not any(inside(path, ps) for ps in self.modules.values()))
        listed = sum(1 for k in self.found if k in LISTED)
        print(f'\n  module gate: {self.n_ops} routed operations ({outside} outside every module prefix) and {self.n_sweeps} sweeps; {len(self.found)} sites of {len(OWNED)} modules\' stores '
              f'reach an entry outside their prefixes without the switch: {listed} listed with a reason, {len(self.found) - listed} not', file=sys.stderr)
        self.assertGreater(len(self.found), 30, 'the scan finds the reviewed sites: the instrument sees something')

    def test_every_site_that_an_outside_entry_reaches_without_the_switch_is_listed(self):
        unlisted = {k: v for k, v in self.found.items() if k not in LISTED}
        msg = '\n'.join(f'  {m} {s}: reached by {len(v)} entries, e.g. {v[0]}' for (m, s), v in sorted(unlisted.items()))
        self.assertEqual(unlisted, {}, 'these functions name a store that a switchable module owns and an entry outside the module\'s prefixes reaches them without asking the switch. '
                                       'Ask `_module_on(<module>)` (or put the route in the module\'s prefixes in `_MODULES`), or list the site in LISTED with the reason:\n' + msg)

    def test_a_listed_site_that_no_longer_reaches_its_store_is_taken_off_the_list(self):
        stale = sorted(k for k in LISTED if k not in self.found)
        self.assertEqual(stale, [], 'listed, but no entry outside the prefixes reaches it without the switch now (it asks, or it is gone): take it off LISTED')

    def test_each_reason_says_something(self):
        for key, reason in LISTED.items():
            self.assertGreater(len(reason), 40, key)

    def test_the_scan_sees_a_site_of_each_kind(self):
        """Control: the scan has to be able to fail, so it is run over a small tree whose answers are known."""
        src = {'a.py': '\n'.join([
            'def handler_bare():\n    return load(TICKETS_FILE)',                                                    # a route outside the prefix, no switch
            'def handler_asks():\n    if not _module_on("tickets"):\n        return\n    return load(TICKETS_FILE)',   # asks its own switch
            'def handler_via_helper():\n    return helper_reads()',                                                  # reaches a reader through a callee
            'def helper_reads():\n    return load(TICKETS_FILE)',
            'def handler_via_gated():\n    return gated_reader()',                                                  # the callee asks: it covers what it calls
            'def gated_reader():\n    if not _module_on("tickets"):\n        return\n    return reads_deeper()',
            'def reads_deeper():\n    return load(TICKETS_FILE)',
            'def handler_inside():\n    return load(TICKETS_FILE)',                                                  # a route inside the module\'s prefix: the dispatcher gates it
            'def sweep_bare():\n    return load(TICKETS_FILE)',                                                    # a sweep
            'def handler_other_module():\n    return load(KB_FILE)',                                                  # a store of a module not under test
            'def main():\n    _safe(sweep_bare, "x")',
        ])}
        tree = Tree(src)
        self.assertEqual(tree.sweeps(), {'sweep_bare'})
        entries = [('GET /api/x', 'handler_bare', '/api/x'), ('GET /api/y', 'handler_asks', '/api/y'), ('GET /api/z', 'handler_via_helper', '/api/z'),
                   ('GET /api/w', 'handler_via_gated', '/api/w'), ('GET /api/tickets/q', 'handler_inside', '/api/tickets/q'), ('sweep sweep_bare', 'sweep_bare', None),
                   ('GET /api/o', 'handler_other_module', '/api/o')]
        found = reaching_sites(tree, entries, {'tickets': ('/api/tickets',)}, {'tickets': ('TICKETS_FILE',)})
        self.assertEqual(sorted(site for (_m, site) in found), ['handler_bare', 'helper_reads', 'sweep_bare'], found)
        self.assertEqual(sorted(found[('tickets', 'handler_bare')]), ['GET /api/x'])


# ── the behaviour, on the real routes ─────────────────────────────────────────────────────────────────────────────────────────────────────

class _Base(S.Case):
    STORES = S.Case.STORES + ('TICKETS_FILE', 'CONTACTS_FILE', 'SITES_FILE', 'PORTAL_STATE_FILE', 'PORTAL_TICKET_QUEUE_FILE', 'ALERTS_FILE', 'INBOUND_WEBHOOKS_FILE',
                              'SCAN_TARGETS_FILE', 'SCAN_SCHEDULES_FILE', 'SCANS_FILE', 'INCIDENT_PROMOTE_STATE_FILE', 'AI_TRIAGE_STATE_FILE')

    def modules(self, **on):
        cfg = api.load(api.CONFIG_FILE) or {}
        cfg.update({'portal_enabled': True, 'tickets_module_enabled': True, 'alerts_enabled': True, 'pentest_enabled': True})
        cfg.update({k + ('_module_enabled' if k == 'tickets' else '_enabled'): v for k, v in on.items()})
        api.save(api.CONFIG_FILE, cfg)
        api._LOAD_CACHE.clear()

    def tickets(self):
        api._LOAD_CACHE.clear()
        return (api.load(api.TICKETS_FILE) or {}).get('tickets') or []

    def alerts(self):
        api._LOAD_CACHE.clear()
        return (api.load(api.ALERTS_FILE) or {}).get('alerts') or []


class TestThePortalFollowsTheTicketsModule(_Base):
    TOKEN = 'portal-session-token-of-the-test'

    def setUp(self):
        super().setUp()
        api.save(api.SITES_FILE, {'site1': {'name': 'Acme HQ'}})
        api.save(api.CONTACTS_FILE, {'contacts': [{'id': 'c1', 'name': 'Carol', 'email': 'carol@example.com', 'site': 'site1', 'portal_enabled': True}]})
        api.save(api.PORTAL_STATE_FILE, {'sessions': {api._portal_hash(self.TOKEN): {'contact_id': 'c1', 'expires': int(time.time()) + 3600}}})
        api.save(api.TICKETS_FILE, {'tickets': [{'id': 'tk_old', 'number': 9001, 'subject': 'An older request', 'type': 'request', 'status': 'ongoing', 'site': 'site1',
                                                  'portal_contact': 'c1', 'created_by': 'portal:c1', 'created_at': 1, 'updated_at': 1, 'messages': []}], 'ticket_seq': 5})
        self.cookie = {'Cookie': f'{api.PORTAL_COOKIE}={self.TOKEN}'}

    def portal(self, verb, path, body=None):
        return S.call(verb, path, body, headers=self.cookie)

    def test_with_the_module_on_a_customer_opens_lists_reads_and_replies(self):
        """Control: the refusals below are about the module, not about a portal that never worked here."""
        self.modules()
        st, body = self.portal('POST', '/api/portal/tickets', {'subject': 'Printer is on fire', 'message': 'please help'})
        self.assertEqual(st, 200, body)
        self.assertTrue(body['ok'] and body['number'])
        self.assertEqual(len(self.tickets()), 2)
        st, body = self.portal('GET', '/api/portal/tickets')
        self.assertEqual((st, len(body['tickets'])), (200, 2))
        st, body = self.portal('GET', '/api/portal/tickets/9001')
        self.assertEqual(st, 200, body)
        st, body = self.portal('POST', '/api/portal/tickets/9001/reply', {'message': 'any news?'})
        self.assertEqual(st, 200, body)
        self.assertEqual(len([t for t in self.tickets() if t['number'] == 9001][0]['messages']), 1)

    def test_with_the_module_off_every_portal_ticket_route_answers_404_and_writes_nothing(self):
        self.modules(tickets=False)
        before = self.tickets()
        for verb, path, body in (('POST', '/api/portal/tickets', {'subject': 'Printer is on fire', 'message': 'please help'}), ('GET', '/api/portal/tickets', None),
                                 ('GET', '/api/portal/tickets/9001', None), ('POST', '/api/portal/tickets/9001/reply', {'message': 'any news?'})):
            with self.subTest(path=path, verb=verb):
                st, got = self.portal(verb, path, body)
                self.assertEqual(st, 404, got)
                self.assertEqual((got or {}).get('module_disabled'), 'tickets', got)
        self.assertEqual(self.tickets(), before, 'the helpdesk is exactly as it was: no ticket made, no message added, no ticket reopened')

    def test_the_sign_in_routes_of_the_portal_answer_404_too(self):
        """A link to a portal that does nothing is not mailed."""
        self.modules(tickets=False)
        with mock.patch.object(api.smtp_notifier, 'send_email') as sent:
            st, got = S.call('POST', '/api/portal/magic-link', {'email': 'carol@example.com'})
        self.assertEqual((st, (got or {}).get('module_disabled')), (404, 'tickets'))
        sent.assert_not_called()
        for verb, path, body in (('POST', '/api/portal/session', {'token': 'whatever'}), ('POST', '/api/portal/logout', {})):
            st, got = self.portal(verb, path, body)
            self.assertEqual((st, (got or {}).get('module_disabled')), (404, 'tickets'), (path, got))

    def test_the_operators_approval_queue_goes_with_the_module(self):
        self.modules(tickets=False)
        for verb, path, body in (('GET', '/api/portal/ticket-queue', None), ('POST', '/api/portal/ticket-queue/ptq_x', {'decision': 'approve'})):
            with self.subTest(path=path):
                st, got = S.call(verb, path, body, token=self.admin)
                self.assertEqual((st, (got or {}).get('module_disabled')), (404, 'tickets'), got)

    def test_the_recovery_note_written_onto_a_ticket_stops_with_the_module(self):
        before = self.tickets()
        self.modules(tickets=False)
        api._apply_alert_recovery_to_tickets(['tk_old'], 'device_offline', {})
        self.assertEqual(self.tickets(), before, 'nothing is written to the helpdesk with the module off')
        self.modules()
        api._apply_alert_recovery_to_tickets(['tk_old'], 'device_offline', {})
        self.assertEqual(len([t for t in self.tickets() if t['id'] == 'tk_old'][0]['messages']), 1, 'control: with the module on the note is written')


class TestAnExternalSenderFollowsTheAlertsModule(_Base):
    def setUp(self):
        super().setUp()
        api.save(api.INBOUND_WEBHOOKS_FILE, {'tokens': [{'id': 'iw1', 'label': 'grafana', 'token': 'rpwi_test_alert_token', 'enabled': True, 'kind': 'alert'},
                                                        {'id': 'iw2', 'label': 'jira', 'token': 'rpwi_test_itsm_token', 'enabled': True, 'kind': 'itsm'}]})
        api.save(api.ALERTS_FILE, {'alerts': [{'id': 'a-1', 'alertid': 1, 'ts': int(time.time()), 'event': 'disk_full', 'severity': 'high', 'title': 'Disk is full', 'device_id': None,
                                                'ticket_ref': 'OPS-1', 'payload': {}, 'acknowledged_by': None, 'resolved_at': None},
                                               {'id': 'a-2', 'alertid': 2, 'ts': int(time.time()), 'event': 'disk_full', 'severity': 'high', 'title': 'Another disk is full',
                                                'device_id': None, 'payload': {}, 'acknowledged_by': None, 'resolved_at': None}]})
        st, key = S.call('POST', '/api/apikeys', {'name': 'bot', 'role': 'mcp'}, token=self.admin)
        self.assertIn(st, (200, 201), key)
        self.mcp = key['key']

    def test_with_the_module_on_the_webhook_writes_a_row_and_the_callback_resolves_one(self):
        """Control: the instrument sees the writes that the refusals below stop."""
        self.modules()
        st, got = S.call('POST', '/api/webhook/in/rpwi_test_alert_token', {'severity': 'high', 'title': 'Disk on fire'})
        self.assertEqual(st, 200, got)
        self.assertEqual(len(self.alerts()), 3)
        st, got = S.call('POST', '/api/itsm/in/rpwi_test_itsm_token', {'ticket_ref': 'OPS-1', 'status': 'Done'})
        self.assertEqual((st, got['resolved']), (200, 1), got)
        st, got = S.call('POST', '/api/mcp/acknowledge_alert', {'alert_id': 'a-2'}, token=self.mcp)
        self.assertEqual(st, 200, got)
        self.assertEqual([a['acknowledged_by'] for a in self.alerts() if a['id'] == 'a-2'], [got['acknowledged_by']])
        self.assertTrue(got['acknowledged_by'])

    def test_with_the_module_off_none_of_them_writes_the_inbox(self):
        self.modules(alerts=False)
        before = self.alerts()
        st, got = S.call('POST', '/api/webhook/in/rpwi_test_alert_token', {'severity': 'high', 'title': 'Disk on fire'})
        self.assertEqual((st, (got or {}).get('module_disabled')), (404, 'alerts'), got)
        st, got = S.call('POST', '/api/itsm/in/rpwi_test_itsm_token', {'ticket_ref': 'OPS-1', 'status': 'Done'})
        self.assertEqual((st, (got or {}).get('module_disabled')), (404, 'alerts'), got)
        st, got = S.call('POST', '/api/mcp/acknowledge_alert', {'alert_id': 'a-2'}, token=self.mcp)
        self.assertEqual((st, (got or {}).get('module_disabled')), (404, 'alerts'), got)
        self.assertEqual(self.alerts(), before, 'the inbox is exactly as it was')

    def test_the_mcp_tool_still_asks_for_its_own_role_first(self):
        """Order: an administrator's token is refused by the role check whether or not the module is on, so a closed module does not tell a caller anything."""
        self.modules(alerts=False)
        st, _got = S.call('POST', '/api/mcp/acknowledge_alert', {'alert_id': 'a-1'}, token=self.admin)
        self.assertEqual(st, 403)

    def test_the_escalation_that_pages_about_open_rows_stops_with_the_module(self):
        cfg = {'escalation': {'enabled': True, 'severities': ['high'], 'tiers': [{'after_minutes': 1, 'target': ''}]}}
        api.save(api.ALERTS_FILE, {'alerts': [{'id': 'a-old', 'alertid': 2, 'ts': 1, 'first_seen': 1, 'event': 'disk_full', 'severity': 'high', 'title': 'Old row', 'payload': {},
                                                'acknowledged_by': None, 'resolved_at': None}]})
        for on, expect in ((False, 0), (True, 1)):
            api.save(api.CONFIG_FILE, dict(cfg, alerts_enabled=on))
            api._LOAD_CACHE.clear()
            sent = []
            with mock.patch.object(api, '_send_webhook_to_url', lambda *a, **k: sent.append(a)):
                api._escalation_tick()
            self.assertEqual(len(sent), expect, f'alerts module {"on" if on else "off"}')
            api.save(api.ALERTS_FILE, {'alerts': [dict(a, escalated_tiers=[]) for a in self.alerts()]})

    def test_the_announcement_of_an_incident_made_of_rows_stops_with_the_module(self):
        for on in (False, True):
            api.save(api.CONFIG_FILE, {'incident_auto_promote_enabled': True, 'alerts_enabled': on})
            api.save(api.INCIDENT_PROMOTE_STATE_FILE, {})
            api._LOAD_CACHE.clear()
            api.run_incident_promotion_if_due()
            stamped = bool((api.load(api.INCIDENT_PROMOTE_STATE_FILE) or {}).get('last_run'))
            self.assertEqual(stamped, on, 'the sweep runs with the module on and does nothing with it off')

    def test_the_auto_triage_that_sends_rows_to_the_ai_provider_stops_with_the_module(self):
        cfg = {'ai': {'enabled': True, 'provider': 'ollama', 'auto_triage': {'enabled': True}}}
        for on in (False, True):
            api.save(api.CONFIG_FILE, dict(cfg, alerts_enabled=on))
            api.save(api.AI_TRIAGE_STATE_FILE, {})
            api._LOAD_CACHE.clear()
            with mock.patch.object(api.ai_provider, 'chat', side_effect=AssertionError('the provider must not be called')):
                api.run_ai_triage_if_due()
            stamped = bool((api.load(api.AI_TRIAGE_STATE_FILE) or {}).get('last_run'))
            self.assertEqual(stamped, on, 'the sweep runs with the module on and does nothing with it off')


class TestPentestIsOffForItsRoutesAndItsTimers(_Base):
    def test_the_targets_and_the_schedules_are_behind_the_switch(self):
        self.modules()
        for verb, path, body in (('GET', '/api/scan-targets', None), ('GET', '/api/scan-schedules', None)):
            st, got = S.call(verb, path, body, token=self.admin)
            self.assertEqual(st, 200, (path, got))                      # control: with the module on both answer
        self.modules(pentest=False)
        for verb, path, body in (('GET', '/api/scan-targets', None), ('POST', '/api/scan-targets', {'target': 'scan.example.com'}), ('DELETE', '/api/scan-targets/x', None),
                                 ('POST', '/api/scan-targets/x/verify', None), ('GET', '/api/scan-schedules', None), ('POST', '/api/scan-schedules', {'cron': '0 3 * * *'}),
                                 ('POST', '/api/scan-schedules/x/run', None), ('POST', '/api/scan-schedules/x/toggle', None), ('DELETE', '/api/scan-schedules/x', None)):
            with self.subTest(path=path, verb=verb):
                st, got = S.call(verb, path, body, token=self.admin)
                self.assertEqual((st, (got or {}).get('module_disabled')), (404, 'pentest'), got)
        self.assertEqual(api.load(api.SCAN_TARGETS_FILE) or {}, {}, 'no target was made')

    def test_a_schedule_that_comes_due_starts_nothing_with_the_module_off(self):
        gate = api.DATA_DIR / '.scan_sched_check'
        fired = []
        for on in (False, True):
            if gate.exists():
                gate.unlink()
            self.modules(pentest=on)
            api.save(api.SCAN_SCHEDULES_FILE, {'s1': {'id': 's1', 'enabled': True, 'cron': '0 3 * * *', 'next_run': 1, 'target': 'scan.example.com'}})
            api._LOAD_CACHE.clear()
            with mock.patch.object(api, '_create_scheduled_scan', lambda s: fired.append((on, s.get('id')))):
                api.run_scheduled_scans_if_due()
        self.assertEqual(fired, [(True, 's1')], 'the schedule fires with the module on, and with it off it starts nothing')

    def test_an_agent_is_handed_no_scan_with_the_module_off(self):
        self.seed_device('h1')
        api.save(api.SCANS_FILE, {'sc1': {'id': 'sc1', 'status': 'queued', 'runner': 'agent', 'target_device_id': 'h1', 'tool': 'lynis', 'created': 1, 'findings': []}})
        self.modules(pentest=False)
        self.assertIsNone(api._claim_agent_scan('h1'))
        self.assertEqual((api.load(api.SCANS_FILE) or {})['sc1']['status'], 'queued', 'the job waits for the module to come back')
        self.modules()
        got = api._claim_agent_scan('h1')
        self.assertEqual((got or {}).get('id'), 'sc1', 'control: with the module on the same call hands the job out')


if __name__ == '__main__':
    unittest.main()
