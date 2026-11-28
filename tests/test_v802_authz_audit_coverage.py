#!/usr/bin/env python3
"""8.0.2: every routed handler that can change something writes an audit entry, or is listed here with the reason it does not.

docs/threat-model.md said "every mutating handler audit-logs" and docs/audit-log.md says the log holds every command sent to a host. An enumeration of the route tables (930 handlers) found
the claim true for most and false for a few that matter:

    DELETE /api/devices/<id>                  a host and all its data were deleted and nothing was written (the bulk delete wrote a count, and named no host)
    reboot, shutdown, update, upgrade,
    network scan and speed test of a host     the command history was the only record: it keeps the last rows and drops them on the SQL backends
    Wake-on-LAN                               a power-on sent to a host, nothing written
    Proxmox guest actions and snapshots       start, shut down, stop, roll back and delete wrote a fleet event with no actor
    POST /api/portal/session                  the link that opens a customer's session was the one sign-in the log did not hold

What this holds:

* the route tables are read the way the server reads them (the exact table, the pattern rows, and the handlers that the bespoke `_route_code_N` branches call, each with the method of its
  `if`), and every handler that takes a method other than GET, or that writes a store from its own body, is in the population;
* a handler of the population reaches `audit_log` within four calls (a gate or a rate limiter is not followed: `require_auth` writes a session stamp and is not the handler's change), or
  reaches the command history (`_queue_command`, `_queue_command_batch`, `log_command`: the actor, the host and the command are the record of a command that went to a host), or is listed in
  EXEMPT with the reason. The list can only shrink: a listed handler that now audits, or is gone, fails;
* the handlers that were fixed are driven through the real routes: the entry is there, it names the host, and what a refused request leaves is stated;
* the survey is checked against planted handlers (a store write with no entry, an outside call with no entry, an entry one helper away, a gate that is not an entry).

The ratio is printed by the test that reads the code: `audited / population`, with the number listed.
"""
import ast
import collections
import json
import os
import pathlib
import re
import sys
import tempfile
import unittest

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-auditcov-'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stores_support as S  # noqa: E402

setUpModule, tearDownModule = S.set_up_module, S.tear_down_module
api = S.api
_CGI = pathlib.Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'

AUDIT = {'audit_log'}
COMMAND_RECORD = {'log_command', '_queue_command', '_queue_command_batch'}
MUT = {'save', '_save', '_save_nb', '_LockedUpdate', '_locked_update', '_DeviceUpdate', 'LockedUpdate', 'entity_set', 'list_append', '_JsonLockedUpdate', '_save_held', 'list_append_chained'}
# Gates, loaders and notifiers are not followed: `require_auth` writes a session stamp, `respond` raises, `fire_webhook` queues a delivery. None of them is the handler's change or its record.
INFRA = re.compile(r'^(verify_token|get_token_from_request|_?require_\w+|_kmip_require_\w+|respond|audit_log|_caller_\w+|_tenancy_\w+|_rate_\w+|_check_rate\w*|_touch\w*|_load_ro|load|'
                   r'_config_ro|_fire_control_plane_change|_defer_after_locks|_locks_held|_get_client_ip|_sanitize_\w+|one_line|fire_webhook|_forward_audit)$')
DEPTH = 4

# ── the reasons ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
AGENT = 'data that an agent, a sensor, a satellite or a daemon sends with its own token or path secret: it arrives, a person changed nothing, and the data is the record'
PUBLIC = 'a step of a sign-in or a public link that changes nothing an administrator chose (a challenge, a logout, a rating); the sign-in or the change that follows is audited'
TEST = 'sends one test message or probe to a destination that was already saved, or runs a dry run; it changes no setting'
READ = 'answers a question from stored data through POST (a search, a query, a preview, a brief, a plan): nothing that is stored changes'
PREF = 'a personal setting of the signed-in account (language, favourites, layout, a saved filter, one browser push subscription): it changes nothing for anyone else'
CACHE = 'a read that also prunes expired rows or stores the answer it worked out while it answers; no setting an administrator chose changes'
REFRESH = 'asks for a refresh of data that the server already holds; no setting changes and the data is public information'

# (file, function) -> why no entry is written. Shrink-only: a handler that audits now, or that is no longer routed, must come off this list.
EXEMPT = {
    ('advisory_handlers.py', 'handle_security_advisory_brief'): READ,
    ('api.py', 'handle_activity_clear'): PREF,
    ('api.py', 'handle_ai_rag_search'): READ,
    ('api.py', 'handle_audit_forward_test'): TEST,
    ('api.py', 'handle_confirmations_list'): CACHE,
    ('api.py', 'handle_dashboard_kinds_set'): 'which kinds of Needs Attention item the Home page hides: a display filter; the findings stay on their own pages',
    ('api.py', 'handle_deadman_ping'): 'a job checking in with its own token (a curl line at the end of a backup script): it records one timestamp and can only make a job look healthy',
    ('api.py', 'handle_debug_log_post'): 'a batch of the browser\'s own debug lines, written to the debug log only while an administrator has debug logging on',
    ('api.py', 'handle_device_host_config_current'): CACHE,
    ('api.py', 'handle_device_host_config_get'): CACHE,
    ('api.py', 'handle_device_icon'): 'the icon a host is shown with in the lists: cosmetic, nothing about access or behaviour',
    ('api.py', 'handle_device_live_sample'): AGENT,
    ('api.py', 'handle_device_live_start'): 'arms a live-sample window of about half a minute for the Live tab of the viewer; no setting is changed',
    ('api.py', 'handle_device_notes'): 'a free-text note on a host: a label, not access or behaviour',
    ('api.py', 'handle_drift_ignore'): 'hides a drift item from the Needs Attention list (a display filter; the drift stays on its page)',
    ('api.py', 'handle_enroll_token_list'): 'a listing that drops the tokens that have expired; nothing an administrator chose changes',
    ('api.py', 'handle_favorites_set'): PREF,
    ('api.py', 'handle_files_archive_chunk'): AGENT,
    ('api.py', 'handle_force_package_scan'): 'asks a host to scan its packages at its next check-in: a refresh, as pressing a reload button is',
    ('api.py', 'handle_iac_generate'): READ,
    ('api.py', 'handle_image_updates_scan'): REFRESH,
    ('api.py', 'handle_integration_test'): TEST,
    ('api.py', 'handle_log_submit'): AGENT,
    ('api.py', 'handle_mailwatch_set'): 'the directories whose file counts a host reports (counts only, nothing of the files is read)',
    ('api.py', 'handle_maintenance_list'): CACHE,
    ('api.py', 'handle_me_lang'): PREF,
    ('api.py', 'handle_mitigate_ai'): 'asks the AI provider about the output of a diagnostic that was already captured and keeps the answer beside it; no setting changes',
    ('api.py', 'handle_monitor_run'): 'runs the saved monitors and stores their results; the monitors themselves are not changed (changing them is audited)',
    ('api.py', 'handle_nav_counts'): CACHE,
    ('api.py', 'handle_oidc_start'): PUBLIC,
    ('api.py', 'handle_otlp_test'): TEST,
    ('api.py', 'handle_otlp_traces_test'): TEST,
    ('api.py', 'handle_packages_submit'): AGENT,
    ('api.py', 'handle_portal_logout'): PUBLIC,
    ('api.py', 'handle_push_channel_test'): TEST,
    ('api.py', 'handle_push_subscribe'): PREF,
    ('api.py', 'handle_push_test'): TEST,
    ('api.py', 'handle_push_unsubscribe'): PREF,
    ('api.py', 'handle_query'): READ,
    ('api.py', 'handle_query_batch'): READ,
    ('api.py', 'handle_query_template_create'): PREF,
    ('api.py', 'handle_query_template_delete'): PREF,
    ('api.py', 'handle_reboot_plan'): READ,
    ('api.py', 'handle_satellite_monitor_results'): AGENT,
    ('api.py', 'handle_scim_groups_collection'): 'SCIM discovery of the role groups: a read, and a POST to it is refused with 501 (roles are made in RemotePower, not by the directory)',
    ('api.py', 'handle_scim_resource_types'): 'SCIM discovery: a fixed description of what the server supports; nothing is stored',
    ('api.py', 'handle_scim_schemas'): 'SCIM discovery: a fixed description of what the server supports; nothing is stored',
    ('api.py', 'handle_scim_service_provider_config'): 'SCIM discovery: a fixed description of what the server supports; nothing is stored',
    ('api.py', 'handle_scripts_dry_run'): 'stores the lint result of a script; the script itself is not changed',
    ('api.py', 'handle_siem_test'): TEST,
    ('api.py', 'handle_snmp_trap_in'): AGENT,
    ('api.py', 'handle_syslog_in'): AGENT,
    ('api.py', 'handle_ui_prefs_clear'): PREF,
    ('api.py', 'handle_ui_prefs_set'): PREF,
    ('api.py', 'handle_version_check'): CACHE,
    ('api.py', 'handle_webauthn_login_begin'): PUBLIC,
    ('api.py', 'handle_webauthn_register_begin'): 'the first step of adding a passkey (a challenge is stored); the step that adds the passkey is audited',
    ('apps_compose_handlers.py', 'handle_compose_fetch'): 'an agent fetching a stack file with its own host token; it is kept off the command queue so that the file does not land in the command log',
    ('attention_handlers.py', 'handle_ignored_add'): 'hides an item from the Needs Attention list (a display filter; the finding stays on its page)',
    ('attention_handlers.py', 'handle_ignored_remove'): 'shows an item in the Needs Attention list again',
    ('attention_handlers.py', 'handle_threshold_preview'): READ,
    ('autonomy_ops_handlers.py', 'handle_autonomy_preview'): READ,
    ('cve_handlers.py', 'handle_cve_refresh_feeds'): REFRESH,
    ('dns_dashboard_handlers.py', 'handle_dns_import_status'): 'reads the state of an import and consumes the marker of a finished one',
    ('flow_handlers.py', 'handle_flow_in'): AGENT,
    ('kmip_handlers.py', 'handle_kmip_daemon_event'): 'the KMIP daemon\'s lifecycle and sign-in events, which are written to the KMIP log (client, operation, peer and result of each); the daemon signs in with its own secret',
    ('kmip_handlers.py', 'handle_kmip_daemon_op'): 'one KMIP operation of a client, written to the KMIP log with the client, the operation and the key id; the daemon signs in with its own secret',
    ('kmip_handlers.py', 'handle_kmip_daemon_state'): 'the KMIP daemon reading the clients it should accept; the daemon signs in with its own secret',
    ('proxmox_handlers.py', 'handle_proxmox_test'): TEST,
    ('scap_handlers.py', 'handle_scap_report'): AGENT,
    ('smart_group_handlers.py', 'handle_smart_group_preview'): READ,
    ('snmp_device_handlers.py', 'handle_snmp_trap_rule_test'): TEST,
    ('sshgw_handlers.py', 'handle_sshgw_agent_check'): AGENT,
    ('threat_sensor_handlers.py', 'handle_threat_events'): AGENT,
    ('tickets_handlers.py', 'handle_ticket_csat'): PUBLIC,
    ('tickets_handlers.py', 'handle_ticket_get'): 'opening a ticket clears its "new customer reply" mark for an operator; nothing an administrator chose changes',
    ('tls_ct_handlers.py', 'handle_tls_internal_webhook'): 'called by the local certificate check cron from the loopback address with an internal header; it fires one event and stores nothing of its own',
}


# ── the survey ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def _callee(n):
    f = n.func
    return f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else '')


def parse(sources):
    """{function name: [(file, Counter of the names it calls)]} for the module-level functions (a method named `get` must not turn every `.get()` into a call into it)."""
    funcs = collections.defaultdict(list)
    for fname, text in sources.items():
        for fn in ast.parse(text).body:
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                funcs[fn.name].append((fname, collections.Counter(_callee(n) for n in ast.walk(fn) if isinstance(n, ast.Call))))
    return funcs


def reach(funcs, name, targets, depth, seen=None):
    seen = seen if seen is not None else set()
    if name in seen:
        return False
    seen.add(name)
    for _f, calls in funcs.get(name, []):
        if any(t in calls for t in targets):
            return True
        if depth > 0 and any(c in funcs and c != name and not INFRA.match(c) and reach(funcs, c, targets, depth - 1, seen) for c in calls):
            return True
    return False


def _methods_in(test):
    text = ast.unparse(test)
    out = set(re.findall(r"\bm == '([A-Z]+)'", text))
    for grp in re.findall(r"\bm in \(([^)]*)\)", text):
        out.update(re.findall(r"'([A-Z]+)'", grp))
    return out


def code_row_methods(api_text):
    """The handlers that the bespoke `_route_code_N` branches call, with the methods of the `if` (or `elif`) that calls each; none named is any method."""
    out = collections.defaultdict(set)

    def visit(node, methods):
        if isinstance(node, ast.If):
            ms = _methods_in(node.test) or methods
            for c in node.body:
                visit(c, ms)
            for c in node.orelse:
                visit(c, methods)
            return
        if isinstance(node, ast.Call) and _callee(node).startswith('handle_'):
            out[_callee(node)].update(methods or {'ANY'})
        for child in ast.iter_child_nodes(node):
            visit(child, methods)
    for fn in ast.parse(api_text).body:
        if isinstance(fn, ast.FunctionDef) and fn.name.startswith('_route_code_'):
            for stmt in fn.body:
                visit(stmt, set())
    return out


def routed_methods():
    """{handler name: methods} from the registry itself: the exact table, the pattern rows and the bespoke branches."""
    out = collections.defaultdict(set)
    for (m, _path), fn in api._build_exact_routes().items():
        out[fn.__name__].add(m)
    for kind, methods, _a, _b, name, _src in api._PATTERN_ROUTE_DEFS:
        if kind != 'code':
            out[name].update(methods or ('ANY',))
    for name, ms in code_row_methods((_CGI / 'api.py').read_text(encoding='utf-8')).items():
        out[name].update(ms)
    return out


def survey(sources, routed, depth=DEPTH):
    """({(file, handler): audited?}, number of module-level functions): every handler that takes a method other than GET, or writes a store from its own body."""
    funcs = parse(sources)
    pop = {}
    for name, methods in routed.items():
        if name not in funcs:
            continue
        writes_inline = any(c in MUT for _f, cc in funcs[name] for c in cc)
        if not (set(methods) - {'GET', 'HEAD'}) and not writes_inline:
            continue
        pop[(funcs[name][0][0], name)] = reach(funcs, name, AUDIT | COMMAND_RECORD, depth)
    return pop, len(funcs)


def _real_sources():
    return {p.name: p.read_text(encoding='utf-8') for p in sorted(_CGI.glob('*.py'))}


# ── the downloads ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
# A request that hands a data set to a person as a file is a person's act (the audit log is mostly changes, by design, and a download is the one read that takes the data away): `GET /api/logs/export`
# gave every host's logs, the SCAP report download a host's report, the fleet SBOM, the patch report as CSV and XML, the host configuration export and a network device's configuration revision
# were taken away with no line to say who did. The backup, the full export, the evidence pack, the audit archive, the diagnostics bundle, the file archive and the KMIP export had one.
AGENT_FILE = 'the agent file that the product publishes: its own code, the same for every installation, fetched by every install and update; it holds none of the installation\'s data'
CALENDAR_FEED = 'a calendar feed of maintenance windows that a calendar program polls every few minutes; a line for each poll would fill the log, and it names a window, not a data set'
DOWNLOAD_EXEMPT = {      # (file, handler) -> why no entry is written. Shrink-only, like EXEMPT.
    ('api.py', 'handle_agent_download'): AGENT_FILE,
    ('api.py', 'handle_win_agent_download'): AGENT_FILE,
    ('api.py', 'handle_calendar_ics'): CALENDAR_FEED,
    ('api.py', 'handle_schedule_ics'): CALENDAR_FEED,
}

PRINTERS_DEPTH = 3


def download_printers(sources):
    """The functions that write a `Content-Disposition` header to the response: a `print(...)` or a `.write(...)` with the header in its arguments. (An e-mail attachment sets the header of
    a MIME part with `add_header`, which is not a download.)"""
    out = set()
    for text in sources.values():
        for fn in ast.parse(text).body:
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for n in ast.walk(fn):
                if isinstance(n, ast.Call) and _callee(n) in ('print', 'write'):
                    for part in ast.walk(n):
                        if isinstance(part, ast.Constant) and isinstance(part.value, (str, bytes)) and 'Content-Disposition' in (part.value.decode('latin-1') if isinstance(part.value, bytes) else part.value):
                            out.add(fn.name)
    return out


def download_survey(sources, routed, depth=DEPTH):
    """{(file, handler): audited?} for every routed handler that is, or reaches within three calls, a function that writes a download header."""
    funcs = parse(sources)
    printers = download_printers(sources)
    pop = {}
    for name in routed:
        if name not in funcs:
            continue
        if name in printers or reach(funcs, name, printers, PRINTERS_DEPTH):
            pop[(funcs[name][0][0], name)] = reach(funcs, name, AUDIT, depth)
    return pop, printers


if __name__ == '__main__' and '--print-downloads' in sys.argv:
    _pop, _printers = download_survey(_real_sources(), routed_methods())
    print(len(_printers), 'functions write a download header:', sorted(_printers))
    for (_f, _n), _v in sorted(_pop.items()):
        print(f'{"audits " if _v else "NO     "} {_f:28s} {_n:40s} {"exempt" if (_f, _n) in DOWNLOAD_EXEMPT else ""}')
    print(len(_pop), 'download handlers;', sum(1 for v in _pop.values() if v), 'audit')
    sys.exit(0)


class TestEveryChangeIsAuditedOrListed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.routed = routed_methods()
        cls.pop, cls.nfun = survey(_real_sources(), cls.routed)

    def test_the_survey_looked_at_the_code(self):
        """Control: a survey that found no handlers, or none that audit, would make the assertions below pass."""
        self.assertEqual(len(self.routed), len([n for n in self.routed if n.startswith('handle_')]), 'every routed name is a handler')
        self.assertGreater(len(self.routed), 900, 'routed handlers')
        self.assertGreater(len(self.pop), 550, 'handlers that take a method other than GET, or write a store from their own body')
        self.assertGreater(sum(1 for v in self.pop.values() if v), 480, 'of them that reach an audit entry or the command history')
        self.assertGreater(sum(1 for v in self.pop.values() if not v), 40, 'the listed ones are found again')

    def test_every_handler_audits_or_is_listed_with_the_reason(self):
        missing = sorted(k for k, v in self.pop.items() if not v and k not in EXEMPT)
        yes = sum(1 for v in self.pop.values() if v)
        self.assertEqual(missing, [], 'a handler takes a method other than GET (or writes a store) and writes no audit entry: `audit_log(actor, "name", detail=...)` after the change (never a '
                                      'secret in the detail), or list it in EXEMPT with the reason. %d of %d audit or record the command, %d are listed.' % (yes, len(self.pop), len(EXEMPT)))

    def test_every_listed_handler_is_still_unaudited_and_still_routed(self):
        gone = sorted(k for k in EXEMPT if k not in self.pop)
        audited = sorted(k for k in EXEMPT if self.pop.get(k) is True)
        self.assertEqual(gone, [], 'these handlers are not routed any more, or no longer change anything: remove them from EXEMPT')
        self.assertEqual(audited, [], 'these handlers write an entry now: remove them from EXEMPT')

    def test_every_reason_is_a_sentence(self):
        for k, why in EXEMPT.items():
            self.assertGreater(len(why), 40, k)

    def test_the_handlers_that_were_fixed_are_in_the_population_and_audit(self):
        for name in ('handle_device_delete', 'handle_devices_bulk_delete', 'handle_wol', 'handle_proxmox_action', 'handle_proxmox_snapshot_action', 'handle_portal_session',
                     'handle_reboot', 'handle_shutdown', 'handle_update_device', 'handle_upgrade_device', 'handle_device_netscan', 'handle_device_speedtest'):
            hits = [v for (f, n), v in self.pop.items() if n == name]
            self.assertEqual(hits, [True], name)

    def test_a_handler_that_the_fix_left_to_the_command_history_alone_is_known(self):
        """The command history is a record (actor, host, command) and is counted as one; the handlers that reach only it are the queue's own callers, listed so that a new one is a decision."""
        only_history = []
        funcs = parse(_real_sources())
        for (f, n), v in self.pop.items():
            if v and not reach(funcs, n, AUDIT, DEPTH):
                only_history.append(n)
        self.assertLessEqual(len(only_history), 3, only_history)


class TestTheSurveyFindsAPlantedHandler(unittest.TestCase):
    def pop(self, src, methods):
        return survey({'planted.py': src}, {'handle_x': methods})[0]

    def test_a_store_write_with_no_entry_is_found(self):
        src = 'def handle_x():\n    actor = require_admin_auth()\n    with _LockedUpdate(X_FILE) as d:\n        d["a"] = 1\n    respond(200, {})\n'
        self.assertEqual(self.pop(src, {'POST'}), {('planted.py', 'handle_x'): False})

    def test_a_call_to_an_outside_system_with_no_entry_is_found(self):
        """The Proxmox shape: nothing is stored, a guest is started."""
        src = 'def handle_x():\n    actor = require_admin_auth()\n    client.guest_action(cfg, "qemu", 100, "start")\n    respond(200, {})\n'
        self.assertEqual(self.pop(src, {'POST'}), {('planted.py', 'handle_x'): False})

    def test_an_entry_one_helper_away_counts(self):
        src = 'def _note(actor):\n    audit_log(actor, "x")\ndef handle_x():\n    actor = require_admin_auth()\n    save(X_FILE, {})\n    _note(actor)\n'
        self.assertEqual(self.pop(src, {'POST'}), {('planted.py', 'handle_x'): True})

    def test_a_command_in_the_history_counts(self):
        src = 'def handle_x():\n    actor = require_admin_auth()\n    _queue_command("h1", "reboot", actor)\n'
        self.assertEqual(self.pop(src, {'POST'}), {('planted.py', 'handle_x'): True})

    def test_a_gate_that_writes_an_entry_is_not_the_handlers_entry(self):
        src = 'def require_odd_gate():\n    audit_log("a", "gate")\ndef handle_x():\n    require_odd_gate()\n    save(X_FILE, {})\n'
        self.assertEqual(self.pop(src, {'POST'}), {('planted.py', 'handle_x'): False})

    def test_a_reader_is_not_in_the_population_and_a_get_that_writes_is(self):
        reader = 'def handle_x():\n    require_auth()\n    respond(200, load(X_FILE))\n'
        self.assertEqual(self.pop(reader, {'GET'}), {})
        writer = 'def handle_x():\n    require_auth()\n    with _LockedUpdate(X_FILE) as d:\n        d.pop("old", None)\n    respond(200, {})\n'
        self.assertEqual(self.pop(writer, {'GET'}), {('planted.py', 'handle_x'): False})

    def test_a_branch_of_a_bespoke_route_takes_the_method_of_its_if(self):
        src = ('def _route_code_9(pi, m):\n    if pi.startswith("/api/x/"):\n        if m == "GET":\n            handle_read()\n        elif m in ("PATCH", "DELETE"):\n            handle_change()\n'
               '        else:\n            respond(404, {})\n        return True\n    return False\n')
        rows = code_row_methods(src)
        self.assertEqual(rows['handle_read'], {'GET'})
        self.assertEqual(rows['handle_change'], {'PATCH', 'DELETE'})

    def test_the_real_registry_gives_the_bespoke_handlers_their_methods(self):
        routed = routed_methods()
        self.assertEqual(routed['handle_device_delete'], {'DELETE'})
        self.assertEqual(routed['handle_proxmox_action'], {'POST'})
        self.assertIn('GET', routed['handle_vpn_clients_list'])


class TestEveryDownloadIsAuditedOrListed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pop, cls.printers = download_survey(_real_sources(), routed_methods())

    def test_the_survey_looked_at_the_code(self):
        """Control: a survey that found no downloads, or none that audit, would make the assertions below pass."""
        self.assertGreaterEqual(len(self.printers), 20, 'functions that write a download header')
        self.assertGreater(len(self.pop), 24, 'routed handlers that are, or reach, one')
        self.assertGreater(sum(1 for v in self.pop.values() if v), 18, 'of them that reach an audit entry')

    def test_every_download_audits_or_is_listed_with_the_reason(self):
        missing = sorted(k for k, v in self.pop.items() if not v and k not in DOWNLOAD_EXEMPT)
        yes = sum(1 for v in self.pop.values() if v)
        print('\n  downloads: %d routed handlers hand a file to a person; %d leave an audit entry, %d are listed with a reason, %d are neither' % (len(self.pop), yes, len(DOWNLOAD_EXEMPT), len(missing)),
              file=sys.stderr)
        self.assertEqual(missing, [], 'a routed handler sends a file (a `Content-Disposition` header) and writes no audit entry: `_audit_host_action(actor, "name", ids, extra=...)` for hosts, or '
                                      '`audit_log(actor, "name", detail=...)`, before the response is written (the request ends there). Never a line of the data in the detail. Or list it in DOWNLOAD_EXEMPT.')

    def test_every_listed_download_is_still_unaudited_and_still_a_download(self):
        gone = sorted(k for k in DOWNLOAD_EXEMPT if k not in self.pop)
        audited = sorted(k for k in DOWNLOAD_EXEMPT if self.pop.get(k) is True)
        self.assertEqual(gone, [], 'not routed any more, or no longer a download: remove from DOWNLOAD_EXEMPT')
        self.assertEqual(audited, [], 'these write an entry now: remove from DOWNLOAD_EXEMPT')
        for k, why in DOWNLOAD_EXEMPT.items():
            self.assertGreater(len(why), 40, k)

    def test_the_downloads_that_were_fixed_are_in_the_population_and_audit(self):
        for name in ('handle_logs_export', 'handle_scap_report_download', 'handle_host_config_export', 'handle_sbom_fleet', 'handle_sbom_device', 'handle_patch_report_csv',
                     'handle_patch_report_xml', 'handle_device_netconfig_revision', 'handle_fleet_query', 'handle_billing_worksheet', 'handle_debug_log_download',
                     'handle_fleet_report', 'handle_site_report'):
            hits = [v for (f, n), v in self.pop.items() if n == name]
            self.assertEqual(hits, [True], name)

    def test_an_email_attachment_is_not_a_download(self):
        """The mail code names the header of a MIME part (`add_header`, `.get`); only a `print` or a `write` of the header is a response."""
        self.assertNotIn('send_email', self.printers)
        self.assertNotIn('_email_attachments', self.printers)


class TestTheDownloadSurveyFindsAPlantedHandler(unittest.TestCase):
    def pop(self, src, extra=''):
        return download_survey({'planted.py': src + extra}, {'handle_x': {'GET'}, 'handle_y': {'GET'}})[0]

    def test_a_handler_that_prints_the_header_with_no_entry_is_found(self):
        src = 'def handle_x():\n    require_auth()\n    print("Content-Disposition: attachment; filename=a.csv")\n    sys.exit(0)\n'
        self.assertEqual(self.pop(src), {('planted.py', 'handle_x'): False})

    def test_a_handler_that_reaches_a_printer_through_a_helper_is_found(self):
        src = 'def _emit(f):\n    print(f"Content-Disposition: attachment; filename={f}")\ndef handle_x():\n    require_auth()\n    _emit("a")\n'
        self.assertEqual(self.pop(src), {('planted.py', 'handle_x'): False})

    def test_an_entry_before_the_file_counts(self):
        src = 'def handle_x():\n    actor = require_auth()\n    audit_log(actor, "x_download")\n    sys.stdout.buffer.write(b"Content-Disposition: attachment\\r\\n")\n'
        self.assertEqual(self.pop(src), {('planted.py', 'handle_x'): True})

    def test_an_entry_one_helper_away_counts(self):
        src = 'def _note(a):\n    audit_log(a, "x")\ndef handle_x():\n    a = require_auth()\n    _note(a)\n    print("Content-Disposition: attachment")\n'
        self.assertEqual(self.pop(src), {('planted.py', 'handle_x'): True})

    def test_a_json_answer_and_a_mail_header_are_not_downloads(self):
        src = 'def handle_x():\n    require_auth()\n    respond(200, {"a": 1})\ndef handle_y():\n    part.add_header("Content-Disposition", "attachment")\n'
        self.assertEqual(self.pop(src), {})


# ── the fixed handlers, driven through the real routes ───────────────────────────────────────────────────────────────────────────────

class _Base(S.Case):
    STORES = S.Case.STORES + ('HISTORY_FILE', 'CONTACTS_FILE', 'PORTAL_STATE_FILE', 'CONTAINERS_FILE', 'BATCH_JOBS_FILE', 'CONFIRMATIONS_FILE')

    def entries(self, *actions):
        api._LOAD_CACHE.clear()
        rows = (api.load(api.AUDIT_LOG_FILE) or {}).get('entries') or []
        return [e for e in rows if not actions or e.get('action') in actions]

    def details(self, action):
        return [e.get('detail', '') for e in self.entries(action)]


class TestDeletingAHostIsAudited(_Base):
    def test_a_deleted_host_leaves_an_entry_that_names_it(self):
        self.seed_device('h1', name='web01')
        st, body = S.call('DELETE', '/api/devices/h1', token=self.admin)
        self.assertEqual(st, 200, body)
        self.assertNotIn('h1', api.load(api.DEVICES_FILE))
        ents = self.entries('device_delete')
        self.assertEqual(len(ents), 1, [e.get('action') for e in self.entries()])
        self.assertEqual(ents[0]['actor'], 'root')
        self.assertIn('device=h1', ents[0]['detail'])
        self.assertIn('name=web01', ents[0]['detail'])

    def test_a_host_that_is_not_there_leaves_no_entry(self):
        st, body = S.call('DELETE', '/api/devices/h9', token=self.admin)
        self.assertEqual(st, 404, body)
        self.assertEqual(self.entries('device_delete'), [])

    def test_the_bulk_delete_names_the_hosts_and_cuts_a_long_list(self):
        for i in range(15):
            self.seed_device('h%02d' % i, name='web%02d' % i)
        ids = ['h%02d' % i for i in range(15)]
        st, body = S.call('POST', '/api/devices/bulk-delete', {'device_ids': ids}, token=self.admin)
        self.assertEqual(st, 200, body)
        self.assertEqual(body['deleted'], 15)
        detail = self.details('devices_bulk_delete')[0]
        self.assertIn('deleted=15/15', detail)
        self.assertIn('web00/h00', detail)
        self.assertIn('web11/h11', detail)
        self.assertNotIn('web12/h12', detail)
        self.assertIn('(+3 more)', detail)
        self.assertLessEqual(len(detail), 512)

    def test_the_incident_timeline_reads_the_new_action_names(self):
        for action in ('device_delete', 'device_reboot', 'device_shutdown', 'device_upgrade', 'device_update'):
            self.assertTrue(action.startswith(api._TIMELINE_AUDIT_PREFIXES), action)


class TestWakeOnLanIsAudited(_Base):
    def setUp(self):
        super().setUp()
        self._sent = api._send_wol
        api._send_wol = lambda dev: (True, {'sent': 1})     # a magic packet on the network is not what this looks at
        self.addCleanup(setattr, api, '_send_wol', self._sent)

    def test_a_power_on_leaves_an_entry(self):
        self.seed_device('h1', name='web01')
        st, body = S.call('POST', '/api/wol', {'device_id': 'h1'}, token=self.admin)
        self.assertEqual(st, 200, body)
        self.assertEqual(self.details('device_wol'), ['device=h1'])

    def test_a_host_that_is_not_there_leaves_none(self):
        st, _body = S.call('POST', '/api/wol', {'device_id': 'h9'}, token=self.admin)
        self.assertEqual(st, 404)
        self.assertEqual(self.entries('device_wol'), [])


class TestPowerAndMaintenanceCommandsAreAudited(_Base):
    """Each went to the command history alone. One host reads `device=<id>`; several read the count and the first ids."""

    ROUTES = (('/api/reboot', 'device_reboot'), ('/api/shutdown', 'device_shutdown'), ('/api/update-device', 'device_update'), ('/api/upgrade-device', 'device_upgrade'))

    def setUp(self):
        super().setUp()
        self.set_cfg(maintenance_mode=False)

    def test_one_host_is_one_entry_that_names_it(self):
        for path, action in self.ROUTES:
            with self.subTest(path):
                self.seed_device('h1', name='web01')
                api.save(api.CMDS_FILE, {})
                st, body = S.call('POST', path, {'device_id': 'h1'}, token=self.admin)
                self.assertEqual(st, 200, (path, body))
                self.assertEqual(self.details(action)[-1], 'device=h1', path)

    def test_several_hosts_are_one_entry_with_the_count_and_the_first_ids(self):
        for i in range(10):
            self.seed_device('h%02d' % i, name='web%02d' % i)
        ids = ['h%02d' % i for i in range(10)]
        for path, action in self.ROUTES:
            with self.subTest(path):
                before = len(self.entries(action))
                api.save(api.CMDS_FILE, {})
                st, body = S.call('POST', path, {'device_ids': ids}, token=self.admin)
                self.assertEqual(st, 200, (path, body))
                new = self.entries(action)[before:]
                self.assertEqual(len(new), 1, (path, new))
                self.assertIn('count=10', new[0]['detail'])
                self.assertIn('h00,h01,h02', new[0]['detail'])
                self.assertIn('(+2 more)', new[0]['detail'])

    def test_a_refused_request_leaves_its_entry_and_queues_nothing(self):
        self.seed_device('h1', name='web01', quarantined=True)
        api.save(api.CMDS_FILE, {})
        st, _body = S.call('POST', '/api/reboot', {'device_id': 'h1'}, token=self.admin)
        self.assertEqual(st, 409)
        self.assertEqual(self.details('device_reboot'), ['device=h1'])
        self.assertFalse((api.load(api.CMDS_FILE) or {}).get('h1'))

    def test_a_batch_that_the_blast_radius_guard_refuses_leaves_none(self):
        for i in range(4):
            self.seed_device('h%d' % i, name='web%d' % i)
        self.set_cfg(batch_max_devices=2)
        st, _body = S.call('POST', '/api/reboot', {'device_ids': ['h0', 'h1', 'h2', 'h3']}, token=self.admin)
        self.assertEqual(st, 403)
        self.assertEqual(self.entries('device_reboot'), [])

    def test_the_network_scan_and_the_speed_test_name_the_host_and_the_range(self):
        self.seed_device('h1', name='web01')
        st, body = S.call('POST', '/api/devices/h1/speedtest', {}, token=self.admin)
        self.assertEqual(st, 200, body)
        st, body = S.call('POST', '/api/devices/h1/netscan', {'subnet': '192.0.2.0/24'}, token=self.admin)
        self.assertEqual(st, 200, body)
        self.assertEqual(self.details('device_speedtest'), ['device=h1'])
        self.assertEqual(self.details('device_netscan'), ['device=h1 subnet=192.0.2.0/24'])

    def test_the_command_history_still_holds_the_command(self):
        """The audit entry is added beside the history, not instead of it."""
        self.seed_device('h1', name='web01')
        st, body = S.call('POST', '/api/reboot', {'device_id': 'h1'}, token=self.admin)
        self.assertEqual(st, 200, body)
        api._LOAD_CACHE.clear()
        rows = (api.load(api.HISTORY_FILE) or {}).get('entries') or []
        self.assertTrue(any(r.get('command') == 'reboot' and r.get('device_id') == 'h1' for r in rows), rows)


class TestProxmoxActionsAreAudited(_Base):
    def setUp(self):
        super().setUp()
        self.set_cfg(proxmox_enabled=True, proxmox_host='pve.example.com', proxmox_node='pve', proxmox_token_id='root@pam!rp', proxmox_token_secret='s3cret-token-value-0123456789')
        pc = api.proxmox_client
        self._saved = {n: getattr(pc, n) for n in ('find_guest_node', 'guest_action', 'create_snapshot', 'rollback_snapshot', 'delete_snapshot', 'guest_name')}
        pc.find_guest_node = lambda *a, **k: 'pve'
        pc.guest_action = lambda *a, **k: {'ok': True}
        pc.create_snapshot = lambda *a, **k: {'ok': True}
        pc.rollback_snapshot = lambda *a, **k: {'ok': True}
        pc.delete_snapshot = lambda *a, **k: {'ok': True}
        pc.guest_name = lambda *a, **k: 'vm100'
        self.addCleanup(lambda: [setattr(pc, n, v) for n, v in self._saved.items()])

    def test_a_guest_action_names_the_guest_and_the_action_and_not_the_token(self):
        st, body = S.call('POST', '/api/proxmox/qemu/100/shutdown', {}, token=self.admin)
        self.assertEqual(st, 200, body)
        ents = self.entries('proxmox_action')
        self.assertEqual(len(ents), 1)
        self.assertEqual(ents[0]['actor'], 'root')
        self.assertEqual(ents[0]['detail'], 'guest=qemu/100 action=shutdown')
        self.assertNotIn('s3cret', json.dumps(self.entries()))

    def test_each_snapshot_action_has_its_own_entry(self):
        for action in ('create', 'rollback', 'delete'):
            st, body = S.call('POST', '/api/proxmox/snapshot', {'type': 'qemu', 'vmid': 100, 'action': action, 'name': 'before-upgrade', 'confirm': 'vm100'}, token=self.admin)
            self.assertEqual(st, 200, (action, body))
            self.assertEqual(self.details('proxmox_snapshot_' + action), ['guest=qemu/100 snapshot=before-upgrade'], action)

    def test_a_refused_snapshot_rollback_leaves_none(self):
        st, _body = S.call('POST', '/api/proxmox/snapshot', {'type': 'qemu', 'vmid': 100, 'action': 'rollback', 'name': 'x', 'confirm': 'wrong name'}, token=self.admin)
        self.assertEqual(st, 400)
        self.assertEqual(self.entries('proxmox_snapshot_rollback'), [])


class TestAPortalSessionIsAudited(_Base):
    def test_the_link_that_opens_a_session_leaves_an_entry_and_not_the_link(self):
        nonce = 'nonce-for-the-test-0123456789abcdef'
        self.set_cfg(portal_enabled=True)
        api.save(api.CONTACTS_FILE, {'contacts': [{'id': 'c1', 'name': 'Alice', 'email': 'alice@example.com', 'site': 'acme', 'portal_enabled': True}]})
        api.save(api.PORTAL_STATE_FILE, {'nonces': {api._portal_hash(nonce): {'contact_id': 'c1', 'expires': self.now + 600}}})
        api._LOAD_CACHE.clear()
        st, body = S.call('POST', '/api/portal/session', {'token': nonce})
        self.assertEqual(st, 200, body)
        ents = self.entries('portal_session_open')
        self.assertEqual(len(ents), 1)
        self.assertEqual(ents[0]['actor'], 'portal:c1')
        self.assertEqual(ents[0]['detail'], 'site=acme')
        self.assertNotIn(nonce, json.dumps(self.entries()))

    def test_a_link_that_is_not_valid_leaves_none(self):
        self.set_cfg(portal_enabled=True)
        st, _body = S.call('POST', '/api/portal/session', {'token': 'no-such-link'})
        self.assertEqual(st, 401)
        self.assertEqual(self.entries('portal_session_open'), [])


class TestTheDownloadsLeaveAnEntry(_Base):
    """Each file that a person takes away is written down: who, which action, how many hosts and in which format. Never a line of the data, and a refused request leaves none."""
    STORES = _Base.STORES + ('LOG_WATCH_FILE', 'NETCONFIG_ARCHIVE_FILE', 'SITES_FILE', 'PACKAGES_FILE', 'SCAP_FILE')

    def setUp(self):
        super().setUp()
        self.seed_device('h1', name='web01', group='prod', sysinfo={'packages': {'manager': 'apt', 'upgradable': 2}})
        self.seed_device('h2', name='web02', group='prod', sysinfo={'packages': {'manager': 'apt', 'upgradable': 0}})
        self.add_user('vic', 'viewer', 'Passw0rd!-vic')
        self.viewer = self.sign_in('vic', 'Passw0rd!-vic')

    def get(self, path, token=None, query=''):
        st, raw = S.call('GET', path, token=token or self.admin, raw=True, query=query)
        return st, raw

    def one(self, action):
        ents = self.entries(action)
        self.assertEqual(len(ents), 1, (action, [e.get('action') for e in self.entries()]))
        return ents[0]

    def test_the_logs_export_names_who_how_many_hosts_and_lines_and_never_a_line(self):
        marker = 'the-log-line-that-must-not-reach-the-audit-log'
        api.save(api.LOG_WATCH_FILE, {'h1': {'units': {'sshd': [{'ts': self.now - 5, 'line': marker + ' one'}, {'ts': self.now - 4, 'line': marker + ' two'}]}},
                                       'h2': {'units': {'sshd': [{'ts': self.now - 3, 'line': marker + ' three'}]}}})
        api._LOAD_CACHE.clear()
        st, raw = self.get('/api/logs/export', token=self.viewer, query='format=ndjson')
        self.assertEqual(st, 200, raw[:200])
        self.assertIn(marker.encode(), raw)
        ent = self.one('logs_export')
        self.assertEqual(ent['actor'], 'vic', 'any signed-in role may export, and the entry names it')
        self.assertEqual(ent['detail'], 'count=2 devices=h1,h2 lines=3 format=ndjson')
        self.assertNotIn(marker, json.dumps(self.entries()))
        st, raw = self.get('/api/logs/export', query='device=h1&format=csv')
        self.assertEqual(st, 200)
        self.assertEqual(self.entries('logs_export')[-1]['detail'], 'device=h1 lines=2 format=csv')

    def test_a_refused_logs_export_leaves_none(self):
        st, _raw = self.get('/api/logs/export', query='device=h9')
        self.assertEqual(st, 404)
        self.assertEqual(self.entries('logs_export'), [])

    def test_a_scap_report_taken_with_a_session_is_written_down_and_one_taken_with_a_link_is_written_down_when_the_link_is_made(self):
        api.SCAP_REPORTS_DIR.mkdir(parents=True, exist_ok=True)
        (api.SCAP_REPORTS_DIR / 'h1.html.gz').write_bytes(__import__('gzip').compress(b'<html>scap report</html>'))
        st, raw = self.get('/api/scap/h1/report', token=self.viewer)
        self.assertEqual(st, 200, raw[:200])
        ent = self.one('scap_report_download')
        self.assertEqual((ent['actor'], ent['detail']), ('vic', 'device=h1'))
        st, body = S.call('POST', '/api/scap/h1/report-ticket', token=self.viewer)
        self.assertEqual(st, 200, body)
        link = self.one('scap_report_link')
        self.assertEqual((link['actor'], link['detail']), ('vic', 'device=h1'))
        self.assertNotIn('ticket=', json.dumps(self.entries()), 'the link itself is not in the log')
        st, raw = S.call('GET', body['url'].split('?')[0], raw=True, query=body['url'].split('?', 1)[1])
        self.assertEqual(st, 200, raw[:200])
        self.assertEqual(len(self.entries('scap_report_download')), 1, 'the link was written down when it was made, not again when it was used')
        st, _raw = self.get('/api/scap/h9/report')
        self.assertIn(st, (404,))
        self.assertEqual(len(self.entries('scap_report_download')), 1)

    def test_the_fleet_files_name_the_hosts_and_the_format(self):
        for path, query, action, detail in (('/api/sbom', 'format=cyclonedx', 'sbom_export', 'count=2 devices=h1,h2 format=cyclonedx'),
                                            ('/api/devices/h1/sbom', 'format=spdx', 'sbom_download', 'device=h1 format=spdx'),
                                            ('/api/patch-report/csv', '', 'patch_report_export', 'count=2 devices=h1,h2 format=csv'),
                                            ('/api/fleet/query', 'format=csv', 'fleet_query_export', 'count=2 devices=h1,h2 format=csv')):
            with self.subTest(path=path):
                st, raw = self.get(path, token=self.viewer, query=query)
                self.assertEqual(st, 200, (path, raw[:200]))
                ent = self.one(action)
                self.assertEqual((ent['actor'], ent['detail']), ('vic', detail))
        st, raw = self.get('/api/patch-report/xml', token=self.viewer)
        self.assertEqual(st, 200)
        self.assertEqual(self.entries('patch_report_export')[-1]['detail'], 'count=2 devices=h1,h2 format=xml')

    def test_what_the_page_draws_leaves_none(self):
        """Control: the JSON that the pages read is not a download (the log is for changes and for files that leave)."""
        for path, query in (('/api/fleet/query', ''), ('/api/report/fleet', ''), ('/api/patch-report', '')):
            st, _raw = self.get(path, token=self.viewer, query=query)
            self.assertEqual(st, 200, path)
        self.assertEqual([e for e in self.entries() if e.get('action') in ('fleet_query_export', 'report_download', 'patch_report_export')], [])

    def test_the_report_files_name_the_report_and_the_format(self):
        api.save(api.SITES_FILE, {'s1': {'name': 'Acme HQ'}})
        api._LOAD_CACHE.clear()
        st, raw = self.get('/api/report/fleet', query='format=csv')
        self.assertEqual(st, 200, raw[:200])
        st, raw = self.get('/api/report/site/s1', query='format=csv')
        self.assertEqual(st, 200, raw[:200])
        self.assertEqual(self.details('report_download'), ['report=fleet format=csv', 'report=site site=s1 format=csv'])

    def test_the_host_configuration_export_names_the_hosts(self):
        devs = api.load(api.DEVICES_FILE)
        devs['h1']['host_config'] = {'desired': {'sudoers': 'alice ALL=(ALL) ALL'}}
        api.save(api.DEVICES_FILE, devs)
        api._LOAD_CACHE.clear()
        st, raw = self.get('/api/host-config/export', token=self.viewer)
        self.assertEqual(st, 200, raw[:200])
        ent = self.one('host_config_export')
        self.assertEqual((ent['actor'], ent['detail']), ('vic', 'device=h1'))
        self.assertNotIn('sudoers', json.dumps(self.entries()))

    def test_the_billing_worksheet_and_the_debug_log_and_a_network_configuration_are_written_down(self):
        self.set_cfg(billing_enabled=True)
        api.save(api.SITES_FILE, {'s1': {'name': 'Acme HQ'}})
        api.DEBUG_LOG_FILE.write_text('debug line one\n')
        api.save(api.NETCONFIG_ARCHIVE_FILE, {'h1': [{'id': 'r1', 'ts': self.now, 'text': 'hostname core-switch\nenable secret 5 $1$abc', 'bytes': 40}]})
        api._LOAD_CACHE.clear()
        st, raw = self.get('/api/billing/worksheet', query='site=s1&month=2026-01&format=csv')
        self.assertEqual(st, 200, raw[:200])
        self.assertEqual(self.one('billing_worksheet_export')['detail'], 'site=s1 month=2026-01 lines=0')
        st, raw = self.get('/api/debug-log')
        self.assertEqual(st, 200, raw[:200])
        self.assertEqual(self.one('debug_log_download')['detail'], 'bytes=15')
        st, raw = self.get('/api/devices/h1/netconfig/r1', query='format=download')
        self.assertEqual(st, 200, raw[:200])
        ent = self.one('netconfig_download')
        self.assertEqual(ent['detail'], 'device=h1 revision=r1 bytes=%d' % len('hostname core-switch\nenable secret 5 $1$abc'))
        self.assertNotIn('core-switch', json.dumps(self.entries()))


if __name__ == '__main__':
    unittest.main()
