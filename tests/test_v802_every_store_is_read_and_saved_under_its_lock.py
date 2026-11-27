#!/usr/bin/env python3
"""8.0.2: a store that two requests can reach is read and saved under its lock, in every function of the server, and the list of those that are not is closed.

`tests/test_device_write_locks.py` holds the rule for DEVICES_FILE, `tests/test_users_write_locks.py` for USERS_FILE and `tests/test_host_written_store_locks.py` for the stores a host
writes. The rule is the same for every other store, and the code applied it in most places and missed it in others: a handler that read the document, changed its row and saved the
whole document put back whatever another request had written in between. 129 functions of server/cgi-bin did that, 69 of them in the same function and 60 with the read behind a
helper (`_ansible_load()`, `_cmdb_load()`), with 14 of the stores already locked by a sibling function. The ones that reach furthest: satellites (a create and a delete that meet can put a
revoked satellite back, token and all), the CMDB (a credential rotated or deleted on one host came back from the copy another request held, because every writer saves every host's
record), the auto-patch policies and the sweep that fires them (a policy switched off while the sweep ran was switched on again, and the hosts were patched), the Ansible playbooks (a run
takes up to 15 minutes and then saved the document it had read before it), the custom scripts that agents run as root, the schedule, the watch grants and the audit log clear.

Three halves:

  * a ratchet over the class, by syntax tree over every module of server/cgi-bin: a function that loads a `*_FILE` store, directly or through a helper it calls, and saves the same store
    with no `_LockedUpdate` of it around the save fails the build unless it is listed below with the reason. The list can only shrink (a listed pair that is no longer one fails too), and
    the population is measured and printed, so a parse that finds nothing cannot pass;
  * the converted handlers, driven from threads against the real storage on both backends: N requests at once keep N writes (the old code kept one of eight, with the save made slow
    enough to open the window every time);
  * the sweeps that run on every request (the schedule, the auto-patch policies, the backup jobs): a job added or switched off while they fire is kept as it was written, a due job is fired
    once however many sweeps meet in its minute, and one job that cannot be fired does not take the others of the same minute with it.
"""
import ast
import contextlib
import io
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-locks-'))
_ROOT = Path(__file__).resolve().parent.parent
_CGI = _ROOT / 'server' / 'cgi-bin'
sys.path.insert(0, str(_CGI))

import api  # noqa: E402

# ── the class ────────────────────────────────────────────────────────────────────────────────────────────────────────────

_CADENCE = ('a cadence sweep: its due check and its stamp are not one step, so two requests that meet at the boundary of its interval can both run it (the work done twice; no record '
            'an operator edited is held in the store). The default install runs the sweeps from one out-of-band scheduler that holds a leader lock, which leaves only the opt-in cadence '
            'that rides on requests. The claim of the slot under the lock before the run, as one helper for these sweeps, is open work')
_RING = ('a log ring that is written bare: when two writers meet one diagnostic line is lost. Nothing an operator edited and nothing a host reported is kept in it, and the SQL '
         'backends that append one row per entry (`list_append`) do not lose it')

# (file, function, store) -> why the bare read and save is kept
EXEMPT = {
    ('api.py', '_check_health_webhooks', 'HEALTH_ALERT_STATE_FILE'): _CADENCE,
    ('api.py', '_persist_integration_results', 'INTEG_STATE_FILE'): _CADENCE,
    ('api.py', '_refresh_kev_epss_now', 'KEV_EPSS_FILE'): _CADENCE,
    ('api.py', '_retention_sweep_if_due', 'RETENTION_STATE_FILE'): _CADENCE,
    ('api.py', '_scan_images', 'IMAGE_UPDATES_FILE'): _CADENCE,
    ('api.py', '_sqlite_maintenance_if_due', 'SQLITE_MAINT_FILE'): _CADENCE,
    ('api.py', 'run_cloud_sync_if_due', 'CLOUD_SYNC_STATE_FILE'): _CADENCE,
    ('api.py', 'run_invoice_reminders_if_due', 'INVOICE_REMINDER_STATE_FILE'): _CADENCE,
    ('api.py', 'run_mailflow_if_due', 'MAILFLOW_STATE_FILE'): _CADENCE,
    ('api.py', 'run_sidecar_watch_if_due', 'SIDECAR_STATE_FILE'): _CADENCE,
    ('api.py', 'run_wan_ip_check_if_due', 'WAN_STATE_FILE'): _CADENCE,
    ('api.py', 'run_warranty_lookup_if_due', 'WARRANTY_CACHE_FILE'): _CADENCE,
    ('rack_ipam_handlers.py', 'run_ipam_conflicts_if_due', 'IPAM_STATE_FILE'): _CADENCE,
    ('tls_ct_handlers.py', 'run_ct_watch_if_due', 'CT_WATCH_FILE'): _CADENCE,
    ('api.py', '_log_email', 'WEBHOOK_LOG_FILE'): _RING,
    ('api.py', '_log_webhook', 'WEBHOOK_LOG_FILE'): _RING,
    ('api.py', '_record_slow_handler', 'SLOW_HANDLERS_FILE'): _RING,
    ('api.py', '_record_metrics', 'METRICS_FILE'):
        'the branch of the JSON backend only; the SQL backends, which are the default, append one row to a table. A lost update is one point of a chart, and the JSON store keeps the '
        'last window of every host in one blob',
    ('api.py', '_persist_monitor_results', 'MON_HIST_FILE'):
        'the branch of the JSON backend only (the SQL backends write the rows that ran); a lost update is one entry of a monitor history, and the state that decides an alert is kept '
        'in the settings document',
    ('provisioning_handlers.py', '_rollout_tick', 'DEVICES_FILE'):
        'the one bare save of DEVICES_FILE that tests/test_device_write_locks.py permits: it writes the device store while it holds the lock of ROLLOUTS_FILE and cannot take a second '
        'lock on the SQL backends',
}

_TARGETS = ('the targets of a monitor or the results of its last scan: the page adds or removes a target and a scan writes the results, each from the document it read, so a target added or a '
            'result written at the same moment can be lost (an administrator adds the target again, the next scan writes the result again). No secret is kept in it and no authorization decision '
            'reads it')
_DERIVED = ('a cache that is rebuilt from the stores it is derived from (the RAG index), a status line (the marks the sweeps leave for the self-observation page) or the state of a fetch '
            'that starts again from the mailbox: a lost write is a stale line until the next run')
_REPLACED = ('a document that one administrator replaces whole from the request (the software policy ruleset, the billing settings): two browsers that save together keep the last one, '
             'as for any settings form; nothing is merged from a copy that was read earlier')

# (file, function, store) -> why the bare read and save is kept, for the pairs whose read is behind a helper the function calls
EXEMPT_VIA_HELPER = {
    ('api.py', 'handle_billing_config', 'BILLING_FILE'): _REPLACED,
    ('api.py', 'handle_software_policy', 'SOFTWARE_POLICY_FILE'): _REPLACED,
    ('api.py', '_rag_get_index', 'RAG_INDEX_FILE'): _DERIVED,
    ('api.py', '_rag_reindex', 'RAG_INDEX_FILE'): _DERIVED,
    ('api.py', '_self_obs_mark', 'SELF_OBS_FILE'): _DERIVED,
    ('dmarc_handlers.py', '_fetch_dmarc_reports', 'DMARC_REPORTS_FILE'): _DERIVED,
    ('dmarc_handlers.py', 'handle_dmarc_add', 'DMARC_TARGETS_FILE'): _TARGETS,
    ('dmarc_handlers.py', 'handle_dmarc_delete', 'DMARC_TARGETS_FILE'): _TARGETS,
    ('dmarc_handlers.py', 'handle_dmarc_delete', 'DMARC_RESULTS_FILE'): _TARGETS,
    ('dmarc_handlers.py', 'handle_dmarc_scan', 'DMARC_RESULTS_FILE'): _TARGETS,
    ('api.py', 'handle_reputation_add', 'IP_REP_TARGETS_FILE'): _TARGETS,
    ('api.py', 'handle_reputation_delete', 'IP_REP_TARGETS_FILE'): _TARGETS,
    ('api.py', 'handle_reputation_delete', 'IP_REP_RESULTS_FILE'): _TARGETS,
    ('api.py', 'handle_reputation_scan', 'IP_REP_RESULTS_FILE'): _TARGETS,
    ('api.py', 'run_reputation_scan_if_due', 'IP_REP_RESULTS_FILE'): _TARGETS,
    ('api.py', 'handle_resolver_health_add', 'RESOLVER_HEALTH_TARGETS_FILE'): _TARGETS,
    ('api.py', 'handle_resolver_health_delete', 'RESOLVER_HEALTH_TARGETS_FILE'): _TARGETS,
    ('api.py', 'handle_resolver_health_delete', 'RESOLVER_HEALTH_RESULTS_FILE'): _TARGETS,
    ('api.py', 'handle_resolver_health_scan', 'RESOLVER_HEALTH_RESULTS_FILE'): _TARGETS,
    ('api.py', 'run_resolver_health_if_due', 'RESOLVER_HEALTH_RESULTS_FILE'): _TARGETS,
    ('tls_ct_handlers.py', 'handle_tls_add', 'TLS_TARGETS_FILE'): _TARGETS,
    ('tls_ct_handlers.py', 'handle_tls_delete', 'TLS_TARGETS_FILE'): _TARGETS,
    ('tls_ct_handlers.py', 'handle_tls_delete', 'TLS_RESULTS_FILE'): _TARGETS,
    ('tls_ct_handlers.py', 'run_tls_scan_if_due', 'TLS_RESULTS_FILE'): _TARGETS,
    ('cmdb_handlers.py', 'handle_cmdb_vault_change', 'CMDB_VAULT_FILE'):
        'the passphrase rotation rewrites four stores and then the vault metadata, and the SQL backends cannot hold one lock inside another, so it cannot take the locks of all of them: a '
        'credential saved while it runs is encrypted under the old key. It needs a transaction over several stores in the storage layer, and it is open work (see the review of 8.0.2)',
}

LOADERS = {'load', '_load_ro', '_load_uncached', 'load_cached', '_load_nb'}
SAVERS = {'save', '_save', '_save_nb'}                  # `_save_held` is a save under a lock the caller holds: not a bare save by definition
LOCKERS = {'_LockedUpdate', '_locked_update', 'LockedUpdate', '_DeviceUpdate', 'locked_update'}


def _callee(node):
    f = node.func
    if isinstance(f, ast.Name):
        return f.id
    if isinstance(f, ast.Attribute):
        return f.attr
    return ''


def _store_of(call):
    if not call.args:
        return None
    a = call.args[0]
    if isinstance(a, ast.Name):
        return a.id
    if isinstance(a, ast.Attribute):
        return a.attr
    return None


class _Unit(ast.NodeVisitor):
    """One function: the stores it loads, and each save with whether a lock on the same store stands around it. A nested function is a unit of its own."""

    def __init__(self, fn):
        self.fn = fn
        self.loads = {}
        self.saves = []
        self.locks = set()
        self._held = []

    def visit_FunctionDef(self, node):
        if node is self.fn:
            self.generic_visit(node)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_With(self, node):
        pushed = 0
        for item in node.items:
            ce = item.context_expr
            if isinstance(ce, ast.Call) and _callee(ce) in LOCKERS:
                s = _store_of(ce)
                self._held.append(s or '?')
                self.locks.add(s or '?')
                pushed += 1
        for stmt in node.body:
            self.visit(stmt)
        for _ in range(pushed):
            self._held.pop()

    visit_AsyncWith = visit_With

    def visit_Call(self, node):
        c, s = _callee(node), _store_of(node)
        if s and s.endswith('_FILE'):
            if c in LOADERS:
                self.loads.setdefault(s, node.lineno)
            elif c in SAVERS:
                self.saves.append((s, node.lineno, s in self._held or '?' in self._held))
        self.generic_visit(node)


def survey(sources=None):
    """(bare pairs {(file, function, store): (load line, save line)}, pairs whose read is behind a helper {(file, function, store): helper}, functions seen, functions holding a lock,
    saves seen). A helper is a function the saving function calls by name that loads the store itself (`_ansible_load()`, `_cmdb_load()`): one step of the call graph."""
    sources = sources if sources is not None else {p.name: p.read_text(encoding='utf-8') for p in sorted(_CGI.glob('*.py'))}
    bare, via, nfn, nlock, nsave = {}, {}, 0, 0, 0
    units = []
    loads_by_name = {}
    for fname, text in sources.items():
        for fn in ast.walk(ast.parse(text)):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            u = _Unit(fn)
            u.visit(fn)
            nfn += 1
            nlock += 1 if u.locks else 0
            calls = {_callee(n) for n in ast.walk(fn) if isinstance(n, ast.Call)} - {''}
            units.append((fname, fn.name, u, calls))
            loads_by_name.setdefault(fn.name, set()).update(u.loads)
    for fname, name, u, calls in units:
        for store, line, locked in u.saves:
            nsave += 1
            if locked:
                continue
            if store in u.loads:
                bare.setdefault((fname, name, store), (u.loads[store], line))
                continue
            helpers = sorted(c for c in calls if c != name and store in loads_by_name.get(c, ()))
            if helpers:
                via.setdefault((fname, name, store), helpers[0])
    return bare, via, nfn, nlock, nsave


class TestNoFunctionReadsAndSavesAStoreWithNoLock(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bare, cls.via, cls.nfn, cls.nlock, cls.nsave = survey()

    def test_the_survey_looked_at_the_code(self):
        """Control: a parse that finds no functions, or none that lock, would make every assertion here pass."""
        self.assertGreater(self.nfn, 3000, 'functions seen')
        self.assertGreater(self.nlock, 150, 'functions that hold a _LockedUpdate')
        self.assertGreater(self.nsave, 40, 'save sites of a *_FILE store')
        self.assertGreater(len(self.bare), 10, 'the listed bare pairs are found again, so the survey still sees what it was written to see')
        self.assertGreater(len(self.via), 10, 'the listed pairs with a read behind a helper are found again')

    def test_a_bare_read_and_save_of_a_store_is_listed_or_absent(self):
        new = sorted(k for k in self.bare if k not in EXEMPT)
        self.assertEqual(new, [], 'a function loads a store and saves it with no lock of that store around the save (a lost update when two requests meet). Take the lock: `with '
                                  '_LockedUpdate(STORE) as doc:` and change `doc` in place. %d functions hold a lock, %d pairs are bare, %d of them listed.'
                         % (self.nlock, len(self.bare), len(EXEMPT)))

    def test_a_save_after_a_read_through_a_helper_is_listed_or_absent(self):
        new = sorted(k for k in self.via if k not in EXEMPT_VIA_HELPER)
        self.assertEqual(new, [], 'a function saves a store it read through a helper (`_xxx_load()`) with no lock of the store around the save: the same lost update with the read out of sight. '
                                  'Take the lock and change the document it gives you in place. %d pairs of this kind, %d of them listed.' % (len(self.via), len(EXEMPT_VIA_HELPER)))

    def test_every_listed_pair_is_still_a_bare_pair(self):
        stale = sorted(k for k in EXEMPT if k not in self.bare)
        self.assertEqual(stale, [], 'these functions no longer read and save the store bare (or no longer exist); remove them from EXEMPT')
        stale = sorted(k for k in EXEMPT_VIA_HELPER if k not in self.via)
        self.assertEqual(stale, [], 'these functions no longer save a store they read through a helper (or no longer exist); remove them from EXEMPT_VIA_HELPER')

    def test_every_reason_is_a_sentence(self):
        for key, why in list(EXEMPT.items()) + list(EXEMPT_VIA_HELPER.items()):
            self.assertGreater(len(why), 60, key)

    def test_the_converted_functions_are_not_bare_pairs(self):
        for fname, fn, store in (('api.py', 'handle_calendar_add', 'CALENDAR_FILE'), ('api.py', 'handle_satellites_delete', 'SATELLITES_FILE'),
                                 ('api.py', 'handle_scripts_update', 'SCRIPTS_FILE'), ('api.py', 'handle_schedule_add', 'SCHEDULE_FILE'), ('api.py', 'handle_tasks_delete', 'TASKS_FILE'),
                                 ('api.py', 'handle_audit_log_clear', 'AUDIT_LOG_FILE'), ('apps_compose_handlers.py', 'handle_compose_stack_create', 'COMPOSE_STACKS_FILE'),
                                 ('kmip_handlers.py', 'handle_kmip_log_clear', 'KMIP_LOG_FILE'), ('api.py', '_resolve_longpoll', 'LONGPOLL_FILE'), ('api.py', 'log_command', 'HISTORY_FILE')):
            self.assertNotIn((fname, fn, store), self.bare)


class TestTheSurveyFailsOnAPlantedPair(unittest.TestCase):
    """The class gate, shown to fail: a function with the pair, in a copy of a module, is found."""

    PLANT = 'def handle_planted_add():\n    d = load(CALENDAR_FILE)\n    d["x"] = 1\n    save(CALENDAR_FILE, d)\n'
    HIDDEN = 'def _cal_load():\n    return load(CALENDAR_FILE)\n\n\ndef handle_planted_add():\n    d = _cal_load()\n    d["x"] = 1\n    save(CALENDAR_FILE, d)\n'
    LOCKED = 'def handle_planted_add():\n    with _LockedUpdate(CALENDAR_FILE) as d:\n        d["x"] = 1\n'

    def test_a_bare_pair_is_found(self):
        bare, via, *_ = survey({'planted.py': self.PLANT})
        self.assertEqual(list(bare), [('planted.py', 'handle_planted_add', 'CALENDAR_FILE')])

    def test_a_read_behind_a_helper_is_found(self):
        bare, via, *_ = survey({'planted.py': self.HIDDEN})
        self.assertEqual(bare, {})
        self.assertEqual(via, {('planted.py', 'handle_planted_add', 'CALENDAR_FILE'): '_cal_load'})

    def test_the_same_function_under_the_lock_is_not(self):
        bare, via, *_ = survey({'planted.py': self.LOCKED})
        self.assertEqual((bare, via), ({}, {}))

    def test_a_lock_on_another_store_does_not_cover_it(self):
        text = 'def f():\n    with _LockedUpdate(OTHER_FILE) as o:\n        d = load(CALENDAR_FILE)\n        save(CALENDAR_FILE, d)\n'
        bare, via, *_ = survey({'planted.py': text})
        self.assertEqual(list(bare), [('planted.py', 'f', 'CALENDAR_FILE')])

    def test_a_save_in_a_nested_function_is_not_covered_by_the_lock_of_the_outer_one(self):
        text = 'def f():\n    with _LockedUpdate(CALENDAR_FILE) as d:\n        def later():\n            x = load(CALENDAR_FILE)\n            save(CALENDAR_FILE, x)\n        d["a"] = 1\n'
        bare, via, *_ = survey({'planted.py': text})
        self.assertEqual(list(bare), [('planted.py', 'later', 'CALENDAR_FILE')])


# ── the handlers, from threads ───────────────────────────────────────────────────────────────────────────────────────────

_TL = threading.local()


class _Harness(unittest.TestCase):
    """The stores the handlers write are moved to a folder of their own (the file name is the key of the SQL backends, so it is taken from the attribute replaced), the
    authentication is answered, and `save` is made slow: between the read and the write of a bare pair that is a window every thread falls into, with a lock it is not."""

    FILES = ('SATELLITES_FILE', 'CALENDAR_FILE', 'CMD_LIBRARY_FILE', 'SCRIPTS_FILE', 'SITES_FILE', 'TASKS_FILE', 'SCAN_TARGETS_FILE', 'LONGPOLL_FILE', 'SCHEDULE_FILE',
             'DEVICES_FILE', 'CMDS_FILE', 'CONFIG_FILE', 'HISTORY_FILE', 'AUTOPATCH_FILE', 'ANSIBLE_FILE', 'CUSTOM_SCRIPTS_FILE', 'BACKUP_JOBS_FILE', 'PROVISION_FILE', 'MAINT_FILE',
             'CMDB_FILE', 'LINKS_FILE', 'TUNNELS_FILE', 'TIMESHEET_WATCH_FILE', 'USERS_FILE', 'ALERT_MUTES_FILE')
    FUNCS = ('verify_token', 'get_token_from_request', 'require_admin_auth', 'require_write_role', 'audit_log', 'log_command', '_caller_scope', 'method', 'get_body', 'respond')

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='rp-v802-locks-'))
        self._files = {n: getattr(api, n) for n in self.FILES}
        for n, old in self._files.items():
            setattr(api, n, self.tmp / old.name)
        self._funcs = {n: getattr(api, n) for n in self.FUNCS}
        self._real_save = api.save
        real_save = self._real_save

        def slow_save(path, data, *a, **k):
            time.sleep(0.004)
            return real_save(path, data, *a, **k)

        def respond(status, body=None, *a, **k):
            _TL.status = status
            _TL.out = body
            raise api.HTTPError(status, body)
        api.save = slow_save
        api.verify_token = lambda t: ('root', 'admin')
        api.get_token_from_request = lambda: 't'
        api.require_admin_auth = lambda: 'root'
        api.require_write_role = lambda *a, **k: 'root'
        api.audit_log = lambda *a, **k: None
        api.log_command = lambda *a, **k: None
        api._caller_scope = lambda: None
        api.method = lambda: getattr(_TL, 'method', 'POST')
        api.get_body = lambda: json.dumps(getattr(_TL, 'body', {})).encode()
        api.respond = respond
        api._LOAD_CACHE.clear()

    def tearDown(self):
        api.save = self._real_save
        for n, v in self._funcs.items():
            setattr(api, n, v)
        for n, v in self._files.items():
            setattr(api, n, v)
        api._LOAD_CACHE.clear()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def together(self, handler, bodies, *args):
        """Call `handler` once per body, all at the same moment; return what each answered."""
        gate = threading.Barrier(len(bodies))
        got = [None] * len(bodies)

        def work(i):
            _TL.body, _TL.status = bodies[i], None
            gate.wait()
            try:
                handler(*args)
            except api.HTTPError:
                pass
            except BaseException as exc:    # noqa: BLE001
                _TL.status = 'EXC %s: %s' % (type(exc).__name__, exc)
            got[i] = _TL.status
        threads = [threading.Thread(target=work, args=(i,)) for i in range(len(bodies))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return got

    def fresh(self, name):
        api._LOAD_CACHE.clear()
        return api.load(getattr(api, name))


class TestAtOnceKeepsEveryWrite(_Harness):
    N = 8

    def assertAllKept(self, statuses, kept, what):
        self.assertTrue(all(isinstance(s, int) and 200 <= s < 300 for s in statuses), (what, statuses))
        self.assertEqual(kept, self.N, '%s: %d requests at once kept %d writes' % (what, self.N, kept))

    def test_satellites(self):
        got = self.together(api.handle_satellites_create, [{'name': 's%d' % i} for i in range(self.N)])
        self.assertAllKept(got, len(self.fresh('SATELLITES_FILE')), 'satellites')

    def test_a_delete_and_a_create_that_meet_keep_both(self):
        """The revocation case: with a satellite saved from an older copy, the one that was deleted came back."""
        api.save(api.SATELLITES_FILE, {'old-1': {'name': 'old', 'token_hash': 'x', 'created': 1, 'last_seen': None, 'last_ip': '', 'scanner': False}})
        api._LOAD_CACHE.clear()
        out = {}

        def delete():
            _TL.body, _TL.status = {}, None
            gate.wait()
            try:
                api.handle_satellites_delete('old-1')
            except api.HTTPError:
                pass
            out['delete'] = _TL.status

        def create():
            _TL.body, _TL.status = {'name': 'new'}, None
            gate.wait()
            try:
                api.handle_satellites_create()
            except api.HTTPError:
                pass
            out['create'] = _TL.status
        gate = threading.Barrier(2)
        ts = [threading.Thread(target=delete), threading.Thread(target=create)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        left = self.fresh('SATELLITES_FILE')
        self.assertNotIn('old-1', left, 'the satellite that was revoked was put back: %r' % out)
        self.assertEqual(sorted(v['name'] for v in left.values()), ['new'], out)

    def test_calendar(self):
        got = self.together(api.handle_calendar_add, [{'title': 'e%d' % i, 'start': '2026-05-01T03:00:00Z'} for i in range(self.N)])
        self.assertAllKept(got, len((self.fresh('CALENDAR_FILE') or {}).get('events') or []), 'calendar')

    def test_command_library(self):
        got = self.together(api.handle_cmd_library_add, [{'name': 'n%d' % i, 'cmd': 'uptime'} for i in range(self.N)])
        self.assertAllKept(got, len((self.fresh('CMD_LIBRARY_FILE') or {}).get('snippets') or []), 'command library')

    def test_scripts(self):
        got = self.together(api.handle_scripts_add, [{'name': 'sc%d' % i, 'body': 'echo %d\n' % i} for i in range(self.N)])
        self.assertAllKept(got, len((self.fresh('SCRIPTS_FILE') or {}).get('scripts') or []), 'scripts')

    def test_sites(self):
        got = self.together(api.handle_site_create, [{'name': 'site%d' % i} for i in range(self.N)])
        self.assertAllKept(got, len(self.fresh('SITES_FILE')), 'sites')

    def test_tasks(self):
        got = self.together(api.handle_tasks_add, [{'title': 't%d' % i} for i in range(self.N)])
        self.assertAllKept(got, len((self.fresh('TASKS_FILE') or {}).get('tasks') or []), 'tasks')

    def test_scan_targets(self):
        got = self.together(api.handle_scan_targets_create, [{'target': 'h%d.example.com' % i} for i in range(self.N)])
        self.assertAllKept(got, len(self.fresh('SCAN_TARGETS_FILE')), 'scan targets')

    def test_custom_scripts(self):
        got = self.together(api.handle_custom_script_create, [{'name': 'cs%d' % i, 'body': 'echo %d' % i} for i in range(self.N)])
        self.assertAllKept(got, len(self.fresh('CUSTOM_SCRIPTS_FILE')), 'custom scripts (code the agents run as root)')

    def test_ansible_playbooks(self):
        got = self.together(api.handle_ansible_playbook_create, [{'name': 'pb%d' % i, 'content': '- hosts: all\n  tasks: []\n'} for i in range(self.N)])
        self.assertAllKept(got, len((self.fresh('ANSIBLE_FILE') or {}).get('playbooks') or []), 'ansible playbooks')

    def test_auto_patch_policies(self):
        got = self.together(api.handle_autopatch_create, [{'name': 'ap%d' % i, 'cron': '0 3 * * 0', 'target': {'type': 'all'}} for i in range(self.N)])
        self.assertAllKept(got, len((self.fresh('AUTOPATCH_FILE') or {}).get('policies') or []), 'auto-patch policies')

    def test_links(self):
        got = self.together(api.handle_link_add, [{'title': 'l%d' % i, 'url': 'https://example.com/%d' % i} for i in range(self.N)])
        self.assertAllKept(got, len(self.fresh('LINKS_FILE')), 'links')

    def test_cmdb_records_of_different_hosts_keep_each_other(self):
        """Every writer of the CMDB saved every host's record, so a change to one host put back the records of the others as they had been (a rotated credential came back)."""
        hosts = {'dev%010d' % i: {'name': 'web%d' % i, 'ip': '192.0.2.%d' % (10 + i)} for i in range(self.N)}
        api.save(api.DEVICES_FILE, hosts)
        api._LOAD_CACHE.clear()
        order = sorted(hosts)
        done = []
        gate = threading.Barrier(self.N)

        def one(i):
            _TL.body, _TL.status = {'title': 'runbook %d' % i, 'body': 'restart the service %d' % i}, None
            gate.wait()
            try:
                api.handle_cmdb_doc_add(order[i])
            except api.HTTPError:
                pass
            done.append(_TL.status)
        ts = [threading.Thread(target=one, args=(i,)) for i in range(self.N)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertTrue(all(s == 200 for s in done), done)
        cmdb = self.fresh('CMDB_FILE')
        kept = sorted(d for d, rec in cmdb.items() if any(x.get('title', '').startswith('runbook') for x in (rec.get('docs') or [])))
        self.assertEqual(kept, order, 'documents of different hosts that were added together: %d of %d kept' % (len(kept), self.N))

    def test_long_poll_slots(self):
        gate = threading.Barrier(self.N)

        def work(i):
            gate.wait()
            api._longpoll_put('dev%d' % i, {'cmd': 'x', 'ready': False, 'output': None, 'ts': 1})
        ts = [threading.Thread(target=work, args=(i,)) for i in range(self.N)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        self.assertEqual(len(self.fresh('LONGPOLL_FILE')), self.N, 'slots of different hosts put each other back')

    def test_a_slot_is_resolved_and_dropped(self):
        api._longpoll_put('devA', {'cmd': 'x', 'ready': False, 'output': None, 'ts': 1})
        api._longpoll_put('devB', {'cmd': 'y', 'ready': False, 'output': None, 'ts': 1, 'match': 'y'})
        api._LOAD_CACHE.clear()
        api._resolve_longpoll('devA', {'cmd': 'x', 'output': 'done'})
        api._resolve_longpoll('devB', {'cmd': 'other', 'output': 'not for this slot'})      # the slot of devB waits for `y`
        api._resolve_longpoll('devC', {'cmd': 'z', 'output': 'nobody waits'})
        lp = self.fresh('LONGPOLL_FILE')
        self.assertTrue(lp['devA']['ready'])
        self.assertFalse(lp['devB']['ready'])
        self.assertNotIn('devC', lp)
        api._longpoll_drop('devA')
        self.assertNotIn('devA', self.fresh('LONGPOLL_FILE'))
        self.assertIn('devB', self.fresh('LONGPOLL_FILE'))


# ── the schedule sweep ───────────────────────────────────────────────────────────────────────────────────────────────────

class TestTheScheduleSweepClaimsUnderTheLock(_Harness):
    DEV = 'dev1234567890'

    def job(self, jid, **over):
        j = {'id': jid, 'device_id': self.DEV, 'device_name': 'web01', 'command': 'reboot', 'run_at': int(time.time()) - 5, 'cron': None, 'actor': 'root',
             'created': 1, 'recurring': False}
        j.update(over)
        return j

    def jobs(self):
        return (self.fresh('SCHEDULE_FILE') or {}).get('jobs') or []

    def test_a_job_added_while_a_job_fires_is_kept(self):
        api.save(api.SCHEDULE_FILE, {'jobs': [self.job('due-1')]})
        fired = []

        def fire(job):
            fired.append(job['id'])
            with api._LockedUpdate(api.SCHEDULE_FILE) as sch:          # another request adds a job while this one is being fired
                sch.setdefault('jobs', []).append(self.job('added-meanwhile', run_at=int(time.time()) + 3600))
        real = api._fire_schedule_job
        api._fire_schedule_job = fire
        try:
            api.process_schedule()
        finally:
            api._fire_schedule_job = real
        self.assertEqual(fired, ['due-1'])
        self.assertEqual([j['id'] for j in self.jobs()], ['added-meanwhile'], 'the sweep saved the list it had read, and the job added in between was written over')

    def test_a_due_job_is_fired_once_however_many_sweeps_meet(self):
        api.save(api.SCHEDULE_FILE, {'jobs': [self.job('one-shot'), self.job('every-minute', recurring=True, cron='* * * * *', run_at=None, last_fired_minute=0)]})
        minute_before = int(time.time()) // 60
        fired = []
        real = api._fire_schedule_job
        api._fire_schedule_job = lambda job: fired.append(job['id'])
        try:
            gate = threading.Barrier(6)

            def sweep():
                gate.wait()
                api.process_schedule()
            ts = [threading.Thread(target=sweep) for _ in range(6)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
            api.process_schedule()
        finally:
            api._fire_schedule_job = real
        self.assertEqual(fired.count('one-shot'), 1, 'six sweeps fired the one-shot job %d times' % fired.count('one-shot'))
        if int(time.time()) // 60 == minute_before:         # a minute that turns during the test is a second minute for the recurring job
            self.assertEqual(fired.count('every-minute'), 1, 'six sweeps in one minute fired the recurring job %d times' % fired.count('every-minute'))
        left = {j['id']: j for j in self.jobs()}
        self.assertEqual(sorted(left), ['every-minute'], 'a one-shot job leaves the list once it was claimed')
        self.assertGreaterEqual(left['every-minute']['last_fired_minute'], minute_before)

    def test_one_job_that_cannot_be_fired_does_not_take_the_others_with_it(self):
        api.save(api.SCHEDULE_FILE, {'jobs': [self.job('a'), self.job('b'), self.job('c')]})
        fired = []

        def fire(job):
            if job['id'] == 'b':
                raise RuntimeError('a job nobody can fire')
            fired.append(job['id'])
        real = api._fire_schedule_job
        api._fire_schedule_job = fire
        buf = io.StringIO()
        try:
            with contextlib.redirect_stderr(buf):
                api.process_schedule()
        finally:
            api._fire_schedule_job = real
        self.assertEqual(fired, ['a', 'c'])
        self.assertIn('could not be fired', buf.getvalue())
        self.assertEqual(self.jobs(), [], 'all three were claimed')

    def test_a_request_with_nothing_due_takes_no_lock(self):
        api.save(api.SCHEDULE_FILE, {'jobs': [self.job('later', run_at=int(time.time()) + 3600)]})
        taken = []
        real = api._LockedUpdate
        api._LockedUpdate = lambda *a, **k: taken.append(a) or real(*a, **k)
        try:
            api.process_schedule()
        finally:
            api._LockedUpdate = real
        self.assertEqual(taken, [])

    def test_a_policy_switched_off_while_the_sweep_runs_stays_off(self):
        """The sweep read the policies, queued the commands of the due ones and saved the whole document: a policy that was switched off meanwhile was switched on again."""
        pol = {'id': 'pol-1', 'name': 'nightly', 'target': {'type': 'all', 'value': ''}, 'cron': '* * * * *', 'reboot': False, 'enabled': True, 'created': 1, 'created_by': 'root',
               'last_run': 0, 'last_fired_minute': 0}
        api.save(api.AUTOPATCH_FILE, {'policies': [pol]})
        queued = []

        def queue(p, actor):
            queued.append(p['id'])
            with api._LockedUpdate(api.AUTOPATCH_FILE) as doc:         # another request switches the policy off while this one is being fired
                for q in doc['policies']:
                    q['enabled'] = False
            return 1
        real = api._autopatch_queue
        api._autopatch_queue = queue
        try:
            api.process_autopatch()
            api.process_autopatch()
        finally:
            api._autopatch_queue = real
        self.assertEqual(queued, ['pol-1'], 'the policy was fired once')
        self.assertIs(self.fresh('AUTOPATCH_FILE')['policies'][0]['enabled'], False, 'the sweep switched a policy on that an administrator had switched off')

    def test_a_policy_is_fired_once_however_many_sweeps_meet(self):
        pol = {'id': 'pol-2', 'name': 'nightly', 'target': {'type': 'all', 'value': ''}, 'cron': '* * * * *', 'reboot': False, 'enabled': True, 'created': 1, 'created_by': 'root',
               'last_run': 0, 'last_fired_minute': 0}
        api.save(api.AUTOPATCH_FILE, {'policies': [pol]})
        minute_before = int(time.time()) // 60
        queued = []
        real = api._autopatch_queue
        api._autopatch_queue = lambda p, actor: queued.append(p['id']) or 1
        try:
            gate = threading.Barrier(6)

            def sweep():
                gate.wait()
                api.process_autopatch()
            ts = [threading.Thread(target=sweep) for _ in range(6)]
            for t in ts:
                t.start()
            for t in ts:
                t.join()
        finally:
            api._autopatch_queue = real
        if int(time.time()) // 60 == minute_before:
            self.assertEqual(queued, ['pol-2'], 'six sweeps of one minute queued the policy %d times' % len(queued))

    def test_the_new_job_is_added_under_the_lock(self):
        api.save(api.DEVICES_FILE, {self.DEV: {'name': 'web01', 'ip': '192.0.2.10'}})
        got = self.together(api.handle_schedule_add, [{'device_id': self.DEV, 'command': 'reboot', 'run_at': int(time.time()) + 3600 + i} for i in range(6)])
        self.assertTrue(all(s == 201 for s in got), got)
        self.assertEqual(len(self.jobs()), 6)


if __name__ == '__main__':
    unittest.main()
