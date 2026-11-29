#!/usr/bin/env python3
"""8.0.2: every path that puts a command on a host's queue asks the shared pre-flight first: a quarantined host, an audit-mode agent and server maintenance mode refuse it.

`_command_block_reason` is the one predicate, and `_queue_command` (through `_preflight_command`) has applied it since 6.2.0. The container action did not: it wrote the queue itself and
asked only for change approval, so a container could be stopped, restarted, paused, updated or read the logs of on a quarantined host, on a host whose agent is in audit (read-only) mode
and while the server was paused for maintenance, while the compose action, one function away, refused all three. The enumeration of every function that writes the queue found the rest of the
class, the paths that each carried none or a part of it:

    POST /api/devices/<id>/containers/action   none of the three
    POST /api/devices/<id>/uninstall-agent     none: the host was marked as uninstalled and the command queued
    POST /api/upgrade-device                   none: the "Upgrade packages" button (docs/patches.md says maintenance mode, quarantine and approval apply to it)
    POST /api/devices/<id>/drift/fetch_content none
    POST /api/acme/<id>/issue, renew, revoke   none
    POST /api/backup-jobs/<id>/run?wait, and the archive list   none (the path that does not wait goes through the batch)
    scheduled commands, the cron backup sweep, a rollout ring, an automation rule's script   none or one of three (quarantine, or only at the host's next check-in)
    the batch and the per-host map             a hand-written copy of three of the four refusals (no maintenance mode in the map, no "agent too old" in either)

What this holds, with the real routes of the WSGI application and the sweeps called as the server calls them, on JSON and on SQLite:

* each of those paths refuses a quarantined host (409), an audit-mode host (409) and a server in maintenance mode (503), queues nothing, and leaves the host record as it was; the same
  request on a host with nothing in the way queues the command (the control that makes the refusals mean something);
* the sweeps skip the host and write the reason to the command history; a rollout ring waits for maintenance mode to end and is then dispatched;
* a batch names the host that was refused instead of counting it as queued;
* the ratchet: every function of the server that writes the queue calls the shared predicate or is listed with the reason, and no writer carries its own copy of it.
"""
import ast
import glob
import os
import pathlib
import sys
import tempfile
import unittest

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-cmdgate-'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stores_support as S  # noqa: E402

setUpModule, tearDownModule = S.set_up_module, S.tear_down_module
api = S.api
_CGI = pathlib.Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'

STATES = ('quarantined', 'audit', 'maintenance')
REFUSED = {'quarantined': 409, 'audit': 409, 'maintenance': 503}


class _Base(S.Case):
    STORES = S.Case.STORES + ('SCRIPTS_FILE', 'ROLLOUTS_FILE', 'BACKUP_JOBS_FILE', 'HISTORY_FILE', 'REMEDIATIONS_FILE', 'CONTAINERS_FILE', 'LONGPOLL_FILE',
                              'ACME_STATE_FILE', 'CONFIRMATIONS_FILE', 'BATCH_JOBS_FILE', 'SCHEDULE_FILE')

    def setUp(self):
        super().setUp()
        self._wait = api._longpoll_wait
        api._longpoll_wait = lambda dev_id, timeout: ('ok', {'output': ''})     # the wait is for the host to answer; the queue write is what these look at
        self.addCleanup(setattr, api, '_longpoll_wait', self._wait)

    def host(self, state=None, dev_id='h1', **extra):
        """h1 as the state says (None: nothing in the way). Maintenance mode is a setting of the server, not of the host."""
        rec = {'name': dev_id, 'os': 'Debian GNU/Linux 12', 'platform': 'Linux-6.1.0-18-amd64-x86_64-with-glibc2.36', 'version': '8.0.2'}
        if state == 'quarantined':
            rec['quarantined'] = True
        if state == 'audit':
            rec['sysinfo'] = {'audit_mode': True}
        rec.update(extra)
        self.seed_device(dev_id, **rec)
        self.set_cfg(maintenance_mode=(state == 'maintenance'), maintenance_reason='upgrade of the server' if state == 'maintenance' else '')
        api._LOAD_CACHE.clear()

    def queue(self):
        api._LOAD_CACHE.clear()
        return {k: v for k, v in (api.load(api.CMDS_FILE) or {}).items() if v}

    def history(self):
        api._LOAD_CACHE.clear()
        return [e.get('command') for e in ((api.load(api.HISTORY_FILE) or {}).get('entries') or [])]

    def device(self, dev_id='h1'):
        api._LOAD_CACHE.clear()
        return (api.load(api.DEVICES_FILE) or {}).get(dev_id) or {}


# ── the routes ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

def _container(t):
    api.save(api.CONTAINERS_FILE, {'h1': {'ts': t.now, 'items': [{'name': 'web', 'id': 'abc123def456', 'runtime': 'docker', 'status': 'Up 1 hour'}]}})
    return S.call('POST', '/api/devices/h1/containers/action', {'runtime': 'docker', 'action': 'stop', 'container_id': 'abc123def456'}, token=t.admin)


def _container_logs(t):
    api.save(api.CONTAINERS_FILE, {'h1': {'ts': t.now, 'items': [{'name': 'web', 'id': 'abc123def456', 'runtime': 'docker', 'status': 'Up 1 hour'}]}})
    return S.call('POST', '/api/devices/h1/containers/action', {'runtime': 'docker', 'action': 'logs', 'container_id': 'abc123def456'}, token=t.admin)


def _uninstall(t):
    return S.call('POST', '/api/devices/h1/uninstall-agent', {}, token=t.admin)


def _upgrade(t):
    return S.call('POST', '/api/upgrade-device', {'device_ids': ['h1']}, token=t.admin)


def _drift(t):
    return S.call('POST', '/api/devices/h1/drift/fetch_content', {'paths': ['/etc/passwd']}, token=t.admin)


def _acme(t):
    return S.call('POST', '/api/acme/h1/issue', {'domain': 'www.example.com', 'dns_provider': sorted(api.ACME_DNS_PROVIDERS)[0]}, token=t.admin)


def _backup_wait(t):
    api.save(api.BACKUP_JOBS_FILE, {'jobs': [{'id': 'bj1', 'name': 'nightly', 'enabled': True, 'cron': '0 3 * * *', 'device_id': 'h1', 'command': 'echo backup', 'created_by': 'root'}]})
    api._LOAD_CACHE.clear()
    return S.call('POST', '/api/backup-jobs/bj1/run', {'wait': True}, token=t.admin)


ROUTES = {'container action': _container, 'container logs': _container_logs, 'uninstall agent': _uninstall, 'upgrade packages': _upgrade, 'drift fetch': _drift,
          'acme issue': _acme, 'backup run and wait': _backup_wait}


class TestTheRoutesRefuseWhatTheQueueRefuses(_Base):
    def test_a_host_with_nothing_in_the_way_is_given_the_command(self):
        """The control: each route queues for a healthy host, so the refusals below are about the state and not about a request that never worked."""
        for name, fn in ROUTES.items():
            with self.subTest(name):
                api.save(api.CMDS_FILE, {})
                self.host(None)
                st, body = fn(self)
                self.assertEqual(st, 200, (name, body))
                if name != 'backup run and wait':
                    self.assertTrue(self.queue().get('h1'), (name, 'the command is in the queue'))

    def test_a_quarantined_host_an_audit_mode_agent_and_maintenance_mode_refuse_every_route(self):
        for state in STATES:
            for name, fn in ROUTES.items():
                with self.subTest(state=state, route=name):
                    api.save(api.CMDS_FILE, {})
                    self.host(state)
                    before = self.device()
                    st, body = fn(self)
                    self.assertEqual(st, REFUSED[state], (state, name, body))
                    self.assertTrue(isinstance(body, dict) and body.get('error'), body)
                    self.assertEqual(self.queue(), {}, (state, name, 'nothing was queued'))
                    self.assertEqual(self.device(), before, (state, name, 'the host record is as it was'))
                    if state == 'maintenance':
                        self.assertTrue(body.get('maintenance'), body)

    def test_a_refused_uninstall_does_not_mark_the_host_as_uninstalled(self):
        self.host('quarantined')
        st, _ = _uninstall(self)
        self.assertEqual(st, 409)
        self.assertNotIn('agent_uninstalled', self.device())
        self.host(None)
        st, _ = _uninstall(self)
        self.assertEqual(st, 200)
        self.assertTrue(self.device().get('agent_uninstalled'))

    def test_the_container_action_still_parks_for_a_second_admin_when_approval_covers_it(self):
        """The pre-flight asks for the approval after the refusals, as it did before: a host that can take the command is parked, and nothing is queued."""
        self.host(None)
        self.set_cfg(change_approval_enabled=True)
        st, body = _container(self)
        self.assertEqual((st, bool(body.get('approval_required'))), (202, True), body)
        self.assertEqual(self.queue(), {})
        # and a host that cannot take it is refused before anything is parked
        self.host('quarantined')
        self.set_cfg(change_approval_enabled=True)
        st, body = _container(self)
        self.assertEqual(st, 409, body)
        self.assertFalse(body.get('approval_required'))

    def test_the_upgrade_button_names_the_host_that_was_refused_in_a_batch(self):
        self.seed_device('a', os='Debian GNU/Linux 12', platform='Linux-6.1.0-x86_64')
        self.seed_device('b', os='Debian GNU/Linux 12', platform='Linux-6.1.0-x86_64', quarantined=True)
        api._LOAD_CACHE.clear()
        st, body = S.call('POST', '/api/upgrade-device', {'device_ids': ['a', 'b']}, token=self.admin)
        self.assertEqual(st, 200, body)
        self.assertTrue(body['results']['a']['ok'])
        self.assertFalse(body['results']['b']['ok'])
        self.assertIn('quarantined', body['results']['b']['error'])
        self.assertEqual(sorted(self.queue()), ['a'])


# ── what the server runs on its own ────────────────────────────────────────────────────────────────────────────────────────────────

class TestTheSweepsAndHelpersAskToo(_Base):
    def job(self, command='reboot'):
        return {'id': 'j1', 'device_id': 'h1', 'command': command, 'actor': 'root', 'device_name': 'h1'}

    def test_a_scheduled_command_is_queued_for_a_host_with_nothing_in_the_way(self):
        self.host(None)
        api._fire_schedule_job(self.job())
        self.assertEqual(self.queue().get('h1'), ['reboot'])

    def test_a_scheduled_command_is_skipped_and_the_history_says_why(self):
        for state in STATES:
            with self.subTest(state):
                api.save(api.CMDS_FILE, {})
                api.save(api.HISTORY_FILE, {})
                self.host(state)
                api._fire_schedule_job(self.job())
                self.assertEqual(self.queue(), {}, state)
                skipped = [c for c in self.history() if 'skipped' in str(c)]
                self.assertEqual(len(skipped), 1, (state, self.history()))
                self.assertTrue(skipped[0].startswith('reboot (skipped: '), skipped)

    def test_a_cron_backup_is_skipped_and_the_history_says_why(self):
        job = {'id': 'bj1', 'name': 'nightly', 'enabled': True, 'cron': '* * * * *', 'device_id': 'h1', 'command': 'echo backup', 'created_by': 'root'}
        for state in (None,) + STATES:
            with self.subTest(state):
                api.save(api.CMDS_FILE, {})
                api.save(api.HISTORY_FILE, {})
                self.host(state)
                api.save(api.BACKUP_JOBS_FILE, {'jobs': [dict(job)]})
                api._LOAD_CACHE.clear()
                api.process_backup_jobs()
                if state is None:
                    self.assertTrue(self.queue().get('h1'), 'the control queues the backup')
                else:
                    self.assertEqual(self.queue(), {}, state)
                    self.assertTrue(any('SKIPPED' in str(c) for c in self.history()), (state, self.history()))

    def test_an_automation_rule_does_not_run_its_script_on_a_host_that_cannot_take_it(self):
        api.save(api.SCRIPTS_FILE, {'scripts': [{'id': 's1', 'name': 'restart', 'body': 'systemctl restart web'}]})
        rule = {'id': 'r1', 'name': 'restart web'}
        action = {'type': 'run_script', 'script_id': 's1'}
        for state in (None,) + STATES:
            with self.subTest(state):
                api.save(api.CMDS_FILE, {})
                api.save(api.REMEDIATIONS_FILE, {})
                self.host(state)
                api._run_automation_action(action, 'service_down', {}, 'h1', {}, rule)
                attempts = (api.load(api.REMEDIATIONS_FILE) or {}).get('attempts') or []
                if state is None:
                    self.assertEqual(self.queue().get('h1'), ['exec:systemctl restart web'])
                else:
                    self.assertEqual(self.queue(), {}, state)
                    self.assertEqual([a.get('status') for a in attempts], ['suppressed'], state)

    def test_a_rollout_ring_skips_a_host_that_cannot_take_the_command_and_waits_for_maintenance_mode_to_end(self):
        def roll():
            return {'id': 'r1', 'name': 'rollout', 'state': 'running', 'action': 'reboot', 'current_ring': 0, 'created_by': 'root',
                    'rings': [{'name': 'all', 'selector': {'type': 'ids', 'ids': ['h1', 'h2']}}], 'rings_state': [{'state': 'pending'}], 'history': []}
        self.host(None, 'h1')
        self.seed_device('h2', os='Debian GNU/Linux 12', platform='Linux-6.1.0-x86_64', quarantined=True)
        api._LOAD_CACHE.clear()
        devices, cmds, r = api.load(api.DEVICES_FILE), {}, roll()
        self.assertTrue(api._rollout_advance(r, devices, cmds, []))
        self.assertEqual(cmds, {'h1': ['reboot']}, 'the quarantined host is skipped, the other one is given the command')
        self.assertEqual(r['rings_state'][0]['dispatched_ids'], ['h1'])
        # an audit-mode host is skipped as a quarantined one is
        self.host('audit', 'h1')
        devices, cmds, r = api.load(api.DEVICES_FILE), {}, roll()
        api._rollout_advance(r, devices, cmds, [])
        self.assertEqual(cmds, {})
        # maintenance mode: the ring is not dispatched at all, and stays pending for the tick after the mode ends
        self.host('maintenance', 'h1')
        devices, cmds, r = api.load(api.DEVICES_FILE), {}, roll()
        self.assertFalse(api._rollout_advance(r, devices, cmds, []))
        self.assertEqual((cmds, r['rings_state'][0]['state']), ({}, 'pending'))
        self.set_cfg(maintenance_mode=False)
        self.assertTrue(api._rollout_advance(r, api.load(api.DEVICES_FILE), cmds, []))
        self.assertEqual(r['rings_state'][0]['state'], 'verifying')

    def test_the_per_host_map_refuses_what_the_batch_refuses_including_maintenance_mode(self):
        self.host(None, 'a')
        self.host(None, 'b')
        self.seed_device('c', os='Debian GNU/Linux 12', platform='Linux-6.1.0-x86_64', sysinfo={'audit_mode': True})
        self.seed_device('d', os='Debian GNU/Linux 12', platform='Linux-6.1.0-x86_64', quarantined=True)
        api._LOAD_CACHE.clear()
        res = api._queue_command_map({'a': 'exec:one', 'b': 'exec:two', 'c': 'exec:three', 'd': 'exec:four'}, 'root')
        self.assertEqual({k: v['ok'] for k, v in res.items()}, {'a': True, 'b': True, 'c': False, 'd': False})
        self.assertEqual(sorted(self.queue()), ['a', 'b'])
        self.set_cfg(maintenance_mode=True, maintenance_reason='upgrade')
        api.save(api.CMDS_FILE, {})
        with self.assertRaises(api.HTTPError) as cm:
            api._queue_command_map({'a': 'exec:one'}, 'root')
        self.assertEqual(cm.exception.status, 503)
        self.assertEqual(self.queue(), {})

    def test_the_batch_refuses_an_agent_that_is_too_old_for_the_verb_and_says_so(self):
        verb = api.pkg_refresh_mod.VERB
        self.seed_device('new', os='Debian GNU/Linux 12', platform='Linux-6.1.0-x86_64', version='8.0.2')
        self.seed_device('old', os='Debian GNU/Linux 12', platform='Linux-6.1.0-x86_64', version='8.0.1')
        api._LOAD_CACHE.clear()
        res = api._queue_command_batch(['new', 'old'], verb, 'root')
        self.assertTrue(res['new']['ok'])
        self.assertFalse(res['old']['ok'])
        self.assertEqual(api._batch_reason(res['old']['error']), 'agent_too_old')
        self.assertEqual(sorted(self.queue()), ['new'])

    def test_the_batch_reasons_have_a_word_for_each_refusal(self):
        for state, code in (('quarantined', 'quarantined'), ('audit', 'audit_mode'), ('maintenance', 'maintenance')):
            self.host(state)
            blocked = api._command_block_reason(self.device(), 'exec:x')
            self.assertEqual(api._batch_reason(blocked[1]), code, (state, blocked))

    def test_the_ups_shutdown_still_reaches_a_host_with_nothing_in_the_way_and_no_other(self):
        self.seed_device('src')
        self.seed_device('ok1', ups_dependency={'source_device_id': 'src'}, os='Debian GNU/Linux 12', platform='Linux-6.1.0-x86_64')
        self.seed_device('q1', ups_dependency={'source_device_id': 'src'}, quarantined=True, os='Debian GNU/Linux 12', platform='Linux-6.1.0-x86_64')
        self.seed_device('a1', ups_dependency={'source_device_id': 'src'}, sysinfo={'audit_mode': True}, os='Debian GNU/Linux 12', platform='Linux-6.1.0-x86_64')
        self.set_cfg(ups_auto_shutdown_enabled=True)
        api._LOAD_CACHE.clear()
        self.assertEqual(api._ups_shutdown_dependents('src', 'ups1', 'src'), 1)
        self.assertEqual(self.queue(), {'ok1': ['shutdown']})


# ── the ratchet ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

ASKS = {'_preflight_command', '_command_block_reason', '_refuse_if_command_blocked'}
WRITERS_OF_THE_QUEUE = ('_LockedUpdate', '_locked_update', 'save')

# the writers that add nothing to a queue, or that are held by a function they call
EXEMPT = {
    'handle_heartbeat': 'dispatch: takes the next command for the agent out of the queue, nothing is added',
    '_purge_device': 'removes the queue of a deleted host',
    'handle_command_queue_clear': 'removes queued commands',
    'handle_command_queue_clear_all': 'removes queued commands',
    'handle_acme_cancel': 'removes queued certificate commands',
    'handle_acme_ignore': 'removes queued certificate commands',
    '_drop_unrun_block': 'removes the block command Threat Intel queued for an address whose time ran out; it queues nothing',
    '_host_changed_hands': 'removes the queue of a host that the operator handed to another tenant: it adds nothing',
    'handle_device_poll_interval': 'poll_interval only changes the agent\'s local timer and is exempt from every gate (the predicate says so itself)',
    '_rollout_tick': 'writes what _rollout_dispatch_ring and _rollout_advance decided; they ask (the second test below holds that)',
}
DELEGATES = {'_rollout_tick': ('_rollout_dispatch_ring', '_rollout_advance')}


def _names_in(node):
    out = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Name):
            out.add(n.id)
        elif isinstance(n, ast.Attribute):
            out.add(n.attr)
    return out


def _calls_in(node):
    out = set()
    for n in ast.walk(node):
        if isinstance(n, ast.Call):
            f = n.func
            out.add(f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else ''))
    return out


def _mentions_queue_file(node):
    return any((isinstance(n, ast.Name) and n.id == 'CMDS_FILE') or (isinstance(n, ast.Attribute) and n.attr == 'CMDS_FILE') for n in ast.walk(node))


def find_writers(sources=None):
    """{function name: (file, node)} for every function that opens the command queue for writing (innermost function of the call)."""
    if sources is None:
        sources = {pathlib.Path(p).name: pathlib.Path(p).read_text(encoding='utf-8') for p in sorted(glob.glob(str(_CGI / '*.py')))}
    found = {}
    for fname, text in sources.items():
        tree = ast.parse(text)

        def walk(node, stack):
            for child in ast.iter_child_nodes(node):
                walk(child, stack + [child] if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else stack)
            if isinstance(node, ast.Call) and stack:
                name = node.func.id if isinstance(node.func, ast.Name) else (node.func.attr if isinstance(node.func, ast.Attribute) else '')
                if name in WRITERS_OF_THE_QUEUE and node.args and _mentions_queue_file(node.args[0]):
                    found.setdefault(stack[-1].name, (fname, stack[-1]))
        walk(tree, [])
    return found


class TestEveryWriterOfTheQueueAsksTheSharedPredicate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.found = find_writers()

    def test_the_walk_finds_the_population(self):
        """Control: an empty population would make the assertions below pass."""
        self.assertGreaterEqual(len(self.found), 25, sorted(self.found))
        for known in ('_queue_command', 'handle_device_container_action', 'handle_upgrade_device', 'handle_uninstall_agent', '_fire_schedule_job', '_acme_queue_command',
                      '_backup_queue_and_wait', 'process_backup_jobs', 'handle_heartbeat', '_rollout_tick'):
            self.assertIn(known, self.found)

    def test_each_writer_asks_the_predicate_or_is_listed_with_a_reason(self):
        silent = sorted(n for n, (_f, node) in self.found.items() if not (_calls_in(node) & ASKS) and n not in EXEMPT)
        asking = sum(1 for _f, node in self.found.values() if _calls_in(node) & ASKS)
        print('\ncommand-queue writers: %d, %d ask the shared predicate, %d are listed' % (len(self.found), asking, len(EXEMPT)), file=sys.stderr)
        self.assertEqual(silent, [], 'these functions write the command queue and do not call `_preflight_command`, `_command_block_reason` or `_refuse_if_command_blocked`: a quarantined host, '
                                     'an audit-mode agent and server maintenance mode would not refuse the command. Ask first, or list the function in EXEMPT with the reason.')

    def test_the_delegates_ask(self):
        names = {}
        for p in sorted(glob.glob(str(_CGI / '*.py'))):
            for fn in ast.walk(ast.parse(pathlib.Path(p).read_text(encoding='utf-8'))):
                if isinstance(fn, ast.FunctionDef):
                    names.setdefault(fn.name, []).append(fn)
        for writer, delegates in DELEGATES.items():
            for d in delegates:
                self.assertTrue(names.get(d), d)
                self.assertTrue(any(_names_in(fn) & {'_command_block_reason', '_maintenance_active'} for fn in names[d]), d + ' must ask the predicate for ' + writer)

    def test_the_listed_functions_still_write_the_queue_and_do_not_ask(self):
        stale = sorted(n for n in EXEMPT if n not in self.found)
        self.assertEqual(stale, [], 'listed but no longer writing the queue: ' + ', '.join(stale))
        both = sorted(n for n in EXEMPT if n in self.found and _calls_in(self.found[n][1]) & ASKS)
        self.assertEqual(both, [], 'ask already, so they do not need to be listed: ' + ', '.join(both))

    def test_the_batch_and_the_map_ask_the_predicate_for_each_host_and_carry_no_copy(self):
        """The batch and the map each had a hand-written copy of three of the four refusals and lacked the fourth (and the map lacked maintenance mode). They ask the
        predicate for each host now, so the words and the cases cannot drift from the single-host path again."""
        for name in ('_queue_command_batch', '_queue_command_map'):
            node = self.found[name][1]
            calls = _calls_in(node)
            self.assertIn('_command_block_reason', calls, name)
            self.assertNotIn('_device_quarantined', calls, name + ' reads the quarantine flag itself')
            self.assertNotIn("'audit_mode'", ast.unparse(node), name + ' reads the audit-mode flag itself')
            self.assertIn('_block_if_maintenance', calls, name + ' asks for maintenance mode once for the whole call')

    def test_the_predicate_is_the_one_place_the_flags_are_read_for_the_queue(self):
        """Control for the test above: the predicate itself does read both."""
        src = (_CGI / 'api.py').read_text(encoding='utf-8')
        tree = ast.parse(src)
        fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == '_command_block_reason')
        self.assertIn("'audit_mode'", ast.unparse(fn))
        self.assertIn('_direct_block_reason', _calls_in(fn))


class TestTheSurveyFindsAPlantedWriter(unittest.TestCase):
    def test_a_writer_that_asks_nothing_is_found(self):
        src = 'def handle_x(dev_id):\n    with _LockedUpdate(CMDS_FILE) as cmds:\n        cmds.setdefault(dev_id, []).append("exec:x")\n'
        found = find_writers({'planted.py': src})
        self.assertEqual(list(found), ['handle_x'])
        self.assertFalse(_calls_in(found['handle_x'][1]) & ASKS)

    def test_a_writer_that_asks_is_not_a_finding_and_a_reader_is_not_a_writer(self):
        src = ('def handle_x(dev_id, dev):\n    _refuse_if_command_blocked(dev, "exec:x")\n    with A._LockedUpdate(A.CMDS_FILE) as cmds:\n        cmds.setdefault(dev_id, []).append("exec:x")\n'
               'def handle_y():\n    return load(CMDS_FILE)\n')
        found = find_writers({'planted.py': src})
        self.assertEqual(list(found), ['handle_x'])
        self.assertTrue(_calls_in(found['handle_x'][1]) & ASKS)


if __name__ == '__main__':
    unittest.main()
