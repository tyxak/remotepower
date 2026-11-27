#!/usr/bin/env python3
"""8.0.2: a Windows host lists its containers, and a compose deploy that the queue refuses says so.

  * The Windows agent sends the rows of `docker ps --format '{{json .}}'` as the docker CLI prints them (`Names`, `Image`, `Status`, `Ports`, `Labels`). The server
    read lowercase keys, found no name and dropped every row, so a Windows host never listed a container, whatever its platform row in the guide said. The one reader of
    the capitalised spelling is `containers._from_docker_row`. The agent also sent nothing when the list was empty, so the last container's stopping never cleared the old list.
  * A compose stack action and an App Catalog deploy put the stack at "Deploying" first and threw the answer of the queue away: a quarantined host, an audit-mode agent,
    maintenance mode, a platform that cannot run the verb or a full queue left the stack at "Deploying" for good while the page said it was queued, and a deploy held for
    approval said queued as well. The pre-flight of the per-host compose action runs first now, the queue's own refusal is answered (409), and a refused action puts the stack back.
  * Smaller things found with them: the Needs attention digest, the AI context and the fleet query counted a restarting container against the default line of 5 while the
    overview and the host list used the line the administrator set; the log search and the log export cut at the limit before they sorted, so above the limit they showed the
    oldest lines of the first host they read and said "newest first"; the Linux agent sent no compose project list when the list was empty, so a host whose last project was removed
    kept the old list; and four labels of the pages said something the code does not do.
"""
import importlib.machinery
import importlib.util
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-containers-'))
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'server' / 'cgi-bin'))
sys.path.insert(0, str(ROOT / 'tests'))

import containers  # noqa: E402
import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


# the rows Docker Desktop on Windows prints for `docker ps --no-trunc --format '{{json .}}'` (Docker 24 and 25)
RAW_WEB = {
    'Command': '"/docker-entrypoint.sh nginx -g \'daemon off;\'"', 'CreatedAt': '2026-11-01 10:00:00 +0000 UTC', 'ID': 'a' * 64, 'Image': 'nginx:1.25',
    'Labels': 'com.docker.compose.project.working_dir=C:\\stacks\\web,maintainer=NGINX Docker Maintainers', 'LocalVolumes': '0', 'Mounts': '',
    'Names': 'web', 'Networks': 'bridge', 'Ports': '0.0.0.0:8080->80/tcp, :::8080->80/tcp', 'RunningFor': '2 hours ago', 'Size': '0B (virtual 187MB)',
    'State': 'running', 'Status': 'Up 2 hours (healthy)'}
RAW_DB = {'ID': 'b' * 64, 'Image': 'registry.example.com:5000/team/db', 'Names': 'db', 'Ports': '', 'State': 'exited', 'Status': 'Exited (0) 3 minutes ago'}
RAW_STARTING = {'ID': 'c' * 64, 'Image': 'redis', 'Names': 'cache', 'Ports': '6379/tcp', 'State': 'running', 'Status': 'Up 5 seconds (health: starting)'}


class TestTheCapitalisedRows(unittest.TestCase):

    def test_a_row_of_docker_ps_is_a_container(self):
        out = containers.normalize_listing([RAW_WEB])
        self.assertEqual(len(out), 1)
        c = out[0]
        self.assertEqual((c['name'], c['image'], c['tag'], c['runtime']), ('web', 'nginx', '1.25', 'docker'))
        self.assertEqual((c['status'], c['health']), ('Up 2 hours (healthy)', 'healthy'))
        self.assertEqual(c['ports'], ['0.0.0.0:8080->80/tcp', ':::8080->80/tcp'])
        self.assertEqual(c['compose_dir'], 'C:\\stacks\\web')

    def test_the_image_splits_where_the_linux_agent_splits_it(self):
        by = {c['name']: c for c in containers.normalize_listing([RAW_WEB, RAW_DB, RAW_STARTING])}
        self.assertEqual((by['db']['image'], by['db']['tag']), ('registry.example.com:5000/team/db', ''))     # a registry port is not a tag
        self.assertEqual((by['cache']['image'], by['cache']['tag']), ('redis', ''))
        self.assertEqual(by['cache']['health'], 'starting')
        self.assertEqual(by['db']['status'], 'Exited (0) 3 minutes ago')

    def test_the_summary_counts_them(self):
        s = containers.summarise(containers.normalize_listing([RAW_WEB, RAW_DB, RAW_STARTING]))
        self.assertEqual((s['total'], s['running'], s['stopped']), (3, 2, 1))
        self.assertEqual(s['by_runtime'], {'docker': 3})

    def test_a_row_that_is_already_normalised_is_read_as_it_was(self):
        row = {'name': 'api', 'image': 'ghcr.io/x/api', 'tag': '2', 'status': 'Up 1 hour', 'runtime': 'podman', 'ports': ['80/tcp']}
        out = containers.normalize_container(row)
        self.assertEqual((out['name'], out['image'], out['tag'], out['runtime'], out['ports']), ('api', 'ghcr.io/x/api', '2', 'podman', ['80/tcp']))

    def test_the_normalised_key_wins_when_a_row_has_both_spellings(self):
        out = containers.normalize_container({'name': 'mine', 'Names': 'theirs', 'Image': 'x:1', 'image': 'y'})
        self.assertEqual((out['name'], out['image']), ('mine', 'y'))

    def test_what_is_not_a_container_is_dropped(self):
        self.assertEqual(containers.normalize_listing([{'ID': 'x', 'Image': 'x'}, {'Names': ''}, 5, None, 'web', []]), [])
        self.assertEqual(containers.normalize_listing(None), [])

    def test_the_cap_and_the_order_hold(self):
        rows = [dict(RAW_WEB, Names=f'c{i:03d}') for i in range(150)]
        out = containers.normalize_listing(rows)
        self.assertEqual(len(out), containers.MAX_CONTAINERS_PER_DEVICE)
        self.assertEqual(out[0]['name'], 'c000')

    def test_long_values_are_cut_and_ports_are_capped(self):
        out = containers.normalize_container(dict(RAW_WEB, Names='n' * 600, Ports=','.join(f'{i}/tcp' for i in range(60))))
        self.assertEqual(len(out['name']), containers.MAX_CONTAINER_NAME_LEN)
        self.assertEqual(len(out['ports']), containers.MAX_PORTS_PER_CONTAINER)


def _load_win():
    loader = importlib.machinery.SourceFileLoader('agent_win_v802_containers', str(ROOT / 'client' / 'remotepower-agent-win.py'))
    spec = importlib.util.spec_from_loader('agent_win_v802_containers', loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


class _Done:
    def __init__(self, rc, out):
        self.returncode, self.stdout, self.stderr = rc, out, ''


class TestTheWindowsAgentSendsWhatItHas(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.win = _load_win()

    def run_docker(self, which='C:\\docker.exe', done=None, boom=False):
        def fake_run(cmd, **kw):
            if boom:
                raise OSError('no daemon')
            return done
        with mock.patch.object(self.win, '_winshell_which', lambda name: which), mock.patch.object(self.win.subprocess, 'run', fake_run):
            return self.win.get_containers()

    def test_rows_come_back_as_the_cli_printed_them(self):
        out = self.run_docker(done=_Done(0, json.dumps(RAW_WEB) + '\n\n' + json.dumps(RAW_DB) + '\nnot json\n'))
        self.assertEqual([r['Names'] for r in out], ['web', 'db'])

    def test_no_container_up_is_an_empty_list_and_that_is_an_answer(self):
        self.assertEqual(self.run_docker(done=_Done(0, '')), [])

    def test_docker_missing_or_not_answering_is_no_answer(self):
        self.assertIsNone(self.run_docker(which=None))
        self.assertIsNone(self.run_docker(done=_Done(1, '')))
        self.assertIsNone(self.run_docker(boom=True))

    def beat(self, answer):
        creds = {'device_id': 'w', 'token': 't', 'server_url': 'https://x'}
        w = self.win
        with mock.patch.object(w, 'collect_sysinfo', lambda: {'hostname': 'W'}), mock.patch.object(w, 'get_event_log_journal', lambda: []), \
                mock.patch.object(w, 'get_local_accounts', lambda: []), mock.patch.object(w, 'get_smart_status', lambda: None), \
                mock.patch.object(w, 'get_hardware_inventory', lambda: None), mock.patch.object(w, 'get_containers', lambda: answer), \
                mock.patch.object(w, 'get_gpu_status', lambda: []), mock.patch.object(w, 'get_defender_status', lambda: None), \
                mock.patch.object(w, 'get_top_processes', lambda: ([], [])), mock.patch.object(w, 'collect_persistence_if_due', lambda: None):
            return w.build_heartbeat(creds, 1)

    def test_the_heartbeat_sends_an_empty_list_and_nothing_when_docker_gave_no_answer(self):
        self.assertEqual(self.beat([])['containers'], [])
        self.assertEqual(self.beat([RAW_WEB])['containers'], [RAW_WEB])
        self.assertNotIn('containers', self.beat(None))


class _Case(RequestCase):

    TOKEN = 'ctr-token-' + 'a' * 30

    def host(self, **extra):
        base = {'id': 'h1', 'name': 'web01', 'os': 'Debian 12', 'token_hash': self.api._hash_device_token(self.TOKEN), 'last_seen': int(time.time()),
                'compose_enabled': True}
        base.update(extra)
        return {'h1': base}

    def stack(self, **extra):
        rec = {'name': 'web', 'device_id': 'h1', 'yaml': 'services:\n  web:\n    image: nginx\n', 'status': 'created', 'created_by': 'k', 'created_ts': 1,
               'last_action': '', 'last_action_ts': 0, 'last_rc': None, 'last_output': ''}
        rec.update(extra)
        return rec

    def queue(self):
        self.api._LOAD_CACHE.clear()
        return (self.api.load(self.api.CMDS_FILE) or {}).get('h1') or []

    def stacks(self):
        self.api._LOAD_CACHE.clear()
        return self.api.load(self.api.COMPOSE_STACKS_FILE) or {}


class TestAWindowsHostListsItsContainers(_Case):

    def beat(self, containers_value):
        return self.request('/api/heartbeat', 'POST', body={'device_id': 'h1', 'token': self.TOKEN, 'os': 'Windows 11', 'version': '8.0.2',
                                                            'containers': containers_value})

    def items(self):
        self.api._LOAD_CACHE.clear()
        return (self.api._entity_read_one(self.api.CONTAINERS_FILE, 'h1', {}) or {}).get('items')

    def test_the_rows_of_a_windows_host_are_stored_and_the_last_stop_clears_them(self):
        self.put(devices=self.host(os='Windows 11'))
        status, _ = self.beat([RAW_WEB, RAW_DB])
        self.assertEqual(status, 200)
        self.assertEqual([c['name'] for c in self.items()], ['web', 'db'])
        self.assertEqual(self.items()[0]['health'], 'healthy')
        status, _ = self.beat([])
        self.assertEqual(status, 200)
        self.assertEqual(self.items(), [], 'the control: an empty list is stored, the host has no container up')

    def test_the_rows_show_on_the_containers_page(self):
        self.put(devices=self.host(os='Windows 11'))
        self.beat([RAW_WEB])
        status, body = self.request('/api/containers')
        self.assertEqual(status, 200)
        text = json.dumps(body)
        self.assertIn('web01', text)
        self.assertIn('"total": 1', text.replace('":1', '": 1'))


class TestARefusedComposeStackAction(_Case):

    def setUp(self):
        super().setUp()
        self.put(devices=self.host())
        self.api.save(self.api.COMPOSE_STACKS_FILE, {'s1': self.stack()})
        self.api._LOAD_CACHE.clear()

    def act(self, action='up'):
        return self.request('/api/compose/stacks/s1/action', 'POST', body={'action': action})

    def assert_refused_and_untouched(self, status, needle):
        s, body = self.act()
        self.assertEqual(s, status, body)
        self.assertIn(needle, json.dumps(body))
        rec = self.stacks()['s1']
        self.assertEqual((rec['status'], rec['last_action'], rec['last_action_ts']), ('created', '', 0), 'the stack is not left at Deploying')
        self.assertEqual(self.queue(), [])

    def test_a_queued_action_is_the_control(self):
        s, body = self.act('redeploy')
        self.assertEqual((s, body.get('queued')), (200, 'redeploy'))
        rec = self.stacks()['s1']
        self.assertEqual((rec['status'], rec['last_action']), ('deploying', 'redeploy'))
        self.assertTrue(self.queue()[0].startswith('compose_deploy:redeploy:s1:'))

    def test_a_quarantined_host(self):
        self.put(devices=self.host(quarantined=True))
        self.assert_refused_and_untouched(409, 'quarantined')

    def test_an_audit_mode_host(self):
        self.put(devices=self.host(sysinfo={'audit_mode': True}))
        self.assert_refused_and_untouched(409, 'audit')

    def test_maintenance_mode(self):
        self.put(devices=self.host(), maintenance_mode=True, maintenance_reason='upgrade')
        self.assert_refused_and_untouched(503, 'maintenance')

    def test_a_windows_host_cannot_run_a_deploy(self):
        self.put(devices=self.host(os='Windows 11'))
        s, body = self.act()
        self.assertGreaterEqual(s, 400, body)
        self.assertIn('Windows', json.dumps(body))
        self.assertEqual(self.stacks()['s1']['status'], 'created')
        self.assertEqual(self.queue(), [])

    def test_a_full_queue_is_answered_and_the_stack_is_put_back(self):
        self.api.save(self.api.CMDS_FILE, {'h1': [f'exec:echo {i}' for i in range(self.api.MAX_QUEUED_PER_DEVICE)]})
        self.api._LOAD_CACHE.clear()
        s, body = self.act()
        self.assertEqual(s, 409, body)
        self.assertIn('Queue full', json.dumps(body))
        rec = self.stacks()['s1']
        self.assertEqual((rec['status'], rec['last_action'], rec['last_action_ts']), ('created', '', 0))

    def test_a_refusal_after_an_earlier_deploy_restores_that_deploy(self):
        self.api.save(self.api.COMPOSE_STACKS_FILE, {'s1': self.stack(status='up', last_action='up', last_action_ts=1234)})
        self.put(devices=self.host(quarantined=True))
        s, _ = self.act('down')
        self.assertEqual(s, 409)
        rec = self.stacks()['s1']
        self.assertEqual((rec['status'], rec['last_action'], rec['last_action_ts']), ('up', 'up', 1234))

    def test_a_deploy_held_for_approval_is_answered_as_held_and_is_not_deploying(self):
        self.put(devices=self.host(), change_approval_enabled=True, approval_gated_kinds=['compose'])
        s, body = self.act()
        self.assertEqual(s, 202, body)
        self.assertTrue(body.get('approval_required'))
        rec = self.stacks()['s1']
        self.assertEqual((rec['status'], rec['last_action']), ('created', ''))
        self.assertEqual(self.queue(), [], 'nothing is on the queue until a second administrator approves it')


class TestARefusedCatalogDeploy(_Case):

    def setUp(self):
        super().setUp()
        self.put(devices=self.host())
        self.api._LOAD_CACHE.clear()
        self.app_id = self.api.APP_CATALOG[0]['id']

    def deploy(self):
        return self.request('/api/app-catalog/deploy', 'POST', body={'device_id': 'h1', 'app_id': self.app_id})

    def test_a_queued_deploy_is_the_control(self):
        s, body = self.deploy()
        self.assertEqual((s, body.get('action')), (200, 'up'))
        rec = self.stacks()[body['id']]
        self.assertEqual(rec['status'], 'deploying')
        self.assertTrue(self.queue()[0].startswith(f'compose_deploy:up:{body["id"]}:'))
        s, again = self.deploy()
        self.assertEqual((s, again['action'], again['id']), (200, 'redeploy', body['id']))

    def test_a_refused_first_deploy_leaves_no_stack_behind(self):
        for case in ({'quarantined': True}, {'sysinfo': {'audit_mode': True}}):
            with self.subTest(case=case):
                self.put(devices=self.host(**case))
                s, body = self.deploy()
                self.assertEqual(s, 409, body)
                self.assertEqual(self.stacks(), {}, 'a stack that was never deployed is not kept as Deploying')
                self.assertEqual(self.queue(), [])

    def test_maintenance_mode_leaves_no_stack_behind(self):
        self.put(devices=self.host(), maintenance_mode=True, maintenance_reason='upgrade')
        s, body = self.deploy()
        self.assertEqual(s, 503, body)
        self.assertEqual(self.stacks(), {})

    def test_a_refused_redeploy_puts_the_stack_and_its_file_back(self):
        old = self.stack(name=self.app_id, app_id=self.app_id, yaml='services:\n  old:\n    image: old\n', status='up', last_action='up', last_action_ts=77)
        self.api.save(self.api.COMPOSE_STACKS_FILE, {'s9': old})
        self.put(devices=self.host(quarantined=True))
        s, _ = self.deploy()
        self.assertEqual(s, 409)
        rec = self.stacks()['s9']
        self.assertEqual((rec['status'], rec['last_action'], rec['last_action_ts']), ('up', 'up', 77))
        self.assertIn('image: old', rec['yaml'])

    def test_a_deploy_held_for_approval_keeps_the_stack_and_does_not_call_it_deploying(self):
        self.put(devices=self.host(), change_approval_enabled=True, approval_gated_kinds=['compose'])
        s, body = self.deploy()
        self.assertEqual(s, 202, body)
        self.assertTrue(body.get('approval_required'))
        recs = list(self.stacks().values())
        self.assertEqual(len(recs), 1, 'the approved command fetches this stack, so it has to exist')
        self.assertNotEqual(recs[0]['status'], 'deploying')
        self.assertEqual(self.queue(), [])


class TestThePagesSayWhatHappened(unittest.TestCase):

    def test_the_stack_buttons_tell_a_parked_action_and_read_the_row_again_after_a_refusal(self):
        js = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app-containers.js').read_text()
        body = js[js.index('async function composeStackAction'):]
        body = body[:body.index('\n}\n') + 3]
        self.assertIn('parkedForApproval(r)', body)
        self.assertLess(body.index('parkedForApproval(r)'), body.index('r.ok'))
        self.assertIn('failToast(r)', body)
        self.assertGreater(body.index('loadComposeStacks', body.index('failToast(r)')), body.index('failToast(r)'))

    def test_the_catalog_deploy_tells_a_parked_one(self):
        js = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app-hostops.js').read_text()
        body = js[js.index('async function catalogDeploy'):]
        body = body[:body.index('\n}\n') + 3]
        self.assertIn('parkedForApproval(r)', body)
        self.assertLess(body.index('parkedForApproval(r)'), body.index('queued'))


class TestTheRestartLineIsOneSetting(_Case):

    def items(self, **extra):
        base = {'name': 'web', 'image': 'nginx', 'tag': '1', 'status': 'Up 1 hour', 'runtime': 'docker', 'restart_count': 3}
        base.update(extra)
        return [base]

    def test_the_helper_reads_the_line_the_administrator_set(self):
        self.put(devices=self.host(), container_restarting_min=2)
        self.assertEqual(self.api._containers_summary(self.items())['restarting'], 1)
        self.put(devices=self.host(), container_restarting_min=10)
        self.assertEqual(self.api._containers_summary(self.items())['restarting'], 0)
        self.put(devices=self.host())
        self.assertEqual(self.api._containers_summary(self.items(restart_count=5))['restarting'], 1, 'the default line is 5')
        self.put(devices=self.host(), container_restarting_min='junk')
        self.assertEqual(self.api._containers_summary(self.items(restart_count=5))['restarting'], 1, 'a line that is not a number is the default')

    def test_the_digest_and_the_overview_agree(self):
        self.put(devices=self.host(), container_restarting_min=2)
        self.api._entity_write_one(self.api.CONTAINERS_FILE, 'h1', {'ts': int(time.time()), 'items': self.items()})
        self.api._LOAD_CACHE.clear()
        status, body = self.request('/api/devices/h1/containers')
        self.assertEqual(status, 200)
        self.assertEqual(body['summary']['restarting'], 1)
        items = self.api._compute_attention()
        self.assertTrue([i for i in items if i.get('summary') == '1 container restarting'], items)

    def test_no_call_summarises_with_the_default_line(self):
        import ast
        files = [ROOT / 'server' / 'cgi-bin' / 'api.py'] + sorted((ROOT / 'server' / 'cgi-bin').glob('*_handlers.py'))
        bare, helpers = [], 0
        for path in files:
            tree = ast.parse(path.read_text())
            for fn in ast.walk(tree):
                if not isinstance(fn, ast.FunctionDef):
                    continue
                for node in ast.walk(fn):
                    if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'summarise'
                            and isinstance(node.func.value, ast.Name) and node.func.value.id in ('containers_mod', 'containers')):
                        if fn.name == '_containers_summary':
                            helpers += 1
                        elif len(node.args) + len(node.keywords) < 2:
                            bare.append(f'{path.name}:{fn.name}')
        self.assertEqual(bare, [], 'summarise without the configured line: use _containers_summary')
        self.assertEqual(helpers, 1)


class TestTheLogSearchKeepsTheNewestLines(_Case):

    def setUp(self):
        super().setUp()
        self.put(devices=self.host(), log_buffer_retention_hours=0)
        now = int(time.time())
        # 40 matching lines in the first unit, all old, and 5 newer ones in the second: the old code stopped at the limit inside the first unit
        self.api.save(self.api.LOG_WATCH_FILE, {'h1': {'updated_at': now, 'units': {
            'a.service': [{'ts': now - 1000 + i, 'line': f'error old {i}'} for i in range(40)],
            'b.service': [{'ts': now - 10 + i, 'line': f'error new {i}'} for i in range(5)]}}})
        self.api._LOAD_CACHE.clear()

    def test_the_search_returns_the_newest_matches_newest_first(self):
        status, body = self.request('/api/logs/search', query='q=error&limit=7')
        self.assertEqual(status, 200)
        lines = [r['line'] for r in body['results']]
        self.assertEqual(lines[:5], [f'error new {i}' for i in (4, 3, 2, 1, 0)])
        self.assertEqual(len(lines), 7)
        self.assertEqual(lines[5:], ['error old 39', 'error old 38'])

    def test_a_limit_above_the_matches_returns_them_all(self):
        status, body = self.request('/api/logs/search', query='q=error&limit=1000')
        self.assertEqual((status, body['count']), (200, 45))

    def test_the_export_keeps_the_newest_lines_too(self):
        out = self.export_text('q=error&limit=7&format=ndjson')
        rows = [json.loads(ln) for ln in out.splitlines()]
        self.assertEqual([r['line'] for r in rows[:5]], [f'error new {i}' for i in (4, 3, 2, 1, 0)])
        self.assertEqual(len(rows), 7)

    def export_text(self, query):
        """The ndjson export: the handler prints its head and writes the body to stdout.buffer, then exits."""
        import io
        raw = io.BytesIO()
        out = io.TextIOWrapper(raw, encoding='utf-8', write_through=True)
        # the request context is what api._env() reads first, so a context that an earlier module left would win over os.environ and the header would not arrive
        self.api._RCTX.environ = dict(REQUEST_METHOD='GET', PATH_INFO='/api/logs/export', QUERY_STRING=query, HTTP_AUTHORIZATION='Bearer k', REMOTE_ADDR='203.0.113.50')
        self.addCleanup(setattr, self.api._RCTX, 'environ', None)
        saved = sys.stdout
        sys.stdout = out
        try:
            with self.assertRaises(SystemExit):
                self.api.handle_logs_export()
        finally:
            sys.stdout = saved
        out.flush()
        _head, _, text = raw.getvalue().decode().partition('\n\n')
        return text


class TestALinuxHostSendsAnEmptyComposeList(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        loader = importlib.machinery.SourceFileLoader('agent_lin_v802_containers', str(ROOT / 'client' / 'remotepower-agent.py'))
        spec = importlib.util.spec_from_loader('agent_lin_v802_containers', loader)
        cls.agent = importlib.util.module_from_spec(spec)
        loader.exec_module(cls.agent)

    def scan(self, which='/usr/bin/docker', roots=True, run=None):
        a = self.agent
        with mock.patch.object(a, '_which', lambda name: which), mock.patch.object(a.Path, 'is_dir', lambda self_: roots), \
                mock.patch.object(a.subprocess, 'run', run or (lambda *args, **kw: _Done(0, ''))):
            return a.get_compose_projects()

    def test_no_project_found_is_an_empty_list_and_that_is_an_answer(self):
        self.assertEqual(self.scan(), [])
        self.assertEqual(self.scan(roots=False), [])

    def test_docker_missing_or_a_scan_that_did_not_finish_is_no_answer(self):
        import subprocess

        def timeout(*a, **k):
            raise subprocess.TimeoutExpired('find', 5)

        def broken(*a, **k):
            raise OSError('find failed')
        self.assertIsNone(self.scan(which=None))
        self.assertIsNone(self.scan(run=timeout))
        self.assertIsNone(self.scan(run=broken))

    def test_the_heartbeat_sends_the_list_when_there_is_an_answer_and_leaves_it_out_when_there_is_none(self):
        src = (ROOT / 'client' / 'remotepower-agent.py').read_text()
        block = src[src.index('projects = get_compose_projects()'):]
        block = block[:block.index('except Exception as e')]
        self.assertIn('if projects is not None:', block)
        self.assertEqual((ROOT / 'client' / 'remotepower-agent').read_bytes(), (ROOT / 'client' / 'remotepower-agent.py').read_bytes())


class TestTheLabelsSayWhatTheCodeDoes(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.html = (ROOT / 'server' / 'html' / 'index.html').read_text()

    def test_the_stale_limit_starts_where_the_server_does(self):
        self.assertIn('id="ap-container-stale" class="form-input isl-80" min="300" max="86400"', self.html)
        api_src = (ROOT / 'server' / 'cgi-bin' / 'api.py').read_text()
        self.assertIn("container_stale_ttl must be 300", api_src)

    def test_the_exclude_list_says_what_it_holds_back(self):
        self.assertIn('raise no stopped, restart, health or CPU and memory alert', self.html)
        self.assertNotIn('raise no stopped or restart alert', self.html)

    def test_the_compose_page_says_who_may_do_what(self):
        self.assertNotIn('Admin-only and audited, and only to hosts', self.html)
        self.assertIn('needs the containers permission', self.html)

    def test_the_image_cadence_is_the_registry_check(self):
        row = self.html[self.html.index('id="cfg-image-scan-hours"') - 200:self.html.index('id="cfg-image-scan-hours"') + 300]
        self.assertIn('Registry check cadence (hours)', row)
        self.assertNotIn('Image CVE scan cadence', self.html)
        self.assertIn('Each host scans its images with <code>trivy</code> about once a day.', self.html)
        self.assertLess(self.html.index('id="cfg-image-updates-enabled"'), self.html.index('id="cfg-image-scan-hours"'))

    def test_a_log_rule_pattern_says_it_is_case_sensitive(self):
        import re
        self.assertNotIn('Pattern (regex, case-insensitive)', self.html)
        self.assertEqual(self.html.count('Pattern (regex, case-sensitive; start with (?i) to ignore case)'), 2)
        api_src = (ROOT / 'server' / 'cgi-bin' / 'api.py').read_text()
        # the engine compiles without a flag (the shared guard `user_regex.compiled(pattern)` takes none here, as `re.compile(pattern)` did), which is what the label says
        self.assertRegex(api_src, r'rx = (?:re\.compile|user_regex\.compiled)\(pattern\)')
        self.assertTrue(re.search(r'\(\?i\)', self.html))

    def test_the_six_languages_carry_every_new_text(self):
        js = (ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text()
        for key in ('Registry check cadence (hours)', 'Registry check cadence in hours', 'Each host scans its images with trivy about once a day.',
                    'Pattern (regex, case-sensitive; start with (?i) to ignore case)',
                    'Containers that match an entry raise no stopped, restart, health or CPU and memory alert, and stay out of Needs attention and the stopped-containers widget.'):
            line = [ln for ln in js.splitlines() if ln.lstrip().startswith(json.dumps(key, ensure_ascii=False) + ':')]
            self.assertEqual(len(line), 1, key)
            for lang in ('fr', 'de', 'zh', 'hi', 'es', 'ar'):
                self.assertIn(f'"{lang}"', line[0], (lang, key))


if __name__ == '__main__':
    unittest.main()
