#!/usr/bin/env python3
"""8.0.2: a backup file monitor can name the hosts it concerns.

A monitor held a path and nothing else. The server sent every monitor to every agent and read every report of every host, so a monitor for a path that exists on one host (a database
dump on db01) raised backup_stale on every other host that reported the path as absent, and the form had no field for the host. A monitor carries an optional `scope` now (a group, a tag or
a site: the shape of the other scopes). Without one it concerns every host, as before.

  * `_backup_monitor_applies`, and the save (a name of a site is stored as the id, an unknown site is refused);
  * the heartbeat answers with the monitors that concern the host, and reads the reports of those only (freshness, integrity check, restore drill);
  * narrowing a monitor takes away what the other hosts reported before and closes their open alert;
  * the 3-2-1 score counts targets by the folder of the path: it read the tool of the monitor, which is 'auto' for all of them.
The heartbeat part drives the real handler through the harness of tests/test_v742_container_recovery.py.
"""
import json
import os
import pathlib
import sys
import tempfile
import time
import unittest

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-bkmon-'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_v742_container_recovery import DEV, _Base, _Captured, _Stdin, api  # noqa: E402

DB = '/srv/backups/db.tar.gz'
WEB = '/srv/backups/web.tar.gz'
NOW = 0     # the clock of the first test, taken in setUpModule (discover imports every module before it runs one)


def setUpModule():
    global NOW
    NOW = int(time.time())
    __import__('sys').path.insert(0, __import__('os').path.dirname(__import__('os').path.abspath(__file__)))
    import env_guard
    env_guard.save(__name__)


def tearDownModule():
    import env_guard
    env_guard.restore(__name__)


class TestTheScopeOfAMonitor(unittest.TestCase):

    def test_a_monitor_without_a_scope_concerns_every_host(self):
        for mon in ({'path': DB}, {'path': DB, 'scope': None}, {'path': DB, 'scope': {'type': 'groups', 'values': []}}, {'path': DB, 'scope': 'garbage'}):
            with self.subTest(mon=mon):
                self.assertTrue(api._backup_monitor_applies(mon, {'group': 'web'}))

    def test_a_scope_names_a_group_a_tag_or_a_site(self):
        db = {'group': 'db', 'tags': ['prod'], 'site': 'siteA'}
        web = {'group': 'web', 'tags': [], 'site': 'siteB'}
        for scope, yes, no in (({'type': 'groups', 'values': ['db']}, db, web), ({'type': 'tags', 'values': ['prod']}, db, web), ({'type': 'sites', 'values': ['siteA']}, db, web)):
            with self.subTest(scope=scope['type']):
                self.assertTrue(api._backup_monitor_applies({'path': DB, 'scope': scope}, yes))
                self.assertFalse(api._backup_monitor_applies({'path': DB, 'scope': scope}, no))
        self.assertFalse(api._backup_monitor_applies({'path': DB, 'scope': {'type': 'groups', 'values': ['db']}}, None), 'no host record: not this scope')


class _Beats(_Base):

    def setUp(self):
        super().setUp()
        api.save(api.DEVICES_FILE, {
            DEV: {'id': DEV, 'name': 'db01', 'hostname': 'db01', 'token': 'tok', 'last_seen': NOW, 'enrolled': NOW, 'tags': [], 'group': 'db', 'sysinfo': {}, 'monitored': True},
            'd2': {'id': 'd2', 'name': 'web01', 'hostname': 'web01', 'token': 'tok2', 'last_seen': NOW, 'enrolled': NOW, 'tags': [], 'group': 'web', 'sysinfo': {}, 'monitored': True},
        })
        api.save(api.CONFIG_FILE, {'backup_monitors': [
            {'path': DB, 'label': 'database', 'max_age_hours': 24, 'scope': {'type': 'groups', 'values': ['db']}},
            {'path': WEB, 'label': 'web', 'max_age_hours': 24},
        ]})
        api.save(api.DATA_DIR / 'backup_state.json', {})
        api._LOAD_CACHE.clear()

    def beat(self, dev=DEV, token='tok', **extra):
        body = {'device_id': dev, 'token': token}
        body.update(extra)
        raw = json.dumps(body).encode()
        os.environ.update({'REQUEST_METHOD': 'POST', 'PATH_INFO': '/api/heartbeat', 'QUERY_STRING': '', 'CONTENT_LENGTH': str(len(raw))})
        for k in ('HTTP_X_TOKEN', 'HTTP_X_RP_VAULT_KEY'):
            os.environ.pop(k, None)
        api.sys.stdin = _Stdin(raw)
        api._LOAD_CACHE.clear()
        try:
            api.handle_heartbeat()
        except _Captured as c:
            self.assertEqual(c.status, 200, c.body)
            return c.body
        self.fail('heartbeat did not answer')

    def state(self):
        api._LOAD_CACHE.clear()
        return api.load(api.DATA_DIR / 'backup_state.json')

    def stale_events(self):
        """Each event once: a webhook fired while a lock is held is deferred and sent again through the spy of the harness."""
        return sorted({(e, p.get('device_id'), p.get('path')) for e, p in self.events if e == 'backup_stale'})


class TestTheHeartbeatKnowsWhichMonitorsAreForTheHost(_Beats):

    def test_each_host_is_sent_the_monitors_that_concern_it(self):
        mine = self.beat()
        self.assertEqual(sorted(m['path'] for m in mine['backup_monitors']), [DB, WEB])
        other = self.beat(dev='d2', token='tok2')
        self.assertEqual([m['path'] for m in other['backup_monitors']], [WEB], 'the database dump is not asked for on the web host')

    def test_a_report_of_a_monitor_for_another_host_is_not_read(self):
        """The finding: the path exists on db01 only, and web01 reports it missing."""
        self.beat(dev='d2', token='tok2', backup_status=[{'path': DB, 'exists': False, 'mtime': 0}, {'path': WEB, 'exists': True, 'mtime': NOW - 3600}])
        self.assertEqual(self.stale_events(), [], 'no backup_stale for the path of a monitor that is not for this host')
        state = self.state()
        self.assertNotIn('d2:' + DB, state)
        self.assertTrue(state['d2:' + WEB]['ok'])

    def test_the_host_the_monitor_is_for_is_still_judged(self):
        self.beat(backup_status=[{'path': DB, 'exists': False, 'mtime': 0}])
        self.assertEqual(self.stale_events(), [('backup_stale', DEV, DB)])
        self.assertFalse(self.state()[DEV + ':' + DB]['ok'])

    def test_a_monitor_without_a_scope_is_judged_on_every_host_as_before(self):
        self.beat(dev='d2', token='tok2', backup_status=[{'path': WEB, 'exists': False, 'mtime': 0}])
        self.assertEqual(self.stale_events(), [('backup_stale', 'd2', WEB)])

    def test_the_integrity_check_and_the_drill_of_another_hosts_monitor_are_not_stored_either(self):
        self.beat(dev='d2', token='tok2', backup_verify=[{'path': DB, 'verify_status': 'failed', 'verify_output': 'x'}],
                  restore_drills=[{'path': DB, 'drill_status': 'failed', 'drill_output': 'x'}])
        self.assertNotIn('d2:' + DB, self.state())
        self.assertNotIn('backup_verify_failed', [e for e, _p in self.events])
        self.assertNotIn('restore_drill_failed', [e for e, _p in self.events])
        self.beat(backup_verify=[{'path': DB, 'verify_status': 'failed', 'verify_output': 'x'}])
        self.assertIn('backup_verify_failed', [e for e, _p in self.events], 'the control: the host the monitor is for is still told')


REMOTE = 'sftp:backup@nas.example.com:/restic'


class TestARepositoryAddressIsNotJudgedByTheAgeOfAFile(_Beats):
    """8.0.2: a restic or borg repository on another machine is named by an address, and an address is no file on this host. The agent looks at the path, finds nothing and reports it
    missing, so the monitor of a backup that was fine raised backup_stale on every beat. The age of a file is not asked of an address; Verify is what tells that such a repository is sound."""

    def setUp(self):
        super().setUp()
        api.save(api.CONFIG_FILE, {'backup_monitors': [{'path': REMOTE, 'label': 'nas repository', 'max_age_hours': 24}, {'path': WEB, 'label': 'web', 'max_age_hours': 24}]})
        api._LOAD_CACHE.clear()

    def test_a_repository_address_raises_no_alert_when_the_agent_cannot_find_it(self):
        self.beat(dev='d2', token='tok2', backup_status=[{'path': REMOTE, 'exists': False, 'mtime': 0}])
        self.assertEqual(self.stale_events(), [])
        self.assertTrue(self.state()['d2:' + REMOTE]['ok'])

    def test_every_scheme_the_agent_accepts_is_one(self):
        for p in ('sftp:u@h:/r', 'rest:https://h/r', 's3:s3.amazonaws.com/b', 'b2:bucket:r', 'azure:c:/r', 'gs:b:/r', 'swift:c:/r', 'rclone:remote:r', 'ssh://u@h/r'):
            with self.subTest(path=p):
                self.assertTrue(api._backup_path_is_remote(p))
        for p in ('/srv/backups/x', 'relative/path', '', None, 'C:\\backups', '-r'):
            with self.subTest(path=p):
                self.assertFalse(api._backup_path_is_remote(p))

    def test_a_path_on_the_host_that_is_missing_still_raises_it(self):
        self.beat(dev='d2', token='tok2', backup_status=[{'path': WEB, 'exists': False, 'mtime': 0}])
        self.assertEqual(self.stale_events(), [('backup_stale', 'd2', WEB)])

    def test_an_alert_that_the_old_reading_raised_is_resolved(self):
        api.save(api.DATA_DIR / 'backup_state.json', {'d2:' + REMOTE: {'ok': False, 'age_h': None}})
        api._LOAD_CACHE.clear()
        self.beat(dev='d2', token='tok2', backup_status=[{'path': REMOTE, 'exists': False, 'mtime': 0}])
        self.assertIn(('backup_recovered', 'd2'), [(e, p.get('device_id')) for e, p in self.events], 'the false alarm of an earlier beat is closed')
        self.assertTrue(self.state()['d2:' + REMOTE]['ok'])

    def test_the_server_and_the_agent_name_the_same_schemes(self):
        import ast
        tree = ast.parse((pathlib.Path(__file__).resolve().parent.parent / 'client' / 'remotepower-agent.py').read_text(encoding='utf-8'))
        found = None
        for n in tree.body:
            if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == '_BACKUP_REPO_SCHEMES' for t in n.targets):
                found = tuple(e.value for e in n.value.elts)
        self.assertIsNotNone(found, 'the agent no longer names its repository schemes')
        agent_schemes = tuple(s for s in found)
        self.assertEqual(tuple(api._BACKUP_REMOTE_SCHEMES), agent_schemes, 'the agent accepts a repository the server would judge by file age (or the other way round)')


class TestNarrowingAMonitorTakesAwayWhatOthersReported(_Beats):

    def test_the_state_and_the_alert_of_a_host_left_out_are_cleared(self):
        api.save(api.CONFIG_FILE, {'backup_monitors': [{'path': WEB, 'label': 'web', 'max_age_hours': 24}]})      # unscoped: every host reports
        api._LOAD_CACHE.clear()
        self.beat(dev='d2', token='tok2', backup_status=[{'path': WEB, 'exists': False, 'mtime': 0}])
        self.beat(backup_status=[{'path': WEB, 'exists': False, 'mtime': 0}])
        self.assertEqual(sorted(k for k in self.state() if k.endswith(WEB)), [DEV + ':' + WEB, 'd2:' + WEB])
        resolved = []
        real = api._auto_resolve_alerts
        api._auto_resolve_alerts = lambda ev, payload: resolved.append((ev, dict(payload)))
        self.addCleanup(setattr, api, '_auto_resolve_alerts', real)
        api.save(api.CONFIG_FILE, {'backup_monitors': [{'path': WEB, 'label': 'web', 'max_age_hours': 24, 'scope': {'type': 'groups', 'values': ['db']}}]})
        api._LOAD_CACHE.clear()
        api._prune_backup_state(api.load(api.CONFIG_FILE)['backup_monitors'])
        self.assertEqual(sorted(k for k in self.state() if k.endswith(WEB)), [DEV + ':' + WEB], 'the web host reported before the monitor was narrowed')
        self.assertEqual(resolved, [('backup_recovered', {'device_id': 'd2', 'path': WEB})])

    def test_an_unscoped_monitor_prunes_nothing(self):
        self.beat(dev='d2', token='tok2', backup_status=[{'path': WEB, 'exists': False, 'mtime': 0}])
        before = dict(self.state())
        api._prune_backup_state([{'path': WEB, 'label': 'web'}])
        self.assertEqual(self.state(), before)


class TestTheConfigSave(_Beats):
    """Through the real handler: a name of a site is stored as its id, and a site that does not exist is refused."""

    def post(self, monitors):
        saved = {n: getattr(api, n) for n in ('get_json_obj', 'method', 'require_admin_auth', 'audit_log')}
        for n, v in saved.items():
            self.addCleanup(setattr, api, n, v)           # a replaced function must not reach the next test: the heartbeat reads its body through get_json_obj
        api.get_json_obj = lambda: {'backup_monitors': monitors}
        api.method = lambda: 'POST'
        api.require_admin_auth = lambda: 'admin'
        api.audit_log = lambda *a, **k: None
        try:
            api.handle_config_save()
        except (api.HTTPError, _Captured) as e:
            return e.status, e.body
        self.fail('no answer')

    def test_a_scope_is_kept_and_a_site_name_is_stored_as_the_id(self):
        api.save(api.SITES_FILE, {'Qx7LmN2aBcD': {'name': 'London DC', 'slug': 'london-dc'}})
        api._LOAD_CACHE.clear()
        status, body = self.post([{'path': DB, 'scope': {'type': 'sites', 'values': ['London DC']}}, {'path': WEB, 'scope': {'type': 'tags', 'values': ['prod']}}, {'path': '/x'}])
        self.assertEqual(status, 200, body)
        api._LOAD_CACHE.clear()
        mons = {m['path']: m for m in api.load(api.CONFIG_FILE)['backup_monitors']}
        self.assertEqual(mons[DB]['scope'], {'type': 'sites', 'values': ['Qx7LmN2aBcD']})
        self.assertEqual(mons[WEB]['scope'], {'type': 'tags', 'values': ['prod']})
        self.assertNotIn('scope', mons['/x'])

    def test_a_site_that_does_not_exist_is_refused(self):
        status, body = self.post([{'path': DB, 'scope': {'type': 'sites', 'values': ['Paris']}}])
        self.assertEqual(status, 400, body)
        self.assertEqual(body['error'], api._SITE_VALUES_UNKNOWN)


class TestTheThreeTwoOneScoreCountsFolders(unittest.TestCase):

    def test_targets_are_the_folders_of_the_fresh_paths_whatever_the_tool(self):
        items = [{'path': '/backup/a', 'ok': True}, {'path': '/mnt/nas/b', 'ok': True}, {'path': '/srv/c', 'ok': True}]
        mons = [{'path': p['path'], 'tool': 'auto', 'label': p['path']} for p in items]
        import backups_handlers as BH      # the score is pure: it reads no api global
        score = BH._backup_321_score(items, mons)
        self.assertEqual(score['legs']['media']['value'], 3, 'three folders: three targets, not one tool')
        self.assertTrue(score['legs']['copies']['ok'])


if __name__ == '__main__':
    unittest.main()
