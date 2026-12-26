"""8.0.5: the sweeps that wait on hosts somebody else runs do their waiting in lanes of their own, one for each tenant.

A scheduled SNMP poll, port history, appliance config backup, RouterOS update check or agentless ping of one slow host held the thread that runs
every sweep, and a tenant's administrator decides how slow their hosts are. In the scheduler the waiting is in a thread for each tenant and nothing
waits for it; a request that runs the sweeps itself waits as before.
"""
import contextlib
import io
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v805-lanes-'))
_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_HERE.parent / 'server' / 'cgi-bin'))

import api_guard  # noqa: E402
import routeros  # noqa: E402
import snmp  # noqa: E402
import storage  # noqa: E402
import store_shapes  # noqa: E402
import sweep_lanes  # noqa: E402
from test_ip_intel import _fresh_api  # noqa: E402

SLOW = '8.8.4.4'       # the tenant's host: a tenant's host is reached at a public address only
FAST = '192.168.1.10'  # the operator's


def _switch(ip, tenant=None):
    d = {'name': 'sw ' + ip, 'ip': ip, 'agentless': True, 'monitored': True,
         'snmp': {'enabled': True, 'community': 'public', 'port': 161, 'if_history': True},
         'routeros': {'enabled': True, 'username': 'admin', 'password': 'x', 'port': 443}}
    if tenant:
        d['tenant'] = tenant
    return d


def _collected():
    return {'result': {'sysName': 'sw'}, 'processors': [], 'storage': [], 'vendor': {}, 'ucd': {}, 'synology': {}, 'unread': []}


#: test_v320 imports snmp again and leaves that copy in sys.modules, and the product imports it inside functions: while this module runs, sys.modules names the
#: copies the tests patch. `_fresh_api` points RP_DATA_DIR at a folder of its own, which the next module must not inherit.
_OWN = (routeros, snmp, storage, store_shapes, sweep_lanes)
_BEFORE = {}


def setUpModule():
    api_guard.save(__name__)     # api and storage under their names, and RP_DATA_DIR, which _fresh_api moves
    _BEFORE.update({m.__name__: sys.modules.get(m.__name__) for m in _OWN})
    sys.modules.update({m.__name__: m for m in _OWN})


def tearDownModule():
    for name, module in _BEFORE.items():
        if module is None:
            del sys.modules[name]
        else:
            sys.modules[name] = module
    api_guard.restore(__name__)


class TestALockedWriteToARepairedStore(unittest.TestCase):
    """The delivery log moved onto a lock in 8.0.5, and SQLite and Postgres saved the copy of a store that the lock had not repaired: an old bare list
    on disk took no new row ever again. Forced to SQLite here, so that the run on JSON sees it too."""

    def setUp(self):
        self.api = api = _fresh_api()
        api._BACKEND_CACHE = 'sqlite'

    def _read(self, path):
        self.api._invalidate_load_cache(path)
        return self.api.load(path)

    def test_the_old_bare_list_of_the_delivery_log_takes_a_row(self):
        api = self.api
        api.save(api.WEBHOOK_LOG_FILE, [{'ts': 1, 'event': 'old', 'status': 'ok', 'detail': ''}])
        api._log_webhook('after', 'https://h/x', 'ok', 'sent')
        self.assertEqual([e['event'] for e in self._read(api.WEBHOOK_LOG_FILE)['entries']], ['old', 'after'])

    def test_a_write_into_a_store_of_the_wrong_kind_is_kept(self):
        api = self.api
        path = api.DATA_DIR / 'ansible_playbooks.json'     # a store SQLite keeps as one document: it can hold a list
        api.save(path, ['not a map'])
        with api._LockedUpdate(path) as doc:
            doc['playbooks'] = [{'name': 'patch'}]
        self.assertEqual([p['name'] for p in self._read(path)['playbooks']], ['patch'])


class TestTheLanes(unittest.TestCase):
    def setUp(self):
        self.addCleanup(sweep_lanes.wait, 5)

    def test_outside_the_scheduler_the_groups_run_on_the_calling_thread(self):
        ran = []
        busy = sweep_lanes.run('s', {'a': [1], 'b': [2]}, lambda items: ran.append((threading.get_ident(), items)))
        self.assertEqual(busy, [])
        self.assertEqual(ran, [(threading.get_ident(), [1]), (threading.get_ident(), [2])])

    def test_the_mode_is_put_back(self):
        self.assertFalse(sweep_lanes.is_detached())
        with sweep_lanes.detached():
            with sweep_lanes.detached(False):
                self.assertFalse(sweep_lanes.is_detached())
            self.assertTrue(sweep_lanes.is_detached())
        self.assertFalse(sweep_lanes.is_detached())

    def test_in_the_scheduler_a_slow_group_holds_neither_the_caller_nor_the_others(self):
        hold, done = threading.Event(), []
        self.addCleanup(hold.set)   # runs before the wait above

        def work(items):
            if items == ['slow']:
                hold.wait(10)
            done.append(items[0])

        began = time.monotonic()
        with sweep_lanes.detached():
            self.assertEqual(sweep_lanes.run('s', {'a': ['slow'], 'b': ['quick']}, work), [])
        self.assertLess(time.monotonic() - began, 2)
        for _ in range(250):
            if done:
                break
            time.sleep(0.02)
        self.assertEqual(done, ['quick'])
        with sweep_lanes.detached():
            self.assertEqual(sweep_lanes.run('s', {'a': ['again'], 'b': ['next']}, work), ['a'], 'a is at work: its hosts wait')
            self.assertEqual(sweep_lanes.run('t', {'a': ['other sweep']}, work), [], 'another sweep has lanes of its own')
        hold.set()
        self.assertTrue(sweep_lanes.wait(5))
        self.assertEqual(sorted(done), ['next', 'other sweep', 'quick', 'slow'])
        with sweep_lanes.detached():
            self.assertEqual(sweep_lanes.run('s', {'a': ['after']}, work), [])
        self.assertTrue(sweep_lanes.wait(5))
        self.assertIn('after', done)
        self.assertEqual(list(sweep_lanes._at_work), [('s', 'a')], 'the ended ones are taken out as another starts')

    def test_a_lane_that_fails_says_so_and_runs_inside_its_context(self):
        seen = []

        @contextlib.contextmanager
        def around(tenant):
            seen.append('in ' + tenant)
            try:
                yield
            finally:
                seen.append('out')

        def work(items):
            raise ValueError('boom')

        with mock.patch('sys.stderr', new_callable=io.StringIO) as err:
            with sweep_lanes.detached():
                sweep_lanes.run('broken', {'acme': [1]}, work, around=around)
            self.assertTrue(sweep_lanes.wait(5))
        self.assertEqual(seen, ['in acme', 'out'])
        self.assertIn('broken failed: ValueError: boom', err.getvalue())


class TestTheSendQueues(unittest.TestCase):
    """`later`: what goes to an address an account chose is queued in the scheduler and the app server, and run where it is elsewhere."""

    def setUp(self):
        self.addCleanup(sweep_lanes.wait, 5)
        self.hold = threading.Event()
        self.addCleanup(self.hold.set)          # runs before the wait above

    def held(self, started, done, name):
        def job():
            started.set()
            self.hold.wait(10)
            done.append(name)
        return job

    def test_accounts_take_turns_so_one_with_many_waiting_does_not_hold_up_the_others(self):
        started, done = threading.Event(), []
        with sweep_lanes.detached():
            sweep_lanes.later('k', self.held(started, done, 'a0'), turn='a')
            self.assertTrue(started.wait(5))
            for name in ('a1', 'a2', 'a3'):
                sweep_lanes.later('k', lambda name=name: done.append(name), turn='a')
            for name in ('b1', 'b2'):
                sweep_lanes.later('k', lambda name=name: done.append(name), turn='b')
        self.hold.set()
        self.assertTrue(sweep_lanes.wait(5))
        self.assertEqual(done, ['a0', 'a1', 'b1', 'a2', 'b2', 'a3'])

    def test_one_account_s_backlog_leaves_room_for_the_others(self):
        started, done = threading.Event(), []
        with mock.patch.object(sweep_lanes, 'QUEUE_MAX', 1), mock.patch.object(sweep_lanes, 'QUEUE_ALL_MAX', 3):
            with sweep_lanes.detached():
                sweep_lanes.later('k', self.held(started, done, 'a0'), turn='a')
                self.assertTrue(started.wait(5))
                taken = [sweep_lanes.later('k', lambda: None, turn=turn) for turn in ('a', 'a', 'b', 'c', 'd')]
            self.hold.set()
            self.assertTrue(sweep_lanes.wait(5))
        self.assertEqual(taken, [True, False, True, True, False], 'one for each account, three in all')

    def test_outside_the_scheduler_and_the_server_a_job_runs_here(self):
        ran = []
        self.assertTrue(sweep_lanes.later('k', lambda: ran.append(threading.get_ident())))
        self.assertEqual(ran, [threading.get_ident()])

    def test_queued_jobs_hold_neither_the_caller_nor_another_queue_and_keep_their_order(self):
        started, done = threading.Event(), []
        began = time.monotonic()
        with sweep_lanes.queueing():
            self.assertTrue(sweep_lanes.later('k', self.held(started, done, 'slow')))
            self.assertTrue(sweep_lanes.later('k', lambda: done.append('after it')))
            self.assertTrue(sweep_lanes.later('other', lambda: done.append('another queue')))
        self.assertLess(time.monotonic() - began, 2)
        for _ in range(250):
            if done:
                break
            time.sleep(0.02)
        self.assertEqual(done, ['another queue'])
        self.hold.set()
        self.assertTrue(sweep_lanes.wait(5))
        self.assertEqual(done, ['another queue', 'slow', 'after it'])
        self.assertEqual(sweep_lanes._queues, {})

    def test_a_full_queue_says_no_and_a_job_that_fails_stops_nothing(self):
        started, done = threading.Event(), []
        with mock.patch.object(sweep_lanes, 'QUEUE_MAX', 2), mock.patch('sys.stderr', new_callable=io.StringIO) as err:
            with sweep_lanes.detached():
                self.assertTrue(sweep_lanes.later('k', self.held(started, done, 'first')))
                self.assertTrue(started.wait(5))
                self.assertTrue(sweep_lanes.later('k', lambda: 1 / 0))
                self.assertTrue(sweep_lanes.later('k', lambda: done.append('third')))
                self.assertFalse(sweep_lanes.later('k', lambda: done.append('no room')))
            self.hold.set()
            self.assertTrue(sweep_lanes.wait(5))
        self.assertEqual(done, ['first', 'third'])
        self.assertIn('a queued send failed: ZeroDivisionError', err.getvalue())

    def test_an_alert_that_a_lane_raises_is_queued_too(self):
        seen = []
        with sweep_lanes.detached():
            sweep_lanes.run('s', {'a': [1]}, lambda items: sweep_lanes.later('k', lambda: seen.append(threading.current_thread().name)))
        self.assertTrue(sweep_lanes.wait(5))
        self.assertTrue(sweep_lanes.wait(5))
        self.assertEqual(seen, ['rp-queue'])

    def test_the_app_server_queues(self):
        import wsgi
        seen = []
        environ = {'REQUEST_METHOD': 'GET', 'PATH_INFO': '/api/public-info', 'SERVER_NAME': 'x', 'SERVER_PORT': '80',
                   'REMOTE_ADDR': '127.0.0.1', 'wsgi.input': io.BytesIO(b''), 'wsgi.url_scheme': 'http'}
        with mock.patch.object(wsgi.api, 'main', lambda: seen.append(getattr(sweep_lanes._mode, 'queueing', False))):
            wsgi._run_request(environ)
        self.assertEqual(seen, [True])
        self.assertFalse(getattr(sweep_lanes._mode, 'queueing', False))

    def test_a_process_that_ends_runs_what_it_queued(self):
        work = Path(tempfile.mkdtemp(prefix='rp-v805-exit-'))
        script = work / 'end.py'
        script.write_text('import sys, time\n'
                          'sys.path.insert(0, sys.argv[1])\n'
                          'import sweep_lanes\n'
                          'def send():\n'
                          '    time.sleep(0.5)\n'
                          '    open(sys.argv[2], "w").write("sent")\n'
                          'with sweep_lanes.queueing():\n'
                          '    sweep_lanes.later("k", send)\n')
        out = work / 'out'
        cgi = str(_HERE.parent / 'server' / 'cgi-bin')
        subprocess.run([sys.executable, '-B', str(script), cgi, str(out)], check=True, timeout=30)
        self.assertEqual(out.read_text(), 'sent')


class TestWhatRaisedTheAlertDoesNotWait(unittest.TestCase):
    """A personal webhook or browser that answers slowly is sent from its own queue, by the scheduler and by the app server."""

    def setUp(self):
        self.api = api = _fresh_api()
        self.addCleanup(sweep_lanes.wait, 10)
        self.hold = threading.Event()
        self.addCleanup(self.hold.set)
        users = api.load(api.USERS_FILE) or {}
        users['slowpoke'] = {'password_hash': 'x', 'role': 'viewer'}
        api.save(api.USERS_FILE, users)
        api.save(api.DEVICES_FILE, {'d1': {'name': 'web01', 'hostname': 'web01', 'monitored': True}})
        api.save(api.USER_NOTIFY_FILE, {'slowpoke': {'enabled': True, 'webhook_url': 'https://hooks.example.org/x', 'events': []}})
        api._LOAD_CACHE.clear()
        self.sent = []
        self.patch(api, _dispatch_one_webhook=lambda event, dest, *a, **k: (self.hold.wait(10), self.sent.append(dest['owner'])))

    def patch(self, mod, **names):
        for n, v in names.items():
            old = getattr(mod, n)
            self.addCleanup(setattr, mod, n, old)
            setattr(mod, n, v)

    def alert(self):
        self.api._deliver_user_notifications('device_offline', {'device_id': 'd1', 'name': 'web01'}, 'web01 is offline', {})

    def test_the_scheduler_does_not_wait_for_a_personal_webhook(self):
        began = time.monotonic()
        with sweep_lanes.detached():
            self.alert()
        self.assertLess(time.monotonic() - began, 2)
        self.assertEqual(self.sent, [])
        self.hold.set()
        self.assertTrue(sweep_lanes.wait(10))
        self.assertEqual(self.sent, ['slowpoke'])

    def test_nor_for_a_browser_and_a_gone_subscription_is_still_pruned(self):
        api = self.api
        import webpush
        endpoint = 'https://push.example.org/abc'
        api.save(api.PUSH_SUBS_FILE, {'slowpoke': [{'endpoint': endpoint, 'keys': {'p256dh': 'x', 'auth': 'y'}}]})
        self.patch(api, _webpush_cfg=lambda: (True, 'pem', 'pub', 'mailto:x@example.org'),
                   _url_targets_local_or_meta=lambda *a, **k: False, _subscription_refused=lambda *a, **k: False)
        self.patch(webpush, send=lambda *a, **k: (self.hold.wait(10), 410)[1])
        began = time.monotonic()
        with sweep_lanes.detached():
            self.assertEqual(api._webpush_send_all('title', 'body'), 0)
        self.assertLess(time.monotonic() - began, 2)
        self.hold.set()
        self.assertTrue(sweep_lanes.wait(10))
        api._LOAD_CACHE.clear()
        self.assertEqual(api.load(api.PUSH_SUBS_FILE), {})

    def test_each_tenant_has_a_queue_of_its_own(self):
        api = self.api
        self.patch(api, _tenancy_enforced=lambda: True, _user_tenant=lambda u: {'a1': 'acme', 'b1': 'bravo'}.get(u, 'default'))
        done, started = [], threading.Event()
        with sweep_lanes.queueing():
            api._personal_later('a1', lambda: (started.set(), self.hold.wait(10), done.append('acme')), 'e', 'x')
            api._personal_later('b1', lambda: done.append('bravo'), 'e', 'x')
        for _ in range(250):
            if done:
                break
            time.sleep(0.02)
        self.assertEqual(done, ['bravo'])

    def test_a_queued_send_reads_the_stores_afresh(self):
        api = self.api
        loaded, seen = threading.Event(), []

        def first():
            api.load(api.DEVICES_FILE)
            loaded.set()
            self.hold.wait(10)

        with sweep_lanes.queueing():
            api._personal_later('u', first, 'e', 'x')
            api._personal_later('u', lambda: seen.append(api.load(api.DEVICES_FILE)['d1']['name']), 'e', 'x')
        self.assertTrue(loaded.wait(5))
        api.save(api.DEVICES_FILE, {'d1': {'name': 'renamed', 'monitored': True}})
        self.hold.set()
        self.assertTrue(sweep_lanes.wait(10))
        self.assertEqual(seen, ['renamed'])

    def test_in_a_tenant_s_queue_each_account_takes_its_turn(self):
        api = self.api
        started, order = threading.Event(), []
        with sweep_lanes.queueing():
            api._personal_later('u', lambda: (started.set(), self.hold.wait(10), order.append('u0')), 'device_offline', 'https://x')
            self.assertTrue(started.wait(5))
            for name in ('u1', 'u2'):
                api._personal_later('u', lambda name=name: order.append(name), 'device_offline', 'https://x')
            api._personal_later('v', lambda: order.append('v0'), 'device_offline', 'https://x')
        self.hold.set()
        self.assertTrue(sweep_lanes.wait(10))
        self.assertEqual(order, ['u0', 'u1', 'v0', 'u2'])

    def test_a_full_queue_is_in_the_webhook_log_once(self):
        api = self.api
        started = threading.Event()
        self.patch(sweep_lanes, QUEUE_MAX=0)
        with sweep_lanes.queueing():
            api._personal_later('u', lambda: (started.set(), self.hold.wait(10)), 'device_offline', 'https://x')
            for _ in range(3):
                api._personal_later('u', lambda: None, 'device_offline', 'https://x')
        api._LOAD_CACHE.clear()
        log = [e for e in (api.load(api.WEBHOOK_LOG_FILE) or {}).get('entries', []) if 'waiting to be sent' in str(e.get('detail'))]
        self.assertEqual(len(log), 1)

    def test_a_queue_thread_leaves_no_connection_behind(self):
        api = self.api
        ran = []
        with sweep_lanes.queueing():
            api._personal_later('u', lambda: (api.load(api.DEVICES_FILE), ran.append(threading.get_ident())), 'e', 'x')
        self.assertTrue(sweep_lanes.wait(10))
        self.assertEqual(len(ran), 1)
        self.assertEqual([key for key in storage._CONNS if key[2] in ran], [])


class TestTheScheduler(unittest.TestCase):
    def test_a_single_pass_waits_and_the_loop_does_not(self):
        import scheduler
        seen = []
        with mock.patch.object(scheduler, 'CADENCE', ('_lane_probe',)), \
                mock.patch.object(scheduler.api, '_lane_probe', lambda: seen.append(sweep_lanes.is_detached()), create=True):
            scheduler.run_cadence_once()
            scheduler.run_cadence_once(wait=False)
        self.assertEqual(seen, [False, True])
        self.assertFalse(sweep_lanes.is_detached())

    def test_the_loop_asks_not_to_wait(self):
        import scheduler

        class Ticked(Exception):
            pass

        def sleep(_seconds):
            raise Ticked

        calls = []
        with mock.patch.object(scheduler, 'run_cadence_once', lambda wait=True: calls.append(wait)), \
                mock.patch.object(scheduler, 'acquire_host_leader_lock', lambda: object()), \
                mock.patch.object(scheduler, 'acquire_pg_leader_lock', lambda: 'n/a'), \
                mock.patch.object(scheduler.api, 'save', lambda *a, **k: None), \
                mock.patch.object(scheduler.api, 'tune_gc', lambda: None), \
                mock.patch.object(scheduler.signal, 'signal', lambda *a: None), \
                mock.patch.object(scheduler.atexit, 'register', lambda *a: None), \
                mock.patch('sys.stderr', new_callable=io.StringIO), \
                mock.patch.object(scheduler.time, 'sleep', sleep):
            with self.assertRaises(Ticked):
                scheduler.main()
        self.assertEqual(calls, [False])


class TestTheSweepsThatWaitOnHosts(unittest.TestCase):
    """The operator's switch and a tenant's, with the tenant's answering late."""

    @classmethod
    def setUpClass(cls):
        cls.api = _fresh_api()

    def setUp(self):
        api = self.api
        self.addCleanup(sweep_lanes.wait, 10)
        self.hold = threading.Event()
        self.addCleanup(self.hold.set)   # runs before the wait above
        api._begin_request()
        self.events = []
        self.patch(api, _tenancy_enforced=lambda: True, fire_webhook=self.fired)
        api.save(api.DEVICES_FILE, {'op1': _switch(FAST), 'acme1': _switch(SLOW, 'acme')})
        api.save(api.CONFIG_FILE, {'netconfig_backup_enabled': True})
        for path in (api.SNMP_DATA_FILE, api.SNMP_IF_STATE_FILE, api.SNMP_IF_HIST_FILE, api.NETCONFIG_STATE_FILE,
                     api.NETCONFIG_ARCHIVE_FILE):
            api.save(path, {})

    def patch(self, target, **values):
        for name, value in values.items():
            p = mock.patch.object(target, name, value)
            p.start()
            self.addCleanup(p.stop)

    def fired(self, event, payload=None, **_k):
        self.events.append((event, (payload or {}).get('device_id')))

    def answers(self, host):
        if str(host).startswith(SLOW):
            self.hold.wait(10)

    def stored(self, path):
        self.api._invalidate_load_cache(path)
        return self.api.load(path) or {}

    def host(self, dev_id):
        return self.stored(self.api.DEVICES_FILE)[dev_id]

    def until(self, what):
        for _ in range(250):
            if what():
                return True
            time.sleep(0.02)
        return False

    def scheduled(self, sweep):
        began = time.monotonic()
        with sweep_lanes.detached():
            sweep()
        self.assertLess(time.monotonic() - began, 5, 'the scheduler does not wait for a host')

    def release(self):
        self.hold.set()
        self.assertTrue(sweep_lanes.wait(10))

    def due(self, key):
        with self.api._LockedUpdate(self.api.CONFIG_FILE) as cfg:
            cfg[key] = 0
        self.api._invalidate_load_cache(self.api.CONFIG_FILE)

    def asking_snmp(self, during=None):
        asked = []

        def collect(host, community, port, seconds=None):
            asked.append(host)
            if during:
                during(host)
            self.answers(host)
            return _collected()

        self.patch(self.api, _snmp_collect=collect)
        return asked

    def walking(self, during=None):
        def walk(host, community, **_k):
            if during:
                during(host)
            self.answers(host)
            return [{'index': 1, 'descr': 'eth0', 'type': 6, 'mtu': 1500, 'speed_bps': 10 ** 9, 'mac': '', 'admin': 'up', 'oper': 'up',
                     'in_octets': 1, 'out_octets': 1, 'in_errors': 0, 'out_errors': 0}]

        self.patch(snmp, poll_interfaces=walk)

    def configs(self, during=None):
        def fetch(dev_id, dev):
            if during:
                during(dev['ip'])
            self.answers(dev['ip'])
            return 'config of %s for %s' % (dev_id, self.id())

        for dev_id in ('op1', 'acme1'):
            self.api._netconf_store_revision(dev_id, 'the config before')   # the first archive is a baseline: a change needs one
        self.patch(self.api, _netconf_fetch=fetch)

    def test_snmp_polls(self):
        api = self.api
        asked = self.asking_snmp()
        self.scheduled(api.run_snmp_polls_if_due)
        self.assertTrue(self.until(lambda: 'op1' in self.stored(api.SNMP_DATA_FILE)))
        self.assertNotIn('acme1', self.stored(api.SNMP_DATA_FILE))
        self.due('last_snmp_poll')
        self.scheduled(api.run_snmp_polls_if_due)
        self.assertTrue(self.until(lambda: asked.count(FAST) == 2), asked)
        self.release()
        self.assertEqual(asked.count(SLOW), 1, "the tenant's lane was at work: its host waits for the next run")
        self.assertIn('acme1', self.stored(api.SNMP_DATA_FILE))

    def test_port_history(self):
        api = self.api
        self.walking()
        self.scheduled(api.run_snmp_if_history_if_due)
        self.assertTrue(self.until(lambda: 'op1' in self.stored(api.SNMP_IF_HIST_FILE)))
        self.assertNotIn('acme1', self.stored(api.SNMP_IF_HIST_FILE))
        self.release()
        self.assertIn('acme1', self.stored(api.SNMP_IF_HIST_FILE))

    def test_config_backup_reports_each_change_as_it_is_found(self):
        self.configs()
        self.scheduled(self.api.run_netconfig_backup_if_due)
        self.assertTrue(self.until(lambda: ('netconfig_changed', 'op1') in self.events))
        self.assertNotIn(('netconfig_changed', 'acme1'), self.events)
        self.release()
        self.assertIn(('netconfig_changed', 'acme1'), self.events)

    def test_routeros_update_check(self):
        def action(host, user, password, what, **_k):
            self.answers(host)
            return {'update': {'installed': '7.1', 'latest': '7.2'}}

        self.patch(routeros, action=action)
        self.scheduled(self.api.run_routeros_update_check_if_due)
        self.assertTrue(self.until(lambda: (self.host('op1').get('routeros_update') or {}).get('latest') == '7.2'))
        self.assertNotIn('routeros_update', self.host('acme1'))
        self.release()
        self.assertEqual(self.host('acme1')['routeros_update']['latest'], '7.2')

    def test_agentless_reachability(self):
        def ping(probes):
            for _dev_id, host in probes:
                self.answers(host)
            return {dev_id: True for dev_id, _ in probes}

        self.patch(self.api, _ping_hosts=ping)
        self.scheduled(self.api.run_agentless_reachability_if_due)
        self.assertTrue(self.until(lambda: self.host('op1').get('last_seen')))
        self.assertFalse(self.host('acme1').get('last_seen'))
        self.release()
        self.assertTrue(self.host('acme1').get('last_seen'))

    def test_a_host_deleted_while_it_was_asked_is_not_recorded(self):
        api = self.api

        def delete(host):
            if str(host).startswith(SLOW):
                with api._LockedUpdate(api.DEVICES_FILE) as devices:
                    devices.pop('acme1', None)

        self.asking_snmp(during=delete)
        self.walking(during=delete)
        self.configs(during=delete)
        self.hold.set()
        for sweep, store in ((api.run_snmp_polls_if_due, api.SNMP_DATA_FILE), (api.run_snmp_if_history_if_due, api.SNMP_IF_HIST_FILE),
                             (api.run_netconfig_backup_if_due, None)):
            with self.subTest(sweep=sweep.__name__):
                api.save(api.DEVICES_FILE, {'op1': _switch(FAST), 'acme1': _switch(SLOW, 'acme')})
                self.scheduled(sweep)
                self.assertTrue(sweep_lanes.wait(10))
                if store:
                    self.assertEqual(sorted(self.stored(store)), ['op1'])
                else:
                    self.assertEqual([who for event, who in self.events if event == 'netconfig_changed'], ['op1'])

    def test_a_request_that_runs_the_sweeps_waits_for_them(self):
        api = self.api
        self.hold.set()
        asked = self.asking_snmp()
        api.run_snmp_polls_if_due()
        self.assertEqual(sorted(asked), sorted([FAST, SLOW]))
        self.assertEqual(sorted(self.stored(api.SNMP_DATA_FILE)), ['acme1', 'op1'])

    def test_a_request_checks_the_ones_tried_longest_ago_first_and_a_failed_check_counts(self):
        api = self.api
        hosts = {}
        for n in range(30):
            host = _switch('192.168.1.%d' % (100 + n))
            host['routeros_update'] = {'last_tried': 1000 + (n * 7) % 30}   # every order but the one they are stored in
            hosts['r%02d' % n] = host
        api.save(api.DEVICES_FILE, hosts)
        asked = []

        def action(host, user, password, what, **_k):
            asked.append(host)
            raise OSError('no route')

        self.patch(routeros, action=action)
        with mock.patch('sys.stderr', new_callable=io.StringIO):
            api.run_routeros_update_check_if_due()
        oldest = sorted(hosts, key=lambda k: hosts[k]['routeros_update']['last_tried'])[:25]
        self.assertEqual(asked, ['%s:443' % hosts[k]['ip'] for k in oldest])
        after = self.stored(api.DEVICES_FILE)
        self.assertTrue(all(after[k]['routeros_update']['last_tried'] > 10 ** 9 for k in oldest), 'a failed check counts as a try')

    def test_a_damaged_record_of_the_last_try_is_repaired(self):
        """The next run is ordered by it, so the shape registry holds it: a wrong kind is left out and what stands beside it stays."""
        out = store_shapes.normalize('devices.json', {'a': {'routeros_update': 'x'}, 'b': {'routeros_update': {'last_tried': [1], 'latest': '7.2'}},
                                                      'c': {'routeros_update': {'last_tried': 1790000000}}})
        self.assertNotIsInstance(out['a'].get('routeros_update'), str)
        self.assertEqual(out['b']['routeros_update'], {'latest': '7.2'})
        self.assertEqual(out['c']['routeros_update'], {'last_tried': 1790000000})

    def test_a_tenant_s_good_run_does_not_hide_another_tenant_s_failing_one(self):
        api = self.api

        def one_fails(group):
            if group[0][0] == 'acme1':
                raise RuntimeError('boom')

        rows = api._self_obs_load()['sweeps']
        for key in [k for k in rows if k.startswith('run_snmp_polls_if_due lane')]:
            del rows[key]
        said = []
        self.patch(api, fire_webhook=lambda event, payload=None, **k: said.append((event, (payload or {}).get('sweep'))))
        targets = [('op1', _switch(FAST)), ('acme1', _switch(SLOW, 'acme'))]
        with mock.patch('sys.stderr', new_callable=io.StringIO):
            for _ in range(api._SWEEP_FAIL_STREAK):
                with sweep_lanes.detached():
                    api._in_sweep_lanes('run_snmp_polls_if_due', targets, one_fails)
                self.assertTrue(sweep_lanes.wait(5))
        rows = api._self_obs_load()['sweeps']
        acme = rows['run_snmp_polls_if_due lane acme']
        self.assertEqual((acme['consec_err'], acme['last_outcome']), (api._SWEEP_FAIL_STREAK, 'err'))
        self.assertEqual(rows['run_snmp_polls_if_due lane %s' % api.DEFAULT_TENANT]['last_outcome'], 'ok')
        self.assertIn(('sweep_failing', 'run_snmp_polls_if_due lane acme'), said)

    def written_while_locked(self, store, write, read):
        """`write` runs on a lane thread while this thread holds `store`'s lock for longer than a write that gives up would wait; what
        `read` finds afterwards."""
        api = self.api
        holding, let_go = threading.Event(), threading.Event()

        def hold():
            api._begin_request()
            with api._LockedUpdate(store):
                holding.set()
                let_go.wait(10)

        holder = threading.Thread(target=hold, daemon=True)
        holder.start()
        self.assertTrue(holding.wait(5))
        with sweep_lanes.detached():
            api._in_sweep_lanes('run_snmp_polls_if_due', [('op1', _switch(FAST))], lambda group: write())
        time.sleep(0.6)           # longer than the 100 ms a write that gives up waits
        let_go.set()
        self.assertTrue(sweep_lanes.wait(10))
        holder.join(5)
        api._LOAD_CACHE.clear()
        return read()

    def test_port_history_waits_for_its_lock_so_the_alert_flags_are_kept(self):
        api = self.api
        rows = [{'index': 1, 'name': 'Gi0/1', 'oper': 'down', 'in_octets': 1, 'out_octets': 1, 'speed_bps': 10 ** 9}]
        stored = self.written_while_locked(api.SNMP_IF_HIST_FILE, lambda: api._record_if_samples('op1', rows, int(time.time())),
                                           lambda: api._entity_read_one(api.SNMP_IF_HIST_FILE, 'op1', None))
        self.assertEqual(len(stored or {}), 1)

    def test_uptime_from_a_lane_waits_for_its_lock(self):
        api = self.api
        api.save(api.UPTIME_FILE, {})
        stored = self.written_while_locked(api.UPTIME_FILE, lambda: api._record_uptime('op1', 'sw', False),
                                           lambda: api._entity_read_one(api.UPTIME_FILE, 'op1', None))
        self.assertEqual([e['online'] for e in (stored or {}).get('events', [])], [False])

    def widened(self, store):
        """Every read of `store` pauses after it, so two writers that load and save with no lock between them overlap."""
        api, real = self.api, self.api.load

        def load(path, *a, **k):
            got = real(path, *a, **k)
            if path == store:
                time.sleep(0.05)
            return got

        self.patch(api, load=load)

    def in_two_lanes(self, write):
        with sweep_lanes.detached():
            self.api._in_sweep_lanes('run_snmp_polls_if_due', [('op1', _switch(FAST)), ('acme1', _switch(SLOW, 'acme'))],
                                     lambda group: write(group[0][0]))
        self.assertTrue(sweep_lanes.wait(10))
        self.api._LOAD_CACHE.clear()

    def test_two_tenants_polls_keep_both_samples(self):
        api = self.api
        api.save(api.METRICS_FILE, {})
        self.widened(api.METRICS_FILE)
        self.in_two_lanes(lambda dev_id: api._record_snmp_metrics(dev_id, {'processors': [{'load_pct': 5}], 'storage': []}))
        stored = {d: api._recent_metric_window(d) for d in ('op1', 'acme1')}
        self.assertEqual({d: len(v) for d, v in stored.items()}, {'op1': 1, 'acme1': 1})

    def test_two_lanes_keep_both_rows_of_each_log(self):
        api = self.api
        for store, write, mark in (
                (api.WEBHOOK_LOG_FILE, lambda d: api._log_webhook('e', 'https://x/' + d, 'ok', 'w-' + d), 'w-'),
                (api.WEBHOOK_LOG_FILE, lambda d: api._log_email('m-' + d, ['a@b.example'], 'ok', 'sent'), 'm-'),
                (api.MAINT_SUPPRESS_LOG, lambda d: api.log_suppression('s-' + d, {'device_id': d}, {}), 's-')):
            api.save(store, {})
            api._LOAD_CACHE.clear()
            with mock.patch.object(api, 'load', wraps=api.load):
                self.widened(store)
                self.in_two_lanes(write)
            got = [str(e.get('detail')) + str(e.get('event')) for e in api.load(store).get('entries', [])]
            self.assertEqual([sum(mark + d in g for g in got) for d in ('op1', 'acme1')], [1, 1], (store.name, got))

    def test_a_log_row_is_written_inside_a_lock_scope_too(self):
        api = self.api
        api.save(api.WEBHOOK_LOG_FILE, [{'ts': 1, 'event': 'old', 'status': 'ok'}])   # the bare list an old release left behind
        api._LOAD_CACHE.clear()
        with api._LockedUpdate(api.DEVICES_FILE):
            api._log_webhook('inside', 'https://x', 'ok')
        api._log_webhook('after', 'https://x', 'ok')
        api._LOAD_CACHE.clear()
        self.assertEqual([e['event'] for e in api.load(api.WEBHOOK_LOG_FILE)['entries']], ['old', 'inside', 'after'])

    def test_a_lane_that_fails_is_on_the_sweep_health_page(self):
        api = self.api

        def boom(group):
            raise RuntimeError('boom')

        with mock.patch('sys.stderr', new_callable=io.StringIO):
            with sweep_lanes.detached():
                api._in_sweep_lanes('run_snmp_polls_if_due', [('op1', _switch(FAST))], boom)
            self.assertTrue(sweep_lanes.wait(5))
        row = api._self_obs_load()['sweeps']['run_snmp_polls_if_due lane %s' % api.DEFAULT_TENANT]   # tenant isolation is on here
        self.assertEqual((row['last_outcome'], row['err']), ('err', 'RuntimeError: boom'))

    def test_a_lane_leaves_no_connection_behind(self):
        api = self.api
        lanes = []

        def read(group):
            api.load(api.DEVICES_FILE)
            lanes.append(threading.get_ident())

        with sweep_lanes.detached():
            api._in_sweep_lanes('run_snmp_polls_if_due', [('op1', _switch(FAST))], read)
        self.assertTrue(sweep_lanes.wait(10))
        self.assertEqual(len(lanes), 1)
        # The lanes' own threads: a thread id is reused once its thread has ended, so what was open before cannot be compared with.
        self.assertEqual([key for key in storage._CONNS if key[2] in lanes], [])


if __name__ == '__main__':
    unittest.main()
