#!/usr/bin/env python3
"""8.0.2: what the independent readers of the release found in the approval of new hosts, each run again before it was fixed.

  * a host that waits for approval is announced (notification channels, the alert inbox) and nothing is run for it until it is approved; approving announces it again, and that is when an
    automation rule on a new host runs. Every other event of an unmonitored host stays unsaid;
  * the queue of waiting hosts is counted for each organisation: one tenant's token cannot fill it for the others;
  * a host that another administrator approved in the moment between the read and the delete is not deleted by a reject;
  * a host that waits is held to heartbeat_min_interval_s like every other;
  * the push daemon keeps its own copy of the token check, and the copy refuses a waiting host as the server's does; every copy of that check in the tree is held to it;
  * the audit line of a reject says which host it was.
The planted faults are in `<scratchpad>/spec_rev2.py`.
"""
import ast
import hashlib
import importlib.util
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-approval-review-'))
_TESTS = Path(__file__).resolve().parent
_ROOT = _TESTS.parent
sys.path.insert(0, str(_TESTS))

from request_harness import RequestCase  # noqa: E402

TENANTS = {'default': {'name': 'Default', 'status': 'active', 'created': 0, 'builtin': True},
           'acme': {'name': 'Acme', 'status': 'active', 'created': 0}, 'globex': {'name': 'Globex', 'status': 'active', 'created': 0}}


def setUpModule():
    import api_guard
    import env_guard

    api_guard.save(__name__)
    env_guard.save(__name__)


def tearDownModule():
    import api_guard
    import env_guard

    env_guard.restore(__name__)
    api_guard.restore(__name__)


class _Case(RequestCase):
    FAKE_FIRE = False      # the real fan-out of notifications: what is delivered is what the guards let through

    def setUp(self):
        super().setUp()
        _sleep = mock.patch('time.sleep', lambda *_a: None)      # the enrolment route waits a moment after a refused token, and the tests make many
        _sleep.start()
        self.addCleanup(_sleep.stop)
        self.sent = []
        self.audits = []
        self.api.audit_log = lambda actor, action, detail='', *a, **k: self.audits.append((actor, action, detail))
        self.api._dispatch_one_webhook = lambda event, dest, payload, message, title, priority, *a, **k: self.sent.append((event, message, payload))
        self.put({}, webhook_urls=[{'id': 'wh1', 'name': 'ops chat', 'url': 'https://hooks.example.net/x', 'format': 'generic', 'enabled': True}], webhook_enabled_events=None)

    def settings(self, **more):
        cfg = dict(self.api.load(self.api.CONFIG_FILE) or {}, **more)
        self.put(self.api.load(self.api.DEVICES_FILE) or {}, **cfg)

    def tenants(self):
        self.api.save(self.api.TENANTS_FILE, TENANTS)
        self.settings(tenancy_enforced=True)

    def mint(self, token='k', **body):
        st, out = self.request('/api/enrollment-tokens', 'POST', token=token, body=body)
        self.assertEqual(st, 201, out)
        return out['token']

    def register(self, tok, name, ip='203.0.113.9'):
        return self.request('/api/enroll/register', 'POST', token='nobody', body={'enrollment_token': tok, 'hostname': name, 'name': name, 'os': 'Debian 12', 'ip': ip, 'version': '8.0.2'})

    def enrol(self, name, approval=True, token='k', ip='203.0.113.9'):
        st, r = self.register(self.mint(token, require_approval=approval, max_uses=10), name, ip)
        self.assertEqual(st, 201, r)
        return r

    def device(self, dev_id):
        self.api._LOAD_CACHE.clear()
        return (self.api.load(self.api.DEVICES_FILE) or {}).get(dev_id)

    def approve(self, dev_id, token='k'):
        return self.request('/api/devices/%s/approve' % dev_id, 'POST', token=token, body={})

    def delivered(self, event='device_enrolled'):
        return [s for s in self.sent if s[0] == event]

    def inbox(self):
        self.api._LOAD_CACHE.clear()
        rows = self.api.load(self.api.ALERTS_FILE)
        rows = rows.get('alerts', []) if isinstance(rows, dict) else rows
        return [a for a in rows if a.get('event') == 'device_enrolled']


class TestAHostThatWaitsIsAnnounced(_Case):
    def test_the_control_an_ordinary_host_is_announced_once(self):
        self.enrol('plainbox', approval=False, ip='203.0.113.71')
        self.assertEqual(len(self.delivered()), 1)
        self.assertEqual([a.get('device_name') for a in self.inbox()], ['plainbox'])

    def test_a_host_that_waits_is_announced_and_the_message_says_it_waits(self):
        self.enrol('waitbox', ip='203.0.113.62')
        got = self.delivered()
        self.assertEqual(len(got), 1, "the notification the guide promises")
        self.assertIn("waiting for approval", got[0][1] + str(got[0][2]))
        self.assertEqual([a.get('device_name') for a in self.inbox()], ['waitbox'], "and the inbox has a row for it")

    def test_nothing_else_is_said_about_a_host_that_waits(self):
        r = self.enrol('waitbox')
        for event, payload in (('metric_warning', {'metric': 'cpu', 'value': 99}), ('device_offline', {}), ('log_alert', {'line': 'x'}), ('device_enrolled_elsewhere', {})):
            self.api.fire_webhook(event, dict(payload, device_id=r['device_id'], name='waitbox', device_name='waitbox'))
        self.assertEqual([s[0] for s in self.sent if s[0] != 'device_enrolled'], [], "the one exception is the enrolment itself")

    def test_the_exception_is_for_the_enrolment_of_a_host_that_waits_and_for_no_other_host(self):
        self.api.save(self.api.DEVICES_FILE, {'quiet': {'name': 'quiet', 'monitored': False, 'last_seen': 1}})
        self.api._LOAD_CACHE.clear()
        self.api.fire_webhook('device_enrolled', {'device_id': 'quiet', 'device_name': 'quiet', 'detail': 'x'})
        self.assertEqual(self.delivered(), [], "a host an operator set to unmonitored is not announced")

    def _rule(self):
        st, out = self.request('/api/automation/rules', 'POST', body={'name': 'tag new hosts', 'match': {'events': ['device_enrolled']}, 'actions': [{'type': 'add_tag', 'tag': 'baseline'}], 'cooldown_seconds': 0})
        self.assertEqual(st, 201, out)

    def test_a_rule_on_new_hosts_runs_for_an_ordinary_host_when_it_enrols(self):
        self._rule()
        r = self.enrol('plainbox', approval=False, ip='203.0.113.71')
        self.assertEqual(self.device(r['device_id'])['tags'], ['baseline'], "the control")

    def test_a_rule_on_new_hosts_runs_when_the_host_is_let_in_and_not_while_it_waits(self):
        self._rule()
        r = self.enrol('heldbox', ip='203.0.113.72')
        self.assertEqual(self.device(r['device_id'])['tags'], [], "nothing is run for a host that has not been let in")
        st, out = self.approve(r['device_id'])
        self.assertEqual(st, 200, out)
        self.assertEqual(self.device(r['device_id'])['tags'], ['baseline'])

    def test_approving_announces_the_enrolment_again_as_an_approval(self):
        r = self.enrol('heldbox')
        self.assertEqual(len(self.delivered()), 1)
        self.approve(r['device_id'])
        got = self.delivered()
        self.assertEqual(len(got), 2)
        self.assertIn('approved by admin', got[-1][1] + str(got[-1][2]))

    def test_a_refusal_to_approve_announces_nothing(self):
        r = self.enrol('plainbox', approval=False)
        before = len(self.sent)
        st, out = self.approve(r['device_id'])
        self.assertEqual(st, 409, out)
        self.assertEqual(len(self.sent), before)


class TestTheQueueIsAnOrganisationsOwn(_Case):
    def setUp(self):
        super().setUp()
        self.api.MAX_PENDING_ENROLMENTS = 3
        self.addCleanup(setattr, self.api, 'MAX_PENDING_ENROLMENTS', 50)
        self.tenants()

    def test_one_tenant_cannot_fill_the_queue_for_the_others(self):
        acme = self.mint('ta', require_approval=True, max_uses=20)
        codes = [self.register(acme, 'a%d' % i, '198.51.100.%d' % (i + 1))[0] for i in range(5)]
        self.assertEqual(codes, [201, 201, 201, 403, 403], "its own queue is full")
        for token, who in (('tb', 'globex'), ('k', 'the operator')):
            st, r = self.register(self.mint(token, require_approval=True), 'other-%s' % who, '203.0.113.200')
            self.assertEqual(st, 201, (who, r))
        st, r = self.register(acme, 'a-late', '198.51.100.99')
        self.assertEqual(st, 403, "and the others' hosts did not make room in it")

    def test_a_tenant_that_clears_its_own_queue_can_enrol_again(self):
        acme = self.mint('ta', require_approval=True, max_uses=20)
        ids = [self.register(acme, 'a%d' % i, '198.51.100.%d' % (i + 1))[1]['device_id'] for i in range(3)]
        self.assertEqual(self.register(acme, 'a3', '198.51.100.50')[0], 403)
        st, out = self.request('/api/devices/%s/reject' % ids[0], 'POST', token='ta', body={})
        self.assertEqual(st, 200, out)
        self.assertEqual(self.register(acme, 'a3', '198.51.100.50')[0], 201)

    def test_the_queue_of_the_default_tenant_is_counted_for_the_hosts_with_no_tenant_too(self):
        tok = self.mint('k', require_approval=True, max_uses=20)
        self.assertEqual([self.register(tok, 'd%d' % i, '198.51.100.%d' % (i + 1))[0] for i in range(4)], [201, 201, 201, 403])


class TestARejectDeletesOnlyAHostThatStillWaits(_Case):
    def test_a_host_approved_in_the_gap_is_not_deleted(self):
        r = self.enrol('heldbox')
        dev_id = r['device_id']
        real = self.api._purge_device

        def racing(did, *a, **k):
            self.api._purge_device = real                                          # one interleaving
            with self.api._LockedUpdate(self.api.DEVICES_FILE) as devices:         # the other administrator's approval, between the read and the delete
                for key in ('pending_approval', 'quarantined', 'monitored'):
                    devices[did].pop(key, None)
            return real(did, *a, **k)

        self.api._purge_device = racing
        self.addCleanup(setattr, self.api, '_purge_device', real)
        st, out = self.request('/api/devices/%s/reject' % dev_id, 'POST', body={})
        self.assertEqual(st, 409, out)
        self.assertIsNotNone(self.device(dev_id), "it was let in, and it is not the rejecting administrator's to delete")
        self.assertEqual([a for a in self.audits if a[1] == 'host_rejected'], [])

    def test_a_host_that_waits_is_deleted_and_the_line_says_which_it_was(self):
        self.tenants()
        r = self.enrol('heldbox', token='ta', ip='203.0.113.77')
        st, out = self.request('/api/devices/%s/reject' % r['device_id'], 'POST', token='ta', body={})
        self.assertEqual((st, out), (200, {'ok': True}))
        self.assertIsNone(self.device(r['device_id']))
        (line,) = [a for a in self.audits if a[1] == 'host_rejected']
        self.assertEqual(line[2], 'dev=%s name=heldbox ip=203.0.113.77 tenant=acme' % r['device_id'])

    def test_the_purge_says_none_for_a_host_the_test_refuses_and_false_for_a_host_that_is_not_there(self):
        r = self.enrol('plainbox', approval=False)
        self.assertIsNone(self.api._purge_device(r['device_id'], only_if=self.api._pending_approval))
        self.assertIsNotNone(self.device(r['device_id']))
        self.assertIs(self.api._purge_device('nosuchhost', only_if=self.api._pending_approval), False)
        self.assertTrue(self.api._purge_device(r['device_id']), "with no test it deletes, as it always did")


class TestAHostThatWaitsKeepsTheHeartbeatFloor(_Case):
    def beat(self, r):
        return self.request('/api/heartbeat', 'POST', token='nobody', body={'device_id': r['device_id'], 'token': r['token'], 'version': '8.0.2', 'hostname': 'x'})

    def age(self, dev_id, seconds):
        # clamp_last_seen=False: a SQL backend does not let a whole-store save move a last_seen back (the heartbeat's own write must not be undone by a slow one), so the JSON
        # file could be backdated through the lock and the tables could not
        self.api._LOAD_CACHE.clear()
        devices = self.api.load(self.api.DEVICES_FILE)
        devices[dev_id]['last_seen'] = int(time.time()) - seconds
        self.api.save(self.api.DEVICES_FILE, devices, clamp_last_seen=False)
        self.api._LOAD_CACHE.clear()

    def test_beats_faster_than_the_floor_are_refused_for_a_host_that_waits_as_for_any_other(self):
        self.settings(heartbeat_min_interval_s=30)
        held = self.enrol('heldbox')
        plain = self.enrol('plainbox', approval=False)
        self.assertEqual((self.beat(held)[0], self.beat(plain)[0]), (429, 429), "just enrolled: inside the floor, both")
        self.age(held['device_id'], 100)
        self.age(plain['device_id'], 100)
        st, out = self.beat(held)
        self.assertEqual((st, out.get('pending_approval')), (200, True))
        self.assertEqual(self.beat(held)[0], 429, "the second beat of a host that waits")
        self.assertEqual(self.beat(plain)[0], 200)
        self.assertEqual(self.beat(plain)[0], 429)

    def test_a_refused_beat_writes_nothing(self):
        self.settings(heartbeat_min_interval_s=30)
        held = self.enrol('heldbox')
        before = self.device(held['device_id'])['last_seen']
        self.assertEqual(self.beat(held)[0], 429)
        self.assertEqual(self.device(held['device_id'])['last_seen'], before)

    def test_with_no_floor_a_host_that_waits_beats_as_often_as_it_likes(self):
        held = self.enrol('heldbox')
        self.assertEqual([self.beat(held)[0] for _ in range(3)], [200, 200, 200])


def _load_push():
    spec = importlib.util.spec_from_file_location('rp_push_review', _ROOT / 'server' / 'push' / 'remotepower-push.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestTheCopiesOfTheTokenCheck(unittest.TestCase):
    TOKEN = 'tok-0123456789abcdef-0123456789abcdef'

    def records(self):
        h = hashlib.sha256(self.TOKEN.encode()).hexdigest()
        base = [{'token_hash': h}, {'token': self.TOKEN}, {'token_hash': 'nope'}, {}, None, 'x']
        held = [{'token_hash': h, 'pending_approval': v} for v in (True, 1, 'yes', 'false', [0], {'a': 1})]
        free = [{'token_hash': h, 'pending_approval': v} for v in (False, 0, None, '', [], {})]
        return base + held + free

    def test_the_daemon_refuses_the_token_of_a_host_that_waits(self):
        push = _load_push()
        h = hashlib.sha256(self.TOKEN.encode()).hexdigest()
        self.assertTrue(push._device_token_ok({'token_hash': h}, self.TOKEN), "the control")
        self.assertFalse(push._device_token_ok({'token_hash': h, 'pending_approval': True}, self.TOKEN))

    def test_the_daemon_and_the_server_say_the_same_for_every_record(self):
        push = _load_push()
        api = RequestCase.__dict__ and sys.modules.get('api_review') or None
        from test_ip_intel import _fresh_api

        api = _fresh_api()
        for rec in self.records():
            self.assertEqual(push._device_token_ok(rec, self.TOKEN), api._device_token_ok(rec, self.TOKEN), repr(rec))
            self.assertEqual(push._device_token_ok(rec, 'wrong'), api._device_token_ok(rec, 'wrong'), repr(rec))

    def test_every_copy_of_the_check_in_the_tree_asks_about_a_host_that_waits(self):
        """Found by reading: the daemon kept its own copy and the ratchet looked only in cgi-bin. Every function that compares a presented token with `token_hash` is one."""
        copies, bare = [], []
        for path in sorted((_ROOT / 'server').rglob('*.py')):
            text = path.read_text(encoding='utf-8')
            if 'token_hash' not in text:
                continue
            try:
                tree = ast.parse(text)
            except SyntaxError:
                continue
            lines = text.splitlines()
            for fn in ast.walk(tree):
                if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    continue
                src = '\n'.join(lines[fn.lineno - 1:fn.end_lineno])
                if "token_hash" in src and ('compare_digest' in src or '_secure_eq' in src) and 'presented' in src:
                    copies.append('%s:%s' % (path.relative_to(_ROOT), fn.name))
                    if 'pending_approval' not in src:
                        bare.append('%s:%s' % (path.relative_to(_ROOT), fn.name))
        self.assertGreaterEqual(len(copies), 2, "the instrument sees the server's check and the daemon's: %r" % copies)
        self.assertEqual(bare, [], 'a copy of the token check that never asks whether the host waits for approval')


if __name__ == '__main__':
    unittest.main()
