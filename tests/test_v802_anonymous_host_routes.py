#!/usr/bin/env python3
"""8.0.2: a request with no credentials, and the agent of a host of a tenant, on the routes under /api/devices/<id>/.

The independent readers of the release found, with tenant isolation on:

  * a caller with no credentials could tell which host ids exist in the default tenant: the gate before the handlers read it as a user of the default tenant, so a host of the default tenant
    went on to the handler (401) and every other id was answered 404;
  * the agent of a host of another tenant got that 404 on its own two routes (POST /api/devices/<id>/live-sample and /files/archive-chunk), which authenticate on the device token inside
    the handler, so live samples and the chunks of a file download never reached the server from a host of a tenant.
A request with no signed-in user is answered by the handler alone now, and every route under /api/devices/<id>/ gives it the same answer for any id. The matrix below drives all of them.
The planted faults are in `<scratchpad>/spec_anon.py`.
"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-anon-'))
_TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS))

from request_harness import RequestCase  # noqa: E402

TENANTS = {'default': {'name': 'Default', 'status': 'active', 'created': 0, 'builtin': True},
           'acme': {'name': 'Acme', 'status': 'active', 'created': 0}, 'globex': {'name': 'Globex', 'status': 'active', 'created': 0}}
TOKEN_OF = {'devdef': 'tok-default-host', 'devacme': 'tok-acme-host', 'devglob': 'tok-globex-host'}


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
    def setUp(self):
        super().setUp()
        self.api.save(self.api.TENANTS_FILE, TENANTS)
        import hashlib

        now = int(time.time())
        devs = {i: {'name': i, 'tenant': t, 'last_seen': now, 'ip': '10.0.0.%d' % n, 'token_hash': hashlib.sha256(TOKEN_OF[i].encode()).hexdigest(), 'sysinfo': {}}
                for n, (i, t) in enumerate((('devdef', 'default'), ('devacme', 'acme'), ('devglob', 'globex')), 1)}
        self.put(devs, tenancy_enforced=True)

    def anonymous(self, path, method='POST', body=None):
        return self.request(path, method, token='nobody', body=body)


class TestTheAgentOfAHostOfATenant(_Case):
    def sample(self, dev, token, **more):
        return self.anonymous('/api/devices/%s/live-sample' % dev, 'POST', dict({'token': token, 'cpu': 5, 'mem': 6, 'disk': 7, 'swap': 0}, **more))

    def test_the_agent_of_every_tenant_reaches_its_own_route(self):
        for dev in TOKEN_OF:
            with self.subTest(dev):
                st, out = self.sample(dev, TOKEN_OF[dev])
                self.assertEqual((st, out), (200, {'ok': True}), 'it was a 404 for every host that was not the default tenant\'s')

    def test_a_wrong_token_and_a_host_that_is_not_there_get_one_answer(self):
        answers = {self.sample('devacme', 'wrong')[0], self.sample('devdef', 'wrong')[0], self.sample('nosuchhost', 'x')[0], self.sample('devacme', TOKEN_OF['devglob'])[0]}
        self.assertEqual(answers, {403})

    def test_the_other_route_of_an_agent_too(self):
        for dev in TOKEN_OF:
            with self.subTest(dev):
                st, out = self.anonymous('/api/devices/%s/files/archive-chunk' % dev, 'POST', {'token': TOKEN_OF[dev], 'job_id': 'nojob', 'final': True})
                self.assertEqual((st, out), (404, {'error': 'Unknown job'}), 'the handler answered: it was the gate\'s "Host not found" for every host that was not the default tenant\'s')
        answers = {self.anonymous('/api/devices/%s/files/archive-chunk' % d, 'POST', {'token': t, 'job_id': 'j'})[0] for d, t in (('devacme', 'wrong'), ('devdef', 'wrong'), ('nosuchhost', 'x'))}
        self.assertEqual(answers, {403})

    def test_a_signed_in_person_still_cannot_use_an_agent_route(self):
        for who in ('k', 'ta'):
            st, out = self.request('/api/devices/devacme/live-sample', 'POST', token=who, body={'cpu': 1})
            self.assertEqual(st, 403, (who, out))


class TestACallerWithNoCredentialsLearnsNothing(_Case):
    METHODS = ('GET', 'POST', 'PUT', 'DELETE')

    def routes(self):
        out = []
        for kind, methods, prefix, suffix, _handler, _expr in (d for d in self.api._PATTERN_ROUTE_DEFS if d[0] == 'pat'):
            if prefix.startswith('/api/devices/'):
                out.append((tuple(methods), prefix, suffix))
        return out

    def test_every_route_under_a_host_gives_the_same_answer_for_every_id(self):
        routes = self.routes()
        self.assertGreater(len(routes), 100, 'the population is the routes under /api/devices/<id>/')
        different = []
        probes = 0
        for methods, prefix, suffix in routes:
            for method in methods:
                answers = {}
                for dev in ('devdef', 'devacme', 'nosuchhost'):
                    path = '%s%s%s' % (prefix, dev, suffix) if prefix.endswith('/') else '%s/%s%s' % (prefix, dev, suffix)
                    try:
                        answers[dev] = self.anonymous(path, method, {})[0]
                    except BaseException as e:               # a route that ends the process (a stream) or cannot run here answers the same for every id or it is listed
                        answers[dev] = '%s %s' % (type(e).__name__, getattr(e, 'code', ''))
                    probes += 1
                if len(set(answers.values())) != 1:
                    different.append((method, prefix + '<id>' + suffix, answers))
        self.assertGreater(probes, 300)
        self.assertEqual(different, [], 'a route that answers one id differently from another tells a caller with no credentials which ids exist')

    def test_the_answer_is_the_one_for_a_caller_with_no_credentials(self):
        st, out = self.anonymous('/api/devices/devdef/sysinfo', 'GET')
        self.assertEqual(st, 401, out)
        self.assertEqual(self.anonymous('/api/devices/devacme/sysinfo', 'GET')[0], 401)
        self.assertEqual(self.anonymous('/api/devices/nosuchhost/sysinfo', 'GET')[0], 401)


class TestWhatASignedInPersonSeesIsUnchanged(_Case):
    def test_a_tenant_administrator_gets_the_same_404_for_another_tenant_and_for_no_such_host(self):
        got = {self.request('/api/devices/%s/sysinfo' % d, 'GET', token='ta')[0] for d in ('devglob', 'nosuchhost', 'devdef')}
        self.assertEqual(got, {404})
        self.assertEqual(self.request('/api/devices/devacme/sysinfo', 'GET', token='ta')[0], 200, 'control: its own host')

    def test_the_operator_sees_every_host(self):
        for d in TOKEN_OF:
            self.assertEqual(self.request('/api/devices/%s/sysinfo' % d, 'GET', token='k')[0], 200, d)

    def test_a_role_scoped_to_a_group_is_still_refused_outside_it(self):
        self.api.save(self.api.DEVICES_FILE, dict(self.api.load(self.api.DEVICES_FILE), devdef=dict(self.api.load(self.api.DEVICES_FILE)['devdef'], group='dev')))
        self.api._LOAD_CACHE.clear()
        st, out = self.request('/api/devices/devdef/sysinfo', 'GET', token='ro')
        self.assertEqual(st, 403, out)


if __name__ == '__main__':
    unittest.main()
