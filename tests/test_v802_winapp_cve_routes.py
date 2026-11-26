#!/usr/bin/env python3
"""8.0.2 (G20): who may read the CVEs of the Windows applications, through the real application (the route table, the gates before a handler, the token store).

`GET /api/winapp-cves` is the list for all the hosts the caller can see, and `GET /api/devices/<id>/winapp-cves` is one host. Both are read-only and open to every role that is signed in, so
the only thing between a caller and the result of a host is which hosts it can see: the role's scope, the scope of an API key, and the tenant. The results of three hosts are stored, each
with a CVE id of its own (the marker): a marker that is in an answer says the answer names that host's findings, and no caller may read the marker of a host it cannot see.

Seventeen kinds of caller, with tenant isolation on: no token, a token nobody has, the operator's administrator, a viewer, an auditor, a finance user, a custom role that may act, one that
may not, one confined to the group prod, an administrator and a viewer of the tenant acme, an administrator of the tenant globex, an administrator key, one confined to prod, a viewer key
confined to prod, an mcp key, and an administrator key of the tenant acme. Each is asked for the list and for each of the hosts (one more that no host has), and compared with what
`GET /api/devices` and `GET /api/devices/<id>/persistence`, a route of the same prefix with the same gate, say for the same caller: the list holds the hosts the caller sees and no
other, and a host is answered with the status the gate gives every route under /api/devices/<id>/.
"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import real_stack  # noqa: E402

DRIVER = r'''
import json
FEED = {'last_run': now, 'last_ok': now - 60, 'last_error': 'the NVD answered HTTP 503', 'last_error_at': now - 30, 'wanted': 3, 'cached': 2}


def result(marker, app, sev='high'):
    return {'at': now, 'feed_at': now - 60, 'name': 'x', 'cut': False, 'listed': 4, 'checked': 1, 'not_checked': 3, 'reasons': {'no_catalog': 3},
            'apps': [{'name': app, 'label': '7-Zip', 'state': 'checked', 'version': '23.01', 'cves': 1, 'left_out': 0, 'feed_at': now - 60}],
            'findings': [{'id': marker, 'sev': sev, 'app': app, 'version': '23.01', 'fixed_in': '24.07'}], 'findings_total': 1,
            'counts': {sev: 1}, 'left_out': {}}


put('WINAPP_CVES_FILE', {'hosts': {
    'web1': result('CVE-2099-0001', '7-Zip on web-one'),
    'db1': result('CVE-2099-0002', '7-Zip on db-one'),
    'acme1': result('CVE-2099-0003', '7-Zip on acme-one'),
    'ghost': result('CVE-2099-0009', '7-Zip on a host that is gone'),
}, 'feed': FEED})
devs = get('DEVICES_FILE')
devs['new1'] = {'name': 'new-one', 'hostname': 'new-one', 'group': 'prod', 'os': 'Windows 11 Pro', 'last_seen': now, 'monitored': True, 'pkg_account': {'listed': 3, 'not_checked': 3}}
devs['lin1'] = {'name': 'lin-one', 'hostname': 'lin-one', 'group': 'prod', 'os': 'Debian 12', 'last_seen': now, 'monitored': True}
put('DEVICES_FILE', devs)
cfg = get('CONFIG_FILE')
cfg['last_winapp_cve_run'] = now                    # a request runs the cadence first: the sweep is not due, so nothing is forked and nothing is asked of the NVD
put('CONFIG_FILE', cfg)

add_user('audie', 'auditor')
add_user('finn', 'finance')
add_user('rhea', 'ro-all')
for u in ('audie', 'finn', 'rhea'):
    session(u)
add_key('K-ADMIN', 'svc')
add_key('K-PROD', 'svc2', scope={'type': 'groups', 'values': ['prod']})
add_key('K-VIEWPROD', 'vbot', role='viewer', scope={'type': 'groups', 'values': ['prod']})
add_key('K-MCP', 'mbot', role='mcp')
add_key('K-ACME', 'svc3', tenant='acme')

CALLERS = [
    ('anonymous', None), ('unknown token', 'nobody-has-this-token'), ('operator admin', SESS['admin']), ('viewer', SESS['vera']), ('auditor', SESS['audie']),
    ('finance', SESS['finn']), ('role that may act', SESS['olga']), ('role that may not', SESS['rhea']), ('role confined to prod', SESS['rita']),
    ('acme admin', SESS['alice']), ('acme viewer', SESS['vic']), ('globex admin', SESS['bob']), ('admin key', 'K-ADMIN'), ('admin key confined to prod', 'K-PROD'),
    ('viewer key confined to prod', 'K-VIEWPROD'), ('mcp key', 'K-MCP'), ('acme admin key', 'K-ACME'),
]
HOSTS = ['web1', 'db1', 'acme1', 'new1', 'lin1', 'nohost1', 'ghost']
out['callers'] = {}
for name, token in CALLERS:
    one = {}
    one['fleet'] = call('GET', '/api/winapp-cves', token)
    one['devices'] = call('GET', '/api/devices', token)
    one['host'] = {h: call('GET', '/api/devices/%s/winapp-cves' % h, token) for h in HOSTS}
    one['oracle'] = {h: call('GET', '/api/devices/%s/persistence' % h, token)[0] for h in HOSTS}
    out['callers'][name] = one
out['hosts'] = HOSTS

# what a request that is not a read does, and that a read changes nothing
before = json.dumps(get('WINAPP_CVES_FILE'), sort_keys=True)
out['writes'] = {}
for method in ('POST', 'PUT', 'DELETE', 'PATCH'):
    out['writes'][method] = [call(method, '/api/winapp-cves', SESS['admin'], {})[0], call(method, '/api/devices/web1/winapp-cves', SESS['admin'], {})[0]]
out['unchanged'] = json.dumps(get('WINAPP_CVES_FILE'), sort_keys=True) == before
out['config_after'] = get('CONFIG_FILE').get('last_winapp_cve_run') == now
'''


class TestWhoReadsTheCvesOfTheApplications(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        try:
            import flask  # noqa: F401
        except ImportError:
            raise unittest.SkipTest('flask is not installed')
        cls.out = real_stack.run(DRIVER)
        cls.callers = cls.out['callers']

    MARKER = {'web1': 'CVE-2099-0001', 'db1': 'CVE-2099-0002', 'acme1': 'CVE-2099-0003', 'ghost': 'CVE-2099-0009'}

    def visible(self, caller):
        """The host ids `GET /api/devices` lists for the caller."""
        status, body = self.callers[caller]['devices']
        if status != 200:
            return None
        rows = body.get('devices') if isinstance(body, dict) else body
        return {r.get('id') or r.get('device_id') for r in rows} if isinstance(rows, list) else set(rows)

    def test_the_population_is_seventeen_callers_and_seven_ids(self):
        self.assertEqual(len(self.callers), 17)
        self.assertEqual(len(self.out['hosts']), 7)
        self.assertEqual(sum(1 for c in self.callers.values() if c['fleet'][0] == 200), 15, 'the control: two callers are refused, and the rest can read')

    def test_a_caller_with_no_token_or_a_token_nobody_has_is_refused_everywhere(self):
        for name in ('anonymous', 'unknown token'):
            with self.subTest(caller=name):
                c = self.callers[name]
                self.assertEqual(c['fleet'][0], 401)
                # a host the caller could see if it were signed in is answered 401; a host of a tenant, and an id that no host has, are answered 404 by the gate of the prefix
                # before any handler runs, as they are for every route under /api/devices/<id>/ (the oracle compared in the next tests)
                self.assertEqual({c['host'][h][0] for h in ('web1', 'db1', 'new1', 'lin1')}, {401})
                self.assertEqual({s for s, _ in c['host'].values()} - {401, 404}, set(), 'never a 200, a 403 or a 5xx')
                self.assertNotIn('CVE-2099', json.dumps(c))

    def test_the_list_holds_the_hosts_the_caller_sees_and_no_other(self):
        measured = 0
        for name, c in self.callers.items():
            if c['fleet'][0] != 200:
                continue
            status, body = c['fleet']
            see = self.visible(name)
            self.assertIsNotNone(see, name)
            want = {h for h in self.MARKER if h in see and h != 'ghost'}
            with self.subTest(caller=name):
                self.assertEqual({h['device_id'] for h in body['hosts']}, want, 'the hosts of the list are the hosts of GET /api/devices that have a result')
                self.assertEqual({f['device_id'] for f in body['findings']}, want)
                text = json.dumps(body)
                for host, marker in self.MARKER.items():
                    if host in want:
                        self.assertIn(marker, text, 'control: a host the caller sees is listed')
                    else:
                        self.assertNotIn(marker, text, f'the finding of {host} is in the answer of a caller that cannot see it')
                self.assertNotIn('CVE-2099-0009', text, 'a result of a host that is gone is never listed')
                self.assertEqual(body['hosts_total'], len(want))
                self.assertEqual(body['findings_total'], len(want))
                measured += 1
        self.assertEqual(measured, 15)

    def test_what_each_caller_sees_is_what_it_should(self):
        # read from GET /api/devices for the same callers when the test was written, and held there by test_the_list_holds_the_hosts_the_caller_sees_and_no_other: the operator's
        # administrator (and a key of it) sees the hosts of every tenant; the other users of the default tenant see its own hosts; a scope narrows what each sees
        want = {
            'operator admin': {'web1', 'db1', 'acme1'}, 'viewer': {'web1', 'db1'}, 'auditor': {'web1', 'db1'}, 'finance': {'web1', 'db1'}, 'role that may act': {'web1', 'db1'},
            'role that may not': {'web1', 'db1'}, 'role confined to prod': {'web1'}, 'acme admin': {'acme1'}, 'acme viewer': {'acme1'}, 'globex admin': set(),
            'admin key': {'web1', 'db1', 'acme1'}, 'admin key confined to prod': {'web1', 'acme1'}, 'viewer key confined to prod': {'web1'}, 'mcp key': {'web1', 'db1'},
            'acme admin key': {'acme1'},
        }
        for name, hosts in want.items():
            with self.subTest(caller=name):
                self.assertEqual({h['device_id'] for h in self.callers[name]['fleet'][1]['hosts']}, hosts)

    def test_a_host_is_answered_as_the_gate_of_the_prefix_answers_it(self):
        measured = 0
        for name, c in self.callers.items():
            for host in self.out['hosts']:
                with self.subTest(caller=name, host=host):
                    self.assertEqual(c['host'][host][0], c['oracle'][host], 'the status of /api/devices/%s/winapp-cves is the status of /persistence' % host)
                    measured += 1
        self.assertEqual(measured, 17 * 7)

    def test_a_tenant_cannot_tell_the_host_of_another_tenant_from_one_that_does_not_exist(self):
        for name in ('acme admin', 'acme viewer', 'globex admin', 'acme admin key'):
            c = self.callers[name]
            with self.subTest(caller=name):
                foreign = [h for h in ('web1', 'db1') if h not in (self.visible(name) or ())]
                self.assertTrue(foreign)
                for host in foreign + ['nohost1', 'ghost']:
                    self.assertEqual(c['host'][host], [404, {'error': 'Host not found'}], host)

    def test_a_role_scope_and_a_key_scope_refuse_a_host_outside_with_a_403(self):
        for name in ('role confined to prod', 'admin key confined to prod', 'viewer key confined to prod'):
            c = self.callers[name]
            with self.subTest(caller=name):
                self.assertEqual(c['host']['db1'][0], 403)
                self.assertNotIn('CVE-2099-0002', json.dumps(c['host']['db1']))
                self.assertEqual(c['host']['web1'][0], 200)

    def test_a_host_the_caller_sees_is_ready_pending_or_has_no_list(self):
        c = self.callers['operator admin']['host']
        self.assertEqual(c['web1'][1]['state'], 'ready')
        self.assertEqual(c['web1'][1]['result']['findings'][0]['id'], 'CVE-2099-0001')
        self.assertEqual(c['new1'][1], {**c['new1'][1], 'state': 'pending', 'result': None, 'windows': True, 'device_id': 'new1'})
        self.assertEqual((c['lin1'][1]['state'], c['lin1'][1]['windows'], c['lin1'][1]['result']), ('none', False, None))
        self.assertEqual(c['nohost1'], [404, {'error': 'Host not found'}])
        self.assertEqual(c['ghost'][0], 404, 'a result whose host is gone is not reachable by its id')

    def test_the_feed_state_is_for_every_reader_and_says_no_product(self):
        for name in ('viewer', 'acme viewer', 'globex admin', 'viewer key confined to prod'):
            feed = self.callers[name]['fleet'][1]['feed']
            with self.subTest(caller=name):
                self.assertEqual(feed['last_error'], 'the NVD answered HTTP 503')
                self.assertEqual(set(feed), {'every', 'refresh', 'last_run', 'last_ok', 'last_error', 'last_error_at'})
        for name in ('acme admin', 'globex admin'):
            self.assertNotIn('wanted', json.dumps(self.callers[name]))

    def test_a_request_that_is_not_a_read_changes_nothing(self):
        for method, statuses in self.out['writes'].items():
            with self.subTest(method=method):
                self.assertTrue(all(s in (404, 405) for s in statuses), statuses)
        self.assertTrue(self.out['unchanged'])
        self.assertTrue(self.out['config_after'], 'a read does not write the settings document either')

    def test_the_list_is_the_same_whatever_the_order_of_the_questions(self):
        a, b = self.callers['operator admin']['fleet'][1], self.callers['admin key']['fleet'][1]
        self.assertEqual(a['hosts'], b['hosts'])
        self.assertEqual(a['findings'], b['findings'])


if __name__ == '__main__':
    unittest.main()
