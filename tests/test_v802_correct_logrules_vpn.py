#!/usr/bin/env python3
"""8.0.2: a per-host log rule that cannot be kept is refused with the reason, and a WireGuard tunnel can be given its endpoint address.

  * POST /api/devices/<id>/services/config left a rule out of the list and answered 200 when it was not kept: an eleventh rule, an entry that is not a rule, a path that is not
    absolute or holds a wildcard, no unit and no path, an empty pattern, a threshold outside 1 to 100. The rule looked saved and never fired. Each is a 400 now, with what a
    rule needs, and the rules that were there stay as they were.
  * `vpn_endpoint_host` was read when a tunnel was made and set nowhere. A tunnel made while the dashboard was opened by an IP address handed that address to every client for
    good. The tunnel dialog has the field, "Save as default" and the settings API (`POST /api/config`) set it, a tunnel that exists can be changed, and a value that is not a host
    name or an address is refused.
"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-logvpn-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
import wg_access  # noqa: E402
from request_harness import RequestCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
GOOD = {'unit': 'sshd.service', 'pattern': 'Failed password', 'threshold': 3, 'severity': 'WARN'}


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


class TestALogRuleThatCannotBeKeptIsRefused(RequestCase):

    def setUp(self):
        super().setUp()
        self.put(devices={'d1': {'id': 'd1', 'name': 'web01', 'os': 'Debian 12', 'last_seen': int(time.time()), 'log_watch': [dict(GOOD, pattern='kept')]}})

    def save(self, rules):
        return self.request('/api/devices/d1/services/config', 'POST', body={'services_watched': [], 'log_watch': rules})

    def stored(self):
        self.api._LOAD_CACHE.clear()
        return self.api.load(self.api.DEVICES_FILE)['d1'].get('log_watch')

    def test_a_good_rule_is_kept(self):
        status, data = self.save([GOOD])
        self.assertEqual(status, 200, data)
        self.assertEqual([r['pattern'] for r in self.stored()], ['Failed password'])

    def test_each_rule_that_would_have_been_dropped_is_a_400_and_changes_nothing(self):
        cases = {
            'a threshold above 100': dict(GOOD, threshold=500),
            'a negative threshold': dict(GOOD, threshold=-3),
            'no unit and no path': {'pattern': 'x', 'threshold': 1},
            'an empty pattern': dict(GOOD, pattern=''),
            'a relative path': {'path': 'var/log/app.log', 'pattern': 'x', 'threshold': 1},
            'a path with a wildcard': {'path': '/var/log/*.log', 'pattern': 'x', 'threshold': 1},
            'a path with a parent folder': {'path': '/var/log/../etc/passwd', 'pattern': 'x', 'threshold': 1},
            'an entry that is not a rule': 'sshd',
        }
        for label, rule in cases.items():
            with self.subTest(case=label):
                status, data = self.save([GOOD, rule])
                self.assertEqual(status, 400, data)
                self.assertEqual(data['error'], self.api._LOG_RULE_SHAPE)
                self.assertEqual([r['pattern'] for r in self.stored()], ['kept'], 'a refused save changed the rules of the host')

    def test_a_rule_past_the_cap_is_refused_and_not_cut(self):
        cap = self.api.MAX_HOST_LOG_RULES
        status, data = self.save([dict(GOOD, pattern='p%d' % i) for i in range(cap + 1)])
        self.assertEqual((status, data['error']), (400, self.api._LOG_RULES_TOO_MANY))
        self.assertIn(str(cap), data['error'], 'the sentence names the number the code keeps')
        self.assertEqual([r['pattern'] for r in self.stored()], ['kept'])
        status, data = self.save([dict(GOOD, pattern='p%d' % i) for i in range(cap)])
        self.assertEqual(status, 200, data)
        self.assertEqual(len(self.stored()), cap)

    def test_the_two_writers_of_a_hosts_rules_keep_the_same_number(self):
        """The Add log rule dialog kept the first 10 and the host settings the first 50, each without a word: one cap now."""
        cap = self.api.MAX_HOST_LOG_RULES
        status, data = self.request('/api/devices/d1', 'POST', body={'log_watch': [{'unit': 'u%d.service' % i, 'pattern': 'x'} for i in range(cap + 1)]})
        self.assertEqual((status, data['error']), (400, self.api._LOG_RULES_TOO_MANY))
        status, data = self.request('/api/devices/d1', 'POST', body={'log_watch': [{'unit': 'u%d.service' % i, 'pattern': 'x'} for i in range(cap)]})
        self.assertEqual(status, 200, data)
        self.assertEqual(len(self.stored()), cap)

    def test_the_host_settings_refuse_a_half_rule_and_skip_a_blank_row(self):
        for label, rule in (('a unit without a pattern', {'unit': 'sshd.service', 'pattern': ''}), ('a pattern without a unit', {'unit': '', 'pattern': 'x'}),
                            ('an entry that is not a rule', 'sshd')):
            with self.subTest(case=label):
                status, data = self.request('/api/devices/d1', 'POST', body={'log_watch': [{'unit': 'a.service', 'pattern': 'y'}, rule]})
                self.assertEqual((status, data['error']), (400, self.api._LOG_RULE_PARTIAL))
                self.assertEqual([r['pattern'] for r in self.stored()], ['kept'], 'a refused save changed the rules of the host')
        status, data = self.request('/api/devices/d1', 'POST', body={'log_watch': [{'unit': 'a.service', 'pattern': 'y'}, {'unit': '', 'pattern': ''}]})
        self.assertEqual(status, 200, data)
        self.assertEqual([r['pattern'] for r in self.stored()], ['y'])

    def test_a_threshold_that_is_zero_or_not_a_number_still_means_one(self):
        """The control: what was coerced stays coerced (the old code read 0 and text as 1), only what was silently dropped is refused now."""
        status, data = self.save([dict(GOOD, threshold=0), dict(GOOD, pattern='b', threshold='abc')])
        self.assertEqual(status, 200, data)
        self.assertEqual([r['threshold'] for r in self.stored()], [1, 1])

    def test_the_sentences_are_translated(self):
        i18n = (ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text(encoding='utf-8')
        for sentence in (self.api._LOG_RULES_TOO_MANY, self.api._LOG_RULE_SHAPE, self.api._LOG_RULE_PARTIAL,
                         self.api.vpn_handlers_mod._VPN_ENDPOINT_BAD, 'vpn_' + self.api.vpn_handlers_mod._VPN_ENDPOINT_BAD):
            self.assertIn('"%s": {' % sentence, i18n)
        self.assertIn("respond(400, {'error': 'vpn_endpoint_host must be a host name or an IP address, without a scheme, a port or a path'})",
                      (ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8'), 'the config save refuses with the sentence the dictionary holds')


class TestTheEndpointAddress(RequestCase):

    def create(self, **extra):
        return self.request('/api/vpn-tunnels', 'POST', body=dict({'name': 'road-warriors'}, **extra))

    def setUp(self):
        super().setUp()
        self.api._wg_helper_available = lambda: False
        self.api._vpn_up_tunnel = lambda t: t
        self.api._vpn_sync_tunnel = lambda t: None
        self.api._vpn_resync = lambda tid: None
        self.api._get_client_ip = lambda: '127.0.0.1'

    def tunnel(self):
        self.api._LOAD_CACHE.clear()
        return (self.api.load(self.api.VPN_FILE).get('tunnels') or [])[0]

    def test_the_field_of_the_request_is_the_endpoint(self):
        status, out = self.create(endpoint_host='vpn.example.com')
        self.assertEqual(status, 200, out)
        self.assertTrue(self.tunnel()['endpoint'].startswith('vpn.example.com:'))

    def test_the_setting_is_the_endpoint_when_the_request_has_none(self):
        status, _ = self.request('/api/config', 'POST', body={'vpn_endpoint_host': 'gw.example.com'})
        self.assertEqual(status, 200)
        self.assertEqual(self.api.load(self.api.CONFIG_FILE).get('vpn_endpoint_host'), 'gw.example.com')
        self.create()
        self.assertTrue(self.tunnel()['endpoint'].startswith('gw.example.com:'))

    def test_without_either_it_is_still_the_name_the_dashboard_was_opened_by(self):
        """The control: the old fallback is the last resort, not gone."""
        saved = os.environ.get('HTTP_HOST')
        os.environ['HTTP_HOST'] = 'dash.example.com:8443'
        try:
            self.create()
        finally:
            os.environ.pop('HTTP_HOST', None) if saved is None else os.environ.__setitem__('HTTP_HOST', saved)
        self.assertRegex(self.tunnel()['endpoint'], r'^(dash\.example\.com|CHANGE-ME):\d+$')

    def test_an_ipv6_address_gets_its_brackets(self):
        self.create(endpoint_host='2001:db8::10')
        self.assertRegex(self.tunnel()['endpoint'], r'^\[2001:db8::10\]:\d+$')

    def test_a_value_that_is_not_a_host_is_refused_everywhere_it_can_be_set(self):
        for bad in ('https://vpn.example.com', 'vpn.example.com:51820', 'vpn example.com', 'vpn.example.com/x', '-bad.example.com', '999.1.1.1', 'a' * 300, '*.example.com'):
            with self.subTest(value=bad[:40]):
                self.assertFalse(wg_access.valid_endpoint_host(bad))
                status, data = self.create(endpoint_host=bad)
                self.assertEqual(status, 400, data)
                status, data = self.request('/api/config', 'POST', body={'vpn_endpoint_host': bad})
                self.assertEqual(status, 400, data)
                status, data = self.request('/api/vpn-default-template', 'POST', body={'endpoint_host': bad})
                self.assertEqual(status, 400, data)
        self.api._LOAD_CACHE.clear()
        self.assertFalse(self.api.load(self.api.CONFIG_FILE).get('vpn_endpoint_host'))

    def test_the_good_ones_are_accepted(self):
        for good in ('vpn.example.com', 'vpn', '203.0.113.7', '2001:db8::1', 'a-b.c-d.example.org', 'VPN.Example.COM'):
            self.assertTrue(wg_access.valid_endpoint_host(good), good)

    def test_save_as_default_keeps_the_address_for_the_next_tunnel(self):
        status, data = self.request('/api/vpn-default-template', 'POST', body={'allow_internet': False, 'endpoint_host': 'next.example.com'})
        self.assertEqual(status, 200, data)
        self.assertEqual(data['template']['endpoint_host'], 'next.example.com')
        status, data = self.request('/api/vpn-default-template', 'GET')
        self.assertEqual(data['template']['endpoint_host'], 'next.example.com')
        self.create()
        self.assertTrue(self.tunnel()['endpoint'].startswith('next.example.com:'))

    def test_a_tunnel_that_exists_can_be_given_the_address_and_keeps_its_port(self):
        self.create(endpoint_host='203.0.113.7')
        t = self.tunnel()
        port = t['listen_port']
        status, data = self.request('/api/vpn-tunnels/' + t['id'], 'PATCH', body={'endpoint_host': 'vpn.example.com'})
        self.assertEqual(status, 200, data)
        self.assertEqual(self.tunnel()['endpoint'], 'vpn.example.com:%d' % port)
        status, data = self.request('/api/vpn-tunnels/' + t['id'], 'PATCH', body={'endpoint_host': 'bad host'})
        self.assertEqual(status, 400, data)
        self.assertEqual(self.tunnel()['endpoint'], 'vpn.example.com:%d' % port)

    def test_the_dialog_has_the_field_and_sends_it(self):
        html = (ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
        self.assertIn('id="vpn-tunnel-endpoint"', html)
        js = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app-vpn.js').read_text(encoding='utf-8')
        self.assertEqual(js.count("endpoint_host: document.getElementById('vpn-tunnel-endpoint')"), 2, 'the dialog sends it on save and on Save as default')
        i18n = (ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text(encoding='utf-8')
        self.assertIn('"Endpoint address (optional)": {', i18n)


if __name__ == '__main__':
    unittest.main()
