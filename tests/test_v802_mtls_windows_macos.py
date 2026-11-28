#!/usr/bin/env python3
"""8.0.2: a Windows or macOS host cannot enrol while agent mutual TLS is required, and the self-test names the hosts that are turned away.

Only the Linux agent can present a client certificate. The Settings switch refuses to go on while a Windows or macOS host is enrolled (held by test_v802_correct_settings and its
neighbours); this is the other order. With the switch on, such a host used to enrol and then be turned away with a 403 on every beat, and sat in the list as offline with nothing on the
page to say why. Now `POST /api/enroll/register` refuses it before a PIN or a use of a token is taken, so the credential is still good when the operator has turned the switch off, and
`GET /api/self-test` has a row for the hosts that an install which turned the switch on earlier is turning away.

Driven through the real route table with the real gates.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_DRIVER = r'''
def token():
    r = call('POST', '/api/enrollment-tokens', SESS['admin'], {'max_uses': 1})
    return r[1]['token']

def pin():
    return call('POST', '/api/enroll/pin', SESS['admin'], {})[1]['pin']

def register(cred, os_name, host, kind='enrollment_token'):
    return call('POST', '/api/enroll/register', None, {kind: cred, 'hostname': host, 'os': os_name, 'ip': '198.51.100.7'}, ip='198.51.100.%d' % (hash(host) % 200 + 20))

def switch(on):
    cfg = get('CONFIG_FILE'); cfg['require_agent_mtls'] = on; put('CONFIG_FILE', cfg)

# the switch is off: a Windows host enrols as it always did
switch(False)
t = token()
r = register(t, 'Windows 11 (Build 22631)', 'win-off')
out['off_windows'] = r[0]

# the switch is on
switch(True)
refused = {}
for name, os_name in (('windows', 'Windows Server 2022'), ('macos', 'macOS 14.5 (23F79)'), ('darwin', 'Darwin 23.5.0')):
    tk = token()
    r = register(tk, os_name, 'h-' + name)
    refused[name] = [r[0], (r[1] or {}).get('field'), 'mutual TLS' in str((r[1] or {}).get('error'))]
out['refused'] = refused

# the credential was not taken: with the switch off again, the same token enrols the host
tk = token()
r1 = register(tk, 'Windows 11', 'win-later')
switch(False)
r2 = register(tk, 'Windows 11', 'win-later')
out['token_still_good'] = [r1[0], r2[0]]

# the same for a PIN
switch(True)
p = pin()
r1 = register(p, 'macOS 14.5', 'mac-later', kind='pin')
switch(False)
r2 = register(p, 'macOS 14.5', 'mac-later', kind='pin')
out['pin_still_good'] = [r1[0], r2[0]]

# a Linux host enrols with the switch on (the route itself asks for no certificate), and a host that says nothing about its system counts as Linux
switch(True)
out['linux_on'] = register(token(), 'Ubuntu 22.04.4 LTS', 'lin-on')[0]
out['unnamed_on'] = register(token(), '', 'unnamed-on')[0]

# the self-test: the switch on and a Windows host enrolled (the install that turned it on before this release)
def row():
    rows = [c for c in call('GET', '/api/self-test', SESS['admin'])[1]['checks'] if c['name'] == 'Agent mutual TLS']
    return rows[0] if rows else None

dev = get('DEVICES_FILE')
for k in [k for k in dev if k not in ('web1', 'db1', 'acme1')]:
    del dev[k]
put('DEVICES_FILE', dev)
switch(False)
out['row_off'] = row()
switch(True)
out['row_linux_only'] = row()
dev = get('DEVICES_FILE')
dev['win1'] = {'name': 'win-one', 'hostname': 'win-one', 'os': 'Windows 11', 'last_seen': now, 'monitored': True}
dev['mac1'] = {'name': 'mac-one', 'hostname': 'mac-one', 'os': 'macOS 14.5', 'last_seen': now, 'monitored': True}
dev['agentless1'] = {'name': 'sw', 'hostname': 'sw', 'os': 'Windows 11', 'agentless': True, 'last_seen': now}
put('DEVICES_FILE', dev)
out['row_two_hosts'] = row()
del dev['mac1']
put('DEVICES_FILE', dev)
out['row_one_host'] = row()
'''


class TestMutualTlsAndWindowsOrMacosHosts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = real_stack.run(_DRIVER)

    def test_with_the_switch_off_a_windows_host_enrols_as_before(self):
        self.assertEqual(self.out['off_windows'], 201)

    def test_with_the_switch_on_a_windows_or_macos_host_is_refused_and_told_why(self):
        for name, got in self.out['refused'].items():
            with self.subTest(name):
                self.assertEqual(got, [400, 'require_agent_mtls', True])

    def test_the_refusal_comes_before_the_token_or_the_pin_is_taken(self):
        self.assertEqual(self.out['token_still_good'], [400, 201], 'the use of the token was taken by the refused request')
        self.assertEqual(self.out['pin_still_good'], [400, 201], 'the PIN was taken by the refused request')

    def test_a_linux_host_still_enrols_with_the_switch_on(self):
        self.assertEqual(self.out['linux_on'], 201)
        self.assertEqual(self.out['unnamed_on'], 201, 'a host that names no system is read as Linux, as everywhere else')

    def test_the_self_test_has_no_row_while_the_switch_is_off(self):
        self.assertIsNone(self.out['row_off'])

    def test_the_self_test_names_the_hosts_that_are_turned_away(self):
        self.assertTrue(self.out['row_linux_only']['ok'])
        two = self.out['row_two_hosts']
        self.assertFalse(two['ok'])
        self.assertIn('2 Windows or macOS hosts are turned away', two['detail'], 'an agentless host has no agent to turn away and is not counted')
        one = self.out['row_one_host']
        self.assertFalse(one['ok'])
        self.assertIn('1 Windows or macOS host is turned away', one['detail'])


if __name__ == '__main__':
    unittest.main()
