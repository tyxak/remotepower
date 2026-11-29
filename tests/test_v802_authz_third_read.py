#!/usr/bin/env python3
"""8.0.2 (the third read): what two more independent readers found in the fixes of the second read, and in the write handlers that nobody had driven.

The rule is the one the whole release keeps: **a key limited to part of the fleet is not the operator of the installation**, and a tenant's administrator is not either. The readers tried to get round each
fix and drove the handlers that had been read and not driven (`tests/real_stack.py`; `LIM` is an administrator key limited to the group `prod`, `TKEY` one limited by the tag `web`: web1 is in prod
and has the tag, db1 is in dev, acme1 is in prod and belongs to the tenant acme; `alice` administers acme, `bob` the tenant globex, which owns gx1):

  * the fleet-wide acknowledgement of a log line is stored under the key `*|<unit>|<signature>`, which every host of every tenant matches. A tenant's administrator made it (the fix of the second read
    refused only a caller with a scope) and lifted the operator's, and a key limited to one group made it by naming the host `*`, because an id that no host has is not "a host outside the scope".
"""
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_DRIVER = r'''
add_key('LIM', 'svc', scope={'type': 'groups', 'values': ['prod']})
add_key('TKEY', 'tk', scope={'type': 'tags', 'values': ['web']})
res = {}
A = SESS['admin']
devs = get('DEVICES_FILE')
devs['web1']['tags'] = ['web']
devs['gx1'] = {'name': 'globex-one', 'hostname': 'globex-one', 'group': 'prod', 'os': 'Debian 12', 'last_seen': now, 'monitored': True, 'tenant': 'globex'}
put('DEVICES_FILE', devs)
import logsig


# ═══ 1. the fleet-wide log acknowledgement is the operator's ═════════════════════════════════
LINE = 'kernel: Out of memory: Killed process 4242 (java) total-vm:9999kB'
SIG = logsig.signature(LINE)


def log_alert(aid, dev):
    return {'id': aid, 'event': 'log_alert', 'severity': 'high', 'ts': now - 600, 'device_id': dev, 'payload': {'sample': [LINE], 'unit': 'kernel'},
            'acknowledged_at': None, 'resolved_at': None}


def acks():
    return sorted((get('LOG_ACKS_FILE') or {}).get('acks', {}))


def open_log_alerts():
    return sorted(a['id'] for a in get('ALERTS_FILE')['alerts'] if not a.get('resolved_at'))


put('ALERTS_FILE', {'alerts': [log_alert('la_db', 'db1'), log_alert('la_gx', 'gx1'), log_alert('la_web', 'web1'), log_alert('la_acme', 'acme1')]})
put('LOG_ACKS_FILE', {'acks': {}})
la = {}
la['alice_fleet'] = call('POST', '/api/logs/ack', SESS['alice'], {'line': LINE, 'scope': 'fleet'})
la['alice_fleet_acks'] = acks()
la['alice_fleet_open'] = open_log_alerts()
la['lim_fleet'] = call('POST', '/api/logs/ack', 'LIM', {'line': LINE, 'scope': 'fleet'})[0]
la['lim_star'] = call('POST', '/api/logs/ack', 'LIM', {'line': LINE, 'device_id': '*'})[0]
la['tkey_star'] = call('POST', '/api/logs/ack', 'TKEY', {'line': LINE, 'device_id': '*'})[0]
la['alice_star'] = call('POST', '/api/logs/ack', SESS['alice'], {'line': LINE, 'device_id': '*'})[0]
la['lim_ghost'] = call('POST', '/api/logs/ack', 'LIM', {'line': LINE, 'device_id': 'nosuchhost'})[0]
la['after_refusals_acks'] = acks()
la['after_refusals_open'] = open_log_alerts()
# what each may still do: the hosts it sees
la['lim_web1'] = call('POST', '/api/logs/ack', 'LIM', {'line': LINE, 'device_id': 'web1'})[0]
la['alice_acme1'] = call('POST', '/api/logs/ack', SESS['alice'], {'line': LINE, 'device_id': 'acme1'})[0]
la['alice_db1'] = call('POST', '/api/logs/ack', SESS['alice'], {'line': LINE, 'device_id': 'db1'})[0]
la['lim_db1'] = call('POST', '/api/logs/ack', 'LIM', {'line': LINE, 'device_id': 'db1'})[0]
la['own_acks'] = acks()
la['own_open'] = open_log_alerts()
# the operator makes the fleet-wide one, and nobody else lifts it
la['op_fleet'] = call('POST', '/api/logs/ack', A, {'line': LINE, 'scope': 'fleet'})
la['op_fleet_open'] = open_log_alerts()
fleet_key = (la['op_fleet'][1] or {}).get('key')
la['fleet_key'] = fleet_key
la['alice_lifts'] = call('POST', '/api/logs/ack/delete', SESS['alice'], {'key': fleet_key})
la['lim_lifts'] = call('POST', '/api/logs/ack/delete', 'LIM', {'key': fleet_key})[0]
la['still_there'] = fleet_key in acks()
la['lim_lifts_own'] = call('POST', '/api/logs/ack/delete', 'LIM', {'key': 'web1|*|' + SIG})[0]
la['op_lifts'] = call('POST', '/api/logs/ack/delete', A, {'key': fleet_key})[0]
la['gone'] = fleet_key not in acks()
res['logack'] = la
out['res'] = res
'''

_CACHE = []


def _results():
    """One run of the driver for the whole module (it seeds a stack and makes a few hundred requests)."""
    if not _CACHE:
        _CACHE.append(real_stack.run(_DRIVER, timeout=900)['res'])
    return _CACHE[0]


class TestTheFleetWideLogAcknowledgementIsTheOperators(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.r = _results()['logack']

    def test_a_tenants_administrator_does_not_silence_a_line_on_every_tenants_hosts(self):
        r = self.r
        self.assertEqual(r['alice_fleet'][0], 403, r['alice_fleet'])
        self.assertEqual(r['alice_fleet_acks'], [], 'nothing was stored under the key that every host matches')
        self.assertEqual(r['alice_fleet_open'], ['la_acme', 'la_db', 'la_gx', 'la_web'], 'no open alert of any tenant was closed in her name')

    def test_a_host_named_star_is_not_a_host_and_is_the_key_of_the_fleet(self):
        r = self.r
        for who in ('lim_star', 'tkey_star', 'alice_star', 'lim_ghost', 'lim_fleet'):
            self.assertIn(r[who], (403, 404), '%s: a key limited to part of the fleet stored an acknowledgement for the whole of it' % who)
        self.assertEqual(r['after_refusals_acks'], [], 'a refusal stored something')
        self.assertEqual(r['after_refusals_open'], ['la_acme', 'la_db', 'la_gx', 'la_web'])

    def test_each_still_acknowledges_the_lines_of_the_hosts_it_sees(self):
        r = self.r
        self.assertEqual(r['lim_web1'], 200)
        self.assertEqual(r['alice_acme1'], 200)
        self.assertEqual(r['alice_db1'], 404, 'a host of another tenant is not found')
        self.assertEqual(r['lim_db1'], 403, 'a host outside the scope')
        self.assertEqual(r['own_acks'], ['acme1|*|' + r['fleet_key'].split('|')[-1], 'web1|*|' + r['fleet_key'].split('|')[-1]])
        self.assertEqual(r['own_open'], ['la_db', 'la_gx'], 'the two hosts that were acknowledged have their alert closed and the others keep theirs')

    def test_the_operator_makes_the_fleet_wide_one_and_only_it_lifts_it(self):
        r = self.r
        self.assertEqual(r['op_fleet'][0], 200)
        self.assertEqual(r['fleet_key'][:4], '*|*|')
        self.assertEqual(r['op_fleet_open'], [], 'the operator closed the lines on every host')
        self.assertEqual(r['alice_lifts'][0], 403, r['alice_lifts'])
        self.assertEqual(r['lim_lifts'], 403)
        self.assertTrue(r['still_there'])
        self.assertEqual(r['lim_lifts_own'], 200, 'a key lifts the acknowledgement of its own host')
        self.assertEqual(r['op_lifts'], 200)
        self.assertTrue(r['gone'])


if __name__ == '__main__':
    unittest.main()
