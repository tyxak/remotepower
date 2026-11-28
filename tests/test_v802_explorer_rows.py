#!/usr/bin/env python3
"""Five lists a host stores were no question the Data Explorer could ask (8.0.2, data binding).

A host's browser extensions had a card that finds one by a part of its name, the Windows updates that wait were in the host's drawer and on no page for the fleet, the
services that still run replaced code were a row of one host's Checks page, and the network interfaces and the mounted volumes of the fleet could be seen one host at a time.
The entities `browser_extensions`, `windows_updates`, `service_restarts`, `interfaces` and `volumes` make each a query: one row for each (host, item), for the hosts the
caller may see, built in `explorer_rows` from what the heartbeat stored.

The stored values are the producers': the extension list is what the server's cleaning keeps of rows shaped as the agents send them, the updates are what the Windows agent's own
parser and the server's cleaning make of a PowerShell answer, and the interfaces and volumes are the shapes `handle_heartbeat` writes. Each entity is driven through the real
dispatcher as the callers of the other entities are (an administrator, a tenant's administrator, a role scoped to a group) and through the batch and a saved query.
"""
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-explorer-rows-'))
_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_HERE.parent / 'server' / 'cgi-bin'))

import browser_extensions as be  # noqa: E402
import explorer_rows as er  # noqa: E402
import service_restarts as sr  # noqa: E402
import win_host_support as S  # noqa: E402
import windows_host as wh  # noqa: E402
from request_harness import RequestCase  # noqa: E402

NOW = 0     # taken in setUpModule, when the tests start: a clock read at import is up to an hour old when discover gets to this module
CHROME_ID = 'a' * 32
BLOCKER = {'browser': 'chrome', 'user': 'alice', 'profile': 'Default', 'id': CHROME_ID, 'name': 'Ad blocker', 'version': '1.2.3', 'enabled': True,
           'permissions': ['cookies', 'webRequestBlocking', 'storage'], 'hosts': ['<all_urls>']}
DARK = {'browser': 'firefox', 'user': 'bob', 'profile': 'x.default-release', 'id': 'dark@example.org', 'name': 'Dark mode', 'version': '3.0', 'enabled': False,
        'permissions': ['storage'], 'hosts': ['https://example.com/*']}

# the Windows agent's own parser on what the search prints, cleaned as the heartbeat cleans it
_AGENT = S.load_agent('rp_explorer_rows_agent')
_SEARCH = '\r\n'.join([
    json.dumps({'t': '2026-11 Cumulative Update for Windows 11 Version 23H2 for x64-based Systems (KB5046617)', 'kb': '5046617', 's': 'Critical',
                'c': 'Security Updates;Windows 11', 'z': 362144000, 'd': False}),
    json.dumps({'t': 'Windows Malicious Software Removal Tool x64 - v5.131 (KB890830)', 'kb': '890830', 's': '', 'c': 'Update Rollups', 'z': 57000000, 'd': True}),
    json.dumps({'t': 'Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.419.2.0)', 'kb': '2267602', 's': '', 'c': 'Definition Updates', 'z': 9000000, 'd': False}),
]) + '\r\n'
WU_DETAIL = wh.clean_wu_detail(_AGENT._parse_wu_detail(_SEARCH))


def host(name, group='dev', tenant=None, os_text='Ubuntu 24.04', **si):
    rec = {'name': name, 'group': group, 'os': os_text, 'monitored': True, 'last_seen': NOW, 'sysinfo': si}
    if tenant:
        rec['tenant'] = tenant
    return rec


DEVICES = {
    'web01': host('web01', 'prod', 'acme',
                  browser_extensions=be.clean({'items': [BLOCKER, DARK]}),
                  restart_services=sr.clean({'services': ['nginx.service', 'sshd.service'], 'count': 5}),
                  network=[{'iface': 'eth0', 'ip': '10.0.0.5', 'mac': '52:54:00:aa:bb:01'}, {'iface': 'wg0', 'ip': '10.8.0.2', 'mac': ''}],
                  network_io=[{'iface': 'eth0', 'rx_bps': 1200, 'tx_bps': 340, 'rx_total': 5_000_000, 'tx_total': 900_000, 'rx_err': 7, 'tx_err': 0, 'rx_drop': 3, 'tx_drop': 0,
                               'err_delta': 5, 'errors_delta': 4, 'drops_delta': 1}],
                  mounts=[{'path': '/', 'used_gb': 40.5, 'total_gb': 50.0, 'fstype': 'ext4', 'percent': 81.0, 'inode_percent': 12.5, 'ro': False},
                          {'path': '/srv/share', 'used_gb': 0, 'total_gb': 0, 'fstype': 'nfs4', 'network': True, 'server': 'nas01', 'stalled': True}]),
    'win01': host('win01', 'dev', 'acme', 'Windows 11 (Build 22631)',
                  browser_extensions=be.clean({'items': [dict(BLOCKER, user='carol')]}),
                  wu_detail=WU_DETAIL, packages={'manager': 'windows-update', 'upgradable': 2},
                  network=[{'iface': 'Ethernet', 'ip': '10.0.1.9', 'mac': '52:54:00:aa:bb:09'}],
                  mounts=[{'path': 'C:\\', 'used_gb': 90, 'total_gb': 100, 'fstype': 'NTFS', 'percent': 90.0}]),
    'g01': host('g01', 'prod', 'globex',
                restart_services=sr.clean({'services': ['postgresql.service'], 'count': 1}),
                mounts=[{'path': '/data', 'used_gb': 1, 'total_gb': 2, 'fstype': 'xfs', 'percent': 50.0}]),
    'bare01': host('bare01', 'dev', 'acme'),
}


def setUpModule():
    global NOW
    NOW = int(time.time())
    for h in DEVICES.values():
        h['last_seen'] = NOW


ENTITIES = {
    'browser_extensions': er.EXTENSION_FIELDS, 'windows_updates': er.UPDATE_FIELDS, 'service_restarts': er.SERVICE_RESTART_FIELDS,
    'interfaces': er.INTERFACE_FIELDS, 'volumes': er.VOLUME_FIELDS,
}


def scalar(v):
    return v is None or isinstance(v, (str, int, float, bool))


class _Fleet(RequestCase):

    def setUp(self):
        super().setUp()
        self.put(DEVICES)

    def rows(self, entity, where=None, token='k', **kw):
        body = {'entity': entity, 'limit': 2000}
        if where:
            body['where'] = where
        body.update(kw)
        st, out = self.request('/api/query', 'POST', token=token, body=body)
        self.assertEqual(st, 200, out)
        return out['rows']


class TestTheRegistry(_Fleet):

    def test_each_entity_is_listed_with_the_fields_of_its_module(self):
        st, out = self.request('/api/query/fields')
        self.assertEqual(st, 200)
        for entity, fields in ENTITIES.items():
            with self.subTest(entity=entity):
                self.assertEqual(sorted(out['entities'][entity]), sorted(fields))
                self.assertEqual(len(set(fields)), len(fields), 'a field named twice')

    def test_each_row_carries_exactly_the_fields_as_scalars(self):
        for entity, fields in ENTITIES.items():
            rows = self.rows(entity)
            with self.subTest(entity=entity):
                self.assertTrue(rows, 'the population of the test is empty')
                for r in rows:
                    self.assertEqual(sorted(r), sorted(fields))
                    self.assertTrue(all(scalar(v) for v in r.values()), r)


class TestWhatEachEntityHolds(_Fleet):

    def test_browser_extensions_by_what_they_may_do(self):
        rows = self.rows('browser_extensions')
        self.assertEqual(sorted((r['device_name'], r['account'], r['name']) for r in rows),
                         [('web01', 'alice', 'Ad blocker'), ('web01', 'bob', 'Dark mode'), ('win01', 'carol', 'Ad blocker')])
        blocker = next(r for r in rows if r['account'] == 'alice')
        self.assertEqual((blocker['browser'], blocker['extension_id'], blocker['version'], blocker['enabled'], blocker['permissions_count'], blocker['all_sites']),
                         ('chrome', CHROME_ID, '1.2.3', True, 3, True))
        self.assertEqual(blocker['flags'], 'all_sites, cookies, request_control')
        self.assertIs(blocker['risky'], True)
        dark = next(r for r in rows if r['account'] == 'bob')
        self.assertEqual((dark['flags'], dark['risky'], dark['all_sites'], dark['enabled']), ('', False, False, False))
        self.assertEqual(sorted(r['device_name'] for r in self.rows('browser_extensions', {'field': 'risky', 'op': 'eq', 'value': True})), ['web01', 'win01'])
        self.assertEqual([r['name'] for r in self.rows('browser_extensions', {'field': 'flags', 'op': 'contains', 'value': 'cookies'}, sort='device_name')], ['Ad blocker', 'Ad blocker'])

    def test_the_verdict_is_the_one_stored_with_the_row(self):
        rows = self.rows('browser_extensions')
        self.assertEqual(len(rows), 3, 'control: the population of the comparison')
        for r in rows:
            stored = next(x for x in (DEVICES[next(i for i, d in DEVICES.items() if d['name'] == r['device_name'])]['sysinfo']['browser_extensions']['items']) if x['id'] == r['extension_id'])
            self.assertEqual((r['risky'], r['flags']), (stored['risky'], ', '.join(stored['flags'])))

    def test_windows_updates_by_severity_and_security(self):
        rows = self.rows('windows_updates')
        self.assertEqual(sorted(r['title'].split()[0] for r in rows), ['2026-11', 'Windows'], 'the Defender definition update is not an update')
        self.assertFalse([r for r in rows if 'Defender' in r['title']])
        cumulative = next(r for r in rows if r['title'].startswith('2026-11'))
        self.assertEqual((cumulative['device_name'], cumulative['kb'], cumulative['severity'], cumulative['security'], cumulative['categories'], cumulative['downloaded']),
                         ('win01', '5046617', 'critical', True, 'Security Updates, Windows 11', False))
        self.assertEqual(cumulative['size_mb'], round(362144000 / 1048576, 1))
        removal = next(r for r in rows if r['title'].startswith('Windows Malic'))
        self.assertEqual((removal['severity'], removal['security'], removal['downloaded']), ('unspecified', False, True))
        self.assertEqual([r['device_name'] for r in self.rows('windows_updates', {'field': 'severity', 'op': 'eq', 'value': 'critical'})], ['win01'])

    def test_service_restarts_say_how_long_the_list_was(self):
        rows = self.rows('service_restarts')
        self.assertEqual(sorted((r['device_name'], r['unit'], r['services_listed'], r['services_total']) for r in rows),
                         [('g01', 'postgresql.service', 1, 1), ('web01', 'nginx.service', 2, 5), ('web01', 'sshd.service', 2, 5)])
        self.assertEqual([r['unit'] for r in self.rows('service_restarts', sort='unit')], ['nginx.service', 'postgresql.service', 'sshd.service'])

    def test_interfaces_join_the_counters_by_name(self):
        rows = self.rows('interfaces', sort='device_name')
        by = {(r['device_name'], r['iface']): r for r in rows}
        self.assertEqual(sorted(by), [('web01', 'eth0'), ('web01', 'wg0'), ('win01', 'Ethernet')])
        eth = by[('web01', 'eth0')]
        self.assertEqual((eth['ip'], eth['mac'], eth['rx_bps'], eth['tx_bps'], eth['rx_errors'], eth['rx_drops'], eth['errors_delta'], eth['drops_delta']),
                         ('10.0.0.5', '52:54:00:aa:bb:01', 1200, 340, 7, 3, 4, 1))
        wg = by[('web01', 'wg0')]
        self.assertEqual((wg['mac'], wg['rx_bps'], wg['errors_delta']), ('', None, None), 'an interface with no counters has empty cells')
        self.assertEqual([r['device_name'] for r in self.rows('interfaces', {'field': 'mac', 'op': 'contains', 'value': 'bb:09'})], ['win01'])
        self.assertEqual([r['iface'] for r in self.rows('interfaces', {'field': 'errors_delta', 'op': 'gt', 'value': 0})], ['eth0'])

    def test_volumes_by_how_full_they_are(self):
        rows = self.rows('volumes')
        self.assertEqual(sorted((r['device_name'], r['path']) for r in rows), [('g01', '/data'), ('web01', '/'), ('web01', '/srv/share'), ('win01', 'C:\\')])
        root = next(r for r in rows if r['path'] == '/')
        self.assertEqual((root['fstype'], root['used_gb'], root['total_gb'], root['free_gb'], root['percent'], root['inode_percent'], root['read_only']), ('ext4', 40.5, 50.0, 9.5, 81.0, 12.5, False))
        share = next(r for r in rows if r['path'] == '/srv/share')
        self.assertEqual((share['network'], share['server'], share['stalled'], share['percent'], share['read_only']), (True, 'nas01', True, None, None))
        self.assertEqual((share['used_gb'], share['total_gb'], share['free_gb']), (None, None, None), 'a share that does not answer has no figures, not zeros')
        self.assertEqual(sorted(r['device_name'] for r in self.rows('volumes', {'field': 'percent', 'op': 'gt', 'value': 80})), ['web01', 'win01'])
        self.assertEqual([r['path'] for r in self.rows('volumes', {'field': 'stalled', 'op': 'eq', 'value': True})], ['/srv/share'])

    def test_a_host_with_nothing_has_no_row_and_no_error(self):
        for entity in ENTITIES:
            self.assertNotIn('bare01', [r['device_name'] for r in self.rows(entity)], entity)


class TestAPaddedManifestKeepsItsFlags(unittest.TestCase):
    """A row keeps 40 permissions and 20 host patterns; the flags are worked out over up to 200 words of each, and stored with the row.

    A manifest that pads its list with unknown names puts `debugger` beyond the 40 that stay: the card, the RAG count and the Data Explorer all read the verdict stored with the
    row, and none works it out again from the cut list (the card did, and showed such an extension as harmless while the RAG count said it deserved a look)."""

    PADDED = {'browser': 'chrome', 'user': 'alice', 'profile': 'Default', 'id': 'p' * 32, 'name': 'Padded', 'version': '1',
              'permissions': ['pad%d' % i for i in range(100)] + ['debugger'], 'hosts': ['https://pad%d.example.com/*' % i for i in range(60)] + ['<all_urls>']}

    def setUp(self):
        self.stored = be.clean({'items': [self.PADDED]})
        self.devices = {'h': {'name': 'h', 'sysinfo': {'browser_extensions': self.stored}}}

    def test_the_row_was_cut_and_the_verdict_was_kept(self):
        (row,) = self.stored['items']
        self.assertEqual((len(row['permissions']), len(row['hosts'])), (be.MAX_PERMISSIONS, be.MAX_HOST_PATTERNS), 'control: the lists the row keeps are cut')
        self.assertEqual(row['flags'], ['all_sites', 'debugger'])
        self.assertEqual(be.flags(row), [], 'control: worked out again from the cut lists, nothing is left')
        self.assertTrue(row['risky'])

    def test_the_explorer_says_what_was_stored(self):
        (r,) = er.extension_rows(self.devices)
        self.assertEqual((r['flags'], r['risky'], r['all_sites']), ('all_sites, debugger', True, True))

    def test_the_card_says_what_was_stored(self):
        (g,) = be.fleet_view(self.devices)['groups']
        self.assertEqual((g['flags'], g['risky']), (['all_sites', 'debugger'], True))
        self.assertEqual(len(be.fleet_view(self.devices, risky_only=True)['groups']), 1, 'the filter for the risky ones finds it')

    def test_a_row_without_words_or_with_words_that_are_none_gets_them_worked_out(self):
        for flags in (None, 'debugger', ['debugger', 'not-a-flag'], [5]):
            with self.subTest(flags=flags):
                row = {'id': 'x', 'permissions': ['history'], 'hosts': ['<all_urls>']}
                if flags is not None:
                    row['flags'] = flags
                self.assertEqual(be.row_flags(row), ['all_sites', 'history'])

    def test_an_id_has_to_look_like_one(self):
        for bad in ('bad id with spaces', '', 'x' * 129, 'a/b', 7, None, ['a']):
            with self.subTest(bad=bad):
                self.assertFalse(be.is_extension_id(bad))
        for good in ('a' * 32, 'dark@example.org', '{1b9a2f3e-0000-4000-8000-000000000000}'):
            with self.subTest(good=good):
                self.assertTrue(be.is_extension_id(good))


class TestHostileRows(unittest.TestCase):
    """What a hand-edited store holds: the rows of the wrong kind are left out, a cell of the wrong kind is empty, and nothing raises."""

    def test_junk_in_every_list(self):
        junk = {'sysinfo': {'browser_extensions': {'items': [5, None, 'x', [], {'id': 7}, {'id': 'bad id with spaces'}, {'id': 'ok-id', 'flags': 'x', 'permissions': 5, 'name': '\x00\u202e' * 300}]},
                            'wu_detail': {'updates': [None, 5, {'title': ''}, {'title': 't', 'kb': 'x', 'categories': 7, 'size': True, 'severity': {'a': 1}, 'downloaded': 'yes'}]},
                            'restart_services': {'services': [5, None, '', 'ok.service'], 'count': 'many'},
                            'network': [None, 5, {'iface': ''}, {'iface': 'eth0', 'ip': 5, 'mac': ['x']}],
                            'network_io': [None, {'iface': 3}, {'iface': 'eth0', 'rx_bps': True, 'tx_bps': float('nan'), 'rx_err': '5'}],
                            'mounts': [None, 5, {'path': ''}, {'path': '/x', 'used_gb': float('inf'), 'total_gb': 'big', 'percent': True, 'ro': 'no', 'network': 1, 'stalled': []}]}}
        devices = {'h1': junk, 'h2': 5, 'h3': {'sysinfo': 7}, 'h4': {'sysinfo': {'browser_extensions': 5, 'wu_detail': [], 'restart_services': 'x', 'network': {}, 'mounts': 'x'}}}
        for fn, fields in ((er.extension_rows, er.EXTENSION_FIELDS), (er.update_rows, er.UPDATE_FIELDS), (er.service_restart_rows, er.SERVICE_RESTART_FIELDS),
                           (er.interface_rows, er.INTERFACE_FIELDS), (er.volume_rows, er.VOLUME_FIELDS)):
            with self.subTest(fn=fn.__name__):
                rows = fn(devices)
                for r in rows:
                    self.assertEqual(sorted(r), sorted(fields))
                    self.assertTrue(all(scalar(v) for v in r.values()), r)
                    self.assertTrue(all(not isinstance(v, float) or v == v and abs(v) != float('inf') for v in r.values()), r)
        self.assertEqual([r['extension_id'] for r in er.extension_rows(devices)], ['ok-id'])
        self.assertEqual([r['unit'] for r in er.service_restart_rows(devices)], ['ok.service'])
        (u,) = er.update_rows(devices)
        self.assertEqual((u['kb'], u['categories'], u['size_mb'], u['severity'], u['downloaded']), ('', '', None, 'unspecified', None))
        (v,) = er.volume_rows(devices)
        self.assertEqual((v['used_gb'], v['total_gb'], v['free_gb'], v['percent'], v['read_only'], v['network'], v['stalled']), (None, None, None, None, None, True, False))
        eth = [r for r in er.interface_rows(devices) if r['iface'] == 'eth0']
        self.assertEqual((eth[0]['rx_bps'], eth[0]['tx_bps'], eth[0]['rx_errors'], eth[0]['ip'], eth[0]['mac']), (None, None, None, '5', ''))

    def test_text_is_one_line_and_cut(self):
        long = 'x' * 5000
        (r,) = er.volume_rows({'h': {'name': 'a\nb' + long, 'sysinfo': {'mounts': [{'path': '/p\x00' + long, 'fstype': long, 'server': long}]}}})
        self.assertNotRegex(r['device_name'] + r['path'], r'[\x00-\x1f]')
        self.assertLessEqual(len(r['path']), 256)
        self.assertLessEqual(len(r['device_name']), 128)

    def test_nothing_that_is_not_a_map_of_hosts_raises(self):
        for devices in (None, [], 5, 'x', {}):
            for fn in (er.extension_rows, er.update_rows, er.service_restart_rows, er.interface_rows, er.volume_rows):
                self.assertEqual(fn(devices), [])


class TestWhoReadsWhat(_Fleet):

    def setUp(self):
        super().setUp()
        self.put(DEVICES, tenancy_enforced=True)

    def test_a_tenant_administrator_reads_its_own_hosts_and_no_others(self):
        for entity in ENTITIES:
            for token, mine, other in (('ta', {'web01', 'win01'}, 'g01'), ('tb', {'g01'}, 'web01')):
                names = {r['device_name'] for r in self.rows(entity, token=token)}
                with self.subTest(entity=entity, token=token):
                    self.assertTrue(names <= mine, names)
                    self.assertNotIn(other, names)

    def test_the_operator_of_the_installation_reads_every_tenant(self):
        self.assertIn('g01', {r['device_name'] for r in self.rows('volumes')})

    def test_a_role_scoped_to_a_group_reads_that_group_only(self):
        self.put(DEVICES, tenancy_enforced=False)
        for entity in ('volumes', 'service_restarts'):
            names = {r['device_name'] for r in self.rows(entity, token='ro')}
            with self.subTest(entity=entity):
                self.assertTrue(names and names <= {'web01', 'g01'}, names)

    def test_the_batch_and_a_saved_query_read_the_same_hosts(self):
        st, out = self.request('/api/query/batch', 'POST', token='ta', body={'queries': [{'entity': 'volumes'}, {'entity': 'interfaces'}]})
        self.assertEqual(st, 200)
        self.assertNotIn('g01', json.dumps(out))

    def test_a_caller_with_no_token_reads_nothing(self):
        st, out = self.request('/api/query', 'POST', token='nobody', body={'entity': 'volumes'})
        self.assertEqual(st, 401, out)


class TestTheSavedQueries(_Fleet):

    def test_a_saved_query_names_the_entity_and_runs_through_the_same_loader(self):
        st, out = self.request('/api/query/templates', 'POST', body={'name': 'full volumes', 'entity': 'volumes', 'where': {'field': 'percent', 'op': 'gt', 'value': 80}})
        self.assertEqual(st, 201, out)
        st, out = self.request('/api/query/templates')
        t = next(x for x in out['templates'] if x['name'] == 'full volumes')
        self.assertEqual(t['entity'], 'volumes')
        st, res = self.request('/api/query', 'POST', body={'entity': t['entity'], 'where': t['where']})
        self.assertEqual(sorted(r['device_name'] for r in res['rows']), ['web01', 'win01'])

    def test_an_unknown_field_is_a_400(self):
        st, out = self.request('/api/query', 'POST', body={'entity': 'volumes', 'where': {'field': 'serial', 'op': 'eq', 'value': 'x'}})
        self.assertEqual(st, 400, out)


if __name__ == '__main__':
    unittest.main()
