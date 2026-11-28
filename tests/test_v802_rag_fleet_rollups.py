#!/usr/bin/env python3
"""The assistant can name the hosts of the 8.0.2 dimensions (8.0.2, data binding).

The fleet rollups of the knowledge index answer "which hosts have X" in one chunk each, and they mirror what the Fleet Query and the Data Explorer can list. Five questions the Data Explorer
answers had no chunk: which hosts have security updates waiting, which run an operating system that is past its end of life (or about to be), which have browser extensions that deserve a look,
which have a SQL Server on a release that gets no security updates, and which run services on replaced code. They are rollups now, counted by the modules the Data Explorer and the Checks page
use, so the number in the chunk is the number on those pages.

The context is the real `_rag_fleet_rollups` over hosts stored through the storage layer (JSON and SQLite), with the lists cleaned the way the heartbeat cleans them. A host that never reported a
list is not in its dimension, and a store of the wrong kind costs that host's dimension and nothing else.
"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-rag-rollups-'))
_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_HERE.parent / 'server' / 'cgi-bin'))

import browser_extensions as be  # noqa: E402
import rag_index  # noqa: E402
import service_restarts as sr  # noqa: E402
import sql_server as sq  # noqa: E402
from request_harness import RequestCase  # noqa: E402

NOW = 0     # taken in setUpModule, when the tests start: a clock read at import is up to an hour old when discover gets to this module
RISKY = {'browser': 'chrome', 'user': 'alice', 'profile': 'Default', 'id': 'a' * 32, 'name': 'Proxy tool', 'permissions': ['proxy', 'cookies'], 'hosts': ['<all_urls>']}
PLAIN = {'browser': 'firefox', 'user': 'bob', 'profile': 'x', 'id': 'plain@example.org', 'name': 'Dark mode', 'permissions': ['storage'], 'hosts': []}

LABELS = ('security updates waiting', 'an operating system past its end of life', 'an operating system whose support ends soon', 'browser extensions that deserve a look',
          'SQL Server on a release that gets no security updates', 'services that still run replaced code')


def host(name, os_text, packages=None, **si):
    if packages is not None:
        si['packages'] = packages
    return {'name': name, 'os': os_text, 'group': 'prod', 'monitored': True, 'last_seen': NOW, 'sysinfo': si}


DEVICES = {
    'u2410': host('web01', 'Ubuntu 24.10', {'manager': 'apt', 'upgradable': 6, 'security_updates': 2},
                  restart_services=sr.clean({'services': ['nginx.service'], 'count': 3}), browser_extensions=be.clean({'items': [RISKY, PLAIN]})),
    'clean': host('web02', 'Ubuntu 24.04 LTS', {'manager': 'apt', 'upgradable': 0, 'security_updates': 0},
                  restart_services=sr.clean({'services': [], 'count': 0}), browser_extensions=be.clean({'items': [PLAIN]})),
    'sql': host('db01', 'Windows Server 2022', sql_server=sq.clean({'instances': [
        {'name': 'MSSQLSERVER', 'edition': 'Standard', 'build': '12.0.2000.8'}, {'name': 'SQL2022', 'edition': 'Developer', 'build': '16.0.4125.3'}]})),
    'sqlok': host('db02', 'Windows Server 2022', sql_server=sq.clean({'instances': [{'name': 'SQL2022', 'edition': 'Developer', 'build': '16.0.4125.3'}]})),
    'quiet': host('gentoo01', 'Gentoo Linux 2.17'),
    'junk': host('junk01', 'Debian 99', {'manager': 'apt', 'upgradable': 'many', 'security_updates': True}, restart_services='x', browser_extensions=5, sql_server=[]),
    'off': dict(host('off01', 'Ubuntu 24.10', {'manager': 'apt', 'security_updates': 9}), monitored=False),
    'less': dict(host('sw01', 'Ubuntu 24.10', {'manager': 'apt', 'security_updates': 9}), agentless=True),
}


def setUpModule():
    global NOW
    NOW = int(time.time())
    for h in DEVICES.values():
        h['last_seen'] = NOW


class _Rollups(RequestCase):

    def setUp(self):
        super().setUp()
        self.put(DEVICES)

    def rollups(self):
        return {r['label']: r['hosts'] for r in self.api._rag_fleet_rollups()}


class TestTheDimensions(_Rollups):

    def test_each_dimension_names_the_hosts_that_have_it_with_the_figure_of_the_page(self):
        r = self.rollups()
        self.assertEqual(r['security updates waiting'], ['web01 (2)'])
        eol = self.api._device_os_eol(DEVICES['u2410'], None)
        self.assertEqual(r['an operating system past its end of life'], ['web01 (%s, ended %s)' % (eol['label'], eol['eol_date'])])
        self.assertEqual(r['browser extensions that deserve a look'], ['web01 (1)'])
        self.assertEqual(r['SQL Server on a release that gets no security updates'], ['db01 (1)'])
        self.assertEqual(r['services that still run replaced code'], ['web01 (3)'], 'the count the agent saw, not the names kept')

    def test_a_host_that_has_none_of_it_is_in_no_dimension(self):
        r = self.rollups()
        for label in LABELS:
            for name in ('web02', 'db02', 'gentoo01', 'junk01'):
                self.assertFalse(any(h.startswith(name + ' ') for h in r.get(label, [])), (label, name))

    def test_a_host_that_is_unmonitored_or_agentless_is_not_counted(self):
        r = self.rollups()
        for label in LABELS:
            for name in ('off01', 'sw01'):
                self.assertFalse(any(h.startswith(name + ' ') for h in r.get(label, [])), (label, name))

    def test_the_figures_are_the_ones_the_data_explorer_lists(self):
        r = self.rollups()
        rows = {row['name']: row for row in self.api._qe_devices_rows()}
        self.assertEqual(rows['web01']['extensions_risky'], 1)
        self.assertEqual(rows['db01']['sql_unsupported'], 1)
        self.assertEqual(rows['web01']['restart_services'], 3)
        self.assertEqual(rows['web01']['os_support'], 'ended')
        self.assertEqual(rows['web02']['extensions_risky'], 0)
        self.assertEqual(r['browser extensions that deserve a look'], ['web01 (%d)' % rows['web01']['extensions_risky']])

    def test_a_release_whose_support_is_about_to_end_is_its_own_dimension(self):
        real = self.api._device_os_eol
        soon = {'distro': 'ubuntu', 'version': '22.04', 'label': 'Ubuntu 22.04 LTS', 'eol_date': '2027-06-01', 'days': 60, 'status': 'soon'}
        self.api._device_os_eol = lambda d, p: soon if d.get('name') == 'web02' else real(d, p)
        self.addCleanup(setattr, self.api, '_device_os_eol', real)
        r = self.rollups()
        self.assertEqual(r['an operating system whose support ends soon'], ['web02 (Ubuntu 22.04 LTS, ends 2027-06-01)'])
        self.assertNotIn('web02 (Ubuntu 22.04 LTS, ended 2027-06-01)', r.get('an operating system past its end of life', []))

    def test_a_record_of_the_wrong_kind_costs_its_dimension_and_nothing_else(self):
        hostile = {k: dict(d) for k, d in DEVICES.items()}
        hostile['junk'] = host('junk01', 'Ubuntu 24.10', {'manager': 'apt', 'security_updates': {'a': 1}}, restart_services=[1], browser_extensions='x', sql_server=7)
        self.put(hostile)
        r = self.rollups()
        for label in ('security updates waiting', 'browser extensions that deserve a look', 'services that still run replaced code', 'SQL Server on a release that gets no security updates'):
            self.assertFalse(any(h.startswith('junk01 ') for h in r.get(label, [])), label)
        self.assertEqual(r['security updates waiting'], ['web01 (2)'], 'the other hosts are as they were')


class TestTheCorpus(_Rollups):

    def test_the_chunks_are_in_the_index_and_say_the_hosts(self):
        docs = rag_index.build_fleet_rollups_corpus(self.api._rag_fleet_rollups(), now=NOW)
        body = {d['title']: d['text'] for d in docs}
        self.assertIn('Fleet: security updates waiting', body)
        self.assertIn('web01 (2)', body['Fleet: security updates waiting'])
        self.assertIn('Fleet: an operating system past its end of life', body)
        self.assertIn('db01 (1)', body['Fleet: SQL Server on a release that gets no security updates'])
        self.assertNotIn('Fleet: an operating system whose support ends soon', body, 'a dimension nobody has is no chunk')


if __name__ == '__main__':
    unittest.main()
