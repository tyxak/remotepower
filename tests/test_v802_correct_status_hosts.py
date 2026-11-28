#!/usr/bin/env python3
"""8.0.2: the public status banner can say "Under maintenance", and the Hosts bulk edit says how many hosts it left out.

* _status_page_projection set `overall` from major_outage and degraded only, so a component that read "maintenance" left the banner at "All systems operational" although status.js has
  the banner. A component under a published window while nothing is down reads Under maintenance, and an open incident with the Maintenance impact reads the same (it read degraded).
* POST /api/devices/bulk-attrs counted `requested` after the scope filter, so `updated` always equalled `requested` and the page's "the rest are outside your scope" could never show.
* "Select all N matching filters" read the host ids of the last TABLE render in every layout.
"""
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-statushosts-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402
from srcpin import js_function  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
APP = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


def iso(ts):
    return time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(ts))


class TestTheBanner(RequestCase):

    def setUp(self):
        super().setUp()
        self.now = int(time.time())

    def project(self, devices, comps, windows=(), incidents=()):
        cfg = {'online_ttl': 300, 'min_online_ttl': 150,
               'status_page': {'enabled': True, 'title': 'Status', 'show_incidents': True, 'show_maintenance': True, 'incident_days': 30, 'components': comps}}
        self.put(devices=devices, **cfg)
        self.api.save(self.api.MAINT_FILE, {'windows': list(windows)})
        self.api.save(self.api.INCIDENTS_FILE, {'incidents': list(incidents)})
        self.api._LOAD_CACHE.clear()
        return self.api._status_page_projection(self.api.load(self.api.CONFIG_FILE), self.api.load(self.api.DEVICES_FILE), self.now, self.api.get_online_ttl())

    def host(self, up=True, name='web01'):
        return {'name': name, 'token': 't', 'monitored': True, 'last_seen': self.now - (10 if up else 99999)}

    def window(self, target):
        return {'id': 'w1', 'scope': 'device', 'target': target, 'start': iso(self.now - 3600), 'end': iso(self.now + 3600), 'reason': 'planned'}

    def comp(self, cid, *dev_ids):
        return {'id': cid, 'group': 'Core', 'name': cid.upper(), 'device_ids': list(dev_ids), 'monitors': []}

    def incident(self, impact, status='investigating'):
        return {'id': 'i1', 'title': 'Network work', 'impact': impact, 'status': status, 'created_at': self.now - 60, 'updated_at': self.now - 30, 'updates': []}

    def test_a_component_under_a_window_reads_under_maintenance(self):
        p = self.project({'d1': self.host(up=False)}, [self.comp('c1', 'd1')], [self.window('d1')])
        self.assertEqual(p['components'][0]['status'], 'maintenance')
        self.assertEqual(p['overall'], 'maintenance')

    def test_a_real_outage_beats_a_maintenance_banner(self):
        p = self.project({'d1': self.host(up=False), 'd2': self.host(up=False, name='db01')}, [self.comp('c1', 'd1'), self.comp('c2', 'd2')], [self.window('d1')])
        self.assertEqual(sorted(c['status'] for c in p['components']), ['maintenance', 'major_outage'])
        self.assertEqual(p['overall'], 'major_outage')

    def test_a_degraded_component_beats_a_maintenance_banner(self):
        devs = {'d1': self.host(up=False), 'd2': self.host(up=False, name='db01'), 'd3': self.host(up=True, name='db02')}
        p = self.project(devs, [self.comp('c1', 'd1'), self.comp('c2', 'd2', 'd3')], [self.window('d1')])
        self.assertEqual(p['overall'], 'degraded')

    def test_nothing_down_and_no_window_is_operational(self):
        p = self.project({'d1': self.host()}, [self.comp('c1', 'd1')])
        self.assertEqual(p['overall'], 'operational')

    def test_an_open_incident_announcing_maintenance_reads_as_maintenance(self):
        p = self.project({'d1': self.host()}, [self.comp('c1', 'd1')], incidents=[self.incident('maintenance')])
        self.assertEqual(p['overall'], 'maintenance', 'it read degraded')

    def test_an_open_incident_of_a_real_impact_still_darkens_the_banner(self):
        for impact, want in (('minor', 'degraded'), ('major', 'major_outage')):
            p = self.project({'d1': self.host()}, [self.comp('c1', 'd1')], incidents=[self.incident(impact)])
            self.assertEqual(p['overall'], want, impact)

    def test_an_incident_beats_a_maintenance_window(self):
        p = self.project({'d1': self.host(up=False)}, [self.comp('c1', 'd1')], [self.window('d1')], [self.incident('minor')])
        self.assertEqual(p['overall'], 'degraded')
        p = self.project({'d1': self.host(up=False)}, [self.comp('c1', 'd1')], [self.window('d1')], [self.incident('major')])
        self.assertEqual(p['overall'], 'major_outage')

    def test_a_resolved_incident_changes_nothing(self):
        p = self.project({'d1': self.host()}, [self.comp('c1', 'd1')], incidents=[self.incident('major', status='resolved')])
        self.assertEqual(p['overall'], 'operational')

    def test_the_page_has_the_banner_for_it(self):
        js = (ROOT / 'server' / 'html' / 'static' / 'js' / 'status.js').read_text(encoding='utf-8')
        self.assertRegex(js, r"maintenance: \{ cls: 'sp-maint', text: 'Under maintenance'")

    def test_the_guide_says_so(self):
        text = (ROOT / 'docs' / 'status-board.md').read_text(encoding='utf-8')
        self.assertIn('reads as Under maintenance', text)


class TestTheBulkEditCountsWhatWasAskedFor(RequestCase):

    def setUp(self):
        super().setUp()
        self.put(devices={i: {'id': i, 'name': i, 'os': 'Debian 12', 'token': 't', 'last_seen': int(time.time()), 'monitored': True} for i in ('h1', 'h2', 'h3')},
                 tenancy_enforced=True)
        self.api.save(self.api.TENANTS_FILE, {
            self.api.DEFAULT_TENANT: {'name': 'Primary', 'builtin': True, 'status': 'active'},
            'acme': {'name': 'Acme', 'status': 'active'}, 'globex': {'name': 'Globex', 'status': 'active'}})
        devs = self.api.load(self.api.DEVICES_FILE)
        devs['h1']['tenant'] = 'acme'
        devs['h2']['tenant'] = 'acme'
        devs['h3']['tenant'] = 'globex'
        self.api.save(self.api.DEVICES_FILE, devs)
        self.api._LOAD_CACHE.clear()

    def bulk(self, ids, token='ta'):
        return self.request('/api/devices/bulk-attrs', 'POST', token=token, body={'device_ids': ids, 'notes': 'bulk'})

    def test_hosts_of_another_tenant_and_ones_that_do_not_exist_are_counted_as_asked_for(self):
        status, body = self.bulk(['h1', 'h2', 'h3', 'ghost'])
        self.assertEqual(status, 200, body)
        self.assertEqual((body['updated'], body['requested']), (2, 4), 'it said 2 of 2')

    def test_an_id_that_is_not_an_id_is_counted_too(self):
        status, body = self.bulk(['h1', 'bad id!', '../x'])
        self.assertEqual(status, 200, body)
        self.assertEqual((body['updated'], body['requested']), (1, 3))

    def test_a_clean_selection_still_reads_all_of_all(self):
        status, body = self.bulk(['h1', 'h2'])
        self.assertEqual((status, body['updated'], body['requested']), (200, 2, 2))

    def test_nothing_of_the_other_tenant_was_written(self):
        self.bulk(['h1', 'h3'])
        self.api._LOAD_CACHE.clear()
        devs = self.api.load(self.api.DEVICES_FILE)
        self.assertEqual(devs['h1'].get('notes'), 'bulk')
        self.assertNotEqual(devs['h3'].get('notes'), 'bulk')

    def test_the_toast_branch_that_names_the_rest_can_now_fire(self):
        self.assertIn('outside your scope or are no longer there', APP)


class TestSelectAllMatchingFilters(unittest.TestCase):

    def test_the_filtered_ids_are_kept_before_the_layouts_split(self):
        body = js_function(APP, 'renderDevices')
        assign = body.index('_devicesFilteredIds = filtered.map(d => d.id).filter(Boolean);')
        self.assertEqual(body.count('_devicesFilteredIds = '), 1, 'one assignment, for every layout')
        self.assertLess(assign, body.index("if (dens === 'minimal')"), 'before the table layout takes its own branch')
        self.assertLess(assign, body.index('if (filtered.length === 0) {'), 'and before the empty branch returns, so no filter match empties the list')


if __name__ == '__main__':
    unittest.main()
