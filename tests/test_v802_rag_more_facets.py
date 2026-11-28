#!/usr/bin/env python3
"""Four stores reach the AI's host chunks (8.0.2, data binding).

The assistant answers from the chunks of the fleet knowledge index. The CVEs the NVD lists for the programs of a Windows host (a page and a drawer section, information only), what starts
by itself on a Windows host and what is new in it, and what the Detections rules found at their last sweep were stored, shown on pages, and absent from every chunk, so "which Windows host
runs a 7-Zip with a known flaw", "did anything new start by itself on win01" and "which host has a critical detection" had nothing to answer from. They are facets of the host's own chunk
now (`windows_app_cves`, `autostart`, `detections`), looked up by the host's key like the other per-host stores.

What goes into the text is limited, because the index may go to a cloud provider: the CVE ids, severities and the names of the programs; the places and names of the autostart entries and never the
command; the titles and severities of the rules and never an address, a port or a program. The Detections facet exists only while the module is on, as its page and its query entity.

The producers are the real ones: `winapp_cve.evaluate_host` over a list of programs and the NVD's records, `persistence.apply_snapshot` over cleaned snapshots, and the Detections store as the sweep
writes it. The corpus is the real `_rag_build_corpus`, over hosts keyed by an id that is not their name.
"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-rag-facets-'))
_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
for _p in (str(_ROOT / 'server' / 'cgi-bin'), str(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import detections as D  # noqa: E402
import persistence as P  # noqa: E402
import repo_inventory as R  # noqa: E402
import winapp_cve as W  # noqa: E402

import api  # noqa: E402

CFG = {'rag': {'sources': {'live_state': True}}}
NOW = 0     # taken in setUpModule, when the tests start: a clock read at import is up to an hour old when discover gets to this module


def setUpModule():
    global NOW
    NOW = int(time.time())


def host(name, os_text='Windows 11 Pro'):
    return {'name': name, 'hostname': name, 'os': os_text, 'token': 't', 'last_seen': NOW, 'enrolled': NOW, 'tags': [], 'group': '', 'sysinfo': {}, 'agentless': False}


def nvd(vendor, product, cve, severity, fixed):
    return {'id': cve, 'metrics': {'cvssMetricV31': [{'source': 'nvd@nist.gov', 'type': 'Primary', 'cvssData': {'baseSeverity': severity, 'baseScore': 9.8}}]},
            'configurations': [{'nodes': [{'operator': 'OR', 'negate': False, 'cpeMatch': [
                {'vulnerable': True, 'criteria': 'cpe:2.3:a:%s:%s:*:*:*:*:*:*:*:*' % (vendor, product), 'versionEndExcluding': fixed}]}]}]}


def winapp_result():
    rows = [{'name': '7-Zip 19.00 (x64)', 'version': '19.00', 'arch': 'x64', 'manager': 'windows', 'publisher': 'Igor Pavlov'},
            {'name': 'Contoso Tool', 'version': '1.0', 'arch': 'x64', 'manager': 'windows'}]
    feeds = {'7-zip:7-zip': {'fetched_at': NOW - 3600, 'tried_at': NOW - 3600, 'error': '', 'total': 2, 'cves': [
        W.reduce_cve(nvd('7-zip', '7-zip', 'CVE-2099-2001', 'CRITICAL', '24.07'), '7-zip', '7-zip'),
        W.reduce_cve(nvd('7-zip', '7-zip', 'CVE-2099-2002', 'LOW', '23.00'), '7-zip', '7-zip')]}}
    res = W.evaluate_host(rows, feeds)
    res.update(at=NOW - 600, stamp='t', name='win01')
    return res


REPO_FILES = {
    '/etc/apt/sources.list': 'deb http://archive.ubuntu.com/ubuntu noble main\n',
    '/etc/apt/sources.list.d/vendor.list': 'deb [trusted=yes] http://packages.vendor.example/apt stable main\n',
}


def snap_of(**places):
    out = {'v': P.VERSION}
    for cat in P.CATEGORIES:
        out[cat] = {'ok': True, 'cut': False, 'items': places.get(cat, [])}
    return out


def autostart_record():
    rec, _a, _r = P.apply_snapshot({}, P.clean_snapshot(snap_of(run=[['Run', 'OneDrive', '"C:\\Program Files\\OneDrive.exe" /background']])), NOW - 5 * 86400)
    rec, _a, _r = P.apply_snapshot(rec, P.clean_snapshot(snap_of(run=[['Run', 'OneDrive', '"C:\\Program Files\\OneDrive.exe" /background'],
                                                                       ['Run', 'Updater', 'C:\\Users\\bob\\AppData\\Local\\Temp\\upd.exe -secret=hunter2']],
                                                                 tasks=[['\\', 'Cleanup', 'C:\\Windows\\cleanup.exe']])), NOW - 2 * 86400)
    return rec


class _Facets(unittest.TestCase):

    def setUp(self):
        api.save(api.DEVICES_FILE, {'k9fq3x': host('win01'), 'm2zp8d': host('web01', 'Ubuntu 24.04')})
        api.save(api.WINAPP_CVES_FILE, {'hosts': {'k9fq3x': winapp_result()}})
        api.save(api.PERSISTENCE_FILE, {'k9fq3x': autostart_record()})
        api.save(api.DETECTIONS_FILE, {'k9fq3x': {'found': [
            {'rule': 'interpreter_egress', 'key': 'k1', 'severity': 'critical', 'detail': 'powershell.exe holds a connection to 203.0.113.9:4444', 'ip': '203.0.113.9', 'port': 4444, 'process': 'powershell.exe'}],
            'alerted': {}}})
        api.save(api.REPO_INVENTORY_FILE, {'m2zp8d': {'ts': NOW, 'hash': 'h', 'files': dict(REPO_FILES)}})
        api.save(api.CONFIG_FILE, {'detections_module_enabled': True})
        api._LOAD_CACHE.clear()

    def corpus(self, cfg=None):
        docs = api._rag_build_corpus(cfg or CFG)
        return {d['id']: d for d in docs}


class TestTheChunks(_Facets):

    def test_the_host_has_a_chunk_for_each_store(self):
        docs = self.corpus()
        for facet in ('windows_app_cves', 'autostart', 'detections'):
            self.assertIn('live/win01#%s' % facet, docs, sorted(i for i in docs if i.startswith('live/win01')))
        self.assertEqual(sorted(i for i in docs if i.startswith('live/web01')), ['live/web01#package_repositories', 'live/web01#summary'],
                         'the Linux host has the summary and its repositories, and none of the Windows host\'s stores is filed under its key')

    def test_the_cves_of_the_programs_are_told_worst_first_as_information_only(self):
        text = self.corpus()['live/win01#windows_app_cves']['text']
        self.assertIn('1 of 2 programs checked against the NVD (information only', text)
        self.assertIn('2 CVEs found', text)
        self.assertLess(text.index('CVE-2099-2001'), text.index('CVE-2099-2002'), 'critical before low')
        self.assertIn('7-Zip', text)
        self.assertIn('fixed in 24.07', text)

    def test_the_autostart_chunk_counts_the_places_and_names_what_is_new_and_never_a_command(self):
        text = self.corpus()['live/win01#autostart']['text']
        self.assertIn('Windows autostart: 3 entries (Run keys 2, scheduled tasks 1)', text)
        self.assertIn('2 new: ', text)
        self.assertIn('Updater (Run key)', text)
        self.assertIn('Cleanup (scheduled task)', text)
        self.assertNotIn('OneDrive', text.split('2 new: ')[1], 'what was in the baseline is not new')
        for secret in ('hunter2', 'C:\\Users', 'cleanup.exe', 'upd.exe', 'OneDrive.exe'):
            self.assertNotIn(secret, text)

    def test_the_detections_chunk_has_the_rule_and_the_severity_and_no_address_port_or_program(self):
        text = self.corpus()['live/win01#detections']['text']
        self.assertIn('Detections of the last sweep: 1 finding: %s (critical).' % D.RULES['interpreter_egress']['title'], text)
        for private in ('203.0.113.9', '4444', 'powershell'):
            self.assertNotIn(private, text)

    def test_the_detections_chunk_is_there_only_while_the_module_is_on(self):
        api.save(api.CONFIG_FILE, {'detections_module_enabled': False})
        api._LOAD_CACHE.clear()
        self.assertNotIn('live/win01#detections', self.corpus())

    def test_a_store_of_the_wrong_kind_costs_its_chunk_and_nothing_else(self):
        api.save(api.WINAPP_CVES_FILE, {'hosts': 5})
        api.save(api.PERSISTENCE_FILE, {'k9fq3x': 'x'})
        api.save(api.DETECTIONS_FILE, {'k9fq3x': {'found': 'x'}})
        api._LOAD_CACHE.clear()
        docs = self.corpus()
        self.assertIn('live/win01#summary', docs)
        for facet in ('windows_app_cves', 'autostart', 'detections'):
            self.assertNotIn('live/win01#%s' % facet, docs)

    def test_the_three_stores_are_in_the_files_whose_change_rebuilds_the_index(self):
        files = api._rag_source_files({'live_state': True})
        for f in (api.WINAPP_CVES_FILE, api.PERSISTENCE_FILE, api.DETECTIONS_FILE):
            self.assertIn(f, files)


class TestThePackageRepositories(_Facets):

    def test_a_linux_host_with_repository_files_has_the_chunk_and_a_windows_host_has_none(self):
        docs = self.corpus()
        self.assertIn('live/web01#package_repositories', docs)
        self.assertNotIn('live/win01#package_repositories', docs)

    def test_it_counts_the_repositories_and_names_the_findings_and_never_an_address(self):
        text = self.corpus()['live/web01#package_repositories']['text']
        self.assertIn('Package repositories: 2 defined (2 enabled, 1 not the distribution', text)
        self.assertIn('Signature checking is switched off (high) on 1', text)
        for private in ('packages.vendor.example', 'archive.ubuntu.com', '/etc/apt', 'vendor.list'):
            self.assertNotIn(private, text)

    def test_a_host_with_clean_repositories_says_so_and_a_record_that_is_not_one_says_nothing(self):
        api.save(api.REPO_INVENTORY_FILE, {'m2zp8d': {'ts': NOW, 'hash': 'h', 'files': {'/etc/apt/sources.list': 'deb https://archive.ubuntu.com/ubuntu noble main\n'}}})
        api._LOAD_CACHE.clear()
        self.assertEqual(self.corpus()['live/web01#package_repositories']['text'].split(':\n', 1)[1], 'Package repositories: 1 defined (1 enabled, 0 not the distribution\'s), no finding.')
        for rec in (None, 5, 'x', [], {}, {'files': 'x'}):
            self.assertIsNone(R.summary(rec))
        api.save(api.REPO_INVENTORY_FILE, {'m2zp8d': 'x'})
        api._LOAD_CACHE.clear()
        self.assertNotIn('live/web01#package_repositories', self.corpus())

    def test_the_file_is_in_the_list_whose_change_rebuilds_the_index(self):
        self.assertIn(api.REPO_INVENTORY_FILE, api._rag_source_files({'live_state': True}))


class TestTheHelpers(unittest.TestCase):

    def test_nothing_is_said_for_what_is_not_a_result(self):
        for rec in (None, 5, 'x', [], {}, {'at': 'yesterday'}):
            self.assertIsNone(W.summary(rec))
        for rec in (None, 5, 'x', [], {}, {'inv': 5}):
            self.assertIsNone(P.facet(rec, NOW))

    def test_a_host_with_no_cve_says_so(self):
        res = winapp_result()
        res['findings'] = []
        self.assertTrue(W.summary(res).endswith(', no CVE found.'))

    def test_a_long_list_is_cut_to_eight_and_says_how_many_more(self):
        res = winapp_result()
        res['findings'] = [{'id': 'CVE-2099-%04d' % i, 'sev': 'high', 'app': '7-Zip', 'version': '19.00', 'fixed_in': ''} for i in range(1, 13)]
        text = W.summary(res)
        self.assertIn('12 CVEs found', text)
        self.assertIn('(and 4 more)', text)
        self.assertEqual(text.count('CVE-2099-'), 8)

    def test_an_autostart_inventory_with_no_change_says_so_and_a_change_older_than_the_window_is_not_new(self):
        rec, _a, _r = P.apply_snapshot({}, P.clean_snapshot(snap_of(run=[['Run', 'OneDrive', 'x']])), NOW - 30 * 86400)
        self.assertEqual(P.facet(rec, NOW), 'Windows autostart: 1 entry (Run keys 1), no change in the last 7 days.')
        rec, _a, _r = P.apply_snapshot(rec, P.clean_snapshot(snap_of(run=[['Run', 'OneDrive', 'x'], ['Run', 'Old', 'y']])), NOW - 20 * 86400)
        self.assertIn('no change in the last 7 days', P.facet(rec, NOW))
        self.assertIn('1 new: Old (Run key)', P.facet(rec, NOW, days=30))


if __name__ == '__main__':
    unittest.main()
