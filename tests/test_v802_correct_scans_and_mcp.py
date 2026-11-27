#!/usr/bin/env python3
"""8.0.2: a scan the agent skipped did not run, and the write tools of the local MCP bridge answer with the hosted endpoint switched off.

  * lynis does not run inside the agent container (it would score the container, not the host), and the agent answers `skipped`. `_apply_scan_results` stored every status other
    than done or failed as `done`, so the scan ended green with no findings and a note. A skipped scan ends as failed now, with the agent's note, and what it says on the page is
    "No findings yet (status: failed)" followed by that note.
  * The 8.0.0 module gate closes a prefix, and `/api/mcp` is the prefix of the hosted read-only endpoint. The five guarded write tools of the local bridge
    (mcp/remotepower-mcp.py) live under it as `/api/mcp/<action>` and had answered since long before the module existed: with the module off, its default, they answered
    404 `module_disabled: mcp`, so an installation that never switched the hosted endpoint on lost the write tools of its bridge at the upgrade. Those five paths stay open.
    The hosted endpoint itself is still the module's, and still 404 while it is off.
"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-scansmcp-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


class TestASkippedScanDidNotRun(RequestCase):

    def running(self, sid='sc1'):
        self.api.save(self.api.SCANS_FILE, {sid: {
            'id': sid, 'status': 'running', 'target_device_id': 'd1', 'target_name': 'web01', 'target': '10.0.0.5', 'tool': 'lynis', 'actor': 'alice',
            'claimed_by': 'agent:d1', 'runner': 'agent', 'findings': []}})
        self.api._LOAD_CACHE.clear()
        return sid

    def stored(self, sid='sc1'):
        self.api._LOAD_CACHE.clear()
        return self.api.load(self.api.SCANS_FILE)[sid]

    def test_a_skipped_scan_ends_as_failed_with_the_note_of_the_agent(self):
        note = 'host posture scan not available from the containerized agent'
        ok, code = self.api._apply_scan_results(self.running(), 'skipped', [], note, by='agent:d1', restrict_device='d1')
        self.assertEqual((ok, code), (True, 200))
        rec = self.stored()
        self.assertEqual(rec['status'], 'failed', 'a scan that did not run ended green')
        self.assertEqual(rec['error'], note)
        self.assertEqual(rec['findings'], [])
        self.assertTrue(rec['finished_at'])

    def test_done_and_failed_are_unchanged(self):
        for status in ('done', 'failed'):
            with self.subTest(status=status):
                self.api._apply_scan_results(self.running(), status, [], '', by='agent:d1', restrict_device='d1')
                self.assertEqual(self.stored()['status'], status)

    def test_a_skipped_scheduled_scan_raises_no_finding_alert(self):
        sid = self.running('sc2')
        recs = self.api.load(self.api.SCANS_FILE)
        recs[sid]['actor'] = 'schedule:s1'
        self.api.save(self.api.SCANS_FILE, recs)
        self.api._LOAD_CACHE.clear()
        self.api._apply_scan_results(sid, 'skipped', [], 'not available', by='agent:d1', restrict_device='d1')
        self.assertEqual([e for e, _ in self.fired if e == 'scan_finding'], [])

    def test_the_agent_still_says_skipped_for_the_container(self):
        """The control of the contract this relies on: the agent's word for a scan it will not run in a container is `skipped`."""
        src = (Path(__file__).resolve().parent.parent / 'client' / 'remotepower-agent.py').read_text(encoding='utf-8')
        self.assertIn("'status': 'skipped', 'findings': []", src)


class TestTheLocalBridgeKeepsItsWriteTools(RequestCase):

    WRITE_PATHS = ('/api/mcp/acknowledge_alert', '/api/mcp/reboot_device', '/api/mcp/run_saved_script', '/api/mcp/force_package_scan', '/api/mcp/force_acme_rescan')

    def setUp(self):
        super().setUp()
        self.put(devices={'h1': {'id': 'h1', 'name': 'web01', 'os': 'Debian 12', 'last_seen': int(time.time())}})

    def test_the_five_routes_of_the_bridge_are_the_five_open_paths(self):
        """Derived from the dispatcher's own table, so a sixth write tool that is added later is counted and has to be listed."""
        found = sorted(path for (_method, path) in self.api._build_exact_routes() if path.startswith('/api/mcp/'))
        self.assertEqual(found, sorted(self.WRITE_PATHS), 'a route under /api/mcp/ that is not one of the five: decide whether the module owns it')
        self.assertEqual(sorted(self.api._MODULE_OPEN_PATHS), sorted(self.WRITE_PATHS))

    def test_with_the_module_off_the_write_routes_reach_their_handlers(self):
        for path in self.WRITE_PATHS:
            for token in ('k', 'mc'):
                with self.subTest(path=path, token=token):
                    status, data = self.request(path, 'POST', token=token, body={})
                    self.assertNotEqual((status, (data or {}).get('module_disabled')), (404, 'mcp'), 'the module gate answered for a route that is not the module\'s')

    def test_the_hosted_endpoint_is_still_the_modules_and_404_while_it_is_off(self):
        status, data = self.request('/api/mcp', 'POST', token='k', body={'jsonrpc': '2.0', 'id': 1, 'method': 'ping'})
        self.assertEqual((status, data.get('module_disabled')), (404, 'mcp'))
        self.put(devices=self.api.load(self.api.DEVICES_FILE), mcp_module_enabled=True)
        status, data = self.request('/api/mcp', 'POST', token='k', body={'jsonrpc': '2.0', 'id': 1, 'method': 'ping'})
        self.assertNotEqual((status, (data or {}).get('module_disabled')), (404, 'mcp'))

    def test_a_route_that_only_looks_like_a_write_tool_is_still_closed(self):
        for path in ('/api/mcp/acknowledge_alert/x', '/api/mcp/other', '/api/mcp/'):
            with self.subTest(path=path):
                status, data = self.request(path, 'POST', token='k', body={})
                self.assertEqual((status, (data or {}).get('module_disabled')), (404, 'mcp'))

    def test_the_guide_no_longer_says_the_write_tools_need_the_switch(self):
        guide = (Path(__file__).resolve().parent.parent / 'docs' / 'mcp.md').read_text(encoding='utf-8')
        self.assertNotIn('They share one switch with the hosted endpoint', guide)
        self.assertNotIn('The write tools share the **MCP endpoint** switch', guide)


if __name__ == '__main__':
    unittest.main()
