#!/usr/bin/env python3
"""8.0.2: the Network page does not drop what it was not shown, and its texts say what is so.

  * Edit links under a Scope filter. The dialog lists only the hosts of the scope, and the map hands over only the dependencies on those, so a changed "Depends on" row posted a list without
    the hidden hosts and the server replaced the stored list with it: a dependency on a host of another group was gone. The page names the hosts it showed (`within`), and the server keeps a
    dependency on any host that was not shown. Without `within` the list replaces everything, as before;
  * the Internet (WAN) card and the job check-in card read the error body of a refusal (a user of another tenant gets a 403) as an empty answer and said "Off" and "No check-in jobs yet";
  * three texts: the tunnels empty state talked about WireGuard client configs (the dialog records a link between two hosts on the map), the LAN services empty state said agents report on
    their next heartbeat (an agent looks on its first poll and every 60th), and one node read "1 nodes".
The page parts run the real functions in node with the page stubbed.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-network-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402
from srcpin import js_function  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
NET = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app-network.js').read_text(encoding='utf-8')
CLIENT_DOCKER_DF = (ROOT / 'client' / 'remotepower-agent.py').read_text(encoding='utf-8')
NODE = shutil.which('node')


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


def run_node(code):
    with tempfile.TemporaryDirectory() as tmp:
        f = Path(tmp) / 'run.js'
        f.write_text(code, encoding='utf-8')
        r = subprocess.run([NODE, str(f)], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0, r.stderr
    return json.loads(r.stdout.strip().splitlines()[-1])


class TestTheServerKeepsWhatThePageDidNotShow(RequestCase):

    def setUp(self):
        super().setUp()
        hosts = {i: {'id': i, 'name': i, 'os': 'Debian 12', 'last_seen': 1} for i in ('d1', 'd2', 'd3', 'd4')}
        hosts['d1']['depends_on'] = ['d2', 'd3']
        self.put(devices=hosts)

    def stored(self):
        self.api._LOAD_CACHE.clear()
        return self.api.load(self.api.DEVICES_FILE)['d1']['depends_on']

    def test_a_dependency_on_a_host_that_was_not_shown_is_kept(self):
        # the dialog showed d3 and d4 (a scope filter hid d2); the person unticks d3 and ticks d4
        status, body = self.request('/api/devices/d1/depends-on', 'PUT', body={'depends_on': ['d4'], 'within': ['d3', 'd4']})
        self.assertEqual(status, 200, body)
        self.assertEqual(sorted(self.stored()), ['d2', 'd4'])
        self.assertEqual(sorted(body['depends_on']), ['d2', 'd4'])

    def test_a_dependency_on_a_host_that_was_shown_and_unticked_is_removed(self):
        status, body = self.request('/api/devices/d1/depends-on', 'PUT', body={'depends_on': [], 'within': ['d2', 'd3', 'd4']})
        self.assertEqual(status, 200, body)
        self.assertEqual(self.stored(), [])

    def test_without_within_the_list_replaces_everything_as_before(self):
        status, body = self.request('/api/devices/d1/depends-on', 'PUT', body={'depends_on': ['d4']})
        self.assertEqual(status, 200, body)
        self.assertEqual(self.stored(), ['d4'])

    def test_a_host_cannot_depend_on_itself_and_the_list_is_capped(self):
        status, body = self.request('/api/devices/d1/depends-on', 'PUT', body={'depends_on': ['d1'], 'within': ['d1']})
        self.assertEqual(status, 400, body)
        status, body = self.request('/api/devices/d1/depends-on', 'PUT', body={'depends_on': ['d4'], 'within': 'not a list'})
        self.assertEqual(status, 200, body)
        self.assertEqual(self.stored(), ['d4'], 'a within that is not a list is ignored')


@unittest.skipUnless(NODE, 'node is needed to run the page script')
class TestThePageNamesWhatItShowed(unittest.TestCase):

    def test_the_save_sends_the_hosts_of_the_option_list(self):
        code = r"""
const calls = [];
class Sel { constructor(id, orig, chosen, options) { this.id = id; this.orig = orig; this.selectedOptions = chosen.map(v => ({value: v})); this.options = options.map(v => ({value: v})); }
  getAttribute(n) { return n === 'data-device-id' ? this.id : (n === 'data-original' ? this.orig : ''); } setAttribute() {} }
const sets = {'select.netmap-link-sel': [], 'select.netmap-dep-sel': [new Sel('d1', 'd2,d3', ['d4'], ['d3', 'd4'])]};
const document = { querySelectorAll: (q) => sets[q] || [] };
const toast = () => {}, closeModal = () => {}, loadNetmap = () => {}, plural = (n, a, b) => n + ' ' + (n === 1 ? a : b);
async function api(method, path, body) { calls.push({method, path, body}); return {ok: true}; }
%s
netmapEditSaveAll().then(() => console.log(JSON.stringify(calls)));
""" % ('async ' + js_function(NET, 'netmapEditSaveAll'))
        calls = run_node(code)
        self.assertEqual(len(calls), 1)
        self.assertEqual((calls[0]['method'], calls[0]['path']), ('PUT', '/devices/d1/depends-on'))
        self.assertEqual(calls[0]['body'], {'depends_on': ['d4'], 'within': ['d3', 'd4']})

    def _card(self, fn, element, bad_text, body):
        code = r"""
const el = {textContent: '', innerHTML: '', className: '', appended: [], appendChild(x) { this.appended.push(x); }};
const document = { getElementById: (id) => (id === %(element)s ? el : null), createElement: () => ({appendChild() {}, style: {}, classList: {add() {}}, setAttribute() {}}) };
async function api() { return %(body)s; }
const loadDeadmanSoon = () => {};
%(fn)s
%(name)s().then(() => console.log(JSON.stringify({text: el.textContent, appended: el.appended.length})));
""" % {'element': json.dumps(element), 'body': json.dumps(body), 'fn': 'async ' + js_function(NET, fn), 'name': fn}
        return run_node(code)

    def test_a_refusal_is_not_read_as_off(self):
        out = self._card('loadWan', 'wan-body', 'Could not load WAN status.', {'error': 'forbidden'})
        self.assertEqual(out['text'], 'Could not load WAN status.')
        self.assertEqual(out['appended'], 0, 'no "Off" card was drawn')

    def test_a_refusal_is_not_read_as_no_jobs(self):
        out = self._card('loadDeadman', 'deadman-list', 'Could not load job check-ins.', {'error': 'forbidden'})
        self.assertEqual(out['text'], 'Could not load job check-ins.')
        self.assertEqual(out['appended'], 0, 'no "No check-in jobs yet." line was drawn')

    def test_an_answer_that_says_off_is_still_read_as_off(self):
        out = self._card('loadWan', 'wan-body', '', {'enabled': False})
        self.assertEqual(out['appended'], 1, 'the control: a real "not enabled" answer draws the Off card')


@unittest.skipUnless(NODE, 'node is needed to run the page script')
class TestTheTextsAreTrue(unittest.TestCase):

    def stats(self, nodes, scoped, total):
        m = re.search(r"const scoped = .*?\(scoped \? ' — scoped' : ''\);", NET, re.S)
        self.assertTrue(m, 'the toolbar line was not found')
        code = r"""
const act = {site: %(scoped)s ? 's' : '', group: '', tag: ''};
const data = {total: %(total)s};
const _netmapData = {nodes: new Array(%(nodes)d).fill({}), edges: [], tunnels: []};
const plural = (n, a, b) => n + ' ' + (n === 1 ? a : b);
let out = '';
const document = { getElementById: () => ({ set textContent(v) { out = v; } }) };
function renderNetmap() {}
%(snippet)s
console.log(JSON.stringify(out));
""" % {'scoped': 'true' if scoped else 'false', 'total': json.dumps(total), 'nodes': nodes, 'snippet': m.group(0)}
        return run_node(code)

    def test_one_node_is_one_node(self):
        self.assertTrue(self.stats(1, False, 0).startswith('1 node, '))

    def test_several_nodes_are_nodes_and_a_scope_names_the_total(self):
        self.assertTrue(self.stats(3, False, 0).startswith('3 nodes, '))
        self.assertTrue(self.stats(3, True, 40).startswith('3 of 40 nodes, '))
        self.assertTrue(self.stats(1, True, 40).startswith('1 of 40 nodes, '))
        self.assertTrue(self.stats(1, True, 1).startswith('1 of 1 node, '))
        self.assertTrue(self.stats(3, True, 40).endswith(' — scoped'))

    def test_the_tunnel_dialog_does_not_talk_about_client_configs(self):
        self.assertNotIn('road-warrior', NET)
        self.assertIn('Add a tunnel to record a link between two hosts on the map', NET)

    def test_the_lan_services_text_gives_the_cadence_of_the_agent(self):
        self.assertIn('An agent looks for services on its first poll and on every 60th poll after that', NET)
        self.assertNotIn('Agents report on their next heartbeat, and need avahi-browse', NET)
        self.assertRegex(CLIENT_DOCKER_DF, r'DOCKER_DF_EVERY\s*=\s*60\b')
        self.assertRegex(CLIENT_DOCKER_DF, r'poll_count == 1 or poll_count % DOCKER_DF_EVERY == 0\):\s+try:\s+svcs = get_mdns_services\(\)')


if __name__ == '__main__':
    unittest.main()
