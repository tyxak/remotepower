"""8.0.4 interface fixes, second round, each run under node with a stub page.

* a Windows or macOS host's drawer offered Helm releases, spoke of nftables where its firewall state is Windows' own, and offered
  the ufw/firewalld rule dialog;
* the SNMP section said "not configured or unreachable" and offered the OID browser while polling was switched off;
* the network map put every host of a type on one line, on top of each other on a phone;
* the drawer's CVE list showed about nineteen rows, and "Recently dispatched" could not be sorted.
"""
import json
import shutil
import subprocess
import unittest
from pathlib import Path

_STATIC = Path(__file__).parent.parent / 'server' / 'html' / 'static'
APP = (_STATIC / 'js' / 'app.js').read_text()
NETWORK = (_STATIC / 'js' / 'app-network.js').read_text()
CSS = (_STATIC / 'css' / 'styles.css').read_text()


def _between(src, start, end):
    i = src.index(start)
    return src[i:src.index(end, i + len(start))]


def _function(src, head):
    return _between(src, head, '\n}\n') + '\n}\n'


_STUBS = r"""
const escHtml = s => String(s).replace(/[&<>"]/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const escAttr = escHtml;
const timeAgoHtml = t => 'ago';
const _icon = () => '';
"""


@unittest.skipUnless(shutil.which('node'), 'needs node')
class _Node(unittest.TestCase):

    def run_js(self, code):
        p = subprocess.run(['node', '-e', _STUBS + code], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.loads(p.stdout)


class TestWindowsAndMacDrawer(_Node):

    def sections(self, device):
        table = _between(APP, 'const _AUDIT_SECTIONS = [', '\n];') + '\n];\n'
        picked = _between(APP, '  const _linuxAgent = ', '  if (_drawerDeviceData && _drawerDeviceData.agentless) {')
        return self.run_js(f"""
          const _drawerDeviceData = {json.dumps(device)};
          {table}
          {_function(APP, 'function _drawerOsFamily()')}
          {picked}
          console.log(JSON.stringify(sections.map(s => s.key)));
        """)

    def test_helm_is_offered_for_a_linux_agent_only(self):
        self.assertIn('helm', self.sections({'os': 'Debian 12'}))
        for device in ({'os': 'Windows 11 Pro 24H2'}, {'os': 'macOS 15.2'}, {'os': 'UniFi', 'agentless': True}):
            self.assertNotIn('helm', self.sections(device), device)
            self.assertIn('containers', self.sections(device), device)

    def firewall(self, os_name, sysinfo):
        block = _between(APP, "      case 'firewall': {", "\n      case 'packages': {")
        return self.run_js(f"""
          const id = 'h1', _drawerDeviceData = {{os: {json.dumps(os_name)}}};
          const api = async () => ({{sysinfo: {json.dumps(sysinfo)}}});
          const body = {{innerHTML: ''}}, badge = {{textContent: ''}};
          {_function(APP, 'function _drawerOsFamily()')}
          {_function(APP, 'function _osFirewallHtml(fam, si)')}
          async function draw() {{          // a case that finds nothing returns early
            switch ('firewall') {{
            {block}
            }}
          }}
          draw().then(() => console.log(JSON.stringify({{html: body.innerHTML, badge: badge.textContent}})));
        """)

    def test_windows_shows_its_profiles(self):
        r = self.firewall('Windows 11', {'win_posture': {'firewall': [{'name': 'Domain', 'enabled': True},
                                                                     {'name': '<b>', 'enabled': False}]}})
        self.assertIn('Domain', r['html'])
        self.assertIn('&lt;b&gt;', r['html'])
        self.assertEqual(r['badge'], 'partly active')
        self.assertNotIn('nftables', r['html'])

    def test_mac_shows_its_one_switch(self):
        r = self.firewall('macOS 15.2', {'mac_posture': {'firewall': False}})
        self.assertIn('Application firewall', r['html'])
        self.assertEqual(r['badge'], 'inactive')

    def test_nothing_reported_does_not_speak_of_linux_tools(self):
        r = self.firewall('Windows 11', {})
        self.assertNotIn('nftables', r['html'])
        self.assertEqual(r['badge'], 'none')
        self.assertIn('nftables', self.firewall('Debian', {})['html'])

    def test_the_rule_dialog_is_not_offered_where_there_is_no_ufw(self):
        line = _between(APP, "    ['shield',    'Firewall',", '\n')
        self.assertIn('agentless || !!_drawerOsFamily()', line)

    def snmp_off(self, agentless, off=True):
        block = _between(APP, '        if (_deepFailed) {\n', '        if (!data || data.error) {')
        return self.run_js(f"""
          const _drawerDeviceData = {{agentless: {json.dumps(agentless)}}}, _snmpOff = {json.dumps(off)}, _deepFailed = true;
          const trapsHtml = '', _walkPresets = [];
          const body = {{innerHTML: ''}}, badge = {{textContent: ''}};
          const _snmpWalkPanelHtml = () => '<div id="walk"></div>', _wireSnmpWalkPresets = () => {{}};
          (function () {{
            {block}
          }})();
          console.log(JSON.stringify(body.innerHTML));
        """)

    def test_snmp_switched_off_says_so_and_offers_no_walk(self):
        agentless = self.snmp_off(True)
        self.assertIn('Turn it on under', agentless)
        self.assertNotIn('id="walk"', agentless)
        self.assertIn('for hosts without an agent', self.snmp_off(False))
        failing = self.snmp_off(True, off=False)      # polling on and not answering: the browser stays
        self.assertIn('not configured or unreachable', failing)
        self.assertIn('id="walk"', failing)


class TestRowsAndSorting(_Node):

    def test_the_cve_list_is_capped(self):
        block = _between(APP, "      case 'cve': {", "\n      case 'integrations': {")
        self.assertIn("(capped(['critical','high','medium','low']", block)
        line = _between(block, '        const capped = h => ', '\n')
        r = self.run_js(line + "\nconsole.log(JSON.stringify([capped('x'), capped('')]));")
        self.assertEqual(r, ['<div class="audit-scroll drawer-cve-list">x</div>', ''])
        self.assertIn('.audit-scroll.drawer-cve-list { max-height: 285px }', CSS)

    def test_recently_dispatched_is_sorted_before_it_is_paged(self):
        fn = _function(APP, 'function _renderCommandQueue()')
        recent = [{'ts': i, 'device_name': f'h{99 - i:02d}', 'actor': 'a', 'command': 'c'} for i in range(60)]
        r = self.run_js(f"""
          const out = {{innerHTML: ''}};
          const document = {{getElementById: id => id === 'cmdqueue-body' ? out : {{value: ''}}}};
          const wired = [];
          const tableCtl = {{wireSortOnly: (...a) => wired.push(a[0]), sortRows: (name, rows, cols) =>
            name === 'cmdq_recent' ? rows.slice().sort((a, b) => cols(a).host < cols(b).host ? -1 : 1) : rows}};
          const _CMDQ_PAGE = 25; let _cmdqPendingShown = 25, _cmdqRecentShown = 50;
          const _cmdqResp = {{devices: [], recent: {json.dumps(recent)}}};
          {fn}
          _renderCommandQueue();
          console.log(JSON.stringify({{html: out.innerHTML, wired}}));
        """)
        self.assertIn('cmdq-recent-thead', r['wired'])
        for col in ('when', 'host', 'actor', 'command'):
            self.assertIn(f'data-col="{col}"', r['html'])
        self.assertIn('>h40<', r['html'])          # the lowest name of all sixty is on the first page
        self.assertNotIn('>h99<', r['html'])


class TestNetworkMapRows(_Node):

    def slots(self, count, width):
        head = _between(NETWORK, 'const _NETMAP_SLOT = ', '\n') + '\n'
        return self.run_js(head + _function(NETWORK, 'function _netmapRowSlots(count, w)')
                           + f'console.log(JSON.stringify(_netmapRowSlots({count}, {width})));')

    def test_a_wide_map_keeps_one_row(self):
        r = self.slots(3, 1200)
        self.assertEqual([(p['x'], p['dy']) for p in r], [(300, 0), (600, 0), (900, 0)])

    def test_a_phone_wraps_and_no_two_stand_closer_than_a_name(self):
        r = self.slots(17, 322)
        self.assertEqual(len(r), 17)
        for i, a in enumerate(r):
            self.assertTrue(0 < a['x'] < 322, a)
            for b in r[i + 1:]:
                self.assertTrue(a['dy'] != b['dy'] or abs(a['x'] - b['x']) >= 118, (a, b))


if __name__ == '__main__':
    unittest.main()
