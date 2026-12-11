"""8.0.4 interface fixes, each run under node with a stub page.

* the host drawer's Fleet events listed the whole fleet's events as the host's own (the server reads no device_id);
* the drawer's Metrics card showed the load average as a percentage;
* the names of the pending upgrades, and the OpenSSH version and X11 setting, reached the browser and were not shown;
* the Command Queue drew one card with its own table per host, 25 hosts high;
* a phone cut the public IP address off after the third number.
"""
import json
import shutil
import subprocess
import unittest
from pathlib import Path

_STATIC = Path(__file__).parent.parent / 'server' / 'html' / 'static'
APP = (_STATIC / 'js' / 'app.js').read_text()
NETWORK = (_STATIC / 'js' / 'app-network.js').read_text()
AIHUNT = (_STATIC / 'js' / 'app-aihunt.js').read_text()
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
const EVENT_CLASS = {};
"""


@unittest.skipUnless(shutil.which('node'), 'needs node')
class TestDrawerAndQueue(unittest.TestCase):

    def run_js(self, code):
        p = subprocess.run(['node', '-e', _STUBS + code], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.loads(p.stdout)

    def drawer_case(self, key, next_marker, answer):
        block = _between(APP, f"      case '{key}': {{", next_marker)
        return self.run_js(f"""
          const id = 'h1';
          const asked = [];
          const api = async (m, path) => {{ asked.push(path); return {json.dumps(answer)}; }};
          const body = {{innerHTML: ''}}, badge = {{textContent: ''}};
          async function draw() {{          // a case that finds nothing returns early
            switch ('{key}') {{
            {block}
            }}
          }}
          draw().then(() => console.log(JSON.stringify({{html: body.innerHTML, badge: badge.textContent, asked}})));
        """)

    def test_fleet_events_keeps_only_this_host(self):
        answer = [{'event': 'monitor_down', 'ts': 1, 'payload': {}},
                  {'event': 'device_offline', 'ts': 1, 'payload': {'device_id': 'other'}},
                  {'event': 'reboot_required', 'ts': 1, 'payload': {'device_id': 'h1'}}]
        r = self.drawer_case('events', '\n      // v7.1.0: who is attacking', answer)
        self.assertEqual(r['badge'], '1')
        self.assertIn('reboot required', r['html'])
        self.assertNotIn('monitor down', r['html'])
        self.assertNotIn('device offline', r['html'])
        self.assertIn('limit=1000', r['asked'][0])    # the host's entries are picked from the whole log

    def test_fleet_events_with_none_for_this_host_says_so(self):
        r = self.drawer_case('events', '\n      // v7.1.0: who is attacking',
                             [{'event': 'monitor_down', 'ts': 1, 'payload': {}}])
        self.assertIn('No fleet events for this host', r['html'])

    def test_load_average_is_not_a_percentage(self):
        answer = [{'id': 'h1', 'sysinfo': {'cpu_percent': 14.7, 'loadavg_1m': 0.29}, 'metric_state': {'cpu:': 'critical'}}]
        r = self.drawer_case('metrics', "\n      case 'snmp'", answer)
        self.assertIn('>14.7%<', r['html'])
        self.assertIn('>0.29<', r['html'])
        self.assertNotIn('0.3%', r['html'])
        self.assertEqual(r['html'].count('c-red'), 1)  # the CPU line, not the load average

    def packages_card(self, packages):
        block = _between(APP, "      case 'packages': {", '\n      // What this agent can see on its host.')
        return self.run_js(f"""
          const id = 'h1', _drawerDeviceData = {{os: 'Debian'}}, _drawerDeviceName = 'a';
          const api = async () => ({{sysinfo: {{packages: {json.dumps(packages)}}}}});
          const _pkgRefreshPill = () => '', _wuSearchLine = () => '', _icon = () => '';
          const body = {{innerHTML: ''}}, badge = {{textContent: ''}};
          async function draw() {{
            switch ('packages') {{
            {block}
            }}
          }}
          draw().then(() => console.log(JSON.stringify(body.innerHTML)));
        """)

    def test_pending_package_names_are_listed(self):
        r = self.packages_card({'upgradable': 5, 'upgradable_names': ['libc6', '<img>']})
        self.assertIn('libc6', r)
        self.assertIn('&lt;img&gt;', r)
        self.assertIn('>+3<', r)
        self.assertIn('scroll-cap-sm', r)
        self.assertNotIn('scroll-cap-sm', self.packages_card({'upgradable': 0}))

    def test_ssh_pill_carries_version_and_x11(self):
        block = _between(APP, "          ['SSH access', si.ssh_config", "          ['ECC memory'")
        r = self.run_js(f"""
          const si = {{ssh_config: {{permit_root_login: 'no', x11_forwarding: 'yes', openssh_version: '9.6p1'}}}};
          const pills = [{block}];
          console.log(JSON.stringify(pills[0][1]));
        """)
        self.assertEqual(r, 'root login: no · X11 forwarding: yes · OpenSSH 9.6p1')

    def test_command_queue_is_one_capped_table(self):
        fn = _function(APP, 'function _renderCommandQueue()')
        devices = [{'device_id': f'h{i}', 'name': f'host{i}', 'online': False, 'count': 1,
                    'commands': [{'index': 0, 'kind': 'exec', 'summary': f'cmd{i}'}]} for i in range(20)]
        r = self.run_js(f"""
          const out = {{innerHTML: ''}};
          const document = {{getElementById: id => id === 'cmdqueue-body' ? out : {{value: ''}}}};
          const wired = [];
          const tableCtl = {{sortRows: (n, rows) => rows, wireSortOnly: (...a) => wired.push(a[0])}};
          const _CMDQ_PAGE = 25; let _cmdqPendingShown = 25, _cmdqRecentShown = 50;
          const _cmdqResp = {{devices: {json.dumps(devices)}, recent: []}};
          {fn}
          _renderCommandQueue();
          console.log(JSON.stringify({{html: out.innerHTML, wired}}));
        """)
        self.assertEqual(r['html'].count('<table'), 1)
        self.assertIn('audit-scroll', r['html'])
        self.assertNotIn('dash-card', r['html'])
        self.assertEqual(r['html'].count('data-action="cancelQueuedCommand"'), 20)
        self.assertEqual(r['wired'], ['cmdq-pending-thead'])
        for col in ('host', 'type', 'command'):
            self.assertIn(f'data-col="{col}"', r['html'])

    def test_ai_hunt_log_without_counts_prints_no_undefined(self):
        fn = _function(AIHUNT, 'function _ahLogDetail(r)')
        r = self.run_js(fn + "console.log(JSON.stringify(_ahLogDetail({reported: 0})));")
        self.assertNotIn('undefined', r)

    def test_public_address_takes_the_whole_row_on_a_phone(self):
        self.assertIn("stat('Public IP', d.ip || '—').classList.add('stat-address')", NETWORK)
        phone = CSS[CSS.index('.stat-card.stat-address { grid-column: 1 / -1; }') - 200:]
        self.assertIn('@media (max-width: 600px)', phone[:300])


if __name__ == '__main__':
    unittest.main()
