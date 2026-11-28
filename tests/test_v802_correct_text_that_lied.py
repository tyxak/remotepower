#!/usr/bin/env python3
"""8.0.2: pages that said something the code did not do, now say what it does (or the code does what the page says).

  * Thermal: the subtitle said anything at or above 75 C is flagged; the line is the Sensor hot setting, 75 only by default.
  * Wake-on-LAN (Settings): the hint said magic packets go out by UDP broadcast; a host with a recorded IPv4 address gets a directed packet, and only a host without one the broadcast.
  * Install software: the card said it needs the exec permission; the code asks for `packages`.
  * Recent Patch Cmds: the fleet's patch report left `yum` out of the words that make a command a patch command, so a yum host showed fewer commands there than in its own view.
  * The posture report's SLA headline counted a one-shot maintenance window as downtime; the SLA card and the guide leave it out. Both read the same windows now.
  * Release Signing: the page offered "Disable enforcement" (with a password) for a flag that nothing reads: each agent enforces from the release.pub pinned on its own host. The switch is gone.
"""
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-lied-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
HTML = (ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
APP = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
I18N = (ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text(encoding='utf-8')


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


class TestThePagesSayWhatTheCodeDoes(unittest.TestCase):

    def test_the_thermal_subtitle_names_the_setting_and_not_a_fixed_number(self):
        m = re.search(r'<div class="page-subtitle">Hottest hosts across the fleet[^<]*<a href="docs/thermal.md"', HTML)
        self.assertIsNotNone(m)
        self.assertNotIn('anything ≥75', m.group(0))
        self.assertIn('Sensor hot setting', m.group(0))
        self.assertIn('Settings → Alert parameters → Thermal &amp; GPU', m.group(0))

    def test_the_wake_on_lan_hint_says_where_the_packet_goes(self):
        self.assertIn("A magic packet is sent by UDP from the server to the host's recorded IPv4 address, or to the broadcast address below when the host has none.", HTML)
        self.assertNotIn('Magic packets are sent via UDP broadcast from the server.', HTML)

    def test_the_wake_on_lan_target_is_what_the_hint_says(self):
        """The control: the code sends to the host's own IPv4 address first and to the configured broadcast address when there is none."""
        import inspect
        import api
        src = inspect.getsource(api.send_wol) if hasattr(api, 'send_wol') else ''
        if not src:
            src = (ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8')
        self.assertIn("target = device_ip or _v4(cfg.get('wol_broadcast', '')) or '255.255.255.255'", src)

    def test_the_install_card_names_the_permission_the_handler_asks_for(self):
        self.assertIn('Requires the <code>packages</code> permission; honours quarantine and change-windows.', HTML)
        self.assertNotIn('Requires the <code>exec</code> permission; honours quarantine', HTML)
        api_src = (ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8')
        self.assertIn("actor = require_perm('packages', ids)   # install/uninstall/hold is an exec action", api_src)
        self.assertEqual(I18N.count('<code>packages</code> permission; honours quarantine'), 1)
        self.assertEqual(I18N.count('<code>exec</code> permission; honours quarantine'), 0)

    def test_the_checks_filter_names_every_state_it_lists(self):
        """The default option said warn + crit and listed every row that is not ok, unknown ones too (the guide says so). The label says it now."""
        self.assertIn('<option value="notok" selected>Not OK (warn, crit and unknown)</option>', HTML)
        self.assertNotIn('Not OK (warn + crit)', HTML)
        checks = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app-checks.js').read_text(encoding='utf-8')
        self.assertIn("if (statusSel === 'notok') { if (r.status === 'ok') return false; }", checks, 'the filter keeps every status but ok: the label names them')
        self.assertIn('"Not OK (warn, crit and unknown)": {', I18N)

    def test_the_catalog_search_box_does_not_carry_a_count_that_goes_stale(self):
        """It said ~100 while the catalog held 122. A number in a placeholder is wrong the next time a check is added, so it names none."""
        m = re.search(r'id="custom-checks-modal".*?placeholder="(Search[^"]*)"', HTML, re.S)
        self.assertIsNotNone(m)
        self.assertEqual(m.group(1), 'Search the ready-made checks…')
        self.assertNotRegex(m.group(1), r'\d')
        self.assertIn('"Search the ready-made checks…": {', I18N)
        catalog = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app-checks.js').read_text(encoding='utf-8')
        self.assertGreater(len(re.findall(r'^\s{2}\{', catalog.split('const CHECK_CATALOG = [', 1)[1].split('\n];', 1)[0], re.M)), 100, 'the catalog is the thing the box searches')

    def test_the_signing_page_has_no_switch_that_stores_a_flag_nothing_reads(self):
        self.assertNotIn('signingToggle', APP)
        self.assertNotIn('enforcement</button>', APP)
        self.assertNotIn('Disable signing enforcement', APP)
        self.assertIn('data-action="signingSignNow"', APP)
        guide = (ROOT / 'docs' / 'fleet-management.md').read_text(encoding='utf-8')
        self.assertNotIn('Enable/Disable enforcement', guide)

    def test_the_stored_flag_is_still_the_flag_nothing_reads(self):
        """The control of the finding: the only reads of `agent_signing_enabled` are the status answer and the two writers."""
        src = (ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8')
        uses = [ln.strip() for ln in src.splitlines() if 'agent_signing_enabled' in ln]
        self.assertEqual(len(uses), 3, uses)


class TestRecentPatchCommands(RequestCase):

    def setUp(self):
        super().setUp()
        now = int(time.time())
        self.put(devices={'d1': {'id': 'd1', 'name': 'el9', 'os': 'Rocky Linux 9', 'last_seen': now}})
        self.api.save(self.api.CMD_OUTPUT_FILE, {'d1': [
            {'cmd': 'exec:yum install -y nginx', 'ts': now - 60, 'output': 'done', 'rc': 0},    # no apt, dnf, pacman, upgrade or update in it: only `yum` makes it a patch command
            {'cmd': 'exec:echo hello', 'ts': now - 50, 'output': 'hello', 'rc': 0}]})
        self.api.save(self.api.PACKAGES_FILE, {'d1': {'upgradable': 0, 'packages': []}})
        self.api._LOAD_CACHE.clear()

    def test_a_yum_command_is_a_patch_command_in_the_fleet_report_and_in_the_hosts_own_view(self):
        status, data = self.request('/api/patch-report')
        self.assertEqual(status, 200, data)
        entry = next(d for d in data['devices'] if d.get('device_id', d.get('id')) == 'd1' or d.get('name') == 'el9')
        cmds = [c['cmd'] for c in entry['recent_patch_commands']]
        self.assertEqual(cmds, ['exec:yum install -y nginx'])
        status, data = self.request('/api/patch-report/device/d1')
        self.assertEqual(status, 200, data)
        mine = [c['cmd'] for c in data['patch_history']]
        self.assertEqual(mine, ['exec:yum install -y nginx'])

    def test_one_list_of_words_serves_both(self):
        self.assertEqual(self.api._PATCH_CMD_WORDS, ('apt', 'dnf', 'yum', 'pacman', 'upgrade', 'update'))
        src = (ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8')
        self.assertNotIn("for kw in ('apt', 'dnf', 'pacman'", src)


class TestTheSlaHeadlineLeavesTheMaintenanceWindowOut(RequestCase):

    def setUp(self):
        super().setUp()
        self.now = int(time.time())
        self.put(devices={'d1': {'id': 'd1', 'name': 'web01', 'os': 'Debian 12', 'last_seen': self.now, 'monitored': True}})
        t0 = self.now - 5 * 86400
        self.api.save(self.api.UPTIME_FILE, {'d1': {'events': [
            {'ts': self.now - 40 * 86400, 'online': True},
            {'ts': t0, 'online': False},
            {'ts': t0 + 3600, 'online': True}]}})
        self.t0 = t0

    def window(self, start, end):
        iso = lambda ts: time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(ts))        # noqa: E731
        self.api.save(self.api.MAINT_FILE, {'windows': [{'id': 'w1', 'scope': 'device', 'target': 'd1', 'reason': 'kernel update', 'start': iso(start), 'end': iso(end)}]})
        self.api._LOAD_CACHE.clear()

    def headline(self):
        self.api._LOAD_CACHE.clear()
        return self.api._build_fleet_report()['sla']['fleet_uptime_pct']

    def card(self):
        status, data = self.request('/api/fleet/sla', query='days=30')
        self.assertEqual(status, 200, data)
        return data['fleet_uptime_pct']

    def test_downtime_inside_a_one_shot_window_is_not_downtime_in_the_headline(self):
        self.window(self.t0 - 60, self.t0 + 3600 + 60)
        self.assertEqual(self.headline(), 100.0)
        self.assertEqual(self.headline(), self.card(), 'the headline and the SLA card are one number')

    def test_the_same_downtime_with_no_window_is_downtime_in_both(self):
        self.api.save(self.api.MAINT_FILE, {'windows': []})
        self.api._LOAD_CACHE.clear()
        h = self.headline()
        self.assertLess(h, 100.0)
        self.assertEqual(h, self.card())


if __name__ == '__main__':
    unittest.main()
