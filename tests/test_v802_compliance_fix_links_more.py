#!/usr/bin/env python3
"""8.0.2: the firewall, sshd and anti-malware controls of the compliance report link to the page that shows the problem.

A failing control offers "Fix →" when the report row carries a topic and the page maps that topic to a page (`compliance._TOPICS`, `_COMPLIANCE_FIX_PAGE` in app.js). Four controls had no
topic: the host firewall, sshd, anti-malware and disk encryption. The Security Advisory lists the first three (a host with no active firewall, a root login or a password on sshd, an
active malware detection or a scanner that is not watching), so they link to it, the way the end-of-life controls do. Disk encryption has none, on purpose: the advisory lists a Linux
disk without LUKS only behind the opt-in of its Checks row while the control reads the answer without it, so a link would land where a Linux host is not listed.

Each topic is held three ways: the server names it, the page maps it to a page that exists, and the Advisory, built from a host in exactly the state the control fails on, lists a finding.
"""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'server' / 'cgi-bin'))
import advisory  # noqa: E402
import compliance  # noqa: E402

APP = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
HTML = (ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')

NEW = {'firewall': compliance._traffic_restrict_control, 'sshd': compliance._remote_access_control, 'av': compliance._av_control}


def _fix_map():
    i = APP.index('const _COMPLIANCE_FIX_PAGE')
    return dict(re.findall(r"\b([a-z0-9_]+):\s*'([a-z0-9]+)'", APP[i:APP.index('\n};', i)]))


class TestTheTopicsAreNamedAndMapped(unittest.TestCase):
    def test_the_server_names_a_topic_for_each(self):
        for topic, fn in NEW.items():
            self.assertEqual(compliance._TOPICS.get(fn), topic, fn.__name__)

    def test_the_page_maps_each_topic_to_the_advisory_and_the_advisory_exists(self):
        fx = _fix_map()
        for topic in NEW:
            self.assertEqual(fx.get(topic), 'advisory', topic)
        self.assertIn('id="page-advisory"', HTML)

    def test_disk_encryption_has_no_link_and_the_reason_is_written_next_to_the_map(self):
        self.assertIsNone(compliance._TOPICS.get(compliance._encryption_at_rest_control))
        self.assertIn('Disk encryption has no entry on purpose', APP)

    def test_a_failing_row_of_the_report_carries_the_topic(self):
        rep = compliance.build_report({'devices': 1, 'firewall_off': ['web01'], 'firewall_data_devices': 1, 'ssh_weak': ['web01 (root login with a password)'],
                                       'ssh_data_devices': 1, 'av_bad': ['web01'], 'av_data_devices': 1})
        seen = {}
        for d in rep['frameworks'].values():
            for c in d['controls']:
                if c.get('topic') in NEW and c['status'] == compliance.FAIL:
                    seen[c['topic']] = c['id']
        self.assertEqual(sorted(seen), sorted(NEW), 'a failing control of each kind must carry its topic in the report')


class TestTheAdvisoryShowsTheProblemTheControlFailsOn(unittest.TestCase):
    """The reason for a link: where it lands, the same host is listed."""

    @staticmethod
    def _ids(devs, **kw):
        return {f['id'] for f in advisory.build(devs, now=1, **kw)['findings']}

    def test_a_linux_host_with_no_active_firewall(self):
        dev = {'name': 'web01', 'os': 'Debian 12', 'sysinfo': {'firewall': {'backends': [{'name': 'nftables', 'active': False}]}}}
        self.assertIn('exp.firewall', self._ids({'a': dev}))

    def test_a_windows_host_with_the_firewall_off(self):
        dev = {'name': 'win01', 'os': 'Windows 11', 'sysinfo': {'win_posture': {'firewall': [{'name': 'Public', 'enabled': False}]}}}
        self.assertIn('exp.firewall', self._ids({'a': dev}))

    def test_sshd_that_permits_a_root_login(self):
        dev = {'name': 'web01', 'os': 'Debian 12', 'sysinfo': {'ssh_config': {'permit_root_login': 'yes'}}}
        self.assertIn('id.rootssh', self._ids({'a': dev}))

    def test_an_active_detection_and_a_scanner_that_is_not_watching(self):
        dev = {'name': 'win01', 'os': 'Windows 11', 'sysinfo': {}}
        tools = ('clamav', 'rkhunter', 'defender')
        self.assertIn('int.av_infected', self._ids({'a': dev}, av_by_dev={'a': {'defender': {'installed': True, 'realtime_enabled': True, 'infected': 2}}}, av_tools=tools))
        self.assertIn('int.av_realtime', self._ids({'a': dev}, av_by_dev={'a': {'defender': {'installed': True, 'realtime_enabled': False, 'infected': 0}}}, av_tools=tools))

    def test_the_control_that_has_no_link_is_the_one_the_advisory_does_not_always_list(self):
        """The control's own input for a Linux disk: an answer of `encrypted: False`. The advisory lists it only with the opt-in on."""
        dev = {'name': 'web01', 'os': 'Debian 12', 'sysinfo': {'disk_encryption': {'encrypted': False}}}
        self.assertNotIn('data.luks', self._ids({'a': dev}))
        self.assertIn('data.luks', self._ids({'a': dev}, disk_encryption_checks=True))


if __name__ == '__main__':
    unittest.main()
