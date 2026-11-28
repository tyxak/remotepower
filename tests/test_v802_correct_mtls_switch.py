#!/usr/bin/env python3
"""8.0.2: agent mutual TLS cannot be required while a Windows or macOS host is enrolled.

With `require_agent_mtls` on, `_agent_mtls_ok` turns away every agent request that has no client certificate nginx verified, and only the Linux agent can present one (`ssl load_cert_chain`
with RP_CLIENT_CERT and RP_CLIENT_KEY; the Windows and macOS agents have no such code). Settings offered the switch to every installation without a word, so one click took every Windows and
macOS host offline with a 403 that no page explained.

The save refuses to turn it on while one of those hosts is enrolled (400, a fixed sentence, `hosts` carries the count). Turning it off, and saving it unchanged, are always allowed, an
agentless host (SNMP, SSH) makes no agent request and is not counted, and a host that reports no operating system reads as Linux like everywhere else (`_device_os_family`).
"""
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-mtls-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from i18n_engine import LANGS, dict_rows  # noqa: E402
from request_harness import RequestCase  # noqa: E402
from server_messages import census  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
REFUSAL = 'Mutual TLS cannot be required while Windows or macOS hosts are enrolled: their agents cannot present a client certificate'
HINT = 'Only the Linux agent can present a client certificate, so this cannot be turned on while Windows or macOS hosts are enrolled.'


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


class TestTheSwitch(RequestCase):

    def fleet(self, **os_of):
        now = int(time.time())
        hosts = {'lin1': {'id': 'lin1', 'name': 'web01', 'os': 'Ubuntu 24.04', 'token': 't', 'last_seen': now}}
        for hid, spec in os_of.items():
            row = {'id': hid, 'name': hid, 'token': 't', 'last_seen': now}
            row.update(spec if isinstance(spec, dict) else {'os': spec})
            hosts[hid] = row
        self.put(devices=hosts)

    def save(self, on):
        return self.request('/api/config', 'POST', body={'require_agent_mtls': on})

    def stored(self):
        self.api._LOAD_CACHE.clear()
        return bool((self.api.load(self.api.CONFIG_FILE) or {}).get('require_agent_mtls'))

    def test_a_windows_host_stops_the_switch_and_the_answer_counts_them(self):
        self.fleet(win1='Windows 11 (Build 22631)', win2='Windows Server 2022')
        status, body = self.save(True)
        self.assertEqual(status, 400, body)
        self.assertEqual(body['error'], REFUSAL)
        self.assertEqual((body['hosts'], body['field']), (2, 'require_agent_mtls'))
        self.assertFalse(self.stored(), 'the setting did not change')

    def test_a_macos_host_stops_it_too(self):
        self.fleet(mac1='macOS 14.5 (23F79)')
        self.assertEqual(self.save(True)[0], 400)
        self.assertFalse(self.stored())

    def test_a_fleet_of_linux_hosts_can_turn_it_on_and_off(self):
        self.fleet(lin2='Debian 12', unknown={'os': ''})
        status, body = self.save(True)
        self.assertEqual(status, 200, body)
        self.assertTrue(self.stored())
        self.assertEqual(self.save(False)[0], 200)
        self.assertFalse(self.stored())

    def test_an_agentless_host_makes_no_agent_request_and_is_not_counted(self):
        self.fleet(sw1={'os': 'Windows Server 2019', 'agentless': True})
        self.assertEqual(self.save(True)[0], 200)
        self.assertTrue(self.stored())

    def test_turning_it_off_is_always_allowed(self):
        self.fleet(win1='Windows 11')
        self.put(devices=self.api.load(self.api.DEVICES_FILE), require_agent_mtls=True)
        self.assertTrue(self.stored())
        self.assertEqual(self.save(False)[0], 200)
        self.assertFalse(self.stored())

    def test_saving_it_unchanged_is_not_a_new_refusal(self):
        """An install that turned it on before a Windows host came keeps saving its other settings (the page posts the checkbox every time)."""
        self.fleet(win1='Windows 11')
        self.put(devices=self.api.load(self.api.DEVICES_FILE), require_agent_mtls=True)
        self.assertEqual(self.save(True)[0], 200)
        self.assertTrue(self.stored())

    def test_a_save_that_leaves_the_switch_alone_is_not_asked(self):
        self.fleet(win1='Windows 11')
        status, body = self.request('/api/config', 'POST', body={'trust_proxy': False})
        self.assertEqual(status, 200, body)
        self.assertFalse(self.stored())


class TestTheWordsAreSaid(unittest.TestCase):

    def test_the_gate_sees_the_refusal_as_a_literal_and_it_has_six_languages(self):
        self.assertIn(REFUSAL, {m for (_f, _l, _s, m) in census()})
        rows = dict_rows()
        for s in (REFUSAL, HINT):
            self.assertEqual(sorted(set(LANGS) - rows.get(s, set())), [], s)

    def test_the_page_says_it_next_to_the_switch(self):
        html = (ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
        i = html.index('id="cfg-require-agent-mtls"')
        self.assertIn(HINT, html[max(0, i - 2500):i])

    def test_the_guides_say_it(self):
        for name in ('admin-guide.md', 'security.md', 'threat-model.md'):
            text = ' '.join((ROOT / 'docs' / name).read_text(encoding='utf-8').split())
            self.assertIn('the switch refuses to turn on while a Windows or macOS host is enrolled', text, name)
        features = (ROOT / 'docs' / 'features.md').read_text(encoding='utf-8')
        self.assertIn('the switch refuses to turn on while one of those hosts is enrolled', features)
        self.assertNotIn('so enforcing it turns their requests away', features)


if __name__ == '__main__':
    unittest.main()
