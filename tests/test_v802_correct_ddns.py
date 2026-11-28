#!/usr/bin/env python3
"""8.0.2: auto-DDNS changes the record, and the Internet card says "updated" only when it did.

`_run_auto_ddns` copied the A record it found, set the new address under the key `value`, and handed the copy to the provider. Every provider (Cloudflare, DigitalOcean,
Hetzner, deSEC, Porkbun) lists a record with the address under `content` and writes `content` back, so the PUT carried the OLD address, the provider answered success, and the WAN card
said "Dynamic DNS: updated" while the record stayed where it was. The test drives the real function and the real Cloudflare provider with a client that records what is sent.
"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-ddns-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


class _Resp:
    status = 200

    def __init__(self, body):
        self._body = body

    def json(self):
        return self._body


class _Cloudflare:
    """What the provider sees of the network: a zone with one A record, and a record of every call."""
    calls = []
    OLD = '203.0.113.5'

    def __init__(self, base_url, verify_tls=True, timeout=10):
        pass

    def request(self, method, path, headers=None, body=None):
        _Cloudflare.calls.append((method, path, json.loads(body) if body else None))
        if method == 'GET':
            return _Resp({'success': True, 'result': [
                {'id': 'rec1', 'type': 'A', 'name': 'home.example.com', 'content': _Cloudflare.OLD, 'ttl': 1, 'proxied': False},
                {'id': 'rec2', 'type': 'TXT', 'name': 'home.example.com', 'content': 'v=spf1 -all', 'ttl': 1},
            ]})
        return _Resp({'success': True})


CFG = {'ddns': {'provider': 'cloudflare', 'zone': 'zone1', 'zone_name': 'example.com', 'record': 'home.example.com'},
       'acme_dns_credentials': {'dns_cf': {'CF_Token': 'not-a-real-token'}}}


class TestTheRecordIsChanged(RequestCase):

    def setUp(self):
        super().setUp()
        _Cloudflare.calls = []
        self.api._SSRFIntegrationClient = _Cloudflare

    def puts(self):
        return [c for c in _Cloudflare.calls if c[0] == 'PUT']

    def test_the_update_carries_the_new_address(self):
        result = self.api._run_auto_ddns('198.51.100.7', CFG)
        self.assertTrue(result['ok'], result)
        puts = self.puts()
        self.assertEqual(len(puts), 1)
        self.assertEqual(puts[0][1], '/zones/zone1/dns_records/rec1')
        self.assertEqual(puts[0][2]['content'], '198.51.100.7', 'the address the record is given is the new one')
        self.assertEqual((puts[0][2]['type'], puts[0][2]['name']), ('A', 'home.example.com'))

    def test_a_record_that_already_has_the_address_is_left_alone(self):
        result = self.api._run_auto_ddns(_Cloudflare.OLD, CFG)
        self.assertEqual(result['note'], 'record already correct')
        self.assertEqual(self.puts(), [])

    def test_only_the_a_record_is_written(self):
        self.api._run_auto_ddns('198.51.100.7', CFG)
        self.assertEqual([c[1] for c in self.puts()], ['/zones/zone1/dns_records/rec1'], 'the TXT record of the same name is not touched')

    def test_the_answer_names_the_address_it_wrote(self):
        result = self.api._run_auto_ddns('198.51.100.7', CFG)
        self.assertEqual((result['ip'], result['record']), ('198.51.100.7', 'home.example.com'))


class TestTheHintSaysWhereTheTokenIsRead(RequestCase):
    """The hint said the token is read from the vault at ddns/cloudflare and that a sealed vault skips the update. The code reads the stored ACME DNS credentials and,
    when a provider's credentials are only in the vault, answers with an error that the Internet card shows."""

    def test_credentials_that_are_only_in_the_vault_are_refused_with_the_reason(self):
        cfg = {'ddns': CFG['ddns'], 'dns_vault_creds': {'cloudflare': {'sealed': True}}}
        result = self.api._run_auto_ddns('198.51.100.7', cfg)
        self.assertFalse(result['ok'])
        self.assertIn('VAULT', result['error'])
        self.assertIn('ACME', result['error'])

    def test_the_hint_names_the_credentials_the_code_reads(self):
        html = (Path(__file__).resolve().parent.parent / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
        start = html.index('<strong>Dynamic DNS.</strong>')
        hint = html[start:html.index('</p>', start)]
        self.assertNotIn('ddns/cloudflare', html, 'no such vault path is read')
        self.assertIn('ACME → DNS credentials', hint)
        self.assertIn('Credentials that are only in the vault are not used', hint)
        self.assertNotIn('skipped and logged', hint, 'the update is not skipped: the Internet card shows the error')


if __name__ == '__main__':
    unittest.main()
