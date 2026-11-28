#!/usr/bin/env python3
"""8.0.2: three texts and a fetch that did not match what the code does.

* The scan_finding event was labelled "An authorized security scan found a high/critical issue" and the Pentest page said "High/critical findings raise an alert", but a scheduled scan
  that finishes with findings of ANY severity raises it (as an informational alert), and an on-demand scan never does.
* Settings > Tickets > Customer portal said the Portal public URL is "recommended" and that blank means "use the request host". The portal cannot be enabled without it, and the
  request host is never used for a sign-in link.
* The Docker agent fetched the pinned CA from http://host:port/ca.crt, plain HTTP on the TLS port of a server published on a custom port. It asks the server's own address first and the
  plain-HTTP copy on port 80 second, as install-client.sh does.
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-labels-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
I18N = (ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text(encoding='utf-8')
INDEX = (ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
BASH = shutil.which('bash')


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


class TestTheScanAlertIsLabelledForWhatRaisesIt(RequestCase):

    def finish(self, actor, findings):
        self.api.save(self.api.SCANS_FILE, {'s1': {'id': 's1', 'status': 'running', 'claimed_by': 'sat1', 'actor': actor, 'target_device_id': 'd1',
                                                   'target_name': 'web01', 'target': 'web01'}})
        self.api._LOAD_CACHE.clear()
        self.fired.clear()
        ok, code = self.api._apply_scan_results('s1', 'done', findings, '', 'sat1')
        self.assertEqual((ok, code), (True, 200))
        return [(e, p) for e, p in self.fired if e == 'scan_finding']

    def test_a_scheduled_scan_with_only_low_findings_raises_it(self):
        fired = self.finish('schedule:nightly', [{'severity': 'low', 'title': 'Weak setting'}])
        self.assertEqual(len(fired), 1, 'findings of any severity, as the guide says')
        self.assertEqual((fired[0][1]['low'], fired[0][1]['critical'], fired[0][1]['high']), (1, 0, 0))
        self.assertEqual(self.api._alert_severity('scan_finding', fired[0][1]), 'info')

    def test_an_on_demand_scan_and_a_clean_one_do_not(self):
        self.assertEqual(self.finish('alice', [{'severity': 'critical', 'title': 'x'}]), [])
        self.assertEqual(self.finish('schedule:nightly', []), [])

    def test_the_label_and_the_page_say_so(self):
        label = self.api.EVENT_REGISTRY['scan_finding']['label']
        self.assertNotIn('high/critical', label)
        self.assertEqual(label, 'A scheduled security scan finished with findings')
        self.assertIn('"%s"' % label, I18N, 'six languages')
        self.assertNotIn('An authorized security scan found a high/critical issue', I18N)
        self.assertNotIn('High/critical findings raise an alert', INDEX)
        self.assertIn('A finished scan with findings of any severity raises an informational alert.', INDEX)
        self.assertIn('A finished scan with findings of any severity raises an informational alert.', I18N)


class TestThePortalUrlIsRequired(RequestCase):

    def save(self, **body):
        return self.request('/api/config', 'POST', body=body)

    def test_the_portal_cannot_be_enabled_without_the_url(self):
        status, body = self.save(portal_enabled=True)
        self.assertEqual(status, 400)
        self.assertIn('Portal public URL', str(body))

    def test_with_the_url_it_can(self):
        status, body = self.save(portal_enabled=True, portal_base_url='https://portal.example.com/ignored/path')
        self.assertEqual(status, 200, body)
        self.api._LOAD_CACHE.clear()
        self.assertEqual(self.api.load(self.api.CONFIG_FILE).get('portal_base_url'), 'https://portal.example.com', 'only the origin is kept')

    def test_a_value_that_is_not_a_url_clears_it_and_the_portal_stays_off(self):
        status, _body = self.save(portal_enabled=True, portal_base_url='not a url')
        self.assertEqual(status, 400, 'it does not fall back to the request host')

    def test_the_label_and_the_hint_say_required(self):
        i = INDEX.index('id="cfg-portal-base-url"')
        block = INDEX[i - 260:i + 700]
        self.assertIn('(required to enable the portal)', block)
        self.assertNotIn('recommended when the portal is enabled', block)
        self.assertNotIn('Blank = use the request host', block)
        self.assertIn('It is required: the portal cannot be enabled without it', block)
        for text in ('(required to enable the portal)', 'Portal public URL (required to enable the portal)',
                     'It is required: the portal cannot be enabled without it, and a forged Host header cannot point the sign-in link at another origin.'):
            self.assertIn(text, I18N, text)
        self.assertNotIn('Blank = use the request host', I18N)

    def test_the_code_comment_no_longer_promises_a_fallback(self):
        src = (ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8')
        self.assertNotIn('the\n        # magic-link falls back to the request host', src)


@unittest.skipUnless(BASH and shutil.which('openssl'), 'bash and openssl are needed to run the entrypoint function')
class TestTheDockerAgentFetchesThePinnedCaFromTheServer(unittest.TestCase):

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='rp-v802-entry-'))
        self.addCleanup(shutil.rmtree, str(self.tmp), True)
        (self.tmp / 'bin').mkdir()
        (self.tmp / 'etc').mkdir()
        # a real certificate for the fingerprint to be checked against
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(self.tmp / 'k.pem'), '-out', str(self.tmp / 'ca.pem'),
                        '-days', '2', '-subj', '/CN=RemotePower test CA'], check=True, capture_output=True)
        out = subprocess.run(['openssl', 'x509', '-in', str(self.tmp / 'ca.pem'), '-noout', '-fingerprint', '-sha256'], check=True, capture_output=True, text=True).stdout
        self.fp = out.split('=')[1].strip().replace(':', '').lower()
        src = (ROOT / 'docker' / 'agent-entrypoint.sh').read_text(encoding='utf-8')
        m = re.search(r'^install_ca\(\) \{.*?^\}', src, re.M | re.S)
        self.assertTrue(m)
        self.func = m.group(0).replace('/etc/remotepower', str(self.tmp / 'etc'))

    def run_fn(self, server, answers):
        """`answers`: the URLs the stand-in curl serves; every other URL fails. Returns (log text, URLs asked in order)."""
        curl = self.tmp / 'bin' / 'curl'
        curl.write_text('#!/bin/sh\nurl=""; out=""; k=0\nwhile [ $# -gt 0 ]; do case "$1" in -o) out="$2"; shift ;; -*k*) k=1 ;; http*) url="$1" ;; esac; shift; done\n'
                        'echo "$url" >> "%s"\necho "$k" >> "%s"\ncase " %s " in *" $url "*) cat "%s" > "$out"; exit 0 ;; esac\nexit 22\n'
                        % (self.tmp / 'asked', self.tmp / 'kflags', ' '.join(answers), self.tmp / 'ca.pem'))
        curl.chmod(0o755)
        script = 'log() { echo "LOG: $*"; }\nexport RP_SERVER=%s RP_CA_FINGERPRINT=%s\n%s\ninstall_ca; echo "rc=$?"\n' % (server, self.fp, self.func)
        env = dict(os.environ, PATH='%s:%s' % (self.tmp / 'bin', os.environ['PATH']))
        out = subprocess.run([BASH, '-c', script], capture_output=True, text=True, env=env, timeout=60).stdout
        asked = (self.tmp / 'asked').read_text().split() if (self.tmp / 'asked').exists() else []
        return out, asked

    def test_a_server_on_a_custom_port_is_asked_at_its_own_address_first(self):
        out, asked = self.run_fn('https://rp.internal:8460', ['https://rp.internal:8460/ca.crt'])
        self.assertEqual(asked[0], 'https://rp.internal:8460/ca.crt', 'it asked http://rp.internal:8460/ca.crt, plain HTTP on the TLS port')
        self.assertIn('CA verified + installed', out)
        self.assertTrue((self.tmp / 'etc' / 'ca.crt').is_file())

    def test_the_plain_http_copy_on_port_80_is_the_fallback_with_the_port_cut_off(self):
        out, asked = self.run_fn('https://rp.internal:8460', ['http://rp.internal/ca.crt'])
        self.assertEqual(asked, ['https://rp.internal:8460/ca.crt', 'http://rp.internal/ca.crt'])
        self.assertEqual((self.tmp / 'kflags').read_text().split(), ['1', '0'], 'the first fetch does not check the certificate (the pin authenticates the bytes); the plain-HTTP one has nothing to check')
        self.assertIn('CA verified + installed', out)

    def test_a_server_given_without_a_scheme_is_https(self):
        out, asked = self.run_fn('rp.internal:8460', ['https://rp.internal:8460/ca.crt'])
        self.assertEqual(asked[0], 'https://rp.internal:8460/ca.crt')
        self.assertIn('CA verified + installed', out)

    def test_a_server_url_with_a_path_is_cut_to_its_origin(self):
        _out, asked = self.run_fn('https://rp.internal:8460/some/path/', ['https://rp.internal:8460/ca.crt'])
        self.assertEqual(asked[0], 'https://rp.internal:8460/ca.crt')

    def test_when_neither_answers_it_says_so_and_installs_nothing(self):
        out, asked = self.run_fn('https://rp.internal:8460', [])
        self.assertEqual(len(asked), 2)
        self.assertIn('ERROR: could not fetch CA from https://rp.internal:8460/ca.crt or http://rp.internal/ca.crt', out)
        self.assertFalse((self.tmp / 'etc' / 'ca.crt').exists())

    def test_a_wrong_fingerprint_is_still_refused(self):
        self.fp = 'ab' * 32
        out, _asked = self.run_fn('https://rp.internal:8460', ['https://rp.internal:8460/ca.crt'])
        self.assertIn('CA fingerprint mismatch', out)
        self.assertFalse((self.tmp / 'etc' / 'ca.crt').exists())

    def test_the_guide_says_where_it_is_fetched_from(self):
        text = (ROOT / 'docs' / 'docker-agent.md').read_text(encoding='utf-8')
        self.assertIn("from the server's own address (the port in `RP_SERVER` included), then from plain HTTP on port 80", text)


if __name__ == '__main__':
    unittest.main()
