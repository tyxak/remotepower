"""8.0.4, client halves of server changes, each run under node with a stub page.

* replacing the signing key needs the password in the body, or the server refuses (403);
* Fleet Query's Detection criterion also matches AI hunt findings, and was hidden when only the hunt was on;
* the certificate detail listed every subject name of a certificate with no cap.
"""
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

_HTML = Path(__file__).parent.parent / 'server' / 'html'
APP = (_HTML / 'static' / 'js' / 'app.js').read_text()
NETWORK = (_HTML / 'static' / 'js' / 'app-network.js').read_text()
I18N = (_HTML / 'static' / 'js' / 'i18n.js').read_text()
INDEX = (_HTML / 'index.html').read_text()


def _function(src, head):
    i = src.index(head)
    return src[i:src.index('\n}\n', i)] + '\n}\n'


@unittest.skipUnless(shutil.which('node'), 'needs node')
class _Node(unittest.TestCase):

    def run_js(self, code):
        p = subprocess.run(['node', '-e', code], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        return json.loads(p.stdout)


class TestSigningPassword(_Node):

    def generate(self, force, typed):
        return self.run_js(f"""
          const sent = [], asked = [];
          const uiConfirm = async () => true;
          const uiPrompt = async o => {{ asked.push(o.type); return {json.dumps(typed)}; }};
          const api = async (m, path, body) => {{ sent.push(body); return {{ok: true}}; }};
          const document = {{getElementById: () => null}}, toast = () => {{}}, failToast = () => {{}}, loadSigning = () => {{}};
          {_function(APP, 'async function signingGenerate(force)')}
          signingGenerate({json.dumps(force)}).then(() => console.log(JSON.stringify({{sent, asked}})));
        """)

    def test_a_replacement_sends_the_password(self):
        r = self.generate('force', 'hunter2')
        self.assertEqual(r, {'sent': [{'force': True, 'password': 'hunter2'}], 'asked': ['password']})

    def test_cancel_sends_nothing_and_an_empty_box_is_sent(self):
        self.assertEqual(self.generate('force', None)['sent'], [])
        # an identity-provider account has no password; the server exempts it
        self.assertEqual(self.generate('force', '')['sent'], [{'force': True, 'password': ''}])

    def test_a_first_key_asks_for_nothing(self):
        self.assertEqual(self.generate(None, 'x'), {'sent': [{}], 'asked': []})


class TestDetectionCriterionWithTheHunt(_Node):

    def shown(self, detections, hunt):
        return self.run_js(f"""
          const cls = new Set(['d-none']);
          const field = {{dataset: {{module: 'detections', orHunt: '1'}},
                          classList: {{toggle: (c, on) => on ? cls.add(c) : cls.delete(c)}}}};
          const window = {{_modules: {{detections: {json.dumps(detections)}}}}};
          const document = {{querySelectorAll: () => [field], querySelector: () => null}};
          const asked = [];
          const api = async (m, path) => {{ asked.push(path); return {{enabled: {json.dumps(hunt)}}}; }};
          {_function(APP, 'function _applyModuleElementGates(modules)')}
          {_function(APP, 'async function _fqShowDetectionForHunt()')}
          _applyModuleElementGates(window._modules);
          _fqShowDetectionForHunt().then(() => {{
            _applyModuleElementGates(window._modules);   // a later refresh must not hide it again
            console.log(JSON.stringify({{shown: !cls.has('d-none'), asked}}));
          }});
        """)

    def test_either_one_shows_the_field(self):
        self.assertEqual(self.shown(False, True), {'shown': True, 'asked': ['/ai-hunt']})
        self.assertFalse(self.shown(False, False)['shown'])
        self.assertEqual(self.shown(True, False), {'shown': True, 'asked': []})

    def test_the_field_is_marked_and_the_page_asks(self):
        self.assertRegex(INDEX, r'data-or-hunt="1" data-module="detections"><label class="form-label">Detection<')
        self.assertIn('_fqShowDetectionForHunt();', _function(APP, 'async function loadFleetQuery()'))


class TestCveAlertEvidence(_Node):

    def test_findings_are_named_and_a_log_line_is_as_it_was(self):
        r = self.run_js(f"""
          {_function((_HTML / 'static' / 'js' / 'app-alerts.js').read_text(), 'function _alertSampleLine(a)')}
          console.log(JSON.stringify([
            _alertSampleLine({{payload: {{sample: [{{id: 'CVE-2024-1', pkg: 'openssl', sev: 'high'}}, {{id: 'CVE-2024-2'}}]}}}}),
            _alertSampleLine({{payload: {{sample: ['Failed password for root', 'x']}}}})]));
        """)
        self.assertEqual(r, ['CVE-2024-1 openssl, CVE-2024-2', 'Failed password for root'])


class TestPhoneLayout(unittest.TestCase):
    CSS = (_HTML / 'static' / 'css' / 'styles.css').read_text()

    def test_the_closed_sidebar_leaves_the_page_in_arabic(self):
        self.assertIn('[dir="rtl"] .sidebar { transform: translateX(100%); }', self.CSS)
        self.assertIn('[dir="rtl"] body.mobile-nav-open .sidebar { transform: translateX(0); }', self.CSS)

    def test_the_drawer_title_gives_way_to_its_buttons(self):
        self.assertIn('.drawer-header > div:first-child { min-width: 0; overflow-wrap: anywhere; }', self.CSS)
        self.assertIn('.drawer-header > .btn-icon { flex-shrink: 0; }', self.CSS)

    def test_the_load_bar_is_shorter_on_a_phone(self):
        self.assertIn('@media (max-width: 600px) { .perf-bar { width: 64px; } }', self.CSS)


class TestNewStringsAndCaps(unittest.TestCase):

    def test_every_new_string_has_six_languages(self):
        for s in ('password required to replace the signing key', 'Regenerate signing key',
                  'Enter your admin password to replace the signing key.', 'SNMP polling is off for this host.',
                  'Turn it on under Actions & settings.', 'It is set up for hosts without an agent.',
                  'This host has not reported its firewall state yet. The agent sends it with its full report, about every ten minutes.',
                  'Application firewall', 'partly active', 'inactive'):
            row = re.search(r'^    "' + re.escape(s) + r'": \{(.*)\},$', I18N, re.M)
            self.assertIsNotNone(row, s)
            self.assertEqual(sorted(re.findall(r'"(zh|hi|es|ar|de|fr)":', row.group(1))), ['ar', 'de', 'es', 'fr', 'hi', 'zh'], s)

    def test_the_certificate_names_scroll(self):
        self.assertIn('<div class="c-muted">SAN</div><div class="scroll-cap-sm">${sans}</div>', NETWORK)
        acme = (_HTML / 'static' / 'js' / 'app-dns.js').read_text()
        self.assertRegex(acme, r'<div class="isl-680 scroll-cap-sm">\s*\$\{c\.alt_names\.map')


if __name__ == '__main__':
    unittest.main()
