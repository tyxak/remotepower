#!/usr/bin/env python3
"""8.0.2 (G20): the Application CVEs section of the host drawer, measured in a real browser.

The page tests run the script under node against answers of the real shape. Only a browser says that the section renders for a Windows host and for no other, fits at three widths
in English, German and Arabic (right to left), reads in the dictionary's language, can be reached by keyboard with a visible focus ring, writes what a host called its programs as
text and not as markup, and makes no failed request and no console error while it does so.

The stack is the real one (gunicorn and the wsgi app behind the harness) on a data directory that this module fills before the stack starts: a Windows host whose result was worked out
by the real evaluator from a list and an answer of the NVD (synthetic records, ids CVE-2099-nnnn), a Windows host with a list and no result yet, and a Linux host.

Self-skips without playwright, chromium and gunicorn like its siblings, and fails instead of skipping when RP_BROWSER_REQUIRE is set. The name of this file holds `e2e`, so
`make test-fast` leaves it out and the serial gate runs it.
"""
import re
import sys
import time
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

import browser_required  # noqa: E402
import winapp_cve as W  # noqa: E402
from e2e_harness import SKIP_REASON, browser_available  # noqa: E402
from test_v802_winapp_cve_page import SENTENCES  # noqa: E402
from test_win_security_e2e import LANGS, WIDTHS, _Rendered  # noqa: E402

_GATE = browser_available() or browser_required.required()

SAME_AS_KEY = {('CVEs', 'de')}          # the German word is the abbreviation itself, which is how the dictionary has had it; the page test holds that the entry is there
EVIL = '<img src=x onerror=__pwned=1>'          # 29 characters: the brackets of a name hold up to 30, so a name of the catalog can carry it
NOW = 0     # taken in setUpModule, when the tests start: a clock read at import is up to an hour old when discover gets to this module


def setUpModule():
    global NOW
    NOW = int(time.time())


def _nvd_record(vendor, product, ident, severity, fixed):
    return {'id': ident, 'vulnStatus': 'Analyzed', 'metrics': {'cvssMetricV31': [{'type': 'Primary', 'cvssData': {'baseSeverity': severity}}]},
            'configurations': [{'nodes': [{'operator': 'OR', 'negate': False, 'cpeMatch': [
                {'vulnerable': True, 'criteria': f'cpe:2.3:a:{vendor}:{product}:*:*:*:*:*:*:*:*', 'versionEndExcluding': fixed}]}]}]}


def _result():
    """What the sweep stores for the Windows host: the real evaluator over a list of four programs and the answer of the NVD for two of them."""
    rows = [{'name': '7-Zip 23.01 (x64)', 'version': '23.01', 'arch': 'x64', 'manager': 'windows', 'publisher': 'Igor Pavlov'},
            {'name': f'7-Zip 19.00 ({EVIL})', 'version': '19.00', 'arch': 'x86', 'manager': 'windows'},
            {'name': 'Google Chrome', 'version': 'Beta 3', 'arch': 'x64', 'manager': 'windows'},
            {'name': 'WinSCP 6.3.5', 'version': '6.3.5', 'arch': 'x86', 'manager': 'windows'},
            {'name': 'Contoso Tool', 'version': '1.0', 'arch': 'x64', 'manager': 'windows'}]
    feeds = {'7-zip:7-zip': {'fetched_at': NOW - 7200, 'tried_at': NOW - 7200, 'error': '', 'total': 3, 'cves': [
        W.reduce_cve(_nvd_record('7-zip', '7-zip', 'CVE-2099-2001', 'CRITICAL', '24.07'), '7-zip', '7-zip'),
        W.reduce_cve(_nvd_record('7-zip', '7-zip', 'CVE-2099-2002', 'LOW', '23.00'), '7-zip', '7-zip'),
        W.reduce_cve(_nvd_record('7-zip', '7-zip', 'CVE-2099-2003', 'HIGH', '20.0'), '7-zip', '7-zip')]}}
    res = W.evaluate_host(rows, feeds)
    res.update(at=NOW - 600, stamp='e2e', name='winhost', cut=True, feed_at=NOW - 7200)
    # the record the 7-Zip entry cannot match: a condition the check does not read
    res['left_out'] = {'conditional': 2, 'unversioned': 1, 'unreadable': 0}
    return res


@unittest.skipUnless(_GATE, SKIP_REASON)
class TestTheSection(_Rendered):
    HOSTS = {'winhost': {'os': 'Windows 11 Pro', 'token': 'e2e-wc-token', 'pkg_account': {'listed': 5, 'not_checked': 5}},
             'newhost': {'os': 'Windows 10 Pro', 'token': 'e2e-new-token', 'pkg_account': {'listed': 3, 'not_checked': 3}},
             'linhost': {'os': 'Debian GNU/Linux 12', 'token': 'e2e-lin-token'}}

    @classmethod
    def build_data_dir(cls):
        cls.STORES = {'WINAPP_CVES_FILE': {'hosts': {'winhost': _result()}, 'feed': {'last_run': NOW - 600, 'last_ok': NOW - 7200, 'last_error': 'the NVD answered HTTP 503',
                                                                                    'last_error_at': NOW - 600}},
                      'CONFIG_FILE': {'last_winapp_cve_run': NOW}}
        return super().build_data_dir()

    def open_drawer(self, page, host='winhost', wait=True):
        page.evaluate("h => openDeviceDrawer(h, h)", host)
        page.wait_for_selector('#device-drawer.open', timeout=20000)
        if wait:
            page.wait_for_selector('#drawer-winappcve-section', state='visible', timeout=20000)

    def inside_the_drawer(self, page):
        """What the check of the section's own box cannot see: the drawer scrolls sideways because of the section, or the section sticks out of the drawer."""
        return page.evaluate("""() => {
            const panel = document.querySelector('#device-drawer .drawer-panel');
            const sec = document.getElementById('drawer-winappcve-section');
            const p = panel.getBoundingClientRect(), s = sec.getBoundingClientRect();
            const out = [];
            if (panel.scrollWidth > panel.clientWidth + 1) out.push('the drawer scrolls sideways: ' + panel.scrollWidth + ' > ' + panel.clientWidth);
            if (s.left < p.left - 1 || s.right > p.right + 1) out.push('the section is at ' + Math.round(s.left) + '..' + Math.round(s.right) + ' in a drawer at ' + Math.round(p.left) + '..' + Math.round(p.right));
            return out;
        }""")

    def test_the_section_says_how_much_was_checked_lists_the_cves_and_a_name_is_only_text(self):
        page = self.open_app()
        self.open_drawer(page)
        text = page.inner_text('#drawer-winappcve-section')
        for want in ('Application CVEs', 'Applications checked', '2 / 5', 'Critical', 'High', 'CVE-2099-2001', 'CVE-2099-2003', 'Fixed in', 'CVEs', '24.07', '20.0',
                     'not in the list of applications this check knows', 'without a version this check can read', 'Last NVD download',
                     'Known applications on this host', 'No version', 'Checked', 'WinSCP 6.3.5', 'Waiting for NVD data',
                     'The list of applications is cut: the host has more applications than it sent.',
                     'The last download from the NVD failed. The results come from the last answer that was received.', 'the NVD answered HTTP 503',
                     'Records that could not be matched, because they depend on something this check does not read or give no version range:'):
            self.assertIn(want, text, want)
        self.assertNotIn('None found', text, 'there are findings')
        link = page.get_attribute('#drawer-winappcve-list a', 'href')
        self.assertEqual(link, 'https://nvd.nist.gov/vuln/detail/CVE-2099-2001', 'the most serious first')
        self.assertEqual(page.get_attribute('#drawer-winappcve-list a', 'rel'), 'noopener noreferrer')
        self.assertEqual(page.get_attribute('#drawer-winappcve-list a', 'target'), '_blank')
        self.assertIn(EVIL, text, 'the name is on the page, as text')
        self.assertIsNone(page.query_selector('#drawer-winappcve-section img'), 'the name of a program became an element of the page')
        self.assertIsNone(page.evaluate("() => window.__pwned || null"))
        self.assertEqual(self.problems, [])

    def test_a_host_with_a_list_and_no_result_is_told_so_and_a_linux_host_has_no_section_and_asks_for_nothing(self):
        page = self.open_app()
        requests = []
        page.on('request', lambda r: requests.append(r.url))
        self.open_drawer(page, 'linhost', wait=False)
        page.wait_for_timeout(2500)
        self.assertFalse(page.is_visible('#drawer-winappcve-section'))
        self.assertEqual([u for u in requests if u.endswith('/winapp-cves')], [], 'no request for a host that has no list of Windows applications')
        page.evaluate("() => closeDeviceDrawer()")
        self.open_drawer(page, 'newhost')
        self.assertIn('The first result for this host is not ready yet. It is worked out about once an hour.', page.inner_text('#drawer-winappcve-section'))
        self.assertNotIn('None found', page.inner_text('#drawer-winappcve-section'))
        self.assertTrue([u for u in requests if u.endswith('/devices/newhost/winapp-cves')], 'the control: a Windows host does ask')
        self.assertEqual(self.problems, [])

    def test_the_section_fits_at_three_widths_in_english_german_and_arabic(self):
        for width, height in WIDTHS:
            page = self.open_app(width, height)
            self.open_drawer(page)
            for lang in ('en',) + LANGS:
                with self.subTest(width=width, lang=lang):
                    self.set_lang(page, lang)
                    if lang == 'ar':
                        self.assertEqual(page.evaluate("document.documentElement.dir"), 'rtl')
                    self.assertEqual(self.no_horizontal_overflow(page, '#drawer-winappcve-section'), [])
                    self.assertEqual(self.inside_the_drawer(page), [])
                    sideways = page.evaluate("() => ['drawer-winappcve-list', 'drawer-winappcve-apps'].map(id => { const e = document.getElementById(id); return e.scrollWidth - e.clientWidth; })")
                    self.assertEqual([n > 1 for n in sideways], [False, False], 'a list scrolls sideways: %s' % sideways)
            self.assertEqual(self.problems, [])

    def test_every_sentence_of_the_section_reads_in_german_and_arabic(self):
        page = self.open_app()
        self.open_drawer(page)
        for lang in LANGS:
            self.set_lang(page, lang)
            page.wait_for_timeout(300)
            shown = {}
            for key in SENTENCES:
                want = page.evaluate("k => RPi18n.t(k)", key)
                shown[key] = want
                if (key, lang) in SAME_AS_KEY:
                    continue
                with self.subTest(lang=lang, key=key[:50]):
                    self.assertNotEqual(want, key, 'the dictionary has no entry for the language')
            title = page.evaluate("() => document.querySelector('#drawer-winappcve-section .section-title').textContent.trim()")
            self.assertEqual(title, shown['Application CVEs'])
            hint = page.evaluate("() => document.querySelector('#drawer-winappcve-section p.hint').firstChild.textContent.trim()")
            self.assertEqual(hint, shown[SENTENCES[1]])
            body = page.inner_text('#drawer-winappcve-section')
            for key in ('Applications checked', 'Last NVD download', 'Known applications on this host'):
                with self.subTest(lang=lang, shown=key):
                    self.assertIn(shown[key], body, '%s is not shown as %s' % (key, shown[key]))

    def test_the_documentation_link_is_reached_by_keyboard_with_a_visible_focus_ring(self):
        page = self.open_app()
        self.open_drawer(page)
        page.focus('#drawer-winappcve-section .section-title')
        got = self.tab_to(page, 'drawer-winappcve-doc')
        self.assertIsNotNone(got, 'the link cannot be reached with the keyboard')
        self.assertTrue(got['ring'], 'the link shows no focus ring: %s' % got)
        self.assertTrue(re.search(r'docs/cve\.md#windows-applications$', page.get_attribute('#drawer-winappcve-doc', 'href')))

    def test_the_instruments_can_say_no(self):
        page = self.open_app(768, 1024)
        self.open_drawer(page)
        page.evaluate("""() => { const d = document.createElement('div'); d.id = 'plant'; d.textContent = 'x';
                                 d.style.minWidth = '3000px'; document.querySelector('#drawer-winappcve-when').appendChild(d); }""")
        self.assertTrue(self.no_horizontal_overflow(page, '#drawer-winappcve-section'), 'the measure missed a 3000 px element')
        page.evaluate("() => document.getElementById('plant').remove()")
        self.assertEqual(self.no_horizontal_overflow(page, '#drawer-winappcve-section'), [])
        self.assertEqual(self.inside_the_drawer(page), [])
        page.evaluate("() => { document.getElementById('drawer-winappcve-section').style.minWidth = '3000px'; }")
        self.assertTrue(self.inside_the_drawer(page), 'the measure missed a section that is wider than the drawer')
        page.evaluate("() => { document.getElementById('drawer-winappcve-section').style.minWidth = ''; }")
        page.evaluate("() => { const e = document.getElementById('drawer-winappcve-doc'); e.style.outline = 'none'; e.style.boxShadow = 'none'; }")
        page.focus('#drawer-winappcve-section .section-title')
        got = self.tab_to(page, 'drawer-winappcve-doc')
        self.assertIsNotNone(got)
        self.assertFalse(got['ring'], 'a control with its ring switched off was reported as having one')


if __name__ == '__main__':
    unittest.main()
