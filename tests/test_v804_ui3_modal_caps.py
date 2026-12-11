"""8.0.4: the list and output boxes inside dialogs show about fifteen lines and scroll.

Several dialogs let their box grow to 50-70vh, about thirty lines. Each is now capped with ``.scroll-cap`` (340px). The browser test
opens the real renderers with long answers and measures the box.
"""

import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp())

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'tests'))     # e2e_harness lives beside this file
HTML = ROOT / 'server' / 'html'
CAP = 342      # .scroll-cap is 340px; two pixels of rounding

import browser_required

try:
    from playwright.sync_api import sync_playwright
except ImportError:          # pragma: no cover
    sync_playwright = None

# Boxes written in index.html.
STATIC_BOXES = ('containers-detail-body', 'tun-list', 'cs-output-body', 'container-logs-body', 'batch-job-body',
                'mitigate-diag-output', 'update-logs-body', 'acme-detail-timeline', 'acme-detail-logs')


class TestMarkup(unittest.TestCase):
    def test_static_boxes_carry_the_shared_cap(self):
        html = (HTML / 'index.html').read_text()
        for box in STATIC_BOXES:
            tag = re.search(r'<[a-z]+ id="%s"[^>]*>' % box, html)
            self.assertIsNotNone(tag, box)
            self.assertRegex(tag.group(0), r'class="[^"]*\bscroll-cap\b', box)

    def test_every_diff_view_is_capped(self):
        found = 0
        for name in ('app.js', 'app-drift.js'):
            for cls in re.findall(r'class="(diff-view[^"]*)"', (HTML / 'static' / 'js' / name).read_text()):
                found += 1
                self.assertIn('scroll-cap', cls.split(), name)
        self.assertGreaterEqual(found, 4)

    def test_patch_preview_tables_use_the_table_cap(self):
        js = (HTML / 'static' / 'js' / 'app-patchplan.js').read_text()
        wraps = re.findall(r'class="(scrollable-table-wrap[^"]*)"', js)
        self.assertTrue(wraps)
        for cls in wraps:
            self.assertIn('audit-scroll', cls.split())

    def test_update_run_output_fits_inside_the_list_of_runs(self):
        css = (HTML / 'static' / 'css' / 'styles.css').read_text()
        rule = re.search(r'^\.isl-449 \{([^}]*)\}', css, re.M)
        self.assertIsNotNone(rule)
        self.assertLessEqual(int(re.search(r'max-height:\s*(\d+)px', rule.group(1)).group(1)), 300)


class TestAxeWalkSettles(unittest.TestCase):
    def test_the_parallel_walk_freezes_animations(self):
        """The dialog walk audits in its own browser lanes. Without the freeze it reads a dialog part way through its fade-in."""
        src = (ROOT / 'tests' / 'test_a11y_axe.py').read_text()
        lane = src[src.index('async def _run_lane'):]
        freeze = lane.index('add_style_tag(content=_SETTLE_CSS)')     # ValueError when it is gone
        self.assertLess(freeze, lane.index('audit_one(page, t)'))


MOCK = r"""
() => {
  const N = 40, now = Math.floor(Date.now() / 1000), seq = (n, f) => Array.from({length: n}, (_, i) => f(i));
  const lines = n => seq(n, i => 'line ' + i + ' of the output').join('\n');
  const table = [
    [/\/devices\/[^/]+\/containers$/, () => ({reported_at: now, items: seq(N, i => ({name: 'svc-' + i, image: 'nginx', status: 'Up 3 hours', runtime: 'docker'}))})],
    [/\/network-map\/tunnels$/, () => seq(N, i => ({id: 't' + i, endpoints: ['a' + i, 'b' + i]}))],
    [/\/exec\/batch\//, () => ({script_name: 'demo', per_device: Object.fromEntries(seq(N, i => ['d' + i, {name: 'host-' + i, queued: true, status: 'done', rc: 0, output: 'ok', finished_at: now}]))})],
    [/\/devices\/[^/]+\/update-logs$/, () => ({capacity: 10, logs: seq(10, i => ({finished_at: now - i * 100, started_at: now - i * 100 - 5, exit_code: 1, output: lines(60 + i), package_manager: 'apt'}))})],
    [/\/devices\/[^/]+\/cve$/, () => ({ecosystem: 'Debian', packages_count: 900, scanned_at: now, findings: seq(N, i => ({vuln_id: 'CVE-2026-' + (1000 + i), package: 'pkg' + i, version: '1.0', severity: 'high', summary: 'A flaw'}))})],
    [/\/devices\/[^/]+\/services$/, () => ({updated_at: now, services: seq(N, i => ({unit: 'unit' + i + '.service', active: 'failed', history: [], log_tail: seq(20, j => ({line: 'log ' + j}))}))})],
  ];
  const orig = window.api;
  window.api = async (m, p, ...rest) => { const hit = table.find(([re]) => re.test(String(p).split('?')[0])); return (m === 'GET' && hit) ? hit[1]() : orig(m, p, ...rest); };
  window.__lines = lines;
}
"""

# dialog, how it is opened, the box that must be capped
OPENED = (
    ('containers-detail-modal', "containersOpen('dX', 'demo')", '#containers-detail-body'),
    ('netmap-tunnels-modal', 'netmapTunnelsOpen()', '#tun-list'),
    ('cs-output-modal', "openCsOutput('demo', 'host', __lines(200))", '#cs-output-body'),
    ('container-logs-modal', "(openModal('container-logs-modal'), _ctrLogsShow(__lines(200), 0))", '#container-logs-body'),
    ('batch-job-modal', "openBatchJobModal('j1')", '#batch-job-body'),
    ('mitigate-modal', "(openModal('mitigate-modal'), document.getElementById('mitigate-diag-output').textContent = __lines(200))",
     '#mitigate-diag-output'),
    ('update-logs-modal', "(_updateLogsCurrent = {id: 'dX', name: 'demo'}, openModal('update-logs-modal'), reloadUpdateLogs())",
     '#update-logs-body'),
    ('cve-detail-modal', "openDeviceCVE('dX', 'demo')", '#cve-detail-body .scroll-cap'),
    ('service-detail-modal', "openServiceDetail('dX', 'demo')", '#service-detail-body > .scroll-cap'),
)

HEIGHTS = r"""
([id, sel]) => {
  const el = document.querySelector(sel);
  return el ? {h: el.getBoundingClientRect().height, full: el.scrollHeight, open: document.getElementById(id).classList.contains('active')} : null;
}
"""

CLOSE = "i => { closeModal(i); document.getElementById(i).classList.remove('active', 'open'); }"


class TestDialogBoxes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if sync_playwright is None:
            browser_required.skip_or_fail('playwright not installed')
        from e2e_harness import start_stack
        cls.base, cls.stop = start_stack()
        cls.addClassCleanup(cls.stop)
        cls.pw = sync_playwright().start()
        cls.addClassCleanup(cls.pw.stop)
        cls.browser = cls.pw.chromium.launch()
        cls.addClassCleanup(cls.browser.close)
        page = cls.page = cls.browser.new_page(viewport={'width': 1440, 'height': 900}, service_workers='block')
        cls.errors = []
        page.on('pageerror', lambda e: cls.errors.append(str(e)[:200]))
        page.add_init_script("try { localStorage.setItem('rp_pagetabs', 'stacked'); } catch (e) {}")
        page.goto(cls.base + '/index.html')
        page.fill('#login-user', 'admin')
        page.fill('#login-pass', 'remotepower')
        page.click('#login-form button[type="submit"]')
        page.wait_for_selector('#app', state='visible', timeout=60000)
        page.wait_for_load_state('networkidle')
        page.evaluate(MOCK)

    def test_opened_dialogs_cap_their_box(self):
        for modal, opener, sel in OPENED:
            with self.subTest(modal=modal):
                self.page.evaluate('() => { ' + opener + '; }')
                # the long answer is drawn: the box has more to show than it shows
                self.page.wait_for_function('s => { const e = document.querySelector(s); return e && e.scrollHeight > 600; }',
                                            arg=sel, timeout=20000)
                got = self.page.evaluate(HEIGHTS, [modal, sel])
                self.assertTrue(got['open'], got)
                self.assertLessEqual(got['h'], CAP, got)
                self.page.evaluate(CLOSE, modal)
        self.assertEqual(self.errors, [])

    def test_boxes_filled_directly_are_capped(self):
        for modal, box in (('acme-detail-modal', 'acme-detail-timeline'), ('acme-detail-modal', 'acme-detail-logs')):
            with self.subTest(box=box):
                got = self.page.evaluate("""([id, box]) => {
                    openModal(id);
                    const el = document.getElementById(box);
                    el.classList.remove('d-none');
                    el.innerHTML = Array.from({length: 60}, (_, i) => '<div>row ' + i + '</div>').join('');
                    return {h: el.getBoundingClientRect().height, full: el.scrollHeight};
                }""", [modal, box])
                self.assertGreater(got['full'], 600, got)
                self.assertLessEqual(got['h'], CAP, got)
                self.page.evaluate(CLOSE, modal)


if __name__ == '__main__':
    unittest.main()
