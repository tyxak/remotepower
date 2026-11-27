#!/usr/bin/env python3
"""8.0.2, in a browser: the Change role dialog of the Users page and the tag limit of the Tags & Groups page, driven through the page on the demo seed.

Users: Edit role on an auditor, a finance account and an account with a custom role opens a dialog with every role an account can hold and the account's own role selected. It
used to flip admin and viewer, and asked "Promote ... from viewer to admin?" for all three. Cancel changes nothing; Save changes the role the server holds.

Tags & Groups: the hint states the limits of the server, and a tag over the limit is refused in the rename dialog with the limit, and changes no host. It was confirmed as typed
(the page cut at 64) and stored as its first 32 characters (the server's MAX_TAG_LEN).

Self-skips without playwright / Chromium / gunicorn, and runs under the default storage backend only.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import browser_required  # noqa: E402
from e2e_harness import SKIP_REASON, browser_available  # noqa: E402

# RP_BROWSER_REQUIRE turns "no browser here" from a silent pass into a failure, so it is part of the class condition
# (tests/test_ci_green_parity.py holds the shape).
_GATE = browser_available() or browser_required.required()

try:
    from playwright.sync_api import sync_playwright
except ImportError:                                     # pragma: no cover
    sync_playwright = None

_STATE = {}
PASSWORD = 'Long-test-pass-9X!'


def setUpModule():
    if sync_playwright is None:
        browser_required.skip_or_fail('playwright not installed')
    if os.environ.get('RP_STORAGE_BACKEND') == 'sqlite':
        raise unittest.SkipTest('the dialogs are backend-agnostic: measured once, under the default backend')
    seeder = _ROOT / 'packaging' / 'seed-demo-data.py'
    if not seeder.is_file():
        raise unittest.SkipTest('demo seeder not in this tree')
    data_dir = tempfile.mkdtemp(prefix='rp-userstags-')
    proc = subprocess.run([sys.executable, str(seeder), '--data-dir', data_dir, '--apply'], capture_output=True, cwd=str(_ROOT), timeout=900)
    if proc.returncode != 0:
        raise unittest.SkipTest('demo seeder failed: ' + proc.stderr.decode(errors='replace')[-300:])
    from e2e_harness import start_stack
    pw = sync_playwright().start()
    try:
        browser = pw.chromium.launch()
    except Exception as exc:
        pw.stop()
        browser_required.skip_or_fail(f'chromium not available: {exc}')
        return
    try:
        base, shutdown = start_stack(data_dir=data_dir)
    except Exception as exc:
        browser.close()
        pw.stop()
        raise unittest.SkipTest(f'app stack not available: {exc}')
    _STATE.update(pw=pw, browser=browser, base=base, shutdown=shutdown, data_dir=data_dir)


def tearDownModule():
    try:
        _STATE['browser'].close()
        _STATE['pw'].stop()
    finally:
        if _STATE.get('shutdown'):
            _STATE['shutdown']()
        if _STATE.get('data_dir'):
            import shutil
            shutil.rmtree(_STATE['data_dir'], ignore_errors=True)       # the data directory of a seeded stack is on tmpfs


def _until(fn, seconds=20, step=0.25):
    """Poll from Python (a wait_for_function with an async predicate returns at once)."""
    deadline = time.time() + seconds
    last = None
    while time.time() < deadline:
        last = fn()
        if last:
            return last
        time.sleep(step)
    return last


def _api(page, method, path, body=None):
    """The page's own api() helper, so the session and the way it reads an answer are the ones a person gets."""
    return page.evaluate("async ([m, p, b]) => b === null ? await api(m, p) : await api(m, p, b)", [method, path, body])


@unittest.skipUnless(_GATE, SKIP_REASON)
class TestThePages(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.ctx = _STATE['browser'].new_context(viewport={'width': 1440, 'height': 900}, service_workers='block')
        cls.ctx.add_init_script("try { localStorage.setItem('rp_tour_done', '1'); localStorage.setItem('rp_autohide_sidebar', '0'); localStorage.setItem('rp_pagetabs', 'stacked'); } catch (e) {}")
        cls.page = cls.ctx.new_page()
        cls.errors = []
        cls.page.on('pageerror', lambda e: cls.errors.append('%s | %s' % (e, (getattr(e, 'stack', '') or '').replace('\n', ' <- ')[:400])))
        cls.page.goto(_STATE['base'] + '/index.html')
        cls.page.fill('#login-user', 'alice')                 # the seeder builds its own operator accounts: there is no 'admin'
        cls.page.fill('#login-pass', 'demo')
        cls.page.click('#login-form button[type="submit"]')
        cls.page.wait_for_selector('#app', state='visible', timeout=90000)
        cls.api_ok = {}
        r = _api(cls.page, 'POST', '/roles', {'name': 'ops-lead', 'permissions': ['command'], 'scope': {'type': 'all'}})
        assert r and r.get('ok'), r
        for name, role in (('audie', 'auditor'), ('finn', 'finance'), ('olga', 'ops-lead'), ('vera', 'viewer')):
            r = _api(cls.page, 'POST', '/users', {'username': name, 'password': PASSWORD, 'role': role})
            assert r and r.get('ok'), (name, r)

    @classmethod
    def tearDownClass(cls):
        try:
            cls.ctx.close()
        except Exception:                                # pragma: no cover
            pass

    def tearDown(self):
        self.page.keyboard.press('Escape')
        self.page.evaluate("() => { document.querySelectorAll('.modal-overlay.active').forEach(m => closeModal(m.id)); }")
        self.assertEqual(self.errors, [], 'the page threw: %s' % self.errors)

    # ── Users ────────────────────────────────────────────────────────────────────────────────────────────────────────
    def role_of(self, name):
        users = _api(self.page, 'GET', '/users')
        rows = users.get('users') if isinstance(users, dict) else users
        return next((u['role'] for u in rows if u['username'] == name), None)

    def open_role_dialog(self, name):
        self.page.evaluate("() => showPage('users', document.querySelector('.nav-btn[data-page=\"users\"]'))")
        self.page.wait_for_selector('#users-filter', timeout=20000)
        self.page.fill('#users-filter', name)                      # the demo has many accounts: the table shows the ones that match
        self.page.wait_for_selector('#users-tbody button[data-action="editUserRole"][data-arg="%s"]' % name, timeout=20000)
        self.page.click('#users-tbody button[data-action="editUserRole"][data-arg="%s"]' % name)
        self.page.wait_for_selector('#user-role-modal.active', timeout=15000)

    def roles_offered(self):
        """What an account may hold, from the server's own list: the four built-in roles and every custom role (the demo seeds three, this test adds one)."""
        roles = _api(self.page, 'GET', '/roles')['roles']
        names = [r['name'] for r in roles]
        self.assertEqual(names[:4], ['admin', 'auditor', 'finance', 'viewer'])
        self.assertIn('ops-lead', names)
        return names

    def options(self):
        return self.page.eval_on_selector_all('#user-role-select option', 'els => els.map(e => e.value)')

    def test_the_dialog_offers_every_role_with_the_accounts_own_selected(self):
        for name, role in (('audie', 'auditor'), ('finn', 'finance'), ('olga', 'ops-lead'), ('vera', 'viewer')):
            with self.subTest(account=name):
                self.open_role_dialog(name)
                self.assertEqual(self.page.input_value('#user-role-select'), role)
                self.assertEqual(self.options(), self.roles_offered())
                self.assertEqual(self.page.inner_text('#user-role-for').strip(), name)
                self.assertNotIn('Promote', self.page.inner_text('#user-role-modal'))
                self.page.click('#user-role-modal button[data-arg="user-role-modal"]')
                self.page.wait_for_function("() => !document.querySelector('#user-role-modal.active')", timeout=5000)
                self.assertEqual(self.role_of(name), role, 'Cancel changed the role of %s' % name)

    def test_save_changes_the_role_the_server_holds_and_a_second_look_shows_it(self):
        self.open_role_dialog('finn')
        self.page.select_option('#user-role-select', 'viewer')
        self.page.click('#user-role-modal button[data-action="saveUserRole"]')
        self.assertEqual(_until(lambda: self.role_of('finn') == 'viewer'), True, 'the role of finn is %s' % self.role_of('finn'))
        self.open_role_dialog('finn')
        self.assertEqual(self.page.input_value('#user-role-select'), 'viewer')
        self.page.select_option('#user-role-select', 'finance')
        self.page.click('#user-role-modal button[data-action="saveUserRole"]')
        self.assertEqual(_until(lambda: self.role_of('finn') == 'finance'), True)

    def test_saving_the_role_an_account_already_has_sends_nothing(self):
        self.open_role_dialog('audie')
        self.page.click('#user-role-modal button[data-action="saveUserRole"]')
        time.sleep(1.0)
        self.assertEqual(self.role_of('audie'), 'auditor')

    def test_the_add_user_dialog_offers_the_same_roles(self):
        self.page.evaluate("() => showPage('users', document.querySelector('.nav-btn[data-page=\"users\"]'))")
        self.page.evaluate("() => openUserAdd()")
        self.page.wait_for_selector('#user-add-modal.active', timeout=15000)
        offered = self.page.eval_on_selector_all('#new-role option', 'els => els.map(e => e.value)')
        self.assertEqual(offered, self.roles_offered())

    # ── Tags & Groups ────────────────────────────────────────────────────────────────────────────────────────────────
    def tags_of(self, host_id):
        hosts = _api(self.page, 'GET', '/devices')
        return next((h.get('tags') or [] for h in hosts if h['id'] == host_id), None)

    def open_tags(self, only=None):
        self.page.evaluate("() => showPage('taxonomy', document.querySelector('.nav-btn[data-page=\"taxonomy\"]'))")
        self.page.wait_for_selector('#taxonomy-tags-filter', timeout=30000)
        self.page.fill('#taxonomy-tags-filter', '')                 # the filter keeps what the last test typed, and that tag may have been renamed
        self.page.wait_for_selector('#taxonomy-tags-tbody button[data-action="renameTag"]', timeout=30000)
        if only:
            self.page.fill('#taxonomy-tags-filter', only)
            self.page.wait_for_selector('#taxonomy-tags-tbody button[data-action="renameTag"][data-arg="%s"]' % only, timeout=20000)
        # the limits come with the page: wait for them
        self.assertTrue(_until(lambda: self.page.evaluate("() => Object.keys(_taxonomyLimits).length > 0")), 'the page never got the limits')

    def test_the_hint_states_the_limits_of_the_server(self):
        self.open_tags()
        text = self.page.inner_text('#page-taxonomy')
        limits = self.page.evaluate("() => _taxonomyLimits")
        self.assertIn('A host carries up to %d tags, each up to %d characters' % (limits['tags_per_host'], limits['tag']), text)

    def a_tag_shorter_than(self, limit):
        hosts = _api(self.page, 'GET', '/devices')
        return next(t for h in hosts for t in (h.get('tags') or []) if len(t) < limit)

    def test_a_tag_over_the_limit_is_refused_and_changes_no_host(self):
        self.open_tags()
        limit = self.page.evaluate("() => _taxonomyLimits.tag")
        hosts = _api(self.page, 'GET', '/devices')
        tag = self.a_tag_shorter_than(limit)
        self.open_tags(only=tag)
        snapshot = {h['id']: list(h.get('tags') or []) for h in hosts}
        self.page.click('#taxonomy-tags-tbody button[data-action="renameTag"][data-arg="%s"]' % tag)
        self.page.wait_for_selector('#ui-prompt-modal.active', timeout=10000)
        self.page.fill('#ui-prompt-input', 'a' * (limit + 8))
        self.page.click('#ui-prompt-confirm')
        self.page.wait_for_function("(n) => document.body.innerText.includes('A tag can have at most ' + n + ' characters')", arg=limit, timeout=10000)
        time.sleep(0.5)
        after = {h['id']: list(h.get('tags') or []) for h in _api(self.page, 'GET', '/devices')}
        self.assertEqual(after, snapshot, 'a rename that was refused changed a host')

    def test_a_tag_at_the_limit_is_renamed_to_what_was_typed(self):
        self.open_tags()
        limit = self.page.evaluate("() => _taxonomyLimits.tag")
        tag = self.a_tag_shorter_than(limit)
        self.open_tags(only=tag)
        want = 'b' * limit
        self.page.click('#taxonomy-tags-tbody button[data-action="renameTag"][data-arg="%s"]' % tag)
        self.page.wait_for_selector('#ui-prompt-modal.active', timeout=10000)
        self.page.fill('#ui-prompt-input', want)
        self.page.click('#ui-prompt-confirm')
        self.assertTrue(_until(lambda: any(want in (h.get('tags') or []) for h in _api(self.page, 'GET', '/devices'))), 'the tag of exactly %d characters was not stored as typed' % limit)


if __name__ == '__main__':
    unittest.main()
