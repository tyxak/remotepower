#!/usr/bin/env python3
"""8.0.2: the Change role dialog offers the roles an account can hold, a tag name is held to the server's limit, and the signed-in calendar feed lists the windows the page lists.

  * Edit role on the Users page flipped admin and viewer only. For an auditor, a finance account or an account with a custom role it asked "Promote ... from viewer to admin?"
    and, confirmed, made the account an administrator. The dialog is a select of the roles the Add user dialog offers (one function builds both), with the account's own role
    selected. The source is held here; the dialog itself is driven in tests/test_v802_correct_users_tags_e2e.py.
  * Tags & Groups cut a tag at 64 characters in the browser while the server keeps 32 (MAX_TAG_LEN), so a tag of 40 was confirmed as typed and stored as its first 32, and the hint
    said a host carries any number of tags while the server keeps 10 (MAX_TAG_COUNT). GET /api/taxonomy sends the limits from the constants that cut, the page refuses a name over
    the limit, and the hint and the guide carry the numbers of the constants (held below, so a changed constant fails here and not in front of an operator).
  * GET /api/schedule.ics dropped every window that was not aimed at one host (a group, a tag, a site, a smart group, the whole fleet) for everybody who signed in, an unrestricted
    administrator included, while the Maintenance page lists them. It reads the windows the page shows; the feed of one host holds the windows that cover it.
"""
import io
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-userstags-'))
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'server' / 'cgi-bin'))
sys.path.insert(0, str(ROOT / 'tests'))

import env_guard  # noqa: E402
from request_harness import RequestCase  # noqa: E402

JS = ROOT / 'server' / 'html' / 'static' / 'js'


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


def _js_function(src, name):
    """The text of one top-level function of app.js, from its header to the brace that closes it."""
    m = re.search(r'^(?:async )?function %s\(' % re.escape(name), src, re.M)
    assert m, name
    i = src.index('{', m.end())
    depth, j, quote = 0, i, None
    while j < len(src):
        c = src[j]
        if quote:
            if c == '\\':
                j += 1
            elif c == quote:
                quote = None
        elif c in '\'"`':
            quote = c
        elif c == '{':
            depth += 1
        elif c == '}':
            depth -= 1
            if depth == 0:
                return src[m.start():j + 1]
        j += 1
    raise AssertionError('unbalanced ' + name)


class TestTheRoleDialog(unittest.TestCase):
    """The page's source: the dialog drive is in the browser test."""

    @classmethod
    def setUpClass(cls):
        cls.app = (JS / 'app.js').read_text(encoding='utf-8')
        cls.html = (ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')

    def test_the_dialog_is_a_select_of_the_roles_an_account_can_hold(self):
        self.assertIn('id="user-role-modal"', self.html)
        self.assertRegex(self.html, r'<select id="user-role-select" class="form-input"></select>')
        self.assertIn('data-action="saveUserRole"', self.html)
        edit = _js_function(self.app, 'editUserRole')
        self.assertIn('_chooseUserRole(', edit)
        self.assertIn("withStepUp(", edit)
        self.assertIn("{ role: newRole }", edit)

    def test_the_old_question_is_gone(self):
        edit = _js_function(self.app, 'editUserRole')
        self.assertNotIn('Promote', edit)
        self.assertNotIn('from viewer to admin', edit)
        self.assertNotIn("currentRole === 'admin' ? 'viewer' : 'admin'", self.app)

    def test_the_add_user_dialog_and_the_change_role_dialog_build_their_list_with_one_function(self):
        fill = _js_function(self.app, 'openUserAdd') + _js_function(self.app, '_chooseUserRole')
        self.assertEqual(fill.count('_fillRoleSelect('), 2)
        body = _js_function(self.app, '_fillRoleSelect')
        for role in ('admin', 'auditor', 'finance', 'viewer'):
            self.assertIn('<option value="%s">' % role, body)
        self.assertIn("filter(x => !x.builtin)", body, 'the custom roles come from GET /api/roles')
        self.assertEqual(self.app.count('<option value="auditor">'), 1, 'a second copy of the list would drift from the first')

    def test_every_role_a_user_account_may_hold_is_in_the_list(self):
        """The server's own list of roles (USER_ROLES) against the dialog's: a role added to one and not the other fails here."""
        import api
        body = _js_function(self.app, '_fillRoleSelect')
        offered = set(re.findall(r'<option value="([a-z]+)">', body))
        self.assertEqual(offered, set(api.USER_ROLES))

    def test_the_title_has_its_six_translations(self):
        i18n = (JS / 'i18n.js').read_text(encoding='utf-8')
        m = re.search(r'^\s*"Change role": \{([^\n]*)\},?$', i18n, re.M)
        self.assertIsNotNone(m)
        for lang in ('fr', 'de', 'zh', 'hi', 'es', 'ar'):
            self.assertIn('"%s":' % lang, m.group(1))


class TestTheTagLimit(RequestCase):

    def setUp(self):
        super().setUp()
        self.put(devices={'h1': {'id': 'h1', 'name': 'web01', 'group': 'prod', 'tags': ['web'], 'last_seen': int(time.time())}})

    def test_the_taxonomy_sends_the_limits_of_the_constants_that_cut(self):
        status, data = self.request('/api/taxonomy')
        self.assertEqual(status, 200, data)
        self.assertEqual(data['limits'], {'tag': self.api.MAX_TAG_LEN, 'group': self.api.MAX_GROUP_LEN, 'tags_per_host': self.api.MAX_TAG_COUNT})

    def test_the_server_cuts_a_tag_at_the_limit_it_sends(self):
        """The control: the limit is not a number the page made up. A tag of 40 characters is stored as its first MAX_TAG_LEN."""
        long = 'a' * 40
        status, out = self.request('/api/devices/bulk-tags', 'POST', body={'device_ids': ['h1'], 'add': [long], 'remove': []})
        self.assertEqual(status, 200, out)
        self.api._LOAD_CACHE.clear()
        tags = self.api.load(self.api.DEVICES_FILE)['h1']['tags']
        self.assertIn('a' * self.api.MAX_TAG_LEN, tags)
        self.assertNotIn(long, tags)

    def test_the_page_no_longer_cuts_at_a_number_of_its_own(self):
        app = (JS / 'app.js').read_text(encoding='utf-8')
        for name in ('_taxonomyCleanTag', '_taxonomyCleanGroup'):
            self.assertNotIn('.slice(', _js_function(app, name), name)
        too_long = _js_function(app, '_taxonomyTooLong')
        self.assertIn('_taxonomyLimits[kind]', too_long)
        for name in ('renameTag', 'mergeTag', 'renameGroup', 'mergeGroup'):
            self.assertIn('_taxonomyTooLong(next, ', _js_function(app, name), name + ' lets a name over the limit through')
        self.assertIn("api('GET', '/taxonomy')", _js_function(app, 'loadTaxonomy'))

    def test_the_hint_and_the_guide_state_the_numbers_of_the_constants(self):
        html = (ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
        want = 'A host carries up to %d tags, each up to %d characters' % (self.api.MAX_TAG_COUNT, self.api.MAX_TAG_LEN)
        self.assertIn(want, html)
        self.assertNotIn('any number of tags', html)
        i18n = (JS / 'i18n.js').read_text(encoding='utf-8')
        self.assertIn('"%s' % want, i18n, 'the sentence is the key of its translations: a changed number leaves the old key behind')
        guide = (ROOT / 'docs' / 'tags-and-groups.md').read_text(encoding='utf-8')
        self.assertIn('A tag has up to %d\ncharacters and a host keeps up to %d tags' % (self.api.MAX_TAG_LEN, self.api.MAX_TAG_COUNT), guide)
        self.assertIn('up to %d characters' % self.api.MAX_GROUP_LEN, guide)

    def test_the_two_refusals_have_their_six_translations(self):
        i18n = (JS / 'i18n.js').read_text(encoding='utf-8')
        for key in ('A tag can have at most {1} characters', 'A group name can have at most {1} characters'):
            m = re.search(r'^\s*"%s": \{([^\n]*)\},?$' % re.escape(key), i18n, re.M)
            self.assertIsNotNone(m, key)
            for lang in ('fr', 'de', 'zh', 'hi', 'es', 'ar'):
                self.assertRegex(m.group(1), r'"%s": "[^"]*\{1\}' % lang)


class TestTheCalendarFeed(RequestCase):

    TAG = 'W-%s'

    def setUp(self):
        super().setUp()
        now = int(time.time())
        self.put(devices={
            'h1': {'id': 'h1', 'name': 'web01', 'group': 'prod', 'tags': ['web'], 'site': 'berlin', 'last_seen': now},
            'h2': {'id': 'h2', 'name': 'db01', 'group': 'stage', 'tags': ['db'], 'site': 'paris', 'last_seen': now}},
            status_token='st-' + 'b' * 30)

        def win(wid, scope, target):
            return {'id': wid, 'scope': scope, 'target': target, 'reason': self.TAG % wid, 'start': '2026-12-01T00:00:00Z', 'end': '2026-12-01T04:00:00Z',
                    'created_by': 'admin'}
        self.api.save(self.api.MAINT_FILE, {'windows': [
            win('dev-h1', 'device', 'h1'), win('dev-h2', 'device', 'h2'), win('grp-prod', 'group', 'prod'), win('grp-stage', 'group', 'stage'),
            win('tag-web', 'tag', 'web'), win('site-berlin', 'site', 'berlin'), win('fleet', 'global', '')]})
        self.api._LOAD_CACHE.clear()

    def feed(self, token=None, device_id=None, qs=''):
        env = {'REQUEST_METHOD': 'GET', 'PATH_INFO': '/api/schedule.ics', 'QUERY_STRING': qs, 'REMOTE_ADDR': '127.0.0.1'}
        names = list(env) + ['HTTP_AUTHORIZATION', 'HTTP_X_TOKEN']
        saved = {n: os.environ.get(n) for n in names}
        self.api._begin_request()
        os.environ.pop('HTTP_AUTHORIZATION', None)
        os.environ.pop('HTTP_X_TOKEN', None)
        os.environ.update(env)
        if token:
            os.environ['HTTP_X_TOKEN'] = token
        raw = io.BytesIO()
        buf = io.TextIOWrapper(raw, encoding='utf-8', write_through=True)
        old = sys.stdout
        sys.stdout = buf
        try:
            try:
                self.api.handle_schedule_ics(device_id)
            except (SystemExit, self.api.HTTPError):
                pass
        finally:
            sys.stdout = old
            for n, v in saved.items():
                if v is None:
                    os.environ.pop(n, None)
                else:
                    os.environ[n] = v
        return raw.getvalue().decode('utf-8', 'replace')

    def reasons(self, text):
        return sorted(re.findall(r'SUMMARY:Maintenance: (W-[a-z0-9-]+)', text))

    def test_an_unrestricted_administrator_gets_every_kind_of_window(self):
        out = self.feed('k')
        self.assertIn('BEGIN:VCALENDAR', out)
        self.assertEqual(self.reasons(out), ['W-dev-h1', 'W-dev-h2', 'W-fleet', 'W-grp-prod', 'W-grp-stage', 'W-site-berlin', 'W-tag-web'])

    def test_a_viewer_reads_the_same_windows_as_the_page_lists(self):
        status, page = self.request('/api/maintenance', token='v')
        self.assertEqual(status, 200, page)
        listed = sorted(w['reason'] for w in page['windows'])
        self.assertEqual(self.reasons(self.feed('v')), listed)
        self.assertEqual(len(listed), 7)

    def test_a_caller_limited_to_one_group_does_not_get_the_window_of_a_host_outside_it(self):
        """The part of the old rule that was right: a window aimed at one host is for a caller who can see that host."""
        out = self.reasons(self.feed('ro'))
        self.assertIn('W-dev-h1', out)
        self.assertNotIn('W-dev-h2', out)

    def test_the_feed_of_one_host_holds_the_windows_that_cover_it(self):
        out = self.reasons(self.feed('k', device_id='h1'))
        self.assertEqual(out, ['W-dev-h1', 'W-fleet', 'W-grp-prod', 'W-site-berlin', 'W-tag-web'])
        out2 = self.reasons(self.feed('k', device_id='h2'))
        self.assertEqual(out2, ['W-dev-h2', 'W-fleet', 'W-grp-stage'])

    def test_the_feed_with_the_status_token_is_still_the_instance(self):
        out = self.feed(qs='token=st-' + 'b' * 30)
        self.assertEqual(len(self.reasons(out)), 7)
        one = self.reasons(self.feed(qs='token=st-' + 'b' * 30, device_id='h2'))
        self.assertEqual(one, ['W-dev-h2', 'W-fleet', 'W-grp-stage'])

    def test_without_credentials_there_is_no_feed(self):
        out = self.feed()
        self.assertIn('401', out)
        self.assertNotIn('W-', out)

    def test_a_tenant_reads_the_windows_of_its_own_tenant_and_the_instances(self):
        self.put(devices=self.api.load(self.api.DEVICES_FILE), status_token='st-' + 'b' * 30, tenancy_enforced=True)
        self.api.save(self.api.TENANTS_FILE, {
            self.api.DEFAULT_TENANT: {'name': 'Primary', 'builtin': True, 'status': 'active'},
            'acme': {'name': 'Acme', 'status': 'active'}, 'globex': {'name': 'Globex', 'status': 'active'}})
        devs = self.api.load(self.api.DEVICES_FILE)
        devs['h1']['tenant'] = 'acme'
        devs['h2']['tenant'] = 'globex'
        self.api.save(self.api.DEVICES_FILE, devs)

        def win(wid, scope, target, gate):
            return {'id': wid, 'scope': scope, 'target': target, 'reason': self.TAG % wid, 'start': '2026-12-01T00:00:00Z', 'end': '2026-12-01T04:00:00Z',
                    'tenant_gate': gate}
        self.api.save(self.api.MAINT_FILE, {'windows': [win('own-grp', 'group', 'prod', 'acme'), win('theirs-grp', 'group', 'stage', 'globex'),
                                                         win('instance-fleet', 'global', '', None), win('own-dev', 'device', 'h1', 'acme'),
                                                         win('theirs-dev', 'device', 'h2', 'globex')]})
        self.api._LOAD_CACHE.clear()
        out = self.reasons(self.feed('ta'))
        self.assertEqual(out, ['W-instance-fleet', 'W-own-dev', 'W-own-grp'])


class TestTheFeedHadTheFaults(unittest.TestCase):
    """The control: the rule the old code applied, run over the same windows, drops what the fixed feed keeps."""

    def test_the_old_rule_dropped_every_window_that_was_not_aimed_at_a_host(self):
        windows = [{'scope': 'device', 'target': 'h1'}, {'scope': 'group', 'target': 'prod'}, {'scope': 'tag', 'target': 'web'}, {'scope': 'site', 'target': 'berlin'},
                   {'scope': 'global', 'target': ''}]
        visible = {'h1'}
        kept = [w for w in windows if not (w.get('scope') == 'device' and str(w.get('target')) not in visible) and not (w.get('scope') and w.get('scope') != 'device')]
        self.assertEqual(kept, [{'scope': 'device', 'target': 'h1'}], 'the old loop kept one window of five for an unrestricted caller')


if __name__ == '__main__':
    unittest.main()
