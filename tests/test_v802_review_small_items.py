#!/usr/bin/env python3
"""8.0.2: three small findings of the independent readers of the release, each run again before it was fixed.

  * enrollment tokens had no ceiling. Six thousand open tokens (an afternoon for an administrator, or a stolen key) made every later mint rewrite a store of two megabytes. At most
    MAX_OPEN_ENROLL_TOKENS are open for an organisation and MAX_OPEN_ENROLL_TOKENS_TOTAL for the installation; a token that has expired is not open, a revoked one is gone, the refusal
    makes no token and leaves no line on the audit log, and the render of a blueprint that asks for a token meets the same ceiling;
  * the PDF cut a text that is too wide for its box by taking one character off the end and measuring the whole text again: time grew with the square of the text. It is one pass now and
    cuts where the old loop did, character for character;
  * every pinned query ran its scan on every refresh of Home. The count is kept for HOME_QUERY_CACHE_S seconds, for the person, the query and the tenant gate it was asked under.
The planted faults are in `<scratchpad>/spec_small.py`.
"""
import os
import random
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-small-'))
_TESTS = Path(__file__).resolve().parent
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_TESTS.parent / 'server' / 'cgi-bin'))

import report_formats as RF  # noqa: E402
import test_v802_home_saved_queries as H  # noqa: E402
from request_harness import RequestCase  # noqa: E402

TENANTS = {'default': {'name': 'Default', 'status': 'active', 'created': 0, 'builtin': True},
           'acme': {'name': 'Acme', 'status': 'active', 'created': 0}, 'globex': {'name': 'Globex', 'status': 'active', 'created': 0}}
SENTENCE = 'Too many enrollment tokens are open. Revoke the ones you do not need, or wait for them to expire.'


def setUpModule():
    import api_guard
    import env_guard

    api_guard.save(__name__)
    env_guard.save(__name__)


def tearDownModule():
    import api_guard
    import env_guard

    env_guard.restore(__name__)
    api_guard.restore(__name__)


class TestEnrollmentTokensHaveACeiling(RequestCase):
    def setUp(self):
        super().setUp()
        self.audits = []
        self.api.audit_log = lambda actor, action, detail='', *a, **k: self.audits.append((actor, action))
        self.api.MAX_OPEN_ENROLL_TOKENS = 3
        self.api.MAX_OPEN_ENROLL_TOKENS_TOTAL = 100

    def tenants(self):
        self.api.save(self.api.TENANTS_FILE, TENANTS)
        self.put({}, tenancy_enforced=True)

    def mint(self, token='k', **body):
        return self.request('/api/enrollment-tokens', 'POST', token=token, body=body)

    def stored(self):
        self.api._LOAD_CACHE.clear()
        return self.api.load(self.api.ENROLL_TOKENS_FILE) or {}

    def test_the_fourth_open_token_is_refused_and_leaves_nothing(self):
        for _ in range(3):
            self.assertEqual(self.mint()[0], 201)
        before, lines = len(self.stored()), len(self.audits)
        st, out = self.mint()
        self.assertEqual((st, out['error'], out['limit']), (409, SENTENCE, 3))
        self.assertEqual((len(self.stored()), len(self.audits)), (before, lines), 'no token and no audit line')

    def test_a_token_that_has_expired_is_not_open(self):
        for _ in range(3):
            self.mint()
        with self.api._LockedUpdate(self.api.ENROLL_TOKENS_FILE) as tokens:
            first = next(iter(tokens))
            tokens[first]['expires'] = int(time.time()) - 5
        self.assertEqual(self.mint()[0], 201)
        self.assertEqual(len(self.stored()), 3, 'the expired one went and the new one took its place')

    def test_a_revoked_token_makes_room(self):
        made = [self.mint()[1]['token'] for _ in range(3)]
        self.assertEqual(self.mint()[0], 409)
        st, out = self.request('/api/enrollment-tokens/%s' % made[0][:8], 'DELETE', token='k')
        self.assertEqual(st, 200, out)
        self.assertEqual(self.mint()[0], 201)

    def test_each_organisation_has_its_own_room(self):
        self.tenants()
        for _ in range(3):
            self.assertEqual(self.mint('ta')[0], 201)
        self.assertEqual(self.mint('ta')[0], 409, 'acme is full')
        self.assertEqual(self.mint('tb')[0], 201, 'globex is not')
        self.assertEqual(self.mint('k')[0], 201, 'nor is the operator')
        for _ in range(2):
            self.mint('k')
        self.assertEqual(self.mint('k')[0], 409)

    def test_the_installation_has_a_ceiling_of_its_own(self):
        self.tenants()
        self.api.MAX_OPEN_ENROLL_TOKENS_TOTAL = 5
        for who in ('ta', 'ta', 'tb', 'tb', 'k'):
            self.assertEqual(self.mint(who)[0], 201, who)
        self.assertEqual(self.mint('tb')[0], 409, 'none of the three is full and the installation is')
        self.assertEqual(self.mint('k')[0], 409)

    def test_the_render_of_a_blueprint_meets_the_same_ceiling(self):
        self.api.save(self.api.PROVISION_FILE, {'blueprints': [{'id': 'bp1', 'name': 'ci', 'kind': 'cloud-init', 'folder': '', 'content': 'x ${rp_enroll_token}', 'variables': [], 'created': 1, 'updated': 1, 'created_by': 'k'}]})
        for _ in range(3):
            self.assertEqual(self.mint()[0], 201)
        before, lines = len(self.stored()), len(self.audits)
        st, out = self.request('/api/provisioning/blueprints/bp1/render', 'POST', token='k', body={'mint_token': True})
        self.assertEqual((st, out['error']), (409, SENTENCE))
        self.assertEqual((len(self.stored()), len(self.audits)), (before, lines))
        st, out = self.request('/api/provisioning/blueprints/bp1/render', 'POST', token='k', body={})
        self.assertEqual(st, 200, 'a render that asks for no token is not stopped by it')

    def test_the_sentence_is_in_the_dictionary_in_all_six_languages(self):
        text = (_TESTS.parent / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text(encoding='utf-8')
        i = text.index('"%s"' % SENTENCE)
        row = text[i:text.index('\n', i)]
        for lang in ('zh', 'hi', 'es', 'ar', 'de', 'fr'):
            self.assertIn('"%s":' % lang, row, lang)

    def test_the_ceilings_are_what_the_notes_say(self):
        """The real values, which the tests above replace by small ones."""
        import test_ip_intel

        api = test_ip_intel._fresh_api()
        self.assertEqual((api.MAX_OPEN_ENROLL_TOKENS, api.MAX_OPEN_ENROLL_TOKENS_TOTAL), (1000, 5000))


def _old_fit(text, bold, size, room):
    """The reader of the release before 8.0.2: a character off the end and the whole text measured again."""
    text = str(text)
    if RF._width(text, bold, size) <= room:
        return text
    while text and RF._width(text + RF._ELLIPSIS, bold, size) > room:
        text = text[:-1]
    return text.rstrip() + RF._ELLIPSIS


class TestThePdfFitIsOnePass(unittest.TestCase):
    POOL = 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 .,:;-_/\\()[]{}"\'%&@#*+=<>!?éüß€…–“中文\U0001f600\x00\x1f\x7f\t\n   iIlLWWmm'

    def test_it_cuts_where_the_old_loop_cut_for_ten_thousand_texts(self):
        rng = random.Random(8021)
        for n in range(10_000):
            text = ''.join(rng.choice(self.POOL) for _ in range(rng.choice((0, 1, 2, 5, 12, 40, 120, 400))))
            bold, size, room = rng.random() < 0.5, rng.choice((6, 8, 9, 10, 11, 16)), rng.choice((0, 3, 8, 20, 60, 150, 400, 520))
            self.assertEqual(RF._fit(text, bold, size, room), _old_fit(text, bold, size, room), (n, text, bold, size, room))

    def test_the_boundaries(self):
        w = RF._width('Hello', False, 10)
        self.assertEqual(RF._fit('Hello', False, 10, w), 'Hello', 'it fits exactly')
        self.assertEqual(RF._fit('Hello', False, 10, w - 0.01), _old_fit('Hello', False, 10, w - 0.01))
        self.assertEqual(RF._fit('', True, 10, 0), '')
        self.assertEqual(RF._fit('abc', True, 10, 1), RF._ELLIPSIS, 'when not even the ellipsis fits it is the ellipsis alone, as it was')
        self.assertEqual(RF._fit('ab   cd', False, 10, RF._width('ab   ', False, 10) + RF._width(RF._ELLIPSIS, False, 10) + 0.1).count(' '), 0, 'trailing blanks go before the ellipsis')

    def test_a_text_of_three_hundred_thousand_characters_costs_one_pass(self):
        out, done = {}, threading.Event()

        def work():
            t0 = time.monotonic()
            out['got'] = RF._fit('W' * 300_000, True, 10, 400)
            out['seconds'] = time.monotonic() - t0
            done.set()

        threading.Thread(target=work, daemon=True).start()
        self.assertTrue(done.wait(20), 'still running after 20 seconds: it takes the square of the length')
        self.assertLess(out['seconds'], 2.0)
        self.assertTrue(out['got'].endswith(RF._ELLIPSIS))
        self.assertLessEqual(RF._width(out['got'], True, 10), 400)


class TestAnUpdateReceiptWithJunkTimesIsReadAsZero(unittest.TestCase):
    """Found by the property tests of 8.0.0 as a saved example that nobody had fixed: `{'queued_at': [None]}` raised TypeError out of the verdict of an image update."""

    def test_no_stored_time_that_is_not_a_number_raises(self):
        import image_autoupdate as IA

        for junk in ([None], {}, [], 'x', None, True, float('nan'), float('inf'), {'a': 1}, '12'):
            for field in ('queued_at', 'verify_at'):
                with self.subTest(junk=repr(junk), field=field):
                    state, detail = IA.verify({field: junk}, {'reported_at': junk}, 100)
                    self.assertIn(state, ('pending', 'ok', 'not_updated', 'unhealthy', 'unverified'))
        self.assertEqual(IA.verify({'verify_at': 50, 'queued_at': 10}, {'reported_at': 20, 'items': []}, 100)[0], 'unverified' if 100 >= 50 + IA.VERIFY_GRACE_S else 'pending')

    def test_a_number_is_read_as_before(self):
        import image_autoupdate as IA

        self.assertEqual((IA._whole(5), IA._whole('7'), IA._whole(3.9), IA._whole(None), IA._whole(True)), (5, 7, 3, 0, 0))


class TestThePinnedCountsAreKeptForAWhile(H._Case):
    def setUp(self):
        super().setUp()
        self.runs = []
        real = self.api._query_run_one
        self.api._query_run_one = lambda body: (self.runs.append(body.get('entity')), real(body))[1]

    def total(self, who='alice'):
        got = self.card(who)
        self.assertTrue(got['items'], got)
        return got['items'][0]

    def test_the_second_refresh_does_not_scan_again(self):
        self.templates(**{'1': {}})
        self.pin('alice', H.tid(1))
        self.assertEqual(self.total()['total'], 3)
        self.assertEqual(self.total()['total'], 3)
        self.assertEqual(len(self.runs), 1, 'one scan for two refreshes')

    def test_a_count_is_as_old_as_the_time_allows_and_not_older(self):
        self.templates(**{'1': {}})
        self.pin('alice', H.tid(1))
        self.assertEqual(self.total()['total'], 3)
        devs = self.api.load(self.api.DEVICES_FILE)
        devs['d9'] = {'id': 'd9', 'name': 'web09', 'group': 'web', 'tenant_id': 'default', 'last_seen': self.now, 'sysinfo': {}}
        self.api.save(self.api.DEVICES_FILE, devs)
        self.assertEqual(self.total()['total'], 3, 'the host that came in is not counted until the count is asked for again')
        for key, (expires, *rest) in list(self.api._PINNED_COUNTS.items()):       # the time passes
            self.api._PINNED_COUNTS[key] = (time.time() - 1, *rest)
        self.assertEqual(self.total()['total'], 4)

    def test_the_time_is_the_one_in_the_setting(self):
        self.api.HOME_QUERY_CACHE_S = 0
        self.templates(**{'1': {}})
        self.pin('alice', H.tid(1))
        self.total()
        self.total()
        self.assertEqual(len(self.runs), 2)

    def test_another_person_or_another_tenant_has_a_count_of_their_own(self):
        self.tenancy()
        devs = self.api.load(self.api.DEVICES_FILE)
        for d in devs.values():                     # the field the product reads a host's tenant from
            d['tenant'] = d['tenant_id']
        self.api.save(self.api.DEVICES_FILE, devs)
        self.templates(**{'1': {'tenant': 'default'}})
        self.pin('alice', H.tid(1))
        self.pin('tina', H.tid(1))
        self.assertEqual(self.total('alice')['total'], 3, 'the operator sees every tenant')
        self.assertEqual(self.card('tina')['items'][0].get('gone'), True, 'a query of another tenant is gone, as it was, and nothing of alice\'s count reaches it')
        self.templates(**{'1': {'tenant': 'tenantB', 'visibility': 'shared'}})
        self.api._PINNED_COUNTS.clear()
        self.assertEqual(self.total('alice')['total'], 3)
        self.assertEqual(self.total('tina')['total'], 1, 'tina sees her own tenant\'s host only, whatever alice was told a moment before')

    def test_the_same_person_in_another_role_is_asked_again(self):
        self.api.save(self.api.ROLES_FILE, {'roles': [{'name': 'dbonly', 'permissions': [], 'scope': {'type': 'groups', 'values': ['db']}}]})
        self.templates(**{'1': {}})
        self.pin('alice', H.tid(1))
        self.assertEqual(self.total()['total'], 3)
        users = self.api.load(self.api.USERS_FILE)
        users['alice']['role'] = 'dbonly'
        self.api.save(self.api.USERS_FILE, users)
        self.assertEqual(self.total()['total'], 0, 'a role that sees the db hosts only counts no web host, and is not told the 3 of the role she had a moment ago')

    def test_the_same_person_in_another_tenant_is_asked_again(self):
        self.tenancy()
        devs = self.api.load(self.api.DEVICES_FILE)
        for d in devs.values():
            d['tenant'] = d['tenant_id']
        self.api.save(self.api.DEVICES_FILE, devs)
        self.templates(**{'1': {'tenant': 'tenantB', 'visibility': 'shared'}})
        self.pin('alice', H.tid(1))
        self.assertEqual(self.total()['total'], 3, 'the operator sees every tenant')
        users = self.api.load(self.api.USERS_FILE)
        users['alice']['tenant_id'] = 'tenantB'
        self.api.save(self.api.USERS_FILE, users)
        self.assertEqual(self.total()['total'], 1, 'moved into tenant B she sees its host and no other')

    def test_two_people_of_one_role_and_tenant_are_not_told_each_others_count_when_the_entity_tells_them_apart(self):
        loader, fields = self.api._QE_ENTITIES['devices']

        def by_person():
            rows = loader()
            who = self.api.verify_token(self.api.get_token_from_request())[0]
            return rows[:1] if who == 'carol' else rows

        self.api._QE_ENTITIES['devices'] = (by_person, fields)
        self.addCleanup(self.api._QE_ENTITIES.__setitem__, 'devices', (loader, fields))
        self.templates(**{'1': {}})
        self.pin('bob', H.tid(1))
        self.pin('carol', H.tid(1))
        self.assertEqual((self.total('bob')['total'], self.total('carol')['total']), (3, 1))

    def test_a_query_that_was_edited_is_asked_again(self):
        self.templates(**{'1': {}})
        self.pin('alice', H.tid(1))
        self.assertEqual(self.total()['total'], 3)
        self.templates(**{'1': {'where': H.DB}})
        self.assertEqual(self.total()['total'], 1, 'the same id with another predicate is another query')

    def test_a_query_that_fails_is_not_kept(self):
        self.templates(**{'1': {'where': {'and': [{'field': 'no_such_field', 'op': 'eq', 'value': 'x'}]}}})
        self.pin('alice', H.tid(1))
        self.assertEqual(self.total().get('error'), True)
        self.total()
        self.assertEqual(len(self.runs), 2)

    def test_the_cache_does_not_grow_without_end(self):
        self.templates(**{'1': {}})
        self.pin('alice', H.tid(1))
        for n in range(600):
            self.api._PINNED_COUNTS[('someone%d' % n, 'admin', 'None', 'x', 'y')] = (time.time() - 1, 1, False)
        self.total()
        self.assertLess(len(self.api._PINNED_COUNTS), 100, 'the old ones went when it passed five hundred')


if __name__ == '__main__':
    unittest.main()
