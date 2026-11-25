#!/usr/bin/env python3
"""8.0.2 (G16): saved queries on Home.

A person pins up to five of the Data Explorer's saved queries with **Show on Home**, and the **Saved queries** card on Home shows how many rows each matches now. The pins are
the account's own (`ui_prefs.home_queries`). The tests hold:

  * the pins the server keeps: ids as the store makes them, once each, five at most, and nothing else;
  * the card: each pin is run as the caller, so the count is the Data Explorer's own count for that caller; a pin that is deleted, another tenant's, another person's private
    query or not a Data Explorer query is the same "gone" answer, and a query that no longer runs does not take the others down;
  * the rule for who may read a saved query is ONE function that the list and the card both ask (`_qt_readable`), checked as a matrix of callers and queries;
  * a pin is a person's: an API key whose free-text name is an account does not read that account's pins;
  * the page's own code runs under node: a name is text, and pinning, unpinning and the limit of five behave.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-savedq-'))
_TESTS = Path(__file__).resolve().parent
_ROOT = _TESTS.parent
_JS = _ROOT / 'server' / 'html' / 'static' / 'js'
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

import srcpin  # noqa: E402
from test_ip_intel import _fresh_api  # noqa: E402
from test_v800_push_mark import _run  # noqa: E402

_NODE = shutil.which('node')
WEB = {'and': [{'field': 'group', 'op': 'eq', 'value': 'web'}]}
ALL = {'and': [{'field': 'group', 'op': 'ne', 'value': 'nothing-has-this-group'}]}
DB = {'and': [{'field': 'group', 'op': 'eq', 'value': 'db'}]}


def setUpModule():
    import api_guard

    api_guard.save(__name__)


def tearDownModule():
    import api_guard

    api_guard.restore(__name__)


def tid(n):
    return '%016x' % (0xA1B2C3D4E5F60000 + n)


class _Case(unittest.TestCase):

    def setUp(self):
        self.api = _fresh_api()
        self.api._run_detached = lambda fn: None
        self.now = int(time.time())
        self.api.save(self.api.USERS_FILE, {
            'alice': {'role': 'admin', 'tenant_id': 'default'},
            'bob': {'role': 'viewer', 'tenant_id': 'default'},
            'carol': {'role': 'viewer', 'tenant_id': 'default'},
            'tina': {'role': 'admin', 'tenant_id': 'tenantB'},
        })
        devs = {}
        for i, (name, group, tenant) in enumerate((('web01', 'web', 'default'), ('web02', 'web', 'default'), ('db01', 'db', 'default'), ('web03', 'web', 'tenantB'))):
            devs['d%d' % i] = {'id': 'd%d' % i, 'name': name, 'group': group, 'tenant_id': tenant, 'last_seen': self.now, 'sysinfo': {}}
        self.api.save(self.api.DEVICES_FILE, devs)
        self.tok = {u: self.api._mint_session(u) for u in ('alice', 'bob', 'carol', 'tina')}
        self.api._LOAD_CACHE.clear()

    # ── the installation ──
    def tenancy(self):
        self.api.save(self.api.TENANTS_FILE, {'default': {'name': 'Default', 'status': 'active', 'builtin': True}, 'tenantB': {'name': 'B', 'status': 'active'}})
        cfg = dict(self.api.load(self.api.CONFIG_FILE) or {})
        cfg['tenancy_enforced'] = True
        self.api.save(self.api.CONFIG_FILE, cfg)
        self.api._LOAD_CACHE.clear()

    def templates(self, **rows):
        """Put saved queries in the store as they are kept: {n: {name, owner, ...}} with the defaults of a predicate query on the devices."""
        store = {}
        for n, kw in rows.items():
            t = {'id': tid(int(n)), 'name': 'Query %s' % n, 'kind': 'predicate', 'entity': 'devices', 'where': WEB, 'params': {}, 'sort': None, 'sort_desc': False,
                 'visibility': 'shared', 'owner': 'alice', 'created': self.now, 'tenant': 'default'}
            t.update(kw)
            store[t['id']] = t
        self.api.save(self.api.QUERY_TEMPLATES_FILE, store)
        self.api._LOAD_CACHE.clear()
        return store

    def pin(self, user, *ids):
        users = self.api.load(self.api.USERS_FILE)
        users[user]['ui_prefs'] = {'home_queries': list(ids)}
        self.api.save(self.api.USERS_FILE, users)
        self.api._LOAD_CACHE.clear()

    # ── a request ──
    def call(self, fn, token, qs='', path='/api/x', body=None, method='GET'):
        got = []
        env = {'HTTP_AUTHORIZATION': 'Bearer ' + token, 'QUERY_STRING': qs, 'PATH_INFO': path}
        self.api._LOAD_CACHE.clear()
        st, answer = _run(self.api, lambda: got.append(fn()), body, method=method, env=env)
        return got[0] if got else (st, answer)

    def card(self, who='alice', token=None):
        return self.call(self.api._pinned_queries_widget, token or self.tok[who])

    def main(self, who, path, qs='', body=None, method='GET'):
        try:
            return self.call(self.api.main, self.tok[who], qs=qs, path=path, body=body, method=method)
        except self.api.HTTPError as e:                # a conditional GET raises its answer itself
            return e.status, e.body

    def listed(self, who):
        st, got = self.main(who, '/api/query/templates')
        self.assertEqual(st, 200, got)
        return {t['id'] for t in got['templates']}


class TestThePinsTheServerKeeps(_Case):

    def S(self, doc):
        return self.api._sanitise_ui_prefs(doc)

    def test_ids_as_the_store_makes_them_once_each_in_order(self):
        self.assertEqual(self.S({'home_queries': [tid(3), tid(1), tid(3), tid(2)]}), {'home_queries': [tid(3), tid(1), tid(2)]})

    def test_five_at_most_and_the_first_five_win(self):
        got = self.S({'home_queries': [tid(i) for i in range(9)]})['home_queries']
        self.assertEqual(got, [tid(i) for i in range(5)])
        self.assertEqual(len(got), self.api.MAX_HOME_QUERIES)

    def test_what_is_not_an_id_is_dropped(self):
        near = [tid(1).upper(), tid(1)[:-1], tid(1) + '0', ' ' + tid(1), tid(1) + '\n', '١٢٣٤٥٦٧٨٩٠١٢٣٤٥٦', 'g' * 16, '', None, 5, 1.5, [tid(1)], {'id': tid(1)}, True]
        self.assertEqual(self.S({'home_queries': near + [tid(2)]}), {'home_queries': [tid(2)]})

    def test_a_value_of_the_wrong_kind_is_not_kept_and_costs_the_rest_nothing(self):
        for bad in (None, 5, 'x', {}, {tid(1): 1}, True, []):
            with self.subTest(bad=bad):
                self.assertEqual(self.S({'home_queries': bad, 'temp_unit': 'f'}), {'temp_unit': 'f'})

    def test_it_is_not_taken_for_a_table(self):
        self.assertEqual(self.S({'home_queries': {'density': 'compact'}}), {}, 'a map under this name must not become a per-table entry')

    def test_it_is_kept_by_the_real_route_and_read_back(self):
        st, got = self.main('alice', '/api/ui-prefs', body={'home_queries': [tid(1), 'nope', tid(2)]}, method='POST')
        self.assertEqual(st, 200, got)
        self.assertEqual(got['prefs']['home_queries'], [tid(1), tid(2)])
        st, got = self.main('alice', '/api/ui-prefs')
        self.assertEqual(got['home_queries'], [tid(1), tid(2)])


class TestTheCard(_Case):

    def setUp(self):
        super().setUp()
        self.templates(**{'1': {'name': 'Web hosts', 'where': WEB}, '2': {'name': 'Database hosts', 'where': DB}, '3': {'name': 'Everything', 'where': ALL}})

    def test_each_pin_is_a_count_in_the_order_it_was_pinned(self):
        self.pin('alice', tid(3), tid(1), tid(2))
        items = self.card('alice')['items']
        self.assertEqual([(i['name'], i['total'], i['truncated'], i['entity']) for i in items],
                         [('Everything', 4, False, 'devices'), ('Web hosts', 3, False, 'devices'), ('Database hosts', 1, False, 'devices')])
        self.assertEqual([i['id'] for i in items], [tid(3), tid(1), tid(2)])

    def test_the_count_is_the_data_explorers_own_count_for_that_caller(self):
        """The same query asked of POST /api/query by the same caller, with the fleet confined to a tenant and without."""
        for tenancy in (False, True):
            with self.subTest(tenancy=tenancy):
                if tenancy:
                    self.tenancy()
                self.templates(**{'1': {'where': WEB, 'tenant': 'default'}, '3': {'where': ALL, 'tenant': 'default'}})
                for who in ('alice', 'bob', 'tina'):
                    self.pin(who, tid(1), tid(3))
                    items = self.card(who)['items']
                    for it in items:
                        if it.get('gone'):
                            continue
                        t = {tid(1): WEB, tid(3): ALL}[it['id']]
                        st, ans = self.main(who, '/api/query', body={'entity': 'devices', 'where': t, 'limit': 1}, method='POST')
                        self.assertEqual(st, 200, ans)
                        self.assertEqual(it['total'], ans['meta']['total'], (who, tenancy, it))
        self.tenancy()
        self.pin('tina', tid(1))
        self.assertEqual(self.card('tina')['items'], [{'id': tid(1), 'gone': True}], 'control: tenant B cannot read a query of the default tenant, so nothing is run')

    def test_a_pin_with_nothing_behind_it_is_gone_whatever_the_reason(self):
        """Deleted, never existed, another person's private query, a query of another tenant and a query of another kind all read the same, so an id says nothing."""
        self.templates(**{'1': {'where': WEB}, '2': {'visibility': 'private', 'owner': 'bob', 'where': DB}, '3': {'kind': 'fleet', 'entity': '', 'where': None, 'params': {'group': 'web'}},
                          '4': {'tenant': 'tenantB', 'owner': 'tina', 'where': ALL}})
        self.tenancy()
        self.pin('carol', tid(99), tid(2), tid(3), tid(4), tid(1))
        got = self.card('carol')['items']
        self.assertEqual(got[:4], [{'id': tid(n), 'gone': True} for n in (99, 2, 3, 4)])
        self.assertEqual((got[4]['id'], got[4]['total']), (tid(1), 3), 'control: a shared query of her own tenant is run')

    def test_a_query_that_no_longer_runs_is_marked_and_the_others_still_count(self):
        self.templates(**{'1': {'where': {'and': [{'field': 'a_field_that_was_taken_out', 'op': 'eq', 'value': 1}]}, 'name': 'Old'}, '2': {'where': DB, 'name': 'Fine'},
                          '3': {'entity': 'an_entity_that_is_gone', 'name': 'Gone entity'}, '4': {'where': {'and': [{'field': 'group', 'op': 'is_a_made_up_operator', 'value': 1}]}, 'name': 'Odd'}})
        self.pin('alice', tid(1), tid(2), tid(3), tid(4))
        items = self.card('alice')['items']
        self.assertEqual([(i['name'], i.get('error'), i.get('total')) for i in items], [('Old', True, None), ('Fine', None, 1), ('Gone entity', True, None), ('Odd', True, None)])

    def test_a_hand_edited_document_cannot_make_the_card_run_more_than_five(self):
        self.templates(**{str(n): {'name': 'Query %d' % n, 'where': WEB} for n in range(1, 11)})
        calls = []
        real = self.api._query_run_one
        self.api._query_run_one = lambda body: (calls.append(body), real(body))[1]
        users = self.api.load(self.api.USERS_FILE)
        users['alice']['ui_prefs'] = {'home_queries': [tid(1)] * 3 + [tid(n) for n in range(1, 11)]}
        self.api.save(self.api.USERS_FILE, users)
        self.api._LOAD_CACHE.clear()
        items = self.card('alice')['items']
        self.assertEqual(len(calls), self.api.MAX_HOME_QUERIES, 'ten different queries are listed and five are run')
        self.assertEqual(len(items), len(calls))
        self.assertEqual([i['id'] for i in items], [tid(n) for n in range(1, 6)], 'the first five, each once (the first was listed three times)')

    def test_an_answer_of_the_wrong_shape_is_an_error_row_and_not_a_count(self):
        """`_query_run_one` answers (status, payload). Whatever else it answers, the card draws no number from it and the other rows still count."""
        shapes = [(200, {'meta': {'total': '5'}}), (200, {'meta': {'total': True}}), (200, {'meta': 'x'}), (200, {}), (200, None), (400, {'error': 'x'}), (500, None), (200, {'meta': {'total': 7}})]
        self.templates(**{str(n): {'name': 'Query %d' % n} for n in range(1, 6)})
        real = self.api._query_run_one
        answers = iter(shapes)
        self.api._query_run_one = lambda body: next(answers)
        try:
            self.pin('alice', *[tid(n) for n in range(1, 6)])
            items = self.card('alice')['items']
            self.assertEqual([bool(i.get('error')) for i in items], [True] * 5)
            self.assertTrue(all('total' not in i for i in items), items)
            self.pin('alice', tid(1), tid(2), tid(3))
            items = self.card('alice')['items']
            self.assertEqual([(bool(i.get('error')), i.get('total')) for i in items], [(True, None), (True, None), (False, 7)], 'control: a real answer is a count')

            def boom(body):
                raise RuntimeError('boom')
            self.api._query_run_one = boom
            self.pin('alice', tid(1), tid(2))
            self.assertEqual([bool(i.get('error')) for i in self.card('alice')['items']], [True, True], 'a query that raises is an error row, not a failure of the card')
        finally:
            self.api._query_run_one = real

    def test_a_document_of_the_wrong_shape_is_an_empty_card_and_not_an_error(self):
        for name, prefs in (('not a map', 'x'), ('pins are a map', {'home_queries': {'a': 1}}), ('pins are text', {'home_queries': 'abc'}), ('pins hold junk', {'home_queries': [None, 5, ['x']]})):
            with self.subTest(name):
                users = self.api.load(self.api.USERS_FILE)
                users['alice']['ui_prefs'] = prefs
                self.api.save(self.api.USERS_FILE, users)
                self.assertEqual(self.card('alice'), {'items': []})

    def test_a_template_store_of_the_wrong_kind_is_gone_for_every_pin(self):
        self.pin('alice', tid(1))
        for bad in ([], 'x', None, 5):
            self.api.save(self.api.QUERY_TEMPLATES_FILE, bad if isinstance(bad, dict) else {})
        self.api._LOAD_CACHE.clear()
        self.assertEqual(self.card('alice')['items'], [{'id': tid(1), 'gone': True}])

    def test_a_failure_of_its_own_is_an_empty_datum(self):
        self.pin('alice', tid(1))
        real = self.api._load_ro
        self.api._load_ro = lambda *a, **k: (_ for _ in ()).throw(RuntimeError('boom'))
        try:
            self.assertEqual(self.card('alice'), {})
        finally:
            self.api._load_ro = real

    def test_a_name_is_cut_where_the_store_cuts_it(self):
        self.templates(**{'1': {'name': 'n' * 500}})
        self.pin('alice', tid(1))
        self.assertEqual(len(self.card('alice')['items'][0]['name']), 80)


class TestWhoReadsWhat(_Case):
    """The list of saved queries and the card ask one function. Every caller against every query, each both ways."""

    def test_the_card_says_gone_exactly_for_what_the_list_does_not_show(self):
        for tenancy in (False, True):
            with self.subTest(tenancy=tenancy):
                self.setUp()
                self.templates(**{
                    '1': {'owner': 'alice', 'visibility': 'private'},
                    '2': {'owner': 'alice', 'visibility': 'shared'},
                    '3': {'owner': 'bob', 'visibility': 'private'},
                    '4': {'owner': 'tina', 'visibility': 'shared', 'tenant': 'tenantB'},
                    '5': {'owner': 'tina', 'visibility': 'private', 'tenant': 'tenantB'},
                })
                legacy = dict(self.api.load(self.api.QUERY_TEMPLATES_FILE))
                legacy[tid(6)] = {'id': tid(6), 'name': 'Legacy', 'entity': 'devices', 'where': WEB, 'owner': 'dave'}        # no kind, no visibility, no tenant
                self.api.save(self.api.QUERY_TEMPLATES_FILE, legacy)
                if tenancy:
                    self.tenancy()
                ids = [tid(n) for n in range(1, 7)]
                seen = 0
                for who in ('alice', 'bob', 'carol', 'tina'):
                    self.pin(who, *ids[:5])
                    on_card = {i['id'] for i in self.card(who)['items'] if not i.get('gone')}
                    self.pin(who, ids[5])
                    on_card |= {i['id'] for i in self.card(who)['items'] if not i.get('gone')}
                    in_list = self.listed(who) & set(ids)
                    self.assertEqual(on_card, in_list, (who, tenancy))
                    seen += len(in_list)
                self.assertGreater(seen, 8, 'the matrix measured something')
        self.assertIn(tid(3), self.listed('alice'), 'control: an administrator reads a private query of someone else, in the list as on the card')
        self.assertNotIn(tid(3), self.listed('carol'))

    def test_the_list_and_the_card_ask_the_same_function(self):
        src = (_ROOT / 'server' / 'cgi-bin' / 'api.py').read_text()
        for name in ('handle_query_templates', '_pinned_queries_widget'):
            self.assertIn('_qt_readable(', srcpin.py_function(src, name), name)


class TestAPinIsAPersons(_Case):

    def test_an_api_key_named_like_an_account_reads_none_of_its_pins(self):
        self.templates(**{'1': {'where': WEB}})
        self.pin('alice', tid(1))
        raw = 'k' * 40
        self.api.save(self.api.APIKEYS_FILE, {'k1': {'key_hash': self.api._apikey_hash(raw), 'user': 'alice', 'role': 'admin', 'active': True, 'name': 'ci'}})
        self.api._LOAD_CACHE.clear()
        self.assertEqual(self.card(token=raw), {'items': []})
        self.assertEqual(len(self.card('alice')['items']), 1, 'control: alice herself reads her pin')

    def test_no_token_is_no_card(self):
        self.pin('alice', tid(1))
        self.assertEqual(self.call(self.api._pinned_queries_widget, ''), {'items': []})

    def test_one_person_never_reads_another_persons_pins(self):
        self.templates(**{'1': {'where': WEB}})
        self.pin('alice', tid(1))
        self.assertEqual(self.card('bob'), {'items': []})


class TestOnTheHomePayload(_Case):

    def setUp(self):
        super().setUp()
        self.templates(**{'1': {'name': 'Web hosts', 'where': WEB}})
        self.pin('alice', tid(1))

    def test_it_is_built_when_asked_and_costs_nothing_when_not(self):
        calls = []
        real = self.api._pinned_queries_widget
        self.api._pinned_queries_widget = lambda: (calls.append(1), real())[1]
        try:
            got = self.call(lambda: self.api._dashboard_extra_widgets({}, {}, self.now, want={'vpn'}), self.tok['alice'])
            self.assertNotIn('savedqueries', got)
            self.assertEqual(calls, [])
            got = self.call(lambda: self.api._dashboard_extra_widgets({}, {}, self.now, want={'savedqueries'}), self.tok['alice'])
            self.assertEqual(len(calls), 1)
            self.assertEqual(got['savedqueries']['items'][0]['total'], 3)
            got = self.call(lambda: self.api._dashboard_extra_widgets({}, {}, self.now, want=None), self.tok['alice'])
            self.assertIn('savedqueries', got, 'with no hint every widget is built')
        finally:
            self.api._pinned_queries_widget = real

    def test_through_the_real_route_each_caller_gets_their_own(self):
        st, got = self.main('alice', '/api/home', qs='w=savedqueries')
        self.assertEqual(st, 200, got)
        self.assertEqual([(i['name'], i['total']) for i in got['widgets']['savedqueries']['items']], [('Web hosts', 3)])
        st, got = self.main('bob', '/api/home', qs='w=savedqueries')
        self.assertEqual(st, 200, got)
        self.assertEqual(got['widgets']['savedqueries'], {'items': []}, 'bob pinned nothing: the card says how to')

    def test_the_pin_the_person_saved_is_the_pin_the_card_reads(self):
        st, got = self.main('carol', '/api/ui-prefs', body={'home_queries': [tid(1)]}, method='POST')
        self.assertEqual(st, 200, got)
        st, got = self.main('carol', '/api/home', qs='w=savedqueries')
        self.assertEqual(got['widgets']['savedqueries']['items'][0]['total'], 3)


class TestTheListsAgree(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location('api_v802_savedq_lists', _ROOT / 'server' / 'cgi-bin' / 'api.py')
        cls.api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.api)

    def test_the_key_is_in_both_lists_in_the_same_place(self):
        src = (_JS / 'app.js').read_text()
        client = re.findall(r"key:\s*'([a-z]+)'", src.split('const DASH_WIDGETS = [', 1)[1].split('];', 1)[0])
        self.assertEqual(client, list(self.api.DASHBOARD_WIDGETS))
        self.assertEqual(client.index('savedqueries'), client.index('newswatch') + 1)

    def test_the_card_is_on_the_page_and_off_until_a_person_turns_it_on(self):
        html = (_ROOT / 'server' / 'html' / 'index.html').read_text()
        card = html.split('id="home-w-savedqueries"', 1)[1].split('</div></div>', 1)[0]
        self.assertIn('data-widget="savedqueries"', card)
        self.assertIn('id="home-w-savedqueries-body"', card)
        self.assertIn('Saved queries</div>', card)
        self.assertIn('dash-off', html.split('id="home-w-savedqueries"', 1)[0].rsplit('<div', 1)[1])

    def test_the_server_and_the_page_agree_on_how_many(self):
        src = (_JS / 'app.js').read_text()
        self.assertEqual(int(re.search(r'const _QE_PIN_MAX = (\d+);', src).group(1)), self.api.MAX_HOME_QUERIES)

    def test_opening_a_query_loads_the_page_before_it_applies_the_query(self):
        body = srcpin.js_function((_JS / 'app.js').read_text(), 'qeOpenPinned')
        order = [body.index(x) for x in ("showPage('dataexplorer'", 'await loadQueryPage()', 'await qeRunTemplate(id)')]
        self.assertEqual(order, sorted(order))

    def test_taking_a_pin_off_the_card_reaches_the_server_before_home_asks_again(self):
        body = srcpin.js_function((_JS / 'app.js').read_text(), 'qeUnpinHome')
        self.assertLess(body.index('await flushUiPrefs()'), body.index('loadHome()'))


@unittest.skipUnless(_NODE, 'node not installed')
class TestThePageCode(unittest.TestCase):
    """The real functions of app.js run under node, with the few things around them as stand-ins (the prefs object, the toast, the scheduler of the save and the redraw)."""

    @classmethod
    def setUpClass(cls):
        app = (_JS / 'app.js').read_text()
        esc = [ln for ln in app.splitlines() if ln.startswith('function escHtml(s) {') and ln.rstrip().endswith('}')]
        assert len(esc) == 1, 'escHtml is one line of app.js'
        pin_max = [ln for ln in app.splitlines() if ln.startswith('const _QE_PIN_MAX = ')]
        assert len(pin_max) == 1
        parts = esc + pin_max + [srcpin.js_function(app, n) for n in ('escAttr', '_miniRows', '_savedQueriesHtml', '_qePins', '_qeSetPins', 'qeTogglePin')]
        cls.script = ('let _uiPrefs = {}; const toasts = []; let flushes = 0, redraws = 0;\n'
                      'function toast(m, t) { toasts.push([m, t]); }\nfunction _scheduleFlushUiPrefs() { flushes++; }\nfunction qeLoadTemplates() { redraws++; }\n'
                      + '\n'.join(parts) + '\n')

    def run_js(self, tail):
        d = Path(tempfile.mkdtemp(prefix='rp-savedq-js-'))
        try:
            f = d / 'run.js'
            f.write_text(self.script + tail)
            r = subprocess.run([_NODE, str(f)], capture_output=True, text=True, timeout=60)
        finally:
            shutil.rmtree(d, ignore_errors=True)
        if r.returncode != 0:
            raise AssertionError('node failed: ' + r.stderr[-800:])
        return json.loads(r.stdout)

    def card(self, data):
        return self.run_js('console.log(JSON.stringify(_savedQueriesHtml(%s)));\n' % json.dumps(data))

    def test_the_harness_ran_the_real_function(self):
        html = self.card({'items': [{'id': tid(1), 'name': 'Web hosts', 'total': 3}]})
        self.assertIn('Web hosts', html)
        self.assertIn('dm-r', html)

    def test_a_count_a_truncated_count_and_the_link_to_the_page(self):
        html = self.card({'items': [{'id': tid(1), 'name': 'A', 'total': 3}, {'id': tid(2), 'name': 'B', 'total': 100000, 'truncated': True}]})
        self.assertIn('<span class="dm-r ">3</span>', html)
        self.assertIn('<span class="dm-r ">100000+</span>', html)
        self.assertIn('data-action="showPage" data-arg="dataexplorer"', html)
        self.assertIn('data-action="qeOpenPinned" data-arg="q-' + tid(1) + '"', html)

    def test_an_id_that_looks_like_a_number_still_goes_through_as_text(self):
        for pid in ('1234567890123456', '12e4567890123456', '0000000000000001'):
            with self.subTest(pid=pid):
                self.assertIn('data-arg="q-' + pid + '"', self.card({'items': [{'id': pid, 'name': 'x', 'total': 1}]}))

    def test_nothing_pinned_says_how_to_pin_and_the_other_kinds_of_row(self):
        for empty in (None, {}, {'items': []}, {'items': 'x'}, {'items': [None, 5, {'name': 'no id'}]}):
            with self.subTest(empty=empty):
                html = self.card(empty)
                self.assertIn('Use Show on Home on a saved query', html)
                self.assertNotIn('dm-r', html)
        gone = self.card({'items': [{'id': tid(1), 'gone': True}]})
        self.assertIn('A saved query that is no longer there', gone)
        self.assertIn('data-action="qeUnpinHome" data-arg="q-' + tid(1) + '"', gone)
        bad = self.card({'items': [{'id': tid(1), 'name': 'Old', 'error': True}, {'id': tid(2), 'name': 'NaN', 'total': None}]})
        self.assertEqual(bad.count('Could not run'), 2)
        self.assertIn('c-amber', bad)

    def test_a_name_is_text(self):
        evil = '<img src=x onerror=alert(1)>"\'&'
        html = self.card({'items': [{'id': tid(1), 'name': evil, 'total': 1}]})
        self.assertNotIn('<img', html)
        self.assertIn('&lt;img src=x onerror=alert(1)&gt;', html)
        html = self.card({'items': [{'id': '"><script>1</script>', 'name': 'x', 'total': 1}]})
        self.assertNotIn('<script', html)

    def test_a_count_of_the_wrong_kind_is_not_drawn_as_a_number(self):
        for total in ('<b>3</b>', None, 'many', [3], {'a': 1}):
            with self.subTest(total=total):
                html = self.card({'items': [{'id': tid(1), 'name': 'x', 'total': total}]})
                self.assertIn('Could not run', html)
                self.assertNotIn('<b>', html)

    def test_pinning_unpinning_and_the_limit_of_five(self):
        ids = [tid(i) for i in range(1, 8)]
        got = self.run_js('const ids = ' + json.dumps(ids) + """; const out = {};
qeTogglePin('q-' + ids[0]); out.one = _uiPrefs.home_queries.slice();
qeTogglePin('q-' + ids[1]); out.two = _uiPrefs.home_queries.slice();
qeTogglePin('q-' + ids[0]); out.off = _uiPrefs.home_queries.slice();
for (const id of ids.slice(2, 6)) qeTogglePin('q-' + id);
out.full = _uiPrefs.home_queries.length; out.toastsBefore = toasts.length;
qeTogglePin('q-' + ids[6]); out.refused = _uiPrefs.home_queries.length; out.toast = toasts.slice(); out.has7 = _uiPrefs.home_queries.includes(ids[6]);
out.flushes = flushes; out.redraws = redraws;
console.log(JSON.stringify(out));
""")
        self.assertEqual(got['one'], [ids[0]])
        self.assertEqual(got['two'], [ids[0], ids[1]])
        self.assertEqual(got['off'], [ids[1]], 'a second toggle of the same id takes it off')
        self.assertEqual((got['full'], got['toastsBefore']), (5, 0))
        self.assertEqual((got['refused'], got['has7']), (5, False), 'five is the most: the sixth is refused and nothing changes')
        self.assertEqual(got['toast'], [['Five queries is the most on Home: remove one first', 'warning']])
        self.assertEqual(got['flushes'], 7, 'each of the seven changes is saved and the refused one is not')
        self.assertEqual(got['redraws'], 7, 'and the list is drawn again after each')

    def test_the_last_pin_taken_off_leaves_no_key_and_junk_in_the_prefs_is_ignored(self):
        got = self.run_js('const a = %s, b = %s; const out = {};' % (json.dumps(tid(1)), json.dumps(tid(2))) + """
_uiPrefs.home_queries = [5, null, a, ['x']];
out.read = _qePins();
qeTogglePin('q-' + a); out.keyAfterTheLastWasTakenOff = Object.prototype.hasOwnProperty.call(_uiPrefs, 'home_queries');
qeTogglePin('q-' + b); out.again = _uiPrefs.home_queries;
_uiPrefs.home_queries = 'abc'; out.text = _qePins();
_uiPrefs.home_queries = {a: 1}; out.map = _qePins();
console.log(JSON.stringify(out));
""")
        self.assertEqual(got['read'], [tid(1)])
        self.assertEqual(got['keyAfterTheLastWasTakenOff'], False)
        self.assertEqual(got['again'], [tid(2)])
        self.assertEqual((got['text'], got['map']), ([], []))


if __name__ == '__main__':
    unittest.main()
