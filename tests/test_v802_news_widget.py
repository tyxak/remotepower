#!/usr/bin/env python3
"""8.0.2 (G28): the Security news widget on Home.

The widget is the platform operator's, as the page behind it is: the software an item names comes from every host of the installation. It shows the number the red ! of the tab and
the sidebar shows (items that name software that runs on a host and that nobody cleared), how many critical items were found in the last three days, how many feeds failed at their
last read, when the feeds were last read and the newest item that counts. The tests hold four things:

  * the numbers come from the same rule as the mark (`_counts`), so the widget and the sidebar cannot disagree;
  * nobody but the platform operator is given the datum, and the store is not read for anyone else or for a page that did not ask for the widget;
  * the two lists of widgets, the card, the layout and the seed agree on the key;
  * what a feed sent goes into the page as text: the real renderer runs under node with a hostile headline and links.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-newswidget-'))
_TESTS = Path(__file__).resolve().parent
_ROOT = _TESTS.parent
_JS = _ROOT / 'server' / 'html' / 'static' / 'js'
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

import news_watch as N  # noqa: E402
import srcpin  # noqa: E402
from test_v800_push_mark import _run  # noqa: E402
from test_v802_news_watch_sweep import FEED, NGINX, PHP, QUIET, SECOND, _Server  # noqa: E402

_NODE = shutil.which('node')


def setUpModule():
    import api_guard

    api_guard.save(__name__)


def tearDownModule():
    import api_guard

    api_guard.restore(__name__)


class _Widget(_Server):

    def setUp(self):
        super().setUp()
        self.hosts({'web01': (['nginx'], [('nginx', 443, 'world')])})

    def widget(self, token='k', now=None):
        """What `widget()` answers a caller with this token, run as a request does."""
        got = []
        _run(self.api, lambda: got.append(self.mod.widget(self.t if now is None else now)), None, method='GET', env={'HTTP_AUTHORIZATION': 'Bearer ' + token})
        return got[0]

    def found(self, *specs):
        """The first read of the feed (recorded, nothing raised) and a second that finds `specs` half an hour later."""
        self.poll(QUIET)
        self.poll(QUIET, *specs, advance=1800)

    def extra(self, want, token='k'):
        """The widgets the Home payload builds for a caller, for the keys the page asked for."""
        got = []
        _run(self.api, lambda: got.append(self.api._dashboard_extra_widgets({}, {}, self.t, want=want)), None, method='GET', env={'HTTP_AUTHORIZATION': 'Bearer ' + token})
        return got[0]


class TestTheNumbers(_Widget):

    def test_what_the_operator_is_told(self):
        self.found(NGINX)
        got = self.widget()
        self.assertEqual({k: got[k] for k in ('on', 'needs_a_look', 'recent', 'failing', 'feeds')}, {'on': True, 'needs_a_look': 1, 'recent': 1, 'failing': 0, 'feeds': 1})
        self.assertEqual(got['last_run'], self.t)
        top = got['newest']
        self.assertEqual((top['title'], top['seen_at']), (NGINX[0], self.state()['items'][0]['seen_at']))
        self.assertEqual([(r['name'], r['hosts']) for r in top['running']], [('nginx', 1)])

    def test_it_is_the_number_of_the_mark_and_of_the_page_in_every_state_of_the_items(self):
        """One rule, `_counts`, behind the sidebar, the tab and the widget: they are compared in each state an item can be in."""
        states = {
            'running': lambda: None,
            'only installed': lambda: self.hosts({'web01': (['sshd'], [])}),
            'cleared': lambda: self.request('/api/news-watch/clear', 'POST', body={'all': True}),
            'a host that runs it stopped': lambda: self.hosts({'web01': (['sshd'], [])}),
        }
        for name, change in states.items():
            with self.subTest(state=name):
                self.setUp()
                self.found(NGINX, SECOND)
                self.config(last_news_watch_run=int(time.time()))
                change()
                self.api._LOAD_CACHE.clear()
                widget = self.widget()['needs_a_look']
                page = self.get_page()['needs_a_look']
                mark = self.mod.attention(self.t)[0]
                self.assertEqual((widget, page), (mark, mark), name)
        self.setUp()
        self.found(NGINX, SECOND)
        self.assertEqual((self.widget()['needs_a_look'], self.mod.attention(self.t)[0]), (2, 2), 'control: two items count while they run')

    def test_an_item_that_names_software_that_is_only_installed_is_recent_and_not_a_look(self):
        self.hosts({'web01': (['sshd'], [])})
        self.found(PHP)
        got = self.widget()
        self.assertEqual((got['needs_a_look'], got['recent'], got['newest']), (0, 1, None))

    def test_the_first_read_and_an_item_too_old_to_act_on_are_not_recent(self):
        self.poll(NGINX)                                              # the first read of the feed: recorded as the baseline
        self.assertEqual(self.state()['items'][0]['outcome'], 'baseline')
        self.assertEqual((self.widget()['recent'], self.widget()['needs_a_look']), (0, 0))
        self.poll(NGINX, ('Critical NGINX flaw, old news', 'nginx', N.MAX_AGE_S + 3600), advance=1800)
        self.assertEqual(self.state()['items'][0]['outcome'], 'stale')
        self.assertEqual((self.widget()['recent'], self.widget()['needs_a_look']), (0, 0))
        self.poll(NGINX, ('Critical NGINX flaw, new this time', 'nginx'), advance=1800)
        self.assertEqual((self.widget()['recent'], self.widget()['needs_a_look']), (1, 1), 'control: a new item counts')

    def test_an_item_found_more_than_three_days_ago_is_neither(self):
        self.found(NGINX)
        st = self.state()
        st['items'][0]['seen_at'] = self.t - N.MAX_AGE_S - 60
        self.api.save(self.api.NEWS_WATCH_FILE, st)
        self.api._LOAD_CACHE.clear()
        got = self.widget()
        self.assertEqual((got['recent'], got['needs_a_look'], got['newest']), (0, 0, None))

    def test_a_cleared_item_is_recent_and_no_longer_a_look(self):
        self.found(NGINX)
        self.config(last_news_watch_run=int(time.time()))
        st, _ = self.request('/api/news-watch/clear', 'POST', body={'all': True})
        self.assertEqual(st, 200)
        got = self.widget()
        self.assertEqual((got['needs_a_look'], got['recent'], got['newest']), (0, 1, None))

    def test_the_newest_is_the_one_found_last_among_those_that_count(self):
        self.found(NGINX)
        self.poll(NGINX, SECOND, advance=600)
        self.assertEqual(self.widget()['newest']['title'], SECOND[0])
        self.assertEqual(self.widget()['needs_a_look'], 2)
        # an item newer than both that names nothing that runs does not take the place
        self.poll(NGINX, SECOND, PHP, advance=600)
        self.assertEqual(self.widget()['newest']['title'], SECOND[0], 'php is only installed, so its item is recent and not a look')
        self.assertEqual(self.widget()['recent'], 3)

    def test_a_feed_that_failed_at_its_last_read_is_counted_until_a_read_works(self):
        self.found(NGINX)
        self.feeds[FEED] = OSError('connection refused')
        self.api._LOAD_CACHE.clear()
        self.mod.poll_once(self.t + 1800)
        self.api._LOAD_CACHE.clear()
        self.assertEqual(self.widget(now=self.t + 1800)['failing'], 1)
        self.poll(QUIET, NGINX, advance=3600)
        self.assertEqual(self.widget()['failing'], 0, 'a read that works clears it')

    def test_a_feed_that_is_no_longer_watched_is_not_counted(self):
        self.found(NGINX)
        self.feeds[FEED] = OSError('gone')
        self.api._LOAD_CACHE.clear()
        self.mod.poll_once(self.t + 1800)
        self.settings(feeds=['https://other.example.org/feed.atom'])
        self.assertEqual(self.widget(now=self.t + 1800)['failing'], 0)


class TestOffAndDamaged(_Widget):

    def test_a_watch_that_is_off_says_so_and_reads_no_store(self):
        self.found(NGINX)
        self.settings(enabled=False)
        reads = []
        real = self.api._load_ro
        self.api._load_ro = lambda path, *a, **k: (reads.append(path), real(path, *a, **k))[1]
        try:
            self.assertEqual(self.widget(), {'on': False})
        finally:
            self.api._load_ro = real
        self.assertNotIn(self.api.NEWS_WATCH_FILE, reads)

    def test_a_store_of_the_wrong_kind_costs_the_dashboard_nothing(self):
        self.found(NGINX)
        for name, doc in (('items is a string', {'items': 'x', 'feeds': {}, 'last_run': 'soon'}),
                          ('feeds is a list', {'items': [], 'feeds': [1, 2]}),
                          ('items hold rows that are not maps', {'items': [None, 5, 'x', []], 'feeds': {FEED: 'broken'}}),
                          ('a number that is a string', {'items': [], 'feeds': {FEED: {'last_error': ['x']}}, 'last_run': {'a': 1}})):
            with self.subTest(name):
                self.api.save(self.api.NEWS_WATCH_FILE, doc)
                self.api._LOAD_CACHE.clear()
                got = self.widget()
                self.assertEqual((got['on'], got['needs_a_look'], got['recent'], got['failing'], got['newest']), (True, 0, 0, 0, None), got)
                self.assertTrue(got['last_run'] is None or isinstance(got['last_run'], int))

    def test_a_failure_of_its_own_is_an_empty_datum_and_not_an_error(self):
        real = N.settings
        N.settings = lambda raw: (_ for _ in ()).throw(RuntimeError('boom'))
        try:
            self.assertEqual(self.widget(), {})
        finally:
            N.settings = real

    def test_a_link_that_is_not_http_is_not_passed_on(self):
        self.found(NGINX)
        st = self.state()
        st['items'][0]['link'] = 'javascript:alert(1)'
        self.api.save(self.api.NEWS_WATCH_FILE, st)
        self.api._LOAD_CACHE.clear()
        self.assertEqual(self.widget()['newest']['link'], '')

    def test_a_headline_is_cut_at_the_length_the_page_allows(self):
        self.found(NGINX)
        st = self.state()
        st['items'][0]['title'] = 'x' * 5000
        self.api.save(self.api.NEWS_WATCH_FILE, st)
        self.api._LOAD_CACHE.clear()
        self.assertEqual(len(self.widget()['newest']['title']), N.TITLE_LEN)


class TestWhoReadsIt(_Widget):

    def test_a_viewer_is_given_nothing_and_the_store_is_not_read_for_them(self):
        self.found(NGINX)
        self.assertEqual(self.widget('v'), {})
        reads = []
        real = self.api._load_ro
        self.api._load_ro = lambda path, *a, **k: (reads.append(path), real(path, *a, **k))[1]
        try:
            self.widget('v')
        finally:
            self.api._load_ro = real
        self.assertNotIn(self.api.NEWS_WATCH_FILE, reads)
        self.assertTrue(self.widget('k')['on'], 'control: the operator is given it')

    def test_the_administrator_of_a_tenant_is_not_the_operator(self):
        self.found(NGINX)
        self.tenancy()
        self.assertEqual(self.widget('b'), {})
        self.assertEqual(self.widget('v'), {})
        self.assertTrue(self.widget('k')['on'], 'control: the platform operator still gets it')


class TestOnTheHomePayload(_Widget):

    def test_it_is_built_for_the_operator_when_asked_and_not_otherwise(self):
        self.found(NGINX)
        self.assertTrue(self.extra({'newswatch'})['newswatch']['on'])
        self.assertTrue(self.extra(None)['newswatch']['on'], 'with no hint every widget is built')
        self.assertNotIn('newswatch', self.extra({'vpn'}))

    def test_a_page_that_did_not_ask_for_it_costs_no_read_of_the_store(self):
        self.found(NGINX)
        calls = []
        real = self.mod.widget
        self.mod.widget = lambda now=None: (calls.append(now), real(now))[1]
        try:
            self.extra({'vpn'})
            self.assertEqual(calls, [])
            self.extra({'newswatch'})
            self.assertEqual(len(calls), 1)
        finally:
            self.mod.widget = real

    def test_anyone_else_has_no_datum_at_all(self):
        self.found(NGINX)
        self.assertNotIn('newswatch', self.extra({'newswatch'}, token='v'))
        self.tenancy()
        self.assertNotIn('newswatch', self.extra({'newswatch'}, token='b'))
        self.assertIn('newswatch', self.extra({'newswatch'}, token='k'))

    def test_an_off_watch_is_a_datum_that_says_off(self):
        self.settings(enabled=False)
        self.assertEqual(self.extra({'newswatch'})['newswatch'], {'on': False})

    def test_through_the_real_route(self):
        self.found(NGINX)
        self.config(last_news_watch_run=int(time.time()))          # a request runs the cadence first: the feeds are not read again

        def home(token):
            return _run(self.api, lambda: self.api.main(), None, method='GET',
                        env={'PATH_INFO': '/api/home', 'QUERY_STRING': 'w=newswatch', 'HTTP_AUTHORIZATION': 'Bearer ' + token})
        try:
            st, got = home('k')
        except self.api.HTTPError as e:                          # a conditional GET raises its answer itself
            st, got = e.status, e.body
        self.assertEqual(st, 200, got)
        self.assertEqual(got['widgets']['newswatch']['needs_a_look'], 1)
        st, got = home('v')
        self.assertEqual(st, 200, got)
        self.assertNotIn('newswatch', got['widgets'])


class TestTheListsAgree(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        import importlib.util
        spec = importlib.util.spec_from_file_location('api_v802_newswidget_lists', _ROOT / 'server' / 'cgi-bin' / 'api.py')
        cls.api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.api)

    def client_keys(self):
        import re
        src = (_JS / 'app.js').read_text()
        return re.findall(r"key:\s*'([a-z]+)'", src.split('const DASH_WIDGETS = [', 1)[1].split('];', 1)[0])

    def test_the_key_is_in_both_lists_in_the_same_place(self):
        client = self.client_keys()
        self.assertEqual(client, list(self.api.DASHBOARD_WIDGETS))
        self.assertEqual(client.index('newswatch'), client.index('traffic') + 1)

    def test_the_card_is_on_the_page_and_off_until_a_person_turns_it_on(self):
        html = (_ROOT / 'server' / 'html' / 'index.html').read_text()
        card = html.split('id="home-w-newswatch"', 1)[1].split('</div></div>', 1)[0]
        self.assertIn('data-widget="newswatch"', card)
        self.assertIn('id="home-w-newswatch-body"', card)
        self.assertIn('Security news</div>', card)
        self.assertIn('dash-off', html.split('id="home-w-newswatch"', 1)[0].rsplit('<div', 1)[1])

    def test_the_security_layout_has_it_and_the_seed_has_the_same_layout(self):
        src = (_JS / 'app-dashsets.js').read_text()
        security = src.split("id: 'security'", 1)[1].split("id: 'patching'", 1)[0]
        self.assertIn("'newswatch'", security)
        seed = (_ROOT / 'packaging' / 'seed-demo-data.py').read_text()
        self.assertIn("'traffic', 'newswatch', 'worldports'", seed)

    def test_the_renderer_is_in_the_module_the_widget_fetches(self):
        self.assertIn('function newsWatchWidgetHtml(', (_JS / 'app-newswatch.js').read_text())
        app = (_JS / 'app.js').read_text()
        body = srcpin.js_function(app, '_newsWatchWidget')
        self.assertIn("_loadJsModule('app-newswatch.js')", body)
        self.assertIn('app-newswatch.js', app.split('const _LAZY_NON_PAGE_MODULES = [', 1)[1].split('];', 1)[0], 'the dispatcher loads it before it replays a click')

    def test_the_click_goes_to_the_tab_and_the_dispatcher_knows_where(self):
        nw = (_JS / 'app-newswatch.js').read_text()
        body = srcpin.js_function(nw, 'newsWatchWidgetHtml')
        self.assertIn('data-action-btn="_homeNavAction" data-home-act="cve-news"', body)
        nav = srcpin.js_function((_JS / 'app.js').read_text(), '_homeNavAction')
        case = nav.split("case 'cve-news':", 1)[1].split('break;', 1)[0]
        self.assertIn("showPage('cve'", case)
        self.assertIn("pgTab('cve:news')", case)


@unittest.skipUnless(_NODE, 'node not installed')
class TestTheRenderer(unittest.TestCase):
    """The real functions of app.js and app-newswatch.js run under node. Only the clock is a stand-in (`timeAgoHtml`)."""

    @classmethod
    def setUpClass(cls):
        app = (_JS / 'app.js').read_text()
        nw = (_JS / 'app-newswatch.js').read_text()
        # escHtml is a one-line function whose regular expressions hold quote marks, which the brace scanner of srcpin reads as the start of a string: it is taken by its line
        esc = [ln for ln in app.splitlines() if ln.startswith('function escHtml(s) {') and ln.rstrip().endswith('}')]
        assert len(esc) == 1, 'escHtml is one line of app.js'
        parts = esc + [srcpin.js_function(app, n) for n in ('escAttr', '_safeHttpHref', '_miniRows')]
        parts += [srcpin.js_function(nw, n) for n in ('_nwRunning', '_nwRunningHtml', 'newsWatchWidgetHtml')]
        cls.script = ('const window = {location: {origin: "https://rp.example"}};\n'
                      'function timeAgoHtml(ts) { return "<time>" + ts + "</time>"; }\n' + '\n'.join(parts) + '\n')

    def render(self, datum):
        script = self.script + 'console.log(JSON.stringify(newsWatchWidgetHtml(' + json.dumps(datum) + ')));\n'
        d = Path(tempfile.mkdtemp(prefix='rp-newswidget-js-'))
        try:
            f = d / 'run.js'
            f.write_text(script)
            r = subprocess.run([_NODE, str(f)], capture_output=True, text=True, timeout=60)
        finally:
            shutil.rmtree(d, ignore_errors=True)
        if r.returncode != 0:
            raise AssertionError('node failed: ' + r.stderr[-800:])
        return json.loads(r.stdout)

    BASE = {'on': True, 'needs_a_look': 2, 'recent': 5, 'failing': 0, 'feeds': 1, 'last_run': 1700000000,
            'newest': {'title': 'Critical NGINX flaw', 'link': 'https://news.example.net/1', 'seen_at': 1700000000, 'running': [{'name': 'nginx', 'hosts': 3, 'world': True}]}}

    def test_the_harness_ran_the_real_function(self):
        html = self.render(self.BASE)
        self.assertIn('dash-big', html)
        self.assertIn('Critical NGINX flaw', html)

    def test_the_numbers_the_link_and_the_click(self):
        html = self.render(self.BASE)
        self.assertIn('<div class="dash-big c-red">2</div>', html)
        self.assertIn('Critical items in the last 3 days', html)
        self.assertIn('<span class="dm-r ">5</span>', html)
        self.assertIn('<a href="https://news.example.net/1" target="_blank" rel="noopener noreferrer"', html)
        self.assertIn('data-home-act="cve-news"', html)
        self.assertIn('nginx', html)
        self.assertNotIn('Feeds failing', html, 'a row that says nothing is not drawn')

    def test_no_item_to_look_at_is_a_calm_zero(self):
        html = self.render({**self.BASE, 'needs_a_look': 0, 'newest': None})
        self.assertIn('<div class="dash-big c-success">0</div>', html)
        self.assertNotIn('<a ', html)

    def test_a_failing_feed_is_a_row_in_amber_and_a_feed_never_read_says_so(self):
        html = self.render({**self.BASE, 'failing': 2, 'last_run': None})
        self.assertIn('<span class="dm-r c-amber">2</span>', html)
        self.assertIn('Not read yet', html)

    def test_what_a_feed_sent_is_text(self):
        evil = '<img src=x onerror=alert(1)>"\'&'
        html = self.render({**self.BASE, 'newest': {'title': evil, 'link': 'https://n.example/"><script>1</script>', 'seen_at': 1,
                                                    'running': [{'name': '<b>x</b>', 'hosts': 1, 'world': False}]}})
        self.assertNotIn('<img', html)
        self.assertNotIn('<script', html)
        self.assertNotIn('<b>', html)
        self.assertIn('&lt;img src=x onerror=alert(1)&gt;', html)

    def test_a_link_that_is_not_http_is_not_a_link(self):
        for link in ('javascript:alert(1)', 'data:text/html,x', 'vbscript:x', '', None):
            with self.subTest(link=link):
                html = self.render({**self.BASE, 'newest': {**self.BASE['newest'], 'link': link}})
                self.assertNotIn('<a ', html)
                self.assertIn('Critical NGINX flaw', html)

    def test_numbers_of_the_wrong_kind_draw_as_zero(self):
        html = self.render({'on': True, 'needs_a_look': '<x>', 'recent': None, 'failing': 'many', 'last_run': 0, 'newest': {'title': 5}})
        self.assertIn('<div class="dash-big c-success">0</div>', html)
        self.assertNotIn('<x>', html)


if __name__ == '__main__':
    unittest.main()
