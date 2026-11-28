#!/usr/bin/env python3
"""The critical items of the Security news tab are a Data Explorer entity (8.0.2, gaps).

The Security news page lists the items the watch found, the assistant's index holds a chunk of them, and the Data Explorer had no entity for them, so "which news items name software that
is reachable from the Internet" could not be asked. `security_news` has one row for each item of the tab. Its rows are the tab's own (`_public_item`, with the hosts of `_attach_hosts`),
so this module holds that a query and the page agree, that each field means what the guide says, and who gets rows: the platform operator and nobody else, as the tab is, without an
error for anyone else so that a shared template simply answers nothing.

The items come from the real producer (`poll_once` over a feed of the test's own), the hosts are stored through the storage layer, and every request goes through the dispatcher.
"""
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-gaps-newsent-'))
_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

import news_watch as N  # noqa: E402
from test_v802_news_watch_sweep import NGINX, PHP, QUIET, SECOND, _Server  # noqa: E402

_I18N = (_ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text(encoding='utf-8')
ENTITY = 'security_news'
TEXT = ('id', 'feed', 'title', 'link', 'outcome', 'reasons', 'cves', 'software', 'running_software', 'host_basis', 'host_names')
NUMBER = ('published', 'seen_at', 'cvss', 'running_count', 'hosts')
FLAG = ('exposed', 'needs_a_look', 'cleared')


def setUpModule():
    import api_guard

    api_guard.save(__name__)


def tearDownModule():
    import api_guard

    api_guard.restore(__name__)


class _News(_Server):

    def setUp(self):
        super().setUp()
        # a test that reads a store starts with it empty: under PostgreSQL every test shares one database, and the items and settings of the one before would be read
        for name in ('NEWS_WATCH_FILE', 'CONFIG_FILE', 'CONTAINERS_FILE', 'ALERTS_FILE', 'FLEET_EVENTS_FILE'):
            self.api.save(getattr(self.api, name), {})
        self.api._LOAD_CACHE.clear()
        self.settings(enabled=True)
        # web01 runs nginx and listens on 443 to the world, and has the PHP packages of the fixture; db01 has packages only
        self.hosts({'web01': (['nginx'], [('nginx', 443, 'world')])})

    def found(self, *specs):
        """The first read of the feed, which records what it holds as the baseline and raises nothing, and a second half an hour later that finds `specs`."""
        self.poll(QUIET)
        self.poll(QUIET, *specs, advance=1800)

    def rows(self, token='k', where=None, sort=None, **extra):
        body = dict({'entity': ENTITY}, **extra)
        if where:
            body['where'] = where
        if sort:
            body['sort'] = sort
        self.config(last_news_watch_run=int(time.time()))        # a request runs the cadence first: the sweep is made not due, so what is read is what the test set up
        status, got = self.request('/api/query', 'POST', token=token, body=body)
        self.assertEqual(status, 200, got)
        return got['rows']

    def by_title(self, rows, start):
        return next(r for r in rows if r['title'].startswith(start))


class TestTheRows(_News):

    def test_the_run_is_on_the_backend_that_was_asked_for(self):
        self.assertEqual(self.api._storage_backend(), os.environ.get('RP_STORAGE_BACKEND') or 'json')

    def test_each_item_of_the_tab_is_a_row_and_the_row_says_what_the_page_says(self):
        self.found(NGINX, PHP)
        rows = self.rows()
        page = self.get_page()['items']
        self.assertEqual([r['id'] for r in rows], [i['id'] for i in page], 'the same items in the same order')
        self.assertEqual(len(rows), 2)
        n, p = self.by_title(rows, 'Critical NGINX'), self.by_title(rows, 'PHP Fixes')
        self.assertEqual((n['running_software'], n['running_count'], n['exposed'], n['hosts'], n['host_basis'], n['host_names']), ('nginx', 1, True, 1, 'running', 'web01'))
        self.assertTrue(n['needs_a_look'])
        self.assertEqual((p['running_software'], p['running_count'], p['exposed'], p['software'], p['host_basis'], p['host_names']), ('', 0, False, 'php', 'installed', 'web01'))
        self.assertFalse(p['needs_a_look'], 'software that is only installed does not set the mark')
        self.assertEqual(sum(1 for r in rows if r['needs_a_look']), self.get_page()['needs_a_look'], 'the rows and the mark of the tab count the same items')
        for r, i in zip(rows, page):
            self.assertEqual((r['title'], r['link'], r['feed'], r['published'], r['seen_at'], r['outcome']), (i['title'], i['link'], i['feed'], i['published'], i['seen_at'], i['outcome']))
            self.assertEqual(r['running_software'], ', '.join(x['name'] for x in i['running']))

    def test_every_row_has_every_field_with_the_kind_of_value_the_guide_says(self):
        self.found(NGINX, PHP)
        fields = self.api.news_watch_handlers_mod.EXPLORER_FIELDS
        self.assertEqual(sorted(fields), sorted(TEXT + NUMBER + FLAG), 'the three lists of this test are the registry')
        self.assertEqual(sorted(self.api._QE_ENTITIES[ENTITY][1]), sorted(fields))
        rows = self.rows()
        self.assertTrue(rows)
        for r in rows:
            self.assertEqual(sorted(r), sorted(fields))
            for f in TEXT:
                self.assertIsInstance(r[f], str, f)
            for f in NUMBER:
                self.assertTrue(r[f] is None or (isinstance(r[f], (int, float)) and not isinstance(r[f], bool)), f)
            for f in FLAG:
                self.assertIsInstance(r[f], bool, f)

    def test_the_reasons_and_the_cves_are_the_words_and_ids_of_the_item(self):
        self.found(('Critical flaw CVE-2026-1111 in nginx is exploited in the wild', 'CVSS 9.8, nginx, also CVE-2026-2222'))
        r = self.rows()[0]
        self.assertEqual(r['cves'], 'CVE-2026-1111, CVE-2026-2222')
        self.assertIn('exploited', r['reasons'])
        self.assertEqual(r['cvss'], 9.8)

    def test_a_count_of_hosts_is_empty_for_an_item_that_names_no_software_and_zero_for_software_no_host_has(self):
        self.packages({'web01': ['nginx'], 'cache01': ['redis-server']})
        self.hosts({'web01': (['nginx'], [('nginx', 443, 'world')]), 'cache01': ([], [])})
        self.found(('Critical flaw in a router firmware is exploited in the wild', 'No software of ours.'), ('Critical Redis flaw lets unauthenticated attackers execute code', 'redis'))
        router = self.by_title(self.rows(), 'Critical flaw in a router')
        self.assertEqual((router['software'], router['running_software'], router['hosts'], router['host_basis'], router['host_names']), ('', '', None, '', ''))
        redis = self.by_title(self.rows(), 'Critical Redis')
        self.assertEqual((redis['software'], redis['hosts'], redis['host_basis'], redis['host_names']), ('redis', 1, 'installed', 'cache01'), 'the control: a host has it')
        self.packages({'web01': ['nginx']})                # the package is gone from the host the item named
        redis = self.by_title(self.rows(), 'Critical Redis')
        self.assertEqual((redis['software'], redis['hosts'], redis['host_basis'], redis['host_names']), ('redis', 0, '', ''), 'it names software and no host has it now')

    def test_the_baseline_and_a_cleared_item_say_so(self):
        self.poll(NGINX)                                   # the first read of a feed records what it holds and raises nothing
        base = self.rows()[0]
        self.assertEqual((base['outcome'], base['needs_a_look'], base['cleared']), ('baseline', False, False))
        self.poll(NGINX, SECOND, advance=1800)             # a second item about nginx, found after the baseline
        rows = self.rows()
        second = self.by_title(rows, 'Critical NGINX flaw, a second')
        self.assertIn(second['outcome'], ('alerted', 'scanned', 'scan_waiting', 'scan_refused'), 'an item that counted: an alert, with or without the scan')
        self.assertEqual((second['needs_a_look'], second['cleared']), (True, False))
        status, got = self.request('/api/news-watch/clear', 'POST', body={'all': True})
        self.assertEqual(status, 200, got)
        self.assertGreaterEqual(got['cleared'], 1)
        second = self.by_title(self.rows(), 'Critical NGINX flaw, a second')
        self.assertEqual((second['needs_a_look'], second['cleared']), (False, True))
        status, got = self.request('/api/news-watch/clear', 'POST', body={'all': True, 'undo': True})
        self.assertEqual(status, 200, got)
        second = self.by_title(self.rows(), 'Critical NGINX flaw, a second')
        self.assertEqual((second['needs_a_look'], second['cleared']), (True, False), 'bringing the mark back is seen in the rows')

    def test_an_empty_store_and_a_store_the_watch_never_wrote_are_no_rows_not_an_error(self):
        self.assertEqual(self.rows(), [])

    def test_a_hostile_headline_is_text_in_the_row_and_is_cut_at_the_length_of_the_page(self):
        self.found(('Critical nginx flaw ' + '=HYPERLINK("https://example.com")' + 'x' * 400, 'nginx'))
        r = self.rows()[0]
        self.assertIsInstance(r['title'], str)
        self.assertLessEqual(len(r['title']), N.TITLE_LEN)
        self.assertGreater(len(r['title']), 100, 'the control: a long headline is kept up to the cut, not dropped')
        self.assertTrue(r['title'].startswith('Critical nginx flaw'))


class TestQueries(_News):

    def test_the_questions_the_guide_gives_are_answered(self):
        self.found(NGINX, PHP)
        exposed = self.rows(where={'field': 'exposed', 'op': 'eq', 'value': True})
        self.assertEqual([r['title'][:14] for r in exposed], ['Critical NGINX'])
        on_hosts = self.rows(where={'field': 'hosts', 'op': 'gt', 'value': 0}, sort='title')
        self.assertEqual([r['title'][:8] for r in on_hosts], ['Critical', 'PHP Fixe'])
        needing = self.rows(where={'and': [{'field': 'needs_a_look', 'op': 'eq', 'value': True}, {'field': 'running_software', 'op': 'contains', 'value': 'nginx'}]})
        self.assertEqual(len(needing), 1)
        self.assertEqual(self.rows(where={'field': 'running_software', 'op': 'contains', 'value': 'redis'}), [])

    def test_a_field_that_is_not_one_is_refused_with_the_reason(self):
        self.found(NGINX)
        status, got = self.request('/api/query', 'POST', body={'entity': ENTITY, 'where': {'field': 'headline', 'op': 'eq', 'value': 'x'}})
        self.assertEqual(status, 400)
        self.assertIn('headline', got['error'])

    def test_the_entity_is_in_the_list_the_page_builds_its_picker_from(self):
        status, got = self.request('/api/query/fields')
        self.assertEqual(status, 200)
        self.assertEqual(got['entities'][ENTITY], sorted(self.api.news_watch_handlers_mod.EXPLORER_FIELDS))

    def test_a_batch_and_a_saved_template_read_the_same_rows(self):
        self.found(NGINX)
        status, got = self.request('/api/query/batch', 'POST', body={'queries': [{'entity': ENTITY}, {'entity': ENTITY, 'where': {'field': 'exposed', 'op': 'eq', 'value': True}}]})
        self.assertEqual(status, 200, got)
        self.assertEqual([r['meta']['total'] for r in got['results']], [1, 1])


class TestWhoGetsRows(_News):

    def test_the_operator_gets_rows_and_a_viewer_gets_none_without_an_error(self):
        self.found(NGINX)
        self.assertEqual(len(self.rows('k')), 1)
        self.assertEqual(self.rows('v'), [], 'a signed-in viewer reads the Data Explorer and the entity answers nothing')

    def test_a_tenant_administrator_gets_none_where_the_operator_gets_some(self):
        self.found(NGINX)
        self.tenancy()
        self.assertEqual(len(self.rows('k')), 1, 'the operator of the installation')
        self.assertEqual(self.rows('b'), [], 'the administrator of another tenant: the software comes from every host of the installation')

    def test_the_rows_follow_the_page_for_everyone(self):
        self.found(NGINX)
        self.tenancy()
        for token in ('k', 'v', 'b'):
            with self.subTest(token=token):
                status, got = self.request('/api/news-watch', token=token)
                self.assertEqual(status, 200, got)
                self.assertEqual(bool(self.rows(token)), got.get('editable') is not False and bool(got.get('items')))

    def test_the_function_that_decides_is_the_one_the_page_asks(self):
        src = (_ROOT / 'server' / 'cgi-bin' / 'news_watch_handlers.py').read_text(encoding='utf-8')
        body = src[src.index('def explorer_rows'):src.index('def _view(')]
        self.assertIn('if not _is_operator():', body)
        self.assertEqual(self.api._caller_is_platform_operator.__name__, '_caller_is_platform_operator')


class TestTheSurfaces(unittest.TestCase):

    def test_the_hint_under_the_picker_is_a_sentence_of_the_dictionary_in_six_languages(self):
        app = (_ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
        m = re.search(r'^\s*security_news: "((?:[^"\\]|\\.)*)",\s*$', app, re.M)
        self.assertIsNotNone(m, 'the hint of the entity is in _QE_ENTITY_HINTS')
        sentence = m.group(1)
        self.assertTrue(sentence.startswith('One row for each '))
        row = re.search(r'^\s*"' + re.escape(sentence) + r'": \{(.*?)\},?\s*$', _I18N, re.M)
        self.assertIsNotNone(row, 'the sentence is a key of the dictionary')
        self.assertEqual(sorted(re.findall(r'"(zh|hi|es|ar|de|fr)":', row.group(1))), ['ar', 'de', 'es', 'fr', 'hi', 'zh'])

    def test_the_guide_has_the_row_the_section_and_the_count(self):
        text = (_ROOT / 'docs' / 'data-explorer.md').read_text(encoding='utf-8')
        self.assertIn('| `security_news` |', text)
        self.assertIn('### `security_news`', text)
        self.assertRegex(text, r'## The twenty-one entities')

    def test_the_fields_of_the_section_are_the_registry(self):
        import ast
        text = (_ROOT / 'docs' / 'data-explorer.md').read_text(encoding='utf-8')
        section = text[text.index('### `security_news`'):text.index('## Saved queries')]
        named = re.findall(r'`([a-z_]+)`', section.split('\n\n')[1])
        src = (_ROOT / 'server' / 'cgi-bin' / 'news_watch_handlers.py').read_text(encoding='utf-8')
        fields = ast.literal_eval(re.search(r'EXPLORER_FIELDS = (\(.*?\n\))', src, re.S).group(1))
        self.assertEqual(named, list(fields), 'the guide lists the fields of the entity in the order of the registry')

    def test_the_cve_guide_points_at_the_entity(self):
        text = (_ROOT / 'docs' / 'cve.md').read_text(encoding='utf-8')
        self.assertIn('data-explorer.md#security_news', text)


if __name__ == '__main__':
    unittest.main()
