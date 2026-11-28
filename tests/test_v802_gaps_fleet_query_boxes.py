#!/usr/bin/env python3
"""The Fleet Query page asks three more questions the Data Explorer already answered (8.0.2, gaps).

The `devices` entity of the Data Explorer counts the browser extensions that deserve a look (`extensions_risky`), the instances of SQL Server whose release gets no more security
updates (`sql_unsupported`) and the services that still run code an update replaced (`restart_services`). Only the operating system's verdict had a box on the Fleet Query page, so
"which hosts have a service to restart" was a Data Explorer question and a Checks page walk. This module holds the three boxes: the facets of `GET /api/fleet/query`, the saved-query
whitelist, the ids on the page and the keys of the script, and that the page, the Data Explorer and the Checks rows read one rule.

The producers are the real ones: the extension list, the service list and the SQL Server report go through the server's own cleaning (`clean` of each module). The questions go
through the real dispatcher, with the tenants of the request harness.
"""
import ast
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-gaps-fq-'))
_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

import browser_extensions as be  # noqa: E402
import checks  # noqa: E402
import service_restarts as sr  # noqa: E402
import sql_server as sq  # noqa: E402
from request_harness import RequestCase  # noqa: E402

NOW = 0     # taken in setUpModule, when the tests start: a clock read at import is up to an hour old when discover gets to this module

RISKY = {'browser': 'chrome', 'user': 'alice', 'profile': 'Default', 'id': 'a' * 32, 'name': 'Proxy tool', 'permissions': ['proxy', 'cookies'], 'hosts': ['<all_urls>']}
PLAIN = {'browser': 'firefox', 'user': 'bob', 'profile': 'x', 'id': 'plain@example.org', 'name': 'Dark mode', 'permissions': ['storage'], 'hosts': []}
SQL_OLD = {'instances': [{'name': 'MSSQLSERVER', 'edition': 'Standard', 'build': '12.0.2000.8'}, {'name': 'SQL2022', 'edition': 'Developer', 'build': '16.0.4125.3'}]}
SQL_NEW = {'instances': [{'name': 'SQL2022', 'edition': 'Developer', 'build': '16.0.4125.3'}]}


def host(name, group='prod', **si):
    return {'name': name, 'group': group, 'os': 'Debian GNU/Linux 12 (bookworm)', 'monitored': True, 'last_seen': NOW, 'sysinfo': si}


DEVICES = {
    # extensions: one that deserves a look, only harmless ones, an empty list, no list at all
    'ext-risky': host('ext-risky', browser_extensions=be.clean({'items': [RISKY, PLAIN]})),
    'ext-plain': host('ext-plain', browser_extensions=be.clean({'items': [PLAIN]})),
    'ext-empty': host('ext-empty', browser_extensions=be.clean({'items': []})),
    'ext-silent': host('ext-silent'),
    # SQL Server: an old release next to a current one, only a current one, no instance, no report
    'sql-old': host('sql-old', sql_server=sq.clean(SQL_OLD)),
    'sql-new': host('sql-new', sql_server=sq.clean(SQL_NEW)),
    'sql-none': host('sql-none', sql_server=sq.clean({'instances': []})),
    # services on replaced code: some, none (an answer), no answer
    'svc-some': host('svc-some', restart_services=sr.clean({'services': ['nginx.service', 'cron.service'], 'count': 2})),
    'svc-none': host('svc-none', restart_services=sr.clean({'services': [], 'count': 0})),
    # all three at once, in another group
    'all-three': host('all-three', group='lab', browser_extensions=be.clean({'items': [RISKY]}), sql_server=sq.clean(SQL_OLD),
                      restart_services=sr.clean({'services': ['sshd.service'], 'count': 1})),
}


def setUpModule():
    global NOW
    NOW = int(time.time())
    for h in DEVICES.values():
        h['last_seen'] = NOW


FACETS = {
    'extensions_risky': {'ext-risky', 'all-three'},
    'sql_unsupported': {'sql-old', 'all-three'},
    'restart_services': {'svc-some', 'all-three'},
}


class _Fleet(RequestCase):

    def setUp(self):
        super().setUp()
        self.put(DEVICES)

    def ask(self, query, token='k'):
        st, out = self.request('/api/fleet/query', token=token, query=query)
        self.assertEqual(st, 200, out)
        return sorted(r['name'] for r in out['devices'])

    def explorer(self, field):
        st, out = self.request('/api/query', 'POST', body={'entity': 'devices', 'limit': 2000, 'where': {'field': field, 'op': 'gt', 'value': 0}})
        self.assertEqual(st, 200, out)
        return sorted(r['name'] for r in out['rows'])


class TestTheThreeFacets(_Fleet):

    def test_the_fixture_has_what_the_questions_need(self):
        """Control: each list is the one the server stores, so the expected sets below mean something."""
        self.assertEqual(be.counts(DEVICES['ext-risky']['sysinfo']['browser_extensions']), (2, 1))
        self.assertEqual(be.counts(DEVICES['ext-plain']['sysinfo']['browser_extensions']), (1, 0))
        self.assertEqual(sq.counts(DEVICES['sql-old']['sysinfo']['sql_server']), (2, 1))
        self.assertEqual(sq.counts(DEVICES['sql-new']['sysinfo']['sql_server']), (1, 0))
        self.assertEqual(sr.count(DEVICES['svc-some']['sysinfo']['restart_services']), 2)
        self.assertEqual(sr.count(DEVICES['svc-none']['sysinfo']['restart_services']), 0)

    def test_each_facet_finds_the_hosts_that_have_the_thing(self):
        for facet, want in FACETS.items():
            with self.subTest(facet=facet):
                self.assertEqual(self.ask('%s=1' % facet), sorted(want))
                self.assertEqual(self.ask('%s=true' % facet), sorted(want))

    def test_a_host_that_never_sent_the_list_or_sent_an_empty_one_is_not_matched(self):
        self.assertFalse({'ext-silent', 'ext-empty', 'ext-plain'} & set(self.ask('extensions_risky=1')), 'an extension that does not deserve a look is not one')
        self.assertFalse({'sql-none', 'sql-new'} & set(self.ask('sql_unsupported=1')), 'no instance, or a release that is still patched, is not out of support')
        self.assertFalse({'svc-none'} & set(self.ask('restart_services=1')), 'a list that says "none" has nothing to restart')

    def test_a_value_that_is_not_a_yes_filters_nothing_as_for_every_other_flag(self):
        everyone = self.ask('')
        self.assertEqual(len(everyone), len(DEVICES))
        for facet in FACETS:
            for value in ('0', 'no', 'maybe', ''):
                with self.subTest(facet=facet, value=value):
                    self.assertEqual(self.ask('%s=%s' % (facet, value)), everyone)

    def test_the_facets_combine_with_each_other_and_with_the_others(self):
        self.assertEqual(self.ask('extensions_risky=1&sql_unsupported=1'), ['all-three'])
        self.assertEqual(self.ask('extensions_risky=1&sql_unsupported=1&restart_services=1'), ['all-three'])
        self.assertEqual(self.ask('restart_services=1&group=prod'), ['svc-some'])
        self.assertEqual(self.ask('sql_unsupported=1&group=lab'), ['all-three'])
        self.assertEqual(self.ask('extensions_risky=1&restart_services=1&group=prod'), [])

    def test_they_agree_with_the_data_explorer_and_the_checks_page(self):
        """One rule: the Data Explorer's `devices` counts, the Fleet Query facet and the Checks row read the same lists."""
        for facet in FACETS:
            self.assertEqual(self.ask('%s=1' % facet), self.explorer(facet), facet)
        now = int(time.time())
        rows = {}
        for did, d in DEVICES.items():
            rows[did] = {c['key']: c['status'] for c in checks._host_checks(did, d, now=now)}
        self.assertEqual(sorted(d for d, r in rows.items() if r.get('browser_extensions') == 'warning'), self.ask('extensions_risky=1'))
        self.assertEqual(sorted(d for d, r in rows.items() if r.get('sql_server') == 'critical'), self.ask('sql_unsupported=1'))
        self.assertEqual(sorted(d for d, r in rows.items() if r.get('restart_services') in ('warning', 'critical')), self.ask('restart_services=1'))

    def test_a_tenant_sees_only_its_own_hosts(self):
        mine = {k: dict(d, tenant=('acme' if k in ('ext-risky', 'sql-old', 'svc-some') else 'globex')) for k, d in DEVICES.items()}
        self.put(mine, tenancy_enforced=True)
        self.assertEqual(self.ask('extensions_risky=1', token='ta'), ['ext-risky'])
        self.assertEqual(self.ask('extensions_risky=1', token='tb'), ['all-three'])
        self.assertEqual(self.ask('sql_unsupported=1', token='ta'), ['sql-old'])
        self.assertEqual(self.ask('restart_services=1', token='ta'), ['svc-some'])
        self.assertEqual(self.ask('restart_services=1', token='tb'), ['all-three'])

    def test_a_role_scoped_to_a_group_sees_only_that_group(self):
        self.assertEqual(self.ask('sql_unsupported=1', token='ro'), ['sql-old'])      # 'ro' is scoped to the group prod; all-three is in lab
        self.assertEqual(self.ask('sql_unsupported=1', token='k'), ['all-three', 'sql-old'])

    def test_the_facets_do_not_change_the_columns_of_the_answer(self):
        st, out = self.request('/api/fleet/query', query='restart_services=1')
        self.assertEqual(st, 200, out)
        self.assertEqual(out['total'], len(FACETS['restart_services']))
        self.assertEqual(set(out['devices'][0]), {'device_id', 'name', 'group', 'os', 'version', 'online', 'pending', 'security', 'pkg_match', 'cpu', 'mem', 'cve_high'})

    def test_a_saved_fleet_query_keeps_the_facets(self):
        params = {'extensions_risky': '1', 'sql_unsupported': '1', 'restart_services': '1'}
        st, out = self.request('/api/query/templates', 'POST', body={'name': 'look at', 'kind': 'fleet', 'params': params})
        self.assertEqual(st, 201, out)
        st, out = self.request('/api/query/templates', query='kind=fleet')
        (t,) = [t for t in out['templates'] if t['name'] == 'look at']
        self.assertEqual(t['params'], params)


class TestThePageAndTheWhitelistNameTheSameFacets(unittest.TestCase):
    JS = (_ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
    HTML = (_ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')

    BOXES = {   # param: (id of the box, the group of the page it sits in, its label)
        'sql_unsupported': ('fq-sqleol', 'Patching', 'SQL Server out of support'),
        'restart_services': ('fq-svcrestart', 'Patching', 'Services to restart'),
        'extensions_risky': ('fq-extrisky', 'Security posture', 'Browser extensions that deserve a look'),
    }

    @classmethod
    def setUpClass(cls):
        cls.groups = {}
        for blk in re.findall(r'<details class="fq-group".*?</details>', cls.HTML, re.S):
            cls.groups[re.match(r'<details class="fq-group"[^>]*>\s*<summary>([^<]+)<', blk).group(1)] = blk
        tree = ast.parse((_ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8'))
        (cls.whitelist,) = [ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign) and any(getattr(t, 'id', '') == '_FQ_PARAMS' for t in n.targets)]

    def test_every_box_is_on_the_page_in_its_group_with_its_label_and_a_yes_choice(self):
        self.assertIn('Patching', self.groups)
        for param, (box, group, label) in self.BOXES.items():
            with self.subTest(param=param):
                self.assertEqual(self.HTML.count('id="%s"' % box), 1)
                self.assertIn('id="%s"' % box, self.groups[group], 'the box sits in the group %s' % group)
                m = re.search(r'<label class="form-label">%s</label><select id="%s" class="form-input" aria-label="%s"><option value="">any</option><option value="1">yes</option></select>'
                              % (re.escape(label), box, re.escape(label)), self.HTML)
                self.assertIsNotNone(m, 'a select with the choices any and yes, labelled for the screen reader too')

    def test_the_script_and_the_server_know_each_box(self):
        block = re.search(r'const _FQ_FIELDS = \{(.*?)\n\};', self.JS, re.S).group(1)
        for param, (box, _group, _label) in self.BOXES.items():
            with self.subTest(param=param):
                self.assertIn("%s: '%s'" % (param, box), block)
                self.assertIn(param, self.whitelist)

    def test_every_label_is_translated_into_the_six_languages(self):
        i18n = (_ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text(encoding='utf-8')
        for _param, (_box, _group, label) in self.BOXES.items():
            with self.subTest(label=label):
                m = re.search(r'^\s*"%s": \{(.*?)\},?\s*$' % re.escape(label), i18n, re.M)
                self.assertIsNotNone(m, 'the label is a key of the dictionary')
                self.assertEqual(sorted(re.findall(r'"(zh|hi|es|ar|de|fr)":', m.group(1))), ['ar', 'de', 'es', 'fr', 'hi', 'zh'])

    def test_the_guide_names_each_box(self):
        text = (_ROOT / 'docs' / 'fleet-query.md').read_text(encoding='utf-8')
        for param, (_box, _group, label) in self.BOXES.items():
            with self.subTest(param=param):
                self.assertTrue('**%s**' % label in text, 'the table or a note of the guide names the box %r' % label)
                self.assertTrue('`%s`' % param in text, 'the API sentence lists the query parameter %r' % param)


if __name__ == '__main__':
    unittest.main()
