#!/usr/bin/env python3
"""8.0.2 (N-1): a critical news alert says WHICH hosts run, or have installed, the software it is about.

The alert read "It names software that runs on your hosts: nvidia." and stopped there, though the inventory knows which hosts run it. Now the alert carries the names (at most ten, in
order), how many hosts there are in all, whether they `running` it or have it `installed`, and the ids of the ones it names. The inbox draws them as a line of their own, the
notification text ends its sentence with them, and each item on the Security news tab says the same.

Names of hosts are what the rest of the product keeps from a reader who may not see them, so who reads the row is the other half, and it is held the way a business service's alert
is (tests/test_v749_business_service_visibility.py): a reader confined to part of the fleet is shown the row only when every host it names is one they can see, a tenant's user never
reads it, and a row from before it named hosts is everybody's in the operator's organisation, as it was. Everything runs through the real handlers; the planted faults are in
`<scratchpad>/spec_n1.py`.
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
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-news-hosts-'))
_TESTS = Path(__file__).resolve().parent
_ROOT = _TESTS.parent
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

import news_watch as N  # noqa: E402
import notify  # noqa: E402
import srcpin  # noqa: E402
import webpush  # noqa: E402
from test_v749_business_service_visibility import _Vis, api  # noqa: E402
from test_v802_news_watch_sweep import EVENT, NGINX, PHP, QUIET, _Server  # noqa: E402

_JS = _ROOT / 'server' / 'html' / 'static' / 'js'
_NODE = shutil.which('node')

# ── the functions that work out which hosts ──────────────────────────────────

NOW = 2_000_000          # past RUNNING_STALE_S (a week), so a host last heard from at 1 is silent
DEVS = {
    'a': {'id': 'a', 'name': 'gpu01', 'last_seen': NOW, 'sysinfo': {'proc_names': ['nvidia-persistenced', 'sshd'], 'listening_ports': [{'process': 'nginx', 'port': 443, 'scope': 'world'}]}},
    'b': {'id': 'b', 'name': 'Web05', 'last_seen': NOW, 'sysinfo': {'proc_names': ['nginx']}},
    'c': {'id': 'c', 'name': 'gone', 'last_seen': NOW, 'decommissioned': True, 'sysinfo': {'proc_names': ['nginx', 'nvidia']}},
    'd': {'id': 'd', 'name': 'stale', 'last_seen': 1, 'sysinfo': {'proc_names': ['nginx']}},
    'e': {'id': 'e', 'name': 'plain', 'last_seen': NOW, 'agentless': True, 'sysinfo': {'proc_names': ['nginx']}},
    'f': {'id': 'f', 'last_seen': NOW, 'sysinfo': {'proc_names': ['nginx']}},
}


class TestTheHostFunctions(unittest.TestCase):

    def test_the_hosts_of_a_word_are_counted_exactly_as_the_count_is(self):
        counted = N.running_software(DEVS, None, NOW)
        self.assertGreaterEqual(len(counted), 3, 'the population is not empty')
        index = N.running_hosts(list(counted), DEVS, None, NOW)
        self.assertEqual({w: len(index.get(w, ())) for w in counted}, {w: c['hosts'] for w, c in counted.items()})

    def test_a_decommissioned_host_a_silent_one_and_one_without_an_agent_are_not_named(self):
        named = {n for n, _id in N.running_hosts(['nginx'], DEVS, None, NOW)['nginx']}
        self.assertEqual(named, {'gpu01', 'Web05', 'f'})
        self.assertEqual({n for n, _id in N.running_hosts(['nvidia'], DEVS, None, NOW)['nvidia']}, {'gpu01'})

    def test_only_the_words_asked_for_are_answered(self):
        self.assertEqual(set(N.running_hosts(['nvidia'], DEVS, None, NOW)), {'nvidia'})
        self.assertEqual(N.running_hosts([], DEVS, None, NOW), {})
        self.assertEqual(N.running_hosts(['nginx'], DEVS, None, NOW).get('sshd'), None)

    def test_a_host_with_no_name_is_named_by_its_id(self):
        self.assertIn(('f', 'f'), N.running_hosts(['nginx'], DEVS, None, NOW)['nginx'])

    def test_a_container_that_is_up_counts_and_one_that_is_not_does_not(self):
        containers = {'b': {'items': [{'image': 'ghcr.io/x/grafana:10.2', 'status': 'Up 3 hours'}, {'image': 'redis:7', 'status': 'Exited (0) 2 days ago'}]}}
        got = N.running_hosts(['grafana', 'redis'], DEVS, containers, NOW)
        self.assertEqual(got, {'grafana': {('Web05', 'b')}})

    def test_the_hosts_that_have_a_package_are_the_hosts_the_registry_lists(self):
        packages = {'a': {'packages': [{'name': 'nvidia-driver-550'}, {'name': 'bash'}]}, 'b': {'packages': [{'name': 'libssl3'}, 'nvidia-utils']},
                    'zz': {'packages': [{'name': 'nvidia-x'}]}, 'c': {'packages': [{'name': 'nvidia-y'}]}}
        got = N.installed_hosts(['nvidia', 'openssl'], packages, DEVS)
        self.assertEqual(got, {'nvidia': {('gpu01', 'a'), ('Web05', 'b')}, 'openssl': {('Web05', 'b')}},
                         'a host the registry does not list (zz) and a decommissioned one (c) are left out; libssl3 is OpenSSL')

    def test_at_most_max_names_package_names_are_read(self):
        packages = {'a': {'packages': [{'name': 'bash'}, {'name': 'bash'}, {'name': 'bash'}, {'name': 'nvidia-x'}]}}
        self.assertEqual(N.installed_hosts(['nvidia'], packages, DEVS), {'nvidia': {('gpu01', 'a')}})
        with mock.patch.object(N, 'MAX_NAMES', 3):
            self.assertEqual(N.installed_hosts(['nvidia'], packages, DEVS), {})

    def test_a_name_that_is_not_text_and_a_list_that_is_not_a_list_do_not_break_it(self):
        packages = {'a': {'packages': [5, None, {'name': None}, {'name': ['x']}, {'name': 'nvidia-x'}]}, 'b': {'packages': 'nvidia'}, 'f': 7, 'e': None}
        self.assertEqual(N.installed_hosts(['nvidia'], packages, DEVS), {'nvidia': {('gpu01', 'a')}})
        for junk in (None, [], 'x', 5, {'a': 5}):
            self.assertEqual(N.running_hosts(['nginx'], junk, None, NOW), {})
            self.assertEqual(N.installed_hosts(['nginx'], junk, DEVS), {})
            self.assertEqual(N.installed_hosts(['nginx'], {'a': {'packages': [{'name': 'nginx'}]}}, junk), {})

    def test_the_view_sorts_by_name_whatever_the_case_and_names_each_host_once(self):
        index = {'x': {('beta', '2'), ('Alpha', '1'), ('alpha', '0')}, 'y': {('beta', '2'), ('Gamma', '3')}}
        total, named = N.host_view(index, ['x', 'y'], 10)
        self.assertEqual((total, named), (4, [('Alpha', '1'), ('alpha', '0'), ('beta', '2'), ('Gamma', '3')]))
        self.assertEqual(N.host_view(index, ['x', 'y'], 2), (4, [('Alpha', '1'), ('alpha', '0')]))
        self.assertEqual(N.host_view(index, ['x', 'y'], 0), (4, []))
        self.assertEqual(N.host_view(index, ['nothing'], 5), (0, []))

    def test_the_name_of_a_host_is_one_line_of_at_most_sixty_four_characters(self):
        got = N._host_name('i', {'name': 'a\nb\x00c' + 'x' * 100})
        self.assertNotRegex(got, r'[\x00-\x1f\x7f]')
        self.assertEqual(len(got), 64)
        self.assertEqual(N._host_name('id-9', {'name': ''}), 'id-9')
        self.assertEqual(N._host_name('id-9', {'name': 5}), 'id-9')
        self.assertEqual(N._host_name('id-9', None), 'id-9')


# ── the alert ────────────────────────────────────────────────────────────────

class TestTheAlertNamesTheHosts(_Server):

    def add_host(self, dev_id, procs=(), age=0, **extra):
        devs = dict(self.api.load(self.api.DEVICES_FILE) or {})
        devs[dev_id] = dict({'id': dev_id, 'name': dev_id, 'last_seen': int(time.time()) - age, 'sysinfo': {'proc_names': list(procs)}}, **extra)
        self.api.save(self.api.DEVICES_FILE, devs)
        self.api._LOAD_CACHE.clear()

    def the_alert(self, item):
        self.poll(QUIET)
        out = self.poll(QUIET, item, advance=1800)
        self.assertEqual(out['alerts'], 1, out)
        (a,) = self.alerts()
        return a['payload']

    def test_software_that_runs_names_the_hosts_that_run_it(self):
        self.hosts({'web01': (['nginx'], []), 'web02': (['nginx', 'sshd'], [('nginx', 443, 'world')]), 'db01': (['postgres'], [])})
        p = self.the_alert(NGINX)
        self.assertEqual((p['hosts'], p['host_ids'], p['host_count'], p['host_basis']), (['web01', 'web02'], ['web01', 'web02'], 2, 'running'))
        self.assertIn('It names software that runs on your hosts: nginx.', p['detail'], 'the sentence is as it was')

    def test_software_that_is_only_installed_names_the_hosts_that_have_it(self):
        self.hosts({'web01': (['sshd'], []), 'db01': (['sshd'], []), 'web03': (['cron'], [])})
        self.packages({'web01': ['php8.3-fpm'], 'web03': ['php8.2-cli', 'bash'], 'db01': ['postgresql-16']})
        p = self.the_alert(PHP)
        self.assertEqual((p['hosts'], p['host_ids'], p['host_count'], p['host_basis']), (['web01', 'web03'], ['web01', 'web03'], 2, 'installed'))
        self.assertIn('It names software installed on your hosts.', p['detail'])

    def test_what_runs_is_named_before_what_is_only_installed(self):
        self.hosts({'web01': (['sshd'], []), 'web02': (['nginx'], [])})
        self.packages({'web01': ['nginx'], 'web02': ['nginx']})
        p = self.the_alert(NGINX)
        self.assertEqual((p['hosts'], p['host_basis']), (['web02'], 'running'), 'web01 has the package and does not run it: the alert says it runs')

    def test_more_than_ten_hosts_are_cut_to_ten_and_counted(self):
        self.hosts({f'web{n:02d}': (['nginx'], []) for n in range(1, 15)})
        p = self.the_alert(NGINX)
        self.assertEqual(p['hosts'], [f'web{n:02d}' for n in range(1, 11)])
        self.assertEqual((p['host_ids'], p['host_count']), (p['hosts'], 14))

    def test_the_sentence_is_never_cut_by_the_names(self):
        self.hosts({f'{"x" * 40}-{n:02d}': (['nginx'], []) for n in range(1, 15)})
        p = self.the_alert(NGINX)
        self.assertEqual(len(p['hosts']), 10)
        self.assertLessEqual(len(p['detail']), 300)
        self.assertIn('A scan of all hosts was started.', p['detail'], 'the end of the sentence is where it was')
        self.assertNotIn('xxxx', p['detail'])

    def test_the_names_and_the_ids_are_of_the_same_hosts_in_the_same_order(self):
        self.hosts({'id-3': (['nginx'], []), 'id-1': (['nginx'], [])})
        devs = self.api.load(self.api.DEVICES_FILE)
        devs['id-3']['name'] = 'alpha'
        devs['id-1']['name'] = 'Zulu'
        self.api.save(self.api.DEVICES_FILE, devs)
        self.api._LOAD_CACHE.clear()
        p = self.the_alert(NGINX)
        self.assertEqual((p['hosts'], p['host_ids']), (['alpha', 'Zulu'], ['id-3', 'id-1']))

    def test_software_on_no_host_the_registry_lists_names_none_and_the_alert_is_as_before(self):
        self.hosts({'web09': (['sshd'], [])})            # the packages of web01 and db01 (setUp) belong to hosts the registry does not list
        p = self.the_alert(NGINX)
        self.assertFalse({'hosts', 'host_ids', 'host_count', 'host_basis'} & set(p), p)
        self.assertIn('It names software installed on your hosts.', p['detail'])

    def test_a_decommissioned_host_and_one_that_stopped_reporting_are_not_named_as_running_it(self):
        self.hosts({'web01': (['nginx'], [])})
        self.add_host('web02', ['nginx'], decommissioned=True)
        self.add_host('web03', ['nginx'], age=9 * 86400)
        self.add_host('web04', ['nginx'])
        self.add_host('web05', ['nginx'], agentless=True)
        p = self.the_alert(NGINX)
        self.assertEqual((p['hosts'], p['host_count']), (['web01', 'web04'], 2))

    def test_the_inbox_row_keeps_the_hosts_and_the_feed_keeps_only_the_ids_that_decide_who_reads_it(self):
        self.hosts({'web01': (['nginx'], []), 'web02': (['nginx'], [])})
        self.the_alert(NGINX)
        (a,) = self.alerts()
        self.assertEqual({k: a['payload'][k] for k in ('hosts', 'host_ids', 'host_count', 'host_basis')},
                         {'hosts': ['web01', 'web02'], 'host_ids': ['web01', 'web02'], 'host_count': 2, 'host_basis': 'running'})
        (ev,) = self.events()
        self.assertEqual(ev['payload'].get('host_ids'), ['web01', 'web02'])
        self.assertNotIn('hosts', ev['payload'], 'the activity feed holds the ids and not a second copy of the names')

    def test_the_notification_ends_its_sentence_with_the_hosts(self):
        self.hosts({'web01': (['nginx'], []), 'web02': (['nginx'], [])})
        p = self.the_alert(NGINX)
        msg = notify._webhook_message(EVENT, dict(p))
        self.assertIn('It names software that runs on your hosts: nginx.', msg)
        self.assertTrue(msg.endswith(' Hosts: web01, web02. ' + p['url']), 'the sentence of the alert, then the hosts, and the link stays last')

    def test_the_page_names_the_same_hosts(self):
        self.hosts({'web01': (['nginx'], []), 'web02': (['nginx'], [])})
        self.the_alert(NGINX)
        (item,) = self.get_page()['items']
        self.assertEqual(item['hosts'], {'basis': 'running', 'total': 2, 'names': ['web01', 'web02']})


class TestTheMessage(unittest.TestCase):

    def test_the_phrase(self):
        f = notify.news_hosts_phrase
        self.assertEqual(f({'hosts': ['a', 'b'], 'host_count': 2}), ' Hosts: a, b.')
        self.assertEqual(f({'hosts': ['a'], 'host_count': 1}), ' Host: a.')
        self.assertEqual(f({'hosts': ['a', 'b'], 'host_count': 14}), ' Hosts: a, b and 12 more.')
        self.assertEqual(f({'hosts': ['a']}), ' Host: a.', 'no count is the length of the list')
        for bad in (1, True, 'x', -3, None, 0):
            self.assertEqual(f({'hosts': ['a', 'b'], 'host_count': bad}), ' Hosts: a, b.', bad)
        self.assertEqual(f({'hosts': [str(n) for n in range(30)], 'host_count': 30}), ' Hosts: ' + ', '.join(str(n) for n in range(10)) + ' and 20 more.')

    def test_an_alert_that_names_none_is_as_it_was(self):
        f = notify.news_hosts_phrase
        for p in ({}, {'hosts': []}, {'hosts': 'a'}, {'hosts': [None, 5, '', '  ']}, {'hosts': {'a': 1}}, None, 'x'):
            self.assertEqual(f(p), '', p)
        msg = notify._webhook_message(EVENT, {'title': 'T', 'detail': 'D', 'url': 'https://x.example/y'})
        self.assertEqual(msg, 'T: D https://x.example/y')


# ── the tab, as the account that asks may see the fleet ──────────────────────

class TestThePageReadsTheFleetAsTheCallerSeesIt(_Server):

    def item_after(self, software_item):
        self.poll(QUIET)
        self.poll(QUIET, software_item, advance=1800)
        (item,) = self.get_page()['items']
        return item

    def test_running_installed_and_neither(self):
        self.hosts({'web01': (['nginx'], []), 'web02': (['nginx'], []), 'db01': (['sshd'], [])})
        item = self.item_after(NGINX)
        self.assertEqual(item['hosts'], {'basis': 'running', 'total': 2, 'names': ['web01', 'web02']})
        self.assertEqual(item['running'], [{'name': 'nginx', 'hosts': 2, 'world': False}], 'what the page said before it said which is as it was')

    def test_an_item_that_names_installed_software_names_the_hosts_that_have_it(self):
        self.hosts({'web01': (['sshd'], []), 'web03': (['sshd'], [])})
        self.packages({'web01': ['php8.3-fpm'], 'web03': ['php8.2-cli']})
        item = self.item_after(PHP)
        self.assertEqual((item['running'], item['hosts']), ([], {'basis': 'installed', 'total': 2, 'names': ['web01', 'web03']}))

    def test_an_item_whose_software_is_on_no_host_has_none(self):
        self.hosts({'web09': (['sshd'], [])})
        self.assertIsNone(self.item_after(NGINX)['hosts'])

    def test_a_key_that_reaches_part_of_the_fleet_is_not_the_platform_operator_and_reads_no_item(self):
        """8.0.2: the news and the software an item names describe the whole installation, so only the platform operator reads them (docs/cve.md). A key limited to part of the fleet is not
        the platform operator (`_caller_is_platform_operator`, the one answer): it reads {editable: false}, with no item and so no host name, as a tenant's administrator does. Before that
        it read the items with the names of its part only; the host filter below the page stays as the second line."""
        self.hosts({'web01': (['nginx'], []), 'web02': (['nginx'], [])})
        devs = self.api.load(self.api.DEVICES_FILE)
        devs['web01']['group'], devs['web02']['group'] = 'g1', 'g2'
        self.api.save(self.api.DEVICES_FILE, devs)
        self.api._LOAD_CACHE.clear()
        self.poll(QUIET)
        self.poll(QUIET, NGINX, advance=1800)
        self.assertEqual(len(self.get_page()['items']), 1, 'control: the operator reads the item')
        self.api.verify_token = lambda token: (setattr(self.api._RCTX, 'key_scope', {'type': 'groups', 'values': ['g1']}), ('admin', 'admin'))[1]
        self.assertEqual(self.get_page(), {'editable': False}, 'a key limited to part of the fleet read the news of the whole installation')

    def test_a_tenants_administrator_reads_no_item_and_so_no_host(self):
        self.hosts({'web01': (['nginx'], [])})
        self.poll(QUIET)
        self.poll(QUIET, NGINX, advance=1800)
        self.tenancy()
        st, got = self.request('/api/news-watch', token='b')
        self.assertEqual((st, got), (200, {'editable': False}))


# ── who reads the row, and who is sent it ────────────────────────────────────

class _NewsVis(_Vis):
    STORES = _Vis.STORES + ('NEWS_WATCH_FILE', 'PACKAGES_FILE')

    def fire_news(self, title, hosts=None, **extra):
        """What the watch fires for an item: the host ids it names, and the names that go with them."""
        payload = {'title': title, 'url': 'https://news.example/' + title.replace(' ', '-'), 'source': 'Example News', 'severity': 'high',
                   'detail': 'called critical. It names software that runs on your hosts: nvidia.'}
        if hosts is not None:
            devs = api.load(api.DEVICES_FILE)
            payload.update(hosts=[(devs.get(h) or {}).get('name', h) for h in hosts], host_ids=list(hosts), host_count=len(hosts), host_basis='running')
        payload.update(extra)
        api.fire_webhook(EVENT, payload)
        api._LOAD_CACHE.clear()

    def four_alerts(self):
        self.fire_news('One group', ['opsA'])
        self.fire_news('Both groups', ['opsA', 'opsB'])
        self.fire_news('Another tenant', ['devB'])
        self.fire_news('No host')

    def titles(self, rows):
        return {(r.get('payload') or {}).get('title') for r in rows if r.get('event') == EVENT}

    def alert_titles(self, who):
        st, d = self.call(api.handle_alerts_list, m='GET', who=who)
        self.assertEqual(st, 200, d)
        return self.titles(d['alerts'])

    def feed_titles(self, who):
        st, d = self.call_etag(api.handle_fleet_events, who)
        self.assertEqual(st, 200, d)
        return self.titles(d)

    def home_titles(self, who):
        st, d = self.call(api.handle_home, m='GET', who=who)
        self.assertEqual(st, 200, d)
        return self.titles(d['fleet_events'])

    def problem_titles(self, who):
        st, d = self.call(api.handle_problems, m='GET', who=who)
        self.assertEqual(st, 200, d)
        return {(p.get('title') or '').replace('Critical security news: ', '') for p in d['problems'] if p.get('family') == 'alert:' + EVENT}


EVERY = {'One group', 'Both groups', 'Another tenant', 'No host'}


class TestWhoReadsTheNewsAlert(_NewsVis):

    def readers(self, who):
        return {'inbox': self.alert_titles(who), 'feed': self.feed_titles(who), 'home': self.home_titles(who)}

    def test_the_platform_operator_reads_all_of_it_everywhere(self):
        self.four_alerts()
        for name, got in self.readers('platform').items():
            self.assertEqual(got, EVERY, name)

    def test_a_viewer_of_the_operators_organisation_does_not_read_a_tenants_host_names(self):
        self.four_alerts()
        for name, got in self.readers('oviewer').items():
            self.assertEqual(got, {'One group', 'Both groups', 'No host'}, name)

    def test_a_viewer_scoped_to_one_group_reads_only_what_names_hosts_of_that_group(self):
        self.four_alerts()
        for name, got in self.readers('gviewer').items():
            self.assertEqual(got, {'One group', 'No host'}, name)

    def test_a_tenants_administrator_reads_none_of_it(self):
        self.four_alerts()
        for who in ('badmin', 'cadmin'):
            for name, got in self.readers(who).items():
                self.assertEqual(got, set(), (who, name))

    def test_the_problems_list_follows_the_same_rule_wherever_it_lists_the_row(self):
        self.four_alerts()
        # The alerts of one kind share a row, titled by the newest one this reader may see, so two readers can see two
        # titles. A reader's row is held against that reader's own inbox, not against the platform operator's row.
        for who in ('oviewer', 'gviewer', 'badmin'):
            self.assertLessEqual(self.problem_titles(who), self.alert_titles(who), who)
        self.assertFalse(self.problem_titles('badmin'))
        self.assertNotIn('Another tenant', self.problem_titles('oviewer'))
        self.assertNotIn('Both groups', self.problem_titles('gviewer'))

    def test_the_predicate_alone_answers_for_every_caller_that_uses_it_alone(self):
        api._LOAD_CACHE.clear()
        cases = (('platform', ['opsA', 'opsB', 'devB'], True), ('oviewer', ['opsA', 'opsB'], True), ('oviewer', ['devB'], False), ('gviewer', ['opsA'], True),
                 ('gviewer', ['opsA', 'opsB'], False), ('badmin', ['devB'], False), ('badmin', [], False))
        for who, ids, want in cases:
            self.who = who
            self.assertEqual(api.business_service_event_visible(EVENT, {'host_ids': ids}), want, (who, ids))
        self.assertTrue(api.business_service_event_visible('monitor_down', {'label': 'not about a host'}))

    def test_a_row_from_before_it_named_hosts_is_everybodys_in_the_operators_organisation(self):
        old = {'id': 'a-old', 'event': EVENT, 'device_id': '', 'device_name': '', 'severity': 'high', 'title': 'Critical security news: Old one', 'ts': 1, 'first_seen': 1,
               'payload': {'title': 'Old one', 'detail': 'called critical.', 'severity': 'high'}}
        api.save(api.ALERTS_FILE, {'alerts': [old]})
        api._LOAD_CACHE.clear()
        for who, want in (('platform', {'Old one'}), ('oviewer', {'Old one'}), ('gviewer', {'Old one'}), ('badmin', set())):
            self.assertEqual(self.alert_titles(who), want, who)

    def test_a_host_list_that_is_not_a_list_of_ids_hides_the_row_from_a_restricted_reader_and_breaks_nothing(self):
        api.save(api.ALERTS_FILE, {'alerts': [
            {'id': f'a-{i}', 'event': EVENT, 'device_id': '', 'device_name': '', 'severity': 'high', 'title': 't', 'ts': 1, 'first_seen': 1,
             'payload': {'title': f'J{i}', 'host_ids': junk}} for i, junk in enumerate(('opsA', {'a': 1}, [5], [None], [['opsA']], 7))]})
        api._LOAD_CACHE.clear()
        self.assertEqual(self.alert_titles('platform'), {f'J{i}' for i in range(6)})
        self.assertEqual(self.alert_titles('oviewer'), set())
        self.assertEqual(self.alert_titles('gviewer'), set())

    def test_a_hidden_row_cannot_be_acted_on_either(self):
        self.four_alerts()
        ids = {(a['payload'] or {}).get('title'): a['id'] for a in api.load(api.ALERTS_FILE)['alerts']}
        for title, who, want in (('Another tenant', 'oviewer', 404), ('Both groups', 'gviewer', 404), ('One group', 'gviewer', 200), ('Another tenant', 'badmin', 404),
                                 ('Another tenant', 'platform', 200), ('No host', 'oviewer', 200)):
            st, d = self.call(api.handle_alert_ack, ids[title], who=who)
            self.assertEqual(st, want, (title, who, d))

    def test_without_tenancy_a_scoped_role_is_still_held_to_the_hosts_it_can_see(self):
        self.four_alerts()
        self.tenancy(False)
        self.assertEqual(self.alert_titles('badmin'), EVERY, 'one organisation: every administrator reads everything')
        self.assertEqual(self.alert_titles('oviewer'), EVERY, 'a viewer with no scope is not narrowed')
        self.assertEqual(self.alert_titles('gviewer'), {'One group', 'No host'})
        ids = {(a['payload'] or {}).get('title'): a['id'] for a in api.load(api.ALERTS_FILE)['alerts']}
        st, d = self.call(api.handle_alert_ack, ids['Both groups'], who='gviewer')
        self.assertEqual(st, 404, d)


class TestWhoIsSentTheNewsAlert(_NewsVis):

    def setUp(self):
        super().setUp()
        api.save(api.USER_NOTIFY_FILE, {u: {'enabled': True, 'webhook_url': 'https://hooks.example/' + u} for u in ('platform', 'oviewer', 'gviewer', 'badmin', 'off')})
        self.sent = []
        api._dispatch_one_webhook = lambda event, dest, payload, message, title, priority, **k: self.sent.append(dest['name'])
        api._LOAD_CACHE.clear()

    def recipients(self, hosts):
        self.sent.clear()
        payload = {'title': 'T', 'detail': 'D'}
        if hosts is not None:
            payload['host_ids'] = hosts
        api._deliver_user_notifications(EVENT, payload, 'm', api.load(api.CONFIG_FILE) or {})
        return {n.split(' ')[0] for n in self.sent}

    def test_an_alert_goes_to_the_accounts_that_can_see_every_host_it_names(self):
        self.assertEqual(self.recipients(['opsA']), {'platform', 'oviewer', 'gviewer'})
        self.assertEqual(self.recipients(['opsA', 'opsB']), {'platform', 'oviewer'})
        self.assertEqual(self.recipients(['devB']), {'platform'})
        self.assertEqual(self.recipients(['opsA', 'gone']), {'platform'})

    def test_an_alert_that_names_no_host_goes_to_the_operators_organisation_only(self):
        self.assertEqual(self.recipients(None), {'platform', 'oviewer', 'gviewer'})

    def test_the_account_rule_alone(self):
        users = api.load(api.USERS_FILE)
        may = lambda who, ids: api._account_may_see(who, users, None, EVENT, {'host_ids': ids} if ids is not None else {})   # noqa: E731
        self.assertTrue(may('platform', ['devB']))
        self.assertTrue(may('oviewer', ['opsA', 'opsB']))
        self.assertFalse(may('oviewer', ['devB']))
        self.assertFalse(may('gviewer', ['opsB']))
        self.assertFalse(may('badmin', ['devB']))
        self.assertFalse(may('badmin', None))
        self.assertTrue(may('gviewer', None))
        self.assertFalse(may('oviewer', 'opsA'), 'a host list that is not a list is nobody who is restricted')
        self.tenancy(False)
        self.assertTrue(may('badmin', ['opsA']))
        self.assertFalse(may('gviewer', ['opsB']), 'a role scope is not a tenancy setting')

    def test_the_browser_push_follows_the_same_rule(self):
        api.save(api.CONFIG_FILE, {'tenancy_enforced': True, 'webpush_enabled': True})
        api.save(api.PUSH_SUBS_FILE, {u: [{'endpoint': 'https://push.example/' + u, 'keys': {'p256dh': 'k', 'auth': 'a'}}] for u in ('platform', 'oviewer', 'gviewer', 'badmin')})
        api._webpush_cfg = lambda: (True, 'pem', 'pub', 'mailto:x@example.com')
        api._url_targets_local_or_meta = lambda *a, **k: False
        api._LOAD_CACHE.clear()

        def pushed(hosts):
            got = []
            payload = {'title': 'T', 'detail': 'D', 'severity': 'high'}
            if hosts is not None:
                payload['host_ids'] = hosts
            with mock.patch.object(webpush, 'send', lambda sub, body, pem, subj, opener=None: (got.append(sub['endpoint']), 201)[1]):
                api._maybe_webpush(EVENT, payload)
            return {e.rsplit('/', 1)[1] for e in got}
        self.assertEqual(pushed(['opsA']), {'platform', 'oviewer', 'gviewer'})
        self.assertEqual(pushed(['devB']), {'platform'})
        self.assertEqual(pushed(None), {'platform', 'oviewer', 'gviewer'})


# ── the wiring, and what the page draws ──────────────────────────────────────

class TestWiring(unittest.TestCase):

    def test_every_reader_that_applies_the_service_rule_applies_it_to_this_event_too(self):
        src = (_ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8')
        self.assertEqual(len(re.findall(r'in BS_EVENTS', src)), 0, 'a reader that asks only about the service events misses this one')
        self.assertEqual(len(re.findall(r'in HOST_NAMING_EVENTS', src)), 5, '_account_may_see, the two feeds, the inbox filter and the check of an alert that a caller with a scope may change')
        self.assertIn("'BS_EVENTS', 'HOST_NAMING_EVENTS')", src, 'the names are bound into api')
        self.assertEqual(api.HOST_NAMING_EVENTS, tuple(api.BS_EVENTS) + (EVENT,))

    def test_the_inbox_keeps_the_three_keys_and_the_feed_does_not(self):
        src = (_ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8')
        self.assertEqual(src.count("'hosts', 'host_count', 'host_basis'"), 1, '_record_alert only')
        self.assertEqual(src.count("'host_ids'"), 2, 'and the ids that decide who reads the row stay in both')

    def test_the_inbox_does_not_print_the_keys_as_facts_and_has_a_line_of_its_own(self):
        js = (_JS / 'app-alerts.js').read_text(encoding='utf-8')
        body = srcpin.js_function(js, '_alertEvidenceHtml')
        self.assertIn("'hosts', 'host_count', 'host_basis'", body)
        self.assertIn('_alertHostsHtml(a)', body)

    def test_the_page_draws_the_hosts_in_the_line_of_each_item(self):
        js = (_JS / 'app-newswatch.js').read_text(encoding='utf-8')
        self.assertIn('_nwHostsHtml(i)', srcpin.js_function(js, '_nwItemHtml'))


@unittest.skipUnless(_NODE, 'node not installed')
class TestWhatTheyDraw(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        app = (_JS / 'app.js').read_text(encoding='utf-8')
        alerts = (_JS / 'app-alerts.js').read_text(encoding='utf-8')
        news = (_JS / 'app-newswatch.js').read_text(encoding='utf-8')
        # escHtml and _escapeHtml are one line each, and srcpin reads the quote inside the regular expression /"/g as the start of a string: take them by their line
        one_liners = [m.group(0) for m in (re.search(r'^function escHtml\(s\) \{.*\}$', app, re.M), re.search(r'^function _escapeHtml\(s\) \{.*\}$', app, re.M))]
        cls.script = '\n'.join(one_liners + [srcpin.js_function(alerts, '_alertHostsHtml'), srcpin.js_function(news, '_nwHostsHtml')]) + '\n'

    def run_js(self, tail):
        d = Path(tempfile.mkdtemp(prefix='rp-news-hosts-js-'))
        try:
            f = d / 'run.js'
            f.write_text(self.script + tail)
            r = subprocess.run([_NODE, str(f)], capture_output=True, text=True, timeout=60)
        finally:
            shutil.rmtree(d, ignore_errors=True)
        if r.returncode != 0:
            raise AssertionError('node failed: ' + r.stderr[-900:])
        return json.loads(r.stdout)

    EVIL = '<img src=x onerror=alert(1)>'

    def test_the_inbox_line_says_which_and_how_many_more_and_draws_names_as_text(self):
        a = {'event': 'security_news_critical', 'payload': {'hosts': ['gpu01', self.EVIL], 'host_count': 14, 'host_basis': 'running'}}
        got = self.run_js('console.log(JSON.stringify(_alertHostsHtml(%s)));' % json.dumps(a))
        self.assertIn('<span>Hosts</span>', got)
        self.assertIn('gpu01, &lt;img src=x onerror=alert(1)&gt;', got)
        self.assertNotIn('<img', got)
        self.assertIn('<span>and</span> <span data-no-i18n>12</span> <span>more</span>', got)

    def test_one_host_is_a_host_and_a_count_that_cannot_be_right_is_the_length_of_the_list(self):
        one = {'event': 'security_news_critical', 'payload': {'hosts': ['gpu01'], 'host_count': 1}}
        small = {'event': 'security_news_critical', 'payload': {'hosts': ['a', 'b'], 'host_count': 1}}
        got = self.run_js('console.log(JSON.stringify([_alertHostsHtml(%s), _alertHostsHtml(%s)]));' % (json.dumps(one), json.dumps(small)))
        self.assertIn('<span>Host</span>', got[0])
        self.assertIn('<span>Hosts</span>', got[1])
        self.assertNotIn('and', got[1].replace('data-no-i18n', ''), 'two names, a count of one: no "and 0 more"')

    def test_nothing_is_drawn_for_another_event_or_for_a_list_that_holds_no_name(self):
        rows = [{'event': 'monitor_down', 'payload': {'hosts': ['a']}}, {'event': 'security_news_critical', 'payload': {}}, {'event': 'security_news_critical', 'payload': {'hosts': 'a'}},
                {'event': 'security_news_critical', 'payload': {'hosts': [5, None, '']}}, {'event': 'security_news_critical'}]
        got = self.run_js('console.log(JSON.stringify(%s.map(_alertHostsHtml)));' % json.dumps(rows))
        self.assertEqual(got, ['', '', '', '', ''])

    def test_the_line_of_an_item_on_the_page(self):
        item = {'hosts': {'basis': 'running', 'total': 14, 'names': ['gpu01', self.EVIL]}}
        got = self.run_js('console.log(JSON.stringify([_nwHostsHtml(%s), _nwHostsHtml({hosts: null}), _nwHostsHtml({hosts: {names: []}}), _nwHostsHtml({hosts: {names: 5}}), _nwHostsHtml(null)]));' % json.dumps(item))
        self.assertIn('gpu01, &lt;img src=x onerror=alert(1)&gt;', got[0])
        self.assertNotIn('<img', got[0])
        self.assertIn('<span data-no-i18n>12</span>', got[0])
        self.assertEqual(got[1:], ['', '', '', ''])


def setUpModule():
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import env_guard

    env_guard.save(__name__)


def tearDownModule():
    import env_guard

    env_guard.restore(__name__)


if __name__ == '__main__':
    unittest.main()
