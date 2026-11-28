#!/usr/bin/env python3
"""8.0.2: the two host limits of a custom monitoring script are checked when you save.

A host is sent only MAX_CUSTOM_SCRIPTS_PER_DEVICE (10) of its assigned scripts and a script keeps only 100 hosts, and the save accepted more and cut it without a word: the 11th script of a
host never ran, the 101st host of a script was dropped, and a monitoring profile applied to a host could add scripts without any cap. Which script was left out was decided by the random id
(`_get_custom_scripts_for_device` sorted by id, though its comment said creation order), so an older script could be the one lost.

The save refuses an assignment that would put a host over its cap (400, naming the host) or a script over 100 hosts (400, saying how many were named), a profile applied to hosts is all or
nothing under the same limits, and what is stored already is trimmed in creation order.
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

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-scriptlimits-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import env_guard  # noqa: E402
from i18n_engine import LANGS, dict_rows  # noqa: E402
from request_harness import RequestCase  # noqa: E402
from server_messages import census  # noqa: E402
from srcpin import js_function  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
APP = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
NODE = shutil.which('node')

HOST_AT_CAP = 'A host runs at most 10 scripts: unassign one first'
TOO_MANY_HOSTS = 'A script can be assigned to at most 100 hosts'
PROFILE_HOST_AT_CAP = 'Applying this profile would give a host more than 10 scripts; nothing was applied'
PROFILE_TOO_MANY_HOSTS = 'Applying this profile would give a script more than 100 hosts; nothing was applied'


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


class _Base(RequestCase):

    def setUp(self):
        super().setUp()
        now = int(time.time())
        self.hosts = {'h%03d' % i: {'id': 'h%03d' % i, 'name': 'web%03d' % i, 'os': 'Debian 12', 'token': 't', 'monitored': True, 'last_seen': now} for i in range(1, 151)}
        self.put(devices=self.hosts)

    def create(self, n, hosts):
        return self.request('/api/custom-scripts', 'POST', body={'name': 'check-%02d' % n, 'body': '#!/bin/sh\necho OK\n', 'assigned_devices': list(hosts)})

    def stored(self):
        self.api._LOAD_CACHE.clear()
        return self.api.load(self.api.CUSTOM_SCRIPTS_FILE) or {}

    def fill(self, host, count):
        """`count` scripts that all run on `host`; returns their ids in creation order."""
        ids = []
        for n in range(count):
            status, body = self.create(n, [host])
            self.assertEqual(status, 201, body)
            ids.append(body['id'])
        return ids


class TestAHostRunsAtMostTen(_Base):

    def test_the_eleventh_script_of_a_host_is_refused_and_names_the_host(self):
        self.fill('h001', 10)
        status, body = self.create(10, ['h001'])
        self.assertEqual(status, 400, body)
        self.assertEqual(body['error'], HOST_AT_CAP)
        self.assertEqual((body['host'], body['limit']), ('web001', 10), 'the host is in a field of its own, not inside the sentence')
        self.assertEqual(len(self.stored()), 10, 'the refused script was not stored')

    def test_a_script_for_another_host_is_not_affected(self):
        self.fill('h001', 10)
        self.assertEqual(self.create(11, ['h002'])[0], 201)

    def test_an_update_that_adds_a_host_at_its_cap_is_refused(self):
        self.fill('h001', 10)
        status, body = self.create(11, ['h002'])
        sid = body['id']
        status, body = self.request('/api/custom-scripts/' + sid, 'PUT', body={'assigned_devices': ['h002', 'h001']})
        self.assertEqual(status, 400, body)
        self.assertEqual((body['error'], body['host']), (HOST_AT_CAP, 'web001'))
        self.assertEqual(self.stored()[sid]['assigned_devices'], ['h002'], 'nothing changed')

    def test_a_script_that_already_runs_on_the_host_can_be_edited_whatever_its_other_scripts_say(self):
        """The state from before the limit: eleven scripts on one host. Editing one of them (and adding another host) is not refused for the host it already runs on."""
        scripts = {}
        for n in range(11):
            sid = 'cs_%02d' % n
            scripts[sid] = {'id': sid, 'name': 's%d' % n, 'body': 'echo', 'assigned_devices': ['h001'], 'created_at': 1_700_000_000 + n, 'tenant_gate': None}
        self.api.save(self.api.CUSTOM_SCRIPTS_FILE, scripts)
        self.api._LOAD_CACHE.clear()
        status, body = self.request('/api/custom-scripts/cs_03', 'PUT', body={'assigned_devices': ['h001', 'h002'], 'description': 'edited'})
        self.assertEqual(status, 200, body)
        self.assertEqual(sorted(self.stored()['cs_03']['assigned_devices']), ['h001', 'h002'])

    def test_unassigning_one_makes_room_for_another(self):
        ids = self.fill('h001', 10)
        self.assertEqual(self.request('/api/custom-scripts/' + ids[3], 'PUT', body={'assigned_devices': []})[0], 200)
        self.assertEqual(self.create(11, ['h001'])[0], 201)

    def test_the_host_sends_the_first_ten_by_creation_order_not_by_the_random_id(self):
        """Stored before the limit: eleven scripts on a host, the oldest has the id that sorts last."""
        scripts = {}
        for n in range(11):
            sid = 'cs_%02d' % (10 - n)                     # the oldest script (n = 0) has the highest id
            scripts[sid] = {'id': sid, 'name': 's%d' % n, 'body': 'echo', 'assigned_devices': ['h001'], 'created_at': 1_700_000_000 + n}
        self.api.save(self.api.CUSTOM_SCRIPTS_FILE, scripts)
        self.api._LOAD_CACHE.clear()
        sent = [s['name'] for s in self.api._get_custom_scripts_for_device('h001')]
        self.assertEqual(sent, ['s%d' % n for n in range(10)], 'the newest is the one left out')


class TestAScriptKeepsAtMostAHundredHosts(_Base):

    def test_a_hundred_hosts_are_accepted_and_all_kept(self):
        hosts = ['h%03d' % i for i in range(1, 101)]
        status, body = self.create(1, hosts)
        self.assertEqual(status, 201, body)
        self.assertEqual(len(body['assigned_devices']), 100)

    def test_more_than_a_hundred_are_refused_and_the_count_is_said(self):
        hosts = ['h%03d' % i for i in range(1, 151)]
        status, body = self.create(1, hosts)
        self.assertEqual(status, 400, body)
        self.assertEqual(body['error'], TOO_MANY_HOSTS)
        self.assertEqual((body['named'], body['limit']), (150, 100), 'the count is in a field of its own')
        self.assertEqual(self.stored(), {}, 'it used to answer 201 and keep the first 100')

    def test_an_update_over_the_limit_is_refused_too(self):
        status, body = self.create(1, ['h001'])
        sid = body['id']
        status, body = self.request('/api/custom-scripts/' + sid, 'PUT', body={'assigned_devices': ['h%03d' % i for i in range(1, 121)]})
        self.assertEqual(status, 400, body)
        self.assertEqual((body['error'], body['named']), (TOO_MANY_HOSTS, 120))
        self.assertEqual(self.stored()[sid]['assigned_devices'], ['h001'])


class TestAProfileObeysTheSameLimits(_Base):

    def profile(self, script_ids):
        self.api.save(self.api.CONFIG_FILE, {'monitoring_profiles': [{'id': 'p1', 'name': 'web', 'script_ids': script_ids}]})
        self.api._LOAD_CACHE.clear()

    def apply(self, hosts):
        return self.request('/api/monitoring-profiles/apply', 'POST', body={'profile_id': 'p1', 'device_ids': list(hosts)})

    def test_a_profile_that_fits_is_applied(self):
        ids = [self.create(n, [])[1]['id'] for n in range(3)]
        self.profile(ids)
        status, body = self.apply(['h001', 'h002'])
        self.assertEqual(status, 200, body)
        self.assertEqual(body['scripts_applied'], 3)
        self.assertEqual(sorted(self.stored()[ids[0]]['assigned_devices']), ['h001', 'h002'])

    def test_a_profile_that_would_put_a_host_over_ten_applies_nothing(self):
        self.fill('h001', 10)
        ids = [self.create(20 + n, [])[1]['id'] for n in range(2)]
        self.profile(ids)
        status, body = self.apply(['h001', 'h002'])
        self.assertEqual(status, 400, body)
        self.assertEqual((body['error'], body['host']), (PROFILE_HOST_AT_CAP, 'web001'))
        for sid in ids:
            self.assertEqual(self.stored()[sid]['assigned_devices'], [], 'not even for h002')

    def test_the_scripts_of_a_profile_are_counted_together(self):
        """A host with nine scripts passes the cap for each of two new scripts on its own, and not for both."""
        self.fill('h001', 9)
        ids = [self.create(20 + n, [])[1]['id'] for n in range(2)]
        self.profile(ids)
        status, body = self.apply(['h001'])
        self.assertEqual(status, 400, body)
        self.assertEqual((body['error'], body['host']), (PROFILE_HOST_AT_CAP, 'web001'))
        self.assertEqual([self.stored()[sid]['assigned_devices'] for sid in ids], [[], []])

    def test_a_profile_that_leaves_the_host_at_ten_is_applied(self):
        self.fill('h001', 9)
        ids = [self.create(20, [])[1]['id']]
        self.profile(ids)
        status, body = self.apply(['h001'])
        self.assertEqual(status, 200, body)
        self.assertEqual(self.stored()[ids[0]]['assigned_devices'], ['h001'])

    def test_a_script_listed_twice_in_a_profile_counts_once(self):
        self.fill('h001', 9)
        ids = [self.create(20, [])[1]['id']]
        self.profile(ids + ids)
        self.assertEqual(self.apply(['h001'])[0], 200)

    def test_a_profile_that_would_give_a_script_over_a_hundred_hosts_applies_nothing(self):
        ids = [self.create(1, ['h%03d' % i for i in range(1, 91)])[1]['id']]
        self.profile(ids)
        status, body = self.apply(['h%03d' % i for i in range(91, 121)])
        self.assertEqual(status, 400, body)
        self.assertEqual((body['error'], body['script'], body['named']), (PROFILE_TOO_MANY_HOSTS, 'check-01', 120))
        self.assertEqual(len(self.stored()[ids[0]]['assigned_devices']), 90)

    def test_hosts_that_already_run_the_script_do_not_count_again(self):
        ids = [self.create(1, ['h%03d' % i for i in range(1, 101)])[1]['id']]
        self.profile(ids)
        status, body = self.apply(['h001', 'h002'])
        self.assertEqual(status, 200, body)


class TestTheSentencesAreFixedAndTranslated(RequestCase):
    """The page translates the sentence it is sent, as a whole, so a sentence with a host name inside could not be (tests/test_v740_server_messages_i18n.py counts those and lets
    the count only fall); the name is in a field of its own and the page shows it under the reason."""

    SENTENCES = (HOST_AT_CAP, TOO_MANY_HOSTS, PROFILE_HOST_AT_CAP, PROFILE_TOO_MANY_HOSTS)

    def test_the_gate_sees_each_sentence_as_a_literal_of_a_response(self):
        sent = {m for (_file, _line, _status, m) in census()}
        for s in self.SENTENCES:
            self.assertIn(s, sent)

    def test_each_has_all_six_languages(self):
        rows = dict_rows()
        for s in self.SENTENCES:
            self.assertEqual(sorted(set(LANGS) - rows.get(s, set())), [], s)

    def test_the_numbers_in_the_sentences_are_the_limits(self):
        """A sentence that says 10 while the limit moved to 12 would lie: change the sentence, its translations and this test with the constant."""
        self.assertEqual((self.api.MAX_CUSTOM_SCRIPTS_PER_DEVICE, self.api.MAX_CUSTOM_SCRIPT_HOSTS), (10, 100))


@unittest.skipUnless(NODE, 'node is needed to run the page script')
class TestThePageShowsTheHostUnderTheReason(unittest.TestCase):

    def toast_of(self, body):
        code = r"""
const toasts = [];
const toast = (msg, kind, opts) => toasts.push({msg, kind, detail: opts && opts.detail});
const window = {}, getToken = () => 't', _rpLoad = () => {}, _setApiDown = () => {}, doLogout = () => {}, _bcast = () => {};
const _etagCache = new Map(), _canClone = true, _cloneBody = (x) => x, withStepUp = {asking: 0};
let _apiFailureShown = {}, _apiSignedOutAt = 0;
const fetch = async () => ({ok: false, status: 400, headers: {get: () => null}, json: async () => (%(body)s), clone() { return this; }});
%(failText)s
%(api)s
api('POST', '/custom-scripts', {}).then(() => console.log(JSON.stringify(toasts)));
""" % {'body': json.dumps(body), 'failText': js_function(APP, 'failText'), 'api': 'async ' + js_function(APP, 'api')}
        with tempfile.TemporaryDirectory() as tmp:
            f = Path(tmp) / 'run.js'
            f.write_text(code, encoding='utf-8')
            r = subprocess.run([NODE, str(f)], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        return json.loads(r.stdout.strip().splitlines()[-1])

    def test_the_host_is_named_under_the_reason(self):
        toasts = self.toast_of({'error': HOST_AT_CAP, 'host': 'web001', 'limit': 10})
        self.assertEqual(toasts, [{'msg': HOST_AT_CAP, 'kind': 'error', 'detail': 'POST /custom-scripts \u00b7 400 \u00b7 web001'}])

    def test_a_refusal_with_no_host_reads_as_before(self):
        toasts = self.toast_of({'error': 'Script not found'})
        self.assertEqual(toasts[0]['detail'], 'POST /custom-scripts \u00b7 400')

    def test_only_a_text_is_shown_and_a_long_one_is_cut(self):
        self.assertEqual(self.toast_of({'error': 'x', 'host': {'a': 1}})[0]['detail'], 'POST /custom-scripts \u00b7 400')
        self.assertEqual(self.toast_of({'error': 'x', 'host': 'h' * 200})[0]['detail'], 'POST /custom-scripts \u00b7 400 \u00b7 ' + 'h' * 64)


class TestTheGuide(unittest.TestCase):

    def test_the_guide_no_longer_calls_the_limits_silent(self):
        text = (Path(__file__).resolve().parent.parent / 'docs' / 'custom-scripts.md').read_text(encoding='utf-8')
        self.assertNotIn('Neither of the two host limits is checked when you save', text)
        self.assertIn('at most 10 scripts', text)
        self.assertIn('at most 100 hosts', text)
        self.assertIn('counting all the scripts of the profile together', ' '.join(text.split()))


if __name__ == '__main__':
    unittest.main()
