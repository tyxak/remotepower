#!/usr/bin/env python3
"""8.0.2: the last read of the browser extension inventory, each finding run again before it was fixed.

The agents read the profile of every account as root or SYSTEM, and the server keeps what they send. The reader of the release found, after the first fixes:

  * one account could use the whole list: a hundred extensions of one account, eight of them fat, pushed the risky extension of every other account out of the 64 KB a host's list may take;
  * a file with a second name (a hard link to a file the account has no business with) was read;
  * Windows opens a file by its path after it checked the path for links, and a person who owns the folder can put a link in and take it out between the two: the file that was opened was not the one
    at the path (the same run with a separate process flipping the link leaked in about one run of 300,000);
  * an extension whose manifest carries a `//` or `/* */` comment (a browser reads it) was left out, and nothing said so; the same for a profile past the twentieth, a folder of more than a thousand
    entries, a file over the limit, a link where a file should be and an unpacked extension (loaded from a folder of the account, which is not under `Extensions`);
  * a preferences file of 8 MB took 278 MB to parse, and the walk could read 56 MB against a budget of 48;
  * a home folder on a mount that does not answer held the agent in one read for good;
  * the cleaner on the server walked every item of a list of permissions however long it was, and the fleet view of every host's extensions was worked out again for each call.

The agent block is the same text in the three agents and runs here in all three, with the open-relative-to-a-folder path of Linux and macOS and the path-and-lstat one of Windows.
The planted faults are in `<internal docs>/dev-tools/sweep-8.0.2/specs/spec_extlast.py`.
"""
import json
import os
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))

from request_harness import RequestCase  # noqa: E402
from test_v802_browser_extensions import BX, COOKIES, ID_A, ID_B, QUIET, _tmp, _write, chromium_profile  # noqa: E402
from test_v802_browser_extensions_review import _Agents, ext_id  # noqa: E402


def setUpModule():
    import api_guard

    api_guard.save(__name__)


def tearDownModule():
    import api_guard

    api_guard.restore(__name__)


def manifest(name, perms=('storage',), hosts=()):
    return {'name': name, 'version': '1.0', 'manifest_version': 3, 'permissions': list(perms), 'host_permissions': list(hosts)}


class TestAHardLinkIsNotRead(_Agents):
    def test_a_manifest_that_is_a_second_name_for_another_file_is_left_out_and_the_list_says_so(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-link-'))
                a = d / 'alice' / 'chrome'
                prof = chromium_profile(a, 'Default', {ID_A: ('1', QUIET, None), ID_B: ('1', manifest('Secret'), None)})
                secret = d / 'secret.json'
                secret.write_text(json.dumps(manifest('Secret')), encoding='utf-8')
                target = prof / 'Extensions' / ID_B / '1_0' / 'manifest.json'
                target.unlink()
                os.link(secret, target)
                got = self.collect(agent, flag, ('alice', [('chrome', str(a))], [], str(d / 'alice')))
                self.assertEqual([r['id'] for r in got['items']], [ID_A], 'the file with a second name is not read')
                self.assertTrue(got['cut'], 'and the list says that an extension may be missing')

    def test_the_control_the_same_content_with_one_name_is_read(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-link2-'))
                a = d / 'alice' / 'chrome'
                chromium_profile(a, 'Default', {ID_A: ('1', QUIET, None), ID_B: ('1', manifest('Secret'), None)})
                got = self.collect(agent, flag, ('alice', [('chrome', str(a))], [], str(d / 'alice')))
                self.assertEqual(sorted(r['id'] for r in got['items']), [ID_A, ID_B])
                self.assertFalse(got['cut'])


class TestACommentInAManifestIsRead(_Agents):
    TEXT = ('{ // what a person reads\n  "name": "Commented", /* block */ "version": "1.0", "manifest_version": 3,\n'
            '  "permissions": ["cookies"], "host_permissions": ["https://*/*"]   // https://x.example/not-a-comment\n}\n')

    def test_the_extension_is_listed_with_what_its_manifest_says(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-comment-'))
                a = d / 'alice' / 'chrome'
                prof = chromium_profile(a, 'Default', {ID_A: ('1', QUIET, None)})
                _write(prof / 'Extensions' / ID_B / '1_0' / 'manifest.json', self.TEXT)
                got = self.collect(agent, flag, ('alice', [('chrome', str(a))], [], str(d / 'alice')))
                rows = {r['id']: r for r in got['items']}
                self.assertEqual(sorted(rows), [ID_A, ID_B])
                self.assertEqual((rows[ID_B]['name'], rows[ID_B]['permissions'], rows[ID_B]['hosts']), ('Commented', ['cookies'], ['https://*/*']))
                self.assertFalse(got['cut'])

    def test_a_string_that_holds_slashes_is_not_a_comment_and_a_comment_that_does_not_end_is_an_error(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                self.assertEqual(json.loads(agent._ext_strip_comments('{"a": "http://x/y", "b": "/* not */"}')), {'a': 'http://x/y', 'b': '/* not */'})
                self.assertEqual(json.loads(agent._ext_strip_comments('{"a": "q\\"//still the string", /* c */ "b": 1}')), {'a': 'q"//still the string', 'b': 1})
                with self.assertRaises(ValueError):
                    agent._ext_strip_comments('{"a": 1 /* never closed }')
                d = Path(_tmp('rp-bext-comment2-'))
                a = d / 'alice' / 'chrome'
                prof = chromium_profile(a, 'Default', {ID_A: ('1', QUIET, None)})
                _write(prof / 'Extensions' / ID_B / '1_0' / 'manifest.json', '{"name": "x" /* never closed')
                got = self.collect(agent, flag, ('alice', [('chrome', str(a))], [], str(d / 'alice')))
                self.assertEqual([r['id'] for r in got['items']], [ID_A])
                self.assertTrue(got['cut'])

    def test_a_long_run_of_slashes_costs_a_moment_and_not_a_minute(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                t = time.monotonic()
                with self.assertRaises(ValueError):
                    agent._ext_strip_comments('{"a":' + '/*' * 100_000)
                agent._ext_strip_comments('"' * 200_000)
                agent._ext_strip_comments('"\\' * 100_000)
                self.assertLess(time.monotonic() - t, 5.0)


class TestWhatCouldNotBeReadIsToldFromWhatIsNotThere(_Agents):
    """A file or a folder that is not there is a profile with nothing in it. Everything else is an extension that may be missing from the list, and the list is cut."""

    def run_one(self, build):
        out = []
        for tag, agent, flag in self.runs():
            d = Path(_tmp('rp-bext-cut-'))
            a = d / 'alice' / 'chrome'
            prof = chromium_profile(a, 'Default', {ID_A: ('1', QUIET, None)})
            build(d, prof)
            out.append((tag, self.collect(agent, flag, ('alice', [('chrome', str(a))], [], str(d / 'alice')))))
        return out

    def test_a_file_over_the_limit_a_file_that_is_not_json_and_a_file_that_is_not_an_object_each_mark_the_list_cut(self):
        for what, content in (('over the limit', ' ' * 300_000 + '{}'), ('not JSON', 'this is not json'), ('not an object', '[1, 2, 3]')):
            def build(d, prof, content=content):
                _write(prof / 'Extensions' / ID_B / '1_0' / 'manifest.json', content)
            for tag, got in self.run_one(build):
                with self.subTest('%s, %s' % (what, tag)):
                    self.assertEqual([r['id'] for r in got['items']], [ID_A])
                    self.assertTrue(got['cut'])

    def test_a_link_where_a_file_or_a_folder_should_be_marks_the_list_cut(self):
        def link_file(d, prof):
            real = d / 'real.json'
            real.write_text(json.dumps(manifest('Linked')), encoding='utf-8')
            base = prof / 'Extensions' / ID_B / '1_0'
            base.mkdir(parents=True)
            os.symlink(real, base / 'manifest.json')

        def link_folder(d, prof):
            elsewhere = d / 'elsewhere'
            _write(elsewhere / ID_B / '1_0' / 'manifest.json', manifest('Linked'))
            (prof / 'Extensions' / ID_A / '1_0' / 'manifest.json').unlink()
            (prof / 'Extensions' / ID_A / '1_0').rmdir()
            (prof / 'Extensions' / ID_A).rmdir()
            (prof / 'Extensions').rmdir()
            os.symlink(elsewhere, prof / 'Extensions')

        for what, build, expect in (('a link for a manifest', link_file, [ID_A]), ('a link for the Extensions folder', link_folder, [])):
            for tag, got in self.run_one(build):
                with self.subTest('%s, %s' % (what, tag)):
                    self.assertEqual([r['id'] for r in got['items']], expect)
                    self.assertTrue(got['cut'])

    def test_the_control_what_is_not_there_does_not_mark_the_list(self):
        def build(d, prof):
            (prof / 'Extensions' / ID_B / '1_0').mkdir(parents=True)      # a version folder that has no manifest yet
            (prof / 'Extensions' / ID_B / 'zzz').mkdir(parents=True)
        for tag, got in self.run_one(build):
            with self.subTest(tag):
                self.assertEqual(([r['id'] for r in got['items']], got['cut']), ([ID_A], False))


class TestTheProfilesThatAreReadAreTheOnesThatHoldSomething(_Agents):
    def test_empty_profile_folders_do_not_use_the_place_of_a_real_one(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-prof-'))
                a = d / 'alice' / 'chrome'
                chromium_profile(a, 'Default', {ID_A: ('1', QUIET, None)})
                for n in range(1, 25):
                    (a / ('Profile %d' % n)).mkdir(parents=True)
                chromium_profile(a, 'Profile 9', {ID_B: ('1', COOKIES, None)})
                got = self.collect(agent, flag, ('alice', [('chrome', str(a))], [], str(d / 'alice')))
                self.assertEqual(sorted(r['id'] for r in got['items']), [ID_A, ID_B], 'Profile 9 came after the twentieth folder by name, and was never read')
                self.assertFalse(got['cut'])

    def test_more_real_profiles_than_may_be_read_are_the_first_in_the_order_they_were_made_and_the_list_is_cut(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-prof2-'))
                a = d / 'alice' / 'chrome'
                chromium_profile(a, 'Default', {ext_id(0): ('1', QUIET, None)})
                for n in range(1, 25):
                    chromium_profile(a, 'Profile %d' % n, {ext_id(n): ('1', QUIET, None)})
                got = self.collect(agent, flag, ('alice', [('chrome', str(a))], [], str(d / 'alice')))
                self.assertEqual(sorted(r['id'] for r in got['items']), sorted(ext_id(n) for n in range(20)), 'Default and Profile 1 to 19, and not Profile 10 to 19 before Profile 2')
                self.assertTrue(got['cut'])

    def test_a_profile_that_has_only_preferences_is_a_profile(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-prof3-'))
                home = d / 'alice'
                a = home / 'chrome'
                dev = home / 'dev' / 'myext'
                _write(dev / 'manifest.json', manifest('Mine', ['debugger']))
                _write(a / 'Default' / 'Preferences', {'extensions': {'settings': {ID_A: {'state': 1, 'location': 4, 'path': str(dev)}}}})
                got = self.collect(agent, flag, ('alice', [('chrome', str(a))], [], str(home)))
                self.assertEqual([(r['id'], r['name'], r.get('enabled')) for r in got['items']], [(ID_A, 'Mine', True)])


class TestAnUnpackedExtensionIsListedWhenItsFolderIsTheAccounts(_Agents):
    def build(self, where, extra=None):
        d = Path(_tmp('rp-bext-unpacked-'))
        home = d / 'alice'
        a = home / 'chrome'
        chromium_profile(a, 'Default', {ID_A: ('1', QUIET, None)})
        loc = where(d, home)
        prefs = {'extensions': {'settings': {ID_B: {'state': 1, 'location': 4, 'path': str(loc)}}}}
        prefs['extensions']['settings'].update(extra or {})
        _write(a / 'Default' / 'Preferences', prefs)
        return d, home, a

    def test_inside_the_account_it_is_read_and_a_folder_outside_it_is_not_and_says_so(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag + ', inside'):
                d, home, a = self.build(lambda d, h: _write(h / 'dev' / 'ext' / 'manifest.json', manifest('Dev tool', ['debugger'])) or h / 'dev' / 'ext')
                got = self.collect(agent, flag, ('alice', [('chrome', str(a))], [], str(home)))
                self.assertEqual(sorted((r['id'], r['name']) for r in got['items']), [(ID_A, 'Dark mode'), (ID_B, 'Dev tool')])
                self.assertFalse(got['cut'])
            with self.subTest(tag + ', outside'):
                d, home, a = self.build(lambda d, h: _write(d / 'bob' / 'ext' / 'manifest.json', manifest('Bob\'s')) or d / 'bob' / 'ext')
                got = self.collect(agent, flag, ('alice', [('chrome', str(a))], [], str(home)))
                self.assertEqual([r['id'] for r in got['items']], [ID_A], 'a folder of another account is not read')
                self.assertTrue(got['cut'])

    def test_through_a_link_it_is_not_read_and_says_so_and_only_location_4_is_asked(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag + ', through a link'):
                def where(d, home):
                    _write(d / 'bob' / 'ext' / 'manifest.json', manifest('Bob\'s'))
                    (home / 'dev').mkdir(parents=True)
                    os.symlink(d / 'bob' / 'ext', home / 'dev' / 'ext')
                    return home / 'dev' / 'ext'
                d, home, a = self.build(where)
                got = self.collect(agent, flag, ('alice', [('chrome', str(a))], [], str(home)))
                self.assertEqual([r['id'] for r in got['items']], [ID_A])
                self.assertTrue(got['cut'])
            with self.subTest(tag + ', another location'):
                d, home, a = self.build(lambda d, h: _write(h / 'dev' / 'ext' / 'manifest.json', manifest('Dev tool')) or h / 'dev' / 'ext')
                prefs = json.loads((a / 'Default' / 'Preferences').read_text())
                prefs['extensions']['settings'][ID_B]['location'] = 1
                (a / 'Default' / 'Preferences').write_text(json.dumps(prefs), encoding='utf-8')
                got = self.collect(agent, flag, ('alice', [('chrome', str(a))], [], str(home)))
                self.assertEqual([r['id'] for r in got['items']], [ID_A], 'a path in the preferences of an extension that was not loaded unpacked is not read')


class TestTheFileThatWasOpenedIsTheFileAtThePath(_Agents):
    def test_a_folder_swapped_for_a_link_around_the_open_does_not_leak_what_the_link_pointed_at(self):
        for tag, agent, flag in self.runs():
            if flag:
                continue            # the open-relative-to-a-folder way has no gap: only the path way checks and then opens
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-race-'))
                a = d / 'alice' / 'chrome'
                prof = chromium_profile(a, 'Default', {ID_A: ('1', QUIET, None)})
                ver = prof / 'Extensions' / ID_A / '1_0'
                _write(d / 'secret' / 'manifest.json', manifest('Secret of root'))
                moved = ver.with_name('1_0.moved')
                real_open, target = os.open, str(ver / 'manifest.json')

                def swapping_open(p, flags, *args, **kw):
                    if str(p) != target:
                        return real_open(p, flags, *args, **kw)
                    ver.rename(moved)
                    os.symlink(d / 'secret', ver)               # the link is in when the file is opened
                    try:
                        return real_open(p, flags, *args, **kw)
                    finally:
                        os.unlink(ver)                          # and out again before anyone looks at the path
                        moved.rename(ver)

                with mock.patch.object(os, 'open', swapping_open):
                    got = self.collect(agent, flag, ('alice', [('chrome', str(a))], [], str(d / 'alice')))
                self.assertEqual([r['name'] for r in got['items']], [], 'the file that was opened is not the one at the path: it is not used')
                self.assertTrue(got['cut'])

    def test_the_control_without_the_swap_the_path_way_reads_it(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-race2-'))
                a = d / 'alice' / 'chrome'
                chromium_profile(a, 'Default', {ID_A: ('1', QUIET, None)})
                got = self.collect(agent, flag, ('alice', [('chrome', str(a))], [], str(d / 'alice')))
                self.assertEqual([r['name'] for r in got['items']], ['Dark mode'])


class TestTheBudgetAndThePreferences(_Agents):
    def test_a_file_that_would_take_the_run_over_its_bytes_is_not_read(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-budget-'))
                a = d / 'alice' / 'chrome'
                fat = dict(manifest('Fat'), padding='p' * 900)
                chromium_profile(a, 'Default', {ext_id(n): ('1', fat, None) for n in range(5)})
                with mock.patch.object(agent, 'MAX_EXT_BYTES', 2500):
                    got = self.collect(agent, flag, ('alice', [('chrome', str(a))], [], str(d / 'alice')))
                self.assertLessEqual(agent._EXT_RUN['bytes'], 2500, 'the budget is kept, not passed by one file')
                self.assertTrue(0 < len(got['items']) < 5)
                self.assertTrue(got['cut'])

    def test_preferences_over_two_megabytes_are_not_parsed_and_the_state_is_left_out(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                self.assertEqual(agent.MAX_EXT_PREFS, 2 * 1024 * 1024)
                d = Path(_tmp('rp-bext-prefs-'))
                a = d / 'alice' / 'chrome'
                prof = chromium_profile(a, 'Default', {ID_A: ('1', QUIET, None)})
                _write(prof / 'Preferences', json.dumps({'pad': 'x' * 2_300_000, 'extensions': {'settings': {ID_A: {'state': 0}}}}))
                got = self.collect(agent, flag, ('alice', [('chrome', str(a))], [], str(d / 'alice')))
                self.assertEqual([(r['id'], 'enabled' in r) for r in got['items']], [(ID_A, False)])
                self.assertTrue(got['cut'])
                _write(prof / 'Preferences', json.dumps({'extensions': {'settings': {ID_A: {'state': 0}}}}))
                got = self.collect(agent, flag, ('alice', [('chrome', str(a))], [], str(d / 'alice')))
                self.assertEqual([(r['id'], r.get('enabled')) for r in got['items']], [(ID_A, False)])
                self.assertFalse(got['cut'])


class TestARunThatIsStuckInAReadIsLeftBehind(_Agents):
    def test_the_caller_waits_a_little_and_no_second_run_starts_beside_the_stuck_one(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-stuck-'))
                a = d / 'alice' / 'chrome'
                chromium_profile(a, 'Default', {ID_A: ('1', QUIET, None)})
                target = ('alice', [('chrome', str(a))], [], str(d / 'alice'))
                gate, calls = threading.Event(), []

                def stuck(path):
                    calls.append(path)
                    gate.wait(15)
                    return []

                try:
                    with mock.patch.object(agent, '_ext_ls', stuck), mock.patch.object(agent, 'MAX_EXT_WAIT', 1):
                        t = time.monotonic()
                        first = agent.collect_browser_extensions([target])
                        waited = time.monotonic() - t
                        self.assertEqual(first, {'items': [], 'cut': True})
                        self.assertTrue(0.8 < waited < 8, waited)
                        started = len(calls)
                        t = time.monotonic()
                        second = agent.collect_browser_extensions([target])
                        self.assertEqual(second, {'items': [], 'cut': True})
                        self.assertLess(time.monotonic() - t, 0.5, 'while one is stuck the next does not wait')
                        self.assertEqual(len(calls), started, 'and does not start another read')
                        self.assertEqual(len([x for x in threading.enumerate() if x.name == 'rp-extensions']), 1)
                finally:
                    gate.set()
                agent._EXT_THREAD.join(10)
                third = agent.collect_browser_extensions([target])
                self.assertEqual(([r['id'] for r in third['items']], third['cut']), ([ID_A], False), 'the stuck read came back and the next run is a normal one')


def row(user, n, perms=('debugger',), hosts=(), name='x'):
    return {'browser': 'chrome', 'user': user, 'profile': 'Default', 'id': ext_id(n), 'name': name, 'version': '1', 'permissions': list(perms), 'hosts': list(hosts)}


class TestOneAccountDoesNotUseTheWholeList(unittest.TestCase):
    def fat(self, user, n):
        return row(user, n, perms=['debugger'] + ['permission-%02d-' % k + 'p' * 80 for k in range(39)], hosts=['https://h%02d.example/' % k + 'q' * 80 for k in range(20)], name='n' * 120)

    def report(self, accounts):
        items = [r for rows in accounts for r in rows]
        return BX.clean({'items': items, 'cut': False})

    def test_the_shape_of_the_reader_alice_with_a_hundred_rows_and_three_accounts_beside_her(self):
        alice = [self.fat('alice', n) for n in range(8)] + [row('alice', 100 + n) for n in range(92)]
        root = [row('root', 1000, perms=['storage'])]
        got = self.report([root, alice, [row('bob', 2000)], [row('carol', 3000)]])
        users = {}
        for r in got['items']:
            users.setdefault(r['user'], []).append(r['id'])
        self.assertEqual(sorted(users), ['alice', 'bob', 'carol', 'root'], 'every account is in the list')
        self.assertTrue(got['cut'], 'and the list says that rows were left out')
        self.assertLessEqual(sum(BX._size(r) for r in got['items']), BX.MAX_BYTES)
        self.assertGreater(len(users['alice']), 1)

    def test_one_account_alone_may_use_the_whole_room(self):
        got = self.report([[self.fat('alice', n) for n in range(30)]])
        used = sum(BX._size(r) for r in got['items'])
        self.assertGreater(used, BX.MAX_BYTES * 0.85, 'what the other accounts do not use is left to the one that does')
        self.assertLessEqual(used, BX.MAX_BYTES)

    def test_what_an_account_leaves_unused_goes_to_the_others_in_the_order_risky_first(self):
        small = [row('bob', 9000 + n) for n in range(3)]
        big = [self.fat('alice', n) for n in range(30)]
        got = self.report([big, small])
        ids = {r['id'] for r in got['items']}
        self.assertTrue({r['id'] for r in small} <= ids, 'the small account is whole')
        self.assertGreater(len([r for r in got['items'] if r['user'] == 'alice']), 5, 'and the large one has more than its half, since the other did not use it')

    def test_the_rows_that_are_kept_keep_the_order_the_host_sent_them(self):
        rows = [row('alice', n, perms=['storage']) for n in range(10)] + [row('bob', 50 + n) for n in range(5)]
        got = self.report([rows])
        self.assertEqual([r['id'] for r in got['items']], [r['id'] for r in rows])
        self.assertFalse(got['cut'])

    def test_the_rows_of_an_account_are_at_most_its_part_of_the_three_hundred_until_the_others_leave_room(self):
        accounts = [[row('u%d' % k, k * 1000 + n, perms=['storage']) for n in range(150)] for k in range(3)]
        got = self.report(accounts)
        self.assertEqual(len(got['items']), 300)
        self.assertEqual(sorted({r['user'] for r in got['items']}), ['u0', 'u1', 'u2'])
        self.assertTrue(got['cut'])


class TestAListOfWordsIsLookedAtForItsFirstFewHundred(unittest.TestCase):
    def test_a_permission_list_of_millions_costs_what_four_hundred_cost(self):
        calls = []
        real = BX._text

        def counting(value, limit):
            calls.append(1)
            return real(value, limit)

        words = ['cookies'] + ['x'] * 5_000_000
        with mock.patch.object(BX, '_text', counting):
            got = BX.clean_row({'id': ID_A, 'permissions': words, 'hosts': words})
        self.assertLessEqual(len(calls), 2 * BX.MAX_EXAMINED_WORDS + 10)
        self.assertEqual(got['permissions'][:2], ['cookies', 'x'])

    def test_a_flag_that_stands_past_the_examined_part_is_not_seen_and_one_inside_it_is(self):
        # the words are the same one again and again: they do not use the room of the kept ones, so what ends the look is the number of items, and the agents send at most that many
        words = ['x'] * BX.MAX_EXAMINED_WORDS + ['debugger']
        self.assertEqual(BX.clean_row({'id': ID_A, 'permissions': words})['flags'], [])
        words = ['x'] * (BX.MAX_EXAMINED_WORDS - 1) + ['debugger']
        self.assertEqual(BX.clean_row({'id': ID_A, 'permissions': words})['flags'], ['debugger'])


class TestAStoreThatHoldsAScalarWhereAListShouldBe(unittest.TestCase):
    def test_flags_and_the_fleet_view_do_not_raise(self):
        self.assertEqual(BX.flags({'permissions': 5, 'hosts': 'cookies'}), [])
        self.assertEqual(BX.flags({'permissions': {'cookies': 1}, 'hosts': None}), [])
        dev = {'name': 'h', 'sysinfo': {'browser_extensions': {'items': [{'id': ID_A, 'browser': 'chrome', 'permissions': 5, 'hosts': 7, 'name': 'n', 'version': '1'}], 'cut': False}}}
        out = BX.fleet_view({'h1': dev})
        self.assertEqual([g['id'] for g in out['groups']], [ID_A])


class TestTheFleetViewIsKeptForAWhile(RequestCase):
    def setUp(self):
        super().setUp()
        now = int(time.time())
        devs = {'h1': {'name': 'h1', 'last_seen': now, 'group': 'a', 'sysinfo': {'browser_extensions': {'items': [row('u', 1)], 'cut': False}}},
                'h2': {'name': 'h2', 'last_seen': now, 'group': 'b', 'sysinfo': {'browser_extensions': {'items': [row('u', 2)], 'cut': False}}}}
        self.put(devs)
        self.calls = []
        real = BX.fleet_view

        def counting(*a, **k):
            self.calls.append(a[1:3])
            return real(*a, **k)

        self.addCleanup(setattr, BX, 'fleet_view', real)
        BX.fleet_view = counting

    def ask(self, query='', token='k'):
        st, out = self.request('/api/browser-extensions', 'GET', token=token, query=query)
        self.assertEqual(st, 200, out)
        return out

    def test_the_second_call_within_the_time_is_not_worked_out_again(self):
        first = self.ask()
        second = self.ask()
        self.assertEqual(first, second)
        self.assertEqual(len(self.calls), 1)

    def test_another_question_another_person_or_another_scope_is_worked_out(self):
        self.ask()
        self.ask('q=ext')
        self.ask('risky=1')
        self.assertEqual(len(self.calls), 3, 'the question is in the key')
        self.ask(token='v')
        self.assertEqual(len(self.calls), 4, 'so is the person')

    def test_the_answer_is_not_kept_past_its_time_and_a_host_that_arrives_shows_after_it(self):
        self.assertGreater(self.api.BROWSER_EXT_CACHE_S, 0)
        first = self.ask()
        self.assertEqual(first['hosts_total'], 2)
        devs = self.api.load(self.api.DEVICES_FILE)
        devs['h3'] = {'name': 'h3', 'last_seen': int(time.time()), 'sysinfo': {'browser_extensions': {'items': [row('u', 3)], 'cut': False}}}
        self.put(devs)
        self.assertEqual(self.ask()['hosts_total'], 2, 'within the time it is the answer that was kept')
        for k in list(self.api._BROWSER_EXT_ANSWERS):
            self.api._BROWSER_EXT_ANSWERS[k] = (time.time() - 1, self.api._BROWSER_EXT_ANSWERS[k][1])       # the time of every entry has run out
        self.assertEqual(self.ask()['hosts_total'], 3, 'after it the new host is in')
        self.assertEqual(len(self.calls), 2)

    def test_a_tenant_is_not_served_the_answer_of_another(self):
        tenants = {'default': {'name': 'Default', 'status': 'active', 'created': 0, 'builtin': True}, 'acme': {'name': 'Acme', 'status': 'active', 'created': 0},
                   'globex': {'name': 'Globex', 'status': 'active', 'created': 0}}
        self.api.save(self.api.TENANTS_FILE, tenants)
        now = int(time.time())
        self.put({'h1': {'name': 'h1', 'tenant': 'acme', 'last_seen': now, 'sysinfo': {'browser_extensions': {'items': [row('u', 1)], 'cut': False}}},
                  'h2': {'name': 'h2', 'tenant': 'globex', 'last_seen': now, 'sysinfo': {'browser_extensions': {'items': [row('u', 2)], 'cut': False}}}}, tenancy_enforced=True)
        mine = self.ask(token='ta')
        theirs = self.ask(token='tb')
        self.assertEqual(([g['id'] for g in mine['groups']], [g['id'] for g in theirs['groups']]), ([ext_id(1)], [ext_id(2)]), 'each administrator sees the hosts of their own tenant')
        self.assertEqual(len(self.calls), 2)
        # the person moved to the other tenant a moment later: the answer that was kept for the old one is not theirs any more
        self.api._caller_effective_tenant = lambda user: 'globex'
        moved = self.ask(token='ta')
        self.assertEqual([g['id'] for g in moved['groups']], [ext_id(2)])

    def test_the_scope_of_the_person_is_in_the_key(self):
        self.ask()
        with mock.patch.object(self.api, '_caller_scope', lambda: {'type': 'groups', 'values': ['a']}):
            scoped = self.ask()
        self.assertEqual(len(self.calls), 2, 'a person whose scope changed is not served what the old scope saw')
        self.assertEqual(scoped['hosts_total'], 1)


if __name__ == '__main__':
    unittest.main()
