#!/usr/bin/env python3
"""8.0.2: what the independent readers of the release found in the browser extension inventory, each run again before it was fixed.

The agents read the profiles of every account as root or SYSTEM, and a person of the host owns those folders. The readers found that such a person could

  * make the agent skip every account: a manifest nested 100,000 deep raised RecursionError, which the walk did not catch, so the extensions of the other accounts, root's included, were
    never listed and the server stored an empty list;
  * hold the agent for good: a pipe put where a manifest should be made `open()` wait, in the thread that sends the heartbeat;
  * make one run cost 44 seconds and 466 MiB: one file linked into many slots, with the row cap tested once for each account;
  * have root read through a link in a folder above the one that was looked at (`~/.config` linked elsewhere): only the last component was checked.

And that the server stored 2.0 MB for one host, 34 times its next largest field, which every read of the hosts then carried; and that the bulk sysinfo route of 200 hosts returned all of it.

The agent block is the same text in the three agents and is run here in all three, each with the open-relative-to-a-folder path of Linux and macOS and the path-and-lstat one that Windows uses
(Windows' own junction attribute is stood in by a stat result that carries it). The planted faults are in `<scratchpad>/spec_extrev.py`.
"""
import json
import os
import shutil
import stat
import sys
import threading
import time
import types
import unittest
from pathlib import Path
from unittest import mock

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))

from test_v802_browser_extensions import AGENTS, BX, COOKIES, ID_A, ID_B, QUIET, UBLOCK, _tmp, _write, chromium_profile, firefox_profile  # noqa: E402


def setUpModule():
    import api_guard

    api_guard.save(__name__)


def tearDownModule():
    import api_guard

    api_guard.restore(__name__)


def ext_id(n):
    """A Chromium extension id for a number: 32 letters a to p."""
    return ''.join('abcdefghijklmnop'[int(c, 16)] for c in format(n, '032x'))


def many(root, count, name='Default'):
    return chromium_profile(root, name, {ext_id(n): ('1', QUIET, None) for n in range(count)})


BRANCHES = (('open relative to a folder', True), ('path and lstat', False))


class _Agents(unittest.TestCase):
    def setUp(self):
        self.d = Path(_tmp('rp-bext-rev-'))

    def runs(self):
        """Every agent, on both ways of reading: (label, agent) with the flag set for the block of the test."""
        for fam, agent in AGENTS.items():
            for label, flag in BRANCHES:
                yield '%s, %s' % (fam, label), agent, flag

    def collect(self, agent, flag, *targets):
        with mock.patch.object(agent, '_EXT_FD', flag and agent._EXT_FD):
            return agent.collect_browser_extensions(list(targets))

    def users(self, got):
        out = {}
        for r in got['items']:
            out.setdefault(r['user'], []).append(r['id'])
        return out


class TestADeepFileIsOneExtensionLeftOut(_Agents):
    def test_a_manifest_nested_a_hundred_thousand_deep_does_not_end_the_walk(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-deep-'))
                a, root = d / 'alice' / 'chrome', d / 'root' / 'chrome'
                prof = chromium_profile(a, 'Default', {ID_A: ('1', QUIET, None), ID_B: ('1', QUIET, None)})
                _write(prof / 'Extensions' / ID_B / '1_0' / 'manifest.json', '[' * 100_000)
                _write(prof / 'Preferences', '{"a":' * 50_000)
                chromium_profile(root, 'Default', {ID_A: ('1', COOKIES, None)})
                got = self.collect(agent, flag, ('alice', [('chrome', str(a))], []), ('root', [('chrome', str(root))], []))
                self.assertEqual(self.users(got), {'alice': [ID_A], 'root': [ID_A]}, 'one extension is left out and root\'s account is listed')

    def test_a_deep_extensions_file_of_firefox_and_a_deep_messages_file(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-deep2-'))
                ff = d / 'ff'
                _write(firefox_profile(ff, 'p1') / 'extensions.json', '{"addons":' + '[' * 100_000)
                chrome = d / 'chrome'
                prof = chromium_profile(chrome, 'Default', {ID_A: ('1', dict(UBLOCK), None)})
                _write(prof / 'Extensions' / ID_A / '1_0' / '_locales' / 'en' / 'messages.json', '{"extName":' + '[' * 100_000)
                got = self.collect(agent, flag, ('u', [('chrome', str(chrome))], [str(ff)]))
                self.assertEqual([r['id'] for r in got['items']], [ID_A])
                self.assertEqual(got['items'][0]['name'], ID_A, 'the name that cannot be read is the id')


class TestAPipeDoesNotHoldTheAgent(_Agents):
    def run_with_timeout(self, fn, fifos):
        out = {}
        t = threading.Thread(target=lambda: out.update(got=fn()), daemon=True)
        t.start()
        t.join(15)
        hung = t.is_alive()
        if hung:                                    # let the thread end: a writer opens the pipe the reader waits on
            for f in fifos:
                try:
                    os.close(os.open(f, os.O_WRONLY | os.O_NONBLOCK))
                except OSError:
                    pass
            t.join(5)
        self.assertFalse(hung, 'the collector waited on a pipe')
        return out['got']

    def test_a_pipe_in_the_place_of_a_manifest_a_preferences_file_or_an_extensions_file(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-pipe-'))
                chrome, ff = d / 'chrome', d / 'ff'
                prof = chromium_profile(chrome, 'Default', {ID_A: ('1', QUIET, None), ID_B: ('1', QUIET, None)})
                (prof / 'Extensions' / ID_B / '1_0' / 'manifest.json').unlink()
                os.mkfifo(prof / 'Extensions' / ID_B / '1_0' / 'manifest.json')
                os.mkfifo(prof / 'Preferences')
                p = ff / 'p1'
                p.mkdir(parents=True)
                os.mkfifo(p / 'extensions.json')
                fifos = [prof / 'Extensions' / ID_B / '1_0' / 'manifest.json', prof / 'Preferences', p / 'extensions.json']
                got = self.run_with_timeout(lambda: self.collect(agent, flag, ('u', [('chrome', str(chrome))], [str(ff)])), fifos)
                self.assertEqual([r['id'] for r in got['items']], [ID_A])
                self.assertNotIn('enabled', got['items'][0], 'the preferences that are a pipe say nothing')

    def test_a_device_or_a_socket_is_not_a_file_either(self):
        import socket

        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-sock-'))
                chrome = d / 'chrome'
                prof = chromium_profile(chrome, 'Default', {ID_A: ('1', QUIET, None)})
                sock = socket.socket(socket.AF_UNIX)
                try:
                    sock.bind(str(prof / 'Preferences'))
                    self.assertEqual([r['id'] for r in self.collect(agent, flag, ('u', [('chrome', str(chrome))], []))['items']], [ID_A])
                finally:
                    sock.close()


class TestAPipeIsRefusedByEachLayer(_Agents):
    """The descriptor is checked when it is opened and again when it is read: either alone keeps a pipe from being read, and a test that drives only the whole cannot tell the second from the first."""

    def test_the_open_refuses_a_pipe_and_the_read_refuses_a_descriptor_that_is_not_a_plain_file(self):
        for tag, agent, flag in self.runs():
            if not flag:
                continue
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-layers-'))
                os.mkfifo(d / 'pipe')
                (d / 'plain').write_text('{"a": 1}')
                agent._EXT_RUN.update(base=str(d), files=0, bytes=0, until=time.monotonic() + 60, over=False, cut=False)
                try:
                    self.assertIsNone(agent._ext_fd(['pipe'], False), 'the open of a pipe is refused')
                    fd = agent._ext_fd(['plain'], False)
                    self.assertIsNotNone(fd)
                    os.close(fd)
                    nb = os.open(d / 'pipe', os.O_RDONLY | os.O_NONBLOCK)
                    try:
                        self.assertIsNone(agent._ext_read(nb, 1000), 'and so is the read of a descriptor that is a pipe')
                    finally:
                        os.close(nb)
                    plain = os.open(d / 'plain', os.O_RDONLY)
                    try:
                        self.assertEqual(agent._ext_read(plain, 1000), b'{"a": 1}')
                    finally:
                        os.close(plain)
                finally:
                    agent._EXT_RUN['base'] = None


class TestARunHasABudget(_Agents):
    def linked_slots(self, d, count, size):
        """`count` extension folders whose manifest is one file of `size` bytes, linked."""
        chrome = d / 'chrome'
        prof = chromium_profile(chrome, 'Default', {ext_id(0): ('1', dict(QUIET, name='x' * 10), None)})
        big = d / 'big.json'
        big.write_text(json.dumps(dict(QUIET, pad='y' * size)))
        for n in range(1, count):
            base = prof / 'Extensions' / ext_id(n) / '1_0'
            base.mkdir(parents=True)
            os.link(big, base / 'manifest.json')
        return chrome, big.stat().st_size

    def test_the_bytes_of_a_run_are_bounded_and_the_report_says_it_was_cut(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-bytes-'))
                chrome, size = self.linked_slots(d, 40, 100_000)
                with mock.patch.object(agent, 'MAX_EXT_MANIFEST', 200_000), mock.patch.object(agent, 'MAX_EXT_BYTES', 450_000):
                    got = self.collect(agent, flag, ('u', [('chrome', str(chrome))], []))
                    spent = agent._EXT_RUN['bytes']
                self.assertTrue(got['cut'])
                self.assertLessEqual(spent, 450_000 + size, 'a file that starts under the budget may end it, and no more is read')
                self.assertLess(len(got['items']), 40)
                self.assertGreater(len(got['items']), 0)

    def test_the_files_of_a_run_are_bounded(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-files-'))
                many(d / 'chrome', 30)
                with mock.patch.object(agent, 'MAX_EXT_FILES', 5):
                    got = self.collect(agent, flag, ('u', [('chrome', str(d / 'chrome'))], []))
                    opened = agent._EXT_RUN['files']
                self.assertEqual((len(got['items']), opened, got['cut']), (5, 5, True))

    def test_a_file_that_is_opened_and_refused_still_counts(self):
        """A folder of manifests that are all over the limit costs an open each; it must not be a way round the budget."""
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-big-'))
                prof = many(d / 'chrome', 20)
                for n in range(20):
                    (prof / 'Extensions' / ext_id(n) / '1_0' / 'manifest.json').write_text('{"name": "' + 'x' * 300_000 + '"}')
                with mock.patch.object(agent, 'MAX_EXT_FILES', 5):
                    got = self.collect(agent, flag, ('u', [('chrome', str(d / 'chrome'))], []))
                    opened = agent._EXT_RUN['files']
                self.assertEqual((got['items'], got['cut'], opened), ([], True, 5), 'five opens and the run ends, though no file was read to the end')

    def test_the_seconds_of_a_run_are_bounded(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-secs-'))
                many(d / 'chrome', 5)
                with mock.patch.object(agent, 'MAX_EXT_SECONDS', -1):
                    got = self.collect(agent, flag, ('u', [('chrome', str(d / 'chrome'))], []))
                self.assertEqual(got, {'items': [], 'cut': True})
                ok = self.collect(agent, flag, ('u', [('chrome', str(d / 'chrome'))], []))
                self.assertEqual((len(ok['items']), ok['cut']), (5, False), 'the control: the next run starts afresh')

    def test_a_folder_of_a_million_names_is_not_listed_whole(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-list-'))
                many(d / 'chrome', 12)
                with mock.patch.object(agent, 'MAX_EXT_LIST', 7):
                    got = self.collect(agent, flag, ('u', [('chrome', str(d / 'chrome'))], []))
                self.assertEqual((len(got['items']), got['cut']), (7, True))

    def test_the_manifest_of_an_extension_that_is_not_first_still_counts_once_each(self):
        """The highest version folder with a manifest is the extension, found by the walk from the top: the older folders are not read."""
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-vers-'))
                prof = chromium_profile(d / 'chrome', 'Default', {ID_A: ('1.0', dict(QUIET, version='1.0'), None)})
                _write(prof / 'Extensions' / ID_A / '2.0_0' / 'manifest.json', dict(QUIET, version='2.0'))
                _write(prof / 'Extensions' / ID_A / '3.0_0' / 'readme.txt', 'no manifest here')
                with mock.patch.object(agent, 'MAX_EXT_FILES', 1000):
                    got = self.collect(agent, flag, ('u', [('chrome', str(d / 'chrome'))], []))
                    opened = agent._EXT_RUN['files']
                self.assertEqual([r['version'] for r in got['items']], ['2.0'])
                self.assertEqual(opened, 1, 'one manifest read for the one extension')


class TestOneAccountCannotUseTheWholeReport(_Agents):
    def test_an_account_lists_at_most_a_hundred_and_the_others_are_still_listed(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-acct-'))
                many(d / 'big' / 'chrome', 130)
                many(d / 'small' / 'chrome', 3)
                got = self.collect(agent, flag, ('big', [('chrome', str(d / 'big' / 'chrome'))], []), ('small', [('chrome', str(d / 'small' / 'chrome'))], []))
                users = self.users(got)
                self.assertEqual((len(users['big']), len(users['small'])), (agent.MAX_EXT_PER_ACCOUNT, 3))
                self.assertTrue(got['cut'])

    def test_exactly_a_hundred_is_not_a_cut_list(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-exact-'))
                many(d / 'chrome', 100)
                chromium_profile(d / 'chrome', 'Profile 1', {})              # a profile with nothing more in it
                got = self.collect(agent, flag, ('u', [('chrome', str(d / 'chrome'))], []))
                self.assertEqual((len(got['items']), got['cut']), (100, False))
                many(d / 'chrome', 101, 'Profile 2')
                self.assertTrue(self.collect(agent, flag, ('u', [('chrome', str(d / 'chrome'))], []))['cut'])

    def test_the_firefox_profiles_of_an_account_share_its_hundred(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-ff-'))
                addons = [{'id': 'a%d@example.org' % n, 'type': 'extension', 'name': 'a%d' % n, 'version': '1', 'active': True, 'userPermissions': {'permissions': ['tabs'], 'origins': []}} for n in range(130)]
                firefox_profile(d / 'ff', 'p1', addons)
                got = self.collect(agent, flag, ('u', [], [str(d / 'ff')]))
                self.assertEqual((len(got['items']), got['cut']), (100, True))

    def test_a_profile_is_not_built_past_the_account_cap(self):
        """Trimming what comes back is not a bound on the work: the rows of a profile that lists thousands are not built."""
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-work-'))
                addons = [{'id': 'a%d@example.org' % n, 'type': 'extension', 'name': 'a%d' % n, 'version': '1', 'active': True, 'userPermissions': {'permissions': ['tabs'], 'origins': []}} for n in range(5000)]
                firefox_profile(d / 'ff', 'p1', addons)
                with mock.patch.object(agent, '_ext_strings', wraps=agent._ext_strings) as spy:
                    got = self.collect(agent, flag, ('u', [], [str(d / 'ff')]))
                self.assertEqual((len(got['items']), got['cut']), (agent.MAX_EXT_PER_ACCOUNT, True))
                self.assertLessEqual(spy.call_count, 2 * (agent.MAX_EXT_PER_ACCOUNT + 1), 'two lists are cleaned for each row that is built')

    def test_root_is_read_first_by_the_linux_agent(self):
        import tempfile

        agent = AGENTS['linux']

        with tempfile.TemporaryDirectory() as d:
            for n in ('alice', 'bob'):
                (Path(d) / 'home' / n).mkdir(parents=True)
            (Path(d) / 'root').mkdir()
            with mock.patch.object(agent, 'host_path', lambda p: d + p):
                got = agent._ext_targets()
        self.assertEqual([t[0] for t in got], ['root', 'alice', 'bob'])


class TestNoLinkIsFollowedAnywhereBelowTheAccount(_Agents):
    """`~/.config` linked elsewhere is the finding: only the last component of a path was looked at."""

    LAYOUT = ('.config', 'google-chrome', 'Default', 'Extensions', ID_A, '1_0', 'manifest.json')

    def build(self, d, link_at=None):
        """home/.config/google-chrome/Default/Extensions/<id>/1_0/manifest.json, with the component named by `link_at` a link to the same place built elsewhere."""
        real = d / 'elsewhere'
        chromium_profile(real / 'google-chrome', 'Default', {ID_A: ('1', QUIET, None)})
        home = d / 'home'
        home.mkdir()
        if link_at is None:
            shutil.copytree(real, home / '.config')
            return home
        # the whole tree sits in `elsewhere`; home/.config/... is built from real folders down to the component named by `link_at`, which is a link into it
        cfg = home / '.config'
        if link_at == '.config':
            os.symlink(real, cfg)
            return home
        cfg.mkdir()
        sub, here = real, cfg
        for name in self.LAYOUT[1:]:
            if name == link_at:
                os.symlink(sub / name, here / name)
                return home
            (here / name).mkdir(exist_ok=True)
            here, sub = here / name, sub / name
        raise AssertionError('no such component: %s' % link_at)

    def rows(self, agent, flag, home):
        return self.collect(agent, flag, ('u', [('chrome', str(home / '.config' / 'google-chrome'))], [], str(home)))['items']

    def test_the_control_the_same_tree_without_a_link_is_read(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-chain0-'))
                home = self.build(d)
                self.assertEqual([r['id'] for r in self.rows(agent, flag, home)], [ID_A])

    def test_a_link_at_any_depth_below_the_account_is_not_followed(self):
        for link_at in self.LAYOUT[:-1]:
            for tag, agent, flag in self.runs():
                with self.subTest(link_at=link_at, run=tag):
                    d = Path(_tmp('rp-bext-chain-'))
                    home = self.build(d, link_at)
                    self.assertEqual(self.rows(agent, flag, home), [], 'a link at %s is not followed' % link_at)

    def test_a_manifest_that_is_a_link_is_not_read(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-chain-m-'))
                home = self.build(d)
                mf = home / '.config' / 'google-chrome' / 'Default' / 'Extensions' / ID_A / '1_0' / 'manifest.json'
                other = d / 'other.json'
                other.write_text(json.dumps(QUIET))
                mf.unlink()
                os.symlink(other, mf)
                self.assertEqual(self.rows(agent, flag, home), [])

    def test_a_root_that_is_not_below_the_account_is_not_read(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-chain-o-'))
                chromium_profile(d / 'outside' / 'chrome', 'Default', {ID_A: ('1', QUIET, None)})
                (d / 'home').mkdir()
                got = self.collect(agent, flag, ('u', [('chrome', str(d / 'outside' / 'chrome'))], [], str(d / 'home')))
                self.assertEqual(got['items'], [])

    def test_a_home_that_is_itself_a_link_made_by_the_system_is_resolved(self):
        """/home/alice may be a link the administrator made to another disk: that is the system's own, and what is below it is read."""
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-chain-h-'))
                chromium_profile(d / 'disk' / 'alice' / '.config' / 'google-chrome', 'Default', {ID_A: ('1', QUIET, None)})
                (d / 'home').mkdir()
                os.symlink(d / 'disk' / 'alice', d / 'home' / 'alice')
                home = d / 'home' / 'alice'
                self.assertEqual([r['id'] for r in self.rows(agent, flag, home)], [ID_A])

    def test_the_absent_folder_of_the_account_reads_nothing_and_raises_nothing(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-chain-n-'))
                got = self.collect(agent, flag, ('u', [('chrome', str(d / 'nope' / 'chrome'))], [str(d / 'nope' / 'ff')], str(d / 'nope')))
                self.assertEqual(got, {'items': [], 'cut': False})

    def test_after_a_run_the_agents_ask_about_the_last_component_only(self):
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-after-'))
                (d / 'a').mkdir()
                os.symlink(d / 'a', d / 'link')
                many(d / 'chrome', 1)
                self.collect(agent, flag, ('u', [('chrome', str(d / 'chrome'))], []))
                self.assertIsNone(agent._EXT_RUN['base'], 'no folder stays set')
                self.assertTrue(agent._ext_isdir(str(d / 'a')))
                self.assertFalse(agent._ext_isdir(str(d / 'link')))
                self.assertFalse(agent._ext_isdir(str(d / 'nope')))


class TestWindowsJunctionsAreLinks(_Agents):
    def test_the_reparse_attribute_is_a_link(self):
        agent = AGENTS['windows']
        plain = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755)
        junction = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x400 | 0x10)
        folder = types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=0x10)
        link = types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777)
        self.assertEqual([agent._ext_is_link(x) for x in (plain, folder, junction, link)], [False, False, True, True])

    def test_outside_a_run_a_junction_is_not_a_folder_either(self):
        """The agents ask this to find the accounts: C:\\Users\\<name> that is a junction to another place is not entered."""
        for fam, agent in AGENTS.items():
            with self.subTest(fam):
                d = Path(_tmp('rp-bext-junction2-'))
                (d / 'a').mkdir()
                real_lstat = os.lstat

                def lstat(path, *a, **k):
                    st = real_lstat(path, *a, **k)
                    return types.SimpleNamespace(st_mode=st.st_mode, st_file_attributes=0x410) if str(path).endswith('a') else st

                self.assertTrue(agent._ext_isdir(str(d / 'a')), 'the control')
                with mock.patch('os.lstat', lstat):
                    self.assertFalse(agent._ext_isdir(str(d / 'a')))

    def test_a_junction_on_the_way_is_not_followed_on_the_path_and_lstat_branch(self):
        for fam, agent in AGENTS.items():
            with self.subTest(fam):
                d = Path(_tmp('rp-bext-junction-'))
                home = d / 'Users' / 'alice'
                chrome = home / 'AppData' / 'Local' / 'Google' / 'Chrome' / 'User Data'
                chromium_profile(chrome, 'Default', {ID_A: ('1', QUIET, None)})
                real_lstat = os.lstat

                def lstat(path, *a, **k):
                    st = real_lstat(path, *a, **k)
                    if str(path).endswith('AppData'):
                        return types.SimpleNamespace(st_mode=st.st_mode, st_file_attributes=0x410, st_size=st.st_size)
                    return st

                targets = ('alice', [('chrome', str(chrome))], [], str(home))
                with mock.patch.object(agent, '_EXT_FD', False):
                    self.assertEqual([r['id'] for r in agent.collect_browser_extensions([targets])['items']], [ID_A], 'the control')
                    with mock.patch('os.lstat', lstat):
                        self.assertEqual(agent.collect_browser_extensions([targets])['items'], [])

    def test_a_link_put_in_the_way_between_the_check_and_the_read_is_caught_by_the_second_check(self):
        agent = AGENTS['windows']
        d = Path(_tmp('rp-bext-race-'))
        chrome = d / 'chrome'
        prof = chromium_profile(chrome, 'Default', {ID_A: ('1', QUIET, None)})
        mf = prof / 'Extensions' / ID_A / '1_0' / 'manifest.json'
        looks = {}
        real_chain = agent._ext_chain

        def chain(parts):
            looks[tuple(parts)] = looks.get(tuple(parts), 0) + 1
            if parts and parts[-1] == 'manifest.json' and looks[tuple(parts)] >= 2:      # the second look at a manifest, after it was read: a link stands there now
                return False
            return real_chain(parts)

        with mock.patch.object(agent, '_EXT_FD', False), mock.patch.object(agent, '_ext_chain', chain):
            got = agent.collect_browser_extensions([('u', [('chrome', str(chrome))], [])])
        self.assertEqual(got['items'], [], 'what was read before a link stood on the way is not kept')
        self.assertTrue(mf.exists())
        self.assertEqual(looks[tuple(['chrome', 'Default', 'Extensions', ID_A, '1_0', 'manifest.json'])], 2, 'a manifest is looked at before and after the read')


class TestTheWordsTheServerFlagsComeFirst(_Agents):
    def test_a_manifest_that_pads_its_list_cannot_push_a_flagged_name_past_the_cut(self):
        padded = dict(QUIET, permissions=['pad%d' % n for n in range(80)] + ['debugger', 'nativeMessaging'], host_permissions=['https://h%d.example/*' % n for n in range(60)] + ['<all_urls>'])
        for tag, agent, flag in self.runs():
            with self.subTest(tag):
                d = Path(_tmp('rp-bext-watch-'))
                chromium_profile(d / 'chrome', 'Default', {ID_A: ('1', padded, None)})
                (row,) = self.collect(agent, flag, ('u', [('chrome', str(d / 'chrome'))], []))['items']
                self.assertEqual(row['permissions'][:2], ['debugger', 'nativeMessaging'])
                self.assertEqual(row['hosts'][0], '<all_urls>')
                self.assertEqual((len(row['permissions']), len(row['hosts'])), (agent.MAX_EXT_PERMS, agent.MAX_EXT_HOSTS))
                self.assertTrue(BX.clean_row(row)['risky'])

    def test_the_list_is_the_servers_list(self):
        server = set(BX._BY_PERMISSION) | set(BX.BROAD_HOSTS)
        for fam, agent in AGENTS.items():
            self.assertEqual(set(agent._EXT_WATCH), server, fam)


class TestTheServerKeepsAHostsListInABudget(unittest.TestCase):
    def fat(self, n, **kw):
        return dict({'browser': 'chrome', 'user': 'alice', 'profile': 'Default', 'id': ext_id(n), 'name': 'N' * 120, 'version': '1.2.3', 'enabled': True,
                     'permissions': ['perm-%03d-%s' % (i, 'p' * 90) for i in range(40)], 'hosts': ['https://h%03d.example/%s' % (i, 'h' * 70) for i in range(20)]}, **kw)

    def typical(self, n, **kw):
        return dict({'browser': 'chrome', 'user': 'alice', 'profile': 'Default', 'id': ext_id(n), 'name': 'An extension %d' % n, 'version': '1.58.0', 'enabled': True,
                     'permissions': ['contextMenus', 'privacy', 'storage', 'tabs', 'unlimitedStorage', 'webNavigation'], 'hosts': ['https://*.example.com/*']}, **kw)

    def size(self, stored):
        """The bytes the list takes in the store of the SQL backends (compact); the JSON backend indents, which is a constant factor on top."""
        return len(json.dumps(stored, separators=(',', ':')))

    def test_the_largest_report_there_can_be_is_stored_in_the_budget(self):
        got = BX.clean({'items': [self.fat(n) for n in range(300)], 'cut': False})
        self.assertLessEqual(self.size(got), BX.MAX_BYTES + 200, 'it was 2.0 MB')
        self.assertTrue(got['cut'])
        self.assertGreater(len(got['items']), 5)

    def test_rows_of_every_character_the_encoding_spells_out_are_counted_by_what_they_take(self):
        rows = [self.fat(n, name='中' * 120, permissions=['\U0001f600' * 50] * 3) for n in range(300)]
        got = BX.clean({'items': rows})
        self.assertLessEqual(self.size(got), BX.MAX_BYTES + 200)

    def test_a_host_with_a_real_number_of_ordinary_extensions_loses_nothing(self):
        got = BX.clean({'items': [self.typical(n) for n in range(150)], 'cut': False})
        self.assertEqual((len(got['items']), got['cut']), (150, False))
        self.assertLess(self.size(got), BX.MAX_BYTES)

    def test_the_risky_are_kept_before_the_rest_and_the_order_is_the_hosts(self):
        plain = [self.typical(n, name='x' * 20) for n in range(300)]
        size = BX._size(BX.clean_row(plain[0]))
        fits = BX.MAX_BYTES // size
        risky = self.typical(9000, permissions=['debugger'] + ['perm-%d' % n for n in range(12)], name='r' * 30)
        self.assertGreater(BX._size(BX.clean_row(risky)), size, 'the risky row is larger than what is left over when the rest fill the budget')
        rows = plain[:fits + 5] + [risky]                 # the risky row is the last: in the order they were sent it would be the first to go
        got = BX.clean({'items': rows})
        ids = [r['id'] for r in got['items']]
        self.assertIn(ext_id(9000), ids, 'a risky extension is not pushed out by the ones before it')
        self.assertTrue(got['cut'])
        self.assertEqual(ids[-1], ext_id(9000), 'and the rows keep the order the host sent')
        self.assertEqual(ids, sorted(ids, key=lambda i: [r['id'] for r in rows].index(i)))
        self.assertLessEqual(self.size(got), BX.MAX_BYTES + 200)

    def test_a_flagged_permission_beyond_the_displayed_forty_still_flags(self):
        row = self.typical(1, permissions=['pad%d' % n for n in range(90)] + ['debugger'], hosts=['pad%d' % n for n in range(40)] + ['<all_urls>'])
        got = BX.clean_row(row)
        self.assertEqual((len(got['permissions']), len(got['hosts'])), (BX.MAX_PERMISSIONS, BX.MAX_HOST_PATTERNS))
        self.assertEqual(got['flags'], ['all_sites', 'debugger'])
        self.assertTrue(got['risky'])

    def test_only_the_first_thousand_rows_of_a_report_are_looked_at(self):
        with mock.patch.object(BX, 'clean_row', wraps=BX.clean_row) as spy:
            got = BX.clean({'items': [self.typical(n) for n in range(5000)]})
        self.assertEqual(spy.call_count, BX.MAX_EXAMINED)
        self.assertTrue(got['cut'])
        self.assertLessEqual(len(got['items']), BX.MAX_EXTENSIONS)

    def test_a_cut_the_host_reports_stays_a_cut(self):
        self.assertTrue(BX.clean({'items': [self.typical(1)], 'cut': True})['cut'])
        self.assertFalse(BX.clean({'items': [self.typical(1)], 'cut': 'yes'})['cut'])


class TestTheBulkRouteLeavesTheListOut(unittest.TestCase):
    def setUp(self):
        import test_v802_browser_extensions as base

        self.base = base

    def test_the_three_keys_that_grew_with_this_release_are_not_in_the_bulk_answer(self):
        from request_harness import RequestCase

        class _R(RequestCase):
            def runTest(self):
                pass

        case = _R()
        case.setUp()
        try:
            api_ = case.api
            ext = BX.clean({'items': [TestTheServerKeepsAHostsListInABudget().typical(n) for n in range(5)]})
            si = {'listening_ports': [{'port': 22, 'proto': 'tcp'}], 'top_processes': [{'name': 'sshd'}], 'browser_extensions': ext, 'wu_detail': {'pending': [{'kb': 'KB1'}]},
                  'restart_services': {'services': ['a'], 'count': 1}, 'kernel': '6.1'}
            case.put({'h1': {'name': 'h1', 'last_seen': int(time.time()), 'sysinfo': si}})
            st, out = case.request('/api/devices/sysinfo', 'GET', query='ids=h1')
            self.assertEqual(st, 200, out)
            got = out['sysinfo']['h1']
            self.assertEqual(sorted(got), ['kernel', 'listening_ports', 'top_processes'], 'what the two pages that use the bulk route read is there')
            st, one = case.request('/api/devices/h1/sysinfo', 'GET')
            self.assertEqual(st, 200, one)
            self.assertEqual(sorted(one['sysinfo']), sorted(si), 'the drawer of one host reads all of it')
            self.assertEqual(api_._BATCH_SYSINFO_OMIT, frozenset({'browser_extensions', 'wu_detail', 'restart_services'}))
        finally:
            case.doCleanups()


if __name__ == '__main__':
    unittest.main()
