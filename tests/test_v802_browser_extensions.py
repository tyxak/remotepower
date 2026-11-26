#!/usr/bin/env python3
"""8.0.2 (G19): the browser extensions of a host, listed by the three agents and searched across the fleet.

Each agent reads, for every account of its host, what the Chromium browsers (Chrome, Edge, Brave, Chromium, Vivaldi) and Firefox keep in a profile, and sends the list with the system
information: id, name, version, whether the extension is on, the permissions its manifest names. The server cleans it (`browser_extensions.clean`), works out what each extension may do
(`flags`, kept with the row), leaves the list out of the hosts list, and has one route, `GET /api/browser-extensions`, that puts the lists of the hosts the caller can see together.
The host drawer has a section for one host and the Patches page a card for the fleet.

The agents run here on profiles built in a temporary folder, in the shape the browsers write them. The one block of the collector is the same text in the three agents, and a test holds that.
The planted faults are in `<scratchpad>/spec_g19.py`.
"""
import importlib.util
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

_TMP = []


def _tmp(prefix):
    d = tempfile.mkdtemp(prefix=prefix)
    _TMP.append(d)
    return d


_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
_CGI = _ROOT / 'server' / 'cgi-bin'
_JS = _ROOT / 'server' / 'html' / 'static' / 'js'
for _p in (str(_CGI), str(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)
os.environ.setdefault('RP_DATA_DIR', _tmp('rp-browserext-'))

import browser_extensions as BX  # noqa: E402
import rag_index  # noqa: E402
import srcpin  # noqa: E402
import win_host_support as S  # noqa: E402

_spec = importlib.util.spec_from_file_location('api_browserext', _CGI / 'api.py')
api = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api)

_NODE = shutil.which('node')
AGENT_FILES = {'windows': _ROOT / 'client' / 'remotepower-agent-win.py', 'linux': _ROOT / 'client' / 'remotepower-agent.py', 'mac': _ROOT / 'client' / 'remotepower-agent-mac.py'}
AGENTS = {k: S.load_agent('rp_bext_' + k, p) for k, p in AGENT_FILES.items()}


def setUpModule():
    import api_guard

    api_guard.save(__name__)


def tearDownModule():
    import api_guard

    api_guard.restore(__name__)
    for d in _TMP:
        if os.environ.get('RP_DATA_DIR') != d:
            shutil.rmtree(d, ignore_errors=True)


# ── profiles as the browsers write them ──────────────────────────────────────────────────────────────────────────────────

ID_A, ID_B, ID_C = 'a' * 32, 'b' * 32, 'c' * 32


def _write(path, data):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_text(data if isinstance(data, str) else json.dumps(data), encoding='utf-8')


def chromium_profile(root, name='Default', extensions=None, states=None, secure=None):
    """A Chromium profile with the extensions given as {id: (version, manifest, {locale: {key: message}})}."""
    prof = Path(root) / name
    for ext_id, (version, manifest, locales) in (extensions or {}).items():
        base = prof / 'Extensions' / ext_id / (version + '_0')
        _write(base / 'manifest.json', manifest)
        for lang, msgs in (locales or {}).items():
            _write(base / '_locales' / lang / 'messages.json', {k: {'message': v} for k, v in msgs.items()})
    if states is not None:
        _write(prof / 'Preferences', {'extensions': {'settings': {i: {'state': s} for i, s in states.items()}}})
    if secure is not None:
        _write(prof / 'Secure Preferences', {'extensions': {'settings': {i: {'state': s} for i, s in secure.items()}}})
    return prof


def firefox_profile(root, name='abc.default-release', addons=None):
    prof = Path(root) / name
    _write(prof / 'extensions.json', {'schemaVersion': 36, 'addons': addons or []})
    return prof


UBLOCK = {'name': '__MSG_extName__', 'version': '1.58.0', 'manifest_version': 2, 'default_locale': 'en', 'permissions': ['contextMenus', 'privacy', 'tabs', 'webNavigation', 'webRequest', 'webRequestBlocking', '<all_urls>'],
          'content_scripts': [{'matches': ['http://*/*', 'https://*/*']}]}
COOKIES = {'name': 'Cookie Reader', 'version': '2.0', 'manifest_version': 3, 'permissions': ['cookies', 'storage'], 'host_permissions': ['<all_urls>']}
QUIET = {'name': 'Dark mode', 'version': '0.3', 'manifest_version': 3, 'permissions': ['storage']}


class _Targets(unittest.TestCase):
    def setUp(self):
        self.d = Path(_tmp('rp-bext-profiles-'))

    def collect(self, agent, *targets):
        return agent.collect_browser_extensions(list(targets))


class TestWhatTheAgentsRead(_Targets):
    """The same block in each agent, so every test of it runs against all three."""

    def each(self):
        return list(AGENTS.values())

    def test_a_chromium_profile(self):
        root = self.d / 'chrome'
        chromium_profile(root, 'Default', {ID_A: ('1.58.0', UBLOCK, {'en': {'extName': 'uBlock Origin'}}), ID_B: ('2.0', COOKIES, None)}, states={ID_A: 1, ID_B: 0})
        for agent in self.each():
            got = self.collect(agent, ('alice', [('chrome', str(root))], []))
            self.assertEqual(got['cut'], False)
            by_id = {r['id']: r for r in got['items']}
            a, b = by_id[ID_A], by_id[ID_B]
            self.assertEqual((a['browser'], a['user'], a['profile'], a['name'], a['version'], a['enabled']), ('chrome', 'alice', 'Default', 'uBlock Origin', '1.58.0', True))
            self.assertIn('webRequestBlocking', a['permissions'])
            self.assertIn('http://*/*', a['hosts'], 'the match patterns of the content scripts are host patterns')
            self.assertEqual((b['name'], b['enabled'], b['hosts'], b['permissions']), ('Cookie Reader', False, ['<all_urls>'], ['cookies', 'storage']))

    def test_an_extension_with_no_recorded_state_says_nothing_of_it_and_the_secure_preferences_count(self):
        root = self.d / 'chrome'
        chromium_profile(root, 'Default', {ID_A: ('1', QUIET, None), ID_B: ('1', QUIET, None), ID_C: ('1', QUIET, None)}, states={ID_A: 1}, secure={ID_A: 0, ID_B: 0})
        for agent in self.each():
            by_id = {r['id']: r for r in self.collect(agent, ('u', [('chrome', str(root))], []))['items']}
            self.assertEqual(by_id[ID_A]['enabled'], True, 'the preferences first, when both files say something')
            self.assertEqual(by_id[ID_B]['enabled'], False, 'what the secure preferences say, when the other file says nothing')
            self.assertNotIn('enabled', by_id[ID_C])

    def test_the_name_of_a_message_key_is_looked_up_and_the_id_stands_in_when_it_cannot_be(self):
        root = self.d / 'chrome'
        gone = dict(QUIET, name='__MSG_nowhere__', default_locale='fr')
        chromium_profile(root, 'Default', {ID_A: ('1', dict(QUIET, name='__MSG_EXTNAME__', default_locale='de'), {'de': {'extName': 'Deutsch'}, 'en': {'extName': 'English'}}),
                                           ID_B: ('1', gone, {'en': {'other': 'x'}}), ID_C: ('1', dict(QUIET, name='Plain', default_locale='de'), {})})
        for agent in self.each():
            by_id = {r['id']: r for r in self.collect(agent, ('u', [('chrome', str(root))], []))['items']}
            self.assertEqual(by_id[ID_A]['name'], 'Deutsch', 'the default locale first, the key without regard to case')
            self.assertEqual(by_id[ID_B]['name'], ID_B)
            self.assertEqual(by_id[ID_C]['name'], 'Plain')

    def test_the_highest_version_folder_that_has_a_manifest_is_the_extension(self):
        root = self.d / 'chrome'
        prof = chromium_profile(root, 'Default', {ID_A: ('1.0', dict(QUIET, version='1.0'), None)})
        _write(prof / 'Extensions' / ID_A / '2.0_0' / 'manifest.json', dict(QUIET, version='2.0'))
        (prof / 'Extensions' / ID_A / '3.0_0').mkdir()         # an update that is half there: no manifest
        for agent in self.each():
            (row,) = self.collect(agent, ('u', [('chrome', str(root))], []))['items']
            self.assertEqual(row['version'], '2.0')

    def test_every_profile_of_a_browser_and_every_browser_of_an_account(self):
        edge, brave = self.d / 'edge', self.d / 'brave'
        chromium_profile(edge, 'Default', {ID_A: ('1', QUIET, None)})
        chromium_profile(edge, 'Profile 2', {ID_B: ('1', COOKIES, None)})
        chromium_profile(edge, 'Guest Profile', {ID_C: ('1', QUIET, None)})        # not a profile of a person
        chromium_profile(brave, 'Default', {ID_C: ('1', QUIET, None)})
        for agent in self.each():
            rows = self.collect(agent, ('u', [('edge', str(edge)), ('brave', str(brave))], []))['items']
            self.assertEqual(sorted((r['browser'], r['profile'], r['id'][0]) for r in rows), [('brave', 'Default', 'c'), ('edge', 'Default', 'a'), ('edge', 'Profile 2', 'b')])

    def test_a_folder_that_is_not_an_extension_is_not_one(self):
        root = self.d / 'chrome'
        prof = chromium_profile(root, 'Default', {ID_A: ('1', QUIET, None)})
        (prof / 'Extensions' / 'Temp').mkdir()
        (prof / 'Extensions' / ('z' * 32)).mkdir()
        (prof / 'Extensions' / ('a' * 31)).mkdir()
        _write(prof / 'Extensions' / ID_B, 'a file where a folder should be')
        for agent in self.each():
            self.assertEqual([r['id'] for r in self.collect(agent, ('u', [('chrome', str(root))], []))['items']], [ID_A])

    def test_firefox_keeps_what_someone_added_and_not_what_mozilla_ships(self):
        root = self.d / 'ff'
        firefox_profile(root, 'abc.default-release', [
            {'id': 'uBlock0@raymondhill.net', 'type': 'extension', 'version': '1.58.0', 'active': True, 'userDisabled': False, 'location': 'app-profile',
             'defaultLocale': {'name': 'uBlock Origin'}, 'userPermissions': {'permissions': ['webRequest', 'cookies'], 'origins': ['<all_urls>']}},
            {'id': 'off@example.org', 'type': 'extension', 'version': '1', 'active': False, 'userDisabled': True, 'location': 'app-profile', 'defaultLocale': {'name': 'Off'}},
            {'id': 'switched@example.org', 'type': 'extension', 'version': '1', 'active': True, 'userDisabled': True, 'location': 'app-profile', 'defaultLocale': {'name': 'Switched off by the person'}},
            {'id': 'webcompat@mozilla.org', 'type': 'extension', 'version': '1', 'active': True, 'location': 'app-builtin'},
            {'id': 'addons-search-detection@mozilla.com', 'type': 'extension', 'version': '1', 'active': True, 'location': 'app-system-addons'},
            {'id': 'light@mozilla.org', 'type': 'theme', 'version': '1', 'active': True, 'location': 'app-profile'},
            {'type': 'extension'}, 'junk', None])
        (root / 'Crash Reports').mkdir()
        for agent in self.each():
            rows = {r['id']: r for r in self.collect(agent, ('u', [], [str(root)]))['items']}
            self.assertEqual(sorted(rows), ['off@example.org', 'switched@example.org', 'uBlock0@raymondhill.net'])
            self.assertEqual(rows['switched@example.org']['enabled'], False, 'active in the file and switched off by the person is off')
            u = rows['uBlock0@raymondhill.net']
            self.assertEqual((u['browser'], u['name'], u['enabled'], u['permissions'], u['hosts']), ('firefox', 'uBlock Origin', True, ['cookies', 'webRequest'], ['<all_urls>']))
            self.assertEqual(rows['off@example.org']['enabled'], False)

    def test_a_link_is_not_followed_and_a_big_file_is_not_read(self):
        root = self.d / 'chrome'
        prof = chromium_profile(root, 'Default', {ID_A: ('1', QUIET, None)})
        secret = self.d / 'elsewhere'
        _write(secret / 'manifest.json', dict(QUIET, name='Behind a link'))
        os.symlink(secret, prof / 'Extensions' / ID_B)                                  # a folder that is a link
        link_manifest = prof / 'Extensions' / ID_C / '1_0'
        link_manifest.mkdir(parents=True)
        os.symlink(secret / 'manifest.json', link_manifest / 'manifest.json')          # a manifest that is a link
        big = chromium_profile(self.d / 'big', 'Default', {ID_A: ('1', dict(QUIET, name='x' * 300_000), None)})
        os.symlink(root / 'Default', self.d / 'linked-profile')
        for agent in self.each():
            rows = self.collect(agent, ('u', [('chrome', str(root))], []))['items']
            self.assertEqual([r['id'] for r in rows], [ID_A], 'neither a folder nor a manifest that is a link is read')
            self.assertEqual(self.collect(agent, ('u', [('chrome', str(self.d / 'big'))], []))['items'], [], 'a manifest of 300 KB is more than is read')
            self.assertEqual(self.collect(agent, ('u', [('chrome', str(self.d / 'linked-profile'))], []))['items'], [], 'a profile folder that is a link is not entered')
            self.assertTrue(big.exists())

    def test_what_is_not_json_is_not_an_extension_and_nothing_raises(self):
        root = self.d / 'chrome'
        prof = chromium_profile(root, 'Default', {ID_A: ('1', QUIET, None)})
        _write(prof / 'Extensions' / ID_B / '1_0' / 'manifest.json', '{not json')
        _write(prof / 'Extensions' / ID_C / '1_0' / 'manifest.json', '[1, 2]')
        _write(prof / 'Preferences', '{"extensions": [1]}')
        for agent in self.each():
            self.assertEqual([r['id'] for r in self.collect(agent, ('u', [('chrome', str(root))], []))['items']], [ID_A])
            self.assertEqual(self.collect(agent, ('u', [('chrome', str(self.d / 'nope'))], [str(self.d / 'nope')])), {'items': [], 'cut': False})

    def test_permissions_and_hosts_are_text_cut_and_counted(self):
        root = self.d / 'chrome'
        m = dict(QUIET, permissions=['p%d' % n for n in range(60)] + [{'socket': ['x']}, None, 5, 'p1'], host_permissions=['https://h%d.example/*' % n for n in range(60)],
                 content_scripts=[{'matches': ['https://m%d.example/*' % n for n in range(60)]}, 'junk'])
        chromium_profile(root, 'Default', {ID_A: ('1', m, None)})
        for agent in self.each():
            (row,) = self.collect(agent, ('u', [('chrome', str(root))], []))['items']
            self.assertEqual((len(row['permissions']), len(row['hosts'])), (agent.MAX_EXT_PERMS, agent.MAX_EXT_HOSTS))
            self.assertEqual(row['permissions'][1], 'p1', 'each once')

    def test_at_most_three_hundred_rows_and_the_report_says_it_was_cut(self):
        for agent in self.each():
            targets = []
            for n in range(40):
                root = self.d / f'many{n}'
                chromium_profile(root, 'Default', {format(n * 10 + i, 'x').rjust(32, 'a').translate(str.maketrans('0123456789', 'abcdefghij')): ('1', QUIET, None) for i in range(10)})
                targets.append((f'user{n}', [('chrome', str(root))], []))
            got = self.collect(agent, *targets)
            self.assertEqual((len(got['items']), got['cut']), (agent.MAX_EXT_ROWS, True))
            few = self.collect(agent, targets[0])
            self.assertEqual((len(few['items']), few['cut']), (10, False))
            exact = self.collect(agent, *targets[:30])
            self.assertEqual((len(exact['items']), exact['cut']), (300, False), 'exactly the most that is listed is not a list that was cut')

    def test_a_profile_beyond_the_twentieth_is_not_read(self):
        root = self.d / 'chrome'
        for n in range(25):
            chromium_profile(root, f'Profile {n:02d}', {format(n, 'x').rjust(32, 'a').translate(str.maketrans('0123456789', 'abcdefghij')): ('1', QUIET, None)})
        for agent in self.each():
            self.assertEqual(len(self.collect(agent, ('u', [('chrome', str(root))], []))['items']), agent.MAX_EXT_PROFILES)


class TestEachAgentSaysWhereToLook(unittest.TestCase):
    def test_windows(self):
        with tempfile.TemporaryDirectory() as d:
            users = Path(d) / 'Users'
            for n in ('alice', 'Public', 'Default', 'All Users', '.hidden'):
                (users / n).mkdir(parents=True)
            _write(users / 'desktop.ini', 'x')
            with mock.patch.dict(os.environ, {'SystemDrive': d}), mock.patch.object(AGENTS['windows'].os, 'sep', os.sep):
                got = AGENTS['windows']._ext_targets()
        self.assertEqual([t[0] for t in got], ['alice'])
        self.assertEqual([b for b, _p in got[0][1]], ['chrome', 'edge', 'brave', 'vivaldi', 'chromium'])
        self.assertTrue(got[0][1][0][1].endswith(os.path.join('AppData', 'Local', 'Google', 'Chrome', 'User Data')))
        self.assertTrue(got[0][2][0].endswith(os.path.join('AppData', 'Roaming', 'Mozilla', 'Firefox', 'Profiles')))

    def test_linux_through_host_path_and_with_root(self):
        agent = AGENTS['linux']
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / 'home' / 'alice').mkdir(parents=True)
            (Path(d) / 'home' / '.hidden').mkdir()
            (Path(d) / 'root').mkdir()
            with mock.patch.object(agent, 'host_path', lambda p: d + p):
                got = agent._ext_targets()
        self.assertEqual([t[0] for t in got], ['root', 'alice'], 'root first: a person\'s large profile is read after it')
        self.assertEqual([t[3] for t in got], [d + '/root', d + '/home/alice'], 'each account says its own folder, which is where the reads are confined to')
        self.assertEqual([b for b, _p in got[0][1]], ['chrome', 'chromium', 'edge', 'brave', 'vivaldi', 'chromium'])
        self.assertEqual(len(got[0][2]), 3, 'the profile folder of Firefox, of its snap and of its flatpak')

    def test_macos(self):
        agent = AGENTS['mac']
        with tempfile.TemporaryDirectory() as d:
            for n in ('alice', 'Shared', 'Guest', '.localized'):
                (Path(d) / n).mkdir()
            real = os.listdir
            with mock.patch.object(agent.os, 'listdir', lambda p: real(d) if p == '/Users' else real(p)), \
                    mock.patch.object(agent, '_ext_isdir', lambda p: os.path.isdir(p.replace('/Users', d, 1)) if p.startswith('/Users') else os.path.isdir(p)):
                got = agent._ext_targets()
        self.assertEqual([t[0] for t in got], ['alice'])
        self.assertTrue(got[0][1][0][1].endswith('Library/Application Support/Google/Chrome'))
        self.assertTrue(got[0][2][0].endswith('Library/Application Support/Firefox/Profiles'))


class TestTheThreeAgentsAreOneBlock(unittest.TestCase):
    def block(self, path):
        s = path.read_text(encoding='utf-8')
        return s[s.index('# BEGIN browser-extension collector'):s.index('# END browser-extension collector')]

    def test_the_block_is_the_same_text_in_all_three(self):
        blocks = {k: self.block(p) for k, p in AGENT_FILES.items()}
        self.assertGreater(len(blocks['windows']), 5000, 'the block is the collector and not an empty stand-in')
        self.assertEqual(len(set(blocks.values())), 1, 'the three agents read the browsers with one block of text')

    def test_the_linux_copies_are_the_same_file(self):
        self.assertEqual((_ROOT / 'client' / 'remotepower-agent').read_bytes(), AGENT_FILES['linux'].read_bytes())

    def test_each_agent_sends_the_list_with_its_system_information(self):
        for fam, path in AGENT_FILES.items():
            src = path.read_text(encoding='utf-8')
            self.assertEqual(src.count("['browser_extensions'] = collect_browser_extensions()"), 1, fam)
        linux = AGENT_FILES['linux'].read_text(encoding='utf-8')
        i = linux.index("sysinfo['browser_extensions'] = collect_browser_extensions()")
        self.assertGreater(i, linux.rindex('if send_sysinfo:', 0, i), 'inside `if send_sysinfo:`')
        self.assertGreater(i, linux.rindex('sysinfo = {', 0, i), 'and after `sysinfo = {...}`')

    def test_the_linux_agent_reads_the_host_through_host_path(self):
        src = AGENT_FILES['linux'].read_text(encoding='utf-8')
        body = srcpin.py_function(src, '_ext_targets')
        self.assertIn("host_path('/home')", body)
        self.assertIn("host_path('/root')", body)


# ── the server ───────────────────────────────────────────────────────────────────────────────────────────────────────────

def row(**kw):
    return dict({'browser': 'chrome', 'user': 'alice', 'profile': 'Default', 'id': ID_A, 'name': 'uBlock Origin', 'version': '1.58.0', 'permissions': ['webRequest'], 'hosts': [], 'enabled': True}, **kw)


class TestTheServerCleansIt(unittest.TestCase):
    def test_a_good_row_is_kept_and_carries_what_it_may_do(self):
        got = BX.clean({'items': [row(permissions=['cookies', 'tabs'], hosts=['<all_urls>'])], 'cut': False})
        (r,) = got['items']
        self.assertEqual((r['flags'], r['risky']), (['all_sites', 'cookies'], True))
        self.assertEqual({k: r[k] for k in ('browser', 'user', 'profile', 'id', 'name', 'version', 'enabled')},
                         {'browser': 'chrome', 'user': 'alice', 'profile': 'Default', 'id': ID_A, 'name': 'uBlock Origin', 'version': '1.58.0', 'enabled': True})
        self.assertEqual(got['cut'], False)

    def test_a_report_that_is_not_a_list_report(self):
        for raw in (None, 5, 'x', [], {}, {'items': 'x'}, {'items': None}, {'cut': True}):
            self.assertIsNone(BX.clean(raw), raw)
        self.assertEqual(BX.clean({'items': []}), {'items': [], 'cut': False})

    def test_a_row_that_is_not_an_extension_is_left_out(self):
        bad = [None, 5, 'x', [], {}, row(id=''), row(id='has space'), row(id='a;b'), row(id='x' * 129), row(id=['a']), row(id=5), row(id='<img src=x>')]
        got = BX.clean({'items': bad + [row(id='uBlock0@raymondhill.net'), row(id='{4e2f1c2a-0b7d-4d34-9a51-66b3e7f6a111}')]})
        self.assertEqual([r['id'] for r in got['items']], ['uBlock0@raymondhill.net', '{4e2f1c2a-0b7d-4d34-9a51-66b3e7f6a111}'])

    def test_a_browser_is_one_of_a_set_and_other_when_it_is_not(self):
        for b in BX.BROWSERS:
            self.assertEqual(BX.clean({'items': [row(browser=b)]})['items'][0]['browser'], b)
        for b in ('safari', 5, None, ['chrome'], '<b>', 'Chrome'):
            self.assertEqual(BX.clean({'items': [row(browser=b)]})['items'][0]['browser'], 'other', b)

    def test_text_is_one_line_and_cut(self):
        (r,) = BX.clean({'items': [row(name='a\x00\nb‮c' * 100, user='u' * 500, profile='p\x07' * 100, version='9' * 500)]})['items']
        self.assertEqual((len(r['name']), len(r['user']), len(r['version'])), (BX.MAX_TEXT, 64, 40))
        self.assertNotRegex(r['name'] + r['profile'], r'[\x00-\x1f‮]')

    def test_a_name_that_is_empty_is_the_id(self):
        self.assertEqual(BX.clean({'items': [row(name='  ')]})['items'][0]['name'], ID_A)
        self.assertEqual(BX.clean({'items': [row(name=None)]})['items'][0]['name'], ID_A)

    def test_lists_are_text_each_once_and_cut(self):
        (r,) = BX.clean({'items': [row(permissions=['p%d' % n for n in range(80)] + ['p1', 5, None, {'a': 1}, ''], hosts=['h%d' % n for n in range(80)])]})['items']
        self.assertEqual((len(r['permissions']), len(r['hosts'])), (BX.MAX_PERMISSIONS, BX.MAX_HOST_PATTERNS))
        for junk in ('x', 5, {'a': 1}, None):
            self.assertEqual(BX.clean({'items': [row(permissions=junk, hosts=junk)]})['items'][0]['permissions'], [])

    def test_enabled_is_true_or_false_and_nothing_else(self):
        for good in (True, False):
            self.assertIs(BX.clean({'items': [row(enabled=good)]})['items'][0]['enabled'], good)
        for bad in ('yes', 1, 0, None, []):
            self.assertNotIn('enabled', BX.clean({'items': [row(enabled=bad)]})['items'][0], bad)

    def test_the_same_extension_of_the_same_profile_is_one_row_and_the_cut_is_three_hundred(self):
        got = BX.clean({'items': [row(), row(), row(user='bob')]})
        self.assertEqual(len(got['items']), 2)
        many = BX.clean({'items': [row(id=format(n, 'x').rjust(32, 'a')) for n in range(350)]})
        self.assertEqual((len(many['items']), many['cut']), (BX.MAX_EXTENSIONS, True))
        self.assertIs(BX.clean({'items': [row()], 'cut': True})['cut'], True)
        self.assertIs(BX.clean({'items': [row()], 'cut': 'yes'})['cut'], False)

    def test_what_each_permission_means(self):
        f = lambda perms=(), hosts=(): BX.flags({'permissions': list(perms), 'hosts': list(hosts)})   # noqa: E731
        self.assertEqual(f(['cookies']), ['cookies'])
        self.assertEqual(f(['nativeMessaging']), ['native_messaging'])
        self.assertEqual(f(['webRequestBlocking']), ['request_control'])
        self.assertEqual(f(['proxy']), ['request_control'])
        self.assertEqual(f(['webRequest']), [], 'seeing requests is not controlling them')
        self.assertEqual(f(['debugger']), ['debugger'])
        self.assertEqual(f(['management']), ['management'])
        self.assertEqual(f(['history']), ['history'])
        for pattern in ('<all_urls>', '*://*/*', 'http://*/*', 'https://*/*', '*://*/', 'file:///*'):
            self.assertEqual(f(hosts=[pattern]), ['all_sites'], pattern)
            self.assertEqual(f(perms=[pattern]), ['all_sites'], 'a manifest of the second version lists host patterns among its permissions')
        for pattern in ('https://example.org/*', 'https://*.example.org/*', '*://*.google.com/*', 'http://localhost/*', 'file:///home/*', 'all_urls', ''):
            self.assertEqual(f(hosts=[pattern]), [], 'a pattern for one site, or for the sites of one domain, is not every site: ' + pattern)
        self.assertEqual(list(BX.BROAD_HOSTS), ['<all_urls>', '*://*/*', 'http://*/*', 'https://*/*', '*://*/', 'file:///*'], 'the list the page and the agents rely on')
        self.assertEqual(f(['history', 'cookies', 'management'], ['<all_urls>']), ['all_sites', 'cookies', 'management', 'history'], 'in the order of FLAGS')
        self.assertEqual(BX.flags({'permissions': 'x', 'hosts': None}), [])

    def test_which_combinations_deserve_a_look(self):
        for words, want in ((['native_messaging'], True), (['debugger'], True), (['management'], True), (['request_control'], True), (['all_sites', 'cookies'], True),
                            (['all_sites', 'history'], True), (['all_sites'], False), (['cookies'], False), (['history'], False), (['cookies', 'history'], False), ([], False)):
            self.assertEqual(BX.is_risky(words), want, words)


def host(name, rows, cut=False, **extra):
    return dict({'name': name, 'sysinfo': {'browser_extensions': BX.clean({'items': rows, 'cut': cut})}}, **extra)


class TestTheFleetView(unittest.TestCase):
    def test_one_entry_for_each_extension_with_the_hosts_that_have_it(self):
        devs = {'d1': host('ws01', [row(), row(user='bob', browser='edge', version='1.60.0')]), 'd2': host('ws02', [row(version='1.57.0')]),
                'd3': host('ws03', [row(id=ID_B, name='Dark mode', permissions=['storage'])]), 'd4': {'name': 'srv01', 'sysinfo': {}}}
        got = BX.fleet_view(devs)
        self.assertEqual((got['hosts'], got['total'], got['cut']), (3, 2, False), 'srv01 sent no list: it is not counted as one that has none')
        first, second = got['groups']
        self.assertEqual((first['id'], first['hosts'], first['browsers'], first['versions']), (ID_A, 2, ['chrome', 'edge'], ['1.57.0', '1.58.0', '1.60.0']))
        self.assertEqual([h['name'] for h in first['sample']], ['ws01', 'ws02'])
        self.assertEqual((second['id'], second['hosts']), (ID_B, 1))

    def test_a_host_with_the_extension_in_two_accounts_is_one_host(self):
        got = BX.fleet_view({'d1': host('ws01', [row(), row(user='bob')])})
        self.assertEqual(got['groups'][0]['hosts'], 1)

    def test_the_search_is_a_part_of_a_name_or_an_id_without_regard_to_case(self):
        devs = {'d1': host('ws01', [row(), row(id=ID_B, name='Dark mode', permissions=[])])}
        self.assertEqual([g['id'] for g in BX.fleet_view(devs, 'UBLOCK')['groups']], [ID_A])
        self.assertEqual([g['id'] for g in BX.fleet_view(devs, 'bbbb')['groups']], [ID_B])
        self.assertEqual(BX.fleet_view(devs, 'nothing like it')['groups'], [])
        self.assertEqual(len(BX.fleet_view(devs, '')['groups']), 2)

    def test_the_risky_ones_only(self):
        devs = {'d1': host('ws01', [row(permissions=['nativeMessaging']), row(id=ID_B, name='Dark mode', permissions=['storage'])])}
        self.assertEqual([g['id'] for g in BX.fleet_view(devs, '', True)['groups']], [ID_A])
        self.assertTrue(BX.fleet_view(devs, '', True)['groups'][0]['risky'])

    def test_the_most_common_first_then_by_name(self):
        devs = {f'd{n}': host(f'ws{n}', [row(id=ID_A, name='Zeta'), row(id=ID_B, name='Alpha')] + ([row(id=ID_C, name='Beta')] if n < 2 else [])) for n in range(3)}
        self.assertEqual([g['name'] for g in BX.fleet_view(devs)['groups']], ['Alpha', 'Zeta', 'Beta'])

    def test_a_list_that_was_cut_is_said_and_the_sample_holds(self):
        devs = {f'd{n:02d}': host(f'ws{n:02d}', [row()], cut=(n == 3)) for n in range(25)}
        got = BX.fleet_view(devs, sample=10)
        self.assertEqual((got['cut'], len(got['groups'][0]['sample']), got['groups'][0]['hosts']), (True, 10, 25))
        self.assertIs(BX.fleet_view({'d': host('ws', [row()])})['cut'], False)
        self.assertIs(BX.fleet_view({'d': host('ws', [row()], cut=True), 'e': host('ws2', [row()])})['cut'], True, 'one host that was cut is enough, whatever comes after it')

    def test_the_groups_are_cut_at_the_limit_and_the_total_says_how_many_there_were(self):
        devs = {f'd{n}': host(f'ws{n}', [row(id=format(i, 'x').rjust(32, 'a'), name=f'Ext {i}') for i in range(4 + (n % 2))]) for n in range(3)}
        every = BX.fleet_view(devs)
        self.assertEqual((len(every['groups']), every['total']), (5, 5))
        got = BX.fleet_view(devs, limit=2)
        self.assertEqual((len(got['groups']), got['total']), (2, 5))
        self.assertEqual([g['id'] for g in got['groups']], [g['id'] for g in every['groups'][:2]], 'the most common ones are the ones that stay')
        self.assertEqual(BX.fleet_view(devs, limit=0)['groups'], [])

    def test_junk_in_the_stores_does_not_raise(self):
        for devs in (None, [], 'x', {'d': None}, {'d': {'sysinfo': None}}, {'d': {'sysinfo': {'browser_extensions': 5}}}, {'d': {'sysinfo': {'browser_extensions': {'items': 'x'}}}},
                     {'d': {'name': 'n', 'sysinfo': {'browser_extensions': {'items': [None, 5, {'id': 5}, {'id': 'ok'}]}}}}):
            got = BX.fleet_view(devs, 'ok')
            self.assertIn('groups', got)


# ── the route and the heartbeat ──────────────────────────────────────────────────────────────────────────────────────────

class _Captured(Exception):
    def __init__(self, status, body):
        super().__init__(status)
        self.status, self.body = status, body


def _device(name, os_name, tenant='default', group='', **si):
    return {'id': name, 'name': name, 'tenant': tenant, 'os': os_name, 'token': 'tok-' + name, 'monitored': True, 'group': group, 'tags': [], 'last_seen': int(time.time()),
            'sysinfo': si}


class _Fleet(unittest.TestCase):
    def setUp(self):
        def respond(status, data=None, headers=None):
            raise _Captured(status, data)
        self._patches = [mock.patch.object(api, 'respond', respond), mock.patch.object(api, 'audit_log', lambda *a, **k: None), mock.patch.object(api, 'get_token_from_request', lambda: 'x')]
        for p in self._patches:
            p.start()
        self.addCleanup(self._stop)
        api.save(api.CONFIG_FILE, {'tenancy_enforced': True})
        api.save(api.TENANTS_FILE, {'default': {'name': 'Default', 'status': 'active', 'builtin': True}, 'tenantB': {'name': 'B', 'status': 'active'}})
        api.save(api.USERS_FILE, {'admin': {'role': 'admin', 'tenant_id': 'default'}, 'vera': {'role': 'viewer', 'tenant_id': 'default'}, 'gview': {'role': 'ops-g1', 'tenant_id': 'default'},
                                  'badmin': {'role': 'admin', 'tenant_id': 'tenantB'}})
        api.save(api.ROLES_FILE, {'roles': [{'name': 'ops-g1', 'permissions': [], 'scope': {'type': 'groups', 'values': ['g1']}}]})
        ext = lambda *rows: {'browser_extensions': BX.clean({'items': list(rows)})}      # noqa: E731
        api.save(api.DEVICES_FILE, {
            'w1': _device('w1', 'Windows 11', group='g1', **ext(row(), row(id=ID_B, name='Cookie Reader', permissions=['cookies'], hosts=['<all_urls>']))),
            'w2': _device('w2', 'Windows 11', group='g2', **ext(row())),
            'tb': _device('tb', 'Windows 11', tenant='tenantB', **ext(row(id=ID_C, name='Only tenant B'))),
            'gone': dict(_device('gone', 'Windows 11', **ext(row(id='d' * 32, name='Decommissioned'))), decommissioned=True),
            'srv': _device('srv', 'Ubuntu 24.04')})
        api._LOAD_CACHE.clear()

    def _stop(self):
        for p in reversed(self._patches):
            p.stop()
        for store in (api.DEVICES_FILE, api.CONFIG_FILE, api.USERS_FILE, api.TENANTS_FILE, api.ROLES_FILE):
            api.save(store, {})
        api._LOAD_CACHE.clear()

    def get(self, who, query=''):
        api._LOAD_CACHE.clear()
        env = {'REQUEST_METHOD': 'GET', 'QUERY_STRING': query, 'HTTP_X_TOKEN': 't'}
        users = {'admin': ('admin', 'admin'), 'vera': ('vera', 'viewer'), 'gview': ('gview', 'ops-g1'), 'badmin': ('badmin', 'admin')}
        api._RCTX.environ = env
        try:
            with mock.patch.object(api, 'verify_token', lambda tok=None: users.get(who, (None, None))), mock.patch.object(api, 'method', lambda: 'GET'):
                try:
                    api.handle_browser_extensions()
                except _Captured as c:
                    return c.status, c.body
        finally:
            api._RCTX.environ = None
        self.fail('no answer')


class TestTheRoute(_Fleet):
    def ids(self, who, query=''):
        status, body = self.get(who, query)
        self.assertEqual(status, 200, body)
        return {g['id']: g for g in body['groups']}

    def test_the_platform_operator_reads_every_active_host(self):
        got = self.ids('admin')
        self.assertEqual(set(got), {ID_A, ID_B, ID_C}, 'the decommissioned host is not read')
        self.assertEqual(got[ID_A]['hosts'], 2)
        status, body = self.get('admin')
        self.assertEqual((body['hosts'], body['hosts_total'], body['ok']), (3, 4, True), 'three of the four active hosts sent a list')

    def test_a_viewer_of_the_operators_organisation_is_not_given_another_tenants_host(self):
        self.assertEqual(set(self.ids('vera')), {ID_A, ID_B})

    def test_a_viewer_scoped_to_one_group_reads_that_group_only(self):
        got = self.ids('gview')
        self.assertEqual(set(got), {ID_A, ID_B})
        self.assertEqual(got[ID_A]['hosts'], 1, 'w2 is in another group')
        self.assertEqual([h['name'] for h in got[ID_A]['sample']], ['w1'])

    def test_a_tenants_administrator_reads_its_own_hosts_only(self):
        got = self.ids('badmin')
        self.assertEqual(set(got), {ID_C})
        self.assertNotIn('w1', json.dumps(got))

    def test_nobody_signed_out(self):
        status, body = self.get('nobody')
        self.assertIn(status, (401, 403, None))

    def test_the_search_and_the_risky_filter_reach_the_route(self):
        self.assertEqual(set(self.ids('admin', 'q=cookie')), {ID_B})
        self.assertEqual(set(self.ids('admin', 'risky=1')), {ID_B})
        self.assertEqual(set(self.ids('admin', 'risky=0&q=ublock')), {ID_A})
        self.assertEqual(self.get('admin', 'q=' + 'x' * 500)[0], 200)

    def test_only_get(self):
        api._RCTX.environ = {'REQUEST_METHOD': 'POST', 'QUERY_STRING': ''}
        try:
            with mock.patch.object(api, 'verify_token', lambda tok=None: ('admin', 'admin')), mock.patch.object(api, 'method', lambda: 'POST'):
                try:
                    api.handle_browser_extensions()
                except _Captured as c:
                    self.assertEqual(c.status, 405)
        finally:
            api._RCTX.environ = None

    def test_the_route_is_in_the_table_and_the_loader_binds_it(self):
        self.assertIs(api._build_exact_routes()[('GET', '/api/browser-extensions')], api.handle_browser_extensions)
        self.assertEqual(api.handle_browser_extensions.__module__, 'browser_ext_handlers')


class TestTheHeartbeat(unittest.TestCase):
    TOKEN = 'token-bext'

    def setUp(self):
        api.save(api.DEVICES_FILE, {'ws': {'name': 'ws-host', 'hostname': 'ws-host', 'os': 'Windows 11', 'token': self.TOKEN, 'last_seen': int(time.time()), 'enrolled': int(time.time()),
                                           'tags': [], 'group': '', 'sysinfo': {}, 'agentless': False}})
        api._LOAD_CACHE.clear()
        self.addCleanup(lambda: (api.save(api.DEVICES_FILE, {}), api._LOAD_CACHE.clear()))

    def stored(self):
        api._LOAD_CACHE.clear()
        return api.load(api.DEVICES_FILE)['ws'].get('sysinfo') or {}

    def beat(self, **si):
        status, body = S.beat(api, 'ws', self.TOKEN, dict({'hostname': 'ws-host'}, **si))
        self.assertEqual(status, 200, body)

    def test_the_list_is_stored_cleaned_and_replaced_by_the_next_one(self):
        self.beat(browser_extensions={'items': [row(), row(id='bad id')], 'cut': False})
        self.assertEqual([r['id'] for r in self.stored()['browser_extensions']['items']], [ID_A])
        self.beat(browser_extensions={'items': [row(id=ID_B)]})
        self.assertEqual([r['id'] for r in self.stored()['browser_extensions']['items']], [ID_B])
        self.beat()
        self.assertNotIn('browser_extensions', self.stored())

    def test_what_a_host_makes_up_is_cleaned(self):
        self.beat(browser_extensions={'items': [row(name='<img src=x onerror=alert(1)>', permissions=['x' * 9999] * 500, hosts={'a': 1}, user='u' * 9999)] * 900, 'cut': 'x', 'extra': 'y' * 99999})
        got = self.stored()['browser_extensions']
        self.assertEqual(set(got), {'items', 'cut'})
        self.assertEqual(len(got['items']), 1)
        self.assertEqual((len(got['items'][0]['permissions']), got['items'][0]['hosts'], len(got['items'][0]['user'])), (1, [], 64))
        for raw in ('x', 5, [1], None, {'items': 'x'}):
            self.beat(browser_extensions=raw)
            self.assertNotIn('browser_extensions', self.stored())

    def test_the_hosts_list_leaves_it_out_and_the_drawer_reads_it_from_the_hosts_own_sysinfo(self):
        self.beat(browser_extensions={'items': [row()]})
        status, body = S.call(api, api.handle_devices_list)
        self.assertNotIn('browser_extensions', next(r for r in body if r['id'] == 'ws')['sysinfo'])
        status, body = S.call(api, api.handle_sysinfo, 'ws', role='viewer')
        self.assertEqual((status, body['sysinfo']['browser_extensions']['items'][0]['id']), (200, ID_A))


class TestTheCorpusKnowsTheExtensions(unittest.TestCase):
    """build_live_state_corpus is where an operator's question about the fleet meets what the product knows (tests/test_v643_rag_signal_coverage.py reads a signal that is in no
    chunk as forgotten). Each of these drives the real builder with a host that has the list, and with the shapes a stored host can hold instead."""

    def docs(self, **si):
        host = {"id": "w1", "name": "WS-ONE", "os": "Windows 11", "last_seen": int(time.time()), "monitored": True, "sysinfo": si}
        return {d["id"]: d["text"] for d in rag_index.build_live_state_corpus([host], now=int(time.time()))}

    def test_the_positive_control_the_builder_emits_the_posture_chunk(self):
        self.assertIn("live/w1#posture", self.docs(win_posture={"firewall": [{"name": "Domain", "enabled": True}]}, browser_extensions=BX.clean({"items": [row()]})))

    def test_the_extensions_are_counted_and_the_risky_ones_said(self):
        lst = BX.clean({"items": [row(), row(id=ID_B, name="Cookie Reader", permissions=["cookies"], hosts=["<all_urls>"]), row(id=ID_C, name="Bridge", permissions=["nativeMessaging"])]})
        posture = self.docs(browser_extensions=lst)["live/w1#posture"]
        self.assertIn("browser extensions: 3, 2 deserve a look", posture)
        self.assertIn("browser extensions", posture.splitlines()[0], "the header of the chunk names what it holds")
        self.assertIn("browser extensions: 1\n", self.docs(browser_extensions=BX.clean({"items": [row()]}))["live/w1#posture"] + "\n")
        self.assertIn("browser extensions: 0", self.docs(browser_extensions={"items": [], "cut": False})["live/w1#posture"])
        odd = self.docs(browser_extensions={"items": [{"risky": "yes"}, {"risky": 1}, {"risky": False}, None, 5]})["live/w1#posture"]
        self.assertIn("browser extensions: 3\n", odd + "\n", "only a risky that is true says so")
        self.assertNotIn("deserve a look", odd)

    def test_no_name_leaves_the_box(self):
        lst = BX.clean({"items": [row(name="Secret Internal Tool", permissions=["nativeMessaging"], user="alice-the-cfo", profile="Profile 7")]})
        text = "\n".join(self.docs(browser_extensions=lst).values())
        for word in ("Secret Internal Tool", "alice-the-cfo", "Profile 7", ID_A):
            self.assertNotIn(word, text, "a name, an account or an id of an extension reached the corpus")

    def test_a_host_that_sent_none_has_no_line_and_no_stored_shape_stops_the_builder(self):
        self.assertNotIn("browser extensions", "\n".join(self.docs(uptime="1d").values()))
        for junk in ("x", 5, [1], {}, {"items": "x"}, {"items": None}, {"items": [None, 5, "x", {"risky": "yes"}]}):
            with self.subTest(junk=junk):
                docs = self.docs(browser_extensions=junk, uptime="1d")
                self.assertGreater(len(docs), 0)
                if not (isinstance(junk, dict) and isinstance(junk.get("items"), list)):
                    self.assertNotIn("browser extensions", "\n".join(docs.values()))


# ── the pages ────────────────────────────────────────────────────────────────────────────────────────────────────────────

class TestWiring(unittest.TestCase):
    def test_the_module_is_fetched_when_a_drawer_opens_and_when_the_card_is_used(self):
        app = (_JS / 'app.js').read_text(encoding='utf-8')
        lazy = re.search(r"const _LAZY_NON_PAGE_MODULES = \[([^\]]*)\]", app).group(1)
        self.assertIn("'app-browserext.js'", lazy)
        self.assertRegex(app, r"_loadJsModule\('app-browserext\.js'\)\.then\(\(\) => \{ if \(typeof loadDrawerBrowserExt === 'function'\) loadDrawerBrowserExt\(id\); \}\)")
        self.assertNotIn("app-browserext.js", ''.join(re.findall(r"_LAZY_PAGE_MODULES = \{.*?\n\};", app, re.S)), 'not also page-scoped: it would load twice')

    def test_the_markup_has_what_the_module_fills(self):
        html = (_ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
        src = (_JS / 'app-browserext.js').read_text(encoding='utf-8')
        for i in set(re.findall(r"getElementById\('((?:drawer-browserext|be)-[a-z-]+)'\)", src)):
            self.assertEqual(len(re.findall(r'id="%s"' % i, html)), 1, i)
        self.assertRegex(html, r'id="drawer-browserext-section" hidden>')
        self.assertRegex(html, r'<div data-pg-tab="software" class="dash-card mt-16" id="browserext-card">')
        self.assertIn('data-action="browserExtSearch"', html)

    def test_the_hosts_list_does_not_carry_it(self):
        self.assertIn("'browser_extensions'", re.search(r"_ROSTER_SYSINFO_OMIT = frozenset\(\{[^}]*\}\)", (_CGI / 'api.py').read_text(encoding='utf-8')).group(0))

    def test_the_words_the_server_sends_are_the_words_the_page_has_a_sentence_for(self):
        src = (_JS / 'app-browserext.js').read_text(encoding='utf-8')
        flags = set(re.findall(r"(\w+): '", re.search(r"const _BE_FLAG = \{(.*?)\n\};", src, re.S).group(1)))
        self.assertEqual(flags, set(BX.FLAGS))
        browsers = set(re.findall(r"(\w+): '", re.search(r"const _BE_BROWSER = \{(.*?)\};", src, re.S).group(1)))
        self.assertEqual(browsers, set(BX.BROWSERS))


@unittest.skipUnless(_NODE, 'node not installed')
class TestThePages(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        app = (_JS / 'app.js').read_text(encoding='utf-8')
        one = re.search(r'^function escHtml\(s\) \{.*\}$', app, re.M).group(0)
        cls.script = (
            "const timeAgoHtml = t => '<time>' + t + '</time>';\n"
            "const els = {}; const el = id => els[id] || (els[id] = {hidden: false, innerHTML: '', value: '', checked: false});\n"
            "const document = {getElementById: el};\n"
            "let answers = {}, calls = []; async function api(m, p) { calls.push(p); return p in answers ? answers[p] : (Object.keys(answers).find(k => p.startsWith(k)) ? answers[Object.keys(answers).find(k => p.startsWith(k))] : null); }\n"
            "var _drawerDeviceId = 'w1';\n" + one + "\n" + (_JS / 'app-browserext.js').read_text(encoding='utf-8') + "\n")

    def run_js(self, tail):
        d = Path(_tmp('rp-bext-js-'))
        f = d / 'run.js'
        f.write_text(self.script + tail)
        r = subprocess.run([_NODE, str(f)], capture_output=True, text=True, timeout=60)
        shutil.rmtree(d, ignore_errors=True)
        if r.returncode != 0:
            raise AssertionError('node failed: ' + r.stderr[-900:])
        return json.loads(r.stdout)

    EVIL = '<img src=x onerror=alert(1)>'

    def test_the_drawer_lists_each_extension_with_what_it_may_do(self):
        rows = BX.clean({'items': [row(), row(id=ID_B, name='Zeta Cookie Reader', permissions=['cookies'], hosts=['<all_urls>'], enabled=False, browser='firefox')], 'cut': True})
        got = self.run_js("(async () => { answers['/devices/w1/sysinfo'] = %s; await loadDrawerBrowserExt('w1'); console.log(JSON.stringify([el('drawer-browserext-section').hidden, "
                          "el('drawer-browserext-when').innerHTML, el('drawer-browserext-list').innerHTML, calls])); })();" % json.dumps({'sysinfo': {'browser_extensions': rows}}))
        hidden, when, lst, calls = got
        self.assertFalse(hidden)
        self.assertEqual(calls, ['/devices/w1/sysinfo'])
        self.assertIn('<span class="fw-500" data-no-i18n>2</span> <span class="hint">Extensions</span>', when)
        self.assertIn('<span data-no-i18n>1</span> <span>Deserve a look</span>', when)
        self.assertIn('A list was cut: a host has more extensions than it sent.', when)
        self.assertLess(lst.index('Zeta Cookie Reader'), lst.index('uBlock Origin'), 'the ones that deserve a look come first, although their names sort last')
        self.assertIn('<span class="patch-badge warn">Reads every site</span>', lst)
        self.assertIn('<span class="hint">Off</span>', lst)
        self.assertIn('Firefox · alice · Default · 1.58.0', lst)

    def test_hostile_text_never_becomes_markup(self):
        rows = {'items': [{'browser': self.EVIL, 'user': self.EVIL, 'profile': self.EVIL, 'id': self.EVIL, 'name': self.EVIL, 'version': self.EVIL, 'flags': [self.EVIL, 'cookies', 'constructor'], 'risky': True}], 'cut': False}
        got = self.run_js("(async () => { answers['/devices/w1/sysinfo'] = %s; await loadDrawerBrowserExt('w1'); console.log(JSON.stringify([el('drawer-browserext-list').innerHTML, el('drawer-browserext-section').hidden])); })();"
                          % json.dumps({'sysinfo': {'browser_extensions': rows}}))
        self.assertNotIn('<img', got[0])
        self.assertIn('&lt;img src=x onerror=alert(1)&gt;', got[0])
        self.assertIn('Other browser', got[0])
        self.assertEqual(got[0].count('patch-badge'), 1, 'a flag that is not one of the words, and a key every object has, is not drawn')
        self.assertFalse(got[1])

    def test_a_name_every_object_has_is_not_a_browser(self):
        keys = ['constructor', 'toString', 'hasOwnProperty', '__proto__', 'valueOf']
        rows = {'items': [{'browser': k, 'user': 'u', 'profile': 'p', 'id': 'e%d' % i, 'name': 'n%d' % i, 'version': '1', 'flags': [], 'risky': False} for i, k in enumerate(keys)], 'cut': False}
        got = self.run_js("(async () => { answers['/devices/w1/sysinfo'] = %s; await loadDrawerBrowserExt('w1'); console.log(JSON.stringify(el('drawer-browserext-list').innerHTML)); })();" % json.dumps({'sysinfo': {'browser_extensions': rows}}))
        self.assertEqual(got.count('Other browser'), len(keys), got)
        self.assertNotIn('function', got)
        self.assertNotIn('[object', got)
        group = {'id': 'x', 'name': 'x', 'browsers': keys, 'flags': keys, 'risky': True, 'hosts': 1, 'sample': []}
        found = self.run_js("(async () => { answers['/browser-extensions?'] = %s; await browserExtSearch(); console.log(JSON.stringify(el('be-results').innerHTML)); })();" % json.dumps({'ok': True, 'groups': [group], 'hosts': 1}))
        self.assertNotIn('function', found)
        self.assertNotIn('[object', found)
        self.assertEqual(found.count('Other browser'), len(keys), found)
        self.assertNotIn('patch-badge', found, 'a word that is not one of the flags is not drawn')

    def test_the_section_stays_hidden_for_a_host_that_sent_none_and_for_an_error(self):
        for answer in ({'sysinfo': {}}, {'sysinfo': {'browser_extensions': 5}}, {'sysinfo': {'browser_extensions': {'items': 'x'}}}, {'error': 'Host not found', 'sysinfo': {'browser_extensions': {'items': []}}}, None):
            got = self.run_js("(async () => { answers['/devices/w1/sysinfo'] = %s; await loadDrawerBrowserExt('w1'); console.log(JSON.stringify(el('drawer-browserext-section').hidden)); })();" % json.dumps(answer))
            self.assertTrue(got, answer)

    def test_a_host_with_none_says_so(self):
        got = self.run_js("(async () => { answers['/devices/w1/sysinfo'] = %s; await loadDrawerBrowserExt('w1'); console.log(JSON.stringify([el('drawer-browserext-section').hidden, el('drawer-browserext-list').innerHTML])); })();"
                          % json.dumps({'sysinfo': {'browser_extensions': {'items': [], 'cut': False}}}))
        self.assertEqual(got, [False, '<div class="hint">This host has no browser extensions.</div>'])

    def test_an_answer_after_another_host_was_opened_is_dropped(self):
        got = self.run_js("(async () => { answers['/devices/w1/sysinfo'] = %s; const p = loadDrawerBrowserExt('w1'); _drawerDeviceId = 'other'; await p; console.log(JSON.stringify(el('drawer-browserext-section').hidden)); })();"
                          % json.dumps({'sysinfo': {'browser_extensions': {'items': [], 'cut': False}}}))
        self.assertTrue(got)

    def test_the_search_asks_with_the_words_and_draws_each_extension_once(self):
        fleet = BX.fleet_view({'d1': host('ws01', [row()]), 'd2': host('ws02', [row(), row(id=ID_B, name=self.EVIL, permissions=['nativeMessaging'])])})
        got = self.run_js("(async () => { el('be-q').value = ' ublock '; el('be-risky').checked = true; answers['/browser-extensions?'] = %s; await browserExtSearch(); console.log(JSON.stringify([calls, el('be-results').innerHTML])); })();" % json.dumps(dict(fleet, ok=True)))
        calls, html = got
        self.assertEqual(calls, ['/browser-extensions?q=ublock&risky=1'])
        self.assertIn('uBlock Origin', html)
        self.assertIn('<span class="fw-500" data-no-i18n>2</span> <span class="hint">Hosts</span>', html)
        self.assertIn('ws01, ws02', html)
        self.assertNotIn('<img', html)
        self.assertIn('&lt;img src=x onerror=alert(1)&gt;', html)

    def test_what_the_search_says_when_there_is_nothing_to_show(self):
        for answer, want in (({'ok': True, 'groups': [], 'hosts': 0}, 'No host has reported its extensions yet.'), ({'ok': True, 'groups': [], 'hosts': 3}, 'No host has a matching extension.'),
                             ({'error': 'x'}, 'Search failed.'), ({'error': 'Forbidden', 'groups': [], 'hosts': 3}, 'Search failed.'), (None, 'Search failed.')):
            got = self.run_js("(async () => { answers['/browser-extensions?'] = %s; await browserExtSearch(); console.log(JSON.stringify(el('be-results').innerHTML)); })();" % json.dumps(answer))
            self.assertIn(want, got, answer)

    def test_a_cut_list_is_said_above_the_results_and_more_hosts_than_the_sample_are_counted(self):
        group = {'id': ID_A, 'name': 'uBlock', 'browsers': ['chrome'], 'flags': [], 'risky': False, 'hosts': 14, 'sample': [{'name': 'ws01'}, {'name': 'ws02'}]}
        got = self.run_js("(async () => { answers['/browser-extensions?'] = %s; await browserExtSearch(); console.log(JSON.stringify(el('be-results').innerHTML)); })();" % json.dumps({'ok': True, 'groups': [group], 'hosts': 14, 'cut': True}))
        self.assertTrue(got.startswith('<div class="hint mb-8">A list was cut'))
        self.assertIn('<span>and</span> <span data-no-i18n>12</span> <span>more</span>', got)

    def test_an_older_answer_does_not_overwrite_a_newer_one(self):
        got = self.run_js("(async () => { const slow = new Promise(r => setTimeout(r, 40)); let n = 0; const real = api; api = async (m, p) => { calls.push(p); const me = ++n; if (me === 1) await slow; "
                          "return {ok: true, hosts: 1, groups: [{id: 'x', name: me === 1 ? 'OLD' : 'NEW', browsers: [], flags: [], hosts: 1, sample: []}]}; }; "
                          "const a = browserExtSearch(); const b = browserExtSearch(); await a; await b; console.log(JSON.stringify(el('be-results').innerHTML.includes('NEW') && !el('be-results').innerHTML.includes('OLD'))); })();")
        self.assertTrue(got)


if __name__ == '__main__':
    unittest.main()
