#!/usr/bin/env python3
"""8.0.2 Windows agent review: the pieces the file manager stands on, run on Linux with Windows' answers fed in.

tests/test_v802_winfm_file_manager_swap.py plants the swap and watches what the six operations do. This module holds what that cannot show on Linux, and
the rule that keeps the work from being half applied:

  * the reparse rule (`_fm_is_link`): a symbolic link, a junction, a mount point, and a reparse point with an unknown tag are links; a placeholder or a
    deduplicated file is not. Windows' junction attribute and tag are laid over a real lstat answer, because no junction can be made on Linux;
  * the chain test (`_fm_chain`) and the roots it starts below, including overlapping roots and a root that is itself a link;
  * the one Windows call (`_fm_final_path`, GetFinalPathNameByHandleW through ctypes), with a fake kernel32 that checks the arguments, the growing
    buffer, the prefixes and every way it can fail. It was NOT run on a real host: this shows the code asks the documented question the documented way;
  * the choice of rmdir or remove for a link that is removed, the listing's `link` mark for a junction, and a placeholder that is read;
  * the enumeration: every call that acts on a path inside the file manager is listed, each of those functions looks at the chain, and the ones that
    hold a handle ask where it is. A new call, or one that skips the look, fails here until it is listed.
"""
import ast
import base64
import ctypes
import importlib.util
import json
import ntpath
import os
import re
import shutil
import stat
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
AGENT = Path(os.environ.get('RP_TEST_AGENT_WIN') or ROOT / 'client' / 'remotepower-agent-win.py')
_spec = importlib.util.spec_from_file_location('agent_win_file_manager_helpers', AGENT)
agent = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(agent)

LINK_SENTENCE = 'link or junction on the way to this path'      # what the look at the path says; the question to the handle has a sentence of its own
REPARSE, DIRECTORY = 0x400, 0x10
TAG_MOUNT_POINT, TAG_SYMLINK, TAG_LX_SYMLINK = 0xA0000003, 0xA000000C, 0xA000001D       # name surrogates
TAG_CLOUD, TAG_DEDUP, TAG_APPEXEC = 0x9000001A, 0x80000013, 0x8000001B                  # they hold the file's own data, or run it


def enc(text):
    return base64.urlsafe_b64encode(text.encode()).decode()


def fake_st(mode=stat.S_IFREG | 0o644, attrs=None, tag=None):
    """What lstat answers on Windows for a file, a folder, a junction: the mode, and the attribute word and the reparse tag when there are any."""
    d = {'st_mode': mode}
    if attrs is not None:
        d['st_file_attributes'] = attrs
    if tag is not None:
        d['st_reparse_tag'] = tag
    return types.SimpleNamespace(**d)


class FakeStat:
    """A real lstat answer for the name, with the reparse attribute, the tag and (when asked) the mode of Windows laid over it."""

    def __init__(self, real, attrs, tag=None, mode=None):
        self._real = real
        self.st_file_attributes = attrs
        if tag is not None:
            self.st_reparse_tag = tag
        self.st_mode = real.st_mode if mode is None else mode

    def __getattr__(self, name):
        return getattr(self._real, name)


# ══ the reparse rule ══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
class TestTheReparseRule(unittest.TestCase):

    def test_what_is_not_a_link(self):
        for label, st in (('a plain file', fake_st()),
                          ('a plain folder', fake_st(stat.S_IFDIR | 0o755, DIRECTORY)),
                          ('a file with attributes and no reparse point', fake_st(attrs=0x20))):
            with self.subTest(label):
                self.assertFalse(agent._fm_is_link(fake_st(st.st_mode, getattr(st, 'st_file_attributes', None))), label)

    def test_a_symbolic_link_is_a_link_whatever_the_attributes(self):
        self.assertTrue(agent._fm_is_link(fake_st(stat.S_IFLNK | 0o777)))
        self.assertTrue(agent._fm_is_link(fake_st(stat.S_IFLNK | 0o777, REPARSE | DIRECTORY, TAG_SYMLINK)))

    def test_a_junction_and_a_mount_point_are_links_though_lstat_calls_them_folders(self):
        """The old listing asked S_ISLNK only, so a junction was listed as a folder; lstat gives it the folder mode and the reparse attribute."""
        for tag in (TAG_MOUNT_POINT, TAG_SYMLINK, TAG_LX_SYMLINK):
            with self.subTest(tag=hex(tag)):
                st = fake_st(stat.S_IFDIR | 0o755, REPARSE | DIRECTORY, tag)
                self.assertTrue(stat.S_ISDIR(st.st_mode))
                self.assertTrue(agent._fm_is_link(st))

    def test_the_fake_the_task_names_is_a_link(self):
        """An lstat answer that carries only the reparse attribute: the tag cannot be read, so the check fails closed."""
        self.assertTrue(agent._fm_is_link(fake_st(stat.S_IFDIR | 0o755, 0x400)))
        self.assertTrue(agent._fm_is_link(fake_st(stat.S_IFDIR | 0o755, REPARSE | DIRECTORY)))
        self.assertTrue(agent._fm_is_link(fake_st(attrs=REPARSE, tag=0)))

    def test_a_reparse_point_that_holds_the_files_own_data_is_not_a_link(self):
        """OneDrive placeholders, deduplicated files and app execution aliases carry the reparse attribute and do not redirect a name. Refusing them would refuse
        every file on a deduplicated file server."""
        for label, tag in (('a OneDrive placeholder', TAG_CLOUD), ('a deduplicated file', TAG_DEDUP), ('an app execution alias', TAG_APPEXEC)):
            with self.subTest(label):
                self.assertFalse(agent._fm_is_link(fake_st(attrs=REPARSE | 0x20, tag=tag)))

    def test_the_rule_is_narrower_than_the_extension_readers_in_that_one_case_only(self):
        """`_ext_is_link` (twinned with the macOS agent, so not edited) refuses any reparse point. The file manager's rule agrees with it on every link and
        differs only on a reparse point that is not a name surrogate."""
        cases = [fake_st(), fake_st(stat.S_IFDIR | 0o755, DIRECTORY), fake_st(stat.S_IFLNK | 0o777),
                 fake_st(stat.S_IFDIR | 0o755, REPARSE | DIRECTORY, TAG_MOUNT_POINT), fake_st(attrs=REPARSE), fake_st(attrs=REPARSE, tag=TAG_SYMLINK)]
        for st in cases:
            self.assertEqual(agent._fm_is_link(st), agent._ext_is_link(st), vars(st))
        placeholder = fake_st(attrs=REPARSE, tag=TAG_CLOUD)
        self.assertTrue(agent._ext_is_link(placeholder))
        self.assertFalse(agent._fm_is_link(placeholder))

    def test_a_link_to_a_folder_is_removed_with_rmdir_and_a_link_to_a_file_with_remove(self):
        self.assertTrue(agent._fm_is_dir_link(fake_st(stat.S_IFDIR | 0o755, REPARSE | DIRECTORY, TAG_MOUNT_POINT)), 'a junction')
        self.assertTrue(agent._fm_is_dir_link(fake_st(stat.S_IFLNK | 0o777, REPARSE | DIRECTORY, TAG_SYMLINK)), 'a symbolic link made for a folder')
        self.assertFalse(agent._fm_is_dir_link(fake_st(stat.S_IFLNK | 0o777, REPARSE, TAG_SYMLINK)), 'a symbolic link made for a file')
        self.assertFalse(agent._fm_is_dir_link(fake_st(stat.S_IFLNK | 0o777)), 'a link on a system with no attribute word')


# ══ the chain test ════════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
class TestTheChain(unittest.TestCase):

    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp(prefix='rp-winfm-chain-'))
        self.addCleanup(shutil.rmtree, self.base, True)
        self.users = os.path.join(self.base, 'users')
        os.makedirs(os.path.join(self.users, 'bob', 'docs'))
        os.makedirs(os.path.join(self.base, 'elsewhere'))
        Path(self.users, 'bob', 'docs', 'f.txt').write_text('x')
        self.roots = [self.users]
        p = mock.patch.object(agent, '_file_mgr_roots_win', lambda: list(self.roots))
        p.start()
        self.addCleanup(p.stop)

    def lstat_as_windows(self, specs):
        """Patch os.lstat so the names in `specs` ({path: (attrs, tag)}) answer as a junction or a placeholder does."""
        real = os.lstat

        def lstat(p, *a, **k):
            st = real(p, *a, **k)
            spec = specs.get(os.path.normpath(os.fspath(p)))
            return FakeStat(st, *spec) if spec else st
        return mock.patch.object(os, 'lstat', lstat)

    def test_a_clean_path_is_clean(self):
        self.assertIsNone(agent._fm_chain(os.path.join(self.users, 'bob', 'docs', 'f.txt')))

    def test_the_root_and_the_names_below_it_are_the_ones_looked_at(self):
        self.assertEqual(agent._fm_steps(os.path.join(self.users, 'bob', 'docs')), [self.users, os.path.join(self.users, 'bob'), os.path.join(self.users, 'bob', 'docs')])
        self.assertEqual(agent._fm_steps(self.users), [self.users], 'the root itself is the one name')
        self.assertIsNone(agent._fm_steps(os.path.join(self.base, 'elsewhere')), 'no root holds it')

    def test_a_link_in_the_middle_or_at_the_end_is_refused(self):
        os.symlink(os.path.join(self.base, 'elsewhere'), os.path.join(self.users, 'bob', 'out'))
        self.assertEqual(agent._fm_chain(os.path.join(self.users, 'bob', 'out', 'x')), agent._FM_ERR_LINK)
        self.assertEqual(agent._fm_chain(os.path.join(self.users, 'bob', 'out')), agent._FM_ERR_LINK)

    def test_the_last_name_may_be_a_link_only_when_asked_and_a_link_before_it_never(self):
        os.symlink(os.path.join(self.base, 'elsewhere'), os.path.join(self.users, 'bob', 'out'))
        self.assertIsNone(agent._fm_chain(os.path.join(self.users, 'bob', 'out'), leaf_link_ok=True))
        self.assertEqual(agent._fm_chain(os.path.join(self.users, 'bob', 'out', 'x'), leaf_link_ok=True), agent._FM_ERR_LINK)

    def test_a_junction_is_a_link_to_the_chain(self):
        junction = os.path.join(self.users, 'bob', 'docs')
        with self.lstat_as_windows({junction: (REPARSE | DIRECTORY, TAG_MOUNT_POINT)}):
            self.assertEqual(agent._fm_chain(os.path.join(junction, 'f.txt')), agent._FM_ERR_LINK)
        self.assertIsNone(agent._fm_chain(os.path.join(junction, 'f.txt')), 'the control: the same path without the junction')

    def test_a_placeholder_is_not_a_link_to_the_chain(self):
        target = os.path.join(self.users, 'bob', 'docs', 'f.txt')
        with self.lstat_as_windows({target: (REPARSE, TAG_CLOUD)}):
            self.assertIsNone(agent._fm_chain(target))

    def test_a_name_that_is_not_there_ends_the_look(self):
        self.assertIsNone(agent._fm_chain(os.path.join(self.users, 'bob', 'new', 'deeper', 'f')))
        os.symlink(os.path.join(self.base, 'elsewhere'), os.path.join(self.users, 'bob', 'dangling-after'))
        self.assertIsNone(agent._fm_chain(os.path.join(self.users, 'bob', 'docs', 'f.txt', 'below-a-file')), 'a file where a folder was expected is not a link')

    def test_a_name_that_cannot_be_looked_at_is_a_refusal_and_not_a_pass(self):
        real = os.lstat

        def lstat(p, *a, **k):
            if os.fspath(p).endswith('docs'):
                raise PermissionError(13, 'denied')
            return real(p, *a, **k)
        with mock.patch.object(os, 'lstat', lstat):
            self.assertEqual(agent._fm_chain(os.path.join(self.users, 'bob', 'docs', 'f.txt')), agent._FM_ERR_LOOK)

    def test_the_root_is_looked_at_and_what_is_above_it_is_not(self):
        """A standard user can make a root that does not exist yet (C:\\Temp is one of the defaults), so a root that is a link is refused. What is above the root
        is the administrator's: the guide says a root must not be a folder that others can rename, or whose parent they can write."""
        link = os.path.join(self.base, 'users-link')
        os.symlink(self.users, link)
        self.roots = [link]
        self.assertEqual(agent._fm_chain(os.path.join(link, 'bob', 'docs', 'f.txt')), agent._FM_ERR_LINK)
        self.assertEqual(agent._fm_chain(link), agent._FM_ERR_LINK)
        self.assertIsNone(agent._fm_chain(link, leaf_link_ok=True), 'a root that is removed is removed as the link it is')
        above = os.path.join(self.base, 'above')
        os.symlink(self.base, above)
        self.roots = [os.path.join(above, 'users')]
        self.assertIsNone(agent._fm_chain(os.path.join(above, 'users', 'bob', 'docs', 'f.txt')), 'a link above the root is not looked at')

    def test_where_roots_overlap_the_outermost_one_counts(self):
        """With `users` and `users/a/b` both roots, a link at `users/a` stands between them and is seen, which the inner root alone does not look at."""
        os.makedirs(os.path.join(self.base, 'real-a', 'b'))
        os.symlink(os.path.join(self.base, 'real-a'), os.path.join(self.users, 'a'))
        path = os.path.join(self.users, 'a', 'b', 'f.txt')
        self.roots = [os.path.join(self.users, 'a', 'b'), self.users]
        self.assertEqual(agent._fm_chain(path), agent._FM_ERR_LINK)
        self.roots = [os.path.join(self.users, 'a', 'b')]
        self.assertIsNone(agent._fm_chain(path), 'the inner root alone starts below the link')

    def test_roots_are_matched_without_regard_to_case_and_the_names_keep_their_own(self):
        self.roots = [self.users.upper()]
        self.assertEqual(agent._fm_steps(os.path.join(self.users, 'bob', 'docs')),
                         [self.users.upper(), os.path.join(self.users, 'bob'), os.path.join(self.users, 'bob', 'docs')])

    def test_the_chain_does_not_resolve_anything(self):
        """The swap tests make their swap in realpath: a chain that called it would be blind to the swap it is there to see."""
        with mock.patch.object(os.path, 'realpath', side_effect=AssertionError('the chain resolved a path')):
            self.assertIsNone(agent._fm_chain(os.path.join(self.users, 'bob', 'docs', 'f.txt')))

    def test_the_folder_is_the_same_folder_by_its_volume_and_file_number(self):
        docs = os.path.join(self.users, 'bob', 'docs')
        before = agent._fm_ident(docs)
        self.assertEqual(before[2], False)
        self.assertIsNone(agent._fm_moved(docs, before))
        os.rename(docs, docs + '.gone')
        os.makedirs(docs)                       # a new folder of the same name: a different file number
        self.assertEqual(agent._fm_moved(docs, before), agent._FM_ERR_MOVED)
        self.assertIsNone(agent._fm_ident(os.path.join(self.users, 'bob', 'nothing')))

    def test_a_folder_that_became_a_link_is_not_the_folder_it_was(self):
        docs = os.path.join(self.users, 'bob', 'docs')
        before = agent._fm_ident(docs)
        os.rename(docs, docs + '.gone')
        os.symlink(os.path.join(self.base, 'elsewhere'), docs)
        self.assertEqual(agent._fm_moved(docs, before), agent._FM_ERR_LINK)

    def test_the_file_that_was_opened_is_the_file_at_the_name(self):
        target = os.path.join(self.users, 'bob', 'docs', 'f.txt')
        with open(target, 'rb') as fh:
            self.assertTrue(agent._fm_same_file(fh.fileno(), target))
            os.replace(self._other(), target)
            self.assertFalse(agent._fm_same_file(fh.fileno(), target), 'another file stands at the name now')

    def test_where_windows_does_not_say_which_file_it_is_a_link_check_is_what_is_left(self):
        target = os.path.join(self.users, 'bob', 'docs', 'f.txt')
        with open(target, 'rb') as fh:
            zero = types.SimpleNamespace(st_dev=0, st_ino=0, st_mode=stat.S_IFREG | 0o644)
            with mock.patch.object(os, 'fstat', lambda fd: zero):
                self.assertTrue(agent._fm_same_file(fh.fileno(), target), 'no identity on one side: not a reason to discard the read')
                os.replace(self._other(), target)
                self.assertTrue(agent._fm_same_file(fh.fileno(), target), 'nothing to compare: only a link is refused')
            os.remove(target)
            os.symlink(os.path.join(self.base, 'elsewhere'), target)
            with mock.patch.object(os, 'fstat', lambda fd: zero):
                self.assertFalse(agent._fm_same_file(fh.fileno(), target), 'a link is refused even then')

    def _other(self):
        p = os.path.join(self.users, 'bob', 'other.tmp')
        Path(p).write_text('another file')
        return p

    def test_the_paths_are_compared_by_their_text_without_case(self):
        self.assertTrue(agent._fm_same_path('/A/b/../C', '/a/c'))
        self.assertFalse(agent._fm_same_path('/a/c', '/a/d'))


# ══ Windows' spellings ═══════════════════════════════════════════════════════════════════════════════════════════════════════════════════════
class NtOs:
    """The agent's `os` as Windows has it for the code that reads a path: ntpath and the backslash. Everything else is this system's own."""
    path = ntpath
    sep = '\\'

    def __getattr__(self, name):
        return getattr(os, name)


class TestWindowsSpellings(unittest.TestCase):
    """The string work of the allowlist and the chain with real Windows paths, which a Linux run would not show: drive letters, backslashes, forward slashes, case,
    UNC roots and the two prefixes of a final path."""

    ROOTS = [r'C:\Users', r'C:\ProgramData', r'C:\inetpub', r'C:\Temp']

    def setUp(self):
        for p in (mock.patch.object(agent, 'os', NtOs()), mock.patch.object(agent, '_file_mgr_roots_win', lambda: list(self.ROOTS))):
            p.start()
            self.addCleanup(p.stop)

    def test_the_names_looked_at_with_a_drive_letter(self):
        self.assertEqual(agent._fm_steps(r'C:\Users\bob\docs\f.txt'), [r'C:\Users', r'C:\Users\bob', r'C:\Users\bob\docs', r'C:\Users\bob\docs\f.txt'])
        self.assertEqual(agent._fm_steps(r'C:\Users'), [r'C:\Users'])
        self.assertEqual(agent._fm_steps(r'C:\ProgramData\RemotePower'), [r'C:\ProgramData', r'C:\ProgramData\RemotePower'])

    def test_case_and_slashes_and_dots_do_not_change_what_is_looked_at(self):
        want = [r'C:\Users', r'C:\Users\bob', r'C:\Users\bob\x']
        self.assertEqual(agent._fm_steps('C:/Users/bob/x'), want)
        self.assertEqual(agent._fm_steps(r'C:\Users\bob\docs\..\x'), want)
        self.assertEqual(agent._fm_steps('C:\\Users\\bob\\x\\'), want)
        self.assertEqual(agent._fm_steps(r'c:\USERS\bob\x'), [r'C:\Users', r'c:\USERS\bob', r'c:\USERS\bob\x'], 'the root is the configured one, the names below it are as given')

    def test_a_path_that_leaves_by_dots_or_belongs_to_no_root_has_nothing_to_look_at(self):
        self.assertIsNone(agent._fm_steps(r'C:\Users\..\Windows\System32'))
        self.assertIsNone(agent._fm_steps(r'D:\Users\bob'))
        self.assertIsNone(agent._fm_steps(r'C:\Usersx\bob'), 'a name that only starts like the root is not below it')

    def test_a_unc_root(self):
        with mock.patch.object(agent, '_file_mgr_roots_win', lambda: [r'\\fileserver\share\data']):
            self.assertEqual(agent._fm_steps(r'\\fileserver\share\data\a\b'),
                             [r'\\fileserver\share\data', r'\\fileserver\share\data\a', r'\\fileserver\share\data\a\b'])
            self.assertIsNone(agent._fm_steps(r'\\fileserver\share\other\a'))

    def test_overlapping_roots_start_at_the_outer_one(self):
        with mock.patch.object(agent, '_file_mgr_roots_win', lambda: [r'C:\Users\bob\project', r'C:\Users']):
            self.assertEqual(agent._fm_steps(r'C:\Users\bob\project\src')[:3], [r'C:\Users', r'C:\Users\bob', r'C:\Users\bob\project'])

    def test_the_allowlist_and_the_deny_list_with_windows_paths(self):
        for path, want in ((r'C:\Users\bob\f.txt', True), (r'c:\users\bob\F.TXT', True), (r'C:\Users', True), (r'C:\ProgramData\app\x', True), (r'C:\Windows\System32', False),
                           (r'C:\windows', False), (r'C:\Program Files\WindowsApps\x', False), (r'C:\Usersx', False), (r'D:\Users\bob', False),
                           (r'\\?\C:\Users\bob', False), (r'C:\Users\..\Windows', False)):
            with self.subTest(path=path):
                self.assertEqual(agent._file_mgr_allowed_win(agent.os.path.normpath(path)), want)

    def test_the_answer_of_the_handle_in_windows_spellings(self):
        ask = agent._fm_where_error
        strip = agent._fm_strip_prefix
        self.assertIsNone(ask(strip(r'\\?\C:\Users\Bob\Docs\F.txt'), r'c:\users\bob\docs\f.txt'))
        self.assertIsNone(ask(strip(r'\\?\C:\Users\bob\docs\f.txt'), 'C:/Users/bob/docs/f.txt'))
        self.assertEqual(ask(strip(r'\\?\C:\Windows\System32\config\SAM'), r'C:\Users\bob\f'), agent._FM_ERR_ESCAPED)
        self.assertEqual(ask(strip(r'\\?\UNC\evil\share\f'), r'C:\Users\bob\f'), agent._FM_ERR_ESCAPED)
        self.assertEqual(ask(strip(r'\\?\Volume{0b6f3c9a-0000-0000-0000-100000000000}\Users\bob\f'), r'C:\Users\bob\f'), agent._FM_ERR_ESCAPED)
        self.assertEqual(ask(strip(r'\\?\C:\Users\alice\f'), r'C:\Users\bob\f'), agent._FM_ERR_ESCAPED)
        self.assertEqual(ask(None, r'C:\Users\bob\f'), agent._FM_ERR_WHERE)

    def test_the_paths_are_the_same_by_text_without_case(self):
        self.assertTrue(agent._fm_same_path(r'C:\Users\Bob\Docs', r'c:\users\bob\docs'))
        self.assertTrue(agent._fm_same_path('C:/Users/bob', r'C:\Users\bob'))
        self.assertTrue(agent._fm_same_path(r'C:\Users\bob\..\bob', r'C:\Users\bob'))
        self.assertFalse(agent._fm_same_path(r'C:\Users\bob', r'C:\Users\bob2'))
        self.assertFalse(agent._fm_same_path(r'C:\Users\BOBSMI~1\f', r'C:\Users\bobsmith\f'), 'a short name is another spelling and is refused')


# ══ the one Windows call ══════════════════════════════════════════════════════════════════════════════════════════════════════════════════
class FakeKernel32:
    """Enough of kernel32 for GetFinalPathNameByHandleW: it writes the text into the buffer the way Windows does, or answers the size that is needed."""

    def __init__(self, answers):
        self.answers = list(answers)            # one per call: the text, or an int (the value to return without writing: 0 is failure, more than the size is "too small")
        self.calls = []
        self.argtypes = None
        self.restype = None

    def __call__(self, handle, buf, size, flags):
        self.calls.append((handle, size, flags))
        answer = self.answers.pop(0) if self.answers else 0
        if isinstance(answer, int):
            return answer
        if len(answer) + 1 > size:
            return len(answer) + 1
        buf.value = answer
        return len(answer)


class TestTheWindowsCall(unittest.TestCase):

    def run_query(self, answers, handle=4242, fd=7, msvcrt_error=None):
        fake = FakeKernel32(answers)
        kernel32 = types.SimpleNamespace(GetFinalPathNameByHandleW=fake)

        def get_osfhandle(n):
            if msvcrt_error:
                raise msvcrt_error
            self.assertEqual(n, fd, 'the descriptor that was asked about is the one handed to msvcrt')
            return handle
        with mock.patch.dict(sys.modules, {'msvcrt': types.SimpleNamespace(get_osfhandle=get_osfhandle)}), \
                mock.patch.object(ctypes, 'WinDLL', lambda name, *a, **k: kernel32, create=True):
            return agent._fm_final_path(fd), fake

    def test_it_asks_for_the_path_of_the_handle_behind_the_descriptor_and_strips_the_prefix(self):
        got, fake = self.run_query([r'\\?\C:\Users\bob\docs\f.txt'])
        self.assertEqual(got, r'C:\Users\bob\docs\f.txt')
        self.assertEqual(len(fake.calls), 1)
        handle, size, flags = fake.calls[0]
        self.assertEqual((handle, flags), (4242, 0), 'the handle from msvcrt, and the flags for a drive-letter path with a normalized name')
        self.assertGreaterEqual(size, 260)

    def test_the_argument_types_are_the_documented_ones(self):
        """HANDLE, LPWSTR, DWORD, DWORD and a DWORD back: a wrong width or a wrong order is a crash or a silent wrong answer on a real host, and cannot be seen here
        in any other way."""
        _got, fake = self.run_query([r'\\?\C:\x'])
        self.assertEqual(fake.argtypes, [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32])
        self.assertIs(fake.restype, ctypes.c_uint32)

    def test_a_unc_path_loses_its_prefix_and_keeps_its_slashes(self):
        got, _fake = self.run_query([r'\\?\UNC\fileserver\share\docs\f.txt'])
        self.assertEqual(got, r'\\fileserver\share\docs\f.txt')

    def test_a_path_that_does_not_fit_the_first_buffer_is_asked_again_with_the_size_that_is_needed(self):
        long_path = '\\\\?\\C:\\' + '\\'.join(['d' * 100] * 12) + '\\f.txt'
        got, fake = self.run_query([long_path, long_path])
        self.assertEqual(got, long_path[4:])
        self.assertEqual(len(fake.calls), 2)
        self.assertGreater(fake.calls[1][1], fake.calls[0][1])
        self.assertEqual(fake.calls[1][1], len(long_path) + 1 + 1)

    def test_an_answer_of_zero_is_no_answer(self):
        self.assertIsNone(self.run_query([0])[0])

    def test_a_buffer_that_stays_too_small_ends_in_no_answer_and_does_not_loop(self):
        got, fake = self.run_query([5000, 6000, 7000])
        self.assertIsNone(got)
        self.assertEqual(len(fake.calls), 2)

    def test_a_failing_msvcrt_or_a_failing_call_is_no_answer(self):
        self.assertIsNone(self.run_query([r'\\?\C:\x'], msvcrt_error=OSError(9, 'bad descriptor'))[0])
        broken = types.SimpleNamespace(GetFinalPathNameByHandleW=mock.Mock(side_effect=OSError('boom')))
        with mock.patch.dict(sys.modules, {'msvcrt': types.SimpleNamespace(get_osfhandle=lambda n: 1)}), \
                mock.patch.object(ctypes, 'WinDLL', lambda name, *a, **k: broken, create=True):
            self.assertIsNone(agent._fm_final_path(3))

    def test_off_windows_there_is_no_answer_and_the_file_manager_refuses(self):
        """On a system with no msvcrt the wrapper says None, and everything that needs it refuses: the agent never goes on without it."""
        self.assertIsNone(agent._fm_final_path(0))
        base = os.path.realpath(tempfile.mkdtemp(prefix='rp-winfm-off-'))
        self.addCleanup(shutil.rmtree, base, True)
        Path(base, 'f.txt').write_text('hello')
        with mock.patch.object(agent, '_file_mgr_roots_win', lambda: [base]):
            res = agent._handle_file_op_win('files:read:' + enc(os.path.join(base, 'f.txt')))
            self.assertEqual(res['rc'], 1)
            self.assertNotIn('hello', res['output'])
            self.assertIn('could not confirm', json.loads(res['output'])['error'])

    def test_the_prefixes(self):
        for before, after in ((r'\\?\C:\Users\bob', r'C:\Users\bob'), (r'\\?\c:\x', r'c:\x'), (r'\\?\UNC\srv\share', r'\\srv\share'),
                              (r'\\?\unc\srv\share\a', r'\\srv\share\a'), (r'C:\Users\bob', r'C:\Users\bob'),
                              (r'\\?\Volume{0b6f}\x', r'\\?\Volume{0b6f}\x'), ('', ''), (r'\\?\C', r'\\?\C')):
            with self.subTest(before=before):
                self.assertEqual(agent._fm_strip_prefix(before), after)

    def test_what_the_system_says_is_judged_by_the_allowlist_and_the_deny_list(self):
        """Written with this system's own separator, since the allowlist splits on os.sep; the cases are the ones the Windows spellings would make."""
        with mock.patch.object(agent, '_file_mgr_roots_win', lambda: ['/srv/Users']), mock.patch.object(agent, '_FILE_MGR_DENY', ('/srv/users/bob/secrets',)):
            self.assertIsNone(agent._fm_where_error('/srv/Users/bob/docs/f.txt', '/srv/Users/bob/docs/f.txt'))
            self.assertIsNone(agent._fm_where_error('/srv/users/BOB/Docs/F.TXT', '/srv/Users/bob/docs/f.txt'), 'case is not a difference on Windows')
            self.assertEqual(agent._fm_where_error(None, '/srv/Users/x'), agent._FM_ERR_WHERE)
            self.assertEqual(agent._fm_where_error('', '/srv/Users/x'), agent._FM_ERR_WHERE)
            self.assertEqual(agent._fm_where_error('/windows/system32/config/SAM', '/srv/Users/bob/f'), agent._FM_ERR_ESCAPED)
            self.assertEqual(agent._fm_where_error('/srv/Users/alice/f', '/srv/Users/bob/f'), agent._FM_ERR_ESCAPED, 'inside the roots, and not where it was opened')
            self.assertEqual(agent._fm_where_error('/srv/Users/bob/secrets/k', '/srv/Users/bob/secrets/k'), agent._FM_ERR_ESCAPED, 'the deny list')
            self.assertEqual(agent._fm_where_error('/srv/Users/bob/f', '/srv/Users/bob/f/../g'), agent._FM_ERR_ESCAPED, 'a different name')


# ══ what the operations do with Windows' answers ═══════════════════════════════════════════════════════════════════════════════════════════
@unittest.skipUnless(sys.platform.startswith('linux'), 'the stand-in for the handle query reads /proc/self/fd')
class TestTheOperationsWithWindowsAnswers(unittest.TestCase):

    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp(prefix='rp-winfm-ops-'))
        self.addCleanup(shutil.rmtree, self.base, True)
        self.users = os.path.join(self.base, 'users')
        self.mine = os.path.join(self.users, 'bob', 'docs')
        self.data = os.path.join(self.base, 'agent-data')
        os.makedirs(self.mine)
        os.makedirs(self.data)
        Path(self.mine, 'secret.txt').write_text('bobs own note')
        for p in (mock.patch.dict(os.environ, {'RP_DATA_DIR': self.data}),
                  mock.patch.object(agent, '_file_mgr_roots_win', lambda: [self.users]),
                  mock.patch.object(agent, '_fm_final_path', lambda fd: os.readlink('/proc/self/fd/%d' % fd), create=True)):
            p.start()
            self.addCleanup(p.stop)

    def run_op(self, op, path, *extra, specs=None, patches=()):
        """The handler's answer with os.lstat answering as Windows does for the names in `specs` ({path: (attrs, tag[, mode])})."""
        real = os.lstat
        specs = {os.path.normpath(k): v for k, v in (specs or {}).items()}

        def lstat(p, *a, **k):
            st = real(p, *a, **k)
            spec = specs.get(os.path.normpath(os.fspath(p)))
            return FakeStat(st, *spec) if spec else st
        started = [mock.patch.object(os, 'lstat', lstat)] + list(patches)
        for p in started:
            p.start()
        try:
            res = agent._handle_file_op_win(':'.join(['files', op, enc(path)] + list(extra)))
        finally:
            for p in reversed(started):
                p.stop()
        return res, json.loads(res['output'])

    def test_a_listing_marks_a_junction_as_a_link(self):
        os.makedirs(os.path.join(self.mine, 'jct'))
        os.makedirs(os.path.join(self.mine, 'plain'))
        res, out = self.run_op('list', self.mine, specs={os.path.join(self.mine, 'jct'): (REPARSE | DIRECTORY, TAG_MOUNT_POINT)})
        self.assertEqual(res['rc'], 0, out)
        self.assertEqual({e['name']: e['type'] for e in out['entries']}, {'jct': 'link', 'plain': 'dir', 'secret.txt': 'file'})

    def test_a_listing_calls_a_placeholder_a_file(self):
        res, out = self.run_op('list', self.mine, specs={os.path.join(self.mine, 'secret.txt'): (REPARSE | 0x20, TAG_CLOUD)})
        self.assertEqual({e['name']: e['type'] for e in out['entries']}, {'secret.txt': 'file'})

    def recorders(self, calls):
        """Patchers for os.rmdir and os.remove that say which of them was called, and then do what the real one does."""
        real_rmdir, real_remove = os.rmdir, os.remove
        return (mock.patch.object(os, 'rmdir', lambda p, *a, **k: (calls.append(('rmdir', p)), real_rmdir(p, *a, **k))[1]),
                mock.patch.object(os, 'remove', lambda p, *a, **k: (calls.append(('remove', p)), real_remove(p, *a, **k))[1]))

    def test_a_delete_of_a_junction_is_an_rmdir_of_the_junction_and_nothing_else(self):
        os.makedirs(os.path.join(self.mine, 'jct'))
        calls = []
        res, out = self.run_op('delete', os.path.join(self.mine, 'jct'), specs={os.path.join(self.mine, 'jct'): (REPARSE | DIRECTORY, TAG_MOUNT_POINT)},
                               patches=self.recorders(calls))
        self.assertEqual(res['rc'], 0, out)
        self.assertEqual(calls, [('rmdir', os.path.join(self.mine, 'jct'))])

    def test_a_delete_of_a_link_to_a_file_is_a_remove(self):
        Path(self.mine, 'lnk').write_text('x')
        calls = []
        res, out = self.run_op('delete', os.path.join(self.mine, 'lnk'),
                               specs={os.path.join(self.mine, 'lnk'): (REPARSE, TAG_SYMLINK, stat.S_IFLNK | 0o777)}, patches=self.recorders(calls))
        self.assertEqual(res['rc'], 0, out)
        self.assertEqual(calls, [('remove', os.path.join(self.mine, 'lnk'))])

    def test_a_junction_on_the_way_refuses_a_read_a_write_and_a_mkdir(self):
        os.makedirs(os.path.join(self.mine, 'jct'))
        Path(self.mine, 'jct', 'f.txt').write_text('inside')
        specs = {os.path.join(self.mine, 'jct'): (REPARSE | DIRECTORY, TAG_MOUNT_POINT)}
        for op, name, extra in (('read', 'f.txt', ()), ('write', 'new.txt', (enc('x'),)), ('mkdir', 'sub', ()), ('list', '', ())):
            with self.subTest(op=op):
                res, out = self.run_op(op, os.path.join(self.mine, 'jct', name) if name else os.path.join(self.mine, 'jct'), *extra, specs=specs)
                self.assertEqual(res['rc'], 1, out)
                self.assertIn(LINK_SENTENCE, out['error'])
                self.assertNotIn('inside', json.dumps(out))
        self.assertEqual(os.listdir(os.path.join(self.mine, 'jct')), ['f.txt'])

    def test_a_file_that_only_carries_the_reparse_attribute_is_refused_too(self):
        res, out = self.run_op('read', os.path.join(self.mine, 'secret.txt'), specs={os.path.join(self.mine, 'secret.txt'): (0x400,)})
        self.assertEqual(res['rc'], 1, out)
        self.assertIn(LINK_SENTENCE, out['error'])

    def test_a_placeholder_is_read_like_any_file(self):
        res, out = self.run_op('read', os.path.join(self.mine, 'secret.txt'), specs={os.path.join(self.mine, 'secret.txt'): (REPARSE | 0x20, TAG_CLOUD)})
        self.assertEqual((res['rc'], out['content']), (0, 'bobs own note'))

    def test_an_alias_above_the_root_is_refused_even_when_its_target_is_a_root_too(self):
        """A link above the root is the administrator's, and realpath follows it. Where the target is a root as well the old code let the path through; the answer
        has to be the path that was asked for, so it is refused, and the administrator names the real folder in file-roots."""
        real_base = os.path.join(self.base, 'real-base')
        os.makedirs(os.path.join(real_base, 'users', 'bob'))
        Path(real_base, 'users', 'bob', 'f.txt').write_text('via the alias')
        os.symlink(real_base, os.path.join(self.base, 'alias-base'))
        roots = [os.path.join(self.base, 'alias-base', 'users'), os.path.join(real_base, 'users')]
        with mock.patch.object(agent, '_file_mgr_roots_win', lambda: roots):
            res, out = self.run_op('read', os.path.join(self.base, 'alias-base', 'users', 'bob', 'f.txt'))
            self.assertEqual(res['rc'], 1, out)
            self.assertIn(LINK_SENTENCE, out['error'])
            self.assertNotIn('via the alias', json.dumps(out))
            res, out = self.run_op('read', os.path.join(real_base, 'users', 'bob', 'f.txt'))
            self.assertEqual((res['rc'], out['content']), (0, 'via the alias'), 'the real folder is the way in')

    def test_an_alias_above_the_root_that_leaves_the_roots_keeps_its_old_sentence(self):
        outside = os.path.join(self.base, 'outside-up')
        os.makedirs(os.path.join(outside, 'users'))
        os.symlink(outside, os.path.join(self.base, 'up'))
        with mock.patch.object(agent, '_file_mgr_roots_win', lambda: [os.path.join(self.base, 'up', 'users')]):
            res, out = self.run_op('list', os.path.join(self.base, 'up', 'users'))
            self.assertEqual((res['rc'], out), (1, {'error': 'resolved path escapes the allowlisted roots'}))

    def test_a_root_that_is_a_link_is_refused_and_a_listing_of_it_shows_nothing(self):
        """The case the old code also refused (realpath left the roots), now refused first, with the sentence that says why."""
        outside = os.path.join(self.base, 'outside')
        os.makedirs(outside)
        Path(outside, 'secret.txt').write_text('outside')
        os.symlink(outside, os.path.join(self.base, 'users-alias'))
        with mock.patch.object(agent, '_file_mgr_roots_win', lambda: [os.path.join(self.base, 'users-alias')]):
            res, out = self.run_op('list', os.path.join(self.base, 'users-alias'))
            self.assertEqual(res['rc'], 1, out)
            self.assertIn(LINK_SENTENCE, out['error'])
            self.assertNotIn('secret.txt', json.dumps(out))

    def test_the_agent_log_keeps_a_refusal_that_looks_like_a_person_at_work(self):
        outside = os.path.join(self.base, 'outside')
        os.makedirs(outside)
        Path(outside, 'secret.txt').write_text('not for the operator')
        real = os.path.realpath
        state = {}

        def realpath(p, *a, **k):
            out = real(p, *a, **k)
            if not state:
                state['swapped'] = True
                os.rename(self.mine, self.mine + '.gone')
                os.symlink(outside, self.mine)
            return out
        with self.assertLogs('remotepower-win', level='WARNING') as seen:
            res, out = self.run_op('read', os.path.join(self.mine, 'secret.txt'), patches=(mock.patch.object(os.path, 'realpath', realpath),
                                                                                          mock.patch.object(agent, '_fm_chain', lambda *a, **k: None)))
        self.assertEqual(res['rc'], 1, out)
        self.assertNotIn('not for the operator', json.dumps(out))
        self.assertTrue(any('file manager' in line for line in seen.output), seen.output)

    # ── the writes ─────────────────────────────────────────────────────────────────────────────────────────────────
    def test_the_temporary_name_is_random_and_the_file_is_opened_for_exclusive_creation(self):
        seen = []
        real_open = open

        def fake_open(path, mode='r', *a, **k):
            seen.append((os.fspath(path), mode))
            return real_open(path, mode, *a, **k)
        with mock.patch.object(agent, 'open', fake_open, create=True):
            self.run_op('write', os.path.join(self.mine, 'conf'), enc('one'))
            self.run_op('write', os.path.join(self.mine, 'conf'), enc('two'))
        self.assertEqual([m for _p, m in seen], ['xb', 'xb'])
        for path, _m in seen:
            self.assertRegex(path, re.escape(os.path.join(self.mine, 'conf')) + r'\.rp-tmp-[0-9a-f]{16}$')
        self.assertNotEqual(seen[0][0], seen[1][0], 'the name is the same every time')
        self.assertEqual(Path(self.mine, 'conf').read_text(), 'two')

    def test_an_upload_that_may_not_overwrite_renames_and_one_that_may_replaces(self):
        calls = []
        real_rename, real_replace = os.rename, os.replace
        patches = (mock.patch.object(os, 'rename', lambda a, b: (calls.append('rename'), real_rename(a, b))[1]),
                   mock.patch.object(os, 'replace', lambda a, b: (calls.append('replace'), real_replace(a, b))[1]))
        self.run_op('upload', os.path.join(self.mine, 'a.bin'), enc('x'), '0', patches=patches)
        self.run_op('upload', os.path.join(self.mine, 'a.bin'), enc('y'), '1', patches=patches)
        self.run_op('write', os.path.join(self.mine, 'a.bin'), enc('z'), patches=patches)
        self.assertEqual(calls, ['rename', 'replace', 'replace'])

    def test_a_name_that_appeared_between_the_look_and_the_rename_is_not_overwritten(self):
        """Windows' rename refuses a name that is there; the look for a taken name cannot be the only guard, since the name may appear after it."""
        target = os.path.join(self.mine, 'a.bin')

        def rename(a, b):
            Path(b).write_text('appeared meanwhile')
            raise FileExistsError(17, 'exists', b)
        res, out = self.run_op('upload', target, enc('mine'), '0', patches=(mock.patch.object(os, 'rename', rename),))
        self.assertEqual((res['rc'], out), (1, {'error': 'file exists (overwrite not permitted)'}))
        self.assertEqual(Path(target).read_text(), 'appeared meanwhile')
        self.assertEqual([n for n in os.listdir(self.mine) if '.rp-tmp' in n], [], 'the temporary file was left behind')

    def test_a_replace_that_fails_takes_the_temporary_file_away_and_says_what_the_system_said(self):
        def replace(a, b):
            raise PermissionError(13, 'Access is denied', b)
        res, out = self.run_op('write', os.path.join(self.mine, 'secret.txt'), enc('x'), patches=(mock.patch.object(os, 'replace', replace),))
        self.assertEqual(res['rc'], 1)
        self.assertIn('Access is denied', out['error'])
        self.assertEqual([n for n in os.listdir(self.mine) if '.rp-tmp' in n], [])
        self.assertEqual(Path(self.mine, 'secret.txt').read_text(), 'bobs own note')

    def test_the_command_may_be_nothing_like_a_command_and_the_answer_is_still_an_answer(self):
        for cmd in ('files:', 'files:read', 'files:read:!!!', 'files:write:' + enc(os.path.join(self.mine, 'x')) + ':a', 'files:upload:' + enc(self.mine) + ':%%%:1'):
            with self.subTest(cmd=cmd[:40]):
                res = agent._handle_file_op_win(cmd)
                self.assertEqual(res['rc'], 1)
                self.assertIn('error', json.loads(res['output']))


# ══ the rule, applied everywhere ═════════════════════════════════════════════════════════════════════════════════════════════════════════
def called_names(func):
    """{the dotted name of each call} in a function, nested functions included."""
    found = set()
    for node in ast.walk(func):
        if isinstance(node, ast.Call):
            f, parts = node.func, []
            while isinstance(f, ast.Attribute):
                parts.append(f.attr)
                f = f.value
            if isinstance(f, ast.Name):
                found.add('.'.join([f.id] + parts[::-1]))
    return found


ACTING = {'open', 'os.open', 'os.replace', 'os.rename', 'os.remove', 'os.unlink', 'os.rmdir', 'os.makedirs', 'os.mkdir', 'os.listdir', 'os.scandir', 'os.symlink',
          'os.link', 'os.chmod', 'os.truncate', 'os.utime', 'shutil.rmtree', 'shutil.copy', 'shutil.copyfile', 'shutil.move', 'subprocess.run', 'subprocess.Popen',
          '_open_regular', 'Path'}


def file_manager_functions(source):
    tree = ast.parse(source)
    return {n.name: n for n in tree.body if isinstance(n, ast.FunctionDef) and (n.name == '_handle_file_op_win' or n.name.startswith('_fm_'))}


class TestTheRuleIsAppliedEverywhere(unittest.TestCase):
    """Enumerate, do not spot-check: every call that acts on a path inside the file manager, by syntax tree, and what each of those functions does before it acts."""

    # the function: (the acting calls it may make, what it has to call as well)
    EXPECTED = {
        '_fm_list': ({'os.listdir'}, {'_fm_chain', '_fm_ident', '_fm_moved'}),
        '_fm_read': ({'_open_regular'}, {'_fm_chain', '_fm_final_path', '_fm_where_error', '_fm_same_file'}),
        '_fm_put': ({'open', 'os.replace', 'os.rename'}, {'_fm_chain', '_fm_ident', '_fm_final_path', '_fm_where_error', '_fm_moved', '_fm_drop_tmp'}),
        '_fm_mkdir': ({'os.makedirs'}, {'_fm_chain', '_fm_ident', '_fm_moved'}),
        '_fm_delete': ({'os.rmdir', 'os.remove'}, {'_fm_chain', '_fm_ident', '_fm_moved'}),
        '_fm_drop_tmp': ({'os.unlink'}, {'_fm_moved'}),
        '_handle_file_op_win': (set(), {'_fm_chain', '_fm_list', '_fm_read', '_fm_put', '_fm_mkdir', '_fm_delete', '_fm_same_path'}),
    }

    @classmethod
    def setUpClass(cls):
        cls.funcs = file_manager_functions(AGENT.read_text(encoding='utf-8'))

    def test_the_scan_found_what_it_exists_to_police(self):
        self.assertGreaterEqual(len(self.funcs), 15, sorted(self.funcs))
        for name in self.EXPECTED:
            self.assertIn(name, self.funcs)

    def test_every_call_that_acts_on_a_path_is_listed(self):
        found = {name: called_names(fn) & ACTING for name, fn in self.funcs.items()}
        listed = {name: ACTING_CALLS for name, (ACTING_CALLS, _need) in self.EXPECTED.items()}
        for name, calls in found.items():
            self.assertEqual(calls, listed.get(name, set()), f'{name}: a call that acts on a path is not in the list (or one in the list is gone)')

    def test_each_function_that_acts_looks_before_it_acts(self):
        for name, (_acting, need) in self.EXPECTED.items():
            self.assertEqual(need - called_names(self.funcs[name]), set(), f'{name} does not make the calls the rule needs')

    def test_the_only_call_that_makes_a_file_asks_for_exclusive_creation(self):
        opens = [n for n in ast.walk(self.funcs['_fm_put']) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == 'open']
        self.assertEqual(len(opens), 1)
        self.assertEqual([a.value for a in opens[0].args[1:2] if isinstance(a, ast.Constant)], ['xb'])

    def test_the_fixed_temporary_name_is_gone(self):
        src = AGENT.read_text(encoding='utf-8')
        body = '\n'.join(ast.get_source_segment(src, fn) for fn in self.funcs.values())
        self.assertNotRegex(body, r"""['"]\.rp-tmp['"]""")
        self.assertIn('_FM_TMP', body)

    def test_the_handler_keeps_its_wire_format(self):
        """The parts of the command, the 256 KiB cap and the 512 KiB write cap are what the server and the browser rely on."""
        src = AGENT.read_text(encoding='utf-8')
        body = ast.get_source_segment(src, self.funcs['_handle_file_op_win'])
        self.assertIn("cmd.split(':', 4)", body)
        self.assertIn('len(bits) > 4', body)
        self.assertEqual((agent.FILE_MGR_MAX_READ, agent.FILE_MGR_MAX_WRITE), (256 * 1024, 512 * 1024))

    def test_the_scan_can_fail(self):
        bad = file_manager_functions('def _fm_new(p):\n    os.remove(p)\n\n\ndef _other():\n    os.remove("x")\n')
        self.assertEqual(sorted(bad), ['_fm_new'])
        self.assertEqual(called_names(bad['_fm_new']) & ACTING, {'os.remove'})
        self.assertNotIn('_fm_chain', called_names(bad['_fm_new']))

    def test_the_helpers_are_not_in_the_macos_agent_which_has_no_file_manager(self):
        mac = (ROOT / 'client' / 'remotepower-agent-mac.py').read_text(encoding='utf-8')
        self.assertNotIn('_fm_chain', mac)
        self.assertNotIn('_handle_file_op', mac)


if __name__ == '__main__':
    unittest.main()
