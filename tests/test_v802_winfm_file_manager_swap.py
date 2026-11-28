#!/usr/bin/env python3
"""8.0.2 Windows agent review: the file manager acts where it checked, even when a user swaps a folder for a junction in between.

`_handle_file_op_win` runs as SYSTEM. It resolved the path with realpath, checked the answer against the allowlisted roots and then opened the RESOLVED
STRING. Windows resolves a string again at every open, and a standard user who owns a folder on the way (their own profile, a folder under ProgramData that
the installer gave them) can replace that folder by a junction (no privilege is needed to make one) between the check and the open. The read, the list,
the write, the upload, the delete and the mkdir then all followed the junction as SYSTEM to wherever the user chose. The Linux agent had the same shape
(tests/test_v802_pentest_agents_file_manager_swap.py); Windows has no dir_fd and no O_NOFOLLOW in Python, so the closing is a different one:

  * a link, a junction or a mount point anywhere below the allowlisted root is refused (lstat of each component);
  * once a file is open the agent asks Windows where the handle really is (GetFinalPathNameByHandleW) and refuses unless that is the path it opened;
  * a write goes to a temporary file with a random name that is created exclusively, is checked before a byte goes in and again before it replaces
    the target;
  * mkdir and delete have no handle to ask: they look at the path before and after and say so when a folder on the way changed.

A real race cannot be run to order, so these tests make the swap happen at the one place that matters: right after realpath has answered inside the handler
(the fault the old code could not survive), and, for the layers that stand behind the first one, at the later places each layer exists for. Each layer is
shown alone by blinding the ones in front of it. A symbolic link stands in for a junction (the code tests S_ISLNK and the reparse attribute, and the
attribute is fed through a fake lstat answer in tests/test_v802_winfm_helpers.py), and the answer of GetFinalPathNameByHandleW is stood in for by where
the kernel says a descriptor is (/proc/self/fd), which is the same fact. The Windows call itself was NOT run on a real host.

Set RP_TEST_AGENT_WIN to a copy of the agent from before the change to see the guards fail on the old code.
"""
import base64
import importlib.util
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
AGENT = Path(os.environ.get('RP_TEST_AGENT_WIN') or ROOT / 'client' / 'remotepower-agent-win.py')
_spec = importlib.util.spec_from_file_location('agent_win_file_manager_swap', AGENT)
agent = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(agent)

LINUX = sys.platform.startswith('linux')
PROTECTED = {'victim.txt': 'protected content', 'secret.txt': 'protected secret'}
LINK_SENTENCE = 'link or junction on the way to this path'      # what the look at the path says; the question to the handle has a sentence of its own


def enc(text):
    return base64.urlsafe_b64encode(text.encode()).decode()


def enc_bytes(data):
    return base64.urlsafe_b64encode(data).decode()


def where_is(fd):
    """The stand-in for GetFinalPathNameByHandleW: where the kernel says this descriptor is."""
    return os.readlink('/proc/self/fd/%d' % fd)


def noop(*_a, **_k):
    return None


@unittest.skipUnless(LINUX, 'the stand-in for the handle query reads /proc/self/fd')
class Harness(unittest.TestCase):
    """The folders, the patches and `run`, shared by every test below."""

    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp(prefix='rp-winfm-'))
        self.addCleanup(shutil.rmtree, self.base, True)
        self.users = os.path.join(self.base, 'users')               # the allowlisted root (stands for C:\Users)
        self.mine = os.path.join(self.users, 'bob', 'docs')         # a folder a standard user owns
        self.alice = os.path.join(self.users, 'alice', 'docs')      # another folder inside the roots
        self.elsewhere = os.path.join(self.base, 'protected')       # outside the roots (stands for C:\Windows\System32\config or an administrator's profile)
        self.data = os.path.join(self.base, 'agent-data')           # RP_DATA_DIR: no audit-mode marker in it
        for d in (self.mine, self.alice, self.elsewhere, self.data):
            os.makedirs(d)
        for name, text in PROTECTED.items():
            Path(self.elsewhere, name).write_text(text)
        Path(self.mine, 'victim.txt').write_text('bobs own file')
        Path(self.mine, 'secret.txt').write_text('bobs own note')
        Path(self.alice, 'private.txt').write_text('alices own file')
        for p in (mock.patch.dict(os.environ, {'RP_DATA_DIR': self.data}),
                  mock.patch.object(agent, '_file_mgr_roots_win', lambda: [self.users]),
                  mock.patch.object(agent, '_fm_final_path', where_is, create=True)):
            p.start()
            self.addCleanup(p.stop)

    # ── plumbing ───────────────────────────────────────────────────────────────────────────────────────────────────
    def run_op(self, op, path, *extra, patches=()):
        """The answer of the handler: (the result dict, the parsed output). `patches` are mock patchers that are active during the call."""
        cmd = ':'.join(['files', op, enc(path)] + list(extra))
        for p in patches:
            p.start()
        try:
            res = agent._handle_file_op_win(cmd)
        finally:
            for p in reversed(patches):
                p.stop()
        return res, json.loads(res['output'])

    def swap(self, folder=None, target=None):
        """What the user does: the folder is renamed away and a link with its name stands in its place, to a folder outside the roots."""
        folder = folder or self.mine
        os.rename(folder, folder + '.gone')
        os.symlink(target or self.elsewhere, folder)

    def swap_after_realpath(self, state, folder=None, target=None):
        """A patcher for os.path.realpath: the first time the handler resolves a path the swap is done right after the answer is known, which is the
        gap the old code left between the check and the open."""
        real = os.path.realpath

        def realpath(p, *a, **k):
            out = real(p, *a, **k)
            if not state.get('swapped'):
                state['swapped'] = True
                self.swap(folder, target)
            return out
        return mock.patch.object(os.path, 'realpath', realpath)

    def swapped(self, op, path, *extra, folder=None, target=None, patches=()):
        state = {}
        res, out = self.run_op(op, path, *extra, patches=(self.swap_after_realpath(state, folder, target),) + tuple(patches))
        self.assertTrue(state.get('swapped'), 'the test did not make the swap it is about')
        return res, out

    def make_mirror(self):
        """A folder outside the roots that has the same tree as the root, so that a swap of the ROOT leads somewhere the operation could succeed."""
        mirror = os.path.join(self.base, 'mirror')
        os.makedirs(os.path.join(mirror, 'bob', 'docs'))
        Path(mirror, 'bob', 'docs', 'secret.txt').write_text('mirror secret')
        Path(mirror, 'bob', 'docs', 'victim.txt').write_text('mirror victim')
        return mirror

    def blind(self, *names):
        """Patchers that blind the layers named: each answers 'nothing wrong' (`_fm_chain`, `_fm_ident`), so the layer behind them is the one that works."""
        return tuple(mock.patch.object(agent, n, noop, create=True) for n in names)

    def assertProtectedIsUntouched(self, msg=None):
        self.assertEqual(sorted(os.listdir(self.elsewhere)), sorted(PROTECTED), msg or 'a file was made or removed outside the roots')
        for name, text in PROTECTED.items():
            self.assertEqual(Path(self.elsewhere, name).read_text(), text, f'{name} outside the roots was changed')

    def leftovers(self):
        """Every temporary file the agent made anywhere under the test folder."""
        return sorted(p for p in (os.path.join(d, n) for d, _s, files in os.walk(self.base) for n in files) if '.rp-tmp' in p)


# ══ the controls: with nothing swapped every operation does what it was asked, and the answers are the ones the server reads ══════════
class TestTheControlsDoNotSwap(Harness):

    def test_a_write_lands_in_the_folder_asked_for_and_the_answer_is_unchanged(self):
        res, out = self.run_op('write', os.path.join(self.mine, 'authorized_keys'), enc('ssh-ed25519 AAAA bob\n'))
        self.assertEqual(res['rc'], 0, out)
        self.assertEqual(out, {'path': os.path.join(self.mine, 'authorized_keys'), 'written': len('ssh-ed25519 AAAA bob\n')})
        self.assertEqual(Path(self.mine, 'authorized_keys').read_text(), 'ssh-ed25519 AAAA bob\n')
        self.assertProtectedIsUntouched()
        self.assertEqual(self.leftovers(), [], 'the temporary file was not taken away')

    def test_a_write_replaces_an_existing_file(self):
        res, out = self.run_op('write', os.path.join(self.mine, 'victim.txt'), enc('new text'))
        self.assertEqual((res['rc'], out.get('written')), (0, 8), out)
        self.assertEqual(Path(self.mine, 'victim.txt').read_text(), 'new text')
        self.assertEqual(self.leftovers(), [])

    def test_an_upload_keeps_the_overwrite_flag_and_the_answer(self):
        target = os.path.join(self.mine, 'f.bin')
        res, out = self.run_op('upload', target, enc_bytes(b'bytes\x00\xff'), '0')
        self.assertEqual((res['rc'], out), (0, {'path': target, 'uploaded': 7}))
        res, out = self.run_op('upload', target, enc_bytes(b'again'), '0')
        self.assertEqual((res['rc'], out), (1, {'error': 'file exists (overwrite not permitted)'}))
        self.assertEqual(Path(target).read_bytes(), b'bytes\x00\xff', 'an upload that may not overwrite changed the file')
        res, out = self.run_op('upload', target, enc_bytes(b'again'), '1')
        self.assertEqual((res['rc'], out.get('uploaded')), (0, 5), out)
        self.assertEqual(Path(target).read_bytes(), b'again')
        self.assertEqual(self.leftovers(), [])

    def test_a_read_returns_the_text_and_the_size(self):
        res, out = self.run_op('read', os.path.join(self.mine, 'secret.txt'))
        self.assertEqual(res['rc'], 0, out)
        self.assertEqual(out, {'path': os.path.join(self.mine, 'secret.txt'), 'binary': False, 'truncated': False,
                               'size': len('bobs own note'), 'content': 'bobs own note'})

    def test_a_read_is_capped_at_256_kib_and_says_so(self):
        Path(self.mine, 'big.log').write_bytes(b'a' * (256 * 1024 + 100))
        res, out = self.run_op('read', os.path.join(self.mine, 'big.log'))
        self.assertEqual(res['rc'], 0, out)
        self.assertTrue(out['truncated'])
        self.assertEqual((len(out['content']), out['size']), (256 * 1024, 256 * 1024 + 100))

    def test_a_binary_read_carries_the_bytes_in_base64(self):
        Path(self.mine, 'x.bin').write_bytes(b'\xff\xfe\x00\x01')
        res, out = self.run_op('read', os.path.join(self.mine, 'x.bin'))
        self.assertEqual(res['rc'], 0, out)
        self.assertTrue(out['binary'])
        self.assertEqual(base64.b64decode(out['content_b64']), b'\xff\xfe\x00\x01')

    def test_a_list_gives_name_type_size_mtime_and_mode(self):
        os.makedirs(os.path.join(self.mine, 'sub'))
        res, out = self.run_op('list', self.mine)
        self.assertEqual(res['rc'], 0, out)
        self.assertEqual(out['path'], self.mine)
        by_name = {e['name']: e for e in out['entries']}
        self.assertEqual(sorted(by_name), ['secret.txt', 'sub', 'victim.txt'])
        self.assertEqual(by_name['sub']['type'], 'dir')
        self.assertEqual(by_name['secret.txt'], {'name': 'secret.txt', 'type': 'file', 'size': len('bobs own note'),
                                                 'mtime': by_name['secret.txt']['mtime'], 'mode': ''})

    def test_a_mkdir_makes_the_missing_folders_and_a_delete_removes_one_name(self):
        res, out = self.run_op('mkdir', os.path.join(self.mine, 'new', 'deep'))
        self.assertEqual((res['rc'], out), (0, {'path': os.path.join(self.mine, 'new', 'deep'), 'created': True}))
        self.assertTrue(os.path.isdir(os.path.join(self.mine, 'new', 'deep')))
        res, out = self.run_op('mkdir', os.path.join(self.mine, 'new', 'deep'))
        self.assertEqual(res['rc'], 0, 'mkdir of a folder that is there is not an error')
        res, out = self.run_op('delete', os.path.join(self.mine, 'new', 'deep'))
        self.assertEqual((res['rc'], out), (0, {'path': os.path.join(self.mine, 'new', 'deep'), 'deleted': True}))
        self.assertFalse(os.path.exists(os.path.join(self.mine, 'new', 'deep')))
        self.assertTrue(os.path.exists(os.path.join(self.mine, 'new')))
        res, out = self.run_op('delete', os.path.join(self.mine, 'victim.txt'))
        self.assertEqual(res['rc'], 0, out)
        self.assertFalse(os.path.exists(os.path.join(self.mine, 'victim.txt')))

    def test_a_delete_of_a_folder_that_is_not_empty_still_fails(self):
        res, out = self.run_op('delete', self.mine)
        self.assertEqual(res['rc'], 1)
        self.assertTrue(os.path.isdir(self.mine))

    def test_an_unknown_operation_is_an_error(self):
        res, out = self.run_op('frobnicate', os.path.join(self.mine, 'x'))
        self.assertEqual((res['rc'], out), (1, {'error': 'unknown file op: frobnicate'}))

    def test_every_change_is_still_refused_in_audit_mode_and_a_read_is_not(self):
        Path(self.data, 'audit-mode').write_text('')
        for op, extra in (('write', (enc('x'),)), ('upload', (enc_bytes(b'x'), '1')), ('mkdir', ()), ('delete', ())):
            with self.subTest(op=op):
                res, out = self.run_op(op, os.path.join(self.mine, 'victim.txt' if op != 'mkdir' else 'newdir'), *extra)
                self.assertEqual((res['rc'], out), (126, {'error': 'agent is in audit (read-only) mode'}))
        self.assertEqual(Path(self.mine, 'victim.txt').read_text(), 'bobs own file')
        res, out = self.run_op('read', os.path.join(self.mine, 'victim.txt'))
        self.assertEqual((res['rc'], out['content']), (0, 'bobs own file'))

    def test_a_path_outside_the_roots_is_refused_before_anything_else(self):
        for op in ('read', 'list', 'write', 'delete'):
            res, out = self.run_op(op, os.path.join(self.elsewhere, 'victim.txt'), enc('x'))
            self.assertEqual((res['rc'], out), (1, {'error': 'path is outside the allowlisted roots'}), op)
        self.assertProtectedIsUntouched()

    def test_a_write_over_a_folder_fails_and_leaves_no_temporary_file(self):
        os.makedirs(os.path.join(self.mine, 'a-folder'))
        res, out = self.run_op('write', os.path.join(self.mine, 'a-folder'), enc('x'))
        self.assertEqual(res['rc'], 1, out)
        self.assertEqual(self.leftovers(), [], 'a failed write left its temporary file behind')


# ══ links that are there from the start ═══════════════════════════════════════════════════════════════════════════════════════════════
class TestALinkBelowTheRootIsRefused(Harness):

    def refused(self, res, out):
        self.assertEqual(res['rc'], 1, out)
        self.assertIn(LINK_SENTENCE, out.get('error', ''), out)

    def test_every_operation_refuses_a_link_to_a_folder_inside_the_roots(self):
        """A link to another allowed folder was followed by the old code, as long as its target was inside the roots. A junction below the root is refused now."""
        os.symlink(self.alice, os.path.join(self.users, 'bob', 'to-alice'))
        link = os.path.join(self.users, 'bob', 'to-alice')
        for op, name, extra in (('list', '', ()), ('read', 'private.txt', ()), ('write', 'new.txt', (enc('x'),)),
                                ('upload', 'new.bin', (enc_bytes(b'x'), '0')), ('mkdir', 'sub', ()), ('delete', 'private.txt', ())):
            with self.subTest(op=op):
                res, out = self.run_op(op, os.path.join(link, name) if name else link, *extra)
                self.refused(res, out)
        self.assertEqual(sorted(os.listdir(self.alice)), ['private.txt'], 'something was made or removed through the link')
        self.assertEqual(Path(self.alice, 'private.txt').read_text(), 'alices own file')

    def test_a_link_deeper_in_the_path_is_refused_as_well(self):
        os.makedirs(os.path.join(self.mine, 'a', 'b'))
        os.rename(os.path.join(self.mine, 'a'), os.path.join(self.mine, 'a.gone'))
        os.symlink(self.alice, os.path.join(self.mine, 'a'))
        res, out = self.run_op('write', os.path.join(self.mine, 'a', 'x.txt'), enc('data'))
        self.refused(res, out)
        self.assertEqual(os.listdir(self.alice), ['private.txt'])

    def test_a_link_to_a_folder_outside_the_roots_is_refused_too(self):
        os.symlink(self.elsewhere, os.path.join(self.mine, 'out'))
        for op, extra in (('read', ()), ('write', (enc('x'),)), ('delete', ())):
            with self.subTest(op=op):
                res, out = self.run_op(op, os.path.join(self.mine, 'out', 'secret.txt'), *extra)
                self.assertEqual(res['rc'], 1, out)
                self.assertNotIn('protected', json.dumps(out))
        self.assertProtectedIsUntouched()

    def test_a_file_that_is_a_link_is_not_read_or_written(self):
        os.symlink(os.path.join(self.alice, 'private.txt'), os.path.join(self.mine, 'peek'))
        res, out = self.run_op('read', os.path.join(self.mine, 'peek'))
        self.refused(res, out)
        res, out = self.run_op('write', os.path.join(self.mine, 'peek'), enc('over'))
        self.refused(res, out)
        self.assertEqual(Path(self.alice, 'private.txt').read_text(), 'alices own file')
        self.assertTrue(os.path.islink(os.path.join(self.mine, 'peek')), 'the write replaced a link it should have refused')

    def test_a_listing_marks_a_link_as_a_link(self):
        os.symlink(self.alice, os.path.join(self.mine, 'aa-folder-link'))
        os.symlink(os.path.join(self.alice, 'private.txt'), os.path.join(self.mine, 'bb-file-link'))
        res, out = self.run_op('list', self.mine)
        self.assertEqual(res['rc'], 0, out)
        types = {e['name']: e['type'] for e in out['entries']}
        self.assertEqual((types['aa-folder-link'], types['bb-file-link']), ('link', 'link'))

    def test_a_delete_removes_a_link_and_never_what_it_points_at(self):
        link = os.path.join(self.mine, 'peek')
        os.symlink(os.path.join(self.alice, 'private.txt'), link)
        res, out = self.run_op('delete', link)
        self.assertEqual(res['rc'], 0, out)
        self.assertFalse(os.path.lexists(link), 'the link is still there')
        self.assertEqual(Path(self.alice, 'private.txt').read_text(), 'alices own file', 'the delete followed the link and removed its target')

    def test_a_delete_of_a_link_to_a_folder_removes_the_link_only(self):
        link = os.path.join(self.mine, 'to-alice')
        os.symlink(self.alice, link)
        res, out = self.run_op('delete', link)
        self.assertEqual(res['rc'], 0, out)
        self.assertFalse(os.path.lexists(link))
        self.assertEqual(os.listdir(self.alice), ['private.txt'])

    def test_a_delete_of_a_link_whose_target_is_outside_the_roots_removes_the_link(self):
        link = os.path.join(self.mine, 'out')
        os.symlink(os.path.join(self.elsewhere, 'victim.txt'), link)
        res, out = self.run_op('delete', link)
        self.assertEqual(res['rc'], 0, out)
        self.assertFalse(os.path.lexists(link))
        self.assertProtectedIsUntouched()

    def test_an_upload_that_may_not_overwrite_counts_a_dangling_link_as_taken(self):
        link = os.path.join(self.mine, 'taken')
        os.symlink(os.path.join(self.elsewhere, 'not-there-yet'), link)
        res, out = self.run_op('upload', link, enc_bytes(b'planted'), '0')
        self.assertEqual((res['rc'], out), (1, {'error': 'file exists (overwrite not permitted)'}))
        self.assertTrue(os.path.islink(link), 'the upload replaced a name that was taken')
        self.assertProtectedIsUntouched()

    def test_an_upload_with_overwrite_does_not_replace_a_link(self):
        link = os.path.join(self.mine, 'taken')
        os.symlink(os.path.join(self.alice, 'private.txt'), link)
        res, out = self.run_op('upload', link, enc_bytes(b'planted'), '1')
        self.refused(res, out)
        self.assertEqual(Path(self.alice, 'private.txt').read_text(), 'alices own file')

    def test_a_planted_temporary_name_is_not_followed_and_does_not_block_the_write(self):
        """The old code opened `<name>.rp-tmp` with 'wb': a link planted there carried the operator's bytes to its target, with no swap at all."""
        os.symlink(os.path.join(self.elsewhere, 'victim.txt'), os.path.join(self.mine, 'conf.rp-tmp'))
        res, out = self.run_op('write', os.path.join(self.mine, 'conf'), enc('operator bytes'))
        self.assertEqual(res['rc'], 0, out)
        self.assertEqual(Path(self.mine, 'conf').read_text(), 'operator bytes')
        self.assertProtectedIsUntouched('the write followed a link planted at the temporary name')

    def test_the_temporary_file_is_created_exclusively(self):
        """Whatever is at the temporary name is neither used nor overwritten: the write fails instead. (The suffix is random, so the test fixes it.)"""
        fixed = os.path.join(self.mine, 'conf.rp-tmp-' + '01' * 8)
        Path(fixed).write_text('precious')
        res, out = self.run_op('write', os.path.join(self.mine, 'conf'), enc('operator bytes'), patches=(mock.patch.object(os, 'urandom', lambda n: b'\x01' * n),))
        self.assertEqual(res['rc'], 1, out)
        self.assertEqual(Path(fixed).read_text(), 'precious', 'the write reused a file that was already at the temporary name')
        self.assertFalse(os.path.exists(os.path.join(self.mine, 'conf')))


# ══ the swap, done right after realpath has answered: the gap the old code left ═════════════════════════════════════════════════════════
class TestASwapAfterTheAllowlistCheck(Harness):
    """Every guard here fails on the old agent: the operation followed the link the user put in place of their folder. On the new agent it is the look at the
    path (the operation's own, made after the path was resolved) that stops it, with the sentence that says why; the layers behind it are shown alone below."""

    def assertStopped(self, res, out):
        self.assertEqual(res['rc'], 1, 'an operation that did not happen must not be answered as one that did')
        self.assertIn(LINK_SENTENCE, out.get('error', ''), 'the look at the path is the layer that should have stopped it, not the one behind it')

    def test_a_write_does_not_land_outside_the_roots(self):
        res, out = self.swapped('write', os.path.join(self.mine, 'authorized_keys'), enc('ssh-ed25519 AAAA bob\n'))
        self.assertNotIn('authorized_keys', os.listdir(self.elsewhere), 'the write followed the link a user put in place of their folder')
        self.assertStopped(res, out)
        self.assertProtectedIsUntouched()
        self.assertEqual(self.leftovers(), [])

    def test_an_upload_does_not_land_outside_the_roots(self):
        res, out = self.swapped('upload', os.path.join(self.mine, 'victim.txt'), enc_bytes(b'planted'), '1')
        self.assertEqual(Path(self.elsewhere, 'victim.txt').read_text(), 'protected content', 'the upload replaced a file outside the roots')
        self.assertStopped(res, out)
        self.assertProtectedIsUntouched()
        self.assertEqual(self.leftovers(), [])

    def test_an_upload_that_may_not_overwrite_does_not_land_outside_the_roots_either(self):
        res, out = self.swapped('upload', os.path.join(self.mine, 'fresh.bin'), enc_bytes(b'planted'), '0')
        self.assertStopped(res, out)
        self.assertProtectedIsUntouched()
        self.assertEqual(self.leftovers(), [])

    def test_a_delete_does_not_remove_a_file_outside_the_roots(self):
        res, out = self.swapped('delete', os.path.join(self.mine, 'victim.txt'))
        self.assertTrue(os.path.exists(os.path.join(self.elsewhere, 'victim.txt')), 'the delete removed a file outside the roots')
        self.assertStopped(res, out)
        self.assertProtectedIsUntouched()

    def test_a_mkdir_does_not_make_a_folder_outside_the_roots(self):
        res, out = self.swapped('mkdir', os.path.join(self.mine, 'newdir', 'sub'))
        self.assertNotIn('newdir', os.listdir(self.elsewhere), 'the mkdir made a folder outside the roots')
        self.assertStopped(res, out)
        self.assertProtectedIsUntouched()

    def test_a_read_does_not_return_a_file_outside_the_roots(self):
        res, out = self.swapped('read', os.path.join(self.mine, 'secret.txt'))
        self.assertNotIn('protected secret', json.dumps(out), 'the read returned a file outside the roots')
        self.assertStopped(res, out)

    def test_a_list_does_not_show_a_folder_outside_the_roots(self):
        res, out = self.swapped('list', self.mine)
        self.assertNotIn('secret.txt', json.dumps(out), 'the list showed a folder outside the roots')
        self.assertStopped(res, out)

    def test_a_swap_deeper_in_the_path_is_stopped_as_well(self):
        os.makedirs(os.path.join(self.mine, 'a', 'b'))
        os.makedirs(os.path.join(self.elsewhere, 'b'))      # the link must lead somewhere the write could succeed, or the old code fails for another reason
        res, out = self.swapped('write', os.path.join(self.mine, 'a', 'b', 'x'), enc('data'), folder=os.path.join(self.mine, 'a'))
        self.assertEqual(os.listdir(os.path.join(self.elsewhere, 'b')), [], 'the write followed a link that stood deeper in the path')
        self.assertStopped(res, out)

    def test_a_swap_of_the_root_itself_is_stopped_as_well(self):
        """A standard user can make a root that does not exist yet (C:\\Temp is one of the defaults). Swapped, it leads to a folder with the same tree."""
        mirror = self.make_mirror()
        for op, extra, name in (('read', (), 'secret.txt'), ('write', (enc('operator bytes'),), 'new.txt'), ('delete', (), 'victim.txt'),
                                ('mkdir', (), 'newdir')):
            with self.subTest(op=op):
                if os.path.islink(self.users):
                    os.unlink(self.users)
                    os.rename(self.users + '.gone', self.users)
                res, out = self.swapped(op, os.path.join(self.mine, name), *extra, folder=self.users, target=mirror)
                self.assertStopped(res, out)
                self.assertNotIn('mirror secret', json.dumps(out))
                self.assertEqual(sorted(os.listdir(os.path.join(mirror, 'bob', 'docs'))), ['secret.txt', 'victim.txt'], 'a change was made through the swapped root')


# ══ the last name turns into a link after the first look ═══════════════════════════════════════════════════════════════════════════════════
class TestTheLastNameBecomesALink(Harness):
    """The first look found a plain file; a link stands there when the operation looks again. A rename over a link replaces the link and a plain open follows it,
    so each operation looks again, and says why when it refuses."""

    def leaf_swapped(self, op, name, *extra, target=None):
        leaf = os.path.join(self.mine, name)
        real = os.path.realpath
        state = {}

        def realpath(p, *a, **k):
            out = real(p, *a, **k)
            if not state:
                state['swapped'] = True
                os.rename(leaf, leaf + '.gone')
                os.symlink(target or os.path.join(self.elsewhere, name), leaf)
            return out
        res, out = self.run_op(op, leaf, *extra, patches=(mock.patch.object(os.path, 'realpath', realpath),))
        self.assertTrue(state, 'the test did not make the swap it is about')
        return leaf, res, out

    def test_a_read_a_write_and_an_upload_that_may_replace_refuse_a_link_that_has_appeared(self):
        for op, name, extra in (('read', 'secret.txt', ()), ('write', 'victim.txt', (enc('operator bytes'),)), ('upload', 'victim.txt', (enc_bytes(b'operator bytes'), '1'))):
            with self.subTest(op=op):
                leaf, res, out = self.leaf_swapped(op, name, *extra)
                self.assertEqual(res['rc'], 1, out)
                self.assertIn(LINK_SENTENCE, out['error'])
                self.assertNotIn('protected secret', json.dumps(out))
                self.assertTrue(os.path.islink(leaf), 'the link was replaced by a file')
                self.assertProtectedIsUntouched()
                os.unlink(leaf)
                os.rename(leaf + '.gone', leaf)

    def test_a_delete_of_a_link_that_has_appeared_removes_the_link_and_not_what_it_points_at(self):
        leaf, res, out = self.leaf_swapped('delete', 'victim.txt')
        self.assertEqual(res['rc'], 0, out)
        self.assertFalse(os.path.lexists(leaf))
        self.assertProtectedIsUntouched()

    def test_an_upload_that_may_not_overwrite_counts_a_link_that_has_appeared_as_taken(self):
        leaf, res, out = self.leaf_swapped('upload', 'victim.txt', enc_bytes(b'operator bytes'), '0')
        self.assertEqual((res['rc'], out), (1, {'error': 'file exists (overwrite not permitted)'}))
        self.assertTrue(os.path.islink(leaf))
        self.assertProtectedIsUntouched()


# ══ the handle layer alone: the checks in front of it are blinded, so only the question "where is this handle" stands between the swap and the outside ═══
class TestTheHandleIsAskedWhereItIs(Harness):

    def test_a_read_through_the_swap_is_refused_by_the_handle(self):
        res, out = self.swapped('read', os.path.join(self.mine, 'secret.txt'), patches=self.blind('_fm_chain', '_fm_ident'))
        self.assertNotIn('protected secret', json.dumps(out), 'the handle check let a file outside the roots through')
        self.assertEqual(res['rc'], 1)

    def test_a_write_through_the_swap_is_refused_and_the_empty_file_it_made_is_taken_away(self):
        res, out = self.swapped('write', os.path.join(self.mine, 'authorized_keys'), enc('ssh-ed25519 AAAA bob\n'), patches=self.blind('_fm_chain', '_fm_ident'))
        self.assertEqual(res['rc'], 1, out)
        self.assertProtectedIsUntouched('the handle check let the write through, or left the temporary file it made outside the roots')
        self.assertEqual(self.leftovers(), [])

    def test_an_upload_through_the_swap_is_refused_by_the_handle(self):
        res, out = self.swapped('upload', os.path.join(self.mine, 'victim.txt'), enc_bytes(b'planted'), '1', patches=self.blind('_fm_chain', '_fm_ident'))
        self.assertEqual(res['rc'], 1, out)
        self.assertProtectedIsUntouched()
        self.assertEqual(self.leftovers(), [])

    def test_a_read_and_a_write_through_a_swapped_root_are_refused_by_the_handle(self):
        mirror = self.make_mirror()
        res, out = self.swapped('read', os.path.join(self.mine, 'secret.txt'), folder=self.users, target=mirror, patches=self.blind('_fm_chain', '_fm_ident'))
        self.assertEqual(res['rc'], 1, out)
        self.assertNotIn('mirror secret', json.dumps(out))
        os.unlink(self.users)
        os.rename(self.users + '.gone', self.users)
        res, out = self.swapped('write', os.path.join(self.mine, 'victim.txt'), enc('operator bytes'), folder=self.users, target=mirror,
                                patches=self.blind('_fm_chain', '_fm_ident'))
        self.assertEqual(res['rc'], 1, out)
        self.assertEqual(Path(mirror, 'bob', 'docs', 'victim.txt').read_text(), 'mirror victim')
        self.assertEqual(self.leftovers(), [])

    def test_an_answer_outside_the_roots_refuses_a_read(self):
        """The fake the task asks for: whatever the system says the handle is, outside the roots is a refusal."""
        outside = mock.patch.object(agent, '_fm_final_path', lambda fd: os.path.join(self.elsewhere, 'secret.txt'), create=True)
        res, out = self.run_op('read', os.path.join(self.mine, 'secret.txt'), patches=(outside,))
        self.assertEqual(res['rc'], 1, out)
        self.assertNotIn('bobs own note', json.dumps(out))

    def test_an_answer_outside_the_roots_refuses_a_write_and_nothing_is_written(self):
        outside = mock.patch.object(agent, '_fm_final_path', lambda fd: os.path.join(self.elsewhere, 'x.rp-tmp'), create=True)
        res, out = self.run_op('write', os.path.join(self.mine, 'new.txt'), enc('operator bytes'), patches=(outside,))
        self.assertEqual(res['rc'], 1, out)
        self.assertFalse(os.path.exists(os.path.join(self.mine, 'new.txt')))
        self.assertProtectedIsUntouched()
        self.assertEqual(self.leftovers(), [], 'the refused write left its temporary file behind')
        self.assertEqual([p for p in (os.path.join(d, n) for d, _s, fs in os.walk(self.base) for n in fs) if 'operator bytes' in Path(p).read_text(errors='replace')], [],
                         'the bytes of the operator were written somewhere')

    def test_an_answer_outside_the_roots_refuses_an_upload(self):
        outside = mock.patch.object(agent, '_fm_final_path', lambda fd: '/', create=True)
        res, out = self.run_op('upload', os.path.join(self.mine, 'new.bin'), enc_bytes(b'x'), '0', patches=(outside,))
        self.assertEqual(res['rc'], 1, out)
        self.assertFalse(os.path.exists(os.path.join(self.mine, 'new.bin')))
        self.assertEqual(self.leftovers(), [])

    def test_an_answer_in_the_deny_list_is_refused_even_under_a_root(self):
        with mock.patch.object(agent, '_FILE_MGR_DENY', (os.path.normpath(self.mine),), create=True):
            res, out = self.run_op('read', os.path.join(self.alice, 'private.txt'), patches=(
                mock.patch.object(agent, '_fm_final_path', lambda fd: os.path.join(self.mine, 'secret.txt'), create=True),))
        self.assertEqual(res['rc'], 1, out)
        self.assertNotIn('alices own file', json.dumps(out))

    def test_an_answer_for_another_folder_inside_the_roots_is_refused_too(self):
        """Inside the allowlist is not enough: the file must be where its path said it would be, or a swap to a junction that leads to ANOTHER allowed
        folder would write the operator's bytes where nobody asked."""
        other = mock.patch.object(agent, '_fm_final_path', lambda fd: os.path.join(self.alice, 'private.txt'), create=True)
        res, out = self.run_op('read', os.path.join(self.mine, 'secret.txt'), patches=(other,))
        self.assertEqual(res['rc'], 1, out)
        self.assertNotIn('bobs own note', json.dumps(out))
        res, out = self.run_op('write', os.path.join(self.mine, 'new.txt'), enc('x'), patches=(other,))
        self.assertEqual(res['rc'], 1, out)
        self.assertFalse(os.path.exists(os.path.join(self.mine, 'new.txt')))
        self.assertEqual(Path(self.alice, 'private.txt').read_text(), 'alices own file')

    def test_a_handle_that_cannot_be_asked_refuses_reads_writes_and_uploads(self):
        """Fail closed: no answer is not permission."""
        cannot = mock.patch.object(agent, '_fm_final_path', lambda fd: None, create=True)
        res, out = self.run_op('read', os.path.join(self.mine, 'secret.txt'), patches=(cannot,))
        self.assertEqual(res['rc'], 1, out)
        self.assertNotIn('bobs own note', json.dumps(out))
        res, out = self.run_op('write', os.path.join(self.mine, 'new.txt'), enc('x'), patches=(cannot,))
        self.assertEqual(res['rc'], 1, out)
        res, out = self.run_op('upload', os.path.join(self.mine, 'new.bin'), enc_bytes(b'x'), '0', patches=(cannot,))
        self.assertEqual(res['rc'], 1, out)
        self.assertEqual((os.path.exists(os.path.join(self.mine, 'new.txt')), os.path.exists(os.path.join(self.mine, 'new.bin'))), (False, False))
        self.assertEqual(self.leftovers(), [])

    def test_the_operations_without_a_handle_do_not_need_the_answer(self):
        cannot = mock.patch.object(agent, '_fm_final_path', lambda fd: None, create=True)
        for op, name in (('list', ''), ('mkdir', 'made'), ('delete', 'victim.txt')):
            with self.subTest(op=op):
                res, out = self.run_op(op, os.path.join(self.mine, name) if name else self.mine, patches=(cannot,))
                self.assertEqual(res['rc'], 0, out)

    def test_a_handle_that_raises_is_a_refusal_and_not_a_crash(self):
        def boom(fd):
            raise OSError('no')
        res, out = self.run_op('read', os.path.join(self.mine, 'secret.txt'), patches=(mock.patch.object(agent, '_fm_final_path', boom, create=True),))
        self.assertEqual(res['rc'], 1, out)


# ══ the layers behind the first two: the folder is looked at again before anything is put in its place ═══════════════════════════════
class TestTheLayersBehindTheHandle(Harness):

    def swap_after_the_handle_is_checked(self, state):
        """The swap is done right after the first answer of the handle query: the temporary file is open and checked, and then the folder is swapped."""
        def query(fd):
            out = where_is(fd)
            if not state.get('swapped'):
                state['swapped'] = True
                self.swap()
            return out
        return mock.patch.object(agent, '_fm_final_path', query, create=True)

    def test_a_write_is_not_put_in_place_when_the_folder_is_swapped_after_the_handle_was_checked(self):
        state = {}
        res, out = self.run_op('write', os.path.join(self.mine, 'victim.txt'), enc('operator bytes'), patches=(self.swap_after_the_handle_is_checked(state),))
        self.assertTrue(state.get('swapped'))
        self.assertEqual(res['rc'], 1, out)
        self.assertProtectedIsUntouched('the write was put in place through the swapped folder')
        self.assertEqual(self.leftovers(), [], 'the temporary file was left behind')

    def test_the_second_look_at_the_folder_alone_catches_it(self):
        """The chain test blinded, and the handle query answers with the place it first said: the identity of the folder (volume and file number) before and
        after is what notices that a link took its place."""
        state = {}

        def stale(fd):
            if 'where' not in state:
                state['where'] = where_is(fd)
                self.swap()
            return state['where']
        res, out = self.run_op('write', os.path.join(self.mine, 'victim.txt'), enc('operator bytes'),
                               patches=(mock.patch.object(agent, '_fm_final_path', stale, create=True),) + self.blind('_fm_chain'))
        self.assertTrue(state.get('where'))
        self.assertEqual(res['rc'], 1, out)
        self.assertIn('changed', out['error'])
        self.assertProtectedIsUntouched()
        self.assertEqual(Path(self.mine + '.gone', 'victim.txt').read_text(), 'bobs own file')

    def test_the_look_at_the_chain_alone_catches_it(self):
        """The identity blinded, and the handle query answers with the place it first said: the chain test finds the link that took the folder's place."""
        state = {}

        def stale(fd):
            if 'where' not in state:
                state['where'] = where_is(fd)
                self.swap()
            return state['where']
        res, out = self.run_op('write', os.path.join(self.mine, 'victim.txt'), enc('operator bytes'),
                               patches=(mock.patch.object(agent, '_fm_final_path', stale, create=True),) + self.blind('_fm_ident'))
        self.assertTrue(state.get('where'))
        self.assertEqual(res['rc'], 1, out)
        self.assertIn(LINK_SENTENCE, out['error'])
        self.assertProtectedIsUntouched()

    def test_no_byte_goes_in_before_the_handle_has_been_asked(self):
        """The first answer is asked of an empty file; whatever is written is written after it."""
        sizes = []

        def query(fd):
            sizes.append(os.fstat(fd).st_size)
            return where_is(fd)
        res, out = self.run_op('write', os.path.join(self.mine, 'new.txt'), enc('operator bytes'), patches=(mock.patch.object(agent, '_fm_final_path', query, create=True),))
        self.assertEqual(res['rc'], 0, out)
        self.assertEqual(sizes[0], 0, 'a byte had gone in before the handle was asked where it is')
        self.assertEqual(sizes[1:], [len('operator bytes')] * len(sizes[1:]))
        self.assertGreaterEqual(len(sizes), 2, 'the handle is asked again before the temporary file is renamed over the target')

    def test_a_write_swapped_in_the_last_moment_is_reported(self):
        """Between the second look and the rename there is an instant no look can cover on Windows. The agent looks once more afterwards and says so."""
        state = {}
        real_replace = os.replace

        def replace(a, b):
            real_replace(a, b)
            if not state.get('swapped'):
                state['swapped'] = True
                self.swap()
        res, out = self.run_op('write', os.path.join(self.mine, 'victim.txt'), enc('operator bytes'), patches=(mock.patch.object(os, 'replace', replace),))
        self.assertTrue(state.get('swapped'))
        self.assertEqual(res['rc'], 1, out)
        self.assertIn('changed', out['error'])
        self.assertIn('check the host', out['error'])

    def test_the_second_question_to_the_handle_alone_catches_it(self):
        """Both folder looks blinded: the handle is asked a second time, before it is closed, and says the file is no longer at the path it was made with."""
        state = {}
        res, out = self.run_op('upload', os.path.join(self.mine, 'victim.txt'), enc_bytes(b'operator bytes'), '1',
                               patches=(self.swap_after_the_handle_is_checked(state),) + self.blind('_fm_chain', '_fm_ident'))
        self.assertTrue(state.get('swapped'))
        self.assertEqual(res['rc'], 1, out)
        self.assertProtectedIsUntouched()
        self.assertEqual(Path(self.mine + '.gone', 'victim.txt').read_text(), 'bobs own file', 'the file in the folder that was swapped away was replaced')

    def test_the_temporary_file_in_the_folder_that_was_swapped_away_is_taken_away_by_its_own_path(self):
        state = {}
        self.run_op('write', os.path.join(self.mine, 'new.txt'), enc('operator bytes'), patches=(self.swap_after_the_handle_is_checked(state),))
        self.assertTrue(state.get('swapped'))
        self.assertEqual(self.leftovers(), [], 'the temporary file stayed in the folder that was swapped away')

    def test_a_string_is_not_used_to_remove_a_file_when_the_folder_is_not_the_one_it_was(self):
        """When the system cannot say where the temporary file is, the name it was made with is used only while the folder is still the same. After the swap that
        name leads somewhere else, so nothing is removed there."""
        fixed = 'conf.rp-tmp-' + '02' * 8
        Path(self.elsewhere, fixed).write_text('precious')
        calls = {'n': 0}

        def query(fd):
            calls['n'] += 1
            if calls['n'] == 1:
                out = where_is(fd)
                self.swap()
                return out
            return None
        res, out = self.run_op('write', os.path.join(self.mine, 'conf'), enc('operator bytes'),
                               patches=(mock.patch.object(agent, '_fm_final_path', query, create=True), mock.patch.object(os, 'urandom', lambda n: b'\x02' * n)))
        self.assertEqual(res['rc'], 1, out)
        self.assertEqual(Path(self.elsewhere, fixed).read_text(), 'precious', 'a file outside the roots was removed by a name that led there after the swap')

    def test_a_read_whose_file_was_replaced_after_it_was_opened_returns_nothing(self):
        """The handle is the file that was opened; the name must still be that file when the read is done, or the data are not what the path says."""
        target = os.path.join(self.mine, 'secret.txt')
        state = {}

        def query(fd):
            out = where_is(fd)
            if not state.get('swapped'):
                state['swapped'] = True
                Path(self.mine, 'other.txt').write_text('a different file')
                os.replace(os.path.join(self.mine, 'other.txt'), target)
            return out
        res, out = self.run_op('read', target, patches=(mock.patch.object(agent, '_fm_final_path', query, create=True),))
        self.assertTrue(state.get('swapped'))
        self.assertEqual(res['rc'], 1, out)
        self.assertNotIn('bobs own note', json.dumps(out))
        self.assertNotIn('a different file', json.dumps(out))

    def test_a_read_whose_folder_was_swapped_while_it_was_read_returns_nothing(self):
        state = {}

        def query(fd):
            out = where_is(fd)
            if not state.get('swapped'):
                state['swapped'] = True
                self.swap()
            return out
        res, out = self.run_op('read', os.path.join(self.mine, 'secret.txt'), patches=(mock.patch.object(agent, '_fm_final_path', query, create=True),))
        self.assertTrue(state.get('swapped'))
        self.assertEqual(res['rc'], 1, out)
        self.assertNotIn('bobs own note', json.dumps(out))

    def test_a_list_whose_folder_was_swapped_during_the_scan_shows_nothing(self):
        real_listdir = os.listdir
        state = {}

        def listdir(p='.'):
            out = real_listdir(p)
            if not state.get('swapped') and os.fspath(p) == self.mine:
                state['swapped'] = True
                self.swap()
            return out
        res, out = self.run_op('list', self.mine, patches=(mock.patch.object(os, 'listdir', listdir),))
        self.assertTrue(state.get('swapped'))
        self.assertEqual(res['rc'], 1, out)
        self.assertNotIn('victim.txt', json.dumps(out))

    def test_a_listing_of_an_empty_folder_is_looked_at_at_the_end_too(self):
        """With no entry there is no look after an entry, so the last look is the only one."""
        empty = os.path.join(self.mine, 'empty')
        os.makedirs(empty)
        real_listdir = os.listdir
        state = {}

        def listdir(p='.'):
            out = real_listdir(p)
            if not state and os.fspath(p) == empty:
                state['swapped'] = True
                self.swap(empty)
            return out
        res, out = self.run_op('list', empty, patches=(mock.patch.object(os, 'listdir', listdir),))
        self.assertTrue(state)
        self.assertEqual(res['rc'], 1, out)

    def test_a_listing_is_refused_when_the_folder_is_swapped_for_one_entry_and_back_before_the_last_look(self):
        """There is no handle to ask for a folder, so a swap that is undone before the last look of the listing is not seen by that look. The folder is looked at
        again right after each entry is read: here it is a link when the first entry has been read, and the real folder again by the time the listing ends."""
        real_lstat = os.lstat
        state = {'phase': 0}

        def lstat(p, *a, **k):
            p = os.fspath(p)
            if state['phase'] == 1:
                state['phase'] = 2
                st = real_lstat(p, *a, **k)     # the first look after the entry sees whatever is in place now
                os.unlink(self.mine)            # and the folder is the real one again for every look after that
                os.rename(self.mine + '.gone', self.mine)
                return st
            st = real_lstat(p, *a, **k)
            if state['phase'] == 0 and p == os.path.join(self.mine, 'secret.txt'):
                state['phase'] = 1
                self.swap()
            return st
        res, out = self.run_op('list', self.mine, patches=(mock.patch.object(os, 'lstat', lstat),))
        self.assertEqual(state['phase'], 2, 'the test did not make the swap it is about')
        self.assertEqual(res['rc'], 1, out)
        self.assertIn('changed', out['error'])

    def test_a_mkdir_swapped_in_the_last_moment_is_reported(self):
        """Windows has no handle to ask for a folder, so a swap in the last moment cannot be stopped; the agent looks again afterwards and says so. (The guide
        says the same: narrowed, not closed.)"""
        real_makedirs = os.makedirs
        state = {}

        def makedirs(p, *a, **k):
            if not state.get('swapped'):
                state['swapped'] = True
                self.swap()
            return real_makedirs(p, *a, **k)
        res, out = self.run_op('mkdir', os.path.join(self.mine, 'newdir'), patches=(mock.patch.object(os, 'makedirs', makedirs),))
        self.assertTrue(state.get('swapped'))
        self.assertEqual(res['rc'], 1, out)
        self.assertIn('changed', out['error'])

    def test_a_mkdir_that_went_elsewhere_and_whose_swap_was_undone_is_reported(self):
        """The link is gone again when the agent looks, so the path is clean. The folder it made is not where the path leads, and that is what gives it away."""
        real_makedirs = os.makedirs
        state = {}

        def makedirs(p, *a, **k):
            if state:
                return real_makedirs(p, *a, **k)
            state['swapped'] = True
            self.swap()
            try:
                return real_makedirs(p, *a, **k)
            finally:
                os.unlink(self.mine)
                os.rename(self.mine + '.gone', self.mine)
        res, out = self.run_op('mkdir', os.path.join(self.mine, 'newdir'), patches=(mock.patch.object(os, 'makedirs', makedirs),))
        self.assertTrue(state)
        self.assertFalse(os.path.exists(os.path.join(self.mine, 'newdir')), 'the test did not send the folder elsewhere')
        self.assertEqual(res['rc'], 1, out)
        self.assertIn('changed', out['error'])

    def test_a_delete_that_went_elsewhere_and_whose_swap_was_undone_is_reported(self):
        """The same for a delete: the name is still there after it was removed, because the one that went was another."""
        real_remove = os.remove
        state = {}

        def remove(p, *a, **k):
            if state:
                return real_remove(p, *a, **k)
            state['swapped'] = True
            self.swap()
            try:
                return real_remove(p, *a, **k)
            finally:
                os.unlink(self.mine)
                os.rename(self.mine + '.gone', self.mine)
        res, out = self.run_op('delete', os.path.join(self.mine, 'victim.txt'), patches=(mock.patch.object(os, 'remove', remove),))
        self.assertTrue(state)
        self.assertTrue(os.path.exists(os.path.join(self.mine, 'victim.txt')), 'the test did not send the delete elsewhere')
        self.assertEqual(res['rc'], 1, out)
        self.assertIn('changed', out['error'])

    def test_a_delete_swapped_in_the_last_moment_is_reported(self):
        state = {}
        real_remove = os.remove

        def remove(p, *a, **k):
            if not state.get('swapped'):
                state['swapped'] = True
                self.swap()
            return real_remove(p, *a, **k)
        res, out = self.run_op('delete', os.path.join(self.mine, 'victim.txt'), patches=(mock.patch.object(os, 'remove', remove),))
        self.assertTrue(state.get('swapped'))
        self.assertEqual(res['rc'], 1, out)
        self.assertIn('changed', out['error'])


if __name__ == '__main__':
    unittest.main()
