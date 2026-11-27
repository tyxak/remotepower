#!/usr/bin/env python3
"""8.0.2: the vault passphrase rotation rewrites each store under that store's lock.

The rotation works in two passes. The first one reads the three stores that are encrypted under the vault passphrase, makes the
new ciphertext and writes nothing (the dry run is this pass). Until 8.0.2 the second pass then wrote the documents the first one
had made. They were copies of whole stores, one of them the settings document of the server, so a setting that another
administrator saved, or a credential that was added, between the two passes was written over without an error. Two rotations
that met did the same to each other: the second to write won, answered 200, and handed its operator a key that opened nothing.

Now the second pass re-encrypts each store in place under its own lock, from what the store holds at that moment, and the new
vault metadata replaces the old only if the old is still there. Every test below runs the real handler and puts the second
request into the gap between the two passes by wrapping the first pass; each fails on the tree before the change (the settings
come back as they were, the late credential is gone, the second rotation answers 200).
"""
import ast
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802vaultlock-'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from test_v643_vault_rotation import OLD, _Base, api, cmdb_vault  # noqa: E402

NEW2 = 'second-passphrase-9012'
_CGI = Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'


class _Gap(_Base):
    """The first pass of the rotation, wrapped so that a second request runs right after it."""

    def _in_the_gap(self, hook):
        """Run `hook(old_key, new_key)` once, after the first pass of the next rotation and before its second."""
        mod = api.cmdb_handlers_mod
        real = mod._vault_rekey_plan
        state = {'inside': False}

        def plan(old_key, new_key):
            out = real(old_key, new_key)
            if not state['inside']:
                state['inside'] = True
                try:
                    hook(old_key, new_key)
                finally:
                    state['inside'] = False
                self._bust()
            return out

        mod._vault_rekey_plan = plan
        self.addCleanup(setattr, mod, '_vault_rekey_plan', real)

    def _late_credential(self, key, host='d2'):
        """Another administrator saves a credential for a second host, under the passphrase that is still current."""
        blob = cmdb_vault.encrypt(key, 'late-secret')
        with api._LockedUpdate(api.CMDB_FILE) as store:
            store[host] = {'credentials': [dict(id='c2', label='late', **blob)]}

    def _opens(self, doc, key):
        try:
            cmdb_vault.decrypt(key, {'nonce': doc.get('nonce', ''), 'ct': doc.get('ct', '')})
            return True
        except Exception:
            return False


class TestWhatOtherRequestsSaveInTheGapIsKept(_Gap):
    def test_a_setting_saved_in_the_gap_is_not_put_back(self):
        """The settings document is one of the three stores. It holds every setting of the server, and the rotation wrote its copy
        of the whole document back."""
        def hook(old_key, new_key):
            with api._LockedUpdate(api.CONFIG_FILE) as cfg:
                cfg['session_idle_minutes'] = 7

        self._in_the_gap(hook)
        r = self._rotate()
        self.assertEqual(r.get('s'), 200, r.get('d'))
        cfg = api.load(api.CONFIG_FILE)
        self.assertEqual(cfg.get('session_idle_minutes'), 7,
                         'the rotation wrote over a setting that was saved while it ran')
        self.assertTrue(self._readable(self._new_key())['dns'], 'the DNS token was not rotated')

    def test_a_credential_added_in_the_gap_is_rotated_with_the_rest(self):
        self._in_the_gap(lambda old_key, new_key: self._late_credential(old_key))
        r = self._rotate()
        self.assertEqual(r.get('s'), 200, r.get('d'))
        store = api.load(api.CMDB_FILE)
        self.assertIn('d2', store, 'the rotation wrote over a credential that was added while it ran')
        late = store['d2']['credentials'][0]
        self.assertTrue(self._opens(late, self._new_key()), 'the credential added in the gap is not under the new key')
        self.assertEqual(r['d'].get('rotated'), 4, 'the count has to be the secrets rotated, and there are four')

    def test_every_store_reads_again_under_its_lock(self):
        """One change per store, each one that the second pass has to keep: the three stores are three code paths (the KMIP stores are not under the passphrase: a change in the gap is theirs and stays)."""
        def hook(old_key, new_key):
            self._late_credential(old_key)
            with api._LockedUpdate(api.SCOPED_VAULT_FILE) as scoped:
                scoped['creds'].append(dict(id='scred_2', scope_type='tag', scope_value='db',
                                            **cmdb_vault.encrypt(old_key, 'late-scoped')))
            with api._LockedUpdate(api.CONFIG_FILE) as cfg:
                cfg['dns_vault_creds']['cloudflare']['zone_token'] = cmdb_vault.encrypt(old_key, 'late-dns')
                cfg['session_idle_minutes'] = 7
            with api._LockedUpdate(api.KMIP_FILE) as kmip:
                kmip['enabled'] = False
            with api._LockedUpdate(api.KMIP_OBJECTS_FILE) as objs:
                objs['uid2'] = {'material': cmdb_vault.encrypt_bytes(self.master, b'\x03late-object')}

        self._in_the_gap(hook)
        r = self._rotate()
        self.assertEqual(r.get('s'), 200, r.get('d'))
        key = self._new_key()
        with self.subTest(store='cmdb'):
            self.assertTrue(self._opens(api.load(api.CMDB_FILE)['d2']['credentials'][0], key))
        with self.subTest(store='scoped'):
            creds = api.load(api.SCOPED_VAULT_FILE)['creds']
            self.assertEqual([c['id'] for c in creds], ['scred_1', 'scred_2'])
            self.assertTrue(all(self._opens(c, key) for c in creds))
        with self.subTest(store='settings'):
            cfg = api.load(api.CONFIG_FILE)
            self.assertEqual(cfg.get('session_idle_minutes'), 7)
            cmdb_vault.decrypt(key, cfg['dns_vault_creds']['cloudflare']['zone_token'])
            cmdb_vault.decrypt(key, cfg['dns_vault_creds']['cloudflare']['api_token'])
        with self.subTest(store='kmip'):
            kmip = api.load(api.KMIP_FILE)
            self.assertIs(kmip.get('enabled'), False, 'a setting of the KMIP store was put back')
            cmdb_vault.decrypt(self.master, kmip['ca']['key_enc'])
        with self.subTest(store='kmip objects'):
            objs = api.load(api.KMIP_OBJECTS_FILE)
            self.assertEqual(sorted(objs), ['uid1', 'uid2'])
            for uid in objs:
                cmdb_vault.decrypt_bytes(self.master, objs[uid]['material'])      # still under the master key: the passphrase's rotation did not touch them
        self.assertEqual(r['d'].get('rotated'), 6)


class TestTwoRotationsThatMeet(_Gap):
    def test_the_one_that_finishes_first_stands_and_the_other_is_told(self):
        inner = {}

        def hook(old_key, new_key):
            outer = api.get_json_obj
            api.get_json_obj = lambda: {'old_passphrase': OLD, 'new_passphrase': NEW2}
            try:
                try:
                    api.handle_cmdb_vault_change()
                except (SystemExit, api.HTTPError):
                    pass
                inner['status'] = self.cap.get('s')
            finally:
                api.get_json_obj = outer

        self._in_the_gap(hook)
        r = self._rotate()
        self.assertEqual(inner.get('status'), 200, 'the rotation that finishes first has to succeed')
        self.assertEqual(r.get('s'), 409,
                         'the second rotation answered %r: it did not know that the first one had finished' % r.get('s'))
        self.assertIn('another', str(r.get('d')).lower())
        # what the first one finished is what stands: its key opens every secret under the passphrase and the metadata is its own
        meta = api.load(api.CMDB_VAULT_FILE)
        key2 = cmdb_vault.derive_key_from_meta(NEW2, meta)
        self.assertTrue(cmdb_vault.verify_key(key2, meta), 'the passphrase of the rotation that finished first does not open the vault')
        self.assertEqual(self._readable(key2), {'cmdb': True, 'scoped': True, 'dns': True, 'kmip_ca': True, 'kmip_obj': True})

    def test_the_new_metadata_does_not_replace_metadata_that_changed_since_the_first_read(self):
        """The check on the metadata itself, past the stores: a rotation that found nothing to write in any store (the arbiter of the
        test above is the first store that holds a secret) must still not write over metadata that someone else replaced."""
        mod = api.cmdb_handlers_mod
        real = getattr(mod, '_vault_rekey_apply', None)
        self.assertIsNotNone(real, 'the second pass of the rotation is not a function of its own')
        other = {}

        def apply_then_someone_else_rotates(old_key, new_key, paths):
            n = real(old_key, new_key, paths)
            m = cmdb_vault.setup_vault('somebody-else-3456')
            m['created_at'], m['created_by'] = 1, 'root'
            with api._LockedUpdate(api.CMDB_VAULT_FILE) as cur:
                cur.clear()
                cur.update(m)
            other['meta'] = m
            return n

        mod._vault_rekey_apply = apply_then_someone_else_rotates
        self.addCleanup(setattr, mod, '_vault_rekey_apply', real)
        r = self._rotate()
        self.assertEqual(r.get('s'), 409, r.get('d'))
        self.assertEqual(api.load(api.CMDB_VAULT_FILE), other['meta'],
                         'the rotation wrote its metadata over the ones another request had saved')


class TestASecretThatDoesNotOpenStopsTheSecondPass(_Gap):
    def test_the_store_is_left_as_it_was(self):
        """A secret that arrives in the gap and does not open with the old key stops the rotation. The first store of the pass is the
        one that holds it here, so nothing has been written yet and the old passphrase still opens everything else."""
        def hook(old_key, new_key):
            with api._LockedUpdate(api.CMDB_FILE) as store:
                store['d1']['credentials'][0]['ct'] = 'AAAA' + store['d1']['credentials'][0]['ct'][4:]

        self._in_the_gap(hook)
        r = self._rotate()
        self.assertEqual(r.get('s'), 409, r.get('d'))
        meta = api.load(api.CMDB_VAULT_FILE)
        old_key = cmdb_vault.derive_key_from_meta(OLD, meta)
        self.assertTrue(cmdb_vault.verify_key(old_key, meta), 'the metadata changed although the rotation stopped')
        readable = self._readable(old_key)
        self.assertEqual((readable['scoped'], readable['dns'], readable['kmip_ca'], readable['kmip_obj']),
                         (True, True, True, True), 'a store was rotated although the rotation stopped: %r' % readable)


def _savers_called_in(func, names=('save', '_save', '_save_nb', '_save_held')):
    out = []
    for node in ast.walk(func):
        if isinstance(node, ast.Call):
            f = node.func
            name = f.attr if isinstance(f, ast.Attribute) else getattr(f, 'id', '')
            if name in names:
                out.append(name)
    return out


def _lock_targets_in(func):
    """The names a `_LockedUpdate(...)` call in the function is given (an attribute or a plain name)."""
    out = []
    for node in ast.walk(func):
        if isinstance(node, ast.Call):
            f = node.func
            if (f.attr if isinstance(f, ast.Attribute) else getattr(f, 'id', '')) == '_LockedUpdate' and node.args:
                a = node.args[0]
                out.append(a.attr if isinstance(a, ast.Attribute) else getattr(a, 'id', ''))
    return out


class TestTheRotationWritesNothingItReadBeforeTheLocks(unittest.TestCase):
    NAMES = ('handle_cmdb_vault_change', '_vault_rekey_plan', '_vault_rekey_apply')

    @classmethod
    def setUpClass(cls):
        tree = ast.parse((_CGI / 'cmdb_handlers.py').read_text(encoding='utf-8'))
        cls.funcs = {n.name: n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name in cls.NAMES}

    def test_the_population_is_the_three_functions(self):
        self.assertEqual(sorted(self.funcs), sorted(self.NAMES), 'the rotation was renamed or split: this gate looks at nothing')

    def test_none_of_them_saves_a_document(self):
        for name in self.NAMES:
            with self.subTest(function=name):
                self.assertEqual(_savers_called_in(self.funcs[name]), [],
                                 '%s saves a document it read earlier: write under the lock of the store instead' % name)

    def test_the_second_pass_and_the_metadata_hold_locks(self):
        self.assertIn('_LockedUpdate', ast.unparse(self.funcs['_vault_rekey_apply']))
        self.assertIn('CMDB_VAULT_FILE', _lock_targets_in(self.funcs['handle_cmdb_vault_change']))

    def test_the_detector_sees_a_save_it_is_given(self):
        planted = ast.parse('def f():\n    for path, doc in writes:\n        A.save(path, doc)\n').body[0]
        self.assertEqual(_savers_called_in(planted), ['save'])
        self.assertEqual(_lock_targets_in(ast.parse('def f():\n    with A._LockedUpdate(A.CMDB_VAULT_FILE) as c:\n        pass\n').body[0]),
                         ['CMDB_VAULT_FILE'])


if __name__ == '__main__':
    unittest.main()
