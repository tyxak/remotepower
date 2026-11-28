#!/usr/bin/env python3
"""8.0.2: a wrong passphrase of the credential vault is counted, and only an administrator may try one.

The vault has one passphrase for the whole installation. `POST /api/cmdb/vault/unlock` answered "any authenticated user" without a limit: driven as the viewer of a tenant, twenty wrong guesses took 1.2
seconds (a 403 each, and an audit line each, which nothing reads) and the right one then returned the key. Every role, the viewer, the auditor, the finance account and the MCP key included, could use
the endpoint as an oracle for the one secret that the vault rests on, at about sixteen guesses a second, with no lock. The key opens nothing for those roles (a reveal needs an administrator), so the
only thing the endpoint gave them was the answer to a guess.

Now:

* the unlock is an administrator's: any other role gets 403 and the key is not derived, even for the right passphrase;
* a wrong passphrase is counted against the account that typed it with the ladder of the sign-in (ten wrong ones in five minutes, then 10 s, 1 m, 5 m, 30 m, 2 h), in a bucket of its own (`vault`). A locked
  account is told 429 before the key is derived, and so is the right passphrase until the lock ends; another account is not locked by it; a right passphrase clears the account's count;
* the change of the passphrase asks for the old one, which is the same guess: it counts in the same bucket;
* the class, read from the syntax tree: every function that derives a key from a typed passphrase asks the gate and records the failure, or is listed with the reason.
"""
import ast
import os
import pathlib
import sys
import tempfile
import unittest

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-vaultguess-'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stores_support as S  # noqa: E402

setUpModule, tearDownModule = S.set_up_module, S.tear_down_module
api = S.api
_CGI = pathlib.Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'

PASSPHRASE = 'correct-horse-battery-staple'


class _Base(S.Case):
    STORES = S.Case.STORES + ('ROLES_FILE', 'CMDB_FILE', 'CMDB_VAULT_FILE')

    def setUp(self):
        super().setUp()
        api.save(api.ROLES_FILE, {'roles': [{'name': 'runner', 'permissions': ['command'], 'scope': {'type': 'all'}}]})
        self.tok = {'root': self.admin}
        for name, role in (('vic', 'viewer'), ('ada', 'auditor'), ('fin', 'finance'), ('rune', 'runner')):
            self.add_user(name, role, 'Passw0rd!-' + name)
            self.tok[name] = self.sign_in(name, 'Passw0rd!-' + name)
        self.add_user('dana', 'admin', 'Passw0rd!-dana')
        self.tok['dana'] = self.sign_in('dana', 'Passw0rd!-dana')
        st, body = S.call('POST', '/api/auth/step-up', {'password': S.ROOT_PW}, token=self.admin)
        self.assertEqual(st, 200, body)
        st, body = S.call('POST', '/api/cmdb/vault/setup', {'passphrase': PASSPHRASE}, token=self.admin)
        self.assertEqual(st, 200, body)
        st, key = S.call('POST', '/api/apikeys', {'name': 'bot', 'role': 'mcp'}, token=self.admin)
        self.assertIn(st, (200, 201), key)
        self.tok['mcp'] = key['key']

    def unlock(self, who, passphrase):
        return S.call('POST', '/api/cmdb/vault/unlock', {'passphrase': passphrase}, token=self.tok[who])

    def bucket(self, user):
        api._LOAD_CACHE.clear()
        return (api.load(api.RATELIMIT_FILE) or {}).get('vault:' + user)

    def lock_ends(self, user):
        """Move the end of an account's lock into the past, as the passing of the time would."""
        with api._LockedUpdate(api.RATELIMIT_FILE) as rl:
            rl['vault:' + user]['locked_until'] = int(self.now) - 1
        api._LOAD_CACHE.clear()


class TestOnlyAnAdministratorUnlocks(_Base):
    def test_every_other_role_is_refused_even_with_the_right_passphrase(self):
        for who in ('vic', 'ada', 'fin', 'rune', 'mcp'):
            with self.subTest(who):
                st, body = self.unlock(who, PASSPHRASE)
                self.assertEqual(st, 403, (who, body))
                self.assertNotIn('key', body or {}, who)

    def test_an_administrator_unlocks_with_the_right_passphrase(self):
        """Control: the refusals above are about the role, not about a vault that cannot be opened."""
        for who in ('root', 'dana'):
            st, body = self.unlock(who, PASSPHRASE)
            self.assertEqual(st, 200, (who, body))
            self.assertEqual(len(body['key']), 64, who)

    def test_a_wrong_passphrase_from_another_role_is_refused_without_counting_or_deriving(self):
        st, _body = self.unlock('vic', 'wrong-guess-0')
        self.assertEqual(st, 403)
        self.assertIsNone(self.bucket('vic'))
        self.assertEqual([e for e in (api.load(api.AUDIT_LOG_FILE) or {}).get('entries', []) if e.get('action') == 'cmdb_vault_unlock_failed'], [])


class TestWrongGuessesAreCountedAndLock(_Base):
    def test_ten_wrong_guesses_lock_the_account_and_the_right_one_waits(self):
        for i in range(10):
            st, _b = self.unlock('root', 'wrong-guess-%d' % i)
            self.assertEqual(st, 403, i)
        st, body = self.unlock('root', 'wrong-guess-10')
        self.assertEqual(st, 429, body)
        st, body = self.unlock('root', PASSPHRASE)
        self.assertEqual(st, 429, 'the right passphrase was tried while the lock held: %s' % (body,))
        self.assertGreater(self.bucket('root')['locked_until'], self.now)
        self.assertEqual(self.bucket('root')['last_wait_s'], 10)

    def test_the_lock_ends_and_a_right_passphrase_clears_the_count(self):
        for i in range(10):
            self.unlock('root', 'wrong-guess-%d' % i)
        self.lock_ends('root')
        st, body = self.unlock('root', PASSPHRASE)
        self.assertEqual(st, 200, body)
        self.assertIsNone(self.bucket('root'))

    def test_the_next_lock_is_longer(self):
        for _round in range(2):
            for i in range(10):
                self.unlock('root', 'wrong-guess-%d' % i)
            self.lock_ends('root')
        for i in range(10):
            self.unlock('root', 'again-%d' % i)
        self.assertEqual(self.bucket('root')['last_wait_s'], 300, 'the third lock waits 5 minutes: 10 s, then a minute, then five')

    def test_another_administrator_is_not_locked_by_it(self):
        for i in range(10):
            self.unlock('root', 'wrong-guess-%d' % i)
        st, body = self.unlock('dana', PASSPHRASE)
        self.assertEqual(st, 200, body)

    def test_the_wrong_ones_are_still_in_the_audit_log(self):
        for i in range(3):
            self.unlock('root', 'wrong-guess-%d' % i)
        api._LOAD_CACHE.clear()
        rows = [e for e in (api.load(api.AUDIT_LOG_FILE) or {}).get('entries', []) if e.get('action') == 'cmdb_vault_unlock_failed']
        self.assertEqual(len(rows), 3)

    def test_a_wrong_old_passphrase_of_the_change_counts_in_the_same_bucket(self):
        for i in range(10):
            st, _b = S.call('POST', '/api/cmdb/vault/change', {'old_passphrase': 'wrong-old-%d' % i, 'new_passphrase': 'a-brand-new-passphrase-9'}, token=self.tok['root'])
            self.assertIn(st, (403,), i)
        st, _body = self.unlock('root', PASSPHRASE)
        self.assertEqual(st, 429, 'ten wrong old passphrases of the change did not count against the unlock')


# ── the class, from the syntax tree ──────────────────────────────────────────────────────────────────────────────────────────────────

LISTED = {
    ('cmdb_handlers.py', 'handle_cmdb_vault_setup'): 'makes the vault: it derives a key from the NEW passphrase of a vault that did not exist, so there is nothing to guess',
}


def population(sources=None):
    """{(file, function): (asks the gate, records the failure)} for every function that derives a key from a passphrase that it read from the request."""
    if sources is None:
        sources = {p.name: p.read_text(encoding='utf-8') for p in sorted(_CGI.glob('*_handlers.py'))}
    out = {}
    for fname, text in sources.items():
        for fn in ast.parse(text).body:
            if not isinstance(fn, ast.FunctionDef):
                continue
            calls = {n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, 'id', '') for n in ast.walk(fn) if isinstance(n, ast.Call)}
            if 'derive_key_from_meta' in calls:
                out[(fname, fn.name)] = ('_vault_guess_gate' in calls, '_vault_guess_failed' in calls)
    return out


class TestEveryGuessIsCounted(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pop = population()

    def test_the_survey_looked_at_the_code(self):
        self.assertGreaterEqual(len(self.pop), 3, sorted(self.pop))
        self.assertIn(('cmdb_handlers.py', 'handle_cmdb_vault_unlock'), self.pop)
        self.assertIn(('cmdb_handlers.py', 'handle_cmdb_vault_change'), self.pop)

    def test_every_function_that_checks_a_typed_passphrase_asks_the_gate_and_records_the_failure_or_is_listed(self):
        missing = sorted(k for k, v in self.pop.items() if v != (True, True) and k not in LISTED)
        self.assertEqual(missing, [], 'a function derives the vault key from a passphrase in the request and does not call `_vault_guess_gate` before it and `_vault_guess_failed` when it is wrong: '
                                      'add both, or list it in LISTED with the reason. %d of %d do, %d are listed.' % (sum(1 for v in self.pop.values() if v == (True, True)), len(self.pop), len(LISTED)))

    def test_every_listed_function_is_still_unguarded(self):
        stale = sorted(k for k in LISTED if self.pop.get(k) == (True, True) or k not in self.pop)
        self.assertEqual(stale, [], 'these functions guard now, or are gone: remove them from LISTED')

    def test_a_planted_function_that_checks_a_passphrase_with_no_gate_is_found(self):
        src = 'def handle_x():\n    key = A.cmdb_vault.derive_key_from_meta(body.get("passphrase"), meta)\n'
        self.assertEqual(population({'planted_handlers.py': src}), {('planted_handlers.py', 'handle_x'): (False, False)})


if __name__ == '__main__':
    unittest.main()
