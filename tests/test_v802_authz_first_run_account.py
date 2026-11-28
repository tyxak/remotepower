#!/usr/bin/env python3
"""8.0.2: the account that a server creates when it starts with no accounts has a random one-time password, not the fixed one `remotepower`.

Until 8.0.2 a server that imported api.py with an empty user store (the AUR package, a manual start, a data folder that had been emptied) made the account `admin` with the password
`remotepower` and the must-change flag. The installers and the Docker entrypoint make the first account themselves, but every other start held a credential that the whole world knew until
somebody signed in: whoever reached the sign-in page first signed in with it, chose the password, and owned the installation.

Now:

* a start with an empty store makes `admin` with a random password (24 characters from `secrets`) and writes it to `first-run-admin-password` in the data directory: mode 0600, written
  atomically, a link at that name replaced and never followed. The log says where the file is and never what is in it, and nothing else holds the password. The account keeps the
  must-change flag;
* `remotepower` is refused, the file's password signs in and is held at the forced change, and the file is gone once the password has changed, however it changes: the sign-in page, an
  administrator's reset, the deletion of the account, `remotepower-passwd`, and (at the next start) a restore that puts other users in place;
* RP_DEFAULT_ADMIN_PASSWORD names the password instead (development, tests, automation): no file, the same must-change flag;
* when the file cannot be written no account is made, because nobody could read its password;
* workers that start at the same moment make one account and one file that belong together;
* a test module that signs in as the default account has to get the variable (it goes through `e2e_harness.start_stack`, which passes it, or sets it), and a new one that does not fails here.
  The population is read from the syntax tree, with a control that plants a module of each kind.
"""
import ast
import contextlib
import io
import json
import os
import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-firstrun-'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stores_support as S  # noqa: E402

setUpModule, tearDownModule = S.set_up_module, S.tear_down_module
api = S.api
_TESTS = pathlib.Path(__file__).resolve().parent
_ROOT = _TESTS.parent
_CGI = _ROOT / 'server' / 'cgi-bin'
VAR = 'RP_DEFAULT_ADMIN_PASSWORD'
FILE_NAME = 'first-run-admin-password'
NEW_PW = 'Fresh-Passw0rd!-7'
DANA_PW = 'Dana-Passw0rd!-3'

# What a start of the server leaves, read in a process of its own (a real import of api.py over a data directory that the test chose). One JSON line on stdout.
DRIVER = r'''
import json, os, stat, sys
sys.path.insert(0, sys.argv[1])
import api
users = api.load(api.USERS_FILE) or {}
rec = users.get("admin")
path = str(api.FIRST_RUN_PASSWORD_FILE)
out = {"accounts": sorted(users), "flag": bool(rec and rec.get("must_change_password")), "role": rec and rec.get("role"), "file": path,
       "file_exists": os.path.lexists(path), "is_file": False, "mode": None, "password": None, "file_matches": None}
if out["file_exists"]:
    st = os.lstat(path)
    out["is_file"] = stat.S_ISREG(st.st_mode)
    out["mode"] = stat.S_IMODE(st.st_mode)
    try:
        out["password"] = open(path).read().strip()
    except OSError:
        out["password"] = None
    out["file_matches"] = bool(rec and out["password"] and api.verify_password(out["password"], rec["password_hash"]))
probe = os.environ.get("PROBE_PASSWORD") or "remotepower"
out["probe_works"] = bool(rec and api.verify_password(probe, rec["password_hash"]))
print(json.dumps(out))
'''


def _env(data_dir, **extra):
    """The environment of a start: no password variable unless the test gives one."""
    env = {k: v for k, v in os.environ.items() if k != VAR}
    env.update(RP_DATA_DIR=str(data_dir), PYTHONDONTWRITEBYTECODE='1', TMPDIR=os.environ.get('TMPDIR', tempfile.gettempdir()))
    env.update(extra)
    return env


def _run_driver(data_dir, **extra):
    p = subprocess.run([sys.executable, '-c', DRIVER, str(_CGI)], env=_env(data_dir, **extra), capture_output=True, text=True, timeout=600)
    return p


def _tree_text(root, skip=()):
    """Every byte under a folder as latin-1 text, except the named files: what a search for a password in the data directory reads."""
    out = []
    for dirpath, _dirs, names in os.walk(root):
        for n in names:
            full = os.path.join(dirpath, n)
            if full in skip or n.startswith('.' + FILE_NAME):
                continue
            try:
                with open(full, 'rb') as fh:
                    out.append(fh.read().decode('latin-1'))
            except OSError:
                pass
    return '\n'.join(out)


class TestARealFirstStart(unittest.TestCase):
    """An import of api.py in a process of its own, over an empty data directory, with and without the variable."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='rp-firstrun-start-')
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.pwfile = os.path.join(self.dir, FILE_NAME)

    def start(self, **extra):
        p = _run_driver(self.dir, **extra)
        self.assertEqual(p.returncode, 0, p.stderr[-3000:])
        return json.loads(p.stdout.strip().splitlines()[-1]), p.stderr

    def test_without_the_variable_a_random_password_is_in_a_file_that_only_the_service_user_reads(self):
        out, err = self.start()
        self.assertEqual(out['accounts'], ['admin'])
        self.assertEqual(out['role'], 'admin')
        self.assertTrue(out['flag'], 'the account must change its password at the first sign-in')
        self.assertTrue(out['file_exists'] and out['is_file'], out)
        self.assertEqual(out['mode'], 0o600, oct(out['mode'] or 0))
        self.assertEqual(os.path.realpath(out['file']), os.path.realpath(self.pwfile))
        self.assertGreaterEqual(len(out['password']), 20)
        self.assertTrue(out['file_matches'], 'the file must hold the password of the account')
        self.assertFalse(out['probe_works'], 'the old fixed password must not sign in')

    def test_the_log_says_where_the_file_is_and_nothing_holds_the_password_but_the_file(self):
        out, err = self.start()
        self.assertIn(self.pwfile, err)
        self.assertIn('one-time password', err)
        self.assertNotIn(out['password'], err)
        elsewhere = _tree_text(self.dir, skip=(self.pwfile,))
        self.assertNotIn(out['password'], elsewhere, 'the password may be in the file and nowhere else in the data directory')

    def test_two_first_starts_make_two_different_passwords(self):
        other = tempfile.mkdtemp(prefix='rp-firstrun-start2-')
        self.addCleanup(shutil.rmtree, other, True)
        a, _ = self.start()
        p = _run_driver(other)
        self.assertEqual(p.returncode, 0, p.stderr[-2000:])
        b = json.loads(p.stdout.strip().splitlines()[-1])
        self.assertNotEqual(a['password'], b['password'])
        self.assertGreaterEqual(len(b['password']), 20)

    def test_a_second_start_changes_nothing_and_keeps_the_file_while_it_is_true(self):
        a, _ = self.start()
        b, err = self.start()
        self.assertEqual(a['password'], b['password'])
        self.assertTrue(b['file_exists'] and b['file_matches'])
        self.assertNotIn('created the account', err, 'only the start that made the account says so')
        self.assertEqual(b['accounts'], ['admin'])

    def test_the_variable_gives_the_old_behaviour_and_no_file(self):
        out, err = self.start(**{VAR: 'remotepower'})
        self.assertEqual(out['accounts'], ['admin'])
        self.assertTrue(out['flag'])
        self.assertFalse(out['file_exists'], 'an explicit password has no file')
        self.assertTrue(out['probe_works'], 'the password the variable names is the one the account has')
        self.assertIn(VAR, err)

    def test_the_log_never_holds_the_password_that_the_variable_names(self):
        out, err = self.start(**{VAR: 'Explicit-Passw0rd-xyz', 'PROBE_PASSWORD': 'Explicit-Passw0rd-xyz'})
        self.assertTrue(out['probe_works'])
        self.assertNotIn('Explicit-Passw0rd-xyz', err)

    def test_a_file_that_an_earlier_start_left_does_not_outlive_an_account_made_with_the_variable(self):
        with open(self.pwfile, 'w') as fh:
            fh.write('left-by-an-earlier-start-1\n')
        out, _ = self.start(**{VAR: 'remotepower'})
        self.assertFalse(out['file_exists'])

    def test_a_file_that_an_earlier_start_left_is_replaced_when_the_account_is_made_again(self):
        with open(self.pwfile, 'w') as fh:
            fh.write('left-by-an-earlier-start-1\n')
        out, _ = self.start()
        self.assertNotEqual(out['password'], 'left-by-an-earlier-start-1')
        self.assertTrue(out['file_matches'])

    def test_a_file_that_is_not_the_accounts_password_is_removed_at_the_next_start(self):
        """A restore that puts other users in place, or an edit by hand, leaves a file for a password that no longer opens the account."""
        out, _ = self.start()
        self.assertTrue(out['file_exists'])
        with open(self.pwfile, 'w') as fh:
            fh.write('somebody-elses-password-1\n')
        out2, _ = self.start()
        self.assertFalse(out2['file_exists'], 'a file that does not verify against the account is deleted at the start')
        self.assertEqual(out2['accounts'], ['admin'])

    def test_when_the_file_cannot_be_written_no_account_is_made(self):
        os.mkdir(self.pwfile)                  # a folder sits where the file has to go
        out, err = self.start()
        self.assertEqual(out['accounts'], [], 'an account whose password nobody can read must not exist')
        self.assertIn('no account was created', err)
        self.assertIn('remotepower-passwd', err)

    def test_a_link_at_the_name_of_the_file_is_replaced_and_never_followed(self):
        victim = os.path.join(self.dir, 'victim.txt')
        with open(victim, 'w') as fh:
            fh.write('do not touch\n')
        os.symlink(victim, self.pwfile)
        out, _ = self.start()
        with open(victim) as fh:
            self.assertEqual(fh.read(), 'do not touch\n')
        self.assertTrue(out['is_file'], 'the name holds a regular file now, not the link')
        self.assertEqual(out['mode'], 0o600)
        self.assertTrue(out['file_matches'])


class TestWorkersThatStartAtTheSameMoment(unittest.TestCase):
    """Every gunicorn worker imports api.py and so runs the first-run check. One account, one file, and the file belongs to the account."""

    def test_four_processes_make_one_account_and_one_matching_file(self):
        data = tempfile.mkdtemp(prefix='rp-firstrun-race-')
        self.addCleanup(shutil.rmtree, data, True)
        procs = [subprocess.Popen([sys.executable, '-c', DRIVER, str(_CGI)], env=_env(data), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                 for _ in range(4)]
        results = [p.communicate(timeout=900) for p in procs]
        for p, (_out, err) in zip(procs, results):
            self.assertEqual(p.returncode, 0, err[-2000:])
        made = [err for _out, err in results if 'created the account' in err]
        self.assertEqual(len(made), 1, 'exactly one worker makes the account: %d did' % len(made))
        final = json.loads(_run_driver(data).stdout.strip().splitlines()[-1])
        self.assertEqual(final['accounts'], ['admin'])
        self.assertTrue(final['file_exists'] and final['file_matches'], 'the file must hold the password of the account that exists')
        self.assertEqual(final['mode'], 0o600)
        leftovers = [n for n in os.listdir(data) if n.startswith('.' + FILE_NAME)]
        self.assertEqual(leftovers, [], 'a temporary file of the writer was left behind')


class _Base(S.Case):
    """The real routes (the WSGI application) over stores of their own, with no account at all to begin with."""

    def setUp(self):
        for n in self.STORES:
            f = getattr(api, n, None)
            if f is not None:
                api.save(f, {})
        api.save(api.CONFIG_FILE, {'backup': {'enabled': False}})
        api._LOAD_CACHE.clear()
        self.now = int(time.time())
        self.pwfile = api.FIRST_RUN_PASSWORD_FILE
        self._clear_file()
        patcher = mock.patch.dict(os.environ)
        patcher.start()
        self.addCleanup(patcher.stop)
        os.environ.pop(VAR, None)
        self.addCleanup(self._clear_file)

    def _clear_file(self):
        if os.path.lexists(self.pwfile):
            os.unlink(self.pwfile)

    def first_start(self, **env):
        os.environ.update(env)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            api.ensure_default_user()
        api._LOAD_CACHE.clear()
        return err.getvalue()

    def file_password(self):
        return pathlib.Path(self.pwfile).read_text().strip()

    def login(self, name, password):
        return S.call('POST', '/api/login', {'username': name, 'password': password})

    def second_admin(self):
        self.add_user('dana', 'admin', DANA_PW)
        tok = self.sign_in('dana', DANA_PW)
        st, body = S.call('POST', '/api/auth/step-up', {'password': DANA_PW}, token=tok)
        self.assertEqual(st, 200, body)
        return tok


class TestTheSignInFlow(_Base):
    def test_remotepower_is_refused_the_files_password_signs_in_at_the_forced_change_and_the_file_goes_with_the_change(self):
        self.first_start()
        pw = self.file_password()
        st, body = self.login('admin', 'remotepower')
        self.assertEqual((st, body), (200, {'ok': False}), 'the fixed password of earlier releases must not sign in')
        self.assertTrue(os.path.lexists(self.pwfile), 'a refused sign-in changes nothing')

        st, body = self.login('admin', pw)
        self.assertEqual(st, 200, body)
        self.assertTrue(body['ok'] and body['must_change_password'], body)
        tok = body['token']
        st, body = S.call('GET', '/api/devices', token=tok)
        self.assertEqual(st, 403, body)
        self.assertTrue(body.get('must_change_password'), 'every route but the change is held until the password has changed')
        self.assertTrue(os.path.lexists(self.pwfile), 'still there: nothing has changed yet')

        st, body = S.call('POST', '/api/users/passwd', {'username': 'admin', 'old_password': pw, 'new_password': NEW_PW}, token=tok)
        self.assertEqual(st, 200, body)
        self.assertFalse(os.path.lexists(self.pwfile), 'the file goes when the password changes')

        st, body = self.login('admin', pw)
        self.assertEqual((st, body), (200, {'ok': False}), 'the one-time password stops working')
        st, body = self.login('admin', NEW_PW)
        self.assertEqual(st, 200, body)
        self.assertTrue(body['ok'])
        self.assertFalse(body['must_change_password'])

    def test_the_old_password_is_refused_over_and_over_without_touching_the_file(self):
        self.first_start()
        for _ in range(2):
            st, body = self.login('admin', 'remotepower')
            self.assertEqual((st, body), (200, {'ok': False}))
        self.assertTrue(os.path.lexists(self.pwfile))
        st, body = self.login('admin', self.file_password())
        self.assertEqual(st, 200)
        self.assertTrue(body['ok'], 'a few wrong guesses do not lock the account out of its own password')

    def test_an_administrators_reset_of_the_account_ends_the_file(self):
        self.first_start()
        pw = self.file_password()
        dana = self.second_admin()
        self.assertTrue(os.path.lexists(self.pwfile))
        st, body = S.call('POST', '/api/users/passwd', {'username': 'admin', 'new_password': NEW_PW}, token=dana)
        self.assertEqual(st, 200, body)
        self.assertFalse(os.path.lexists(self.pwfile), 'a reset gives the account a password the file does not hold')
        self.assertEqual(self.login('admin', pw), (200, {'ok': False}))

    def test_deleting_the_account_ends_the_file(self):
        self.first_start()
        dana = self.second_admin()
        self.assertTrue(os.path.lexists(self.pwfile))
        st, body = S.call('DELETE', '/api/users/admin', token=dana)
        self.assertEqual(st, 200, body)
        self.assertFalse(os.path.lexists(self.pwfile), 'the account that the password belongs to is gone')

    def test_the_change_of_another_accounts_password_leaves_the_file_alone(self):
        """Control: the file is the first-run account's, so the change of dana's own password does not touch it."""
        self.first_start()
        self.add_user('dana', 'admin', DANA_PW)
        tok = self.sign_in('dana', DANA_PW)
        st, body = S.call('POST', '/api/users/passwd', {'username': 'dana', 'old_password': DANA_PW, 'new_password': NEW_PW}, token=tok)
        self.assertEqual(st, 200, body)
        self.assertTrue(os.path.lexists(self.pwfile))

    def test_the_variable_gives_the_old_sign_in_and_still_forces_the_change(self):
        err = self.first_start(**{VAR: 'remotepower'})
        self.assertFalse(os.path.lexists(self.pwfile), 'no file for an explicit password')
        self.assertIn(VAR, err)
        st, body = self.login('admin', 'remotepower')
        self.assertEqual(st, 200, body)
        self.assertTrue(body['ok'] and body['must_change_password'], body)
        st, body = S.call('GET', '/api/devices', token=body['token'])
        self.assertEqual(st, 403)
        self.assertTrue(body.get('must_change_password'))


class TestTheFileAndTheLog(_Base):
    def test_the_file_is_a_regular_file_of_mode_0600_with_a_long_random_password(self):
        seen = set()
        for _ in range(5):
            self._clear_file()
            api.save(api.USERS_FILE, {})
            self.first_start()
            st = os.lstat(self.pwfile)
            self.assertTrue(stat.S_ISREG(st.st_mode))
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o600)
            pw = self.file_password()
            self.assertGreaterEqual(len(pw), 20)
            self.assertRegex(pw, r'^[A-Za-z0-9_-]+$')
            seen.add(pw)
        self.assertEqual(len(seen), 5, 'five first starts, five different passwords')

    def test_the_log_names_the_file_and_not_the_password_and_the_password_is_in_no_store(self):
        err = self.first_start()
        pw = self.file_password()
        self.assertIn(str(self.pwfile), err)
        self.assertNotIn(pw, err)
        for name in ('USERS_FILE', 'TOKENS_FILE', 'AUDIT_LOG_FILE', 'CONFIG_FILE'):
            self.assertNotIn(pw, json.dumps(api.load(getattr(api, name)) or {}), name)
        st, body = self.login('admin', pw)
        self.assertTrue(body['ok'])
        st, body = S.call('POST', '/api/users/passwd', {'username': 'admin', 'old_password': pw, 'new_password': NEW_PW}, token=body['token'])
        self.assertEqual(st, 200, body)
        self.assertNotIn(pw, json.dumps(api.load(api.AUDIT_LOG_FILE) or {}), 'the audit log holds who and what, never a password')

    def test_a_folder_at_the_name_of_the_file_means_no_account(self):
        os.mkdir(self.pwfile)
        self.addCleanup(lambda: os.path.isdir(self.pwfile) and os.rmdir(self.pwfile))
        err = self.first_start()
        self.assertEqual(api.load(api.USERS_FILE) or {}, {})
        self.assertIn('no account was created', err)
        os.rmdir(self.pwfile)                      # control: with the folder gone the same call makes the account
        self.first_start()
        self.assertEqual(sorted(api.load(api.USERS_FILE) or {}), ['admin'])


class TestWhatDecidesWhetherTheFileIsStillTrue(_Base):
    def make(self):
        self.first_start()
        return self.file_password()

    def test_a_file_that_is_true_is_kept(self):
        self.make()
        api.first_run_password_reconcile()
        self.assertTrue(os.path.lexists(self.pwfile))

    def test_a_flag_that_was_cleared_ends_it(self):
        self.make()
        users = api.load(api.USERS_FILE)
        users['admin'].pop('must_change_password')
        api.save(api.USERS_FILE, users)
        api._LOAD_CACHE.clear()
        api.first_run_password_reconcile()
        self.assertFalse(os.path.lexists(self.pwfile))

    def test_another_hash_ends_it(self):
        """What a restore of other users leaves: the account is there, flagged, with a password that is not the one in the file."""
        self.make()
        users = api.load(api.USERS_FILE)
        users['admin']['password_hash'] = api.hash_password('somebody-elses-password-1')
        api.save(api.USERS_FILE, users)
        api._LOAD_CACHE.clear()
        api.first_run_password_reconcile()
        self.assertFalse(os.path.lexists(self.pwfile))

    def test_no_account_ends_it(self):
        self.make()
        api.save(api.USERS_FILE, {'dana': {'password_hash': api.hash_password(DANA_PW), 'role': 'admin'}})
        api._LOAD_CACHE.clear()
        api.first_run_password_reconcile()
        self.assertFalse(os.path.lexists(self.pwfile))

    def test_a_caller_that_has_just_changed_the_account_ends_it_without_a_check(self):
        self.make()
        api.first_run_password_reconcile(changed=True)
        self.assertFalse(os.path.lexists(self.pwfile))

    def test_an_empty_or_unreadable_file_ends_it(self):
        self.make()
        pathlib.Path(self.pwfile).write_text('\n')
        api.first_run_password_reconcile()
        self.assertFalse(os.path.lexists(self.pwfile))

    def test_a_link_in_place_of_the_file_is_not_read_and_is_removed(self):
        self.make()
        os.unlink(self.pwfile)
        victim = pathlib.Path(self.pwfile).with_name('victim.txt')
        victim.write_text('whatever\n')
        self.addCleanup(lambda: victim.exists() and victim.unlink())
        os.symlink(victim, self.pwfile)
        api.first_run_password_reconcile()
        self.assertFalse(os.path.lexists(self.pwfile))
        self.assertEqual(victim.read_text(), 'whatever\n', 'the target of the link is not touched')


class TestRemotepowerPasswd(unittest.TestCase):
    """The console tool opens the same store as the server, so on an empty one it is the tool's own import that makes the first-run account."""

    TOOL = _ROOT / 'server' / 'remotepower-passwd'

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix='rp-firstrun-tool-')
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.pwfile = os.path.join(self.dir, FILE_NAME)

    def tool(self, text):
        env = _env(self.dir, RP_SERVER_DIR=str(_CGI), RP_API_ENV=os.path.join(self.dir, 'no-such-api.env'))
        p = subprocess.run([sys.executable, str(self.TOOL)], input=text, env=env, capture_output=True, text=True, timeout=600)
        self.assertEqual(p.returncode, 0, p.stdout[-1500:] + p.stderr[-1500:])
        return p

    def state(self, probe=None):
        extra = {'PROBE_PASSWORD': probe} if probe else {}
        p = _run_driver(self.dir, **extra)
        self.assertEqual(p.returncode, 0, p.stderr[-2000:])
        return json.loads(p.stdout.strip().splitlines()[-1])

    def test_setting_the_password_of_admin_with_the_tool_deletes_the_file(self):
        # option 1 (change a password), Enter for the one account 'admin', the password twice
        p = self.tool('1\n\nBrand-new-Passw0rd-7\nBrand-new-Passw0rd-7\n')
        self.assertIn('Password updated for', p.stdout)
        self.assertIn(FILE_NAME, p.stdout, 'the tool says that the one-time password of the first start exists, before it is changed')
        # looked at before any start of the server: the next start would delete a file that no longer holds the password anyway, and a test that read the file after it could not tell
        self.assertFalse(os.path.lexists(self.pwfile), 'the tool deletes the file itself, with the change')
        s = self.state(probe='Brand-new-Passw0rd-7')
        self.assertTrue(s['probe_works'], 'the account has the password that was typed')

    def test_adding_an_account_leaves_the_file_and_deleting_admin_removes_it(self):
        p = self.tool('2\nbob\nBob-Passw0rd-7!\nBob-Passw0rd-7!\n')
        self.assertIn("User 'bob' created", p.stdout)
        self.assertIn(FILE_NAME, p.stdout, 'a new account does not change the password of admin, and the tool says the file is still there')
        self.assertTrue(os.path.lexists(self.pwfile), 'the one-time password still belongs to admin')
        self.assertTrue(self.state()['file_exists'], 'and a start of the server keeps it while it is true')
        self.tool('3\nadmin\ny\n')
        self.assertFalse(os.path.lexists(self.pwfile), 'the tool deletes the file itself, with the account (looked at before any start of the server)')
        s = self.state()
        self.assertEqual(s['accounts'], ['bob'], 'admin is gone and bob is the account that is left')
        self.assertFalse(s['file_exists'])


# ── the test modules that sign in as the default account ─────────────────────────────────────────────────────────────────────────────────────

LITERAL = 'remotepower'
PW_KEYS = {'password', 'old_password'}

# Modules that use the literal as a password and are not the default account: each makes the account itself in the store and signs in with it. A listed module that stops doing
# that fails the listing test below, so the list only gets shorter.
OWN_ACCOUNT = {
    'test_password_history_max_age.py': 'adds the account `admin` to the store itself (add_user) with this password and signs in with it',
}


def _call_name(call):
    f = call.func
    return f.attr if isinstance(f, ast.Attribute) else getattr(f, 'id', '')


def default_sign_in_lines(tree):
    """Line numbers where the literal is used as a PASSWORD: a dict value under 'password' or 'old_password', a keyword `password=`, the value that a `.fill('#login-pass', ...)` types,
    and an argument of a call whose name says login, sign in, password check or passwd. (The literal as a format name, a client id or a logger name is not a sign-in.)"""
    hits = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Dict):
            for k, v in zip(node.keys, node.values):
                if isinstance(k, ast.Constant) and k.value in PW_KEYS and isinstance(v, ast.Constant) and v.value == LITERAL:
                    hits.append(v.lineno)
        elif isinstance(node, ast.Call):
            name = _call_name(node)
            consts = [a for a in node.args if isinstance(a, ast.Constant) and a.value == LITERAL]
            if name == 'fill' and len(node.args) >= 2 and isinstance(node.args[0], ast.Constant) and 'login-pass' in str(node.args[0].value):
                hits.extend(c.lineno for c in consts)
            for kw in node.keywords:
                if kw.arg in ('password', 'old_password', 'pw') and isinstance(kw.value, ast.Constant) and kw.value.value == LITERAL:
                    hits.append(kw.value.lineno)
            if consts and any(w in name.lower() for w in ('login', 'sign_in', 'signin', 'verify_password', 'hash_password', 'passwd')):
                hits.extend(c.lineno for c in consts)
    return sorted(set(hits))


def gets_the_variable(tree):
    """(names the variable in a string, reaches the server through e2e_harness.start_stack, which passes it)."""
    names_var = any(isinstance(n, ast.Constant) and n.value == VAR for n in ast.walk(tree))
    imports_harness = any((isinstance(n, ast.Import) and any(a.name.split('.')[0] == 'e2e_harness' for a in n.names))
                          or (isinstance(n, ast.ImportFrom) and (n.module or '').split('.')[0] == 'e2e_harness') for n in ast.walk(tree))
    starts_stack = any(isinstance(n, ast.Call) and _call_name(n) == 'start_stack' for n in ast.walk(tree))
    return names_var, (imports_harness and starts_stack)


def modules_that_sign_in_as_the_default_account():
    found = {}
    for p in sorted(_TESTS.glob('test_*.py')):
        text = p.read_text(encoding='utf-8')
        if LITERAL not in text:
            continue
        try:
            tree = ast.parse(text)
        except SyntaxError:
            continue
        lines = default_sign_in_lines(tree)
        if lines:
            found[p.name] = (lines,) + gets_the_variable(tree)
    return found


class TestEveryModuleThatSignsInAsTheDefaultAccountGetsThePassword(unittest.TestCase):
    def test_the_population_is_measured_and_not_empty(self):
        found = modules_that_sign_in_as_the_default_account()
        self.assertGreaterEqual(len(found), 15, 'the scan finds the browser tests and the tests of the default account: 21 when this was written; %s' % sorted(found))
        self.assertIn('test_v430_e2e.py', found)
        self.assertIn('test_v232.py', found)

    def test_each_one_sets_the_variable_or_goes_through_the_harness_that_does(self):
        missing = []
        for name, (lines, names_var, via_harness) in modules_that_sign_in_as_the_default_account().items():
            if not (names_var or via_harness) and name not in OWN_ACCOUNT:
                missing.append('%s (line %s)' % (name, lines[0]))
        self.assertEqual(missing, [], 'these modules sign in as `admin` with the password `remotepower`. A server that starts with no account has a random password unless '
                                      + VAR + ' is set: go through e2e_harness.start_stack (it sets the variable) or set the variable before the import, or list the module '
                                      'in OWN_ACCOUNT with the reason')

    def test_the_listed_modules_still_need_the_listing(self):
        found = modules_that_sign_in_as_the_default_account()
        for name in OWN_ACCOUNT:
            self.assertIn(name, found, '%s no longer signs in with the literal: take it off the list' % name)
            _lines, names_var, via_harness = found[name]
            self.assertFalse(names_var or via_harness, '%s now gets the variable: take it off the list' % name)

    def test_the_harness_passes_the_variable_to_the_server_and_to_its_one_shot_fix_up(self):
        src = (_TESTS / 'e2e_harness.py').read_text(encoding='utf-8')
        tree = ast.parse(src)
        self.assertRegex(src, r"(?m)^DEFAULT_ADMIN_PASSWORD = 'remotepower'$")
        passing = [n for n in ast.walk(tree) if isinstance(n, ast.Call) and _call_name(n) == 'dict'
                   and any(isinstance(a, ast.Attribute) and a.attr == 'environ' for a in n.args)
                   and any(k.arg == VAR for k in n.keywords)]
        self.assertGreaterEqual(len(passing), 2, 'the gunicorn process and the one-shot import that clears the flag both get %s' % VAR)

    def test_the_detector_sees_a_module_of_each_kind(self):
        """Control: the scan above has to be able to fail."""
        bare = "import e2e_harness\n\ndef t(page):\n    page.fill('#login-pass', 'remotepower')\n"                # signs in, never starts a stack
        harnessed = bare + "\nbase, stop = e2e_harness.start_stack()\n"
        named = "import os\nos.environ.setdefault('RP_DEFAULT_ADMIN_PASSWORD', 'remotepower')\n\ndef t(page):\n    page.fill('#login-pass', 'remotepower')\n"
        api_login = "def t(call):\n    return call('POST', '/api/login', {'username': 'admin', 'password': 'remotepower'})\n"
        not_a_sign_in = "doc = {'format': 'remotepower'}\nlogging.getLogger('remotepower')\nname = 'remotepower'\n"
        for label, source, expect_hit, expect_ok in (('bare', bare, True, False), ('harnessed', harnessed, True, True), ('named', named, True, True),
                                                     ('api login', api_login, True, False), ('not a sign-in', not_a_sign_in, False, True)):
            tree = ast.parse(source)
            hit = bool(default_sign_in_lines(tree))
            self.assertEqual(hit, expect_hit, label)
            if hit:
                self.assertEqual(any(gets_the_variable(tree)), expect_ok, label)


class TestTheLogOfTheFirstStartNeverNamesThePassword(unittest.TestCase):
    """The log says where the file is. No write to stderr in the function may reach the password, by name."""

    BANNED = {'password', 'explicit', 'password_hash'}

    @staticmethod
    def _stderr_write_names(fn):
        found = []
        for node in ast.walk(fn):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == 'write'
                    and isinstance(node.func.value, ast.Attribute) and node.func.value.attr == 'stderr'):
                found.append({n.id for a in node.args for n in ast.walk(a) if isinstance(n, ast.Name)})
        return found

    def test_no_log_line_of_ensure_default_user_reads_the_password(self):
        tree = ast.parse((_CGI / 'api.py').read_text(encoding='utf-8'))
        fn = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == 'ensure_default_user')
        writes = self._stderr_write_names(fn)
        self.assertGreaterEqual(len(writes), 3, 'one line for each way a first start ends: the file, the variable, the refusal')
        for names in writes:
            self.assertEqual(names & self.BANNED, set(), names)

    def test_the_check_sees_a_line_that_does_name_the_password(self):
        planted = ast.parse("import sys\ndef ensure_default_user():\n    password = 'x'\n    sys.stderr.write(f'created with {password}')\n").body[1]
        writes = self._stderr_write_names(planted)
        self.assertEqual(len(writes), 1)
        self.assertTrue(writes[0] & self.BANNED)


class TestWhatTheDocsAndThePackageSay(unittest.TestCase):
    def read(self, rel):
        return (_ROOT / rel).read_text(encoding='utf-8')

    def test_the_variable_and_the_file_are_documented_with_the_names_the_code_uses(self):
        env = self.read('docs/environment-variables.md')
        self.assertIn(api.FIRST_RUN_PASSWORD_ENV, env)
        self.assertIn(api.FIRST_RUN_PASSWORD_FILE.name, env)
        self.assertEqual(api.FIRST_RUN_PASSWORD_ENV, VAR)
        self.assertEqual(api.FIRST_RUN_PASSWORD_FILE.name, FILE_NAME)

    def test_no_guide_says_that_the_server_makes_admin_with_the_password_remotepower(self):
        old = re.compile(r'password\s+`remotepower`|admin\s*/\s*remotepower|`admin`\s*/\s*`remotepower`', re.I)
        allowed = {'docs/security.md': 'says what the password was before 8.0.2'}
        hits = []
        for p in sorted((_ROOT / 'docs').glob('*.md')):
            rel = 'docs/' + p.name
            if re.match(r'(v\d+\.\d+\.\d+|security-review-.*)\.md$', p.name):
                continue            # release notes and reviews record what was
            if old.search(p.read_text(encoding='utf-8')) and rel not in allowed:
                hits.append(rel)
        self.assertEqual(hits, [])
        self.assertIn('Before 8.0.2', self.read('docs/security.md'))

    def test_the_aur_message_points_at_the_file_and_no_longer_tells_the_operator_to_create_the_account(self):
        msg = self.read('packaging/aur/remotepower-server/remotepower-server.install')
        self.assertIn(FILE_NAME, msg)
        self.assertNotIn('Create the first admin user', msg)
        self.assertIn(FILE_NAME, self.read('packaging/aur/remotepower-server/README.md'))
        self.assertIn(FILE_NAME, self.read('docs/troubleshooting.md'))
        self.assertIn(FILE_NAME, self.read('docs/install.md'))


if __name__ == '__main__':
    unittest.main()
