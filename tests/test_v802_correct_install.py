#!/usr/bin/env python3
"""8.0.2: install.sh does what its flags and its help say, the account tool works on every storage backend, and the update script reads the settings its header names.

What each class holds (every one of them ran red on the tree before the change):

  * TestDryRun: `install.sh install --dry-run` and `uninstall --dry-run` were parsed and ignored, so a dry run installed or uninstalled for real. They list the steps now
    and change nothing. The same command without the flag still does the work, so an empty command cannot pass for a dry run.
  * TestPort: `--port N` only changed the preflight and the printed URL, while the nginx site it wrote listened on 443. It sets the HTTPS port of that site and of the
    redirect now. A port that cannot work (80, 0, text, above 65535) and a TLS mode with no site of ours (none, letsencrypt) are refused with exit 2 before anything is written.
  * TestStubs: the help listed `tls` and `passwd`, and both printed "wiring lands with the real install steps". They answer with where to go and exit 2, and the help lists neither.
  * TestPasswdTool: `remotepower-passwd` read and wrote /var/lib/remotepower/users.json, which only the JSON backend has, so docs/security.md's "break-glass route" stopped with
    "users file not found" on SQLite and PostgreSQL, or changed a copy the server never read. It opens the store through the server's own storage layer now, takes the backend
    from /etc/remotepower/api.env as the server does, and says which backend it opened. The PostgreSQL case runs when RP_PG_TEST_DSN (or ~/.rp_pg_test_dsn) names a throwaway database.
  * TestUpdateScript: remotepower-server-update.sh documented its settings as living in api.env, and read the environment only, which sudo and the path unit do not hand on. Its
    git branch looked in /var/www/remotepower, which holds a clone only if you made one, so on a standard install it never ran. `--show-settings` prints what it would use.
  * TestText: the installers, the agents' help and the pages named a button that does not exist (Add device, Add host), the one-line command was labelled Linux / macOS
    although the script has no macOS branch, and the Windows hint said it needs Python while the script installs it.
  * TestTheEnrolmentSecretStaysOffTheCommandLine: the two installers the one-line command runs (`/install`, `/install.ps1`) and install-client.sh handed the enrolment token or
    PIN to the agent as an argument, which every user of the host reads in the process list for the seconds enrolment takes, although the 7.5.0 review moved the three
    installers it looked at to the environment. They use REMOTEPOWER_ENROLL_TOKEN and REMOTEPOWER_ENROLL_PIN now, and a scan of every script that enrols holds the class.
"""
import os
import re
import shutil
import site
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
INSTALL = ROOT / 'install.sh'
UPDATE = ROOT / 'packaging' / 'remotepower-server-update.sh'
TOOL = ROOT / 'server' / 'remotepower-passwd'
CGI_BIN = ROOT / 'server' / 'cgi-bin'
BASH = shutil.which('bash')

_STORAGE_VARS = ('RP_STORAGE_BACKEND', 'RP_PG_DSN', 'RP_PG_READ_DSN', 'RP_DATA_DIR', 'RP_API_ENV', 'RP_INSTALL_DIR', 'RP_UPDATE_REF', 'RP_API_SERVICE', 'RP_PKG_NAME')


def _clean_env(**extra):
    env = {k: v for k, v in os.environ.items() if k not in _STORAGE_VARS}
    # the tool runs with a home of its own: keep the account's package folder in reach, where a developer's psycopg may live
    env.update({'NO_COLOR': '1', 'TERM': 'dumb', 'PYTHONDONTWRITEBYTECODE': '1', 'PYTHONUSERBASE': site.getuserbase()})
    env.update(extra)
    return env


def _run(args, input_text=None, env=None, timeout=180):
    # a new session has no controlling terminal, so getpass reads the pipe like the tool does under a script
    return subprocess.run(args, input=input_text, capture_output=True, text=True, env=env or _clean_env(), cwd=str(ROOT), timeout=timeout, start_new_session=True)


def _snapshot(root):
    """Every file and link under root with its size and time. The installer links the site into conf.d by an absolute path, which dangles in a sandbox, so a link is read as a link."""
    out = {}
    for p in sorted(root.rglob('*')):
        st = p.lstat()
        if not p.is_dir() or p.is_symlink():
            out[str(p.relative_to(root))] = (st.st_size, st.st_mtime_ns)
    return out


@unittest.skipUnless(BASH, 'needs bash')
class _Sandbox(unittest.TestCase):

    def setUp(self):
        self.sb = Path(tempfile.mkdtemp(prefix='rp-v802-inst-'))
        self.addCleanup(shutil.rmtree, self.sb, ignore_errors=True)

    def install(self, *extra, tls='none'):
        return _run([BASH, str(INSTALL), 'install', '--unattended', '--host', 'rp.example.com', '--tls', tls, '--admin-pass', 'a-long-test-pass-1',
                     '--sandbox', str(self.sb), *extra])

    def uninstall(self, *extra):
        return _run([BASH, str(INSTALL), 'uninstall', '--sandbox', str(self.sb), *extra])


class TestDryRun(_Sandbox):

    def test_a_dry_run_install_lists_the_steps_and_creates_nothing(self):
        r = self.install('--dry-run')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(_snapshot(self.sb), {}, 'a dry run wrote into the root it was given')
        self.assertEqual(list(self.sb.iterdir()), [], 'a dry run created a folder')
        self.assertIn('would:', r.stdout)
        self.assertIn('Dry run: nothing was changed', r.stdout)
        self.assertNotIn('RemotePower is live', r.stdout, 'a dry run printed the card of a finished install')
        self.assertNotIn('a-long-test-pass-1', r.stdout + r.stderr)

    def test_the_same_command_without_the_flag_installs(self):
        """The control: a dry run is only a dry run if the command it stands in for does something."""
        r = self.install()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertTrue((self.sb / 'etc' / 'nginx' / 'sites-available' / 'remotepower').is_file())
        self.assertTrue((self.sb / 'var' / 'lib' / 'remotepower' / 'users.json').is_file())
        self.assertGreater(len(_snapshot(self.sb)), 100)

    def test_a_dry_run_makes_and_shows_no_password(self):
        r = _run([BASH, str(INSTALL), 'install', '--unattended', '--host', 'rp.example.com', '--tls', 'none', '--sandbox', str(self.sb), '--dry-run'])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertNotIn('shown once', r.stdout)
        self.assertEqual(_snapshot(self.sb), {})

    def test_a_dry_run_plans_the_optional_parts_it_was_asked_for(self):
        r = self.install('--dry-run', '--with-postgres', '--with-scheduler')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('postgres-setup.sh', r.stdout)
        self.assertIn('remotepower-scheduler.service', r.stdout)
        plain = self.install('--dry-run')
        self.assertNotIn('postgres-setup.sh', plain.stdout)

    def test_a_dry_run_uninstall_removes_nothing(self):
        self.assertEqual(self.install().returncode, 0)
        before = _snapshot(self.sb)
        r = self.uninstall('--dry-run')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(_snapshot(self.sb), before, 'a dry-run uninstall changed the install')
        self.assertIn('Dry run: nothing was changed', r.stdout)
        self.assertIn('keep', r.stdout)
        purge = self.uninstall('--dry-run', '--purge')
        self.assertEqual(_snapshot(self.sb), before)
        self.assertIn('DELETE', purge.stdout)

    def test_the_uninstall_it_stands_in_for_removes_the_server_and_keeps_the_data(self):
        self.assertEqual(self.install().returncode, 0)
        r = self.uninstall()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertFalse((self.sb / 'var' / 'www' / 'remotepower').exists())
        self.assertFalse((self.sb / 'etc' / 'nginx' / 'sites-available' / 'remotepower').exists())
        self.assertTrue((self.sb / 'var' / 'lib' / 'remotepower' / 'users.json').is_file(), 'the data went without --purge')
        self.assertEqual(self.uninstall('--purge').returncode, 0)
        self.assertFalse((self.sb / 'var' / 'lib' / 'remotepower').exists())

    def test_the_uninstall_says_what_it_leaves_behind(self):
        """It removes what install.sh wrote. The push daemon, the scanner and the rest are not its to remove, and it said "uninstalled" and stopped."""
        self.assertEqual(self.install().returncode, 0)
        r = self.uninstall()
        self.assertIn('Not removed', r.stdout)
        for name in ('push', 'scanner', 'web terminal', 'SSH gateway', 'path units'):
            self.assertIn(name, r.stdout)


class TestPort(_Sandbox):

    VHOST = Path('etc') / 'nginx' / 'sites-available' / 'remotepower'

    def vhost(self):
        return (self.sb / self.VHOST).read_text()

    def test_a_port_is_written_into_the_site_and_the_redirect(self):
        r = self.install('--port', '8443', tls='byo')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        site = self.vhost()
        self.assertIn('listen 8443 ssl;', site)
        self.assertIn('listen [::]:8443 ssl;', site)
        self.assertIn('return 301 https://$host:8443$request_uri;', site)
        self.assertNotIn('listen 443', site)
        self.assertIn('https://rp.example.com:8443', r.stdout, 'the printed URL has to name the port the site listens on')

    def test_the_default_port_and_a_zero_padded_default_write_443(self):
        for args in ((), ('--port', '443'), ('--port', '0443')):
            with self.subTest(args=args):
                shutil.rmtree(self.sb); self.sb.mkdir()
                r = self.install(*args, tls='byo')
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                site = self.vhost()
                self.assertIn('listen 443 ssl;', site)
                self.assertIn('return 301 https://$host$request_uri;', site)
                self.assertNotIn(':443', r.stdout.split('RemotePower is live')[-1].split('Next:')[0].replace('[::]:443', ''))

    @unittest.skipUnless(shutil.which('openssl'), 'the self-signed mode makes a certificate with openssl')
    def test_a_port_works_with_a_self_signed_certificate(self):
        r = self.install('--port', '8443', tls='self-signed')
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('listen 8443 ssl;', self.vhost())
        self.assertTrue((self.sb / 'etc' / 'remotepower' / 'tls' / 'ca.crt').is_file())

    def test_a_port_that_cannot_work_is_refused_before_anything_is_written(self):
        for port in ('80', '0', 'abc', '70000', '-1', '99999999999999999999', '44 3'):
            with self.subTest(port=port):
                r = self.install('--port', port, tls='byo')
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn('--port must be a number', r.stdout + r.stderr)
                self.assertEqual(_snapshot(self.sb), {}, 'a refused port still installed')

    def test_a_mode_without_a_site_of_ours_refuses_a_port_instead_of_ignoring_it(self):
        for tls in ('none', 'letsencrypt'):
            with self.subTest(tls=tls):
                r = self.install('--port', '8443', tls=tls)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn('--port applies to the HTTPS site', r.stdout + r.stderr)
                self.assertEqual(_snapshot(self.sb), {})

    def test_the_help_says_where_a_port_applies(self):
        r = _run([BASH, str(INSTALL), '--help'])
        line = next(ln for ln in r.stdout.splitlines() if '--port N' in ln)
        self.assertIn('self-signed or byo', line)


@unittest.skipUnless(BASH, 'needs bash')
class TestStubs(unittest.TestCase):

    def test_tls_and_passwd_say_where_to_go_and_fail(self):
        for cmd, pointer in (('tls', 'gen-ca.sh'), ('passwd', 'remotepower-passwd')):
            with self.subTest(cmd=cmd):
                r = _run([BASH, str(INSTALL), cmd])
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIn(f"has no '{cmd}' command", r.stdout + r.stderr)
                self.assertIn(pointer, r.stdout + r.stderr)
                self.assertNotIn('wiring lands', r.stdout + r.stderr)

    def test_the_help_and_the_header_list_neither(self):
        r = _run([BASH, str(INSTALL), '--help'])
        self.assertEqual(r.returncode, 0)
        commands = r.stdout.split('Commands:')[1].split('Options:')[0]
        names = [ln.split()[0] for ln in commands.splitlines() if ln.startswith('  ') and not ln.startswith('   ')]
        self.assertEqual(names, ['install', 'uninstall', 'update', 'doctor', 'agent'])
        header = INSTALL.read_text().split('set -euo pipefail')[0]
        self.assertNotIn('NOT YET WIRED', header)
        self.assertNotIn('not yet wired', header.lower())


# The account tool -----------------------------------------------------------------------------------------------------------------------------------------------------------

_READ = textwrap.dedent('''
    import json, sys
    sys.path.insert(0, %r)
    import api
    users = api.load(api.USERS_FILE) or {}
    checks = json.loads(sys.argv[1]) if len(sys.argv) > 1 else {}
    print(json.dumps({'users': sorted(users),
                      'verified': {u: api.verify_password(pw, users[u]['password_hash']) if u in users else None for u, pw in checks.items()}}))
''') % str(CGI_BIN)


class _Tool(unittest.TestCase):
    """Drives server/remotepower-passwd as an administrator would, one menu choice per run, and reads the store back the way the server does."""

    BACKEND = 'json'

    def setUp(self):
        self.data = Path(tempfile.mkdtemp(prefix='rp-v802-pw-'))
        self.addCleanup(shutil.rmtree, self.data, ignore_errors=True)
        os.chmod(self.data, 0o700)
        self.home = Path(tempfile.mkdtemp(prefix='rp-v802-home-'))
        self.addCleanup(shutil.rmtree, self.home, ignore_errors=True)

    def env(self, **extra):
        env = _clean_env(HOME=str(self.home), RP_DATA_DIR=str(self.data), RP_API_ENV=str(self.home / 'no-such-api.env'))
        if self.BACKEND:
            env['RP_STORAGE_BACKEND'] = self.BACKEND
        env.update(extra)
        return env

    def tool(self, *lines, **extra):
        return _run([sys.executable, str(TOOL)], input_text=''.join(f'{ln}\n' for ln in lines), env=self.env(**extra))

    def server_view(self, **checks):
        import json
        r = _run([sys.executable, '-c', _READ, json.dumps(checks)], env=self.env())
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return json.loads(r.stdout.strip().splitlines()[-1])


class _ToolOnABackend:
    """The same checks for each backend; a subclass names it."""

    def test_an_added_user_is_in_the_store_the_server_reads_and_can_sign_in(self):
        r = self.tool('2', 'alice', 'secret-one-1', 'secret-one-1')
        self.assertIn("User 'alice' created", r.stdout, r.stdout + r.stderr)
        view = self.server_view(alice='secret-one-1')
        self.assertIn('alice', view['users'])
        self.assertIs(view['verified']['alice'], True)
        self.assertIn(f'the {self.BACKEND} backend', r.stdout, 'the tool did not say which backend it opened')

    def test_a_changed_password_is_the_one_the_server_checks(self):
        self.tool('2', 'alice', 'secret-one-1', 'secret-one-1')
        r = self.tool('1', 'alice', 'secret-two-2', 'secret-two-2')
        self.assertIn("Password updated for 'alice'", r.stdout, r.stdout + r.stderr)
        view = self.server_view(alice='secret-two-2')
        self.assertIs(view['verified']['alice'], True)
        self.assertIs(self.server_view(alice='secret-one-1')['verified']['alice'], False, 'the old password still works')

    def test_a_deleted_user_is_gone_and_the_last_one_cannot_be_deleted(self):
        self.tool('2', 'alice', 'secret-one-1', 'secret-one-1')
        r = self.tool('3', 'alice', 'y')
        self.assertIn("User 'alice' deleted", r.stdout, r.stdout + r.stderr)
        self.assertNotIn('alice', self.server_view()['users'])
        last = self.tool('3')
        self.assertIn('Cannot delete the last admin user', last.stdout)
        self.assertNotEqual(last.returncode, 0)
        self.assertEqual(self.server_view()['users'], ['admin'])

    def test_a_second_user_with_the_same_name_is_refused(self):
        self.tool('2', 'alice', 'secret-one-1', 'secret-one-1')
        r = self.tool('2', 'alice', 'secret-two-2', 'secret-two-2')
        self.assertIn('already exists', r.stdout)
        self.assertIs(self.server_view(alice='secret-one-1')['verified']['alice'], True, 'the second run replaced the first account')

    def test_the_list_shows_the_accounts_of_the_store(self):
        self.tool('2', 'alice', 'secret-one-1', 'secret-one-1')
        r = self.tool('4')
        self.assertIn('alice', r.stdout)
        self.assertIn('admin', r.stdout)

    def test_a_data_folder_that_is_not_there_is_a_message_and_not_a_traceback(self):
        r = self.tool('4', RP_DATA_DIR=str(self.data / 'missing'))
        self.assertEqual(r.returncode, 1)
        self.assertIn('does not exist', r.stdout)
        self.assertNotIn('Traceback', r.stdout + r.stderr)


class TestPasswdToolJson(_ToolOnABackend, _Tool):
    BACKEND = 'json'

    def test_the_account_file_is_the_one_the_json_backend_reads(self):
        self.tool('2', 'alice', 'secret-one-1', 'secret-one-1')
        self.assertIn('alice', (self.data / 'users.json').read_text())


class TestPasswdToolSqlite(_ToolOnABackend, _Tool):
    BACKEND = 'sqlite'

    def test_no_users_file_appears_beside_the_database(self):
        """The old tool wrote /var/lib/remotepower/users.json, or stopped on its absence: a file the SQLite server never reads."""
        self.tool('2', 'alice', 'secret-one-1', 'secret-one-1')
        self.assertTrue((self.data / 'remotepower.db').is_file())
        self.assertFalse((self.data / 'users.json').exists(), 'the tool wrote the JSON file on a SQLite install')

    def test_a_stale_users_file_left_by_a_move_to_the_database_is_not_the_one_changed(self):
        stale = self.data / 'users.json'
        stale.write_text('{"ghost": {"password_hash": "x", "role": "admin"}}')
        self.tool('2', 'alice', 'secret-one-1', 'secret-one-1')
        self.assertEqual(stale.read_text(), '{"ghost": {"password_hash": "x", "role": "admin"}}')
        self.assertNotIn('ghost', self.server_view()['users'])


class TestPasswdToolTakesTheBackendFromApiEnv(_Tool):
    """The server's unit reads /etc/remotepower/api.env, and the backend can be set there. The tool runs from a shell that has none of it."""

    BACKEND = ''

    def write_env(self, text):
        path = self.home / 'api.env'
        path.write_text(text)
        return str(path)

    def test_the_backend_named_in_the_file_is_the_backend_opened(self):
        env_file = self.write_env('# a comment\nRP_STORAGE_BACKEND=sqlite\nRP_LOG_LEVEL="info"\n')
        r = self.tool('2', 'alice', 'secret-one-1', 'secret-one-1', RP_API_ENV=env_file)
        self.assertIn('the sqlite backend', r.stdout, r.stdout + r.stderr)
        self.assertTrue((self.data / 'remotepower.db').is_file())
        self.assertFalse((self.data / 'users.json').exists())

    def test_the_shells_own_environment_wins_over_the_file(self):
        env_file = self.write_env('RP_STORAGE_BACKEND=sqlite\n')
        r = self.tool('4', RP_API_ENV=env_file, RP_STORAGE_BACKEND='json')
        self.assertIn('the json backend', r.stdout, r.stdout + r.stderr)

    def test_without_the_file_or_a_marker_it_is_the_json_backend_like_the_server(self):
        r = self.tool('4')
        self.assertIn('the json backend', r.stdout, r.stdout + r.stderr)

    def test_a_marker_in_the_data_folder_is_followed_when_nothing_else_names_a_backend(self):
        (self.data / 'storage_backend.json').write_text('{"backend": "sqlite"}')
        r = self.tool('2', 'alice', 'secret-one-1', 'secret-one-1')
        self.assertIn('the sqlite backend', r.stdout, r.stdout + r.stderr)

    def test_the_file_is_read_as_text_and_never_run(self):
        """A line that is a command is not one: the file is the server's EnvironmentFile, not a shell script."""
        marker = self.home / 'ran'
        env_file = self.write_env(f'RP_STORAGE_BACKEND=sqlite; touch {marker}\n$(touch {marker})\nRP_EXTRA=`touch {marker}`\n')
        self.tool('4', RP_API_ENV=env_file)
        self.assertFalse(marker.exists())

    def test_the_parser_reads_quotes_and_the_last_line(self):
        import importlib.machinery
        import importlib.util
        loader = importlib.machinery.SourceFileLoader('remotepower_passwd_under_test', str(TOOL))
        spec = importlib.util.spec_from_loader(loader.name, loader)
        mod = importlib.util.module_from_spec(spec)
        old = {k: os.environ.get(k) for k in ('RP_API_ENV', 'RP_DATA_DIR')}
        os.environ['RP_API_ENV'] = str(self.home / 'none.env')
        try:
            loader.exec_module(mod)
        finally:
            for k, v in old.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
        path = self.write_env('RP_A=one\nRP_A="two"\n  RP_B = spaced\nRP_C=\'single quoted\'\nOTHER=1\nRP_D=a b c  \n#RP_E=1\nRP_F=\n')
        self.assertEqual(mod._env_file_values(path), {'RP_A': 'two', 'RP_C': 'single quoted', 'RP_D': 'a b c', 'RP_F': ''})
        self.assertEqual(mod._env_file_values(self.home / 'missing.env'), {})


def _pg_dsn():
    # its own database when one is named, so this module's TRUNCATE does not meet the truncates of tests.test_pg in a parallel run
    dsn = os.environ.get('RP_PG_TEST_DSN_TOOL') or os.environ.get('RP_PG_TEST_DSN')
    if dsn:
        return dsn
    f = Path.home() / '.rp_pg_test_dsn'
    try:
        return f.read_text().strip() if f.exists() else ''
    except OSError:
        return ''


_PG_DSN = _pg_dsn()
_PG_SKIP = 'no PostgreSQL DSN (set RP_PG_TEST_DSN or ~/.rp_pg_test_dsn)'
if _PG_DSN and not os.environ.get('RP_PG_REQUIRE'):
    try:
        import psycopg as _probe
        _probe.connect(_PG_DSN, connect_timeout=3).close()
    except Exception as _e:
        _PG_DSN = ''
        _PG_SKIP = f'PostgreSQL DSN configured but unreachable ({type(_e).__name__})'


@unittest.skipUnless(_PG_DSN, _PG_SKIP)
class TestPasswdToolPostgres(_ToolOnABackend, _Tool):
    """Runs against a throwaway database, as tests/test_pg.py does: its tables are emptied before and after."""

    BACKEND = 'postgres'

    def env(self, **extra):
        return super().env(RP_PG_DSN=_PG_DSN, **extra)

    def _truncate(self):
        sys.path.insert(0, str(CGI_BIN))
        import storage_pg
        storage_pg.configure_dsn(_PG_DSN)
        conn = storage_pg._connect(None)
        for t in ('kv', 'devices', 'entity', 'listrow', 'file_meta', 'metric_samples'):
            conn.execute(f'TRUNCATE {t}')

    def setUp(self):
        super().setUp()
        self._truncate()
        self.addCleanup(self._truncate)

    def test_no_users_file_appears_in_the_data_folder(self):
        self.tool('2', 'alice', 'secret-one-1', 'secret-one-1')
        self.assertFalse((self.data / 'users.json').exists(), 'the tool wrote the JSON file on a PostgreSQL install')


# Update script ---------------------------------------------------------------------------------------------------------------------------------------------------------------

@unittest.skipUnless(BASH, 'needs bash')
class TestUpdateScript(unittest.TestCase):

    def setUp(self):
        self.etc = Path(tempfile.mkdtemp(prefix='rp-v802-etc-'))
        self.addCleanup(shutil.rmtree, self.etc, ignore_errors=True)
        self.bin = Path(tempfile.mkdtemp(prefix='rp-v802-bin-'))
        self.addCleanup(shutil.rmtree, self.bin, ignore_errors=True)

    def settings(self, env_text=None, rp_env=None, extra_env=None, as_root=False):
        api_env = self.etc / 'api.env'
        if env_text is not None:
            api_env.write_text(env_text)
        if rp_env is not None:
            (self.etc / 'rp.env').write_text(rp_env)
        env = _clean_env(RP_API_ENV=str(api_env), **(extra_env or {}))
        if as_root:
            # a stand-in for stat that says root owns the checkout: the test cannot make a folder that root owns
            shim = self.bin / 'stat'
            shim.write_text('#!/bin/sh\necho 0\n')
            shim.chmod(0o755)
            env['PATH'] = f'{self.bin}:{env.get("PATH", "")}'
        r = _run([BASH, str(UPDATE), '--show-settings'], env=env)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return dict(line.split('=', 1) for line in r.stdout.splitlines() if '=' in line)

    def test_the_defaults_are_the_documented_ones(self):
        got = self.settings()
        self.assertEqual((got['install_dir'], got['api_service'], got['pkg_name']), ('/var/www/remotepower', 'remotepower-wsgi', 'remotepower-server'))
        self.assertEqual(got['update_ref'], 'latest release tag')

    def test_a_setting_in_api_env_reaches_the_script(self):
        got = self.settings('# RP_INSTALL_DIR=/not/this\nRP_PG_DSN=postgresql://u:p@h/db\nRP_UPDATE_REF="v9.9.9"\nRP_API_SERVICE=custom-wsgi\nRP_PKG_NAME=\'my-pkg\'\nRP_INSTALL_DIR=/srv/first\nRP_INSTALL_DIR=/srv/second\n')
        self.assertEqual((got['install_dir'], got['update_ref'], got['api_service'], got['pkg_name']), ('/srv/second', 'v9.9.9', 'custom-wsgi', 'my-pkg'))

    def test_the_environment_wins_over_the_file(self):
        got = self.settings('RP_UPDATE_REF=v1.0.0\nRP_INSTALL_DIR=/srv/file\n', extra_env={'RP_UPDATE_REF': 'v2.0.0'})
        self.assertEqual((got['update_ref'], got['install_dir']), ('v2.0.0', '/srv/file'))

    def test_the_file_is_read_as_text_and_never_run(self):
        marker = self.etc / 'ran'
        self.settings(f'RP_UPDATE_REF=v1; touch {marker}\n$(touch {marker})\nRP_PKG_NAME=`touch {marker}`\n')
        self.assertFalse(marker.exists())

    def test_the_checkout_the_installer_recorded_is_the_default_when_root_owns_it(self):
        clone = self.etc / 'clone'
        (clone / '.git').mkdir(parents=True)
        got = self.settings('', rp_env=f'RP_SRC={clone}\nRP_BACKEND=json\n', as_root=True)
        self.assertEqual(got['install_dir'], str(clone), 'a standard install never reached its git branch: the default was the web root, which holds no clone')

    def test_a_recorded_checkout_that_another_account_owns_is_not_taken(self):
        """Git refuses a checkout of another owner once root runs it, and it would run that owner's repository configuration as root."""
        clone = self.etc / 'clone'
        (clone / '.git').mkdir(parents=True)
        got = self.settings('', rp_env=f'RP_SRC={clone}\n')
        self.assertEqual(got['install_dir'], '/var/www/remotepower')

    def test_a_recorded_folder_that_is_not_a_clone_is_not_taken(self):
        folder = self.etc / 'copy'
        folder.mkdir()
        got = self.settings('', rp_env=f'RP_SRC={folder}\n', as_root=True)
        self.assertEqual(got['install_dir'], '/var/www/remotepower')

    def test_an_explicit_install_dir_beats_the_recorded_checkout(self):
        clone = self.etc / 'clone'
        (clone / '.git').mkdir(parents=True)
        got = self.settings('RP_INSTALL_DIR=/srv/explicit\n', rp_env=f'RP_SRC={clone}\n', as_root=True)
        self.assertEqual(got['install_dir'], '/srv/explicit')

    def test_the_header_names_the_settings_it_reads(self):
        head = UPDATE.read_text().split('set -euo pipefail')[0]
        for name in ('RP_INSTALL_DIR', 'RP_API_SERVICE', 'RP_UPDATE_REF', 'RP_PKG_NAME', '--show-settings'):
            self.assertIn(name, head)
        self.assertNotIn("in the API unit's EnvironmentFile", head, 'the old text promised what the API unit cannot hand on')


_GIT_ENV = dict(os.environ, GIT_CONFIG_GLOBAL='/dev/null', GIT_CONFIG_SYSTEM='/dev/null', GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@example.com',
                GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@example.com', GIT_TERMINAL_PROMPT='0')
_DEPLOY = """#!/usr/bin/env bash
echo "deploy $(cat "$(dirname "$0")/VERSION.txt")" >> "$DEPLOY_LOG"
exit 0
"""


def _git(cwd, *args):
    return subprocess.run(['git', *args], cwd=cwd, env=_GIT_ENV, capture_output=True, text=True, check=True).stdout.strip()


@unittest.skipUnless(BASH and shutil.which('git'), 'needs bash and git')
class TestUpdateScriptOnAStandardInstall(unittest.TestCase):
    """Runs the script's git branch for real against a repository in a temporary folder, the way tests/test_v802_server_update_script.py does, with the settings in the
    two files a standard install has: the checkout recorded in rp.env by the installer, and the tuning in api.env. `id` answers root so the script does not go through sudo."""

    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix='rp-v802-upd-'))
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.origin = self.root / 'origin'
        self.origin.mkdir()
        _git(self.origin, 'init', '-q')
        self.release('8.0.1')
        subprocess.run(['git', 'clone', '-q', str(self.origin), str(self.root / 'clone')], env=_GIT_ENV, check=True, capture_output=True)
        self.etc = self.root / 'etc'
        self.etc.mkdir()
        self.bin = self.root / 'bin'
        self.bin.mkdir()
        shims = {'id': '#!/bin/sh\n[ "$1" = "-u" ] && { echo 0; exit 0; }\nexec /usr/bin/id "$@"\n',
                 'stat': '#!/bin/sh\necho 0\n',        # root owns the checkout: the test cannot make a folder that root owns
                 'systemctl': '#!/bin/sh\ncase "$1" in list-unit-files) echo "remotepower-wsgi.service enabled" ;; is-active) exit 1 ;; esac\nexit 0\n'}
        for name, body in shims.items():
            (self.bin / name).write_text(body)
            os.chmod(self.bin / name, 0o755)

    def release(self, version):
        (self.origin / 'VERSION.txt').write_text(version + '\n')
        (self.origin / 'deploy-server.sh').write_text(_DEPLOY)
        os.chmod(self.origin / 'deploy-server.sh', 0o755)
        _git(self.origin, 'add', '-A')
        _git(self.origin, 'commit', '-q', '-m', 'release ' + version)
        _git(self.origin, 'tag', 'v' + version)

    def run_script(self, **extra_env):
        env = dict(_GIT_ENV, PATH=f'{self.bin}:{os.environ["PATH"]}', RP_API_ENV=str(self.etc / 'api.env'), DEPLOY_LOG=str(self.root / 'deploy.log'), RP_IN_CONTAINER='0')
        env.update(extra_env)
        return subprocess.run(['bash', str(UPDATE)], env=env, capture_output=True, text=True, timeout=120, cwd=str(self.root))

    def installed(self):
        return (self.root / 'clone' / 'VERSION.txt').read_text().strip()

    def test_the_checkout_the_installer_recorded_is_updated_without_a_setting(self):
        self.release('8.0.2')
        (self.etc / 'rp.env').write_text(f'RP_SRC={self.root / "clone"}\nRP_BACKEND=json\n')
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('git checkout at', r.stdout, 'the script did not take the git branch')
        self.assertEqual(self.installed(), '8.0.2')
        self.assertEqual((self.root / 'deploy.log').read_text().split('\n')[:1], ['deploy 8.0.2'])

    def test_without_a_record_or_a_setting_it_does_not_find_a_checkout(self):
        """The control: the default folder holds no clone, so the script ends in its "could not detect" answer and the clone is left alone."""
        self.release('8.0.2')
        r = self.run_script()
        self.assertNotEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn('could not detect a known install type', r.stdout + r.stderr)
        self.assertEqual(self.installed(), '8.0.1')

    def test_the_release_named_in_api_env_is_the_one_it_moves_to(self):
        self.release('8.0.2')
        self.release('8.0.3')
        (self.etc / 'api.env').write_text(f'RP_INSTALL_DIR={self.root / "clone"}\nRP_UPDATE_REF=v8.0.2\n')
        r = self.run_script()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(self.installed(), '8.0.2', 'the pin in api.env did not reach the script, so it took the newest release: ' + r.stdout)


# Text that named something that is not there ---------------------------------------------------------------------------------------------------------------------------------

class TestText(unittest.TestCase):

    def read(self, rel):
        return (ROOT / rel).read_text(encoding='utf-8')

    def test_the_installers_name_the_button_that_exists(self):
        for rel in ('client/install-windows.ps1', 'client/install-macos.sh', 'client/remotepower-agent-win.py', 'client/remotepower-agent-mac.py', 'install.sh',
                    'README.md', 'docker/docker-compose.agent.yml'):
            with self.subTest(file=rel):
                text = self.read(rel)
                self.assertNotRegex(text, r'Add (host|device)\b(?!_)', f'{rel} names a button the dashboard does not have')
        api = self.read('server/cgi-bin/api.py')
        stale = [ln.strip() for ln in api.splitlines() if re.search(r'Add device\b(?!_)', ln)]
        self.assertEqual(stale, [], 'the served installers or a comment about them still say Add device')
        self.assertIn('Hosts -> Enroll host -> Quick install command', api)

    def test_the_one_line_command_is_labelled_for_the_system_that_has_one(self):
        """The served script drives systemd and has no macOS branch (a Mac has install-macos.sh), and the Windows line installs Python when it is missing."""
        script = self.read('server/cgi-bin/api.py')
        self.assertNotIn('Darwin', script.split('_AGENT_INSTALL_SH', 1)[1].split('_AGENT_INSTALL_PS1', 1)[0] if '_AGENT_INSTALL_PS1' in script else '')
        for rel in ('server/html/static/js/app.js', 'server/html/static/js/app-wizard.js', 'server/html/index.html'):
            with self.subTest(file=rel):
                text = self.read(rel)
                self.assertNotIn('Linux / macOS', text)
                self.assertNotIn('Linux/macOS', text)
                self.assertNotIn('Linux or macOS', text)
                self.assertNotIn('Needs Python 3.8+', text)
        self.assertNotIn('downloads the <strong>signed</strong> agent', self.read('server/html/index.html'), 'the install checks a checksum, it does not verify a signature')

    def test_the_aur_agent_message_names_options_the_agent_has(self):
        text = self.read('packaging/aur/remotepower-agent/remotepower-agent.install')
        self.assertNotIn('--ca-fingerprint', text, 'the agent has no --ca-fingerprint option; the served installer does')
        self.assertIn('/etc/remotepower/ca.crt', text)
        agent = self.read('client/remotepower-agent.py')
        self.assertIn("'/etc/remotepower/ca.crt'", agent, 'the message sends the reader to a path the agent has to read')

    def test_the_web_terminal_installer_does_not_describe_a_retired_server(self):
        text = self.read('packaging/install-webterm.sh')
        shown = [ln for ln in text.splitlines() if not ln.lstrip().startswith('#') and 'fcgiwrap' in ln]
        self.assertEqual(shown, [], 'a line the installer prints still names fcgiwrap')

    def test_the_update_banner_names_the_script_that_updates_a_wizard_install(self):
        app = self.read('server/html/static/js/app.js')
        self.assertIn('git pull &amp;&amp; sudo bash install.sh update', app)
        self.assertNotIn('git pull &amp;&amp; sudo bash install-server.sh', app, 'install-server.sh provisions PostgreSQL, which an install that opted out never asked for')

    def test_the_windows_installer_header_says_what_the_script_does(self):
        """The header said it needs Python on PATH and runs the agent as a scheduled task. It installs Python when none is usable and prefers a real service."""
        text = self.read('client/install-windows.ps1')
        head = text.split('#>', 1)[0]
        self.assertNotIn('Requires Python 3.8+ on PATH', head)
        self.assertNotIn('as a SYSTEM scheduled task at boot', head)
        self.assertIn('installs a machine-wide Python', head)
        self.assertIn('as a Windows service when pywin32 installs', head)
        self.assertIn('function Install-PythonIfMissing', text)         # what the header now claims
        self.assertIn('--install-service', text)
        self.assertIn('Register-ScheduledTask', text)

    def test_the_server_requirements_file_says_what_the_installer_stops_on(self):
        """flask, gunicorn and pydantic stop install-server.sh; bcrypt, cryptography and dnspython only warn. The file's sections follow that, derived from the installer."""
        installer = self.read('install-server.sh')
        died = {m for m in re.findall(r'die "([a-z0-9]+) install failed', installer)}
        warned = {m for m in re.findall(r'warn "([a-z0-9]+) install failed', installer)}
        self.assertGreaterEqual(len(died), 3, died)      # the population is not empty
        self.assertGreaterEqual(len(warned), 3, warned)
        for name in ('flask', 'gunicorn', 'pydantic'):
            self.assertIn(name, died, f'install-server.sh no longer stops without {name}: update the manifest')
        for name in ('bcrypt', 'cryptography', 'dnspython'):
            self.assertIn(name, warned, f'install-server.sh no longer only warns about {name}: update the manifest')
            self.assertNotIn(name, died)
        manifest = self.read('packaging/requirements-server.txt')
        sections = re.split(r'^# ── ', manifest, flags=re.M)
        names = lambda block: {re.split(r'[\s#]', ln.strip())[0] for ln in block.splitlines()[1:] if ln.strip() and not ln.lstrip().startswith('#')}   # noqa: E731
        by_title = {blk.split('\n', 1)[0].split(':')[0].strip(' ─'): names(blk) for blk in sections[1:]}
        required = next(v for k, v in by_title.items() if k.startswith('required'))
        warnfirst = next(v for k, v in by_title.items() if k.startswith('installed with a warning'))
        optional = next(v for k, v in by_title.items() if k.startswith('optional'))
        self.assertEqual(required, {'flask', 'gunicorn', 'pydantic'})
        self.assertEqual(warnfirst, {'bcrypt', 'cryptography', 'dnspython'})
        self.assertNotIn('pydantic', optional)
        self.assertNotIn('is not in the required dependency list', self.read('server/cgi-bin/request_models.py'))

    def test_the_backup_passphrase_help_names_the_file_and_the_unit_the_install_has(self):
        text = self.read('server/html/static/js/app-self.js')
        self.assertIn('/etc/remotepower/api.env', text)
        self.assertIn('systemctl restart remotepower-wsgi', text)
        self.assertNotIn('fcgiwrap', text)


def _enrol_lines_with_a_secret_argument(text):
    """The lines of a script that give the agent a PIN or a token as an argument: the option, then a variable. Comments and what a script prints are not commands."""
    out = []
    for ln in text.splitlines():
        t = ln.strip()
        if not t or t.startswith(('#', 'echo', 'printf', 'Write-Host', 'die ', 'warn ', 'info ')):
            continue
        if re.search(r'(?:--pin|--token|-Pin|-Token)\s+["\']?\$', t):
            out.append(t)
    return out


class TestTheEnrolmentSecretStaysOffTheCommandLine(unittest.TestCase):
    """Every script that hands a PIN or a token to the agent does it in the environment. Population: the scripts below, five of them, each of which enrols."""

    def sources(self):
        api = (CGI_BIN / 'api.py').read_text(encoding='utf-8')
        sh = api.split("_AGENT_INSTALL_SH = r'''", 1)[1].split("'''", 1)[0]
        ps1 = api.split("_AGENT_INSTALL_PS1 = r'''", 1)[1].split("'''", 1)[0]
        return {
            'the served /install': sh,
            'the served /install.ps1': ps1,
            'install-client.sh': (ROOT / 'install-client.sh').read_text(encoding='utf-8'),
            'client/install-macos.sh': (ROOT / 'client' / 'install-macos.sh').read_text(encoding='utf-8'),
            'client/install-windows.ps1': (ROOT / 'client' / 'install-windows.ps1').read_text(encoding='utf-8'),
        }

    def test_the_scan_finds_what_it_is_meant_to_find(self):
        """The control: a script that passes the value as an argument is listed, in each of the shapes the tree has had."""
        for bad in ('"$BIN" enroll-token --server "$S" --token "$TOKEN"', 'agent enroll --server "$SERVER_URL" --pin "$PIN"',
                    '& $python $agent --enroll --server $Server --token $Token', 'python agent --enroll -Pin $Pin'):
            self.assertEqual(len(_enrol_lines_with_a_secret_argument(bad)), 1, bad)
        for fine in ('REMOTEPOWER_ENROLL_TOKEN="$TOKEN" "$BIN" enroll-token --server "$S"', '# --token "$TOKEN" would show in ps',
                     'echo "pass --token <t>"', 'usage: ... | sh -s -- --token <t>'):
            self.assertEqual(_enrol_lines_with_a_secret_argument(fine), [], fine)

    def test_no_script_that_enrols_puts_the_value_in_an_argument(self):
        found = {name: _enrol_lines_with_a_secret_argument(text) for name, text in self.sources().items()}
        self.assertEqual(len(found), 5, 'the population changed: add the new script here')
        self.assertEqual({k: v for k, v in found.items() if v}, {}, 'a script hands an enrolment secret to the agent as an argument')
        for name, text in self.sources().items():
            self.assertRegex(text, r'REMOTEPOWER_ENROLL_(?:TOKEN|PIN)', f'{name} enrols and names neither variable: the scan inspected nothing')

    def test_the_served_linux_script_gives_the_token_to_the_agent_in_its_environment(self):
        sh = self.sources()['the served /install']
        calls = [ln for ln in sh.splitlines() if 'enroll-token' in ln and not ln.lstrip().startswith('#') and 'usage' not in ln]
        self.assertEqual(len(calls), 2, calls)      # with and without --name
        for ln in calls:
            self.assertIn('REMOTEPOWER_ENROLL_TOKEN="$TOKEN"', ln)
            self.assertNotIn('--token', ln)

    def test_the_served_windows_script_sets_the_variable_for_the_call_only_and_keeps_the_exit_code(self):
        ps1 = self.sources()['the served /install.ps1']
        self.assertIn('$env:REMOTEPOWER_ENROLL_TOKEN = $Token', ps1)
        self.assertRegex(ps1, r'finally \{\s*Remove-Item Env:REMOTEPOWER_ENROLL_TOKEN')
        call = next(ln for ln in ps1.splitlines() if '--enroll' in ln and not ln.lstrip().startswith('#'))
        self.assertNotIn('--token', call)
        self.assertIn('$enrollExit = $LASTEXITCODE', ps1)
        self.assertIn("if ($enrollExit -ne 0) { Write-Host 'Enrollment failed.'", ps1, 'a failed enrolment must still stop the script')

    def test_install_client_hands_the_pin_over_in_the_environment(self):
        text = self.sources()['install-client.sh']
        call = next(ln for ln in text.splitlines() if 'remotepower-agent" enroll --server' in ln and 'PIN' in ln)
        self.assertIn('REMOTEPOWER_ENROLL_PIN="$PIN"', call)
        self.assertNotIn('--pin', call)

    def test_the_agents_read_what_the_installers_hand_over(self):
        """The other half: a variable nothing reads would turn every enrolment into 'No enrollment token'."""
        for rel, names in (('client/remotepower-agent.py', ('REMOTEPOWER_ENROLL_TOKEN', 'REMOTEPOWER_ENROLL_PIN')),
                           ('client/remotepower-agent-win.py', ('REMOTEPOWER_ENROLL_TOKEN', 'REMOTEPOWER_ENROLL_PIN')),
                           ('client/remotepower-agent-mac.py', ('REMOTEPOWER_ENROLL_TOKEN', 'REMOTEPOWER_ENROLL_PIN'))):
            text = (ROOT / rel).read_text(encoding='utf-8')
            for name in names:
                self.assertIn(f"os.environ.get('{name}'", text, f'{rel} does not read {name}')


if __name__ == '__main__':
    unittest.main()
