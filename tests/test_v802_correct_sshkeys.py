#!/usr/bin/env python3
"""8.0.2: an authorized_keys line that starts with options is read as the key it holds, and the first collection of a host raises no alert.

  * The SSH Keys page, the alert, the revoke action and the advisory each took the first word of a line for the key type and the second for the key. A line that starts with
    options (`command="..." ssh-ed25519 ...`, `from="..."`, `no-pty`, `cert-authority`, `restrict`) put the options in the Type column, worked the fingerprint out from the text of the
    key type (which failed, so the comment was shown instead), and was not flagged weak when its type was `ssh-dss`. One reader, `ssh_authkeys.parse_line`, serves all four now, and
    the corpus below is held to what `ssh-keygen -l -f` says about the same file when OpenSSH is installed.
  * A comment line or a blank line in the file was announced as an added key and listed as a key of type `#`.
  * `ssh_key_added` fired once for every key on a host's first collection, and its `fingerprint` field carried the comment of the key. The first collection sets the baseline and raises
    nothing (the port audit treats world exposure the same way), a user who first shows up later counts as new keys, and the field is the fingerprint the page shows.
"""
import base64
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-sshkeys-'))
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'server' / 'cgi-bin'))
sys.path.insert(0, str(ROOT / 'tests'))

import env_guard  # noqa: E402
import ssh_authkeys  # noqa: E402
from request_harness import RequestCase  # noqa: E402


def setUpModule():
    env_guard.save(__name__)


def tearDownModule():
    env_guard.restore(__name__)


def body(seed):
    """A key body that decodes: the demo data and the fixtures of this suite use such bodies, not real keys."""
    return base64.b64encode(hashlib.sha256(('rp-v802-' + seed).encode()).digest()).decode()


def fp_of(seed):
    return 'SHA256:' + base64.b64encode(hashlib.sha256(base64.b64decode(body(seed))).digest()).decode().rstrip('=')


ED = body('ed')
RSA = body('rsa')
DSS = body('dss')

# (line, what the reader must say), None when the line is not a key
CORPUS = [
    (f'ssh-ed25519 {ED} alice@laptop', dict(options='', type='ssh-ed25519', comment='alice@laptop', weak=False, cert_authority=False)),
    (f'ssh-ed25519 {ED}', dict(options='', type='ssh-ed25519', comment='', weak=False)),
    (f'ssh-rsa {RSA} bob work laptop', dict(type='ssh-rsa', comment='bob work laptop', weak=False)),
    (f'  ssh-ed25519 {ED} indented  ', dict(type='ssh-ed25519', comment='indented')),
    (f'ssh-ed25519\t{ED}\ttabbed comment', dict(type='ssh-ed25519', comment='tabbed comment')),
    (f'ssh-ed25519 {ED} crlf\r', dict(type='ssh-ed25519', comment='crlf')),
    (f'ssh-dss {DSS} legacy@old', dict(type='ssh-dss', weak=True)),
    (f'SSH-DSS {DSS} shouting', dict(type='SSH-DSS', weak=True)),
    (f'ssh-dss-cert-v01@openssh.com {DSS} certificate of a weak key', dict(weak=True, comment='certificate of a weak key')),
    (f'ssh-ed25519-cert-v01@openssh.com {ED} cert', dict(type='ssh-ed25519-cert-v01@openssh.com', weak=False)),
    (f'sk-ssh-ed25519@openssh.com {ED} hardware key', dict(type='sk-ssh-ed25519@openssh.com', comment='hardware key')),
    (f'ecdsa-sha2-nistp256 {ED} ec', dict(type='ecdsa-sha2-nistp256')),
    # options
    (f'no-pty ssh-ed25519 {ED} backup', dict(options='no-pty', type='ssh-ed25519', comment='backup')),
    (f'restrict ssh-rsa {RSA}', dict(options='restrict', type='ssh-rsa', comment='')),
    (f'no-pty,no-agent-forwarding ssh-rsa {RSA} bkp', dict(options='no-pty,no-agent-forwarding', type='ssh-rsa', comment='bkp')),
    (f'from="192.0.2.0/24" ssh-ed25519 {ED} office', dict(options='from="192.0.2.0/24"', type='ssh-ed25519', comment='office')),
    (f'from="192.0.2.1,198.51.100.0/24",restrict ssh-rsa {RSA} two nets', dict(options='from="192.0.2.1,198.51.100.0/24",restrict', type='ssh-rsa', comment='two nets')),
    (f'command="/usr/bin/backup --all --quiet",no-pty ssh-ed25519 {ED} nightly backup', dict(options='command="/usr/bin/backup --all --quiet",no-pty', type='ssh-ed25519',
                                                                                          comment='nightly backup')),
    (f'command="echo \\"hi there\\"",restrict ssh-ed25519 {ED} escaped quotes', dict(options='command="echo \\"hi there\\"",restrict', type='ssh-ed25519', comment='escaped quotes')),
    (f'environment="PATH=/usr/bin:/bin" ecdsa-sha2-nistp256 {ED} env', dict(type='ecdsa-sha2-nistp256', comment='env')),
    (f'cert-authority ssh-ed25519 {ED} ca of the build hosts', dict(options='cert-authority', type='ssh-ed25519', comment='ca of the build hosts', cert_authority=True)),
    (f'cert-authority,principals="deploy,ops" ssh-ed25519 {ED} ca', dict(type='ssh-ed25519', cert_authority=True)),
    (f'command="x" ssh-dss {DSS} weak behind options', dict(options='command="x"', type='ssh-dss', weak=True)),
    (f'command="/bin/true a b",from="192.0.2.5" ssh-dss {DSS} weak behind spaces', dict(type='ssh-dss', weak=True, comment='weak behind spaces')),
    (f'restrict\tssh-ed25519\t{ED}\ttab after options', dict(options='restrict', type='ssh-ed25519', comment='tab after options')),
    (f'no-pty ssh-ed25519 {ED} comment with ssh-rsa inside', dict(type='ssh-ed25519', comment='comment with ssh-rsa inside')),
    # not keys
    ('', None),
    ('   ', None),
    ('# deploy key for the build host', None),
    (f'  # {"ssh-ed25519"} {ED} commented out', None),
    ('garbage', None),
    ('garbage words that are no key', None),
    ('ssh-ed25519', None),
    ('no-pty', None),
    ('no-pty restrict', None),
    (f'command="abc ssh-ed25519 {ED} never closed', None),
    (f'command="echo ssh-ed25519 {ED}', None),
    ('x' * 20000, None),
]


class TestTheReader(unittest.TestCase):

    def test_every_line_of_the_corpus_is_read_as_it_says(self):
        for line, want in CORPUS:
            with self.subTest(line=line[:70]):
                got = ssh_authkeys.parse_line(line)
                if want is None:
                    self.assertIsNone(got)
                    continue
                self.assertIsNotNone(got, 'a key was not read')
                for k, v in want.items():
                    self.assertEqual(got[k], v, k)

    def test_the_fingerprint_is_that_of_the_key_body_and_not_of_a_word_before_it(self):
        for line, want in CORPUS:
            if want is None:
                continue
            with self.subTest(line=line[:70]):
                got = ssh_authkeys.parse_line(line)
                self.assertTrue(got['fingerprint'].startswith('SHA256:'), got)
                self.assertIn(got['fingerprint'], {fp_of('ed'), fp_of('rsa'), fp_of('dss')})

    def test_the_old_reading_was_wrong_for_every_line_with_options(self):
        """The control: the first word is the type only when there are no options, so the corpus holds the lines the old reading got wrong."""
        with_options = [(ln, w) for ln, w in CORPUS if w and w.get('options')]
        self.assertGreater(len(with_options), 8)
        for line, want in with_options:
            with self.subTest(line=line[:70]):
                self.assertNotEqual(line.split()[0], want['type'])

    def test_a_weak_type_is_flagged_behind_options_and_not_without(self):
        self.assertTrue(ssh_authkeys.is_weak('ssh-dss'))
        self.assertTrue(ssh_authkeys.is_weak('SSH-DSS'))
        self.assertTrue(ssh_authkeys.is_weak('ssh-dss-cert-v01@openssh.com'))
        self.assertFalse(ssh_authkeys.is_weak('ssh-rsa'))
        self.assertFalse(ssh_authkeys.is_weak('ssh-ed25519'))
        self.assertFalse(ssh_authkeys.is_weak(''))
        self.assertFalse(ssh_authkeys.is_weak(None))

    def test_option_names_split_outside_quotes_only(self):
        self.assertEqual(ssh_authkeys.option_names('from="a,b",no-pty'), ['from', 'no-pty'])
        self.assertEqual(ssh_authkeys.option_names('command="x,y z",Restrict'), ['command', 'restrict'])
        self.assertEqual(ssh_authkeys.option_names(''), [])
        self.assertEqual(ssh_authkeys.option_names('environment="A=b\\",c",cert-authority'), ['environment', 'cert-authority'])

    def test_a_hostile_line_is_read_in_linear_time(self):
        for line in ('"' * 16000, 'a="' + 'b ' * 8000, 'command="' + '\\' * 15000, ' '.join(['ssh-rsa'] * 2000), 'x=' + '"a b" ' * 2000):
            t0 = time.monotonic()
            ssh_authkeys.parse_line(line)
            self.assertLess(time.monotonic() - t0, 1.0, line[:30])


@unittest.skipUnless(shutil.which('ssh-keygen'), 'OpenSSH is not installed')
class TestAgainstOpenSsh(unittest.TestCase):
    """`ssh-keygen -l -f` reads an authorized_keys file the way sshd does: options, quotes, comments and all. The corpus is real keys, so it can be asked."""

    @classmethod
    def setUpClass(cls):
        cls.dir = Path(tempfile.mkdtemp(prefix='rp-v802-keygen-'))
        cls.pub = {}
        for name, args in (('ed', ['-t', 'ed25519']), ('rsa', ['-t', 'rsa', '-b', '2048']), ('ec', ['-t', 'ecdsa', '-b', '256'])):
            subprocess.run(['ssh-keygen', '-q', *args, '-N', '', '-C', {'ed': 'alice@laptop', 'rsa': 'bob work laptop', 'ec': 'ci'}[name], '-f', str(cls.dir / name)], check=True)
            cls.pub[name] = (cls.dir / (name + '.pub')).read_text().strip()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.dir, ignore_errors=True)

    def lines(self):
        ed, rsa, ec = self.pub['ed'], self.pub['rsa'], self.pub['ec']
        return [ed,
                f'command="/usr/bin/backup --all",no-pty,from="192.0.2.1,198.51.100.0/24" {rsa}',
                f'cert-authority,principals="deploy,ops" {ec}',
                f'restrict\t{ed}',
                f'environment="A=b c\\"d" {rsa}',
                f'no-pty {ec}']

    def test_the_fingerprints_and_the_comments_are_the_ones_openssh_prints(self):
        lines = self.lines()
        junk = ['# a comment', '', '   ']
        path = self.dir / 'authorized_keys'
        path.write_text('\n'.join(junk[:1] + lines[:3] + junk[1:] + lines[3:]) + '\n')
        out = subprocess.run(['ssh-keygen', '-l', '-f', str(path)], capture_output=True, text=True, check=True).stdout.strip().splitlines()
        self.assertEqual(len(out), len(lines), out)
        for line, printed in zip(lines, out):
            with self.subTest(line=line[:60]):
                got = ssh_authkeys.parse_line(line)
                parts = printed.split(None, 2)
                self.assertEqual(got['fingerprint'], parts[1])
                self.assertEqual(got['comment'], parts[2].rsplit(' (', 1)[0])

    def test_the_comment_lines_and_blanks_are_not_keys(self):
        for junk in ('# a comment', '', '   '):
            self.assertIsNone(ssh_authkeys.parse_line(junk))


# The pages and the alert -------------------------------------------------------------------------------------------------------------------------------------------------------

class _Case(RequestCase):

    def setUp(self):
        super().setUp()
        self.put(devices={'h1': {'id': 'h1', 'name': 'web01', 'os': 'Debian 12', 'last_seen': int(time.time())},
                          'h2': {'id': 'h2', 'name': 'db01', 'os': 'Debian 12', 'last_seen': int(time.time())}})

    def baseline(self, dev, users):
        self.api._entity_write_one(self.api.SSH_KEY_BASELINE_FILE, dev, users)
        self.api._LOAD_CACHE.clear()

    def stored(self, dev='h1'):
        self.api._LOAD_CACHE.clear()
        return self.api._entity_read_one(self.api.SSH_KEY_BASELINE_FILE, dev, None)

    def audit(self, text, user='root', dev='h1'):
        self.api._audit_ssh_keys(dev, 'web01', [{'name': user, 'authorized_keys': text}])

    def added(self):
        return [p for ev, p in self.fired if ev == 'ssh_key_added']


class TestThePage(_Case):

    LINES = [f'ssh-ed25519 {ED} alice@laptop',
             f'command="/usr/bin/backup --all",no-pty ssh-ed25519 {RSA} nightly backup',
             f'from="192.0.2.0/24" ssh-dss {DSS} old@legacy',
             f'cert-authority ssh-rsa {body("ca")} the build ca',
             '# a comment that is not a key',
             f'ssh-ed25519 {ED} second host']

    def rows(self):
        status, data = self.request('/api/ssh-keys')
        self.assertEqual(status, 200, data)
        return data, {(r['device_id'], r['comment']): r for r in data['keys']}

    def test_a_key_behind_options_shows_its_type_its_fingerprint_and_its_options(self):
        self.baseline('h1', {'root': self.LINES[:5]})
        data, rows = self.rows()
        r = rows[('h1', 'nightly backup')]
        self.assertEqual((r['type'], r['fingerprint'], r['options'], r['weak'], r['cert_authority']),
                         ('ssh-ed25519', fp_of('rsa'), 'command="/usr/bin/backup --all",no-pty', False, False))
        self.assertTrue(r['fingerprint'].startswith('SHA256:'), 'the comment was shown as the fingerprint')

    def test_a_weak_type_behind_options_is_weak_and_counted(self):
        self.baseline('h1', {'root': self.LINES[:5]})
        data, rows = self.rows()
        r = rows[('h1', 'old@legacy')]
        self.assertEqual((r['type'], r['weak'], r['options']), ('ssh-dss', True, 'from="192.0.2.0/24"'))
        self.assertEqual(data['weak'], 1)
        self.assertEqual(data['keys'][0]['comment'], 'old@legacy', 'the weak key goes first')

    def test_a_certificate_authority_key_says_so(self):
        self.baseline('h1', {'root': self.LINES[:5]})
        _, rows = self.rows()
        self.assertTrue(rows[('h1', 'the build ca')]['cert_authority'])
        self.assertFalse(rows[('h1', 'alice@laptop')]['cert_authority'])

    def test_a_comment_line_is_not_a_row(self):
        self.baseline('h1', {'root': self.LINES[:5]})
        data, _ = self.rows()
        self.assertEqual(data['count'], 4)
        self.assertNotIn('#', [r['type'] for r in data['keys']])

    def test_the_same_key_with_and_without_options_is_one_key_on_two_hosts(self):
        """The reuse count follows the key, not the line around it."""
        self.baseline('h1', {'root': [f'ssh-ed25519 {ED} alice@laptop']})
        self.baseline('h2', {'root': [f'no-pty,from="192.0.2.0/24" ssh-ed25519 {ED} alice@laptop']})
        data, _ = self.rows()
        self.assertEqual([r['hosts'] for r in data['keys']], [2, 2])
        self.assertEqual(data['reused'], 2)

    def test_the_page_reads_what_the_json_says_and_shows_the_options_on_the_comment_cell(self):
        src = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
        self.assertIn("r.options ? ` title=\"${escAttr(r.options)}\"` : ''", src)


class TestTheAlert(_Case):

    def test_the_first_collection_sets_the_baseline_and_raises_nothing(self):
        text = f'ssh-ed25519 {ED} alice@laptop\nno-pty ssh-rsa {RSA} bob\n'
        self.audit(text)
        self.assertEqual(self.added(), [], 'a host that was just collected announced the keys it already had')
        self.assertEqual(sorted(self.stored()['root']), sorted(text.strip().splitlines()))

    def test_a_key_that_appears_afterwards_is_announced_once_with_its_fingerprint(self):
        self.audit(f'ssh-ed25519 {ED} alice@laptop\n')
        self.audit(f'ssh-ed25519 {ED} alice@laptop\ncommand="/usr/bin/x --y",no-pty ssh-rsa {RSA} bob\n')
        ev = self.added()
        self.assertEqual(len(ev), 1)
        self.assertEqual((ev[0]['user'], ev[0]['fingerprint'], ev[0]['device_id']), ('root', fp_of('rsa'), 'h1'))
        self.audit(f'ssh-ed25519 {ED} alice@laptop\ncommand="/usr/bin/x --y",no-pty ssh-rsa {RSA} bob\n')
        self.assertEqual(len(self.added()), 1, 'the same key was announced again')

    def test_a_user_who_first_shows_up_later_has_new_keys(self):
        self.audit(f'ssh-ed25519 {ED} alice@laptop\n')
        self.audit(f'ssh-rsa {RSA} deploy key\n', user='deploy')
        self.assertEqual([(p['user'], p['fingerprint']) for p in self.added()], [('deploy', fp_of('rsa'))])

    def test_a_comment_line_or_a_blank_is_not_an_added_key(self):
        self.audit(f'ssh-ed25519 {ED} alice@laptop\n')
        self.audit(f'# a note\n\n   \nssh-ed25519 {ED} alice@laptop\n')
        self.assertEqual(self.added(), [])
        self.assertEqual(self.stored()['root'], [f'ssh-ed25519 {ED} alice@laptop'])

    def test_a_key_without_a_body_that_decodes_keeps_the_short_token_it_always_had(self):
        self.audit(f'ssh-ed25519 {ED} alice@laptop\n')
        self.audit(f'ssh-ed25519 {ED} alice@laptop\nssh-rsa !!!! someone@host\n')
        self.assertEqual([p['fingerprint'] for p in self.added()], ['someone@host'])

    def test_a_host_with_no_users_stores_no_baseline_and_the_first_real_collection_is_still_silent(self):
        self.api._audit_ssh_keys('h1', 'web01', [])
        self.assertIsNone(self.stored())
        self.audit(f'ssh-ed25519 {ED} alice@laptop\n')
        self.assertEqual(self.added(), [])

    def test_the_guide_no_longer_promises_an_event_per_key_on_the_first_collection(self):
        text = (ROOT / 'docs' / 'ssh-keys.md').read_text(encoding='utf-8')
        self.assertNotIn('counts every key on it', text)
        self.assertIn('sets the baseline', text)


class TestRevokeAndAdvisory(_Case):

    def test_a_key_behind_options_is_revoked_by_the_fingerprint_the_page_shows(self):
        line = f'from="192.0.2.0/24",no-pty ssh-ed25519 {ED} ops@bastion'
        self.baseline('h1', {'root': [line]})
        self.api.save(self.api.DEVICES_FILE, {'h1': {'id': 'h1', 'name': 'web01', 'os': 'Debian 12', 'last_seen': int(time.time())}})
        self.api._LOAD_CACHE.clear()
        _, data = self.request('/api/ssh-keys')
        fp = data['keys'][0]['fingerprint']
        self.assertEqual(fp, fp_of('ed'))
        status, out = self.request('/api/devices/h1/user-action', 'POST', body={'action': 'revokekey', 'username': 'root', 'fingerprint': fp})
        self.assertEqual(status, 200, out)
        self.api._LOAD_CACHE.clear()
        queued = (self.api.load(self.api.CMDS_FILE) or {}).get('h1') or []
        self.assertEqual(len(queued), 1, queued)
        self.assertIn(f"grep -vxF '{line}'", queued[0])
        self.assertIn('/root/.ssh/authorized_keys', queued[0])

    def test_a_comment_line_cannot_be_named_by_a_fingerprint(self):
        self.baseline('h1', {'root': ['# a note', f'ssh-ed25519 {ED} ops']})
        status, out = self.request('/api/devices/h1/user-action', 'POST', body={'action': 'revokekey', 'username': 'root', 'fingerprint': 'a note'})
        self.assertEqual(status, 404, out)

    def test_the_advisory_finds_a_weak_key_behind_options(self):
        self.baseline('h1', {'root': [f'command="/usr/bin/backup --all" ssh-dss {DSS} old', f'ssh-ed25519 {ED} fine'], 'deploy': [f'ssh-rsa {RSA} fine']})
        self.assertEqual(self.api._advisory_weak_ssh_keys({'h1'}), {'h1': ['root — ssh-dss']})


class TestEveryReaderOfTheBaselineUsesTheOneReader(unittest.TestCase):
    """The rule was applied in most places and missed in one or two (each read the first word as the type). Every function that names the baseline store is listed by syntax tree:
    it uses ssh_authkeys, or it reads no line of a key and is listed here with the reason."""

    EXEMPT = {('api.py', '_purge_device'): 'removes the host\'s row when the host is deleted; it reads no line'}

    def test_the_census(self):
        import ast
        found, users = [], []
        for path in sorted((ROOT / 'server' / 'cgi-bin').glob('*.py')):
            tree = ast.parse(path.read_text(encoding='utf-8'))
            for fn in ast.walk(tree):
                if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    names = {n.id for n in ast.walk(fn) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(fn) if isinstance(n, ast.Attribute)}
                    if 'SSH_KEY_BASELINE_FILE' in names:
                        found.append((path.name, fn.name))
                        if 'ssh_authkeys' in names:
                            users.append((path.name, fn.name))
        self.assertGreaterEqual(len(found), 5, f'the census found {found}: the scan is blind')
        missing = [f for f in found if f not in users and f not in self.EXEMPT]
        self.assertEqual(missing, [], f'{len(users)} of {len(found)} functions that read the key baseline use ssh_authkeys; these read a line themselves')
        self.assertEqual([f for f in self.EXEMPT if f not in found], [], 'a listed exemption no longer reads the baseline: the list only shrinks')


if __name__ == '__main__':
    unittest.main()
