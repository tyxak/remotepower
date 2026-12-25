#!/usr/bin/env python3
"""8.0.2: the commit hook's secret scanner stops an OpenSSH private key.

`.gitleaks.toml` allowed the first line of an OpenSSH private key with a regex of its allowlist. A regex of the allowlist applies to every file, and a finding of the private-key rule starts with
that header, so an OpenSSH key committed anywhere in the tree went through `tools/git-hooks/pre-commit` (a PEM RSA key was stopped). The one file that needed it was a test fixture, which builds the header
from two pieces now. The allowlist has no regex that matches the header of a private key of any kind.

The first test needs nothing but the config. The others run the real `gitleaks` (the commit hook runs it) in a throwaway repository with the shipped config and a key made by `ssh-keygen`; they are skipped
where either program is not installed, as on the machines that run the suite in CI.
"""
import os
import pathlib
import re
import shutil
import subprocess
import tempfile
import unittest

try:
    import tomllib
except ImportError:                                   # pragma: no cover
    tomllib = None

_ROOT = pathlib.Path(__file__).resolve().parent.parent
_CONFIG = _ROOT / '.gitleaks.toml'
# put together from two pieces, so that this file holds no header that the scanner reads as the start of a private key
HEADERS = ['-----BEGIN ' + kind + 'KEY-----' for kind in ('OPENSSH PRIVATE ', 'RSA PRIVATE ', 'EC PRIVATE ', 'PRIVATE ', 'ENCRYPTED PRIVATE ')] + ['-----BEGIN PGP PRIVATE ' + 'KEY BLOCK-----']


@unittest.skipIf(tomllib is None or not _CONFIG.exists(), 'the config is not in this tree (the release tarball leaves it out)')
class TestTheAllowlistHoldsNoHeader(unittest.TestCase):
    def test_no_regex_of_the_allowlist_matches_the_header_of_a_private_key(self):
        cfg = tomllib.loads(_CONFIG.read_text(encoding='utf-8'))
        regexes = cfg['allowlist']['regexes']
        self.assertGreater(len(regexes), 5, 'the control: the allowlist is read (%d regexes)' % len(regexes))
        hit = [(rx, h) for rx in regexes for h in HEADERS if re.search(rx, h)]
        self.assertEqual(hit, [], 'an allowlist regex applies to every file: it lets a key with this header through the commit hook')

    def test_the_check_sees_the_old_entry(self):
        old = '-----BEGIN ' + 'OPENSSH PRIVATE KEY-----'
        self.assertTrue([h for h in HEADERS if re.search(old, h)], 'the control: the entry that was removed would be found')

    def test_the_guides_and_the_readme_are_not_a_path_the_scanner_skips(self):
        cfg = tomllib.loads(_CONFIG.read_text(encoding='utf-8'))
        paths = cfg['allowlist']['paths']
        self.assertGreater(len(paths), 5, 'the control: the paths are read')
        skipped = [(p, f) for p in paths for f in ('docs/security.md', 'docs/api.md', 'README.md') if re.search(p, f)]
        self.assertEqual(skipped, [], 'a path of the allowlist hides everything in the file: a real token pasted into a guide went through the hooks unseen')
        self.assertTrue([p for p in paths if re.search(p, 'CLAUDE.md')], 'the control: a path that is meant to be skipped is still skipped')


def _have(tool):
    return shutil.which(tool) is not None


@unittest.skipUnless(_have('gitleaks') and _have('ssh-keygen') and _have('git') and _CONFIG.exists(), 'gitleaks, ssh-keygen or git is not installed here')
class TestTheHookStopsTheKeys(unittest.TestCase):
    def _staged(self, kind):
        d = pathlib.Path(tempfile.mkdtemp(prefix='rp-gl-key-'))
        self.addCleanup(shutil.rmtree, d, True)
        key = d / 'id_test'
        args = ['ssh-keygen', '-q', '-t', 'ed25519' if kind == 'openssh' else 'rsa', '-N', '', '-C', 'rp-test', '-f', str(key)]
        if kind == 'pem':
            args[1:1] = ['-m', 'PEM']
            args += ['-b', '2048']
        subprocess.run(args, check=True, capture_output=True)
        env = dict(os.environ, GIT_CONFIG_GLOBAL='/dev/null', GIT_CONFIG_SYSTEM='/dev/null')
        subprocess.run(['git', 'init', '-q', str(d)], check=True, env=env)
        (d / 'notes.txt').write_text('nothing here\n')
        subprocess.run(['git', '-C', str(d), 'add', 'id_test', 'notes.txt'], check=True, env=env)
        shutil.copy(_CONFIG, d / '.gitleaks.toml')
        return d, env

    def _scan(self, d):
        return subprocess.run(['gitleaks', 'protect', '--staged', '--redact', '--no-banner', '-c', str(d / '.gitleaks.toml'), '--source', str(d)], capture_output=True, text=True, timeout=60)

    def test_an_openssh_private_key_is_found(self):
        d, _env = self._staged('openssh')
        self.assertIn('BEGIN OPENSSH PRIVATE KEY', (d / 'id_test').read_text(), 'the control: the key is the OpenSSH format')
        r = self._scan(d)
        self.assertEqual(r.returncode, 1, 'the commit hook must stop it: %s %s' % (r.stdout[-200:], r.stderr[-200:]))

    def test_a_pem_private_key_is_found(self):
        d, _env = self._staged('pem')
        self.assertIn('BEGIN RSA PRIVATE KEY', (d / 'id_test').read_text(), 'the control: the key is the PEM format')
        self.assertEqual(self._scan(d).returncode, 1)

    def test_a_token_in_a_guide_is_found_and_the_placeholders_of_the_guides_are_not(self):
        import secrets
        d, env = self._staged('openssh')
        subprocess.run(['git', '-C', str(d), 'rm', '-q', '--cached', 'id_test'], check=True, env=env)
        (d / 'docs').mkdir()
        (d / 'docs' / 'guide.md').write_text('Replace the token:\n\ncurl -H "Authorization: Bearer YOUR_TOKEN" https://rp.example/api/devices\ncurl -H "X-API-Key: YOUR_API_KEY" https://rp.example/api/devices\n')
        subprocess.run(['git', '-C', str(d), 'add', 'docs/guide.md'], check=True, env=env)
        self.assertEqual(self._scan(d).returncode, 0, 'the placeholders of the guides are allowed by their whole value')
        (d / 'docs' / 'guide.md').write_text('Use this token:\n\nexport GITHUB_TOKEN=' + 'ghp_' + secrets.token_hex(18) + '\n')
        subprocess.run(['git', '-C', str(d), 'add', 'docs/guide.md'], check=True, env=env)
        self.assertEqual(self._scan(d).returncode, 1, 'a token that looks real, in a guide, stops the commit')

    def test_a_file_with_no_key_passes(self):
        d, _env = self._staged('openssh')
        subprocess.run(['git', '-C', str(d), 'rm', '-q', '--cached', 'id_test'], check=True, env=_env)
        self.assertEqual(self._scan(d).returncode, 0, 'the control: the same scan passes a commit with no key in it')


@unittest.skipUnless(_have('gitleaks') and _have('git') and _CONFIG.exists() and (_ROOT / 'tools' / 'git-hooks' / 'pre-push').exists(), 'gitleaks or git is not installed here')
class TestThePrePushHookScansWhatIsPushed(unittest.TestCase):
    """The hook scanned HEAD and nothing else, so a branch or a tag that was not checked out went out unread (8.0.2). It reads the refs git hands it."""

    def setUp(self):
        self.d = pathlib.Path(tempfile.mkdtemp(prefix='rp-gl-push-'))
        self.addCleanup(shutil.rmtree, self.d, True)
        self.env = dict(os.environ, GIT_CONFIG_GLOBAL='/dev/null', GIT_CONFIG_SYSTEM='/dev/null', GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@example.invalid',
                        GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@example.invalid')
        self.remote, self.work = self.d / 'remote.git', self.d / 'work'
        self.git('init', '-q', '--bare', str(self.remote), cwd=self.d)
        self.git('init', '-q', '-b', 'main', str(self.work), cwd=self.d)
        shutil.copy(_CONFIG, self.work / '.gitleaks.toml')
        self.git('config', 'core.hooksPath', str(_ROOT / 'tools' / 'git-hooks'))
        self.git('remote', 'add', 'origin', str(self.remote))
        (self.work / 'notes.txt').write_text('nothing here\n')
        self.git('add', '.')
        self.git('commit', '-q', '-m', 'first')
        self.assertEqual(self.push('main').returncode, 0, 'the control: a clean first push goes through the hook')

    def git(self, *args, cwd=None, check=True):
        return subprocess.run(['git', *args], cwd=str(cwd or self.work), env=self.env, check=check, capture_output=True, text=True, timeout=120)

    def push(self, *refspec):
        return self.git('push', 'origin', *refspec, check=False)

    def _branch_with_a_token(self):
        import secrets
        self.git('checkout', '-q', '-b', 'side')
        (self.work / 'notes.txt').write_text('export GITHUB_TOKEN=' + 'ghp_' + secrets.token_hex(18) + '\n')
        self.git('add', '.')
        self.git('-c', 'core.hooksPath=/dev/null', 'commit', '-q', '-m', 'oops')      # made with the commit hook off, as the push hook exists for
        self.git('checkout', '-q', 'main')

    def test_a_branch_that_is_not_checked_out_is_scanned(self):
        self._branch_with_a_token()
        r = self.push('side')
        self.assertNotEqual(r.returncode, 0, 'a token on a branch that is pushed must stop the push: %s' % r.stderr[-300:])
        self.assertIn('possible secret', r.stderr)

    def test_a_clean_branch_is_not_held_up_by_a_dirty_one_that_stays_home(self):
        self._branch_with_a_token()
        (self.work / 'notes.txt').write_text('still nothing\n')
        self.git('add', '.')
        self.git('commit', '-q', '-m', 'second')
        self.assertEqual(self.push('main').returncode, 0, 'only what is pushed is scanned')

    def test_deleting_a_branch_is_not_scanned_for_a_commit_it_does_not_have(self):
        self.git('push', 'origin', 'main:refs/heads/tmp')
        self.assertEqual(self.push(':tmp').returncode, 0)


_I18N = _ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js'


@unittest.skipUnless(_have('gitleaks') and _CONFIG.exists() and _I18N.exists(), 'gitleaks is not installed here, or the tree has no config or dictionary')
class TestTheTranslationFileIsScannedForEverythingButTheLabelOfAKey(unittest.TestCase):
    """`.gitleaks.toml` skips the dictionary by path (8.0.2, the second independent read): the label of an OpenSSH key, which it repeats in six languages, reads as a key, and a path of the allowlist
    hides the whole file, so a token pasted into it went through the hooks unseen. This runs the scanner over the file with the path taken out of the config: the label is the only finding, and a token
    that is added is found too."""

    def _scan(self, source):
        d = pathlib.Path(tempfile.mkdtemp(prefix='rp-gl-i18n-'))
        self.addCleanup(shutil.rmtree, d, True)
        lines = _CONFIG.read_text(encoding='utf-8').splitlines()
        kept = [ln for ln in lines if 'static/js/i18n' not in ln or not ln.lstrip().startswith("'''")]
        self.assertEqual(len(kept), len(lines) - 1, 'the control: exactly one line of the config (the path of the dictionary) was taken out')
        (d / 'gitleaks.toml').write_text('\n'.join(kept) + '\n', encoding='utf-8')
        report = d / 'report.json'
        subprocess.run(['gitleaks', 'detect', '--no-git', '--no-banner', '-c', str(d / 'gitleaks.toml'), '--source', str(source), '--redact', '-f', 'json', '-r', str(report)],
                       capture_output=True, text=True, timeout=300)
        import json
        return json.loads(report.read_text(encoding='utf-8') or '[]')

    def _in_pieces(self, text):
        """`text` cut at line ends into files below gitleaks' read size (100 kB). It reads a larger file in parts, and a secret that two parts split is not seen at
        all: in 8.0.5 a token added at the end of the dictionary went unreported, and three bytes in front of the file made it appear again."""
        d = pathlib.Path(tempfile.mkdtemp(prefix='rp-gl-i18n-pieces-'))
        self.addCleanup(shutil.rmtree, d, True)
        rows, size, n = [], 0, 0
        for line in text.splitlines(keepends=True) + ['']:
            if rows and (not line or size + len(line.encode()) > 90_000):
                (d / ('i18n.%03d.js' % n)).write_text(''.join(rows), encoding='utf-8')
                rows, size, n = [], 0, n + 1
            rows.append(line)
            size += len(line.encode())
        self.assertGreater(n, 20, 'the control: the dictionary is far larger than one part')
        return d

    def test_the_label_of_a_key_is_the_one_thing_it_finds(self):
        found = self._scan(self._in_pieces(_I18N.read_text(encoding='utf-8')))
        self.assertTrue(found, 'the control: with the path taken out the scanner reads the file, and the label is found')
        self.assertEqual({f['RuleID'] for f in found}, {'private-key'}, 'any other rule that fires is a secret in the dictionary')
        for f in found:
            text = pathlib.Path(f['File']).read_text(encoding='utf-8').splitlines()
            self.assertIn('OPENSSH PRIVATE ' + 'KEY', text[f['StartLine'] - 1], 'a finding that is not the line of the label: %s line %d' % (f['File'], f['StartLine']))

    def test_a_token_added_to_the_file_is_found(self):
        import secrets
        found = self._scan(self._in_pieces(_I18N.read_text(encoding='utf-8') + '\n// export GITHUB_TOKEN=' + 'ghp_' + secrets.token_hex(18) + '\n'))
        self.assertTrue({f['RuleID'] for f in found} - {'private-key'}, 'a token in the dictionary is reported by a rule other than the one of the label: %r' % sorted({f['RuleID'] for f in found}))


@unittest.skipUnless(_have('gitleaks') and _have('git') and _CONFIG.exists() and (_ROOT / 'tools' / 'git-hooks' / 'pre-push').exists(), 'gitleaks or git is not installed here')
class TestThePrePushHookHoldsTheStampAgainstWhatIsPushed(unittest.TestCase):
    """The hook compared the stamp that `make pre-release` writes with HEAD, whatever was pushed (8.0.2, the second independent read): `git push prod other:main` went through when the stamped
    commit was the one checked out, and a push of the stamped commit from another checkout was refused. It judges the commits that git hands it, a tag peeled to its commit."""

    def setUp(self):
        self.d = pathlib.Path(tempfile.mkdtemp(prefix='rp-stamp-push-'))
        self.addCleanup(shutil.rmtree, self.d, True)
        self.env = dict(os.environ, GIT_CONFIG_GLOBAL='/dev/null', GIT_CONFIG_SYSTEM='/dev/null', GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@example.invalid',
                        GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@example.invalid')
        (self.d / 'tyxak').mkdir()
        self.prod = self.d / 'tyxak' / 'remotepower.git'         # the hook takes a remote whose address names tyxak/remotepower for the production one
        self.other = self.d / 'scratch.git'
        self.work = self.d / 'work'
        self.git('init', '-q', '--bare', str(self.prod), cwd=self.d)
        self.git('init', '-q', '--bare', str(self.other), cwd=self.d)
        self.git('init', '-q', '-b', 'main', str(self.work), cwd=self.d)
        shutil.copy(_CONFIG, self.work / '.gitleaks.toml')
        self.git('config', 'core.hooksPath', str(_ROOT / 'tools' / 'git-hooks'))
        self.git('remote', 'add', 'prod', str(self.prod))
        self.git('remote', 'add', 'scratch', str(self.other))
        self.stamped = self._commit('one')
        self.git('branch', 'stamped', self.stamped)
        self.unstamped = self._commit('two')                      # main, the checkout, is one commit past the stamped one
        self.git('tag', '-a', '-m', 'on the stamped commit', 'v-ok', self.stamped)
        self.git('tag', '-a', '-m', 'on the other commit', 'v-no', self.unstamped)
        self.stamp(self.stamped)

    def git(self, *args, cwd=None, check=True):
        return subprocess.run(['git', *args], cwd=str(cwd or self.work), env=self.env, check=check, capture_output=True, text=True, timeout=120)

    def _commit(self, name):
        (self.work / 'notes.txt').write_text(name + '\n')
        self.git('add', 'notes.txt')
        self.git('commit', '-q', '-m', name)
        return self.git('rev-parse', 'HEAD').stdout.strip()

    def stamp(self, sha):
        (self.work / '.pre-release-ok').write_text(sha + '\n')

    def push(self, remote, *refspec):
        return self.git('push', remote, *refspec, check=False)

    def test_the_stamped_commit_is_pushed_from_a_checkout_of_another(self):
        r = self.push('prod', 'stamped:refs/heads/main')
        self.assertEqual(r.returncode, 0, 'HEAD is one commit past the stamped one, and what is pushed is the stamped one: %s' % r.stderr[-300:])

    def test_a_commit_that_is_not_the_stamped_one_is_refused_though_the_stamped_one_is_checked_out(self):
        self.git('checkout', '-q', 'stamped')
        r = self.push('prod', 'main:refs/heads/main')
        self.assertNotEqual(r.returncode, 0, 'HEAD is the stamped commit, and what is pushed is not')
        self.assertIn('without a matching pre-release stamp', r.stderr)
        self.assertEqual(self.git('ls-remote', 'prod', check=False).stdout.strip(), '', 'nothing arrived at the production remote')

    def test_a_tag_is_judged_by_the_commit_it_points_at(self):
        self.assertEqual(self.push('prod', 'refs/tags/v-ok').returncode, 0)
        r = self.push('prod', 'refs/tags/v-no')
        self.assertNotEqual(r.returncode, 0, 'a tag of another commit is refused whatever HEAD is')
        self.assertIn('without a matching pre-release stamp', r.stderr)

    def test_one_unstamped_commit_among_several_refs_stops_the_whole_push(self):
        r = self.push('prod', 'stamped:refs/heads/main', 'main:refs/heads/next')
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(self.git('ls-remote', 'prod', check=False).stdout.strip(), '')

    def test_a_push_that_only_deletes_a_ref_needs_no_verify(self):
        self.assertEqual(self.push('prod', 'stamped:refs/heads/main', 'stamped:refs/heads/tmp').returncode, 0)
        r = self.push('prod', ':tmp')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('names no commit', r.stderr)
        self.assertIn('tmp', self.git('ls-remote', 'prod').stdout, 'the branch is still there')

    def test_no_stamp_is_refused_and_says_so(self):
        (self.work / '.pre-release-ok').unlink()
        r = self.push('prod', 'stamped:refs/heads/main')
        self.assertNotEqual(r.returncode, 0)
        self.assertIn('.pre-release-ok missing', r.stderr)

    def test_another_remote_is_not_held_to_the_stamp(self):
        self.assertEqual(self.push('scratch', 'main:refs/heads/main').returncode, 0, 'the test repository is not gated')


if __name__ == '__main__':
    unittest.main()
