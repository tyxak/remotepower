#!/usr/bin/env python3
"""packaging/remotepower-server-update.sh moves a git checkout to the newest release, and puts the old one back when the new one cannot be deployed.

The script is what "Run update now" (Settings, Install) runs on a server that is a git checkout. It resolved the release to move to with `git describe --tags`, which names the
tag nearest the checkout's OWN HEAD: the release it already runs. Run against a clone that was behind its origin, it printed "updating <sha> -> v8.0.1", reset to v8.0.1, ran the
deploy, restarted the service and answered 0: a success that changed nothing, for as long as the install existed. Only an explicit RP_UPDATE_REF ever moved it. No test had run
the git branch of the script; the other branches (pacman, apt) need the system's package manager.

What is held, by running the script itself against a fake origin (a repository in a temporary folder) with the two commands that would touch the system replaced:

  * `id` answers 0 for `-u`, so the script does not re-run itself through sudo; `systemctl` is a stand-in that logs and lists the app server's unit;
  * the "deploy" of each release is a script that records which release it deployed and fails for a release marked bad.

Scenarios: a newer release is taken; a pre-release tag (v8.0.3-rc1) is not a release; the newest by version wins over the newest by date (v8.0.10 against v8.0.2); a release whose deploy
fails is rolled back (the checkout is the old release again, the old release is deployed again, the answer is not 0); an explicit RP_UPDATE_REF is honoured; and a checkout that is on the
newest release stays on it.

RP_TEST_UPDATE_SCRIPT points the test at another copy of the script (`git show HEAD~:packaging/remotepower-server-update.sh` shows the scenarios fail on the old one).
"""
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = Path(os.environ.get("RP_TEST_UPDATE_SCRIPT") or _ROOT / "packaging" / "remotepower-server-update.sh")

_GIT_ENV = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_SYSTEM="/dev/null", GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.com",
                GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.com", GIT_TERMINAL_PROMPT="0")

# What deploy-server.sh is in the repository of each release here: it records the release it deployed and fails for one marked bad.
_DEPLOY = """#!/usr/bin/env bash
ver="$(cat "$(dirname "$0")/VERSION.txt")"
echo "deploy $ver" >> "$DEPLOY_LOG"
case "$ver" in *bad*) echo "deploy: $ver is broken" >&2; exit 1 ;; esac
exit 0
"""


def _git(cwd, *args):
    return subprocess.run(["git", *args], cwd=cwd, env=_GIT_ENV, capture_output=True, text=True, check=True).stdout.strip()


@unittest.skipUnless(shutil.which("git") and shutil.which("bash"), "git and bash are needed")
class TestTheGitBranchOfTheUpdateScript(unittest.TestCase):
    def setUp(self):
        if not SCRIPT.is_file():
            self.skipTest("the update script is not in this tree")
        self._td = tempfile.TemporaryDirectory(prefix="rp-srvupd-")
        self.addCleanup(self._td.cleanup)
        self.root = Path(self._td.name)
        self.origin = self.root / "origin"
        self.origin.mkdir()
        _git(self.origin, "init", "-q")
        self.release("8.0.1")
        subprocess.run(["git", "clone", "-q", str(self.origin), str(self.root / "install")], env=_GIT_ENV, check=True, capture_output=True)
        bin_dir = self.root / "bin"
        bin_dir.mkdir()
        (bin_dir / "id").write_text('#!/bin/sh\n[ "$1" = "-u" ] && { echo 0; exit 0; }\nexec /usr/bin/id "$@"\n')
        (bin_dir / "systemctl").write_text('#!/bin/sh\necho "systemctl $*" >> "$SYSTEMCTL_LOG"\n'
                                           'case "$1" in list-unit-files) echo "remotepower-wsgi.service enabled" ;; is-active) exit 1 ;; esac\nexit 0\n')
        for name in ("id", "systemctl"):
            os.chmod(bin_dir / name, 0o755)

    def release(self, version, content=None, tag=None):
        (self.origin / "VERSION.txt").write_text((content or version) + "\n")
        (self.origin / "deploy-server.sh").write_text(_DEPLOY)
        os.chmod(self.origin / "deploy-server.sh", 0o755)
        _git(self.origin, "add", "-A")
        _git(self.origin, "commit", "-q", "-m", "release " + version)
        _git(self.origin, "tag", tag or ("v" + version))

    def run_script(self, **extra_env):
        env = dict(_GIT_ENV, PATH=f"{self.root / 'bin'}:{os.environ['PATH']}", RP_INSTALL_DIR=str(self.root / "install"), DEPLOY_LOG=str(self.root / "deploy.log"),
                   SYSTEMCTL_LOG=str(self.root / "systemctl.log"), RP_IN_CONTAINER="0")
        env.update(extra_env)
        return subprocess.run(["bash", str(SCRIPT)], env=env, capture_output=True, text=True, timeout=120)

    def installed(self):
        return (self.root / "install" / "VERSION.txt").read_text().strip()

    def deploys(self):
        log = self.root / "deploy.log"
        return [ln for ln in log.read_text().splitlines() if ln] if log.exists() else []

    def systemctl_calls(self):
        log = self.root / "systemctl.log"
        return log.read_text().splitlines() if log.exists() else []

    def test_a_newer_release_is_taken(self):
        self.release("8.0.2")
        p = self.run_script()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.installed(), "8.0.2", "the checkout stayed on the release it had: " + p.stdout)
        self.assertEqual(self.deploys(), ["deploy 8.0.2"])
        self.assertIn("systemctl restart remotepower-wsgi", self.systemctl_calls())

    def test_a_pre_release_tag_is_not_a_release(self):
        self.release("8.0.2")
        self.release("8.0.3", tag="v8.0.3-rc1")
        p = self.run_script()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.installed(), "8.0.2", "the pre-release was taken, or nothing was")

    def test_the_newest_by_version_wins_over_the_newest_by_date(self):
        self.release("8.0.10")
        self.release("8.0.2")        # tagged later, a lower version
        p = self.run_script()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.installed(), "8.0.10")

    def test_a_release_whose_deploy_fails_is_rolled_back(self):
        before = _git(self.root / "install", "rev-parse", "HEAD")
        self.release("8.0.2", content="8.0.2 bad")
        p = self.run_script()
        self.assertNotEqual(p.returncode, 0, "a failed update must not answer success: " + p.stdout)
        self.assertEqual(_git(self.root / "install", "rev-parse", "HEAD"), before, "the checkout was not put back")
        self.assertEqual(self.installed(), "8.0.1")
        self.assertEqual(self.deploys(), ["deploy 8.0.2 bad", "deploy 8.0.1"], "the old release was not deployed again")
        self.assertIn("rolled back", p.stdout + p.stderr)

    def test_an_explicit_ref_is_honoured(self):
        self.release("8.0.2")
        self.release("8.0.3")
        p = self.run_script(RP_UPDATE_REF="v8.0.2")
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(self.installed(), "8.0.2")

    def test_a_checkout_on_the_newest_release_stays_there(self):
        before = _git(self.root / "install", "rev-parse", "HEAD")
        p = self.run_script()
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(_git(self.root / "install", "rev-parse", "HEAD"), before)
        self.assertEqual(self.installed(), "8.0.1")

    def test_the_stand_ins_are_what_the_script_met(self):
        """Control: the script reached the git branch (the `id` stand-in made it root, so it did not try sudo) and used the stand-in systemctl."""
        p = self.run_script()
        self.assertIn("git checkout at", p.stdout)
        self.assertNotIn("sudo", p.stdout + p.stderr)
        self.assertIn("systemctl list-unit-files", self.systemctl_calls())


if __name__ == "__main__":
    unittest.main()
