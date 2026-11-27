#!/usr/bin/env python3
"""The CodeQL engine of the local scan is the one the pinned action runs, and it is checked before it is unpacked.

`make pre-release` runs `tools/codeql-local.sh` so that a finding shows up here before production's code scanning shows it. That only predicts prod while the engine is the same one: a
local scan on a newer CodeQL has other queries and other results. The script downloaded `releases/latest`, which is whatever bundle was published last, and the action pin in
`.github/workflows/codeql.yml` waits out a seven-day cooldown behind it (the newest action releases of 2026-11-26 carry bundles 2.27.5 and 2.27.6; the pinned 4.39.3 runs 2.27.4). A
machine whose cache was empty fetched the wrong engine without a word; the archive was unpacked without a check of its checksum, which the release publishes beside it.

The pin is two lines in the script, `CODEQL_ACTION_TAG` and `CODEQL_BUNDLE_TAG`, and what holds them to the workflow is here: the action tag the script names is the tag every
`github/codeql-action/...` line of the workflow carries, the bundle URL is built from the bundle tag (never `latest`), and the checksum is read and compared before `tar` runs. What this
cannot read is which bundle an action tag runs: that is `bundleVersion` in the action's `src/defaults.json` at the tag (`gh api repos/github/codeql-action/contents/src/defaults.json?ref=<tag>`),
and it was read for v4.39.3 on 2026-11-26: `codeql-bundle-v2.27.4`.
"""
import re
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_SCRIPT = _ROOT / "tools" / "codeql-local.sh"
_WORKFLOW = _ROOT / ".github" / "workflows" / "codeql.yml"


class TestTheLocalScanRunsThePinnedEngine(unittest.TestCase):
    def setUp(self):
        if not _SCRIPT.is_file() or not _WORKFLOW.is_file():
            self.skipTest("the script or the workflow is not in this tree")
        self.script = _SCRIPT.read_text(encoding="utf-8")
        # what the shell runs: a comment that explains the pin may name the thing it replaced
        self.code = "\n".join(ln for ln in self.script.splitlines() if not ln.lstrip().startswith("#"))
        self.workflow = _WORKFLOW.read_text(encoding="utf-8")

    def _script_var(self, name):
        m = re.search(r'^' + name + r'="([^"]+)"$', self.script, re.M)
        self.assertTrue(m, f"{name} is not set in tools/codeql-local.sh")
        return m.group(1)

    def test_the_workflow_uses_one_version_of_the_action(self):
        tags = re.findall(r"uses:\s*github/codeql-action/[a-z-]+@[0-9a-f]{40}\s*#\s*(v\d+\.\d+\.\d+)", self.workflow)
        self.assertGreaterEqual(len(tags), 2, "the workflow names fewer codeql-action steps than init and analyze")
        self.assertEqual(len(set(tags)), 1, f"init and analyze are on different versions: {tags}")

    def test_the_script_names_the_action_tag_the_workflow_pins(self):
        tags = set(re.findall(r"uses:\s*github/codeql-action/[a-z-]+@[0-9a-f]{40}\s*#\s*(v\d+\.\d+\.\d+)", self.workflow))
        self.assertEqual({self._script_var("CODEQL_ACTION_TAG")}, tags,
                         "the action pin moved and the bundle of the local scan did not: read bundleVersion in src/defaults.json of the new tag and set both lines of tools/codeql-local.sh")

    def test_the_bundle_tag_is_a_bundle_release_and_the_url_is_built_from_it(self):
        self.assertRegex(self._script_var("CODEQL_BUNDLE_TAG"), r"^codeql-bundle-v\d+\.\d+\.\d+$")
        self.assertIn('BUNDLE_BASE="https://github.com/github/codeql-action/releases/download/${CODEQL_BUNDLE_TAG}"', self.script)
        self.assertIn('BUNDLE_URL="${BUNDLE_BASE}/codeql-bundle-linux64.tar.gz"', self.script)
        self.assertNotIn("releases/latest", self.code, "the script fetches whatever bundle was published last again")

    def test_the_archive_is_checked_against_its_published_checksum_before_it_is_unpacked(self):
        i_check = self.code.index('"$want" != "$got"')
        i_tar = self.code.index("tar -xzf")
        self.assertLess(i_check, i_tar, "tar runs before the checksum is compared")
        self.assertIn('${BUNDLE_URL}.checksum.txt', self.code)
        self.assertIn("sha256sum", self.code)
        # the refusal leaves nothing unpacked and the exit is not zero
        refusal = self.code[i_check:i_tar]
        self.assertIn("exit 1", refusal)

    def test_a_cache_on_another_engine_is_called_out(self):
        self.assertIn('"$HAVE" != "${CODEQL_BUNDLE_TAG#codeql-bundle-v}"', self.script)


if __name__ == "__main__":
    unittest.main()
