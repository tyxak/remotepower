#!/usr/bin/env python3
"""v8.0.4 "H0untMatters": release pins.

Loosened at the v8.0.5 bump: the strict version pins live in tests/test_v805.py now; this file keeps the shape checks and the list of guards the release carries.
Headline: the AI hunt. A language model reads each host's new log lines on a timer, a finding raises an alert and an address can be blocked on the
host or at Cloudflare. The behaviour lives in tests/test_v804_ai_hunt.py; what is here is that the release is versioned, documented and carries it.
"""

import re
import unittest
from pathlib import Path

_ROOT = Path(__file__).parent.parent

V = "8.0.4"
CODENAME = "H0untMatters"


class TestTheReleaseStaysDocumented(unittest.TestCase):

    def test_version_doc_exists_and_is_titled(self):
        p = _ROOT / f"docs/v{V}.md"
        self.assertTrue(p.exists(), f"docs/v{V}.md missing")
        self.assertIn(f'# RemotePower v{V} — "{CODENAME}"', p.read_text())

    def test_it_is_still_in_the_kept_windows(self):
        readme = (_ROOT / "README.md").read_text()
        self.assertTrue(re.search(rf"^- \*\*v{re.escape(V)}", readme, re.M))
        html = (_ROOT / "server/html/index.html").read_text()
        self.assertIn(V, re.findall(r"What's new — v(\d+\.\d+\.\d+)", html))
        head = html[:html.index(f"What's new — v{V}")]
        self.assertIn(CODENAME.lower(), head[head.rindex('data-keywords="'):].lower(), "data-keywords must carry the codename for doc search")

    def test_the_changelog_still_has_its_entry(self):
        self.assertIn(f'## v{V} — "{CODENAME}"', (_ROOT / "CHANGELOG.md").read_text())


class TestTheReleaseContainsItsGuards(unittest.TestCase):
    """A release pin, not a behavioural one: each file carries its own proof. This pins that they ship."""

    FILES = (
        "tests/test_v804.py",                  # the release pins themselves
        "tests/test_v804_ai_hunt.py",          # the hunt: what is sent, what a finding may claim, who may be blocked
        "tests/test_v804_threatintel.py",      # what the hunt adds to Threat Intel
        "docs/ai-hunt.md",                     # its guide
    )

    def test_every_guard_file_exists(self):
        self.assertGreater(len(self.FILES), 0)
        for rel in self.FILES:
            self.assertTrue((_ROOT / rel).exists(), rel)
        self.assertIn("ai-hunt.md", (_ROOT / "docs/README.md").read_text())


if __name__ == "__main__":
    unittest.main()
