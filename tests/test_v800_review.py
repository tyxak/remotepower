#!/usr/bin/env python3
"""8.0.0: the security review left the three kept reviews at the v8.0.5 bump. Its findings stay counted in CHANGELOG.md."""

import re
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
DOC = "docs/security-review-8.0.0.md"
HEADLINE = "one High issue, nine Medium issues, eight Low or hardening items and one informational item"


class TestTheSecurityReviewLeftTheWindow(unittest.TestCase):

    def test_it_is_gone_everywhere(self):
        self.assertFalse((_ROOT / DOC).exists())
        for rel in ("README.md", "docs/README.md", "docs/security.md", "server/html/index.html"):
            self.assertNotIn("security-review-8.0.0.md", (_ROOT / rel).read_text(), rel)

    def test_the_changelog_still_counts_its_issues(self):
        changelog = (_ROOT / "CHANGELOG.md").read_text()
        section = changelog[changelog.index("## v8.0.0 \u2014 "):changelog.index("## v7.5.0 \u2014 ")]
        self.assertIn(HEADLINE.lower(), re.sub(r"\s+", " ", section).lower())


if __name__ == "__main__":
    unittest.main()
