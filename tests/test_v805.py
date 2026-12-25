#!/usr/bin/env python3
"""v8.0.5 "Bl0ckMatters": release pins.

The CURRENT release carries the strict version pins; older test_vXYZ.py files have theirs loosened to shape checks.
Headline: a slow server can no longer stop the scheduled checks, and NetAPI's list of compromised addresses is a third download for the edge
blocklist, with no account. The behaviour lives in tests/test_v805_netapi_source.py and tests/test_v805_answer_limits.py; what is here is
that the release is versioned, documented and carries them.
"""

import re
import unittest
from pathlib import Path

_ROOT = Path(__file__).parent.parent

V = "8.0.5"
CODENAME = "Bl0ckMatters"
PREVIOUS = "8.0.4"     # the entry under it in CHANGELOG.md


def _html():
    return (_ROOT / "server/html/index.html").read_text()


def _server_version():
    src = (_ROOT / "server/cgi-bin/api.py").read_text()
    m = re.search(r"^SERVER_VERSION = '([^']+)'", src, re.M)
    return m.group(1) if m else None


class TestVersionBumps(unittest.TestCase):

    def test_server_version(self):
        self.assertEqual(_server_version(), V)

    def test_agent_versions(self):
        self.assertIn(f"VERSION      = '{V}'", (_ROOT / "client/remotepower-agent.py").read_text())
        for rel in ("client/remotepower-agent-win.py", "client/remotepower-agent-mac.py"):
            self.assertIn(f"VERSION = '{V}'", (_ROOT / rel).read_text(), rel)

    def test_agent_extensionless_in_sync(self):
        self.assertEqual((_ROOT / "client/remotepower-agent.py").read_bytes(), (_ROOT / "client/remotepower-agent").read_bytes())

    def test_sw_and_cachebust_agree(self):
        sw = (_ROOT / "server/html/sw.js").read_text()
        m = re.search(r"remotepower-shell-v([0-9.]+(?:-\d+)?)", sw)
        self.assertTrue(m, "CACHE_NAME not found")
        self.assertTrue(m.group(1) == V or m.group(1).startswith(V + "-"), m.group(1))
        stamps = set(re.findall(r"\?v=([0-9.]+(?:-\d+)?)", _html()))
        self.assertEqual(stamps, {m.group(1)}, "every ?v= must equal CACHE_NAME's stamp")

    def test_every_static_page_carries_the_same_stamp(self):
        sw = (_ROOT / "server/html/sw.js").read_text()
        stamp = re.search(r"remotepower-shell-v([0-9.]+(?:-\d+)?)", sw).group(1)
        for p in sorted((_ROOT / "server/html").glob("*.html")):
            found = set(re.findall(r"\?v=([0-9.]+(?:-\d+)?)", p.read_text()))
            self.assertIn(found, ({stamp}, set()), f"{p.name}: {found}")

    def test_readme_badge(self):
        self.assertIn(f"version-{V}-blue", (_ROOT / "README.md").read_text())

    def test_changelog_header_is_newest(self):
        first = [ln for ln in (_ROOT / "CHANGELOG.md").read_text().splitlines() if ln.startswith("## ") and not ln.startswith("## Unreleased")][0]
        self.assertTrue(first.startswith(f'## v{V} — "{CODENAME}"'), first)

    def test_version_doc_exists_and_is_titled(self):
        p = _ROOT / f"docs/v{V}.md"
        self.assertTrue(p.exists(), f"docs/v{V}.md missing")
        self.assertIn(f'# RemotePower v{V} — "{CODENAME}"', p.read_text())

    def test_no_template_is_left(self):
        changelog = (_ROOT / "CHANGELOG.md").read_text()
        top = changelog[changelog.index(f"## v{V}"):changelog.index(f"\n## v{PREVIOUS}")]
        for body in (top, (_ROOT / f"docs/v{V}.md").read_text()):
            for stub in ("CODENAME", "YYYY-MM-DD", "One-paragraph release summary", "Headline change", "## Section"):
                self.assertNotIn(stub, body, f"unfilled template stub: {stub}")

    def test_gen_wiki_codename(self):
        p = _ROOT / "tools/gen-wiki.py"
        if not p.exists():
            self.skipTest("excluded from dist tree")
        text = p.read_text()
        self.assertIn(CODENAME, text)
        self.assertNotIn("H0untMatters", text)

    def test_doc_set_keeps_three_versions(self):
        vers = sorted(p.stem for p in (_ROOT / "docs").glob("v*.md") if re.fullmatch(r"v\d+\.\d+\.\d+", p.stem))
        self.assertEqual(vers, ["v8.0.3", "v8.0.4", "v8.0.5"], f"keep exactly 3 version docs: {vers}")

    def test_three_reviews_are_kept(self):
        reviews = sorted(p.name for p in (_ROOT / "docs").glob("security-review-*.md"))
        self.assertEqual(reviews, ["security-review-8.0.2.md", "security-review-8.0.4.md", f"security-review-{V}.md"])

    def test_readme_recent_releases_capped_at_five(self):
        readme = (_ROOT / "README.md").read_text()
        block = readme[readme.index("### Recent releases"):]
        block = block[:block.index("\n## ")] if "\n## " in block else block
        bullets = re.findall(r"^- \*\*v(\d+\.\d+\.\d+)", block, re.M)
        self.assertLessEqual(len(bullets), 5, bullets)
        self.assertEqual(bullets[0], V, "the new release leads")

    def test_whats_new_cards_capped_at_three(self):
        html = _html()
        cards = re.findall(r"What's new — v(\d+\.\d+\.\d+)", html)
        self.assertEqual(cards, [V, "8.0.4", "8.0.3"], f"cap the cards at 3: {cards}")
        head = html[:html.index(f"What's new — v{V}")]
        kw = head[head.rindex('data-keywords="'):]
        self.assertIn(CODENAME.lower(), kw.lower(), "data-keywords must carry the codename for doc search")

    def test_no_dangling_links_to_the_dropped_docs(self):
        for rel in ("README.md", "docs/README.md", "docs/security.md", "docs/security-review-8.0.2.md", "server/html/index.html", "docs/features.md"):
            body = (_ROOT / rel).read_text()
            for gone in ("v8.0.2.md](", "href=\"v8.0.2.md", "security-review-8.0.0.md"):
                self.assertNotIn(gone, body, f"{rel} still links a deleted page")

    def test_the_dropped_release_stays_searchable(self):
        html = _html()
        older = html[html.index("older versions history"):]
        self.assertIn("c0vermatters", older[:older.index('"')].lower())
        i = html.index("<strong>Older releases</strong>")
        self.assertIn("v8.0.2 and earlier", html[i:html.index("</summary>", i)])

    def test_the_release_carries_its_guards_and_its_review(self):
        for rel in ("tests/test_v805.py", "tests/test_v805_netapi_source.py", "tests/test_v805_answer_limits.py", f"docs/security-review-{V}.md"):
            self.assertTrue((_ROOT / rel).exists(), rel)
        for rel in ("docs/README.md", "docs/security.md"):
            self.assertIn(f"security-review-{V}.md", (_ROOT / rel).read_text(), rel)


if __name__ == "__main__":
    unittest.main()
