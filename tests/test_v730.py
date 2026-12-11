#!/usr/bin/env python3
"""v7.3.0 "Edg3Matters" — release pins.

The CURRENT release carries the strict version pins; older test_vXYZ.py files
have theirs loosened to shape checks. Headline: threat intel reads the edge
(Cloudflare's firewall events and a honeypot Worker's log) and the host
firewall's log, and reports what they show. The behaviour lives in the
per-feature test files, each guard demonstrated failing before it was trusted;
what is here is that the release actually contains them, and that the
documentation's numbers are the code's.
"""

import ast
import importlib.util
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

_ROOT = Path(__file__).parent.parent
_CGI = _ROOT / "server" / "cgi-bin"
sys.path.insert(0, str(_CGI))
os.environ.setdefault("RP_DATA_DIR", tempfile.mkdtemp(prefix="rp-v730-pins-"))
_spec = importlib.util.spec_from_file_location("api_v730_pins", _CGI / "api.py")
api = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api)

import edge_evidence as ee  # noqa: E402
import ip_intel  # noqa: E402
import threat_evidence as te  # noqa: E402

V = "7.3.0"
CODENAME = "Edg3Matters"


def _html():
    return (_ROOT / "server/html/index.html").read_text()


def _flat(path):
    """A document with its line breaks and runs of spaces folded to one space, so
    a sentence wrapped at 78 columns can be searched for as one string."""
    return " ".join((_ROOT / path).read_text().split())


class TestVersionBumps(unittest.TestCase):
    """Loosened at the v7.4.0 bump. The STRICT pins for the current release
    live in tests/test_v740.py; what stays here is the shape — the surfaces
    must still agree with each other, whatever version they carry."""

    def test_server_version_shape(self):
        self.assertRegex(api.SERVER_VERSION, r"^\d+\.\d+\.\d+$")

    def test_agents_match_the_server(self):
        v = api.SERVER_VERSION
        self.assertIn(f"VERSION      = '{v}'",
                      (_ROOT / "client/remotepower-agent.py").read_text())
        for rel in ("client/remotepower-agent-win.py",
                    "client/remotepower-agent-mac.py"):
            self.assertIn(f"VERSION = '{v}'", (_ROOT / rel).read_text(), rel)

    def test_agent_extensionless_in_sync(self):
        self.assertEqual((_ROOT / "client/remotepower-agent.py").read_bytes(),
                         (_ROOT / "client/remotepower-agent").read_bytes())

    def test_sw_and_cachebust_agree(self):
        sw = (_ROOT / "server/html/sw.js").read_text()
        m = re.search(r"remotepower-shell-v([0-9.]+-\d+)", sw)
        self.assertTrue(m, "CACHE_NAME not found")
        stamps = set(re.findall(r"\?v=([0-9.]+-\d+)", _html()))
        self.assertEqual(stamps, {m.group(1)},
                         "every ?v= must equal CACHE_NAME's stamp")

    def test_every_static_page_carries_the_same_stamp(self):
        sw = (_ROOT / "server/html/sw.js").read_text()
        stamp = re.search(r"remotepower-shell-v([0-9.]+-\d+)", sw).group(1)
        for p in sorted((_ROOT / "server/html").glob("*.html")):
            found = set(re.findall(r"\?v=([0-9.]+-\d+)", p.read_text()))
            self.assertIn(found, ({stamp}, set()), f"{p.name}: {found}")

    def test_readme_badge_matches_the_server(self):
        self.assertIn(f"version-{api.SERVER_VERSION}-blue",
                      (_ROOT / "README.md").read_text())

    def test_changelog_newest_header_is_the_server_version(self):
        first = [l for l in (_ROOT / "CHANGELOG.md").read_text().splitlines()
                 if l.startswith("## v")][0]
        self.assertTrue(first.startswith(f'## v{api.SERVER_VERSION} — "'), first)

    def test_version_doc_left_the_keep_three_window(self):
        """v7.4.2 pushed v7.3.0 out of the three kept version docs. Its history
        stays in CHANGELOG.md."""
        self.assertFalse((_ROOT / f"docs/v{V}.md").exists(),
                         f"docs/v{V}.md should have been removed at the v7.4.2 bump")

    def test_gen_wiki_carries_a_codename(self):
        """gen-wiki.py's Home line hardcodes the codename. Which one it is
        belongs to the current release's pins; that it is not this older one
        belongs here."""
        p = _ROOT / "tools/gen-wiki.py"
        if not p.exists():
            self.skipTest("excluded from dist tree")
        self.assertNotIn(CODENAME, p.read_text())

    def test_doc_set_keeps_three_versions(self):
        vers = sorted(p.stem for p in (_ROOT / "docs").glob("v*.md")
                      if re.fullmatch(r"v\d+\.\d+\.\d+", p.stem))
        self.assertEqual(len(vers), 3, f"keep exactly 3 version docs: {vers}")

    def test_readme_recent_releases_capped_at_five(self):
        readme = (_ROOT / "README.md").read_text()
        block = readme[readme.index("### Recent releases"):]
        block = block[:block.index("\n## ")] if "\n## " in block else block
        bullets = re.findall(r"^- \*\*v(\d+\.\d+\.\d+)", block, re.M)
        self.assertLessEqual(len(bullets), 5, bullets)
        self.assertEqual(bullets[0], api.SERVER_VERSION, "the new release leads")
        self.assertNotIn(V, bullets, "v7.3.0 left the five recent releases at v7.4.4")

    def test_whats_new_cards_capped_at_three(self):
        html = _html()
        cards = re.findall(r"What's new — v(\d+\.\d+\.\d+)", html)
        self.assertEqual(len(cards), 3, f"cap the cards at 3: {cards}")
        self.assertEqual(cards[0], api.SERVER_VERSION, "the new release leads")
        self.assertNotIn(V, cards, "v7.3.0 left the three kept cards at v7.4.2")
        # Its search keywords moved to the "Older releases" card, so doc search
        # still finds the release by its codename.
        older = html[html.index('older versions history'):]
        kw = older[:older.index('"')]
        self.assertIn(CODENAME.lower(), kw.lower(),
                      "the older-releases card must carry the codename for doc search")

    def test_no_dangling_links_to_the_dropped_docs(self):
        for dropped in ("v7.0.3.md", "security-review-7.0.3.md", "v7.3.0.md"):
            for rel in ("README.md", "docs/README.md", "docs/security.md",
                        "server/html/index.html", "docs/features.md"):
                p = _ROOT / rel
                if p.exists():
                    self.assertNotIn(dropped, p.read_text(),
                                     f"{rel} still links the deleted {dropped}")
            self.assertFalse((_ROOT / "docs" / dropped).exists(), dropped)

class TestTheReleaseContainsItsGuards(unittest.TestCase):
    """A release pin, not a behavioural one: each file carries its own proof.
    This asserts the release ships them, so a bump without the feature fails here."""

    FILES = (
        "tests/test_v730_edge_vocabulary.py",
        "tests/test_v730_edge_evidence.py",
        "tests/test_v730_edge_intel.py",
        "tests/test_v730_edge_page.py",
        "tests/test_v730_firewall_log.py",
    )

    def test_every_guard_file_exists(self):
        for rel in self.FILES:
            self.assertTrue((_ROOT / rel).exists(), rel)

    def test_the_new_modules_are_where_the_tools_look(self):
        for rel in ("server/cgi-bin/edge_evidence.py", "server/cgi-bin/edge_intel_handlers.py"):
            self.assertTrue((_ROOT / rel).exists(), rel)
        mk = (_ROOT / "Makefile").read_text()
        self.assertEqual(mk.count("server/cgi-bin/edge_evidence.py"), 2,
                         "a new pure module joins both the lint and the type-check list at creation")

    def test_the_handlers_are_bound_not_appended_to_api(self):
        src = (_ROOT / "server/cgi-bin/api.py").read_text()
        self.assertIn("edge_intel_handlers_mod.bind(globals())", src)
        self.assertNotIn("def handle_ip_intel_edge_test", src)

    def test_the_sweep_is_in_both_cadence_lists(self):
        self.assertIn("run_edge_intel_if_due", (_ROOT / "server/cgi-bin/scheduler.py").read_text())
        self.assertIn("_safe(run_edge_intel_if_due", (_ROOT / "server/cgi-bin/api.py").read_text())

    def test_the_security_review_has_left_the_window(self):
        """Only the last three reviews are kept; 7.3.0's was dropped when 7.4.3's arrived, and no index
        still points at it."""
        self.assertFalse((_ROOT / "docs/security-review-7.3.0.md").exists())
        self.assertNotIn("security-review-7.3.0.md", (_ROOT / "docs/README.md").read_text())
        self.assertNotIn("security-review-7.3.0.md", (_ROOT / "docs/security.md").read_text())

    def test_only_three_security_reviews_are_kept(self):
        reviews = sorted(p.name for p in (_ROOT / "docs").glob("security-review-*.md"))
        # two files until the review of 8.0.4 is written, which is the third of the kept three
        self.assertEqual(len([r for r in reviews if "8.0.4" not in str(r)]), 2, reviews)


class TestTheDocumentationIsTheCode(unittest.TestCase):
    """Every number the guide states is checked against the code that enforces
    it, and the example reports are the ones the code writes. The project's rule
    is that a number written down is a number somebody will believe."""

    _ARITHMETIC = (ast.Expression, ast.Constant, ast.BinOp, ast.UnaryOp, ast.Mult, ast.Add, ast.Sub, ast.USub)

    @classmethod
    def setUpClass(cls):
        cls.guide = _flat("docs/ip-intel.md")
        cls.agent_tree = ast.parse((_ROOT / "client/remotepower-agent.py").read_text())

    def says(self, sentence):
        self.assertTrue(sentence in self.guide, f"docs/ip-intel.md does not say: {sentence!r}")

    def const(self, name):
        for node in self.agent_tree.body:
            if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
                expr = ast.Expression(node.value)
                self.assertTrue(all(isinstance(n, self._ARITHMETIC) for n in ast.walk(expr)), f"{name} is not a plain number")
                return eval(compile(expr, name, "eval"), {"__builtins__": {}})
        self.fail(f"{name} is not assigned at the top level of the agent")

    def test_the_firewall_log_thresholds(self):
        self.assertEqual(self.const("THREAT_FW_PORTS"), 4)
        self.says("tried **four different ports**")
        self.assertEqual(self.const("THREAT_FW_PACKETS"), 15)
        self.says("had **fifteen packets** refused")
        self.says("within one minute")
        self.assertEqual(self.const("THREAT_EVERY_S"), 60)

    def test_the_edge_numbers(self):
        h = api.edge_intel_handlers_mod
        self.assertEqual(ip_intel.DEFAULTS["edge_poll_minutes"], 10)
        self.says("RemotePower reads every ten minutes (every five at the fastest)")
        self.assertEqual(h.POLL_MIN_S, 5 * 60)
        self.assertEqual(h.LOOKBACK_S, 6 * 3600)
        self.says("A read never goes back further than six hours")
        self.assertEqual(te.WAF_MIN_BLOCKS, 3)
        self.assertEqual(ip_intel.DEFAULTS["edge_report_after"], 1)
        self.says("An address is reported after **Report after Cloudflare refusals** refusals by")
        self.assertEqual(ee.MAX_ZONES, 50)

    def test_the_documented_mechanisms_are_the_counted_ones(self):
        counted = {"waf", "custom", "ratelimit", "ddos", "bot", "ua"}
        self.assertEqual(set(ee._CF_SOURCES.values()), counted)
        self.assertEqual(set(te.CF_KINDS), counted)
        for word in ("Managed rules", "custom rules", "rate limiting rules", "HTTP DDoS protection",
                     "Bot Fight Mode", "Bot Management", "Browser Integrity Check", "user-agent block rules"):
            self.says(word)
        self.assertEqual(set(ee._CF_REFUSALS), {"block", "connectionclose", "forceconnectionclose"})
        for word in ("Challenges and log-only actions", "country and ASN rules", "the security level",
                     "IP access rules", "rules that also block an IP list"):
            self.says(word)

    def test_the_example_reports_are_what_the_code_writes(self):
        now = int(time.time())
        canary = ee.trap_events([{"kind": "canary_use", "ip": "185.220.101.7", "action": "banned", "at": now - 30}], now)[0][0]
        text = ip_intel.evidence_comment(canary)
        self.assertEqual(text, "using a credential planted in a decoy file: 1 attempt within 1 minute, "
                               "seen by edge honeypot (reported by RemotePower)")
        cf, _ = ee.cf_events([{"zone": "7" * 32, "ip": "185.220.101.7", "action": "block", "source": "firewallcustom",
                               "rule": "b" * 32, "count": 8}],
                             {"7" * 32: {"b" * 32: {"d": "WordPress probes", "c": ee.rule_class("WordPress probes"), "k": False}}},
                             now, now - 600, now)
        text2 = ip_intel.evidence_comment(cf[0])
        self.assertEqual(text2, "WordPress probing: 8 attempts within 10 minutes, "
                                "seen by Cloudflare WAF (reported by RemotePower)")
        for t in (text, text2):
            self.assertTrue(t in _flat("docs/ip-intel.md"), f"docs/ip-intel.md does not show: {t!r}")
        self.assertIn("1 attempt within 1 minute", _flat("CHANGELOG.md"))

    def test_the_trap_table_is_the_registry(self):
        """The guide's honeypot table has a row for every class a trap can be filed under; every trap kind the
        vocabulary knows must land in one of them. Since 8.0.1 a trap says which kind of probing it caught."""
        groups = {"config_probe", "admin_probe", "wordpress", "user_enum", "host_recon", "decoy_loot",
                  "bad_bot", "canary", "decoy_login"}
        self.assertEqual({c for c in te.TRAP_KINDS.values() if c}, groups)
        section = (_ROOT / "docs/ip-intel.md").read_text().split("### The honeypot", 1)[1].split("\n### ", 1)[0]
        filed = [ln.split("|")[2].strip() for ln in section.splitlines() if ln.startswith("| ") and "Filed as" not in ln]
        self.assertGreaterEqual(len(filed), 9, "the table's rows")
        for cls in groups:
            phrase = te.CLASSES[cls]["phrase"]
            self.assertTrue(any(cell.lower().startswith(phrase.lower()) for cell in filed), f"no row files a trap as: {phrase}")
        self.assertFalse(any(cell.lower().startswith(te.CLASSES["probe"]["phrase"]) for cell in filed),
                         "no trap is filed as probing in general any more")
        self.says("Unwanted web crawling")
        self.says("Using a credential planted in a decoy file")
        self.says("Signing in to a decoy service")


if __name__ == "__main__":
    unittest.main()
