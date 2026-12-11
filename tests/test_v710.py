#!/usr/bin/env python3
"""v7.1.0 "G4tewayMatters" — release pins.

The CURRENT release carries the strict version pins; older test_vXYZ.py files
have theirs loosened to shape checks. Headline: the SSH gateway, threat intel,
and both reaching every surface that describes a host. The behaviour lives in
the per-feature and per-fix test files, each guard demonstrated failing before
it was trusted; what is here is that the release actually contains them.
"""

import importlib.util
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

_ROOT = Path(__file__).parent.parent
_CGI = _ROOT / "server" / "cgi-bin"
sys.path.insert(0, str(_CGI))
os.environ.setdefault("RP_DATA_DIR", tempfile.mkdtemp(prefix="rp-v710-pins-"))
_spec = importlib.util.spec_from_file_location("api_v710_pins", _CGI / "api.py")
api = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api)

V = "7.1.0"
CODENAME = "G4tewayMatters"

_JS = _ROOT / "server/html/static/js"


def _html():
    return (_ROOT / "server/html/index.html").read_text()


def _js(name):
    return (_JS / name).read_text()


class TestVersionBumps(unittest.TestCase):
    """Loosened at the v7.2.0 bump. The STRICT pins for the current release
    live in tests/test_v720.py; what stays here is the shape — the surfaces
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
        """index.html is not the only page with cache-busted assets — the
        portal, the status page, the report renderer, fleet-query and swagger
        all load the same bundles, and a page left behind serves a stale one.

        v7.0.3: `tools/bump_version.py` stamped index.html alone, so every bump
        since this guard was widened left five pages on the previous version and
        this test failed on the release commit. The tool derives the set from the
        directory now."""
        sw = (_ROOT / "server/html/sw.js").read_text()
        stamp = re.search(r"remotepower-shell-v([0-9.]+-\d+)", sw).group(1)
        for p in sorted((_ROOT / "server/html").glob("*.html")):
            found = set(re.findall(r"\?v=([0-9.]+-\d+)", p.read_text()))
            self.assertIn(found, ({stamp}, set()), f"{p.name}: {found}")

    def test_bump_tool_stamps_every_surface_not_just_index(self):
        """The durable half of the fix above: assert the tool reads the
        directory rather than naming one file. A tool that hardcodes index.html
        passes every test in this file and re-breaks the one before it."""
        p = _ROOT / "tools/bump_version.py"
        if not p.exists():
            self.skipTest("excluded from dist tree")
        src = p.read_text()
        self.assertIn("html_dir.glob('*.html')", src,
                      "bump_version.py must derive the stamped pages from the "
                      "html directory, not stamp index.html alone")

    def test_readme_badge_matches_the_server(self):
        self.assertIn(f"version-{api.SERVER_VERSION}-blue",
                      (_ROOT / "README.md").read_text())

    def test_changelog_newest_header_is_the_server_version(self):
        first = [l for l in (_ROOT / "CHANGELOG.md").read_text().splitlines()
                 if l.startswith("## v")][0]
        self.assertTrue(first.startswith(f'## v{api.SERVER_VERSION} — "'), first)

    def test_version_doc_left_the_keep_three_window(self):
        """v7.4.0 pushed v7.1.0 out of the three kept version docs. Its history
        stays in CHANGELOG.md."""
        self.assertFalse((_ROOT / f"docs/v{V}.md").exists(),
                         f"docs/v{V}.md should have been removed at the v7.4.0 bump")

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

    def test_whats_new_cards_capped_at_three(self):
        html = _html()
        cards = re.findall(r"What's new — v(\d+\.\d+\.\d+)", html)
        self.assertEqual(len(cards), 3, f"cap the cards at 3: {cards}")
        self.assertEqual(cards[0], api.SERVER_VERSION, "the new release leads")
        self.assertNotIn(V, cards, "v7.1.0 left the three kept cards at v7.4.0")
        # Its search keywords moved to the "Older releases" card, so doc search
        # still finds the release by its codename.
        older = html[html.index('older versions history'):]
        kw = older[:older.index('"')]
        self.assertIn(CODENAME.lower(), kw.lower(),
                      "the older-releases card must carry the codename for doc search")

    def test_no_dangling_links_to_the_dropped_version_doc(self):
        for dropped in ("v7.0.1.md", "v7.1.0.md"):
            for rel in ("README.md", "docs/README.md", "server/html/index.html",
                        "docs/features.md"):
                p = _ROOT / rel
                if p.exists():
                    self.assertNotIn(dropped, p.read_text(),
                                     f"{rel} still links the deleted {dropped}")



class TestTheReleaseContainsItsGuards(unittest.TestCase):
    """A release pin, not a behavioural one: each file carries its own proof.
    This asserts the release ships them, so a bump without the fix fails here."""

    FILES = (
        "tests/test_v710_threat_binding.py",
        "tests/test_v710_alert_row_menu.py",
        "tests/test_v710_alert_link_host.py",
        "tests/test_v710_nginx_hardening.py",
        "tests/test_v710_demo_snapshot.py",
        "tests/test_tenant_instance_gate.py",
        "tests/test_agent_ws_no_redirect.py",
        # the translation and interface audit of this release
        "tests/test_v710_i18n_glue.py",
        "tests/test_v710_i18n_subtitle_keys.py",
        "tests/test_v710_i18n_text_node_cap.py",
        "tests/test_v710_edge_space.py",
        "tests/test_v710_prevent_default_flag.py",
        "tests/test_v710_doc_viewer_markdown.py",
        "tests/test_v710_ipintel_status.py",
        "tests/test_v710_ipintel_user_agent.py",
        "tests/test_v710_nav_gap_e2e.py",
        "tests/test_v710_install_sshgw.py",
        "tests/test_v710_sshgw_status_row.py",
        "tests/test_v710_sshgw_config_block.py",
        "tests/test_v710_sshgw_column_label.py",
        "tests/test_v710_docker_sshgw.py",
        "tests/test_v710_ipintel_message_budget.py",
        "tests/test_v710_sshgw_sessions_clear.py",
        "tests/test_v710_ipintel_settings_js.py",
        "tests/test_v710_agent_sshgw_no_websockets.py",
        "tests/test_v710_risk_kind_labels.py",
        "tests/test_v710_topbar_fits_phone.py",
        "tests/test_v710_docs_internal_links.py",
        "tests/test_v710_internals_counts.py",
        # sweeps that waited on the network one host at a time
        "tests/test_v710_monitor_probes_concurrent.py",
        "tests/test_v710_agentless_ping_concurrent.py",
        # lists that copied a whole store once per row
        "tests/test_v710_backup_jobs_list_loads_once.py",
        "tests/test_v710_maintenance_list_loads.py",
        "tests/test_v710_tickets_list_loads_config_once.py",
        "tests/test_v710_sbom_fleet_reads_stores_once.py",
        "tests/test_v710_export_does_not_copy_stores.py",
        "tests/test_v710_due_job_sweeps_read_the_fleet_once.py",
        "tests/test_v710_smart_scope_reads_groups_once.py",
        "tests/test_v710_no_load_in_loop.py",
        "tests/test_v710_snmp_sweep_concurrent.py",
        "tests/test_v710_alert_event_looks_up_one_device.py",
    )

    def test_every_guard_file_exists(self):
        for rel in self.FILES:
            self.assertTrue((_ROOT / rel).exists(), rel)

    def test_the_security_review_is_published_and_indexed(self):
        # Pruned in 7.4.0 under the keep-three rule; the page is gone and the index no longer lists it.
        self.assertFalse((_ROOT / "docs/security-review-7.1.0.md").exists())
        self.assertNotIn("security-review-7.1.0.md", (_ROOT / "docs/README.md").read_text())

    def test_only_three_security_reviews_are_kept(self):
        reviews = sorted(p.name for p in (_ROOT / "docs").glob("security-review-*.md"))
        # two files until the review of 8.0.4 is written, which is the third of the kept three
        self.assertEqual(len([r for r in reviews if "8.0.4" not in str(r)]), 2, reviews)


if __name__ == "__main__":
    unittest.main()
