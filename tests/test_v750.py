#!/usr/bin/env python3
"""v7.5.0 "Wh0leMatters" — release pins.

The CURRENT release carries the strict version pins; older test_vXYZ.py files have theirs loosened to shape
checks. Headline: finishing what was started. A rule the code applied in most places and missed in one or two (four-eyes
approval on every command, a sign-in before a restore), data the agents send that no page used, and statements in the guides
and the interface that the code did not keep. The behaviour lives in their own test files, each guard watched failing before
it was trusted; what is here is that the release contains them.
"""

import re
import unittest
from pathlib import Path

_ROOT = Path(__file__).parent.parent

V = "7.5.0"
CODENAME = "Wh0leMatters"
PREVIOUS = "7.4.9"     # the entry under it in CHANGELOG.md


def _html():
    return (_ROOT / "server/html/index.html").read_text()


def _server_version():
    src = (_ROOT / "server/cgi-bin/api.py").read_text()
    m = re.search(r"^SERVER_VERSION = '([^']+)'", src, re.M)
    return m.group(1) if m else None


class TestVersionBumps(unittest.TestCase):
    """The strict pins moved to tests/test_v800.py. 7.5.0 carries 7.4.1 to 7.4.9. Its notes and its What's new card left the kept windows at the
    v8.0.2 bump, its README bullet and its review at the v8.0.4 bump; its CHANGELOG entry stays."""

    def test_version_doc_has_left_the_keep_three_window(self):
        """docs/v7.5.0.md went at the v8.0.2 bump. The CHANGELOG entry is the record now."""
        self.assertFalse((_ROOT / f"docs/v{V}.md").exists(), f"docs/v{V}.md should be gone")

    def test_changelog_entry_has_no_template_left(self):
        changelog = (_ROOT / "CHANGELOG.md").read_text()
        top = changelog[changelog.index(f"## v{V}"):changelog.index(f"\n## v{PREVIOUS}")]
        for stub in ("CODENAME", "YYYY-MM-DD", "One-paragraph release summary", "Headline change"):
            self.assertNotIn(stub, top, f"unfilled changelog stub: {stub}")

    def test_gen_wiki_names_a_newer_codename(self):
        p = _ROOT / "tools/gen-wiki.py"
        if not p.exists():
            self.skipTest("excluded from dist tree")
        self.assertNotIn(CODENAME, p.read_text())

    def test_its_notes_and_card_left_but_the_search_stays(self):
        vers = sorted(p.stem for p in (_ROOT / "docs").glob("v*.md") if re.fullmatch(r"v\d+\.\d+\.\d+", p.stem))
        self.assertEqual(len(vers), 3, vers)
        self.assertNotIn(f"v{V}", vers)
        html = _html()
        self.assertNotIn(V, re.findall(r"What's new \u2014 v(\d+\.\d+\.\d+)", html))
        older = html[html.index("older versions history"):]
        self.assertIn(CODENAME.lower(), older[:older.index('"')].lower(), "doc search still finds it by its codename")

    def test_no_dangling_links_to_the_dropped_docs(self):
        for dropped in ("v7.3.0.md", "v7.4.0.md", "v7.4.1.md", "v7.4.2.md", "v7.4.3.md", "v7.4.4.md", "v7.4.5.md",
                        "v7.4.6.md", "v7.4.7.md", "v7.4.8.md", "v7.5.0.md"):
            for rel in ("README.md", "docs/README.md", "docs/security.md",
                        "server/html/index.html", "docs/features.md"):
                p = _ROOT / rel
                if p.exists():
                    self.assertNotIn(dropped, p.read_text(),
                                     f"{rel} still links the deleted {dropped}")
            self.assertFalse((_ROOT / "docs" / dropped).exists(), dropped)

    def test_the_folded_version_stays_in_the_changelog_as_one(self):
        """7.4.9 never stood alone: its entry says so, and 7.5.0 says it carries it."""
        changelog = (_ROOT / "CHANGELOG.md").read_text()
        self.assertIn('## v7.4.9 \u2014 "Ch0iceMatters" \u2014 folded into v7.5.0 (no standalone release)', changelog)
        top = changelog[changelog.index(f"## v{V}"):changelog.index("\n## v7.4.9")]
        self.assertIn("everything from 7.4.1\nto 7.4.9", top)


class TestTheSecurityReviewLeftTheWindow(unittest.TestCase):
    """The review of 7.5.0 left the three kept reviews at the 8.0.4 bump. Its counts stay in CHANGELOG.md."""

    HEADLINE = "fifteen Medium issues, twenty-one Low or hardening items and three informational ones"

    def test_it_is_gone_everywhere(self):
        self.assertFalse((_ROOT / "docs/security-review-7.5.0.md").exists())
        for rel in ("README.md", "docs/README.md", "docs/security.md", "server/html/index.html"):
            self.assertNotIn("security-review-7.5.0.md", (_ROOT / rel).read_text(), rel)

    def test_the_changelog_still_counts_its_issues(self):
        changelog = (_ROOT / "CHANGELOG.md").read_text()
        section = changelog[changelog.index("## v7.5.0 \u2014 "):changelog.index("## v7.4.9 \u2014 ")]
        self.assertIn(self.HEADLINE, re.sub(r"\s+", " ", section))


class TestTheReleaseContainsItsGuards(unittest.TestCase):
    """A release pin, not a behavioural one: each file carries its own proof, watched failing before it
    was committed. This pins that they ship. The proofs of 7.4.9 are listed in tests/test_v749.py."""

    FILES = (
        "tests/test_v750_accounts_signals.py",
        "tests/test_v750_advisory_hardware.py",
        "tests/test_v750_agent_canary_channel.py",
        "tests/test_v750_agent_enroll_env.py",
        "tests/test_v750_agent_hostcfg_files.py",
        "tests/test_v750_agent_installers.py",
        "tests/test_v750_agent_listening_ports.py",
        "tests/test_v750_agent_mac_brew_owner.py",
        "tests/test_v750_agent_probes_signed.py",
        "tests/test_v750_agent_repo_secrets.py",
        "tests/test_v750_agent_scanner_local_runner.py",
        "tests/test_v750_agent_server_data.py",
        "tests/test_v750_agent_update_write.py",
        "tests/test_v750_ai_flags.py",
        "tests/test_v750_ai_local_providers.py",
        "tests/test_v750_ansible_playbooks.py",
        "tests/test_v750_backup_checks.py",
        "tests/test_v750_bughunt_lows.py",
        "tests/test_v750_bughunt_lows2.py",
        "tests/test_v750_bughunt_mediums.py",
        "tests/test_v750_canary_paths_server.py",
        "tests/test_v750_cert_files.py",
        "tests/test_v750_command_approval.py",
        "tests/test_v750_compliance_patching.py",
        "tests/test_v750_compliance_time_sync.py",
        "tests/test_v750_defender_realtime.py",
        "tests/test_v750_docker_df_alone.py",
        "tests/test_v750_encryption_security_facets.py",
        "tests/test_v750_entrypoint_links.py",
        "tests/test_v750_font_licences.py",
        "tests/test_v750_governance_gated_kinds.py",
        "tests/test_v750_image_cves.py",
        "tests/test_v750_inapp_text_matches_code.py",
        "tests/test_v750_maintenance_fixes.py",
        "tests/test_v750_mcp_reads.py",
        "tests/test_v750_openapi_methodless.py",
        "tests/test_v750_openapi_security_schemes.py",
        "tests/test_v750_password_keeps_session.py",
        "tests/test_v750_posture_alerts.py",
        "tests/test_v750_provisioning_default.py",
        "tests/test_v750_query_health_fields.py",
        "tests/test_v750_rag_hardware_inventory.py",
        "tests/test_v750_rag_zfs_docker.py",
        "tests/test_v750_reliability_unit_flapping.py",
        "tests/test_v750_repo_credentials.py",
        "tests/test_v750_report_hardware_exposure.py",
        "tests/test_v750_restore_step_up.py",
        "tests/test_v750_risk_factors.py",
        "tests/test_v750_satellite_probes.py",
        "tests/test_v750_satellite_setup.py",
        "tests/test_v750_services_watched_shape.py",
        "tests/test_v750_signal_readers.py",
        "tests/test_v750_stored_not_shown_e2e.py",
        "tests/test_v750_ui_mediums_e2e.py",
        "tests/test_v749_upgrade_mode_drawer.py",
    )

    def test_the_list_is_not_empty(self):
        self.assertGreater(len(self.FILES), 0)

    def test_every_guard_file_exists(self):
        for rel in self.FILES:
            self.assertTrue((_ROOT / rel).exists(), rel)


if __name__ == "__main__":
    unittest.main()
