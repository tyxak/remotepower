"""v6.2.2 "Pu1seMatters" — release pins.

The CURRENT release carries the strict version pins (older test_vXYZ.py files
have theirs loosened to the live version). The release's behaviour itself is
tested in the dedicated files: test_v622_modules_check.py (forced
kernel-module visibility check + condition alert), test_v622_delta_sysinfo.py
(negotiated heartbeat delta protocol), test_v622_keepalive.py (persistent
agent HTTP), test_v622_installer_upgrade.py (upgrade-in-place installer).
"""

import importlib.util
import os
import sys
import tempfile
import unittest
from pathlib import Path

_ROOT = Path(__file__).parent.parent
_CGI = _ROOT / "server" / "cgi-bin"
sys.path.insert(0, str(_CGI))
os.environ.setdefault("RP_DATA_DIR", tempfile.mkdtemp(prefix="rp-v622-"))
_spec = importlib.util.spec_from_file_location("api_v622_pins", _CGI / "api.py")
api = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api)


def _html():
    return (_ROOT / "server/html/index.html").read_text()


class TestVersionBumps(unittest.TestCase):
    # v6.2.3: loosened from the "6.2.2" literal to the live version, per the
    # convention. Strict pins for the current release live in tests/test_v623.py;
    # what stays valuable here is version-surface lockstep with SERVER_VERSION
    # plus the v6.2.2-specific history checks below.
    V = api.SERVER_VERSION


    def test_agent_versions(self):
        self.assertIn(
            f"VERSION      = '{self.V}'",
            (_ROOT / "client/remotepower-agent.py").read_text(),
        )
        for rel in ("client/remotepower-agent-win.py", "client/remotepower-agent-mac.py"):
            self.assertIn(f"VERSION = '{self.V}'", (_ROOT / rel).read_text(), rel)

    def test_agent_extensionless_in_sync(self):
        self.assertEqual(
            (_ROOT / "client/remotepower-agent.py").read_bytes(),
            (_ROOT / "client/remotepower-agent").read_bytes(),
        )

    def test_sw_and_cachebust(self):
        self.assertIn(
            f"remotepower-shell-v{self.V}", (_ROOT / "server/html/sw.js").read_text()
        )
        self.assertIn(f"?v={self.V}", _html())

    def test_no_stale_cachebust(self):
        self.assertNotIn("?v=6.2.1", _html())

    def test_readme_and_changelog(self):
        self.assertIn(f"version-{self.V}-blue", (_ROOT / "README.md").read_text())
        # Content-bounded, not a fixed [:2000] prefix: the "Unreleased
        # (test)" section above the newest release grows with every
        # entry, so a character count silently stops covering the very
        # header it checks for (it did, at 21 call sites at once).
        _cl = (_ROOT / "CHANGELOG.md").read_text()
        self.assertTrue(
            _cl[_cl.index("\n## v"):].startswith(f"\n## v{self.V}"),
            "CHANGELOG.md's newest released entry is not this version")

    def test_version_doc_exists(self):
        self.assertTrue((_ROOT / f"docs/v{self.V}.md").exists())

    def test_doc_set_keeps_three_versions(self):
        vdocs = sorted(p.name for p in (_ROOT / "docs").glob("v[0-9]*.md"))
        self.assertEqual(len(vdocs), 3, f"expected exactly 3 version docs, got {vdocs}")

    def test_whats_new_card_present(self):
        self.assertIn(f"What's new — v{self.V}", _html())

    def test_whats_new_cards_capped_at_three(self):
        self.assertEqual(_html().count("What's new — v"), 3)

    def test_whats_new_card_is_doc_searchable(self):
        """The data-keywords attribute embeds the codename as a lowercase search
        term — the surface a visible-text rename always misses."""
        html = _html()
        if "What's new — v6.2.2" not in html:
            # v6.3.1: the in-app cards keep only the last 3 releases — this
            # card rotated out; the durable history lives in CHANGELOG.md.
            self.skipTest("v6.2.2 What's-new card rotated out (keep-3)")
        i = html.index("What's new — v6.2.2")
        card = html[max(0, i - 1600):i]
        self.assertIn("pu1sematters", card)

    def test_changelog_header(self):
        # v6.2.3: loosened from the [:400] head window (newer releases sit above
        # this one now) — the v6.2.2 entry itself must remain.
        self.assertIn('## v6.2.2 — "Pu1seMatters"',
                      (_ROOT / "CHANGELOG.md").read_text())

    def test_readme_recent_releases_capped_at_five(self):
        readme = (_ROOT / "README.md").read_text()
        block = readme[readme.index("### Recent releases"):]
        block = block[: block.index("Full history")]
        bullets = [ln for ln in block.splitlines() if ln.startswith("- **v")]
        self.assertLessEqual(len(bullets), 5, "README 'Recent releases' caps at 5")
        # v6.2.3: codename dropped from the pin (the live top release owns it).
        self.assertTrue(bullets[0].startswith(f'- **v{self.V} "'))


class TestBackendIndexParity(unittest.TestCase):
    """v6.2.2 metric-prune index: `DELETE … WHERE ts <` needs a bare-ts index;
    the composite (device, ts) can't serve it. BOTH backends must carry it or
    the retention sweep full-scans on one of them."""

    def test_both_backends_define_the_ts_index(self):
        for rel in ("server/cgi-bin/storage.py", "server/cgi-bin/storage_pg.py"):
            src = (_ROOT / rel).read_text()
            self.assertIn("idx_metric_samples_ts", src, rel)

    def test_pg_schema_ddl_is_advisory_locked(self):
        """`CREATE … IF NOT EXISTS` is not race-free in Postgres: after a
        deploy restart every fresh process runs the DDL at once, and a release
        that adds a NEW object makes one of them lose with a pg_class
        UniqueViolation (fired live on the first v6.2.2 deploy). The DDL must
        be serialized under an advisory lock, released even on failure."""
        # 8.0.2: the lock is transaction-scoped (pg_advisory_xact_lock inside one explicit transaction), because a session lock and its unlock can reach two server
        # connections through PgBouncer in transaction mode; the intent of this pin is unchanged (taken before the DDL, gone after it, gone when the DDL raises).
        # tests/test_v802_correct_pg_pooler.py drives the statements.
        src = (_ROOT / "server/cgi-bin/storage_pg.py").read_text()
        i = src.index("def _ensure_schema(")
        body = src[i:src.index("def _ensure_schema_ddl(")]
        self.assertIn("pg_advisory_xact_lock", body)
        begin = body.index('conn.execute("BEGIN")')
        lock = body.index("\"SELECT pg_advisory_xact_lock")
        ddl = body.index("_ensure_schema_ddl(conn)")
        commit = body.index('conn.execute("COMMIT")')
        self.assertLess(begin, lock, "the lock is taken inside the transaction")
        self.assertLess(lock, ddl, "lock must be taken BEFORE the DDL")
        self.assertLess(ddl, commit, "the transaction (and with it the lock) ends after the DDL")
        self.assertIn('conn.execute("ROLLBACK")', body, "the lock must go even when DDL raises")
        self.assertNotIn("\"SELECT pg_advisory_unlock", body, "a session unlock can reach another server connection")


class TestBackupSkipsUnreadable(unittest.TestCase):
    """One unreadable file must not abort the whole DR backup (live case: a
    host running BOTH server and agent shares /var/lib/remotepower, and the
    agent's root-owned 0600 state files are unreadable to the server — the
    daily backup then failed and retried on every sweep, forever)."""

    def test_unreadable_file_does_not_abort_the_backup(self):
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            self.skipTest("root reads mode-0 files — scenario not reproducible")
        bdir = tempfile.mkdtemp(prefix="rp-bk-")
        cfg = api.load(api.CONFIG_FILE) or {}
        # v6.4.3: restore whatever was there. CONFIG_FILE is shared across every
        # test module in the process, and leaving `backup.path` pointing at this
        # scratch dir silently redirected a LATER module's backup — its own
        # assertion then globbed the default directory, found nothing, and
        # failed with `max() arg is empty` in a file that had nothing to do with
        # this one. Order-dependent, so it appeared and vanished with the
        # selection. (CLAUDE.md's shared-store class.)
        _prev = cfg.get("backup")
        def _restore():
            c = api.load(api.CONFIG_FILE) or {}
            if _prev is None:
                c.pop("backup", None)
            else:
                c["backup"] = _prev
            api.save(api.CONFIG_FILE, c)
        self.addCleanup(_restore)
        cfg["backup"] = {"enabled": True, "path": bdir}
        api.save(api.CONFIG_FILE, cfg)
        bad = api.DATA_DIR / "secrets_scan_last"
        bad.write_text("1752570000")
        os.chmod(bad, 0)
        try:
            res = api._run_data_backup(triggered_by="manual")
        finally:
            os.chmod(bad, 0o600)
            bad.unlink()
        self.assertTrue(res.get("ok"), res)
        self.assertGreaterEqual(res.get("skipped_unreadable", 0), 1,
                                "the skipped file must be reported, not hidden")
        import glob
        self.assertTrue(glob.glob(os.path.join(bdir, "remotepower_data_*.tar.gz")),
                        "the archive itself must still have been written")


class TestLazyModuleLockstep(unittest.TestCase):
    """A module listed BOTH in index.html's <script> tags and app.js's
    _LAZY_PAGE_MODULES would load twice (double event listeners — the v3.3.0
    freeze-bug class); a module in NEITHER is dead code nobody can reach."""

    def _lazy_set(self):
        """Every module the app can load on demand.

        TWO registries, not one. `_LAZY_PAGE_MODULES` is keyed by page, but a
        module whose entry point is not a page — the product map, opened from a
        sidebar button reachable everywhere — has no page key and lives in
        `_LAZY_NON_PAGE_MODULES` instead. Reading only the first would report it
        as unreachable, which is what happened when it was added.
        """
        import re
        js = (_ROOT / "server/html/static/js/app.js").read_text()
        block = js[js.index("_LAZY_PAGE_MODULES = {"):]
        block = block[:block.index("};")]
        out = set(re.findall(r"'([a-z0-9-]+\.js)'", block))
        if "_LAZY_NON_PAGE_MODULES = [" in js:
            nb = js[js.index("_LAZY_NON_PAGE_MODULES = ["):]
            out |= set(re.findall(r"'([a-z0-9-]+\.js)'", nb[:nb.index("];")]))
        return out

    def test_lazy_modules_not_also_boot_loaded(self):
        html = _html()
        for f in self._lazy_set():
            self.assertNotIn(f"static/js/{f}?", html,
                             f"{f} is lazy AND boot-loaded — it would load twice")

    def test_every_module_file_is_reachable(self):
        html = _html()
        lazy = self._lazy_set()
        jsdir = _ROOT / "server/html/static/js"
        # Files serving other standalone pages, not index.html.
        other_pages = {"fleet-query.js", "portal.js", "report.js", "status.js",
                       "swagger-init.js"}
        for f in sorted(p.name for p in jsdir.glob("app-*.js")) + ["wg-access.js"]:
            if f in other_pages:
                continue
            reachable = (f"static/js/{f}?" in html) or (f in lazy)
            self.assertTrue(reachable, f"{f} is neither boot-loaded nor lazy-mapped")


if __name__ == "__main__":
    unittest.main()
