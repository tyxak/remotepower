# RemotePower developer Makefile.
# Convenience targets for tests, formatting, and the lint pipeline.
# Nothing here is required for a deployment — install-server.sh handles
# everything the running server needs.

.PHONY: help test test-fast test-sqlite test-both test-pg test-all format lint typecheck bandit bandit-baseline codeql check pre-release ci-parity clean install-dev dist release version scan-demo

PY      ?= python3
PIP     ?= pip3
# Lint/format scope: the modules that are explicitly maintained under
# black + isort + strict mypy. The bulk of api.py predates the formatter
# pass and reformatting it in one go would produce an unreviewable diff;
# expanding the scope is a deliberate, separate effort.
# v4.3.0: every NEW module gets added here at creation. The legacy monolith
# files (api.py, app.js-era tests) stay out — reformatting them is an
# unreviewable diff for zero behavior change.
LINT_SRC := server/cgi-bin/safe_opener.py \
	server/cgi-bin/sweep_lanes.py \
	server/cgi-bin/cmdb_vault.py \
            server/cgi-bin/openapi_spec.py \
            server/cgi-bin/integrations.py \
            server/cgi-bin/hypervisor.py \
            server/cgi-bin/dns_control.py \
            server/cgi-bin/filebackup.py \
            server/cgi-bin/dns_resolve.py \
            server/cgi-bin/resolver_health.py \
            server/cgi-bin/backup_crypto.py \
            server/cgi-bin/wg_access.py \
            server/cgi-bin/billing.py \
            server/cgi-bin/notify.py \
            server/cgi-bin/checks.py \
            server/cgi-bin/posture_signals.py \
            server/cgi-bin/drive_temp.py \
            server/cgi-bin/exposure_scope.py \
            server/cgi-bin/upgrade_mode.py \
            server/cgi-bin/store_shapes.py \
            server/cgi-bin/peer_direction.py \
            server/cgi-bin/thermal_sensors.py \
            server/cgi-bin/disk_mounts.py \
            server/cgi-bin/cve_fixes.py \
            server/cgi-bin/pkg_versions.py \
            server/cgi-bin/software_inventory.py \
            server/cgi-bin/windows_host.py \
            server/cgi-bin/problems.py \
            server/cgi-bin/threat_evidence.py \
            server/cgi-bin/edge_evidence.py \
            server/cgi-bin/edge_blocklist.py \
            server/cgi-bin/textfmt.py \
            server/cgi-bin/nagios_result.py \
            server/cgi-bin/bizsvc.py \
            server/cgi-bin/patch_plan.py \
            server/cgi-bin/zfs_stats.py \
            server/cgi-bin/container_audit.py \
            server/cgi-bin/repo_inventory.py \
            server/cgi-bin/s3_client.py \
            server/cgi-bin/time_periods.py \
            server/cgi-bin/app_catalog.py \
            server/cgi-bin/image_autoupdate.py \
            server/cgi-bin/protocol_probes.py \
            server/cgi-bin/mcp_http.py \
            server/cgi-bin/traffic.py \
            server/cgi-bin/detections.py \
            server/cgi-bin/news_watch.py \
            server/cgi-bin/winapp_cve.py \
            server/cgi-bin/report_formats.py server/cgi-bin/browser_extensions.py server/cgi-bin/service_restarts.py server/cgi-bin/sql_server.py server/cgi-bin/bios_info.py server/cgi-bin/console_cwd.py server/cgi-bin/installer_file.py server/cgi-bin/explorer_rows.py \
            server/cgi-bin/win_events.py \
            server/cgi-bin/persistence.py \
            server/cgi-bin/host_purge.py \
            server/cgi-bin/secret_mask.py \
            server/cgi-bin/ssh_authkeys.py \
            server/cgi-bin/lifecycle_events.py \
            tests/test_v190.py \
            tests/test_v1100.py \
            tests/test_wsgi_entrypoint.py \
            tests/test_enterprise_defaults.py
TYPECHECK_SRC := server/cgi-bin/safe_opener.py \
	server/cgi-bin/sweep_lanes.py \
	server/cgi-bin/cmdb_vault.py \
                 server/cgi-bin/openapi_spec.py \
                 server/cgi-bin/integrations.py \
                 server/cgi-bin/hypervisor.py \
                 server/cgi-bin/dns_control.py \
                 server/cgi-bin/filebackup.py \
                 server/cgi-bin/dmarc_monitor.py \
                 server/cgi-bin/ip_reputation.py \
                 server/cgi-bin/dns_resolve.py \
                 server/cgi-bin/resolver_health.py \
                 server/cgi-bin/backup_crypto.py \
                 server/cgi-bin/wg_access.py \
                 server/cgi-bin/billing.py \
                 server/cgi-bin/notify.py \
                 server/cgi-bin/checks.py \
                 server/cgi-bin/posture_signals.py \
                 server/cgi-bin/drive_temp.py \
                 server/cgi-bin/exposure_scope.py \
                 server/cgi-bin/upgrade_mode.py \
                 server/cgi-bin/store_shapes.py \
                 server/cgi-bin/peer_direction.py \
                 server/cgi-bin/thermal_sensors.py \
                 server/cgi-bin/disk_mounts.py \
                 server/cgi-bin/cve_fixes.py \
                 server/cgi-bin/pkg_versions.py \
                 server/cgi-bin/software_inventory.py \
                 server/cgi-bin/windows_host.py \
                 server/cgi-bin/problems.py \
                 server/cgi-bin/logsig.py \
                 server/cgi-bin/threat_evidence.py \
                 server/cgi-bin/edge_evidence.py \
                 server/cgi-bin/edge_blocklist.py \
                 server/cgi-bin/textfmt.py \
                 server/cgi-bin/nagios_result.py \
                 server/cgi-bin/bizsvc.py \
                 server/cgi-bin/patch_plan.py \
                 server/cgi-bin/zfs_stats.py \
                 server/cgi-bin/container_audit.py \
                 server/cgi-bin/repo_inventory.py \
                 server/cgi-bin/s3_client.py \
                 server/cgi-bin/time_periods.py \
                 server/cgi-bin/app_catalog.py \
                 server/cgi-bin/image_autoupdate.py \
                 server/cgi-bin/protocol_probes.py \
                 server/cgi-bin/mcp_http.py \
                 server/cgi-bin/traffic.py \
                 server/cgi-bin/detections.py \
                 server/cgi-bin/news_watch.py \
                 server/cgi-bin/winapp_cve.py \
                 server/cgi-bin/report_formats.py server/cgi-bin/browser_extensions.py server/cgi-bin/service_restarts.py server/cgi-bin/sql_server.py server/cgi-bin/bios_info.py server/cgi-bin/console_cwd.py server/cgi-bin/installer_file.py server/cgi-bin/explorer_rows.py \
                 server/cgi-bin/win_events.py \
                 server/cgi-bin/persistence.py \
                 server/cgi-bin/host_purge.py \
                 server/cgi-bin/secret_mask.py \
                 server/cgi-bin/ssh_authkeys.py \
                 server/cgi-bin/lifecycle_events.py \
                 server/cgi-bin/importers.py
PIP_FLAGS ?= --break-system-packages

# v2.1.0: extract the canonical version from api.py so `make dist` and the
# release tarball name stay in sync with the running code. Single source
# of truth means nobody has to remember to bump it in two places.
VERSION := $(shell awk -F"'" '/^SERVER_VERSION/ {print $$2; exit}' \
                   server/cgi-bin/api.py)
DIST_NAME := remotepower-$(VERSION)
DIST_DIR  := dist

# GPG key the release tarball is detach-signed with (`make release`). Defaults
# to the key git already uses for signed tags/commits, so the tarball signature
# and the signed git tag come from the same identity. Override:
#   make release SIGN_KEY=<keyid>
SIGN_KEY  ?= $(shell git config --get user.signingkey)

help:
	@echo "RemotePower dev targets"
	@echo ""
	@echo " Iterate"
	@echo "  make test-fast   - whole suite via xdist (~2m, e2e excluded) — for iterating"
	@echo "  make test        - full suite, JSON backend, serial (what CI runs)"
	@echo "  make test-sqlite - full suite, SQLite backend"
	@echo "  make test-both   - JSON + SQLite (background them instead to halve wall-clock)"
	@echo "  make test-pg     - the THIRD backend; no-ops without a DSN and says so"
	@echo "  make test-all    - all three backends"
	@echo "  make e2e         - Playwright browser suite only"
	@echo "  make test-import-isolation - import AND run each test module alone (~10m)"
	@echo ""
	@echo " Check"
	@echo "  make lint        - format + isort + mypy + the F821 undefined-name gate"
	@echo "  make typecheck   - mypy only"
	@echo "  make format      - black + isort over the lint baseline"
	@echo "  make check       - test-both + lint (the everyday gate)"
	@echo "  make bandit      - bandit against the committed baseline (expect 0 new)"
	@echo "  make codeql      - local CodeQL, honouring .github/codeql/codeql-config.yml"
	@echo "  make bandit-baseline - regenerate the bandit baseline (after triaging)"
	@echo "  make ci-parity   - reproduce prod CI exactly (Python 3.14, ci.yml dep list)"
	@echo ""
	@echo " Release"
	@echo "  make pre-release - THE PRE-TAG GATE. check + test-pg + dist + ci-parity +"
	@echo "                     CodeQL, and writes the .pre-release-ok push stamp the"
	@echo "                     pre-push hook requires for a production push."
	@echo "  make dist        - build dist/$(DIST_NAME).tar.gz and run the suite against it"
	@echo "  make release     - dist + a detached GPG signature, and print the gh line"
	@echo "  make bump        - version-bump helper"
	@echo "  make sbom-self   - CycloneDX SBOM for this tree"
	@echo "  make version     - print the current version ($(VERSION))"
	@echo ""
	@echo " Other"
	@echo "  make tls-selfsigned HOST=rp.internal [NGINX=1] - self-signed CA + leaf (prefer a real cert)"
	@echo "  make tls-renew   - re-issue the server leaf from the existing CA (clients unaffected)"
	@echo "  make install-dev - install the dev toolchain locally"
	@echo "  make scan-demo   - drive a security scan to completion (needs a running server)"
	@echo "  make postman / make sdk - export the API collection / client SDK"
	@echo "  make clean       - drop __pycache__ trees + dist/"

version:
	@echo $(VERSION)

# v4.2.0 (B5): drive a security scan end-to-end against a RUNNING server (e.g.
# the docker compose stack) — logs in, mints a scanner satellite, queues a scan,
# fake-claims it and posts findings, so you watch it reach `done`. Override the
# target with RP_URL / RP_USER / RP_PASS (defaults: http://localhost:8085,
# admin, changeme).
scan-demo:
	@echo "==> Security-scan demo against $${RP_URL:-http://localhost:8085} (server must be up)"
	$(PY) tools/scan-demo.py

# Pinned versions (see [tool.remotepower-dev-deps] in pyproject.toml): an
# unpinned `black` drifts with every release and starts flagging files the
# previous version formatted — which is exactly how `make lint` silently
# broke between v4.2.0 and v4.3.0.
install-dev:
	$(PIP) install $(PIP_FLAGS) 'black==26.12.0' 'isort==9.0.2' 'mypy==2.4.1' 'ruff==0.17.7'

test:
	$(PY) -m unittest discover -s tests -v

# v6.0.1: FAST pre-flight — the whole suite in parallel across CPU cores (xdist),
# ~5-6x quicker than `make test`. NOT the authoritative gate: a handful of tests
# share process-global state (RP_DATA_DIR / module singletons) and can throw
# FALSE failures under parallelism (they pass serially). Use it to catch failures
# fast while iterating, then confirm green with `make test` / `make check` before
# pushing. `--dist loadfile` keeps each file's tests on one worker (fewer false
# failures than the default). Needs: pip install --break-system-packages pytest pytest-xdist
# e2e files need a booted stack + a launchable Chromium, so they are excluded
# here (they still run in `make test` / `make check`). GLOBBED, not hand-listed:
# the old hardcoded pair went stale the moment v6.3.0/v6.4.0 added three more
# e2e files, so `make test-fast` exited non-zero on EVERY run (Chromium launch
# errors) — which quietly trains you to ignore a red fast suite, exactly the
# signal CLAUDE.md says to trust. A new tests/*e2e*.py is now excluded for free.
E2E_TESTS := $(wildcard tests/*e2e*.py)
test-fast:
	$(PY) -m pytest tests -q -p no:cacheprovider -n auto --dist loadfile \
	  $(addprefix --ignore=,$(filter-out tests/e2e_harness.py,$(E2E_TESTS))) \
	  --ignore=tests/test_a11y_axe.py

# v7.0.0: the AUTHORITY for "can every test module be run on its own?".
# `unittest discover -s tests` puts tests/ on sys.path for free, so a module
# importing a sibling (browser_required, clientjs, srcpin, apisrc, a shared
# fixture module) works in the suite and fails under
# `python3 -m unittest tests.<name>` — the command you type while iterating on
# one file. 25 modules were in that state.
#
# Each module needs its OWN interpreter: import them all in one process and the
# first module that fixes sys.path fixes it for every later one, which is the
# exact mechanism under test. ~2.5 min, so it is a target rather than a gate;
# tests/test_modules_import_alone.py holds the cheap subset (modules that never
# touch sys.path at all) at 3.6s and runs every time.
test-import-isolation:
	@echo "Importing every test module in its own interpreter ..."
	@ls tests/test_*.py | sed 's|tests/|tests.|; s|\.py$$||' \
	  | xargs -P 8 -I{} $(PY) -c 'import importlib,os,sys;sys.path.insert(0,os.getcwd());\
importlib.import_module("{}")' 2>&1 | grep -v '^$$' || true
	@echo "OK — every module imports alone (no output above means clean)."
	@echo
	@echo "RUNNING every test module in its own interpreter (~10 min) ..."
	@# The import pass above cannot see a sibling import written INSIDE a test
	@# method — the module loads fine and the method fails when it runs. Four
	@# modules were in that state. Only running them finds it, which is why this
	@# is a target and not a gate.
	@# v7.0.0: writes failures to a marker file and FAILS the target if any
	@# appeared. It used to print "OK — every module also RUNS alone" straight
	@# after listing 27 broken modules, which is the report-success-while-
	@# measuring-nothing shape this repo keeps finding, in the tool built to
	@# find it.
	@rm -f /tmp/rp-iso-fails
	@ls tests/test_*.py | sed 's|tests/|tests.|; s|\.py$$||' \
	  | xargs -P 8 -I{} sh -c '$(PY) -m unittest {} >/tmp/rp-iso-$$$$.log 2>&1 || \
	    { echo "=== {}" | tee -a /tmp/rp-iso-fails; \
	      grep -E "^(FAIL|ERROR):" /tmp/rp-iso-$$$$.log | head -3; }; \
	    rm -f /tmp/rp-iso-$$$$.log'
	@if [ -s /tmp/rp-iso-fails ]; then \
	  echo; echo "FAILED — $$(grep -c '^===' /tmp/rp-iso-fails) module(s) do not run alone."; \
	  rm -f /tmp/rp-iso-fails; exit 1; \
	else echo "OK — every module also RUNS alone."; fi

# v4.3.0: automate the mechanical version-bump steps (CLAUDE.md checklist).
# Usage: make bump VERSION=4.4.0  (add DRY=1 for a dry run)
bump:
	$(PY) tools/bump_version.py $(VERSION) $(if $(DRY),--dry-run,)

# v4.5.0 "TrustMatters": generate a self-signed CA + server leaf for instances
# that can't use a real (Let's Encrypt) cert. Agents trust the CA via
# RP_CA_BUNDLE; renew the leaf without touching clients. PREFER A REAL CERT —
# see docs/tls-selfsigned.md. Usage: make tls-selfsigned HOST=rp.internal
tls-selfsigned:
	@test -n "$(HOST)" || { echo "usage: make tls-selfsigned HOST=<dns-or-ip> [NGINX=1]"; exit 1; }
	sudo bash tools/gen-ca.sh --host $(HOST) $(if $(NGINX),--nginx --reload,)

# Re-issue ONLY the server leaf from the existing CA (clients keep trust).
tls-renew:
	sudo bash tools/gen-ca.sh --renew $(if $(NGINX),--reload,)

# v4.3.0: browser smoke suite (Playwright + Chromium). Self-skips when
# playwright (or gunicorn — the app server, a hard dependency since v6.1.0)
# isn't installed: pip install playwright gunicorn && python -m playwright
# install chromium. Boots the real stack (static + gunicorn+wsgi.py) headless.
# v6.1.1 (#63): test_a11y_axe (axe-core accessibility checks) also self-skips
# without axe-core-python -- pip install axe-core-python to include it.
# v7.0.2: and it HAD been skipping here, for the whole life of the file -- the
# package was never installed on this box, the class-level skipUnless fired
# before RP_BROWSER_REQUIRE could be consulted (that check lives in
# setUpClass, which a class skip never reaches), and 234 accessibility subtests
# reported OK while running nothing. The flag now folds into the class
# condition, so `make pre-release` fails on a missing PACKAGE the same way it
# already failed on a missing browser.
e2e:
	cd tests && $(PY) -m unittest test_v430_e2e test_a11y_axe -v

# v3.12.0: run the full suite against the SQLite storage backend. The flat-JSON
# storage-internals tests (flock/.bak/.tmp) are skipped via @skip_under_sqlite;
# everything else must pass on both backends. `test-both` is the CI gate.
test-sqlite:
	RP_STORAGE_BACKEND=sqlite $(PY) -m unittest discover -s tests -v

test-both: test test-sqlite

# v3.14.0 (#1): Postgres backend integration tests. They self-skip unless a DSN
# is provided (RP_PG_TEST_DSN env or ~/.rp_pg_test_dsn) and psycopg is installed,
# so this is safe to run anywhere — it just no-ops without a target database.
#
# That self-skip is why this target sat outside every gate for three years while
# Postgres was the enterprise DEFAULT backend, and why storage_pg.py documents
# three parity bugs that shipped. CI now runs it for real against a service
# container with RP_PG_REQUIRE=1 (see .github/workflows/ci.yml). Locally it still
# no-ops without a DSN — so it says so out loud rather than printing "OK" and
# letting you believe Postgres was covered.
# The notice below keys on whether tests actually RAN, not on whether a DSN is
# configured. The first version of it checked for a DSN — and this box HAS one,
# pointing at a port with nothing listening, so every run skipped all 28 tests
# while the notice stayed silent and `make test-pg` printed OK. A configured
# but dead DSN is the worst of the three states: it looks like coverage.
#
# PG_STRICT=1 turns that skip into a FAILURE, and pre-release sets it. A prod
# gate reporting green while the enterprise-DEFAULT backend was never exercised
# is the exact false-green this release exists to remove — and it would be a
# poor joke to reintroduce it in the gate that ships the fix.
test-pg:
	@LOG=$$(mktemp /tmp/rp-testpg-XXXXXX.log); \
	 RPD=$$(mktemp -d /tmp/rp-testpg-data-XXXXXX); \
	 RP_DATA_DIR=$$RPD $(PY) -m unittest tests.test_pg -v > $$LOG 2>&1; ec=$$?; \
	 rm -rf "$$RPD"; \
	 tot=$$(grep -oE '^Ran [0-9]+' $$LOG | awk '{print $$2}'); \
	 skipped=$$(grep -cE "no Postgres DSN|DSN configured but unreachable" $$LOG || true); \
	 ran=$$(grep -cE '\.\.\. ok$$' $$LOG || true); \
	 tail -3 $$LOG; \
	 dead=$$(grep -cE "DSN configured but unreachable" $$LOG || true); \
	 if [ "$$skipped" -gt 0 ]; then \
	   echo ""; \
	   echo "⚠  ─────────────────────────────────────────────────────────────"; \
	   echo "⚠  test-pg: $$skipped of $${tot:-?} tests SKIPPED — the database-backed"; \
	   echo "⚠  ones did not run, so Postgres was NOT exercised. (A handful of"; \
	   echo "⚠  source-level checks in the same file DO run without a server,"; \
	   echo "⚠  which is why the suite still prints OK.)"; \
	   echo "⚠  The enterprise-default backend has no coverage from this run."; \
	   echo "⚠  Point RP_PG_TEST_DSN at a THROWAWAY database (the tests"; \
	   echo "⚠  TRUNCATE tables), or accept CI as the only place it runs."; \
	   echo "⚠  ─────────────────────────────────────────────────────────────"; \
	   if [ -n "$(PG_STRICT)" ] && [ "$$dead" -gt 0 ]; then \
	     echo "✗ PG_STRICT=1 and the configured DSN is UNREACHABLE."; \
	     echo "   This is the state that lies: it looks like coverage and is not."; \
	     echo "   Start that database, or unset RP_PG_TEST_DSN / remove"; \
	     echo "   ~/.rp_pg_test_dsn so the absence is at least honest."; \
	     rm -f $$LOG; exit 1; \
	   fi; \
	   if [ -n "$(PG_STRICT)" ] && [ -z "$$RP_PG_CI_ONLY" ]; then \
	     echo "✗ PG_STRICT=1 — no Postgres was available, so this gate did not"; \
	     echo "   exercise the enterprise-DEFAULT backend."; \
	     echo ""; \
	     echo "   Either point RP_PG_TEST_DSN at a throwaway database, or say"; \
	     echo "   explicitly that you are relying on CI for it:"; \
	     echo ""; \
	     echo "       RP_PG_CI_ONLY=1 make pre-release"; \
	     echo ""; \
	     echo "   CI runs this suite for real against a postgres:16 service with"; \
	     echo "   RP_PG_REQUIRE=1 on every release push, so deferring is a"; \
	     echo "   legitimate choice — it just has to be a CHOICE. A gate that"; \
	     echo "   cannot pass gets bypassed with --no-verify, which skips every"; \
	     echo "   OTHER sub-gate too; that is a worse outcome than this notice."; \
	     rm -f $$LOG; exit 1; \
	   fi; \
	   if [ -n "$(PG_STRICT)" ]; then \
	     echo "→ RP_PG_CI_ONLY=1 set: Postgres coverage DEFERRED TO CI for this"; \
	     echo "  release. CI must be green on the release push before the tag is"; \
	     echo "  trusted."; \
	   fi; \
	 else \
	   echo "✓ test-pg: all $${tot:-?} tests ran against a real Postgres ($$ran ok)."; \
	 fi; \
	 rm -f $$LOG; exit $$ec

# Full matrix: JSON + SQLite + (when a DSN is configured) Postgres.
test-all: test-both test-pg

format:
	$(PY) -m isort $(LINT_SRC)
	$(PY) -m black $(LINT_SRC)

# pyflakes (F) and the syntax/IO errors (E9) over ALL shipped server + agent +
# sidecar Python and the tests — not just the black/mypy baseline. F821 is the
# detector CLAUDE.md names for its
# first false-green class (a source-TEXT test proves a line EXISTS, never that
# the name in it RESOLVES: the agent's `apply_host_config` shipped with an
# undefined `_re` that killed the whole apply while every substring assertion
# passed). It worked on the agent and was DEAD on the server — api.py returned
# 238 hits, all false positives from the 30 runtime-bound *_handlers.py modules,
# so a genuine typo there was invisible in the noise.
#
# Since 7.4.0 the whole F family runs, not F821 alone: a repeated dict key and a
# test class defined twice (the first never runs) were both found by it, along
# with a hundred unused names. Correctness only: no style rules (E, W), no
# complexity, no naming.
#
# TWO passes, because ruff's `builtins` is a GLOBAL setting and not per-file:
# api.py gets the generated 513-name exemption; every other file gets none, so
# the check stays sharp everywhere else. Regenerate after a carve:
#     python3 tools/gen_ruff_builtins.py
# (tests/test_ruff_f821_gate.py fails if the committed list goes stale.)
# tests/ is in scope on purpose: a test is the EASIEST place for an undefined
# name to hide, because a typo'd helper in a branch that rarely runs never gets
# executed. This very change introduced one (a py_function call with no import)
# and F821 named it instantly.
# ruff only picks up *.py when handed a DIRECTORY, so the extensionless Python
# programs are named one by one -- ruff lints a file it is given by name
# whatever its extension. client/remotepower-agent is left out on purpose: it is
# byte-identical to client/remotepower-agent.py (test_agent_extensionless_
# matches_py enforces that), so linting it twice only costs time.
RUFF_SRC := server/cgi-bin client server/flow server/syslog server/push server/sshgw \
                 server/kmip tools mcp tests packaging server/webterm \
                 packaging/remotepower-wg-apply server/remotepower-passwd \
                 server/cgi-bin/remotepower-tls-check

lint:
	$(PY) -m isort --check-only $(LINT_SRC)
	$(PY) -m black --check $(LINT_SRC)
	$(PY) -m mypy $(TYPECHECK_SRC)
	$(PY) -m ruff check --select F,E9 \
	  --config tools/ruff-api-builtins.toml server/cgi-bin/api.py
	$(PY) -m ruff check --select F,E9 $(RUFF_SRC) \
	  --exclude server/cgi-bin/api.py

typecheck:
	$(PY) -m mypy $(TYPECHECK_SRC)

# v5.4.1 (C7): CycloneDX SBOM of the SERVER's OWN Python supply chain (distinct
# from the FLEET SBOM at /api/sbom). Documents the control plane for supply-chain
# transparency / SLSA. Stdlib-only generator, runs anywhere.
sbom-self:
	@mkdir -p $(DIST_DIR)
	$(PY) tools/gen-self-sbom.py $(VERSION) > $(DIST_DIR)/remotepower-server-$(VERSION).sbom.json
	@echo "wrote $(DIST_DIR)/remotepower-server-$(VERSION).sbom.json"

# v5.4.1 (E5): Postman v2.1 collection generated from the (route-table-driven,
# fully-covering) OpenAPI spec. Import into Postman/Insomnia/Bruno.
postman:
	@mkdir -p $(DIST_DIR)
	$(PY) tools/gen-postman.py > $(DIST_DIR)/remotepower.postman_collection.json
	@echo "wrote $(DIST_DIR)/remotepower.postman_collection.json"

# v6.1.1 (#43): typed Python client, generated from the same route-table-driven
# OpenAPI spec the Postman collection above uses -- codegen only, no hand-written
# client code (same risk class as `make postman`). Needs the optional
# `openapi-python-client` tool (pip install --break-system-packages
# openapi-python-client); not a runtime dependency of the server or agent, so
# it's not in packaging/requirements-server.txt. Output is regenerated fresh
# each run (--overwrite), same as the Postman collection -- not committed.
sdk:
	@command -v openapi-python-client >/dev/null || \
		{ echo "openapi-python-client not found -- pip install --break-system-packages openapi-python-client"; exit 1; }
	@mkdir -p $(DIST_DIR)
	$(PY) tools/gen-openapi-json.py > $(DIST_DIR)/openapi.json
	openapi-python-client generate --path $(DIST_DIR)/openapi.json \
		--output-path $(DIST_DIR)/sdk-python --overwrite
	@echo "wrote $(DIST_DIR)/sdk-python (Python client, regenerate anytime with 'make sdk')"

# Fast SAST proxy for GitHub Code Scanning: bandit at medium+ severity AND
# confidence over the shipped server + agent Python. The codebase has a large
# INTENTIONAL sink surface (a fleet manager runs subprocesses / opens URLs), so
# this runs against a committed baseline (tools/bandit-baseline.json) and only
# fails on NEW findings — the "did I just add something" pre-push smoke. NOT a
# CodeQL substitute (see `make codeql` for the faithful run). Regenerate the
# baseline after an intentional, triaged change:
#   make bandit-baseline
# The sidecar daemons were missing here until v6.4.1, which meant the four
# processes that ACCEPT NETWORK TRAFFIC from untrusted devices (syslog, flow,
# KMIP) or hold a shared secret (push) were the only shipped Python NOT
# scanned. Exactly backwards. They are single-file, stdlib-only, and cheap to
# scan — keep them in scope.
BANDIT_SRC := server/cgi-bin client/remotepower-agent.py \
              client/remotepower-agent-win.py client/remotepower-agent-mac.py \
              server/kmip server/syslog server/flow server/push server/sshgw
# NOTE: tools/bandit-baseline.json is NOT a duplicate of .bandit-baseline.json.
# This one is the MEDIUM+severity/confidence gate (-ll -ii, small file); the root
# .bandit-baseline.json is the FULL unfiltered triage baseline used by the
# CLAUDE.md hand-run. Both must pass; consolidating them would lose the
# distinction. Verified 2026-07-28: both clean, 0 new findings.
bandit:
	$(PY) -m bandit -ll -ii -b tools/bandit-baseline.json -r $(BANDIT_SRC)

bandit-baseline:
	$(PY) -m bandit -ll -ii -r $(BANDIT_SRC) -f json -o tools/bandit-baseline.json -q || true
	@echo "wrote tools/bandit-baseline.json"

# Faithful local reproduction of GitHub's "CodeQL default setup" code scanning
# (python + javascript, the default code-scanning query suite). First run
# downloads the CodeQL bundle into .codeql-cache/ (gitignored). Run this before a
# release push to see exactly what GitHub Code Scanning would flag.
codeql:
	tools/codeql-local.sh

check: test-both lint

# ── The PRE-PROD gate — run this BEFORE every prod tag/upload ────────────────
# `make check` alone has FOUR blind spots that each shipped a broken prod
# release (v6.2.0): a test that reads a dist-excluded file passes in the source
# tree but errors in the tarball; CodeQL default setup on prod ignores the
# config and fires FP rules local never shows; prod CI runs Python 3.14
# (matching dev) with a fixed dep list; and `check` runs only two of the THREE
# storage backends, leaving the enterprise-default Postgres write path — 1,490
# lines with three documented shipped parity bugs — untested by any gate.
# This target closes all four.
#   make pre-release       # check + Postgres + dist + CodeQL-parity + CI-3.14 parity
# CodeQL parity uses PARITY=1 (simulates prod DEFAULT setup) UNLESS the advanced
# codeql.yml workflow is active on prod — then a plain `tools/codeql-local.sh`
# predicts prod and you can set PARITY=0.
# bandit joins the gate at v6.4.1. It had been a standalone target wired into
# NOTHING, so it rotted to red unnoticed — a gate nobody runs is not a gate,
# and a permanently-red one trains you to ignore it.
pre-release: PG_STRICT = 1
# v6.4.3: the four rendered gates (box overflow, dialogs, icon-to-label gap,
# accessibility) self-skip without Chromium, and the prod CI dep list installs
# no playwright — so they had never run in the release pipeline. Same shape as
# the Postgres gate before RP_PG_REQUIRE, and the same remedy: here a missing
# browser is a FAILURE, not a skip. This target runs on a box that has one.
pre-release: export RP_BROWSER_REQUIRE = 1
pre-release: check test-pg dist ci-parity bandit
	@echo ""
	@echo "==> CodeQL GATE: config-honoring scan (== prod's ADVANCED codeql.yml setup)"
	@# This is the pass/fail gate: prod runs the advanced codeql.yml workflow
	@# (default-setup is 'not-configured' since v6.2.2), which honors
	@# .github/codeql/codeql-config.yml — exactly what tools/codeql-local.sh
	@# reproduces without PARITY. If THIS is clean, the prod-push CodeQL is green.
	@tools/codeql-local.sh
	@echo ""
	@echo "==> CodeQL PREVIEW (non-fatal): PARITY=1 simulates the RETIRED default setup"
	@# Informational only. Fires the reviewed FP classes (scans tests/, FP rules
	@# on). Prod no longer uses default setup, so a hit here does NOT block a push
	@# — it's belt-and-braces in case prod is ever reverted to default setup.
	@PARITY=1 tools/codeql-local.sh || echo "  ⓘ PARITY preview reported the documented FP classes — non-fatal (prod is on advanced setup)."
	@echo ""
	@echo "✓ pre-release gate passed: check + dist + CI-3.14 parity + CodeQL (config-honoring)"
	@# Push stamp for tools/git-hooks/pre-push: records the exact commit this
	@# gate ran against. Only written on a CLEAN tree — a gate run over dirty
	@# state proves nothing about the commit that would actually be pushed.
	@if [ -n "$$(git status --porcelain)" ]; then \
		echo "⚠ tree is dirty — no push stamp written (commit, then re-run make pre-release)"; \
	else \
		git rev-parse HEAD > .pre-release-ok; \
		echo "✓ push stamp written: prod pushes of this commit pass the pre-push hook"; \
	fi

# Reproduce prod CI's environment: Python 3.14 (matches dev) with the EXACT
# fixed dep list from .github/workflows/ci.yml, run against the release tree.
# Catches a new hard runtime import (flask in 6.1.0, pydantic in 6.1.2) that
# dev has but the CI dep list doesn't — the class that red-X'd prod CI on the
# release push. Needs `uv` (falls back to a warning if absent).
CI_PY := 3.14
# EXACTLY the ci.yml "Install runtime dependencies" pip list — nothing more.
# The extra local-only packages (pytest, hypothesis) were removed on purpose:
# CI runs `python -m unittest discover` WITHOUT them, so a module-level
# `import pytest` in a test passes a pytest-based parity run and then red-Xs
# prod CI at import time. tests/test_ci_green_parity.py pins this list == the
# ci.yml pip line, so neither can drift without the other.
CI_DEPS := bcrypt cryptography dnspython webauthn pysaml2 flask gunicorn pydantic 'psycopg[binary]' mini-racer
# NOTE on RP_BROWSER_REQUIRE: `pre-release` exports it at TARGET scope, and
# make propagates that to every prerequisite — including this one. Inside this
# venv playwright is absent, correctly, because the ci.yml dep list does not
# install it. The flag then turns the browser suites' legitimate skips into
# hard failures, and the mirror reds on a state prod CI never reaches: prod
# installs no playwright and sets no such flag, so those tests skip there.
# The recipe clears it so this target reproduces prod CI rather than exceeding
# it. The browser gates still run for real in `check`, where the flag belongs
# and a browser exists.
ci-parity:
	@command -v uv >/dev/null 2>&1 || { echo "⚠ uv not installed — skipping CI-$(CI_PY) parity (pip install uv). Prod CI runs $(CI_PY); dev is $$(python3 --version)."; exit 0; }
	@echo "==> CI parity: Python $(CI_PY) + the ci.yml dep list + the ci.yml runner (tools/unittest-chunks.sh: unittest discover in seven processes)"
	@uv python install $(CI_PY) >/dev/null 2>&1 || true
	@rm -rf .ci-parity-venv
	@uv venv --python $(CI_PY) .ci-parity-venv >/dev/null 2>&1
	@. .ci-parity-venv/bin/activate && uv pip install --quiet $(CI_DEPS) >/dev/null 2>&1 && \
		RPD=$$(mktemp -d /tmp/rp-ciparity-XXXXXX) && \
		{ RP_DATA_DIR=$$RPD RP_BROWSER_REQUIRE= tools/unittest-chunks.sh > .ci-parity-run.log 2>&1; \
		  ec=$$?; tail -5 .ci-parity-run.log; rm -rf "$$RPD"; \
		  [ $$ec -eq 0 ]; } || \
		{ rm -rf .ci-parity-venv; echo "✗ CI-$(CI_PY) parity FAILED (full log: .ci-parity-run.log)"; exit 1; }
	@rm -rf .ci-parity-venv
	@echo "✓ CI-$(CI_PY) parity passed"

# Release tarball. Builds a clean copy of the tree into a versioned
# directory inside dist/, drops everything that has no business shipping
# (caches, editor swap files, the docs holding pen, the test suite is
# included because we ship it; .git is excluded by default — see the tar
# exclude list below), and produces both .tar.gz and SHA-256.
#
# The exclude list is intentionally explicit rather than a .distignore
# file: when the next contributor adds a `secrets/` or `private_keys/`
# directory, they'll see the exclude list here and have to think about
# whether it should ship. A blanket `git ls-files` would silently ship
# anything new that wasn't deliberately gitignored.
dist: clean
	@echo "==> Building $(DIST_NAME).tar.gz"
	@rm -rf $(DIST_DIR)
	@mkdir -p $(DIST_DIR)
	@# Build with tar's --exclude (works on every Linux + macOS without
	@# rsync as a build dep). --transform renames the top-level directory
	@# inside the archive so the user gets `remotepower-X.Y.Z/...` when
	@# they untar, regardless of the source-tree name.
	@tar -czf $(DIST_DIR)/$(DIST_NAME).tar.gz \
	  --transform 's,^\.,$(DIST_NAME),' \
	  --exclude='./.git' \
	  --exclude='./.gitignore' \
	  --exclude='./.github' \
	  --exclude='__pycache__' \
	  --exclude='*.pyc' \
	  --exclude='*.pyo' \
	  --exclude='*.swp' \
	  --exclude='*.swo' \
	  --exclude='.DS_Store' \
	  --exclude='Thumbs.db' \
	  --exclude='./dist' \
	  --exclude='./build' \
	  --exclude='.cache' \
	  --exclude='.codeql-cache' \
	  --exclude='.mypy_cache' \
	  --exclude='.pytest_cache' \
	  --exclude='.ruff_cache' \
	  --exclude='.hypothesis' \
	  --exclude='.coverage' \
	  --exclude='.ci-parity-run.log' \
	  --exclude='.ci-parity-venv' \
	  --exclude='./C:*' \
	  --exclude='C:\\ProgramData' \
	  --exclude='.venv' \
	  --exclude='venv' \
	  --exclude='node_modules' \
	  --exclude='./site' \
	  --exclude='./deploy' \
	  --exclude='./docs/*-internal.md' \
	  --exclude='./CLAUDE.md' \
	  --exclude='./opencode.md' \
	  --exclude='./AGENTS.md' \
	  --exclude='./USER.md' \
	  --exclude='./TOOLS.md' \
	  --exclude='./SOUL.md' \
	  --exclude='./IDENTITY.md' \
	  --exclude='./HEARTBEAT.md' \
	  --exclude='./BOOTSTRAP.md' \
	  --exclude='./MEMORY.md' \
	  --exclude='./DREAMS.md' \
	  --exclude='./memory' \
	  --exclude='./openclaw-workspace-state.json' \
	  --exclude='./.claude' \
	  --exclude='./.cursor' \
	  --exclude='./design' \
	  --exclude='./packaging/aur/*/src' \
	  --exclude='./packaging/aur/*/pkg' \
	  --exclude='*.tar.gz' \
	  --exclude='*.tar.gz.asc' \
	  --exclude='*.tar.xz' \
	  --exclude='*.pkg.tar.zst' \
	  --exclude='*.env' \
	  --exclude='.env' \
	  --exclude='*.pem' \
	  --exclude='*.key' \
	  --exclude='*.enc' \
	  --exclude='.ssh' \
	  --exclude='./scan-*' \
	  --exclude='./.pre-release-ok' \
	  --exclude='./.promote-state' \
	  .
	@# Leak gate (v5.8.0): the tarball packs the WORKING TREE, so untracked/
	@# gitignored local files ship unless the exclude list above names them —
	@# .claude/ (session tooling) rode into the published v5.2.0–v5.7.0
	@# tarballs exactly this way; .cursor/ (a byte-import of CLAUDE.md's
	@# internal notes) was caught the same way at v6.4.0. Fail the build
	@# LOUDLY if any forbidden path is in the file list; a new local tool
	@# dir means a new exclude AND a new alternation in the grep below.
	@echo "==> Leak-checking the tarball file list"
	@! tar -tzf $(DIST_DIR)/$(DIST_NAME).tar.gz | grep -E \
	  '(^|/)(\.claude/|\.cursor/|\.git/|CLAUDE\.md|opencode\.md|AGENTS\.md|USER\.md|TOOLS\.md|SOUL\.md|IDENTITY\.md|HEARTBEAT\.md|BOOTSTRAP\.md|MEMORY\.md|DREAMS\.md|memory/|openclaw-workspace-state\.json|site/|deploy/|design/|api\.env|\.ssh/|\.codeql-cache/|\.hypothesis/|C:)|-internal\.md$$|\.enc$$|\.key$$|\.pem$$|\.coverage$$' \
	  || { echo "==> LEAK: forbidden files in the tarball (listed above) — add an exclude"; exit 1; }
	@# Verify the smoke test passes against the staged tree. Extract into
	@# a scratch dir, run the tests, then nuke it. This catches the kind
	@# of release-time bug where someone forgets to commit a new file —
	@# the tarball is missing it and the tests blow up.
	@echo "==> Running tests against staged tree"
	@mkdir -p $(DIST_DIR)/.verify
	@tar -xzf $(DIST_DIR)/$(DIST_NAME).tar.gz -C $(DIST_DIR)/.verify
	@# Six processes one after the other (tools/unittest-chunks.sh, the source tree's copy): one process held about 15 GB
	@# by the end of the 8.0.0 suite, and a hosted runner has 16.
	@(cd $(DIST_DIR)/.verify/$(DIST_NAME) && PYTHON=$(PY) $(CURDIR)/tools/unittest-chunks.sh) \
	  > $(DIST_DIR)/$(DIST_NAME).test.log 2>&1 || \
	  (echo "==> TESTS FAILED — staged-tree failures (from $(DIST_DIR)/$(DIST_NAME).test.log):"; \
	   grep -aE '^(FAIL|ERROR): |^Ran [0-9]+|^FAILED' $(DIST_DIR)/$(DIST_NAME).test.log | tail -60; \
	   echo "--- last 60 lines of the run ---"; \
	   tail -60 $(DIST_DIR)/$(DIST_NAME).test.log; \
	   rm -rf $(DIST_DIR)/.verify; exit 1)
	@tail -3 $(DIST_DIR)/$(DIST_NAME).test.log
	@rm -rf $(DIST_DIR)/.verify $(DIST_DIR)/$(DIST_NAME).test.log
	@# Checksum
	@(cd $(DIST_DIR) && sha256sum $(DIST_NAME).tar.gz > $(DIST_NAME).tar.gz.sha256)
	@echo
	@echo "==> Built $(DIST_DIR)/$(DIST_NAME).tar.gz"
	@ls -lh $(DIST_DIR)/$(DIST_NAME).tar.gz $(DIST_DIR)/$(DIST_NAME).tar.gz.sha256

# Production release artifacts: the verified tarball + sha256 (from `dist`) plus
# a detached, ASCII-armoured GPG signature. Signing is LOCAL on purpose — the
# private key never goes near CI. Publishing the GitHub release (with these three
# assets) triggers the ghcr.io image push (.github/workflows/release.yml).
release: dist
	@command -v gpg >/dev/null 2>&1 || \
	  { echo "==> gpg not found — install gnupg or sign the tarball manually"; exit 1; }
	@test -n "$(SIGN_KEY)" || \
	  { echo "==> No signing key. Set one: git config user.signingkey <keyid>  (or make release SIGN_KEY=<keyid>)"; exit 1; }
	@echo "==> Signing $(DIST_NAME).tar.gz with key $(SIGN_KEY)"
	@rm -f $(DIST_DIR)/$(DIST_NAME).tar.gz.asc
	@gpg --local-user $(SIGN_KEY) --armor --output $(DIST_DIR)/$(DIST_NAME).tar.gz.asc \
	     --detach-sign $(DIST_DIR)/$(DIST_NAME).tar.gz
	@gpg --verify $(DIST_DIR)/$(DIST_NAME).tar.gz.asc $(DIST_DIR)/$(DIST_NAME).tar.gz
	@echo
	@echo "==> Release artifacts:"
	@ls -lh $(DIST_DIR)/$(DIST_NAME).tar.gz \
	        $(DIST_DIR)/$(DIST_NAME).tar.gz.sha256 \
	        $(DIST_DIR)/$(DIST_NAME).tar.gz.asc
	@echo
	@echo "==> Recipients verify with:"
	@echo "      sha256sum -c $(DIST_NAME).tar.gz.sha256"
	@echo "      gpg --verify $(DIST_NAME).tar.gz.asc $(DIST_NAME).tar.gz"
	@echo
	@echo "==> Publish (signed tag must already be pushed to the remotepower remote):"
	@echo "      gh release create v$(VERSION) \\"
	@echo "        $(DIST_DIR)/$(DIST_NAME).tar.gz \\"
	@echo "        $(DIST_DIR)/$(DIST_NAME).tar.gz.sha256 \\"
	@echo "        $(DIST_DIR)/$(DIST_NAME).tar.gz.asc \\"
	@echo "        --repo tyxak/remotepower --title 'v$(VERSION)' --notes-file docs/v$(VERSION).md"
	@echo "    Publishing the release pushes ghcr.io/tyxak/remotepower:$(VERSION) (+ :latest)."

clean:
	find . -name "__pycache__" -type d -exec rm -rf {} + 2>/dev/null || true
	find . -name "*.pyc" -delete
	# Also drop the tool caches. They're kept out of the release tarball by the
	# hand-maintained `dist` --exclude list; removing them here is a second line
	# of defence so a typo'd exclude can't silently bloat the release.
	rm -rf .mypy_cache .pytest_cache .ruff_cache .cache
	rm -rf $(DIST_DIR)
