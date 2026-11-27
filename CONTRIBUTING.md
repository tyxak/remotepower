# Contributing to RemotePower

Thanks for taking the time to contribute. This guide covers how to get set up,
the conventions the codebase follows, and what we look for in a pull request.

By participating you agree to abide by our [Code of Conduct](CODE_OF_CONDUCT.md).

## Ways to contribute

- **Feature requests** — open a
  [Feature request](https://github.com/tyxak/remotepower/issues/new?template=feature_request.yml)
  (labelled `enhancement`).
- **Bug reports** — open a
  [Bug report](https://github.com/tyxak/remotepower/issues/new?template=bug_report.yml).
- **Questions & ideas** — start a
  [Discussion](https://github.com/tyxak/remotepower/discussions).
- **Code** — fixes, features, docs, tests.
- **Security issues** — please do **not** open a public issue; see
  [SECURITY.md](SECURITY.md).

Full documentation is published in the
[Wiki](https://github.com/tyxak/remotepower/wiki) (generated from `docs/`).

## Project layout

| Path | What |
|---|---|
| `server/cgi-bin/api.py` | The server: request dispatch, the route tables and the core handlers. Subsystems that grew out of it live in `server/cgi-bin/*_handlers.py` and in single-purpose modules next to it. |
| `server/cgi-bin/wsgi.py` | The Flask entry point that gunicorn runs. It calls the same `api.main()`. |
| `server/html/` | The dashboard: `index.html`, one core `static/js/app.js` plus one `static/js/app-<page>.js` per page, `static/css/styles.css`, `sw.js`. |
| `server/push`, `kmip`, `syslog`, `flow`, `webterm`, `sshgw` | The sidecar daemons. |
| `server/rp` | The `rp` command that manages a server install. |
| `client/remotepower-agent.py` | The Linux agent (the canonical agent). |
| `client/remotepower-agent` | A byte-identical extensionless copy of the agent (kept in sync). |
| `client/remotepower-agent-win.py`, `remotepower-agent-mac.py` | The Windows and macOS agents. |
| `install.sh`, `install-server.sh`, `install-client.sh`, `docker/`, `packaging/` | The installers, the container files, the systemd units and the package recipes. |
| `tools/` | Release, generator and lint helpers (`make help` lists the targets that use them). |
| `tests/` | The unittest suite (`test_*.py`). |
| `docs/` | The manual: one guide for each page and feature, `docs/features.md`, the release notes of the last three versions and the public security reviews. |

## Development setup

Python 3.10 or newer for the server and the Linux agent (CI runs 3.14). The
Windows and macOS agents also run on 3.8. The server needs `bcrypt`,
`cryptography`, `dnspython`, `flask` and `gunicorn`; the other packages in
`packaging/requirements-server.txt` switch features on when they are present.
`.github/workflows/ci.yml` has the exact list CI installs:

```bash
python -m pip install bcrypt cryptography dnspython flask gunicorn pydantic   # + psutil for the agent
```

## Running the tests

The suite must pass before a PR is merged (CI enforces it). Tests respect
`RP_DATA_DIR` so they never touch a real data directory:

```bash
RP_DATA_DIR="$(mktemp -d)" python -m unittest discover -s tests -v
```

That runs the whole suite in one process, which holds about 15 GB of memory by the end. On a smaller machine,
or to run it the way CI does, use `RP_DATA_DIR="$(mktemp -d)" tools/unittest-chunks.sh`. It runs the same suite
as six processes, one after the other.

Add tests for any behaviour change. New features get a `tests/test_*.py`; bug
fixes get a regression test that fails before your change and passes after.

## Conventions (please follow — CI and review enforce these)

These rules exist because each has been broken and patched before:

- **CSP-safe UI — no inline handlers or styles.** Production serves
  `script-src 'self'; style-src 'self'` with no `unsafe-inline`. Never add an
  inline `on*=` handler or a `style="…"` attribute — in static HTML *or* inside
  an `app.js` `innerHTML` string. Wire events via `data-action` dispatch and set
  styles with a class or `.style.x`. (`tests/test_v232.py` guards this.)
- **No emoji in the UI.** Use inline Lucide-style SVG icons
  (`stroke="currentColor"`, `viewBox="0 0 24 24"`) — match the sidebar. Plain
  Markdown / shields.io in the README. (CLI/agent terminal output may be plain
  ASCII.)
- **Cap variable-length panels.** Any box that renders a variable number of
  rows must cap height and scroll (`scrollable-table-wrap audit-scroll` for
  tables, `scroll-cap` for lists) — don't let it grow unbounded.
- **Wire sort on new tables.** Every new `<table>` wires
  `tableCtl.wireSortOnly(...)` + `sortRows(...)` and gives each sortable `<th>`
  a `data-col`.
- **Animate compositor-only properties.** For any always-on/`infinite`
  animation, animate `opacity`/`transform` only — never `box-shadow`,
  `background`, `width`, etc. (those repaint every frame).
- **Keep the agent copies in sync.** After editing `client/remotepower-agent.py`,
  run `cp client/remotepower-agent.py client/remotepower-agent`
  (a test enforces byte-identity).
- **Say host, not device.** Anything a person reads (UI text, messages, docs,
  e-mails) calls a managed machine a host. API paths and JSON fields keep their
  spelling (`/api/devices`, `device_id`). `tests/test_v740_host_terminology.py`
  holds it.
- **Document user-facing changes** across the doc surfaces (the topic guide in
  `docs/`, its entry in `docs/README.md`, the in-app docs page, README, the
  per-version `docs/vX.Y.Z.md`). [`docs/maintaining-docs.md`](docs/maintaining-docs.md)
  lists them all.
- **One typography scale, one set of colors** — reuse the existing CSS literals;
  don't introduce new body sizes or ad-hoc colors.

## Commits & pull requests

- Branch off `main`; PRs target `main`. Keep PRs focused.
- Write clear commit messages (a short imperative summary line, then a body
  explaining *why*). Conventional-style prefixes (`feat:`, `fix:`, `perf:`,
  `docs:`) are welcome but not required.
- Fill in the PR template checklist.
- CI must be green. Maintainers handle versioning and releases.

## Adding a webhook/alert event

A new event type is one entry in `EVENT_REGISTRY` in `server/cgi-bin/api.py`.
The webhook event list, the severity map, the per-channel lists and the Settings
table are built from it, so do not edit them by hand. The comment above the
registry describes each field. For an alert that clears, give the entry the
recovery event that `resolves` it. The dashboard needs two more places in
`server/html/static/js/app.js`: the `FLEET_EVENTS` set and the
`_homeActivityAttrs` case that decides where a click on the event goes. Copy an
existing event such as `smart_failure` and its recovery; the guard tests
(`tests/test_event_registry.py`, `tests/test_v223.py`, `tests/test_v225.py`)
fail when one of the places is missing.

Questions? Open a discussion or a draft PR — early feedback is welcome.
