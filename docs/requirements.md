# System requirements

Minimum and recommended hardware for the **server**, plus what a managed
**agent** costs on the hosts it watches. These are architecture-grounded
estimates (what each component actually does), not lab-benchmarked
certified numbers — watch real usage on your box (Server Status page →
Serving & runtime panel, or plain `top`/`free`) and adjust from there.

## Server

The default single-node install (`install-server.sh` / `docker compose up`,
no flags) runs six things on one box: nginx, the gunicorn/Flask app server,
PostgreSQL, an out-of-band maintenance scheduler, a co-located scanner
satellite for Security → Pentest, and the agent push (wake-nudge)
daemon, which stays idle until you switch the channel on under Settings. In Docker the
same six run as three containers: the app (nginx, gunicorn, the scheduler and the push daemon),
PostgreSQL and the scanner.

| Tier | vCPU | RAM | Disk | Backend | Fits |
|---|---|---|---|---|---|
| **Minimum** (small homelab) | 1–2 | 2 GB | 10 GB | SQLite or flat JSON (`--no-postgres`) | a handful of hosts |
| **Recommended** (default) | 2–4 | 4 GB | 20–40 GB | PostgreSQL (default) | ≤200 hosts out of the box, no tuning needed |
| **Recommended, tuned** (same box) | 2–4 | 4 GB | 20–40 GB | PostgreSQL | 200–1,000 hosts — raise the poll interval + gunicorn worker/thread count, no new hardware ([scaling.md](scaling.md) Steps 1–3) |
| **Heavy fleet** (1,000+) | see below | see below | single-digit GB+ with retention tuned | PostgreSQL (+ HA) | still single-box-capable up to ~5,000 on strong-enough hardware; see [scaling.md](scaling.md) |

This is a capable default, not a toy: [scaling.md](scaling.md)'s
own words are "[Postgres + poll interval] alone carries most fleets to
several thousand agents on a single node" — the same one box in the
**Recommended** row above, just with the interval and worker/thread knobs
turned. Going multi-node/HA is a later-stage optimization for real scale
(5,000+, or specific latency/availability requirements), not something a
"few hundred hosts" homelab or SMB fleet needs to reach for. Use
**[scaling.md](scaling.md)'s capacity table** for the exact fleet-size →
tuning-step mapping once you're past a few hundred hosts.

### Where that comes from, per component

- **gunicorn (`--workers 4 --threads 8` on a bare-metal install, `--workers 2`
  in the Docker image)** — each worker is a real
  process. A worker holds about 75 MB once Flask and the app are imported and grows as its
  caches fill; count on roughly 100–150 MB resident per worker, so ~500 MB–1 GB for the app
  server at the default worker count of a bare-metal install. `scaling.md`'s rule of thumb (workers ≈ CPU cores) is why the
  recommended tier assumes 2–4 cores — fewer workers on a 1–2 core box is
  fine for a small homelab fleet, just lower request concurrency.
- **PostgreSQL** — comfortable in a few hundred MB of `shared_buffers` at
  homelab/SMB scale; data on disk stays small with sane retention (see
  `scaling.md` Step 6) — low hundreds of MB for a few dozen hosts, growing
  with fleet size and how long you keep metric history/logs/audit trail.
  Skip it entirely (`--no-postgres`) on the smallest installs — the flat
  JSON/SQLite backend has no separate daemon or shared-buffer footprint.
- **nginx** — negligible, a few tens of MB.
- **Scheduler** (`remotepower-scheduler.service`) — a lightweight Python
  process, idle between cadence sweeps; tens of MB.
- **Scanner satellite** — idle most of the time; CPU spikes during a
  scheduled scan window (nuclei, nikto, nmap, ZAP and wapiti are the heavy moments, not a
  steady-state cost). Give it real CPU headroom if you scan a large fleet
  on an aggressive schedule; a homelab-sized scan window is brief. On a bare-metal install
  it runs those tools in containers, so it needs Docker or Podman, and without either it falls back to a
  local `nuclei` binary. The scanner in the Docker stack runs `nuclei` only. A Lynis audit
  is not part of this: the agent runs it on the host that is audited.
- **Disk growth** is retention-driven, not fleet-size-driven per se —
  `metric_samples_retention_days` and the other retention caps (Settings →
  Advanced → Data retention & maintenance) bound it directly; the defaults of each
  store are in [data-retention.md](data-retention.md). 30–90 days of metric history
  is typical; shrink the window on tight disk.

The optional sidecars — the webterm daemon, the SSH gateway
([sshgw.md](sshgw.md)), the syslog receiver ([syslog.md](syslog.md)), the
NetFlow/IPFIX receiver ([flow.md](flow.md)) and the KMIP key server
([kmip.md](kmip.md)) — each add one more lightweight process if you install them;
none is part of the default stack. The SSH gateway and the three receivers listen
on the network, so the installer only sets them up when you pass the matching
`--with-...` flag. The agent
push daemon ([push.md](push.md)) *is* installed by default (`--no-push` opts
out) but idles until `push_enabled` is switched on.

## Software

- **Server:** Linux with systemd and nginx, and Python 3.10 or newer. The installers work with `apt`,
  `dnf` or `pacman`. They stop if Flask, gunicorn or pydantic cannot be installed, and they warn when an
  optional package is missing: `bcrypt` (salted PBKDF2 is used instead), `cryptography` (no
  credential vault and no encrypted backups), `dnspython` (the DNS lookups behind DANE, DMARC and resolver health are reduced), `reportlab` (no PDF
  export), `webauthn` (no passkeys), `pysaml2` with `xmlsec1` (no SAML sign-in) and `psycopg`
  (no PostgreSQL backend). `websockets` is for the push daemon. The wizard (`install.sh`) flags less than
  512 MB free on `/var`. The container image is published for `amd64` and `arm64`.
- **Agents:** Python 3.10 or newer on Linux. The Windows and macOS agents also run on Python 3.8. The
  Windows installer adds a machine-wide Python when the host has none. `psutil` is optional on all three
  and adds the fuller metric set.

## Agent

The agent is a small, mostly-stdlib Python script polling the server every
60 seconds by default — it is not a monitoring-agent-with-a-database. On a
managed host it's cheap: idle CPU between polls, tens of MB of RAM (about 35 MB right
after it starts, with `psutil` installed), no persistent daemon overhead beyond one
Python process. The
occasional heavier operations (a full package/CVE scan, an OpenSCAP
compliance run, an image-CVE trivy scan) are opt-in, scheduled, and run as
short-lived spikes on the *managed host itself* — they don't touch the
server's own resource budget above.

## Client browser

Nothing unusual — a modern browser tab. No build step, no heavy JS
framework; the dashboard is vanilla JS.

---

← [Back to docs index](README.md) · [Back to main README](../README.md)
