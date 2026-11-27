# Fleet health score

The health score is a single 0–100 number per host (and a fleet average),
shown on the Home dashboard and the heat map. It is derived from the **same
Needs Attention signals** as everything else, so the score can never disagree
with the Needs Attention list.

## How it's computed

Each monitored host starts at **100** and loses points for every current Needs
Attention item it has, weighted by severity:

| Severity | Points lost |
|---|---|
| critical | 25 |
| warning  | 8 |
| info     | 2 |

These are the defaults — each is tunable under **Settings → Alert parameters**
(`health_weight_critical` / `_warning` / `_info`); set one to 0 to ignore that
severity entirely.

The score floors at 0. The fleet score is the mean of the per-host scores.
Unmonitored hosts (`monitored: false`) are excluded — scoring a silenced host
a perfect 100 would inflate the fleet average. **Decommissioned** assets
force `monitored: false`, so they're excluded the same way.

Grades default to **good** ≥ 90, **fair** ≥ 70, **poor** ≥ 40 and **critical**
below 40, and are tunable under Settings → Alert parameters (clamped to stay
descending, so an inverted config can't break the ladder). The same cutoffs are
delivered to the dashboard, so the score ring and heat map always match yours.

## What lowers a score

Anything that appears in Needs Attention, including:

- a host **offline** (critical),
- **critical / high CVEs** (the item also notes how many are *fixable* — i.e.
  carry a known fixed version a package upgrade would clear),
- **pending package updates** — `info` below the pending-update warning
  threshold (default 20, `patch_na_warn_count` under Settings → Alert
  parameters), `warning` at or above it.
  (Pending updates are read from the agent's `sysinfo.packages.upgradable`
  count; a host with updates waiting does drop below 100.)
- failed systemd units, config **drift**, expiring **TLS** certs, SMART / kernel
  hardware findings, agent-integrity mismatch, after-hours activity, and so on.

Because the score is just the Needs Attention digest scored by severity, "why is
this host at N?" is always answerable: look at its Needs Attention items.

## Heat map

The Home heat map is the same per-host score rendered as a grid of cells
coloured green (healthy) → red (needs attention), so problem hosts stand out
visually even on a large fleet where a table wouldn't.

## API

- `GET /api/fleet/health` — returns `{score, grade, devices, counts, total_devices, grades}`.
  Each entry in `devices` is `{device_id, device_name, score, critical, warning, info}`,
  worst host first. `grades` holds your good, fair and poor cutoffs. A role, a key or a
  tenant that is limited to some hosts sees only those hosts, and the score, the grade,
  `total_devices` and `counts` are worked out over them. The health block of the Home page and
  the fleet score and open-item lines of a scrape of `/api/metrics` with a session follow the
  same rule.
- `GET /api/fleet/health/history` — one score a day for the fleet, kept for
  about six months (180 days). Add `?device=<id>` for one host's series.
- A `health_degraded` event fires for a host the first time its own score drops
  below the threshold, and `health_recovered` clears it when the score climbs
  back. It is off until you set **Settings → Alert parameters → Server health →
  Alert below score** to a number above 0.
