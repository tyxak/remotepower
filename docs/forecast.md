# Capacity forecast

The **Monitoring → Forecast** page projects when a host runs out of headroom —
on disk, and on memory, swap and CPU load — from a compact daily
metrics snapshot kept per host: one sample for each UTC day, up to 185 of them
(about six months). A host needs at least three days of samples before it shows up.

For every mount it fits a least-squares trend of used-GB over time and
extrapolates to the mount's capacity, yielding a days-to-full estimate and a
projected fill date (e.g. *"/var fills in ~18 days"*). The same fit, with the
same noise gate, runs over the non-disk series to give **resource headroom**.

## What you see per row

- **Host / Mount** — the host and mountpoint. A **net** tag marks a network share
  (NFS, SMB or CIFS), and a small **AI** button beside the mount asks the
  [AI assistant](ai.md) why it is filling and what to clean (it needs the assistant switched on).
- **Used** — current used / total GB, and the percent in the next column.
- **Trend** — growth in GB/day from the fitted line. Hover for the rate over the last
  seven days. When the date follows the recent rate instead (see below), the cell adds `(recent N)`.
- **Fills in** — the days-to-full estimate, or one of:
  - `growth stalled` — the long-run trend is up, but the last seven days have
    flattened, so no date is projected. A past spike does not keep projecting a fill
    that is not coming.
  - `fluctuating` — the trend is too noisy (low R²) to trust a date; the row is
    kept because current usage is still useful, but no date is invented.
  - `growth stalled` — the long-run trend is up, but growth has flattened over the
    last seven days, so no date is shown.
  - `>2 yr` — the mount *does* fill, but more than ~2 years out. That's not an
    actionable risk, so the date is suppressed rather than shown as a misleading
    "fills 2031". (Mounts that are flat or shrinking show `no fill`.)
- **Fill date** — the projected calendar date, when one is shown.

## Which rate the date follows

The date follows the long-run line, except when the last seven days say otherwise:

- **Growth that slowed.** The gentler recent rate is used, so an old burst does not
  keep the date close.
- **Growth that sped up.** When the last seven days are a steady climb that is faster
  than the long-run line, the date follows the recent rate. A disk that grew 0.2 GB a
  day for months and now grows 12 GB a day reads about three weeks, not `>2 yr`. A
  climb is steady when it has at least three samples over two days or more, fits a
  clean line (the same R² floor) and its typical day grew by at least half the fitted
  rate, and when it starts at the highest usage the mount has had. A one-off jump (a
  restore), the climb back after a clean-up and the rising half of a cycle do not
  count, so they do not move the date.

## The page

- Click a row to draw it above the table: the observed usage, the fitted line continued
  as a dashed projection to the fill date, the capacity line and a marker where it fills.
- The filter box matches the host and the mount (and, in the resource table, the resource).
  **At-risk only** keeps the rows that have a date. Both act on the two tables.
- The mounts table shows 50 rows at a time, with **Load more** under it. The resource table has no
  paging.
- Every column heading sorts.

## One row per filesystem, not per mountpoint

Many systems mount several paths that are really the **same filesystem** — btrfs
subvolumes (`/`, `/home`, `/var/log`, `/srv`, …) or bind mounts all share one
pool and report identical used/total figures. Forecasting each mountpoint
separately would print the same disk five times.

RemotePower collapses mounts that share a filesystem (detected by identical
used and total figures in the latest sample) into a **single row per filesystem**, choosing a
representative mountpoint (preferring `/`, otherwise the shallowest and then the shortest path). The
collapsed mountpoints are listed on a hover ("+N") so nothing is hidden.

## Volatile mounts are skipped

Ephemeral / tmpfs-style mounts (`/tmp`, `/run`, `/dev/shm`, `/run/lock`,
`/run/user`, `/var/tmp`, and anything below `/run` or `/dev`) are excluded — a linear fill date over a sawtoothing
tmpfs is meaningless.

## Resource headroom (memory, swap, CPU load)

Below the mounts table, the same daily samples are projected for three more
series. A row appears per metric per host, soonest-to-saturate first:

| Resource | Ceiling | Floor |
|---|---|---|
| Memory | 90% | 60% |
| Swap | 80% | 5% |
| CPU load | 100% | 50% |

These are the defaults. Change them under **Settings → Alert parameters → Forecast & CVE tuning**,
where each of the three has a ceiling and a floor box (for example *Memory saturation ceiling %* and
*Memory forecast floor %*). A blank box keeps the default.

The **ceiling** is what counts as saturated; the **floor** is the level below
which no date is projected at all — extrapolating a machine sitting at 12%
memory to 90% produces a confident-looking number built on nothing.

CPU load is normalised to **percent of cores** (`loadavg_1m ÷ cpu_count`), so
100% means "one runnable process per core". A load average without a core count
is dropped rather than projected — 4.0 is idle on a 64-core box and on fire on a
2-core one.

A row is kept even when no date is projected, because the current reading and
trend are useful on their own. The table shows the reading, the ceiling, the headroom
left and the trend, and the **Saturates in** column says which gate declined:

- `at ceiling` — already at or past it. A live problem, not a forecast.
- `growth stalled` — the long-run trend is up, but growth has flattened
  recently, so no saturation is projected.
- `fluctuating` — too noisy (low R²) for a trustworthy date.
- `below floor` — too low to project from.
- `>6 mo` — it does saturate at the current rate, but beyond the 180-day
  horizon (disk uses a longer, ~2-year horizon).
- `no saturation` — flat or falling, so there is nothing to project.

The noise gate is the same R² floor as the disk projection, 0.5 by default
(**Settings → Alert parameters → Forecast & CVE tuning → Disk-fill R² floor**).

## Where the forecast is used

Two lines decide how serious a disk estimate is: **Disk fill ETA warn** (21 days by default) and **Disk
fill ETA crit** (7 days by default), under **Settings → Alert parameters → Capacity & forecast**. They
apply in three places, and the estimate is not the same in all of them:

- **Needs attention.** A mount of a monitored host whose days-to-full on this page is under the warn line
  is a warning, and under the crit line a critical ("/var fills in ~5 days at current growth (88% now)").
  This is the number you read on this page.
- **Checks.** The disk row of a host (and the *Disk fill ETA* widget on the dashboard, see
  [dashboard.md](dashboard.md)) uses a shorter estimate of its own: a fit of the busiest disk's used
  percent over the last 14 days, for a host that is at least 60% full, with at least four samples and a
  horizon of 60 days. It reads "~N days to full at current trend". It reacts faster to a recent change of
  pace and ignores the noise gate, so it can disagree with the Forecast page.
- **Predictive Health.** The same two lines colour the failure estimate of a disk on the
  [Predictive Health](disk-health.md) page. That estimate comes from the SMART trend, not from this forecast.

A disk running full raises no alert of its own: it is an item on Needs attention and a row on Checks.
Memory, swap and CPU load do raise one. When a resource projection is under the warn line (21 days by
default), RemotePower raises `resource_saturation_predicted` (high) once for that resource on that host,
checks again every six hours, and clears it with `resource_saturation_cleared` when the projection no
longer holds. A projection that is stalled, noisy, below its floor or beyond the horizon raises nothing,
and neither does a host you do not monitor.

## Troubleshooting

| Problem | What to check |
| --- | --- |
| A mount shows *fluctuating* | The usage goes up and down too much for a date. Look again after a few more days of samples, or lower the R² floor. |
| A host is missing | The forecast needs at least three days of daily samples, and a mount that is only a share of another filesystem is folded into it. |
| The same disk appears once with "+N" | Mounts that share a filesystem are folded into one row. Hover the "+N" for the others. |
| A resource row says *below floor* | The host sits too low for a date to mean anything. Lower the floor if you want one anyway. |

## API

- `GET /api/devices/<id>/forecast` — projection for one host: `mounts`,
  `resources` and `sample_days`.
- `GET /api/forecast` — the fleet-wide forecast that backs the page. Each mount
  carries `device_id`, `device_name`, `path`, `network`, `current_gb`, `total_gb`,
  `current_percent`, `trend_gb_per_day`, `recent_gb_per_day`,
  `projected_gb_per_day` (the rate the date follows, null when there is no date), `days_to_full` (null when flat / noisy / stalled / beyond the horizon), `fill_date_ts`,
  `stalled`, `noisy`, `beyond_horizon`, `r2`, `points`, `shared_mounts` (the mountpoints folded into
  the row) and the chartable `series` / `slope` / `intercept` / `t0_ts`.
  Each `resources` row carries `metric`, `label`, `current`, `ceiling`, `floor`,
  `headroom`, `trend_per_day`, `recent_per_day`, `days_to_saturation` (null when
  no date is projected), `saturation_date_ts`, `r2`, `points`, the flags
  `saturated` / `stalled` / `noisy` / `below_floor` / `beyond_horizon`, and the
  chartable `series` / `slope` / `intercept` / `t0_ts`.
  Both lists are scoped to the caller's tenant and role.
  `devices` counts hosts with a mount projection; `resource_devices` counts
  hosts with a resource projection — they are separate.

## See also

[disk-health.md](disk-health.md), [storage.md](storage.md), [alert-parameters.md](alert-parameters.md), [trends.md](trends.md).
