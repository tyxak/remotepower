# Trends

**Monitoring → Trends** charts the daily samples RemotePower already keeps —
fleet health score, compliance score, and per-host resource history
(CPU / RAM / disk) — as zero-dependency SVG time-series.

- The two fleet charts, **Fleet health score** and **Fleet compliance %**, are always on the
  page. Pick a host in **Host resources** to see its own history. A role limited to some hosts,
  and a tenant, sees the health series worked out from its own hosts, and an empty compliance
  chart: the daily compliance percentage is one number for the whole fleet.
- Underlying data comes from the daily samplers (health history, compliance
  history, per-host metrics rollups) — the health and compliance series keep up to 180 days (the
  compliance chart draws the latest 90) and the per-host daily samples 185, so slow
  drifts are visible that 24-hour dashboards hide.
- For *forward-looking* capacity projections — disk fill, and memory / swap /
  CPU-load headroom — use [Forecast](forecast.md). For
  long-range per-host zooming, the **Host resources** chart reads the roll-up store at three
  resolutions: **5-minute** averages (kept 8 days, shown as 7), hourly (30 days) and daily (~2 years).
  The 5-minute tier is the one to reach for when investigating an incident a few days old —
  hourly averages smooth away the spike you're looking for. The host's own **Metrics** window
  (24 h, 7 d, 30 d and 90 d buttons) reads the long-retention series that the SQLite and PostgreSQL
  backends keep, and on the JSON backend it shows only the recent window.
- **Pinpointing a window.** The per-host chart takes a time window directly:
  drag across it to zoom, double-click (or **Reset**) to go back, or type the
  exact **From** / **To** and press Enter. Narrowing to a short recent window
  re-fetches the finest tier that still covers it rather than stretching the
  points already on screen, so zooming in gains resolution. The pinned
  window survives a data refresh. The same control is on the temperature
  timeline — see [Thermal](thermal.md).
- **What the Disk line is.** It is one volume, not every volume: the root
  filesystem (`/`) on a Linux host, the fullest volume on Windows and macOS. A
  volume that moves a few points reads as a flat line on a fixed 0 to 100 %
  axis, so the Disk chart in a host's Metrics window fits its axis to the values
  it shows and says which volume it plots.
- **One line for each filesystem.** The first range of the per-host chart,
  **Daily samples (per mount)**, draws a line for each mount, one sample a day.
  A btrfs volume reports each subvolume (`/`, `/home`, `/var/log`, ...) as a
  mount of its own, all with the size and the use of the volume, and a bind mount
  does the same. Those are one filesystem and one line: it is named for the
  shortest mount point and says how many more share it (`disk / (+6)`). Two
  mounts count as one when they have the same size and the same use, and their
  lines agree at every day both have a sample, so a mount that was once a volume
  of its own keeps its line. A mount with no size (a portal, an empty overlay) has
  no line, a long path is cut to its end in the legend (28 characters), and at most eight
  different filesystems are drawn. Alerts, forecasts and the per-mount thresholds
  still work on each mount point. This range also draws memory, swap, the busiest disk and
  the CPU load as a percent of the cores, from the last 120 daily samples.
- **The ranges.** After the daily samples come 7 days (5-minute averages),
  30 days (hourly) and 2 years (daily). Zooming into a short recent window on a
  roll-up chart fetches the finest tier that holds it: 5-minute for a window of up to three
  days that began within the last six, hourly for up to 30 days that began within the last 28,
  daily otherwise. The daily samples are never the finer answer. The roll-up ranges plot
  CPU, memory, swap and disk.

## Metric explorer

The rest of this page answers questions about *one* host. The **Metric explorer**
card at the bottom answers the cross-host ones — "which of these eight boxes ran
hot last Tuesday?" — by overlaying any hosts and any metrics on a single axis.

- **Pick hosts and metrics, press Run.** CPU %, memory %, swap %, disk % and
  temperature are available; each host/metric pair becomes one series on the
  shared chart. Up to **8 hosts** are fetched per run — beyond that the note
  under the chart says how many were left out rather than dropping them
  silently.
- **Statistic** picks which of each roll-up bucket's aggregates to plot: `avg`,
  `min` or `max`. Reach for `max` when hunting a spike an average has smoothed
  away, which is the usual reason a coarse tier looks innocent.
- **The roll-up tier is chosen for you** from the window you asked for, across
  the same resolutions the per-host chart uses: 5-minute points (kept 8
  days), hourly (30 days) and daily (about 2 years). Auto picks 5-minute for a window of
  up to three days that began within the last seven, hourly for up to 30 days that began within
  the last 28, and daily for the rest. Override it if you want a
  specific tier; the note under the chart always states which one produced the
  data you are looking at, whether it was picked or forced, the statistic, how many requests it took, and the
  hosts that gave no data. A window older than the tier's retention comes back empty.
- **Windows** are the usual presets (24 hours, 7, 30 and 90 days, a year and 2 years) plus an exact
  **From** / **To**. The chart supports the same drag-to-zoom as the rest of the
  page: a zoom becomes the window of the query and fetches it again from the finest tier that holds it.
- Temperature and the percentage metrics can share a chart. The axis then has no unit and the
  note says so.
- A long window is folded to at most 240 points per series before it is drawn, with the
  statistic you chose (a `max` series keeps its peaks).
- **Export CSV** downloads exactly the series on screen — same hosts, same
  metrics, same window, same tier, and the same folded points.
- **Saved queries are stored on the server and can be shared.** They use the
  same store as Data Explorer and Fleet Query saved queries: private to your
  account by default, tenant-scoped, and shareable with your organisation when
  you choose. A query needs a name (up to 60 characters) and at least one host. **Save query**
  asks whether to share it, **Open** fills the form and runs it, and **Delete** asks first (a shared
  query goes for everyone). Queries that an older version saved in your browser move to the
  server the first time you open the page.
