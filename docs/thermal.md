# Thermal health

**Hardware → Thermal** lists the hottest hosts across the fleet from the
CPU, chipset, disk and GPU temperatures agents already report. Each row shows
that host's single hottest sensor, and the list sorts hottest-first. A row is flagged **hot**
at or above **Sensor hot ≥ (°C)** (75 °C by default) and **critical** at or above **Sensor
critical ≥ (°C)** (85 °C by default). Both are under **Settings → Alert parameters → Thermal &
GPU**. A drive sensor is held to the drive's own lines instead (see
[A drive's own sensors](#a-drives-own-sensors-and-limits-that-are-not-limits)).

- Sensor sources: hwmon/lm-sensors, NVMe/SMART temperatures, GPU sensors.
- Expand a host and press **Chart** on any row of its sensor table to see that sensor's
  history instead of the hottest reading. See [Charting one sensor](#charting-one-sensor).
- The **Trend (~24h)** sparkline in each row comes from the live sample ring —
  one reading per hardware cycle, roughly the last day.
- The **High Temperature** alert (`temp_high`) fires once when a sensor, or a GPU, reaches
  **Temperature (°C)** under **Settings → Alert parameters → Hardware & power** (85 °C by default).
  It is one fleet-wide line, and it clears with `temp_normal` when no sensor is at or above it.
- Hosts you do not monitor are listed and flagged **unmonitored**, but they do not alert.

## Dead and unconnected sensors

A hardware monitoring chip — Nuvoton NCT67xx, ITE IT87xx and friends — exposes
every thermal pin on its die whether or not your board wired anything to that
pin. An unconnected pin does not report "absent". It reports whatever rail its
ADC floats to, which is frequently a plausible-looking number and occasionally
an absurd one. A common real example is `nct6798-isa-0290/AUXTIN2` reading
115-127 °C on a machine whose CPU cores are at 35 °C.

Left alone, one dead pin becomes the host's *hottest sensor*, and from there
sets the headline temperature, fires `temp_high`, and feeds the overheating risk
factor. RemotePower handles this in two ways, of different strength:

**Impossible readings are discarded.** A reading of exactly 127.0 °C or
-128.0 °C — the signed-byte rails an open circuit produces — or one below -40 °C or
above 150 °C, never enters the store. Nothing is lost: these are
not measurements.

**Doubtful readings are flagged, never dropped.** A sensor reading at or above
its *own* critical limit while the host is up and heartbeating is almost
certainly a dead pin — hardware cuts power at crit, so a machine that is
there is not past it. Expand the host and that sensor is
marked **Implausible**. RemotePower will not silently discard it, because
"almost certainly" is the wrong confidence level at which to stop alerting on a
machine that might really be overheating.

**You decide.** Next to each sensor is **Ignore**. An ignored sensor:

- no longer counts as the host's hottest sensor,
- no longer fires `temp_high` (and if it was the reason a `temp_high` was open,
  that alert resolves on the next heartbeat),
- no longer contributes to the overheating check or risk factor,
- no longer appears in the temperature roll-up's max — so the chart stops
  showing a spike that was never real.

It stays in the per-sensor table, greyed, with **Restore** to count it again.
The list is per host and is stored alongside that host's metric thresholds,
so resetting your thresholds does not un-ignore a pin you muted.

## A drive's own sensors, and limits that are not limits

An NVMe drive, or a drive read by the `drivetemp` driver, appears on this page twice: as a SMART
reading and as hardware sensors (`nvme-pci-0100/Composite`, `nvme-pci-0100/Sensor 1`,
`drivetemp-scsi-0-0/temp1`).

- **The drive lines apply to those sensors too.** An `nvme-*` sensor is held to the NVMe lines.
  A `drivetemp-*` sensor is held to the lines of the disk it reads, so a host with hard disks
  and SATA SSDs on the same controllers gives each sensor its own disk's pair. They are the
  lines of [Drive temperature](alert-parameters.md#drive-temperature): the disk's own line
  (kept against its serial number) first, then the host's and the fleet's for its type, then the
  lines for any other drive. The page shows the critical line as the sensor's threshold, with
  the headroom under it, and the host's drawer colours its temperature list by the same
  verdict. The `temp_high` alert and the reliability grade still judge the sensors by the
  fleet's temperature settings.
- **How a `drivetemp` sensor finds its disk.** The Linux agent reads sysfs. The sensor's chip
  name (`drivetemp-scsi-0-0`) is built from the disk's SCSI address, and the agent matches it
  to the disk behind that address, which it then names in the sensor's row (`sda · SSD`). The
  disk's type and serial number come from the SMART entry of the same report. When the agent
  cannot tell which disk a sensor reads, the row says *disk not identified* and the lines for
  any other drive apply. That happens with an agent from before this feature, with a disk that
  has no SMART entry in the report, and with two sensors whose chip names are the same.
- **A limit that is not a temperature is ignored.** An NVMe drive that sets no threshold for
  a sensor reports 65535 K, which is 65261.85 °C, and a drivetemp sensor with no limit reports 0.
  Both were shown as the sensor's critical value, so a host's row could read a threshold of
  65261.8 °C and a headroom of 65215.9. A limit outside 1 to 150 °C is dropped now: the agent
  does not send it, the server drops it on the way in, and the page ignores one an older agent
  stored. The sensor then has no threshold of its own, like any sensor that reports none.

## The temperature timeline

Expand a row (the caret in the **Sensors** column) and you get two things: the
per-sensor table, and above it a full temperature timeline for that host —
**Min / Avg / Max** per point, so you see the envelope rather than an average
that hides the peaks.

Pick the window with the four buttons above the chart:

| Range | Reads | Resolution |
|---|---|---|
| 24 hours | 5-minute roll-up, clipped to the last day | 5 minutes |
| 8 days | 5-minute roll-up, in full | 5 minutes |
| 30 days | hourly roll-up | 1 hour |
| 2 years | daily roll-up | 1 day |

Those are the three tiers RemotePower keeps, and each one is trimmed to its own
retention: 5-minute points for 8 days, hourly for 30 days, daily for about two
years. That is the same layout the per-host metrics history uses, so a
temperature question and a CPU question are answered over the same spans.

The line the row's sparkline draws and the line the timeline draws come from
different stores. The sparkline reads the raw sample ring, which only goes back
about a day; the timeline reads the roll-up, which is **folded once an hour**.
So on a freshly installed server the sparkline appears within minutes and the
timeline stays empty until the first fold — it says so rather than looking
broken — and the 30-day and 2-year views only become interesting once the
server has been running that long. Nothing is lost in the meantime: folding is
additive, and the roll-up simply starts from the day the host began reporting.

Two things the caption under the chart tells you:

- **Where the history actually starts**, when the host has noticeably less
  history than the range you picked. A 2-year view of a host enrolled three
  months ago is three months of data, and the caption says so instead of letting
  the line imply it is the whole story.
- **Whether points were averaged for display.** A full 8-day 5-minute window is
  a few thousand points; the chart folds them so it stays readable. The averaging
  applies to the Avg line only — the Min and Max lines still carry the true
  extremes of every bucket that went into a point.

## Charting one sensor

The timeline starts on the hottest reading. Every row of the sensor table also has a **Chart** button
(for every reader; **Ignore** stays for administrators). Press it and the chart shows that one sensor,
a board sensor, a drive or a GPU. The heading above the chart names it, **Hottest reading** takes you back,
and pressing **Chart** on the sensor that is already charted does the same. An ignored sensor can be
charted too: ignoring only keeps it out of the host's temperature.

A sensor has its own history, kept apart from the hottest reading's:

| Range | Reads | Resolution |
|---|---|---|
| 24 hours | the last day, as reported | a point about every 15 minutes |
| 8 days | hourly roll-up, clipped to 8 days | 1 hour, with min / avg / max |
| 30 days | hourly roll-up | 1 hour, with min / avg / max |

There is no 2-year range for a sensor, so a 2-year range chosen for the hottest reading becomes 30 days
when you switch to a sensor. A point of the 24-hour view is a single reading, so it is drawn as one line.

How it is kept:

- A hardware report adds a point to every sensor it carried, at most one every 14 minutes, so a host that
  reports every 5 minutes gets a point about every 15. Only what that report carried is sampled; a reading
  left over from an older report is never sampled again under a new time.
- The roll-up folds the points once an hour, the same sweep that folds the hottest reading.
- A series is named after its row: the type (`sensor`, `disk` or `gpu`) and the label the row prints. Two rows
  with the same label and type share one series, the way they share one **Ignore** entry.
- A host keeps at most 24 series. A new sensor waits for a free slot, which comes when another has had no
  reading for a day (a day's points, a week's roll-up). A drive or a GPU that is replaced starts a new series.
- Old buckets are pruned after 30 days, except while a litigation hold is active.

Nothing is charted for a sensor before the server starts collecting it. After an update the 24-hour view
fills first and the longer views follow within the hour; the chart says so while it is empty.

## Pinpointing a window

Both this chart and the per-host metrics chart on
[Trends](trends.md) support the same time-pinpointing control, for when you
know roughly when something happened and want to look at exactly that.

- **Drag across the chart** to select a window; release to zoom into it.
- **Double-click the chart** — or press **Reset** — to go back to the full range.
- **Type the exact window.** The **From** / **To** fields under the chart take a
  date and time; press Enter or **Apply**. This is also the keyboard path: the
  fields, Apply and Reset are all reachable by tab, so pinpointing never depends
  on being able to drag.

While a window is pinned it survives a refresh of the page's data, so a chart
that reloads on a timer won't yank you back out to the full range mid-look. The
y-axis rescales to what's actually in the window, which is usually the point —
a 3 °C excursion is invisible against a full-range axis and obvious against a
zoomed one. On the thermal chart the caption re-computes for the pinned window,
so the min / avg / max under the chart describe what you are looking at rather
than the whole range. On the metrics chart, narrowing to a short recent window
re-fetches a finer tier rather than stretching the points already on screen.

## API

- `GET /api/devices/<id>/thermal/rollup?tier=fivemin|hourly|daily` — aggregated
  hottest-sensor series for one host, `{ts, temp:{min,avg,max}}` per point. The
  metrics equivalent is `GET /api/devices/<id>/metrics/rollup`, in the same
  shape.
- `GET /api/devices/<id>/thermal/rollup?sensor=<type>|<label>&tier=raw|hourly` — one sensor's series in
  the same shape. `type` is `sensor`, `disk` or `gpu` and `label` is the row's label (for example
  `sensor|coretemp Core 0`). `raw` is the last day as reported and `hourly` is 30 days; any other tier
  answers `hourly`. A sensor with no history answers an empty list, and a `sensor` that is not
  `<type>|<label>` answers 400.
- `GET /api/fleet/thermal` — the fleet table, including the raw ~24h sparkline
  samples. Each per-sensor row carries `ignored` / `suspect` flags.
- `GET|PATCH /api/devices/<id>/metric-thresholds` — `sensor_ignores` is a list
  of sensor labels to leave out of this host's temperature. PATCH replaces the
  list; an empty list clears it.
