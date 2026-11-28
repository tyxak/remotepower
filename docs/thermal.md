# Thermal health

**Hardware → Thermal** lists the hottest hosts across the fleet from the
CPU, chipset, disk and GPU temperatures agents already report. Each row shows
that host's single hottest sensor, and the list sorts hottest-first. The page has no tabs.

A host is **hot** when any sensor that counts reaches **Sensor hot ≥ (°C)** (75 °C by
default) and **critical** when any sensor reaches **Sensor critical ≥ (°C)** (85 °C by
default). It does not have to be the sensor the row shows. Both settings are under
**Settings → Alert parameters → Thermal & GPU**. The **GPU hot ≥ (°C)** setting beside
them belongs to the GPUs page: here a GPU is held to the same two lines as every other
sensor. A hot host's **Max temp** is amber and a
critical host's is red, and the line above the table reads `N hosts · N hot`. A drive
sensor is held to the drive's own lines instead (see
[A drive's own sensors](#a-drives-own-sensors-and-limits-that-are-not-limits)).
Temperatures show in °C or °F as you choose under **My Account → Profile → Display
units**. Thresholds are stored and alerted on in Celsius either way.

The columns are **Host**, **Max temp**, **Hottest sensor**, **Type** (`sensor`, `disk` or
`gpu`), **Threshold**, **Headroom**, **Trend** and **Sensors**.

- **Threshold** is the critical limit of the hottest sensor: its own limit from the
  hardware (or its maximum, when it reports no critical limit), or the drive's critical
  line for a drive. It shows a dash when the sensor has none, as a GPU has none.
- **Headroom** is the threshold minus the reading. It is red at 5 °C or less, amber at
  15 °C or less and green above.
- **Sensors** counts the sensors the host reports and holds a caret that expands the row.
- Each row has a **Thresholds** button. It opens that host's Metric thresholds. Only the
  **Drive temperature** rows there change this page. The **Temperature °C** row under
  SNMP thresholds applies to the temperatures an agentless MikroTik host reports over
  SNMP, which this page does not show, and opening the dialog needs an administrator.
- Click a column header to sort. The filter box matches host and sensor names. **Refresh**
  reloads the page. Up to 200 hosts are listed, with a note that says how many are left.
- Sensor sources: Linux agents read board sensors with `sensors` (lm-sensors, which has
  to be installed), drive temperatures with `smartctl` and GPU temperatures from
  `nvidia-smi`, `rocm-smi` or the amdgpu driver. Windows agents report drive
  temperatures and NVIDIA GPU temperatures, and no board sensors. The macOS agent reports
  no temperatures, so a macOS host does not appear.
- Expand a host and press **Chart** on any row of its sensor table to see that sensor's
  history instead of the hottest reading. See [Charting one sensor](#charting-one-sensor).
- The **Trend** sparkline in each row draws the host's hottest reading from its last 48
  readings, about four hours at the default heartbeat interval. The server keeps a
  reading for every hardware report (a report comes every fifth heartbeat, so about
  every five minutes) for the last day, and the timeline below reads the roll-up.
- The **High Temperature** alert (`temp_high`) fires once when a sensor, or a GPU, reaches
  **Temperature (°C)** under **Settings → Alert parameters → Hardware & power** (85 °C by default).
  It is one fleet-wide line, and it clears with `temp_normal` when no sensor is at or above it.
  A drive's SMART temperature never raises it. The drive lines judge that reading instead.
- A host you do not monitor is listed too, but it raises no alert. A host that stopped
  reporting keeps its last readings on the page.

## Dead and unconnected sensors

A hardware monitoring chip — Nuvoton NCT67xx, ITE IT87xx and friends — exposes
every thermal pin on its die whether or not your board wired anything to that
pin. An unconnected pin does not report "absent". It reports whatever rail its
ADC floats to, which is frequently a plausible-looking number and occasionally
an absurd one. A common real example is `nct6798-isa-0290/AUXTIN2` reading
115-127 °C on a machine whose CPU cores are at 35 °C.

Left alone, one dead pin becomes the host's *hottest sensor*, and from there
sets the headline temperature, fires `temp_high`, and feeds the overheating
factor of the risk score and the reliability grade. RemotePower handles this in
two ways, of different strength:

**Impossible readings are discarded.** A board sensor that reports exactly
127.0 °C or -128.0 °C — the signed-byte rails an open circuit produces — or a value
below -40 °C or above 150 °C is not stored. Nothing is lost: these are
not measurements. The history charts skip the same readings from a drive or a GPU.

**Doubtful readings are flagged, never dropped.** A board sensor that reports a
critical limit and reads at or above that *own* limit while the host is up and
heartbeating is almost certainly a dead pin — hardware cuts power at crit, so a
machine that is there is not past it. Expand the host and that sensor is
marked **Implausible**. RemotePower will not silently discard it, because
"almost certainly" is the wrong confidence level at which to stop alerting on a
machine that might really be overheating.

**You decide.** Next to each row of type `sensor` is **Ignore**. Only administrators
see it, and the `disk` and `gpu` rows have none. An ignored sensor:

- does not count as the host's hottest sensor,
- does not fire `temp_high` (and if it was the reason a `temp_high` was open,
  that alert resolves with the host's next hardware report, about five minutes later),
- does not feed the overheating factor of the risk score and the reliability grade,
- is left out of the temperature roll-up's max from the next report on, so the
  chart stops showing a spike that was never real. Points already stored stay.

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
  lines of [Drive temperature](alert-parameters.md#drive-temperature). For the warning line
  and for the critical line, the first of these that is set wins: the disk's own line (kept
  against its serial number, and reaching only a sensor whose disk is known), the host's line
  for its type, the host's line for any drive, the fleet's line for its type and the fleet's
  line for any drive. A warning line on its own never makes a sensor critical. A disk with no
  line at any level is held to **Sensor hot ≥** and **Sensor critical ≥**, like every other
  sensor. The page shows the critical line as the sensor's threshold, with the headroom under
  it, and the host's drawer colours its temperature list by the same verdict. The `temp_high`
  alert uses **Temperature (°C)** and the reliability grade uses **Sensor critical ≥ (°C)** for
  these sensors, as for any other.
- **How a `drivetemp` sensor finds its disk.** The Linux agent reads sysfs. The sensor's chip
  name (`drivetemp-scsi-0-0`) is built from the disk's SCSI address, and the agent matches it
  to the disk behind that address, which it then names in the sensor's row (`sda · SSD`). The
  disk's type and serial number come from the SMART entry of the same report. When the agent
  cannot tell which disk a sensor reads, the lines for any other drive apply, and the row says
  *disk not identified* once a drive line is set at any level. That happens with an older agent
  that does not name the disk, with a disk that has no SMART entry in the report, and with two
  sensors whose chip names are the same.
- **A limit that is not a temperature is ignored.** An NVMe drive that sets no threshold for
  a sensor reports 65535 K, which is 65261.85 °C, and a drivetemp sensor with no limit reports 0.
  Neither is a temperature. A limit outside 1 to 150 °C is dropped: the agent does not send it,
  the server drops it on the way in, and the page ignores one an older agent stored. The sensor
  then has no threshold of its own, like any sensor that reports none.

## The temperature timeline

Expand a row (the caret in the **Sensors** column) and you get two things: the
per-sensor table, and above it a full temperature timeline for that host —
**Min / Avg / Max** per point, so you see the envelope rather than an average
that hides the peaks.

The table lists the host's 16 hottest sensors, hottest first, even when the **Sensors**
count is higher. Its columns are **Sensor**, **Temp**, **Type**, **Critical**, **State** and
**Action**. A sensor with a critical limit of its own turns amber within 10 °C of it and red
at or above it. A sensor held to drive lines turns amber at the warning line and red at
the critical line. A row with neither is not coloured. **State** reads **Implausible** or
**Ignored**, or stays empty.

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
different stores. The sparkline reads the raw sample ring, which holds about a
day (288 readings) and draws the newest 48; the timeline reads the roll-up, which is
**folded once an hour**.
So on a freshly installed server the sparkline appears within minutes and the
timeline stays empty until the first fold — it says so rather than looking
broken — and the 30-day and 2-year views only become interesting once the
server has been running that long. Nothing is lost in the meantime: folding is
additive, and the roll-up simply starts from the day the host began reporting.

Two things the caption under the chart tells you:

- **Where the history actually starts**, when the host has less than 60% of the
  history of the range you picked. A 2-year view of a host enrolled three
  months ago is three months of data, and the caption says so instead of letting
  the line imply it is the whole story.
- **Whether points were averaged for display.** A full 8-day 5-minute window is
  a few thousand points; the chart folds them to at most 300 so it stays readable. The
  averaging applies to the Avg line only — the Min and Max lines still carry the true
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
  hottest-sensor series for one host, `{ts, temp:{min,avg,max}}` per point. Any
  other tier, or none, answers `daily`. A role limited to part of the fleet gets a
  403 for a host outside it. The metrics equivalent is
  `GET /api/devices/<id>/metrics/rollup`, in the same shape.
- `GET /api/devices/<id>/thermal/rollup?sensor=<type>|<label>&tier=raw|hourly` — one sensor's series in
  the same shape. `type` is `sensor`, `disk` or `gpu` and `label` is the row's label (for example
  `sensor|coretemp Core 0`). `raw` is the last day as reported and `hourly` is 30 days; any other tier
  answers `hourly`. A sensor with no history answers an empty list, and a `sensor` that is not
  `<type>|<label>` answers 400.
- `GET /api/fleet/thermal` — the fleet table, filtered by role and tenant. Each host row
  carries `device_id`, `device`, `monitored`, `max_temp`, `sensor_label`, `sensor_type`,
  `sensors`, `crit_c`, `warn_c`, `headroom`, `hot`, `critical`, `reported_at`, `gpu` (fan,
  utilisation and power, when a GPU is the hottest sensor), `trend` (the newest 48 readings
  of the hottest sensor) and `detail` (up to 16 sensors, hottest first). A `detail` row has
  `label`, `temp`, `type` and `crit`, plus `ignored` or `suspect` when they apply, and, for
  a sensor held to drive lines, `warn`, `level` and, once the disk is known, `disk` and
  `media`. The answer also holds `count`, `hot` and `hw_bands` (the cut-offs the page
  colours by).
- `GET|PATCH /api/devices/<id>/metric-thresholds` — `sensor_ignores` is a list
  of sensor labels to leave out of this host's temperature (up to 64 labels of 64
  characters). PATCH replaces the list; an empty list clears it, and a change is
  written to the audit log. Both verbs need an administrator.
