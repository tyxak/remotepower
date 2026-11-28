"""Resource forecasting + "what changed" diffs over the daily metrics history.

v3.4.0. Pure stdlib, no I/O — the caller (api.py) loads metrics_history.json
and passes the per-device sample list in. Kept side-effect free so it's
trivially unit-testable.

A sample (written by api._maybe_sample_metrics) looks like:

    {
      "date": "2026-05-30", "ts": 1748563200,
      "mounts": [{"path": "/", "used_gb": 12.3, "total_gb": 29.4, "percent": 41.8}],
      "mem_percent": 37.0, "swap_percent": 0,
      "state": {"pkg_upgradable": 4, "ports": ["tcp/22","tcp/443"],
                "reboot_required": false, "failed_units": []}
    }
"""

DAY = 86400

# v3.4.2: ephemeral / tmpfs-style mounts whose usage sawtooths as temp files
# churn. A linear "days to full" projection over them is noise, so they are
# excluded from the forecast by default. Callers may override via `exclude`.
VOLATILE_MOUNTS = ('/tmp', '/var/tmp', '/run', '/dev/shm', '/run/lock', '/run/user')
# Below this least-squares R² the trend is too noisy to trust a fill date.
_MIN_R2 = 0.5

# A fill projection only matters inside an actionable planning window. Past ~2
# years a linear extrapolation of disk growth is both unreliable and not a
# "risk" anyone acts on ("/ fills in 62 months / 2031" is noise, not an alert),
# so beyond this horizon we keep the row but drop the projected date.
_FORECAST_HORIZON_DAYS = 730

# v3.8.0: "has the growth actually stopped?" guard. A one-off spike inside the
# trend window (a big restore, a log burst, a backup run) leaves the
# full-window least-squares slope pointing up long after the growth is over, so
# the page keeps projecting an alarming fill date that will never arrive. We
# re-fit the slope over just the most recent window; if that has flattened (or
# reversed), we treat the mount as stalled — keep the row + current usage, but
# drop the projected date and flag it so the UI can say "growth stalled".
_RECENT_WINDOW_DAYS = 7
# Per-day growth below this (GB/day) counts as "not really climbing".
_CLIMB_FLOOR = 0.001
# 8.0.2: a recent climb counts as a new high when its first sample is within this share of the capacity of the highest usage before it.
_NEW_HIGH_TOLERANCE = 0.005


def _is_volatile_mount(path, exclude):
    p = (path or '').rstrip('/') or '/'
    for v in exclude:
        v = v.rstrip('/')
        if p == v or p.startswith(v + '/'):
            return True
    # any sub-mount of /run or /dev (tmpfs territory) is volatile too
    return p.startswith('/run/') or p.startswith('/dev/')


def _r_squared(xs, ys, slope, intercept):
    """Coefficient of determination of the fit. 1.0 = perfect line, ~0 = noise."""
    n = len(ys)
    if n < 2:
        return 0.0
    mean_y = sum(ys) / n
    ss_tot = sum((y - mean_y) ** 2 for y in ys)
    if ss_tot == 0:
        return 1.0  # flat line, perfectly explained
    ss_res = sum((y - (slope * x + intercept)) ** 2 for x, y in zip(xs, ys))
    return max(0.0, 1.0 - ss_res / ss_tot)


def _recent_is_steady_climb(recent, slope, intercept, min_r2):
    """Is the recent window a line that rises day after day, and not a jump that is over?

    Three things hold: at least three samples over two days or more (two points always make a line), a fit that is as clean as the
    disk-fill floor asks of the long-run one, and a typical step between samples that is a climb of at least half the fitted rate. A
    restore of 100 GB five days ago fits a line (R2 0.6) but the typical day grew nothing, and the median step is what says so."""
    if len(recent) < 3 or slope <= _CLIMB_FLOOR or (recent[-1][0] - recent[0][0]) < 2 * DAY:
        return False
    t0 = recent[0][0]
    if _r_squared([(t - t0) / DAY for t, _u in recent], [u for _t, u in recent], slope, intercept) < min_r2:
        return False
    rates = sorted((u2 - u1) / ((t2 - t1) / DAY) for (t1, u1), (t2, u2) in zip(recent, recent[1:]) if t2 > t1)
    if not rates:
        return False
    mid = len(rates) // 2
    median = rates[mid] if len(rates) % 2 else (rates[mid - 1] + rates[mid]) / 2.0
    return median >= 0.5 * slope


def linear_fit(xs, ys):
    """Ordinary least-squares slope + intercept for y = slope*x + intercept.

    Returns (slope, intercept). Returns (0.0, mean) when the points are
    degenerate (fewer than two, or all x identical)."""
    n = len(xs)
    if n < 2:
        return 0.0, (ys[0] if ys else 0.0)
    mean_x = sum(xs) / n
    mean_y = sum(ys) / n
    denom = sum((x - mean_x) ** 2 for x in xs)
    if denom == 0:
        return 0.0, mean_y
    slope = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, ys)) / denom
    intercept = mean_y - slope * mean_x
    return slope, intercept


def forecast_mounts(samples, min_points=3, exclude=None, min_r2=_MIN_R2):
    """Project days-until-full for every mount with a rising trend.

    Fits used_gb against time (in days) and extrapolates to the mount's
    capacity. Returns a list of dicts, one per mount, sorted soonest-to-fill
    first; mounts that are flat or shrinking get days_to_full = None.

        {path, current_gb, total_gb, current_percent,
         trend_gb_per_day, days_to_full, fill_date_ts, points, noisy, r2}

    v3.4.2: ephemeral mounts (`exclude`, default VOLATILE_MOUNTS — /tmp, /run,
    /dev/shm, …) are dropped entirely; a linear fill date over a sawtoothing
    tmpfs is meaningless. For the mounts that remain, a fill date is only
    reported when the least-squares fit is reasonably clean (R² ≥ min_r2);
    a noisy/fluctuating trend keeps the row (current usage is still useful) but
    sets days_to_full = None and noisy = True instead of inventing a date.
    """
    if not samples:
        return []
    exclude = VOLATILE_MOUNTS if exclude is None else tuple(exclude)

    # Gather a per-mount time series: {path: [(ts, used_gb, total_gb), ...]}.
    series = {}
    net_paths = set()   # v3.13.0: paths that are network shares (NFS/SMB/CIFS)
    for s in samples:
        ts = s.get('ts')
        if not isinstance(ts, (int, float)):
            continue
        for m in s.get('mounts') or []:
            path = m.get('path')
            used = m.get('used_gb')
            total = m.get('total_gb')
            if not path or not isinstance(used, (int, float)) or not isinstance(total, (int, float)):
                continue
            if _is_volatile_mount(path, exclude):
                continue   # v3.4.2: skip ephemeral / tmpfs-style mounts
            if m.get('network'):
                net_paths.add(path)
            series.setdefault(path, []).append((ts, float(used), float(total)))

    # Collapse mounts that are the SAME underlying filesystem. btrfs subvolumes
    # (/, /home, /var/log, /srv, …), bind mounts and the like all report identical
    # used_gb/total_gb at every sample, so projecting each mountpoint separately
    # just prints the same disk five times. Group by the latest (used_gb,
    # total_gb) signature and keep one representative mount per filesystem —
    # prefer '/', else the shallowest/shortest path. The collapsed mountpoints are
    # preserved on the row as `shared_mounts` so the UI can still show them.
    def _sig(pts):
        last = max(pts, key=lambda p: p[0])
        return (round(last[1], 2), round(last[2], 2))

    fs_groups = {}
    for path, pts in series.items():
        fs_groups.setdefault(_sig(pts), []).append(path)
    shared = {}
    for paths in fs_groups.values():
        rep = '/' if '/' in paths else sorted(paths, key=lambda p: (p.count('/'), len(p), p))[0]
        shared[rep] = sorted(paths)
    series = {rep: series[rep] for rep in shared}

    out = []
    for path, pts in series.items():
        if len(pts) < min_points:
            continue
        pts.sort(key=lambda p: p[0])
        t0 = pts[0][0]
        xs = [(t - t0) / DAY for t, _u, _tot in pts]
        ys = [u for _t, u, _tot in pts]
        total = pts[-1][2]
        cur = pts[-1][1]
        slope, intercept = linear_fit(xs, ys)  # GB per day, full window
        r2 = _r_squared(xs, ys, slope, intercept)

        # v3.8.0: re-fit over just the recent window so a stale spike earlier in
        # the window can't keep projecting a fill after growth has stopped.
        recent_slope = None
        accelerating = False
        latest_ts = pts[-1][0]
        recent = [(t, u) for t, u, _tot in pts if t >= latest_ts - _RECENT_WINDOW_DAYS * DAY]
        if len(recent) >= 2 and (recent[-1][0] - recent[0][0]) >= 0.5 * DAY:
            r_t0 = recent[0][0]
            recent_slope, _ri = linear_fit([(t - r_t0) / DAY for t, _u in recent],
                                           [u for _t, u in recent])
            # 8.0.2: a disk that began to fill much faster in the last days. The long-run line is held down by the quiet months before (a
            # disk that grew 0.2 GB a day for 170 days and 12 GB a day for the last ten read "more than 2 years" here while the Checks row
            # said 30 days), and the faster the climb the lower the long-run R2 (60 GB a day for a week: 0.23, "fluctuating"). The date
            # comes from the recent rate when the recent window is a steady climb faster than the long-run line (_recent_is_steady_climb)
            # that starts at the highest usage the mount has had, so the climb back after a clean-up or the rising half of a cycle is
            # left to the long-run line as before.
            earlier = [u for t, u, _tot in pts if t < recent[0][0]]
            accelerating = (recent_slope > slope and total > cur
                            and (not earlier or recent[0][1] >= max(earlier) - _NEW_HIGH_TOLERANCE * total)
                            and _recent_is_steady_climb(recent, recent_slope, _ri, min_r2))

        # "Growth stopped" iff we have a trustworthy recent read and it has
        # flattened/reversed while the long-run trend still points up.
        stalled = (recent_slope is not None and recent_slope <= _CLIMB_FLOOR
                   and slope > _CLIMB_FLOOR)

        days_to_full = None
        fill_ts = None
        noisy = False
        beyond_horizon = False
        projected_rate = None
        # Only forecast a fill when usage is climbing (>1 MB/day),
        # there's headroom left, and recent growth hasn't stalled.
        if slope > _CLIMB_FLOOR and total > cur and not stalled:
            if r2 >= min_r2 or accelerating:
                # Project from whichever rate is current: if the recent window is
                # trustworthy and slower than the long-run trend (decelerating),
                # use it — it gives a realistic horizon instead of an alarmist one.
                proj_slope = slope
                if recent_slope is not None and _CLIMB_FLOOR < recent_slope < slope:
                    proj_slope = recent_slope
                elif accelerating:
                    proj_slope = recent_slope
                projected_rate = proj_slope
                d2f = (total - cur) / proj_slope
                if d2f <= _FORECAST_HORIZON_DAYS:
                    days_to_full = d2f
                    fill_ts = int(pts[-1][0] + d2f * DAY)
                else:
                    # Fills, but so far out (>2y) it isn't an actionable risk —
                    # keep the row (current usage is useful), drop the date.
                    beyond_horizon = True
            else:
                # v3.4.2: trend too noisy to trust a date — show the row, skip
                # the (misleading) projection. e.g. a disk that fluctuates heavily.
                noisy = True

        out.append({
            'path':             path,
            'network':          path in net_paths,   # v3.13.0: NFS/SMB/CIFS share
            'current_gb':       round(cur, 2),
            'total_gb':         round(total, 2),
            'current_percent':  round(100.0 * cur / total, 1) if total else 0.0,
            'trend_gb_per_day': round(slope, 3),
            # Recent-window rate (last _RECENT_WINDOW_DAYS); None if too few
            # recent points. `stalled` = long-run trend is up but recent growth
            # has flattened/reversed, so no fill date is projected.
            'recent_gb_per_day': round(recent_slope, 3) if recent_slope is not None else None,
            'stalled':          stalled,
            'days_to_full':     round(days_to_full, 1) if days_to_full is not None else None,
            # 8.0.2: the rate the date was worked out from (the long-run line, or the recent rate when that is gentler or, for a steady
            # climb from a new high, faster); None when the row has no date.
            'projected_gb_per_day': round(projected_rate, 3) if projected_rate is not None and days_to_full is not None else None,
            'fill_date_ts':     fill_ts,
            'noisy':            noisy,
            'beyond_horizon':   beyond_horizon,
            # Other mountpoints on the same filesystem that were collapsed into
            # this row (btrfs subvolumes, bind mounts) — same disk, shown once.
            'shared_mounts':    shared.get(path, [path]),
            'r2':               round(r2, 2),
            'points':           len(pts),
            # Chartable raw series + fitted line (v3.4.0 Forecast page). `series`
            # is the observed samples as [unix_ts, used_gb]; the least-squares
            # line is y = slope*(days since t0_ts) + intercept — enough to draw a
            # scatter + trend line and extrapolate to capacity.
            'series':           [[int(t), round(u, 2)] for t, u, _tot in pts],
            'slope':            round(slope, 5),
            'intercept':        round(intercept, 3),
            't0_ts':            int(t0),
        })

    # Soonest-to-fill first; never-fills (None) sink to the bottom.
    out.sort(key=lambda r: (r['days_to_full'] is None, r['days_to_full'] or 0))
    return out


# ─── v6.4.2: memory / swap / CPU-load headroom projection ────────────────────
# The daily metric samples have carried mem_percent, swap_percent and
# loadavg_1m + cpu_count next to the mount series since v3.9.0, but only disk
# was ever projected — an operator could see a host trending to 100% memory on
# the Trends chart and had nothing that computed (or could alert on) *when*.
# Same least-squares fit, same R² gate and the same "don't invent a date"
# discipline as forecast_mounts.

# Past this a linear extrapolation of memory/CPU pressure is fiction. These
# series are far less monotone than disk usage (a restart resets them), so the
# actionable window is much shorter than the 2-year disk horizon.
_RESOURCE_HORIZON_DAYS = 180

# Percentage points per day below which the series isn't really climbing — at
# this rate a single point of headroom takes 100 days, so anything slower is
# indistinguishable from flat inside the 180-day horizon.
_RESOURCE_CLIMB_FLOOR = 0.01

# Per-metric ceiling ("this is a problem") and floor ("not worth projecting
# from down here"). Everything is expressed in percent so one row shape covers
# all three: load is normalised to percent-of-cores (load 4 on 4 cores = 100%),
# which is the only reading of a load average that means anything across hosts.
# A projection is only produced for a metric ALREADY past its floor — a host
# creeping from 3% to 5% memory does not need a saturation date.
RESOURCE_DEFS = {
    'memory': {'label': 'Memory',   'ceiling':  90.0, 'floor': 60.0},
    'swap':   {'label': 'Swap',     'ceiling':  80.0, 'floor':  5.0},
    'load':   {'label': 'CPU load', 'ceiling': 100.0, 'floor': 50.0},
}
# Stable presentation order (dict order is an implementation detail callers
# shouldn't rely on for a UI list).
RESOURCE_METRICS = ('memory', 'swap', 'load')


def _finite_num(v):
    """Return v as a float if it is a usable, finite, non-negative number.

    Rejects bools (`isinstance(True, int)` is True, and a boolean percentage is
    garbage rather than 1%), strings, NaN and ±inf. Returns None otherwise, so
    a ragged sample list just contributes fewer points instead of raising."""
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    v = float(v)
    # NaN != NaN; the inf comparison catches ±inf without importing math.
    if v != v or v in (float('inf'), float('-inf')) or v < 0:
        return None
    return v


def _resource_value(sample, metric):
    """Pull one metric out of a daily sample as a percent, or None if absent.

    None is the normal case for a hole in the series (an agent that reported no
    swap that day, a platform with no load average) — callers skip the point.
    """
    if metric == 'memory':
        return _finite_num(sample.get('mem_percent'))
    if metric == 'swap':
        return _finite_num(sample.get('swap_percent'))
    if metric == 'load':
        la = _finite_num(sample.get('loadavg_1m'))
        cores = _finite_num(sample.get('cpu_count'))
        if la is None or not cores:
            # Without a core count a load average has no scale — 4.0 is idle on
            # a 64-core box and on fire on a 2-core one. Drop the point rather
            # than project against a meaningless ceiling.
            return None
        return 100.0 * la / cores
    return None


def forecast_resources(samples, min_points=3, min_r2=_MIN_R2, metrics=None,
                       ceilings=None, floors=None,
                       horizon_days=_RESOURCE_HORIZON_DAYS):
    """Project days-until-saturation for memory, swap and CPU load.

    The counterpart to forecast_mounts for the non-disk series in the same
    metrics_history samples. Returns a list of dicts, one per metric that has
    at least `min_points` usable samples, sorted soonest-to-saturate first:

        {metric, label, unit, current, ceiling, floor, headroom,
         trend_per_day, recent_per_day, stalled, days_to_saturation,
         saturation_date_ts, saturated, noisy, beyond_horizon, below_floor,
         r2, points, series, slope, intercept, t0_ts}

    Same discipline as the disk forecast: a date is only reported when the
    metric is already past its floor, is climbing, the least-squares
    fit is clean (R² >= min_r2), recent growth hasn't stalled, and saturation
    lands inside `horizon_days`. Otherwise the row is still returned (the
    current reading and trend are useful on their own) with
    days_to_saturation = None and the flag saying which gate declined:
    below_floor / noisy / stalled / beyond_horizon.

    A metric already at or over its ceiling is reported with saturated = True
    and days_to_saturation = 0.0 regardless of trend — that is a live problem,
    not a forecast.

    `ceilings` / `floors` are optional {metric: percent} overrides so an
    operator-tunable threshold can be threaded in from the caller (this module
    never imports api.py).
    """
    if not samples:
        return []
    wanted = RESOURCE_METRICS if metrics is None else tuple(metrics)
    ceilings = ceilings or {}
    floors = floors or {}

    out = []
    for metric in wanted:
        defs = RESOURCE_DEFS.get(metric)
        if not defs:
            continue   # unknown metric name — ignore rather than raise
        ceiling = _finite_num(ceilings.get(metric))
        if not ceiling:
            ceiling = defs['ceiling']
        # A floor of 0 is meaningful ("project from anywhere"), so test for
        # None rather than falsiness the way the ceiling does.
        floor = _finite_num(floors.get(metric))
        if floor is None:
            floor = defs['floor']

        pts = []
        for s in samples:
            if not isinstance(s, dict):
                continue
            ts = s.get('ts')
            if not isinstance(ts, (int, float)) or isinstance(ts, bool):
                continue
            val = _resource_value(s, metric)
            if val is None:
                continue   # hole in the series
            pts.append((float(ts), val))
        if len(pts) < min_points:
            continue

        pts.sort(key=lambda p: p[0])
        t0 = pts[0][0]
        xs = [(t - t0) / DAY for t, _v in pts]
        ys = [v for _t, v in pts]
        cur = pts[-1][1]
        latest_ts = pts[-1][0]
        slope, intercept = linear_fit(xs, ys)      # percent per day, full window
        r2 = _r_squared(xs, ys, slope, intercept)

        # Re-fit over just the recent window, exactly as forecast_mounts does,
        # so a spike earlier in the window can't keep projecting a saturation
        # date after the pressure has already come back down.
        recent_slope = None
        recent = [p for p in pts if p[0] >= latest_ts - _RECENT_WINDOW_DAYS * DAY]
        if len(recent) >= 2 and (recent[-1][0] - recent[0][0]) >= 0.5 * DAY:
            r_t0 = recent[0][0]
            recent_slope, _ri = linear_fit([(t - r_t0) / DAY for t, _v in recent],
                                           [v for _t, v in recent])

        stalled = (recent_slope is not None
                   and recent_slope <= _RESOURCE_CLIMB_FLOOR
                   and slope > _RESOURCE_CLIMB_FLOOR)

        days = None
        sat_ts = None
        noisy = False
        beyond_horizon = False
        below_floor = cur < floor
        saturated = cur >= ceiling
        if saturated:
            # Already there — report it as the present-tense problem it is.
            days = 0.0
            sat_ts = int(latest_ts)
        elif slope > _RESOURCE_CLIMB_FLOOR and not stalled and not below_floor:
            if r2 >= min_r2:
                proj_slope = slope
                # Decelerating: prefer the current (gentler) rate over the
                # alarmist full-window one, same as the disk projection.
                if (recent_slope is not None
                        and _RESOURCE_CLIMB_FLOOR < recent_slope < slope):
                    proj_slope = recent_slope
                d2s = (ceiling - cur) / proj_slope
                if d2s <= horizon_days:
                    days = d2s
                    sat_ts = int(latest_ts + d2s * DAY)
                else:
                    beyond_horizon = True
            else:
                # Too noisy to trust a date — keep the row, skip the number.
                noisy = True

        out.append({
            'metric':             metric,
            'label':              defs['label'],
            'unit':               '%',
            'current':            round(cur, 1),
            'ceiling':            round(float(ceiling), 1),
            'floor':              round(float(floor), 1),
            'headroom':           round(max(0.0, ceiling - cur), 1),
            'trend_per_day':      round(slope, 3),
            # Recent-window rate (last _RECENT_WINDOW_DAYS); None when there are
            # too few recent points to re-fit.
            'recent_per_day':     round(recent_slope, 3) if recent_slope is not None else None,
            'stalled':            stalled,
            'days_to_saturation': round(days, 1) if days is not None else None,
            'saturation_date_ts': sat_ts,
            'saturated':          saturated,
            'noisy':              noisy,
            'beyond_horizon':     beyond_horizon,
            'below_floor':        below_floor,
            'r2':                 round(r2, 2),
            'points':             len(pts),
            # Chartable raw series + fitted line, same convention as the mount
            # rows: series is [unix_ts, percent]; the line is
            # y = slope*(days since t0_ts) + intercept.
            'series':             [[int(t), round(v, 1)] for t, v in pts],
            'slope':              round(slope, 5),
            'intercept':          round(intercept, 3),
            't0_ts':              int(t0),
        })

    # Soonest-to-saturate first; metrics that never saturate sink to the bottom.
    out.sort(key=lambda r: (r['days_to_saturation'] is None,
                            r['days_to_saturation'] or 0))
    return out


def _sample_on_or_before(samples, target_ts):
    """Return the latest sample whose ts <= target_ts, or the earliest sample
    if none predates the target (so a short history still yields a baseline)."""
    chosen = None
    for s in samples:
        ts = s.get('ts')
        if not isinstance(ts, (int, float)):
            continue
        if ts <= target_ts:
            if chosen is None or ts > chosen.get('ts', 0):
                chosen = s
    if chosen is None and samples:
        chosen = min(samples, key=lambda s: s.get('ts', 0))
    return chosen


def what_changed(samples, since_days, now):
    """Diff the device's state fingerprint between `since_days` ago and now.

    Returns a structured diff plus a list of human-readable bullet strings:

        {baseline_date, latest_date, changes: [...], detail: {...}}

    `changes` is empty when nothing tracked changed in the window.
    """
    if not samples:
        return {'baseline_date': None, 'latest_date': None,
                'changes': [], 'detail': {}}

    latest = max(samples, key=lambda s: s.get('ts', 0))
    baseline = _sample_on_or_before(samples, now - since_days * DAY)
    if baseline is None or baseline is latest:
        return {'baseline_date': latest.get('date'),
                'latest_date': latest.get('date'),
                'changes': [], 'detail': {}}

    b = baseline.get('state') or {}
    l = latest.get('state') or {}
    changes = []
    detail = {}

    # Packages
    bp, lp = b.get('pkg_upgradable'), l.get('pkg_upgradable')
    if isinstance(bp, int) and isinstance(lp, int) and bp != lp:
        delta = lp - bp
        detail['pkg_upgradable'] = {'from': bp, 'to': lp, 'delta': delta}
        changes.append(
            f"Pending updates {'rose' if delta > 0 else 'fell'} "
            f"{bp} → {lp} ({'+' if delta > 0 else ''}{delta}).")

    # Listening ports
    bports, lports = set(b.get('ports') or []), set(l.get('ports') or [])
    opened = sorted(lports - bports)
    closed = sorted(bports - lports)
    if opened:
        detail['ports_opened'] = opened
        changes.append("Newly listening: " + ", ".join(opened) + ".")
    if closed:
        detail['ports_closed'] = closed
        changes.append("No longer listening: " + ", ".join(closed) + ".")

    # Reboot-required edge
    if bool(b.get('reboot_required')) != bool(l.get('reboot_required')):
        now_req = bool(l.get('reboot_required'))
        detail['reboot_required'] = now_req
        changes.append("Reboot now required." if now_req
                       else "Reboot no longer required (rebooted).")

    # Failed units
    bfu, lfu = set(b.get('failed_units') or []), set(l.get('failed_units') or [])
    newly_failed = sorted(lfu - bfu)
    recovered = sorted(bfu - lfu)
    if newly_failed:
        detail['units_failed'] = newly_failed
        changes.append("Units newly failed: " + ", ".join(newly_failed) + ".")
    if recovered:
        detail['units_recovered'] = recovered
        changes.append("Units recovered: " + ", ".join(recovered) + ".")

    # Disk growth over the window (per mount).
    bmounts = {m.get('path'): m.get('used_gb') for m in (baseline.get('mounts') or [])}
    growth = []
    for m in latest.get('mounts') or []:
        path = m.get('path')
        old = bmounts.get(path)
        new = m.get('used_gb')
        if isinstance(old, (int, float)) and isinstance(new, (int, float)):
            d = round(new - old, 2)
            if abs(d) >= 0.5:   # ignore sub-500MB noise
                growth.append({'path': path, 'delta_gb': d})
    if growth:
        detail['disk_growth'] = growth
        for g in growth:
            changes.append(
                f"{g['path']} {'grew' if g['delta_gb'] > 0 else 'shrank'} "
                f"{abs(g['delta_gb'])} GB.")

    return {
        'baseline_date': baseline.get('date'),
        'latest_date':   latest.get('date'),
        'changes':       changes,
        'detail':        detail,
    }
