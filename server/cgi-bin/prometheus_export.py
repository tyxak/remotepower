#!/usr/bin/env python3
"""
RemotePower Prometheus Exporter — v1.7.0

Standalone module imported by api.py. Renders the /api/metrics endpoint
as Prometheus text exposition format 0.0.4.

Docs: https://prometheus.io/docs/instrumenting/exposition_formats/

Metric families exposed:

    remotepower_info
    remotepower_devices_total
    remotepower_devices_online
    remotepower_device_online{device,name,group,os}
    remotepower_device_last_seen_timestamp_seconds{device,name,group}
    remotepower_device_cpu_percent{device,name,group}
    remotepower_device_mem_percent{device,name,group}
    remotepower_device_disk_percent{device,name,group}
    remotepower_device_upgradable_packages{device,name,group,manager}
    remotepower_device_cve_findings{device,name,group,severity}
    remotepower_monitor_up{label,type,target}
    remotepower_monitor_last_check_timestamp_seconds{label,type,target}
    remotepower_scheduled_jobs_total
    remotepower_commands_pending_total
    remotepower_webhook_deliveries_total{status}
    remotepower_webhook_log_size

v6.4.2 added the families below. They cover signals the product already
computed for its own UI but never exported, so a Grafana user could not alert
on a failing drive, a UPS on battery or a stale backup from RemotePower's own
exporter. Each is emitted only when the caller supplies the backing store, so
a trimmed context still produces a valid exposition:

    remotepower_device_temperature_celsius{device,name,group,sensor}
    remotepower_device_temperature_max_celsius{device,name,group}
    remotepower_device_smart_disk_healthy{device,name,group,disk,model}
    remotepower_device_smart_disks_failed{device,name,group}
    remotepower_device_smart_reallocated_sectors{device,name,group,disk}
    remotepower_device_smart_pending_sectors{device,name,group,disk}
    remotepower_device_smart_power_on_seconds{device,name,group,disk}
    remotepower_device_smart_wear_ratio{device,name,group,disk}
    remotepower_device_smart_spare_ratio{device,name,group,disk}
    remotepower_ups_on_battery{device,name,group,ups}
    remotepower_ups_battery_charge_ratio{device,name,group,ups}
    remotepower_ups_load_ratio{device,name,group,ups}
    remotepower_ups_runtime_seconds{device,name,group,ups}
    remotepower_ups_input_volts{device,name,group,ups}
    remotepower_ups_power_watts{device,name,group,ups}
    remotepower_backup_ok{device,name,group,path}
    remotepower_backup_age_seconds{device,name,group,path}
    remotepower_backup_max_age_seconds{device,name,group,path}
    remotepower_device_disk_fill_eta_seconds{device,name,group}
    remotepower_device_risk_score{device,name,group}
    remotepower_risk_devices{level}
    remotepower_device_reliability_score{device,name,group}
    remotepower_reliability_devices{level}
    remotepower_compliance_pass_ratio
    remotepower_compliance_devices_evaluated
    remotepower_device_compliance_pass_ratio{device,name,group}
    remotepower_compliance_check_devices{check,severity,result}

8.0.2 added the families below, for what the newest agents report and no scrape carried. A series is emitted only for a host that reported the thing (a missing series is
"never said", not zero); the rules are the ones of the Checks rows, the digest and the Data Explorer (`counts` of each module, `_device_os_eol`):

    remotepower_device_security_updates{device,name,group,manager}
    remotepower_device_os_eol_days{device,name,group}
    remotepower_device_services_to_restart{device,name,group}
    remotepower_device_browser_extensions{device,name,group}
    remotepower_device_browser_extensions_risky{device,name,group}
    remotepower_device_sql_server_instances{device,name,group}
    remotepower_device_sql_server_unsupported_instances{device,name,group}

Percentages the stores keep as 0-100 (SMART wear, UPS charge, compliance) are
exported as 0-1 ratios and hour counts as seconds, per Prometheus base-unit
convention. The pre-v6.4.2 *_percent families keep their names for
compatibility with existing dashboards and alert rules.

Uptime tracking, user counts, and api key counts can be added later if needed.
"""

import math
import re

import browser_extensions   # 8.0.2: the extensions of a host and the ones that deserve a look
import checks   # v7.0.3: the shared accepted-risk predicate
import nagios_result   # 7.4.9: the state of a stored script result
import service_restarts   # 8.0.2: the services that still run code an update replaced
import sql_server   # 8.0.2: the SQL Server instances of a Windows host


# ── Label escaping (per Prometheus spec) ──────────────────────────────────────

def _escape_label(value: str) -> str:
    """Escape \\, \", \\n inside label values."""
    if value is None:
        return ''
    s = re.sub(r'[\x00-\x09\x0b-\x1f\x7f\x85]+', ' ', str(value))     # 8.0.2: a carriage return or another control character is no part of a name, and a reader that splits on it would see a second line
    return s.replace('\\', '\\\\').replace('"', '\\"').replace('\n', '\\n')


def _labels(pairs: dict) -> str:
    """Render a dict of label=value pairs."""
    if not pairs:
        return ''
    parts = [f'{k}="{_escape_label(v)}"' for k, v in pairs.items() if v is not None and v != '']
    if not parts:
        return ''
    return '{' + ','.join(parts) + '}'


def _metric(name: str, labels: dict, value) -> str:
    return f'{name}{_labels(labels)} {value}'


# ── Main generator ────────────────────────────────────────────────────────────

def generate_metrics(ctx: dict) -> str:
    """
    Build the full text exposition payload.

    ctx must contain:
      - server_version
      - now (unix ts)
      - online_ttl (seconds — devices with last_seen within this are "online")
      - devices  : dict of device_id -> device record
      - monitors : list of {label, type, target}
      - monitor_state : dict keyed by label with {'up': bool, 'last': ts}
      - schedule : list
      - pending_cmds : dict device_id -> list
      - webhook_log : list of {ts, event, status, ...}
      - webhook_log_cap : int
      - cve_findings : dict device_id -> {findings, scanned_at}
      - cve_ignore : dict vuln_id -> {scope, ...}

    Optional (v6.4.2) — omit any of these and its families are simply not
    emitted; the rest of the exposition is unaffected:
      - hardware       : hardware.json — dict device_id -> {smart, hardware:
                         {temps}, gpus, ups}
      - backup_state   : backup_state.json — dict '<device_id>:<path>' ->
                         {ok, age_h}
      - backup_monitors: config `backup_monitors` list, for the per-path
                         max_age_hours threshold
      - disk_fill_eta  : dict device_id -> days-to-full (_disk_fill_eta)
      - risk           : list of {device_id, device_name, score, level}
      - reliability    : list of {device_id, name, score, level}
      - compliance     : the _compute_compliance() report dict
    """
    lines = []
    now         = ctx['now']
    online_ttl  = ctx['online_ttl']
    devices     = ctx['devices']
    version     = ctx['server_version']

    # v4.4.0 (RELIABILITY): a single corrupt store record must not 500 the whole
    # scrape. Keep only well-formed dict records here so every downstream
    # `d.get(...)` loop is safe; the handler also wraps this in try/except.
    if isinstance(devices, dict):
        devices = {k: v for k, v in devices.items() if isinstance(v, dict)}
    else:
        devices = {}

    # ── Build-info gauge ───────────────────────────────────────────────────────
    lines.append('# HELP remotepower_info Server build information.')
    lines.append('# TYPE remotepower_info gauge')
    lines.append(_metric('remotepower_info', {'version': version}, 1))

    # ── Device totals ──────────────────────────────────────────────────────────
    online_count = sum(
        1 for d in devices.values()
        if (now - (d.get('last_seen') or 0)) < online_ttl
    )
    lines.append('# HELP remotepower_devices_total Total enrolled devices.')
    lines.append('# TYPE remotepower_devices_total gauge')
    lines.append(f'remotepower_devices_total {len(devices)}')

    lines.append('# HELP remotepower_devices_online Currently online devices.')
    lines.append('# TYPE remotepower_devices_online gauge')
    lines.append(f'remotepower_devices_online {online_count}')

    # ── Per-device metrics ─────────────────────────────────────────────────────
    lines.append('# HELP remotepower_device_online Whether device is currently online (1/0).')
    lines.append('# TYPE remotepower_device_online gauge')
    for dev_id, d in devices.items():
        is_online = int((now - (d.get('last_seen') or 0)) < online_ttl)
        lines.append(_metric(
            'remotepower_device_online',
            {
                'device': dev_id,
                'name':   d.get('name', dev_id),
                'group':  d.get('group', ''),
                'os':     d.get('os', ''),
            },
            is_online,
        ))

    lines.append('# HELP remotepower_device_last_seen_timestamp_seconds Last heartbeat time.')
    lines.append('# TYPE remotepower_device_last_seen_timestamp_seconds gauge')
    for dev_id, d in devices.items():
        lines.append(_metric(
            'remotepower_device_last_seen_timestamp_seconds',
            {'device': dev_id, 'name': d.get('name', dev_id), 'group': d.get('group', '')},
            d.get('last_seen') or 0,
        ))

    # CPU/MEM/DISK from latest sysinfo
    _emit_metric_family(
        lines,
        devices,
        'remotepower_device_cpu_percent',
        'CPU utilization percentage.',
        lambda d: (d.get('sysinfo') or {}).get('cpu_percent'),
    )
    _emit_metric_family(
        lines,
        devices,
        'remotepower_device_mem_percent',
        'Memory utilization percentage.',
        lambda d: (d.get('sysinfo') or {}).get('mem_percent'),
    )
    _emit_metric_family(
        lines,
        devices,
        'remotepower_device_disk_percent',
        'Root filesystem usage percentage.',
        lambda d: (d.get('sysinfo') or {}).get('disk_percent'),
    )

    # ── v7.0.3: the rest of the per-host scalars ───────────────────────────────
    # The three above were the whole per-host numeric export. Everything below is
    # already collected by every agent, already stored, and already rendered in
    # the device drawer — it just never reached Prometheus, so a Grafana user
    # could alert on CPU and not on swap, and could not draw a single absolute
    # figure because none of the denominators were exported.
    for _name, _help, _key in (
        ('remotepower_device_swap_percent', 'Swap utilization percentage.',
         'swap_percent'),
        ('remotepower_device_loadavg_1m', 'One-minute load average.',
         'loadavg_1m'),
        # 7.4.9: where the CPU time went between two system reports, in percent (Linux agents). Empty for a host that
        # does not report them, so a panel can tell "none" from "zero".
        ('remotepower_device_cpu_iowait_percent', 'Share of the CPU time spent waiting for I/O.', 'cpu_iowait'),
        ('remotepower_device_cpu_steal_percent', 'Share of the CPU time taken by the hypervisor.', 'cpu_steal'),
        ('remotepower_device_fd_percent',
         'Open file descriptors as a percentage of the limit.', 'fd_percent'),
        ('remotepower_device_conntrack_percent',
         'Connection-tracking table usage as a percentage of the limit.',
         'conntrack_percent'),
        # The denominators. Without them a dashboard can show "72% of disk" and
        # never "180 GB of 250 GB", which is the figure a person acts on.
        ('remotepower_device_cpu_count', 'Logical CPUs.', 'cpu_count'),
        ('remotepower_device_memory_total_bytes', 'Total physical memory.',
         'mem_total_mb'),
        ('remotepower_device_disk_total_bytes', 'Total root filesystem size.',
         'disk_total_gb'),
    ):
        _scale = (1024 * 1024 if _key == 'mem_total_mb'
                  else 1024 ** 3 if _key == 'disk_total_gb' else 1)

        def _extract(d, _k=_key, _s=_scale):
            v = (d.get('sysinfo') or {}).get(_k)
            if not isinstance(v, (int, float)) or isinstance(v, bool):
                return None
            return v * _s

        _emit_metric_family(lines, devices, _name, _help, _extract)

    # Counts of things that are wrong, so an alert rule can be written on them
    # without scraping a page. `failed_units` and `mount_issues` are lists in
    # sysinfo; a length is the only useful scalar.
    for _name, _help, _key in (
        ('remotepower_device_failed_units',
         'systemd units in a failed state.', 'failed_units'),
        ('remotepower_device_mount_issues',
         'Mount points reporting a problem.', 'mount_issues'),
    ):
        def _extract_len(d, _k=_key):
            v = (d.get('sysinfo') or {}).get(_k)
            return len(v) if isinstance(v, list) else None

        _emit_metric_family(lines, devices, _name, _help, _extract_len)

    # ── The operator's own textfile-collector values ───────────────────────────
    # `custom_metrics` exists so an operator can push a number of their own from
    # a host. Exporting it is the entire point of collecting it, and it was
    # reaching the device drawer and nothing else. Keyed by metric name, so one
    # family carries all of them.
    lines.append('# HELP remotepower_device_custom_metric '
                 'Operator-defined metric reported by the agent.')
    lines.append('# TYPE remotepower_device_custom_metric gauge')
    for dev_id, d in devices.items():
        cm = (d.get('sysinfo') or {}).get('custom_metrics')
        if not isinstance(cm, dict):
            continue
        for mname, mval in sorted(cm.items())[:64]:
            if isinstance(mval, dict):
                mval = mval.get('value')
            if not isinstance(mval, (int, float)) or isinstance(mval, bool):
                continue
            lines.append(_metric(
                'remotepower_device_custom_metric',
                {'device': dev_id, 'name': d.get('name', dev_id),
                 'group': d.get('group', ''), 'metric': str(mname)[:64]},
                mval,
            ))

    # Patch counts
    lines.append('# HELP remotepower_device_upgradable_packages Pending package upgrades.')
    lines.append('# TYPE remotepower_device_upgradable_packages gauge')
    for dev_id, d in devices.items():
        pkg = (d.get('sysinfo') or {}).get('packages') or {}
        upg = pkg.get('upgradable')
        if not _is_number(upg):
            continue
        lines.append(_metric(
            'remotepower_device_upgradable_packages',
            {
                'device':  dev_id,
                'name':    d.get('name', dev_id),
                'group':   d.get('group', ''),
                'manager': pkg.get('manager', 'unknown'),
            },
            upg,
        ))

    # ── 8.0.2: what the newest agents report ───────────────────────────────────
    def _dl(dev_id, d):
        return {'device': dev_id, 'name': d.get('name', dev_id), 'group': d.get('group', '')}

    def _whole(v):
        return v if isinstance(v, int) and not isinstance(v, bool) and v >= 0 else None

    lines.append('# HELP remotepower_device_security_updates Pending updates the platform calls security fixes (apt, dnf, Windows Update).')
    lines.append('# TYPE remotepower_device_security_updates gauge')
    for dev_id, d in devices.items():
        pkg = (d.get('sysinfo') or {}).get('packages') or {}
        sec = _whole(pkg.get('security_updates'))
        if sec is not None:
            lines.append(_metric('remotepower_device_security_updates', dict(_dl(dev_id, d), manager=pkg.get('manager', 'unknown')), sec))

    lines.append('# HELP remotepower_device_os_eol_days Days until the vendor stops issuing security updates for the operating system (negative once it has).')
    lines.append('# TYPE remotepower_device_os_eol_days gauge')
    for dev_id, days in sorted((ctx.get('os_eol_days') or {}).items()):
        d = devices.get(dev_id)
        if isinstance(d, dict) and isinstance(days, int) and not isinstance(days, bool):
            lines.append(_metric('remotepower_device_os_eol_days', _dl(dev_id, d), days))

    lines.append('# HELP remotepower_device_services_to_restart Services that still run code an update replaced (needrestart).')
    lines.append('# TYPE remotepower_device_services_to_restart gauge')
    for dev_id, d in devices.items():
        n = service_restarts.count((d.get('sysinfo') or {}).get('restart_services'))
        if n is not None:
            lines.append(_metric('remotepower_device_services_to_restart', _dl(dev_id, d), n))

    lines.append('# HELP remotepower_device_browser_extensions Browser extensions on the host.')
    lines.append('# TYPE remotepower_device_browser_extensions gauge')
    lines.append('# HELP remotepower_device_browser_extensions_risky Browser extensions that deserve a look (every site with cookies or history, native messaging, request control, debugger, management).')
    lines.append('# TYPE remotepower_device_browser_extensions_risky gauge')
    ext_rows = []
    for dev_id, d in devices.items():
        c = browser_extensions.counts((d.get('sysinfo') or {}).get('browser_extensions'))
        if c:
            lines.append(_metric('remotepower_device_browser_extensions', _dl(dev_id, d), c[0]))
            ext_rows.append(_metric('remotepower_device_browser_extensions_risky', _dl(dev_id, d), c[1]))
    lines.extend(ext_rows)

    lines.append('# HELP remotepower_device_sql_server_instances SQL Server instances on the host.')
    lines.append('# TYPE remotepower_device_sql_server_instances gauge')
    lines.append('# HELP remotepower_device_sql_server_unsupported_instances SQL Server instances on a release Microsoft no longer issues security updates for.')
    lines.append('# TYPE remotepower_device_sql_server_unsupported_instances gauge')
    sql_rows = []
    for dev_id, d in devices.items():
        c = sql_server.counts((d.get('sysinfo') or {}).get('sql_server'), now)
        if c:
            lines.append(_metric('remotepower_device_sql_server_instances', _dl(dev_id, d), c[0]))
            sql_rows.append(_metric('remotepower_device_sql_server_unsupported_instances', _dl(dev_id, d), c[1]))
    lines.extend(sql_rows)

    # ── CVE findings per severity ──────────────────────────────────────────────
    lines.append('# HELP remotepower_device_cve_findings CVE findings by severity (excludes ignored).')
    lines.append('# TYPE remotepower_device_cve_findings gauge')
    cve_findings_all = ctx.get('cve_findings') or {}
    ignore_data      = ctx.get('cve_ignore') or {}
    for dev_id, d in devices.items():
        entry = cve_findings_all.get(dev_id) or {}
        findings = entry.get('findings') or []
        counts = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'unknown': 0}
        for f in findings:
            if not isinstance(f, dict):
                continue   # v4.4.0: skip a malformed finding, don't break the scrape
            vid = f.get('vuln_id')
            ig = ignore_data.get(vid)
            if checks.cve_ignore_applies(
                    ig, dev_id, (d or {}).get('tenant') or 'default'):
                continue
            sev = f.get('severity', 'unknown')
            counts[sev if sev in counts else 'unknown'] += 1
        for sev, n in counts.items():
            lines.append(_metric(
                'remotepower_device_cve_findings',
                {
                    'device':   dev_id,
                    'name':     d.get('name', dev_id),
                    'group':    d.get('group', ''),
                    'severity': sev,
                },
                n,
            ))

    # ── Monitor state ──────────────────────────────────────────────────────────
    monitors      = ctx.get('monitors') or []
    monitor_state = ctx.get('monitor_state') or {}
    lines.append('# HELP remotepower_monitor_up Whether a configured monitor target is up.')
    lines.append('# TYPE remotepower_monitor_up gauge')
    for m in monitors:
        state = monitor_state.get(m.get('label', '')) or {}
        lines.append(_metric(
            'remotepower_monitor_up',
            {'label': m.get('label', ''), 'type': m.get('type', ''), 'target': m.get('target', '')},
            int(bool(state.get('up', True))),
        ))

    lines.append('# HELP remotepower_monitor_last_check_timestamp_seconds Last check ts per monitor.')
    lines.append('# TYPE remotepower_monitor_last_check_timestamp_seconds gauge')
    for m in monitors:
        state = monitor_state.get(m.get('label', '')) or {}
        lines.append(_metric(
            'remotepower_monitor_last_check_timestamp_seconds',
            {'label': m.get('label', ''), 'type': m.get('type', ''), 'target': m.get('target', '')},
            state.get('last', 0),
        ))

    # ── v1.8.0: Service monitoring ─────────────────────────────────────────────
    services_all = ctx.get('services') or {}
    lines.append('# HELP remotepower_service_active Whether a watched systemd unit is active (1/0).')
    lines.append('# TYPE remotepower_service_active gauge')
    for dev_id, entry in services_all.items():
        dev = devices.get(dev_id) or {}
        for svc in (entry.get('services') or []):
            lines.append(_metric(
                'remotepower_service_active',
                {
                    'device': dev_id,
                    'name':   dev.get('name', dev_id),
                    'group':  dev.get('group', ''),
                    'unit':   svc.get('unit', ''),
                    'sub':    svc.get('sub', ''),
                },
                int(svc.get('active') == 'active'),
            ))

    # Device-level aggregates (useful for "any service down on device X")
    lines.append('# HELP remotepower_services_down_total Number of watched services currently not active per device.')
    lines.append('# TYPE remotepower_services_down_total gauge')
    for dev_id, entry in services_all.items():
        dev = devices.get(dev_id) or {}
        svcs = entry.get('services') or []
        down = sum(1 for s in svcs if s.get('active') != 'active')
        lines.append(_metric(
            'remotepower_services_down_total',
            {'device': dev_id, 'name': dev.get('name', dev_id), 'group': dev.get('group', '')},
            down,
        ))

    # ── v1.8.0: Maintenance window status ──────────────────────────────────────
    maint_active = int(ctx.get('maintenance_active_count', 0))
    lines.append('# HELP remotepower_maintenance_windows_active Number of currently-active maintenance windows.')
    lines.append('# TYPE remotepower_maintenance_windows_active gauge')
    lines.append(f'remotepower_maintenance_windows_active {maint_active}')

    # ── Queues and logs ────────────────────────────────────────────────────────
    lines.append('# HELP remotepower_commands_pending_total Commands waiting to be picked up.')
    lines.append('# TYPE remotepower_commands_pending_total gauge')
    pending = ctx.get('pending_cmds') or {}
    lines.append(f'remotepower_commands_pending_total {sum(len(v) for v in pending.values())}')

    lines.append('# HELP remotepower_scheduled_jobs_total Scheduled jobs currently queued.')
    lines.append('# TYPE remotepower_scheduled_jobs_total gauge')
    lines.append(f"remotepower_scheduled_jobs_total {len(ctx.get('schedule') or [])}")

    # Webhook deliveries — derive counts from the log buffer
    # v6.4.2: the log is normally {'entries': [...]} but old deployments carry a
    # bare list, and a corrupt/hand-edited store can be anything at all. Iterating
    # a STRING yields characters, and `'n'.get(...)` raised AttributeError out of
    # generate_metrics — 500ing the ENTIRE /api/metrics scrape, so one malformed
    # store took down every gauge Prometheus reads. Normalise, then skip anything
    # that is not a record.
    wlog = ctx.get('webhook_log')
    if isinstance(wlog, dict):
        wlog = wlog.get('entries')
    if not isinstance(wlog, list):
        wlog = []
    wh_counts = {'ok': 0, 'error': 0, 'other': 0}
    for entry in wlog:
        if not isinstance(entry, dict):
            continue
        st = entry.get('status', '')
        if st == 'error':
            wh_counts['error'] += 1
        # A webhook row's status is the HTTP code ('200'); an EMAIL row's is the
        # literal 'ok' that _log_email writes. Only the first was counted, so
        # every successful email landed in "other" and
        # remotepower_webhook_deliveries_total{status="ok"} under-reported on any
        # install using email delivery.
        elif (isinstance(st, int)
              or (isinstance(st, str)
                  and (st.isdigit() or st.lower() in ('ok', 'success')))):
            wh_counts['ok'] += 1
        else:
            wh_counts['other'] += 1

    lines.append('# HELP remotepower_webhook_deliveries_total Webhook deliveries observed in log buffer.')
    lines.append('# TYPE remotepower_webhook_deliveries_total gauge')
    for k, v in wh_counts.items():
        lines.append(_metric('remotepower_webhook_deliveries_total', {'status': k}, v))

    lines.append('# HELP remotepower_webhook_log_size Current size of the webhook delivery log.')
    lines.append('# TYPE remotepower_webhook_log_size gauge')
    lines.append(f'remotepower_webhook_log_size {len(wlog)}')

    # ── v3.4.1: fleet health score ──────────────────────────────────────────────
    health = ctx.get('health') or {}
    if health:
        # 8.0.2: a caller with no host of its own (a new tenant) has no fleet score, and a line that says `None` would make the whole scrape unreadable
        _fleet_score = health.get('score', 100)
        if isinstance(_fleet_score, (int, float)) and not isinstance(_fleet_score, bool):
            lines.append('# HELP remotepower_fleet_health_score Fleet health score (0-100).')
            lines.append('# TYPE remotepower_fleet_health_score gauge')
            lines.append(f"remotepower_fleet_health_score {_fleet_score}")
        lines.append('# HELP remotepower_device_health_score Per-device health score (0-100).')
        lines.append('# TYPE remotepower_device_health_score gauge')
        for d in health.get('devices', []):
            # v6.4.2: key on the device ID like every other per-device family
            # here. This one carried the operator-editable DISPLAY NAME in the
            # `device` label: two hosts sharing a name (cloned images, default
            # `raspberrypi`/`localhost`, multi-site estates) emitted the same
            # series identity twice, so Prometheus dropped one of them as a
            # duplicate sample and that host had no health score at all — and
            # even with unique names no `on(device)` join against
            # remotepower_device_online/cpu/cve could ever match.
            lines.append(_metric('remotepower_device_health_score',
                         {'device': d.get('device_id', ''),
                          'name':   d.get('device_name') or d.get('device_id', '')},
                         d.get('score', 100)))
        counts = health.get('counts') or {}
        lines.append('# HELP remotepower_attention_items Needs-attention items by severity.')
        lines.append('# TYPE remotepower_attention_items gauge')
        for sev in ('critical', 'warning', 'info'):
            lines.append(_metric('remotepower_attention_items', {'severity': sev},
                                 counts.get(sev, 0)))

    # ── v3.4.1: timeline event counts (last 24h, by kind) ────────────────────────
    evs = (ctx.get('fleet_events') or {}).get('events') or []
    cutoff = now - 86400
    by_kind = {}
    for e in evs:
        if not isinstance(e, dict):
            continue   # v4.4.0: skip a malformed event record
        if (e.get('ts') or 0) >= cutoff:
            k = e.get('event', '') or 'unknown'
            by_kind[k] = by_kind.get(k, 0) + 1
    if by_kind:
        lines.append('# HELP remotepower_timeline_events_24h Fleet events in the last 24h by kind.')
        lines.append('# TYPE remotepower_timeline_events_24h gauge')
        for k, v in sorted(by_kind.items()):
            lines.append(_metric('remotepower_timeline_events_24h', {'event': k}, v))

    # ── v3.4.1: CVEs a pending patch would fix ───────────────────────────────────
    cf = ctx.get('cve_fixable_total')
    if cf is not None:
        lines.append('# HELP remotepower_cve_fixable_total Critical/high CVEs a pending patch would fix.')
        lines.append('# TYPE remotepower_cve_fixable_total gauge')
        lines.append(f'remotepower_cve_fixable_total {cf}')

    # v5.4.1 (F3): availability SLO + error-budget per monitor (for Grafana SLO
    # dashboards / burn-rate alerts).
    slo = ctx.get('slo')
    if isinstance(slo, dict):
        _target = _num(slo.get('target') or 0)
        if _target is not None:
            lines.append('# HELP remotepower_slo_target_percent Configured availability SLO target.')
            lines.append('# TYPE remotepower_slo_target_percent gauge')
            lines.append(f'remotepower_slo_target_percent {_target}')
        mons = slo.get('monitors') or []
        if mons:
            lines.append('# HELP remotepower_monitor_availability_percent Monitor availability over the recent check window.')
            lines.append('# TYPE remotepower_monitor_availability_percent gauge')
            for m in mons:
                _slo_sample(lines, 'remotepower_monitor_availability_percent', {'label': str(m.get('label', ''))}, m.get('availability'))
        # v6.4.2: monitors whose check window is too coarse to resolve the SLO
        # target are skipped — the budget there is binary (100 or 0), so the
        # gauge would flip a service that was up 99.67% straight to "budget
        # exhausted". Same reasoning as the no-data object skip below.
        budget_mons = [m for m in mons if m.get('budget_measurable') is not False]
        if budget_mons:
            lines.append('# HELP remotepower_monitor_slo_budget_remaining_percent Error budget remaining for the monitor (omitted while the check window is too short to resolve the target).')
            lines.append('# TYPE remotepower_monitor_slo_budget_remaining_percent gauge')
            for m in budget_mons:
                _slo_sample(lines, 'remotepower_monitor_slo_budget_remaining_percent', {'label': str(m.get('label', ''))}, m.get('budget_remaining_pct'))
            lines.append('# HELP remotepower_monitor_slo_burn_rate Error-budget burn rate (>1 = over budget).')
            lines.append('# TYPE remotepower_monitor_slo_burn_rate gauge')
            for m in budget_mons:
                _slo_sample(lines, 'remotepower_monitor_slo_burn_rate', {'label': str(m.get('label', ''))}, m.get('burn_rate'))
        # v6.4.0: named SLA/SLO objects (monitor attachments, per-object window).
        # Objects with no measured checks yet are skipped — a 0 would read as a
        # hard breach on a freshly-created object.
        slo_objs = [o for o in (slo.get('objects') or [])
                    if isinstance(o, dict) and o.get('availability') is not None]
        if slo_objs:
            lines.append('# HELP remotepower_slo_object_target_percent Availability target of the SLA/SLO object.')
            lines.append('# TYPE remotepower_slo_object_target_percent gauge')
            for o in slo_objs:
                _slo_sample(lines, 'remotepower_slo_object_target_percent', {'name': str(o.get('name', ''))}, o.get('target'))
            lines.append('# HELP remotepower_slo_object_availability_percent Check-weighted availability of the attached monitors over the object window.')
            lines.append('# TYPE remotepower_slo_object_availability_percent gauge')
            for o in slo_objs:
                _slo_sample(lines, 'remotepower_slo_object_availability_percent', {'name': str(o.get('name', ''))}, o.get('availability'))
            # v6.4.2: same unmeasurable-window skip as the per-monitor budget.
            budget_objs = [o for o in slo_objs if o.get('budget_measurable') is not False]
            if budget_objs:
                lines.append('# HELP remotepower_slo_object_budget_remaining_percent Error budget remaining for the SLA/SLO object (omitted while the window holds too few checks to resolve the target).')
                lines.append('# TYPE remotepower_slo_object_budget_remaining_percent gauge')
                for o in budget_objs:
                    _slo_sample(lines, 'remotepower_slo_object_budget_remaining_percent', {'name': str(o.get('name', ''))}, o.get('budget_remaining_pct'))

    # v5.4.1 (G3): observed control-plane availability over rolling windows.
    # A gap is downtime OR a quiet hour with zero traffic (see the API note).
    cu = ctx.get('control_uptime')
    if isinstance(cu, dict) and cu.get('tracking'):
        wins = cu.get('windows') or {}
        if wins:
            lines.append('# HELP remotepower_control_plane_uptime_percent Observed hours the control plane served a request, over hours tracked.')
            lines.append('# TYPE remotepower_control_plane_uptime_percent gauge')
            for label, w in sorted(wins.items()):
                if isinstance(w, dict):
                    _slo_sample(lines, 'remotepower_control_plane_uptime_percent', {'window': str(label)}, w.get('percent'))

    # ── v6.4.2: hardware telemetry (temperature / SMART / UPS) ─────────────────
    # These have driven the product's own alerts, drawers and risk score since
    # v3.14.0/v4.1.0 but never reached the exporter, so a Grafana user could not
    # alert on a failing drive or a UPS on battery from RemotePower's own
    # metrics. Each block is skipped entirely when the caller does not supply
    # the store, exactly like `health`/`slo` above.
    hardware = ctx.get('hardware')
    if hardware:
        _emit_temperatures(lines, devices, hardware)
        _emit_smart(lines, devices, hardware)
        _emit_ups(lines, devices, hardware)

    # ── 7.4.9: custom monitoring scripts ───────────────────────────────────────
    # Every script result is a state, and a script read as a Nagios plugin also carries performance data, which
    # is what a Grafana panel graphs. Skipped when the caller supplies no definitions (the names).
    scripts = ctx.get('custom_scripts')
    if isinstance(scripts, dict) and scripts:
        _emit_script_results(lines, devices, scripts)

    # ── v6.4.2: backup freshness ───────────────────────────────────────────────
    backup_state = ctx.get('backup_state')
    if backup_state:
        _emit_backups(lines, devices, backup_state, ctx.get('backup_monitors'))

    # ── v6.4.2: predicted disk-fill ────────────────────────────────────────────
    eta = ctx.get('disk_fill_eta')
    if isinstance(eta, dict) and eta:
        lines.append('# HELP remotepower_device_disk_fill_eta_seconds Predicted time until a filesystem reaches 100%; only emitted for hosts already trending full.')
        lines.append('# TYPE remotepower_device_disk_fill_eta_seconds gauge')
        for dev_id, days in eta.items():
            v = _num(days)
            if v is None:
                continue
            lines.append(_metric('remotepower_device_disk_fill_eta_seconds',
                                 _dev_labels(devices, str(dev_id)),
                                 round(v * 86400.0)))

    # ── v6.4.2: risk and reliability lenses ────────────────────────────────────
    # Both are separate from fleet health on purpose (health = Needs-Attention,
    # risk = security posture, reliability = predicted hardware failure), so
    # they get their own families rather than folding into the health score.
    risk = ctx.get('risk')
    if risk:
        _emit_scored_rollup(
            lines, devices, risk,
            'remotepower_device_risk_score', 'remotepower_risk_devices',
            'Per-host security-posture risk score (0-100, higher is worse).',
            'Hosts per risk level.')
    reliability = ctx.get('reliability')
    if reliability:
        _emit_scored_rollup(
            lines, devices, reliability,
            'remotepower_device_reliability_score', 'remotepower_reliability_devices',
            'Per-host predicted failure likelihood (0-100, higher is worse).',
            'Hosts per failure-likelihood level.')

    # ── v6.4.2: baseline compliance ────────────────────────────────────────────
    compliance = ctx.get('compliance')
    if isinstance(compliance, dict) and compliance:
        _emit_compliance(lines, devices, compliance)

    # ── v7.1.0: attack pressure and SSH-gateway use ────────────────────────────
    attack = ctx.get('attack')
    if isinstance(attack, dict) and attack:
        for fam, key, help_text in (
                ('remotepower_device_bruteforce_sources', 'bf_sources',
                 'Sources currently over the brute-force threshold on this host.'),
                ('remotepower_device_known_attackers_unblocked', 'known_bad_unblocked',
                 'Known-abusive sources (IP intel) that attacked this host in the last week and are not blocked.'),
                ('remotepower_device_ip_blocks_active', 'blocks',
                 'Addresses IP intel has blocked on this host right now.')):
            lines.append(f'# HELP {fam} {help_text}')
            lines.append(f'# TYPE {fam} gauge')
            for dev_id, rec in sorted(attack.items()):
                if isinstance(rec, dict):
                    lines.append(_metric(fam, _dev_labels(devices, str(dev_id)),
                                         int(rec.get(key) or 0)))
    sshgw = ctx.get('sshgw')
    if isinstance(sshgw, dict) and sshgw:
        for fam, key, help_text in (
                ('remotepower_sshgw_devices_opted_in', 'opted_in',
                 'Hosts that may be reached through the SSH gateway.'),
                ('remotepower_sshgw_tunnels_connected', 'tunnels',
                 'Opted-in hosts whose agent tunnel is connected.'),
                ('remotepower_sshgw_sessions_24h', 'sessions_24h',
                 'SSH gateway sessions that finished in the last 24 hours.')):
            lines.append(f'# HELP {fam} {help_text}')
            lines.append(f'# TYPE {fam} gauge')
            lines.append(_metric(fam, {}, int(sshgw.get(key) or 0)))

    # ── v7.3.0: the edge feeds and the Cloudflare IP list ──────────────────────
    ti = ctx.get('threat_intel')
    if isinstance(ti, dict) and ti:
        feeds = ti.get('feeds') if isinstance(ti.get('feeds'), dict) else {}
        if feeds:
            lines.append('# HELP remotepower_edge_feed_up 1 when the edge feed\'s last read worked.')
            lines.append('# TYPE remotepower_edge_feed_up gauge')
            for name, f in sorted(feeds.items()):
                lines.append(_metric('remotepower_edge_feed_up', {'feed': name}, int(f.get('up') or 0)))
            lines.append('# HELP remotepower_edge_feed_age_seconds Seconds since the edge feed was last read.')
            lines.append('# TYPE remotepower_edge_feed_age_seconds gauge')
            for name, f in sorted(feeds.items()):
                if f.get('age') is not None:
                    lines.append(_metric('remotepower_edge_feed_age_seconds', {'feed': name}, int(f['age'])))
        bl = ti.get('blocklist') if isinstance(ti.get('blocklist'), dict) else {}
        if bl:
            for fam, key, help_text in (
                    ('remotepower_edge_blocklist_entries', 'entries',
                     'Entries in the Cloudflare IP list RemotePower keeps.'),
                    ('remotepower_edge_blocklist_up', 'up',
                     '1 when the last sync of the Cloudflare IP list did not fail.'),
                    ('remotepower_edge_blocklist_held', 'held',
                     '1 when a sync is held and waits for an operator.'),
                    ('remotepower_edge_bans_active', 'bans',
                     'Addresses banned at the edge by hand or by an automatic block that have not expired.')):
                lines.append(f'# HELP {fam} {help_text}')
                lines.append(f'# TYPE {fam} gauge')
                lines.append(_metric(fam, {}, int(bl.get(key) or 0)))
            if bl.get('age') is not None:
                lines.append('# HELP remotepower_edge_blocklist_sync_age_seconds Seconds since the list was last synced.')
                lines.append('# TYPE remotepower_edge_blocklist_sync_age_seconds gauge')
                lines.append(_metric('remotepower_edge_blocklist_sync_age_seconds', {}, int(bl['age'])))
        if ti.get('attackers_24h') is not None:
            lines.append('# HELP remotepower_ip_intel_attackers_24h Addresses Threat Intel recorded in the last 24 hours.')
            lines.append('# TYPE remotepower_ip_intel_attackers_24h gauge')
            lines.append(_metric('remotepower_ip_intel_attackers_24h', {}, int(ti['attackers_24h'])))

    # ── v6.4.2: per-device uptime/SLA + framework compliance ───────────────────
    # The two posture numbers the product has always computed for its own
    # screens and never let an operator take away.
    _emit_device_uptime(lines, devices, ctx)
    _emit_framework_compliance(lines, ctx)

    # Trailing newline per spec
    lines.append('')
    return '\n'.join(lines)


# ── Shared helpers for the v6.4.2 families ────────────────────────────────────

def _num(value):
    """A finite float, or None for anything that is not a usable sample.

    A NaN/inf sample, or a value Prometheus cannot parse, makes the WHOLE
    scrape invalid — not just that line — so a junk field has to vanish rather
    than be emitted. Numeric strings are accepted because these stores are
    hand-editable JSON as well as agent-written. An integer too big for a float is junk of the same kind: float() of
    it raises OverflowError, which failed the whole scrape.
    """
    if isinstance(value, bool) or value is None:
        return None
    try:
        f = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return f if math.isfinite(f) else None


def _slo_sample(lines, name, labels, raw):
    """One sample of the SLO block. A missing value is 0, as it always was. A value that is not a usable number (a word, a
    list, NaN, an integer too big for a float) leaves the sample out, as in every other family: the SLO store is hand-editable
    JSON too, and one bad record must not fail the whole scrape."""
    value = _num(raw or 0)
    if value is not None:
        lines.append(_metric(name, labels, value))


def _as_items(store):
    """Yield (key, record) over a store that may be a dict-of-id OR a list.

    Every store below is loaded api-side with `load(FILE) or {}` and the risk /
    reliability / compliance rollups are lists of rows, so normalise once here
    instead of guessing per call site. Non-dict rows are dropped: a single
    corrupt record must never break the scrape for the whole fleet.
    """
    if isinstance(store, dict):
        for k, v in store.items():
            if isinstance(v, dict):
                yield str(k), v
    elif isinstance(store, list):
        for v in store:
            if isinstance(v, dict):
                yield str(v.get('device_id') or v.get('id') or ''), v


def _dev_labels(devices, dev_id, extra=None):
    """The {device,name,group} identity every per-device family here shares.

    Keyed on the device ID, never the display name: two hosts can carry the
    same name (cloned images, a default `raspberrypi`) and Prometheus then
    drops one of them as a duplicate series — the v6.4.2 device_health_score
    bug. `name` stays as a decorative label for dashboards.
    """
    d = devices.get(dev_id) or {}
    labels = {'device': dev_id, 'name': d.get('name', dev_id),
              'group': d.get('group', '')}
    if extra:
        labels.update(extra)
    return labels


def _uniq(seen, base):
    """Disambiguate a repeated discriminator label (twin CPU packages, two
    identical NVMe models). Prometheus silently drops a duplicate series, so
    suffixing is the difference between reporting both sensors and losing one.
    """
    name, n = base, 1
    while name in seen:
        n += 1
        name = f'{base} #{n}'
    seen.add(name)
    return name


def _temp_readings(rec):
    """(sensor, celsius) pairs out of one hardware.json record.

    Mirrors what the server treats as thermal input for temp_high: board
    sensors live one level down under `hardware.temps` (reading them flat
    yields [] on every real agent-reported host — the v6.4.1 _hw_temps fix),
    while SMART drives and GPUs sit at the record's top level.
    """
    nested = rec.get('hardware')
    temps = nested.get('temps') if isinstance(nested, dict) else None
    if not isinstance(temps, list):
        temps = rec.get('temps')          # pre-v6.4.1 records / seeded demo data
    if isinstance(temps, list):
        for t in temps:
            if isinstance(t, dict):
                yield str(t.get('label') or 'sensor'), t.get('current_c')
    smart = rec.get('smart')
    if isinstance(smart, list):
        for d in smart:
            if isinstance(d, dict) and d.get('temperature_c') is not None:
                yield f"disk:{d.get('device') or 'unknown'}", d.get('temperature_c')
    gpus = rec.get('gpus')
    if isinstance(gpus, list):
        for g in gpus:
            if isinstance(g, dict) and g.get('temp_c') is not None:
                yield f"gpu:{g.get('name') or 'gpu'}", g.get('temp_c')


def _emit_temperatures(lines, devices, hardware):
    lines.append('# HELP remotepower_device_temperature_celsius Sensor temperature; sensor is the board sensor label, disk:<dev> for a SMART drive, or gpu:<name>.')
    lines.append('# TYPE remotepower_device_temperature_celsius gauge')
    hottest = {}
    for dev_id, rec in _as_items(hardware):
        seen = set()
        for sensor, raw in _temp_readings(rec):
            v = _num(raw)
            if v is None:
                continue
            hottest[dev_id] = max(hottest.get(dev_id, v), v)
            lines.append(_metric('remotepower_device_temperature_celsius',
                                 _dev_labels(devices, dev_id,
                                             {'sensor': _uniq(seen, sensor)}), v))
    lines.append('# HELP remotepower_device_temperature_max_celsius Hottest reading across board sensors, SMART drives and GPUs.')
    lines.append('# TYPE remotepower_device_temperature_max_celsius gauge')
    for dev_id, v in hottest.items():
        lines.append(_metric('remotepower_device_temperature_max_celsius',
                             _dev_labels(devices, dev_id), v))


def _emit_smart(lines, devices, hardware):
    """Per-drive SMART health and the pre-fail counters behind it."""
    rows = []          # (device_id, disk label, entry)
    failed = {}
    for dev_id, rec in _as_items(hardware):
        disks = rec.get('smart')
        if not isinstance(disks, list):
            continue
        failed.setdefault(dev_id, 0)
        seen = set()
        for d in disks:
            if not isinstance(d, dict):
                continue
            rows.append((dev_id, _uniq(seen, str(d.get('device') or 'unknown')), d))
            if d.get('failed'):
                failed[dev_id] += 1
    if not rows and not failed:
        return
    # `failed` is the verdict the server persists on ingest (_smart_disk_failed
    # is the one source of truth for the alert, the NA digest and the badge) —
    # re-deriving the rule here would be a second copy free to drift.
    lines.append('# HELP remotepower_device_smart_disk_healthy Whether the drive passes the server-side SMART verdict (1/0).')
    lines.append('# TYPE remotepower_device_smart_disk_healthy gauge')
    for dev_id, disk, d in rows:
        lines.append(_metric('remotepower_device_smart_disk_healthy',
                             _dev_labels(devices, dev_id,
                                         {'disk': disk,
                                          'model': str(d.get('model') or '')}),
                             int(not d.get('failed'))))

    lines.append('# HELP remotepower_device_smart_disks_failed Drives currently failing the SMART verdict on this host.')
    lines.append('# TYPE remotepower_device_smart_disks_failed gauge')
    for dev_id, n in failed.items():
        lines.append(_metric('remotepower_device_smart_disks_failed',
                             _dev_labels(devices, dev_id), n))

    for name, key, help_text, scale in (
        ('remotepower_device_smart_reallocated_sectors', 'reallocated_sectors',
         'Reallocated sector count (a growing value is a dying drive).', 1),
        ('remotepower_device_smart_pending_sectors', 'pending_sectors',
         'Sectors pending reallocation.', 1),
        ('remotepower_device_smart_power_on_seconds', 'power_on_hours',
         'Drive power-on time.', 3600),
    ):
        lines.append(f'# HELP {name} {help_text}')
        lines.append(f'# TYPE {name} gauge')
        for dev_id, disk, d in rows:
            v = _num(d.get(key))
            if v is None:
                continue
            lines.append(_metric(name, _dev_labels(devices, dev_id, {'disk': disk}),
                                 round(v * scale)))

    # wear_pct / spare_pct are percentages in the store; the exposition carries
    # base units, so they go out as 0-1 ratios.
    for name, key, help_text in (
        ('remotepower_device_smart_wear_ratio', 'wear_pct',
         'Share of the flash write endurance consumed (0-1).'),
        ('remotepower_device_smart_spare_ratio', 'spare_pct',
         'Share of the NVMe remap reserve still available (0-1).'),
    ):
        lines.append(f'# HELP {name} {help_text}')
        lines.append(f'# TYPE {name} gauge')
        for dev_id, disk, d in rows:
            v = _num(d.get(key))
            if v is None:
                continue
            lines.append(_metric(name, _dev_labels(devices, dev_id, {'disk': disk}),
                                 round(v / 100.0, 4)))


# The state a script result is in, as the number a plugin exits with: 0 ok, 1 warning, 2 critical, 3 unknown.
_SCRIPT_STATE_CODE = {'ok': 0, 'warning': 1, 'critical': 2, 'unknown': 3}


def _emit_script_results(lines, devices, scripts):
    """Custom monitoring scripts (7.4.9): the state of each result, and the performance data of a script read as a
    Nagios-style plugin.

    ``remotepower_script_state`` is 0 ok, 1 warning, 2 critical, 3 unknown (a pass-or-fail script is 0 or 2).
    ``remotepower_script_perf_value`` is one sample per performance item with a number; ``unit`` is the plugin's own
    unit text. The script id is a label because two scripts can share a name, and a duplicate series is dropped by
    Prometheus."""
    states, perfs = [], []
    for dev_id, d in devices.items():
        res = d.get('custom_script_results') if isinstance(d, dict) else None
        if not isinstance(res, dict):
            continue
        for sid, r in res.items():
            sdef = scripts.get(sid)
            if not isinstance(r, dict) or not isinstance(sdef, dict):
                continue
            extra = {'script': str(sdef.get('name') or sid), 'script_id': str(sid)}
            states.append((_dev_labels(devices, dev_id, extra), _SCRIPT_STATE_CODE[nagios_result.stored_state(r)]))
            perf = r.get('perf')
            if not isinstance(perf, list):
                continue
            seen = set()
            for p in perf:
                v = _num(p.get('value')) if isinstance(p, dict) else None
                if v is None:
                    continue
                label = _uniq(seen, str(p.get('label') or 'value'))
                perfs.append((_dev_labels(devices, dev_id, dict(extra, label=label, unit=str(p.get('uom') or ''))), v))
    if not states:
        return
    lines.append('# HELP remotepower_script_state State of a custom monitoring script on a host: 0 ok, 1 warning, 2 critical, 3 unknown.')
    lines.append('# TYPE remotepower_script_state gauge')
    for labels, code in states:
        lines.append(_metric('remotepower_script_state', labels, code))
    if perfs:
        lines.append('# HELP remotepower_script_perf_value A performance value a script read as a Nagios-style plugin printed after its "|".')
        lines.append('# TYPE remotepower_script_perf_value gauge')
        for labels, v in perfs:
            lines.append(_metric('remotepower_script_perf_value', labels, v))


def _emit_ups(lines, devices, hardware):
    """UPS / power state. `status` is the raw NUT-style flag string; the
    on-battery gauge applies the same OB/BATT test the ups_on_battery alert
    does so a dashboard and an alert can never disagree."""
    rows = []
    for dev_id, rec in _as_items(hardware):
        upses = rec.get('ups')
        if not isinstance(upses, list):
            continue
        seen = set()
        for u in upses:
            if isinstance(u, dict):
                rows.append((dev_id, _uniq(seen, str(u.get('name') or 'ups')), u))
    if not rows:
        return
    lines.append('# HELP remotepower_ups_on_battery Whether the UPS is running on battery rather than line power (1/0).')
    lines.append('# TYPE remotepower_ups_on_battery gauge')
    for dev_id, ups, u in rows:
        status = str(u.get('status') or '').upper()
        lines.append(_metric('remotepower_ups_on_battery',
                             _dev_labels(devices, dev_id, {'ups': ups}),
                             int('OB' in status or 'BATT' in status)))

    for name, key, help_text, scale in (
        ('remotepower_ups_battery_charge_ratio', 'battery_pct',
         'Battery charge remaining (0-1).', 0.01),
        ('remotepower_ups_load_ratio', 'load_pct',
         'Output load as a share of the UPS rating (0-1).', 0.01),
        ('remotepower_ups_runtime_seconds', 'runtime_s',
         'Estimated runtime left on battery.', 1),
        ('remotepower_ups_input_volts', 'input_v', 'Input line voltage.', 1),
        ('remotepower_ups_power_watts', 'power_w', 'Output power draw.', 1),
    ):
        lines.append(f'# HELP {name} {help_text}')
        lines.append(f'# TYPE {name} gauge')
        for dev_id, ups, u in rows:
            v = _num(u.get(key))
            if v is None:
                continue
            lines.append(_metric(name, _dev_labels(devices, dev_id, {'ups': ups}),
                                 round(v * scale, 4)))


def _emit_backups(lines, devices, state, monitors):
    """Per-device backup freshness.

    backup_state.json is keyed `<device_id>:<path>` — iterating it without
    splitting hands every host every other host's rows (the bug documented on
    posture_signals.stale_backups_by_device).
    """
    thresholds = {}
    if isinstance(monitors, list):
        for m in monitors:
            if isinstance(m, dict) and m.get('path'):
                h = _num(m.get('max_age_hours'))
                if h is not None:
                    thresholds[str(m['path'])] = h
    rows = []
    for key, entry in _as_items(state):
        if ':' not in key:
            continue
        dev_id, path = key.split(':', 1)
        rows.append((dev_id, path or 'unknown', entry))
    if not rows:
        return
    lines.append('# HELP remotepower_backup_ok Whether the watched backup path is present and fresh enough (1/0).')
    lines.append('# TYPE remotepower_backup_ok gauge')
    for dev_id, path, entry in rows:
        lines.append(_metric('remotepower_backup_ok',
                             _dev_labels(devices, dev_id, {'path': path}),
                             int(bool(entry.get('ok', True)))))

    lines.append('# HELP remotepower_backup_age_seconds Age of the newest file at the watched backup path.')
    lines.append('# TYPE remotepower_backup_age_seconds gauge')
    for dev_id, path, entry in rows:
        v = _num(entry.get('age_h'))
        if v is None:
            continue
        lines.append(_metric('remotepower_backup_age_seconds',
                             _dev_labels(devices, dev_id, {'path': path}),
                             round(v * 3600.0)))

    # Only emitted where a configured monitor names the path, so an alert rule
    # comparing the two never silently compares against an invented default.
    lines.append('# HELP remotepower_backup_max_age_seconds Configured freshness threshold for the watched backup path.')
    lines.append('# TYPE remotepower_backup_max_age_seconds gauge')
    for dev_id, path, _entry in rows:
        if path not in thresholds:
            continue
        lines.append(_metric('remotepower_backup_max_age_seconds',
                             _dev_labels(devices, dev_id, {'path': path}),
                             round(thresholds[path] * 3600.0)))


def _emit_scored_rollup(lines, devices, rows, score_name, count_name,
                        score_help, count_help):
    """A {device: score} family plus a {level: n} rollup.

    The risk and reliability lenses share a row shape ({device_id, score,
    level}) and differ only in the field the display name lands in — risk rows
    carry `device_name`, reliability rows carry `name`.
    """
    counts = {'low': 0, 'medium': 0, 'high': 0, 'critical': 0}
    lines.append(f'# HELP {score_name} {score_help}')
    lines.append(f'# TYPE {score_name} gauge')
    seen = set()
    for _key, row in _as_items(rows):
        dev_id = str(row.get('device_id') or '')
        if not dev_id or dev_id in seen:
            continue
        seen.add(dev_id)
        lvl = str(row.get('level') or '')
        if lvl:
            counts[lvl] = counts.get(lvl, 0) + 1
        v = _num(row.get('score'))
        if v is None:
            continue
        labels = _dev_labels(devices, dev_id)
        if dev_id not in devices:
            # The rollup can outlive its device row by up to the cache TTL.
            labels['name'] = row.get('device_name') or row.get('name') or dev_id
        lines.append(_metric(score_name, labels, v))
    lines.append(f'# HELP {count_name} {count_help}')
    lines.append(f'# TYPE {count_name} gauge')
    for lvl in sorted(counts):
        lines.append(_metric(count_name, {'level': lvl}, counts[lvl]))


def _emit_device_uptime(lines, devices, ctx):
    """Per-device uptime % and SLA met/not over the SLA window.

    The rows are pre-computed by the caller (api.py owns the uptime log and the
    maintenance windows); this only formats them. A row whose window is not
    fully COVERED is omitted entirely rather than emitted as 0 — time before a
    device was enrolled is unknown, not downtime, and a 0 there would read as a
    total outage on a dashboard. Same rule _emit_compliance applies to a null
    pass ratio.
    """
    rows = ctx.get('device_uptime')
    if not isinstance(rows, list) or not rows:
        return
    window = str(ctx.get('device_uptime_window') or '30d')
    emitted = False
    for r in rows:
        if not isinstance(r, dict) or not r.get('covered'):
            continue
        pct = _num(r.get('uptime_pct'))
        dev_id = str(r.get('device_id') or '')
        if not dev_id or pct is None:
            continue
        if not emitted:
            lines.append('# HELP remotepower_device_uptime_percent Observed uptime for one device over the SLA window.')
            lines.append('# TYPE remotepower_device_uptime_percent gauge')
            emitted = True
        labels = dict(_dev_labels(devices, dev_id))
        labels['window'] = window
        lines.append(_metric('remotepower_device_uptime_percent', labels, round(pct, 4)))

    met_rows = [r for r in rows
                if isinstance(r, dict) and r.get('covered') and r.get('sla_met') is not None]
    if met_rows:
        lines.append('# HELP remotepower_device_sla_met 1 when the device met its resolved SLA target over the window, else 0.')
        lines.append('# TYPE remotepower_device_sla_met gauge')
        for r in met_rows:
            dev_id = str(r.get('device_id') or '')
            if not dev_id:
                continue
            lines.append(_metric('remotepower_device_sla_met',
                                 _dev_labels(devices, dev_id),
                                 1 if r.get('sla_met') else 0))


def _emit_framework_compliance(lines, ctx):
    """Per-framework compliance score and control counts (CIS, NIST, …).

    Scores and counts ONLY. `compliance.build_report` embeds offending
    HOSTNAMES in each control's evidence string, and a metrics scrape is
    routinely wider-read than the compliance page — so control rows are
    not emitted.
    """
    rep = ctx.get('framework_compliance')
    if not isinstance(rep, dict):
        return
    fws = rep.get('frameworks')
    if not isinstance(fws, dict) or not fws:
        return
    lines.append('# HELP remotepower_compliance_framework_score Compliance score for one framework (0-100).')
    lines.append('# TYPE remotepower_compliance_framework_score gauge')
    for name, fw in fws.items():
        if not isinstance(fw, dict):
            continue
        v = _num(fw.get('score'))
        if v is None:
            continue
        lines.append(_metric('remotepower_compliance_framework_score',
                             {'framework': str(name)}, round(v, 2)))
    lines.append('# HELP remotepower_compliance_framework_controls Controls per outcome for one framework (status: pass, fail or na).')
    lines.append('# TYPE remotepower_compliance_framework_controls gauge')
    for name, fw in fws.items():
        if not isinstance(fw, dict):
            continue
        for status in ('pass', 'fail', 'na'):
            v = _num(fw.get(status))
            if v is None:
                continue
            lines.append(_metric('remotepower_compliance_framework_controls',
                                 {'framework': str(name), 'status': status}, int(v)))


def _emit_compliance(lines, devices, report):
    """Baseline (CIS-style) compliance: the fleet ratio, the per-device ratio,
    and per-check device counts so a dashboard can name the failing control."""
    score = _num(report.get('score'))
    if score is not None:
        lines.append('# HELP remotepower_compliance_pass_ratio Severity-weighted share of baseline checks passing fleet-wide (0-1).')
        lines.append('# TYPE remotepower_compliance_pass_ratio gauge')
        lines.append(f'remotepower_compliance_pass_ratio {round(score / 100.0, 4)}')

    evaluated = _num(report.get('devices_evaluated'))
    if evaluated is not None:
        lines.append('# HELP remotepower_compliance_devices_evaluated Devices with enough telemetry for the baseline to be evaluated.')
        lines.append('# TYPE remotepower_compliance_devices_evaluated gauge')
        lines.append(f'remotepower_compliance_devices_evaluated {int(evaluated)}')

    dev_rows = list(_as_items(report.get('devices')))
    if dev_rows:
        lines.append('# HELP remotepower_device_compliance_pass_ratio Share of applicable baseline checks this host passes (0-1).')
        lines.append('# TYPE remotepower_device_compliance_pass_ratio gauge')
        seen = set()
        for _key, r in dev_rows:
            dev_id = str(r.get('device_id') or '')
            # pct is null when no check applied to the host — a 0 there would
            # read as total failure on a dashboard, so the sample is omitted.
            v = _num(r.get('pct'))
            if not dev_id or dev_id in seen or v is None:
                continue
            seen.add(dev_id)
            lines.append(_metric('remotepower_device_compliance_pass_ratio',
                                 _dev_labels(devices, dev_id), round(v / 100.0, 4)))

    checks = list(_as_items(report.get('checks')))
    if checks:
        lines.append('# HELP remotepower_compliance_check_devices Devices per outcome for one baseline check (result: pass, fail or na).')
        lines.append('# TYPE remotepower_compliance_check_devices gauge')
        for _key, c in checks:
            cid = str(c.get('id') or '')
            if not cid:
                continue
            sev = str(c.get('severity') or 'unknown')
            for result in ('pass', 'fail', 'na'):
                n = _num(c.get(result))
                if n is None:
                    continue
                lines.append(_metric('remotepower_compliance_check_devices',
                                     {'check': cid, 'severity': sev,
                                      'result': result}, int(n)))


def _is_number(v):
    """A value a sample line may carry: a finite number (a bool is not one). Prometheus drops the WHOLE scrape on one line it cannot parse, so a record that holds text where a number
    belongs (a damaged store, a hand-edited file) must cost its own series and never the exposition."""
    return isinstance(v, (int, float)) and not isinstance(v, bool) and math.isfinite(v)


def _emit_metric_family(lines, devices, metric_name, help_text, extractor):
    """Helper to emit a gauge per device when the extractor returns a value."""
    lines.append(f'# HELP {metric_name} {help_text}')
    lines.append(f'# TYPE {metric_name} gauge')
    for dev_id, d in devices.items():
        val = extractor(d)
        if not _is_number(val):
            continue
        lines.append(_metric(
            metric_name,
            {'device': dev_id, 'name': d.get('name', dev_id), 'group': d.get('group', '')},
            val,
        ))
