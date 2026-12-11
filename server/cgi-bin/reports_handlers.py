"""RemotePower — fleet/site posture reports, evidence pack, scheduled + custom report definitions

A bound-module carve-out following the tls_ct_handlers / dmarc_handlers /
rack_ipam_handlers pattern:

  - api.py execs a PRIVATE instance and binds its own ``globals()`` here, so
    every api service is reached as ``A.<name>`` — a DYNAMIC attribute lookup,
    which keeps the test suite's monkeypatching of api.respond / api.save / …
    working, and resolves identically under the CGI (__main__) and
    imported-module (wsgi.py/scheduler.py) models.
  - api.py then from-imports every public + private name back into its own
    globals, so the route tables, main()'s _safe() cadence and scheduler.py's
    CADENCE tuple keep resolving the names unchanged.
  - Calls BETWEEN these functions ALSO go through ``A.`` so a test that patches
    one of them is seen by its caller.

Constants stay in api.py and are read here through A. Pure logic goes in a
sibling module (imported directly, like dmarc_monitor / tls_monitor).
"""

import browser_extensions
import posture_signals
import report_formats
import sql_server


class _ApiNamespace:
    __slots__ = ('_g',)

    def __init__(self, g):
        self._g = g

    def __getattr__(self, name):
        try:
            return self._g[name]
        except KeyError:
            raise AttributeError(f'api namespace has no {name!r}') from None


A = None


def bind(api_globals):
    """Called once by api.py right after importing this module, with
    api's ``globals()``."""
    global A
    A = _ApiNamespace(api_globals)


# ── v3.4.1: fleet posture report ───────────────────────────────────────────────
# One report that binds together the four posture surfaces operators otherwise
# read on separate pages — patches, CVEs, health score, and compliance — so a
# single export (or scheduled email) captures "how is the fleet doing right now".

def _period_activity(devices, now, days=30):
    """Activity over the window plus deltas against the start of it.

    Alerts come from the alert store rather than the fleet-event log on
    purpose: FLEET_EVENTS_FILE caps at MAX_FLEET_EVENTS and spills the overflow
    to a gzip archive nothing reads, so on a busy fleet a month of activity is
    simply not reconstructable from it.

    Opened is counted from `_alert_first_seen`, not `ts` — `ts` is rewritten on
    every coalesced re-fire, so counting it would inflate a noisy week.
    """
    out = {'days': days}
    cutoff = now - days * 86400
    try:
        store = A.load(A.ALERTS_FILE) or {}
        alerts = store.get('alerts', []) if isinstance(store, dict) else []
        visible = set(devices)
        # Scope to the report's own device set; fleet-level alerts (no device)
        # belong to every report.
        mine = [a for a in alerts if isinstance(a, dict)
                and (not a.get('device_id') or a.get('device_id') in visible)]
        out['alerts_opened'] = sum(1 for a in mine
                                   if (A._alert_first_seen(a) or 0) >= cutoff)
        stats = A._alert_resolution_stats(mine, days)
        out['alerts_resolved'] = stats.get('resolved_count', 0)
        out['mttr_median'] = stats.get('mttr_median', 0)
        out['mttr_mean'] = stats.get('mttr_mean', 0)
        out['mtta_mean'] = stats.get('mtta_mean', 0)
    except Exception as e:
        A.sys.stderr.write(f'[remotepower] report period/alerts failed: {e}\n')

    # the scheduled report is built with no signed-in user: it is the operator's own report and reads the whole installation
    system = True if not A.verify_token(A.get_token_from_request())[0] else None

    def _delta(kind, key):
        """Value at the start of the window vs now, from a daily sampler."""
        try:
            # Both daily samplers write {'fleet': [{date, ts, score, …}], …} —
            # verified against _maybe_sample_health / _maybe_sample_compliance
            # rather than assumed. A guessed key here would have returned an
            # empty list forever and the delta would simply never appear, which
            # is indistinguishable from "no history yet".
            # 8.0.2: the series the caller may read. The stored one is the whole installation's; a tenant's administrator or a role limited
            # to some hosts gets the health series of their own hosts and no compliance series (api._fleet_series_for_caller).
            rows = A._fleet_series_for_caller(kind, whole=system)
            rows = [r for r in rows if isinstance(r, dict) and r.get(key) is not None]
            if not rows:
                return None, None
            rows.sort(key=lambda r: r.get('ts') or 0)
            prior = [r for r in rows if (r.get('ts') or 0) <= cutoff]
            # No sample that old yet → report the value without a delta rather
            # than inventing one against the oldest point we happen to have.
            before = prior[-1].get(key) if prior else None
            return before, rows[-1].get(key)
        except Exception as e:
            A.sys.stderr.write(f'[remotepower] report delta {key} failed: {e}\n')
            return None, None

    h_before, h_now = _delta('health', 'score')
    c_before, c_now = _delta('compliance', 'score')
    out['previous'] = {'health_score': h_before, 'compliance_pct': c_before}
    out['delta'] = {
        'health_score': (round(h_now - h_before, 1)
                         if h_before is not None and h_now is not None else None),
        'compliance_pct': (round(c_now - c_before, 1)
                           if c_before is not None and c_now is not None else None),
    }
    try:
        logs = A.load(A.UPDATE_LOGS_FILE) or {}
        applied = 0
        for did, runs in (logs.items() if isinstance(logs, dict) else []):
            if did not in devices:
                continue
            for r in (runs or []):
                if isinstance(r, dict) and int(r.get('ts') or 0) >= cutoff:
                    applied += 1
        out['patches_applied_runs'] = applied
    except Exception as e:
        A.sys.stderr.write(f'[remotepower] report period/patches failed: {e}\n')
    return out


def _threats_section(devices, now, days=30, edge=False):
    """v7.1.0: attacks on the fleet and remote access through the SSH gateway,
    for the report a security reviewer is handed. Both used to live only on
    their own pages. `devices` is already scoped to the caller, and every count
    below is limited to it.

    Brute force: hosts with a source over the alert threshold right now.
    Attackers: sources IP intel recorded in the last week, how many a
    reputation service lists as abusive, and how many of those are blocked.
    Gateway: sessions in the period, by how many people, to how many hosts.
    Edge (`edge=True`, only for an unrestricted reader): what Cloudflare and the
    honeypot saw, which belongs to the instance and not to any host."""
    ids = set(devices)
    out = {'days': days, 'bf_hosts': 0, 'bf_sources': 0,
           'attackers': 0, 'known_bad': 0, 'known_bad_unblocked': 0,
           'blocks_active': 0, 'reported': 0, 'top_hosts': [],
           'gw_sessions': 0, 'gw_users': 0, 'gw_hosts': 0, 'gw_hours': 0.0,
           'edge': None, 'detections': None}
    if edge:
        try:
            out['edge'] = A.ip_intel_handlers_mod.edge_report(now, days)
        except Exception:  # nosec B110 — the edge sources are optional
            pass
    try:
        on, thresh, window = A._brute_config()
        if on and A.backend_exists(A.BRUTE_FORCE_FILE):
            bf = A._load_ro(A.BRUTE_FORCE_FILE) or {}
            srcs = set()
            for did in ids:
                rows = A._bf_active(bf.get(did) or {}, now - window, thresh)
                if rows:
                    out['bf_hosts'] += 1
                    srcs.update(r.get('source_ip') for r in rows)
            out['bf_sources'] = len(srcs)
    except Exception:  # nosec B110 — a report section must not fail the report
        pass
    try:
        intel = {d: v for d, v in A.ip_intel_by_device(now).items() if d in ids}
        for k in ('attackers', 'known_bad', 'known_bad_unblocked'):
            out[k] = sum(int(v.get(k) or 0) for v in intel.values())
        st = (A._load_ro(A.IPINTEL_FILE) or {}) if A.backend_exists(A.IPINTEL_FILE) else {}
        out['blocks_active'] = sum(len(v) for d, v in (st.get('blocks') or {}).items()
                                   if d in ids and isinstance(v, dict))
        cutoff = now - days * 86400
        out['reported'] = sum(
            1 for a in (st.get('attackers') or {}).values()
            if isinstance(a, dict) and set(a.get('devices') or {}) & ids
            and any(int(t or 0) >= cutoff for t in (a.get('reported') or {}).values()))
        top = sorted(intel.items(), key=lambda kv: (-kv[1].get('known_bad', 0),
                                                    -kv[1].get('attackers', 0)))[:5]
        out['top_hosts'] = [{'device': (devices.get(d) or {}).get('name') or d,
                             'attackers': v.get('attackers', 0),
                             'known_bad': v.get('known_bad', 0)} for d, v in top]
    except Exception:  # nosec B110 — IP intel is optional
        pass
    try:
        cutoff = now - days * 86400
        rows = [r for r in ((A._load_ro(A.SSHGW_SESSIONS_FILE) or {}).get('sessions') or [])
                if isinstance(r, dict) and r.get('device_id') in ids
                and int(r.get('started') or 0) >= cutoff]
        out['gw_sessions'] = len(rows)
        out['gw_users'] = len({r.get('username') for r in rows})
        out['gw_hosts'] = len({r.get('device_id') for r in rows})
        out['gw_hours'] = round(sum(int(r.get('duration_s') or 0) for r in rows) / 3600, 1)
    except Exception:  # nosec B110 — the gateway is optional
        pass
    # 8.0.0: what the Detections rules found at the last sweep, for the report's hosts, and (8.0.4) what the AI hunt found in the report's period: None while both are off
    try:
        rules_on = A._module_on('detections')
        if rules_on or A.aihunt_handlers_mod.enabled():
            det = {'hosts': 0, 'critical': 0, 'high': 0, 'medium': 0}
            store = (A._load_ro(A.DETECTIONS_FILE) or {}) if rules_on and A.backend_exists(A.DETECTIONS_FILE) else {}
            hunt = A.aihunt_handlers_mod.current(devices, days * 86400)
            for did in ids:
                found = (store.get(did) or {}).get('found') if isinstance(store.get(did), dict) else None
                rows = [f for f in (found if isinstance(found, list) else []) if isinstance(f, dict)] + hunt.get(did, [])
                det['hosts'] += 1 if rows else 0
                for f in rows:
                    if f.get('severity') in ('critical', 'high', 'medium'):
                        det[f['severity']] += 1
            out['detections'] = det
    except Exception:  # nosec B110 — a report section must not fail the report
        pass
    return out


# A pool or array in one of these states is healthy (lower case), the same set the
# Fleet Query's "Storage degraded" facet and the Needs-attention digest use.
_STORAGE_OK = posture_signals.POOL_OK


def _build_fleet_report(site_id=None):
    """Assemble the fleet (or single-site) posture report from data RemotePower
    already holds.

    Reuses the existing single-source-of-truth helpers (_fleet_health,
    _compliance_facts/compliance.build_report, the CVE findings store) rather
    than recomputing, so the report can never disagree with the live pages.
    When `site_id` is given, devices / patches / SLA / CVE / health are scoped to
    that site; compliance is scoped to the caller's visible devices (v6.3.1 —
    was fleet-wide, a cross-scope hostname leak via the evidence strings)."""
    devices = A._load_ro(A.DEVICES_FILE) or {}      # 8.0.2 (perf): the report counts and names hosts, it never writes into one
    if site_id is not None:
        devices = {k: v for k, v in devices.items()
                   if isinstance(v, dict) and (v.get('site') or '') == site_id}
    # v5.7.0 (SECURITY): confine the report to the caller's role scope + tenant.
    # Reached from handle_fleet_report / handle_evidence_pack after require_auth;
    # without this a group/tag/site-scoped operator (or, under multi-tenancy, a
    # tenant user) got fleet-wide device names, worst-10 health, and CVE/patch/
    # SLA aggregates. Mirrors handle_fleet_health's re-filter.
    _pre_scope_n = len(devices)
    devices = A._scope_filter_devices(devices)
    # `site_ids` restricts the CVE + health rosters below. Use the visible id set
    # whenever a site filter is active OR the caller's scope/tenant actually
    # trimmed the fleet; None (all findings) only for a fully-unscoped admin, so
    # the admin path is byte-for-byte unchanged.
    _caller_restricted = len(devices) != _pre_scope_n
    site_ids = (set(devices) if (site_id is not None or _caller_restricted)
                else None)
    now = int(A.time.time())
    ttl = A.get_online_ttl()
    online = sum(1 for d in devices.values()
                 if isinstance(d, dict) and (now - d.get('last_seen', 0)) < ttl)

    with_patches = 0
    total_pending = 0
    # 8.0.2: the part of the pending count that the platform calls security fixes (apt's security pocket, dnf --security, and for a Windows host the updates in the category Security
    # Updates or with a severity). The summary asked for `security_pending` since 7.5.0 and nothing built it.
    security_pending = 0
    security_devices = 0
    for d in devices.values():
        _pkg = (d.get('sysinfo') or {}).get('packages') or {}
        up = _pkg.get('upgradable')
        if isinstance(up, int) and up > 0:
            with_patches += 1
            total_pending += up
        _sec = _pkg.get('security_updates')
        if isinstance(_sec, int) and not isinstance(_sec, bool) and _sec > 0:
            security_devices += 1
            security_pending += _sec

    cve = {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'devices_affected': 0, 'kev_count': 0, 'kev_hosts': 0}
    _kev_ids = A._kev_epss()[0]      # CISA's list of CVEs seen exploited; empty until the feed has been fetched (8.0.2: the summary asked for `kev_count` and nothing built it)
    # v3.4.2: apply the per-device CVE ignore list exactly like the live CVE
    # page (handle_cve_findings) so the posture report can't over-count by the
    # ignored set. Iterate items() to keep the device id apply_ignore_list needs.
    cve_ignore = A.load(A.CVE_IGNORE_FILE) or {}
    _all_hosts = A._load_ro(A.DEVICES_FILE) or {}
    for did, rec in (A.load(A.CVE_FINDINGS_FILE) or {}).items():
        if site_ids is not None and did not in site_ids:
            continue
        affected = False
        exploited = False
        findings = (rec or {}).get('findings') or []
        for f in A.cve_scanner.apply_ignore_list(findings, cve_ignore, did, A._device_tenant(_all_hosts.get(did))):
            if f.get('ignored'):
                continue
            sev = str(f.get('severity', '')).lower()
            if sev in ('critical', 'high', 'medium', 'low'):
                cve[sev] += 1
                affected = True
            # a finding that was accepted is left out above, as everywhere a count is shown; whatever its severity, one CISA lists as exploited is counted
            if A.cve_fixes.finding_is_kev(f, _kev_ids):
                cve['kev_count'] += 1
                exploited = True
        if affected:
            cve['devices_affected'] += 1
        if exploited:
            cve['kev_hosts'] += 1

    # 7.5.0: the CVEs in the images of running containers (opt-in trivy scan), a second source beside the host findings. Counts
    # only. `devices` is already the caller's view and the site, so a host outside it is not added up.
    cve['images'] = {'critical': 0, 'high': 0, 'hosts': 0}
    for did, rec in ((A.load(A.IMAGE_CVE_FILE) or {}) if A.backend_exists(A.IMAGE_CVE_FILE) else {}).items():
        if did not in devices or not isinstance(rec, dict):
            continue
        _ic, _ih = posture_signals.image_cve_counts(rec)
        cve['images']['critical'] += _ic
        cve['images']['high'] += _ih
        if _ic or _ih:
            cve['images']['hosts'] += 1

    health = A._fleet_health()
    if site_ids is not None:
        # Scope the health roster + recompute the headline score/grade/counts.
        hdevs = [d for d in health['devices'] if d.get('device_id') in site_ids]
        hscore = round(sum(d['score'] for d in hdevs) / len(hdevs)) if hdevs else 100
        health = {
            'score': hscore, 'grade': A._health_grade(hscore), 'devices': hdevs,
            'counts': {'critical': sum(d.get('critical', 0) for d in hdevs),
                       'warning':  sum(d.get('warning', 0) for d in hdevs),
                       'info':     sum(d.get('info', 0) for d in hdevs)},
        }
    # v6.3.1 (SECURITY): scope compliance to the caller's visible devices too —
    # it was fleet-wide, leaking other scopes'/tenants' hostnames via the
    # offender-list evidence strings. `devices` here is already
    # _scope_filter_devices'd above.
    comp = A.compliance.build_report(A._compliance_facts(devices))
    comp['generated_ts'] = now
    if site_id is not None:
        comp['scope'] = 'fleet'   # compliance frameworks are graded fleet-wide

    # v3.4.1: fleet uptime % over the last 30 days (SLA headline).
    uptime = A.load(A.UPTIME_FILE) or {}
    win = now - 30 * 86400
    # 8.0.2: the SLA card (GET /api/fleet/sla) and the SLA guide leave the one-shot maintenance windows out of the downtime; the headline here counted them as downtime, so the same
    # fleet had two uptime numbers over the same 30 days.
    windows = (A.load(A.MAINT_FILE) or {}).get('windows') or []
    sla_pcts = []
    for did, d in devices.items():
        if not isinstance(d, dict) or d.get('monitored') is False:
            continue
        maint = A._maint_oneshot_intervals(windows, did, d.get('group') or '', win, now, dev=d)
        pct, _down, covered = A._uptime_pct((uptime.get(did) or {}).get('events') or [], win, now, maint_intervals=maint)
        if covered and pct is not None:
            sla_pcts.append(pct)
    fleet_uptime = round(sum(sla_pcts) / len(sla_pcts), 3) if sla_pcts else None

    # v6.4.2 (audit): host security POSTURE in the report. Firewall, sshd
    # hardening and encryption-at-rest reached the Checks page and the risk score
    # but never the artefact an auditor is handed. Aggregated from the sysinfo
    # already loaded above — no extra store reads. Each dimension carries its own
    # "reporting" denominator so an absent signal is never counted as a pass.
    pos = {'firewall_off': [], 'ssh_weak': [], 'autoupdate_off': [],
           'encryption_off': [],
           'firewall_reporting': 0, 'ssh_reporting': 0,
           'autoupdate_reporting': 0, 'encryption_reporting': 0,
           # 8.0.2: an operating system whose vendor has stopped issuing security updates (the verdict of the digest, the compliance report and the risk score; the denominator is the
           # hosts whose release the table knows), a SQL Server on a release Microsoft no longer patches (the hosts that sent a SQL Server report) and browser extensions that deserve a
           # look (the hosts that sent an extension list)
           'os_eol': [], 'sql_eol': [], 'ext_risky': [],
           'os_eol_reporting': 0, 'sql_reporting': 0, 'ext_reporting': 0}
    for did, d in devices.items():
        if not isinstance(d, dict) or d.get('monitored') is False:
            continue
        si = d.get('sysinfo') or {}
        nm = d.get('name', did)
        # v7.0.3: read all three producers. This asked `sysinfo.firewall`,
        # which only the Linux agent writes, so on a Windows-heavy fleet the
        # denominator was zero — and report.js drops a section whose
        # denominator is zero, so the printed report showed NO firewall posture
        # rather than a wrong one. The encryption block below already fanned
        # out; its two neighbours did not.
        _pf = A.checks_mod.posture_flags(si)
        if _pf.get('firewall_active') is not None:
            pos['firewall_reporting'] += 1
            if _pf.get('firewall_active') is False:
                pos['firewall_off'].append(nm)
        _ev = A._device_os_eol(d, None)
        if _ev:
            pos['os_eol_reporting'] += 1
            if _ev['status'] == 'eol':
                pos['os_eol'].append(nm)
        _sq = si.get('sql_server')
        if isinstance(_sq, dict) and isinstance(_sq.get('instances'), list):
            pos['sql_reporting'] += 1
            if any(r['support'] == 'ended' for r in sql_server.lifecycle(_sq, now)):
                pos['sql_eol'].append(nm)
        _bx = browser_extensions.counts(si.get('browser_extensions'))
        if _bx:
            pos['ext_reporting'] += 1
            if _bx[1]:
                pos['ext_risky'].append(nm)
        sc = si.get('ssh_config')
        if isinstance(sc, dict) and sc:
            pos['ssh_reporting'] += 1
            if (str(sc.get('permit_empty_passwords', '')).lower() == 'yes'
                    or str(sc.get('permit_root_login', '')).lower() == 'yes'
                    or str(sc.get('password_authentication', '')).lower() == 'yes'):
                pos['ssh_weak'].append(nm)
        if _pf.get('autoupdate_enabled') is not None:
            pos['autoupdate_reporting'] += 1
            if _pf.get('autoupdate_enabled') is False:
                pos['autoupdate_off'].append(nm)
        # encryption-at-rest: FileVault (macOS bool) / BitLocker (Windows, per OS
        # volume). Present-and-off only; absence is not counted.
        mp = si.get('mac_posture')
        de = si.get('disk_encryption')
        if isinstance(mp, dict) and 'filevault' in mp:
            pos['encryption_reporting'] += 1
            if not mp.get('filevault'):
                pos['encryption_off'].append(nm)
        elif isinstance(de, dict) and isinstance(de.get('encrypted'), bool):
            pos['encryption_reporting'] += 1          # v6.4.3: Linux LUKS
            if not de['encrypted']:
                pos['encryption_off'].append(nm)
        else:
            wp = si.get('win_posture')
            bl = wp.get('bitlocker') if isinstance(wp, dict) else None
            if isinstance(bl, list) and bl:
                pos['encryption_reporting'] += 1
                if any(isinstance(v, dict)
                       and str(v.get('status', '')).lower() not in ('on', 'encrypted')
                       for v in bl):
                    pos['encryption_off'].append(nm)
    # keep the offender lists bounded like the health `worst` list
    for _k in ('firewall_off', 'ssh_weak', 'autoupdate_off', 'encryption_off', 'os_eol', 'sql_eol', 'ext_risky'):
        pos[_k + '_count'] = len(pos[_k])
        pos[_k] = pos[_k][:10]

    # v7.5.0: hardware health and network exposure. Both reached the Fleet Query,
    # the Needs-attention digest and the risk score, and neither reached the
    # document an auditor or a customer is handed. Shaped like the posture block
    # above: a capped list of names with a count, and a "reporting" denominator so
    # a host that never sent the signal is not counted as healthy. Monitored hosts
    # only, like posture. `devices` is already confined to the caller's scope and
    # tenant, and the hardware store is read only for those ids.
    hw_all = A.load(A.HARDWARE_FILE) or {}
    exposure_mutes = (A._config_ro() or {}).get('exposure_mutes') or []
    hwr = {'reporting': 0, 'storage_reporting': 0, 'smart_failed': [],
           'temp_high': [], 'ups_on_battery': [], 'storage_degraded': []}
    exr = {'reporting': 0, 'world_hosts': [], 'world_sockets': 0, 'top': []}
    for did, d in devices.items():
        if not isinstance(d, dict) or d.get('monitored') is False:
            continue
        si = d.get('sysinfo') or {}
        nm = d.get('name', did)
        rec = hw_all.get(did)
        if isinstance(rec, dict) and rec:
            hwr['reporting'] += 1
            if rec.get('_smart_failed'):
                hwr['smart_failed'].append(nm)
            if rec.get('_temp_high'):
                hwr['temp_high'].append(nm)
            if rec.get('_ups_on_battery'):
                hwr['ups_on_battery'].append(nm)
        pools = si.get('storage_health')
        if isinstance(pools, list) and pools:
            hwr['storage_reporting'] += 1
            if any(isinstance(p, dict) and str(p.get('state') or '').strip()
                   and str(p.get('state')).lower() not in _STORAGE_OK for p in pools):
                hwr['storage_degraded'].append(nm)
        ports = si.get('listening_ports')
        if isinstance(ports, list):
            exr['reporting'] += 1
            # A socket the operator muted on the Exposure page is accepted risk,
            # as everywhere else (the check row, the risk score).
            wide = [p for p in ports if isinstance(p, dict) and p.get('scope') == 'world'
                    and not A._exposure_muted(p.get('process'), p.get('proto'),
                                              p.get('port'), exposure_mutes, did)]
            if wide:
                exr['world_hosts'].append(nm)
                exr['world_sockets'] += len(wide)
                labels = []
                for p in wide:
                    lab = f"{p.get('port')}/{p.get('proto') or 'tcp'}"
                    if p.get('process'):
                        lab += f" {p['process']}"
                    if lab not in labels:
                        labels.append(lab)
                exr['top'].append({'device': nm, 'count': len(wide), 'ports': labels[:6]})
    for _k in ('smart_failed', 'temp_high', 'ups_on_battery', 'storage_degraded'):
        hwr[_k + '_count'] = len(hwr[_k])
        hwr[_k] = hwr[_k][:10]
    exr['world_hosts_count'] = len(exr['world_hosts'])
    exr['world_hosts'] = exr['world_hosts'][:10]
    exr['top'] = sorted(exr['top'], key=lambda t: (-t['count'], t['device'].lower()))[:10]

    # v6.4.2: white-labelling. The printable report (report.html) hardcoded the
    # RemotePower name + logo even on an install that had set brand_name /
    # brand_accent, so the one artefact most likely to be sent to a CUSTOMER was
    # the one surface that ignored the operator's branding. Read-only shared
    # config (never mutated here) — the same accessor the patch-SLA block below
    # already uses, so this adds no extra load()/deepcopy on the read path.
    _brand_cfg = A._config_ro() or {}

    out = {
        'generated_ts':   now,
        'server_version': A.SERVER_VERSION,
        'server_name':    A.get_server_name(),
        'brand':          {'name':   _brand_cfg.get('brand_name', ''),
                           'accent': _brand_cfg.get('brand_accent', '')},
        'devices':        {'total': len(devices), 'online': online,
                           'offline': len(devices) - online},
        'sla':            {'days': 30, 'fleet_uptime_pct': fleet_uptime},
        'patches':        {'devices_with_patches': with_patches,
                           'total_pending': total_pending,
                           'security_devices': security_devices,
                           'security_pending': security_pending,
                           # W1-33: hosts currently past a patch-SLA deadline
                           'sla_violations': len(A._eval_patch_sla(
                               devices, A._config_ro(), A._patch_age_stamps(),
                               now)[1])},
        'cve':            cve,
        'health':         {'score': health['score'], 'grade': health['grade'],
                           'worst': health['devices'][:10]},
        'attention':      health['counts'],
        'posture':        pos,
        'hardware':       hwr,
        'exposure':       exr,
        'threats':        _threats_section(
            devices, now,
            # The edge belongs to the instance: a per-site report, or a reader
            # whose role scope or tenant trimmed the fleet, does not get it.
            edge=(site_id is None and not _caller_restricted
                  and A._caller_scope() is None and A._tenant_gate() is None)),
        'compliance':     comp,
        # v6.4.2: what CHANGED, not just where things stand. Every section above
        # is a live counter, so two consecutive weekly reports were
        # indistinguishable — the recipient could not tell whether the team was
        # winning. No new collection: MTTR/MTTA come from the alert store and
        # the deltas from the daily health/compliance history samplers.
        'period':         _period_activity(devices, now),
    }
    if site_id is not None:
        out['site_id'] = site_id
        out['site_name'] = ((A.load(A.SITES_FILE) or {}).get(site_id) or {}).get('name', site_id)
    return out


# v3.14.0: custom report builder — selectable sections + saved definitions.
_REPORT_SECTIONS = ('devices', 'sla', 'patches', 'cve', 'health', 'attention',
                    'posture', 'hardware', 'exposure', 'threats', 'compliance', 'period')
# v6.4.2: sections that cost real money and latency to produce. 
# OUTSIDE the default tuple, because `sections or list(_REPORT_SECTIONS)` would
# otherwise switch AI billing on for every install that has ever saved a report
# definition. Opt-in per definition, and a no-op when AI is disabled.
_REPORT_OPT_IN_SECTIONS = ('summary',)
_ALL_REPORT_SECTIONS = _REPORT_SECTIONS + _REPORT_OPT_IN_SECTIONS


def _report_summary_context(report):
    """The figures the summary model is allowed to see — the report's own
    numbers, nothing else.

    Built as an explicit projection rather than handing over the whole report:
    the report carries per-device rows (names, IPs, scores) and this goes to a
    possibly-cloud provider. `ai_provider.chat` redacts per the privacy config
    on top of this, but the narrower input is the one that cannot leak a
    hostname the operator forgot to redact.
    """
    def _pick(section, *keys):
        src = report.get(section) or {}
        return {k: src.get(k) for k in keys if src.get(k) is not None}

    ctx = {
        'health':     _pick('health', 'score', 'grade'),
        'devices':    _pick('devices', 'total', 'online', 'offline', 'monitored'),
        'attention':  _pick('attention', 'critical', 'warning', 'info'),
        'patches':    _pick('patches', 'devices_with_patches', 'total_pending',
                            'security_pending', 'security_devices'),
        'cve':        _pick('cve', 'critical', 'high', 'medium', 'devices_affected',
                            'kev_count', 'kev_hosts', 'images'),
        'sla':        _pick('sla', 'days', 'fleet_uptime_pct'),
        'compliance': _pick('compliance', 'score', 'passing', 'failing'),
        # v7.5.0: counts only. The lists beside them carry host names, which stay out.
        'posture':    _pick('posture', 'firewall_off_count', 'ssh_weak_count',
                            'autoupdate_off_count', 'encryption_off_count',
                            'os_eol_count', 'sql_eol_count', 'ext_risky_count'),
        'hardware':   _pick('hardware', 'smart_failed_count', 'temp_high_count',
                            'ups_on_battery_count', 'storage_degraded_count'),
        'exposure':   _pick('exposure', 'world_hosts_count', 'world_sockets'),
        'period':     report.get('period') or {},
    }
    if report.get('site_name'):
        ctx['scope'] = f"one site: {report['site_name']}"
    return {k: v for k, v in ctx.items() if v}


def _build_report_summary(report):
    """The narrative paragraph, or a dict saying why there isn't one.

    Never raises and never blocks the report: a provider outage must cost the
    covering paragraph, not the artifact the operator scheduled. The reason is
    RETURNED rather than swallowed, so the email can say "AI summary
    unavailable" instead of silently looking like a report that was never
    configured for one.
    """
    try:
        cfg = A._ai_cfg() or {}
        if not cfg.get('enabled'):
            return {'error': 'AI is disabled in settings'}
        ctx = _report_summary_context(report)
        if not ctx:
            return {'error': 'report has no figures to summarise'}
        # Honour the operator's per-prompt overrides, like every other
        # advisor call. Without this the AI-parameters page could not affect
        # this summary even once it was listed there.
        _rs_params = A._resolve_ai_params('report_summary')
        _rs_kwargs = {
            'system':     A.ai_provider.SYSTEM_PROMPTS['report_summary'],
            'max_tokens': (_rs_params.get('max_tokens') or 600),
        }
        for _p in A._AI_FORWARDED_PARAMS:
            if _rs_params.get(_p) is not None:
                _rs_kwargs[_p] = _rs_params[_p]
        res = A.ai_provider.chat(
            cfg,
            [{'role': 'user',
              'content': 'Fleet posture report figures:\n'
                         + A.json.dumps(ctx, indent=2, default=str)}],
            **_rs_kwargs)
        if not res.get('ok'):
            return {'error': str(res.get('error') or 'AI request failed')[:200]}
        text = str(res.get('text') or '').strip()
        if not text:
            return {'error': 'the model returned an empty summary'}
        return {'text': text[:4000], 'model': res.get('model', ''),
                'generated_ts': int(A.time.time())}
    except Exception as e:                              # pragma: no cover
        return {'error': f'{type(e).__name__}: {str(e)[:160]}'}


def _attach_report_summary(report, sections):
    """Add the narrative to `report` in place when the caller asked for it.

    Separate from _build_fleet_report so the ~30 places that build a report for
    the UI never pay for an AI call they did not ask for.
    """
    if 'summary' not in set(sections or ()):
        return report
    report['summary'] = _build_report_summary(report)
    return report


def _filter_report_sections(report, sections):
    """Keep report metadata + only the requested sections (empty/None = all)."""
    keep = set(sections or ()) & set(_ALL_REPORT_SECTIONS)
    if not keep:
        return report
    # v6.4.2: 'brand' is metadata, not a section — without it here a SECTIONED
    # custom report silently dropped the white-label name/accent and printed as
    # stock RemotePower, which is exactly the report most likely to be sent out.
    out = {k: report[k] for k in ('generated_ts', 'server_version', 'server_name', 'brand')
           if k in report}
    out['sections'] = sorted(keep)
    for k in _ALL_REPORT_SECTIONS:
        if k in keep and k in report:
            out[k] = report[k]
    return out


def _fleet_report_rows(report):
    """Flatten the posture report into rows: (Section, Metric, Value), an empty row, then the hosts with the lowest score. The CSV, the Excel workbook and the PDF are all written
    from these rows (8.0.2), so the three cannot disagree about a figure. A cell is text, a number or '' (never a formula: each writer decides what a cell may be)."""
    rows = []

    def row(cells):
        rows.append(list(cells))

    row(['Section', 'Metric', 'Value'])
    # Tolerate custom reports that omit sections, exactly like the sibling
    # _render_report_email has since v3.14.0. This renderer never got the same
    # treatment, so every ?sections= subset that dropped one of the six blocks
    # below raised an uncaught KeyError out of handle_fleet_report -> HTTP 500 —
    # i.e. the URL the Custom reports "Download" button builds for any saved
    # definition with a box unticked.
    d = report.get('devices') or {}
    h = report.get('health') or {}
    a = report.get('attention') or {}
    sla = report.get('sla') or {}
    p = report.get('patches') or {}
    c = report.get('cve') or {}
    if d:
        row(['Hosts', 'Total', d.get('total', 0)])
        row(['Hosts', 'Online', d.get('online', 0)])
        row(['Hosts', 'Offline', d.get('offline', 0)])
    if h:
        row(['Health', 'Fleet score', h.get('score', 0)])
        row(['Health', 'Grade', h.get('grade', '')])
    if a:
        row(['Attention', 'Critical', a.get('critical', 0)])
        row(['Attention', 'Warning', a.get('warning', 0)])
        row(['Attention', 'Info', a.get('info', 0)])
    if sla:
        # 'sla' is a selectable section that this renderer never emitted at all,
        # so a CSV report including it silently dropped the fleet-uptime headline
        # the JSON and emailed forms both carry. Uncovered fleets report 'N/A'
        # (same idiom as compliance below) rather than nothing — a selected
        # section that writes no row is indistinguishable from a deselected one.
        pct = sla.get('fleet_uptime_pct')
        row(['SLA', f"Fleet uptime ({sla.get('days', 30)}d) %",
             pct if pct is not None else 'N/A'])
    if p:
        row(['Patches', 'Hosts with patches', p.get('devices_with_patches', 0)])
        row(['Patches', 'Total pending', p.get('total_pending', 0)])
        if p.get('security_pending') is not None:
            row(['Patches', 'Hosts with security updates', p.get('security_devices', 0)])
            row(['Patches', 'Security updates pending', p.get('security_pending', 0)])
    if c:
        for sev in ('critical', 'high', 'medium', 'low'):
            row(['CVE', sev.capitalize(), c.get(sev, 0)])
        row(['CVE', 'Hosts affected', c.get('devices_affected', 0)])
        if c.get('kev_count') is not None:
            row(['CVE', 'Known exploited (CISA KEV)', c.get('kev_count', 0)])
            row(['CVE', 'Hosts with a known exploited CVE', c.get('kev_hosts', 0)])
        im = c.get('images') or {}
        if im:
            row(['CVE', 'Container image critical', im.get('critical', 0)])
            row(['CVE', 'Container image high', im.get('high', 0)])
    per = report.get('period') or {}
    if per:
        row(['Period', 'Window (days)', per.get('days', 30)])
        row(['Period', 'Alerts opened', per.get('alerts_opened', 0)])
        row(['Period', 'Alerts resolved', per.get('alerts_resolved', 0)])
        row(['Period', 'MTTR median (s)', per.get('mttr_median', 0)])
        row(['Period', 'MTTR mean (s)', per.get('mttr_mean', 0)])
        row(['Period', 'MTTA mean (s)', per.get('mtta_mean', 0)])
        row(['Period', 'Update runs', per.get('patches_applied_runs', 0)])
        _dl = per.get('delta') or {}
        # '' rather than 0 when there is no comparable sample yet — a 0 delta
        # would read as "no change" when the truth is "not enough history".
        row(['Period', 'Health score change',
             '' if _dl.get('health_score') is None else _dl['health_score']])
        row(['Period', 'Compliance change (pp)',
             '' if _dl.get('compliance_pct') is None else _dl['compliance_pct']])
    # v7.5.0: posture, hardware and exposure. 'posture' has been a selectable
    # section since v6.4.2 and this renderer never emitted it, so a CSV that ticked
    # it wrote nothing, which reads the same as leaving it out.
    pos = report.get('posture') or {}
    for key, label, den in (
            ('firewall_off', 'Host firewall inactive', 'firewall_reporting'),
            ('ssh_weak', 'Weak SSH configuration', 'ssh_reporting'),
            ('autoupdate_off', 'Automatic updates off', 'autoupdate_reporting'),
            ('encryption_off', 'Disk encryption off', 'encryption_reporting'),
            ('os_eol', 'Operating system past its end of life', 'os_eol_reporting'),
            ('sql_eol', 'SQL Server on a release that is no longer patched', 'sql_reporting'),
            ('ext_risky', 'Browser extensions that deserve a look', 'ext_reporting')):
        if pos.get(den):
            row(['Posture', label, pos.get(key + '_count', 0)])
            row(['Posture', label + ' (hosts reporting)', pos.get(den, 0)])
    hwr = report.get('hardware') or {}
    for key, label, den in (
            ('smart_failed', 'SMART-failed disk', 'reporting'),
            ('temp_high', 'Over temperature', 'reporting'),
            ('ups_on_battery', 'UPS on battery', 'reporting'),
            ('storage_degraded', 'Storage pool or array degraded', 'storage_reporting')):
        if hwr.get(den):
            row(['Hardware', label, hwr.get(key + '_count', 0)])
            row(['Hardware', label + ' (hosts reporting)', hwr.get(den, 0)])
    exr = report.get('exposure') or {}
    if exr.get('reporting'):
        row(['Exposure', 'Hosts with a world-reachable port', exr.get('world_hosts_count', 0)])
        row(['Exposure', 'World-reachable sockets', exr.get('world_sockets', 0)])
        row(['Exposure', 'Hosts reporting their ports', exr.get('reporting', 0)])
    th = report.get('threats') or {}
    if th:
        row(['Threats', 'Hosts under brute force now', th.get('bf_hosts', 0)])
        row(['Threats', 'Brute-force sources now', th.get('bf_sources', 0)])
        row(['Threats', 'Attacking sources (7d)', th.get('attackers', 0)])
        row(['Threats', 'Known-abusive sources (7d)', th.get('known_bad', 0)])
        row(['Threats', 'Known-abusive, not blocked', th.get('known_bad_unblocked', 0)])
        row(['Threats', 'Blocks active', th.get('blocks_active', 0)])
        row(['Threats', f"Addresses reported ({th.get('days', 30)}d)", th.get('reported', 0)])
        dt = th.get('detections')
        if isinstance(dt, dict):
            row(['Threats', 'Hosts with a detection finding', dt.get('hosts', 0)])
            row(['Threats', 'Detection findings (critical / high / medium)', '%s / %s / %s' % (dt.get('critical', 0), dt.get('high', 0), dt.get('medium', 0))])
        eg = th.get('edge')
        if isinstance(eg, dict):
            row(['Edge', f"Addresses seen at the edge ({th.get('days', 30)}d)", eg.get('seen', 0)])
            row(['Edge', 'Of those, reported', eg.get('reported', 0)])
            row(['Edge', 'In the Cloudflare IP list now', eg.get('in_list', 0)])
            row(['Edge', 'Edge bans active', eg.get('bans', 0)])
        row(['Remote access', f"SSH gateway sessions ({th.get('days', 30)}d)", th.get('gw_sessions', 0)])
        row(['Remote access', 'Distinct users', th.get('gw_users', 0)])
        row(['Remote access', 'Distinct hosts', th.get('gw_hosts', 0)])
        row(['Remote access', 'Hours connected', th.get('gw_hours', 0)])
    for fw, fwrep in ((report.get('compliance') or {}).get('frameworks') or {}).items():
        row(['Compliance', fw.upper() + ' pass %',
             fwrep.get('score') if fwrep.get('score') is not None else 'N/A'])
    if h:
        row([])
        row(['Worst hosts', 'Score', 'Critical/Warning'])
        for dev in h.get('worst') or []:
            row([dev.get('device_name', ''), dev.get('score', 0),
                 f"{dev.get('critical', 0)}/{dev.get('warning', 0)}"])
    return rows


def _fleet_report_csv_bytes(report):
    """The posture report as a CSV (Section,Metric,Value)."""
    import csv, io
    buf = io.StringIO()
    w = csv.writer(buf)
    for cells in _fleet_report_rows(report):
        # Every cell through _csv_safe, like _csv_emit / handle_patch_report_csv /
        # _fleet_query_bytes already do. This exporter was the one that didn't, and
        # the worst-devices block writes the operator-set display name — a
        # name starting with '=' (or +/-/@) executes as a formula when the fleet or
        # site posture report, the CSV most likely to be mailed to a customer, is
        # opened in Excel/Sheets. Mapping here rather than at each call site so a
        # future row can't reintroduce the gap.
        w.writerow([A._csv_safe(c) for c in cells])
    return buf.getvalue().encode()


# 8.0.2: the formats a report can be sent or downloaded in, and what each is called in a file name and on the wire.
REPORT_FORMATS = {
    'json': ('application/json', 'json'),
    'csv': ('text/csv', 'csv'),
    'xlsx': (report_formats.XLSX_TYPE, 'xlsx'),
    'pdf': (report_formats.PDF_TYPE, 'pdf'),
}


def _fleet_report_file(report, fmt, title='', when=None):
    """(bytes, content type, extension) of the posture report in one of the formats of REPORT_FORMATS. `title` heads the PDF and the workbook; `when` is the UNIX time written in them."""
    when = int(when or A.time.time())
    if fmt == 'csv':
        return _fleet_report_csv_bytes(report), 'text/csv', 'csv'
    if fmt == 'xlsx':
        return report_formats.xlsx_bytes(_fleet_report_rows(report), title=title, created=when), report_formats.XLSX_TYPE, 'xlsx'
    if fmt == 'pdf':
        sub = 'Created ' + A.time.strftime('%Y-%m-%d %H:%M UTC', A.time.gmtime(when))
        return report_formats.pdf_bytes(title, _fleet_report_rows(report), subtitle=sub, created=when), report_formats.PDF_TYPE, 'pdf'
    return A.json.dumps(report, indent=2, default=str).encode(), 'application/json', 'json'


def _send_report_file(data, ctype, filename):
    """Answer with `data` as a download. Never returns: the response is written and the process leaves, as the CSV download has always done."""
    print("Status: 200 OK")
    print(f"Content-Type: {ctype}")
    print(f"Content-Disposition: attachment; filename={filename}")
    print(f"Content-Length: {len(data)}")
    print("Cache-Control: no-store")
    print("X-Content-Type-Options: nosniff")
    print()
    A.sys.stdout.flush()
    A.sys.stdout.buffer.write(data)
    A.sys.stdout.buffer.flush()
    A.sys.exit(0)


def handle_fleet_report():
    """GET /api/report/fleet?format=json|csv|xlsx|pdf — fleet posture report.

    Auth: require_auth (read-only summary, no secrets). The printable view is the
    static report.html page, which fetches this JSON and renders a light document
    with external CSS/JS (CSP-clean) for the browser's Print / Save-as-PDF.

    8.0.2: a CSV, XLSX or PDF is a file that a person takes away, and leaves an entry (who, which report, which format). The JSON that the page draws does not."""
    actor = A.require_auth()
    qs = A.urllib.parse.parse_qs(A._env('QUERY_STRING', '') or '')
    fmt = (qs.get('format') or ['json'])[0].lower()
    report = A._build_fleet_report()
    # v3.14.0: optional ?sections=devices,cve,health filter (custom reports).
    sections = (qs.get('sections') or [''])[0]
    if sections:
        _want = [s.strip() for s in sections.split(',') if s.strip()]
        report = A._filter_report_sections(report, _want)
        # v6.4.2: only when explicitly asked for — an AI call per report view
        # would be a bill nobody agreed to.
        _attach_report_summary(report, _want)
    if fmt in ('csv', 'xlsx', 'pdf'):
        data, ctype, ext = _fleet_report_file(report, fmt, title='Fleet posture report')
        A.audit_log(actor, 'report_download', detail=f'report=fleet format={fmt}')
        _send_report_file(data, ctype, f"fleet-report-{A.time.strftime('%Y%m%d-%H%M%S')}.{ext}")
    A.respond(200, report)


def handle_site_report(site_id):
    """GET /api/report/site/{site_id}?format=json|csv|xlsx|pdf — per-site (customer)
    posture report: the same fleet report scoped to one site. RBAC-scoped — a
    caller can only pull a site whose devices fall within their scope."""
    actor = A.require_auth()
    if not isinstance((A.load(A.SITES_FILE) or {}).get(site_id), dict):
        A.respond(404, {'error': 'site not found'})
    # v5.0.1 (SECURITY): a whole-SITE posture report requires site-level scope.
    # The old check only rejected sites-typed scopes, so a group/tag/host-scoped
    # operator (non-None scope of another type) fell through and pulled the full
    # site's device names/health/CVE/SLA — cross-scope leak. Now: unrestricted
    # ('all', scope is None) OR a sites-scope that covers this site; else 403.
    scope = A._caller_scope()
    if scope is not None and not (
            scope.get('type') == 'sites' and site_id in (scope.get('values') or [])):
        A.respond(403, {'error': 'site outside your role scope'})
    qs = A.urllib.parse.parse_qs(A._env('QUERY_STRING', '') or '')
    fmt = (qs.get('format') or ['json'])[0].lower()
    report = A._build_fleet_report(site_id=site_id)
    if fmt in ('csv', 'xlsx', 'pdf'):
        _name = str(report.get('site_name') or site_id)
        data, ctype, ext = _fleet_report_file(report, fmt, title='Posture report: ' + _name)
        A.audit_log(actor, 'report_download', detail=f'report=site site={site_id} format={fmt}')       # 8.0.2: the file is a person's act
        _send_report_file(data, ctype, f"site-report-{A._site_slugify(report.get('site_name', site_id))}-{A.time.strftime('%Y%m%d-%H%M%S')}.{ext}")
    A.respond(200, report)


def handle_evidence_pack():
    """GET /api/report/evidence?days=N — a compliance EVIDENCE PACK (an administrator or an auditor).

    Bundles the data an auditor asks for into one downloadable JSON document: the
    current fleet posture report (health, patches, CVE, CIS compliance, uptime),
    the compliance-baseline trend, and an audit-log excerpt for the period — all
    from data RemotePower already holds, no recompute. The act of generating it is
    itself audit-logged."""
    actor = A.require_admin_or_auditor_auth()
    qs = A.urllib.parse.parse_qs(A._env('QUERY_STRING', '') or '')
    try:
        days = int((qs.get('days') or ['90'])[0])
    except (TypeError, ValueError, OverflowError):
        days = 90
    days = max(1, min(366, days))
    now = int(A.time.time())
    since = now - days * 86400
    # 8.0.2: the delivered-report archive and the compliance percentage are records of the whole installation with no host in them to cut
    # down by, so only a caller who reads the whole installation gets them. A tenant's administrator, a key or a role limited to some hosts
    # gets the pack of its own hosts and a `limits` note that says what was left out (the same rule as GET /api/report/archive).
    whole = A._caller_reads_whole_installation()
    comp_hist = [s for s in A._fleet_series_for_caller('compliance')
                 if isinstance(s, dict) and int(s.get('ts', 0) or 0) >= since][-days:]
    audit = [e for e in A._audit_entries_for_caller((A.load(A.AUDIT_LOG_FILE) or {}).get('entries') or [])
             if isinstance(e, dict) and int(e.get('ts', 0) or 0) >= since]
    pack = {
        'schema':         'remotepower.evidence.v1',
        'generated_ts':   now,
        'generated_by':   actor,
        'server_name':    A.get_server_name(),
        'server_version': A.SERVER_VERSION,
        'period_days':    days,
        'period_start':   since,
        'posture':        A._build_fleet_report(),
        # v6.4.2: `posture` is TODAY's numbers sitting next to a `period_days`
        # label, which reads like a period summary and is not one. Say so in
        # the document rather than relying on the field name, and ship the
        # reports actually DELIVERED inside the window alongside it — that is
        # the part of the pack that covers the period.
        'posture_note':   'The `posture` block is the CURRENT fleet posture at '
                          'generated_ts, not an average or an end-of-period '
                          'snapshot. Period coverage comes from '
                          'compliance_history, audit_excerpt and '
                          'archived_reports.',
        'archived_reports': _archive_index(since=since, until=now) if whole else [],
        'compliance_history': comp_hist,
        'audit_excerpt':  audit[-2000:],   # cap so the pack can't balloon
        'audit_count':    len(audit),
    }
    if not whole:
        pack['limits'] = ('This pack covers the hosts you may see. The report archive and the compliance history are records of the whole '
                          'installation and have no host in them to cut down by, so they are left out. The audit excerpt holds the entries '
                          'you may read.')
    # v5.4.1 (C4): tamper-evidence signature over the canonical pack (computed
    # before the `signature` field is added; verify = recompute over the pack
    # minus `signature`). Closes the "evidence exports are unsigned" gap.
    pack['signature'] = {
        'alg': 'hmac-sha256',
        'value': A._export_sign(A.json.dumps(pack, sort_keys=True, separators=(',', ':'))),
    }
    A.audit_log(actor, 'evidence_pack_generated', detail=f'period={days}d entries={len(audit)}')
    fmt = (qs.get('format') or ['json'])[0].lower()
    if fmt == 'download':
        data = A.json.dumps(pack, indent=2).encode('utf-8')
        ts = A.time.strftime('%Y%m%d-%H%M%S')
        print("Status: 200 OK")
        print("Content-Type: application/json")
        print(f"Content-Disposition: attachment; filename=evidence-pack-{ts}.json")
        print(f"Content-Length: {len(data)}")
        print("Cache-Control: no-store")
        print("X-Content-Type-Options: nosniff")
        print()
        A.sys.stdout.flush()
        A.sys.stdout.buffer.write(data)
        A.sys.stdout.buffer.flush()
        A.sys.exit(0)
    A.respond(200, pack)


# ── v6.4.2: the report archive ──────────────────────────────────────────────
# Every report path — _build_fleet_report, the evidence pack, the scheduled
# email — computed from live state and threw the result away. Nothing wrote a
# generated report anywhere, and no report endpoint took an as-of date.
#
# That would be recoverable if the inputs had history, but they largely do not:
# fleet health and fleet compliance % are sampled daily, while CVE counts,
# patch backlog and per-framework control pass/fail have no history at all. So
# a past-dated posture report was not merely unstored, it was unreconstructable.
#
# An ISO 27001 auditor asks for the posture report as it stood at the end of
# Q1. The operator had the March email in their inbox — plain text, if it was
# even scheduled — and nothing else: no artifact to hand over, no way to
# regenerate one.
#
# The archive stores what was actually DELIVERED, which is the artifact the
# question is about. Generating a report for the UI still archives nothing.
_REPORT_ARCHIVE_MAX = 60
# A 200-host report serialises to ~12 KB (it is aggregates, not per-device
# rows), so the cap is about retention, not size. The byte guard is a backstop
# against a future section that changes that assumption without anyone noticing.
_REPORT_ARCHIVE_MAX_BYTES = 4 * 1024 * 1024


def _archive_report(report, kind, name='', site=''):
    """Keep a delivered report. Best-effort: an archive failure must never cost
    the operator the delivery that just succeeded."""
    try:
        entry = {
            'id':      'rpt-' + A.secrets.token_hex(6),
            'ts':      int(report.get('generated_ts') or A.time.time()),
            'kind':    str(kind)[:32],
            'name':    A._sanitize_str(str(name or ''), 64),
            'site':    A._sanitize_str(str(site or ''), 64),
            'site_name': A._sanitize_str(str(report.get('site_name') or ''), 96),
            'sections': sorted(report.get('sections')
                               or [k for k in _ALL_REPORT_SECTIONS if k in report]),
            'health':  ((report.get('health') or {}).get('score')),
            'report':  report,
        }
        with A._LockedUpdate(A.REPORT_ARCHIVE_FILE) as st:
            entries = st.get('entries')
            if not isinstance(entries, list):
                entries = []
            entries.append(entry)
            entries = entries[-_REPORT_ARCHIVE_MAX:]
            # Trim oldest-first until it fits. Reported rather than silent —
            # "the archive quietly stopped keeping things" is the failure mode
            # that makes an archive worse than useless.
            while len(entries) > 1 and len(A.json.dumps(entries,
                                                        default=str).encode()) \
                    > _REPORT_ARCHIVE_MAX_BYTES:
                entries.pop(0)
                st['trimmed'] = int(st.get('trimmed') or 0) + 1
            st['entries'] = entries
        return entry['id']
    except Exception as e:                                   # pragma: no cover
        A.sys.stderr.write(f'[remotepower] report archive write failed: {e}\n')
        return ''


def _archive_index(since=0, until=0):
    """Archive metadata (no report bodies) newest-first, optionally windowed."""
    out = []
    for e in ((A._load_ro(A.REPORT_ARCHIVE_FILE) or {}).get('entries') or []):
        if not isinstance(e, dict):
            continue
        ts = int(e.get('ts') or 0)
        if since and ts < since:
            continue
        if until and ts > until:
            continue
        out.append({k: e.get(k) for k in
                    ('id', 'ts', 'kind', 'name', 'site', 'site_name',
                     'sections', 'health')})
    out.sort(key=lambda e: e.get('ts') or 0, reverse=True)
    return out


def _archive_scope_guard():
    """A stored report is a snapshot of whatever the fleet looked like when it
    was DELIVERED, with no per-row scope tags to filter on afterwards.

    v6.4.2 (audit): the archive was gated on admin-or-auditor alone, so a
    TENANT admin — whose role is `admin`, and whose `_caller_scope()` is
    therefore None — could download another tenant's whole-fleet posture
    report, device counts, health scores and CVE totals included. A role-scoped
    admin could read the same for hosts outside their scope.

    Filtering after the fact is not possible: the report is an aggregate, not a
    list of rows carrying device ids. So this refuses, with the same reasoning
    and the same wording shape as handle_ai_rag_search's refusal for the RAG
    corpus — until the artifact carries scope, the honest answer is no.
    """
    if not A._caller_reads_whole_installation():
        A.respond(403, {'error': 'The report archive is limited to full-access '
                                 'roles — a stored report is a whole-fleet '
                                 'snapshot and carries no per-role or '
                                 'per-tenant scope to filter on. Use a '
                                 'site-scoped report definition instead.'})


def handle_report_archive():
    """GET /api/report/archive — list delivered reports (metadata only).

    Query: ?since=<epoch>&until=<epoch> to window it, or ?as_of=<epoch> for the
    nearest report AT OR BEFORE that moment — which is how an auditor asks the
    question ("what did this look like at the end of Q1?").
    """
    A.require_admin_or_auditor_auth()
    if A.method() != 'GET':
        A.respond(405, {'error': 'Method not allowed'})
    _archive_scope_guard()
    qs = A.urllib.parse.parse_qs(A._env('QUERY_STRING', '') or '')

    def _num(key):
        try:
            return int((qs.get(key) or ['0'])[0])
        except (TypeError, ValueError, OverflowError):
            return 0

    as_of = _num('as_of')
    if as_of:
        # Nearest AT OR BEFORE — never after. Handing back a report generated
        # a week after the date asked about would be worse than handing back
        # nothing, because it looks like an answer.
        rows = _archive_index(until=as_of)
        A.respond(200, {'as_of': as_of, 'entry': rows[0] if rows else None,
                        'count': len(rows)})
    rows = _archive_index(since=_num('since'), until=_num('until'))
    st = A._load_ro(A.REPORT_ARCHIVE_FILE) or {}
    A.respond(200, {'entries': rows, 'total': len(rows),
                    'cap': _REPORT_ARCHIVE_MAX,
                    'trimmed': int(st.get('trimmed') or 0)})


def handle_report_archive_entry(entry_id):
    """GET /api/report/archive/<id>[?format=json|csv|xlsx|pdf|download] — one archived
    report exactly as it was delivered; DELETE — remove it (admin)."""
    actor = A.require_admin_or_auditor_auth()
    _archive_scope_guard()
    entry_id = A._sanitize_str(str(entry_id or ''), 32)
    if A.method() == 'DELETE':
        A.require_admin_auth()
        with A._LockedUpdate(A.REPORT_ARCHIVE_FILE) as st:
            entries = st.get('entries') or []
            kept = [e for e in entries if e.get('id') != entry_id]
            if len(kept) == len(entries):
                A.respond(404, {'error': 'archived report not found'})
            st['entries'] = kept
        A.audit_log(actor, 'report_archive_delete', detail=f'id={entry_id}')
        A.respond(200, {'ok': True})
    if A.method() != 'GET':
        A.respond(405, {'error': 'Method not allowed'})
    entry = None
    for e in ((A.load(A.REPORT_ARCHIVE_FILE) or {}).get('entries') or []):
        if isinstance(e, dict) and e.get('id') == entry_id:
            entry = e
            break
    if not entry:
        A.respond(404, {'error': 'archived report not found'})
    report = entry.get('report') or {}
    qs = A.urllib.parse.parse_qs(A._env('QUERY_STRING', '') or '')
    fmt = (qs.get('format') or ['json'])[0].lower()
    if fmt in ('csv', 'xlsx', 'pdf', 'download'):
        # the document says when the report was delivered, not when it was downloaded: the figures are the ones that were sent
        sent = int(entry.get('ts') or 0)
        data, ctype, ext = _fleet_report_file(report, 'json' if fmt == 'download' else fmt, title='Posture report delivered ' + A.time.strftime('%Y-%m-%d', A.time.gmtime(sent)), when=sent)
        stamp = A.time.strftime('%Y%m%d-%H%M%S', A.time.localtime(sent))
        _send_report_file(data, ctype, f"report-{stamp}.{ext}")
    A.respond(200, {'entry': {k: v for k, v in entry.items() if k != 'report'},
                    'report': report})


def _render_report_email(report):
    """Plain-text body + subject for a (possibly section-filtered) fleet report."""
    # v3.14.0: tolerate custom reports that omit sections — default each to {}.
    d = report.get('devices') or {}
    h = report.get('health') or {}
    a = report.get('attention') or {}
    p = report.get('patches') or {}
    c = report.get('cve') or {}
    sla = report.get('sla') or {}
    when = A.time.strftime('%Y-%m-%d %H:%M', A.time.localtime(report.get('generated_ts', int(A.time.time()))))
    subject = f"{report.get('server_name', 'RemotePower')} fleet report"
    if h:
        subject += f" — health {h.get('score', '?')}/100 ({h.get('grade', '?')})"
    lines = [
        f"{report.get('server_name', 'RemotePower')} — fleet posture report",
        f"Generated {when}  ·  RemotePower {report.get('server_version', '')}",
        "",
    ]
    # v6.4.2: the narrative goes FIRST, above the figures, because it exists for
    # the reader who stops there. An "AI summary unavailable" line rather than
    # silence when the provider is down — otherwise a report configured for a
    # summary is indistinguishable from one that never was, and nobody notices
    # the covering paragraph has been missing for a month.
    _sm = report.get('summary') or {}
    if _sm.get('text'):
        lines += ['Summary', '-------', _sm['text'].strip(), '']
    elif _sm.get('error'):
        lines += [f"(AI summary unavailable: {_sm['error']})", '']
    if h:
        lines.append(f"Fleet health score : {h.get('score', '?')}/100 ({h.get('grade', '?')})")
    if d:
        lines.append(f"Hosts            : {d.get('total',0)} total, {d.get('online',0)} online, "
                     f"{d.get('offline',0)} offline")
    if a:
        lines.append(f"Needs attention    : {a.get('critical',0)} critical, "
                     f"{a.get('warning',0)} warning, {a.get('info',0)} info")
    if sla and sla.get('fleet_uptime_pct') is not None:
        lines.append(f"SLA uptime ({sla.get('days',30)}d) : {sla.get('fleet_uptime_pct')}%")
    if p:
        lines.append(f"Patches            : {A.plural(p.get('devices_with_patches',0), 'host', 'hosts')} pending, "
                     f"{A.plural(p.get('total_pending',0), 'update', 'updates')} total")
        if p.get('security_pending'):
            lines.append(f"Security updates   : {A.plural(p.get('security_pending', 0), 'update', 'updates')} "
                         f"on {A.plural(p.get('security_devices', 0), 'host', 'hosts')}")
    if c:
        lines.append(f"CVEs               : {c.get('critical',0)} critical, {c.get('high',0)} high, "
                     f"{c.get('medium',0)} medium ({A.plural(c.get('devices_affected',0), 'host', 'hosts')} affected)")
        im = c.get('images') or {}
        if im.get('critical') or im.get('high'):
            lines.append(f"Container images   : {im.get('critical',0)} critical, {im.get('high',0)} high "
                         f"({A.plural(im.get('hosts',0), 'host', 'hosts')} running them)")
        if c.get('kev_count'):
            lines.append(f"Known exploited    : {A.plural(c.get('kev_count', 0), 'CVE finding', 'CVE findings')} listed by CISA "
                         f"on {A.plural(c.get('kev_hosts', 0), 'host', 'hosts')}")
    per = report.get('period') or {}
    if per:
        def _dur(sec):
            sec = int(sec or 0)
            if not sec:
                return '—'
            h_, m_ = sec // 3600, (sec % 3600) // 60
            return f'{h_}h{m_:02d}' if h_ else f'{m_}m'

        def _signed(v, suffix=''):
            if v is None:
                return 'n/a'
            return f'{v:+g}{suffix}'
        lines.append('')
        lines.append(f"Last {per.get('days', 30)} days")
        lines.append(f"  Alerts             : {per.get('alerts_opened', 0)} opened, "
                     f"{per.get('alerts_resolved', 0)} resolved")
        lines.append(f"  Median time to fix : {_dur(per.get('mttr_median'))}"
                     f"  (mean {_dur(per.get('mttr_mean'))}, "
                     f"ack {_dur(per.get('mtta_mean'))})")
        if per.get('patches_applied_runs'):
            lines.append(f"  Update runs        : {per['patches_applied_runs']}")
        _dl = per.get('delta') or {}
        if _dl.get('health_score') is not None or _dl.get('compliance_pct') is not None:
            lines.append(f"  Change             : health {_signed(_dl.get('health_score'))}, "
                         f"compliance {_signed(_dl.get('compliance_pct'), '%')}")
    pos = report.get('posture') or {}
    _pos_rows = [(lbl, pos.get(k + '_count', 0), pos.get(den, 0)) for k, lbl, den in (
        ('firewall_off', 'Firewall inactive', 'firewall_reporting'),
        ('ssh_weak', 'Weak SSH config', 'ssh_reporting'),
        ('autoupdate_off', 'Auto-updates off', 'autoupdate_reporting'),
        ('encryption_off', 'Disk encryption off', 'encryption_reporting'),
        ('os_eol', 'OS past end of life', 'os_eol_reporting'),
        ('sql_eol', 'SQL Server unpatched', 'sql_reporting'),
        ('ext_risky', 'Risky extensions', 'ext_reporting'))
        if pos.get(den)]
    if _pos_rows:
        lines.append('')
        lines.append('Host security posture')
        for lbl, n, den in _pos_rows:
            lines.append(f"  {lbl:<20}: {n} of {den} reporting")
    hwr = report.get('hardware') or {}
    _hw_rows = [(lbl, hwr.get(k + '_count', 0), hwr.get(den, 0)) for k, lbl, den in (
        ('smart_failed', 'SMART-failed disk', 'reporting'),
        ('temp_high', 'Over temperature', 'reporting'),
        ('ups_on_battery', 'UPS on battery', 'reporting'),
        ('storage_degraded', 'Storage degraded', 'storage_reporting'))
        if hwr.get(den)]
    if _hw_rows:
        lines.append('')
        lines.append('Hardware')
        for lbl, n, den in _hw_rows:
            lines.append(f"  {lbl:<20}: {n} of {den} reporting")
    exr = report.get('exposure') or {}
    if exr.get('reporting'):
        lines.append('')
        lines.append('Exposure')
        lines.append(f"  World-reachable    : {A.plural(exr.get('world_hosts_count', 0), 'host', 'hosts')}, "
                     f"{A.plural(exr.get('world_sockets', 0), 'socket', 'sockets')} "
                     f"({exr.get('reporting', 0)} reporting)")
    th = report.get('threats') or {}
    if th:
        lines.append('')
        lines.append('Threats and remote access')
        lines.append(f"  Brute force now    : {A.plural(th.get('bf_hosts', 0), 'host', 'hosts')}, "
                     f"{A.plural(th.get('bf_sources', 0), 'source', 'sources')}")
        lines.append(f"  Attackers (7d)     : {th.get('attackers', 0)}, "
                     f"{th.get('known_bad', 0)} known-abusive "
                     f"({th.get('known_bad_unblocked', 0)} not blocked)")
        dt = th.get('detections')
        if isinstance(dt, dict):
            lines.append(f"  Detections         : {A.plural(dt.get('hosts', 0), 'host', 'hosts')} with a finding "
                         f"({dt.get('critical', 0)} critical, {dt.get('high', 0)} high, {dt.get('medium', 0)} medium)")
        eg = th.get('edge')
        if isinstance(eg, dict):
            lines.append(f"  Edge ({th.get('days', 30)}d)       : {A.plural(eg.get('seen', 0), 'address', 'addresses')} seen, "
                         f"{eg.get('reported', 0)} reported, {eg.get('in_list', 0)} in the Cloudflare list, "
                         f"{A.plural(eg.get('bans', 0), 'ban', 'bans')} active")
        if th.get('blocks_active') or th.get('reported'):
            lines.append(f"  Blocks / reports   : {th.get('blocks_active', 0)} active, "
                         f"{th.get('reported', 0)} reported")
        if th.get('gw_sessions'):
            lines.append(f"  SSH gateway ({th.get('days', 30)}d)  : {A.plural(th['gw_sessions'], 'session', 'sessions')}, "
                         f"{A.plural(th.get('gw_users', 0), 'user', 'users')}, {A.plural(th.get('gw_hosts', 0), 'host', 'hosts')}")
    lines.append("")
    if h.get('worst'):
        lines.append("Lowest-scoring hosts:")
        for dev in h['worst'][:5]:
            lines.append(f"  - {dev['device_name']}: {dev['score']}/100 "
                         f"({dev['critical']} crit, {dev['warning']} warn)")
        lines.append("")
    fws = (report.get('compliance') or {}).get('frameworks') or {}
    if fws:
        lines.append("Compliance:")
        for fw, rep in fws.items():
            pct = rep.get('score') if rep.get('score') is not None else 'N/A'
            lines.append(f"  - {fw.upper()}: {pct}% controls passing")
    return subject, "\n".join(lines)


def _maybe_send_scheduled_report():
    """Heartbeat hook: send the fleet report on its configured cron schedule.

    Mirrors _maybe_run_scheduled_backup's cheap-gate pattern. Config lives in
    config.json under `report_schedule` ({enabled, cron, recipients}). The
    once-per-minute claim is done under a file lock so concurrent heartbeats in
    the same matching minute don't each fire an email."""
    # v6.4.0 (perf): read-only shared config — this hook only reads (recipients
    # via _smtp_recipients_list), it never mutates config, so it never needs
    # load()'s per-request deepcopy on the common (feature-off) path.
    cfg = A._config_ro() or {}
    rs = cfg.get('report_schedule') or {}
    if not rs.get('enabled'):
        return
    cron = rs.get('cron')
    if not cron or not A._valid_cron(cron):
        return
    now = int(A.time.time())
    current_minute = now // 60
    state_file = A.DATA_DIR / 'report_schedule_state.json'
    # v6.4.2: catch-up window (see _cron_due_since) — needs the previous claim,
    # so read it before the cron test rather than after.
    _prev = (A.load(state_file) or {}).get('last_fired_minute')
    if _prev is None:
        # v6.4.2: seed an unclaimed schedule to the current minute so its catch-up
        # window starts NOW. Without this a schedule the operator just configured
        # would fire for a window that closed before it existed.
        with A._LockedUpdate(state_file) as state:
            state.setdefault('last_fired_minute', current_minute - 1)
        _prev = current_minute - 1
    if not A._cron_due_since(cron, now, _prev):
        return
    # Claim the minute atomically; bail if another heartbeat already sent.
    with A._LockedUpdate(state_file) as state:
        if state.get('last_fired_minute') == current_minute:
            return
        state['last_fired_minute'] = current_minute
        state['last_run'] = now
    recipients = rs.get('recipients') or A._smtp_recipients_list(cfg)
    if not recipients:
        return
    try:
        report = A._build_fleet_report()
        subject, body = A._render_report_email(report)
    except Exception as e:
        # A build failure is a real bug (bad data/template), not a transient
        # one -- retrying with backoff wouldn't help; it'll fail identically
        # at the next cron fire same as before this job-queue integration.
        A.sys.stderr.write(f'[remotepower] scheduled report build failed: {e}\n')
        return
    # v6.4.2: keep what we are about to send. This is the artifact an auditor
    # asks for by date, and it was computed and discarded.
    _archive_report(report, 'schedule')
    try:
        A.smtp_notifier.send_email(cfg, recipients, subject, body,
                                   html_body=A.smtp_notifier.brand_html(cfg, subject, body))
        A._log_email('fleet_report', recipients, 'ok', '')
    except A.smtp_notifier.SmtpError as e:
        A._log_email('fleet_report', recipients, 'error', str(e))
        # v6.1.1 (#2): transient (SMTP hiccup) -- retry with
        # backoff instead of waiting for the next cron fire, which can be
        # days away for a weekly/monthly schedule.
        A.enqueue_job('send_report_email',
                      {'recipients': recipients, 'subject': subject, 'body': body})
    except Exception as e:
        A.sys.stderr.write(f'[remotepower] scheduled report failed: {e}\n')
        A.enqueue_job('send_report_email',
                      {'recipients': recipients, 'subject': subject, 'body': body})


def handle_report_schedule_get():
    """GET /api/report/schedule — current scheduled-report config + last run."""
    A.require_auth()
    cfg = A.load(A.CONFIG_FILE) or {}
    rs = dict(cfg.get('report_schedule') or {})
    state_file = A.DATA_DIR / 'report_schedule_state.json'
    state = A.load(state_file) if A.backend_exists(state_file) else {}
    A.respond(200, {
        'enabled':    bool(rs.get('enabled')),
        'cron':       rs.get('cron', ''),
        'recipients': rs.get('recipients') or [],
        'last_run':   state.get('last_run') or 0,
    })


def handle_report_schedule_set():
    """PUT /api/report/schedule — configure the scheduled report. Admin-only."""
    actor = A.require_instance_admin_auth('Scheduled reports')
    if A.method() != 'PUT':
        A.respond(405, {'error': 'Method not allowed'})
    body = A._read_valid(A.request_models.ReportScheduleSetRequest)
    enabled = bool(body.get('enabled'))
    cron = str(body.get('cron', '')).strip()
    if enabled and not A._valid_cron(cron):
        A.respond(400, {'error': 'invalid cron expression (5 fields: min hour dom month dow)'})
    raw_recips = body.get('recipients') or []
    if not isinstance(raw_recips, list):
        A.respond(400, {'error': 'recipients must be a list'})
    recipients = [A._sanitize_str(r, 254) for r in raw_recips
                  if isinstance(r, str) and '@' in r][:50]
    with A._LockedUpdate(A.CONFIG_FILE) as cfg:
        cfg['report_schedule'] = {
            'enabled':    enabled,
            'cron':       cron,
            'recipients': recipients,
        }
    A.audit_log(actor, 'report_schedule_set',
                f'enabled={enabled} cron="{cron}" recipients={len(recipients)}')
    A.respond(200, {'ok': True, 'enabled': enabled, 'cron': cron,
                    'recipients': recipients})


# ─── v3.14.0: custom report builder — saved report definitions ───────────────
MAX_REPORT_DEFS = 30


def _clean_report_def(body):
    """Validate a report definition payload → cleaned dict (or None)."""
    if not isinstance(body, dict):
        return None
    name = A._sanitize_str(str(body.get('name', '')), 64).strip()
    if not name:
        return None
    sections = [s for s in A.as_list(body.get('sections')) if s in _ALL_REPORT_SECTIONS]
    fmt = str(body.get('format', 'json')).lower()
    if fmt not in REPORT_FORMATS:
        fmt = 'json'
    cron = A._sanitize_str(str(body.get('cron', '')), 64).strip()
    enabled = bool(body.get('enabled'))
    if enabled and cron and not A._valid_cron(cron):
        return 'badcron'
    recipients = [A._sanitize_str(r, 254) for r in A.as_list(body.get('recipients'))
                  if isinstance(r, str) and '@' in r][:50]
    # v6.1.2 (#41): webhook destination ids. This is a WHITELIST — a key that
    # isn't listed here never reaches the stored definition, so the Settings
    # toggle would appear to save and then quietly do nothing.
    destinations = [A._sanitize_str(str(x), 32) for x in A.as_list(body.get('destinations'))
                    if isinstance(x, (str, int))][:20]
    # v6.4.2: scope a scheduled report to ONE SITE (= one customer, per
    # docs/sites.md). The schema had no site field, so the scheduler could only
    # ever send the whole-fleet report — an MSP with 12 customer sites, per-site
    # billing and per-site RBAC already configured could not say "email Acme
    # their monthly report on the 1st". Their only options were to hand-download
    # a JSON blob per customer per month, or to send all 12 customers the whole
    # fleet's numbers, which leaks every other customer's device counts and CVE
    # totals. Empty = whole fleet, exactly as before.
    site = A._sanitize_str(str(body.get('site', '')), 64).strip()
    if site and not isinstance((A.load(A.SITES_FILE) or {}).get(site), dict):
        return 'badsite'
    return {
        'id':         A._sanitize_str(str(body.get('id', '')), 16) or A.secrets.token_hex(6),
        'name':       name,
        'sections':   sections or list(_REPORT_SECTIONS),
        'format':     fmt,
        'cron':       cron,
        'enabled':    enabled,
        'recipients': recipients,
        'destinations': destinations,
        'site':       site,
    }


def handle_report_defs_list():
    """GET /api/report/definitions — saved custom report definitions."""
    A.require_auth()
    cfg = A.load(A.CONFIG_FILE) or {}
    A.respond(200, {'definitions': cfg.get('report_definitions') or [],
                    'available_sections': list(_REPORT_SECTIONS),
                    'opt_in_sections': list(_REPORT_OPT_IN_SECTIONS)})


def handle_report_defs_save():
    """POST /api/report/definitions — create/update a report definition. Admin."""
    actor = A.require_instance_admin_auth('Report definitions')
    if A.method() != 'POST':
        A.respond(405, {'error': 'Method not allowed'})
    cleaned = A._clean_report_def(A.get_json_body())
    if cleaned == 'badcron':
        A.respond(400, {'error': 'invalid cron expression'})
    if cleaned == 'badsite':
        # A silently-dropped site would schedule a WHOLE-FLEET report to a
        # customer's account manager — the exact leak this field exists to stop.
        A.respond(400, {'error': 'unknown site'})
    if not cleaned:
        A.respond(400, {'error': 'name required'})
    with A._LockedUpdate(A.CONFIG_FILE) as cfg:
        defs = cfg.get('report_definitions') or []
        defs = [d for d in defs if d.get('id') != cleaned['id']]
        defs.append(cleaned)
        if len(defs) > MAX_REPORT_DEFS:
            A.respond(400, {'error': f'too many report definitions (max {MAX_REPORT_DEFS})'})
        cfg['report_definitions'] = defs
    A.audit_log(actor, 'report_def_save', f"name={cleaned['name']} sections={len(cleaned['sections'])}")
    A.respond(200, {'ok': True, 'definition': cleaned})


def handle_report_def_delete(def_id):
    """DELETE /api/report/definitions/<id> — remove a report definition. Admin."""
    actor = A.require_instance_admin_auth('Report definitions')
    if A.method() != 'DELETE':
        A.respond(405, {'error': 'Method not allowed'})
    found = False
    with A._LockedUpdate(A.CONFIG_FILE) as cfg:
        defs = cfg.get('report_definitions') or []
        new = [d for d in defs if d.get('id') != def_id]
        found = len(new) != len(defs)
        cfg['report_definitions'] = new
    if not found:
        A.respond(404, {'error': 'definition not found'})
    A.audit_log(actor, 'report_def_delete', f'id={def_id}')
    A.respond(200, {'ok': True})


def _maybe_send_report_definitions():
    """Heartbeat hook: send each enabled custom report on its own cron. Shares
    the once-per-minute claim pattern, keyed per definition id."""
    # v6.4.0 (perf): read-only shared config on the not-due path (no report
    # definitions on most installs → this returns before any mutation).
    cfg = A._config_ro() or {}
    defs = cfg.get('report_definitions') or []
    if not defs:
        return
    now = int(A.time.time())
    current_minute = now // 60
    state_file = A.DATA_DIR / 'report_schedule_state.json'
    _prev_claims = A.load(state_file) or {}
    for d in defs:
        if not d.get('enabled') or not d.get('cron') or not A._valid_cron(d['cron']):
            continue
        claim_key = 'def_' + str(d.get('id'))
        _prev = _prev_claims.get(claim_key)
        if _prev is None:
            # v6.4.2: seed on first sight — see _maybe_send_scheduled_report.
            with A._LockedUpdate(state_file) as state:
                state.setdefault(claim_key, current_minute - 1)
            _prev = current_minute - 1
        # v6.4.2: catch-up window (see _cron_due_since).
        if not A._cron_due_since(d['cron'], now, _prev):
            continue
        with A._LockedUpdate(state_file) as state:
            if state.get(claim_key) == current_minute:
                continue
            state[claim_key] = current_minute
        # v6.1.2 (#41): a report can go to webhook DESTINATIONS instead of (or as
        # well as) email. Homelabs rarely run SMTP but always have ntfy/Discord —
        # so an email-only report is, for most of them, a report they never see.
        dest_ids = d.get('destinations') or []
        recipients = d.get('recipients') or ([] if dest_ids else A._smtp_recipients_list(cfg))
        if not recipients and not dest_ids:
            continue
        try:
            # v6.4.2: honour the definition's site scope. `_build_fleet_report`
            # has taken site_id since the per-site download shipped; the
            # scheduler simply never passed it.
            _site = str(d.get('site') or '').strip()
            report = A._filter_report_sections(
                A._build_fleet_report(site_id=_site) if _site
                else A._build_fleet_report(), d.get('sections'))
            # v6.4.2: the narrative. The person who needs a report most is the
            # one who never logs in — and every artifact that left the box was
            # uninterpreted numbers, even though the model that writes the
            # covering paragraph was already sitting behind an in-app button.
            _attach_report_summary(report, d.get('sections'))
            subject, body = A._render_report_email(report)
            subject = f"[{d.get('name')}] " + subject
            _archive_report(report, 'definition', name=d.get('name', ''),
                            site=_site)
        except Exception as e:
            A.sys.stderr.write(f"[remotepower] custom report '{d.get('name')}' "
                               f"build failed: {e}\n")
            continue
        # v6.4.2: attach the report itself. A definition saved with format=csv
        # still emailed only the plain-text summary — the operator scheduled an
        # artifact and received a preview of it. The plain-text body STAYS (it is
        # the readable preview); the attachment is the thing they asked for.
        #
        # Built here rather than through enqueue_job on purpose: job payloads are
        # JSON-serialised and raw bytes would blow up. This sweep does not use
        # the job queue, and this keeps it that way.
        _atts = None
        try:
            _slug = A.re.sub(r'[^a-z0-9]+', '-',
                             str(d.get('name') or 'report').lower()).strip('-') or 'report'
            _stamp = A.time.strftime('%Y%m%d')
            _fmt = d.get('format') if d.get('format') in REPORT_FORMATS else 'json'
            # 8.0.2: Excel and PDF as well. The title of the document is the name of the report, as the subject of the email carries it.
            _data, _ctype, _ext = _fleet_report_file(report, _fmt, title=str(d.get('name') or 'Posture report'))
            _atts = [(f'{_slug}-{_stamp}.{_ext}', _ctype, _data)]
        except Exception as _e:
            # A broken attachment must not cost the operator the whole report.
            A.sys.stderr.write(f"[remotepower] report attachment build failed: {_e}\n")
            _atts = None
        if recipients:
            try:
                A.smtp_notifier.send_email(cfg, recipients, subject, body,
                                           html_body=A.smtp_notifier.brand_html(cfg, subject, body),
                                           attachments=_atts)
                A._log_email('fleet_report', recipients, 'ok', d.get('name', ''))
            except A.smtp_notifier.SmtpError as e:
                A._log_email('fleet_report', recipients, 'error', str(e))
            except Exception as e:
                A.sys.stderr.write(f"[remotepower] custom report '{d.get('name')}' "
                                   f"email failed: {e}\n")
        # Each destination is delivered independently: one broken webhook must not
        # stop the others, nor the email that already went out.
        for dest in A._webhook_destinations_by_id(cfg, dest_ids):
            # 8.0.1: a report that cannot be delivered counts toward a failing destination
            with A._watch_delivery(A._notify_dest_key(dest), A._notify_dest_label(dest)):
                try:
                    A._dispatch_one_webhook('scheduled_report', dest, {}, body, subject, 3,
                                            allow_digest=False)
                except Exception as e:
                    A._log_webhook('scheduled_report', dest.get('url', '?'), 'error',
                                   f'report delivery failed: {type(e).__name__}: {str(e)[:120]}')
