"""RemotePower — the per-host Checks engine (pure).

_host_checks(dev_id, dev, ...) is THE one place every check row is built
(reachability, resources, posture, hardware, custom checks, custom-script
results — see CLAUDE.md "Per-host Checks engine"). handle_device_checks,
handle_fleet_checks and the checksrollup dashboard widget all call it
through api.py, which threads every input in (cve_high, disk_eta,
custom_defs, scripts, exposure_mutes, ...) — nothing here touches storage,
the request, or the network, which is what makes the engine unit-testable
and lets the three callers stay consistent by construction.

Custom checks split into SERVER_CHECK_TYPES (process/port — evaluated here
in _eval_custom_check against the reported sysinfo) and AGENT_CHECK_TYPES
(file/job/log/unit — pushed to the agent in the heartbeat `agent_checks`
key, evaluated by the agent's eval_agent_checks, reported back in
sysinfo.custom_check_results).

Carved out of api.py (same model as notify.py / integrations.py /
hypervisor.py); api.py re-binds these names for its call sites and the
test suite. Part of the Makefile LINT + TYPECHECK baseline.
"""

import re
import time

import browser_extensions
import posture_signals
import service_restarts
import sql_server
import windows_host
from textfmt import plural

# v6.2.2 threshold batch 5: seconds-per-day, for the OOM "days ago" display
# divisor. The OOM *recency* window itself is operator-configurable and passed
# in as `oom_recent_window_seconds` (single source, mirrors api.py) — this
# constant is only the fixed calendar divisor, never a threshold.
_SECONDS_PER_DAY = 86400


def _backends_active(backends):
    """Tri-state rollup over firewall backends, matching the agent's own.

    None when nothing was readable — never False, which would report a host
    whose probes all failed as having no firewall.
    """
    rows = [b for b in (backends or []) if isinstance(b, dict)]
    readable = [b for b in rows if isinstance(b.get("active"), bool)]
    if not readable:
        return None
    return any(b["active"] for b in readable)


def _win_bitlocker_on(volumes):
    """BitLocker, from the agent's own shape: one {mount, status} per OS volume.

    True when every reported volume is protected, False when one is explicitly
    off, None when nothing was reported or a status is "Unknown" (a volume the
    agent could not read says nothing either way). A bool is accepted as given.
    """
    if isinstance(volumes, bool):
        return volumes
    if not isinstance(volumes, list):
        return None
    states = [str(v.get("status") or "").strip().lower() for v in volumes if isinstance(v, dict)]
    if not states:
        return None
    if "off" in states:
        return False
    if all(s in ("on", "encrypted") for s in states):
        return True
    return None


def _win_firewall_on(profiles):
    """Windows Firewall, from the agent's own shape: one {name, enabled} per profile.

    A profile that is off is an off firewall, the same rule as the Windows
    Firewall check row, its alert and the risk score, so True only when every
    reported profile is on. A bool is accepted as given.
    """
    if isinstance(profiles, bool):
        return profiles
    if not isinstance(profiles, list):
        return None
    flags = [
        p["enabled"] for p in profiles if isinstance(p, dict) and isinstance(p.get("enabled"), bool)
    ]
    return all(flags) if flags else None


def _win_updates_on(status, start):
    """Windows Update, from `wu_service` (a status string) and `wu_start`.

    The service is trigger-start, so a stopped one is not evidence of anything.
    What can be read is whether it can run: a start type of "Disabled" is False,
    any other start type is True, and an agent that does not report the start
    type is judged by the status alone (running is True, anything else is None,
    "never told us"). A bool is accepted as given.
    """
    if isinstance(status, bool):
        return status
    start = str(start or "").strip().lower()
    if start:
        return start != "disabled"
    return True if str(status or "").strip().lower() == "running" else None


def posture_flags(si):
    """The three cross-platform posture facts, read from all three producers.

    v7.0.3. Linux reports `disk_encryption`, `firewall.backends[].active` and
    `autoupdate`; Windows reports the same three under `win_posture` as
    `bitlocker`, `firewall` and `wu_service`; macOS under `mac_posture` as
    `filevault`, `firewall` and `auto_security_update`. This file's check rows
    and the risk score already read all three. Three other surfaces — the Data
    Explorer, the Fleet Query facets and the printable report — read only the
    Linux producer, so every Windows and macOS host answered "unknown" to "is
    this disk encrypted", and a question like "which hosts have no firewall"
    silently excluded them. One helper rather than a fourth copy of the fan-out.

    Each value is TRI-STATE and stays that way: False means "reported, and it is
    off"; None means "this host never told us". Collapsing them puts a
    non-reporting host into a list of findings it does not belong in.

    v7.3.0: the Windows values were read as booleans, and the Windows agent
    sends lists: `bitlocker` is one {mount, status} per OS volume, `firewall`
    one {name, enabled} per profile and `wu_service` a status string. Read
    that way every Windows host answered None here, so the three surfaces above
    still showed nothing for Windows. The test fixture had the consumer's
    assumed shape, not the agent's, which is why it passed. The helpers above
    apply the same rules as the check rows, the alerts and the risk score.
    """
    si = si if isinstance(si, dict) else {}
    wp = si.get("win_posture") if isinstance(si.get("win_posture"), dict) else {}
    mp = si.get("mac_posture") if isinstance(si.get("mac_posture"), dict) else {}
    de = si.get("disk_encryption") if isinstance(si.get("disk_encryption"), dict) else {}
    au = si.get("autoupdate") if isinstance(si.get("autoupdate"), dict) else {}
    fw = si.get("firewall") if isinstance(si.get("firewall"), dict) else {}

    def _first_bool(*values):
        for v in values:
            if isinstance(v, bool):
                return v
        return None

    return {
        "disk_encrypted": _first_bool(
            de.get("encrypted"), _win_bitlocker_on(wp.get("bitlocker")), mp.get("filevault")
        ),
        # `firewall.active` is the agent's OWN tri-state: any READABLE backend
        # active, None when every probe was unreadable. Prefer it — the Data
        # Explorer recomputed it as `any(b['active'] for b in backends)`, which
        # turns a host whose probes all failed into a confident "no firewall".
        # Fall back to deriving it, tri-state intact, for a payload that
        # carries backends without the rollup.
        "firewall_active": _first_bool(
            fw.get("active"),
            _backends_active(fw.get("backends")),
            _win_firewall_on(wp.get("firewall")),
            mp.get("firewall"),
        ),
        "autoupdate_enabled": _first_bool(
            (au.get("enabled") if isinstance(au.get("enabled"), bool) else None),
            _win_updates_on(wp.get("wu_service"), wp.get("wu_start")),
            mp.get("auto_security_update"),
        ),
    }


# ── NIC errors and drops (issue #37) ────────────────────────────────────────
#
# Errors (a failing cable, a dirty SFP, a dying switch port) and drops (a receive
# queue that overflowed, a link running full) are different problems, and drops
# rise with traffic on a healthy interface. The agent has always sent them as four
# counters (rx_err, tx_err, rx_drop, tx_drop) and the server used to add the four
# together and compare the sum with one fleet-wide floor, so a media server
# dropping packets while it streamed paged as a failing cable.
#
# These helpers are the one place that decides what counts as a breach, for the
# alert, the Checks row and the reliability score. The server stores, for every
# interface at every sample, `errors_delta` and `drops_delta` (what accrued since
# the previous sample, scaled down when the gap to it was unusually long: see
# api.py) and keeps `err_delta`, their unscaled sum, as it always was.


# 8.0.3: post-quantum readiness of a host's own crypto. Pure, so the Checks page and the readiness report read the same answer.
SSH_PQ_KEX = (
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
)


def _version_tuple(text):
    """(9, 9) from "9.9p1", (3, 5, 0) from "3.5.0"; () when it does not start with a number."""
    parts = []
    for piece in str(text or "").split("."):
        digits = ""
        for ch in piece:
            if not ch.isascii() or not ch.isdigit():
                break
            digits += ch
        if not digits:
            break
        parts.append(int(digits))
        if len(digits) != len(piece):
            break
    return tuple(parts)


def ssh_pq_kex(sc):
    """Whether sshd offers a post-quantum key exchange: (True | False | None, detail).

    From the algorithm list when the agent read one (`sshd -T` always lists it). Without one, the compiled-in default of the
    OpenSSH version decides: sntrup761x25519 is the default from 9.0 and mlkem768x25519 from 10.0. None when neither is known.
    """
    if not isinstance(sc, dict) or not sc:
        return None, ""
    kex = [a.strip().lower() for a in str(sc.get("kex_algorithms") or "").split(",") if a.strip()]
    ver = str(sc.get("openssh_version") or "")
    if kex:
        pq = [a for a in kex if a in SSH_PQ_KEX]
        if pq:
            return True, "offers " + ", ".join(pq)
        return False, "no post-quantum key exchange offered" + (f" (OpenSSH {ver})" if ver else "")
    vt = _version_tuple(ver)
    if not vt:
        return None, ""
    if vt >= (9, 0):
        return True, f"OpenSSH {ver}: post-quantum key exchange on by default"
    return False, f"OpenSSH {ver} has no post-quantum key exchange (9.0 or later is needed)"


def openssl_pq(version):
    """Whether the host's OpenSSL can do ML-KEM (3.5 or later): (True | False | None, detail)."""
    vt = _version_tuple(version)
    if not vt:
        return None, ""
    if vt >= (3, 5):
        return True, f"OpenSSL {version} has ML-KEM"
    return (
        False,
        f"OpenSSL {version} has no ML-KEM (3.5 or later is needed for a post-quantum TLS key exchange)",
    )


def _is_count(v):
    return isinstance(v, (int, float)) and not isinstance(v, bool) and v == v and abs(v) < 1e12


def nic_floors(dev, fleet_err_min, fleet_drop_min):
    """(errors floor, drops floor) in force for one host.

    The errors floor is this host's own `nic_err_alert_min` (in its
    metric_thresholds) or else the fleet's. The drops floor is the host's own
    `nic_drop_alert_min`, else the fleet's, else None. None means "no separate
    drops floor": errors and drops are counted together against the errors floor,
    which is what the alert did before the two could be set apart. 0 means drops
    never breach.
    """
    mt = dev.get("metric_thresholds") if isinstance(dev, dict) else None
    mt = mt if isinstance(mt, dict) else {}
    own_err = mt.get("nic_err_alert_min")
    err = int(own_err) if _is_count(own_err) and own_err >= 1 else fleet_err_min
    own_drop = mt.get("nic_drop_alert_min")
    if _is_count(own_drop) and own_drop >= 0:
        return err, int(own_drop)
    return err, fleet_drop_min


def nic_parts(n):
    """(errors, drops) that accrued on one interface since the previous sample.

    An entry stored before the two were split carries only `err_delta`, their sum;
    that is read as errors, which is how it was compared.
    """
    if not isinstance(n, dict):
        return 0, 0
    e, d = n.get("errors_delta"), n.get("drops_delta")
    if _is_count(e) or _is_count(d):
        return (int(e) if _is_count(e) and e > 0 else 0, int(d) if _is_count(d) and d > 0 else 0)
    legacy = n.get("err_delta")
    return (int(legacy) if _is_count(legacy) and legacy > 0 else 0), 0


def nic_breach(n, err_min, drop_min):
    """None while the interface is within its floors, else {"errors": e, "drops": d}.

    With a drops floor, errors and drops are judged apart: errors against
    `err_min`, drops against `drop_min` (0 = never). Without one (None), they are
    added and the sum is judged against `err_min`.
    """
    e, d = nic_parts(n)
    if drop_min is None:
        hit = (e + d) >= err_min
    else:
        hit = e >= err_min or (drop_min > 0 and d >= drop_min)
    return {"errors": e, "drops": d} if hit else None


def nic_gap_scale(gap, gaps):
    """The factor (0 < f <= 1) to scale one sample's counter deltas by.

    Samples arrive every few heartbeats. When a slot is missed (the server was
    down, the agent was stopped) the gap to the next sample is longer, the deltas
    cover more time, and a steady rate reads as a burst: a media server dropping
    about 8 packets a second showed +1020 after a two-minute restart. `gap` is the
    seconds since the previous sample and `gaps` the last few sample gaps, this one
    included. A gap within half again of the median changes nothing; a longer one
    scales the deltas back to what that median would have collected. Never above 1:
    a short gap is not scaled up. With fewer than three gaps to go on, nothing is
    scaled.
    """
    if not _is_count(gap) or gap <= 0:
        return 1.0
    usual = sorted(g for g in (gaps or []) if _is_count(g) and g > 0)
    if len(usual) < 3:
        return 1.0
    mid = len(usual) // 2
    median = usual[mid] if len(usual) % 2 else (usual[mid - 1] + usual[mid]) / 2
    if gap <= median * 1.5:
        return 1.0
    return median / gap


def nic_summary(e, d):
    """ "+12 errors", "+340 drops" or "+12 errors, +340 drops"."""
    bits = []
    if e:
        bits.append(f"+{plural(e, 'error', 'errors')}")
    if d:
        bits.append(f"+{plural(d, 'drop', 'drops')}")
    return ", ".join(bits) or "+0"


def cve_ignore_records(value):
    """The accepted-risk records held under one vulnerability id: the record itself, and the ones other organisations added.

    The store is keyed by the id of the vulnerability. A record is a map of `scope`, `reason`, `actor`, `ts` and, for a tenant's, `tenant`.
    When a second organisation accepts an id that another already holds, its record rides in the `others` list of the first, so that
    neither can take the id away from the other and neither learns from a refusal that the other holds it. A value that has never had a
    second owner is the record alone, as it has always been. Anything that is not a map is no record.
    """
    if not isinstance(value, dict):
        return []
    out = [value]
    others = value.get("others")
    if isinstance(others, list):
        out.extend(r for r in others if isinstance(r, dict))
    return out


def _ignore_record_applies(record, dev_id, dev_tenant):
    scope = record.get("scope")
    if scope != "global" and scope != dev_id:
        return False
    owner = record.get("tenant")
    if not owner:
        return True
    return dev_tenant == owner


def cve_ignore_record(entry, dev_id, dev_tenant=None):
    """The first accepted-risk record under this id that suppresses a CVE finding on this device, or None. See `cve_ignore_applies`."""
    for record in cve_ignore_records(entry):
        if _ignore_record_applies(record, dev_id, dev_tenant):
            return record
    return None


def cve_ignore_applies(entry, dev_id, dev_tenant=None):
    """Does an accepted-risk record suppress a CVE finding on this device?

    Thirteen places carried their own copy of `scope in ('global', dev_id)`,
    which is the whole rule when there is one tenant. Under tenancy it is not:
    CVE_IGNORE_FILE is keyed by vulnerability id alone, so one tenant accepting
    a CVE with scope `global` silenced it on every other tenant's hosts.

    A record written from v7.0.3 on carries the tenant that created it. A
    tenant-owned record reaches only that tenant's devices. A record with no
    tenant is pre-upgrade, or was written on a single-tenant install, and keeps
    the old behaviour — an upgrade must not silently un-suppress findings an
    operator already accepted.

    `dev_tenant` is the DEVICE's tenant, resolved once per device by the caller
    rather than per finding. None means "not known here", which only matters for
    a tenant-owned record; those are ignored in that case, which errs toward
    showing a finding rather than hiding one.

    `entry` is the value held under the id: the record, and the records other organisations added beside it
    (`cve_ignore_records`). The finding is suppressed when any of them applies.
    """
    return cve_ignore_record(entry, dev_id, dev_tenant) is not None


HOST_ACCEPT = "host_accept"


def is_host_accept(record):
    """Is this accepted-risk record one that accepting a whole host wrote (`cve_handlers.handle_cve_host_accept`)?

    Accepting a host writes a record for each finding the host lists, under the id of the finding, with the host as `scope` and the time of the acceptance in `host_accept`.
    They are records like any other for deciding whether a finding is accepted: every reader goes through `cve_ignore_record`, so the host's findings stop counting everywhere
    an accepted risk does. They are kept apart in three places: the lists of accepted risks do not show them (a host holds up to 300), the ceiling of an organisation's own records
    does not count them, and neither the add nor the delete of one id touches them.
    """
    value = record.get(HOST_ACCEPT) if isinstance(record, dict) else None
    return isinstance(value, int) and not isinstance(value, bool)


def cve_ignore_index(ignore_data):
    """The store laid out for a reader that decides for many hosts: ([(id, record) with scope "global"], {host id: [(id, record)]}).

    Asking `cve_ignore_applies` of every id for every host reads the whole store once for each host: 200 hosts and the 6,000 records of twenty accepted hosts are 1,200,000
    calls for one page. `cve_ignored_ids` answers from this index in one pass over the store, plus the host's own records.
    """
    scoped_global, by_host = [], {}
    if isinstance(ignore_data, dict):
        for vuln_id, entry in ignore_data.items():
            for record in cve_ignore_records(entry):
                scope = record.get("scope")
                if scope == "global":
                    scoped_global.append((vuln_id, record))
                elif isinstance(scope, str) and scope:
                    by_host.setdefault(scope, []).append((vuln_id, record))
    return scoped_global, by_host


def cve_ignored_ids(index, dev_id, dev_tenant=None):
    """The ids of the findings accepted-risk records suppress on this host: the set `{id for id, entry in store.items() if cve_ignore_applies(entry, dev_id, dev_tenant)}`,
    from the index `cve_ignore_index` made of the store."""
    scoped_global, by_host = index
    ids = {
        vuln_id
        for vuln_id, record in scoped_global
        if _ignore_record_applies(record, dev_id, dev_tenant)
    }
    ids.update(
        vuln_id
        for vuln_id, record in by_host.get(dev_id, ())
        if _ignore_record_applies(record, dev_id, dev_tenant)
    )
    return ids


def drifted_files(drift_rec):
    """Paths in a DRIFT_STATE_FILE per-device record that differ from baseline.

    The record shape is `{'files': {path: {baseline_hash, current_hash,
    ignored, dormant, exists, ...}}}` — what `_ingest_drift_report` writes.
    Every consumer used to read a `drift_state` map off the DEVICE record and
    look for `status == 'drifted'`; no producer has ever written either, so
    drift was invisible to Checks, risk, Needs-Attention, search and the RAG
    while the Drift page (which reads the store) worked. One helper so the
    definition cannot drift apart again — it mirrors the count
    handle_drift_overview and the Home drift tile already compute: a file the
    operator has not ignored, not dormant, still present, whose current hash
    differs from the baseline.
    """
    out = []
    for path, f in ((drift_rec or {}).get("files") or {}).items():
        if not isinstance(f, dict):
            continue
        if f.get("ignored") or f.get("dormant"):
            continue
        if not f.get("exists", True):
            continue
        if f.get("current_hash") != f.get("baseline_hash"):
            out.append(str(path))
    return sorted(out)


def _exposure_muted(process, proto, port, mutes, device_id=None):
    """True if a (process, proto, port) socket matches any exposure-mute rule.
    A rule is a dict with any subset of {device_id, process, proto, port}; a
    socket matches a rule when every field the rule specifies equals the
    socket's. A rule with only `device_id` mutes ALL exposure from that host. An
    empty rule matches nothing (so it can't accidentally silence everything)."""
    for m in mutes or []:
        if not isinstance(m, dict):
            continue
        if not any(k in m for k in ("device_id", "process", "proto", "port")):
            continue
        if "device_id" in m and (m.get("device_id") or "") != (device_id or ""):
            continue
        if "process" in m and (m.get("process") or "") != (process or ""):
            continue
        if "proto" in m and (m.get("proto") or "") != (proto or ""):
            continue
        if "port" in m:
            try:
                if int(m.get("port")) != int(port or 0):
                    continue
            except (TypeError, ValueError):
                continue
        return True
    return False


def os_support_row(verdict):
    """(status, text) of the Checks row for the verdict on a host's operating system, or None when there is no verdict.

    `verdict` is what api's `_device_os_eol` answers: {label, eol_date, days, status} with status "eol" (the vendor's security updates have ended), "soon" (they end within the
    window the operator set, 90 days unless changed) or "ok". A release the table has no date for has no verdict and no row, as a host that sent no SQL Server report has none. Red
    once support has ended, amber inside the window, green before it. The sentences are the ones the assistant's fleet knowledge holds, so a person reads one wording everywhere.
    """
    if not isinstance(verdict, dict):
        return None
    label, date, status = verdict.get("label"), verdict.get("eol_date"), verdict.get("status")
    days = verdict.get("days")
    if not (isinstance(label, str) and label and isinstance(date, str) and date):
        return None
    if status == "eol":
        return (
            "critical",
            f"{label} reached end of life on {date}: its vendor issues no more security updates for it",
        )
    if status == "soon" and isinstance(days, int) and not isinstance(days, bool):
        return (
            "warning",
            f"{label} reaches end of life on {date}, in {plural(days, 'day', 'days')}",
        )
    if status == "ok":
        return ("ok", f"{label}, security updates until {date}")
    return None


def _host_checks(
    dev_id,
    dev,
    hw_rec=None,
    disabled=None,
    now=0,
    ttl=180,
    cve_high=None,
    disk_eta=None,
    custom_defs=None,
    scripts=None,
    exposure_mutes=None,
    disk_forecast_crit_days=7,
    disk_forecast_warn_days=21,
    oom_recent_window_seconds=_SECONDS_PER_DAY,
    av_sig_stale_days=7,
    defender_sig_warn_days=3,
    cpu_pct_warn=85,
    cpu_pct_crit=95,
    security_hardening=False,
    disk_encryption=False,
    secure_boot=False,
    drift_rec=None,
    nic_drop_min=None,
    cert_file_days=posture_signals.CERT_FILE_DEFAULT_DAYS,
    os_eol=None,
):
    """v4.1.0: unified per-host check list for the CheckMK-style Checks view.

    Each entry: {key, name, group, status: ok|warning|critical|unknown, output,
    enabled}. Derived entirely from data RemotePower already collects (sysinfo,
    metric_state, hardware flags, drift) — no new probing. `disabled` is the set
    of check keys the operator turned off for this host.

    `os_eol` is the verdict on the host's operating system (the dict of api's `_device_os_eol`, or None for a release the table has no date for). The table and
    the "ends soon" window are api's, so the callers hand the verdict in, as they hand in the CVE count: every caller of this function passes it
    (tests/test_v802_gaps_os_support_row.py reads the callers).
    """
    hw_rec = hw_rec or {}
    disabled = set(disabled or [])
    si = dev.get("sysinfo") or {}
    ms = dev.get("metric_state") or {}
    now = now or int(time.time())
    out = []

    def add(key, name, group, status, output):
        out.append(
            {
                "key": key,
                "name": name,
                "group": group,
                "status": status,
                "output": str(output)[:200],
                "enabled": key not in disabled,
            }
        )

    def lvl(state_key):
        v = ms.get(state_key)
        return v if v in ("warning", "critical") else "ok"

    # ── core reachability ──────────────────────────────────────────────
    last = dev.get("last_seen", 0)
    if last:
        age = now - last
        add(
            "reachability",
            "Reachability",
            "core",
            "critical" if age > ttl else "ok",
            f"offline {age // 60} min" if age > ttl else f"online, {age}s ago",
        )
    else:
        add("reachability", "Reachability", "core", "unknown", "never reported")

    # ── resource thresholds (reuse metric_state; show current value) ───
    if isinstance(si.get("loadavg_1m"), (int, float)):
        cc = si.get("cpu_count") or 1
        la = si["loadavg_1m"]
        add(
            "cpu",
            "CPU load",
            "resources",
            lvl("cpu:"),
            f"load {la:.2f} (ratio {la / (cc or 1):.2f}, {cc} cores)",
        )
    elif isinstance(si.get("cpu_percent"), (int, float)):
        # v6.2.0: Windows/macOS report cpu_percent, not a loadavg. Surface the same
        # CPU check row from that so the resources group isn't empty on Windows.
        # v6.4.0: bands are operator-tunable (Settings → Alert parameters);
        # descending-clamp so an inverted config can't break the ladder.
        cpu = si["cpu_percent"]
        _cw, _cc = cpu_pct_warn, cpu_pct_crit
        if _cc <= _cw:
            _cc = _cw + 1
        add(
            "cpu",
            "CPU load",
            "resources",
            "critical" if cpu >= _cc else "warning" if cpu >= _cw else "ok",
            f"{cpu:.0f}% busy",
        )
    for key, name, field in (
        ("memory", "Memory", "mem_percent"),
        ("swap", "Swap", "swap_percent"),
        ("fd", "File descriptors", "fd_percent"),
        ("conntrack", "Conntrack table", "conntrack_percent"),
    ):
        v = si.get(field)
        if isinstance(v, (int, float)):
            add(key, name, "resources", lvl(f"{key}:"), f"{v:.0f}%")
    for m in si.get("mounts") or []:
        p = m.get("path")
        if not p:
            continue
        if isinstance(m.get("percent"), (int, float)):
            add(f"disk:{p}", f"Disk {p}", "storage", lvl(f"disk:{p}"), f"{m['percent']:.0f}% used")
        if isinstance(m.get("inode_percent"), (int, float)):
            add(
                f"inode:{p}",
                f"Inodes {p}",
                "storage",
                lvl(f"inode:{p}"),
                f"{m['inode_percent']:.0f}% used",
            )

    # ── boolean / state checks ─────────────────────────────────────────
    fu = si.get("failed_units") or []
    add(
        "services",
        "Systemd units",
        "services",
        "critical" if fu else "ok",
        f"{len(fu)} failed: " + ", ".join(fu[:5]) if fu else "all active",
    )
    ti = [t for t in (si.get("timers") or []) if isinstance(t, dict) and t.get("failed")]
    if si.get("timers") is not None:
        add(
            "timers",
            "Scheduled timers",
            "services",
            "warning" if ti else "ok",
            f"{len(ti)} failed" if ti else "all ok",
        )
    # Drift comes from DRIFT_STATE_FILE (threaded in as `drift_rec`), never
    # from the device record — see drifted_files().
    drift_rec = drift_rec or {}
    drifted = drifted_files(drift_rec)
    if drift_rec.get("files"):
        add(
            "drift",
            "Config drift",
            "posture",
            "warning" if drifted else "ok",
            f"{plural(len(drifted), 'file', 'files')} drifted" if drifted else "baseline matches",
        )
    mi = si.get("mount_issues") or []
    if mi:
        add(
            "mounts", "Mount points", "storage", "critical", f"{plural(len(mi), 'issue', 'issues')}"
        )
    # v4.1.0: respect exposure mutes (set on the Exposed page) — a world port the
    # operator has muted there must not re-appear as a warning check here.
    ports = si.get("listening_ports")
    ports = (
        ports if isinstance(ports, list) else []
    )  # a store the ingest did not write may hold anything
    wp = [
        p
        for p in ports
        if isinstance(p, dict)
        and p.get("scope") == "world"
        and not _exposure_muted(
            p.get("process"), p.get("proto"), p.get("port"), exposure_mutes or [], dev_id
        )
    ]
    if si.get("listening_ports") is not None:
        # v7.4.5 (#55): on a host marked internal the wildcard listeners are graded lan and carry
        # `assumed`. Say so in the row, or "none" beside a page of 0.0.0.0 sockets reads as a blind spot.
        n_assumed = sum(1 for p in ports if isinstance(p, dict) and p.get("assumed"))
        note = (
            f" ({plural(n_assumed, 'service', 'services')} assumed internal)" if n_assumed else ""
        )
        add(
            "exposure",
            "World-exposed ports",
            "posture",
            "warning" if wp else "ok",
            f"{len(wp)} world-reachable{note}" if wp else f"none{note}",
        )
    if si.get("reboot_required"):
        add("reboot", "Reboot required", "patch", "warning", si.get("reboot_reason") or "pending")
    # 8.0.2: whether the vendor still issues security updates for the host's operating system: the verdict the digest, the compliance report and the Data Explorer read, passed in by
    # the caller (the release table is api's). A release the table has no date for has no row.
    os_row = os_support_row(os_eol)
    if os_row is not None:
        add("os_support", "Operating system support", "patch", os_row[0], os_row[1])
    # 8.0.2: the services that still run code an update replaced (needrestart on the host). A host that sent no report has no row.
    restarts = service_restarts.row(si)
    if restarts is not None:
        add("restart_services", "Services to restart", "patch", restarts[0], restarts[1])
    # 8.0.2: the SQL Server instances of a Windows host: which release, whether Microsoft still patches it and whether it was ever updated. A host that sent no report has no row.
    sql = sql_server.row(si, now)
    if sql is not None:
        add("sql_server", "SQL Server", "patch", sql[0], sql[1])
    # 8.0.2: the browser extensions of the host's accounts, and how many deserve a look (they read every site together with its cookies or history, talk to a program on the host, control
    # the traffic of the browser, debug pages or manage other extensions). A warning is a prompt to look, as it is for the services to restart; a host that sent no list has no row.
    ext = browser_extensions.counts(si.get("browser_extensions"))
    if ext is not None:
        total, risky = ext
        if risky:
            add(
                "browser_extensions",
                "Browser extensions",
                "posture",
                "warning",
                f"{risky} of {plural(total, 'extension', 'extensions')} deserve a look",
            )
        else:
            add(
                "browser_extensions",
                "Browser extensions",
                "posture",
                "ok",
                (
                    f"{plural(total, 'extension', 'extensions')}, none that deserve a look"
                    if total
                    else "none"
                ),
            )
    # v6.2.2: kernel-module visibility — FORCED ( ignores the
    # per-host disable list). An agent context that can't see /lib/modules
    # builds module-less, unbootable initrds on the next package upgrade;
    # that signal must not be muteable into invisibility. The agent omits
    # the field where no initramfs generator exists → no row (tri-state).
    if isinstance(si.get("modules_visible"), bool):
        mv = si["modules_visible"]
        out.append(
            {
                "key": "modules",
                "name": "Kernel modules visible",
                "group": "posture",
                "status": "ok" if mv else "critical",
                "output": (
                    "/lib/modules readable from the agent context"
                    if mv
                    else "/lib/modules NOT visible from the agent context — a package "
                    "upgrade could build an unbootable initramfs; check the agent "
                    "service sandboxing"
                ),
                "enabled": True,
            }
        )
    up = (si.get("packages") or {}).get("upgradable")
    if isinstance(up, int):
        # v5.0.0: surface the distro's own SECURITY-flagged count. The vendor
        # saying "patch now" is the highest-signal update state, so a host with
        # pending security updates is a warning even when the total is small.
        sec = (si.get("packages") or {}).get("security_updates")
        sec = sec if isinstance(sec, int) else None
        if sec:
            detail = f"{plural(up, 'update', 'updates')}, {sec} security"
        else:
            detail = f"{plural(up, 'update', 'updates')}"
        add("patches", "Pending updates", "patch", "warning" if (up > 0 or sec) else "ok", detail)
    # Windows Update search: whether the last search worked and how old the count is. Amber after three days without a
    # successful search, red after fourteen (windows_host.search_row); a host that sent no state has no row. It
    # follows the count's row because the count is only as good as the search behind it.
    wu_search = windows_host.search_row(si.get("wu_search"), now)
    if wu_search is not None:
        add("win_update_search", "Windows Update search", "patch", wu_search[0], wu_search[1])
    if cve_high is not None:
        add(
            "cve",
            "CVEs (crit+high)",
            "security",
            "critical" if cve_high else "ok",
            f"{plural(cve_high, 'finding', 'findings')}",
        )

    # ── hardware / posture flags (from the hardware record + sysinfo) ──
    if hw_rec.get("_smart_failed") is not None or hw_rec.get("smart"):
        add(
            "smart",
            "Disk SMART",
            "hardware",
            "critical" if hw_rec.get("_smart_failed") else "ok",
            "a disk FAILED" if hw_rec.get("_smart_failed") else "all passing",
        )
    if hw_rec.get("_ups_on_battery") is not None or hw_rec.get("ups"):
        add(
            "ups",
            "UPS power",
            "hardware",
            "critical" if hw_rec.get("_ups_on_battery") else "ok",
            "on battery" if hw_rec.get("_ups_on_battery") else "on line",
        )
    if hw_rec.get("_temp_high") is not None or hw_rec.get("hardware", {}).get("temps"):
        add(
            "temperature",
            "Temperature",
            "hardware",
            "critical" if hw_rec.get("_temp_high") else "ok",
            "over threshold" if hw_rec.get("_temp_high") else "normal",
        )
    clk = si.get("clock")
    if isinstance(clk, dict):
        sk = clk.get("skewed")
        add(
            "clock",
            "Clock / NTP",
            "core",
            "warning" if sk else "ok",
            ("unsynchronised" if clk.get("synced") is False else "drifted") if sk else "in sync",
        )
    gw = si.get("gateway")
    if isinstance(gw, dict):
        reach = gw.get("reachable")
        add(
            "gateway",
            "Default gateway",
            "network",
            "critical" if reach is False else ("unknown" if reach is None else "ok"),
            f"{gw.get('ip','?')}: "
            + ("unreachable" if reach is False else "unknown" if reach is None else "reachable"),
        )
    # NIC errors/drops. The agent has always reported these and they were rendered
    # in the device drawer and nowhere else — no check, no event — so a NIC shedding
    # packets (a failing cable, a dirty SFP, a dying switch port) was invisible to
    # every fleet-wide view and could not page anyone. `err_delta` is computed at
    # ingest against the previous heartbeat, so this fires on errors accruing NOW,
    # not on a counter a long-lived host accumulated months ago.
    #
    # v7.4.1 (#37): any ERROR since the last check still warns here (an error
    # counter should stand still on a healthy link), but drops warn only from the
    # drops floor, because drops rise with traffic on a healthy interface. With no
    # drops floor set, errors and drops are added, as before. This host's own
    # floors (metric_thresholds) apply to the drops floor; the errors side stays at
    # "any", the row being the early warning the alert's floor is not.
    nics = si.get("network_io")
    if isinstance(nics, list):
        _, row_drop_min = nic_floors(dev, 1, nic_drop_min)
        bad = []
        for n in nics:
            hit = nic_breach(n, 1, row_drop_min) if isinstance(n, dict) else None
            if hit:
                bad.append((n, hit))
        if bad:
            worst_n, worst = max(bad, key=lambda t: t[1]["errors"] + t[1]["drops"])
            add(
                "nic_errors",
                "NIC errors / drops",
                "network",
                "warning",
                f"{worst_n.get('iface', '?')}: {nic_summary(worst['errors'], worst['drops'])} "
                "since last check" + (f" (+{len(bad) - 1} more)" if len(bad) > 1 else ""),
            )

    lo = si.get("last_oom_ts")
    if isinstance(lo, (int, float)) and lo > 0:
        recent = (now - lo) < oom_recent_window_seconds
        _win_h = max(1, int(oom_recent_window_seconds // 3600))
        add(
            "oom",
            "OOM killer",
            "core",
            "warning" if recent else "ok",
            f"fired in last {_win_h}h" if recent else f"last {(now - lo) // _SECONDS_PER_DAY}d ago",
        )
    # v4.1.0: mail queue depth (agent reads postfix/sendmail/exim mailq).
    mq = si.get("mailq")
    if isinstance(mq, (int, float)):
        # v4.2.0 sweep: thresholds come from the standard metric_thresholds
        # store (settable in the Thresholds modal); the old 'mailq_thresholds'
        # key never had a writer but is honoured for hand-edited stores.
        mto = dev.get("metric_thresholds") or {}
        legacy = dev.get("mailq_thresholds") or {}
        warn = mto.get("mailq_warn_count", legacy.get("warn", 50))
        crit = mto.get("mailq_crit_count", legacy.get("crit", 500))
        add(
            "mailq",
            "Mail queue",
            "services",
            "critical" if mq >= crit else "warning" if mq >= warn else "ok",
            f"{plural(int(mq), 'message', 'messages')} queued",
        )
    # v4.1.0: a local filesystem the kernel remounted read-only = silent outage.
    ro_mounts = [
        m.get("path")
        for m in (si.get("mounts") or [])
        if isinstance(m, dict) and m.get("ro") and not m.get("network")
    ]
    if any(isinstance(m, dict) and "ro" in m for m in (si.get("mounts") or [])):
        add(
            "readonly_fs",
            "Read-only filesystems",
            "storage",
            "warning" if ro_mounts else "ok",
            (
                (", ".join(p for p in ro_mounts if p)[:180] + " read-only")
                if ro_mounts
                else "all read-write"
            ),
        )
    # v4.1.0: disk-fill ETA (linear trend over the time-series; near-full only).
    if isinstance(disk_eta, (int, float)):
        add(
            "disk_eta",
            "Disk fill ETA",
            "storage",
            (
                "critical"
                if disk_eta <= disk_forecast_crit_days
                else "warning" if disk_eta <= disk_forecast_warn_days else "ok"
            ),
            f"~{disk_eta:.1f} days to full at current trend",
        )
    pools = si.get("storage_health") or []
    if pools:
        bad = [
            p
            for p in pools
            if isinstance(p, dict) and posture_signals.pool_unhealthy(p.get("state") or "unknown")
        ]
        add(
            "storage",
            "Storage / RAID",
            "storage",
            "critical" if bad else "ok",
            (
                f"{plural(len(bad), 'pool', 'pools')} degraded"
                if bad
                else f"{plural(len(pools), 'pool', 'pools')} healthy"
            ),
        )
    # ── v6.4.2: canary / honeytoken ARM status ────────────────────────
    # Until now the only canary data on the wire was TRIP reports, and the only
    # operator feedback was a toast fired at save time — before any agent had
    # even received the config. So a decoy the agent could not plant (read-only
    # filesystem, permission denied) or that silently became a change-watch on a
    # REAL pre-existing file was indistinguishable from working coverage. That
    # is the worst shape a security control can fail in: the operator stops
    # worrying about it. Renders only where canaries are configured AND the
    # agent has reported, so an unconfigured host shows no row.
    cst = si.get("canary_status")
    if isinstance(cst, list) and cst:
        failed = [c for c in cst if isinstance(c, dict) and c.get("state") == "failed"]
        watching = [c for c in cst if isinstance(c, dict) and c.get("state") == "watching"]
        armed = [c for c in cst if isinstance(c, dict) and c.get("state") == "armed"]
        if failed:
            status = "critical"
            out_txt = f"{len(failed)} could NOT be planted: " + ", ".join(
                f"{c.get('path')} ({c.get('detail') or 'unknown error'})" for c in failed[:3]
            )
        elif watching:
            status = "warning"
            out_txt = (
                f"{plural(len(watching), 'path', 'paths')} already held a REAL file — watching it "
                "for changes, NOT a honeytoken: "
                + ", ".join(str(c.get("path")) for c in watching[:3])
            )
        elif armed:
            status = "ok"
            out_txt = f"{plural(len(armed), 'decoy', 'decoys')} armed"
        else:
            # Configured, nothing planted yet. Reporting `ok` here would be the
            # same lie this row exists to stop telling: zero armed decoys is not
            # working coverage.
            status = "unknown"
            out_txt = f"{plural(len(cst), 'path', 'paths')} configured, none planted yet"
        add(
            "canary_files",
            "Canary files (honeytokens)",
            "security",
            status,
            out_txt,
        )

    # ── v6.4.2: local-account password posture ────────────────────────
    # The agent has tagged `empty_password` and `stale_password` on every local
    # account since v3.14.0 and the server has persisted both into the hardware
    # record just as long. Only `uid0` and `sudo` were ever consumed, so the
    # answer to "does anything here have a passwordless account?" was one
    # per-device drawer badge and nothing that could be counted, alerted on, or
    # rolled into health. Renders ONLY when the agent actually reported accounts
    # (root-read of /etc/shadow), so an unprivileged or non-Linux agent shows no
    # row rather than a misleading "ok".
    accts = hw_rec.get("accounts")
    if isinstance(accts, list) and accts:
        blank, stale = [], []
        for _a in accts:
            if not isinstance(_a, dict):
                continue
            _f = _a.get("flags") or []
            if "empty_password" in _f:
                blank.append(str(_a.get("user") or "?"))
            if "stale_password" in _f:
                stale.append(str(_a.get("user") or "?"))
        # v6.4.2: a BLANK password is real exposure (never an intentional
        # hardening trade-off), so it is ALWAYS a critical row. A password merely
        # over a year old is a hardening ADVISORY — a service account like
        # postgres legitimately never rotates — so the stale/ok row only renders
        # when Security hardening is enabled.
        if blank:
            add(
                "account_passwords",
                "Local account passwords",
                "security",
                "critical",
                f"{plural(len(blank), 'account', 'accounts')} with a BLANK password: "
                + ", ".join(blank[:4]),
            )
        elif security_hardening:
            add(
                "account_passwords",
                "Local account passwords",
                "security",
                "warning" if stale else "ok",
                (
                    f"{plural(len(stale), 'password', 'passwords')} over a year old: "
                    + ", ".join(stale[:4])
                    if stale
                    else f"{plural(len(accts), 'account', 'accounts')}, none blank or stale"
                ),
            )

    # ── 7.5.0: the certificate files the host's services read ─────────
    # The agent has inventoried them since v3.14.0 and the alert names the soonest ("expiring soon"), but nothing showed the state
    # on the host itself: a lapsed /etc/nginx/ssl/site.pem was a drawer table and one event. Renders only when the agent reported
    # service certificate files (the system CA bundle is left out) and the operator has not switched the signal off
    # (`cert_file_days` None), so a host with none shows no row rather than a green one.
    _svc_certs = (
        posture_signals.service_cert_files(hw_rec.get("cert_files"))
        if cert_file_days is not None
        else []
    )
    if _svc_certs:
        _due = posture_signals.expiring_cert_files(_svc_certs, now, cert_file_days)
        _lapsed = [r for r in _due if r["expired"]]
        if _lapsed:
            add(
                "cert_files",
                "Certificate files",
                "security",
                "critical",
                f"{plural(len(_lapsed), 'certificate file', 'certificate files')} expired: "
                + ", ".join(r["path"] for r in _lapsed[:3]),
            )
        elif _due:
            add(
                "cert_files",
                "Certificate files",
                "security",
                "warning",
                f"{plural(len(_due), 'certificate file', 'certificate files')} expiring within "
                f"{plural(cert_file_days, 'day', 'days')}: "
                + ", ".join(r["path"] for r in _due[:3]),
            )
        else:
            add(
                "cert_files",
                "Certificate files",
                "security",
                "ok",
                f"{plural(len(_svc_certs), 'certificate file', 'certificate files')}, none expiring within "
                f"{plural(cert_file_days, 'day', 'days')}",
            )

    # ── v6.2.0: Windows security-posture checks (from sysinfo.win_posture) ──
    # These render ONLY when the Windows agent reported posture, so a Linux host
    # never shows an empty "BitLocker" row. Classic RMM check-library staples that
    # have no Linux analogue.
    wp = si.get("win_posture")
    if isinstance(wp, dict):
        # Windows Defender real-time protection. AV that is installed but switched
        # off is the single highest-signal endpoint-protection failure.
        if "defender_realtime" in wp:
            rt = bool(wp["defender_realtime"])
            add(
                "win_av_realtime",
                "Defender real-time protection",
                "security",
                "ok" if rt else "critical",
                "enabled" if rt else "DISABLED",
            )
        # Signature age — stale definitions blind the scanner.
        age = wp.get("defender_sig_age_days")
        if isinstance(age, (int, float)):
            add(
                "win_av_signatures",
                "Defender signature age",
                "security",
                (
                    "critical"
                    if age >= av_sig_stale_days
                    else "warning" if age >= defender_sig_warn_days else "ok"
                ),
                f"{plural(int(age), 'day', 'days')} old",
            )
        # BitLocker on the OS volume.
        bl = wp.get("bitlocker")
        if isinstance(bl, list):
            unprot = [
                v
                for v in bl
                if isinstance(v, dict)
                and str(v.get("status", "")).lower() not in ("on", "encrypted")
            ]
            add(
                "win_bitlocker",
                "BitLocker (OS drive)",
                "security",
                "warning" if (unprot or not bl) else "ok",
                (
                    f"{plural(len(unprot), 'volume', 'volumes')} unprotected"
                    if unprot
                    else "encrypted" if bl else "no OS volume reported"
                ),
            )
        # Windows Firewall — per-profile enabled state.
        fw = wp.get("firewall")
        if isinstance(fw, list) and fw:
            off = [p.get("name") for p in fw if isinstance(p, dict) and not p.get("enabled")]
            add(
                "win_firewall",
                "Windows Firewall",
                "security",
                "warning" if off else "ok",
                (
                    f"{', '.join(str(n) for n in off if n)} {'profile' if len([n for n in off if n]) == 1 else 'profiles'} OFF"
                    if off
                    else "all profiles on"
                ),
            )
        # Windows Update service — a DISABLED service silently stops patching,
        # and every other patch signal quietly goes stale. It is a trigger-start
        # service, so "stopped" while idle is its normal state: where the agent
        # reports the start type, only "disabled" is a warning. An agent that
        # does not report it keeps the older rule (not running = warning).
        wu = wp.get("wu_service")
        if wu:
            running = str(wu).lower() == "running"
            start = str(wp.get("wu_start") or "").strip()
            idle_ok = (not running) and bool(start) and start.lower() != "disabled"
            add(
                "win_update_service",
                "Windows Update service",
                "patch",
                "ok" if (running or idle_ok) else "warning",
                (
                    "running"
                    if running
                    else (
                        f"{wu}, start type {start} (starts when updates are due)"
                        if idle_ok
                        else f"{wu} (not running)"
                    )
                ),
            )
        # v6.3.0 posture gaps. Tamper protection guards Defender from being
        # silently switched off by malware — off is a real weakening.
        if "tamper_protection" in wp:
            tp = bool(wp["tamper_protection"])
            add(
                "win_tamper_protection",
                "Defender tamper protection",
                "security",
                "ok" if tp else "warning",
                "enabled" if tp else "DISABLED",
            )
        if "secure_boot" in wp:
            sb = bool(wp["secure_boot"])
            add(
                "win_secure_boot",
                "Secure Boot",
                "security",
                "ok" if sb else "warning",
                "enabled" if sb else "off / unsupported",
            )
        if "uac_enabled" in wp:
            uac = bool(wp["uac_enabled"])
            add(
                "win_uac",
                "User Account Control",
                "security",
                "ok" if uac else "warning",
                "enabled" if uac else "DISABLED",
            )
        # A host stuck pending-reboot has not finished applying its updates.
        if wp.get("pending_reboot"):
            add(
                "win_pending_reboot",
                "Pending reboot",
                "patch",
                "warning",
                "reboot required to finish patching",
            )

    # ── v6.3.0: macOS security-posture checks (from sysinfo.mac_posture) ──
    # Parity with the Windows posture rows above; render ONLY when the macOS agent
    # reported posture, so a Linux/Windows host never shows an empty FileVault row.
    # ── v6.4.3: platform health (Pi throttle, fans, governor, wireless) ──
    ph = si.get("platform_health")
    if isinstance(ph, dict):
        th = ph.get("throttle")
        if isinstance(th, dict):
            # The firmware is unambiguous here, which is why this is the ONLY
            # one of the four that raises a status. Under-voltage on a Pi is the
            # commonest cause of "randomly unstable" and is invisible in every
            # other metric: CPU fine, memory fine, board browning out under a
            # bad PSU or a long cable. NOW and SINCE-BOOT are different facts —
            # an intermittent 3am brownout explains yesterday's corruption and
            # needs saying even though nothing is wrong this second.
            now_bad = [
                k
                for k in ("undervolt_now", "throttled_now", "freq_capped_now", "soft_temp_now")
                if th.get(k)
            ]
            ever_bad = [
                k
                for k in (
                    "undervolt_since_boot",
                    "throttled_since_boot",
                    "freq_capped_since_boot",
                    "soft_temp_since_boot",
                )
                if th.get(k)
            ]
            if now_bad:
                detail = "now: " + ", ".join(
                    k.replace("_now", "").replace("_", " ") for k in now_bad
                )
            elif ever_bad:
                detail = "since boot: " + ", ".join(
                    k.replace("_since_boot", "").replace("_", " ") for k in ever_bad
                )
            else:
                detail = "no under-voltage or throttling"
            add(
                "pi_throttle",
                "Power / thermal throttling",
                "hardware",
                (
                    "critical"
                    if th.get("undervolt_now")
                    else "warning" if (now_bad or ever_bad) else "ok"
                ),
                detail,
            )
        fans = ph.get("fans")
        if isinstance(fans, list) and fans:
            spinning = [f for f in fans if isinstance(f, dict) and (f.get("rpm") or 0) > 0]
            # INFORMATIONAL ONLY, and so. A fan reading 0 is
            # usually an EMPTY HEADER, not a failed fan — the machine this was
            # written on reports six fan inputs of which three are unconnected
            # and read 0 forever. Flagging 0 RPM would warn on most desktops
            # and every board with spare headers. Telling a stopped fan from an
            # empty header needs per-fan history (it was spinning and now is
            # not), which is a separate change; until then this reports and
            # does not judge.
            add(
                "fan_rpm",
                "Chassis fans",
                "hardware",
                "ok",
                f"{len(spinning)}/{len(fans)} reporting RPM — "
                + ", ".join(
                    f"{f.get('name')} {f.get('rpm')}" for f in fans[:4] if isinstance(f, dict)
                ),
            )
        gov = ph.get("governor")
        if isinstance(gov, str) and gov:
            # Also informational. `powersave` under intel_pstate is the DEFAULT
            # on most distributions and performs fine — it is not the same
            # thing as acpi-cpufreq's powersave, and warning on the string
            # would fire on a large share of healthy servers. Report the value
            # and let the operator judge.
            drv = ph.get("governor_driver")
            add(
                "cpu_governor",
                "CPU frequency governor",
                "hardware",
                "ok",
                f"{gov}" + (f" ({drv})" if drv else ""),
            )
        wifi = ph.get("wifi")
        if isinstance(wifi, list) and wifi:
            for w in wifi[:4]:
                if not isinstance(w, dict):
                    continue
                lvl = w.get("level_dbm")
                # -70 dBm is the usual "usable but degraded" line; below -80 is
                # where retransmits start dominating. A weak link is not DOWN,
                # so nothing else notices it — it just drops packets and gets
                # blamed on the application.
                status = "ok"
                if isinstance(lvl, (int, float)):
                    status = "warning" if lvl <= -75 else "ok"
                add(
                    f"wifi_link_{w.get('iface')}",
                    f"Wireless link ({w.get('iface')})",
                    "hardware",
                    status,
                    (f"{lvl} dBm" if lvl is not None else "no signal reading")
                    + (f", quality {w.get('link')}" if w.get("link") is not None else ""),
                )

    # ── v6.4.3: Linux at-rest encryption (dm-crypt / LUKS) ──
    # OPT-IN (`disk_encryption_checks`, default off), unlike its win_bitlocker /
    # mac_filevault siblings, and so: BitLocker and FileVault are
    # the platform default, so their ABSENCE is a real finding, while an
    # unencrypted root is the Linux norm — remote unlock is painful enough that
    # most servers ship without it by choice. Warning on every Linux host by
    # default (which is how this first shipped) flags an intentional decision as a
    # security problem on the whole fleet at once.
    #
    # It also gets its OWN key rather than riding `security_hardening`: an
    # operator who wants SSH-hardening advice should not be forced to take
    # fleet-wide LUKS warnings with it.
    #
    # Rendered ONLY when the agent actually answered — it returns {} rather than
    # encrypted:False when device-mapper is not visible, so a host that cannot
    # see is silent rather than reported as unencrypted.
    de = si.get("disk_encryption")
    if disk_encryption and isinstance(de, dict) and isinstance(de.get("encrypted"), bool):
        enc = de["encrypted"]
        mounts = de.get("encrypted_mounts") or []
        kinds = sorted(
            {
                str(d.get("type") or "").upper()
                for d in (de.get("crypt_devices") or [])
                if isinstance(d, dict) and d.get("type")
            }
        )
        if enc:
            detail = ", ".join(kinds) or "dm-crypt"
            if mounts:
                detail += f" — {plural(len(mounts), 'mount', 'mounts')}: " + ", ".join(mounts[:4])
                if len(mounts) > 4:
                    detail += f", +{len(mounts) - 4} more"
        else:
            detail = "no encrypted volume found"
        add(
            "linux_disk_encryption",
            "Disk encryption (LUKS)",
            "security",
            "ok" if enc else "warning",
            detail,
        )

    # ── v7.0.2: UEFI Secure Boot, from the top-level signal ──
    # The Linux agent reads /sys/firmware/efi/efivars/SecureBoot-*; the Windows
    # agent reports the same fact under win_posture, which `win_secure_boot`
    # above already covers. Only one of the two is ever present on a host, so an
    # operator never sees both rows — the ids stay separate so a Windows fleet's
    # existing mutes and history keep pointing at the same check.
    #
    # OPT-IN (`secure_boot_checks`, default off), for the same reason as LUKS
    # above and corrected from how this first shipped. The first version argued
    # that booting an unsigned kernel "is not a trade-off anyone makes on
    # purpose", which is wrong on Linux: out-of-tree modules — ZFS, NVIDIA,
    # VirtualBox, anything via DKMS — do not load under Secure Boot unless their
    # signing key is enrolled, so turning it off is a routine, intentional
    # decision. Warning by default flags that decision as a security problem on
    # a whole fleet at once, which is the guard-fires-on-every-healthy-host
    # failure this codebase has shipped before.
    #
    # The agent leaves the key ABSENT when there is no EFI variable at all
    # (BIOS/CSM boot, a container, a VM without OVMF), so a host where the
    # question does not apply stays silent either way.
    if secure_boot and isinstance(si.get("secure_boot"), bool):
        sb = si["secure_boot"]
        add(
            "secure_boot",
            "Secure Boot",
            "security",
            "ok" if sb else "warning",
            "enabled" if sb else "OFF — firmware will boot an unsigned kernel",
        )

    mp = si.get("mac_posture")
    if isinstance(mp, dict):
        if "filevault" in mp:
            fv = bool(mp["filevault"])
            add(
                "mac_filevault",
                "FileVault disk encryption",
                "security",
                "ok" if fv else "warning",
                "on" if fv else "OFF",
            )
        if "firewall" in mp:
            mfw = bool(mp["firewall"])
            add(
                "mac_firewall",
                "Application Firewall",
                "security",
                "ok" if mfw else "warning",
                "enabled" if mfw else "OFF",
            )
        if "gatekeeper" in mp:
            gk = bool(mp["gatekeeper"])
            add(
                "mac_gatekeeper",
                "Gatekeeper",
                "security",
                "ok" if gk else "warning",
                "enabled" if gk else "DISABLED",
            )
        if "sip" in mp:
            sip = bool(mp["sip"])
            add(
                "mac_sip",
                "System Integrity Protection",
                "security",
                "ok" if sip else "warning",
                "enabled" if sip else "DISABLED",
            )
        if "auto_security_update" in mp:
            au = bool(mp["auto_security_update"])
            add(
                "mac_auto_update",
                "Automatic security updates",
                "patch",
                "ok" if au else "warning",
                "on" if au else "off",
            )

    # ── v6.4.2: Linux security-posture checks ────────────────────────────────
    # The agent has collected host firewall state, sshd hardening and the
    # auto-update mechanism for releases, and every one of them drove only the
    # risk score and the advisory list — never a Checks-page row, never
    # alertable — while the Windows and macOS equivalents above ARE check rows.
    # This closes that cross-platform asymmetry. All three are derived from data
    # already stored (sysinfo.firewall / .ssh_config / .autoupdate) and are
    # Linux-only by construction (Windows/macOS report firewall under
    # win_posture/mac_posture, not the top-level dict/keys read here).

    # Host firewall. active is tri-state: True=active ruleset, False=no active
    # ruleset, None=unknown (a locked-down probe) — mirror advisory.py and never
    # flag unknown as off (that would invent a failing bill of health).
    fw = si.get("firewall")
    if isinstance(fw, dict) and fw.get("active") is not None:
        active = bool(fw.get("active"))
        backends = fw.get("backends")
        on_names = (
            [b.get("name") for b in backends if isinstance(b, dict) and b.get("active")]
            if isinstance(backends, list)
            else []
        )
        add(
            "linux_firewall",
            "Host firewall",
            "security",
            "ok" if active else "warning",
            (
                ", ".join(str(n) for n in on_names if n) + " active"
                if active and on_names
                else (
                    "active" if active else "no active ruleset (nftables/iptables/ufw all inactive)"
                )
            ),
        )

    # sshd hardening. Values are the first token of each directive, lowercased.
    # v6.4.2: OPT-IN — root/password/empty-password SSH is often an intentional
    # choice, so this advisory only renders when Security hardening is enabled.
    sc = si.get("ssh_config")
    if security_hardening and isinstance(sc, dict) and sc:
        pel = str(sc.get("permit_empty_passwords", "")).lower()
        prl = str(sc.get("permit_root_login", "")).lower()
        pwa = str(sc.get("password_authentication", "")).lower()
        issues = []
        if pel == "yes":
            issues.append("empty passwords permitted")
        if prl == "yes":
            issues.append("root login with a password permitted")
        if pwa == "yes":
            issues.append("password authentication enabled")
        # v6.4.3: the agent has collected x11_forwarding and the heartbeat has
        # whitelisted it into the store since the sshd collector shipped, and
        # nothing read it — the field existed end to end and meant nothing.
        # X11 forwarding lets a host the user SSHes FROM read that session's
        # keystrokes and windows, so it is a lateral-movement path in exactly
        # the direction this check covers. Advisory, never critical: plenty of
        # workstations enable it .
        if str(sc.get("x11_forwarding", "")).lower() == "yes":
            issues.append("X11 forwarding enabled")
        status = "critical" if pel == "yes" else "warning" if issues else "ok"
        add(
            "linux_ssh_hardening",
            "SSH daemon hardening",
            "security",
            status,
            "; ".join(issues) if issues else "root password login and empty passwords disallowed",
        )

    # 8.0.3: post-quantum key exchange in sshd and in the host's OpenSSL. Opt-in with the rest of Security hardening: traffic
    # recorded today can be decrypted once a large quantum computer exists, so a classical-only key exchange is advice to act
    # on, not an outage.
    if security_hardening:
        ok, detail = ssh_pq_kex(si.get("ssh_config"))
        if ok is not None:
            add(
                "linux_ssh_pq_kex",
                "SSH post-quantum key exchange",
                "security",
                "ok" if ok else "warning",
                detail,
            )
        ok, detail = openssl_pq(si.get("openssl_version"))
        if ok is not None:
            add(
                "linux_openssl_pq",
                "OpenSSL post-quantum support",
                "security",
                "ok" if ok else "warning",
                detail,
            )

    # Automatic security updates — the Linux twin of mac_auto_update above.
    # v6.4.2: OPT-IN — many operators manage patching , so this
    # advisory only renders when Security hardening is enabled.
    au = si.get("autoupdate")
    if security_hardening and isinstance(au, dict) and "enabled" in au:
        on = bool(au.get("enabled"))
        mech = str(au.get("mechanism") or "").strip()
        add(
            "linux_auto_update",
            "Automatic security updates",
            "patch",
            "ok" if on else "warning",
            (
                f"on ({mech})"
                if on and mech
                else "on" if on else "off (no unattended-upgrades / dnf-automatic)"
            ),
        )

    # v4.1.0: operator-defined custom checks (process/port), scoped to this host.
    if custom_defs:
        out.extend(_custom_checks_for(dev_id, dev, custom_defs, disabled))
    # v4.1.0: custom monitoring-script results surfaced as checks (pass/fail).
    if scripts:
        for sid, res in (dev.get("custom_script_results") or {}).items():
            if not isinstance(res, dict):
                continue
            name = (scripts.get(sid) or {}).get("name") or sid
            okv = res.get("ok")
            status = "unknown" if okv is None else ("ok" if okv else "critical")
            last = ""
            if res.get("output"):
                parts = str(res["output"]).strip().splitlines()
                last = parts[-1] if parts else ""
            # 7.4.9: a script read as a plugin has four states, and its own first line says what it found; the
            # last line of a plugin's output is long output or nothing. A two-state script is read as before.
            if res.get("mode") == "nagios" and res.get("state") in (
                "ok",
                "warning",
                "critical",
                "unknown",
            ):
                status = res["state"]
                last = str(res.get("status_text") or "")
            add(
                f"script:{sid}",
                f"Script: {name}",
                "script",
                status,
                last or ("passed" if okv else "failed"),
            )
    return out


# ── Custom checks (v4.1.0) ──────────────────────────────────────────────────
# Operator-defined checks assignable to a single host, a tag, a group, or the
# whole fleet. SERVER_CHECK_TYPES are evaluated here from data the agent already
# reports; AGENT_CHECK_TYPES are pushed to the agent (in the heartbeat response),
# evaluated on-host, and reported back in sysinfo['custom_check_results'].
SERVER_CHECK_TYPES = ("process", "port_open", "port_closed")

# Integrity-Guard check types: they hold a learned on-host baseline, so a row
# of one of these types is a "protect" check regardless of how it was created
# (mirrors the client's _CC_GUARD_TYPES in app-checks.js).
GUARD_CHECK_TYPES = ("dir_baseline", "file_hash", "egress_flagged")
# Types whose baseline an operator may legitimately re-accept (a real deploy)
# — these get a "Reset baseline" action in the UI (client _CC_BASELINE_TYPES).
BASELINE_CHECK_TYPES = ("dir_baseline", "file_hash", "egress_baseline", "auth_new_source")

AGENT_CHECK_TYPES = (
    "file_present",
    "file_absent",
    "log_errors",
    "job_fresh",
    "systemd_unit",
    # v6.2.0: the Windows analogue of systemd_unit — is a named
    # Windows service Running? Evaluated on-host via Get-Service.
    "windows_service",
    # v6.4.1: the macOS analogue — is a named launchd job loaded and running?
    # Evaluated on-host via `launchctl list <label>`. Loaded-but-not-running is
    # a warning, not critical, because that is normal for an on-demand job.
    "launchd_service",
    # ── on-host integrity & network tripwires ───────────────────────────────
    # All three take only `param` (no extra pushed fields) and reuse the
    # generic custom_check_failed/recovered alert flow. Evaluated on-host,
    # read-only, bounded. Baseline-on-first-run types store a small marker in
    # the agent state dir keyed by the check id.
    #   file_hash      — a pinned file's SHA-256 changed since first seen.
    #   dir_baseline   — a new/changed/removed file appeared under a watched
    #                    subtree; `param` is "path" or "path::glob"
    #                    (e.g. /var/www::*.php). Skips cache/tmp/log/.git dirs.
    #   egress_flagged — an active outbound connection matches an operator
    #                    IP/CIDR flag-list (`param` = comma/space-separated).
    "file_hash",
    "dir_baseline",
    "egress_flagged",
    #   file_contains  — a CONTENT match across a subtree: `param` is the path
    #                    (or path::glob) and `pattern` a regex. Turns "a file
    #                    appeared" into "a file appeared AND it looks like a web
    #                    shell". Read-only, bounded by file count and bytes.
    "file_contains",
    #   egress_baseline — learns the EXTERNAL destinations a host normally
    #                     reaches (by /24 or /64, so CDN churn does not flap)
    #                     and alerts ONCE per new one. Needs no prior
    #                     threat intel, unlike egress_flagged. `param` is an
    #                     optional CIDR ignore-list.
    "egress_baseline",
    #   auth_new_source — learns which source networks successfully log in over
    #                     SSH and alerts the first time one appears from
    #                     somewhere new. `param` is an optional CIDR
    #                     ignore-list (office / VPN ranges).
    "auth_new_source",
    #   registry        — a Windows registry value (HKLM only) against an
    #                     expected one. The definition is its own fields (hive,
    #                     path, value, op, expect, see validate_registry_check);
    #                     `param` is the one-line form built from them. Only the
    #                     Windows agent evaluates it, read-only, through winreg.
    "registry",
)

# Types only the Windows agent can evaluate. A host that is not a Windows one is
# not given the check and shows no row for it: applying a registry baseline to
# the whole fleet must not put an "unknown" row on every Linux host.
WINDOWS_ONLY_CHECK_TYPES = ("registry",)

# ── registry value checks ───────────────────────────────────────────────────
# The rules a registry check is held to. The Windows agent holds itself to the
# same ones (it does not trust the server, and the server does not trust an old
# definition), and tests/test_registry_check.py feeds both the same inputs.
#
# HKLM only: the agent runs as SYSTEM, so HKCU would be SYSTEM's own hive and
# says nothing about any user. SOFTWARE and SYSTEM are the two places policy and
# service settings live; SAM, SECURITY and BCD00000000 hold password hashes and
# boot data and are not readable by a check. The path and value name are
# restricted to the characters registry names use in practice, which also keeps
# a traversal-looking or shell-looking string out of every place the definition
# is stored, shown or logged.
REGISTRY_HIVES = ("HKLM",)
REGISTRY_ROOTS = ("SOFTWARE", "SYSTEM")
REGISTRY_OPS = ("equals", "not_equals", "at_least", "at_most", "exists", "missing")
REGISTRY_OPS_WITH_EXPECT = ("equals", "not_equals", "at_least", "at_most")
REGISTRY_OPS_NUMERIC = ("at_least", "at_most")
REGISTRY_MAX_SEGMENTS = 12
REGISTRY_MAX_PATH = 200
REGISTRY_MAX_VALUE_NAME = 64
REGISTRY_MAX_EXPECT = 100
_REGISTRY_NAME_RE = re.compile(r"^[A-Za-z0-9 .\-_(){}\\]+$")
_REGISTRY_INT_RE = re.compile(r"^-?[0-9]{1,20}$")
_REGISTRY_HEX_RE = re.compile(r"^0[xX][0-9a-fA-F]{1,16}$")
_REGISTRY_INT_MIN = -(2**63)
_REGISTRY_INT_MAX = 2**64 - 1


def registry_number(text):
    """A whole number written the way a person writes a DWORD: decimal, or 0x followed by hex.

    None for anything else (and for a number outside what a registry value can hold), so
    that a caller can tell "a number" from "some text" without catching anything.
    """
    if isinstance(text, bool):
        return None
    if isinstance(text, int):
        number = text
    elif isinstance(text, str):
        s = text.strip()
        if _REGISTRY_INT_RE.match(s):
            number = int(s, 10)
        elif _REGISTRY_HEX_RE.match(s):
            number = int(s, 16)
        else:
            return None
    else:
        return None
    return number if _REGISTRY_INT_MIN <= number <= _REGISTRY_INT_MAX else None


def _registry_text(value, limit):
    """`value` as trimmed text, cut one character past `limit` so a caller can tell "too long" from "fits"."""
    s = "" if value is None else str(value)
    return s.strip()[: limit + 1]


# What a registry check is refused for. Fixed sentences, so each is a dictionary key of the
# interface and a person who chose another language reads the refusal in it (the Add check
# dialog shows the server's sentence as it arrives).
REGISTRY_REFUSALS = (
    "a registry check needs a path, a value name and a condition",
    "the hive must be HKLM: the agent runs as SYSTEM, so any other hive would be its own and tell you nothing about your users",
    "a registry path is required",
    "the registry path is longer than 200 characters",
    "the registry path may hold only letters, digits, spaces, backslashes and . - _ ( ) { }",
    "the registry path has more than 12 parts",
    "the registry path has an empty part (a backslash at either end, or two in a row)",
    "a part of the registry path cannot be . or ..",
    "the registry path must start with SOFTWARE or SYSTEM",
    "a value name is required",
    "the value name is longer than 64 characters",
    "the value name may hold only letters, digits, spaces and . - _ ( ) { }",
    "the condition must be one of: equals, not_equals, at_least, at_most, exists, missing",
    "an expected value is required",
    "the expected value is longer than 100 characters",
    "the expected value cannot hold control characters",
    "this condition compares numbers: the expected value must be a whole number",
)
(
    _R_NO_BODY,
    _R_HIVE,
    _R_NO_PATH,
    _R_PATH_LONG,
    _R_PATH_CHARS,
    _R_PATH_PARTS,
    _R_PATH_EMPTY,
    _R_PATH_DOTS,
    _R_PATH_ROOT,
    _R_NO_NAME,
    _R_NAME_LONG,
    _R_NAME_CHARS,
    _R_OP,
    _R_NO_EXPECT,
    _R_EXPECT_LONG,
    _R_EXPECT_CTRL,
    _R_EXPECT_NUMBER,
) = REGISTRY_REFUSALS


def validate_registry_check(body):
    """(definition, "") for a registry check, or (None, what was refused).

    `body` is what the Add check dialog (or the API) sent: hive, path, value, op, expect. The
    definition that comes back holds exactly the five fields the agent reads, in their
    canonical form: the hive upper case, the root of the path upper case, and `expect` a
    number when it reads as one. An operation that takes no expected value (exists, missing)
    drops it.
    """
    if not isinstance(body, dict):
        return None, _R_NO_BODY
    hive = _registry_text(body.get("hive") or "HKLM", 16).upper()
    if hive not in REGISTRY_HIVES:
        return None, _R_HIVE
    path = _registry_text(body.get("path"), REGISTRY_MAX_PATH)
    if not path:
        return None, _R_NO_PATH
    if len(path) > REGISTRY_MAX_PATH:
        return None, _R_PATH_LONG
    if not _REGISTRY_NAME_RE.match(path):
        return None, _R_PATH_CHARS
    parts = path.split("\\")
    if len(parts) > REGISTRY_MAX_SEGMENTS:
        return None, _R_PATH_PARTS
    if any(not p.strip() for p in parts):
        return None, _R_PATH_EMPTY
    if any(set(p) <= {"."} for p in parts):
        return None, _R_PATH_DOTS
    if parts[0].upper() not in REGISTRY_ROOTS:
        return None, _R_PATH_ROOT
    parts[0] = parts[0].upper()
    name = _registry_text(body.get("value"), REGISTRY_MAX_VALUE_NAME)
    if not name:
        return None, _R_NO_NAME
    if len(name) > REGISTRY_MAX_VALUE_NAME:
        return None, _R_NAME_LONG
    if not _REGISTRY_NAME_RE.match(name) or "\\" in name:
        return None, _R_NAME_CHARS
    op = _registry_text(body.get("op"), 16).lower()
    if op not in REGISTRY_OPS:
        return None, _R_OP
    clean = {"hive": hive, "path": "\\".join(parts), "value": name, "op": op}
    if op in REGISTRY_OPS_WITH_EXPECT:
        text = _registry_text(body.get("expect"), REGISTRY_MAX_EXPECT)
        if not text:
            return None, _R_NO_EXPECT
        if len(text) > REGISTRY_MAX_EXPECT:
            return None, _R_EXPECT_LONG
        if any(c < " " or c == "\x7f" for c in text):
            return None, _R_EXPECT_CTRL
        number = registry_number(text)
        if op in REGISTRY_OPS_NUMERIC:
            if number is None:
                return None, _R_EXPECT_NUMBER
            clean["expect"] = number
        else:
            clean["expect"] = number if number is not None else text
    return clean, ""


def registry_param(defn):
    """The one-line form of a registry definition: HKLM\\path\\value op expected.

    It stands where `param` stands for the other types: the Checks list shows it, and the
    catalog's "applied" marks and the apply step's de-duplication compare it, so two checks of
    one value with different conditions are two checks.
    """
    line = f"{defn.get('hive', 'HKLM')}\\{defn.get('path', '')}\\{defn.get('value', '')}"
    line += f" {defn.get('op', '')}"
    if "expect" in defn:
        line += f" {defn['expect']}"
    return line


# v6.2.3: a shipped catalog of RECOMMENDED baseline checks — the checks analogue
# of "service baselines". The operator applies a selection to a scope (all / a
# group / a tag) in one click and each becomes a scoped custom_check (target_kind
# all/group/tag), so it evaluates, shows OK/WARN/CRIT, alerts and can be silenced
# per host exactly like any custom check — and stays live as hosts join the scope.
# `param` defaults suit a Debian/Ubuntu fleet and are EDITABLE after applying
# (e.g. crond.service on RHEL, firewalld/nftables, chrony vs systemd-timesyncd).
# Adding a template = one dict; the apply handler and UI read this list.
CHECK_BASELINE_CATALOG = (
    # ── Core liveness ────────────────────────────────────────────────────────
    {
        "cat": "Core liveness",
        "id": "agent_running",
        "type": "systemd_unit",
        "param": "remotepower-agent.service",
        "name": "Monitoring agent running",
        "desc": "The RemotePower agent service is active.",
    },
    {
        "cat": "Core liveness",
        "id": "time_sync",
        "type": "systemd_unit",
        "param": "systemd-timesyncd.service",
        "name": "Time sync active",
        "desc": "Clock sync daemon is running (chrony.service on some hosts).",
    },
    {
        "cat": "Core liveness",
        "id": "cron_running",
        "type": "systemd_unit",
        "param": "cron.service",
        "name": "Cron/scheduler running",
        "desc": "The system scheduler is up (crond.service on RHEL family).",
    },
    # ── Security posture ─────────────────────────────────────────────────────
    {
        "cat": "Security posture",
        "id": "firewall_active",
        "type": "systemd_unit",
        "param": "ufw.service",
        "name": "Firewall active",
        "desc": "Host firewall is running (firewalld.service / nftables.service elsewhere).",
    },
    {
        "cat": "Security posture",
        "id": "auditd_running",
        "type": "systemd_unit",
        "param": "auditd.service",
        "name": "Audit daemon running",
        "desc": "The Linux audit daemon is active.",
    },
    {
        "cat": "Security posture",
        "id": "unattended_upgrades",
        "type": "systemd_unit",
        "param": "unattended-upgrades.service",
        "name": "Unattended upgrades running",
        "desc": "Automatic security updates are enabled (Debian/Ubuntu).",
    },
    {
        "cat": "Security posture",
        "id": "ssh_reachable",
        "type": "port_open",
        "param": "22",
        "name": "SSH port 22 reachable",
        "desc": "The host is listening on SSH.",
    },
    {
        "cat": "Security posture",
        "id": "telnet_closed",
        "type": "port_closed",
        "param": "23",
        "name": "Telnet (23) not listening",
        "desc": "Cleartext telnet must never be exposed.",
    },
    # ── Filesystem / OS ──────────────────────────────────────────────────────
    {
        "cat": "Filesystem / OS",
        "id": "nologin_absent",
        "type": "file_absent",
        "param": "/etc/nologin",
        "name": "Logins not disabled",
        "desc": "/etc/nologin present means all non-root logins are blocked (stuck maintenance).",
    },
    {
        "cat": "Filesystem / OS",
        "id": "no_oom",
        "type": "log_errors",
        "param": "Out of memory|oom-kill|Killed process",
        "name": "No OOM-kill in the last hour",
        "desc": "Watches the journal for kernel out-of-memory kills.",
        "extras": {"window_min": 60, "warn": 1, "crit": 1},
    },
    {
        "cat": "Filesystem / OS",
        "id": "reboot_not_pending",
        "type": "file_absent",
        "param": "/run/reboot-required",
        "name": "No pending reboot",
        "desc": "A kernel/library update is waiting for a reboot (Debian/Ubuntu).",
    },
    # ── Role-tagged (apply to the matching tag, not fleet-wide) ───────────────
    {
        "cat": "Role-tagged",
        "id": "docker_running",
        "type": "systemd_unit",
        "param": "docker.service",
        "name": "Docker running",
        "desc": "Container runtime is up.",
        "target_kind": "tag",
        "target": "docker",
    },
    {
        "cat": "Role-tagged",
        "id": "nginx_running",
        "type": "systemd_unit",
        "param": "nginx.service",
        "name": "nginx running",
        "desc": "Web server is up.",
        "target_kind": "tag",
        "target": "web",
    },
    {
        "cat": "Role-tagged",
        "id": "postgres_running",
        "type": "systemd_unit",
        "param": "postgresql.service",
        "name": "PostgreSQL running",
        "desc": "Database server is up.",
        "target_kind": "tag",
        "target": "db",
    },
    # v6.3.1: optional watcher for the agentless syslog receiver — apply it to
    # the RemotePower server host (tag it `rp-server`). Pairs with the
    # informational Server-status subsystems row; this catalog row is the
    # opt-in ALERTING side (a critical Checks row when the unit stops).
    {
        "cat": "Role-tagged",
        "id": "rp_syslogd_running",
        "type": "systemd_unit",
        "param": "remotepower-syslogd.service",
        "name": "RemotePower syslog receiver running",
        "desc": "The agentless syslog intake daemon (remotepower-syslogd) is "
        "active. Optional — apply to the RemotePower server host "
        "(tag it rp-server).",
        "target_kind": "tag",
        "target": "rp-server",
    },
    {
        "cat": "Role-tagged",
        "id": "rp_kmipd_running",
        "type": "systemd_unit",
        "param": "remotepower-kmipd.service",
        "name": "RemotePower KMIP key server running",
        "desc": "The KMIP key server (remotepower-kmipd) is active. Apply this "
        "if any appliance unlocks its encrypted storage against this "
        "host — those volumes will not mount while it is down. Optional; "
        "apply to the RemotePower server host (tag it rp-server).",
        "target_kind": "tag",
        "target": "rp-server",
    },
    # ── Web / application security (apply to the `web` tag) ───────────────────
    # Tripwires for hosts that serve web applications. Params are EDITABLE after
    # applying — point them at your own web root, configs, and threat ranges.
    {
        "cat": "Web / application security",
        "id": "webroot_integrity",
        "type": "dir_baseline",
        "param": "/var/www::*.php",
        "name": "Web root code integrity",
        "desc": "Baselines executable files under the web root on first run, "
        "then alerts if any PHP file is added, changed, or removed. "
        "Edit the path/glob to match your document root "
        "(e.g. /srv/www::*.php).",
        "target_kind": "tag",
        "target": "web",
    },
    {
        "cat": "Web / application security",
        "id": "webshell_signature",
        "type": "file_contains",
        "param": "/var/www::*.php",
        "pattern": r"eval\s*\(\s*(base64_decode|gzinflate|gzuncompress|str_rot13)",
        "name": "No obfuscated PHP loader in the web root",
        "desc": "Greps the web root for the classic packed-web-shell idiom — eval() "
        "wrapped around base64_decode/gzinflate/str_rot13. Content-based, so "
        "it fires on a NAME you have never seen, unlike a filename tripwire. "
        "Edit the path/glob for your document root.",
        "target_kind": "tag",
        "target": "web",
    },
    {
        "cat": "Web / application security",
        "id": "wp_muplugins_integrity",
        "type": "dir_baseline",
        "param": "/var/www/html/wp-content/mu-plugins",
        "name": "No new must-use plugins (WordPress)",
        "desc": "mu-plugins load automatically on EVERY request and never appear in "
        "the plugin admin list, which makes the directory a favourite "
        "persistence and credential-capture spot. It is normally empty or "
        "tiny, so anything new here is worth a look. Edit the path to your "
        "document root.",
        "target_kind": "tag",
        "target": "web",
    },
    {
        "cat": "Web / application security",
        "id": "wp_config_integrity",
        "type": "file_hash",
        "param": "/var/www/html/wp-config.php",
        "name": "WordPress wp-config.php unchanged",
        "desc": "Holds the database credentials and auth salts. A change is either a "
        "real config edit or someone tampering with keys and constants. Edit "
        "the path to your document root.",
        "target_kind": "tag",
        "target": "web",
    },
    {
        "cat": "Web / application security",
        "id": "accounts_integrity",
        "type": "file_hash",
        "param": "/etc/passwd",
        "name": "User accounts file unchanged",
        "desc": "Alerts if /etc/passwd changes — a new account is a classic "
        "post-exploitation step. Baselines on first run.",
    },
    {
        "cat": "Web / application security",
        "id": "crontab_integrity",
        "type": "file_hash",
        "param": "/etc/crontab",
        "name": "System crontab unchanged",
        "desc": "Alerts if /etc/crontab changes — a common persistence spot. "
        "Baselines on first run.",
    },
    {
        "cat": "Web / application security",
        "id": "crond_dir_integrity",
        "type": "dir_baseline",
        "param": "/etc/cron.d",
        "name": "No new cron jobs (/etc/cron.d)",
        "desc": "Baselines /etc/cron.d, then alerts if a cron file is added or "
        "changed — another common persistence spot.",
    },
    {
        "cat": "Web / application security",
        "id": "egress_new_destination",
        "type": "egress_baseline",
        "param": "192.0.2.0/24",
        "name": "No new outbound destinations",
        "desc": "Learns which external networks this host normally connects out to, "
        "then alerts the first time it reaches somewhere new — a beacon to a "
        "C2 you have never heard of shows up with no threat intel at all. "
        "Each new destination alerts once and is then remembered. The param "
        "is a CIDR IGNORE-list for your own infrastructure; the shipped "
        "value is RFC-5737 documentation space, a harmless placeholder.",
        "target_kind": "tag",
        "target": "web",
    },
    {
        "cat": "Web / application security",
        "id": "egress_flagged_ranges",
        "type": "egress_flagged",
        "param": "192.0.2.0/24",
        "name": "No outbound to flagged ranges",
        "desc": "Alerts if a host opens an outbound connection to an address in "
        "your flag-list. The example range is RFC-5737 documentation "
        "space — replace it with your threat-intel IPs/CIDRs "
        "(comma or space separated).",
    },
    # ── Hardening — services that should be running ───────────────────────────
    {
        "cat": "Hardening — services",
        "id": "fail2ban_running",
        "type": "systemd_unit",
        "param": "fail2ban.service",
        "name": "Brute-force protection running",
        "desc": "fail2ban is active, so repeated auth failures get banned instead of retried forever.",
    },
    {
        "cat": "Hardening — services",
        "id": "apparmor_running",
        "type": "systemd_unit",
        "param": "apparmor.service",
        "name": "AppArmor active",
        "desc": "Mandatory access control is enforcing (use selinux equivalents on RHEL family).",
    },
    {
        "cat": "Hardening — services",
        "id": "sshd_running",
        "type": "systemd_unit",
        "param": "ssh.service",
        "name": "SSH daemon running",
        "desc": "Remote access is up (sshd.service on RHEL family). Pair with the port check.",
    },
    {
        "cat": "Hardening — services",
        "id": "journald_running",
        "type": "systemd_unit",
        "param": "systemd-journald.service",
        "name": "System journal running",
        "desc": "Without the journal you lose the log trail every other detection depends on.",
    },
    {
        "cat": "Hardening — services",
        "id": "rsyslog_running",
        "type": "systemd_unit",
        "param": "rsyslog.service",
        "name": "Syslog daemon running",
        "desc": "Needed if you forward logs off-box; a silenced logger hides an intrusion.",
    },
    {
        "cat": "Hardening — services",
        "id": "freshclam_running",
        "type": "systemd_unit",
        "param": "clamav-freshclam.service",
        "name": "AV signature updater running",
        "desc": "Antivirus definitions keep updating — stale signatures detect nothing new.",
    },
    {
        "cat": "Hardening — services",
        "id": "clamd_running",
        "type": "systemd_unit",
        "param": "clamav-daemon.service",
        "name": "AV scanning daemon running",
        "desc": "clamd is the engine on-access scanning actually scans WITH. Without it "
        "a file-integrity monitor still collects events but scans nothing, so "
        "on-access protection fails silently — check the daemon, not just the "
        "signature updater. Also confirm it is enabled at boot.",
    },
    # ── Hardening — services that must NOT be reachable ───────────────────────
    {
        "cat": "Hardening — must not listen",
        "id": "ftp_closed",
        "type": "port_closed",
        "param": "21",
        "name": "FTP (21) not listening",
        "desc": "Cleartext file transfer. Use SFTP/FTPS instead.",
    },
    {
        "cat": "Hardening — must not listen",
        "id": "rlogin_closed",
        "type": "port_closed",
        "param": "513",
        "name": "rlogin (513) not listening",
        "desc": "Legacy trust-based remote login with no real authentication.",
    },
    {
        "cat": "Hardening — must not listen",
        "id": "rsh_closed",
        "type": "port_closed",
        "param": "514",
        "name": "rsh (514) not listening",
        "desc": "Legacy remote shell, cleartext and trivially spoofed.",
    },
    {
        "cat": "Hardening — must not listen",
        "id": "rpcbind_closed",
        "type": "port_closed",
        "param": "111",
        "name": "rpcbind (111) not listening",
        "desc": "Portmapper is a classic reflection/amplification and enumeration vector.",
    },
    {
        "cat": "Hardening — must not listen",
        "id": "nfs_closed",
        "type": "port_closed",
        "param": "2049",
        "name": "NFS (2049) not listening",
        "desc": "Apply to hosts that are not meant to serve NFS.",
    },
    {
        "cat": "Hardening — must not listen",
        "id": "smb_closed",
        "type": "port_closed",
        "param": "445",
        "name": "SMB (445) not listening",
        "desc": "Apply to hosts that are not intentional file servers — a top ransomware vector.",
    },
    {
        "cat": "Hardening — must not listen",
        "id": "netbios_closed",
        "type": "port_closed",
        "param": "139",
        "name": "NetBIOS (139) not listening",
        "desc": "Legacy Windows file sharing; should not be exposed on a Linux host.",
    },
    {
        "cat": "Hardening — must not listen",
        "id": "vnc_closed",
        "type": "port_closed",
        "param": "5900",
        "name": "VNC (5900) not listening",
        "desc": "Remote desktop, frequently unauthenticated. Tunnel it over SSH instead.",
    },
    {
        "cat": "Hardening — must not listen",
        "id": "rdp_closed",
        "type": "port_closed",
        "param": "3389",
        "name": "RDP (3389) not listening",
        "desc": "Should never be open on a Linux host; a top brute-force target.",
    },
    {
        "cat": "Hardening — must not listen",
        "id": "dockerapi_closed",
        "type": "port_closed",
        "param": "2375",
        "name": "Docker API (2375) not listening",
        "desc": "The unauthenticated Docker socket over TCP is effectively remote root. Never expose it.",
    },
    {
        "cat": "Hardening — must not listen",
        "id": "mysql_closed",
        "type": "port_closed",
        "param": "3306",
        "name": "MySQL (3306) not listening",
        "desc": "Apply to hosts that are not database servers — databases should not be network-reachable.",
    },
    {
        "cat": "Hardening — must not listen",
        "id": "postgres_closed",
        "type": "port_closed",
        "param": "5432",
        "name": "PostgreSQL (5432) not listening",
        "desc": "Apply to hosts that are not database servers.",
    },
    {
        "cat": "Hardening — must not listen",
        "id": "redis_closed",
        "type": "port_closed",
        "param": "6379",
        "name": "Redis (6379) not listening",
        "desc": "Redis defaults to no auth — an exposed instance is a well-known RCE path.",
    },
    {
        "cat": "Hardening — must not listen",
        "id": "mongo_closed",
        "type": "port_closed",
        "param": "27017",
        "name": "MongoDB (27017) not listening",
        "desc": "Historically unauthenticated by default; a mass-ransom target.",
    },
    {
        "cat": "Hardening — must not listen",
        "id": "elastic_closed",
        "type": "port_closed",
        "param": "9200",
        "name": "Elasticsearch (9200) not listening",
        "desc": "Open clusters leak whole datasets and are trivially wiped.",
    },
    {
        "cat": "Hardening — must not listen",
        "id": "memcached_closed",
        "type": "port_closed",
        "param": "11211",
        "name": "memcached (11211) not listening",
        "desc": "A record-setting UDP amplification source when exposed.",
    },
    {
        "cat": "Hardening — must not listen",
        "id": "snmp_closed",
        "type": "port_closed",
        "param": "161",
        "name": "SNMP (161) not listening",
        "desc": "v1/v2c community strings are cleartext. Apply where SNMP is not meant to be enabled.",
    },
    # ── Hardening — Windows registry values (read-only, HKLM) ─────────────────
    # Each reads one registry value on a Windows host and compares it; the
    # description names the value it reads. A non-Windows host is never given
    # them (WINDOWS_ONLY_CHECK_TYPES), so applying them to the whole fleet is safe.
    # `param` is registry_param() of the extras, and tests/test_registry_check.py
    # holds the two together. A value that is not set passes a "not_equals" check
    # and fails the others: say which in the description.
    {
        "cat": "Hardening — Windows registry",
        "id": "win_smb1_server_off",
        "type": "registry",
        "param": r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\SMB1 not_equals 1",
        "name": "SMBv1 server off",
        "desc": r"Reads HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters\SMB1. "
        "It fails when the value is 1, which turns on SMBv1, the old file-sharing protocol "
        "that WannaCry spread over. No value passes, because a fresh install of current "
        "Windows does not turn SMBv1 on. Windows 7 and Server 2008 R2 leave it on, so set "
        "the value to 0 there.",
        "extras": {
            "hive": "HKLM",
            "path": r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
            "value": "SMB1",
            "op": "not_equals",
            "expect": 1,
        },
    },
    {
        "cat": "Hardening — Windows registry",
        "id": "win_ntlm_level_5",
        "type": "registry",
        "param": r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel at_least 5",
        "name": "NTLM level 5",
        "desc": r"Reads HKLM\SYSTEM\CurrentControlSet\Control\Lsa\LmCompatibilityLevel. "
        "Level 5 sends NTLMv2 only, and a domain controller refuses LM and NTLM. A lower "
        "level, or no value, lets weaker sign-in methods through, so both fail.",
        "extras": {
            "hive": "HKLM",
            "path": r"SYSTEM\CurrentControlSet\Control\Lsa",
            "value": "LmCompatibilityLevel",
            "op": "at_least",
            "expect": 5,
        },
    },
    {
        "cat": "Hardening — Windows registry",
        "id": "win_uac_enabled",
        "type": "registry",
        "param": r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA equals 1",
        "name": "UAC enabled",
        "desc": r"Reads HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA. "
        "User Account Control is on only when the value is 1. With it off, programs run "
        "with full administrator rights without asking. Any other value, or none, fails.",
        "extras": {
            "hive": "HKLM",
            "path": r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
            "value": "EnableLUA",
            "op": "equals",
            "expect": 1,
        },
    },
    {
        "cat": "Hardening — Windows registry",
        "id": "win_defender_realtime_policy",
        "type": "registry",
        "param": r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring not_equals 1",
        "name": "Defender real-time protection not disabled by policy",
        "desc": r"Reads HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring. "
        "It fails when a policy sets the value to 1, which turns real-time protection off. "
        "No value means no policy, which passes. This reads the policy, not the live state "
        "of Defender, which the Defender checks report.",
        "extras": {
            "hive": "HKLM",
            "path": r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
            "value": "DisableRealtimeMonitoring",
            "op": "not_equals",
            "expect": 1,
        },
    },
    {
        "cat": "Hardening — Windows registry",
        "id": "win_rdp_nla_required",
        "type": "registry",
        "param": r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp\UserAuthentication equals 1",
        "name": "RDP network-level authentication required",
        "desc": r"Reads HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp\UserAuthentication. "
        "The value 1 makes Remote Desktop ask for a sign-in before it starts a desktop "
        "session, which keeps unauthenticated clients away from the login screen. Apply "
        "it to hosts that allow Remote Desktop.",
        "extras": {
            "hive": "HKLM",
            "path": r"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp",
            "value": "UserAuthentication",
            "op": "equals",
            "expect": 1,
        },
    },
    {
        "cat": "Hardening — Windows registry",
        "id": "win_cached_logons_max_4",
        "type": "registry",
        "param": r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\CachedLogonsCount at_most 4",
        "name": "Cached logons at most 4",
        "desc": r"Reads HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\CachedLogonsCount, "
        "a number kept as text. It is how many domain sign-ins Windows remembers so a user "
        "can sign in with no domain controller in reach. 4 or fewer is the usual limit. "
        "A host with no value uses the default of 10, so it fails.",
        "extras": {
            "hive": "HKLM",
            "path": r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon",
            "value": "CachedLogonsCount",
            "op": "at_most",
            "expect": 4,
        },
    },
    # ── Integrity — critical files (baseline on first run, alert on change) ───
    {
        "cat": "Integrity — critical files",
        "id": "shadow_integrity",
        "type": "file_hash",
        "param": "/etc/shadow",
        "name": "Password hashes unchanged",
        "desc": "Any edit to /etc/shadow outside a known change is a credential event.",
    },
    {
        "cat": "Integrity — critical files",
        "id": "group_integrity",
        "type": "file_hash",
        "param": "/etc/group",
        "name": "Group membership unchanged",
        "desc": "Catches a user being quietly added to sudo/wheel/docker.",
    },
    {
        "cat": "Integrity — critical files",
        "id": "sudoers_integrity",
        "type": "file_hash",
        "param": "/etc/sudoers",
        "name": "sudoers unchanged",
        "desc": "A sudoers edit is a direct privilege-escalation persistence step.",
    },
    {
        "cat": "Integrity — critical files",
        "id": "sshd_config_integrity",
        "type": "file_hash",
        "param": "/etc/ssh/sshd_config",
        "name": "SSH server config unchanged",
        "desc": "Catches re-enabled root login, password auth, or an added AuthorizedKeysCommand.",
    },
    {
        "cat": "Integrity — critical files",
        "id": "hosts_integrity",
        "type": "file_hash",
        "param": "/etc/hosts",
        "name": "Hosts file unchanged",
        "desc": "A pinned hostname is a cheap way to redirect updates or exfiltration.",
    },
    {
        "cat": "Integrity — critical files",
        "id": "nsswitch_integrity",
        "type": "file_hash",
        "param": "/etc/nsswitch.conf",
        "name": "Name-service switch unchanged",
        "desc": "Controls where users/groups resolve from — a subtle backdoor location.",
    },
    {
        "cat": "Integrity — critical files",
        "id": "pam_integrity",
        "type": "file_hash",
        "param": "/etc/pam.d/common-auth",
        "name": "PAM auth stack unchanged",
        "desc": "A malicious PAM module line captures every password on the host.",
    },
    {
        "cat": "Integrity — critical files",
        "id": "fstab_integrity",
        "type": "file_hash",
        "param": "/etc/fstab",
        "name": "Mount table unchanged",
        "desc": "Catches a re-mounted or newly attached filesystem.",
    },
    {
        "cat": "Integrity — critical files",
        "id": "resolvconf_integrity",
        "type": "file_hash",
        "param": "/etc/resolv.conf",
        "name": "DNS resolvers unchanged",
        "desc": "Hijacked resolvers redirect traffic without touching anything else.",
    },
    {
        "cat": "Integrity — critical files",
        "id": "sources_integrity",
        "type": "file_hash",
        "param": "/etc/apt/sources.list",
        "name": "Package sources unchanged",
        "desc": "A rogue apt source lets an attacker ship you signed-looking packages.",
    },
    # ── Integrity — persistence paths (a new file here is how things survive) ─
    {
        "cat": "Integrity — persistence paths",
        "id": "crondaily_integrity",
        "type": "dir_baseline",
        "param": "/etc/cron.daily",
        "name": "No new daily cron jobs",
        "desc": "Baselines /etc/cron.daily and alerts on anything added or changed.",
    },
    {
        "cat": "Integrity — persistence paths",
        "id": "cronhourly_integrity",
        "type": "dir_baseline",
        "param": "/etc/cron.hourly",
        "name": "No new hourly cron jobs",
        "desc": "Baselines /etc/cron.hourly and alerts on anything added or changed.",
    },
    {
        "cat": "Integrity — persistence paths",
        "id": "systemdunits_integrity",
        "type": "dir_baseline",
        "param": "/etc/systemd/system",
        "name": "No new systemd units",
        "desc": "A dropped unit file is the most common modern persistence mechanism.",
    },
    {
        "cat": "Integrity — persistence paths",
        "id": "sudoersd_integrity",
        "type": "dir_baseline",
        "param": "/etc/sudoers.d",
        "name": "No new sudoers drop-ins",
        "desc": "One file here can grant passwordless root to any account.",
    },
    {
        "cat": "Integrity — persistence paths",
        "id": "rootssh_integrity",
        "type": "dir_baseline",
        "param": "/root/.ssh",
        "name": "root SSH keys unchanged",
        "desc": "An added authorized_keys entry is silent, permanent remote root.",
    },
    {
        "cat": "Integrity — persistence paths",
        "id": "profiled_integrity",
        "type": "dir_baseline",
        "param": "/etc/profile.d",
        "name": "No new shell profile scripts",
        "desc": "Runs for every interactive login — a classic quiet persistence spot.",
    },
    {
        "cat": "Integrity — persistence paths",
        "id": "localbin_integrity",
        "type": "dir_baseline",
        "param": "/usr/local/bin",
        "name": "No new local binaries",
        "desc": "Early on PATH, so a dropped binary here can shadow a real command.",
    },
    {
        "cat": "Integrity — persistence paths",
        "id": "sourceslistd_integrity",
        "type": "dir_baseline",
        "param": "/etc/apt/sources.list.d",
        "name": "No new package sources",
        "desc": "Catches an added repository that would feed you attacker packages.",
    },
    {
        "cat": "Integrity — persistence paths",
        "id": "ldsoconfd_integrity",
        "type": "dir_baseline",
        "param": "/etc/ld.so.conf.d",
        "name": "No new linker search paths",
        "desc": "Adding a library path enables library hijacking against every binary.",
    },
    # ── Files that must NOT exist ────────────────────────────────────────────
    {
        "cat": "Integrity — must not exist",
        "id": "ldpreload_absent",
        "type": "file_absent",
        "param": "/etc/ld.so.preload",
        "name": "No global library preload",
        "desc": "/etc/ld.so.preload injects a library into EVERY process — a hallmark of userland rootkits. It should not exist on a normal host.",
    },
    {
        "cat": "Integrity — must not exist",
        "id": "rhosts_absent",
        "type": "file_absent",
        "param": "/root/.rhosts",
        "name": "No root .rhosts trust file",
        "desc": "Legacy host-based trust that bypasses authentication entirely.",
    },
    {
        "cat": "Integrity — must not exist",
        "id": "hostsequiv_absent",
        "type": "file_absent",
        "param": "/etc/hosts.equiv",
        "name": "No hosts.equiv trust file",
        "desc": "Grants passwordless access to every user from the listed hosts.",
    },
    # ── Detection — log signals ──────────────────────────────────────────────
    {
        "cat": "Detection — log signals",
        "id": "auth_new_source",
        "type": "auth_new_source",
        "param": "10.0.0.0/8, 192.168.0.0/16",
        "name": "No SSH login from a new network",
        "desc": "Learns which source networks successfully authenticate over SSH, then "
        "alerts the first time someone signs in from somewhere new — the signal "
        "a stolen key or password produces, which a failure-rate check cannot "
        "see because the login SUCCEEDS. Each new network alerts once. The param "
        "is a CIDR ignore-list for your office/VPN ranges.",
    },
    {
        "cat": "Detection — log signals",
        "id": "auth_failures",
        "type": "log_errors",
        "param": "authentication failure|Failed password|Invalid user",
        "name": "Auth failure burst",
        "extras": {"window_min": 15, "warn": 10, "crit": 50},
        "desc": "Warns on a spike of failed logins — credential stuffing or a brute-force run.",
    },
    {
        "cat": "Detection — log signals",
        "id": "sudo_abuse",
        "type": "log_errors",
        "param": "NOT in the sudoers|incorrect password attempts",
        "name": "sudo misuse attempts",
        "extras": {"window_min": 60, "warn": 1, "crit": 5},
        "desc": "Someone is probing for privilege escalation they don't have.",
    },
    {
        "cat": "Detection — log signals",
        "id": "mac_denials",
        "type": "log_errors",
        "param": 'apparmor="DENIED"|avc: *denied',
        "name": "MAC policy denials",
        "extras": {"window_min": 30, "warn": 5, "crit": 25},
        "desc": "AppArmor/SELinux blocked something — either a misconfig or a process doing what it shouldn't.",
    },
    {
        "cat": "Detection — log signals",
        "id": "segfaults",
        "type": "log_errors",
        "param": "segfault|general protection fault",
        "name": "Process crashes",
        "extras": {"window_min": 60, "warn": 3, "crit": 20},
        "desc": "A burst of segfaults can mean instability — or exploitation attempts against a service.",
    },
    {
        "cat": "Detection — log signals",
        "id": "fs_errors",
        "type": "log_errors",
        "param": "EXT4-fs error|I/O error|Buffer I/O error",
        "name": "Filesystem / disk I/O errors",
        "extras": {"window_min": 60, "warn": 1, "crit": 10},
        "desc": "Early warning of a failing disk before it takes data with it.",
    },
    # ── Freshness — things that must keep running ────────────────────────────
    {
        "cat": "Freshness — scheduled jobs",
        "id": "apt_update_fresh",
        "type": "job_fresh",
        "param": "/var/lib/apt/periodic/update-success-stamp|/var/lib/apt/lists|/var/lib/remotepower/pkg-refresh-ok",
        "name": "Package index updated recently",
        "extras": {"max_age_hours": 48},
        "desc": "If apt stopped updating, your patch data (and CVE view) is silently "
        "stale. Checks the apt-daily success stamp AND the package-list "
        "directory mtime (updated by every `apt update`, even a manual one) "
        "and uses the freshest — so it works whether or not unattended-"
        "upgrades is configured. A refresh the agent runs itself (Check for "
        "updates now, in the host's Packages section) counts as well, which "
        "is what makes the check work on dnf, zypper and apk hosts.",
    },
    {
        "cat": "Freshness — scheduled jobs",
        "id": "clamav_db_fresh",
        "type": "job_fresh",
        "param": "/var/lib/clamav/daily.cld|/var/lib/clamav/daily.cvd",
        "name": "AV signatures updated recently",
        "extras": {"max_age_hours": 48},
        "desc": "Stale antivirus definitions give false comfort. freshclam ships "
        "daily.cvd on a fresh install but rewrites it as daily.cld once it "
        "applies incremental updates (the steady state on a running host), "
        "so this checks BOTH and uses the freshest — no need to guess which "
        "extension yours uses.",
    },
)


# Which catalog categories belong to the Security → Protect picker rather than
# the operational Monitoring → Checks one. Hardening and tamper-detection
# templates are a different job from liveness checks, so they get their own
# surface — same apply mechanics, same scoping, different question being asked.
PROTECT_CATEGORIES = frozenset(
    {
        "Web / application security",
        "Hardening — services",
        "Hardening — must not listen",
        "Hardening — Windows registry",
        "Integrity — critical files",
        "Integrity — persistence paths",
        "Integrity — must not exist",
        "Detection — log signals",
        "Freshness — scheduled jobs",
    }
)


def baseline_kind(cat):
    """'protect' for hardening/tamper-detection templates, else 'ops'."""
    return "protect" if cat in PROTECT_CATEGORIES else "ops"


def _is_windows_host(dev):
    """Whether the host reports a Windows OS: the agent's free-text `os` ("Windows 11 Pro", "Windows Server 2022")."""
    os_str = str((dev or {}).get("os") or "").lower()
    return "windows" in os_str or os_str.startswith("win")


def _custom_check_applies(cdef, dev_id, dev):
    """True if a custom-check definition targets this device."""
    if cdef.get("type") in WINDOWS_ONLY_CHECK_TYPES and not _is_windows_host(dev):
        return False
    tk = cdef.get("target_kind", "all")
    tv = str(cdef.get("target", ""))
    if tk == "all":
        return True
    if tk == "host":
        return dev_id == tv
    if tk == "tag":
        return tv in [str(t) for t in (dev.get("tags") or [])]
    if tk == "group":
        return str(dev.get("group", "")) == tv
    return False


def _eval_custom_check(cdef, dev):
    """Evaluate one custom check against a device's reported sysinfo.
    Returns (status, output). Unknown/missing data → 'unknown'."""
    si = dev.get("sysinfo") or {}
    ctype = cdef.get("type")
    param = str(cdef.get("param", "")).strip()
    if ctype == "process":
        names = si.get("proc_names")
        if not isinstance(names, list):
            return "unknown", "no process data reported"
        hit = any(param == n or param.lower() in n.lower() for n in names)
        return ("ok", f'"{param}" running') if hit else ("critical", f'"{param}" not running')
    if ctype in ("port_open", "port_closed"):
        ports = si.get("listening_ports")
        if not isinstance(ports, list):
            return "unknown", "no port data reported"
        try:
            want = int(param)
        except (TypeError, ValueError):
            return "unknown", f'invalid port "{param}"'
        listening = any(int(p.get("port", -1)) == want for p in ports if isinstance(p, dict))
        if ctype == "port_open":
            return ("ok", f"port {want} open") if listening else ("critical", f"port {want} closed")
        return (
            ("critical", f"port {want} unexpectedly open")
            if listening
            else ("ok", f"port {want} closed")
        )
    if ctype in AGENT_CHECK_TYPES:
        # Evaluated on-host; the agent reports {status, output} keyed by id.
        res = (si.get("custom_check_results") or {}).get(cdef.get("id"))
        if not isinstance(res, dict) or res.get("status") not in (
            "ok",
            "warning",
            "critical",
            "unknown",
        ):
            return "unknown", "not yet reported by agent"
        status, output = res["status"], str(res.get("output", ""))[:200]
        # v6.4.0: SERVER-AUTHORITATIVE baseline acceptance. When the operator
        # clicked "Accept as new baseline", the server recorded the exact
        # failing output they accepted. Suppress the check (show OK) as long as
        # the agent keeps reporting that SAME value — instantly, without waiting
        # for the agent round-trip, surviving refresh/cache. A NEW
        # change reports a DIFFERENT output → the match fails → it re-fires. The
        # agent also re-baselines in the background so its own state agrees.
        if status in ("critical", "warning"):
            acc = (dev.get("custom_check_accepted") or {}).get(cdef.get("id"))
            if acc is not None and output == acc:
                return "ok", "change accepted as the new baseline"
        return status, output
    return "unknown", "unknown check type"


def repair_applied_catalog_checks(checks):
    """v6.4.0: backfill fields that an older apply dropped, or that a later
    catalog fix supersedes, on ALREADY-APPLIED checks — so an operator doesn't
    have to delete + re-apply across a fleet. Matches an applied check to its
    catalog template by NAME (unique) and, in place:
      - backfills a missing `pattern` on a file_contains check (the top-level
        catalog field the apply used to drop → 'no pattern configured');
      - upgrades a job_fresh `param` to the catalog's multi-path form when the
        current param is a single component of it (ClamAV .cvd/.cld, the apt
        stamp) — so a check applied before the multi-path fix stops
        false-alarming, WITHOUT clobbering a param the operator customised.
    Returns the count changed."""
    by_name = {t.get("name"): t for t in CHECK_BASELINE_CATALOG}
    changed = 0
    for c in checks or []:
        if not isinstance(c, dict):
            continue
        tmpl = by_name.get(c.get("name"))
        if not tmpl:
            continue
        if c.get("type") == "file_contains" and not c.get("pattern") and tmpl.get("pattern"):
            c["pattern"] = tmpl["pattern"]
            changed += 1
        if c.get("type") == "job_fresh":
            tp, cp = str(tmpl.get("param") or ""), str(c.get("param") or "")
            if "|" in tp and cp and cp != tp and cp in tp.split("|"):
                c["param"] = tp
                changed += 1
    return changed


def _custom_checks_for(dev_id, dev, defs, disabled):
    """Per-device list of custom-check entries (same shape as _host_checks)."""
    out = []
    for cdef in defs or []:
        if not isinstance(cdef, dict) or not _custom_check_applies(cdef, dev_id, dev):
            continue
        status, output = _eval_custom_check(cdef, dev)
        key = f"custom:{cdef.get('id', '')}"
        # v6.3.1: expose the check type + protect kind so the Checks page can
        # offer "Reset baseline" on baseline-holding types and badge protect
        # checks instead of labelling everything "custom".
        kind = (
            "protect"
            if (cdef.get("kind") == "protect" or cdef.get("type") in GUARD_CHECK_TYPES)
            else "custom"
        )
        out.append(
            {
                "key": key,
                "name": cdef.get("name") or cdef.get("id", "custom"),
                "group": kind,
                "ctype": cdef.get("type") or "",
                "kind": kind,
                "status": status,
                "output": str(output)[:200],
                "enabled": key not in (disabled or set()),
                "custom": True,
            }
        )
    return out
