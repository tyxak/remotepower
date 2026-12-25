"""RemotePower — Phase-5 "keystone" Stage D: out-of-band maintenance scheduler.

Runs api.py's ~33 ``run_*_if_due`` maintenance sweeps on a fixed interval from a
DEDICATED process instead of piggy-backing on request traffic. Two wins:

  * maintenance runs even with **zero** UI/agent traffic (the CGI model only runs
    the cadence when a request happens to arrive), and
  * a **leader lock** means N app nodes don't each double-run the sweeps.

It's opt-in and pairs with the request-path guard ``_external_scheduler_active()``:
set ``RP_EXTERNAL_SCHEDULER=1`` (or config ``external_scheduler: true``) so the
request path stops running the cadence, then run this as a systemd service / a
container sidecar — exactly one per deployment is enough, but you may run one per
node for HA (only the leader executes the sweeps):

    RP_EXTERNAL_SCHEDULER=1 RP_DATA_DIR=/var/lib/remotepower python3 scheduler.py

Leave the flag unset and DON'T run this and nothing changes — the request path runs
the cadence as it always has (the default, and the right model for small installs).

Leader election:
  * a host-level OS file lock (flock) in the data dir — coordinates schedulers on
    one host (the SQLite / single-node case), and
  * for multi-node Postgres, a lease row in the database (storage_pg.lease), taken and
    renewed every tick, so only ONE node's scheduler is the global leader. It was a
    session advisory lock held on one connection until 8.0.2, which a connection
    pooler in transaction mode does not keep on one server connection.

The sweeps are the SAME functions ``main()`` calls and are individually
``_if_due``-gated + idempotent, so a short poll interval just means "check what's
due"; nothing runs more often than its own cadence.
"""
import atexit
import fcntl
import os
import signal
import sys
import time
import traceback

import api
import sweep_lanes

# The cadence: the run_*_if_due sweeps main() wraps in _safe(...). Every one takes
# no required args. A guardrail test (test_v600_scheduler) asserts this set equals
# the _safe-wrapped set parsed from main(), so a newly-added sweep can't be missed.
CADENCE = (
    'check_offline_webhooks',
    'check_container_webhooks',
    # v6.1.2: these six used to be hard-wired into handle_heartbeat(), so they
    # ran on EVERY heartbeat even when this scheduler owned the cadence. Now
    # they're normal sweeps like the rest.
    '_maybe_run_scheduled_backup',
    '_maybe_run_restore_drill',          # v6.3.0 scheduled restore drills
    '_maybe_repair_baseline_checks',     # v6.4.0 one-time applied-check repair
    '_maybe_check_disk_space',
    '_maybe_export_otlp',
    'run_scheduled_scans_if_due',
    'run_netscan_schedules_if_due',
    'run_audit_hmac_rotation_if_due',
    'run_monitors_if_due',
    'run_integrations_if_due',
    'run_vpn_stats_if_due',
    'run_dmarc_imap_if_due',
    'run_ticket_imap_if_due',
    'run_ticket_sla_if_due',
    'run_ticket_schedules_if_due',       # W1-27 recurring tickets
    'run_invoice_reminders_if_due',      # W1-30 overdue-invoice reminders
    'run_patch_sla_if_due',              # W1-33 patch-compliance SLA
    'run_webhook_digests_if_due',        # W2-22 notification digest flush
    'run_cve_campaign_sample_if_due',    # W2-35 CVE campaign burn-down sample
    'run_reputation_scan_if_due',
    'run_incident_promotion_if_due',     # v6.1.1 (#53) alert-storm auto-promotion
    'run_ai_triage_if_due',              # v6.3.1 opt-in agentic auto-triage
    'run_remediation_verify_if_due',     # v6.3.1 auto-remediation verify loop
    'run_edge_intel_if_due',             # v7.3.0 Cloudflare firewall events + honeypot log
    'run_edge_blocklist_if_due',         # v7.3.0 keeps the Cloudflare IP list in step
    'run_ip_intel_if_due',               # AbuseIPDB / SniffCat lookups, reports, blocks
    'run_flow_dep_check_if_due',         # v6.3.1 flow-verified service-dependency links
    'run_flow_export_check_if_due',      # v6.4.3 a NetFlow exporter stopped sending
    'run_incident_memory_if_due',        # v6.3.1 cross-fleet incident outcome memory harvest
    'run_autonomy_if_due',               # v7.0.0 autonomous remediation loop
    'run_resolver_health_if_due',
    'run_wan_ip_check_if_due',           # v6.1.2 WAN IP watch + DDNS + outage log
    'run_deadman_check_if_due',          # v6.1.2 inbound dead-man's-switch
    'run_tls_scan_if_due',
    'run_ct_watch_if_due',               # W1-17 certificate-transparency watch
    'run_mailflow_if_due',               # W4-16 mail round-trip monitor
    'run_snmp_polls_if_due',
    'run_agentless_reachability_if_due',
    'run_routeros_update_check_if_due',
    'run_image_scan_if_due',
    'run_image_autoupdate_if_due',
    'run_detections_if_due',             # 8.0.0 opt-in Detections sweep
    'run_ai_hunt_if_due',                # 8.0.4 opt-in AI hunt over new log lines
    'run_news_watch_if_due',             # 8.0.2 opt-in security news watch
    'run_winapp_cve_if_due',             # 8.0.2 CVEs of the Windows applications, from the NVD
    'refresh_kev_epss_if_due',
    '_maybe_check_disk_predictions',
    '_maybe_push_metrics',
    'run_metric_rollup_if_due',          # W4-10 long-term metric roll-ups
    'run_thermal_rollup_if_due',         # v6.4.2 long-range thermal roll-ups
    'run_smart_groups_if_due',           # W5-6 smart-group materialization
    'run_audit_forward_retry_if_due',    # v6.4.2 audit→SIEM spool drain
    'run_netconfig_backup_if_due',       # v6.4.2 appliance config archive
    'run_snmp_if_history_if_due',        # v6.4.2 SNMP per-port history
    'run_ipam_conflicts_if_due',         # W5-2 IPAM duplicate-IP detection
    'run_business_services_if_due',      # 7.4.9 business service states and their alerts
    'run_ignored_prune_if_due',          # v6.4.0 #1 GC moot ignores
    'run_autoheal_recheck_if_due',       # v6.4.0 #3 auto-resolve gap recheck
    'run_cloud_sync_if_due',             # W6-44 scheduled cloud inventory re-sync
    'run_warranty_lookup_if_due',        # W6-4 warranty auto-lookup → CMDB
    'run_kmip_cert_check_if_due',        # v6.4.1 KMIP PKI expiry warning
    '_maybe_gitops_sync',
    'process_schedule',
    'process_backup_jobs',
    'process_autopatch',
    'run_jobs_if_due',                   # v6.1.1 (#2) durable job queue drain
    '_maybe_send_scheduled_report',
    '_maybe_send_report_definitions',
    '_maybe_sample_health',
    '_check_health_webhooks',
    '_maybe_sample_compliance',
    '_rollout_tick_if_due',
    '_escalation_tick_if_due',
    'ping_healthchecks_if_due',
    '_run_posture_digest_if_due',
    '_sqlite_maintenance_if_due',
    '_retention_sweep_if_due',
    # v6.4.2: note a controller version change the first time it is seen. Must
    # be here as well as in main()'s _safe block — CADENCE is the SECOND
    # registry, and test_v600_scheduler pins the two equal.
    '_record_server_version_change',
    'run_sidecar_watch_if_due',
    'run_mitigate_verify_if_due',
    # v6.4.2: _record_self_alive is NOT a cadence sweep. Its hourly
    # bucket means "the control plane served a request", and this daemon ticks on
    # its own timer whether or not gunicorn is up — stamping it here reported 100%
    # observed availability straight through a total app-server outage. main()
    # calls it directly on the request path instead.
)

# The name of the Postgres lease that elects the leader node (storage_pg.lease), and the node id this process holds it under (for the release on the way out).
_PG_LEASE_NAME = 'scheduler'
_LEADER = {'pg': None}


def run_cadence_once(wait=True):
    """Run every cadence sweep once, each guarded so one failure can't stop the
    rest (mirrors main()'s _safe). Returns the number that ran without raising.
    With wait=False (the loop below), the sweeps that wait on hosts somebody else
    runs leave the waiting to lanes of their own (sweep_lanes, 8.0.5)."""
    ok = 0
    api._begin_request()                # reset per-call process-local state (no request)
    try:
        for name in CADENCE:
            fn = getattr(api, name, None)
            if fn is None:
                sys.stderr.write(f"[remotepower-scheduler] missing cadence fn: {name}\n")
                continue
            try:
                with sweep_lanes.detached(not wait):
                    fn()
                ok += 1
                try: api._self_obs_mark(name, True)          # v6.2.3 self-observability
                except Exception: pass
            except Exception as exc:
                try: api._self_obs_mark(name, False, exc)
                except Exception: pass
                sys.stderr.write(f"[remotepower-scheduler] {name} failed: "
                                 f"{exc.__class__.__name__}: {exc}\n")
                traceback.print_exc(file=sys.stderr)
    finally:
        api._end_request()
    return ok


def acquire_host_leader_lock():
    """Host-level leader lock (flock). Returns the open file object (hold it for the
    process lifetime) when this process is the host leader, else None. The fd must
    stay open — closing it releases the lock."""
    path = str(api.DATA_DIR / '.scheduler.lock')
    try:
        fd = open(path, 'w')
    except OSError as e:
        sys.stderr.write(f"[remotepower-scheduler] cannot open lock {path}: {e}\n")
        return None
    try:
        fcntl.flock(fd.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fd.close()
        return None                     # another scheduler on this host holds it
    try:
        fd.seek(0); fd.truncate(); fd.write(str(os.getpid())); fd.flush()
    except OSError:
        pass
    return fd


def _pg_node_id():
    """What names this node in the lease: its host name, and the machine id where there is one. The same node asks again after a restart and takes its own lease at
    once, where a fresh random id would wait for the lease to lapse."""
    name = os.uname().nodename
    try:
        with open('/etc/machine-id', encoding='ascii') as fh:
            name += ':' + fh.read().strip()[:12]
    except OSError:
        pass
    return name[:200]


def _pg_lease_ttl(interval=None):
    """Seconds a lease lasts without a renewal: three ticks, and never under a minute and a half, so one slow sweep does not hand the leadership over."""
    return max(90, 3 * (interval if interval is not None else _interval()))


def acquire_pg_leader_lock():
    """Cross-node leader election through a lease row (storage_pg.lease), only when the Postgres backend is active. Called at the top of every tick: it takes the lease when
    it is free or has lapsed and renews it when this node holds it. Returns this node's id when it holds the lease, the string 'n/a' when PG isn't in use (no cross-node
    election needed), or None when another node holds it. Never raises."""
    try:
        if str(os.environ.get('RP_STORAGE_BACKEND', '') or '').lower() not in ('pg', 'postgres', 'postgresql'):
            return 'n/a'
        import storage_pg
        node = _pg_node_id()
        return node if storage_pg.lease(_PG_LEASE_NAME, node, _pg_lease_ttl()) else None
    except Exception as e:
        # PG not reachable / psycopg missing: fall back to host-only leadership.
        sys.stderr.write(f"[remotepower-scheduler] pg leader lease skipped: {e}\n")
        return 'n/a'


def release_pg_leader_lock(node):
    """Give the lease back on the way out, so the next scheduler (a restart, or another node) does not wait for it to lapse. Best effort."""
    try:
        if node and node != 'n/a':
            import storage_pg
            storage_pg.release_lease(_PG_LEASE_NAME, node)
    except Exception:
        pass


def _interval():
    try:
        return max(5, int(os.environ.get('RP_SCHEDULER_INTERVAL', '60') or 60))
    except (TypeError, ValueError):
        return 60


def main():                             # pragma: no cover - the long-running loop
    api.tune_gc()                       # 8.0.2 (perf): the same thresholds as the app server (RP_GC_THRESHOLD)
    interval = _interval()
    sys.stderr.write(f"[remotepower-scheduler] starting (interval={interval}s, "
                     f"data_dir={api.DATA_DIR})\n")
    host_lock = None
    pg_lock = None
    # 8.0.2: a SIGTERM (systemd stop) leaves through SystemExit, so atexit gives the lease back and the next scheduler takes it at once
    signal.signal(signal.SIGTERM, lambda *_a: sys.exit(0))
    atexit.register(lambda: release_pg_leader_lock(_LEADER['pg']))
    while True:
        if host_lock is None:
            host_lock = acquire_host_leader_lock()
        if host_lock is None:
            time.sleep(interval)        # not the host leader — idle + retry
            continue
        pg_lock = acquire_pg_leader_lock()      # every tick: it takes a free or lapsed lease and renews the one this node holds
        _LEADER['pg'] = pg_lock
        if pg_lock is None:
            time.sleep(interval)        # another node is the global leader — idle
            continue
        _tick_started = time.time()
        try:
            run_cadence_once(wait=False)
        except Exception as exc:        # the loop must never die
            sys.stderr.write(f"[remotepower-scheduler] cadence error: {exc}\n")
            traceback.print_exc(file=sys.stderr)
        # v5.6.x: heartbeat so /api/self/status can show the scheduler is actually
        # ALIVE (not merely configured) on the Server-status "Serving" panel.
        try:
            api.save(api.SCHEDULER_STATE_FILE, {
                'ts': int(time.time()), 'pid': os.getpid(),
                'interval': interval, 'host_leader': True,
            })
        except Exception as exc:
            sys.stderr.write(f"[remotepower-scheduler] heartbeat write failed: {exc}\n")
        # v6.4.2: subtract the cadence's own duration so the tick period stays
        # `interval`, not `interval + however long the sweeps took`. The cron
        # sweeps no longer DEPEND on minute alignment (they catch up — see
        # api._cron_due_since), but drifting ticks also stretch every due-time
        # sweep's effective period, and the shipped per-run budgets alone sum to
        # 67 s against a 60 s default.
        time.sleep(max(1, interval - (time.time() - _tick_started)))


if __name__ == '__main__':              # pragma: no cover
    main()
