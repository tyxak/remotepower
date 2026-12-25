#!/usr/bin/env python3
"""
RemotePower — SQLite storage backend (v3.12.0).

RemotePower has always persisted state as flat-JSON files in DATA_DIR, read and
written through api.py's load()/save()/_save_held()/_locked_update() helpers.
That design is robust but every write rewrites a whole file — on a busy fleet
devices.json is rewritten on *every* heartbeat (O(N) per heartbeat for N
devices, serialised behind one flock). This module is the optional "real
database" backend an operator can switch to under Settings → Advanced.

Design goals:
  * Drop-in behind the existing 4 helpers — api.py branches to us when the
    active backend is 'sqlite', so the ~1000 call sites don't change.
  * stdlib sqlite3 only, zero new dependencies. Works under both the
    fork-per-request-shaped bootstrap and the persistent gunicorn/Flask
    app server (no server or connection pool to run).
  * WAL mode: concurrent readers + a single writer, each write a fast row op.
  * Full decomposition of the hot, high-cardinality files so a heartbeat
    becomes a single-row UPSERT instead of a whole-file rewrite.

File classification (by basename — see _classify):
  * dict-of-entity  {key: value}        -> one row per key
        devices.json (own table, last_seen promoted to its own column),
        cmd_output.json, metrics.json, monitor_history.json,
        metrics_history.json  (shared `entity` table, keyed by (file, k))
  * wrapped-list    {"<wrapkey>": [...]} -> one row per list element
        history.json (entries), alerts.json (alerts), fleet_events.json (events)
        Any sibling metadata keys are preserved in a kv `<file>#meta` row.
  * everything else (cold)               -> a single JSON blob row in `kv`

The reconstruction is exact: load() returns the same Python structure the JSON
backend would have, so callers cannot tell the difference.

This module never imports api.py (api imports us). The data directory is set by
api via configure(); we fall back to RP_DATA_DIR so the migration CLI and tests
work standalone.
"""

import os
import json
import time
import atexit
import sqlite3
import threading
from pathlib import Path

# ── data dir + db path ───────────────────────────────────────────────────────

DATA_DIR = Path(os.environ.get('RP_DATA_DIR', '/var/lib/remotepower'))
DB_NAME = 'remotepower.db'

SCHEMA_VERSION = 11  # v7.0.2: log_watch.json -> entity rows (see _COLD_TO_ENTITY_V9)


def configure(data_dir):
    """Set the default data directory used by name-only helpers and by
    iter_files(). The connection itself is keyed per directory (see _connect),
    derived from each path's parent — so the test suite's per-test trick of
    repointing the *_FILE constants at a fresh temp dir transparently gets its
    own database, and in production (all files under one DATA_DIR) there is a
    single DB at DATA_DIR/remotepower.db."""
    global DATA_DIR
    DATA_DIR = Path(data_dir)


def db_path(data_dir=None):
    return Path(data_dir or DATA_DIR) / DB_NAME


def _dir(path):
    """The data directory a given file path lives in — the DB lives beside it."""
    return Path(path).parent


# ── file classification ──────────────────────────────────────────────────────

# dict-of-entity files stored in the shared `entity` table (devices.json has its
# own table for the indexed last_seen column, handled separately).
ENTITY_FILES = {
    'cmd_output.json',
    'metrics.json',
    'monitor_history.json',
    'metrics_history.json',
    # v5.0.0 (perf): promoted from cold blobs. Each is a flat {device_id: value}
    # dict touched once per heartbeat — as ENTITY files, save() diff-writes only
    # the changed device row (O(1)) instead of rewriting the whole-fleet blob,
    # and the heartbeat read path uses entity_get() for an O(1) single-row read.
    # load() still reassembles the full dict for every other reader. Existing DBs
    # are migrated from kv -> entity once (see _migrate_cold_to_entity).
    'containers.json',
    'update_logs.json',
    'uptime.json',
    # v6.1.1: the real command-queue file. NOTE this was NOT 'commands.json'
    # here before -- the v5.0.0 wave above added the string 'cmds.json',
    # which never matched CMDS_FILE's actual basename ('commands.json',
    # api.py). _classify() matches by exact basename, so that entry was
    # silently dead from day one: commands.json stayed classified 'cold' in
    # every production deployment, and _entity_read_one(CMDS_FILE, ...) (the
    # unconditional per-heartbeat call this was supposed to make O(1)) fell
    # through entity_get()'s cold-blob fallback, parsing the WHOLE queue
    # blob on every single heartbeat -- exactly the cost the v5.0.0 commit
    # claimed to have eliminated for this file. See _COLD_TO_ENTITY_V6.
    'commands.json',
    # v5.6.0 (perf, Tier-2): flat {device_id: value} posture/baseline blobs that
    # were read+rewritten whole on the heartbeat. Same treatment as the v5.0.0 set.
    'posture_state.json',
    'port_baseline.json',
    'av_status.json',
    'ssh_key_baseline.json',
    # v5.6.x (perf, Tier-2 wave 3): the remaining flat {device_id: doc} stores
    # written on the heartbeat/report path — previously whole-fleet cold-blob
    # rewrites on every agent report. hardware.json is the hottest (SMART/GPU/
    # temps ride most heartbeats); the rest are per-report but still rewrote
    # the whole fleet's blob for one device's row.
    'hardware.json',
    'drift_state.json',
    'drift_contents.json',
    'helm.json',
    'discovery.json',
    'secret_findings.json',
    'speedtest.json',
    'acme_state.json',
    # v7.0.2 (perf): log_watch.json — the per-device rolling ring of raw log
    # lines, written by handle_log_submit on every agent log POST. It was a
    # cold blob, so one device's submission read and re-serialised EVERY
    # device's 6-hour buffer: measured at 1.39 s to load and 0.73 s to save on
    # a 150-device fleet (12 units x 300 lines each, 54 MB). It is the largest
    # blob in the product and it was on an ingest hot path.
    'log_watch.json',
    # v6.1.2 (perf #5): metrics_rollup.json. It's keyed by device_id and holds
    # hourly (30d) + daily (~2y) aggregates for EVERY device in one blob, so it
    # grows O(devices x 2 years) — the worst possible shape for a cold blob. The
    # hourly sweep loaded and saved the WHOLE fleet's history once per run, and
    # a single device's rollup chart parsed the entire fleet to answer for one
    # host. As an entity file, both become one row.
    'metrics_rollup.json',
    # v6.2.0: disk_usage.json — per-device du report (top space consumers).
    # Born an ENTITY file, so it needs no _COLD_TO_ENTITY_* migration wave:
    # there is no pre-existing cold blob to split.
    'disk_usage.json',
    # v6.4.2: thermal_rollup.json — the thermal twin of metrics_rollup.json
    # (per-device fivemin/hourly/daily temperature aggregates, ~2y at the daily
    # tier). Same O(devices x years) blob shape, so same treatment. Born an
    # ENTITY file → no _COLD_TO_ENTITY_* migration wave: there is no
    # pre-existing cold blob to split.
    'thermal_rollup.json',
    # v6.4.2 (audit): snmp_if_hist.json — per-device SNMP interface history,
    # {device_id: {iface: {samples:[…288…]}}} keyed by device_id and rewritten
    # once PER SWITCH every 300s by _record_if_samples. As a cold blob each of
    # those writes re-serialised the WHOLE fleet's per-port ring under the
    # DB-wide BEGIN IMMEDIATE lock, blocking every other writer for the window.
    # Its two v6.4.2 siblings (metrics_rollup / thermal_rollup) are ENTITY files
    # for exactly this reason. Born an ENTITY file → no _COLD_TO_ENTITY_* wave
    # (the file did not exist before this release).
    'snmp_if_hist.json',
    # v6.4.3 (perf): the four remaining per-device HISTORY blobs. Each is a flat
    # {device_id: …} dict rewritten IN FULL on every hardware/sysinfo ingest —
    # one per device per cycle — so the cost is O(fleet) per sample while the
    # arrival rate is also O(fleet), making aggregate duty O(N^2). Measured at
    # 400 devices on SQLite: thermal 116.7 ms/sample (15.6 % duty), smart
    # 143.6 ms (19.2 %), gpu 166.6 ms (22.2 %), custom_metrics 249.7 ms
    # (16.6 %) — and under SQLite they share one DB-wide BEGIN IMMEDIATE, so
    # thermal+smart alone held the whole database write-locked ~35 % of the
    # time (an unrelated tiny write: p90 0.84 ms -> 104 ms).
    #
    # PROMOTION ALONE IS A NO-OP — the writers had to move to
    # _entity_read_one/_entity_write_one in the same change, or _save_entity
    # still serialises every key to diff it. snmp_if_hist.json sat promoted and
    # unimproved for a whole release for exactly that reason (fixed alongside
    # this). See _COLD_TO_ENTITY_V8: unlike snmp_if_hist these have live cold
    # blobs on existing installs, so they need a real migration wave.
    'thermal_history.json',
    'smart_history.json',
    'gpu_history.json',
    'custom_metrics_hist.json',
    # v7.4.3 (#50): container_stats_hist.json -- per-host, per-container CPU and memory samples
    # ({device_id: {container: [[ts, cpu, mem%, mem MiB], ...]}}), written with every container report.
    # Born an ENTITY file, so one host's report is one row and there is no cold blob to migrate.
    'container_stats_hist.json',
    # v7.4.3 (#49): diskio_history.json -- per-host, per-disk busy share, throughput, IOPS and wait
    # ({device_id: {disk: [[ts, busy%, read MB/s, write MB/s, IOPS, await ms], ...]}}), one row per host.
    'diskio_history.json',
    # 7.4.9: cputime_history.json -- per host, where the CPU time went at each system report ({device_id: [[ts, user, nice, system,
    # iowait, irq, steal, idle], ...]}), one row per host. Born an ENTITY file, so there is no cold blob to migrate.
    'cputime_history.json',
    # 7.4.9: patch_previews.json -- per host, the last upgrade plan and the request that is waiting for one
    # ({device_id: {pending, plan}}), one row per host. Born an ENTITY file, so no cold blob to migrate.
    'patch_previews.json',
    # 7.4.9: container_audit_accepts.json -- per host, the container audit findings an administrator accepted
    # ({device_id: [{container, rule, by, ts, note}]}). Born an ENTITY file, so there is no cold blob to migrate.
    'container_audit_accepts.json',
    # 7.4.9: repo_inventory.json -- per host, the package repository definition files it reported ({device_id: {ts, hash,
    # files}}), written only when they change. Born an ENTITY file, so there is no cold blob to migrate.
    'repo_inventory.json',
    # 8.0.0: traffic.json -- per host, what its established TCP connections moved at the last sample, a day's chart and the public addresses it has used
    # and which watch list matches it has raised ({device_id: {first, at, sample, series, seen, alerted}}), one row per host. Born an ENTITY file, so there is
    # no cold blob to migrate.
    'traffic.json',
    # 8.0.0: detections.json -- per host, what the Detections rules found at the last sweep and when each finding was raised ({device_id: {found, alerted}}), one row
    # per host, and none for a host with nothing found. Born an ENTITY file, so there is no cold blob to migrate.
    'detections.json',
    # 8.0.2: persistence.json -- per Windows host, what starts by itself (the last inventory by place), the log of what was added and removed, the time of the first
    # inventory and of the last alert ({device_id: {v, ts, baseline, alert_ts, inv, log}}), one row per host, written when a host reports an inventory (at most every 15
    # minutes). Born an ENTITY file, so there is no cold blob to migrate.
    'persistence.json',
}

# v5.0.0: files that were 'cold' blobs before this version and are now ENTITY
# files. On an existing DB their data still lives as a single kv blob — split it
# into per-key entity rows ONCE (schema-version-gated) so nothing is orphaned.
# v6.1.1: this originally also named 'cmds.json', which never matched any real
# file (CMDS_FILE's real basename is 'commands.json') -- test_v560_entity_
# promotion.TestBackendsStayInLockstep enforces "every migrated-from file must
# be in ENTITY_FILES", so removed here rather than left as dead history; it
# was always a no-op (no file was ever named that) and commands.json's real
# migration now lives in _COLD_TO_ENTITY_V6 below, with its own schema-version
# gate so already-upgraded databases still pick it up.
_COLD_TO_ENTITY_V3 = ('containers.json', 'update_logs.json', 'uptime.json')
# v5.6.0: second wave promoted to ENTITY — split their kv blob once at db_ver < 4.
_COLD_TO_ENTITY_V4 = ('posture_state.json', 'port_baseline.json', 'av_status.json',
                      'ssh_key_baseline.json')
# v5.6.x: third wave promoted to ENTITY — split their kv blob once at db_ver < 5.
_COLD_TO_ENTITY_V5 = ('hardware.json', 'drift_state.json', 'drift_contents.json',
                      'helm.json', 'discovery.json', 'secret_findings.json',
                      'speedtest.json', 'acme_state.json')
# v6.1.1: commands.json — the ENTITY_FILES entry for this was always the
# wrong string ('cmds.json', which never matched CMDS_FILE's real basename),
# so this file has been silently cold this whole time despite the v5.0.0
# wave claiming to have promoted it. A fresh migration wave (not just fixing
# the ENTITY_FILES string) is required because ANY database that already
# passed through schema v3+ has its schema_version stored well past that
# gate — it would never re-run _migrate_cold_to_entity for this file
# otherwise, leaving its data stuck as an unmigrated kv blob forever.
_COLD_TO_ENTITY_V6 = ('commands.json',)
# v6.1.2 (perf #5): metrics_rollup.json — split its kv blob once at db_ver < 9.
_COLD_TO_ENTITY_V7 = ('metrics_rollup.json',)
# v6.4.3 (perf): the four per-device history blobs — split their kv blobs once
# at db_ver < 10. Unlike snmp_if_hist.json (born an ENTITY file) these exist on
# every install that has ever collected hardware telemetry, so the data has to
# be moved rather than just reclassified.
_COLD_TO_ENTITY_V8 = ('thermal_history.json', 'smart_history.json',
                      'gpu_history.json', 'custom_metrics_hist.json')
# v7.0.2 (perf): log_watch.json — split its kv blob once at db_ver < 11. Every
# install that has ever watched a log has this data, so it is moved, not just
# reclassified.
_COLD_TO_ENTITY_V9 = ('log_watch.json',)

# wrapped-list files: basename -> the single top-level list key.
# v5.8.0: fleet_events.json joined this set. It was previously kept COLD because
# one reader (_compute_attention) read it as a bare list while every writer wrote
# the dict-wrapped {events:[...]} shape — that reader bug is fixed, so all access
# is now the wrapped shape and the append hot path uses list_append (O(1) row
# insert) instead of rewriting the whole capped ring on every fired event.
WRAPPED_LIST_FILES = {
    'history.json': 'entries',
    'alerts.json': 'alerts',
    # v4.3.0: capped slow-handler ring, written via list_append (O(1)).
    'slow_handlers.json': 'entries',
    # v5.8.0: fleet event log — capped ring, appended on every event.
    'fleet_events.json': 'events',
    # v5.8.0: audit log — hash-chained ring, appended via list_append_chained.
    'audit_log.json': 'entries',
}

DEVICES_FILE_NAME = 'devices.json'

# Files that are intentionally NOT part of the JSON state model and must stay on
# the filesystem regardless of backend (transient / non-JSON). api.py knows
# these too; listed here so backend_iter_files() never claims them.
_NON_STATE = {'storage_backend.json'}


def _name(path):
    return Path(path).name


def _classify(path):
    """Return one of 'devices', 'entity', 'wrapped', 'cold'."""
    n = _name(path)
    if n == DEVICES_FILE_NAME:
        return 'devices'
    if n in ENTITY_FILES:
        return 'entity'
    if n in WRAPPED_LIST_FILES:
        return 'wrapped'
    return 'cold'


# ── connection management ────────────────────────────────────────────────────

# One connection per data directory per CGI process, opened lazily, closed at
# process exit (atexit) so the final WAL checkpoint runs and we never pin the
# -wal across requests. In production there's exactly one entry (DATA_DIR); the
# test suite gets one per temp dir it repoints the constants at.
_CONNS = {}
_ATEXIT_REGISTERED = False


_NETFS_CACHE = {}


def _is_network_fs(path):
    """Best-effort: WAL's shared-memory index (-shm) is broken over NFS/CIFS and
    corrupts or throws 'database is locked' storms. Detect so the migration can
    warn and fall back to a rollback journal.

    v4.2.0 sweep (perf): reads /proc/self/mounts instead of forking a `stat`
    subprocess (which ran on the first _connect of EVERY CGI process), and the
    verdict is cached per path for the process lifetime. Non-Linux (no /proc)
    falls through to False, same as the old GNU-stat failure path."""
    key = str(path)
    if key in _NETFS_CACHE:
        return _NETFS_CACHE[key]
    verdict = False
    try:
        real = os.path.realpath(key)
        best_type = ''
        best_len = -1
        with open('/proc/self/mounts') as f:
            for line in f:
                parts = line.split()
                if len(parts) < 3:
                    continue
                # /proc/mounts octal-escapes spaces in mountpoints as \040
                mnt = parts[1].replace('\\040', ' ')
                if (real == mnt or real.startswith(mnt.rstrip('/') + '/')) \
                        and len(mnt) > best_len:
                    best_len = len(mnt)
                    best_type = parts[2].lower()
        verdict = best_type in ('nfs', 'nfs4', 'smb', 'smb2', 'smb3',
                                'cifs', 'fuseblk', 'fuse')
    except FileNotFoundError:
        # No /proc (non-Linux) — expected; treat as local disk, silently.
        verdict = False
    except Exception as exc:
        # A real read/permission failure shouldn't be invisible: swallowing
        # it silently disables the WAL/network-FS corruption guard this check
        # exists for. Default to local-disk but make the failure observable.
        verdict = False
        import sys
        try:
            sys.stderr.write('_is_network_fs(%s): %r\n' % (key, exc))
        except Exception:
            pass
    _NETFS_CACHE[key] = verdict
    return verdict


def _connect(data_dir=None):
    global _ATEXIT_REGISTERED
    d = Path(data_dir or DATA_DIR)
    # v5.5.0 (keystone): key by (dir, pid, thread) so the cache is BOTH fork-safe
    # (a forked child gets a fresh connection, never the parent's socket) AND
    # thread-safe (sqlite3 connections are bound to their creating thread — sharing
    # one across threads raises "created in a thread can only be used in that same
    # thread", which crashed a threaded WSGI worker). Single-thread/fork deployments
    # (CGI, the SCGI prefork worker) have exactly one (pid,thread) → unchanged.
    key = (str(d), os.getpid(), threading.get_ident())
    conn = _CONNS.get(key)
    if conn is not None:
        return conn
    d.mkdir(parents=True, exist_ok=True)
    p = d / DB_NAME
    # isolation_level=None -> autocommit; we manage transactions explicitly with
    # BEGIN/BEGIN IMMEDIATE/COMMIT so a multi-statement diff-save is atomic and
    # _locked_update gets a real write lock at statement start (BEGIN IMMEDIATE).
    conn = sqlite3.connect(str(p), isolation_level=None, timeout=30.0)
    conn.row_factory = sqlite3.Row
    journal = 'WAL'
    if _is_network_fs(d):
        # WAL is unsafe here; a rollback journal still gives ACID, just less
        # concurrency. Better correct-and-slow than corrupt.
        journal = 'TRUNCATE'
    try:
        conn.execute(f'PRAGMA journal_mode={journal}')
    except sqlite3.OperationalError:
        conn.execute('PRAGMA journal_mode=TRUNCATE')
    conn.execute('PRAGMA synchronous=NORMAL')
    conn.execute('PRAGMA busy_timeout=10000')
    conn.execute('PRAGMA foreign_keys=ON')
    _ensure_schema(conn)
    _CONNS[key] = conn
    if not _ATEXIT_REGISTERED:
        atexit.register(close_connection)
        _ATEXIT_REGISTERED = True
    return conn


def integrity_check(data_dir=None):
    """v4.3.0: PRAGMA quick_check on the SQLite store — surfaced in the
    /api/diagnostics bundle so silent corruption is visible before it bites.
    Returns 'ok', the first corruption message, or an 'error: …' string.
    quick_check (not integrity_check) keeps this cheap enough for a support
    bundle; it still catches page-level corruption."""
    try:
        conn = _connect(data_dir)
        row = conn.execute('PRAGMA quick_check(1)').fetchone()
        return str(row[0]) if row else 'error: no result'
    except Exception as exc:
        return f'error: {exc.__class__.__name__}: {exc}'


def close_thread_connections():
    """Close and forget the calling thread's connections: a thread that ends (a sweep lane, 8.0.5) would leave them in the cache."""
    mine = (os.getpid(), threading.get_ident())
    for key in [k for k in list(_CONNS) if k[1:] == mine]:
        conn = _CONNS.pop(key, None)
        if conn is None:
            continue
        try:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
            conn.close()
        except Exception:
            pass


def close_connection():
    """Close every open per-directory connection (process exit / data-dir
    change / test teardown)."""
    for conn in list(_CONNS.values()):
        try:
            if conn.in_transaction:
                conn.execute('ROLLBACK')
        except Exception:
            pass
        try:
            conn.close()
        except Exception:
            pass
    _CONNS.clear()


def _ensure_schema(conn):
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS schema_meta (
            key   TEXT PRIMARY KEY,
            value TEXT
        );
        CREATE TABLE IF NOT EXISTS kv (
            path    TEXT PRIMARY KEY,
            doc     TEXT NOT NULL,
            updated REAL
        );
        CREATE TABLE IF NOT EXISTS devices (
            id        TEXT PRIMARY KEY,
            doc       TEXT NOT NULL,
            last_seen INTEGER DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS entity (
            file TEXT NOT NULL,
            k    TEXT NOT NULL,
            doc  TEXT NOT NULL,
            PRIMARY KEY (file, k)
        );
        CREATE TABLE IF NOT EXISTS listrow (
            id   INTEGER PRIMARY KEY AUTOINCREMENT,
            file TEXT NOT NULL,
            doc  TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_listrow_file ON listrow(file, id);
        -- v3.12.0: per-logical-file last-write time, so callers that used a
        -- file mtime for change detection (e.g. the RAG reindexer) have a
        -- backend-agnostic signal under SQLite where the .json artifacts don't
        -- exist on disk. Touched by every writer below.
        CREATE TABLE IF NOT EXISTS file_meta (
            file    TEXT PRIMARY KEY,
            updated REAL NOT NULL
        );
        -- v3.14.0: append-only per-device metric time-series. Unlike metrics.json
        -- (a per-device blob rewritten every heartbeat), this is one cheap row
        -- per sample, so long retention (30d+) stays O(1)/heartbeat. Queried by
        -- device + time range with on-read downsampling.
        CREATE TABLE IF NOT EXISTS metric_samples (
            device TEXT NOT NULL,
            ts     INTEGER NOT NULL,
            cpu    REAL,
            mem    REAL,
            swap   REAL,
            disk   REAL
        );
        CREATE INDEX IF NOT EXISTS idx_metric_samples ON metric_samples(device, ts);
        CREATE INDEX IF NOT EXISTS idx_metric_samples_ts ON metric_samples(ts);
        """
    )
    # v4.3.0 rollback safety: if the database was written by a NEWER server
    # (schema_version ahead of this code), the operator has rolled the code
    # back under a newer DB. Older code silently overwrote the version and
    # ignored tables/columns it didn't know — destroying the only evidence.
    # We warn loudly on every connect and leave the recorded version alone
    # (refusing to serve would take monitoring down, which is worse).
    try:
        row = conn.execute(
            "SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
        db_ver = int(row['value']) if row and row['value'] else None
    except Exception:
        db_ver = None
    if db_ver is not None and db_ver > SCHEMA_VERSION:
        import sys
        sys.stderr.write(
            f"[remotepower] WARNING: database schema v{db_ver} is NEWER than "
            f"this server's v{SCHEMA_VERSION} — the code was rolled back under "
            f"a newer database. Data written by the newer version is preserved "
            f"but invisible to this build; restore the matching server version "
            f"or the pre-upgrade backup.\n")
        return
    # v5.0.0: one-time reclassification of the cold-blob files now promoted to
    # ENTITY storage. Runs only when crossing from an older schema (db_ver < 3),
    # so it's a single pass per DB. Idempotent + defensive (a bad blob for one
    # file can't break the others or the connect).
    if db_ver is None or db_ver < 3:
        _migrate_cold_to_entity(conn, _COLD_TO_ENTITY_V3)
    if db_ver is None or db_ver < 4:
        _migrate_cold_to_entity(conn, _COLD_TO_ENTITY_V4)
    if db_ver is None or db_ver < 5:
        _migrate_cold_to_entity(conn, _COLD_TO_ENTITY_V5)
    if db_ver is None or db_ver < 6:
        _migrate_cold_to_wrapped(conn, _COLD_TO_WRAPPED_V6)   # v5.8.0
    if db_ver is None or db_ver < 7:
        _migrate_cold_to_wrapped(conn, _COLD_TO_WRAPPED_V7)   # v5.8.0
    if db_ver is None or db_ver < 8:
        _migrate_cold_to_entity(conn, _COLD_TO_ENTITY_V6)     # v6.1.1
    if db_ver is None or db_ver < 9:
        _migrate_cold_to_entity(conn, _COLD_TO_ENTITY_V7)     # v6.1.2
    if db_ver is None or db_ver < 10:
        _migrate_cold_to_entity(conn, _COLD_TO_ENTITY_V8)     # v6.4.3
    if db_ver is None or db_ver < 11:
        _migrate_cold_to_entity(conn, _COLD_TO_ENTITY_V9)     # v7.0.2
    conn.execute(
        "INSERT INTO schema_meta(key, value) VALUES('schema_version', ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (str(SCHEMA_VERSION),))


_COLD_TO_WRAPPED_V6 = ('fleet_events.json',)   # v5.8.0
_COLD_TO_WRAPPED_V7 = ('audit_log.json',)      # v5.8.0


def _migrate_cold_to_wrapped(conn, files):
    """v5.8.0: decompose each cold-blob kv row for a now-WRAPPED file into the
    listrow + #meta rows _load_wrapped expects. The blob is {wrapkey: [...],
    ...meta}. Per-file SAVEPOINT so a partial failure leaves the kv blob intact
    (load()'s kv-fallback keeps serving it). Idempotent — _save_wrapped replaces
    the listrow set."""
    for n in files:
        try:
            row = conn.execute('SELECT doc FROM kv WHERE path=?', (n,)).fetchone()
            if row is None:
                continue
            blob = json.loads(row['doc'])
            if not isinstance(blob, dict):
                continue   # unexpected shape — leave the kv row intact
            conn.execute('SAVEPOINT rp_migw')
            try:
                _save_wrapped(conn, n, blob)
                conn.execute('DELETE FROM kv WHERE path=?', (n,))
                conn.execute('RELEASE rp_migw')
            except Exception:
                conn.execute('ROLLBACK TO rp_migw')
                conn.execute('RELEASE rp_migw')
        except Exception:
            pass


def _migrate_cold_to_entity(conn, files):
    """Split each cold-blob kv row for a now-ENTITY file into per-key entity rows.
    The blobs are flat {device_id: value} dicts, so key=device_id. Each file is
    migrated under its own SAVEPOINT so a partial failure rolls back cleanly
    (the kv blob stays intact and load()'s kv-fallback still serves the data)."""
    for n in files:
        try:
            row = conn.execute('SELECT doc FROM kv WHERE path=?', (n,)).fetchone()
            if row is None:
                continue
            blob = json.loads(row['doc'])
            if not isinstance(blob, dict):
                continue   # unexpected shape — leave the kv row intact
            conn.execute('SAVEPOINT rp_mig')
            try:
                for k, v in blob.items():
                    conn.execute(
                        'INSERT INTO entity(file, k, doc) VALUES(?,?,?) '
                        'ON CONFLICT(file, k) DO UPDATE SET doc=excluded.doc',
                        (n, str(k), json.dumps(v, separators=(',', ':'), default=str)))
                conn.execute('DELETE FROM kv WHERE path=?', (n,))
                conn.execute('RELEASE rp_mig')
            except Exception:
                conn.execute('ROLLBACK TO rp_mig')
                conn.execute('RELEASE rp_mig')
        except Exception:
            pass   # load()'s kv-fallback keeps the data reachable regardless


# ── transaction helper ───────────────────────────────────────────────────────

class _Tx:
    """Begin a transaction only if one isn't already open (so a save() called
    inside _locked_update's BEGIN IMMEDIATE doesn't try to nest)."""

    def __init__(self, conn, immediate=False):
        self.conn = conn
        self.immediate = immediate
        self._owns = False

    def __enter__(self):
        if not self.conn.in_transaction:
            self.conn.execute('BEGIN IMMEDIATE' if self.immediate else 'BEGIN')
            self._owns = True
        return self.conn

    def __exit__(self, exc_type, exc_val, exc_tb):
        if not self._owns:
            return False
        if exc_type is None:
            self.conn.execute('COMMIT')
        else:
            try:
                self.conn.execute('ROLLBACK')
            except Exception:
                pass
        return False


def _dumps(value):
    """Serialise a doc the way api.save validates — reject NaN/Infinity so no
    non-Python consumer chokes. Compact; key order doesn't matter to callers."""
    try:
        return json.dumps(value, allow_nan=False, sort_keys=True,
                          separators=(',', ':'))
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Refusing to store unserialisable data: {exc}")


def _touch(conn, name):
    """Record `name`'s last-write time. Called by every writer (inside the
    caller's transaction) so mtime(path) gives a backend-agnostic change signal.
    Best-effort: a touch failure must never fail the actual write."""
    try:
        conn.execute(
            'INSERT INTO file_meta(file, updated) VALUES(?,?) '
            'ON CONFLICT(file) DO UPDATE SET updated=excluded.updated',
            (name, time.time()))
    except sqlite3.Error:
        pass


def mtime(path):
    """Last-write time of a logical file (epoch seconds), or 0.0 if never
    written. The SQLite analogue of Path.stat().st_mtime for data files."""
    conn = _connect(_dir(path))
    row = conn.execute('SELECT updated FROM file_meta WHERE file=?',
                       (_name(path),)).fetchone()
    return float(row['updated']) if row else 0.0


# ── load ─────────────────────────────────────────────────────────────────────

def load(path):
    """Reconstruct the whole document for `path` from its decomposed rows,
    returning the exact structure the JSON backend would have."""
    conn = _connect(_dir(path))
    kind = _classify(path)
    if kind == 'devices':
        rows = conn.execute('SELECT id, doc FROM devices').fetchall()
        return {r['id']: json.loads(r['doc']) for r in rows}
    if kind == 'entity':
        n = _name(path)
        rows = conn.execute(
            'SELECT k, doc FROM entity WHERE file=?', (n,)).fetchall()
        if rows:
            return {r['k']: json.loads(r['doc']) for r in rows}
        # v5.0.0: fallback for a file freshly promoted from a cold blob whose data
        # hasn't been split into entity rows yet (migration not run / mid-failure).
        # Never lose the cold blob — serve it; the next save() writes entity rows.
        cold = conn.execute('SELECT doc FROM kv WHERE path=?', (n,)).fetchone()
        if cold is not None:
            try:
                b = json.loads(cold['doc'])
                if isinstance(b, dict):
                    return b
            except Exception:
                pass
        return {}
    if kind == 'wrapped':
        n = _name(path)
        wrapkey = WRAPPED_LIST_FILES[n]
        meta_row = conn.execute(
            'SELECT doc FROM kv WHERE path=?', (n + '#meta',)).fetchone()
        out = json.loads(meta_row['doc']) if meta_row else {}
        rows = conn.execute(
            'SELECT doc FROM listrow WHERE file=? ORDER BY id', (n,)).fetchall()
        out[wrapkey] = [json.loads(r['doc']) for r in rows]
        return out
    # cold
    n = _name(path)
    row = conn.execute('SELECT doc FROM kv WHERE path=?', (n,)).fetchone()
    if row is None:
        return {}
    return json.loads(row['doc'])


# ── save ─────────────────────────────────────────────────────────────────────

def save(path, data, non_blocking=False, clamp_last_seen=True):
    """Persist the whole document for `path`, decomposed into rows. Only rows
    whose serialised form changed are written (devices/entity), so the common
    heartbeat save touches one row even when the caller hands us the whole dict.

    Atomic: wrapped in its own transaction unless one is already open (i.e.
    we're inside _locked_update). In non_blocking mode a contended write raises
    LockBusyError instead of waiting out the busy_timeout, so the heartbeat can
    return HTTP 202.

    `clamp_last_seen=False` disables the devices.json monotonic guard — used by
    the migration (which must reproduce stored timestamps faithfully) and by
    tests that age a device backwards."""
    conn = _connect(_dir(path))
    kind = _classify(path)
    name = _name(path)
    if non_blocking:
        conn.execute('PRAGMA busy_timeout=100')
    try:
        with _Tx(conn, immediate=True):
            if kind == 'devices':
                _save_devices(conn, data, clamp_last_seen=clamp_last_seen)
            elif kind == 'entity':
                _save_entity(conn, name, data)
            elif kind == 'wrapped':
                _save_wrapped(conn, name, data)
            else:
                _save_cold(conn, name, data)
            _touch(conn, name)
    except sqlite3.OperationalError as exc:
        if non_blocking and 'locked' in str(exc).lower():
            raise LockBusyError(path)
        raise
    finally:
        if non_blocking:
            conn.execute('PRAGMA busy_timeout=10000')


def _save_cold(conn, name, data):
    conn.execute(
        'INSERT INTO kv(path, doc, updated) VALUES(?,?,?) '
        'ON CONFLICT(path) DO UPDATE SET doc=excluded.doc, updated=excluded.updated',
        (name, _dumps(data), time.time()))


def _save_devices(conn, data, clamp_last_seen=True):
    if not isinstance(data, dict):
        raise ValueError('devices payload must be a dict')
    current = {r['id']: (r['doc'], r['last_seen'])
               for r in conn.execute(
                   'SELECT id, doc, last_seen FROM devices').fetchall()}
    incoming_ids = set()
    for dev_id, dev in data.items():
        incoming_ids.add(dev_id)
        doc = _dumps(dev)
        try:
            inc_ls = int((dev or {}).get('last_seen', 0) or 0)
        except (TypeError, ValueError, AttributeError):
            inc_ls = 0
        cur = current.get(dev_id)
        if cur is None:
            conn.execute(
                'INSERT INTO devices(id, doc, last_seen) VALUES(?,?,?)',
                (dev_id, doc, inc_ls))
        else:
            cur_doc, cur_ls = cur
            # last_seen monotonic guard (mirrors api.save's regression guard):
            # never let a stale write move a device's clock backwards, but still
            # apply the other field changes the caller computed.
            new_ls = max(inc_ls, int(cur_ls or 0)) if clamp_last_seen else inc_ls
            if doc != cur_doc or new_ls != cur_ls:
                if new_ls != inc_ls:
                    dev = dict(dev)
                    dev['last_seen'] = new_ls
                    doc = _dumps(dev)
                conn.execute(
                    'UPDATE devices SET doc=?, last_seen=? WHERE id=?',
                    (doc, new_ls, dev_id))
    stale = set(current) - incoming_ids
    if stale:
        conn.executemany('DELETE FROM devices WHERE id=?',
                         [(i,) for i in stale])


def _save_entity(conn, name, data):
    if not isinstance(data, dict):
        raise ValueError(f'{name} payload must be a dict')
    current = {r['k']: r['doc'] for r in conn.execute(
        'SELECT k, doc FROM entity WHERE file=?', (name,)).fetchall()}
    incoming = set()
    for k, v in data.items():
        incoming.add(k)
        doc = _dumps(v)
        if current.get(k) != doc:
            conn.execute(
                'INSERT INTO entity(file, k, doc) VALUES(?,?,?) '
                'ON CONFLICT(file, k) DO UPDATE SET doc=excluded.doc',
                (name, k, doc))
    stale = set(current) - incoming
    if stale:
        conn.executemany('DELETE FROM entity WHERE file=? AND k=?',
                         [(name, k) for k in stale])


def _save_wrapped(conn, name, data):
    wrapkey = WRAPPED_LIST_FILES[name]
    if not isinstance(data, dict):
        data = {}
    items = data.get(wrapkey) or []
    if not isinstance(items, list):
        items = []
    # Full replace of the list rows. Hot append callers should use db_append /
    # db_prune instead; this path handles wholesale writers (clear-all, etc.).
    conn.execute('DELETE FROM listrow WHERE file=?', (name,))
    if items:
        conn.executemany(
            'INSERT INTO listrow(file, doc) VALUES(?,?)',
            [(name, _dumps(it)) for it in items])
    # Preserve any sibling metadata keys (everything except the list key).
    meta = {k: v for k, v in data.items() if k != wrapkey}
    if meta:
        conn.execute(
            'INSERT INTO kv(path, doc, updated) VALUES(?,?,?) '
            'ON CONFLICT(path) DO UPDATE SET doc=excluded.doc, updated=excluded.updated',
            (name + '#meta', _dumps(meta), time.time()))
    else:
        conn.execute('DELETE FROM kv WHERE path=?', (name + '#meta',))


# ── locked read-modify-write ─────────────────────────────────────────────────

class LockedUpdate:
    """SQLite analogue of api._LockedUpdate: BEGIN IMMEDIATE -> load -> yield ->
    save -> COMMIT. The IMMEDIATE write lock at statement start removes the
    read-modify-write race the JSON flock pattern existed to fix. On any
    exception (including SystemExit from respond()) the transaction rolls back
    and nothing is published."""

    def __init__(self, path, non_blocking=False):
        self.path = path
        self.non_blocking = non_blocking
        self._data = None

    def __enter__(self):
        conn = _connect(_dir(self.path))
        if self.non_blocking:
            conn.execute('PRAGMA busy_timeout=100')
        try:
            conn.execute('BEGIN IMMEDIATE')
        except sqlite3.OperationalError as exc:
            if self.non_blocking and 'locked' in str(exc).lower():
                raise LockBusyError(self.path)
            raise
        finally:
            if self.non_blocking:
                conn.execute('PRAGMA busy_timeout=10000')
        self._data = load(self.path)
        return self._data

    def __exit__(self, exc_type, exc_val, exc_tb):
        conn = _connect(_dir(self.path))
        try:
            if exc_type is None and self._data is not None:
                save(self.path, self._data)
                conn.execute('COMMIT')
            else:
                conn.execute('ROLLBACK')
        except Exception:
            try:
                conn.execute('ROLLBACK')
            except Exception:
                pass
            raise
        return False


class DeviceTxn:
    """Heartbeat fast path: atomic read-modify-write of a SINGLE device row.

    BEGIN IMMEDIATE → load one row as {dev_id: dev} → yield → upsert that one
    row (monotonic last_seen clamp) → COMMIT. Any exception (incl. SystemExit
    from respond()) → ROLLBACK. O(1): no whole-table scan or rewrite, unlike the
    generic LockedUpdate which reconstructs every device. Only upserts dev_id —
    it never deletes other devices (the heartbeat only ever touches its own)."""

    def __init__(self, devices_path, dev_id, non_blocking=False):
        self.dir = _dir(devices_path)
        self.dev_id = dev_id
        self.non_blocking = non_blocking

    def __enter__(self):
        self.conn = _connect(self.dir)
        if self.non_blocking:
            self.conn.execute('PRAGMA busy_timeout=100')
        try:
            self.conn.execute('BEGIN IMMEDIATE')
        except sqlite3.OperationalError as exc:
            if self.non_blocking and 'locked' in str(exc).lower():
                raise LockBusyError(self.dev_id)
            raise
        finally:
            if self.non_blocking:
                self.conn.execute('PRAGMA busy_timeout=10000')
        row = self.conn.execute(
            'SELECT doc, last_seen FROM devices WHERE id=?',
            (self.dev_id,)).fetchone()
        self._cur_ls = int(row['last_seen']) if row else 0
        self._orig = row['doc'] if row else None
        dev = json.loads(row['doc']) if row else None
        self._data = {self.dev_id: dev} if dev is not None else {}
        return self._data

    def __exit__(self, exc_type, exc_val, exc_tb):
        try:
            dev = self._data.get(self.dev_id)
            if exc_type is None and dev is not None:
                try:
                    inc = int((dev or {}).get('last_seen', 0) or 0)
                except (TypeError, ValueError, AttributeError):
                    inc = 0
                new_ls = max(inc, self._cur_ls)
                if new_ls != inc:
                    dev = dict(dev)
                    dev['last_seen'] = new_ls
                doc = _dumps(dev)
                # 8.0.2 (perf): a block that changed nothing writes nothing. A check-in opens this transaction twice (the beat itself, then the custom checks), and the
                # second one rewrote the same row and moved the store's write stamp on every beat of every host. The text of a stored row is what _dumps made of it (sorted keys,
                # compact), so equal text and an equal last_seen mean the row is already what would be written; a row stored in another layout still differs and is rewritten.
                if doc == self._orig and new_ls == self._cur_ls:
                    self.conn.execute('COMMIT')
                    return False
                self.conn.execute(
                    'INSERT INTO devices(id, doc, last_seen) VALUES(?,?,?) '
                    'ON CONFLICT(id) DO UPDATE SET doc=excluded.doc, last_seen=excluded.last_seen',
                    (self.dev_id, doc, new_ls))
                _touch(self.conn, DEVICES_FILE_NAME)
                self.conn.execute('COMMIT')
            else:
                self.conn.execute('ROLLBACK')
        except Exception:
            try:
                self.conn.execute('ROLLBACK')
            except Exception:
                pass
            raise
        return False


class LockBusyError(Exception):
    """Raised by LockedUpdate(non_blocking=True) when the write lock is
    contended. api.py translates this into its own LockBusy so the heartbeat
    still returns HTTP 202."""


# ── row-level fast helpers (used by the hot paths in api.py) ──────────────────

def upsert_device(devices_path, dev_id, mutate):
    """Read one device row, apply mutate(dev_dict)->dev_dict, write it back —
    O(1), under a single IMMEDIATE transaction with the last_seen clamp. This is
    the heartbeat fast path: no whole-dict reconstruction.

    `devices_path` is the DEVICES_FILE Path (selects the per-dir DB). `mutate`
    receives the current device dict ({} if new) and returns the dict to store.
    Returns the stored dict."""
    conn = _connect(_dir(devices_path))
    with _Tx(conn, immediate=True):
        row = conn.execute(
            'SELECT doc, last_seen FROM devices WHERE id=?', (dev_id,)).fetchone()
        cur = json.loads(row['doc']) if row else {}
        cur_ls = int(row['last_seen']) if row else 0
        new = mutate(dict(cur))
        try:
            inc_ls = int((new or {}).get('last_seen', 0) or 0)
        except (TypeError, ValueError, AttributeError):
            inc_ls = 0
        new_ls = max(inc_ls, cur_ls)
        if new_ls != inc_ls:
            new['last_seen'] = new_ls
        doc = _dumps(new)
        conn.execute(
            'INSERT INTO devices(id, doc, last_seen) VALUES(?,?,?) '
            'ON CONFLICT(id) DO UPDATE SET doc=excluded.doc, last_seen=excluded.last_seen',
            (dev_id, doc, new_ls))
        _touch(conn, DEVICES_FILE_NAME)
    return new


# ── v3.14.0: metric time-series (append-only) ────────────────────────────────

def metric_append(data_dir, device, ts, cpu, mem, swap, disk):
    """Append one metric sample row — O(1), no whole-document rewrite."""
    conn = _connect(data_dir)
    with _Tx(conn, immediate=True):
        conn.execute(
            'INSERT INTO metric_samples(device, ts, cpu, mem, swap, disk) '
            'VALUES(?,?,?,?,?,?)', (device, int(ts), cpu, mem, swap, disk))


def metric_range(data_dir, device, since_ts, max_points=400):
    """Return up to ~max_points downsampled samples for `device` since `since_ts`
    (epoch seconds). Buckets the range and averages within each bucket so a chart
    stays readable whether the window is 24h or 30d. [{ts,cpu,mem,swap,disk}]."""
    conn = _connect(data_dir)
    now = int(time.time())
    since = int(since_ts)
    width = max(1, (now - since) // max(1, int(max_points)))
    rows = conn.execute(
        'SELECT CAST(MIN(ts) AS INTEGER) AS ts, '
        '       AVG(cpu) AS cpu, AVG(mem) AS mem, AVG(swap) AS swap, AVG(disk) AS disk '
        'FROM metric_samples WHERE device=? AND ts>=? '
        'GROUP BY (ts - ?) / ? ORDER BY ts',
        (device, since, since, width)).fetchall()
    out = []
    for r in rows:
        out.append({'ts': int(r['ts']),
                    'cpu':  round(r['cpu'], 2)  if r['cpu']  is not None else None,
                    'mem':  round(r['mem'], 2)  if r['mem']  is not None else None,
                    'swap': round(r['swap'], 2) if r['swap'] is not None else None,
                    'disk': round(r['disk'], 2) if r['disk'] is not None else None})
    return out


def metric_prune(data_dir, older_than_ts):
    """Delete samples older than `older_than_ts`. Returns the row count removed."""
    conn = _connect(data_dir)
    with _Tx(conn, immediate=True):
        cur = conn.execute('DELETE FROM metric_samples WHERE ts < ?',
                           (int(older_than_ts),))
        return cur.rowcount if cur.rowcount is not None else 0


def metric_has_any(data_dir, device):
    """True if the time-series already holds any sample for `device` — used to
    seed it once from the legacy metrics.json window."""
    conn = _connect(data_dir)
    return conn.execute('SELECT 1 FROM metric_samples WHERE device=? LIMIT 1',
                       (device,)).fetchone() is not None


def device_get(path, dev_id, default=None):
    """v4.3.0: read ONE device by id with a single-row SELECT instead of loading
    and json.loads-ing every device. Read-only mirror of DeviceTxn's row read —
    no transaction, no lock (callers that mutate must still use DeviceTxn).
    Returns `default` when the device isn't found."""
    conn = _connect(_dir(path))
    row = conn.execute(
        'SELECT doc FROM devices WHERE id=?', (dev_id,)).fetchone()
    return json.loads(row['doc']) if row else default


def device_ids(path):
    """8.0.2 (perf): the id of every host (a row of the `devices` table), from the primary-key column alone.

    The fleet caches fingerprint the SET of hosts (a host added or removed busts them at once, a heartbeat does not), and they used to build the
    whole hosts document, 800 rows parsed one by one, to take its keys. This reads one column and parses nothing."""
    conn = _connect(_dir(path))
    return [r['id'] for r in conn.execute('SELECT id FROM devices')]


def row_texts(path):
    """8.0.2 (perf): `(key, stored text)` of every row of a store that is kept one row per host or per entry (the hosts store and the entity stores), in the order the table
    gives them, with nothing parsed. None for a store that is kept another way.

    The first half of `load(path)`. `api._load_uncached` keeps the parsed row of each key from one request to the next and parses a row again only when this text differs from
    the text the row had at the last read, so a request pays for the rows that changed since and not for the whole store. An entity store without a row answers an empty list:
    `load` serves a store that was promoted from a document whose rows are not split yet from that document."""
    kind = _classify(path)
    conn = _connect(_dir(path))
    if kind == 'devices':
        return [(r['id'], r['doc']) for r in conn.execute('SELECT id, doc FROM devices').fetchall()]
    if kind == 'entity':
        return [(r['k'], r['doc']) for r in conn.execute('SELECT k, doc FROM entity WHERE file=?', (_name(path),)).fetchall()]
    return None


def blob_text(path):
    """8.0.2 (perf): the stored text of a store that is kept as one document (a row of `kv`), or None when there is none. See `row_texts`."""
    if _classify(path) != 'cold':
        return None
    row = _connect(_dir(path)).execute('SELECT doc FROM kv WHERE path=?', (_name(path),)).fetchone()
    return row['doc'] if row is not None else None


def entity_get(path, key, default=None):
    conn = _connect(_dir(path))
    name = _name(path)
    row = conn.execute(
        'SELECT doc FROM entity WHERE file=? AND k=?', (name, key)).fetchone()
    if row is not None:
        return json.loads(row['doc'])
    # v5.0.0: fallback to the pre-migration cold blob for one key (a file freshly
    # promoted from kv whose rows aren't split yet). The eager migration normally
    # makes this moot; this guarantees correctness even mid-migration.
    cold = conn.execute('SELECT doc FROM kv WHERE path=?', (name,)).fetchone()
    if cold is not None:
        try:
            b = json.loads(cold['doc'])
            if isinstance(b, dict) and key in b:
                return b[key]
        except Exception:
            pass
    return default


def entity_set(path, key, value):
    conn = _connect(_dir(path))
    name = _name(path)
    with _Tx(conn, immediate=True):
        conn.execute(
            'INSERT INTO entity(file, k, doc) VALUES(?,?,?) '
            'ON CONFLICT(file, k) DO UPDATE SET doc=excluded.doc',
            (name, key, _dumps(value)))
        _touch(conn, name)


def entity_update(path, key, fn, non_blocking=False):
    """Read one entity row, hand it to `fn` and store what `fn` returns, in one write transaction, so that no other writer changes the row between the read and the write
    (api._entity_update_one). `fn(row)` gets the stored row, or None when there is none, and returns the row to store; returning None leaves the row as it is. It runs inside
    the write lock: no database access, no notification. Returns whether a row was written. `non_blocking` gives a contended lock the grace the other helpers give it and
    raises LockBusyError when it is still held."""
    conn = _connect(_dir(path))
    name = _name(path)
    if non_blocking:
        conn.execute('PRAGMA busy_timeout=100')
    try:
        with _Tx(conn, immediate=True):
            row = conn.execute('SELECT doc FROM entity WHERE file=? AND k=?', (name, key)).fetchone()
            current = json.loads(row['doc']) if row is not None else None
            if row is None:
                cold = conn.execute('SELECT doc FROM kv WHERE path=?', (name,)).fetchone()  # a row still in the blob of a file that was promoted (see entity_get)
                if cold is not None:
                    try:
                        blob = json.loads(cold['doc'])
                        current = blob.get(key) if isinstance(blob, dict) else None
                    except Exception:
                        current = None
            new = fn(current)
            if new is None:
                return False
            conn.execute(
                'INSERT INTO entity(file, k, doc) VALUES(?,?,?) '
                'ON CONFLICT(file, k) DO UPDATE SET doc=excluded.doc',
                (name, key, _dumps(new)))
            _touch(conn, name)
            return True
    except sqlite3.OperationalError as exc:
        if non_blocking and 'locked' in str(exc).lower():
            raise LockBusyError(path)
        raise
    finally:
        if non_blocking:
            conn.execute('PRAGMA busy_timeout=10000')


def list_append(path, entry, cap=None):
    """Append one element to a wrapped-list file and optionally prune to the
    newest `cap` elements — O(1)/O(overflow), not O(list). Returns the list of
    evicted (overflow) elements so the caller can archive them."""
    return list_append_chained(path, lambda _prev: entry, cap=cap)


def list_append_chained(path, build_entry, cap=None):
    """Like list_append, but the entry is BUILT from the current tail, atomically:
    ``build_entry(prev)`` receives the newest existing element (or None) and
    returns the element to insert. This keeps a hash-chained log (each entry
    references its predecessor's hash) consistent even under concurrent writers,
    because the tail read + insert happen in one BEGIN IMMEDIATE transaction.
    ``build_entry`` must be pure (no DB access) — it runs inside the write lock.
    O(1) + O(overflow). Returns the evicted overflow elements."""
    conn = _connect(_dir(path))
    name = _name(path)
    overflow = []
    with _Tx(conn, immediate=True):
        last = conn.execute(
            'SELECT doc FROM listrow WHERE file=? ORDER BY id DESC LIMIT 1',
            (name,)).fetchone()
        prev = json.loads(last['doc']) if last else None
        entry = build_entry(prev)
        conn.execute('INSERT INTO listrow(file, doc) VALUES(?,?)',
                    (name, _dumps(entry)))
        if cap is not None:
            n = conn.execute(
                'SELECT COUNT(*) AS c FROM listrow WHERE file=?',
                (name,)).fetchone()['c']
            if n > cap:
                excess = n - cap
                # v6.4.2: evict RESOLVED rows first — see the note in
                # storage.list_coalesce_or_append. Inert for list files with no
                # `resolved_at`, where every row sorts equal and the order is
                # `id`, exactly as before.
                old = conn.execute(
                    'SELECT id, doc FROM listrow WHERE file=? '
                    "ORDER BY (json_extract(doc, '$.resolved_at') IS NULL), id "
                    'LIMIT ?',
                    (name, excess)).fetchall()
                overflow = [json.loads(r['doc']) for r in old]
                conn.executemany('DELETE FROM listrow WHERE id=?',
                                [(r['id'],) for r in old])
        _touch(conn, name)
    return overflow



def list_coalesce_or_append(path, coalesce, build, cap=None):
    """v6.1.2 (perf #4): append-or-merge into a wrapped-list file with O(1) WRITES.

    The alerts inbox went through save(), which for a wrapped-list file DELETEs
    every row and re-INSERTs every row (_save_wrapped) — O(N) writes for ONE new
    alert, i.e. O(N^2) across an alert storm, which is exactly when the server most
    needs to keep up. fleet_events/history already avoided that with list_append;
    alerts couldn't, because a new alert may COALESCE into an existing open row
    rather than append.

    One BEGIN IMMEDIATE transaction, so read + write stay atomic exactly as the
    old _LockedUpdate did:

      * scan the rows NEWEST-FIRST and offer each to ``coalesce(doc)``. The first
        call that returns non-None claims that row: it is UPDATEd in place (one
        row), and we stop.
      * otherwise ``build(meta)`` produces the entry to INSERT. `meta` is the
        file's sibling-metadata dict (kv ``<name>#meta``) and may be MUTATED —
        that is how the alerts counter is bumped atomically with the insert.
        Returning None from build writes nothing.

    ``coalesce`` and ``build`` must be PURE (no DB access): they run inside the
    write lock — same contract as list_append_chained's build_entry.

    Returns (entry, coalesced: bool, overflow: list).
    """
    conn = _connect(_dir(path))
    name = _name(path)
    metaname = name + '#meta'
    overflow = []
    with _Tx(conn, immediate=True):
        rows = conn.execute(
            'SELECT id, doc FROM listrow WHERE file=? ORDER BY id DESC',
            (name,)).fetchall()
        for r in rows:
            try:
                doc = json.loads(r['doc'])
            except (ValueError, TypeError):
                continue
            merged = coalesce(doc)
            if merged is not None:
                conn.execute('UPDATE listrow SET doc=? WHERE id=?',
                             (_dumps(merged), r['id']))
                _touch(conn, name)
                return merged, True, []
        mrow = conn.execute('SELECT doc FROM kv WHERE path=?', (metaname,)).fetchone()
        try:
            meta = json.loads(mrow['doc']) if mrow else {}
        except (ValueError, TypeError):
            meta = {}
        if not isinstance(meta, dict):
            meta = {}
        entry = build(meta)
        if entry is None:
            return None, False, []
        conn.execute('INSERT INTO listrow(file, doc) VALUES(?,?)',
                     (name, _dumps(entry)))
        conn.execute(
            'INSERT INTO kv(path, doc, updated) VALUES(?,?,?) '
            'ON CONFLICT(path) DO UPDATE SET doc=excluded.doc, updated=excluded.updated',
            (metaname, _dumps(meta), time.time()))
        if cap is not None:
            n = conn.execute('SELECT COUNT(*) AS c FROM listrow WHERE file=?',
                             (name,)).fetchone()['c']
            if n > cap:
                # v6.4.2: evict RESOLVED rows first. A bare `ORDER BY id`
                # deleted the OLDEST rows whatever their state, so on a fleet
                # that accumulates past the cap the still-OPEN alerts went and
                # the resolved ones stayed — while the Settings retention hint
                # promises "Open alerts are never purged". The JSON backend was
                # fixed in v6.4.0 (_trim_alerts); the DB backends, which are the
                # enterprise default, kept the bug. Open rows go only in the
                # pathological all-open case (the cap is a memory bound), oldest
                # first. Generic and inert for list files with no `resolved_at`:
                # every row then sorts equal and the order is `id`, as before.
                old = conn.execute(
                    'SELECT id, doc FROM listrow WHERE file=? '
                    "ORDER BY (json_extract(doc, '$.resolved_at') IS NULL), id "
                    'LIMIT ?',
                    (name, n - cap)).fetchall()
                overflow = [json.loads(r['doc']) for r in old]
                conn.executemany('DELETE FROM listrow WHERE id=?',
                                 [(r['id'],) for r in old])
        _touch(conn, name)
    return entry, False, overflow


# ── presence / inventory / snapshot (the widened seam) ────────────────────────

def exists(path):
    """SQLite analogue of Path.exists() used as a 'is there data?' guard."""
    conn = _connect(_dir(path))
    kind = _classify(path)
    if kind == 'devices':
        return conn.execute(
            'SELECT 1 FROM devices LIMIT 1').fetchone() is not None
    if kind == 'entity':
        return conn.execute(
            'SELECT 1 FROM entity WHERE file=? LIMIT 1',
            (_name(path),)).fetchone() is not None
    if kind == 'wrapped':
        n = _name(path)
        if conn.execute('SELECT 1 FROM listrow WHERE file=? LIMIT 1',
                       (n,)).fetchone() is not None:
            return True
        return conn.execute('SELECT 1 FROM kv WHERE path=?',
                           (n + '#meta',)).fetchone() is not None
    return conn.execute('SELECT 1 FROM kv WHERE path=?',
                       (_name(path),)).fetchone() is not None


def iter_files(data_dir=None):
    """Logical filenames that currently hold data — drives backup/export in
    place of DATA_DIR.glob('*.json')."""
    conn = _connect(data_dir)
    names = set()
    for r in conn.execute('SELECT path FROM kv').fetchall():
        p = r['path']
        if p.endswith('#meta'):
            names.add(p[:-len('#meta')])
        else:
            names.add(p)
    for r in conn.execute('SELECT DISTINCT file FROM entity').fetchall():
        names.add(r['file'])
    for r in conn.execute('SELECT DISTINCT file FROM listrow').fetchall():
        names.add(r['file'])
    if conn.execute('SELECT 1 FROM devices LIMIT 1').fetchone() is not None:
        names.add(DEVICES_FILE_NAME)
    names -= _NON_STATE
    return sorted(names)


def doc_size(path):
    """Approximate serialized byte size of a logical document — for the
    self-status disk report, replacing per-file stat()."""
    conn = _connect(_dir(path))
    kind = _classify(path)
    if kind == 'devices':
        r = conn.execute(
            'SELECT COALESCE(SUM(LENGTH(doc)),0) AS b FROM devices').fetchone()
        return int(r['b'])
    if kind == 'entity':
        r = conn.execute(
            'SELECT COALESCE(SUM(LENGTH(doc)),0) AS b FROM entity WHERE file=?',
            (_name(path),)).fetchone()
        return int(r['b'])
    if kind == 'wrapped':
        r = conn.execute(
            'SELECT COALESCE(SUM(LENGTH(doc)),0) AS b FROM listrow WHERE file=?',
            (_name(path),)).fetchone()
        return int(r['b'])
    r = conn.execute('SELECT LENGTH(doc) AS b FROM kv WHERE path=?',
                    (_name(path),)).fetchone()
    return int(r['b']) if r else 0


def maintenance(data_dir=None, full=False):
    """Periodic upkeep for the database. Always truncates the WAL (which would
    otherwise grow unbounded between connection closes); when `full`, also
    VACUUMs (reclaims free pages) and runs an integrity_check. Returns a dict
    with what ran + the resulting db size and integrity verdict."""
    conn = _connect(data_dir)
    result = {}
    try:
        conn.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        result['checkpoint'] = True
    except sqlite3.Error as e:
        result['checkpoint_error'] = str(e)
    if full:
        try:
            conn.execute('VACUUM')   # must be outside a transaction (autocommit)
            result['vacuum'] = True
        except sqlite3.Error as e:
            result['vacuum_error'] = str(e)
        try:
            row = conn.execute('PRAGMA integrity_check').fetchone()
            result['integrity'] = row[0] if row else 'unknown'
        except sqlite3.Error as e:
            result['integrity'] = f'error: {e}'
    try:
        result['db_bytes'] = db_path(data_dir).stat().st_size
    except OSError:
        result['db_bytes'] = None
    return result


def snapshot(dest, data_dir=None):
    """Write a consistent copy of the database to `dest` (a file path). Uses
    sqlite's online backup so a live WAL DB is captured without tearing."""
    conn = _connect(data_dir)
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    # Pre-create the destination 0600 (no O_NOFOLLOW-following) so the full-DB
    # copy — which contains hashed creds, device tokens and encrypted config
    # secrets — is never world-readable, even briefly. sqlite opens the existing
    # empty 0600 file rather than creating its own 0644 one.
    try:
        os.close(os.open(str(dest), os.O_CREAT | os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, 0o600))
    except OSError:
        pass
    bck = sqlite3.connect(str(dest))
    try:
        conn.backup(bck)
    finally:
        bck.close()
    try:
        os.chmod(str(dest), 0o600)
    except OSError:
        pass
    return dest


# ── migration core (JSON <-> SQLite) ─────────────────────────────────────────
#
# Shared by the in-app migrate endpoint (handle_storage_backend_migrate) and the
# tools/migrate_storage.py CLI. Reads/writes each backend through its own
# primitives so it never depends on which backend is currently "active". Lives
# here (not in tools/) so it ships with the server and the endpoint can import
# it directly.

MARKER_NAME = 'storage_backend.json'
_MIGRATE_SKIP_SUFFIXES = ('.bak', '.lock', '.db', '.db-wal', '.db-shm',
                          '.db-journal')


def json_inventory(data_dir):
    """Logical *.json data files present on disk (the JSON backend's view)."""
    out = []
    for p in sorted(Path(data_dir).glob('*.json')):
        if p.name in (MARKER_NAME,) or '.tmp.' in p.name:
            continue
        if any(p.name.endswith(s) for s in _MIGRATE_SKIP_SUFFIXES):
            continue
        out.append(p.name)
    return out


def _read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError):
        return {}


def _write_json_atomic(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f'{path.name}.tmp.{os.getpid()}')
    # 0600 from creation + O_NOFOLLOW: the dump can hold secrets, so never leave
    # a world-readable window and never follow a pre-placed symlink at the tmp path.
    _fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    try:
        os.write(_fd, json.dumps(data, indent=2).encode('utf-8'))
    finally:
        os.close(_fd)
    os.replace(str(tmp), str(path))
    try:
        os.chmod(str(path), 0o600)
    except OSError:
        pass


def _norm(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), default=str)


def migration_snapshot(data_dir, label='premigrate'):
    """Tar the whole data dir to a rollback artifact, capturing any live DB via
    the online-backup snapshot (never the raw -wal). Returns its path."""
    import tarfile
    data_dir = Path(data_dir)
    backups = data_dir / 'backups'
    backups.mkdir(parents=True, exist_ok=True, mode=0o700)
    ts = time.strftime('%Y%m%d_%H%M%S', time.localtime())
    out = backups / f'premigrate_{label}_{ts}.tar.gz'
    db = db_path(data_dir)
    live = {db.name, db.name + '-wal', db.name + '-shm', db.name + '-journal'}
    snap_tmp = None
    with tarfile.open(str(out), 'w:gz') as tar:
        def _filt(ti):
            bn = os.path.basename(ti.name)
            if bn == 'backups' or '.tmp.' in bn or bn in live:
                return None
            ti.uid = ti.gid = 0
            ti.uname = ti.gname = ''
            return ti
        tar.add(str(data_dir), arcname='remotepower', filter=_filt)
        if db.exists():
            snap_tmp = backups / f'.snap_{ts}.db'
            try:
                snapshot(snap_tmp, data_dir)
                tar.add(str(snap_tmp), arcname=f'remotepower/{db.name}')
            finally:
                try:
                    if snap_tmp and snap_tmp.exists():
                        snap_tmp.unlink()
                except OSError:
                    pass
    return out


def migrate_json_to_sqlite(data_dir, log=lambda m: None):
    data_dir = Path(data_dir)
    names = json_inventory(data_dir)
    close_connection()
    for name in names:
        # clamp_last_seen=False: reproduce stored timestamps faithfully.
        save(data_dir / name, _read_json(data_dir / name), clamp_last_seen=False)
        log(f"  json -> sqlite  {name}")
    return names


def migrate_sqlite_to_json(data_dir, log=lambda m: None):
    data_dir = Path(data_dir)
    close_connection()
    names = iter_files(data_dir)
    for name in names:
        _write_json_atomic(data_dir / name, load(data_dir / name))
        log(f"  sqlite -> json  {name}")
    return names


def verify_migration(data_dir, log=lambda m: None):
    """Compare the JSON-on-disk view against the SQLite reconstruction for every
    logical file. Returns (ok, [problem strings])."""
    data_dir = Path(data_dir)
    close_connection()
    names = set(json_inventory(data_dir)) | set(iter_files(data_dir))
    problems = []
    for name in sorted(names):
        jp = data_dir / name
        j = _read_json(jp) if jp.exists() else None
        s = load(jp) if exists(jp) else None
        if j is None and s is None:
            continue
        if j is None or s is None:
            problems.append(f"{name}: present in only one backend "
                            f"(json={j is not None}, sqlite={s is not None})")
            continue
        if _norm(j) != _norm(s):
            problems.append(f"{name}: content differs "
                            f"(json_len={len(j) if hasattr(j,'__len__') else '?'} "
                            f"sqlite_len={len(s) if hasattr(s,'__len__') else '?'})")
    ok = not problems
    log(f"verify: OK ({len(names)} files match)" if ok
        else f"verify: {len(problems)} mismatch(es)")
    return ok, problems


def write_marker(data_dir, backend):
    _write_json_atomic(Path(data_dir) / MARKER_NAME,
                       {'backend': backend, 'migrated_at': int(time.time())})


def read_marker(data_dir):
    p = Path(data_dir) / MARKER_NAME
    if p.exists():
        try:
            return json.loads(p.read_text())
        except (OSError, ValueError):
            pass
    return {}


def migrate_run(data_dir, target, dry_run=False, verify_only=False,
                do_snapshot=True, flip=True, log=lambda m: None):
    """One-call migration used by both the CLI and the migrate endpoint."""
    data_dir = Path(data_dir)
    if target not in ('json', 'sqlite'):
        raise ValueError("target must be 'json' or 'sqlite'")

    if verify_only:
        ok, problems = verify_migration(data_dir, log=log)
        return {'ok': ok, 'verified': True, 'problems': problems}

    if dry_run:
        names = (json_inventory(data_dir) if target == 'sqlite'
                 else iter_files(data_dir))
        log(f"dry-run: would migrate {len(names)} files to {target}")
        return {'ok': True, 'dry_run': True, 'files': names}

    net_fs = _is_network_fs(data_dir)

    snap = None
    if do_snapshot:
        snap = migration_snapshot(data_dir, label=f'to_{target}')
        log(f"snapshot: {snap}")

    if target == 'sqlite':
        t0 = time.time()
        names = migrate_json_to_sqlite(data_dir, log=log)
        # Catch-up passes: a live heartbeat can write a JSON file (the active
        # backend is still JSON until we flip) after we copied it. Re-migrate
        # any source file whose mtime advanced during the copy. Bounded — a
        # continuously-written file (devices.json on a busy fleet) shrinks to a
        # sub-second residual window rather than being fully frozen.
        for _ in range(3):
            changed = []
            for n in json_inventory(data_dir):
                try:
                    if (data_dir / n).stat().st_mtime >= t0:
                        changed.append(n)
                except OSError:
                    pass
            if not changed:
                break
            t0 = time.time()
            for n in changed:
                save(data_dir / n, _read_json(data_dir / n), clamp_last_seen=False)
            log(f"catch-up: re-migrated {len(changed)} file(s) "
                f"written during migration")
    else:
        names = migrate_sqlite_to_json(data_dir, log=log)
        # Reverse direction: SQLite is the active backend until the flip, so a
        # heartbeat may have updated a row after we read it. A second full pass
        # is cheap and idempotent and narrows the window.
        migrate_sqlite_to_json(data_dir, log=lambda m: None)

    ok, problems = verify_migration(data_dir, log=log)
    if not ok:
        return {'ok': False, 'snapshot': str(snap) if snap else None,
                'problems': problems,
                'error': 'verification failed — backend NOT switched'}

    if flip:
        write_marker(data_dir, target)
        log(f"marker: active backend is now '{target}'")

    result = {'ok': True, 'target': target, 'files': len(names),
              'snapshot': str(snap) if snap else None}
    if target == 'sqlite' and net_fs:
        result['warning'] = ('data directory appears to be on a network '
                             'filesystem (NFS/CIFS); SQLite WAL is unsafe there '
                             'and a rollback journal was used instead — '
                             'concurrency will be lower. A local disk is '
                             'strongly recommended.')
    return result
