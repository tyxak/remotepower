#!/usr/bin/env python3
"""
RemotePower — PostgreSQL storage backend (v3.14.0).

A third storage backend behind the same four helpers api.py already dispatches
to (load / save / LockedUpdate / DeviceTxn + the row-level fast paths), joining
the JSON (flat files) and SQLite (single-file DB) backends. For fleets/operators
who want a real RDBMS — concurrency, replication/HA, central backups — instead of
files on one host.

Design (mirrors storage.py's SQLite backend so callers can't tell the difference):
  * SAME logical schema: kv / devices / entity / listrow / file_meta. The exact
    decomposition + reconstruction logic (classification, JSON round-trip) is
    SHARED with storage.py — imported, not duplicated — so the two DB backends
    can never drift on what a document looks like.
  * Per-"file" read-modify-write serialised with a Postgres TRANSACTION-scoped
    ADVISORY LOCK (pg_advisory_xact_lock) instead of SQLite's BEGIN IMMEDIATE.
  * Heartbeat fast path = a single-row INSERT … ON CONFLICT DO UPDATE (upsert),
    O(1), with the same monotonic last_seen clamp as the other backends.
  * autocommit=True + explicit BEGIN/COMMIT, so a save() called inside a
    LockedUpdate's transaction transparently joins it (no nested BEGIN) — the
    same _Tx ownership trick the SQLite backend uses.

Connection: a single connection per process (CGI = one process per request), the
DSN from RP_PG_DSN (or set via configure_dsn() / api config). psycopg is imported
lazily so non-Postgres deployments never need the dependency installed (same
pattern as ldap3 / psutil).

This module imports storage.py for the shared pure logic but NEVER imports api.py.
"""

import os
import json
import time
import atexit
import threading

# Shared, backend-agnostic logic — single source of truth for classification +
# serialisation so the SQLite and Postgres backends always agree on shape.
import storage
from storage import (
    WRAPPED_LIST_FILES, DEVICES_FILE_NAME, _NON_STATE,
    _classify, _name, _dir, _dumps,
    json_inventory, _read_json, _write_json_atomic,
)

SCHEMA_VERSION = 10  # v7.0.2: log_watch.json cold-blob -> entity rows (storage._COLD_TO_ENTITY_V9);
#                      v6.4.3: the four per-device history blobs -> entity rows (storage._COLD_TO_ENTITY_V8);
#                      v6.1.2: metrics_rollup.json cold-blob -> entity rows (storage._COLD_TO_ENTITY_V7);
#                      v5.8.0: audit_log cold-blob -> wrapped-list rows;
#                      v5.6.0: posture_state/port_baseline/av_status/ssh_key_baseline -> entity
# NB: this is Postgres's OWN schema counter (starts at 1); the SQLite backend
# (storage.SCHEMA_VERSION) counts separately. What matters is that BOTH split the
# same cold->entity file sets on upgrade.

# psycopg is optional — only imported when this backend is actually used.
_psycopg = None


def _pg():
    global _psycopg
    if _psycopg is None:
        import psycopg  # noqa: WPS433 (lazy, optional dependency)
        _psycopg = psycopg
    return _psycopg


# ── DSN + connection ─────────────────────────────────────────────────────────

_DSN = None        # primary / read-write DSN (configure_dsn; else env RP_PG_DSN)
_READ_DSN = None   # optional read-replica DSN (configure_read_dsn; else env RP_PG_READ_DSN)
# v5.5.0 (keystone): connections are cached PER-THREAD in a threading.local, not in
# module globals. A psycopg/libpq connection is NOT safe to share across threads
# (concurrent use corrupts the wire protocol) — a threaded WSGI worker would crash —
# nor across processes. So each (thread) holds its own conn, tagged with the PID that
# opened it (v4.6.1 fork-safety: the SCGI prefork worker forks per request, and a
# child inheriting the parent's socket corrupts the protocol → reconnect on PID
# mismatch) and the DSN generation it was opened at (so configure_dsn() invalidates
# every thread's cached conn, not just the caller's). Single-thread/fork deployments
# (CGI, SCGI worker) have exactly one (thread) → behaviour is unchanged.
_LOCAL = threading.local()   # .conn/.conn_pid/.conn_gen + .read/.read_pid/.read_gen
_DSN_GEN = 0                 # bumped by configure_dsn/configure_read_dsn
_ATEXIT = False
# v6.1.0 (Phase 6): opt-in DB row-level-security multi-tenancy. api sets this True
# when tenancy_enforced + tenancy_rls + postgres. Default OFF → no RLS, no GUC, the
# storage layer is byte-identical to before.
RLS_ACTIVE = False
_RLS_TABLES = ('devices', 'entity', 'listrow', 'metric_samples')  # hardened at the DB
_RLS_DONE = False
# v3.14.0: a primary failover (or a mid-promotion connect) shouldn't fail the
# request — retry the connect a few times so libpq can re-resolve hosts and land
# on the newly-promoted primary.
_CONNECT_RETRIES = 3
_CONNECT_BACKOFF = 0.5


def configure_dsn(dsn):
    """Set the primary DSN explicitly (api passes the operator-configured one).
    Closes any cached connection so the next call reconnects to the new target.

    For HA, pass a multi-host DSN (e.g.
    `postgresql://rp:pw@pg-a,pg-b:5432/db`) — `target_session_attrs=read-write`
    is added automatically so libpq always lands on the writable primary, and a
    failover is transparent on the next (retried) reconnect."""
    global _DSN, _DSN_GEN
    _DSN = dsn or None
    _DSN_GEN += 1          # invalidate every thread's cached connection
    close_connection()     # drop THIS thread's promptly


def configure_read_dsn(dsn):
    """Optional read-replica DSN. When set, pure `load()` reads are served from
    it; every write and every locked read-modify-write stays on the primary.
    Unset (default) → reads use the primary, behaviour unchanged."""
    global _READ_DSN, _DSN_GEN
    _READ_DSN = dsn or None
    _DSN_GEN += 1          # invalidate every thread's cached read connection
    rc = getattr(_LOCAL, 'read', None)
    if rc is not None:
        try:
            rc.close()
        except Exception:
            pass
        _LOCAL.read = None


def configure(data_dir):
    """No-op for parity with the SQLite backend's configure(). Postgres has one
    logical store (the connected database), not a per-directory file."""
    return None


def _dsn():
    return _DSN or os.environ.get('RP_PG_DSN') or ''


def _read_dsn():
    return _READ_DSN or os.environ.get('RP_PG_READ_DSN') or ''


def _prep_dsn(dsn, read_write=True):
    """For a multi-host (HA) DSN, make libpq pick the right node automatically:
    `target_session_attrs=read-write` lands on the primary and skips replicas,
    so a primary failover is transparent (libpq re-resolves on reconnect). Only
    injected when several hosts are present AND the operator didn't set it."""
    if not dsn or 'target_session_attrs' in dsn:
        return dsn
    hostpart = dsn.split('@')[-1].split('/')[0] if '://' in dsn else dsn
    multi = (',' in hostpart) or ('host=' in dsn and ',' in dsn.split('host=', 1)[1].split()[0])
    if not multi:
        return dsn
    attr = 'read-write' if read_write else 'any'
    if '://' in dsn:
        return f"{dsn}{'&' if '?' in dsn else '?'}target_session_attrs={attr}"
    return f'{dsn} target_session_attrs={attr}'   # keyword DSN


def _alive(conn):
    return conn is not None and not conn.closed and not getattr(conn, 'broken', False)


def _new_conn(dsn, read_write=True):
    """Open a connection with bounded retry — survives a brief failover /
    promotion window instead of erroring the request."""
    psycopg = _pg()
    last = None
    for attempt in range(_CONNECT_RETRIES):
        try:
            # prepare_threshold=None disables server-side prepared statements, so
            # this works through a PgBouncer in transaction-pooling mode (prepared
            # statements don't survive across pooled transactions). Negligible cost
            # for our short-lived per-request connections; a no-op without a pooler.
            return psycopg.connect(_prep_dsn(dsn, read_write), autocommit=True,
                                   connect_timeout=10, prepare_threshold=None,
                                   row_factory=psycopg.rows.dict_row)
        except psycopg.OperationalError as e:
            last = e
            if attempt < _CONNECT_RETRIES - 1:
                time.sleep(_CONNECT_BACKOFF * (attempt + 1))
    raise last


def db_path(data_dir=None):
    """Parity stub — the SQLite backend returns a Path; here there is no file.
    Returns the DSN's target as a label for status/UI."""
    return _dsn() or 'postgresql://(unconfigured)'


def _is_network_fs(path):
    return False   # irrelevant for a DB server; WAL-on-NFS concerns don't apply


def _connect(data_dir=None):
    """The cached primary (read-write) connection. autocommit=True; we open
    explicit BEGIN/COMMIT blocks ourselves (so save() can join a LockedUpdate
    transaction). Reconnects if the cached connection was closed or BROKEN
    (psycopg marks a connection broken after a failover killed it), retrying so
    a promotion window doesn't surface as an error."""
    global _ATEXIT
    conn = getattr(_LOCAL, 'conn', None)
    # Drop the cached conn WITHOUT closing it (the owning process/thread may still
    # use that real socket) when we've been forked (PID mismatch) or the DSN changed
    # (generation mismatch); then open a fresh one for this (thread, pid, dsn-gen).
    if conn is not None and (getattr(_LOCAL, 'conn_pid', None) != os.getpid()
                             or getattr(_LOCAL, 'conn_gen', None) != _DSN_GEN):
        conn = None
    if _alive(conn):
        return conn
    dsn = _dsn()
    if not dsn:
        raise RuntimeError('Postgres backend selected but no DSN configured '
                           '(set RP_PG_DSN or storage_pg.configure_dsn()).')
    conn = _new_conn(dsn, read_write=True)
    _ensure_schema(conn)
    _LOCAL.conn = conn
    _LOCAL.conn_pid = os.getpid()
    _LOCAL.conn_gen = _DSN_GEN
    if not _ATEXIT:
        atexit.register(close_connection)
        _ATEXIT = True
    # v6.1.0 (Phase 6, opt-in DB-RLS): apply the row-level-security migration once,
    # and DEFAULT this fresh connection's tenant GUC to '*' (bypass). RLS+FORCE means
    # an unset GUC would fail-CLOSED (deny all rows) → break every path that didn't
    # set it; defaulting to '*' keeps every path working, and request handling NARROWS
    # the GUC to the caller's tenant for authenticated tenant-users (set_request_tenant).
    if RLS_ACTIVE:
        try:
            _enable_rls(conn)
            conn.execute("SELECT set_config('app.rp_tenant', '*', false)")
        except Exception:
            pass
    return conn


def _read_conn(data_dir=None):
    """Connection for PURE reads (public load()). Uses the read-replica DSN when
    one is configured, else the primary. Never used for writes or locked RMW —
    those always go through _connect()/the primary, so replica lag can't cause a
    lost update."""
    rdsn = _read_dsn()
    if not rdsn:
        return _connect(data_dir)
    rc = getattr(_LOCAL, 'read', None)
    # Fork/DSN-change safety (see _connect): never reuse across a fork or a DSN change.
    if rc is not None and (getattr(_LOCAL, 'read_pid', None) != os.getpid()
                           or getattr(_LOCAL, 'read_gen', None) != _DSN_GEN):
        rc = None
    if _alive(rc):
        return rc
    rc = _new_conn(rdsn, read_write=False)
    _LOCAL.read = rc
    _LOCAL.read_pid = os.getpid()
    _LOCAL.read_gen = _DSN_GEN
    return rc


def close_connection():
    # Closes THIS thread's cached connections (threading.local can't reach other
    # threads). Under the single-thread/fork model that's the only thread, so this
    # is complete; threaded workers' other connections close via the connection
    # object's destructor when each thread exits.
    for attr in ('conn', 'read'):
        c = getattr(_LOCAL, attr, None)
        if c is not None:
            try:
                c.close()
            except Exception:
                pass
        setattr(_LOCAL, attr, None)


def _enable_rls(conn):
    """v6.1.0 (Phase 6, opt-in): apply Postgres row-level security to the per-tenant
    tables so a tenant's rows are unreachable cross-tenant AT THE DATABASE — defence
    in depth beneath the app-layer tenancy. Idempotent; runs once per process.

    v5.6.x: extended from the device roster to every device-keyed row table:
      devices        — tenant from its OWN doc ('tenant' field, BEFORE-trigger)
      entity         — rows keyed by device id (k): tenant of the owning device
      listrow        — history/alert entries: tenant of doc->>'device_id'
      metric_samples — tenant of the `device` column
    Rows not owned by any device (monitor history keyed by monitor id, server-
    level alerts, …) get tenant_id '__shared__' and stay visible to EVERY
    tenant — exactly matching the app layer, so the DB hardening can never
    hide legitimately shared rows. A device moving tenant CASCADES to its
    entity/listrow/metric rows (admin '*' sessions do the move, so the cascade
    update passes the policies). Backfills are gated by a schema_meta marker —
    re-scanning metric_samples on every worker start would be ruinous.

    Every table: RLS ENABLE + **FORCE** (the app connects as the table OWNER,
    and owners bypass RLS without FORCE — the silent fail-open this guards
    against), and a policy keyed on the per-request GUC `app.rp_tenant`:
    '*' = bypass (superadmin / agent / system), else exact match (devices) or
    exact-or-'__shared__' (the row tables). An unset GUC matches nothing →
    fail-CLOSED (deny)."""
    global _RLS_DONE
    if _RLS_DONE:
        return
    _backfilled = conn.execute(
        "SELECT value FROM schema_meta WHERE key='rls_backfill_v2'").fetchone()
    fresh = _backfilled is None

    # ── devices: tenant from its own doc (unchanged from Phase 6) ──────────
    conn.execute("ALTER TABLE devices ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT 'default'")
    conn.execute("""CREATE OR REPLACE FUNCTION rp_tenant_sync_devices() RETURNS trigger AS $$
                    BEGIN NEW.tenant_id := COALESCE(NULLIF(NEW.doc::jsonb->>'tenant',''),'default');
                          RETURN NEW; END; $$ LANGUAGE plpgsql""")
    conn.execute("DROP TRIGGER IF EXISTS trg_rp_tenant_devices ON devices")
    conn.execute("""CREATE TRIGGER trg_rp_tenant_devices BEFORE INSERT OR UPDATE ON devices
                    FOR EACH ROW EXECUTE FUNCTION rp_tenant_sync_devices()""")
    conn.execute("UPDATE devices SET tenant_id = COALESCE(NULLIF(doc::jsonb->>'tenant',''),'default')")
    conn.execute("ALTER TABLE devices ENABLE ROW LEVEL SECURITY")
    conn.execute("ALTER TABLE devices FORCE ROW LEVEL SECURITY")
    conn.execute("DROP POLICY IF EXISTS rp_tenant_iso ON devices")
    conn.execute("""CREATE POLICY rp_tenant_iso ON devices USING
                    (current_setting('app.rp_tenant', true) = '*'
                     OR tenant_id = current_setting('app.rp_tenant', true))
                    WITH CHECK
                    (current_setting('app.rp_tenant', true) = '*'
                     OR tenant_id = current_setting('app.rp_tenant', true))""")

    # ── shared derivation: tenant of the owning device, '__shared__' if none ──
    conn.execute("""CREATE OR REPLACE FUNCTION rp_tenant_of_device(did TEXT)
                    RETURNS TEXT AS $$
                    SELECT COALESCE((SELECT tenant_id FROM devices WHERE id = did),
                                    '__shared__')
                    $$ LANGUAGE sql STABLE""")

    # (table, key expression inside the BEFORE-trigger, backfill key expression)
    _ROW_TABLES = (
        ('entity',         'NEW.k',                          'k'),
        ('listrow',        "NEW.doc::jsonb->>'device_id'",   "doc::jsonb->>'device_id'"),
        ('metric_samples', 'NEW.device',                     'device'),
    )
    for t, new_expr, col_expr in _ROW_TABLES:
        conn.execute(f"ALTER TABLE {t} ADD COLUMN IF NOT EXISTS tenant_id TEXT NOT NULL DEFAULT '__shared__'")
        conn.execute(f"""CREATE OR REPLACE FUNCTION rp_tenant_sync_{t}() RETURNS trigger AS $$
                         BEGIN NEW.tenant_id := rp_tenant_of_device({new_expr});
                               RETURN NEW; END; $$ LANGUAGE plpgsql""")
        conn.execute(f"DROP TRIGGER IF EXISTS trg_rp_tenant_{t} ON {t}")
        conn.execute(f"""CREATE TRIGGER trg_rp_tenant_{t} BEFORE INSERT OR UPDATE ON {t}
                         FOR EACH ROW EXECUTE FUNCTION rp_tenant_sync_{t}()""")
        if fresh:
            conn.execute(f"UPDATE {t} SET tenant_id = rp_tenant_of_device({col_expr})")
        conn.execute(f"ALTER TABLE {t} ENABLE ROW LEVEL SECURITY")
        conn.execute(f"ALTER TABLE {t} FORCE ROW LEVEL SECURITY")
        conn.execute(f"DROP POLICY IF EXISTS rp_tenant_iso ON {t}")
        conn.execute(f"""CREATE POLICY rp_tenant_iso ON {t} USING
                         (current_setting('app.rp_tenant', true) = '*'
                          OR tenant_id = current_setting('app.rp_tenant', true)
                          OR tenant_id = '__shared__')
                         WITH CHECK
                         (current_setting('app.rp_tenant', true) = '*'
                          OR tenant_id = current_setting('app.rp_tenant', true)
                          OR tenant_id = '__shared__')""")

    # ── cascade: a device moving tenant re-labels its rows everywhere ──────
    conn.execute("""CREATE OR REPLACE FUNCTION rp_tenant_cascade() RETURNS trigger AS $$
                    BEGIN
                      UPDATE entity SET tenant_id = NEW.tenant_id WHERE k = NEW.id;
                      UPDATE listrow SET tenant_id = NEW.tenant_id
                             WHERE doc::jsonb->>'device_id' = NEW.id;
                      UPDATE metric_samples SET tenant_id = NEW.tenant_id
                             WHERE device = NEW.id;
                      RETURN NEW; END; $$ LANGUAGE plpgsql""")
    conn.execute("DROP TRIGGER IF EXISTS trg_rp_tenant_cascade ON devices")
    conn.execute("""CREATE TRIGGER trg_rp_tenant_cascade AFTER UPDATE OF tenant_id ON devices
                    FOR EACH ROW WHEN (OLD.tenant_id IS DISTINCT FROM NEW.tenant_id)
                    EXECUTE FUNCTION rp_tenant_cascade()""")
    if fresh:
        conn.execute("""INSERT INTO schema_meta(key, value) VALUES('rls_backfill_v2','1')
                        ON CONFLICT(key) DO UPDATE SET value='1'""")
    _RLS_DONE = True


def set_request_tenant(value):
    """v6.1.0 (Phase 6, opt-in): set this thread's per-request tenant GUC. '*' =
    bypass (superadmin / agent / system); a tenant id confines reads+writes to that
    tenant's rows. No-op unless RLS is active. Best-effort — never raises into the
    request (the app-layer tenancy is the independent primary filter)."""
    if not RLS_ACTIVE:
        return
    conn = None
    try:
        conn = _connect()
        _enable_rls(conn)          # idempotent; covers a connection opened before RLS was active
        conn.execute("SELECT set_config('app.rp_tenant', %s, false)", (str(value or '*'),))
    except Exception:
        # Fail CLOSED: if we couldn't set the intended tenant, never let this
        # pooled connection keep a PRIOR request's tenant (or a '*' bypass).
        # '__deny__' matches no tenant_id and isn't '*', so RLS hides every row
        # until the GUC is set correctly. (The app-layer tenancy filter remains
        # the independent primary control.)
        if conn is not None:
            try:
                conn.execute("SELECT set_config('app.rp_tenant', '__deny__', false)")
            except Exception:
                pass


def pg_status():
    """Small status surface for the UI / db-maintenance: the connected primary
    host(s) and whether a read replica is configured. Never raises / no secrets."""
    def _host(dsn):
        if not dsn:
            return ''
        try:
            if '://' in dsn:
                return dsn.split('@')[-1].split('/')[0]
            for tok in dsn.split():
                if tok.startswith('host='):
                    return tok[5:]
        except Exception:
            pass
        return ''
    return {'primary': _host(_dsn()), 'replica': _host(_read_dsn()),
            'replica_configured': bool(_read_dsn())}


# v6.1.2 (PERF): the schema DDL below is idempotent but NOT free — ~9 catalog
# round-trips (CREATE TABLE/INDEX IF NOT EXISTS + a schema_version upsert). It
# ran on EVERY new connection: under a threaded gunicorn worker that's once per
# thread, and on any topology that opens connections more often (fork, DSN
# change, reconnect after a drop) it's once per open. The schema cannot change
# under a running process, so verify it once per (process, DSN generation) and
# skip the DDL thereafter. Keyed on _DSN_GEN so configure_dsn() re-verifies, and
# on the pid so a fork can't inherit a stale "already done".
_SCHEMA_OK = {'pid': None, 'gen': None}


# Advisory-lock key serializing schema DDL across processes (arbitrary
# constant, unique to this purpose within the database).
_SCHEMA_DDL_LOCK_KEY = 7_425_010_622


def _ensure_schema(conn):
    if (_SCHEMA_OK['pid'] == os.getpid() and _SCHEMA_OK['gen'] == _DSN_GEN):
        return
    # v6.2.2: serialize the DDL across processes. `CREATE … IF NOT EXISTS` is
    # NOT race-free in Postgres — after a deploy restart, the gunicorn workers
    # and the scheduler all open fresh connections at once, every one runs
    # this DDL, and when a release introduces a NEW object two of them pass
    # the existence check together: the loser dies with a pg_class
    # UniqueViolation (seen live on the first v6.2.2 deploy, the release that
    # added idx_metric_samples_ts — two log alerts within one second, one per
    # process). A session advisory lock makes the stampede sequential; the
    # losers then find every object already present and no-op. Held only for
    # the few ms the DDL takes, on first connection per process.
    #
    # 8.0.2: a TRANSACTION-scoped lock, taken inside one explicit transaction. The lock was a session lock (pg_advisory_lock ... pg_advisory_unlock on an autocommit
    # connection), and through PgBouncer in transaction mode (the default of packaging/pgbouncer-setup.sh) the lock and the unlock can reach two different server
    # connections: the unlock then answers false, the lock stays with an idle pooled connection until the pooler closes it, and the next process to start blocks in its
    # own pg_advisory_lock. A transaction is pinned to one server connection from BEGIN to COMMIT, and pg_advisory_xact_lock goes with the transaction whether it commits
    # or rolls back, so there is no unlock to misroute. The cold-blob migrations below join this transaction (see _in_transaction).
    conn.execute("BEGIN")
    try:
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (_SCHEMA_DDL_LOCK_KEY,))
        _ensure_schema_ddl(conn)
        conn.execute("COMMIT")
    except BaseException:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    _SCHEMA_OK['pid'] = os.getpid()
    _SCHEMA_OK['gen'] = _DSN_GEN


def _ensure_schema_ddl(conn):
    conn.execute("""
        CREATE TABLE IF NOT EXISTS schema_meta (key TEXT PRIMARY KEY, value TEXT);
        """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS kv (
            path    TEXT PRIMARY KEY,
            doc     TEXT NOT NULL,
            updated DOUBLE PRECISION
        );""")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            id        TEXT PRIMARY KEY,
            doc       TEXT NOT NULL,
            last_seen BIGINT DEFAULT 0
        );""")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS entity (
            file TEXT NOT NULL,
            k    TEXT NOT NULL,
            doc  TEXT NOT NULL,
            PRIMARY KEY (file, k)
        );""")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS listrow (
            id   BIGSERIAL PRIMARY KEY,
            file TEXT NOT NULL,
            doc  TEXT NOT NULL
        );""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_listrow_file ON listrow(file, id);")
    conn.execute("""
        CREATE TABLE IF NOT EXISTS file_meta (
            file    TEXT PRIMARY KEY,
            updated DOUBLE PRECISION NOT NULL
        );""")
    # v3.14.0: append-only per-device metric time-series (see storage.py).
    conn.execute("""
        CREATE TABLE IF NOT EXISTS metric_samples (
            device TEXT NOT NULL,
            ts     BIGINT NOT NULL,
            cpu    REAL, mem REAL, swap REAL, disk REAL
        );""")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_metric_samples ON metric_samples(device, ts);")
    # v6.2.2: metric_prune deletes by BARE ts (`WHERE ts < x`) — the composite
    # (device, ts) index cannot serve that, so every retention sweep was a
    # full-table scan over the largest table in the store. IF NOT EXISTS makes
    # this a live, idempotent upgrade on existing installs.
    conn.execute("CREATE INDEX IF NOT EXISTS idx_metric_samples_ts ON metric_samples(ts);")
    # 8.0.2: the scheduler's leader lease (see lease()): one row per name, the node that holds it and when it lapses, on the database's own clock.
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scheduler_lease (
            name    TEXT PRIMARY KEY,
            holder  TEXT NOT NULL,
            expires DOUBLE PRECISION NOT NULL
        );""")
    # v5.0.0: one-time cold-blob -> entity reclassification (see storage.py). Runs
    # only when crossing from an older schema (db_ver < 2).
    try:
        _r = conn.execute(
            "SELECT value FROM schema_meta WHERE key='schema_version'").fetchone()
        _dbv = int(_r['value']) if _r and _r['value'] else None
    except Exception:
        _dbv = None
    if _dbv is None or _dbv < 2:
        _migrate_cold_to_entity_pg(conn, storage._COLD_TO_ENTITY_V3)
    if _dbv is None or _dbv < 3:
        _migrate_cold_to_entity_pg(conn, storage._COLD_TO_ENTITY_V4)
    if _dbv is None or _dbv < 4:
        _migrate_cold_to_entity_pg(conn, storage._COLD_TO_ENTITY_V5)
    if _dbv is None or _dbv < 5:
        _migrate_cold_to_wrapped_pg(conn, storage._COLD_TO_WRAPPED_V6)   # v5.8.0
    if _dbv is None or _dbv < 6:
        _migrate_cold_to_wrapped_pg(conn, storage._COLD_TO_WRAPPED_V7)   # v5.8.0
    if _dbv is None or _dbv < 7:
        _migrate_cold_to_entity_pg(conn, storage._COLD_TO_ENTITY_V6)     # v6.1.1
    if _dbv is None or _dbv < 8:
        _migrate_cold_to_entity_pg(conn, storage._COLD_TO_ENTITY_V7)     # v6.1.2
    if _dbv is None or _dbv < 9:
        _migrate_cold_to_entity_pg(conn, storage._COLD_TO_ENTITY_V8)     # v6.4.3
    if _dbv is None or _dbv < 10:
        _migrate_cold_to_entity_pg(conn, storage._COLD_TO_ENTITY_V9)     # v7.0.2
    conn.execute(
        "INSERT INTO schema_meta(key, value) VALUES('schema_version', %s) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (str(SCHEMA_VERSION),))


def _in_transaction(conn):
    """True when `conn` has a transaction open (psycopg's TransactionStatus.IDLE is 0). The migrations below own their transaction when there is none and join the open one
    with a savepoint when there is: _ensure_schema holds its advisory lock for the whole schema step, and a COMMIT of their own would end it in the middle."""
    try:
        return conn.info.transaction_status != 0
    except Exception:
        return False


def _tx_words(conn):
    """(begin, commit, rollback) for one file's migration: a transaction of its own, or a savepoint inside the one that is open."""
    if _in_transaction(conn):
        return 'SAVEPOINT rp_cold', 'RELEASE SAVEPOINT rp_cold', 'ROLLBACK TO SAVEPOINT rp_cold'
    return 'BEGIN', 'COMMIT', 'ROLLBACK'


def _migrate_cold_to_entity_pg(conn, files):
    """Postgres twin of storage._migrate_cold_to_entity. Each file is migrated
    under its OWN transaction (the connection runs autocommit), or under its own
    savepoint when the schema step has a transaction open (8.0.2, _tx_words).
    A file that fails rolls back wholly — its kv blob stays intact and load()'s
    kv-fallback keeps serving it, so data is never split or lost."""
    begin, commit, rollback = _tx_words(conn)
    for n in files:
        try:
            row = conn.execute('SELECT doc FROM kv WHERE path=%s', (n,)).fetchone()
            if row is None:
                continue
            blob = json.loads(row['doc'])
            if not isinstance(blob, dict):
                continue
            conn.execute(begin)
            try:
                for k, v in blob.items():
                    conn.execute(
                        'INSERT INTO entity(file, k, doc) VALUES(%s,%s,%s) '
                        'ON CONFLICT(file, k) DO UPDATE SET doc=excluded.doc',
                        (n, str(k), json.dumps(v, separators=(',', ':'), default=str)))
                conn.execute('DELETE FROM kv WHERE path=%s', (n,))
                conn.execute(commit)
            except Exception:
                try:
                    conn.execute(rollback)
                except Exception:
                    pass
        except Exception:
            pass


def _migrate_cold_to_wrapped_pg(conn, files):
    """v5.8.0 Postgres twin of storage._migrate_cold_to_wrapped: decompose a
    cold-blob kv row for a now-WRAPPED file into listrow + #meta rows. Own
    transaction per file (autocommit connection), or a savepoint inside the open
    one (8.0.2, _tx_words); a failure rolls back wholly and the kv blob stays
    intact for load()'s fallback."""
    begin, commit, rollback = _tx_words(conn)
    for n in files:
        try:
            row = conn.execute('SELECT doc FROM kv WHERE path=%s', (n,)).fetchone()
            if row is None:
                continue
            blob = json.loads(row['doc'])
            if not isinstance(blob, dict):
                continue
            conn.execute(begin)
            try:
                _save_wrapped(conn, n, blob)
                conn.execute('DELETE FROM kv WHERE path=%s', (n,))
                conn.execute(commit)
            except Exception:
                try:
                    conn.execute(rollback)
                except Exception:
                    pass
        except Exception:
            pass


# ── 8.0.2: a named lease, for the scheduler's leader election ─────────────────
# The scheduler held pg_try_advisory_lock on one connection for the life of the process. A session lock belongs to a SERVER connection, and through PgBouncer in
# transaction mode (the default of packaging/pgbouncer-setup.sh) a node's long-lived "connection" is not one: a second node could take the same lock on another server
# connection, so two schedulers each believed they were the leader. A lease is a row, taken and renewed with ONE statement, so it means the same through a pooler or
# without one. The clock is the database's own, so two nodes whose clocks differ agree on when a lease lapsed.

def lease(name, holder, ttl):
    """Take or renew the lease `name` for `holder` for `ttl` more seconds. True when `holder` holds it afterwards: it was free, it had lapsed, or `holder` held it
    already. False when another holder has it and it has not lapsed. One statement, so two nodes asking together get one True."""
    conn = _connect()
    row = conn.execute(
        "INSERT INTO scheduler_lease(name, holder, expires) VALUES (%s, %s, extract(epoch from now()) + %s) "
        "ON CONFLICT (name) DO UPDATE SET holder = excluded.holder, expires = excluded.expires "
        "WHERE scheduler_lease.holder = excluded.holder OR scheduler_lease.expires < extract(epoch from now()) "
        "RETURNING holder",
        (str(name), str(holder), max(1, int(ttl)))).fetchone()
    return bool(row) and row['holder'] == str(holder)


def release_lease(name, holder):
    """Give the lease back (it lapses at once) when `holder` holds it. Best effort; never raises."""
    try:
        _connect().execute("UPDATE scheduler_lease SET expires = 0 WHERE name = %s AND holder = %s", (str(name), str(holder)))
    except Exception:
        pass


# ── transaction helper (ownership by transaction_status) ──────────────────────

class _Tx:
    """BEGIN only if no transaction is open, so a save() called inside a
    LockedUpdate's BEGIN doesn't nest. autocommit=True means status is IDLE
    between our explicit blocks."""

    def __init__(self, conn):
        self.conn = conn
        self._owns = False

    def __enter__(self):
        from psycopg.pq import TransactionStatus
        if self.conn.info.transaction_status == TransactionStatus.IDLE:
            self.conn.execute('BEGIN')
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


# v6.1.2: non_blocking must still give a CONTENDED lock a short grace period,
# because that's what the other two backends do and callers are written against
# that contract: the JSON backend retries 20 × 5 ms (api.LOCK_NB_RETRIES) and
# SQLite sets `PRAGMA busy_timeout=100`. Postgres was the outlier — a bare
# pg_try_advisory_xact_lock gives up on the FIRST contended attempt with zero
# wait, so a write that both other backends complete raised LockBusyError here.
# That surfaced as `POST /api/cve/scan` → 500 in production and nowhere else:
# the detached cve_scan_runner writes cve_scan_status.json continuously, the
# handler's `save(..., non_blocking=True)` collided with it, and LockBusy
# propagated uncaught. Same budget as the others, so the three backends agree.
_NB_RETRIES = 20
_NB_SLEEP_S = 0.005


def _try_lock(conn, sql, name):
    """pg_try_advisory_xact_lock* with the same ~100 ms retry budget the JSON
    and SQLite backends give a contended non-blocking write."""
    for attempt in range(_NB_RETRIES):
        got = conn.execute(sql, (name,)).fetchone()
        # dict_row → {'pg_try_advisory_xact_lock': bool}
        if list(got.values())[0]:
            return
        if attempt < _NB_RETRIES - 1:
            time.sleep(_NB_SLEEP_S)
    raise LockBusyError(name)


def _acquire(conn, name, non_blocking, shared=False):
    """Take the per-file advisory lock inside the current transaction. In
    non_blocking mode, raise LockBusyError after a short retry budget rather
    than waiting indefinitely (see _try_lock for why the budget exists).

    shared=True takes a SHARED advisory lock: many shared holders coexist, but
    they mutually exclude with the EXCLUSIVE lock on the same key. Used so a
    per-device heartbeat write (DeviceTxn) can serialize against a whole-store
    DEVICES_FILE reconcile-save without blocking other heartbeats."""
    if shared:
        if non_blocking:
            _try_lock(conn, 'SELECT pg_try_advisory_xact_lock_shared(hashtext(%s))', name)
        else:
            conn.execute('SELECT pg_advisory_xact_lock_shared(hashtext(%s))', (name,))
        return
    if non_blocking:
        _try_lock(conn, 'SELECT pg_try_advisory_xact_lock(hashtext(%s))', name)
    else:
        conn.execute('SELECT pg_advisory_xact_lock(hashtext(%s))', (name,))


def _touch(conn, name):
    try:
        conn.execute(
            'INSERT INTO file_meta(file, updated) VALUES(%s,%s) '
            'ON CONFLICT(file) DO UPDATE SET updated=excluded.updated',
            (name, time.time()))
    except Exception:
        pass


def mtime(path):
    conn = _connect(_dir(path))
    row = conn.execute('SELECT updated FROM file_meta WHERE file=%s',
                       (_name(path),)).fetchone()
    return float(row['updated']) if row else 0.0


# ── load ───────────────────────────────────────────────────────────────────

def load(path):
    # Pure read → may use the read replica (when configured). The locked RMW
    # paths call _load_with_conn(primary_conn, …) directly so they never read a
    # lagging replica under a lock.
    return _load_with_conn(_read_conn(_dir(path)), path)


def _load_with_conn(conn, path):
    kind = _classify(path)
    if kind == 'devices':
        rows = conn.execute('SELECT id, doc FROM devices').fetchall()
        return {r['id']: json.loads(r['doc']) for r in rows}
    if kind == 'entity':
        n = _name(path)
        rows = conn.execute('SELECT k, doc FROM entity WHERE file=%s', (n,)).fetchall()
        if rows:
            return {r['k']: json.loads(r['doc']) for r in rows}
        # v5.0.0: kv-fallback for a freshly-promoted cold blob (see storage.py).
        cold = conn.execute('SELECT doc FROM kv WHERE path=%s', (n,)).fetchone()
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
        meta = conn.execute('SELECT doc FROM kv WHERE path=%s', (n + '#meta',)).fetchone()
        out = json.loads(meta['doc']) if meta else {}
        rows = conn.execute(
            'SELECT doc FROM listrow WHERE file=%s ORDER BY id', (n,)).fetchall()
        out[wrapkey] = [json.loads(r['doc']) for r in rows]
        return out
    n = _name(path)
    row = conn.execute('SELECT doc FROM kv WHERE path=%s', (n,)).fetchone()
    return json.loads(row['doc']) if row else {}


# ── save ───────────────────────────────────────────────────────────────────

def save(path, data, non_blocking=False, clamp_last_seen=True):
    conn = _connect(_dir(path))
    kind = _classify(path)
    name = _name(path)
    try:
        with _Tx(conn) as c:
            _acquire(c, name, non_blocking)
            if kind == 'devices':
                _save_devices(c, data, clamp_last_seen=clamp_last_seen)
            elif kind == 'entity':
                _save_entity(c, name, data)
            elif kind == 'wrapped':
                _save_wrapped(c, name, data)
            else:
                _save_cold(c, name, data)
            _touch(c, name)
    except LockBusyError:
        raise


def _save_cold(conn, name, data):
    conn.execute(
        'INSERT INTO kv(path, doc, updated) VALUES(%s,%s,%s) '
        'ON CONFLICT(path) DO UPDATE SET doc=excluded.doc, updated=excluded.updated',
        (name, _dumps(data), time.time()))


def _save_devices(conn, data, clamp_last_seen=True):
    if not isinstance(data, dict):
        raise ValueError('devices payload must be a dict')
    current = {r['id']: (r['doc'], r['last_seen'])
               for r in conn.execute('SELECT id, doc, last_seen FROM devices').fetchall()}
    incoming = set()
    for dev_id, dev in data.items():
        incoming.add(dev_id)
        doc = _dumps(dev)
        try:
            inc_ls = int((dev or {}).get('last_seen', 0) or 0)
        except (TypeError, ValueError, AttributeError):
            inc_ls = 0
        cur = current.get(dev_id)
        if cur is None:
            conn.execute('INSERT INTO devices(id, doc, last_seen) VALUES(%s,%s,%s)',
                         (dev_id, doc, inc_ls))
        else:
            cur_doc, cur_ls = cur
            new_ls = max(inc_ls, int(cur_ls or 0)) if clamp_last_seen else inc_ls
            if doc != cur_doc or new_ls != cur_ls:
                if new_ls != inc_ls:
                    dev = dict(dev)
                    dev['last_seen'] = new_ls
                    doc = _dumps(dev)
                conn.execute('UPDATE devices SET doc=%s, last_seen=%s WHERE id=%s',
                             (doc, new_ls, dev_id))
    stale = set(current) - incoming
    if stale:
        with conn.cursor() as cur:
            cur.executemany('DELETE FROM devices WHERE id=%s',
                            [(i,) for i in stale])


def _save_entity(conn, name, data):
    if not isinstance(data, dict):
        raise ValueError(f'{name} payload must be a dict')
    current = {r['k']: r['doc'] for r in conn.execute(
        'SELECT k, doc FROM entity WHERE file=%s', (name,)).fetchall()}
    incoming = set()
    for k, v in data.items():
        incoming.add(k)
        doc = _dumps(v)
        if current.get(k) != doc:
            conn.execute(
                'INSERT INTO entity(file, k, doc) VALUES(%s,%s,%s) '
                'ON CONFLICT(file, k) DO UPDATE SET doc=excluded.doc',
                (name, k, doc))
    stale = set(current) - incoming
    if stale:
        with conn.cursor() as cur:
            cur.executemany('DELETE FROM entity WHERE file=%s AND k=%s',
                            [(name, k) for k in stale])


def _save_wrapped(conn, name, data):
    wrapkey = WRAPPED_LIST_FILES[name]
    if not isinstance(data, dict):
        data = {}
    items = data.get(wrapkey) or []
    if not isinstance(items, list):
        items = []
    conn.execute('DELETE FROM listrow WHERE file=%s', (name,))
    if items:
        with conn.cursor() as cur:
            cur.executemany('INSERT INTO listrow(file, doc) VALUES(%s,%s)',
                            [(name, _dumps(it)) for it in items])
    meta = {k: v for k, v in data.items() if k != wrapkey}
    if meta:
        conn.execute(
            'INSERT INTO kv(path, doc, updated) VALUES(%s,%s,%s) '
            'ON CONFLICT(path) DO UPDATE SET doc=excluded.doc, updated=excluded.updated',
            (name + '#meta', _dumps(meta), time.time()))
    else:
        conn.execute('DELETE FROM kv WHERE path=%s', (name + '#meta',))


# ── locked read-modify-write ─────────────────────────────────────────────────

class LockBusyError(Exception):
    """Contended non-blocking write — api.py maps this to HTTP 202."""


class LockedUpdate:
    def __init__(self, path, non_blocking=False):
        self.path = path
        self.non_blocking = non_blocking
        self._data = None

    def __enter__(self):
        conn = self.conn = _connect(_dir(self.path))
        conn.execute('BEGIN')
        try:
            _acquire(conn, _name(self.path), self.non_blocking)
        except LockBusyError:
            try:
                conn.execute('ROLLBACK')
            except Exception:
                pass
            raise
        # v3.14.0: read on the PRIMARY conn inside the lock (never the replica),
        # so the read-modify-write can't be based on stale replica data.
        self._data = _load_with_conn(conn, self.path)
        return self._data

    def __exit__(self, exc_type, exc_val, exc_tb):
        conn = self.conn
        try:
            if exc_type is None and self._data is not None:
                save(self.path, self._data)   # joins this transaction (_Tx no-own)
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
    """Heartbeat fast path: atomic RMW of a SINGLE device row, O(1)."""

    def __init__(self, devices_path, dev_id, non_blocking=False):
        self.path = devices_path
        self.dev_id = dev_id
        self.non_blocking = non_blocking

    def __enter__(self):
        conn = self.conn = _connect(_dir(self.path))
        conn.execute('BEGIN')
        try:
            # Shared lock on the whole-store key first: heartbeats coexist with
            # each other (many shared holders) but serialize against a
            # whole-store _LockedUpdate(DEVICES_FILE) reconcile-save, which takes
            # the EXCLUSIVE lock on the same key. Without this the two paths used
            # different advisory keys and a concurrent whole-store save could
            # revert this device's freshly-written row (lost update).
            _acquire(conn, DEVICES_FILE_NAME, self.non_blocking, shared=True)
            _acquire(conn, DEVICES_FILE_NAME + '#' + self.dev_id, self.non_blocking)
        except LockBusyError:
            try:
                conn.execute('ROLLBACK')
            except Exception:
                pass
            raise
        row = conn.execute('SELECT doc, last_seen FROM devices WHERE id=%s',
                           (self.dev_id,)).fetchone()
        self._cur_ls = int(row['last_seen']) if row else 0
        self._orig = row['doc'] if row else None
        dev = json.loads(row['doc']) if row else None
        self._data = {self.dev_id: dev} if dev is not None else {}
        return self._data

    def __exit__(self, exc_type, exc_val, exc_tb):
        conn = self.conn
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
                # 8.0.2 (perf): a block that changed nothing writes nothing (see the SQLite DeviceTxn).
                if doc == self._orig and new_ls == self._cur_ls:
                    conn.execute('COMMIT')
                    return False
                conn.execute(
                    'INSERT INTO devices(id, doc, last_seen) VALUES(%s,%s,%s) '
                    'ON CONFLICT(id) DO UPDATE SET doc=excluded.doc, last_seen=excluded.last_seen',
                    (self.dev_id, doc, new_ls))
                _touch(conn, DEVICES_FILE_NAME)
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


# ── row-level fast helpers ───────────────────────────────────────────────────

def upsert_device(devices_path, dev_id, mutate):
    conn = _connect(_dir(devices_path))
    with _Tx(conn) as c:
        # See DeviceTxn: shared whole-store lock serializes this single-row
        # write against whole-store DEVICES_FILE reconcile-saves.
        _acquire(c, DEVICES_FILE_NAME, False, shared=True)
        _acquire(c, DEVICES_FILE_NAME + '#' + dev_id, False)
        row = c.execute('SELECT doc, last_seen FROM devices WHERE id=%s',
                       (dev_id,)).fetchone()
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
        c.execute(
            'INSERT INTO devices(id, doc, last_seen) VALUES(%s,%s,%s) '
            'ON CONFLICT(id) DO UPDATE SET doc=excluded.doc, last_seen=excluded.last_seen',
            (dev_id, _dumps(new), new_ls))
        _touch(c, DEVICES_FILE_NAME)
    return new


# ── v3.14.0: metric time-series (append-only) ────────────────────────────────

def metric_append(data_dir, device, ts, cpu, mem, swap, disk):
    conn = _connect(data_dir)
    with _Tx(conn) as c:
        c.execute(
            'INSERT INTO metric_samples(device, ts, cpu, mem, swap, disk) '
            'VALUES(%s,%s,%s,%s,%s,%s)', (device, int(ts), cpu, mem, swap, disk))


def metric_range(data_dir, device, since_ts, max_points=400):
    conn = _connect(data_dir)
    now = int(time.time())
    since = int(since_ts)
    width = max(1, (now - since) // max(1, int(max_points)))
    rows = conn.execute(
        'SELECT MIN(ts) AS ts, AVG(cpu) AS cpu, AVG(mem) AS mem, '
        '       AVG(swap) AS swap, AVG(disk) AS disk '
        'FROM metric_samples WHERE device=%s AND ts>=%s '
        'GROUP BY (ts - %s) / %s ORDER BY MIN(ts)',
        (device, since, since, width)).fetchall()
    out = []
    for r in rows:
        out.append({'ts': int(r['ts']),
                    'cpu':  round(float(r['cpu']), 2)  if r['cpu']  is not None else None,
                    'mem':  round(float(r['mem']), 2)  if r['mem']  is not None else None,
                    'swap': round(float(r['swap']), 2) if r['swap'] is not None else None,
                    'disk': round(float(r['disk']), 2) if r['disk'] is not None else None})
    return out


def metric_prune(data_dir, older_than_ts):
    conn = _connect(data_dir)
    with _Tx(conn) as c:
        cur = c.execute('DELETE FROM metric_samples WHERE ts < %s', (int(older_than_ts),))
        return cur.rowcount if cur.rowcount is not None else 0


def metric_has_any(data_dir, device):
    conn = _connect(data_dir)
    return conn.execute('SELECT 1 FROM metric_samples WHERE device=%s LIMIT 1',
                       (device,)).fetchone() is not None


# ─── v4.1.0: pgvector RAG chunk store ────────────────────────────────────────
# Optional, Postgres-only vector store for the AI retrieval index. Requires the
# `vector` extension (operator-confirmed available). Vectors are passed as a
# `'[..]'::vector` literal so we don't need the pgvector psycopg adapter — every
# row in one reindex uses the same embedding model (same dimension), and the
# query vector matches, so the `<=>` distance operator is well-defined. The
# embedding column is intentionally left dimensionless (no HNSW index) for a
# first cut: exact kNN is correct and fine to tens of thousands of chunks; an
# HNSW/IVF index can be added once a fixed embedding dimension is settled.

def _vec_literal(vec):
    """Render a float list as a pgvector text literal: '[1.0,2.0,...]'."""
    return '[' + ','.join(repr(float(x)) for x in vec) + ']'


def rag_init_schema(data_dir):
    """Ensure the pgvector extension + rag_chunks table exist. Idempotent.

    The `vector` extension is usually NOT creatable by an ordinary application
    role — `CREATE EXTENSION` needs a superuser (or, with a recent pgvector
    marked `trusted`, the database owner). So we don't hard-depend on creating
    it: if it's already installed (a DBA ran it once) we just proceed; if it's
    missing and we can't create it, we raise a clear, actionable error instead of
    leaking a raw "permission denied" — table/index DDL itself needs no special
    privilege. Run in autocommit so a failed CREATE EXTENSION doesn't poison the
    table-creation transaction below.
    """
    conn = _connect(data_dir)
    have = conn.execute(
        "SELECT 1 FROM pg_extension WHERE extname = 'vector'").fetchone()
    if not have:
        try:
            conn.execute('CREATE EXTENSION IF NOT EXISTS vector')
        except Exception as e:
            raise RuntimeError(
                "the pgvector 'vector' extension is not installed in this "
                "database and the application role cannot create it (it needs a "
                "Postgres superuser, or the database owner with pgvector >= 0.6). "
                "Ask a DBA to run once, in this database:  CREATE EXTENSION vector;"
            ) from e
    with _Tx(conn) as c:
        c.execute("""
            CREATE TABLE IF NOT EXISTS rag_chunks (
                id        TEXT PRIMARY KEY,
                source    TEXT,
                dtype     TEXT,
                device    TEXT,
                title     TEXT,
                body      TEXT,
                ts        BIGINT DEFAULT 0,
                embedding vector,
                tsv       tsvector
            )""")
        c.execute('CREATE INDEX IF NOT EXISTS idx_rag_chunks_tsv '
                  'ON rag_chunks USING GIN(tsv)')
        c.execute('CREATE INDEX IF NOT EXISTS idx_rag_chunks_device '
                  'ON rag_chunks(device)')


def rag_replace_all(data_dir, rows, built_at=0):
    """Replace the whole chunk store in one transaction (a full reindex).

    rows: list of {id, source, dtype, device, title, text, ts, embedding(list|None)}.
    The full-text vector is derived from `text` server-side; the embedding is
    stored when present (lexical/FTS rows have embedding NULL). Returns the count.

    Dedups by id (last wins): the JSON index dedups via its `_by_id` dict, and a
    long doc section split into several chunks can share one heading-path id —
    the PRIMARY KEY would otherwise reject the duplicate and abort the reindex.
    """
    seen = {}
    for r in rows:
        if r.get('id'):
            seen[r['id']] = r
    conn = _connect(data_dir)
    with _Tx(conn) as c:
        c.execute('TRUNCATE rag_chunks')
        for r in seen.values():
            emb = r.get('embedding')
            emb_lit = _vec_literal(emb) if emb else None
            body = r.get('text') or ''
            c.execute(
                'INSERT INTO rag_chunks'
                '(id, source, dtype, device, title, body, ts, embedding, tsv) '
                "VALUES(%s,%s,%s,%s,%s,%s,%s,%s::vector,to_tsvector('english',%s))",
                (r.get('id'), r.get('source'), r.get('dtype'), r.get('device'),
                 r.get('title'), body, int(r.get('ts') or 0), emb_lit, body))
        c.execute("INSERT INTO schema_meta(key, value) VALUES('rag_built_at', %s) "
                  "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                  (str(int(built_at)),))
    return len(seen)


def rag_search(data_dir, query_text, query_vec, k=6):
    """Top-k chunks for a query. Vector ANN (`<=>`) when an embedding is given;
    otherwise full-text ranking. Returns docs shaped like the JSON index
    (id, source, type, device, title, text, ts)."""
    conn = _connect(data_dir)
    k = max(1, min(50, int(k)))
    cols = 'id, source, dtype, device, title, body, ts'
    if query_vec:
        rows = conn.execute(
            f'SELECT {cols} FROM rag_chunks WHERE embedding IS NOT NULL '
            'ORDER BY embedding <=> %s::vector LIMIT %s',
            (_vec_literal(query_vec), k)).fetchall()
    else:
        rows = conn.execute(
            f"SELECT {cols} FROM rag_chunks "
            "WHERE tsv @@ plainto_tsquery('english', %s) "
            "ORDER BY ts_rank(tsv, plainto_tsquery('english', %s)) DESC LIMIT %s",
            (query_text or '', query_text or '', k)).fetchall()
    out = []
    for r in rows:
        out.append({'id': r['id'], 'source': r['source'], 'type': r['dtype'],
                    'device': r['device'], 'title': r['title'],
                    'text': r['body'], 'ts': int(r['ts'] or 0)})
    return out


def rag_devices(data_dir):
    """Distinct device ids present in the chunk store — for single-host focus
    detection on the Postgres retrieval path (mirrors the JSON index)."""
    conn = _connect(data_dir)
    rows = conn.execute(
        'SELECT DISTINCT device FROM rag_chunks WHERE device IS NOT NULL'
    ).fetchall()
    return [r['device'] for r in rows]


def rag_device_chunks(data_dir, devices, limit=16):
    """All chunks for the given device(s), newest first, capped at `limit`.
    Surfaces a named host's whole picture (summary + services + containers +
    cmdb + docs + runbook) when the query is about exactly one host."""
    if not devices:
        return []
    conn = _connect(data_dir)
    k = max(1, min(50, int(limit)))
    cols = 'id, source, dtype, device, title, body, ts'
    rows = conn.execute(
        f'SELECT {cols} FROM rag_chunks WHERE device = ANY(%s) '
        'ORDER BY ts DESC LIMIT %s', (list(devices), k)).fetchall()
    return [{'id': r['id'], 'source': r['source'], 'type': r['dtype'],
             'device': r['device'], 'title': r['title'],
             'text': r['body'], 'ts': int(r['ts'] or 0)} for r in rows]


def rag_count(data_dir):
    conn = _connect(data_dir)
    try:
        return int(conn.execute('SELECT COUNT(*) AS n FROM rag_chunks')
                   .fetchone()['n'])
    except Exception:
        return 0


def rag_built_at(data_dir):
    conn = _connect(data_dir)
    try:
        row = conn.execute("SELECT value FROM schema_meta WHERE key='rag_built_at'"
                           ).fetchone()
        return int(row['value']) if row else 0
    except Exception:
        return 0


def rag_clear(data_dir):
    """Drop the chunk store (used when switching the index backend away from PG)."""
    conn = _connect(data_dir)
    with _Tx(conn) as c:
        c.execute('DROP TABLE IF EXISTS rag_chunks')


def device_get(path, dev_id, default=None):
    """v4.3.0: single-row device read (read-only mirror of DeviceTxn). See the
    storage.py equivalent. Callers that mutate must still use DeviceTxn."""
    conn = _connect(_dir(path))
    row = conn.execute('SELECT doc FROM devices WHERE id=%s',
                       (dev_id,)).fetchone()
    return json.loads(row['doc']) if row else default


def device_ids(path):
    """8.0.2 (perf): the id of every host (a row of the `devices` table), without parsing a document. See the storage.py equivalent.

    A pure read, so it takes the read connection `load()` takes (the replica when one is configured)."""
    conn = _read_conn(_dir(path))
    return [r['id'] for r in conn.execute('SELECT id FROM devices').fetchall()]


def row_texts(path):
    """8.0.2 (perf): `(key, stored text)` of every row of the hosts store or of an entity store, with nothing parsed; None for a store that is kept another way. See the
    storage.py equivalent.

    A pure read, so it takes the read connection `load()` takes (the replica when one is configured)."""
    kind = _classify(path)
    conn = _read_conn(_dir(path))
    if kind == 'devices':
        return [(r['id'], r['doc']) for r in conn.execute('SELECT id, doc FROM devices').fetchall()]
    if kind == 'entity':
        return [(r['k'], r['doc']) for r in conn.execute('SELECT k, doc FROM entity WHERE file=%s', (_name(path),)).fetchall()]
    return None


def blob_text(path):
    """8.0.2 (perf): the stored text of a store that is kept as one document (a row of `kv`), or None when there is none. See `row_texts`."""
    if _classify(path) != 'cold':
        return None
    row = _read_conn(_dir(path)).execute('SELECT doc FROM kv WHERE path=%s', (_name(path),)).fetchone()
    return row['doc'] if row is not None else None


def entity_get(path, key, default=None):
    conn = _connect(_dir(path))
    name = _name(path)
    row = conn.execute('SELECT doc FROM entity WHERE file=%s AND k=%s',
                       (name, key)).fetchone()
    if row is not None:
        return json.loads(row['doc'])
    # v5.0.0: kv-fallback for one key of a freshly-promoted cold blob.
    cold = conn.execute('SELECT doc FROM kv WHERE path=%s', (name,)).fetchone()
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
    with _Tx(conn) as c:
        _acquire(c, name, False)
        c.execute(
            'INSERT INTO entity(file, k, doc) VALUES(%s,%s,%s) '
            'ON CONFLICT(file, k) DO UPDATE SET doc=excluded.doc',
            (name, key, _dumps(value)))
        _touch(c, name)


def entity_update(path, key, fn, non_blocking=False):
    """Read one entity row, hand it to `fn` and store what `fn` returns, in one transaction that holds the file's advisory lock, so that no other writer changes the row
    between the read and the write (api._entity_update_one). `fn(row)` gets the stored row, or None when there is none, and returns the row to store; returning None leaves
    the row as it is. It runs inside the lock: no database access, no notification. Returns whether a row was written. `non_blocking` raises LockBusyError when the lock is
    still held after the short retry budget."""
    conn = _connect(_dir(path))
    name = _name(path)
    with _Tx(conn) as c:
        _acquire(c, name, non_blocking)
        row = c.execute('SELECT doc FROM entity WHERE file=%s AND k=%s', (name, key)).fetchone()
        current = json.loads(row['doc']) if row is not None else None
        if row is None:
            cold = c.execute('SELECT doc FROM kv WHERE path=%s', (name,)).fetchone()  # a row still in the blob of a file that was promoted (see entity_get)
            if cold is not None:
                try:
                    blob = json.loads(cold['doc'])
                    current = blob.get(key) if isinstance(blob, dict) else None
                except Exception:
                    current = None
        new = fn(current)
        if new is None:
            return False
        c.execute(
            'INSERT INTO entity(file, k, doc) VALUES(%s,%s,%s) '
            'ON CONFLICT(file, k) DO UPDATE SET doc=excluded.doc',
            (name, key, _dumps(new)))
        _touch(c, name)
        return True


def list_append(path, entry, cap=None):
    return list_append_chained(path, lambda _prev: entry, cap=cap)


def list_append_chained(path, build_entry, cap=None):
    """Postgres twin of storage.list_append_chained: build the entry from the
    current tail atomically (tail read + insert in one transaction) so a
    hash-chained log stays consistent under concurrent writers. `build_entry`
    is pure (runs inside the row lock)."""
    conn = _connect(_dir(path))
    name = _name(path)
    overflow = []
    with _Tx(conn) as c:
        _acquire(c, name, False)
        last = c.execute(
            'SELECT doc FROM listrow WHERE file=%s ORDER BY id DESC LIMIT 1',
            (name,)).fetchone()
        prev = json.loads(last['doc']) if last else None
        entry = build_entry(prev)
        c.execute('INSERT INTO listrow(file, doc) VALUES(%s,%s)', (name, _dumps(entry)))
        if cap is not None:
            n = c.execute('SELECT COUNT(*) AS ct FROM listrow WHERE file=%s',
                         (name,)).fetchone()['ct']
            if n > cap:
                # NOTE: `doc` is a TEXT column, so the JSON operator needs an
                # explicit ::jsonb cast — Postgres has no `text ->> unknown`
                # and the statement fails to PARSE without it. Every other
                # JSON access in this module casts the same way. It shipped
                # uncast once (v6.4.2) and could not be caught locally,
                # because tests/test_pg.py skips without a live server.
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
                old = c.execute(
                    'SELECT id, doc FROM listrow WHERE file=%s '
                    "ORDER BY ((doc::jsonb->>'resolved_at') IS NULL), id "
                    'LIMIT %s',
                    (name, n - cap)).fetchall()
                overflow = [json.loads(r['doc']) for r in old]
                with c.cursor() as cur:
                    cur.executemany('DELETE FROM listrow WHERE id=%s',
                                    [(r['id'],) for r in old])
        _touch(c, name)
    return overflow



def list_coalesce_or_append(path, coalesce, build, cap=None):
    """Postgres twin of storage.list_coalesce_or_append (v6.1.2, perf #4).

    MUST behave identically to the SQLite version — a handler that works on two
    backends and breaks on the third is this codebase's recurring failure mode
    (see the non_blocking lock-parity bug). Same contract: one transaction, scan
    newest-first, first non-None `coalesce(doc)` UPDATEs that one row; otherwise
    `build(meta)` INSERTs (meta is the file's kv `<name>#meta` sibling dict and may
    be mutated in place). Both callbacks are pure. Returns (entry, coalesced,
    overflow).
    """
    conn = _connect(_dir(path))
    name = _name(path)
    metaname = name + '#meta'
    overflow = []
    with _Tx(conn) as c:
        _acquire(c, name, False)
        rows = c.execute(
            'SELECT id, doc FROM listrow WHERE file=%s ORDER BY id DESC',
            (name,)).fetchall()
        for r in rows:
            try:
                doc = json.loads(r['doc'])
            except (ValueError, TypeError):
                continue
            merged = coalesce(doc)
            if merged is not None:
                c.execute('UPDATE listrow SET doc=%s WHERE id=%s',
                          (_dumps(merged), r['id']))
                _touch(c, name)
                return merged, True, []
        mrow = c.execute('SELECT doc FROM kv WHERE path=%s', (metaname,)).fetchone()
        try:
            meta = json.loads(mrow['doc']) if mrow else {}
        except (ValueError, TypeError):
            meta = {}
        if not isinstance(meta, dict):
            meta = {}
        entry = build(meta)
        if entry is None:
            return None, False, []
        c.execute('INSERT INTO listrow(file, doc) VALUES(%s,%s)', (name, _dumps(entry)))
        c.execute(
            'INSERT INTO kv(path, doc, updated) VALUES(%s,%s,%s) '
            'ON CONFLICT(path) DO UPDATE SET doc=excluded.doc, updated=excluded.updated',
            (metaname, _dumps(meta), time.time()))
        if cap is not None:
            n = c.execute('SELECT COUNT(*) AS ct FROM listrow WHERE file=%s',
                          (name,)).fetchone()['ct']
            if n > cap:
                # NOTE: `doc` is a TEXT column, so the JSON operator needs an
                # explicit ::jsonb cast — Postgres has no `text ->> unknown`
                # and the statement fails to PARSE without it. Every other
                # JSON access in this module casts the same way. It shipped
                # uncast once (v6.4.2) and could not be caught locally,
                # because tests/test_pg.py skips without a live server.
                # v6.4.2: evict RESOLVED rows first — see the note in
                # storage.list_coalesce_or_append. Inert for list files with no
                # `resolved_at`, where every row sorts equal and the order is
                # `id`, exactly as before.
                old = c.execute(
                    'SELECT id, doc FROM listrow WHERE file=%s '
                    "ORDER BY ((doc::jsonb->>'resolved_at') IS NULL), id "
                    'LIMIT %s',
                    (name, n - cap)).fetchall()
                overflow = [json.loads(r['doc']) for r in old]
                with c.cursor() as cur:
                    cur.executemany('DELETE FROM listrow WHERE id=%s',
                                    [(r['id'],) for r in old])
        _touch(c, name)
    return entry, False, overflow


# ── presence / inventory / maintenance ───────────────────────────────────────

def exists(path):
    conn = _connect(_dir(path))
    kind = _classify(path)
    if kind == 'devices':
        return conn.execute('SELECT 1 FROM devices LIMIT 1').fetchone() is not None
    if kind == 'entity':
        return conn.execute('SELECT 1 FROM entity WHERE file=%s LIMIT 1',
                           (_name(path),)).fetchone() is not None
    if kind == 'wrapped':
        n = _name(path)
        if conn.execute('SELECT 1 FROM listrow WHERE file=%s LIMIT 1',
                       (n,)).fetchone() is not None:
            return True
        return conn.execute('SELECT 1 FROM kv WHERE path=%s',
                           (n + '#meta',)).fetchone() is not None
    return conn.execute('SELECT 1 FROM kv WHERE path=%s',
                       (_name(path),)).fetchone() is not None


def iter_files(data_dir=None):
    conn = _connect(data_dir)
    names = set()
    for r in conn.execute('SELECT path FROM kv').fetchall():
        p = r['path']
        names.add(p[:-len('#meta')] if p.endswith('#meta') else p)
    for r in conn.execute('SELECT DISTINCT file FROM entity').fetchall():
        names.add(r['file'])
    for r in conn.execute('SELECT DISTINCT file FROM listrow').fetchall():
        names.add(r['file'])
    if conn.execute('SELECT 1 FROM devices LIMIT 1').fetchone() is not None:
        names.add(DEVICES_FILE_NAME)
    names -= _NON_STATE
    return sorted(names)


def doc_size(path):
    conn = _connect(_dir(path))
    kind = _classify(path)
    if kind == 'devices':
        r = conn.execute('SELECT COALESCE(SUM(LENGTH(doc)),0) AS b FROM devices').fetchone()
        return int(r['b'])
    if kind == 'entity':
        r = conn.execute('SELECT COALESCE(SUM(LENGTH(doc)),0) AS b FROM entity WHERE file=%s',
                        (_name(path),)).fetchone()
        return int(r['b'])
    if kind == 'wrapped':
        r = conn.execute('SELECT COALESCE(SUM(LENGTH(doc)),0) AS b FROM listrow WHERE file=%s',
                        (_name(path),)).fetchone()
        return int(r['b'])
    r = conn.execute('SELECT LENGTH(doc) AS b FROM kv WHERE path=%s',
                    (_name(path),)).fetchone()
    return int(r['b']) if r else 0


def maintenance(data_dir=None, full=False):
    conn = _connect(data_dir)
    result = {'backend': 'postgres'}
    try:
        conn.execute('ANALYZE')
        result['analyze'] = True
    except Exception as e:
        result['analyze_error'] = str(e)
    if full:
        try:
            conn.execute('VACUUM')   # autocommit — must be outside a txn
            result['vacuum'] = True
        except Exception as e:
            result['vacuum_error'] = str(e)
    try:
        row = conn.execute("SELECT pg_database_size(current_database()) AS b").fetchone()
        result['db_bytes'] = int(row['b'])
    except Exception:
        result['db_bytes'] = None
    return result


def snapshot(dest, data_dir=None):
    """Logical export of all stored documents to a single JSON file (DR / backup
    artifact). Postgres has no single-file image like SQLite, so we dump the
    reconstructed logical view; restore by loading each file back."""
    from pathlib import Path
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    dump = {name: load(Path(data_dir or '.') / name) for name in iter_files(data_dir)}
    _write_json_atomic(dest, dump)
    return dest


# ── migration: JSON  <->  Postgres ───────────────────────────────────────────

def import_from_json(data_dir, log=lambda m: None):
    """Load every *.json on disk into Postgres (faithful timestamps)."""
    from pathlib import Path
    data_dir = Path(data_dir)
    names = json_inventory(data_dir)
    for name in names:
        save(data_dir / name, _read_json(data_dir / name), clamp_last_seen=False)
        log(f"  json -> postgres  {name}")
    return names




