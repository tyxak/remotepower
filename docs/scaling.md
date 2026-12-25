# Advanced: scaling RemotePower to a heavy fleet (1000+ agents)

> **ADVANCED — you do NOT need most of this for a normal install.** A single
> box already runs the full single-node stack by default —
> PostgreSQL, gunicorn/Flask, the out-of-band scheduler and a co-located
> scanner satellite, all provisioned automatically by
> [`install-server.sh`](install.md) / `docker compose up` with no flags — and
> comfortably runs a typical homelab / SMB fleet (up to a few hundred hosts).
> HA (read replicas/failover), relay satellites, multiple **app nodes** and
> load balancers below are the separate **heavy-fleet** track — ignore them
> unless you are at large scale.
>
> To see and control that single-node stack (app server, scheduler, scanner,
> push) on a box, use [`rp status` / `rp tui` / `rp doctor`](cli.md).

This guide is for **large fleets — roughly 1,000 agents and up**, where the
defaults start to strain. It explains *what actually limits scale*, then the
levers, in the order you should pull them.

> TL;DR for 1000+: **(1) move the storage backend to PostgreSQL, (2) raise the
> agent poll interval, (3) tune the gunicorn worker/thread pool, and only then
> (4) go horizontal behind a load balancer.** Most fleets never need step 4.

---

## How RemotePower is deployed (why scale behaves the way it does)

```
agents ──HTTPS──> nginx ──proxy_pass──> gunicorn (threaded workers) ──> wsgi.py (Flask) ──> api.py
                    │                                                                          │
                    └─ serves static assets directly                    reads/writes the storage backend
```

Two facts drive everything below:

1. **The app is a persistent gunicorn/Flask server** (the only server).
   Request state (context, output buffer, DB
   connections) is thread-local, so a worker serves requests concurrently on
   threads with no per-request fork/startup cost — which is *great* for
   horizontal scaling (any node can serve any request) and means **throughput
   is bounded by `--workers` × `--threads`, not process spawn cost.**
2. **All shared state lives in the storage backend.** **PostgreSQL is the
   single-node default.** With the flat-JSON backend
   (`--no-postgres`) that's files guarded by per-file locks — fine at small
   scale, a contention point under concurrent writes. The backend is pluggable
   (`json` → `sqlite` → `postgres`); **Postgres is what makes concurrent writes
   and multiple app nodes possible.**

### The arithmetic

Heartbeat load is simply:

```
requests/sec ≈ number_of_agents ÷ poll_interval_seconds
```

- 1,000 agents @ 60 s default ≈ **17 req/s** of heartbeats (plus UI + sweeps).
- 1,000 agents @ 300 s ≈ **3.3 req/s**.
- 5,000 agents @ 300 s ≈ **17 req/s**.

Each heartbeat is a short read-modify-write. The work is small; the limit is
*concurrency* (gunicorn `--workers` × `--threads`) and *write contention*
(storage backend).

---

## How do I know what's actually serving? (verify, don't guess)

Open **Server Status** in the app (the sidebar item that watches RemotePower
itself) → the **Health** tab → the **“Serving & runtime”** card, under the control-plane
readiness card. It shows, live from the process handling your request:

| Row | What it tells you |
|-----|-------------------|
| **Storage backend** | `PostgreSQL` / `SQLite` / `JSON files` — the active `RP_STORAGE_BACKEND`. |
| **Request tier** | `WSGI · gunicorn + Flask` (the only server) — how requests are executed. |
| **Out-of-band scheduler** | `Running` (with a live heartbeat age), `Configured — no heartbeat` (flag set but the process is dead — fix it), or `Off`. |
| **Per-request maintenance** | Whether the maintenance sweeps (82) run *inside each request* (`Runs in each request`) or are *offloaded to the scheduler* (`Offloaded to scheduler`). |

A green check means the lever below is engaged. This is the fastest way to
confirm a change actually took effect after you edit `api.env` and restart.

> **Gotcha when verifying from the shell:** `systemctl show -p Environment <unit>`
> only prints *inline* `Environment=` lines — it does **not** show variables loaded
> from `EnvironmentFile=/etc/remotepower/api.env`. To see what a running worker
> actually has, read its process environment:
> `sudo cat /proc/$(pgrep -f 'gunicorn.*wsgi:application'|tail -1)/environ | tr '\0' '\n' | grep RP_`.
> The Serving panel reads the same live process state, so it's the reliable check.

---

## Step 1 — Move the storage backend to PostgreSQL  ⭐ do this first

JSON file locks serialize writes; at 1000 agents the heartbeat writes start
queueing (you'll see `HTTP 202 busy` retries). SQLite (WAL) is better for a
single node, but **PostgreSQL is the backend built for this** — concurrent
writers via `pg_advisory_xact_lock`, real transactions, and it's the *only*
backend that can be shared across multiple app nodes (Step 4).

1. Stand up Postgres 14+ and a database/user for RemotePower —
   **`packaging/postgres-setup.sh`** does this (creates the role + DB, can
   `--install` Postgres, `--write-marker` the storage config, and prints the DSN).
2. Point RemotePower at it with **one** of:
   - the marker file `DATA_DIR/storage_backend.json`:
     ```json
     { "backend": "postgres", "dsn": "postgresql://rp:***@db-host:5432/remotepower" }
     ```
   - or the env vars `RP_STORAGE_BACKEND=postgres` and `RP_PG_DSN=postgresql://…`
     (env wins over the marker; useful for the migration CLI / per-node config).
3. **Migrate existing data** with `tools/migrate_storage.py --to postgres --dsn
   'postgresql://…'` (stop the app first), or the in-app
   *Settings → Advanced → Storage backend → Migrate*, which copies every store
   into Postgres and verifies before flipping the marker. The migration is
   online-safe and reversible (keep the JSON/SQLite files until you're happy) —
   the old backend stays active and writable for the whole copy, and up to 3
   automatic catch-up passes re-copy any file a live heartbeat wrote during
   the migration before the marker flips.

> Sizing: the hot tables are `devices`, `entity`, `kv`, `listrow`, `file_meta`,
> and the metric time-series `metric_samples`. For 1000 agents this is small
> (single-digit GB with sane retention — see Step 6). A modest managed Postgres
> instance is plenty; co-locating it on the app node is fine until you go
> multi-node.

SQLite (`backend: sqlite`) is a reasonable middle step for a single node that's
outgrown JSON but isn't ready for Postgres — it gets WAL + diff-saves + a
single-row heartbeat path. It **cannot** be shared across nodes, so it's a
dead end for Step 4.

---

## Step 2 — Raise the agent poll interval

The single cheapest lever. The server pushes `poll_interval` to agents in the
heartbeat response, so you change it centrally and the agent adopts it on its next
report (10 to 3,600 seconds):

- **Settings → General → Default poll interval** (`default_poll_interval`) is the
  interval a host gets **when it enrols**. Hosts that already exist keep theirs.
- For a fleet that already exists, select the hosts on the Hosts page and use
  **Bulk actions → Edit attributes** (poll interval), apply a **host profile**
  (up to 500 hosts at a time, see [sites.md](sites.md)), or change one host in its
  drawer.
- For 1000+ agents, **120–300 s** is usually the sweet spot — it cuts heartbeat
  req/s by 2–5× with no loss of useful signal.
- A host is shown offline after **5 missed polls** (**Settings → Alert parameters →
  Reachability → Offline after N missed polls**), or after the **Online TTL**
  (**Settings → General**, 300 seconds by default) if that is longer, plus 10 seconds.
  A longer interval therefore lengthens the offline threshold by itself, and you
  only need to raise the Online TTL if you want a higher floor.

Sysinfo, package lists, drift, and logs are already sent on *slower* multiples
of the poll (every N polls), so raising the base interval thins everything
proportionally.

---

## Step 3 — Tune the gunicorn worker pool

Throughput is `--workers` (processes) × `--threads` (per process) — both set
in `server/conf/remotepower-wsgi.service`'s `ExecStart` (`install-server.sh`
installs it by default; a fresh install ships `--workers 4 --threads 8`).
Request state (context, output buffer, DB connections) is thread-local, so a
worker serves requests concurrently on threads with no fork and no
per-request startup cost. Thread-safety is covered by targeted concurrency
tests on both the SQLite and Postgres backends (no load-cache, correlation-id
or response-body bleed across threads) — those are correctness tests, not a
load benchmark; see the note on the arithmetic above.

- **Workers** ≈ CPU cores (each is a real process — more than that just adds
  memory/context-switch overhead without more throughput on a CPU-bound host).
- **Threads** — the work is I/O-bound on the DB, so oversubscribe here: 8–16
  threads per worker is a good starting point.
- **Memory** — each worker keeps the rows of the hosts and of the other stores that did not change since
  its last read, so a page does not parse them again. The allowance is `RP_ROW_CACHE_MB` (64 MB of stored
  text by default, which takes about six times that in memory). With 800 hosts, everything a page reads
  comes to about 48 MB, of which the package lists are 11 MB. A store is only kept when it is smaller than a
  quarter of the allowance, so raise it for a larger fleet or for large package lists; lower it, or set `0`,
  when the server has little memory (SQLite and PostgreSQL only; see [environment-variables.md](environment-variables.md)).
- **Garbage collection** — the app and the scheduler run Python's collector every 20000 new objects, not
  every 2000, so it does not walk the kept rows over and over: at 800 hosts that is about a quarter less
  CPU for the heaviest pages, with the same memory. `RP_GC_THRESHOLD` sets it (`off` keeps the interpreter's own).
- Edit the unit, then `systemctl daemon-reload && systemctl restart remotepower-wsgi`.
- Keep `proxy_read_timeout 130s` (already set in the shipped nginx snippet)
  for the slow AI / scan endpoints and the `/api/exec/wait` long-poll; those
  are rare — heartbeats return in milliseconds.

Rule of thumb: enough `workers × threads` that steady-state heartbeat req/s
(Step 1 arithmetic) uses well under half the pool, leaving headroom for UI +
bursts. See [wsgi.md](wsgi.md) for the full worker-model writeup.

### The out-of-band maintenance scheduler (default on)

RemotePower runs 82 maintenance sweeps (the `run_*_if_due` family and its
siblings). Left in-process they'd
**piggy-back on request traffic** — convenient on a single node, but it means
(a) no traffic ⇒ no maintenance, (b) every request makes dozens of "is it due?" DB
round-trips, and (c) N horizontal nodes all race the same sweep. The default
`remotepower-scheduler.service` runs the cadence from one dedicated process:

```bash
cp server/conf/remotepower-scheduler.service /etc/systemd/system/
printf 'RP_EXTERNAL_SCHEDULER=1\n' >> /etc/remotepower/api.env   # on the app server
systemctl daemon-reload && systemctl enable --now remotepower-scheduler
systemctl restart remotepower-wsgi
```

A host file-lock plus (on Postgres) a lease row in the database (renewed every tick, so it lapses about three ticks after a leader stops) make it **leader-elected**:
run one scheduler per node and exactly one — the elected leader — executes the
sweeps, so it is HA-safe across the load-balanced topology in Step 4 (the Postgres lock is a
session-level lock: see the PgBouncer note in Step 5b). With tenant isolation on, the sweeps that wait on your hosts
(reachability, SNMP, port history, network configuration backups and the RouterOS update check) run one lane for each tenant, so a slow
host delays only its own tenant's next round. Measured
**roughly an order of magnitude lower request latency** on a networked Postgres backend (a single staging observation, not a benchmark — see wsgi.md; the request path
no longer makes the per-request due-checks). Roll back by disabling the unit,
removing `RP_EXTERNAL_SCHEDULER` from `api.env`, and restarting the worker — the
request path resumes the cadence.

**Verify it took:** the flag must be set on the **app-server tier** (worker), not
just the scheduler — that's what makes the request path *skip* the cadence. After
restarting, open **Server Status → Serving & runtime**: the scheduler row should
read *Running* with a recent heartbeat, and *Per-request maintenance* should read
*Offloaded to scheduler*. If the scheduler row says *Configured — no heartbeat*,
the `remotepower-scheduler` process isn't running; if *Per-request maintenance*
still says *Runs in each request*, the flag didn't reach the worker (check
`api.env` and that you restarted `remotepower-wsgi`).

---

## Step 4 — Go horizontal (load balancer + shared Postgres)

Only needed past the point a single beefy node can serve (many thousands of
agents, or for redundancy). Because the app server holds no cross-request
state (per-request context is thread-local, never shared), this is
straightforward **once you're on Postgres**:

```
agents / UI ──> Load Balancer (TLS) ──> app node 1 ─┐
                                       ──> app node 2 ─┼──> one PostgreSQL
                                       ──> app node N ─┘
```

- Each app node is an identical nginx + gunicorn + RemotePower install,
  **all pointed at the same Postgres DSN** (`RP_PG_DSN` per node, or the storage
  marker). No node holds *database* state.
- **No session stickiness required** — sessions are token-based, validated
  against the shared DB. Round-robin is fine.
- Health check the LB against **`GET /api/health`** (cheap, no auth).
- Terminate TLS at the LB or pass through; agents only need a stable hostname.
- **Make sure the app sees the real client IP**, or the **audit log, IP
  allowlist, and brute-force detection** all see the LB. RemotePower takes the
  *last* address in `X-Forwarded-For` (the hop the proxy next to it appended) when
  the request comes from the local machine or when `trust_proxy` is on.
  - If the LB talks to gunicorn directly, set `trust_proxy` to `true` with
    `POST /api/config` (there is no Settings control for it, and under
    multi-tenancy only the platform operator can). Only do that when a trusted
    proxy fronts *every* request; it is off by default so a single-node install
    can't be spoofed.
  - If each node has its own nginx, as in the diagram above, that nginx appends the
    *balancer's* address last, so RemotePower sees the balancer whether or not
    `trust_proxy` is on. Have nginx replace the peer address with the client's
    first, for example with `set_real_ip_from <LB address>;` and
    `real_ip_header X-Forwarded-For;` (the nginx realip module). Then the
    headers nginx passes on carry the client.
  - The HAProxy example adds `X-Forwarded-For` for you.
- The per-request background sweeps (SNMP poll, image scan, KEV/EPSS refresh,
  scheduled backup) are **cheap-when-not-due and idempotent** — they self-gate
  on a timestamp in the shared config, so running them across N nodes doesn't
  double-fire.
- **Load-balancer config:** a ready HAProxy example (TLS, round-robin,
  `/api/health` check) is in **`packaging/loadbalancer-haproxy.cfg.example`**;
  an nginx `upstream` equivalent is in the comments there.

> ### One important caveat: shared file storage
>
> The Postgres backend holds the *logical* stores (hosts, config, sessions,
> metrics, alerts, …) — those are node-agnostic. But `DATA_DIR` **also** holds a
> few **file artifacts that are NOT in the database** and would otherwise differ
> per node:
>
> - `avatars/` — user profile pictures
> - `scap_reports/` — full OpenSCAP HTML reports per host
> - `host_config_current/` — host-config snapshots
> - `mitigate_logs/` (and similar per-scope command/script output logs)
> - `file_archives/` — folder downloads from the File manager while they wait to be fetched
> - `iac_runs/` — the working folders and **Terraform state** of Provisioning
>   blueprints you run on the server (a run on one node and a destroy on another
>   would not find the state)
>
> …plus the **served agent files** at `/var/www/remotepower/agent/`
> (`remotepower-agent`, the Windows and macOS agent scripts, their `.asc` signatures,
> and any beta binary).
>
> For a multi-node deployment:
> 1. **Put `DATA_DIR` on shared storage** (NFS / EFS / a clustered FS) mounted
>    identically on every app node — simplest and covers all of the above. (The
>    DB stores are in Postgres regardless; the shared mount is only carrying
>    these file artifacts + the storage marker.)
> 2. **Deploy the agent binary to every node** (it ships with the code, so your
>    normal "deploy code to all nodes" step already handles it — just don't
>    forget the `agent/` dir).
>
> Skip the shared mount and the *core* product still works perfectly across
> nodes — but those specific features (seeing an avatar, downloading a SCAP
> report, reading a mitigation log) only succeed when the LB happens to route
> you to the node that wrote the file. Shared storage removes that surprise.

### Database HA — automatic failover + read replicas

RemotePower has built-in support for a highly-available Postgres:

- **Automatic failover (multi-host DSN).** Point the DSN at every Postgres node:
  ```
  postgresql://rp:pw@pg-primary,pg-standby:5432/remotepower
  ```
  RemotePower adds `target_session_attrs=read-write` automatically, so libpq
  always connects to the **writable primary** and skips standbys. When the
  primary fails and a standby is promoted, the next request reconnects to the
  new primary — connects are retried across a short promotion window so the blip
  doesn't surface as an error. Works with managed failover, Patroni, repmgr,
  pgpool, etc. (RemotePower just needs a host list that includes whoever is
  primary). For a plain streaming-replication pair, the helper scripts set it
  up: **`packaging/postgres-ha-primary.sh`** (on the primary) then
  **`packaging/postgres-ha-standby.sh`** (on each standby).
- **Read replicas (optional, off by default).** Set a separate read DSN —
  `RP_PG_READ_DSN` (env, per node) or `dsn_read` in the storage marker — and
  **pure reads (`load()`) are served from the replica**, while every write and
  every locked read-modify-write stays on the primary. This offloads the
  read-heavy UI / reporting traffic from the primary. Reads from a replica can
  be slightly stale (replication lag); RemotePower keeps all read-modify-write
  on the primary so lag can never cause a lost update. Leave it unset and reads
  use the primary, unchanged.

Current HA status (primary hosts, whether a replica is configured — never
credentials) is shown on *Settings → Advanced → Storage backend* and in
`GET /api/storage-backend/status` (`pg_ha`).

---

## Step 5 — Relay satellites (segmented / remote networks)

If agents live in networks that can't all reach the central server directly,
**relay satellites** (Settings → Integrations → Relay satellites) let agents report to a nearby
satellite that forwards (authenticated) the requests an agent makes to the server. This fans-in
connections and avoids opening the central server to every segment. Useful
for multi-site fleets regardless of raw scale. See [satellites.md](satellites.md).

---

## Step 5b — Connection pooling (PgBouncer), optional

Each gunicorn thread caches and reuses ONE Postgres connection across requests
(thread-local, reconnects only if broken) — so live connections per node are
bounded by `--workers × --threads`, not one per request. At many app nodes (or
a large worker/thread count), that fixed pool can still add up to more
connections than Postgres's `max_connections` comfortably serves. **PgBouncer**
in front of Postgres pools and reuses server connections, so many app-side
connections map onto a small, stable set of real Postgres sessions.

- **`packaging/pgbouncer-setup.sh`** installs + configures it (per app node on
  `127.0.0.1:6432`, or a central pooler). Then point RemotePower's DSN at
  PgBouncer instead of Postgres directly.
- **Transaction pooling is safe here.** RemotePower's Postgres driver disables
  server-side prepared statements (`prepare_threshold=None`). The schema check
  at start-up takes a transaction-scoped advisory lock (`pg_advisory_xact_lock`)
  inside one transaction, and the scheduler elects its leader node with a lease
  row, not a session lock, so nothing depends on a connection staying the same
  server connection. All of it works with PgBouncer's transaction-pooling mode.
- For HA, set PgBouncer's upstream `host=pg-primary,pg-standby` so the pooler
  follows a failover (or keep RemotePower's own multi-host DSN and point it at a
  per-node PgBouncer — either layering works).

Reach for this once you're running enough app nodes (Step 4) that their
combined connection counts approach Postgres's limit — a single node rarely
needs it given the per-thread connection reuse above.

## Transport encryption (who's encrypted, who isn't)

By default the **agent/UI → edge** hop is HTTPS (nginx/LB TLS). The *internal*
hops are only encrypted if you configure them — plan for this on a multi-node
or multi-host deployment:

| Hop | Encrypted by default? | How to secure |
|-----|-----------------------|---------------|
| agent / browser → LB (or single nginx) | **Yes** (TLS) | your cert; HSTS is set |
| LB → app node | **No** (the examples forward to nginx `:80`) | run the app nodes' nginx with TLS and point the LB at `:443`, **or** keep this hop on a trusted private network/VPC |
| app node → PostgreSQL | **No** unless you ask | add `?sslmode=require` (or `verify-full` with a CA) to the DSN; set Postgres `ssl=on` |
| app node → PgBouncer | local socket / loopback by default | keep PgBouncer on `127.0.0.1` (no network exposure), or require TLS if central |
| PgBouncer → PostgreSQL | `prefer` in the setup script: encrypted only if the server offers it | set `sslmode` in the pgbouncer `[databases]` line to `require` or `verify-full` (the setup script takes `PG_SSLMODE`) |
| primary ↔ standby replication | **No** unless you ask | `sslmode=require` in the standby's `primary_conninfo` + Postgres `ssl=on` |

Rule of thumb: terminate client TLS at the edge, and either **put every internal
hop on TLS** or **confine them to a trusted private network** — don't send the
Postgres password or replication stream in clear over an untrusted link. None of
these internal hops carry agent credentials in the clear regardless (those are
bearer tokens over the already-TLS edge), but the DB password and your fleet
data do traverse the app→DB hop, so encrypt it off-LAN.

## Step 6 — Data retention & DB maintenance

At 1000+ agents the time-series and logs are what grow. Keep them bounded:

- **Metric retention** — `metric_samples_retention_days` (Settings → Advanced → Data
  retention & maintenance) controls how far back trend history is kept; the pruner trims
  older samples. 30–90 days is typical. The JSON backend keeps only about a day of
  samples whatever you set.
- **Other retention** — fleet events, alerts, audit log, webhook log all have
  retention/caps in the same framework. Every store, its cap and its default is in
  [data-retention.md](data-retention.md).
- **`POST /api/db-maintenance`** (Settings → Advanced → **Run maintenance now**)
  purges records older than your retention limits and, on SQLite, runs `VACUUM`, a WAL
  checkpoint and an integrity check. Only administrators can run it. The purge also runs once a
  day on its own. On SQLite the log file is also checkpointed every hour, and a `VACUUM` with an
  integrity check runs every week.
- Agent log rotation is on by the agent side; server-side rolling buffers are
  capped.

---

## Multi-tenancy — one instance, several customers

Not a scaling lever, but the other reason people end up on this page: an MSP
running one RemotePower for several customers. **Settings → Security →
Multi-tenancy** points here, so the full workflow lives here.

Tenancy is **off by default** and every helper below is a no-op while it is
off — a single-organisation install behaves exactly as if none of this
existed. Turning it on is fully reversible.

### The model

- A **tenant** is a registry entry (`tenants.json`) with an id, a name and a
  status. There is always a built-in tenant called `default`.
- A **host** belongs to a tenant via its `tenant` field. Missing = `default`.
- A **user** belongs to a tenant via `tenant_id` on the user record. Missing =
  `default`.
- An **API key** stores the tenant of whoever created it, so a key never
  resolves through the free-text `user` field on the key record.
- A **platform superadmin** is an `admin` **in the `default` tenant**. They see
  and manage everything, including the tenant registry. A tenant's own admin is
  an `admin` whose `tenant_id` is that tenant — full admin *inside* their
  tenant, nothing outside it.

When enforcement is on, a host belonging to another tenant is invisible: it
is filtered out of every fleet list and aggregate, and addressing it by id
returns **404**, never 403 (a 403 would confirm the id exists).

Limit: **200 tenants** per instance, and the built-in `default` tenant counts as one of them.

### Which tenant a new account lands in

**Every account-creation path stamps a tenant**. `POST /api/users`
and Admin → Users stamp the **creator's** tenant; SSO/SAML/SCIM/LDAP JIT
provisioning stamps `sso_default_tenant` (see [sso.md](sso.md)). An administrator makes at most 1,000 accounts by hand for an organisation: the next answers 400, and a tenant that fills its own
limit does not take the operator's.

This matters because an account with no `tenant_id` falls back to `default`, and
an account with `role=admin` in the `default` tenant *is* a platform superadmin.
So a new account is stamped with a tenant: a superadmin's new accounts land in
`default`, a tenant admin's land in that admin's tenant, and a tenant admin cannot
read, promote or delete accounts outside it.

You still need an explicit assignment to place an account in a tenant that is
**not** the creator's — a superadmin onboarding a customer's operator:

```bash
# 1. create the operator (Admin → Users, or the API). Created by a
#    superadmin, this account lands in `default` — i.e. it IS a superadmin
#    until step 2 runs. Creating an administrator asks for a fresh step-up.
curl -sS -X POST https://rp.example.com/api/users \
  -H "X-Token: $SUPERADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"username":"acme-admin","password":"…","role":"admin"}'

# 2. put them in their tenant
curl -sS -X POST https://rp.example.com/api/tenants/tn_XXXXXXXX/users \
  -H "X-Token: $SUPERADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"username":"acme-admin"}'
```

To audit an existing install, `GET /api/tenants` reports a `user_count` per
tenant — if `default` holds more accounts than your own platform staff, some of
them are unintentional superadmins.

### Onboarding a tenant, end to end

Tenant creation, renaming, suspension, deletion and user assignment are in
**Settings → Security → Tenants** (visible to platform superadmins only). The
same operations are available over the API, shown below, which is what you want
for scripted onboarding. All of them require a platform superadmin except tenant
branding (see below); assigning a **host** to a tenant is done on the host
itself.

**1. Create the tenant.**

```bash
curl -sS -X POST https://rp.example.com/api/tenants \
  -H "X-Token: $SUPERADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"Acme Ltd"}'
# → {"ok":true,"id":"tn_8kQ2v1Ab","name":"Acme Ltd"}
```

The id is generated (`tn_` + random) — you cannot choose it. Names must be
unique (case-insensitively); a duplicate returns 409.

**2. Assign the tenant's users.**

```bash
curl -sS -X POST https://rp.example.com/api/tenants/tn_8kQ2v1Ab/users \
  -H "X-Token: $SUPERADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"username":"acme-admin"}'
```

A new account takes its creator's tenant, so this is how you place an account in a
different tenant, and how you move one. Re-running it with another tenant moves the user.
Both this and creating an administrator account ask for a fresh **step-up**: confirm your
password or a code with `POST /api/auth/step-up` first, and the confirmation counts for 10
minutes. An API key cannot step up and gets 403, so script this with a signed-in session.

**3. Assign the tenant's hosts.** A host's tenant is set through the normal
host-save endpoint; the `tenant` field is accepted **only from a superadmin**,
and only for a tenant that exists (it is silently ignored otherwise).

```bash
curl -sS -X POST https://rp.example.com/api/devices/web01 \
  -H "X-Token: $SUPERADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"tenant":"tn_8kQ2v1Ab"}'
```

Do this **before** enabling enforcement, or the tenant's admins will see an
empty fleet. Newly enrolled hosts carry no tenant and land in `default` —
assign them as part of onboarding.

**4. Optional: per-tenant branding.** Instance branding is instance-wide; the
tenant name and accent colour shown to that tenant's users after login can be
overridden. This is the one tenancy endpoint a tenant's **own admin** may call
(for their own tenant only) — it is a self-service white-label knob, not a
platform-operator concern.

In the page, a platform superadmin clicks **Branding** on the tenant's row in
**Settings → Security → Tenants**. A tenant's own admin finds **Your tenant's
branding** under the installation's Branding in **Settings → Advanced**. Both open
one dialog with the name and the accent. For a script, the same thing over the API:

```bash
curl -sS -X PUT https://rp.example.com/api/tenants/tn_8kQ2v1Ab/branding \
  -H "X-Token: $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"Acme Ops","accent":"blue"}'
```

`accent` must be one of `blue`, `emerald`, `violet`, `amber`, `rose`, `cyan`
(anything else clears it); `name` is capped at 40 characters. An unset value
falls back to the instance-wide brand. The **login page is
pre-authentication**, so it always shows the instance brand — there is no
tenant to resolve until the user has signed in.

**5. Turn enforcement on.** Settings → Security → Multi-tenancy → *Enforce
tenant isolation* (`tenancy_enforced`). On Postgres you can additionally enable
*Also enforce at the database* (`tenancy_rls`), which adds row-level security
beneath the application filter as defence in depth. The app-layer filter stays
the primary, always-on-when-enforced boundary; RLS is the second layer, not a
replacement.

**6. Check what is actually isolated.** The **Isolation coverage** section next to it renders
`GET /api/tenancy/readiness`, which reports per store whether it is isolated and
at which layer. Read it before you promise a customer isolation — the honest
summary is:

| Store | Isolated when enforced? |
|---|---|
| Hosts, and everything keyed by a host id (metrics, history, alerts, entity records) | **Yes** — app layer, plus the database when RLS is on |
| CMDB assets & credentials | **Yes** — app layer; each record is keyed by a host id and inherits its tenant |
| Enrolment PINs & tokens | **Yes** — a PIN or token carries the tenant of the admin who made it, and the host it enrols joins that tenant |
| Inbound webhook & ingest tokens | **Yes** — a token pinned to a host belongs to that host's tenant; unpinned tokens are the platform operator's |
| Instance settings & infrastructure | **Platform operator only** — settings, config revisions, the AI provider, release signing, metrics push, GitOps, scheduled reports, the KMIP server, relay satellites, WireGuard access, scanner targets and the CMDB vault passphrase |
| Shared libraries (command library, playbooks, blueprints, app catalogue, knowledge base) | Readable by every tenant (a knowledge base article lists only the hosts the reader can see); **changed only by the platform operator**, because other tenants run them |
| Tickets | **Yes** — app layer; a ticket belongs to the tenant of the host it is about, or of the account that opened it when it names no host. Hours logged on a ticket are the operator's |
| Billing, time tracking, invoices, quotes, customer sites and contacts | **Operator's organisation only** — these stores have no tenant dimension, so every tenant other than the default one is refused |
| Monitors and SLO figures, links, calendar and on-call, mail round trip, Proxmox, diagnostics, IPAM, racks, incidents, patch snapshots, the site report, the integrations, DNS, DMARC, the TLS monitors, dead-man jobs, the suppression rules, the server's own status and the other pages that describe the installation | **Operator's organisation only** — the same rule; the operator's own viewers and operators keep their pages |
| What names no host: alerts and activity items about a monitor or a certificate watch, the monitor families of the metrics scrape, the lists and addresses of the settings document | **Operator's organisation only** — a tenant sees what names one of its hosts, and the settings numbers and switches its pages draw |
| Custom checks, drift profiles, automation rules, accepted risks, alert mutes | **Yes** — a tenant reads and changes those that reach its own hosts or that its own accounts wrote; the operator's are the operator's |
| Audit log | **Yes, for reading** — the platform operator and the operator's organisation read all of it, a tenant's administrator or auditor reads what the accounts of its own tenant did. Only the platform operator can clear it |
| Users & roles | Accounts are tenant-scoped; role definitions are a global control-plane, changed only by the platform operator |

### Other things worth knowing

- **Tenant `status` is a label, not a control.** `PUT /api/tenants/{id}` accepts
  `{"status":"suspended"}` and `GET /api/tenants` reports it, but nothing in the
  product enforces it — a suspended tenant's users keep working normally. To
  actually cut access, disable the accounts.
- **Delete refuses a tenant that still has users** (409) — reassign them first.
  The `default` tenant can be neither modified nor deleted.
- **`sso_group_roles` is instance-wide.** One IdP for the whole deployment; only
  a superadmin may change the group→role map. See [sso.md](sso.md).
- **A tenant admin cannot promote itself.** `/api/tenants*` is gated on
  superadmin specifically so a tenant admin cannot
  `POST /api/tenants/default/users {self}` its way to platform control. The
  account-management endpoints are tenant-scoped: a tenant admin sees,
  creates, promotes and deletes only within its own tenant, and an account it
  creates lands in that tenant.
- **API keys inherit their creator's tenant** and are filtered by it, so a
  tenant admin's key cannot read across tenants.

The endpoints, for reference:

| Method | Path | Who |
|---|---|---|
| GET | `/api/tenants` | superadmin |
| POST | `/api/tenants` | superadmin |
| PUT | `/api/tenants/{id}` | superadmin |
| DELETE | `/api/tenants/{id}` | superadmin |
| POST | `/api/tenants/{id}/users` | superadmin |
| GET/PUT | `/api/tenants/{id}/branding` | superadmin, or that tenant's own admin |
| GET | `/api/tenancy/readiness` | superadmin |

---

## nginx / OS tuning checklist

- `worker_processes auto;` and a high `worker_connections`.
- Raise `LimitNOFILE` for nginx **and** the `remotepower-wsgi` unit (sockets + DB conns).
- Static assets are already served directly by nginx with an immutable cache and
  precompressed files (`gzip_static`) — don't route them through the app server.
  The shipped config also turns gzip on for CSS, JavaScript and JSON responses.
- Put Postgres on a low-latency link to the app nodes (same VPC/subnet); the
  heartbeat RMW does a couple of round trips.

---

## Capacity rules of thumb

| Fleet size | Backend | Poll interval | Shape |
|-----------:|---------|--------------:|-------|
| ≤ 200 | PostgreSQL (default) or SQLite/JSON | 60 s | single small box |
| 200–1,000 | PostgreSQL | 60–120 s | single box, tune gunicorn workers/threads |
| 1,000–5,000 | **PostgreSQL** | 120–300 s | single strong box, or 2 nodes + LB |
| 5,000+ | PostgreSQL (+ HA) | 300 s | N app nodes behind an LB |

Start at Step 1+2 (Postgres + interval) — that alone carries most fleets to
several thousand agents on a single node. Add Steps 3–4 only when the metrics
(gunicorn saturation, DB wait) say you need them.

See also: [architecture.md](architecture.md), [install.md](install.md),
[admin-guide.md](admin-guide.md).
