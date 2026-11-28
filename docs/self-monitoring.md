# Server Status — RemotePower watching itself

> **On the machine itself**, the [`rp`](cli.md) command is the terminal
> counterpart of this page: `rp status` (or the live `rp tui`) shows every stack
> component, and `rp doctor` checks the whole stack and exits non-zero on a
> failure. This page is the in-browser view of the same picture.

**Admin → Server Status** closes the "who monitors the monitor" gap. Without it
you only know the fleet is healthy because RemotePower says so. If the server
itself starts misbehaving, you would find out the slow way.

Any signed-in user can open the page and read the status. Running a backup, the
diagnostics, the maintenance-sweep list, the browser-error list and the
detection self-test need an admin. With tenant isolation on, only users of the
default tenant can open the page (see [With multi-tenancy](#with-multi-tenancy)).

The **Healthy** or **N issues** pill in the top bar of every page is this page in one
word. It checks three things: the settings can be read, storage can be read, and the
data directory's filesystem is below the disk watchdog threshold. It says nothing
about your hosts. A click opens this page.

## The toolbar

| Button | What it does |
|---|---|
| **Refresh** | Reloads every card except the detection self-test, which has its own **Run** button. |
| **Run backup now** | Takes a backup of the data directory immediately, after you confirm. It runs even when the scheduled backup is switched off (see [Backup scheduling](#backup-scheduling)). |
| **Diagnostics bundle** | Downloads one JSON support file: the server and Python versions, the storage backend (on SQLite, with the database integrity check), your settings with secrets removed, host counts, recurring-job staleness, the audit chain status and which optional libraries are installed. The download is written to the audit log. Attach the file to a support request. |
| **Run diagnostics** | A quick green/red check of storage, settings, disk headroom (red at the disk watchdog threshold), the audit chain and agent reachability (green when at least one agent is online, or none is enrolled). Three more lines are informational and never turn the result red: the AI key, the observed uptime (the hours in which this server answered at least one request) and the maintenance scheduler. |
| **Clear backup archives** | Deletes every backup archive (encrypted or not) in the backup folder and resets the backup state, after you confirm. Copies you made off-host are not touched. It cannot be undone. |

## What the page shows

The toolbar above sits over four tabs. **Health** holds Control-plane readiness, Serving & runtime,
Distributed subsystems and Site health. **Diagnostics** holds Disk, Internal health, Client-side JS errors and
Detection self-test. **Traffic** holds Webhook delivery, Inbound webhooks & syslog, Fleet events and Slow requests.
**Data and upkeep** holds Restart the stack, Hosts, Audit log, Backup and Recurring jobs. The cards are described
in that order of importance, not tab by tab.

**Control-plane readiness.** One row per part of RemotePower itself that can fail
while the fleet looks fine: storage, the request tier, the maintenance scheduler, the
maintenance sweeps, the recurring jobs, backup and disaster recovery, and each
optional sidecar. Rows with a problem sort first, and the header counts them:
*"N subsystems · N degraded · N needing a look"*. The State column reads **Healthy**,
**Check** (amber), **Degraded** (red), **Not in use** (grey) or **Muted**. See
[Readiness and muting a row](#readiness-and-muting-a-row). The six
control-plane rows turn colour like this, and the sidecar rows are in
[Optional sidecars](#optional-sidecars):

| Row | Healthy | Check (amber) or Degraded (red) |
|---|---|---|
| **Storage** | PostgreSQL or SQLite, and the data can be read. | *Check* on JSON files, which are meant for development and very small fleets. *Degraded* when the data cannot be read, or the last SQLite integrity check did not say `ok`. |
| **Request tier** | WSGI (gunicorn and Flask). | *Check* when RemotePower is served another way. |
| **Maintenance scheduler** | Running: its last heartbeat is under three minutes old (three intervals, if the scheduler runs slower than once a minute). | *Check* when it is off and each request runs the sweeps. *Degraded* when it is configured and has no heartbeat. |
| **Maintenance sweeps** | None failing. | *Degraded* when a sweep's last run ended in an error. Grey *Not available* when you are not an admin. |
| **Recurring jobs** | On cadence. | *Degraded* when a job is wedged. The row names it. |
| **Backup & DR** | A backup ran, it carries its stores, the RPO is met and the last restore drill passed. | *Check* when no backup has run, or on SQLite when the archive holds only the database image. *Degraded* when a PostgreSQL archive holds no stores, the RPO is breached or the last restore drill failed. |

**Serving & runtime.** What is really serving this install: the storage backend
(PostgreSQL, SQLite or JSON files), the request tier (WSGI with gunicorn), the
out-of-band scheduler (running, configured but silent, or off) and whether
maintenance runs inside each request or in the scheduler. See
[scaling.md](scaling.md) to change any of it.

**Distributed subsystems.** Relay satellites and scan workers (online of total),
the agent push daemon, the SSH gateway, the web terminal, and the syslog, flow and
KMIP sidecars. The same rows as in the readiness table. The web terminal is
optional and may run on another host, so a daemon that does not answer on this
server reads as *Not detected locally* and is never a fault.

**Restart the stack.** The exact `systemctl restart` command, with a copy button:
the app workers and the scheduler, and each sidecar in use on this server, so a
copy leaves no daemon on old code. That is the scan worker once one is enrolled, the
push daemon when push is on, the SSH gateway when the module is on, the web terminal
while it answers on this server, and the syslog, flow and KMIP daemons while their
unit is active on this server (a unit that runs on another host is not named,
because `systemctl` would refuse the whole command). The sentence
above the command names the same units. RemotePower runs as an unprivileged
service, so a restart needs root on the host. Installs that set up the
privileged helper can also restart from **Settings → Install → Restart server**,
and the card says why when that is unavailable. That button restarts the app
workers and the scheduler only.

**Site health.** A **healthy** pill, or the number of warnings with a **View N
reasons** link. It shows the server version and when it last
changed (with the last few upgrades), load average, memory, the worker's memory
use, active sessions, the share of hosts online and the process ID. A warning is
raised for:

- load: the 5-minute load average above the core count times a ratio (default 2),
- memory use above 90%,
- fewer than 80% of hosts online,
- a webhook success rate under 90% in the last 24 hours.

You can change the first three under **Settings → Alert parameters →
RemotePower self-health**.

**Hosts.** Monitored count, hosts offline now, the freshest and oldest
heartbeat, and the configured online TTL. Unmonitored hosts are not counted.

**Webhook delivery — outbound.** Success rate over 24 hours and 7 days (green from
95%, amber from 80%, red below), and the number of log entries kept (up to 500).
Skipped events (disabled, suppressed by a maintenance window or filtered) do not
count as failures, and neither do a delivery held for a digest, one that a sandbox
or a destination in test mode did not send, and the e-mail lines that share the log.
A rate under 95% usually means a destination is rejecting your payloads (rate limit,
bad format, dead URL). The failed deliveries are under **Settings → Notifications**,
see [webhooks.md](webhooks.md).

**Inbound webhooks & syslog.** The same rates for what arrives, split by kind. A hit
counts as a success when its status is a 2xx.

**Disk.** The data directory's path and size, how full its filesystem is, and the 20
largest files over 100 KB (collapsed). On SQLite and PostgreSQL the list names stored
documents, and on SQLite the database file, instead of files. When a runaway log
fills the disk, this shows which file grew. A **disk watchdog** raises
`server_disk_low` when the filesystem reaches a used-space threshold, before writes
start failing. It checks every 30 minutes and clears with `server_disk_ok` once usage
is 3 points below the threshold. The threshold is **Settings → Alert parameters →
Hardware & power → Server disk (used %)**, default 85, and 0 turns it off.

**Audit log.** Active entries, the retention in days (90 unless you change it) and
the archive size if entries have been moved out.

**Backup.** Whether archives are encrypted and how many are encrypted or
plaintext. Once a backup has run it also shows:

- the last run, and whether it was scheduled or manual,
- the file and its size,
- what the archive carries: how many stores, and a *hollow* mark when a PostgreSQL
  archive holds none, or *database image only* when a SQLite archive holds none,
- the retention and what the last prune removed,
- where the copy off the host went (the off-host folder and the S3 bucket, each
  marked *copied*, *failed* or *no result*),
- the last restore drill with its result, how long it took and which file it opened.

If you set targets under **Settings → Backups**, you also see the RPO (maximum time
between backups) as met or breached, and the RTO (restore-time target) with how
long the last **Test restore** took. That time covers decrypt, unpack and the
structure check, so it is a lower bound and not a full restore. Buttons:
**Encrypt existing backups** (appears when plaintext archives exist) and
**Verify restorability now**. While encryption is off, **How do I turn on backup
encryption?** opens the setup steps. See [Backup scheduling](#backup-scheduling)
and [backups.md](backups.md).

**Recurring jobs.** KEV and EPSS refresh, monitors and scheduled scans, each
with its last run, or *off*, or *not yet run*. Monitors read *off* until you define
one. A job is *stale* when it last ran more than three times its interval ago,
which usually means it is wedged. Scheduled scans are the exception: the card shows
the schedule that has gone longest without running, with the number of enabled
schedules, and it is stale after 8 days.

**Slow requests.** The 15 newest requests slower than the threshold (default
1500 ms), so you can see which endpoint is slow on your real fleet. A time at three
times the threshold or more is red, the rest amber. The server keeps the newest 100.
The card is hidden until there is one. Set `slow_handler_ms` (1 to 600,000)
through `POST /api/config` to change the threshold.

**Fleet events.** Size of the event log and its archive.

**Internal health — maintenance sweeps.** Every background sweep, named after the
function that runs it (`run_monitors_if_due`, `check_offline_webhooks` and so on:
offline detection, monitors, integrations, DMARC and ticket mailboxes, ticket SLA,
backups, rollouts and more), with its last good run, error count and last error. The
sweeps run behind a catch-all so one failing sweep cannot stop the rest, and a sweep
that stops shows here. A red **FAILING** row means its last run ended in an error,
and three failed runs in a row raise `sweep_failing`. The newest 10 internal errors
are listed underneath. (`GET /api/self/observability`, admin only.)

**Client-side JS errors.** Uncaught errors that the app's pages report from a
browser, grouped by message, source file and line, with a count, the page they fired
on and the reporting address. The server keeps the newest 200. The list is admin
only, and **Clear** empties it. After a fix ships, an empty list is the proof. The
report endpoint takes reports without a sign-in and allows each address 30 a minute,
so treat the text as untrusted.

**Detection self-test.** A read-only check that every alertable event type
reaches a person: it flags types muted on every channel, sandbox mode left on,
webhook-only types with no destination, and recover events that can never close
their alert. It sends nothing. Click **Run** on the card: it does not run when you
open the page. See [detection-selftest.md](detection-selftest.md).

## Optional sidecars

Every sidecar has a row. One you do not use reads *Off*, *Not in use* or *None
configured* in grey, which is not a fault. The KMIP row appears only when KMIP is on.

| Row | What it tells you | Not green when |
|---|---|---|
| **Relay satellites**, **Scan workers** | How many are online of the total. A satellite is online when it relayed or checked in during the last 5 minutes. See [scaling.md](scaling.md). | Amber when some are offline, red when none is online. |
| **Agent push daemon** | Whether the channel is on, its port, and whether it answers on loopback. See [push.md](push.md). | Red when the channel is on and nothing answers on the port. |
| **SSH Gateway** | Whether the module is on, its ports, and how many opted-in hosts are connected. See [sshgw.md](sshgw.md). | Red when the module is on and nothing answers on the tunnel port of this server. A gateway that runs on another host reads this way. |
| **Web terminal** | Whether the optional web terminal daemon answers on this server. | Never. It reads grey *Not detected locally* when it does not answer. |
| **Syslog receiver** | Mapped sources, last intake and the unit state. See [syslog.md](syslog.md). | Amber when the unit runs and has no sources, has received nothing yet, or has a source wired to nothing. Grey *Not detected locally* when its unit is not active on this server. |
| **Flow receiver** | Exporters, last export and the unit state. See [flow.md](flow.md). | Amber when the unit runs and has no exporters, has received nothing yet, or an exporter has been silent for over 3 hours. Grey *Not detected locally* when its unit is not active on this server. |
| **KMIP key server** | Clients, stored keys, the unit state and the **soonest certificate expiry** across the CA and every live client certificate, shown once it is 30 days away or less. See [kmip.md](kmip.md). | Amber when a certificate expires within 30 days. Red when KMIP is on and its unit is not active on this server. |

A row names what it is talking about. A flow receiver with three exporters where
one has gone quiet reports that exporter by label and how long it has been silent.
Both receivers match a packet to its token by the **sender's source IP** against
the IP of the enrolled host, so a token whose host has no IP, or is gone, can never
receive anything. The row says so instead of blaming the router. A row names up to
six, with a `+N more` tail. The receiver rows have a **Manage inbound tokens** link
to **Settings → Integrations**, where **Inbound webhooks & syslog → Tokens** lists
them.

## Alerts about RemotePower itself

Most of this page is information. These conditions also raise alerts:

| Event | When |
|---|---|
| `server_disk_low`, `server_disk_ok` | The data directory's filesystem reaches the watchdog threshold, and the recovery 3 points below it. |
| `sidecar_down`, `sidecar_recovered` | A sidecar you use has stopped: the syslog receiver (a syslog token exists), the flow receiver (a flow token exists), the KMIP key server (KMIP is on), the agent push channel (push is on) or the SSH gateway (the module is on). The web terminal has no switch, so it is watched once it has been seen running here. The check runs every 5 minutes, and only when systemd is present and reports `inactive` or `failed`. It asks the systemd of this server, so a receiver that runs on another host raises it too: its unit is not installed here and reads `inactive`. |
| `sweep_failing`, `sweep_recovered` | A maintenance sweep failed three runs in a row, and its next good run. The webhook sender, its retries and the healthchecks ping are left out, because an alert about delivery would need the delivery that failed. |
| `audit_forward_failed`, `audit_forward_recovered` | The audit log has not reached your SIEM for 15 minutes (raised once per outage), and the recovery once the backlog is delivered. See [Keep a second copy](audit-log.md#keep-a-second-copy). |
| `notify_dest_failing`, `notify_dest_recovered` | A notification destination (a webhook, or the mail server) has failed three deliveries in a row, and the first delivery that gets through again. See [A destination that keeps failing](webhooks.md#a-destination-that-keeps-failing). |
| `security_news_feed_failing`, `security_news_feed_recovered` | A security news feed has failed six reads in a row (three hours), and the first read that works again; taking the feed out of the list, or switching the watch off, closes the alert too. See [A feed that keeps failing](cve.md#how-the-feeds-are-read). |
| `ingest_source_unmappable`, `ingest_source_mapped` | A syslog or flow token is wired to a host that has no IP, or no longer exists. A token you disabled yourself is not reported. This check does not need systemd. |
| `kmip_cert_expiring`, `kmip_cert_renewed` | The KMIP CA or a live client certificate expires within the window in **Settings → Alert parameters → Certificates → Cert-file expiring** (default 21 days). Checked every 6 hours. Revoked clients are ignored. |
| `restore_drill_failed`, `restore_drill_ok` | The scheduled restore drill failed, and the next pass. See [backups.md](backups.md). |
| `server_upgraded` | RemotePower runs a new version for the first time. It is a low-priority notice, and the first start of a new install is not announced. The **Site health** card keeps the upgrade history. |

A KMIP outage matters more than most. When the key server stops, every
appliance that stores its volume keys there fails to unlock at its next reboot,
and an expired client certificate ends that appliance's key access the same way.

## Readiness and muting a row

An amber or red row you have already decided about, such as an optional receiver you
have not wired up, can be muted from the row itself with **Mute**. A muted row turns
grey, reads **Muted**, keeps showing what it would have said, and stops counting
toward *degraded* and *needing a look*. The header reports it separately as
`N muted`, and **Unmute** puts it back. A mute changes this page only. It does not
switch off the alert for the same fault.

Mutes are an admin setting. They are stored in the server config (`self_readiness_mutes`,
up to 64 rows), so they are the same for every operator. A mute for a row that no
longer exists does nothing, so renaming a subsystem un-mutes it instead of silencing
the wrong one.

The reason: a tally that permanently reads "1 needing a look" for something nobody
means to act on teaches people to ignore the number, which is when the row that
does matter goes unread.

## External monitoring

`GET /api/self/status` returns JSON for any signed-in session or API key (send it in
the `X-Token` header). With tenant isolation on, the session or key must belong to
the default tenant. Use it from Uptime Kuma, Grafana or Homepage for "is RemotePower
healthy" checks. Useful fields:

- `devices.offline` should be 0 (or the number you tolerate),
- `webhooks.last_24h.rate` should be above 0.95. `webhooks.last_24h` is `null` when
  nothing was logged in the window, and `rate` is `null` when every event was
  skipped. Read `null` as nothing to judge, not as a failure,
- `backup.last_run` should be within about 30 hours (it is missing before the first
  backup),
- `data_dir.fs_free_bytes` should not fall below a threshold you pick,
- `performance.health` is `ok` or `warn`, with the reasons in `performance.health_flags`.

The **status token** under **Settings → Integrations → Status endpoint** does not
work here. It opens a different payload, the fleet summary at
`GET /api/status?token=...`. Use that one if your monitoring tool cannot hold a
session. See [status-board.md](status-board.md).

## Backup scheduling

The daily backup is on by default (**Settings → Backups → Scheduled backup →
Enabled**). It runs from the server's maintenance cadence. It checks the time of
the last run on each tick and runs when 24 hours or more have passed. With the
out-of-band `remotepower-scheduler` (the single-node default) that tick is the
scheduler's. Otherwise it is checked on incoming requests. A marker file stops two
scheduled runs from overlapping, and a marker older than one hour is treated as a
crashed run and cleared.

**Run backup now** starts the same job at once and skips the 24-hour wait. It also
works when the scheduled backup is off.

An archive is a gzipped tar of the whole data directory under a top-level
`remotepower/` folder. It leaves out:

- the backups folder itself,
- the restore safety snapshots and the KMIP master key (which only travels in the
  passphrase-protected KMIP recovery bundle),
- in-flight temporary files and every file that is already compressed (`.gz`). That
  includes the audit log archive, the command history archive and the fleet events
  archive, so an archive holds the current entries of those logs and not their
  archives. The full backup you download from **Settings → Backups** does hold
  them (see [backups.md](backups.md#control-plane-disaster-recovery)),
- on SQLite, the live database files. A consistent snapshot of the database goes
  in instead.

On SQLite and PostgreSQL the archive also carries an export of every stored
document, so one archive restores onto any backend. Owner and group are stripped, so
restoring on another host does not fail with "missing uid". A file the server cannot
read is skipped instead of failing the whole backup. The journal names the first
five, and `backup.skipped_unreadable` in `GET /api/self/status` lists up to 50. The
page does not show them.

Set the **Output path**, **Retain (days)** (default 14, older archives are pruned on
each run), an off-host copy, an S3 bucket and the RPO and RTO targets under
**Settings → Backups → Scheduled backup**. **Test restore (latest backup)** there,
and **Verify restorability now** on this page, decrypt and unpack the newest
archive and report how much state it carries. They check the newest off-host and S3
copies too. Nothing is written to the data directory.

To encrypt archives, set `RP_BACKUP_PASSPHRASE` in the server's environment. Put it
in `/etc/remotepower/api.env` (owned by root, mode 0600), which the
`remotepower-wsgi` unit loads. Do not add it as an `Environment=` line in the unit:
the deploy and update scripts overwrite the unit file. `RP_BACKUP_PASSPHRASE_CMD`
runs a command that prints the passphrase instead, for use with Vault or a KMS.
**Encrypt existing backups** converts plaintext archives on disk with a passphrase
you type for that run (at least 8 characters). It is never stored.

## Restoring from a backup

**Settings → Backups → Backup & restore → Restore…** takes a backup file directly.
It works on a freshly installed host, which is the point: pick the archive off a USB
stick and the server unpacks it in place, after taking a safety snapshot of whatever
data is already there. Restore is admin only, asks you to confirm your password or a
one-time code first, and overwrites current data. On PostgreSQL and SQLite it imports
the archive's stored documents instead of just unpacking files. The upload is limited
to 2 MB by the nginx configuration RemotePower installs and to 50 MB by the server,
so for a larger archive raise the nginx limit first, or use **Restore from S3…**. The
limits, the safety snapshot and what a partial restore looks like are in
[backups.md](backups.md#control-plane-disaster-recovery).

An **encrypted** archive (`*.tar.gz.enc`) is offered by the file picker and asks for
its passphrase: the one that was in `RP_BACKUP_PASSPHRASE` on the server that
*wrote* it. Leave the prompt blank to use the passphrase already configured on this
server.

If you cannot log in, the archives are ordinary tarballs you can unpack yourself. These
steps are for an install under systemd, on the JSON or SQLite backend:

```bash
# Stop the app server and nginx (no writes during the restore)
systemctl stop remotepower-wsgi nginx
# Stop the scheduler too if you run it (the single-node install does)
systemctl stop remotepower-scheduler

# Keep the existing data directory
mv /var/lib/remotepower /var/lib/remotepower.before-restore

# Extract the snapshot. An encrypted archive (.enc) is NOT an openssl-format
# file: it is AES-256-GCM with a PBKDF2 header written by backup_crypto.py.
# Decrypt it first with the module that wrote it (see the next section).
# A scheduled archive (remotepower_data_*.tar.gz) keeps everything under a
# remotepower/ folder, so --strip-components=1 drops it and keeps the hidden files.
mkdir -p /var/lib/remotepower
cd /var/lib/remotepower
tar -xzf /var/lib/remotepower.before-restore/backups/remotepower_data_YYYYMMDD_HHMMSS.tar.gz --strip-components=1

# Reapply ownership to the service user (www-data on Debian and Ubuntu)
chown -R www-data:www-data /var/lib/remotepower

# Start again
systemctl start remotepower-wsgi nginx
systemctl start remotepower-scheduler
```

The full backup you download from **Settings → Backups** (`remotepower-backup-*.tar.gz`)
has no `remotepower/` folder. Unpack that one without `--strip-components`.

On a PostgreSQL install the state lives in the database, so unpacking files is not
enough. Use the in-app **Restore…** instead. If nobody can sign in, add or reset an
administrator first with `remotepower-passwd` (see
[install.md](install.md#user-management)), then restore in the app.

### Decrypting a `.enc` archive by hand

`*.tar.gz.enc` is **not** an `openssl enc` file. It is AES-256-GCM in a custom
container (`RPBKENC1` magic, PBKDF2-SHA256 at 600,000 iterations, streamed in 64 KiB
chunks so a multi-GB archive never loads whole). There is no `openssl` one-liner.
Use the module that wrote it, which ships with the server:

```bash
cd /var/www/remotepower/cgi-bin
python3 -c "
import backup_crypto, pathlib
backup_crypto.decrypt_file(pathlib.Path('/path/to/backup.tar.gz.enc'),
                           pathlib.Path('/path/to/backup.tar.gz'),
                           'YOUR-PASSPHRASE')"
```

A wrong passphrase or a tampered file fails the GCM tag check and raises an error
instead of producing garbage. The in-app restore does exactly this for you.

### What the archive does not carry

An archive holds your settings as the server stored them, so the SMTP, LDAP and
integration secrets come back with it. What the old server kept in its environment
does not. Set these on the new server, in `/etc/remotepower/api.env`, before you
start it:

- `RP_CONFIG_KEY`, if you used it. The archive carries the salt and not the key, and
  settings sealed with another key cannot be read.
- `RP_BACKUP_PASSPHRASE`, to read your encrypted archives and to keep writing them.
- `RP_PROXMOX_TOKEN_SECRET`, `RP_SMTP_PASSWORD` and `RP_LDAP_BIND_PASSWORD`, if you
  set those there instead of in the settings. You can enter the Proxmox token secret
  again under **Settings → Virtualization** instead.

The redacted export you can share (**Export (redacted ZIP)**) is not a backup: it
leaves the secrets out.

## Troubleshooting

- **"Configured — no heartbeat" for the scheduler.** The flag is set but no
  scheduler process is reporting. Start it with `sudo systemctl enable --now
  remotepower-scheduler`. The maintenance sweeps pause until then. Once the last
  heartbeat is 15 minutes old, or if the scheduler never started, each request runs
  them again, and **Per-request maintenance** reads *Runs in each request*.
- **A sweep shows FAILING.** Read its last error in **Internal health**. The feature
  behind a failing sweep stays down until it runs again. Three failed runs in a row
  raise `sweep_failing`, and the readiness table counts the row from the first.
- **"Last archive is hollow" on PostgreSQL.** The archive opened but carried no
  stored documents, so a restore would give an empty install. The reason is in the
  server log, not in **Internal health**, because the backup run itself finishes
  without an error: look for `backup: logical-store export failed` or `could not
  export store` (`journalctl -u remotepower-scheduler`, or `-u remotepower-wsgi`
  when the request path runs the sweeps). Fix the cause and run a backup again.
- **A receiver says "Running — no sources mapped".** The daemon is up but its token
  map is empty, so every packet is dropped. Enroll the host with a syslog or flow
  token under **Settings → Integrations → Inbound webhooks & syslog**. If a token
  exists, look in the daemon's log for a "storage backend detection failed" warning.
- **`sidecar_down` for a receiver that runs on another host.** The check asks the
  systemd of this server. The unit is not installed here, so it reads `inactive` and
  the alert fires, while the row on this page stays grey *Not detected locally*.
- **The status token returns 401 on this page.** Use a session or an API key for
  `/api/self/status`, see [External monitoring](#external-monitoring).
- **Restart is not offered in the app.** The card says why: a hardened unit that
  cannot gain privileges, or no helper installed. Use the command it shows, and see
  [upgrading.md](upgrading.md).

See also: [cli.md](cli.md), [scaling.md](scaling.md), [backups.md](backups.md),
[webhooks.md](webhooks.md), [alert-parameters.md](alert-parameters.md).

## With multi-tenancy

This page describes the installation, not one tenant: it shows the data directory, the daemons and every host. With tenant isolation on, only users of the default tenant can open it. The same holds for what sits behind it: the diagnostics bundle, the self-test, the browser-error list, the detection self-test, the security posture and the setup checklist. Running a backup, encrypting or clearing archives, the full backup download and the restore are for the platform operator only, an administrator of the default tenant. Everyone else gets a 403.
