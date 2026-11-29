# Backups & disaster recovery

RemotePower covers backups at three levels: **scheduled backup jobs** it runs on
your hosts, **freshness and integrity monitoring** of backups you already run, and
**disaster recovery of the control plane itself**.

## Backup jobs

**Backups → Backups** (sidebar) lists the jobs: Name, Host, Schedule, Last run and
Enabled, with **Run now**, **Restore** (file backups only), **Edit** and **Delete** on
each row. A filter box finds a job by name or host, and **AI review** asks the AI
assistant to assess your backup and disaster-recovery readiness. A job is a backup
command you write (restic, borg, rsync, tar or any other tool) or a **File backup**
form, plus an optional schedule. It runs as root on the hosts you pick, queued
through the agent's command channel and audited. **New job** opens the form, and
its **Step by step** switch shows it a part at a time (see [wizards.md](wizards.md#step-by-step)).

- **API.** `GET/POST /api/backup-jobs`, `PUT/DELETE /api/backup-jobs/{id}`, and
  **Run now** (`POST /api/backup-jobs/{id}/run`). Creating, editing and deleting a
  job needs an administrator. The list shows only the jobs whose hosts you may see.
- **Limits.** A server holds up to 200 jobs. A name is up to 80 characters and a
  command up to 2,048. A schedule has five fields, and each field is `*`, `*/N` or one
  number: a range (`1-5`), a list (`1,15`) and a day name (`SUN`) are refused with
  "invalid cron expression". It is read in the server's time zone. A job that was due
  while the server was down or busy runs when the server is back, as long as that is
  within 60 minutes. A job with no schedule runs only when you press **Run now**.
- **Linux hosts only.** Backup jobs run on Linux hosts. A Windows or macOS host in a
  job is skipped: a scheduled run logs the skip in the command history, and **Run
  now** lists the skipped hosts in its reply. Use a native tool on those hosts and
  watch it with the freshness monitor below.
- **Apply one job to many hosts.** Pick one or more hosts when you create the job.
  The same backup runs on every one, on demand or on the schedule. Hosts you cannot
  manage (another tenant, outside your role's scope) are filtered out.
- **On-demand feedback.** For a single-host job, **Run now** waits for the agent's
  output and shows it in a progress dialog, including rsync's progress lines. The
  wait is two poll intervals plus 20 seconds, at most 180. A backup that outlasts the
  wait keeps running, and its output lands in the host's command history. A host that
  polls less often than every 80 seconds is not waited for: the backup is queued and
  the dialog says to read the output in the command history. A multi-host run queues
  on all hosts and reports the count.
- **Last-run status.** The jobs table shows each job's last outcome (succeeded,
  failed with the exit code, running or never), not only a timestamp, so a job that
  fails every night is easy to spot. For a multi-host job the badge summarises the
  per-host results.
- **Restore browser.** For a file backup that uses the tar method, **Restore** lists
  the archives at the destination (newest first, the latest pre-selected, at most 200
  names) so you pick one instead of typing a file name. An rsync job has no archives:
  it restores the latest synced copy. For a multi-host job you first choose which host
  to restore to. A host that polls less often than every 80 seconds cannot answer in
  time, and the dialog asks you to type the archive name.
  `POST /api/backup-jobs/{id}/archives`.

### File backup (no shell required)

Instead of typing a command, pick **File backup** as the job type and fill in a form:
the **source paths** to back up (one per line, up to 20), a **method** (rsync for
incremental, or a single tar.gz archive) and a **destination**:

- **SSH.** rsync or tar over SSH to `user@host:/path`, on the **SSH port** you give
  (22 by default). It uses key authentication: the host needs an SSH key for the
  target, and no password is ever stored or typed. The first connection to a
  destination accepts and remembers its host key.
- **NFS.** The export is mounted, the files copied, then unmounted.
- **SMB/CIFS.** The share is mounted (optionally with a credentials file that lives on
  the host, the same posture as an SSH key; without one the share is mounted as a
  guest), copied, then unmounted.

The server builds the command from those fields and checks every value against a
strict allowlist: absolute paths only, no shell metacharacters, no `..`. A source path
is up to 512 characters of letters, digits, `. _ - /` and spaces, and a destination
path takes no spaces. You never supply shell text, and no credential ever appears in
the generated command. That matters because it runs as root on the host. A tar job
writes one archive per run, named `<job id>-<date>-<time>.tar.gz`, into the destination
folder. rsync progress is captured in the command output, visible in the host's
command history.

**Restore on demand.** A file-backup job has a **Restore** action that pulls the
backup back to a directory you choose on the host. It overwrites the restore path, so
it is admin-only, asks you to type `RESTORE`, and is audited. A tar job restores the
archive you pick, and an rsync job restores the latest synced copy.
`POST /api/backup-jobs/{id}/restore`.

### Proxmox Backup Server

Add a **Proxmox Backup Server** instance under **Settings → Integrations** (a PBS API
token). Its datastores then appear in the **Proxmox Backup Server** card of the Backups
page (the card stays hidden until one is set up) with the **Fill** percentage, the
**Space** (free and total), the **Dedup** factor and **Full by**, the estimated date it
fills (only a date to come: PBS says an estimate in the past means that usage is
declining or not changing). The instance is polled with the other integrations, every
five minutes by default. The poll is critical when a datastore is 90 percent full or
more, when PBS answers an error for one, or when PBS cannot be reached. It is a warning
at 80 percent, for an unmounted datastore, for bad chunks and for a failed task. A
warning or a critical poll raises `integration_down` (high for critical, medium for a
warning), and the next healthy poll raises `integration_recovered`.

The connector also reads what PBS says is wrong, and the datastore's row says it under
the name:

- **An error.** PBS answers an error text for a datastore it cannot look up (and an
  available size of -1). The status is critical and the Backups page shows PBS's own words.
- **Not mounted.** A removable datastore that is not mounted turns the status to a
  warning: backups cannot land on it, but the server is not at fault.
- **Bad chunks.** Chunks still marked bad after garbage collection mean a snapshot still
  refers to data that verification found damaged: a warning with the count.
- **Failed tasks.** The number of tasks that ended in an error in the last 24 hours, by
  kind (backup, verification, prune, garbage collection, sync), is a **Failed 24h**
  metric, and any failed task makes a healthy poll a warning. PBS shows a token only
  the tasks of its own user unless that user has **Sys.Audit** on `/system/tasks`: without
  it the count leaves out the scheduled jobs, so give the token's user that privilege
  if you want the number to mean "every task". A token that cannot list tasks at all
  leaves the figure out rather than reporting a zero.

These are read from the API schema PBS publishes (`/docs/api-viewer`). They were checked
against fixtures built from it, not against a running PBS.

## Backup freshness and integrity

For backups you run yourself with any tool, point the agent at the resulting files.
Add them under **Settings → Alerting → Backup file monitoring**: a file path (up to
512 characters), a label, the maximum age in hours (24 by default), the **Hosts** it concerns, the **Tool**, and
optional integrity and restore-drill checks. You can add up to 50 monitors. The host
drawer then shows each path with its age, threshold, status, verify result and
restore-drill result: open the drawer's **Audit** tab and expand **System → Backups**.

**Hosts** *(8.0.2)* limits a monitor to the hosts of some groups, tags or sites (`scope` on a
monitor in `backup_monitors`, the same shape as a role's scope). A monitor without one
concerns every host, so a path that exists on one host (a database dump) raises
`backup_stale` on every other host that reports it as missing: give such a monitor its
host. Only the hosts in the scope are sent the monitor and only their reports are read.
When you narrow a monitor, what the other hosts reported is dropped and their open
`backup_stale` alert is closed.

A monitor is not tied to a host. Every agent gets the whole list and reports every
path in it, so a host that does not have the path reports it missing and raises
`backup_stale`. Watch a path that exists on every host that reports, and mute
`backup_stale` on a host that has no such backup.

- **Freshness.** The agent reports each path's modification time and size on every
  heartbeat, and the server compares the age with the maximum age. For a folder the
  agent reports the folder's own modification time and the combined size of the files
  directly in it (the first 5,000). A path that is missing, or too old, raises
  **`backup_stale`**; a refreshed backup raises **`backup_recovered`**. The Linux,
  Windows and macOS agents all report freshness.
- **Size drop.** Set **Shrink alert threshold** to a percentage and a fresh backup that
  falls below that share of its recent median size raises **`backup_size_anomaly`**.
  The median is of the last 30 readings (one per heartbeat), and it needs at least three
  readings first. This catches a truncated or half-written file that is still recent.
  `0` turns it off, which is the default.
- **Integrity.** With **Verify integrity** on, the Linux agent runs the tool's own check
  (`restic check`, `borg check`, `tar -tf`) at most once per check interval (a week
  unless you change it), with a time limit of 30 seconds per check and 60 seconds in
  all for one heartbeat. For restic and borg it first runs a short probe of the
  repository (15 seconds at most), so an unreachable repository is told apart from a
  damaged one. The result is `verified`, `failed`, `timeout`, `error` or `unreachable`
  in the drawer. A failed check, a timeout, an error and an unreachable repository
  raise **`backup_verify_failed`**; a passing check raises **`backup_verified`**. A tool
  that is not installed, a path that names no tool and a path the agent cannot use
  show in the drawer and raise no alert. `restic` and `borg` need their passphrase in
  the agent's environment, for example `RESTIC_PASSWORD_FILE` or `BORG_PASSPHRASE`.
  The check and the drill also take a remote repository address (`sftp:`, `rest:`,
  `s3:`, `b2:`, `azure:`, `gs:`, `swift:`, `rclone:` or `ssh://`) as the path. The
  freshness check reads the date of a file on the host, and an address names no file
  there, so a repository address is not judged by age and never raises **Backup
  stale**. Before 8.0.2 it always read as missing. Turn on **Verify** to see whether
  such a repository is sound.
- **Restore drill.** With **Restore drill** on, the Linux agent restores the **Drill
  sample path** (a path inside the backup, such as `etc/hostname`) from the latest
  backup into a sandbox under its own state folder, checks that something non-empty
  came back (the size and a SHA-256 of the largest file), and deletes the sandbox. It
  never touches a live path. A drill is limited to 60 seconds. A failure, a timeout
  or an error raises **`restore_drill_failed`** and the next pass raises
  **`restore_drill_ok`**. A missing tool is shown and raises no alert. The host
  drawer's backup table shows how long ago the last integrity check and the last drill
  ran, next to their results *(7.5.0)*.
- **Linux only, and not on every Linux host.** The Windows and macOS agents report
  freshness and size only: **Verify integrity** and **Restore drill** do nothing for
  them. A Linux host in [audit mode](agent-commands.md#read-only-audit-mode) runs
  neither, and a host with `require-signed-commands` set refuses both and logs the
  refusal once, because they start restic, borg or tar as root against a repository the
  server names.
- **3-2-1 rule.** The same drawer section scores each host against the 3-2-1 rule (three fresh
  copies, two kinds of target, one off-site) from what the monitors report. The score
  is a guide, not an alert. "Targets" are counted by the top-level folder of each fresh path
  (`/mnt/nas/...` and `/srv/...` are two), and a monitor that carries a `target` or `dest`
  over the API uses that instead. "Off-site" is a guess from words such as `nfs`, `smb`,
  `s3`, `pbs`, `ssh://` or `offsite` in the monitor's label or path, so name the label
  after where the copy lives.

**Tool** *(8.0.0)*. The form's **Tool** says which program checks the backup: `restic`, `borg` or `tar`, or **Guess from the path name**. The guess finds a tool only when
the name of the path says so (`restic` or `borg` in it, or a tar file name), so choose the tool when the name says nothing.

A monitor with **Verify integrity** on and no tool it can find checks nothing. The form warns you when you save one, and the host drawer's backup table
shows **no tool chosen** in amber, with the reason on hover, once the agent has looked. The agent reports it once per check interval. It is a setting to fix, so it raises no alert
*(8.0.0)*.

**Integrity check every (hours)** and **Restore drill every (hours)** set how often each runs, from 1 to 8760 hours. Both are 168 (a week) unless you change them, and the form
fills them in when you edit a monitor *(8.0.0)*. They are `verify_max_age_hours` and `restore_drill_max_age_hours` on a monitor
in `backup_monitors` if you set them over the API.

Backup events fire on a change of state, not on every heartbeat.

**Proxmox guest backups** have their own card on the Backups page. It needs a Proxmox
node under **Settings → Virtualization**. It compares each guest's newest vzdump
archive to a threshold (`proxmox_backup_warn_days`, 7 days by default) and marks each
guest **OK**, **Stale** or **No backup**. A stale guest, and a guest with no backup at
all, show on **Monitoring → Needs Attention** as a warning. Change the threshold with
**Save threshold** on that card (1 to 365 days), or under **Settings → Alert parameters
→ Proxmox backup stale (days)** (1 to 3650).

## Control-plane disaster recovery

RemotePower can back up **itself** so you can rebuild the server after a loss.

- **Where.** **Settings → Backups → Scheduled backup** holds the switch (**Enabled**,
  on by default as `backup.enabled`), the **Output path** and **Retain (days)**. The
  **Admin → Server Status** page shows the last run on its **Data and upkeep** tab, and
  its **Run backup now** button takes one at once. A scheduled backup runs about once
  every 24 hours as one of the maintenance sweeps (out of band when the scheduler
  service is installed). Archives go to `<data dir>/backups` unless you set an
  absolute output path. **Retain (days)** is 1 to 365 (14 by default): after each run
  the archives older than that are deleted from the output path and from the off-host
  copies.
- **What an archive holds.** An archive is `remotepower_data_<date>_<time>.tar.gz`
  (`.tar.gz.enc` when encrypted), written with mode 0600 under a temporary name and
  published only when it is complete, so a stopped run leaves no half archive behind.
  It holds the data directory except the output folder itself, the restore snapshots,
  temporary files, any file that is already compressed (`.gz`) and the KMIP master key,
  which travels only in the passphrase-encrypted KMIP recovery bundle (see
  [kmip.md](kmip.md)). The compressed files include the audit log archive, the command
  history archive and the fleet events archive, so a scheduled archive carries the
  current entries of those logs and not their archives. The full backup you download
  does include them. A file the server cannot read is skipped, and the run's result
  counts it (`skipped_unreadable`).
- **Two kinds of export.** In the **Backup & restore** card of **Settings → Backups**
  you can download a **redacted export** (**Export (redacted ZIP)**: a ZIP with API keys
  and integration secrets stripped, safe to share) or a **full backup** (**Full backup
  (tar.gz)**). The full backup can rebuild the controller, including the encrypted
  credentials vault and integration secrets, so keep it private. It holds every file of
  the data directory except the restore snapshots, the KMIP master key, caches and
  lock files. When the output path is the default `<data dir>/backups`, the scheduled
  archives in that folder are inside it too (and inside the safety snapshot a restore
  takes), so the download grows with them. `GET /api/export` and
  `GET /api/backup/download`. Both hold every tenant's hosts and accounts, so with
  tenant isolation on only the platform operator can download either, and nobody else
  is shown the **Backup & restore** card on that tab. An administrator key that is
  limited to part of the fleet is refused too. If the server refuses a download, the
  page says "Export failed" and saves no file. The redacted export carries no
  credential of an account: no password hash, password history, TOTP secret or
  recovery code. The full backup keeps them, because it restores accounts.
  No store of the redacted export carries a credential: a value under a name that says
  password, secret, token, key, community or pre-shared key is replaced by `(redacted)`
  in every store, which covers the SSH, SNMP, RouterOS and OPNsense logins of agentless
  hosts and the tokens of inbound webhooks, scan targets and dead-man jobs. The export
  leaves out the keys that sign the audit trail, the history of earlier settings and the
  queue of failed deliveries, and the delivery log keeps the host of an address and not
  its path. A settings document that another installation sealed with its master key
  cannot be imported here: **Settings → Security → Config as code** skips its
  destinations and says so.
- **Encrypted archives.** Set `RP_BACKUP_PASSPHRASE` in the server's environment and
  archives are written as `.tar.gz.enc`: AES-256-GCM with a PBKDF2-SHA256 key
  (600,000 iterations), read and written in 64 KiB chunks. The passphrase comes only
  from the environment (or from the command named by `RP_BACKUP_PASSPHRASE_CMD`) and
  is never stored. It protects the scheduled archives and the safety snapshots of a
  restore; the full backup you download is a plain `.tar.gz`. On **Admin → Server
  Status → Data and upkeep**, the **Backup** card shows **Encrypt existing backups**
  while plaintext archives remain on disk. It asks for a passphrase (at least 8
  characters, used for that request only) and converts them: each is encrypted,
  checked by decrypting it again, and only then is the plaintext deleted.
- **Every storage backend.** A backup archive carries your data whichever backend you
  run. On the JSON backend it is the data directory. On SQLite it adds a consistent
  database snapshot. On Postgres, which keeps nothing in the data directory, the
  archive holds an export of every logical document under the same file names the
  JSON backend uses. One archive shape therefore restores onto any backend. The
  backup result and Server Status report how many stores were written (`stores`).
- **Restore.** **Settings → Backups → Restore…** (or `POST /api/backup/restore`)
  accepts both archive shapes: the download stream, and the scheduled archive whose
  members sit under a `remotepower/` folder. It is admin-only, and it asks you to
  confirm your password or a one-time code first (a "step-up"), because a restore
  replaces the users and the settings. An API key cannot step up, so it cannot
  restore. For an encrypted
  archive (a file name ending in `.enc`) the page asks for the passphrase, which reaches
  the server as the `X-RP-Backup-Passphrase` header; leave it blank to use the server's
  own. An uploaded archive can be at most 50 MB. The nginx files that RemotePower installs
  give this one route 64 MB (the `location = /api/backup/restore` block of
  `remotepower-locations.conf`) and stop every other request body at 2 MB. If your nginx
  files are older than 8.0.2, copy that block into them. Do not raise
  `client_max_body_size` for the whole server instead: give the restore its own limit, so
  that no other route takes a large body. **Restore from S3…** does not
  upload through the page and takes an archive up to 1 GiB. A restore:
  - saves a snapshot of the current state first, in the data directory's
    `restore-snapshots` folder (`pre-restore-<date>-<time>.tar.gz`, with `.enc` added
    when a passphrase is set);
  - refuses unsafe archive members (absolute paths, `..`, links, special files) and archives
    that unpack past 2 GB or 50,000 members;
  - takes an uploaded archive of up to 50 MB (the server answers a larger one with a message,
    and the shipped nginx configuration lets this one route carry a body of up to 64 MB;
    every other route keeps its 2 MB cap). A larger archive is restored from S3, which does
    not go through the browser;
  - on SQLite and Postgres, imports the archive into the database instead of only
    unpacking files, because reads go to the database. The response reports
    `stores_imported`.
  - answers `ok: false` with `partial: true`, the counts and the first ten failures when
    a member cannot be written, and the data directory is then part backup and part what
    was there before. Roll back with the snapshot named in the answer.
- **Test restore.** **Test restore (latest backup)** on Settings → Backups, or
  `POST /api/backup/test-restore`, decrypts and reads the newest archive and checks
  its structure, without touching live data. It checks the newest off-host copy and the
  newest copy in the S3 bucket the same way when they are set, and it fails when any of
  them does not verify.
- **Restore drill.** A scheduled drill runs the same decrypt, unpack and structure
  check against the latest archive and, when an off-host copy or an S3 bucket is set,
  against those copies too. If any of them fails, the drill fails, because a pass
  should mean the backup you would restore from works. The drill counts the restorable
  state in the archive and fails when there is none, so an archive that opens but holds
  nothing cannot report green. It starts once a first backup has run, and it runs
  weekly by default. `backup.drill_days` sets the
  interval (`0` disables it, the maximum is 90) and you change it through
  `POST /api/config` with `{"backup": {"drill_days": N}}`. A failing drill raises
  `restore_drill_failed` (path `self:dr-archive`) in the alert inbox and notification
  channels, and the next passing drill resolves it with `restore_drill_ok`.
- **WORM audit sink.** `audit_worm_path` appends the hash-chained audit log to a
  tamper-resistant location (an append-only mount or S3 Object Lock), so the trail
  survives a full compromise.
- **Off-host copy.** Set **Off-host copy** (`backup.offsite_dir`) to a mounted path
  (NFS, SMB or sshfs) and each finished archive is copied there as well. The copy is
  best-effort and never fails the backup. The Security posture card on the Audit page grades it.
- **S3-compatible bucket.** Under **Settings → Backups → Scheduled backup**, tick *Also copy each backup to an S3-compatible
  bucket* and fill in the endpoint, the bucket, the region, a folder if you want one, and the access key id. AWS S3, MinIO,
  Backblaze B2, Wasabi, Cloudflare R2 and any other store that speaks S3 work. The secret access key is not a setting: put
  `RP_BACKUP_S3_SECRET_KEY` in the server's environment (or `RP_BACKUP_S3_SECRET_KEY_CMD`, a command that prints it), next to
  `RP_BACKUP_PASSPHRASE`, so it never lands in the data directory or in an archive. **Test S3 connection** writes, reads, lists and
  deletes a small object and tells you which step failed. With tenant isolation on, only the platform operator can use it, since the
  server connects to the address in the request.
  - Only an **encrypted** archive is sent. An unencrypted one holds every secret of the installation, so with no
    `RP_BACKUP_PASSPHRASE` the copy is skipped and Server Status says why.
  - Use an `https://` endpoint. A plain `http://` one is accepted for a private or loopback address only, such as a MinIO on your
    LAN. Link-local and cloud metadata addresses are refused when you save and again when the server connects, and a redirect is
    not followed. For a store with a self-signed certificate, untick *Verify the TLS certificate*.
  - An archive up to 5 GiB goes up in one request. A larger one goes up in parts of at least 64 MiB (up to 1 TiB), each part tried
    three times, and the upload is cancelled in the store when a part cannot be sent, so no half-finished upload is left behind.
    The SHA-256 is stored beside the archive either way. Run the copy from the scheduler, which is the default install. On a server
    installed with `--no-scheduler` a backup runs inside a web request, and a large upload can outlast the web worker's time limit
    (120 seconds), and the worker is stopped in the middle of it.
    Copies older than **Retain (days)** are deleted, never the newest and never more than 50 in one run, and only files named
    like the archives in your folder.
  - The restore drill reads the newest copy back, compares it with the digest stored at upload, and runs the same decrypt, unpack
    and structure check as for the local archive. A copy that changed in the store fails the drill.
  - **Restore from S3…** (Settings → Backups → Backup & restore) lists the newest 100 archives in the bucket, newest first. It uses the settings
    in the form as they stand, saved or not, so it works on a rebuilt server that has none yet; the secret key still has to be in the
    server's environment. Pick **Restore**, confirm, and give the backup passphrase (leave it empty to use the server's own). The
    server reads the archive into a private scratch directory, compares it with the digest stored at upload, decrypts it, takes a
    safety snapshot of the current data and restores it the way an uploaded archive is restored. Only encrypted archives made by the
    copy are listed, and one over 1 GiB is not taken from the bucket, because the restore holds the archive in memory. It needs a
    fresh step-up like an upload does, and the bucket is not contacted before that. With tenant isolation on, only the platform
    operator can list or restore.
  - The Security posture row (Audit page) *Backups mirrored off-host* counts the bucket, and every destination you set has to have worked on
    the last run. A failed copy never fails the backup: Server Status shows the reason.
- **RPO and RTO targets.** `backup.rpo_hours` and `backup.rto_hours` (Settings →
  Backups, `0` is off, otherwise 1 to 8760). RPO is graded on Server Status against the hours since the last
  successful run, and a target with no successful run reads as breached. RTO is a
  declared target only. Test restore reports its own timing as a lower bound, not a
  measure of a full service restore.

### Key escrow and break-glass

`RP_BACKUP_PASSPHRASE` is **never persisted anywhere RemotePower controls**. It lives
only in the environment of whatever runs the server (a systemd unit, Docker Compose
and so on). That is the right place for the passphrase itself, but it means
**RemotePower cannot help you if you lose it**: a lost passphrase makes every existing
encrypted archive permanently unrecoverable, with no reset. Treat it like a root disk
encryption key, not an application password.

- Store it in your organisation's real secret-escrow system (a shared password
  manager vault, HashiCorp Vault, a sealed envelope in a safe) **before** you rely on
  encrypted backups in production.
- Write down, outside RemotePower, where it is escrowed and who can reach it. Someone
  needs to find it during an incident, possibly without the person who set it.
- Rotating the passphrase does **not** re-encrypt existing archives. New archives use
  the new passphrase, so keep the old one escrowed for as long as you keep archives it
  encrypted.
- If backup encryption is off (no `RP_BACKUP_PASSPHRASE`), archives are plaintext and
  there is nothing to escrow. The **Backup** card of **Server Status** shows
  **plaintext** against **Encryption**, and each scheduled run writes a warning to the
  server's log.

## Permissions

- Creating, editing and deleting backup jobs, the Proxmox threshold, restore and test
  restore are **admin-only**. With tenant isolation on, the Proxmox threshold, the
  downloads, the restore, the test restore, the S3 test and the S3 restore, **Run
  backup now**, **Encrypt existing backups** and **Clear backup archives** belong to
  the platform operator; a tenant's administrator gets a 403.
- **Run now** needs the `command` permission on the target hosts.
- Every job edit and recovery operation is audit-logged. Quarantine, audit mode and
  server maintenance mode hold every way a backup command is queued. Change approval is
  asked when a run or a restore is queued as an ordinary command (a multi-host **Run
  now**, a **Run now** on a host that polls less often than every 80 seconds, and
  **Restore**), and only when it covers **Run command** (**Settings → Security → Change
  approval**; it is not in the default set). A scheduled run and a single-host **Run
  now** that waits for the output are jobs an administrator configured, so they run
  without it.

## Troubleshooting

- **A job skips a host.** The host is Windows or macOS, it is quarantined, its agent is in audit
  mode, or the server is in maintenance mode. Backup jobs run on Linux hosts and not on those
  others, and the command history says which one applied.
- **The host's Backups section is empty.** Nothing is watching a path yet, or the host
  has not reported since you added one. Add one under **Settings → Alerting → Backup
  file monitoring**.
- **A host reports a backup as missing that it never had.** A monitor applies to every
  host. Mute `backup_stale` on the hosts that have no such backup.
- **`backup_verify_failed` for restic or borg.** The **Verify** column of the drawer's
  backup table says which: `unreachable` is a repository the agent cannot open (a
  wrong path or address, or no passphrase: set `RESTIC_PASSWORD_FILE` or
  `BORG_PASSPHRASE` in the agent's environment, and hover the cell for the tool's own
  words), and `failed` is a check that ran and did not pass.
- **Restore says the backup is encrypted.** Supply the passphrase in the restore
  dialog, or set `RP_BACKUP_PASSPHRASE` on the server.
- **Restore fails with HTTP 413.** The archive is bigger than the request limit (2 MB
  in the nginx configuration RemotePower installs, 50 MB in the server itself). See
  **Restore** above.

See also: [self-monitoring.md](self-monitoring.md) for the Server Status page,
[data-retention.md](data-retention.md) for how long records are kept,
[upgrading.md](upgrading.md) for the pre-upgrade backup, and
[incident-response.md](incident-response.md) for using these in a recovery.
