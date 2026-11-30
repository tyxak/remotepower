# Audit log

**Where to find it:** **Compliance → Audit**. The settings are under **Settings →
Security** (the **Audit log** card and **Audit log forwarding**) and **Settings →
Advanced → Audit log retention**.

The audit log records who did what on the server: every sign-in, every change of a
setting, every command sent to a host, every approval. It is a tamper-evident trail
that an auditor can check, and it is separate from the activity feed on the dashboard.

## What an entry holds

Each entry has a **Time**, an **Actor** (the account, or a name such as
`scheduler(alice)` for a job that nobody typed), an **Action**, a **Detail** (up to
512 characters) and the **Source IP** of the request. An entry also keeps the browser's
user agent. An action that an AI host asked for through [MCP](mcp.md) names the AI host
and the reason it gave.

A change of settings records the names of the keys that changed, not the values they were
set to.

The **Action** names join a thing and what happened to it, for example `login`, `login_failed`,
`user_create`, `role_update`, `apikey_rotate`, `config_changed`, `autopatch_run`,
`maintenance_add`, `cmdb_credential_reveal`, `scan_create` or `mcp_confirmation_requested`.
The names fall into families: sign-in and sessions, accounts and roles, API keys,
settings, hosts and groups, commands and scripts, patching, backups, security scans,
credentials, integrations and tickets. The action filter on the page lists every name
that the log holds.

Actions on a host write one entry for each request, and the entry names the host (or the
count and the first ids when a request names several). Deleting a host writes `device_delete`
with its id and name. A reboot, a shutdown, an agent update and a package upgrade write
`device_reboot`, `device_shutdown`, `device_update` and `device_upgrade`. A network scan, a
speed test and Wake-on-LAN write `device_netscan`, `device_speedtest` and `device_wol`. The
entry is written when the request arrives, so a request that is refused (a quarantined host,
a server in maintenance mode) leaves its entry too. The command history keeps the command
itself. A customer who opens a session from a portal link writes `portal_session_open`.

What a host's agent sends and the server does not take is written down as well, once an hour for the installation. `agent_report_refused` says that a heartbeat carried the result of a monitor, a script, a scan or a collection
that is not assigned to that host (one line for each kind; the actor is `agent:<host id>` of the first host of the hour, and the line counts the refusals that it holds back), and `dns_creds_harvest_ignored` that a heartbeat carried DNS credentials that nobody asked for.

A file that a person takes away is written down too, because a download is the one read that
removes data from the server. The entry says who, which kind of file, how many hosts and the
format, and never a line of the data: `logs_export` (with the number of lines), `scap_report_download`
and `scap_report_link` (the link that opens a report for a minute is written when it is made),
`sbom_download` and `sbom_export`, `patch_report_export`, `fleet_query_export`, `host_config_export`,
`report_download` (the fleet and site reports as CSV, XLSX or PDF), `billing_worksheet_export`,
`netconfig_download` (an appliance's configuration), `debug_log_download`, and the backup, the full
export, the evidence pack, the audit archive and the diagnostics bundle as before. The agent files
and the calendar feeds are not written down: they hold no data of yours, or they are polled every
few minutes by a calendar program. The JSON that a page draws is a read, and a read leaves no entry.

## The page

**Compliance → Audit** shows the log, newest first, in a table with the columns **Time**,
**Actor**, **Action**, **Detail** and **Source IP**.

- The filter box searches the actor, the action and the detail. The action list beside it
  narrows the table to one action. **Refresh** reads the log again.
- **Verify integrity** checks the hash chain (see below) and prints a badge: the number of
  links it verified, or the entry where the chain breaks.
- **Rotate signing key** starts a new generation of the key that signs the chain (see
  below).
- **Archive** downloads the archive of the entries that have rolled out of the live log.
- **Clear** empties the live log. It asks for your local admin password, and it first
  saves a pre-wipe archive of everything it is about to remove. If that archive cannot be
  written, nothing is cleared. An account that signs in through single sign-on or a passkey
  and has no local password cannot clear the log.
- **Revoke all sessions** ends every other session, after you confirm, and then signs you
  out too. On an installation with tenants it covers the accounts of your own tenant.

Two cards sit above the table:

- **Privileged commands** searches every `sudo` command that the hosts have reported. Type
  part of the command, an exact user name or both, and press **Search**. The search is for
  admins and auditors and covers the hosts you can see.
- **Security posture** grades the live settings against a checklist of secure defaults,
  with a link to the setting that fixes each row that fails. It checks, among others, that
  MFA is required for admins and that every admin has it, that API keys expire by default,
  that sessions are capped and time out, that the password policy is on, that the webhook
  SSRF guard is on, that the audit log is forwarded to a SIEM and delivered, that an
  append-only sink is set, that the hash chain is intact, that the retention is 30 days or
  more, that backups are mirrored off the host, that the disk of the data directory is
  encrypted and that `RP_CONFIG_KEY` is set. See [security.md](security.md) and
  [compliance.md](compliance.md).

## Who can read it

Administrators and auditors can read the log, check the chain and download the archive.
Only administrators can rotate the key, clear the log or revoke sessions. On an
installation with tenants, a tenant's administrator or auditor reads the entries of the
accounts in their own tenant, and the organisation that runs the installation reads all
of them. A key or a role that is limited to some hosts reads only what its own account
did, because an entry names a host in its detail and the log cannot be cut by host.

## The hash chain

Every entry carries a hash that covers the entry and the hash of the one before it, signed
with a key that stays on the server. Change or remove an entry and the chain breaks from
that point, which **Verify integrity** reports and the Security posture card shows as
*broken*. The oldest entry in the live log is the starting point, so entries that have
rolled into the archive are not part of the check.

**Rotate signing key** adds a new generation of the key. New entries are signed with it,
and every older entry is still checked against the generation that signed it, so a rotation
never invalidates the log. A leaked key can then forge only entries made since the
last rotation. Under **Settings → Security → Account guardrails** you can set the days after
which the key rotates by itself (0 to 3650, 0 means never).

## How long entries are kept

The live log holds the newest 500 entries and the ones from the last 90 days, whichever
limit is reached first. Set the days under **Settings → Advanced → Audit log retention**
(0 to 3650). 0 turns the age limit off and leaves the count of 500. Entries past either
limit move to a compressed archive file in the data directory, `audit_log_archive.jsonl.gz`,
which is append-only and is never trimmed. The **Audit log** card under **Settings →
Security** shows the live entries, the size of the archive and the retention window.

The archive download is signed: the response carries an `X-RP-Signature` header with an
HMAC-SHA256 of the file, so a verifier can tell that it was not changed. Downloading it is
itself an audit entry (`audit_archive_download`). `GET /api/audit-log/archive` answers 404
until something has been archived. See [data-retention.md](data-retention.md).

## Keep a second copy

A log on the server it describes can be changed by anyone who owns the server. Two settings
under **Settings → Security → Audit log forwarding** put a copy somewhere else:

- **Append-only (WORM) sink** is the absolute path of a file. Each entry is appended to it as
  it is written, and the server never rotates or trims it. Make it immutable (`chattr +a`)
  or put it on a write-once mount to get a copy that survives a break-in.
- **Enable forwarding** sends each entry to a SIEM as a JSON `POST` (with an optional bearer
  token) or to a syslog collector in RFC 5424 format over UDP or TCP. **Send test entry**
  checks the destination. A syslog line is `actor=… action=… ip=… detail=…` on one line: a
  line break in a name or a note becomes a space, and the actor, the action and the address
  have no spaces, so a name typed at a failed sign-in cannot start a record of its own or add
  a second `action=` to the line. The detail is free text and comes last.

Forwarding never blocks the action it records. An entry that cannot be delivered is kept in
a spool of up to 1,000 entries and tried again, and the **Audit/events forwarded to a SIEM**
row of the Security posture card and an *audit forwarding failed* alert tell you it is
failing. Once the collector is back the spool is delivered, and the oldest entries are
dropped, and counted, only if the spool overflows.

Switching forwarding on or off, changing the sink and changing the retention ask you to
confirm your password or a one-time code first (see [settings.md](settings.md)).

## API

- `GET /api/audit-log` lists the entries, newest first. It takes `limit` and `offset`, `q`
  (a text filter), `sort` and `order`, and `meta=1` for a total and a next-page cursor.
- `GET /api/audit-log/verify` walks the chain and answers the number of entries, the number
  of links verified, where it broke (if it did) and the current key generation.
- `POST /api/audit/rotate-hmac-key` starts a new key generation.
- `GET /api/audit-log/archive` downloads the archive.
- `DELETE /api/audit-log` with the admin password in the body clears the log.
- `POST /api/audit/forward-test` sends a test entry to the forwarding destination.
- `GET /api/sudo-search?q=&user=&limit=` searches the privileged commands.

---

[← Back to docs index](README.md)
