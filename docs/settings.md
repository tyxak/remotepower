# Settings — the complete guide

Everything under **Admin → Settings** in one place: what each tab holds, the key
knobs, and where to read more. On wide screens Settings is a left-hand list of
tabs, grouped into four sections: **Setup**, **Monitoring**, **Connections** and
**System**. On narrow screens it is a horizontal strip.

> Almost every section has a short hint and, where a deeper guide exists, a
> **Documentation** link. This page is the map. The per-topic guides are the detail.

## Saving, permissions and bookmarks

- **Save settings** at the bottom saves the whole form. **Reload** discards what you
  typed and reads the saved values again. **Send test webhook** next to them tests
  your webhook destinations.
- Settings need an **admin**. Other roles can open the page but cannot save. With
  multi-tenancy on, only the platform operator saves instance settings, and a tenant
  admin gets "Instance settings are managed by the platform operator". Roles and their
  permissions are on the **Admin → Users** page: see [users-and-roles.md](users-and-roles.md).
- A few switches decide who can do what. Changing change approval, the roles that
  need MFA, SSO-only sign-in, the IP allowlist, the audit-log sink, retention or
  forwarding, tenancy enforcement, the litigation hold, switching SCIM on or
  setting its token, or turning single sign-on or LDAP on or changing which
  provider or directory it trusts asks you to confirm your password or a one-time
  code first (a "step-up"). So does restoring a backup, from a file or from the S3
  bucket, and restoring a configuration revision that changes one of these. The
  confirmation stays valid for ten minutes. An API key cannot step up, so it cannot
  change these switches.
- Blank a threshold field to go back to its default.
- A few secrets can come from an environment variable of the server instead of the
  form: the SMTP password (`RP_SMTP_PASSWORD`), the LDAP bind password
  (`RP_LDAP_BIND_PASSWORD`) and the Proxmox token secret (`RP_PROXMOX_TOKEN_SECRET`).
  The page then locks that field and says where the value comes from. The secret key
  of the S3 backup copy is only ever read from `RP_BACKUP_S3_SECRET_KEY`: the
  Backups tab has no field for it. See [environment-variables.md](environment-variables.md).
- Every tab has an address you can bookmark: `#settings/general`,
  `#settings/install`, `#settings/dashboard` (Alerting), `#settings/alertparams`,
  `#settings/ignored`, `#settings/notifs`, `#settings/mailbox`,
  `#settings/integrations`, `#settings/proxmox` (Virtualization), `#settings/ai`,
  `#settings/security`, `#settings/backups`, `#settings/tickets` and
  `#settings/advanced`.
- Every change that alters something is kept in **Advanced → Configuration history**,
  and you can restore an earlier state from there.

---

## Setup

### General
The instance basics:

- **Server identity.** The server name (up to 80 characters; shown in the page
  title, push notifications and webhook payloads), an optional **login banner**
  shown above the sign-in form, and an optional **fleet-wide note** shown on the
  dashboard. The banner and the note take up to 2,000 characters.
- **Default poll interval** (10 to 3600 seconds, default 60). How often newly
  enrolled agents check in. Existing hosts keep theirs. Change those from the host
  drawer.
- **Online TTL** (150 to 7200 seconds, default 300). A host with no heartbeat for this
  long counts as offline. The limit for a host is never shorter than its own poll
  interval times **Offline after N missed polls** (5 by default, under **Alert
  parameters → Reachability**) plus 10 seconds, so a slow poller does not flap. Keep
  the TTL at least twice the poll interval. A lower value than 150 is refused.
- **Monitor check interval** (60 to 3600 seconds, default 300). Cadence for the
  monitors the server runs, and for the ones a satellite or a host runs for it. The
  **Allow monitoring of internal / loopback targets** switch lets a monitor probe
  loopback addresses, which means services on the RemotePower host itself. It is off
  by default so a monitor cannot be used to probe the server. Link-local and cloud
  metadata addresses are refused whatever the switch says, and LAN addresses are
  always allowed. See [monitors.md](monitors.md).
- **Wake-on-LAN.** The broadcast address (default `255.255.255.255`) and UDP port
  (default 9) for magic packets.
- **RDP remote access.** Off by default. Lets you reach a Windows host's desktop from
  the host drawer through an SSH tunnel to your own RDP client.

### Install
- **Getting started.** A checklist of the essentials for a new install. Each step
  shows your current state and links to where to do it.
- **Install update.** Compares the running version with the latest release.
  **Guided self-update** runs an update script you name, and **Restart server**
  restarts the app server when your install allows it. See
  [upgrading.md](upgrading.md) and [install.md](install.md).

---

## Monitoring

### Alerting
Detection and escalation rules that are not plain thresholds: **brute-force
detection**, **quiet hours** (hold non-critical notifications overnight),
**after-hours activity detection**, **service-dependency link alerts**, **on-call and
escalation tiers**, **backup file monitoring**, **process thresholds**, **log ignore
patterns** and the **channel routing** matrix that sets, for every alert kind,
whether it shows on Needs Attention, Recent Activity, the Alerts inbox or goes out
by webhook. See [alerts.md](alerts.md) and [oncall.md](oncall.md).
The same page holds **time periods**: named sets of hours that quiet hours, after-hours
detection, the ticket SLA clock and maintenance windows can share. See
[time-periods.md](time-periods.md).

### Alert parameters
The one filterable home for the numeric alert thresholds, the health-grade, risk
and reliability cutoffs, and the per-factor score weights. Blank a field to
restore its default. This is different from the Tuning page, which mutes noisy
alerts. See [alert-parameters.md](alert-parameters.md).

### Ignored items
Everything you hid or silenced, in one list: Needs Attention items you removed with
the **×** button, stale container rows, host rows you hid on the Containers page,
ignored CVEs, hosts you accepted on the CVE page and cleared log lines. **Restore** brings an item back, and
**Restore all** does it for a whole group. **Suppression rules** at the bottom silence
a whole kind of Needs Attention item for the fleet, a group, a tag or one host, so you
do not need one ignore per host. See [attention.md](attention.md).

### Notifications
Where alerts go:

- **Webhook destinations**, up to 20 at once, each with its own format
  (Slack, Mattermost, Rocket.Chat, Google Chat, Discord, Microsoft Teams, Telegram, Matrix, ntfy, Gotify,
  Pushover, Apprise, PagerDuty, Opsgenie, GitHub, Jira, ServiceNow, Zendesk or generic JSON) and an optional
  event filter. **Guide me** beside the list sets a destination up in steps. The single **Legacy webhook
  URL** field also works: RemotePower guesses its format from the address, and it has no
  per-destination event filter, so use a destination when you need one.
- **Email (SMTP)** and up to 20 **additional email routes**, each list with its own scope. **Guide me** beside the email form sets email up in steps, with
  ten presets (Gmail, Microsoft 365, Fastmail, Proton Mail Bridge, Brevo, Mailgun, SendGrid, Amazon SES, your own
  server and a local relay) and a test that sends a real message before anything is saved. See [wizards.md](wizards.md).
- **Per-event toggles** that switch each event kind on or off.
- **Webhook log**, with recent deliveries and the dead-letter queue of deliveries
  that failed for good.
- **Alerts inbox**: whether acknowledging asks for a comment, and whether every
  signed-in user may acknowledge, resolve and assign alerts (on by default). **Incident
  auto-promotion** opens a status-page incident when the same alert fires on many
  hosts at once (off by default; the default is 5 hosts).
- **Healthchecks.io watchdog** (off by default; a ping every 60 seconds, set between
  30 and 3600) and the **reboot and shutdown guardrail**, a cap on how many hosts, or
  what share of the fleet, one batch may restart or power off (0 turns each cap off).

Secrets such as webhook URLs and SMTP passwords are stored on the server and never
shown again. Type a new value to change one. See [webhooks.md](webhooks.md).

### Mailbox monitor
Counts messages in a mailbox without IMAP or SMTP. Pick a Linux host and give it the
absolute paths of the directories to watch (up to 20, each up to 512 characters). The
agent counts the files in each (in a Maildir, the `new` folder holds one file per
unread message). You can show the count on the dashboard and set a threshold that
fires a webhook.

---

## Connections

### Integrations
Everything that connects RemotePower to other systems:

- **Homelab software integrations** and **connector plugins** (third-party
  connectors dropped into `connectors.d/` on the server, with no upload from the
  browser).
- **Cloud import** (AWS EC2, Azure, Google Cloud, Hetzner, DigitalOcean), **metrics push** (Prometheus),
  and **GitOps** for drift profiles.
- **Status endpoint** and **Public status page**, see
  [status-board.md](status-board.md).
- **Inbound webhooks and syslog** tokens, **SNMP trap rules** and **relay
  satellites**.
- Identity: **OIDC** (**Guide me** on its card sets it up in steps, with a note per provider), **SAML 2.0**, **SCIM** provisioning and **LDAP/LDAPS**, see
  [sso.md](sso.md).
- **SIEM event streaming**, **OpenTelemetry (OTLP)** export and **browser push
  notifications**.

Every outbound call goes through the SSRF-safe path. Instance URLs and secrets are
admin-only and withheld on read. See [integrations.md](integrations.md).

### Virtualization
The **Proxmox VE connection** (a token, plus a switch for reboot, clone and migrate
that is off by default) and the **VMware / OpenShift / Cloud Director** platforms
(VMware vCenter, VMware Cloud Director and OpenShift Virtualization): list guests,
power actions and snapshots. See [virtualization.md](virtualization.md).

### AI assistant
The AI provider, what is sent to it (hostnames and addresses are removed by
default, and journal text and command output are sent only if you tick them),
context, the knowledge index (RAG), limits (tokens per response and requests per
user per day), automatic alert triage, a connection test and prompt customization.
See [ai.md](ai.md) and [rag.md](rag.md).

---

## System

### Security
The trust-boundary controls and the security opt-ins:

- Access: **IP allowlist**, **change approval** (a second admin approves chosen
  commands), **account guardrails**, **password policy** (length, character classes, breach check, passwords
  remembered and a maximum age: see [security.md](security.md)), **session length**, **agent
  mutual TLS**, **agentless SSH**.
- **Account guardrails** hold the sign-in rules, and every one is off or unlimited
  until you set it: MFA for admins and for further roles you name, a default expiry
  for new API keys (0 to 3650 days, 0 = never), concurrent sessions per user (0 to
  1000, 0 = unlimited), an idle session timeout (0 to 43200 minutes, 0 = off),
  SSO-only sign-in, and the tenant that single-sign-on users land in. The **password
  policy** inside it has a minimum length (0 to 256, 0 = off), a rule that asks for
  three of the four character classes, a breach check, passwords remembered (0 to
  24) and a maximum password age (0 to 3650 days). The same section also sets the
  maximum number of enrolled hosts (50000 by default), the automatic rotation of the
  audit-chain signing key (0 to 3650 days, 0 = off), the availability SLO target
  (99.9 % by default), a button that rotates the key that signs compliance exports,
  the switch that blocks webhooks to link-local and cloud-metadata addresses (on by
  default) and **Notification sandbox mode**, which logs webhook and email deliveries
  and browser pushes without sending them (off by default). See [users-and-roles.md](users-and-roles.md).
- **Multi-tenancy**, its isolation-coverage report and the tenant list.
- **Audit log**, **audit log forwarding**, **compliance exports** and **Config as
  code**. See [audit-log.md](audit-log.md).
- Host checks and opt-in agent jobs: **security hardening**, **disk encryption** and
  **Secure Boot** checks, **listening-port and firewall audit**, **certificate file
  expiry**, **secrets-on-disk scanning**, **disk-usage explorer**, **regulated-data
  (PII) scan**, **canary files**, **container image scanning**, **service flap
  detection**, **Compose drift watch**, **Internet (WAN) watch**, **LAN service
  discovery (mDNS)**, **appliance config archive**, **warranty auto-lookup** and
  **login geolocation**.
- **Credential checkout** (just-in-time access to CMDB credentials), **UPS
  auto-shutdown**, **CVE details cache** (how long the details of an advisory are kept
  before they are read again when OSV.dev gives no change date: 1 to 90 days, 7 by
  default), **CVE counts** and **Package lists** (refresh a host's lists before each
  scheduled scan, see [patches.md](patches.md#refreshing-the-package-lists)).
- **Maintenance mode**, **Content-Security-Policy reporting**, **active sessions**.
- **Self-signed certificate**, **Import a certificate (.p12 / .pfx)** and the
  **Transport security (HSTS)** report.

Sign-in providers (OIDC, SAML, SCIM and LDAP) are on the **Integrations** tab, not
here. See [security.md](security.md) and [admin-guide.md](admin-guide.md).

### Backups
**Scheduled backup** (on or off, output folder, retention, an off-host folder, a copy
to an S3-compatible bucket, RPO and RTO targets, and **Test restore**), **Debug
logging**, and **Backup & restore**: a redacted ZIP export, a full backup of the data
directory (which can rebuild the whole server, so keep it private), **Restore…** from
a file and **Restore from S3…**. See
[self-monitoring.md](self-monitoring.md#restoring-from-a-backup) and
[backups.md](backups.md).

### Tickets
The built-in helpdesk: mailbox polling and threading, **auto-reply**,
**satisfaction survey**, **business hours** and holidays for SLA timing, **SLA
targets** per priority, **canned replies**, **recurring tickets** and the **customer
portal**. See [ticket-system.md](ticket-system.md).

### Advanced
Instance-wide switches. Read the hint before you change anything here.

- **Configuration history.** The last 10 states, with restore.
- **Optional modules.** Turn off what you do not use: Alerts, Tickets, Billing,
  Knowledge base, Compliance, Pentest, AI executor, Autonomous remediation, SSH
  Gateway, the MCP endpoint, Traffic and Detections. A disabled module disappears from
  the sidebar and its API stops answering. Nothing is deleted, and switching it back
  on restores your data. Alerts, Tickets, Compliance, Pentest and Autonomous
  remediation start on. Billing, Knowledge base, AI executor, SSH Gateway, the MCP
  endpoint, Traffic and Detections start off. With Alerts off the inbox records
  nothing, but webhooks, email and the activity feed keep working. The MCP endpoint
  lets an AI host ask this server about the fleet over HTTP, read-only, with the
  permissions of the API key it uses: see [mcp.md](mcp.md). Traffic and Detections
  are described in [traffic.md](traffic.md) and [detections.md](detections.md).
- **Provisioning, server-side execution**, the **agent push channel**,
  **white-label branding** (the product name, up to 40 characters; the default
  accent; a default look, which you can lock so that everyone uses it; and a default
  typeface), **audit-log retention** (90 days by default; older entries move to a
  compressed archive, and 0 turns that move off), the **storage backend** (JSON files, SQLite or
  PostgreSQL), **data retention and maintenance** and the **litigation hold**.
- **Your tenant's branding.** The name and accent that the users of one tenant see.
  A tenant's own administrator sets it here, and the platform operator can brand any
  tenant from the **Tenants** list on the Security tab.

---

## Related

- **Server Status** (RemotePower watching itself): [self-monitoring.md](self-monitoring.md).
- **Scaling** (PostgreSQL, the out-of-band scheduler, satellites): [scaling.md](scaling.md).
- **Roles and permissions**: [users-and-roles.md](users-and-roles.md) and
  [admin-guide.md](admin-guide.md).
- **The audit trail** and where it goes: [audit-log.md](audit-log.md).
- **Environment variables** of the server and the agents: [environment-variables.md](environment-variables.md).
- What changed in each release: [../CHANGELOG.md](../CHANGELOG.md).

## With multi-tenancy

With tenancy on, only the platform operator can save Settings: GitOps, metrics push and
every other page that acts on the whole installation belong to the operator. A tenant's
users read the global limits their own pages draw, the File manager switches and the
security policy switches, and nothing else of the settings document. A tenant's
administrator sets the tenant's own name and accent under **Advanced → Your tenant's
branding**.
