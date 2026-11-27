# Reports

**Business → Reports** produces a single **fleet posture report** — health
score, pending patches, open CVEs, host security posture, hardware health,
network exposure, threats and remote access, compliance, and what changed over
the last 30 days — as one export you can download on demand or have emailed on a
schedule. The page has two tabs: **Reports** and [**Capacity**](#the-capacity-tab).

**Where to find it:** **Business → Reports**. The **Reports** tab holds four cards:
**Fleet posture report** (the preview, the downloads, **Print / save as PDF** and **Evidence
pack**), [**Delivered report archive**](#delivered-report-archive), **Scheduled email delivery**
and **Custom reports**. The **Capacity** tab holds five: **Capacity**, **Agent integrity**,
**Resource anomalies**, **Software metering** and **Uptime (SLA)**. To see every card on one
page, set **Page sections** under **My Account → Appearance** to **One long page**.

## Posture report

- A live preview shows the health score, the hosts online, the pending patches, the
  critical and high CVEs and a pill for each compliance framework. Export the report as
  **JSON**, **CSV**, an **Excel** workbook or a **PDF**
  [(more below)](#excel-and-pdf), or open it as a printable page with **Print / save as
  PDF**. That page opens in a new tab (allow pop-ups for the site), carries your brand name
  when you have set one, and also lists the compliance frameworks and the configuration
  baseline checks.
- The patch figures also count the security updates among the pending ones, and the CVE
  figures count the findings that CISA lists as known exploited once the server has fetched
  that list *(8.0.2)*. The CVE figures also count the critical and high CVEs in the images of
  running containers, when the container-image scan is on *(7.5.0)*.
- The **evidence pack** bundles the posture report with the
  [compliance](compliance.md) baseline trend and an [audit-log](security.md)
  excerpt for the period into one JSON document — the artifact auditors ask for.
  The **Evidence pack** button asks for 90 days; the API takes any period from 1 to 366
  days. The excerpt holds the newest 2,000 entries of the period, and the pack carries an
  HMAC-SHA256 signature so a change to it can be detected. An admin or the
  **auditor** role can generate it, and generating it is audit-logged.
- A report for one customer site is a separate download; see [sites.md](sites.md).

## Host security posture

**Host security posture** counts the hosts you monitor with the host firewall inactive, a weak
SSH configuration (root login, password login or empty passwords allowed), automatic updates
off, disk encryption off (BitLocker, FileVault or LUKS), an operating system past its end of
life, a SQL Server on a release that is no longer patched, or browser extensions that deserve
a look *(the last three: 8.0.2)*. Each line shows *affected / reporting*, as described below.

## Hardware health and network exposure

Two sections answer the questions a customer asks about the machines themselves.

**Hardware health** counts, for the hosts you monitor, the ones with a
SMART-failed disk, a temperature over the limit, a UPS running on battery, or a
storage pool or array that is not healthy (ZFS, mdadm, Btrfs and the like).

**Network exposure** counts the hosts with a listening port reachable from the
world, and how many sockets that is. A socket you muted on the Exposure page is
accepted risk and is left out, the same as on the Checks page and in the risk
score. The ten most exposed hosts are listed with their ports.

Each line shows *affected / reporting*. A host that never sent the signal is not
in the second number, so silence is never counted as healthy, and a line no host
reports is left out. Names are listed up to ten per line. Hosts you do not
monitor are not counted. You see only the hosts your role and tenant allow.

The CSV and the emailed text carry these figures, and the **host security
posture** figures, as plain counts. The AI summary sees the counts and never the
host names.

## Threats and remote access

The **Threats & remote access** section answers two questions a security
reviewer asks of every report: *is anything attacking us*, and *who reached our
hosts remotely*.

- Hosts with a brute-force source over the alert threshold right now, and how
  many sources.
- Sources [IP intel](ip-intel.md) recorded in the last week, how many a
  reputation service lists as abusive, and how many of those are not blocked.
- Blocks currently in place and addresses reported in the period.
- What the [Detections](detections.md) rules found at their last sweep, when that module is
  on: how many hosts have a finding and how many findings are critical, high and medium.
- [SSH gateway](sshgw.md) sessions in the period, by how many people, to how
  many hosts.
- The five most attacked hosts.
- What the edge sources saw, when you can see the whole fleet: addresses seen at
  the edge, how many were reported, how many are in the Cloudflare IP list now,
  and the edge bans in force. The edge belongs to the installation, so a report
  for one site, or for a reader limited to some hosts or one tenant, leaves these
  rows out.

A count of zero still prints: "nothing attacked us" is a finding worth reading.
Every other figure is limited to the hosts the person generating the report can see.

## What changed in the last 30 days

Every other section is a live counter, so two reports a week apart can look the
same. The **period** block shows movement:

- Alerts opened and alerts resolved, the median time to resolve and the mean time
  to acknowledge.
- The health score and the compliance percentage against their values 30 days ago.
  A change shows only once the daily samplers hold a sample that old. The two come from the
  daily samples of the whole installation, so a report for one site, or for a reader limited
  to some hosts, shows the installation's trend and not its own.
- How many patch runs were recorded on your hosts in the period.

The report also carries the fleet's uptime over the same 30 days. That figure does not leave
out one-shot maintenance windows; the **Uptime (SLA)** card does ([sla.md](sla.md)).

## Scheduled reports

- **Scheduled email delivery** emails the posture report on a cron schedule (five
  fields, for example `0 8 * * 1` for Mondays at 08:00). It needs outbound email
  set up under **Settings → Notifications**. Leave the recipients empty to use the
  configured notification recipients, or list up to 50. The email holds the plain-text
  summary and no file; use a custom report to attach one. Only an administrator of
  the installation can change it.
- **Custom reports** save a named configuration: the sections you want, a format
  (JSON, CSV, Excel or PDF, attached to the email), a cron schedule, recipients, an optional
  **Site** and webhook destinations. A report for one site covers only that site's
  hosts, which is how you send a customer a report of their own hosts. The sections are
  **Hosts**, **Health score**, **Needs attention**, **Patches**, **CVEs**, **SLA / uptime**,
  **Compliance**, **Period activity**, **Security posture**, **Hardware health**,
  **Network exposure**, **Threats & remote access** and **AI summary**. The editor asks for at
  least one section; a definition saved through the API with none holds every section except the
  AI summary. A report can go to the destinations you set up under **Settings → Notifications**
  instead of, or as well as, email; a destination gets the plain-text summary, and the file goes
  by email only. With no recipients and no destination, the configured notification recipients
  get it. Each saved report has **Download**, an edit button and a delete button that you can
  undo for a moment. You can save up to 30, with up to 50 recipients and 20 destinations each.

## Excel and PDF

The report can be downloaded, and a custom report can be emailed, as an **Excel** workbook (`.xlsx`) or as a **PDF**. Both hold the same figures as the CSV: they are written from
the same list of rows, so the three cannot disagree.

- **Excel.** One sheet, **Posture report**, with the columns Section, Metric and Value, then the hosts with the lowest score under their own header. A figure is a number, so you can
  sort and sum it. Text stays text: a host called `=1+1` shows as `=1+1` and is never calculated. The header rows are bold and the first row stays in view when you scroll.
- **PDF.** A4 pages with the figures grouped under the name of their section, the hosts with the lowest score as a table, and a page number on every page. It uses the two fonts
  every PDF reader has, so nothing is embedded and a file is a few kilobytes. A character outside the Western European alphabets (Chinese, Arabic, Hindi, an emoji) prints as `?`;
  the Excel workbook and the JSON keep it.
- Both are on the **Fleet posture report** card of the Reports page, on a site's row (**Report (Excel)**, **Report (PDF)**), in the **Format** of a custom report and, through the API,
  for a report in the [delivered report archive](#delivered-report-archive) (`format=xlsx` or `pdf`): an archived delivery downloads with the figures that were sent, and the document is dated
  the day it was delivered. The archive table on the page offers **JSON** and **CSV**.
- A report you email as Excel or PDF still has the plain-text summary in the body, as it does for CSV. If the file cannot be made, the email goes without it and the
  server log says why.

## Delivered report archive

Every scheduled report RemotePower **sends**, by email or to a webhook
destination, is kept on the **Delivered report archive** card of the **Reports** tab. Reports you
download or print on demand are not archived; only deliveries are. The table lists when it was
delivered, the report, its kind (a scheduled report or a custom one), its scope (the whole fleet
or a site) and the health score it carried.

This exists because a past-dated posture report cannot be reconstructed. Fleet
health and fleet compliance % are sampled daily, but **CVE counts, patch backlog
and per-framework control pass/fail keep no history at all** — so "the posture
report as it stood at the end of Q1" has exactly one possible source: the copy
of the report that was sent at the time.

- **As of** a date (with **Find**; **Show all** lists everything again) returns the nearest
  delivery **at or before** the end of that day, in your time zone — never after. A report
  generated a week later would look like an answer and is not one.
- Each row has **JSON**, **CSV** and **Delete** buttons, and the API also gives Excel and PDF, all
  from the stored copy, so the figures are the ones that were sent.
- The archive keeps the newest 60 reports, and no more than 4 MiB in all. The
  list says how many older reports have aged out, so you can see coverage rather
  than assume it.
- Deleting one is a hard confirm, not an undoable action: it is the only copy.
- Reading is available to admins and the **auditor** role, and only to full-access
  ones: a stored report is a whole-fleet snapshot with no scope to filter on, so a
  role limited to some hosts and a tenant's administrator get a 403, and the card is
  hidden from them. Deleting is admin-only.
- The **evidence pack** includes the archive index for its period. Note that
  the pack's `posture` block is the *current* fleet posture at generation time,
  not an end-of-period snapshot — the pack states this in a `posture_note`
  field, and its period coverage comes from `compliance_history`,
  `audit_excerpt` and `archived_reports`.
- The archive index and the compliance history describe the whole installation, so only a
  full-access role gets them in the pack. For a tenant's administrator, and for a role or key
  limited to some hosts, both are empty and the pack says so in a `limits` field. The same
  holds for the health and compliance history on the Home, Health and Compliance pages and the
  `period` block of the posture report: a limited caller sees the health history of its own
  hosts, and no compliance history.

## AI summary

A report definition can include an optional **AI summary** section. It opens the
report with a short plain-prose paragraph — whether the fleet is in good shape
and how that compares to the previous period, the one or two things driving the
numbers, and what (if anything) needs a decision from the reader.

It exists for the person a report is usually *for*: the manager or the customer,
who never logs in and reads the top of the document rather than the figures.

Practical notes:

- **Off by default and opt-in per report.** It costs provider tokens on every
  delivery, so it is not part of the "no sections chosen = everything" default.
- **Needs AI enabled** under Settings → AI assistant. With AI off, the email says
  *AI summary unavailable* and gives the reason.
- **Only the report's own figures are sent** to the provider — health, host
  counts, attention counts, patch and CVE totals, SLA, compliance, the period
  deltas. Never the per-host rows, so a hostname or IP cannot leak through it.
  Your AI privacy redaction settings apply on top of that.
- **A provider outage costs the paragraph, not the report.** The email says
  *AI summary unavailable* with the reason, rather than silently arriving
  without one.
- It is written first in the emailed text, and it is in the JSON of a custom report you
  download. The CSV, Excel and PDF files and the printable page do not carry it.

## The Capacity tab

The second tab of the Reports page holds five cards. They read the same data as the
rest of the product. Two let an administrator save a setting, the software meters and the SLA
targets; the rest change nothing. All but **Capacity** have a button that downloads the table
as CSV.

- **Capacity** — the average and the highest CPU, memory and swap use across the
  online hosts you monitor (the card says how many it counted), the fleet's disk use in
  total, and the top five hosts for CPU, memory and disk (the fullest mount counts for disk).
- **Agent integrity** — each agent reports the hash of its own program, and the
  server compares it with the published build. The pills count *verified*,
  *mismatch* and *unknown*; the table lists only the hosts that are not verified. Hosts
  without an agent and hosts you do not monitor are not counted. A
  mismatch on the current version means a changed, damaged or half-updated agent.
- **Resource anomalies** — hosts whose latest memory, swap or disk reading is far
  from their own recent baseline: a mean and spread per host, flagged at 2.5
  standard deviations. Tick **Seasonal baselines** to score each host against its
  matching day of the week and four-hour block; it falls back to the flat baseline
  until about two weeks of data exist. A host needs at least seven daily samples before it
  can be flagged. `GET /api/fleet/anomalies?z=` takes a threshold from 1.5 to 6.
- **Software metering** — install counts of named software against the licences you
  own, from the package inventory. Enter one line per item as `name = limit`, optionally
  `@ cost` for what one licence costs and `| alias1, alias2` to fold name variants into
  one entry (`nginx = 10 @ 49.99 | nginx-core`); a limit of 0 only counts. A name matches,
  without regard to case, every package whose name contains it, so `nginx` also counts
  `nginx-common`. An entry over
  its limit is flagged, and *reclaimable* counts hosts where the software is installed but
  not seen in running processes or listening ports. It counts the applications of Windows
  and macOS hosts too. Those are never
  reclaimable: an application is listed under its title (`Google Chrome`) and runs under
  another name (`chrome.exe`), so the two cannot be compared. You can track up to 100
  items. **Save & scan** needs an administrator. See [Licence cost](#licence-cost) for the money columns.
- **Uptime (SLA)** — per-host and fleet uptime over 7, 30 or 90 days, with each host's SLA
  target and error budget, a search box and an **SLA targets** editor for an administrator;
  see [sla.md](sla.md).

### Licence cost

The limit of a software meter is the number of licences you own. For each item the table shows
the installs (**Installed**), the licences you own (**Owned**), how many installs are above
them (**Short by**) and how many licences are above the installs (**Spare**). A limit of 0
means "just count": nothing is owned, so nothing is short or spare.

Give an item a cost and the table adds **Unit cost**, **Cost to buy** (what the installs
above your licences would cost) and **Cost to reclaim** (what the spare licences cost), with a
**Fleet total** under the table. A cost is an amount from 0 to 1,000,000 with at most two
decimals (`49.99`); anything else, such as three decimals, a minus sign or `1e3`, is refused
and nothing is saved. Through the API, `NaN`, `Infinity`, `1e999` and a whole number of 21
digits or more are refused too (a JSON reader turns them into null, which would otherwise read
as no cost); for no cost, leave the cost out or send `null` or an empty text. A cost of 0 is a
free item and shows 0.00. An item with no cost shows no amount (a dash, not zero) and is left
out of the cost totals; **Rules without a cost** says how many rules that have a limit have no cost. Amounts are exact to the cent,
and the currency is the one in the billing settings (USD until you change it).

Costs are money of the organisation that runs the installation, so only an administrator and the
finance role of that organisation see them. Everyone else sees the counts, for the hosts they
may see, and no cost column; the settings they read (`GET /api/config`) carry no cost either. A
tenant's administrator reads the installs of its own hosts against the licences, and no price.

The table's **CSV** button downloads the same columns in the same order: `software`,
`installed`, `owned`, `unit_cost`, `shortfall`, `shortfall_cost`, `surplus`, `surplus_cost`,
`reclaim` and `currency` (the three cost columns and the currency only for a user who sees
costs). `GET /api/inventory/metering` returns the rows and a `totals` object, with the
amounts as text with two decimals.

## API

| Endpoint | Purpose |
| --- | --- |
| `GET /api/report/fleet` | The posture report. `format=csv`, `xlsx` or `pdf` for a file, `sections=a,b` to pick sections (`devices`, `sla`, `patches`, `cve`, `health`, `attention`, `posture`, `hardware`, `exposure`, `threats`, `compliance`, `period`; add `summary` for the AI paragraph) |
| `GET /api/report/site/{id}` | The same report for one site, with the same `format` values |
| `GET /api/report/evidence` | The evidence pack. `days=` sets the period, `format=download` saves it as a file |
| `GET /api/report/archive` | The delivered report archive. `since=`, `until=` or `as_of=` (epoch seconds) narrow it |
| `GET`, `DELETE /api/report/archive/{id}` | One archived report (`format=csv`, `xlsx`, `pdf` or `download` for the JSON file), or delete it |
| `GET`, `PUT /api/report/schedule` | The scheduled email delivery |
| `GET`, `POST /api/report/definitions` and `DELETE /api/report/definitions/{id}` | The custom reports |
| `GET /api/fleet/capacity`, `/api/fleet/agent-integrity`, `/api/fleet/anomalies`, `/api/fleet/sla`, `/api/inventory/metering` | The Capacity tab. The software meters are saved with `POST /api/config` (`software_meters`) |

## Related

- The underlying scores come from [health](health-score.md),
  [patches](patches.md), [CVE findings](cve.md) and [compliance](compliance.md).
- Per-customer **billing** invoices are separate — see [time & billing](time-billing.md).

## Permissions

Any signed-in user can view and export the posture report, limited to the hosts
their role and tenant allow. The evidence pack and the delivered report archive
are for admins and the **auditor** role, and deleting an archived report is
admin-only. Changing the schedule or the custom reports is admin-only.

## With multi-tenancy

Report definitions and the schedule are the operator's: they mail fleet-wide reports. With tenant isolation on, only users of the default tenant can read them, and only the platform operator can change them. A tenant's administrator still gets the fleet report and the evidence pack for its own hosts.
