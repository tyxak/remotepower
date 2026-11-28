# Bulk operations

Run an operation across many hosts at once. Open it from the **Bulk actions** button on the Hosts page, from the command palette (`/` or `Ctrl/Cmd-K`, then "Bulk actions"), or from the checkbox batch bar on the Hosts page.

The batch bar on the Hosts page (tick some rows, or press **Select all matching filters**) has its own
buttons: **Shut down selected**, **Reboot selected**, **Upgrade packages**, **Update agent**, **Run script**,
**Edit attributes** (group, site, tags, monitoring, update channel and poll interval; the **Site** box takes the
site's id, see [Typing a site](sites.md#typing-a-site)), **Tags** and **Delete**.
**Bulk actions** is the dialog described below, which picks its targets by a filter instead of by ticked rows.
With [change approval](approvals.md) on, a reboot, a shutdown, a package upgrade or an agent update waits for a
second administrator instead of being queued.

## Available operations

| Action | API | Notes |
|---|---|---|
| Upgrade packages | one batch call, `POST /api/upgrade-device` | apt/dnf/yum/pacman, the agent picks the right one. Needs the `patch` permission. |
| Update agent | one batch call, `POST /api/update-device` | Batch bar only. Needs `patch`. A host whose agent version the server flags as incompatible is refused, and the batch bar offers to force it. |
| Upgrade mode: Standard or Extended | per-host `PUT /api/devices/{id}/upgrade-mode` | Administrator. Apt hosts only; a host that is not apt is counted as skipped (see [patches.md](patches.md#upgrade-mode)) |
| Reboot | one batch call, `POST /api/reboot` | Needs `reboot`. The dialog asks you to type `RUN`. |
| Shut down | one batch call, `POST /api/shutdown` | Needs `shutdown`. The dialog asks you to type `RUN`. |
| Force package scan | per-host `POST /api/devices/{id}/scan-packages` | Administrator. Useful before a CVE re-scan |
| Force ACME rescan | per-host `POST /api/devices/{id}/acme/force-rescan` | Administrator. After issuing or renewing via CLI. Linux hosts only: any other host counts as failed. |
| Edit attributes | `POST /api/devices/bulk-attrs` | Admin only. One atomic call for up to 1,000 hosts. A field you leave blank is left unchanged. |
| Bulk delete | `POST /api/devices/bulk-delete` | Admin only. Removes up to 1,000 hosts in one audited call. |
| Bulk tag | `POST /api/devices/bulk-tags` | Admin only. Add and/or remove tags across the selection (a host keeps at most 10 tags). |

**Known issue.** The *Upgrade packages* option of the **Bulk actions** dialog posts to a route that does not
exist and ends with an error. Use **Upgrade packages** on the batch bar, or the API call above.

## Filtering targets

The modal lets you scope to a subset:

- **All monitored** — every host that is not marked unmonitored. This is the default.
- **By group** — hosts that share a group label. Hosts with no group are listed together under a group called `devices`.
- **By tag** — hosts carrying a specific tag. The modal lists the first 12 distinct tags it finds (see [tags-and-groups.md](tags-and-groups.md)).
- **By smart group** — the members of a saved smart group, shown as `smart:<name>` (see [sites.md](sites.md)).

The number beside a filter counts every host in it, unmonitored hosts included (a smart group's number leaves them out),
but the run only targets monitored hosts. The preview line shows exactly which hosts will receive the command (the first
ten names, then "+N more"), so there's no surprise. If the preview is empty, the filter excluded everything — Run answers
"No targets", so adjust the filter first. The dialog works on the hosts the Hosts page has loaded, so open Hosts once if it
says no hosts are loaded.

## Safety

In the **Bulk actions** dialog, **reboot and shutdown** require typing the text `RUN` in a follow-up prompt. The other actions just
need a one-click confirm. The Hosts-page batch bar asks for a confirmation without the typed word. Its dialog lists the selected
host **names** (the first eight, then "and N more"), not just a count, so you can catch a mis-selection before anything is queued.

A reboot or shutdown of several hosts is also held back by the **blast-radius guardrail** when you have set a limit (**Max hosts
per batch** or **Max % of fleet per batch**, off by default; see [fleet-management.md](fleet-management.md#reboot-shutdown-wake-on-lan)).
The batch bar then asks whether to proceed anyway. The dialog shows the refusal as an error, so use the batch bar for a large
batch you mean to run.

Reboot, shutdown and upgrade go out as a single API call and are queued atomically under one lock server-side. A quarantined
host, an agent in audit mode and a host whose queue is full are refused by name while the rest are queued, and the toast
says how many went through and why the others did not. Each batch is also kept as a job record for an hour. The per-host
fan-out actions (force package scan, force ACME rescan, upgrade mode) are queued one request at a time — if the page closes
mid-way, the remaining hosts are skipped. Sample one host's `command_executed` event in Recent Activity to confirm the round trip completed.

## Audit trail

Every queued command is recorded in the command history (**Fleet → History**, see [command-history.md](command-history.md)) with the actor, host and command, and fires a `command_queued` event into the activity feed — so a bulk run leaves one row per target host. With change approval on, a batch is parked instead: each host becomes its own pending approval, and nothing is recorded as queued until it is approved. Edit attributes, bulk tags and bulk delete write one audit entry for the whole call (`devices_bulk_attrs`, `devices_bulk_tags`, `devices_bulk_delete`) with the number of hosts they reached. While the server is in maintenance mode a reboot, shutdown or upgrade batch is refused whole (503).

The [audit log](audit-log.md) holds one entry for each request. A reboot, a shutdown, an agent update and a package upgrade write `device_reboot`, `device_shutdown`, `device_update` and `device_upgrade`. The entry has the account, the number of hosts and the first eight host ids. The entry is written when the request arrives, so a request that a quarantined host or the blast-radius guard refuses leaves one too. A bulk delete writes `devices_bulk_delete` with the number of hosts removed and the name and id of the first twelve.

## When to prefer this over a script

The bulk modal is for ad-hoc operations across the UI's mental model — "patch everything in production today" or "force ACME rescan on the four web servers because I just renewed certs". It's not a replacement for:

- **Scheduled maintenance** — use **Scheduling → Schedule** (see [schedule.md](schedule.md)); it has cron-like recurrence and maintenance windows
- **Staged rollouts** — use **Patching → Rollouts** (see [rollouts.md](rollouts.md)): ordered rings (canary, pilot, broad) with a health gate between them
- **Recurring health checks** — use the existing custom-scripts feature

## Limits

- The per-host actions (force package scan, force ACME rescan, upgrade mode) are sent one host at a time, so a large selection takes a moment to queue.
- No "wait for completion" — the modal closes once commands are queued. Watch Recent Activity or the host drawer for execution results.
- No undo once a command has been *delivered* — but while it's still waiting, **Automation → Command Queue** shows every pending command per host and lets you cancel one or clear a host's whole queue (`DELETE /api/devices/<id>/command-queue`).
