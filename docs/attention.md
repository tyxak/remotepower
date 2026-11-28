# Needs Attention

**Monitoring → Needs Attention** is the live list of everything the fleet is
raising right now. The Home dashboard summarises it in a card; this page is the
whole list.

## Needs Attention vs Recent Activity

Two surfaces with very different semantics.

- **Needs Attention** = "fix this NOW". Items whose underlying state is
  broken at this moment.
- **Recent Activity** = event log. Things that happened — transitions,
  dispatches, acknowledged alerts.

A service that went down at 14:30 and came back at 14:35 shows in **Recent
Activity** (two events: `service_down` then `service_up`) but disappears from
**Needs Attention** the moment it is healthy again.

This split exists because reading a "today's events" feed to work out current
state is exhausting and error-prone. Needs Attention is worked out from the
current state of the fleet, so an empty list means nothing is broken right now,
apart from what you hid with one of the [four ways](#four-ways-to-quiet-an-item).
Three kinds are the exception. They come from events and stay for 24 hours by default (see
[Items that come from events](#items-that-come-from-events)).

| Surface | Source | What it shows |
|---|---|---|
| Needs Attention | the current state of the fleet, worked out when you load it (`GET /api/attention`) | Things that are broken now |
| Recent Activity | the event log (`GET /api/fleet/events`) | The newest events the fleet fired |

The activity log keeps the newest 1,000 events. Every event that would go to a webhook is
recorded in it, whether or not you have set a webhook URL. It leaves out the events of hosts you
set to unmonitored, and a role scoped to part of the fleet sees only the events of its own hosts
and the ones that name no host.

## The page

The card on the dashboard shows the **first ten** items, worst first, and below them how many
more there are with a link through to the full list. Everything else is here. Hosts you set to
unmonitored and agentless hosts raise no items.

- **One row per item** — severity, kind, the host it belongs to, and the
  one-line detail. Columns sort; the ordering for severity is by rank
  (critical > warning > info), not alphabetically, because alphabetical would
  read critical < info < warning.
- **Filters** for severity, kind and host, plus a free-text box over host,
  kind and detail. The per-severity totals above the table double as one-click
  filters. The kind and host pickers are rebuilt from the loaded rows on each
  refresh, so they only ever offer values that actually occur — and they keep
  your current selection if it still exists, because a kind can vanish between
  refreshes precisely *because* you just fixed it.
- **Refresh** loads the list again, and the page reloads itself every minute while it is open.
  The server keeps the list for up to 10 seconds, so something you just fixed can take a moment
  to clear. A change to the ignore list, the alert mutes, the settings or a maintenance window
  shows at once.
- **The same per-item actions as the card**: jump to the page the item is about (the eye button
  on this page, a click on the row in the card), **Investigate** (the magnifier: diagnostic + AI
  suggestion, see [Mitigation](mitigation.md); it appears for the [kinds that have a
  playbook](#all-attention-kinds) when the item has a host), **Snooze** for 24 hours (the bell),
  **×** to ignore until you restore it, and for `log_alert` items an "open Logs filtered to this
  host and unit" shortcut plus a clear-this-line control. Snooze and **×** need an administrator.
- **Nothing is queued.** The list is recomputed from current fleet state on every
  load, so an item disappears the moment its cause clears — there is no "resolve"
  button because there is nothing stored to resolve. The three kinds that come from events are
  the exception.
- The list is **scoped to what you can see**. A role- or key-scoped operator
  gets only items for their own hosts, and the items that name no host (a
  certificate watch, a monitor, a Proxmox guest, an API key), which belong to the installation.
  A tenant's user gets only the items that name its own hosts.

`GET /api/attention` returns `{items, counts, total}` — `counts` is the
per-severity tally, `total` the number of items after scoping. The response also carries `fp`
and `ts`, which the server uses to cache the list.

## How an item relates to alerts, mutes and health

The same trouble can also sit in Alerts and Checks. [Problems](problems.md) joins the three into one list, each
problem once, and says whether the host still reports a problem you resolved.

An item whose host has alerts for the same kind of problem can say so beside its summary: **Alert resolved, still
failing** when someone closed the alert and the host still reports the problem, or **Alert resolved, waiting for the
host** until the host has reported since. An item with an open alert carries no tag. A bar above the table links the
four pages. The API adds this as `problem` on each item of `GET /api/attention?problems=1`; without the parameter
nothing is built, so the dashboard card costs what it did.

An item is `{severity, kind, device, device_id, summary}` plus an `_ignore_key` (a hash of the
kind, the host name and the summary text), and `mitigation_kind` / `mitigation_target` when a
mitigation playbook exists for that kind. `log_alert` items add `unit`, `samples`, `pattern`
and `ts`.

**Kinds are not events.** A `kind` is a UI grouping (`av_posture`, `hardware`);
a webhook `event` is what actually fires (`av_infected`, `smart_failure`). They
are separate namespaces that only sometimes share a name, so `_NA_MUTE_EVENTS`
maps `(kind, severity)` → the events that item represents. Severity is
load-bearing in that map: muting `av_warning` must not also hide an
`av_infected` item of the same kind.

**Health is derived from these items, and only from these items.** Every
monitored host starts at 100 and loses points per item by severity (25 for a
critical, 8 for a warning, 2 for an info by default — tunable under Settings →
Alert parameters → Health score weights); the fleet score is the mean over monitored hosts. That is
why silencing an item *lifts the score*: there is exactly one source of truth for
"what is wrong", and the score cannot disagree with the list. It is also why an
item you have no way to silence permanently depresses a host's score — see the
`_NA_MUTE_EVENTS` warning under [Adding new kinds](#adding-new-kinds).

The per-asset **risk** score is a separate lens (security posture) and does not
blend into health. See [health-score.md](health-score.md) and [risk.md](risk.md).

### Four ways to quiet an item

| Mechanism | Scope | Where |
|---|---|---|
| Channel routing | a whole kind, fleet-wide, per channel | Settings → Alerting → Channel routing: untick *Needs Attention* for that kind |
| Ignore / snooze | one item | the × (kept until you restore it, reviewable under Settings → Ignored items) or the bell (24 h) on the row |
| Suppression rule | a kind across the fleet, a group, a tag or one host | Settings → Ignored items → *Suppression rules* (`/api/na-suppress`) — one managed entry instead of 500 per-item ignores |
| Alert mute | one `(host, event)` pair | [Alert tuning](alert-tuning.md) — also silences the inbox, webhooks, e-mail and push |

They are applied in that order when the list is built, and each one also removes the item's
deduction from the health score.

A snooze or an ignore belongs to the item, not to its figures. The key leaves out
the numbers that move: a percentage, a length of time (`Offline for 12 min`, `in 9
days`), a score out of 100, a load, and the count that opens the line (`3 pending
package updates`). A snooze of `Offline for 12 min` still holds at `Offline for 40
min`, and an ignore of `83% used` still holds at `84% used`. A number that names the
thing (a mount, a port, a version, a fingerprint, a date) stays in the key, so an
item about another mount or another port is a new item, and so is the same item at
another level (`warning` and `critical`). An ignore made before 8.0.2 holds as long
as the text of the item is the text it was made for. An ignore whose item has not shown up for three days is removed by an hourly sweep, and an ignore for a removed
host goes with the host.

A [maintenance window](maintenance.md) in its default mode holds outbound notification (webhook
and e-mail delivery) and does not remove an item from this page. A window set to **Raise no alerts
at all** also leaves the items it covers off this page, and off the health score, until it ends:
for the hosts it applies to, the kinds `offline`, `cpu`, `memory`, `swap`, `disk`, `container`,
`service_down`, `failed_units`, `patches`, `reboot`, `cve`, `drift`, `backup` and `log_alert`. An
item that names no host stays.

## All attention kinds

These produce a Needs Attention item while the underlying condition is active. Anything else in
the event log is past-tense only. The last column names the alert events you can
[mute](#four-ways-to-quiet-an-item) for a host to take the item off the list. A dash means no alert
mute reaches the item.

| Kind | What raises it | Severity | Alert mute |
|---|---|---|---|
| `offline` | The host has sent no heartbeat for the Online TTL (**Settings → General → Online TTL**, 300 seconds by default). A host that never reported is not listed. | critical | `device_offline` |
| `patches` | The host reports pending package updates. A warning at or above the **Pending updates warn ≥** count (**Settings → Alert parameters → Capacity & forecast**, 20 by default), info below it. | info / warning | warning items: `patch_alert`, `patch_sla_violation` |
| `cve` | The CVE scan has findings for the host that you have not accepted or ignored: critical when any is critical, warning when any is high. With **Settings → Security → CVE counts** set to count only CVEs an update or a reboot can fix, CVEs that no update can clear and that are not known to be exploited are left out. | warning / critical | `cve_found` |
| `drift` | One or more watched config files differ from the baseline. | warning | `config_drift`, `drift_detected` |
| `mailbox` | A mail folder the agent watches on the host holds more messages than its threshold. | warning | `mailbox_threshold` |
| `brute_force` | One source address has more failed logins than the threshold (20 by default) inside the window (5 minutes by default), under **Settings → Alerting → Brute-force detection**. | critical | `brute_force_detected` |
| `snapshot` | A Proxmox snapshot is at least **Proxmox snapshot (days)** old (**Settings → Alert parameters → Storage & backup**, 7 by default). | warning | `snapshot_old`, `snapshot_stale` |
| `backup` | A watched backup file is older than its limit or missing. | critical | `backup_stale`, `backup_verify_failed`, `backup_size_anomaly` |
| `disk` | A mount is over its fill line, a disk stays busier than its line, a drive is over a temperature line, or a mount is forecast to fill within **Disk fill ETA** days (**Settings → Alert parameters → Capacity & forecast**, critical at 7 days and warning at 21 by default). | warning / critical | warning: `metric_warning`; critical: `metric_critical`, `disk_predict_fail` |
| `cpu` | The load average per core, or the share of the CPU time spent waiting for storage (I/O wait) or taken by the hypervisor (steal), is over its line. | warning / critical | `metric_warning`, `metric_critical` |
| `tls` | A watched certificate has expired or expires within 7 days (critical) or within 30 days (warning), or its DANE check fails (warning). A probe that could not connect raises nothing. | warning / critical | — |
| `cert_files` | The certificate files a host's services read: one item per host, critical when a file has expired, a warning when one expires inside the window. | warning / critical | `cert_file_expiring` |
| `reboot` | The host reports a pending reboot: `/run/reboot-required` on Debian and Ubuntu, the pending-reboot flags on Windows. | warning | `reboot_required` |
| `agent_version` | The agent's version differs from the server's. | info | — |
| `service_down` | A watched systemd unit is not active: critical when it has failed, warning for any other inactive state. | warning / critical | `service_down` |
| `failed_units` | The host reports systemd units in the `failed` state. | warning | `failed_unit` |
| `monitor_down` | The last probe of a monitor failed. | critical | — |
| `custom_script_fail` | A custom script's latest result is not zero. A script read as a plugin that reports critical is critical. | warning / critical | `custom_script_fail` |
| `custom_check` | A custom check's latest result is warning or critical. | warning / critical | `custom_check_failed` |
| `inode` / `fd` / `conntrack` | The share of a mount's inodes, of the file descriptors or of the connection tracking table in use is over its line (**Settings → Alert parameters**). The text names the mount and the value. | warning / critical | `metric_warning`, `metric_critical` |
| `mount` | A mount from the host's fstab is not mounted (warning), or a mounted network share does not respond (critical). | warning / critical | `mount_issue` |
| `hardware` | A disk fails its SMART check (critical), or a newer kernel is installed and a reboot applies it (warning). | warning / critical | critical: `smart_failure`; warning: `kernel_outdated` |
| `reliability` | The reliability scorer rates the host likely to fail (high is a warning, critical is critical). | warning / critical | `smart_failure`, `disk_predict_fail`, `ecc_errors` |
| `av_posture` | ClamAV or Defender reports infected files or threats, or Defender real-time protection is off (critical). Signatures older than **AV signature stale (days)** and rkhunter warnings are warnings. | warning / critical | critical: `av_infected`; warning: `av_warning` |
| `agent_integrity` | The running agent's hash differs from the published build, or the agent refused a self-update. | critical | — |
| `ssh_key` | A new authorized SSH key appeared for a user. | critical | `ssh_key_added`, `hostkey_changed` |
| `new_port` | A new listening port appeared. Off here by default (see [Items that come from events](#items-that-come-from-events)). | warning | `new_port_detected`, `port_exposed_world` |
| `log_alert` | A log-watch rule matched. The rule sets the severity. | warning / critical | `log_alert` |
| `container` | Containers are stopped, restarting or unhealthy, or the host has not reported containers for **Container data stale (s)** (15 minutes by default). | warning | `container_stopped`, `container_restarting`, `containers_stale`, `container_unhealthy` |
| `acme` | An ACME certificate is not `ok`. `failed` and `expired` are critical. | warning / critical | — |
| `os_eol` | The host's operating system, or a SQL Server release on it, is past its end of life (warning) or about to reach it (info; within 90 days for an operating system). | info / warning | warning: `os_support_ended`, `sql_support_ended`; info: `os_support_ending` |
| `proxmox_backup` | A Proxmox guest has no backup, or its newest is older than **Proxmox backup stale (days)** (7 by default). | warning | — |
| `after_hours` | Events fired outside business hours in the last **After-hours window (hours)** (24 by default), when after-hours detection is on. It names no host. | warning | — |
| `cred_rotation` | A credential on a host's CMDB record is older than its **Rotate every (days)** setting. | info | — |
| `apikey_rotation_due` | An API key is older than its **Rotate reminder (days)** setting. | info | — |

Five more kinds come from code that handles several kinds in one loop, so the table leaves them out:

- `memory` and `swap`: the share in use is over its line, with the same severities as `cpu`. They
  come from the same per-host metric lines, so a host's own Metric thresholds apply to them. Alert
  mute: `metric_warning`, `metric_critical`.
- `warranty_expiry`, `license_expiry` and `support_expiry`: a warranty, license or support date on
  the host's CMDB record has passed or is near. An item is a warning when the date has passed or is
  inside **Contract expiry warn (days)**, and info inside **Contract expiry soon (days)**
  (**Settings → Alert parameters → Lifecycle**, 30 and 90 by default). The contract and license
  lists on the record use the same two settings. A click opens the CMDB page. These have no alert mute.

**Investigate** appears when the item has a host and its kind has a playbook: `agent_integrity`,
`agent_version`, `av_posture`, `backup`, `brute_force`, `container`, `cpu`, `cve`, `disk`, `drift`,
`failed_units`, `hardware`, `log_alert`, `memory`, `new_port`, `os_eol` (Linux hosts only),
`patches`, `reboot`, `service_down`, `ssh_key` and `swap`.

### Items that come from events

Three kinds are built from stored events instead of from the current state: `log_alert`,
`new_port` and `ssh_key`. A log rule that matches, a new listening port and a new SSH key each
fire once, so there is no standing condition to look at. The list keeps the newest event of each
rule, port or key for 24 hours (**Settings → Alert parameters → Monitoring cadence → NA event
TTL**, 1 to 8,760 hours) and then drops it. Until then the item stays after its cause has cleared.
Click **×** to remove a `new_port` or `ssh_key` item sooner. Use the clear-this-line control for a
`log_alert` item to clear the lines it names. The count of hits in its text does not change its key, so an
ignore holds while the same line is the first match.

`new_port` is off here by default: its default routing sends it to Recent Activity only. Tick
*Needs Attention* for `new_port` under **Settings → Alerting → Channel routing** to see the items.

## Adding new kinds

To make a new state-derived condition show in NA:

1. Append to `_compute_attention()` in `server/cgi-bin/api.py` with `severity`,
   `kind`, `device` (host name string), `summary`, and optionally `target` for
   parameterised mitigation. The digest finds the host by that name, so a name that is not a
   host's name gives an item that names no host. The key of the item leaves out a share, a length of
   time, a score out of 100, a load and the count that opens the line; keep any other number that moves
   out of the `summary`, or an ignore of the item stops matching when it changes.
2. Add a `PAGE_FOR` entry in `app.js` so clicking the row lands on the page the
   item is about. The Home card and the full page share that one table.
3. If the kind should also support the Investigate button, add a playbook entry
   to `_MITIGATE_PLAYBOOKS` and a default AI prompt in `ai_provider.py`.
4. Add a regression test that seeds the relevant state file and asserts the item
   appears.
5. **Add a `_NA_MUTE_EVENTS` row** mapping `(kind, severity)` → the webhook
   events that produce it. A kind with no row is **unmuteable** — muting the
   corresponding alert will never clear its card, and because the health score is
   derived purely from these items, it will never lift the host's score either.
   This is the step that silently ships a defect if skipped.
6. Add a `CHANNEL_KIND_DEFS` row for the kind (and a `NA_KIND_ALIAS` entry when its routing
   name differs from the kind), or Channel routing has no switch for it.

The decorator step at the end of `_compute_attention` automatically:

- gives each item the id of its host, stamped where the item is made (two hosts of one name stay two hosts; an item that names no host, such as a monitor or a certificate watch, has none),
- adds `mitigation_kind` / `mitigation_target` if the kind is in
  `_MITIGATE_PLAYBOOKS`,
- filters items through the channel-routing matrix, the global Ignored list,
  the class-level suppression rules in `attention_handlers.py`, `_na_item_muted()` and, last,
  the maintenance windows that raise no alerts.

## With multi-tenancy

The suppression rules hide whole kinds of item for the fleet, a group, a tag or a host, so they belong to the organisation that runs the installation. With tenant isolation on, only users of the default tenant can read them and only the platform operator can add or remove one. A tenant sees the items that name its own hosts.

Hiding an item (the **×** or the bell) works on the items you can see. A key that is not one of your items is answered `404 Not found`, so you cannot hide another tenant's item, or one of the installation's, by guessing it. An ignore hides the item on its own host only: two tenants that each have a host called `web01` do not hide each other's. The ignore of an item that names no host (a monitor, a certificate watch) belongs to the operator's organisation, which is the only one that sees it in **Settings → Ignored items** and can lift it. `GET /api/attention` does not return the cache's own fields (`fp`, `ts`) any more.
