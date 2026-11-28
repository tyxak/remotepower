# Alerts inbox

**Alerts** is the operational inbox: every fired event that carries a
severity lands here, grouped by host, until it is acknowledged, resolved, or
auto-resolved by its matching recover event (`device_online`,
`service_recover`, `custom_script_recover`, …). An alert also resolves when the
condition behind it is removed rather than recovered: **deleting a host**
resolves all of its open alerts, **deleting a custom check or script** resolves
its alerts fleet-wide, and **accepting or disabling** a protect/baseline check
fires `custom_check_recovered` so its alert closes — so nothing lingers pointing
at something that no longer exists.

**Every alert that records an ongoing condition auto-resolves when the condition
clears.** That includes CVEs (patched, then `cve_cleared`), pending updates
(`patch_ok`), expiring watched certificates (`tls_renewed`), ECC error bursts
(`ecc_stable` after 24 quiet hours) and exposed secrets (`secret_cleared`).
Point-in-time alerts (something *happened*, such as a login or a config change)
cannot self-heal by definition. Those rows carry a **confirm** badge so you know to
resolve them yourself after looking.

## Working the inbox

- **Acknowledge** takes ownership. Tick rows and press **Ack selected**, press **Ack all**
  on a host's header row, or press **a** on the highlighted row. The two buttons can prompt
  for a comment (**Settings → Notifications → Alerts inbox**), which is stored on the alert
  and included in the acknowledgement webhook. The **a** key acknowledges at once, with no
  prompt, and the toast offers **Undo**.
- **Assign** hands an alert to a person. **Assign to me** in the row's More menu takes it
  yourself, and **Assign…** asks for an account name. The name shows on the row (green when
  it is yours), also after the alert is resolved, so the inbox records who dealt with it. The
  **Anyone / Assigned to me / Unassigned** filter above the table narrows the list. Someone
  you assign an alert to is told on the channels they set up under **My Account → Notifications**
  (their own webhook or e-mail), if they have switched those on; assigning an alert to
  yourself tells nobody. The person has to be an enabled account that can open the alert: an
  account of another tenant, a role scoped to other hosts, or (for an alert that names no host)
  an account outside the organisation that runs the installation is refused. Whoever may
  acknowledge alerts may assign them. **Unassign** takes it back.
- **Resolve, Resolve selected, Resolve all** (on a host's header row), **Clear resolved**
  and **Clear all** are housekeeping. Resolving keeps the row. **Clear resolved** and
  **Clear all** delete rows for good: they need an administrator, ask first, and are
  written to the audit log. The Recent Activity feed keeps its own history. Resolving an
  alert by hand, one at a time or in bulk, also asks its host to
  send a fresh report on its next poll, so Needs Attention and Checks stop listing what
  you have already put right instead of waiting for the agent's next full report (about
  ten polls). A host with no agent is not asked, a host is asked at most once in two
  minutes, and an alert that closes on its own does not ask, because the host has just
  reported. Agents need to be up to date to read the request.
- **Resolve with a note.** **Resolve with a note** in the row's **More** menu (the `…`
  button) asks what fixed it and stores the answer on the alert (`resolve_note`, up to
  256 characters). The note shows on the resolved row and in the **Resolution timeline**,
  so the next person who hits the same alert can see what worked last time. Plain
  **Resolve** still works with no note. Reopening an alert (**unresolve**) clears the note
  along with the resolution.
- **Age, not last occurrence.** A repeating alert is one row: each new firing bumps its
  `count` and its `ts`. Every row also carries **`first_seen`**, the timestamp of the
  *first* observation, which is never rewritten. The inbox shows "age" from `first_seen`
  (and "open for" once resolved), so an alert that says "2 minutes ago" cannot hide that
  it has been firing for a week. MTTA and MTTR are measured from `first_seen` for the
  same reason.
- **Group by host** folds symptom alerts under their probable root cause (a
  `device_offline` folds the service and port alerts it likely caused). A host that depends
  on an offline upstream host shows **collateral** with the upstream's name.
- **Filters.** A state drop-down (Open, Acknowledged, Resolved, All), a text filter by
  host, event or title, drop-downs for severity (including **Critical + high**), host and
  assignee, **Clear filters**, and **Views** for saved filters. The search and the filters
  run on the server, and the line under the table says how many alerts match
  (**Showing 1–100 of 340**). **Prev** and **Next** page through them, 50, 100, 200 or 500
  to a page.
- **Open a ticket.** With the [ticket system](ticket-system.md), **Open ticket** in the
  More menu spawns a linked ticket, and opening one acknowledges the alert.
- **Mute** silences one alert from one host. It asks for a number of hours (0.25 to 8,760),
  or leave it blank to mute until you lift it under Monitoring → Tuning. See
  [alert-tuning.md](alert-tuning.md).
- **Fix** appears on alerts that have a guided remediation playbook (pending patches, a
  filling disk, a failed service, a required reboot and so on) and runs it. **Timeline**
  in the More menu opens the [Timeline](timeline.md) centred on the alert. **Declare
  incident** opens a status-page incident that covers the open alerts of the same host.
  **Copy link** copies a link that opens the inbox on that alert.
- **Triage** runs a bounded agentic investigation on the alert: the model gathers
  evidence through read-only, host-scoped tools and stores a root-cause verdict with its
  evidence trail on the row. It can also run on its own for new alerts (off by default,
  with a severity floor and a daily cap). **Quick investigate** is the lighter one-shot
  version with no stored verdict. See [ai.md](ai.md).

## Alerts, Needs Attention and Checks together

An alert you resolve closes the alert. Needs Attention and Checks read the host's own report, so a problem the host still
reports stays there. In the resolved view an alert you closed shows **Still failing** beside "resolved by" when
the host's last report still shows its problem, and **Waiting for the host** when it has not reported since. An
open alert that Needs Attention and Checks no longer list shows **No longer listed**: the host may have recovered,
or you may have ignored or snoozed the item or switched the check off. The bar above the inbox links the four pages,
and [Problems](problems.md) lists each problem once across the three. The API carries the same word as
`problem_state` on `GET /api/alerts`.

## Putting it on a wall

**Full screen** on the Alert inbox card gives the inbox the whole display and
nothing else — no sidebar, no page title, larger type, and the list scrolling
inside instead of running off the bottom. For a spare monitor or a wall panel.

Everything still works: acknowledge, resolve, mute, the keyboard shortcuts, and
any dialog a row opens. A small stamp reads **Updated 4s ago** and turns red once the
inbox is more than three refresh periods old, so a display that lost its session or
stopped refreshing cannot pass for a fleet with nothing wrong. Press **Esc**, or the
button that appears at the top-right on hover, to come back.

Add `?alertwall=1` to the URL to open straight into it, which is how you point
a wall display at it — the browser's start URL does the whole job. The related
`?kiosk=1` is the other shape of the same idea: it shows whole *pages* and can
cycle several (`&cycle=30&pages=home,alerts,devices`).

Both are **display** modes, not a lockdown. The API still enforces whatever the
signed-in token's role allows, so a wall left on a `viewer` token is read-only
because the role says so — never because the buttons are hidden. If that is the
point, sign it in with a viewer token.

## Getting fewer of them

Recurring noise is silenced at the source on the [Tuning](alert-tuning.md)
page (per host + alert type), suppressed during
[maintenance windows](maintenance.md), or routed per event kind under
Settings → Notifications. The **Resolution timeline (MTTR)** card at the
bottom tracks how quickly alerts get resolved.

## When a host's support ends, or an extension appears

On top of what Needs Attention and Checks show while it is true, RemotePower raises an alert when a host crosses one of three lines:

- **Operating system.** The vendor's security updates end soon (`os_support_ending`, medium), or have ended (`os_support_ended`, high). "Soon" is the window you set as
  **OS end-of-life soon (days)** under Settings → Alert parameters → Lifecycle (90 by default).
- **SQL Server.** An instance runs a release that Microsoft no longer patches (`sql_support_ended`, high).
- **Browser extensions.** An extension that deserves a look appears on a host (`browser_extension_risky`, low). It does not page by default: it is in the inbox and in Recent
  Activity, and you can turn the webhook on under Settings → Notifications.

Each alert closes itself when the host is back in line: a release that is supported again, an instance upgraded or removed, the extension removed
(`os_support_restored`, `sql_support_restored`, `browser_extension_cleared`). You can mute one for a host like any other alert. The two routing rows are **End of support:
operating system and SQL Server** and **Browser extensions that deserve a look** under Settings → Notifications.

The first time RemotePower looks at a host (after an upgrade, or when the host enrols) it only notes where the host stands and raises nothing. A host that is past the line
already shows in Needs Attention and on the Checks page. Alerts follow the changes after that.

## What happened last time

The **What happened last time** card, under the inbox, lists incidents this fleet has
already worked through: the cause recorded at the time, how the alert finally cleared,
and whether the AI triage verdict was rated useful. It is kept after the alert itself
is pruned. The AI advisors reason over the same record. **Show all** lists everything
and **Forget all** deletes it (`GET` and `DELETE /api/ai/incident-memory`).

## Watching RemotePower itself

RemotePower tells you when somebody gains sudo on a monitored host
(`priv_group_added`). The **`control_plane_security_change`** event does the same for
RemotePower itself, where becoming an admin means being able to run root commands
across the whole fleet. Privilege and security-control changes fire on the same
alert, webhook and activity channels as everything else, instead of only landing in an
audit log nobody watches.

It fires (severity **high**, kind `accounts`) when:

| Change value | Meaning |
|---|---|
| `admin_user_created` | a new admin account was created |
| `user_promoted_to_admin` | an existing account was promoted to admin |
| `admin_apikey_created` | an admin-role API key was minted |
| `mfa_enforcement_disabled` | MFA is no longer required for any role |
| `change_approval_disabled` | four-eyes change approval was switched off |
| `audit_log_cleared` | the audit log was cleared |

The payload carries `change`, `actor`, `target_user` and a human-readable
`detail`. It is a **point-in-time** event with no recover event and it does not
auto-resolve — a privilege change is something that *happened*, and a row that
disappeared as soon as the visible half was undone would be worse than no row.
Resolve it yourself once you have confirmed the change was intentional.

Like every event it can be routed per channel under Settings → Notifications,
and muted per host/type on the [Tuning](alert-tuning.md) page — though muting
this one deserves a moment's thought.

## Reading the inbox over the API

`GET /api/alerts` answers with `{alerts, total, offset, limit, summary,
ack_comment_enabled}`. All parameters are optional:

| Parameter | Default | Notes |
|---|---|---|
| `status` | `open` | `open` \| `ack` \| `resolved` \| `all` |
| `limit` | 200 | clamped to 1–1000 |
| `offset` | 0 | clamped to 0 or more, so every row past the first page is reachable |
| `q` | — | case-insensitive substring over host name, event and title |
| `severity` | — | `critical`/`high`/`medium`/`low`; repeat the parameter or comma-separate for several |
| `device_id` | — | exact match |
| `mine` | — | only alerts *you* acknowledged |
| `assigned` | — | `me` (assigned to you), `none` (assigned to nobody) or an account name |

`POST /api/alerts/{id}/assign` with `{"user": "alice"}` assigns an alert, and with `{"user": ""}`
takes the assignment back. The row then carries `assigned_to`, `assigned_by` and `assigned_at`.
It answers 404 for an alert or an account you may not see, and 409 for a resolved alert or an
assignee who cannot open it.

Rows come back newest first. Filtering runs **after** the visibility filter, so
`total` counts only rows you are allowed to see — page through it with `offset`
until `offset + len(alerts) >= total`. RBAC scope and tenant isolation apply
throughout: an alert for a host outside your scope or tenant is not returned,
and addressing it by id returns 404 rather than 403.

## Turning the inbox off

Alerts are an optional module, on by default (**Settings → Advanced → Optional
modules**). Switched off, `/api/alerts`, `/api/alert-mutes` and `/api/alert-tuning`
answer 404 and the nav entries hide — alerts stop being **recorded**.

What keeps working is the part people usually assume goes with it: webhooks and
email are separate delivery channels, and the Recent Activity / fleet-event
history is a separate store, so both carry on. That makes notification-only a
supported setup — your phone still pings, there is just no inbox to triage.

The autonomy loop works from the inbox, so it stands down while Alerts is off: it takes
no decision about the rows that are left and does not judge an earlier action by them.
Its receipts wait for verification until you switch Alerts back on.

## Ignored items, and keeping them from piling up

Hiding a Needs-Attention card (the × on the card) sends it to **Settings →
Ignored items**, alongside hidden stale containers, hosts, ignored CVEs and
cleared log lines. On a large fleet that list could grow without bound, so it
maintains itself:

- **Self-pruning.** An ignore is garbage-collected once its underlying condition
  has been gone past a short grace window (the drift resolved, the disk
  recovered, the point-in-time event aged out). You only keep the ignores you
  still need.
- **Host cleanup.** Deleting or decommissioning a host drops every ignore
  scoped to it — no tombstones from fleet churn.
- **Last active.** Each ignore shows when its condition was last actually seen,
  so a stale one is obvious, and every category has a bulk **Restore all**.
- **Class-level suppression.** When the same benign signal fires on many hosts,
  add one **suppression rule** (Settings → Ignored items) that silences a whole
  *kind* across the fleet, a group, a tag or a host — one entry instead of
  one ignore per host.

You should also need to ignore less, because alerts clear themselves: open `patch_alert`
and `cve_found` alerts are re-checked periodically against current state and
**auto-resolve** when the condition clears (pending updates drop under the threshold, or
no CVE findings are left), so they leave the inbox on their own.
