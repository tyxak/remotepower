# Timeline

**Monitoring → Timeline** merges fleet events, command runs, current CVE
posture and — for admins and auditors — operator-side changes into one
chronological stream. The "what happened around 03:40" view. Scope it to the
whole fleet or a single host with the selector at the top (**Whole fleet** or a
host). Each row shows a severity dot, a title, the severity, the kind, one line
of detail and the time (hover for the exact time). In the fleet view a row also
carries the host's name, and a click on it opens that host's timeline. The page
loads the newest 300 rows and shows them 50 at a time, with **Load more** at the foot.

- **Point it at the incident.** Pick a moment in **Around** and a window
  (± 15 minutes, 30 minutes, 2 hours, 12 hours or 2 days) and the page returns
  what surrounded that moment, not the newest 300 rows. Any alert row has a clock
  button that opens the Timeline already centred on that alert's own first-seen
  time and narrowed to its host. **Clear window** goes back to newest-first.
- Filters by kind. One chip per kind in the list: each event by its name, plus
  **Command**, **CVE** and **Audit**. **All** clears the filter, and you can
  switch several chips on.
- **Send an event again.** On a row that is a fleet event, the platform operator
  (an admin of the default tenant) has a replay button. It asks first, then sends the
  event through your notification channels as a new one: the same channels, filters
  and mutes apply, and the people on those channels are told again. A tenant's admin
  does not get the button, because the route reaches every tenant's events. The
  call behind it is `POST /api/webhook/replay` with the row's `event` and `ts`.
- Useful for incident reconstruction: agent went offline, what commands ran
  before, which alerts fired after, when it recovered.

## What is merged

| Source | Rows |
|---|---|
| Fleet events | every fired event whose payload names the host. An event that names no host (a server disk warning, say) is not in the Timeline. The row carries `event`, the event's own name, which a command run and the CVE row do not |
| Command runs | operator and scheduled command output, including server-queued package upgrades. A row is *Command executed*, or *Command failed* (a warning) when the exit code is not 0. The host keeps its last 100 outputs |
| CVE findings | one current-posture row per host: the critical and high findings you have not ignored, stamped at the last scan (state, not an event — a re-scan of already-known CVEs fires nothing, so an event-sourced view would never show them) |
| Audit log | **admins and auditors only** — the change-shaped entries: config saves, maintenance windows, rule and threshold edits, mitigations, host and firewall changes. An entry that names a host (`device=…` in its detail) sits with that host, the others are fleet-level |

The fleet view leaves out hosts you do not monitor, and shows only the hosts your
role and tenant allow. Under tenant isolation a tenant's users see the audit rows
that name one of their own hosts and none of the installation's own.

The audit rows answer "what changed right before this broke", which the event
stream alone cannot. They are shown only to callers who can already read
`GET /api/audit-log`; that gate is on purpose, so the Timeline does not become a
way around it. Read-only login/read entries are excluded — folding the whole
audit log in would bury the events under noise.

## API

`GET /api/fleet/timeline` and `GET /api/devices/{id}/timeline` take:

| Parameter | Meaning |
|---|---|
| `limit` | rows returned, default 100, max 500 |
| `kinds` | CSV filter on kind |
| `since` / `until` | explicit epoch-second bounds, either may be omitted |
| `around` + `window` | centre on an epoch second, ± `window` seconds (default 1800, at least 60, at most 30 days) |
| `device` | fleet endpoint only — restrict to one host |
| `severity` | fleet endpoint only — CSV |

Timestamps in milliseconds are accepted and coerced. Responses echo the
resolved `since` / `until` so a client can show the window it actually got.

Any signed-in role can read both. The dashboard's **Recent activity** card reads
the fleet-event log on its own (see [dashboard.md](dashboard.md)); the Timeline
merges that log with the command runs, the CVE posture and the audit rows.
