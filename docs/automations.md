# Automation rules

The **Automation** page (Automation → Automation) runs **event-driven rules**:
*when an event fires on a matching host, run one or more actions.* Rules are
evaluated as part of the event-firing path, so they react as soon as an event
happens — with a per-rule **cooldown** to dampen flapping. Only admins can
create, change or delete rules.

Each change to a rule is audited, and so is each script, ticket, tag or mute action
a rule runs. A **Notify** action is recorded in the webhook log instead
(**Settings → Notifications → Webhook log**).

## Anatomy of a rule

- **Match** — one or more **events** (e.g. `service_down`, `readonly_fs`,
  `fail2ban_ban`) and/or **severities** (critical, high, medium, low). Leave one
  of the two blank to match any, but fill in at least one. You can narrow the match
  to a **host group** and/or **tags**; a host needs every tag you list. A rule
  takes up to 40 events and 10 tags. Through the API a rule can also name one host
  by its id. If you delete that host, the rule is switched off, not deleted.
- **Actions** — one or more of the below.
- **Cooldown** — minimum seconds between firings of the same rule, counted for all
  hosts together (default 60, up to 86,400; 0 means no cooldown).

A rule does not fire while it is disabled, while its cooldown runs, or for an event
of a host that is marked unmonitored. It does not fire for a host and event you
have muted either, so the **Mute the alert** action also ends the rules that match
that event on that host. A maintenance window holds notifications, not rules.

## Actions

| Action | What it does |
| --- | --- |
| **Run script** | Queues a saved custom script on the event's host. The script goes through the normal command queue: when the rule fires, a quarantined host, a host in audit mode and a server in maintenance mode refuse it (the attempt is recorded as suppressed and the rule runs again at its next event), and a maintenance window that gates commands holds it until the window opens. |
| **Notify** | Re-dispatches the event to a named webhook destination. The destination's own event list, minimum priority and digest window still apply. |
| **Open a ticket** | Opens a helpdesk ticket for the event's host (requires the Tickets module, which is on by default). Priority follows the event severity (critical and high give P2, medium P3, anything else P4) unless you pick one. Deduped per rule: while a ticket of the rule for that host is still open, a flapping event does not open another. |
| **Add a tag** | Adds a tag (up to 40 characters) to the event's host — handy for auto-classifying ("seen-flapping", "needs-review"). |
| **Mute the alert** | Mutes *this event from this host* — the same `(host, event)` silence the **Mute** button on an alert creates. It has no end time; lift it under **Monitoring → Tuning → Silenced**. Useful to self-suppress a known-noisy source. |

The ticket, tag and mute actions compose subsystems you already have (tickets, host
tags, alert mutes), so they add **no new webhook event** and run on the same
lock-safe path as the script and notify actions. The script, ticket, tag and mute
actions act on the event's host. An event that names no host, such as a fleet-wide
one, runs only the notify action.

## Guarded, verified remediation

The **Run script** action is the auto-*fix* channel, so it carries its own
safety rig (per rule, editable in the rule editor):

| Knob | Default | What it prevents |
| --- | --- | --- |
| **Per-host cooldown (s)** | 3600 | A flapping alert turning into a restart loop — the same rule won't re-run its script on the same host within the window. Up to 604,800 (7 days); 0 turns it off. |
| **Max hosts / hour** | 3 | An event storm (bad deploy, network split) running the script fleet-wide. Distinct-host cap per rule per hour (1 to 100). |
| **Verify within (s)** | 0 (off) | Fire-and-forget fixes. When set (up to 86,400), the verify sweep checks that the *triggering alert is no longer open* once the window expires: cleared → **verified**; still open → **failed**, and a `remediation_failed` alert (severity high) fires with the rule, host and script named. |
| **Disable after failures** | 3 | A fix that keeps not working keeps running. N *consecutive* verify-failures turn the rule off (the `remediation_failed` payload says so); any verified run resets the counter. Up to 20; 0 never turns the rule off. |

Verification only judges events that clear by themselves when the condition ends:
`service_down` clears when the service is back, `readonly_fs` when the file system
is writable again. For an event that stays open until someone resolves it
(`fail2ban_ban` is one), "still open" proves nothing about the fix. The attempt is
marked **ran (unverifiable)** and never counts as a failure.

Every run-script firing lands in the **Recent auto-remediations** table on the
Automation page. The status is **queued** (waiting for its verify window), **done**
(the rule has no verify window), **verified**, **failed**, **ran (unverifiable)**,
or **suppressed** by a guard (the row says whether the per-host cooldown or the
hosts/hour cap stopped it, or that the same script was already waiting in the host's
queue, which means the host has not collected it yet and no second window starts). The table lists the hosts you can see
(`GET /api/automation/remediations`, the newest 200 of the 500 attempts the server
keeps for each organisation: a tenant's attempts never push yours out of the ledger that the cooldown and the hosts-per-hour cap read). A `run_script` action never fires on `remediation_failed` itself (no
fix-the-fix loops); notify/ticket actions on it are the intended way to escalate.

## Example

*When `readonly_fs` at **high** severity on tag `prod` → run the `cleanup-logs`
script, and if the disk is still read-only afterwards, open a **P2** ticket.*
Two rules cover it. The first matches `readonly_fs` on tag `prod`, runs
`cleanup-logs` and has **Verify within (s)** set to `900`. If the alert is still
open after 900 seconds, the server raises `remediation_failed` instead of silently
"fixing" forever. The second rule matches `remediation_failed`, ticks **Open a
ticket** and sets the priority to **P2**.

## API

| Method & path | Purpose |
| --- | --- |
| `GET /api/automation/rules` | List rules (any signed-in user; you see your own tenant's rules) |
| `POST /api/automation/rules` | Create a rule (admin), up to 200 rules; answers `201` with the rule |
| `PUT /api/automation/rules/{id}` | Replace a rule (admin) |
| `DELETE /api/automation/rules/{id}` | Delete a rule (admin) |
| `GET /api/automation/remediations` | The auto-remediation attempt ledger |

A rule body looks like this:

```json
{
  "name": "Restart nginx",
  "enabled": true,
  "match": {
    "events": ["service_down"],
    "severities": ["high"],
    "device_match": {"group": "web", "tags": ["prod"]}
  },
  "actions": [
    {"type": "run_script", "script_id": "3f9a1c7e2b40"},
    {"type": "open_ticket", "priority": 2}
  ],
  "cooldown_seconds": 60,
  "host_cooldown_seconds": 3600,
  "max_hosts_per_hour": 3,
  "verify_seconds": 600,
  "disable_after_failures": 3
}
```

The `script_id` is the id of a saved script from `GET /api/scripts`. The action types
are `run_script` (`script_id`), `notify` (`dest_id`), `open_ticket`
(`priority` 1 to 4, `subject`, `group`), `add_tag` (`tag`) and `mute_alert`; a rule
takes up to 10 actions. A `PUT` replaces the whole rule, so a field you leave out goes
back to its default, and `enabled` defaults to true.

## Tenants and key scopes

On an install with tenants, the operator and each tenant see and change only their
own rules, and a tenant's rule acts only on that tenant's hosts. A rule that names
one host is not shown to someone who cannot see that host.

An API key that has a host scope makes rules that act on the hosts of its scope and
no others. The rule carries the scope of the key that made it, so a rule with no host
match that runs a script fires for an event of a host inside the scope. An event of
any other host, or an event that names no host, does not fire it. Such a key cannot
edit or delete a rule made by someone who has no scope. Rules saved before 8.0.2 carry no scope,
and a key with a scope leaves them alone.
