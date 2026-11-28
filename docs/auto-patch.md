# Auto-patch

**Where to find it:** **Patching → Auto-patch**. **New policy** opens the dialog. Each row has
**Run now**, an edit button and a delete button.

**Patching → Auto-patch** applies package updates **automatically on a schedule**
across a group, tag, site, or the whole fleet — hands-off patching with guardrails.
A policy patches its hosts in one go, or in **rings**: a canary first, then the waves after it,
with a check between them (see [Staged rollout (rings)](#staged-rollout-rings)).

## Policies

A policy has:

- **Name** — up to 80 characters.
- **Target** — **All hosts**, a **Single host**, a **Group**, a **Tag** or a **Site**. You pick a
  single host from a list. For a group, tag or site you type the name exactly as it is spelled
  (up to 64 characters). A policy with rings ignores the target: its rings choose the hosts.
- **Schedule** — a cron expression in the server's time zone, checked when you save. Each of the
  five fields is `*`, one number or `*/N`. A list (`1,3`), a range (`1-5`) or a name (`SUN`) is
  refused. Sunday is 0 or 7. The dialog starts with `0 3 * * 0`, Sundays at 03:00. A run that falls
  due while the server is down or busy is made up within the hour, and an older one is skipped.
  A new policy never runs for a time before you saved it.
- **Reboot** — whether to reboot after upgrades that require it. *Requires it*
  is checked for real: Linux reboots only on the Debian/Ubuntu `/var/run/reboot-required`
  marker, a `needs-restarting -r` verdict (dnf/yum), or a newer installed
  kernel than the running one (covers Arch); Windows consults its
  pending-reboot registry signals; macOS never needs one for brew upgrades, so
  it never reboots from a policy. A run that upgraded nothing keeps the host
  up, with "reboot SKIPPED" in the patch log. So does an upgrade that failed.
- **Enabled** — a new policy is on, and the table shows **on** or **off**. The page has no
  switch for it. To turn a policy off without deleting it, send `PUT /api/autopatch/{id}` with
  `{"enabled": false}`. A policy that is off runs on no schedule and has no window or Calendar
  entry.
- **Upgrade mode** is a setting of each host, not of the policy. A host in Extended mode runs
  `apt-get upgrade --with-new-pkgs` when the policy fires, so it also installs the new packages an
  update needs; every other host runs `apt-get upgrade`. See the upgrade mode
  section of [Patches](patches.md#upgrade-mode).
- **Declined packages** are held back. Before each run of a policy without rings, a Linux host
  pins the packages you declined in the **Patch catalog** (up to 30) and un-pins the ones you
  approved. Windows and macOS hosts have no per-package exclusion, and a policy with rings does not
  apply the pins. See [Patches](patches.md#approving-and-declining-packages).

At each scheduled run, the policy queues an upgrade to every matching host
through the audited [command pipeline](agent-commands.md). **Run now** does the same at once,
after you confirm, and the toast says how many hosts it reached. Hosts that are offline get the
upgrade when they check in.

*Step by step* at the top of the dialog shows the form a few fields at a time: What, When, Safety.
See [wizards.md](wizards.md#step-by-step).

## Staged rollout (rings)

Tick **Staged rollout (rings) — patch in waves, health-gated** in the dialog to patch in order
instead of all at once. When the policy fires, it starts a [rollout](rollouts.md) with your rings,
and the rollout releases one ring at a time and checks it before it goes on.

| Field | What it does | Default | Limit |
|---|---|---|---|
| **Rings** | One ring per line, top to bottom: `name = tag:canary`, `name = group:web` or `name = ids:d1,d2`. The name is optional (`ring 1`, `ring 2` and so on when it is left out). | none; at least one ring | 10 rings, 40 characters in a name, 500 ids in an `ids` ring |
| **Auto-promote between rings** | Release the next ring when the one before it has verified. Off, the rollout waits after each ring until you press **Promote** on the [Rollouts](rollouts.md) page. | on | |
| **Verify minutes** | How long a ring has to verify before the rollout decides. | 15 | 1 to 120 |
| **Health gate — halt if a host's health score drops below** | Halts the rollout when a host the ring was released to drops below the score during the verify window, and was not already below it. | off, with 70 | 1 to 100 |

An example for the box:

```
canary = tag:canary
wave 2 = group:staging
rest = group:prod
```

- **More ring types through the API.** A ring can also be a `site`, a `smart` group, a `percent`
  of the fleet, a `count` of hosts or `remaining` (every host the rings above it did not take).
  [Rollouts](rollouts.md#ring-model) describes them. Use `remaining` for the last ring so no host
  is left out. The dialog's box reads only `tag:`, `group:` and `ids:` lines, so if you edit a
  policy that has other kinds of rings and save it in the dialog, those rings are lost. Change
  such a policy through the API.
- **A bad ring is dropped without an error.** An unknown type, a number out of range or an empty
  `ids` list leaves that ring out when the policy is saved. Open the policy again and check that
  every ring is there.
- **What a run does.** The policy starts a rollout named *Auto-patch: your policy name*, and it
  runs at once. A policy has one rollout at a time: while the last one is running or paused, a
  scheduled run starts nothing. A rollout that halted is over and does not stop the next run.
- **What a halt does.** A ring that has no verified host when its verify window ends, or a health
  gate that trips, halts the rollout. It ends as *failed* and raises the `rollout_halted` event.
  Nothing is rolled back. Cancel it on the Rollouts page, fix the cause, and run the policy
  again. A ring whose hosts were all up to date counts as unverified, so it halts the rollout too.
- **A ring with no hosts.** A ring that reaches no host (an empty group, a tag nobody carries,
  hosts that are all quarantined) is marked done at once, but the rollout does not go on by itself.
  Press **Promote**, or cancel it. Check that each ring has hosts before you rely on the schedule.
- **Reboot.** The policy's **Reboot** setting goes with the rollout: a ring reboots its hosts that
  need it, the same way a policy without rings does.
- **What a policy with rings does not do.** It does not skip a host in a tag that carries a
  promoted [package snapshot](patch-snapshots.md), it does not pin declined packages, and it does
  not wait for change approval. Quarantined hosts are skipped, as with every upgrade.

## Maintenance window and Calendar entry

Each enabled policy keeps a window on the [Maintenance](maintenance.md) page and an entry on the
[Calendar](calendar.md), both named **Auto-patch: your policy name**, so people can see when
patching happens and the run does not page anyone.

- **The window** starts at the schedule, lasts one hour and holds notifications only. It does not
  hold commands, because its **Gate command/upgrade execution** is off. It follows the policy's
  target: a window for the host, group, tag or site, or for the whole fleet (the whole tenant under
  multi-tenancy) when the target is **All hosts**. A policy with rings uses its target for the
  window too, so set the target to what the rings cover. A rollout can take longer than the hour.
- **The Calendar entry** is an amber one-hour event from the next time the schedule matches within
  45 days. It repeats weekly when the weekday field is set, monthly when the day of the month is
  set, yearly when the month is set, and daily otherwise.
- **Both follow the policy.** Saving the policy creates or updates them, and deleting it, or turning
  it off, removes them. Change the policy, not the window or the entry.

## Guardrails

- Queued upgrades **respect host quarantine.** A quarantined host is skipped when the policy
  picks its hosts, and anything already queued for it is dropped when it next checks in. A policy
  without rings also refuses a host in audit mode (a read-only agent) and a host that already has 100
  commands waiting.
- A [maintenance window](maintenance.md) with **Gate command/upgrade execution** ticked **holds**
  the upgrade in the host's queue until the window opens. The upgrade is delayed, not skipped.
- **Settings → Security → Maintenance mode** stops new commands. A run that falls while it is on
  queues nothing for a policy without rings, and it is not made up afterwards.
- **Change approval.** With **Settings → Security → Change approval** on, a run of a policy
  without rings waits for a second administrator, one request per host, for the actions that setting
  gates. A Windows or macOS host gets the **Package upgrade** action (and **Reboot**, when the
  policy reboots), and both are gated by default. A Linux host gets an upgrade script, which is
  the **Run command** action. That one waits only when you tick it there. A policy with rings
  starts its rollout without asking. See [Approvals](approvals.md).
- **Tenants and key scope.** With multi-tenancy on, a policy belongs to the tenant of the
  administrator who made it and reaches that tenant's hosts only, whatever its rings name. A save
  that includes a target gives the policy the tenant and key scope of the person who saves it.

## When to use which

- **Auto-patch** — recurring, unattended upgrades on a cadence.
- **[Rollouts](rollouts.md)** — a one-off upgrade you want staged in canary →
  pilot → broad rings with verification between them.
- **[Patches](patches.md)** — ad-hoc, see-what's-pending and install now.

## API

- `GET /api/autopatch` lists policies (any signed-in user; under multi-tenancy, your tenant's).
- `POST /api/autopatch` creates one and answers `{"ok": true, "id": "..."}`. The body takes `name`,
  `target`, `cron` and `reboot`, and for a staged policy `rings`, `auto_promote`, `verify_minutes`
  and `health_gate`. At most 100 policies exist: the 101st is refused with `policy limit reached
  (max 100)`.
- `PUT /api/autopatch/{id}` changes any of those and `enabled`. An empty `rings` list turns staged
  mode off. `DELETE /api/autopatch/{id}` removes the policy.
- `POST /api/autopatch/{id}/run` fires one now. It answers `queued` (the hosts reached; for a policy
  with rings, the hosts its rings cover), `declined_packages` (up to 30) and `declined_enforced_on`
  (`linux`, or empty when nothing is declined).
- A target is `{"type": "all|device|group|tag|site", "value": "..."}`; for `device` the value is
  the host id. A ring is `{"name": "canary", "selector": {"type": "tag", "value": "canary"}}`, and
  an `ids` ring is `{"type": "ids", "ids": ["d1", "d2"]}`.
- The health gate is `{"enabled": true, "threshold": 70}`.

## Permissions

Creating, editing, deleting and running auto-patch policies is admin-only. Creating, changing,
deleting and a manual run are audit-logged as `autopatch_create`, `autopatch_update`,
`autopatch_delete` and `autopatch_run`. A scheduled run writes no audit entry of its own. Each
upgrade it queues shows in [Command history](command-history.md) under the actor
`autopatch(name of the administrator who made the policy)`.

An API key that has a host scope makes policies that reach the hosts of its scope and no others: the policy carries the scope of the key that
made it, so a policy for the group `dev` made by a key limited to `prod` upgrades nothing, whether it is run by hand or by its schedule. Such a
key cannot run, edit or delete a policy made by someone who has no scope, since that policy reaches every host. Policies made before this rule carry no
scope, and a key with a scope leaves them alone.
