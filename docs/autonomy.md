# Autonomous remediation

RemotePower can fix recurring problems on its own. The loop is **inert** until you
say otherwise. Every tenant begins at **off**, which records nothing and acts on
nothing. You move a tenant to **shadow** to have it write down what it *would* have
done, grade that, and only then let it act.

**Where to find it:** Automation → Autonomy. The **Decisions** tab holds the
receipts and opens first, because reading them is what you do daily. The **Rules**
tab holds the blast-radius pre-flight, the safety envelope and the permitted
actions, which you set once. The page is visible from the start so you can read
what the loop would do. What holds the loop still is the per-tenant mode, not a
hidden menu entry.

The module has its own switch under Settings → Advanced → Optional modules
(**Autonomous remediation**, on by default). Switching it off hides the page and
makes the whole `/api/autonomy` prefix answer 404.

This page explains what it will and will not do, and why the answer to "why did
it do that?" is always a receipt rather than a shrug.

## The short version

1. An alert fires that maps to a known action — a failed unit, a restarting
   container, a disk filling with logs.
2. The loop looks up what fixed **this event on your fleet before**.
3. It works out what goes dark if it acts: monitors, containers, watched
   services, network neighbours — discounted if the host has siblings doing the
   same job.
4. It checks the whole safety envelope you configured.
5. In shadow it writes a receipt and stops. With autonomy enabled it acts
   through the same audited command path an operator uses, then takes a second
   sample of that host's own checks at least 15 minutes later to decide whether
   it worked.

The loop runs every five minutes. Each pass looks at up to 25 open alerts. It skips
an alert you have acknowledged, and an alert that names no host.

## It acts on precedent, not on a guess

The proposal comes from **incident memory** — the durable record of resolved
incidents and what closed them (the **What happened last time** card on the Alerts
page). The loop reads the eight best matches for the same alert event in the same
tenant. It needs at least two, and at least 70% of them must have been resolved
with a recorded fix.

Four things count as a prior fix, and only the last of them can come from a model:

* **A fix an operator ran** that cleared its alert. You press Fix on an alert
  row; the verify sweep checks a few minutes later whether the alert closed. It
  did, so that is now on record as something that works on this fleet.
* **An automation rule** whose remediation verified the same way.
* **One of this loop's own actions** that exited with code 0, did not make the
  host's own checks worse, and whose alert then closed.
* A resolution note you wrote when closing an alert, or an AI triage verdict if
  you have one configured.

A person's own entry (a note, or a fix they ran) counts double in that share. An AI
verdict nobody contradicted is weaker evidence than an engineer writing down what
fixed it, and the arithmetic reflects that.

Precedent is matched to the **event and the remedy**, not to a family of alerts.
A prior fix recorded against a different action still counts as an incident this
fleet resolved, and not as evidence for the action on the table — so a history of
rotating logs does not argue for running `fstrim`. Evidence that names no
particular remedy, like a resolution note, counts for whichever action is on the
table.

Where there is no precedent, the loop does nothing. It does not improvise. The
box **Only act where this fleet has fixed the same thing before** is ticked by
default, which is the usual reason a new install records nothing but refusals at
first. Untick it to accept the curated command catalog as the plan on its own.
Saving the envelope is audited, so the change is on record.

## The safety envelope

Configured per tenant on the **Rules** tab of the Autonomy page, in the **Safety
envelope** and **Permitted actions** cards. One **Save envelope** button writes
both. Only admins can save it, and each save is audited. One customer opting in
never enables anything for another.

| Setting | Default | What it does |
|---|---|---|
| **Mode** | Off | `off` records nothing at all · `shadow` records, never acts · `enabled` acts within every limit below |
| **Maximum blast radius** | 1 | How much may go dark. Refuses above this (`blast_radius`). |
| **Actions per hour** | 3 | A ceiling per tenant, so a flapping host cannot become a storm. Requests for approval count as well as actions. |
| **Actions that can lose data need a proven-recoverable backup** | On | Those actions require a restore drill that actually restored and verified, within 30 days — not a backup that merely ran. A recent Proxmox backup or snapshot also counts (see below). Otherwise they refuse as `no_verified_backup`. |
| **Only inside a change window** | On | Refuses (`outside_window`) while a maintenance window with change gating switched on covers the host and is closed. A host no such window covers is never held. |
| **Destructive actions need a second pair of eyes** | On | Destructive actions escalate for approval instead of running. |
| **Only act where this fleet has fixed the same thing before** | On | Act only where this fleet has fixed the same event before. |
| **Permitted actions** | The 13 low-risk ones | An explicit allow-list. Anything not on it is refused. |

A new tenant starts with these actions ticked: restart or start a service, restart
a timer, restart or start a container, vacuum the journal, force a log rotation, clean
temporary directories, clear the package cache, drop page cache, re-sync the clock,
flush the mail queue and update AV definitions. Every destructive action, and a few
others (prune unused container images, `fstrim`, start an overdue scrub, take a ZFS
snapshot, turn a protection back on), stay off until you tick them.

### What counts as recoverable

Two kinds of evidence, strongest first:

* **A restore drill** — one that actually restored a sample and verified it,
  within 30 days. Your agent reports these; they appear against the backup paths
  you monitor.
* **A recent Proxmox backup or snapshot** of the guest this host is. A vzdump
  archive is a backup; a snapshot is a rollback point on the same storage rather
  than a backup. Neither has been proven to restore — but for the question this
  gate actually asks, *if this upgrade breaks the host, can I get it back*, both
  are real answers, and restoring either is a mechanical operation Proxmox
  guarantees.

Recency for the Proxmox evidence uses **your own thresholds** — **Proxmox backup
stale (days)** and **Proxmox snapshot (days)** under Settings → Alert parameters
(7 days each by default), which are the same numbers that decide whether a guest is
flagged as under-protected. A backup this product is already telling you is stale is
not what lets it patch.

The guest is matched by name: `mail01.example.com` is the guest called `mail01`. If
two guests share a name, nothing matches — a guess is not a safety precondition.
If the guest has a different name from the host, set `proxmox_guest` on the host
record (`POST /api/devices/{id}` with `{"proxmox_guest": "mail01"}`) to the guest's
name. Whichever evidence applied is written on the receipt, naming the guest and the
age, because "this host is recoverable" is not a claim worth making without saying
which machine's backup said so.

**"Can lose data" and "destructive" are separate questions.** Restarting
networking is destructive — it can take a host off the network — and a backup is
not what makes it safe or unsafe. Patching, rebooting, remounting a filesystem
the kernel forced read-only and rotating a credential are the ones where a
proven restore is the thing standing between you and a bad day, so those are
the ones the backup setting applies to. Each row in the allow-list says which it
is.

## Blast radius

Before acting the loop counts what depends on the host: monitors bound to it,
containers it runs, watched services, and its network neighbours (the hosts it sees
over LLDP).

A host with siblings — others in the same group with the same CMDB function, that are
monitored, not quarantined and online — scores lower, because taking one of three replicas
is not the same as taking the only one. The count is divided by the number of hosts doing
the job (the host itself included), and the score never drops below 1. A host with no
function set has no siblings, and a sibling that is offline does not count.

You can use this on its own, without enabling anything: **what breaks if I
reboot this host?** is worth answering for a human about to do it by hand. On the
**Rules** tab, the **Blast radius pre-flight** card takes a host and an action.
**Preview blast radius** shows the score, what makes it up and whether it is over
your limit. It queues nothing.

## What it can do

Twenty-six action classes. Twenty-five carry a fixed command and a declared
list of the platforms whose agent can actually carry it out; the twenty-sixth,
rotating a credential, is recognised by the policy but has no command in this
build, so asking for it refuses (`no_command_template`) instead of doing nothing
quietly. The allow-list on the page is grouped the same way and has a filter,
because twenty-six machine names in one column is a wall:

| Group | Actions |
|---|---|
| Services and containers | restart / start a service, restart a failed timer, restart / start a container |
| Reclaiming disk | vacuum the journal, force a log rotation, clean temporary directories, clear the package cache, prune unused container images, `fstrim`, drop page cache |
| Nudges | re-sync the clock, flush the mail queue, update AV definitions, start an overdue scrub, take a ZFS snapshot |
| Posture that drifted off | turn real-time malware protection back on, turn Gatekeeper back on |
| Destructive | terminate a runaway process, remount a read-only filesystem, restart networking, turn the firewall back on, reboot, patch, rotate a credential |

### Which alerts it reacts to

An alert is a candidate only if its event is on this list. Where an event has
several actions, they are a ladder: the loop takes the first one you have permitted.

| Alert event | Actions, in the order it tries them |
|---|---|
| `failed_unit`, `unit_flapping` | restart a service |
| `service_down` | restart a service, then start it |
| `win_update_stopped` | start the Windows Update service |
| `timer_failed` | restart a timer |
| `container_restarting` | restart a container |
| `container_stopped` | start a container |
| `disk_predict_fail` | vacuum the journal, force a log rotation, clear the package cache, clean temporary directories, prune unused container images, `fstrim` |
| `resource_saturation_predicted` | drop page cache |
| `clock_skew` | re-sync the clock |
| `mailq_high` | flush the mail queue |
| `av_warning`, `win_defender_stale` | update AV definitions |
| `av_realtime_off` | turn real-time malware protection back on |
| `mac_gatekeeper_off` | turn Gatekeeper back on |
| `scrub_overdue` | start the scrub |
| `process_alert` | terminate the process |
| `readonly_fs` | remount the filesystem read-write |
| `gateway_unreachable` | restart networking |
| `mac_firewall_off`, `win_firewall_off` | turn the firewall back on |
| `reboot_required`, `kernel_outdated` | reboot |
| `patch_alert`, `cve_found`, `patch_sla_violation` | patch |
| `password_stale`, `secret_exposed` | rotate a credential (no command in this build, so it refuses) |
| `metric_critical`, `metric_warning`, `snapshot_stale` | see below |

If you permit none of an event's actions, the receipt names the first one and
refuses it as `action_not_allowed`, so the page does not look empty when the loop
has simply been told to do nothing.

### One alert, several conditions

A few alerts describe more than one thing and say which in their payload.
`metric_critical` is the per-host resource alert — the one that fires when a
fleet host fills its disk — and it covers seven different resources. The remedy
for a full filesystem is not the remedy for CPU saturation, so those events map
through the payload field that distinguishes them:

| Alert | Reads | Acts on |
|---|---|---|
| `metric_critical` | `metric` | a full **disk** takes the disk ladder; **inodes** take the rungs that delete files rather than free bytes; **memory** and **swap** drop reclaimable cache |
| `metric_warning` | `metric` | **disk** and **inodes** only, with a shorter ladder that stops before the image prune and `fstrim` |
| `snapshot_stale` | `kind` | a **zfs** pool gets a timestamped snapshot |

A value with no entry is not a candidate at all. Nothing in the catalog frees
CPU, conntrack entries or file descriptors, and a btrfs snapshot needs a source
subvolume and a destination path that no alert carries — so those are left alone
rather than given a remedy that would not work.

Every action is checked against what the three agents actually implement, and
against whether the event that triggers it names a host. An action tied to a
server-side check, or to an alert that does not say which machine, would be a
checkbox that can never do anything, so the catalog has none.

An event maps to an **ordered ladder**, not one action. A host low on disk has
half a dozen plausible remedies of escalating nerve; the loop takes the first
one *you* have permitted. That is what makes the allow-list a real control
rather than an on/off switch — the choice of remedy is yours, not the source
code's.

Commands go out in the same grammar an operator's own actions use (`svc:`,
`container:`, `exec:`, `ps:`), so autonomy inherits every gate they pass:
maintenance mode, quarantine, audit mode, the approval queue. Nothing here has
a private path to a host.

## What it will not do

* Act on an event class nobody has analysed. The event→action map is explicit;
  an unmapped alert is never a candidate.
* Act on an action class absent from your allow-list, or one this build does not
  recognise. A policy naming an unknown action has that action discarded.
* Build a command out of alert text. Command templates live in the source beside
  the safety analysis — a command assembled from remote data is how an alert
  becomes an injection vector. An alert may supply a *parameter* (which unit,
  which container), and only one made of letters, digits and `. _ @ / + -`, at most
  64 characters, not starting with a hyphen. A name containing a colon would
  re-split the wire format into a different action, so anything else is refused
  as `missing_parameter` rather than cleaned up.
* Send a host's agent a verb it does not implement. `svc:` is Linux and
  Windows; `ps:` is Windows only. An agent handed an unknown verb answers
  *success* and does nothing, so the loop refuses with `unsupported_platform`
  instead of writing a receipt that claims it acted.
* Act on an alert that does not say *which* thing broke. "A service failed"
  with no unit name refuses as `missing_parameter`.
* Touch a host outside the acting tenant.
* Decide for itself whether it worked. That judgement belongs to the same
  per-host checks engine you already use; if failing checks increase, the
  receipt says so and `remediation_failed` fires. It does not undo anything —
  see below for why there is no rollback.

## Receipts

Every decision produces one, whether it acted, refused, escalated or was in
shadow. (A tenant at **off** records nothing.) A receipt carries the trigger, the
action, the command, the verdict, a machine-readable reason, the blast radius, and
the precedent that justified it.

It is self-contained. The alert will be pruned and the fleet will
have changed by the time somebody asks why this happened, so the receipt does
not point at that context — it holds it.

An alert that stays open is looked at again on every pass. When the decision is the
same and touches nothing (a shadow verdict or a refusal), the receipt of that alert is
kept and counts the passes (`repeats` and `last_seen`) instead of a new one being
written. A changed decision, and every action, is a receipt of its own. The page shows
the newest 500 receipts you can see and the server keeps 2,000. On an install with tenants, a tenant sees only its own receipts.
If your role is limited to some hosts, you see only the receipts of those hosts.

Refusal reasons are a closed set, so the **Why it decided that** card can tell you
*"blocked 41 times for blast_radius"* instead of showing you forty-one paragraphs.

**Prior incidents can be forgotten.** The evidence itself lives on the Alerts
page under *What happened last time*, and each row has a delete (or use **Forget
all**) — because an outcome recorded from a fix that did not really fix anything
keeps arguing for that action every time the alert comes back. Forgetting one is
admin-only and audited, and it sticks: a forgotten incident is not re-learned on the
next sweep.

You can delete one receipt with the trash button on its row, or clear every receipt
you can see with **Clear receipts** in the toolbar of that card. It is admin-only and
audited — who cleared it, how many rows, and how many of those were still waiting on
their verification sample. It changes nothing the loop decided and does not stop it
running.

## Recommended rollout

1. Open **Automation → Autonomy**. The **Decisions** tab is empty, because nothing
   is recording yet.
2. On the **Rules** tab, set **Mode** to **Shadow — record, never act** for one
   tenant and press **Save envelope**. Leave it for a few weeks.
3. Read the receipts. For each one ask: would I have done that?
4. Narrow the allow-list to the actions you agreed with, set a blast-radius
   limit you are comfortable with, and switch that tenant to **Enabled**.
5. Keep reading the receipts.

Step 3 is the point of the whole design. You are not asked to trust it — you are
asked to check its homework for a few weeks first.

## What happens when it acts

1. The command is queued through **the same channel an operator's own commands
   use**. Every guard they pass, it passes: maintenance mode, quarantine, audit
   mode, the four-eyes gate. A refusal is reported as a refusal, not as success.
2. A **snapshot of the host's own checks** is taken first.
3. Dispatch is asynchronous — the agent collects the command on its next
   heartbeat — so a second checks sample is taken **15 minutes later**, or after two
   of that host's poll intervals if that is longer.
4. The agent returns the command's **exit code**, and that outranks everything
   else: a non-zero code is the action telling you it did not do the thing, and
   no amount of unchanged checks argues otherwise. A command the agent never
   reported at all — the host was offline, or its poll interval is longer than
   the verify window — gets the note "no result from the agent" on its receipt.
5. If failing checks went **up**, or the command exited with a non-zero code, the
   receipt is marked unverified and `remediation_failed` fires. A command the agent
   never reported is marked unverified too, without the event: nothing ran that
   could have failed. Otherwise the receipt is marked verified: the agent reported
   the command with exit code 0 and the checks did not get worse.

Only an action that reported **rc 0** *and* whose alert then closed becomes
precedent. An alert that cleared on its own while a command sat uncollected in
the queue is not evidence about that command, and a receipt with "no result from the
agent" never becomes precedent.

A command the loop queued expires after one hour. If the host has not collected it
by then (it was offline, or a closed change window held it), the server drops it
rather than run an old decision later.

An **escalated** action becomes a real entry in the Confirmations queue
(Automation → Confirmations), with a reason saying it was proposed by autonomous
remediation. Approving it dispatches through the ordinary path. Ignoring it does
nothing, and like every pending entry it expires after an hour. While one entry is
pending for the same host and command, the loop does not park another.

## There is no rollback

You cannot un-restart a service, un-vacuum a journal or un-reboot a host. Almost
nothing this loop does is reversible, so a receipt has no "rolled back" state that
would suggest a failed action had been undone.

What you get instead is the honest version: it tells you the fix made things
worse, promptly and with the numbers, and leaves the host in the state it is
actually in. If you want a change reversed, you reverse it — with the full
picture in front of you.

That is also the argument for the blast-radius limit and the allow-list being
tight to begin with. An action you would not want to have to undo by hand is one
to leave switched off.

## API

| Method & path | Purpose |
|---|---|
| `GET /api/autonomy/policy` | The envelope of your tenant and the action catalog (any signed-in user) |
| `PUT /api/autonomy/policy` | Save the envelope (admin, audited). A field you leave out keeps its stored value. |
| `GET /api/autonomy/receipts` | The newest 500 receipts you can see, and the count per reason |
| `DELETE /api/autonomy/receipts` | Clear every receipt you can see; with `?id=<receipt id>` delete one (admin, audited) |
| `POST /api/autonomy/preview` | `{device_id, action}`: the blast radius of acting on a host |
