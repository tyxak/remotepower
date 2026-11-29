# Approvals (change approval)

**Where to find it:** the switch is under **Settings → Security → Change approval
(maker-checker)**. The requests that wait for a decision are on **Automation →
Confirmations**. The sidebar entry shows how many are pending.

With change approval on, a risky change you ask for does not run. It waits until a
second administrator approves it. This is the four-eyes rule that change-management
audits look for: no single account can reboot a host, upgrade a fleet or run a script
alone.

## Turn it on

Open **Settings → Security → Change approval (maker-checker)**:

- **Require approval for risky actions** switches the rule on. It is off by default.
- **Requester cannot approve their own change** is on by default. Untick it only on
  an installation with a single administrator.
- **Actions that require approval** picks which kinds of change wait. The default
  kinds are **Reboot**, **Shutdown**, **Agent update**, **Agent uninstall**, **Package
  upgrade** and **Container action**. You can add **Run command**, **Compose**,
  **Service control**, **Kill process** and **Scan**, or take kinds out.

Changing any of these asks you to confirm your password or a one-time code first
(see [settings.md](settings.md)). Taking a kind out of the list asks too, and adding
one does not. An API key cannot change them.

## What waits

A change waits when its kind is in the list. The kinds cover:

| Kind | What it covers |
|---|---|
| **Reboot** | A reboot, a reboot only if one is required, a hard power cycle of a smart plug |
| **Shutdown** | A shutdown, and switching a smart plug off |
| **Agent update**, **Agent uninstall** | Updating or removing the agent on a host |
| **Package upgrade** | An upgrade on a host, a Windows or macOS upgrade, a winget update |
| **Container action** | Start, stop, restart, pause, unpause or update a container, or read its logs |
| **Run command** | A script, a PowerShell or cmd command, a write in the file manager, installing or removing software |
| **Compose**, **Service control**, **Kill process** | Compose deploys, systemd service actions, killing a process |
| **Scan** | Refreshing the package lists of a host |

Some things wait whatever the list says:

- A command you type into **Run command** on a host, with or without waiting for the
  output, waits whenever change approval is on.
- A Proxmox guest action that needs **Allow VM/CT lifecycle actions** (reboot, clone,
  migrate) waits.
- Starting a rollout waits when its kind is in the list: **Package upgrade** for an
  upgrade, **Reboot**, **Agent update** for an agent self-update, or **Run command** for
  a script. A rollback waits when **Run command** is in the list.
- A scheduled command that comes due and an [auto-patch](auto-patch.md) run wait for
  each host, for the kinds in the list. A policy with rings starts its rollout
  without asking.
- A proposal of the [AI executor](ai-executor.md) always waits, and so does a write
  tool called by an AI host on a host that has *require confirmation* on (see
  [mcp.md](mcp.md)).

Some things never wait. A change of a host's poll interval does not, and neither does
switching a smart plug on. The UPS auto-shutdown (**Settings → Security**) does not
either, because it is an unattended safety action and not a change somebody asked for.

## Ask for a change

The dialogs for shutdown and reboot show two more fields while change approval is on:

- **Reason for this change** (up to 300 characters).
- **Ticket / change reference** (optional, up to 64 characters), for example `CHG-1042`.

The approver sees only what you write there, so say why. A change parked without a
reason shows **no reason given** on the Confirmations page. The API takes `reason` and
`ticket_ref` in the body of the request.

When a change is parked, the request answers `202` with `approval_required: true` and
the id of the confirmation. Nothing has run yet.

## Approve or reject

**Automation → Confirmations** lists the requests with their **Status**, **Requested**
time, **Action**, **Host**, **Requested by**, **Why** and **Source**. **Source** reads
*operator* for a change a person asked for and the name of the AI host for a request that
came from an AI. Only administrators see the page.

- **Approve** asks you to confirm and runs the change at once. The command history and
  the audit log name both people: the actor reads `mcp:alice (approved by bob)`.
- **Reject** takes an optional note of up to 256 characters.
- **Preview**, on a parked upgrade of a Linux host, shows what the upgrade would change.
- You cannot approve a change you requested unless you unticked **Requester cannot
  approve their own change**. A scheduled command counts as requested by the person who
  scheduled it.
- If the host is quarantined, in audit (read-only) mode or the server is in
  maintenance mode when you approve, nothing runs and the request stays pending, so you
  can approve it again later. Any other failure marks the request **failed**.
- A request that nobody decides within one hour becomes **expired** and raises the
  *MCP confirmation expired without operator decision* event.
- The page keeps at most 200 requests for each organisation. When an organisation holds more, its oldest requests that nobody waits on go first, and then its
  oldest waiting ones, which expire like any request that nobody answers. Another organisation's requests are never removed to make room, and a key limited to part of the fleet holds a fifth of them (40): its own oldest requests go first when
  the page overflows. A request that a tenant parks for a rollout names no host and carries the tenant that parked it: that tenant's administrators and yours see it and may decide on it. **Clear resolved**
  removes the approved, rejected, failed and expired ones and leaves the pending ones.

You see only the requests for hosts you may see. A tenant administrator decides on the
hosts of their own tenant, and an API key with a host scope on the hosts of its scope.

## API

- `GET /api/confirmations` lists the requests (administrators).
- `POST /api/confirmations/{id}/approve` and `POST /api/confirmations/{id}/reject` (with
  an optional `note`) decide one. A request that is not pending answers `409`. Approving needs a
  person who is signed in. An API key answers `403` with the code `second_signature_needs_a_person`,
  because a key that the requester made would be "a different admin". Rejecting is open to a key.
- `DELETE /api/confirmations` clears the resolved ones.
- `PATCH /api/devices/{id}/require_confirmation` with `{"require_confirmation": false}`
  lets AI-host write tools run at once on that host. It is on by default, and it is
  not a switch of change approval.

The audit log records `mcp_confirmation_requested` when a change is parked,
`mcp_confirmation_rejected` and `mcp_confirmations_cleared`, and an entry named after
the action (for example `mcp_queue_command` or `mcp_exec_command`) when an approved
change runs. See [audit-log.md](audit-log.md).

## Related

- [Command history](command-history.md) shows the commands that ran after an approval.
- [MCP](mcp.md) describes the AI host side of the Confirmations page.
- [Security](security.md) lists the other four-eyes controls, such as the break-glass
  reveal of a stored credential.

---

[← Back to docs index](README.md)
