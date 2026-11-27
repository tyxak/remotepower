# Command history and the command queue

**Where to find it:** **Fleet → History** lists every command RemotePower has sent to a
host. **Automation → Command Queue** lists the commands that are still waiting to be
picked up.

A command is anything the server asks an agent to do: a reboot, an upgrade, a script,
a container action, a firewall change. Each one is queued for the host and delivered
when the agent next checks in, about once a minute. These two pages show the two ends
of that path: what has been sent, and what has not been delivered yet.

## History

**Fleet → History** is a log with the columns **Time**, **Actor**, **Host** and
**Command**. Type in the filter box to search all four, and click a column heading to
sort. **Refresh** reads it again.

- **Actor** is the account that asked for the command. A command that nobody typed
  carries the name of what sent it, with the account behind it in brackets:
  `scheduler(alice)` for a [scheduled command](schedule.md), `autopatch(alice)` for an
  [auto-patch](auto-patch.md) policy, `backup(alice)` for a backup job and
  `automation(rule name)` for an [automation](automations.md) rule. A change that
  waited for [approval](approvals.md) reads `mcp:alice (approved by bob)`.
- **Command** is the command as it was queued, cut at 600 characters. For a command you
  typed (**Run command** on a host), only the start is kept: 40 characters, or 60 when
  you waited for the output. The history shows that a command ran and who ran it, and it
  does not keep the script. Do not rely on it as a copy of what you typed.
- Every signed-in role can open the page. A role that is limited to some hosts, and a
  tenant, sees only the commands of the hosts it may see. A row with no host (a batch
  or a platform job) is not shown to them.
- **Clear** empties the log. It is for administrators, asks first and is written to the
  [audit log](audit-log.md) as `clear_history`.

The log is a rolling buffer of the newest 200 commands. You can raise it to 20,000 with
**Command history rows kept** under **Settings → Alert parameters → Reliability tuning**
(the lowest value is 50). Rows past the cap move to a compressed archive file in the data
directory on the JSON backend. On the SQLite and PostgreSQL backends they are dropped,
and the same actions stay in the [audit log](audit-log.md) and in the archived
`command_queued` events. **Settings → Advanced → Data retention & maintenance** can also
cut the log by age. See [data-retention.md](data-retention.md).

`GET /api/history` returns the log, newest first. It takes `limit`, `offset`, `q` (a
text filter), `sort` and `order`, and `meta=1` for a total and a next-page cursor.
`DELETE /api/history` clears it.

## Command queue

**Automation → Command Queue** shows each host that has commands waiting. A host that
is online collects its queue within one check-in, so on a healthy fleet the page is
mostly empty. Commands pile up while a host is offline, and they all run when it comes
back.

- Each host card shows whether it is online or offline, how many commands wait and
  whether the host is quarantined. Each command shows its type (a **reboot**, an
  **exec** script, a container action and so on) and a readable summary. The DNS
  provider secrets that a certificate command carries are hidden.
- **Cancel** removes one command. **Clear all** on a host card removes that host's
  whole queue, and **Clear all pending** removes every host's. Only commands that have
  not been handed to the agent are affected. These actions are for administrators and
  are written to the audit log as `command_queue_cancel` and `command_queue_clear_all`.
- **Recently dispatched** underneath is the newest of the history, so you can see what
  was queued, when and by whom, after the agent has taken it. **Clear log** there clears
  the history, the same as **Clear** on the History page.
- The filter box searches the host names, the actors and the command text.
- A host keeps at most 100 waiting commands. Past that, a new command is refused with a
  "queue full" answer (HTTP 429), because an offline host would otherwise run everything
  at once when it returns. Clear its queue, or find out why it is offline.

A command can be held back in several ways before it reaches the queue: a host in
quarantine or in audit (read-only) mode refuses it, so does the server in maintenance
mode, and with [change approval](approvals.md) on, a risky one waits for a second
administrator and is not queued until then. A [maintenance window](maintenance.md) with
**Gate command/upgrade execution** ticked keeps the commands in the queue until it opens.

`GET /api/command-queue` lists the queue. `DELETE /api/devices/{id}/command-queue`
cancels one command (with `?index=N`) or the whole queue of one host, and `DELETE
/api/command-queue` clears them all. See also [fleet-management.md](fleet-management.md).

---

[← Back to docs index](README.md)
