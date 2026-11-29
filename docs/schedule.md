# Scheduled Commands

**Scheduling → Schedule** runs a command on a host at a time you choose, once or
on a repeating schedule, instead of dispatching it now.

## Adding a job

Press **Add job** and fill in:

- **Host.** The host the command runs on.
- **Command.** One of **Shut down**, **Reboot**, **Suspend (sleep)**, **Wake
  (Wake-on-LAN)**, **Upgrade packages** (apt, dnf or pacman, with cleanup),
  **Upgrade packages + cleanup + reboot**, or **Run script…** (pick a script from
  the library). The API also accepts `docker_prune` and
  `container_restart:<container name>` for a container the agent has listed.
  **Wake** is sent by the server itself at the time, so it works while the host
  is off.
- **When.** **One-shot** takes a date and time. The repeating choices are **Every
  hour (:00)**, **Every N hours** (1 to 23), **Daily**, **Weekly**, **Monthly**
  (day 1 to 28) and **Custom cron**, a 5-field expression (minute, hour, day of
  month, month, day of week). **Every N hours** runs at minute 0 of hour 0, N,
  2N and so on, counted from midnight.
- **Suppress alerts for 1h (maintenance window).** Tick it to create a
  [maintenance window](maintenance.md) for that host that opens at the run time
  and lasts one hour, so the reboot or the upgrade doesn't page anyone. A
  repeating job gets a repeating window on the same schedule.
- **Add to calendar.** Tick it to put a one-hour event for the next run on the
  [Calendar](calendar.md): amber for a reboot or an upgrade, blue for anything
  else. A **Daily**, **Weekly** or **Monthly** job gets an event that repeats the
  same way, the hourly choices get a daily event and a custom cron gets a single
  one. It is a note. It does not follow later changes to the job.

Choosing **Reboot** or one of the upgrade commands ticks both boxes for you.

### Time zones and cron fields

A repeating job is read by the server, in the **server timezone**. The form
shows that zone under **Custom cron**. A **One-shot** date and time is the
time on your own computer, stored as that moment.

A custom cron field is `*`, `*/N` or a single number. Lists (`1,15`), ranges
(`1-5`) and day or month names (`SUN`) are refused with *invalid cron
expression*, so add one job for each time instead. Sunday is `0` or `7`.

The **Cron builder** below the list turns a plain-English description into a
cron expression, checks it and shows its next run times. It needs the AI
assistant to be set up. It can suggest an expression that uses a list or a
range, which the form above will not take: write that one as separate jobs.

## How it works

- Pending jobs are listed with Host, Command, Scheduled for and By (the admin who
  queued it). Edit a job from its row, or delete it, any time before it fires. A
  repeating job keeps running until you delete it. Each organisation can keep up to 200 jobs (a key limited to part of the fleet 40).
- At the scheduled moment the command is placed on the host's normal
  [command queue](agent-commands.md) and delivered on the agent's next
  heartbeat, so it rides the same audit log, quarantine and approval controls as
  any other host command. With change approval on, a command of a gated kind (a
  reboot or shutdown, by default) is not queued when it comes due: it is parked for a
  second admin in your name, and by default you cannot approve your own job (see
  [Approvals](approvals.md)). A request that nobody approves within an hour
  expires, and a one-time job is then gone; a repeating job is parked again at
  its next time.
- A command that comes due while the host is quarantined, its agent is in audit mode or the server
  is in [maintenance mode](maintenance.md#maintenance-mode-is-something-else) is skipped, and the
  [command history](command-history.md) says why. A repeating job fires again at its next time; a
  one-time job is not made up.
- If the server was down at the time, a repeating job catches up on what it
  missed in the last hour, and no more. A one-time job that came due while the
  server was down runs as soon as the server is back.
- An upgrade follows the host's [upgrade mode](patches.md#upgrade-mode), so a
  host set to Extended installs the new packages an update needs.
- Scheduling a **shutdown** or **suspend** on a host with no MAC address on record
  works, but the answer warns you that a scheduled Wake-on-LAN is not possible: the
  host stays down until someone wakes it.

## Calendar feed

`GET /api/schedule.ics` is an iCalendar feed of the scheduled jobs and the
maintenance windows, so you can see them next to your other events in a phone or
desktop calendar. One-shot jobs and one-shot windows are exact, and recurring
windows are left out. A repeating job with a
fixed time of day, such as **Daily**, **Weekly**, **Monthly** or a custom cron
with a set minute and hour, carries a repeat rule. **Every hour** and **Every N
hours** jobs are left out of the feed, as is any cron it cannot turn into a
repeat rule. `GET /api/devices/<id>/schedule.ics` is the same feed for one host: its
jobs, and every window that covers it, whether the window names the host, its group, one of
its tags, its site or the whole fleet.

Sign in with a session or an API key to get the jobs of the hosts you can see,
and the windows the **Maintenance** page shows you: the ones that name one of your hosts and
those for a group, a tag, a site, a smart group or the whole fleet. A tenant sees the windows of
its own tenant and the instance's. Calendar apps that cannot send a
header can use `/api/schedule.ics?token=<status token>` instead. That token is the
one under **Settings → Integrations → Status endpoint** (see
[Status board](status-board.md)), and its feed shows the whole instance.

## Related scheduling surfaces

- For jobs that run on the host itself, manage its own
  [crontab and systemd timers](cron.md).
- For automatic **package upgrades** with rings and holds, use
  [Auto-patch](auto-patch.md).
- For staged fleet-wide deploys, use [Rollouts](rollouts.md).
- To keep scheduled actions from alerting during expected downtime, tick the
  maintenance option above or define a [maintenance window](maintenance.md).

## Permissions

Adding, changing and deleting a scheduled command is **admin-only**, and every
change is audit-logged. Everyone who is signed in can see the list.
