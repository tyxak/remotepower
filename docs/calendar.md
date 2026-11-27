# Calendar

**Scheduling → Calendar** is a **shared events calendar** for the whole team —
backups, deploys, certificate renewals, maintenance, or anything else you want
everyone to remember.

## How it works

- Events are shared across all users of the instance: one team calendar, not a
  per-user view. A calendar holds up to 1,000 events.
- Add an event with a title (up to 120 characters), a start and optional end, a
  description (up to 2,000 characters), an **all-day** flag, a colour (blue, green,
  amber, red, purple, teal or slate) and a repeat (none, daily, weekly, monthly or
  yearly). It shows on the month grid for everyone. Use **‹**, **›** and **Today** to
  move between months.
- The dashboard's **Upcoming** card lists the next three items within 45 days,
  from the calendar, the [scheduled commands](schedule.md) and the
  [maintenance windows](maintenance.md) together. The month grid shows only
  calendar events, plus one amber **Auto-patch: …** event for the next run of each
  enabled [auto-patch](auto-patch.md) policy. The policy owns that event: change
  the policy, not the event.
- **Export .ics** gives you the calendar as an iCalendar feed
  (`GET /api/calendar.ics`) to subscribe to from a phone or desktop calendar. An
  admin can **Import .ics** from a file (`POST /api/calendar/import`). The import
  reads the title, description, start, end and the repeat frequency of each event,
  and ignores other parts of a repeat rule such as the weekday list or the
  interval. It does not look for duplicates, so importing a file twice adds its
  events twice, and it stops at the 1,000-event limit.
- Use it as a human-readable record alongside the automated systems: note *when*
  a planned change is happening so it lines up with the relevant
  [maintenance window](maintenance.md).

## Calendar vs. the automated schedulers

The Calendar is a **memory aid**, not an executor — it does not run anything.
For things that actually fire:

- [Scheduled Commands](schedule.md) — a command at a time you choose, once or
  repeating. It has its own calendar feed, and its dialog can add a calendar
  event for the job.
- [Cron & timers](cron.md) — recurring jobs on a host.
- [Auto-patch](auto-patch.md) — recurring package upgrades.
- [Tasks](tasks.md) — a shared kanban board for work-in-progress.

## Permissions

Everyone signed in can read the calendar and export it. Adding, editing and deleting
events needs a role that can change things, so read-only roles (viewer, auditor,
finance) cannot. Importing is admin-only. Changes are visible to the whole team and
are audit-logged.

## With multi-tenancy

The calendar belongs to the organisation that runs the installation: it names your hosts and your on-call schedule. With tenant isolation on, only users of the default tenant can read, export or change it, and the dashboard's upcoming list leaves it out for everyone else.
