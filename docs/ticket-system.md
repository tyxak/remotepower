# Built-in ticket system (helpdesk)

RemotePower ships a **built-in ticket system**: a lightweight helpdesk that lives
right next to your fleet, so the alert you just saw and the work you do about it
stay in one place. It is **on by default**. Switch it off under **Settings →
Advanced → Optional modules → Tickets** if you don't want it.

Tickets need no separate tool and no per-seat licence. If you already use Jira /
ServiceNow / Zendesk, those integrations still exist (see
[webhooks.md](webhooks.md)); the built-in system is for teams who would rather not.

**Where to find it:** **Tickets** at the top of the sidebar, with the tabs **Needs
triage**, **My tickets**, **Team** and **Other**. The settings are on **Settings →
Tickets**.

## Turning it off

**Settings → Advanced → Optional modules → Tickets** is the master switch, and it
is **on by default**. Switch it off and the **Tickets** nav item disappears *and*
every `/api/tickets/*` route returns 404 at the dispatcher: the module is off, not
merely hidden. Nothing is deleted. Switch it back on and your tickets are where you
left them.

## What a ticket is

| Field | Notes |
| --- | --- |
| **Number** | Every ticket has a stable `#RP000042` number. A ticket opened from an alert uses that alert's number. Every other ticket (by hand, from email, from the portal, from a schedule or from an automation rule) draws from a separate band that starts at `#RP900001`, so the two never collide. |
| **Type** | **Incident**, **Request** or **Change**. Alerts always become Incidents and you pick the type for anything you raise by hand. Tickets from email, the portal and a recurring schedule are Requests; an automation rule opens Incidents. |
| **Priority** | **P1 Major**, **P2 Critical**, **P3 Warning**, **P4 Low**. A ticket from an alert takes its priority from the alert's severity: critical and high give P2, medium gives P3, anything else gives P4. P1 is chosen by hand. A ticket you create by hand starts at P4. |
| **Status** | Ongoing · Pending customer · Pending internal · Resolved · Closed. The first three count as open. |
| **Assignee & group** | Who owns it, and which team it belongs to. |
| **SLA** | A time target derived from the priority (see below). |
| **Hosts** | One or more affected hosts, attached from your fleet (up to 50). |
| **Contact email** | Where **Send email** writes to. A ticket that came in by email starts with the sender's address. |
| **Parent / sub-tickets** | A ticket can be a child of a master ticket. |

In a ticket you change the status, type, priority, assignee, group, contact email,
parent and hosts and then choose **Save**. The buttons for ownership, notes, email
and hours act at once.

## Creating tickets

- **From an alert.** Open the **More actions** menu of an open alert in the Alerts
  inbox and choose **Open ticket**. It opens an Incident linked to that alert,
  inheriting its severity, host and title, assigns it to you and acknowledges the
  alert. The alert's full detail is added as the first internal note. An alert gets
  one ticket: asking again finds the one that exists.
- **By hand.** **New ticket** on the Tickets page. Give a subject, then pick the type,
  priority and affected hosts.
- **From email.** If you point the ticket mailbox at an inbox (see below), a message
  that doesn't match an existing ticket opens a new Request at P4, so customers can
  raise tickets just by emailing you.
- **From the customer portal.** A submission from a customer opens a Request at P4. If
  you turn on **Require operator approval before a portal-submitted ticket enters the
  queue** (**Settings → Tickets → Customer portal**), an admin approves or rejects it
  first, under **Portal submissions awaiting approval** on the **Needs triage** tab.
  See [customer-portal.md](customer-portal.md).
- **From a schedule.** See [Recurring tickets](#recurring-tickets).
- **From an automation rule.** The **Open a ticket** action of a rule opens an Incident
  for the event's host. See [automations.md](automations.md).

The loop closes both ways. When you resolve or close a ticket that came from an alert,
the **linked alert is resolved for you**. When the alert clears on its own (a recovery
event resolves it), the ticket gets an internal note and, if it is still **Ongoing**,
is resolved too. A ticket that someone has moved to a Pending status keeps its status
and only gets the note. If you turned off **Let every signed-in user acknowledge,
resolve and assign alerts** (**Settings → Notifications**), a ticket action touches the
alert only when an admin takes it.

## Ownership, teams and groups

- **Take ownership** assigns the ticket to you and sets its group to your team.
- **Assign to group…** hands a ticket to a team's queue. Pick the group in **Group /
  team** first. It asks you to confirm, clears the assignee and moves the ticket to
  *Pending internal*, ready for whoever picks it up next.
- Set your own team under **My Account → Team**. Everyone who types the same team name
  is on that team, which powers the **Team** tab.

The Tickets page has four tabs:

| Tab | Shows |
| --- | --- |
| **Needs triage** | Open tickets with no assignee and no group (**New tickets**). Admins also see **Portal submissions awaiting approval** here when there are any. |
| **My tickets** | Open tickets assigned to you (**My open tickets**). |
| **Team** | Open tickets whose group is your team, or whose assignee is on your team (**My team's open tickets**). It stays empty until you set your team. |
| **Other** | Everything else: other people's open tickets and every closed one (**Other tickets (open & closed)**). It shows 50 rows at a time, with a **Show … more** button for the rest. |

A ticket shows on one tab only. One assigned to you shows under **My tickets**, not
under **Team**, even when it carries your team's group. A Resolved or Closed ticket
always shows under **Other**.

Each table counts its tickets in its heading and sorts when you click a column heading
(highest priority first, then newest, by default). With **My Account → Appearance →
Page sections** set to **One long page**, the four tables sit on one page.

- **Search** matches the number, subject, host, group and assignee. Type a number as
  digits, such as `42`, not as `#RP000042`. **All types** filters by type. The list
  holds the 1,000 most recently updated tickets that match, so search to reach older ones.
- **Bulk actions.** Tick the box at the start of one or more open tickets. **Assign to
  me** and **Resolve selected** appear above the tabs and change the tickets one by
  one.
- **On a host.** A host with an open ticket shows a ticket icon next to its name on
  **Hosts**. Click it to see that host's tickets. The **Tickets** entry in the sidebar
  shows how many tickets are open.

## SLA targets

Each priority has a **time target** in hours, set under **Settings → Tickets → Ticket
SLA targets**. The defaults are P1 = 1 h, P2 = 4 h, P3 = 24 h and P4 = 72 h. A target
can be anything from 0.1 h (6 minutes) to 8,760 h (one year). The clock starts when
the ticket is created and runs while the ticket is open. A reply does not stop it, and
neither does a Pending status. It stops when the ticket is Resolved or Closed. Through
the API, `POST /api/tickets/sla` also takes a `by_type` object that gives one type
(`incident`, `request` or `change`) its own hours for the priorities you name; the
settings page has no control for it.

Open tickets show the time remaining, and a red **overdue** badge once they pass their
target. The server checks every five minutes or so for tickets that have passed it.
For each one it raises a single **Ticket SLA breached** alert (High for P1 and P2,
Medium for P3 and P4) and fires the `ticket_sla_breached` webhook event once.
Resolving or closing the ticket resolves that alert.

## Business-hours SLA calendar

By default SLA targets count wall-clock hours (24/7). Turn on **Settings → Tickets →
Business hours (SLA calendar) → Enable business-hours SLA** to count **business time
only**: the SLA clock pauses overnight, on weekends and on configured holidays. With
hours of 09:00 to 17:00 on weekdays, a 24-hour target on a ticket opened on Friday at
16:00 falls due on Wednesday at 16:00 instead of Saturday.

Either pick a named **Time period** (see [time-periods.md](time-periods.md); it has its
own time zone, hours and holidays), or fill in the hours here: a **UTC offset** in
minutes (-720 to 840), the hours of each weekday and a holiday list (one date per
line, up to 200). A day takes up to six ranges, so a lunch break is two. A range that
ends before it starts crosses midnight. A day with none is closed. When you pick a
period, the hours typed here are ignored. With the calendar on, the server computes the
due date and the breach flag, so the ticket list and the ticket agree.

## Master and sub-tickets

A big incident often spawns smaller pieces of work. Type another ticket's number in
**Parent ticket #** (digits only, such as `182`) and the ticket becomes a sub-ticket.
The list nests children under their master, marks the master with a **master** badge
and shows **child of #RP…** on each child. When you resolve or close a master,
RemotePower offers to set its open children to the same status in one step.

## Email: replies and threading

The ticket system sends and receives email through your existing mail servers.

- **Outbound** uses your SMTP settings (**Settings → Notifications → Email
  notifications (SMTP)**). **Send email** mails the text you typed to the ticket's
  **Contact email** and adds it to the conversation. The subject starts with the ticket
  number (`#RP000042 …`) so a reply finds its way back. You can attach files, up to 10
  per email and 15 MB each. Your personal **HTML signature** (My Account → Profile →
  Email signature) goes at the end, as a rich part with a plain-text fallback.
- **Inbound** uses a dedicated IMAP mailbox (**Settings → Tickets**). Tick **Poll a
  mailbox for ticket replies**, fill in the host, port (993 by default), username,
  password and folder, and use **Test IMAP** to check the login and the folder.
  **Send test email** checks the outbound side. The poll interval is 300 seconds by
  default, and the form takes 120 to 3600. Each poll reads up to 200 new messages.
  A message with a `#RP` number in its subject is added to that ticket when it comes
  from an address that is on it: the **Contact email**, an address that has already
  written to the ticket, or the email address of an enabled account (My Account →
  Notifications) that belongs to the ticket's tenant or to your own organisation.
  A ticket that was *Pending customer* moves to *Pending internal*, and the ticket shows
  a **new reply** badge until someone opens it. A message with no matching number, or
  with one from another address, opens a new ticket (the second says which number it
  named), because anyone can write to the mailbox and the number is on every mail the
  ticket sent. A ticket keeps up to 1,000 messages and 200,000 characters of them, whoever adds one. A reply from the page, a mail sent from it and a customer's reply in the portal are refused when the ticket
  is full (open a new ticket). A reply that comes in by mail opens a ticket of its own, which says which number it named and stays with the organisation of the full one, and the sender gets the
  acknowledgement of a new ticket. Attachments are kept (up to 10 per
  message, 15 MB each; a larger file is skipped, and so is one that would take the
  attachment folder past 2 GB, which the message says). Auto-replies, bulk mail and the
  system's own outgoing messages are skipped, so nothing loops.

**Who gets the email.** The ticket's **Contact email**. When that is empty, RemotePower
takes the first address it finds in the host's CMDB contacts, then in the host's CMDB
documentation, then in the host's notes. If it finds none, **Send email** says there
is no recipient and sends nothing.

### Auto-reply

**Settings → Tickets → Ticket auto-reply** can send one acknowledgement to the sender
of an email that opened a new ticket. Tick **Auto-reply to new email tickets** and set
a subject and a message. The ticket number is put in front of the subject for you, and
a blank message sends a short default thank-you. It needs SMTP and goes out once per
ticket. It never goes to no-reply, mailer-daemon, postmaster, bounce or similar
addresses, and it is marked as automatic so the poller skips it.

## The conversation

Each ticket keeps a thread, oldest message first, with the newest at the bottom (the
view scrolls there for you). What you send and what the customer replies show as
separate bubbles, next to internal notes. One box and three buttons sit under the
thread:

| Button | What it does |
| --- | --- |
| **Send email** | Emails the text, and any files you attached, to the contact and logs it. |
| **Add internal note** | Saves a note for your team. It is never emailed and the customer portal never shows it. |
| **Log reply (not sent)** | Records a reply you gave another way, such as by phone. It sends no email, and the customer portal shows it as a reply from support. |

The thread starts with the alert's detail for a ticket opened from an alert. An
attachment has a download icon, and an image, a PDF or a plain-text file has a preview
icon too. **View email thread** opens the whole correspondence in a clean window you
can print. **+ Log hours** records time on the ticket, billable by default (see
[time-billing.md](time-billing.md)).

Anyone signed in can read tickets. Creating, changing and replying to tickets, and
logging hours, need a role that can change things, so a read-only role such as viewer,
auditor or finance cannot (see [users-and-roles.md](users-and-roles.md)). **Delete
ticket** needs an admin and removes the ticket, its messages and their attachment
files for good.

## Canned replies

Reusable reply snippets for answers you type over and over ("we're looking into it",
"resolved, please confirm"). Admins manage them under **Settings → Tickets → Canned
replies**: fill in **Name** and **Reply text**, then **Save canned reply**. Saving a
name that exists updates it, and each row has **Edit** and **Delete**. A server keeps
up to 50 replies, a name is up to 80 characters and a text up to 4,000. Once there is
one, everyone gets an **Insert canned reply…** picker under the message box on every
ticket. Placeholders substitute at insert time:

| Placeholder | Becomes |
|---|---|
| `{ticket_id}` | The ticket's `#RP…` number |
| `{customer}` | The ticket's contact email address |
| `{assignee}` | The current assignee |

The inserted text is normal composer text, so edit it freely before sending.
`GET/POST /api/tickets/templates`.

## Satisfaction survey (CSAT)

Turn on **Settings → Tickets → Satisfaction survey (CSAT) → Send a satisfaction survey
on resolve** to email the contact a one-click rating when a ticket is resolved or
closed. The email offers **Good / Okay / Bad**, each a signed link
(`GET /api/tickets/csat`) that needs no login and works for 30 days. The first click
records the rating on the ticket; a later click only says it is already recorded. The
rating shows as a **CSAT: Good / Okay / Bad** badge next to the subject in the ticket
list. The survey needs SMTP and a contact email for the ticket, goes out once, on the
first resolve, and never goes to automated senders. For a ticket that belongs to a tenant,
and for a ticket that a tenant or a key or role that is limited to part of the fleet
resolves, it goes to a person who wrote to the ticket by e-mail, and to no address that
was typed. The links are built from the
**Dashboard public URL** (**Settings → Notifications**) when you set one, and from the
address you opened RemotePower at when you did not. A survey that a tenant or a limited
key sets going is sent only when the public URL is set.

## Recurring tickets

For chores that must happen on a cadence, such as a quarterly restore drill or a
monthly certificate review, add a **recurring ticket** under **Settings → Tickets →
Recurring tickets**: a **Subject**, an optional **Body** (it becomes the first
internal note), a **Priority** (P2, P3 or P4) and a 5-field **Cron**
(`min hour day month weekday`, server-local time). Each field is `*`, a number or
`*/step`. Ranges (`1-5`), lists (`1,15`) and names (`mon`) are refused, and all five
fields must match. When the cron matches, the server opens a normal ticket (type
*Request*, `created_by: schedule`, no assignee, so it lands on **Needs triage**). A
schedule fires at most once per matching minute, even across worker processes, and one
that was missed in the last hour while the server was down fires when it is back. To
stop a schedule, delete it from the list.
`GET/POST /api/tickets/schedules`.

## A note on privacy

Ticket records and attachments live in your data directory with the rest of
RemotePower's state, and no external helpdesk service is involved. What leaves the
server is what you choose to send: ticket emails go through your SMTP server, and the
`ticket_opened`, `ticket_resolved` and `ticket_sla_breached` events go to any webhook
destination that listens for them. If you turn on the AI assistant, open tickets are
one of the sources it can read (**Settings → AI assistant → Knowledge index (RAG)**,
see [rag.md](rag.md)).

## With multi-tenancy

A ticket belongs to the tenant of the host it is about. A ticket that names no host belongs to the tenant of the account or the API key that opened it, and one that nobody can attribute (an email from a customer, a portal submission) belongs to the operator's own tenant. A tenant's **Send email** goes to the people who have written to the ticket by e-mail, and to no other address (a contact that the tenant wrote in its own record does not count): the mail leaves through your mail server, from your address, so anyone else is mailed from your own account. With tenant isolation on, every list, search, edit, attachment and e-mail thread shows a user only their own tenant's tickets, and a ticket can only name hosts the user can see. Hours logged on a ticket are part of time tracking, which stays with the operator's organisation. The mailbox, auto-reply, SLA targets, canned replies and recurring tickets belong to the platform operator.

See also: [Internal contact directory](contacts.md) · [Webhooks & ITSM](webhooks.md)
· [Alerts & notifications](alerts.md).
