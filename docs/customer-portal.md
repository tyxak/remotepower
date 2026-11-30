# Customer portal

The customer portal is a small, self-service page where your **customers** can
raise and follow their own support tickets — without an operator account and
without ever touching the RemotePower dashboard. It's opt-in, off by default, and
lives on its own closed `/api/portal/*` surface with no shared code or session
with the operator app.

## What a customer can do

- **Sign in with a magic link** — no password. They enter their email and receive
  a one-time sign-in link.
- **See their tickets** — only the tickets that belong to their own site
  (customer). They never see other customers' tickets, your internal notes, your
  hosts, or anything else in the fleet.
- **Open a ticket** to read the conversation and status, **reply** to it, and
  **submit a new ticket**. A reply to a resolved or closed ticket sets it to ongoing again.

That's the whole surface. The portal is narrow: tickets in, replies
out, nothing else.

## How it fits together

The portal reuses two things you already have:

1. **The ticket system** (Settings → Advanced → Optional modules → Tickets) — tickets are grouped by
   **site**, which is how the portal knows which tickets belong to which customer.
2. **The Contacts directory** — a contact is the person who gets portal access.

A customer is simply a **contact that has been given a site and portal access**.
Give a contact those two things and their email can use the portal; remove portal
access and they can't.

The portal needs the ticket system. With Tickets switched off, every portal route answers
404, the sign-in link included, so a customer cannot open or follow a ticket and nothing is
written to the helpdesk.

## Turning it on

1. **Enable the ticket system** if you haven't already (**Settings → Advanced →
   Optional modules**). Outgoing sign-in links need working email (SMTP) under
   **Settings → Notifications**. While **Notification sandbox mode** is on (**Settings →
   Security**), no mail leaves the server, and that includes the sign-in links.
2. **Enable the portal** under **Settings → Tickets → Customer portal**
   (`portal_enabled`).
3. **Set the portal URL** (`portal_base_url`) in the same section — the public address
   your customers reach the portal at (for example `https://support.example.com`).
   This is the address baked into every magic-link email, so it must be the real one.
   The portal cannot be switched on without it: saving with the portal on and the box
   (**Portal public URL**) empty is refused, and no link is ever built from the request host.
4. **Grant a contact access** — in Contacts, edit the contact, set its **Portal
   site** and tick **Allow customer-portal sign-in**. Their tickets are the tickets
   on that site.

5. **Optional: review new tickets first.** Under **Settings → Tickets → Customer portal**, tick
   **Require operator approval before a portal-submitted ticket enters the queue**. A customer who
   submits a ticket then sees that it is awaiting review, and nothing is created yet.

Customers then visit the portal URL, enter their email, and follow the link.

### Approving portal tickets

With approval on, each new submission waits in **Portal submissions awaiting approval**, a card on
the **Needs triage** tab of the **Tickets** page that only admins see. It shows the subject, the
sender, the site and the start of the message. **Approve** creates the ticket exactly as if the
customer had opened it with approval off. When the helpdesk already holds the most tickets it may, **Approve** answers 400 and the submission stays in the queue where it was (the audit log says `portal_ticket_approve_failed`): close tickets, then approve it again. **Reject** drops the submission. The queue holds up to
500 submissions, and one site holds at most a fifth of them (100). While the queue or the site's share is full, a customer who submits gets an error until an admin clears it, and the other sites'
customers are not affected by one site's share.
Replies to a ticket that already exists are not held.

## Sign-in flow

- The customer submits their email. If it maps to a portal-enabled contact, a
  one-time link is emailed to them (over your existing SMTP). The answer is the
  same whether or not the email is registered, and so is the time it takes: the server
  sends the mail after it has replied (before 8.0.2 a registered address waited for the
  mail server, so someone who timed the answers could tell which addresses belong to
  customers). The limits under Security notes still apply.
- The link works once and for 30 minutes. Clicking it starts a session held in a
  **HttpOnly cookie** — there is no token in the page's JavaScript, and the link token
  is stripped from the URL immediately after use. A session lasts an hour, and a
  contact has one session at a time. The cookie is marked Secure, so a browser keeps
  it only on an `https://` address. Use one for the portal URL. The
  [audit log](audit-log.md) records each session as `portal_session_open` with the
  contact and the site, and never the link.
- Signing out clears the session.

## Security notes

The portal was built to be exposed to the public internet, and it has its own tests:

- It talks **only** to the closed `/api/portal/*` namespace — never the operator
  API — and shares no session or code with the dashboard.
- Magic-link emails are built from the admin-set **`portal_base_url`**, never from
  the incoming request's `Host` header, so the link can't be redirected to an
  attacker's domain.
- A customer only ever sees tickets on their **own site**, and **internal notes
  are never returned** to the portal. The customer sees their own messages and the
  email correspondence on the ticket, the last 50 messages of it.
- Magic-link requests are rate-limited: 5 in 5 minutes from one address and 5 in
  30 minutes for one email. One IP address can open 10 tickets and send 30 replies an hour.
- The portal page is served with the same Content-Security-Policy as the dashboard
  (scripts and styles from the server only), and its violation reports go to the
  dashboard's endpoint, `/api/csp-report`. The portal's own `/api/portal/csp-report`
  endpoint is not named in the shipped policy, so nothing sends to it.

## Endpoints (reference)

All under `/api/portal/`, cookie-authenticated unless a row says otherwise:

| Method | Path | Purpose |
|---|---|---|
| POST | `/magic-link` | Request a sign-in link for an email |
| POST | `/session` | Exchange a link token for a session cookie |
| POST | `/logout` | Clear the session |
| POST | `/csp-report` | Accept Content-Security-Policy violation reports for the portal (the shipped policy does not send to it) |
| GET / POST | `/tickets` | List the customer's tickets / open a new one |
| GET | `/tickets/{number}` | Read one ticket |
| POST | `/tickets/{number}/reply` | Reply to a ticket |
| GET | `/ticket-queue` | The submissions awaiting approval. An administrator's `X-Token`, not the portal cookie |
| POST | `/ticket-queue/{id}` | Decide one submission. The body is `{"decision": "approve"}` or `{"decision": "reject"}`. An administrator's `X-Token` |

## Related

- [Ticket system](ticket-system.md) — the helpdesk the portal is a customer-facing
  window onto.
- [Contacts](contacts.md) — where portal access is granted.

## With multi-tenancy

The portal's request queue belongs to the organisation that runs the installation. With tenant isolation on, only users of the default tenant can read or answer it. A customer signs in to the portal itself and is not affected.
