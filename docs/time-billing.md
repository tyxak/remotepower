# Time-tracking & billing

A lightweight PSA layer on top of the helpdesk: log hours, keep a
weekly timesheet, and invoice customers for the time you spent plus recurring
fees. Built on one shared time-entry ledger so nothing is double-counted.

**Where to find it:** **Business → Timesheet** (also *My Account → Team → Open my
timesheet*) and **+ Log hours** on a ticket log the time. **Business → Billing** has the
tabs **Worksheet**, **Quotes**, **Invoices** and **Rates & fees**.

## Concepts

- **Time entry** — one logged block of work: hours (in **0.25-hour steps**),
  date, who, a **billable** flag, an optional **customer (site)** / host /
  ticket link, a note, and a **category** when the time is internal.
- **Customer = site.** Invoices are raised per **site**. A billable entry always
  resolves to exactly one site (the payer); `device` and `tag` are attribution
  detail, not separate billing targets.
- **Rate card** — a small set of named hourly rates (e.g. *Standard*,
  *After-hours*, *Project*). The effective rate resolves: named rate → the
  customer's default rate → the global default.
- **Recurring fees** — per-customer monthly fees of the kind **license**,
  **operation**, **service** or **other** that join the worksheet automatically.

## Logging hours

**On a ticket** — open a ticket, click **+ Log hours**, type the hours, choose
billable (debtable) or internal. The customer is taken from the ticket's host's
site; an administrator can also pick a rate. The ticket shows a running total of the hours
you can see.

**On your timesheet** — open **Timesheet** (Business → Timesheet, or *My Account
→ Team → Open my timesheet*). The page shows the week as seven day cards, with the
hours of each day and the week's total and billable hours. **‹ Prev**, **This week** and
**Next ›** page through the weeks. **Log time** (or **+** on a day) adds time for any day —
billable work against a customer, or internal time with a category: *Project*, *Meeting*,
*Admin*, *Education*, *Travel*, *Internal*, *Support* or *Other*. Hours logged on tickets
show up here too. **CSV** downloads the week you see. An entry that is on an invoice shows
a lock and cannot be changed.

Hours snap to the nearest **0.25** (so typing `1.3` stores `1.25`). A single
entry is capped at 24 hours. To log hours, the account needs an administrator role or
a role that has at least one action permission; the read-only roles (viewer, auditor,
finance) cannot (see [Roles](#roles)).

### Watching a timesheet

Everyone sees their own timesheet. An administrator can let an account **watch** the
timesheet of one user or of a team (**Admin → Users → Timesheet watchers**, see
[users-and-roles.md](users-and-roles.md#timesheet-watchers)). A watcher gets a **Watch for**
box on the Timesheet page, reads that person's week and downloads its CSV, and sees no
rates. Administrators and the finance role can watch everyone.

## Billing (admins + the finance role)

Billing is an optional module and is off by default. Switch it on under **Settings →
Advanced → Optional modules → Billing**. Until then it has no menu entry and
`/api/billing`, `/api/invoices` and `/api/quotes` answer 404. Logging hours does not
need it.

Under **Business → Billing**:

1. **Rates & fees** — set the **currency**, global **default rate** and **VAT %**
   (up to 100), an **invoice prefix** (up to 16 characters) and the **rate card** (up to
   50 named rates). **Issuer name** and **Issuer address** are the "from" lines at the top of
   an invoice PDF; the name reads *RemotePower* when it is blank. Per customer (site), set an
   optional default rate / VAT override, a billing contact (an e-mail address) + address, and
   recurring fees (a label, a kind, an amount and a quantity, and **Active**). **Save global +
   rate card** and **Save customer config** store them. Only an administrator can change them;
   the finance role sees them.
2. **Worksheet** — pick a customer and month and press **Compute**: the billable hours that
   are not yet on an invoice, grouped by rate, plus the recurring fees → subtotal / VAT /
   total. **Export CSV**, or **Generate invoice** (administrators). An invoice starts as a
   **draft** and is numbered with the invoice prefix and five digits. A recurring fee goes on one
   invoice for each customer and month, the month the worksheet's period ends in. A second worksheet
   or invoice for a month that already has one leaves the fee out and lists it. Voiding that invoice
   frees the fee again. An invoice made before 8.0.2 does not count, so check the first one you make
   for a month that an older invoice already covers.
3. **Invoices** — issued invoices with **draft → sent → paid** (and **void**). The row
   buttons **view** the invoice, download it as **CSV** or **PDF**, and **email** it to the
   customer; **Sent**, **Paid** and **Void** set the status (administrators). A payment webhook
   (below) can also move an invoice through **partially_paid → paid** automatically as
   payments come in.
4. **Quotes** — the mirror image of an invoice. An invoice looks
   *backward* (derived from logged hours); a quote looks *forward* (hand-authored
   line items) and, once the customer **accepts**, becomes an invoice. Lifecycle:
   draft → sent → accepted / declined. **New quote** asks, one question at a time, for the
   site id (from the Sites page), what you quote for, the quantity and the price per unit,
   and makes a quote with that one line, the customer's VAT and a number that starts with
   `Q-`. Through the API a quote takes up to 100 lines, a note and a `valid_until` time. The
   buttons **Sent**, **Accepted** and **Declined** move a draft or sent quote, and **Invoice
   it** turns an accepted one into an invoice. The rules all protect the customer, and
   each is enforced server-side:
   - **Converts exactly once** — the claim is stamped under the same lock that
     checks it, so a double-click can't bill twice.
   - **Only an accepted quote converts** — invoicing a draft or declined quote
     bills someone for work they never agreed to.
   - **The invoice snapshots the agreed numbers** — a VAT change or rate-card edit
     between acceptance and invoicing can't re-price a done deal.
   - **Expiry is evaluated at read time**, so a lapsed quote is expired the moment
     it lapses and can't be accepted; an *accepted* quote is terminal and never
     expires out from under the customer.
   `GET/POST /api/quotes`, `POST /api/quotes/{id}/convert`.

**AI review** (top right of the Billing page) asks the AI assistant for unbilled hours,
invoices to send and gaps in the time tracking. It needs the AI assistant to be on (see
[ai.md](ai.md)).

### Payment webhook

A generic, **provider-agnostic** reconciliation sink under Rates & fees —
**not** a Stripe/PayPal integration (no live processor credentials are
required or used). Point your payment processor's own webhook, or a thin
relay script, at the shown URL with header `X-RP-Billing-Secret: <secret>`
(the **Shared secret** field, saved with **Save global + rate card**) and a JSON body
`{invoice_id, amount, kind: "payment"|"refund", external_ref?, provider?}`.
Payments accumulate into the invoice's `amount_paid`. The status moves to
`partially_paid` once a payment lands and to `paid` once the total is covered. A
`refund` subtracts from `amount_paid`, so it can move a `paid` invoice back to
`partially_paid`, and to `sent` once nothing is left paid. The call is idempotent on
`external_ref` — a processor retrying the same webhook is a safe no-op, not a
double-credit. A voided invoice refuses further payments (409), and a wrong or missing
secret gets 403.

### Emailing invoices

Click the **mail** button on an invoice that is not paid or void to send it to that
customer's **billing contact** (set per site under Rates & fees) over the same
SMTP you use for notifications (**Settings → Notifications**). The email carries a
plain-text invoice plus a branded HTML alternative; sending a draft promotes it to **sent**.

Turn on **Email overdue-invoice reminders** (Rates & fees) to have the server
send **one** reminder for any invoice still in *sent* status more than *N* days
after it was last emailed (**Remind after N days unpaid**, 1 to 365, default 14). The server
checks every 6 hours and sends at most 20 reminders a run. An invoice gets one reminder for each
time you email it, and marking it **paid** or **void** stops them.

### Locking

Issuing an invoice **snapshots its line items** and **locks** the hours it bills
(they can't be edited or deleted while locked) so an invoice can't drift from its
source. **Voiding** an invoice frees those hours to be re-billed.

## Roles

| Role | Can log own hours | See/export billing | Edit rates, issue/void invoices |
|------|:-:|:-:|:-:|
| viewer, auditor | — | — | — |
| an operator role (at least one action permission) | ✓ | — | — |
| **finance** | — | ✓ | — |
| **admin** | ✓ | ✓ | ✓ |

Every signed-in account can open its own timesheet. Assign **finance** on the **Users**
page (Edit role).

## Export

- **CSV** — `?format=csv` on the ledger, worksheet and invoice (formula-injection
  safe; opens in Excel/Sheets).
- **API (JSON)** — `GET /api/time-entries`, `GET /api/timesheet?week=YYYY-Www`,
  `GET /api/billing/worksheet?site=&month=YYYY-MM`, `GET /api/invoices`,
  `GET /api/invoices/{id}`.
- **PDF** — **Download PDF** in the invoice view (or the PDF button of its row) makes the
  file on the server, with your issuer name and address at the top; it needs the `reportlab`
  package (the Docker image and `packaging/requirements-server.txt` have it), and the server
  answers 501 without it. **Print / save as PDF** prints the view from the browser instead.

## API reference

| Method & path | Who | Purpose |
|---|---|---|
| `GET /api/time-entries` | self; admin/finance see all; a watcher sees the user they watch | List entries (filters: `user`, `site`, `from`, `to`, `ticket`, `billable`; `format=csv`) |
| `POST /api/time-entries` | admin or a role with an action permission | Log time for yourself |
| `PATCH` / `DELETE /api/time-entries/{id}` | owner or admin | Edit / delete (refused once invoiced) |
| `GET` / `POST /api/tickets/{id}/hours` | list: any (own entries; admin/finance see all); add: as for `POST /api/time-entries` | Ticket hours (list / add) |
| `GET /api/timesheet?week=YYYY-Www` | self; admin/finance any `user=`; a watcher for the user they watch | Week grouped by day |
| `GET /api/timesheet/watchable` | any | The users the caller may watch |
| `GET` / `POST /api/timesheet/watchers`, `DELETE /api/timesheet/watchers/{id}` | admin | List / add / remove watcher grants |
| `GET` / `POST /api/billing/config` | admin/finance (read) / admin (write) | Rate card, currency, issuer, reminders, per-site rates + fees |
| `GET /api/billing/worksheet?site=&month=` | admin/finance | Pre-invoice worksheet (`format=csv`) |
| `GET` / `POST /api/invoices` | admin/finance (list) / admin (issue) | List / issue invoices |
| `GET /api/invoices/{id}` | admin/finance | One invoice (`format=csv` or `format=pdf`) |
| `PATCH /api/invoices/{id}` | admin | Set status (draft, sent, partially_paid, paid, void) or notes |
| `POST /api/invoices/{id}/send` | admin | Email the invoice to the customer's billing contact |
| `GET` / `POST /api/quotes`, `GET` / `POST /api/quotes/{id}` | admin/finance (read) / admin (write) | List / create quotes; read one; set its status (draft, sent, accepted, declined) |
| `POST /api/quotes/{id}/convert` | admin | Turn an accepted quote into an invoice (once) |
| `POST /api/billing/payment-webhook` | shared secret (`X-RP-Billing-Secret`) | Record a payment/refund against an invoice — provider-agnostic, idempotent on `external_ref` |

## With multi-tenancy

Time entries, timesheets, quotes, invoices and the billing settings belong to the organisation that runs the installation. With tenant isolation on, only users of the default tenant can open or change them. Users of every other tenant are refused, and the dashboard leaves them out of its summaries.
