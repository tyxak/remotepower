# Webhook destinations

Fire each event to as many endpoints as you like, with per-destination format adapters and event filters.

## Why multi-webhook

Single-URL is fine when "alerts" means one channel. Once you have a notification policy ("Discord for everything; Pushover for critical-only; Teams for the on-call channel"), one URL stops scaling. Destinations live in a `webhook_urls` array in the server configuration, each entry self-contained with its own format and filter.

The legacy single `webhook_url` field is still honoured — operators with one Discord/ntfy receiver don't need to migrate. New setups should use the multi-webhook editor (Settings → Notifications → Webhook destinations).

## Supported formats

| Format | Detected by | Body shape |
|---|---|---|
| `discord` | `discord.com`, `discordapp.com` | Embed with severity colour, footer "RemotePower vX.Y.Z" |
| `slack` | `hooks.slack.com` | Plain markdown text with bold title |
| `mattermost` | `*.cloud.mattermost.com` | Incoming webhook: a bold first line and an attachment whose bar takes the event's colour (red for a failure, green for a recovery) *(7.4.9)* |
| `rocketchat` | `*.rocket.chat` | Incoming webhook: a bold title and a coloured attachment with the message *(7.4.9)* |
| `googlechat` | `chat.googleapis.com` | A Google Chat space webhook: one text message with a bold title, cut at 4,000 characters *(7.4.9)* |
| `gotify` | explicit | `POST /message?token=<app token>` with title, message and priority. RemotePower's normal, high and urgent go out as Gotify 5, 8 and 10, so an urgent alert rings *(7.4.9)* |
| `apprise` | explicit | `POST /notify/<key>` on an Apprise API server with title, body, type and format. A normal alert goes out as `info`, a high one as `warning`, an urgent one as `failure` and a recovery as `success`; Apprise passes it on to whichever services you set up behind the key *(8.0.0)* |
| `pushover` | `api.pushover.net` | Form-encoded with `token`, `user`, `title`, `message`, `priority` |
| `teams` | `outlook.office.com`, `webhook.office.com` | MessageCard schema with theme colour |
| `ntfy` | `ntfy.sh` | Plain-text body + `Title`/`Priority`/`Tags` headers. Low, normal, high and urgent alerts go out as ntfy priority 2, 3, 4 and 5 |
| `github` | `api.github.com` | Opens a GitHub issue (PAT in the destination's credential field) |
| `pagerduty` | `events.pagerduty.com` | Events API v2 — triggers an incident; the recover event of the same host (a host back online, a service up again) resolves it, because both carry the key of the failure |
| `opsgenie` | `opsgenie.com` | Alerts API v2 — P1–P4 by severity; the recover event closes the alert the failure opened (it does not open a second one) |
| `jira` | explicit | Opens a Jira issue via `POST /rest/api/2/issue` — HTTP Basic auth (account email + API token), with a project key and issue type. Fires on alert ACK |
| `servicenow` | explicit | Opens a ServiceNow incident via `POST /api/now/table/incident` — HTTP Basic auth. Fires on alert ACK |
| `zendesk` | explicit | Opens a Zendesk ticket via `POST /api/v2/tickets.json` — email/token Basic auth. Fires on alert ACK |
| `telegram` | `api.telegram.org` | Telegram Bot API — `POST /bot<token>/sendMessage` (bot token + chat id on the destination) |
| `matrix` | explicit (`/_matrix/…`) | Matrix Client-Server API — posts the alert into a room (homeserver + access token + room id) |
| `generic` | Anything else | JSON `{event, ts, title, message, priority,...payload}` + `X-Title`/`X-Priority`/`X-Tags` headers |

Format auto-detect runs only on the legacy `webhook_url`. Entries in the new array carry an explicit `format` field — change it in the UI dropdown.

## What a host can write into an alert

An alert is made of what your hosts report: a host's name, a container, a service, a line of a log. Whoever controls a host chooses those words. RemotePower makes sure they ping nobody and hide no link.

| Format | What is done |
|---|---|
| `slack` | `&`, `<` and `>` are escaped, which Slack asks every sender to do. A host named `<!channel>` is shown as `<!channel>` and does not notify the channel. |
| `discord` | The message says that no mention may ring, so `@everyone` stays text. A Markdown link is shown as the text it was written as. |
| `matrix` | The message says that it mentions nobody. |
| `mattermost`, `rocketchat`, `telegram`, `github` | An `@` that opens a word gets an invisible space after it, so `@channel` is text. An address such as `ops@example.org` is left as it is. |
| `mattermost`, `rocketchat`, `github`, `teams` | A Markdown link is shown as the text it was written as. |
| `googlechat`, `teams`, `github` | A `<` gets an invisible space after it, so `<users/all>` and `<address|label>` are text. |

The `generic` format sends the words as they are, in a JSON body for a program. What a name means is for your receiver to decide. The ticket formats (Jira, ServiceNow, Zendesk) and the push formats (ntfy, Gotify, Pushover) send them as they are too, since nothing in them rings a room.

## On-call vs. ticketing

These are two different jobs — use the right tool for each:

- **On-call / paging** (wake someone, escalate if unacked): the `pagerduty` and
  `opsgenie` formats above.
- **Ticketing / help-desk** (a durable queue someone triages and closes): the
  native `jira` / `servicenow` / `zendesk` formats, or the zero-code email path
  below.

### Native ITSM tickets on acknowledge

The `jira`, `servicenow` and `zendesk` formats open a ticket in your ITSM tool
over its REST API (HTTP Basic auth over HTTPS). Wire one up in **Settings →
Notifications → Webhook destinations**: pick the format, paste the API URL, and
fill the credentials (account email + API token; Jira also needs a project key
and issue type). A ticket is opened when an operator acknowledges an alert, and
only then: these destinations do not receive the live events, so a stock setup does
not open a ticket for every offline host, and there is no box to tick. (Before 8.0.2
they received every live event that passed their filters as well.) **Send test**, and an
escalation tier that names one, still reach it. RemotePower parses the created ticket's id/url
from the response and shows the **ticket link right on the alert row**, so you
can jump straight to it. Credentials are stored encrypted and redacted from the
config GET (`itsm_secret_set: true/false`).

## Email

Email is a second channel beside the webhooks, set up under **Settings → Notifications → Email notifications (SMTP)**, and it is opt-in per
event: a saved server with recipients still sends nothing until events are ticked in the table. **Guide me** sets it all up in steps (the
service, the connection, the recipients, a test and the events); see [wizards.md](wizards.md#set-up-email). `POST /api/smtp/test` sends a test
message with the saved settings, and with a `settings` object (`smtp_host`, `smtp_port`, `smtp_tls`, `smtp_verify_tls`, `smtp_from`,
`smtp_username`, `smtp_password`, `smtp_helo_name`) it sends through those instead, laid over a copy of the saved ones and stored nowhere. An
empty or missing password keeps the saved one, and `RP_SMTP_PASSWORD` still wins. The route is the platform operator's, like the form.

### osTicket (and any email-to-ticket help-desk) — zero code

The simplest, dependency-free path to a ticketing system like **osTicket**,
Zammad, Request Tracker, or FreeScout is the **email channel** — no webhook
adapter required:

1. In your help-desk, create an inbound mailbox/pipe that opens a ticket from
   email (osTicket: *Admin → Emails → Add Email*; it polls the mailbox or
   accepts a local pipe).
2. In RemotePower, **Settings → Notifications → Email notifications (SMTP)**, add
   that address to the recipient list and enable email for the events you want
   to become tickets.
3. Each fired event now arrives as an email → a new ticket, subject = the event
   title, body = the human-readable detail.

Because it rides the existing email channel, it inherits maintenance-window and
quiet-hours suppression and the per-event opt-in for free. This keeps RemotePower
self-hosted end to end — no SaaS dependency. (A native osTicket REST adapter
could follow, but the email path covers the common case with zero new code.)

## Pushover specifics

The Pushover API needs an **app token** (from your app at pushover.net/apps) and a **user/group key** (under "Your User Key"). Both are stored in `config.json` (encrypted at rest when `RP_CONFIG_KEY` is set, see [environment-variables.md](environment-variables.md)), redacted from the GET response (the UI sees `pushover_token_set: true/false`), and redacted from the backup export tarball.

RemotePower sends each event to Pushover at one of two priorities, by the event's own priority:

| RemotePower priority | Pushover priority | What you get |
|---|---|---|
| 5 (urgent) | 1 | High priority: the message comes through your quiet hours |
| 4 (high) | 1 | High priority: the message comes through your quiet hours |
| 3 (normal) | 0 | A normal message |
| 2 (low) | 0 | A normal message |

RemotePower never uses Pushover's emergency priority (2). That tier needs `retry` and `expire` values and repeats until you acknowledge the message, which is not something you want because RemotePower decided an event is critical. If you need it, set up your own Pushover integration outside RemotePower.

## Per-destination filters

Each destination can narrow what fires there.

**Minimum priority** — drop events below a level. Every event has a priority: 5 is urgent, 4 high, 3 normal and 2 low. The **Minimum priority** list on the destination offers:
- **any** (the default): everything fires.
- **normal and up** (`3`): drops the low-priority notices, such as `server_upgraded`.
- **high and up** (`4`): drops routine events such as `agent_started` and `av_clean`, and keeps problems such as `device_offline`, `monitor_down` and `config_drift`.
- **urgent only** (`5`): only the most serious events, such as `cve_found`, `metric_critical`, `wan_down`, `ups_critical`, `hostkey_changed` and `canary_accessed`.

In the API `min_priority` takes 0 to 5, and a value below 3 behaves like **any**.

**Event allowlist** — exact event names, one per line:
```
device_offline
cve_found
monitor_down
```

When set, only those events fire to this destination. Empty list = all events (subject to the global per-event toggles in Settings → Notifications). Each event has a **Webhook** switch and an **Email** switch there, and they are independent: an event with Email on and Webhook off is e-mailed and sent to no webhook, and the Webhook column of the routing table holds back the webhooks of its kind and nothing else.

The two filters compose with AND: an event must pass both the priority floor and the allowlist (if present) to fire.

**Send test** sends a test event at once. It ignores the destination's event list, its minimum severity and its digest window, so it reaches the receiver whatever those say. The page tells you whether the receiver answered with a 2xx: a test that the receiver refused, or that a dry run, a quiet-hours or maintenance hold or the send rate cap kept back, is reported as not delivered, with the reason from the webhook log.

**Digest window** — set **Digest window (min)** on a destination to batch its
non-critical notifications into a single summary message every N minutes
(0 = send immediately, the default). Held events are flushed as one delivery
titled "N notifications" listing each event. High and urgent events
(priority 4 and 5) always bypass the digest and page immediately, so a digest never
delays a real emergency. Useful for a chatty Discord/Slack channel where you
want a periodic roll-up instead of a stream.

**Dry run** — tick **Dry run** on a destination (`dry_run` in the API) to log each delivery
to it and send nothing, so you can check its filters before it goes live. A dry run is a line
with the status `dry-run` in the webhook log, and it does not count as a failure or a success.
**Notification sandbox mode** (Settings → Security) does the same for every destination and for
e-mail; an e-mail it holds back is logged as `dry-run` too, and the mail server's health is left
as it was.

## Verifying deliveries (HMAC signature)

A **generic**-format destination can carry an optional **HMAC signing secret**
(Settings → Notifications → the destination's *HMAC signing secret* field —
write-only; leave blank on later edits to keep it). When set, every delivery is
signed over the exact bytes sent:

```
X-RemotePower-Signature-V2: v2=<hex HMAC-SHA256 of "<timestamp>." + raw body>
X-RemotePower-Timestamp:    <unix seconds>
X-RemotePower-Signature:    sha256=<hex HMAC-SHA256 of the raw body>   (legacy)
```

**Verify `X-RemotePower-Signature-V2`.** It covers the timestamp as well as the
body, which is what makes an age bound meaningful: the legacy
`X-RemotePower-Signature` signs the body *alone*, so the timestamp header can be
rewritten by anyone holding a captured delivery and an age check against it
rejects nothing. Both headers are sent so existing receivers keep working —
but a receiver checking only the legacy one is not replay-protected, and should
move.

```python
import hashlib, hmac, time

def verify(raw_body: bytes, headers, secret: str, max_age=300) -> bool:
    sig = headers.get('X-RemotePower-Signature-V2', '')
    ts = headers.get('X-RemotePower-Timestamp', '')
    if not sig or not ts:
        return False
    try:
        if abs(time.time() - int(ts)) > max_age:
            return False          # meaningful only because ts is signed below
    except ValueError:
        return False
    want = 'v2=' + hmac.new(secret.encode(),
                            ts.encode() + b'.' + raw_body,
                            hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, sig)
```

Hosted-service formats (Discord/Slack/Telegram/Matrix/…) are never signed —
you don't control those receivers, so the header would be meaningless. Each
destination has its own secret; rotating one is just pasting a new value (and
updating the receiver).

## Backward compatibility

The legacy `webhook_url` field still works. On every fire, the dispatcher builds a destination list from both sources:

1. Legacy `webhook_url` (single, format auto-detected) — if set
2. Each entry in `webhook_urls` where `enabled !== false`
3. Dedup by URL — if you migrated but didn't clear the legacy field, the duplicate is skipped

Migrating a single legacy URL to the new array:
1. Add a new destination with the same URL and explicit format
2. Test it (per-destination Test button)
3. Clear the legacy URL field
4. Save

## Endpoints

| Method | Path | Notes |
|---|---|---|
| GET  | `/api/config` | Returns `webhook_urls` with Pushover creds redacted, `pushover_token_set` / `pushover_user_set` flags |
| POST | `/api/config` | Accepts `webhook_urls` array; empty pushover_token/pushover_user fields preserve existing values |
| POST | `/api/webhook/test` | Body `{}` → fan out to all enabled destinations. Body `{id: "wh_xxx"}` → fire only to that one (uses a synthetic config without touching persisted state) |
| GET    | `/api/webhook/dlq` | List the dead-letter queue (failed deliveries) — admin |
| POST   | `/api/webhook/dlq/retry` | Re-dispatch one entry (`{id}`) or all (`{all: true}`) — admin |
| DELETE | `/api/webhook/dlq` | Clear the dead-letter queue — admin |
| POST   | `/api/webhook/replay` | Send a past fleet event (`{event, ts}`) through the normal webhook path again — platform operator. The Timeline has a button for it |

Max 20 destinations. URL must be http or https. Format must be one of those listed above (anything else returns 400).

## Dead-letter queue & replay

A delivery that fails permanently (after retries) is parked in a **dead-letter
queue** (`webhook_dlq.json`, capped at the most recent entries) so it isn't lost
when the receiver is down. From **Settings → Notifications → Webhook log** you can
**Retry** a single entry, **Retry all**, or **Clear** the queue; each retry is
logged and its attempt counter bumped. You can also **replay** past fleet events
to a destination, which is handy after a receiver outage.

## A destination that keeps failing

A webhook whose address was revoked, or a mail server whose password expired, fails quietly:
each failed delivery is a line in the log and an entry in the dead-letter queue, and from then
on your alerts stop arriving, which looks exactly like a quiet day.

So RemotePower counts failed deliveries per destination. The third in a row raises
`notify_dest_failing`: an alert in the inbox that names the destination and the kind of the last
error, and a notification through every other destination you have. The first delivery that gets
through raises `notify_dest_recovered` and closes the alert. A successful **Send test** or a
retry from the dead-letter queue counts as getting through.

- A failure is a refused or timed-out connection, an HTTP answer that is not a 2xx, a
  destination that cannot work as it is set up (a missing token, a scheme that is not http or
  https, an address the local-address filter refuses) and, for mail, anything the mail server
  does not accept. A redirect (301, 302, 307 and the like) is a failure: RemotePower never
  follows one, so a receiver that redirects every request, such as an `http://` address in front
  of an https-only service or a receiver behind a sign-in page, never gets an alert through, and
  the dead-letter queue files each delivery the same way.
- A delivery that was not tried is neither a failure nor a success: an event the destination
  does not subscribe to, one held for a digest, a dry run, and a send dropped by the rate cap.
- The alert names the destination by the name you gave it, or by its host when it has none.
  The address itself is never written into the alert, because for most chat services the
  path is the credential. Two destinations can have the same name, or none and the same host, and
  the mail server is called "Email": each still has an alert of its own, and a destination that
  delivers again closes its own alert and no other.
- The alert says the kind of the failure and never repeats its text. It reads `HTTP 404`, `timed out`,
  `connection refused or unreachable`, `name or service not known`, `TLS or certificate error`, `auth failed`
  (the mail server refusing the login), `blocked: target resolves to a metadata or local address`,
  `invalid scheme or missing settings`, or `delivery error` with the name of the exception. The text of a failure is what the receiver answered, or what the HTTP
  library printed about a request it refused, and that quotes the path and the query of the address, which
  for most chat services is the credential, or the value of a header. The **Webhook log**, which only an
  administrator reads, keeps the full text. The alerts about audit forwarding and about an integration
  follow the same rule.
- Removing a destination or switching it off closes its alert and takes its mark away when you save, not when the next
  event is sent. The same holds when a settings document you apply from a file, or a settings revision you restore, removes
  it or switches it off. A destination that is switched off shows no mark.
- On **Settings → Notifications**, the card of a destination that has failed three or more
  deliveries in a row carries a red **Failing** mark, with how many deliveries failed in a row and
  the kind of the last error: timed out, unreachable, name lookup failed, TLS or certificate
  error, credentials rejected, rejected (an HTTP 4xx answer), receiver error (an HTTP 5xx answer),
  blocked address, settings incomplete, or delivery error for anything else. The mark never shows
  the address or what the receiver answered. Only the administrator of the installation sees it;
  `GET /api/config` adds `fail_streak` and `fail_class` to that destination for that caller and for
  nobody else.
- The mark goes when a delivery gets through. It also goes, with its alert, when you change a
  destination's address, format or credentials and save: the failures counted so far were about
  the old settings. Renaming the destination or changing its filters leaves the mark and the alert
  as they are. The same holds when a destination comes back with another address, format or
  credentials in a settings document you apply from a file, or in a settings revision you restore.
  A settings document you export and apply back unchanged leaves every mark and alert as they are,
  also when the addresses in it are encrypted (a config master key is set).
  The preview of that import lists a destination as changed only when one of its fields differs from what is
  stored, and names the field, never the value.
- With one destination only, the inbox is where you will see it. A second destination, even
  a plain email, is what makes a failing one reach you.

Both events are in the **Host health score** row of Settings → Notifications, next to the
other alerts about RemotePower itself, so the usual routing and muting apply.

## Audit + logging

Every successful POST is logged to `webhook_log.json` with the format suffix: `OK (200) [pushover]`, `HTTP 400 [discord]: Bad Request`, etc. Visible in Settings → Notifications → Recent deliveries, and aggregated for the success-rate stat on the Server Status page.

## One-click ack from alert emails

Set **Settings → Notifications → Dashboard public URL** (`public_base_url`) to
the address operators open the dashboard at, then turn on **Add one-click
Acknowledge / Resolve links to alert emails** (`alert_email_ack_links`, default
off). Every alert email gains two links:

```
Acknowledge: https://<server>/api/alerts/act?a=<id>&op=ack&e=<expiry>&s=<hmac>
Resolve:     https://<server>/api/alerts/act?a=<id>&op=resolve&e=<expiry>&s=<hmac>
```

The `s` parameter is an HMAC (per-install key) binding the alert id, the
operation and the expiry `e` — it is the capability, so clicking acks or resolves the alert with
**no login**, from any device or network (the endpoint is exempt from the IP
allowlist). The action is idempotent (clicking a link for an
already-resolved alert just reports its state) and audit-logged as actor
`email-link`, and a link expires after 7 days, so an old email cannot act on
an alert raised again later.

The links are built from the public URL you set, never from the address a
request arrived on. Because they carry a working signature, RemotePower will
not switch them on until that URL is set.

## Agent lifecycle events

Two events fire around an agent's lifecycle (both routable to any destination and
in the Alerts inbox): **`agent_stopped`** when an agent shuts down cleanly (a
distinct signal from `device_offline`, which means "stopped reporting"), and
**`agent_started`** when it comes back. Payload: `device_id`, `name`, `hostname`.
