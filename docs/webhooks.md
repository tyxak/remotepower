# Webhook destinations

Fire each event to as many endpoints as you like, with per-destination format adapters and event filters.

## Why multi-webhook

Single-URL is fine when "alerts" means one channel. Once you have a notification policy ("Discord for everything; Pushover for critical-only; Teams for the on-call channel"), one URL stops scaling. Destinations live in a `webhook_urls` array in the server configuration, each entry self-contained with its own format and filter.

The legacy single `webhook_url` field is still honoured — operators with one Discord/ntfy receiver don't need to migrate. New setups should use the multi-webhook editor (Settings → Notifications → Webhook destinations). **Guide me** on that card walks through the service, the address and the credentials, and sends a test message before it turns the destination on: see [wizards.md](wizards.md#add-a-notification-destination).

Each destination card has an **Enabled** box, a name, a **Test** button, a remove button, the format, the address and the fields that format needs. Everything about which events reach it sits under **Advanced — filter which events fire here** (see [Per-destination filters](#per-destination-filters)).

## Supported formats

| Format | Detected by | Body shape |
|---|---|---|
| `discord` | `discord.com`, `discordapp.com` | Embed with a colour chosen by the event (red, amber, green or blue), footer `RemotePower <version>` |
| `slack` | `hooks.slack.com` | Plain markdown text with bold title |
| `mattermost` | `*.cloud.mattermost.com` | Incoming webhook: a bold first line and an attachment whose bar takes the event's colour (red for a failure, amber for a warning, green for a recovery, blue for the rest) *(7.4.9)* |
| `rocketchat` | `*.rocket.chat` | Incoming webhook: a bold title and a coloured attachment with the message *(7.4.9)* |
| `googlechat` | `chat.googleapis.com` | A Google Chat space webhook: one text message with a bold title, cut at 4,000 characters *(7.4.9)* |
| `gotify` | explicit | `POST /message?token=<app token>` with title, message and priority. RemotePower's low, normal, high and urgent go out as Gotify 3, 5, 8 and 10, so an urgent alert rings *(7.4.9)* |
| `apprise` | explicit | `POST /notify/<key>` on an Apprise API server with title, body, type and format. A normal alert goes out as `info`, a high one as `warning`, an urgent one as `failure` and a recovery as `success`; Apprise passes it on to whichever services you set up behind the key *(8.0.0)* |
| `pushover` | `api.pushover.net` | Form-encoded with `token`, `user`, `title`, `message`, `priority` |
| `teams` | `outlook.office.com`, `webhook.office.com` | MessageCard schema with theme colour |
| `ntfy` | `ntfy.sh` | Plain-text body + `Title`/`Priority`/`Tags` headers. Low, normal, high and urgent alerts go out as ntfy priority 2, 3, 4 and 5 |
| `github` | explicit | Opens a GitHub issue (a fine-grained token with `issues:write` in the destination's credential field), labelled `remotepower` and with the event name |
| `pagerduty` | `events.pagerduty.com` | Events API v2 — triggers an incident under the dedup key `remotepower-<event>-<host id>`. The recovery event of the same host (a host back online, a service up again) resolves it, because it carries the key of the failure |
| `opsgenie` | `opsgenie.com` | Alerts API v2 — creates an alert with the alias `remotepower-<event>-<host id>` and the priority P1 (urgent), P2 (high), P3 (normal) or P4 (low). The recovery event closes the alert the failure opened (it does not open a second one) |
| `jira` | explicit | Opens a Jira issue via `POST /rest/api/2/issue` — HTTP Basic auth (account email + API token), with a project key and an issue type (Task when empty). Fires on alert ACK. See [Native ITSM tickets](#native-itsm-tickets) |
| `servicenow` | explicit | Opens a ServiceNow incident via `POST /api/now/table/incident` — HTTP Basic auth (user name + password). Fires on alert ACK. See [Native ITSM tickets](#native-itsm-tickets) |
| `zendesk` | explicit | Opens a Zendesk ticket via `POST /api/v2/tickets.json` — email/token Basic auth (agent email + API token). Fires on alert ACK. See [Native ITSM tickets](#native-itsm-tickets) |
| `telegram` | `api.telegram.org` | Telegram Bot API — `POST /bot<token>/sendMessage`. The bot token is part of the address; the chat id is a field of the destination |
| `matrix` | explicit (`/_matrix/…`) | Matrix Client-Server API — posts the alert into a room. The address holds the homeserver and the room id; the access token is a field of the destination, sent as a bearer header |
| `generic` | Anything else | JSON `{schema_version, event, ts, title, message, priority,...payload}` + `X-Title`/`X-Priority`/`X-Tags` headers. Text values in the payload are cut at 256 characters |

Format auto-detect runs only on the legacy `webhook_url` and on a person's own webhook, and only for the services that show an address in the **Detected by** column. Gotify, Apprise, GitHub, Jira, ServiceNow, Zendesk and Matrix are never guessed from an address, and an address that matches nothing is `generic`. Entries in the new array carry an explicit `format` field — change it in the UI dropdown.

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
| `apprise` | All three of the above at once, because the services behind the key each act on a different one of them. |

The `generic` format sends the words as they are, in a JSON body for a program. What a name means is for your receiver to decide. The ticket formats (Jira, ServiceNow, Zendesk), the paging formats (PagerDuty, Opsgenie) and the push formats (ntfy, Gotify, Pushover) send them as they are too, since nothing in them rings a room.

## On-call vs. ticketing

These are two different jobs — use the right tool for each:

- **On-call / paging** (wake someone, escalate if unacked): the `pagerduty` and
  `opsgenie` formats above.
- **Ticketing / help-desk** (a durable queue someone triages and closes): the
  native `jira` / `servicenow` / `zendesk` formats, or the zero-code email path
  below.

### Native ITSM tickets

The `jira`, `servicenow` and `zendesk` formats open a ticket in your ITSM tool
over its REST API with HTTP Basic auth. Use an `https://` address: the account
and the token travel in the request. Wire one up in **Settings → Notifications
→ Webhook destinations**: pick the format, paste the API address and fill in
the credentials. Jira and Zendesk take the account email and an API token,
ServiceNow takes a user name and a password. Jira also takes a project key and
an issue type (Task when you leave it empty).

A ticket is opened when an operator acknowledges an alert, and only then: these
destinations do not receive the live events, so a stock setup does not open a
ticket for every offline host, and there is no box to tick. (Before 8.0.2 they
received every live event that passed their filters as well.) **Send test**, and an
escalation tier that names one, still reach it. An alert that already has a ticket
does not get a second one. RemotePower reads the new ticket's id and address from
the answer and shows a **Ticket** link on the alert row, so you can jump straight
to it.

When the alert is resolved, RemotePower closes the ticket it opened, whatever
resolved the alert: **Resolve** on one alert, **Resolve selected**, the link in an
e-mail, a recovery event, a mute that resolves it, an inbound resolve, and the
removal of a script, a check or a host that the alert was about. A Jira issue gets
a comment, because Jira workflows name their steps differently and RemotePower does
not move the issue. A ServiceNow incident is set to Resolved, and a Zendesk ticket
to Solved with a private comment. If the call fails, the **Webhook log** says so
and the alert still resolves.

The secret is never returned by `GET /api/config` (`itsm_secret_set: true/false`
says whether one is saved). With `RP_CONFIG_KEY` set it is sealed in the stored
settings, see [environment-variables.md](environment-variables.md).

## Email

Email is a second channel beside the webhooks, set up under **Settings → Notifications → Email notifications (SMTP)**, and it is opt-in per
event: a saved server with recipients still sends nothing until events are ticked in the **Email** column of **Per-event toggles**. **Guide me** sets it all up in steps (the
service, the connection, the recipients, a test and the events); see [wizards.md](wizards.md#set-up-email). `POST /api/smtp/test` sends a test
message with the saved settings, and with a `settings` object (`smtp_host`, `smtp_port`, `smtp_tls`, `smtp_verify_tls`, `smtp_from`,
`smtp_username`, `smtp_password`, `smtp_helo_name`) it sends through those instead, laid over a copy of the saved ones and stored nowhere. An
empty or missing password keeps the saved one, and `RP_SMTP_PASSWORD` still wins. The route is the platform operator's, like the form.
The mail server cannot be a link-local or cloud-metadata address: the save and the test both refuse one.

An event's mail is held back by everything that holds back its webhook. An event with its **Webhook** box unticked in **Per-event toggles** sends no mail
either, whatever its **Email** box says, and neither does an event whose kind has **Webhook** unticked in **Settings → Alerting → Channel routing**. A
maintenance window, quiet hours, a muted host and event, an unmonitored host and an upstream that is down hold mail and webhooks together.

**Recipients.** The **Recipients** box takes up to 2,000 characters of addresses. To send part of the fleet's mail to other people, choose **Send this
list only events from** a group, tag or site list, or add up to 20 routes under **Additional email routes**: each route has its own recipients and
the same choice of group, tag or site. An address on two matching lists gets one mail.

The subject of an event mail reads `[server name] Host offline: web01 went offline …`: a short label for the event, then the message. The body repeats
the message and names the event and the host.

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
3. Each fired event now arrives as an email → a new ticket, with the subject
   and body described above.

Because it rides the existing email channel, it inherits maintenance-window and
quiet-hours suppression and the per-event opt-in for free. This keeps RemotePower
self-hosted end to end — no SaaS dependency.

## Pushover specifics

The Pushover API needs an **app token** (from your app at pushover.net/apps) and a **user/group key** (under "Your User Key"). Both are stored in the settings (`config.json` on the file backend), encrypted at rest when `RP_CONFIG_KEY` is set, see [environment-variables.md](environment-variables.md). `GET /api/config` never returns them (the UI sees `pushover_token_set` and `pushover_user_set`), and the redacted export on **Settings → Backups** masks them. The full backup keeps them, so keep it private; see [backups.md](backups.md).

RemotePower sends each event to Pushover at one of two priorities, by the event's own priority:

| RemotePower priority | Pushover priority | What you get |
|---|---|---|
| 5 (urgent) | 1 | High priority: the message comes through your quiet hours |
| 4 (high) | 1 | High priority: the message comes through your quiet hours |
| 3 (normal) | 0 | A normal message |
| 2 (low) | 0 | A normal message |

RemotePower never uses Pushover's emergency priority (2). That tier needs `retry` and `expire` values and repeats until you acknowledge the message, which is not something you want because RemotePower decided an event is critical. If you need it, set up your own Pushover integration outside RemotePower.

## Per-destination filters

Each destination can narrow what fires there. The controls sit under **Advanced — filter which events fire here** on the destination's card.

**Min severity** — drop events below a level. Every event has a priority: 5 is urgent, 4 high, 3 normal and 2 low. Most events are normal, some are high, a few are urgent and two are low (`server_upgraded` and `flow_export_resumed`). The **Min severity** list on the destination offers:
- **any** (the default): everything fires.
- **normal and up** (`3`): drops the low-priority notices, such as `server_upgraded`.
- **high and up** (`4`): drops routine events such as `agent_started` and `av_clean`, and keeps problems such as `device_offline`, `monitor_down` and `config_drift`.
- **urgent only** (`5`): only the most serious events, such as `cve_found`, `metric_critical`, `wan_down`, `ups_critical`, `hostkey_changed` and `canary_accessed`.

In the API `min_priority` takes 0 to 5, and a value below 3 behaves like **any**.

**Event allowlist** — exact event names, one per line (up to 64):
```
device_offline
cve_found
monitor_down
```

When set, only those events fire to this destination. Empty list = all events (subject to the global per-event toggles in Settings → Notifications). Each event has a **Webhook** switch and an **Email** switch there, and they are independent: an event with Email on and Webhook off is e-mailed and sent to no webhook, and the Webhook column of the routing table holds back the webhooks of its kind and nothing else.

The two filters compose with AND: an event must pass both the priority floor and the allowlist (if present) to fire.

**Send test** sends a test event at once. It ignores the destination's event list, its minimum severity and its digest window, so it reaches the receiver whatever those say. The page tells you whether the receiver answered with a 2xx: a test that the receiver refused, or that a dry run, a quiet-hours or maintenance hold or the send rate cap kept back, is reported as not delivered, with the reason from the webhook log.

**Digest window** — set **Digest window (min)** on a destination to batch its
non-critical notifications into a single summary message (1 to 1,440 minutes;
0 = send immediately, the default). The first held event starts the window.
When the oldest held event has waited that long, all of them go out as one
delivery titled "N notifications" listing each event (up to 100 lines).
High and urgent events (priority 4 and 5) always bypass the digest and page
immediately, so a digest never delays a real emergency. Useful for a chatty
Discord/Slack channel where you want a periodic roll-up instead of a stream.

**Scope** — under **Deliver only events from part of the fleet**, choose **these
groups**, **these tags** or **these sites** and list the values, comma-separated.
The destination then receives only events of hosts in that slice (or, for a site
scope, of a site the event names). With tenant isolation on, a **Tenants** box
limits it to the listed tenant ids as well. An event with no host and no site of
its own, such as a fleet-wide monitor or a sweep of the server, does not reach a
scoped destination. If every destination is scoped away from an event, the
**Webhook log** gets one `filtered` line that says so. **the whole fleet**
clears the scope.

**Send test.** The **Test** button on a card saves the destinations and sends a
`test` event of normal priority to that destination, whether or not it is
**Enabled**. The destination's own filters apply to it as to any event, so a
destination set to **high and up** or **urgent only**, or with an event list that
does not name `test`, receives nothing and writes no line to the log. Clear the
filter, test, then set it again. The scope does not apply to a test.

**Alert acknowledgements.** **Also fire on alert ACK** sends the full alert
(id, severity, host, payload and who acknowledged it) to the destination each
time an alert is acknowledged on the Alerts page, whatever the filters above
say. It is how a ticket destination opens a ticket; see
[Native ITSM tickets](#native-itsm-tickets).

**Dry run** — tick **Dry run** on a destination (`dry_run` in the API) to log each delivery
to it and send nothing, so you can check its filters before it goes live. A dry run is a line
with the status `dry-run` in the webhook log, and it does not count as a failure or a success.
**Notification sandbox mode** (Settings → Security) does the same for every destination and for
e-mail; an e-mail it holds back is logged as `dry-run` too, and the mail server's health is left
as it was.

**Dry run** — tick **Dry run** on a destination (`dry_run` in the API) to log each delivery
to it and send nothing, so you can check its filters before it goes live. A dry run is a line
with the status `dry-run` in the webhook log, and it does not count as a failure or a success.
**Notification sandbox mode** (Settings → Security) does the same for every destination, for
e-mail and for browser push; an e-mail or a push it holds back is logged as `dry-run` too, and the
mail server's health is left as it was.

## Verifying deliveries (HMAC signature)

A **generic**-format destination can carry an optional **HMAC signing secret**
(Settings → Notifications → the destination's *Optional HMAC signing secret* box —
write-only, up to 256 characters; leave blank on later edits to keep it). When
set, every delivery is signed over the exact bytes sent:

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

### Request headers

A signature is something your receiver has to be coded to check. A gateway or a
self-hosted automation tool wants a credential it already understands, so a
**generic** destination can also send headers of your own. Type them as
`Name: value` pairs, separated by commas or new lines, in the destination's
header box (for example `Authorization: Bearer <token>, X-API-Key: <key>`).

- A destination takes up to 20 headers. A name is letters, digits and hyphens,
  at most 64 characters, and a value is cut at 1,024 characters. A value cannot
  hold a comma or a new line, because those separate the pairs in the box.
- `Host`, `Content-Length`, `Connection`, `Transfer-Encoding` and RemotePower's
  three signature headers are refused with a 400, so a custom header cannot
  forge or hide the signature.
- The values are stored like any other secret (sealed with `RP_CONFIG_KEY` when
  it is set) and are never sent back: the card lists the names it has, and a
  box you leave empty keeps what is stored. Typing headers again replaces the
  whole set.
- Other formats ignore the box, because each builds its own authentication.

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

## How a delivery is sent

Before an event reaches any destination, these hold it back, in this order:

1. The host is **unmonitored** (a `suppressed` line), or the host and event are **muted** (no line): no webhook and no e-mail goes out.
2. The event's **Webhook** box in **Per-event toggles** is off, or the **Webhook** column of its kind in **Settings → Alerting → Channel routing** is off. The log shows a `disabled` line.
3. For `cve_found`, none of its counts is in the severities chosen in **Per-event toggles** (a `filtered` line).
4. A maintenance window covers it, quiet hours hold it, or the host's upstream is down (a `suppressed` line). A recovery is never held for an upstream.

Then each destination decides for itself: its scope, its event list and **Min severity**, and its digest window. One person's own webhook (**My Account →
My notifications**, see [my-account.md](my-account.md)) is an extra channel beside the destinations, with filters of its own.

Every delivery is one POST with a 10-second timeout. RemotePower never follows a redirect, because a redirect would carry the alert, and any token in the
request, to an address you did not choose; a redirect answer counts as a failure. Every request carries `User-Agent: RemotePower/<version>` and a W3C
`traceparent` header, so a receiver that traces requests can join them.

- **Where it may point.** RemotePower refuses a destination whose address resolves to a link-local, cloud-metadata, unspecified, multicast or reserved
  address, and it checks the address it connects to a second time, so a name that changes its answer is caught. Loopback and your LAN stay allowed,
  because a notifier on the same host or network is the normal setup. The box **Block webhooks to link-local / cloud-metadata addresses** under
  **Settings → Security → Account guardrails** is on by default. Unticking it ends the address check, not the refusal of redirects. A person's own
  webhook is held to a stricter rule: it cannot be this server either.
- **Rate cap.** At most 120 webhooks are sent per 60 seconds, for the whole server. A send over the cap is dropped and logged as an `error` line whose
  detail starts with `rate-limited`. It is not parked in the dead-letter queue.

## Endpoints

| Method | Path | Notes |
|---|---|---|
| GET  | `/api/config` | Returns `webhook_urls`. An administrator gets each destination's address, because for most chat services the address is the credential; every other role gets `url_set` and an empty `url`. No secret goes to anyone: `pushover_token_set`, `pushover_user_set`, `token_set`, `itsm_secret_set`, `matrix_token_set` and `hmac_secret_set` say which are saved, and `header_names` lists the custom headers. The legacy `webhook_url` is returned to nobody (`webhook_configured` says whether it is set). For the administrator, a destination that keeps failing also carries `fail_streak` and `fail_class` |
| POST | `/api/config` | Accepts the `webhook_urls` array and replaces the whole list. A secret field left empty keeps the stored value |
| POST | `/api/webhook/test` | Body `{}` → fan out to all enabled destinations (400 when none is configured). Body `{id: "wh_xxx"}` → fire only to that one, enabled or not (uses a synthetic config without touching persisted state) |
| GET    | `/api/webhook/log` | The delivery log, newest first, with each address cut to scheme and host |
| DELETE | `/api/webhook/log` | Clear the delivery log |
| GET    | `/api/webhook/dlq` | List the dead-letter queue (failed deliveries), newest first, without the stored destination |
| POST   | `/api/webhook/dlq/retry` | Re-dispatch one entry (`{id}`) or all (`{all: true}`) |
| DELETE | `/api/webhook/dlq` | Clear the dead-letter queue |
| POST   | `/api/webhook/replay` | Send a past fleet event (`{event, ts}`) through the normal webhook path again. The Timeline has a button for it |

These routes need an administrator. Clearing the log, retrying or clearing the queue, a test and a replay are written to the audit log. With tenant
isolation on, they are the platform operator's: a tenant's administrator gets a 403, because the settings, the log and the queue belong to the whole installation.

Max 20 destinations. URL must be http or https. Format must be one of those listed above (anything else returns 400); a destination saved without a format is `generic`.

## Dead-letter queue & replay

A delivery that fails is parked in a **dead-letter queue** (`webhook_dlq.json`,
the most recent 200 entries) so it isn't lost when the receiver is down.
RemotePower makes one attempt with a 10-second timeout and does not retry on its
own: a refused or timed-out connection and any answer that is not a success are
parked at once. A delivery that fails before anything is sent (a blocked
address, a missing token or a send over the rate cap) is logged but not parked.

Once something has failed, the queue shows on **Settings → Notifications →
Webhook log** as **Failed deliveries (dead-letter queue)**: the time, the event,
the destination's host, the error and the number of tries. **Retry** on a row
sends that entry again, **Retry all** sends every entry, and **Clear** empties the
queue. A retry skips the destination's filters and sends the stored event to the
destination as it was saved when the delivery failed. An entry that is
delivered is removed. If the receiver still refuses it, the failure is parked
again as a new entry (a new id, **Tries** back at 1), and the answer to the
retry, and the message on the page, still count it as delivered: the **Webhook
log** has the real result. Each retry is written to the audit log.

An entry holds the whole destination, sealed with `RP_CONFIG_KEY` when that is
set, and no route or page shows it. The queue is left out of the redacted
export.

To send a past fleet event again, use the replay button on a row of the
**Monitoring → Timeline** (see [timeline.md](timeline.md)). It sends the event
through the normal path as a new one, so every channel, filter and mute applies
and everybody on those channels is told again. The payload carries
`_replay: true`.

## A destination that keeps failing

A webhook whose address was revoked, or a mail server whose password expired, fails quietly:
each failed delivery is a line in the log and an entry in the dead-letter queue, and from then
on your alerts stop arriving, which looks exactly like a quiet day.

So RemotePower counts failed deliveries per destination. The third in a row raises
`notify_dest_failing`: an alert in the inbox that names the destination and the kind of the last
error, and a notification through your destinations. It goes through all of them, the failing one
included, so a destination that has failed three events shows a count of 4. The first delivery
that gets through raises `notify_dest_recovered` and closes the alert. A successful **Test** on a
destination's card or a retry from the dead-letter queue counts as getting through. For the mail
server, only an alert e-mail that the server accepts counts: **Send test email** does not.

- A failure is a refused or timed-out connection (RemotePower waits 10 seconds), an HTTP answer that is not a 2xx, a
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
  administrator reads, keeps that text in its **Detail** column. The alerts about audit forwarding and about an integration
  follow the same rule.
- Removing a destination or switching it off closes its alert and takes its mark away when you save, not when the next
  event is sent. The same holds when a config-as-code document you import (**Settings → Security → Config as code**), or a
  version you restore from **Settings → Advanced → Configuration history**, removes it or switches it off. A destination
  that is switched off shows no mark.
- On **Settings → Notifications**, the card of a destination that has failed three or more
  deliveries in a row carries a red **Failing** mark, with how many deliveries failed in a row and
  the kind of the last error: timed out, unreachable, name lookup failed, TLS or certificate
  error, credentials rejected, rejected (an HTTP 4xx answer), receiver error (an HTTP 5xx answer),
  blocked address, settings incomplete, or delivery error for anything else. The two kinds that
  look alike are told apart by the answer: HTTP 401 and 403 are credentials rejected, any other 4xx
  is rejected. The mark never shows
  the address or what the receiver answered. Only the administrator of the installation sees it;
  `GET /api/config` adds `fail_streak` and `fail_class` to that destination for that caller and for
  nobody else. The mail server has no card, so it is never marked: its alert is the only sign.
- The mark goes when a delivery gets through. It also goes, with its alert, when you change what a
  destination is delivered with and save: its address, format, tokens, keys or password, the Jira project and issue type,
  the Telegram chat id, the signing secret or the custom headers. The failures counted so far were about
  the old settings. Renaming the destination or changing its filters leaves the mark and the alert
  as they are. The same holds when a destination comes back with other delivery settings in a
  config-as-code document you import, or in a version you restore.
  A config-as-code document you export and import again unchanged leaves every mark and alert as they are,
  also when the addresses in it are encrypted (a config master key is set).
  The preview of that import lists a destination as changed only when one of its fields differs from what is
  stored, and names the field, never the value.
- With one destination only, the inbox is where you will see it. A second destination, even
  a plain email, is what makes a failing one reach you.

Both events are in the **Host health score** kind of **Settings → Alerting → Channel routing**, next to the
other alerts about RemotePower itself, so the usual routing and muting apply. Each has its own line in
**Per-event toggles** (**A notification destination keeps failing** and **A notification destination delivers again**).

## Audit + logging

Every delivery attempt, and every event a destination was not sent, is a line in `webhook_log.json` with the format suffix: `OK (200) [pushover]`, `HTTP 400 [discord]: Bad Request`, etc. The log keeps the last 500 lines, and **Settings → Advanced → Data retention & maintenance → Webhook log (days)** can age them out sooner (0 is off). The page shows the time, the event, the status and a detail; the stored line also has the address, cut to scheme and host because the path is the credential for most chat services. The status is the HTTP code, or `error` when the request got no answer (a refused connection, a timeout, a blocked address, missing settings), or `disabled`, `filtered`, `suppressed`, `digest` or `dry-run` when the event was held back, with the reason in the detail. Mail is in the same log: an event's e-mail is a line named `<event> (email)` with the status `ok` or `error`.

You read it under **Settings → Notifications → Webhook log → Recent deliveries**, where **Refresh** reloads it and **Clear** empties it. A switched-off event in **Per-event toggles** is a `disabled` line. An event that a maintenance window, quiet hours, a mute, an unmonitored host or a down upstream held back is a `suppressed` line.

The **Admin → Server Status** page shows the success rate of the last 24 hours and 7 days on its **Traffic** tab (**Webhook delivery — outbound**). A delivery counts as a success when its status is a 2xx. Lines with the status `disabled`, `filtered` or `suppressed` are not attempts. Every other line is, so the e-mail lines and the `digest` and `dry-run` lines count as attempts that did not succeed, and the rate reads lower than the webhooks alone would give.

**Notification sandbox mode** (**Settings → Security → Account guardrails**) sends no webhook and no e-mail, for a staging server that must not page anyone. A webhook is a `dry-run` line. An e-mail is not sent either, but its line reads `ok`, as if it had been. **Send test email** still sends.

## One-click ack from alert emails

Set **Settings → Notifications → Dashboard public URL** (`public_base_url`) to
the address operators open the dashboard at (RemotePower keeps the scheme, host and
port, and drops any path), then turn on **Add one-click
Acknowledge / Resolve links to alert emails** (`alert_email_ack_links`, default
off). An alert email for an event that opened an alert in the inbox gains two links:

```
Acknowledge: https://<server>/api/alerts/act?a=<id>&op=ack&e=<expiry>&s=<hmac>
Resolve:     https://<server>/api/alerts/act?a=<id>&op=resolve&e=<expiry>&s=<hmac>
```

The `s` parameter is an HMAC (per-install key) binding the alert id, the
operation and the expiry `e` — it is the capability, so clicking acks or resolves the alert with
**no login**, from any phone, browser or network (the endpoint is exempt from the IP
allowlist). The action is idempotent (clicking a link for an
already-resolved alert just reports its state) and audit-logged as actor
`email-link`, and a link expires after 7 days, so an old email cannot act on
an alert raised again later.

The links are built from the public URL you set, never from the address a
request arrived on. Because they carry a working signature, RemotePower will
not switch them on until that URL is set.

## Agent lifecycle events

Two events fire around an agent's lifecycle: **`agent_stopped`** when an agent
shuts down cleanly (a distinct signal from `device_offline`, which means "stopped
reporting"), and **`agent_started`** when it comes back and clears the first.
Payload: `device_id`, `name`, `hostname`.

- Only the Linux agent sends the stop notice, when the service is stopped (it
  answers SIGTERM and SIGINT). The Windows and macOS agents do not, and a Linux
  agent that is killed outright shows as offline. A host marked unmonitored
  raises no `agent_stopped`.
- Every agent upgrade restarts the agent, so by default neither event goes to
  the webhooks or the Alerts inbox: the kind **Agent stopped / started** is on
  **Recent Activity** only. Tick **Alerts** and **Webhook** for it in **Settings →
  Alerting → Channel routing** to be told.
