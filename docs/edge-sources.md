# Edge sources: Cloudflare

Cloudflare refuses many attacks before they reach your server, so your host logs never see them. Edge sources lets RemotePower read those refusals from the Cloudflare API and report the addresses behind them to AbuseIPDB and SniffCat, the same way it reports what your hosts' logs show.

Reading is all Edge sources does, with a read-only token. It does not block anything: banning stays with whatever you already use, such as ModSecurity, CrowdSec, fail2ban or Cloudflare's own rules. It stays off until you turn it on.

If you also want RemotePower to keep a Cloudflare IP list up to date for your own rules to use, that is the [Edge blocklist](#edge-blocklist). It is separate, off until you turn it on, and uses a token of its own.

On this page: [Before you start](#before-you-start) · [How it works](#how-it-works) · [Step 1: Create the API token](#step-1-create-the-api-token) · [Step 2: Find your account id](#step-2-find-your-account-id) · [Step 3: Enter it in RemotePower](#step-3-enter-it-in-remotepower) · [Step 4: Test the connection](#step-4-test-the-connection) · [Step 5: Switch it on](#step-5-switch-it-on) · [What you see](#what-you-see) · [Free plans](#free-plans) · [Rules that also block an IP list](#rules-that-also-block-an-ip-list) · [Reporting](#reporting) · [Limits](#limits) · [Being told when it stops](#being-told-when-it-stops) · [Security](#security) · [Troubleshooting](#troubleshooting) · [The honeypot Worker log](#the-honeypot-worker-log) · [Edge blocklist](#edge-blocklist) · [Turn it off](#turn-it-off)

## Before you start

You need:

- An administrator account that sees every host. The card is hidden from
  everyone else: from a role or an API key that is limited to some hosts, and, with
  tenant isolation on, from every administrator except the platform operator.
- A Cloudflare account that holds your domains, and the right to create API
  tokens in it.
- AbuseIPDB or SniffCat keys saved on **Security → Threat Intel → Settings** (the
  **Providers** card), with **Report attackers back to both services** ticked (see
  [Set it up](ip-intel.md#set-it-up)). Without them RemotePower still reads and
  shows what Cloudflare refused, but it reports nothing.

Every Cloudflare plan works, including Free. A Free zone is refused the grouped view of the events, so RemotePower reads them one at a time; see [Free plans](#free-plans).

## How it works

The RemotePower server calls `api.cloudflare.com` with your token every ten minutes, or as often as you set under **Read every (minutes)**. Your browser and your hosts are not involved. A read does four things:

1. Lists the zones the token can see, and keeps the list for six hours. It skips this when you name the zones under **Zones**.
2. Reads each zone's custom rules once an hour, to find the rules that also block
   an IP list.
3. Reads the firewall events since the last read, one zone at a time.
4. Reads your honeypot Worker's log, if you tick that feed
   ([The honeypot Worker log](#the-honeypot-worker-log)).

What it finds is queued as evidence on the Threat Intel page, in the same list as the addresses your hosts' logs found. From there it takes the normal path: a look-up, then a report to AbuseIPDB and SniffCat.

For each event RemotePower asks Cloudflare for four facts: the address, the action, the mechanism that acted and the rule id. It never asks for the query string, the user agent or the host name. An attacker typed those, and a report is public.

A zone that is read one event at a time is also asked for three more: the path, the method and the time of the request. RemotePower keeps the path and method of up to three requests per address as samples, cut the way a host's samples are (no query string, a short alphabet, 80 characters), and uses the times as the address's first and last sighting. Samples show in the details of an address, and reach a report only when you tick **Add a few example requests to reports**. Untick **Send up to three request samples with each address** in the **Log sensor** card and the three are not asked for. See [What is sent](ip-intel.md#what-is-sent).

## Step 1: Create the API token

The token only needs to read.

1. In the Cloudflare dashboard open **Manage Account → Account API Tokens**. A
   token owned by your user, under **My Profile → API Tokens**, works the same
   way; an account-owned one does not depend on one person's membership.
2. Click **Create Token**, then **Create Custom Token → Get started**.
3. Name it, for example `remotepower-edge-read`.
4. Under **Permissions**, add one row for each line of
   [the permission rows](#the-permission-rows) below. Every row has three
   drop-downs: scope, permission and access level. Pick **Read** each time.
5. Under **Account Resources** choose **Include**, then your account.
6. Under **Zone Resources** choose **Include → All zones from an account**, then
   your account. To limit the token to some zones, choose **Specific zone** and
   add each zone you want read.
7. Optional: under **Client IP Address Filtering** add the public address of your
   RemotePower server, so the token works from nowhere else. Under **TTL** you
   can set an end date; the token stops working that day.
8. Click **Continue to summary**, check the list, then click **Create Token**.
9. Copy the token now. Cloudflare shows it once.

### The permission rows

| Scope | Permission | Access | What RemotePower uses it for |
|---|---|---|---|
| Zone | Zone | Read | Lists your zones. |
| Zone | Analytics | Read | Reads the firewall events. |
| Zone | Zone WAF | Read | Reads your custom rules, to see which ones also block an IP list. |
| Account | Workers Observability | Read | Reads the honeypot Worker's log. Leave the row out if you do not run a honeypot Worker. |

### The Workers row

Cloudflare renamed its Workers permissions on 15 September 2026. The old name **Workers Observability Read** now corresponds to the role **Metadata Read-Only** at the Workers scope, and the old names still work. Choose whichever your page offers, and never an Edit, Write or Admin role.

Cloudflare's API reference lists only **Workers Observability Write** for the log query. A token with Read has been used successfully against it. If Test connection says the honeypot check is refused with Read, leave the honeypot feed unticked instead of granting Write. The firewall feed does not need that row.

### What the token can do

It can list your zones, read analytics and rules, and read Worker logs. It cannot change a zone, a rule, a DNS record or a Worker. Do not reuse your Global API Key, or a token that can edit rules.

## Step 2: Find your account id

The honeypot feed needs the account id. The firewall feed does not, but setting it limits the zone list to that account. Use any of these:

- **The address bar.** After you open your account, the 32 characters after
  `dash.cloudflare.com/` are the id.
- **A zone's Overview page.** The **API** box in the right-hand column shows
  **Account ID**, and the **Zone ID** you may need in step 3.
- **The account's home page.** Click the three dots next to the account name and
  choose **Copy account ID**.

The id is 32 hexadecimal digits (0 to 9, a to f). RemotePower turns upper case into lower case and refuses anything else.

## Step 3: Enter it in RemotePower

Open **Security → Threat Intel**, go to the **Settings** tab and scroll to the **Edge sources** card.

| Field | What to enter | Default |
|---|---|---|
| **Cloudflare API token (read-only)** | Paste the token. RemotePower stores it and never shows it again. Leave the field empty to keep the stored one. A token is 20 to 256 letters, digits, `-` and `_`; RemotePower refuses anything else. | empty |
| **Account id** | The 32 digits from step 2. | empty |
| **Firewall events** | Tick to read Cloudflare's firewall events. | ticked |
| **Honeypot Worker log** | Tick to read a honeypot Worker's log. Untick it if you do not run one. | ticked |
| **Count refusals by a rule that also blocks an IP list** | See [Rules that also block an IP list](#rules-that-also-block-an-ip-list). | unticked |
| **Count a planted credential or decoy sign-in as decided** | Report an address on its first use of a planted credential or its first sign-in to a decoy service, even when the Worker did not ban it. Counts only for a request that its sender made and a page did not cause, and only for a line from a script that says so (see [The honeypot Worker log](#the-honeypot-worker-log)). | unticked |
| **Count one hit on a bait path as decided** | Report an address on its first request for a bait path such as `.env`, `.git` or a database dump, for a WordPress file such as `wp-content/debug.log` or the user list, for a decoy host name, or for the fake `.git`, without waiting for 10 attempts. One hit is enough to file the report when the visitor's own tool made the request: a page can make a browser ask for any of these, so a request that a page caused is set aside, and a line from a script that does not say how the request was made counts as one attempt (see [The honeypot Worker log](#the-honeypot-worker-log)). Untick it to go back to counting attempts. | ticked |
| **Zones** | One zone id per line. Leave it empty to read every zone the token can see. The Zone ID is on each zone's Overview page. | empty |
| **Worker names** | The Workers whose log to read, one per line, up to three. | `trap-sink` |
| **Read every (minutes)** | How often to read, from 5 to 1,440. | 10 |
| **Report after Cloudflare refusals** | How many refusals by an attack mechanism an address needs before it is reported, from 1 to 50. | 1 |
| The switch at the top, **Read Cloudflare's firewall events and the honeypot's log, and use them for reporting** | Tick it last, after Test connection works. | unticked |

Paste the token and the account id first and press **Save**. The switch can stay unticked while you test. **Remove token** deletes the stored token.

## Step 4: Test the connection

Press **Test connection**. It uses the token and the account id you typed, or the saved ones, and it does not save anything. It reads the zones and Worker names you saved, so press **Save** first if you changed them. It runs four checks and says which one fails.

| Line | What it does | A good result |
|---|---|---|
| **Zones** | Lists the zones the token can see. | `Works`, with the number of zones and the first twelve names. Every zone you want read should be there. |
| **Firewall events** | Reads the last 15 minutes of events, one zone at a time, for the first twelve zones. | `Works`. On a Free zone the line adds that the events are read one at a time. |
| **Custom rules** | Reads the rules of the first zone and marks the ones that also block an IP list. | `Works`, with up to twelve rules. |
| **Honeypot log** | Reads the log of the first Worker on your list. | `Works`, or `Skipped` when no account id is set. |

A result looks like this:

```
Works   Zones · 3 zones: example.com, example.net, example.org
Works   Firewall events · Cloudflare refused the grouped view, so the events are read one at a time.
Works   Custom rules
        0a1b2c3d  Block probes and disclosure
        4e5f6a7b  Block unusual HTTP methods — also blocks an IP list
Works   Honeypot log
```

Each line starts with one of these states:

| State | What it means | What to do |
|---|---|---|
| `Works` | Cloudflare answered. | Nothing. |
| `Skipped` | There was nothing to try: no zone was found, or no account id is set for the honeypot. | Fix the line above it, or add the account id. |
| `The token cannot read this` | Cloudflare refused the token: it is wrong, expired, deleted, limited to another IP address, or has no row for what was asked. | Add the missing row ([step 1](#step-1-create-the-api-token)), or create a new token and paste it. |
| `Cloudflare refused this read` | Cloudflare refused one dataset for the zone it names. A missing Analytics permission and a plan without the dataset give the same sentence, so the page names neither. | Check **Zone → Analytics → Read** and the zone list on the token. See [Troubleshooting](#troubleshooting). |
| `Failed` | Cloudflare or the network failed: a timeout, a rate limit, an error from Cloudflare. | Press **Test connection** again. |

## Step 5: Switch it on

Tick the switch at the top of the card and press **Save**. The first read starts on the next pass of RemotePower's scheduler, about a minute later, and goes back six hours. The **Edge feeds** card on the **Log sources** tab shows `Waiting for the first read` and then `Reading`.

## What you see

### The Edge feeds card

On the **Log sources** tab. One row for each feed.

| Column | What it shows |
|---|---|
| **Feed** | Cloudflare firewall events or Edge honeypot. The Cloudflare row lists the first six zones it read. |
| **State** | `Reading`, `Refused by Cloudflare`, `No permission`, `Error`, `Needs an account id`, `No zones found`, `Off` or `Waiting for the first read`. A grey line under it carries Cloudflare's own sentence, or the note that a zone is read one event at a time. |
| **Last read** | When the last read ran. |
| **Events read** | For Cloudflare, how many address-and-rule groups came back. For the honeypot, how many log lines. |
| **Counted** | How many refusals qualified as evidence. |
| **Set aside** | What was left out, and why. |

These are the reasons a line is set aside:

| Label on the card | What it means |
|---|---|
| challenges and log-only actions | Cloudflare challenged the visitor or only logged the request. A person can solve a challenge, so it is not evidence of an attack. |
| country, network and security-level rules | A refusal by a country rule, an ASN rule, the security level, an IP access rule or any other mechanism that is not an attack signature. These are your own policy, or a ban somebody else already decided. |
| a rule that also blocks an IP list | See [Rules that also block an IP list](#rules-that-also-block-an-ip-list). |
| private or invalid addresses | The address is not a public one. |
| Cloudflare's own addresses | The address belongs to Cloudflare's network. |
| your own or shared addresses | Honeypot only: the Worker marked the address as allow-listed or as a shared exit. |
| lines the honeypot logs only to be read | Honeypot only: a kind of line that is not an attack, such as a self-test. |
| requests that a page made a browser send | Honeypot only: the Worker's line says a page caused the request (an image on another site, a script, a link), so the visitor did not choose to ask. See [The honeypot Worker log](#the-honeypot-worker-log). |

### The attackers list

An address found at the edge appears in the same table as the addresses your hosts found, under the name **Cloudflare edge** or **Edge honeypot**. **Details** shows where it was seen, which rules fired and exactly what was sent to each service.

An edge address has no **Block** button. It was seen at the edge and by none of your hosts, so there is no host to block it on, and the row says `not blocked: seen at the edge only, so there is no host to block it on`. The [Edge blocklist](#edge-blocklist) is how such an address can reach a Cloudflare rule. An address that one of your hosts also saw shows that host's reason instead.

To block such addresses on your hosts as well, tick **Also block addresses found at the edge on every Linux agent** under Threat Intel (it needs automatic blocking on). Each address that passes the same score and never-block checks gets the block on every Linux agent that is online, for the block lifetime you set, up to 100 hosts per sweep. A host that is off gets nothing, so its command queue does not fill up while it is away; the next address the edge finds reaches it once it is back. A block that has not run by the time it expires is taken out of the queue, and no unblock is queued behind it. It stops direct connections to your servers; a visitor who comes through Cloudflare is stopped by the edge list. It stays off on a multi-tenant install.

With the Edge blocklist on, an address that automatic blocking blocks is also banned at the edge for the same lifetime, and the next sync puts it in the Cloudflare list (up to 50 an hour). Cloudflare's own addresses and your never-block list are never banned. On a multi-tenant install the list belongs to the whole Cloudflare account, so automatic blocking bans at the edge only what the edge feeds found, and the **Found by RemotePower** source takes only addresses that the edge feeds or a host of your own organisation saw. A tenant's host block is not copied to the list, and neither is an address that only a tenant's host reported.

## Free plans

Asked for the grouped view of the firewall events, a Free zone answers `zone '…' does not have access to the path`. RemotePower does not need to know your plan. It asks for the grouped view, and when Cloudflare refuses it, it asks the same zone for its events one at a time and groups them itself.

What changes for you:

- Under `Reading`, the card shows the note
  `Cloudflare refused the grouped view, so the events are read one at a time.`
- A read carries up to 2,500 events for each zone. The card says when a zone came
  back full; a shorter read interval makes each read smaller.
- Each zone is asked on its own, so a zone Cloudflare refuses is named on the
  card and does not hold back the others.
- Every six hours RemotePower asks for the grouped view again, in case the plan
  changed.

What stays the same: what counts, and the report path.

A zone read one event at a time can carry request samples. The grouped view cannot, because it holds no request. When Cloudflare does not give one of the three sample fields, RemotePower asks again without it. The card then says what the read got, under `Reading`:

- `Cloudflare did not give the method of a request for a zone, so a sample from it shows the path only.`
- `Cloudflare refused the request fields for a zone, so addresses seen there carry no request samples.`
- `A zone is read through the grouped view, which carries no request, so addresses seen there carry no request samples.`

With several zones the card shows the sentence for the zone that gave the least.

## Rules that also block an IP list

Some custom rules add `or (ip.src in $some_list)` to their expression, to block addresses from a community blocklist or from a list a tool keeps up to date. Cloudflare says which rule refused a request, not which half of its expression matched. A refusal by such a rule may be the pattern, or only the address being on the list.

RemotePower sets those refusals aside, for two reasons. An address blocked for being on a list did nothing to you. And counting them would let a list feed its own reports back: an address you reported lands on a blocklist, the blocklist blocks it, and the block counts as new evidence for the next report.

A rule is marked when its expression names any Cloudflare list (`$name`). Test connection lists your rules and marks them, and the Edge feeds card counts the refusals under `a rule that also blocks an IP list`.

To count them anyway, tick **Count refusals by a rule that also blocks an IP list**. That suits a short list of your own. It does not suit a community blocklist.

A Free plan allows five custom rules for each zone, which is why a list is often added to an existing rule and not given a rule of its own. A list in a rule of its own leaves the pattern rules countable.

## Reporting

Edge evidence takes the same report path as your hosts' logs.

- An address is reported after **Report after Cloudflare refusals** refusals by
  Cloudflare, which is 1 unless you change it. The refusal is a block your own
  rules or Cloudflare's already made. A host's WAF uses
  **Report after WAF refusals**, also 1 unless you change it.
- Bot Fight Mode, Browser Integrity Check and user-agent rules are weaker
  signals. They only count towards **Report after attempts**, which is 10 unless
  you changed it.
- An address your honeypot Worker banned, or that fail2ban or CrowdSec decided
  on, is reported at once.
- An address that has not qualified yet shows the nearest route in its status,
  for example `not reported: 1 / 3 Cloudflare refusals so far`. When you lower
  the number, addresses counted in the last day are reported over the next sweeps.
- The daily limits and the wording of the report are the ones on the Providers
  card: see [Limits on API use](ip-intel.md#limits-on-api-use) and
  [The report message](ip-intel.md#the-report-message).

A report built from Cloudflare's events reads:

`WordPress probing: 8 attempts within 10 minutes, seen by Cloudflare WAF (reported by RemotePower)`

The kind comes from the description of the custom rule that refused the request, so write in it what the rule blocks. These words are read, and the first row that matches wins:

| The description mentions | Reported as |
|---|---|
| "SQL injection", "sqli" | SQL injection |
| "XSS", "cross-site" | cross-site scripting |
| "traversal", "LFI", "RFI" | path traversal |
| "RCE", "remote code", "command execution", "command injection", "code injection", "webshell", "log4" | remote code execution attempts |
| "rate limit", "flood", "DoS" | request flooding |
| "scanner", "scan", "nikto", "nmap", "vulnerability" | vulnerability scanning |
| "private host", "internal host" | probing private host names |
| "enumeration" | user enumeration |
| "WordPress", "wp-", "xmlrpc" | WordPress probing |
| "sensitive", "backup", "dump", "dotfile", "credential", "secret", `.env`, `.git`, `.sql`, `.bak` | probing for configuration files, keys and backups |
| "admin", "adminer", "pma", "cpanel" | probing for admin, login and debug pages |
| "unusual", "methods" | probing with unusual HTTP methods |
| "probe", "probing", "disclosure" | probing for exposed files and admin pages |

Words are matched in lower case, and a short word (`scan`, `rate`, `XSS`, `DoS`, `LFI`, `RFI`, `RCE`, `pma`, `method`) must stand alone, so a description that says "scanning" does not match `scan`. A rule whose description matches none of them, and Cloudflare's own managed rules, are reported as `requests blocked by a web application firewall`. Rate limiting is reported as `request flooding`, HTTP DDoS protection as `HTTP request flooding`, and Bot Fight Mode, Browser Integrity Check and user-agent rules as `unwanted web crawling`. A word such as "exploit" names no kind on its own: a rule that blocks `.env` and "exploit paths" is a rule about files.

If a script of yours already reports Cloudflare events to AbuseIPDB or SniffCat, stop it once RemotePower works, so each address is one report with all the evidence. The services refuse a second report of the same address within 15 and 20 minutes, and RemotePower counts that as already reported, so nothing breaks while both run. Keep whatever bans.

## Limits

| What | Limit |
|---|---|
| How often it reads | Every 10 minutes by default. You can set 5 to 1,440. |
| How far back one read goes | Six hours. After a longer pause, what happened before that is not read. |
| Delay | A firewall read stops 90 seconds short of the present, because events take a moment to show up in Cloudflare's analytics. A Worker log read stops 5 seconds short. |
| Zones | Up to 50. A token that sees more reads the first 50 that Cloudflare lists. Name the zones you want under **Zones** to choose them. |
| Groups (plans with the grouped view) | 10,000 address-and-rule groups for each zone in a read. |
| Single events (Free plans) | 2,500 for each zone in a read. |
| Custom rules | Read once an hour, for the first 12 zones and up to 60 rules in each. A zone beyond the twelfth is counted, but its list rules cannot be told apart. |
| Honeypot log | Up to 3 Workers and 1,000 lines for each Worker in a read. Cloudflare keeps the log for about three days. |
| Accounts | One account id for each RemotePower. With an id set, the zone list is limited to that account's zones. |

## Being told when it stops

A feed that cannot be read, or a list sync that waits for you, stops the reporting
or the blocklist without a word, so each one raises an alert on its own:

| Alert | When | Closes when |
|---|---|---|
| **Edge Feed Down** | A feed failed two reads in a row: the token was refused, Cloudflare refused the dataset, or the read failed. One alert for each feed. | The feed reads again, or you untick that feed (**Firewall events** or **Honeypot Worker log**). |
| **Edge Blocklist Needs Attention** | A sync is held (see below), the list is not RemotePower's yet, or two syncs in a row failed. | A sync goes through. |

If you untick the switch at the top of the Edge sources card, untick the switch of the Edge blocklist card or remove a token, the reads or the syncs stop and an alert that is open stays open. Resolve it by hand in the Alerts inbox.

The alerts are in the inbox and go to your webhooks, e-mail and push under the
kind **Threat Intel feeds and blocklist**, so you can route them like any other:
the kind is on **Settings → Alerting → Channel routing**, and each alert has a
toggle under **Settings → Notifications → Per-event toggles**. They fire once,
when the state changes, and not on every read. The same numbers are in
Prometheus: `remotepower_edge_feed_up`, `remotepower_edge_blocklist_held` and
the rest ([monitors.md](monitors.md)).

## Security

- **The token** is stored with RemotePower's other secrets, and it is never sent
  back to the browser. Only an administrator can set it. The audit log records
  that it changed, not its value.
- **What it can do** is read your zone list, analytics, custom rules and Worker
  logs. A leaked token cannot change anything in your account, but it can read
  those, so treat it like a password.
- **Restrict it** with Client IP Address Filtering (step 1, point 7), and keep the
  scope to the rows above.
- **Rotate it** by creating a new token in Cloudflare, pasting it into the token
  field and pressing **Save**, then deleting the old token in Cloudflare.
- **What RemotePower sends to Cloudflare** is the token, zone ids, an account id,
  Worker names and time windows. Nothing about your hosts.
- **What reaches AbuseIPDB and SniffCat** is on the
  [What leaves your network](ip-intel.md#what-leaves-your-network) table.

## Troubleshooting

| What you see | Why | What to do |
|---|---|---|
| State `Waiting for the first read` for more than five minutes | The sweep has not run: no token is saved, or the scheduler is not running. | Paste the token and press **Save**. Check that RemotePower's scheduler is running. |
| `Reading`, **Counted** is 0, **Set aside** shows `challenges and log-only actions` | Your zones challenge visitors and do not block them. A challenge is not counted, because a person can solve one. | Nothing to fix. **Counted** rises when a managed rule, a custom rule, rate limiting or DDoS protection blocks a request. |
| `Reading`, **Events read** is 0 | Cloudflare had no events for those zones in the window. | Normal for a quiet zone. |
| `Refused by Cloudflare`, with `zone '…' does not have access to the path` | Cloudflare refused the firewall events for that zone, grouped and one at a time. | Check the token has **Zone → Analytics → Read** and that its Zone Resources include the zone. Then press **Test connection**. |
| `No permission` | Cloudflare refused the token: wrong, expired, deleted, limited to another IP address, or without the row for what was asked. | Add the missing row ([step 1](#step-1-create-the-api-token)), or create a new token and paste it. |
| `No zones found` | The token sees no zone. | Add **Zone → Zone → Read** and include the zones under Zone Resources, or list the zone ids under **Zones**. |
| `Needs an account id` | The honeypot feed is ticked and no account id is set. | Add the account id, or untick **Honeypot Worker log**. |
| `Error` with `rate limited by Cloudflare`, `unreachable` or `HTTP 5xx` | Cloudflare or the network failed. | Nothing. The window is read at the next read, for up to six hours back. |
| `Error` with `too many zones to read in one pass` | Reading all the zones took longer than a read may. | List the zones you care about under **Zones**. |
| The note `Rules could not be read, so a rule that also blocks an IP list cannot be told apart.` | The token lacks **Zone → Zone WAF → Read**, or Cloudflare did not answer. | Add the row. Events are still read, but list rules count like any other rule. |
| The note `More events than one read can hold; some were not counted.` | A zone came back with as many events as a read carries. | Set a shorter **Read every (minutes)**, so each read is smaller. |
| The note `Edge honeypot: Some lines come from a script that does not say how the request was made, so each counts as one attempt.` | The Worker in your account is an older script. Its lines do not say how a request was made, so one hit on a bait path is not enough to report an address. | Replace `worker.js` with the one in [Run a honeypot Worker on Cloudflare](honeypot-worker.md) and run `npx wrangler deploy` again. |
| Evidence is there but nothing is reported | The reporting side is not set up or has hit its limit. | Check the keys and **Report attackers back to both services**, then the address's **Details** row, which says why a report was not sent. |

## The honeypot Worker log

This feed is for operators who run a honeypot Worker, a Cloudflare Worker that answers decoy paths and logs who asked. If you do not run one, untick **Honeypot Worker log** and leave the Workers row out of the token. To build one, follow [Run a honeypot Worker on Cloudflare](honeypot-worker.md).

RemotePower reads the Worker's log through Workers Observability. The Worker has to keep Workers Logs on and print one JSON object for each hit, with these fields:

```json
{"msg": "trap hit", "kind": "bait", "ip": "203.0.113.7", "action": "banned", "at": "2026-10-11T09:30:00.000Z", "host": "example.com", "v": 2, "sfs": "none", "sfm": "navigate", "sfd": "document", "ref": "", "org": ""}
```

| Field | What RemotePower reads |
|---|---|
| `msg` | Only lines whose `msg` is `trap hit` are read. |
| `kind` | The trap that was hit. These are known: `bait`, `robots`, `login`, `private`, `impostor`, `wpprobe`, `wpenum`, `mazeentry`, `maze`, `mazeloot`, `gitdump`, `canary_use`, `decoy` and `decoy_login`. Any other kind is set aside as not evidence. |
| `ip` | The visitor's address. |
| `action` | What the Worker decided. `banned`, `already-banned` and `already-blocked-elsewhere` count as the Worker's own decision, and the address is reported at once. `allowlisted` and `shared-egress` are set aside. Anything else counts as a hit that waits for **Report after attempts**. |
| `at` | When it happened. `timestamp` works too. |
| `method`, `path` | The request, kept as a sample (the method and the path without a query string) when **Send up to three request samples with each address** is ticked. A line without them is counted all the same. |
| `v`, `sfs`, `sfm`, `sfd`, `host`, `ref`, `org` | How the request was made. `v` is the script version (2 or more writes the rest). `sfs`, `sfm` and `sfd` are the Sec-Fetch-Site, -Mode and -Dest words that a browser sends on every request, `host` is the name the visitor asked for, and `ref` and `org` are the host names of the Referer and the Origin. RemotePower sets the line aside when a page caused the request: `sfs` is `cross-site` or `same-site`, `sfm` names a mode other than `navigate`, `sfd` names a destination other than `document`, `sfs` is `same-origin` for anything but a navigation to a document, or `ref` or `org` names a host other than `host`. An empty word counts for nothing, so a request with no browser headers is not set aside. Without `v` it cannot tell, so a single hit does not count as decided and the line counts as one attempt. None of them is kept. |

A tool that writes these headers itself can have its requests set aside. A browser that opens `/.env` from the address bar (`sfs` of `none`), a script and a scanner with no browser headers are counted. A service that fetches a link on someone's behalf (a link preview, a mail image proxy) sends no browser headers, so it is counted like a scanner: a report is possible, and a block or a list entry needs a second source, as for any address that only the honeypot named.

The table of what each kind is filed as is under [The honeypot](ip-intel.md#the-honeypot).

## Edge blocklist

Edge sources reads. The Edge blocklist writes, in one place: a Cloudflare IP list. RemotePower builds the list from the sources you choose and keeps it up to date, so a rule of yours that says `ip.src in $remotepower_blocklist` keeps blocking what those sources report.

RemotePower writes the list and nothing else. It never creates, edits or deletes a rule, and it never changes another list. The rules that use the list stay yours.

It is off until you turn it on, and it needs a second token that can edit lists. The token from [step 1](#step-1-create-the-api-token) only reads and cannot do this.

### What goes in the list

| Source | What goes in |
|---|---|
| Your own entries | The addresses and networks you type under **Always include**. |
| Found by RemotePower | Addresses RemotePower reported, or that scored high, and were seen lately. A report that only the honeypot made is not a reason; the score still can be. On a multi-tenant install only addresses the edge feeds or a host of your own organisation saw: the list belongs to the whole Cloudflare account, so what a tenant's host reports is not put in it. |
| AbuseIPDB | AbuseIPDB's blacklist, downloaded with the key saved under Providers. |
| SniffCat | SniffCat's blacklist, downloaded with the key saved under Providers. |
| NetAPI | [NetAPI's list](#netapis-list) of recently attacking addresses. It needs no account. |

When the list is full, entries are taken in that order: yours first, NetAPI's last. An address that two sources offer is kept once.

### NetAPI's list

NetAPI publishes [a list of compromised addresses](https://netapi.com/compromised-ips/) covering the last 48 hours, rebuilt every hour and free under CC BY 4.0. It is the one downloaded list that needs no key, so it helps most when you have no AbuseIPDB or SniffCat account. It is off until you tick it.

| What to know | |
|---|---|
| Who decides what is on it | NetAPI. It has no scores, so you cannot set how sure an entry must be. Your own hosts, your never-block list and Cloudflare's addresses are left out, as for every source. |
| What leaves your network | Your server downloads the list from `netapi.com`, so NetAPI sees the server's address. No key, no version number and nothing about your hosts is sent. |
| Which addresses you get | The list is larger than a Cloudflare list, so RemotePower takes at most **NetAPI: most addresses**. Addresses that your own hosts or the edge feeds saw within **Found addresses: seen within (days)** go first. The rest are a spread across the whole list that stays much the same from one download to the next. |
| Single addresses only | A range in the answer is left out, and so are private and reserved addresses. |
| A download that goes wrong | An error page, or an answer cut off part way, counts as a failed source. RemotePower uses the last copy for up to three days and then holds the sync. |
| Wrongly listed addresses | NetAPI has a [removal form](https://netapi.com/compromised-ips/removal/). To keep an address out of your list, put it on your never-block list. |

### Step 1: Create a token that can edit lists

Make a second token and keep the first one read-only.

1. In the Cloudflare dashboard open **Manage Account → Account API Tokens**, click **Create Token**, then **Create Custom Token → Get started**.
2. Name it, for example `remotepower-edge-lists`.
3. Under **Permissions** add one row: **Account**, **Account Filter Lists**, **Edit**.
4. Under **Account Resources** choose **Include**, then your account.
5. Under **Client IP Address Filtering** add the public address of your RemotePower server, so the token works from nowhere else.
6. Click **Continue to summary**, then **Create Token**, and copy the token. Cloudflare shows it once.

A leaked list token can change your lists: it can take an attacker off your blocklist or put your own visitors on it. Treat it like a password and give it no other row.

### Step 2: Enter it in RemotePower

Open **Security → Threat Intel**, go to the **Settings** tab and scroll to the **Edge blocklist** card. The account id is the one under **Edge sources**, so set it there first.

| Field | What to enter | Default |
|---|---|---|
| **Keep a Cloudflare IP list up to date** | Tick it last, after Preview looks right. | unticked |
| **Cloudflare API token (can edit lists)** | Paste the token. RemotePower stores it and never shows it again. Leave the field empty to keep the stored one. | empty |
| **List name** | Lower-case letters, digits and underscores, starting with a letter, up to 50 characters. RemotePower creates the list if it does not exist. | `remotepower_blocklist` |
| **Addresses RemotePower found** | Tick to include what RemotePower found itself. | ticked |
| **AbuseIPDB's blacklist** | Tick to include AbuseIPDB's blacklist. | ticked |
| **SniffCat's blacklist** | Tick to include SniffCat's blacklist. | ticked |
| **NetAPI's list (no account needed)** | Tick to include [NetAPI's list](#netapis-list). No key. | unticked |
| **Found addresses: score of at least** | The lowest score a found address needs, from 1 to 100. A reported address is included whatever it scored, unless only the honeypot reported it. | 75 |
| **Found addresses: seen within (days)** | How recently a found address must have attacked, from 1 to 365. | 14 |
| **AbuseIPDB: confidence of at least** | From 25 to 100. AbuseIPDB applies its own floor on a free key and may send fewer. | 75 |
| **AbuseIPDB: most addresses** | From 100 to 50,000. AbuseIPDB's free plan sends up to 10,000. | 8,000 |
| **SniffCat: confidence of at least** | From 30 to 100. | 80 |
| **SniffCat: most addresses** | From 10 to 30,000. | 2,000 |
| **NetAPI: most addresses** | From 100 to 50,000. The list has tens of thousands of addresses and Cloudflare's Free, Pro and Business plans hold 10,000 in all your lists. | 5,000 |
| **Update every (hours)** | How often the list is made to match, from 1 to 168. | 6 |
| **Most entries in the list** | The most the list may hold, from 100 to 500,000. | 10,000 |
| **Always include** | One address or network per line, public ones only. A `#` starts a comment. RemotePower keeps the first 1,000 entries and ignores the rest. | empty |

Fill the card in and press **Save** first. **Preview** and **Sync now** use what is saved. **Remove token** deletes the stored token and stops the updates.

### Step 3: Preview, then sync

Press **Preview**. It reads the list from Cloudflare and the sources, and shows what a sync would change. It writes nothing to Cloudflare, and it may download a blacklist, which counts towards that source's four downloads a day.

Read the card, then tick the switch at the top, press **Save**, and press **Sync now**. After that the schedule keeps the list in step.

### Use the list in a rule

RemotePower does not create a rule. In your zone's custom rules add one that uses the list, with the expression `(ip.src in $remotepower_blocklist)` and the action **Block**. Use the name you gave the list. A Free plan allows five custom rules for each zone, so many people add the list to a rule they already have.

### Take over a list that already exists

A list that RemotePower did not create is left alone. The card says `Needs to be taken over`, and **Preview** shows what taking it over would change.

If another tool updates that list, such as a script on a schedule, stop it first. Two tools writing one list undo each other's work. Then press **Sync now**: RemotePower asks, replaces everything in the list with what your sources say, and marks it as managed by RemotePower. From then on the schedule keeps it.

### Ban an address by hand

The Attackers table on the **Attackers** tab of **Security → Threat Intel** has a **Ban** button on every row. It opens a dialog with two separate choices.

| Choice | What it does |
|---|---|
| **At the edge: add it to the Cloudflare list** | Adds the address to your list for the time you pick and runs a sync at once, so the answer says whether it is in. It needs the Edge blocklist switched on, with its token and the account id under **Edge sources**, and only the platform operator can use it. |
| **On hosts: add a firewall rule** | Queues the same firewall rule a block uses (`ufw`, `firewalld` or `iptables`, whichever the host runs) to the hosts you pick under **Which hosts**: **The hosts that saw it** or **Every Linux host**. A host you cannot reach, or that is not a Linux agent, is skipped, and one that refuses is named with its reason. |

The two stop different traffic. A visitor who reaches your sites through Cloudflare arrives from Cloudflare's addresses, so a rule on a host only stops connections that reach it directly, such as SSH, mail or the origin's own address. The edge ban is what stops proxied visitors, so an address seen only at the edge is usually an edge ban.

The protections of a block apply: RemotePower will not ban your own hosts, your allow-list, recent RemotePower logins, your never-block list, Cloudflare's addresses or a private address. A big fleet is done in steps of 20 hosts for up to 25 seconds. The answer says how many were not reached, and pressing **Ban** again carries on and extends the hosts that already have it. A ban lasts 1 hour, 24 hours, 7, 30 or 90 days (**Ban for**), and leaves the list when it ends, without waiting for the next scheduled sync. **Unban** lifts the edge ban and every host block RemotePower made for the address. An address that AbuseIPDB's blacklist or another source also names stays in the list.

### What the Attackers table says about it

| Phrase | What it means |
|---|---|
| `in the edge blocklist` | The last sync put the address in your list. |
| `banned at the edge` | You banned it by hand and the list holds it. |
| `edge ban waiting for the next sync` | You banned it by hand and the list does not hold it yet: the sync was held, or the list has to be taken over first. |

For an address that the list holds, the row does not say `not blocked: seen at the edge only, so there is no host to block it on`, because the edge is where it is blocked. A reason that comes from a host that saw the address is still shown. The marks are for an operator, and show only while the Edge blocklist is on.

### What it will not do

| Guard | What happens |
|---|---|
| A list RemotePower did not create | Left alone until you take it over. |
| Your own addresses | Never added: your hosts, your allow-list, recent RemotePower logins, your never-block list, Cloudflare's own addresses and private addresses. A network that overlaps one of them is left out whole. If the RemotePower server is not one of your hosts, put its address on the allow-list or the never-block list. |
| A range wider than /16 for IPv4 or /32 for IPv6 | Refused when you type it, and left out when a source sends it. |
| A sync that would empty the list or cut it by more than half | Held. The card says why, and **Sync anyway** goes ahead when you mean it. The halving check applies to lists of 200 entries or more. |
| A source that did not answer | The sync uses that source's last copy for up to three days. With no copy, the sync is held. |
| More entries than there is room for | The list is cut at **Most entries in the list**, less what your account's other lists use. The card says how many were left out. |
| Downloads | Each blacklist is downloaded at most four times a day (for AbuseIPDB and SniffCat you can set the number in the **Limits and report message** card on the **Settings** tab of Threat Intel), and its last copy is reused in between. A download the service did not answer (a network failure or an HTTP 5xx error) is not counted, and RemotePower waits ten minutes before it asks that service again. |
| One change at a time | Cloudflare applies a change in the background and takes one at a time. RemotePower waits up to 20 seconds and then looks again every five minutes. |
| A ban by hand | Needs the platform operator for the edge and the **command** permission on each host. The never-block rules apply to both halves. One ban reaches at most 500 hosts. |

### What the card shows

The status under the buttons shows the last sync, or the last preview when it is newer.

| State | What it means |
|---|---|
| `Up to date` | The list matches the sources. |
| `Preview` | What a sync would do. Nothing was written. |
| `Held` | A guard stopped the sync. The line after it says which. |
| `Needs to be taken over` | A list with that name exists and RemotePower did not create it. |
| `Needs setup` | A token or the account id is missing, or the list name is not allowed. |
| `Being applied` | Cloudflare has the change and has not finished it. |
| `Error` | Cloudflare refused or failed. The line after it says what Cloudflare said. |
| `Waiting for the first sync` | The switch is on and nothing has run yet. |

The lines under the state are these:

| Label | What it shows |
|---|---|
| **List** | The list's name, whether RemotePower manages it, and how many entries it holds. |
| **In the list now** | How many entries the list holds in Cloudflare. |
| **Should hold** | How many entries the sources and your settings ask for. |
| **Added** | How many a sync would add, and below, the first 20. |
| **Removed** | How many a sync would remove, and below, the first 20. |
| **Room in the account** | How many entries the list may hold, after the account's other lists. |
| **Left out for lack of room** | Entries cut because the list was full. |
| **Left out as protected** | Entries left out because they are yours or Cloudflare's. |
| **In the list from** | How many entries came from each source. |

Under those, each blacklist shows how many addresses it sent, when, and whether it was downloaded or read from its last copy. For NetAPI the number is how many RemotePower took, at most your limit.

### Troubleshooting the blocklist

| What you see | Why | What to do |
|---|---|---|
| `Add a Cloudflare token that can edit lists.` | No list token is saved. | Create one ([step 1](#step-1-create-a-token-that-can-edit-lists)) and paste it. |
| `Add the Cloudflare account id under Edge sources.` | The account id is empty. | Enter it on the Edge sources card. |
| `The list name may use lower-case letters, digits and underscores.` | The name has a capital, a space or another character. | Use only lower-case letters, digits and underscores. |
| `A list with this name exists and is not an IP list.` | The name belongs to a list of another kind. | Choose another name. |
| `A list with this name exists and RemotePower did not create it.` | You pointed RemotePower at a list that is already there. | See [Take over a list that already exists](#take-over-a-list-that-already-exists). |
| `The list would shrink by more than half.` | The sources now say far less than the list holds. A key may have lapsed, or a threshold changed. | Check the sources. Press **Sync anyway** if the smaller list is right. |
| `Nothing would be left in the list.` | The sources would leave the list empty. | Check the sources. Press **Sync anyway** to empty it on purpose. |
| `No source is switched on, so nothing would be left in the list.` | No blacklist is ticked, **Always include** is empty, no ban by hand is running and **Addresses RemotePower found** has nothing to offer, while the list still holds entries. The sentence says "switched on" even when **Addresses RemotePower found** is ticked. | Tick a blacklist, or press **Sync anyway** to empty the list. |
| `A source did not answer and has no recent copy.` | A blacklist could not be downloaded, and there is no copy under three days old. The line under it names the source and says why. | Fix the key, wait out a daily limit, or untick the source. |
| `NetAPI's answer was not a list of addresses` or `NetAPI's answer could not be read whole` | The download gave an error page or a challenge page, or it was cut off. | RemotePower keeps using its last copy for up to three days and asks again later. Before the first good download there is no copy, so the sync is held: untick the source, or wait. Untick it too if it goes on. |
| `The token cannot edit lists:` followed by Cloudflare's sentence | Cloudflare refused the token. | Check **Account → Account Filter Lists → Edit** and the token's account and address limits. |
| `Cloudflare's list limit is reached. Delete a list you no longer use, or give the name of an existing list.` | The account cannot hold another list. | Delete a list you do not use, or enter the name of one you have. |
| `Cloudflare is still working on the last change.` or `Cloudflare is still applying the change.` | Cloudflare applies a change in the background. | Nothing. RemotePower looks again in five minutes. |
| `Cloudflare did not finish the change in an hour.` or `Cloudflare could not apply the change.` | Cloudflare gave up on the change. | Press **Sync now** to try again. |
| `Cloudflare did not answer.` | The request failed without a reason from Cloudflare. | Press **Sync now** again later. |
| **Left out for lack of room** is not 0 | The list is at its ceiling, and other lists use part of the account's items. | Raise **Most entries in the list**, or free items in other lists. |

## Turn it off

- **Stop reading.** Untick the switch at the top of the card and press **Save**.
  Nothing else changes, and the feeds show as `Off`. To stop one feed, untick
  **Firewall events** or **Honeypot Worker log**.
- **Revoke the access.** Delete the token in Cloudflare. That is the step that
  ends it.
- **Remove the stored copy.** Press **Remove token** on the Edge sources card. An
  administrator can also send `{"clear_edge_token": true}` to
  `POST /api/ip-intel/settings`.
- **Stop the blocklist.** Untick **Keep a Cloudflare IP list up to date** and press
  **Save**. The list in Cloudflare stays as it is. Take it out of your rules and
  delete it in Cloudflare if you want it gone.
- **Remove the list token.** Press **Remove token** on the Edge blocklist card,
  then delete the token in Cloudflare.
