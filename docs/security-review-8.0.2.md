# Security review — v8.0.2

8.0.2 adds a lot to pages that already existed: enrolment tokens for many hosts, password rules, Windows and macOS software lists, the Windows build, shares, TPM,
registry checks, persistence and event log rules, a Linux host's refresh of its package lists and its list of what its agent can see, a CVE scan that says what it checked, and
per-host kernel findings. This review asked two questions. The first was what each of those can be made to do that it should not. The second was where a rule the code
already had, and applied in most places, was missed in one or two. Six reviewers each took one area (the API surface, the pages, Threat Intel, the agents, the vulnerability
pages and the stores) and ran every claim against a seeded copy of the product, never against an installation anyone uses. Their reproductions were then run again on the
final tree, and that second run found nine more things the first had not reached.

Most of what it found is **not new in this release. It is in 8.0.0**, which is the version in production, and in most cases in 7.5.0 too. Each finding was run against the
8.0.0 code, and the ones that only exist in code new in this release are marked below. That is why the Security section of the release notes is long, and why
[v8.0.2.md](v8.0.2.md) says what to do after you update.

It found **fourteen High issues, twenty-three Medium issues and twelve Low issues in the first run, and seven Medium and two Low issues more in the second. Every one of
them is fixed.** Nothing rated Medium or higher is open. The tests written for this review fail on the code without its fix. The list of things that are not attacks and stay as
they are is at the end.

## What changed that a reviewer should look at

| Where | What | Who may use it |
|---|---|---|
| `POST /api/users/passwd`, SCIM, single sign-on, LDAP | ask for a fresh sign-in | a person; an API key answers 403 |
| `POST /api/totp/setup`, `POST /api/totp/confirm`, `POST /api/webauthn/register/begin` | ask for a fresh sign-in | a person; an API key answers 403 |
| `POST /api/apikeys`, `PATCH /api/apikeys/<id>`, `POST /api/apikeys/<id>/rotate` | ask for a fresh sign-in when the key has, or is given, the `admin` role | a person; an API key makes and rotates keys of the other roles |
| `POST /api/login`, `POST /api/auth/step-up` | take each one-time code once | everyone with an authenticator |
| `POST /api/kmip/export`, `/import`, `/reset`, `/clients`, `/clients/<id>/reissue`, `GET /api/kmip/install`, `DELETE /api/kmip/keys/<id>`, `DELETE /api/kmip/log` | ask for a fresh sign-in | a person; an API key answers 403 |
| `POST /api/tenants/<id>/users`, `POST /api/security/rotate-export-key` | ask for a fresh sign-in | the platform operator; an API key answers 403 |
| `/api/scim/v2/*` | a wrong token costs the address: 20 in five minutes and every request from it is answered 429 until the window is over; a token you type has 24 characters | the identity provider |
| `POST /api/webauthn/register/complete`, `POST /api/webauthn/login/complete` | the key has to have verified the person (a PIN or a biometric); one registered before 8.0.2 that never did signs in on presence until it does once | everyone with a passkey |
| `POST /api/logs` | a host keeps 512 units and 16 MiB of lines; the answer may carry `dropped_units` and `trimmed_lines` | a host's agent |
| the helpdesk mailbox | a message that names a ticket joins it only from an address that is on it; a ticket keeps 1,000 messages and the attachment folder 2 GB | whoever can mail the mailbox |
| `POST /api/my/notify-prefs`, `POST /api/push/subscribe` | refuse the server itself, link-local and metadata addresses (and private ones for a tenant's account), and an address that is not one plain e-mail address | every signed-in account |
| `POST /api/enrollment-tokens` | `max_uses` | an administrator |
| `POST /api/devices/<id>/refresh-package-lists` | queues a refresh of the package lists on a Linux host | a role with the command permission, for hosts it may see |
| `GET /api/ip-intel` and its clear and ban routes | the operator's view needs the whole fleet in scope | the platform operator without a host scope |
| `GET /api/export` | every store is masked, three are left out | an administrator; with tenants, the platform operator |
| `signin_sources.json` | a store of where people signed in from | none: it is read by Threat Intel only |

## How it was done

- **Six reviewers, one area each, then fixers.** Each reviewer wrote a reproduction for every finding (a script that drives the real handlers on a scratch data directory
  and prints a verdict) and a fix hint. Each fixer worked from the reproduction, wrote the test, and watched the test fail on the old code.
- **The reproductions were run again on the final tree**, and on the 8.0.0 tree for the comparison. Where a script could not run on 8.0.0 because the feature it exercises
  is new, the finding is new in 8.0.2. Where a script answered "not reproduced" on the final tree and reproduced on 8.0.0, it is closed.
- **Lists made by script, with the ratio printed.** The rule most often missed was one the code already had: every writer of a store that several requests write takes the
  store's lock. The writers of the session store were 9 locked and 3 not, of the command queue 27 and 3, of the settings document 81 and 1, and one more of the backup state
  that held its path in a variable. `tests/test_v802_store_write_locks.py` lists them by syntax tree for the four stores and fails when a writer is added without the lock.
- **A marker in every place that holds a secret.** Markers were put where the product keeps a credential (an SSH password, a private key, a community, a login, three
  tokens, a pre-shared key, an audit key, a destination address, a header value), and the export, the delivery log, the audit trail, the settings versions and
  the failed-delivery queue were read for them. Seven of seven markers of the first matrix were in the export of 8.0.0, and none is in it now.
- **Controls.** Each reproduction has a control that fails when it measures nothing: the same request as a caller who is allowed, the same text without the forged part, the
  store before the damage. A fix that makes a control fail is a fix that closed the wrong thing.

## What was found

| Area | Findings (high / medium / low) | Closed |
|---|---|---|
| API surface | 2 / 0 / 0 | the password reset and the scope of a key (below) |
| Pages | 1 / 2 / 3 | Threat Intel evidence across tenants and the operator's settings, a failing destination's alert, hidden characters |
| Threat Intel | 5 / 4 / 1 | the sensor reads, sign-in sources, tenants, report shares, the edge list, capability links |
| Agents | 1 / 4 / 1 | the nginx error log; the rest are in code new in this release |
| Vulnerability pages | 1 / 7 / 4 | accepted risks, scans, totals, campaigns, costs, a false clear, a host that came back |
| Stores | 4 / 6 / 3 | the export, the master key, sessions, queues, the purge, the shapes |
| The second run | 0 / 7 / 2 | the never-block rules (the mapped spelling, the ban route, the reason a tenant reads), sign-in sources, a scoped key on the Threat Intel page, the delivery log, a pre-shared key, an advisory with no name |

### High

- **An API key could set an administrator's password, and could lift its own scope.** A key cannot sign in again, so a route that asks for a fresh sign-in has to refuse
  it, and `POST /api/users/passwd` did not ask: a key with the administrator role set the password of another administrator and signed in as them. A key with a host scope
  could mint an administrator key with no scope and read what the first was kept from. The password route, SCIM, single sign-on and LDAP ask for a fresh sign-in now, and a scoped
  key creates keys, roles and accounts inside its scope only. In 8.0.0.
- **The export carried credentials of every kind.** The SSH passwords and private keys of agentless hosts, SNMP communities, RouterOS and OPNsense logins and the keys that sign
  the audit trail were in the file the guides call safe to share. With the audit keys one can rewrite an entry, re-chain the log, and the server's verifier says the log is
  whole. The settings history, each version with every credential in it, and the whole failed-delivery queue were in it too. Every store is masked and three are left out.
  In 8.0.0.
- **A revoked session came back.** A request that had read the session store before a revocation saved its copy back when it stamped its own last-seen time. In 8.0.0.
- **A request could name the address the sensor reports.** nginx writes the decoded request path before its own client field, so a request holding `, client: <address>,`
  made the sensor credit and report the address of someone else; a request body could write a whole transaction into ModSecurity's audit log. The agent takes the address
  only from a line that names its client once, whole and before the cut nginx makes at 2,047 bytes, and reads an audit record to its own end. In 8.0.0.
- **A page of another site could get a visitor reported.** One bait hit of the honeypot is a decision that reports the visitor, and a page the visitor was sent to could
  make their browser hit it. The Worker records how the request was made (the Fetch Metadata words a browser sends) and a hit that a page caused is not a decision. In 8.0.0.
- **With tenants, a tenant read the evidence another tenant's hosts collected.** The ledger of an address was one for the installation, returned whole. Each host's part is
  kept, and a caller is given the parts of the hosts they see. A tenant's host can no longer put an address in the operator's Cloudflare list. In 8.0.0.
- **The accepted risks of every organisation were listed to any signed-in user.** Each organisation keeps its own records now. In 8.0.0.

### Medium

- **Sealing at rest covered one field of seven.** With `RP_CONFIG_KEY` set, the addresses and header values of destinations and the SIEM, audit-forward, OTLP and health-check
  addresses were in plain text, and every settings version kept the document unsealed. One list of those fields serves the sealing and the exports. In 8.0.0.
- **Three queues and the settings lost writes.** The command queue by four writers, the settings document by a host's heartbeat, the backup state by one more. In 8.0.0.
- **Threat Intel could be made to leak or to be wrong.** Sign-ins by passkey, SAML and OIDC did not protect their address, the protection of a password sign-in was read from the
  500 lines of the audit log that Threat Intel fills itself, the IPv4-mapped spelling of a protected address was not protected, a tenant read which addresses are protected,
  a tenant administrator read the operator's settings, one host could spend the day's reports on invented addresses, and one request with a superscript digit stopped the
  sensor of a host. In 8.0.0.
- **A scoped key or role passed as the platform operator on the Threat Intel page.** It cleared the whole table and read every host's Request log. In 8.0.0.
- **The vulnerability pages crossed tenants and could be made expensive.** Scans and counts across tenants, campaigns used up by one tenant, the SBOM at 18 seconds of CPU, a
  scan that took memory and requests from one host's list, a scan that checked nothing and announced the findings cleared, bursts that started several scans. In 8.0.0.
- **A host could write unlimited documents into the data directory.** Infrastructure-as-code answers, under names the host picked, inside the heartbeat's lock. In 8.0.0.
- **A deleted host left data behind**, and three routes served it to another tenant's administrator who held the id. In 8.0.0.
- **A destination that answers every delivery with a redirect was never marked as failing**, and one destination's recovery closed another's alert. New in the 8.0.1 pre-release.
- **Windows and macOS: secret redaction in cubic time, a walk of application folders with no budget, startup folders followed through links.** In code new in 8.0.2.
- **Delivery log and pre-shared key.** The delivery log kept the whole address of every delivery and went into the export; a WireGuard client's pre-shared key and the sealed KMIP keys
  were not masked. In 8.0.0.

### Low

- A path segment that is a capability link reached the page and, with examples on, a public report. A settings document sealed by another installation was stored as ciphertext. The
  ban route answered "on the never-block list" before it asked for the permission. Wrong-typed values in fields the shape registry did not list answered 500. The Detections
  sweep forgot every finding when the host store could not be read. Names and notes could hold characters that reorder text. An advisory with no name read as nothing found. The
  software list cut at 5,000 rows said nothing. In 8.0.0 except the last two.

## The last read

A last read was made by three people who had not written what they read: one on the commands and the agents, one on authorization and tenants, one on what the code does with
hostile or very large input. They read the batch of the release's nineteen last commits and ran what they claimed before it was fixed. It was 29 findings: 9 Medium, 1 Low to
Medium and 19 Low (four pairs name one problem twice). All of them are fixed. Four of them are older than this release and are in the Security section of [v8.0.2.md](v8.0.2.md):
a tenant administrator and the operator's blueprints, a caller with no credentials and the host ids, the missing ceiling on open enrolment tokens, and the bare `winget`. The rest are
in features that are new in 8.0.2 (approving new hosts, the Agent console, the browser extension list, the cleaners of what a host reports, the PDF, the pinned counts on Home).
The authorization matrix and the two cross-tenant matrices were run again on the final tree.

A second read, by one more person, took the two newest features: the installer file (the agent's download and the routes) and the browser extension list (the three agents' reader and
the server's cleaner). It found 16 more, 3 of them Medium and 13 Low, and ran each against the code before it was fixed. All are fixed except the ones named in the next
sections, which are how a system works and not something to change. The Medium ones: a server that sent a byte now and then held the agent's heartbeat for as long as the 30 minute
cap (a download needs 8 KB a second after its first minute now); the approver and the audit line of an installer file did not say where the code comes from (the host and the start of
the SHA-256 are in them now); and one account could use the whole list of a host and push the risky extensions of the others out (each account has its share). The Low ones are in the
installer file (a redirect to an IP literal or another port, an address spelled as hex, a folder the agent left behind, a log read whole), the job store (read, added to and saved
without its lock, and written back by two polls), the host ids (`install`, `reboot` and the routes like them looked at an id before they asked for a sign-in), and the extension
reader (a file with a second name, a manifest with a comment, a profile past the twentieth, a file of 8 MB parsed whole, a mount that does not answer, a list of permissions of millions
of items, and the fleet view worked out again on every call). The two matrices and the handler listing were run again on the final tree.

## The penetration test

The last test drove the product as someone who holds an administrator's session and not their password, which is the person the fresh sign-in (the step-up) exists to stop. It ran
against a seeded copy of the product, behind the nginx files that ship with it, on one machine. Nothing else was touched. It found two High issues, twelve Medium and nine Low so far. All
are fixed, and each has a test that fails on the code without the fix.

The places that make a credential are found by reading the source, and a test holds the list. A handler that draws 16 or more random bytes, or calls a function that does, either asks for
the fresh sign-in or is on a short list with the reason it does not: a sign-in, an enrolment token, an address that only takes events in, a ping, a proof the owner places, a key for
another system. A new handler of that kind fails the test until its author says which it is. The sign-in factors, the API keys, and the passwords and roles of accounts have lists of
their own, held the same way.

### High

- **A stolen administrator session could make itself the second factor, and then an administrator.** The step-up asks for the account's password or a code of its authenticator.
  Enrolling an authenticator asked for neither, and a code of the account's own authenticator counts as the proof. So a session alone could give itself an authenticator, pass the
  step-up with it, and create an administrator account with a password it chose. The same enrolment replaced the owner's authenticator, which locked the owner out, and handed
  the caller ten new recovery codes. Setting up an authenticator, and confirming it, ask for a fresh sign-in now, and an API key answers 403. In 8.0.0.
- **A passkey could be added with a session alone.** A passkey signs in without the password, so one added by a session outlives that session, the password change and the sign-out.
  Starting a passkey registration asks for a fresh sign-in now. In 8.0.0.

### Medium

- **An administrator API key could be made without the fresh sign-in, by three routes.** Creating an administrator account asks for it. Creating a key with the same power did not,
  and a key lasts for ever by default. The first fix closed the route that creates a key and left two: editing a read-only key to the administrator role, and rotating an administrator
  key, whose answer carries the secret of the new one. All three ask now. An API key cannot answer, so it makes, edits and rotates keys of the other roles, and no administrator key.
  In 8.0.0.

- **A read-only account could make the server call a service on the server itself.** Every signed-in account can set a personal webhook, and a browser push address. The personal
  webhook was delivered by the code that delivers the destinations an administrator configures, and those may point at a sidecar on the server (`webhook_allow_loopback` is on by default)
  or at a chat server on the LAN. So a viewer could make the server post each alert it may see to a path of its choosing on any local service (a container or monitoring API, an
  actuator endpoint) and to any private address, and the account of a tenant could do that to the platform's own network. The push address was open to private addresses in the same
  way. A personal address is never the server itself or a link-local or cloud metadata address now, and the account of a tenant may not point it at a private network either. The address
  is checked when it is saved, when it is delivered (so one saved before the rule is not called) and at the connection, which catches a name that changes where it points. The
  destinations an administrator configures are unchanged. In 8.0.0.

- **A stolen administrator session could take every key out of the KMIP server, or destroy them.** The key server holds the encryption keys of storage appliances. Nothing on it asked
  for a fresh sign-in, although everything that guards a sign-in or a restore elsewhere does. With a session and no password a caller could download the recovery bundle (every key and the
  master key, under a passphrase of its own), issue a client certificate and its key, read the secret that opens the sidecar's routes, destroy a key (which cannot be undone), put a bundle of its
  own back, reset the server or empty its activity log. Each of those asks for the step-up now, on the page as well, and an API key cannot do them. Showing the lists, revoking a client
  and clearing the rows of keys that are already destroyed ask nothing: they give nothing out or only take access away. In 8.0.0.

- **Any signed-in account could keep the server busy for minutes with a pattern in the log search.** The search takes a regular expression, and every account may use it, a role with no
  permissions included. The pattern went straight to Python's engine, which cannot be interrupted: twenty characters (a few wildcards in a row, or a group that repeats itself) took 98
  seconds on the 36 lines of the test instance, and longer ones until the application server ended the worker after two minutes, with every other request that worker was serving.
  The check the log rules have for nested repetition does not catch these. The log export and the log search of the AI assistant take a pattern the same way. A pattern of plain
  characters runs as before. Any other runs in a child process with a limit on its processor time, its memory and the clock, and a pattern that does not finish is answered with a
  request to write a simpler one. A search reads up to 200,000 lines. In 8.0.0.

- **A list in a query could be as long as the request.** The `in` condition of a query asks every value of its list about every row, and the list had no limit: 200,000 values in a
  request of 1.8 MB took 150 seconds on the 3,615 package rows of the test instance, for any signed-in account, and the cost grows with the fleet. A list takes 200 values now, all
  the lists of one query 500, and a text 512 characters. A query over a limit is refused, and so is a saved query. In 8.0.0.

- **A pattern an administrator saves could keep the server busy for minutes, and a tenant administrator could do it to the other tenants.** The log rules, the ignore patterns of the
  log buffer, the regular expression of a monitor and of a step of an HTTP flow, the rules that sort a host by its name when it enrols, the trap rules and the file check run in the
  server, in the process that answers requests, on text that someone else chooses: the lines a host sends, the page a monitored site returns (up to 512 KB), the name a host enrols
  with, the value a trap carries. The engine cannot be interrupted, so `(a|aa)+$` or `.*.*.*x` holds a worker until the application server ends it, with the requests that worker was
  serving. Only the log rules were checked, and for one shape. The rule for one host was checked for that shape too, and was then left out of the list without a message when it failed,
  so it looked saved; an alternation or a row of wildcards was saved and run. A tenant administrator may save a rule for a host of her own, and a host she runs chooses its lines, so one
  tenant could keep the server from answering the others. One check runs now at every place that saves such a pattern. It reads the structure of the pattern and refuses a repeat
  inside a repeat whose parts can split a text two ways, and three wildcards in a row that share characters. Then it runs the pattern once over crafted text in a child process with a
  limit on its processor time, which finds an alternation that fits a text two ways. A pattern that fails is refused with the reason, and a rule for one host is refused instead of
  dropped. A pattern saved earlier is checked for its structure when it runs and is left out when it fails: save it again to see why. A page that a monitor fetches is searched in a
  child process with a time limit. In 8.0.0.

- **A single sign-in belonged to no browser, and its start was open to everyone with no limit.** The OIDC `state` and the id of the SAML request were kept only in the server's store, so the
  response of any browser that presented one was taken. A person who can sign in at the identity provider could start a flow, stop before the last step, and have an administrator open
  the callback link: the administrator was signed in as that person and went on to work in that person's account (a login CSRF, RFC 6749 section 10.12). The test did exactly that, from
  a second address with a second browser. The start now sets a cookie that only that browser keeps, the stored request keeps its hash, and the response has to bring the cookie back; the
  one for SAML is `SameSite=None; Secure`, because the provider's response is a POST from another site, so over plain http, where a browser would not keep it, nothing is tied. Both
  start routes are public and each call kept a record for ten minutes: 300 calls kept 300 records, and each call rewrote the whole store, so a flood slowed every sign-in. A start has the
  limit of 30 a minute from one address that the response already had, and the store holds at most 1,000 unfinished sign-ins whatever the number of addresses (the oldest go first). In 8.0.0.

- **A host with a token could make the log buffer grow without limit, and slow every other host's logs.** The buffer keeps six hours of lines for every unit of every host, and a host sends the
  lines of the units its rules name. A host could send 20,000 new unit names in one request of 590 KB; each was kept for ever as an empty list so that the host shows as quiet, and the store grew
  by 6 MB a request. Five requests made a 29 MB buffer, and every log submission, every search and every read of a host's logs reads and writes it. A host of a tenant could do this to the
  platform. A host keeps at most 512 units and 16 MiB of lines now (a host with 12 units of 300 lines holds 0.4 MiB): a unit name past the limit is left out and the answer says how many,
  the oldest lines go first when the text is over the limit, a unit that holds nothing and that the host no longer names disappears, and the six hours apply to every unit and not only to the
  ones a submission names. The heartbeat was sent 372 shapes of a very long list or a very wide map (one field at a time, for each of the 93 fields
  it reads): none grew the store by more than 90 KB or took more than 0.6 seconds. The package list (100,000 entries), the threat events (50,000) and the report route (20,000 rules)
  were cut at their caps. In 8.0.0.

- **Anyone who could write to the helpdesk mailbox could write into any ticket, and fill the disk.** A message whose subject holds `#RP<number>` was added to that ticket whoever sent it. The
  number is in every mail the ticket sent and it is a counter (the first ticket of a new install is `#RP900001`), so a stranger could add messages, each with up to ten attachments of 15 MB, to
  a ticket an operator was working in, move a ticket that waited for the customer to *Pending internal*, and go on: a ticket kept every message and the attachment folder had no total. A message
  that names a ticket joins it now when it comes from the requester, from an address that has already written to the ticket, or from the address of an account of the product; from anyone else
  it opens a ticket of its own that says which number it named. A ticket keeps 1,000 messages, and the attachment folder takes 2 GB: past that an attachment is left out and the message says so.
  The mailbox is optional and polled every five minutes, 200 messages at a time. A sender address in a mail can be forged by whoever can forge mail to your server; your mail server's own
  checks (SPF, DKIM, DMARC) are what stop that. In 8.0.0.

- **A name typed at the sign-in page could write a record of its own into the syslog copy of the audit log.** The forward to a syslog collector wrote `actor=… action=… ip=… detail=…` with the
  values as they were. The actor of a failed sign-in is the name that was typed, and the audit log kept a line break inside it. The test sent `mallory`, a line break and a complete
  forged record (`actor=admin action=user_delete`) from an address with no account: the collector received two records, and the second looked as if the server had written it. A space in the
  name did the same inside one line: a second `action=` and `ip=` in front of the real ones. The same went for a note that a host or an account with less power than the audited one had
  written into a detail. The audit entry is one line now (a control character becomes a space), the forward puts one value after each key, and the detail, which is free text and comes last,
  keeps its words. The metrics page escaped the backslash, the quote and the line feed in a label as the format asks, and let a carriage return and other control characters through; they
  become a space. The calendar and schedule feeds turned a line feed into the escaped `\n` and left a carriage return, which a reader that splits on it takes for a line break, so a title
  that held one could start an event of its own in the feed people subscribe to; they escape it the same way now. The mail and chat builders were driven with the same text and held. In 8.0.0.

- **The token that lets an identity provider set roles could be guessed, and could be as short as the administrator typed it.** The SCIM routes have no session: the provider sends a bearer
  token, and the token can put any account in the administrator group. An administrator may type the token, and any text was taken (`abc` was). Wrong tokens had no cost: 120 from one
  address were all answered with 401 and the right token worked after them, so a short token could be guessed from anywhere the route is reachable. A token you type has to be 24
  characters now (the one the server makes has 43), and an address that has sent 20 wrong tokens in five minutes is answered 429 for every request, the right token included, until the
  five minutes are over. A token typed before 8.0.2 that is shorter keeps working, with the limit slowing the guessing: replace it. In 8.0.0.

- **A stolen security key signed in as its owner, with no PIN or fingerprint.** A passkey signs in without the password, and the sign-in takes it as the second factor too, so a passkey
  satisfies a rule that requires MFA. The sign-in asked the browser to verify the person (`userVerification: preferred`) and never checked the answer: a client that is not ours asks the key
  for presence alone, and the server accepted it. The test did that against the real library with a software authenticator. A passkey has to verify the person when it is registered now, and
  one that has answered with verification has to every time after. A passkey registered before 8.0.2 that never verified a person still signs in on presence until it does once (a key that
  cannot verify would otherwise lock its owner out, and the password step asks for this very assertion); remove it and add it again to close that at once. In 8.0.0.

### Low

- **A one-time code worked for 90 seconds, and more than once.** A code that was read over a shoulder or kept in a log could be used again by anyone until its window closed. The
  sign-in and the step-up take a code once now, as RFC 6238 asks: the last step an account used is kept, and the same code or an earlier one is refused. The code that confirms an
  enrolment is spent too. In 8.0.0.

- **An e-mail address typed by an account could be more than one address.** Every signed-in account sets its own address for personal notifications. The mail code took line breaks out of every
  value that reaches a header or a command, and the test sent seven shapes of header and command injection to a recording mail server without one getting through. An address such as
  `a@example.com>, <b@example.com` is one line, though, and went into the recipient command and the `To` header as typed, so a server that reads more than one address there would
  have delivered the alert to the second. An address that is not one plain address is refused when it is saved and is left out when a message is sent. In 8.0.0.

- **The mail and directory tests connected to a link-local or cloud-metadata address.** Only the platform operator may press them, but a stolen operator session could aim the server at the
  metadata service of the cloud it runs in: a refused connection, a banner or a time-out says what is there. The directory URL was refused where it is saved and not in its test, which takes
  the URL from the request; the SMTP host, the IMAP host of the helpdesk mailbox, of the DMARC mailbox and of the mail-flow monitor were not refused anywhere. All of them are refused now, where
  they are saved and where a test takes them, and a name that resolves to such an address is refused too. Loopback and private addresses stay allowed: a mail server on this host or on the
  LAN is the normal setup. In 8.0.0.

- **A token from the identity provider could break the sign-in, or make an account with a name that no account may have.** A token whose payload was a list or a string, or whose `sub` was a
  number, answered 500 (the second after the account and the session were made). `exp`, `iss` and `aud` were checked only when the token carried them, and OIDC Core makes all three
  required: a token that left them out was taken, and so was an `exp` of null or of infinity. The name came out of the token as it was: a line break, `../../etc/passwd` and an HTML tag each
  became an account name. The payload has to be an object; `exp`, `iss` and `aud` have to be there and right; a claim that is not text is no name; and a new account has to have a name of
  letters, digits and `. _ @ + -` of 64 characters at most (an account that exists keeps signing in under its name). The authorization endpoint of the provider's discovery document went into a
  Location header as it was, so a line break in it started a header of its own, and a document that is a list answered 500; the endpoint has to be a plain http(s) URL on one line. In 8.0.0.

- **A pattern longer than its field was cut, and the cut text was saved.** The fields that take a pattern keep 128, 200 or 256 characters, and a longer one was cut to that and then checked and
  saved, so what ran was a different pattern from what was typed (an alternation lost its last words, an anchor went). A pattern over the limit is refused at all ten places, and nothing is cut.
  In 8.0.0.

- **A body of the wrong shape answered 500 on the SCIM routes, and a user name that was not text made an account.** `emails` as a list of strings, and `Operations` as a list of strings
  (on a user and on a group), answered 500. A `userName` of `12345` or of `null` made an account called `12345` or `None`. A list that holds something that is not an object is read
  without it now, and a name that is not text is refused with 400. A role sent in a User resource still changes nothing: only a Group call sets a role. In 8.0.0.

- **A count that did not grow was refused but not recorded.** The sign count of a passkey is the sign of a cloned key. The library refuses a count that did not grow before the check
  of the product could, so the audit entry for it was never written. It is written now, with one for a passkey that answered without the verification it had given before. In 8.0.0.

- **Two operator actions that make no credential asked for no fresh sign-in.** Moving an account into another tenant keeps its role, so an administrator account moved into a tenant is an
  administrator of that tenant's hosts, which a stolen operator session with no password could use on an administrator account it controls (creating an administrator asks, and this did
  not). Rotating the export-signing key makes every earlier signature, and the one-click links in mails already sent, stop verifying, which is also what a person who altered an export
  would want. Both ask for the fresh sign-in now, and an API key answers 403. In 8.0.0.

- **Three patterns were written with a doubled backslash, so they matched a backslash and a letter and not a class.** `\\d{1,7}` in a raw string is a backslash and up to seven letters d. The
  route that sends a signal to a process on a host refused every request as "invalid pid", and the two places that read the number of a parent ticket from `#RP-12` stripped nothing, so
  only a bare number found its parent. Nothing was let through that should not have been; a check that never matches is one that was never tested with a good value. A test reads the
  pattern of every regular-expression call in the product (1,353 of them) and fails on that shape, and the two behaviours are driven. In 8.0.0.

## Open

Nothing that is an attack. The remainders are in the next sections.

## Known and unchanged

- **The destinations an administrator configures may be the server itself or a private address.** Webhooks, the SIEM, OTLP and audit forwarding, GitOps, the integrations, the
  single sign-on discovery and the scan-target check are there to reach the LAN, and a webhook may be a sidecar on this host (`webhook_allow_loopback`, on by default). The lab put 45
  spellings of an address (decimal, hex, octal and short forms, IPv4-mapped IPv6, user name and backslash tricks, a redirect to a metadata address, and the `file`, `gopher`, `ftp` and
  `dict` schemes) to each of them behind a listener on every address. No request reached a metadata or link-local address and no redirect was followed; GitOps and the scan-target check
  open a connection to such an address at most, and close it before they send anything. The mail, mailbox and directory tests speak SMTP, IMAP and LDAP to the address typed, only the platform
  operator may press them, and none of the three takes a link-local or cloud-metadata address. Advice: with tenants, turn `webhook_allow_loopback` off, and give the
  server's user an outbound filter for what it should not reach.
- **A pattern that passes the check can still take time that grows with the text.** The check refuses the shapes that grow without bound: exponential time, or a power of three or more.
  A pattern with one wildcard, such as `<title>.*</title>`, still costs about the square of the text in the worst case, 0.9 seconds on a page of 112 KB that is nothing but `<title>`. A
  log line is cut at 1,024 characters, where that worst case is a few milliseconds, and a page that a monitor fetches is searched in a child process with a time limit. Advice: none.
- **What the OIDC sign-in checks, and what it does not.** The token comes from the provider's token endpoint over a request that only your client secret can make, and its signature is not
  checked: the specification allows that for the authorization-code flow, and the implicit flow is not supported. The server checks the state (random, kept for ten minutes, used once, tied
  to the browser), the nonce, and the `exp`, `iss` and `aud` claims, which have to be there. The `azp` claim and the issuer named in the discovery document are not compared. A name longer than 64
  characters is cut to 64 for the account, so two people whose names share their first 64 characters would share an account. Advice: names of at most 64 characters, as the provider allows.
- **With `saml_allow_unsolicited` on, the server keeps nothing that stops a response being shown twice.** A response that the provider starts has no request id of ours to spend, and the code
  around the library keeps no list of the ids of assertions it has taken, so the library's own window of validity is the only limit. That was read in the code and not driven: the xmlsec1
  binary that the library needs is not on the test machine, so the library's checks of signature, audience and window were not run either. What was run is the library's parse step on
  hostile XML (pysaml2 7.5.5): a document type with an internal, external or parameter entity, and a billion-laughs document, are refused before anything is read; a comment inside the
  name is joined to the text around it and does not cut it short; a document nested 20,000 deep raises an error that the route turns into a 400. Advice: leave it off; it is off by default.
- **The SCIM token acts for the whole list of accounts.** A Group call sets the role of any account by its name, the local ones and those of tenants included, and `DELETE` or
  `active: false` switches any account off but the last enabled administrator. The check that keeps the last administrator counts an administrator of a tenant as one, as the user routes
  do, so a provider that is told to demote the others can leave an installation with no platform administrator. That is what the token is for, and a User resource cannot carry a role.
  Advice: keep the token in the provider and nowhere else, replace it when the people who could read it change, and keep one local platform administrator that your provider does not
  list.
- **The first step of a passkey sign-in tells an outsider which names hold a passkey.** The answer lists the credential ids of the account (the browser needs them to find the key), and a name
  with none, or that does not exist, gets an empty list. The list gives no way to sign in, and the second step refuses every other way of answering (another site, another key, a spent
  or foreign challenge, a count that did not grow; all driven). Advice: none; the step is limited to 20 a minute from one address.
- **The addresses of the sign-in flows are made from the Host header of the request.** The OpenID Connect callback and the SAML service address and entity id (unless you set
  `saml_sp_entity_id`) are built from the host name the request came in on. A provider checks the callback against the addresses you registered, so a request with a forged name
  cannot finish a flow, and the mail links that carry a secret are built from the address you configured and never from the request. Advice: use the shipped nginx files with a
  `server_name` of your own, and set `saml_sp_entity_id`.
- **Some pages print a number or a name from a fixed list as it is stored, and rely on whoever writes it to have checked it.** A browser sweep put a marker that breaks out of an attribute and
  of text, and runs a handler if the page lets it, into the text-looking strings of every store of the demo data (12,020 markers in 118 stores), then drove 85 pages, the settings panes, 30 host
  drawers with every tab, 400 clicks and every page tab and list: nothing ran and no marker became markup, and the control that the scan sees one when it is there was seen. A second run
  also put markers into the names of fixed lists and into every number (209,557 markers): 119 ran, on 76 fields, all of them a number or a name from a list that the page prints without
  escaping, the maintenance window's event names and the custom check's target kind among them. For each the writer was read: the window's events are checked against the list of events at
  save, the target kind against four words, a threshold, a duration, a percentage of inodes and the age of an account are integers or floats at ingest, and the interface counters the demo data holds
  are not what the agent sends (it sends the change since the last poll). So no value that a host or an account can send reaches those places as text. The sweep does not prove it for the 32
  stores that no page showed (the monitor and metrics history, the calendar, time entries, invoices, quotes, the persistence list of a Windows host, ...), and the sweep ran without the content
  security policy that nginx adds, so the markers that ran would not have run behind it. Advice: none; a new page that prints a field that a person or a host can write should escape it.
- **Ten wrong passwords lock an account for a while, so someone who knows a name can keep its owner out.** The lock grows from ten seconds to two hours as it repeats, it is the same for a
  name that does not exist (so it says nothing about which names do), and it is what stops a second factor being guessed past the lockout. Advice: an IP allow-list, or single sign-on, for
  the accounts that matter; `remotepower-passwd` on the server resets a password.
- **A person who signs in through the identity provider is the local account of the same name.** The provider decides who a name belongs to. A name that the provider gives to someone else, or
  gives out again after a person leaves, reaches the local account, its role and its history. Advice: use names the provider never reuses, and turn on `sso_only` once the accounts that
  should sign in through the provider do.
- **An account that signs in only through an identity provider or a directory has nothing of its own to confirm.** Its password is a placeholder that nothing matches, so the step-up
  cannot ask for it, and the first authenticator such an account enrols is not asked for either (a role that must enrol one would otherwise be locked out of everything). A stolen session
  of that account can enrol an authenticator and use it. From then on the account holds a credential and every step-up asks for it. Advice: protect those accounts at the provider
  (multi-factor sign-in, a short session, a new sign-in for administrators), or enrol an authenticator for each administrator yourself.
- **Whether an address was reported or blocked is shown to the users of the hosts that saw it.** The reason an address was held back for being protected is the operator's
  to read, but the outcome (a block exists, a report was sent) is the product's answer to the evidence those users' hosts sent, and a tenant could learn only that, which is
  what the page is for. Advice: nothing to do.
- **The log lines a host sends through its heartbeat have no hourly allowance of their own.** The queue they feed holds 500 entries, takes the hosts in turn, and a host has a
  share of the day's lookups and reports, so one host cannot spend what the others need. A host can still keep its own share used up.
- **The builds the Data Explorer compares are the hosts' own word.** A SQL Server build with a part above 65535 is refused, but a host can still report a newer build than it runs, and
  the others of its release then show as behind. It changes that view only. Advice: read the build on the host before you act on it.
- **The counts of the queries pinned on Home are up to 30 seconds old.** The Data Explorer always runs the query afresh.
- **Windows cannot open a folder relative to another, so the agent checks each component before and after it reads a browser's files, and that the file it opened is the one at the
  path.** A person who flips a link in their own profile thousands of times a second can, once in some hundreds of thousands of runs, make the list hold a row that was read from
  another place. The reader found it with a second process doing that on Linux, in the same way of reading, and saw one such run in 590,000 after the second check. What is read there
  is the name, version and permissions of an extension, nothing of it goes back to that person, and the same person can already write any row they like in their own profile.
- **An account can still fill its 100 rows with extensions of its own and push a real one out of the list.** The list says it is cut when it does, and so it does when a profile
  or a folder holds more than the agent reads, when a file cannot be read and when a link stands in the way.
- **The agent sends no check-in while an installer file downloads or installs, as with any long command.** The download is ended at 30 minutes, and after a minute at less than 8 KB a
  second; the host can show offline until the command is done. Advice: use a link that is fast.
- **The SHA-256 of an installer file covers that file and nothing the installer fetches later** (a cabinet file beside it, a download of the installer's own).
- **`packages` is the permission to run code as root on a Linux host and as SYSTEM on a Windows one.** It always was, for `install` of a package from an address; an MSI file does not
  change that. Advice: give it as you give `command`.
- **The data folder of the Windows agent has to be closed to everyone but SYSTEM and the administrators.** The installer closes it. The folders the agent makes for a download are
  made private the same way, and a data folder that a standard user can write to would let that user change the server address the agent talks to.
- **An MSI file does whatever its installer does, as SYSTEM.** The address and the SHA-256 are the operator's, the command waits for approval like any that runs as SYSTEM, and
  the SHA-256 holds the file to what the operator checked. Advice: pin only files you have checked.
- **Windows hosts: what starts by itself is the host's own word.** The persistence inventory reports what the host says; nothing in it is run by the server.

## Not found

The secret that the key server's daemon presents to the API, the master key that wraps the stored keys and the material of a key that a client registers were each searched for in the settings
(as the operator, a viewer and a tenant's administrator), the key server's own pages, the support bundle, every page of the audit log, the list of configuration revisions, the GitOps page,
the declarative document, the export and the error stream. Only the install snippet carries the daemon secret, and it asks for the fresh sign-in. The recovery bundle is encrypted under
the caller's passphrase and holds neither the master key nor the passphrase in the clear; the export of the settings and the generic backup have neither. A test plants a leak to show the search
can see one.

No SQL injection, command injection or path traversal was found in the routes added in this release. No new outbound connection was added without the address rule. The
agents' new readers were fed hostile registry values, task XML, event text, plists and folder layouts; the findings above are all they produced.

## Not run for this review

- The shipped nginx snippets were checked as text and against a model of nginx's location rules by the first part of the review, not on a running nginx: none is installed on the machine. The
  penetration test ran them on a real nginx (1.30, unpacked from the distribution's package and run as an ordinary user) in front of the application.
- The full release gate was not run on this tree. The modules of the areas above, the guards that cover the whole product (the ratchets, the shape registry, the host purge,
  the translations, the JavaScript budget) and the reproductions were.
- The agents were exercised against stand-ins for the registry, the event log, `wevtutil`, plists and Homebrew, not against a Windows or macOS machine.
