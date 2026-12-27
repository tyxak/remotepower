# Security review — v8.0.5

8.0.5 adds NetAPI's list of compromised addresses to the edge blocklist. This review covers that change, the code around it, and how the
server reads answers from other machines, which the review of the change led into.

It lists **one High issue, one Medium issue and three Low issues. All of them are fixed.** The High and Medium issues are not new in this
release: the High one is in every release from 6.0.0 to 8.0.4. Each fix has a test that fails without it.

Read [What was run and what was not](#what-was-run-and-what-was-not) before you rely on it. This review is narrower than the one for 8.0.2.

## High

- **A slow server could stop every scheduled check.** The time limits on outgoing connections covered one read of the network, or one
  address, at a time. A server that sent its answer a few bytes at a time was waited for as long as it kept sending, and a name with many
  unreachable addresses for one timeout each. The server's scheduled checks run one after another, and alerts are sent from inside them:
  while one was waiting, hosts going offline were not noticed and no alert went out. **Any account could do this, a read-only one
  included**, by pointing its personal webhook at a server of its own; this was reproduced. With tenant isolation on, a tenant's account
  stopped the checks of every tenant. The same held for browser push addresses, for the image registry named by a host's container list,
  and for monitored targets and other services you configured.

  All the addresses of a name now share twice the request's timeout, each attempt leaving time for the next. Every answer has a time limit that covers the status line, the
  headers and the body: 30 seconds, or twice the request's own timeout when that is longer, and one more second for every 16 KiB of
  body, so a large download on a slow line still arrives, up to 15 minutes (a backup read from S3 storage has longer). The SMTP, IMAP
  and SSH monitors and the TLS monitor's STARTTLS step have a limit for the whole exchange, on the server, the Linux agent and the
  satellite. A personal webhook or push address is sent from a queue of its own, one for each tenant, so neither the scheduled checks
  nor a request wait for it, and accounts take turns in the queue, so one slow address does not hold up the others. A time limit
  alone would still let an address take 10 seconds of that queue for every alert, so there is a budget too. One delivery has 10
  seconds. The time beyond the first 3 seconds of a delivery counts, name lookups included, and an account that uses 30 seconds
  of it in 10 minutes is sent nothing for 10 minutes, twice as long each time in a row, up to a day. The accounts of one tenant
  have three times that together; when it is used up, the accounts that used it are held, and the others' deliveries get 3
  seconds while the hold lasts. A quick address is never paused. The webhook log says when.

## Medium

- **A host that answered slowly delayed the other checks by many minutes.** Each SNMP request had a timeout, but one poll of a host is
  hundreds of requests, and the port history, the network configuration backups and the RouterOS update check took one host after
  another. Any administrator who adds an agentless host could do it, a tenant's administrator included. A host's SNMP requests now end
  after 5 minutes in the scheduled checks and after 1 minute when somebody waits for the page. A host that is too slow to be read whole
  keeps the figures of the poll before for the parts it did not get to, is not reported as unreachable for that, and has port history
  recorded for the round only when the port states and traffic counters were read whole, so a table cut short is not read as ports that
  went down. With tenant isolation on, the scheduler checks each tenant's hosts in a lane of its own (reachability, SNMP polls, port
  history, configuration backups and the RouterOS check), so a tenant's slow hosts delay only that tenant's next round. An installation
  without the scheduler service runs these inside requests, as before, with the same budget for each host. In earlier releases too.

## Low

- **An answer that claimed an absurd length stopped the whole blocklist sync**, every source with it. New in 8.0.5, never released.
- **A blocklist download of millions of empty lines was split before it was counted**, which cost memory. New in 8.0.5, never
  released.
- **An error answer from a blocklist service that was cut off part way stopped the sync** instead of counting as a failed source. In
  earlier releases too.

## Gaps in the first versions of the fixes, closed before release

Three more reviews, independent of the first, read the fixes before they were released. They found these, and each is closed and
tested:

- A time budget that grew with each SNMP answer made a slow but working host lose its monitoring: the figures of most sections were
  dropped, and no thresholds were checked for them.
- A name whose dead addresses came first never got a try of its live address, such as a working third address behind two silent ones.
- A tenant with many slow hosts could still hold the scheduled checks of every tenant, each host within its own budget.
- A walk with no retries read a table that was cut short as complete.
- With a tenant paused, each further account of that tenant still got 3 seconds, so a tenant with many accounts could hold the thread
  that raised the alert for most of an hour. Personal sends are queued now and nothing that raises an alert waits for them.
- A chunked answer could be kept alive with padding: the lines between the chunks earned time like the body. Only the body earns it now.
- A name with many addresses still got one timeout for each (60 seconds with six that answer nothing).
- One account's slow webhook could pause the alerts of its whole tenant. An account now counts against its tenant only up to its own
  budget.
- A port walk cut short by the new budget was read as complete, which raised alerts for ports that had not gone down.
- The first second of each delivery was never counted, however many deliveries there were.
- Two deliveries that ended together could each lengthen the pause.
- The IP reputation lookups and the image checks had lost their own overall limit.
- A name that answered a second lookup differently got one full timeout for every address of the second answer: 120 seconds for
  an image check, where 8 were promised. A name is looked up once now.
- Lanes writing at once could drop a switch's port history together with its alert flags, so the same alert came again, or an
  uptime change, an SNMP sample or a row of a log.
- The tenants' lanes shared one row on the sweep health page, so one tenant's good run reset another's count of failures.
- A limit on the total time of an account's deliveries paused quick addresses when many alerts came at once, and a tenant with
  many accounts after some 20 alerts. Only slow time counts now.
- With the logs written under a lock, an install on SQLite or PostgreSQL whose webhook log was still in the old list form would
  have recorded no delivery again. The full test run found it: the lock saved the copy it had not repaired. It saves the repaired
  one now, for every store.

## Known and unchanged

- Your mail server and your mailboxes (SMTP and IMAP) are read with a time limit for each read only. You choose them; one that answers
  slowly delays the check that sends or reads mail.
- Most scheduled checks still run one after another, and within one tenant the checks that wait on hosts do too. A slow service delays
  the ones behind it by up to its time limit, and slow hosts delay their own tenant's next round by up to 5 minutes each. Your own
  organisation is one tenant here: without tenant isolation, all hosts are one group.
- The pause for a slow personal address is counted in each server process (the scheduler and each web worker), so alerts raised in
  several of them can add up to more than the figures above. It holds up only that tenant's own queue of personal sends.
- A server process that is stopped or recycled gives its queued personal sends 10 seconds; what is left after that is not sent.
- A name lookup takes as long as your resolver allows it. These limits do not cover it; for a personal webhook or push address the time
  counts against the account's budget.
- The NetAPI list is another party's judgement about an address. It is off until you switch it on, and your never-block list, your own
  hosts and Cloudflare's ranges are left out of it.

## What was run and what was not

| Check | Covers | Result |
|---|---|---|
| Independent security review of the change | the NetAPI source and its settings | nothing above its reporting bar; the two length and line issues above |
| Code review at high effort | the same | four small items, all fixed |
| Three more independent reviews | the fixes for slow answers and slow SNMP hosts, the lanes and the send queues | the gaps above, all closed |
| Requests over HTTP on a seeded copy with no network | the blocklist settings, preview and sync as no sign-in, a viewer and an administrator; 52 hostile setting values; another origin | refused as expected, stored values held to their range, no token in any answer |
| Property tests | the NetAPI parser (3,000 inputs), its choice of addresses (1,500), the answer decoder (2,000) | held |
| Drives against slow local servers | every limit in the High and Medium issues | each ends the wait |
| semgrep (Python, JavaScript, secrets and OWASP packs) | the Python, JavaScript and HTML files this release changed | 10 results, all on lines 8.0.4 had, none a flaw; three rules ran out of time on `api.py`, where this release adds no subprocess call, shell call or credential |
| gitleaks | the commits of this release | no secret |
| Faults planted in the fixes, one at a time | 117 on the final code: the limits, the budgets, the lanes, the send queues and the lock | each fails a test; two of them only after a test was added |
| Authorization matrix over HTTP, on v8.0.4 and on this tree | 1,129 operations, 60 runs of accounts, keys and tenants, 88,608 requests each, on the tree before its last formatting, naming, test and lock changes | no new access and no new server error: each of the 41 requests answered 200 only here depends on what the harness's parallel writes had changed or removed before it, or had timed out on v8.0.4 |
| The release gate, on commit `96f21400` (the release commit differs from it in dates and in this line) | every test module with the browser tests on the JSON store (31,940 tests) and on SQLite (30,736), the PostgreSQL tests (29), the suite as the CI runner runs it and inside the release tarball, lint, bandit, and CodeQL as production configures it | all passed; CodeQL has no results |

Not done in this review, so do not read a clean result into them:

- No test contacts netapi.com, AbuseIPDB, SniffCat or Cloudflare. The downloads and the sync ran against local stand-ins.
- The limits were driven with local servers, not with a real slow service on the internet or a real slow SNMP host. The image
  registry was not driven: it uses the same connection code as the webhook that was. Browser push was driven with the send itself stubbed.
- The scans of a running web server (nmap, nikto, nuclei, wapiti) were not run for this review.
- The Linux agent and the satellite were changed only in their handshake probes. The Windows and macOS agents do not run them.
