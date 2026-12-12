# Security review — v8.0.4

8.0.4 adds the AI hunt: a language model reads your hosts' new log lines, raises an alert for what looks like an attack and, when you
switch it on, blocks the address. It also ships the post-quantum signatures and checks of 8.0.3. This review covers a sweep of the whole
project made before the release. Separate reviewers took the server API, the other server modules, the agents and installers, the web
pages and the guides, and a second round took the gaps the first one left. Their findings are below.

It lists **two High issues, fourteen Medium issues and five Low issues. All of them are fixed.** Most have a test that fails on the code
without the fix.

Read [What was run and what was not](#what-was-run-and-what-was-not) before you rely on it. This review is narrower than the one for
8.0.2.

## High

- **The AI hunt could confirm its own accusation.** With auto-block on, an address is blocked by default only when Threat Intel already
  knows it as hostile. A finding of the hunt added the address to the attackers table, and the next run read that row as the second
  opinion. Someone who can write lines into a host's log could get an innocent address blocked on the second run. Rows made by the hunt
  confirm nothing now. New in 8.0.4.
- **A host with a pinned release key could not update.** The routes that serve the agent's signature asked for a sign-in, and the agents
  fetch it with none. A host that requires a signature refused every new version, security fixes included. The routes need no sign-in
  now: a detached signature is not a secret. The flaw is in 8.0.2.

## Medium

### The AI hunt (all new in 8.0.4)

- **It could take over a block you had made, and lift it later.** A block made by hand or by Threat Intel became a block of the hunt,
  with the hunt's duration, and **Ignore** removed it. Such a block is left as it is.
- **Server maintenance mode and a refused unblock lost records.** A finding was lost and the model was called again, or the record of a
  block was dropped while the rule stayed on the host. Both are kept now.
- **The limit on blocks per run was counted per finding.** One run could block far more addresses than you set.
- **The stored API key followed a change of service.** A key typed for Claude was sent to the local server you chose next. A change of
  provider or address drops the key.

### Blocks, monitoring and the server

- **The IP allowlist refused your own satellites.** A satellite outside the list could not fetch monitor work or scans, or send results,
  so that monitoring stopped. Those paths are let through and check the satellite's token.
- **An expired Threat Intel block could stay on a host for good** when the host refused the unblock command. It is tried again.
- **A failed TLS handshake could look like a working one.** The TLS monitor cleared the error and reported only a missing post-quantum
  key exchange. New in 8.0.3.
- **The signing keys could be replaced without your password.** Signing a release and switching signing off ask for it. Replacing the
  keys did not, although hosts that pinned the old key then refuse updates. An administrator with a local password is asked now. An
  account that signs in through an identity provider has no password here and is not asked.
- **An API key passed the password check on the signing keys.** An administrator key has no password, so it could replace the
  release keys and switch signing off, and nothing stopped it signing the published agents. A key is refused for all three now.
  In 8.0.2.

### Hosts and installers

- **A check could be used to read a protected file, one answer at a time.** The server tells a host which pattern to look for with
  `file_contains`, and the host answers yes or no. On a host that refuses unsigned instructions, or in audit mode, the credential files
  that `log_watch` refuses are skipped now. The flaw is in 8.0.2.
- **Saved DNS API keys left the host on request**, also when the host was set to refuse unsigned instructions. With either signature
  marker the host keeps them. In 8.0.2.
- **The container wrote as root through links in its data volume.** A process that had taken over the web application could plant a
  link and, at the next restart, read or overwrite a file as root. The container stops with a message when it finds a link. In 8.0.2.
- **The bare-metal install scripts did the same** when you ran one again over a prepared data folder. They refuse links now. In 8.0.2.

- **A read-only or MCP API key could acknowledge, unacknowledge, resolve and reopen alerts.** The setting that lets viewers do so
  covers people who sign in, and a key passed the same check. Such a key is refused now.

## Low

- `GET /api/config` sent the AI hunt settings and the AI server address to viewers and other users who are not administrators.
  The hunt's settings are read from the AI hunt page only, and the AI block goes to administrators.
- `log_watch` could read WireGuard and NetworkManager secrets and two password backup files. They are refused now.
- The Linux log sweep followed a link that an unprivileged account had put in its log folder, to any file root can read.
- The WireGuard helper accepted a value with a trailing newline. No injection was found.
- **Ignore** on a hunt finding could also remove an edge ban that you had made by hand.

## Fixed just before the sweep

A host with `require-pq-signatures` and without `require-signed-commands` refused unsigned commands, but still ran custom scripts and
took host configuration that the server had not signed. The flag closes those too. Update the agents on all three platforms. New in
8.0.3.

## Known and unchanged

- A `log_watch` rule that names a file follows a link made by whoever owns that file, outside the refused list. Applications often link
  their own logs, so this stays. Watch logs that root or a service you trust writes.
- A disaster recovery backup holds the server's signing keys, because a restore needs them. Store it like a password.
- The AI hunt reads text that an attacker can write. Blocking is off by default. If you switch it on, keep **only block what Threat
  Intel also knows** ticked and set an ignore list for your own addresses.

## What was run and what was not

| Check | Covers | Result |
|---|---|---|
| bandit, against the project's baseline | the server and agents | no new issue |
| ruff (`F` and `E9`), mypy | the Python code | no finding in product code |
| Action pins | the three CI workflows | every Action is pinned to a commit |
| Tests of the sweep and of authorization and tenants (75 modules, 1,139 tests, JSON storage) | the fixes above, tenants, key scopes | all passed |
| The 8.0.4 tests on SQLite (15 modules, 115 tests) | the same fixes on the second backend | all passed |
| Authorization matrix over HTTP, on a seeded copy on one machine | 1,129 operations, as anonymous, session, API key and host token callers, with and without tenants | ran to the end; see below |

**The authorization matrix.** A role limited to a group, a role limited to a tag and a key limited to a group were refused on every
host route outside their scope that was tried (96, 92 and 21 operations). None of the 1,137 operations that the gate model
expected to be refused but were not answered with a success (404, 405 or 400 only), and the writes that limited callers
were allowed turned up the alert finding above and nothing else. The successful reads of read-only callers were not
judged one by one, so this review claims no result from them. It ran on a copy of the tree taken during the sweep, before the last changes to the web pages.

Not done in this review, so do not read a clean result into them:

- semgrep was run on the files changed since 8.0.2: 28 results, all read, all false positives.
- gitleaks and CodeQL were not run.
- No separate probe of the new AI hunt routes as different callers. The authorization matrix and the existing tests are
  what covers them.
- Of the other routes, an API key was tried on the signing actions, a password change, the two-factor actions, clearing the audit
  log, the web terminal and SSH gateway keys. None but the signing actions let it through.
- The release gate ran on the commit `130fbc6d`, which differs from the release commit in the date in the CHANGELOG and in this sentence. It ran every test module on the JSON store, browser tests
  included (31,778 tests), and on SQLite without them (30,575 tests), the PostgreSQL tests (29), the suite as the CI runner runs it, the suite inside the release tarball, bandit and a CodeQL scan with the configuration that production uses.
  One browser test failed once in the tarball run, on a row the page redrew while the test was scrolling to it; it passed in the other browser run and alone.
- Scans of a running web server (nmap, nikto, nuclei, wapiti).
- A real language model, a real Cloudflare list, a real satellite, and a Windows or macOS host.
- The SSH gateway, the key server and most of the web terminal were not read.
