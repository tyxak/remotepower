# Security notes

For a structured threat/mitigation matrix organized by attacker goal
(spoofing, tampering, repudiation, information disclosure, denial of
service, elevation of privilege) rather than by feature, see
[threat-model.md](threat-model.md).

- Use HTTPS for anything internet-facing
- Session tokens last 24 hours, or 30 days when you tick Remember me. Change both under **Settings → Security → Session length** (5 minutes to 7 days, and 1 hour to 90 days). API keys never expire unless you set an expiry on the key or a default under **Settings → Security → Account guardrails**, so set one, or rotate a key by hand if it leaks
- Enrollment PINs are single-use and expire after 10 minutes
- Host tokens are 256-bit random secrets, stored as SHA-256 hashes
- Passwords hashed with **bcrypt** (cost 12), with a **PBKDF2-HMAC-SHA256** (600 000 iterations, OWASP 2023 minimum) fallback where bcrypt is unavailable; legacy hashes auto-upgraded on next login
- Webhook URLs (legacy single + multi-destination) stored server-side only, redacted from backup exports
- CMDB vault uses AES-GCM with PBKDF2-derived keys; passphrase never persisted server-side
- Custom commands run as root - use the per-host command allowlist for untrusted operators
- Viewer role users cannot queue commands, change config, or access API keys
- The data directory is owned by the app-server user and is mode `700`; the files in it, `apikeys.json`, `tokens.json` and `users.json` among them, are mode `600`. Protect the server
- Agent state files (`/var/lib/remotepower/` mode `0700`) use `O_NOFOLLOW` on every read/write to defeat symlink attacks from local non-root users
- **Session tokens are hashed at rest** — `tokens.json` is keyed by the SHA-256 of the bearer token, never the token itself, so a leaked file yields no usable session
- Agents verify the server's TLS certificate (`CERT_REQUIRED` + hostname check) and refuse TLS older than 1.2; an internal CA can be trusted via `RP_CA_BUNDLE` *in addition to* the system store, never instead of it. The agent→satellite relay hop can also run over HTTPS

## Independent security testing

**The bar: no Critical, High, or Medium severity finding ships.** Anything that
could be exploited is fixed before release, on both the server and the agent.

Every release is reviewed as a whole project rather than as a diff, because
most of what a review finds is older than the release it ships in. Each review
reads the server, the agents, the sidecars, the installers, the container image
and the shipped web-server configuration; runs the static analysers (CodeQL,
semgrep, bandit, gitleaks, an undefined-name check); scans nginx running the
shipped configuration with nmap, nikto, nuclei and wapiti; and runs the full
test suite on every storage backend. The latest write-ups are kept:

- [security-review-8.0.4.md](security-review-8.0.4.md) — the review of the AI hunt and of the release: signatures, signed-only
  hosts, API keys on the signing page, and what was and was not run.
- [security-review-8.0.2.md](security-review-8.0.2.md) — a review of the release and of the rule that is missed in one or two places: the high, medium and low
  issues of two full runs, of a last read of the newest commits, of a penetration test, of a read of every store and route for whose data a caller may touch, and of the
  scanners and the guides checked against the code, all of them fixed. Among them are an API key that could set an
  administrator's password, a key that lifted its own scope, an export that carried credentials of every store, `RP_CONFIG_KEY` that sealed one field of seven, a revoked
  session that came back, a stolen administrator session that made itself a second factor, tenants reading each other's Threat Intel and vulnerability data and the operator's
  saved scripts, and a person with a login on a host who could make the agent move a file as root. Most of it was in 8.0.0.
- [security-review-8.0.0.md](security-review-8.0.0.md) — the release that added the Traffic view, the app finder, four handshake monitors, a
  read-only MCP endpoint and automatic image updates: one high issue, nine medium ones, eight low ones and one informational one, all of
  them fixed. Among them are a host settings form that cleared what it never showed, three ways to run code on a host that ignored
  quarantine, a CSV export that ran a host name as a formula, one damaged report that made three views answer 500 for everyone, an
  export meant to be committed that held header values, two places that matched another organisation's hosts by name, and a Home page that gave a
  tenant's users the whole installation's figures and the list of integrations. It has the
  scans, the run over every new route, the lists made by script with their ratios, the marker run over every place a secret is stored,
  and what is left.

Each review found real defects, and every one rated Medium or higher was fixed
before the release went out. What a review lists under "Open" is not a way to
attack an installation, and a behaviour that is the way the system works is
under "Known and unchanged", with the advice that goes with it.

The **Security → Firewall** page (view/edit
nftables/iptables/ufw/firewalld rules and fail2ban jails), is safe by
construction: every edit is **server-validated, permission-gated, written to the
audited command queue, and skipped on quarantined hosts** — a rule you add is
checked against a strict character allowlist, and a rule you delete is parsed
into tokens and quoted, so an existing rule's comment or negation reaches the
host as an inert argument. There is no path from the UI to a command the operator
could not already run with that permission.

### Control-plane hardening

The trust boundary around the agents and the secrets store:

- **Mutual-TLS agent authentication.** Agents can present a CA-verified **client
  certificate** on every connection, pinned per host, so the server accepts
  heartbeats only from a known agent — not merely from anyone holding an
  enrolment token. Optional and additive; enable it per host or enforce it
  fleet-wide once every agent has a certificate (**Settings → Security → Agent
  mutual TLS (mTLS)**). Only the Linux agent can present one, so the switch refuses to
  turn on while a Windows or macOS host is enrolled, and a Windows or macOS host is
  refused at enrolment while it is on.
- **Encrypted disaster-recovery backups.** Data backups can be encrypted **at
  rest with AES-256-GCM**, with the key derived via **PBKDF2-SHA256** from a
  passphrase supplied in the environment (`RP_BACKUP_PASSPHRASE`) — the
  passphrase is never written to disk. Restore is symmetric.
- **Break-glass credential reveals.** Revealing a CMDB credential that you flag
  `break_glass` requires a **two-person rule**: one operator requests, a second
  admin approves (an approval is good for 15 minutes, and only for the person
  who asked), and the full exchange is written to the immutable audit log and
  raises a `vault_break_glass` alert — so no single account can read the most
  sensitive secrets alone.
- **Per-API-key rate limiting.** Each named API key carries its own request
  budget, enforced independently of the per-IP login throttle, so a leaked or
  runaway automation key can't exhaust the server.
- **Guided self-update with no shell.** The optional server self-update runs an
  absolute script path that an admin configures by hand (**Settings → Install**);
  it is run directly (never through a shell), admin-only, and audit-logged, and
  stays disabled until set.
- **Login banner / security notice.** An optional plain-text notice shown above
  the sign-in form (for example "Authorized use only. Activity is monitored."),
  surfaced before authentication (**Settings → General**).
- **No root in the Docker image's app tier.** The container entrypoint starts as
  root because it has to give the data volume to `www-data`, write the nginx
  settings and generate the CA. It starts the app server, the
  scheduler and the push, SSH-gateway and web-terminal daemons as `www-data`
  (the user a bare-metal install uses), with no capabilities and no root group;
  only the nginx master stays root, as in the Debian package. The entrypoint
  stops if `setpriv` is missing. If you use `docker exec` to run something that
  writes to the data volume, add `-u www-data` so it leaves no root-owned files.

Every outbound feature — integrations, DNS providers, AI providers, web-push and
the monitors — reuses the same connect-time SSRF guard (loopback / link-local /
cloud-metadata refused, peer IP re-validated, no redirects), with credentials
redacted from API responses and raw URLs kept admin-only. The strict
Content-Security-Policy (`default-src 'self'`, no `unsafe-inline`), the
security-header set (X-Frame-Options, X-Content-Type-Options, Referrer-Policy,
Permissions-Policy, COOP/CORP, and HSTS where you have turned it on, see
"nginx hardening" below), same-origin enforcement on state-changing requests,
and the SSRF-safe fetch path are verified against a running instance in each
review.

### Further hardening

- Session tokens hashed at rest (above), and the stored hash is never accepted as a bearer token or as an enrollment token: a leaked `tokens.json` yields nothing to present.
- A sign-in's failure counter clears only after the whole sign-in has passed, second factor included, so TOTP codes cannot be guessed past the lockout. Every "type your password to confirm" prompt (step-up, the web terminal, SSH-gateway keys, signing, clearing the audit log, 2FA changes, a password change) shares a per-account lockout of its own.
- Address checks refuse an IPv6 zone id (`fe80::1%eth0`): `ipaddress` accepts any text after the `%`, and the address reaches commands the agent runs as root.
- The rate-limit store is bounded, so an unauthenticated caller cannot grow it, and 6-digit enrollment PINs share one server-wide guess budget on top of the per-address limit.
- The customer portal's sign-in link is built only from the configured Portal public URL, never from the request's Host header; with none set, no link is sent.
- OIDC token-exchange failures log only the HTTP status + OAuth error code, never the IdP response body (which can echo a client secret).
- Webhook-host classification is anchored to the apex / a real subdomain, so look-alike hosts (`discord.com.example.net`) aren't trusted.
- AWS cloud-import validates the region against the AWS region shape, fetches through the anti-rebinding, no-redirect opener, and refuses any EC2 response carrying a DTD / entity declarations before parsing (XXE / entity-expansion hardening).
- Ansible runs trust host keys on first use (`accept-new`) instead of disabling host-key checking. The keys it records are kept in a file in the data directory (`ansible_known_hosts`), so a later run that finds a different key for a host is refused.

> **Defense-in-depth note:** an agent checks the signature of a self-update only
> when you pin a release public key on the host (`/etc/remotepower/release.pub`),
> and refuses to update without a pinned key only when you also create the
> *require-signed-updates* marker (both opt-in). On its own the server-supplied
> SHA-256 is an integrity check, not an authenticity one — so a server
> compromise could push a binary. Enable signed
> updates on internet-exposed or multi-tenant deployments. Hosts managed over
> RouterOS/MikroTik default to the vendor self-signed cert (TLS verification is a
> per-host opt-in, `routeros.verify`); enable it where the host has a trusted cert.

---

Under the flat-JSON backend, state lives in `/var/lib/remotepower/` (owned by
the app-server user — `www-data` / `nginx` / `http`, depending on distro — mode
`700`). Under the default PostgreSQL backend (and under SQLite) the same logical
keys are database rows rather than files. The most security-relevant of them:

| File | Contents |
|------|----------|
| `users.json` | Admin accounts + bcrypt hashes + roles |
| `devices.json` | Enrolled hosts, MAC, group, notes, cached sysinfo + journal |
| `tokens.json` | Active browser sessions (24 h standard / 30 d remember-me TTL), keyed by SHA-256 of the token |
| `apikeys.json` | Named API keys — stored as a SHA-256 `key_hash` (the raw key is shown once at creation and never persisted) |
| `pins.json` | Pending enrollment PINs, stored as SHA-256 hashes |
| `commands.json` | Pending command queue per host |
| `config.json` | Webhook URL, WoL settings, monitor targets, patch threshold |
| `history.json` | Command log (last 200 entries by default; tunable) |
| `schedule.json` | Scheduled jobs (one-shot + recurring cron) |
| `uptime.json` | Online/offline state changes per host |
| `monitor_history.json` | Check results per monitor target (last 300 by default; tunable) |
| `cmd_output.json` | Custom command output per host (last 100) |
| `metrics.json` | CPU/RAM/disk snapshots per host (last 1440) |
| `cmd_library.json` | Saved command snippets |
| `longpoll.json` | Pending long-poll output slots (transient) |

**Backup:**
```bash
sudo tar czf remotepower-backup-$(date +%F).tar.gz /var/lib/remotepower/
# Or from the dashboard: Settings → Backups → Backup & restore → Full backup (tar.gz)
```

The full backup restores accounts, so it holds password hashes and keys: keep it
private. **Export (redacted ZIP)** on the same page is the copy you can share.

---

## Compliance frameworks (SOC 2 / ISO 27001)

For a mapping of RemotePower's built-in controls (RBAC, MFA/SSO, encryption at
rest + in transit, the hash-chained + WORM audit log, signed evidence exports,
vulnerability management, backup/DR, …) to **SOC 2** Trust Services Criteria and
**ISO/IEC 27001:2022** Annex A controls — plus what stays the operator's
responsibility — see [compliance.md](compliance.md). It's a mapping aid for
audit prep, not a certification claim.

## Security posture

RemotePower has been audited end-to-end across multiple releases — the server
(`api.py`, helper modules, nginx config), the agent (`remotepower-agent`), and
the extended subsystems (WebTerm handshake, CMDB vault, LDAP, TOTP, API keys, AI
provider, Proxmox/OPNsense/RouterOS integrations, SSRF-guarded outbound calls,
backup/restore, host-config, and the RBAC scope model). The full reviews live in
`docs/security-review-*.md`; the latest is
[security-review-8.0.2.md](security-review-8.0.2.md). The codebase is also
scanned with a combined **SAST + DAST** pipeline (see *Security testing* below):
CodeQL reports zero in both languages under the configuration production runs,
Bandit reports nothing new against its baseline and no high-severity finding,
and gitleaks is clean over the full history. Where a finding
is by design it carries an inline suppression **with its reason** next to the
code, rather than being filtered out of sight. Summary of the
defences in place (kept current):

### Authentication

- **Session tokens** are 256-bit, generated with `secrets.token_urlsafe(32)`,
  carried in the `X-Token` HTTP header. **Not cookies** — this means cross-site
  requests cannot forge state-changing API calls without a CORS preflight that
  the server never permits. The customer portal is the one exception: its
  session lives in a cookie that is `HttpOnly`, `Secure` and `SameSite=Strict`,
  is limited to `/api/portal` and lasts one hour.
- **Passwords** are hashed with **bcrypt** (cost 12); where bcrypt is unavailable
  the server falls back to PBKDF2-HMAC-SHA256 at 600 000 iterations (OWASP minimum)
  with per-account salts. Legacy hashes are auto-upgraded on next login.
  bcrypt reads at most 72 bytes of a password, so a new password over 72 bytes (72 letters or digits, fewer characters if it
  uses accents, symbols or other scripts) is refused with a 400 that says so, in the page and in the API. An account made at
  install, or with `remotepower-passwd`, with a longer password is stored with PBKDF2 and signs in as usual; the upgrade at
  sign-in leaves it as it is.
- **The first account.** A server that starts with no accounts creates `admin` with a random password of 24 characters and writes it to
  `first-run-admin-password` in the data directory, a file that only the service user and root can read (mode 0600). The log says where the file
  is and never shows the password. The account has to choose a new password at its first sign-in, and the file is deleted when the password
  changes: when `admin` changes it, when another administrator resets it, when `remotepower-passwd` sets it and when the account is deleted. The
  installers and the Docker image create the first account themselves, with a password you give them or one they generate, and leave no file.
  Before 8.0.2 this account had the fixed password `remotepower`, so whoever reached the sign-in page before you did could take the installation
  over. `RP_DEFAULT_ADMIN_PASSWORD` names a password instead, for development, tests and automation.
- **Password policy** (**Settings → Security → Password policy**). Each rule is off until you set it. A minimum length
  (0 to 256 characters; 12 or more is recommended), three of four character classes and a breach-list check apply to new
  passwords once you turn them on. Whatever you set, a password cannot equal the user name or run past 72 bytes. Two more
  rules are off until you set them:
  - **Passwords remembered** (0 to 24): a user cannot choose any of their last N passwords, the one they have now included.
    At 3, a user can change P1 to P2, P3 and P4, and the fourth change, back to P1, is accepted.
  - **Maximum password age** (0 to 3650 days): a local password older than that has to be changed when its owner next signs in,
    before anything else works (the same gate as a default password). The one other thing such a session can do is sign out, and
    that ends it on the server like any other sign-out. An account with no recorded change date, one from before
    this setting existed, starts its clock at its own first sign-in after you turn the age on, never all at once. Turning the
    age off later does not lift a change that is already required: an account that was told to change its password at its last
    sign-in still has to.

  The history applies when a person changes their own password, when an administrator resets one, and at the first-login change
  of an account an administrator made. The age is checked when a local password is used to sign in. Neither applies to accounts
  that sign in with OIDC, SAML or LDAP, or to API keys and service tokens: those have no local password to age. A script that
  signs in with a user name and a password is a local sign-in like any other and is aged the same way, so give it an API key.

  The history is private to the account. Only a hash is kept, in the scheme the account's password uses, and at most one fewer
  than the number you set. It is never in an API answer, in a log line or in the audit log, and it is not in the redacted export
  you download from **Settings → Backups**, which carries no account credential at all: no password hash, TOTP secret or recovery
  code. Lowering the number, or turning it off, deletes what no longer counts, whether you do it in Settings or by restoring an
  older revision of the settings. The full backup restores accounts, so it holds the history next to the password hashes: keep it
  private, and set `RP_BACKUP_PASSPHRASE` so that the archives on disk are encrypted.

  Checking a new password against the history takes one password check for each password kept, which is slow at the largest
  setting. A caller can ask for that check ten times a minute; after that the change is refused with a 429 until the minute has
  passed. A change that is refused for any reason writes nothing.

  Only the platform operator can change these settings: with tenancy on, a tenant administrator cannot. The change is on the
  audit log by setting name. A password change, an administrator's reset and a change refused because the password was used
  recently are on the audit log too, with the account's name and never the password. A refused change leaves the account as it
  was. The offline `remotepower-passwd` tool is the break-glass route on every storage backend: it sets a password without these checks and without a
  history or a change date, so an account it changes keeps its old date and is asked to change at its next sign-in if that date
  is past the limit.
- **Login rate limiting** uses an exponential backoff ladder
  (10 s → 1 min → 5 min → 30 min → 2 h) and a dummy-verify on missing users to
  prevent timing-based account enumeration.
- **TOTP** secrets are 160-bit (RFC 4226); a code window of ±1 step
  accommodates clock skew. TOTP failures count against the login rate limit. A code works once (RFC 6238): the step of the last
  code an account used is kept, and the same code, or an earlier one, is refused at sign-in and at the step-up. Adding or replacing
  an authenticator, and adding a passkey, ask for the step-up, so a stolen session cannot enrol a second factor of its own.
- **Passkeys (WebAuthn, v4.2)** offer phishing-resistant, passwordless sign-in
  via the vetted `py_webauthn` library; a cloned-authenticator sign-count
  regression is refused (and audited), only the public key is stored, and a passkey satisfies
  the MFA-required policy. A passkey has to verify the person (a PIN or a biometric): the
  server checks the flag in the answer and does not take the client's word for it. A key that
  cannot is not registered, and one registered before 8.0.2 that never verified a person keeps
  signing in on presence until it does once; remove and add it again to close that sooner.
- **SAML 2.0 SSO (v4.2)** delegates signature / audience / validity checks to
  `pysaml2` + `xmlsec1` and adds `InResponseTo` + one-time-use replay protection;
  the SP holds no private key.
- **Account guardrails (v4.2):** optionally **enforce MFA** (TOTP or passkey) per
  role, **cap concurrent sessions** per user, set a **default API-key expiry**,
  and read a graded **security-posture self-check** on the Audit page. The audit
  log is **hash-chained** (tamper-evident) with a one-click integrity verify.
- **API keys** are 320-bit, **stored hashed at rest** (SHA-256 `key_hash`; a
  legacy plaintext key is migrated to a hash on first use) and compared by hash
  with `hmac.compare_digest`, shown to the operator only at creation, support
  per-key expiry, an optional per-key host scope and a source-IP allowlist, and
  are capped at 50 per server. A key with a host scope can create and change only
  keys, roles and accounts that stay inside that scope.
- **LDAP** binds use `CERT_REQUIRED` TLS verification by default; opt-out
  exists for self-signed CAs.
- **A single sign-in belongs to the browser that started it** (8.0.2). The OpenID Connect and
  SAML starts set a cookie that only that browser keeps, the response has to bring it back,
  and an address may start 30 a minute. The OpenID Connect token has to carry `exp`, `iss` and
  `aud` and the right nonce; a name that the provider gives has to be one an account can have.
- **SCIM** has no session, so its bearer token has a limit and a length (8.0.2): 24 characters
  when you type one, and 20 wrong tokens from one address in five minutes are answered `429`
  for every request until the window is over. A User resource cannot carry a role; only a
  Group call sets one.
- **`Authorization: Bearer`** is accepted alongside `X-Token`. The token verification path is
  identical — same TTL, same role lookup, same admin gate. `X-Token`
  takes priority when both headers are present, so a stray
  `Authorization` header injected by a transparent proxy can't override
  the dashboard's session token. Bearer was generalised for the bundled
  MCP server, which sends it per RFC 6750. Operator note: `Authorization`
  headers tend to be logged by more middleware than the non-standard
  `X-Token` — if you suspect Bearer-bearing requests have been logged
  upstream, rotate the affected API keys.

### Who sees and changes what

Some of these rules need tenant isolation and the others do not. A test holds each one and reads the code for the rest of its class: it fails when a new function breaks the rule,
unless the function is listed with the reason. [security-review-8.0.2.md](security-review-8.0.2.md) has the findings behind them.

- **Scripts that nobody owns belong to the operator's organisation** (8.0.2). A script that the platform operator saves, or whose author's account is gone, can be listed, read, run, changed and
  deleted only by the users of the operator's organisation and by the platform operator. Everyone else gets "not found", in the routes and in the assistant's executor catalog. A tenant keeps scripts of
  its own, and a tenant that needs one of the operator's saves a copy. A scheduled command and a rollout ring check, when they fire, that whoever started them may use the script.
- **A key or a role with a scope is not the operator** (8.0.2). A key limited to some hosts or to a group cannot change what belongs to the whole installation: where alerts and reports are sent, the Threat
  Intel and AI provider keys, the signing key, the proxy trust, maintenance mode, Terraform on the server. It answers 403 `beyond_key_scope`, with tenant isolation on or off. Make a key without a
  scope for that work. It removes only the automation rules, auto-patch policies, maintenance windows and rollouts that stay inside its scope, as it changes only those. The same holds for the rest of what
  the platform operator touches (the server's certificate, the audit key, backups, logs, tenants, monitored targets and shared libraries), for ending every session, for a patch snapshot's tag
  (a tag its scope names is its own), for a site, and for what other people made: it deletes the accounts, keys and roles that stay inside its scope, does not demote an administrator, and changes or
  deletes only a saved script that it made itself. A scope is a label, so such a key also writes only a group, tags and a site that its own scope names: on a host, in bulk, when it renames or merges a
  group, on a host it adds, in an enrolment token and in the tag of an automation rule. A group-limited key therefore cannot tag hosts; give that work to a key limited to the tags, or to a key with no limit.
  Every write to the operator organisation's own records is closed to such a key by default (the links, the calendar, the monitors, the integrations, the business pages, the portal's ticket queue and
  configuration as code), except the few that any signed-in browser sends, and a new route of that kind is closed until a person has read its handler and listed it. A key limited to part of the fleet
  is also refused the delivery log, the dead letters and the export of configuration as code, a scan of an external target, and a scan of every host at once.
  What has no scope to carry is the operator's too (8.0.2): a smart group that a role or a rollout can name, a monitoring script, a host profile's edit and delete, a patch snapshot, the operator's role, accepted risks,
  acknowledged log lines and Needs Attention ignores that apply to every host, an inbound token with no host, and the alerts that name no host. Such a key reads some of them and changes none. A key does not act on
  an account at all: the routes of a person's own sessions, passkeys, notification address and settings answer 403 to every key, and a key that a tenant's administrator or a key with a scope makes is labelled `key:<name>`
  (so is a key that a scope limits when its label is the name of an account). A key is not the second person of a rule of two: approving a change or a break-glass reveal answers 403 `second_signature_needs_a_person`.
  The wiring and the voice of the installation are the operator's, whoever else is an administrator: the fleet-wide acknowledgement of a log line, the text of a maintenance window on the public status page, the
  mapping of a host to a smart plug, and a smart group of a name that a scope already uses. An id that names no host is not found for a key that a scope limits, as it is not for a tenant.
  A tenant is shown the operator's maintenance windows and changes only its own; a task that names no host belongs to the tenant of its maker; a smart group that a tenant made holds that tenant's hosts only,
  wherever a scope, a ring or a window names it. Where two people must sign, a key with the administrator role stands for the person who made it (`created_by_person`), so that person is not "a different admin"
  for what the key asked; a key made before 8.0.2 has no person on record.
  The limits on how many rows a store holds (50 API keys, 200 rules, 100 profiles, 500 scans, and the others) are counted per organisation, and the ring of stored scans is kept per organisation, so a tenant that fills its own limit
  does not stop you or another tenant from making one. A tenant's ITSM callback token closes the alerts of its own tenant's hosts only. A credential that a tenant made applies to that tenant's hosts.
- **The text of stored code goes to those who may run it** (8.0.2). The body of a saved script, the text of a monitoring script and a command snippet go to an administrator and to a role that holds
  the permission to run them, as the playbook list does. A viewer, an auditor, a finance account and an `mcp` key get the record without the text.
- **A key made before 6.1.1 is tied to a tenant the first time it is used** (8.0.2). Its tenant used to be worked out from the account its label named at every request, so deleting that account, or
  making one of that name in another tenant, moved the key. With tenants, a key whose label names no account is refused and switched off, and the reason is in the key list.
- **Reports and figures follow the caller** (8.0.2). The report archive, the compliance history and the fleet-wide compliance percentage go only to a caller that nothing limits. The health score and its
  grade, the open items, the metrics scrape and the advisory are worked out over the caller's own hosts, and the operator's monitored certificates and mail domains read "Not assessed" for everyone else.
- **Host configuration text goes to administrators** (8.0.2). A viewer, a custom role or a role limited to a group gets the verdict and `redacted: true`. The configuration export and the IaC Generator mask
  passwords, tokens, credentials in a URL and private keys of every shape.
- **A command asks the same questions on every path** (8.0.2). A quarantined host, an agent in audit mode and maintenance mode refuse a command whether it comes from a button, a schedule, a rule, a
  rollout or a backup job: the routes answer 409 or 503 and queue nothing, and a sweep skips the host and says why in the command history.
- **The assistant sends logs and command output only when you switch them on** (8.0.2). "Send journal / log content" and "Send command output" are off until you set them, and the server applies them on every
  path that puts a host's logs or output into a request, the embedding of the index included. The index also leaves out the knowledge base, the billing summary and the SSH gateway's sessions while their
  modules are off.
- **A WireGuard client reaches what its Reach names** (8.0.2). On the server that runs the tunnel it reaches the dashboard's ports, ping and the tunnel's resolver, and every other service there is
  dropped, unless the Reach names the server itself.
- **An administrator's change leaves an entry in the audit log** (8.0.2). A test reads every handler that changes a store behind an administrator check, and the entry says what changed and never holds a
  key, a PIN or a token. The deletion of a host, a Wake-on-LAN, a Proxmox action, a reboot, a shutdown, an agent update, a package upgrade, a network scan and a speed test are in the audit log as well as
  in the command history, which keeps only the newest rows.

### CSRF / cross-origin

- The `X-Token` header scheme is CSRF-safe by construction: custom headers
  force a CORS preflight, and RemotePower serves no permissive
  `Access-Control-Allow-Origin`. Browsers cannot forge cross-origin
  state-changing requests.
- Defence-in-depth: every state-changing request (`POST`/`PUT`/`PATCH`/`DELETE`)
  passes an Origin/Referer same-origin check before route dispatch. CLI and
  agent clients (which send no Origin) are unaffected; evil-site form posts get
  a 403.

### XSS

- All user-derived content is escaped via `escHtml` / `escAttr` before
  `innerHTML` assignment.
- AI assistant output is rendered through an escape-first Markdown renderer:
  the entire response is HTML-escaped, then transforms operate only on safe
  ground. Code fences are extracted and re-inserted without further interpretation.
- Toast notifications escape their message string.

### Webhook destinations

- Outbound webhook URLs are validated for `http`/`https` scheme.
- Per-event toggles, CVE severity filters, maintenance-window suppression, and
  per-host "unmonitored" gating all apply uniformly to legacy single-URL and
  multi-destination configurations.
- The `webhook_block_local` setting (on by default, in **Settings → Security**)
  refuses POSTs to link-local and unspecified addresses, which covers cloud
  metadata services at 169.254.169.254. Loopback is allowed so a notifier running
  next to the server keeps working; send `webhook_allow_loopback: false` to
  `POST /api/config` to refuse it too. RFC1918 private networks are permitted —
  homelab Gotify / ntfy on the LAN is legitimate.
- **DNS-rebinding protected.** The webhook sender, the audit→SIEM forwarder, the
  OIDC discovery / token-exchange fetches, and the HTTP uptime
  monitor re-validate the *actual* peer IP at connect time, not just the address
  resolved during the pre-flight check — so a hostname that resolves to a
  permitted address for the check but an internal/metadata address for the real
  request is caught and refused. TLS verification (server name + certificate
  chain) is unaffected; the audit forwarder pins the verified TLS context for the
  connection it validated.
- **HTTP monitor SSRF.** The uptime monitor's `http`/`https` check
  validates its target through the shared per-IP classifier instead of a literal
  string-prefix blocklist (which missed IPv6 `[::1]`, integer/octal/hex-encoded
  IPv4, and DNS rebinding) and fetches through the connect-time SSRF guard above.
  Cloud-metadata / link-local is always blocked; loopback only when
  `allow_internal_monitors` is set; RFC1918 LAN stays allowed by design. See
  the latest `docs/security-review-*.md`.

### Patterns you save

Several settings take a regular expression that the server then runs on text someone else chooses: the log rules and the ignore patterns (the lines a host sends), the body regex
of a monitor and the extract regex of a flow step (the page a site returns), the enrolment rules (the name a host enrols with), the trap rules (the value a trap carries) and the
file check. The regular expression engine cannot be interrupted, so a pattern that backtracks without end would hold a worker until the application server ends it.

- Every place that saves such a pattern checks it first, and refuses it with the reason when it repeats a group that already repeats (`(a+)+`), when three wildcards that share
  characters follow each other (`.*.*.*`), or when it does not finish on a short run over crafted text (`(a|aa)+$`). The run happens in a separate process with a limit on its
  processor time.
- A rule for one host is refused the same way. A rule that is not a valid expression used to be left out of the list without a message; you now get the error.
- A pattern saved before 8.0.2 is checked for the first two shapes when it runs, and is left out when it fails. Save it again to see the reason.
- A page that a monitor fetches is searched in a separate process with a time limit when it is longer than 1,000 characters. A pattern that is fine on a log line can still be
  slow on a page of 500 KB.
- The log search, the log export and the log search of the AI assistant take a pattern from the person who types it, so they always run it in the separate process.

### CMDB vault

- AES-GCM with PBKDF2-HMAC-SHA256 600 000 iterations, 256-bit salts,
  96-bit nonces, canary blob for key verification without leaking ciphertext.
- The vault passphrase is **never persisted server-side**. The derived key is
  returned to the browser, sent back on every operation in the `X-RP-Vault-Key`
  header, and used to encrypt/decrypt in a single request scope.
- Vault keys do not appear in audit logs, debug logs, or backup exports.
- Only an administrator unlocks the vault (8.0.2), and a wrong passphrase, at the unlock and as the old passphrase of a change, counts against the account with the ladder of the sign-in: ten wrong
  ones in five minutes lock the account for ten seconds, then for longer, up to two hours. A locked account is answered 429 before the key is derived.

### Agent

- Runs as root by design (needs `dpkg` / `pacman` / `systemctl`), but every
  subprocess invocation uses the argv-list form — no shell injection — except
  the considered `exec:` command path, which is the agent's product feature.
- TLS verification is mandatory: `CERT_REQUIRED` + `check_hostname=True`;
  `http_post()` rejects non-HTTPS URLs at the function head.
- Self-updates are SHA-256 verified with `hmac.compare_digest` and applied
  atomically via `mkstemp` + `shutil.move`.
- **Opt-in mandatory signed updates**: create the marker file
  `/etc/remotepower/require-signed-updates` and the agent fails *closed* — it
  refuses any self-update unless a release public key is pinned *and* the download
  carries a valid signature. Without the marker the default is fail-open (an
  unsigned update is allowed when no key is configured), so this flips the
  posture for hosts that demand signed updates. A signed release that is older
  than the running agent is refused unless that host has an `allow-downgrade` file
  (`/etc/remotepower/allow-downgrade` on Linux and macOS, and in the data folder on Windows).
- **Post-quantum signatures** (8.0.3): updates and commands can carry an ML-DSA-87 signature beside the GPG one. A host that pins
  `release-mldsa.pub` requires both, and `require-pq-signatures` refuses anything without a valid ML-DSA-87 signature. From 8.0.4 that
  marker also declines custom scripts, host configuration and the other instructions no signature covers, as
  `require-signed-commands` does. See [fleet-management.md](fleet-management.md#post-quantum-signatures-ml-dsa-87).
- **The AI hunt treats the logs as untrusted** (8.0.4): off by default, it sends log lines only with **Send journal / log content** on,
  with credentials redacted and addresses as placeholders. A finding must rest on real lines, and blocking is a second opt-in with
  never-block and ignore lists. See [ai-hunt.md](ai-hunt.md) and the [threat model](threat-model.md).
- **A person with a login on a host cannot redirect the agent with a link** (8.0.2). The file manager and the Integrity Guard of the Linux agent open the folder that holds their target one name at a time
  from `/`, without following links, and act through that open folder, so a link swapped in after the check changes nothing. A restore of a quarantined file has to find the folder it recorded, and a
  link to nothing at its name counts as taken. A satellite finishes the TLS handshake of a connection on that connection's own thread, under the relay's request timeout, so one idle connection cannot
  stop the relay.
- A host keeps at most 512 log units and 16 MiB of log lines on the server (8.0.2), the oldest
  lines going first, so a host with a token cannot make the buffer of every host grow without
  limit. The heartbeat and the other agent routes cut every list at a cap of their own.
- Agent state files live in `/var/lib/remotepower/` (mode `0700`) with
  `O_NOFOLLOW` on every read and write. A `/tmp/` fallback exists for non-root
  deploys and uses the same anti-symlink hardening.
- Enrollment credentials are written with `O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW`
  at mode `0600` atomically — no race between create and chmod.
- Server-pushed log-watch paths are passed through a deny list (`/etc/shadow`,
  `/etc/sudoers`, any `.ssh`, `.gnupg` or `.aws` folder, private-key and
  certificate files such as `*.pem` and `*.key`, the agent's own configuration
  and state, `/proc/`, `/sys/`, `/dev/`, and more) with `realpath()` resolution
  so symlinks cannot bypass.

### Backup export

- Backup exports redact every secret field: webhook URLs, Pushover tokens,
  SMTP passwords, LDAP bind passwords, Proxmox API tokens, AI provider keys.
  The redacted backup can be safely shared with support. Since 8.0.2 this holds for every store in it, not only the settings: credentials of any store are masked,
  and the audit-chain keys, the settings history and the failed-delivery queue are left out. With `RP_CONFIG_KEY` set, the settings, every earlier revision of them and the
  queue of failed deliveries are sealed at rest, including the addresses and header values the name-based rule did not know.

### nginx hardening (shipped config)

- Strict security headers: `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: strict-origin-when-cross-origin`, `Permissions-Policy` denying
  geolocation/camera/microphone, `Cross-Origin-Opener-Policy` and
  `Cross-Origin-Resource-Policy: same-origin`,
  `X-Permitted-Cross-Domain-Policies: none`, `X-XSS-Protection: 0` (the legacy
  filter off, as OWASP recommends) and `frame-ancestors 'none'` in CSP.
- `server_tokens off` — no nginx version in responses or error pages.
- Unknown paths return 404 rather than the dashboard (the dashboard navigates by
  `#fragment`, so no route needs a catch-all).
- Methods on `/api/` restricted to `GET POST PUT DELETE PATCH`.
- Request body capped at 2 MB on every route but one: the upload of a backup archive to `POST /api/backup/restore` has its own location with 64 MB and a 60-second idle timeout. The application
  reads a body over 2 MB only for a request that carries a session or a key, and on the restore only for the administrator of the installation (8.0.2). Do not raise `client_max_body_size` for the
  whole server to upload a backup. If a sender with no session or key must post more than 2 MB at once (a syslog or flow batch) and your nginx allows it, set `RP_PRE_AUTH_BODY_LIMIT_MB` in the
  environment of the app server: it widens what such a request may send on every route but the restore, and the worker's error log names the requests that were answered without their body.
- Static `.json` and `.tmp` files denied (defence against accidental data-dir exposure).
- The `/cgi-bin/` path is denied as a static location (defence in depth — the
  Python backend lives there but is only ever imported by gunicorn, never
  served over HTTP, so its URL should never resolve to a static file).
- HSTS commented out — uncomment after HTTPS is fully tested.

### Internet-facing access control

Authentication (session token / API key, rate-limited login, optional 2FA) is
the primary control on every API call. If the instance is reachable from the
public internet, consider **also** restricting `/api/` by source IP — or
fronting it with a VPN / SSO proxy. The static dashboard shell can stay public;
`/api/` is the sensitive surface. Keep an allowlist in an include file and pull
it into each `/api/` location:

```nginx
# /etc/nginx/snippets/rp-allowlist.conf
allow 203.0.113.7;     # admin IP
allow 10.0.0.0/24;     # LAN / VPN range
deny  all;
```

**Caveat:** agents POST to `/api/heartbeat` (and enroll / download), so the
allowlist **must include every agent's source IP** (your LAN/VPN) or they stop
reporting. If agents roam on arbitrary public IPs, don't blanket-allowlist
`/api/` — rely on the built-in per-host token auth and put the admin surface
behind a VPN/SSO instead. Never IP-restrict `/api/csp-report` (you'd lose CSP
reports from real browsers). The shipped `server/conf/remotepower.conf` carries
this guidance inline.

## Security testing

RemotePower is reviewed and scanned on an ongoing basis:

- **Manual security reviews** of the server and agent every release
  (see the `docs/security-review-*.md` files; latest:
  [security-review-8.0.2.md](security-review-8.0.2.md)).
- **SAST** — **CodeQL** with GitHub's query suites (also run on every push),
  [Bandit](https://bandit.readthedocs.io/), [semgrep](https://semgrep.dev/),
  [gitleaks](https://github.com/gitleaks/gitleaks) and an undefined-name check.
- **DAST** — [nmap](https://nmap.org/), [Nikto](https://github.com/sullo/nikto),
  [Nuclei](https://github.com/projectdiscovery/nuclei) and
  [Wapiti](https://wapiti-scanner.github.io/) against nginx running the shipped
  configuration; earlier releases also ran [OWASP ZAP](https://www.zaproxy.org/).

The most recent run reported **no exploitable findings** after the fixes in
that release's review — only informational results and scanner false positives,
such as technology fingerprints matching product names in the interface text.

If you find a security issue, please report it **privately** via GitHub's
[**"Report a vulnerability"**](https://github.com/tyxak/remotepower/security/advisories/new)
(see [SECURITY.md](../SECURITY.md) for the full policy and response window) —
rather than opening a public issue.

**Supply chain.** Release tarballs are published with a SHA-256 checksum and a
detached **GPG signature** (`.tar.gz.asc`); the signing key fingerprint is
`E7B5AD456728B8462A8B54BFD488AF115D2CCDBF`. AUR packages PGP-verify that
signature at build time, and the agent self-update can be pinned to require a
signed binary (fail-closed).

The **container images** are signed too — for most people the image is what
actually runs. They use **cosign keyless
signing** (Sigstore) rather than a key, because the reason the GPG key is kept
local is that CI must not hold a signing key, and putting a cosign key in CI
would reintroduce exactly that. The signature is bound to the release workflow's
OIDC identity, so verification asserts *which workflow in which repository*
built the image:

```bash
cosign verify ghcr.io/tyxak/remotepower:latest \
  --certificate-identity-regexp '^https://github.com/tyxak/remotepower/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Both flags matter. A bare `cosign verify` accepts a signature from *any*
identity, which for a keyless signature means anyone with a GitHub account —
it proves the image was signed, not by whom, which is not a check. Images are
signed **by digest**, so the `latest` and `X.Y` tags resolve to the same signed
digest as the exact version; the images also carry SLSA build provenance.

## Threat model

**In scope:**

- Anonymous internet attackers reaching the dashboard
- Cross-site attackers attempting CSRF / XSS / framing
- Local non-root users on a managed host attempting privilege escalation via
  the agent
- Compromised or malicious server attempting silent exfiltration via
  agent-side controlled inputs (log-watch paths, etc.)
- MITM attackers attempting to inject into agent ↔ server traffic
- Cred-stuffing / brute-force against login and admin-password re-prompt

**Out of scope:**

- A fully compromised server with root access — by design, the operator has
  shell-level control over every agent. Root-on-server = root-on-agents. We
  defend against silent-exfil pivots, not against intentional misuse.
- A fully compromised admin session — once an attacker has a valid `X-Token`,
  they are the admin. We log everything to the audit log so the operator can
  see what happened, and the WebTerm flow requires admin-password re-prompt to
  raise the bar for that specific privileged action.

## Operator hardening checklist

Recommended for production deployments beyond the secure defaults:

- [ ] Run behind HTTPS with a valid certificate (Let's Encrypt is fine).
- [ ] If internet-facing, restrict `/api/` by source IP (allowlist include) or
      front it with a VPN/SSO — see "Internet-facing access control" above.
      Include your agents' source IPs in the allowlist.
- [ ] Uncomment the `Strict-Transport-Security` header in
      `server/conf/remotepower.conf` once HTTPS is verified.
- [ ] Enable the `limit_req` rate-limit zones at the nginx level — the config
      ships with commented-out examples.
- [ ] If the server made its own first account (the AUR package, a manual start), sign in as `admin` with the password in
      `first-run-admin-password`, choose your own, and check that the file is gone (a banner reminds you to change it).
- [ ] Enable TOTP 2FA for every admin account: **Settings → Security → TOTP**.
- [ ] Rotate or expire any API keys you no longer use.
- [ ] If your deployment must never POST webhooks to the server's own loopback
      address, send `webhook_allow_loopback: false` to `POST /api/config`
      (`webhook_block_local`, which covers cloud metadata, is already on).
- [ ] Configure a daily backup destination (built-in scheduled backup,
      **Settings → Backups**) and verify the redacted export can be restored.
- [ ] Review the audit log on a schedule — `/api/audit-log` or
      **Settings → Security → Audit log**.
- [ ] If using LDAP/AD, set `ldap_tls_verify: true` and provide a trusted CA;
      only set to `false` for known-self-signed internal directories.
- [ ] If using the CMDB vault, set a passphrase that meets the complexity
      gate (≥ 12 characters, 2 of 4 character classes) and **store it
      separately** — RemotePower cannot recover it.
- [ ] **Encrypt the control-plane host's own disk.** The data directory holds
      every host token, the CMDB credential vault, API-key hashes and the
      backups — a stolen or decommissioned disk hands over the fleet, and no
      application-level control can undo that. **Settings → Security posture**
      reports the state of the volume `RP_DATA_DIR` sits on; a host
      that cannot see device-mapper — a container, typically — reports
      "cannot be determined" rather than a finding, so check the underlying
      host yourself in that case.

---

← [Back to docs index](README.md) · [Back to main README](../README.md)
