# Security review — v8.0.2

8.0.2 adds a lot to pages that already existed: enrolment tokens for many hosts, password rules, Windows and macOS software lists, the Windows build, shares, TPM,
registry checks, persistence and event log rules, a Linux host's refresh of its package lists and its list of what its agent can see, a CVE scan that says what it checked, and
per-host kernel findings. This review asked two questions. The first was what each of those can be made to do that it should not. The second was where a rule the code
already had, and applied in most places, was missed in one or two. Six reviewers each took one area (the API surface, the pages, Threat Intel, the agents, the vulnerability
pages and the stores) and ran every claim against a seeded copy of the product, never against an installation anyone uses. Their reproductions were then run again on the
final tree, and that second run found nine more things the first had not reached.

Most of what it found is **not new in this release. It is in 8.0.0**, which is the version in production, and in most cases in 7.5.0 too. Each finding was run against the
8.0.0 code, and the ones that only exist in code new in this release are marked below. That is why the Security section of the release notes is long, and why
the 8.0.2 entry in the [changelog](../CHANGELOG.md) says what to do after you update.

It found **fourteen High issues, twenty-three Medium issues and twelve Low issues in the first run, and seven Medium and two Low issues more in the second. Every one of
them is fixed.** Nothing rated Medium or higher is open. The tests written for this review fail on the code without its fix. The list of things that are not attacks and stay as
they are is at the end.

Twenty-six more rounds followed, each by someone who had not written what they read. They have a section each below: a last read of the newest commits and of the two newest features, a penetration test
of the product as a person who holds an administrator's session and not their password, a read of every store and every route for whose data the caller may touch (the access findings), two
passes made from the code itself (the scanners and the lists made by syntax tree, and the guides and the data checked against the code), a read of everything that changed after the penetration
test, and twenty-two reads of the fixes of that read. Every finding of them is fixed too. This is the count of each round:

| Round | Findings (high / medium / low) |
|---|---|
| The first run and the second | 14 / 30 / 14 |
| The last read and the second read | 0 / 12 / 33 |
| The penetration test | 3 / 15 / 9 |
| The access findings | 4 / 22 / 8 |
| The scanners and the lists made from the code | 0 / 6 / 5 |
| The guides and the data checked against the code | 0 / 1 / 10 |
| The read after the penetration test | 1 / 12 / 9 |
| The read of the fixes | 5 / 11 / 5 |
| The second read of the fixes | 1 / 6 / 6 |
| The third read of the fixes | 2 / 3 / 1 |
| The fourth read of the fixes | 1 / 5 / 5 |
| The fifth read of the fixes | 0 / 4 / 2 |
| The sixth read of the fixes | 1 / 1 / 3 |
| The seventh read of the fixes | 1 / 2 / 2 |
| The eighth read of the fixes | 1 / 1 / 1 |
| The ninth read of the fixes | 0 / 2 / 3 |
| The tenth read of the fixes | 0 / 3 / 1 |
| The eleventh read of the fixes | 2 / 6 / 2 |
| The twelfth read of the fixes | 1 / 4 / 3 |
| The thirteenth read of the fixes | 1 / 5 / 2 |
| The fourteenth read of the fixes | 0 / 6 / 1 |
| The fifteenth read of the fixes | 0 / 3 / 5 |
| The sixteenth read of the fixes | 1 / 5 / 3 |
| The seventeenth read of the fixes | 0 / 6 / 3 |
| The eighteenth read of the fixes | 0 / 4 / 1 |
| The nineteenth read of the fixes | 0 / 9 / 5 |
| The twentieth read of the fixes | 0 / 3 / 2 |
| The twenty-first read of the fixes | 0 / 1 / 4 |
| The twenty-second read of the fixes | 0 / 0 / 7 |
| All of them | 39 / 188 / 155 |

The last read counts what each reviewer reported, and four pairs of its findings name one problem twice. One finding of the last read is rated Low to Medium and is counted as Low here. One finding of the third read of the fixes
is rated High by one reader and Medium by the other (a tenant defines a smart group that the operator's scope names), and both readers found it: it is counted once, as Medium.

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
| `GET /api/scripts`, `GET`, `PUT` and `DELETE /api/scripts/<id>`, `POST /api/scripts/<id>/dry-run`, the assistant's executor catalog | a script of the operator's organisation is "not found" for the account of a tenant | the operator's organisation and the platform operator; a tenant's own scripts stay its own |
| `GET /api/report/archive`, `GET /api/report/evidence`, `GET /api/fleet/health/history`, `GET /api/compliance/baseline`, `GET /api/home` | the report archive, the compliance history and the fleet-wide compliance percentage need a caller that nothing limits; the health history is built from the caller's own hosts | a caller with no role scope, no key scope and no tenant isolation; everyone else gets less, and `limits` in the evidence pack says what was left out |
| `GET /api/fleet/health`, `GET /api/metrics`, the Security Advisory, the compliance report | the figures are worked out over the caller's own hosts; the certificate targets and mail domains of the operator read "Not assessed" | every signed-in role, for its own hosts |
| `POST /api/devices/<id>/containers/action`, `.../uninstall-agent`, `.../drift/fetch_content`, `POST /api/upgrade-device`, `POST /api/acme/<id>/issue` (renew and revoke too), `POST /api/backup-jobs/<id>/run` | answer 409 for a quarantined host or an agent in audit mode and 503 in maintenance mode, and queue nothing | the roles that could use them before |
| `GET` and `POST /api/snmp/trap-rules`, `PATCH` and `DELETE /api/snmp/trap-rules/<id>`, `POST /api/snmp/trap-rules/test` | a tenant's users are refused; a key or role limited to some hosts makes a rule for its own hosts only, and a rule with no host answers 403 `beyond_key_scope` | the platform operator |
| `GET /api/devices/<id>/host-config`, `.../host-config/current` | the text goes to an administrator; anyone else gets the verdict and `redacted: true` | a signed-in role, for hosts it may see |
| `GET /api/host-config/export`, the IaC Generator | secrets of every shape are masked on the host and again on the server | the export: a signed-in role for hosts it may see; the generator: an administrator |
| `POST /api/config` and the routes behind "managed by the platform operator" | a key or a role limited to part of the fleet answers 403 `beyond_key_scope`, with tenant isolation on or off | an administrator with no limit; with tenants, the platform operator |
| an API key made before 6.1.1 | the first request ties it to the tenant of the account its label names; with tenants and no such account it answers 401 and is switched off, with `disabled_reason` in the key list | the key's owner |
| `GET /api/integrations/status` | each result goes through the whitelist and the sanitizer of `GET /api/integrations` | a signed-in role of the operator's organisation |
| `POST /api/devices/<id>/log-sweep/diagnose`, `POST /api/mitigate/<id>/ai/<alert>` | answer 409 `ai_privacy_switch_off` while "Send journal / log content" or "Send command output" is off | a role that may write, as before |
| the LDAP sign-in | a directory group that maps to administrator does not make an account of the default tenant the platform operator; the refusal is `ldap_role_promotion_refused` in the audit log | everyone who signs in through the directory |
| WG Access (the helper that writes the nftables rules) | each tunnel has an input chain: a client reaches the dashboard's ports, ping, the tunnel's resolver and the hosts the Reach names, and nothing else on the server | a client of a tunnel |
| `GET /api/scripts/<id>`, `GET /api/custom-scripts/<id>`, `GET /api/cmd-library`, `GET /api/ansible/playbooks` | the text goes to an administrator and to a role that may run it (`command` or `script` for a saved script, `command` for a snippet, `script` for a playbook); the text of a monitoring script goes to administrators only; anyone else gets the record without it | a signed-in role |
| `DELETE /api/automation/rules/<id>`, `DELETE /api/autopatch/<id>`, `DELETE /api/maintenance/<id>`, `DELETE /api/rollouts/<id>` | a key or role limited to part of the fleet removes only what stays inside that part, and gets 403 `beyond_key_scope` for the rest | an administrator, within its scope |
| `POST /api/cmdb/vault/unlock`, `POST /api/cmdb/vault/change` | the unlock is for administrators; a wrong passphrase counts against the account with the sign-in ladder and is answered 429 once the account is locked | an administrator |
| `DELETE /api/devices/<id>`, `POST /api/devices/bulk-delete`, `POST /api/wol`, `POST /api/reboot`, `POST /api/shutdown`, the Proxmox actions | write an audit entry | the roles that could use them before |
| `DELETE /api/tickets/<id>` | removes the attachment files of the ticket's messages | the roles that could delete a ticket before |
| `POST /api/taxonomy/groups/rename`, `/merge` and `/delete` | `orphan_references` counts only the auto-patch policies and rollouts that the caller's own tenant made | an administrator, for its own hosts |
| `POST /api/schedule` and `PUT /api/schedule/<id>` | a one-shot time is at most 20 years ahead | an administrator |
| `POST /api/mcp/acknowledge_alert`, `.../reboot_device`, `.../run_saved_script`, `.../force_package_scan`, `.../force_acme_rescan` | answer with the MCP module off, as they did before 8.0.0 (the module's prefix had taken them); every other route under `/api/mcp` is still the module's | an API key of the `mcp` role |
| `GET`, `POST` and the rest of `/api/config/declarative`, `GET /api/webhook/log`, `GET /api/webhook/dlq` | a key limited to part of the fleet answers 403 `beyond_key_scope`, reads too | the platform operator (an administrator with no limit; with tenants, the operator's organisation) |
| every write to the operator organisation's own data (`/api/links`, `/api/calendar`, `/api/monitor`, `/api/sites` but its delete, `/api/contacts`, `/api/incidents`, `/api/integrations`, `/api/proxmox`, `/api/na-suppress`, `/api/portal`, the business pages, and the rest of `_OPERATOR_ORG_ROUTES`) | refused to an administrator key or role limited to part of the fleet (403 `beyond_key_scope`); the browser's own beacons, the RAG search, the delete of a site and the pin of a patch snapshot stay open | an administrator with no limit, in the operator's organisation |
| `PUT /api/autonomy/policy`, `POST`, `PATCH` and `DELETE` of `/api/cve/campaigns`, `POST /api/cve/scan` with no `device_id`, `POST /api/inbound-webhooks` with no host | refused to a key limited to part of the fleet | an administrator with no limit |
| `POST` and `DELETE` of `/api/scoped-credentials`, `GET` and `POST` of `/api/cmdb/break-glass` | a key limited to part of the fleet stores and deletes only a credential that its scope covers, and sees and signs only a request about a host in its scope | an administrator, within its scope |
| `GET /api/tickets`, `/api/tasks`, `/api/alert-mutes` and a ticket's own routes | a role or key limited to part of the fleet sees only what names a host in its scope, or no host | a signed-in role, for its own hosts |
| `GET /api/backup-jobs` | the `command` and `spec` of a job go to an administrator and to a role with the `command` permission; the rest get `content_hidden` | a signed-in role |
| `POST /api/scans` and `POST /api/scan-schedules` with `scan_target_id`, and `POST /api/scans` with `vhost` | a verified external target is the platform operator's: a tenant's account and a key limited to part of the fleet answer 403, before the name is looked up | the platform operator |
| a body over 2 MiB on any route (in practice `POST /api/backup/restore`) | read into memory only for a request with a session or a key; on the restore, only for the administrator of the installation; a folder's archive that the agent sends in pieces is the one body over 2 MiB that needs no header | the administrator of the installation on the restore, a signed-in caller elsewhere |
| the typed site of a rollout ring, the bulk edit and the other boxes that take a site | a tenant's box takes no site (the operator's sites are not its to name) | the operator's organisation |
| `/api/me/...`, `/api/my/...`, `/api/ui-prefs`, `/api/push/...`, `/api/webauthn/...`, `/api/favorites`, `/api/activity/clear`, and `POST /api/apikeys` | a request authenticated by an API key answers 403 `account_routes_need_a_person`; the label of a key that a tenant's administrator or a caller with a scope makes starts with `key:`, and so does the label of a key that a scope or a tenant limits when it is the name of an account; `GET /api/me` reads no account for a key | a signed-in person; the operator names its keys as it likes |
| `PATCH` and `DELETE` of `/api/smart-groups/<name>`, `POST`, `PUT` and `DELETE` of `/api/custom-scripts`, `PATCH` and `DELETE` of `/api/device-profiles`, every route of `/api/patch-snapshots`, `PUT /api/roles/<name>` | refused to a key or a role with a scope (the role: unless its stored scope is inside the key's); applying a profile to hosts of its own stays open | an administrator with no limit |
| `POST` and `DELETE` of `/api/cve/ignore` with a `global` record or a host beyond the scope, the list of accepted risks, `POST /api/logs/ack` with `scope: fleet` and its delete | the operator's records are not made, lifted or listed beyond the key's scope | an administrator with no limit |
| the alerts that name no host, `DELETE /api/alerts`, `DELETE /api/ai/incident-memory`, `DELETE /api/autonomy/receipts`, `POST /api/ignored` and `/api/ignored/remove` of an item that names no host | read, not changed, by a caller with a scope | an administrator with no limit |
| `POST /api/rollouts/<id>/pause` and `/cancel`, `POST`, `PUT` and `DELETE` of `/api/tasks` | the rollout must be inside the key's scope; the host of a task is in the caller's reach, and a task with no host is changed by whoever made it | an administrator with no limit; a signed-in role for its own hosts |
| `POST /api/enroll/pin`, `POST /api/enrollment-tokens`, `POST /api/devices/agentless`, the list and the revoke of enrolment tokens, the list, edit and delete of inbound tokens, `GET` and `DELETE` of a saved query | a PIN is refused; a token or a host needs labels inside the scope and a token places its host without the operator's rules; a caller with a scope lists and revokes the tokens that such a caller made and sees the inbound tokens pinned to its own hosts; the private queries of others are not an administrator's | an administrator with no limit |
| `POST /api/confirmations/<id>/approve`, `POST /api/cmdb/break-glass/<id>/approve` | refused to a request that an API key authenticates (403 `second_signature_needs_a_person`): a key that the requester made was "a different admin"; rejecting stays open | a signed-in person other than the requester |
| `POST /api/logs/ack` with `scope: fleet` or `device_id: "*"`, and the delete of such an acknowledgement | the platform operator's: a tenant's administrator and a caller with a scope are refused, and a caller with a scope names only a host that exists (`strict` host check, 404) | the platform operator |
| `PATCH /api/devices/<id>/pdu` | which smart plug a host is wired to: refused to a tenant's administrator and to a caller with a scope; switching a host through it is as before | the platform operator |
| `POST` and `PUT` of `/api/maintenance` with `public: true` | refused likewise; the public status page announces only a window that the operator owns, one made before included | the platform operator |
| `POST` and `PUT` of `/api/automation/rules` with a `run_script` action, and the rule when it fires | the script has to be one that the caller may see (`script_id not found`), and a rule runs only a script that the tenant that owns it may use | the scripts of the owner of the rule |
| `POST /api/smart-groups` | a caller with a scope does not make a group of a name that a role, a key, a rule, a policy, a rollout or a window names (answered as a name that is taken) | an administrator with no limit; a tenant's administrator |
| `POST /api/itsm/in/<token>` | a tenant's token (pinned to one of its hosts) closes the alerts of that tenant's hosts only, and counts only those | the operator's token closes any |
| `GET /api/exposure`, `POST /api/exposure/mute` | the list of mutes holds the rules that name a host the caller sees; the rules for every host are the operator's, and the rules of a host go when the host is deleted; the limit is the one of the organisation that counts the rule | the platform operator |
| every route that stores a row under a limit, and the ring of stored scans | the limit is counted over the caller's own organisation's rows (`_org_count`), and a new scan evicts that organisation's oldest finished scans | each organisation, for itself |
| `POST /api/tickets`, `POST /api/tickets/<id>/email` | a ticket carries the tenant of the caller that opened it; a tenant mails the people who have written to the ticket by e-mail (the address that the mailbox poller read from the whole From line) and no one else, and the satisfaction survey of a tenant's ticket goes to such a person only | the operator and its staff mail anyone |
| `POST /api/users`, and the accounts that single sign-on, SCIM and LDAP make | an account is not made with a name that the product writes for its own rows (`email`, `schedule`, `automation`, `system` and the like), and an account that has one from before is not read as the owner of such a row | no one: the names are taken |
| `POST /api/my/notify-prefs`, and the mail that goes to the address in it | the address of a tenant's account is kept (it says which account a mail to the ticket mailbox is from), and nothing is mailed to it until the platform operator turns that on (`tenant_personal_email`, off by default); the page says so | the operator's own accounts |
| `PUT` and `DELETE` of `/api/maintenance/<id>` | a tenant's administrator changes the windows that its tenant owns, and is shown the operator's and cannot change them (404); the text for the status page is refused with or without `public` | the owner of the window; the platform operator |
| `GET`, `PUT` and `DELETE` of `/api/tasks`, and `POST /api/tasks` | a task that names no host belongs to the tenant of its maker (`tenant_gate`, or the maker's account for a task made before); a tenant reads and changes its own board | the owner; the platform operator reads all |
| a smart group named by a scope, a ring or a window | a group that a tenant made holds that tenant's hosts only (`_smart_group_applies`); the operator's group matches every host that its rules match; the rings of a rollout and of an auto-patch policy count as names in use | the platform operator for a group of the operator's |
| `POST /api/apikeys`, `POST /api/confirmations/<id>/approve`, `POST /api/cmdb/break-glass/<id>/approve` | a key with the administrator role stands for the person who made it (`created_by_person`): that person does not approve what the key asked | a different person; an `mcp` key stands for nobody |
| `DELETE /api/scans/<id>` | a caller that a tenant or a scope confines deletes only a scan of a host it sees (404 for an address and for a host that is gone) | the platform operator |
| `POST /api/cmdb/vault/checkout`, `POST /api/alerts/<id>/ai-triage` and its `/feedback` | the credential has to be the host's; an alert that names no host is not rated or re-triaged by a caller with a scope | an administrator; an alert in the caller's reach |
| writes to the operator's own records, the calendar among them | refused to every caller with a scope, a role that is not an administrator included (time entries are the person's own) | an administrator with no limit |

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
Medium and 19 Low (four pairs name one problem twice). All of them are fixed. Four of them are older than this release and are in the Security section of the 8.0.2 entry in the [changelog](../CHANGELOG.md):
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
against a seeded copy of the product, behind the nginx files that ship with it, on one machine. Nothing else was touched. It found three High issues, fifteen Medium and nine Low. All
are fixed, and each has a test that fails on the code without the fix. Three of them are in the agents and the satellite and were found first: a link that a person on a host puts on a path
the agent acts on, and a connection that does nothing. The file manager of the Windows agent had the same fault as the Linux one and was fixed after them.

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
- **A person with a login on a host could make the agent, which runs as root, move a file or write one wherever they chose.** Integrity Guard watches folders for new and changed files
  and can quarantine them: the Linux agent moves the file into a vault that only root reads, and the Restore button puts it back. Both worked on the path as text, after checking it. A person
  who owns a folder on that path could rename it away and put a link with its name in its place. The test did that three ways against the old agent. A new file called `passwd` in a watched
  folder, the folder swapped for a link to the folder that holds the real `passwd`: the real one went into the vault. A quarantined file restored after its folder was replaced by a link:
  it was written into the folder the link named. A link to nothing at the file's own name: a rename replaces a link but a copy opens it, so with the vault on another file system the
  restore wrote the person's file to whatever the link named, a cron entry or an `authorized_keys` file among the places. The agent resolves the folder once, opens it without following
  links, and moves the file by its name inside that open folder. A restore has to find the folder it recorded when the file was taken, and puts the file back with a hard link, or with an
  exclusive create across file systems, so anything that stands at the name, a link to nothing included, counts as taken. A record kept by an older agent has no folder and is used only when no
  link stands on the path. A web root that is itself a link (`/var/www` to `/srv/www`) still works. Update the Linux agent. In 8.0.0.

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

- **The file manager of the Linux agent followed a link that a person on the host swapped in after its check.** The agent resolved the path, checked the result against the allowed folders, and
  then opened the resolved text. The kernel resolves a text again at every open, so a person who owns a folder on the way (their own `~/.ssh`, a folder in a web root, a directory under
  `/var/lib/<service>`) could rename it away and put a link with its name in its place between the check and the open. The write, the upload, the delete, the new folder, the read and the list
  then followed the link as root. In the test an operator's write for one user's `~/.ssh/authorized_keys` landed in `/root/.ssh`. The agent opens the folder that holds the target one name at a
  time from `/` without following links, and every operation goes through that open folder. A link on the way makes the open fail and the answer says so, and a swap after the open changes
  nothing. A name that is taken is looked at without following it, so a link to nothing counts as taken for an upload that may not overwrite. Update the Linux agent. In 8.0.0.

- **The file manager of the Windows agent could be sent somewhere else by a local user.** The agent on a Windows host works as SYSTEM. To open a file for the file manager it resolved the path,
  checked the result against the folders you allow, and then opened the resolved text. Windows resolves a text again at every open, so a person who owned a folder on the way (a profile is
  enough) could replace that folder with a junction between the check and the open, which needs no special right. The agent then read, wrote, uploaded, deleted or created something wherever the
  junction pointed. Two more faults came with it: a link planted at the name of the temporary file carried the bytes of a write to its target, and an upload that must not overwrite replaced a
  name held by a link that led nowhere. The Linux agent had the same fault and is fixed above. The File manager page builds Linux paths only, so it does not send these commands to a Windows
  host today, and the agent no longer depends on that. The agent now refuses a link, a junction or a mount point at an allowed folder or anywhere below it. It asks Windows where an open file
  really is before it reads or writes a byte, and refuses unless that is the path you asked for. A write goes to a temporary file with a random name that is created exclusively, checked before the
  bytes go in and again before it replaces the target. A read returns nothing when the name no longer stands for the file that was read. Deleting a link removes the link, and a listing shows a
  junction as a link. A race test that swapped the folder 267,000 times while 140,000 requests were answered let none through; the old agent returned the protected file to about one read in
  eight and wrote outside the allowed folders for about one write in six. Update the Windows agent. In 8.0.0. The Windows call that asks where a file is was written from its documentation and
  checked with a stand-in on Linux: it was not run on a Windows host, and a file manager that refuses every request is the first thing to look for after the update.

- **One client that sent nothing could stop the satellite's relay for every agent behind it.** A satellite relays the agents of a network segment that cannot reach the server. When it serves TLS,
  the handshake of each new connection ran inside `accept()`, in the one thread that accepts, with no time limit. A client that opened a connection and said nothing held that thread, and with it
  every other connection to the port. In the test a second request waited the full six seconds and failed while one idle connection was open. The handshake runs on the first read now, in the
  thread of its own connection and under the relay's 60 second request timeout, and a handshake that fails is dropped without a traceback, so a client that sends plain HTTP to the port no
  longer fills the log. Update the satellite. In 8.0.0.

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

## The access findings

The first rounds kept finding one kind of mistake: a route that asks who the caller is and not whose data the caller is about to touch. A later read asked that question of every store and
every route, and not of the ones it happened to open. It listed the code by syntax tree and printed the ratio, and then drove the real routes as the callers the rule is about: an
administrator of one tenant, a viewer, a role limited to one group and a key limited to one group. Each finding was reproduced as one of those callers before it was fixed, and each has a test
that fails on the code without the fix. Most of the tests also read the source for the rest of the class: they fail when a new function reads or writes the store without asking the
question, unless the function is listed with the reason.

| Area | Findings (high / medium / low) | Closed |
|---|---|---|
| Saved scripts | 1 / 0 / 0 | the operator's scripts, read, run and overwritten by a tenant |
| API keys | 2 / 3 / 0 | a key made before the tenant stamp; a key limited to part of the fleet changing the settings of the installation and deleting what reaches every host, and deleting accounts, keys and roles, ending every session and writing what only the platform operator touches; the same key putting a host into another scope by a label |
| Hosts made by hand | 0 / 1 / 0 | the host that a tenant's administrator added, which belonged to the operator |
| Reports and figures | 0 / 2 / 0 | the report archive and the fleet history; the advisory, the compliance report and the metrics scrape |
| Commands | 0 / 1 / 0 | quarantine, audit mode and maintenance mode, asked in one place |
| Rules and configuration | 0 / 2 / 0 | the SNMP trap rules; the text of a host's configuration |
| Integrations and sign-in | 0 / 2 / 0 | the integrations status; the directory group that maps to administrator |
| The network | 0 / 1 / 0 | what a WireGuard client reaches on the server that runs the tunnel |
| The assistant | 0 / 2 / 0 | the privacy switches; the module switches |
| Stored code and the vault | 0 / 2 / 0 | the text of saved scripts, monitoring scripts and snippets for every role; the vault passphrase with no limit on guesses |
| The audit log, tickets and groups | 0 / 0 / 3 | the deletion of a host and the power commands; the files of a deleted ticket; the count of the operator's objects on the groups page |
| Needs Attention | 1 / 0 / 0 | the items that named a host by its name, and the ignore that hid the items of other tenants |
| The first start and the modules | 0 / 2 / 0 | the account `admin` with the password the documentation named; the routes and timers of a module that is switched off |
| The SSH gateway | 0 / 2 / 0 | the host's switch that did not close an open tunnel; the permission that also planted keys |
| Watched files and settings | 0 / 2 / 0 | the stored text of watched files for every role; the switch of the IP allowlist, switched off with no fresh sign-in |
| Limits, transport and the audit log | 0 / 0 / 4 | the AI provider reads; the DMARC mailbox's password on a plain connection; the error reports with no sign-in; the downloads that left no audit entry |
| The user list | 0 / 0 / 1 | the roster of accounts, with their roles and second-factor state, for a read-only role |

### High

- **A tenant's administrator could read, run and overwrite the operator's saved scripts.** A script that the platform operator saves belongs to no tenant, and so does a script whose author's
  account is gone. The script library treated such a script as shared. Every signed-in user of every tenant could list it and read its body, the assistant's executor catalog offered it, and a
  tenant's administrator could put it in a schedule, a batch run or a rollout of its own hosts, and could edit or delete it. The operator's own schedules, rollouts and rules then ran the
  tenant's text as root on the operator's hosts. A script body is code that often carries credentials, and a check script that was assigned to no host was readable by anyone for the same
  reason. A script that nobody owns belongs to the operator's organisation now: only its users and the platform operator can see, run or change it, and everyone else gets "not found" in every
  route and in the assistant's executor catalog. A tenant keeps its own scripts, and a check script records its tenant when it is made. What the server runs on its own is held to the same rule:
  a scheduled command is checked against the tenant of the account that made the job, and a rollout ring against the tenant the rollout was made for, so a job or a rollout that a tenant made
  earlier with the operator's script stops running it. **Behaviour that changed for the operator:** a script you saved was visible to every tenant before 8.0.2 and is not any more. A tenant
  that needs it saves its own copy. In 8.0.0.
- **A key made before the tenant stamp could see the hosts of every tenant.** A key made since 6.1.1 carries the tenant of the administrator who made it. A key made before that carries none,
  and its tenant was worked out at every request from the free-text `user` label on the key: the tenant of the account that has that name at that moment, and the platform operator's when no
  account has it. The test drove three cases on an install with tenants. A key with the default label `api`, which no account bears, saw the hosts of every tenant. A key named after the
  administrator of a tenant was confined to that tenant until the account was deleted, and then saw every tenant. A key named after a tenant's viewer followed a new account of that name, made in
  another tenant, into that tenant. The routes that manage keys told another story and treated the same key as the default tenant's, which is the operator's organisation. The first request with such a key ties it to a tenant now:
  the tenant of the account its label names at that moment, stored on the key. When tenant isolation is on and no account has that name, nothing says who made the key, so it is refused with 401
  and switched off, and the reason is on its record, in the key list and in the audit log. With isolation off nothing changes. **Behaviour that changed for the operator:** a key from before 6.1.1
  that names no account stops working on an install with tenants, and you make a new one. In 8.0.0.
- **A key limited to part of the fleet could change the settings of the whole installation.** The scope of an administrator's key confines the hosts it sees, the keys and roles it makes, and the
  rollouts and rules it sets going. The settings were left out. Driven with an administrator key limited to one group, fifteen routes that write the settings of the installation were tried and
  most answered 200: the Threat Intel provider keys, blocking and reporting for every host, the shared lookup quota, the Cloudflare list, `POST /api/config` (the webhook, the SIEM and metrics
  destinations, the proxy trust, maintenance mode), the AI provider and its key, the signing key, the report destinations, the metrics push target and a Terraform run on the server. Only the
  read side of Threat Intel refused the key. A key limited to one group could read the data of every host through a destination of its own, and send every other group's alerts there. One
  question and one refusal decide it now, in the helpers that the routes of the installation's settings already share, so a route added behind them is covered without a change. A key or a role
  limited to part of the fleet is not the platform operator, with tenant isolation on or off, and gets 403 with `beyond_key_scope`. A caller with no limit is not affected. **Behaviour that
  changed for the operator:** if a script changes settings with a key that has a scope, make a key without one for that. In 8.0.0.
- **A tenant could read about, and hide, the items of another tenant's hosts.** Two tenants that each had a host called `web01` shared one Needs Attention item, and a tenant's administrator could hide
  any item of the installation. The digest gave each item the id of the first host with that name. With two hosts of one name, a tenant read "offline" about the other tenant's host, and a monitor or a
  certificate watch that carried a host's name was shown under that host. `POST /api/ignored` took any key from any administrator, and an ignore hides the item for everybody who reads the digest. Each item
  gets the id of the host it is about when it is made. A key is accepted for an item in your own digest only, the ignore names that host, and it hides that host's item only. The ignore of an item that
  names no host (a monitor, a certificate watch) belongs to the operator's organisation: a tenant does not see it and cannot lift it. `GET /api/attention` no longer returns the cache's own fields.
  **Behaviour that changed for a tenant:** an ignore that a tenant made before 8.0.2 without a host id is not shown to it any more, and keeps hiding its key until it expires. In 8.0.0.

### Medium

- **A tenant's administrator could read the operator's delivered reports, and the history of the whole installation.** The report archive lists every report the server mailed: its name, the site
  it was for, its sections and the health score of the whole fleet. `GET /api/report/archive` refused a tenant's administrator and any role or key limited to some hosts, because a stored report
  is a snapshot of the whole fleet and has no host in it to filter by. The evidence pack put the same list into the pack for every administrator and auditor, and its compliance history was the
  whole installation's series. The health history, the Home page, the compliance baseline and the period block of the fleet report handed the same two daily series to every signed-in role,
  tenant viewers included. The archive list, the compliance history and the fleet-wide compliance percentage are shown only to a caller whom nothing limits now: no role scope, no key scope and
  no tenant isolation. For anyone else the evidence pack carries empty lists and a `limits` field that says what was left out, the health history is built from the hosts the caller may see (the
  mean of their scores of each day), and the compliance history is empty. The scheduled report is built by the server and keeps the figures of the whole installation. A test reads every function
  that names the archive or one of the two series and fails unless the function asks the question or is listed with the reason. In 8.0.0.
- **The operator's monitors and the figures of the whole installation reached tenants and limited callers through the reports and the scrape.** The Security Advisory, the brief that Ask AI sends,
  the compliance report, the fleet report and the evidence pack named the operator's monitored certificate targets and mail domains, although the pages for them (`/api/tls`, `/api/dmarc`) refuse
  a tenant's users. The control "listening-port change detection" counted the baselines of every host of the installation, so a tenant with none of its own read that detection was active.
  `GET /api/fleet/health` and the health block of Home cut the host rows down to the caller's hosts and recomputed the score, but kept the grade and the number of open items of the whole
  installation: a tenant whose own host scored 100 read "fair" and the operator's open warnings. A scrape of `/api/metrics` with a session carried the whole installation's fleet score, its open
  items and its framework compliance scores. Now only the organisation that runs the installation, and a caller who is not limited to part of the fleet, reads the monitored certificate targets
  and mail domains in a report. For every other caller the controls that need them read "Not assessed". The port control counts the hosts of the caller's own view. The fleet health score, its
  grade, the host count and the open-item counts are worked out over the caller's own hosts in the health route, on Home and in a scrape, and a caller with no host of its own gets no fleet score
  (the scrape leaves the line out). The framework scores of a scrape are the ones of the caller's own compliance page. A test reads every store that the advisory and the compliance report read,
  every function that names a monitor's store and every caller of the fleet health, and fails unless each is cut down to the caller, asks the question or is listed with the reason. In 8.0.0.
- **A tenant's administrator could silence, change or read the SNMP trap rules of the whole installation.** A trap rule maps an OID prefix to a severity, or to "ignore", and a rule with no host
  applies to every host of every tenant. The three routes asked for an administrator and nothing more, so a tenant's administrator made a rule that silenced the operator's link-down traps, changed
  and deleted the operator's rules, and read the rule set. The global log rules, the custom checks and the settings already refused such a caller. All routes of the trap rules refuse a tenant's
  users now, reads and the dry run included. A key or a role that is limited to some hosts makes, changes and deletes a rule only for a host of its own: a rule with no host answers 403 with
  `beyond_key_scope`. A test lists every route that writes a store behind an administrator check and finds no other instance-wide rule store without a tenant or scope test. In 8.0.0.
- **A viewer, a custom role or a role limited to one group read repository credentials, wireless passwords and sudoers lines from a host's configuration.** A host's configuration holds what the
  host really has and what an administrator wants it to have: the lines of its repositories (a credential can sit in the address), its netplan files (with wireless passwords), its cron files,
  its sudoers files and its users. `GET /api/devices/<id>/host-config` and `.../host-config/current` asked for a signed-in user and no more, so every role that may see the host read the text. Only
  an administrator gets the text now. Anyone else who may see the host gets the verdict (which sections drift and when the state was collected) and `redacted: true`. The export of the
  configurations (`GET /api/host-config/export`) masks every shape of secret instead; see the IaC Generator below. A test reads every function that touches the stored configuration and fails
  unless it asks the question or is listed with the reason. In 8.0.0.
- **`GET /api/integrations/status` gave a stored poll result as it was written to every role of the operator's organisation.** `GET /api/integrations` copies a short list of fields out of the last
  poll of each integration and sanitizes the ones that come from a remote service (the user and address of a WordPress login, the top lists of a DNS blocker). The status route gave the stored
  result whole, history included: the WordPress logins with whatever the remote log held (user names, addresses and any other field it added), the EDR product's list of up to 1,000 host names,
  and every key a connector returns. Any signed-in role of the operator's organisation read them, a role limited to some hosts and a read-only key limited to a group included (a tenant's
  users are refused the whole prefix). The two lists of a result that a page may show are one function now, and the status route gives each result through the same whitelist and the same
  sanitizer as the list route: the id, label, type, status, detail, check time, version and numbers, the Proxmox Backup Server datastores that the Backups page reads, and the extras. The EDR host
  names stay on the server, and the EDR coverage view reads them there. A test reads every function that reads the stored results and fails unless it projects them or is listed with the
  reason. In 8.0.0.
- **A quarantined host could be given commands, and a paused server kept sending them.** A host that is quarantined takes no commands, an agent in audit (read-only) mode refuses them, and a server
  in maintenance mode pauses new ones. Most of the places that put a command on a host's queue asked for all three. The container action (start, stop, restart, pause, update and the log request),
  the agent uninstall, the Upgrade packages button, the drift file fetch, ACME issue, renew and revoke, and the run-and-wait of a backup job asked for none of them: they answered 200 and queued
  the command (21 of 21 combinations in the test). A quarantined host dropped it at its next check-in, with a success message shown first; an audit-mode agent refused it; during maintenance it went
  out. Scheduled commands, the cron backup sweep, a rollout ring and an automation rule's script asked for some of them. The batch and the per-host map each carried their own copy of three of the
  four refusals. Every path asks the same question now, with the same words everywhere. The routes answer 409 for a quarantined host or an audit-mode agent and 503 during maintenance mode, and
  queue nothing. The sweeps skip the host and write the reason to the command history, and a rollout ring waits for maintenance mode to end. A test reads every function that writes the command
  queue and fails unless the function asks the question or is listed with the reason. **Behaviour that changed for the operator:** the routes above answer 409 or 503 where they answered 200 and
  queued the command. In 8.0.0.
- **On an install with tenants, a directory group could make an existing account of the operator's organisation the platform operator.** The OpenID Connect and SAML sign-in have refused to
  promote such an account since 7.0.3. The LDAP sign-in kept a copy of the promotion of its own and guarded only the branch that creates an account, so an existing viewer of the default tenant
  whose directory entry sat in the group that maps to administrator became an administrator of the default tenant, which is the platform operator who sees every tenant. Both ask the same function
  now. The promotion is refused and written to the audit log as `ldap_role_promotion_refused`, an account of a real tenant is promoted to that tenant's administrator, and an install without
  tenants is unchanged. In 8.0.0.
- **A client of a WireGuard tunnel limited to the dashboard could open every service of the server that runs the tunnel.** The helper that writes the rules built a forward chain and a masquerade chain
  for each tunnel. A packet addressed to the server itself never takes the forward path, so the Reach of a tunnel (the dashboard only, a group, a tag, the whole fleet) limited what a client reached
  through the server and nothing of what it reached on the server. Driven with real nftables and real packets in two namespaces, a client connected to SSH and to a database on the server and sent DNS to
  it, whatever the Reach. Each tunnel has an input chain now. For what arrives on the tunnel's interface it accepts the return traffic of a connection that is already allowed, four ICMP types (ping and
  path discovery), the dashboard's TCP ports (80 and 443, or the ports in `RP_WG_DASHBOARD_PORTS`, up to eight, and a value with no valid port is ignored so a mistake cannot lock the clients out), DNS
  to the resolver the tunnel hands out, and everything addressed to a host that the Reach names (the server is a fleet host too, and a Reach that names it names it whole). It drops the rest. It only
  removes access: another firewall's drop stays a drop, and the WireGuard handshake, which arrives from the internet and not on the tunnel's interface, is not looked at. A tunnel that an older helper
  synced has no input chain, so the stats sweep syncs every enabled tunnel once more and marks it only after the helper took the sync. **Behaviour that changed for the operator:** a client of a
  dashboard-only tunnel can no longer reach SSH, a database or any other service of the server. If a client needs one, put the server in the tunnel's Reach. In 8.0.0.
- **The two AI privacy switches that said no logs and no command output were read by nothing.** Settings, AI assistant, Privacy has two switches, "Send journal / log content" and "Send command output",
  and the page told the administrator that clear journal text and command output are sent only when you opt in. The server stored both and read neither. Find the problem, Full investigation, Diagnose
  service, Explain output, Explain container logs and the fix suggested for a failing check sent the text they carried. The runbook snapshot carried a host's last 20 journal lines and the output of
  its last commands. An automatic triage read the journal tail, the log search, the sweep and the output of recent commands on its own. The diagnosis of a log sweep and the analysis of a mitigation,
  which runs by itself when the diagnostic completes, sent a log excerpt and command output. And the journal of every host, 30 lines, sat in the assistant's index and went to the embedding provider and
  into every answer that retrieved it. The command output switch was on when nothing was stored. The places that put journal or output text into a prompt wrap it in a marked block, and the one function
  that every request to the provider passes through takes the block out when its switch is off (a stand-in sentence says what was withheld) and only the markers when it is on. A marker inside the
  text is removed first, so a log line cannot close the block early. Both switches are off when nothing is stored, and a value an administrator saved is kept. The two flows that exist to send that text
  answer 409 `ai_privacy_switch_off` while their switch is off. A test lists every function that sends a prompt or a text to embed, and the prompts the page builds, and fails when a new one carries
  host text and is not marked. **Behaviour that changed for the operator:** Diagnose from logs and the mitigation analysis were actions whose click was the consent. They need the switch now, and an
  install that never saved the privacy section is told which one to turn on. In 8.0.0.
- **The assistant's index held the knowledge base, the billing summary, the SSH gateway's sessions, the compliance posture, the SCAP results and the alert inbox while their modules were off.** The knowledge
  base and billing helpers had returned `True` since 6.0.0, when the pages' own opt-in switches went. The module switches (Settings, Advanced, both off by default) came after and were never asked there. So the
  knowledge base's articles and the billing summary (invoices by status, overdue numbers, quotes, unbilled time) went into the assistant's index whatever the module said, and from there into the prompt of every
  answer for a caller whom nothing limits, and to the provider when it is not on this machine. The SSH gateway's session records did the same. A second read found three more sources of the same kind. With the
  compliance module off (`/api/compliance` and `/api/scap` answer 404), the posture report of every framework and the SCAP summary stayed in the index. With the alerts module off nothing records or resolves an inbox
  row any more, and the rows that were left, open or stale, went into every host's chunk and into the history source. All six ask their module switch now, and turning a module off changes the file the index is
  built from, so the next rebuild no longer holds its chunks. A test lists the stores and reports that a switchable module owns and that the index builder reads, and fails unless each asks the switch or is listed. In 8.0.0.
- **A viewer, an auditor, a finance account or an API key of the `mcp` role could read the text of every saved script.** A script body is code that runs as root, and it is where addresses, variables and
  credentials end up. The playbook list has hidden its YAML from roles that cannot run playbooks since 7.5.0. Three other readers had not been brought along: the script library, the monitoring scripts and
  the command library. One rule decides it now. An administrator reads the text, and so does a role that holds the permission to run it (`command` or `script` for a saved script, `command` for a snippet).
  The monitoring scripts are the administrators' alone, because nobody else edits or runs one. Everyone else gets the record without the text: the name, the description, the length and the lint result of a
  script, and the name and description of a snippet. A test lists every handler that reads a store of code and answers a caller who is only signed in, and fails unless the handler asks the rule or is listed
  with the reason. **Behaviour that changed for the operator:** a viewer or an auditor does not see the text of a script any more. In 8.0.0.
- **A key limited to one group could delete the automation rules, auto-patch policies, maintenance windows and rollouts that a person with no limit made.** Each of these objects acts later, on the hosts
  that a stored selector names, so each carries the scope of the key that made it, and a key limited to a group could not change or run one that reaches more than its group. The delete of the same four
  objects asked nothing. The key could remove the rule that pages for every host, the policy that patches the fleet, the window that holds the alerts of a change and the record of a rollout. The delete of
  all four asks the same question as the edit now: a key limited to part of the fleet removes only what stays inside that part, and gets 403 with `beyond_key_scope` for the rest. A key still removes what it
  made itself, and pausing or cancelling a rollout stays open to it, because that only stops it. A test lists every handler that writes one of the four stores and fails unless it stamps the scope or asks
  it. In 8.0.0.
- **A key limited to part of the fleet could still delete the accounts, keys and roles of other people, end every session and write what only the platform operator touches.** Making and editing an
  account, a key or a role asks that it stays inside the key's scope, and the delete of each asked nothing. The final run of the authorization matrix, driven with an administrator key limited to one
  group, found the key served on 129 routes that write. It deleted an administrator's account and changed that account's role, deleted the key that a monitor uses and a role that reaches every host, and
  `POST /api/sessions/revoke` ended every session of the installation, the operator's included. The table of what only the platform operator may touch (`_PLATFORM_ROUTES`) refused a tenant's user and
  not this key, so the key also replaced the server's certificate, rotated the audit key, wrote the backup, cleared the command history and the delivery log, and changed the monitored targets and the
  shared libraries. It managed tenants. It promoted a patch snapshot to a tag it chose, which holds back auto-patch on every host that carries the tag, and deleted a promoted one, which lets them go. It
  deleted a site, which takes the site off every host that carries it. It rewrote the saved scripts that a rule, a rollout or a person runs as root on hosts the key does not reach. Each of these asks the
  same question as the edit now: a key limited to part of the fleet changes what stays inside that part (an account, a key or a role whose scope is inside its own, a tag or a site that its scope names,
  a script that it made itself, which carries its scope as a rule does) and gets 403 with `beyond_key_scope` for the rest. It still moves an account that is not an administrator into a role inside its
  scope, as before, and does not demote an administrator. Ending sessions asks the same of the account, and "all" is refused. Every write of
  the platform table is closed to it, except the roles and the trap rules, which decide by what they change. **Behaviour that changed for the operator:** if a script changes accounts, keys, tenants,
  the certificate, backups, logs, targets or saved scripts with a key that has a scope, make a key without one for that. A test drives each route as such a key and as a key with no limit, reads the table
  from the code so that a row added to it is closed to such a key until it is listed, and fails on the code without the fix. In 8.0.0.
- **A key limited to part of the fleet could put a host into another scope.** A scope is a label. A key limited to the group prod reaches the hosts that carry that group, and a host that carries the
  group payments, or the tag that another team's rollout, window or key selects, is inside that other scope. Every route that writes the group, the tags or the site of a host took any value from such a key:
  the edit of one host, the save of its form, the three bulk edits, the rename and the merge of a group, the agentless host that the key makes, the default group and tags of an enrolment token, and the tag
  that an automation rule puts on the host of an event. A machine that the key controls then received what is sent to that group: a script that carries a credential, a rollout, a configuration. Each of
  them asks the question now. A key limited to part of the fleet writes a group, a tag or a site that its own scope names, and gets 403 with `beyond_key_scope` for any other. A label that the host carries
  already is not asked, because the page sends every field on a save, and taking one off is not asked. **Behaviour that changed for the operator:** a key limited to a group can no longer tag hosts, since its
  scope names no tag. Give the work to a key limited to the tags it should write, or to a key with no limit. A test drives each route as a key limited to a group, to tags and to a site, and as a key with no
  limit, and lists every function that writes the host store and sets one of the three labels, so that a new one asks or is listed with its reason. In 8.0.0.
- **A host that a tenant's administrator added by hand belonged to the operator.** `POST /api/devices/agentless` made the record with no tenant, and a record with no tenant belongs to the organisation that
  runs the installation. The administrator who made the host could not see it, and the operator found a name, an address, a group, tags and notes that a tenant had written in its own list. An enrolled host has
  carried the tenant of its token since 7.4.9, and the host that is added by hand did not. It carries the tenant of the administrator who adds it now. A host that a tenant's administrator added before stays the
  operator's, and the operator can move it. The enumerations of the tenant tests had skipped the route, because it sits under the path of the hosts and takes no host id, and the matrix sends an empty body
  to every route that makes something, so none of them had made one. A test adds a host as a tenant's administrator, as the operator and as a key. In 8.0.0.
- **Any signed-in account could guess the passphrase of the credential vault with no limit.** The passphrase is the one secret of the whole vault, and `POST /api/cmdb/vault/unlock` answered any signed-in
  account. A tenant's viewer made twenty wrong guesses in 1.2 seconds, each answered 403 with an audit line that nobody reads, and the right guess returned the key. The key opens nothing for a role that is not
  an administrator, so what the endpoint gave those roles was the answer to a guess. Only an administrator unlocks the vault now. A wrong passphrase, at the unlock and as the old passphrase of a change, counts
  against the account that typed it with the ladder of the sign-in: ten wrong ones in five minutes lock the account for ten seconds, then for a minute, five minutes, thirty minutes and two hours, and a
  locked account is answered 429 before the key is derived, even for the right passphrase. Another account is not locked by it. In 8.0.0.
- **A server that you started by hand could be signed in to with a password the documentation named.** A server that started with no accounts made the account `admin` with the password
  `remotepower`. The account was held behind the forced password change, and every installer and the Docker image set their own password, so a server that you started by hand was open to whoever reached its
  sign-in page first. The first start makes `admin` with a random one-time password and writes it to a file that only the service user and root can read. The log says where the file is and never prints the
  password. Sign in with it and choose your own: the file is deleted when you change the password. If the file cannot be written, no account is made. `RP_DEFAULT_ADMIN_PASSWORD` keeps the old fixed password for
  development and tests. In 8.0.0.
- **A module that you switched off still took data from customers and from outside.** Switching a module off closed its own pages and left the doors under other addresses open. With Tickets off, a customer
  could still open a ticket and reply through the customer portal. With Alerts off, an outside sender could still write to the alert inbox through the inbound webhook and the ITSM callback. With Pentest
  off, the scan targets and schedules still answered and a schedule that came due started scans. Timers did the same: they paged for alerts that nobody could acknowledge, announced incidents on the status
  page and sent open alerts to the AI provider. Each of those routes answers `404 module_disabled` now, and each timer does nothing while its module is off. What the module already holds stays, and so do the
  operator's reads and clean-ups. A test reads the route tables and the periodic sweeps and fails for any route or sweep that reaches a module's data without asking its switch, unless it is listed with the
  reason. In 8.0.0.
- **The host's own switch for the SSH gateway did not close a tunnel that was open.** Creating `/etc/remotepower/sshgw-disabled` left an open tunnel open, and a tunnel that had been refused never came back.
  The agent looked at the file only when it opened a tunnel, so every account that the gateway admits kept its path to the host's SSH daemon until the connection dropped, and once the agent had found the file
  its tunnel thread ended until you restarted the agent. The agent checks the file, and audit mode, while the tunnel is open and closes it within a second or two. It looks again every five seconds, so removing
  the file brings the tunnel back. Update the agent. In 8.0.0.
- **Every signed-in role could read the stored text of watched files.** Fetching the text of a file that Drift watches needs the `command` permission, and reading it needed a sign-in and nothing more, so a
  viewer could read what an operator had fetched from a host's configuration files, where addresses, variables and credentials end up. Administrators and roles that hold `command` read the text now. Everyone
  else gets an answer that says it is hidden, and the drift page says why. The hashes that tell you a file changed stay visible. In 8.0.0.
- **The permission for the SSH gateway also let a role plant keys on every host.** Ticking `ssh` so that a support role could connect also let it add its own key to any account on every host in its scope. The
  permission did two jobs, reaching hosts through the gateway and managing accounts and keys, and the role editor named only the second. The new permission `sshgw` reaches hosts through the gateway and nothing
  else. A role that holds `ssh` keeps its gateway access, so roles that exist work as before. **Behaviour that changed for the operator:** give a role that only connects `sshgw` and take `ssh` off it, because
  nothing can tell from the permissions which roles meant only to connect. In 8.0.0.
- **Switching the IP allowlist off did not ask you to sign in again.** A stolen administrator session, or an administrator key, could switch the allowlist off with one save. Emptying its entries asked you to
  re-enter your password, and the switch that makes the list count did not. It asks now, like the other governance switches, and the audit log names it. Switching it on goes through. In 8.0.0.

### Low

- **A deleted host, a power command and a Proxmox action left nothing in the audit log.** The threat model said that every change writes an entry. A list of the route tables found the deletion of a host with
  all its data, Wake-on-LAN, the Proxmox guest actions (start, shut down, stop), the Proxmox snapshot actions (create, roll back, delete) and the customer portal's sign-in link without one, and a reboot, a
  shutdown, an agent update, a package upgrade, a network scan and a speed test only in the command history, which keeps the newest 200 rows and drops older ones on SQLite and PostgreSQL. Each of them
  writes an audit entry now, with the account, the action and the host (the count and the first ids when a request names several, the first twelve names for a bulk delete), and never a token or a link. A
  test reads the route tables and fails for any handler that changes something and writes neither an audit entry nor a command-history row, unless the handler is on a list with its reason. In 8.0.0.
- **A tenant's administrator was told how many of the operator's objects name a group.** Renaming, merging or deleting a group changes the hosts that the caller sees and reports `orphan_references`, the
  stores that still name the old group. The report read the whole installation: as the administrator of a tenant, it said that the operator's roles and settings, and the policies and rollouts of every tenant,
  named a group of the same name. The numbers were small and the group name was the caller's own, and they still counted objects that are not the caller's. A tenant reads the auto-patch policies and the rollouts
  that its own tenant made now, and no other store, since the roles, the smart groups and the settings belong to the installation. The organisation that runs the installation, and an installation without tenants, read all
  five as before. In 8.0.0.
- **Deleting a ticket left the files that its messages carried.** The ticket page says that a deleted ticket is gone for good. The attachment files of its e-mails and replies stayed in the attachment
  folder, counted against the folder's size limit and went into every backup. They are removed with the ticket now, and a ticket that the caller may not see is not deleted and keeps its files. In 8.0.0.
- **Three routes made the server ask the AI provider for any signed-in role, with no limit.** The model list, the provider's status and the embedding of a knowledge search each made a call to the
  provider, and none of them asked the daily cap that the chat has. A script run as a viewer could spend the provider's quota. Each account may make 30 of these calls a minute now, across the three, and a
  search that hits the limit falls back to keyword results. The daily cap was not chosen, because the pages poll on every open and every keystroke and would use up the chat's day. In 8.0.0.
- **The DMARC mailbox sent its password over a plain connection.** With SSL/TLS off the fetch logged in on a plain IMAP connection. It upgrades the connection with STARTTLS before it sends the password now, and
  refuses a server that offers none unless Verify TLS certificate is unticked. Saving the mailbox with SSL/TLS off moves port 993 to 143. A mailbox that was stored with SSL/TLS off and port 993 keeps 993
  until you save it again, and it never worked on that port. In 8.0.0.
- **Browser error reports from visitors who were not signed in could push the errors of signed-in users out of the list on Server Status.** A report with no valid session is marked, capped at 40 and removed
  first now. In 8.0.0.
- **Downloads and exports of whole data sets left no audit entry.** The host configuration bundle, the SBOMs, the patch report, the fleet query, the billing worksheet, the log export, a stored network
  configuration, the fleet and site reports, the SCAP report and the server's debug log were handed to the caller and left no line in the audit log. Each leaves one now, and a test lists every handler that
  hands a file to a person and fails for one that neither writes an entry nor is on a list with its reason. In 8.0.0.
- **A read-only role or API key could read which accounts are administrators, which have no second factor and when each last signed in.** `GET /api/users` answered every signed-in role with the whole row of every
  account of its tenant: the role, the state of two-factor authentication, the last sign-in, where the account comes from and when it was made. That is a list of the accounts to go after. An administrator and the
  auditor role get the rows as before. Every other role gets a name, a team and whether the account is switched off, which is what the pickers on the pages need. In 8.0.0.

## What the scanners and the lists made from the code found

The scanner pass ran the static analysers over the 8.0.2 code, and then listed the code by syntax tree for the classes that the first rounds had found in one place: a store that is read and
saved without its lock, a connection that is opened without the address rule, a response that is read without a size, a reader that takes time in proportion to the square of a line, a parser that
raises on text it should refuse, and an administrator's change that leaves no entry in the audit log. It also read the published advisories of the libraries the product depends on. Where a list said "so many do, so many do not", the ones that do not were fixed or listed with
the reason in a test, and the test fails when a new function breaks the rule. The tests are in the names below.

The analysers found nothing that is a flaw. CodeQL, semgrep, ESLint, shellcheck and actionlint ran on the tree of 27 November, and ruff, black, isort, mypy, bandit, gitleaks and the check of the
pinned actions ran again on the final tree. On that tree bandit reported one new issue, in the streamed parse of a DMARC report (it called the stream parser itself, where every other parse of
untrusted XML goes through the shared guard that refuses a DTD or an entity over the whole buffer). The stream goes through the guard now, and bandit reports none.

| Tool | What it covered | Result |
|---|---|---|
| CodeQL 2.27.4 (the engine of the workflow's action at the time), Python and JavaScript, with the repository's configuration | the server, the agents, the sidecars and the front end | 0 findings in both languages. Without the reviewed filters it reports 82 results, all in six classes that were read: an address a daemon binds to (3), text written to a log (31) or to storage (32), a protocol (10), a weak hash (5) and one request forgery |
| bandit 1.9.4, against the baseline | 175,408 lines of the server, the agents and the sidecars | no new issue and none of high severity |
| gitleaks 8.21.2, with the repository's configuration | the working tree and every commit of the history | no leak. The allow list names only files that hold made-up values, such as the fixtures of the tests of the secret mask |
| semgrep (the Python, JavaScript, secrets, OWASP, Dockerfile and shell packs) | the code without tests, docs and vendored files | 63 distinct results, each read and none a flaw: the mode of a private folder, a log line that names a file and not its content, the agent's own restart, a scanner that runs a container without a shell, SNMPv3's AES in CFB mode (the RFC asks for it), and three placeholders |
| ruff 0.17.6 (undefined names and syntax errors, in two passes), black 26.10.1, isort 9.0.2 and mypy 2.4.1 | the 65 files of the lint baseline, and every other Python file for ruff | 0 findings; no file to change; no type error |
| ESLint 10.7 (a correctness configuration) | 75 JavaScript files | 0 messages; a planted fault, run the same way, was found three times, so the 0 is a measurement |
| shellcheck 0.11, actionlint 1.7.12 | 35 shell files, 3 workflows | 0 errors and warnings; two notes of the lowest level on a listing of files that the workflow names itself |
| the check of the pinned actions | the 3 workflows | every action is pinned to a commit |

| Area | Findings (high / medium / low) | Closed |
|---|---|---|
| Lost writes | 0 / 2 / 0 | the saved lists of many stores; the change of the vault passphrase |
| Outbound and responses | 0 / 1 / 1 | a response read without a size; clients that opened `file:`, `ftp:` and `data:` |
| Text and parsers | 0 / 1 / 1 | readers that took the square of a line; parsers that raised on odd input |
| Receivers and schedules | 0 / 1 / 1 | one flow datagram; a one-shot time past the year 9999 |
| Components | 0 / 1 / 1 | the SSH library that could freeze the gateway; the Python of the Windows installer |
| The audit log | 0 / 0 / 1 | credential changes that wrote no entry |

### Medium

- **Two requests at once could undo each other, in many stores.** Many places read a list, changed one entry and saved the whole list. When two requests ran together, the second save put back what
  the first had written. The first rounds closed the writers of four stores (the sessions, the command queue, the settings and the backup state), and a list of every function that reads a store and
  saves it, made by syntax tree, found the rest. A satellite you had revoked could come back with its token when a create and a delete met. A credential you had rotated or deleted on one host could
  return from a copy that another request held, because every save of the asset records wrote every host's record. An automatic patch policy you had switched off could be switched on again by the
  job that fires the policies, and the hosts were patched and restarted. An Ansible playbook, a custom script or a backup job that you had edited or deleted could go back to the old version (a
  playbook run takes up to 15 minutes and saved the copy it had read before it began). A scheduled command you had just added could be overwritten by the sweep that fires due commands, and a due
  command could fire once for every request of that minute. The audit log clear wrote the archive and wiped the log in two steps, so an entry written between them was in neither. All of these read
  and write under the lock of their store now, and the scheduled commands, the patch policies and the backup jobs are claimed under the lock first and run afterwards. A test reads every function of
  the server and fails when one reads a store and saves it without that lock, unless the function is listed with the reason. In 8.0.0.
- **The passphrase change of the vault could write over other saves.** The change re-encrypts three stores: the credentials of your hosts, the scoped credentials and the DNS provider tokens in the
  settings. It worked from copies it made at the start and wrote them back at the end, so a setting or a login that someone else saved while it ran was written over, without an error. Two changes
  that ran at the same time did the same to each other: the later one answered that it had worked, and its key opened nothing. Each store is re-encrypted under its own lock now, from what it holds at
  that moment. A login that is saved while the change runs is re-encrypted with the rest, a setting stays, and the second of two changes that meet is refused with a sentence of its own. In 8.0.0.
- **Responses were read without a size.** A server that kept sending could hold a worker and fill its memory. One of the places read the token reply of an image registry, which a host names in its own
  report, so the host chose the server that would be listened to. The others read the discovery and token replies of the single sign-in provider, the cloud APIs, the vendor warranty look-up, the KEV
  and EPSS feeds, the breached-password range, the health-check ping and the error bodies of Proxmox, OPNsense and RouterOS, and the web terminal read a file over SFTP to its end after a size that the
  managed host had just stated. Every response the server reads is read up to a limit now, through one helper, and a test fails when a new client reads a response without one (three reads of the
  server's own API on the loopback address are listed). In 8.0.0.
- **Text that you do not control could take seconds to read.** Six readers took time in proportion to the square of a line of blanks, quotes or letters: the secret scrubber of the assistant's
  index, the challenge header of an image registry, the brute-force patterns for web logs, the log prefix of a RouterOS firewall line, the options of an apt source and the error message of
  Cloudflare. The text comes from a host's files and logs, from a registry that a host names and from a web server that anyone can send a request to. Each reads the text once now. In 8.0.0.
- **One flow datagram could stop the flow receiver.** The receiver reads NetFlow, IPFIX and sFlow on a UDP port. It accepts a datagram when its source address is the address of an enrolled exporter,
  and anyone who can reach the port can forge that address. A datagram of about 2 KB with a very long counter field made a number that the receiver could not write as JSON, and the error ended the
  receiver. A counter, a port and a protocol are read as at most 8 bytes now, a window of flows that cannot be sent is dropped and logged, and a very long field no longer takes time in proportion to
  the square of its length. In 8.0.0.
- **A flaw in the SSH library could freeze the SSH gateway and the web terminal.** Both use `asyncssh`. Before version 2.24.0 it freezes its whole event loop when the other end of a channel open sends a
  maximum packet size of 0 (CVE-2026-62949). A signed-in user could do that to the SSH gateway, and a managed host could do it to the web terminal, and every open session stopped with it. The installers
  asked for `asyncssh>=2.14.2`, which pip counts as met by whatever is already installed, so an installer run against 2.11.0 called pip zero times and went on to start the gateway. The three installers
  upgrade the library now, fall back to the old floor only on a host whose Python cannot take 2.24.0 (it needs 3.10), and warn when it is still older, and the Docker image names the floor. The two daemons
  still start on 2.14.2, so an older distribution package is a warning and not an outage. The gateway runs with `scp` off and does not use `AuthorizedKeysFile`, so the two scp and key-file advisories of
  2.23.x do not apply to it. `cryptography` 50.0.0 closes a PKCS#7 decryption oracle (CVE-2026-69247) that RemotePower does not call, and its floor keeps a build from taking an old wheel with an old
  bundled OpenSSL. In 8.0.0.

### Low

- **The audit log missed credential changes.** Creating, editing and deleting an API key (only a rotation was logged), minting an enrolment PIN, changing the command allow-list or the monitored flag
  of a host, adding or removing a scheduled command, changing the group, tags or site of a host, rotating the public status token, and changing the AI prompts and model parameters left no entry. They
  write one now, and the entry says what changed and never holds the key, the PIN or the token. A test reads every administrator-gated handler that changes a store: 343 of the 355 write an audit
  entry, and the 12 that do not are listed with the reason (a display filter, a note, a refresh). In 8.0.0.
- **Parsers crashed on odd input.** A model reply of `-1`, the number `1e999` in three places, a timestamp beyond the year 292 billion and a truncated SNMPv3 reply raised an error where the parser should
  have refused the input. They refuse it now, and a test calls the functions of the server that take text with 87 hostile strings. In 8.0.0.
- **Outbound clients opened local files.** Every client that opens a URL refuses `file:`, `ftp:` and `data:` now. The S3 client and the breached-password check, which followed a redirect to `ftp:`, did
  not, and the MCP client accepted a base URL that was not http or https. A test lists the openers and fails when a new one is added open. In 8.0.0.
- **A scheduled command could be set so far ahead that the calendar feed stopped.** The time of a one-shot command only had to be in the future. One beyond the year 9999 was accepted, and the calendar
  feed of the schedule failed for everyone who subscribed until the job was deleted. A one-shot time can be at most 20 years ahead now, and the feed shows a time that is out of range at the edge of the
  range. In 8.0.0.
- **The Windows installer fetched an old Python.** When winget is missing, the script downloads Python from python.org, and it asked for 3.12.7, three security releases behind. It asks for 3.12.10 now,
  the last 3.12 release that python.org built a Windows installer for. The script exists twice, as a file and as the template that the server serves at `/install.ps1`, and a test holds both. In 8.0.0.

## Found while the guides and the data were checked against the code

Every guide was read against the code, a claim at a time, and every list that an agent sends was followed to the place that shows it. Where the code did not do what the guide said, the guide was
corrected or, when the code was wrong, the code was. Most of what that found is in the release notes. These are the ones that touch a security control: a mask that did not mask, a switch that did
nothing, a block that was recorded and never applied.

| Area | Findings (high / medium / low) | Closed |
|---|---|---|
| Secrets in generated text | 0 / 1 / 0 | the IaC Generator and the host configuration export |
| Controls that said more than they did | 0 / 0 / 4 | the WAF refusal count; a block the host refused; the release signing switch; a log rule that was dropped |
| Inventories and scans | 0 / 0 / 3 | the SSH Keys page; a scan the agent skipped; the flags of a browser extension |
| Alerts and the vault | 0 / 0 / 2 | the priority of Pushover and ntfy; the passphrase change after KMIP was enabled |
| Install | 0 / 0 / 1 | the enrolment token on the command line |

### Medium

- **The IaC Generator and the host configuration export left credentials in what they stored and sent.** The page said that sensitive values are masked before they leave the host. Nothing was masked on
  the host, and the server judged a string by the name before its first `=`: a whole environment file or crontab was one string, and a plain object, YAML, a URL with a password in it, a private key and the
  body of an SSH key were not looked at. A node nested deeper than 50 levels was returned as it was. So a password on the third line of an environment file, in a crontab, in YAML, in JSON, in a URL,
  in a command line or in a private key went into the stored record, the JSON download and the request to your AI provider, and `GET /api/host-config/export`, which any signed-in role may call for the
  hosts it may see, carried the same text. One helper masks every one of those shapes now: on the host, again when the server stores the answer and again when the request for the AI provider is built,
  and in the export. It is linear in the size of the text. The public SSH keys of an export stay, so a changed key still shows in a diff. The generator's own category for RemotePower read two keys that
  no record has, so it never held a host's custom scripts or its desired configuration. It does now. In 8.0.0. Update the Linux agent for the mask on the host.

### Low

- **"Report after WAF refusals" counted every request a rule matched.** The setting is meant to report an address that the web application firewall refused. The count came from every request on which a
  ModSecurity rule matched, so one warning on a harmless request (a `Host` header that is a number) reported the address as "blocked by the WAF". It counts the requests the WAF refused now, so a WAF in
  detection mode, or a rule that only warns, reports nothing on this route. A saved setting keeps its value. In 8.0.0.
- **A block that Threat Intel decided and the host refused stayed in the table of blocks.** The block was written when it was decided and the command was queued after, and a refusal of the queue
  (maintenance mode, a quarantined host, an agent in audit mode, a full queue) took nothing back. The page said "blocked on 1" for an address nothing blocked, and the next sweep answered "already
  blocked" for 24 hours. The entry of that sweep is taken back out now when the queue refuses it, and the next sweep tries again. In 8.0.0.
- **The Release Signing page showed a switch that did nothing.** An "Enable enforcement" switch and an "Enforcement on" pill stored a flag that no code read, so the pill said enforcement was on whether or not any
  agent enforced anything. Each agent enforces from the release key that is pinned on its host. The switch and the pill are gone, and the guide says what enforces. In 8.0.0.
- **A log rule that the server could not keep was dropped, and the save said it worked.** Two writers of a host's log rules (the services settings and the host settings) left out any rule with a
  threshold outside 1 to 100 or with no unit or pattern, and answered 200. Both refuse the rule with what a rule needs now, and both keep up to 50 rules (the services settings kept 10). Nothing that was
  accepted before is refused. In 8.0.0.
- **The SSH Keys page misread a key that starts with options.** An `authorized_keys` line such as `command="..." ssh-ed25519 AAAA... comment` was read as a key of type `command=...`: the page showed the options
  as the type and the comment as the fingerprint, did not flag a weak key behind options, could not revoke it by fingerprint, and took a comment line for a key. The first collection of a host also raised
  `ssh_key_added` for every key it already had. One reader of a line serves the page, the alert, the revoke and the advisory now, and the first collection of a host is the baseline. In 8.0.0.
- **A scan that the agent skipped ended as done with no findings.** The lynis scan on the container agent, which has no `lynis` to run, answered "skipped", and the scan went green with a note. It ends as
  failed with the agent's reason now, so a clear result is a result. In 8.0.0.
- **A padded manifest could hide a risky browser extension from a card.** The agent keeps 40 permissions and 20 host patterns of an extension for the page, and works the flags out over up to 200 words of
  each when the list comes in. The Patches card worked the flags out again from the cut lists, so a manifest padded with unknown names showed `debugger` and `<all_urls>` to the count that says an
  extension deserves a look and showed nothing on the card and its filter for risky ones. The card and the Data Explorer read the flags that were stored with the row now. In code new in 8.0.2.
- **Pushover and ntfy read the priority on a scale the events do not use.** Every event carries a priority from 2 (low) to 5 (urgent). Pushover's table read a scale of 0 to 2, so every real event went out at
  normal priority and a warning or a critical alert never came through your quiet hours, and ntfy sent the two priority-2 notices (the controller was upgraded, a flow export resumed) as urgent. Priority 5 and
  4 go out as Pushover's high priority now, never its emergency tier, which repeats until somebody acknowledges, and the rest as normal. In 8.0.0.
- **The one-line install commands passed the enrolment token or PIN as a command-line argument.** The commands for Linux and Windows that the server serves, and `install-client.sh`, gave the agent the
  value as an argument, which any account on the host could read in the process list for the seconds that enrolment took, although the installer scripts of the agents pass it in the environment. They hand
  it to the agent in its environment for that one call now, and the Windows one removes it afterwards. In 8.0.0.
- **Changing the vault passphrase failed on a server where the KMIP server had been enabled.** The change tried to open the KMIP keys with the vault key. They are under the KMIP server's own master key, so
  the change stopped with a 409 before it wrote anything, and the passphrase could not be changed there. No data was lost. The KMIP stores are not part of the change now. In 8.0.0.

## The read after the penetration test

The penetration test ended on 27 November. After it, 71 commits changed about 5,600 lines of code outside the tests (the access findings and their fixes, the scanner round, the features and the
speed-up of the last days, and the fixes of the guide check), and nobody who had not written them had read them. Three people did, each reading one part (the core of the server, the other modules, and the
agents with the files around them), and each had to show a finding with a script that ran against a seeded copy. The scripts were run again here. Most of what they found is not in the new code: it is
a rule that the code applied in most places and missed in a few, which the new code stood next to. The rule is that **a key limited to part of the fleet is not the operator of the installation**. It had
been written as a list of what to refuse, and the key was served wherever the list had a hole. The list now closes by default on the side of the installation's own data, and a test drives every write route
(565) as such a key and holds the families that it still reaches to a reviewed list, so a new route cannot be served to it without somebody reading its handler. The count is the findings of the readers
and one more that came from driving the scan routes as a tenant's administrator.

### High

- **A key limited to one group could run a command on every host through configuration as code.** The import (`POST /api/config/declarative?apply=1`) replaces whole collections of the installation: the saved
  scripts, the automation rules, the auto-patch policies and the maintenance windows. It asked for an administrator and nothing about scope, and what it stored carried no scope stamp, so a rule that
  the key imported ran a command on a host outside its group. The same route gave the key every script body. The route is the platform operator's now, for the export as well, and a key limited to part of
  the fleet answers 403 `beyond_key_scope`. In 8.0.0.

### Medium

- **A key limited to part of the fleet wrote the operator organisation's own data.** The links, the calendar, the monitors, the sites, the contacts, the incidents, the integrations, the portal's ticket queue and
  the Needs Attention suppressions were closed to the users of a tenant and not to such a key. One suppression rule (`kind` and `scope` set to everything) emptied the operator's Needs Attention list of the hosts
  outside the key's group. Every write to these routes is refused to such a key now, with what stays open listed in the code: the browser's own beacons, the RAG search (a read sent as a POST, which its handler
  refuses to a scoped key itself), the delete of a site and the pin of a patch snapshot (each decides by the key's scope inside). In 8.0.0.
- **A key limited to part of the fleet powered off, snapshotted, created and deleted guests on the operator's Proxmox cluster.** The Proxmox routes are the operator organisation's and asked for an administrator,
  which a key has. They are in the table above and refused to such a key. In 8.0.0.
- **A key limited to part of the fleet rewrote the autonomy policy.** The policy is one document for the organisation: which actions may run unattended, the blast radius and the approvals. The key set the mode to
  enabled, turned the approvals off and allowed a reboot and the rotation of credentials on hosts outside its scope. It asks for no limit now. In 8.0.0.
- **A key limited to part of the fleet stored and deleted the scoped credentials of other groups.** Listing and revealing a credential asked that the key's scope covers it, and storing one for any group and deleting
  any group's did not. Both ask now. In 8.0.0.
- **A key limited to part of the fleet read the break-glass requests of hosts outside its scope and gave the second signature for them.** The two-person rule is only worth something if the second person may see the
  host. A request about a host outside the key's scope is not listed and answers "not found" to an approval now. In 8.0.0.
- **The role and the key scope were not applied to tickets, tasks, alert mutes and the delivery log of the webhooks.** A role or a key limited to one group listed and read the ticket of a host outside it, internal
  notes included, the task about that host, the mute that names it, and the alert text in the delivery log and the dead letters, while the host list and `/api/devices/<id>/tickets` refused it the same data.
  All four apply the scope now. A ticket or a task with no host belongs to no scope and is shown, as before. In 8.0.0.
- **The list of backup jobs gave the text of every command to every role that sees the host.** The text can hold an environment prefix with a cloud key. A viewer's session and the keys of the viewer, the MCP, the
  auditor and the finance roles read it, while the script library has kept its text from them since this release. An administrator and a role that may run commands read it; the others get the job with the text
  and the spec left out and `content_hidden` set. In 8.0.0.
- **A tenant's administrator could tell which of the operator's customer sites exist and put its hosts into one.** A site's name is accepted in the boxes that take a site since this release. The tenant's boxes
  resolved a name against the operator's list of sites, which its own account may not read: a name that was a customer gave an answer and an unknown one gave another, and a host given a customer's site appeared in
  that customer's report. A tenant's box takes no site now. In code new in this release.
- **A caller with no sign-in made a worker hold 64 MB of memory per request.** The upload of a backup archive to `POST /api/backup/restore` is given 64 MB by the shipped nginx files, and the application read the whole body
  before it looked at the token. Eight requests at once took 400 MB of one worker, and the answer was a plain 401. A body over the 2 MB that every other route has is read now only for a request that carries
  a session or a key, and on the restore only for the administrator of the installation (a tenant's administrator and a key limited to part of the fleet are refused by the dispatcher, so their archive is not read
  either). The path is read the way nginx reads it, with its slashes merged and its dot segments resolved, because nginx hands the application the path as the client wrote it and gives the 64 MB to every
  spelling of the restore. The one body over 2 MB that a request with no header may carry is the agent's piece of a folder's archive (`POST /api/devices/<id>/files/archive-chunk`, up to 6 MB, with the host's
  token in the body). A server whose nginx was set to take more than 2 MB for every route had the same exposure on all of them, and has it no longer for a caller who is nobody; an operator who needs a sender
  with no session or key to post more than 2 MB (a syslog or flow batch) sets `RP_PRE_AUTH_BODY_LIMIT_MB`, which never opens the restore. The idle timeout of that upload
  is 60 seconds and not 120. In code new in this release. nginx 1.30.8 was run with the shipped locations file in front of a stand-in application, and a body of 3 MB reached the stand-in through
  `/api/backup/restore`, `/api/backup/./restore`, `/api//backup/restore`, `/api/x/../backup/restore`, `/api/backup/%72estore` and `/api/backup/restore?x=1`, each with the path as the client wrote it, and was refused
  (413) on `/api/backup/restore/`, `/api/backup/Restore` and `/api/backup/restore;a=b`; 64 MB passed and 65 MB did not.
- **The Windows agent started a program by its bare name, and found the program that checks a signature on the path.** Four collectors added after the penetration test started `route`, `ping`, `quser` and `w32tm`, the
  GPU collector started `nvidia-smi`, and the check of a signed update or command found `gpg` through PATH, all in an agent that runs as SYSTEM. A folder on the path that a user can write to made whatever was put there run
  as SYSTEM, or say "valid". Each program is found in System32 or Program Files by an absolute path, and a host without it sends nothing. A syntax tree of the agent holds the class at zero. The Windows agent could not be run
  for this review. In 8.0.0 for `nvidia-smi` and `gpg`.
- **The Windows installers took a data folder that a standard user owned.** A standard user may create `%ProgramData%\RemotePower` before the first install and then owns it, and an owner can give itself access again
  whatever the ACL says. The agent runs as SYSTEM and reads its server address, its CA and its keys from there. Both installers (the file and the one-line command the server generates) stop on a folder that is a link or
  that a stranger owns, before anything is written, and the folder they make belongs to the Administrators group. A host that was installed earlier keeps its folder as it is: check who owns it (below). The check
  was run with a real PowerShell for the owners it judges; Windows itself was not run. In 8.0.0.
- **A tenant's administrator could scan, schedule and name the operator's verified targets.** The list of verified external targets, adding one and verifying it were refused to a tenant. Starting a scan with
  `scan_target_id`, scheduling one, and naming a target as the `vhost` of the tenant's own host were not, because each checked a role scope and the administrator of a tenant has none. An active scan sends attack traffic, with an
  attestation of ownership that the caller cannot make, and the answer to a name that was not a target told the caller which names were. All three ask for the platform operator before they look the name up. In 8.0.0.

### Low

- **A key limited to part of the fleet made an inbound token with no host, scanned every host and edited the CVE campaigns.** An unpinned token takes an alert for any host a payload names; a scan of every host starts the
  lookups and the alerts for all of them; a campaign is a row of the whole organisation. The key names a host for the first two and is refused the third. In 8.0.0.
- **A DMARC check that could not look read Pass in the compliance report.** When the resolver failed, the check stored `unknown`, which counted as checked, and the control read "All monitored domains enforce DMARC".
  Only a domain the check could grade counts as checked. In code new in this release.
- **A log line could close the block that keeps journal text out of an AI prompt.** The marker was taken out of a line in one pass, so a marker written around another one was joined by the removal and closed the
  block early, and the lines after it went to the provider with "Send journal / log content" off. Markers are taken out until none is left. In code new in this release.
- **The validators of the WireGuard module accepted a trailing line break.** `$` matches before a final newline. The validators match the whole string, and a label that ends in a line break is refused. Nothing could be
  injected (a label holds no `=` or space), the result was a broken tunnel file. In code new in this release.
- **The signing status ran gpg for three agents on every call, for any role.** It is computed for an administrator only; the others get an empty answer. In code new in this release.
- **The secret scanner of the commit hook let an OpenSSH private key through, and did not read the guides.** The first line of such a key was allowed everywhere by a regex of the allowlist, and `docs/*.md` and
  `README.md` were paths the scanner skipped, so a real token pasted into a guide went unseen. The regex is gone, the guides are read and their four placeholders are allowed by their whole value, and the pre-push hook
  scans the refs that are pushed and not only the checked-out one. The tree and the whole history scan clean. This is a tool of the maintainers, not of the product.
- **The container agent kept the enrolment token in its environment.** The entrypoint drops it before the agent, which runs as root, starts.
- **The public demo's units could reach the production data folder.** The demo runs as the production app user. Its two long-running units see the system read-only and have no way to `/var/lib/remotepower`.
- **The container images ran Python 3.15, which no test had run on.** This is not an attack. A Dependabot change put 3.15 in the images in 8.0.1 while CI and the gate ran 3.14, and on 3.15 single sign-on does not
  start in the container (the SAML library fails to import). The images are 3.14 again, as in 8.0.0, and a test holds the version of the images to the one of CI. It is counted here because the next
  release would have shipped it.

## The read of the fixes

The fixes of the round above were written by one person, and nobody else had read them. Four people did, in this order: one read the eight commits and ran what they had changed, then three more each took a third of
the 130 write handlers that a key limited to one group still reaches (the census is a listing of the route table, not a sample), and read them with real bodies. Each had to show a finding with a script that ran against a
seeded copy. The scripts were run again here. The finding is the same one as before, found in handlers that the first list had marked as read and fine: **a key limited to part of the fleet is not the operator of
the installation**. What an administrator's rights and a scope leave such a key is the hosts of its scope, and what it makes carries that scope. What had no scope to carry (a smart group, a monitoring script, a
host profile, a patch snapshot, a task, a rollout, a role, a token, an alert that names no host, an accepted risk for every host) was changed by it, because the handler asked for an administrator and the
administrator's key said yes. The first list of reviewed families is shorter now (two families came off it) and the tests drive each of the routes below as such a key and as a tenant's administrator. The count
is the readers' findings, with the gap in the Windows one-line installer that one of them pointed at and that was read in the code here.

### High

- **A key's label made it the owner of an account.** A key has a free-text `user` that `verify_token` hands back as the name of the caller, and every route that works on "the caller's own" found the account of that
  name. A viewer key made by a key limited to one group, or by a tenant's administrator, with `user: admin` listed the operator's sessions, deleted its passkey, signed it out and put its own address on the
  operator's notifications, so the alerts of the whole fleet went there. A key that is not made by the operator now gets a label that starts with `key:`, which no account name can, and the routes that act on an
  account (`/api/me/...`, `/api/my/...`, `/api/ui-prefs`, `/api/push/...`, `/api/webauthn/...`, `/api/favorites`, `/api/activity/clear`) answer 403 to any key, whatever it is called. `GET /api/me` is still answered and no longer reads an
  account by the label. In 8.0.0.
- **A key limited to one group rewrote the rules of a smart group that other scopes name.** A role, a key, a rollout or an auto-patch policy can name `smart:<name>`, which means whatever the rules match now. The
  key changed the rules of the operator's group, and a role limited to it then ran a command on a host outside the group; deleting the group took the reach away. Changing and deleting a smart group is the
  operator's; a key limited to part of the fleet still makes a group of a new name. In 8.0.0.
- **The same key made and lifted the operator's accepted risks, and listed those of other groups' hosts.** A `global` record silences a finding on every host, and the key made one (the same request for one host beyond
  its scope was refused). The delete of an accepted risk used the tenant test and never the scope: it lifted the operator's record for a host of another group and the `global` one, and the findings and the alerts for the CVE
  came back on every host. The list showed the host ids and the reasons of the records beyond its scope. A `global` record, and a record for a host beyond the scope, are the operator's to make and to lift, and the list
  leaves out the records of hosts beyond the scope. In 8.0.0.
- **The same key hid the installation's own Needs Attention items from everyone.** An item that names no host (a certificate watch, a monitor, an integration) is the installation's. The key read it in the digest
  and ignored it, which hides it for the operator too, and lifted the operator's own ignores of such items. An item that names no host is ignored and un-ignored by an administrator with no limit only. In 8.0.0.
- **The body of a monitoring script was the key's to change, and it ran as root on a host outside its scope.** A custom script carries no scope stamp. The key edited the body of a script assigned to its hosts (or
  of one assigned to none), and the day the operator applied a monitoring profile to another host the body went with it. The monitoring scripts are the operator's: making, changing and deleting one is refused to a
  key or a role with a scope, reading them is open. In 8.0.0.

### Medium

- **A fleet-wide acknowledgement of a log line, and its delete, were the key's.** `POST /api/logs/ack` with `scope: fleet` silenced the line on every host and closed the open alerts of all of them, and the delete
  of an acknowledgement that names no host lifted the operator's. The same request for one host beyond the scope was refused. Both are the operator's now. In 8.0.0.
- **The alerts that name no host were the key's to resolve, acknowledge, reopen, assign and delete.** The inbox lists them to a key limited to part of the fleet and always did. Its changes went to the installation's
  alerts (a monitor, an integration), and the note it wrote on one went into the incident memory that the autonomy loop reads. It reads them and does not change them, as it already did not mute them. The clear of the
  incident memory and of the receipts of the loop leaves the rows that name no host. In 8.0.0.
- **A key limited to part of the fleet paused and cancelled the operator's rollout.** The start, the resume, the promote and the rollback asked that the rollout stay inside the key's scope, and the pause and the cancel
  were left open because they only stop it. A cancelled rollout is not resumed. All six actions ask. In 8.0.0.
- **It edited, moved, deleted and made tasks about the hosts of other groups.** The list was narrowed to the key's hosts; the edit, the move and the delete asked the tenant and nothing else, and a task was made for a
  host that the key could not see. A task names a host of the caller's reach, and a task that names none is changed by whoever made it. In 8.0.0.
- **A patch snapshot was read and deleted by it.** A snapshot is the package list of the hosts it was taken over. The operator's told the key which software runs on the hosts of other groups, and its delete removed
  the operator's baseline. Every route of the snapshots is closed to a caller with a scope. In 8.0.0.
- **It edited and deleted the operator's host profiles.** A profile sets what is watched on every host it is applied to (drift files, log watches, services, thresholds); the key's edit of the operator's profile
  changed what is watched on the next host the operator applied it to. Editing and deleting one is the operator's, applying one to hosts of the key's own is open. In 8.0.0.
- **It listed and deleted the operator's private saved queries.** The test of a saved query counted any administrator as one that reads all; an administrator with a scope is one that reads the shared queries and
  its own. In 8.0.0.
- **Hosts that came in with a limited key's token were placed by the operator's auto-placement rules, and a PIN had no labels at all.** A rule adds a group, tags and a site to a host by its name or address, so a machine
  that the key controlled landed in the dev group and the `pci` tag, and what is sent there was sent to it. A token that such a caller makes places the host by its own labels, and a PIN is the operator's. The token
  must make a host the key can see (a group, tags or a site of its scope), and the key lists and revokes only the tokens that a caller with a scope made. A host made with no group, by `POST /api/devices/agentless`, is
  refused the same way. In 8.0.0.
- **It switched off and deleted the operator's inbound token that has no host.** The tokens pinned to a host of the key were its own; the ones with no pin (which attribute a payload to any host it names, and the
  create already refused to make for it) were listed to it and followed the same rules. They are the operator's. In 8.0.0.
- **It rewrote a role that reaches beyond its scope.** The update of a role asked that the new scope stay inside the key's, and the old one was not asked. A key limited to prod turned the operator's role for the
  whole fleet into a role for prod with no permissions, and the people who held it lost the fleet. The role that is replaced has to be inside the key's scope, as the delete asks. In 8.0.0.
- **The one-line Windows installer did not lock the data folder.** `client/install-windows.ps1` takes the inherited rights off `%ProgramData%\RemotePower` before anything is written into it (7.5.0); the one-liner that
  the server generates set the owner and no more, so a local user could put a file into the folder until the agent saved its credentials. It runs the same `icacls` call now. Windows could not be run for this: the order
  of the steps is held by a test and both scripts are parsed by a real PowerShell. In 8.0.0.

### Low

- **A key limited to part of the fleet unpinned its own inbound token after making it.** The create refused a token with no host; the edit took the pin off. The edit asks the same. In 8.0.0.
- **A ticket was made from an alert about a host outside the scope.** The alert's whole text became the ticket's first note, and the alert was acknowledged in the key's name. The alert has to be one the caller's inbox
  shows. In 8.0.0.
- **A role limited to a group that is not an administrator wrote the operator's calendar.** The refusal of writes to the operator's own records asked for an administrator's role and a scope, so a role with a
  write permission passed. It asks for a scope. A person logs their own time as before. In 8.0.0.
- **The pre-push hook compared its stamp with HEAD and not with what was pushed.** A push of another branch went through when the stamped commit was checked out, and a push of the stamped commit from another
  checkout was refused. It reads the refs that git hands it, a tag as the commit it points at; a push that only deletes refs asks for `--no-verify`. This is a tool of the maintainers, not of the product.
  In code new in this release.
- **The secret scanner skipped the translation file by path.** A token pasted into `i18n.js` went unseen. The path stays (the dictionary holds the label of an OpenSSH key six times, which reads as a key),
  and a test scans the file for everything else without it and finds the label and nothing more. In 8.0.0.

## The second read of the fixes

The fixes of the round above had been read by nobody else either, so two more people read them. One tried to get round each of them as every kind of caller (a key limited by a group, by a tag or by two things at
once, a role, a tenant's administrator, a key that the operator labelled with the name of an account) and looked for what they broke. The other drove, with real bodies, the write handlers that the earlier readers had read
and not run (rules, windows, policies, schedules, backup jobs, stacks, playbooks, rollouts, scripts, the CMDB, the settings, and every route of a host that takes a second host or a free label). Each finding had to come with a
script that ran against a seeded copy, and the scripts were run again here. Two lessons came back. **A fix that asks for "an administrator that no scope limits" lets a tenant's administrator through, because that is one.**
And **an id that nothing has is not "outside the scope"**: a check that refused a host beyond the scope let a host that does not exist pass, and the id `*` is the key of a fleet-wide acknowledgement.

### High

- **A tenant's administrator made and lifted the fleet-wide acknowledgement of a log line.** The fix of the round above refused a caller with a scope, and a tenant's administrator has none. The acknowledgement is stored under a key
  that every host of every tenant matches, so the administrator of one tenant silenced a line on every tenant's hosts, closed four open alerts of three tenants in its name, and lifted the operator's own acknowledgement.
  Both routes are the platform operator's now: a tenant and a scope are both refused. In 8.0.0.

### Medium

- **A key limited to one group made the same acknowledgement by naming the host `*`.** The check that refuses a host beyond the scope answered 404 for an id that no host has to a caller that a tenant confines, and let it through
  for one that a scope confines, so `device_id: "*"` stored the key of the fleet. The check answers the same to both now, which also closes the same shape in the other 61 places that ask it: an inbound token pinned to
  an id that names nothing, a switch of the checks of a host that does not exist (the Low below). In 8.0.0.
- **One person gave both signatures of a rule of two people with a key she made herself.** A break-glass reveal of a credential, and a change that waits for "a different admin", compare the names of the person who asked and
  the one who approved, and the name of a key is its label (`key:alice`, which is not `alice`). With the key the requester approved her own request and read the credential, and a reboot ran on a tenant's host as
  `mcp:alice (approved by key:alice)`. Both approvals answer 403 `second_signature_needs_a_person` to a request that a key authenticates, before the handler. Rejecting is not a signature and stays open. In 8.0.0.
- **A key limited to one group chose what another principal's scope reaches, by making a smart group of the name that scope uses.** A role limited to `smart:canary` reaches nothing while no group has that name (the operator had
  deleted it, or had set the role up first). The key made `canary` with the rule "every monitored host", and the user of the role reached hosts outside the key's own scope. A caller with a scope does not make a group of a
  name that a role, a key, a rule, a policy, a rollout or a window names; the answer is the one for a name that is taken. In 8.0.0.
- **A tenant's administrator and a key limited to one group put text of their own on the operator's public status page.** A maintenance window can be marked public with a title, and the title is announced on the page that anyone with the
  status token reads ("all services down, call ..."). Writing the text is the platform operator's now, and the page announces only the windows that the operator owns, which also takes the text of the windows that were made
  before off it. The status of the hosts under a window is corrected for every window, as it was. In 8.0.0.
- **An automation rule ran a script that its owner could not see.** This release made the script library the operator's and a test says that every reader of the stores asks. One reader was excused by a line in its list of exceptions
  that said only the platform operator saves a rule, which is not so, and the rule took any script id. A tenant's administrator who knew the id of one of the operator's scripts (it is never listed to it) made a rule, and the body was
  queued as root on its own host with the output coming back to it. The create and the edit refuse a script that the caller may not see, the action looks the script up for the tenant that owns the rule, and the exception is off the
  list (the test fails on the code before). **Behaviour that changed for the operator:** a rule of a tenant that names one of your scripts stops running it. In 8.0.0.
- **A key limited to one group, or a tenant's administrator, cut the power of a host that it does not reach.** The mapping of a host to a smart plug stored any address and outlet, and switching a host off is the key's own `command`.
  The key mapped its own host to the plug of another host, switched its own host off, and the server sent the request that cut the power of the other one (private addresses are allowed here, as plugs are on the LAN). Which plug a
  host is wired to is the platform operator's now; switching a host on or off through that wiring is as before. In 8.0.0.

### Low

- **A key labelled with the name of an account acted as that account on what it owns.** A key limited to a group that the operator had labelled `svc` edited and deleted the host-less tasks of the account `svc`, and one labelled `admin` those of
  the operator. A key that a scope limits (or a tenant, while tenancy is on) is labelled `key:<label>` when the label is the name of an account; a key that nothing limits keeps its label. In 8.0.0.
- **Two routes of a person's own record were not on the list of routes that refuse a key.** The list named `/api/fav`, which no route has (it is `/api/favorites`), and the stamp that hides a person's activity was not on it. A key labelled with
  the operator's name set its favourites and hid its activity feed. Both are on the list, and a test derives the class from the code: every handler that writes a person's own record and asks for nothing but a signed-in caller is driven through
  a key labelled `admin`. In 8.0.0.
- **A key limited to one group rated and rewrote the AI verdict of an alert that names no host.** The acknowledge and the resolve of such an alert were closed to it, and the rating of the verdict and a new triage run (which calls the provider and
  replaces the verdict) were not. In 8.0.0.
- **A key limited to one group switched the checks of a host that does not exist.** It wrote `host_checks_disabled["<id>"]` into the settings of the installation. Closed by the same change as `device_id: "*"`. In 8.0.0.
- **A vault checkout could name the credential of another host.** The reveal answers 404 for that pair, so nothing was granted, and the page of live access showed a row that names a host and a credential that do not belong together. In 8.0.0.
- **The restore under `/api/v1/` was not the restore for the rule of the large body.** `/api/v1/*` is the same route as `/api/*`, and the worker read the versioned path as another route: a body of 3 MiB from a viewer was read before the
  refusal. The shipped nginx files take 2 MB there, so this reached only a worker served without them. In code new in this release.

## The third read of the fixes

Two more people read the batch above, in the same two ways: one attacked the four files that had changed (about a hundred lines), and the other listed from the code the classes that the last two reads had each found again, and drove the
suspects. Most of what they found is **not in the new code**. It is in code that had been read and not driven for one question, what a tenant's administrator may change, because the rounds before drove a key limited to one group, and
a tenant's administrator was in the first list as the same kind of caller. The lesson: **when a list shows a tenant the operator's rows so that it can read them, the edit and the delete must not use the list's test.** The tests
for this round are in the same module as the last one, and 13 of its 40 tests fail on the code before.

### High

- **A tenant's administrator rewrote and deleted the operator's maintenance windows.** A tenant is shown the operator's windows (they cover hosts it may care about), and the update and the delete took "may see" for "owns". The
  administrator of one tenant made the operator's window cover every host of every tenant with commands held and alerts silenced, put a title of its own on the public status page (the check of the last round refused the flag
  `public` and let the text through when the stored flag was already on), and deleted it. A tenant changes the windows that its tenant owns, and the operator changes all of them; the text is the operator's with or without the flag. In 8.0.0.
- **A task that names no host was shown to every tenant, and any tenant could change it.** The store treated such a task as "fleet-level", on the ground that nothing tenant-specific is in it. The text is free text of its maker: the
  administrator of one tenant listed the operator's board and every other tenant's, and rewrote and deleted those rows. A task belongs to the tenant of its maker now (a stamp, `tenant_gate`, written when it is made; for a task made
  before, the tenant of the account that made it, and the operator's when that account is gone or the task came from a key). The operator reads and changes every board. **Behaviour that changed for the operator:** a tenant no
  longer sees the operator's tasks that name no host. In 8.0.0.

### Medium

- **The smart group of a tenant decided what an operator's role, rollout or window reaches.** The names of the groups are one namespace and the rules of a group were run over every host: the administrator of a tenant made `birds`, a role of
  the operator limited to `smart:birds` then reached the operator's hosts that the tenant's rule chose, and a window of the operator that targets a group of that name silenced the hosts that the tenant chose. A group that a tenant
  made holds that tenant's hosts only now, wherever it is named (a scope, a ring, a window), as its stored member list always did. The operator's group matches every host that its rules match, as before. Both readers found this. In 8.0.0.
- **The names that a ring uses were not names in use.** A rollout and an auto-patch policy name a smart group in a ring as a selector (`type: smart`), which the list of names read by the last round did not read: a key limited to one group made
  the group `canary` that the operator's rollout named, and the rollout rebooted the hosts that the key's rule chose. The list reads the stores by their structure now (a ring's selector, a scope's text, a window's target). In 8.0.0.
- **One person gave both signatures with a key of their own and their session.** The key that the requester made asks (`key:alice`), and the person approves from their session (`alice`): two names and one person. A key with the
  administrator role stands for the person who made it now (`created_by_person`, written when the key is made and handed on to the keys it makes), and the approval of a change and of a break-glass reveal compare that person with the
  approver. The key of an AI host (`mcp`) stands for nobody: the person who set it up approves what it asks. A key made before has no person on record and is not compared; make it again to have it counted. In 8.0.0.

### Low

- **A tenant's administrator deleted the operator's scans of an address, and the scans of a host that is gone, by id.** The list and the detail hide them; the delete asked only about a host that exists. It answers 404 as the detail does. In 8.0.0.

## The fourth read of the fixes

Three more people each took a third of the 128 write handlers that a tenant's administrator reaches (a listing of the route table with the stores each one writes, not a sample), and drove every one of them as the administrator of one
tenant, with its session and with a key that it had made, against rows made by the operator and by another tenant. The rule they held it to: **a tenant's administrator reads and changes what its own tenant owns, and nothing of the
operator's or of another tenant.** The three shapes of the two rounds before came back in other stores, and one more: **a limit that is counted over the whole store**, so that one tenant fills it and nobody else can make one. The tests for
this round and the next are in `tests/test_v802_authz_fifth_read.py`, and 26 of its 30 tests fail on the code before the round.

### High

- **The ITSM callback token of a tenant closed the alerts of the operator and of every other tenant.** An inbound token of the kind `itsm` is how Jira or ServiceNow tells RemotePower that a ticket is closed. The token is pinned to a host of
  the tenant, and the callback ignored the pin: it closed every open alert that carried the posted ticket reference, whatever host or tenant it was on, and answered how many it had closed, so it also told the caller which ticket numbers exist
  (Jira keys and ServiceNow numbers run in sequence). A tenant's token closes the alerts of its own tenant's hosts now, and the operator's token closes any. In 8.0.0.

### Medium

- **The list of exposure mutes was the whole installation's.** Each rule names a host, a daemon and a port. A tenant's administrator read the operator's rules and another tenant's in the overview and in the answer to its own add. A caller that a tenant
  or a scope confines reads the rules of the hosts it sees; the rules for every host are the operator's. In 8.0.0.
- **One tenant could fill a limit and leave the operator and every other tenant unable to make one.** The limits on how many of a thing may be stored (50 API keys, 200 automation rules, 100 host profiles, 100 smart groups, 100 auto-patch
  policies, 200 backup jobs, 500 scripts, 50 monitoring scripts, 200 saved queries, 100 scan schedules, 100 network-scan schedules, 200 tunnels, 500 tasks, 5,000 tickets and the others of the same kind) were counted over the whole store. The
  administrator of one tenant filled the 50 API keys with its own, and the operator could not make a key; the same for each of the others. Each organisation has the limit to itself now (`_org_count`), by the stamp the row carries, the host it names or the
  account that made it. In 8.0.0.
- **A tenant's scans deleted the operator's scan history.** The 500 stored scans were one ring, and a new scan evicted the oldest finished ones whoever owned them: six scans of its own host by one tenant's administrator removed 23 of the operator's, with their
  findings, and the same again removed the rest. The ring is kept per organisation, and an organisation evicts its own. In 8.0.0.
- **A ticket that a tenant's key opened with no host belonged to the operator.** The ticket store reads a ticket's owner from its host, and then from the account that opened it, and a key is not an account: the tenant's text landed in the operator's
  helpdesk as an operator ticket, and the tenant could not read its own ticket. A ticket carries the tenant of the caller that opened it now, and the owner is read from that when there is no host. In 8.0.0.
- **A tenant's administrator sent any mail from the operator's mail server.** The ticket's e-mail went through the operator's SMTP, from its address, with a body, attachments and a recipient of the caller's choosing ("your account will be closed, sign in at
  ..." under the operator's name). A tenant mails the people who have written to the ticket by e-mail now, and no one else (a `to_email` that the tenant typed when it opened the ticket, a message that it added from the page, and a contact that it wrote in its own record are not addresses that the ticket has heard from; the fifth read found the last two as ways round the first version).
  The operator mails anyone, as before. In 8.0.0.

### Low

- **A credential that a tenant made was listed on the operator's hosts.** A group, a tag or a site is a label, and tenants and the operator use the same words. A credential that a tenant made for the group `prod` applied to the operator's hosts of that
  group, and the operator could reveal it (a "root" login that a tenant chose to plant). A tenant's credential applies to that tenant's hosts only. In 8.0.0.
- **A tenant's auto-patch policy was an entry of the operator's calendar.** The policy's name is free text, and the mirror into the calendar (which tenants cannot read) wrote it as the entry's title with no owner. The calendar entry is made for the operator's
  own policies only; the maintenance window of the policy carries the policy's stamps as before. In 8.0.0.
- **A tenant read and deleted the operator's compose stack once its host was gone.** The check that asks the host fell through for an id that no host has, and the stack's YAML can carry secrets. A stack is the caller's when the host it is made for is
  one the caller sees. In 8.0.0.
- **A tenant ran the operator's backup job on its own host.** The list, the edit and the delete show a caller the jobs whose targets it all sees. The run asked only which of the targets the caller can manage, so the operator's job for one of its hosts and
  one of the tenant's ran the operator's command on the tenant's host, off its schedule. The run asks the same test as the list. In 8.0.0.
- **Answers that told another organisation's id from one that does not exist.** A foreign scan schedule answered 403 where an unknown id answered 200 or 404; a foreign compose stack, a backup job and an alert (for a mute) answered with another text; and the image
  scan, the PII scan and the secrets scan answered 200 for a host of another tenant and 404 for an id that does not exist. They answer alike now. The ids are random, so this was hardening. In 8.0.0.

## The fifth read of the fixes

Two more people read the batch above. One attacked its diff (about 175 lines), and looked above all for a row that the new limits charge to the wrong organisation, and for a way round the rule for a tenant's mail. The other drove every handler that the
last three batches changed as the principals that those batches had not been tried as (a tenant's viewer, the operator's viewer, a custom role for every host, a role limited to one group, a viewer key and an `mcp` key), and read every list for a row of
another organisation. The second found one Low and said that no list showed a row of another organisation and that no write got through that should not have. The first found these:

### Medium

- **A tenant's key whose label reads as an address made that address a correspondent of the ticket.** The rule for a tenant's mail counted the addresses of the messages of the ticket that were marked as coming in. A message that a person adds from the page is
  marked the same way, with the author's name, and the name of a key is its label: a key called `victim@evil.example` is `key:victim@evil.example`, which reads as that address. Only what the mailbox poller wrote (`channel: email`) counts now. In 8.0.0.
- **The contact of the host was text that the tenant wrote.** The same rule let a tenant mail the contact of the ticket's host, and that is read from the documentation and the notes of the host's own record, which the tenant edits. With one edit of its own record
  the rule was "any address". The contact of the host is not an address that the ticket has heard from. In 8.0.0.
- **The limit on exposure mutes was cut after the answer was built.** The 200 were one list for the installation, kept with `[:200]` after the reply was made: a tenant that added 205 rules left the operator's and the other tenants' new rules dropped, and the answer said they were
  stored. The limit is the organisation's, and the add is refused instead of cut. In 8.0.0.
- **A limit was charged to the wrong organisation when a row names a host of another.** The row's owner was read from its first host before the account that made it: the operator's backup job for one of its own hosts and one of a tenant's (and a tunnel between them) was charged to
  the tenant, which then could not make a job of its own and could not see the job in its list. The account comes before the host, and a backup job and a tunnel carry the tenant of their maker. In the new limits of this round.

### Low

- **A ticket was counted for one organisation and read by another.** The count read the stamp and the visibility read the host first, so the operator's tickets about a tenant's host were the tenant's to read and the operator's to count. One function decides both now. In the new limits of this round.
- **The list of exposure mutes left out the operator's own rules for the operator's other users.** A viewer of the operator's organisation, and a role limited to part of the fleet, read the rules that name a host and not the rules for every host. They read both now. A caller that a role or a key limits to part of the fleet, like a tenant, reads the rules that name its own hosts. In the first version of this round's fix.

## The sixth read of the fixes

One more person read the batch above. They drove the real mailbox poller with a fake mailbox and a fake mail server, drove the limits with the constants lowered, and drove each route as every kind of caller that the earlier reads had used. They found this:

### High

- **A tenant mailed any address from the operator's server again, with no forged mail.** The mailbox poller cut the From line to 200 characters and then found an address in the cut text with a pattern. A sender with a domain of its own, whose mail passes SPF, DKIM and DMARC, wrote
  `"AAAA..." <x@bank.com.attacker.example>` with the cut right after `x@bank.com`: the message joined the tenant's ticket as `x@bank.com`, and the tenant could mail that address from the operator's server. A name in quotes that held an address was read as that address too. The address is
  read once now, from the whole line, by a strict reading (exactly one plain address: bare, in angle brackets or after a name; anything else names none), is recorded on the message (`from_addr`), and every later decision uses it: who may write to a ticket, whom a tenant may mail, whom a survey goes to.
  A message from before the fix counts only when its author text was too short to have been cut. In the fix of the fifth read.

### Medium

- **A limit was checked against one organisation and the row was counted in another.** Three shapes. The exposure rules of a host that a tenant had deleted stayed in the store and were counted in the operator's limit: a tenant moved its rules into the operator's count by making a host, adding 200
  rules and deleting the host, and the store grew by 200 rows each time until the operator was refused. A ticket that a tenant's rule had opened for a host that was deleted later became the operator's, because the owner is read from the host and nothing else named the tenant. And a key of the operator that is
  limited to a label that a tenant's hosts carry was checked against the operator's count while its rows were counted for the tenant, so nothing stopped it (exposure rules, tickets and network scan schedules). The rules of a deleted host go with it, a ticket that a rule opens carries the organisation of
  its host, and a limit is checked against the organisation that will count the row (`_org_count_new`). In 8.0.0 for the rules of a deleted host, and in the limits of the fifth read for the rest.

### Low

- **The operator's own staff were refused mail as if they were customers.** The rule for a tenant's mail applied to every caller that has a tenant, and the operator's staff have one (the default tenant): a role that may patch and command, and an administrator who is not the superadmin, could mail only addresses
  that had written in. A tenant is a caller outside the operator's organisation now. In the fix of the fifth read.
- **A reply to a person who wrote in was refused when the name in the From line held an unquoted comma** (`Mueller, Hans <hans@acme.example>`). The strict reading accepts it. In the fix of the fifth read.
- **The satisfaction survey went to any address that a tenant typed.** With `ticket_csat_enabled`, resolving a tenant's ticket mailed the survey (a fixed text, once for each ticket) to the `to_email` that the tenant had typed, or to the contact in its own host record. For a ticket of a tenant it goes to a person who
  wrote to it by mail now. In 8.0.0.

## The seventh read of the fixes

One more person read the batch above, with the same fake mailbox and fake mail server, the limits with the constants lowered, and every kind of caller. They found this:

### High

- **A tenant's administrator owned the operator's tickets that nobody had opened.** The owner of a ticket that names no host was read from the account named in `created_by`, and the mailbox and the ticket schedule write `email` and `schedule` there. Nothing reserved those names for
  accounts, so a tenant's administrator that made two accounts called `email` and `schedule` read, changed and deleted every ticket that came in by mail (with a stranger's message in it, an IBAN included), and then mailed that stranger from the operator's server. The names that the product
  writes for its own rows cannot be account names now (`_SYSTEM_ACTORS`: a new account, single sign-on, SCIM and LDAP refuse them), an account that has one from before is not read as the owner of such a row (`_account_label`, in every place that reads an owner from a stored label:
  tickets, tasks, windows, scripts, rules and the limits), and the tickets that the mailbox and the schedule make carry a stamp. A test holds the reserved set against the labels that the source writes. In 8.0.0.

### Medium

- **The e-mail address in the personal notification settings of any account was a mail relay.** An account of a tenant, a viewer included, could set any address and be sent e-mail with the names that its tenant gave its hosts and tickets in it, from the operator's mail account, and a
  host named "Your mailbox is full, sign in at ..." gave a "Host offline" mail with that text. Nothing is mailed to the address of a tenant's account until the platform operator turns it on (**Settings > Multi-tenancy**, `tenant_personal_email`, off by default): not the
  notifications, and not the notice of an alert that is assigned to the account. The address is kept, as it also says which account a mail to the ticket mailbox is from, and the page tells the person that nothing is sent. In 8.0.0.
- **The From line was read by a reader that is not a mail receiver's.** Python's parser takes a first line `From : x` for the line that starts a message in an mbox file (no header, no defect), drops a later one, and splits a header at a bare carriage return, and a control character that `str.split`
  counts as white space was folded into a space before the check for control characters. The pattern also took names that a receiver cannot read (a comma, a colon, a bracket, a comment). A receiver that cannot read the line cannot check it against SPF, DKIM and DMARC, so such a line is not an
  address that wrote. The header is read from the bytes (`_from_header_of`: exactly one From header in a plain header block, no bare carriage return, no first line that starts with `From `) and Python's parser has to agree with the count; a name is a quoted string or plain words with no comma,
  colon, bracket, comment or `@`; and a control character refuses the line before any white space is folded. In the fix of the sixth read.

### Low

- **An empty recorded address was read as no recorded address.** A message with two From headers has no address, and the author text that was stored next to it was read in its place, so the mail rule and the survey counted the first of the two. A recorded address decides, empty or not. In the fix of the sixth read.
- **Some senders cannot write to a ticket by mail any more.** A name with an unquoted comma or a comment (`Hans (IT) <x@y.example>`, the old `x@y.example (Hans)`), an address as the name (`jo@x.example <jo@x.example>`), a domain in raw UTF-8, a quoted local part, a `#` or an `=` in the local part and a line over 1,000 characters are lines that a receiver cannot be expected to read as the poller does: the
  message opens a ticket of its own, and the sender can quote the name. A local part with an apostrophe (`o'brien@x.example`) is accepted now. In the fix of the sixth read.

## The eighth read of the fixes

One more person read the batch above. They listed every place that reads a stored label as the name of an account and every label that the product writes, and drove the audit trail, the accepted risks, the mail routes and the mailbox again. They found this:

### High

- **A label that is not on the list of reserved names still gave a tenant's administrator the operator's rows.** Two readers still looked the label up in the list of accounts when a row was read: the accepted risks (the operator's records carry no tenant) and the audit trail. Every key that the
  page makes for the operator is labelled `api`. A tenant's administrator that registered an account called `api` (a viewer is enough) listed the operator's accepted risks, read its audit entries with the host names and addresses in them, and deleted the risks. The same held for the name of an account of the
  operator that was deleted, and for an account that had one of the reserved names from before the names were reserved. A list of names is never complete (`incident-auto-promote` is an actor that one function passes to another), so the fix is not a longer list. A row carries its owner when it is
  written: an audit entry carries `tenant` (the caller's: the account's, or the tenant that the key's record stores, never the account that the key's label happens to name), and an accepted risk carries `tenant` (the operator's as an empty string). A row from before has no stamp, and its label is read as an
  account only when the account is older than the row (`_account_label` with the time of the row, in every place that reads an owner from a stored label). `api` and `incident-auto-promote` are reserved as well, and so is every name that a key of yours has as its label, because a test that compares the caller with the owner of a row compares names. In 8.0.0.

### Medium

- **A key of the operator that a scope limits mailed any address.** The rule for a tenant's mail applied to a caller outside the operator's organisation, and a key limited to one group is inside it; the test mail of the settings had refused such a key all along. A caller that a scope limits mails the people who
  wrote to the ticket, as a tenant does. In the fix of the sixth read.

### Low

- **An address that two accounts hold went to whoever came last.** In the map that tells which account a mail to the ticket mailbox is from, a tenant's account that typed the address of the operator's staff took it from them, and their mail then opened tickets instead of joining them. The operator's account
  keeps an address, and an address that two tenants hold is nobody's. In the mailbox rule of the fifth read.

## The ninth read of the fixes

One more person read the batch above. They listed the places that turn a stored label into an owner by syntax tree (296 sites, 10 of which turn a label into an owner, and 8 of those read a stamp first), and drove the survey, the jobs, the deletion of accounts and the account paths again. They found no High this time:

### Medium

- **The satisfaction survey mailed a contact that a limited key typed.** The fix of the rule for mail held only a tenant's ticket to the people who wrote in. A key limited to part of the fleet, or a role that a scope limits, opened a ticket on a host in its scope with a contact of its own and resolved it: with
  `ticket_csat_enabled` on, the operator's mail account sent the survey to that address, with links that were built from the Host header of the request. The survey goes to a person who wrote to the ticket when the caller who resolves it is a tenant or is limited by a scope, whoever's ticket it is, and such
  a survey is sent only when a public URL is set (**Settings > Notifications**), as a link from the Host header is the caller's to choose. In 8.0.0.
- **The maker of a stored job was read as an account when the job fired.** A job names its maker in `actor`, and the check of which scripts the job may run looked that name up in the list of accounts at the time it fired: an operator's account that was deleted and then registered by a tenant's administrator (or
  the label of a key of the operator's that a tenant had registered first) made the operator's job a tenant's, and it was skipped as a script that its owner may not use. The job carries its owner (`tenant_gate`) and the check reads it; a job from before reads its label only when the account is older than the job
  (`_script_gate_of_job`). In 8.0.2 (the check of the scripts of a job).

### Low

- **What is keyed by the name of an account outlived the account.** Deleting an account removed its avatar and its sessions, and not its notification settings (address and webhook) or its push subscriptions: the next person who registered the name found them in their own settings, and the server sent the events that they
  may see to the old webhook. They are deleted with the account. In 8.0.0.
- **A punycode top-level domain was cut in the pattern for an address in the ticket text.** `ivan@pochta.xn--p1ai` was read as `ivan@pochta.xn` (the first alternative of the pattern won), so a reply from such a contact did not join its ticket. In the fix of the eighth read.
- **The account that LDAP makes at sign-in was not refused the label of a key.** A new account, single sign-on and SCIM refused it; the LDAP path refused the reserved names only. In the fix of the eighth read.

## The tenth read of the fixes

One more person read the batch above. They found that the four changes held, and went on to what stands next to them: the jobs that a tenant leaves behind, the notices that go to an address that a tenant chose, and the text that a tenant owns.

### Medium

- **A tenant's jobs went on running on a host after the operator moved it to another customer.** A stored job names its host by id and checked the tenant and the scope of its maker only when it was made. After `POST /api/devices/<id>` with another tenant, a job of the first customer (a schedule job that runs a
  script, a backup job, a scan or network scan schedule) went on queueing its commands on the host, as root, for the second customer, and the second read the job (the command, the script id) in its own list. A job acts on a host that is its maker's now (`_job_may_act_on_host`: the firing is skipped and the history says why), the scan
  and network scan schedules carry the tenant of their maker like the other jobs, and a tenant does not read the jobs of another tenant. In 8.0.0.
- **The notice for an assigned alert sent the assignee's personal webhook under the operator's rules.** The destination was built without the marks that make the dispatcher hold the address to the rules of an account's own webhook (no private or loopback address for an account of a tenant, checked when the connection is made).
  A name that resolved to a public address when it was saved and to loopback later reached a listener on the server. The marks are set, as they are on the event path. In 8.0.0.
- **A tenant's administrator could keep a worker busy with text of its own.** The pattern for an address in the ticket text started at every character of a long run (64 KB of one letter, in the documentation of a host and in each of its 50 documents): one request cost more than a minute. The pattern starts at the start of a
  run now, and a contact is looked for in the first 20,000 characters of each text. In 8.0.0.

### Low

- **Deleting an account said nothing of the keys it had made.** They go on working (a key can stand for a service), and the answer now names them (`keys_still_active`), so that the person who deletes the account decides about each. In 8.0.0.

## The eleventh read of the fixes

One more person read the batch above. They found that its four changes held, and went on to what stands next to them: a host that changes hands, the scope of a key, and the addresses that a tenant writes into its own hosts. Fixing those meant reading every place where the server connects out to a host's address, and that found more.

### High

- **A tenant's monitoring script kept running as root on a host that you moved to another tenant.** The heartbeat handed the agent every script whose assignment list named the host, and asked nothing of the script's owner. After the move the second customer's administrator read the first customer's script, changed it and deleted it, and the first customer could no longer see it. A script is handed to a host only while its owner may act on that host, the move takes the first owner's scripts off the host, and a tenant never reads a script of another tenant. In 8.0.0.
- **The server's own SSH key was used for the host of a tenant.** Agentless SSH connects with the one key that you set in **Settings > Security**. The host, the user and the port come from the host's record, and an administrator of a tenant writes them. With agentless SSH on, that administrator ran commands as any user on any host that trusts the key, yours included. A host of a tenant is never reached with the server's key. In 8.0.0.

### Medium

- **The first customer's inbound tokens kept writing on a host after you moved it.** An alert token put alerts in the second customer's inbox, a syslog token wrote lines into the host's log buffer, and an ITSM token closed the second customer's alerts (the callback read the tenant of the host the token was pinned to, which was the second customer's by then). A token now carries its owner and the scope of the key that made it, and it is read as one that does not exist when its owner may no longer act on its host. The second customer no longer lists the first one's tokens. In 8.0.0.
- **Jobs and tokens carried no scope.** A key limited to one group made a schedule job, a backup job, a network scan schedule and a token on a host of that group. You moved the host to another group, out of the key's scope, and they all went on acting on it. They carry the key's scope now and stop when the host leaves it. In 8.0.0.
- **A tenant chose the address that the server connects to.** The address of a host is text that its administrator or its agent writes, and the server pings it, asks it over SNMP, calls the RouterOS and OPNsense clients at it, wakes it, runs a playbook on it, pings it when its agent goes quiet, and fetches an image manifest from the registry that an image names. A tenant pointed all of these at the server's own loopback and at the platform's network. A host of a tenant is reached at a public address only (an address, never a name: a name is not looked up for such a host), as a tenant's personal webhook has always been. In 8.0.0.
- **A tenant scanned the platform's network.** A scan connects to the address in the host's record from the server's own network and shows its findings to whoever sees the host. The same rule holds for it now. In 8.0.0.
- **The web terminal connected to any address that the browser named.** The ticket named only the host record, and the daemon took the SSH host from the browser, so a tenant's administrator opened a terminal to the platform's network with any password it tried. The ticket of a tenant's host carries that host's public addresses, and the daemon connects to those only, and to the address it resolved, not to the name again. Restart the web terminal after the update. In 8.0.0.
- **An old job whose maker the row does not name kept acting after a move.** A job or a token made before rows carried an owner, by an account that was deleted since or by an API key, was read as the operator's. The move now writes when the host changed hands, and such a row stops on a host that has changed hands since it was written. In 8.0.0.

### Low

- **A move left behind what the first owner had stored on the host.** Commands that were queued for it went to the second owner's host at the next heartbeat, the first owner's alert and exposure mutes silenced the second owner's alerts and could not be lifted by the first, and the first owner's ticket became the second owner's to read. The move clears the queue and the mutes of the host, and a ticket that a tenant opened stays that tenant's. In 8.0.0.
- **The answer of an account's deletion could name the keys of another tenant.** It lists the keys that the account made. A name can be registered again after it is deleted, and a tenant that registered the name of an operator account read that account's key names. It lists the keys of your own organisation only. In 8.0.0.

## The twelfth read of the fixes

One more person read the batch above. They found that its fixes held at the points they were made, and that the same rule was missing from places next to them: what the receivers do with an address, what the VPN hub and the monitors do with the address of a host, and what a move leaves behind.

### High

- **A tenant claimed the address of an exporter and read its logs and flows.** The syslog and flow receivers know a datagram by its source address and find the host whose address field holds it. The address field is text that a host's administrator or its agent writes, and the last host to claim an address won. A tenant made an agentless host with the address of your firewall and a token of its own, and read the firewall's log lines and flow records. An address that a host of your own organisation holds now goes to that host, whatever a tenant writes, and an address that hosts of two tenants hold goes to nobody. In 8.0.0.

### Medium

- **The VPN hub put a tenant's address in the allowed addresses of its clients.** A tunnel reaches the hosts in its scope, and it took the address of every one of them, a tenant's included. A host of a tenant is in the reach at a public address only. In 8.0.0.
- **Your group and tag monitors probed the address that a tenant had written.** A tenant put a host in the group that a monitor names and gave it a private address, and the monitor connected there and showed the result in the count of failing monitors that every caller reads. A monitor probes a host of a tenant at a public address only. In 8.0.0.
- **A tenant could stall the sweeps (a regression of the eleventh read).** A host of a tenant was looked up by name, one name at a time, and a tenant can make any number of hosts: twenty names behind a slow nameserver held the ping sweep for eight seconds. A host of a tenant is reached at an address now and a name is never looked up for it, which also closes the window in which a name answers differently the second time.
- **The first owner's credentials stayed on a host that you moved.** The SNMP community, the SSH password or key, and the RouterOS and OPNsense secrets that the first owner typed into the host's record were used by the server to connect to the host's address, and the second owner, who sets that address, could point them at a server of its own and read the password there. The move clears them. In 8.0.0.

### Low

- **A request that the first owner had parked for a second signature stayed after the move.** The second owner, who sees the host now, approved it and it ran on its host. The move rejects the host's pending approvals.
- **The ignores of the host and the log lines that were cleared for it stayed too.** A cleared log line has no owner and covered the second owner's lines. The move removes them.
- **`fec0::/10`, the old site-local range of IPv6, passed as a public address.** It is private now, for hosts of tenants and for a tenant's personal webhook. In 8.0.0.

## The thirteenth read of the fixes

One more person read the batch above, and found the rule that a host of a tenant is reached at a public address could be got round, and that four more places believed an address that a tenant had written.

### High

- **An IPv6 scope id carried a second address past the rule.** `2606:4700::1111%x@192.168.1.252` is a public address with a scope id to the standard library, and the text as typed was handed to `ssh` as `user@host`, which splits at the last `@`: the server connected to the private address, at a port that the tenant chose, and the tenant read the error that came back. The check returns the canonical text of the address that it parsed (never the text that was typed) and refuses a scope id, and both SSH argument builders refuse a host that is not a plain name or address. In 8.0.0.

### Medium

- **The monitor fan-out was got round in the same way.** The sanitiser of a ping target keeps letters, digits, dots and dashes, so the colons of an IPv6 address went and `3232:2360:28::` became `3232236028`, which `ping` reads as 192.168.1.252. A host of a tenant is probed at the address that was checked, or not at all. In 8.0.0.
- **A move left the first owner's compose stack and backup jobs readable and runnable.** A stack holds the first owner's YAML and its environment, a backup job a command with a repository password and a destination, and the second owner, who sees the host, listed them, ran the jobs and restored from them. The move drops a stack of another organisation and takes the host off another organisation's backup job (and deletes the job when that was its only host), it cuts the links between the host and the hosts of another organisation, and a tenant never lists or runs the backup job of another tenant. In 8.0.0.
- **Flow evidence and address ownership of other organisations were readable through a tenant's own address claim.** The dependency check read the conversations of every exporter and mapped them through the addresses that the caller claimed, so a tenant learned from the operator's router whether two of the operator's hosts were talking. The "managed" mark of the network discovery counted the addresses of every organisation, so a tenant's discovery list named the addresses that others held, and a tenant hid an address from the operator's list by writing it into a host. Each is the organisation's own now: the exporters among a caller's hosts, and the addresses of the reporting host's organisation (you still read the results of your tenants' agents). In 8.0.0.
- **An address that a tenant's agent reported made it unblockable for everyone.** The set of addresses that may never be blocked, reported or banned took the addresses that every host's agent reports (`host_addresses`), so one tenant kept an address from being blocked or banned on your hosts and on other tenants'. A block or a ban is held to your hosts and to the hosts of the organisations that the decision is about. A public report still leaves out every host of every organisation, because it is filed under your account. In 8.0.0.
- **An alert token without a host took the first host with the name.** The operator's token names a host by its name, and the first host in the store that carried it took the alert, so a tenant that registered the name before the operator did read the operator's critical alert. A host of the operator's organisation wins a name, and a name that two tenants hold names nobody. In 8.0.0.

### Low

- **A host of a tenant that the server cannot check was shown online for good.** The default mode pings it, the server does not, and the state stayed "up". The host starts in manual mode, a check that cannot run is refused at save, and a host made before is put in manual mode by the next sweep.
- **A tenant that claims the address of another tenant's exporter stops that exporter's logs.** The two receivers give an address that two tenants hold to nobody, which fails safe (no tenant reads the other's data) and is listed under Known and unchanged.

## The fourteenth read of the fixes

One more person read the batch above. It found no High issue. What it found was the same kind of thing in five more places: text that a tenant writes (an address, a host name, an attack that its own agent reports) was read as if it described something that belongs to another organisation. One of them, the VPN prefix, is a question that the reader could not answer with its tools; it was answered while the others were fixed.

### Medium

- **The dependency sweep read the conversations of every organisation through one address index.** The page had been made per organisation a round earlier, and the sweep that stores what it sees had not. It mapped the conversations that your router exported through one index over every host, the first host to carry an address winning, and stored the answer. A tenant that wrote two addresses into its own records read, from the dependency page, that the two addresses on your network had been talking, and the sweep raised a "dependency missing" alert for the tenant when they stopped. The address index, the exporters and the lists of peers that the agents send are each an organisation's own now, in the page and in the sweep. In 8.0.0.
- **Where somebody signed in from protected the address for every organisation.** Threat Intel never blocks, bans or reports an address that somebody signed in from in the last 30 days, so that your own staff cannot lock themselves out. The list was one for all accounts: a viewer of any tenant that signed in once from the address it also attacks from made that address unblockable on your hosts and on every other tenant's, and unreportable, for 30 days. Signing in from enough addresses also pushed your own staff's addresses out of the list, which holds 2,000. The sign-ins are kept for the organisation of the account now, with a list of its own for each (200 addresses for a tenant). Your own people's addresses protect every decision, a tenant's people's addresses protect that tenant's decisions and the public report, and the SSH gateway's client addresses count for the organisation of the account that opened the session. In 8.0.0.
- **An alert token without a host took the host of a tenant that carried the name.** The previous round made your own host win a name. A name that no host of yours carries still went to the tenant that did, and your monitoring knows more machines than the inventory does: a tenant that renamed one of its hosts after one of them read that machine's alerts, titles and bodies included. A token without a host finds a host by name among your own hosts only. An alert for a tenant's host comes in on a token pinned to that host, or names it by `device_id`. In 8.0.0.
- **A tenant's agent decided what the Detections rule for bad contacts said about every host.** The rule flags a host that calls an address that "has attacked this installation lately", and it read one map for the installation, made from the word of every host. A tenant's agent says which addresses attacked it, so one tenant made an address that your hosts call (an update mirror) a high-severity bad contact of your hosts and of the other tenants'. Each host reads the evidence that the edge feeds, your own hosts and its own organisation gave. The provider's reputation score is the provider's and stays. In 8.0.0.
- **App discovery said which addresses and ports your monitors and integrations watch.** The "Monitored" and "Connected" marks compared the address, the host name and the name of a host (a tenant writes all three) with your monitors and integrations, and the page answered for any role that sees the host. A tenant read from it which addresses and ports you watch and which you do not. For a host of a tenant only a monitor that runs on its own agent and an integration bound to it count. In 8.0.0.
- **The VPN reach put `/32` after an IPv6 address.** The prefix of one host is `/32` for an IPv4 address and `/128` for an IPv6 one. `/32` after an IPv6 literal is a network of 2^96 addresses, the helper masked it and the hub's firewall let the clients of the tunnel reach all of it. A host of a tenant can be at a public IPv6 address, which its administrator writes. The prefix follows the family now. In 8.0.0.

### Low

- **The archive list and the restore of a backup job did not ask whose the job is.** Both asked only whether the caller may reach the chosen host. A job that another organisation made, or one of yours that also names a host of its own, was listed by its archives and restored from by the owner of that one host: the command carries the job's destination and path, and the history shows it. They ask the same question as the list, the update, the delete and the run now. In 8.0.0.

## The fifteenth read of the fixes

One more person read the batch above, and the places that join hosts by a name or an address were listed again from the code. The reader found no High issue. Two of the Medium findings and one of the Low ones below were found while that list was made, not by the reader; each says so.

### Medium

- **A tenant raised high-severity address and MAC conflicts for you.** The sweep that looks for two hosts with one address or one MAC compared the hosts of every organisation. A tenant that wrote one of your addresses into an agentless host (it takes any address), or the MAC of one of your hosts into its own record, raised an alert in your inbox with the tenant's own text in it, and raised it again each time that it let the address go and took it back. Two tenants whose private ranges overlap, which is ordinary, raised the same alerts with nobody at fault. The sweep compares the hosts of one organisation at a time now. Two hosts of one organisation with the same address or MAC are still a conflict, and you are told as before. In 8.0.0.
- **A tenant could ask your registry account whether a private image of yours exists.** (Found while the list was made.) The image check asks a registry for the digest of each image that a host reports, with the credentials that you saved for that registry, and the host's agent writes the image. A tenant's agent that reported `ghcr.io/your-org/private-app:v2` read "update available" in the container list of its own host when the image exists, and nothing when it does not. For a tag that one of your own hosts runs it also learned which tags you run. An image that only tenants' hosts run is looked up without your credentials now, any other image is asked for without them first, and an image that needed them is marked: a person or a key of a tenant does not read its digest. A row from before the mark is held back from them until the next check. Your own people read it as before. In 8.0.0.
- **One tenant could fill the host limit of the installation.** (Found while the list was made.) The limit (**Maximum enrolled hosts**, 50,000 by default) was checked when an agent enrolled and nowhere else. A tenant's administrator made 300 agentless hosts in under two seconds against a limit of 20, and a store that is full refuses the next host of yours and of every other tenant. Every way of making a host asks the limit now, and one tenant may hold a fifth of it at most (and never fewer than 10), so that one customer cannot leave you and the others no room. In 8.0.0.

### Low

- **A name that a tenant registered decided whose a gateway session was.** The SSH gateway's sessions were read as the account of their name at the time of reading. A tenant's administrator that registered the name of an account of yours that was deleted moved the address that the session came from out of your protection (it protected that tenant's decisions in its place). The row says whose it is when it is written now, and a row from before that is given to the account only when the account is older than the row. In 8.0.0.
- **A tenant's host count lowered the share of the day's Threat Intel limits of your hosts.** The day's lookups and reports are shared out among the hosts that send evidence, and one count covered every organisation's hosts: ten hosts of a tenant took a host of yours from 300 lookups a day to 69. The limit is divided among the organisations first and each organisation's part among its own hosts now. In 8.0.0.
- **A host read the drift state of another organisation's host of the same name.** (Found while the list was made.) A role or a key that is limited to a smart group with a drift rule looked a host up by its name in the store of every organisation and took the first record that carried it. A tenant that registered a name before you enrolled a host of that name decided whether your host counted as drifted for that role, and a tenant's host named like a drifted host of yours was inside the scope. Nothing was read; what moved was which hosts the role reached. A host is found by the record itself, then by the hash of its agent's token, then by its name and host name inside its own organisation, and a host that two records fit has no drift state for this test. In 8.0.0.
- **The suggested dependencies of your hosts could name a tenant's host.** (The reader read this and left it unconfirmed; it was driven here.) The suggestions use one index of addresses over every host that you see, which is every organisation's. A tenant that wrote the address of one of your hosts before you gave it to that host was offered to you as the upstream of the hosts that connect to it, and accepting the suggestion would have let that tenant silence the alerts of your host by taking its own host down. A peer address is matched to the hosts of the same organisation now. In 8.0.0.
- **A dependency that you declare between one of your hosts and a tenant's host is never confirmed by the flow check.** The check reads one organisation at a time since the round before, so what your router exports about a tenant's host is not matched to it. This is the price of the fix and is listed under Known and unchanged.

## The sixteenth read of the fixes

One more person read the batch above. It listed the routes that add a row with nothing in front of them, and the places where the server uses something that is yours on behalf of a name that a tenant writes. It also read the functions that the round before had left unread: the lists in the tests say what was cleared and why. The High finding is the first below.

### High

- **A PIN that enrols a machine could take the place of another.** The PIN (six digits, valid for ten minutes) was drawn first and stored under its hash without asking whether those digits were in use, and nothing limited how many a person could make. A PIN with the digits of one that had just been given to you took its place, and the machine that you enrolled with the PIN you had been shown joined the organisation of whoever had made the second one. A tenant's administrator makes about 180 a second, which is 1.6% for each PIN that lives 90 seconds, and that administrator could then queue a command on your new host. The PIN is drawn under the lock and drawn again when its digits are in use, and an organisation holds 20 live PINs at most. In 8.0.0.

### Medium

- **A host handed to another tenant could be shut down by the first owner's UPS.** A host that depends on a UPS host keeps the link in its own record, and the hand-over cut `depends_on` and `connected_to` but not that link. After you moved the UPS host to another tenant, its new owner's UPS report queued a shutdown, without approval, on a host of the first owner. The hand-over cuts the link, and the shutdown asks again, when it fires, whether the two hosts belong to the same organisation (your own UPS still stops the hosts that you wired). In 8.0.0.
- **A tenant read the digest of your private images in the preview and the receipts of the automatic updates.** The container list of a host had been made to hide a digest that your registry credentials fetched, and these two views of the same cache were not. They carry the digest of every image that they name, and read the cache with no caller. They hide it from a tenant now, by the same question. In 8.0.0.
- **A key limited to one group could fill the host limit, and the tenants together could take the last fifth of it.** A key that you limit to a group made hosts until the whole limit of the installation was used, and refused you and every tenant after that. The key holds a fifth of the limit inside its scope now (never fewer than 10), and the tenants together may hold the limit less its last fifth, so that you always have room. In 8.0.0.
- **Two more stores had no limit.** One tenant made 5,900 inbound webhook tokens, which every intake request reads whole (your own alert token then took 55 milliseconds in place of 8), and 1,500 blocks by hand in the Threat Intel ledger of the installation, and as many firewall rules on one host. An organisation holds 200 inbound tokens, and a host 200 blocks made by hand and an organisation 2,000 (the automatic blocks have a limit of their own and are not counted). In 8.0.0.
- **Every administrator of a tenant reads, and can run, the playbooks that you store.** The writes are yours alone, and `run` is open on purpose (a tenant runs a playbook against its own hosts), so the YAML is read by whoever may run it. This is not changed and is listed under Known and unchanged, with the advice. In 8.0.0.

### Low

- **A registry on a private network was read as public.** An image that one of your hosts runs, on a registry that answers anyone who can reach it (a private address), was marked as readable by everybody, so the container list of a tenant's host said "update available" for the image that you run and not for one that you do not. A digest from a private address is yours to read now. In 8.0.0.
- **A host of a tenant named like one of yours was measured against your target for that name.** The service-level target that you set for a host name was matched by name, and a tenant writes the name of its hosts: its page showed your number. A host of a tenant is matched by its id, its tags, its group and the default. In 8.0.0.
- **A tenant that named its hosts to sort first took the slots of the automatic updates.** The plan is in the order of the host names, and each run updates a few hosts: one that sorted first every time left yours no turn. Your own hosts come first now. In 8.0.0.

## The seventeenth read of the fixes

One more person read the batch above. It listed the stores that only grow, the places that make an id from fewer than 64 bits and the saved secrets that a command carries to a host, and it drove each one as a tenant's administrator and as a key limited to one group. A sixth Medium came from reading the limits beside the ones it named.

### Medium

- **The table of live windows only grew, a deleted host left rows in four more stores, and an ignore took any text.** The window that tells a host its live view is open was written for any host that an administrator sees and never cleaned, and the heartbeat of every host reads the whole table (2 ms with none, 78 to 107 ms with 100,000 rows). A tenant that made a host, opened its live view and deleted it 33 times a second left 2.8 million rows a day. The log sweep of a host and a dismissed dependency or link suggestion (it names two hosts) stayed after the host was deleted, and an ignore of a container took any text (one tenant added 1,500 rows, 633 KB, which every page that lists the ignores reads). A window that has run out goes at the next write, a deleted host takes its rows with it (the purge has a rule for each of the four stores and for the UPS link), the four stores that had no declared shape have one, and an ignore of a container must name one that the host reports (a host reports 100 at most). In 8.0.0.
- **An id that a request makes could be taken over.** The id of an inbound token was 32 bits, drawn without asking whether it was taken, and edit and revoke asked whether the id is one the caller may manage and then took the first row that carries it. A tenant's administrator that drew the id of one of your tokens disabled it, pinned it to its own host (so your alert appeared in its inbox) and deleted it. A tenant makes 99 tokens a second, so that is 0.4 expected hits a day against 200 of your tokens. The id of an agentless host (48 bits) took the place of the record of another host the same way, and so did the id of a tunnel and of a compose stack. Every id that a request makes for a store that more than one organisation writes to is drawn again while it is taken, an inbound token id is 64 bits, a row of a token is found by its id and its secret, and the alert id is 64 bits. In 8.0.0.
- **A key limited to one group filled the pools that you share.** A key that you limit to a group made 200 inbound tokens (every intake request reads them all) and your own next one was refused; the same held for the blocks that people make by hand and, by the same reading, for rules, scripts, schedule jobs, rollouts, auto-patch policies and time entries. Such a key holds a fifth of an organisation's limit (never fewer than 10) in each of them. In 8.0.0.
- **The schedule and the rollouts counted every organisation together, and a policy of a tenant pushed your rollouts out.** A tenant's administrator that filled the 200 jobs of the schedule, or the 100 rollouts, left you and every other tenant unable to add one. A policy of a tenant that spawns a rollout (a cron of every minute does) took the oldest rollout of any organisation out of the store once there were 100, yours included and running ones too. Each organisation has the limits to itself, and a rollout makes room only by removing the oldest finished rollout of its own organisation. In 8.0.0.
- **The preview of the automatic updates told a tenant which of your private images exist.** The digest values were hidden in the last batch, and the row stayed: a project of the tenant's host is listed only when the registry's digest of an image differs from the one the host runs, so a tag that exists gave a row and a tag or a repository that does not exist gave none. The preview, the receipts and the held rows leave out a project that rests on a digest that only your credentials could fetch. In 8.0.0.
- **The ACME issue route put your saved DNS token into a command for a key limited to part of the fleet.** The command carried the token for a domain that the key writes, to a host that the key may run commands on, and acme.sh keeps the token in `account.conf` on that host. A key limited to part of the fleet issues with what acme.sh finds on the host, as a tenant does. In 8.0.0.

### Low

- **A private registry whose name did not resolve at the second look was read as public.** The check answered "public" for a name that failed, so the digest of an image on a registry of your own network was readable by a tenant for as long as the lookup failed. It answers "private" for a name it cannot look up. In 8.0.0.
- **The check of the host limit cost the square of the fleet for a scope that names a smart group with the drift facet.** One agentless host made by such a key took 92 ms at 1,205 hosts and 278 ms at 2,408, under the lock of the host store, and every request that such a scope reads cost the same. The index of the hosts and the set of drifted hosts are worked out once for a request. In 8.0.0.
- **A host that was told to shut down with a UPS host that is gone kept the link.** It could not act (the ids are random), and it is gone with the UPS host now. In 8.0.0.

## The eighteenth read of the fixes

One more person read the batch above. It drove the share that a key limited to part of the fleet holds, against a tenant's key with the same scope and against every pool that such a key reaches; it read the trims of the stores that several organisations write to; and it ran two processes against the enrolment PIN, which held (20 for each organisation, 60 PINs of 240 mints, all different, on JSON and on SQLite).

### Medium

- **A tenant's administrator could erase your pending approvals.** The ledger of parked changes (the four-eyes approvals) was cut to the newest 200 rows of every organisation together, pending ones included. A tenant that parked 230 reboots of its own host (every one answered 202) pushed your pending request out of the ledger: your list no longer showed it, a second administrator's approve answered 404, and nothing said it had gone. The ledger is cut for each organisation now. What goes is the organisation's own oldest rows that nobody waits on, and when every row of its is waiting, its own oldest waiting ones, which expire and are told as expired like any request that nobody answers in an hour. In 8.0.0.
- **The share of a key limited to part of the fleet counted the rows of every organisation.** The rows were counted by the stamp of the scope over the whole store, so a tenant's key limited to a group called prod and your key limited to prod refused each other (ten tokens, ten jobs and ten scripts of the one key left the other none). The rows that count are those of the caller's own organisation. In 8.0.0.
- **Nine more pools had no share, and so did the saved query templates.** A key limited to a group made 49 viewer API keys and your own next one was refused (the limit is 50); the same held for backup jobs, the two kinds of schedule, tasks, alert mutes, tickets, smart groups and host profiles, and for the tunnels and the exposure mutes. A viewer of your organisation saves private queries and 200 of them left no room for anybody else's. Every limit that is counted for an organisation asks one helper now, which asks for the organisation's own rows and for a caller's share of them (a fifth, never fewer than 10); a viewer holds a fifth of the templates. In 8.0.0.
- **An ignore of a container outlived the container.** The bound of the last batch was what a host reports at one moment (100), and the list of containers is overwritten by every heartbeat, so a host that reports other names each time left one row for every name ever ignored: 1,000 rows (204 KB) after ten rounds, and 100,000 rows cost half a second on every read of the ignores and of the container list. An ignore of a container drops the ignores of the host's containers that it no longer reports. In 8.0.0.

### Low

- **A policy that found no room for its rollout skipped the run without a word, and a draft could be removed to make room.** The audit log says `autopatch_rollout_skipped` now, and only a rollout that has finished is removed. In 8.0.0.

## The nineteenth read of the fixes

One more person read the batch above. It listed every limit that counts a whole store and read who adds to each one, read the stores that are cut to their newest rows, and drove the ledger of parked changes with a key limited to a group and with a rollout that names no host. Four more findings came from the two scans that were built to close what it found.

### Medium

- **A rollout that a tenant started erased your pending approval.** The start of a rollout is parked with no host, and a row with no host was counted in your pool whoever parked it. A tenant's administrator that started its own draft rollout 230 times (every one answered 202) pushed your pending reboot out of the ledger. A parked row carries the tenant that parked it now, and the tenant's own administrators see it (they did not: a row with no host was shown to you only, so no second administrator of the tenant could decide on it). In 8.0.0.
- **A key limited to a group could push your approvals out of the ledger from inside your own organisation.** 230 reboots of a host in its own scope erased your pending request for a host outside it. When the ledger overflows, a scope's rows are cut to a fifth of it (40) first. In 8.0.0.
- **The roles, the SNMP trap rules and the enrolment tokens still counted the whole store, and the saved query templates carried no stamp.** A key limited to a group made 47 of the 50 roles and all 200 trap rules, and the enrolment tokens (1,000 for an organisation) had no share for it. Each asks the one helper now (the organisation's own rows and a key's fifth), carries the stamp, and keeps it when it is edited. The tenants together may hold the enrolment tokens up to all but a fifth of the total, so you always have room. In 8.0.0.
- **A ticket kept 1,000 messages only when the messages came by mail.** A reply from the page, a mail sent from it, a customer's reply in the portal and the note of a recovered alert were not held to it: a tenant's administrator added 1,105 messages (9 MB) and your list of tickets took 0.12 s instead of 2 ms. One helper asks whether a ticket has room (1,000 messages and 200,000 characters) at all five places that add one, and a mail is refused before it is sent. In 8.0.0.
- **Nothing bounded the accounts of a tenant.** An administrator made 120 accounts in 20 seconds, and 20,000 of them made every request of the installation 50 times slower. An organisation's administrators make at most 1,000 accounts by hand. In 8.0.0.
- **A tenant's acknowledged log lines pushed yours out.** The 2,000 acknowledged lines were one list and the oldest went: 60 acknowledgements by a tenant erased yours, and the line you had cleared alerted again. The 2,000 are each organisation's own now, and a key limited to part of the fleet holds a fifth of them. In 8.0.0.
- **The attempts of a tenant's rule pushed yours out of the ledger that the guards read.** The ledger of automation attempts (500) was one list. The cooldown of a host and the cap on hosts per hour read it, so after a tenant's rule had made 500 attempts (a suppressed attempt counts too) your rule's guard forgot that it had just fixed a host. The ledger, and the receipts of the autonomy loop (2,000, which wait for their verification), are cut for each organisation, and an attempt and an acknowledged line carry their organisation from the day they are written: the host that a row names is looked up when the list is cut, a deleted host leaves its rows as history, and they would have fallen into your share (a tenant that made 600 attempts and deleted the host pushed yours out). Found by the scan of the stores that are cut. In 8.0.0.
- **A key limited to a group could fill your list of accepted risks.** A key may accept a risk for a host of its own, and the 5,000 accepted risks of an organisation were one pool: a key could make records for its own hosts until the 5,000 were gone, and your next one was answered "Too many accepted risks". The key holds a fifth of the pool (1,000), and a record that replaces its own is not a new row. Found by the scan of the limits on a whole store, once it counted counters as well as `len()`. In 8.0.0.
- **One customer could fill the portal's approval queue.** A contact made 10 requests an hour and filled the 500 in two days; the contacts of every other site were answered "queue is full" until an operator cleared it. A site holds a fifth of it (100). Found by the scan of the limits on a whole store. In 8.0.0.

### Low

- **The share of a key counted other people's rows of the host.** The alert mutes and the exposure mutes were counted by the host that a row names, so your ten mutes of a host used up the share of a key that had made none. Both carry the stamp now, and the share counts what the key made. In 8.0.0.
- **The audit line of a policy that found no room was written at every fire of its schedule.** 20 policies on a schedule of every minute wrote 20 lines a minute. It is written once an hour for a policy.
- **The limit of the scan schedules was counted before the lock.** Sixteen requests at once at 99 of 100 made 111 to 114. It is counted under the lock that the row is added under.
- **The debug log was never rotated.** While debug logging is on, any signed-in account may post 200 entries of 1 KB to it in one request. The file is moved aside to `debug.log.1` at 5 MB.
- **The two lists of muted secrets were cut after the answer was built.** The 2,001st fingerprint (and an organisation's 1,001st host) was answered "muted" and dropped. It is refused with 400 now. Found by the scan of the stores that are cut.

What holds this. `tests/global_caps.py` lists, from the code, the functions that lock a store and refuse a request when a count of the whole store (a `len()`, or a sum or a counter over its rows) reaches a limit: 40 are left, and each is on the list in `tests/test_v802_global_caps_ratchet.py` with the reason that nobody who is not the operator adds to it, checked against the route tables the dispatcher uses (`_PLATFORM_ROUTES` and `_OPERATOR_ORG_ROUTES`), or with the share that it keeps. `tests/global_trims.py` lists the functions that cut a store to its newest rows: 47 are left, with 16 helpers that cut a list they are handed (the alert ledger among them), each with its kind, and the two stores that a rule's guard and a waiting receipt are read from are cut for each organisation. Both lists only shrink.

## The twentieth read of the fixes

One more person read the batch above. It drove the ledger of parked changes with eight processes on SQLite, drove every cap that the two scans list as "bound" or "gated" as a tenant's administrator, a viewer and a key limited to a group, and read the stores that the scans cannot see (a limit that is counted before the lock, a list that a helper is handed).

### Medium

- **A tenant could fill the settings document with names of checks.** `POST /api/checks/toggle` stored any text, up to 128 characters, as the name of a check that a host has switched off, with no bound. A tenant's administrator sent 3,000 of them for its own host: `config.json` went from 30 bytes to 393 KB, and nearly every request of the installation reads it (your read of the page about you took 6.7 ms instead of 1.0; the state that 40,000 leave, 5.3 MB, took 79 ms to read and 261 ms to write to). A host keeps at most 500 checks switched off, the hosts of one organisation 5,000 together, and a key limited to part of the fleet a fifth of that over the hosts of its scope. In 8.0.0.
- **A tenant could fill your 1,000 mutes of hosts, and the mute of a deleted host stayed.** The mute of the secrets of a whole host is a list of host ids in the settings. Deleting a host did not take its id out of the list, so a tenant that made an agentless host, muted it and deleted it three times left three mutes that were counted for you (the host was gone, so the owner was read as the operator): a thousand such cycles took about 25 seconds and your next mute was answered "secret mute limit reached". The limit also counted the pool of whoever asked and not the pool of the organisation that owns the host: with your pool full you were refused a mute of a tenant's host that counted for the tenant. A mute goes with its host, and the limit counts where the host is. In 8.0.0.
- **A customer's reply was dropped without a word once a ticket held 200,000 characters.** The mailbox poll skipped a reply to a full ticket and went on: the mail was marked as read, nothing was recorded and nobody was answered. A mail client that quotes the thread sends 8,000 characters, so 24 replies fill a ticket, which the limit of 1,000 messages never did. The reply opens a ticket of its own now, in the organisation of the full ticket, whose first line says which number it named; the sender gets the acknowledgement of a new ticket, and the audit log says `ticket_reply_overflow`. Since the previous batch.

### Low

- **An account that is not an administrator could rotate your lines out of the debug log.** While debug logging is on, any signed-in account may post, and a viewer of your own organisation that posted all it may (200 entries of 1 KB) took your marker out of both files in 53 requests. An administrator's browser may send 200 lines a request; any other account sends 20 lines a request and 20 requests in ten minutes, and the rest are dropped as when debug logging is off.
- **The sessions of the SSH gateway were one list of 2,000 for the installation.** Threat Intel reads them as a reason never to block an address, and 2,000 sessions of a tenant's account took your session, and the protection of the address, out of the list. They are cut for each organisation now (each row carries its organisation). The module is off unless you turn it on.

## The twenty-first read of the fixes

One more person read the batch above. It drove the new limits as a tenant's administrator and as a key limited to a group, listed by syntax tree every handler that locks the settings document and that a tenant's administrator reaches (27 handlers and 20 other functions), and ran the parking race of the ledger and the checks on Postgres as well as on JSON and SQLite (the same results). One finding is not in the batch at all.

### Medium

- **A tenant's agent could replace the credential that you issue certificates with.** A heartbeat that carries `dns_creds_harvest` (the answer to "Import from agent" on the DNS page) was stored whether or not you had asked for an import from that host, in `acme_dns_credentials`, your one saved credential for a provider, which is not keyed by host. An ordinary heartbeat from a tenant's agent replaced your Cloudflare token with the tenant's: your certificate renewals then failed, or your DNS changes landed in an account that the tenant controls. A harvest is stored only while an import from that host was asked for and only for a host of yours, and what is ignored is written to the audit log once an hour for a host (`dns_creds_harvest_ignored`). In 8.0.0.

### Low

- **A mail that no ticket could be made of left its attachments on disk and a line in the audit log that said a ticket was opened.** When the organisation held the most tickets it may, the reply to a full ticket was dropped after its attachments were stored and after `ticket_reply_overflow` was written. Whether there is room is asked first now, nothing is stored for a mail that no ticket can be made of, and `ticket_mail_refused` says so once an hour for an organisation.
- **A key limited to a group was not held to the debug log's limit.** An administrator key that a scope limits counted as an administrator and wrote 200 lines a request: it took your lines out of both files in 53 requests. Any caller that a scope limits writes 20 lines a request and 20 requests in ten minutes.
- **The share of a key over the checks that a host has switched off counted the entries of every organisation.** A tenant's ten entries on its own host, which carried the group that your key is limited to, refused your key its first toggle, and your key's ten refused the tenant's key limited to the same group. The share counts the entries of the caller's own organisation on the hosts of its scope.
- **The first owner's mute of a host's secrets, the checks it switched off and the apps it hid stayed on the host when you moved it to another tenant.** The new owner saw the host muted ("active 0") and could lift it. Moving a host clears them, as it clears the alert and exposure mutes.

## The twenty-second read of the fixes

One more person read the batch above. It listed by syntax tree the 288 functions that a heartbeat reaches (about 25 of them write a store) and read each one that takes a name from the body, drove the log, trap and alert receivers with a tenant's tokens, the queue of the customer portal and the hand-over of a host, and ran the new checks on JSON, SQLite and Postgres (the same results). It found nothing at Medium or above, and five Low findings. Two more Low findings turned up while looking for the class of one of them: a table in a process's memory that a request can add a key to.

### Low

- **The ask of an import from an agent never ran out, and it stayed on the host when you moved it.** "Import from agent" on the DNS page sets a flag on the host, and the heartbeat turns it into a request to the agent. The flag was cleared only when the agent answered. A host that never answered was asked at every heartbeat for ever. A host that you moved to a tenant was told to read its own acme.sh account file and send it (the server dropped what came back, and wrote one line an hour). A harvest that came hours after the ask replaced your saved credential. The ask carries its time and runs out after 15 minutes, only a host of yours is asked, and moving a host ends it.
- **What a host reports for something that is not its own was refused without a trace.** A heartbeat can carry the result of a monitor, a script, a scan or a collection. The server takes it only for what is assigned to that host, and said nothing about the rest. The audit log says so now, once an hour for a kind of report (`agent_report_refused`): one line for all hosts, because the live log holds 500 lines and the hosts of a tenant must not turn it over. The line names the first host of the hour and counts the refusals that it holds back. The harvest that nobody asked for (`dns_creds_harvest_ignored`) is written the same way.
- **Approving a queued request of the customer portal lost the request when the helpdesk was full.** The request was taken out of the queue first and the ticket could not be made: the person who approved it saw one error, and the customer saw nothing. The request goes back to its place, and the audit log says so (`portal_ticket_approve_failed`).
- **After you moved a host, its new owner read what the first owner's automations had done to it.** The list of attempts was filtered by the host and not by the organisation that made the attempt, so the names of the first owner's rules and scripts, and what they ran, were shown to the new owner. It is filtered by the organisation now, and an attempt that was written before the organisation was kept goes to the first owner with the move.
- **A key limited to a group could use up a tenant's list of switched-off checks.** The share of the key was counted in your own organisation, so what the key switched off on a tenant's host counted against the tenant and against nobody's share: 30 entries on one host and 20 on another refused the tenant. The share is counted in the organisation that the host belongs to, over the hosts of the key's scope. The tenant can switch the checks back on, so nothing was lost for good.
- **The report route of the browser's content security policy kept a key for every address that ever posted to it.** The route takes no sign-in, and its table of buckets was cut only when the same address came back, so a prefix of addresses filled a worker's memory a few hundred bytes at a time (a worker that is killed is started again, which is why this is Low). The table holds 2,000 buckets now: the ones whose minute is over go first, and then the oldest half. The same scan found two tables of hosts' ids that only grew (`_noted` of the appliance sensor and `_METRIC_SEEDED`); both are bounded as well, and so is the push daemon's table of nudges, which kept one entry for every host that had ever connected.
- **The SSH gateway kept every address that it had ever banned.** An address that fails 20 sign-ins is banned for ten minutes, and the ban was taken out of the table only when the same address came back, so a prefix of addresses filled the daemon's memory. The gateway takes connections from anywhere, and the module is off unless you turn it on. The table holds 10,000 addresses: the bans that are over go first, then the half that ends soonest.

What holds this. `tests/process_tables.py` lists, from the code, every table that a process keeps in memory and that a function adds to: a dict, a set or a list at the top of a module (seen by its name and through `A.`, which is how a handler module reaches the tables of api.py), and the tables that an object keeps (`self.x = {}`), which is where the daemons keep theirs. A `defaultdict` counts when it is read. 31 and 21 are left, and each is on the list in `tests/test_v802_process_tables_ratchet.py` with its kind (a registry, a counter, a name of the code, an id of a host, a saved row, bounded, or gone with the request) and a reason. A table that a host id or a saved row keys, and that nothing removes from or measures, fails the test. The list only shrinks. The four places that write one audit line an hour (a policy without room, a harvest nobody asked for, a refused mail, a refused report) share one function, `_once_an_hour`, which holds at most 2,000 keys.

## Open

Nothing that is an attack. The remainders are in the next sections, and three feature gaps:

- **A host of a tenant on a private network is not checked by the server.** The server does not ping it, ask it over SNMP, call its router or firewall, scan it, wake it, probe it with a group or tag monitor or route to it through the VPN hub, because the platform's own network is not the tenant's, and it does not look up a name for such a host. Such a host reports through an agent, which needs no inbound connection. A list of the networks that the server may reach for one tenant is not built.

- **The folder download of the file manager stops at about 1.5 MB with the shipped nginx files.** The agent sends the archive of a folder in pieces of 4 MiB, which is 5.6 MB as base64 with its JSON, and the
  server block of the shipped files takes 2 MB: nginx 1.30.8 answered 413 to a piece of 5.6 MB and passed one of 1.9 MB. An installation whose nginx takes more than that is not affected. The fix is a smaller
  piece in the agent (1 MiB), which changes what an agent sends, so it waits for the next release. In 8.0.0.
- **The Image updates page shows a tenant no rows.** The page filters its rows by a host id that a row of an image does not carry, so it answers a tenant with an empty list (it never shows another organisation's image). The container list of a host shows the update flag as it should. The page gets rows made for the caller when it is next changed, and they will read the digest through the same check as the container list. In 8.0.0.

## Known and unchanged

- **A mail that no ticket can be made of is not answered and not read again.** When an organisation's helpdesk holds the most tickets it may, a new mail to the ticket mailbox is not made into a ticket, the sender gets no answer, and the poll does not read the mail a second time. The line `ticket_mail_refused` is yours (the platform operator's): it says once an hour that an organisation's helpdesk is full, and a tenant's own audit view does not hold it. Close tickets to make room; a mail that arrives after that is made into a ticket.
- **A host that you hand to a tenant keeps what acme.sh saved on it.** When the host issued certificates with your DNS token, the token is in the `account.conf` of that host, and the server cannot remove a file from a host that is no longer yours. The server itself never sends your saved credentials to the host of a tenant. Rotate the token, or clear the file, when you give a host away.
- **The live audit log is one list of the newest 500 lines, and every account and every host writes to it.** A tenant's administrators write lines for what they do, and the agents of a tenant's hosts write one for an enforced configuration or a refused report, so a flood of them turns the live view over in minutes. The lines that roll out go to the archive (Audit log, then Archive) and, when `audit_worm_path` is set, to the append-only copy; the chain check reads what the live log holds. Keep the append-only copy if you rely on the log as evidence. The two lines that this review added for a host's agent are one line an hour for a kind.
- **A monitor of yours that runs through a host goes on running through it when you hand the host to a tenant.** A monitor that names a host (`via_host`) is sent to that host's agent, and the tenant's agent then receives the target and the port and reports the result. That is the setting working as intended when you watch a customer's network from the customer's own host, so a hand-over does not change it. Move or pause the monitors that run through a host before you give it away if you do not want the tenant to see what they probe.
- **The playbooks that you store are a shared library.** Every administrator of a tenant reads the YAML of your playbooks and can run one against its own hosts; the writes are yours alone. A playbook is where addresses and variables live, so do not write a password or a token into one: it is read by every administrator of a tenant and by every role that may run playbooks.
- **The machines that enrol with a token that a key limited to part of the fleet made count against the limit of the installation and the share of their tenant, not against a share of that key.** The key's own share (a fifth of the limit, inside its scope) applies to the hosts that it makes through the API.
- **A dependency that you declare between one of your hosts and a tenant's host shows as "unverifiable".** The flow check reads the conversations of one organisation at a time, because the address of a host is text that its administrator writes: matching what your router exports to a tenant's host would let a tenant that wrote one of your addresses learn that your hosts talk. The edge you declared stays, the map draws it, and it is not confirmed by traffic. Declare it for the note, not for the check.
- **A tenant's mail goes to the addresses that the mailbox recorded, and the From line of a message is the sender's own claim.** A message that names a ticket joins it only from an address that is on the ticket, and a tenant types the contact of a
  ticket it opens. A tenant that can send mail to the ticket mailbox with a forged From line (the address is read from the whole line by a strict reading, but the line itself is what the sender wrote) can therefore name an address that is on its own ticket as a correspondent, and then
  mail it. The SPF, DKIM and DMARC checks of the mailbox's provider are what refuse such a message, and they do for any address whose domain enforces them. A line that does not name exactly one plain address (a name with a comma, a colon, a bracket or a comment in it, an address inside an unquoted name, an unclosed bracket, two From headers, a bare carriage return in the header block, a comment after
  the address) writes to no ticket. There is no setting that turns the ticket e-mail off for one tenant.
- **A tenant's personal e-mail address is not checked, so it is off until you turn it on.** With **Use the e-mail address of a tenant's account for its personal notifications** on (**Settings > Multi-tenancy**), an account of a tenant can have this server's mail account send e-mail to
  any address, with the names of its hosts and tickets in it. Nothing proves that an address belongs to the person who typed it (a confirmation by mail needs a page that this release does not have), and the setting is yours to turn on knowing that.
- **A key of yours can carry the label of an account, and a tenant's administrator can tell which names your keys carry.** You name your keys as you like (a key that nothing limits keeps its label), so a key can be labelled with the name of an account of a tenant that was made first, and the
  refusal to give an account a name that a key has tells a tenant's administrator that the name is taken (400 where a free name gives 201). What your key makes is told from the tenant's by the stamp that the row carries, not by the name, and the label of a key is not a secret (it is in your audit trail).
- **The keys that an account made go on working when the account is deleted.** A key can stand for a service and outlive the person who made it, so it is not revoked with the account. The answer of the delete names them, and revoking is a decision for the person who deletes the account (**Settings > API keys**).
- **An address that hosts of two tenants hold belongs to nobody, so a tenant can stop another tenant's logs by claiming its address.** The log and flow receivers cannot tell whose an address is when two customers write the same one (overlapping private ranges make that ordinary), and the alternative, giving it to the first or the last to claim it, hands one customer's data to the other. Nobody receives it, and the receiver's journal says which address. Give each customer's exporter an address that is its own, for example the tunnel address of its VPN.
- **The evidence of a tenant's host is reported under your keys, and the host's own word is all that backs it.** An agent says which addresses attacked it and how often, and a report goes to AbuseIPDB and SniffCat under your account when the evidence of the hosts that saw an address meets the bar: a tenant's alone, or several organisations' put together (the page's report log for each tenant exists for that case). A tenant that invents evidence can have an address of its choosing reported, and looked up, as often as its hosts' shares of the day's limits allow. Nobody else reads it: the Cloudflare list takes only what the edge or your own hosts saw, and the detections of another organisation do not read it. Advice: switch reporting off in the Threat Intel settings if you host tenants whose word you do not trust, or lower the day's report limit.
- **A host keeps its own record when you move it to another tenant.** It is the same machine, so its notes, tags, alert history, metrics and CMDB entry stay with it, and the new owner reads them. What the first owner set up to act on the host, or to be quiet about it, does not stay (see the eleventh read). Clear what the next owner should not read before you move a host.
- **User names are one namespace for the installation.** A tenant's administrator that makes an account with the name of another organisation's account is told that the name exists. Telling a taken name from a free one is what a shared namespace
  does, and a name per tenant would change every sign-in. The names of the operator's and of other tenants' accounts can be tried one by one, at the rate that the account routes allow.
- **Each organisation has its own limit, so the store can hold more than the limit says.** 50 API keys is 50 for the operator and 50 for each tenant. The limits were there to bound the size of a store, and the number of tenants bounds it now (200 at most).
- **Two keys with one label share one name for what they make.** A key that a limited caller makes is labelled `key:<name>`, and a key that a scope limits is given the same form when its label is an account's name, so two keys of
  different tenants that were both called `svc` own things under `key:svc`. The readers found no case where that gave more than the tenant and the scope already allow (a task, a saved query and a vault checkout are
  all judged by the tenant first). A label with the key's id in it would remove the sharing and would change every name in the audit log. What a key made before the label rule owns carries its old label.
- **A key made before 8.0.2 is not attributed to a person.** The two-person rules compare the person behind a key with the approver, and a key that was made before the field was written has none. A person who has such a key can ask with
  it and approve with their session. Make the key again.
- **A key or a role of your own organisation that is limited by a group, a tag, a site or a smart group reaches the hosts of every tenant that carry that label.** A tenant names the groups, tags and site of its own hosts, and the operator
  sees all tenants, so a scope narrows what the operator could reach to what carries the label, wherever the host is. Every route answers the same (rollouts, auto-patch, playbooks, windows, links). Advice: do not read such a scope as
  a wall around a tenant. A key that must stay inside one tenant is made by that tenant's administrator.
- **A key limited to part of the fleet makes a smart group and cannot change or delete the one it made.** A role or a rollout can name any group, so the change is the operator's. The key makes a group of a new name; the operator, or a key with no scope, edits it.
- **A key limited to part of the fleet cannot make a monitoring script, edit a host profile or read a patch snapshot.** The three have no scope stamp, and a stamp would let a key keep the ones it made. The
  closed families cost a delegated key two things: monitoring scripts for its own hosts, and the baseline of a snapshot. A key with no scope does that work. A stamp on each object is the way to give them back,
  and it is a change to the stores that this release does not make.
- **Windows cannot close the file manager's last gap.** Windows has no way to open a file or a folder relative to a folder that you already hold. A listing, a new folder, a delete and the
  last step of a write have no open file to ask about. The agent looks at the path before and after, a listing after each entry, and answers that a folder on the way changed when it did. A swap
  that is made and undone between two looks is not seen. Under a test that swapped the folder thousands of times a second, one entry of an outside folder showed in one listing in nine thousand,
  and a folder made in the wrong place was reported every time. Advice: keep the folders you allow to ones that only administrators can rename or replace, and do not allow a folder whose parent a
  standard user can write.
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
- **A role or a key limited to some hosts, inside the operator's organisation, still opens the organisation's own pages.** The scope limits hosts and not pages. The certificate list (`/api/tls`)
  and the mail-domain page (`/api/dmarc`) belong to the organisation that runs the installation, and such a caller reads them and sees the fleet-level items of Needs Attention. The reports and the
  metrics scrape do leave them out for it. Advice: if the caller must not read them, give it a tenant.
- **An agent checks the signature of a self-update only when a release key is pinned on its host.** Without a key, the SHA-256 that the server supplies is a check of integrity and not of where the
  file came from, so a server that is compromised could push a binary. Advice: pin the release key on every host of an installation that faces the internet or has tenants, and create the
  `require-signed-updates` marker so that an agent without a key refuses to update.
- **A scheduled active scan does not look for a maintenance window.** The time of day you chose when you made the schedule is its window, and you attested then that you may scan the target. A one-off
  scan has no such choice and asks. A rule that skipped a firing outside a window would stop every active schedule made before it without a word. The scan records `window_overridden`. Advice: pick a time
  inside a window.
- **Validators that end in `$` accept one trailing line break.** `$` also matches before a final line feed, so a value that such a pattern checks can carry one. Of the 1,332 patterns that the product's Python
  files give to the regular expression module as a literal, 216 end in `$`, and 211 of those are used with `match`, `search` or a compiled pattern (`fullmatch` does not have the problem). The penetration
  test looked for a place where one of these values is written on a line of its own, such as a log line, a header or a line of a file, without its control characters removed first, and found none. A
  test does not hold this. Advice: none; a new validator for a value that is written on a line should use `fullmatch` or `\Z`.
- **The rate limiters by address and by key let a request through when their store cannot be written.** This keeps a full disk from locking every operator out. The write blocks and does not fail under
  load, so a client cannot make it fail.
- **The change of the vault passphrase is not one transaction.** It re-encrypts the stores one after the other. A server process that is killed in the few milliseconds it runs can leave a store that was
  not finished, and what was already re-encrypted cannot be opened again. A login saved with the old passphrase in the same moment has to be entered again. Advice: take a backup of the vault before you
  change the passphrase.
- **The flow receiver accepts a datagram by its source address.** A network without ingress filtering lets anyone forge the address of an exporter. Advice: bind the receiver to one interface and let only
  your exporters reach the port.
- **On an install that runs the maintenance jobs from the request path, two requests at the edge of an interval can run the same job twice.** The default runs them from one scheduler, where this cannot
  happen. Nothing an operator edited is lost.
- **A key limited to part of the fleet can still write the definitions that apply only through a scope-checked action, and a few families that decide by scope inside.** Host and monitoring profiles, smart
  groups, the network map, saved queries and the suggestion lists change nothing on a host until an action that the key's scope covers applies them. The families that the key still reaches are a reviewed list in
  `tests/test_v802_authz_limited_key_reachable_writes.py`, and a new one fails that test until its handler has been read. Advice: give a delegated administrator a key with a scope, and do not
  give a scope to a key that must manage the organisation's own pages.
- **A Windows host that was installed before 8.0.2 keeps its data folder as it is.** The installers check who owns `%ProgramData%\RemotePower` when they run; the agent does not check it each time it starts, because a
  check that is wrong on one edition of Windows would take every agent offline after an update, and nobody could run it on a Windows host for this review. Advice: on a host where a standard user may have
  created the folder before the first install, look at its owner (`icacls "%ProgramData%\RemotePower"`); it should be SYSTEM or Administrators, and a folder that is not should be deleted and the host enrolled again.
- **The installer file for Windows registers the service with the Python that is first on the administrator's PATH.** The one-line command that the server generates picks a machine-wide Python itself, and both refuse a
  per-user or Store Python for the scheduled task. A per-user Python that only the administrator's own account can write is not a way in for another user. Advice: run the installer file with a machine-wide Python.
- **The nginx error log prints the request line of `/install` and `/install.ps1`, with the enrolment token in its query, when the application server does not answer at that moment.** The access log is off for those two
  locations and nginx cannot hide the line of its error log. An enrolment token has a limit of uses and an expiry. Advice: keep the error log readable by administrators only, as it is by default.
- **`deploy-server.sh` runs gpg as root with a home directory that is in the application user's folder.** A file the application user put there (`gpg-agent.conf` names a program) is read by root at a deploy.
  It needs the application user to have been compromised already. Advice: deploy from a clean state, and look at `signing-gpg` when you do.

- **Smart group names are one namespace for the installation.** A tenant's administrator that makes a group with the name of one of yours is refused (409), and so learns that the name is taken. The groups themselves stay inside the scope that made them. Do not put anything in the name of a group that you would not tell a tenant. A name that is kept for each organisation would change what every rule, role and rollout that names a group refers to, so it is not built.
- **The records that every organisation feeds are cut to their newest rows for the whole installation.** The inbound webhook log, the dead letters of your channels, the lines that a digest holds, the buffer of SNMP traps, the list of after-hours events and the memory of what fixed an incident drop the oldest rows of everybody when one organisation adds a lot. So does the alert ledger of 5,000: resolved alerts go first, and an open one goes only when all 5,000 are open at once. They are read as history, not as a state that something decides by. The audit log, the fleet events and the command history write what they cut to an archive first. What a guard or a person waits on (the ledger of parked changes, the acknowledged log lines, the ledger of automation attempts, the receipts of the autonomy loop) is cut for each organisation instead.

## Not found

The secret that the key server's daemon presents to the API, the master key that wraps the stored keys and the material of a key that a client registers were each searched for in the settings
(as the operator, a viewer and a tenant's administrator), the key server's own pages, the support bundle, every page of the audit log, the list of configuration revisions, the GitOps page,
the declarative document, the export and the error stream. Only the install snippet carries the daemon secret, and it asks for the fresh sign-in. The recovery bundle is encrypted under
the caller's passphrase and holds neither the master key nor the passphrase in the clear; the export of the settings and the generic backup have neither. A test plants a leak to show the search
can see one.

No SQL injection, command injection or path traversal was found in the routes added in this release. No new outbound connection was added without the address rule. The
agents' new readers were fed hostile registry values, task XML, event text, plists and folder layouts; the findings above are all they produced.

The penetration test also tried these on its seeded copy, and they gave nothing to fix:

- **The scope of a key.** 1,003 routed operations, listed by importing the route registry, were sent with eight keys: a viewer, an `mcp` key, an auditor, a finance key, a custom read-only role, a key limited
  to one group, a tenant viewer's key and a tenant administrator's key. No operation answered 2xx to a read-only key on a route that the gate refuses. A write that was not refused when the body was empty
  was read in the source: 21 writes of the caller's own account (preferences, sessions, push address, authenticator, password and passkey), the alert actions behind the setting that lets viewers acknowledge,
  and routes that ask for the permission after the look-up. The key routes ignore `tenant_id`, `tenant`, `user`, `scope`, `key_hash` and `active` in a body.
- **A marker in every host name.** 553 GET routes were read with the three seeded hosts filled in where an id is templated, as 15 callers: an operator, a tenant administrator and a tenant viewer, the
  administrator of a second tenant, an administrator key and a viewer key of each tenant, the auditor, finance and `mcp` roles of a tenant (as accounts and as keys) and a key limited to one group. Each
  caller of a tenant saw its own marker and neither the operator's nor the other tenant's, and the key limited to a group saw the host of its group and not the other.
- **The transport.** 150 requests through nginx: no traversal, no source or map files, `.json` and `.tmp` files denied, request-smuggling shapes (both `Content-Length` and `Transfer-Encoding`, a doubled
  `Content-Length`, a bare line feed, an obsolete line fold, a NUL byte, a very large header) refused or normalised, and a forged `X-Forwarded-For` ignored (the rightmost entry is used). Of the 13 routes
  that answer 400 to a valid body sent with no credential, 12 answer 401 first, and `install-file` checks the address text first; none reaches an action.
- **The cost of a read.** 421 GET routes with heavy parameters, as a viewer: the slowest answer took 0.17 seconds.
- **A template scanner.** nuclei 3.11.1 with its 13,861 templates, over the front, the application and the TLS port: nothing above info. The info results are fingerprints of words in the page text (the product
  names of other software), the public `security.txt`, example addresses in the text, and a missing `Cross-Origin-Embedder-Policy` (the page loads nothing from another origin, so `require-corp` would
  enable nothing it uses). The one low result is the lab's own self-signed certificate.

## Not run for this review

- The shipped nginx snippets were checked as text and against a model of nginx's location rules by the first part of the review, not on a running nginx: none is installed on the machine. The
  penetration test ran them on a real nginx (1.30, unpacked from the distribution's package and run as an ordinary user) in front of the application.
- The full release gate was not run on the tree that each round read. The modules of the areas, the guards that cover the whole product (the ratchets, the shape registry, the host purge,
  the translations, the JavaScript budget) and the reproductions were. The gate was run once the fixes of every round were in, on the commit `e98affe6`. That commit differs from the
  release commit in the date of the release in the CHANGELOG and in this sentence, and in nothing else. It ran every test module in six processes on the JSON store (30,370 tests) and on SQLite (30,370 tests),
  the suite inside the staged release tarball, the suite as the CI runner runs it (Python 3.14, the dependency list of `ci.yml`, six processes), bandit and a CodeQL scan with the configuration that
  production uses, with no failure. The PostgreSQL tests (29) were not run on that commit, for the machine had no PostgreSQL server: they were run on an earlier tree of the release, and nothing in
  the storage code has changed since. The authorization matrix was run over HTTP on earlier trees of the release and not again on the last commits, each of which has tests that drive the real stack.
- The agents were exercised against stand-ins for the registry, the event log, `wevtutil`, plists and Homebrew, not against a Windows or macOS machine.
- The library's own checks of a SAML response (the signature, the audience and the validity window) were not run: the machine has no `xmlsec1`, and a binary that was fetched to run it was refused. The
  parse step of the library was run on hostile XML, and the glue around it was driven with the verify step replaced.
- The tests behind the access findings, the scanner findings and the penetration test ran on the JSON and SQLite stores, and not on PostgreSQL.
- The read after the penetration test: the Windows agent, both Windows installers and the macOS agent were read, and what could run on Linux was run (the lookups of programs against folders that stand in for
  System32 and Program Files, and the judging of an owner with a real PowerShell); no Windows or macOS machine was used. The shipped nginx files were run (nginx 1.30.8, in front of a stand-in application) for the body
  size of the restore upload and of the other routes, and the application's side was run with a stream that counts what it reads; the idle timeout of 60 seconds was read from the file and not measured. The suite was run once on Python 3.15 (`make ci-parity` with `CI_PY=3.15`) and not on
  the whole tree afterwards: it found the SAML import and one test that used a function Python 3.15 removed, and the images are 3.14 again.
- The read of the fixes drove the routes against the real application on the JSON store, as a key limited to one group and as the administrator of a tenant, with real bodies; the other stores and Windows were not used (the one-line installer's lock of the data folder is held by the order of its steps and by a parse in a real PowerShell). Some handlers were read and not driven, and the reviewers named them: the real run of an ansible playbook (a stub took its place), a rollout made with a real body, the compose and backup-job writes, the edit of an automation rule, an auto-patch policy and a maintenance window, and the cmdb vault.
