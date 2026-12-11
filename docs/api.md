# API reference

> **This page is a curated tour of the most-used endpoints, not the full surface.**
> RemotePower exposes **825 paths**. The complete, always-current reference is
> generated from the live route table — browse it interactively at
> **`/swagger.html`**, or fetch the OpenAPI 3.1 document at
> **`/api/openapi.json`**. Everything shipped is in there; this page is hand-written
> and covers the roughly 100 you're likely to reach for.

All authenticated endpoints require: `X-Token: <session_token_or_api_key>`.

The **Auth** column of the tables says who may call a route. Blank means any signed-in account. `-` means no sign-in. `admin` means an
administrator, and `admin/auditor` an administrator or an auditor. A permission name (`scan`, `shutdown`, `reboot`, `patch`, `command`) means an
administrator or a role that holds that permission ([Users and roles](users-and-roles.md)). `host` is the host's own token, `token` is the
receiver token in the URL, and `ack policy` follows the setting **Let every signed-in user acknowledge, resolve and assign alerts**. Where
tenancy is enforced, a route that belongs to the whole installation (the custom checks, for one) answers a tenant's administrator with 403 and
is the platform operator's alone.
Every route is also reachable under the permanent `/api/v1/...` alias.

## Behaviour that applies to every endpoint

- **Request bodies are validated.** A malformed body returns **400** with the
  offending field, before the handler runs.
- **A disabled module 404s its whole API prefix.** Switching a module off under
  Settings → Advanced → Optional modules (Alerts, Tickets, Billing, Knowledge base,
  Compliance, Pentest, AI executor, Autonomous remediation, SSH Gateway, MCP endpoint, Traffic, Detections)
  makes every route under its prefix return **404** at the
  dispatcher — e.g. all of `/api/tickets/*` with Tickets off. The module is
  off, not merely hidden from the sidebar. The routes of a module that sit under another prefix
  go with it: the customer portal's ticket routes (`/api/portal/tickets`, `/api/portal/ticket-queue`)
  with Tickets, the inbound alert webhook and the ITSM callback (`/api/webhook/in`, `/api/itsm/in`)
  with Alerts, and the scan targets and schedules (`/api/scan-targets`, `/api/scan-schedules`)
  with Pentest. Work that runs on a timer stops with its module too: a scan schedule that comes due
  starts nothing while Pentest is off.
- **Tenant isolation.** Where tenancy is enforced, a host id belonging to another
  tenant returns **404** `Host not found` (not 403: a 403 would confirm the id exists), the same answer
  as an id that no host has, and every fleet-wide aggregate is filtered to your tenant. This holds
  for every route under `/api/devices/<id>/` and for the other routes that carry a host id in the
  path (`/api/cmdb/<id>`, `/api/scap/<id>/report`, `/api/patch-report/device/<id>`). A host id in a
  request body or query that belongs to another tenant answers 404 `Host not found`, and so does an id
  that no host has (the two cannot be told apart; on a request for several hosts both are left out,
  and a request left with no host answers 400 `No valid host targets`). The platform operator, who sees
  every tenant, is answered by the route itself. A host of your own tenant that your role may not reach is
  a **403** `Host outside your role scope`.
- **A key with a host scope hands out only what it has.** An administrator key that is limited to some groups, tags or sites can create and
  change keys, roles and accounts that stay inside them, and nothing wider: a request for more (a scope of `all`, another kind of scope, a role
  that reaches every host) is a **403** with `code: "beyond_key_scope"`. A key made without a scope gets the scope of the key that made it. What
  such a key sets going keeps to its scope as well: an auto-patch policy, a rollout, an automation rule or a maintenance window made by it
  acts on the hosts of its scope only, and the key cannot run or edit one made by someone with no scope. What belongs to the whole installation is
  not such a key's to change either: the settings, where alerts and reports are sent, the provider keys, the Threat Intel and signing settings and
  the other pages of the platform operator answer it with the same **403** `beyond_key_scope`, with tenant isolation on or off.
- **Write contention returns a retryable 503**, never a 500. Back off and retry.
- **Conditional GET.** Some read endpoints honour `If-None-Match` and answer **304**
  when nothing changed.

### Hosts
| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `GET` | `/api/devices` | | List enrolled hosts |
| `DELETE` | `/api/devices/:id` | admin | Remove a host |
| `PATCH` | `/api/devices/:id/tags` | admin | Set host tags |
| `PATCH` | `/api/devices/:id/notes` | admin | Set host notes |
| `PATCH` | `/api/devices/:id/group` | admin | Set host group |
| `PATCH` | `/api/devices/:id/poll_interval` | admin | Set poll interval hint |
| `PATCH` | `/api/devices/:id/alert-delay` | admin | Per-host extra grace (minutes) before a device_offline alert (0=default, ≤1440) |
| `GET` | `/api/browser-extensions` | | The extensions in the browsers of the hosts you can see, one entry for each extension id: `name`, `browsers`, `versions`, `flags` (what it may do: `all_sites`, `cookies`, `native_messaging`, `request_control`, `debugger`, `management`, `history`), `risky`, `hosts` (how many) and the first 10 of them in `sample`. `?q=` is a part of a name or an id, `?risky=1` only the ones that deserve a look; `hosts` says how many hosts sent a list *(8.0.2)* |
| `GET` | `/api/winapp-cves` | | The CVEs the NVD lists for the Windows applications of the hosts you can see (a short list of well-known programs), and how much of each host's list was checked: `hosts` (one row each: `listed`, `checked`, `not_checked`, `reasons`, `findings_total`, `counts`, `left_out`), `findings` (the most serious first, at most 500, each with `id`, `sev`, `app`, `version` and `fixed_in`), `findings_total`, `counts`, `coverage` and `feed` (when the NVD was last asked and the last error). Information only: it raises no alert *(8.0.2)* |
| `GET` | `/api/devices/:id/winapp-cves` | | The same for one host: `state` (`ready`, `pending` while the first result is worked out, or `none` for a host with no list of Windows applications), `result` (its `apps`, `findings` and coverage) and `feed` *(8.0.2)* |
| `GET` | `/api/devices/:id/sysinfo` | | Cached sysinfo + journal. A Windows host's carries `wu_detail` (the pending updates with KB, severity, categories and size, and the update history) and `shares`, which the hosts list leaves out |
| `GET` | `/api/devices/:id/capabilities` | | What a Linux agent can see on its host: root or not, container mode, each tool it uses as present, missing, not needed or not available in a container (with the feature that needs it and a fix hint), and the logs the threat sensor can open. `{"reported": false}` until the agent has sent it. See [troubleshooting.md](troubleshooting.md) |
| `GET` | `/api/devices/:id/uptime` | | Uptime event history |
| `GET` | `/api/devices/:id/output` | | Custom command output |
| `GET` | `/api/devices/:id/metrics` | | CPU/RAM/disk time-series |
| `GET/POST` | `/api/devices/:id/allowlist` | admin | Get/set command allowlist |

### Commands (support `device_id`, `device_ids[]`, `tag`, or `group`)
| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `POST` | `/api/shutdown` | shutdown | Queue shutdown |
| `POST` | `/api/reboot` | reboot | Queue reboot |
| `POST` | `/api/update-device` | patch | Queue agent self-update |
| `POST` | `/api/wol` | admin | Send WoL magic packet |
| `POST` | `/api/exec` | command | Queue custom shell command |
| `POST` | `/api/exec/wait` | admin | Long-poll exec (up to 120 s) |

### Enrollment & Heartbeat
| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `POST` | `/api/login` | - | Login, returns session token |
| `POST` | `/api/enroll/pin` | admin | Generate enrollment PIN |
| `POST` | `/api/enroll/register` | - | Register host with a PIN or an enrollment token (pass `device_id` for re-enroll) |
| `POST` | `/api/enrollment-tokens` | admin | Make an enrollment token. Body: `expires_in`, `default_group`, `default_tags`, `label`, `allowed_cidrs`, `max_uses` (1 to 1000 hosts, default 1), `require_approval` (`true` holds each host that enrols until an administrator approves it; only `true` or `false`) |
| `GET` | `/api/enrollment-tokens` | admin | List the open tokens: `prefix`, `uses`, `max_uses`, `uses_left`, `require_approval`, time left (never the token) |
| `DELETE` | `/api/enrollment-tokens/{prefix}` | admin | Revoke a token by the prefix the list shows |
| `POST` | `/api/heartbeat` | host | Client keepalive + fetch commands |

### Schedule
| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `GET` | `/api/schedule` | | List scheduled jobs |
| `POST` | `/api/schedule` | admin | Add job (`run_at` or `cron`) |
| `DELETE` | `/api/schedule/:id` | admin | Cancel scheduled job |

### Monitor
| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `GET` | `/api/monitor` | | Run the checks: ping, icmp, tcp, http, http_flow, dns, db, smtp, imap, ssh, ntp and path (see [monitors.md](monitors.md)) |
| `GET` | `/api/monitor/history?label=X` | | Check history for a target |

### Checks (CheckMK-style per-host health)
| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `GET` | `/api/checks` | | Fleet check matrix (OK/WARN/CRIT/UNKNOWN per host; `?status=critical\|warning`). `?problems=1` adds `problem` (`state`, `alerts_open`, `resolved_by`, `resolved_at`) to each failing check whose host and kind have alerts |
| `GET` | `/api/devices/:id/checks` | | Check list + summary for one host |
| `POST` | `/api/checks/toggle` | admin | Mute/unmute a check on a host (`{device_id, check, enabled}`). A host switches off at most 500 checks, the hosts of one organisation 5,000 together, and a key limited to part of the fleet a fifth of that over its hosts; the next answers 400 |
| `GET` | `/api/checks/custom` | | List custom-check definitions |
| `POST` | `/api/checks/custom` | admin | Add/update a custom check (process/port/file/job/log; host/tag/group target) |
| `POST` | `/api/checks/custom/delete` | admin | Remove a custom check (`{id}`) |
| `GET` | `/api/nav-counts` | | Per-sidebar-group attention counts (offline / monitors-down / critical CVEs) |

### Problems (Alerts, Needs attention and Checks, joined)
| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `GET` | `/api/problems` | | One row per host and kind of problem, with the alerts, Needs attention items and failing checks under it and a `state`: `failing`, `host_clear`, `waiting_for_report`, `resolved_but_failing`, `resolved` or `recovered`. `?state=active\|all\|<state>` (default `active`), `source=alert\|attention\|check`, `device_id=`, `q=`, `days=` (how far back a resolved alert counts; default 7, at most 30), `limit=`, `offset=`. `counts` covers everything the caller may see, before the filters, and carries `active_sources` (the active problems each of `alert`, `attention` and `check` holds). A row names what can be done to it: `open_ids` (the open alerts a resolve closes), `mute_events` (the events a mute covers), `attention[].ignore_key` (what an ignore or snooze needs), `checks[].key` (what a switch-off needs) and `fix` (the playbook a fix opens) |
| `GET` | `/api/problems/history` | | Everything that happened to one problem, newest first: each alert of it raised (and how often it came again), acknowledged and resolved, by whom and how, with the resolve note. `?device_id=&family=` (a row's `device_id` and `family`), `detail=` for a problem with no host, `days=` (default 90, at most 365). Only the alerts the caller may see |

### Users & Auth
| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `GET` | `/api/users` | | List users (with role, MFA state, sign-in source and last sign-in) |
| `POST` | `/api/users` | admin | Create user (pass `role` — a built-in role or any custom role you've defined). A password over 72 bytes is a 400. A key that has a host scope can create only an account whose role stays inside that scope |
| `PATCH` | `/api/users/:name` | admin | Change an account's role. Making someone an administrator asks for the step-up, and a key with a host scope can only move an account to a role inside its scope |
| `DELETE` | `/api/users/:name` | admin | Delete user |
| `GET` | `/api/access/preview` | admin | What an account or a role can do and see: `?user=<account>` or `?role=<name>` (one of the two). Answers `admin`, `read_only`, `oversight` (the pages beyond the fleet that the auditor and finance roles read), `permissions` (every action permission with `granted`), the `scope`, the `tenant` and `hosts` (`count`, `of`, the first 15 `names` in order, `more`), counted over the hosts the caller can see. The permissions, scope and hosts come from the checks that refuse a request. An account of another tenant and one that does not exist are both a 404 *(8.0.2)* |
| `POST` | `/api/users/passwd` | | Change a password: your own with `old_password`, or another account's as an administrator who has confirmed their own password in the last ten minutes (`POST /api/auth/step-up`). An API key cannot, so it gets a 403 with `step_up_required`. A password the account used recently is a 400 when `password_history` is set, and more than ten such checks a minute from one caller is a 429. A new password over 72 bytes is a 400 |

### API Keys
| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `GET` | `/api/apikeys` | admin | List API keys |
| `POST` | `/api/apikeys` | admin | Create API key (value shown once). Pass `scope` (`{"type": "groups", "values": ["prod"]}`; `tags` and `sites` work the same) to limit it to part of the fleet. A key with a scope works on the hosts of that scope and is refused the installation's own settings and the organisation's pages (403 `beyond_key_scope`). A key that has a scope creates only keys inside its own. A key with the `admin` role asks for the step-up (`POST /api/auth/step-up`, valid for ten minutes), so an API key cannot make one: it gets a 403 with `step_up_required` and can make keys of the other roles |
| `PATCH` | `/api/apikeys/:id` | admin | Change a key's name, role, scope, source-IP allowlist, expiry or rate limit. The secret stays. A key that has a scope cannot widen or clear its own, or change a key that reaches more than it does. Making a key an administrator key asks for the step-up, as making one does |
| `POST` | `/api/apikeys/:id/rotate` | admin | Make a replacement key with the same settings and turn the old one off (value shown once). Rotating an administrator key asks for the step-up, so an API key cannot rotate one |
| `DELETE` | `/api/apikeys/:id` | admin | Delete API key |

### Command Library
| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `GET` | `/api/cmd-library` | | List command snippets (the `cmd` text goes to an administrator and to a role with the `command` permission) |
| `POST` | `/api/cmd-library` | admin | Add command snippet |
| `DELETE` | `/api/cmd-library/:id` | admin | Delete command snippet |

### Misc
| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `GET` | `/api/history` | | Command history log |
| `GET` | `/api/config` | | Get config |
| `POST` | `/api/config` | admin | Save config. `password_history` (0 to 24) and `password_max_age_days` (0 to 3650) are whole numbers, 0 is off, and a value outside the range is a 400 that saves none of the body |
| `GET` | `/api/agent/version` | - | Agent version + SHA-256 |
| `GET` | `/api/version` | | Server version + GitHub check |
| `GET` | `/api/export` | admin | Download ZIP backup (redacted: no API key values, no secrets in the settings, no account credentials). With tenant isolation on, the platform operator only |
| `GET` | `/api/digest` | | Summary (total, online, patches, recent cmds) |
| `GET` | `/api/patch-report` | | Full patch report (JSON) |
| `GET` | `/api/patch-report/csv` | | Patch report as CSV (`?group=X&device_id=Y`) |
| `GET` | `/api/patch-report/xml` | | Patch report as XML (`?group=X&device_id=Y`) |
| `GET` | `/api/patch-report/device/:id` | | Per-host patch detail |
| `DELETE` | `/api/history` | admin | Clear command history |
| `GET` | `/api/audit-log` | admin/auditor | Security audit log |
| `DELETE` | `/api/audit-log` | admin | Clear audit log |
| `POST` | `/api/sessions/revoke` | admin | Revoke user sessions |
| `POST` | `/api/totp/setup` | | Generate TOTP secret for 2FA. Asks for the step-up (`POST /api/auth/step-up`); an API key gets a 403 with `step_up_required` |
| `POST` | `/api/totp/confirm` | | Confirm & enable 2FA. Asks for the step-up. The code that confirms is used up and does not sign in afterwards |
| `POST` | `/api/totp/disable` | | Disable 2FA (requires password) |
| `GET` | `/api/totp/status` | | Check if 2FA is enabled |

### Security
| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `GET` | `/api/webauthn/available` | | Is the passkey feature available + enabled |
| `POST` | `/api/webauthn/register/begin` | | Start passkey registration (returns options). Asks for the step-up |
| `POST` | `/api/webauthn/register/complete` | | Finish passkey registration |
| `GET` | `/api/webauthn/credentials` | | List your registered passkeys |
| `DELETE` | `/api/webauthn/credentials/:id` | | Remove one of your passkeys |
| `POST` | `/api/webauthn/login/begin` | - | Start a passkey sign-in (rate-limited) |
| `POST` | `/api/webauthn/login/complete` | - | Finish a passkey sign-in → session token |
| `GET` | `/api/saml/available` | | Is SAML SSO configured (boolean only) |
| `GET` | `/api/saml/metadata` | - | SP metadata XML for your IdP |
| `GET` | `/api/audit-log/verify` | admin/auditor | Walk the audit hash-chain; report tampering |
| `GET` | `/api/audit-log/archive` | admin/auditor | Download the gzipped archive of evicted audit entries |
| `GET` | `/api/diagnostics` | admin | Download a JSON support bundle (versions, backend, fleet, cadence-job staleness, audit/chain status, optional-dep presence; secrets scrubbed) |
| `GET` | `/api/security-posture` | admin/auditor | Graded secure-defaults self-check (each warn names its fix tab) |
| `GET` | `/api/scans` | scan | List security scans |
| `POST` | `/api/scans` | scan | Queue a scan (tool, profile, intensity, target). A verified external target, or a vhost on a host, is for the platform operator |
| `GET` | `/api/scans/:id` | scan | Scan detail + findings |
| `DELETE` | `/api/scans/:id` | scan | Delete a scan record |
| `POST` | `/api/scans/clear` | scan | Clear finished scans |
| `GET` | `/api/scan-targets` | scan | Registered non-enrolled scan targets |
| `POST` | `/api/scan-targets` | admin | Register a target (returns ownership proof) |
| `POST` | `/api/scan-targets/:id/verify` | admin | Verify ownership (DNS TXT or /.well-known) |
| `DELETE` | `/api/scan-targets/:id` | admin | Remove a scan target |
| `GET` | `/api/scan-schedules` | scan | List scheduled scans |
| `POST` | `/api/scan-schedules` | scan | Create a recurring (cron) scan. A verified external target is for the platform operator |
| `POST` | `/api/scan-schedules/:id/run` | scan | Run a scheduled scan now |
| `DELETE` | `/api/scan-schedules/:id` | scan | Delete a schedule |
| `GET` | `/api/ai-hunt` | | AI hunt findings on the hosts you can see; the platform operator also gets the settings and the debug log ([ai-hunt.md](ai-hunt.md)) |
| `POST` | `/api/ai-hunt/settings` | admin (platform operator) | Change the AI hunt's settings |
| `POST` | `/api/ai-hunt/run` | admin (platform operator) | Make every host due for a run |
| `POST` | `/api/ai-hunt/ignore` | admin (platform operator) | Ignore an address or network and lift what the hunt blocked |
| `POST` | `/api/ai-hunt/clear` | admin (platform operator) | Dismiss one finding, all of them, or empty the debug log |

### Fleet & server control
| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `POST` | `/api/devices/bulk-delete` | admin | Delete many hosts by id list |
| `POST` | `/api/devices/bulk-tags` | admin | Add and/or remove tags across a selection |
| `PATCH` | `/api/devices/:id/decommissioned` | admin | Retire/restore an asset (forces `monitored=false`) |
| `GET` | `/api/board` | | NOC status-board rollups (`?by=group\|site\|tag`) |
| `GET`/`POST` | `/api/business-services` | get any / create admin | Business services with the live state of each part *(7.4.9)* |
| `GET`/`PUT`/`DELETE` | `/api/business-services/:id` | get any / change admin | One service with its history and 30-day availability *(7.4.9)* |
| `GET` | `/api/business-services/impact` | | The services that depend on a host (`?device_id=`) *(7.4.9)* |
| `POST` | `/api/alerts/:id/assign` | ack policy | Assign an alert to an account, or take it back with an empty `user` *(7.4.9)* |
| `GET` | `/api/network-metrics` | | Per-host RX/TX throughput (`?by=fleet\|group\|tag\|site`) |
| `GET` | `/api/network-map` | | Topology; supports `?site=&group=&tag=` scope filter |
| `GET`/`POST` | `/api/maintenance-mode` | get any / set admin | Read or toggle runtime maintenance mode |
| `POST` | `/api/server/self-update` | admin | Run the configured update script |
| `POST` | `/api/self/backup-encrypt` | admin | Encrypt existing plaintext backup archives |
| `GET`/`POST`/`DELETE` | `/api/webhook/dlq` (+ `/retry`) | admin | Webhook dead-letter queue: list / retry / clear |
| `POST` | `/api/webhook/replay` | admin | Replay past fleet events to a destination |
| `GET` | `/api/version` | | Current vs latest release + update-available |

### Ingest, key custody & liveness
| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| `GET` | `/api/health` | - | Unauthenticated liveness probe. Returns `{"status":"ok"}` and **no version** *(v6.4.1)* — for orchestrators and load balancers |
| `GET` | `/api/security/advisory` | | "What to fix first" — the prioritized cross-layer list; `?scope=` for fleet / group / tag / host. See [security-advisory.md](security-advisory.md) |
| `POST` | `/api/security/advisory/brief` | | Server-side-redacted brief for the optional AI ordering pass (titles/severities/counts only — never evidence) |
| `POST` | `/api/devices/:id/snmp/walk` | admin | SNMP **OID browser** — walk any subtree with the host's stored credentials; audited, capped per walk *(v6.4.1)*. See [monitors.md](monitors.md) |
| `POST` | `/api/devices/:id` | admin | Save host settings from the drawer, including the display **name** *(rename, v6.4.1)* |
| `POST` | `/api/devices/:id/approve` | admin | Let a host that enrolled with a token made with `require_approval` in; 409 for a host that is not waiting *(8.0.2)*. See [install.md](install.md#hold-new-hosts-for-approval) |
| `POST` | `/api/devices/:id/reject` | admin | Turn such a host away: it is deleted and its token stops working; 409 for a host that is not waiting *(8.0.2)* |
| `GET` | `/api/devices/:id/settings` | admin | What the drawer's Host settings form edits, under the names the save takes: `watched_services`, `watched_files`, `log_watch`, `cmd_allowlist`, `reachability`, `manual_status`, `ssh_user`, `ssh_port` and `quarantined`. The host list does not carry them *(8.0.0)* |
| `GET` | `/api/devices/:id/flows` | | NetFlow/IPFIX top talkers, conversations and protocol breakdown. See [flow.md](flow.md) |
| `POST` | `/api/flow/in/:token` | token | Flow ingest from the `remotepower-flowd` receiver |
| `GET`/`POST` | `/api/kmip/*` | admin | The KMIP key server — status, config, clients (issue / revoke / re-issue / delete), key inventory, activity log, export / import / reset. Exporting or importing a bundle, issuing or re-issuing a client certificate, reading the install snippet, destroying a key, deleting a client together with its keys, resetting the server and clearing the log ask for the step-up (`POST /api/auth/step-up`); an API key cannot. See [kmip.md](kmip.md) *(v6.4.1)* |

---

← [Back to docs index](README.md) · [Back to main README](../README.md)
