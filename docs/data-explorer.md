# Data Explorer

Ask arbitrary questions of your fleet. Pick what you want rows of, add conditions, run it, save it
as a template and share it with your team. You find it under **Automation → Data Explorer**.

It is **read-only**, and it is scoped to what you can already see: a query
cannot return a host your role or tenant would hide from you elsewhere.

Not to be confused with **[Fleet Query](fleet-query.md)** (**Fleet → Query**), which is the quick
host filter made of ready-made boxes. Data Explorer works on twenty-one kinds of rows, not only hosts,
and its API accepts nested AND/OR/NOT conditions.

## Using the page

1. Choose the **Entity** (see below).
2. Click **Add condition**. Each condition is a field, an operator and a value. Use as many as you
   need. The page joins them with AND. The operator **in** takes a comma-separated list, and **is
   set** needs no value. The page sends a value exactly as you typed it, and the server reads it
   against the field, so `7302` finds the hosts whose processor model contains 7302.
3. Optionally choose **Sort by** and a direction.
4. Click **Run query**. The table shows the first rows and says how many matched.
5. To keep the query, type a template name, tick **Shared with team** if you want that, and click
   **Save as template**. Saved queries are listed on the page with **Run** and **Delete** buttons.

The page builds a flat AND list because that covers most questions. For OR and NOT, call the API
(see [API](#api)); the same engine runs both.

## The twenty-one entities

The page lists them by these names.

| Entity | One row per | Use it for |
|---|---|---|
| `devices` | host | posture, telemetry, inventory |
| `cves` | (host, finding) | "which hosts still have a critical CVE in openssl" |
| `drift` | (host, watched file) | "which hosts have drifted from baseline on /etc/ssh/sshd_config" |
| `packages` | (host, installed package) | "which hosts still run openssl 3.0.x" |
| `ports` | (host, listening socket) | "who listens on 3306, and is it reachable from the world" |
| `services` | (host, watched unit) | "which units are failed, and which are quietly restarting" |
| `containers` | (host, container) | "what is stopped, and what keeps restarting" |
| `alerts` | alert | "every open critical on hosts in the prod group" |
| `attackers` | (source address, attacked host) | "which known-abusive addresses are hitting the web tier, and are they blocked" |
| `gateway_sessions` | finished SSH-gateway session | "who reached the database hosts through the gateway this week" |
| `apps` | (host, app the agent found on it) | "which hosts run Jellyfin, and which of those listen on loopback only" |
| `traffic` | (host, direction, remote address, port, program) | "which hosts talk to an address they never used before, and how much do they send it" |
| `detections` | (host, finding of the last Detections sweep) | "which hosts have a critical finding, and which rule found it" |
| `hardware` | host | "which hosts have this CPU", "which hosts are this make and model", "which hosts have a disk of this model" |
| `sql_servers` | (Windows host, SQL Server instance) | "which hosts run a SQL Server that Microsoft no longer patches", "which instances never got an update" |
| `browser_extensions` | (host, browser extension) | "which hosts have an extension that can read every site and its cookies" |
| `windows_updates` | (Windows host, pending update) | "which hosts wait for a critical update, and which update it is" |
| `service_restarts` | (host, service that runs replaced code) | "which services still run code an update replaced, and on which hosts" |
| `interfaces` | (host, network interface) | "which host has this address or MAC", "which interfaces drop packets" |
| `volumes` | (host, mounted volume) | "which volumes are nearly full, read-only or stalled" |
| `security_news` | critical item of the Security news tab | "which critical news items name software that runs on my hosts, and is it reachable from the Internet" |

## Conditions

A condition is a field, an operator and a value:

```json
{"field": "disk_pct", "op": "gt", "value": 90}
```

Combine them with `and`, `or` and `not`, nested up to six deep:

```json
{"and": [{"field": "tags", "op": "contains", "value": "prod"},
         {"field": "disk_encrypted", "op": "eq", "value": false}]}
```

Operators: `eq`, `ne`, `gt`, `gte`, `lt`, `lte`, `contains`
(case-insensitive substring), `in` (value is a list), `exists`.

A value is read against the field it meets, so digits work for a text field and for a number
field. A text field and a number are compared as text: `{"field": "cpu_model", "op": "contains",
"value": 7302}` and `"7302"` find the same hosts. A number field and text that is only a decimal
number (`"8"`, `"1.5"`) are compared as numbers. A true/false field and the words `true` and
`false`, in any case, are compared as the flag. Anything else finds nothing: a word against a
number field, a number against a true/false field, and `gt` or `lt` on a text field, which is
never read as a number. Text is compared as written, so the serial `00123` is not equal to `123`.

`exists` means *present and not empty*, which is worth knowing for the
tri-state fields below.

## Host fields

### Identity and inventory

| Field | Notes |
|---|---|
| `device_id`, `name`, `group`, `site`, `tags` | `tags` is comma-joined, so use `contains` |
| `hostname` | the host's own current hostname, not the name it enrolled under |
| `os`, `kernel`, `chassis` | `chassis` distinguishes a laptop from a server |
| `agent_version`, `agentless`, `monitored` | |
| `online`, `last_seen` | `last_seen` is a unix timestamp, so it sorts and compares |

### Load and capacity

`cpu_pct`, `mem_pct`, `disk_pct`, `swap_pct`, `loadavg_1m`, `cpu_count`,
`mem_total_mb`, `disk_total_gb`, `fd_pct`, `conntrack_pct`, `uptime_seconds`.

`uptime_seconds` is the numeric one — the human "up 3 weeks" string is not
sortable, which is why nothing could rank hosts by uptime before.

### Health

| Field | Notes |
|---|---|
| `reboot_required` | an update is installed and waiting on a reboot |
| `failed_units`, `mount_issues` | counts, so `gt 0` finds any |
| `quarantined_files` | files the integrity guard has quarantined |
| `listening_ports` | how many, not which — use the Exposure page for which |
| `metrics_limited` | the agent said its own metrics are limited. Distinguishes a host with no CPU figure from an idle one |

### Updates

| Field | Notes |
|---|---|
| `pending_updates` | packages the host's package manager would upgrade |
| `security_updates` | the part of that your distribution flags as security fixes (apt, dnf, and pacman with `arch-audit`) |

Both are empty when the host has not reported a package scan, so a host that was never checked is not read as
"nothing waiting". `{"field": "security_updates", "op": "gt", "value": 0}` finds the hosts that reported a fix
waiting.

### Operating system support

| Field | Notes |
|---|---|
| `os_support` | `supported`, `soon` (the support ends within the warning period you set under Alert parameters, 90 days by default), `ended`, or `unknown` for a release RemotePower has no end date for |
| `os_eol_date` | the last day of security updates, as `YYYY-MM-DD`; empty when `os_support` is `unknown` |
| `os_eol_days` | the days left until then; negative once the support has ended |

It is the verdict the Needs-attention digest, the compliance report, the risk score and the advisory use, for Linux and Windows hosts. A Linux host's release is the one its last package list reported (the os-release of the host, kept with the host); a host that has not sent a package list since 8.0.2 is judged by the text of its operating system until it does. `{"field": "os_support", "op": "eq", "value": "ended"}` lists
the hosts that no longer get security updates from their vendor, and `{"field": "os_support", "op": "eq", "value": "unknown"}` the hosts whose release is not in the table, which is the list to
check when a new release comes out. A date moves with the clock, so `os_eol_days` is the field to sort and compare by.

### Lists a host reported

| Field | Notes |
|---|---|
| `extensions`, `extensions_risky` | the browser extensions on the host and how many of them deserve a look (see `browser_extensions` below for the rows) |
| `restart_services` | the services that still run code an update replaced (see `service_restarts`) |
| `sql_instances`, `sql_unsupported` | the SQL Server instances on a Windows host and how many run a release Microsoft no longer patches (see `sql_servers`) |

A host that never sent the list has an empty cell, and a host that sent an empty list has a 0, so `{"field": "restart_services", "op": "gt", "value": 0}` finds the hosts with something to restart and
leaves out the ones that were never asked.

### Windows hosts

| Field | Notes |
|---|---|
| `win_build`, `win_ubr` | the build number (`22631`) and the revision after it (`3593`), which changes with every cumulative update. `win_ubr` is a number, so `lt` finds the hosts that are behind |
| `win_display_version` | `23H2`, `24H2`; the release id (`1909`) on a build from before 20H2 |
| `win_edition`, `win_product` | the edition id (`Professional`) and the product name as the registry keeps it |
| `win_family` | `Windows 11`, `Windows 10` and so on, from the build number; the product name for a server (the installation type says which a system is, so a multi-session Windows 11 host is `Windows 11`) |
| `shares_count` | the file shares an operator made on the host. The default administrative ones (`ADMIN$`, `C$`, `IPC$`, any name ending in `$`) are not counted |
| `tpm_present`, `tpm_ready` | the TPM as Windows reports it: true or false |

All of them are empty for a host that never reported them, such as a Linux or macOS host, or a Windows host whose probe could not answer: `tpm_present` of `false` means the host said it has
no TPM, and an empty one means it never said. Use `win_family`, not
`win_product`, to find the hosts that are still on Windows 10: the product name of many Windows 11 hosts says
"Windows 10". See [Windows version and build](windows-client.md#windows-version-and-build).

### Hardware and storage health

| Field | Notes |
|---|---|
| `smart_failed` | a disk reports SMART failure |
| `temp_high` | a sensor is over its line |
| `ups_on_battery` | the host's UPS is running on battery |
| `kernel_reboot` | a newer kernel is installed and not running |
| `storage_degraded` | a storage pool or array is not in a healthy state (the rule the Checks page uses) |
| `gateway_reachable` | the default gateway answers |
| `ecc_uncorrectable` | uncorrectable memory errors counted since boot |
| `last_oom_ts` | when the kernel last killed a process for lack of memory (epoch seconds) |
| `cpu_iowait_pct`, `cpu_steal_pct` | the share of the CPU time spent waiting for storage, or taken by the hypervisor *(Linux hosts)* |

All of them are tri-state like the posture fields below: empty when the host never reported the thing, so
`{"field": "smart_failed", "op": "eq", "value": true}` lists the hosts with a failing disk and leaves out the ones that
never reported SMART. A host with no hardware report at all is empty in the first four rows *(7.5.0)*.

### Security posture

| Field | Notes |
|---|---|
| `disk_encrypted` | LUKS / BitLocker / FileVault |
| `firewall_active` | any host firewall backend with an active ruleset |
| `secure_boot` | |
| `autoupdate_enabled`, `autoupdate_mechanism` | |
| `ssh_root_login`, `ssh_password_auth`, `ssh_empty_passwords`, `ssh_x11_forwarding` | the resolved sshd values, as strings (`"no"`, `"yes"`, `"prohibit-password"`) |
| `openssl_version`, `openssh_version` | the versions a Linux host reports, the ones the post-quantum readiness view judges *(8.0.4)* |
| `clock_synced`, `clock_offset_ms` | a skewed clock breaks log correlation and certificate validation |
| `battery_pct`, `battery_health_pct` | |
| `audit_mode` | the agent is in read-only mode and refuses every command |
| `usb_devices` | how many USB devices the host reports attached; empty when it never reported |
| `logged_in_users` | how many interactive sessions are open on the host right now |
| `sshgw_enabled` | the host is opted in to the [SSH gateway](sshgw.md) |

**The posture booleans are tri-state, and this matters when you write a
query.** `false` means the host reported, and the answer is no. **Absent** means
the host never told us — a Windows box does not report sshd, and a container
host may not be able to see device-mapper.

So `{"field": "disk_encrypted", "op": "eq", "value": false}` finds hosts that
told you their disks are not encrypted. It does **not** include hosts that said
nothing, which is what you want: a list of findings should not be padded with
hosts that were never asked. To find the silent ones, use `not` + `exists`.

## The other entities' fields

### `cves`

`device_id`, `device_name`, `cve_id`, `severity`, `package`, `fixed_version`, `fix_status`,
`ignored`.

`fix_status` is `fixed`, `reboot`, `newer_release`, `none`, `pro` or `unknown`, as explained in
[cve.md](cve.md#fix-status). `ignored` is true for a finding you accepted as a risk. These rows
are the stored scan results, so they are as fresh as the last CVE scan.

### `drift`

`device_id`, `device_name`, `path`, `drifted`, `exists`, `dormant`, `ignored`.

`drifted` is true when the file's current hash differs from its baseline and the file is
neither dormant nor ignored. `exists` is false when the file is gone. See [drift.md](drift.md).

### `packages`

`device_id`, `device_name`, `package`, `version`, `ecosystem`, `manager`, `publisher`, `installed`.

`manager` is `windows` for a program of a Windows host, `macos` for an application of a Mac and
`brew` for one of its Homebrew packages. It is empty for a package of a Linux distribution, which
has an `ecosystem` instead. `publisher` and `installed` (the install date, `YYYY-MM-DD`) are filled
for Windows programs, and are empty where the host does not report them.

Versions are strings, so compare them with `contains` (`"3.0."`) rather than
`gt` — a string comparison would put `3.10` before `3.9`.

The scan stops at 100,000 rows, because a large fleet reports more installed
packages than any single answer needs. When it stops, the response says so in
`meta.truncated`, so a partial answer is never presented as a complete one.

### `ports`

`device_id`, `device_name`, `proto`, `port`, `process`, `addr`, `scope`.

`scope` is the one to reach for: `world` means the socket is bound somewhere
reachable off the host, `lan` means the local network, `local` means loopback.
"Which of my hosts expose a database to the world" is `port` plus
`scope eq world`.

### `services`

`device_id`, `device_name`, `unit`, `canonical`, `active`, `sub`, `since`,
`restarts`, `flapping`, `running`.

`canonical` is what systemd actually matched, which differs from `unit` when
you watch an alias (`mysql.service` resolving to `mariadb.service`).

`flapping` is worth knowing about: a unit crash-looping under `Restart=always`
reads `active` every time it is sampled, because it comes back before the next
heartbeat. Only the restart count reveals it, so an `active`/`failed` query
will never find one.

### `containers`

`device_id`, `device_name`, `name`, `image`, `tag`, `status`, `runtime`,
`health`, `restart_count`, `running`.

`status` is the runtime's own wording, which differs between Docker, Podman and
Kubernetes (`Up 3 days`, `running`, `Ready`). `running` is the normalised
boolean, and it is the same test the Hosts page counts with, so the two
cannot disagree.

### `alerts`

`alertid`, `event`, `severity`, `title`, `device_id`, `device_name`, `status`,
`source`, `ts`, `first_seen`, `acknowledged_by`, `resolved_by`.

`status` is `open`, `ack` or `resolved`. `first_seen` is when the condition
first fired and `ts` is the most recent occurrence — they differ for a repeating
alert, and `first_seen` is the one to measure how long something has been
broken.

Alerts are the one entity where a row need not belong to a host: a fleet-level
condition such as a failed backup has no `device_id`, and those rows stay
visible to you.

### `attackers`

`ip`, `device_id`, `device_name`, `unit`, `count`, `score`, `reports`,
`country`, `isp`, `usage`, `blocked`, `reported`, `first_seen`, `last_seen`,
`source`, `classes`, `reported_to`, `in_edge_list`, `edge_banned`.

One row for each source address on each place that saw it, as
[IP intel](ip-intel.md) recorded it. `score` is the merged reputation (0–100)
and is empty until a lookup has run; `blocked` is whether the address is blocked
on that host right now; `reported` is whether it has been reported to a
reputation service.

`source` is `host` or `edge`. An edge row's `device_id` is `edge:cloudflare` or
`edge:trap` (the honeypot), and it exists for an address only Cloudflare or the
honeypot saw. `classes` lists what it did (`probe`, `sqli`, `bad_bot` and so on,
most telling first), and `reported_to` names the services that were told.
`in_edge_list` and `edge_banned` say whether the [Cloudflare IP
list](edge-sources.md#edge-blocklist) holds the address and whether a ban at the
edge is in force.

The edge belongs to the instance, not to a host. Edge rows, `in_edge_list` and
`edge_banned` are for the platform operator; everyone else gets host rows, and
those two columns are empty.

### `gateway_sessions`

`username`, `device_id`, `device_name`, `client_ip`, `fingerprint`, `started`,
`duration_s`, `bytes_in`, `bytes_out`, `reason`.

Finished [SSH gateway](sshgw.md) sessions. Visible to admins and auditors, the
same people who see the session list on the gateway page; for every other role
the entity returns no rows.

### `apps`

`device_id`, `device_name`, `app`, `name`, `kind`, `port`, `scope`, `via`, `container`, `source`.

The apps the Linux agent found on each host (see [app-discovery.md](app-discovery.md)), one row per host and app. `app` is the
catalog id (`jellyfin`), `scope` says whether the port is open to the network or to loopback only, and `via` says what gave the app
away: a process, a container image, a service or a port. `source` is `agent` for a host whose agent reports apps and `server` for an
older agent, where the server works them out from the ports and containers it did report. Agentless hosts have no rows.

### `traffic`

`device_id`, `device_name`, `direction`, `address`, `scope`, `port`, `service`, `program`, `connections`, `sent`, `received`, `new`, `watched`, `state`, `sampled_at`.

What each Linux host's connections moved at its last sample (see [traffic.md](traffic.md)), one row for each direction (`in` or `out`), remote address, service port and
program. `scope` is `public`, `private` or `link-local`, `sent` and `received` are bytes since the sample before, `new` says the host first used the public address after
its baseline hour and within the last day, and `watched` says whether any watch list entry matches the row, never which one. `state` is `reporting` or `stale` and
`sampled_at` the time of the sample. Hosts with no sample, agentless hosts and retired hosts have no rows. The entity is listed, and answers, only while the Traffic module
is on.

### `detections`

`device_id`, `device_name`, `rule`, `rule_title`, `severity`, `detail`, `address`, `port`, `program`, `raised_at`, `monitored`.

What the last [Detections](detections.md) sweep found, one row for each finding. `rule` is the rule's id (`interpreter_egress`) and `rule_title` its name, `severity` is the one the
rule found, `detail` is the sentence of the alert, and `raised_at` is empty for a finding that was held back or has not been raised yet. A host shows its five worst findings. The
entity is listed, and answers, only while the Detections module or the [AI hunt](ai-hunt.md) is on. The hunt's findings are rows too, under the rule `ai_hunt`.

### `hardware`

`device_id`, `device_name`, `group`, `site`, `os`, `monitored`, `vendor`, `model`, `serial`, `chassis`, `bios_vendor`, `bios_version`, `bios_date`,
`bios_age_days`, `cpu_model`, `cpu_count`, `mem_total_mb`, `memory_modules`, `memory_installed_mb`, `memory_type`, `memory_speed`, `disk_total_gb`, `disk_count`, `disk_models`,
`raid_arrays`, `gpu_count`, `gpu_models`, `reported_at`.

What the agents already report about each host, one row for each host you can see. `vendor`, `model` and `serial` come from the
host's DMI or WMI record (a Linux agent needs root to read them), `cpu_model` and the memory, disk and graphics columns from the
host's own report and its hardware record, the same data as the host's Hardware tab. `memory_type` and `memory_speed` list the
different values the host's memory modules report (`DDR4`, `2933 MT/s`), and `memory_installed_mb` is the total of the modules.
`disk_count` counts the disks that report SMART, and `disk_models` lists their models. `reported_at` is when the host's hardware
record was last stored.

A host that has not reported something has empty cells there, and a count is empty rather than zero for a list the host never sent,
so `{"field": "vendor", "op": "exists"}` leaves out the hosts whose agent could not read the DMI record. Examples:
`{"field": "cpu_model", "op": "contains", "value": "EPYC"}` finds hosts by processor, and
`{"and": [{"field": "vendor", "op": "eq", "value": "Dell Inc."}, {"field": "model", "op": "contains", "value": "R740"}]}` finds hosts
by make and model.

The serial number is shown to the people who see it on the host's Hardware tab, for the hosts their role and tenant let them see.
Serial numbers of memory modules and disks are not in the entity.

`bios_vendor`, `bios_version` and `bios_date` are what the host's BIOS says about itself: a Linux agent reads the three strings the
kernel publishes from the DMI tables (no root needed), a Windows agent reads the SMBIOS strings Windows keeps in its registry (not WMI, which would move a release date by the time zone), and a Mac agent reports the version of its
firmware and no date, since a Mac has none. `bios_date` is `YYYY-MM-DD` and `bios_age_days` the days since then, so
`{"field": "bios_age_days", "op": "gt", "value": 1095}` finds the hosts whose BIOS is more than three years old, and
`{"field": "bios_date", "op": "exists"}` leaves out the hosts that gave no date. A host that has not reported a BIOS has empty cells.

### `sql_servers`

`device_id`, `device_name`, `group`, `site`, `os`, `monitored`, `instance`, `edition`, `build`, `product`, `support`, `support_end`, `rtm`, `wow64`,
`newest_build`, `behind`.

One row for each SQL Server instance a Windows agent found on a host you can see, read from the host's registry. `build` is the version the engine runs (`16.0.4135.4`) and `product`
the release it belongs to (`SQL Server 2022`; empty for a release the server does not know). `support` is `supported`, `soon` (the last day of security updates is within 180 days),
`ended` or `unknown`, and `support_end` is that last day. `rtm` is true when the instance still runs the build its release shipped with, so no service pack and no cumulative update has
been installed. `newest_build` is the newest build of the same release on the hosts you can see, and `behind` is true when this instance runs an older one; nothing outside the hosts you
can see is compared. Examples: `{"field": "support", "op": "eq", "value": "ended"}` finds the instances nobody patches any more, and
`{"and": [{"field": "behind", "op": "eq", "value": true}, {"field": "product", "op": "eq", "value": "SQL Server 2019"}]}` the 2019 instances that are behind another host's.

### `browser_extensions`

`device_id`, `device_name`, `group`, `site`, `os`, `monitored`, `browser`, `account`, `profile`, `extension_id`, `name`, `version`, `enabled`, `risky`, `flags`, `permissions_count`,
`all_sites`.

One row for each extension the agents found in the browsers of a host you can see (Chrome, Edge, Brave, Chromium, Vivaldi and Firefox), for each account and profile that has it. `flags` lists what its
permissions allow (`all_sites`, `cookies`, `native_messaging`, `request_control`, `debugger`, `management`, `history`), `all_sites` is true when it can read every site, and `risky` is the
verdict the host's page and the search across the fleet give. The agent lists at most 300 extensions of a host, and a host with no browser has no row.
`{"and": [{"field": "all_sites", "op": "eq", "value": true}, {"field": "flags", "op": "contains", "value": "cookies"}]}` finds the extensions that read every site together with its cookies.

### `windows_updates`

`device_id`, `device_name`, `group`, `site`, `os`, `monitored`, `title`, `kb`, `severity`, `security`, `categories`, `size_mb`, `downloaded`.

One row for each update the last Windows Update search of a Windows host listed as waiting (a Defender definition update is not one). `severity` is Microsoft's word for it (`critical`, `important`,
`moderate`, `low`) or `unspecified`, `security` is true for an update in the category Security Updates or one that has a severity, and `downloaded` says whether it is already on the host. A host lists at
most its first fifty updates, so its count in `devices` can be higher. `{"field": "severity", "op": "eq", "value": "critical"}` finds the hosts that wait for a critical update.

### `service_restarts`

`device_id`, `device_name`, `group`, `site`, `os`, `monitored`, `unit`, `services_listed`, `services_total`.

One row for each service that still runs code an update replaced, from the last answer of `needrestart` on a Linux host that has it installed. `services_total` is how many the agent saw and
`services_listed` how many of them are in the list, so a list that was cut says so. A host that reports none has no row.

### `interfaces`

`device_id`, `device_name`, `group`, `site`, `os`, `monitored`, `iface`, `ip`, `mac`, `rx_bps`, `tx_bps`, `rx_errors`, `tx_errors`, `rx_drops`, `tx_drops`, `errors_delta`, `drops_delta`.

One row for each network interface a host lists, with its address and MAC and, when the agent sends counters for it, what it moves (`rx_bps`, `tx_bps`, bytes a second over the last interval) and what it
has dropped since the host booted. `errors_delta` and `drops_delta` are what accrued since the report before, the numbers the NIC alert is judged on. An interface with no counters has empty cells
there. `{"field": "mac", "op": "contains", "value": "52:54:00"}` finds the hosts with a network card of that maker.

### `volumes`

`device_id`, `device_name`, `group`, `site`, `os`, `monitored`, `path`, `fstype`, `used_gb`, `total_gb`, `free_gb`, `percent`, `inode_percent`, `read_only`, `network`, `server`, `stalled`.

One row for each volume a host lists as mounted. `percent` is the share of the space used and `inode_percent` of the inodes, `free_gb` what is left, and `read_only`, `network` (a share another host
serves, with its `server`) and `stalled` (a share that does not answer) are what the agent says. A stalled share has no figures. `{"field": "percent", "op": "gt", "value": 90}` finds the volumes
that are nearly full, whatever the host.

### `security_news`

`id`, `feed`, `title`, `link`, `published`, `seen_at`, `outcome`, `reasons`, `cves`, `cvss`, `software`, `running_software`, `running_count`, `exposed`, `hosts`, `host_basis`, `host_names`, `needs_a_look`, `cleared`.

One row for each critical item the [Security news watch](cve.md#security-news-watch) lists, the same items the **Security news** tab shows. `published` and `seen_at` are unix times, `outcome` is what the
watch did (`listed`, `alerted`, `scanned`, `scan_waiting`, `scan_refused`, `over_limit`, `baseline` or `stale`) and `reasons` the words for why the item counts as critical. `software` is what the item
names that is installed on some host, `running_software` what it names that runs on some host (as the hosts are now, as on the tab), `exposed` says a program of that name listens on a port that is open
to the Internet, and `hosts` is how many hosts have the software (`host_basis` says whether they run it or only have it installed, and `host_names` lists the first ten). An item that names no software
has an empty `hosts`, and one that names software no host has says 0. `needs_a_look` is true for an item the red **!** counts, and `cleared` for one an operator cleared.
`{"field": "exposed", "op": "eq", "value": true}` finds the items about software that is reachable from the Internet.

Only the platform operator gets rows, as only the operator reads the tab: the software an item names comes from every host of the installation. Anyone else gets no rows and no error, so a
template that is shared answers nothing for them.

## Saved queries

Saved on the server, not in your browser. Private to your account by default,
tenant-scoped, shareable with your team when you choose. Data Explorer,
Fleet Query and the metric explorer on Trends share one store, and each page lists
only its own kind of query. You can delete your own saved queries, and an admin can delete any.

**Show a saved query on Home.** Each saved query in the list has a **Show on Home** button. The **Saved queries** card on Home then shows how many rows that query matches now, and
clicking its name opens the Data Explorer with the query run. **Remove from Home** takes it off again. You can show five at most. The choice is yours alone: it is kept with your
account, so a query you share is not on anyone else's Home, and the card is off until you add it in **Customize**.

The count is the one the Data Explorer would show you, for the hosts your role and tenant let you see. A query that was deleted, or that you may not read, shows as **A saved
query that is no longer there**, with a **Remove** button. A query that can no longer run, because a field it uses was taken out, says **Could not run** and the others still count.
A count that stopped at the scan limit of 100,000 rows has a **+**. Only the queries of the Data Explorer can be shown: the saved queries of Fleet Query and of the metric explorer
on Trends cannot.

## API

`POST /api/query` runs one query:

```json
{"entity": "ports",
 "where": {"and": [{"field": "port", "op": "eq", "value": 3306},
                   {"field": "scope", "op": "eq", "value": "world"}]},
 "sort": "device_name", "sort_desc": false, "limit": 500, "offset": 0}
```

The answer has `rows` and a `meta` object with `total` (rows that matched), `limit`, `offset` and
`truncated`. `limit` defaults to 500 and is capped at 2,000. `truncated` is true when the scan of
the entity hit its row cap (100,000 rows), so `total` counts what was scanned.

- `GET /api/query/fields` returns the entities and their fields.
- `POST /api/query/batch` runs up to 10 queries in one call. A bad query returns an `error` entry at
  its position and does not stop the others.
- `GET /api/query/templates` and `POST /api/query/templates` list and create saved queries.

An unknown entity, field or operator returns HTTP 400 with the reason. See [api.md](api.md) for
authentication.

## Limits

A predicate is capped at 100 nodes and six levels of nesting. Both are cost
guards: a wide shallow tree with thousands of leaves is as expensive as a deep
one. The same goes for what a condition carries: an `in` list takes 200 values at most and
all the lists of one query 500, and a text value takes 512 characters. Every condition is
tried on every row of the entity, so a list of hundreds of thousands of values would keep the
server busy for minutes. A query over the limit is refused and the answer says which limit.

There is no raw SQL. Every entity's rows are fetched through the
same path every other page uses, so the tenant and role scoping that applies to
your data elsewhere applies here without a second implementation to keep in
step. See [scaling.md](scaling.md) for how that scoping works.

## See also

[fleet-query.md](fleet-query.md), [cve.md](cve.md), [drift.md](drift.md),
[exposure.md](exposure.md), [sshgw.md](sshgw.md), [ip-intel.md](ip-intel.md).
