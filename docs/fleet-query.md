# Fleet Query

**Fleet → Query** filters the whole fleet by ad-hoc criteria and gives you a live table of the
matching hosts. All conditions are **ANDed**: a host must match every box you fill in. Boxes you
leave empty are ignored.

Fill in the criteria, click **Run**, and read the table. Click a column heading to sort. Click a host
name to open its timeline.

The criteria sit in the six groups of the table below. **Identity** is open when you arrive. A group
that holds a value shows how many next to its name, so a closed group does not hide a filter that is
on, and applying a saved query opens the groups it fills. **Clear criteria** empties every box and
leaves the groups as they are. The table stays as it was until you click **Run** again.

## What you can filter on

| Family | Criteria |
| --- | --- |
| Identity | Group, Tag, OS contains, Kernel contains, Platform contains (for example `debian` or `arm64`), **Windows build contains** (for example `23H2` or `22631.3593`), Agent version contains, Pkg manager (`apt`, `dnf`, `pacman`), **Has package**, **Runs app**, **Talks to**, **Detection** |
| State | Online, Monitored, Agentless, Quarantined, Offline for more than N days, Uptime over or under N days, Cores over or under N |
| Patching | Pending updates over N, **Security updates** over N, **OS support ends within** N days, **SQL Server out of support**, Reboot required, **Services to restart**, Kernel outdated, 3rd-party updates pending, Integrity (agent file verified, mismatch or unknown), **CVE (crit+high)** at least N |
| Resources | Busiest disk %, Memory %, CPU %, Swap %, Load (1 minute), busiest Inode %, File descriptors %, Conntrack % |
| Problems | Failed units, Timer failed, Config drift, Mount issue, Storage degraded, Clock skew (NTP), Gateway unreachable, Recent OOM kill, Container stopped, Container restarting, SMART failed, UPS on battery, Over temperature |
| Security posture | World-exposed port, Brute-force active, No host firewall, Weak SSH config, Auto-updates off, **Disk not encrypted**, **Shares >** (file shares a Windows host exports, not counting the default administrative ones), **TPM** (no TPM, a TPM that is present, one that is ready, or one that is present and not ready), **Browser extensions that deserve a look** |

Notes:

- The text boxes of **OS contains**, **Kernel contains**, **Platform contains**, **Windows build contains**,
  **Agent version contains**, **Pkg manager** and **Has package** match part of the text, in any case.
  **Group** and **Tag** match the whole name, and only **Tag** ignores case.
- A box that asks for a number or a yes matches only the hosts that reported that value. A host that
  has not reported it is left out, so a host that said nothing is never taken for a clean one.
  **Offline for more than N days** also leaves out a host that has never checked in.
- **Has package** reads the package list a host reported. The table then gets a **Matched package** column
  with the installed version (up to three matches per host, and a count of the rest).
- **Runs app** matches part of the id or name of an app found on the host (`jelly` finds Jellyfin). It is the
  same finding as **Discovered on this host** in the host's drawer, and an app you hid there still matches; see
  [app-discovery.md](app-discovery.md). Agentless and decommissioned hosts never match it.
- **Talks to** matches the hosts that have a connection, in their last [Traffic](traffic.md) sample, to an address that contains your text (`10.0.2.`), to that port
  number or service name (`443`, `https`), or by a program that contains it (`nginx`). The field is there, and answers, only while the Traffic module is on.
  Agentless and decommissioned hosts never match it.
- **Detection** matches the hosts that have a finding of the last [Detections](detections.md) sweep whose rule, sentence, address, program or severity contains your text
  (`shell`, `critical`, `203.0.113.`). The findings of the [AI hunt](ai-hunt.md) answer too, under the rule `ai_hunt`. The field is there, and answers, only while the Detections module or the hunt is on.
- **CVE (crit+high)** counts the way the dashboard does: a finding you accepted as a risk is left
  out, and with the [CVE count option](cve.md#counting-only-what-an-update-can-fix) on, so is a
  finding that no update or reboot can clear, unless it is on the known-exploited list.
- **Security updates** counts the updates your distribution itself flags as security fixes (apt,
  dnf, and pacman when `arch-audit` is installed). On a Windows host it counts the pending updates that
  Windows Update files under Security Updates or gives a severity. A host that has not reported a count
  does not match, so it is never mistaken for a host with none waiting; a macOS host reports none.
- **OS support ends within** finds the hosts whose operating system loses its vendor's security updates within that many days. **0** finds the hosts whose support has ended or ends
  today, and 90 adds the ones that end this quarter. It is the verdict the Needs-attention digest and the compliance report use, for Linux and Windows hosts. A host whose
  release RemotePower has no end date for does not match; the Data Explorer lists those with `os_support` set to `unknown`.
- **SQL Server out of support**, **Services to restart** and **Browser extensions that deserve a look** match the hosts that have at least one such thing: an instance of SQL Server
  whose release Microsoft no longer patches, a service that still runs code an update replaced (a Linux host with `needrestart`), or a browser extension that can read every site
  together with its cookies or history, talks to a program on the host, controls the browser's traffic, debugs other pages or manages other extensions. They are the counts behind the **Services to restart**, **SQL Server** and **Browser extensions** rows on the
  [Checks](checks.md) page. A host that never sent the list does not match.
- **No host firewall**, **Auto-updates off** and **Disk not encrypted** cover Linux, Windows and
  macOS hosts (LUKS, BitLocker and FileVault). **Weak SSH config** matches a host whose sshd allows
  password sign-in, `PermitRootLogin yes` or empty passwords, and it needs the host to report its
  sshd settings (Linux). A host that could not report the value does not match.
- **Shares >** and **TPM** read what the Windows agent reports (see
  [File shares and the TPM](windows-client.md#file-shares-and-the-tpm)). *No TPM* matches a host that said it has none,
  not a host that never said, and *Not ready* matches a TPM that is present and not ready. A Linux or macOS host, and a
  Windows host whose probe could not answer, matches none of the choices.
- Unmonitored hosts are included unless you set **Monitored** to *monitored*, so inventory
  questions get complete answers.
- You only see the hosts your role and tenant allow.

## The result table

Each row shows the host, group, OS, status, pending updates, security updates, CPU %, memory % and
the critical and high CVE count (a dash means the value is not known). The count above the table is the number of
matching hosts.

## Saving and sharing queries

- **Save query** stores the current criteria under a name (up to 80 characters). You choose whether to
  share it with your team or keep it private. A shared query carries a **shared** label. A private query is left out of other people's lists, but
  administrators can see it.
- Saved queries appear next to the **Save query** button. Click one to fill in its criteria and run
  it. The small buttons beside it rename it, share it with your team, duplicate it or delete it.
  A private query can be shared later, but a shared one cannot be made private again. Only the owner
  or an administrator can change or delete a query: renaming a query that is somebody else's saves a
  copy under your name and leaves the original as it is, and the page says so.
- Saved queries live on the server, not in your browser, so they follow you to another browser.
  Queries saved by an older version in your browser move to the server the first time you open
  the page.
- A private query is listed for you and for the administrators of your organisation. With tenant
  isolation on, a query is listed only for the tenant that saved it. A role that can only read, such as
  a viewer or an auditor, can save private queries but not shared ones.
- The installation keeps up to 200 saved queries of this page, from everyone together. The queries of
  this page cannot be shown on Home; see [saved queries](data-explorer.md#saved-queries).

## Exporting

- **Export CSV** and **Export XML** download the current result with the same filters. Each file has one
  entry per host, with Host, Group, OS, Agent, Online, Pending, Security, CPU%, Mem%, CVE and Matched package.
- **Print / PDF** opens a printable page in a new tab that runs the same query, with the filters listed
  at the top. Allow pop-ups for the page, or the browser blocks it. The printable page has no Matched
  package column.

## Typical uses

- "Which hosts still run agent version 7.3?" Set **Agent version contains** to `7.3`.
- "Which hosts have `openssl` installed, and which version?" Set **Has package** to `openssl`. The
  **Matched package** column shows the versions.
- "Offline hosts tagged `production`": **Tag** `production`, **Online** offline.
- "Reboot needed and more than 30 days up": **Reboot required** yes, **Uptime over** 30 days.
- "Unencrypted disks with security fixes waiting": **Disk not encrypted** yes, **Security updates**
  over 0.

## API

`GET /api/fleet/query` takes the same criteria as query parameters (`group`, `tag`, `os`,
`version`, `win_build`, `shares_gt`, `tpm` (`missing`, `present`, `ready` or `notready`), `has_package`, `app`, `online`, `pending_gt`, `security_gt`, `os_eol_within`, `sql_unsupported`, `restart_services`, `extensions_risky`, `cve_min`, `disk_gt`,
`firewall_off`, `encryption_off`, `ssh_weak`, `talks`, `detected`, and so on). Any signed-in user can call it, and it returns only
the hosts that user may see. Add `format=csv` or `format=xml` to download instead of JSON. Saved
queries are under `/api/query/templates` (use `kind=fleet` to list the ones of this page). See [api.md](api.md) for authentication.

## When you want more than ANDed conditions

Fleet Query is simple. When you need nested AND/OR/NOT, or you want to query security posture,
capacity, or CVE and drift rows rather than hosts, use the
**[Data Explorer](data-explorer.md)**. It uses the same saved-query store and the same scoping.

For a one-off question in plain words, ask the [AI assistant](ai.md) once an administrator has
switched it on. Its view of the fleet is a snapshot that stops at 80 hosts plus what it retrieves for
your question, so use Fleet Query when you need the complete list.

## See also

[data-explorer.md](data-explorer.md), [bulk-operations.md](bulk-operations.md),
[navigation.md](navigation.md).
