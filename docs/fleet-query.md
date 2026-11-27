# Fleet Query

**Fleet → Query** filters the whole fleet by ad-hoc criteria and gives you a live table of the
matching hosts. All conditions are **ANDed**: a host must match every box you fill in. Boxes you
leave empty are ignored.

Fill in the criteria, click **Run**, and read the table. Click a column heading to sort. Click a host
name to open its timeline.

The criteria sit in the six groups of the table below. **Identity** is open when you arrive. A group
that holds a value shows how many next to its name, so a closed group does not hide a filter that is
on, and applying a saved query opens the groups it fills. **Clear criteria** empties every box and
leaves the groups as they are.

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

- **Has package** matches part of a package name. The table then gets a **Matched package** column
  with the installed version (up to three matches per host).
- **Runs app** matches part of the name of an app the Linux agent found on the host (`jelly` finds Jellyfin). It is the
  same finding as **Discovered on this host** in the host's drawer; see [app-discovery.md](app-discovery.md).
- **Talks to** matches the hosts that have a connection, in their last [Traffic](traffic.md) sample, to an address that contains your text (`10.0.2.`), to that port
  number or service name (`443`, `https`), or by a program that contains it (`nginx`). The field is there, and answers, only while the Traffic module is on.
- **Detection** matches the hosts that have a finding of the last [Detections](detections.md) sweep whose rule, sentence, address, program or severity contains your text
  (`shell`, `critical`, `203.0.113.`). The field is there, and answers, only while the Detections module is on.
- **CVE (crit+high)** counts the way the dashboard does: a finding you accepted as a risk is left
  out, and with the [CVE count option](cve.md#counting-only-what-an-update-can-fix) on, so is every
  finding no update can clear.
- **Security updates** counts the updates your distribution itself flags as security fixes (apt,
  dnf, and pacman when `arch-audit` is installed). A host that has not reported a count does not
  match, so it is never mistaken for a host with none waiting.
- **OS support ends within** finds the hosts whose operating system loses its vendor's security updates within that many days. **0** finds the hosts whose support has ended or ends
  today, and 90 adds the ones that end this quarter. It is the verdict the Needs-attention digest and the compliance report use, for Linux and Windows hosts. A host whose
  release RemotePower has no end date for does not match; the Data Explorer lists those with `os_support` set to `unknown`.
- **SQL Server out of support**, **Services to restart** and **Browser extensions that deserve a look** match the hosts that have at least one such thing: an instance of SQL Server
  whose release Microsoft no longer patches, a service that still runs code an update replaced (a Linux host with `needrestart`), or a browser extension that can read every site
  with its cookies, talks to a program on the host, controls the browser's traffic or manages other extensions. They are the rows of the same names on the
  [Checks](checks.md) page. A host that never sent the list does not match.
- **No host firewall**, **Auto-updates off** and **Disk not encrypted** cover Linux, Windows and
  macOS hosts (LUKS, BitLocker and FileVault). **Weak SSH config** needs the host to report its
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

- **Save query** stores the current criteria under a name. You choose whether to share it with
  your team or keep it private.
- Saved queries appear next to the **Save query** button. Click one to fill in its criteria and run
  it. The small buttons beside it rename it, share it with your team, duplicate it or delete it.
- Saved queries live on the server, not in your browser, so they follow you to another browser.
  Queries saved by an older version in your browser move to the server the first time you open
  the page.

## Exporting

- **Export CSV** and **Export XML** download the current result with the same filters.
- **Print / PDF** opens a printable page that runs the same query.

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
`firewall_off`, `encryption_off`, `ssh_weak`, and so on). Add `format=csv` or `format=xml` to download instead of JSON. Saved
queries are under `/api/query/templates`. See [api.md](api.md) for authentication.

## When you want more than ANDed conditions

Fleet Query is simple. When you need nested AND/OR/NOT, or you want to query security posture,
capacity, or CVE and drift rows rather than hosts, use the
**[Data Explorer](data-explorer.md)**. It uses the same saved-query store and the same scoping.

For a one-off question in plain words, ask the [AI assistant](ai.md). It reads the same fleet
data.

## See also

[data-explorer.md](data-explorer.md), [bulk-operations.md](bulk-operations.md),
[navigation.md](navigation.md).
