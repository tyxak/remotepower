# Patch Report

**Patching → Patches** is the fleet-wide view of **pending system updates** —
which hosts have updates waiting, and which packages are involved.

**Where to find it:** the page has three tabs. **Pending** holds the counts, the filters, the
exports and the host table. **Catalog and SLA** holds the **Patch catalog** and **Patch SLA**
cards. **Software** holds **Software inventory search**, **Browser extensions**, **Package
repositories** and **Install software**. To see every card on one page, set **Page sections**
under **My Account → Appearance** to **One long page**.

## The report

- Every host you can see is listed. A row shows the count of pending updates with the
  security-flagged ones beside it (*N sec*) and a **Reboot** mark when the host needs a reboot.
  The columns are Host, Group, OS, Status, Pkg Manager, Pending, Patch Status and Recent Patch
  Cmds (the last two commands). **Patch Status** reads *Patched*, *N pending* or *No data*
  (*Offline — No data* for a host that is offline). Beside a host's name, *silent*
  marks a host you do not monitor, **Extended** marks an apt host in
  [Extended upgrade mode](#upgrade-mode), and *N CVEs fixable* counts the critical and high CVEs
  that a pending patch would fix (click it to see them). **Detail** opens the host's patch
  report, and a sparkles button asks the [AI assistant](ai.md) to rank the host's pending
  updates.
- After you queue an upgrade, **Patch Status** shows *verifying…* until the host reports a
  lower count and then *verified*. If the count has not dropped an hour later it shows *didn't
  take*, and **Re-check** forces a fresh scan.
- Filter by text, group or host. **CSV** and **XML** download the report for the group or host
  you picked (the search text does not narrow them). **PDF** opens the browser's print dialog
  for the rows on screen, where you choose *Save as PDF*.
- The cards above the table show Total, Fully Patched, With Patches, Total Pending, **Patch
  Rate** and **Mean time to patch**. All but the last follow the filters; the mean time to patch
  covers every host you can see. The **Patch Rate counts only online hosts with data** — hosts that haven't reported
  inventory are excluded rather than skewing it.
- The **Mean time to patch** card next to the counts shows how long patching takes
  (see [Mean time to patch](#mean-time-to-patch)).
- **Software inventory search** finds a package across the fleet by a part of its name or, with
  **exact name**, by the whole name, and optionally by a version test (below, at most, equal, at
  least or above). It lists at most 2,000 matches. The **patch catalog** inverts the table: pending
  updates aggregated *by package*, showing which update is waiting on how many hosts. It also
  lists the third-party updates (flatpak, snap, pip, npm) by manager, and says how many hosts
  send a count only because their agent is old.
  See [Software inventory](#software-inventory) for what each system reports.
- A Windows host's count leaves out the Defender definition updates, which Windows offers several times a day, and its
  patch report says when the last Windows Update search ran and whether it worked. A search that failed keeps the count the
  host had and names the date of it. After 3 days of failed searches that count is too old to call the host patched, so the
  host is listed as **No data** (the report's `upgradable` is `null`, and `stale_count` holds the count and the time it was
  taken), and the check of an upgrade you queued waits for a count taken after it. See
  [Windows Update](windows-client.md#windows-update).

## Software inventory

Every agent reports the software installed on its host. The **Software** tab of this page, the **Software center** on the
[Software Policy](software-policy.md) page, the software metering in [Reports](reports.md), the SBOM and the `packages` entity of
the [Data Explorer](data-explorer.md) all read that one list. What a host reports depends on its system:

| System | What is listed | Where the agent reads it | What a row holds |
| --- | --- | --- | --- |
| Linux | The packages of the distribution | `dpkg`, `rpm`, `apk` or `pacman` | Name, version, architecture; the source package and the epoch where the package format has them |
| Windows | The programs of **Programs and Features** | The Uninstall keys of the registry, the 64-bit one and the 32-bit one (read only) | Name, version, publisher, install date, architecture |
| macOS | The applications in `/Applications`, `/System/Applications` and the `Applications` folder of each account, and the Homebrew formulae and casks | The `Info.plist` of each application bundle, and `brew list --versions` | Name, version, bundle identifier; a row for each version of a Homebrew package |

The agent sends its list when it starts, about every six hours, and when you ask for it: **Scan packages** in the
quick actions of a host, **Scan now** in its Packages section, or **Send list** on the CVE page. A list that has not
changed since the last one is not sent again. A host keeps at most 5,000 rows, and a name, version or publisher at most
200 characters.

### What a Windows or macOS host leaves out

- **Windows:** updates and hotfixes, components that Windows hides from the list, and keys that have no name. The agent counts
  them and sends the count. A program that was installed for one user alone is kept in that user's own registry. The agent reads
  the registry of the machine only, so such a program is not listed. A program that Windows does not record under those keys at
  all, such as an app from the Microsoft Store or a portable program that was only copied to a folder, is not listed either.
- **macOS:** a bundle that is a symlink (the agent never follows one out of an application folder), a bundle whose
  `Info.plist` is missing or cannot be read, and folders more than one level inside an application folder. An application kept
  outside those folders, on an external disk or in a Downloads folder, is not listed. If Homebrew is
  installed and the agent cannot read its list, the agent sends no list at all that time instead of a list without the
  Homebrew rows. If the agent cannot run Homebrew as the account that owns it, it sends the applications only.
- **An application in an account's own folder** (`~/Applications`) is listed and marked, because the person who owns that
  folder writes it. A [software policy](software-policy.md) rule that **requires** an application is not met by such a row.

### A list that is cut

An agent says its list is **cut** when it left out applications that exist, and the server says so too when a list is over
its 5,000 rows. The macOS agent reads all the application folders within one budget: 25 seconds, 12 MiB of `Info.plist` files,
5,000 bundles and 100,000 folder entries. A folder with more than 5,000 entries, or too many to be read to the end, is read as
far as the limit. A report holds at most 5,000 rows and 1.5 MB. When a report has to drop rows, it drops those of an account's
own folder before those of the system's folders. A Homebrew list or a registry key that is read to its limit is cut in the
same way.

A rule of the [software policy](software-policy.md) that needs an application to be **absent** cannot be judged from a list
that is cut. It shows as a violation with *not known* in the Found column, and the next whole list clears it.

### How the views read such a list

- **Names** match without regard to case: a rule or a search for `teamviewer` finds `TeamViewer`. In the Software center
  one title is one row, however hosts spell it.
- **Versions** are read by the number they start with, and the words after it come second. `14.38` is above `14.9`, and
  `2.43.0.windows.1` is above `2.9` and below `2.100`. `2023.1 (64-bit)` is above `2023.1`. A version with no number in front,
  such as `Beta 3`, is below every version that has one, and an empty version is the lowest. The same two versions always
  have the same order, so the highest of a name's rows does not depend on the order the agent listed them in.
- **Checked for vulnerabilities in part.** OSV has nothing filed under the names of the applications of a Windows or macOS
  host, so they are never scanned the way packages are. A short list of Windows programs is checked against the NVD instead, and
  the host drawer says how many of its programs that was. See [CVE scanning](cve.md#windows-applications).
- **Not for the Linux commands.** Package snapshots and **hold** are written for the packages of a Linux distribution. They skip a
  Windows or macOS host, and the job lists it as *Skipped: not a Linux host*. **Install software** and uninstall reach a Windows
  host as well, through winget or Chocolatey (see [Fleet management](fleet-management.md#install--uninstall-software)), and skip a
  macOS host as *Skipped: not a Linux or Windows host*. A request whose targets are all such hosts is refused with the reason, and
  nothing is reported as queued.

## Browser extensions

The agents of Linux, Windows and macOS hosts list the extensions in the browsers of every account on the host: Chrome, Edge, Brave, Chromium, Vivaldi and Firefox
(with the snap and flatpak versions on Linux). They read the profile folders and change nothing. A link is not followed, a file over 256 KB or with a second name (a hard link) is
not read, a browser is read for at most 20 of its profiles that hold something, an account lists at most 100 extensions and a host at most 300, and each account has its own share of
the 64 KB a host's list may take. A run stops after 20 seconds, and one that waits on a mount that does not answer is left behind after 35 and does not hold up the check-in. Extensions
loaded unpacked from a folder inside the account's own are listed, and a manifest may carry `//` and `/* */` comments, as the browsers allow. Whenever something was left out or could not
be read (a link where a file should be, a file that is not JSON, a profile past the twentieth, an unpacked extension in a folder outside the account's own), the list says it is **cut**;
a folder or a file that is not there does not. An account can still fill its 100 rows with extensions of its own and push a real one out: the list says it is cut when it does.
The list is sent with the system information: every 10th check-in of a Linux host and every 12th of a Windows or macOS host.

Each extension is listed with its id, name, version, the account and profile it belongs to, whether it is on, and the permissions its manifest names. The server says what the
permissions let it do, in seven words: **Reads every site**, **Cookies**, **Talks to a program on the host**, **Controls traffic**, **Debugs pages**, **Manages extensions** and **History**.
An extension **deserves a look** when it can control the traffic of the browser, talk to a program on the host, debug other pages or manage other extensions, or when it can read every
site together with the cookies or the history. Reading every site alone does not make one, since most content blockers do it.

- **On a host.** The host drawer has a **Browser extensions** section: the extensions of the host, the ones that deserve a look first, with a count.
- **Across the fleet.** The **Browser extensions** card on the **Software** tab finds an extension by a part of its name or its id in the hosts you can see, and can list only the ones that
  deserve a look. Each entry says how many hosts have it and names the first ten. `GET /api/browser-extensions` is the same answer (`q`, `risky=1`).
- A host you cannot see (another tenant's, or outside the scope of your role) is not read, and a decommissioned host is left out.

## Services that run old code

An update replaces a library or an interpreter, and a service that is already running keeps the old copy until it restarts. A fix that is installed is not a fix that is running.

Where `needrestart` is installed, the Linux agent asks it about once an hour (`needrestart -b`, which restarts nothing) and sends the names of the services that still run replaced code.
The **Services to restart** row on the host's Checks page shows them: amber with the first five names, or green with none. A host without `needrestart`, an agent that is not root and
an agent in a container show no row, and the **What this agent can see** panel says when `needrestart` is the tool a host is missing. The agent asks in a thread of its own, so a slow
run never delays a check-in.

### The agent's own service during an update

An update the server starts on a Debian or Ubuntu host runs inside the agent's own service. `needrestart` restarts the services it lists at the end of an apt run (on Ubuntu 24.04 it does
that by itself, also when nobody is there), and the agent's service is one of them after an update of Python or OpenSSL. Restarting it ends everything that runs inside it, the update that
is still running included, and the steps after it (the clean-up, the reboot of a patch window) never happen. Some newer versions of `needrestart` hold back the service that started them.

For the length of an update the command writes `zz-remotepower-run-<pid>.conf` into `/etc/needrestart/conf.d/`. It holds the line Ubuntu documents for leaving one service out of the
restarts, for `remotepower-agent.service` only, and the file is removed when the run ends. A run that was killed leaves one behind and the next run removes it. A host without that
directory gets nothing written. Nothing else of the host's `needrestart` settings changes. The agent keeps running its old copy of Python until it is next restarted.

## Packages apt keeps back

On Debian and Ubuntu, `apt-get upgrade` keeps a package back when upgrading it needs a package that is
not installed yet: a new kernel image behind `linux-image-amd64`, or the split `linux-firmware`
packages. It installs nothing for that package, prints no error and exits 0.

Such a package counts as pending, so the host does not read **Fully Patched** while a security update
is waiting. If the update is a security update it counts among the security-flagged ones too: the agent
asks apt what an upgrade that may install new packages would do (a simulation, nothing is installed)
and takes the distro's own security flag from that.

- **A held package does not count.** One held with `apt-mark hold` stays out, because somebody chose to
  keep it (auto-patch holds the packages you declined in the patch catalog the same way). If the agent
  cannot read the holds, it counts no kept-back package at all.
- **An update Ubuntu is still phasing in does not count.** Ubuntu releases many updates to a share of its
  hosts at a time and defers the rest. Until the update reaches your host it is not pending: apt would not
  install it, and neither would any upgrade mode. Ubuntu 24.04 lists such a package under a heading of its
  own. Ubuntu 22.04 lists it as kept back, so the agent asks apt the same question with phasing ignored, and a
  package that stops being kept back was only deferred. If that question fails, the package counts.
- **The patch run installs them only in Extended mode.** In the default Standard mode, auto-patch and the
  patch button run `apt-get upgrade`, which keeps the package back again, so it stays pending after a
  successful run. Switch the host to [Extended](#upgrade-mode), or on the host run
  `apt-get install <package>`, which installs it with what it needs.
- **Update the agent.** The agent does the counting, so a host shows these packages once its agent has
  this. dnf, yum and pacman hosts are unchanged.

## Refreshing the package lists

**Scan now** reads what the package manager already has. On an apt host that is the lists as they were last downloaded, so a host whose
lists are a week old reports a week-old answer. **Check for updates now** asks the repositories first. Open a Linux host, open
**Packages** under **Software** on its **Audit** tab, and choose **Check for updates now**. The host runs its own refresh command. When
that refreshed the lists, it reads what is pending against them. Either way it reports how it went at its next check-in (about a minute).

The command is fixed. Nothing in it comes from the server, and the agent gives it no input and a limit of 120 seconds:

| Package manager | The agent runs |
|---|---|
| apt | `apt-get update` |
| dnf | `dnf makecache --refresh` |
| yum | `yum makecache` |
| zypper | `zypper --non-interactive refresh` |
| apk | `apk update` |
| Arch (pacman) | `checkupdates` from pacman-contrib, when it is installed |

**On Arch** the refresh is `checkupdates`. It syncs a private copy of the databases and leaves the host's own alone, so it cannot cause
a partial upgrade. Without `checkupdates` the answer is "not refreshed: no safe way on this distribution": nothing is run and no scan
follows. Install `pacman-contrib` to get a refresh.

The scan is a different command and has not changed. On Arch it syncs the host's databases with `pacman -Sy` before it lists what is
pending, whenever it runs: **Scan now**, the scheduled scan, and the read that follows a refresh that worked. A host that has been
scanned has databases newer than its installed packages, and `pacman -S <package>` on it is the partial upgrade Arch warns about:
packages built against libraries the host does not have yet. Install with `pacman -Syu <package>` instead. The **What this agent can
see** panel gives that command for a missing tool.

If another package manager process holds the lock, the agent waits at most 30 seconds and then gives up with the class **the
package manager was busy**. A refresh that is still running after 120 seconds is ended.

**How it went** shows beside the **Lists refreshed** time on the Packages section. The agent sends one of four statuses and a
class from a fixed list, and never the package manager's own output:

| Status | Meaning |
|---|---|
| Succeeded | The lists are fresh. |
| Partly succeeded | Some repositories were refreshed and some were not. The class says why (amber). |
| Failed | Nothing was refreshed. The class says why (red). |
| Not refreshed | The host cannot do it: no safe way on Arch, no package manager the agent knows, or a container (grey). |

Only a refresh that worked (Succeeded or Partly succeeded) is followed by a read of what is pending. After Failed or Not refreshed the
host sends how it went and nothing else changes.

The classes are: the package manager was busy, the repositories could not be reached, a repository answered with an error, no space
left or a read-only file system, not allowed to write the lists, it did not finish in 120 seconds, no safe way on this distribution,
no package manager the agent can refresh, not available in a container, and the reason is not known.

**Who and when.** Anyone who may patch the host (the **patch** permission, scoped to the host) can ask. The request is a queued
command, so server maintenance mode, a quarantined host, an agent in [audit mode](agent-commands.md#read-only-audit-mode) and a maintenance window that holds
commands apply to it. It can go through [change approval](approvals.md): put the **Scan** kind under **Settings → Security → Change approval** and
the refresh waits for a second admin. It is not available for Windows and macOS hosts, for hosts without an agent, or from the
containerized agent, which would refresh its own image's lists and not the host's. The agent has to be version 8.0.2 or later. An older
agent does not know the command and drops it without an answer, so the request is refused with a 409 and the sentence "the agent on this
host is too old to refresh package lists: update the agent first", and nothing is queued. `POST /api/devices/{id}/refresh-package-lists`
asks for one.

**Before each scheduled scan.** **Settings → Security → Package lists** has **Refresh the package lists before each scheduled scan**.
It is off by default, and with it off a scan does what it always did. With it on, each Linux host refreshes its lists just before its
scheduled scan. A host that is quarantined, in audit mode, in maintenance mode or outside a change window that holds commands
scans without the refresh, and so does a host with an agent older than 8.0.2, which does not know the setting. The server reads the
change windows once for all the hosts it answers, so a window you save or delete is seen by this setting within 20 seconds. The scan is
the same as ever, on Arch too (see above).

The **Package index updated recently** check template also counts a refresh the agent ran itself, so the check works on dnf, zypper
and apk hosts. A check applied from an older version of the template keeps its two apt paths: edit its path to add
`/var/lib/remotepower/pkg-refresh-ok`, or apply the template again. A refresh that failed does not make the lists look fresh.

## Upgrade mode

A host that uses apt runs its upgrades in one of two modes:

- **Standard** runs `apt-get upgrade`, as before. It keeps back an update that needs a package that is not
  installed yet, so that update stays pending.
- **Extended** runs `apt-get upgrade --with-new-pkgs`. It installs the new packages such an update needs, so
  a kept-back kernel or `linux-firmware` update is installed by the next upgrade. It removes nothing.

Standard is the default. To change a host, open it (click it on the Hosts page) and tick **Extended** under **Upgrade mode** in
**Host settings**, below the action buttons and next to the host's other checks. It saves as you tick it, and it names the packages
apt keeps back on that host. The host's **Patch Report** (its row on the Patches page) has the same setting. To change many hosts at
once, use **Bulk actions → Upgrade mode: Extended (apt hosts)**. Hosts in Extended mode carry an **Extended** badge on
the Patches page.

The mode applies to every upgrade RemotePower runs on the host: the patch button (one host or many),
[auto-patch](auto-patch.md) policies including their staged rings, scheduled upgrades, rollouts, the
compliance fix for pending updates, and the autonomy loop's patch action. A host that does not use apt
(Windows, macOS, dnf, pacman) ignores it, and the API refuses to set it there.

Only administrators set the mode, and a change is audited as `upgrade_mode_set`.
`GET` and `PUT /api/devices/{id}/upgrade-mode` read and set it; `PUT` takes `{"mode": "standard"}` or
`{"mode": "extended"}` and refuses anything else.

## Patch preview

The Patches page counts what is pending. The **patch preview** says what an upgrade would do. Open a Linux host's **Patch
Report** and choose **Preview the next upgrade**, or choose **Preview** beside a parked upgrade on the Approvals page.
RemotePower asks the host for a dry run, which changes nothing, and shows the answer when the host reports (a few seconds
to a minute):

- **Upgrades**: each package with the version it has and the version it would get, and a *security* mark where the
  distribution itself calls the update a security update.
- **New packages**: packages an update needs that are not installed yet, such as a new kernel image.
- **Removed**: anything the upgrade would take off.
- **Kept back**, **On hold** and **Deferred**: what apt leaves alone. A package held with `apt-mark hold` is on hold, on
  purpose. A package whose new version needs a new package is kept back, and the **Extended** [upgrade mode](#upgrade-mode)
  installs it. An update Ubuntu is still phasing in is deferred and arrives by itself.
- **Cleaned up afterwards**: packages that stop being needed once the upgrade is done, which the run removes.
- A **kernel update** or **reboot likely** note. This is an estimate from the package names (a kernel, microcode, the C
  library, systemd, D-Bus). The distribution's own reboot marker is written only after the install.

The preview follows the host's upgrade mode, so an Extended host is asked the Extended question. It works for hosts that
use apt, dnf, yum or pacman. pacman prints no removals in a dry run, so none are shown for it. The package lists are as
fresh as the host's last refresh, and the upgrade refreshes them first, so the real list can be longer. If the plan is
cut off, or its rows do not match the counts the package manager printed, the dialog says so.

A request that comes in while another one is waiting is the same request. A plan younger than ten minutes is shown as it is
when you open the dialog. When four-eyes approval is on, a parked upgrade asks its host for a preview at once, so the second
administrator finds the plan waiting. **Show the host's output** opens the start of the host's own answer, for when a plan
looks wrong.

A preview is a read-only command, so it is not parked for approval itself. It is refused like any command while the server
is in maintenance, for a quarantined host and for an agent in audit mode. It is not available for Windows and macOS hosts.
`POST /api/devices/{id}/patch-preview` asks for one (anyone who may patch the host), and `GET` reads the last plan and says
whether a request is still waiting (`?raw=1` adds the start of the host's answer).

## Package repositories

The **Package repositories** card on the **Software** tab lists the repositories the fleet's Linux hosts fetch their updates from.
An update only comes from a repository the host trusts, so the list is part of a host's attack surface. The agent sends the
repository definition files (apt's `sources.list`, `sources.list.d/*.list` and `*.sources`; dnf and yum's `*.repo` and main
configuration; pacman's `pacman.conf`) with the comments taken out, when they change and every six hours. RemotePower reads
them into one row per repository: its address, suite and components, how many hosts use it and what is wrong with it.

Click a repository to see the hosts that use it, the files it is defined in and its findings:

| Severity | Finding |
|---|---|
| High | signature checking is switched off (`trusted=yes` or `allow-insecure=yes` for apt, `gpgcheck=0` for dnf, `SigLevel = Never` or `TrustAll` for pacman) |
| High | certificate checking is switched off (`sslverify=0`) |
| Medium | fetched over plain http while signatures are not checked either |
| Low | fetched over plain http (the metadata is still signed, which is how most distribution mirrors work) |
| Low | not a distribution's repository: a vendor's, a personal package archive or an internal mirror. This is a fact, not a fault: a vendor repository a host needs is on the list because it is a third party |
| Low | the same repository defined twice on one host |

A repository that is disabled is listed and has no findings. The filter sets the lowest severity to list, and the line above it
counts the repositories by their worst finding and the hosts that report. A `deb` line and a `deb-src` line for one archive are two
entries, not a repeat. `GET /api/repositories` lists them (`?min=critical|high|medium|low`, `?q=` to filter on address, host
or host name, `?host=<id>` for one host); a host outside your tenant or role scope is not listed.

Update the agents for this. Nothing raises an alert: most hosts have a vendor repository, so an alert would never clear. A
Windows or macOS host reports no repositories.

## Patch SLA

The **Patch SLA** card (**Catalog and SLA** tab) flags hosts whose pending updates have gone unpatched for
too long. Add a rule with a scope (the whole fleet, a group or a tag), a
**Security max days** and an **All max days** (1 to 3650 each, and at least one
of them). The first rule that matches a host decides. The age of a pending update
counts from when the host first showed one and starts again when the host is
clean. A breach raises `patch_sla_violation` and `patch_sla_ok` when it clears.
The sweep runs hourly, and it runs whether or not you have a rule: without one
nothing is in breach and nothing is raised. It only reports: nothing is
installed for you. You can keep up to 100 rules. Hosts without an agent and hosts
you do not monitor are skipped. The card lists the hosts in breach with the reason, or says
how many hosts are in scope and all within the SLA. Only an administrator can add or delete a
rule.

## Mean time to patch

The **Mean time to patch** card next to the patch counts shows how long patching
takes. A patch is timed from the first hourly check that saw an update waiting
on a host to the first check that saw none waiting. The card shows the mean, the
median and the 90th percentile, and how many completed patches they come from
(n). Pick **Last 30 days** or **Last 90 days** in the toolbar; the 30 days are
the default.

- Only completed patches count. A host that never reaches zero pending updates
  adds nothing, and so does a host that stops reporting its packages. Hosts without an agent
  and hosts you do not monitor are not timed.
- Updates your distribution flags as security fixes are counted on their own line,
  next to the figure for all updates, for hosts whose package manager reports them.
- With fewer than five completed patches the card says so, shows n and shows no
  number. A host with no completed patch is not listed and is never shown as zero.
- A patch is timed from the check that first saw the update, so an update that
  was already waiting when you upgraded starts its clock then. The checks run
  hourly, so a time is accurate to about an hour.
- It needs no Patch SLA rule. The server keeps the last 200 completed patches of
  each host, and none older than 400 days.
- You see the hosts your role and your tenant let you see, and no others.

The same figures are in the `mttp` field of `GET /api/patch-report`: the mean,
median and 90th percentile in hours for the fleet, for each host that has a
completed patch in the window and, for the operator of an installation with
tenants, for each tenant. `?mttp_days=30` or `?mttp_days=90` picks the window;
any other value gives 30.

## Approving and declining packages

The **Patch catalog** on **Patching → Patches → Catalog and SLA** lists each pending
package once, with the number of hosts it waits on and an **Approval** column. On a
row, the check button **approves** the package, the cross **declines** it (you confirm
first) and the bin clears the decision. A package with no decision shows a dash, and a
line under the table counts the approved and the declined packages.

- **A declined package is held back.** Before each run of an
  [auto-patch](auto-patch.md) policy without rings, a Linux host pins up to 30 declined
  packages (`apt-mark hold`, a version lock or `zypper addlock`, whichever its package
  manager has) and un-pins the approved ones, so the pins follow your decisions. A
  policy with rings does not apply the pins. Windows and macOS hosts have no
  per-package exclusion, so a decline is not enforced there.
- **An approved package is released.** The next run un-pins it and it upgrades again.
- A decision is instance-wide, not per host or per tenant, and it records your account
  name and the time. An administrator, or a role with at least one action permission,
  sees the buttons and can change a decision. A read-only role sees the state without
  them. With multi-tenancy on, only a platform superadmin can change a decision.
- A package name is letters, digits and `. _ + : @ / -`, up to 128 characters. The
  server keeps at most 2,000 decisions and drops the oldest past that.

The API is `GET /api/patch-approvals`, `POST /api/patch-approvals` with `packages`
and `state` (`approved` or `declined`) and an optional `note`, and `POST
/api/patch-approvals/delete` with `packages`. Each change is audit-logged as
`patch_approval_set` or `patch_approval_clear`.

## Acting on updates

- Install, uninstall, or **hold / unhold** (pin) named packages on a target
  scope (all hosts, a group, a tag or one host id) from the **Install software**
  card on the **Software** tab — package names only, no shell, up to 30 at a time. A Windows host
  takes winget or Chocolatey ids (Hold and Unhold are for Linux hosts), and **Install MSI file**
  sends an MSI file by its https address and SHA-256 to the Windows hosts of the target. See
  [Fleet management](fleet-management.md#install--uninstall-software).
- To apply updates **automatically** on a schedule, define an
  [Auto-patch](auto-patch.md) policy.
- To roll an upgrade out **in stages** with verification between rings, use
  [Rollouts](rollouts.md).

## Related

- Package **vulnerabilities** (CVEs) are tracked separately on the
  [CVE Findings](cve.md) page.
- **Automation → Package Snapshots** freezes the package versions of the fleet into a named
  record you can compare later; see [patch-snapshots.md](patch-snapshots.md).
- Upgrades and package changes are commands, so server maintenance mode, host
  quarantine and [change approval](approvals.md) apply to them. A
  [maintenance window](maintenance.md) with **Gate command/upgrade execution** ticked
  holds them in the queue until the window opens.

## Permissions

Starting an upgrade needs the **patch** permission on the target hosts, and so do
asking for a package-list refresh or a patch preview. Installing, removing or holding
packages, and installing an MSI file, need the **packages** permission (admins have
both). Every dispatch is audit-logged.
