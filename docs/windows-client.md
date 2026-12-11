# Windows client

The Windows agent (`client/remotepower-agent-win.py`) speaks the same heartbeat
protocol as the Linux agent and reaches near-parity with it for the core
management surface (see the [capability table](#what-the-windows-agent-reports-and-does)).
It is **stdlib-only** Python (3.8+); two pip packages sharpen it:

- **`psutil`** — the richer metric set (CPU / memory / disk / network, the process
  list). Without it the agent still runs, with a reduced metric set.
- **`pywin32`** — lets the agent run as a **real Windows service** (see below).
  Without it the agent falls back to a scheduled task.

Both are installed automatically by the installer.

## How it runs: a Windows service (default)

By default the agent installs as a **Windows service** named `RemotePowerAgent`
("RemotePower Agent" in `services.msc`), running as **LocalSystem**, start type
**Automatic**. This is the recommended and default mode:

- The **Service Control Manager restarts it when it exits unexpectedly** — a
  crash, say — via configured failure actions (restart after 5 s). There is no
  window where the host silently stops reporting.
- A self-update swaps the agent's own file and then stops and starts the service
  through the SCM, so the new code runs.
- It's visible and controllable in `services.msc` like any other service.

If `pywin32` cannot be installed (e.g. an offline box with no PyPI mirror), the
installer falls back to a **SYSTEM scheduled task** (`RemotePowerAgent`, trigger
*At startup*, restart-on-failure) — same persistence, less graceful restart
semantics. Everything below notes which mechanism a command targets.

> **Requirement: a machine-wide Python.** The service (and the SYSTEM scheduled
> task) run as the SYSTEM/LocalSystem account, which **cannot launch a per-user
> Python** — including the **Microsoft Store / "App Execution Alias" Python**
> under `…\AppData\Local\Microsoft\WindowsApps\`. The installer detects this and
> installs an **all-users** Python automatically; if you install Python by hand,
> choose **"Install for all users"** (lands in `C:\Program Files\Python3xx\`). A
> Store/per-user Python is why a service or task can register but never run — see
> [Troubleshooting](#troubleshooting).

## Install

### One-liner (recommended)

In the dashboard, click **Enroll host** on the Hosts page and then **Quick install
command**. It shows a one-liner with an enrollment token baked in (one host, unless you raise
**Hosts that can use it** first). On the target host, in an **elevated**
PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -Command "iwr 'https://rp.example.com/install.ps1?t=<token>' -UseBasicParsing | iex"
```

On a bare box this single command does everything:

1. **Self-checks for Administrator** (the service/task register as SYSTEM).
2. **Ensures a machine-wide Python** — installs one (winget `--scope machine`,
   else the official python.org all-users installer) if the only Python found is
   per-user or the Store alias, or none at all.
3. **Downloads the agent** from the server and **verifies its SHA-256**.
4. **Installs `psutil` + `pywin32`** into that machine Python, and registers
   pywin32's service DLLs (`pywin32_postinstall`, the fix for service error 1053).
5. **Enrolls** with the baked token.
6. **Registers and starts the service** (falls back to a scheduled task only if
   `pywin32` is unavailable).

It prints whether it installed as a *service* or a *scheduled task*, and the host
appears on the dashboard within ~60 s.

### Scripted / offline

`client/install-windows.ps1` (in the `client/` folder of the release) is the scripted
equivalent. It uses the agent file beside it if present, else downloads and verifies it
from the server. It needs a Python on `PATH` and installs an all-users Python only when
there is none. It does not check whether the Python it finds is a per-user or Store one,
which the service cannot run (see the requirement above), so run it with a machine-wide
Python on `PATH`. The one-liner does check. The script then installs `psutil` and `pywin32`
and registers the service, with the scheduled task as the fallback:

```powershell
powershell -ExecutionPolicy Bypass -File install-windows.ps1 `
  -Server https://rp.example.com -Token <enrollment-token> -Name HostA
# a 6-digit PIN instead of a long token:  -Pin 123456
# self-signed CA:                         -CaFingerprint AA:BB:..
# remove everything:                      -Uninstall
```

With `-CaFingerprint` the script fetches the CA from `http://<server host>/ca.crt`, checks it against the
fingerprint and stops when they differ. `-Ca <address or file>` names another place to take the CA from. A CA
that comes without a fingerprint is trusted unchecked, and the script warns you, so always give both.

### Enrollment credential: token vs PIN

Two credentials enroll a host; **don't mix up the flags**:

- **Enrollment token** — a long (16–256 char) string, e.g. the `t=…`
  value baked into the one-liner. It enrols one host unless it was made for more
  (**Hosts that can use it**), which is how you run one command on many hosts from group policy or Intune. Pass with **`--token`** / `-Token`.
- **PIN** — a **6-digit** code from **Enroll host**. Pass with **`--pin`** /
  `-Pin`. The agent also reads `REMOTEPOWER_ENROLL_PIN` and `REMOTEPOWER_ENROLL_TOKEN` from the
  environment. `install-windows.ps1` and the one-liner set them for the agent and clear them
  afterwards, so neither shows up in the process list.

A 6-digit value passed to `--token` is rejected by the server (tokens must be
≥16 chars); the agent catches this and tells you to use `--pin` instead.

## Managing the agent

> **PowerShell gotcha:** `sc` is an **alias for `Set-Content`** in PowerShell — so
> `sc query RemotePowerAgent` silently does nothing. Use **`sc.exe`** (note the
> `.exe`) or the native `Get-Service` / `Start-Service` / `Stop-Service` /
> `Restart-Service` cmdlets.

### Start / stop / restart (service mode)

From an **elevated** PowerShell, or the `services.msc` GUI (right-click →
Start/Stop/Restart on "RemotePower Agent"):

```powershell
Get-Service RemotePowerAgent | Format-List Name, Status, StartType
Start-Service   RemotePowerAgent
Stop-Service    RemotePowerAgent
Restart-Service RemotePowerAgent
sc.exe qc       RemotePowerAgent     # config: binPath, start type, account
sc.exe qfailure RemotePowerAgent     # the auto-restart (failure) actions
```

Stop is normally immediate (the agent is asleep between heartbeats and that sleep
is interruptible). If a stop lands *during* a heartbeat it can take up to the HTTP
timeout (~20 s) to return — the service reports a wait hint so `services.msc`
won't declare "could not stop". If a Stop ever appears stuck, see
[the service won't stop/start](#servicesmsc-cant-start-stop-or-restart-the-service)
below.

Install / remove the service directly with the agent (Administrator):

```powershell
$py = "C:\Program Files\Python312\python.exe"
$agent = "C:\Program Files\RemotePower\remotepower-agent-win.py"
& $py $agent --install-service     # registers + starts; self-heals error 1053; prints RUNNING
& $py $agent --uninstall-service   # stops + deletes the service
```

### Scheduled task (fallback mode)

```powershell
schtasks /query /tn RemotePowerAgent
schtasks /end /tn RemotePowerAgent ; schtasks /run /tn RemotePowerAgent   # restart
```

### Logs

The agent writes a rotating log regardless of mechanism:

```powershell
Get-Content "$env:ProgramData\RemotePower\agent.log" -Tail 50 -Wait
```

A healthy start logs `RemotePower Windows agent vX.Y.Z starting` and then goes
quiet (heartbeats aren't logged). `ERROR not enrolled` means the credentials
aren't readable — see [Troubleshooting](#troubleshooting).

## Command-line

The agent takes flags, not sub-commands:

```powershell
remotepower-agent-win.py --enroll --server https://rp.example.com --token <t> --name HostA
remotepower-agent-win.py --enroll --server https://rp.example.com --pin 123456   # PIN instead
remotepower-agent-win.py --run                # heartbeat loop (task/manual entrypoint)
remotepower-agent-win.py --once               # a single heartbeat, printed as JSON (debug)
remotepower-agent-win.py --install-service    # register + start the Windows service
remotepower-agent-win.py --uninstall-service  # stop + delete the service
remotepower-agent-win.py --version
```

(`--service-run` also exists; it's the internal entry point the SCM invokes — you
never call it by hand.)

## Uninstall

### From the dashboard (recommended)

**Hosts → the host → Uninstall agent** queues an `uninstall` command. On its
next heartbeat the agent removes **both** persistence mechanisms (service *and*
scheduled task) and deletes its credentials, then stops reporting. Delete the
host row afterward.

### With the installer script

If you have `install-windows.ps1` (it is in the `client/` folder of the release), run it
elevated with `-Uninstall`. It removes the service and the task, the program folder and the
data folder, which holds the credentials and the logs:

```powershell
powershell -ExecutionPolicy Bypass -File install-windows.ps1 -Uninstall
```

### Fully manual removal

Removes the service **and** the task, the agent files, and all data (elevated
PowerShell):

```powershell
# 1. Stop + remove the service (and the scheduled task, if that's what you have)
Stop-Service RemotePowerAgent -ErrorAction SilentlyContinue
sc.exe delete RemotePowerAgent
schtasks /delete /tn RemotePowerAgent /f 2>$null

# 2. Remove the agent program files
Remove-Item -Recurse -Force "C:\Program Files\RemotePower" -ErrorAction SilentlyContinue

# 3. Remove all agent data (credentials, logs, markers)
Remove-Item -Recurse -Force "C:\ProgramData\RemotePower" -ErrorAction SilentlyContinue
```

Then delete the host from the dashboard. Leaving `psutil` / `pywin32` /
Python installed is harmless; remove them separately if you installed them only
for the agent.

## What the Windows agent reports and does

Parity with the Linux agent for the core management surface:

| Capability | Linux | Windows |
|---|---|---|
| Core metrics (CPU/mem/disk/net) | psutil | psutil (optional; reduced set without it) |
| OS version and build | `/etc/os-release` | The build, revision, display version, edition, product name and installation type from the registry (see [Windows version and build](#windows-version-and-build)) |
| File shares and TPM | not collected | `Get-SmbShare`, `Get-Tpm` and `Win32_Tpm` (see [File shares and the TPM](#file-shares-and-the-tpm)) |
| Default gateway, sessions, clock, USB devices | `/proc/net/route` and `ping`, `who`, `timedatectl` and `chronyc`, sysfs | `route print` and `ping`, `quser`, `w32tm /query /status`, `Get-PnpDevice` (see [Gateway, sessions, clock and USB devices](#gateway-sessions-clock-and-usb-devices)) |
| Addresses of the host | `ip -j addr` | `Get-NetIPAddress` (see [Gateway, sessions, clock and USB devices](#gateway-sessions-clock-and-usb-devices)) |
| Reboot / shutdown | `systemctl` | `shutdown /r`/`/s` |
| **reboot-required** detection | `/run/reboot-required` | registry (CBS / WindowsUpdate / PendingFileRenameOperations) |
| Remote command | `exec:` (shell) | `exec:` (PowerShell); explicit **`ps:`** / **`cmd:`** verbs |
| **Service** enumerate + control | systemd | `Get-Service` + Start/Stop/Restart-Service |
| **Process** list + kill | `/proc` + signals | psutil + `taskkill` |
| **File manager** (`files:`) | yes | no: the agent has one with an allowlist of Windows folders, but the server can send it only paths that start with `/`, so it refuses every change and a list or view fails |
| Patch detect | apt/dnf/… | Windows Update COM API; Defender definition updates are counted apart, and each search says whether it worked (see [Windows Update](#windows-update)) |
| Patch apply | package manager | PSWindowsUpdate → COM fallback (never auto-reboots) |
| **Third-party patch** (winget) | flatpak/snap/pip/npm (detect) | `winget:` detect **and remediate** |
| AV posture | ClamAV/rkhunter | Windows Defender (`Get-MpComputerStatus`) |
| Event Log | journalctl | `Get-WinEvent` — System/Application **+ Security**, RecordId cursor that survives a **log clear** (no dup/loss), Event IDs in each line: these lines are the host's journal. **Log rules** read the events they name through `wevtutil`, as `eventlog.<Channel>.<id>` units with their own cursor — see [Windows event rules](log-watch.md#windows-event-rules) |
| Privileged-group tripwire | `sudo`/`wheel` | `Administrators` (`Get-LocalGroupMember`) |
| Listening ports | yes | yes |
| Secrets-on-disk scan | yes | yes |
| **Signed self-update** | yes (a GPG gate that fails closed once a release key is pinned) | yes (the same gate) |
| **SMART** disk health | smartctl | `Get-PhysicalDisk` + reliability counters |
| **Hardware inventory** | dmidecode | WMI (system + memory) |
| **Config drift** (file hashing) | yes | yes |
| **Containers** | docker/podman/k8s | docker CLI (Desktop / Windows containers) |
| **Custom checks** (file/job/log/service) | yes | yes; `windows_service` type, and a read-only [`registry`](checks.md#windows-registry-values) type (one `HKLM` value through `winreg`) |
| Security posture → Checks | (n/a) | BitLocker, Firewall (per profile), Defender real-time + signature age, Windows Update service |
| **Persistence inventory** | (n/a) | What starts by itself, listed every 15 minutes at most: see [Persistence inventory](#persistence-inventory) |
| Compliance scan | OpenSCAP | not ported (oscap is Linux-only; use the cross-platform CIS baseline). Triggering an OpenSCAP scan on a Windows or macOS host answers "Linux only, skipped" |
| **Installed software** | `dpkg` / `rpm` / `apk` / `pacman` package list | The Uninstall keys of the registry (read only), sent to the software views; see [Software inventory](patches.md#software-inventory) |
| **Scan packages now** (`force_package_scan`) | apt/dnf refresh and the package list | Windows Update pending refresh and the installed-software list |
| **Update agent now** (`force_agent_upgrade`) | signed self-update | signed self-update |
| **Backup-freshness monitors** (`backup_monitors`) | mtime + size | mtime + size |
| Runs as | systemd service | **Windows service** (services.msc); scheduled-task fallback |
| Read-only audit mode | `/etc/remotepower/audit-mode` | `%ProgramData%\RemotePower\audit-mode` |

### Installed software

The agent reads the programs of the machine from the Uninstall key under
`HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` and from its `WOW6432Node` twin, which holds the
32-bit programs. It only reads: it opens keys for reading and never loads, saves or writes a registry hive. An entry with no
name, a component Windows hides from the list (`SystemComponent` is 1) and an update or a hotfix of another program (it names a
`ParentKeyName`) are left out and counted. A program that was installed for one user alone lives in that user's own registry
and is not listed. A program that Windows does not record under these keys, such as an app from the Microsoft Store, is not
listed either. [Software inventory](patches.md#software-inventory) says how the server shows the list, and
[CVE scanning](cve.md#windows-applications) which of its programs are checked against the NVD and why the others are not.

### Windows Update

The agent asks Windows Update for the updates that are not installed, with the system information (about every 12 polls)
and when you press **Scan now**. Two things about the answer are worth knowing.

- **Defender definition updates are not counted.** Windows offers them several times a day, so counting them put one or
  two pending updates on every Windows host. A title is a definition update when it contains "Security Intelligence
  Update", when it contains "Definition Update for" and names Defender or Antivirus, or when it names KB2267602. The agent
  reports them apart: the pending count, the patch alert, the patch SLA and the risk score leave them out, and the
  host's Packages card shows how many there were under **Definition updates**. The Defender platform update (KB4052623) is
  a program update and is counted. An agent older than this one sends the definition updates with the rest, and the server
  takes the ones it can see out of the count when the report arrives.
- **The search is reported.** Each report says when the search ran, whether it worked and where it asked: Windows Update,
  or a WSUS server that a policy points the host at. A search that failed says why in one word: `timeout`, `access`,
  `service`, `network` or `unknown`. It never sends the text of the error. A failed search does not clear the count and
  does not refresh it. The host keeps the count it had and says when that count was taken. For 3 days that count is still
  what the reports use. After that it is too old to say the host is patched, so the patch reports list the host as No data
  and keep the count and its date beside it (`stale_count`), and the badge of an upgrade you queued waits for a count that
  was taken after the upgrade.

- **Each update is told in full.** From the same search the agent sends, for every pending update, its KB numbers, the severity
  Microsoft gives it (Critical, Important, Moderate, Low, or Unspecified when Microsoft gives none), its categories, the size of
  the download and whether it is downloaded already, and the history Windows Update keeps: the update, when, whether it worked
  (installed, installed with errors, failed, cancelled) and whether it was an installation or a removal. The list holds 50
  updates and 40 history entries, the Defender definition updates are in neither, and a search that failed leaves the last
  detail as it was, as it leaves the count. The history is read inside the search, and a history that cannot be read does not
  make the search a failure.

The host drawer has a **Windows Update** section with what the search found: when it ran and how it went, how many pending
updates are of each severity, the updates with a link to the article of each KB number, and the history, newest first. It shows
only for a Windows host that has sent the detail. `GET /api/devices/{id}/sysinfo` carries the same as `wu_detail`; the hosts list
leaves it out.

You see the search on the host's **Packages** card and in its patch report (*Last search 12 minutes ago, ok*, or in amber
*Last search failed (access); count taken 5d ago*; the **Time display** setting under **My Account → Display units** shows the
exact time instead). The Checks page has a row, **Windows Update search**, that turns amber after 3 days without a
successful search and red after 14. Silence it for one host like any other row.

### Windows version and build

The agent reads `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows NT\CurrentVersion` (read only) and sends the build number,
the revision after it (`UBR`, which changes with every cumulative update), the display version (`23H2`, or the release id
on a build from before 20H2), the edition, the product name and the installation type (`Client`, `Server` or `Server Core`).
The server shows them as one line, for example *Windows 11 Pro 23H2 (build 22631.3593)*, in the **OS** row of the host's
System info and in the OS column of the Hosts list.

The family comes from the build number: 22000 and up is Windows 11. The product name cannot say, because many builds of
Windows 11 still write "Windows 10" into it. A server keeps the name of its product, since a server and a client share
build numbers (Windows Server 2025 and Windows 11 24H2 are both 26100). The installation type says which a system is. The
edition id cannot, because Windows 10 and 11 Enterprise multi-session (what Azure Virtual Desktop runs) is a client system
whose edition id is `ServerRdsh`. A host on an agent that does not send the installation type is read from its product
name and its edition id, with `ServerRdsh` counted as a client.

The [Data Explorer](data-explorer.md#windows-hosts) has the fields (`win_build`, `win_ubr`, `win_display_version`,
`win_edition`, `win_product`, `win_family`), so "which hosts are still on Windows 10" and "which Windows 11 hosts are behind
revision 3593" are queries. [Fleet Query](fleet-query.md) has **Windows build contains**.

### File shares and the TPM

With the system information the agent also asks for the file shares the host exports (`Get-SmbShare`) and for its TPM
(`Get-Tpm`, and the `Win32_Tpm` class for the version of the specification). Each is its own PowerShell, they share a time
budget of 40 seconds, and a probe that fails or that the host cannot answer sends nothing. What is not sent is not read as
"none": a TPM that was never reported is not a host without one.

- **Shares.** A share whose name ends in `$` (`ADMIN$`, `C$`, `IPC$` and any other hidden one) is administrative: the agent
  counts those and does not list them. The other shares are listed with their name, path, description and whether the share
  is encrypted, at most 100, and the count says how many there are. The host drawer shows the number in the **Shares** row of
  System info and the shares themselves under it.
- **TPM.** Present, ready and enabled, as Windows reports them, and the version of the specification (`2.0`). The **TPM** row
  of System info reads, for example, *present · ready · spec 2.0*, *present · not ready* or *none*.

Both are fields of the [Data Explorer](data-explorer.md#windows-hosts) (`shares_count`, `tpm_present`, `tpm_ready`) and
criteria of [Fleet Query](fleet-query.md) (**Shares >**, **TPM**). There is no alert and no check for either.

### Gateway, sessions, clock and USB devices

With the system information the agent also sends five small facts that the Linux agent sends too, each read from one tool that ships with Windows:

- **Default gateway.** `route print` names the gateway of the default route (the one with the lowest metric when there are two) and one `ping` asks it. The agent sends the address,
  whether it answered and how long it took. The **Default gateway** row of the Checks page and the gateway alerts read it. A gateway that does not answer ping counts as not reachable,
  as on Linux.
- **Sessions.** `quser` lists who is logged in at the console and over Remote Desktop, and the agent sends the user names, once each. `quser` gives the same answer for "no one is
  logged in" and for "I could not look", so a host with no session sends nothing.
- **Clock.** `w32tm /query /status` says whether the Windows Time service has a source: a leap indicator of 3 or a stratum of 0 means the clock is not synchronised. The
  **Clock / NTP** row, the `clock_skew` alert and the compliance clock control read it. The agent sends no offset, since Windows measures one only against a named time server and
  that would be a request on the network.
- **USB devices.** `Get-PnpDevice` lists the USB devices that are plugged in, by vendor and product number with the name each USB device gives itself. Hubs and the parts of a composite
  USB device are left out. The first report is the baseline and raises nothing; a USB device that appears after it raises `usb_device_added`.
- **Addresses.** `Get-NetIPAddress` lists the addresses the host uses, IPv6 included. The agent sends the ones that can carry traffic off the link (not loopback, not link-local), once
  each, and at most 64. A host you mark internal on the Exposure page keeps that grade only while every address it reports is private, so this is what lets a Windows host hold it
  (see [Hosts behind a NAT firewall](exposure.md#hosts-behind-a-nat-firewall)).

A tool that cannot run, a host that cannot answer (a Windows edition without `quser`, a stopped Windows Time service, no `Get-PnpDevice` on Windows Server 2012) and text the agent does
not expect send nothing, and what is not sent is not read as "fine" or as "down". The agent reads numbers and fixed words and not the labels, which Windows prints in the language of
the system.

### SQL Server

A database server is patched on its own schedule: Windows Update does not carry its cumulative updates unless someone switched that on, so a host can be fully patched in the Windows
sense and run a SQL Server from years ago. With the system information the agent reads, for every instance of the SQL Server database engine, what its setup wrote into the registry:
the name of the instance, its edition and the build the engine runs. Both views of the registry are read, so a 32-bit instance on a 64-bit Windows is found. Nothing else is done: no SQL
login is used and no connection is made to the server. A host without SQL Server sends an empty list, and a host whose keys could not be read sends nothing, which is not read as "none".

The server says what the build means. The **SQL Server** row on the host's Checks page is red when an instance runs a release that Microsoft no longer issues security updates for,
amber in the 180 days before that and for an instance that still runs the build its release shipped with (no update was ever installed), and green otherwise. The dates are those of
Microsoft's lifecycle pages and are part of the server; a release the server does not know is listed with its build and no date. The server has no list of the newest cumulative update,
so "behind" in the [Data Explorer](data-explorer.md#sql_servers) means that another host you can see runs a newer build of the same release.

An instance on a release whose updates have ended is also an item of the Needs-attention digest (the same kind as an operating system past its end of life, with the release and its
last day in the sentence), a high finding of the [Security Advisory](security-advisory.md), a failing PCI DSS 6.3.3b (vendor-supported software), SOC 2 CC7.1b and Essential Eight E8-2c in the [compliance](compliance.md) report, and a factor of the host's [risk score](risk.md) (12 points for each release, up to 24;
you can change the weight under Settings → Alert parameters → Risk score weights). A release that is only ending soon is an informational item of the digest and nothing more.

### Persistence inventory

A person who has got into a Windows host usually leaves something that starts again by itself. The agent lists those places at most every 15 minutes, and RemotePower tells you when a new entry appears. The list is on the **Persistence** section of the host's page (open the host, on the **Actions & settings** tab).

What the agent lists, and where it looks:

| Place | What is listed |
|---|---|
| Run key | The values of `Run` and `RunOnce` under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion`, in the 64-bit and the 32-bit view |
| Winlogon value | `Shell` and `Userinit` under `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` |
| Service | Services whose program is in a temporary or user folder (`\Temp\`, `\AppData\`, `\Users\`, the recycle bin, or a `%TEMP%`, `%APPDATA%` or `%USERPROFILE%` path) |
| Scheduled task | Enabled tasks that are not Microsoft's: the folder, the name and what each runs. A task under `\Microsoft` is listed only when it runs a program from a temporary or user folder |
| Startup folder | The files in the startup folder of all users and of each user profile, with their size, so that a replaced file shows. A person can make any folder of their own profile a link (a junction, or a symbolic link), so the agent looks at each step of the way before it opens the folder and never follows a link: a folder with a link on its way is not opened and is listed as one entry, with the place `User <name> (link)`, the name of the step and the note `not followed`. A file that is itself a link is listed as `<name> (link)` and its size is not sent |

The agent reads paths and names. It does not check a signature, open a program or change anything.

The list is taken on a system information check-in (every 12th), and only when 15 minutes have gone since the last one. With the default poll interval of 60 seconds that means about every 24 minutes. A host that has just been enrolled, or whose agent has just started, sends its first list at once.

How a change is found:

- **The first inventory is the baseline.** Nothing in it raises an alert, so a new host, or an agent that has just been updated to read more, is quiet. Each place has its own baseline.
- **A new entry raises one alert** (event `persistence_added`, in the Alerts inbox and Recent Activity). It says how many entries are new and quotes the first three. A command that was changed counts as a new entry next to a removed one, so a `Shell` that was pointed somewhere else raises an alert.
- **A removed entry is logged and does not raise an alert.** The log of added and removed entries is on the host's page, newest first, up to 200 entries. One inventory writes at most 50 added and 50 removed entries to the log, so a software rollout that adds 80 is 50 rows in the log; the alert still says 80 and quotes the first three, and all 80 are under *On the host now*.
- **One alert for a host in an hour at most.** An entry that arrives while the hour is running is not lost: it goes out with the next alert if it is still on the host.
- **A place that was not read whole is still compared for what it shows.** A place is not read whole when the agent could not read it, or when it holds more than the limits: 100 Run values, 100 services, 200 tasks, 100 startup files, and 50 files in one startup folder. The agent also reads at most 5,000 service keys, 5,000 tasks and 200 user profiles, and a place with more than that is cut too. The last whole list stays the baseline, and a read that was cut never replaces it. An entry that such a read shows and the baseline does not hold is new and raises an alert, once. An entry it does not show is never read as removed, because it may lie past the limit: removals are found the next time the place is read whole, against the baseline that was kept. The page shows the place as it was, or as far as it was cut, and says so.
- **A place that is not read whole three inventories in a row raises one alert** (event `persistence_unread`). What lies past a limit is not seen, so this is how you learn that a place is not watched in full: someone has put more than 50 files in a startup folder, a host has more than 200 scheduled tasks, or the agent cannot read the place. It is sent once for each stretch, and a list read whole starts the count again. A terminal server with many profiles stays cut and raises it once: mute the event for that host.
- **A password in a command line is replaced** (the value after a name such as `password`, `token` or `secret`, and the password of a URL) before the list leaves the host and again on the server. This is a second line of defence: look at what your installers write into a Run key.

An alert for these events is in the Alerts inbox and Recent Activity by default. It does not page and has no Needs Attention card, because installers add startup entries too. Turn the webhook on for the kind *New startup entries on Windows hosts* in the notification routing, and mute the event for one host from its alert, as for any other alert.

Deleting a host deletes its inventory and its log. The agent keeps the time of its last inventory in `%ProgramData%\RemotePower\persistence_ts`.

### File manager

The agent has a file manager of its own, with Windows paths. It reaches the folders on a list (the roots): `C:\Users`, `C:\ProgramData`, `C:\inetpub` and `C:\Temp`, or the folders you put in `%ProgramData%\RemotePower\file-roots`, one on each line. `C:\Windows` and `C:\Program Files\WindowsApps` are never reachable, even when a root holds them. In audit mode it lists and reads, and it refuses every change. A file it reads is cut at 256 KiB, a file it writes is at most 512 KiB and an upload is at most 8 MiB. The File manager page builds Linux paths only, so it does not send file manager commands to a Windows host today; the checks below hold whichever way a command arrives.

The agent runs as SYSTEM. A person who owns a folder below a root (their own profile, for one) can replace that folder with a junction at any moment, and without care the agent would then read, write or delete wherever the junction points. So the agent does this:

- It refuses a link, a junction or a mount point at a root or anywhere below it, for every operation, and answers *a link or junction on the way to this path*. The only exception is the last name of a delete: the link is removed and what it points at is left alone. An upload that must not overwrite counts a link at the name as a name that is taken. A listing shows a link or junction as `link`.
- It refuses a path that Windows resolves to another place than the one you gave (a link above a root, a short 8.3 name). Give the real path, and put the real folder in `file-roots`.
- It asks Windows where an open file really is before it reads or writes a byte. If that is not the path you asked for, or is outside the roots, or is in a folder that is never reachable, the agent refuses and writes nothing. If Windows does not answer, it refuses.
- A write goes to a temporary file with a random name (`<name>.rp-tmp-<random>`) that is created exclusively, so nobody can plant a file or a link at the name in advance and a name that is taken is never reused. The agent looks at the folder and at the open file again before it renames the temporary file over the target, and takes the temporary file away when anything is wrong.
- A read returns nothing when the name no longer stands for the file the agent read.
- A file that Windows keeps in the cloud or in a deduplicated store (a OneDrive placeholder, for one) carries the reparse attribute and is not a link. It is read as usual.

Windows cannot close one gap, as the Linux agent does with relative opens. A listing, a new folder and a delete have no open file to ask about, so the agent looks at the path before and after (and a listing after each entry), and answers *a folder on the way changed* when it did. That narrows the window and does not close it: a swap that is made and undone in the instant between two looks is not seen, and the final rename of a write has the same instant. What can get through is small: the name, size and time of one entry in a listing, a folder made in the wrong place, or a name removed in the wrong place. The agent writes these refusals and answers to its log.

Keep the roots to folders that only administrators can rename or replace, and do not list a folder whose parent a standard user can write: the agent does not look above a root. A read, a write and an upload are still checked against the open file there. A listing, a new folder and a delete are not.

### Interpreter selection (`exec:` vs `ps:` vs `cmd:`)

On Windows `exec:` runs the command body through **PowerShell** (the native
default). If you have a script written for `cmd.exe`/batch, or want to be
explicit, use the dedicated verbs so the interpreter is never a function of which
OS the command happened to land on:

- `ps:<script>` — PowerShell, explicitly
- `cmd:<command>` — `cmd.exe /c`, for batch one-liners

### Patch execution

Windows installs pending OS updates via **PSWindowsUpdate** (`Install-WindowsUpdate`)
if present, else the built-in **Microsoft.Update COM API** — it **never
auto-reboots**. Third-party app CVEs (Chrome, 7-Zip, VLC, …) are remediated with
**winget**: `winget:<id>` upgrades one package, `winget:` upgrades all (argv-only,
package-id charset-validated, no shell). Both ride the audited, maker-checker-gated
`upgrade` command. **Installing and removing software** (8.0.2) rides `pkg_install:<manager>:<id>,<id>` and `pkg_remove:...`:
the manager is `winget` or `choco` (Chocolatey, found at `ChocolateyInstall` or `%ProgramData%\chocolatey` and nowhere else), the
agent runs one process for each id in the order given with an argument list and no shell, a command that holds anything but package
ids is refused whole, an install of what is already there is not a failure, and the answer says which id each part of the output is
about. The server treats the verb as `exec` for approval, since it changes software as SYSTEM. Reboot-flagged policies/rollouts queue a
**`reboot-if-required`** afterward — the agent consults its
pending-reboot registry signals and reboots only when Windows actually asks
for one, reporting "no reboot required (no pending-reboot signal) — skipped" otherwise. (Windows agents
never reboot on their own; the explicit `reboot` command remains
unconditional.)

### Signed self-update

Identical trust model to Linux. The agent compares its own file's SHA-256 against
the server's advertised hash (`/api/agent/win/version`), downloads the new bytes,
verifies the hash, and — if a release public key is pinned at
`%ProgramData%\RemotePower\release.pub` — **requires a valid detached GPG
signature** before swapping its own file. It then restarts **via the SCM** (`sc
stop`/`start`) under a service, or a detached task relaunch under the scheduled
task. Touch `%ProgramData%\RemotePower\require-signed-updates` to make the signed
path mandatory (refuse any unsigned update). Needs `gpg` on PATH (Gpg4win) to
enforce.

## Troubleshooting

Nearly every Windows onboarding problem is one of the following. The agent's log
(`%ProgramData%\RemotePower\agent.log`) and `Get-Service RemotePowerAgent` are the
two things to check first.

### "not enrolled" in the log, even though `--enroll` succeeded

The service/task runs as SYSTEM and can't read the credentials. Two causes:

1. **The enroll ran under the Microsoft Store Python.** Store/MSIX Python
   *virtualizes* filesystem writes, so `agent.json` landed in a per-user package
   cache, not the real `C:\ProgramData\RemotePower\`. **Fix:** re-enroll with the
   **machine** Python (`C:\Program Files\Python3xx\python.exe`).
2. **The credential-file ACL locked SYSTEM out.** This happens only on a host that
   a very old agent enrolled. Reading `agent.json` as an admin returns *Access Denied*.
   **Fix:** grant SYSTEM + Administrators and restart:
   ```powershell
   takeown /F "C:\ProgramData\RemotePower\agent.json" | Out-Null
   icacls  "C:\ProgramData\RemotePower\agent.json" /inheritance:r /grant "*S-1-5-18:F" "*S-1-5-32-544:F"
   Restart-Service RemotePowerAgent   # or: schtasks /run /tn RemotePowerAgent
   ```
   (`*S-1-5-18` = LocalSystem, `*S-1-5-32-544` = Administrators — locale-proof
   SIDs.) Current agents write this ACL correctly at enroll time.

### The service registers but won't reach RUNNING (error 1053)

`sc start` times out because pywin32's service DLLs aren't registered. Current
agents **self-heal** this (run `pywin32_postinstall` and retry inside
`--install-service`). To do it by hand:

```powershell
& "C:\Program Files\Python312\python.exe" "C:\Program Files\Python312\Scripts\pywin32_postinstall.py" -install
Start-Service RemotePowerAgent
```

### `services.msc` can't Start, Stop, or Restart the service

Almost always one of:

- **You're not elevated.** Service control needs Administrator — open
  `services.msc` (or PowerShell) *as administrator*.
- **Stop looks stuck for a few seconds.** A stop that lands during a heartbeat
  waits up to the HTTP timeout (~20 s). The service sends the SCM a wait hint so
  it shouldn't error — give it a moment. If it's wedged, force it:
  ```powershell
  $svc = Get-CimInstance Win32_Service -Filter "Name='RemotePowerAgent'"
  Stop-Process -Id $svc.ProcessId -Force        # kill the process; SCM marks it stopped
  Start-Service RemotePowerAgent
  ```
- **Stuck in STOP_PENDING / won't start again.** Delete and recreate:
  ```powershell
  sc.exe delete RemotePowerAgent
  & "C:\Program Files\Python312\python.exe" "C:\Program Files\RemotePower\remotepower-agent-win.py" --install-service
  ```

### A scheduled task fails at boot with `0x80070780` (the task never runs)

The task was registered with a **per-user or Store Python** the SYSTEM account
can't access (`ERROR_CANT_ACCESS_FILE`). `sc.exe qc RemotePowerAgent` (or the
task's action) shows an `…\AppData\Local\Microsoft\WindowsApps\` or `C:\Users\…`
path. **Fix:** install a machine-wide Python (all users) and re-run the installer,
or re-point the task at `C:\Program Files\Python3xx\pythonw.exe`.

### The host has no green "verified" badge

The badge shows when the hash that the agent reports equals the hash of the Windows agent
the server serves (`/api/agent/win/version`). A host that has reported no hash yet, or that
runs another version than the server, has no badge. A host with the server's version number
and a different hash gets a red warning instead, which means the agent file is not the one
the server serves. Use **Update agent** on the host to bring it onto the served file.

### Manual / repair service install

To (re)create the service without re-running the installer, PowerShell's
`New-Service` avoids all `sc.exe` quoting pitfalls:

```powershell
$py    = "C:\Program Files\Python312\pythonw.exe"
$agent = "C:\Program Files\RemotePower\remotepower-agent-win.py"
$bin   = "`"$py`" `"$agent`" --service-run"
schtasks /delete /tn RemotePowerAgent /f 2>$null
New-Service -Name RemotePowerAgent -BinaryPathName $bin -DisplayName "RemotePower Agent" -StartupType Automatic
sc.exe failure RemotePowerAgent reset= 86400 actions= restart/5000/restart/5000/restart/5000
Start-Service RemotePowerAgent
```

## Security notes

- Every fixed system binary (`powershell`, `winget`, `shutdown`, `icacls`,
  `schtasks`, `taskkill`, `cmd`, `sc`) is invoked by **absolute path**, never bare
  name — the agent runs as SYSTEM, so a writable `%PATH%` entry would otherwise be
  a privilege-escalation vector.
- The credential file (`agent.json`, holds the host token) has its ACL locked to
  **SYSTEM + Administrators** via locale-proof SIDs, inheritance stripped, written
  before the first token is stored.
- HTTPS is required; TLS 1.2 floor; 3xx redirects are never followed (no
  token-replay / downgrade).
- **Code signing:** the agent `.py` and the installer scripts are **not**
  Authenticode-signed, so Windows Defender or SmartScreen may prompt on first run.
  This is separate from the agent's own GPG-signed *self-update* gate (see
  [Signed self-update](#signed-self-update)).

## Config / data paths

Everything lives under `%ProgramData%\RemotePower\`:

| File | Purpose |
|---|---|
| `agent.json` | credentials (server URL, host id, token) — ACL-locked |
| `agent.log` | rotating agent log |
| `eventlog_cursor.json` | per-channel Event Log RecordId cursor |
| `pkg_hash` | the fingerprint of the installed-software list the server took last; the list is sent again only when it changes |
| `winevent_cursor.json` | for each Event Log channel and event id a log rule reads, the RecordId of the last event sent |
| `persistence_ts` | the time of the last persistence inventory, so that a restart of the agent does not start another within 15 minutes |
| `audit-mode` | marker: read-only mode (refuse write commands) |
| `release.pub` | pinned release public key (enables signature enforcement) |
| `require-signed-updates` | marker: refuse any unsigned self-update |
| `allow-downgrade` | marker: let a signed self-update go to an older version than the running one (a rollback) |
| `require-signed-commands` | marker: refuse any command that is unsigned or not addressed to this host (see [Signed commands](agent-commands.md#signed-commands)) |
| `release-mldsa.pub` | pinned ML-DSA-87 key: updates and commands also need a valid post-quantum signature ([Post-quantum signatures](fleet-management.md#post-quantum-signatures-ml-dsa-87)) |
| `require-pq-signatures` | marker: refuse any update or command without a valid ML-DSA-87 signature, and everything `require-signed-commands` refuses |
| `file-roots` | optional override for the file-manager allowlist roots |

The agent itself installs to `C:\Program Files\RemotePower\remotepower-agent-win.py`.

---

← [Back to docs index](README.md) · [Back to main README](../README.md)
