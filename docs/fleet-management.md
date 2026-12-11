# Fleet & agent management

How to operate the fleet from the RemotePower dashboard: updating agents, signing
releases, installing and removing software, power actions, quarantine, and the other
server-driven actions. For the agent's own command line, see
[agent-commands.md](agent-commands.md). For the Windows agent, see
[windows-client.md](windows-client.md).

**Where to find it:** the **Hosts** page (titled Host Control) and a host's drawer
(**Actions & settings** tab) carry the per-host actions. The rest live on
**Admin → Release Signing**, **Automation → Command Queue**, **Patching → Patches →
Software**, **Patching → Rollouts**, **Fleet → Sites → Groups**, **Business → Reports →
Capacity** and **Compliance → Compliance → Baseline and scans**. The batch bar of the Hosts
page is in [bulk-operations.md](bulk-operations.md).

## Updating agents (self-update)

An agent compares the SHA-256 of its own file with the one the server publishes. When
they differ, it downloads the file, checks the download against the published SHA-256,
replaces itself and restarts. You do not push an update: you publish a new agent on the
server (`deploy-server.sh` publishes the Linux, Windows and macOS agents) and the agents
take it from there.

- **Linux agents check by themselves**, on every 60th poll. That is about once an hour at
  the default 60-second poll interval, and less often on a host with a longer interval.
- **Windows and macOS agents do not check by themselves.** They update when you tell them
  to: **Update agent**, **Force-upgrade**, or an *Agent self-update* ring of a
  [rollout](rollouts.md).
- **Update now, on the host:** `sudo remotepower-agent update` on Linux.
- **Update agent**, from the dashboard: it is in the host drawer's **Actions & settings**
  tab, and the batch bar of the Hosts page has the same button for the hosts you tick. It
  queues an `update` command that the host runs on its next heartbeat. It needs the `patch`
  permission and waits for [approval](approvals.md) when change approval is on (the
  *Agent update* kind is in the default list). The server answers HTTP 409 for an agent
  that is a major version ahead of the server or more than one major version behind it
  (`force: true` in the API overrides that; see
  [agent-commands.md](agent-commands.md#agent-and-server-version-compatibility)).
- **Force-upgrade** (administrators), in the host drawer: a Linux agent downloads the
  published file again on its next heartbeat, even when its SHA-256 matches and even when the
  published version is older. Use it to replace a damaged binary, to push a rebuild that has
  the same version, or to roll back (a host with a pinned key also needs an `allow-downgrade`
  file). A Windows or macOS agent treats it as **Update agent**.
- **An agent does not update** when it runs in a container (you upgrade by pulling a new
  image tag), when it is in audit (read-only) mode, or while an OpenSCAP scan runs (a Linux
  agent tries again at the next check). An agent also refuses a published version that is
  older than the one it runs, and only a forced update on a Linux agent overrides that.
- **Spot stale agents:** the Hosts page shows an **"N agents outdated"** chip whenever any
  agent runs an older version than the newest in the fleet. Click it to filter to exactly
  those hosts, then queue updates.
- **Verify integrity:** `sudo remotepower-agent integrity` compares the running binary's
  hash to the server's. The dashboard also shows an integrity badge beside each host's
  version (verified or mismatch), and **Business → Reports → Capacity → Agent integrity**
  counts them.

## Restarting the agent

On Linux: `systemctl restart remotepower-agent`. Logs: `journalctl -u remotepower-agent -f`.
On Windows: `Restart-Service RemotePowerAgent` (see [windows-client.md](windows-client.md)).
On macOS: `sudo launchctl unload /Library/LaunchDaemons/com.remotepower.agent.plist`, then
`sudo launchctl load -w` on the same file; the log is `/var/log/remotepower-agent.log`.

A restart does not re-enrol the host. Its credentials stay on disk, so history, tags and
group are kept, and the agent learns its settings (watched units, intervals) again from the
server on its first heartbeat.

## Release signing (agents refuse unsigned updates)

RemotePower can sign the published agent. An agent that has your public key pinned refuses
any self-update that is not validly signed by that key, so a tampered or compromised file
server cannot hand it code.

**Admin → Release Signing** shows **Enforcement** (on or off), **Current release** (*signed
& valid*, *signed but INVALID*, *unsigned* or *signed (unverifiable)*), the fingerprint of
the server's signing key, the public key to copy, and the agents that refused an update with
the reason. Only an administrator can use the page (with multi-tenancy on, only the platform
operator).

- **Server-side signing (convenient):** **Generate signing key** (the server needs `gpg`)
  makes an Ed25519 key that stays on the server. **Sign current agent** signs the published
  Linux, Windows and macOS agents (the ones that are published) and asks for your admin password first (an account with no local password, such
  as an SSO account, is not asked; the audit log records the signing either way).
  An API key cannot sign, replace the key or switch signing off.
  **Regenerate key** asks for your password in the same way, replaces the key, and agents pinned to the old public key then reject
  updates until you pin the new one. The private key lives on the server, so this protects
  against tampering at rest, not against a full server compromise (the page says so).
- **Pin the key on each host:** copy the public key to `release.pub`
  (`/etc/remotepower/release.pub` on Linux and macOS, `%ProgramData%\RemotePower\release.pub`
  on Windows). Once the file exists, that agent requires a valid signature and refuses the
  update when the signature is missing or wrong. A host without the file checks the SHA-256
  only. Create `require-signed-updates` in the same folder and the host also refuses every
  update while no key is pinned. The page has no enforcement switch: each agent enforces from
  its own `release.pub`, and the server cannot switch that off for it. (`POST /api/signing/toggle`
  still stores a flag that `GET /api/signing/status` reports as `enabled`. Nothing reads it.)
- **"signed but INVALID":** the published binary changed after it was signed (every deploy
  republishes it). Click **Sign current agent** to sign again. `deploy-server.sh` signs the
  three agents again by itself when a server key exists, so the signatures stay valid across
  deploys.
- **Off-server signing (strongest):** sign in CI with `tools/sign-agent-release.sh`, which
  writes a detached signature next to each published agent (the Linux, the Windows and the
  macOS file; `-a <file>` signs one). Then give the server the public key and its
  fingerprint (`release_pubkey` and `release_key_fingerprint` in `POST /api/config`).
- **Windows and macOS agents** read `remotepower-agent-win.py.asc` and
  `remotepower-agent-mac.py.asc` next to the published files. **Sign current agent**,
  `deploy-server.sh` and `tools/sign-agent-release.sh` make them with the same key, and
  `GET /api/signing/status` reports each one as `os_agents` (`valid`, `invalid`, `unsigned`,
  `unverifiable` or `not published`). Before 8.0.2 only the Linux agent was signed, so a
  Windows or macOS host that pinned a key could not update: sign again once after you update.
  The agent scripts themselves carry no code signature of the operating system (no
  Authenticode, no notarisation); the detached GPG signature is the check.

#### Post-quantum signatures (ML-DSA-87)

The GPG key is Ed25519. A large enough quantum computer could forge an Ed25519 signature, so
from 8.0.3 every release and every command can also carry an **ML-DSA-87** signature (FIPS 204,
the signature algorithm of the NSA's CNSA 2.0 suite). The agents check it with the Python
standard library, so no host needs a new package.

- **Generate signing key** makes an ML-DSA-87 key beside the GPG key. On a server that already
  has a GPG key it makes only the ML-DSA key, so the `release.pub` your hosts pinned stays
  valid. A server without `gpg` can sign with ML-DSA alone. **Sign current agent** and
  `deploy-server.sh` write `<agent file>.mldsa` beside each `.asc`.
- **Pin it on each host:** copy the ML-DSA public key from the Release Signing page (one base64
  line) to `release-mldsa.pub` in the same folder as `release.pub`. From then on the agent
  refuses an update whose ML-DSA signature is missing or wrong. With both files pinned, both
  signatures must verify, so a forged GPG signature alone gets nothing through.
- **`require-pq-signatures`** in the same folder refuses every update and every command that
  has no valid ML-DSA signature. It also switches the signed-command check on, as
  `require-signed-commands` does, and from 8.0.4 it declines what that marker declines:
  custom scripts, pushed host configuration and the other instructions no signature covers
  (see [Signed commands](agent-commands.md#signed-commands)). Update the agents.
- **Off-server signing:** `tools/pq-sign.py keygen --dir <folder>` makes a key on another
  machine, and `tools/pq-sign.py sign --dir <folder> <agent files>` writes the `.mldsa` files
  for you to copy next to the published agents. Give the server the public key as
  `release_mldsa_pubkey` in `POST /api/config` so its own check can read the signatures.
  `tools/pq-sign.py verify` checks a signature with the standard library alone.
- **Post-quantum readiness:** the Release Signing page counts how many hosts pin an ML-DSA-87
  key (each agent from 8.0.3 reports which keys it pins, by name only), how many sshd and
  OpenSSL installations can do a post-quantum key exchange, and how many TLS targets agree a
  hybrid ML-KEM key exchange. It lists the hosts and targets to act on.

When the server holds a signing key, it signs every command it sends with the same key; see
[agent-commands.md](agent-commands.md#signed-commands). A signed release that is older than
the running agent is refused unless the host has an `allow-downgrade` file (see
[security.md](security.md)).

## Command queue (what's waiting for an agent)

**Automation → Command Queue** lists the commands that are still waiting for a host's next
heartbeat, and lets you cancel one or clear a host's queue. Anything already delivered to
the agent has left the queue. The page, its limits and the **Fleet → History** page that
shows what was already sent are in [command-history.md](command-history.md).

## Install / uninstall software

On **Patching → Patches → Software**, the **Install software** card installs or removes
packages on a host, a group, a tag or all hosts: pick the target type and the target, type up
to 30 package names (separated by spaces or commas), then choose **Install**, **Uninstall**,
**Hold** or **Unhold**. **Patching → Rollouts → One-time install** installs packages on one
host, a tag or a group in the same way (install only; a Windows host uses winget there). A
Linux host runs its own package manager (apt, dnf, yum, zypper, pacman or apk), a Windows
host runs **winget** or **Chocolatey**. Each run is tracked as a batch job with per-host
status under **Patching → Rollouts → Recent installs & jobs**.

- **Install:** `POST /api/install`. **Uninstall:** `POST /api/uninstall` (removes the named
  packages only: no dependency auto-removal and no config purge).
- **Hold** and **Unhold** (`POST /api/packages/hold`, `POST /api/packages/unhold`) pin a
  package at its current version so an upgrade skips it: `apt-mark hold`, `versionlock` (dnf
  and yum) or `zypper addlock`. A host on pacman or apk answers that it cannot hold.
- The command needs the `packages` permission for each host. It honours quarantine, audit
  mode and maintenance mode like any queued command, and it waits for [approval](approvals.md)
  when **Run command** is among the kinds that need approval.
- **Windows hosts** *(8.0.2)* take package ids and the choice beside the names: winget (the
  default) or Chocolatey when it is installed on the host (`manager`: `winget` or `choco`).
  An id starts with a letter or a digit and holds letters, digits and `. + _ -`. `all` and a
  name that ends like a file (`.exe`, `.msi`, `.config` and others) are refused. The agent runs
  one process for each id, with an argument list and no shell, and the job's output says which
  id each part is about. A Linux host in the same request still gets its shell script, and the
  job follows each host against its own command. **Hold** and **Unhold** are for Linux hosts.
- **An installer file** *(8.0.2, `POST /api/install-file`)*: the row under the names takes the
  https address of an MSI file and its SHA-256. Each Windows host in the target downloads the
  file, refuses it unless its SHA-256 is the one you gave, and runs `msiexec /i` silently with
  nothing else passed to it. The server holds and fetches nothing. An installer that asks for a
  restart counts as installed, and the job output says so.
  - The address is a host name and a path that ends in `.msi`, with no query and no user name.
    A host spelled as an address (`127.0.0.1`, `0x7f.1`, `2130706433`) is refused.
  - A redirect is followed to another https name on port 443 (or the port of the address it
    came from), three times at most. A signed link with a query is fine there.
  - The file is limited to 400 MB. The download and the installer each get 30 minutes, and a
    download that brings less than 8 KB a second after its first minute is ended.
  - The agent sends no heartbeat while it downloads or installs, as with any long command, so
    the host can show offline until it is done.
  - The SHA-256 covers the MSI file and nothing the installer fetches later.
  - It needs the `packages` permission for each host (the permission that installs a package as
    root on a Linux host, so give it as you give `command`). It waits for approval when **Run
    command** is among the kinds that need it: the approver reads the file, the host it comes
    from and the first 16 digits of the SHA-256, and the audit line holds the host.
  - The agent downloads into a folder named `installers` in its data folder and closes that
    folder to everyone but SYSTEM and the administrators before it writes anything. If it cannot
    close the folder, it fetches nothing. The folder is deleted when the run ends.
- A macOS host is skipped, and the job lists it as *Skipped: not a Linux or Windows host* (for
  Hold and Unhold, a Windows or macOS host is *Skipped: not a Linux host*). A Linux or macOS
  host is skipped by an installer file as well. When no host takes the command at all, the
  request is refused with HTTP 400, an `error` that says why and the per-host reasons in
  `per_device`. You see that reason in the toast, and nothing is reported as queued.

## Remove the agent

**Uninstall agent** in the host drawer (administrators) queues an `uninstall` command. On its
next heartbeat the agent stops and removes itself: its service or task, its credentials and, on
Linux, its binary and unit file. The host stays in the list with its history, tags and group,
marked as agent uninstalled, so you can enrol it again later. A quarantined host, a host whose agent
is in audit mode and a server in maintenance mode refuse it, and the host is not marked. It waits for
[approval](approvals.md) when change approval is on (the *Agent uninstall* kind is in the
default list). The macOS agent has no self-uninstall: remove it on the host, then delete the
host here.

## Reboot, shutdown, Wake-on-LAN

Per-host actions from the host drawer and the Hosts page. Reboot needs the `reboot` permission
and shutdown needs the `shutdown` permission. When [change approval](approvals.md) is on, a
second administrator has to approve both first (they are in the default list of kinds that
wait). Each request writes one entry to the [audit log](audit-log.md) (`device_reboot`,
`device_shutdown`, `device_wol`), and the command itself is in the command history.

**Wake-on-LAN** needs an administrator. The server sends the magic packet over UDP to the last
known IPv4 address of the host. A host with no address on record gets it on the broadcast
address under **Settings → General → Wake-on-LAN** (`255.255.255.255` by default). The port is 9
unless you change it there. The host needs a MAC address on record (the dashboard asks for one
and saves it when it is missing), and the server has to reach the host's network segment: set a
directed broadcast address if your network needs one.

**Blast-radius guardrail.** A reboot or shutdown sent to several hosts at once is
refused when it would hit more than the limit you set under **Settings →
Notifications → Reboot / shutdown blast-radius guardrail**: **Max hosts per
batch** or **Max % of fleet per batch**. Both start at 0, which means no limit.
The refusal says how many hosts the request would hit, and the dashboard asks
**Proceed anyway?** before it sends the request again with the confirmation
(`confirm_blast` in the API). Single-host actions are never refused this way.

## Enrolment auto-placement rules

New agents don't have to land ungrouped. Under **Fleet → Sites → Groups**, in the
**Auto-placement rules** card, define rules that stamp a host's **group**, **site**
and **tags** the moment it enrols, matched by either:

- **Hostname** — a regex searched in the reported hostname (`^web-`,
  `\.dc1\.` …).
- **Source IP** — a CIDR the enrolling agent's address must fall in
  (`10.20.0.0/16`).

The **first** matching rule applies. Precedence is on purpose: an enrolment
**token**'s `default_group` / `default_tags` always win. A rule only fills a
group that would otherwise be empty and *adds* tags, and it freely sets the site
(tokens have no site). Rules run **only at first enrolment**; they never
re-place an already-known host (re-enrolment preserves its group/site/tags).
The server keeps up to 100 rules in config (`enrol_rules`); each pattern holds up to 200
characters, and hostname regexes and CIDRs are validated when you save. A hostname regex that a
crafted name could make very slow is refused too (see [Patterns you save](security.md#patterns-you-save)).

## Quarantine

A per-host switch that disables exec / reboot / all actions, enforced
server-side at the command-dispatch chokepoint and audited — isolate a suspect
host in one click. It is the **Quarantine** row on the host drawer's **Actions &
settings** tab, and only administrators can change it. A command already waiting in the
queue is dropped as the host checks in (one for each check-in), so nothing fires the moment
quarantine lifts; a poll-interval change still goes through. A host that enrols with *New
hosts wait for my approval* is held in quarantine until you approve it (see
[install.md](install.md#hold-new-hosts-for-approval)).

Quarantine holds for every way RemotePower can run something on a host, not only the agent's command queue *(8.0.0)*:
a command over SSH on an agentless host, an Ansible run (the quarantined target is left out) and the web terminal
(like the SSH gateway) are refused for a quarantined host with the same words the queue uses. **Maintenance mode** (**Settings →
Security**) also pauses a command over SSH and an Ansible run; it does not stop a terminal session, which queues
nothing. **Four-eyes approval** is a different gate: it parks a queued command for a second admin. These three channels
write no queue, so it does not apply to them.

## SLA targets

On **Business → Reports → Capacity**, in the **Uptime (SLA)** card, the **SLA targets** button
sets a target uptime % per host, tag, group, or a fleet default (most specific wins). Each row
then shows whether it's met or breached. Only an administrator can change targets.
`GET`/`PUT /api/fleet/sla-targets`. See [sla.md](sla.md).

## OpenSCAP compliance scans

**Compliance → Compliance → Baseline and scans → OpenSCAP scan (auditor-grade)** queues an
`oscap` scan by host, group, tag or all hosts, with a chosen profile. It needs the `patch` permission, runs on
Linux hosts only (Windows and macOS hosts are skipped) and reports on the host's next
heartbeat. The content must match the host's OS: Ubuntu uses Canonical's `usg` (install it; the agent
drives it automatically for CIS/STIG profiles), Debian uses `ssg-debian` + the
ANSSI BP-028 profiles, RHEL/Fedora use `scap-security-guide`. A scan that finds
no applicable rules reports why and what to install. See [compliance.md](compliance.md).

## Investigate (AI mitigation) from Needs Attention

Items in Needs Attention that have a mitigation playbook show an **Investigate**
button: it queues a read-only diagnostic on the host, then runs an AI analysis
that proposes a fix command (which you confirm before it runs). There are 21
playbooks, covering: disk, memory, swap, cpu, pending patches, config drift, service
down, reboot required, brute-force attempts, CVE findings, and stopped/restarting
containers — plus malware / antivirus posture, stale agent version, end-of-life
OS, hardware health, stale/missing backup, a new SSH key, a new listening port,
agent integrity, log-pattern alerts, and failed systemd units. See
[mitigation.md](mitigation.md).
