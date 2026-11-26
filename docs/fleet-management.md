# Fleet & agent management

How to operate the fleet from the RemotePower dashboard — updating agents,
signing releases, watching the command queue, installing/uninstalling software,
and the other server-driven actions. (For the agent's local CLI, see
[agent-commands.md](agent-commands.md).)

## Updating agents (self-update)

Agents poll the server and compare their own binary's SHA-256 against the
server's canonical hash; a mismatch in either direction triggers a download and
restart. You don't push updates — you publish a new agent binary on the server
(`deploy-server.sh`) and agents converge within ~1 hour. This works on **all
three platforms** (Linux, Windows and macOS).

- **Force an update now, on the host:** `sudo remotepower-agent update`.
- **Force from the server:** the upgrade/exec flow can queue an `update` command
  to a host; it runs on the host's next heartbeat.
- **Spot stale agents:** the Hosts page shows an **"N agents outdated"**
  chip whenever any agent runs an older version than the newest in the
  fleet — click it to filter to exactly those hosts, then queue updates.
- **Verify integrity:** `sudo remotepower-agent integrity` compares the running
  binary's hash to the server's. The dashboard also shows an integrity badge per
  host (verified / mismatch).

## Restarting the agent

On the host: `systemctl restart remotepower-agent`. Logs:
`journalctl -u remotepower-agent -f`. A restart re-reads config and re-detects
watched units; it does not re-enrol (history/tags/group are preserved).

## Release signing (agents refuse unsigned updates)

RemotePower can cryptographically sign the published agent so agents refuse any
self-update that isn't validly signed by your key — defending against a
tampered/compromised file server.

- **Server-side signing (convenient):** Admin → Release Signing → *Generate
  signing key*, then *Sign current agent*. The server holds the private key and
  signs on demand. This protects against tampering at rest, not a full server
  compromise (the page says so).
- **Enforcement:** toggle it on so agents that have the public key pinned
  (`/etc/remotepower/release.pub`) reject unsigned/invalid updates. Disabling
  enforcement and signing both re-verify the admin password.
- **"signed but INVALID":** means the published binary changed after it was
  signed (every deploy republishes it). Click *Sign current agent* to re-sign;
  `deploy-server.sh` also re-signs automatically when a server key exists, so it
  stays valid across deploys. For the strongest guarantee, sign off-server in CI
  with `tools/sign-agent-release.sh` and only publish the public key here.

## Command queue (what's waiting for an agent)

**Automation → Command Queue** shows every host with commands still waiting to be
delivered on its next heartbeat — the type (exec / reboot / poll / compose /
acme / …) and a readable summary. Handy when a host is offline and you want to
see, or cancel, what's pending. You can cancel an individual queued command or
clear a host's whole queue. Anything already delivered to the agent has left
the queue. `GET /api/command-queue`,
`DELETE /api/devices/<id>/command-queue[?index=N]` (admin-only, audited).

## Install / uninstall software

From the **Patches** page (or the Rollouts page's one-time install): install or
remove packages on a host, or across a whole **group or tag**: a Linux host through its own package manager
(apt / dnf / yum / zypper / pacman / apk), a Windows host through **winget** or **Chocolatey**. Targets
are chosen from dropdowns of the fleet's real groups/tags/hosts. Each run is
tracked as a batch job with per-host status on the Rollouts page.

- **Install:** `POST /api/install`. **Uninstall:** `POST /api/uninstall` (removes
  the named packages only — no dependency auto-removal or config purge).
- Gated on the `packages` permission, and honours host quarantine and maintenance
  change-windows like any queued command.
- **Windows hosts** (8.0.2) take package ids (letters, digits and `. + _ -`) and the choice beside the names: winget, or
  Chocolatey when it is installed on the host (`manager`: `winget`, the default, or `choco`). The agent runs one process for each
  id, with an argument list and no shell, and the job's output says which id each part is about. A Linux host in the same
  request still gets its shell script, and the job follows each host against its own command. **Hold** and **Unhold** are for Linux
  hosts.
- **An installer file** (8.0.2, `POST /api/install-file`): the row under the names takes the https address of an MSI file and its SHA-256, and each Windows host in
  the target downloads the file, refuses it unless its SHA-256 is the one given, and runs `msiexec /i` silently with nothing else passed to it. The server holds and
  fetches nothing. The address is a host name and a path that ends in `.msi`, with no query and no user name; a host spelled as an address (`127.0.0.1`, `0x7f.1`,
  `2130706433`) is refused. A redirect is followed to another https name on port 443 (or the port of the address it came from) and three times at most; a signed link with
  a query is fine there. The file is limited to 400 MB and 30 minutes, and a download that brings less than 8 KB a second after its first minute is ended. The agent sends no
  heartbeat while it downloads or installs, as with any long command, so the host can show offline until it is done. The SHA-256 covers the MSI file and nothing the installer
  fetches later. It needs the `packages` permission for each host (the permission that installs a package as root on a Linux host, so give it as you give `command`),
  waits for approval as any command that runs as SYSTEM (the approver reads the file, the host it comes from and the first 16 digits of the SHA-256; the audit line holds the
  whole address), and a Linux or macOS host is skipped. The data folder of the Windows agent has to be closed to everyone but SYSTEM and the administrators, as the installer
  leaves it: the folders for the files are made there.
- A macOS host is skipped, and the job lists it as *Skipped: not a Linux or Windows host* (for Hold and Unhold, a Windows or macOS
  host is *Skipped: not a Linux host*). When no host takes the command at all, the request is refused with
  HTTP 400, an `error` that says why and the per-host reasons in `per_device`. You see that reason in
  the toast, and nothing is reported as queued.

## Reboot, shutdown, Wake-on-LAN

Per-host actions from the host drawer / Hosts page. Reboot needs the `reboot`
permission and shutdown needs the `shutdown` permission. When change approval is
on (see [settings.md](settings.md)), a second administrator has to approve them
first. Wake-on-LAN sends a magic packet to the host's recorded MAC and needs an
administrator.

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

- **Hostname** — a regex tested against the reported hostname (`^web-`,
  `\.dc1\.` …).
- **Source IP** — a CIDR the enrolling agent's address must fall in
  (`10.20.0.0/16`).

The **first** matching rule applies. Precedence is on purpose: an enrolment
**token**'s `default_group` / `default_tags` always win — a rule only fills a
group that would otherwise be empty and *adds* tags, and freely sets the site
(tokens have no site). Rules run **only at first enrolment**; they never
re-place an already-known host (re-enrolment preserves its group/site/tags).
Stored in config (`enrol_rules`); hostname regexes and CIDRs are validated when
you save.

## Quarantine

A per-host switch that disables exec / reboot / all actions, enforced
server-side at the command-dispatch chokepoint and audited — isolate a suspect
host in one click. It is the **Quarantine** row on the host drawer's **Actions &
settings** tab, and only administrators can change it. Quarantined hosts drop queued commands rather than running
them when quarantine lifts.

Quarantine holds for every way RemotePower can run something on a host, not only the agent's command queue *(8.0.0)*:
a command over SSH on an agentless host, an Ansible run (the quarantined target is left out) and the web terminal
(like the SSH gateway) are refused for a quarantined host with the same words the queue uses. **Maintenance mode** (Settings,
Notifications) also pauses a command over SSH and an Ansible run; it does not stop a terminal session, which queues
nothing. Before 8.0.0 a command over SSH ignored both, the Ansible run ignored maintenance mode and the web terminal ignored
quarantine. **Four-eyes approval** is a different gate: it parks a queued command for a second admin. These three channels
write no queue, so it does not apply to them.

## SLA targets

On the **Business → Reports** page, in the **Uptime (SLA)** card you can set a target uptime % per host,
tag, group, or a fleet default (most specific wins), with the **SLA targets**
button; each row shows whether it's met or breached.
`GET`/`PUT /api/fleet/sla-targets`.

## OpenSCAP compliance scans

Queue an `oscap` scan by host / group / tag with a chosen profile. The content
must match the host's OS: Ubuntu uses Canonical's `usg` (install it; the agent
drives it automatically for CIS/STIG profiles), Debian uses `ssg-debian` + the
ANSSI BP-028 profiles, RHEL/Fedora use `scap-security-guide`. A scan that finds
no applicable rules reports why and what to install.

## Investigate (AI mitigation) from Needs Attention

Items in Needs Attention that have a mitigation playbook show an **Investigate**
button: it queues a read-only diagnostic on the host, then runs an AI analysis
that proposes a fix command (which you confirm before it runs). There are 21
playbooks, covering: disk, memory, swap, cpu, pending patches, config drift, service
down, reboot required, brute-force attempts, CVE findings, and stopped/restarting
containers — plus malware / antivirus posture, stale agent version, end-of-life
OS, hardware health, stale/missing backup, a new SSH key, a new listening port,
agent integrity, log-pattern alerts, and failed systemd units.
