# RemotePower

<div align="center">

<img src="docs/screenshots/RP.png" alt="RemotePower: self-hosted fleet monitoring and remote management for Linux, Windows and macOS" width="760">

**Self-hosted fleet monitoring and remote management for Linux, Windows and
macOS.** One server, one small agent per host, and a web UI covering
monitoring and alerting, an asset CMDB, CVE scanning, patching, compliance
reporting, a helpdesk and remote access. Agents poll outbound only, so nothing
listens on the managed host.

[![CI](https://github.com/tyxak/remotepower/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/tyxak/remotepower/actions/workflows/ci.yml)
[![CodeQL](https://github.com/tyxak/remotepower/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/tyxak/remotepower/actions/workflows/codeql.yml)
[![Downloads](https://img.shields.io/github/downloads/tyxak/remotepower/total.svg?label=downloads)](https://github.com/tyxak/remotepower/releases)
[![Latest release](https://img.shields.io/github/v/release/tyxak/remotepower?label=release)](https://github.com/tyxak/remotepower/releases/latest)
[![AUR](https://img.shields.io/aur/version/remotepower-agent?label=AUR)](https://aur.archlinux.org/packages/remotepower-agent)
[![Stars](https://img.shields.io/github/stars/tyxak/remotepower?style=flat)](https://github.com/tyxak/remotepower/stargazers)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey.svg)](https://kernel.org)
[![Docker](https://img.shields.io/badge/ghcr.io-remotepower-blue.svg)](docs/install.md#docker-one-liner-alternative)
[![Nginx](https://img.shields.io/badge/server-Nginx-green.svg)](https://nginx.org)
[![Python](https://img.shields.io/badge/python-3.10+-yellow.svg)](https://python.org)
[![Version](https://img.shields.io/badge/version-8.0.3-blue.svg)](https://github.com/tyxak/remotepower/releases)
[![Wiki](https://img.shields.io/badge/docs-wiki-blue.svg)](https://github.com/tyxak/remotepower/wiki)
[![Discussions](https://img.shields.io/badge/community-discussions-blueviolet.svg)](https://github.com/tyxak/remotepower/discussions)

[Live demo](https://demoremote.tvipper.com) · [Install](docs/install.md) · [Wiki](https://github.com/tyxak/remotepower/wiki) · [Changelog](CHANGELOG.md) · [Discussions](https://github.com/tyxak/remotepower/discussions) · [The story](HISTORY.md)

<a href="https://demoremote.tvipper.com"><img src="docs/screenshots/RemotePower.gif" alt="RemotePower — live dashboard tour" width="900"></a>

<sub>The screenshots and the tour show the <b>Pilot</b> look with the <b>B612</b> typeface. Both are options under <a href="docs/my-account.md">My Account → Appearance</a>. <b>Classic</b> and the system font are what you get until you choose.</sub>

<details>
<summary><b>Screenshots</b></summary>
<br>
<table>
<tr>
<td align="center"><b>Dashboard</b><br><a href="docs/screenshots/Dash.png"><img src="docs/screenshots/Dash.png" width="400"></a></td>
<td align="center"><b>Fleet overview</b><br><a href="docs/screenshots/Index.png"><img src="docs/screenshots/Index.png" width="400"></a></td>
</tr>
<tr>
<td align="center"><b>Monitoring</b><br><a href="docs/screenshots/Monitoring.png"><img src="docs/screenshots/Monitoring.png" width="400"></a></td>
<td align="center"><b>Host metrics</b><br><a href="docs/screenshots/Metrics.png"><img src="docs/screenshots/Metrics.png" width="400"></a></td>
</tr>
<tr>
<td align="center"><b>CVEs</b><br><a href="docs/screenshots/CVEs.png"><img src="docs/screenshots/CVEs.png" width="400"></a></td>
<td align="center"><b>Patches</b><br><a href="docs/screenshots/Patches.png"><img src="docs/screenshots/Patches.png" width="400"></a></td>
</tr>
<tr>
<td align="center"><b>Compliance</b><br><a href="docs/screenshots/Compliance.png"><img src="docs/screenshots/Compliance.png" width="400"></a></td>
<td align="center"><b>Pentest</b><br><a href="docs/screenshots/Pentest.png"><img src="docs/screenshots/Pentest.png" width="400"></a></td>
</tr>
<tr>
<td align="center"><b>CMDB</b><br><a href="docs/screenshots/CMDB.png"><img src="docs/screenshots/CMDB.png" width="400"></a></td>
<td align="center"><b>Settings</b><br><a href="docs/screenshots/Settings.png"><img src="docs/screenshots/Settings.png" width="400"></a></td>
</tr>
<tr>
<td align="center"><b>AI assistant</b><br><a href="docs/screenshots/AI.png"><img src="docs/screenshots/AI.png" width="400"></a></td>
<td align="center"><b>Tickets (helpdesk)</b><br><a href="docs/screenshots/Tickets.png"><img src="docs/screenshots/Tickets.png" width="400"></a></td>
</tr>
<tr>
<td align="center"><b>Calendar</b><br><a href="docs/screenshots/Calendar.png"><img src="docs/screenshots/Calendar.png" width="400"></a></td>
<td align="center"><b>WG Access (VPN)</b><br><a href="docs/screenshots/WG.png"><img src="docs/screenshots/WG.png" width="400"></a></td>
</tr>
<tr>
<td align="center"><b>Browser SSH terminal</b><br><a href="docs/screenshots/Terminal.png"><img src="docs/screenshots/Terminal.png" width="400"></a></td>
<td align="center"><b>rp — node control (TUI)</b><br><a href="docs/screenshots/TUI.png"><img src="docs/screenshots/TUI.png" width="400"></a></td>
</tr>
<tr>
<td align="center"><b>Containers</b><br><a href="docs/screenshots/Containers.png"><img src="docs/screenshots/Containers.png" width="400"></a></td>
<td align="center"><b>KMIP key server</b><br><a href="docs/screenshots/KMIP.png"><img src="docs/screenshots/KMIP.png" width="400"></a></td>
</tr>
</table>
</details>

</div>

---

## What is it?

Most teams run a monitor, a CMDB, a wiki, a vulnerability scanner, a patch
tool, a ticket system and an SSH jump box as separate services. RemotePower is
one self-hosted application that covers all of them: monitoring and alerting,
an asset CMDB, documentation with RAG search over your own fleet, CVE scanning,
patching, compliance reporting, a helpdesk with SLA clocks and email in and
out, and remote management. AI is an optional layer — bring your own local or
cloud model, or leave it switched off. With a model configured, it can also
triage an alert through a bounded read-only investigation and write a verdict
with its evidence.

Each host runs a small Python agent that polls the server over outbound HTTPS.
Nothing opens on the client. Enrolment uses a token made for one host or for as many as you set, or a 6-digit PIN. The agent runs
supervised on every platform: a systemd service on Linux, a launchd agent on
macOS, and a Windows service that auto-restarts, installed by one elevated
command. See [docs/windows-client.md](docs/windows-client.md) for the Windows
specifics.

The stack is small and readable: nginx and Python (gunicorn/Flask) on the
server, plain JavaScript in the browser. No React or Vue, no build step, no
Node.js, no Redis, no Kubernetes. `install-server.sh` or `docker compose up`
provisions PostgreSQL, the app server, a maintenance scheduler and a scanner
satellite, with no flags required.

A single small box handles a couple of hundred hosts with no tuning. The
same box carries several thousand agents once you adjust the poll interval and
the worker count — before load-balanced app nodes, read replicas or relay
satellites come into it. See [docs/scaling.md](docs/scaling.md) for the
capacity table and [docs/requirements.md](docs/requirements.md) for hardware
sizing.

## Install

**Server — one command, HTTPS out of the box:**

```bash
# Docker (recommended). Self-signed HTTPS on first boot; the one-time admin
# password is printed to `docker logs remotepower`.
docker compose up -d

# Or bare-metal: one wizard installs nginx + the app + TLS + admin.
git clone https://github.com/tyxak/remotepower && cd remotepower
sudo bash install.sh
```

Open the printed URL and log in. HTTPS is configured for you — self-signed by
default, or Let's Encrypt if you give it a public domain. There is no nginx
config to edit.

On the box, manage the stack with `rp`: `rp status`, the live `rp tui`
dashboard, and `sudo rp doctor` for a one-shot health check. See
[docs/cli.md](docs/cli.md).

**Add a host — one line.** Take the command from *Enroll host → Quick install
command* in the dashboard, then run it on the target host:

```bash
wget -qO- "https://your-server/install?t=<token>" | sudo sh
```

The host appears in the dashboard within about 60 seconds, which is the default
poll interval. For several hosts at once,
`install.sh agent push --server <url> --token <token> user@h1 user@h2 …` pushes
the agent over your own SSH. A token enrols one host unless you make it for
more (**Hosts that can use it** in the Enroll window), so mint one per host or
one for all of them.

**Upgrading.** `git pull origin main && sudo bash install.sh update` handles
both a plain code update and a conversion from a pre-6.1.0 install. Windows and
macOS agents, the demo vhost, advanced TLS and uninstall are covered in
[docs/install.md](docs/install.md) and
[docs/upgrading.md](docs/upgrading.md).

**Try it first.** A read-only demo runs at
[demoremote.tvipper.com](https://demoremote.tvipper.com), seeded with synthetic
hosts, alerts and CVEs. Log in with `demo` / `demo`. It opens in the Pilot
look with the B612 typeface, as in the tour above. Nothing you click changes it, and
its data is refreshed every two minutes so the hosts stay online.

## What you can do with it

- **Monitor and alert** — live metrics, a CheckMK-style Checks page, active
  monitors (HTTP, TCP, DNS, ICMP, traceroute, SMTP, IMAP, SSH banner, NTP, database
  liveness and multi-step HTTP flows) with attachable SLA/SLO objects carrying availability targets and
  error budgets, an Alerts inbox with ack, auto-resolve and mute, and one
  filterable page to tune every alert threshold, grade and score weight.
- **See every signal** — SMART and hardware health, CPU and board temperatures,
  GPU, power and UPS, disk-fill forecasting, a per-host timeline and log search,
  and, once you switch it on, the remote addresses and programs behind each Linux
  host's connections. Agentless syslog, NetFlow/IPFIX/sFlow and SNMP receivers, plus an OID browser
  for walking a subtree, cover the switches, firewalls and printers that cannot
  run an agent.
- **Manage remotely** — shell and Custom Scripts on Linux, Windows and macOS, a
  file manager, and cron and systemd-timer control, all with no inbound ports.
  Plus a browser SSH terminal and VNC over your existing SSH, and
  Proxmox/VMware/OpenShift guest lifecycle through the hypervisor's own API.
- **Lock it down** — passkeys/WebAuthn, SAML, OIDC, LDAP, TOTP, per-role MFA, a
  tamper-evident audit log, a strict CSP, and an instance-wide view of who is
  signed in. A built-in KMIP key server keeps NAS and hypervisor encryption keys
  off the appliance they unlock. RemotePower also grades its own host's disk
  encryption, since that is where every host token and the credential vault
  live.
- **Scan for CVEs** — backed by OSV.dev, prioritised with CISA KEV and EPSS,
  with SBOM export in CycloneDX and SPDX.
- **Pentest what you own** — authorized nuclei, nikto, nmap, wpscan, ZAP and
  wapiti scans from a hardened scanner satellite, plus on-host lynis audits.
- **CMDB and RAG search** — assets, an encrypted credentials vault, a Knowledge
  Base, and an AI assistant that cites your own fleet's data.
- **Stay compliant** — OpenSCAP CIS/STIG/PCI scans, with control mapping for
  PCI DSS v4.0, the HIPAA Security Rule, SOC 2, the ACSC Essential Eight and
  SMB1001.
- **Integrate** — 53 connectors (homelab apps, hypervisors, overlay networks and tunnels, and EDR — Wazuh,
  CrowdStrike, SentinelOne — cross-referenced to find hosts with no EDR at all),
  a custom HTTP probe that needs no code, Prometheus and Grafana endpoints,
  webhooks, Apprise, syslog, and an MCP server that runs locally or, read-only, on the
  server itself.
- **Deploy and automate** — a one-click app catalog, the apps each host runs found by
  its agent, auto-patch policies, container image updates you can switch on with a
  rollback, drift detection, ACME certificates, backups, and a Terraform/Ansible
  provisioning catalog. Optional autonomous remediation sits on top: off for every tenant
  until you switch it on, with a shadow mode that writes a receipt for what it
  would have done so you can grade it first.

Full feature inventory → [docs/features.md](docs/features.md). Step-by-step
recipes → [docs/cookbook.md](docs/cookbook.md).

### Recent releases

- **v8.0.3 "Crypt0Matters"** — post-quantum cryptography: agent updates and commands signed with ML-DSA-87 beside the GPG key,
  a hybrid ML-KEM key exchange in nginx, P-384 certificates, and a readiness view of which hosts and TLS servers are ready. Update the agents.
- **v8.0.2 "C0verMatters"** — what was missing from pages you already use. One enrolment token can enrol many hosts, passwords can be
  remembered and can age, and each person chooses how dates and the clock are written. Windows and macOS hosts send the software installed
  on them, and Windows hosts also report their build, file shares and TPM, take a registry value as a check, feed the event log to log rules
  and list what starts by itself. A Linux host can refresh its package lists on request and says what its agent can see, and a CVE scan says
  which packages it checked and matches the kernel against the one the host runs. The Patches page shows how long patching takes, the Data
  Explorer lists hosts by their hardware and their BIOS, and software metering can carry what a licence costs. A security news watch names the
  hosts that run what a critical item is about, reports can be Excel or PDF, new hosts can wait for your approval, every host lists the extensions
  in its browsers, and a Windows host says which updates are pending and which SQL Server it runs. It also closes a flaw that let a tenant
  administrator set another tenant's password and download every tenant's data, and one that let an API key with a host scope reach hosts
  outside it. Update the agents.
- **v8.0.1 "L0gMatters"** — what Threat Intel tells you and what it does about it. Clear empties the table even with the
  Edge blocklist on. A service that does not answer is no longer counted against your daily limits, each service can have
  limits of its own, a **Request log** shows what RemotePower sent to AbuseIPDB and SniffCat, what each answered and what your
  hosts' sensors sent, and an address that fail2ban, CrowdSec or a honeypot has already banned can be blocked without a
  reputation score, if you tick one box. The CVE scan checks Debian and Ubuntu hosts by source package, so their libraries,
  SSH server and kernel are covered, and shows RPM and Alpine hosts the findings that an epoch or a revision used to hide.
- **v8.0.0 "Pil0tMatters"** — the first release of a new major version, about what you can adjust and what
  the agent finds on its own. You can set the text size from 80% to 300%, show a long page as tabs or as one
  page, and keep up to eight named layouts for Home. Ten setup tasks have a wizard: a host, a notification
  destination, an integration, e-mail, single sign-on and five sidecars. The Linux agent finds the apps a host
  runs, out of the 63 it knows, and offers a monitor and a connector for each. New are three connectors
  (Tailscale, Headscale and Cloudflare Tunnel), an Apprise destination, four monitor types (SMTP, IMAP, SSH
  banner and NTP), a Traffic view of the addresses your Linux hosts talk to, Detections that look at what a host does, a read-only MCP endpoint and
  automatic image updates with a rollback; the last four are off until you switch them on. Reading the whole code once more found one High issue, nine Medium issues, eight Low or
  hardening items and one informational item, and every one is fixed. Update the agents.
- **v7.5.0 "Wh0leMatters"** — finishing what was started, with everything from 7.4.1 to 7.4.9 on top of
  7.4.0. A second read of the whole product found fifteen Medium issues, twenty-one Low or hardening
  items and three informational ones, and fixed every one; one of the Medium issues is High on a Mac that
  asks for signed commands. Four-eyes approval now holds a command in
  every place that puts one on a host: library scripts, package actions, file writes, the compose
  action, a smart plug's power-off, a schedule when it comes due and the start of a rollout. Restoring a
  backup or a configuration revision asks you to sign in again, and so does narrowing which commands
  need approval. Monitors assigned to a satellite are probed by it, Provisioning works on a fresh
  install, and the playbook list no longer hands a viewer the YAML. What the agents already send now
  reaches compliance, the risk score, the advisory, alerts, the AI, Fleet Query, the Data Explorer and
  the fleet report. Update the agents.
  its upgrades in a Standard or an Extended mode, and Extended also installs the new packages an
  update needs, such as a new kernel image that apt keeps back. A hard disk and a SATA SSD behind
  the same controllers keep their own temperature lines, and an update Ubuntu is still phasing in
  is no longer counted as pending. The review covered everything, not only the new code. It found
  five High, seventeen Medium and twelve Low or hardening issues and fixed every one of them:
  a viewer could rewrite a host's watched services, Sign out did not end the session on the
  server, a tenant's users could read the operator's tickets and invoices, and the Docker image
  ran its app as root. After the review it also gained a Business services page (hosts, monitors,
  units, containers and scripts grouped under a name with a rule), an alert for a container that
  fails its own health check, Nagios-plugin results for custom scripts, assigning an alert to a
  person, Mattermost, Rocket.Chat, Google Chat and Gotify destinations, and enrolment tokens limited
  to a network. Later it gained a preview of what an upgrade would change, an inventory of each
  host's package repositories, ZFS cache and dataset tables, a hardening audit of how containers
  were started, checks run from a host's own agent, a backup copy to an S3-compatible bucket that a
  server can be restored from, the CPU time split into I/O wait, steal and the rest, drawn over two days, and named time periods that quiet hours,
  after-hours detection, the ticket SLA clock and maintenance windows share. Update the agents.

Older releases are in the [changelog](CHANGELOG.md), and the notes of the last three
are in [docs/](docs/README.md).

## Security

Every release gets a security review and a penetration test. The bar is that
nothing Critical, High or Medium ships, and nothing exploitable. Each release
runs static analysis (CodeQL — the same setup GitHub runs — Bandit, gitleaks and
Semgrep), adversarial code review of the whole project, and dynamic scans (nmap,
Nikto, Nuclei and Wapiti) against nginx running the shipped configuration. Release tarballs are GPG-signed, and container images are signed with
cosign in keyless mode, verifiable against the release workflow's identity.

The product side: bcrypt-hashed passwords behind a rate-limited login,
TOTP/passkeys/SAML/OIDC/LDAP, a strict CSP with no `unsafe-inline` alongside
HSTS, `frame-ancestors 'none'` and a locked permissions-policy, an AES-GCM CMDB
vault, a tamper-evident audit log, signed agent commands, and mandatory TLS
verification with anti-DNS-rebinding on every outbound call. Each release's
write-up is public. Full posture, threat model and review history →
[docs/security.md](docs/security.md).

## Documentation

The [Wiki](https://github.com/tyxak/remotepower/wiki) is the browsable home for
everything — install guides, the full feature reference, architecture and the
changelog. The same content is in [docs/](docs/README.md).

| Topic | Where |
|---|---|
| Install (Linux, Docker, Windows, macOS) | [docs/install.md](docs/install.md) |
| Full feature inventory | [docs/features.md](docs/features.md) |
| Architecture + on-disk layout | [docs/architecture.md](docs/architecture.md) |
| API reference (OpenAPI) | [docs/api.md](docs/api.md) — interactive: `/swagger.html` |
| Security notes | [docs/security.md](docs/security.md) |
| Scaling & deployment | [docs/scaling.md](docs/scaling.md) |
| Minimum/recommended hardware | [docs/requirements.md](docs/requirements.md) |
| Troubleshooting / Upgrading | [docs/troubleshooting.md](docs/troubleshooting.md) · [docs/upgrading.md](docs/upgrading.md) |

## Contributing & community

- **Request a feature** — open a [Feature request](https://github.com/tyxak/remotepower/issues/new?template=feature_request.yml).
- **Report a bug** — open a [Bug report](https://github.com/tyxak/remotepower/issues/new?template=bug_report.yml).
- **Ask a question or float an idea** — head to [Discussions](https://github.com/tyxak/remotepower/discussions).
- **Found a security issue?** — report it privately per [SECURITY.md](SECURITY.md); don't open a public issue.
- **Contributing code or docs?** — see [CONTRIBUTING.md](CONTRIBUTING.md).

Full history, newest first → [CHANGELOG.md](CHANGELOG.md).

## License

MIT — see [LICENSE](LICENSE).

<div align="center"><sub>Made with care and vi</sub></div>
