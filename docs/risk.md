# Risk

**Security → Risk** computes a per-asset risk score (0–100) on demand from
everything RemotePower already knows: open CVEs by severity and by **KEV**
membership (accepted-risk findings excluded), world-reachable services,
host firewall state, endpoint posture on every platform (firewall profiles,
BitLocker, FileVault and Linux LUKS/dm-crypt — an unencrypted disk scores
the same wherever it is),
software-policy violations, pending updates and patch-SLA breaches, OS
end-of-life, container-image CVEs, malware/AV posture, exposed credentials,
backup freshness, contract and warranty expiry, config drift, and hardware
health (SMART, storage, thermal and OOM). It also reads UEFI Secure Boot,
canary files that could not be placed, files the integrity guard has
quarantined, failed scheduled jobs, containers stuck in a restart loop, your own
custom checks, and whether the host is being attacked right now. A host that is
offline, needs a reboot or runs an older kernel than the newest installed, has
failed services, mount issues, a skewed clock or an unreachable default gateway
scores for each of those too.

Only monitored hosts that run an agent are scored. An unmonitored host and an
agentless host are not on the page.

- The score is **explained** — each contributing factor has its points, so "why
  is this 78" has an answer. The page shows the four largest factors of a host as
  pills with their points, and the tooltip of a pill gives the detail. `GET
  /api/risk` returns every factor. The summary line above the table gives the
  number of hosts, the average score and how many hosts sit at each level. A host
  scores 100 at most, and the levels begin at 20 (medium), 50 (high) and 80
  (critical) unless you change them under **Settings → Alert parameters → Risk
  levels**. **Recompute** reads the figures again; the server keeps a computed
  list for ten seconds.
- Sort the fleet by risk to spend attention where it matters. The score is also
  exported for Prometheus as `remotepower_device_risk_score` and
  `remotepower_risk_devices` (see [monitors.md](monitors.md)). The fleet posture
  [report](reports.md) and the AI advisors do not read it.
- The **EDR coverage** card below the table shows which hosts your EDR
  integrations protect, once one is set up (see [edr-coverage.md](edr-coverage.md)).
- **sshd hardening and automatic security updates** contribute only when
  *Security hardening* is switched on (Settings → Security). Root-login or
  password SSH is often a choice, so those advisories are opt-in —
  and the score follows the same switch rather than moving every host's number
  on a policy you never enabled. The verdicts are the ones the Checks page
  shows, so the two cannot disagree about the same host.
- **Your own checks count.** A custom check in a critical or warning state
  adds to the host's score — a warning at half the weight of a critical, capped
  so forty failing checks do not swamp everything else. The verdict is the one
  the Checks page shows, including per-host assignment, the disabled list and
  an accepted baseline, so the two cannot disagree.
- **A canary that could not be placed is a finding; one that is watching a real
  file is not.** If the agent could not create the decoy, you have a honeytoken
  on your settings page and nothing on the host, which is worth points. If a
  real file was already at that path, it is being watched for change instead —
  weaker than a honeytoken, but not a gap.
- **A failed timer is scored separately from a failed unit.** When a systemd
  timer cannot fire, the job it starts is simply never started, so the unit
  itself still looks fine. Backups and scans go quiet without anything else
  changing.
- **Being attacked counts.** Each source currently over the brute-force
  threshold adds points, and a source that a reputation service lists as
  abusive (score 75 or more in [IP intel](ip-intel.md)) and that is not blocked
  on the host adds more. Both are capped. The sources are the ones the
  brute-force alert and the Security Advisory name, so the three agree.
- **A SQL Server release that Microsoft no longer patches counts.** Each release the host's instances run, once the last day of security updates has passed, adds points (12, capped at 24;
  the weight is yours to change). The Checks row, the Needs-attention digest and the advisory say the same *(8.0.2)*.
- **Browser extensions that deserve a look count a little.** Each one adds 2 points, capped at 6, with the count in the detail: a workstation with a password manager and an ad
  blocker has two, so the weight is low. The Checks row and the Data Explorer count the same extensions. A host that sent no list scores nothing *(8.0.2)*.
- **Services that still run code an update replaced count a little too.** Each adds 1 point, capped at 3. Every package update leaves some until the next restart, so this nudges a
  host that has gone a long time without one and never decides a level on its own *(8.0.2)*.
- **Security updates count on their own.** The part of the pending count your
  distribution calls a security fix scores again, per update and capped, on top
  of the pending updates themselves, because a security fix that is waiting is
  the pending update that matters most. A host that has not reported a count
  scores nothing for it.
- **A Mac's Gatekeeper and System Integrity Protection, and a Windows host's
  Defender signatures, tamper protection and User Account Control, score when
  they are off.** Each protection that is off adds its weight, capped. The
  signatures count once they are as old as the limit for the *Defender
  signatures stale* alert (**AV signature stale (days)** under Settings → Alert
  parameters → Lifecycle), so the score, the alert and the Checks row agree. A setting the agent could not read scores nothing.
- **A container in a restart loop scores.** The containers counted are the ones
  under an open *container restarting* alert, so the score, the alert and the
  Containers page agree on what a loop is. It clears with the alert.
- **A login account with no password, or a second UID 0, scores per account** (capped), with the account names in the detail, the
  same ones the Checks page lists for the host. It needs the agent to run as root, because the answer is in `/etc/shadow`.
- **An expired certificate file scores per file** (capped), with the paths in the detail. Only files that have already expired
  count; one that is merely expiring soon is the *certificate file expiring* alert's. The **Certificate file expiry** setting turns it
  off.
- **What a Detections rule found counts.** A critical finding of the last [Detections](detections.md) sweep scores twice and a high one once, per finding and capped, with the
  sentence of the first in the detail. A medium finding is a notice and does not score. Nothing scores while the Detections module is off.
- **ECC memory errors and NIC errors are not in this score.** The
  [reliability score](disk-health.md#host-reliability-prediction) weighs them as failing hardware, and a
  fault counted in both scores makes both wrong.
- **Every weight is tunable** under Settings → Alert parameters → Risk score
  weights; 0 turns a factor off.
- **Posture booleans are tri-state.** Secure Boot off scores; Secure Boot never
  reported does not. A machine that boots without UEFI tells you nothing, and a
  list of findings should not be padded with hosts that were never asked.
- It is a *prioritisation* aid computed from observed data — not a formal
  risk assessment.

## Points and caps

Every factor with its default points. "Each" means the points are added once per
occurrence, up to the cap, which is the most the factor can add to one host. The
caps are fixed. The points are the weights you can change under **Settings →
Alert parameters → Risk score weights**, and the table shows the defaults.

| Factor | Key | Points | Counted | Cap |
| --- | --- | --- | --- | --- |
| Offline | `offline` | 25 | once | — |
| Critical CVEs | `cve_critical` | 8 | each | 30 |
| High CVEs | `cve_high` | 3 | each | 15 |
| Known exploited CVEs | `cve_kev` | 12 | each, on top of its severity | 36 |
| Pending updates | `pending_updates` | 1 | each | 15 |
| Security updates waiting | `security_updates` | 3 | each, on top of the pending update | 18 |
| World-reachable services | `exposed_world` | 4 | each | 20 |
| Policy violations | `policy_violation` | 6 | each | 18 |
| Expired contracts | `expiry_expired` | 10 | each | 20 |
| Expiring soon | `expiry_soon` | 3 | each | — |
| Mount issues | `mount_issue` | 12 | each | 24 |
| Reboot required | `reboot_required` | 4 | once | — |
| No firewall | `firewall_off` | 14 | once, half when a firewall has no rules and accepts everything | — |
| Disk not encrypted | `encryption_off` | 12 | once | — |
| Weak SSH settings | `ssh_weak` | 10 | once, only with Security hardening on | — |
| Auto-updates off | `autoupdate_off` | 6 | once, only with Security hardening on | — |
| Degraded storage | `storage_degraded` | 12 | each pool or array | 24 |
| SMART failure | `smart_failure` | 12 | each disk | 24 |
| Outdated kernel | `kernel_outdated` | 6 | once | — |
| Failed services | `failed_units` | 3 | each | 15 |
| OS end of life | `os_eol` | 14 | once | — |
| OS end of life soon | `os_eol_soon` | 4 | once | — |
| SQL Server out of support | `sql_eol` | 12 | each release | 24 |
| Browser extensions that deserve a look | `ext_risky` | 2 | each | 6 |
| Services to restart | `restart_services` | 1 | each | 3 |
| Overheating | `overheating` | 10 | once, half when hot and full when critical | — |
| Config drift | `config_drift` | 3 | each file | 12 |
| Clock skew | `clock_skew` | 4 | once | — |
| Gateway down | `gateway_down` | 10 | once | — |
| Recent OOM kill | `oom_recent` | 6 | once | — |
| Malware found | `av_bad` | 12 | once, half when only real-time protection is off | — |
| Container image CVEs | `image_cves` | 4 | each critical, half for a high one | 16 |
| Container restart loop | `container_crashloop` | 4 | each container | 12 |
| Account with no password | `risky_accounts` | 12 | each account with no password or with a second UID 0 | 24 |
| Expired certificate file | `cert_file_expired` | 10 | each file | 20 |
| Stale backup | `backup_stale` | 8 | once | — |
| Exposed secrets | `secrets_exposed` | 10 | each credential | 20 |
| Patch SLA breached | `patch_sla_breach` | 5 | once | — |
| Secure Boot off | `secure_boot_off` | 6 | once | — |
| Canary not armed | `canary_not_armed` | 6 | once | — |
| Files quarantined | `files_quarantined` | 8 | each file | 24 |
| Failed timer | `timer_failed` | 3 | each | 12 |
| Custom check failing | `custom_check_failed` | 5 | each critical check, half for a warning | 20 |
| Under brute force | `brute_force` | 4 | each source | 12 |
| Known attacker | `known_attacker` | 8 | each source | 24 |
| macOS protection off | `mac_protection_off` | 6 | each | 12 |
| Windows protection off | `win_protection_off` | 5 | each | 15 |
| Detections | `detections` | 8 | each serious finding, twice for a critical one | 24 |

Related: the [weights](alert-parameters.md#risk-score-weights) and the
[level cutoffs](alert-parameters.md#risk-levels), the [Checks](checks.md) page whose verdicts several factors reuse, and the
[health score](health-score.md), which grades a host on what is open now.

← [Back to docs index](README.md)
