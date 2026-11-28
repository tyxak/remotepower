# RemotePower — security control mapping (SOC 2 / ISO 27001)

> **What this is:** a mapping of RemotePower's built-in capabilities to the common
> framework control areas auditors ask about — SOC 2 (Trust Services Criteria) and
> ISO/IEC 27001:2022 (Annex A). **What it is not:** a certification, an attestation,
> or a claim that deploying RemotePower makes *you* compliant. Compliance is a
> property of your whole organisation and operating procedures; RemotePower provides
> *technical controls and evidence* that support several criteria. Items marked
> **(operator)** depend on how you configure and run it.

**Where to find it:** the live checklist is on **Compliance → Compliance**, with the tabs
**Frameworks**, **Baseline and scans** and **Personal data**. The audit trail and the
**Security posture** card are on **Compliance → Audit**.

Many of these controls are **opt-in**. The guide for each feature, listed in the
[docs index](README.md), says how to turn it on.

## Access control & identity

| Capability | SOC 2 | ISO 27001:2022 |
|---|---|---|
| RBAC — admin/viewer/auditor/finance + custom roles scoped to groups/tags/sites | CC6.1, CC6.3 | A.5.15, A.8.2, A.8.3 |
| MFA — TOTP + WebAuthn/passkeys; per-role MFA **enforcement** | CC6.1 | A.5.17, A.8.5 |
| SSO — OIDC / SAML 2.0 / LDAP + SCIM 2.0 provisioning; group→role matrix; SSO-only mode | CC6.1, CC6.2, CC6.3 | A.5.16, A.5.18 |
| Password policy — length / classes / HaveIBeenPwned breach check / passwords remembered / maximum age **(operator)** | CC6.1 | A.5.17 |
| Joiner/mover/leaver — SCIM deprovision revokes access + live sessions at once | CC6.2, CC6.3 | A.5.16, A.5.18 |
| Session controls — concurrent-session caps, idle timeout, active-session revoke | CC6.1 | A.8.5 |
| Service accounts — API keys hashed at rest, per-key host **scope**, source-IP allowlist, rate limit, expiry | CC6.1 | A.5.16, A.8.2 |
| Privileged access — two-person break-glass credential reveal (audited) | CC6.1 | A.8.2, A.8.18 |
| Remote administrative access — the compliance report attests the resolved **sshd** posture of each host: a root **password**, password authentication or empty passwords fail. `PermitRootLogin prohibit-password` (root by key, and Debian's default) is a note on the pass rather than a failure, because a control that fires on every stock Debian host gets ignored. Mapped to PCI DSS 2.2.7, SOC 2 CC6.1b and Essential Eight E8-5b. A fleet in which no host reports sshd reads **N/A**, never Pass *(v7.0.0)* | CC6.1, CC6.6 | A.5.15, A.8.2, A.8.5 |
| Governance switches are step-up gated — changing four-eyes approval, MFA-required roles, the WORM sink, audit retention or forwarding, the IP allowlist (its entries, and switching it off), SSO-only, tenancy or a litigation hold, switching SCIM on or setting its token, and turning single sign-on or LDAP on or changing the provider or directory it trusts, all need the admin to re-verify their password or TOTP code, and are audit-logged by name. Restoring a configuration revision that changes one of them, or restoring a backup, asks the same *(v6.4.2, restores 7.5.0)* | CC6.1, CC8.1 | A.5.15, A.8.2, A.8.15 |

## Cryptography & data protection

| Capability | SOC 2 | ISO 27001:2022 |
|---|---|---|
| Encryption at rest — AES-256-GCM DR backups; opt-in config-secret encryption (`RP_CONFIG_KEY`) | CC6.7 | A.8.24 |
| Secrets sourcing — backup/config keys from env **or** an external command (Vault/KMS) | CC6.7 | A.8.24 |
| Credentials at rest — API keys, host tokens, enrolment tokens stored as SHA-256 hashes | CC6.1 | A.8.24 |
| Encryption in transit — TLS 1.2 floor; mutual-TLS agent authentication; CSP / HSTS | CC6.7 | A.8.20, A.8.24 |

## Logging, monitoring & evidence

| Capability | SOC 2 | ISO 27001:2022 |
|---|---|---|
| Audit log — hash-chained (tamper-evident); append-only **WORM** sink option | CC7.2, CC7.3 | A.8.15, A.5.28 |
| Config-change auditing — every settings save records the names of the changed keys, never their values | CC8.1 | A.8.32 |
| Centralised logging — webhook/SIEM forwarding, syslog ingest, structured JSON logs + correlation/trace IDs | CC7.2 | A.8.15, A.8.16 |
| Monitoring & alerting — fleet health, service/log/metric alerts, escalation tiers, SLO + error budgets | CC7.1, CC7.2 | A.8.16 |
| Signed evidence — compliance evidence pack + audit-archive export carry HMAC signatures; key rotation | CC7.3 | A.5.28 |
| Self-observability — control-plane uptime, slow-handler ring, client-error beacon | CC7.2 | A.8.16 |

## Vulnerability & configuration management

| Capability | SOC 2 | ISO 27001:2022 |
|---|---|---|
| Vulnerability management — CVE scanning with KEV/EPSS prioritisation; patch status + alerts | CC7.1 | A.8.8 |
| Secure configuration — drift detection + remediation; CIS/posture checks; **OpenSCAP/USG benchmark results scored as a control** *(v7.0.3)*; firewall/fail2ban visibility | CC7.1 | A.8.9 |
| Change management — staged/health-gated rollouts with rollback; audited command queue | CC8.1 | A.8.32 |
| Supply chain — fleet + control-plane SBOM (CycloneDX); SLSA build provenance on release images | CC7.1 | A.5.23, A.8.30 |

## Resilience & operations

| Capability | SOC 2 | ISO 27001:2022 |
|---|---|---|
| Backup & DR — encrypted controller backup, off-host mirroring to a directory or an S3 bucket, and **test-restore** verification of the local copy and of each off-host copy | A1.2 | A.8.13, A.5.30 |
| Availability — agent/agentless monitoring, maintenance mode/windows, webhook DLQ + replay | A1.1, A1.2 | A.5.30, A.8.16 |
| Boundary protection — SSRF guards on all outbound, per-IP/login rate limits, IP allowlist, CSP | CC6.6 | A.8.20, A.8.23 |
| Multi-tenant isolation — RBAC-scoped soft tenancy (group/tag/site); optional **hard multi-tenancy** (`tenancy_enforced`) with optional Postgres **row-level security** (`tenancy_rls`) **(operator)** | CC6.1 | A.5.15, A.8.2 |

## Data-subject rights (GDPR Art. 15 / 17)

RemotePower holds personal data about **people**, not only about hosts:
operator accounts and avatars, the Contacts directory (name / role / company /
email / phone / notes), ticket authors and assignees, ticket comment authors,
time-billing entries, and audit `actor` fields. (This is distinct from the
[PII scanner](pii-scan.md), which finds regulated data on the hosts you manage.)

**Where to find it:** **Compliance → Compliance → Personal data → Data subject requests**.
Enter the person's user name, display name or email in **Subject** and **Email**, and
choose **Run subject-access report**. The table lists each record with its store, a
reference, a detail and its **Disposition** (**Erasable** or **Retained**). **Erase what
can be erased** sits under the table. It is for administrators, needs the user name (a
report run with an email alone cannot be erased) and asks you to type the subject again.

| capability | SOC 2 | ISO 27001:2022 |
|---|---|---|
| subject-access report — enumerate every record naming a person (`GET /api/privacy/subject?who=&email=`); admin + auditor, itself audited | CC6.1 | A.5.34 |
| erasure — remove the account, avatar, sessions and contact record (`POST /api/privacy/erase`), reporting exactly what is retained. Admin only; you type the subject again to confirm, and it refuses to erase the account you are signed in as or the last admin | P4.2 | A.5.34, A.8.10 |
| deletion hygiene — deleting a user also unlinks the avatar and prunes their sessions | — | A.8.10 |

**What is erasable, and what is not.** The report and the erasure response both
say so explicitly rather than implying a clean sweep:

- **Erasable:** the user account, the avatar file, the session rows, and the
  Contacts record.
- **Retained —** hash-chained **audit-log** entries (rewriting one
  destroys the tamper-evidence that makes the log evidence at all; retention is
  the lawful position under Art. 17(3)(b)/(e)), plus **ticket authorship**,
  **comment authorship** and **time entries**, which are business and billing
  records.
- The **erasure itself is audit-logged and names the subject** — that entry is
  the evidence the request was honoured, and is what a DPO will ask for.
- **Backups taken before the erasure still contain the data.** Rotate or
  re-take them if your retention policy requires it.

RemotePower provides the technical means; deciding what your lawful basis and
retention periods are remains yours.

## Operator responsibilities (not provided by the software)

RemotePower supplies technical controls + evidence; **you** still own: the control
*environment* and policies (CC1), risk assessment (CC3), vendor/personnel management
(CC9 / A.5.19, A.6), physical security of your hosts (A.7), and the procedures that
turn these features into operating controls (reviewing the audit log, acting on
alerts, running restore drills, rotating keys). Enable the opt-in controls above,
forward the audit log + alerts to your SIEM, and retain the signed evidence exports
as your audit artifacts.

**Encryption at rest of the control-plane host itself** (A.8.24 / CC6.7) is yours
too. RemotePower encrypts the CMDB vault and, with `RP_CONFIG_KEY` set, the config
secrets, but host tokens, API-key hashes and DR backups live in `RP_DATA_DIR` on
whatever volume you gave it. The **Security posture** card on **Compliance → Audit**
grades that volume, so the gap is visible rather than assumed. Inside a container the
card cannot see the host's disk: it reads "cannot be determined" and the row stays
green, so check the Docker host yourself.

Three of those responsibilities are procedures rather than settings. Each has a page
that says which RemotePower surface answers which part of it, because "the operator
owns this" is not useful guidance on its own:

- **[access-review.md](access-review.md)** — the quarterly recertification
  (CC6.2/CC6.3, A.5.18): which field answers which question, and what the product
  will not decide for you.
- **[incident-response.md](incident-response.md)** — the RemotePower half of an IR
  plan (CC7.3/CC7.4, A.5.24–A.5.26), including the case where the control plane
  itself is the suspect.
- **[data-retention.md](data-retention.md)** — what each store keeps and for how
  long (A.5.33, A.8.10). Worth reading before you publish a retention period:
  most stores default to keeping everything forever.

> Framework control IDs are indicative and current as of the 2022 ISO revision +
> the SOC 2 2017 TSC; map to your auditor's current criteria.

## In-app Compliance page — verdicts you can back up

The **Compliance** page scores a live control checklist from data the fleet already
reports. It covers **PCI DSS v4.0, HIPAA, SOC 2, ACSC Essential Eight and
SMB1001:2026**: 66 controls built from 29 checks, so one check can back a control in
several frameworks (PCI DSS 16, HIPAA 9, SOC 2 14, Essential Eight 13, SMB1001:2026 14).

On the **Frameworks** tab, pick the frameworks with the checkboxes (SMB1001:2026 stays
unticked until you tick it) and choose **Refresh**. The report covers the hosts you can
see, and a host you mark as not monitored is left out of every host-based control. A
failing control names the hosts that fail it, links to the page where you fix it
(**Fix →**) and has a button that asks the AI assistant how to remediate it. The
windows that read "in the last 30 days" (SSH key changes, brute force, port changes,
privileged-group changes) use **Compliance lookback (days)**, 30 by default, under
**Settings → Alert parameters → Compliance & CIS**. You can switch the whole module off
under **Settings → Advanced → Optional modules**.

Three tabs hold the rest of the page:

- **Frameworks** — the checklist above.
- **Baseline and scans** — the **Configuration baseline (CIS-style)** card scores each
  host against pass/fail checks on state it already reports (patches, reboot, failed
  units, disk, CVEs, agent integrity), weighted by severity, with a daily trend, and you
  can switch a check off for the whole fleet. The **OpenSCAP scan (auditor-grade)** card
  scores a host against an OpenSCAP profile and lists the rules it fails: choose a
  profile and a group, tag, host id or all hosts, then **Run scan**. The host needs the
  OpenSCAP scanner and the SCAP Security Guide content for its OS, and the scan reports
  on the next check-in. The **Fleet anomaly scan** card sends a compact snapshot of the
  fleet to the AI assistant and ranks what looks odd; it costs one AI request.
- **Personal data** — the **Regulated data (PII)** card (shown once you turn the
  [PII scan](pii-scan.md) on) and **Data subject requests**, described above.

The checklist assesses these host facts:

- **Host firewall state** (PCI 1.2.1). It fails for a host with no active ruleset.
- **Anti-malware** from the AV posture the agents report, not from patch counts
  (PCI 5.2.1, HIPAA 164.308(a)(5)(ii)(B)).
- **Encryption at rest** on managed hosts: BitLocker, FileVault or LUKS (PCI 3.5.1,
  HIPAA 164.312(a)(2)(iv)).
- **Vendor-supported software** (PCI 6.3.3b and SOC 2 CC7.1b, since 8.0.2). It fails for a host whose operating system has reached its end of life and for a host that runs a SQL
  Server instance on a release that Microsoft no longer patches. SOC 2 CC7.1 is about monitoring your infrastructure and software, so its row reads the same software verdict as PCI.
- **Unsupported applications** (Essential Eight E8-2c, since 8.0.2). The *Patch applications* strategy asks for applications that the vendor no longer supports to be removed. The
  row checks that for SQL Server, the one application whose support RemotePower reads, and it fails for a host that runs a release Microsoft no longer patches. A pass says only that
  the SQL Server releases are supported: it says nothing about other applications. It reads **N/A** until a host reports a SQL Server instance. Operating systems have their own
  Essential Eight row (E8-6), and the end-of-life controls of HIPAA and SMB1001 are about operating systems only.
  A failing end-of-life control has a **Fix →** link to the [Security Advisory](security-advisory.md).
  So does a failing host firewall, sshd or anti-malware control (since 8.0.2): the Advisory lists a host with no active firewall, a root login or a password on sshd, an active
  malware detection and a scanner that is not watching. The disk encryption control has no link, because the Advisory lists a Linux disk without LUKS only when the Checks row
  for it is switched on, and this control reads the answer without that switch.

Four more collected sources are evidence *(v7.0.3)*:

| Source | Backs |
|---|---|
| OpenSCAP / USG benchmark results | Configuration baselines — PCI 2.2.1, SOC 2 CC7.1c, SMB1001 S-config |
| The privileged-command (sudo) trail | Logging of privileged actions — PCI 10.2.1.2, SOC 2 CC6.3, E8-5c |
| The regulated-data inventory | Data minimisation — PCI 3.2.1, SOC 2 C1.1, SMB1001 S-data |
| DMARC / SPF / DKIM posture | Anti-phishing — PCI 5.4.1, SMB1001 S-email |

**Account inventory** *(v7.5.0)*. The administrative-privilege control (Essential Eight
E8-5, SMB1001 S-access) fails for a host with a privileged-group change in the window, for
a host with a login account that has no password, and for a host with a UID 0 account
besides root. It names the host; the account names stay on the Checks page. A blank
password is read from `/etc/shadow`, so it needs the agent to run as root. On a host whose
agent does not, only the UID 0 test applies. The control is not a review of who holds
sudo.

**Patching** *(v7.5.0)*. The patch control (PCI DSS 6.3.3, SOC 2 CC7.1d, Essential Eight
E8-2, SMB1001 S-patch) fails for a host over the pending-update threshold, for a host that
**does not patch itself** and has **ten or more security updates** waiting (the count your
distribution flags as security fixes), and for a host in breach of **your own patch SLA**
(the **Patch SLA** card on **Patching → Patches → Catalog and SLA**). A host that patches
itself is not an offender for the updates that are about to apply, a few waiting is a
normal cycle, and a host that reports no security count (Windows, a package manager that
does not flag them) is not counted as zero. The reboot control (SOC 2 CC7.1e, E8-6b) lists
a host with a newer kernel installed and not running, which has no `/run/reboot-required`
to say so. The evidence names the hosts.

**Backups** *(v7.5.0)*. The backup control (SOC 2 A1.2, E8-8, HIPAA
164.308(a)(7)(ii)(A)) looks at freshness and at the checks the agent runs on a backup. It
fails for a backup whose integrity check or restore drill is failing, the same statuses
that raise the *Backup Integrity Check Failed* and *Restore Drill Failed* alerts. A check
that never ran is not a failure.

**Certificate files** *(v7.5.0)*. The TLS control looks at the endpoints the TLS monitor
probes and at the certificate files hosts report for their own services. It lists each
certificate file that has expired or expires inside the report's window (**Compliance TLS
expiring (days)**, 21 by default), as `host:path`, and a host that reported a file counts
as assessed. With neither a monitored endpoint nor a reporting host the control reads
**Not assessed**. The **Certificate file expiry** setting (**Settings → Security**) turns
the files out of the report together with the alert. The monitored endpoints belong to the
organisation that runs the installation: the report of a tenant's user, and of a role or key
limited to some hosts, leaves them out and judges the certificate files of its own hosts.

**Clock synchronisation** *(v7.5.0, PCI DSS 10.6.1)*. The Linux agent reports whether the
clock is synchronised and how far it is off, and since 8.0.2 the Windows agent reports
whether it is synchronised, with no offset. The control reads the same verdict as the
**Clock / NTP** check and the `clock_skew` alert, so the offset you set under **Settings →
Alert parameters** decides all three. A host that does not report its clock (the macOS agent
does not, and a Windows host whose time service does not answer) is not counted, and a fleet in
which no host reported reads **Not assessed**, not Pass.

**Multi-factor authentication.** The MFA control (PCI 8.4.2, HIPAA 164.312(d), E8-7,
SMB1001 S-mfa) passes when OpenID Connect sign-in is on or at least one account has TOTP
set up, and fails otherwise. It does not read passkeys or SAML.

Two of these are worth reading closely. The privileged-command control attests that sudo
and doas use is being **recorded**, which is what an audit-trail requirement asks for.
It is not a judgement about whether a given command was appropriate, and a host that ran
no sudo command is not a finding. And a domain you have added but never checked reads
**Not assessed**, not Pass: typing a domain into the DMARC page is not evidence about it.

The monitored domains follow the same rule as the monitored TLS endpoints. They belong to the
organisation that runs the installation, so the report of a tenant's user, and of a role or key
limited to some hosts, does not list them, and the DMARC control reads **Not assessed** there. The
listening-port control counts the hosts you can see that have a port baseline, not every host of
the installation.

Every control lands on one of four verdicts:

- **Pass** — observed state satisfies the control.
- **Fail** — observed state violates it, with the offending hosts as evidence.
- **Not assessed** (amber) — the control *is* assessable, but its capable
  source hasn't run yet: no host has reported package status, no CVE scan is on
  record, no TLS endpoint is monitored, no account baseline exists. This is a
  **monitoring blind spot** — shown, never a silent green, so a
  control does not read Pass just because its offenders list happens to be
  empty.
- **N/A** (grey) — RemotePower cannot assess this control at all (Essential Eight
  application control, macro policy and user hardening; SMB1001 training and IR
  plan), or the control has nothing to read yet: the firewall (PCI 1.2.1), sshd
  (PCI 2.2.7, SOC 2 CC6.1b, E8-5b) and unsupported-applications (E8-2c) controls read N/A until a host reports them.
  Disclosed rather than hidden — the report shows its own gaps instead of quietly
  dropping the row.

"Not assessed" (a gap you can close by turning on monitoring) is rendered
distinctly from "N/A" (mostly a gap RemotePower can't close) so you can act on the
right one.

The framework **score is `pass / (pass + fail)`** and ignores both Not-assessed
and N/A, so "we haven't measured it" can never inflate the number. This is an
audit-prep aid, not a formal attestation — but a green you see is a green the tool
can defend.
