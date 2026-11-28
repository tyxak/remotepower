"""Control-mapped compliance reporting.

v3.4.0 (PCI / HIPAA / SOC 2); v6.3.1 adds Essential Eight + SMB1001:2026 and a
strict CAPABLE-SOURCE rule. This is an *evidence-from-observed-
state* checklist, not a formal attestation engine: every control maps to data
RemotePower already collects (patch status, CVEs, TLS expiry, firewall posture,
login/SSH audit, backup freshness, MFA, audit logging). Each control resolves
to one of:

    pass  — observed state satisfies the control
    fail  — observed state violates it (with the offending evidence)
    na            — RemotePower STRUCTURALLY cannot assess this control (no
                    signal for it at all — e.g. application control, Office
                    macro policy, security-awareness training).
    not_assessed  — the control IS assessable, but its capable source has not
                    run/reported yet (a monitoring blind spot — e.g. no package
                    scan on record, no TLS endpoint monitored). The UI shows
                    this distinctly from na so an operator can tell "doesn't
                    apply" from "I'm not monitoring this".
    (both na and not_assessed are excluded from the score — never a pass.)

**The capable-source rule (v6.3.1, after the Assay "silence isn't clearance"
discipline):** a control must not infer PASS from an empty offenders list when
the underlying telemetry was never collected — that manufactures false
assurance, the worst outcome for an audit surface. So each absence→PASS control
is gated on a coverage fact (how many monitored hosts actually reported the
signal); coverage 0 on a non-empty fleet → NA, not PASS. The score is
`pass / (pass + fail)` and ignores NA, so "not assessed" can never inflate it.

The caller assembles a `facts` dict from the fleet and passes it in; the logic
here is pure so it unit-tests without a server. The mapping is a pragmatic
operator aid for audit prep — it does not make a system "compliant".
"""

from textfmt import agree, plural

PASS, FAIL, NA = 'pass', 'fail', 'na'
# v6.3.1: a THIRD verdict distinct from structural N/A — a control whose
# capable source (the telemetry that WOULD assess it) has not run/reported.
# NA = 'RemotePower structurally cannot assess this' (app control, macros,
# training); NOT_ASSESSED = 'assessable, but we have no data yet' (a blind
# spot). Both are excluded from the score; the UI shows them differently so
# an operator can tell 'doesn't apply' from 'I'm not monitoring this'.
NOT_ASSESSED = 'not_assessed'

FRAMEWORKS = ('pci', 'hipaa', 'soc2', 'e8', 'smb1001')
FRAMEWORK_LABELS = {
    'pci':     'PCI DSS v4.0',
    'hipaa':   'HIPAA Security Rule',
    'soc2':    'SOC 2 (Common Criteria)',
    'e8':      'ACSC Essential Eight',
    'smb1001': 'SMB1001:2026',
}


def _no_coverage(facts, coverage_key):
    """True when the capable source for a control has produced NO data across a
    non-empty fleet — the signal to return NA instead of a false PASS."""
    return facts.get('devices', 0) > 0 and facts.get(coverage_key, 0) == 0


# 7.5.0: security updates waiting on a host that does not patch itself, from which the patch control fails. A few waiting is a
# normal cycle (the number of updates a distribution ships in a week or two); ten or more with nobody installing them is not. The
# total-count threshold (Settings -> Alert parameters) still applies on top.
SECURITY_PENDING_FAIL = 10


def _patch_control(facts):
    """Applicable security patches are installed (PCI DSS 6.3.3, SOC 2 CC7.1d, Essential Eight E8-2, SMB1001 S-patch).

    Fails for a host over the pending-update threshold, for a host that does not patch itself and has SECURITY_PENDING_FAIL or
    more security updates waiting, and for a host in breach of the operator's own patch SLA. A host that patches itself is not an
    offender for the updates that are about to apply."""
    bad = facts.get('pending_patches_devices') or []
    sec = facts.get('security_pending_bad') or []
    sla = facts.get('patch_sla_breach') or []
    if bad or sec or sla:
        parts = []
        if bad:
            parts.append(f"{plural(len(bad), 'host', 'hosts')} over the patch threshold: " + ", ".join(bad[:10]) + ("…" if len(bad) > 10 else ""))
        if sec:
            parts.append(f"{plural(len(sec), 'host', 'hosts')} with security updates waiting and no automatic updates: "
                         + ", ".join(sec[:10]) + ("…" if len(sec) > 10 else ""))
        if sla:
            parts.append(f"{plural(len(sla), 'host', 'hosts')} past the patch SLA: " + ", ".join(sla[:10]) + ("…" if len(sla) > 10 else ""))
        return FAIL, ". ".join(parts)
    if _no_coverage(facts, 'patch_data_devices'):
        return NOT_ASSESSED, ("No host has reported package/update status yet — patch "
                    "posture is not assessed (run a package scan).")
    note = ""
    waiting = int(facts.get('security_pending_hosts') or 0)
    if waiting:
        note = (f" {plural(waiting, 'host has', 'hosts have')} security updates waiting, within a normal cycle (fewer than "
                f"{SECURITY_PENDING_FAIL}, or patching themselves).")
    return PASS, "No host exceeds its pending-patch threshold." + note


def _cve_control(facts):
    """Known vulnerabilities are identified and ranked. 7.5.0: the CVEs in the images of running containers count as well. Either
    source assesses the control, and with neither it reads Not assessed."""
    n = facts.get('cve_critical_high', 0)
    img = facts.get('image_cve_critical_high', 0)
    if n or img:
        parts = []
        if n:
            parts.append(plural(n, 'critical/high CVE finding', 'critical/high CVE findings'))
        if img:
            parts.append(plural(img, 'critical/high CVE', 'critical/high CVEs') + " in container images")
        return FAIL, " and ".join(parts) + " outstanding across the fleet."
    host_scans = not _no_coverage(facts, 'cve_scanned_devices')
    if not host_scans and _no_coverage(facts, 'image_scanned_devices'):
        return NOT_ASSESSED, ("No host has a CVE scan on record yet — vulnerability "
                    "posture is not assessed.")
    if not host_scans:
        return PASS, ("No outstanding critical or high CVEs in the container images that were scanned. No host has a CVE "
                      "scan on record yet.")
    return PASS, "No outstanding critical or high CVEs."


def _eol_control(facts):
    """v3.4.1 — hosts running an end-of-life OS no longer get security patches."""
    bad = facts.get('eol_os') or []
    if bad:
        return FAIL, f"{plural(len(bad), 'host', 'hosts')} on an end-of-life OS: " + \
               ", ".join(bad[:10]) + ("…" if len(bad) > 10 else "")
    if _no_coverage(facts, 'os_known_devices'):
        return NOT_ASSESSED, "No host has reported its OS version yet — EOL status is not assessed."
    return PASS, "No hosts are running an end-of-life OS version."


def _sql_eol_text(facts):
    """The evidence line for SQL Server instances on a release that Microsoft no longer patches (`eol_sql`, a host with the release), or '' when there is none."""
    sql = facts.get('eol_sql') or []
    if not sql:
        return ''
    return f"{plural(len(sql), 'host', 'hosts')} with SQL Server on a release that is no longer patched: " + ", ".join(sql[:10]) + ("…" if len(sql) > 10 else "")


def _eol_software_control(facts):
    """PCI DSS 6.3.3b, "vendor-supported software", and SOC 2 CC7.1b (monitoring infrastructure and software for what the standard rules out): the operating systems of
    `_eol_control` and, since 8.0.2, the SQL Server instances on a release that Microsoft no longer patches. The end-of-life controls of HIPAA, Essential Eight (operating systems)
    and SMB1001 are about operating systems, and keep reading the operating systems alone."""
    status, text = _eol_control(facts)
    part = _sql_eol_text(facts)
    if not part:
        return status, text
    return FAIL, (text + "; " + part) if status == FAIL else part


def _eol_applications_control(facts):
    """Essential Eight, "Patch applications": applications that the vendor no longer supports are removed (the maturity model's ISM-0304 for applications in general, ISM-1704 for
    browsers, office suites, e-mail clients, PDF software and security products, ISM-1905 for online services). RemotePower reads the vendor support of one application, SQL Server:
    `eol_sql` is a host with the release, `sql_hosts` the hosts that run an instance. A pass says the SQL Server releases are supported and nothing about other applications, and a
    fleet with no SQL Server has nothing to read, so the control is N/A there (the same verdict as the firewall and sshd controls before a host reports)."""
    part = _sql_eol_text(facts)
    if part:
        return FAIL, part
    n = int(facts.get('sql_hosts') or 0)
    if n:
        return PASS, (f"{plural(n, 'host runs', 'hosts run')} SQL Server, and every release still gets security updates. "
                      "The vendor support of other applications is not assessed.")
    return NA, ("No host reports SQL Server, the one application whose vendor support RemotePower reads, so there is nothing to assess here. "
                "The vendor support of other applications is not assessed.")


def _tls_control(facts):
    """Certificates are valid: the endpoints the TLS monitor probes and, since 7.5.0, the certificate files hosts report for their
    own services (`host:path`, marked when already expired). Either source assesses the control; with neither it is Not assessed."""
    exp = facts.get('tls_expiring') or []
    if exp:
        return FAIL, f"{plural(len(exp), 'certificate', 'certificates')} expiring soon: " + ", ".join(exp[:10])
    monitored = facts.get('tls_monitored', 0) > 0
    files = facts.get('tls_file_hosts', 0) > 0
    if not monitored and not files:
        return NOT_ASSESSED, "No TLS endpoints are being monitored and no host reports a certificate file."
    if monitored and files:
        return PASS, "All monitored certificates and the certificate files that hosts report are within their validity window."
    if files:
        return PASS, "The certificate files that hosts report are within their validity window."
    return PASS, "All monitored certificates are within their validity window."


def _backup_control(facts):
    """Backups exist, are fresh, and can be restored from (SOC 2 A1.2, E8-8, HIPAA 164.308(a)(7)(ii)(A)).

    7.5.0: freshness AND the two checks the agent runs on a backup (the integrity check and the restore drill). A backup that is a
    day old and cannot be restored is the failure this control exists for, and it used to pass. A check that was never run is not
    a failure here: Not assessed is for a fleet with no monitors, and a monitor with no check configured is judged on freshness."""
    bad = facts.get('failed_backups') or []
    chk = facts.get('failed_backup_checks') or []
    if bad or chk:
        parts = []
        if bad:
            parts.append(f"{plural(len(bad), 'stale/missing backup', 'stale/missing backups')}: " + ", ".join(bad[:10]))
        if chk:
            parts.append(f"{plural(len(chk), 'backup check that is failing', 'backup checks that are failing')}: " + "; ".join(chk[:10]))
        return FAIL, ". ".join(parts)
    if facts.get('backup_monitors', 0) == 0:
        return NOT_ASSESSED, "No backup monitors are configured."
    return PASS, ("All configured backups are within their freshness window, and none fails its integrity check or its restore "
                  "drill.")


def _mfa_control(facts):
    if facts.get('mfa_enabled'):
        return PASS, "Multi-factor (TOTP/OIDC) is enabled for console access."
    return FAIL, "No operator MFA (TOTP or OIDC) is enabled on the console."


def _audit_control(facts):
    if facts.get('audit_log_enabled', True):
        return PASS, "Administrative actions are recorded in the audit log."
    return FAIL, "Audit logging is disabled."


def _exposure_detection_control(facts):
    """SOC 2 CC7.1 — "detect configuration changes / new exposure".

    RemotePower satisfies this: it baselines each host's listening
    ports and records changes. A change is NOT a control failure (a new port is
    usually a legitimate service) — "new since baseline" ≠ "unauthorized". So
    this PASSES because the detection capability is in place, and surfaces the
    recent count as context for review rather than a red FAIL.
    """
    n = len(facts.get('new_ports') or [])
    if not facts.get('ports_monitored'):
        return NOT_ASSESSED, "No listening-port data collected yet."
    note = (f" {plural(n, 'port change', 'port changes')} recorded in the last 30 days — review them in "
            f"Audit → Listening Ports.") if n else " No changes in the last 30 days."
    return PASS, "Listening-port change detection is active." + note


def _traffic_restrict_control(facts):
    """PCI 1.2.1 — "restrict inbound/outbound traffic".

    v6.4.2 (audit): the agent has reported per-host firewall state
    (nftables/iptables/ufw active-ruleset) since v3.12.0, so the old blanket
    "cannot assess" was a stale premise — it claimed a blind spot the product
    doesn't have. This now attests the HOST-firewall layer honestly: FAIL when a
    reporting host has no active ruleset, PASS when every reporting host does,
    and NA only when no host has reported firewall state. Upstream /
    network firewalls remain out of scope and are called out in the message."""
    off = facts.get('firewall_off') or []
    if off:
        return FAIL, (f"{plural(len(off), 'host', 'hosts')} with no active host firewall: "
                      + ", ".join(str(h) for h in off[:10])
                      + ". Enable nftables/ufw with a default-deny inbound policy.")
    if facts.get('firewall_data_devices'):
        return PASS, ("Every host that reported firewall state has an active "
                      "ruleset. Upstream/network firewall restrictions are out of "
                      "scope — verify those separately.")
    return NA, ("No host has reported firewall state yet — verify restrictions "
                "at the firewall.")


def _remote_access_control(facts):
    """Secure remote administrative access, evidenced by resolved sshd posture.

    v7.0.0. The agent has reported permit-root-login, password-authentication
    and permit-empty-passwords since v6.4.1, and the Security Advisory has read
    them since; no compliance control did, so an estate could pass every
    framework here with sshd accepting root logins on a password.

    Present-and-bad only. A host that never reported sshd state is not a host
    that reported bad news — collapsing those is how the encryption-at-rest
    control put every Linux host into a findings list it did not belong in.
    Windows and macOS hosts simply do not report this, so NA is the honest
    answer on a fleet without Linux rather than a failure.
    """
    weak = facts.get('ssh_weak') or []
    if weak:
        return FAIL, (f"{plural(len(weak), 'host', 'hosts')} with weak sshd configuration: "
                      + "; ".join(str(h) for h in weak[:10])
                      + ". Set PermitRootLogin no, PasswordAuthentication no "
                        "(keys only) and PermitEmptyPasswords no.")
    if facts.get('ssh_data_devices'):
        keyonly = facts.get('ssh_keyonly_root') or []
        note = ''
        if keyonly:
            # Reported, not failed. `prohibit-password` is Debian's default and
            # permits root by key only; treating it as a failure would fail
            # almost every stock Debian host, and a control that fires on every
            # healthy machine gets ignored. Auditors who require no direct root
            # login at all will want to see the list, so it is shown.
            note = (f" {plural(len(keyonly), 'host', 'hosts')} permit root login by KEY "
                    f"(PermitRootLogin prohibit-password, the Debian default): "
                    + ", ".join(str(h) for h in keyonly[:10])
                    + ". That is not a failure here; tighten to `no` if your "
                      "policy forbids direct root access entirely.")
        gw = int(facts.get('sshgw_hosts') or 0)
        gw_note = (f" {plural(gw, 'host', 'hosts')} {agree(gw, 'is', 'are')} reachable through the RemotePower SSH "
                   "gateway, which accepts registered keys only, checks role, "
                   "scope and tenant on every connection and records each "
                   "session." if gw else '')
        return PASS, ("No host that reported sshd configuration accepts a root "
                      "password, password authentication or empty passwords."
                      + note + gw_note +
                      " Remote access by other means (VPN, RDP, console) is out "
                      "of scope — verify those separately.")
    return NA, ("No host has reported sshd configuration yet — verify remote "
                "administrative access controls directly.")


def _av_control(facts):
    """Anti-malware / protection from malicious software. Evidenced by the AV
    posture the agent reports (clamav/rkhunter/Defender) — infection or
    real-time-protection-off is a finding. NA when no host reports AV state
    (the absence→PASS discipline: an empty offenders list on a fleet with no AV
    telemetry is not clearance)."""
    bad = facts.get('av_bad') or []
    if bad:
        return FAIL, (f"{plural(len(bad), 'host', 'hosts')} with malware detected or real-time "
                      "protection off: " + ", ".join(str(h) for h in bad[:10]))
    if facts.get('av_data_devices'):
        return PASS, "Every host reporting AV state is clean with real-time protection on."
    return NOT_ASSESSED, ("No host has reported anti-malware state yet — deploy or "
                          "enable an AV agent (clamav/rkhunter/Defender).")


def _encryption_at_rest_control(facts):
    """Encryption of data at rest — BitLocker (Windows OS volume) / FileVault
    (macOS) / dm-crypt+LUKS (Linux, v6.4.3). Present-and-off is a finding; NA
    when no host reports encryption state at all.

    Until v6.4.3 Linux was not collected, so an all-Linux fleet — the common
    RemotePower deployment — read NOT ASSESSED here permanently and the control
    could not be satisfied by any amount of actual encryption. The Linux agent
    reads the dm-crypt mapping target from sysfs and reports {} rather than
    encrypted:False when device-mapper is not visible, so "we cannot see" still
    stays NA instead of becoming a false FAIL."""
    off = facts.get('encryption_off') or []
    if off:
        return FAIL, (f"{plural(len(off), 'host', 'hosts')} with disk encryption off: "
                      + ", ".join(str(h) for h in off[:10]))
    if facts.get('encryption_data_devices'):
        return PASS, "Every host reporting encryption state has its disk encrypted."
    return NOT_ASSESSED, ("No host has reported disk-encryption state yet "
                          "(BitLocker / FileVault / LUKS).")


def _time_sync_control(facts):
    """System clocks are synchronised (PCI DSS 4.0 requirement 10.6.1).

    v7.5.0. The Linux agent has reported whether the clock is synchronised, and by
    how much it is off, since v4.1.0. The server turns that into one verdict per
    host with the operator's own offset limit (Settings -> Alert parameters), and
    the Checks row, the clock_skew alert and the risk score read it. No control
    did, so a fleet of drifting clocks passed the one requirement that is about
    clocks, and the log lines an auditor correlates were the ones it could not.

    This reads the stored verdict instead of deciding again, so the report cannot
    disagree with the Checks page. Present-and-bad only: a host that never
    reported its clock is not a finding (macOS does not report it, a Windows host
    whose time service does not answer sends nothing, and neither does a Linux host
    with neither timedatectl nor chrony), and a fleet in which nobody reported reads
    Not assessed, never Pass."""
    off = facts.get('clock_off') or []
    if off:
        return FAIL, (f"{plural(len(off), 'host', 'hosts')} with an unsynchronised or drifting clock: "
                      + ", ".join(str(h) for h in off[:10])
                      + ". Enable chrony or systemd-timesyncd and check its time sources.")
    if facts.get('clock_data_devices'):
        return PASS, ("Every host that reported its clock is synchronised within the "
                      "allowed offset. Hosts that do not report a clock (macOS, or a Windows host "
                      "whose time service does not answer) are not covered — verify their "
                      "time source separately.")
    return NOT_ASSESSED, ("No host has reported its clock yet (timedatectl or chrony "
                          "on a Linux host, the Windows Time service on a Windows host).")


def _access_review_control(facts):
    changes = facts.get('ssh_key_changes') or []
    if changes:
        return FAIL, f"{plural(len(changes), 'host', 'hosts')} with SSH authorized-key changes in the last 30 days: " + \
               ", ".join(str(h) for h in changes[:10])
    return PASS, "No SSH authorized-key changes in the last 30 days."


def _intrusion_control(facts):
    bf = facts.get('brute_force') or []
    det = facts.get('detections') or []
    # 8.0.0: behaviour a Detections rule found is evidence of an intrusion too: a shell on the Internet, a takeover, an address Threat Intel marks as bad
    seen = (f" Behaviour detections raised on {plural(len(det), 'host', 'hosts')}: " + ", ".join(str(h) for h in det[:10]) + ".") if det else ""
    if bf:
        # v7.1.0: say whether anything RESPONDED. "Attacked" and "attacked by a
        # known-abusive address that is still getting through" are different
        # findings for an auditor, and IP intel knows which one this is.
        kb = facts.get('known_bad_unblocked') or []
        blocks = int(facts.get('ip_blocks_active') or 0)
        resp = ''
        if kb:
            resp += (f" Known-abusive sources are still not blocked on {plural(len(kb), 'host', 'hosts')}: " + ", ".join(str(h) for h in kb[:10]) + ".")
        if blocks:
            resp += f" {plural(blocks, 'source address', 'source addresses')} {agree(blocks, 'is', 'are')} currently blocked."
        return FAIL, (f"Brute-force attempts detected on {plural(len(bf), 'host', 'hosts')} in the last 30 days: "
                      + ", ".join(str(h) for h in bf[:10]) + "." + resp + seen)
    if det:
        return FAIL, f"Behaviour detections raised on {plural(len(det), 'host', 'hosts')} in the last 30 days: " + ", ".join(str(h) for h in det[:10]) + "."
    return PASS, "No brute-force login activity in the last 30 days."


def _vault_control(facts):
    if facts.get('encrypted_vault', True):
        return PASS, "Stored host secrets are held in the encrypted vault."
    return NA, "No credential vault in use."


def _reboot_control(facts):
    rb = facts.get('reboot_required') or []
    if rb:
        # 7.5.0: includes a host with a newer kernel installed and not running, which has no /run/reboot-required to say so
        return FAIL, f"{plural(len(rb), 'host', 'hosts')} pending a reboot to apply updates: " + \
               ", ".join(rb[:10])
    if _no_coverage(facts, 'sysinfo_devices'):
        return NOT_ASSESSED, "No host has reported system status yet — reboot state is not assessed."
    return PASS, "No host is pending a security reboot."


# ── v6.3.1: controls with no RemotePower signal — HONESTLY 'not assessed'.
# Essential Eight / SMB1001 cover process + endpoint controls RemotePower does
# not observe (application allow-listing, Office macro policy, security-
# awareness training, a written IR plan). Reporting these as NA — rather than
# omitting them or faking a pass — is the whole point of the capable-source
# discipline: the report shows the FULL control set and says exactly which
# parts it cannot back up.
def _app_control_control(facts):
    return NA, ("RemotePower does not assess application allow-listing / "
                "execution control — verify with your EDR or AppLocker/WDAC.")


def _macro_control(facts):
    return NA, ("RemotePower does not assess Microsoft Office macro policy — "
                "verify via Group Policy / Intune.")


def _user_hardening_control(facts):
    return NA, ("RemotePower does not assess browser/application hardening "
                "(Flash/ads/Java/PDF) — verify via your endpoint baseline.")


def _admin_privilege_control(facts):
    """Restrict administrative privileges. RemotePower has a privileged-group
    tripwire (sudo/wheel/Administrators changes) but not a full standing-
    privilege inventory, so it reports recent CHANGES as evidence and is
    otherwise NA — it cannot attest the standing state."""
    changes = facts.get('privileged_group_changes') or []
    # 7.5.0: the standing inventory's two worst lines, from the account list the agent keeps (host names only).
    blank = facts.get('accounts_blank') or []
    uid0 = facts.get('accounts_uid0') or []
    if changes or blank or uid0:
        parts = []
        if changes:
            parts.append(f"{plural(len(changes), 'host', 'hosts')} with privileged-group changes in "
                         f"the window: " + ", ".join(str(h) for h in changes[:10]))
        if blank:
            parts.append(f"{plural(len(blank), 'host', 'hosts')} with a login account that has no password: " + ", ".join(blank[:10]))
        if uid0:
            parts.append(f"{plural(len(uid0), 'host', 'hosts')} with a UID 0 account besides root: " + ", ".join(uid0[:10]))
        return FAIL, ". ".join(parts)
    if not facts.get('privileged_group_monitored') and not facts.get('accounts_data_devices'):
        return NOT_ASSESSED, ("Privileged-group change detection has no baseline yet — "
                    "standing administrative privilege is not assessed.")
    if facts.get('accounts_data_devices'):
        return PASS, (f"No privileged-group changes in the window, and none of the "
                      f"{plural(int(facts['accounts_data_devices']), 'host', 'hosts')} that reported their accounts has a login account "
                      "with no password or a UID 0 account besides root. This is not a review of who holds sudo.")
    return PASS, ("No privileged-group (sudo/wheel/Administrators) changes "
                  "detected in the window. Note: this attests change-detection, "
                  "not the standing privilege inventory.")


# ── v7.0.3: four sources the product has collected for releases and no
# control read. Each follows the capable-source rule above — an empty offender
# list on a fleet that never ran the scan is NOT_ASSESSED, never PASS.
def _benchmark_control(facts):
    """OpenSCAP / USG benchmark results. The evidence for a secure-configuration
    control is the benchmark itself, and RemotePower has been running it and
    storing the failing rules since v3.4.2."""
    bad = facts.get('scap_failing') or []
    if bad:
        return FAIL, (f"{plural(len(bad), 'host', 'hosts')} failing benchmark rules: "
                      + ", ".join(bad[:10]) + ("…" if len(bad) > 10 else ""))
    if _no_coverage(facts, 'scap_scanned_devices'):
        return NOT_ASSESSED, ("No host has an OpenSCAP/USG benchmark scan on record — "
                              "configuration hardening is not assessed.")
    return PASS, "Every scanned host passes its configured benchmark profile."


def _privileged_command_control(facts):
    """Privileged-command accountability. Note what this control does and does
    not say: it attests that sudo/doas commands are being RECORDED, which is
    what an audit-trail requirement asks for. It is not a judgement about
    whether the commands were appropriate, and a host with no sudo events is
    not a finding — nobody may have run one."""
    if facts.get('sudo_trail_devices', 0) > 0:
        return PASS, (f"{plural(facts['sudo_trail_devices'], 'host', 'hosts')} {agree(facts['sudo_trail_devices'], 'is', 'are')} reporting a "
                      "privileged-command (sudo) audit trail.")
    if facts.get('devices', 0) > 0:
        return NOT_ASSESSED, ("No host has reported a privileged-command trail — "
                              "sudo/doas accountability is not assessed.")
    return NOT_ASSESSED, "No hosts are enrolled."


def _regulated_data_control(facts):
    """Regulated-data inventory. Knowing WHERE card numbers, national IDs and
    bank details sit in the filesystem is the precondition for minimising them,
    and the scanner records counts and paths only — never a matched value."""
    hosts = facts.get('pii_hosts') or []
    if hosts:
        return FAIL, (f"{plural(len(hosts), 'host', 'hosts')} {agree(len(hosts), 'holds', 'hold')} regulated data in files: "
                      + ", ".join(hosts[:10]) + ("…" if len(hosts) > 10 else ""))
    if _no_coverage(facts, 'pii_scanned_devices'):
        return NOT_ASSESSED, ("No host has a regulated-data scan on record — "
                              "where sensitive data is stored is not assessed.")
    return PASS, "No regulated data found in scanned files."


def _email_auth_control(facts):
    """DMARC/SPF/DKIM posture. A domain without an enforcing DMARC policy can be
    spoofed by anyone, which is the mechanism behind most phishing that reaches
    a mailbox at all."""
    bad = facts.get('dmarc_failing') or []
    weak = facts.get('dmarc_weak') or []
    if bad:
        return FAIL, (f"{plural(len(bad), 'domain', 'domains')} not enforcing DMARC (spoofable): "
                      + ", ".join(bad[:10]) + ("…" if len(bad) > 10 else ""))
    if facts.get('dmarc_domains', 0) == 0:
        return NOT_ASSESSED, "No email domains are being monitored for DMARC/SPF/DKIM."
    if facts.get('dmarc_checked', 0) == 0:
        return NOT_ASSESSED, ("Email domains are configured but none has been checked yet — "
                              "email authentication is not assessed.")
    if weak:
        return FAIL, (f"{plural(len(weak), 'domain', 'domains')} enforce DMARC with gaps: "
                      + ", ".join(weak[:10]))
    return PASS, "All monitored domains enforce DMARC with SPF and DKIM aligned."


def _training_control(facts):
    return NA, ("Security-awareness training is a process control RemotePower "
                "does not track — record it in your ISMS.")


def _ir_plan_control(facts):
    return NA, ("A written incident-response plan is a process control "
                "RemotePower does not track — RemotePower provides the alerting "
                "and triage tooling an IR plan would reference.")


# Each control: (framework, id, title, check_fn, remediation).
# A single check can map into several frameworks; we list it per-framework so
# the report reads naturally under each standard's section.
_CONTROLS = [
    # PCI DSS
    ('pci', '6.3.3',  'Install applicable security patches',        _patch_control,
     'Apply pending updates on the listed hosts.'),
    ('pci', '6.3.1',  'Identify and rank known vulnerabilities',    _cve_control,
     'Remediate outstanding critical/high CVEs.'),
    ('pci', '6.3.3b', 'Run vendor-supported (non-EOL) software',    _eol_software_control,
     'Upgrade or replace hosts on end-of-life OS versions and SQL Server instances on releases that are no longer patched.'),
    ('pci', '4.2.1',  'Strong cryptography for transmission (TLS)', _tls_control,
     'Renew expiring certificates.'),
    ('pci', '1.2.1',  'Restrict inbound/outbound traffic',          _traffic_restrict_control,
     'Enable a default-deny host firewall on the listed hosts; verify network '
     'firewall restrictions directly.'),
    ('pci', '3.5.1',  'Render stored data unreadable (encryption at rest)', _encryption_at_rest_control,
     'Enable BitLocker / FileVault / LUKS on the listed hosts.'),
    ('pci', '5.2.1',  'Deploy and maintain anti-malware',           _av_control,
     'Deploy or re-enable anti-malware on the listed hosts.'),
    ('pci', '8.4.2',  'Multi-factor authentication for access',     _mfa_control,
     'Enable TOTP or OIDC for all console operators.'),
    ('pci', '10.2.1', 'Audit logs for all administrative actions',  _audit_control,
     'Enable audit logging.'),
    ('pci', '11.5.1', 'Detect and respond to intrusions',           _intrusion_control,
     'Review brute-force sources; block at the firewall.'),
    # v7.0.0: PCI 2.2.7 — harden non-console administrative access.
    # Evidenced by resolved sshd posture, which the product has collected
    # since v6.4.1 and no control read.
    ('pci', '2.2.7',  'Harden non-console administrative access',   _remote_access_control,
     'Deny root login, password authentication and empty passwords in sshd.'),
    # v7.0.3: configuration standards (2.2.1) are what the benchmark scan IS
    # evidence for; 3.2.1 asks where account data is stored, which is the
    # regulated-data inventory; 5.4.1 is the anti-phishing mechanism control,
    # and an unenforced DMARC policy is the hole phishing comes through.
    ('pci', '2.2.1',  'Configuration standards applied to system components', _benchmark_control,
     'Remediate the failing benchmark rules, or adjust the profile to your standard.'),
    ('pci', '3.2.1',  'Storage of account data is kept to a minimum', _regulated_data_control,
     'Review the listed files and remove or relocate regulated data.'),
    ('pci', '5.4.1',  'Mechanisms to detect and protect against phishing', _email_auth_control,
     'Publish an enforcing DMARC policy (p=quarantine or p=reject) with SPF and DKIM.'),
    ('pci', '10.2.1.2', 'Log all actions taken by privileged users', _privileged_command_control,
     'Enable the privileged-command trail on the agent so sudo/doas use is recorded.'),
    # v7.5.0: the clock is what makes the audit trail correlate across hosts.
    ('pci', '10.6.1', 'System clocks and time are synchronized',   _time_sync_control,
     'Enable chrony or systemd-timesyncd on the listed hosts and check the time sources.'),

    # HIPAA Security Rule
    # v6.4.2 (audit): "Protection from malicious software" is now evidenced by
    # actual AV posture, not pending-patch counts (the old mismapping). Patch /
    # vulnerability posture stays represented by the risk-analysis (CVE) control
    # below and PCI 6.3.3.
    ('hipaa', '164.308(a)(5)(ii)(B)', 'Protection from malicious software', _av_control,
     'Deploy or re-enable anti-malware on the listed hosts.'),
    ('hipaa', '164.312(a)(2)(iv)', 'Encryption and decryption (data at rest)', _encryption_at_rest_control,
     'Enable BitLocker / FileVault / LUKS on the listed hosts.'),
    ('hipaa', '164.308(a)(1)(ii)(A)', 'Risk analysis (known vulnerabilities)', _cve_control,
     'Remediate outstanding critical/high CVEs.'),
    ('hipaa', '164.308(a)(5)(ii)(B)-eol', 'Supported (non-EOL) operating systems', _eol_control,
     'Upgrade or replace hosts on end-of-life OS versions.'),
    ('hipaa', '164.312(e)(1)',        'Transmission security (encryption)',    _tls_control,
     'Renew expiring certificates.'),
    ('hipaa', '164.308(a)(7)(ii)(A)', 'Data backup plan',                      _backup_control,
     'Restore backup freshness on the listed targets.'),
    ('hipaa', '164.312(d)',           'Person/entity authentication (MFA)',    _mfa_control,
     'Enable operator MFA.'),
    ('hipaa', '164.312(b)',           'Audit controls',                        _audit_control,
     'Enable audit logging.'),
    ('hipaa', '164.308(a)(4)(ii)(C)', 'Access establishment and modification', _access_review_control,
     'Review and acknowledge SSH key changes.'),

    # SOC 2 Common Criteria
    ('soc2', 'CC7.1', 'Detect configuration changes / new exposure', _exposure_detection_control,
     'Review recent listening-port changes in Audit → Listening Ports.'),
    ('soc2', 'CC7.2', 'Monitor for anomalies and intrusions',        _intrusion_control,
     'Investigate brute-force activity.'),
    ('soc2', 'CC6.1', 'Logical access — encryption of secrets',      _vault_control,
     'Store secrets in the encrypted vault.'),
    ('soc2', 'CC6.1b', 'Logical access — hardened remote administration', _remote_access_control,
     'Deny root login and password authentication in sshd.'),
    ('soc2', 'CC6.7', 'Restrict transmission to authorized TLS',     _tls_control,
     'Renew expiring certificates.'),
    ('soc2', 'CC7.1d', 'Manage vulnerabilities (patching)',          _patch_control,
     'Apply pending updates.'),
    ('soc2', 'CC6.8', 'Prevent/detect unauthorized software (CVEs)', _cve_control,
     'Remediate outstanding CVEs.'),
    # 8.0.2: CC7.1 asks the entity to monitor its infrastructure and software for what its standards rule out; software the vendor no longer patches is the same finding as an
    # operating system it no longer patches, so this row reads the software control that PCI 6.3.3b reads.
    ('soc2', 'CC7.1b', 'Run supported (non-EOL) software',           _eol_software_control,
     'Upgrade or replace hosts on end-of-life OS versions and SQL Server instances on releases that are no longer patched.'),
    ('soc2', 'CC4.1', 'Audit logging of control operation',          _audit_control,
     'Enable audit logging.'),
    ('soc2', 'A1.2',  'Availability — recoverability (backups)',     _backup_control,
     'Restore backup freshness.'),
    ('soc2', 'CC7.1e', 'Remediation — apply security reboots',       _reboot_control,
     'Reboot hosts pending update activation.'),
    # v7.0.3
    ('soc2', 'CC7.1c', 'Configuration baselines are applied and verified', _benchmark_control,
     'Remediate the failing benchmark rules on the listed hosts.'),
    ('soc2', 'CC6.3',  'Privileged access is logged and reviewable',       _privileged_command_control,
     'Enable the privileged-command trail so sudo/doas use is recorded.'),
    ('soc2', 'C1.1',   'Confidential information is identified and protected', _regulated_data_control,
     'Review the listed files and remove or relocate regulated data.'),

    # ── ACSC Essential Eight (the eight mitigation strategies) ───────────────
    # RemotePower has strong signal for patching, MFA, backups and OS currency;
    # application control, macro policy and user hardening are endpoint/process
    # controls it does not observe and reports honestly as 'not assessed'.
    ('e8', 'E8-1', 'Application control',                          _app_control_control,
     'Enforce application allow-listing via WDAC/AppLocker or your EDR.'),
    ('e8', 'E8-2', 'Patch applications',                          _patch_control,
     'Apply pending application updates on the listed hosts.'),
    ('e8', 'E8-2b', 'Patch applications — known vulnerabilities', _cve_control,
     'Remediate outstanding critical/high CVEs.'),
    # 8.0.2: the maturity model has the vendor-support half of the strategy as well: applications that are no longer supported by vendors are removed.
    ('e8', 'E8-2c', 'Patch applications — unsupported SQL Server releases removed', _eol_applications_control,
     'Upgrade or remove SQL Server instances on releases that are no longer patched.'),
    ('e8', 'E8-3', 'Configure Microsoft Office macro settings',   _macro_control,
     'Set macro policy via Group Policy / Intune.'),
    ('e8', 'E8-4', 'User application hardening',                  _user_hardening_control,
     'Harden browsers/PDF/Java per the ACSC guidance.'),
    ('e8', 'E8-5', 'Restrict administrative privileges',         _admin_privilege_control,
     'Review privileged-group membership; enforce least privilege.'),
    ('e8', 'E8-5b', 'Restrict administrative privileges — remote root', _remote_access_control,
     'Deny direct root login over SSH; require a named account plus sudo.'),
    ('e8', 'E8-6', 'Patch operating systems',                    _eol_control,
     'Upgrade hosts on end-of-life operating systems.'),
    ('e8', 'E8-6b', 'Patch operating systems — pending reboots',  _reboot_control,
     'Reboot hosts to activate installed OS updates.'),
    ('e8', 'E8-7', 'Multi-factor authentication',                _mfa_control,
     'Enable TOTP or OIDC for all console operators.'),
    ('e8', 'E8-8', 'Regular backups',                            _backup_control,
     'Restore backup freshness on the listed targets.'),
    # v7.0.3: E8 has no configuration-baseline strategy of its own, but the
    # benchmark is the evidence behind "patch operating systems" being applied
    # to a hardened build, and restricting admin privileges is what the
    # privileged-command trail makes reviewable.
    ('e8', 'E8-5c', 'Restrict administrative privileges — command logging', _privileged_command_control,
     'Enable the privileged-command trail so sudo/doas use is recorded.'),

    # ── SMB1001:2026 (Australian SMB cyber-security standard) ────────────────
    # Thematic control mapping to the measures RemotePower can evidence, plus an
    # honest NA for the process controls (training, IR plan). Control ids are
    # descriptive rather than clause-precise — a mapping aid, not an attestation.
    ('smb1001', 'S-patch',   'Keep software and operating systems updated', _patch_control,
     'Apply pending updates.'),
    ('smb1001', 'S-os',      'Retire unsupported operating systems',        _eol_control,
     'Replace end-of-life OS hosts.'),
    ('smb1001', 'S-vuln',    'Address known vulnerabilities',               _cve_control,
     'Remediate outstanding critical/high CVEs.'),
    ('smb1001', 'S-mfa',     'Multi-factor authentication on accounts',     _mfa_control,
     'Enable operator MFA.'),
    ('smb1001', 'S-backup',  'Maintain regular, recoverable backups',       _backup_control,
     'Restore backup freshness.'),
    ('smb1001', 'S-tls',     'Encrypt data in transit',                     _tls_control,
     'Renew expiring certificates.'),
    ('smb1001', 'S-access',  'Control and review privileged access',        _admin_privilege_control,
     'Review privileged-group membership and key changes.'),
    ('smb1001', 'S-audit',   'Log and retain security-relevant events',     _audit_control,
     'Enable audit logging.'),
    ('smb1001', 'S-monitor', 'Detect and respond to intrusions',            _intrusion_control,
     'Investigate brute-force activity.'),
    ('smb1001', 'S-training', 'Security-awareness training',                _training_control,
     'Record staff training in your ISMS.'),
    ('smb1001', 'S-ir',      'Incident-response plan',                      _ir_plan_control,
     'Maintain a written IR plan referencing RemotePower alerting/triage.'),
    # v7.0.3
    ('smb1001', 'S-email',  'Protect email from spoofing (DMARC/SPF/DKIM)', _email_auth_control,
     'Publish an enforcing DMARC policy with SPF and DKIM for each domain.'),
    ('smb1001', 'S-config', 'Apply a secure configuration baseline',        _benchmark_control,
     'Remediate the failing benchmark rules on the listed hosts.'),
    ('smb1001', 'S-data',   'Know where sensitive data is stored',          _regulated_data_control,
     'Review the listed files and remove or relocate regulated data.'),
]


# Each control's check maps to a "topic" — a stable hint the dashboard turns
# into a "Fix →" deep-link to the page where you remediate it. Kept here (not
# in the UI) so the mapping lives next to the controls.
_TOPICS = {
    _patch_control:         'patches',
    _cve_control:           'cve',
    _tls_control:           'tls',
    _backup_control:        'backup',
    _mfa_control:           'mfa',
    _audit_control:         'audit',
    _exposure_detection_control: 'ports',
    _access_review_control: 'sshkeys',
    _intrusion_control:     'intrusion',
    _vault_control:         'vault',
    _reboot_control:        'reboot',
    _admin_privilege_control: 'sudo',   # v6.3.1
    # v7.0.3
    _benchmark_control:         'scap',
    _privileged_command_control: 'sudo',
    _regulated_data_control:    'pii',
    _email_auth_control:        'dmarc',
    # v7.5.0: the per-host Clock / NTP row on the Checks page
    _time_sync_control:         'clock',
    # 8.0.2: the three end-of-life controls had no Fix link; the Security Advisory lists the operating systems and the SQL Server releases that are out of support
    _eol_control:               'eol',
    _eol_software_control:      'eol',
    _eol_applications_control:  'eol',
    # 8.0.2: the host firewall, sshd and anti-malware controls. The Security Advisory lists each of those findings (no active firewall, a root login or a password on sshd, an active
    # detection or a scanner that is not watching), so the link lands where the problem is shown. Disk encryption has no link on purpose: the advisory lists a Linux disk without
    # LUKS only behind the opt-in of its Checks row, while this control reads the answer without it, so for a Linux host the link would land where the host is not listed.
    _traffic_restrict_control:  'firewall',
    _remote_access_control:     'sshd',
    _av_control:                'av',
}


def build_report(facts, frameworks=None):
    """Evaluate every control for the requested frameworks against `facts`.

    Returns:
        {
          generated_ts: <set by caller>,
          frameworks: {
            pci: {label, pass, fail, na, not_assessed, score, controls: [
              {id, title, status, evidence, remediation}, ...]},
            ...
          },
          summary: {pass, fail, na, total}
        }
    score = pass / (pass + fail), ignoring NA — the honest "of what we can
    measure, how much passes" number.
    """
    want = set(frameworks) if frameworks else set(FRAMEWORKS)
    result = {'frameworks': {}, 'summary': {PASS: 0, FAIL: 0, NA: 0,
                                            NOT_ASSESSED: 0, 'total': 0}}

    for fw in FRAMEWORKS:
        if fw not in want:
            continue
        rows = []
        counts = {PASS: 0, FAIL: 0, NA: 0, NOT_ASSESSED: 0}
        for (cfw, cid, title, fn, remediation) in _CONTROLS:
            if cfw != fw:
                continue
            try:
                status, evidence = fn(facts)
            except Exception as e:
                status, evidence = NA, f"check error: {e}"
            counts[status] += 1
            rows.append({
                'id':          cid,
                'title':       title,
                'status':      status,
                'evidence':    evidence,
                'remediation': remediation if status == FAIL else '',
                'topic':       _TOPICS.get(fn, ''),
            })
        measurable = counts[PASS] + counts[FAIL]
        result['frameworks'][fw] = {
            'label':    FRAMEWORK_LABELS[fw],
            'pass':     counts[PASS],
            'fail':     counts[FAIL],
            'na':       counts[NA],
            'not_assessed': counts[NOT_ASSESSED],
            'score':    round(100.0 * counts[PASS] / measurable, 1) if measurable else None,
            'controls': rows,
        }
        for k in (PASS, FAIL, NA, NOT_ASSESSED):
            result['summary'][k] += counts[k]
        result['summary']['total'] += len(rows)

    return result
