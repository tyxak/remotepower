#!/usr/bin/env python3
"""RemotePower — Windows agent.

A standalone agent that speaks the same server contract as the Linux agent
(client/remotepower-agent.py). As of v6.2.0 it covers the core management surface
at parity with Linux:

  * enroll (PIN or enrollment token); heartbeat loop with core sysinfo
    (CPU / memory / disk / uptime / network)
  * commands: reboot / shutdown / exec (PowerShell) / explicit ps: + cmd: /
    upgrade + winget / svc: (service control) / kill: (process) /
    files: (file manager) / poll-interval / uninstall / signed self-update
  * posture: Windows Update + winget (→ Patches, with remediation), Defender AV,
    listening ports (→ Exposure), Event Log incl. the Security channel with a
    RecordId cursor + Event IDs (→ the host's journal; log rules read the events they name,
    `eventlog.<Channel>.<id>`), watched
    services (→ Services page), top processes + proc_names (→ process checks),
    local users + privileged-group tripwire, reboot-required detection,
    an inventory of what starts by itself (Run keys, the Winlogon shell, services that run from a user folder, scheduled tasks that are not Microsoft's,
    startup folders) every 15 minutes at most, so that a new entry can be seen

As of the v6.2.0 second wave it also reports SMART disk health, hardware inventory
(WMI), config drift (file hashing), containers (docker CLI), a Windows security-
posture set for the Checks catalog (BitLocker / firewall / Defender / WU service),
and evaluates agent-side custom checks incl. a `windows_service` type and a read-only `registry` type (one HKLM value through winreg).

It also sends the installed software: the Uninstall keys of the registry (read only) go to POST /api/packages as a list of
applications, at the first poll, about every six hours, and when the server asks for a package scan. A list that has not changed
since the last one sent is not sent again.

Still Linux-only, and honestly so (v6.4.1 audit — the heartbeat-response keys
this agent does NOT read): OpenSCAP (`force_scap_scan` /
`scap_profile` — `oscap` is a Linux tool with Linux SCAP content, and the
server-side CIS baseline is the cross-platform path);
`host_scan` (lynis); `refresh_lists_before_scan` (the package lists of apt, dnf, zypper and apk: the server sends it to Linux agents alone); `image_scan_*` / `force_image_scan` (trivy
container-image CVEs); `du_scan_*` / `force_du_scan` (no `du` on Windows;
macOS has it since v6.4.1); `mailbox_paths` (Unix mail
spools); `host_config_desired` (users/sudoers/motd apply); `push_enabled` (the
push relay channel); `sshgw_enabled` (the SSH gateway tunnel to a local sshd);
`threat_sensor` (the log sensor reads Linux web server, WAF and fail2ban logs);
`mdns_enabled`; `force_iac_collect`; `guard_actions`
(Integrity Guard check types are Linux-only); `harvest_dns_creds` /
`force_acme_rescan` (acme.sh); `host_monitors` / `host_monitor_interval` (checks
probed from this host: the Linux agent only); `container_log_lines` (the log lines of an unhealthy
container: only the Linux agent reads a container's health check and log); `traffic_every` (how often to sample connections for the
Traffic view: only the Linux agent has `ss` and the kernel's byte counters for each socket). Everything else the server sends is honoured
here — when closing one of these, also update this list and the macOS agent's.
Kept as a separate file from the Linux agent so it can't destabilise it;
converging over time.

Stdlib only (urllib/json/socket/subprocess/platform/hashlib/winreg/logging).
`psutil` is used for richer metrics + the process list when present, but the
agent runs without it.

Usage:
    remotepower-agent-win.py --enroll --server https://rp.example.com --pin 123456 [--name NAME]
    remotepower-agent-win.py --run            # service / scheduled-task entrypoint
    remotepower-agent-win.py --once           # one heartbeat (debugging)
"""
import argparse
import fnmatch
import hashlib
import ipaddress
import json
import os
import stat
import platform
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unicodedata
import urllib.parse
import urllib.request
import urllib.error

VERSION = '8.0.4'

# v6.4.3: the docstring's " does NOT read" list, machine-readable.
# tests/test_heartbeat_key_parity.py enforces BOTH directions against it: a
# server key this agent neither reads nor declares fails the build (the
# "success toast, silent no-op" class), and a declared key that IS read, or
# that the server no longer sends, fails as a STALE declaration. Keeping the
# list next to the prose is intentional — a table living only in the test is a
# second registry, and this project's recurring bug is two registries drifting.
# Closing one of these means deleting its entry here AND in the macOS agent.
HEARTBEAT_KEYS_NOT_HONOURED = (
    'force_scap_scan', 'scap_profile',   # oscap: Linux tool, Linux SCAP content
    'host_scan',                          # lynis
    'refresh_lists_before_scan',          # refresh the package lists before a scheduled scan: apt, dnf, zypper and apk lists are a Linux concept (the server sends it to Linux agents alone)
    'image_scan_enabled', 'force_image_scan',   # trivy container-image CVEs
    'du_scan_enabled', 'du_scan_paths', 'force_du_scan',   # no `du` on Windows
    'mailbox_paths',                      # Unix mail spools
    'host_config_desired',                # users/sudoers/motd apply
    'push_enabled',                       # the push relay channel
    'sshgw_enabled',                      # SSH gateway tunnel (Linux agent only)
    'threat_sensor',                      # log sensor: Linux web/WAF/fail2ban/CrowdSec logs
    'mdns_enabled',
    'force_iac_collect',
    'guard_actions',                      # Integrity Guard types are Linux-only
    'harvest_dns_creds', 'force_acme_rescan',   # acme.sh
    'host_monitors', 'host_monitor_interval',   # checks probed from this host: the Linux agent only (the server refuses the assignment)
    'container_log_lines',                # log lines of an unhealthy container: only the Linux agent reads a container's health check and log (the server sends it to Linux agents alone)
    'traffic_every',                      # how often to sample connections for the Traffic view: only the Linux agent has `ss` and the per-socket byte counters (the server sends it to Linux agents alone)
)
_warned_unsigned_scripts = False   # v6.4.3: log the refusal once, not per poll
DEFAULT_POLL = 60


# ── SECURITY: resolve system binaries by ABSOLUTE PATH, never bare name ────────
#
# The agent runs as SYSTEM. Invoking `powershell`/`winget`/`shutdown`/… by bare
# name resolves them through %PATH%, and any directory on SYSTEM's PATH that a
# lower-privileged user can write to becomes a privilege-escalation vector: drop
# a `powershell.exe` there and the agent runs it as SYSTEM. So every fixed system
# tool is pinned to its real location under %SystemRoot% (or the known winget
# shim), and we refuse to fall back to a bare name — a missing tool is a clear
# "not found", never a PATH lookup.
_SYSTEM_ROOT = os.environ.get('SystemRoot', r'C:\Windows')
_SYS32 = os.path.join(_SYSTEM_ROOT, 'System32')
_POWERSHELL = os.path.join(
    _SYS32, 'WindowsPowerShell', 'v1.0', 'powershell.exe')


def _system_bin(name):
    """Absolute path to a System32 tool (shutdown/icacls/schtasks/where/…).

    Falls back to the bare name ONLY if the resolved path is absent, so a test
    box or an unusual layout still works — but on a normal Windows install the
    absolute path always wins, closing the writable-PATH hijack.
    """
    p = os.path.join(_SYS32, name if name.lower().endswith('.exe') else name + '.exe')
    return p if os.path.exists(p) else name


def _powershell_bin():
    """Absolute powershell.exe, or the bare name if the canonical path is gone."""
    return _POWERSHELL if os.path.exists(_POWERSHELL) else 'powershell'


def _trusted_roots():
    """The folders only an administrator can write to (Program Files and the Windows folder), normalised for a comparison."""
    out = []
    for name in ('ProgramFiles', 'ProgramW6432', 'ProgramFiles(x86)', 'SystemRoot', 'windir'):
        root = os.environ.get(name)
        if root:
            out.append(os.path.normcase(os.path.abspath(root)).rstrip('\\/') + os.sep)
    return out


def _under(path, roots):
    return any(os.path.normcase(os.path.abspath(path)).startswith(r) for r in roots)


def _strict_system_bin(name):
    """Absolute path of a System32 tool, or None when this edition of Windows does not have it (8.0.2).

    `_system_bin` falls back to the bare name when the file is absent, and a bare name is searched for in the folder of the interpreter, the current folder and PATH: what the rule
    above rules out. A collector that can do without the tool (`quser` is not on every edition) asks for this one and sends nothing when the answer is None."""
    p = os.path.join(_SYS32, name if name.lower().endswith('.exe') else name + '.exe')
    return p if os.path.isfile(p) else None


def _nvidia_smi_bin():
    """nvidia-smi by an absolute path in a folder only an administrator writes to, or None (no NVIDIA driver, 8.0.2). The driver puts it in System32; older drivers use
    Program Files\\NVIDIA Corporation\\NVSMI."""
    roots = _trusted_roots()
    cands = [os.path.join(_SYS32, 'nvidia-smi.exe')]
    for var in ('ProgramW6432', 'ProgramFiles'):
        pf = os.environ.get(var)
        if pf:
            cands.append(os.path.join(pf, 'NVIDIA Corporation', 'NVSMI', 'nvidia-smi.exe'))
    for c in cands:
        if os.path.isfile(c) and _under(c, roots):
            return c
    return None


def _gpg_bin():
    """gpg.exe for the check of a signature, by an absolute path in a folder only an administrator writes to, or None (8.0.2).

    Gpg4win installs to Program Files. A `gpg` found through PATH, or in the current folder, is taken only when it lies under Program Files or the Windows folder: the check decides
    whether a signed update or command may run as SYSTEM, so the program that says "valid" must not be one a user put on the path."""
    import shutil as _shutil
    roots = _trusted_roots()
    cands = [_shutil.which('gpg'), _shutil.which('gpg.exe')]
    for var in ('ProgramW6432', 'ProgramFiles', 'ProgramFiles(x86)'):
        pf = os.environ.get(var)
        if pf:
            cands.append(os.path.join(pf, 'GnuPG', 'bin', 'gpg.exe'))
    for c in cands:
        if c and os.path.isfile(c) and _under(c, roots):
            return c
    return None


def _winget_bin():
    """winget.exe by an absolute path under a folder only an administrator writes to, or None when winget is not on the host (8.0.2).

    winget lives in the App Installer package (`%ProgramFiles%\\WindowsApps\\Microsoft.DesktopAppInstaller_<version>_..._8wekyb3d8bbwe`), whose path is not fixed. The newest
    copy of that folder is used; failing that the absolute `where.exe` (never bare `where`, same hijack reason) is asked, and its answer is taken only when it is under Program Files
    or the Windows folder. The agent runs as SYSTEM: a name left to be searched for in the current folder and in PATH (the fallback this had) runs whatever a user put there.
    The answer, `None` included, is kept."""
    global _WINGET_PATH
    if _WINGET_PATH is not None:
        return _WINGET_PATH or None
    found = ''
    roots = _trusted_roots()
    try:
        import glob
        pf = os.environ.get('ProgramW6432') or os.environ.get('ProgramFiles') or ''
        apps = sorted(glob.glob(os.path.join(pf, 'WindowsApps', 'Microsoft.DesktopAppInstaller_*_8wekyb3d8bbwe', 'winget.exe')), key=_pkg_dir_version, reverse=True) if pf else []
        for cand in apps:
            if os.path.isfile(cand) and _under(cand, roots):
                found = cand
                break
    except Exception:
        pass
    if not found:
        try:
            r = subprocess.run([_system_bin('where'), 'winget'],
                               capture_output=True, text=True, timeout=10,
                               creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            for line in (r.stdout or '').splitlines():
                cand = line.strip()
                if cand and os.path.isabs(cand) and os.path.isfile(cand) and _under(cand, roots):
                    found = cand
                    break
        except Exception:
            pass
    _WINGET_PATH = found
    return found or None


def _pkg_dir_version(path):
    """The version in the folder name of an App Installer package ("Microsoft.DesktopAppInstaller_1.22.10861.0_x64__8wekyb3d8bbwe"), as numbers to sort by; (0,) for one that has none."""
    m = re.search(r'DesktopAppInstaller_([0-9][0-9.]*)_', path)
    return tuple(int(x) for x in m.group(1).split('.') if x) if m else (0,)      # the pattern holds the digits to ASCII ones and the dots


_WINGET_PATH = None

# ─── 7.4.9: where the CPUs spent their time ──────────────────────────────────
# psutil gives the shares of the time since the previous call. Windows has user, system, idle, interrupt and dpc.
# Neither system has an I/O wait or a steal state, so those two keys are left out and the server draws and judges only what it is
# sent. The first report after the start speaks for the time since the agent began (the baseline is taken at import, below), a report
# less than _CPU_TIME_MIN_DT after the last is left to the next one, and a reading of all zeros (psutil keeps a baseline for each
# thread, so the first call from another one is empty) is no reading.
_CPU_TIME_MIN_DT = 5.0
_cpu_time_last = None


def collect_cpu_time():
    """Percent of the time since the previous call that all CPUs together spent in each state the system has, as flat keys: cpu_user,
    cpu_nice (macOS), cpu_system, cpu_idle and cpu_irq (Windows: interrupts and deferred procedure calls together). Empty without
    psutil, when it fails, when there is no interval to speak of, and when user, system or idle is missing."""
    global _cpu_time_last
    now = time.monotonic()
    if _cpu_time_last is not None and now - _cpu_time_last < _CPU_TIME_MIN_DT:
        return {}
    try:
        import psutil
        t = psutil.cpu_times_percent(interval=None)
    except Exception:
        return {}
    _cpu_time_last = now

    def share(*names):
        got = [getattr(t, n, None) for n in names]
        got = [g for g in got if isinstance(g, (int, float)) and not isinstance(g, bool) and 0 <= g <= 100]
        return min(100.0, round(sum(got), 1)) if got else None
    out = {}
    for key, names in (('cpu_user', ('user',)), ('cpu_nice', ('nice',)), ('cpu_system', ('system',)),
                       ('cpu_idle', ('idle',)), ('cpu_irq', ('interrupt', 'dpc'))):
        v = share(*names)
        if v is not None:
            out[key] = v
    if not all(k in out for k in ('cpu_user', 'cpu_system', 'cpu_idle')) or sum(out.values()) <= 0:
        return {}
    return out


# Prime the non-blocking CPU sampler once at import so the first heartbeat's
# cpu_percent(interval=None) measures against a real baseline instead of
# returning 0.0 — and we never pay a blocking 0.3s sample on the heartbeat hot
# path (parity with the Linux agent).
try:
    import psutil as _psutil_prime
    _psutil_prime.cpu_percent(interval=None)
    _psutil_prime.cpu_times_percent(interval=None)      # 7.4.9: the CPU time shares have a baseline of their own
    _cpu_time_last = time.monotonic()
except Exception:
    pass


def _make_ssl_context():
    """Strict TLS context: cert verification on, TLS 1.2 floor — parity with the
    Linux agent (v4.4.0). The default urlopen context already verifies certs, but
    it permits obsolete TLS 1.0/1.1; pin the floor here. RP_CA_BUNDLE lets the
    agent trust an internal CA without weakening verification."""
    ctx = ssl.create_default_context()
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    # Raise the floor, never lower it — a bare assignment would undo a host
    # pinned above 1.2.
    if ctx.minimum_version < ssl.TLSVersion.TLSv1_2:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    _ca = os.environ.get('RP_CA_BUNDLE', '').strip()
    if not _ca:
        # v4.5.0: conventional self-signed CA path (mirrors _data_dir(), inlined
        # because _SSL_CTX is built before _data_dir() is defined).
        _def = os.path.join(os.environ.get('ProgramData', r'C:\ProgramData'),
                            'RemotePower', 'ca.crt')
        if os.path.exists(_def):
            _ca = _def
    if _ca and os.path.exists(_ca):
        try:
            ctx.load_verify_locations(cafile=_ca)
        except Exception:
            pass
    return ctx


_SSL_CTX = _make_ssl_context()
HTTP_TIMEOUT = 20

# No-redirect opener (parity with the Linux agent): a 3xx must never replay the
# token-bearing POST body to a redirect host or downgrade https→http in cleartext.
class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None

_OPENER = urllib.request.build_opener(_NoRedirect,
                                      urllib.request.HTTPSHandler(context=_SSL_CTX))

# v6.4.3: bound every response the agent reads off the wire. A read with no
# size argument lets a compromised or impersonated server hand this
# root-privileged process an unbounded body and exhaust the host's memory. The
# caps had drifted three ways across the three agents, and the macOS agent had
# none at all. One pair of names, identical values, in all three.
MAX_JSON_RESP = 4 * 1024 * 1024      # any JSON reply (heartbeat, enroll, config)
MAX_DOWNLOAD  = 64 * 1024 * 1024     # a self-update binary
EXEC_TIMEOUT = 300
MAX_OUTPUT = 32 * 1024


# ── v6.2.0: a real logger (the agent had NONE — collectors swallowed every
# exception silently, so a broken collector was indistinguishable from a host
# that simply has nothing to report). Rotating file in ProgramData\RemotePower
# plus stderr, so the scheduled task's failures are diagnosable after the fact.
import logging as _logging
from logging.handlers import RotatingFileHandler as _RotatingFileHandler

log = _logging.getLogger('remotepower-win')


def _init_logging():
    if log.handlers:
        return
    log.setLevel(_logging.INFO)
    fmt = _logging.Formatter('%(asctime)s %(levelname)s %(message)s')
    try:
        d = _data_dir()
        os.makedirs(d, exist_ok=True)
        fh = _RotatingFileHandler(os.path.join(d, 'agent.log'),
                                  maxBytes=1_000_000, backupCount=3, encoding='utf-8')
        fh.setFormatter(fmt)
        log.addHandler(fh)
    except Exception:
        pass   # a file handler must never stop the agent from running
    sh = _logging.StreamHandler(sys.stderr)
    sh.setFormatter(fmt)
    log.addHandler(sh)


# ─── config / creds ──────────────────────────────────────────────────────────

def _data_dir():
    """Per-machine config dir. RP_DATA_DIR overrides (tests / non-Windows)."""
    env = os.environ.get('RP_DATA_DIR')
    if env:
        return env
    base = os.environ.get('ProgramData')
    if not base:
        # On Windows %ProgramData% is always set, so this fallback only ever
        # fires OFF Windows — where `C:\ProgramData` is not an absolute path at
        # all. os.path.join then yields a RELATIVE path and _init_logging()'s
        # makedirs creates a literal `C:\ProgramData` directory inside whatever
        # the current working directory happens to be. One had accumulated in
        # the repo root, holding an agent.log, from tests that exec this agent
        # without setting RP_DATA_DIR.
        base = r'C:\ProgramData' if os.name == 'nt' else tempfile.gettempdir()
    return os.path.join(base, 'RemotePower')


def _creds_path():
    return os.path.join(_data_dir(), 'agent.json')


def load_creds():
    try:
        with open(_creds_path(), 'r', encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return {}


def save_creds(creds):
    d = _data_dir()
    os.makedirs(d, exist_ok=True)

    # v4.6.0 (SECURITY): agent.json holds the device bearer token. Under
    # C:\ProgramData it inherits ACLs that let the local Users group read it,
    # so any non-admin user could read the token and impersonate this host.
    # Strip inheritance and grant only SYSTEM + Administrators. Best-effort
    # (icacls ships with Windows).
    #
    # v6.2.0 (BUG): two things made this lock the file out of even SYSTEM — the
    # account the agent's own service runs as — so `--run` read no creds and
    # logged "not enrolled" forever:
    #   1. `(OI)(CI)` are DIRECTORY-only inheritance flags. icacls REJECTS them on
    #      a file ("The parameter is incorrect"), so the file's /grant failed and,
    #      after /inheritance:r had already stripped inherited access, the file was
    #      readable by nobody. Files get plain `F`, only directories get (OI)(CI)F.
    #   2. Localized account NAMES ("SYSTEM"/"Administrators") don't resolve on a
    #      non-English Windows, failing the grant the same way. Use locale-proof
    #      SIDs: S-1-5-18 = LocalSystem, S-1-5-32-544 = BUILTIN\Administrators.
    def _harden_acl(path, is_dir):
        perm = '(OI)(CI)F' if is_dir else 'F'
        try:
            subprocess.run(
                [_system_bin('icacls'), path, '/inheritance:r',
                 '/grant:r', f'*S-1-5-18:{perm}',
                 '/grant:r', f'*S-1-5-32-544:{perm}'],
                capture_output=True, timeout=15,
                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        except Exception:
            pass

    # v4.8.0 (SECURITY): lock the data dir down BEFORE the first token write so
    # the creds file inherits the restricted ACL from creation — closes the
    # window where the freshly-written token briefly carried Users-readable ACLs.
    _harden_acl(d, is_dir=True)
    tmp = _creds_path() + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(creds, f)
    os.replace(tmp, _creds_path())
    _harden_acl(_creds_path(), is_dir=False)


# ─── host facts ────────────────────────────────────────────────────────────--

def get_os_info():
    """e.g. 'Windows 11 (Build 22631)'. Falls back gracefully off-Windows."""
    try:
        rel, ver, _csd, _ptype = platform.win32_ver()
        build = (ver or '').split('.')[-1]
        # platform.win32_ver() answers "10" for Windows 11 on some Pythons, as the ProductName value of the registry does on
        # many builds of Windows 11. The family of a client system comes from its build number: 22000 and up is Windows 11.
        if rel == '10' and build.isascii() and build.isdigit() and int(build) >= 22000:
            rel = '11'
        name = f'Windows {rel}' if rel else platform.system()
        return f'{name} (Build {build})' if build else name
    except Exception:
        return platform.platform() or platform.system() or 'Windows'


def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return ''


def get_mac():
    try:
        import uuid
        m = uuid.getnode()
        return ':'.join(f'{(m >> e) & 0xff:02x}' for e in range(40, -8, -8))
    except Exception:
        return ''


def self_sha256():
    """SHA-256 of this agent file (frozen exe path under PyInstaller)."""
    try:
        path = sys.executable if getattr(sys, 'frozen', False) else os.path.abspath(__file__)
        h = hashlib.sha256()
        with open(path, 'rb') as f:
            for chunk in iter(lambda: f.read(65536), b''):
                h.update(chunk)
        return h.hexdigest()
    except Exception:
        return ''


# ── v6.2.0: signed self-update (parity with the Linux agent's fail-closed gate) ─
#
# The Windows agent is a .py script, so "swap the binary" = replace this file and
# re-launch the scheduled task. The trust model is IDENTICAL to Linux:
#   * trigger on sha256 drift (a re-build of the same version legitimately differs)
#   * verify the downloaded bytes against the server's advertised sha256
#   * if a release public key is pinned (release.pub in ProgramData\RemotePower),
#     REQUIRE a valid detached signature before installing — defends against a
#     compromised server that dictates both the binary and its advertised hash
#   * a `require-signed-updates` marker makes the signed path mandatory (refuse
#     to install anything unsigned), closing the default fail-open window
# Replaces the old stub that returned rc=0 ("not supported"), which made a
# fleet-wide agent-update rollout report SUCCESS on every Windows host while
# nothing happened.
def _release_pubkey_win():
    """Armored release public key pinned on this host, or None (→ no enforcement)."""
    try:
        p = os.path.join(_data_dir(), 'release.pub')
        if os.path.exists(p):
            with open(p, 'r', encoding='utf-8') as f:
                return f.read().strip() or None
    except Exception:
        pass
    return None


def _require_signed_updates_win():
    try:
        return os.path.exists(os.path.join(_data_dir(), 'require-signed-updates'))
    except Exception:
        return False


# 8.0.3: post-quantum signatures, as on Linux. release-mldsa.pub (one base64 line) in the RemotePower data folder: every
# update, and every command when require-signed-commands is set, must carry a valid ML-DSA-87 signature (with release.pub
# also pinned, both must verify). require-pq-signatures in the same folder refuses anything without one and switches both
# gates on. The check uses the standard library only (block below).
PQ_CTX_RELEASE = b'remotepower/agent-release/v1'
PQ_CTX_COMMAND = b'remotepower/command/v1'


def _release_mldsa_pubkey_win():
    """Raw ML-DSA-87 public key; None when nothing is pinned; b'' when the file holds something else (fails closed)."""
    try:
        p = os.path.join(_data_dir(), 'release-mldsa.pub')
        if not os.path.exists(p):
            return None
        with open(p, 'r', encoding='utf-8') as f:
            txt = ''.join(f.read().split())
    except Exception:
        return b''
    if not txt:
        return None
    try:
        import base64 as _pq_b64
        raw = _pq_b64.b64decode(txt, validate=True)
    except Exception:
        return b''
    return raw if len(raw) == MLDSA87_PUBLIC_KEY_BYTES else b''


def _require_pq_signatures_win():
    try:
        return os.path.exists(os.path.join(_data_dir(), 'require-pq-signatures'))
    except Exception:
        return False


def _verify_pq_sig_win(data_bytes, sig_b64, pub_raw, context):
    """(ok, detail) for a base64 ML-DSA-87 signature over data_bytes. Fails closed."""
    if not pub_raw:
        return False, 'the pinned release-mldsa.pub is not an ML-DSA-87 public key'
    if not sig_b64:
        return False, 'no ML-DSA-87 signature'
    try:
        import base64 as _pq_b64
        sig = _pq_b64.b64decode(''.join(str(sig_b64).split()), validate=True)
    except Exception:
        return False, 'the ML-DSA-87 signature is not base64'
    try:
        if mldsa87_verify(pub_raw, data_bytes, sig, context):
            return True, 'ML-DSA-87 verified'
    except Exception as e:
        return False, f'ML-DSA-87 verify error: {e}'
    return False, 'ML-DSA-87 signature not valid'


# --- BEGIN mldsa87-verify (canonical copy: server/cgi-bin/mldsa_verify.py; the three agents carry it unchanged) ---
# ML-DSA-87 signature verification (FIPS 204, the pure form with a context string), in the standard library only.
#
# The agents run on hosts that may have no `cryptography` package, and the signature they check is what lets them refuse
# an update or a command that the server did not get from the key's owner. ML-DSA-87 is the CNSA 2.0 signature algorithm:
# a quantum computer that breaks Ed25519 or RSA does not break it. This is VERIFICATION only (no secret is handled), so
# it needs no constant-time care. Algorithm numbers below are those of FIPS 204.

_MLDSA_Q = 8380417
_MLDSA_N = 256
_MLDSA_D = 13
_MLDSA_K = 8
_MLDSA_L = 7
_MLDSA_TAU = 60
_MLDSA_LAMBDA_BYTES = 64          # lambda / 4 = 256 / 4: the length of c~
_MLDSA_GAMMA1 = 1 << 19
_MLDSA_GAMMA2 = (_MLDSA_Q - 1) // 32
_MLDSA_BETA = _MLDSA_TAU * 2      # tau * eta, eta = 2
_MLDSA_OMEGA = 75
MLDSA87_PUBLIC_KEY_BYTES = 32 + 32 * _MLDSA_K * 10            # 2592
MLDSA87_SIGNATURE_BYTES = (_MLDSA_LAMBDA_BYTES + _MLDSA_L * 32 * 20 + _MLDSA_OMEGA + _MLDSA_K)   # 4627


def _mldsa_brv8(x):
    return int('{:08b}'.format(x)[::-1], 2)


_MLDSA_ZETAS = [pow(1753, _mldsa_brv8(_i), _MLDSA_Q) for _i in range(256)]
_MLDSA_N_INV = pow(256, _MLDSA_Q - 2, _MLDSA_Q)              # 8347681


def _mldsa_ntt(w):
    """Algorithm 41."""
    q = _MLDSA_Q
    w = list(w)
    m = 0
    length = 128
    while length >= 1:
        start = 0
        while start < 256:
            m += 1
            z = _MLDSA_ZETAS[m]
            for j in range(start, start + length):
                t = z * w[j + length] % q
                w[j + length] = (w[j] - t) % q
                w[j] = (w[j] + t) % q
            start += 2 * length
        length //= 2
    return w


def _mldsa_ntt_inv(w):
    """Algorithm 42."""
    q = _MLDSA_Q
    w = list(w)
    m = 256
    length = 1
    while length < 256:
        start = 0
        while start < 256:
            m -= 1
            z = q - _MLDSA_ZETAS[m]
            for j in range(start, start + length):
                t = w[j]
                w[j] = (t + w[j + length]) % q
                w[j + length] = z * ((t - w[j + length]) % q) % q
            start += 2 * length
        length *= 2
    return [x * _MLDSA_N_INV % q for x in w]


def _mldsa_unpack(data, bits):
    """SimpleBitUnpack: 256 coefficients of `bits` bits each, least significant bit first."""
    v = int.from_bytes(data, 'little')
    mask = (1 << bits) - 1
    return [(v >> (bits * i)) & mask for i in range(256)]


def _mldsa_shake(fn, data, n):
    import hashlib
    return getattr(hashlib, fn)(data).digest(n)


def _mldsa_rej_ntt_poly(seed):
    """Algorithm 30 (RejNTTPoly) over SHAKE128: coefficients below q from 3-byte groups, top bit of the third byte cleared."""
    out = []
    want = 894
    while True:
        stream = _mldsa_shake('shake_128', seed, want)
        out = []
        for i in range(0, len(stream) - 2, 3):
            z = stream[i] | (stream[i + 1] << 8) | ((stream[i + 2] & 0x7F) << 16)
            if z < _MLDSA_Q:
                out.append(z)
                if len(out) == 256:
                    return out
        want *= 2


def _mldsa_expand_a(rho):
    """Algorithm 32: A[r][s] from rho || s || r."""
    return [[_mldsa_rej_ntt_poly(rho + bytes([s, r])) for s in range(_MLDSA_L)] for r in range(_MLDSA_K)]


def _mldsa_sample_in_ball(c_tilde):
    """Algorithm 29."""
    want = 272
    while True:
        stream = _mldsa_shake('shake_256', c_tilde, want)
        signs = int.from_bytes(stream[:8], 'little')
        pos = 8
        c = [0] * 256
        ok = True
        j = 0
        for i in range(256 - _MLDSA_TAU, 256):
            while True:
                if pos >= len(stream):
                    ok = False
                    break
                j = stream[pos]
                pos += 1
                if j <= i:
                    break
            if not ok:
                break
            c[i] = c[j]
            c[j] = 1 if ((signs >> (i + _MLDSA_TAU - 256)) & 1) == 0 else _MLDSA_Q - 1
        if ok:
            return c
        want *= 2


def _mldsa_hint_unpack(y):
    """Algorithm 21. None when the encoding is malformed (the signature is then invalid)."""
    omega, k = _MLDSA_OMEGA, _MLDSA_K
    h = [[0] * 256 for _ in range(k)]
    index = 0
    for i in range(k):
        end = y[omega + i]
        if end < index or end > omega:
            return None
        first = index
        while index < end:
            if index > first and y[index - 1] >= y[index]:
                return None
            h[i][y[index]] = 1
            index += 1
    for i in range(index, omega):
        if y[i] != 0:
            return None
    return h


def _mldsa_use_hint(hint, r):
    """Algorithms 36 (Decompose) and 40 (UseHint), m = (q - 1) / (2 gamma2) = 16."""
    q, g2 = _MLDSA_Q, _MLDSA_GAMMA2
    rp = r % q
    r0 = rp % (2 * g2)
    if r0 > g2:
        r0 -= 2 * g2
    if rp - r0 == q - 1:
        r1, r0 = 0, r0 - 1
    else:
        r1 = (rp - r0) // (2 * g2)
    if hint:
        return (r1 + 1) % 16 if r0 > 0 else (r1 - 1) % 16
    return r1


def mldsa87_verify(public_key, message, signature, context=b''):
    """True when `signature` is a valid ML-DSA-87 signature over `message` with `context` (Algorithms 3 and 8)."""
    try:
        public_key, message, signature, context = bytes(public_key), bytes(message), bytes(signature), bytes(context)
    except (TypeError, ValueError):
        return False
    if len(context) > 255 or len(public_key) != MLDSA87_PUBLIC_KEY_BYTES or len(signature) != MLDSA87_SIGNATURE_BYTES:
        return False
    q, k, l = _MLDSA_Q, _MLDSA_K, _MLDSA_L
    rho = public_key[:32]
    t1 = [_mldsa_unpack(public_key[32 + 320 * i:32 + 320 * (i + 1)], 10) for i in range(k)]
    c_tilde = signature[:_MLDSA_LAMBDA_BYTES]
    off = _MLDSA_LAMBDA_BYTES
    z = []
    for _i in range(l):
        z.append([_MLDSA_GAMMA1 - v for v in _mldsa_unpack(signature[off:off + 640], 20)])
        off += 640
    h = _mldsa_hint_unpack(signature[off:off + _MLDSA_OMEGA + k])
    if h is None:
        return False
    bound = _MLDSA_GAMMA1 - _MLDSA_BETA
    if any(abs(c) >= bound for poly in z for c in poly):
        return False
    tr = _mldsa_shake('shake_256', public_key, 64)
    m_prime = bytes([0, len(context)]) + context + message
    mu = _mldsa_shake('shake_256', tr + m_prime, 64)
    c_hat = _mldsa_ntt(_mldsa_sample_in_ball(c_tilde))
    a_hat = _mldsa_expand_a(rho)
    z_hat = [_mldsa_ntt([c % q for c in poly]) for poly in z]
    w1_bytes = bytearray()
    for r in range(k):
        acc = [0] * 256
        for s in range(l):
            a, zz = a_hat[r][s], z_hat[s]
            for i in range(256):
                acc[i] += a[i] * zz[i]
        t1_hat = _mldsa_ntt([(c << _MLDSA_D) % q for c in t1[r]])
        w = _mldsa_ntt_inv([(acc[i] - c_hat[i] * t1_hat[i]) % q for i in range(256)])
        w1 = [_mldsa_use_hint(h[r][i], w[i]) for i in range(256)]
        w1_bytes.extend(w1[2 * i] | (w1[2 * i + 1] << 4) for i in range(128))
    c_tilde_check = _mldsa_shake('shake_256', mu + bytes(w1_bytes), _MLDSA_LAMBDA_BYTES)
    return c_tilde == c_tilde_check        # both are public: a part of the signature and a hash anyone can compute
# --- END mldsa87-verify ---


def _release_pins_win():
    """8.0.3: which update and command keys this host pins, for the server's post-quantum readiness view: a comma list of
    gpg, mldsa (mldsa-unusable for a file that is not a key), require-signed-updates, require-signed-commands, require-pq.
    Names only; the keys themselves are not sent."""
    out = []
    try:
        if _release_pubkey_win():
            out.append('gpg')
        pq = _release_mldsa_pubkey_win()
        if pq is not None:
            out.append('mldsa' if pq else 'mldsa-unusable')
        if _require_signed_updates_win():
            out.append('require-signed-updates')
        # The gate is also on for require-pq-signatures; the name reported is the file's.
        if _require_signed_commands_win() and (not _require_pq_signatures_win()
                or os.path.exists(os.path.join(_data_dir(), 'require-signed-commands'))):
            out.append('require-signed-commands')
        if _require_pq_signatures_win():
            out.append('require-pq')
    except Exception:
        pass
    return ','.join(out)


# v6.3.1: signed COMMAND channel — parity with the Linux agent. Create
# `require-signed-commands` in ProgramData\RemotePower and every dispatched
# command must carry a valid detached signature (release.pub key) binding the
# command to THIS device + a fresh timestamp. Fail-closed.
_CMD_SIG_MAX_AGE_S = 900



def _require_signed_commands_win():
    """True when this host refuses what the server has not signed. 8.0.4: require-pq-signatures does it as well."""
    try:
        return os.path.exists(os.path.join(_data_dir(), 'require-signed-commands')) or _require_pq_signatures_win()
    except Exception:
        return False


_REFUSED_UNSIGNED = set()


def _refuse_unsigned_channel(channel, why):
    """True when `require-signed-commands` is set and this config-driven channel must therefore not run (logged once). The
    Linux agent has the same function: a setting that rides the heartbeat answer has no signature to verify (7.5.0)."""
    if not (_require_signed_commands_win() or _require_pq_signatures_win()):     # 8.0.3: require-pq-signatures closes these channels too
        return False
    if channel not in _REFUSED_UNSIGNED:
        _REFUSED_UNSIGNED.add(channel)
        log.error('REFUSED %s: require-signed-commands is set and %s', channel, why)
    return True


# v7.0.2: replay memory for signed commands.
#
# The signature binds a command to this device and an issue time, and anything
# inside the _CMD_SIG_MAX_AGE_S second freshness window verified — so the same
# signed command, re-sent, ran again. Every poll, for fifteen minutes. The
# comment above already promised that replaying "at a later time" executes
# nothing; between issue and expiry that was not true, and ten identical
# reboots is a different event from one.
#
# The server signs fresh on each dispatch with a new timestamp, so a legitimate
# re-issue produces a different digest and is unaffected.
#
# In-process, so a restart inside the window forgets. That is the honest
# residual: persisting it would mean a disk write per command for a fifteen
# minute exposure that already needs a position on the wire or the server.
_CMD_SIG_SEEN_win = {}      # digest -> when we accepted it


def _cmd_sig_replayed_win(device_id, ts, cmd, now=None):
    """True if this exact signed command has already been accepted."""
    now = int(now if now is not None else time.time())
    for _k, _t in list(_CMD_SIG_SEEN_win.items()):
        if now - _t > _CMD_SIG_MAX_AGE_S * 2:
            _CMD_SIG_SEEN_win.pop(_k, None)
    digest = hashlib.sha256(f'{device_id}\n{ts}\n{cmd}'.encode()).hexdigest()
    if digest in _CMD_SIG_SEEN_win:
        return True
    _CMD_SIG_SEEN_win[digest] = now
    if len(_CMD_SIG_SEEN_win) > 512:
        for _k, _t in sorted(_CMD_SIG_SEEN_win.items(),
                             key=lambda kv: kv[1])[:128]:
            _CMD_SIG_SEEN_win.pop(_k, None)
    return False


def _command_sig_ok_win(cmd, sig_text, sig_ts, device_id, now=None, pq_sig=None):
    """(ok, detail). Canonical payload must byte-match the server's
    _sign_command_for_agent: 'rp-cmd\\nv1\\n{device_id}\\n{ts}\\n{cmd}'. 8.0.3: the ML-DSA-87 signature too when its key is pinned."""
    pubkey = _release_pubkey_win()
    pq_pub = _release_mldsa_pubkey_win()
    if not pubkey and pq_pub is None:
        return False, 'no release.pub pinned'
    if pq_pub is None and _require_pq_signatures_win():
        return False, 'require-pq-signatures is set but no release-mldsa.pub is pinned'
    if pubkey and not sig_text:
        return False, 'command is unsigned'
    try:
        ts = int(sig_ts)
    except (TypeError, ValueError):
        return False, 'missing/invalid signature timestamp'
    now = int(now if now is not None else time.time())
    if abs(now - ts) > _CMD_SIG_MAX_AGE_S:
        return False, 'signature timestamp outside the freshness window'
    payload = f'rp-cmd\nv1\n{device_id}\n{ts}\n{cmd}'.encode()
    _detail = ''
    if pubkey:
        _ok, _detail = _verify_detached_sig_win(payload, str(sig_text), pubkey)
        if not _ok:
            return _ok, _detail
    if pq_pub is not None:
        _ok, _pq_detail = _verify_pq_sig_win(payload, pq_sig, pq_pub, PQ_CTX_COMMAND)
        if not _ok:
            return _ok, _pq_detail
        _detail = f'{_detail}, {_pq_detail}' if _detail else _pq_detail
    # Accepted once. A second delivery of the same signature is a replay,
    # whether it came from the wire or a re-queue, and the freshness window
    # alone cannot tell them apart.
    if _cmd_sig_replayed_win(device_id, ts, cmd, now):
        return False, 'signature already used (replay)'
    return True, _detail


def _verify_detached_sig_win(data_bytes, sig_text, pubkey_armored, expected_fpr=''):
    """Verify a detached signature over data_bytes with an ephemeral gpg keyring
    seeded only with the pinned key. (ok, detail). Fails closed. Needs gpg (Gpg4win)
    in Program Files; absent gpg with a pinned key = refuse, never silently skip."""
    import shutil as _shutil
    import tempfile as _tempfile
    gpg = _gpg_bin()
    if not gpg:
        return False, 'gpg not available (install Gpg4win to enforce signed updates)'
    home = _tempfile.mkdtemp(prefix='rp-relverify-')
    try:
        env = dict(os.environ, GNUPGHOME=home)
        imp = subprocess.run([gpg, '--batch', '--import'],
                             input=(pubkey_armored or '').encode(),
                             env=env, capture_output=True, timeout=20,
                             creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        if imp.returncode != 0:
            return False, 'public key import failed'
        art = os.path.join(home, 'art')
        sig = os.path.join(home, 'art.asc')
        with open(art, 'wb') as f:
            f.write(data_bytes)
        with open(sig, 'w', encoding='utf-8') as f:
            f.write(sig_text or '')
        r = subprocess.run([gpg, '--batch', '--status-fd', '1', '--verify', sig, art],
                           env=env, capture_output=True, timeout=20,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        out = (r.stdout or b'').decode('utf-8', 'replace')
        valid = [ln for ln in out.splitlines() if ln.startswith('[GNUPG:] VALIDSIG')]
        if not valid:
            return False, 'signature not valid'
        if expected_fpr:
            want = expected_fpr.upper().replace(' ', '')
            if valid[0].split()[2].upper() != want:
                return False, 'signing key fingerprint mismatch'
        return True, 'verified'
    except Exception as e:
        return False, f'verify error: {e}'
    finally:
        _shutil.rmtree(home, ignore_errors=True)


def _http_get_json_win(url, timeout=15):
    if not url.startswith('https://'):
        raise ValueError('server URL must use HTTPS')
    req = urllib.request.Request(url, headers={'User-Agent': f'RemotePower-Win/{VERSION}'})
    with _OPENER.open(req, timeout=timeout) as resp:
        return json.loads(resp.read(MAX_JSON_RESP).decode('utf-8'))


def _http_get_bytes_win(url, timeout=60):
    if not url.startswith('https://'):
        raise ValueError('server URL must use HTTPS')
    req = urllib.request.Request(url, headers={'User-Agent': f'RemotePower-Win/{VERSION}'})
    with _OPENER.open(req, timeout=timeout) as resp:
        return resp.read(MAX_DOWNLOAD)


def _embedded_version(data):
    """The `VERSION = '...'` line inside agent source bytes, or ''. This is what the signature covers, so it cannot be changed
    without the release key, unlike the version the server advertises beside the download."""
    try:
        m = re.search(rb"(?m)^VERSION\s*=\s*['\"]([0-9][0-9A-Za-z.+-]*)['\"]", bytes(data)[:200000])
    except Exception:
        return ''
    return m.group(1).decode('ascii', 'replace') if m else ''


def _is_downgrade(running, offered):
    """True when `offered` is a lower release than `running`. An unreadable version is not a downgrade (the signature stands)."""
    def _t(v):
        try:
            return tuple(int(x) for x in str(v).split('.')[:3])
        except (TypeError, ValueError):
            return ()
    a, b = _t(running), _t(offered)
    return bool(a and b and b < a)


def _self_update():
    """Download + verify + install a fresh Windows agent, then relaunch the task.

    Never runs under audit (read-only) mode — self-update is a write. Returns a
    cmd_output dict; rc is 0 ONLY on a real, verified install (or a legitimate
    "already current" no-op), never as a placeholder for "unimplemented".
    """
    if _audit_mode():
        return {'cmd': 'update', 'output': 'audit (read-only) mode: self-update refused', 'rc': 126}
    if getattr(sys, 'frozen', False):
        # A PyInstaller exe can't rewrite itself in place while running; that path
        # needs a separate updater. Report honestly rather than pretend success.
        return {'cmd': 'update',
                'output': 'self-update of a frozen .exe is not supported by this build', 'rc': 1}
    creds = load_creds()
    server = (creds.get('server_url') or '').rstrip('/')
    if not server:
        return {'cmd': 'update', 'output': 'no server URL on record', 'rc': 1}
    try:
        info = _http_get_json_win(f'{server}/api/agent/win/version', timeout=15)
    except Exception as e:
        return {'cmd': 'update', 'output': f'version check failed: {e}', 'rc': 1}
    remote_sha = (info.get('sha256') or '').strip().lower()
    remote_ver = info.get('version') or '?'
    if not remote_sha:
        return {'cmd': 'update', 'output': 'server publishes no Windows agent — nothing to update', 'rc': 0}

    # v7.0.2: never auto-downgrade, matching the Linux agent (v5.0.1) and the
    # macOS one. The update trigger is hash drift, so an agent pointed at a
    # rolled-back or stale server would otherwise walk itself backwards and
    # lose fixes on every poll.
    def _vtuple(v):
        try:
            return tuple(int(x) for x in str(v).split('.')[:3])
        except (TypeError, ValueError):
            return ()
    _lv, _rv = _vtuple(VERSION), _vtuple(remote_ver)
    if _lv and _rv and _rv < _lv:
        return {'cmd': 'update',
                'output': f'server advertises v{remote_ver}, older than local '
                          f'v{VERSION} — refusing to auto-downgrade', 'rc': 1}

    self_path = os.path.abspath(__file__)
    local_sha = self_sha256().lower()
    import hmac as _hmac
    if local_sha and _hmac.compare_digest(local_sha, remote_sha):
        return {'cmd': 'update', 'output': f'already current (v{VERSION})', 'rc': 0}

    try:
        data = _http_get_bytes_win(f'{server}/api/agent/win/download', timeout=90)
    except Exception as e:
        return {'cmd': 'update', 'output': f'download failed: {e}', 'rc': 1}
    actual_sha = hashlib.sha256(data).hexdigest().lower()
    if not _hmac.compare_digest(actual_sha, remote_sha):
        return {'cmd': 'update',
                'output': f'sha256 mismatch (got {actual_sha[:12]}…, expected {remote_sha[:12]}…) '
                          '— refusing to install', 'rc': 1}

    # Signature gate — fail-closed when a key is pinned or signed updates required.
    pubkey = _release_pubkey_win()
    pq_pub = _release_mldsa_pubkey_win()        # 8.0.3: None = not pinned; b'' = pinned but unusable (fails closed)
    if not pubkey and pq_pub is None and _require_signed_updates_win():
        return {'cmd': 'update',
                'output': 'require-signed-updates is set but no release.pub or release-mldsa.pub is pinned — '
                          'refusing an unsigned update', 'rc': 1}
    if pq_pub is None and _require_pq_signatures_win():
        return {'cmd': 'update',
                'output': 'require-pq-signatures is set but no release-mldsa.pub is pinned — refusing the update', 'rc': 1}
    if pubkey or pq_pub is not None:
        try:
            sig_obj = _http_get_json_win(f'{server}/api/agent/win/signature', timeout=15)
            sig_text = (sig_obj or {}).get('signature', '')
            pq_sig_text = (sig_obj or {}).get('mldsa_signature', '')
        except Exception as e:
            return {'cmd': 'update', 'output': f'signature required but unavailable: {e}', 'rc': 1}
        if pubkey:
            ok, detail = _verify_detached_sig_win(data, sig_text, pubkey,
                                                  (info.get('key_fingerprint') or ''))
            if not ok:
                return {'cmd': 'update', 'output': f'signature verification FAILED ({detail}) — refusing', 'rc': 1}
        if pq_pub is not None:
            ok, detail = _verify_pq_sig_win(data, pq_sig_text, pq_pub, PQ_CTX_RELEASE)
            if not ok:
                return {'cmd': 'update', 'output': f'ML-DSA-87 signature verification FAILED ({detail}) — refusing', 'rc': 1}
        # 7.4.9: the release is signed for ever, so a server an attacker holds could hand back an older one that still verifies.
        # The version inside the verified bytes counts, not the one the server advertises; a host's own file allows a rollback.
        _offered = _embedded_version(data)
        if _is_downgrade(VERSION, _offered) and not os.path.exists(os.path.join(_data_dir(), 'allow-downgrade')):
            return {'cmd': 'update',
                    'output': f'the signed release is v{_offered}, older than the running v{VERSION} — refusing '
                              '(create allow-downgrade in the RemotePower data folder on this host to allow a rollback)', 'rc': 1}

    # Atomic swap: write beside the target, os.replace (atomic on NTFS), harden ACL.
    try:
        tmp = self_path + '.rp-new'
        with open(tmp, 'wb') as f:
            f.write(data)
        os.replace(tmp, self_path)
    except Exception as e:
        try:
            os.unlink(self_path + '.rp-new')    # 7.5.0: a half-written copy is not left on a disk that is already short of room
        except OSError:
            pass
        return {'cmd': 'update', 'output': f'install write failed: {e}', 'rc': 1}

    # Re-launch the task so the NEW file runs. CRITICAL: the agent performing this
    # update IS the RemotePowerAgent task, so calling `schtasks /end` INLINE kills
    # THIS process before the `/run` on the next line executes → the task stops
    # with no trigger to restart it (its only trigger is AtStartup), and the host
    # goes offline until the next reboot. This was a real "went offline after an
    # agent update" bug. Instead, hand the restart to a DETACHED helper that
    # OUTLIVES our termination: it waits a few seconds (so this heartbeat can ship
    # the update result), ends the task — a no-op if we've already exited — then
    # runs it fresh with the swapped-in file. `ping` is the detached-safe sleep
    # (`timeout /t` needs a console stdin that a detached process lacks).
    _DETACHED = 0x00000008 | 0x00000200   # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    # Resolve the detached-sleep helper to an absolute System32 path — same
    # PATH-hijack hardening the file applies to sc/schtasks/icacls (a writable
    # PATH dir would otherwise run a planted ping.exe as SYSTEM at relaunch).
    _ping = _system_bin('ping')
    if _service_installed():
        # Under the Windows service, restart via the SCM: a detached helper stops
        # then starts the service (stop kills THIS process cleanly, start relaunches
        # the swapped-in file). Detached so it outlives our own termination.
        _sc = _system_bin('sc')
        _relaunch = (f'"{_ping}" -n 6 127.0.0.1 >nul & '
                     f'"{_sc}" stop {SVC_NAME} & "{_ping}" -n 2 127.0.0.1 >nul & '
                     f'"{_sc}" start {SVC_NAME}')
    else:
        # Scheduled-task path. CRITICAL: the agent performing this update IS the
        # RemotePowerAgent task, so calling `schtasks /end` INLINE kills THIS
        # process before `/run` executes → the task stops with no trigger to
        # restart it (only AtStartup), offline until reboot. Hand it to a DETACHED
        # helper that outlives our termination: wait, /end (a no-op if we already
        # exited), /run the swapped-in file. `ping` is the detached-safe sleep
        # (`timeout /t` needs a console stdin a detached process lacks).
        _sch = _system_bin('schtasks')
        _relaunch = (f'"{_ping}" -n 6 127.0.0.1 >nul & '
                     f'"{_sch}" /end /tn RemotePowerAgent & '
                     f'"{_ping}" -n 2 127.0.0.1 >nul & '
                     f'"{_sch}" /run /tn RemotePowerAgent')
    try:
        subprocess.Popen([_system_bin('cmd'), '/c', _relaunch],
                         creationflags=_DETACHED | getattr(subprocess, 'CREATE_NO_WINDOW', 0),
                         close_fds=True, stdin=subprocess.DEVNULL,
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass   # the file is swapped; a crash-exit still restarts via SCM/RestartInterval
    return {'cmd': 'update', 'output': f'updated to v{remote_ver} ({remote_sha[:12]}…); relaunching', 'rc': 0}


# ── v6.2.0: Windows file manager (files:) ─────────────────────────────────────
#
# Parity with the Linux file manager so the existing browser UI works against a
# Windows host. Same command wire-format (`files:<op>:<b64path>[:<b64content>]`)
# and same JSON result shape; Windows path semantics throughout.
#
# Confinement: an operator-overridable allowlist of roots (default: the dirs where
# data actually lives, never the OS/System roots), plus a realpath re-check so a
# junction/symlink can't redirect a read/write outside the allowlist. Reads are
# always allowed; every MUTATION is refused under audit (read-only) mode.
FILE_MGR_MAX_READ = 256 * 1024
FILE_MGR_MAX_WRITE = 512 * 1024
_FILE_MGR_DEFAULT_ROOTS = [r'C:\Users', r'C:\ProgramData', r'C:\inetpub', r'C:\Temp']
# Never expose the OS itself through the file manager, even if a root is misconfigured.
_FILE_MGR_DENY = (r'c:\windows', r'c:\program files\windowsapps')


def _file_mgr_roots_win():
    try:
        p = os.path.join(_data_dir(), 'file-roots')
        if os.path.exists(p):
            with open(p, 'r', encoding='utf-8') as f:
                roots = [ln.strip() for ln in f if ln.strip() and ':' in ln]
            if roots:
                return roots
    except Exception:
        pass
    return list(_FILE_MGR_DEFAULT_ROOTS)


def _file_mgr_allowed_win(path):
    """True iff `path` (absolute, normalized) is under an allowlisted root and not
    under a denied prefix. Case-insensitive — Windows paths are."""
    rp = os.path.normpath(path).casefold()
    for d in _FILE_MGR_DENY:
        d = os.path.normpath(d).casefold()
        if rp == d or rp.startswith(d + os.sep):
            return False
    for r in _file_mgr_roots_win():
        r = os.path.normpath(r).casefold()
        if rp == r or rp.startswith(r + os.sep):
            return True
    return False


# 8.0.2 (SECURITY): the handler resolved a path with realpath, checked the answer against the roots and then opened the resolved STRING. Windows resolves a string again at
# every open, and a standard user who owns a folder on the way (a profile, a folder under ProgramData) can swap it for a junction in between, which needs no privilege:
# the agent, which runs as SYSTEM, then read, wrote, deleted or made folders wherever the junction pointed. Python on Windows has no open relative to a folder and no
# O_NOFOLLOW, so the Linux fix (a descriptor for each folder on the way) cannot be copied. What is done here instead:
#   1. a link, a junction or a mount point at the allowlisted root or anywhere below it is refused (`_fm_chain` looks at every name with lstat). The last name may be a link
#      only for a delete and for an upload that may not overwrite, where it is what is removed or what counts as taken;
#   2. a file is opened, and before a byte is read or written the agent asks Windows where the handle really is (`_fm_final_path`). It must be the path that was opened, inside the
#      roots and outside the deny list. A swap that lands after the look in 1 ends here, and no answer is a refusal;
#   3. a write goes to a temporary file with a random name that is created exclusively, is checked as in 2, and is looked at again (the folder and the handle) before it is
#      renamed over the target;
#   4. a listing, a mkdir and a delete have no handle to ask. They look at the path before and after (a listing after each entry), a mkdir and a delete ask whether the folder
#      they made or the name they removed is where the path leads, and they say so when a folder on the way changed. That narrows the window and does not close it: a swap
#      that is made and undone in the instant between two looks cannot be seen on Windows.
# Not run on a real host: the one Windows call (`_fm_final_path`) is written from its documentation and was checked with a stand-in. The rest runs on any system.
_FM_REPARSE = 0x400                 # FILE_ATTRIBUTE_REPARSE_POINT: a link, a junction or a mount point, and some files that only hold their own data
_FM_DIRECTORY = 0x10                # FILE_ATTRIBUTE_DIRECTORY
_FM_SURROGATE = 0x20000000          # bit 29 of a reparse tag: the point stands for another name (a symbolic link, a junction, a mount point)
_FM_TMP = '.rp-tmp-'                # the temporary file of a write is <name>.rp-tmp-<16 hex digits>
_FM_ERR_LINK = 'a link or junction on the way to this path, so nothing was done'
_FM_ERR_LOOK = 'a folder on the way to this path could not be looked at, so nothing was done'
_FM_ERR_WHERE = 'the agent could not confirm where the file is, so nothing was done'
_FM_ERR_ESCAPED = 'the file is not where its path says it is (a link or junction was put in the way), so nothing was done'
_FM_ERR_MOVED = 'a folder on the way to this path changed while the agent worked, so nothing was done'
_FM_ERR_AFTER = 'a folder on the way to this path changed while the agent worked, so the change may have been made somewhere else: check the host'
_FM_ERR_CHANGED = 'the file changed while it was read, so nothing is shown'
_FM_ERR_TAKEN = 'file exists (overwrite not permitted)'


class _FmRefused(Exception):
    """A file manager request that was refused: the text is the answer."""


def _fm_is_link(st):
    """True for what sends a path somewhere else: a symbolic link and, on Windows, a junction, a mount point or any other reparse point that stands for a name (the name-surrogate
    bit of its tag). A reparse point of another kind (a OneDrive placeholder, a deduplicated or compressed file) holds the file's own data and does not redirect a path, so it is
    not refused. A reparse point whose tag cannot be read counts as a link: the check fails closed."""
    if stat.S_ISLNK(st.st_mode):
        return True
    if not getattr(st, 'st_file_attributes', 0) & _FM_REPARSE:
        return False
    tag = getattr(st, 'st_reparse_tag', 0)
    return not tag or bool(tag & _FM_SURROGATE)


def _fm_is_dir_link(st):
    """True for a link that stands for a folder (a junction, a mount point, a symbolic link made for a folder): it is removed with rmdir, a link to a file with remove."""
    return bool(getattr(st, 'st_file_attributes', 0) & _FM_DIRECTORY) or stat.S_ISDIR(st.st_mode)


def _fm_strip_prefix(path):
    r"""A final path without the prefix Windows puts on it: `\\?\C:\x` is `C:\x` and `\\?\UNC\server\share\x` is `\\server\share\x`. Anything else is returned as it is (a volume
    without a drive letter is left alone, and is not under any root)."""
    if path[:8].upper() == '\\\\?\\UNC\\':
        return '\\\\' + path[8:]
    if path[:4] == '\\\\?\\' and path[5:6] == ':':
        return path[4:]
    return path


def _fm_final_path(fd):
    """Where Windows says the open file `fd` really is, as an ordinary path, or None when that cannot be had (the call fails, or this is not Windows).

    Not run on a real host: this is the one place the file manager calls Windows. It asks GetFinalPathNameByHandleW (kernel32) for the path of the handle behind the descriptor, in
    the form of a drive letter and a normalized name (flags 0), and grows the buffer once when the path is longer than the first guess. Every caller treats None as a refusal."""
    try:
        import ctypes
        import msvcrt
        handle = msvcrt.get_osfhandle(fd)
        query = ctypes.WinDLL('kernel32').GetFinalPathNameByHandleW
        query.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32]
        query.restype = ctypes.c_uint32
        size = 1024
        for _ in range(2):
            buf = ctypes.create_unicode_buffer(size)
            got = query(handle, buf, size, 0)
            if got == 0:
                return None
            if got < size:
                return _fm_strip_prefix(buf.value)
            size = got + 1              # too small: the answer is the size that is needed, with the end mark
    except Exception:
        pass
    return None


def _fm_same_path(a, b):
    """True when two paths name the same place by their text: normalized, and compared without regard to case as Windows does."""
    return os.path.normpath(a).casefold() == os.path.normpath(b).casefold()


def _fm_steps(path):
    """The names to look at on the way to `path`: the outermost allowlisted root that holds it, and each name below that root down to `path` itself. Where roots overlap the
    outermost counts, so that a link between the two is seen. None when no root holds `path`."""
    norm = os.path.normpath(path)
    key = norm.casefold()
    parts = norm.split(os.sep)
    best = None                                 # (the number of names in the root, the root as normalized)
    for r in _file_mgr_roots_win():
        rn = os.path.normpath(r)
        rk = rn.casefold()
        if key == rk or key.startswith(rk + os.sep):
            here = len(rn.rstrip(os.sep).split(os.sep))
            if best is None or here < best[0]:
                best = (here, rn)
    if best is None:
        return None
    return [best[1]] + [os.sep.join(parts[:i]) for i in range(best[0] + 1, len(parts) + 1)]


def _fm_chain(path, leaf_link_ok=False):
    """None when no name from the allowlisted root down to `path` is a link, a junction or a mount point; else the sentence to answer with. A name that is not there ends the
    look (what comes after it is made by the agent), any other failure to look is a refusal. The last name may be a link when `leaf_link_ok` is set. The root is looked at too,
    since a standard user can make one that does not exist yet (C:\\Temp); what is above the root is the administrator's and is not looked at, so a root should not be a folder
    that others can rename or whose parent they can write. A path that no root holds has nothing to look at here: the callers have checked the allowlist."""
    steps = _fm_steps(path)
    if not steps:
        return None
    last = len(steps) - 1
    for i, step in enumerate(steps):
        try:
            st = os.lstat(step)
        except (FileNotFoundError, NotADirectoryError):
            return None
        except OSError:
            return _FM_ERR_LOOK
        if _fm_is_link(st) and not (leaf_link_ok and i == last):
            return _FM_ERR_LINK
    return None


def _fm_ident(path):
    """What names a folder now: (volume, file number, is a link), or None when it is not there. Taken before and after an operation, a different answer is a folder that was swapped."""
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return (st.st_dev, st.st_ino, _fm_is_link(st))


def _fm_moved(path, before):
    """None while the folder `path` is what it was when `before` (its `_fm_ident`) was taken: nothing from the root down to it is a link, and it has the same volume and file
    number. Otherwise the sentence to answer with."""
    return _fm_chain(path) or (None if _fm_ident(path) == before else _FM_ERR_MOVED)


def _fm_where_error(where, expected):
    """None when `where` (what `_fm_final_path` said) is `expected` and the allowlist and the deny list allow it; else the sentence to answer with. No answer is a refusal."""
    if not where:
        return _FM_ERR_WHERE
    if not _file_mgr_allowed_win(where) or not _fm_same_path(where, expected):
        return _FM_ERR_ESCAPED
    return None


def _fm_same_file(fd, path):
    """True when `path` still names the file `fd` is (volume and file number) and is not a link. Where Windows does not say which file it is (a number of zero on either side) the
    check for a link is what is left."""
    try:
        a, b = os.fstat(fd), os.lstat(path)
    except OSError:
        return False
    if _fm_is_link(b):
        return False
    if not (a.st_dev and a.st_ino and b.st_dev and b.st_ino):
        return True
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def _fm_alarm(what, path):
    """A refusal that looks like a person at work on a folder (a link where there was none, a file that is not where it was opened): the agent's log keeps it."""
    try:
        log.warning('file manager: %s (%r)', what, str(path)[:240])
    except Exception:
        pass


def _fm_drop_tmp(tmp, where, parent, before):
    """Take a temporary file away after a refusal or an error. `where` is the system's own answer for the open file just before it was closed: its path as it is now, which names
    the file exactly even after its folder was renamed. The name the file was made with is used only while the folder is still the one it was; after a swap that name leads
    somewhere else, and nothing is removed by it."""
    names = [where] if where else []
    if _fm_moved(parent, before) is None:
        names.append(tmp)
    for name in names:
        try:
            os.unlink(name)
        except OSError:
            pass


def _fm_list(real):
    """The entries of the folder `real` (at most 2000, by name). Nothing is shown when the folder changed while it was scanned. There is no handle to ask for a folder, so a swap that
    is undone before the agent looks again cannot be seen; the folder is looked at again right after each entry is read, so that what could get through is one entry."""
    why = _fm_chain(real)
    if why:
        raise _FmRefused(why)
    before = _fm_ident(real)
    try:
        names = sorted(os.listdir(real))[:2000]
    except Exception as e:
        raise _FmRefused(str(e)[:200])
    entries = []
    for nm in names:
        try:
            st = os.lstat(os.path.join(real, nm))
        except Exception:
            continue
        if _fm_ident(real) != before:
            _fm_alarm(_FM_ERR_MOVED, real)
            raise _FmRefused(_FM_ERR_MOVED)
        try:
            kind = 'link' if _fm_is_link(st) else ('dir' if stat.S_ISDIR(st.st_mode) else 'file')
            entries.append({'name': nm, 'type': kind, 'size': st.st_size,
                            'mtime': int(st.st_mtime), 'mode': ''})
        except Exception:
            continue
    why = _fm_moved(real, before)
    if why:
        _fm_alarm(why, real)
        raise _FmRefused(_FM_ERR_MOVED)
    return entries


def _fm_read(real):
    """(the first FILE_MGR_MAX_READ + 1 bytes of the file `real` at most, its size). The handle is asked where it is before a byte is read, and the name must still be the file that
    was read when the read is done, or nothing is returned."""
    why = _fm_chain(real)
    if why:
        raise _FmRefused(why)
    f = _open_regular(real)
    if f is None:
        raise _FmRefused('not a regular file')
    with f:
        why = _fm_where_error(_fm_final_path(f.fileno()), real)
        if why:
            _fm_alarm(why, real)
            raise _FmRefused(why)
        data = f.read(FILE_MGR_MAX_READ + 1)
        size = os.fstat(f.fileno()).st_size
        if not _fm_same_file(f.fileno(), real) or _fm_chain(real):
            _fm_alarm(_FM_ERR_CHANGED, real)
            raise _FmRefused(_FM_ERR_CHANGED)
    return data, size


def _fm_put(real, payload, may_replace):
    """Write `payload` as the file `real` through a temporary file in the same folder, which replaces `real` in one step. With `may_replace` unset a name that is taken (a link that
    leads nowhere included) is refused. Raises _FmRefused, or OSError for what the system says, and takes the temporary file away when it does."""
    why = _fm_chain(real, leaf_link_ok=not may_replace)
    if why:
        raise _FmRefused(why)
    if not may_replace and os.path.lexists(real):
        raise _FmRefused(_FM_ERR_TAKEN)
    parent = os.path.dirname(real)
    before = _fm_ident(parent)
    tmp = real + _FM_TMP + os.urandom(8).hex()
    f = open(tmp, 'xb')                     # random and exclusive: nobody knows the name in time to plant a file or a link at it, and a name that is taken is never reused
    done = False
    try:
        why = _fm_where_error(_fm_final_path(f.fileno()), tmp)
        if why:
            _fm_alarm(why, tmp)
            raise _FmRefused(why)           # no byte has gone in
        f.write(payload)
        f.flush()
        why = _fm_moved(parent, before) or _fm_where_error(_fm_final_path(f.fileno()), tmp)
        if why:
            _fm_alarm(why, tmp)
            raise _FmRefused(why)
        done = True
    finally:
        now = None
        if not done:
            try:
                now = _fm_final_path(f.fileno())
                if now and not _fm_same_file(f.fileno(), now):
                    now = None                  # the answer names some other file: it is not removed
            except Exception:
                now = None
        f.close()
        if not done:
            _fm_drop_tmp(tmp, now, parent, before)
    try:
        if may_replace:
            os.replace(tmp, real)
        else:
            os.rename(tmp, real)            # Windows refuses a name that has appeared since the look above
    except FileExistsError:
        _fm_drop_tmp(tmp, None, parent, before)
        raise _FmRefused(_FM_ERR_TAKEN)
    except BaseException:
        _fm_drop_tmp(tmp, None, parent, before)
        raise
    why = _fm_moved(parent, before)
    if why:
        _fm_alarm(why, real)
        raise _FmRefused(_FM_ERR_AFTER)


def _fm_mkdir(real):
    """Make the folder `real` and the ones above it that are missing. There is no handle to ask for a folder: the path is looked at before and after, and the folder that was the
    deepest one there before is compared by its volume and file number."""
    why = _fm_chain(real)
    if why:
        raise _FmRefused(why)
    anchor = real
    while not os.path.lexists(anchor):
        up = os.path.dirname(anchor)
        if up == anchor:
            break
        anchor = up
    before = _fm_ident(anchor)
    os.makedirs(real, exist_ok=True)
    # A swap that is undone before the look below cannot be seen in the path, but the folder that was made is then not where the path leads, and that is.
    why = _fm_moved(anchor, before) or _fm_chain(real) or (None if os.path.isdir(real) else _FM_ERR_MOVED)
    if why:
        _fm_alarm(why, real)
        raise _FmRefused(_FM_ERR_AFTER)


def _fm_delete(real):
    """Remove the name `real`: an empty folder, a file, or a link, which goes without what it points at being touched. Looked at before and after, as mkdir is."""
    why = _fm_chain(real, leaf_link_ok=True)
    if why:
        raise _FmRefused(why)
    parent = os.path.dirname(real)
    before = _fm_ident(parent)
    st = os.lstat(real)
    if _fm_is_link(st):
        (os.rmdir if _fm_is_dir_link(st) else os.remove)(real)     # neither follows the link it removes
    elif stat.S_ISDIR(st.st_mode):
        os.rmdir(real)                      # empty dirs only
    else:
        os.remove(real)
    # As in mkdir: a swap that is undone before the look cannot be seen in the path, but a name that is still there after it was removed was not the one that went.
    why = _fm_moved(parent, before) or (_FM_ERR_MOVED if os.path.lexists(real) else None)
    if why:
        _fm_alarm(why, real)
        raise _FmRefused(_FM_ERR_AFTER)


def _handle_file_op_win(cmd):
    """Execute a `files:` op → cmd_output dict with a JSON `output`. Never raises."""
    import base64 as _b64
    res, rc = {}, 0
    try:
        # v7.0.2: maxsplit is 4, not 3. `upload` is the only op with FIVE
        # parts (files:upload:<b64path>:<b64bytes>:<overwrite>), and at
        # maxsplit=3 the flag stayed glued to the payload: bits[3] came through
        # as 'MTIzNDU=:1', which either fails to decode or — when the length
        # happens to land right — decodes one byte LONG and writes a corrupted
        # file. bits[4] could never exist either, so overwrite=true was always
        # read as false. Every other op has four parts or fewer and is
        # unaffected.
        bits = cmd.split(':', 4)
        op = bits[1] if len(bits) > 1 else ''
        raw_path = (_b64.urlsafe_b64decode(bits[2]).decode('utf-8', 'replace')
                    if len(bits) > 2 else '')
        logical = os.path.normpath(raw_path)
        if not os.path.isabs(logical) or not _file_mgr_allowed_win(logical):
            return {'cmd': cmd, 'rc': 1,
                    'output': json.dumps({'error': 'path is outside the allowlisted roots'})}
        if op in ('write', 'mkdir', 'delete', 'upload') and _audit_mode():
            return {'cmd': cmd, 'rc': 126,
                    'output': json.dumps({'error': 'agent is in audit (read-only) mode'})}
        # v7.0.2: honour the overwrite flag, which this agent ignored — it
        # refused every existing path outright, so an operator who ticked
        # "overwrite" on a Windows host got "overwrite not permitted" and
        # nothing to explain why the same action worked on Linux.
        allow_overwrite = len(bits) > 4 and bits[4] == '1'
        # 8.0.2 (SECURITY): see the block comment above. The path is looked at name by name before it is resolved, and the answer has to be the path that was asked for.
        # The last name is resolved too, except where it is what is removed or what counts as taken: there it is seen as the link it is and never followed.
        # What is then opened, written or removed is checked again by the operation itself.
        leaf_link_ok = op == 'delete' or (op == 'upload' and not allow_overwrite)
        why = _fm_chain(logical, leaf_link_ok=leaf_link_ok)
        if why:
            raise _FmRefused(why)
        real = (os.path.join(os.path.realpath(os.path.dirname(logical)), os.path.basename(logical)) if leaf_link_ok
                else os.path.realpath(logical))
        if not _file_mgr_allowed_win(real):
            return {'cmd': cmd, 'rc': 1,
                    'output': json.dumps({'error': 'resolved path escapes the allowlisted roots'})}
        if not _fm_same_path(real, logical):
            raise _FmRefused(_FM_ERR_LINK)      # a link, a junction or a short name above the last name: the path does not lead where it says

        if op == 'list':
            res = {'path': logical, 'entries': _fm_list(real)}
        elif op == 'read':
            data, size = _fm_read(real)
            truncated = len(data) > FILE_MGR_MAX_READ
            data = data[:FILE_MGR_MAX_READ]
            try:
                text, binary = data.decode('utf-8'), False
            except UnicodeDecodeError:
                text, binary = '', True
            res = {'path': logical, 'binary': binary, 'truncated': truncated,
                   'size': size, 'content': text}
            if binary:
                res['content_b64'] = _b64.b64encode(data).decode('ascii')
        elif op == 'write':
            content = (_b64.urlsafe_b64decode(bits[3]).decode('utf-8', 'replace')
                       if len(bits) > 3 else '')
            enc = content.encode('utf-8', 'replace')
            if len(enc) > FILE_MGR_MAX_WRITE:
                return {'cmd': cmd, 'rc': 1,
                        'output': json.dumps({'error': f'content exceeds {FILE_MGR_MAX_WRITE} bytes'})}
            _fm_put(real, enc, True)
            res = {'path': logical, 'written': len(enc)}
        elif op == 'upload':
            raw = _b64.urlsafe_b64decode(bits[3]) if len(bits) > 3 else b''
            if len(raw) > 8 * 1024 * 1024:
                return {'cmd': cmd, 'rc': 1, 'output': json.dumps({'error': 'upload too large'})}
            _fm_put(real, raw, allow_overwrite)
            res = {'path': logical, 'uploaded': len(raw)}
        elif op == 'mkdir':
            _fm_mkdir(real)
            res = {'path': logical, 'created': True}
        elif op == 'delete':
            _fm_delete(real)
            res = {'path': logical, 'deleted': True}
        else:
            rc, res = 1, {'error': f'unknown file op: {op}'}
    except _FmRefused as e:
        rc, res = 1, {'error': str(e)}
    except Exception as e:
        rc, res = 1, {'error': str(e)[:300]}
    return {'cmd': cmd, 'rc': rc, 'output': json.dumps(res)}


# ── v6.2.0: Windows services (enumerate + control) ────────────────────────────
#
# Parity with the Linux agent's watched-service reporting and svc: command.
# The server pushes `watched_services` (a list of service names) in the heartbeat
# response, we report their state in the SAME {unit, active, sub, since} shape the
# server already ingests, and it maps Windows states onto its systemd vocabulary:
#   Running               → 'active'   (OK)
#   StartPending/StopPending → 'activating'  (OK-ish, in flight)
#   Stopped / Paused / …  → 'inactive' (warning — a watched service is down)
# Windows has no "failed" state, so we never fabricate the systemd 'failed' that
# the server escalates to CRITICAL — a stopped watched service is a warning, which
# is the honest severity.
_watched_services = []          # updated from each heartbeat response
_watched_files = []             # v6.2.0: drift — updated from each heartbeat response
_WIN_SVC_STATE = {
    'running': 'active', 'startpending': 'activating', 'stoppending': 'activating',
    'stopped': 'inactive', 'paused': 'inactive', 'pausepending': 'inactive',
    'continuepending': 'activating',
}
# Get-Service objects, one JSON line each: Name, Status, DisplayName.
_SVC_PS = (
    "$ErrorActionPreference='SilentlyContinue';"
    "$names={NAMES};"
    "foreach($n in $names){"
    "  $s=Get-Service -Name $n -ErrorAction SilentlyContinue;"
    "  if($s){"
    "    [pscustomobject]@{name=$n;canonical=$s.Name;status=$s.Status.ToString()}|ConvertTo-Json -Compress"
    "  } else {"
    "    [pscustomobject]@{name=$n;canonical='';status='NotFound'}|ConvertTo-Json -Compress"
    "  }"
    "}"
)


# PowerShell reads four typographic quotes as single quotes as well as the ASCII one: U+2018, U+2019, U+201A and U+201B.
# A string in '...' ends at any of them unless it is doubled, so escaping only the ASCII apostrophe left a hole: a service
# name of  x<U+2019>;<any command>;<U+2018>  closed the literal and ran the command as SYSTEM. Every one of them is doubled
# here. (Measured with PowerShell 7: the doubled forms read back as the original text, the undoubled one ran the command.)
_PS_SINGLE_QUOTES = "'\u2018\u2019\u201a\u201b"


def _ps_single_quote(s):
    """Escape a string for a PowerShell single-quoted literal: every quote character is doubled, ASCII or typographic."""
    out = str(s)
    for q in _PS_SINGLE_QUOTES:
        out = out.replace(q, q + q)
    return "'" + out + "'"


def get_services(watched_units):
    """Report the state of each watched Windows service. Returns
    [{unit, active, sub, since, canonical}, ...] — the shape the server ingests.

    The names came from the server's validated config; we still pass them as
    PowerShell single-quoted literals (never string-concatenated into a command),
    so there is nothing to inject even if a name were hostile.
    """
    if not watched_units:
        return []
    units = [str(u) for u in watched_units[:50] if str(u).strip()]
    if not units:
        return []
    names_ps = '@(' + ','.join(_ps_single_quote(u) for u in units) + ')'
    ps = _SVC_PS.replace('{NAMES}', names_ps)
    try:
        r = subprocess.run([_powershell_bin(), '-NoProfile', '-NonInteractive', '-Command', ps],
                           capture_output=True, text=True, timeout=30,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except Exception:
        return []
    out = []
    for line in (r.stdout or '').splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except Exception:
            continue
        name = str(obj.get('name') or '')
        if not name:
            continue
        status = str(obj.get('status') or '').lower()
        active = _WIN_SVC_STATE.get(status, 'unknown')
        entry = {'unit': name, 'active': active, 'sub': str(obj.get('status') or ''),
                 'since': 0}
        canonical = str(obj.get('canonical') or '')
        if canonical and canonical != name:
            entry['canonical'] = canonical
        out.append(entry)
    return out


def _run_service_action_win(cmd):
    """svc:<action>:<unit> — Start/Stop/Restart-Service via fixed argv-ish PS (no
    shell string-building; the unit is a single-quoted PS literal)."""
    try:
        _, action, unit = cmd.split(':', 2)
    except ValueError:
        return {'cmd': cmd, 'output': 'malformed service action', 'rc': 2}
    verb = {'restart': 'Restart-Service', 'start': 'Start-Service',
            'stop': 'Stop-Service'}.get(action)
    if not verb or not unit.strip():
        return {'cmd': cmd, 'output': 'refused: bad action/unit', 'rc': 2}
    ps = (f"$ErrorActionPreference='Stop';"
          f"{verb} -Name {_ps_single_quote(unit)} -Force;"
          f"'{action} ok'")
    try:
        r = subprocess.run([_powershell_bin(), '-NoProfile', '-NonInteractive', '-Command', ps],
                           capture_output=True, text=True, timeout=90,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        out = ((r.stdout or '') + (r.stderr or '')).strip() or f'{action} {unit} -> rc {r.returncode}'
        return {'cmd': cmd, 'output': out[:4000], 'rc': r.returncode}
    except Exception as e:
        return {'cmd': cmd, 'output': f'{type(e).__name__}: {e}', 'rc': 1}


# ── v6.2.0: Windows processes (list + kill) ───────────────────────────────────
def get_top_processes(limit=15):
    """Top processes by memory (RSS). Returns (top_list, name_set) where top_list
    is [{pid, name, cpu, mem_mb}] and name_set is the deduped names for the
    server-side `process` custom-check (which reads sysinfo.proc_names). Needs
    psutil; returns ([], []) without it."""
    try:
        import psutil
    except Exception:
        return [], []
    procs = []
    names = set()
    # v6.2.0: emit the SAME {pid,name,cpu,mem} shape (cpu% + memory PERCENT) the
    # Linux agent sends — the server sanitizer keeps `cpu`/`mem`, not `mem_mb`, so
    # a Windows-specific `mem_mb` key was silently dropped and the drawer rendered
    # every process at 0% memory. cpu_percent(None) is non-blocking (unprimed here,
    # so first sample reads ~0 — acceptable for a top-N snapshot).
    for p in psutil.process_iter(['pid', 'name', 'memory_percent', 'cpu_percent']):
        try:
            info = p.info
            nm = info.get('name') or ''
            if nm:
                names.add(nm)
            procs.append({'pid': info.get('pid'), 'name': nm,
                          'cpu': round(info.get('cpu_percent') or 0, 1),
                          'mem': round(info.get('memory_percent') or 0, 2)})
        except Exception:
            continue
    procs.sort(key=lambda x: x.get('mem') or 0, reverse=True)
    return procs[:limit], sorted(names)


def _run_process_kill_win(cmd):
    """kill:<SIG>:<pid> — terminate a PID. The server sends POSIX signal names
    (TERM/KILL/…) which have no meaning on Windows; we map ANY of them to a
    terminate (taskkill /PID), and refuse pid<=4 (System/Idle/csrss range)."""
    try:
        _, _sig, pid_s = cmd.split(':', 2)
        pid = int(pid_s)
    except ValueError:
        return {'cmd': cmd, 'output': 'malformed kill command', 'rc': 2}
    if pid <= 4:
        return {'cmd': cmd, 'output': 'refused: system pid', 'rc': 2}
    # /F force, /T with children. taskkill is a System32 tool → absolute path.
    try:
        r = subprocess.run([_system_bin('taskkill'), '/PID', str(pid), '/F', '/T'],
                           capture_output=True, text=True, timeout=30,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        out = ((r.stdout or '') + (r.stderr or '')).strip() or f'taskkill {pid} -> {r.returncode}'
        return {'cmd': cmd, 'output': out[:2000], 'rc': r.returncode}
    except Exception as e:
        return {'cmd': cmd, 'output': f'{type(e).__name__}: {e}', 'rc': 1}


_WU_ERROR_MARK = 'RP_WU_ERROR:'


def _parse_wu_titles(stdout):
    """Parse one-title-per-line output from the Windows Update searcher into a
    clean list. Pure — unit-testable off-Windows."""
    return [ln.strip() for ln in (stdout or '').splitlines()
            if ln.strip() and not ln.strip().startswith(_WU_ERROR_MARK)][:200]


_WU_RESULTS = {0: 'not_started', 1: 'in_progress', 2: 'succeeded', 3: 'succeeded_with_errors', 4: 'failed', 5: 'aborted'}
_WU_OPERATIONS = {1: 'install', 2: 'uninstall'}
_WU_SEVERITIES = ('critical', 'important', 'moderate', 'low')
_WU_KB = re.compile(r'^(?:KB)?([0-9]{5,8})$', re.I)
_WU_KB_IN_TITLE = re.compile(r'\bKB([0-9]{5,8})\b', re.I)
_WU_ISO = re.compile(r'^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})')


def _wu_text(value, limit):
    """One line of at most `limit` characters from a value of the search, with the control characters taken out. '' for what is not text."""
    if not isinstance(value, str):
        return ''
    return ' '.join(re.sub(r'[\x00-\x1f\x7f]', ' ', value).split())[:limit]


def _wu_kbs(value, title=''):
    """The KB numbers of an update: the ones Windows Update lists for it ('5034123', 'KB5034123', separated by commas), else the ones its title names. At most 6. Pure."""
    found = []
    for part in re.split(r'[,;\s]+', value if isinstance(value, str) else ''):
        m = _WU_KB.match(part.strip())
        if m and m.group(1) not in found:
            found.append(m.group(1))
    if not found:
        for m in _WU_KB_IN_TITLE.finditer(title if isinstance(title, str) else ''):
            if m.group(1) not in found:
                found.append(m.group(1))
    return found[:6]


def _wu_epoch(text):
    """Seconds since 1970 of an ISO 8601 time in UTC as PowerShell writes it ('2026-11-20T08:15:30.1234567Z'); 0 when it is not one. Pure."""
    m = _WU_ISO.match(text.strip()) if isinstance(text, str) else None
    if not m:
        return 0
    import calendar
    try:
        return max(0, calendar.timegm(tuple(int(g) for g in m.groups())))
    except (ValueError, OverflowError):
        return 0


def _wu_row(line):
    """The object a line of the search holds, or None."""
    try:
        row = json.loads(line)
    except ValueError:
        return None
    return row if isinstance(row, dict) else None


def _parse_wu_detail(stdout):
    """{'titles', 'updates', 'history'} from the answer of _WU_PS. Pure.

    `titles` are the pending updates in the order the search gave them (all of them, at most 200, definition updates among them: the caller decides what counts).
    `updates` say more of each: title, kb (numbers), severity (critical, important, moderate, low or unspecified), categories, size (bytes, when Windows Update knows
    it) and downloaded. `history` is the history Windows Update keeps, newest first: title, kb, at (seconds), result (succeeded, succeeded_with_errors, failed,
    aborted, in_progress, not_started or unknown) and operation (install, uninstall or other). A line that is not JSON is the title of an update and nothing more, as
    the search wrote them before it said more, and the line of an error is not read."""
    titles, updates, history = [], [], []
    for raw in (stdout or '').splitlines():
        line = raw.strip()
        if not line or line.startswith(_WU_ERROR_MARK):
            continue
        if line.startswith(_WU_HIST_MARK):
            row = _wu_row(line[len(_WU_HIST_MARK):])
            if row is None:
                continue
            title = _wu_text(row.get('t'), 200)
            if not title:
                continue
            res, op = row.get('r'), row.get('o')
            history.append({
                'title': title,
                'kb': _wu_kbs('', title),
                'at': _wu_epoch(row.get('d')),
                'result': _WU_RESULTS.get(res, 'unknown') if isinstance(res, int) and not isinstance(res, bool) else 'unknown',
                'operation': _WU_OPERATIONS.get(op, 'other') if isinstance(op, int) and not isinstance(op, bool) else 'other',
            })
            continue
        row = _wu_row(line)               # a line that is not a JSON object is a title
        title = _wu_text(row.get('t'), 200) if row is not None else _wu_text(line, 200)
        if not title or len(titles) >= 200:
            continue
        titles.append(title)
        if row is None:
            updates.append({'title': title, 'kb': _wu_kbs('', title), 'severity': 'unspecified', 'categories': []})
            continue
        sev = _wu_text(row.get('s'), 20).lower()
        size = row.get('z')
        item = {
            'title': title,
            'kb': _wu_kbs(row.get('kb'), title),
            'severity': sev if sev in _WU_SEVERITIES else 'unspecified',
            'categories': [c for c in (_wu_text(x, 40) for x in str(row.get('c') or '').split(';')) if c][:4],
        }
        if isinstance(size, (int, float)) and not isinstance(size, bool) and 0 <= size <= 2 ** 40:
            item['size'] = int(size)
        if isinstance(row.get('d'), bool):
            item['downloaded'] = row['d']
        updates.append(item)
    history.sort(key=lambda h: -h['at'])
    return {'titles': titles, 'updates': updates, 'history': history}


# PowerShell: pending (not-installed, not-hidden) Windows Updates, one JSON line each (t title, kb the KB numbers, s the severity
# Microsoft gives it, c its categories, z the size of the download in bytes, d whether it is downloaded already), then what
# Windows Update's own history holds, one line each behind RP_WU_HIST: (t title, d the time in UTC, r the result code, o the
# operation). The history is asked for inside a block of its own with a `trap{continue}`: a search that worked is not a failure
# because the history could not be read. A `try` catches every terminating error inside it, whatever $ErrorActionPreference says,
# so the preference alone would not do, and a second `catch` would not either: the one `catch` below stays the only one (the
# tests read the script at it).
# A search that fails prints one line, RP_WU_ERROR:<the HRESULT as 8 hex digits>:<the PowerShell error category>, and exits
# with 3. The agent turns those into one word (_wu_error_class) and never sends the text of an error: it is in the language
# of the host and can name paths and accounts. The HRESULT is read from the innermost exception, because a COM call is wrapped
# in a MethodInvocationException that carries a generic one.
_WU_HIST_MARK = 'RP_WU_HIST:'
_WU_HISTORY_READ = 100      # entries of the history the script asks for; the definition updates among them are dropped and MAX_WU_HISTORY kept
MAX_WU_UPDATES = 50         # pending updates one report lists; `upgradable` still counts all of them
MAX_WU_HISTORY = 40         # entries of the history one report lists, newest first
_WU_PS = (
    "$ErrorActionPreference='Stop';"
    "try{"
    "$s=New-Object -ComObject Microsoft.Update.Session;"
    "$u=$s.CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0').Updates;"
    "$u | ForEach-Object { [pscustomobject]@{t=[string]$_.Title;kb=(@($_.KBArticleIDs) -join ',');"
    "s=[string]$_.MsrcSeverity;c=(@($_.Categories | ForEach-Object { $_.Name }) -join ';');"
    "z=[int64]$_.MaxDownloadSize;d=[bool]$_.IsDownloaded} | ConvertTo-Json -Compress };"
    "& { trap{continue};$ErrorActionPreference='SilentlyContinue';$q=$s.CreateUpdateSearcher();$n=[int]$q.GetTotalHistoryCount();"
    "if($n -gt 0){ $q.QueryHistory(0,[Math]::Min($n," + str(_WU_HISTORY_READ) + ")) | ForEach-Object {"
    "'" + _WU_HIST_MARK + "'+([pscustomobject]@{t=[string]$_.Title;d=$_.Date.ToUniversalTime().ToString('o');"
    "r=[int]$_.ResultCode;o=[int]$_.Operation} | ConvertTo-Json -Compress) } } }"
    "}catch{"
    "$e=$_.Exception;while($e.InnerException){$e=$e.InnerException};"
    "Write-Output ('" + _WU_ERROR_MARK + "'+('{0:X8}' -f [int]$e.HResult)+':'+$_.CategoryInfo.Category);"
    "exit 3}"
)


def _is_definition_update(title):
    """True for the title of a Defender definition update, and for nothing else. The server keeps the same rule
    (windows_host.is_definition_update) and a test holds the two to one table of titles.

    A definition update is a signature file that Windows Update offers several times a day. It is not a patch
    anyone schedules, so counting it put one or two pending updates on every Windows host at all times. Windows
    names them like this:
      Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.405.1070.0)
      Definition Update for Windows Defender Antivirus - KB2267602 (Definition 1.243.123.0)
      Definition Update for Windows Defender - KB915597 (Definition 1.171.123.0)
    The Defender platform update (KB4052623, "... antimalware platform") is a program update and is not matched."""
    text = str(title or '').lower()
    if 'security intelligence update' in text or 'kb2267602' in text:
        return True
    return 'definition update for' in text and ('defender' in text or 'antivirus' in text)


# What the HRESULT of a failed search says, in the one word the server stores. A code that is not listed is
# 'unknown'. Windows Update's own codes are 0x8024xxxx, WinINet's are 0x80072Exx/0x80072Fxx.
_WU_HRESULT_CLASS = {
    # the caller may not search: E_ACCESSDENIED, HTTP 401 and 403 from an update server
    0x80070005: 'access', 0x80244017: 'access', 0x80244018: 'access',
    # nothing answered in time: ERROR_TIMEOUT, WinINet's timeout, HTTP 408
    0x800705B4: 'timeout', 0x80072EE2: 'timeout', 0x8024401C: 'timeout',
    # the update service is disabled, not running or does not answer: service disabled, service not active, RPC
    # server unavailable, WU_E_NO_SERVICE, WU_E_SERVICE_STOP, HTTP 503
    0x80070422: 'service', 0x80070426: 'service', 0x800706BA: 'service', 0x80240001: 'service',
    0x8024001E: 'service', 0x80244022: 'service',
    # the update server cannot be reached: name not resolved, cannot connect, connection aborted, TLS channel error,
    # endpoint unreachable, too many round trips
    0x80072EE7: 'network', 0x80072EFD: 'network', 0x80072EFE: 'network', 0x80072F8F: 'network',
    0x8024402C: 'network', 0x80240438: 'network', 0x80244010: 'network',
}
_WU_CATEGORY_CLASS = {'PermissionDenied': 'access', 'SecurityError': 'access', 'AuthenticationError': 'access',
                      'OperationTimeout': 'timeout', 'ConnectionError': 'network'}
_WU_ERROR_RE = re.compile(r'^' + _WU_ERROR_MARK + r'([0-9A-Fa-f]{8}):([A-Za-z]{1,40})\s*$', re.M)


def _wu_error_class(stdout, timed_out=False):
    """One word for why a search failed: 'timeout', 'access', 'service', 'network' or 'unknown'. Pure.
    Never the text of an error: it comes from the HRESULT and the PowerShell error category the script prints."""
    if timed_out:
        return 'timeout'
    m = _WU_ERROR_RE.search(stdout or '')
    if not m:
        return 'unknown'
    return (_WU_HRESULT_CLASS.get(int(m.group(1), 16))
            or _WU_CATEGORY_CLASS.get(m.group(2))
            or 'unknown')


_WU_POLICY_KEY = r'SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'


def _wu_source():
    """Where this host's Windows Update search asks: 'wsus' when a policy points it at an update server of the
    organisation (WUServer is set and UseWUServer is 1), 'windows-update-agent' otherwise. Read only; a host whose
    policy cannot be read is taken to ask Microsoft's service."""
    try:
        import winreg
    except Exception:
        return 'windows-update-agent'
    view = getattr(winreg, 'KEY_WOW64_64KEY', 0)
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _WU_POLICY_KEY, 0, winreg.KEY_READ | view)
    except Exception:
        return 'windows-update-agent'
    try:
        server = _reg_text(winreg, key, 'WUServer')
        use = False
        try:
            au = winreg.OpenKey(key, 'AU', 0, winreg.KEY_READ | view)
        except Exception:
            au = None
        if au is not None:
            try:
                use = _reg_flag(winreg, au, 'UseWUServer')
            finally:
                winreg.CloseKey(au)
    except Exception:
        return 'windows-update-agent'
    finally:
        winreg.CloseKey(key)
    return 'wsus' if (server and use) else 'windows-update-agent'


# The outcome of the last search that ran, {at, ok, source, error_class}; None until one has. collect_sysinfo()
# clears it before it asks and sends what the search left, so a failed search is reported and an old outcome
# is never sent twice.
_wu_search_state = None
# What the last search that worked found and what Windows Update's history holds, {updates, history}: collect_sysinfo() clears it before it asks and sends what the
# search leaves. A search that failed leaves None, and the server keeps the detail it has, as it keeps the count.
_wu_detail_state = None


def _record_wu_search(ok, error_class=''):
    global _wu_search_state
    _wu_search_state = {'at': int(time.time()), 'ok': bool(ok), 'source': _wu_source(),
                        'error_class': '' if ok else error_class}


def windows_update_pending():
    """Pending Windows Updates as a packages entry, or None. This is the
    security-patch posture on Windows; it surfaces on the Patches page. The COM
    search can be slow, so it only runs on the (infrequent) sysinfo cadence.

    The Defender definition updates are not counted: `upgradable` and `upgradable_names` leave them out and
    `definition_updates` says how many there were. None means the search failed, and why is in
    `_wu_search_state` (a failed search sends no count, and the server keeps the one it has)."""
    global _wu_detail_state
    if not sys.platform.startswith('win'):
        return None
    try:
        r = subprocess.run([_powershell_bin(), '-NoProfile', '-NonInteractive', '-Command', _WU_PS],
                           capture_output=True, text=True, timeout=120,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except subprocess.TimeoutExpired:
        _record_wu_search(False, 'timeout')
        return None
    except Exception:
        _record_wu_search(False, 'unknown')
        return None
    if r.returncode != 0:
        _record_wu_search(False, _wu_error_class(r.stdout))
        return None
    try:
        detail = _parse_wu_detail(r.stdout)
        titles = detail['titles']
        pending = [t for t in titles if not _is_definition_update(t)]
        out = {'manager': 'windows-update', 'upgradable': len(pending),
               'upgradable_names': pending[:50],
               'definition_updates': len(titles) - len(pending)}
        # v6.2.0: third-party APPLICATION updates via winget, in the same
        # `third_party: {mgr: {count, names}}` shape the Linux agent uses for
        # flatpak/snap/pip/npm. Windows Update covers the OS; winget covers
        # Chrome, 7-Zip, VLC, Notepad++ … which is where the actual CVEs live.
        tp = get_winget_updates()
        if tp:
            out['third_party'] = {'winget': tp}
    except Exception:
        _record_wu_search(False, 'unknown')
        return None
    _record_wu_search(True)
    # what each pending update is (KB, severity, category, size) and what the history holds, without the definition updates: they are not updates anyone schedules
    _wu_detail_state = {
        'updates': [u for u in detail['updates'] if not _is_definition_update(u['title'])][:MAX_WU_UPDATES],
        'history': [h for h in detail['history'] if not _is_definition_update(h['title'])][:MAX_WU_HISTORY],
    }
    return out


# A winget package Id: reverse-DNS-ish, e.g. "Google.Chrome", "7zip.7zip".
# A group with a repetition inside it, repeated again: (a+)+  (.*a){9,}  (x*)*
_NESTED_REPETITION = re.compile(r'\((?:[^()\\]|\\.)*(?:[+*]|\{\d*,\d*\})(?:[^()\\]|\\.)*\)(?:[+*]|\{\d*,\d*\})')
_WINGET_ID_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}$')


def _parse_winget(stdout):
    """Parse `winget upgrade` table output into (count, names). Pure.

    winget prints a fixed-width table with a header and a dashed rule; the Id
    column is what `winget upgrade --id <x>` takes. Tolerant: the
    table's exact columns shift between winget versions, so key off the header
    row's 'Id' offset rather than splitting on whitespace (app names contain
    spaces, which is precisely what breaks a naive split).
    """
    lines = [ln.rstrip() for ln in (stdout or '').splitlines() if ln.strip()]
    hdr_i = next((i for i, ln in enumerate(lines)
                  if 'Name' in ln and 'Id' in ln and 'Version' in ln), None)
    if hdr_i is None:
        return 0, []
    hdr = lines[hdr_i]
    id_start = hdr.index('Id')
    ver_start = hdr.index('Version')
    names = []
    for ln in lines[hdr_i + 1:]:
        if set(ln.strip()) <= {'-', '─'}:      # the dashed rule
            continue
        if len(ln) < id_start:
            continue
        pkg_id = ln[id_start:ver_start].strip()
        # Trailing summary lines ("3 upgrades available.") have no Id column.
        if not pkg_id or ' ' in pkg_id:
            continue
        names.append(pkg_id)
        if len(names) >= 100:
            break
    return len(names), names


def get_winget_updates():
    """Pending third-party app updates from winget, or {} when winget is absent.

    Feature-invisible without winget (Server SKUs and older Windows 10 builds
    don't ship it) — same contract as the Linux agent's flatpak/snap/pip/npm
    probes, which return nothing when the tool isn't installed.
    """
    if not sys.platform.startswith('win'):
        return {}
    try:
        exe = _winget_bin()
        if not exe:
            return {}      # winget is not on the host, or is not where only an administrator could have put it
        r = subprocess.run(
            [exe, 'upgrade', '--accept-source-agreements'],
            capture_output=True, text=True, timeout=120)
        # winget exits non-zero when there is nothing to upgrade; parse anyway.
        count, names = _parse_winget(r.stdout)
        return {'count': count, 'names': names} if count else {}
    except FileNotFoundError:
        return {}          # winget not installed — not an error
    except Exception:
        return {}


# ─── installed software ──────────────────────────────────────────────────────
#
# What the Programs and Features list holds, read from the Uninstall keys of the registry and sent to POST /api/packages the way the
# Linux agent sends the packages of its distribution: a list that has not changed since the last one sent is not sent again, and
# the server's force-scan command (`force_package_scan`, the Scan now and Send list buttons) sends it whatever the hash says. The
# server reads it as a list of applications (pkg_manager `windows`): the software views show it and the software policy is
# checked against it. OSV is not asked about it; the server matches a short list of the programs against the NVD (winapp_cve.py) and sends nothing about the host for that.
#
# Read only: a key is opened for reading and its values are read. No registry hive is loaded, saved or written to. A program that
# one user installed for that user alone lives under HKEY_CURRENT_USER and is not in the machine's keys, so it is not listed: the
# agent runs as SYSTEM and does not load the registry of a user who is not signed in.

PACKAGE_LIST_EVERY = 360        # polls between two looks at the list: about 6 hours at a 60 s poll, as on the Linux agent
MAX_INVENTORY_SEND = 5000       # rows in one report: the server keeps no more than that
MAX_INVENTORY_BYTES = 1500000   # bytes of one report: the web server refuses a request over 2 MB
MAX_INVENTORY_FIELD = 200       # characters of a name, a version or a publisher: the server keeps no more
_UNINSTALL_KEY = r'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'
_UNINSTALL_KEY_32 = r'SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
_MAX_UNINSTALL_SUBKEYS = 20000  # a key that never says it has no more subkeys does not keep the agent here
_PKG_HASH_FILE = 'pkg_hash'     # in the data directory: the hash of the list that was sent last
_inventory_cfg = {'force': False}   # the server's one-shot "send the list now", set by the heartbeat answer
_inventory_state = {'cut': False}   # whether the list being collected leaves out rows that exist: a walk that ran out of its budget, a report that holds no more


def _reg_text(winreg, key, name):
    """A value of an open key as text, or '' when it is missing or is not text."""
    try:
        value, _kind = winreg.QueryValueEx(key, name)
    except OSError:
        return ''
    return value.strip() if isinstance(value, str) else ''


def _reg_flag(winreg, key, name):
    """True when a value of an open key is 1 (a DWORD, as SystemComponent is written, or the text "1")."""
    try:
        value, _kind = winreg.QueryValueEx(key, name)
    except OSError:
        return False
    if isinstance(value, int):
        return value == 1
    return isinstance(value, str) and value.strip() == '1'


def _install_date(text):
    """An InstallDate (YYYYMMDD) as YYYY-MM-DD, or '' for anything that is not a date between 1990 and 2100."""
    text = (text or '').strip()
    if len(text) == 8:      # strptime would read 2023121 as the first of December, and refuses digits of other scripts
        try:
            parsed = time.strptime(text, '%Y%m%d')
        except ValueError:
            return ''
        if 1990 <= parsed.tm_year <= 2100:
            return f'{parsed.tm_year:04d}-{parsed.tm_mon:02d}-{parsed.tm_mday:02d}'
    return ''


def _native_arch():
    """The architecture of the programs of the plain Uninstall key: those of this machine's own kind."""
    machine = (platform.machine() or '').lower()
    if machine in ('amd64', 'x86_64', 'x64'):
        return 'x64'
    if machine in ('arm64', 'aarch64'):
        return 'arm64'
    if machine in ('x86', 'i386', 'i486', 'i586', 'i686'):
        return 'x86'
    return ''


def _read_uninstall_key(winreg, path, view, arch):
    """([row, ...], skipped) for one Uninstall key of HKEY_LOCAL_MACHINE.

    An entry is left out, and counted, when it has no DisplayName (a key that is not a program), when SystemComponent is 1
    (a component the list hides from the person) or when it names a ParentKeyName (an update or a hotfix of another
    program). `view` is the registry view to read: the 64-bit one, so that a 32-bit Python on a 64-bit Windows reads the
    same keys as a 64-bit one. A key that is not there or cannot be opened leaves nothing and counts nothing."""
    rows, skipped = [], 0
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | view)
    except OSError:
        return rows, skipped
    try:
        for index in range(_MAX_UNINSTALL_SUBKEYS):
            try:
                sub = winreg.EnumKey(root, index)
            except OSError:
                break                           # the key says it has no more subkeys the way the registry does: by raising
            try:
                key = winreg.OpenKey(root, sub, 0, winreg.KEY_READ | view)
            except OSError:
                continue
            try:
                name = _reg_text(winreg, key, 'DisplayName')
                if not name or _reg_flag(winreg, key, 'SystemComponent') or _reg_text(winreg, key, 'ParentKeyName'):
                    skipped += 1
                    continue
                row = {'name': name[:MAX_INVENTORY_FIELD],
                       'version': _reg_text(winreg, key, 'DisplayVersion')[:MAX_INVENTORY_FIELD],
                       'arch': arch, 'manager': 'windows'}
                publisher = _reg_text(winreg, key, 'Publisher')[:MAX_INVENTORY_FIELD]
                if publisher:
                    row['publisher'] = publisher
                installed = _install_date(_reg_text(winreg, key, 'InstallDate'))
                if installed:
                    row['installed'] = installed
                rows.append(row)
            finally:
                winreg.CloseKey(key)
        else:
            _inventory_state['cut'] = True      # a key with more subkeys than the limit: the rest are not read, and the list says so
    finally:
        winreg.CloseKey(root)
    return rows, skipped


def _program_order(row):
    """Rows sorted by name, then version and architecture; of two that are one program, the one that says more comes first, so the
    row that is kept does not depend on the order the registry listed the keys in."""
    return (row['name'].lower(), row['version'], row['arch'], not row.get('publisher'), not row.get('installed'),
            row.get('publisher', ''), row.get('installed', ''), row['name'])


def collect_installed_programs():
    """([row, ...], skipped) of the programs in the Uninstall keys of this machine, sorted by name; ([], 0) off Windows.

    The plain key holds the programs of this machine's own kind (x64 on a 64-bit Windows) and the WOW6432Node key those of
    32-bit programs, so the architecture of a row is the one of the key it came from. A program that both keys name with the
    same name, version and architecture is one row. `skipped` is how many entries were left out (see _read_uninstall_key).
    A key that cannot be read leaves out its programs and nothing else."""
    try:
        import winreg
    except Exception:
        return [], 0
    view = getattr(winreg, 'KEY_WOW64_64KEY', 0)
    rows, skipped = [], 0
    for path, arch in ((_UNINSTALL_KEY, _native_arch()), (_UNINSTALL_KEY_32, 'x86')):
        try:
            got, left = _read_uninstall_key(winreg, path, view, arch)
        except Exception as e:
            log.debug('installed programs: %s could not be read: %s', path, e)
            continue
        rows.extend(got)
        skipped += left
    seen, out = set(), []
    for row in sorted(rows, key=_program_order):
        ident = (row['name'].lower(), row['version'], row['arch'])
        if ident not in seen:
            seen.add(ident)
            out.append(row)
    return out, skipped


def collect_software_inventory():
    """(pkg_manager, [row, ...], skipped) of what this host reports to POST /api/packages."""
    rows, skipped = collect_installed_programs()
    return 'windows', rows, skipped


def _load_last_pkg_hash():
    try:
        with open(os.path.join(_data_dir(), _PKG_HASH_FILE), 'r', encoding='utf-8') as f:
            return f.read().strip()
    except Exception:
        return ''


def _save_last_pkg_hash(h):
    try:
        with open(os.path.join(_data_dir(), _PKG_HASH_FILE), 'w', encoding='utf-8') as f:
            f.write(h)
    except Exception:
        pass


def _compute_pkg_hash(packages, cut=False):
    """The fingerprint of a list: the same rows in any order give the same hash, and a change to any field of any row gives another. A list that says it is cut is not the list of the
    same rows that say they are whole: the server reads what a whole list does not hold as not installed."""
    rows = sorted((str(p.get('manager', '')), str(p.get('name', '')), str(p.get('version', '')), str(p.get('arch', '')),
                   str(p.get('publisher', '')), str(p.get('installed', '')), str(p.get('id', ''))) + (('account folder',) if p.get('in_user_folder') else ())
                  for p in packages)
    if cut:
        rows.append(('cut',))
    return hashlib.sha256(json.dumps(rows, separators=(',', ':')).encode()).hexdigest()[:16]


def _fit_inventory(rows):
    """The rows one report may carry: at most MAX_INVENTORY_SEND, and few enough bytes for the web server to take the request. A list is sorted by name, so the rows that do not fit are
    the same ones each time, except that the rows of an account's own application folder (a Mac's: the person who owns it writes it) give way to the rows of the system's: a person who
    fills their folder with decoys must not push the system's rows out of the report. A report that is cut says so (`_inventory_state`), because the server reads what a whole list
    does not hold as not installed."""
    order = sorted(range(len(rows)), key=lambda i: bool(rows[i].get('in_user_folder')))
    keep, size = [], 0
    for i in order[:MAX_INVENTORY_SEND]:
        size += len(json.dumps(rows[i], separators=(',', ':'))) + 1
        if size > MAX_INVENTORY_BYTES:
            break
        keep.append(i)
    keep.sort()
    out = [rows[i] for i in keep]
    if len(out) < len(rows):
        _inventory_state['cut'] = True
        log.warning('Software list cut from %d to %d rows (a report holds at most %d rows and %d bytes)',
                    len(rows), len(out), MAX_INVENTORY_SEND, MAX_INVENTORY_BYTES)
    return out


def send_package_list(creds, force=False):
    """Collect the installed software and push it to /api/packages.

    As on the Linux agent the list is submitted only when it has changed since the last one the server took (a hash gate: a list
    rarely moves on a stable host), and `force=True` bypasses the gate, because the point of an operator's "send it now" is
    that it goes whatever the hash says. Nothing is sent for a host that has no list to send, and nothing is raised: the
    heartbeat is not the place for a failed read of the registry to be heard. A list that leaves rows out that exist (the walk of the
    folders ran out of time, a report holds no more) says `cut`. Returns True if sent."""
    _inventory_state['cut'] = False
    pkg_manager, rows, skipped = collect_software_inventory()
    if not rows:
        log.debug('No software enumerable (manager=%s)', pkg_manager)
        return False
    rows = _fit_inventory(rows)
    cut = bool(_inventory_state['cut'])
    new_hash = _compute_pkg_hash(rows, cut)
    if not force and new_hash == _load_last_pkg_hash():
        log.debug('Software list unchanged - skipping submission')
        return False
    payload = {
        'device_id':   creds.get('device_id', ''),
        'token':       creds.get('token', ''),
        'pkg_manager': pkg_manager,
        'packages':    rows,
        'skipped':     skipped,
    }
    if cut:
        payload['cut'] = True
    try:
        resp = _post_json(f"{creds.get('server_url', '')}/api/packages", payload, timeout=30)
        log.info('Submitted %d software rows (%d entries left out, changed=%s)',
                 len(rows), skipped, resp.get('changed', False) if isinstance(resp, dict) else False)
        _save_last_pkg_hash(new_hash)
        return True
    except Exception as e:
        log.warning('Software list submission failed: %s', e)
        return False


def _submit_software_inventory(creds, poll_count):
    """The installed-software report, on the cadence of the Linux agent's package list: at the first poll, every
    PACKAGE_LIST_EVERY polls, and at once when the server asked for it. Best-effort: a failure never breaks the beat."""
    force = _inventory_cfg.get('force', False)
    if not (poll_count <= 1 or poll_count % PACKAGE_LIST_EVERY == 0 or force):
        return
    _inventory_cfg['force'] = False
    try:
        send_package_list(creds, force=force)
    except Exception as e:
        log.debug('software list: %s', e)


# PowerShell: Windows Defender posture. Pipe-delimited so parsing needs no JSON
# (Get-MpComputerStatus emits a huge object; we want five fields).
#   RealTimeProtectionEnabled | AntivirusSignatureAge(days) | QuickScanEndTime |
#   FullScanEndTime | (threat count from Get-MpThreatDetection)
_DEFENDER_PS = (
    "$ErrorActionPreference='Stop';"
    "$s=Get-MpComputerStatus;"
    "$t=@(Get-MpThreatDetection -ErrorAction SilentlyContinue).Count;"
    "$q=if($s.QuickScanEndTime){[int][double]::Parse((Get-Date $s.QuickScanEndTime -UFormat %s))}else{0};"
    "$f=if($s.FullScanEndTime){[int][double]::Parse((Get-Date $s.FullScanEndTime -UFormat %s))}else{0};"
    "Write-Output "
    "\"$($s.RealTimeProtectionEnabled)|$($s.AntivirusSignatureAge)|$q|$f|$t\""
)


def _parse_defender(out):
    """Parse the pipe-delimited Defender line into the server's `av` tool shape.
    Pure — unit-testable without Windows.

    Returns None when the line is unusable. `realtime_enabled` is a real bool
    because the server treats it as TRI-state: absent means "this tool has no
    real-time concept" (ClamAV/rkhunter), and must NOT read as "protection off".
    """
    line = (out or '').strip().splitlines()
    if not line:
        return None
    parts = line[-1].strip().split('|')
    if len(parts) < 5:
        return None
    rt, age, quick, full, threats = (p.strip() for p in parts[:5])

    def _int(v):
        try:
            return int(float(v))
        except (TypeError, ValueError):
            return 0

    # The agent must never invent a posture. If PowerShell gave us something
    # that isn't a bool, we report the tool WITHOUT realtime_enabled rather than
    # guessing — a wrong `False` here pages the operator for nothing, a wrong
    # `True` hides a unprotected host.
    tool = {'installed': True,
            'db_age_days': _int(age),
            'infected': _int(threats)}
    if rt.lower() in ('true', 'false'):
        tool['realtime_enabled'] = (rt.lower() == 'true')
    last_scan = max(_int(quick), _int(full))
    if last_scan > 0:
        tool['last_scan_ts'] = last_scan
    return tool


def get_defender_status():
    """Windows Defender posture → the server's existing `av` payload shape.

    Rides the SAME server pipeline as ClamAV/rkhunter (_ingest_av → av_status
    .json → attention items → av_infected/av_warning/av_clean), plus the
    Windows-only av_realtime_off signal. Returns {} when Defender isn't present
    (third-party AV installed, or a stripped image) — feature-invisible, like
    the Linux agent's AV collector on a host with no ClamAV.
    """
    if not sys.platform.startswith('win'):
        return {}
    try:
        r = subprocess.run(
            [_powershell_bin(), '-NoProfile', '-NonInteractive', '-Command', _DEFENDER_PS],
            capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            return {}
        tool = _parse_defender(r.stdout)
        return {'defender': tool} if tool else {}
    except Exception:
        return {}


def _port_scope(ip):
    """Classify a bind address into world / lan / local — matches the server's
    exposure buckets so listeners render like Linux ones. Pure.

    v6.4.2: was a string-prefix copy whose loopback test was the exact tuple
    ('127.0.0.1', '::1', 'localhost') with a `return 'world'` catch-all, so it
    reported as WORLD-EXPOSED:
      * 127.0.0.2, 127.0.1.1 and every other 127.0.0.0/8 alias;
      * `::ffff:127.0.0.1` and `::ffff:<RFC1918>` — the exact form a dual-stack
        AF_INET6 socket bound to an IPv4 address reports through psutil, which
        is what this agent uses to enumerate listeners;
      * `0:0:0:0:0:0:0:1`, the uncompressed IPv6 loopback.
    The server does not recompute the scope, so each of those raised a HIGH
    `port_exposed_world` alert for a service bound to localhost. Now the same
    `ipaddress` logic the Linux agent has always used, with the old prefix walk
    kept only as the ImportError fallback. 'world' stays the default for an
    address we cannot parse — an exposure we cannot classify is the riskier
    case and should fail loud."""
    a = (ip or '').strip().strip('[]')
    if not a or a in ('0.0.0.0', '::', '*'):
        return 'world'
    if a == 'localhost':
        return 'local'
    try:
        import ipaddress
        addr = ipaddress.ip_address(a)
        # A dual-stack socket reports an IPv4 bind as ::ffff:a.b.c.d; classify
        # the address it actually represents, not the mapping.
        mapped = getattr(addr, 'ipv4_mapped', None)
        if mapped is not None:
            addr = mapped
        # A wildcard bind is WORLD, however it is spelled. `0.0.0.0` and `::`
        # are caught above as literals, but a dual-stack socket reports the
        # wildcard as `::ffff:0.0.0.0` / `::ffff:0:0` — and 0.0.0.0/8 is
        # `is_private`, so those fell through to 'lan' and silenced the
        # world-exposed-port check for a service listening on every interface.
        # (Pre-existing on Linux since v3.11.0; fixed on all three agents.)
        if addr.is_unspecified:
            return 'world'
        if addr.is_loopback:
            return 'local'
        if addr.is_private or addr.is_link_local:
            return 'lan'
        return 'world'
    except (ValueError, ImportError):
        if a.startswith('127.') or a == '::1':
            return 'local'
        if a.startswith(('10.', '192.168.', '169.254.', 'fe80:', 'fc', 'fd')):
            return 'lan'
        if a.startswith('172.'):
            try:
                if 16 <= int(a.split('.')[1]) <= 31:
                    return 'lan'
            except (ValueError, IndexError):
                pass
        return 'world'

def collect_listening_ports():
    """LISTEN sockets via psutil (cross-platform). Returns the same shape the
    Linux agent sends — [{proto, port, process, addr, scope}] — so the Exposure
    page and port audit work unchanged for Windows hosts. [] without psutil."""
    try:
        import psutil
    except ImportError:
        return []
    try:
        conns = psutil.net_connections(kind='inet')
    except Exception:
        return []
    ports, seen = [], set()
    for c in conns:
        laddr = getattr(c, 'laddr', None)
        if not laddr:
            continue
        is_tcp = (c.type == socket.SOCK_STREAM)
        # TCP listeners report LISTEN; UDP sockets have no state but no peer.
        if is_tcp and c.status != getattr(psutil, 'CONN_LISTEN', 'LISTEN'):
            continue
        if not is_tcp and getattr(c, 'raddr', None):
            continue
        proto = 'tcp' if is_tcp else 'udp'
        port = getattr(laddr, 'port', 0)
        key = (proto, port)
        if not port or key in seen:
            continue
        seen.add(key)
        proc = ''
        if c.pid:
            try:
                proc = psutil.Process(c.pid).name()
            except Exception:
                pass
        ip = getattr(laddr, 'ip', '') or ''
        ports.append({'proto': proto, 'port': port, 'process': proc,
                      'addr': ip, 'scope': _port_scope(ip)})
    ports.sort(key=lambda p: p['port'])
    return ports[:80]


# v6.2.0: Event Log with a RecordId CURSOR + the Security channel + Event IDs.
#
# The old collector re-fetched the newest 100 System+Application events EVERY
# poll with no bookmark, so lines were duplicated across polls and any burst of
# >100 events between polls was silently lost. And the Security log — where
# logon failures (4625), account lockouts (4740), audit-policy changes live —
# was never read at all.
#
# Now: per-channel RecordId cursors persisted to disk. Each poll fetches only
# events NEWER than the cursor, advances the cursor to the newest fetched, and
# emits one line per event PREFIXED WITH THE EVENT ID. These lines go to the host's
# journal in its drawer and nowhere else: no log rule reads them (a rule reads the
# `eventlog.<Channel>.<id>` units that _submit_event_logs sends). First run per
# channel baselines to the newest few, so a fresh agent doesn't dump the entire
# history into one heartbeat.
_EVENTLOG_CHANNELS = ('System', 'Application', 'Security')
_EVENTLOG_PER_POLL = 80          # cap per channel per poll (server stores ≤200 total)
_EVENTLOG_BASELINE = 20          # first-run: emit only the newest N, then cursor forward
_EVENTLOG_CURSOR_FILE = 'eventlog_cursor.json'
# JSON-per-line so we get RecordId + Id + level structurally, not by re-parsing text.
# Security events have no Level filter that's useful (most are Information), so we
# take that channel unfiltered; System/Application stay Critical/Error/Warning.
# NOTE: built with str.replace(), NOT str.format() — so the PowerShell hash/
# scriptblock braces are SINGLE (`@{ }` / `{ }`); only the {CHANNEL}/{LEVEL}/
# {MAX}/{SINCE} tokens are substituted. (A prior version doubled the braces as if
# for .format() and PowerShell rejected `@{{…}}` — caught by parsing it with the
# real pwsh, which is why the agent's PS is now parse-validated in tests.)
# We fetch the newest {MAX} events and filter by the cursor in PYTHON (not a
# Where-Object here) so a log CLEAR — which resets RecordId to 1 — is detectable:
# the newest RecordId then drops BELOW the cursor and the caller re-baselines,
# instead of the server-side filter silently returning nothing forever.
_EVENTLOG_PS_TMPL = (
    "$ErrorActionPreference='SilentlyContinue';"
    "$f=@{LogName='{CHANNEL}'{LEVEL}};"
    "Get-WinEvent -FilterHashtable $f -MaxEvents {MAX} | "
    "ForEach-Object { [pscustomobject]@{"
    "  rid=$_.RecordId; id=$_.Id; lvl=$_.LevelDisplayName; prov=$_.ProviderName;"
    "  t=$_.TimeCreated.ToString('MMM dd HH:mm:ss');"
    "  msg=($_.Message -replace '\\s+',' ')"
    "} | ConvertTo-Json -Compress }"
)


def _eventlog_cursor_path():
    return os.path.join(_data_dir(), _EVENTLOG_CURSOR_FILE)


def _load_eventlog_cursor():
    try:
        with open(_eventlog_cursor_path(), 'r', encoding='utf-8') as f:
            c = json.load(f)
            return c if isinstance(c, dict) else {}
    except Exception:
        return {}


def _save_eventlog_cursor(cur):
    try:
        d = _data_dir()
        os.makedirs(d, exist_ok=True)
        tmp = _eventlog_cursor_path() + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(cur, f)
        os.replace(tmp, _eventlog_cursor_path())
    except Exception:
        pass


def _parse_eventlog(stdout):
    """Parse the JSON-per-line output into (entries, max_rid), where entries is a
    list of (record_id, line). Filtering by the cursor happens in the caller (in
    Python, not PowerShell) so a log-CLEAR — which resets RecordId to 1 — can be
    detected and the cursor reset, instead of the cursor sitting above every new
    event forever.

    Each line: '<t> <LEVEL> <PROV>[<id>]: <msg>' — the '[<id>]' is what an alert
    rule keys on. Pure — unit-testable off-Windows with canned JSON lines.
    """
    entries, max_rid = [], 0
    for raw in (stdout or '').splitlines():
        raw = raw.strip()
        if not raw:
            continue
        try:
            o = json.loads(raw)
        except Exception:
            continue
        try:
            rid = int(o.get('rid') or 0)
        except (TypeError, ValueError):
            rid = 0
        max_rid = max(max_rid, rid)
        line = (f"{o.get('t','')} {o.get('lvl','')} "
                f"{o.get('prov','')}[{o.get('id','')}]: {o.get('msg','')}").strip()
        entries.append((rid, line[:512]))
    return entries, max_rid


def get_event_log_journal():
    """New Windows Event Log entries across System/Application/Security since the
    last cursor, as journal lines. Advances + persists the cursor. Off-Windows []."""
    if not sys.platform.startswith('win'):
        return []
    cursor = _load_eventlog_cursor()
    all_lines = []
    dirty = False
    for chan in _EVENTLOG_CHANNELS:
        since = cursor.get(chan)
        first_run = since is None
        since_val = 0 if first_run else int(since or 0)
        level = '' if chan == 'Security' else ";Level=1,2,3"
        maxn = _EVENTLOG_BASELINE if first_run else _EVENTLOG_PER_POLL
        ps = (_EVENTLOG_PS_TMPL
              .replace('{CHANNEL}', chan)
              .replace('{LEVEL}', level)
              .replace('{MAX}', str(maxn)))
        try:
            r = subprocess.run([_powershell_bin(), '-NoProfile', '-NonInteractive', '-Command', ps],
                               capture_output=True, text=True, timeout=60,
                               creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        except Exception:
            continue
        if r.returncode != 0:
            # The Security channel needs elevation; a non-SYSTEM agent just skips it
            # rather than erroring the whole collection.
            continue
        entries, max_rid = _parse_eventlog(r.stdout)
        # Log CLEARED since last poll: RecordId resets to 1, so the newest event
        # is now BELOW the cursor. Detect that (max_rid < cursor) and re-baseline
        # to the newest few, instead of filtering out every event forever.
        cleared = (not first_run) and max_rid and max_rid < since_val
        if first_run or cleared:
            # Baseline: emit the newest _EVENTLOG_BASELINE, set the cursor to the
            # newest RecordId seen.
            fresh = [ln for _rid, ln in entries[:_EVENTLOG_BASELINE]]
            all_lines.extend(fresh)
            cursor[chan] = max_rid
            dirty = True
        else:
            # Normal: emit only events newer than the cursor, advance to newest.
            all_lines.extend(ln for rid, ln in entries if rid > since_val)
            if max_rid > since_val:
                cursor[chan] = max_rid
                dirty = True
    if dirty:
        _save_eventlog_cursor(cursor)
    return all_lines[:200]


# ── v6.4.1: log_watch file-path rules (were Linux-only) ──────────────────────
#
# A log-watch rule with a `path` tells the agent to tail that file and submit
# new lines to /api/logs under the synthetic unit 'file:<path>' — the same
# wire shape as the Linux agent, so the server's per-device + global pattern
# matching and rolling buffer apply unchanged. Until now this agent dropped
# `log_watch` entirely: a file-path rule on a Windows host (an app writing
# C:\ProgramData\myapp\app.log, say) saved fine and never fired. Unit-name
# rules stay with the Event Log channel above (the "[4625]" style).
FILE_LOG_MAX_LINES = 200          # per poll, per file (matches Linux)
FILE_LOG_MAX_BYTES = 256 * 1024   # safety: don't read more than 256 KB per poll
FILE_LOG_SUBMIT_EVERY = 5         # every 5th poll, like the Linux agent
_FILE_LOG_STATE_FILE = 'file_log_state.json'
_log_watch_paths = []             # server-pushed log_watch rules with a `path`
_file_log_state = {}              # path → {inode, pos}; persisted across restarts

# Deny list for server-pushed log_watch paths, matching the Linux agent's.
#
# The old rationale here was that this is not a hard boundary because "a server
# admin can already run commands". require-signed-commands ended that: it closes
# the command channel against a server an attacker controls and leaves this read
# open, so on the host whose operator chose the strongest setting a pushed rule
# is the one remaining way to pull a file off the box — continuously, not once.
#
# It stays a deny list because operators watch application logs anywhere, but it
# now names the classes worth exfiltrating: credential and key material by
# basename or extension, the secret directories by path component, and this
# agent's own data dir, which holds the device bearer token.
#
# realpath() first so a symlink/junction can't dodge it; compared
# case-insensitively, as NTFS is.
_FILE_LOG_DENY_SUBSTR = (
    '\\.ssh\\',                              # private keys
    '\\.aws\\', '\\.kube\\', '\\.docker\\', '\\.gnupg\\',
    '\\system32\\config\\',                  # registry hives incl. SAM/SECURITY
    '\\microsoft\\protect\\',                # DPAPI master keys
    '\\microsoft\\credentials\\',            # credential vault blobs
)
_FILE_LOG_DENY_SUFFIX = (
    'ntds.dit', '.pem', '.key', '.pfx', '.p12', '.jks', '.kdbx',
)
_FILE_LOG_DENY_BASENAME = frozenset({
    '.env', '_netrc', '.netrc', 'id_rsa', 'id_ecdsa', 'id_ed25519', 'id_dsa',
    'credentials', 'authorized_keys', 'agent.json',
})


def _file_log_path_allowed(path_str):
    try:
        real = os.path.realpath(path_str).lower()
    except (OSError, ValueError):
        return False
    if any(s in real for s in _FILE_LOG_DENY_SUBSTR):
        return False
    if real.endswith(_FILE_LOG_DENY_SUFFIX):
        return False
    if os.path.basename(real) in _FILE_LOG_DENY_BASENAME:
        return False
    # This agent's own data dir holds agent.json — the device bearer token.
    try:
        base = os.path.realpath(_data_dir()).lower().rstrip('\\/')
    except (OSError, ValueError):
        return True
    return not (real == base or real.startswith(base + os.sep.lower())
                or real.startswith(base + '/'))


def collect_file_log(path_str, state):
    """Read new lines from a watched file → list of message strings.

    Mirrors the Linux agent's tail state machine: `state[path]` is
    {inode, pos}; rotation (inode changed — st_ino is the NTFS file index)
    and truncation (pos > size) reset to 0; on first sight we bookmark the
    current end so a freshly-configured rule doesn't dump the history."""
    if not _file_log_path_allowed(path_str):
        log.warning('file_log: refusing to read denied path %r', path_str)
        return []
    lines = []
    try:
        if not os.path.isfile(path_str):
            return []
        st = os.stat(path_str)
        inode, size = st.st_ino, st.st_size
        prev = state.get(path_str) or {}
        prev_inode, prev_pos = prev.get('inode'), int(prev.get('pos', 0))
        if prev_inode is not None and prev_inode != inode:
            prev_pos = 0                       # rotated: new file, read from 0
        if prev_pos > size:
            prev_pos = 0                       # truncated
        if prev_inode is None:
            state[path_str] = {'inode': inode, 'pos': size}
            return []
        if prev_pos >= size:
            state[path_str] = {'inode': inode, 'pos': prev_pos}
            return []
        with open(path_str, 'r', errors='replace') as f:
            f.seek(prev_pos)
            new_text = f.read(FILE_LOG_MAX_BYTES)
            new_pos = f.tell()
        for line in new_text.splitlines()[-FILE_LOG_MAX_LINES:]:
            line = line.strip()
            if line:
                lines.append(line[:1024])
        state[path_str] = {'inode': inode, 'pos': new_pos}
    except PermissionError:
        log.debug('file_log: permission denied for %s', path_str)
    except Exception as e:
        log.debug('file_log: collection failed for %s: %s', path_str, e)
    return lines


def _file_log_state_path():
    return os.path.join(_data_dir(), _FILE_LOG_STATE_FILE)


def _load_file_log_state():
    try:
        with open(_file_log_state_path(), 'r', encoding='utf-8') as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _save_file_log_state(state):
    try:
        tmp = _file_log_state_path() + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(state, f)
        os.replace(tmp, _file_log_state_path())
    except Exception:
        pass


def _submit_file_logs(creds, poll_count):
    """Tail every watched path and POST new lines to /api/logs. State is saved
    only after a successful POST; on failure the in-memory state is reloaded
    from disk so the same region is re-read next time (the server dedupes
    replayed lines by content signature, so a retry can't double-alert)."""
    global _file_log_state
    if not _log_watch_paths:
        return
    if poll_count > 1 and poll_count % FILE_LOG_SUBMIT_EVERY != 0:
        return
    if not _file_log_state:
        _file_log_state = _load_file_log_state()
    units = {}
    for p in _log_watch_paths:
        entries = collect_file_log(p, _file_log_state)
        if entries:
            units[f'file:{p}'] = entries
    if not units:
        _save_file_log_state(_file_log_state)   # first-sight bookmarks still count
        return
    try:
        _post_json(creds.get('server_url', '') + '/api/logs',
                   {'device_id': creds.get('device_id', ''),
                    'token': creds.get('token', ''), 'units': units})
        _save_file_log_state(_file_log_state)
    except Exception as e:
        log.debug('file_log: submission failed: %s', e)
        _file_log_state = _load_file_log_state()


# ── Windows event log rules ──────────────────────────────────────────────────
#
# A log rule matches the lines of one unit, and a Windows host has no journal, so the events a rule names are sent as units called after the channel and the event id:
# `eventlog.Security.4625` holds the failed logons of the Security log. The units to read are the ones in the `log_watch` list of the heartbeat answer: the host's own
# rules, and the event units of the fleet-wide rules that the server adds at the end of the list (win_events.fleet_unit_rules). From there it is an ordinary log rule:
# the lines go to POST /api/logs, the way the file tails above do, and the server's pattern, threshold, severity and `log_alert` apply. (The journal lines of
# get_event_log_journal go to the host's page only; no rule reads them.)
#
# The reader is wevtutil, run with an argument list and never through a shell, and nothing the server or an event wrote is in an argument: a channel from a fixed list and
# numbers. For each (channel, event id) the agent keeps the record id of the last event it sent and asks only for the events after it, oldest first, so nothing repeats
# and nothing is skipped:
#   * a (channel, id) it has not seen starts at the newest record of the channel: the history is not replayed into an alert
#   * at most 50 events for an id and 300 lines in all at a check-in, and at most 40 wevtutil runs in 40 seconds; what is not read stays after its cursor for the next one
#   * a cursor moves only after the server took the lines (a failed post is read again; every line carries its record id, so the server drops one it already has)
#   * a cleared log starts its record ids again, so the newest record of a channel being below a cursor sets that channel's cursors to 0: what is there now, the
#     clearing itself (1102) included, is all new
#
# An event is sent as one line built from its fields, not from its message: the message is in the language of the host. A text in it (a name typed in a failed logon, a
# workstation, a service's file) can have been written by anyone, so it is cut at 64 characters, control characters and the characters that reorder or hide text become
# spaces, and it is written in double quotes with any double quote inside it turned into a single one; what is a machine's own (an address, an id, a status) keeps only the
# characters such a value has. The fixed words and the machine fields come first, so a pattern anchored at the start of the line is not matched by anything a person typed.
_WINEVT_CHANNELS = ('Security', 'System', 'Application')
_WINEVT_MAX_IDS = 12                 # event ids read from one channel: each is a wevtutil run at every check-in
_WINEVT_MAX_ID = 65535
_WINEVT_PER_ID = 50                  # events read for one id at one check-in (the server keeps 100 lines for a unit)
_WINEVT_MAX_LINES = 300              # lines sent at one check-in, all units together
_WINEVT_MAX_RUNS = 40                # wevtutil runs at one check-in
_WINEVT_BUDGET_S = 40                # seconds all of them may take
_WINEVT_RUN_TIMEOUT_S = 20
_WINEVT_STDOUT_MAX = 4 * 1024 * 1024
_WINEVT_FIELD_MAX = 64
_WINEVT_COMMAND_MAX = 120
_WINEVT_COMMAND_FIELDS = ('@TaskCommand', 'ImagePath', 'ServiceFileName')   # fields that hold what a new task or service runs, arguments included: they can hold a password
_WINEVT_LINE_MAX = 400
_WINEVT_DATA_MAX = 60                # fields read from one event
_WINEVT_CURSOR_FILE = 'winevent_cursor.json'
_WINEVT_HIDDEN_EXTRA = frozenset('\u034f\u115f\u1160\u17b4\u17b5\u3164\uffa0')   # invisible, and not format characters: the grapheme joiner and the Hangul and Khmer fillers
_WINEVT_TOKEN_CHARS = frozenset('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._:%+-')
_WINEVT_UNIT = re.compile(r'eventlog\.(Security|System|Application)\.([1-9][0-9]{0,4})')
_WINEVT_EVENT = re.compile(r'<Event[\s>].*?</Event>', re.S)
_WINEVT_RID = re.compile(r'<EventRecordID>\s*([0-9]{1,18})\s*</EventRecordID>')
_WINEVT_EID = re.compile(r'<EventID[^>]*>\s*([0-9]{1,5})\s*</EventID>')
_WINEVT_TIME = re.compile(r"<TimeCreated[^>]*SystemTime=['\"]([^'\"]{1,40})['\"]")
_WINEVT_BAD_CHAR = re.compile('[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f' + chr(0xfffe) + chr(0xffff) + ']')
_WINEVT_BAD_REF = re.compile(r'&#(?:[xX]([0-9a-fA-F]{1,8})|([0-9]{1,10}));')
_WINEVT_PARSE_MAX = 256 * 1024       # an event longer than this is kept without its fields
_WINEVT_MAX_EVENTS = 1000            # events taken from one answer
_WINEVT_TASK_CMD = re.compile(r'<Command>([^<]{1,2000})</Command>(?:\s*<Arguments>([^<]{0,2000})</Arguments>)?')
_eventlog_watch = {}                 # {channel: [event ids]} the rules in the last heartbeat answer ask for
_winevt_cursor = None                # {channel: {event id: record id}}, read from disk when first needed

# What each event is, and which of its fields are written, in this order: machine values first (a 'tok' keeps the characters such a value has), then the texts (a 'q' is
# cut, cleaned and quoted). An id that is not here is written with its provider and the first fields of the event.
_WINEVT_FORMATS = {
    4625: ('failed logon', (('source', 'IpAddress', 'tok'), ('type', 'LogonType', 'tok'), ('status', 'Status', 'tok'), ('substatus', 'SubStatus', 'tok'),
                            ('user', 'TargetUserName', 'q'), ('domain', 'TargetDomainName', 'q'), ('workstation', 'WorkstationName', 'q'))),
    4740: ('account locked out', (('sid', 'TargetSid', 'tok'), ('user', 'TargetUserName', 'q'), ('caller', 'TargetDomainName', 'q'), ('by', 'SubjectUserName', 'q'))),
    7045: ('service installed', (('type', 'ServiceType', 'q'), ('start', 'StartType', 'q'), ('name', 'ServiceName', 'q'), ('image', 'ImagePath', 'q'),
                                 ('account', 'AccountName', 'q'))),
    4697: ('service installed', (('type', 'ServiceType', 'tok'), ('start', 'ServiceStartType', 'tok'), ('name', 'ServiceName', 'q'), ('image', 'ServiceFileName', 'q'),
                                 ('account', 'ServiceAccount', 'q'), ('by', 'SubjectUserName', 'q'))),
    4698: ('scheduled task created', (('name', 'TaskName', 'q'), ('command', '@TaskCommand', 'q'), ('by', 'SubjectUserName', 'q'))),
    4720: ('user created', (('sid', 'TargetSid', 'tok'), ('user', 'TargetUserName', 'q'), ('domain', 'TargetDomainName', 'q'), ('by', 'SubjectUserName', 'q'))),
    4732: ('member added', (('group_sid', 'TargetSid', 'tok'), ('member_sid', 'MemberSid', 'tok'), ('group', 'TargetUserName', 'q'), ('member', 'MemberName', 'q'),
                            ('by', 'SubjectUserName', 'q'))),
    1102: ('audit log cleared', (('by', 'SubjectUserName', 'q'), ('domain', 'SubjectDomainName', 'q'))),
    # 8.0.2: a process started and a process ended. `@Program` is the file name on its own, because the path is cut at 64 characters (a program in a deep folder would lose its name) and a rule names
    # a program by its file name. The command line (`CommandLine` of 4688) is not read: command lines carry passwords, and every process of the host has one.
    4688: ('process started', (('pid', 'NewProcessId', 'tok'), ('program', '@Program', 'q'), ('image', 'NewProcessName', 'q'), ('parent', 'ParentProcessName', 'q'),
                               ('user', 'SubjectUserName', 'q'), ('domain', 'SubjectDomainName', 'q'))),
    4689: ('process ended', (('pid', 'ProcessId', 'tok'), ('status', 'Status', 'tok'), ('program', '@Program', 'q'), ('image', 'ProcessName', 'q'),
                             ('user', 'SubjectUserName', 'q'), ('domain', 'SubjectDomainName', 'q'))),
}


def _winevt_watch_from_rules(rules):
    """{channel: [event ids]} the rules of a heartbeat answer ask for: the unit of each rule, when it is `eventlog.<Channel>.<id>` with a channel of the fixed list and an
    id that is a whole number from 1 to 65535. Sorted, and at most 12 ids for a channel. Anything else in the list (a service, a file path, a row that is not a rule)
    asks for nothing, and an empty answer means nothing is read. The server checks the same shape (win_events.watch_for); this does not rely on that."""
    want = {}
    for rule in rules if isinstance(rules, list) else []:
        unit = rule.get('unit') if isinstance(rule, dict) else None
        m = _WINEVT_UNIT.fullmatch(unit) if isinstance(unit, str) else None
        if m and int(m.group(2)) <= _WINEVT_MAX_ID:
            want.setdefault(m.group(1), set()).add(int(m.group(2)))
    return {ch: sorted(want[ch])[:_WINEVT_MAX_IDS] for ch in _WINEVT_CHANNELS if ch in want}


def _winevt_int(v, lo, hi):
    if isinstance(v, bool) or not isinstance(v, int) or not lo <= v <= hi:
        raise ValueError('not a whole number in range')
    return v


def _wevtutil_args(channel, event_id=None, after=0, count=_WINEVT_PER_ID, newest=False):
    """The argument list of one wevtutil query. Raises ValueError for a channel that is not one of the three and for a number that is not a whole number in range.

    With an event id: that id's events with a record id above `after`, oldest first. Without one (and `newest`): the newest event of the channel, whatever it is.
    The only text in it that a person could have written is none: the channel is from a fixed list and the rest are numbers.
    """
    if channel not in _WINEVT_CHANNELS:
        raise ValueError('not an event log channel')
    args = [_system_bin('wevtutil'), 'qe', channel]
    if event_id is not None:
        args.append('/q:*[System[(EventID=%d) and (EventRecordID>%d)]]'
                    % (_winevt_int(event_id, 1, _WINEVT_MAX_ID), _winevt_int(after, 0, 2 ** 63 - 1)))
    args += ['/f:xml', '/c:%d' % _winevt_int(count, 1, 1000), '/rd:%s' % ('true' if newest else 'false')]
    return args


def _winevt_decode(raw):
    """The bytes a Windows tool printed to a pipe (wevtutil, schtasks) as text. They are the console's code page, or UTF-16: a byte order mark says so when there is one, and
    without one the zero bytes of ASCII text written as UTF-16 do."""
    if raw[:2] in (b'\xff\xfe', b'\xfe\xff'):
        return raw.decode('utf-16', 'replace')
    if raw[:1] == b'\x00':                           # UTF-16 without a byte order mark: the zero byte between the letters of ASCII text gives it away
        return raw.decode('utf-16-be', 'replace')
    if b'\x00' in raw[:64]:
        return raw.decode('utf-16-le', 'replace')
    return raw.decode('utf-8-sig', 'replace')


def _winevt_run(args):
    """wevtutil's output as text, or None when it did not run, did not finish, failed (no right to read the channel, no such channel), or said more than it should."""
    try:
        r = subprocess.run(args, capture_output=True, timeout=_WINEVT_RUN_TIMEOUT_S,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except Exception:
        return None
    if r.returncode != 0 or len(r.stdout or b'') > _WINEVT_STDOUT_MAX:
        return None
    return _winevt_decode(r.stdout or b'')


def _winevt_ts_ms(stamp):
    """Epoch milliseconds of an event's SystemTime ('2026-11-18T00:23:45.123456700Z', UTC), or now when it does not read."""
    try:
        import calendar
        return calendar.timegm(time.strptime(str(stamp)[:19], '%Y-%m-%dT%H:%M:%S')) * 1000
    except Exception:
        return int(time.time() * 1000)


def _winevt_valid_ref(m):
    """A character reference as it stands when it names a character XML 1.0 allows, a space when it does not (a parser refuses the whole event for one)."""
    n = int(m.group(1), 16) if m.group(1) else int(m.group(2))
    ok = n in (9, 10, 13) or 0x20 <= n <= 0xd7ff or 0xe000 <= n <= 0xfffd or 0x10000 <= n <= 0x10ffff
    return m.group(0) if ok else ' '


def _winevt_event(chunk):
    """One <Event>...</Event> as {'rid', 'id', 'ts', 'provider', 'data'}, or None when it cannot even be numbered.

    The record id, the event id and the time are read from the text with a pattern that takes digits only, so an event whose text a parser would refuse still has them.
    Its fields are read with the standard library's parser, which expands a declared entity: a chunk that holds a declaration (`<!`) is never parsed, and a character
    that XML 1.0 forbids (a person can type one into a user name) is made a space first. An event that still does not parse is kept without its fields: a failed
    logon that cannot be read is still a failed logon, and an event that stopped the cursor would let one bad name hide every later event of its id.
    """
    m_rid = _WINEVT_RID.search(chunk)
    m_id = _WINEVT_EID.search(chunk)
    if not m_rid or not m_id:
        return None
    m_ts = _WINEVT_TIME.search(chunk)
    ev = {'rid': int(m_rid.group(1)), 'id': int(m_id.group(1)), 'ts': _winevt_ts_ms(m_ts.group(1) if m_ts else ''), 'provider': '', 'data': {}}
    if '<!' in chunk or len(chunk) > _WINEVT_PARSE_MAX:
        return ev
    import xml.etree.ElementTree as ET  # nosec B405  # nosemgrep: use-defused-xml -- a chunk with a declaration (`<!`) returned above, so no entity can be defined or expanded
    try:
        root = ET.fromstring(_WINEVT_BAD_REF.sub(_winevt_valid_ref, _WINEVT_BAD_CHAR.sub(' ', chunk)))  # nosec B314 -- no `<!` in the chunk (see above), the five built-in entities are all it can hold
    except ET.ParseError:
        return ev

    def local(tag):
        return tag.rsplit('}', 1)[-1] if isinstance(tag, str) else ''

    def child(node, name):
        return next((c for c in node if local(c.tag) == name), None)

    sysel = child(root, 'System')
    prov = child(sysel, 'Provider') if sysel is not None else None
    ev['provider'] = (prov.get('Name') if prov is not None else '') or ''
    ed = child(root, 'EventData')
    for i, d in enumerate(list(ed)[:_WINEVT_DATA_MAX] if ed is not None else []):
        if local(d.tag) == 'Data':
            ev['data'].setdefault(d.get('Name') or 'Data%d' % i, d.text or '')
    ud = child(root, 'UserData')            # 1102 and 104 keep their fields here, one level down
    for part in list(ud)[:1] if ud is not None else []:
        for leaf in list(part)[:_WINEVT_DATA_MAX]:
            ev['data'].setdefault(local(leaf.tag), leaf.text or '')
    return ev


def _winevt_parse(text):
    """The events in wevtutil's /f:xml output: [{'rid', 'id', 'ts', 'provider', 'data'}] (an empty list for an empty log), or None when the text holds no event at all
    (an error message, a cut-off answer): nothing is then read from it and the cursor stays. wevtutil prints one <Event> after another with no root, so each is taken on
    its own; one that cannot be parsed does not take the rest with it (see _winevt_event)."""
    if not isinstance(text, str):
        return None
    if not text.strip():
        return []
    chunks = _WINEVT_EVENT.findall(text)
    if not chunks:
        return None
    return [e for e in (_winevt_event(c) for c in chunks[:_WINEVT_MAX_EVENTS]) if e]


def _win_hidden(c):
    """Whether a character is text that hides or reorders other text: a control (C0 and C1), a format character (the bidi marks, embeddings and isolates, the zero-width characters, the
    invisible operators, the interlinear annotations, the tag block that spells ASCII without showing it), the line and paragraph separators, a filler that shows nothing, or a variation
    selector. The category decides, not a list written by hand: the Unicode versions add format characters, a list does not. The server's `persistence.hidden` is the same rule."""
    o = ord(c)
    return (unicodedata.category(c) in ('Cc', 'Cf', 'Zl', 'Zp') or c in _WINEVT_HIDDEN_EXTRA or 0xfe00 <= o <= 0xfe0f or 0xe0100 <= o <= 0xe01ef)


def _winevt_clean(v, limit=_WINEVT_FIELD_MAX):
    """A text from an event for a log line: control characters, the line and paragraph separators and the characters that reorder or hide text become spaces, runs of
    white space become one, and it is cut at `limit` characters."""
    s = ''.join(' ' if _win_hidden(c) else c for c in str(v if v is not None else ''))
    return ' '.join(s.split())[:limit]


def _winevt_q(v, limit=_WINEVT_FIELD_MAX, command=False):
    """A text in double quotes. A double quote inside it becomes a single quote, so a text cannot end its own quotes and carry on as another field. A `command` (the program a new
    service or task runs, with its arguments) has the password it carries replaced first (`_reg_redact`), on the whole text and before the cut, so that the cut cannot leave half of one."""
    if command:
        return '"%s"' % _reg_redact(_winevt_clean(v, 4096))[:limit].replace('"', "'")
    return '"%s"' % _winevt_clean(v, limit).replace('"', "'")


def _winevt_tok(v):
    return ''.join(c for c in str(v if v is not None else '')[:_WINEVT_FIELD_MAX] if c in _WINEVT_TOKEN_CHARS) or '-'


def _winevt_line(ev):
    """One log line for a parsed event: `[4625] failed logon rid=1048576 source=203.0.113.50 ... user="bob"`. The id is written from the event's own number."""
    eid, data = ev['id'], dict(ev['data'])
    label, fields = _WINEVT_FORMATS.get(eid, (None, None))
    if eid == 4698:                                   # the program a new scheduled task runs is inside its XML definition
        m = _WINEVT_TASK_CMD.search(str(data.get('TaskContent') or ''))
        data['@TaskCommand'] = ((m.group(1) + ' ' + (m.group(2) or '')).strip()) if m else ''
    if eid in (4688, 4689):                           # the file name of the program on its own: a path is cut at 64 characters, and a rule names a program by its file name
        data['@Program'] = str(data.get('NewProcessName' if eid == 4688 else 'ProcessName') or '').replace('/', '\\').rsplit('\\', 1)[-1]
    parts = ['[%d]' % eid]
    if label is None:                                 # not one of the ten: the provider, and what the event carries
        parts.append(_winevt_q(ev['provider']))
        fields = tuple((_winevt_tok(k).lower()[:24], k, 'q') for k in list(data)[:6])
    else:
        parts.append(label)
    parts.append('rid=%d' % ev['rid'])
    parts += ['%s=%s' % (key, _winevt_tok(data.get(src))) for key, src, kind in fields if kind == 'tok']
    parts += ['%s=%s' % (key, _winevt_q(data.get(src), _WINEVT_COMMAND_MAX if src == '@TaskCommand' else _WINEVT_FIELD_MAX, src in _WINEVT_COMMAND_FIELDS))
              for key, src, kind in fields if kind == 'q']
    return ' '.join(parts)[:_WINEVT_LINE_MAX]


def _winevt_collect(watch, cursor, run=None):
    """Read what `watch` asks for. Returns (units, baseline, advance).

    units     {'eventlog.Security.4625': [{'message': line, 'ts': ms}, ...]} to send
    baseline  {channel: {id: record}}: the cursors as they stand now, to remember at once (a first sight, a cleared log, an id no longer asked for dropped)
    advance   {channel: {id: record}}: the record of the last event in each unit, to remember once the server has taken the units
    `run` takes an argument list and answers wevtutil's output; the tests hand in one that does not need Windows.
    """
    run = run or _winevt_run
    started = time.time()
    runs = sent = 0
    units, baseline, advance = {}, {}, {}
    for ch in _WINEVT_CHANNELS:
        ids = watch.get(ch)
        if not ids:
            continue
        if runs >= _WINEVT_MAX_RUNS or time.time() - started > _WINEVT_BUDGET_S:
            break
        runs += 1
        seen = _winevt_parse(run(_wevtutil_args(ch, count=1, newest=True)))
        if seen is None:
            continue                                  # unreadable (no right to read it, no such channel): nothing is read, nothing moves
        newest = max((e['rid'] for e in seen), default=0)      # a log with no event yet has newest record 0: whatever comes is new
        old = cursor.get(ch) if isinstance(cursor.get(ch), dict) else {}
        cur = {str(i): old[str(i)] for i in ids if isinstance(old.get(str(i)), int) and not isinstance(old.get(str(i)), bool) and old[str(i)] >= 0}
        if any(v > newest for v in cur.values()):     # the log was cleared: its records start again from 1
            cur = {k: 0 for k in cur}
        for eid in ids:
            key = str(eid)
            if key not in cur:
                cur[key] = newest                     # first sight: start from here
                continue
            if runs >= _WINEVT_MAX_RUNS or sent >= _WINEVT_MAX_LINES or time.time() - started > _WINEVT_BUDGET_S:
                break
            runs += 1
            found = _winevt_parse(run(_wevtutil_args(ch, eid, cur[key], _WINEVT_PER_ID)))
            events = [e for e in (found or []) if e['id'] == eid and e['rid'] > cur[key]]
            events.sort(key=lambda e: e['rid'])
            events = events[:_WINEVT_MAX_LINES - sent]
            if not events:
                continue
            units['eventlog.%s.%d' % (ch, eid)] = [{'message': _winevt_line(e), 'ts': e['ts']} for e in events]
            advance.setdefault(ch, {})[key] = events[-1]['rid']
            sent += len(events)
        baseline[ch] = cur
    return units, baseline, advance


def _winevt_cursor_path():
    return os.path.join(_data_dir(), _WINEVT_CURSOR_FILE)


def _load_winevt_cursor():
    try:
        with open(_winevt_cursor_path(), 'r', encoding='utf-8') as f:
            c = json.load(f)
        return c if isinstance(c, dict) else {}
    except Exception:
        return {}


def _save_winevt_cursor(cur):
    try:
        os.makedirs(_data_dir(), exist_ok=True)
        tmp = _winevt_cursor_path() + '.tmp'
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(cur, f)
        os.replace(tmp, _winevt_cursor_path())
    except Exception:
        pass


def _submit_event_logs(creds, poll_count):
    """Read the events the server asked for and POST them to /api/logs as units. Runs at every check-in; does nothing until the server has asked for an event.

    The cursors a first sight or a cleared log changed are saved at once; the ones that mark events as sent are saved only after the server took them."""
    global _winevt_cursor
    if _winevt_cursor is None:                        # the first call since the agent started: what is on disk is what the last run left, and it is read before anything is decided
        _winevt_cursor = _load_winevt_cursor()
    if not _eventlog_watch:
        if _winevt_cursor:                            # nothing is asked for now: a later ask starts from a fresh first sight, not from a stale record
            _winevt_cursor = {}
            _save_winevt_cursor(_winevt_cursor)
        return
    units, baseline, advance = _winevt_collect(_eventlog_watch, _winevt_cursor)
    merged = {ch: v for ch, v in _winevt_cursor.items() if ch in _eventlog_watch and isinstance(v, dict)}
    merged.update({ch: dict(v) for ch, v in baseline.items()})
    if merged != _winevt_cursor:
        _winevt_cursor = merged
        _save_winevt_cursor(_winevt_cursor)
    if not units:
        return
    try:
        _post_json(creds.get('server_url', '') + '/api/logs',
                   {'device_id': creds.get('device_id', ''), 'token': creds.get('token', ''), 'units': units})
    except Exception as e:
        log.debug('event log: submission failed: %s', e)
        return
    for ch, ids in advance.items():
        _winevt_cursor.setdefault(ch, {}).update(ids)
    _save_winevt_cursor(_winevt_cursor)


# v6.3.1: hail-mary log sweep — Windows has no /var/log, so the sweep is a
# point-in-time pull of the last 24 h of Error/Warning events per channel
# (independent of the cursor machinery above — this is a snapshot, not an
# incremental feed), shaped like the Linux sweep: one pseudo-file per channel.
_LOG_SWEEP_PS_TMPL = (
    "$ErrorActionPreference='SilentlyContinue';"
    "$f=@{LogName='{CHANNEL}';Level=1,2,3;StartTime=(Get-Date).AddHours(-24)};"
    "Get-WinEvent -FilterHashtable $f -MaxEvents 150 | "
    "ForEach-Object { [pscustomobject]@{"
    "  lvl=$_.LevelDisplayName; prov=$_.ProviderName; id=$_.Id;"
    "  t=$_.TimeCreated.ToString('MMM dd HH:mm:ss');"
    "  msg=($_.Message -replace '\\s+',' ')"
    "} | ConvertTo-Json -Compress }"
)
_log_sweep_cfg = {'force': False}


def collect_log_sweep():
    """One-shot sweep: recent Error/Warning Event Log entries per channel as
    pseudo-files ('eventlog:System', …). Off-Windows returns empty."""
    if not sys.platform.startswith('win'):
        return {'files': [], 'scanned': 0, 'skipped': 0}
    files = []
    scanned = skipped = 0
    now = int(time.time())
    for chan in ('System', 'Application'):
        scanned += 1
        ps = _LOG_SWEEP_PS_TMPL.replace('{CHANNEL}', chan)
        try:
            r = subprocess.run([_powershell_bin(), '-NoProfile', '-NonInteractive',
                                '-Command', ps],
                               capture_output=True, text=True, timeout=60,
                               creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        except Exception:
            skipped += 1
            continue
        if r.returncode != 0:
            skipped += 1
            continue
        lines = []
        for raw in (r.stdout or '').splitlines():
            raw = raw.strip()
            if not raw:
                continue
            try:
                o = json.loads(raw)
            except Exception:
                continue
            lines.append((f"{o.get('t','')} {o.get('lvl','')} "
                          f"{o.get('prov','')}[{o.get('id','')}]: "
                          f"{o.get('msg','')}").strip()[:512])
        if not lines:
            continue
        err_hits = sum(1 for l in lines if 'Error' in l or 'Critical' in l)
        files.append({'path': f'eventlog:{chan}', 'mtime': now,
                      'size': sum(len(l) for l in lines),
                      'score': round((err_hits / len(lines)) * 10 + 2, 2),
                      'lines': lines[:400], 'truncated': False})
    return {'files': files, 'scanned': scanned, 'skipped': skipped}


# PowerShell: local users + whether each is in the Administrators group + when
# its password was last set. One pipe-separated line per user.
_LOCAL_USERS_PS = (
    "$ErrorActionPreference='SilentlyContinue';"
    "$admins=@(); try { $admins=@(Get-LocalGroupMember -Group 'Administrators' | "
    "ForEach-Object { ($_.Name -split '\\\\')[-1] }) } catch {};"
    "Get-LocalUser | ForEach-Object { "
    "$pls=0; if ($_.PasswordLastSet) { $pls=[int][double]::Parse((Get-Date $_.PasswordLastSet -UFormat %s)) };"
    "'{0}|{1}|{2}|{3}' -f $_.Name, [int][bool]$_.Enabled, $pls, [int]($admins -contains $_.Name) }"
)


def _parse_local_accounts(stdout, now):
    """Map Get-LocalUser output to the server's account-audit shape
    ({user, uid, shell, home, login, locked, sudo, age_days, flags}). Windows has
    no numeric uid (SIDs) → uid=-1; Administrators membership → sudo/'admin' flag.
    Pure — unit-testable off-Windows."""
    out = []
    for ln in (stdout or '').splitlines():
        parts = ln.strip().split('|')
        if len(parts) != 4 or not parts[0]:
            continue
        name, en, pls, adm = parts
        enabled = en.strip() == '1'
        is_admin = adm.strip() == '1'
        try:
            pls_i = int(pls)
        except ValueError:
            pls_i = 0
        age = int((now - pls_i) / 86400) if pls_i > 0 else None
        flags = []
        if is_admin:
            flags.append('admin')
        if not enabled:
            flags.append('disabled')
        out.append({'user': name[:64], 'uid': -1, 'shell': '', 'home': '',
                    'login': enabled, 'locked': not enabled, 'sudo': is_admin,
                    'age_days': age, 'flags': flags})
        if len(out) >= 200:
            break
    return out


def get_local_accounts():
    """Local Windows users → the server's account-audit card, or []. Off-Win []."""
    if not sys.platform.startswith('win'):
        return []
    try:
        r = subprocess.run([_powershell_bin(), '-NoProfile', '-NonInteractive',
                            '-Command', _LOCAL_USERS_PS],
                           capture_output=True, text=True, timeout=30)
        if r.returncode != 0:
            return []
        return _parse_local_accounts(r.stdout, int(time.time()))
    except Exception:
        return []


def _audit_mode():
    """v4.10.0: observe-only (read-only) flag — an operator-owned file the server
    can't clear. When set, the agent refuses every command (parity with the Linux
    agent's /etc/remotepower/audit-mode). Lives in ProgramData\\RemotePower."""
    try:
        return os.path.exists(os.path.join(_data_dir(), 'audit-mode'))
    except Exception:
        return False


def _reboot_required():
    """v6.2.0: Windows pending-reboot detection → sysinfo.reboot_required (bool).

    Parity with the Linux agent's /run/reboot-required. This is THE gap the
    Windows updater created: it installs updates with -IgnoreReboot and used to
    leave the host in a pending-reboot state that the operator never saw. The
    three canonical signals (a True on ANY of them means a reboot is pending):
      1. Component Based Servicing\\RebootPending          (servicing / .NET / role changes)
      2. WindowsUpdate\\Auto Update\\RebootRequired        (a Windows Update needs it)
      3. Session Manager\\PendingFileRenameOperations       (a file swap queued for boot)
    Pure registry reads via stdlib winreg — no PowerShell, no subprocess. On a
    non-Windows box (tests) winreg is absent, so this returns False, not an error.
    """
    try:
        import winreg
    except Exception:
        return False
    HKLM = winreg.HKEY_LOCAL_MACHINE

    def _key_exists(path):
        try:
            winreg.CloseKey(winreg.OpenKey(HKLM, path))
            return True
        except FileNotFoundError:
            return False
        except OSError:
            return False

    if _key_exists(r'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'):
        return True
    if _key_exists(r'SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'):
        return True
    try:
        k = winreg.OpenKey(HKLM, r'SYSTEM\CurrentControlSet\Control\Session Manager')
        try:
            val, _typ = winreg.QueryValueEx(k, 'PendingFileRenameOperations')
            # A non-empty multi-string means at least one rename is queued for boot.
            if val and any(str(s).strip() for s in val):
                return True
        except FileNotFoundError:
            pass
        finally:
            winreg.CloseKey(k)
    except OSError:
        pass
    return False


_NT_KEY = r'SOFTWARE\Microsoft\Windows NT\CurrentVersion'


def _reg_number(winreg, key, name):
    """A whole number from a value of an open key (a DWORD, as UBR is written, or text that is digits), else None."""
    try:
        value, _kind = winreg.QueryValueEx(key, name)
    except OSError:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    # ASCII digits only: str.isdigit() is true for a superscript two, which int() refuses
    if isinstance(value, str) and value.strip().isascii() and value.strip().isdigit():
        return int(value.strip())
    return None


def get_win_build():
    """The build of this Windows, from HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion: {build, ubr, display_version, edition,
    product, installation_type}, or {} where there is no build to say (off Windows, a key that cannot be read).

    build is CurrentBuildNumber, ubr is the revision (it changes with every cumulative update), display_version is DisplayVersion
    (ReleaseId on a build from before 20H2), edition is EditionID, product is ProductName and installation_type is InstallationType
    ("Client", "Server", "Server Core"). Read only, in the 64-bit view; a text is capped and ubr is a whole number. ProductName says
    "Windows 10" on many builds of Windows 11, so the server does not take the family from it: it takes it from the build number. The
    installation type is what tells a server from a client: the multi-session edition of Windows 10 and 11 is a client system whose
    EditionID is "ServerRdsh"."""
    try:
        import winreg
    except Exception:
        return {}
    view = getattr(winreg, 'KEY_WOW64_64KEY', 0)
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _NT_KEY, 0, winreg.KEY_READ | view)
    except OSError:
        return {}
    try:
        build = _reg_text(winreg, key, 'CurrentBuildNumber') or _reg_text(winreg, key, 'CurrentBuild')
        ubr = _reg_number(winreg, key, 'UBR')
        display = _reg_text(winreg, key, 'DisplayVersion') or _reg_text(winreg, key, 'ReleaseId')
        edition = _reg_text(winreg, key, 'EditionID')
        product = _reg_text(winreg, key, 'ProductName')
        installation = _reg_text(winreg, key, 'InstallationType')
    finally:
        winreg.CloseKey(key)
    if not (build.isascii() and build.isdigit()):
        return {}
    out = {'build': build[:8]}
    if ubr is not None and 0 <= ubr <= 999999:
        out['ubr'] = ubr
    for name, value, limit in (('display_version', display, 16), ('edition', edition, 40), ('product', product, 80),
                               ('installation_type', installation, 24)):
        if value:
            out[name] = value[:limit]
    return out


# ── SQL Server (8.0.2) ────────────────────────────────────────────────────────────────────────────────────────────────
# The instances of the SQL Server database engine on this host, from what the setup of SQL Server wrote into the registry: the name of the instance, its edition and the build
# the engine runs. The registry is read and nothing else: no SQL login is used and no connection is made to the server. The build is what tells a person whether the instance was
# ever updated and which release it is, so the server says that (sql_server.describe); the agent only reports. A host with no SQL Server answers {'instances': []}; a host whose keys
# cannot be read answers nothing, so that "could not look" is never read as "none".

MAX_SQL_INSTANCES = 16
_SQL_ROOT = 'SOFTWARE\\Microsoft\\Microsoft SQL Server'
_SQL_BUILD = re.compile(r'[0-9]{1,2}\.[0-9]{1,2}\.[0-9]{1,5}(?:\.[0-9]{1,5})?')
_SQL_NAME = re.compile(r'[A-Za-z0-9_$#@-]{1,64}')


def _reg_values(winreg, key, limit=64):
    """The (name, value) pairs of an open key, at most `limit`. A key that cannot be enumerated gives what was read before the failure."""
    out = []
    for index in range(limit):
        try:
            name, value, _kind = winreg.EnumValue(key, index)
        except OSError:
            break
        out.append((name, value))
    return out


def _sql_open(winreg, path, view):
    """An open key of HKEY_LOCAL_MACHINE in one view of the registry, or None when it is not there. Raises OSError for any other reason (no right to read it)."""
    try:
        return winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ | view)
    except FileNotFoundError:
        return None


def _sql_build(winreg, instance_id, view):
    """The build of one instance: the version the engine reports (MSSQLServer\\CurrentVersion), else the patch level the setup recorded, else its version."""
    for path, name in ((_SQL_ROOT + '\\' + instance_id + '\\MSSQLServer\\CurrentVersion', 'CurrentVersion'),
                       (_SQL_ROOT + '\\' + instance_id + '\\Setup', 'PatchLevel'),
                       (_SQL_ROOT + '\\' + instance_id + '\\Setup', 'Version')):
        try:
            key = _sql_open(winreg, path, view)
        except OSError:
            continue
        if key is None:
            continue
        try:
            text = _reg_text(winreg, key, name)
        finally:
            winreg.CloseKey(key)
        if _SQL_BUILD.fullmatch(text):
            return text
    return ''


def get_sql_server():
    """{'instances': [{name, build, edition, wow64}]} for the SQL Server database engines of this host (at most MAX_SQL_INSTANCES, by name), {'instances': []} when there is none, or {}
    when this is not Windows or the keys could not be read. Both views of the registry are read: a 32-bit instance on a 64-bit Windows lives in the 32-bit one."""
    try:
        import winreg
    except Exception:
        return {}
    views = [(getattr(winreg, 'KEY_WOW64_64KEY', 0), False)]
    if getattr(winreg, 'KEY_WOW64_32KEY', 0):
        views.append((winreg.KEY_WOW64_32KEY, True))
    found = {}
    unreadable = False
    for view, wow64 in views:
        try:
            names = _sql_open(winreg, _SQL_ROOT + '\\Instance Names\\SQL', view)
        except OSError:
            unreadable = True
            continue
        if names is None:
            continue
        try:
            pairs = _reg_values(winreg, names)
        finally:
            winreg.CloseKey(names)
        for name, instance_id in pairs:
            if not (isinstance(name, str) and _SQL_NAME.fullmatch(name) and isinstance(instance_id, str) and _SQL_NAME.fullmatch(instance_id.replace('.', '_'))):
                continue
            if name.lower() in found:
                continue
            build = _sql_build(winreg, instance_id, view)
            if not build:
                continue
            edition = ''
            try:
                key = _sql_open(winreg, _SQL_ROOT + '\\' + instance_id + '\\Setup', view)
            except OSError:
                key = None
            if key is not None:
                try:
                    edition = _reg_text(winreg, key, 'Edition')[:80]
                finally:
                    winreg.CloseKey(key)
            found[name.lower()] = {'name': name, 'build': build, 'edition': edition, 'wow64': wow64}
    if not found and unreadable:
        return {}
    rows = sorted(found.values(), key=lambda r: (r['name'].lower(), r['name']))
    return {'instances': rows[:MAX_SQL_INSTANCES]}


# ─── exported file shares and the TPM ────────────────────────────────────────────────────────────────────────────
#
# Two slow probes, each its own PowerShell, run with the system information (every twelfth poll) and held to a time budget between them:
# a probe that fails, or that the host cannot answer (no Get-SmbShare without the Server service, no Get-Tpm on a Server Core without
# the module), sends nothing, and what is not sent is not read as "none". The answers are parsed here and capped; the server cleans them
# again (windows_host.clean_shares, clean_tpm).

SLOW_PROBE_BUDGET_S = 40        # seconds the two probes may take together
SLOW_PROBE_EACH_S = 20          # and the longest one of them may take
MAX_PROBE_OUTPUT = 2000000      # characters of an answer that are parsed: a longer one is taken as no answer, so a huge list is never turned into objects
MAX_SHARES_SENT = 100           # the shares one report lists; `count` still says how many there are
MAX_SHARES_READ = 5000          # rows of the answer that are looked at

# PowerShell: the shares, as JSON, with ConvertTo-Json -InputObject so that one share is still a list. A share that ends in $ is
# administrative (ADMIN$, C$, IPC$ and any hidden one): the agent counts those and does not list them.
_SHARES_PS = (
    "$ErrorActionPreference='Stop';"
    "$s=@(Get-SmbShare | ForEach-Object { [pscustomobject]@{name=[string]$_.Name; path=[string]$_.Path;"
    " description=[string]$_.Description; encrypted=[bool]$_.EncryptData} });"
    "ConvertTo-Json -InputObject $s -Compress -Depth 3"
)

# PowerShell: the TPM. Get-Tpm says whether one is present, ready and enabled; Win32_Tpm says which specification it follows. A part
# that the host cannot answer is left out of the object, so a missing answer is never a false.
_TPM_PS = (
    "$ErrorActionPreference='SilentlyContinue';"
    "$t=Get-Tpm;"
    "$w=Get-CimInstance -Namespace 'root\\cimv2\\Security\\MicrosoftTpm' -ClassName Win32_Tpm;"
    "$o=@{};"
    "if($t){$o.present=[bool]$t.TpmPresent;$o.ready=[bool]$t.TpmReady;$o.enabled=[bool]$t.TpmEnabled};"
    "if($w){$o.spec=[string]$w.SpecVersion};"
    "ConvertTo-Json -InputObject $o -Compress"
)


def _parse_smb_shares(stdout):
    """The answer of _SHARES_PS as {count, admin_count, items}, or None when it is not an answer. Pure.

    `count` is the number of shares an operator made (every name that does not end in $), `admin_count` the number that end in $, and
    `items` the first MAX_SHARES_SENT by name: {name, path, description, encrypted}. An answer with no row at all is not
    an answer: a running Server service always has IPC$, so nothing at all means the cmdlet could not look."""
    if not stdout or len(stdout) > MAX_PROBE_OUTPUT:
        return None
    try:
        data = json.loads(stdout.strip())
    except ValueError:
        return None
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        return None
    admin, shares = 0, []
    for row in data[:MAX_SHARES_READ]:
        if not isinstance(row, dict):
            continue
        name = str(row.get('name') or '').strip()
        if not name:
            continue
        if name.endswith('$'):
            admin += 1
            continue
        item = {'name': name[:80], 'path': str(row.get('path') or '')[:260], 'description': str(row.get('description') or '')[:200]}
        if isinstance(row.get('encrypted'), bool):
            item['encrypted'] = row['encrypted']
        shares.append(item)
    if not shares and not admin:
        return None
    shares.sort(key=lambda r: (r['name'].lower(), r['name']))
    return {'count': len(shares), 'admin_count': admin, 'items': shares[:MAX_SHARES_SENT]}


def _parse_tpm(stdout):
    """The answer of _TPM_PS as {present, ready, enabled, spec}, or None. Pure.

    A flag is kept only when it is true or false. `spec` is the version of the specification at the front of Win32_Tpm's SpecVersion
    ("2.0, 0, 1.59" -> "2.0")."""
    try:
        data = json.loads((stdout or '').strip() or 'null')
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    out = {}
    for key in ('present', 'ready', 'enabled'):
        if isinstance(data.get(key), bool):
            out[key] = data[key]
    spec = data.get('spec')
    m = re.match(r'\s*(\d{1,2}(?:\.\d{1,2})?)(?![\d.])', spec) if isinstance(spec, str) else None
    if m:
        out['spec'] = m.group(1)
    return out or None


def _run_probe_ps(script, timeout):
    """The output of a PowerShell probe, or None when it did not run, ran out of time or failed."""
    try:
        r = subprocess.run([_powershell_bin(), '-NoProfile', '-NonInteractive', '-Command', script],
                           capture_output=True, text=True, timeout=timeout,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except Exception:
        return None
    return r.stdout if r.returncode == 0 else None


def get_smb_shares(timeout=SLOW_PROBE_EACH_S):
    """The file shares this host exports ({count, admin_count, items}), or {} (off Windows, or the probe could not look)."""
    if not sys.platform.startswith('win'):
        return {}
    return _parse_smb_shares(_run_probe_ps(_SHARES_PS, timeout)) or {}


def get_tpm(timeout=SLOW_PROBE_EACH_S):
    """The TPM of this host ({present, ready, enabled, spec}, whatever the host could answer), or {}."""
    if not sys.platform.startswith('win'):
        return {}
    return _parse_tpm(_run_probe_ps(_TPM_PS, timeout)) or {}


def collect_slow_probes(budget=SLOW_PROBE_BUDGET_S):
    """{'shares': ..., 'tpm': ...} for what the host answered, within `budget` seconds in all. A probe that is not reached in time, that
    raises or that has no answer leaves its key out."""
    out = {}
    deadline = time.monotonic() + budget
    for key, probe in (('shares', get_smb_shares), ('tpm', get_tpm)):
        left = deadline - time.monotonic()
        if left < 3:
            break
        try:
            got = probe(timeout=min(SLOW_PROBE_EACH_S, left))
        except Exception:
            continue
        if got:
            out[key] = got
    return out


# ── browser extensions (8.0.2) ────────────────────────────────────────────────────────────────────────────────────────
# BEGIN browser-extension collector (the same text in the three agents; tests/test_v802_browser_extensions.py holds that)
# What the Chromium browsers (Chrome, Edge, Brave, Chromium, Vivaldi) and Firefox keep in the profile of each account of the host: the extensions, with the permissions their manifests
# name. It reads files and changes nothing, on the system-information cadence. Everything it reads is in folders that a person of the host owns, and the agent reads as root or SYSTEM, so it
# trusts none of it and is bounded on every side:
#   - no link is followed anywhere below the folder of an account (a person can make a link in their own folder), and only a plain file is opened, and without waiting: a pipe put where a
#     manifest should be would otherwise hold the agent for good;
#   - a file is read up to its limit, and a run ends at MAX_EXT_FILES files, MAX_EXT_BYTES bytes or MAX_EXT_SECONDS seconds, whichever comes first, and says it was cut; a file with a
#     second name (a hard link) is not read, and a read that has to wait for a mount that does not answer is left behind after MAX_EXT_WAIT seconds, without a second one started beside it;
#   - what could not be read is told from what is not there: a link where a folder or a file should be, a file that is too big, has a second name or is not JSON, a profile left out because
#     there are more than MAX_EXT_PROFILES of them: each marks the list cut, and only a folder or a file that does not exist does not;
#   - a browser is read for at most MAX_EXT_PROFILES profiles, a folder for at most MAX_EXT_LIST entries, an account lists at most MAX_EXT_PER_ACCOUNT rows (so that one account cannot use the
#     whole report and push the others out) and a host at most MAX_EXT_ROWS;
#   - a file that is not JSON, is nested too deeply to be read or is of the wrong kind is one extension left out. It never ends the walk.
# Linux and macOS open each component relative to the one before it, with O_NOFOLLOW. Windows cannot, and checks every component for a link or a junction before the read and again after it.
# The agent sends what the files say; the server decides what deserves a look.
import errno as _ext_errno
import threading as _ext_threading
MAX_EXT_ROWS = 300
MAX_EXT_PER_ACCOUNT = 100
MAX_EXT_MANIFEST = 262144           # bytes of a manifest or a messages file that are read
MAX_EXT_PREFS = 2 * 1024 * 1024     # bytes of a browser's own preferences that are read: they say whether each extension is on (a parsed file takes about 35 times its size)
MAX_EXT_PROFILES = 20               # profiles looked at in one browser of one account
MAX_EXT_LIST = 1000                 # entries of one folder that are looked at
MAX_EXT_FILES = 4000                # files opened in one run
MAX_EXT_BYTES = 48 * 1024 * 1024    # bytes read in one run
MAX_EXT_SECONDS = 20                # seconds one run may take
MAX_EXT_WAIT = MAX_EXT_SECONDS + 15  # seconds the caller waits for a run, whatever a read of a file does
MAX_EXT_PERMS = 40
MAX_EXT_HOSTS = 20
_CHROMIUM_ID = re.compile(r'[a-p]{32}')
_EXT_MSG = re.compile(r'__MSG_([A-Za-z0-9_@]+)__')
_EXT_LOCALE = re.compile(r'[A-Za-z_-]{2,12}')
_FIREFOX_SYSTEM = ('app-builtin', 'app-builtin-addons', 'app-system-addons')   # what Mozilla ships inside the browser is not an extension someone added
# What the server turns into a flag (browser_extensions.py: the permissions of _BY_PERMISSION and the host patterns of BROAD_HOSTS). They are listed first, so that a manifest that pads
# its lists cannot push one of them past the cut; a test holds this list to the server's.
_EXT_WATCH = frozenset(('cookies', 'nativeMessaging', 'webRequestBlocking', 'proxy', 'debugger', 'management', 'history',
                        '<all_urls>', '*://*/*', 'http://*/*', 'https://*/*', '*://*/', 'file:///*'))
_EXT_REPARSE = 0x400                # FILE_ATTRIBUTE_REPARSE_POINT: a link, a junction or a mount point on Windows
_EXT_FD = hasattr(os, 'supports_dir_fd') and os.open in os.supports_dir_fd      # a folder can be opened relative to another (Linux, macOS)
_EXT_FILE = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0) | getattr(os, 'O_BINARY', 0)
_EXT_DIR = os.O_RDONLY | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_DIRECTORY', 0) | getattr(os, 'O_CLOEXEC', 0)
# What the run in progress has used, and the folder it is confined to: the folder of the account (`base`).
_EXT_RUN = {'base': None, 'files': 0, 'bytes': 0, 'until': 0.0, 'over': False, 'cut': False}
_EXT_THREAD = None     # the thread of a run that did not come back


def _ext_spent():
    """True once the run has used what it may. The report says it was cut."""
    run = _EXT_RUN
    if run['files'] >= MAX_EXT_FILES or run['bytes'] >= MAX_EXT_BYTES or time.monotonic() >= run['until']:
        run['over'] = True
    return run['over']


def _ext_is_link(st):
    """True for a link and, on Windows, for a junction or a mount point, which lstat shows as a plain folder that carries the reparse attribute."""
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, 'st_file_attributes', 0) & _EXT_REPARSE)


def _ext_enter(home, root):
    """Confine the next reads to the folder of the account: `home`, or the folder above `root` when the caller names none."""
    _EXT_RUN['base'] = home or os.path.dirname(root)


def _ext_parts(path):
    """The components of `path` below the folder of the account, or None when it is not below it or no run has set the folder."""
    base = _EXT_RUN['base']
    if not base:
        return None
    try:
        rel = os.path.relpath(path, base)
    except ValueError:
        return None
    parts = [] if rel == '.' else rel.split(os.sep)
    return None if os.path.isabs(rel) or '..' in parts or '' in parts else parts


def _ext_fd(parts, directory):
    """An open descriptor for the path made of `parts` below the folder of the account, reached one component at a time without following a link, or None. The last component has to be
    a folder when `directory` is set and a plain file otherwise, and a plain file is opened without waiting."""
    try:
        fd = os.open(_EXT_RUN['base'], _EXT_DIR & ~getattr(os, 'O_NOFOLLOW', 0))     # the folder of the account is the system's own: a link the administrator made to it is followed
    except OSError:
        return None
    try:
        for i, name in enumerate(parts):
            nxt = os.open(name, _EXT_FILE if i == len(parts) - 1 and not directory else _EXT_DIR, dir_fd=fd)
            os.close(fd)
            fd = nxt
        if not (stat.S_ISDIR if directory else stat.S_ISREG)(os.fstat(fd).st_mode):
            raise OSError('not what was asked for')
        return fd
    except (OSError, ValueError) as exc:
        code = getattr(exc, 'errno', None)
        if code == _ext_errno.ENOTDIR:
            # opening a link to a folder as a folder fails the way a plain file where a folder should be does; only the link is something a person put there to be followed, so it is looked at
            try:
                if stat.S_ISLNK(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
                    _EXT_RUN['cut'] = True
            except Exception:
                pass
        elif code != _ext_errno.ENOENT:
            _EXT_RUN['cut'] = True          # a link, a pipe, a folder that does not answer: not "nothing there", so the list may be missing what a person put there
        try:
            os.close(fd)
        except OSError:
            pass
        return None


def _ext_chain(parts):
    """Where a folder cannot be opened relative to another (Windows): True when no component below the folder of the account is a link or a junction. A link, or a component that cannot be
    asked about for another reason than that it is not there, marks the list cut; a component that is not there does not."""
    cur = _EXT_RUN['base']
    try:
        for name in parts:
            cur = os.path.join(cur, name)
            if _ext_is_link(os.lstat(cur)):
                _EXT_RUN['cut'] = True
                return False
    except OSError as exc:
        if getattr(exc, 'errno', None) not in (_ext_errno.ENOENT, _ext_errno.ENOTDIR):
            _EXT_RUN['cut'] = True
        return False
    return True


def _ext_isdir(path):
    """True for a folder that is a folder: a link to one is not followed, nor is a link anywhere below the folder of the account. Outside a run (the agents ask this to find the accounts)
    the last component is the only one looked at."""
    if _EXT_RUN['base'] is None:
        try:
            st = os.lstat(path)
        except OSError:
            return False
        return stat.S_ISDIR(st.st_mode) and not _ext_is_link(st)
    parts = _ext_parts(path)
    if parts is None:
        return False
    if _EXT_FD:
        fd = _ext_fd(parts, True)
        if fd is not None:
            os.close(fd)
        return fd is not None
    return _ext_chain(parts)


def _ext_ls(path):
    """The names in a folder, sorted, at most MAX_EXT_LIST of them (the run is marked cut when there were more); nothing when it cannot be read or a link stands on the way."""
    parts = _ext_parts(path)
    if parts is None or _ext_spent():
        return []
    names = []
    try:
        if _EXT_FD:
            fd = _ext_fd(parts, True)
            if fd is None:
                return []
            try:
                try:
                    with os.scandir(fd) as it:
                        for entry in it:
                            names.append(entry.name)
                            if len(names) > MAX_EXT_LIST:
                                break
                except TypeError:           # Python before 3.7 cannot scan a descriptor
                    names = os.listdir(fd)
            finally:
                os.close(fd)
        elif _ext_chain(parts):
            with os.scandir(path) as it:
                for entry in it:
                    names.append(entry.name)
                    if len(names) > MAX_EXT_LIST:
                        break
    except OSError:
        return []
    if len(names) > MAX_EXT_LIST:
        names = names[:MAX_EXT_LIST]
        _EXT_RUN['cut'] = True
    return sorted(names)


def _ext_read(fd, limit):
    """What an open plain file holds, or None when it is bigger than `limit`, has a second name (a hard link: the file may be one the account has no business with), or would take the run past
    the bytes it may read. The bytes count against the run."""
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > limit or st.st_nlink > 1:
        return None
    if _EXT_RUN['bytes'] + st.st_size > MAX_EXT_BYTES:
        _EXT_RUN['over'] = True             # the run ends before the file that would take it over the budget, and says so
        return None
    chunks, got = [], 0
    while got <= limit:
        chunk = os.read(fd, min(65536, limit + 1 - got))
        if not chunk:
            break
        chunks.append(chunk)
        got += len(chunk)
    _EXT_RUN['bytes'] += got
    return b''.join(chunks) if got <= limit else None


def _ext_strip_comments(text):
    """The text without `//` and `/* */` comments, which a browser reads in a manifest (a manifest with one was left out of the list). A quoted text is copied as it stands: a `//` in an address
    is not a comment. An unterminated comment is an error."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c == '"':
            j = i + 1
            while j < n and text[j] != '"':
                j += 2 if text[j] == '\\' else 1
            out.append(text[i:j + 1])
            i = j + 1
        elif text.startswith('//', i):
            j = text.find('\n', i)
            i = n if j < 0 else j
        elif text.startswith('/*', i):
            j = text.find('*/', i + 2)
            if j < 0:
                raise ValueError('a comment that does not end')
            out.append(' ')
            i = j + 2
        else:
            out.append(c)
            i += 1
    return ''.join(out)


def _ext_parse(text):
    """The JSON in `text`, and when it is not JSON as it stands, the JSON it is once its comments are taken out."""
    try:
        return json.loads(text)
    except ValueError:
        return json.loads(_ext_strip_comments(text))


def _ext_same(fd, path):
    """True when `path` still names the file `fd` is (device and file number), and is not a link. Where a folder cannot be opened relative to another (Windows) the path is checked for links
    before it is opened, and a person who owns the folder can put a link in and take it out again between the check and the open; the file that was opened is then not the one at the path."""
    try:
        a, b = os.fstat(fd), os.lstat(path)
    except OSError:
        return False
    if not (a.st_dev and a.st_ino and b.st_dev and b.st_ino):       # a system that does not say which file it is (some versions of Windows): what is left is the check for a link
        return not _ext_is_link(b)
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino) and not _ext_is_link(b)


def _ext_json(path, limit=MAX_EXT_MANIFEST):
    """The JSON object in a file, or None: not there, a link or a link on the way, not a plain file, bigger than `limit`, with a second name, not JSON (comments are read as a browser reads
    them), nested too deeply to be read, not an object, or the run has used what it may. Everything but "not there" marks the list cut: a file that exists and was not used is an extension
    that may be missing from it."""
    parts = _ext_parts(path)
    if parts is None or _ext_spent():
        return None
    try:
        if _EXT_FD:
            fd = _ext_fd(parts, False)
            if fd is None:
                return None
            _EXT_RUN['files'] += 1      # a file that was opened counts, whatever it turns out to be and whether or not it is read
            try:
                raw = _ext_read(fd, limit)
            finally:
                os.close(fd)
        else:
            if not _ext_chain(parts):
                return None
            fd = os.open(path, _EXT_FILE)
            _EXT_RUN['files'] += 1
            try:
                raw = _ext_read(fd, limit) if _ext_same(fd, path) else None
            finally:
                os.close(fd)
            if not _ext_chain(parts):
                return None
        if raw is None:
            _EXT_RUN['cut'] = True
            return None
        data = _ext_parse(raw.decode('utf-8-sig', 'replace'))
    except (OSError, ValueError, RecursionError, MemoryError) as exc:
        if getattr(exc, 'errno', None) not in (_ext_errno.ENOENT, _ext_errno.ENOTDIR):
            _EXT_RUN['cut'] = True
        return None
    if not isinstance(data, dict):
        _EXT_RUN['cut'] = True
        return None
    return data


def _ext_strings(value, limit):
    """The text items of a list, each cut to 100 characters, none twice, at most `limit`. The words the server flags (_EXT_WATCH) come first, then the rest in the order they stand, so that
    a long list cannot push one of them past the cut. At most 400 items are looked at."""
    seen, first, rest = set(), [], []
    for item in value if isinstance(value, list) else []:
        if isinstance(item, str) and item:
            text = item[:100]
            if text not in seen:
                seen.add(text)
                (first if text in _EXT_WATCH else rest).append(text)
                if len(seen) >= 400:
                    break
    return (first + rest)[:limit]


def _ext_hosts(manifest):
    """The host patterns of a manifest: the ones it asks for and the ones its content scripts match (the first 50 scripts)."""
    raw = list(manifest.get('host_permissions') if isinstance(manifest.get('host_permissions'), list) else [])
    for script in (manifest.get('content_scripts') if isinstance(manifest.get('content_scripts'), list) else [])[:50]:
        if isinstance(script, dict) and isinstance(script.get('matches'), list):
            raw += script['matches'][:100]
    return _ext_strings(raw, MAX_EXT_HOSTS)


def _ext_localized(ext_dir, manifest, text):
    """A manifest text as a person reads it: `__MSG_key__` is looked up in the messages file of the extension (its default locale, then English); an empty text when it cannot
    be, so the caller can fall back to the id. Any other text is returned as it is."""
    if not isinstance(text, str):
        return ''
    m = _EXT_MSG.fullmatch(text.strip())
    if not m:
        return text
    loc = manifest.get('default_locale')
    for lang in ([loc] if isinstance(loc, str) and _EXT_LOCALE.fullmatch(loc) else []) + ['en', 'en_US']:
        msgs = _ext_json(os.path.join(ext_dir, '_locales', lang, 'messages.json'))
        for key, entry in (msgs.items() if msgs else ()):
            if isinstance(key, str) and key.lower() == m.group(1).lower() and isinstance(entry, dict) and isinstance(entry.get('message'), str) and entry['message'].strip():
                return entry['message']
    return ''


def _chromium_settings(profile_dir):
    """({extension id: True when it is on}, {extension id: folder}) from the preferences of a Chromium profile: state 1 is on and any other state is off, and the folder is the one an extension
    that was loaded unpacked (location 4) is loaded from, which is not under `Extensions`. Both empty when the preferences cannot be read."""
    out, unpacked = {}, {}
    for fname in ('Preferences', 'Secure Preferences'):
        prefs = _ext_json(os.path.join(profile_dir, fname), MAX_EXT_PREFS)
        ext = prefs.get('extensions') if prefs else None
        settings = ext.get('settings') if isinstance(ext, dict) else None
        for ext_id, rec in (settings.items() if isinstance(settings, dict) else ()):
            state = rec.get('state') if isinstance(rec, dict) else None
            if isinstance(state, int) and not isinstance(state, bool):
                out.setdefault(ext_id, state == 1)
            if isinstance(rec, dict) and rec.get('location') == 4 and isinstance(rec.get('path'), str) and rec['path'] and isinstance(ext_id, str) and _CHROMIUM_ID.fullmatch(ext_id):
                unpacked.setdefault(ext_id, rec['path'])
    return out, unpacked


def _chromium_states(profile_dir):
    """{extension id: True when it is on} from the preferences of a Chromium profile: state 1 is on and any other state is off. Empty when they cannot be read."""
    return _chromium_settings(profile_dir)[0]


def _chromium_row(ext_id, vdir, m, browser, user, profile, states):
    row = {'browser': browser, 'user': user, 'profile': profile, 'id': ext_id,
           'name': (_ext_localized(vdir, m, m.get('name')) or ext_id)[:120], 'version': str(m.get('version') or '')[:40],
           'permissions': _ext_strings(m.get('permissions'), MAX_EXT_PERMS), 'hosts': _ext_hosts(m)}
    if ext_id in states:
        row['enabled'] = states[ext_id]
    return row


def _chromium_profile_rows(profile_dir, browser, user, profile, room=MAX_EXT_PER_ACCOUNT):
    """The extensions of one Chromium profile: one row for each extension folder that holds a manifest (the highest version folder that does), then the ones loaded unpacked from a folder
    inside the folder of the account, at most `room` of them. The caller asks for one more than it will keep, so that it can tell a full list from a cut one."""
    root = os.path.join(profile_dir, 'Extensions')
    rows, settings = [], None
    for ext_id in ([n for n in _ext_ls(root) if _CHROMIUM_ID.fullmatch(n)] if _ext_isdir(root) else []):
        if _ext_spent() or len(rows) >= room:
            break
        ext_root = os.path.join(root, ext_id)
        best = None
        for ver in reversed(_ext_ls(ext_root)):
            manifest = _ext_json(os.path.join(ext_root, ver, 'manifest.json'))
            if manifest is not None:
                best = (os.path.join(ext_root, ver), manifest)
                break
        if best is None:
            continue
        if settings is None:
            settings = _chromium_settings(profile_dir)
        rows.append(_chromium_row(ext_id, best[0], best[1], browser, user, profile, settings[0]))
    if len(rows) < room and not _ext_spent():
        if settings is None:
            settings = _chromium_settings(profile_dir)
        listed = {r['id'] for r in rows}
        for ext_id in sorted(settings[1]):
            if _ext_spent() or len(rows) >= room:
                break
            if ext_id in listed:
                continue
            where = os.path.join(settings[1][ext_id], 'manifest.json')
            if _ext_parts(where) is None:       # a folder outside the account's own is not below it: nothing is read, and the list says that it may be missing one
                _EXT_RUN['cut'] = True
                continue
            manifest = _ext_json(where)
            if manifest is not None:
                rows.append(_chromium_row(ext_id, settings[1][ext_id], manifest, browser, user, profile, settings[0]))
    return rows


def _firefox_profile_rows(profile_dir, user, profile, room=MAX_EXT_PER_ACCOUNT):
    """The extensions of one Firefox profile, from its extensions.json: the add-ons of type extension that are not what Mozilla ships inside the browser, at most `room` of them (one more
    than the caller keeps, as above)."""
    data = _ext_json(os.path.join(profile_dir, 'extensions.json'), MAX_EXT_PREFS)
    rows = []
    for a in (data.get('addons') if data and isinstance(data.get('addons'), list) else []):
        if not isinstance(a, dict) or a.get('type') != 'extension' or not isinstance(a.get('id'), str) or a.get('location') in _FIREFOX_SYSTEM:
            continue
        if len(rows) >= room:
            break
        loc = a.get('defaultLocale') if isinstance(a.get('defaultLocale'), dict) else {}
        perms = a.get('userPermissions') if isinstance(a.get('userPermissions'), dict) else {}
        row = {'browser': 'firefox', 'user': user, 'profile': profile, 'id': a['id'][:128],
               'name': (loc.get('name') if isinstance(loc.get('name'), str) and loc.get('name') else str(a.get('name') or a['id']))[:120],
               'version': str(a.get('version') or '')[:40],
               'permissions': _ext_strings(perms.get('permissions'), MAX_EXT_PERMS), 'hosts': _ext_strings(perms.get('origins'), MAX_EXT_HOSTS)}
        if isinstance(a.get('active'), bool):
            row['enabled'] = a['active'] and a.get('userDisabled') is not True
        rows.append(row)
    return rows


def _ext_exists(path, directory):
    """True when `path` is a folder (or a plain file) that can be reached without a link, so that a profile with nothing in it is not counted among the ones that are read."""
    parts = _ext_parts(path)
    if parts is None or not _EXT_FD:
        return parts is not None and _ext_chain(parts)
    fd = _ext_fd(parts, directory)
    if fd is not None:
        os.close(fd)
    return fd is not None


def _ext_profile_order(name):
    return (0 if name == 'Default' else 1, int(name[8:]) if name[8:].isascii() and name[8:].isdigit() and len(name[8:]) < 6 else 0, name)


def _ext_profiles(root, firefox):
    """The profile folders of a browser that hold something to read (a Chromium one with an `Extensions` folder or preferences, a Firefox one with an extensions.json), at most MAX_EXT_PROFILES of
    them, in the order a person made them; the list is marked cut when there are more. A folder with nothing in it is not one of them, so that empty ones cannot use the place of a real one."""
    names = _ext_ls(root)
    if not firefox:
        names = sorted((n for n in names if n == 'Default' or n.startswith('Profile ')), key=_ext_profile_order)
    out = []
    for prof in names:
        if _ext_spent():
            break
        path = os.path.join(root, prof)
        if not _ext_isdir(path):
            continue
        if firefox:
            has = _ext_exists(os.path.join(path, 'extensions.json'), False)
        else:
            has = _ext_exists(os.path.join(path, 'Extensions'), True) or _ext_exists(os.path.join(path, 'Preferences'), False)
        if not has:
            continue
        if len(out) >= MAX_EXT_PROFILES:
            _EXT_RUN['cut'] = True
            break
        out.append(prof)
    return out


def _collect_browser_extensions(targets=None):
    """The run itself, in the thread that collect_browser_extensions starts. Never raises."""
    rows, cut = [], False
    _EXT_RUN.update(base=None, files=0, bytes=0, until=time.monotonic() + MAX_EXT_SECONDS, over=False, cut=False)
    try:
        for target in (targets if targets is not None else _ext_targets()):
            user, chromium, firefox = target[0], target[1], target[2]
            home = target[3] if len(target) > 3 else None
            mine = []       # one more than the account may list is looked for, so that a full list is told from a cut one
            for browser, root in chromium:
                if _ext_spent() or len(mine) > MAX_EXT_PER_ACCOUNT:
                    break
                _ext_enter(home, root)
                for prof in _ext_profiles(root, False):
                    if _ext_spent() or len(mine) > MAX_EXT_PER_ACCOUNT:
                        break
                    mine += _chromium_profile_rows(os.path.join(root, prof), browser, user, prof, MAX_EXT_PER_ACCOUNT + 1 - len(mine))
            for root in firefox:
                if _ext_spent() or len(mine) > MAX_EXT_PER_ACCOUNT:
                    break
                _ext_enter(home, root)
                for prof in _ext_profiles(root, True):
                    if _ext_spent() or len(mine) > MAX_EXT_PER_ACCOUNT:
                        break
                    mine += _firefox_profile_rows(os.path.join(root, prof), user, prof, MAX_EXT_PER_ACCOUNT + 1 - len(mine))
            if len(mine) > MAX_EXT_PER_ACCOUNT:
                mine, cut = mine[:MAX_EXT_PER_ACCOUNT], True
            rows += mine
            if len(rows) > MAX_EXT_ROWS or _ext_spent():
                break
    except Exception:
        pass
    finally:
        _EXT_RUN['base'] = None      # the folders of the accounts are asked about, outside a run, by the last component only
    if len(rows) > MAX_EXT_ROWS:
        rows, cut = rows[:MAX_EXT_ROWS], True
    return {'items': rows, 'cut': cut or _EXT_RUN['cut'] or _EXT_RUN['over']}


def collect_browser_extensions(targets=None):
    """{'items': the extensions, 'cut': True when there were more than were listed, something could not be read or the run used up what it may} for every account of the host. `targets` is
    [(account, [(browser, folder of a Chromium browser)], [folder of Firefox profiles], folder of the account)]; the agent of each system says where those are (`_ext_targets`), and the last
    item may be left out, in which case the folder above each browser's is the one the reads are confined to. Never raises, and never waits for more than MAX_EXT_WAIT seconds: the reads run in a
    thread of their own, and one that is stuck in a call that does not return (a home folder on a mount whose server is gone, a file system a person made that never answers) is left behind and
    the list is cut. While it is stuck no second run is started beside it."""
    global _EXT_THREAD
    if _EXT_THREAD is not None and _EXT_THREAD.is_alive():
        return {'items': [], 'cut': True}
    box = []
    _EXT_THREAD = _ext_threading.Thread(target=lambda: box.append(_collect_browser_extensions(targets)), name='rp-extensions', daemon=True)
    _EXT_THREAD.start()
    _EXT_THREAD.join(MAX_EXT_WAIT)
    return box[0] if box else {'items': [], 'cut': True}
# END browser-extension collector


def _ext_targets():
    """[(account, [(browser, folder)], [folder of Firefox profiles], folder of the account)] for each account that has a profile folder under C:\\Users: the Chromium browsers keep theirs in AppData\\Local and Firefox in AppData\\Roaming. Accounts that
    are not people (Public, Default, All Users) are left out, and a folder that is a link is not entered."""
    users = (os.environ.get('SystemDrive') or 'C:') + os.sep + 'Users'
    out = []
    try:
        names = sorted(os.listdir(users))
    except OSError:
        return out
    for name in names[:200]:
        if name.lower() in ('public', 'default', 'default user', 'all users') or name.startswith('.') or not _ext_isdir(os.path.join(users, name)):
            continue
        local = os.path.join(users, name, 'AppData', 'Local')
        out.append((name[:64], [('chrome', os.path.join(local, 'Google', 'Chrome', 'User Data')), ('edge', os.path.join(local, 'Microsoft', 'Edge', 'User Data')),
                                ('brave', os.path.join(local, 'BraveSoftware', 'Brave-Browser', 'User Data')), ('vivaldi', os.path.join(local, 'Vivaldi', 'User Data')),
                                ('chromium', os.path.join(local, 'Chromium', 'User Data'))],
                    [os.path.join(users, name, 'AppData', 'Roaming', 'Mozilla', 'Firefox', 'Profiles')], os.path.join(users, name)))
    return out
# END of the browser extensions


# ── the default gateway, the sessions, the clock and the USB devices (8.0.2) ──────────────────────────────────────────────────────────────────────────────────────────────────
# The Linux agent has always sent four small facts that this agent did not: whether the default gateway answers, who is logged in, whether the clock is synchronised and which USB
# devices are plugged in. Each is one run of a tool that ships with Windows, read from numbers and fixed words, because the labels those tools print are in the language of the system.
# A probe that cannot run, that the host cannot answer, or whose text is not the text it expects, sends nothing: what is not sent is not read as "fine" and not as "down" (the server
# keeps the key out of the record). The parsers are pure functions of the text a tool prints, so tests/test_v802_gaps_agent_collectors.py runs them on samples written from the
# tools' documented formats. They have not been run on a real Windows host from this repository, which has none.
MAX_LOGGED_IN = 50              # the user names of the sessions that one report lists
MAX_USB_SENT = 32               # the USB devices one report lists
GATEWAY_WAIT_MS = 2000          # how long ping waits for the answer of the gateway


def _gw_ipv4(text):
    """`text` when it is a dotted IPv4 address that a gateway can have (not 0.0.0.0, not loopback, not multicast or broadcast), or ''."""
    m = re.fullmatch(r'([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})', (text or '').strip())
    if not m:
        return ''
    octets = [int(x) for x in m.groups()]
    if any(x > 255 for x in octets) or octets[0] in (0, 127) or octets[0] >= 224:
        return ''
    return '.'.join(str(x) for x in octets)


def _win_default_gateway(text):
    """The gateway of the default route with the lowest metric in the output of `route print -4 0.0.0.0`, or ''. A row of the active routes is five words (the destination,
    the mask, the gateway, the interface and the metric); the headings around the rows are in the language of the system and are not read. A default route that is on-link has no address
    in the third column and is left out, and so are the rows of the persistent routes, which have four words."""
    best = None
    for line in (text or '').splitlines():
        words = line.split()
        if len(words) == 5 and words[0] == '0.0.0.0' and words[1] == '0.0.0.0' and re.fullmatch(r'[0-9]{1,9}', words[4]):
            gw = _gw_ipv4(words[2])
            if gw and (best is None or int(words[4]) < best[0]):
                best = (int(words[4]), gw)
    return best[1] if best else ''


def _win_ping_result(text):
    """(reachable, latency_ms) from the output of `ping -n 1`. A reply line carries "TTL=" in every language; Windows ping exits with 0 for "Destination host unreachable" too, because
    that answer comes from a host that did reply, so the exit code says nothing. (True, ms) when a reply came (ms is None when the line has no time in milliseconds the pattern reads, and
    0.5 for "<1ms", which is all that ping says below a millisecond), (False, None) when ping printed something and no reply, (None, None) when it printed nothing at all."""
    lines = [ln for ln in (text or '').splitlines() if ln.strip()]
    if not lines:
        return None, None
    for ln in lines:
        if re.search(r'\bTTL=[0-9]', ln, re.I):
            m = re.search(r'([=<])\s*([0-9]{1,5})\s*ms', ln, re.I)
            ms = None
            if m:
                ms = 0.5 if m.group(1) == '<' else float(int(m.group(2)))
            return True, ms
    return False, None


def get_network_gateway():
    """{ip, reachable, latency_ms?} for the default gateway of this host (one ping), or {} when it cannot be said: no default route with an address, a tool that did not run, or a
    ping that printed nothing. A gateway that does not answer ping is reported as not reachable, as on Linux."""
    if not sys.platform.startswith('win'):
        return {}
    flags = getattr(subprocess, 'CREATE_NO_WINDOW', 0)
    route, ping = _strict_system_bin('route'), _strict_system_bin('ping')     # 8.0.2: by absolute path, as the rule above says; a host without either sends nothing
    if not route or not ping:
        return {}
    try:
        r = subprocess.run([route, 'print', '-4', '0.0.0.0'], capture_output=True, text=True, errors='replace', timeout=10, creationflags=flags)
    except Exception:
        return {}
    gw = _win_default_gateway(r.stdout) if r.returncode == 0 else ''
    if not gw:
        return {}
    try:
        p = subprocess.run([ping, '-n', '1', '-w', str(GATEWAY_WAIT_MS), gw], capture_output=True, text=True, errors='replace', timeout=GATEWAY_WAIT_MS // 1000 + 6, creationflags=flags)
    except Exception:
        return {}
    reachable, ms = _win_ping_result(p.stdout)
    if reachable is None:
        return {}
    out = {'ip': gw, 'reachable': reachable}
    if ms is not None:
        out['latency_ms'] = ms
    return out


def _win_quser_names(text):
    """The user names of the sessions `quser` lists, in order and without repeats, or None when the text is not a list of sessions. The columns are fixed-width and the first one is the
    user name (a leading ">" marks the session of the caller): where it ends is read from the heading, the first run of blanks after its text, because the heading is in the language
    of the system and may hold blanks of its own ("NOMBRE DE USUARIO"). A session that is disconnected has no session name and is listed the same way."""
    lines = [ln.rstrip() for ln in (text or '').splitlines() if ln.strip()]
    if len(lines) < 2:
        return None
    m = re.match(r'(.\s*\S.*?)\s{2,}(?=\S)', lines[0])
    if not m:
        return None
    end = m.end()
    names = []
    for ln in lines[1:]:
        name = ln[1:end].strip()
        if name and len(name) <= 64 and not any(ord(c) < 32 for c in name) and name not in names:
            names.append(name)
    return names or None


def get_logged_in():
    """The user names of the sessions of this host (console and remote), sorted and without repeats, or None when `quser` could not say. `quser` exits with 1 and prints on its error
    stream both when no one is logged in and when it fails, which cannot be told apart, so a host with no session sends nothing, and so does a Windows edition that has no `quser`."""
    if not sys.platform.startswith('win'):
        return None
    quser = _strict_system_bin('quser')     # 8.0.2: absolute, and not on every edition: a host without it sends nothing (the bare name this started with was searched for in PATH)
    if not quser:
        return None
    try:
        r = subprocess.run([quser], capture_output=True, text=True, errors='replace', timeout=10, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except Exception:
        return None
    if r.returncode != 0:
        return None
    names = _win_quser_names(r.stdout)
    return sorted(names)[:MAX_LOGGED_IN] if names else None


def _win_w32tm_synced(text):
    """{'synced': bool} from the output of `w32tm /query /status`, or {} when the text is not what it expects. Numbers only: the labels are in the language of the system and the order of
    the lines is not. The first line is the leap indicator (3 is "not synchronized"), the second is the stratum (0 is "unspecified", no source). There is no offset: the tool measures
    one against a named source only, which would be a request to the network."""
    values = []
    for line in (text or '').splitlines():
        if not line.strip():
            continue
        m = re.match(r'[^:]{1,80}:\s*(-?[0-9]{1,3})(?![0-9])', line)
        if not m:
            return {}
        values.append(int(m.group(1)))
        if len(values) == 2:
            break
    if len(values) < 2 or values[0] not in (0, 1, 2, 3) or not 0 <= values[1] <= 16:
        return {}
    return {'synced': values[0] != 3 and values[1] != 0}


def get_clock_status():
    """{synced} for the clock of this host from the Windows Time service, or {} when it cannot be said (the service is not running, the tool is missing or the text is not what it
    expects). The Linux agent also sends `offset_ms`; this one does not."""
    if not sys.platform.startswith('win'):
        return {}
    w32tm = _strict_system_bin('w32tm')     # 8.0.2: by absolute path
    if not w32tm:
        return {}
    try:
        r = subprocess.run([w32tm, '/query', '/status'], capture_output=True, text=True, errors='replace', timeout=10, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except Exception:
        return {}
    return _win_w32tm_synced(r.stdout) if r.returncode == 0 else {}


# PowerShell: the USB devices that are present, one object each, as JSON (ConvertTo-Json -InputObject, so that one device is still a list). A device is a node of the device tree
# whose instance id is USB\VID_xxxx&PID_xxxx\<serial>: the interfaces of a composite device (&MI_nn), the root hubs and the hubs (service usbhub or usbhub3) are not plug-in events.
# The description is the one the device reports about itself, and the name the driver gave it when it reports none.
_USB_PS = (
    r"$ErrorActionPreference='Stop';"
    r"$rows = @(Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -match '^USB\\VID_[0-9A-Fa-f]{4}&PID_[0-9A-Fa-f]{4}\\' -and $_.Service -notmatch '^(?i)usbhub' } | "
    r"ForEach-Object { [pscustomobject]@{ id = $_.InstanceId; name = $_.FriendlyName; desc = (Get-PnpDeviceProperty -InstanceId $_.InstanceId "
    r"-KeyName 'DEVPKEY_Device_BusReportedDeviceDesc' -ErrorAction SilentlyContinue).Data } });"
    r"ConvertTo-Json -InputObject $rows -Compress"
)


def _parse_usb(out):
    """{'vvvv:pppp': label} from the JSON of _USB_PS, the shape the Linux agent sends (lower-case hex, the vendor and the product, then what the device calls itself), or {} for no answer, a
    text that is not a list and a list with no device. A device is read from its instance id only, and the first of two with the same ids wins (two sticks of one kind are one entry,
    as on Linux). At most MAX_USB_SENT, in the order of their ids."""
    if not out or len(out) > MAX_PROBE_OUTPUT:
        return {}
    try:
        rows = json.loads(out)
    except ValueError:
        return {}
    if isinstance(rows, dict):
        rows = [rows]
    if not isinstance(rows, list):
        return {}
    found = {}
    for row in rows[:2000]:
        if not isinstance(row, dict) or not isinstance(row.get('id'), str):
            continue
        m = re.match(r'USB\\VID_([0-9A-Fa-f]{4})&PID_([0-9A-Fa-f]{4})\\', row['id'], re.I)
        if not m:
            continue
        key = (m.group(1) + ':' + m.group(2)).lower()
        if key in found:
            continue
        label = ''
        for field in ('desc', 'name'):
            if isinstance(row.get(field), str) and row[field].strip():
                label = ''.join(c for c in row[field] if c >= ' ' and c != '\x7f').strip()[:96]
                if label:
                    break
        found[key] = label or 'unknown device'
    return dict(sorted(found.items())[:MAX_USB_SENT])


def get_usb_devices(timeout=20):
    """The USB devices that are plugged in ({'vid:pid': label}), or {} (off Windows, a host without Get-PnpDevice, or no device)."""
    if not sys.platform.startswith('win'):
        return {}
    return _parse_usb(_run_probe_ps(_USB_PS, timeout))


# ── the addresses of the host (8.0.2) ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
# A host that an operator marked internal keeps that grade only while every address it holds is private, and the server cannot check that for a host that does not say what its addresses
# are (the Exposure page then says "no address data"). The Linux agent has said it since 7.4.6; this agent sent the listening ports and the IPv4 interface list but not the addresses, so a
# Windows host marked internal stayed at world. The list has every address, IPv6 included, because a NAT does not protect IPv6. The server does the classifying.
MAX_HOST_ADDRESSES = 64         # the server reads a longer list as not the whole truth (exposure_scope.MAX_ADDRESSES)


def _routable_addresses(texts):
    """The addresses among `texts` that can carry traffic off the link, as text without repeats in the order they came: not 127.0.0.0/8 and ::1 (host scope) and not 169.254.0.0/16 and
    fe80::/10 (link scope), which are the two scopes the Linux agent leaves out, and a zone id after "%" is dropped. None, never [], when nothing is left, when more than MAX_HOST_ADDRESSES
    are left or when something is not an address: an agent that cannot say must not be read as one with nothing to report, and a list that is cut short could hide the one public address."""
    found = []
    for text in texts:
        try:
            ip = ipaddress.ip_address(str(text).strip().split('%', 1)[0])
        except ValueError:
            return None
        if ip.is_loopback or ip.is_link_local:
            continue
        if str(ip) not in found:
            found.append(str(ip))
            if len(found) > MAX_HOST_ADDRESSES:
                return None
    return found or None


# PowerShell: the addresses that are in use, one on each line. A Tentative or Duplicate address is not in use; a Deprecated one (an IPv6 temporary address that still carries its
# connections) is. The names of the states are not translated.
_ADDR_PS = (
    r"$ErrorActionPreference='Stop';"
    r"Get-NetIPAddress | Where-Object { [string]$_.AddressState -in 'Preferred','Deprecated' } | ForEach-Object { $_.IPAddress }"
)


def get_host_addresses(timeout=20):
    """The addresses of this host that can carry traffic off the link (a list of text), or None when it cannot say: not Windows, a host without Get-NetIPAddress, a probe that failed or ran
    out of time, an answer that is not a list of addresses or is longer than the parser takes, or no address that is not local."""
    if not sys.platform.startswith('win'):
        return None
    out = _run_probe_ps(_ADDR_PS, timeout)
    if not isinstance(out, str) or len(out) > MAX_PROBE_OUTPUT:
        return None
    return _routable_addresses([ln.strip() for ln in out.splitlines() if ln.strip()])


def collect_sysinfo():
    """Core metrics. Uses psutil when available; otherwise a best-effort subset
    so a host without psutil still reports OS/uptime/hostname."""
    info = {
        'platform': platform.platform(),
        'kernel':   platform.version(),       # Windows build string
        'hostname': socket.gethostname(),
        'audit_mode': _audit_mode(),          # v4.10.0: read-only agent flag
        # v6.2.0: pending-reboot state — the server edge-triggers a reboot_required
        # alert + auto-resolves it, and feeds the risk score. Previously never sent
        # by Windows, so the -IgnoreReboot updater left a silent pending-reboot.
        'reboot_required': _reboot_required(),
    }
    # v6.2.0: Windows security posture → the Checks catalog (BitLocker, firewall,
    # Defender real-time + signature age, Windows Update service).
    try:
        wp = get_win_posture()
        if wp:
            info['win_posture'] = wp
    except Exception:
        pass
    # The build the registry keeps (number, revision, display version, edition, product): the server shows "Windows 11 Pro 23H2
    # (build 22631.3593)" for it, and the revision tells which cumulative update the host has.
    try:
        wb = get_win_build()
        if wb:
            info['win_build'] = wb
    except Exception:
        pass
    # The SQL Server instances the host runs (name, edition, build), from the registry. {'instances': []} says there is none; a host whose keys could not be read sends nothing.
    try:
        sql = get_sql_server()
        if sql:
            info['sql_server'] = sql
    except Exception:
        pass
    # The file shares the host exports and its TPM, from two slow probes held to a time budget; each leaves its key out when the host
    # could not answer.
    try:
        slow = collect_slow_probes()
        if 'shares' in slow:
            info['shares'] = slow['shares']
        if 'tpm' in slow:
            info['tpm'] = slow['tpm']
    except Exception:
        pass
    # The browser extensions of every account (files only, bounded; the server says which deserve a look).
    try:
        info['browser_extensions'] = collect_browser_extensions()
    except Exception:
        pass
    # v6.2.0: agent-side custom checks — evaluate the server-pushed set on-host
    # and report the results (parity with the Linux agent).
    if _watched_agent_checks:
        try:
            info['custom_check_results'] = eval_agent_checks(_watched_agent_checks)
        except Exception:
            pass
    global _wu_search_state, _wu_detail_state
    _wu_search_state = None                    # what the search below leaves is this beat's, never an old one's
    _wu_detail_state = None
    pkgs = windows_update_pending()
    if pkgs is not None:
        info['packages'] = pkgs                # Windows Update pending → Patches page
    if _wu_search_state:
        # when the search ran, whether it worked and why not; a failed one sends no count, and the server
        # keeps the one it has (windows_host.keep_last_count)
        info['wu_search'] = dict(_wu_search_state)
    if _wu_detail_state is not None:
        # which updates are pending (KB, severity, category, size) and Windows Update's history; the server keeps the last one after a search that failed
        info['wu_detail'] = {'updates': list(_wu_detail_state['updates']), 'history': list(_wu_detail_state['history'])}
    lports = collect_listening_ports()
    if lports:
        info['listening_ports'] = lports       # → Exposure page + port audit
    try:
        cpu = platform.processor()
        if cpu:
            info['cpu'] = cpu
    except Exception:
        pass
    try:
        import psutil
        info['cpu_percent'] = round(psutil.cpu_percent(interval=None), 1)  # non-blocking; primed at import
        info['cpu_count'] = psutil.cpu_count() or 0
        info.update(collect_cpu_time())   # 7.4.9: where the CPU time went (the states this system has)
        vm = psutil.virtual_memory()
        info['mem_percent'] = round(vm.percent, 1)
        info['mem_total_mb'] = int(vm.total / (1024 * 1024))
        sw = psutil.swap_memory()
        info['swap_percent'] = round(sw.percent, 1)
        boot = int(psutil.boot_time())
        info['last_boot'] = boot
        info['uptime'] = _fmt_uptime(int(time.time()) - boot)
        # disks / mounts
        mounts = []
        worst = 0.0
        total_gb = 0.0
        for part in psutil.disk_partitions(all=False):
            try:
                u = psutil.disk_usage(part.mountpoint)
            except Exception:
                continue
            pct = round(u.percent, 1)
            worst = max(worst, pct)
            total_gb += u.total / (1024 ** 3)
            mounts.append({'path': part.mountpoint, 'fstype': part.fstype,
                           'used_gb': round(u.used / (1024 ** 3), 1),
                           'total_gb': round(u.total / (1024 ** 3), 1),
                           'percent': pct})
        if mounts:
            info['mounts'] = mounts[:50]
            info['disk_percent'] = worst
            info['disk_total_gb'] = round(total_gb, 1)
        # network interfaces
        nets = []
        try:
            for iface, addrs in psutil.net_if_addrs().items():
                ipv4 = next((a.address for a in addrs if a.family == socket.AF_INET), '')
                mac = next((a.address for a in addrs if getattr(a, 'family', None) == psutil.AF_LINK), '')
                if ipv4:
                    nets.append({'iface': iface, 'ip': ipv4, 'mac': mac})
        except Exception:
            pass
        if nets:
            info['network'] = nets[:20]
        # v3.14.0 #37: per-interface bandwidth (bytes/sec), diffed across polls.
        try:
            nio = _collect_net_io(psutil)
            if nio:
                info['network_io'] = nio
        except Exception:
            pass
    except ImportError:
        info['psutil'] = False  # honest signal that metrics are limited
    except Exception:
        pass
    # v6.4.1 (parity): the last three Linux-only sysinfo fields. Each backs a
    # feature that was therefore dead on Windows — the uptime leaderboard
    # (uptime_seconds), laptop offline-grace (chassis) and battery-health
    # alerting + hardware RAG (battery). Same field names and record shapes as
    # the Linux agent, so safe_si and every consumer light up unchanged.
    try:
        info['uptime_seconds'] = get_uptime_seconds()
    except Exception:
        pass
    try:
        _ch = get_chassis()
        if _ch:
            info['chassis'] = _ch
    except Exception:
        pass
    try:
        _bat = get_battery()
        if _bat:
            info['battery'] = _bat
    except Exception:
        pass
    # 8.0.2 (parity): the four small facts the Linux agent has always sent (see the block above collect_sysinfo). Each leaves its key out when the host cannot answer, and the
    # server then shows no row for it. They are written here, after `info` is built, never in an earlier block.
    try:
        _gw = get_network_gateway()
        if _gw:
            info['gateway'] = _gw
    except Exception:
        pass
    try:
        _who = get_logged_in()
        if _who:
            info['logged_in'] = _who
    except Exception:
        pass
    try:
        _clk = get_clock_status()
        if _clk:
            info['clock'] = _clk
    except Exception:
        pass
    try:
        _usb = get_usb_devices()
        if _usb:
            info['usb'] = _usb
    except Exception:
        pass
    # 8.0.2 (parity): the addresses the host holds, for the "internal" switch of the Exposure page. Left out when the host cannot say: a missing key is "unknown" to the server and keeps the
    # listeners graded world.
    try:
        _addrs = get_host_addresses()
        if _addrs:
            info['host_addresses'] = _addrs
    except Exception:
        pass
    return info


def get_uptime_seconds():
    """v6.4.1 (parity): sortable uptime in seconds — the field the fleet uptime
    leaderboard filters on. The Windows agent sent only the formatted `uptime`
    string, so every Windows host was silently absent from that view."""
    try:
        import psutil
        return max(0, int(time.time()) - int(psutil.boot_time()))
    except Exception:
        pass
    # No psutil: LastBootUpTime via CIM.
    ps = ("(Get-CimInstance Win32_OperatingSystem).LastBootUpTime."
          "ToUniversalTime().ToString('o')")
    try:
        r = subprocess.run([_powershell_bin(), '-NoProfile', '-NonInteractive',
                            '-Command', ps], capture_output=True, text=True,
                           timeout=20,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        import datetime as _dt
        boot = _dt.datetime.fromisoformat((r.stdout or '').strip().replace('Z', '+00:00'))
        return max(0, int(time.time() - boot.timestamp()))
    except Exception:
        return 0


# Win32_SystemEnclosure ChassisTypes uses the same SMBIOS codes the Linux
# agent reads from DMI, so the vocabulary below matches get_chassis() there.
_WIN_CHASSIS = {
    3: 'desktop', 4: 'desktop', 6: 'desktop', 7: 'desktop',
    8: 'portable', 9: 'laptop', 10: 'notebook', 13: 'all-in-one',
    14: 'notebook', 17: 'server', 23: 'server', 25: 'server',
    30: 'tablet', 31: 'convertible', 32: 'detachable', 34: 'server',
    35: 'mini-pc',
}


def get_chassis():
    """v6.4.1 (parity): chassis class ('laptop'/'desktop'/'server'/…). The
    server's offline sweep gives laptop-class hosts a longer leash
    (`laptop_offline_grace_hours`) so a closed lid doesn't page like a dead
    server — which never applied to Windows laptops because this was
    Linux-only. Empty string on VMs / unknown codes, exactly like Linux."""
    ps = "(Get-CimInstance Win32_SystemEnclosure).ChassisTypes -join ','"
    try:
        r = subprocess.run([_powershell_bin(), '-NoProfile', '-NonInteractive',
                            '-Command', ps], capture_output=True, text=True,
                           timeout=20,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except Exception:
        return ''
    for tok in (r.stdout or '').strip().split(','):
        try:
            name = _WIN_CHASSIS.get(int(tok.strip()))
        except ValueError:
            continue
        if name:
            return name
    return ''


def get_battery():
    """v6.4.1 (parity): battery health in the Linux agent's record shape —
    [{name, percent, status, cycles, health_pct}] — so `safe_si`, the
    `battery_health_low` edge alert, the drawer card and the hardware RAG
    source work unchanged. Returns [] on desktops/servers (no battery).

    Win32_Battery gives charge + status; design-vs-full capacity for the wear
    percentage lives in the root\\WMI BatteryStaticData/BatteryFullChargedCapacity
    classes, which are absent on desktops and on some VMs — hence the guarded
    second query rather than one big statement."""
    ps = ("$b = Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue | "
          "Select-Object -First 1; if (-not $b) { return }; "
          "$full = (Get-CimInstance -Namespace root\\WMI -Class "
          "BatteryFullChargedCapacity -ErrorAction SilentlyContinue | "
          "Select-Object -First 1).FullChargedCapacity; "
          "$dsg = (Get-CimInstance -Namespace root\\WMI -Class BatteryStaticData "
          "-ErrorAction SilentlyContinue | Select-Object -First 1).DesignedCapacity; "
          "[pscustomobject]@{name=$b.Name; percent=$b.EstimatedChargeRemaining; "
          "status=$b.BatteryStatus; full=$full; design=$dsg} | ConvertTo-Json -Compress")
    try:
        r = subprocess.run([_powershell_bin(), '-NoProfile', '-NonInteractive',
                            '-Command', ps], capture_output=True, text=True,
                           timeout=30,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        obj = json.loads((r.stdout or '').strip() or 'null')
    except Exception:
        return []
    if not isinstance(obj, dict):
        return []
    ent: dict = {'name': str(obj.get('name') or 'Battery')[:16]}
    try:
        pct = int(obj.get('percent'))   # TypeError when the field is absent
        ent['percent'] = max(0, min(100, pct))
    except (TypeError, ValueError):
        pass
    # Win32_Battery.BatteryStatus: 1 discharging, 2 on AC, 3-5 charged states,
    # 6-8 charging. Map to the same words the Linux sysfs `status` yields.
    _st = {1: 'Discharging', 2: 'Full', 3: 'Full', 4: 'Low', 5: 'Critical',
           6: 'Charging', 7: 'Charging', 8: 'Charging'}
    try:
        s = _st.get(int(obj.get('status')))
        if s:
            ent['status'] = s
    except (TypeError, ValueError):
        pass
    try:
        full, design = int(obj.get('full')), int(obj.get('design'))
        if design > 0:
            ent['health_pct'] = min(100, round(full * 100 / design))
    except (TypeError, ValueError):
        pass
    return [ent] if len(ent) > 1 else []


# v3.14.0 #37: net_io_counters are cumulative; diff against the previous poll
# (this agent is long-running) for a bytes/sec rate. Matches the Linux agent.
_prev_net_io = {}   # iface -> (bytes_sent, bytes_recv, monotonic_ts)

def _collect_net_io(psutil):
    out = []
    try:
        counters = psutil.net_io_counters(pernic=True)
    except Exception:
        return out
    now = time.monotonic()
    for iface, c in counters.items():
        if iface.lower().startswith(('loopback', 'isatap', 'teredo')):
            continue
        prev = _prev_net_io.get(iface)
        _prev_net_io[iface] = (c.bytes_sent, c.bytes_recv, now)
        if not prev:
            continue
        dt = now - prev[2]
        if dt <= 0:
            continue
        rx = max(0, c.bytes_recv - prev[1]) / dt
        tx = max(0, c.bytes_sent - prev[0]) / dt
        out.append({'iface': iface, 'rx_bps': round(rx), 'tx_bps': round(tx),
                    'rx_total': c.bytes_recv, 'tx_total': c.bytes_sent})
    out.sort(key=lambda x: x['rx_bps'] + x['tx_bps'], reverse=True)
    return out[:20]


def _fmt_uptime(secs):
    secs = max(0, int(secs))
    d, secs = divmod(secs, 86400)
    h, secs = divmod(secs, 3600)
    m = secs // 60
    if d:
        return f'{d}d {h}h {m}m'
    if h:
        return f'{h}h {m}m'
    return f'{m}m'


# ─── command handling (Windows) ───────────────────────────────────────────────

def _win_update_install_ps(title=''):
    """W6-32: PowerShell to install pending Windows Updates. Prefers the
    PSWindowsUpdate module (Install-WindowsUpdate); falls back to the built-in
    Microsoft.Update COM API. `title` (optional) installs only updates whose
    title contains it. Never auto-reboots (IgnoreReboot). Pure builder."""
    safe = (title or '').replace("'", "''")[:200]
    if safe:
        psw = (f"Get-WindowsUpdate -Install -AcceptAll -IgnoreReboot "
               f"-Title '*{safe}*' -Verbose")
        com_filter = f"$_.Title -like '*{safe}*'"
    else:
        psw = "Get-WindowsUpdate -Install -AcceptAll -IgnoreReboot -Verbose"
        com_filter = "$true"
    return (
        "$ErrorActionPreference='Stop';"
        "if (Get-Command Get-WindowsUpdate -ErrorAction SilentlyContinue) {"
        f"  {psw}"
        "} else {"
        "  $s=(New-Object -ComObject Microsoft.Update.Session);"
        "  $sr=$s.CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0').Updates;"
        f"  $c=New-Object -ComObject Microsoft.Update.UpdateColl;"
        f"  $sr | Where-Object {{ {com_filter} }} | ForEach-Object {{ $null=$c.Add($_) }};"
        "  if ($c.Count -eq 0) { Write-Output 'No matching updates.'; exit 0 }"
        "  $d=$s.CreateUpdateDownloader(); $d.Updates=$c; $null=$d.Download();"
        "  $i=$s.CreateUpdateInstaller(); $i.Updates=$c; $r=$i.Install();"
        "  Write-Output ('Installed '+$c.Count+' update(s); result='+$r.ResultCode);"
        "}"
    )


# 8.0.2: install and remove software through winget or Chocolatey. The server queues `pkg_install:<manager>:<id>[,<id>...]` or `pkg_remove:...`; the agent runs one process for
# each id, one after the other, with an argument list and no shell, so an id is never read by an interpreter: it is made of letters, digits and . + _ - and nothing else, and
# a command that holds anything more is refused whole. Both managers run as SYSTEM, which is why the verb is held behind the same approval as `exec:` on the server.
PKG_MANAGERS = ('winget', 'choco')
MAX_PKG_IDS = 30                 # ids one command may hold, as many as the server takes
PKG_EACH_TIMEOUT_S = 900         # one package
PKG_TOTAL_TIMEOUT_S = 3000       # all of them; the ids that are not reached are said to have been left
_PKG_ID_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9.+_-]{0,127}')   # fullmatch: `$` would let a trailing newline through
# A name that Chocolatey reads as something other than a package: `all`, and a name that ends like a file it would install from (packages.config, a .nupkg or .nuspec, a script). No package id of
# winget or Chocolatey ends so. The server refuses the same names (`_WIN_PKG_SPECIAL`), and a command that holds one is refused whole.
_PKG_SPECIAL_RE = re.compile(r'(?i)all|.*\.(?:config|nupkg|nuspec|ps1|psm1|exe|msi|msix|zip|json|xml|bat|cmd|lnk|dll|txt)')
_WINGET_ALREADY = 0x8A150061     # APPINSTALLER_CLI_ERROR_PACKAGE_ALREADY_INSTALLED: asking for what is there is not a failure
_CHOCO_PATH = None


def _choco_bin():
    """choco.exe by its absolute path, or None when Chocolatey is not on the host. It is looked for where Chocolatey puts itself (`ChocolateyInstall`, which its installer sets for the
    machine, else %ProgramData%\\chocolatey) and nowhere else: a name looked up through PATH would run whatever a user has put in a folder of it, as SYSTEM."""
    global _CHOCO_PATH
    if _CHOCO_PATH is not None:
        return _CHOCO_PATH or None
    found = ''
    for root in (os.environ.get('ChocolateyInstall'), os.path.join(os.environ.get('ProgramData') or r'C:\ProgramData', 'chocolatey')):
        cand = os.path.join(root, 'bin', 'choco.exe') if root else ''
        if cand and os.path.isfile(cand):
            found = cand
            break
    _CHOCO_PATH = found
    return found or None


def parse_pkg_command(cmd):
    """(action, manager, [ids]) for `pkg_install:<manager>:<id>,<id>` or `pkg_remove:...` ('install' or 'remove'), else None. Pure.

    A manager that is not one of PKG_MANAGERS, an id that is not a package id, an empty list or an empty id, more than MAX_PKG_IDS of them and an id that is named twice (compared
    without regard to case) refuse the whole command: nothing is run with part of what was asked."""
    if not isinstance(cmd, str):
        return None
    for prefix, action in (('pkg_install:', 'install'), ('pkg_remove:', 'remove')):
        if not cmd.startswith(prefix):
            continue
        manager, sep, ids_text = cmd[len(prefix):].partition(':')
        ids = ids_text.split(',')
        if not sep or manager not in PKG_MANAGERS or not 1 <= len(ids) <= MAX_PKG_IDS:
            return None
        if not all(_PKG_ID_RE.fullmatch(i) and not _PKG_SPECIAL_RE.fullmatch(i) for i in ids) or len({i.lower() for i in ids}) != len(ids):
            return None
        return action, manager, ids
    return None


def pkg_argv(action, manager, pkg, winget=None, choco=None):
    """The argument list that installs or removes one package. Pure given the two programs (`winget`, `choco`), which are looked up when they are not given. None for a manager that
    is not on the host (Chocolatey) or that is not known."""
    if manager == 'winget':
        exe = winget or _winget_bin()
        if not exe:
            return None
        tail = ['--accept-source-agreements', '--disable-interactivity', '--silent']
        if action == 'install':
            return [exe, 'install', '--id', pkg, '--exact', '--accept-package-agreements'] + tail
        return [exe, 'uninstall', '--id', pkg, '--exact'] + tail
    if manager == 'choco':
        exe = choco if choco is not None else _choco_bin()
        if not exe:
            return None
        return [exe, 'install' if action == 'install' else 'uninstall', pkg, '-y', '--no-progress', '--limit-output']
    return None


def _run_pkg_command_win(cmd, run=None, clock=None):
    """Run a pkg_install:/pkg_remove: command and answer as every command does ({cmd, output, rc}). One process for each id, in the order given, each with a time of its own and all
    of them within PKG_TOTAL_TIMEOUT_S; an id that is not reached is said to have been left. The output says which id each part is about. rc is 0 when every package went in or out
    (an install of what is already there counts), else the first code that was not 0; a manager that is not on the host is 127."""
    parsed = parse_pkg_command(cmd)
    if parsed is None:
        return {'cmd': cmd, 'output': f'unsupported command: {cmd}', 'rc': 1}
    action, manager, ids = parsed
    run = run or subprocess.run
    clock = clock or time.monotonic
    started = clock()
    parts, rc_first = [], 0
    for pkg in ids:
        left = PKG_TOTAL_TIMEOUT_S - (clock() - started)
        if left < 5:
            parts.append(f'== {pkg}: not run, the time for this command was used up')
            rc_first = rc_first or 124
            continue
        argv = pkg_argv(action, manager, pkg)
        if argv is None:
            parts.append(f'== {pkg}: {"Chocolatey" if manager == "choco" else manager} is not installed on this host')
            rc_first = rc_first or 127
            continue
        try:
            r = run(argv, capture_output=True, text=True, timeout=min(PKG_EACH_TIMEOUT_S, left))
            text = ((r.stdout or '') + (r.stderr or '')).strip()
            code = r.returncode
            if manager == 'winget' and action == 'install' and (code & 0xFFFFFFFF) == _WINGET_ALREADY:
                text, code = (text + '\n' if text else '') + 'already installed', 0
            parts.append(f'== {action} {pkg} ({manager}): rc={code}\n{text[:4000] or "(no output)"}')
            rc_first = rc_first or code
        except subprocess.TimeoutExpired:
            parts.append(f'== {action} {pkg} ({manager}): timed out')
            rc_first = rc_first or 124
        except Exception as e:
            parts.append(f'== {action} {pkg} ({manager}): error: {type(e).__name__}')
            rc_first = rc_first or 1
    return {'cmd': cmd, 'output': '\n'.join(parts)[:MAX_OUTPUT], 'rc': rc_first}



# ─── 8.0.2 (G24): an installer file (MSI) from an https address ─────────────────────────────────────────────────────────
# The server sends `pkg_file:msi:<sha256>:<https address>` (server/cgi-bin/installer_file.py holds the grammar; a test holds the two copies equal). The server never holds the file. This agent
# runs as SYSTEM, so what it does with an address somebody typed is held to these rules: the address is the grammar below and nothing else (https, a host name that is no address, a plain
# path that ends in .msi, no query, no user name); a redirect is followed only to another https address, three times at most, and no credential of any kind is sent; the file is written into a
# folder made for this run whose access list is set to SYSTEM and the administrators BEFORE anything is written into it, under a name made for it and opened for exclusive creation; its
# SHA-256 is counted while it is written and compared with the one given, and a file that does not match is deleted and never run; msiexec is run by its absolute path with `/i`, the path
# of the file, `/qn` and `/norestart`, and no argument comes from the operator; the folder is removed whatever happened.
INSTALLER_MAX_BYTES = 400 * 1024 * 1024
INSTALLER_DOWNLOAD_S = 1800
# a download that has run for a minute has to be bringing at least this many bytes a second on average: a server that sends a byte now and then holds the one process that also
# sends the heartbeat, so it is ended after a minute or two and not after the 30 minutes of the clock
INSTALLER_GRACE_S = 60
INSTALLER_MIN_RATE = 8 * 1024
INSTALLER_RUN_S = 1800
_INSTALLER_HOST = r'(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?){0,10}'
_INSTALLER_URL_RE = re.compile(r'https://' + _INSTALLER_HOST + r'(?::[0-9]{1,5})?/[A-Za-z0-9._~%+@/-]{1,700}\.[Mm][Ss][Ii]')
_INSTALLER_SHA_RE = re.compile(r'[0-9a-f]{64}')
_INSTALLER_BAD_ESCAPE_RE = re.compile(r'%(?:2[fF]|5[cC]|00)')
_INSTALLER_TLD_RE = re.compile(r'[A-Za-z]')


def _installer_host_is_a_name(host):
    """True for a host that is a name and not an address in any spelling: the last label starts with a letter, as every top-level domain does. 127.0.0.1, 127.1, 0x7f.1,
    0x7f000001 and 2130706433 all end in a label that starts with a digit; the resolver of a system reads each of them as an address."""
    return bool(host) and _INSTALLER_TLD_RE.match(host.rsplit('.', 1)[-1]) is not None
_MSI_REBOOT_REQUIRED = 3010


def parse_pkg_file_command(cmd):
    """(sha256, address) for `pkg_file:msi:<sha256>:<address>`, else None. Pure. The address holds a host name and never an address of a host, no user name, no query, no `.` or `..`
    in its path and no escaped slash, backslash or NUL."""
    if not isinstance(cmd, str) or not cmd.startswith('pkg_file:msi:'):
        return None
    sha, sep, url = cmd[len('pkg_file:msi:'):].partition(':')
    if not sep or not _INSTALLER_SHA_RE.fullmatch(sha) or len(url) > 900 or not _INSTALLER_URL_RE.fullmatch(url) or _INSTALLER_BAD_ESCAPE_RE.search(url):
        return None
    hostport, _, path = url[len('https://'):].partition('/')
    host, _, port = hostport.partition(':')
    if not _installer_host_is_a_name(host) or (port and not 1 <= int(port) <= 65535) or any(seg in ('', '.', '..') for seg in path.split('/')):
        return None
    return sha, url


def _redirect_may_be_followed(newurl, current):
    """True for another https address whose host is a name (not an address in any spelling), without a user name, on port 443 or on the port of the address it came from. A query is
    allowed: a download network sends a signed link."""
    try:
        parts = urllib.parse.urlsplit(str(newurl))
        port = parts.port
        here = urllib.parse.urlsplit(str(current)).port
    except ValueError:
        return False
    host = parts.hostname or ''
    return (parts.scheme.lower() == 'https' and parts.username is None and parts.password is None and re.fullmatch(r'[A-Za-z0-9.-]{1,253}', host) is not None
            and '..' not in host and _installer_host_is_a_name(host) and (port or 443) in (443, here or 443))


def _https_redirects_only(self, req, fp, code, msg, headers, newurl):
    """The redirect rule of the installer download. (A method of the handler below, written out here because the twin test of the Windows and macOS agents reads the functions of each file
    by name and `redirect_request` is the no-redirect opener's.)"""
    if not _redirect_may_be_followed(newurl, req.full_url):
        raise urllib.error.HTTPError(newurl, code, 'a redirect to an address that is not an https name on the usual port is not followed', headers, fp)
    return urllib.request.HTTPRedirectHandler.redirect_request(self, req, fp, code, msg, headers, newurl)


class _InstallerRedirects(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only to an https name on the usual port and at most three times. Nothing that identifies this host or the server is in the request, so there is nothing to replay."""
    max_redirections = 3
    redirect_request = _https_redirects_only


def _installer_opener():
    return urllib.request.build_opener(_InstallerRedirects, urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def _harden_dir(path, run=None):
    """Give the folder to SYSTEM and the administrators and nobody else (icacls, by absolute path, with the SIDs that hold on every language of Windows). True when icacls says it worked."""
    try:
        r = (run or subprocess.run)([_system_bin('icacls'), path, '/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '/grant:r', '*S-1-5-32-544:(OI)(CI)F'],
                                    capture_output=True, timeout=30, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        return getattr(r, 'returncode', 1) == 0
    except Exception:
        return False


def _fetch_installer(url, dest, sha256, opener=None, clock=None):
    """Write the file at `url` into `dest` (a path that does not exist yet) and check it: (True, '') or (False, why). It stops at INSTALLER_MAX_BYTES and INSTALLER_DOWNLOAD_S, counts the
    SHA-256 of the bytes as they are written, and answers False, with the file left for the caller to remove, when the file is not the one that was asked for."""
    clock = clock or time.monotonic
    started = clock()
    digest, total = hashlib.sha256(), 0
    try:
        with (opener or _installer_opener()).open(urllib.request.Request(url, headers={'User-Agent': f'RemotePower-agent/{VERSION}'}), timeout=60) as resp:
            if not str(resp.geturl()).lower().startswith('https://'):
                return False, 'the address answered from one that is not https'
            try:
                if int(resp.headers.get('Content-Length') or 0) > INSTALLER_MAX_BYTES:
                    return False, f'the file is bigger than {INSTALLER_MAX_BYTES // (1024 * 1024)} MB'
            except (TypeError, ValueError):
                pass
            with open(dest, 'xb') as out:
                while True:
                    chunk = resp.read1(1 << 16)      # one read of the socket and not a wait for a whole megabyte: the time is looked at after each
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > INSTALLER_MAX_BYTES:
                        return False, f'the file is bigger than {INSTALLER_MAX_BYTES // (1024 * 1024)} MB'
                    spent = clock() - started
                    if spent > INSTALLER_DOWNLOAD_S:
                        return False, 'the download took too long'
                    if spent >= INSTALLER_GRACE_S and total < spent * INSTALLER_MIN_RATE:
                        return False, 'the download is too slow'
                    digest.update(chunk)
                    out.write(chunk)
    except urllib.error.HTTPError as e:
        return False, f'the server answered {e.code}'
    except (urllib.error.URLError, OSError, ValueError, ssl.SSLError) as e:
        return False, f'the file could not be fetched ({type(e).__name__})'
    if not total:
        return False, 'the file is empty'
    import hmac as _hmac
    if not _hmac.compare_digest(digest.hexdigest(), sha256):
        return False, 'the SHA-256 of the file is not the one given, so it was not run'
    return True, ''


def _msi_log_tail(path):
    try:
        fh = _open_regular(path)         # the folder is private to SYSTEM and the administrators, and the rule for reading a path is the one every other read has
        if fh is None:
            return ''
        with fh:
            bom = fh.read(2)                                  # the encoding is named at the start of the file, and only the end of it is read
            size = fh.seek(0, os.SEEK_END)
            start = max(0, size - 20000)
            if bom in (b'\xff\xfe', b'\xfe\xff'):
                start -= start % 2                           # a two-byte unit is not cut in the middle
            fh.seek(start)
            raw = fh.read(20000 + 2)
        if bom == b'\xff\xfe':
            text = raw.decode('utf-16-le', 'replace')
        elif bom == b'\xfe\xff':
            text = raw.decode('utf-16-be', 'replace')
        else:
            text = raw.decode('utf-8', 'replace')
        return text.strip().lstrip('\ufeff')[-3000:]
    except OSError:
        return ''


def _remove_leftover_runs(holder):
    """The agent takes one command at a time, so a folder of a run that is still there when a run starts is from an agent that was ended in the middle of one (a restart, a power cut): up to
    400 MB of a file nobody will run. Only the folders this feature makes (32 hexadecimal digits) are removed."""
    try:
        names = os.listdir(holder)
    except OSError:
        return
    import shutil as _sh
    for name in names:
        path = os.path.join(holder, name)
        if re.fullmatch(r'[0-9a-f]{32}', name) and os.path.isdir(path) and not os.path.islink(path):
            _sh.rmtree(path, ignore_errors=True)


def _run_pkg_file_command_win(cmd, run=None, opener=None, clock=None):
    """Run a pkg_file: command: download, check, install, clean up. Answers as every command does ({cmd, output, rc}). rc 0 is installed (3010, a reboot is needed, counts and says so), 2
    a command that is not one, 3 a file that was not fetched or is not the one given, 4 a folder that could not be made private, 127 no msiexec, else the code of msiexec."""
    parsed = parse_pkg_file_command(cmd)
    if parsed is None:
        return {'cmd': cmd, 'output': 'unsupported command', 'rc': 2}
    sha, url = parsed
    run = run or subprocess.run
    msiexec = _system_bin('msiexec')
    holder = os.path.join(_data_dir(), 'installers')
    work = os.path.join(holder, os.urandom(16).hex())
    try:
        os.makedirs(holder, exist_ok=True)
        if not _harden_dir(holder, run):
            return {'cmd': cmd, 'output': 'the folder for the files could not be made private, so nothing was fetched', 'rc': 4}
        _remove_leftover_runs(holder)
        os.mkdir(work)
        if not _harden_dir(work, run):
            return {'cmd': cmd, 'output': 'the folder for the file could not be made private, so nothing was fetched', 'rc': 4}
        target = os.path.join(work, 'installer.msi')
        ok, why = _fetch_installer(url, target, sha, opener, clock)
        if not ok:
            return {'cmd': cmd, 'output': f'{url.rsplit("/", 1)[-1]}: {why}', 'rc': 3}
        logfile = os.path.join(work, 'install.log')
        try:
            r = run([msiexec, '/i', target, '/qn', '/norestart', '/L*v', logfile], capture_output=True, text=True, timeout=INSTALLER_RUN_S, cwd=work,
                    creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        except FileNotFoundError:
            return {'cmd': cmd, 'output': 'msiexec is not on this host', 'rc': 127}
        except subprocess.TimeoutExpired:
            return {'cmd': cmd, 'output': f'{url.rsplit("/", 1)[-1]}: the installer did not finish in {INSTALLER_RUN_S // 60} minutes', 'rc': 124}
        code = getattr(r, 'returncode', 1)
        tail = _msi_log_tail(logfile) or ((getattr(r, 'stdout', '') or '') + (getattr(r, 'stderr', '') or '')).strip()
        head = f'== install {url.rsplit("/", 1)[-1]} (msiexec): rc={code}'
        if code == _MSI_REBOOT_REQUIRED:
            head += ' (installed; a restart is needed to finish)'
            code = 0
        return {'cmd': cmd, 'output': (head + '\n' + (tail or '(no output)'))[:MAX_OUTPUT], 'rc': code}
    except Exception as e:
        return {'cmd': cmd, 'output': f'error: {type(e).__name__}', 'rc': 1}
    finally:
        import shutil as _sh
        _sh.rmtree(work, ignore_errors=True)


def command_argv(cmd):
    """Map a server command string to a Windows argv list, or None if the
    command is handled elsewhere / unknown. Pure — unit-testable off-Windows."""
    if cmd == 'reboot':
        return [_system_bin('shutdown'), '/r', '/t', '30', '/c', 'RemotePower: scheduled reboot']
    if cmd == 'shutdown':
        return [_system_bin('shutdown'), '/s', '/t', '30', '/c', 'RemotePower: scheduled shutdown']
    # W6-32: patch execution — `upgrade` (all) or `upgrade:<title>` (one update).
    if cmd == 'upgrade' or (isinstance(cmd, str) and cmd.startswith('upgrade:')):
        title = cmd[len('upgrade:'):].strip() if cmd.startswith('upgrade:') else ''
        return [_powershell_bin(), '-NoProfile', '-NonInteractive', '-Command',
                _win_update_install_ps(title)]
    # v6.2.0: third-party APP patching via winget. `winget:` upgrades everything,
    # `winget:<id>` one package. Kept as its own command rather than overloading
    # `upgrade:<title>` — that one filters Windows *Update* titles, and a package
    # id ("Google.Chrome") is not a title. No shell: argv is passed directly, and
    # the id is charset-validated below, so there is nothing to inject into.
    if isinstance(cmd, str) and cmd.startswith('winget:'):
        pkg = cmd[len('winget:'):].strip()
        exe = _winget_bin()
        if not exe:
            return None
        base = [exe, 'upgrade', '--accept-source-agreements',
                '--accept-package-agreements', '--disable-interactivity',
                '--silent']
        if not pkg:
            return base + ['--all']
        # A winget Id is [A-Za-z0-9.+_-] — refuse anything else rather than pass
        # an operator-supplied string through to a subprocess.
        if not _WINGET_ID_RE.match(pkg):
            return None
        return base + ['--id', pkg, '--exact']
    if isinstance(cmd, str) and cmd.startswith('exec:'):
        body = cmd[len('exec:'):]
        # v5.0.0 (#F3): strip the optional "to=<seconds>:" per-command timeout prefix.
        import re as _re
        m = _re.match(r'^to=\d{1,5}:(.*)$', body, _re.DOTALL)
        if m:
            body = m.group(1)
        # v7.0.2: strip the server's tag prefix. Certain commands are queued
        # as `#<scope>:<action_id>#<body>` (scope is acme or mitigate) so the
        # server can route the output to a per-action log. The Linux agent has
        # stripped it since v3.0.1; here it was passed straight to the
        # interpreter, where `#` starts a comment — so the whole command became
        # a comment, exited 0, and the operator got a success toast for
        # something that never ran. The tag stays on the reported `cmd` so the
        # server still recognises which action the output belongs to.
        _tag = _re.match(r'^#(?:acme|mitigate):[a-zA-Z0-9_-]+#(.*)$', body, _re.DOTALL)
        if _tag:
            body = _tag.group(1)
        # exec: runs via PowerShell on Windows (the native default). An operator
        # who needs a DIFFERENT interpreter — because `exec:` silently ran their
        # bash/cmd body as PowerShell — uses the explicit ps:/cmd: verbs below.
        return [_powershell_bin(), '-NoProfile', '-NonInteractive', '-Command', body]
    # v6.2.0: EXPLICIT interpreter selection. The old failure: a script written for
    # bash or cmd, queued as exec:, was reinterpreted as PowerShell with no error
    # (it just did the wrong thing). These verbs make the interpreter deterministic
    # instead of a function of which OS the command happened to land on.
    if isinstance(cmd, str) and cmd.startswith('ps:'):
        return [_powershell_bin(), '-NoProfile', '-NonInteractive', '-Command', cmd[len('ps:'):]]
    if isinstance(cmd, str) and cmd.startswith('cmd:'):
        # cmd.exe /c runs a batch/CMD one-liner; the remainder is one argument to
        # the interpreter (no agent-side shell), nothing to inject the operator
        # didn't author.
        return [_system_bin('cmd'), '/c', cmd[len('cmd:'):]]
    return None


def _exec_timeout_override(cmd):
    """v5.0.0 (#F3): parse the optional exec:to=<seconds>: prefix → clamped int or None."""
    import re as _re
    if isinstance(cmd, str) and cmd.startswith('exec:'):
        m = _re.match(r'^to=(\d{1,5}):', cmd[len('exec:'):])
        if m:
            return max(1, min(int(m.group(1)), 3600))
    return None


def handle_command(cmd):
    """Execute a queued command; return a cmd_output dict to report back (or
    None for fire-and-forget / control commands)."""
    if not cmd:
        return None
    # A non-string command from the server used to raise AttributeError on the
    # first `.startswith` below (swallowed nowhere → the heartbeat loop logged an
    # error and dropped the whole batch). Coerce defensively.
    if not isinstance(cmd, str):
        return {'cmd': str(cmd), 'output': 'malformed command (not a string)', 'rc': 1}
    if _audit_mode():   # v4.10.0: read-only agent refuses every command
        return {'cmd': cmd, 'output': 'refused: agent is in audit (read-only) mode', 'rc': 126}
    if cmd.startswith('poll_interval:'):
        try:
            n = int(cmd.split(':', 1)[1])
            c = load_creds()
            c['poll_interval'] = max(10, min(3600, n))
            save_creds(c)
        except Exception:
            pass
        return None
    if cmd == 'uninstall':
        _uninstall()
        return None
    if cmd == 'update':
        return _self_update()
    # v6.2.0: service control + process kill + file ops report their own output.
    if cmd.startswith('svc:'):
        return _run_service_action_win(cmd)
    if cmd.startswith('kill:'):
        return _run_process_kill_win(cmd)
    if cmd.startswith('files:'):
        return _handle_file_op_win(cmd)
    # v6.4.2: per-container start/stop/restart/pause/logs (docker on Windows).
    if cmd.startswith('container:'):
        return _run_container_action_win(cmd)
    # v6.4.0: conditional reboot for patch policies — the "Reboot after upgrade
    # if required" checkbox used to queue a bare `reboot` (unconditional). This
    # verb consults the same pending-reboot registry signals the heartbeat
    # reports, and only reboots when Windows actually asks for one.
    if cmd == 'reboot-if-required':
        if _reboot_required():
            cmd = 'reboot'   # fall through to the normal reboot argv below
        else:
            return {'cmd': cmd,
                    'output': 'no reboot required (no pending-reboot signal) — skipped',
                    'rc': 0}
    # 8.0.2: software installed or removed through winget or Chocolatey, one package at a time (see _run_pkg_command_win)
    if cmd.startswith(('pkg_install:', 'pkg_remove:')):
        return _run_pkg_command_win(cmd)
    # 8.0.2 (G24): an MSI file from an https address, checked against the SHA-256 the operator gave
    if cmd.startswith('pkg_file:'):
        return _run_pkg_file_command_win(cmd)
    argv = command_argv(cmd)
    if argv is None:
        return {'cmd': cmd, 'output': f'unsupported command: {cmd}', 'rc': 1}
    try:
        is_exec = cmd.startswith('exec:')
        # ps:/cmd: are operator scripts too — give them the exec timeout budget,
        # not the 30s control-command default.
        is_script = is_exec or cmd.startswith('ps:') or cmd.startswith('cmd:')
        # W6-32: Windows Update installs are slow — give them a wide timeout.
        is_upgrade = cmd == 'upgrade' or cmd.startswith('upgrade:')
        _to = _exec_timeout_override(cmd) if is_exec else (1800 if is_upgrade else None)
        r = subprocess.run(argv, capture_output=True, text=True,
                           timeout=_to or (EXEC_TIMEOUT if is_script else 30))
        out = ((r.stdout or '') + (r.stderr or '')).strip()[:MAX_OUTPUT]
        return {'cmd': cmd, 'output': out or '(no output)', 'rc': r.returncode}
    except subprocess.TimeoutExpired:
        return {'cmd': cmd, 'output': 'command timed out', 'rc': 124}
    except Exception as e:
        return {'cmd': cmd, 'output': f'error: {e}', 'rc': 1}


def _uninstall():
    """Best-effort: remove the service AND the scheduled task (a host may have
    either mechanism), then the creds. Idempotent."""
    # v6.4.1: remove decoy canary files we planted before tearing down — an
    # uninstall must not leave fake AWS credentials lying around the disk.
    # Only ones WE created; a pre-existing file we merely baselined is left.
    try:
        _remove_canaries()
    except Exception:
        pass
    _uninstall_service()   # sc stop + delete (no-op if not installed)
    try:
        subprocess.run([_system_bin('schtasks'), '/delete', '/tn', 'RemotePowerAgent', '/f'],
                       capture_output=True, timeout=30)
    except Exception:
        pass
    try:
        os.remove(_creds_path())
    except Exception:
        pass


# ─── server I/O ────────────────────────────────────────────────────────────--

def _post_json(url, payload, timeout=HTTP_TIMEOUT):
    # v4.4.0 (SECURITY): refuse non-HTTPS — otherwise the device token and all
    # command output travel in cleartext and a MITM can inject commands the
    # agent executes as SYSTEM. Mirrors the Linux agent's guard.
    if not url.startswith('https://'):
        raise ValueError(f"Server URL must use HTTPS, got: {url[:32]}")
    data = json.dumps(payload).encode('utf-8')
    req = urllib.request.Request(url, data=data, method='POST',
                                 headers={'Content-Type': 'application/json',
                                          'User-Agent': f'RemotePower-Win/{VERSION}'})
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            return json.loads(resp.read(MAX_JSON_RESP).decode('utf-8'))
    except urllib.error.HTTPError as e:
        # Surface the server's JSON {"error": "..."} instead of letting a raw
        # HTTPError traceback bury it. Enrollment 400/403s ("Invalid enrollment
        # token format", "Invalid or expired PIN") are operator-actionable — the
        # person running the installer must be able to READ them.
        detail = ''
        try:
            # v6.4.3: cap it. This is a NETWORK body on the enrol path — the one
            # request made before the server is trusted — and it was the only
            # uncapped read left in either agent. Same bound the success path
            # already uses.
            detail = (json.loads(e.read(MAX_JSON_RESP).decode('utf-8')) or {}).get('error', '')
        except Exception:
            pass
        raise RuntimeError(f'server returned HTTP {e.code}'
                           + (f': {detail}' if detail else '')) from None


# v3.14.0 #35: secrets-on-disk scanner (parity with the Linux agent). READ-ONLY
# + REDACTING — never sends a secret's value, only rule/location/masked-preview/
# sha256 fingerprint. Opt-in (server pushes secrets_scan_enabled); bounded hard.
# v6.3.1: PERSISTED wall-clock cadence (parity with linux v6.1.2 / mac v6.2.0).
# poll_count % N was process-local, so a Windows box restarting its agent more
# often than the interval never hit the modulo — the exact restart-churn bug
# the other two agents were migrated off of. The poll<=1 + force clauses meant
# it wasn't fully dead, but the cadence is now a monotonic due-time.
SECRETS_SCAN_INTERVAL_S = 6 * 3600
_SECRETS_TS_FILE = 'secrets_scan_last'
# 'force' is the server's one-shot "Scan now" (force_secrets_scan) — v6.2.3:
# it was honoured by the Linux/mac agents but ignored here.
_secrets_cfg = {'on': False, 'paths': None, 'force': False}   # updated from each heartbeat response


def _load_secrets_scan_ts():
    try:
        with open(os.path.join(_data_dir(), _SECRETS_TS_FILE), 'r', encoding='utf-8') as f:
            return float((f.read() or '').strip())
    except Exception:
        return 0.0


def _save_secrets_scan_ts(ts):
    try:
        with open(os.path.join(_data_dir(), _SECRETS_TS_FILE), 'w', encoding='utf-8') as f:
            f.write(str(int(ts)))
    except Exception:
        pass
_SECRET_RULES = [
    ('private_key',    re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----')),
    ('aws_access_key', re.compile(r'\bAKIA[0-9A-Z]{16}\b')),
    ('github_token',   re.compile(r'\bghp_[A-Za-z0-9]{36}\b')),
    ('github_pat',     re.compile(r'\bgithub_pat_[A-Za-z0-9_]{60,}\b')),
    ('slack_token',    re.compile(r'\bxox[baprs]-[0-9A-Za-z-]{10,48}\b')),
    ('slack_webhook',  re.compile(r'https://hooks\.slack\.com/services/[A-Za-z0-9/]{20,}')),
    ('google_api_key', re.compile(r'\bAIza[0-9A-Za-z_\-]{35}\b')),
    ('stripe_secret',  re.compile(r'\bsk_live_[0-9A-Za-z]{24,}\b')),
    ('jwt',            re.compile(r'\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b')),
    ('generic_secret', re.compile(r'(?i)(?:password|passwd|secret|api[_-]?key|token)\s*[=:]\s*[\'"]?([^\s\'"]{8,})')),
]
_SECRETS_SKIP_DIRS = {'.git', 'node_modules', 'vendor', '__pycache__', 'site-packages',
                      '.cache', '.venv', 'venv', 'AppData', 'Windows', '$Recycle.Bin'}
_SECRETS_DEFAULT_PATHS = [r'C:\Users', r'C:\ProgramData', r'C:\inetpub']


def _redact_secret(s):
    s = s.strip()
    if len(s) <= 4:
        return '****'
    if len(s) <= 8:
        return s[:2] + '*' * (len(s) - 2)
    return s[:4] + '*' * 8 + f'({len(s)})'


def _is_link_dir(path):
    """Whether a folder is a link a person can make in a folder of their own: a symbolic link or, on Windows, any reparse point (a junction is none of the symbolic
    kind). A scan that runs as root or SYSTEM does not go into one: where it points is that person's choice, and opening it may send the machine's credentials to
    another machine. A folder that cannot be looked at is left alone too."""
    try:
        st = os.lstat(path)
    except OSError:
        return True
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, 'st_file_attributes', 0) & getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400))


def collect_secret_findings(paths=None, max_findings=200, max_file_bytes=1048576,
                            max_files=5000, time_budget=12.0):
    paths = paths or _SECRETS_DEFAULT_PATHS
    findings, seen = [], set()
    start = time.monotonic()
    visited = 0
    for base in paths:
        if not isinstance(base, str) or not os.path.exists(base):
            continue
        if len(findings) >= max_findings or visited >= max_files \
                or time.monotonic() - start > time_budget:
            break
        for dirpath, dirnames, filenames in os.walk(base):
            if len(findings) >= max_findings or visited >= max_files \
                    or time.monotonic() - start > time_budget:
                break
            dirnames[:] = [d for d in dirnames if d not in _SECRETS_SKIP_DIRS and not _is_link_dir(os.path.join(dirpath, d))]
            for fn in filenames:
                if len(findings) >= max_findings or visited >= max_files:
                    break
                fpath = os.path.join(dirpath, fn)
                try:
                    if os.path.islink(fpath) or not os.path.isfile(fpath):
                        continue
                    sz = os.stat(fpath).st_size
                    if sz == 0 or sz > max_file_bytes:
                        continue
                    visited += 1
                    f = _open_regular(fpath)
                    if f is None:
                        continue                  # a FIFO or device by the time it was opened
                    with f:
                        chunk = f.read(max_file_bytes)
                    if b'\x00' in chunk[:4096]:
                        continue
                    text = chunk.decode('utf-8', 'replace')
                except Exception:
                    continue
                for lineno, line in enumerate(text.splitlines(), 1):
                    if len(line) > 4000:
                        continue
                    for rule, rx in _SECRET_RULES:
                        m = rx.search(line)
                        if not m:
                            continue
                        val = m.group(m.lastindex) if m.lastindex else m.group(0)
                        fph = hashlib.sha256(val.encode('utf-8', 'replace')).hexdigest()[:16]
                        key = (rule, fph, fpath)
                        if key in seen:
                            continue
                        seen.add(key)
                        findings.append({'path': fpath[:300], 'line': lineno,
                                         'rule': rule, 'preview': _redact_secret(val)[:48],
                                         'fingerprint': fph})
                        if len(findings) >= max_findings:
                            break
                    if len(findings) >= max_findings:
                        break
    return findings


def get_gpu_status():
    """v4.8.0 (#A3): NVIDIA GPU telemetry via nvidia-smi. Emits the SAME CSV the
    Linux agent parses into the SAME `gpus` schema, so the fleet GPU page renders
    Windows GPU boxes (ML / CAD / render rigs) with no server change. Empty list
    when nvidia-smi isn't on PATH (no driver / non-NVIDIA). NVIDIA is the common
    Windows GPU-telemetry tool; AMD/Intel live metrics aren't covered here.
    Runs only on the slow cadence (see build_heartbeat) — the 10s timeout keeps a
    hung driver query off the heartbeat hot path."""
    def _num(x):
        try:
            return round(float(x), 1)
        except (ValueError, TypeError):
            return None
    gpus = []
    smi = _nvidia_smi_bin()          # 8.0.2: an absolute path in System32 or Program Files, or no GPU data (it was a bare name, searched for in PATH by a SYSTEM service)
    if not smi:
        return gpus
    try:
        r = subprocess.run(
            [smi,
             '--query-gpu=name,utilization.gpu,memory.used,memory.total,'
             'temperature.gpu,power.draw,fan.speed',
             '--format=csv,noheader,nounits'],
            capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return gpus
    if r.returncode != 0:
        return gpus
    for ln in r.stdout.splitlines():
        c = [x.strip() for x in ln.split(',')]
        if len(c) < 6:
            continue
        gpus.append({'vendor': 'nvidia', 'name': c[0][:96],
                     'util_pct': _num(c[1]), 'mem_used_mb': _num(c[2]),
                     'mem_total_mb': _num(c[3]), 'temp_c': _num(c[4]),
                     'power_w': _num(c[5]),
                     'fan_pct': _num(c[6]) if len(c) > 6 else None})
    return gpus


# ── v6.2.0: SMART disk health (parity with the Linux agent) ───────────────────
#
# Windows exposes disk health through the Storage subsystem, not smartctl:
# Get-PhysicalDisk gives the drive's own HealthStatus + identity, and
# Get-StorageReliabilityCounter gives the SMART-derived counters (wear,
# temperature, power-on hours, read/write error totals). Projected onto the SAME
# `smart[]` shape the server's _ingest_hardware already consumes, so failure
# prediction, wear tracking and the daily SMART trend all light up on Windows
# with zero server change.
_SMART_PS = (
    "$ErrorActionPreference='SilentlyContinue';"
    "Get-PhysicalDisk | ForEach-Object {"
    "  $d=$_; $rc=$d | Get-StorageReliabilityCounter -ErrorAction SilentlyContinue;"
    "  [pscustomobject]@{"
    "    device=$d.DeviceId; model=$d.FriendlyName; serial=$d.SerialNumber;"
    "    health=$d.HealthStatus.ToString();"
    "    wear=($(if($rc){$rc.Wear}else{$null}));"
    "    temperature_c=($(if($rc){$rc.Temperature}else{$null}));"
    "    power_on_hours=($(if($rc){$rc.PowerOnHours}else{$null}));"
    "    read_errors=($(if($rc){$rc.ReadErrorsTotal}else{$null}))"
    "  } | ConvertTo-Json -Compress"
    "}"
)
# Windows HealthStatus → the server's PASSED|FAILED|UNKNOWN vocabulary. A
# 'Warning' (degraded) drive maps to FAILED so it ALERTS — a disk the OS already
# flags as degraded is exactly what disk-failure prediction exists to catch.
_SMART_HEALTH = {'healthy': 'PASSED', 'unhealthy': 'FAILED', 'warning': 'FAILED'}


def _num_or_none(v):
    try:
        if v is None:
            return None
        return int(float(v))
    except (TypeError, ValueError):
        return None


def get_smart_status():
    """Per-physical-disk SMART health, or []. Off-Windows []."""
    if not sys.platform.startswith('win'):
        return []
    try:
        r = subprocess.run([_powershell_bin(), '-NoProfile', '-NonInteractive', '-Command', _SMART_PS],
                           capture_output=True, text=True, timeout=45,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except Exception:
        return []
    if r.returncode != 0:
        return []
    return _parse_smart(r.stdout)


def _parse_smart(stdout):
    """JSON-per-line → the server's smart[] entry shape. Pure/unit-testable."""
    disks = []
    for raw in (stdout or '').splitlines():
        raw = raw.strip()
        if not raw:
            continue
        try:
            o = json.loads(raw)
        except Exception:
            continue
        entry: dict = {
            'device': str(o.get('device') or '')[:64],
            'model':  str(o.get('model') or '')[:64],
            'serial': str(o.get('serial') or '')[:64],
            'health': _SMART_HEALTH.get(str(o.get('health') or '').lower(), 'UNKNOWN'),
        }
        temp = _num_or_none(o.get('temperature_c'))
        if temp is not None:
            entry['temperature_c'] = temp
        poh = _num_or_none(o.get('power_on_hours'))
        if poh is not None:
            entry['power_on_hours'] = poh
        wear = _num_or_none(o.get('wear'))
        if wear is not None and 0 <= wear <= 100:
            entry['wear_pct'] = wear
        # Windows' ReadErrorsTotal is the closest analogue to the reallocated/
        # pending trend the server predicts on — surface it as crc_errors (a
        # counter the server already trends) rather than inventing a new field.
        rerr = _num_or_none(o.get('read_errors'))
        if rerr is not None:
            entry['crc_errors'] = rerr
        disks.append(entry)
    return disks


# ── v6.2.0: hardware inventory via WMI (parity) ───────────────────────────────
_HWINV_PS = (
    "$ErrorActionPreference='SilentlyContinue';"
    "$cs=Get-CimInstance Win32_ComputerSystem;"
    "$bios=Get-CimInstance Win32_BIOS;"
    "$mem=@(Get-CimInstance Win32_PhysicalMemory | ForEach-Object {"
    "  @{locator=$_.DeviceLocator;"
    "    size=(''+[math]::Round($_.Capacity/1GB)+' GB');"
    "    speed=(''+$_.Speed+' MHz');"
    "    serial=$_.SerialNumber; manufacturer=$_.Manufacturer}});"
    "[pscustomobject]@{"
    "  manufacturer=$cs.Manufacturer; product=$cs.Model;"
    "  serial=$bios.SerialNumber; memory=$mem"
    "} | ConvertTo-Json -Compress -Depth 4"
)


_BIOS_KEY = 'HARDWARE\\DESCRIPTION\\System\\BIOS'


def get_bios():
    """{vendor, version, date} of this host's BIOS from HKLM\\HARDWARE\\DESCRIPTION\\System\\BIOS, the SMBIOS strings Windows keeps there (BIOSVendor, BIOSVersion, BIOSReleaseDate), or {}.

    It is the registry and not WMI on purpose: Get-CimInstance gives a release date as a moment in the local time zone, so a BIOS released on the 5th (midnight, UTC offset 0) reads as
    the 4th on a host west of Greenwich, and a date is a day. The registry holds the text SMBIOS has (`03/05/2024`), which is what a Linux host sends too. A value that is a list
    (REG_MULTI_SZ on some hosts) is read as its first line that has text. Read only; each text is capped at 64 characters; the server reads the date."""
    try:
        import winreg
    except Exception:
        return {}
    view = getattr(winreg, 'KEY_WOW64_64KEY', 0)
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _BIOS_KEY, 0, winreg.KEY_READ | view)
    except OSError:
        return {}
    out = {}
    try:
        for name, field in (('BIOSVendor', 'vendor'), ('BIOSVersion', 'version'), ('BIOSReleaseDate', 'date')):
            try:
                value, _kind = winreg.QueryValueEx(key, name)
            except OSError:
                continue
            if isinstance(value, (list, tuple)):
                value = next((v for v in value if isinstance(v, str) and v.strip()), '')
            if isinstance(value, str) and value.strip():
                out[field] = value.strip()[:64]
    finally:
        winreg.CloseKey(key)
    return out


def get_hardware_inventory():
    """{system:{manufacturer,product,serial}, memory:[...], bios:{vendor,version,date}} via WMI and the registry, or {}.

    Temps/RAID are omitted — MSAcpi_ThermalZoneTemperature is absent
    on most desktops and Storage-Spaces RAID is niche; better to send nothing than
    a flaky half-signal. Off-Windows {}."""
    if not sys.platform.startswith('win'):
        return {}
    hw = {}
    try:
        r = subprocess.run([_powershell_bin(), '-NoProfile', '-NonInteractive', '-Command', _HWINV_PS],
                           capture_output=True, text=True, timeout=30,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        if r.returncode == 0:
            hw = _parse_hwinv(r.stdout)
    except Exception:
        hw = {}
    # the BIOS is read from the registry, so a host whose WMI does not answer still says which one it has
    try:
        bios = get_bios()
        if bios:
            hw['bios'] = bios
    except Exception:
        pass
    return hw


def _parse_hwinv(stdout):
    """The WMI JSON → the server's hardware shape. Pure/unit-testable."""
    try:
        o = json.loads((stdout or '').strip() or '{}')
    except Exception:
        return {}
    if not isinstance(o, dict):
        return {}
    hw = {}
    system = {k: str(o.get(sk) or '')[:128] for k, sk in
              (('manufacturer', 'manufacturer'), ('product', 'product'), ('serial', 'serial'))
              if o.get(sk)}
    if system:
        hw['system'] = system
    mem = o.get('memory')
    # ConvertTo-Json emits a single DIMM as an object, not a one-element array.
    if isinstance(mem, dict):
        mem = [mem]
    if isinstance(mem, list):
        dimms = []
        for d in mem[:64]:
            if not isinstance(d, dict):
                continue
            dimms.append({k: str(v)[:64] for k, v in d.items()
                          if k in ('locator', 'size', 'type', 'speed', 'serial', 'manufacturer') and v})
        if dimms:
            hw['memory'] = dimms
    return hw


# ── v6.2.0: agent-side custom checks (parity — the Windows agent had NONE) ────
#
# The server pushes `agent_checks` in the heartbeat response; the agent evaluates
# them read-only and reports {id: {status, output}} in sysinfo.custom_check_results.
# The Windows agent never did this, so every file/job/log/service custom check
# silently reported "unknown" on Windows. Portable types (file_present/absent,
# job_fresh) work as-is; `windows_service` is the Windows analogue of systemd_unit;
# `log_errors` matches against the Event Log in Python (never passing the operator
# regex into PowerShell).
_watched_agent_checks = []      # pushed by the server each heartbeat
# v6.4.0: cross-platform heartbeat-flag parity (were Linux-only, silently
# dropped here — operator got a success toast and nothing happened).
_force_sysinfo = False           # force_package_scan → refresh sysinfo next beat
_backup_monitors = []            # server-pushed backup-freshness monitors

# ── v6.4.1: canary / honeytoken files (parity — this was Linux-only) ──────────
#
# Plant a decoy at each configured path (never over an existing file), then
# report access once. Ransomware is overwhelmingly a WINDOWS problem, so having
# the tripwire only on Linux was the wrong way round.
#
# HONEST LIMITATION, and the reason 'read' is treated as best-effort here:
# NTFS last-access-time updates are disabled by default on modern Windows
# (`NtfsDisableLastAccessUpdate`, System Managed). So detecting a pure READ of
# a decoy is unreliable on Windows and MUST NOT be presented as guaranteed.
# What IS reliable — and is what actually matters for ransomware — is
# modification and deletion, which are detected from mtime/size/absence.
# ── v6.4.1: PII inventory scan (parity — this was Linux-only) ─────────────────
#
# Reports WHICH FILES contain regulated data, by kind and count. It never
# returns a matched value, not even redacted — the whole point is to find where
# PII lives without creating a second copy of it in the monitoring system. The
# server rebuilds each stored entry from four known-safe fields for the same
# reason, so a tampered agent cannot smuggle a value through.
#
# Ported unchanged from the Linux agent except the default paths, which are the
# Windows equivalents — user profiles, the IIS web root, and shared data. Program
# Files and Windows are excluded: they are vendor files full of
# sample addresses, and a report that opens with 400 hits from them is a report
# nobody reads twice. Look where an organisation's DATA lives.
_PII_SKIP_DIRS = _SECRETS_SKIP_DIRS | {'.terraform', 'dist', 'build',
                                       'AppData', 'Windows', 'Program Files'}

# D:\ is included because it is conventionally the data drive on a Windows
# server — exactly where regulated data lives. A path that does not exist is
# skipped, and the walk is bounded by file count and wall-clock either way.
_PII_DEFAULT_PATHS = ['C:\\Users', 'C:\\inetpub', 'C:\\Data', 'D:\\']
_PII_CARD_RX = re.compile(r'\b(?:\d[ -]?){12,18}\d\b')
_PII_RULES = [
    ('email', re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b')),
    ('ssn', re.compile(r'\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b')),
    ('iban', re.compile(r'\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b')),
    ('phone', re.compile(r'(?<![\w.])\+\d{1,3}[ -]?\d{3}[ -]?\d{3,4}[ -]?\d{3,4}(?![\w.])')),
]
PII_SCAN_INTERVAL_S = 24 * 3600
_PII_TS_FILE = 'pii_scan_last'
_pii_cfg = {'on': False, 'paths': None, 'force': False}


def _luhn_ok(digits: str) -> bool:
    """Luhn checksum. Without it EVERY 16-digit number — an order id, a
    timestamp, a serial — reads as a credit card, and the operator learns to
    ignore the whole report. The check is what makes the signal usable."""
    total, alt = 0, False
    for ch in reversed(digits):
        if not ch.isdigit():
            return False
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0 and len(digits) >= 13


def collect_pii_findings(paths=None, max_findings=300, max_file_bytes=2097152,
                         max_files=8000, time_budget=20.0):
    """Walk `paths` and report FILES containing PII, by kind and count.

    Never returns a matched value. Bounded on findings, files visited and
    wall-clock — checked at every loop level, like the secrets scan, so a
    pathological tree cannot wedge the heartbeat."""
    paths = paths or _PII_DEFAULT_PATHS
    findings = []
    start = time.monotonic()
    visited = 0

    def _spent():
        return (len(findings) >= max_findings or visited >= max_files
                or time.monotonic() - start > time_budget)

    for base in paths:
        if not isinstance(base, str) or not os.path.exists(base) or _spent():
            continue
        for dirpath, dirnames, filenames in os.walk(base):
            if _spent():
                break
            dirnames[:] = [d for d in dirnames if d not in _PII_SKIP_DIRS and not _is_link_dir(os.path.join(dirpath, d))]
            for fn in filenames:
                if _spent():
                    break
                fpath = os.path.join(dirpath, fn)
                try:
                    if os.path.islink(fpath) or not os.path.isfile(fpath):
                        continue
                    sz = os.stat(fpath).st_size
                    if sz == 0 or sz > max_file_bytes:
                        continue
                    visited += 1
                    f = _open_regular(fpath)
                    if f is None:
                        continue                  # a FIFO or device by the time it was opened
                    with f:
                        chunk = f.read(max_file_bytes)
                    if b'\x00' in chunk[:4096]:
                        continue
                    text = chunk.decode('utf-8', 'replace')
                except Exception:
                    continue
                counts, lines = {}, {}
                for lineno, line in enumerate(text.splitlines(), 1):
                    if len(line) > 4000:
                        continue
                    for kind, rx in _PII_RULES:
                        n = len(rx.findall(line))
                        if n:
                            counts[kind] = counts.get(kind, 0) + n
                            lines.setdefault(kind, [])
                            if len(lines[kind]) < 5:
                                lines[kind].append(lineno)
                    for cand in _PII_CARD_RX.findall(line):
                        digits = re.sub(r'[ -]', '', cand)
                        if _luhn_ok(digits):
                            # 'credit_card', NOT 'card' — the server's
                            # _PII_KINDS whitelist drops an unknown kind
                            # silently, so a typo here loses every card finding
                            # with no error anywhere. (It did, until this line.)
                            counts['credit_card'] = counts.get('credit_card', 0) + 1
                            lines.setdefault('credit_card', [])
                            if len(lines['credit_card']) < 5:
                                lines['credit_card'].append(lineno)
                for kind, n in counts.items():
                    findings.append({
                        'path': fpath[:300], 'kind': kind, 'count': n,
                        'lines': lines.get(kind, []),
                        # NO 'preview', NO 'fingerprint'. On purpose.
                    })
                    if len(findings) >= max_findings:
                        break
    return findings


def _load_pii_scan_ts():
    try:
        with open(os.path.join(_data_dir(), _PII_TS_FILE), 'r', encoding='utf-8') as f:
            return float((f.read() or '').strip())
    except Exception:
        return 0.0


def _save_pii_scan_ts(ts):
    try:
        with open(os.path.join(_data_dir(), _PII_TS_FILE), 'w', encoding='utf-8') as f:
            f.write(str(ts))
    except OSError:
        pass

# ── v6.4.1: live mode / high-res metric burst (parity — was Linux-only) ───────
#
# The device drawer's Live tab asks the server to set `live_until`, and the
# agent posts 1-second samples until it expires. Only the Linux agent read the
# flag, so opening the Live tab on a Windows host showed an empty chart forever
# with no indication why — the server set the flag and nothing consumed it.
#
# Bounded by max_iters as well as the deadline so a stuck clock or a long
# `live_until` cannot park the heartbeat loop indefinitely.
LIVE_BURST_MAX_ITERS = 30


def _burst_live_samples(server, creds, live_until, max_iters=LIVE_BURST_MAX_ITERS):
    """Post 1 s high-res metric samples until `live_until`. Device-token auth;
    any failure stops the burst quietly — a live chart is a convenience, and it
    must never be able to break the heartbeat that carries everything else."""
    dev_id = creds.get('device_id')
    token = creds.get('token')
    if not dev_id or not token:
        return 0
    try:
        import psutil
    except ImportError:
        return 0          # no psutil on this host → no samples to send
    url = f"{str(server).rstrip('/')}/api/devices/{dev_id}/live-sample"
    sent = 0
    for _ in range(max_iters):
        if int(time.time()) >= int(live_until):
            break
        try:
            vm = psutil.virtual_memory()
            sw = psutil.swap_memory()
            worst = 0.0
            for part in psutil.disk_partitions(all=False):
                try:
                    worst = max(worst, psutil.disk_usage(part.mountpoint).percent)
                except Exception:
                    continue   # an empty removable drive raises; skip it
            _post_json(url, {'token': token,
                             'cpu': round(psutil.cpu_percent(interval=None), 1),
                             'mem': round(vm.percent, 1),
                             'disk': round(worst, 1),
                             'swap': round(sw.percent, 1)}, timeout=5)
            sent += 1
        except Exception:
            break
        time.sleep(1)
    return sent


# ── v6.4.1: custom monitoring scripts (parity — this was Linux-only) ──────────
#
# The server assigns scripts by DEVICE ID with no OS awareness, so an operator
# could assign one to a Windows host, get a success toast, and have the Custom
# Scripts results page stay empty forever.
#
# Windows is NOT like macOS here: a script body written for /bin/bash cannot run,
# and guessing an interpreter would run an operator's shell script through
# PowerShell and report whatever wreckage came out. So the body must SAY what it
# is, with a first-line marker:
#
#     #!ps    -> the rest is PowerShell
#     #!cmd   -> the rest is a batch script
#
# A body with no marker is reported as a FAILED run with an actionable message,
# not skipped silently. "Nothing happened and nothing said why" is the exact
# failure this change exists to remove — an explicit red result on the Custom
# Scripts page tells the operator what to do; an empty page does not.
_custom_scripts = []
_pending_script_results = {}
CUSTOM_SCRIPT_EVERY = 5          # run on every 5th poll, like the Linux agent
MAX_SCRIPT_OUTPUT = 4096
_SCRIPT_NO_INTERPRETER = (
    'no Windows interpreter: start the script body with "#!ps" for PowerShell '
    'or "#!cmd" for a batch file. A /bin/bash script cannot run on Windows.')


def _script_interpreter(body):
    """(kind, remaining_body) from a first-line marker, or (None, body)."""
    first, _, rest = body.partition('\n')
    tag = first.strip().lower()
    if tag in ('#!ps', '#!powershell'):
        return 'ps', rest
    if tag in ('#!cmd', '#!bat', '#!batch'):
        return 'cmd', rest
    return None, body


def run_custom_scripts(scripts):
    """Run assigned scripts, return {id: {ok, output, rc, ran_at, duration_ms}}.

    Audit mode refuses them: this runs server-supplied script text as SYSTEM,
    which is exactly what observe-only mode exists to block.
    """
    results = {}
    now = int(time.time())
    if _audit_mode():
        log.info('Audit mode (read-only): skipping custom scripts')
        return {}
    for s in scripts or []:
        sid = str(s.get('id', ''))
        body = str(s.get('body', ''))
        try:
            timeout = int(s.get('timeout', 30))
        except (TypeError, ValueError):
            timeout = 30
        if not sid or not body:
            continue
        kind, payload_body = _script_interpreter(body)
        t_start = time.monotonic()
        if kind is None:
            results[sid] = {'ok': False, 'output': _SCRIPT_NO_INTERPRETER,
                            'rc': -1, 'ran_at': now, 'duration_ms': 0}
            continue
        ok, output, rc, tmp_path = False, '', 1, None
        try:
            suffix = '.ps1' if kind == 'ps' else '.bat'
            fd, tmp_path = tempfile.mkstemp(prefix='rp_cs_', suffix=suffix)
            try:
                os.write(fd, payload_body.encode('utf-8', errors='replace'))
            finally:
                os.close(fd)
            if kind == 'ps':
                argv = [_powershell_bin(), '-NoProfile', '-NonInteractive',
                        '-ExecutionPolicy', 'Bypass', '-File', tmp_path]
            else:
                argv = [_system_bin('cmd'), '/c', tmp_path]
            proc = subprocess.run(
                argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                timeout=timeout,
                creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            rc = proc.returncode
            ok = (rc == 0)
            output = proc.stdout.decode('utf-8', errors='replace')[:MAX_SCRIPT_OUTPUT]
        except subprocess.TimeoutExpired:
            rc, ok, output = -1, False, f'TIMEOUT after {timeout}s'
        except Exception as e:
            rc, ok, output = -1, False, f'EXEC ERROR: {e}'
        finally:
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
        results[sid] = {'ok': ok, 'output': output.strip(), 'rc': rc,
                        'ran_at': now,
                        'duration_ms': int((time.monotonic() - t_start) * 1000)}
    return results


_canary_planted = {}       # path -> {mtime, size, plant_ts, ours}
_canary_failed  = {}       # v6.4.2: path -> why the plant failed (arm report)
_canary_reported = set()   # paths already reported this run
_CANARY_DEFAULT = ('# AWS credentials — do not share\n'
                   '[default]\naws_access_key_id = AKIA' + 'IOSFODNN7EXAMPLE\n'
                   'aws_secret_access_key = wJalrXUtnFEMI/EXAMPLEKEY\n')


def _canary_path_ok(p):
    """Absolute POSIX / drive-letter / UNC path, no traversal. Mirrors the
    server-side check so a path the server stored is one we will act on."""
    if not p or len(p) > 512 or '\x00' in p:
        return False
    if not (p.startswith('/') or p.startswith('\\\\')
            or re.match(r'^[A-Za-z]:[\\/]', p)):
        return False
    if any(seg == '..' for seg in re.split(r'[\\/]+', p)):
        return False
    # 7.5.0: the mirrored deny list above was written for Linux and Windows. It did not know the places macOS runs what it finds:
    # a decoy at /Library/LaunchDaemons/com.x.plist, with the content the server sent, is a root program at the next boot, and a
    # compromised server could plant one even on a host that asks for signed commands. These are refused here as well (a list
    # that sits beside the mirrored one, so tests/test_v702_canary_paths.py still sees the three copies equal), for both systems
    # because the function is the same text in both agents.
    low = p.lower().replace('\\', '/')
    for d in ('/library/launchdaemons/', '/library/launchagents/', '/library/startupitems/', '/library/privilegedhelpertools/',
              '/library/preferences/', '/library/scripting additions/', '/system/', '/etc/periodic/', '/etc/paths.d/', '/etc/ssh/',
              '/etc/newsyslog.d/', '/etc/cups/', '/etc/sudoers', '/etc/pam.d/', '/private/etc/', '/usr/', '/bin/', '/sbin/',
              '/windows/', '/program files/', '/program files (x86)/', '/programdata/microsoft/', '/users/default/'):
        if d in low or low.startswith(d.rstrip('/')):
            return False
    return not low.endswith(('.plist', '.pkg', '.dylib', '.kext', '.app', '.command', '.workflow', '.scpt', '.applescript'))


# Mirrors server/cgi-bin/sanitize.py — a decoy never needs to live where
# the system executes what it finds, or reads a list of things to run. The
# server refuses these at save time; the agent refuses them again so an
# older or compromised server cannot use this channel to write code.
# tests/test_v702_canary_paths.py fails if any copy drifts.
_CANARY_DENY_DIRS = (
    '/bin/', '/boot/', '/etc/apt/', '/etc/bash_completion.d/',
    '/etc/cron.d/', '/etc/cron.daily/', '/etc/cron.hourly/',
    '/etc/cron.monthly/', '/etc/cron.weekly/', '/etc/init.d/',
    '/etc/ld.so.conf.d/', '/etc/network/if-up.d/',
    '/etc/networkmanager/dispatcher.d/', '/etc/pam.d/', '/etc/polkit-1/',
    '/etc/profile.d/', '/etc/rc.d/', '/etc/sudoers.d/', '/etc/systemd/',
    '/etc/update-motd.d/', '/etc/yum.repos.d/', '/etc/zypp/repos.d/',
    '/lib/systemd/', '/sbin/', '/usr/bin/', '/usr/lib/systemd/',
    '/usr/local/bin/', '/usr/local/sbin/', '/usr/sbin/',
    '/usr/share/polkit-1/', '/var/spool/cron/',
    '/appdata/roaming/microsoft/windows/start menu/programs/startup/',
    '/start menu/programs/startup/', '/startup/', '/windows/system32/',
    '/windows/syswow64/', '/windows/tasks/',
)
_CANARY_DENY_ENDINGS = (
    '/.ssh/authorized_keys', '/.ssh/authorized_keys2', '/.ssh/config',
    '/.ssh/rc', '/.bashrc', '/.bash_profile', '/.bash_login', '/.profile',
    '/.zshrc', '/.zshenv', '/.kshrc', '/.cshrc', '/.tcshrc',
    '/etc/rc.local', '/etc/crontab', '/etc/sudoers', '/etc/environment',
    '/etc/ld.so.preload', '/etc/hosts.allow', '/etc/hosts.deny',
)
_CANARY_DENY_SUFFIXES = (
    '.bash', '.bat', '.cmd', '.com', '.cpl', '.desktop', '.dll', '.exe',
    '.hta', '.jar', '.js', '.jse', '.ksh', '.lnk', '.msi', '.mount',
    '.path', '.php', '.pl', '.ps1', '.psm1', '.py', '.pyw', '.rb', '.reg',
    '.rules', '.scr', '.service', '.sh', '.socket', '.timer', '.vbe',
    '.vbs', '.wsf', '.zsh',
)

def _canary_path_safe(p):
    """(ok, reason) — the location rule, mirrored from the server."""
    q = str(p).replace('\\', '/').lower()
    while '//' in q:
        q = q.replace('//', '/')
    for d in _CANARY_DENY_DIRS:
        if d in q:
            return False, 'a decoy cannot live in ' + d.strip('/')
    for e in _CANARY_DENY_ENDINGS:
        if q.endswith(e):
            return False, e.rsplit('/', 1)[-1] + ' names code to run'
    for suf in _CANARY_DENY_SUFFIXES:
        if q.endswith(suf):
            return False, suf + ' is an executable file type'
    return True, ''


def _plant_canaries(canary_cfg):
    """Create any not-yet-planted decoy. Never overwrites an existing file —
    a pre-existing path is baselined and left alone."""
    # SEC (v7.0.2): the FIFTH host-mutating channel, and the one that never
    # asked. execute_command, apply_host_config, check_for_update and custom
    # scripts all early-return here; planting a canary writes a root-owned file
    # with server-supplied content, which is the same kind of change, so an
    # operator who set /etc/remotepower/audit-mode was wrong about what this
    # agent could be made to do.
    if _audit_mode():
        for c in (canary_cfg or [])[:50]:
            _p = c.get('path') if isinstance(c, dict) else c
            if _p:
                _canary_failed[str(_p)[:256]] = 'audit mode (read-only)'
        return
    # 7.5.0: the same refusal the Linux agent has had since 7.4.9. A canary list is a setting that rides every heartbeat answer, so
    # there is nothing to verify, and planting writes a root-owned file with content the server chose.
    if (canary_cfg or []) and _refuse_unsigned_channel(
            'canary files', 'a canary list is a setting, not a signed command, and planting one writes a file with content the server chose'):
        for c in (canary_cfg or [])[:50]:
            _p = c.get('path') if isinstance(c, dict) else c
            if _p:
                _canary_failed[str(_p)[:256]] = 'refused (require-signed-commands)'
        return
    for c in (canary_cfg or [])[:50]:
        p = c.get('path') if isinstance(c, dict) else c
        if not p:
            continue
        _ok, _why = _canary_path_safe(str(p))
        if not _ok:
            _canary_failed[str(p)[:256]] = _why
            continue
        if not _canary_path_ok(str(p)):
            # v6.4.2: a rejected path used to vanish — the operator saw a
            # "armed" toast for a path the agent never even attempted.
            _canary_failed[str(p)[:256]] = 'path not permitted for a canary'
            continue
        p = str(p)
        if p in _canary_planted:
            continue
        try:
            if os.path.exists(p):
                st = os.stat(p)
                _canary_planted[p] = {'mtime': int(st.st_mtime), 'size': st.st_size,
                                      'plant_ts': int(time.time()), 'ours': False}
                _canary_failed.pop(p, None)
                continue
            content = (c.get('content') if isinstance(c, dict) else '') or _CANARY_DEFAULT
            # The directory is NOT created — see the Linux agent for why.
            if not os.path.isdir(os.path.dirname(p) or '/'):
                _canary_failed[p] = 'directory does not exist'
                continue
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(fd, content.encode())
            finally:
                os.close(fd)
            st = os.stat(p)
            _canary_planted[p] = {'mtime': int(st.st_mtime), 'size': st.st_size,
                                  'plant_ts': int(time.time()), 'ours': True}
            _canary_failed.pop(p, None)
        except OSError as e:
            log.debug('canary plant %s: %s', p, e)
            _canary_failed[p] = (e.strerror or str(e))[:120]


def _canary_status(canary_cfg):
    """[{path, state, detail}] for every CONFIGURED canary path — the arm report.

    v6.4.2: only trip reports (`canary_events`) ever rode the heartbeat, so the
    server had no way to answer "is this honeytoken actually in place?" for any
    host. States: armed (we created the decoy), watching (a REAL file was
    already there, so this is a change-watch on real data and NOT a
    honeytoken), failed (`detail` says why), pending (not processed yet).
    """
    out = []
    for c in (canary_cfg or [])[:50]:
        p = c.get('path') if isinstance(c, dict) else c
        if not p:
            continue
        p = str(p)
        base = _canary_planted.get(p)
        if base:
            out.append({'path': p[:256],
                        'state': 'armed' if base.get('ours') else 'watching',
                        'detail': '' if base.get('ours')
                                  else 'a real file was already at this path'})
        elif p in _canary_failed:
            out.append({'path': p[:256], 'state': 'failed',
                        'detail': str(_canary_failed[p])[:120]})
        else:
            out.append({'path': p[:256], 'state': 'pending', 'detail': ''})
    return out

def _check_canaries(canary_cfg):
    """[{path, reason, ts}] for decoys touched since plant, each reported once."""
    events = []
    wanted = {str(c.get('path') if isinstance(c, dict) else c)
              for c in (canary_cfg or [])}
    for p, base in list(_canary_planted.items()):
        if p not in wanted or p in _canary_reported:
            continue
        reason = None
        try:
            st = os.stat(p)
            if int(st.st_mtime) != base['mtime'] or st.st_size != base['size']:
                reason = 'modified'
            elif int(st.st_atime) > base['plant_ts'] + 2:
                # Only fires where last-access updates are enabled; see above.
                reason = 'read'
        except FileNotFoundError:
            reason = 'deleted'
        except OSError:
            reason = None
        if reason:
            _canary_reported.add(p)
            events.append({'path': p, 'reason': reason, 'ts': int(time.time())})
    return events


def _remove_canaries():
    """Uninstall hook: remove only decoys WE created, never a pre-existing file
    we merely baselined."""
    for p, base in list(_canary_planted.items()):
        if base.get('ours'):
            try:
                os.unlink(p)
            except OSError:
                pass
    _canary_planted.clear()
    _canary_reported.clear()


_canary_cfg = []

# ── v6.4.1: delta sysinfo (parity — this was Linux-only since v6.2.2) ─────────
#
# Heavy, slow-moving sysinfo fields are OMITTED when their content is unchanged
# since the last send the server CONFIRMED. The server merges its stored copy
# back in at ingest, so downstream consumers still see a complete sysinfo, and
# names anything it could not merge in the response's `delta_resend`.
#
# Only the three fields this agent actually produces are listed — the Linux set
# also has ssh_hostkeys/usb/autoupdate/ssh_config, which no Windows heartbeat
# carries. Listing a field the agent never sends would be harmless but is a lie
# about what this agent does.
#
# Nothing is omitted until the server advertises `delta_ok`, so a new agent
# against an old server keeps sending full payloads, and a server that STOPS
# advertising it (downgrade, restore-from-backup) gets full payloads again from
# the very next beat.
_DELTA_SYSINFO_FIELDS = ('packages', 'listening_ports', 'network')
_delta_ok = False        # server advertised the capability
_delta_hashes = {}       # field -> hash of the last value the server confirmed
_delta_pending = {}      # field -> hash sent full THIS beat, not yet confirmed


def _stable_hash(value):
    """Content hash for delta comparison. Agent-local only — the server never
    recomputes it, so the scheme is free to change."""
    blob = json.dumps(value, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


def _apply_sysinfo_delta(payload):
    """Drop unchanged heavy fields from payload['sysinfo'] and record what was
    omitted. Records this beat's full-sent hashes as PENDING — they are only
    promoted to confirmed by _commit_sysinfo_delta once the server has
    acknowledged a non-busy store, so a dropped or 202'd beat can never leave
    the server holding data we then stop sending."""
    _delta_pending.clear()
    si = payload.get('sysinfo')
    if not _delta_ok or not isinstance(si, dict):
        return payload
    omitted = {}
    for f in _DELTA_SYSINFO_FIELDS:
        if f not in si:
            continue
        try:
            h = _stable_hash(si[f])
        except Exception:
            continue
        if _delta_hashes.get(f) == h:
            del si[f]
            omitted[f] = h
        else:
            _delta_pending[f] = h
    if omitted:
        payload['sysinfo_omitted'] = omitted
    return payload


def _commit_sysinfo_delta(resp):
    """Learn the capability from every response, commit pending hashes only on a
    non-busy store, and forget anything the server asks to be re-sent."""
    global _delta_ok
    if not isinstance(resp, dict):
        return
    if resp.get('busy') is not True:
        _delta_hashes.update(_delta_pending)
    _delta_pending.clear()
    _delta_ok = bool(resp.get('delta_ok'))
    for f in (resp.get('delta_resend') or []):
        _delta_hashes.pop(f, None)


def collect_backup_status(backup_monitors):
    """v6.4.0: backup file/dir freshness (mtime + size) per configured monitor.
    Portable mirror of the Linux collector — server-side staleness/anomaly
    logic is OS-independent."""
    results = []
    for mon in (backup_monitors or []):
        p = mon.get('path', '')
        if not p:
            continue
        try:
            exists = os.path.exists(p)
            st = os.stat(p) if exists else None
            mtime = st.st_mtime if st else 0
            if st and os.path.isdir(p):
                size = 0
                try:
                    for i, name in enumerate(os.listdir(p)):
                        if i >= 5000:
                            break
                        try:
                            size += os.stat(os.path.join(p, name)).st_size
                        except OSError:
                            pass
                except OSError:
                    size = 0
            else:
                size = st.st_size if st else 0
        except Exception:
            exists, mtime, size = False, 0, 0
        results.append({'path': p, 'exists': exists, 'mtime': int(mtime),
                        'size': int(size)})
    return results


# ── registry value checks ────────────────────────────────────────────────────
#
# One registry value read against an expected one, read-only: OpenKey with KEY_READ and QueryValueEx, nothing else, so a definition cannot change the host.
# The rules a definition is held to are the server's (checks.validate_registry_check) and this agent applies them again, because it does not rely on the
# server having checked: a hand-edited store or an old definition reaches it too. tests/test_registry_check.py feeds both the same inputs.
#
#   HKLM only    the agent runs as SYSTEM, so HKCU would be SYSTEM's own hive and would say nothing about any user
#   SOFTWARE and SYSTEM only, at most 12 parts, and nothing but letters, digits, spaces, backslashes and . - _ ( ) { } in a path or a value name
#   the native 64-bit view (KEY_WOW64_64KEY), so a 32-bit Python reads the same key PowerShell does
#   an answer is an integer or a text of at most 200 characters, never raw bytes: a binary value is reported as "binary, N bytes"
#   a text value whose NAME looks like a password or a key is refused, so a check cannot put a stored secret into the Checks page; a number is not refused
# What a name that holds a secret looks like. The registry check refuses to read a text value with such a name, and the persistence inventory replaces the value that follows such a
# name in a command line; the server's persistence.py keeps the same list (a test holds the two equal).
_SECRET_NAME_PATTERN = r'(?:pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|apikey|private[_-]?key|client[_-]?secret|access[_-]?key|credential|authorization|auth[_-]?(?:token|key|secret)|bearer|shared[_-]?key|signing[_-]?key)'  # nosec B105 -- a pattern that finds secret names, not a secret
_REG_HIVES = ('HKLM',)
_REG_ROOTS = ('SOFTWARE', 'SYSTEM')
_REG_OPS = ('equals', 'not_equals', 'at_least', 'at_most', 'exists', 'missing')
_REG_OPS_WITH_EXPECT = ('equals', 'not_equals', 'at_least', 'at_most')
_REG_OPS_NUMERIC = ('at_least', 'at_most')
_REG_MAX_SEGMENTS = 12
_REG_MAX_PATH = 200
_REG_MAX_VALUE_NAME = 64
_REG_MAX_EXPECT = 100
_REG_OUT_MAX = 200
_REG_NAME_RE = re.compile(r'^[A-Za-z0-9 .\-_(){}\\]+$')
_REG_INT_RE = re.compile(r'^-?[0-9]{1,20}$')
_REG_HEX_RE = re.compile(r'^0[xX][0-9a-fA-F]{1,16}$')
_REG_INT_MIN = -(2 ** 63)
_REG_INT_MAX = 2 ** 64 - 1
_REG_SECRET_NAME = re.compile(_SECRET_NAME_PATTERN, re.I)


def _reg_parse_number(v):
    """A whole number as a person writes a DWORD, decimal or 0x hex, from an int or a text; None for anything else."""
    if isinstance(v, bool):
        return None
    if isinstance(v, int):
        n = v
    elif isinstance(v, str):
        s = v.strip()
        if _REG_INT_RE.match(s):
            n = int(s, 10)
        elif _REG_HEX_RE.match(s):
            n = int(s, 16)
        else:
            return None
    else:
        return None
    return n if _REG_INT_MIN <= n <= _REG_INT_MAX else None


def _reg_clean(c):
    """(definition, '') or (None, why) for a pushed registry check: the server's rules (checks.validate_registry_check), applied here again."""
    def _trim(v, limit):
        return ('' if v is None else str(v)).strip()[:limit + 1]
    hive = _trim(c.get('hive') or 'HKLM', 16).upper()
    if hive not in _REG_HIVES:
        return None, 'the hive must be HKLM'
    path = _trim(c.get('path'), _REG_MAX_PATH)
    if not path:
        return None, 'no registry path'
    if len(path) > _REG_MAX_PATH:
        return None, 'the registry path is too long'
    if not _REG_NAME_RE.match(path):
        return None, 'the registry path has a character that is not allowed'
    parts = path.split('\\')
    if len(parts) > _REG_MAX_SEGMENTS:
        return None, 'the registry path has more than %d parts' % _REG_MAX_SEGMENTS
    if any(not p.strip() for p in parts):
        return None, 'the registry path has an empty part'
    if any(set(p) <= {'.'} for p in parts):
        return None, 'a part of the registry path is . or ..'
    if parts[0].upper() not in _REG_ROOTS:
        return None, 'the registry path must start with SOFTWARE or SYSTEM'
    parts[0] = parts[0].upper()
    name = _trim(c.get('value'), _REG_MAX_VALUE_NAME)
    if not name:
        return None, 'no value name'
    if len(name) > _REG_MAX_VALUE_NAME:
        return None, 'the value name is too long'
    if not _REG_NAME_RE.match(name) or '\\' in name:
        return None, 'the value name has a character that is not allowed'
    op = _trim(c.get('op'), 16).lower()
    if op not in _REG_OPS:
        return None, 'unknown condition'
    clean = {'hive': hive, 'path': '\\'.join(parts), 'value': name, 'op': op}
    if op in _REG_OPS_WITH_EXPECT:
        text = _trim(c.get('expect'), _REG_MAX_EXPECT)
        if not text:
            return None, 'no expected value'
        if len(text) > _REG_MAX_EXPECT:
            return None, 'the expected value is too long'
        if any(ch < ' ' or ch == '\x7f' for ch in text):
            return None, 'the expected value has a control character'
        number = _reg_parse_number(text)
        if op in _REG_OPS_NUMERIC:
            if number is None:
                return None, '%s needs a whole number' % op
            clean['expect'] = number
        else:
            clean['expect'] = number if number is not None else text
    return clean, ''


def _reg_report_text(s):
    """Text for the report: what hides or reorders text (see _win_hidden) becomes a space, and it is cut at what a check may send."""
    return ''.join(' ' if _win_hidden(ch) else ch for ch in str(s))[:_REG_OUT_MAX]


def _reg_read(path, name, wr):
    """('ok', (data, type)) | ('missing', None) | ('error', why). Only ever opens a key for reading and queries one value."""
    access = getattr(wr, 'KEY_READ', 0x20019) | getattr(wr, 'KEY_WOW64_64KEY', 0x100)
    try:
        key = wr.OpenKey(wr.HKEY_LOCAL_MACHINE, path, 0, access)
    except FileNotFoundError:
        return 'missing', None
    except PermissionError:
        return 'error', 'access denied'
    except OSError:
        return 'error', 'the key could not be opened'
    try:
        try:
            return 'ok', wr.QueryValueEx(key, name)
        except FileNotFoundError:
            return 'missing', None
        except OSError:
            return 'error', 'the value could not be read'
    finally:
        try:
            wr.CloseKey(key)
        except OSError:
            pass


def _reg_normalize(data, typ, wr):
    """An integer for a DWORD or QWORD, a text for a string type, and 'binary, N bytes' for anything else. Never raw bytes."""
    dword, qword = getattr(wr, 'REG_DWORD', 4), getattr(wr, 'REG_QWORD', 11)
    sz, expand, multi = getattr(wr, 'REG_SZ', 1), getattr(wr, 'REG_EXPAND_SZ', 2), getattr(wr, 'REG_MULTI_SZ', 7)
    if typ in (dword, qword) and isinstance(data, int) and not isinstance(data, bool):
        return data
    if typ in (sz, expand) and isinstance(data, str):
        return _reg_report_text(data)
    if typ == multi and isinstance(data, (list, tuple)):
        return _reg_report_text(' | '.join(str(s) for s in data if isinstance(s, str)))
    return 'binary, %d bytes' % (len(data) if isinstance(data, (bytes, bytearray)) else 0)


def _reg_redact(text):
    """A text for the report without the password or the key it carries: the value after a name that looks like a secret (`--password x`, `Password=x;`) and the password of a URL.
    The persistence inventory does the same to a command line (`_persist_command`). A second line of defence, not a guarantee: a secret written without a name stays."""
    s = _PERSIST_SECRET_FLAG.sub(r'\1\2[REDACTED]', str(text))
    s = _PERSIST_SECRET_KV.sub(r'\1\2[REDACTED]', s)
    return _PERSIST_URL_CREDENTIAL.sub(r'\1[REDACTED]\2', s)


def _reg_equal(value, expect):
    """Whether a value equals the expected one: as numbers when both read as numbers (a text '0' equals 0), otherwise as text without regard to case."""
    a, b = _reg_parse_number(value), _reg_parse_number(expect)
    if a is not None and b is not None:
        return a == b
    return str(value).strip().lower() == str(expect).strip().lower()


def _reg_wants(op, expect):
    return {'equals': 'equals %s', 'not_equals': 'not %s', 'at_least': 'at least %s', 'at_most': 'at most %s'}[op] % expect


def _eval_registry_check(c, wr=None):
    """(status, output) for one pushed registry check. 'unknown' says the check could not be answered; nothing here raises."""
    clean, why = _reg_clean(c)
    if clean is None:
        return 'unknown', 'refused: ' + why
    if wr is None:
        try:
            import winreg as wr
        except Exception:
            return 'unknown', 'the registry is only on Windows'
    name, op, expect = clean['value'], clean['op'], clean.get('expect')
    state, got = _reg_read(clean['path'], name, wr)
    if state == 'error':
        return 'unknown', got
    if state == 'missing':
        shown = '%s not set' % name
        if op in ('missing', 'not_equals'):
            return 'ok', _reg_report_text(shown)
        if op == 'exists':
            return 'critical', _reg_report_text(shown)
        return 'critical', _reg_report_text('%s, expected %s' % (shown, _reg_wants(op, expect)))
    data, typ = got
    if isinstance(data, (str, list, tuple)) and _REG_SECRET_NAME.search(name):
        return 'unknown', 'refused: a text value named like a password or a key is not read'
    value = _reg_normalize(data, typ, wr)
    shown = '%s = %s' % (name, _reg_redact(value) if isinstance(value, str) else value)    # compared as it is, shown without the secret in it
    if op == 'exists':
        return 'ok', _reg_report_text(shown)
    if op == 'missing':
        return 'critical', _reg_report_text('%s (should not be set)' % shown)
    if op in _REG_OPS_NUMERIC:
        n = _reg_parse_number(value)
        good = n is not None and (n >= expect if op == 'at_least' else n <= expect)
    else:
        good = _reg_equal(value, expect)
        if op == 'not_equals':
            good = not good
    if good:
        return 'ok', _reg_report_text(shown)
    return 'critical', _reg_report_text('%s, expected %s' % (shown, _reg_wants(op, expect)))


# ── persistence inventory ────────────────────────────────────────────────────
#
# What starts by itself is where a person who has got in leaves a way back. At most every 15 minutes (a wall-clock due time kept on disk, so a restart of the agent does
# not start one) the agent lists five places and sends the list as sysinfo.persistence, on a system information check-in (every 12th, so about every 24 minutes at the
# default poll interval of 60 seconds); the server keeps the last one and logs what is new and what is gone
# (server/cgi-bin/persistence.py cleans and compares it again, it does not rely on this):
#   run        the Run and RunOnce keys of HKLM, in the 64-bit view and in the 32-bit view
#   winlogon   the Shell and Userinit values of the Winlogon key
#   services   the services whose program is in a temporary or user folder (HKLM\SYSTEM\CurrentControlSet\Services, ImagePath)
#   tasks      the scheduled tasks that are not Microsoft's (schtasks /query /xml): the folder, the name and what each runs
#   startup    the files in the startup folder of all users and of each user profile
# Paths and names only: no signature is checked and no program is opened. Everything is read and nothing is written. Each place is read on its own, and one that
# fails is sent as not read (ok false), never as empty, so the server does not take a place it could not read for a place that was cleared. The probes share a time budget
# and a place that did not get its turn is sent as not read; a list longer than its cap is sent cut; nothing here raises out of the heartbeat.
# An entry is [place, name, what it runs]. What it runs can hold a password (a Run value of an installer, a task's arguments): a value after a name that looks like a
# secret is replaced before it is sent.
_PERSIST_VERSION = 1
_PERSIST_EVERY_S = 900               # at most one inventory in 15 minutes
_PERSIST_BUDGET_S = 25               # seconds all the probes may take together
_PERSIST_TS_FILE = 'persistence_ts'
_PERSIST_CAPS = {'run': 100, 'winlogon': 4, 'services': 100, 'tasks': 200, 'startup': 100}
_PERSIST_FIELD_MAX = (120, 120, 240)
_PERSIST_RUN_BASE = 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\'
_PERSIST_WINLOGON_KEY = 'SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon'
_PERSIST_SERVICES_KEY = 'SYSTEM\\CurrentControlSet\\Services'
_PERSIST_MAX_SERVICE_KEYS = 5000     # service keys read: a machine has hundreds
_PERSIST_MAX_TASKS = 5000            # tasks parsed out of what schtasks prints
_PERSIST_PROFILES_MAX = 200          # user profiles whose startup folder is read: a terminal server has dozens
_PERSIST_STARTUP_PER_FOLDER = 50
_PERSIST_TASKS_OUT_MAX = 16 * 1024 * 1024
_PERSIST_USER_FRAGMENTS = ('\\temp\\', '\\tmp\\', '\\appdata\\', '\\users\\', '\\documents and settings\\', '\\$recycle.bin\\')
_PERSIST_USER_VARIABLES = ('%temp%', '%tmp%', '%userprofile%', '%appdata%', '%localappdata%', '%public%', '%homepath%')
_PERSIST_TASK_RX = re.compile(r'<Task[\s>].*?</Task>', re.S)
_PERSIST_SECRET_NAME = _SECRET_NAME_PATTERN
# Both patterns take time in proportion to the text. The first version led with `\b[\w.-]*` and kept `[\w.-]*` after the name, and on a run that holds the name
# many times ("pwd.pwd.pwd.") it tried every start, every name after it and every length of the rest: doubling the text cost eight times as much (2,000 characters took
# four seconds), and the text is the arguments of a scheduled task, which a standard user writes. Now a run of word characters, dots and hyphens is taken whole at the
# place it starts (`(?<![\w.-])`), and a look-ahead only asks whether the name is somewhere in it, so each run is read about twice. The run is group 1 and is kept as it
# stands, so the output is the first version's. The server's `persistence.py` keeps the same two patterns, and tests/test_v802_redaction_linear.py holds both to the
# output of the first version.
_PERSIST_SECRET_FLAG = re.compile(r'(?i)((?:^|\s)(?:--?|/)(?=[\w.-]*?' + _PERSIST_SECRET_NAME + r')[\w.-]*)(\s*[=:]\s*|\s+)("[^"]*"|\'[^\']*\'|\S+)')
_PERSIST_SECRET_KV = re.compile(r'(?i)(?<![\w.-])(?=[\w.-]*?' + _PERSIST_SECRET_NAME + r')([\w.-]+)(\s*[=:]\s*)("[^"]*"|\'[^\']*\'|\S+)')
_PERSIST_URL_CREDENTIAL = re.compile(r'(://[^/\s:@]{1,64}:)[^/\s@]{1,128}(@)')
_PERSIST_SKIP_PROFILES = ('public', 'all users', 'default user')
_PERSIST_NOT_READ = {'ok': False, 'cut': False, 'items': []}


def _persist_text(value, limit):
    """A text from the host for the list: control characters and the characters that reorder or hide text become spaces, white space is folded, and it is cut."""
    return _winevt_clean(value, limit)


def _persist_command(value):
    """What an entry runs, for the list: cleaned, cut, and without the value of anything named like a password or a key."""
    s = _persist_text(value, _PERSIST_FIELD_MAX[2] * 2)
    s = _PERSIST_SECRET_FLAG.sub(r'\1\2[REDACTED]', s)
    s = _PERSIST_SECRET_KV.sub(r'\1\2[REDACTED]', s)
    return _PERSIST_URL_CREDENTIAL.sub(r'\1[REDACTED]\2', s)[:_PERSIST_FIELD_MAX[2]]


def _persist_entry(place, name, data=''):
    return [_persist_text(place, _PERSIST_FIELD_MAX[0]), _persist_text(name, _PERSIST_FIELD_MAX[1]) or '(default)', _persist_command(data)]


def _persist_expand(text, env):
    """`%NAME%` replaced by the value the SYSTEM account has for it, when it has one."""
    return re.sub(r'%([^%\\]{1,40})%', lambda m: env.get(m.group(1).lower(), m.group(0)), text)


def _persist_user_path(text, env=None):
    """Whether a command line runs something from a temporary or user folder. Path rules only: the text as it stands (a `%TEMP%` or `%APPDATA%` in it is the user's own, whatever
    it expands to for SYSTEM) and as the system expands it, searched for a temp, tmp, AppData, Users, Documents and Settings or recycle bin folder."""
    low = str(text or '').lower().replace('/', '\\')
    if any(v in low for v in _PERSIST_USER_VARIABLES):
        return True
    low = _persist_expand(low, env or {})
    return any(f in low for f in _PERSIST_USER_FRAGMENTS)


def _persist_end_of_data(e):
    """Whether an OSError from EnumValue or EnumKey is the end of the list (ERROR_NO_MORE_ITEMS, 259) and not a read that failed."""
    return getattr(e, 'winerror', None) == 259 or getattr(e, 'errno', None) == 259


def _persist_run_items(wr, deadline):
    """Run and RunOnce of HKLM in both views: {ok, cut, items} with an entry [place, name, command] for each value."""
    items, ok, cut = [], True, False
    read, v64, v32 = getattr(wr, 'KEY_READ', 0x20019), getattr(wr, 'KEY_WOW64_64KEY', 0x100), getattr(wr, 'KEY_WOW64_32KEY', 0x200)
    for flag, suffix in ((v64, ''), (v32, ' (32-bit)')):
        for keyname in ('Run', 'RunOnce'):
            if time.time() > deadline:
                return {'ok': False, 'cut': cut, 'items': items}
            try:
                key = wr.OpenKey(wr.HKEY_LOCAL_MACHINE, _PERSIST_RUN_BASE + keyname, 0, read | flag)
            except FileNotFoundError:
                continue                                  # a key that is not there holds nothing
            except OSError:
                ok = False
                continue
            try:
                i = 0
                while True:
                    try:
                        name, data, typ = wr.EnumValue(key, i)
                    except OSError as e:
                        if not _persist_end_of_data(e):
                            ok = False                    # anything but "no more data" is a read that failed half way
                        break
                    i += 1
                    if len(items) >= _PERSIST_CAPS['run'] + 1:
                        cut = True
                        break
                    items.append(_persist_entry(keyname + suffix, name, _reg_normalize(data, typ, wr)))
            finally:
                try:
                    wr.CloseKey(key)
                except OSError:
                    pass
    return {'ok': ok, 'cut': cut, 'items': items}


def _persist_winlogon_items(wr):
    items, ok = [], True
    for name in ('Shell', 'Userinit'):
        state, got = _reg_read(_PERSIST_WINLOGON_KEY, name, wr)
        if state == 'ok':
            data, typ = got
            items.append(_persist_entry('Winlogon', name, _reg_normalize(data, typ, wr)))
        elif state == 'error':
            ok = False
    return {'ok': ok, 'cut': False, 'items': items}


def _persist_service_items(wr, deadline, env):
    """Services whose ImagePath runs a program from a temporary or user folder. A service key that cannot be read is passed over (it cannot be judged now); the place is
    not read only when its parent key cannot be opened or the time ran out, and it is cut when there are more service keys than are read."""
    access = getattr(wr, 'KEY_READ', 0x20019) | getattr(wr, 'KEY_WOW64_64KEY', 0x100)
    try:
        base = wr.OpenKey(wr.HKEY_LOCAL_MACHINE, _PERSIST_SERVICES_KEY, 0, access)
    except OSError:
        return dict(_PERSIST_NOT_READ)
    found, ok = [], True
    try:
        names, i = [], 0
        while len(names) <= _PERSIST_MAX_SERVICE_KEYS:    # one more than the cap: a list the cap cut is told from one that ended
            try:
                names.append(wr.EnumKey(base, i))
            except OSError as e:
                if not _persist_end_of_data(e):
                    ok = False                            # the list of services stopped half way: what was found is not all there is
                break
            i += 1
        truncated = len(names) > _PERSIST_MAX_SERVICE_KEYS
        names = names[:_PERSIST_MAX_SERVICE_KEYS]
        sz, expand = getattr(wr, 'REG_SZ', 1), getattr(wr, 'REG_EXPAND_SZ', 2)
        for n, svc in enumerate(names):
            if n % 50 == 0 and time.time() > deadline:
                ok = False
                break
            try:
                key = wr.OpenKey(base, svc, 0, access)
            except OSError:
                continue
            try:
                path, typ = wr.QueryValueEx(key, 'ImagePath')
            except OSError:
                continue
            finally:
                try:
                    wr.CloseKey(key)
                except OSError:
                    pass
            if typ in (sz, expand) and isinstance(path, str) and _persist_user_path(path, env):
                found.append(_persist_entry('Service', svc, path))
    finally:
        try:
            wr.CloseKey(base)
        except OSError:
            pass
    found.sort(key=lambda e: e[1].lower())
    return {'ok': ok, 'cut': truncated or len(found) > _PERSIST_CAPS['services'], 'items': found[:_PERSIST_CAPS['services'] + 1]}


def _persist_task_fields(chunk):
    """(path, [actions], enabled) of one <Task>...</Task> as schtasks prints it. The standard library's parser reads it when it can (a character XML forbids is made a
    space first, and a declaration is never parsed); a task it cannot parse is still read, field by field, so a task written to be unreadable is not left out."""
    path, actions, enabled = '', [], True
    if '<!' not in chunk and len(chunk) <= _WINEVT_PARSE_MAX:
        import xml.etree.ElementTree as ET  # nosec B405  # nosemgrep: use-defused-xml -- this branch runs only when the chunk holds no `<!`, so no entity can be defined or expanded
        try:
            root = ET.fromstring(_WINEVT_BAD_REF.sub(_winevt_valid_ref, _WINEVT_BAD_CHAR.sub(' ', chunk)))  # nosec B314 -- guarded by the `<!` test above: only the five built-in entities can occur
        except ET.ParseError:
            root = None
        if root is not None:
            def local(tag):
                return tag.rsplit('}', 1)[-1] if isinstance(tag, str) else ''
            for el in root.iter():
                t = local(el.tag)
                if t == 'URI' and not path:
                    path = el.text or ''
                elif t == 'Settings':                     # <Settings><Enabled>false</Enabled>: the task exists and starts nothing (a trigger has its own Enabled)
                    if any(local(c.tag) == 'Enabled' and (c.text or '').strip().lower() == 'false' for c in el):
                        enabled = False
                elif t == 'Exec':
                    parts = {local(c.tag): (c.text or '') for c in el}
                    actions.append(((parts.get('Command') or '') + ' ' + (parts.get('Arguments') or '')).strip())
                elif t == 'ComHandler':
                    parts = {local(c.tag): (c.text or '') for c in el}
                    actions.append('COM handler ' + (parts.get('ClassId') or ''))
            return path.strip(), [a for a in actions if a], enabled
    from xml.sax.saxutils import unescape  # nosec B406  # nosemgrep: use-defused-xml -- only the string helper: it replaces the five built-in entities and runs no parser
    m = re.search(r'<URI>([^<]{1,1000})</URI>', chunk)
    path = unescape(m.group(1)) if m else ''
    for m in re.finditer(r'<Command>([^<]{1,2000})</Command>(?:\s*<Arguments>([^<]{0,2000})</Arguments>)?', chunk):
        actions.append(unescape((m.group(1) + ' ' + (m.group(2) or '')).strip()))
    for m in re.finditer(r'<ClassId>([^<]{1,100})</ClassId>', chunk):
        actions.append('COM handler ' + unescape(m.group(1)))
    return path.strip(), actions, not re.search(r'<Settings>.*?<Enabled>\s*false\s*</Enabled>', chunk, re.S | re.I)


def _persist_parse_tasks(text, env):
    """(found, any_task, truncated): the tasks of schtasks' output that are not Microsoft's, as entries [folder, name, actions], whether the text held a task at all, and
    whether it held more than are parsed.

    A task whose folder is \\Microsoft or below it is left out unless one of its actions runs a program from a temporary or user folder (a name that looks like a
    system task is where a person hides one). A disabled task starts nothing and is left out."""
    chunks = _PERSIST_TASK_RX.findall(text) if isinstance(text, str) else []
    found = []
    for chunk in chunks[:_PERSIST_MAX_TASKS]:
        path, actions, enabled = _persist_task_fields(chunk)
        if not enabled:
            continue
        folder, _sep, name = path.rpartition('\\')
        folder = folder or '\\'
        what = ' | '.join(actions)
        if (folder.lower() + '\\').startswith('\\microsoft\\') and not any(_persist_user_path(a, env) for a in actions):
            continue
        found.append(_persist_entry(folder, name or '(unnamed)', what))
    return found, bool(chunks), len(chunks) > _PERSIST_MAX_TASKS


def _persist_run_command(args, timeout):
    """schtasks' output as text, or None when it did not run, did not finish, failed, or said more than it should."""
    try:
        r = subprocess.run(args, capture_output=True, timeout=timeout, creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except Exception:
        return None
    if r.returncode != 0 or len(r.stdout or b'') > _PERSIST_TASKS_OUT_MAX:
        return None
    return _winevt_decode(r.stdout or b'')


def _persist_task_items(run, deadline, env):
    left = deadline - time.time()
    if left < 2:
        return dict(_PERSIST_NOT_READ)
    text = run([_system_bin('schtasks'), '/query', '/xml'], min(20, left))
    if text is None:
        return dict(_PERSIST_NOT_READ)
    found, any_task, truncated = _persist_parse_tasks(text, env)
    if not any_task:
        return dict(_PERSIST_NOT_READ)                    # a Windows with no task at all is not the answer; an error message is
    found.sort(key=lambda e: (e[0].lower(), e[1].lower()))
    return {'ok': True, 'cut': truncated or len(found) > _PERSIST_CAPS['tasks'], 'items': found[:_PERSIST_CAPS['tasks'] + 1]}


# The agent lists these folders as SYSTEM, and every folder of a profile below its root belongs to the person the profile is of: they can make any of them a directory
# junction without a privilege (`mklink /J`), and a symbolic link where Developer Mode is on. A link there would be followed by the listing, so the agent would list a folder
# of the person's choosing (and open whatever path the link names, a share on another machine included, as the machine account). Each step is looked at with lstat, which
# does not follow it, before the folder is opened; a step that is a link is reported as an entry of its own (the place reads `User bob (link)`) and the folder is not opened.
# An entry of a folder that is itself a link gets ` (link)` after its name and is not measured. The macOS agent opens every step of the way to an Info.plist with O_NOFOLLOW for
# the same reason.
_PERSIST_REPARSE = getattr(stat, 'FILE_ATTRIBUTE_REPARSE_POINT', 0x400)
_PERSIST_STARTUP_READ_MAX = 5000     # entries of one startup folder that are looked at: a user can put millions in their own
_PERSIST_COMMON_STARTUP = ('Microsoft', 'Windows', 'Start Menu', 'Programs', 'StartUp')
_PERSIST_USER_STARTUP = ('AppData', 'Roaming', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'Startup')
_PERSIST_LINK_NOTE = 'not followed'


def _persist_is_link(st):
    """Whether a result of lstat is a link: a symbolic link or, on Windows, any reparse point (a junction, a mount point, a symbolic link, a placeholder)."""
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, 'st_file_attributes', 0) & _PERSIST_REPARSE)


def _persist_link_on_path(base, parts):
    """The name of the first of `parts`, walked down from `base`, that is a link, or '' when none is. Each step is looked at with lstat, so it is not followed. A step that is
    not there raises FileNotFoundError and one that cannot be read raises OSError."""
    path = base
    for part in parts:
        path = os.path.join(path, part)
        if _persist_is_link(os.lstat(path)):
            return part
    return ''


def _persist_entry_size(e):
    """Size in bytes of a file in a startup folder (a replaced file shows as a changed entry), -1 for a folder or when it cannot be read, and None for a link, which is not
    followed: where it points is the person's choice."""
    try:
        st = e.stat(follow_symlinks=False)
    except OSError:
        return -1
    if _persist_is_link(st):
        return None
    return st.st_size if stat.S_ISREG(st.st_mode) else -1


def _persist_startup_items(env, deadline):
    """The files of the startup folder of all users and of each profile under Users. A folder that does not exist holds nothing; one that cannot be read makes the place not read,
    and one with more files than are listed makes it cut. The other folders are read either way: a user who fills their own folder must not stop the rest from being compared.
    A folder with a link on its way (see above) is not opened: the link is the entry."""
    pd = env.get('programdata') or 'C:\\ProgramData'
    folders = [('All users', pd, _PERSIST_COMMON_STARTUP)]
    users_dir = os.path.join((env.get('systemdrive') or 'C:') + os.sep, 'Users')
    ok, cut = True, False
    try:
        with os.scandir(users_dir) as it:
            profiles = sorted((e.name for e in it if e.is_dir() and e.name.lower() not in _PERSIST_SKIP_PROFILES), key=lambda n: (n.lower(), n))
        cut = len(profiles) > _PERSIST_PROFILES_MAX      # the profiles past the cap are not read: the place is cut
        profiles = profiles[:_PERSIST_PROFILES_MAX]
    except FileNotFoundError:
        profiles = []
    except OSError:
        profiles, ok = [], False
    for p in profiles:
        folders.append(('User ' + p, os.path.join(users_dir, p), _PERSIST_USER_STARTUP))
    found = []
    for place, base, parts in folders:
        if time.time() > deadline:
            return {'ok': False, 'cut': cut, 'items': found}
        folder = os.path.join(base, *parts)
        entries, more = [], False
        try:
            link = _persist_link_on_path(base, parts)
            if not link:
                with os.scandir(folder) as it:
                    for e in it:
                        if len(entries) >= _PERSIST_STARTUP_READ_MAX:
                            more = True                   # the rest of a folder this long is not read, and the place is cut
                            break
                        entries.append((e.name, _persist_entry_size(e)))
                link = _persist_link_on_path(base, parts)   # once more after the listing: a step swapped for a link meanwhile is not taken for what was listed
        except FileNotFoundError:
            continue
        except OSError:
            ok = False
            continue
        if link:
            found.append(_persist_entry(place + ' (link)', link, _PERSIST_LINK_NOTE))     # `User bob (link)`, `Startup`, `not followed`
            continue
        cut = cut or more
        entries.sort(key=lambda t: t[0].lower())
        n = 0
        for fname, size in entries:
            if fname.lower() == 'desktop.ini':
                continue
            n += 1
            if n > _PERSIST_STARTUP_PER_FOLDER:
                cut = True                                # a folder this long is listed as far as the limit and the place is cut; the next folder is read
                break
            if size is None:
                found.append(_persist_entry(place, fname + ' (link)', _PERSIST_LINK_NOTE))
            else:
                found.append(_persist_entry(place, fname + ('\\' if size < 0 else ''), ('%d bytes' % size) if size >= 0 else ''))
    return {'ok': ok, 'cut': cut or len(found) > _PERSIST_CAPS['startup'], 'items': found[:_PERSIST_CAPS['startup'] + 1]}


def collect_persistence(wr=None, run=None, env=None, budget=None):
    """The inventory of the five places as one snapshot (see the block comment above). `wr`, `run` and `env` are what the probes read through, so that a test hands in
    a registry, a schtasks and a set of folders of its own; on a host they are the real ones. Never raises: a probe that fails is a place that was not read."""
    deadline = time.time() + (_PERSIST_BUDGET_S if budget is None else budget)
    env = env if env is not None else {k.lower(): v for k, v in os.environ.items()}
    run = run or _persist_run_command
    if wr is None:
        try:
            import winreg as wr
        except Exception:
            wr = None
    probes = (
        ('run', lambda: _persist_run_items(wr, deadline)),
        ('winlogon', lambda: _persist_winlogon_items(wr)),
        ('services', lambda: _persist_service_items(wr, deadline, env)),
        ('tasks', lambda: _persist_task_items(run, deadline, env)),
        ('startup', lambda: _persist_startup_items(env, deadline)),
    )
    snap = {'v': _PERSIST_VERSION}
    for cat, probe in probes:
        try:
            part = probe() if (wr is not None or cat in ('tasks', 'startup')) else None
        except Exception:
            part = None
        snap[cat] = part if isinstance(part, dict) else dict(_PERSIST_NOT_READ)
    return snap


def _persist_load_ts():
    try:
        with open(os.path.join(_data_dir(), _PERSIST_TS_FILE), 'r', encoding='utf-8') as f:
            return float((f.read() or '').strip())
    except Exception:
        return 0.0


def _persist_save_ts(ts):
    try:
        with open(os.path.join(_data_dir(), _PERSIST_TS_FILE), 'w', encoding='utf-8') as f:
            f.write(str(ts))
    except OSError:
        pass


def collect_persistence_if_due():
    """The snapshot, when 15 minutes have gone since the last one (the time is kept on disk), else None. The time is written once the snapshot is made, so a snapshot
    that fails halfway is made again at the next check-in and one that works is not."""
    if time.time() - _persist_load_ts() < _PERSIST_EVERY_S:
        return None
    snap = collect_persistence()
    _persist_save_ts(time.time())
    return snap


def _eval_one_agent_check_win(c):
    ctype = c.get('type')
    param = str(c.get('param', ''))
    if ctype == 'registry':
        return _eval_registry_check(c)
    if ctype in ('file_present', 'file_absent'):
        try:
            exists = os.path.exists(param)
        except Exception:
            return 'unknown', 'stat failed'
        if ctype == 'file_present':
            return ('ok', 'present') if exists else ('critical', 'missing')
        return ('critical', 'present (should be absent)') if exists else ('ok', 'absent')
    if ctype == 'job_fresh':
        try:
            max_age = int(c.get('max_age_hours', 24)) * 3600
        except (TypeError, ValueError):
            max_age = 24 * 3600
        try:
            age = time.time() - os.stat(param).st_mtime
        except FileNotFoundError:
            return 'critical', 'file missing'
        except Exception:
            return 'unknown', 'stat failed'
        hrs = age / 3600.0
        return ('ok', f'updated {hrs:.1f}h ago') if age <= max_age \
            else ('critical', f'stale: {hrs:.1f}h old (max {max_age // 3600}h)')
    if ctype == 'windows_service':
        # Read-only Get-Service; the name is a single-quoted PS literal (no shell,
        # nothing to inject). Running → ok, Start/StopPending → warning, else crit.
        if not param.strip():
            return 'unknown', 'no service'
        ps = (f"$ErrorActionPreference='SilentlyContinue';"
              f"$s=Get-Service -Name {_ps_single_quote(param)};"
              f"if($s){{$s.Status.ToString()}}else{{'NotFound'}}")
        try:
            r = subprocess.run([_powershell_bin(), '-NoProfile', '-NonInteractive', '-Command', ps],
                               capture_output=True, text=True, timeout=20,
                               creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
            state = (r.stdout or '').strip().lower()
        except Exception:
            return 'unknown', 'query failed'
        if state == 'running':
            return 'ok', 'running'
        if state in ('startpending', 'continuepending'):
            return 'warning', state
        if state == 'notfound' or not state:
            return 'critical', 'not found'
        return 'critical', state
    if ctype == 'log_errors':
        # Match an operator regex against the recent Event Log. The regex is
        # applied in PYTHON (re) over JSON events, never interpolated into
        # PowerShell — so there is nothing to inject through the pattern.
        if not param:
            return 'unknown', 'no pattern'
        try:
            window = int(c.get('window_min', 15))
            warn = int(c.get('warn', 1))
            crit = int(c.get('crit', 10))
        except (TypeError, ValueError):
            window, warn, crit = 15, 1, 10
        ps = ("$ErrorActionPreference='SilentlyContinue';"
              f"Get-WinEvent -FilterHashtable @{{LogName='System','Application';"
              f" StartTime=(Get-Date).AddMinutes(-{window})}} -MaxEvents 5000 | "
              "ForEach-Object { ($_.Message -replace '\\s+',' ') }")
        try:
            r = subprocess.run([_powershell_bin(), '-NoProfile', '-NonInteractive', '-Command', ps],
                               capture_output=True, text=True, timeout=30,
                               creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        except Exception:
            return 'unknown', 'query failed'
        # 7.4.9: Python's `re` has no timeout, and Windows has no SIGALRM to interrupt it with (the Linux and macOS agents use one). A
        # pattern that repeats a group that itself repeats ((a+)+) can take longer than the age of the host on a short line and
        # stops the agent's one poll loop. That shape is refused, and no line is matched past 4,000 characters.
        if _NESTED_REPETITION.search(param):
            return 'unknown', 'pattern refused: a repeated group inside a repeated group can run for ever'
        try:
            rx = re.compile(param)
        except re.error:
            return 'unknown', 'bad pattern'
        n = sum(1 for ln in (r.stdout or '').splitlines() if ln.strip() and rx.search(ln[:4000]))
        status = 'critical' if n >= crit else 'warning' if n >= warn else 'ok'
        return status, f'{n} match(es) in {window}min'
    # systemd_unit and anything else is not applicable on Windows.
    return 'unknown', 'not applicable on Windows'


def eval_agent_checks(checks):
    """Evaluate every server-pushed agent-side check → {id: {status, output}}."""
    out = {}
    for c in checks or []:
        if not isinstance(c, dict) or not c.get('id'):
            continue
        try:
            status, output = _eval_one_agent_check_win(c)
        except Exception:
            status, output = 'unknown', 'error'
        out[c['id']] = {'status': status, 'output': str(output)[:200]}
    return out


# ── v6.2.0: Windows security posture → the Checks catalog ─────────────────────
#
# The RMM check-library staples that have no Linux equivalent, gathered into one
# sysinfo sub-dict so the server's Checks engine can render them as first-class
# check rows (BitLocker, Windows Firewall per profile, Defender real-time +
# signature age, the Windows Update service). One PowerShell call; the whole
# projection is parse- and shape-validated against the real pwsh in tests.
_WIN_POSTURE_PS = (
    "$ErrorActionPreference='SilentlyContinue';"
    "$fw=@(Get-NetFirewallProfile | ForEach-Object { @{name=$_.Name; enabled=[bool]$_.Enabled} });"
    "$bl=@(Get-BitLockerVolume | Where-Object { $_.VolumeType -eq 'OperatingSystem' } | "
    "  ForEach-Object { @{mount=$_.MountPoint; status=$_.ProtectionStatus.ToString()} });"
    "$def=Get-MpComputerStatus;"
    "$wu=Get-Service -Name wuauserv;"
    # v6.3.0 posture gaps: tamper protection (AV that can be silently killed),
    # Secure Boot, UAC, and a pending-reboot signal (a host stuck pending-reboot
    # has not finished patching). Each is guarded so a BIOS/older host still emits.
    "$sb=$null; try { $sb=[bool](Confirm-SecureBootUEFI) } catch { $sb=$null };"
    "$uac=(Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA).EnableLUA;"
    "$pr=[bool]((Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Component Based Servicing\\RebootPending') "
    "  -or (Test-Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\WindowsUpdate\\Auto Update\\RebootRequired'));"
    "[pscustomobject]@{"
    "  firewall=$fw; bitlocker=$bl;"
    "  defender_realtime=[bool]$def.RealTimeProtectionEnabled;"
    "  defender_sig_age_days=[int]$def.AntivirusSignatureAge;"
    "  tamper_protection=[bool]$def.IsTamperProtected;"
    "  secure_boot=$sb;"
    "  uac_enabled=($uac -eq 1);"
    "  pending_reboot=$pr;"
    "  wu_service=$wu.Status.ToString();"
    # wuauserv is a trigger-start service: stopped while idle is normal, and
    # only a disabled one stops patching, so the start type is what matters.
    "  wu_start=([string]$wu.StartType)"
    "} | ConvertTo-Json -Compress -Depth 4"
)


def get_win_posture():
    """Windows security-posture signals for the Checks catalog, or {}. Off-Win {}."""
    if not sys.platform.startswith('win'):
        return {}
    try:
        r = subprocess.run([_powershell_bin(), '-NoProfile', '-NonInteractive', '-Command', _WIN_POSTURE_PS],
                           capture_output=True, text=True, timeout=45,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except Exception:
        return {}
    if r.returncode != 0:
        return {}
    return _parse_win_posture(r.stdout)


def _parse_win_posture(stdout):
    """The posture JSON → a compact, sanitized sysinfo sub-dict. Pure/testable."""
    try:
        o = json.loads((stdout or '').strip() or '{}')
    except Exception:
        return {}
    if not isinstance(o, dict):
        return {}
    out = {}
    fw = o.get('firewall')
    if isinstance(fw, dict):        # single profile → object, not array
        fw = [fw]
    if isinstance(fw, list):
        out['firewall'] = [{'name': str(p.get('name') or '')[:32], 'enabled': bool(p.get('enabled'))}
                           for p in fw if isinstance(p, dict)][:8]
    bl = o.get('bitlocker')
    if isinstance(bl, dict):
        bl = [bl]
    if isinstance(bl, list):
        out['bitlocker'] = [{'mount': str(v.get('mount') or '')[:8], 'status': str(v.get('status') or '')[:24]}
                            for v in bl if isinstance(v, dict)][:8]
    if 'defender_realtime' in o:
        out['defender_realtime'] = bool(o.get('defender_realtime'))
    age = o.get('defender_sig_age_days')
    if isinstance(age, (int, float)) and 0 <= age < 100000:
        out['defender_sig_age_days'] = int(age)
    # v6.3.0 posture gaps — each is a tri-state (true/false/absent); only a real
    # bool survives, so a host that couldn't determine one (BIOS, no admin) omits it.
    for k in ('tamper_protection', 'secure_boot', 'uac_enabled', 'pending_reboot'):
        if isinstance(o.get(k), bool):
            out[k] = o[k]
    if o.get('wu_service'):
        out['wu_service'] = str(o.get('wu_service'))[:24]
    if o.get('wu_start'):
        out['wu_start'] = str(o.get('wu_start'))[:24]
    return out


# ── v6.2.0: config drift — watched-file hashing (parity, OS-agnostic) ─────────
MAX_DRIFT_FILES = 200


# v7.4.1 (#39): a watch-list entry may be a folder (a trailing "/": every regular file directly in
# it) or a pattern ("*", "?" and "[..]" in any segment, case-sensitive except on Windows). The first
# report for an entry is its baseline, so a file that appears in it later is drift. The same code is
# in the Linux, Windows and macOS agents (tests/test_v741_drift_globs.py holds them identical).
MAX_GLOB_LISTINGS = 200       # directory listings one report may make
MAX_GLOB_CANDIDATES = 4000    # paths one pattern may carry from segment to segment


def _glob_files(pattern, real, budget):
    """The regular files a '/'-separated pattern matches, and whether the search was cut short.
    A segment with a wildcard matches directory entries (dotfiles too); the others are literal.
    `real` maps a path to where it can be read (the containerized agent's host root)."""
    segs = [s for s in pattern.split('/') if s]
    if '..' in segs:
        return [], False
    paths, truncated = [''], False                   # '' is the root
    for seg in segs:
        nxt = []
        if not any(c in seg for c in '*?['):
            nxt = [base + '/' + seg for base in paths]
        else:
            for base in paths:
                if budget['listings'] >= MAX_GLOB_LISTINGS:
                    truncated = True
                    break
                budget['listings'] += 1
                try:
                    names = sorted(os.listdir(real(base or '/')))
                except OSError:
                    continue
                nxt.extend(base + '/' + n for n in names if fnmatch.fnmatch(n, seg))
        if len(nxt) > MAX_GLOB_CANDIDATES:
            nxt, truncated = nxt[:MAX_GLOB_CANDIDATES], True
        paths = nxt
        if not paths:
            break
    return [p for p in paths if os.path.isfile(real(p))], truncated


def expand_watch_entries(entries, limit=200, real=lambda p: p):
    """Turn a watch list into the files to hash: ([(path, via)], {entry: {'count', 'truncated'}}).
    A plain path is itself (via ''). A folder or pattern becomes the regular files it matches
    (via the entry), at most `limit` files in all. `truncated` says an entry matched more than
    was looked at, so the server does not read a missing file into that."""
    files, seen, info = [], set(), {}
    budget = {'listings': 0}
    for entry in entries or []:
        if len(files) >= limit:
            break
        if not isinstance(entry, str) or not entry.startswith('/'):
            continue
        pattern = entry + '*' if (entry.endswith('/') and len(entry) > 1) else entry
        if not any(c in pattern for c in '*?['):
            if entry not in seen:
                seen.add(entry)
                files.append((entry, ''))
            continue
        matched, truncated = _glob_files(pattern, real, budget)
        for m in matched:
            if m in seen:
                continue
            if len(files) >= limit:
                truncated = True
                break
            seen.add(m)
            files.append((m, entry))
        info[entry] = {'count': len(matched), 'truncated': bool(truncated)}
    return files, info


def _open_regular(path):
    """Open `path` for binary reading, or return None when what is there is not a regular file.

    A name another user can write may be a FIFO (or be swapped for one between a stat() and the
    open() that follows it), and a plain open() of a FIFO waits for a writer that never comes: the
    agent stops, and a web root or a home directory is all it takes to stop it. Opening without
    blocking and asking the descriptor what it really is closes both the planted FIFO and the
    race. A missing or unreadable file raises OSError, as open() does; a directory, FIFO, socket
    or device comes back as None."""
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0)
                 | getattr(os, 'O_BINARY', 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            return None
        return os.fdopen(fd, 'rb')
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def compute_drift_report(paths, patterns_out=None):
    """sha256 each watched file → {path: {hash, size, mtime, exists}}. Identical
    contract to the Linux agent; pure file I/O, so it is OS-agnostic. A folder or
    pattern entry produces one record per matching file, each with `via` (the entry);
    `patterns_out`, when given, is filled with {entry: {count, truncated}}."""
    out = {}
    files, found = expand_watch_entries(paths, MAX_DRIFT_FILES)
    if patterns_out is not None:
        patterns_out.update(found)
    for p, _via in files:
        try:
            st = os.stat(p)
        except FileNotFoundError:
            out[p] = {'hash': None, 'size': None, 'mtime': None, 'exists': False}
            continue
        except OSError:
            out[p] = {'hash': None, 'size': None, 'mtime': None, 'exists': False}
            continue
        try:
            h = hashlib.sha256()
            f = _open_regular(p)
            if f is None:
                out[p] = {'hash': None, 'size': st.st_size, 'mtime': int(st.st_mtime),
                          'exists': True, 'note': 'not_regular_file'}
                continue
            with f:
                for chunk in iter(lambda: f.read(65536), b''):
                    h.update(chunk)
            out[p] = {'hash': 'sha256:' + h.hexdigest(),
                      'size': st.st_size, 'mtime': int(st.st_mtime), 'exists': True}
        except OSError:
            out[p] = {'hash': None, 'size': st.st_size,
                      'mtime': int(st.st_mtime), 'exists': False}
    for p, via in files:
        if via and p in out:
            out[p]['via'] = via
    return out


# ── v6.2.0: containers via the docker CLI (parity) ────────────────────────────
def get_containers():
    """`docker ps` listing (Docker Desktop / Windows containers): a list of the raw `{{json .}}` rows,
    which the server's containers.normalize_listing reads (8.0.2: it used to read lowercase keys only and
    dropped every row). `[]` is an answer: docker ran and no container is up, so the server clears the
    old list. `None` is no answer: docker is not installed, or it did not run (the daemon is stopped),
    and the heartbeat then sends no list, so the last one stays until it goes stale.
    Feature-invisible when docker isn't present."""
    docker = _winshell_which('docker')
    if not docker:
        return None
    try:
        r = subprocess.run([docker, 'ps', '--no-trunc', '--format', '{{json .}}'],
                           capture_output=True, text=True, timeout=15,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    except Exception:
        return None
    if r.returncode != 0:
        return None
    out = []
    for line in r.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except Exception:
            continue
        if len(out) >= 100:
            break
    return out


# ── v6.4.2: per-container actions (parity with the Linux/podman agent) ────────
# The Windows agent has REPORTED containers since v6.2.0, so the Containers page
# has been drawing Start/Stop/Restart/Logs buttons for Windows hosts the whole
# time — and every one of them came back "unsupported command". A queued action
# that can never run is the success-toast-then-silence class; the fix is to
# actually run it, since `docker` on Windows takes the same argv.
CONTAINER_ALLOWED_ACTIONS = {'start', 'stop', 'restart', 'pause', 'unpause', 'logs'}
CONTAINER_ACTION_TIMEOUT_S = 60
CONTAINER_OUT_CAP          = 32 * 1024
CONTAINER_LOG_TAIL_DEFAULT = 50
CONTAINER_LOG_TAIL_MAX     = 2000
# Same charset as the server's guard and the Linux agent's — an id that reaches
# argv, never a shell.
_CONTAINER_ID_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$')
_CONTAINER_TRUNC_NOTE = '… older lines dropped — the agent caps one command at 32 KB …'


def _cap_container_output_win(action, raw):
    """Parity with the Linux agent's _cap_container_output: `logs` is a TAIL
    request, so an over-cap capture keeps the NEWEST bytes, not the oldest."""
    raw = (raw or '').strip()
    if len(raw) <= CONTAINER_OUT_CAP:
        return raw
    if action != 'logs':
        return raw[:CONTAINER_OUT_CAP]
    tail = raw[-CONTAINER_OUT_CAP:]
    if '\n' in tail:
        tail = tail.split('\n', 1)[1]
    return _CONTAINER_TRUNC_NOTE + '\n' + tail


def _run_container_action_win(cmd):
    """container:<runtime>:<action>:<id>[:<tail>] — argv-only, no shell.

    `update` is NOT implemented here: the Linux agent's version
    inspects the container and recreates it with the same config, and a
    half-working recreate on Windows would be worse than an honest refusal.
    """
    parts = cmd.split(':', 4)
    if len(parts) not in (4, 5):
        return {'cmd': cmd, 'output': 'malformed container command', 'rc': 2}
    runtime = parts[1].strip().lower()
    action = parts[2].strip().lower()
    container_id = parts[3].strip()
    tail = CONTAINER_LOG_TAIL_DEFAULT
    if len(parts) == 5:
        raw_tail = parts[4].strip()
        if not (raw_tail.isascii() and raw_tail.isdigit()):
            return {'cmd': cmd, 'output': 'invalid tail size', 'rc': 2}
        tail = max(1, min(int(raw_tail), CONTAINER_LOG_TAIL_MAX))
    if runtime != 'docker':
        return {'cmd': cmd,
                'output': f'{runtime} is not available on Windows — only docker is',
                'rc': 2}
    if action == 'update':
        return {'cmd': cmd,
                'output': 'container update (pull + recreate) is not supported on '
                          'the Windows agent — pull and recreate it on the host, '
                          'or manage the container with a compose stack',
                'rc': 2}
    if action not in CONTAINER_ALLOWED_ACTIONS:
        return {'cmd': cmd, 'output': f'action {action!r} not allowed', 'rc': 2}
    if not _CONTAINER_ID_RE.match(container_id):
        return {'cmd': cmd, 'output': 'invalid container id', 'rc': 2}
    docker = _winshell_which('docker')
    if not docker:
        return {'cmd': cmd, 'output': 'docker not installed', 'rc': 2}
    if action == 'logs':
        argv = [docker, 'logs', f'--tail={tail}', container_id]
    else:
        argv = [docker, action, container_id]
    try:
        r = subprocess.run(argv, capture_output=True, text=True,
                           timeout=CONTAINER_ACTION_TIMEOUT_S,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        out = _cap_container_output_win(action, (r.stdout or '') + (r.stderr or ''))
        return {'cmd': cmd, 'output': out or '(no output)', 'rc': r.returncode}
    except subprocess.TimeoutExpired:
        return {'cmd': cmd, 'output': 'TIMEOUT', 'rc': 124}
    except Exception as e:
        return {'cmd': cmd, 'output': f'docker {action} failed: {e}', 'rc': 1}


def _winshell_which(name):
    """Absolute path to a PATH tool (docker) via the absolute where.exe, or None.
    Same hijack-safe resolution as _winget_bin, but returns None when absent so a
    collector can cheaply no-op rather than invoking a bare name."""
    try:
        r = subprocess.run([_system_bin('where'), name],
                           capture_output=True, text=True, timeout=10,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        # 7.4.9: this runs as SYSTEM, so the first hit on PATH is not enough: a user-writable folder early on the machine PATH would
        # put its own docker.exe here. Only a program under Program Files or the Windows folder is used.
        _roots = [os.path.normcase(os.path.normpath(os.environ.get(k, ''))) for k in
                  ('ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'SystemRoot') if os.environ.get(k)]
        for line in (r.stdout or '').splitlines():
            cand = line.strip()
            if cand and os.path.exists(cand):
                _norm = os.path.normcase(os.path.normpath(os.path.realpath(cand)))
                if any(_norm == root or _norm.startswith(root + os.sep) for root in _roots):
                    return cand
    except Exception:
        pass
    return None


def build_heartbeat(creds, poll_count, pending_output=None):
    """Assemble the heartbeat payload. Pure (no network) — unit-testable."""
    payload = {
        'device_id':    creds.get('device_id', ''),
        'token':        creds.get('token', ''),
        'ip':           get_local_ip(),
        'os':           get_os_info(),
        'version':      VERSION,
        'agent_sha256': self_sha256(),
        'agent_release_pins': _release_pins_win(),
    }
    # sysinfo on a slower cadence (every ~12 polls), like the Linux agent.
    global _force_sysinfo
    if poll_count <= 1 or poll_count % 12 == 0 or _force_sysinfo:
        _force_sysinfo = False   # v6.4.0: one-shot force_package_scan consumed
        payload['sysinfo'] = collect_sysinfo()
        # v6.2.0: top processes + proc_names (the latter unblocks the server-side
        # `process` custom-check type, which read sysinfo.proc_names — empty on
        # Windows until now, so every process check reported 'unknown').
        try:
            top, names = get_top_processes()
            if top:
                payload['sysinfo']['top_processes'] = top
            if names:
                payload['sysinfo']['proc_names'] = names
        except Exception:
            pass
        journal = get_event_log_journal()      # Event Log tail → Logs page
        if journal:
            payload['journal'] = journal
        accounts = get_local_accounts()        # local users → account audit card
        if accounts:
            payload['accounts'] = accounts
        # What starts by itself on this host (Run keys, the Winlogon shell, services that run from a user folder, scheduled tasks, startup folders): a snapshot at most
        # every 15 minutes, on its own due time, so most of these check-ins carry none.
        try:
            _pers = collect_persistence_if_due()
            if _pers:
                payload['sysinfo']['persistence'] = _pers
        except Exception:
            pass
        # v6.2.0: SMART + hardware inventory (parity) — feed the existing
        # _ingest_hardware pipeline (failure prediction, wear trend, asset page).
        try:
            smart = get_smart_status()
            if smart:
                payload['smart'] = smart
        except Exception:
            pass
        try:
            hw = get_hardware_inventory()
            if hw:
                payload['hardware'] = hw
        except Exception:
            pass
        # v6.2.0: containers (Docker Desktop / Windows containers), if present.
        try:
            containers = get_containers()
            if containers is not None:   # an empty list is sent: the last container stopped, and the server clears the old list
                payload['containers'] = containers
        except Exception:
            pass
        gpus = get_gpu_status()                 # NVIDIA GPU telemetry → fleet GPU page
        if gpus:
            payload['gpus'] = gpus
        # v6.2.0: Defender AV posture. TOP-LEVEL 'av' (not sysinfo) — the server
        # ingests it via _ingest_av, which is not part of the safe_si sysinfo
        # whitelist. Rides the slow sysinfo cadence: the WMI/COM call is not free.
        av = get_defender_status()
        if av:
            payload['av'] = av
    # v3.14.0 #35: opt-in secrets scan on its own ~6h cadence (config from the
    # previous heartbeat response, stashed in _secrets_cfg by heartbeat_once).
    _sec_due = (time.time() - _load_secrets_scan_ts()) >= SECRETS_SCAN_INTERVAL_S
    if _secrets_cfg.get('on') and (_secrets_cfg.get('force') or _sec_due):
        _secrets_cfg['force'] = False
        try:
            payload['secret_findings'] = collect_secret_findings(_secrets_cfg.get('paths'))
            _save_secrets_scan_ts(time.time())
        except Exception:
            pass
    # v6.4.1: PII inventory, on a persisted wall-clock due-time (never a
    # poll_count modulo — that resets on every restart, so a restart-churny host
    # would never scan; the v6.1.2 image-scan bug).
    _pii_due = (time.time() - _load_pii_scan_ts()) >= PII_SCAN_INTERVAL_S
    if _pii_cfg.get('on') and (_pii_cfg.get('force') or _pii_due):
        _pii_cfg['force'] = False
        try:
            payload['pii_findings'] = collect_pii_findings(_pii_cfg.get('paths'))
            _save_pii_scan_ts(time.time())
        except Exception:
            pass
    # v6.3.1: one-shot hail-mary log sweep (operator "Diagnose from logs").
    if _log_sweep_cfg.get('force'):
        _log_sweep_cfg['force'] = False
        try:
            payload['log_sweep'] = collect_log_sweep()
        except Exception:
            pass
    # v6.2.0: watched-service states, on the same slower cadence as sysinfo.
    if _watched_services and (poll_count <= 1 or poll_count % 12 == 0):
        try:
            svcs = get_services(_watched_services)
            if svcs:
                payload['services'] = svcs
        except Exception:
            pass
    # v6.2.0: config-drift report — hash the watched files on the sysinfo cadence.
    if _watched_files and (poll_count <= 1 or poll_count % 12 == 0):
        try:
            _pats = {}
            drift = compute_drift_report(_watched_files, _pats)
            if drift or _pats:
                payload['drift'] = drift
            if _pats:
                payload['drift_patterns'] = _pats
        except Exception:
            pass
    # v6.4.0: backup-freshness reporting when the server pushed monitors.
    if _backup_monitors:
        try:
            payload['backup_status'] = collect_backup_status(_backup_monitors)
        except Exception:
            pass
    # v6.4.1: custom monitoring scripts, on their own cadence (every 5th poll,
    # like the Linux agent). Results are held until a beat carries them so a
    # failed POST doesn't lose a run.
    global _pending_script_results
    if _custom_scripts and poll_count > 1 and poll_count % CUSTOM_SCRIPT_EVERY == 0:
        try:
            _pending_script_results.update(run_custom_scripts(_custom_scripts))
        except Exception:
            pass
    if _pending_script_results:
        payload['custom_script_results'] = dict(_pending_script_results)
        _pending_script_results = {}
    # v6.4.1: canary-file access, edge-triggered. Reported on EVERY beat, not
    # the slower sysinfo cadence — a tripwire that waits ten minutes to fire is
    # not much of a tripwire.
    if _canary_cfg:
        try:
            _cev = _check_canaries(_canary_cfg)
            if _cev:
                payload['canary_events'] = _cev
        except Exception:
            pass
        # v6.4.2: the ARM report. Only trip reports rode the heartbeat, so the
        # server had no way to show whether a honeytoken was ever planted — an
        # operator could believe they had ransomware tripwire coverage that a
        # read-only filesystem or a permission error had silently prevented.
        # Written only onto a FULL sysinfo (never a partial one — a partial
        # dict is merged, but the state is cheap to recompute and belongs with
        # the rest of the posture).
        if isinstance(payload.get('sysinfo'), dict) and not payload.get('sysinfo_partial'):
            try:
                _cst = _canary_status(_canary_cfg)
                if _cst:
                    payload['sysinfo']['canary_status'] = _cst
            except Exception:
                pass
    if pending_output:
        payload['cmd_output'] = pending_output
        payload['executed_command'] = pending_output.get('cmd', '')
    # v6.4.1: last — omit unchanged heavy sysinfo fields. Must run after every
    # sysinfo mutation above, or a field added later in this function would be
    # hashed before it was complete.
    return _apply_sysinfo_delta(payload)


def enroll(server, pin=None, token=None, name=None):
    server = server.rstrip('/')
    payload = {
        'hostname': socket.gethostname(),
        'name':     name or socket.gethostname(),
        'os':       get_os_info(),
        'ip':       get_local_ip(),
        'mac':      get_mac(),
        'version':  VERSION,
    }
    if pin:
        payload['pin'] = str(pin).strip()
    if token:
        payload['enrollment_token'] = token.strip()
    resp = _post_json(f'{server}/api/enroll/register', payload)
    if not resp.get('ok'):
        raise RuntimeError(resp.get('error', 'enrollment failed'))
    save_creds({'server_url': server,
                'device_id': resp['device_id'],
                'token': resp['token'],
                'poll_interval': DEFAULT_POLL})
    return resp


def heartbeat_once(creds, poll_count, pending_output=None):
    """One heartbeat round-trip. Returns (response, new_pending_output)."""
    server = creds.get('server_url', '').rstrip('/')
    payload = build_heartbeat(creds, poll_count, pending_output)
    resp = _post_json(f'{server}/api/heartbeat', payload)
    new_pending = None
    if isinstance(resp, dict):
        _iv = resp.get('poll_interval')
        if isinstance(_iv, int) and not isinstance(_iv, bool):
            # 7.5.0: 10 to 3600 seconds, as on the Linux agent and as the `poll_interval:` command below. The value was stored as
            # sent, in the credentials file: a number in the millions put the host to sleep for as long, across restarts, and one
            # past what a C time_t holds made time.sleep() raise outside the try of the run loop, again and again.
            _iv = max(10, min(3600, _iv))
            if _iv != creds.get('poll_interval'):
                creds['poll_interval'] = _iv
                save_creds(creds)
        cmd = resp.get('command')
        # v6.3.1: signed-command gate (opt-in, fail-closed); the refusal is
        # reported as command output so the operator sees why nothing ran.
        if cmd and (_require_signed_commands_win() or _require_pq_signatures_win()):
            _ok, _detail = _command_sig_ok_win(
                cmd, resp.get('command_sig'), resp.get('command_sig_ts'),
                creds.get('device_id', ''), pq_sig=resp.get('command_sig_pq'))
            if not _ok:
                new_pending = {'cmd': cmd, 'rc': 126,
                               'output': ('refused: require-signed-commands is '
                                          f'set and verification failed ({_detail})')}
                cmd = None
        if cmd:
            new_pending = handle_command(cmd)
        # v3.14.0 #35: stash secrets-scan opt-in + paths for the next heartbeat.
        _secrets_cfg['on'] = bool(resp.get('secrets_scan_enabled'))
        _ssp = resp.get('secrets_scan_paths')
        _secrets_cfg['paths'] = _ssp if isinstance(_ssp, list) and _ssp else None
        if resp.get('force_secrets_scan'):
            _secrets_cfg['force'] = True   # one-shot "Scan now" from the server
        # v6.4.1: PII inventory scan config (mirrors the secrets-scan trio).
        _pii_cfg['on'] = bool(resp.get('pii_scan_enabled'))
        _psp = resp.get('pii_scan_paths')
        _pii_cfg['paths'] = _psp if isinstance(_psp, list) and _psp else None
        if resp.get('force_pii_scan'):
            _pii_cfg['force'] = True       # one-shot "Scan now" from the server
        # v6.3.1: one-shot hail-mary log sweep, acted on next heartbeat.
        if resp.get('force_log_sweep'):
            _log_sweep_cfg['force'] = True
        # v6.4.0: cross-platform flag parity (were silently dropped).
        global _force_sysinfo, _backup_monitors
        if resp.get('force_package_scan'):
            _force_sysinfo = True   # refresh sysinfo (Windows Update pending) next beat
            _inventory_cfg['force'] = True   # and send the installed-software list, whatever its hash says
        if resp.get('force_sysinfo'):
            _force_sysinfo = True   # v7.4.6 (#56): an alert was resolved by hand: report now
        _bm = resp.get('backup_monitors')
        if isinstance(_bm, list):
            _backup_monitors = _bm
        if resp.get('force_agent_upgrade'):
            try:
                new_pending = _self_update()   # same path as the `update` command
            except Exception as _e:
                new_pending = {'cmd': 'force_agent_upgrade',
                               'output': f'self-update failed: {_e}', 'rc': 1}
        # v6.2.0: watched services pushed by the server (parity with Linux).
        global _watched_services, _watched_files, _watched_agent_checks
        _sw = resp.get('services_watched')
        if isinstance(_sw, list):
            _watched_services = [str(s) for s in _sw if str(s).strip()][:50]
        # v6.4.1: log_watch file-path rules — tail the named files.
        # A rule on a Windows event (an `eventlog.<Channel>.<id>` unit) names the channel and
        # event id to read: the host's own rules, and the event units of the fleet-wide rules
        # that the server adds at the end of the list. A list with none stops the reading, and
        # an answer with no list leaves what was being read alone.
        global _log_watch_paths, _eventlog_watch
        _lw = resp.get('log_watch')
        if isinstance(_lw, list):
            _log_watch_paths = [str(r.get('path')) for r in _lw
                                if isinstance(r, dict) and r.get('path')][:20]
            _eventlog_watch = _winevt_watch_from_rules(_lw)
        # v6.2.0: watched files for drift (parity with the Linux agent).
        _wf = resp.get('watched_files')
        if isinstance(_wf, list):
            _watched_files = [str(f) for f in _wf if str(f).strip()][:MAX_DRIFT_FILES]
        # v6.2.0: agent-side custom checks pushed by the server.
        _ac = resp.get('agent_checks')
        if isinstance(_ac, list):
            _watched_agent_checks = [c for c in _ac if isinstance(c, dict) and c.get('id')][:100]
        # v6.4.1: custom monitoring scripts assigned to this device.
        global _custom_scripts
        _cs = resp.get('custom_scripts')
        # v6.4.3 (SECURITY): parity with the Linux agent. require-signed-commands
        # is fail-closed and gated only the `command` channel, while custom
        # scripts execute server-supplied code with the agent's privileges. An
        # attacker who could not push a command could push a script. Signing
        # these payloads needs sign-on-change caching (they ride every
        # heartbeat, and the server signs by shelling out to gpg), so until that
        # exists they are refused rather than trusted — an operator who sets
        # this flag has said they do not trust the server.
        if _cs and _require_signed_commands_win():
            global _warned_unsigned_scripts
            if not _warned_unsigned_scripts:
                log.error('REFUSED %d custom script(s): require-signed-commands '
                          'is set and script payloads are not signed.', len(_cs))
                _warned_unsigned_scripts = True
            _cs = []
        if isinstance(_cs, list):
            # 20 is a runaway backstop, NOT a policy limit — the server already
            # caps at MAX_CUSTOM_SCRIPTS_PER_DEVICE (10), so this only bites if
            # something is badly wrong. Kept above the server's number so a
            # future raise there can't make us silently drop assigned scripts.
            _custom_scripts = [c for c in _cs
                               if isinstance(c, dict) and c.get('id')][:20]
        # v6.4.1: canary/honeytoken decoys — plant any new ones on receipt.
        if 'canary_files' in resp:
            global _canary_cfg
            _canary_cfg = resp.get('canary_files') or []
            try:
                _plant_canaries(_canary_cfg)
            except Exception as _e:
                log.debug('canary plant error: %s', _e)
            # Forget the reported flag for paths no longer configured, so a
            # re-added decoy can alert again instead of staying silent forever.
            _wanted = {str(c.get('path') if isinstance(c, dict) else c)
                       for c in _canary_cfg}
            for _gone in [p for p in list(_canary_reported) if p not in _wanted]:
                _canary_reported.discard(_gone)
        # v6.4.1: delta-sysinfo bookkeeping — commit only on a confirmed store.
        _commit_sysinfo_delta(resp)
        # v6.4.1: live mode — burst 1 s samples while the operator has the Live
        # tab open. Runs LAST so it cannot delay anything above it.
        _lu = resp.get('live_until')
        if _lu:
            try:
                _burst_live_samples(creds.get('server_url', ''), creds, int(_lu))
            except (TypeError, ValueError):
                pass
    # v6.4.1: log_watch file-path tails ride their own POST on the Linux
    # cadence (every 5th poll). Best-effort: a failure never breaks the beat.
    try:
        _submit_file_logs(creds, poll_count)
    except Exception as _e:
        log.debug('file_log submit error: %s', _e)
    # the installed-software list rides its own POST, on the Linux agent's package-list cadence; best-effort the same way
    try:
        _submit_software_inventory(creds, poll_count)
    except Exception as _e:
        log.debug('software list submit error: %s', _e)
    # The Windows events the log rules ask for, at every check-in (nothing is read until the server has asked for one).
    try:
        _submit_event_logs(creds, poll_count)
    except Exception as _e:
        log.debug('event log submit error: %s', _e)
    return resp, new_pending


# ── v6.2.0: run as a real Windows service (services.msc) ──────────────────────
# Preferred over the scheduled task: the Service Control Manager restarts the
# agent on ANY exit (self-update, crash), it's visible/controllable in
# services.msc, and self-update becomes "just exit — SCM relaunches with the new
# file". Requires pywin32 (the installer pip-installs it); if it's unavailable
# the installer falls back to the scheduled task, so this is purely additive.
SVC_NAME = 'RemotePowerAgent'
SVC_DISPLAY = 'RemotePower Agent'
SVC_DESC = ('RemotePower fleet-monitoring agent: reports host telemetry and runs '
            'authorized commands. Auto-restarts and self-updates.')
_RUNNING_AS_SERVICE = False   # set True inside the SCM dispatch path


def _pywin32_available():
    try:
        import win32serviceutil  # noqa: F401
        import win32service       # noqa: F401
        import win32event         # noqa: F401
        import servicemanager     # noqa: F401
        return True
    except Exception:
        return False


def _service_installed():
    """True if the RemotePowerAgent Windows service is registered."""
    try:
        r = subprocess.run([_system_bin('sc'), 'query', SVC_NAME],
                           capture_output=True, timeout=15,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        return r.returncode == 0
    except Exception:
        return False


def _install_service():
    """Register + start the agent as a LocalSystem service with auto-start and
    SCM auto-restart on failure. Uses sc.exe (present on every Windows) for the
    registration; the service PROCESS speaks the SCM protocol via pywin32 in the
    --service-run path. Prints operator-facing progress (this is a CLI command)
    and returns rc."""
    _init_logging()
    if not _pywin32_available():
        msg = ('pywin32 is not installed - cannot run as a service '
               '(run: python -m pip install pywin32).')
        log.error(msg)
        print(msg, file=sys.stderr)
        return 1
    # Prefer the windowless interpreter so the service never flashes a console.
    exe = sys.executable or 'python.exe'
    pyw = os.path.join(os.path.dirname(exe), 'pythonw.exe')
    if os.path.exists(pyw):
        exe = pyw
    script = os.path.abspath(__file__)
    bin_path = f'"{exe}" "{script}" --service-run'
    sc = _system_bin('sc')

    def _sc(*args, timeout=30):
        return subprocess.run([sc, *args], capture_output=True, text=True,
                              timeout=timeout,
                              creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
    try:
        # Clean slate: a stale/broken registration would make `create` fail.
        _sc('stop', SVC_NAME)
        _sc('delete', SVC_NAME)
        # sc.exe wants each option as `key=` followed by its value as a SEPARATE
        # token (`binPath= <value>`). Passing "binPath= <value>" as ONE argv token
        # makes Windows subprocess quoting mangle the nested quotes in the value
        # (the path + "--service-run"), so `create` silently failed. Keep the
        # `key=` and the value as distinct list elements.
        cr = _sc('create', SVC_NAME, 'binPath=', bin_path,
                 'start=', 'auto', 'obj=', 'LocalSystem', 'DisplayName=', SVC_DISPLAY)
        if cr.returncode != 0:
            msg = f'service registration failed: {(cr.stdout or cr.stderr or "").strip()}'
            log.error(msg)
            print(msg, file=sys.stderr)
            return 1
        _sc('description', SVC_NAME, SVC_DESC, timeout=15)
        # Auto-restart on any unexpected termination: wait 5s and restart; reset
        # the failure counter after a day of health.
        _sc('failure', SVC_NAME, 'reset=', '86400',
            'actions=', 'restart/5000/restart/5000/restart/5000', timeout=15)
        st = _sc('start', SVC_NAME)
    except Exception as e:
        log.error(f'service install failed: {e}')
        print(f'service install failed: {e}', file=sys.stderr)
        return 1
    if _service_running():
        print('RemotePower service installed and RUNNING (visible in services.msc '
              'as "RemotePower Agent").')
        log.info('service installed and started')
        return 0
    # Most common first-start failure is error 1053 — pywin32's service DLLs
    # (pywintypesXX.dll / pythonservceXX.exe) aren't registered. Self-heal: run
    # pywin32_postinstall once and retry, so the operator never has to. This is
    # what makes the service the reliable DEFAULT rather than a step people give
    # up on.
    if _register_pywin32_service_dlls():
        print('Registering pywin32 service support and retrying ...')
        try:
            st = _sc('start', SVC_NAME)
        except Exception:
            pass
        if _service_running():
            print('RemotePower service installed and RUNNING (visible in services.msc '
                  'as "RemotePower Agent").')
            log.info('service installed and started after pywin32 postinstall')
            return 0
    detail = (st.stdout or st.stderr or '').strip()
    msg = ('RemotePower service was registered but did not reach RUNNING. '
           f'sc start said: {detail or "(no output)"}. Check '
           r'C:\ProgramData\RemotePower\agent.log for a traceback.')
    log.error(msg)
    print(msg, file=sys.stderr)
    return 1


def _register_pywin32_service_dlls():
    """Run pywin32_postinstall.py -install, which copies pywin32's service DLLs
    (pywintypes/pythoncom/pythonservice) where the SCM can load them — the fix for
    the classic service error 1053. Best-effort; returns True if it ran."""
    exe = sys.executable or 'python.exe'
    cands = [
        os.path.join(os.path.dirname(exe), 'Scripts', 'pywin32_postinstall.py'),
        os.path.join(sys.prefix, 'Scripts', 'pywin32_postinstall.py'),
    ]
    script = next((p for p in cands if os.path.exists(p)), None)
    try:
        if script:
            subprocess.run([exe, script, '-install', '-quiet'],
                           capture_output=True, timeout=120,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        else:
            # Fallback: invoke it as a module (works on newer pywin32).
            subprocess.run([exe, '-m', 'pywin32_postinstall', '-install', '-quiet'],
                           capture_output=True, timeout=120,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        return True
    except Exception as e:
        log.warning(f'pywin32_postinstall failed: {e}')
        return False


def _service_running():
    """True if the service is registered AND in the RUNNING state."""
    try:
        r = subprocess.run([_system_bin('sc'), 'query', SVC_NAME],
                           capture_output=True, text=True, timeout=15,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        return r.returncode == 0 and 'RUNNING' in (r.stdout or '')
    except Exception:
        return False


def _uninstall_service():
    sc = _system_bin('sc')
    for args in (['stop', SVC_NAME], ['delete', SVC_NAME]):
        try:
            subprocess.run([sc, *args], capture_output=True, timeout=30,
                           creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        except Exception:
            pass
    print('RemotePower service stopped and removed (if it was present).')
    return 0


def _service_run():
    """SCM entry point (the service's binPath runs `--service-run`). Hosts the
    service class in THIS process via the standalone servicemanager dispatch, so
    no separate pythonservice.exe is needed."""
    global _RUNNING_AS_SERVICE
    _RUNNING_AS_SERVICE = True
    import win32serviceutil
    import win32service
    import win32event
    import servicemanager

    class RemotePowerService(win32serviceutil.ServiceFramework):
        _svc_name_ = SVC_NAME
        _svc_display_name_ = SVC_DISPLAY
        _svc_description_ = SVC_DESC

        def __init__(self, args):
            super().__init__(args)
            self._stop_evt = win32event.CreateEvent(None, 0, 0, None)

        def SvcStop(self):
            # Tell the SCM we're stopping and give it a generous wait hint, so
            # services.msc / Stop-Service does NOT declare "could not stop in a
            # timely fashion" if a heartbeat happens to be in flight. The poll
            # sleep (where the agent spends ~all its time) is interruptible, so
            # stop is usually immediate; a mid-heartbeat stop waits at most one
            # HTTP timeout.
            self.ReportServiceStatus(win32service.SERVICE_STOP_PENDING,
                                     waitHint=(HTTP_TIMEOUT + 5) * 1000)
            win32event.SetEvent(self._stop_evt)

        # A machine shutdown should stop the agent cleanly too.
        SvcShutdown = SvcStop

        def SvcDoRun(self):
            self.ReportServiceStatus(win32service.SERVICE_RUNNING)

            def _should_stop():
                return win32event.WaitForSingleObject(self._stop_evt, 0) == win32event.WAIT_OBJECT_0

            def _wait(seconds):
                # Interruptible sleep: returns immediately when SvcStop signals.
                win32event.WaitForSingleObject(self._stop_evt, int(seconds * 1000))
            try:
                run(should_stop=_should_stop, wait=_wait)
            except Exception as e:   # never let the service crash without a trace
                try:
                    servicemanager.LogErrorMsg(f'RemotePower agent crashed: {e}')
                except Exception:
                    pass

    servicemanager.Initialize()
    servicemanager.PrepareToHostSingle(RemotePowerService)
    servicemanager.StartServiceCtrlDispatcher()
    return 0


def run(should_stop=None, wait=None):
    """The heartbeat loop. `should_stop()` (optional) is polled each iteration and
    `wait(seconds)` (optional) replaces time.sleep — the Windows service passes an
    event-backed wait so a service STOP interrupts the poll sleep promptly instead
    of hanging up to a full interval."""
    wait = wait or time.sleep
    _init_logging()
    log.info(f'RemotePower Windows agent v{VERSION} starting')
    poll_count = 0
    pending = None
    while True:
        if should_stop and should_stop():
            log.info('stop requested - exiting run loop')
            return 0
        creds = load_creds()
        if not creds.get('device_id'):
            log.error('not enrolled - run with --enroll first')
            return 1
        poll_count += 1
        _resp = None
        try:
            _resp, pending = heartbeat_once(creds, poll_count, pending)
        except Exception as e:
            log.warning(f'heartbeat error: {e}')
        try:
            delay = max(10, min(3600, int(load_creds().get('poll_interval', DEFAULT_POLL))))
        except (TypeError, ValueError, OverflowError):      # 7.5.0: a stored value that is not a number is no interval
            delay = DEFAULT_POLL
        # v6.4.1: honour the 202-busy retry_after hint — lock contention is
        # momentary, so a short retry beats waiting out a full poll interval.
        # Floor of 5 s so a tiny hint can never turn the loop into a hammer.
        if isinstance(_resp, dict) and _resp.get('busy') is True:
            try:
                delay = max(5, min(delay, int(_resp.get('retry_after') or delay)))
            except (TypeError, ValueError):
                pass
        wait(delay)



def _not_enrolled_message():
    prog = os.path.basename(sys.argv[0]) or 'remotepower-agent-win.py'
    return ('This host is not enrolled yet. Enroll it first:\n'
            f'  {prog} --enroll --server https://your-server --pin 123456')


def _clean_server_url(server):
    """The server address as the agent will use it. Only HTTPS is spoken: a bare host name, or an http:// address,
    becomes https:// with a notice, as on Linux. (_post_json still refuses anything that is not https://, because the
    host token and every command the server sends would cross the network unencrypted.)"""
    s = (server or '').strip().rstrip('/')
    if not s.lower().startswith('https://'):
        bare = re.sub(r'^[A-Za-z][A-Za-z0-9+.-]*://', '', s)
        print(f'Only HTTPS is supported. Using https://{bare}', file=sys.stderr)
        s = 'https://' + bare
    return s


def main(argv=None):
    ap = argparse.ArgumentParser(
        description='RemotePower minimal Windows agent',
        epilog='First run:  remotepower-agent-win.py --enroll --server https://rp.example.com --pin 123456\n'
               'Then:       remotepower-agent-win.py --install-service   (elevated prompt), or --run in a console',
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--enroll', action='store_true',
                    help='enroll this host with the server (needs --server and --pin or --token)')
    ap.add_argument('--server', help='RemotePower server address, for example https://rp.example.com (HTTPS only)')
    ap.add_argument('--pin', help='6-digit enrollment PIN, from Enroll host in the dashboard')
    ap.add_argument('--token', help='enrollment token, from Enroll host in the dashboard (a 6-digit PIN goes in --pin)')
    ap.add_argument('--name', help='display name for this host (default: its host name)')
    ap.add_argument('--run', action='store_true', help='run in this console: send heartbeats until stopped')
    ap.add_argument('--once', action='store_true', help="send one heartbeat, print the server's answer and exit")
    ap.add_argument('--version', action='store_true', help='print the agent version and exit')
    # v6.2.0: Windows-service lifecycle (services.msc).
    ap.add_argument('--service-run', action='store_true',
                    help=argparse.SUPPRESS)        # SCM entry point (internal)
    ap.add_argument('--install-service', action='store_true',
                    help='install and start the Windows service (run from an elevated prompt)')
    ap.add_argument('--uninstall-service', action='store_true', help='stop and remove the Windows service')
    a = ap.parse_args(argv)
    # 7.5.0: the PIN and the token may come from the environment, so an installer need not put them on a command line, where any
    # local account can read them in the process list for the seconds enrolment takes. An argument still wins.
    a.pin = a.pin or os.environ.get('REMOTEPOWER_ENROLL_PIN', '').strip() or None
    a.token = a.token or os.environ.get('REMOTEPOWER_ENROLL_TOKEN', '').strip() or None
    if a.version:
        print(VERSION)
        return 0
    if a.service_run:
        return _service_run() or 0
    if a.install_service:
        return _install_service()
    if a.uninstall_service:
        return _uninstall_service()
    if a.enroll:
        if not a.server or not (a.pin or a.token):
            ap.error('--enroll needs --server and --pin (or --token)')
        # A 6-digit value passed to --token is almost always a PIN — the server
        # would reject it as a bad token; catch it here with a readable hint.
        if a.token and not a.pin and re.fullmatch(r'\d{6}', a.token.strip()):
            print('That looks like a 6-digit PIN, not an enrollment token — '
                  'use --pin instead of --token.', file=sys.stderr)
            return 2
        server = _clean_server_url(a.server)
        try:
            r = enroll(server, pin=a.pin, token=a.token, name=a.name)
        except urllib.error.URLError as e:
            print(f'Could not reach {server}: {getattr(e, "reason", e)}', file=sys.stderr)
            return 1
        except Exception as e:
            print(f'Enrollment failed: {e}', file=sys.stderr)
            return 1
        print(f'Enrolled. Host ID: {r["device_id"]}')
        print(f'  Credentials saved to {_creds_path()}')
        return 0
    if a.once or a.run:
        if not load_creds().get('device_id'):
            print(_not_enrolled_message(), file=sys.stderr)
            return 1
    if a.once:
        creds = load_creds()
        resp, _ = heartbeat_once(creds, 1)
        print(json.dumps(resp, indent=2))
        return 0
    if a.run:
        return run() or 0
    ap.print_help()
    return 0


if __name__ == '__main__':
    sys.exit(main())
