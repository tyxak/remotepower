#!/usr/bin/env python3
"""
RemotePower minimal macOS agent (v3.14.0, #50).

Speaks the same enroll / heartbeat / command-queue contract as the Linux and
Windows agents, so a Mac shows up in the fleet with metrics, runs queued
commands, and participates in the opt-in secrets scan — without a separate
server-side code path. Stdlib only; `psutil` is used when present for richer
metrics and gracefully skipped otherwise.

Still Linux-only, and honestly so (v6.4.1 audit — the heartbeat-response keys
this agent does NOT read): OpenSCAP (`force_scap_scan` /
`scap_profile`);
`host_scan` (lynis); `refresh_lists_before_scan` (the package lists of apt, dnf, zypper and apk: the server sends it to Linux agents alone);
`image_scan_*` / `force_image_scan` (trivy);
`mailbox_paths` (mail spools);
`host_config_desired` (users/sudoers/motd apply); `push_enabled` (push relay);
`sshgw_enabled` (SSH gateway tunnel); `threat_sensor` (log sensor, Linux logs);
`mdns_enabled`; `force_iac_collect`;
`guard_actions` (Integrity Guard check types are Linux-only);
`harvest_dns_creds` / `force_acme_rescan` (acme.sh);
`host_monitors` / `host_monitor_interval` (checks probed from this host: the Linux agent only);
`container_log_lines` (the log lines of an unhealthy container: only the Linux agent reads a container's health check and log);
`traffic_every` (how often to sample connections for the Traffic view: only the Linux agent has `ss` and the kernel's byte counters for each socket).
Everything else the server sends is honoured here — when closing one of these,
also update this list and the Windows agent's.

It also sends the installed software: the application bundles (each one's Info.plist) and, when Homebrew is installed, its formulae
and casks go to POST /api/packages as a list of applications, at the first poll, about every six hours, and when the server asks for a
package scan. A list that has not changed since the last one sent is not sent again.

Usage:
    remotepower-agent-mac --enroll --server https://rp.example --pin 123456
    remotepower-agent-mac --run        # heartbeat loop (run under launchd)
    remotepower-agent-mac --once       # one heartbeat, print the response
"""
import argparse
import fnmatch
import hashlib
import ipaddress
import json
import logging
import os
import stat
import platform
import plistlib
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import urllib.error

VERSION = '8.0.4'

# v6.4.3: the docstring's " does NOT read" list, machine-readable.
# See the Windows agent's copy for why it lives here rather than in the test.
# macOS DOES honour du_scan (since v6.4.1), which is exactly the kind of
# divergence this list has to record rather than leave to prose.
HEARTBEAT_KEYS_NOT_HONOURED = (
    'force_scap_scan', 'scap_profile',   # oscap
    'host_scan',                          # lynis
    'refresh_lists_before_scan',          # refresh the package lists before a scheduled scan: apt, dnf, zypper and apk lists are a Linux concept (the server sends it to Linux agents alone)
    'image_scan_enabled', 'force_image_scan',   # trivy
    'mailbox_paths',                      # Unix mail spools, not macOS layout
    'host_config_desired',                # users/sudoers/motd apply
    'push_enabled',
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
HTTP_TIMEOUT = 20
EXEC_TIMEOUT = 300

# ── v6.4.1: bounded logging (this agent had NONE) ─────────────────────────────
#
# The macOS agent wrote to stderr and install-macos.sh pointed launchd's
# StandardOutPath/StandardErrorPath straight at /var/log/remotepower-agent.log.
# launchd does not rotate, and unlike the Linux and Windows agents this one had
# no RotatingFileHandler — so that file grew without limit, forever, on every
# Mac in the fleet. macOS ships `newsyslog` rather than logrotate, but relying on
# it is fragile here: newsyslog renames the file while launchd still holds an fd
# to the old inode, so output would silently keep going to the rotated-away
# file. Self-rotating in-process is what the other two agents do and what works.
#
# 5 MB x 5 backups (~25 MB), matching the Linux agent exactly.
# RP_AGENT_LOG redirects both files — for a container with a read-only /var/log,
# and so importing this module (tests do) can never create a real system log.
LOG_FILE = os.environ.get('RP_AGENT_LOG') or '/var/log/remotepower-agent.log'
LOG_MAX_BYTES = 5 * 1024 * 1024
LOG_BACKUPS = 5
# launchd's own redirect goes to a SEPARATE file so it cannot fight the rotating
# handler for the same inode. It only ever receives output that escapes Python
# logging — an interpreter-level traceback at startup — so it is normally empty;
# `_trim_boot_log()` keeps it bounded anyway, because "normally empty" is how
# unbounded logs happen.
BOOT_LOG_FILE = (LOG_FILE[:-4] if LOG_FILE.endswith('.log') else LOG_FILE) + '-boot.log'
BOOT_LOG_MAX_BYTES = 1024 * 1024


from logging.handlers import RotatingFileHandler as _RFH


class _OwnerReadableRotatingHandler(_RFH):
    """RotatingFileHandler that keeps the log 0640 across rollovers.

    The stdlib handler creates every new file at the process umask — 0644 here —
    so a one-off chmod after construction is silently undone by the first
    rotation, and the log drifts back to world-readable without anyone noticing.
    Setting the mode in _open() covers the initial file AND each rollover.
    Worth doing because the log carries device ids, the server URL, and the
    output of commands the operator ran on the host.
    """

    def _open(self):
        stream = super()._open()
        try:
            os.chmod(self.baseFilename, 0o640)
        except OSError:
            pass
        return stream


def _make_logger():
    """Rotating file log when we can write /var/log (launchd runs us as root),
    plus stderr. Never fatal: a log handler must not stop the agent running."""
    lg = logging.getLogger('remotepower')
    if lg.handlers:
        return lg
    lg.setLevel(logging.INFO)
    fmt = logging.Formatter('%(asctime)s [%(levelname)s] %(message)s')
    try:
        fh = _OwnerReadableRotatingHandler(LOG_FILE, maxBytes=LOG_MAX_BYTES,
                                           backupCount=LOG_BACKUPS)
        fh.setFormatter(fmt)
        lg.addHandler(fh)
    except Exception:
        pass                      # not root, read-only /var/log, etc.
    sh = logging.StreamHandler(sys.stderr)
    sh.setFormatter(fmt)
    lg.addHandler(sh)
    return lg


def _trim_boot_log():
    """Truncate launchd's crash-output file if it has grown past the cap.

    TRUNCATE rather than rename: launchd holds an open O_APPEND fd to this file
    for the life of the process, so a rename would leave it writing to an inode
    nothing can see. ftruncate keeps that fd valid and writes resume at the new
    end. Best-effort — never fatal."""
    try:
        if os.path.getsize(BOOT_LOG_FILE) <= BOOT_LOG_MAX_BYTES:
            return False
        with open(BOOT_LOG_FILE, 'r+') as f:
            f.truncate(0)
        return True
    except OSError:
        return False


log = _make_logger()

# ─── 7.4.9: where the CPUs spent their time ──────────────────────────────────
# psutil gives the shares of the time since the previous call. macOS has user, nice, system and idle.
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
    Linux agent (v4.4.0). RP_CA_BUNDLE trusts an internal CA without weakening
    verification."""
    ctx = ssl.create_default_context()
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.check_hostname = True
    # Raise the floor, never lower it — a bare assignment would undo a host
    # pinned above 1.2.
    if ctx.minimum_version < ssl.TLSVersion.TLSv1_2:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    _ca = os.environ.get('RP_CA_BUNDLE', '').strip()
    if not _ca and os.path.exists('/etc/remotepower/ca.crt'):
        _ca = '/etc/remotepower/ca.crt'   # v4.5.0: conventional self-signed CA path
    if _ca and os.path.exists(_ca):
        try:
            ctx.load_verify_locations(cafile=_ca)
        except Exception:
            pass
    return ctx


_SSL_CTX = _make_ssl_context()
MAX_OUTPUT = 32 * 1024

# v6.3.1: signed COMMAND channel — parity with the Linux agent. Pin the server
# signing key at /etc/remotepower/release.pub and touch
# /etc/remotepower/require-signed-commands: every dispatched command must then
# carry a valid detached signature binding it to THIS device + a fresh
# timestamp. Fail-closed (needs gpg — `brew install gnupg`).
_RELEASE_PUB_MAC = '/etc/remotepower/release.pub'
_REQUIRE_SIGNED_CMDS_MAC = '/etc/remotepower/require-signed-commands'
# v7.0.2: the UPDATE leg of the same idea, which this agent never had. The
# Linux and Windows agents both refuse an unsigned self-update when a key is
# pinned; macOS verified only the sha256 the server itself advertised, which
# checks the download arrived intact and says nothing about who built it. An
# operator who pinned release.pub had two of three agents enforcing it.
_REQUIRE_SIGNED_UPDATES_MAC = '/etc/remotepower/require-signed-updates'
_CMD_SIG_MAX_AGE_S = 900


def _release_pubkey_mac():
    try:
        if os.path.exists(_RELEASE_PUB_MAC):
            with open(_RELEASE_PUB_MAC, 'r', encoding='utf-8') as f:
                return f.read().strip() or None
    except Exception:
        pass
    return None


def _require_signed_commands_mac():
    """True when this host refuses what the server has not signed. 8.0.4: require-pq-signatures does it as well."""
    try:
        return os.path.exists(_REQUIRE_SIGNED_CMDS_MAC) or _require_pq_signatures_mac()
    except Exception:
        return False


_REFUSED_UNSIGNED = set()


def _refuse_unsigned_channel(channel, why):
    """True when `require-signed-commands` is set and this config-driven channel must therefore not run (logged once). The
    Linux agent has the same function: a setting that rides the heartbeat answer has no signature to verify (7.5.0)."""
    if not (_require_signed_commands_mac() or _require_pq_signatures_mac()):     # 8.0.3: require-pq-signatures closes these channels too
        return False
    if channel not in _REFUSED_UNSIGNED:
        _REFUSED_UNSIGNED.add(channel)
        log.error('REFUSED %s: require-signed-commands is set and %s', channel, why)
    return True


def _require_signed_updates_mac():
    try:
        return os.path.exists(_REQUIRE_SIGNED_UPDATES_MAC)
    except Exception:
        return False


# 8.0.3: post-quantum signatures, as on Linux. /etc/remotepower/release-mldsa.pub (one base64 line): every update, and every
# command when require-signed-commands is set, must carry a valid ML-DSA-87 signature (with release.pub also pinned, both
# must verify). /etc/remotepower/require-pq-signatures refuses anything without one and switches both gates on. Unlike the
# GPG check it needs no gpg from Homebrew: the verifier below is standard library only.
_RELEASE_MLDSA_PUB_MAC = '/etc/remotepower/release-mldsa.pub'
_REQUIRE_PQ_MAC = '/etc/remotepower/require-pq-signatures'
PQ_CTX_RELEASE = b'remotepower/agent-release/v1'
PQ_CTX_COMMAND = b'remotepower/command/v1'


def _release_mldsa_pubkey_mac():
    """Raw ML-DSA-87 public key; None when nothing is pinned; b'' when the file holds something else (fails closed)."""
    try:
        if not os.path.exists(_RELEASE_MLDSA_PUB_MAC):
            return None
        with open(_RELEASE_MLDSA_PUB_MAC, 'r', encoding='utf-8') as f:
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


def _release_pins_mac():
    """8.0.3: which update and command keys this host pins, for the server's post-quantum readiness view: a comma list of
    gpg, mldsa (mldsa-unusable for a file that is not a key), require-signed-updates, require-signed-commands, require-pq.
    Names only; the keys themselves are not sent."""
    out = []
    try:
        if _release_pubkey_mac():
            out.append('gpg')
        pq = _release_mldsa_pubkey_mac()
        if pq is not None:
            out.append('mldsa' if pq else 'mldsa-unusable')
        if _require_signed_updates_mac():
            out.append('require-signed-updates')
        # The gate is also on for require-pq-signatures; the name reported is the file's.
        if _require_signed_commands_mac() and (not _require_pq_signatures_mac() or os.path.exists(_REQUIRE_SIGNED_CMDS_MAC)):
            out.append('require-signed-commands')
        if _require_pq_signatures_mac():
            out.append('require-pq')
    except Exception:
        pass
    return ','.join(out)


def _require_pq_signatures_mac():
    try:
        return os.path.exists(_REQUIRE_PQ_MAC)
    except Exception:
        return False


def _verify_pq_sig_mac(data_bytes, sig_b64, pub_raw, context):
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


def _verify_detached_sig_mac(data_bytes, sig_text, pubkey_armored):
    """Detached-signature verify via an ephemeral gpg keyring seeded only with
    the pinned key — the same shape as the Linux/Windows agents. (ok, detail);
    fails closed when gpg is unavailable."""
    gpg = shutil.which('gpg')
    if not gpg:
        return False, 'gpg not available'
    home = tempfile.mkdtemp(prefix='rp-cmdverify-')
    try:
        os.chmod(home, 0o700)
        env = dict(os.environ, GNUPGHOME=home)
        imp = subprocess.run([gpg, '--batch', '--import'],
                             input=(pubkey_armored or '').encode(),
                             env=env, capture_output=True, timeout=20)
        if imp.returncode != 0:
            return False, 'public key import failed'
        art = os.path.join(home, 'art')
        sig = os.path.join(home, 'art.asc')
        with open(art, 'wb') as f:
            f.write(data_bytes)
        with open(sig, 'w') as f:
            f.write(sig_text or '')
        r = subprocess.run([gpg, '--batch', '--status-fd', '1', '--verify', sig, art],
                           env=env, capture_output=True, timeout=20)
        out = r.stdout.decode('utf-8', 'replace')
        if not any(ln.startswith('[GNUPG:] VALIDSIG') for ln in out.splitlines()):
            return False, 'signature not valid'
        return True, 'valid'
    except Exception as e:
        return False, f'verify error: {e}'
    finally:
        shutil.rmtree(home, ignore_errors=True)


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
_CMD_SIG_SEEN_mac = {}      # digest -> when we accepted it


def _cmd_sig_replayed_mac(device_id, ts, cmd, now=None):
    """True if this exact signed command has already been accepted."""
    now = int(now if now is not None else time.time())
    for _k, _t in list(_CMD_SIG_SEEN_mac.items()):
        if now - _t > _CMD_SIG_MAX_AGE_S * 2:
            _CMD_SIG_SEEN_mac.pop(_k, None)
    digest = hashlib.sha256(f'{device_id}\n{ts}\n{cmd}'.encode()).hexdigest()
    if digest in _CMD_SIG_SEEN_mac:
        return True
    _CMD_SIG_SEEN_mac[digest] = now
    if len(_CMD_SIG_SEEN_mac) > 512:
        for _k, _t in sorted(_CMD_SIG_SEEN_mac.items(),
                             key=lambda kv: kv[1])[:128]:
            _CMD_SIG_SEEN_mac.pop(_k, None)
    return False


def _command_sig_ok_mac(cmd, sig_text, sig_ts, device_id, now=None, pq_sig=None):
    """(ok, detail). Canonical payload must byte-match the server's
    _sign_command_for_agent: 'rp-cmd\\nv1\\n{device_id}\\n{ts}\\n{cmd}'. 8.0.3: the ML-DSA-87 signature too when its key is pinned."""
    pubkey = _release_pubkey_mac()
    pq_pub = _release_mldsa_pubkey_mac()
    if not pubkey and pq_pub is None:
        return False, 'no release.pub pinned'
    if pq_pub is None and _require_pq_signatures_mac():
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
        _ok, _detail = _verify_detached_sig_mac(payload, str(sig_text), pubkey)
        if not _ok:
            return _ok, _detail
    if pq_pub is not None:
        _ok, _pq_detail = _verify_pq_sig_mac(payload, pq_sig, pq_pub, PQ_CTX_COMMAND)
        if not _ok:
            return _ok, _pq_detail
        _detail = f'{_detail}, {_pq_detail}' if _detail else _pq_detail
    # Accepted once. A second delivery of the same signature is a replay,
    # whether it came from the wire or a re-queue, and the freshness window
    # alone cannot tell them apart.
    if _cmd_sig_replayed_mac(device_id, ts, cmd, now):
        return False, 'signature already used (replay)'
    return True, _detail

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


def _data_dir():
    # v7.0.0: RP_DATA_DIR overrides, matching the Windows agent. Without it the
    # mac agent had NO sandbox: exec'd on a non-macOS host the first path is
    # unwritable and the second is `~/Library/Application Support/RemotePower`,
    # which it creates in the running user's real home — so a test could not
    # drive credential load/save without touching it, and one had accumulated
    # in this dev box's home directory.
    env = os.environ.get('RP_DATA_DIR')
    if env:
        try:
            os.makedirs(env, exist_ok=True)
        except Exception:
            pass
        return env
    # launchd daemons run as root; fall back to the user dir for a manual run.
    for d in ('/Library/Application Support/RemotePower',
              os.path.expanduser('~/Library/Application Support/RemotePower')):
        try:
            os.makedirs(d, exist_ok=True)
            # v5.0.0: tighten to owner-only — the dir holds credentials.json
            # (the enrolment bearer token). The file itself is 0600, but a 0700
            # dir keeps siblings from even enumerating it. Best-effort.
            try:
                os.chmod(d, 0o700)
            except OSError:
                pass
            return d
        except Exception:
            continue
    return os.path.expanduser('~')


def _creds_path():
    return os.path.join(_data_dir(), 'credentials.json')


def load_creds():
    try:
        with open(_creds_path()) as f:
            return json.load(f)
    except Exception:
        return {}


def save_creds(creds):
    p = _creds_path()
    try:
        # v4.6.0 (SECURITY): create a 0600 temp file, then atomically replace —
        # the old open+write+chmod left a brief window where the bearer token
        # was world-readable at the process umask before the chmod landed.
        d = os.path.dirname(p) or '.'
        os.makedirs(d, exist_ok=True)
        tmp = p + '.tmp'
        # O_NOFOLLOW | O_EXCL: never follow a planted symlink and never reuse a
        # pre-existing temp file — matches the Linux agent's symlink guard.
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_EXCL, 0o600)
        try:
            os.write(fd, json.dumps(creds).encode())
        finally:
            os.close(fd)
        os.replace(tmp, p)
    except Exception as e:
        log.warning('could not save credentials: %s', e)


def get_os_info():
    """e.g. 'macOS 14.5 (23F79)'. Falls back to platform.mac_ver()."""
    try:
        def _sw(k):
            return subprocess.run(['sw_vers', '-' + k], capture_output=True,
                                  text=True, timeout=5).stdout.strip()
        name = _sw('productName') or 'macOS'
        ver = _sw('productVersion')
        build = _sw('buildVersion')
        return f'{name} {ver}{f" ({build})" if build else ""}'.strip()
    except Exception:
        v = platform.mac_ver()[0]
        return f'macOS {v}'.strip()


def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(('8.8.8.8', 80))
            return s.getsockname()[0]
        finally:
            s.close()
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return ''


def get_mac():
    try:
        out = subprocess.run(['ifconfig'], capture_output=True, text=True, timeout=5).stdout
        for line in out.splitlines():
            m = re.search(r'ether ([0-9a-f:]{17})', line)
            if m and m.group(1) != '00:00:00:00:00:00':
                return m.group(1)
    except Exception:
        pass
    return ''


def self_sha256():
    try:
        with open(os.path.abspath(__file__), 'rb') as f:
            return hashlib.sha256(f.read()).hexdigest()
    except Exception:
        return ''


def _sysctl(key):
    try:
        return subprocess.run(['sysctl', '-n', key], capture_output=True,
                              text=True, timeout=5).stdout.strip()
    except Exception:
        return ''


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


def _port_scope(ip):
    """Classify a bind address into world / lan / local — matches the server's
    exposure buckets so listeners render like Linux/Windows ones. Pure.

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
    """LISTEN sockets via psutil. Returns the same shape the Linux/Windows agents
    send — [{proto, port, process, addr, scope}] — so the Exposure page and port
    audit work unchanged for macOS hosts. [] without psutil."""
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


def _audit_mode():
    """v4.10.0: observe-only (read-only) flag — an operator-owned file the server
    can't clear. When set, the agent refuses every command (parity with the Linux
    agent's /etc/remotepower/audit-mode)."""
    try:
        return (os.path.exists(os.path.join(_data_dir(), 'audit-mode'))
                or os.path.exists('/etc/remotepower/audit-mode'))
    except Exception:
        return False


def _posture_cmd(argv, timeout=5):
    """Run a short posture probe → combined stdout+stderr, or '' on any failure.
    (Several macOS security tools print their status to stderr.)"""
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
        return (r.stdout or '') + (r.stderr or '')
    except Exception:
        return ''


def _parse_mac_posture(fv, fw, gk, sip, au):
    """The five raw command outputs → a compact posture sub-dict. Pure/testable
    (no darwin needed), mirroring the Windows agent's _parse_win_posture shape."""
    out = {}
    low = (fv or '').lower()
    if 'filevault is on' in low:
        out['filevault'] = True
    elif 'filevault is off' in low:
        out['filevault'] = False
    low = (fw or '').lower()
    m = re.search(r'state\s*=\s*(\d)', low)
    if m:                                   # "(State = 1)" — 1/2 = on, 0 = off
        out['firewall'] = m.group(1) in ('1', '2')
    elif 'disabled' in low:
        out['firewall'] = False
    elif 'enabled' in low:
        out['firewall'] = True
    low = (gk or '').lower()
    if 'assessments enabled' in low:
        out['gatekeeper'] = True
    elif 'assessments disabled' in low:
        out['gatekeeper'] = False
    low = (sip or '').lower()               # "System Integrity Protection status: enabled."
    if 'status: enabled' in low or low.strip().endswith('enabled.'):
        out['sip'] = True
    elif 'status: disabled' in low or 'disabled' in low:
        out['sip'] = False
    au = (au or '').strip()
    if au in ('0', '1'):
        out['auto_security_update'] = au == '1'
    return out


def get_mac_posture():
    """macOS security-posture signals (FileVault / Application Firewall / Gatekeeper
    / SIP / automatic security updates) for the Checks catalog, or {}. Mirrors
    get_win_posture's contract: the server renders posture check rows ONLY when this
    sub-dict is present, so a Linux/Windows host never shows an empty FileVault row.
    Runs on the sysinfo cadence (not every heartbeat); each probe is bounded."""
    if sys.platform != 'darwin':
        return {}
    fv = _posture_cmd(['fdesetup', 'status'])
    fw = _posture_cmd(['/usr/libexec/ApplicationFirewall/socketfilterfw', '--getglobalstate'])
    gk = _posture_cmd(['spctl', '--status'])
    sip = _posture_cmd(['csrutil', 'status'])
    au = _posture_cmd(['defaults', 'read', '/Library/Preferences/com.apple.SoftwareUpdate',
                       'CriticalUpdateInstall'])
    try:
        return _parse_mac_posture(fv, fw, gk, sip, au)
    except Exception:
        return {}


def get_top_processes(limit=15):
    """Top processes by memory (RSS %). Returns (top_list, name_set) — the SAME
    {pid, name, cpu, mem} shape the Linux/Windows agents send (the server
    sanitizer keeps `cpu`/`mem`, and the server-side `process` custom-check reads
    sysinfo.proc_names). Needs psutil; ([], []) without it. cpu_percent(None) is
    non-blocking (primed at import)."""
    try:
        import psutil
    except Exception:
        return [], []
    procs = []
    names = set()
    for p in psutil.process_iter(['pid', 'name', 'memory_percent', 'cpu_percent']):
        try:
            pinfo = p.info
            nm = pinfo.get('name') or ''
            if nm:
                names.add(nm)
            procs.append({'pid': pinfo.get('pid'), 'name': nm,
                          'cpu': round(pinfo.get('cpu_percent') or 0, 1),
                          'mem': round(pinfo.get('memory_percent') or 0, 2)})
        except Exception:
            continue
    procs.sort(key=lambda x: x.get('mem') or 0, reverse=True)
    return procs[:limit], sorted(names)[:400]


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
    """[(account, [(browser, folder)], [folder of Firefox profiles], folder of the account)] for each account that has a folder under /Users: the browsers keep their profiles in Library/Application Support.
    Shared and Guest are not people, and a folder that is a link is not entered."""
    out = []
    try:
        names = sorted(os.listdir('/Users'))
    except OSError:
        return out
    for name in names[:200]:
        if name in ('Shared', 'Guest') or name.startswith('.') or not _ext_isdir(os.path.join('/Users', name)):
            continue
        app = os.path.join('/Users', name, 'Library', 'Application Support')
        out.append((name[:64], [('chrome', os.path.join(app, 'Google', 'Chrome')), ('edge', os.path.join(app, 'Microsoft Edge')),
                                ('brave', os.path.join(app, 'BraveSoftware', 'Brave-Browser')), ('vivaldi', os.path.join(app, 'Vivaldi')),
                                ('chromium', os.path.join(app, 'Chromium'))],
                    [os.path.join(app, 'Firefox', 'Profiles')], os.path.join('/Users', name)))
    return out
# END of the browser extensions


# ── what this Mac is, and its firmware (8.0.2) ───────────────────────────────────────────────────────────────────────
# system_profiler SPHardwareDataType -json: the machine name and model identifier, the serial number and the version of the firmware (the "boot ROM" of an Intel Mac, the system firmware of
# one with Apple silicon). A Mac has no BIOS release date, so none is sent. The server stores it with the hardware of the other hosts.

def _parse_mac_hardware(stdout):
    """{system: {manufacturer, product, serial}, bios: {vendor, version}} from the text `system_profiler SPHardwareDataType -json` prints, or {} when it is not that. Pure."""
    if not isinstance(stdout, str) or len(stdout) > 1000000:
        return {}
    try:
        data = json.loads(stdout)
    except ValueError:
        return {}
    rows = data.get('SPHardwareDataType') if isinstance(data, dict) else None
    row = rows[0] if isinstance(rows, list) and rows and isinstance(rows[0], dict) else None
    if row is None:
        return {}

    def text(key, limit=64):
        value = row.get(key)
        return value.strip()[:limit] if isinstance(value, str) else ''

    out = {}
    name, model, serial = text('machine_name'), text('machine_model'), text('serial_number')
    system = {'manufacturer': 'Apple Inc.'}
    if name or model:
        system['product'] = (name + ' (' + model + ')' if name and model else name or model)[:128]
    if serial:
        system['serial'] = serial
    out['system'] = system
    firmware = text('boot_rom_version') or text('system_firmware_version')
    if firmware:
        out['bios'] = {'vendor': 'Apple Inc.', 'version': firmware}
    return out


def get_hardware_inventory():
    """The hardware record of this Mac (see _parse_mac_hardware), or {} when system_profiler cannot say."""
    try:
        r = subprocess.run(['/usr/sbin/system_profiler', 'SPHardwareDataType', '-json'], capture_output=True, text=True, timeout=30)
    except Exception:
        return {}
    return _parse_mac_hardware(r.stdout) if r.returncode == 0 else {}


# ── the default gateway, the sessions and the USB devices (8.0.2) ────────────────────────────────────────────────────────────────────────────────────────────────────────────────
# The Linux agent has always sent three small facts that this agent did not: whether the default gateway answers, who is logged in and which USB devices are plugged in. Each is one run of
# a tool that ships with macOS. A probe that cannot run, that the host cannot answer or whose text is not the text it expects sends nothing: what is not sent is not read as "fine" and not
# as "down". The parsers are pure functions of the text a tool prints, so tests/test_v802_gaps_agent_collectors.py runs them on samples written from the tools' documented formats; they
# have not been run on a real Mac from this repository, which has none. There is no clock: macOS has no read-only answer to "is the clock synchronised" that does not ask a time server
# (`sntp` does, and `systemsetup` only says whether the setting is on, and wants root), so the Linux agent's clock fact is not sent from a Mac.
MAX_LOGGED_IN = 50              # the user names of the sessions that one report lists
MAX_USB_SENT = 32               # the USB devices one report lists
MAX_USB_NODES = 512             # the nodes of the USB tree that are looked at


def _gw_ipv4(text):
    """`text` when it is a dotted IPv4 address that a gateway can have (not 0.0.0.0, not loopback, not multicast or broadcast), or ''."""
    m = re.fullmatch(r'([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})', (text or '').strip())
    if not m:
        return ''
    octets = [int(x) for x in m.groups()]
    if any(x > 255 for x in octets) or octets[0] in (0, 127) or octets[0] >= 224:
        return ''
    return '.'.join(str(x) for x in octets)


def _mac_default_gateway(text):
    """The gateway of the default route from the output of `route -n get default` (the line "gateway: 192.0.2.1"), or ''. A gateway that is not an IPv4 address (the answer of a VPN, such
    as "link#14" or an IPv6 address) is not read."""
    for line in (text or '').splitlines():
        key, _sep, value = line.partition(':')
        if key.strip() == 'gateway':
            return _gw_ipv4(value)
    return ''


def _mac_ping_latency(text):
    """The round trip, in milliseconds, of the reply line of `ping -c 1` ("64 bytes from 192.0.2.1: icmp_seq=0 ttl=64 time=2.345 ms"), or None."""
    m = re.search(r'\btime[=<]\s*([0-9]{1,5}(?:\.[0-9]{1,4})?)\s*ms', text or '')
    return round(float(m.group(1)), 2) if m else None


def get_network_gateway():
    """{ip, reachable, latency_ms?} for the default gateway of this Mac (one ping), or {} when it cannot be said: no default route with an IPv4 address, a tool that did not run, or
    a ping that failed for a reason other than no answer. The BSD ping exits with 0 when a reply came, with 2 when it sent and heard nothing, and with another number when it could not
    send, which is not an answer of the gateway."""
    if sys.platform != 'darwin':
        return {}
    try:
        r = subprocess.run(['/sbin/route', '-n', 'get', 'default'], capture_output=True, text=True, errors='replace', timeout=10)
    except Exception:
        return {}
    gw = _mac_default_gateway(r.stdout) if r.returncode == 0 else ''
    if not gw:
        return {}
    try:
        p = subprocess.run(['/sbin/ping', '-c', '1', '-t', '2', gw], capture_output=True, text=True, errors='replace', timeout=8)
    except Exception:
        return {}
    if p.returncode not in (0, 2):
        return {}
    out = {'ip': gw, 'reachable': p.returncode == 0}
    ms = _mac_ping_latency(p.stdout) if p.returncode == 0 else None
    if ms is not None:
        out['latency_ms'] = ms
    return out


def get_logged_in():
    """The user names of the sessions of this Mac (the console and the terminals), sorted and without repeats, from `who`, or None when `who` did not run. A Mac at the login window
    has no session and sends an empty list, as a Linux host does."""
    if sys.platform != 'darwin':
        return None
    try:
        r = subprocess.run(['/usr/bin/who'], capture_output=True, text=True, errors='replace', timeout=5)
    except Exception:
        return None
    if r.returncode != 0:
        return None
    names = {ln.split()[0][:64] for ln in r.stdout.splitlines() if ln.strip()}
    return sorted(names)[:MAX_LOGGED_IN]


def _mac_usb_id(value):
    """The four lower-case hex digits of a "0x05ac" or "0x046d  (Logitech Inc.)" value of system_profiler, or '' (it also says "apple_vendor_id" for the devices of Apple)."""
    m = re.match(r'\s*0x([0-9A-Fa-f]{1,4})(?![0-9A-Fa-f])', value) if isinstance(value, str) else None
    return m.group(1).lower().zfill(4) if m else ''


def _parse_mac_usb(stdout):
    """{'vvvv:pppp': label} from the text `system_profiler SPUSBDataType -json` prints, the shape the Linux agent sends, or {} when it is not that or lists no device. The tree is walked
    through `_items` (a hub holds what is plugged into it) for at most MAX_USB_NODES nodes. A hub is left out, and so is a device that is built in (it says "Built-in_Device": "Yes"),
    because neither is a plug-in event, and so is a node whose vendor or product id is not a hex number (the devices of Apple on Apple silicon). The first of two with the same ids wins.
    The label is the maker and the product the device reports. At most MAX_USB_SENT, in the order of their ids. Pure."""
    if not isinstance(stdout, str) or len(stdout) > 2000000:
        return {}
    try:
        data = json.loads(stdout)
    except ValueError:
        return {}
    roots = data.get('SPUSBDataType') if isinstance(data, dict) else None
    if not isinstance(roots, list):
        return {}
    found, seen = {}, 0
    stack = [(node, 0) for node in reversed(roots)]
    while stack and seen < MAX_USB_NODES:
        node, depth = stack.pop()
        if not isinstance(node, dict) or depth > 8:
            continue
        seen += 1
        children = node.get('_items')
        if isinstance(children, list):
            stack.extend((child, depth + 1) for child in reversed(children))
        name = node.get('_name') if isinstance(node.get('_name'), str) else ''
        vid, pid = _mac_usb_id(node.get('vendor_id')), _mac_usb_id(node.get('product_id'))
        built_in = any(isinstance(k, str) and 'built' in k.lower() and str(v).strip().lower() in ('yes', 'true', '1') for k, v in node.items())
        if not vid or not pid or built_in or re.search(r'\bhub\b', name, re.I):
            continue
        key = vid + ':' + pid
        if key in found:
            continue
        maker = node.get('manufacturer') if isinstance(node.get('manufacturer'), str) else ''
        label = ''.join(c for c in ' '.join(x.strip() for x in (maker, name) if x.strip()) if c >= ' ' and c != '\x7f').strip()[:96]
        found[key] = label or 'unknown device'
    return dict(sorted(found.items())[:MAX_USB_SENT])


def get_usb_devices():
    """The USB devices that are plugged into this Mac ({'vid:pid': label}), or {} (a Mac that does not answer, or no device)."""
    if sys.platform != 'darwin':
        return {}
    try:
        r = subprocess.run(['/usr/sbin/system_profiler', 'SPUSBDataType', '-json'], capture_output=True, text=True, errors='replace', timeout=30)
    except Exception:
        return {}
    return _parse_mac_usb(r.stdout) if r.returncode == 0 else {}


# ── the addresses of the Mac (8.0.2) ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────
# A host that an operator marked internal keeps that grade only while every address it holds is private, and the server cannot check that for a host that does not say what its addresses
# are (the Exposure page then says "no address data"). The Linux agent has said it since 7.4.6; this agent sent the listening ports and the IPv4 interface list but not the addresses, so a
# Mac marked internal stayed at world. The list has every address, IPv6 included, because a NAT does not protect IPv6. The server does the classifying.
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


def _parse_ifconfig(text):
    """The word after "inet" or "inet6" at the start of a line of `ifconfig -a` ("inet 192.0.2.7 netmask 0xffffff00 broadcast 192.0.2.255", "inet6 2001:db8::7 prefixlen 64 autoconf"), in
    the order of the text, or None for an answer that is not text or is longer than the parsers of this agent take. The words of that tool are not translated. Pure."""
    if not isinstance(text, str) or len(text) > 2000000:
        return None
    found = []
    for line in text.splitlines():
        words = line.split(None, 2)
        if len(words) >= 2 and words[0] in ('inet', 'inet6'):
            found.append(words[1])
    return found


def get_host_addresses():
    """The addresses of this Mac that can carry traffic off the link (a list of text), or None when it cannot say: not a Mac, `ifconfig` did not run or failed, its text is not what it
    expects, or it lists no address that is not local."""
    if sys.platform != 'darwin':
        return None
    try:
        r = subprocess.run(['/sbin/ifconfig', '-a'], capture_output=True, text=True, errors='replace', timeout=10)
    except Exception:
        return None
    found = _parse_ifconfig(r.stdout) if r.returncode == 0 else None
    return _routable_addresses(found) if found else None


def collect_sysinfo():
    """Core metrics. Uses psutil when available, else a best-effort subset so a
    host without psutil still reports OS / cpu model / hostname."""
    info = {
        'platform': get_os_info(),
        'kernel':   platform.release(),       # Darwin kernel version
        'hostname': socket.gethostname(),
        'audit_mode': _audit_mode(),          # v4.10.0: read-only agent flag
    }
    cpu = _sysctl('machdep.cpu.brand_string') or platform.processor()
    if cpu:
        info['cpu'] = cpu
    # 8.0.2: the browser extensions of every account (files only, bounded; the server says which deserve a look)
    try:
        info['browser_extensions'] = collect_browser_extensions()
    except Exception:
        pass
    # v4.8.0: saturation-metric parity with the Linux agent (same field names so
    # the server checks/UI light up unchanged). macOS has both portable signals;
    # netfilter conntrack is Linux-only and has no macOS equivalent, so it's
    # intentionally omitted. Both are os-level — collected outside the psutil
    # block so they report even on a host without psutil.
    try:
        info['loadavg_1m'] = round(os.getloadavg()[0], 2)
    except (AttributeError, OSError):
        pass
    try:
        # open files vs system max — exhaustion → "too many open files" outages.
        _nf, _mf = _sysctl('kern.num_files'), _sysctl('kern.maxfiles')
        if _nf and _mf and int(_mf) > 0:
            info['fd_percent'] = round(int(_nf) / int(_mf) * 100, 1)
    except (ValueError, TypeError):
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
        mounts, worst, total_gb = [], 0.0, 0.0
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
        nets = []
        try:
            for iface, addrs in psutil.net_if_addrs().items():
                ipv4 = next((a.address for a in addrs if a.family == socket.AF_INET), '')
                mac = next((a.address for a in addrs
                            if getattr(a, 'family', None) == psutil.AF_LINK), '')
                if ipv4 and iface != 'lo0':
                    nets.append({'iface': iface, 'ip': ipv4, 'mac': mac})
        except Exception:
            pass
        if nets:
            info['network'] = nets[:20]
        try:
            nio = _collect_net_io(psutil)
            if nio:
                info['network_io'] = nio
        except Exception:
            pass
        try:
            lp = collect_listening_ports()
            if lp:
                info['listening_ports'] = lp
        except Exception:
            pass
        # v6.4.2: top processes + the process-name set. macOS was the only agent
        # not sending these (Linux/Windows both do), so every Mac's `process`
        # custom-check returned 'unknown' and the Top-Processes drawer/fleet view
        # rendered empty. psutil is already imported here, so it is fully
        # portable. Inside the psutil block AND after `info` is built (never a
        # collector before the dict is assigned — that UnboundLocalErrors under
        # the try and ships the field dead).
        try:
            _top, _names = get_top_processes()
            if _top:
                info['top_processes'] = _top
            if _names:
                info['proc_names'] = _names
        except Exception:
            pass
    except ImportError:
        info['psutil'] = False
        try:
            info['uptime'] = _mac_uptime()
        except Exception:
            pass
    except Exception:
        pass
    # W6-32: Homebrew outdated formulae → the Patches page (None-safe; skipped
    # without brew). Runs on the sysinfo cadence; brew outdated is cheap.
    try:
        _brew = brew_outdated()
        if _brew is not None:
            info['packages'] = _brew
    except Exception:
        pass
    # v6.3.0: macOS security posture (FileVault / firewall / Gatekeeper / SIP /
    # auto-update) → the Checks catalog, parity with the Windows agent's win_posture.
    try:
        _mp = get_mac_posture()
        if _mp:
            info['mac_posture'] = _mp
    except Exception:
        pass
    # v6.4.1 (parity): the last three Linux-only sysinfo fields. Each is
    # consumed by a feature that was therefore dead on Macs — the uptime
    # leaderboard (uptime_seconds), laptop offline-grace (chassis) and
    # battery-health alerting + hardware RAG (battery). Same field names and
    # record shapes as the Linux agent, so safe_si and every consumer light up
    # with no server change.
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
    # 8.0.2 (parity): three of the small facts the Linux agent has always sent (see the block above collect_sysinfo; the clock is not one of them). Each leaves its key out when the
    # Mac cannot answer, and the server then shows no row for it. They are written here, after `info` is built, never in an earlier block.
    try:
        _gw = get_network_gateway()
        if _gw:
            info['gateway'] = _gw
    except Exception:
        pass
    try:
        _who = get_logged_in()
        if _who is not None:
            info['logged_in'] = _who
    except Exception:
        pass
    try:
        _usb = get_usb_devices()
        if _usb:
            info['usb'] = _usb
    except Exception:
        pass
    # 8.0.2 (parity): the addresses the Mac holds, for the "internal" switch of the Exposure page. Left out when the Mac cannot say: a missing key is "unknown" to the server and keeps the
    # listeners graded world.
    try:
        _addrs = get_host_addresses()
        if _addrs:
            info['host_addresses'] = _addrs
    except Exception:
        pass
    return info


def _mac_uptime():
    bt = _sysctl('kern.boottime')          # '{ sec = 1700000000, usec = 0 } ...'
    m = re.search(r'sec = (\d+)', bt)
    if m:
        return _fmt_uptime(int(time.time()) - int(m.group(1)))
    return ''


def _mac_boot_epoch():
    """Boot time as a unix epoch, or 0. Shared by uptime_seconds and last_boot."""
    m = re.search(r'sec = (\d+)', _sysctl('kern.boottime'))
    return int(m.group(1)) if m else 0


def get_uptime_seconds():
    """v6.4.1 (parity): sortable uptime in seconds — the field the fleet's
    uptime leaderboard filters on (`typeof d.sysinfo.uptime_seconds ===
    'number'`). The mac agent only ever sent the *formatted* `uptime` string,
    so every Mac was silently missing from that view."""
    boot = _mac_boot_epoch()
    return max(0, int(time.time()) - boot) if boot else 0


def get_chassis():
    """v6.4.1 (parity): chassis class, same vocabulary as the Linux agent's DMI
    read ('laptop'/'desktop'/'server'/…). The server's offline sweep gives
    laptop-class hosts a longer leash (`laptop_offline_grace_hours`) so a
    closed lid doesn't page like a dead server — which never applied to Macs,
    the most laptop-shaped hosts in most fleets, because this was Linux-only.

    `hw.model` is the identifier ('MacBookPro18,3', 'Macmini9,1', 'MacPro7,1'),
    so the class comes from the model family. A battery is the tiebreaker for
    anything unrecognised: no Apple desktop has one."""
    model = (_sysctl('hw.model') or '').strip()
    low = model.lower()
    if low.startswith('macbook'):
        return 'laptop'
    if low.startswith(('macmini', 'imac', 'macstudio', 'macpro')):
        return 'desktop' if low.startswith(('macmini', 'imac')) else 'server'
    # Unknown/virtual model: infer from the presence of a battery.
    return 'laptop' if get_battery() else ''


def get_battery():
    """v6.4.1 (parity): battery health, same record shape the Linux agent emits
    from /sys/class/power_supply so `safe_si`, the `battery_health_low` edge
    alert, the drawer card and the hardware RAG source all light up unchanged:
    [{name, percent, status, cycles, health_pct}]. Returns [] on desktops.

    Source is `ioreg -rc AppleSmartBattery` (no sudo, no extra dependency).
    macOS reports MaxCapacity/DesignCapacity, from which health_pct is derived
    exactly like the Linux energy_full/energy_full_design ratio."""
    try:
        r = subprocess.run(['ioreg', '-rc', 'AppleSmartBattery'],
                           capture_output=True, text=True, timeout=10)
    except Exception:
        return []
    out = r.stdout or ''
    if not out.strip():
        return []                      # no battery — a desktop Mac

    def _num(key):
        m = re.search(rf'"{key}"\s*=\s*(-?\d+)', out)
        return int(m.group(1)) if m else None

    ent: dict = {'name': 'InternalBattery'}
    pct = _num('CurrentCapacity')
    maxc, design = _num('MaxCapacity'), _num('DesignCapacity')
    # On Apple Silicon CurrentCapacity is already a percentage; on older Intel
    # models it is raw mAh and must be scaled against MaxCapacity.
    if pct is not None:
        if maxc and maxc > 100 and pct > 100:
            pct = round(pct * 100 / maxc)
        ent['percent'] = max(0, min(100, int(pct)))
    ext = re.search(r'"ExternalConnected"\s*=\s*(Yes|No)', out)
    charging = re.search(r'"IsCharging"\s*=\s*(Yes|No)', out)
    if charging and charging.group(1) == 'Yes':
        ent['status'] = 'Charging'
    elif ext:
        ent['status'] = 'Full' if ext.group(1) == 'Yes' else 'Discharging'
    cyc = _num('CycleCount')
    if cyc is not None:
        ent['cycles'] = cyc
    if maxc and design and design > 0:
        ent['health_pct'] = min(100, round(maxc * 100 / design))
    return [ent] if len(ent) > 1 else []


_prev_net_io = {}


def _collect_net_io(psutil):
    out = []
    try:
        counters = psutil.net_io_counters(pernic=True)
    except Exception:
        return out
    now = time.monotonic()
    for iface, c in counters.items():
        if iface == 'lo0' or iface.startswith(('utun', 'awdl', 'llw', 'bridge', 'gif', 'stf')):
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


# v3.14.0 #35: secrets-on-disk scanner (parity with the other agents). READ-ONLY
# + REDACTING — never sends a secret's value, only rule/location/masked-preview/
# sha256 fingerprint. Opt-in (server pushes secrets_scan_enabled); bounded hard.
# v6.2.0 (BUG): the mac agent gated the secrets scan on `poll_count % 360`, which
# is process-local and resets on every restart — macOS laptops sleep/restart
# constantly, so a mac restarting more often than ~6h never scanned at all, and
# the server's `force_secrets_scan` ("Scan now") flag was ignored entirely. Mirror
# the Linux agent: a PERSISTED wall-clock due-time plus a one-shot force flag.
SECRETS_SCAN_INTERVAL_S = 6 * 3600
_SECRETS_TS_FILE = 'secrets_scan_last'
_secrets_cfg = {'on': False, 'paths': None, 'force': False}
# v6.4.0: cross-platform heartbeat-flag parity. These were Linux-only and the
# mac agent silently dropped them, so an operator clicking "Scan packages" /
# "Update agent" / configuring backup monitors on a Mac got a success toast and
# nothing happened. Now honoured here too.
_force_sysinfo = False          # force_package_scan → refresh sysinfo (incl. brew) next beat
_backup_monitors = []           # server-pushed backup-freshness monitors
# v6.4.1: the last two Linux/Windows-only signals the mac agent dropped. Custom
# agent-side checks reported "unknown" forever on every Mac, and watched files
# produced no drift report at all — in both cases the server accepted the config
# and the UI showed the check/watch as configured, so the gap was invisible.
_watched_agent_checks = []      # pushed by the server each heartbeat
_watched_files = []             # config-drift watch list
# v6.4.1: watched services (launchd labels). Linux and Windows both honour
# services_watched; the mac agent dropped the key, so the Services page stayed
# empty for every Mac while the server accepted the config — the same
# success-toast-then-silence shape as the v6.4.0 flag-parity batch above.
_watched_services = []          # server-pushed launchd labels for the Services page

# ── v6.4.1: canary / honeytoken files (parity — this was Linux-only) ──────────
#
# Plant a decoy at each configured path (never over an existing file), then
# report access once. Unlike Windows, APFS/HFS+ do maintain last-access times,
# so a pure READ of a decoy is detectable here as well as a
# modification or deletion.
#
# NOTE: there is no `_remove_canaries()` here on purpose. The macOS agent has
# no uninstall command path at all, so a cleanup helper would be a function
# nothing ever calls. Removing a Mac agent is a manual operation today, and any
# decoys it planted have to be removed by hand along with it.
# ── v6.4.1: live mode / high-res metric burst (parity — was Linux-only) ───────
#
# The device drawer's Live tab asks the server to set `live_until`, and the
# agent then posts 1-second samples until it expires. Only the Linux agent read
# the flag, so opening the Live tab on a Mac showed an empty chart forever with
# no indication why — the server dutifully set the flag and nothing consumed it.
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
        return 0          # no psutil on this Mac → no samples to send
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
                    continue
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
# could assign one to a Mac, get a success toast, and have the Custom Scripts
# results page stay empty forever. macOS ships /bin/bash, so this is the same
# implementation as the Linux agent rather than an approximation.
_custom_scripts = []
_pending_script_results = {}
CUSTOM_SCRIPT_EVERY = 5          # run on every 5th poll, like the Linux agent
MAX_SCRIPT_OUTPUT = 4096


def run_custom_scripts(scripts):
    """Run assigned scripts, return {id: {ok, output, rc, ran_at, duration_ms}}.

    Each body is written to a private 0700 temp file and run with a timeout;
    stdout+stderr are merged and capped. Exit 0 is ok, anything else (including
    timeout and exec failure) is not.

    Security: the bodies come from the server, which the agent already trusts
    via the device token on every heartbeat — the same boundary as the exec:
    command channel. Audit mode still refuses them: this runs server-supplied
    shell as root, which is exactly what observe-only mode exists to block.
    """
    import stat as _stat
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
        t_start = time.monotonic()
        ok, output, rc, tmp_path = False, '', 1, None
        try:
            fd, tmp_path = tempfile.mkstemp(prefix='rp_cs_', suffix='.sh')
            try:
                os.write(fd, body.encode('utf-8', errors='replace'))
            finally:
                os.close(fd)
            os.chmod(tmp_path, _stat.S_IRWXU)      # 0700 — owner only
            proc = subprocess.run(['/bin/bash', tmp_path],
                                  stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, timeout=timeout)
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
_canary_cfg = []
_CANARY_DEFAULT = ('# AWS credentials — do not share\n'
                   '[default]\naws_access_key_id = AKIA' + 'IOSFODNN7EXAMPLE\n'
                   'aws_secret_access_key = wJalrXUtnFEMI/EXAMPLEKEY\n')


# ── v6.4.1: delta sysinfo (parity — this was Linux-only since v6.2.2) ─────────
#
# Heavy, slow-moving sysinfo fields are OMITTED when their content is unchanged
# since the last send the server CONFIRMED. The server merges its stored copy
# back in at ingest, so downstream consumers still see a complete sysinfo, and
# names anything it could not merge in the response's `delta_resend`.
#
# Only the three fields this agent actually produces are listed — the Linux set
# also has ssh_hostkeys/usb/autoupdate/ssh_config, which no macOS heartbeat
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
                reason = 'read'
        except FileNotFoundError:
            reason = 'deleted'
        except OSError:
            reason = None
        if reason:
            _canary_reported.add(p)
            events.append({'path': p, 'reason': reason, 'ts': int(time.time())})
    return events

MAX_DRIFT_FILES = 200
# launchd labels are reverse-DNS. Validated before it reaches argv so a label can
# never be anything but a single token (defence in depth — there is no shell).
# 7.4.9: wall-clock ceiling for one operator regex. Python's `re` has no timeout, and a nested-quantifier pattern against a few
# thousand characters is a single call that does not return in any useful time, so the agent's one poll loop stopped reporting.
# CPython's matching engine checks for pending signals while it works, so SIGALRM reaches it (the Linux agent measured that).
LOG_ERRORS_BUDGET_S = 10


class _RegexBudgetExceeded(Exception):
    """A regex ran past its wall-clock budget and was interrupted."""


import contextlib as _contextlib     # noqa: E402  (local to this guard)


def _raise_regex_budget(_sig, _frm):
    raise _RegexBudgetExceeded()


@_contextlib.contextmanager
def _regex_budget(seconds):
    """Interrupt a runaway regex after `seconds`. Main thread on POSIX only; anywhere else it does nothing."""
    try:
        import signal as _signal
        _prev = _signal.signal(_signal.SIGALRM, _raise_regex_budget)
    except (ImportError, ValueError, AttributeError, OSError):
        yield
        return
    try:
        _signal.setitimer(_signal.ITIMER_REAL, max(0.1, float(seconds)))
        yield
    finally:
        try:
            _signal.setitimer(_signal.ITIMER_REAL, 0)
            _signal.signal(_signal.SIGALRM, _prev)
        except Exception:
            pass


_LAUNCHD_LABEL_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$')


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
    contract to the Linux and Windows agents; pure file I/O, so it is OS-agnostic.
    A folder or pattern entry produces one record per matching file, each with
    `via` (the entry); `patterns_out`, when given, is filled with
    {entry: {count, truncated}}."""
    out = {}
    files, found = expand_watch_entries(paths, MAX_DRIFT_FILES)
    if patterns_out is not None:
        patterns_out.update(found)
    for p, _via in files:
        try:
            st = os.stat(p)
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


def _launchd_status(label):
    """`launchctl list <label>` → (status, output). Read-only, no shell."""
    if not _LAUNCHD_LABEL_RE.match(label or ''):
        return 'unknown', 'invalid label'
    try:
        r = subprocess.run(['launchctl', 'list', label],
                           capture_output=True, text=True, timeout=20)
    except Exception:
        return 'unknown', 'query failed'
    if r.returncode != 0:
        return 'critical', 'not loaded'
    out = r.stdout or ''
    m = re.search(r'"PID"\s*=\s*(\d+)', out)
    if m:
        return 'ok', f'running (pid {m.group(1)})'
    ex = re.search(r'"LastExitStatus"\s*=\s*(-?\d+)', out)
    if ex and ex.group(1) != '0':
        return 'critical', f'loaded, last exit {ex.group(1)}'
    # Loaded with no PID is normal for an on-demand job, so this is a warning
    # rather than critical — the operator asked "is it running", and it is not.
    return 'warning', 'loaded, not running'


def get_services(watched_units):
    """Report launchd job state for each watched label. Returns
    [{unit, active, sub, since}, ...] — the shape process_service_report
    ingests (the same `services` payload key as the Linux/Windows agents, so
    the Services page and failed-service alerting work for Macs).

    ONE argument-less `launchctl list` call covers every label (columns:
    PID, last exit status, label) — no per-label subprocess, and since no
    label is ever passed on a command line there is nothing to quote.
    `since` is 0: launchd doesn't expose a state-change timestamp here.
    """
    if not watched_units:
        return []
    units = [str(u) for u in watched_units[:50] if str(u).strip()]
    if not units:
        return []
    try:
        r = subprocess.run(['launchctl', 'list'],
                           capture_output=True, text=True, timeout=20)
        jobs = {}
        for line in (r.stdout or '').splitlines():
            parts = line.split('\t') if '\t' in line else line.split()
            if len(parts) < 3 or parts[2] in ('Label',):
                continue
            jobs[parts[2].strip()] = (parts[0].strip(), parts[1].strip())
    except Exception:
        return [{'unit': u, 'active': 'unknown', 'sub': '', 'since': 0}
                for u in units]
    out = []
    for u in units:
        pid, status = jobs.get(u, (None, None))
        if pid is None:
            # Not loaded in this launchd domain at all.
            active, sub = 'inactive', 'not loaded'
        elif pid != '-':
            active, sub = 'active', f'running pid {pid}'
        elif status not in ('0', '-', ''):
            active, sub = 'failed', f'last exit {status}'
        else:
            # Loaded, no PID, clean last exit: an on-demand job, not running.
            active, sub = 'inactive', 'loaded, not running'
        out.append({'unit': u, 'active': active, 'sub': sub, 'since': 0})
    return out


# Fixed predicate — error and fault level only. The operator's regex is applied
# in PYTHON below, never interpolated into the predicate, so there is nothing to
# inject through the pattern (same posture as the Windows agent's Event Log path).
_LOG_ERRORS_PREDICATE = 'eventType == "logEvent" AND messageType >= 16'
_LOG_ERRORS_MAX_BYTES = 4 * 1024 * 1024


def _eval_one_agent_check_mac(c):
    ctype = c.get('type')
    param = str(c.get('param', ''))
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
    if ctype == 'launchd_service':
        if not param.strip():
            return 'unknown', 'no service'
        return _launchd_status(param.strip())
    if ctype == 'log_errors':
        if not param:
            return 'unknown', 'no pattern'
        try:
            window = int(c.get('window_min', 15))
            warn = int(c.get('warn', 1))
            crit = int(c.get('crit', 10))
        except (TypeError, ValueError):
            window, warn, crit = 15, 1, 10
        window = max(1, min(1440, window))
        try:
            rx = re.compile(param)
        except re.error:
            return 'unknown', 'bad pattern'
        try:
            r = subprocess.run(['log', 'show', '--last', f'{window}m',
                                '--style', 'compact',
                                '--predicate', _LOG_ERRORS_PREDICATE],
                               capture_output=True, text=True, timeout=60)
        except Exception:
            return 'unknown', 'query failed'
        try:
            with _regex_budget(LOG_ERRORS_BUDGET_S):
                n = sum(1 for ln in (r.stdout or '')[:_LOG_ERRORS_MAX_BYTES].splitlines()
                        if ln.strip() and rx.search(ln))
        except _RegexBudgetExceeded:
            return 'unknown', 'pattern too slow: stopped after %ds' % LOG_ERRORS_BUDGET_S
        status = 'critical' if n >= crit else 'warning' if n >= warn else 'ok'
        return status, f'{n} match(es) in {window}min'
    # systemd_unit, windows_service and the Linux-only integrity/egress guard
    # types have no macOS implementation — say so rather than reporting a
    # misleading ok/critical.
    return 'unknown', 'not applicable on macOS'


def eval_agent_checks(checks):
    """Evaluate every server-pushed agent-side check → {id: {status, output}}."""
    out = {}
    for c in checks or []:
        if not isinstance(c, dict) or not c.get('id'):
            continue
        try:
            status, output = _eval_one_agent_check_mac(c)
        except Exception:
            status, output = 'unknown', 'error'
        out[c['id']] = {'status': status, 'output': str(output)[:200]}
    return out


def collect_backup_status(backup_monitors):
    """v6.4.0: backup file/dir freshness (mtime + size) for each configured
    monitor. Portable mirror of the Linux agent's collector — the server-side
    staleness/anomaly logic is identical regardless of OS."""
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


def _load_secrets_scan_ts():
    try:
        with open(os.path.join(_data_dir(), _SECRETS_TS_FILE), 'r', encoding='utf-8') as f:
            return float((f.read() or '').strip())
    except Exception:
        return 0.0


def _save_secrets_scan_ts(ts):
    try:
        p = os.path.join(_data_dir(), _SECRETS_TS_FILE)
        with open(p, 'w', encoding='utf-8') as f:
            f.write(str(int(ts)))
    except Exception:
        pass


# ── v6.4.1: log_watch file-path rules (were Linux-only) ──────────────────────
#
# A log-watch rule with a `path` tells the agent to tail that file and submit
# new lines to /api/logs under the synthetic unit 'file:<path>' — the same wire
# shape as the Linux agent, so the server's per-device + global pattern
# matching and rolling buffer apply unchanged. Until now this agent dropped the
# `log_watch` key entirely: a file-path rule on a Mac saved fine and never
# fired. Rules with a `unit` stay ignored here (no journald; unit health is the
# launchd_service / log_errors check types).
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
# basename or extension, the secret directories by path component wherever they
# sit, and this agent's own data dir, which holds the device bearer token.
#
# realpath() first so a symlink can't dodge it. macOS spellings: master.passwd +
# the dslocal user DB, and /etc resolves to /private/etc.
_FILE_LOG_DENY_EXACT = frozenset({
    '/etc/sudoers', '/etc/master.passwd',
    '/private/etc/sudoers', '/private/etc/master.passwd',
})
_FILE_LOG_DENY_PREFIX = (
    '/etc/sudoers.d/', '/private/etc/sudoers.d/',
    '/var/db/dslocal/', '/private/var/db/dslocal/',
    '/etc/wireguard/', '/private/etc/wireguard/', '/usr/local/etc/wireguard/', '/opt/homebrew/etc/wireguard/',
    '/Library/Keychains/', '/private/var/db/KeychainSync/',
    '/dev/',
)
_FILE_LOG_DENY_SEGMENT = frozenset({
    '.ssh', '.gnupg', '.aws', '.kube', '.docker',
})
_FILE_LOG_DENY_SUFFIX = (
    '.pem', '.key', '.p12', '.pfx', '.jks', '.keychain', '.keychain-db',
)
_FILE_LOG_DENY_BASENAME = frozenset({
    '.env', '.netrc', '.pgpass', 'id_rsa', 'id_ecdsa', 'id_ed25519', 'id_dsa',
    'credentials', 'credentials.json', 'authorized_keys',
})


def _file_log_path_allowed(path_str):
    try:
        real = os.path.realpath(path_str)
    except (OSError, ValueError):
        return False
    if real in _FILE_LOG_DENY_EXACT:
        return False
    if any(real.startswith(p) for p in _FILE_LOG_DENY_PREFIX):
        return False
    parts = real.split('/')
    if any(seg in _FILE_LOG_DENY_SEGMENT for seg in parts):
        return False
    leaf = parts[-1] if parts else ''
    if leaf in _FILE_LOG_DENY_BASENAME or leaf.endswith(_FILE_LOG_DENY_SUFFIX):
        return False
    # This agent's own data dir holds credentials.json — the device bearer token.
    try:
        base = os.path.realpath(_data_dir()).rstrip('/')
    except (OSError, ValueError):
        return True
    return not (real == base or real.startswith(base + '/'))


def collect_file_log(path_str, state):
    """Read new lines from a watched file → list of message strings.

    Mirrors the Linux agent's tail state machine: `state[path]` is
    {inode, pos}; rotation (inode changed) and truncation (pos > size) reset
    to 0; on first sight we bookmark the current end so a freshly-configured
    rule doesn't dump the file's history."""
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


# v6.3.1: hail-mary log sweep — one-shot (server `force_log_sweep`), bounded
# snapshot of recently-modified /var/log text files. Mirrors the Linux agent's
# collect_log_sweep; macOS keeps plain-text logs in /var/log too (system.log,
# install.log, app logs). Binary ASL/tracev3 stores are skipped by the
# null-byte check. The server secret-redacts + re-caps at ingest.
LOG_SWEEP_MAX_FILES   = 40
LOG_SWEEP_TAIL_BYTES  = 12 * 1024
LOG_SWEEP_TOTAL_BYTES = 256 * 1024
LOG_SWEEP_RECENT_S    = 24 * 3600
LOG_SWEEP_MAX_LINE    = 512
_LOG_SWEEP_SKIP_EXT = ('.gz', '.xz', '.bz2', '.zst', '.zip', '.asl', '.tracev3', '.gpg')
_LOG_SWEEP_ERR_RX = re.compile(
    r'(?i)\b(error|err|crit|critical|alert|fatal|fail|failed|failure|panic|'
    r'oops|traceback|exception|denied|refused|timeout|unreachable|killed|corrupt)\b')
_log_sweep_cfg = {'force': False}


def collect_log_sweep():
    import glob as _glob
    now = time.time()
    scanned = skipped = 0
    candidates = []
    paths = _glob.glob('/var/log/*') + _glob.glob('/var/log/*/*')
    for p in paths[:2000]:
        try:
            base = os.path.basename(p)
            if base.lower().endswith(_LOG_SWEEP_SKIP_EXT) or re.search(r'\.\d+$', base):
                continue
            if not os.path.isfile(p) or os.path.islink(p):
                continue
            st = os.stat(p)
            if st.st_size == 0:
                continue
            scanned += 1
            if (now - st.st_mtime) > LOG_SWEEP_RECENT_S:
                continue
            f = _open_regular(p)
            if f is None:
                continue                          # swapped for a FIFO since the isfile() above
            with f:
                if st.st_size > LOG_SWEEP_TAIL_BYTES:
                    f.seek(st.st_size - LOG_SWEEP_TAIL_BYTES)
                data = f.read(LOG_SWEEP_TAIL_BYTES)
            if b'\x00' in data[:512]:
                skipped += 1
                continue
            lines = [l for l in data.decode('utf-8', errors='replace').splitlines()
                     if l.strip()]
            if st.st_size > LOG_SWEEP_TAIL_BYTES and lines:
                lines = lines[1:]
            if not lines:
                continue
            err_hits = sum(1 for l in lines if _LOG_SWEEP_ERR_RX.search(l))
            score = (err_hits / len(lines)) * 10 + max(0.0, 1 - (now - st.st_mtime) / LOG_SWEEP_RECENT_S) * 2
            candidates.append({'path': p, 'mtime': int(st.st_mtime),
                               'size': int(st.st_size), 'score': round(score, 2),
                               'lines': lines,
                               'truncated': st.st_size > LOG_SWEEP_TAIL_BYTES})
        except (PermissionError, OSError):
            skipped += 1
        except Exception:
            skipped += 1
    candidates.sort(key=lambda c: -c['score'])
    files, total = [], 0
    for c in candidates[:LOG_SWEEP_MAX_FILES]:
        kept = []
        for l in c['lines'][-200:]:
            l = l[:LOG_SWEEP_MAX_LINE]
            total += len(l) + 1
            if total > LOG_SWEEP_TOTAL_BYTES:
                break
            kept.append(l)
        c['lines'] = kept
        files.append(c)
        if total > LOG_SWEEP_TOTAL_BYTES:
            break
    return {'files': files, 'scanned': scanned, 'skipped': skipped}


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
                      '.cache', '.venv', 'venv', 'Library'}
_SECRETS_DEFAULT_PATHS = ['/etc', '/Users', '/opt', '/usr/local', '/srv']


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


# ── v6.4.1: PII inventory scan (parity — this was Linux-only) ─────────────────
#
# Reports WHICH FILES contain regulated data, by kind and count. It never
# returns a matched value, not even redacted — the whole point is to find where
# PII lives without creating a second copy of it in the monitoring system. The
# server rebuilds each stored entry from four known-safe fields for the same
# reason, so a tampered agent cannot smuggle a value through.
#
# Ported unchanged from the Linux agent except the default paths, which are the
# macOS equivalents. /etc is excluded there and /private/etc here:
# it is full of maintainer emails in config files, and a report that opens with
# 400 hits from config is a report nobody reads twice. Look where an
# organisation's DATA lives, not where its config lives.
_PII_SKIP_DIRS = _SECRETS_SKIP_DIRS | {'.terraform', 'dist', 'build', 'Library'}
_PII_DEFAULT_PATHS = ['/Users', '/srv', '/opt', '/usr/local/var', '/Volumes']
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

# ── v6.4.1: disk-usage scan (du top-consumers — was Linux-only) ──────────────
#
# The fleet-wide du_scan toggle claimed every device but Macs silently never
# reported. Same design as the Linux agent: shell out to `du` (BSD flags here —
# `-d 1` for depth, `-k` for KiB since BSD du has no --block-size), one level
# deep, never crossing filesystems, hard time budgets. The drawer's "what to
# delete" view works for a filling-up MacBook exactly like a Linux NAS.
DU_SCAN_INTERVAL_S = 12 * 3600
_DU_TS_FILE = 'du_scan_last'
_DU_TOP_N = 15
_DU_DEFAULT_PATHS = ['/Users', '/Applications', '/Library',
                     '/private/var', '/opt', '/usr/local']
_du_cfg = {'on': False, 'paths': None, 'force': False}


def _load_du_scan_ts():
    try:
        with open(os.path.join(_data_dir(), _DU_TS_FILE), 'r', encoding='utf-8') as f:
            return float((f.read() or '').strip())
    except Exception:
        return 0.0


def _save_du_scan_ts(ts):
    try:
        with open(os.path.join(_data_dir(), _DU_TS_FILE), 'w', encoding='utf-8') as f:
            f.write(str(int(ts)))
    except Exception:
        pass


def _parse_du_kib(out, root):
    """Parse `du -x -k -d 1` output → children biggest-first, bytes.
    Pure — unit-testable. BSD du prints KiB; ×1024 restores the byte contract
    the server's _ingest_disk_usage expects. The root's own total (last line)
    is dropped — it's the sum, not a child."""
    rows = []
    for line in (out or '').splitlines():
        parts = line.split('\t', 1)
        if len(parts) != 2:
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
        try:
            size = int(parts[0].strip()) * 1024
        except ValueError:
            continue
        path = parts[1].strip()
        if not path or path.rstrip('/') == root.rstrip('/'):
            continue
        rows.append({'path': path, 'bytes': size})
    rows.sort(key=lambda r: r['bytes'], reverse=True)
    return rows[:_DU_TOP_N]


def collect_disk_usage(paths=None, time_budget=45.0):
    """Top space consumers per configured path. Bounded: one level deep,
    filesystem-local, per-path timeout + overall wall-clock budget.
    Feature-invisible when `du` is absent (returns {})."""
    if not shutil.which('du'):
        return {}
    out = {}
    started = time.time()
    for p in (paths or _DU_DEFAULT_PATHS):
        if time.time() - started > time_budget:
            break
        if not os.path.isdir(p):
            continue
        remaining = max(5.0, time_budget - (time.time() - started))
        try:
            r = subprocess.run(['du', '-x', '-k', '-d', '1', p],
                               capture_output=True, text=True,
                               timeout=min(30.0, remaining))
        except Exception:
            continue            # timeout / permission / vanished — skip this path
        # du exits non-zero on any unreadable subdir but still prints the rest;
        # a partial answer is normal and useful — parse stdout regardless.
        entries = _parse_du_kib(r.stdout, p)
        if entries:
            out[p] = entries
    return out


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


def command_argv(cmd):
    """Map a server command string to a macOS argv list, or None if handled
    elsewhere / unknown. Pure — unit-testable on any platform."""
    if cmd == 'reboot':
        return ['shutdown', '-r', '+1']        # needs root (launchd daemon)
    if cmd == 'shutdown':
        return ['shutdown', '-h', '+1']
    if isinstance(cmd, str) and cmd.startswith('exec:'):
        body = cmd[len('exec:'):]
        # v5.0.0 (#F3): strip the optional "to=<seconds>:" per-command timeout prefix.
        import re as _re
        m = _re.match(r'^to=\d{1,5}:(.*)$', body, _re.DOTALL)
        if m:
            body = m.group(1)
        # v7.0.2: strip the server's tag prefix. Certain commands are queued as
        # `#<scope>:<action_id>#<body>` (scope is acme or mitigate) so the
        # server can route the output to a per-action log. The Linux agent has
        # stripped it since v3.0.1; here it went to /bin/sh, where `#` starts a
        # comment — so the whole command became a comment, exited 0, and the
        # operator got a success toast for something that never ran. The tag
        # stays on the reported `cmd` so the server still knows which action
        # the output belongs to.
        _tag = _re.match(r'^#(?:acme|mitigate):[a-zA-Z0-9_-]+#(.*)$', body, _re.DOTALL)
        if _tag:
            body = _tag.group(1)
        return ['/bin/sh', '-c', body]
    # W6-32: patch execution via Homebrew. `upgrade` upgrades all outdated
    # formulae; `upgrade:<name>` upgrades one. Casks are NOT touched by default
    # (never --greedy). No-op-safe if brew isn't installed (rc reflects it).
    if cmd == 'upgrade' or (isinstance(cmd, str) and cmd.startswith('upgrade:')):
        pkg = cmd[len('upgrade:'):].strip() if cmd.startswith('upgrade:') else ''
        brew = _brew_path()
        if not brew:
            return None    # handled in handle_command → clear "brew not found"
        if pkg and re.match(r'^[A-Za-z0-9@._+-]{1,80}$', pkg):
            return [brew, 'upgrade', '--formula', pkg]
        return [brew, 'upgrade', '--formula']
    return None


def _brew_path():
    """Locate the Homebrew binary (Apple-silicon /opt/homebrew, Intel
    /usr/local). Returns the path or ''."""
    for p in ('/opt/homebrew/bin/brew', '/usr/local/bin/brew'):
        if os.path.exists(p):
            return p
    import shutil
    return shutil.which('brew') or ''


def _brew_run_kwargs(brew):
    """subprocess.run keywords that run Homebrew as the account that owns it. {} when nothing needs dropping; None when the owner
    cannot be worked out (the caller does not run brew then).

    7.5.0. Homebrew's files belong to the account that installed it, and the daemon runs as root. A root process that runs a file
    another account can rewrite hands that account root at the next patch check, and Homebrew refuses to run as root anyway
    ("Running Homebrew as root is extremely unsafe"). So the child takes the owner's uid, the file's group and a small
    environment, and none of root's supplementary groups."""
    try:
        if os.geteuid() != 0:
            return {}                      # not root: nothing to hand over, and no way to change account
        st = os.stat(brew)                 # follows a link: /usr/local/bin/brew points into the Homebrew tree
        if st.st_uid == 0:
            return {}                      # root's own install
        if sys.version_info < (3, 9):
            return None                    # subprocess has no user= before 3.9: do not run it as root instead
        import pwd
        pw = pwd.getpwuid(st.st_uid)
    except (OSError, KeyError, ImportError):
        return None
    return {
        'user': st.st_uid, 'group': st.st_gid, 'extra_groups': [st.st_gid],
        'env': {'HOME': pw.pw_dir, 'USER': pw.pw_name, 'LOGNAME': pw.pw_name, 'LANG': 'C',
                'PATH': '/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/local/sbin:/usr/bin:/bin:/usr/sbin:/sbin',
                'HOMEBREW_NO_ANALYTICS': '1', 'HOMEBREW_NO_ENV_HINTS': '1'},
    }


def brew_outdated():
    """W6-32: outdated Homebrew formulae as a packages entry (mirrors the Linux
    apt/dnf shape) so macOS hosts surface on the Patches page. None when brew
    isn't installed."""
    brew = _brew_path()
    if not brew:
        return None
    run_as = _brew_run_kwargs(brew)
    if run_as is None:
        return None
    try:
        r = subprocess.run([brew, 'outdated', '--formula', '--json=v2'],
                           capture_output=True, text=True, timeout=60, **run_as)
        if r.returncode != 0 or not r.stdout.strip():
            return {'manager': 'brew', 'upgradable': 0, 'upgradable_names': []}
        data = json.loads(r.stdout)
        names = [f.get('name', '') for f in (data.get('formulae') or []) if f.get('name')]
        return {'manager': 'brew', 'upgradable': len(names),
                'upgradable_names': names[:100]}
    except Exception:
        return None

# ─── installed software ──────────────────────────────────────────────────────
#
# The application bundles of this Mac (each one's Contents/Info.plist, read with plistlib) and its Homebrew formulae and casks, sent
# to POST /api/packages the way the Linux agent sends the packages of its distribution: a list that has not changed since the last
# one sent is not sent again, and the server's force-scan command (`force_package_scan`, the Scan now and Send list buttons) sends it
# whatever the hash says. The server reads it as a list of applications (pkg_manager `macos`; a row is `macos` for a bundle and
# `brew` for a Homebrew package): the software views show it and the software policy is checked against it. Nothing is matched
# against a vulnerability database.
#
# Read only, and a symlink is never followed out of an application folder: every step down to an Info.plist (the folder, the
# bundle, its Contents, the plist) is opened from the step before it with O_NOFOLLOW, so a bundle that is a symlink to an
# application somewhere else is left out and counted, and one cannot be swapped for a link to /etc between a check and the read.
# Homebrew runs as the account that owns it, never as root (see _brew_run_kwargs), and what it prints is read up to a limit.

PACKAGE_LIST_EVERY = 360        # polls between two looks at the list: about 6 hours at a 60 s poll, as on the Linux agent
MAX_INVENTORY_SEND = 5000       # rows in one report: the server keeps no more than that
MAX_INVENTORY_BYTES = 1500000   # bytes of one report: the web server refuses a request over 2 MB
MAX_INVENTORY_FIELD = 200       # characters of a name, a version or an identifier: the server keeps no more
_PKG_HASH_FILE = 'pkg_hash'     # in the data directory: the hash of the list that was sent last
_inventory_cfg = {'force': False}   # the server's one-shot "send the list now", set by the heartbeat answer
_inventory_state = {'cut': False}   # whether the list being collected leaves out rows that exist: a walk that ran out of its budget, a report that holds no more

_USERS_DIR = '/Users'
MAX_USER_FOLDERS = 200          # accounts under /Users whose Applications folder is read
MAX_APP_ENTRIES = 5000          # entries of one folder that are looked at
MAX_PLIST_BYTES = 1024 * 1024   # an Info.plist is a few KB; one over a megabyte is not read
APP_SCAN_SECONDS = 25           # seconds the walk of all the application folders may take, together
APP_SCAN_PLIST_BYTES = 12 * 1024 * 1024   # bytes of Info.plist files the walk may read, together: the files of a Mac with hundreds of applications add up to a few megabytes
APP_SCAN_BUNDLES = 5000         # bundles the walk may look at, all folders together: a report holds no more rows than that
APP_SCAN_ENTRIES = 100000       # directory entries the walk may look at, all folders together
APP_LISTING_READ = 50000        # entries read from one folder before it is sorted and cut to MAX_APP_ENTRIES: a person can put millions in their own
BREW_TIMEOUT = 60               # seconds `brew list` may take
MAX_BREW_BYTES = 512 * 1024     # bytes of `brew list` output that are read: the list of a large Homebrew is a few tens of KB
_DIR_OPEN = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0)
_FILE_OPEN = os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_NOFOLLOW', 0) | getattr(os, 'O_CLOEXEC', 0)


def _application_folders():
    """The folders this Mac keeps applications in: the system's and the shared one, ~/Applications of the account the agent runs
    as and the Applications folder of every account under /Users (the agent runs as root under launchd, whose ~ holds none)."""
    folders = ['/Applications', '/System/Applications', os.path.expanduser('~/Applications')]
    try:
        users = sorted(os.listdir(_USERS_DIR))
    except OSError:
        users = []
    for name in [u for u in users if not u.startswith('.') and u not in ('Shared', 'Guest')][:MAX_USER_FOLDERS]:
        folders.append(os.path.join(_USERS_DIR, name, 'Applications'))
    out = []
    for folder in folders:
        if folder not in out:
            out.append(folder)
    return out


class _AppScan:
    """What one walk of the application folders may spend, all of them together, and what it found. The person who owns an Applications folder decides how many bundles it holds and how
    large their property lists are, so each of these has a limit, and the walk says when it stopped at one (`cut`)."""

    def __init__(self):
        self.deadline = time.monotonic() + APP_SCAN_SECONDS
        self.plist_bytes = APP_SCAN_PLIST_BYTES
        self.bundles = APP_SCAN_BUNDLES
        self.entries = APP_SCAN_ENTRIES
        self.rows = []                  # a small row for each bundle read: the property list itself is dropped as soon as it has been read
        self.left_out = 0
        self.account_folder = False     # whether the folder being walked is an account's own
        self.cut = False

    def spent(self):
        """True, and the walk is cut, once one of the limits is used up."""
        if self.bundles <= 0 or self.plist_bytes <= 0 or self.entries <= 0 or time.monotonic() > self.deadline:
            self.cut = True
            return True
        return False


def _is_account_folder(folder):
    """Whether an application folder is an account's own, which that person can write: /Users/<name>/Applications, and ~/Applications of the account the agent runs as when it is
    not root. The system's folder and the shared one are written by an administrator only. A row of an account's folder is marked, and a rule that needs an application is not
    met by it."""
    path = os.path.normpath(folder)
    parts = path.split(os.sep)
    if len(parts) >= 3 and parts[-1] == 'Applications' and parts[-3] == os.path.basename(os.path.normpath(_USERS_DIR)):
        return True
    return os.geteuid() != 0 and path == os.path.normpath(os.path.expanduser('~/Applications'))


def _read_info_plist(parent_fd, name, scan):
    """The parsed Contents/Info.plist of the bundle `name` inside the folder open as `parent_fd`, or None when there is none, when
    it is over MAX_PLIST_BYTES or when it does not parse (a binary and an XML list both do). A bundle, a Contents folder or a plist
    that is a symlink is not followed, and a FIFO named Info.plist is opened without waiting for a writer. What is read is charged
    to `scan`."""
    app_fd = contents_fd = plist_fd = None
    try:
        app_fd = os.open(name, _DIR_OPEN, dir_fd=parent_fd)
        contents_fd = os.open('Contents', _DIR_OPEN, dir_fd=app_fd)
        plist_fd = os.open('Info.plist', _FILE_OPEN, dir_fd=contents_fd)
        size = os.fstat(plist_fd).st_size
        if size > MAX_PLIST_BYTES:
            return None
        scan.plist_bytes -= size
        parsed = plistlib.loads(os.read(plist_fd, MAX_PLIST_BYTES + 1))     # a FIFO or a folder named Info.plist reads as nothing
        return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None
    finally:
        for fd in (plist_fd, contents_fd, app_fd):
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    pass


def _scan_open_folder(folder_fd, scan, depth):
    """Add a row to `scan` for each application bundle in the folder open as `folder_fd`, and in the folders inside it down to `depth`
    levels. A bundle with no readable Info.plist, a symlink and a file named like one are counted in `scan.left_out`. A bundle is not
    entered, and a symlinked folder is not followed. A folder with more entries than MAX_APP_ENTRIES is read as far as that, by name,
    and the walk is cut; so is a folder too long to be read to its end, and so is a walk that one of the limits of `scan` stops."""
    names = []
    try:
        with os.scandir(folder_fd) as listing:
            for entry in listing:
                if len(names) >= APP_LISTING_READ:
                    scan.cut = True
                    break
                names.append(entry.name)
    except OSError:
        return
    scan.entries -= len(names)
    names.sort()
    if len(names) > MAX_APP_ENTRIES:
        scan.cut = True
        names = names[:MAX_APP_ENTRIES]
    for name in names:
        if scan.spent():
            return
        if name.endswith('.app'):
            scan.bundles -= 1
            plist = _read_info_plist(folder_fd, name, scan)
            if plist is None:
                scan.left_out += 1
                continue
            row = _app_row(name[:-4], plist)
            plist = None                # a parsed property list takes about nine times its size: it goes now, not at the end of the walk
            if not row['name']:
                scan.left_out += 1
                continue
            if scan.account_folder:
                row['in_user_folder'] = True
            scan.rows.append(row)
        elif depth > 1 and not name.startswith('.'):
            try:
                sub_fd = os.open(name, _DIR_OPEN, dir_fd=folder_fd)      # O_DIRECTORY and O_NOFOLLOW: a file, a FIFO and a symlink are refused
            except OSError:
                continue
            try:
                _scan_open_folder(sub_fd, scan, depth - 1)
            finally:
                os.close(sub_fd)


def _app_row(folder_name, plist):
    """One row of the list for a bundle: the name is CFBundleDisplayName, else CFBundleName, else the name of the folder; the
    version is CFBundleShortVersionString, else CFBundleVersion; the identifier (com.apple.Safari) is CFBundleIdentifier. A value
    that is not text, or is blank, is not used."""
    def text(*keys):
        for key in keys:
            value = plist.get(key)
            if isinstance(value, str) and value.strip():
                return value.strip()
        return ''
    row = {'name': (text('CFBundleDisplayName', 'CFBundleName') or folder_name.strip())[:MAX_INVENTORY_FIELD],
           'version': text('CFBundleShortVersionString', 'CFBundleVersion')[:MAX_INVENTORY_FIELD],
           'manager': 'macos'}
    ident = text('CFBundleIdentifier')[:MAX_INVENTORY_FIELD]
    if ident:
        row['id'] = ident
    return row


def collect_installed_applications():
    """([row, ...], skipped): the applications of this Mac, from /Applications, /System/Applications and the Applications folder of
    each account, down to one level of folders inside each (Utilities, a vendor's folder). `skipped` counts the bundles left out
    (see _scan_open_folder). One app that two folders hold is one row, and the row is the system's when the system's folder holds it;
    a row that only an account's own folder holds is marked `in_user_folder`. ([], 0) when there are none, as on a host that is not a Mac.

    The walk spends one budget for all the folders (APP_SCAN_*): when it runs out, or a folder is cut, the list leaves out bundles that exist,
    and `_inventory_state['cut']` says so."""
    scan = _AppScan()
    for folder in _application_folders():
        if scan.spent():
            break
        try:
            root_fd = os.open(folder, _DIR_OPEN)
        except OSError:
            continue
        scan.account_folder = _is_account_folder(folder)
        try:
            _scan_open_folder(root_fd, scan, 2)
        finally:
            os.close(root_fd)
    kept = {}
    for row in scan.rows:
        ident = (row['name'].lower(), row['version'], row.get('id', ''))
        have = kept.get(ident)
        if have is None or (have.get('in_user_folder') and not row.get('in_user_folder')):
            kept[ident] = row
    rows = sorted(kept.values(), key=lambda r: (r['name'].lower(), r['version'], r.get('id', '')))
    _inventory_state['cut'] = _inventory_state['cut'] or scan.cut
    return rows, scan.left_out


def _run_capped(argv, timeout, cap, **kwargs):
    """The first `cap` bytes of what a command prints, as text; None when it cannot be started, does not finish in `timeout`
    seconds, exits with an error or prints more than `cap` bytes (it is killed then, with whatever it started). A list that is cut
    is never returned: its missing end would read as packages that are not installed."""
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                start_new_session=True, **kwargs)
    except (OSError, ValueError, TypeError, subprocess.SubprocessError):
        return None
    killed = []

    def kill():
        if proc.poll() is None:
            killed.append(True)
            try:
                os.killpg(proc.pid, signal.SIGKILL)      # the command and what it started: its own session, so its own group
            except OSError:
                proc.kill()
    timer = threading.Timer(timeout, kill)
    timer.start()
    too_long = False
    try:
        data = proc.stdout.read(cap + 1)
        too_long = len(data) > cap
        if too_long:
            kill()
        proc.wait()
    except Exception:
        kill()
        proc.wait()
        return None
    finally:
        timer.cancel()
        try:
            proc.stdout.close()
        except OSError:
            pass
    if too_long or killed or proc.returncode != 0:
        return None
    return data.decode('utf-8', 'replace')


def collect_brew_packages():
    """[row, ...] of the Homebrew formulae and casks installed, one row for each version kept (`brew list --versions`).

    [] when Homebrew is not installed, or when the agent cannot run it as the account that owns it (see _brew_run_kwargs). None
    when it is installed and its list could not be read: it timed out, failed, or printed more than MAX_BREW_BYTES. The caller then
    sends no list at all that round, because a list without the Homebrew rows would take them from the server's copy as if they had
    been removed."""
    brew = _brew_path()
    if not brew:
        return []
    run_as = _brew_run_kwargs(brew)
    if run_as is None:
        return []
    rows = []
    for kind in ('--formula', '--cask'):
        text = _run_capped([brew, 'list', kind, '--versions'], BREW_TIMEOUT, MAX_BREW_BYTES, **run_as)
        if text is None:
            return None
        lines = text.splitlines()
        if len(lines) > MAX_INVENTORY_SEND:
            _inventory_state['cut'] = True
        for line in lines[:MAX_INVENTORY_SEND]:
            parts = line.split()
            if not parts or len(parts[0]) > MAX_INVENTORY_FIELD:
                continue
            versions = parts[1:] or ['']
            if len(versions) > 20:
                _inventory_state['cut'] = True
            for version in versions[:20]:
                rows.append({'name': parts[0], 'version': version[:MAX_INVENTORY_FIELD], 'manager': 'brew'})
    return rows


def collect_software_inventory():
    """(pkg_manager, [row, ...], skipped) of what this host reports to POST /api/packages: its applications and, when Homebrew is
    installed, its Homebrew packages. No rows when Homebrew is installed and cannot be read (see collect_brew_packages)."""
    brew = collect_brew_packages()
    if brew is None:
        log.warning('Homebrew is installed and its list could not be read: the software list is not sent this time')
        return 'macos', [], 0
    apps, skipped = collect_installed_applications()
    rows = sorted(apps + brew, key=lambda r: (r['name'].lower(), r['version'], r['manager'], r.get('id', '')))
    return 'macos', rows, skipped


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


def _exec_timeout_override(cmd):
    """v5.0.0 (#F3): parse the optional exec:to=<seconds>: prefix → clamped int or None."""
    import re as _re
    if isinstance(cmd, str) and cmd.startswith('exec:'):
        m = _re.match(r'^to=(\d{1,5}):', cmd[len('exec:'):])
        if m:
            return max(1, min(int(m.group(1)), 3600))
    return None


def _http_get_json(url, timeout=HTTP_TIMEOUT):
    """GET a JSON body over HTTPS via the no-redirect opener (token-free)."""
    if not url.startswith('https://'):
        raise ValueError(f"Server URL must use HTTPS, got: {url[:32]}")
    req = urllib.request.Request(url, headers={'User-Agent': f'RemotePower-Mac/{VERSION}'})
    with _OPENER.open(req, timeout=timeout) as resp:
        return json.loads(resp.read(MAX_JSON_RESP).decode('utf-8'))


def _http_get_bytes(url, timeout=90):
    """GET raw bytes over HTTPS via the no-redirect opener (token-free)."""
    if not url.startswith('https://'):
        raise ValueError(f"Server URL must use HTTPS, got: {url[:32]}")
    req = urllib.request.Request(url, headers={'User-Agent': f'RemotePower-Mac/{VERSION}'})
    with _OPENER.open(req, timeout=timeout) as resp:
        return resp.read(MAX_DOWNLOAD)


# Set by a successful _self_update(); the run loop re-execs into the NEW file
# only AFTER the update's cmd_output has been reported to the server.
_RESTART_AFTER_REPORT = [False]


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
    """v6.3.0: download + sha256-verify + atomically install a fresh mac agent.

    Mirrors the Windows agent's flow against /api/agent/mac/{version,download}.
    sha256 over HTTPS with a no-redirect opener says the download arrived
    intact; a detached signature from a pinned release.pub says who built it,
    and v7.0.2 wires that here — it was the one agent of three without it.
    rc 0 only on a verified install or an already-current no-op. The process
    re-execs into the new file after reporting, so launchd KeepAlive
    supervision (or a manual --run) continues.
    """
    if _audit_mode():
        return {'cmd': 'update', 'output': 'audit (read-only) mode: self-update refused', 'rc': 126}
    creds = load_creds()
    server = (creds.get('server_url') or '').rstrip('/')
    if not server:
        return {'cmd': 'update', 'output': 'no server URL on record', 'rc': 1}
    try:
        info = _http_get_json(f'{server}/api/agent/mac/version', timeout=15)
    except Exception as e:
        return {'cmd': 'update', 'output': f'version check failed: {e}', 'rc': 1}
    remote_sha = (info.get('sha256') or '').strip().lower()
    remote_ver = info.get('version') or '?'
    if not remote_sha:
        return {'cmd': 'update', 'output': 'server publishes no macOS agent — nothing to update', 'rc': 0}

    # v7.0.2: never auto-downgrade, matching the Linux agent. The trigger is
    # hash drift, so an agent pointed at a rolled-back or stale server would
    # otherwise walk itself backwards and lose fixes.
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
    local_sha = self_sha256().lower()
    import hmac as _hmac
    if local_sha and _hmac.compare_digest(local_sha, remote_sha):
        return {'cmd': 'update', 'output': f'already current (v{VERSION})', 'rc': 0}
    try:
        data = _http_get_bytes(f'{server}/api/agent/mac/download', timeout=90)
    except Exception as e:
        return {'cmd': 'update', 'output': f'download failed: {e}', 'rc': 1}
    actual_sha = hashlib.sha256(data).hexdigest().lower()
    if not _hmac.compare_digest(actual_sha, remote_sha):
        return {'cmd': 'update',
                'output': f'sha256 mismatch (got {actual_sha[:12]}…, expected {remote_sha[:12]}…) '
                          '— refusing to install', 'rc': 1}

    # v7.0.2: signature gate, fail-closed — the same three steps the Windows
    # agent has run since v6.2.0. The sha256 above comes from the server, so it
    # proves the download was not mangled in transit and nothing about who built
    # it; only the detached signature does that.
    pubkey = _release_pubkey_mac()
    pq_pub = _release_mldsa_pubkey_mac()        # 8.0.3: None = not pinned; b'' = pinned but unusable (fails closed)
    if not pubkey and pq_pub is None and _require_signed_updates_mac():
        return {'cmd': 'update',
                'output': 'require-signed-updates is set but no release.pub or release-mldsa.pub is pinned — '
                          'refusing an unsigned update', 'rc': 1}
    if pq_pub is None and _require_pq_signatures_mac():
        return {'cmd': 'update',
                'output': 'require-pq-signatures is set but no release-mldsa.pub is pinned — refusing the update', 'rc': 1}
    if pubkey or pq_pub is not None:
        try:
            sig_obj = _http_get_json(f'{server}/api/agent/mac/signature', timeout=15)
            sig_text = (sig_obj or {}).get('signature', '')
            pq_sig_text = (sig_obj or {}).get('mldsa_signature', '')
        except Exception as e:
            return {'cmd': 'update',
                    'output': f'signature required but unavailable: {e}', 'rc': 1}
        if pubkey:
            ok, detail = _verify_detached_sig_mac(data, sig_text, pubkey)
            if not ok:
                return {'cmd': 'update',
                        'output': f'signature verification FAILED ({detail}) — refusing', 'rc': 1}
        if pq_pub is not None:
            ok, detail = _verify_pq_sig_mac(data, pq_sig_text, pq_pub, PQ_CTX_RELEASE)
            if not ok:
                return {'cmd': 'update',
                        'output': f'ML-DSA-87 signature verification FAILED ({detail}) — refusing', 'rc': 1}
        # 7.4.9: the release is signed for ever, so a server an attacker holds could hand back an older one that still verifies.
        # The version inside the verified bytes counts, not the one the server advertises; a host's own file allows a rollback.
        _offered = _embedded_version(data)
        if _is_downgrade(VERSION, _offered) and not os.path.exists('/etc/remotepower/allow-downgrade'):
            return {'cmd': 'update',
                    'output': f'the signed release is v{_offered}, older than the running v{VERSION} — refusing '
                              '(touch /etc/remotepower/allow-downgrade on this host to allow a rollback)', 'rc': 1}

    self_path = os.path.abspath(__file__)
    try:
        tmp = self_path + '.rp-new'
        with open(tmp, 'wb') as f:
            f.write(data)
        # 7.4.9: 0o755, as the installer sets it and as the Linux agent's self-update does. A comment here said 0o700 matched the
        # Linux agent, which it did not, so the first self-update changed a 0755 binary to 0700. The binary is public (the server
        # hands it to anyone) and runs from a directory only root can write; the mode is not what protects it.
        os.chmod(tmp, 0o755)  # nosec B103: the agent is a public file that has to be executable
        os.replace(tmp, self_path)   # atomic on APFS
    except Exception as e:
        try:
            os.unlink(self_path + '.rp-new')    # 7.5.0: a half-written copy is not left on a disk that is already short of room
        except OSError:
            pass
        return {'cmd': 'update', 'output': f'install write failed: {e}', 'rc': 1}
    _RESTART_AFTER_REPORT[0] = True
    return {'cmd': 'update',
            'output': f'updated v{VERSION} → v{remote_ver} (sha {actual_sha[:12]}…); '
                      'restarting into the new agent after this report', 'rc': 0}


def handle_command(cmd):
    if not cmd:
        return None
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
    if cmd == 'update':
        # v6.3.0: real self-update (was an honest rc:1 "not implemented" stub;
        # the v6.2.0 bug before THAT reported rc:0 while installing nothing).
        return _self_update()
    # v6.4.0: conditional reboot for patch policies. On macOS the agent's
    # `upgrade` is Homebrew, and brew upgrades never require a restart — OS
    # updates go through softwareupdate, which manages its own. So "reboot if
    # required" honestly never reboots here; the explicit `reboot` command
    # remains for operators who want one regardless.
    if cmd == 'reboot-if-required':
        return {'cmd': cmd,
                'output': 'no reboot required (brew upgrades never need one) — skipped',
                'rc': 0}
    argv = command_argv(cmd)
    if argv is None:
        # W6-32: an upgrade command with no brew installed → a clear message.
        if cmd == 'upgrade' or cmd.startswith('upgrade:'):
            return {'cmd': cmd, 'output': 'Homebrew is not installed on this host', 'rc': 1}
        return {'cmd': cmd, 'output': f'unsupported command: {cmd}', 'rc': 1}
    try:
        is_exec = cmd.startswith('exec:')
        is_upgrade = cmd == 'upgrade' or cmd.startswith('upgrade:')   # W6-32: slow
        _to = _exec_timeout_override(cmd) if is_exec else (1800 if is_upgrade else None)
        run_as = {}
        if is_upgrade:
            run_as = _brew_run_kwargs(argv[0])      # 7.5.0: Homebrew runs as its owner, not as root
            if run_as is None:
                return {'cmd': cmd, 'rc': 1,
                        'output': 'cannot tell which account owns Homebrew, so it was not run as root'}
        r = subprocess.run(argv, capture_output=True, text=True,
                           timeout=_to or (EXEC_TIMEOUT if is_exec else 30), **run_as)
        out = ((r.stdout or '') + (r.stderr or '')).strip()[:MAX_OUTPUT]
        return {'cmd': cmd, 'output': out or '(no output)', 'rc': r.returncode}
    except subprocess.TimeoutExpired:
        return {'cmd': cmd, 'output': 'command timed out', 'rc': 124}
    except Exception as e:
        return {'cmd': cmd, 'output': f'error: {e}', 'rc': 1}


def _post_json(url, payload, timeout=HTTP_TIMEOUT):
    # v4.4.0 (SECURITY): refuse non-HTTPS — otherwise the device token and all
    # command output travel in cleartext and a MITM can inject commands the
    # agent executes as root. Mirrors the Linux agent's guard.
    if not url.startswith('https://'):
        raise ValueError(f"Server URL must use HTTPS, got: {url[:32]}")
    data = json.dumps(payload).encode('utf-8')
    req = urllib.request.Request(url, data=data, method='POST',
                                 headers={'Content-Type': 'application/json',
                                          'User-Agent': f'RemotePower-Mac/{VERSION}'})
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            return json.loads(resp.read(MAX_JSON_RESP).decode('utf-8'))
    except urllib.error.HTTPError as e:
        # Surface the server's JSON {"error": "..."} instead of a raw HTTPError
        # traceback — enrollment 400/403s are operator-actionable.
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


def build_heartbeat(creds, poll_count, pending_output=None):
    """Assemble the heartbeat payload. Pure (no network) — unit-testable."""
    payload = {
        'device_id':    creds.get('device_id', ''),
        'token':        creds.get('token', ''),
        'ip':           get_local_ip(),
        'os':           get_os_info(),
        'version':      VERSION,
        'agent_sha256': self_sha256(),
        'agent_release_pins': _release_pins_mac(),
    }
    global _force_sysinfo
    if poll_count <= 1 or poll_count % 12 == 0 or _force_sysinfo:
        payload['sysinfo'] = collect_sysinfo()
        _force_sysinfo = False   # v6.4.0: one-shot force_package_scan consumed
    # 8.0.2: what this Mac is and the version of its firmware, on the cadence of the system information (the server stores it with the hardware of the other hosts).
    if poll_count <= 1 or poll_count % 12 == 0:
        try:
            hw = get_hardware_inventory()
            if hw:
                payload['hardware'] = hw
        except Exception:
            pass
    # v6.4.1: agent-side custom checks. Evaluated every beat (they are the
    # health signal, so the sysinfo cadence would be too slow) and reported
    # under sysinfo, which is where the server's Checks engine reads them —
    # so a beat that carries results must carry a sysinfo dict to put them in.
    #
    # v6.4.2: that dict is a PARTIAL update, and it must say so. The server's
    # ingest replaces dev['sysinfo'] wholesale, so an unflagged one-key dict
    # wiped the stored record — uptime, platform, kernel, mounts,
    # listening_ports, network, every cpu/mem/disk percentage — on 11 of every
    # 12 beats for any Mac with a check assigned. The host's Checks page
    # collapsed from 14 rows to 2, so a filling disk or a world-exposed port
    # reported nothing wrong ~92% of the time. `sysinfo_partial` tells the
    # server to merge over the previous record instead of replacing it, which
    # keeps BOTH properties: results every beat, and a complete record.
    if _watched_agent_checks:
        try:
            results = eval_agent_checks(_watched_agent_checks)
            if results:
                _full = 'sysinfo' in payload
                payload.setdefault('sysinfo', {})['custom_check_results'] = results
                if not _full:
                    payload['sysinfo_partial'] = True
        except Exception:
            pass
    # v6.4.1: config-drift report on the sysinfo cadence (hashing is the
    # expensive part, and a watched file changing between beats still shows up).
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
    # v6.4.1: watched-service states, on the same slower cadence as sysinfo
    # (matches the Windows agent; a service dying between beats still shows up
    # on the next sampled beat, and the server's flap detection is delta-based).
    if _watched_services and (poll_count <= 1 or poll_count % 12 == 0):
        try:
            svcs = get_services(_watched_services)
            if svcs:
                payload['services'] = svcs
        except Exception:
            pass
    # v6.4.0: backup-freshness reporting when the server pushed monitors.
    if _backup_monitors:
        try:
            payload['backup_status'] = collect_backup_status(_backup_monitors)
        except Exception:
            pass
    # v6.4.1: du top-consumers, opt-in, ~12h or on demand (parity with Linux).
    if _du_cfg['on'] and (_du_cfg['force']
                          or time.time() - _load_du_scan_ts() >= DU_SCAN_INTERVAL_S):
        try:
            _du = collect_disk_usage(_du_cfg.get('paths'))
            if _du:
                payload['disk_usage'] = _du
            # Stamp on every real attempt (not only success), like the pii
            # scan — a host with nothing to report must not rescan every beat.
            _save_du_scan_ts(time.time())
        except Exception as _e:
            log.debug('du scan error: %s', _e)
        _du_cfg['force'] = False
    # v6.4.1: custom monitoring scripts, on their own cadence (every 5th poll,
    # like the Linux agent). Results are held until a beat carries them so a
    # failed POST doesn't lose a run.
    global _pending_script_results
    if _custom_scripts and poll_count > 1 and poll_count % CUSTOM_SCRIPT_EVERY == 0:
        try:
            _pending_script_results.update(run_custom_scripts(_custom_scripts))
        except Exception as _e:
            log.debug('custom script run error: %s', _e)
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
    _sec_due = (time.time() - _load_secrets_scan_ts()) >= SECRETS_SCAN_INTERVAL_S
    if _secrets_cfg.get('on') and (_sec_due or _secrets_cfg.get('force')):
        try:
            payload['secret_findings'] = collect_secret_findings(_secrets_cfg.get('paths'))
            _save_secrets_scan_ts(time.time())
        except Exception:
            pass
        _secrets_cfg['force'] = False
    # v6.4.1: PII inventory, on a persisted wall-clock due-time (never a
    # poll_count modulo — that resets on every restart, so a restart-churny host
    # would never scan; the v6.1.2 image-scan bug).
    _pii_due = (time.time() - _load_pii_scan_ts()) >= PII_SCAN_INTERVAL_S
    if _pii_cfg.get('on') and (_pii_due or _pii_cfg.get('force')):
        try:
            payload['pii_findings'] = collect_pii_findings(_pii_cfg.get('paths'))
            _save_pii_scan_ts(time.time())
        except Exception as _e:
            log.debug('pii scan error: %s', _e)
        _pii_cfg['force'] = False
    # v6.3.1: one-shot hail-mary log sweep (operator "Diagnose from logs").
    if _log_sweep_cfg.get('force'):
        try:
            payload['log_sweep'] = collect_log_sweep()
        except Exception:
            pass
        _log_sweep_cfg['force'] = False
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
    save_creds({'server_url': server, 'device_id': resp['device_id'],
                'token': resp['token'], 'poll_interval': DEFAULT_POLL})
    return resp


def heartbeat_once(creds, poll_count, pending_output=None):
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
        # v6.3.1: signed-command gate (opt-in, fail-closed); refusal is
        # reported as command output so the operator sees why nothing ran.
        if cmd and (_require_signed_commands_mac() or _require_pq_signatures_mac()):
            _ok, _detail = _command_sig_ok_mac(
                cmd, resp.get('command_sig'), resp.get('command_sig_ts'),
                creds.get('device_id', ''), pq_sig=resp.get('command_sig_pq'))
            if not _ok:
                new_pending = {'cmd': cmd, 'rc': 126,
                               'output': ('refused: require-signed-commands is '
                                          f'set and verification failed ({_detail})')}
                cmd = None
        if cmd:
            new_pending = handle_command(cmd)
        _secrets_cfg['on'] = bool(resp.get('secrets_scan_enabled'))
        _ssp = resp.get('secrets_scan_paths')
        _secrets_cfg['paths'] = _ssp if isinstance(_ssp, list) and _ssp else None
        if resp.get('force_secrets_scan'):
            _secrets_cfg['force'] = True   # one-shot "Scan now" from the server
        # v6.3.1: one-shot hail-mary log sweep, acted on next heartbeat.
        if resp.get('force_log_sweep'):
            _log_sweep_cfg['force'] = True
        # v6.4.0: cross-platform flag parity (were silently dropped).
        global _force_sysinfo, _backup_monitors, _watched_agent_checks, _watched_files
        if resp.get('force_package_scan'):
            _force_sysinfo = True   # refresh sysinfo (incl. brew outdated) next beat
            _inventory_cfg['force'] = True   # and send the installed-software list, whatever its hash says
        if resp.get('force_sysinfo'):
            _force_sysinfo = True   # v7.4.6 (#56): an alert was resolved by hand: report now
        _bm = resp.get('backup_monitors')
        if isinstance(_bm, list):
            _backup_monitors = _bm
        # v6.4.1: agent-side checks + the config-drift watch list.
        _ac = resp.get('agent_checks')
        if isinstance(_ac, list):
            _watched_agent_checks = [c for c in _ac
                                     if isinstance(c, dict) and c.get('id')][:100]
        _wf = resp.get('watched_files')
        if isinstance(_wf, list):
            _watched_files = [str(f) for f in _wf if str(f).strip()][:MAX_DRIFT_FILES]
        # v6.4.1: watched services (launchd labels) — parity with Linux/Windows.
        global _watched_services
        _sw = resp.get('services_watched')
        if isinstance(_sw, list):
            _watched_services = [str(s) for s in _sw if str(s).strip()][:50]
        # v6.4.1: log_watch file-path rules — tail the named files. Unit rules
        # are ignored on purpose (no journald here).
        global _log_watch_paths
        _lw = resp.get('log_watch')
        if isinstance(_lw, list):
            _log_watch_paths = [str(r.get('path')) for r in _lw
                                if isinstance(r, dict) and r.get('path')][:20]
        # v6.4.1: PII inventory scan config (mirrors the secrets-scan trio).
        _pii_cfg['on'] = bool(resp.get('pii_scan_enabled'))
        _psp = resp.get('pii_scan_paths')
        _pii_cfg['paths'] = _psp if isinstance(_psp, list) and _psp else None
        if resp.get('force_pii_scan'):
            _pii_cfg['force'] = True   # one-shot "Scan now" from the server
        # v6.4.1: du-scan config trio (parity with Linux).
        _du_cfg['on'] = bool(resp.get('du_scan_enabled'))
        _dsp = resp.get('du_scan_paths')
        _du_cfg['paths'] = _dsp if isinstance(_dsp, list) and _dsp else None
        if resp.get('force_du_scan'):
            _du_cfg['force'] = True    # one-shot "Scan now" from the server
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
        if _cs and _require_signed_commands_mac():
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
        if resp.get('force_agent_upgrade'):
            # Same self-update path as the `update` command; report the result
            # back on the next beat so the operator sees it took.
            try:
                new_pending = _self_update()
            except Exception as _e:
                new_pending = {'cmd': 'force_agent_upgrade',
                               'output': f'self-update failed: {_e}', 'rc': 1}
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
    return resp, new_pending


def run():
    poll_count = 0
    pending = None
    # v6.4.1: launchd's crash-output file is bounded too. Checked at startup and
    # hourly — a getsize() on a normally-empty file is free, and the alternative
    # is the unbounded growth this whole change exists to stop.
    if _trim_boot_log():
        log.info('truncated oversized %s', BOOT_LOG_FILE)
    while True:
        creds = load_creds()
        if not creds.get('device_id'):
            log.error('not enrolled — run with --enroll first')
            return 1
        poll_count += 1
        if poll_count % 60 == 0 and _trim_boot_log():
            log.info('truncated oversized %s', BOOT_LOG_FILE)
        sent = pending
        _resp = None
        try:
            _resp, pending = heartbeat_once(creds, poll_count, pending)
            # v6.3.0: a successful self-update swapped the file on disk; once
            # its result has been REPORTED (it was `sent` this iteration),
            # re-exec into the new file. Works under launchd KeepAlive and a
            # manual --run alike — execv replaces this process in place.
            if _RESTART_AFTER_REPORT[0] and sent and sent.get('cmd') == 'update':
                log.info('update installed — re-exec into the new agent')
                os.execv(sys.executable,
                         [sys.executable, os.path.abspath(__file__)] + sys.argv[1:])
        except Exception as e:
            log.warning('heartbeat error: %s', e)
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
        time.sleep(delay)



def _not_enrolled_message():
    prog = os.path.basename(sys.argv[0]) or 'remotepower-agent-mac.py'
    return ('This host is not enrolled yet. Enroll it first:\n'
            f'  sudo {prog} --enroll --server https://your-server --pin 123456')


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
        description='RemotePower minimal macOS agent',
        epilog='First run:  sudo remotepower-agent-mac.py --enroll --server https://rp.example.com --pin 123456\n'
               'Then:       sudo remotepower-agent-mac.py --run   (install-macos.sh sets this up under launchd)',
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--enroll', action='store_true',
                    help='enroll this host with the server (needs --server and --pin or --token)')
    ap.add_argument('--server', help='RemotePower server address, for example https://rp.example.com (HTTPS only)')
    ap.add_argument('--pin', help='6-digit enrollment PIN, from Enroll host in the dashboard')
    ap.add_argument('--token', help='enrollment token, from Enroll host in the dashboard (a 6-digit PIN goes in --pin)')
    ap.add_argument('--name', help='display name for this host (default: its host name)')
    ap.add_argument('--run', action='store_true', help='run in this terminal: send heartbeats until stopped')
    ap.add_argument('--once', action='store_true', help="send one heartbeat, print the server's answer and exit")
    ap.add_argument('--version', action='store_true', help='print the agent version and exit')
    a = ap.parse_args(argv)
    # 7.5.0: the PIN and the token may come from the environment, so an installer need not put them on a command line, where any
    # local account can read them in the process list for the seconds enrolment takes. An argument still wins.
    a.pin = a.pin or os.environ.get('REMOTEPOWER_ENROLL_PIN', '').strip() or None
    a.token = a.token or os.environ.get('REMOTEPOWER_ENROLL_TOKEN', '').strip() or None
    if a.version:
        print(VERSION)
        return 0
    if a.enroll:
        if not a.server or not (a.pin or a.token):
            ap.error('--enroll needs --server and --pin (or --token)')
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
        resp, _ = heartbeat_once(load_creds(), 1)
        print(json.dumps(resp, indent=2))
        return 0
    if a.run:
        return run() or 0
    ap.print_help()
    return 0


if __name__ == '__main__':
    sys.exit(main())
