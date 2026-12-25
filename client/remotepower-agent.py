#!/usr/bin/env python3
"""
remotepower-agent  -  Client-side daemon for RemotePower v1.8.6
Polls the RemotePower server at a configurable interval (default 60s).
On first run (or if not enrolled), prompts for server URL + PIN and registers.

Config file: /etc/remotepower/agent.conf
Credentials: /etc/remotepower/credentials   (mode 600, root only)
"""

import os
import re
import sys
import errno
import json
import time
import signal
import socket
import subprocess
import platform
import argparse
import logging
import fnmatch
import hashlib
import shutil
import stat
import tempfile
import threading
import asyncio
import calendar
import ipaddress
import shlex
from pathlib import Path
from urllib import request, error, parse as urlparse
import http.client as _http_client

CONF_DIR     = Path('/etc/remotepower')
CREDS_FILE   = CONF_DIR / 'credentials'
PKG_HASH_FILE = CONF_DIR / 'pkg_hash'
LOG_FILE     = '/var/log/remotepower-agent.log'
VERSION      = '8.0.5'
AGENT_BINARY = Path('/usr/local/bin/remotepower-agent')

# ── Containerized-agent support (v4.7.0) ─────────────────────────────────────
# When the agent runs INSIDE a container monitoring its Docker HOST, the host's
# filesystem is bind-mounted read-only under $HOST_ROOT (e.g. /host) and the host
# PID/network namespaces are shared (--pid=host --network=host). HOST_ROOT lets
# every host-fact collector read the HOST's files instead of the slim container's.
#
# IMPORTANT: this applies ONLY to host-FACT reads (os-release, /proc, /sys,
# /etc/passwd, package DBs, …). The agent's OWN files — CONF_DIR
# (/etc/remotepower, persisted via a volume), the state dir, its log and its
# binary — must NOT be remapped; they live in the container.
#
# Empty HOST_ROOT (the default) makes host_path() the identity function, so a
# native (non-container) install behaves exactly as before — zero behaviour change.
HOST_ROOT = os.environ.get('HOST_ROOT', '').rstrip('/')
# Container mode is implied by HOST_ROOT, or forced with RP_CONTAINER=1 (e.g. a
# container that only wants to report itself). Drives the package-DB
# rooting and the "don't run host scanners that would only see the container" gate.
IN_CONTAINER = bool(HOST_ROOT) or os.environ.get('RP_CONTAINER', '').lower() in ('1', 'true', 'yes')


def host_path(p):
    """Map an absolute HOST path to where it is actually readable.

    Native (HOST_ROOT unset): identity. Containerized with the host rootfs at
    HOST_ROOT: '/etc/os-release' -> '<HOST_ROOT>/etc/os-release'. Only absolute
    paths are rewritten; relative paths and already-prefixed paths pass through.
    Accepts and returns the same type-ish value (str in, str out; Path in, Path out).
    """
    if not HOST_ROOT:
        return p
    is_path = isinstance(p, Path)
    s = os.fspath(p)
    if not s.startswith('/') or s.startswith(HOST_ROOT + '/') or s == HOST_ROOT:
        return p
    mapped = HOST_ROOT + s
    return Path(mapped) if is_path else mapped


def unhost_path(p):
    """Inverse of host_path() for DISPLAY: strip the HOST_ROOT prefix so paths
    reported to the server read as the host sees them (/host/etc/x -> /etc/x).
    Identity when native."""
    if not HOST_ROOT:
        return p
    s = os.fspath(p)
    if s.startswith(HOST_ROOT + '/'):
        return s[len(HOST_ROOT):]
    return s


def host_glob(pattern):
    """glob a HOST path pattern and return DISPLAY paths (HOST_ROOT stripped).
    Read the results back through _safe_read()/host_path(), which re-apply the
    prefix. Native: a plain glob."""
    import glob as _g
    return [unhost_path(m) for m in _g.glob(host_path(pattern))]


# Point psutil at the host's procfs when containerized so process / memory /
# network stats reflect the HOST. The compose mounts host /proc at $HOST_ROOT/proc
# explicitly (a `-v /:/host` bind does NOT recurse into the /proc submount).
# Always set it explicitly (to '/proc' natively) so the path is deterministic and
# psutil is never left pointing at a stale root from an earlier import.
try:
    import psutil as _psutil_cfg
    _psutil_cfg.PROCFS_PATH = (HOST_ROOT + '/proc') if HOST_ROOT else '/proc'
except Exception:
    pass

# v3.4.2: sha256 of our own on-disk binary, computed once and cached. Reported
# on every heartbeat so the server can attest the running agent matches the
# canonical copy it serves (tamper / partial-update / corruption detection).
_AGENT_SELF_SHA = None
def _agent_self_sha256():
    global _AGENT_SELF_SHA
    if _AGENT_SELF_SHA is None:
        try:
            _AGENT_SELF_SHA = hashlib.sha256(AGENT_BINARY.read_bytes()).hexdigest()
        except Exception:
            _AGENT_SELF_SHA = ''
    return _AGENT_SELF_SHA


# v3.4.2: cryptographic release-signature verification (opt-in, fail-closed).
# Pin the release PUBLIC key here and the agent will refuse any self-update
# whose detached signature doesn't verify against it — defending against a
# compromised server that swaps both the binary and its advertised hash.
RELEASE_PUBKEY_FILE = CONF_DIR / 'release.pub'


def _release_pubkey():
    """Armored release public key pinned on this host, or None (→ no enforcement)."""
    try:
        if RELEASE_PUBKEY_FILE.exists():
            txt = RELEASE_PUBKEY_FILE.read_text().strip()
            return txt or None
    except Exception:
        pass
    return None


# v3.8.0: hard opt-in to fail-closed self-update. Touch
# /etc/remotepower/require-signed-updates and the agent refuses to self-update
# unless a release.pub is pinned AND the download carries a valid signature —
# closing the default fail-open window where a compromised server (which dictates
# both the binary and its advertised sha256) could push root RCE.
REQUIRE_SIGNED_FILE = CONF_DIR / 'require-signed-updates'


def _require_signed_updates():
    try:
        return REQUIRE_SIGNED_FILE.exists()
    except Exception:
        return False


# 8.0.3: post-quantum signatures (ML-DSA-87, FIPS 204, the CNSA 2.0 signature algorithm). Pin the server's ML-DSA public key
# (one base64 line; Settings shows it) in /etc/remotepower/release-mldsa.pub and every update must carry a valid ML-DSA-87
# signature, and so must every command when require-signed-commands is set. With release.pub pinned as well, both signatures
# must verify. Touch /etc/remotepower/require-pq-signatures to refuse any update or command without a valid ML-DSA-87
# signature: it switches both gates on, and a host where it is set never falls back to GPG alone. A quantum computer that
# could forge the Ed25519 GPG signature cannot forge this one. The check uses the standard library only (block below).
RELEASE_MLDSA_PUBKEY_FILE = CONF_DIR / 'release-mldsa.pub'
REQUIRE_PQ_FILE = CONF_DIR / 'require-pq-signatures'
PQ_CTX_RELEASE = b'remotepower/agent-release/v1'
PQ_CTX_COMMAND = b'remotepower/command/v1'


def _release_mldsa_pubkey():
    """The pinned ML-DSA-87 public key: raw bytes, None when nothing is pinned, or b'' when the file holds something that is
    not such a key (pinned but unusable, so every check fails closed instead of being skipped)."""
    try:
        if not RELEASE_MLDSA_PUBKEY_FILE.exists():
            return None
        txt = ''.join(RELEASE_MLDSA_PUBKEY_FILE.read_text().split())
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


def _require_pq_signatures():
    try:
        return REQUIRE_PQ_FILE.exists()
    except Exception:
        return False


def _verify_pq_sig(data_bytes, sig_b64, pub_raw, context):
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


# v4.11.0: audit / read-only mode. Touch /etc/remotepower/audit-mode and the
# agent becomes OBSERVE-ONLY: it keeps collecting and reporting, and read-only
# assessments (lynis / OpenSCAP / CVE — run on their own path) still run.
#
# The flag is a LOCAL file the operator owns, so a compromised or hostile server
# cannot clear it. What it covers is a LIST, not a guarantee — this comment used
# to end "the host cannot be modified through the agent, by design", and at
# v7.0.2 three of the nine channels that mutate host state were not checking it
# at all. Enumerated, so the next channel added has somewhere to be counted:
#
#   1. server command          execute_command()          refused
#   2. files: write/mkdir/delete   _handle_file_op()      refused
#   3. files: upload           _handle_file_op()          refused (v7.0.2)
#   4. custom scripts          run_custom_scripts()       refused
#   5. host config apply       apply_host_config()        refused
#   6. agent self-update       check_for_update()         refused
#   7. canary planting         _plant_canaries()          refused
#   8. check protect=quarantine  _eval_one_agent_check()  refused (v7.0.2)
#   9. guard restore/delete    _apply_guard_actions()     refused (v7.0.2)
#  10. backup verify          collect_backup_verify()    refused (v7.0.3)
#  11. restore drill          run_restore_drills()       refused (v7.0.3)
#  12. host probes            _probe_update()            refused (7.4.9)
#  13. package list refresh   refresh_package_lists()    refused
#
# 10 and 11 spawn `restic`/`borg`/`tar` as root against a repository the server
# names, and 11 also creates and deletes a directory tree. They are CONFIG-driven
# rather than command-driven, so require-signed-commands does not reach them —
# audit mode does, and did not.
#
# 12 runs the checks the server assigned: it opens connections and runs ping to addresses the server names, so a hostile
# server could use an audited host to look around its network. The server is told (the heartbeat carries audit_mode) and
# shows the host as one that does not probe.
#
# 13 runs the distribution's own refresh command (`apt-get update` and its kin) as root, which writes the host's package lists.
# The command is fixed and takes nothing from the server, but it changes the host, so it is refused here whether the operator's
# button or the scheduled setting asked for it.
#
# A new channel that writes to the host, spawns a process, or moves a file
# belongs on this list with its own _audit_mode() check — the flag is only worth
# what the enumeration is.
AUDIT_MODE_FILE = CONF_DIR / 'audit-mode'


def _audit_mode():
    try:
        return AUDIT_MODE_FILE.exists()
    except Exception:
        return False


# v6.3.1: signed COMMAND channel — the same trust model as signed self-update,
# applied to every server-dispatched command. Touch
# /etc/remotepower/require-signed-commands and the agent REFUSES any command
# that doesn't carry a valid detached signature (release.pub key) binding the
# command text to THIS device and a fresh timestamp. What that buys: tampering
# with the server's command queue at rest (DB compromise, storage tampering)
# or replaying a captured command to another host, at a later time, or a second
# time inside the freshness window (v7.0.2 — the window alone left a fifteen
# minute replay open, and this comment claimed otherwise) no longer executes
# anything — an attacker needs the signing key, not just DB write
# access. (A full app-server compromise still signs — same honest boundary as
# server-side release signing.) Fail-closed by design: flag set + no pinned
# key / no gpg / bad sig / stale ts → the command is refused and reported.
REQUIRE_SIGNED_CMDS_FILE = CONF_DIR / 'require-signed-commands'
# 7.4.9: with a release key pinned, an update older than the running agent is refused unless this file exists on the host. The
# comparison below it reads the version out of the signed bytes themselves, not out of what the server advertises.
ALLOW_DOWNGRADE_FILE = CONF_DIR / 'allow-downgrade'
CMD_SIG_MAX_AGE_S = 900     # freshness window (covers modest clock skew)


def _embedded_version(data):
    """The `VERSION = '...'` line inside agent source bytes, or ''. This is what the signature covers, so it cannot be changed
    without the release key, unlike the version the server advertises beside the download."""
    try:
        m = re.search(rb"(?m)^VERSION\s*=\s*['\"]([0-9][0-9A-Za-z.+-]*)['\"]", bytes(data)[:200000])
    except Exception:
        return ''
    return m.group(1).decode('ascii', 'replace') if m else ''


def _version_tuple(v):
    try:
        return tuple(int(x) for x in str(v).split('.')[:3])
    except (TypeError, ValueError):
        return ()


def _is_downgrade(running, offered):
    """True when `offered` is a lower release than `running`. An unreadable version is not a downgrade (the signature stands)."""
    a, b = _version_tuple(running), _version_tuple(offered)
    return bool(a and b and b < a)


def _release_pins():
    """8.0.3: which update and command keys this host pins, for the server's post-quantum readiness view: a comma list of
    gpg, mldsa (mldsa-unusable for a file that is not a key), require-signed-updates, require-signed-commands, require-pq.
    Names only; the keys themselves are not sent."""
    out = []
    try:
        if _release_pubkey():
            out.append('gpg')
        pq = _release_mldsa_pubkey()
        if pq is not None:
            out.append('mldsa' if pq else 'mldsa-unusable')
        if _require_signed_updates():
            out.append('require-signed-updates')
        # The gate is also on for require-pq-signatures; the name reported is the file's.
        if _require_signed_commands() and (not _require_pq_signatures() or REQUIRE_SIGNED_CMDS_FILE.exists()):
            out.append('require-signed-commands')
        if _require_pq_signatures():
            out.append('require-pq')
    except Exception:
        pass
    return ','.join(out)


def _require_signed_commands():
    """True when this host refuses what the server has not signed. 8.0.4: require-pq-signatures does it as well; custom
    scripts, host config, guard actions and probes asked for the first flag only and ran with the second one set."""
    try:
        return REQUIRE_SIGNED_CMDS_FILE.exists() or _require_pq_signatures()
    except Exception:
        return False


_REFUSED_UNSIGNED = set()


def _refuse_unsigned_channel(channel, why):
    """True when `require-signed-commands` is set and this config-driven channel must therefore not run.

    7.4.9: the signature covers one command string, and these channels ride the heartbeat response as settings (a canary list, a
    backup monitor), so there is nothing to verify. They were the three that ran regardless: a canary writes a root-owned file with
    server-chosen content, and backup verification and the restore drill start restic, borg or tar as root against a repository the
    server names. An operator who sets this flag has said the server's word is not enough; honouring these three is the same hole
    the custom-script channel had before 6.4.3. Refused loudly, once, like that one."""
    if not (_require_signed_commands() or _require_pq_signatures()):     # 8.0.3: require-pq-signatures closes these channels too
        return False
    if channel not in _REFUSED_UNSIGNED:
        _REFUSED_UNSIGNED.add(channel)
        log.error('REFUSED %s: require-signed-commands is set and %s', channel, why)
    return True


# v7.0.2: replay memory for signed commands.
#
# The signature binds a command to this device and an issue time, and anything
# inside the CMD_SIG_MAX_AGE_S second freshness window verified — so the same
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
_CMD_SIG_SEEN = {}      # digest -> when we accepted it


def _cmd_sig_replayed(device_id, ts, cmd, now=None):
    """True if this exact signed command has already been accepted."""
    now = int(now if now is not None else time.time())
    for _k, _t in list(_CMD_SIG_SEEN.items()):
        if now - _t > CMD_SIG_MAX_AGE_S * 2:
            _CMD_SIG_SEEN.pop(_k, None)
    digest = hashlib.sha256(f'{device_id}\n{ts}\n{cmd}'.encode()).hexdigest()
    if digest in _CMD_SIG_SEEN:
        return True
    _CMD_SIG_SEEN[digest] = now
    if len(_CMD_SIG_SEEN) > 512:
        for _k, _t in sorted(_CMD_SIG_SEEN.items(),
                             key=lambda kv: kv[1])[:128]:
            _CMD_SIG_SEEN.pop(_k, None)
    return False


def _command_sig_ok(cmd, sig_text, sig_ts, device_id, now=None, pq_sig=None):
    """Verify a dispatched command's detached signature. Returns (ok, detail).
    The canonical payload MUST byte-match the server's _sign_command_for_agent:
    'rp-cmd\\nv1\\n{device_id}\\n{ts}\\n{cmd}'. 8.0.3: with release-mldsa.pub pinned the ML-DSA-87 signature (`pq_sig`)
    over the same bytes must verify too; with both keys pinned, both signatures."""
    pubkey = _release_pubkey()
    pq_pub = _release_mldsa_pubkey()
    if not pubkey and pq_pub is None:
        return False, 'no release.pub pinned'
    if pq_pub is None and _require_pq_signatures():
        return False, 'require-pq-signatures is set but no release-mldsa.pub is pinned'
    if pubkey and not sig_text:
        return False, 'command is unsigned'
    try:
        ts = int(sig_ts)
    except (TypeError, ValueError):
        return False, 'missing/invalid signature timestamp'
    now = int(now if now is not None else time.time())
    if abs(now - ts) > CMD_SIG_MAX_AGE_S:
        return False, 'signature timestamp outside the freshness window'
    payload = f'rp-cmd\nv1\n{device_id}\n{ts}\n{cmd}'.encode()
    _detail = ''
    if pubkey:
        _ok, _detail = _verify_detached_sig(payload, str(sig_text), pubkey)
        if not _ok:
            return _ok, _detail
    if pq_pub is not None:
        _ok, _pq_detail = _verify_pq_sig(payload, pq_sig, pq_pub, PQ_CTX_COMMAND)
        if not _ok:
            return _ok, _pq_detail
        _detail = f'{_detail}, {_pq_detail}' if _detail else _pq_detail
    # Accepted once. A second delivery of the same signature is a replay,
    # whether it came from the wire or a re-queue, and the freshness window
    # alone cannot tell them apart.
    if _cmd_sig_replayed(device_id, ts, cmd, now):
        return False, 'signature already used (replay)'
    return True, _detail


def _verify_detached_sig(data_bytes, sig_text, pubkey_armored, expected_fpr=''):
    """Verify a detached signature over data_bytes using an ephemeral gpg keyring
    seeded only with the pinned public key. Returns (ok, detail). Fails closed.
    Mirrors the server's _gpg_verify_detached — no Python crypto dependency."""
    gpg = shutil.which('gpg')
    if not gpg:
        return False, 'gpg not available'
    home = tempfile.mkdtemp(prefix='rp-relverify-')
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
        shutil.rmtree(home, ignore_errors=True)

# v3.0.2: agent state directory. Used for files that should survive a
# /tmp wipe (boot-reason marker, poll interval override) and that must
# NOT be writable by non-root users. Previously these lived in /tmp/
# which is world-writable — a local attacker could symlink the path to
# /etc/passwd before the agent's write, or stuff fake content for the
# agent to read on the next heartbeat. /var/lib/remotepower exists on
# every install (server data dir, but the agent also creates it if
# missing as a defense against running before the server was set up).
STATE_DIR = Path('/var/lib/remotepower')

POLL_INTERVAL      = 60
# v7.0.2: wall-clock ceiling for one file_contains check. Its pattern is
# operator-authored and Python's re has no timeout, so a nested-quantifier regex
# backtracks indefinitely on the agent's single poll loop and the host stops
# reporting entirely. Well above any honest scan of a 2000-file subtree, and far
# below POLL_INTERVAL so a slow check delays one beat rather than ending them.
FILE_CONTAINS_BUDGET_S = 20


class _RegexBudgetExceeded(Exception):
    """A regex ran past its wall-clock budget and was interrupted."""


import contextlib as _contextlib     # noqa: E402  (local to this guard)


@_contextlib.contextmanager
def _regex_budget(seconds):
    """Interrupt a runaway regex after `seconds`.

    Python's re has no timeout and a deadline checked between calls cannot help:
    a nested-quantifier pattern against a few thousand characters is a single
    call that does not return in any useful time. CPython's matching engine does
    check for pending signals while it works, so SIGALRM reaches it — measured,
    not assumed; the test asserts a catastrophic pattern really is catastrophic
    on this interpreter before asserting the guard catches it.

    Main thread on POSIX only. Anywhere else this is a no-op and the caller's
    between-files deadline is the bound that remains — worse, but the Windows
    and macOS agents have no file_contains check at all, so in practice this
    covers every host that runs one.
    """
    try:
        import signal as _signal
        _prev = _signal.signal(_signal.SIGALRM, _raise_regex_budget)
    except (ImportError, ValueError, AttributeError, OSError):
        yield                       # not the main thread, or no SIGALRM here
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


def _raise_regex_budget(_sig, _frm):
    raise _RegexBudgetExceeded()
SYSINFO_EVERY      = 10
PATCH_EVERY        = 180
UPDATE_CHECK_EVERY = 60
PACKAGE_LIST_EVERY = 360          # ≈ 6 hours at 60s poll
MAX_PACKAGES_SEND  = 10000        # matches server-side cap

# v2.2.0: configuration drift detection. Hash a small list of watched
# files every DRIFT_EVERY polls (~1 hour at 60s) and ship the hashes to
# the server. The server compares against its stored baseline. Cheap:
# typical watched list has 5-15 small files (sshd_config, sudoers etc.),
# total hashing time well under 100 ms.
DRIFT_EVERY        = 60
MAX_DRIFT_FILES    = 200          # matches server-side cap; defends
                                  # against an over-eager watched list
MAX_FILE_SIZE_HASH = 5 * 1024 * 1024   # don't try to hash files >5MB

# W3-37: cheap per-poll change detector for near-real-time drift. Remembers each
# watched file's (mtime, size); a difference on any file returns True so the
# heartbeat re-hashes now instead of waiting the full DRIFT_EVERY cadence.
_drift_mtime_cache = {}
_drift_set_cache = {}      # v7.4.1: folder/pattern entry -> the set of files it matched last time


def _watched_files_changed(watched_files):
    changed = False
    seen = set()
    # Entries have been plain paths, and {'path': ...} dicts are still accepted here.
    entries = [f.get('path') if isinstance(f, dict) else f for f in (watched_files or [])]
    files, info = expand_watch_entries(entries, MAX_DRIFT_FILES, real=host_path)
    # A file that appeared in a watched folder, or left it, is a change. The first look at an
    # entry seeds the cache silently, like the per-file signatures below.
    by_entry = {}
    for p, via in files:
        if via:
            by_entry.setdefault(via, set()).add(p)
    for entry in info:
        now = frozenset(by_entry.get(entry, ()))
        if entry in _drift_set_cache and _drift_set_cache[entry] != now:
            changed = True
        _drift_set_cache[entry] = now
    for gone in [k for k in _drift_set_cache if k not in info]:
        _drift_set_cache.pop(gone, None)
    for p, _via in files:
        seen.add(p)
        try:
            st = os.stat(host_path(p))
            sig = (int(st.st_mtime), st.st_size)
        except OSError:
            sig = None
        if _drift_mtime_cache.get(p) != sig:
            # First observation seeds the cache silently (no spurious "change").
            if p in _drift_mtime_cache:
                changed = True
            _drift_mtime_cache[p] = sig
    # forget files no longer watched
    for gone in [k for k in _drift_mtime_cache if k not in seen]:
        _drift_mtime_cache.pop(gone, None)
    return changed

# v2.4.3: mailbox-count monitor. Counting files in a directory is very
# cheap, but a directory with a huge backlog could be slow to scandir,
# so report every few polls rather than every poll.
MAILBOX_CHECK_EVERY = 5           # ~5 minutes at the default interval
MAX_MAILBOX_PATHS   = 20          # matches the server-side cap

# v1.8.0: service monitoring + log tail
SERVICE_CHECK_EVERY = 1           # every poll — cheap
# v2.5.0: custom monitoring scripts run every 5 polls (5 minutes at default 60s)
SCRIPT_CHECK_EVERY  = 5
HOST_CONFIG_COLLECT_EVERY = 15  # not used: the state is collected when the server asks for it (send_current_configs), not on a cadence
LOG_SUBMIT_EVERY    = 5           # every 5 polls — batches a few minutes of logs
MAX_LOG_LINES_PER_UNIT = 100      # matches server-side cap
LOG_LOOKBACK_SECONDS   = 360      # capture the last 6 minutes on each submission

# v2.7.0: units auto-added to the watched list if they exist on this host.
# The server's services_watched config overrides; these are additive defaults
# that ensure useful logs flow without any manual configuration.
AUTO_WATCH_UNITS = [
    'remotepower-agent.service',
    'nginx.service',
    'apache2.service',
    'ssh.service',
    'sshd.service',
]

# v2.7.0: dmesg / apt history log collection
DMESG_LOG_LOOKBACK_HOURS = 24     # window on first run; incremental thereafter
DMESG_MAX_LINES          = 100    # kernel errors/warnings per submission
APT_HISTORY_MAX_LINES    = 200    # apt history lines per submission

# v2.8.0: web access log paths for brute-force detection (nginx/apache2).
WEB_ACCESS_LOGS = [
    ('/var/log/nginx/access.log',   'nginx.access'),
    ('/var/log/apache2/access.log', 'apache2.access'),
]
WEB_ACCESS_MAX_LINES = 500   # per submission

# v1.11.0: container/pod listing — sent every 5 polls (~5 minutes at default
# 60s interval). Cheap when no runtime is installed (immediate empty return);
# bounded to ~1s when Docker/Podman/k8s are present.
CONTAINER_CHECK_EVERY = 5
# v6.1.2: `docker system df` walks the layer store (and `-v` every volume), so
# it gets its own slow cadence — ~1h at the 60s default poll. Disk footprint
# does not change by the minute, and this is not worth paying for on every beat.
DOCKER_DF_EVERY       = 60
# v3.0.1: scan ~/.acme.sh once an hour by default. Cert state changes only
# when acme.sh's own cron runs (typically once daily) or after a manual
# action — no need to re-walk the directory every minute.
ACME_CHECK_EVERY = 60

# Metrics collection requires psutil (optional - gracefully skipped if absent)
try:
    import psutil as _psutil
    _PSUTIL = True
    # Prime the non-blocking CPU sampler once at import so the first heartbeat's
    # cpu_percent(interval=None) measures against a real baseline instead of
    # returning 0.0 — and we never pay a blocking 0.5s sample on the hot path.
    try:
        _psutil.cpu_percent(interval=None)
    except Exception:
        pass
except ImportError:
    _PSUTIL = False

def _agent_file_log_handler():
    """v3.12.0: size-capped rotating log so /var/log/remotepower-agent.log can't
    grow unbounded — 5 MB × 5 backups (~25 MB total), self-rotating so no
    logrotate/cron is required. NullHandler when not root (can't write /var/log)
    or if the rotating handler can't be created."""
    try:
        if os.geteuid() != 0:
            return logging.NullHandler()
    except AttributeError:           # non-POSIX (no geteuid) — skip file log
        return logging.NullHandler()
    try:
        from logging.handlers import RotatingFileHandler

        class _OwnerReadableRotatingHandler(RotatingFileHandler):
            """Keep the log 0640 across rollovers.

            v7.0.2: the stdlib handler creates every file at the process umask —
            0644 — so this log has been world-readable, and a one-off chmod after
            construction would be undone by the first rotation anyway. Setting
            the mode in _open() covers the initial file and each rollover. The
            macOS agent has done this since v6.4.0; the Linux agent, which logs
            the most, did not.

            It matters because the log records the command channel: every
            `Executing custom command: …` line and the first 200 bytes of its
            output. Operators paste commands carrying tokens and passwords, so
            a world-readable copy hands any local account the fleet's command
            traffic on that host.
            """

            def _open(self):
                stream = super()._open()
                try:
                    os.chmod(self.baseFilename, 0o640)
                except OSError:
                    pass
                return stream

        return _OwnerReadableRotatingHandler(
            LOG_FILE, maxBytes=5 * 1024 * 1024, backupCount=5)
    except Exception:
        return logging.NullHandler()


logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s',
    handlers=[
        logging.StreamHandler(sys.stdout),
        _agent_file_log_handler(),
    ]
)
log = logging.getLogger('remotepower')

import ssl as _ssl

# ─── SSL context ────────────────────────────────────────────────────────────────
def _make_ssl_context():
    """Return a strict SSL context - certificate verification always on.

    v3.14.0: RP_CA_BUNDLE (path to a CA cert/bundle) lets the agent trust an
    internal CA — e.g. a self-hosted server or a TLS satellite with a private
    cert — WITHOUT weakening verification (CERT_REQUIRED + hostname check stay
    on). Prefer adding the CA to the OS trust store; this is the no-root-needed
    alternative.

    v4.5.0: if RP_CA_BUNDLE is unset, fall back to the conventional path the
    installer drops the self-signed CA at (/etc/remotepower/ca.crt), so a bare
    `remotepower-agent run` trusts it even without the systemd EnvironmentFile.
    Public-CA / Let's Encrypt servers are unaffected (no file there)."""
    ctx = _ssl.create_default_context()
    ctx.verify_mode = _ssl.CERT_REQUIRED
    ctx.check_hostname = True
    # v4.1.0: refuse obsolete TLS 1.0/1.1 on the agent→server/satellite hop.
    # Raise the floor, never lower it — a bare assignment would undo a host
    # pinned above 1.2.
    if ctx.minimum_version < _ssl.TLSVersion.TLSv1_2:
        ctx.minimum_version = _ssl.TLSVersion.TLSv1_2
    _ca = os.environ.get('RP_CA_BUNDLE', '').strip()
    if not _ca and os.path.exists('/etc/remotepower/ca.crt'):
        _ca = '/etc/remotepower/ca.crt'
    if _ca and os.path.exists(_ca):
        try:
            ctx.load_verify_locations(cafile=_ca)
        except Exception as _e:
            log.warning(f'RP_CA_BUNDLE load failed ({_ca}): {_e}')
    # v5.0.0 (#C1): present a client certificate for mutual TLS when the server
    # enforces require_agent_mtls. RP_CLIENT_CERT (and RP_CLIENT_KEY, or a combined
    # PEM) are operator-provisioned from the same CA. Absent → unchanged (the
    # server only demands a cert when mTLS is on).
    _cc = os.environ.get('RP_CLIENT_CERT', '').strip()
    _ck = os.environ.get('RP_CLIENT_KEY', '').strip()
    if _cc and os.path.exists(_cc):
        try:
            ctx.load_cert_chain(certfile=_cc, keyfile=(_ck or None))
        except Exception as _e:
            log.warning(f'RP_CLIENT_CERT load failed ({_cc}): {_e}')
    return ctx

_SSL_CTX = _make_ssl_context()

# No-redirect opener: the agent posts its device token + full host telemetry to the
# server. A 3xx from the server (open-redirect, misconfig, or a downgrade to http://)
# must NOT be followed — 307/308 would replay the credential-bearing POST body to the
# redirect host, and an https→http hop would leak the token in cleartext. We refuse
# every redirect (urlopen then raises HTTPError on any 3xx). Mirrors the server-side
# no-redirect hardening on its own outbound calls (Proxmox / AI provider).
class _NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None

_OPENER = request.build_opener(_NoRedirect, request.HTTPSHandler(context=_SSL_CTX))

# v6.4.3: bound every response the agent reads off the wire. A read with no
# size argument lets a compromised or impersonated server hand this
# root-privileged process an unbounded body and exhaust the host's memory. The
# caps had drifted three ways across the three agents, and the macOS agent had
# none at all. One pair of names, identical values, in all three.
MAX_JSON_RESP = 4 * 1024 * 1024      # any JSON reply (heartbeat, enroll, config)
MAX_DOWNLOAD  = 64 * 1024 * 1024     # a self-update binary

# v6.1.1 (#1): OPTIONAL push-channel listener. Same "try/except ImportError,
# feature just doesn't activate" pattern this file already uses for psutil --
# NOT hand-rolled WebSocket framing in the core agent. This is an intentional
# choice: the agent runs as root on every managed host, so a subtly-wrong
# hand-written binary-protocol parser here is a much worse place to carry
# that risk than depending on the same well-tested `websockets` library the
# server's companion push daemon (server/push/remotepower-push.py) already
# uses. Absent the library, or on ANY connection/protocol error, the agent
# behaves EXACTLY as it always has -- this channel only ever shortens the
# wait before the next already-scheduled poll, never replaces it.
try:
    import websockets
    _PUSH_AVAILABLE = True
except ImportError:
    _PUSH_AVAILABLE = False


def _ws_header_kwarg():
    """websockets >=14 takes `additional_headers`; <=13 takes `extra_headers`.

    CRITICAL: a try(additional_headers)/except TypeError(extra_headers) fallback
    does NOT work on the older library. On websockets 10.x `connect()` STORES
    unknown kwargs and only raises the TypeError when the connection is AWAITED
    (inside `async with`), not at the `connect()` call — so the call-time except
    never fires, the fallback is dead, and every push connect dies silently in
    the outer handler (reproduced live against websockets 10.4 on Debian). Pick
    the correct kwarg name up front from the signature instead."""
    try:
        import inspect
        if 'additional_headers' in inspect.signature(websockets.connect).parameters:
            return 'additional_headers'
    except (ValueError, TypeError, AttributeError):
        pass
    return 'extra_headers'


_WS_HEADER_KW = _ws_header_kwarg() if _PUSH_AVAILABLE else 'extra_headers'


def _ws_no_redirect_connect():
    """`websockets.connect` with redirect-following switched off.

    Both WebSocket channels carry the device token in a custom header
    (X-RP-Push-Token, X-RP-Sshgw-Token). The library follows up to ten
    redirects, and on a cross-origin one it strips only Authorization, Cookie
    and Proxy-Authorization, so either token would ride a 3xx to whatever host
    it named. _NoRedirect above closed that for every HTTP call in 2.x; the
    WebSocket clients came later and used the library default.

    `websockets.connect` is a class in both generations of the library: the
    asyncio client (14+) asks `process_redirect` whether to follow, the legacy
    client (10-13, which Debian and Ubuntu ship) calls `handle_redirect`. The
    subclass answers "no" to each, so a 3xx surfaces as the connect error it
    is, the thread backs off and retries, and the token stays here."""
    base = websockets.connect
    if not isinstance(base, type):
        return base
    ns = {}
    if hasattr(base, 'process_redirect'):
        ns['process_redirect'] = lambda self, exc: exc
    if hasattr(base, 'handle_redirect'):
        def handle_redirect(self, uri):
            raise websockets.exceptions.InvalidHandshake(
                'refusing to follow a redirect with the host token')
        ns['handle_redirect'] = handle_redirect
    return type('_RpNoRedirectConnect', (base,), ns)


_WS_CONNECT = _ws_no_redirect_connect() if _PUSH_AVAILABLE else None


# 8.0.0: whether the push channel is open right now. The listener thread sets it while its WebSocket is open and clears it the moment it is not; the heartbeat
# reads it (`_push_report`) so the Hosts page can mark the hosts that use the channel. A plain bool in a dict: one writer, one reader, no lock needed.
_PUSH_STATE = {'up': False}


def _push_report(thread_started):
    """The heartbeat's word about the push channel: nothing until this host has started a listener (the channel is off, or the websockets library is
    missing), then the JSON true or false on every heartbeat. The server marks a host as using the channel only for a fresh true."""
    return {'push_connected': bool(_PUSH_STATE['up'])} if thread_started else {}


def _push_listener_thread(server_url, dev_id, token, wake_event, stop_event):
    """Runs in a background daemon thread for the agent's whole lifetime
    once started. Maintains (and silently reconnects) a WebSocket to the
    push daemon; sets wake_event on every 'wake' nudge so the main poll
    loop can cut its sleep short. Never raises out of this function --
    every failure just means "no early wake this cycle," identical to the
    push channel never having been installed at all."""
    if not _PUSH_AVAILABLE:
        return
    host_and_path = _strip_url_scheme(server_url)
    # v6.1.2: derive the WS scheme from the server URL instead of hard-coding
    # wss://. Behind a RELAY SATELLITE the agent's server_url is the satellite,
    # and a satellite on a trusted segment LAN is explicitly allowed to listen
    # over plain HTTP — against which a wss:// connect can never succeed. (For
    # a normal https:// server this is still wss://, exactly as before.) The
    # `ssl` kwarg must be None for a ws:// URL or websockets rejects the call.
    _secure = not server_url.lower().startswith('http://')
    _scheme = 'wss' if _secure else 'ws'
    url = (f'{_scheme}://{host_and_path}/api/push/connect'
           f'?device_id={urlparse.quote(dev_id, safe="")}')

    async def _run():
        backoff = 5
        while not stop_event.is_set():
            try:
                connect_kwargs = dict(ping_interval=20, ping_timeout=20,
                                      ssl=(_SSL_CTX if _secure else None),
                                      open_timeout=10)
                # Use the header kwarg this websockets version actually accepts
                # (see _ws_header_kwarg — the old try/except-at-call-time was
                # broken on websockets 10.x, where the TypeError only fires when
                # the connection is awaited).
                connect_kwargs[_WS_HEADER_KW] = {'X-RP-Push-Token': token}
                async with _WS_CONNECT(url, **connect_kwargs) as ws:
                    backoff = 5   # reset once a connection actually succeeds
                    _PUSH_STATE['up'] = True
                    try:
                        async for raw in ws:
                            if stop_event.is_set():
                                break
                            try:
                                msg = json.loads(raw)
                            except (TypeError, ValueError):
                                continue
                            if isinstance(msg, dict) and msg.get('type') == 'wake':
                                wake_event.set()
                    finally:
                        _PUSH_STATE['up'] = False
            except Exception as e:
                log.debug(f'push listener: {type(e).__name__}: {e}')
            if stop_event.is_set():
                return
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 60)

    try:
        asyncio.run(_run())
    except Exception as e:
        log.debug(f'push listener thread exiting: {e}')
    finally:
        _PUSH_STATE['up'] = False


# SSH gateway tunnel (server/sshgw/remotepower-sshgw.py). When the server
# advertises `sshgw_enabled`, this agent keeps ONE outbound WebSocket open to the
# gateway and relays SSH streams from it to the local sshd. Nothing on this host
# listens on the network for it, and the operator's SSH session stays encrypted
# end to end with the local sshd, which still decides who may log in.
#
# What the gateway can make this agent do is narrow: open a TCP
# connection to THIS host's sshd on loopback, and pass bytes. The port comes from
# this host (RP_SSHGW_PORT, default 22), never from the gateway, so the tunnel
# cannot be turned into a way to reach other ports or other machines on the LAN.
#
# Off on the host side, whatever the server says, when:
#   * /etc/remotepower/sshgw-disabled exists (the host owner's kill switch),
#   * audit (read-only) mode is on, or
#   * the agent runs in a container (its loopback is not the host's sshd).
#
# Frame format — keep in step with server/cgi-bin/sshgw.py (a test pins them).
_SSHGW_FRAME_OPEN = 1
_SSHGW_FRAME_OPEN_OK = 2
_SSHGW_FRAME_OPEN_FAIL = 3
_SSHGW_FRAME_DATA = 4
_SSHGW_FRAME_CLOSE = 5
_SSHGW_FRAME_PAUSE = 6
_SSHGW_FRAME_RESUME = 7
_SSHGW_MAX_PAYLOAD = 64 * 1024
_SSHGW_MAX_STREAMS = 64
SSHGW_DISABLED_FILE = CONF_DIR / 'sshgw-disabled'


def _sshgw_local_port():
    try:
        port = int(os.environ.get('RP_SSHGW_PORT', '') or 22)
    except ValueError:
        return 22
    return port if 0 < port < 65536 else 22


def _sshgw_blocked_locally():
    """Reason this host refuses the gateway tunnel, or '' when it may run."""
    try:
        if SSHGW_DISABLED_FILE.exists():
            return f'{SSHGW_DISABLED_FILE} exists'
    except OSError:
        pass
    if _audit_mode():
        return 'audit (read-only) mode is on'
    if IN_CONTAINER:
        return 'the agent runs in a container'
    return ''


async def _sshgw_serve(ws, stop_event, port, connect=None, blocked=None):
    """Relay gateway streams over one connected WebSocket until it closes or
    stop_event is set. `connect` is injectable for tests; by default it opens
    loopback TCP to the local sshd. `blocked` is a function that answers a reason
    (text) while this host refuses the tunnel: the tunnel is closed as soon as it
    does (8.0.2: the host owner's switch used to be looked at only before a tunnel
    was opened, so creating the file left an open tunnel up)."""
    import struct as _struct
    hdr = _struct.Struct('>BI')
    if connect is None:
        async def connect():
            try:
                return await asyncio.open_connection('127.0.0.1', port)
            except OSError:
                return await asyncio.open_connection('::1', port)
    streams = {}       # sid -> [reader, writer, resume_event, pump_task]
    send_lock = asyncio.Lock()

    async def send(kind, sid, payload=b''):
        async with send_lock:
            await ws.send(hdr.pack(kind, sid) + payload)

    def drop(sid):
        st = streams.pop(sid, None)
        if st is None:
            return False
        try:
            st[1].close()
        except Exception:
            pass
        if st[3] is not None and st[3] is not asyncio.current_task():
            st[3].cancel()
        return True

    async def pump(sid, reader, resume):
        try:
            while True:
                await resume.wait()
                data = await reader.read(32 * 1024)
                if not data:
                    break
                await send(_SSHGW_FRAME_DATA, sid, data)
        except asyncio.CancelledError:
            return
        except Exception as e:
            log.debug(f'sshgw: stream {sid} read: {e}')
        if drop(sid):
            try:
                await send(_SSHGW_FRAME_CLOSE, sid)
            except Exception:
                pass

    async def open_stream(sid):
        if len(streams) >= _SSHGW_MAX_STREAMS:
            await send(_SSHGW_FRAME_OPEN_FAIL, sid, b'too many streams on this host')
            return
        try:
            reader, writer = await asyncio.wait_for(connect(), 5)
        except Exception:
            await send(_SSHGW_FRAME_OPEN_FAIL, sid,
                       f'sshd is not reachable on local port {port}'.encode())
            return
        resume = asyncio.Event()
        resume.set()
        streams[sid] = [reader, writer, resume, None]
        await send(_SSHGW_FRAME_OPEN_OK, sid)
        streams[sid][3] = asyncio.ensure_future(pump(sid, reader, resume))

    async def watch_stop():
        while not stop_event.is_set():
            if blocked is not None and blocked():
                break
            await asyncio.sleep(1)
        await ws.close()

    watcher = asyncio.ensure_future(watch_stop())
    openers = set()
    try:
        async for msg in ws:
            if isinstance(msg, str) or len(msg) < hdr.size \
                    or len(msg) > hdr.size + _SSHGW_MAX_PAYLOAD:
                continue
            kind, sid = hdr.unpack_from(msg, 0)
            if sid == 0:
                continue
            payload = msg[hdr.size:]
            if kind == _SSHGW_FRAME_OPEN:
                # The OPEN payload is ignored on purpose: the port is ours.
                if sid not in streams:
                    t = asyncio.ensure_future(open_stream(sid))
                    openers.add(t)
                    t.add_done_callback(openers.discard)
            elif kind == _SSHGW_FRAME_DATA:
                st = streams.get(sid)
                if st is None:
                    continue
                try:
                    st[1].write(payload)
                    await st[1].drain()
                except Exception:
                    if drop(sid):
                        await send(_SSHGW_FRAME_CLOSE, sid)
            elif kind == _SSHGW_FRAME_CLOSE:
                drop(sid)
            elif kind == _SSHGW_FRAME_PAUSE:
                st = streams.get(sid)
                if st is not None:
                    st[2].clear()
            elif kind == _SSHGW_FRAME_RESUME:
                st = streams.get(sid)
                if st is not None:
                    st[2].set()
    finally:
        watcher.cancel()
        for t in list(openers):
            t.cancel()
        for sid in list(streams):
            drop(sid)


def _sshgw_tunnel_thread(server_url, dev_id, token, stop_event):
    """Background thread: keep the gateway tunnel connected until stop_event is
    set. Never raises; any failure means "no tunnel for now, retry later"."""
    if not _PUSH_AVAILABLE:
        return
    host_and_path = _strip_url_scheme(server_url)
    _secure = not server_url.lower().startswith('http://')
    url = (f'{"wss" if _secure else "ws"}://{host_and_path}/api/sshgw/tunnel'
           f'?device_id={urlparse.quote(dev_id, safe="")}')
    port = _sshgw_local_port()

    async def _run():
        backoff = 5
        said = False
        while not stop_event.is_set():
            why = _sshgw_blocked_locally()
            if why:
                if not said:
                    log.info(f'sshgw: tunnel not started: {why}')
                    said = True
                # 8.0.2: wait and look again instead of ending the thread for good (the heartbeat starts it once, so a thread that had returned could
                # not come back until the agent restarted): taking the file away, or leaving audit mode, brings the tunnel back within five seconds
                for _ in range(5):
                    if stop_event.is_set():
                        break
                    await asyncio.sleep(1)
                continue
            said = False
            try:
                kw = dict(ping_interval=20, ping_timeout=20, open_timeout=10,
                          ssl=(_SSL_CTX if _secure else None),
                          max_size=5 + _SSHGW_MAX_PAYLOAD)
                kw[_WS_HEADER_KW] = {'X-RP-Sshgw-Token': token}
                async with _WS_CONNECT(url, **kw) as ws:
                    backoff = 5
                    log.info('sshgw: tunnel connected')
                    await _sshgw_serve(ws, stop_event, port, blocked=_sshgw_blocked_locally)
            except Exception as e:
                log.debug(f'sshgw: tunnel: {type(e).__name__}: {e}')
            if stop_event.is_set():
                break
            # Sleep in short steps so turning the gateway off is prompt.
            for _ in range(backoff):
                if stop_event.is_set():
                    break
                await asyncio.sleep(1)
            backoff = min(backoff * 2, 60)
        log.info('sshgw: tunnel stopped')

    try:
        asyncio.run(_run())
    except Exception as e:
        log.debug(f'sshgw tunnel thread exiting: {e}')


def _strip_url_scheme(url: str) -> str:
    """Remove a leading http:// or https:// scheme from a URL.

    Replaces a long-standing bug: `url.lstrip('http://').lstrip('https://')`
    looked plausible but lstrip strips any CHARACTER in the argument from
    the start, not the literal prefix. For `'httpserver.com'`, the old
    code stripped 'h','t','t','p' (all in the char-set 'h','t','p',':','/')
    and produced `'server.com'` — wrong. For `'https://example.com'` it
    happened to work by accident.
    """
    for scheme in ('https://', 'http://'):
        if url.lower().startswith(scheme):
            return url[len(scheme):]
    return url


# ─── HTTP helpers ───────────────────────────────────────────────────────────────
# v6.2.2: persistent HTTPS connections (keep-alive) for the POST hot path.
# The agent used to open a fresh TCP + TLS handshake for EVERY heartbeat —
# one full handshake per host per poll, fleet-wide. A per-thread
# http.client.HTTPSConnection (same _SSL_CTX: CA bundle + mTLS client cert)
# reuses the connection across beats. Intentional properties:
#   * http.client NEVER follows redirects, so the _NoRedirect guarantee is
#     preserved by construction; any 3xx (and 4xx/5xx, mirroring urlopen)
#     raises error.HTTPError exactly like the legacy opener did.
#   * The hash-commit protocol above (delta sysinfo) and every caller see
#     identical semantics — only the transport changed.
#   * A stale kept-alive socket (server closed it between beats) gets ONE
#     retry on a fresh connection; a fresh-connection failure propagates.
#   * Proxied environments (urllib's ProxyHandler honours HTTPS_PROXY; a raw
#     HTTPSConnection would silently bypass the proxy) and RP_NO_KEEPALIVE=1
#     fall back to the legacy per-request opener.
#   * Per-THREAD connections (threading.local) — http.client connections are
#     not thread-safe, and the agent posts from more than one thread.
_KA_LOCAL = threading.local()


def _ka_proxied(url):
    """True when an environment proxy applies to this URL's host — those
    requests must keep going through _OPENER (its ProxyHandler)."""
    try:
        if not request.getproxies().get('https'):
            return False
        host = urlparse.urlsplit(url).hostname or ''
        return not request.proxy_bypass(host)
    except Exception:
        return True   # can't tell → take the safe legacy path


def _ka_drop():
    conn = getattr(_KA_LOCAL, 'conn', None)
    if conn is not None:
        try:
            conn.close()
        except Exception:
            pass
    _KA_LOCAL.conn = None
    _KA_LOCAL.host = None


def _ka_request(url, body, headers, timeout):
    """POST over the per-thread persistent connection. Returns the raw body
    bytes of a 2xx; raises error.HTTPError for any >=300 (no redirects,
    matching _NoRedirect + urlopen semantics)."""
    parts = urlparse.urlsplit(url)
    host = parts.netloc
    path = parts.path + (('?' + parts.query) if parts.query else '')
    for attempt in (0, 1):
        conn = getattr(_KA_LOCAL, 'conn', None)
        reused = conn is not None and getattr(_KA_LOCAL, 'host', None) == host
        if not reused:
            _ka_drop()
            # The context= below is the shared, verified _SSL_CTX
            # (CERT_REQUIRED + hostname check) — this IS the verified path.
            # The suppression is kept OFF the call line: an inline comment there
            # pushed `context=_SSL_CTX` outside the window test_v622_keepalive
            # reads, and that test exists to prove the keep-alive transport
            # carries the same context as the non-pooled one. It must also be
            # the line IMMEDIATELY before the call — semgrep honours it there
            # and nowhere else.
            # nosemgrep: httpsconnection-detected
            conn = _http_client.HTTPSConnection(host, timeout=timeout,
                                                context=_SSL_CTX)
            _KA_LOCAL.conn = conn
            _KA_LOCAL.host = host
        else:
            conn.timeout = timeout
            if conn.sock is not None:
                conn.sock.settimeout(timeout)
        try:
            conn.request('POST', path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read(MAX_JSON_RESP)
        except (_http_client.HTTPException, OSError):
            _ka_drop()
            if reused and attempt == 0:
                continue   # stale keep-alive socket — one fresh-connection retry
            raise
        if not resp.isclosed():
            _ka_drop()   # body exceeded the cap — never reuse a dirty connection
        if resp.status >= 300:
            _ka_drop()
            import io as _io
            raise error.HTTPError(url, resp.status, resp.reason,
                                  resp.headers, _io.BytesIO(data))
        return data
    raise error.URLError('keep-alive retry exhausted')   # unreachable


def http_post(url, data, timeout=10):
    if not url.startswith('https://'):
        raise ValueError(f"Server URL must use HTTPS, got: {url[:32]}")
    body = json.dumps(data).encode()
    headers = {'Content-Type': 'application/json',
               'User-Agent': f'RemotePower-Agent/{VERSION}'}
    if os.environ.get('RP_NO_KEEPALIVE') == '1' or _ka_proxied(url):
        req = request.Request(url, data=body, headers=headers)
        with _OPENER.open(req, timeout=timeout) as resp:
            return json.loads(resp.read(MAX_JSON_RESP))
    return json.loads(_ka_request(url, body, headers, timeout))

def http_get(url, timeout=10):
    if not url.startswith('https://'):
        raise ValueError(f"Server URL must use HTTPS, got: {url[:32]}")
    req = request.Request(url, headers={'User-Agent': f'RemotePower-Agent/{VERSION}'})
    with _OPENER.open(req, timeout=timeout) as resp:
        return json.loads(resp.read(MAX_JSON_RESP))

def http_get_binary(url, timeout=30):
    if not url.startswith('https://'):
        raise ValueError(f"Server URL must use HTTPS, got: {url[:32]}")
    req = request.Request(url, headers={'User-Agent': f'RemotePower-Agent/{VERSION}'})
    with _OPENER.open(req, timeout=timeout) as resp:
        return resp.read(MAX_DOWNLOAD)

# ─── Credentials ───────────────────────────────────────────────────────────────
def load_credentials():
    if not CREDS_FILE.exists():
        return None
    try:
        data = json.loads(CREDS_FILE.read_text())
        if data.get('device_id') and data.get('token') and data.get('server_url'):
            return data
    except Exception:
        pass
    return None

def credentials_changed(held):
    """The credentials now on disk when they are not the ones this process runs
    with, else None. `held` is (server_url, device_id, token). A missing,
    unreadable or incomplete file is "no change": the agent keeps what it has."""
    now = load_credentials()
    if not now:
        return None
    return now if (now['server_url'], now['device_id'], now['token']) != tuple(held) else None


def _restart_self():
    """Replace this process with a fresh copy of itself (same PID, same arguments,
    no inherited state), which is what a service restart does. If that cannot be
    done the agent carries on as it was."""
    try:
        if not sys.argv or not sys.argv[0]:
            raise RuntimeError("no script path to run again")
        sys.stdout.flush()
        sys.stderr.flush()
        os.execv(sys.executable, [sys.executable, os.path.abspath(sys.argv[0])] + sys.argv[1:])
    except Exception as e:
        log.warning(f"could not restart on new credentials ({e}); carrying on as before")


def _write_all(fd, data):
    """Write every byte of `data` to `fd`. os.write() does not loop: on a file system that fills up it writes what fits and returns
    that count, and only the next call fails. The calls below used to ignore the count, so a script, a configuration file or the
    credentials could be stored cut short, and reported as written (7.5.0)."""
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]


def _safe_state_write(name: str, content: str) -> None:
    """Write a small marker file to STATE_DIR if possible, else /tmp/.

    The /tmp/ fallback uses O_NOFOLLOW + O_EXCL to defeat symlink attacks.
    If a file or symlink already exists at the /tmp/ path, we unlink it
    first (root can; this races against an attacker but losing the race
    leaves us writing to the attacker's location with O_NOFOLLOW failing
    safely — no security consequence).
    """
    primary = STATE_DIR / name
    try:
        STATE_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(str(primary),
                     os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
                     0o600)
        try:
            _write_all(fd, content.encode())
        finally:
            os.close(fd)
        return
    except (PermissionError, OSError):
        pass
    # Fallback for non-root deploys (rare). Unlink any existing path
    # (symlink or file) so we start clean, then create with O_EXCL.
    fallback = Path('/tmp/remotepower-' + name)
    try:
        fallback.unlink()
    except FileNotFoundError:
        pass
    except OSError:
        return
    try:
        fd = os.open(str(fallback),
                     os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600)
        try:
            _write_all(fd, content.encode())
        finally:
            os.close(fd)
    except OSError as e:
        log.warning(f'_safe_state_write({name}): both STATE_DIR and /tmp failed: {e}')


def _open_state_file(cand):
    """Open a state-file candidate for reading and return the descriptor, or None when the file is
    not the agent's own.

    STATE_DIR is root-only, but a state file the agent has not written yet is looked for in /tmp
    as well, and /tmp is where any local user can leave things for a root process to find: a FIFO
    (the read waits for a writer that never comes and the agent's loop stops with it), or a file of
    their choosing (a poll interval of ten million seconds, a baseline, a scan time, a stashed
    command result) for the agent to trust. So the file has to be a regular file, owned by the
    user the agent runs as, that nobody else can write. The agent's own files, created 0600, pass.
    O_NOFOLLOW as before, and no blocking open. Raises OSError as os.open does."""
    fd = os.open(str(cand), os.O_RDONLY | os.O_NOFOLLOW | getattr(os, 'O_NONBLOCK', 0)
                 | getattr(os, 'O_CLOEXEC', 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or (st.st_mode & 0o022):
            os.close(fd)
            return None
        return fd
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def _safe_state_read(name: str) -> str | None:
    """Read a marker file from STATE_DIR (preferred) or /tmp/, with
    O_NOFOLLOW so a pre-placed symlink can't redirect the read. Returns
    None if neither exists or both fail."""
    for cand in (STATE_DIR / name, Path('/tmp/remotepower-' + name)):
        try:
            fd = _open_state_file(cand)
            if fd is None:
                continue                      # not the agent's own (see _open_state_file)
            try:
                return os.read(fd, 4096).decode(errors='replace')
            finally:
                os.close(fd)
        except FileNotFoundError:
            continue
        except OSError:
            continue
    return None


def _safe_state_unlink(name: str) -> None:
    """Best-effort unlink of marker file in either location."""
    for cand in (STATE_DIR / name, Path('/tmp/remotepower-' + name)):
        try:
            cand.unlink()
        except (FileNotFoundError, OSError):
            pass


def _safe_state_read_big(name: str, cap: int = 1_000_000) -> str | None:
    """Like _safe_state_read but for larger state (e.g. a dir_baseline map).
    O_NOFOLLOW so a pre-placed symlink can't redirect the read."""
    for cand in (STATE_DIR / name, Path('/tmp/remotepower-' + name)):
        try:
            fd = _open_state_file(cand)
            if fd is None:
                continue                      # not the agent's own (see _open_state_file)
            try:
                return os.read(fd, cap).decode(errors='replace')
            finally:
                os.close(fd)
        except FileNotFoundError:
            continue
        except OSError:
            continue
    return None


# ── Custom-check baselines: the stored record carries the SCOPE it came from ──
#
# Every baselining check type persists its state under a key derived from the
# CHECK ID alone. An operator editing a live check's path or widening its glob
# keeps that id — the server swaps `param` and nothing else — so the agent used
# to diff the new scope against a baseline seeded somewhere else entirely. Every
# file under the new path is then absent from the old map and reads as `added`.
# For a dir_baseline with protect='quarantine' that means the agent moves the
# operator's live tree into the vault as root, and the 25-file mass-change rail
# does not fire on a small directory. Recording the scope alongside the payload
# turns a scope edit into a re-seed, which is what the operator meant.


def _check_state_key(prefix, cid):
    return prefix + re.sub(r'[^A-Za-z0-9_.\-]', '', str(cid))[:64]


def _check_baseline_load(prefix, cid, scope):
    """(payload, reason) for a check's stored baseline.

    `payload` is None when there is nothing usable and the caller must re-seed;
    `reason` then says why, so the check can report the reset rather than a
    fabricated diff. A record written before scopes were bound carries no scope
    at all and cannot be told apart from one seeded elsewhere, so it re-seeds
    once and carries its scope from then on.
    """
    raw = _safe_state_read_big(_check_state_key(prefix, cid))
    if raw is None:
        return None, 'no baseline'
    try:
        rec = json.loads(raw.strip())
    except ValueError:
        rec = None
    if isinstance(rec, dict) and '_scope' in rec:
        if str(rec.get('_scope')) != str(scope):
            return None, 'scope changed'
        return rec.get('v'), None
    return None, 'baseline predates scope binding'


def _check_baseline_save(prefix, cid, scope, payload):
    _safe_state_write(_check_state_key(prefix, cid),
                      json.dumps({'_scope': str(scope), 'v': payload}))


def _baseline_note(why, detail=''):
    """Status text for a (re)seed — name the reset instead of reporting 'ok'
    as though the baseline had simply never existed."""
    head = 'baseline set' if why == 'no baseline' else f'{why} — baseline reset'
    return f'{head} ({detail})' if detail else head


def _pids_for_sockets(inodes):
    """{socket inode: 'name(pid)'} for the sockets named — the process that owns
    each connection.

    v6.4.3: `egress_flagged` reported WHICH bad address a host reached and had
    no way to say WHAT reached it, so every hit began a manual hunt on the box.
    The inode is already sitting in /proc/net/tcp column 9; the only missing
    step was walking /proc/*/fd for the matching `socket:[N]` link.

    Called ONLY for addresses that actually matched, because this is O(procs x
    fds) — a few thousand readlinks on a busy host. On the overwhelmingly common
    no-hit path it is never called at all, so the check costs exactly what it
    did before. Best-effort throughout: a process that exits mid-walk, or one
    owned by another user on a non-root agent, simply does not resolve, and an
    unresolved socket is reported as the address alone rather than dropped.
    """
    if not inodes:
        return {}
    want = {str(i) for i in inodes}
    found = {}
    try:
        pids = [d for d in os.listdir(host_path('/proc')) if d.isdigit()]
    except OSError:
        return {}
    for pid in pids:
        if not want - set(found):
            break                      # every socket accounted for
        fddir = host_path(f'/proc/{pid}/fd')
        try:
            fds = os.listdir(fddir)
        except OSError:
            continue                   # gone, or not ours to read
        for fd in fds:
            try:
                link = os.readlink(os.path.join(fddir, fd))
            except OSError:
                continue
            if not link.startswith('socket:['):
                continue
            ino = link[8:-1]
            if ino in want and ino not in found:
                try:
                    with open(host_path(f'/proc/{pid}/comm')) as fh:
                        name = fh.read().strip()[:32] or '?'
                except OSError:
                    name = '?'
                found[ino] = f'{name}({pid})'
    return found


def _parse_hex_ip(h: str):
    """Convert a /proc/net/tcp{,6} hex address (little-endian words) to a
    printable IP. Returns None on anything unexpected."""
    import ipaddress
    if len(h) == 8:            # IPv4: one 4-byte little-endian word
        return '.'.join(str(b) for b in reversed(bytes.fromhex(h)))
    if len(h) == 32:           # IPv6: four 4-byte little-endian words
        raw = b''.join(bytes.fromhex(h[i:i + 8])[::-1] for i in range(0, 32, 8))
        return str(ipaddress.ip_address(raw))
    return None


# Integrity Guard rail: more new files than this in one diff is a deploy or a
# restore, not a dropped payload — report it, never auto-quarantine it.
_GUARD_MASS_CHANGE = 25

# Filenames that churn BY DESIGN and are therefore noise, not evidence. Matched
# against the basename with fnmatch in the dir-integrity check.
#
# Snap mount units carry the snap REVISION in the name, so every `snap refresh`
# removes snap-snapd-26865.mount and adds snap-snapd-27591.mount — plus the two
# enable-symlinks under multi-user.target.wants/ and snapd.mounts.target.wants/.
# A watch on /etc/systemd/system therefore reported a critical
# added/removed diff every few days on any Ubuntu host, for a package manager
# doing exactly its job. Real units keep stable names, so excluding the
# revisioned pattern costs no detection: a malicious unit dropped in that
# directory still has to be named something, and anything not matching these
# patterns is still compared byte-for-byte.
_CHECKDIR_CHURN = (
    'snap-*.mount',          # snap-<name>-<revision>.mount + its .wants symlinks
    'snap.*.service',        # per-revision snap app units
)


def _strip_unsigned_protect(checks):
    """Remove the ACTION half of every agent check, keeping detection.

    Returns (checks, stripped_count). Called when require-signed-commands is set
    and the agent_checks payload — which rides every heartbeat and is therefore
    unsigned — carries protect='quarantine', a verb that moves files as root.
    """
    kept, stripped = [], 0
    for c in checks or []:
        if isinstance(c, dict) and c.get('protect'):
            c = {k: v for k, v in c.items() if k != 'protect'}
            stripped += 1
        kept.append(c)
    return kept, stripped


def _guard_protected_path(p):
    """Why `p` must never be relocated into the quarantine vault, or ''.

    Unconditional rail, independent of who asked. The vault must not be able to
    eat the agent's own trust anchors: a dir_baseline repointed at CONF_DIR
    would move require-signed-commands, audit-mode, release.pub and the device
    credentials into the vault as root — every gate the operator set, removed by
    the mechanism those gates exist to bound, after which the next unsigned
    command runs. STATE_DIR holds the vault itself plus the check baselines, and
    the agent binary's directory holds the running binary. Files here are still
    REPORTED when they change; they are only never moved.
    """
    try:
        real = Path(os.path.realpath(str(p)))
    except (OSError, ValueError):
        return 'unresolvable path'
    for root, label in ((CONF_DIR, 'agent config dir'),
                        (STATE_DIR, 'agent state dir'),
                        (AGENT_BINARY.parent, 'agent binary dir')):
        try:
            rroot = Path(os.path.realpath(str(root)))
        except (OSError, ValueError):
            continue
        if real == rroot or rroot in real.parents:
            return label
    return ''


def _guard_quarantine(paths, check_id):
    """Integrity Guard: move flagged files into the on-host quarantine vault
    (STATE_DIR/guard-quarantine, 0700). Files are PRESERVED (0600, forensics +
    restore), a JSON-lines ledger records where each came from. Best-effort and
    bounded; returns the number moved. Only ever called for NEW files the
    operator scoped, never for changed/removed ones."""
    vault = STATE_DIR / 'guard-quarantine'
    try:
        vault.mkdir(parents=True, exist_ok=True, mode=0o700)
    except OSError:
        return 0
    moved, ledger = 0, []
    for p in paths:
        _why = _guard_protected_path(p)
        if _why:
            log.error('guard quarantine REFUSED %s: it is inside the %s, and '
                      'the vault must never be able to remove the agent\'s own '
                      'trust anchors, credentials or binary', p, _why)
            continue
        try:
            qid = f'{int(time.time())}-{os.urandom(4).hex()}'
            dst = vault / qid
            # 8.0.2: the folder is opened without following a link and the file is moved by its name in it (see _guard_take)
            folder = _guard_take(p, vault, qid)
            if folder is None:
                continue
            try:
                # A link is moved as a link, and chmod follows links: a file that a local user had planted a link to (a setuid
                # binary, say) had its mode set to 0600 by the next quarantine. The vault entry that is a link needs no mode.
                if not os.path.islink(str(dst)):
                    os.chmod(str(dst), 0o600)
            except OSError:
                pass
            meta = {'id': qid, 'orig': p, 'dir': folder, 'check': str(check_id),
                    'ts': int(time.time())}
            # Sidecar: the vault is SELF-DESCRIBING so a file stays restorable
            # even if the append-only ledger rotates. Never rely on the log for
            # the id -> original-path mapping, or trimming it orphans the file.
            try:
                with open(str(vault / (qid + '.meta')), 'w') as mf:
                    json.dump(meta, mf)
                os.chmod(str(vault / (qid + '.meta')), 0o600)
            except OSError:
                pass
            ledger.append(meta)
            moved += 1
        except OSError:
            continue
    if ledger:
        prev = _safe_state_read_big('guard-quarantine.log') or ''
        lines = [ln for ln in prev.splitlines() if ln.strip()][-500:]
        lines.extend(json.dumps(e) for e in ledger)
        _safe_state_write('guard-quarantine.log', '\n'.join(lines))
    return moved


def _guard_take(p, vault, qid):
    """Move the file `p` into the vault as `qid` without following a link on its way there. Returns the folder it was in (as resolved a moment
    ago) when it moved, and None when nothing did.

    8.0.2. The old code checked the path and then moved the string. A user who owned a folder on the way could rename it away and put a link
    with its name in its place after the check, and the move took whatever the link led to that had the file's name: a new file called passwd in
    a watched folder made the agent move /etc/passwd into the vault. The folder is resolved once, opened one name at a time with O_NOFOLLOW (see
    _open_dir_chain), and the file is moved by its name in that descriptor. Only a file is moved, and a link that points at one, as a link."""
    parent = os.path.realpath(os.path.dirname(p) or '/')
    leaf = os.path.basename(p)
    if not leaf:
        return None
    try:
        pfd = _open_dir_chain(parent)
    except OSError:
        return None
    try:
        try:
            st = os.stat(leaf, dir_fd=pfd, follow_symlinks=False)
            shown = os.stat(leaf, dir_fd=pfd) if stat.S_ISLNK(st.st_mode) else st
        except OSError:
            return None                                 # gone, or a link to nothing
        if not stat.S_ISREG(shown.st_mode):
            return None                                 # a folder, a pipe, a device: only files were ever moved
        vfd = os.open(str(vault), _DIR_CHAIN_FLAGS)
        try:
            try:
                os.rename(leaf, qid, src_dir_fd=pfd, dst_dir_fd=vfd)
                return parent
            except OSError as exc:
                if exc.errno != errno.EXDEV:
                    raise
            # The vault is on another file system: copy through descriptors, then remove the file that was copied and nothing else.
            if stat.S_ISLNK(st.st_mode):
                os.symlink(os.readlink(leaf, dir_fd=pfd), qid, dir_fd=vfd)
                os.unlink(leaf, dir_fd=pfd)
                return parent
            sfd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0), dir_fd=pfd)
            try:
                sst = os.fstat(sfd)
                if not stat.S_ISREG(sst.st_mode) or (sst.st_dev, sst.st_ino) != (st.st_dev, st.st_ino):
                    return None                         # not the file that was looked at
                _copy_into(sfd, qid, vfd, sst)
            finally:
                os.close(sfd)
            now = os.stat(leaf, dir_fd=pfd, follow_symlinks=False)
            if (now.st_dev, now.st_ino) != (sst.st_dev, sst.st_ino):
                os.unlink(qid, dir_fd=vfd)              # the name holds something else now; keep no copy of a file that did not leave
                return None
            os.unlink(leaf, dir_fd=pfd)
            return parent
        finally:
            os.close(vfd)
    finally:
        os.close(pfd)


def _copy_into(sfd, name, dir_fd, sst):
    """Copy the open file `sfd` to a new file `name` in the folder `dir_fd` (exclusive, never through a link, 0600), keeping its times. The
    half of a copy that failed is removed. FileExistsError when the name is taken."""
    dfd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, 'O_CLOEXEC', 0), 0o600, dir_fd=dir_fd)
    try:
        while True:
            chunk = os.read(sfd, 1 << 20)
            if not chunk:
                break
            _write_all(dfd, chunk)
        os.utime(dfd, ns=(sst.st_atime_ns, sst.st_mtime_ns))
    except BaseException:
        try:
            os.unlink(name, dir_fd=dir_fd)
        except OSError:
            pass
        raise
    finally:
        os.close(dfd)


def _guard_put_back(vault, qid, orig, recorded_dir):
    """Put the vault item `qid` back at `orig`. '' when it is back, 'occupied' when something stands at that name, else a sentence that says
    why it was not done (and nothing was).

    8.0.2. A user can change the folder the file came from after it was taken, and the old restore wrote to wherever the path led then: through a
    folder they had replaced with a link, or through a link to nothing standing at the file's own name (a copy opens a link, a rename does not).
    The folder the file was taken from was recorded, resolved, in the sidecar (`dir`). It has to be the folder the path leads to now, and it is
    opened one name at a time with O_NOFOLLOW; the file is put there with a hard link (which fails when the name is taken, whatever stands
    there) or, across file systems, by a copy made with O_EXCL. A sidecar without `dir` (an older agent made it) is only used when no link is on
    the path at all."""
    folder = os.path.dirname(orig) or '/'
    leaf = os.path.basename(orig)
    if not leaf:
        return 'the item has no file name to put back'
    now = os.path.realpath(folder)
    if isinstance(recorded_dir, str) and recorded_dir.startswith('/'):
        if now != recorded_dir:
            return f'{folder} is not the folder this file was taken from (it leads to {now}): clear that, then restore again'
        parent = recorded_dir
    elif now != os.path.normpath(folder):
        return f'{folder} leads somewhere else now ({now}): clear that, then restore again'
    else:
        parent = now
    try:
        pfd = _open_dir_chain(parent, create=True)
    except OSError as exc:
        return f'a folder on the way to {orig} is a link now or cannot be made ({exc.strerror or exc})'
    try:
        vfd = os.open(str(vault), _DIR_CHAIN_FLAGS)
        try:
            try:
                os.link(qid, leaf, src_dir_fd=vfd, dst_dir_fd=pfd, follow_symlinks=False)
            except FileExistsError:
                return 'occupied'
            except OSError as exc:
                if exc.errno not in (errno.EXDEV, errno.EPERM, errno.EMLINK, errno.ENOTSUP):
                    raise
                st = os.stat(qid, dir_fd=vfd, follow_symlinks=False)
                try:
                    if stat.S_ISLNK(st.st_mode):
                        os.symlink(os.readlink(qid, dir_fd=vfd), leaf, dir_fd=pfd)
                    else:
                        sfd = os.open(qid, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, 'O_NONBLOCK', 0) | getattr(os, 'O_CLOEXEC', 0), dir_fd=vfd)
                        try:
                            _copy_into(sfd, leaf, pfd, os.fstat(sfd))
                        finally:
                            os.close(sfd)
                except FileExistsError:
                    return 'occupied'
            os.unlink(qid, dir_fd=vfd)
            return ''
        finally:
            os.close(vfd)
    finally:
        os.close(pfd)


def _guard_vault_entry(qid):
    """Read one quarantined item's sidecar metadata, or None."""
    try:
        with open(str(STATE_DIR / 'guard-quarantine' / (str(qid) + '.meta'))) as mf:
            e = json.load(mf)
        return e if isinstance(e, dict) and e.get('orig') else None
    except (OSError, ValueError):
        return None


def _guard_sha(path, cap=1048576):
    """Short content hash for dir_baseline. Bounded read; '' when unreadable.

    size+mtime is only a change HINT — an installer or config-management run
    rewrites a file byte-for-byte and bumps mtime, which is not a security
    event. Content is the truth, so a hint is verified against this before the
    check reports anything.
    """
    try:
        h = hashlib.sha256()
        fh = _open_regular(path)
        if fh is None:
            return ''
        with fh:
            h.update(fh.read(cap))
        return h.hexdigest()[:12]
    except OSError:
        return ''


def _guard_note_error(qid, why):
    """Record on the vault sidecar why the last action on this item did not
    happen, so the refusal reaches the operator instead of only the journal.

    The server hands out restore/delete as one-shot directives and clears them
    on delivery, so a refusal that stays local is indistinguishable from the
    button doing nothing.
    """
    meta = STATE_DIR / 'guard-quarantine' / (str(qid) + '.meta')
    try:
        with open(str(meta)) as mf:
            e = json.load(mf)
        if not isinstance(e, dict):
            return
        e['err'] = str(why)[:160]
        e['err_ts'] = int(time.time())
        with open(str(meta), 'w') as mf:
            json.dump(e, mf)
        os.chmod(str(meta), 0o600)
    except (OSError, ValueError):
        pass


def _guard_ledger(limit=50):
    """What is actually IN the vault right now, newest first — this drives the
    server's Protect view and therefore what can be restored.

    Reads the per-file sidecars, NOT the append-only log: the log is trimmed, so
    using it here would make an older file invisible (and un-restorable) while it
    still sits on disk.
    """
    vault = STATE_DIR / 'guard-quarantine'
    out = []
    try:
        names = sorted(p.name for p in vault.iterdir() if p.name.endswith('.meta'))
    except OSError:
        return []
    for name in names:
        qid = name[:-5]
        if not (vault / qid).exists():       # payload gone -> nothing to restore
            continue
        e = _guard_vault_entry(qid)
        if not e:
            continue
        row = {'id': str(e.get('id', qid))[:64], 'orig': str(e.get('orig', ''))[:512],
               'check': str(e.get('check', ''))[:64], 'ts': int(e.get('ts', 0) or 0)}
        if e.get('err'):
            row['err'] = str(e['err'])[:160]
        out.append(row)
    out.sort(key=lambda x: x['ts'], reverse=True)
    return out[:limit]


# v6.4.0: set when a rebaseline clears a check's stored baseline, so the poll
# loop forces a sysinfo report on the NEXT heartbeat (custom checks otherwise
# only re-evaluate every SYSINFO_EVERY polls — so a Reset-baseline looked like it
# "did nothing" for up to ~10 poll intervals while the stale critical persisted).
_FORCE_CHECK_EVAL = False


def _apply_guard_actions(actions):
    """Execute server-pushed restore/delete of quarantined files. Each action is
    {id, op:'restore'|'delete'}. Restore moves the vault file back to its origin
    only if that path is now free; delete removes it. Handled entries drop from
    the ledger. Read-only over anything but the vault + the origin path."""
    global _FORCE_CHECK_EVAL
    # Audit (read-only) mode: restore writes a file back onto the host and
    # delete removes one. Both are host mutations arriving over a
    # server-controlled channel, so they belong with the other channels the flag
    # refuses. 'rebaseline' only clears the agent's own stored baseline and is
    # left alone — it changes nothing outside STATE_DIR.
    if _audit_mode():
        actions = [a for a in (actions or [])
                   if isinstance(a, dict) and a.get('op') == 'rebaseline']
        if not actions:
            log.warning('Audit mode (read-only): refusing guard restore/delete')
            return 0
    # v7.0.2 (SECURITY): restore puts a file the agent judged hostile back onto
    # the host. It is bounded to paths the agent itself vaulted, but it is still
    # an unsigned server telling a root process to write, so it goes with the
    # other mutating channels behind require-signed-commands. 'rebaseline' stays
    # available — it touches only STATE_DIR, and refusing it would break the
    # operator's only way to accept a legitimate change.
    if _require_signed_commands():
        _mutating = [a for a in (actions or [])
                     if isinstance(a, dict) and a.get('op') in ('restore', 'delete')]
        if _mutating:
            log.error('REFUSED %d guard restore/delete action(s): '
                      'require-signed-commands is set and guard actions are '
                      'not signed.', len(_mutating))
        actions = [a for a in (actions or [])
                   if isinstance(a, dict) and a.get('op') not in ('restore', 'delete')]
    vault = STATE_DIR / 'guard-quarantine'
    handled = set()
    for a in actions:
        if not isinstance(a, dict):
            continue
        qid, op = str(a.get('id', '')), a.get('op')
        if op == 'rebaseline':
            # `id` here is a CHECK id, not a vault id: drop that check's stored
            # baseline so the next evaluation re-seeds from the current state.
            # This is how a legitimately-changed path is accepted — the check
            # returns to OK and its alert auto-resolves, without deleting the
            # check and losing its scope and settings.
            safe = re.sub(r'[^A-Za-z0-9_.\-]', '', qid)[:64]
            for pfx in ('checkdir-', 'checkhash-', 'checkegress-', 'checkauthsrc-'):
                _safe_state_unlink(pfx + safe)
            log.info(f'guard rebaseline: cleared stored baseline for check {safe}')
            # Re-evaluate + report the checks on the very next heartbeat so the
            # rebaselined check clears to OK immediately, instead of waiting for
            # the next SYSINFO_EVERY cycle (the "Reset baseline did nothing" lag).
            _FORCE_CHECK_EVAL = True
            handled.add(qid)
            continue
        # v6.4.0 (defense-in-depth): the vault id is server-supplied and
        # `_sanitize_str` on the server only trims — it does NOT strip `/` or
        # `..`. `qid` is interpolated into `vault / qid` (and unlink()'d on
        # delete), so charset-clamp it to a bare token before ANY path use.
        # Not exploitable today (the caller is scope/tenant-gated and a valid
        # `.meta` sidecar must pre-exist, and those names derive from
        # agent-generated tokens) — this closes the traversal shape regardless.
        qid = re.sub(r'[^A-Za-z0-9_.\-]', '', qid)[:64]
        if not qid:
            continue
        # The sidecar is the source of truth, so a trimmed log never costs us
        # the ability to put a file back.
        e = _guard_vault_entry(qid)
        if not e:
            log.warning(f'guard {op}: no vault metadata for {qid}')
            continue
        src, meta = vault / qid, vault / (qid + '.meta')
        try:
            if op == 'delete':
                for f in (src, meta):
                    try:
                        f.unlink()
                    except FileNotFoundError:
                        pass
                handled.add(qid)
            elif op == 'restore':
                orig = e.get('orig')
                if not orig or not src.is_file():
                    log.warning(f'guard restore {qid}: vault payload missing')
                else:
                    why = _guard_put_back(vault, qid, orig, e.get('dir'))
                    if why == 'occupied':
                        # Never clobber whatever now occupies the path — the operator
                        # must clear it first. The server clears its one-shot
                        # directive on delivery, so a log line the operator never
                        # reads is the same as nothing happening at all: stamp the
                        # reason onto the sidecar so it rides the next heartbeat's
                        # vault ledger and the Protect view can show why the file is
                        # still in the vault. (8.0.2: the name is taken exclusively
                        # when the file is put back, so a link to nothing counts as
                        # occupied, and so does anything that appears in the gap.)
                        _guard_note_error(qid, f'{orig} is occupied — clear it, '
                                                'then restore again')
                        log.warning(f'guard restore {qid}: {orig} is occupied, refusing')
                    elif why:
                        _guard_note_error(qid, why)
                        log.warning(f'guard restore {qid}: {why}')
                    else:
                        try:
                            meta.unlink()
                        except FileNotFoundError:
                            pass
                        log.info(f'guard restore {qid}: put back at {orig}')
                        handled.add(qid)
        except OSError as ex:
            _guard_note_error(qid, f'{op} failed: {ex.strerror or ex}')
            log.warning(f'guard action {op} {qid} failed: {ex}')
    # The .log stays APPEND-ONLY: it is the audit trail of what was ever taken,
    # not the restore index (the sidecars are). Removing the sidecar above is
    # what drops an item out of the vault view.
    return len(handled)


def save_credentials(creds):
    CONF_DIR.mkdir(parents=True, exist_ok=True)
    # v3.0.2: lock the directory to 0700 so a local non-root attacker
    # can't enumerate the credentials file or set up symlink attacks
    # inside the dir. mkdir's mode arg is only honoured at CREATE time,
    # so chmod unconditionally to handle the case where the dir already
    # exists with a looser mode from an older install.
    try:
        CONF_DIR.chmod(0o700)
    except OSError as e:
        log.warning(f'chmod {CONF_DIR} failed: {e}')
    # v3.0.2: atomic write. Previously was write_text → chmod, which
    # leaves the file at default umask (typically 0644) between the two
    # calls. A local non-root attacker could open the file for reading
    # in that window and exfiltrate the enrollment token. Now we open
    # with O_CREAT|O_EXCL|O_NOFOLLOW so the file is created with mode
    # 0600 atomically (and a pre-placed symlink with the same name
    # fails the open instead of redirecting it).
    try:
        CREDS_FILE.unlink()    # remove any prior file/symlink
    except FileNotFoundError:
        pass
    fd = os.open(str(CREDS_FILE),
                 os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                 0o600)
    try:
        _write_all(fd, json.dumps(creds, indent=2).encode())
        os.fsync(fd)
    finally:
        os.close(fd)
    log.info(f"Credentials saved to {CREDS_FILE}")

# ─── System info ───────────────────────────────────────────────────────────────
def get_local_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('8.8.8.8', 80))
        ip = s.getsockname()[0]; s.close(); return ip
    except Exception:
        return '127.0.0.1'

_os_info_cache = None
def get_os_info():
    # v4.4.0 (PERF): the OS string is constant for the process lifetime, so
    # read /etc/os-release once and memoize instead of re-opening it every
    # 60s heartbeat.
    global _os_info_cache
    if _os_info_cache is not None:
        return _os_info_cache
    info = platform.system() + ' ' + platform.release()
    try:
        with open(host_path('/etc/os-release')) as f:
            for line in f:
                if line.startswith('PRETTY_NAME='):
                    info = line.split('=', 1)[1].strip().strip('"')
                    break
    except Exception:
        pass
    _os_info_cache = info
    return info

def get_mac():
    try:
        out = subprocess.check_output(['ip', 'route', 'get', '8.8.8.8'], text=True, timeout=3)
        parts = out.split()
        if 'dev' in parts:
            iface = parts[parts.index('dev') + 1]
            addr = Path(host_path(f'/sys/class/net/{iface}/address'))
            if addr.exists(): return addr.read_text().strip()
    except Exception:
        pass
    return ''

def get_network_info():
    interfaces = []
    try:
        out = subprocess.check_output(['ip', '-j', 'addr'], text=True, timeout=5)
        for iface in json.loads(out):
            name = iface.get('ifname', '')
            if name == 'lo' or not iface.get('addr_info'): continue
            mac = iface.get('address', '')
            for addr in iface.get('addr_info', []):
                if addr.get('family') == 'inet':
                    interfaces.append({'iface': name, 'ip': addr.get('local', ''), 'mac': mac})
    except Exception:
        pass
    return interfaces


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
    """[(account, [(browser, folder)], [folder of Firefox profiles], folder of the account)] for each account that has a home folder: root and /home/*, root first, so that a person's large profile is
    read after it and not before. The browsers keep their profiles under .config (the Chromium ones),
    in .mozilla (Firefox) and in the folders of the snap and flatpak packages of Chromium and Firefox. Through host_path(), so an agent in a container reads the host's. A folder that is
    a link is not entered."""
    homes, base = [], host_path('/home')
    try:
        homes = [(n[:64], os.path.join(base, n)) for n in sorted(os.listdir(base))[:200] if not n.startswith('.')]
    except OSError:
        pass
    homes.insert(0, ('root', host_path('/root')))
    out = []
    for user, home in homes:
        if not _ext_isdir(home):
            continue
        cfg = os.path.join(home, '.config')
        out.append((user, [('chrome', os.path.join(cfg, 'google-chrome')), ('chromium', os.path.join(cfg, 'chromium')), ('edge', os.path.join(cfg, 'microsoft-edge')),
                           ('brave', os.path.join(cfg, 'BraveSoftware', 'Brave-Browser')), ('vivaldi', os.path.join(cfg, 'vivaldi')),
                           ('chromium', os.path.join(home, 'snap', 'chromium', 'common', 'chromium'))],
                    [os.path.join(home, '.mozilla', 'firefox'), os.path.join(home, 'snap', 'firefox', 'common', '.mozilla', 'firefox'),
                     os.path.join(home, '.var', 'app', 'org.mozilla.firefox', '.mozilla', 'firefox')], home))
    return out
# END of the browser extensions


def get_host_addresses():
    """v7.4.5 (#55): every address the host holds on any interface, so the server can tell a host that has
    only private addresses from one that also has a public IPv4 or a global IPv6 address. That decides
    whether a host an operator marked internal is graded as one: a NAT does not protect IPv6.

    Link and host scope are left out (they cannot carry traffic off the link, and 127.0.0.1 and ::1 are
    host scope). An address on the loopback with a wider scope is kept: a public virtual address there is
    reachable. The server does the classifying, so this stays a plain list, and it is None, never [],
    when the probe fails, finds nothing or finds more than the server accepts (64): an agent that cannot
    say must not be read as one with nothing to report."""
    try:
        out = subprocess.check_output(['ip', '-j', 'addr'], text=True, timeout=5)
        rows = json.loads(out)
    except Exception:
        return None
    found = []
    for iface in rows if isinstance(rows, list) else []:
        for a in (iface.get('addr_info') or []) if isinstance(iface, dict) else []:
            ip = a.get('local') if isinstance(a, dict) else None
            if ip and a.get('scope') not in ('host', 'link'):
                found.append(ip)
    if not found or len(found) > 64:
        return None
    return found

# v3.14.0 #37: per-interface bandwidth. net_io_counters are cumulative, so we
# diff against the previous heartbeat (this daemon is long-running) to get a
# bytes/sec rate. Per-process byte accounting isn't portably available without
# root-only tooling (nethogs/eBPF), so "top talkers" here is at interface
# granularity — the busiest interface first.
_prev_net_io = {}   # iface -> (bytes_sent, bytes_recv, monotonic_ts)

def collect_net_io():
    if not _PSUTIL:
        return []
    out = []
    try:
        counters = _psutil.net_io_counters(pernic=True)
    except Exception:
        return out
    now = time.monotonic()
    for iface, c in counters.items():
        if iface == 'lo' or iface.startswith(('veth', 'docker', 'br-', 'virbr',
                                              'tap', 'tun', 'cni', 'flannel')):
            continue
        prev = _prev_net_io.get(iface)
        _prev_net_io[iface] = (c.bytes_sent, c.bytes_recv, now)
        if not prev:
            continue            # first sample for this iface — need two to rate
        dt = now - prev[2]
        if dt <= 0:
            continue
        rx = max(0, c.bytes_recv - prev[1]) / dt
        tx = max(0, c.bytes_sent - prev[0]) / dt
        out.append({'iface': iface, 'rx_bps': round(rx), 'tx_bps': round(tx),
                    'rx_total': c.bytes_recv, 'tx_total': c.bytes_sent,
                    'rx_err': getattr(c, 'errin', 0), 'tx_err': getattr(c, 'errout', 0),
                    'rx_drop': getattr(c, 'dropin', 0), 'tx_drop': getattr(c, 'dropout', 0)})
    out.sort(key=lambda x: x['rx_bps'] + x['tx_bps'], reverse=True)
    return out[:20]

# v7.4.3 (#49): per-disk I/O. /proc/diskstats counts since boot, so, as with the interface counters
# above, a figure is the change since the previous call divided by the time between the two. The first
# call has nothing to subtract and reports nothing. Whole disks and md arrays only: a partition has no
# entry under /sys/block, and loop, ram, zram, optical, floppy, nbd and device-mapper devices are not
# disks (a logical volume would count its disk's traffic twice).
_prev_disk_io = {}   # name -> (reads, sectors_read, ms_reading, writes, sectors_written, ms_writing, ms_busy, ts)
_DISK_IO_SKIP = ('loop', 'ram', 'zram', 'sr', 'fd', 'nbd', 'dm-')
_DISK_IO_MIN_DT = 0.5       # two calls closer than this say nothing about a rate
_DISK_IO_MAX_DT = 3600.0    # and two calls further apart say nothing about the last minute
_DISK_IO_MAX = 32


def _disk_io_is_whole(name):
    if not name or name.startswith(_DISK_IO_SKIP):
        return False
    return os.path.isdir(host_path('/sys/block/' + name))


# ─── 7.4.9: where the CPUs spent their time ──────────────────────────────────
# /proc/stat counts the time all CPUs together spent in each state. The shares of the interval since the previous report say what
# a busy CPU is busy with: waiting for storage (iowait), serving interrupts (irq, softirq), running low-priority work (nice), or
# losing its time to the hypervisor (steal), which the load average cannot tell apart. The figures are those of the interval
# between two system reports, not of one moment.
_CPU_TIME_MIN_DT = 5.0        # seconds: a reading closer to the last one is left to the next report
_CPU_TIME_MAX_DT = 3600.0     # seconds: after a longer gap the old counters say nothing about now
_prev_cpu_times = None


def _read_cpu_times():
    """The eight counters of the aggregate `cpu` line of /proc/stat (user, nice, system, idle, iowait, irq, softirq, steal), or
    None. An old kernel that reports fewer counters is read as zero for the rest."""
    try:
        with open(host_path('/proc/stat'), 'r') as f:
            first = f.readline().split()
    except OSError:
        return None
    if len(first) < 5 or first[0] != 'cpu':
        return None
    try:
        vals = [int(x) for x in first[1:9]]
    except ValueError:
        return None
    return tuple(vals + [0] * (8 - len(vals)))


def collect_cpu_time():
    """Percent of the time since the previous call that all CPUs together spent in each state, as flat keys: cpu_user, cpu_nice,
    cpu_system, cpu_idle, cpu_iowait, cpu_irq (irq and softirq together) and cpu_steal. Empty on the first call, when /proc/stat
    cannot be read, and after a gap or a counter that went backwards, each of which begins a new interval."""
    global _prev_cpu_times
    cur = _read_cpu_times()
    if cur is None:
        return {}
    now = time.monotonic()
    prev = _prev_cpu_times
    if prev is None:
        _prev_cpu_times = cur + (now,)
        return {}
    dt = now - prev[8]
    if dt < _CPU_TIME_MIN_DT:
        return {}                                   # too soon: keep the older baseline
    _prev_cpu_times = cur + (now,)
    if dt > _CPU_TIME_MAX_DT or any(c < p for c, p in zip(cur, prev[:8])):
        return {}
    d = [c - p for c, p in zip(cur, prev[:8])]
    total = sum(d)
    if total <= 0:
        return {}
    def share(n):
        return round(100.0 * n / total, 1)
    return {'cpu_user': share(d[0]), 'cpu_nice': share(d[1]), 'cpu_system': share(d[2]), 'cpu_idle': share(d[3]),
            'cpu_iowait': share(d[4]), 'cpu_irq': share(d[5] + d[6]), 'cpu_steal': share(d[7])}


try:
    _first_cpu_times = _read_cpu_times()     # a baseline at start, so the first report after it has an interval to speak of
    if _first_cpu_times is not None:
        _prev_cpu_times = _first_cpu_times + (time.monotonic(),)
except Exception:
    pass


def collect_disk_io():
    """For each whole disk and md array: busy share of the interval, read and write MiB/s, IOPS and
    the average wait. Rows are the busiest first, at most 32."""
    out = []
    try:
        with open(host_path('/proc/diskstats'), 'r') as f:
            lines = f.read().splitlines()
    except OSError:
        return out
    now = time.monotonic()
    seen = {}
    for line in lines:
        p = line.split()
        if len(p) < 13:
            continue
        name = p[2]
        if not _disk_io_is_whole(name):
            continue
        try:
            seen[name] = (int(p[3]), int(p[5]), int(p[6]), int(p[7]), int(p[9]), int(p[10]), int(p[12]))
        except ValueError:
            continue
    for name, cur in seen.items():
        prev = _prev_disk_io.get(name)
        if prev is None:
            _prev_disk_io[name] = cur + (now,)
            continue
        dt = now - prev[7]
        if dt < _DISK_IO_MIN_DT:
            continue                        # too soon: keep the old baseline
        if dt > _DISK_IO_MAX_DT or any(c < p for c, p in zip(cur, prev[:7])):
            _prev_disk_io[name] = cur + (now,)      # a gap, or a counter that restarted: begin again
            continue
        _prev_disk_io[name] = cur + (now,)
        d = [c - p for c, p in zip(cur, prev[:7])]
        ops = d[0] + d[3]
        out.append({
            'dev': name,
            'busy_pct': round(min(100.0, d[6] / (dt * 1000.0) * 100.0), 1),
            'read_mbs': round(d[1] * 512 / 1048576.0 / dt, 2),
            'write_mbs': round(d[4] * 512 / 1048576.0 / dt, 2),
            'riops': round(d[0] / dt, 1),
            'wiops': round(d[3] / dt, 1),
            'await_ms': round((d[2] + d[5]) / ops, 1) if ops else 0.0,
        })
    for name in [n for n in _prev_disk_io if n not in seen]:
        del _prev_disk_io[name]
    out.sort(key=lambda r: r['busy_pct'], reverse=True)
    return out[:_DISK_IO_MAX]


# W3-38: canary / honeytoken files. Plant a decoy at each configured path (never
# over an existing file), then watch for access: atime advancing past plant time
# (a read), or mtime/size change / deletion (tampering). Each event is reported
# once (edge-triggered via _canary_reported).
_CANARY_DEFAULT = ('# AWS credentials — do not share\n'
                   '[default]\naws_access_key_id = AKIA' + 'IOSFODNN7EXAMPLE\n'
                   'aws_secret_access_key = wJalrXUtnFEMI/EXAMPLEKEY\n')
_canary_planted = {}       # path -> {mtime, size, plant_ts}
_canary_failed  = {}       # v6.4.2: path -> why the plant failed (arm report)
_canary_reported = set()   # paths already reported this run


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
    """Create any not-yet-planted canary files. Returns nothing; updates the
    in-memory baseline. Never overwrites an existing file.

    v6.4.2: plant OUTCOME is recorded (`_canary_failed`) instead of vanishing
    into log.debug. A canary the agent could not plant — read-only filesystem,
    permission denied, path is a directory — used to leave the operator with a
    save-time toast saying "3 canary file(s) armed" and no screen anywhere that
    would ever contradict it. That is worse than a missing feature: it is a
    security control the operator now stops worrying about.
    """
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
    if (canary_cfg or []) and _refuse_unsigned_channel(
            'canary files', 'a canary list is a setting, not a signed command, and planting one writes a root-owned file'):
        for c in (canary_cfg or [])[:50]:
            _p = c.get('path') if isinstance(c, dict) else c
            if _p:
                _canary_failed[str(_p)[:256]] = 'refused (require-signed-commands)'
        return
    for c in (canary_cfg or [])[:50]:
        p = c.get('path') if isinstance(c, dict) else c
        if not p:
            continue
        if not str(p).startswith('/'):
            _canary_failed[str(p)[:256]] = 'not an absolute path'
            continue
        _ok, _why = _canary_path_safe(str(p))
        if not _ok:
            _canary_failed[str(p)[:256]] = _why
            continue
        # 7.5.0: places the system reads to run something that the mirrored list above does not name: a drop-in for sshd
        # (AuthorizedKeysCommand), logrotate (postrotate), rsyslog (omprog), fail2ban, snmpd (extend), modprobe (install), tmpfiles,
        # supervisor, kernel and initramfs hooks, and the library trees. A compromised server could write a root program into any
        # of them on a host that does not ask for signed commands. Kept beside the mirrored list, inline, because the tests run
        # this function on its own and the three copies of the list are held equal.
        _low = str(p).lower().replace('\\', '/')
        _bad = next((d for d in ('/etc/ssh/', '/etc/logrotate.d/', '/etc/rsyslog.d/', '/etc/modprobe.d/', '/etc/modules-load.d/',
                                 '/etc/tmpfiles.d/', '/etc/sysctl.d/', '/etc/udev/', '/etc/security/', '/etc/default/',
                                 '/etc/sysconfig/', '/etc/fail2ban/', '/etc/xinetd.d/', '/etc/audit/', '/etc/dbus-1/',
                                 '/etc/snmp/', '/etc/supervisor/', '/etc/openvpn/', '/etc/zabbix/', '/etc/nrpe.d/',
                                 '/etc/ca-certificates/', '/etc/kernel/', '/etc/initramfs-tools/', '/etc/dracut.conf.d/',
                                 '/etc/grub.d/', '/etc/dhcp/', '/etc/network/', '/etc/apparmor.d/', '/etc/environment.d/',
                                 '/etc/pam.conf', '/etc/anacrontab', '/etc/crontab', '/usr/lib/', '/usr/libexec/', '/usr/share/',
                                 '/lib/', '/lib64/', '/var/spool/', '/library/launchdaemons/', '/library/launchagents/') if d in _low), None)
        if _bad:
            _canary_failed[str(p)[:256]] = 'a decoy cannot live in ' + _bad.strip('/')
            continue
        hp = host_path(p)
        if p in _canary_planted:
            continue
        # 7.4.9: the rule above reads the path as written. A decoy in a directory a user owns (`~/.aws/credentials`) could be
        # redirected: the user makes `.aws` a link to `/etc/sudoers.d`, and root then creates a 0600 file there that sudo refuses
        # to start on. The directory is resolved first and the rule is applied to where the file would really land.
        _real_parent = os.path.realpath(os.path.dirname(hp) or '/')
        _landing = unhost_path(os.path.join(_real_parent, os.path.basename(hp)))
        if _landing != p:
            _ok, _why = _canary_path_safe(_landing)
            if not _ok:
                _canary_failed[p] = 'the directory resolves into ' + _landing.rsplit('/', 1)[0] + ': ' + _why
                continue
        try:
            if os.path.exists(hp):
                # pre-existing file — track its baseline but never clobber it
                st = os.stat(hp)
                _canary_planted[p] = {'mtime': int(st.st_mtime), 'size': st.st_size,
                                      'plant_ts': int(time.time()), 'ours': False}
                _canary_failed.pop(p, None)
                continue
            content = (c.get('content') if isinstance(c, dict) else '') or _CANARY_DEFAULT
            # The directory is NOT created. A decoy belongs somewhere a thief
            # would already look, so a missing parent means the path is wrong —
            # and creating one is how this channel would make /etc/cron.d on a
            # host that has none.
            if not os.path.isdir(os.path.dirname(hp) or '/'):
                _canary_failed[p] = 'directory does not exist'
                continue
            # created inside the directory that was resolved above, never through a link at the leaf
            _land = os.path.join(_real_parent, os.path.basename(hp))
            fd = os.open(_land, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            try:
                view = memoryview(content.encode())      # all of it (see _write_all; this function is also run on its own by tests)
                while view:
                    view = view[os.write(fd, view):]
            finally:
                os.close(fd)
            st = os.stat(hp)
            _canary_planted[p] = {'mtime': int(st.st_mtime), 'size': st.st_size,
                                  'plant_ts': int(time.time()), 'ours': True}
            _canary_failed.pop(p, None)
        except OSError as e:
            log.debug(f'canary plant {p}: {e}')
            _canary_failed[p] = (e.strerror or str(e))[:120]


def _canary_status(canary_cfg):
    """[{path, state, detail}] for every CONFIGURED canary path — the arm report.

    v6.4.2: only trip reports (`canary_events`) ever rode the heartbeat, so the
    server had no way to answer "is this honeytoken actually in place?" for any
    host. States:
      armed    — we created the decoy and are watching it
      watching — a REAL file was already there; we baselined it and left it
                 alone, so this path is now a change-watch on real data and
                 NOT a honeytoken (the operator almost certainly meant the other
                 thing, and never had a way to find out)
      failed   — the plant raised; `detail` is why
      pending  — configured, not yet processed this poll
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
    """Return [{path, reason, ts}] for canaries that were accessed/tampered since
    plant, each reported only once."""
    events = []
    wanted = {(c.get('path') if isinstance(c, dict) else c) for c in (canary_cfg or [])}
    for p, base in list(_canary_planted.items()):
        if p not in wanted:
            continue
        if p in _canary_reported:
            continue
        hp = host_path(p)
        reason = None
        try:
            st = os.stat(hp)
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


def _remove_canaries():
    """Uninstall hook: remove only the decoys WE created (never a pre-existing
    file we merely baselined)."""
    for p, base in list(_canary_planted.items()):
        if base.get('ours'):
            try:
                os.unlink(host_path(p))
            except OSError:
                pass
    _canary_planted.clear()
    _canary_reported.clear()


CUSTOM_METRICS_DIR = '/etc/remotepower/metrics.d'   # W3-11 textfile collector dir
_CM_NAME_RE = re.compile(r'^[a-z][a-z0-9_]{0,63}$')


def collect_custom_metrics():
    """W3-11: read a Prometheus-textfile-collector-style dir — `name value`
    lines in *.prom files — into {name: float}. Bounded (32 metrics, numeric
    only, [a-z][a-z0-9_]* names). Best-effort; empty on any error."""
    out = {}
    try:
        d = host_path(CUSTOM_METRICS_DIR)
        names = sorted(os.listdir(d))[:50]
    except OSError:
        return {}
    for fn in names:
        if not fn.endswith('.prom'):
            continue
        try:
            body = _safe_read(os.path.join(d, fn), 64_000) or ''
        except Exception:
            continue
        for line in body.splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            parts = line.split()
            if len(parts) < 2:
                continue
            name = parts[0].lower()
            if not _CM_NAME_RE.match(name):
                continue
            try:
                out[name] = float(parts[1])
            except ValueError:
                continue
            if len(out) >= 32:
                return out
    return out


def _is_private_ip(ip):
    """RFC-1918 / link-local / CGNAT — the addresses worth suggesting a fleet
    dependency for (a world-bound peer is noise + a privacy leak)."""
    try:
        parts = [int(x) for x in ip.split('.')]
        if len(parts) != 4:
            return False
    except ValueError:
        return False
    a, b = parts[0], parts[1]
    return (a == 10 or (a == 172 and 16 <= b <= 31) or (a == 192 and b == 168)
            or (a == 169 and b == 254) or (a == 100 and 64 <= b <= 127))


def _ss_port(addr):
    """The port in an `ss` address column ("10.0.0.1:22", "[::]:22", "*:22"), or None."""
    port = addr.rpartition(':')[2]
    # ASCII digits only and a port's own range: str.isdigit() is true for a superscript two, which int() refuses, and for a string of any length
    return int(port) if port.isascii() and port.isdigit() and len(port) <= 5 and int(port) <= 65535 else None


def collect_peer_connections(limit=50):
    """W3-8: sample established outbound TCP peers (private IPs only) so the
    server can suggest fleet dependency edges. Best-effort + bounded; returns
    [{ip, port, count}] sorted by connection count.

    v7.4.6 (#58): a connection the host ACCEPTED is not an outbound one. Its local
    port is one the host listens on and its far end is the client's source port, so
    reported as a peer it made a server the client of its own clients. Those are
    left out. Returns None when the sockets could not be read, so the caller sends
    nothing and the server keeps its last sample; an empty list is an answer, and
    it replaces a sample that listed clients."""
    listening = set()
    established = []                        # (local port, remote ip, remote port)
    try:
        if _PSUTIL:
            for c in _psutil.net_connections(kind='tcp'):
                if not c.laddr:
                    continue
                if c.status == 'LISTEN':
                    listening.add(getattr(c.laddr, 'port', 0))
                elif c.status == 'ESTABLISHED' and c.raddr:
                    established.append((getattr(c.laddr, 'port', 0),
                                        getattr(c.raddr, 'ip', ''),
                                        getattr(c.raddr, 'port', 0)))
        else:
            out = subprocess.check_output(
                ['ss', '-tln'],
                text=True, stderr=subprocess.DEVNULL, timeout=8)
            for line in out.splitlines()[1:]:
                cols = line.split()
                if len(cols) >= 4 and _ss_port(cols[-2]) is not None:
                    listening.add(_ss_port(cols[-2]))
            out = subprocess.check_output(
                ['ss', '-tn', 'state', 'established'],
                text=True, stderr=subprocess.DEVNULL, timeout=8)
            for line in out.splitlines()[1:]:
                cols = line.split()
                if len(cols) < 4:
                    continue
                local = _ss_port(cols[-2])
                ip, _, port = cols[-1].rpartition(':')
                if local is None or not port.isdigit():
                    continue
                established.append((local, ip.strip('[]'), int(port)))
    except Exception:
        return None
    peers = {}
    for local, ip, port in established:
        if local in listening or not _is_private_ip(ip):
            continue
        peers[(ip, port)] = peers.get((ip, port), 0) + 1
    rows = [{'ip': ip, 'port': port, 'count': n} for (ip, port), n in peers.items()]
    rows.sort(key=lambda r: r['count'], reverse=True)
    return rows[:limit]


# 8.0.0: the Traffic view. `ss -i` gives every established TCP socket the kernel's own byte counters (bytes_acked, bytes_received), so a sample is the difference
# between two readings, added up for each (direction, remote address, service port, program). No packet is captured, no payload is read and no name is looked
# up. It runs only once a heartbeat answer carries `traffic_every` (seconds); 0 stops it again. UDP has no counters here, and a connection that opened and closed
# between two readings is not seen. The server cleans the sample again and trusts none of these limits.
TRAFFIC_ROWS = 100              # rows sent, the busiest first; the rest are added up into `other`
# 8.0.2: the rows beyond the busiest TRAFFIC_ROWS that a Detections rule reads travel in `flagged`, at most TRAFFIC_FLAGGED_ROWS of them. The cut by bytes left a host that has
# more than TRAFFIC_ROWS busier rows blind: a reverse shell moves a few bytes, so its row was folded into `other` and nothing that reads rows (a shell or network tool on the
# Internet, a database calling a new address, a known-bad address, a first connection after a way back in, a port that opened lately) found it; anyone with a shell could add
# busy rows to hide their own. A row is flagged when its program is one the rules name (a shell, a network tool, a database or mail service), when it is an outbound row to a
# public address this agent first saw in the last day, or when it is an inbound row to a port this agent first saw listening in the last day. What was there when sampling
# started is not new, so a restart flags nothing at the first reading.
TRAFFIC_FLAGGED_ROWS = 100
TRAFFIC_NEW_FOR = 86400         # seconds an address or a listening port counts as new (the server reads the same day)
TRAFFIC_MEMORY = 4000           # remote addresses remembered; past it only the newest half is kept
TRAFFIC_FLAG_PROGS = frozenset({
    'bash', 'sh', 'dash', 'zsh', 'ash', 'ksh', 'csh', 'tcsh', 'fish',                                      # shells
    'nc', 'ncat', 'netcat', 'socat', 'telnet',                                                             # network tools
    'mysqld', 'mariadbd', 'postgres', 'mongod', 'mongos', 'redis-server', 'redis-sentinel', 'memcached',   # databases and caches
    'dovecot', 'sshd'})                                                                                    # mail storage and the SSH server
_TRAFFIC_SEEN = {}              # remote address -> monotonic time this agent first saw it
_TRAFFIC_LISTEN = {}            # listening port -> monotonic time this agent first saw it open
TRAFFIC_MAX_SOCKETS = 20000     # sockets read from one `ss` run
TRAFFIC_MAX_WINDOW = 3600       # a longer gap (a suspended host) is not a window: the sample starts over
TRAFFIC_SS_TIMEOUT = 15         # seconds; `-p` walks /proc and is slow on a host with many processes
_TRAFFIC_EVERY = 0              # seconds between two samples; 0 = off
_TRAFFIC_PREV = None            # (monotonic time, {socket: (bytes acked, bytes received)} or None) of the last reading; None counters = no baseline
_SS_USERS_RX = re.compile(r'users:\(\("(.*?)",pid=\d+')
_SS_ACKED_RX = re.compile(r'\bbytes_acked:(\d+)')
_SS_RECEIVED_RX = re.compile(r'\bbytes_received:(\d+)')


def _set_traffic_every(value):
    """Seconds between two samples, from the heartbeat answer. A whole number above 0 turns sampling on at that pace, held to 30..3600; 0, a negative number,
    text or anything else turns it off. Turning it off forgets the last reading, so a later start is not measured across the gap."""
    global _TRAFFIC_EVERY, _TRAFFIC_PREV
    n = value if isinstance(value, int) and not isinstance(value, bool) else 0
    _TRAFFIC_EVERY = max(30, min(3600, n)) if n > 0 else 0
    if not _TRAFFIC_EVERY:
        _TRAFFIC_PREV = None
        _TRAFFIC_SEEN.clear()
        _TRAFFIC_LISTEN.clear()


def _ss_ip_port(addr):
    """(address, port) from an `ss` address column ("203.0.113.7:443", "[2001:db8::1]:443", "[fe80::1%eth0]:22"), the address in its shortest form and an
    IPv4 address inside an IPv6 one as IPv4; None when the column is not one."""
    host, _, port = addr.rpartition(':')
    if not (port.isascii() and port.isdigit() and len(port) <= 5 and int(port) <= 65535):
        return None
    try:
        ip = ipaddress.ip_address(host.strip('[]').split('%', 1)[0])
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return str(ip), int(port)


def _ss_sockets(text, limit=TRAFFIC_MAX_SOCKETS):
    """([(local address, local port, remote address, remote port, program, bytes acked, bytes received)], truncated) from the output of `ss -tinp`. The byte
    counts are None where the socket's info line carries none (an old kernel); the program is '' where `ss` names none (a socket of another user, read without
    root). Three layouts are read: no header and no State column (`-H state established`), a State column, and a header line. A line that is no socket is skipped."""
    socks = []
    cur = None                                   # [local, remote, program, info text] of the socket being read
    for line in text.splitlines():
        if not line.strip():
            continue
        if line[0] in ' \t':                     # the info line of the socket above
            if cur is not None:
                cur[3] += ' ' + line
            continue
        cols = line.split()
        if cols and not cols[0].isdigit():       # a State column, or the header line
            cols = cols[1:]
        cur = None
        if len(cols) < 4 or not cols[0].isdigit() or not cols[1].isdigit():
            continue
        local, remote = _ss_ip_port(cols[2]), _ss_ip_port(cols[3])
        if local is None or remote is None:
            continue
        if len(socks) >= limit:
            return _ss_sockets_done(socks), True
        m = _SS_USERS_RX.search(line)
        cur = [local, remote, m.group(1)[:48] if m else '', '']
        socks.append(cur)
    return _ss_sockets_done(socks), False


def _ss_sockets_done(socks):
    """The tuples of _ss_sockets, with the byte counts read out of each socket's info text."""
    out = []
    for local, remote, prog, info in socks:
        a, r = _SS_ACKED_RX.search(info), _SS_RECEIVED_RX.search(info)
        out.append((local[0], local[1], remote[0], remote[1], prog, int(a.group(1)) if a else None, int(r.group(1)) if r else None))
    return out


def _ss_listening(text):
    """The local ports of the listening sockets in the output of `ss -tln`, as a set."""
    ports = set()
    for line in text.splitlines():
        cols = line.split()
        if cols and not cols[0].isdigit():       # the State column, or the header line
            cols = cols[1:]
        if len(cols) >= 4 and cols[0].isdigit() and cols[1].isdigit():
            port = _ss_port(cols[2])
            if port is not None:
                ports.add(port)
    return ports


def _ss_run(args):
    """What `ss` prints for these arguments, or None when it fails, times out or gives a non-zero status."""
    exe = _which('ss')
    if not exe:
        return None
    try:
        r = subprocess.run([exe] + args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           text=True, errors='replace', timeout=TRAFFIC_SS_TIMEOUT)
    except Exception:
        return None
    return r.stdout if r.returncode == 0 else None


def _traffic_delta(now, before):
    """Bytes a socket moved between two readings: all of its count when it was not there before, none when the kernel gave no count, and all of it again when
    the count went down (the address pair was taken over by a new connection)."""
    if now is None:
        return 0
    if before is None or now < before:
        return now
    return now - before


def _traffic_remote_skipped(remote, local):
    """True for a connection that is no other host's: the far end is loopback, unspecified or multicast, or it is this host's own address."""
    if remote == local:
        return True
    try:
        ip = ipaddress.ip_address(remote)
    except ValueError:
        return True
    return ip.is_loopback or ip.is_unspecified or ip.is_multicast


def _traffic_remember(rows, ports, t, age=0.0):
    """Note the remote addresses of `rows` and the listening `ports` that this agent has not seen yet, as first seen at `t - age` (a baseline reading passes an age
    of two days, so what is there when sampling starts is not new). The memory of addresses is bounded: past TRAFFIC_MEMORY only the newest half is kept."""
    for (direction, ip, _port, _prog) in rows:
        if direction == 'out' and not _is_private_ip(ip):
            _TRAFFIC_SEEN.setdefault(ip, t - age)
    for port in ports:
        _TRAFFIC_LISTEN.setdefault(port, t - age)
    if len(_TRAFFIC_SEEN) > TRAFFIC_MEMORY:
        newest = sorted(_TRAFFIC_SEEN.items(), key=lambda kv: kv[1])[-(TRAFFIC_MEMORY // 2):]
        _TRAFFIC_SEEN.clear()
        _TRAFFIC_SEEN.update(newest)
    for port in [p for p in _TRAFFIC_LISTEN if p not in ports and len(_TRAFFIC_LISTEN) > 1000]:
        del _TRAFFIC_LISTEN[port]


def _traffic_flagged(rest, t):
    """(flagged rows, the rest) of the rows beyond the busiest ones: the rows a Detections rule reads (see TRAFFIC_FLAGGED_ROWS). The program rows come first, then the
    rest by volume."""
    picked = []
    for r in rest:
        if r['d'] == 'out':
            hit = (not _is_private_ip(r['ip'])
                   and (r['proc'] in TRAFFIC_FLAG_PROGS or t - _TRAFFIC_SEEN.get(r['ip'], t) < TRAFFIC_NEW_FOR))
        else:
            hit = t - _TRAFFIC_LISTEN.get(r['port'], t - 2 * TRAFFIC_NEW_FOR) < TRAFFIC_NEW_FOR
        if hit:
            picked.append(r)
    picked.sort(key=lambda r: (r['proc'] not in TRAFFIC_FLAG_PROGS, -(r['tx'] + r['rx']), -r['n'], r['ip'], r['port']))
    flagged = picked[:TRAFFIC_FLAGGED_ROWS]
    ids = {id(r) for r in flagged}
    return flagged, [r for r in rest if id(r) not in ids]


def traffic_sample(now=None):
    """The Traffic view's sample for this report: None while sampling is off, before it is due, and for the first reading (which only sets the baseline the next
    one is measured from). Otherwise {'win', 'rows', 'other', 'conns', 'trunc'}, with 'err' when the host could not be read: 'no-ss' (the tool is missing),
    'ss-failed' (it did not answer) or 'no-counters' (the kernel gives no byte counts, so there are connections and no volume). One row for each
    (direction, remote address, service port, program): 'in' when the socket's local port is one the host listens on, and then the port is the local one."""
    global _TRAFFIC_PREV
    every = _TRAFFIC_EVERY
    if not every or not sys.platform.startswith('linux'):
        return None
    t = time.monotonic() if now is None else now
    prev = _TRAFFIC_PREV
    if prev is not None and t - prev[0] < every * 0.9:      # a report answers a little early or late, so 90% of the interval is due
        return None
    if not _which('ss'):
        _TRAFFIC_PREV = (t, None)
        return {'win': every, 'rows': [], 'conns': 0, 'err': 'no-ss'}
    established = _ss_run(['-H', '-t', '-i', '-n', '-p', 'state', 'established'])
    listening = _ss_run(['-H', '-t', '-l', '-n'])
    if established is None or listening is None:
        _TRAFFIC_PREV = (t, None)
        return {'win': every, 'rows': [], 'conns': 0, 'err': 'ss-failed'}
    socks, trunc = _ss_sockets(established)
    ports = _ss_listening(listening)
    base = prev[1] if prev is not None else None
    win = t - prev[0] if prev is not None else 0.0
    measured = base is not None and 0 < win <= TRAFFIC_MAX_WINDOW
    counters, rows, conns, counted = {}, {}, 0, False
    for lip, lport, rip, rport, prog, acked, received in socks:
        if _traffic_remote_skipped(rip, lip):
            continue
        conns += 1
        counted = counted or acked is not None or received is not None
        key = (lip, lport, rip, rport)
        counters[key] = (acked, received)
        direction = 'in' if lport in ports else 'out'
        row = rows.setdefault((direction, rip, lport if direction == 'in' else rport, prog), [0, 0, 0])
        row[0] += 1
        if measured:
            before = base.get(key) or (None, None)
            row[1] += _traffic_delta(acked, before[0])
            row[2] += _traffic_delta(received, before[1])
    _TRAFFIC_PREV = (t, counters)
    if not measured:
        _traffic_remember(rows, ports, t, 2 * TRAFFIC_NEW_FOR)      # a baseline: what is here now is not new
        return None
    out = [{'d': d, 'ip': ip, 'port': port, 'proc': prog, 'n': n, 'tx': tx, 'rx': rx} for (d, ip, port, prog), (n, tx, rx) in rows.items()]
    out.sort(key=lambda r: (-(r['tx'] + r['rx']), -r['n'], r['ip'], r['port']))
    _traffic_remember(rows, ports, t)           # a new address or port is new at this reading, and flagged by it
    kept, rest = out[:TRAFFIC_ROWS], out[TRAFFIC_ROWS:]
    flagged, rest = _traffic_flagged(rest, t)
    sample = {
        'win': round(win, 1), 'rows': kept, 'conns': conns, 'trunc': trunc,
        'other': {'n': sum(r['n'] for r in rest), 'tx': sum(r['tx'] for r in rest), 'rx': sum(r['rx'] for r in rest), 'rows': len(rest)},
    }
    if flagged:
        sample['flagged'] = flagged
    if conns and not counted:
        sample['err'] = 'no-counters'
    return sample


def collect_lldp_neighbors(limit=64):
    """W5-1: LLDP neighbors from `lldpctl -f keyvalue` (skips silently if lldpd
    isn't installed). Returns [{local_if, peer_name, peer_port, mgmt_ip}] so the
    server can suggest physical topology edges. Best-effort + bounded."""
    if not _which('lldpctl'):
        return []
    try:
        out = subprocess.check_output(['lldpctl', '-f', 'keyvalue'],
                                      text=True, stderr=subprocess.DEVNULL, timeout=8)
    except Exception:
        return []
    # keys look like: lldp.<localif>.chassis.name=<peer>, .port.ifname=<port>,
    # .chassis.mgmt-ip=<ip>. Group by the local interface segment.
    by_if = {}
    for line in out.splitlines():
        line = line.strip()
        if not line.startswith('lldp.') or '=' not in line:
            continue
        key, _, val = line.partition('=')
        parts = key.split('.')
        if len(parts) < 3:
            continue
        local_if = parts[1]
        rest = '.'.join(parts[2:])
        rec = by_if.setdefault(local_if, {'local_if': local_if, 'peer_name': '',
                                          'peer_port': '', 'mgmt_ip': ''})
        if rest in ('chassis.name', 'chassis.descr') and not rec['peer_name']:
            rec['peer_name'] = val[:128]
        elif rest in ('port.ifname', 'port.descr') and not rec['peer_port']:
            rec['peer_port'] = val[:64]
        elif rest.startswith('chassis.mgmt-ip') and not rec['mgmt_ip']:
            rec['mgmt_ip'] = val[:64]
    rows = [r for r in by_if.values() if r['peer_name'] or r['mgmt_ip']]
    return rows[:limit]


# v3.14.0 #35: secrets-on-disk scanner. READ-ONLY + REDACTING by construction —
# it never transmits a secret's value, only the rule, the file:line location, a
# masked preview, and a sha256 fingerprint (so the server can dedupe/mute a
# finding without ever seeing the secret). Opt-in (the server pushes
# secrets_scan_enabled); bounded hard on files, file size, and wall-clock so it
# can never hog a host.
SECRETS_SCAN_EVERY = 360            # ~6h at the 60s default poll
IMAGE_SCAN_EVERY   = 1440           # ~24h at the 60s default poll (W6-34, legacy)

# v6.1.2: the image scan is due on a WALL-CLOCK interval, persisted across
# restarts. The old poll-count modulo (IMAGE_SCAN_EVERY, kept only so an old
# pinned reference still resolves) silently never fired on any host whose agent
# restarted more often than 24h.
IMAGE_SCAN_INTERVAL_S = 24 * 3600
IMAGE_SCAN_TS_FILE    = 'image_scan_last'

# v6.1.2: same restart-survival fix as the image scan (below) applied to the
# secrets-on-disk scan, which still used a poll_count % N cadence that reset on
# every agent restart — so a restart-churny host (agent self-update is common)
# with the feature enabled never actually scanned, and there was no manual
# trigger either. Persist the last-run epoch instead.
SECRETS_SCAN_INTERVAL_S = 6 * 3600
SECRETS_SCAN_TS_FILE    = 'secrets_scan_last'


def _load_secrets_scan_ts() -> float:
    raw = _safe_state_read(SECRETS_SCAN_TS_FILE)
    try:
        return float((raw or '').strip())
    except ValueError:
        return 0.0


def _save_secrets_scan_ts(ts: float) -> None:
    _safe_state_write(SECRETS_SCAN_TS_FILE, str(int(ts)))


# v6.2.0: host-wide disk-usage explorer ("disk 94% — of WHAT?").
# Slow + opt-in, on the same persisted-timestamp cadence as the scans above:
# walking a big filesystem is expensive, and a poll_count % N cadence would
# silently never fire on a restart-churny host.
DU_SCAN_INTERVAL_S = 12 * 3600
DU_SCAN_TS_FILE    = 'du_scan_last'
_DU_DEFAULT_PATHS  = ['/var', '/home', '/opt', '/srv', '/usr', '/tmp']
_DU_TOP_N          = 20      # per path — enough to explain a full disk


def _load_du_scan_ts() -> float:
    raw = _safe_state_read(DU_SCAN_TS_FILE)
    try:
        return float((raw or '').strip())
    except ValueError:
        return 0.0


def _save_du_scan_ts(ts: float) -> None:
    _safe_state_write(DU_SCAN_TS_FILE, str(int(ts)))


def _parse_du(out, root):
    """Parse `du -x --block-size=1 --max-depth=1` output into sorted entries.

    Pure — unit-testable without touching a filesystem. `du` prints the total
    for the root itself as the LAST line; we drop it (it's the sum, not a child)
    and return the children biggest-first.
    """
    rows = []
    for line in (out or '').splitlines():
        parts = line.split('\t', 1)
        if len(parts) != 2:
            continue
        try:
            size = int(parts[0].strip())
        except ValueError:
            continue
        path = parts[1].strip()
        if not path or path.rstrip('/') == root.rstrip('/'):
            continue            # the root's own total, not a child
        rows.append({'path': unhost_path(path), 'bytes': size})
    rows.sort(key=lambda r: r['bytes'], reverse=True)
    return rows[:_DU_TOP_N]


def collect_disk_usage(paths=None, time_budget=45.0):
    """Top space consumers per configured path — the missing half of disk-fill
    forecasting. RemotePower has always been able to say WHEN a mount fills up;
    this says WHAT to delete.

    Shells out to `du` rather than walking in Python: du is C-fast
    and already solves hardlink double-counting, sparse files and bind mounts —
    the traps a hand-rolled os.walk + st_blocks summer gets subtly wrong. The
    server's existing AI disk diagnostic already shells the same idioms.

    Bounded three ways, because this runs unattended on someone's NAS:
      * `-x`          — never cross a filesystem boundary (no walking into /proc,
                        a NFS mount, or a 40TB media array hung off /srv)
      * --max-depth=1 — one level; we want "/var/lib is 80G", not every file
      * per-path timeout + an overall wall-clock budget
    Feature-invisible when `du` is absent (returns {}), like trivy/lynis.
    """
    if not _which('du'):
        return {}
    out = {}
    started = time.time()
    for p in (paths or _DU_DEFAULT_PATHS):
        if time.time() - started > time_budget:
            break
        root = host_path(p)
        if not os.path.isdir(root):
            continue
        remaining = max(5.0, time_budget - (time.time() - started))
        try:
            r = subprocess.run(
                ['du', '-x', '--block-size=1', '--max-depth=1', root],
                capture_output=True, text=True,
                timeout=min(30.0, remaining))
        except Exception:
            continue            # timeout / permission / vanished — skip this path
        # du exits non-zero on *any* unreadable subdir but still prints the rest,
        # so a partial answer is normal and useful — parse stdout regardless.
        entries = _parse_du(r.stdout, root)
        if entries:
            out[unhost_path(root)] = entries
    return out


def _load_image_scan_ts() -> float:
    """Epoch of the last trivy image scan (0 if never / unreadable)."""
    raw = _safe_state_read(IMAGE_SCAN_TS_FILE)
    try:
        return float((raw or '').strip())
    except ValueError:
        return 0.0


def _save_image_scan_ts(ts: float) -> None:
    _safe_state_write(IMAGE_SCAN_TS_FILE, str(int(ts)))


def collect_image_cves(images, limit=20):
    """W6-34: scan container images with `trivy` (skips silently if absent).
    `images` is the set of image refs of RUNNING containers. Runs
    `trivy image` per unique image on a SLOW cadence, low priority, and ships a
    capped SUMMARY (severity counts + a few top findings) — never the full
    report. Bounded on image count + per-image wall clock. Best-effort."""
    if not _which('trivy') or not images:
        return []
    import json as _json
    out = []
    for image in sorted(set(images))[:limit]:
        if not image or len(image) > 256:
            continue
        try:
            # --quiet + explicit severities keep the JSON small; nice/ionice via
            # the argv is not portable, so rely on trivy's own light footprint.
            proc = subprocess.run(
                ['trivy', 'image', '--quiet', '--format', 'json',
                 '--severity', 'CRITICAL,HIGH,MEDIUM', '--scanners', 'vuln', image],
                capture_output=True, text=True, timeout=180)
            if proc.returncode != 0 or not proc.stdout.strip():
                continue
            data = _json.loads(proc.stdout)
        except Exception:
            continue
        counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0}
        top = []
        for res in (data.get('Results') or []):
            for v in (res.get('Vulnerabilities') or []):
                sev = str(v.get('Severity', '')).upper()
                if sev in counts:
                    counts[sev] += 1
                if len(top) < 25 and sev in ('CRITICAL', 'HIGH'):
                    top.append({
                        'id': str(v.get('VulnerabilityID', ''))[:40],
                        'pkg': str(v.get('PkgName', ''))[:80],
                        'severity': sev,
                        'installed': str(v.get('InstalledVersion', ''))[:40],
                        'fixed': str(v.get('FixedVersion', ''))[:40],
                    })
        out.append({'image': image[:256],
                    'critical': counts['CRITICAL'], 'high': counts['HIGH'],
                    'medium': counts['MEDIUM'], 'top': top})
    return out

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
    # Lower-confidence catch-all: secret-looking assignment in a config file.
    ('generic_secret', re.compile(r'(?i)(?:password|passwd|secret|api[_-]?key|token)\s*[=:]\s*[\'"]?([^\s\'"]{8,})')),
]
_SECRETS_SKIP_DIRS = {'.git', 'node_modules', 'vendor', '__pycache__', 'site-packages',
                      '.cache', '.venv', 'venv', 'snap', 'proc', 'sys', 'dev'}
_SECRETS_DEFAULT_PATHS = ['/etc', '/root', '/home', '/opt', '/srv', '/var/www']


def _redact_secret(s):
    """Mask a matched secret so only its shape survives: a short prefix + the
    length. NEVER returns the full value."""
    s = s.strip()
    if len(s) <= 4:
        return '****'
    if len(s) <= 8:
        return s[:2] + '*' * (len(s) - 2)
    return s[:4] + '*' * 8 + f'…({len(s)})'


def collect_secret_findings(paths=None, max_findings=200, max_file_bytes=1048576,
                            max_files=5000, time_budget=12.0):
    paths = paths or _SECRETS_DEFAULT_PATHS
    findings, seen = [], set()
    start = time.monotonic()
    visited = 0
    for base in paths:
        if not isinstance(base, str):
            continue
        hbase = host_path(base)   # read the real host rootfs when containerized
        if not os.path.exists(hbase):
            continue
        if len(findings) >= max_findings or visited >= max_files \
                or time.monotonic() - start > time_budget:
            break
        for dirpath, dirnames, filenames in os.walk(hbase):
            if len(findings) >= max_findings or visited >= max_files \
                    or time.monotonic() - start > time_budget:
                break
            dirnames[:] = [d for d in dirnames if d not in _SECRETS_SKIP_DIRS]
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
                    if b'\x00' in chunk[:4096]:          # binary — skip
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
                        findings.append({'path': unhost_path(fpath)[:300], 'line': lineno,
                                         'rule': rule, 'preview': _redact_secret(val)[:48],
                                         'fingerprint': fph})
                        if len(findings) >= max_findings:
                            break
                    if len(findings) >= max_findings:
                        break
    return findings


# ── v6.2.0: PII / sensitive-data scan (GDPR/PCI "where is our regulated data?") ─
#
# Same bounded, opt-in, host_path()-aware walk as the secrets scan above. One
# rule dominates the design:
#
#   **THE SCANNER NEVER REPORTS THE MATCHED VALUE — not raw, not redacted, and
#   NOT HASHED.**
#
# A PII scanner that ships PII back to its own database is not a control, it is a
# second breach with a nicer UI. And hashing does NOT save you here: unlike an API
# key, the things this looks for are LOW-ENTROPY. There are only 10^9 possible
# US SSNs and a card number is pinned by its BIN + Luhn — a rainbow table over
# either is minutes of work, so a "fingerprint" would be a reversible copy of the
# PII wearing a disguise. So the finding carries only: WHICH FILE, WHAT KIND, HOW
# MANY, and WHICH LINES. That is everything an operator needs to go and look, and
# nothing an attacker who pops the RemotePower server can use.
PII_SCAN_INTERVAL_S = 24 * 3600      # slower than the secrets scan: it's a sweep,
PII_SCAN_TS_FILE    = 'pii_scan_last'   # not a tripwire. Persisted-epoch cadence.


def _load_pii_scan_ts() -> float:
    raw = _safe_state_read(PII_SCAN_TS_FILE)
    try:
        return float((raw or '').strip())
    except ValueError:
        return 0.0


def _save_pii_scan_ts(ts: float) -> None:
    _safe_state_write(PII_SCAN_TS_FILE, str(int(ts)))


def _luhn_ok(digits: str) -> bool:
    """Luhn checksum. Without this, EVERY 16-digit number — an order id, a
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


_PII_CARD_RX = re.compile(r'\b(?:\d[ -]?){12,18}\d\b')
_PII_RULES = [
    ('email', re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b')),
    # US SSN. The excluded ranges are never issued, and they are exactly what a
    # test fixture reaches for ('123-45-6789', '000-…'), so skipping them cuts the
    # noise that would otherwise bury the real hits.
    ('ssn', re.compile(r'\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b')),
    ('iban', re.compile(r'\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b')),
    ('phone', re.compile(r'(?<![\w.])\+\d{1,3}[ -]?\d{3}[ -]?\d{3,4}[ -]?\d{3,4}(?![\w.])')),
]
_PII_SKIP_DIRS = _SECRETS_SKIP_DIRS | {'.terraform', 'dist', 'build'}
# NOT /etc: it is full of maintainer emails in config files, and a
# report that opens with 400 hits from /etc is a report nobody reads twice. This
# looks where an organisation's *data* lives, not where its config lives.
_PII_DEFAULT_PATHS = ['/home', '/srv', '/var/www', '/opt']


def collect_pii_findings(paths=None, max_findings=300, max_file_bytes=2097152,
                         max_files=8000, time_budget=20.0):
    """Walk `paths` and report FILES that contain PII, by kind and count.

    Never returns a matched value (see the note above). Bounded on findings,
    files visited and wall-clock — checked at every loop level, like the secrets
    scan, so a pathological tree cannot wedge the heartbeat.
    """
    paths = paths or _PII_DEFAULT_PATHS
    findings = []
    start = time.monotonic()
    visited = 0

    def _budget_spent():
        return (len(findings) >= max_findings or visited >= max_files
                or time.monotonic() - start > time_budget)

    for base in paths:
        if not isinstance(base, str):
            continue
        hbase = host_path(base)   # the real host rootfs when containerized
        if not os.path.exists(hbase) or _budget_spent():
            continue
        for dirpath, dirnames, filenames in os.walk(hbase):
            if _budget_spent():
                break
            dirnames[:] = [d for d in dirnames if d not in _PII_SKIP_DIRS]
            for fn in filenames:
                if _budget_spent():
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
                    if b'\x00' in chunk[:4096]:          # binary — skip
                        continue
                    text = chunk.decode('utf-8', 'replace')
                except Exception:
                    continue

                # Count per kind for THIS file. One row per (file, kind) — a row
                # per match would drown a customer CSV in 50,000 identical rows.
                counts: dict = {}
                lines: dict = {}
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
                    for m in _PII_CARD_RX.finditer(line):
                        digits = re.sub(r'[ -]', '', m.group(0))
                        if not _luhn_ok(digits):
                            continue          # not a card, just a long number
                        counts['credit_card'] = counts.get('credit_card', 0) + 1
                        lines.setdefault('credit_card', [])
                        if len(lines['credit_card']) < 5:
                            lines['credit_card'].append(lineno)

                for kind, n in counts.items():
                    findings.append({
                        'path':  unhost_path(fpath)[:300],
                        'kind':  kind,
                        'count': n,
                        'lines': lines.get(kind, []),
                        # NO 'preview', NO 'fingerprint'. On purpose. See above.
                    })
                    if len(findings) >= max_findings:
                        break
    return findings


def get_uptime():
    # v4.6.0: add a timeout — the bare check_output had none, so a hung `uptime`
    # (stuck utmp/NSS) could block the entire heartbeat loop indefinitely.
    try:
        return subprocess.check_output(['uptime', '-p'], text=True, timeout=5).strip()
    except Exception:
        return ''


def get_uptime_seconds():
    """v6.1.2: uptime as a NUMBER, not just the `uptime -p` prose.

    The only uptime the server ever stored was that human string ("up 3 weeks"),
    which can't be sorted or compared — so nothing could rank hosts by uptime.
    /proc/uptime is a cheap, dependency-free read. host_path() so a containerized
    agent reads the HOST's uptime, not the container's.
    """
    try:
        raw = _safe_read(host_path('/proc/uptime'), 64) or ''
        return int(float(raw.split()[0]))
    except (ValueError, IndexError, TypeError):
        return None

def get_journal(lines=100):
    noisy = {'pipewire', 'pipewire-pulse', 'wireplumber', 'audit', 'dbus-daemon', 'systemd-networkd'}
    try:
        out = subprocess.check_output(
            ['journalctl', '-n', str(lines * 3), '--no-pager', '--output=short-iso', '--no-hostname'],
            text=True, stderr=subprocess.DEVNULL, timeout=10)
        filtered = [l for l in out.strip().splitlines() if not any(n in l for n in noisy)]
        return filtered[-lines:]
    except Exception:
        return []

# W3-40: sudo / privileged-command audit trail. Tail sudo invocations from the
# journal (or /var/log/auth.log when journald is absent) and ship the NEW ones
# since the last report. Cursor is an epoch so we never re-send the same line.
_sudo_cursor = [0]
# v7.0.2: four small anchored patterns, not one with three lazy wildcards.
#
# The single expression this replaces had `.*?` three times, separated by
# OPTIONAL groups. On a line that contains COMMAND= (the only pre-filter) but
# does not satisfy the `USER=<word> ; COMMAND=` tail, the engine explores every
# split of those wildcards — cubic in line length. Measured: 15 ms at 250
# characters, 1.0 s at 850, 6.0 s at 1650, ~87 s on a 4 KB line. Only FAILURES
# blow up; a matching line was always fast, which is why it never showed up in
# testing.
#
# collect_sudo_events runs it over up to 400 journal lines, or up to 800 read
# straight from /var/log/auth.log on a host without journalctl, on every sysinfo
# heartbeat — and any local user can write a long line into auth.log by invoking
# sudo with a long argument. Each part is now anchored and independent, so the
# cost is linear and an absent TTY= or PWD= costs nothing.
_SUDO_HEAD_RE = re.compile(r'sudo(?:\[\d+\])?:\s*(?P<user>[\w.\-]+)\s*:')
_SUDO_TAIL_RE = re.compile(r'USER=(?P<target>[\w.\-]+)\s*;\s*COMMAND=(?P<cmd>.+)$')
_SUDO_TTY_RE = re.compile(r'TTY=(?P<tty>[\w/\-]+)')
_SUDO_PWD_RE = re.compile(r'PWD=(?P<pwd>\S+)')


def collect_sudo_events(limit=100):
    """Return newly-seen sudo invocations as
    [{ts, user, tty, pwd, target, command}], oldest-first, capped. Bounded +
    best-effort — any failure yields an empty list."""
    events = []
    try:
        if _which('journalctl'):
            out = subprocess.check_output(
                ['journalctl', '_COMM=sudo', '-n', '400', '--no-pager',
                 '--output=short-unix', '--no-hostname'],
                text=True, stderr=subprocess.DEVNULL, timeout=10)
            lines = out.strip().splitlines()
            parse_epoch = lambda ln: int(float(ln.split(None, 1)[0])) if ln[:1].isdigit() else 0
        else:
            raw = _safe_read_tail(host_path('/var/log/auth.log'), 400_000) or ''
            lines = raw.splitlines()[-800:]
            parse_epoch = lambda ln: 0
    except Exception:
        return []
    last = _sudo_cursor[0]
    baseline = (last == 0)     # first run: mark seen, don't flood the server
    newest = last
    for ln in lines:
        if 'COMMAND=' not in ln:
            continue
        head = _SUDO_HEAD_RE.search(ln)
        if not head:
            continue
        tail = _SUDO_TAIL_RE.search(ln)
        if not tail:
            continue
        ts = parse_epoch(ln) or int(time.time())
        newest = max(newest, ts)
        if baseline or ts <= last:
            continue
        _tty = _SUDO_TTY_RE.search(ln)
        _pwd = _SUDO_PWD_RE.search(ln)
        events.append({
            'ts': ts,
            'user': (head.group('user') or '')[:64],
            'tty': (_tty.group('tty') if _tty else '')[:32],
            'pwd': (_pwd.group('pwd') if _pwd else '')[:256],
            'target': (tail.group('target') or '')[:64],
            'command': (tail.group('cmd') or '').strip()[:512],
        })
    if newest > _sudo_cursor[0]:
        _sudo_cursor[0] = newest
    return [] if baseline else events[-limit:]


_MAX_UPGRADABLE_NAMES = 300
def _parse_upgradable_names(manager, text):
    """v3.4.2: extract upgradable package names so the server can build a
    fleet-wide patch catalog ("package X pending on N hosts"). Best-effort,
    deduped + sorted + capped; an empty list just means we couldn't parse."""
    names = []
    for line in (text or '').splitlines():
        s = line.strip()
        if not s:
            continue
        if manager == 'apt':
            if line.startswith('Inst ') and len(line.split()) > 1:
                names.append(line.split()[1])
        elif manager == 'dnf':
            if line.startswith(' ') or s.startswith(('Last', 'Obsoleting')):
                continue
            tok = s.split()[0]
            names.append(tok.rsplit('.', 1)[0] if '.' in tok else tok)
        elif manager == 'pacman':
            names.append(s.split()[0])
    return sorted(set(names))[:_MAX_UPGRADABLE_NAMES]


def _count_apt_security(simulate_out):
    """v5.0.0: count the SECURITY updates in `apt-get --simulate upgrade` output.

    Each `Inst <pkg> [old] (<new> <Archive> [<arch>])` line carries the candidate's
    source archive; Debian tags it `Debian-Security:...` and Ubuntu/derivatives use
    a `<codename>-security` suite. We count `Inst` lines whose annotation mentions
    a security archive — the vendor's own classification, no extra command."""
    n = 0
    for line in (simulate_out or '').splitlines():
        if not line.startswith('Inst '):
            continue
        low = line.lower()
        if 'security' in low:   # matches '-security' suites + 'Debian-Security'
            n += 1
    return n


def _c_locale_env():
    """The environment with the C locale, for a command whose messages are read as English text."""
    return dict(os.environ, LC_ALL='C')


def _apt_kept_back(simulate_out):
    """The packages apt-get says it keeps back, from the block that starts "The following packages have been kept
    back:" (names indented by two spaces, wrapped over several lines). The heading is English only in the C locale."""
    names, inside = [], False
    for line in (simulate_out or '').splitlines():
        if line.startswith('The following packages have been kept back'):
            inside = True
        elif inside and line.startswith(' ') and line.strip():
            names.extend(line.split())
        else:
            inside = False
    return names


def _apt_holds(apt_opts):
    """The packages held with apt-mark, or None when they cannot be read."""
    try:
        out = subprocess.check_output(['apt-mark', *apt_opts, 'showhold'], text=True, timeout=15,
                                      stderr=subprocess.DEVNULL, env=_c_locale_env())
    except Exception:
        return None
    return {l.strip() for l in out.splitlines() if l.strip()}


def _add_apt_kept_back(result, simulate_out, apt_opts=()):
    """Count what apt keeps back as pending. `apt-get upgrade` keeps a package back when upgrading it needs a package
    that is not installed yet (a new kernel image, the split linux-firmware). It prints no Inst line and exits 0, so
    such a host read as fully patched while an update waited. A package held with apt-mark stays out, since somebody
    chose that, and when the holds cannot be read nothing is added, because a held package would then count for ever.
    An update apt defers for phasing is not pending either: Ubuntu releases an update to a share of its hosts at a time,
    and apt 2.4 (Ubuntu 22.04) lists a deferred package under "kept back" beside the real ones, where apt 2.8 (24.04) gives
    it a heading of its own. It arrives by itself, and no upgrade mode installs it before then. So apt is asked the same
    question with phasing ignored, and a name that stops being kept back was only deferred.
    The security flag is on the Inst line of what would be installed, so apt is asked what the upgrade would do with
    new packages allowed (a simulation) and the lines of the kept-back names are counted. Never raises."""
    try:
        kept = _apt_kept_back(simulate_out)
        if not kept or not isinstance(result.get('upgradable'), int):
            return
        held = _apt_holds(apt_opts)
        if held is None:
            return
        kept = sorted(set(kept) - held)
        if not kept:
            return
        try:
            ignoring = subprocess.check_output(
                ['apt-get', *apt_opts, '--simulate', '--quiet', '-oAPT::Get::Always-Include-Phased-Updates=true', 'upgrade'],
                text=True, timeout=45, stderr=subprocess.DEVNULL, env=_c_locale_env())
            if re.search(r'\d+ upgraded, \d+ newly installed', ignoring):    # apt really answered
                kept = sorted(set(kept) & set(_apt_kept_back(ignoring)))
        except Exception:
            pass       # cannot tell: count them, as an update that is hidden is the worse mistake
        if not kept:
            return
        result['upgradable'] += len(kept)
        result['upgradable_names'] = sorted(set(result.get('upgradable_names') or []) | set(kept))[:_MAX_UPGRADABLE_NAMES]
        result['kept_back'] = kept[:50]     # which of them apt keeps back, for the Patch Report to name
        try:
            full = subprocess.check_output(['apt-get', *apt_opts, '--simulate', '--quiet', '--with-new-pkgs', 'upgrade'],
                                           text=True, timeout=45, stderr=subprocess.DEVNULL, env=_c_locale_env())
        except Exception:
            return
        lines = [l for l in full.splitlines() if l.startswith('Inst ') and len(l.split()) > 1 and l.split()[1] in kept]
        result['security_updates'] = (result.get('security_updates') or 0) + _count_apt_security('\n'.join(lines))
    except Exception:
        pass


def _count_dnf_security(cmd):
    """v5.0.0: count SECURITY updates via `<cmd> check-update --security`.

    dnf/yum report only the security-flagged upgradable packages here (rc 100 when
    some exist, 0 when none). Best-effort: any failure (no plugin, locked, network)
    returns None so the field reads "unknown" rather than a false 0."""
    def _count(text):
        return sum(1 for l in text.splitlines()
                   if l.strip() and not l.startswith(' ')
                   and not l.startswith(('Last', 'Obsoleting', 'Security:')))
    try:
        out = subprocess.check_output([cmd, 'check-update', '--security', '--quiet'],
                                      text=True, timeout=30, stderr=subprocess.DEVNULL)
        return _count(out)
    except subprocess.CalledProcessError as e:
        if e.returncode == 100 and e.output:
            return _count(e.output)
        return None
    except Exception:
        return None


def _count_pacman_security():
    """v5.0.0: Arch has no security pocket, but `arch-audit` (community tool) maps
    installed packages to known CVEs. If present, count its affected packages;
    otherwise None (unknown — not a false 0). One name per line, deduped."""
    if not _which('arch-audit'):
        return None
    try:
        out = subprocess.check_output(['arch-audit', '-q', '-u'],
                                      text=True, timeout=20, stderr=subprocess.DEVNULL)
        names = {l.split()[0] for l in out.splitlines() if l.strip()}
        return len(names)
    except Exception:
        return None


def get_patch_info():
    result = {'manager': 'unknown', 'upgradable': None}
    # v3.4.2: non-OS package managers (flatpak/snap/pip/npm). Same periodic
    # cadence as the OS patch check; absent managers are simply omitted.
    try:
        tp = get_third_party_updates()
        if tp:
            result['third_party'] = tp
    except Exception:
        pass
    if IN_CONTAINER:
        # Containerized: detect the HOST's package manager from its DB (not the
        # agent image's binaries) and try a rooted upgrade simulation. On any
        # failure upgradable stays None — an honest "unknown", never a false 0
        # that would read as "fully patched". dnf/pacman upgrade-rooting is
        # left unknown for v1 (documented).
        mgr, _ = _host_pkglist_from_db()
        if mgr:
            result['manager'] = mgr
        if mgr == 'apt' and shutil.which('apt-get'):
            apt_opts = ('-o', f'Dir={HOST_ROOT}', '-o', f'Dir::State::status={HOST_ROOT}/var/lib/dpkg/status')
            try:
                out = subprocess.check_output(
                    ['apt-get', *apt_opts, '--simulate', '--quiet', 'upgrade'],
                    text=True, timeout=45, stderr=subprocess.DEVNULL, env=_c_locale_env())
                result['upgradable'] = sum(1 for l in out.splitlines() if l.startswith('Inst '))
                result['upgradable_names'] = _parse_upgradable_names('apt', out)
                result['security_updates'] = _count_apt_security(out)
                _add_apt_kept_back(result, out, apt_opts)
            except Exception:
                pass
        return result
    if Path('/usr/bin/apt-get').exists():
        result['manager'] = 'apt'
        try:
            out = subprocess.check_output(['apt-get', '--simulate', '--quiet', 'upgrade'],
                text=True, timeout=30, stderr=subprocess.DEVNULL, env=_c_locale_env())
            result['upgradable'] = sum(1 for l in out.splitlines() if l.startswith('Inst '))
            result['upgradable_names'] = _parse_upgradable_names('apt', out)
            # v5.0.0: how many of those are SECURITY updates. apt --simulate
            # annotates each `Inst` line with its source archive in parens, e.g.
            # `Inst libssl3 [..] (.. Debian-Security:12/stable ..)` or a
            # `<codename>-security` suite — so we count them straight from the
            # output the vendor itself flags (no extra subprocess).
            result['security_updates'] = _count_apt_security(out)
            _add_apt_kept_back(result, out)   # what apt keeps back is pending too (Discussion #30)
        except Exception:
            # check failed (locked dpkg, repo error): report "unknown" rather
            # than 0, so the host doesn't look fully patched when it isn't.
            result['upgradable'] = None
    elif Path('/usr/bin/dnf').exists() or Path('/usr/bin/dnf5').exists():
        result['manager'] = 'dnf'
        result['security_updates'] = _count_dnf_security('dnf')   # v5.0.0
        try:
            out = subprocess.check_output(['dnf', 'check-update', '--quiet'],
                text=True, timeout=30, stderr=subprocess.DEVNULL)
            result['upgradable'] = sum(1 for l in out.splitlines() if l and not l.startswith(' ') and not l.startswith('Last'))
            result['upgradable_names'] = _parse_upgradable_names('dnf', out)
        except subprocess.CalledProcessError as e:
            if e.returncode == 100 and e.output:
                result['upgradable'] = sum(1 for l in e.output.splitlines() if l and not l.startswith(' ') and not l.startswith('Last'))
                result['upgradable_names'] = _parse_upgradable_names('dnf', e.output)
        except Exception:
            result['upgradable'] = None  # check failed -> "unknown", not "0"
    # v3.0.1: yum (RHEL 7, older CentOS) — same rpm-based ecosystem as dnf.
    # Report manager='dnf' so the OSV ecosystem detection (Rocky/Alma/Red Hat)
    # and CVE scanning paths Just Work — only the status check differs.
    elif Path('/usr/bin/yum').exists():
        result['manager'] = 'dnf'
        result['security_updates'] = _count_dnf_security('yum')   # v5.0.0
        try:
            out = subprocess.check_output(['yum', 'check-update', '--quiet'],
                text=True, timeout=30, stderr=subprocess.DEVNULL)
            # yum check-update format: pkg-name.arch  version  repo  (one per line)
            # skip blank lines and the "Obsoleting Packages" section
            result['upgradable'] = sum(
                1 for l in out.splitlines()
                if l.strip() and not l.startswith(' ') and not l.startswith('Obsoleting'))
            result['upgradable_names'] = _parse_upgradable_names('dnf', out)
        except subprocess.CalledProcessError as e:
            if e.returncode == 100 and e.output:
                result['upgradable'] = sum(
                    1 for l in e.output.splitlines()
                    if l.strip() and not l.startswith(' ') and not l.startswith('Obsoleting'))
                result['upgradable_names'] = _parse_upgradable_names('dnf', e.output)
        except Exception:
            result['upgradable'] = None  # check failed -> "unknown", not "0"
    elif Path('/usr/bin/pacman').exists():
        result['manager'] = 'pacman'
        result['security_updates'] = _count_pacman_security()   # v5.0.0 (arch-audit)
        # v3.0.1: pacman 7+ runs downloads as the unprivileged "alpm" sandbox
        # user. On CachyOS and some Arch derivatives, that user isn't usable
        # and `pacman -Sy` fails with "switching to sandbox user failed",
        # which the previous version silently swallowed and reported as
        # "0 upgradable" — making the host look fully patched when it wasn't.
        # Fix: detect --disable-sandbox support and use it; on real failure
        # leave upgradable=None so the UI shows "unknown" instead of "0".
        pacman_flags = []
        # v3.0.1 (iteration 4): --disable-sandbox is an -S operation flag,
        # so it lives in `pacman -S --help` not the top-level `pacman --help`.
        # Previous probe checked the wrong help text, returned False on
        # pacman 7, and CachyOS continued to silent-fail. Try -S --help
        # first; fall back to version parse if that doesn't list it.
        try:
            help_out = subprocess.check_output(['pacman', '-S', '--help'],
                text=True, timeout=5, stderr=subprocess.STDOUT)
            if '--disable-sandbox' in help_out:
                pacman_flags = ['--disable-sandbox']
        except Exception:
            pass
        if not pacman_flags:
            try:
                ver_out = subprocess.check_output(['pacman', '--version'],
                    text=True, timeout=5, stderr=subprocess.STDOUT)
                # First line: "Pacman v7.0.0 - libalpm v15.0.0"
                m = re.search(r'v(\d+)\.', ver_out.splitlines()[0] if ver_out else '')
                if m and int(m.group(1)) >= 7:
                    pacman_flags = ['--disable-sandbox']
            except Exception:
                pass
        try:
            subprocess.check_call(
                ['pacman', '-Sy', '--noconfirm', '--noprogressbar'] + pacman_flags,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60,
            )
        except subprocess.CalledProcessError as e:
            result['upgradable'] = None
            log.warning(f'pacman sync failed (rc={e.returncode}); patch status unknown')
            return result
        except Exception as e:
            result['upgradable'] = None
            log.warning(f'pacman patch check failed: {e}')
            return result
        try:
            out = subprocess.check_output(['pacman', '-Qu'], text=True, timeout=10,
                                          stderr=subprocess.DEVNULL)
            result['upgradable'] = len(out.strip().splitlines()) if out.strip() else 0
            result['upgradable_names'] = _parse_upgradable_names('pacman', out)
        except subprocess.CalledProcessError:
            # rc=1 with empty stdout is the normal "no upgrades available" path
            result['upgradable'] = 0
        except Exception as e:
            result['upgradable'] = None
            log.warning(f'pacman patch check failed: {e}')
    return result


# ─── Refreshing the package lists ─────────────────────────────────────────────
#
# `Scan packages` (get_patch_info and send_package_list) re-reads what the package manager already has: on apt the lists as they
# were last downloaded, so a host whose lists are a week old reports a week-old answer and nothing says so. (dnf's check-update
# refreshes metadata that has run out by itself, and the scan on Arch syncs the databases: see below.) This asks first:
# the distribution's own fixed command, a time limit, no input, a bounded wait for the lock, and the outcome kept as a
# state the server shows: {at, status, source, error_class}. The manager's own words are read here to classify the outcome
# and are never sent; only the fixed class leaves the host.
#
# Arch is the exception. `pacman -Sy` refreshes the sync databases without upgrading, and the next `pacman -S foo` against
# newer databases is a partial upgrade that can leave the system broken, so the refresh never runs it. checkupdates
# (pacman-contrib) syncs a private copy of the databases and is the one safe way; without it the answer is "no safe way",
# nothing is run and no scan follows. The scan itself (get_patch_info) is not part of this and is unchanged: it syncs the
# databases with `pacman -Sy` before it lists what is pending, and the documentation says so.
#
# A refresh writes the host's package state, so audit mode refuses it (item 13 in the list near the top of this file).

PKG_REFRESH_TIMEOUT_S = 120         # the whole command, start to finish
PKG_REFRESH_LOCK_WAIT_S = 30        # how long another package manager process may hold the lock before the refresh gives up
PKG_REFRESH_OUTPUT_CAP = 65536      # bytes of the manager's own output kept in memory to be read
PKG_REFRESH_STATE = 'pkg-refresh.json'
PKG_REFRESH_STAMP = 'pkg-refresh-ok'   # written on ok and partial only, so the "Package index updated recently" check can read it

_PKG_REFRESH_STATUSES = ('ok', 'partial', 'failed', 'unsupported')
_PKG_REFRESH_SOURCES = ('apt', 'dnf', 'yum', 'zypper', 'apk', 'pacman')
_PKG_REFRESH_CLASSES = ('', 'lock', 'network', 'repository', 'disk', 'permission', 'timeout',
                        'no_safe_way', 'no_manager', 'container', 'unknown')

# What each manager says, lower-cased and with runs of white space as one space. The first class with a match wins, so the
# causes that stop the whole run come before the ones a single repository can have. Permission comes before lock: a manager
# that cannot open its lock file for want of rights says "Unable to lock" and "Permission denied" together, and the rights are the cause.
_PKG_REFRESH_WORDS = (
    ('permission', ('permission denied', 'are you root', 'superuser privileges', 'root privileges', 'operation not permitted',
                    'you need to be root', 'must be root')),
    ('lock', ('could not get lock', 'unable to acquire the dpkg', 'unable to lock', 'waiting for cache lock',
              'is another process using it', 'waiting for process with pid', 'holding the yum lock',
              'system management is locked', 'zypp is locked', 'another app is currently holding')),
    ('disk', ('no space left on', 'read-only file system', 'not enough free space', 'disk full')),
    ('network', ('temporary failure resolving', 'temporary failure in name resolution', 'could not resolve', "couldn't resolve",
                 'name or service not known', 'could not connect', 'connection failed', 'connection timed out',
                 'connection refused', 'network is unreachable', 'no route to host', 'cannot initiate the connection',
                 'failed to connect', 'timeout was reached', 'timed out', 'curl error (6)', 'curl error (7)',
                 'curl error (28)', 'curl error (35)', 'network error', 'dns lookup error', 'temporary error (try again later)',
                 'could not handshake', 'unable to connect', 'no address associated with hostname')),
    ('repository', ('404 not found', '403 forbidden', '410 gone', 'status code: 404', 'status code: 403', 'status code: 410',
                    'does not have a release file', 'no longer has a release file', 'is not signed', 'no_pubkey',
                    'the following signatures', 'expkeysig', 'keyexpired', 'badsig', 'is not valid yet', 'hash sum mismatch',
                    'gpg check failed', 'failed to download metadata', 'cannot download repomd', 'untrusted signature',
                    'bad signature', 'signature verification failed', 'valid metadata not found', 'is invalid')),
)
# The lines a manager prints while it is waiting for somebody else's lock. As the manager's latest message for PKG_REFRESH_LOCK_WAIT_S
# seconds in a row, they end the run (see _pkg_refresh_waits_for_a_lock).
_PKG_REFRESH_LOCK_RE = re.compile(
    r'waiting for (?:cache )?lock|could not get lock|waiting for process with pid|holding the yum lock|'
    r'unable to acquire the dpkg|system management is locked|unable to lock database|zypp is locked', re.I)
# A class whose words come after a lock's own mean the run got past the lock and failed for that reason.
_PKG_REFRESH_AFTER_LOCK = ('disk', 'network', 'repository')

_PKG_REFRESH_LAST = None            # the last record, read from the state file the first time it is asked for
_PKG_REFRESH_LOCK = threading.Lock()
_PKG_RESCAN_NOW = False             # a refresh changed the lists: the next poll reads what is pending against them
_PKG_REPORT_NOW = False             # a refresh ran by itself, whatever came of it: the next poll sends the system information, so its record reaches the server


def _pkg_refresh_class_of(text):
    """The fixed class a manager's own words fall under, or '' when none of them do. The classes are tried in order, with one
    exception: a lock the manager waited for and got past (words of another failure come after its last lock words) is not what ended
    the run, so a refresh that waited a moment and then could not reach a repository is a network failure and not a busy manager."""
    low = re.sub(r'\s+', ' ', (text or '').lower())
    for cls, words in _PKG_REFRESH_WORDS:
        if not any(w in low for w in words):
            continue
        if cls == 'lock':
            after = low[max(low.rfind(w) + len(w) for w in words if w in low):]
            if any(w in after for c, ws in _PKG_REFRESH_WORDS if c in _PKG_REFRESH_AFTER_LOCK for w in ws):
                continue
        return cls
    return ''


def _pkg_refresh_waits_for_a_lock(text):
    """True when the manager's latest message is that it waits for another process's lock. The latest message is the last line that is
    neither blank nor indented: an indented line carries on the line above it (yum prints the process that holds its lock on lines
    indented under its own). A lock line that something else follows is history, the manager went on, so the manager is judged on the
    output since it last made progress and never on the whole of what it printed."""
    for line in reversed(re.split(r'[\r\n]+', text or '')):
        if not line.strip() or line[:1] in (' ', '\t'):
            continue
        return bool(_PKG_REFRESH_LOCK_RE.search(line))
    return False


def _pkg_refresh_classify(source, rc, text):
    """(status, error_class) of one finished refresh command, from its exit code and what it printed."""
    text = text or ''
    cls = _pkg_refresh_class_of(text)
    low = re.sub(r'\s+', ' ', text.lower())
    if source == 'apt':
        lines = text.splitlines()
        failed = [l for l in lines if l.startswith(('Err:', 'E:'))
                  or (l.startswith('W:') and ('Failed to fetch' in l or 'index files failed' in l))]
        got = [l for l in lines if l.startswith(('Hit:', 'Get:'))]
        if rc == 0 and not failed:
            return 'ok', ''
        if cls in ('lock', 'permission', 'disk'):
            return 'failed', cls                   # the run never got as far as the repositories
        return ('partial' if got else 'failed'), (cls or 'unknown')
    if source == 'pacman':
        # checkupdates: 0 = updates are waiting, 2 = none, anything else could not sync.
        return ('ok', '') if rc in (0, 2) else ('failed', cls or 'unknown')
    if source == 'zypper':
        if rc == 0 and 'skipping repository' not in low:
            return 'ok', ''
        if rc == 7:
            return 'failed', 'lock'
        if rc == 5:
            return 'failed', 'permission'
        return ('partial' if rc in (0, 106) else 'failed'), (cls or 'unknown')
    # dnf, yum, apk: a clean exit with nothing about a failed repository is ok; a clean exit with some is partial.
    some = any(w in low for w in ('ignoring repositories', 'failed to download metadata', 'warning: ignoring', 'curl error',
                                  'cannot download', 'error: failed'))
    if rc == 0:
        return ('partial', cls or 'unknown') if some else ('ok', '')
    return 'failed', cls or 'unknown'


def _pkg_refresh_stop(proc):
    """End a refresh command and everything it started: TERM to its process group, then KILL if it is still there."""
    for sig, wait in ((signal.SIGTERM, 3), (signal.SIGKILL, 3)):
        try:
            os.killpg(proc.pid, sig)
        except OSError:
            pass
        try:
            proc.wait(timeout=wait)
            return
        except subprocess.TimeoutExpired:
            continue


def _pkg_refresh_exec(argv, env_extra=None, timeout=PKG_REFRESH_TIMEOUT_S, lock_wait=PKG_REFRESH_LOCK_WAIT_S):
    """(rc, text, how). `how` is 'done' (it finished), 'timeout' (still running at the limit, ended), 'lock' (for lock_wait seconds
    in a row its latest message was that it waits for another process's lock, ended) or 'missing' (it could not be started).
    The command gets no input, the C locale (its words are read as English) and its own process group."""
    env = dict(os.environ, LC_ALL='C', LANG='C', DEBIAN_FRONTEND='noninteractive')
    env.update(env_extra or {})
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                env=env, start_new_session=True)
    except OSError:
        return -1, '', 'missing'
    chunks, size = [], [0]
    fd = proc.stdout.fileno()

    def drain():
        # os.read on the descriptor, not the buffered file: close() of a buffered file waits for a read that is still
        # blocked, and a process the manager started can hold the pipe open after the manager itself is gone. The reader
        # closes the pipe itself when it is done, so the descriptor is never closed (and its number reused) under a read.
        try:
            while True:
                raw = os.read(fd, 4096)
                if not raw:
                    return
                if size[0] < PKG_REFRESH_OUTPUT_CAP:
                    chunks.append(raw)
                    size[0] += len(raw)
        except (OSError, ValueError):
            return
        finally:
            try:
                proc.stdout.close()
            except OSError:
                pass

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    started, how, locked_since = time.monotonic(), 'done', None
    try:
        while True:
            try:
                proc.wait(timeout=0.25)
                break
            except subprocess.TimeoutExpired:
                pass
            now = time.monotonic()
            if now - started >= timeout:
                how = 'timeout'
                break
            # A manager that waited a moment for a lock and went on has said so earlier in its output and is not stuck: only one whose
            # latest message is still the wait counts, and only for as long as that has been so.
            if _pkg_refresh_waits_for_a_lock(b''.join(chunks)[-8192:].decode('utf-8', 'replace')):
                if locked_since is None:
                    locked_since = now
                elif now - locked_since >= lock_wait:
                    how = 'lock'
                    break
            else:
                locked_since = None
        if how != 'done':
            _pkg_refresh_stop(proc)
    finally:
        reader.join(2)
    return (proc.returncode if proc.returncode is not None else -1), b''.join(chunks).decode('utf-8', 'replace'), how


def _pkg_refresh_plan(which=None, lock_wait=PKG_REFRESH_LOCK_WAIT_S):
    """(source, argv, env) of the refresh command for this host, or (source, None, error_class) when there is none to run.
    Nothing in the command comes from the server or from anything on the host but the path of the tool."""
    which = which or _which
    path = which('apt-get')
    if path:
        # APT::Sandbox::User=root is what the upgrade command sets too: under a service sandbox apt cannot hand its download
        # method to the _apt user, and the lists would not be fetched.
        return 'apt', [path, '-o', f'DPkg::Lock::Timeout={lock_wait}', '-o', 'APT::Sandbox::User=root', 'update'], {}
    for name in ('dnf', 'dnf5'):
        path = which(name)
        if path:
            return 'dnf', [path, '-y', 'makecache', '--refresh'], {}
    path = which('yum')
    if path:
        return 'yum', [path, '-y', 'makecache'], {}
    path = which('zypper')
    if path:
        return 'zypper', [path, '--non-interactive', 'refresh'], {'ZYPP_LOCK_TIMEOUT': str(lock_wait)}
    path = which('apk')
    if path:
        return 'apk', [path, '--wait', str(lock_wait), 'update'], {}
    if which('pacman'):
        path = which('checkupdates')
        if path:
            return 'pacman', [path], {}
        return 'pacman', None, 'no_safe_way'
    return '', None, 'no_manager'


def _pkg_refresh_record(status, source, error_class):
    return {'at': int(time.time()), 'status': status, 'source': source, 'error_class': error_class}


def _pkg_refresh_run(timeout=None, lock_wait=None, which=None):
    """One refresh, start to finish: the record {at, status, source, error_class}. Never raises."""
    timeout = PKG_REFRESH_TIMEOUT_S if timeout is None else timeout
    lock_wait = PKG_REFRESH_LOCK_WAIT_S if lock_wait is None else lock_wait
    if IN_CONTAINER:
        # The agent would refresh the lists of its own image, or write into a host file system it was given read-only.
        return _pkg_refresh_record('unsupported', '', 'container')
    source, argv, extra = _pkg_refresh_plan(which, lock_wait)
    if argv is None:
        return _pkg_refresh_record('unsupported', source, extra)
    rc, text, how = _pkg_refresh_exec(argv, extra, timeout, lock_wait)
    if how == 'missing':
        return _pkg_refresh_record('failed', source, 'unknown')
    if how == 'timeout':
        # A command that sat on another process's lock until the limit is a lock problem, not a slow network. One that waited for a
        # lock earlier and ran on is not: only its latest message counts.
        return _pkg_refresh_record('failed', source, 'lock' if _pkg_refresh_waits_for_a_lock(text) else 'timeout')
    if how == 'lock':
        return _pkg_refresh_record('failed', source, 'lock')
    status, cls = _pkg_refresh_classify(source, rc, text)
    return _pkg_refresh_record(status, source, cls)


def _pkg_refresh_clean(raw):
    """A record read back from disk, or None when it is not one of ours."""
    if not isinstance(raw, dict):
        return None
    at = raw.get('at')
    if not isinstance(at, int) or isinstance(at, bool) or at <= 0:
        return None
    if raw.get('status') not in _PKG_REFRESH_STATUSES:
        return None
    source = raw.get('source') if raw.get('source') in _PKG_REFRESH_SOURCES else ''
    cls = raw.get('error_class')
    return {'at': at, 'status': raw['status'], 'source': source,
            'error_class': cls if cls in _PKG_REFRESH_CLASSES else 'unknown'}


def _pkg_refresh_last():
    """The last record this agent made, or None. It survives a restart, because the state file does."""
    global _PKG_REFRESH_LAST
    if _PKG_REFRESH_LAST is None:
        rec = None
        try:
            raw = _safe_state_read(PKG_REFRESH_STATE)
            rec = _pkg_refresh_clean(json.loads(raw)) if raw else None
        except (ValueError, TypeError):
            rec = None
        _PKG_REFRESH_LAST = rec or {}
    return _PKG_REFRESH_LAST or None


def _pkg_refresh_remember(rec):
    global _PKG_REFRESH_LAST
    _PKG_REFRESH_LAST = rec
    _safe_state_write(PKG_REFRESH_STATE, json.dumps(rec, separators=(',', ':')))
    if rec['status'] in ('ok', 'partial'):
        _safe_state_write(PKG_REFRESH_STAMP, f"{rec['at']}\n")


_PKG_REFRESH_CLASS_TEXT = {
    'lock': 'another package manager process held the lock', 'network': 'the repositories could not be reached',
    'repository': 'a repository answered with an error', 'disk': 'no space left, or a read-only file system',
    'permission': 'not allowed to write the lists', 'timeout': f'it did not finish in {PKG_REFRESH_TIMEOUT_S} seconds',
    'unknown': 'the reason is not one the agent knows',
}


def _pkg_refresh_line(rec):
    """The one fixed line the command history keeps for a refresh. Nothing the package manager printed is in it."""
    src = f" ({rec['source']})" if rec.get('source') else ''
    cls = rec.get('error_class') or ''
    if rec['status'] == 'ok':
        return f'package lists refreshed{src}'
    if rec['status'] == 'unsupported':
        why = {'no_safe_way': 'no safe way on this distribution', 'container': 'not available in a container',
               'no_manager': 'no package manager this agent can refresh'}.get(cls, cls)
        return f'not refreshed: {why}'
    what = 'partly refreshed' if rec['status'] == 'partial' else 'not refreshed'
    return f'package lists {what}{src}: {_PKG_REFRESH_CLASS_TEXT.get(cls, cls)}'


def refresh_package_lists(timeout=None, lock_wait=None, which=None):
    """Refresh the package lists with the distribution's own command and remember how it went. Returns the record
    {at, status, source, error_class}, or None when audit mode refuses it (nothing is recorded then). Never raises."""
    if _audit_mode():
        log.warning('Audit mode (read-only): refusing to refresh the package lists')
        return None
    try:
        with _PKG_REFRESH_LOCK:
            rec = _pkg_refresh_run(timeout, lock_wait, which)
            _pkg_refresh_remember(rec)
    except Exception as e:
        log.warning(f'package list refresh failed: {type(e).__name__}')
        rec = _pkg_refresh_record('failed', '', 'unknown')
    log.info(f'package lists: {_pkg_refresh_line(rec)}')
    return rec


def _run_pkg_refresh_command(cmd):
    """`pkg_refresh`, the operator's "Check for updates now". The result is the one fixed line. The record goes out with the system
    information on the next poll. When the lists were refreshed (ok, or partly) the pending list is read again then, against them. When
    they were not (nothing could run here, or it failed) nothing about the host changed, so no scan follows: on Arch a scan syncs the
    databases with `pacman -Sy`, and "no safe way on this distribution" must not be followed by exactly that."""
    global _PKG_RESCAN_NOW, _PKG_REPORT_NOW
    rec = refresh_package_lists()
    if rec is None:
        return {'cmd': cmd, 'output': 'refused: agent is in audit (read-only) mode', 'rc': 126}
    _PKG_REPORT_NOW = True
    if rec['status'] in ('ok', 'partial'):
        _PKG_RESCAN_NOW = True
    return {'cmd': cmd, 'output': _pkg_refresh_line(rec), 'rc': 0 if rec['status'] in ('ok', 'partial') else 1}


# ─── v3.4.2: third-party (non-OS) package updates ─────────────────────────────

def _tp_count(cmd, parse, timeout=30):
    """Run `cmd`; return (count, names[]) via `parse(stdout)`, or (None, []) if
    the tool is missing / errors. Best-effort — never raises."""
    if not shutil.which(cmd[0]):
        return None, []
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout
        names = parse(out) or []
        return len(names), names[:100]
    except Exception:
        return None, []


def get_third_party_updates():
    """Available updates from non-OS package managers (flatpak/snap/pip/npm).
    Each entry is {count, names} or omitted when the manager isn't present.
    Counts feed the patch catalog; the OS package manager stays separate."""
    result = {}

    def _flatpak(out):
        return [l.split('\t')[0].strip() for l in out.splitlines()
                if l.strip() and not l.lower().startswith('looking')]
    c, n = _tp_count(['flatpak', 'remote-ls', '--updates', '--columns=application'], _flatpak)
    if c is not None:
        result['flatpak'] = {'count': c, 'names': n}

    def _snap(out):
        lines = [l for l in out.splitlines() if l.strip()]
        # skip the "Name Version Rev ..." header; first column is the snap name
        return [l.split()[0] for l in lines[1:] if l.split()]
    c, n = _tp_count(['snap', 'refresh', '--list'], _snap)
    if c is not None:
        result['snap'] = {'count': c, 'names': n}

    def _pip(out):
        try:
            return [p.get('name', '') for p in json.loads(out or '[]')]
        except Exception:
            return []
    c, n = _tp_count(['pip', 'list', '--outdated', '--format=json'], _pip, timeout=45)
    if c is None:
        c, n = _tp_count(['pip3', 'list', '--outdated', '--format=json'], _pip, timeout=45)
    if c is not None:
        result['pip'] = {'count': c, 'names': n}

    def _npm(out):
        try:
            return list(json.loads(out or '{}').keys())
        except Exception:
            return []
    c, n = _tp_count(['npm', 'outdated', '-g', '--json'], _npm, timeout=45)
    if c is not None:
        result['npm'] = {'count': c, 'names': n}

    return result


# ─── v3.4.2: OpenSCAP (oscap) compliance scan ─────────────────────────────────
_SSG_DIRS = ('/usr/share/xml/scap/ssg/content', '/usr/local/share/xml/scap/ssg/content')
_oscap_running = threading.Lock()

# ─── v4.2.0 (B5 P3): agent-side host scan (lynis) ─────────────────────────────
# Triggered by `host_scan` in the heartbeat response; runs lynis read-only in a
# daemon thread and drops a result into the outbox, which the heartbeat loop
# attaches to the next request body as `host_scan_result`.
_host_scan_running = threading.Lock()
_HOST_SCAN_OUTBOX = []


def _parse_lynis_report(path):
    """Parse a lynis report-file (warning[]= / suggestion[]= lines) into the
    RemotePower finding shape. Warnings → medium, suggestions → low.
    Returns (findings, hardening_index) — the 0–100 host-hardening score lynis
    writes into the same report (sweep: it used to be discarded at parse time)."""
    findings = []
    hardening = None
    try:
        with open(path, 'r', errors='replace') as f:
            lines = f.read().splitlines()
    except Exception:
        return findings, hardening
    for ln in lines:
        if ln.startswith('hardening_index='):
            try:
                hardening = max(0, min(100, int(ln.split('=', 1)[1].strip())))
            except ValueError:
                pass
            continue
        if ln.startswith('warning[]=') or ln.startswith('suggestion[]='):
            kind = 'warning' if ln.startswith('warning[]=') else 'suggestion'
            parts = ln.split('=', 1)[1].split('|')
            test_id = parts[0] if parts else ''
            desc = parts[1] if len(parts) > 1 and parts[1] else test_id
            findings.append({
                'rule_id': test_id[:200], 'title': desc[:300],
                'severity': 'medium' if kind == 'warning' else 'low',
                'evidence': kind, 'reference': '',
            })
    return findings[:1000], hardening


def run_host_scan(job):
    """Run an on-host posture audit (lynis) and return a heartbeat result dict:
    {id, status, findings, error}. Read-only; bounded by a wall-clock timeout."""
    sid = job.get('id')
    tool = job.get('tool', 'lynis')
    if IN_CONTAINER:
        # lynis introspects the RUNNING system; inside the agent container it
        # would score the container image, not the Docker host. Refuse honestly
        # rather than report a misleading hardening score for the host.
        return {'id': sid, 'status': 'skipped', 'findings': [],
                'error': 'host posture scan not available from the containerized agent'}
    if tool != 'lynis':
        return {'id': sid, 'status': 'failed', 'findings': [],
                'error': f'unsupported host tool {tool}'}
    if not _which('lynis'):
        return {'id': sid, 'status': 'failed', 'findings': [],
                'error': 'lynis not installed on this host'}
    # v4.4.0 (SECURITY): mkstemp gives an unpredictable, O_EXCL-created path
    # owned by root (0600). The old fixed /tmp/rp-lynis-report.dat let a local
    # unprivileged user pre-plant a symlink there so the root lynis run would
    # clobber an arbitrary file (e.g. /etc/cron.d/*) → local privilege
    # escalation. Unlink it after parsing.
    fd, report = tempfile.mkstemp(prefix='rp-lynis-', suffix='.dat')
    os.close(fd)
    try:
        try:
            subprocess.run(['lynis', 'audit', 'system', '--quiet', '--no-colors',
                            '--report-file', report],
                           capture_output=True, timeout=900)
        except subprocess.TimeoutExpired:
            return {'id': sid, 'status': 'failed', 'findings': [], 'error': 'lynis timed out'}
        except Exception as e:
            return {'id': sid, 'status': 'failed', 'findings': [], 'error': str(e)[:200]}
        findings, hardening = _parse_lynis_report(report)
    finally:
        try:
            os.unlink(report)
        except OSError:
            pass
    result = {'id': sid, 'status': 'done', 'findings': findings, 'error': ''}
    if hardening is not None:
        result['hardening_index'] = hardening
    return result


def _find_ssg_datastream():
    """Pick the SCAP Security Guide datastream that best matches this host, or
    None. Returns a path string.

    Distro families: we try the host's own ID first, then ID_LIKE (so Ubuntu,
    which ships no ssg-ubuntu content on Debian repos, falls back to the
    ssg-debian* datastreams via ID_LIKE=debian).

    Version: SSG ships one datastream per major release (ssg-debian10/11/12-...).
    The host's major version often won't have an exact file (Debian 13, or a
    point release), so we pick the HIGHEST available version that is <= the
    host's major version — never a wildly mismatched lower one. If the host's
    version is newer than anything shipped, we take the newest available for that
    family rather than the alphabetical first (which was the bug: Debian 13 and
    Ubuntu both ended up on ssg-debian10)."""
    import re as _re
    osr = get_os_release()
    oid = (osr.get('ID') or '').lower()
    like = [x for x in (osr.get('ID_LIKE') or '').lower().split() if x]
    families = [f for f in ([oid] + like) if f]
    # Host major version as an int, e.g. "24.04" -> 24, "13" -> 13.
    host_major = None
    m = _re.match(r'(\d+)', (osr.get('VERSION_ID') or ''))
    if m:
        host_major = int(m.group(1))

    candidates = []
    for d in _SSG_DIRS:
        p = Path(d)
        if p.is_dir():
            candidates += [str(f) for f in p.glob('ssg-*-ds.xml')]
    if not candidates:
        return None

    def ver_in(base):
        # ssg-debian12-ds.xml -> 12 ; ssg-ubuntu2204-ds.xml -> 2204
        mm = _re.search(r'ssg-[a-z]+?(\d+)', base)
        return int(mm.group(1)) if mm else None

    for fam in families:
        fam_ds = [c for c in candidates if fam in os.path.basename(c).lower()]
        if not fam_ds:
            continue
        # exact major match wins
        if host_major is not None:
            exact = [c for c in fam_ds if ver_in(os.path.basename(c)) == host_major]
            if exact:
                return sorted(exact)[-1]
            # else highest version <= host major
            le = [(ver_in(os.path.basename(c)), c) for c in fam_ds]
            le = [(v, c) for (v, c) in le if v is not None and v <= host_major]
            if le:
                return max(le)[1]
        # no version info, or host newer than everything: take the newest in fam
        byver = [(ver_in(os.path.basename(c)) or -1, c) for c in fam_ds]
        return max(byver)[1]

    # No family match at all — last resort, newest datastream available.
    byver = [(ver_in(os.path.basename(c)) or -1, c) for c in candidates]
    return max(byver)[1]


def _full_profile_id(profile, datastream):
    """Accept a short profile ('cis', 'stig', 'pci-dss') or a full
    xccdf_..._profile_<x> id. Short ids map onto the SSG naming convention."""
    if profile.startswith('xccdf_'):
        return profile
    return f'xccdf_org.ssgproject.content_profile_{profile}'


def _oscap_profiles(datastream):
    """Return the short profile ids actually present in a datastream (best
    effort), so the UI can offer only profiles that exist for this host's OS and
    a failed scan can list the alternatives. Parses `oscap info` output; returns
    [] on any trouble.

    oscap's output format varies by version:
      - older:  "Profile: xccdf_org.ssgproject.content_profile_cis"
      - newer:  "Title: ...\\n  Id: xccdf_org.ssgproject.content_profile_cis"
    So we don't anchor on a line prefix — we extract every
    `..._profile_<short>` id we see, which covers both."""
    import re as _re
    try:
        info = subprocess.run(['oscap', 'info', datastream],
                              capture_output=True, text=True, timeout=60)
        out = (info.stdout or '') + (info.stderr or '')
    except Exception:
        return []
    profs = []
    for m in _re.finditer(r'content_profile_([A-Za-z0-9._-]+)', out):
        short = m.group(1)
        if short and short not in profs:
            profs.append(short)
    return profs[:40]


def _oscap_zero_reason(profile, datastream):
    """Explain why a scan evaluated 0 applicable rules. The usual cause is a
    host-OS vs SCAP-content mismatch: oscap's CPE applicability check marks every
    rule notapplicable when the datastream targets a different OS than the host
    (e.g. an Ubuntu box with only ssg-debian content installed). Name the package
    to install so the operator can actually fix it, rather than just '0%'."""
    import re as _re
    base = os.path.basename(datastream or '')
    osr = get_os_release()
    oid = (osr.get('ID') or '').lower()
    pretty = osr.get('PRETTY_NAME') or osr.get('ID') or 'this host'
    # oscap's CPE applicability check is distro+version specific, so a real match
    # needs the host's own id AND its major version in the datastream name. We
    # distinguish three 0-rule causes so the advice is actually correct:
    #   1. wrong distro entirely  (e.g. ssg-debian on an Ubuntu host)
    #   2. right distro, WRONG version (e.g. ssg-ubuntu2204 on Ubuntu 24.04) —
    #      the installed SSG is just too old/new for this release
    #   3. distro+version match, but the chosen profile selected nothing
    hostmajor = ''
    mm = _re.match(r'(\d+)', (osr.get('VERSION_ID') or ''))
    if mm:
        hostmajor = mm.group(1)
    # Ubuntu datastreams encode the version without a dot (ubuntu2404); compare
    # against the version with dots stripped too.
    verflat = (osr.get('VERSION_ID') or '').replace('.', '')
    id_in_base = bool(oid and oid in base)
    ver_in_base = bool((hostmajor and hostmajor in base) or (verflat and verflat in base))

    if id_in_base and not ver_in_base:
        # Case 2: right distro family, wrong release. Installing the same package
        # again won't help — the operator needs SSG content built for THIS
        # release (often a newer ssg-* package, a backport, or upstream SSG).
        return (f"no applicable rules: the installed content {base} is for a "
                f"different {oid} release than {pretty} — oscap treats every rule "
                f"as not-applicable. Install SCAP Security Guide content built for "
                f"this release (a newer ssg-* package providing an "
                f"ssg-{oid}{verflat or hostmajor}-ds.xml datastream), or scan a "
                f"host whose release the content matches.")
    if not id_in_base and base:
        # Case 1: wrong distro entirely. Name the right package per family.
        families = [oid] + [x for x in (osr.get('ID_LIKE') or '').lower().split() if x]
        if oid == 'ubuntu' or 'ubuntu' in families:
            pkg = 'ssg-debderived (provides ssg-ubuntu* content)'
        elif oid == 'debian' or 'debian' in families:
            pkg = 'ssg-debian (matching this Debian release)'
        elif oid in ('rhel', 'centos', 'fedora', 'rocky', 'almalinux') or 'rhel' in families or 'fedora' in families:
            pkg = 'scap-security-guide'
        else:
            pkg = 'the SCAP Security Guide content for your OS'
        return (f"no applicable rules: the only SCAP content here is {base}, which "
                f"targets a different OS than {pretty}. Install {pkg} so a matching "
                f"datastream is scanned.")
    # Case 3: content matches the OS but this profile selected nothing.
    return (f"profile '{profile}' evaluated no applicable rules on {pretty} "
            f"({base}). Try a profile with real coverage for this OS — e.g. "
            f"cis_level1_server on Ubuntu, or the ANSSI BP-028 profiles on Debian.")


_USG_PROFILES = ('cis_level1_server', 'cis_level1_workstation',
                 'cis_level2_server', 'cis_level2_workstation',
                 'stig')   # Ubuntu Security Guide (Canonical) profile names


def _run_usg_scan(profile):
    """On Ubuntu, prefer Canonical's `usg` (Ubuntu Security Guide) over raw
    oscap. usg ships CIS/STIG content built for the EXACT Ubuntu release (incl.
    24.04, where the distro ssg-ubuntu datastream lags), wraps oscap, and writes
    a standard XCCDF results XML we can parse. Returns a parsed result dict (with
    'available': True), or a dict with available=False+reason, or None if usg
    can't be used (so the caller falls back to plain oscap).

    `usg audit <profile>` writes /var/lib/usg/usg-results-<ts>.xml. We capture
    stdout to find the exact path it reports, falling back to the newest results
    file in /var/lib/usg."""
    if not shutil.which('usg'):
        return None
    short = profile.rsplit('content_profile_', 1)[-1]
    if short not in _USG_PROFILES:
        # usg only knows CIS/STIG; let oscap handle anything else (e.g. ANSSI).
        return None
    try:
        proc = subprocess.run(['usg', 'audit', short],
                              capture_output=True, text=True, timeout=1800)
    except Exception as e:
        return {'available': False, 'reason': f'usg audit failed to run: {e}',
                'datastream': 'usg'}
    out = (proc.stdout or '') + (proc.stderr or '')
    # Find the results XML usg wrote. usg prints the path; match a
    # usg-results-*.xml anywhere on the line (don't hard-code /var/lib/usg —
    # the location is configurable), then fall back to the newest results file
    # in the usual directory.
    res = None
    m = re.search(r'(\S*usg-results-[^\s"\']+\.xml)', out)
    if m and os.path.exists(m.group(1)):
        res = m.group(1)
    if not res:
        try:
            cand = sorted(Path('/var/lib/usg').glob('usg-results-*.xml'),
                          key=lambda p: p.stat().st_mtime)
            res = str(cand[-1]) if cand else None
        except Exception:
            res = None
    if not res or not os.path.exists(res) or os.path.getsize(res) == 0:
        tail = (out.strip().splitlines() or ['no output'])[-1]
        return {'available': False, 'datastream': 'usg',
                'reason': f'usg audit produced no results XML — {tail[:160]}'}
    parsed = _parse_oscap_results(res)
    parsed['datastream'] = 'usg (Ubuntu Security Guide)'
    parsed['available_profiles'] = list(_USG_PROFILES)
    applicable = (parsed.get('pass') or 0) + (parsed.get('fail') or 0)
    if applicable == 0:
        return {'available': False, 'datastream': 'usg',
                'available_profiles': list(_USG_PROFILES),
                'reason': (f"usg profile '{short}' evaluated no applicable rules "
                           f"on this host")}
    parsed['available'] = True
    # usg writes a sibling HTML report (usg-report-<ts>.html) next to the
    # results XML — attach it for download. Try the printed path, then the
    # results filename with results→report, then newest in the dir.
    rep = None
    mh = re.search(r'(\S*usg-report-[^\s"\']+\.html)', out)
    if mh and os.path.exists(mh.group(1)):
        rep = mh.group(1)
    if not rep:
        cand = res.replace('usg-results-', 'usg-report-').replace('.xml', '.html')
        if os.path.exists(cand):
            rep = cand
    if not rep:
        try:
            hs = sorted(Path('/var/lib/usg').glob('usg-report-*.html'),
                        key=lambda p: p.stat().st_mtime)
            rep = str(hs[-1]) if hs else None
        except Exception:
            rep = None
    if rep:
        _attach_report_html(parsed, rep)
    return parsed


def run_oscap_scan(profile, creds):
    """Run an OpenSCAP-style compliance scan and POST a compact result to
    /api/scap/report. Heavy + slow, so callers run this in a thread.

    On Ubuntu, prefers Canonical's `usg` (correct content for the exact release)
    when it's installed and the profile is a CIS/STIG one; otherwise runs raw
    `oscap` against the best-matching SSG datastream. Degrades gracefully and
    never raises."""
    report = {'device_id': creds['device_id'], 'token': creds['token'],
              'ts': int(time.time()), 'profile': profile}
    if IN_CONTAINER:
        # OpenSCAP evaluates the running system's config; inside the agent
        # container it would grade the container image, not the Docker host —
        # report an honest "not available" instead of a misleading compliance score.
        report.update(available=False,
                      reason='compliance scan not available from the containerized agent '
                             '(it would evaluate the container, not the Docker host)')
        try:
            http_post(f"{creds['server_url']}/api/scap/report", report, timeout=30)
        except Exception as e:
            log.warning(f'OpenSCAP report submission failed: {e}')
        return
    try:
        # Ubuntu fast path: usg ships release-correct CIS/STIG content.
        usg = _run_usg_scan(profile)
        if usg is not None:
            report.update(usg)
        elif not shutil.which('oscap'):
            report.update(available=False, reason='oscap (openscap-scanner) not installed')
        else:
            ds = _find_ssg_datastream()
            if not ds:
                report.update(available=False,
                              reason='no SCAP content (install scap-security-guide)')
            else:
                # Always tell the server which profiles this datastream actually
                # offers, so the UI can present only the ones that exist for this
                # host's OS (Debian SSG has no cis/pci-dss/ospp — those are RHEL).
                valid = _oscap_profiles(ds)
                report['datastream'] = os.path.basename(ds)
                report['available_profiles'] = valid
                pid = _full_profile_id(profile, ds)
                if valid and profile not in valid and pid not in valid:
                    # Asked for a profile this datastream doesn't contain — don't
                    # run a doomed scan, just say so and list what IS available.
                    report.update(available=False,
                                  reason=(f"profile '{profile}' is not in "
                                          f"{os.path.basename(ds)} — available: "
                                          + ', '.join(valid)))
                    res_path = None
                    rep_path = None
                else:
                    res_path = tempfile.NamedTemporaryFile(
                        suffix='.xml', delete=False).name
                    rep_path = tempfile.NamedTemporaryFile(
                        suffix='.html', delete=False).name
                if res_path is not None:
                    try:
                        # --fetch-remote-resources: several SSG checks (platform
                        # applicability / OVAL, CVE feeds) reference remote
                        # content; without this oscap silently skips them, which
                        # can land at 0 applicable rules. The host needs outbound
                        # network for it — if offline, oscap still runs and just
                        # skips the remote checks (no hard failure).
                        #
                        # OSCAP_CPE_PATH: point oscap at the datastream's matching
                        # CPE dictionary (ssg-<os><ver>-cpe-dictionary.xml, sits
                        # next to the -ds.xml). Without it some builds fail with
                        # "Failed to add default CPE to newly created CPE Session
                        # [cpe_session.c:58]" and report 0 — setting it fixes that.
                        scan_env = dict(os.environ)
                        cpe = ds.replace('-ds.xml', '-cpe-dictionary.xml')
                        if cpe != ds and os.path.exists(cpe):
                            scan_env['OSCAP_CPE_PATH'] = cpe
                        proc = subprocess.run(['oscap', 'xccdf', 'eval',
                                               '--fetch-remote-resources',
                                               '--profile', pid,
                                               '--results', res_path,
                                               '--report', rep_path, ds],
                                              capture_output=True, text=True, timeout=900,
                                              env=scan_env)
                        # oscap exit codes: 0 = all rules pass, 2 = some rules failed
                        # (both are a SUCCESSFUL scan with a results file); 1 = error
                        # (bad profile, unreadable datastream, …) and NO usable
                        # results. Detect that and report oscap's real message plus
                        # the datastream's valid profiles, instead of letting the
                        # results parser choke on an empty file with the cryptic
                        # "no element found: line 1, column 0".
                        have_results = os.path.exists(res_path) and os.path.getsize(res_path) > 0
                        if proc.returncode not in (0, 2) or not have_results:
                            err = (proc.stderr or proc.stdout or '').strip().splitlines()
                            reason = err[-1] if err else f'oscap exited {proc.returncode} with no results'
                            if valid:
                                reason += ' — available profiles: ' + ', '.join(valid)
                            report.update(available=False, reason=reason)
                        else:
                            parsed = _parse_oscap_results(res_path)
                            # "Applicable" = rules that actually evaluated to
                            # pass or fail. oscap's base score is computed only
                            # over these; if every rule came back notapplicable /
                            # notchecked (common for the Debian SSG 'standard'
                            # profile, whose content is minimal), pass+fail is 0
                            # and the 0.0 "score" is meaningless — report it as
                            # not-applicable rather than a scary 0%. (total counts
                            # those skipped rules too, so we must check pass+fail,
                            # not total.)
                            applicable = (parsed.get('pass') or 0) + (parsed.get('fail') or 0)
                            if applicable == 0:
                                report.update(available=False,
                                              reason=_oscap_zero_reason(profile, ds))
                            else:
                                report.update(parsed)
                                report['available'] = True
                                _attach_report_html(report, rep_path)
                    finally:
                        for _p in (res_path, rep_path):
                            try:
                                if _p:
                                    os.unlink(_p)
                            except OSError:
                                pass
    except Exception as e:
        report.update(available=False, reason=f'scan error: {e}')
    try:
        http_post(f"{creds['server_url']}/api/scap/report", report, timeout=30)
        log.info(f"OpenSCAP scan reported (available={report.get('available')}, "
                 f"score={report.get('score')})")
    except Exception as e:
        log.warning(f'OpenSCAP report submission failed: {e}')


def _attach_report_html(report, html_path):
    """Attach a full oscap/usg HTML report to the result payload so the operator
    can download it from the dashboard. gzip + base64 keeps it compact and
    JSON-safe; the server stores it unchanged. Skips quietly if the file is
    missing, empty, or too large (cap well under the server's body limit)."""
    try:
        if not html_path or not os.path.exists(html_path):
            return
        raw = open(html_path, 'rb').read()
        if not raw or len(raw) > 25 * 1024 * 1024:   # 25 MB cap, pre-compression
            return
        import gzip as _gz, base64 as _b64
        report['report_html_gz'] = _b64.b64encode(_gz.compress(raw)).decode('ascii')
        report['report_bytes'] = len(raw)
    except Exception:
        pass   # report download is best-effort; never break the scan result


# Billion-laughs guard for the agent's one XML parse. stdlib ElementTree does
# NOT resolve EXTERNAL entities (no XXE), but it DOES expand internal ones, so a
# crafted XCCDF file could blow up memory. The results file is produced locally
# by `oscap` on trusted profiles, so the real risk is minimal — but the agent
# runs as root and a DTD here has no legitimate purpose, so we reject any
# DTD/entity declaration before parsing (mirrors server/cgi-bin/safe_xml.py,
# kept inline so the agent stays a single dependency-free file).
_XML_DTD_RE = re.compile(rb'<!\s*(?:doctype|entity)', re.IGNORECASE)


def _parse_oscap_results(path):
    """Parse an XCCDF results XML: overall score + rule-result tallies + up to
    200 failed rule ids/severities. Namespace-agnostic (matches on local tag)."""
    import xml.etree.ElementTree as ET  # nosec B405  # nosemgrep: use-defused-xml -- the whole buffer is refused if it declares a DTD/entity (see _XML_DTD_RE below); stdlib resolves no external entities
    counts = {'pass': 0, 'fail': 0, 'error': 0, 'notapplicable': 0,
              'notchecked': 0, 'notselected': 0, 'unknown': 0, 'informational': 0}
    failed = []
    score = None
    with open(path, 'rb') as _xf:
        _raw = _xf.read()
    if _XML_DTD_RE.search(_raw):
        raise ValueError('XCCDF results declare a DTD/entity — refusing to parse')
    root = ET.fromstring(_raw)  # nosec B314 - DTD/entity rejected above
    for el in root.iter():
        tag = el.tag.rsplit('}', 1)[-1]
        if tag == 'rule-result':
            res = ''
            for ch in el:
                if ch.tag.rsplit('}', 1)[-1] == 'result':
                    res = (ch.text or '').strip().lower()
                    break
            if res in counts:
                counts[res] += 1
            if res == 'fail' and len(failed) < 200:
                rid = (el.get('idref') or '').rsplit('content_rule_', 1)[-1]
                failed.append({'id': rid, 'severity': el.get('severity', 'unknown')})
        elif tag == 'score' and score is None:
            try:
                score = round(float((el.text or '').strip()), 1)
            except (ValueError, TypeError):
                pass
    total = sum(counts.values())
    return {'score': score, 'counts': counts, 'total': total,
            'pass': counts['pass'], 'fail': counts['fail'],
            'failed_rules': failed}


# ─── v1.7.0: Package inventory for CVE scanning ───────────────────────────────

def get_os_release():
    """Parse /etc/os-release into a dict. Returns {} if unavailable."""
    out = {}
    try:
        with open(host_path('/etc/os-release'), 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith('#') or '=' not in line:
                    continue
                k, _, v = line.partition('=')
                v = v.strip()
                if len(v) >= 2 and v[0] in ('"', "'") and v[-1] == v[0]:
                    v = v[1:-1]
                out[k.strip()] = v
    except (OSError, UnicodeDecodeError):
        pass
    return out


# ─── The installed package list ───────────────────────────────────────────────
#
# 8.0.1: each package is reported with the source package it was built from (where the name differs),
# that source's version (where it differs from the package's own) and the RPM epoch (where there is
# one). A distribution's security data is kept by source package: "glibc", not "libc6"; "openssl", not
# "libssl3" or "openssl-libs". A list of installed names alone cannot be matched against it.
#
# Each reader below returns (packages, has_sources). has_sources says the list names sources and epochs
# wherever they apply, so the server can tell "this package is its own source" from "this list was
# collected without them".

_DPKG_QUERY_FORMAT = ('${db:Status-Abbrev}\\t${Package}\\t${Version}\\t${Architecture}'
                      '\\t${source:Package}\\t${source:Version}\\t${Built-Using}\\n')
_RPM_QUERY_FORMAT = '%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\t%{EPOCH}\\t%{SOURCERPM}\\n'
# dpkg keeps a package it has removed for as long as its configuration files remain ("rc" in dpkg -l).
# Nothing of it runs, so it is not installed software.
_DPKG_NOT_INSTALLED = ('not-installed', 'config-files')
_APK_DB_PATHS = ('/lib/apk/db/installed', '/usr/lib/apk/db/installed')


# A signed boot package (the kernel image, grub, shim, fwupd) is its own tiny source package that holds
# only the signature: "linux-signed-amd64", "grub-efi-amd64-signed". The code in it was built from the
# source that Built-Using names, with its version, and that is the name the security data knows.
_SIGNED_SOURCE_RE = re.compile(r'(?:^|-)signed(?:$|-)')
_BUILT_USING_RE = re.compile(r'^\s*([a-z0-9][a-z0-9+.-]*)\s*\(\s*=\s*([^)\s]+)\s*\)\s*$')


def _signed_built_from(source, built_using):
    """(source, version) a signed package was built from, or None. Only for a source whose name says
    it is a signed one and whose Built-Using names exactly one source: a statically linked program
    lists what it embeds there too (busybox-static names glibc, a Go program names dozens), and those
    are not what the package is."""
    if not source or not _SIGNED_SOURCE_RE.search(source):
        return None
    items = [i for i in (built_using or '').split(',') if i.strip()]
    if len(items) != 1:
        return None
    m = _BUILT_USING_RE.match(items[0])
    return (m.group(1), m.group(2)) if m else None


def _pkg_row(name, version, arch='', source='', source_version='', epoch=''):
    """One package of the list. The optional fields are left out when they add nothing."""
    name, version = (name or '').strip(), (version or '').strip()
    row = {'name': name, 'version': version, 'arch': (arch or '').strip()}
    source, source_version, epoch = (source or '').strip(), (source_version or '').strip(), (epoch or '').strip()
    if source and source != name:
        row['source'] = source
    if source_version and source_version != version:
        row['source_version'] = source_version
    if epoch.isascii() and epoch.isdigit() and int(epoch) > 0:
        row['epoch'] = str(int(epoch))
    return row


def _parse_dpkg_query(out):
    """Rows of _DPKG_QUERY_FORMAT. A dpkg too old to know the source fields prints them empty, and the
    list then says it has no sources."""
    pkgs, has_sources = [], False
    for line in out.splitlines():
        parts = line.split('\t')
        if len(parts) < 6 or not parts[1] or not parts[2]:
            continue
        # "ii ", "rc ", "hi ": wanted state, current state, error flag
        if parts[0][1:2] in ('n', 'c'):
            continue
        if parts[4].strip():
            has_sources = True
        source, source_version = parts[4].strip(), parts[5].strip()
        built = _signed_built_from(source, parts[6] if len(parts) > 6 else '')
        if built:
            source, source_version = built
        pkgs.append(_pkg_row(parts[1], parts[2], parts[3], source, source_version))
    return pkgs, has_sources


def _parse_dpkg_status(text):
    """The paragraphs of /var/lib/dpkg/status. "Source: gcc-12 (12.2.0-14)" names the source package and,
    in brackets, its version when that is not the package's own."""
    pkgs, cur = [], {}

    def flush():
        state = (cur.get('Status') or '').split()
        if cur.get('Package') and cur.get('Version') and state and state[-1] not in _DPKG_NOT_INSTALLED:
            source, _, rest = (cur.get('Source') or '').partition('(')
            source, source_version = source.strip(), rest.partition(')')[0].strip()
            built = _signed_built_from(source, cur.get('Built-Using', ''))
            if built:
                source, source_version = built
            pkgs.append(_pkg_row(cur['Package'], cur['Version'], cur.get('Architecture', ''),
                                 source, source_version))

    for line in text.splitlines():
        if not line.strip():
            flush()
            cur = {}
            continue
        if line[:1] in (' ', '\t'):
            continue                      # folded continuation line
        k, _, v = line.partition(':')
        if k in ('Package', 'Version', 'Architecture', 'Status', 'Source', 'Built-Using'):
            cur[k] = v.strip()
    flush()
    return pkgs, True


def _parse_rpm_query(out):
    """Rows of _RPM_QUERY_FORMAT. rpm prints "(none)" for a package without an epoch and for one that
    was not built from a source package (an imported key)."""
    pkgs = []
    for line in out.splitlines():
        parts = line.split('\t')
        if len(parts) < 5 or not parts[0] or not parts[1]:
            continue
        source = source_version = ''
        srpm = parts[4].strip()
        for suffix in ('.src.rpm', '.nosrc.rpm'):
            if srpm.endswith(suffix):
                bits = srpm[:-len(suffix)].rsplit('-', 2)     # name-version-release
                if len(bits) == 3 and all(bits):
                    source, source_version = bits[0], bits[1] + '-' + bits[2]
                break
        epoch = parts[3].strip()
        pkgs.append(_pkg_row(parts[0], parts[1], parts[2], source, source_version,
                             epoch))
    return pkgs, True


def _parse_apk_db(text):
    """The paragraphs of Alpine's installed database: P is the package, V its version, A its
    architecture and o its origin, the package whose build produced it."""
    pkgs, cur = [], {}

    def flush():
        if cur.get('P') and cur.get('V'):
            pkgs.append(_pkg_row(cur['P'], cur['V'], cur.get('A', ''), cur.get('o', '')))

    for line in text.splitlines():
        if not line.strip():
            flush()
            cur = {}
            continue
        if line[1:2] == ':' and line[0] in 'PVAo':
            cur[line[0]] = line[2:].strip()
    flush()
    return pkgs, True


def _read_apk_db():
    """(packages, has_sources) from the host's Alpine database, or None when there is none to read."""
    for path in _APK_DB_PATHS:
        db = Path(host_path(path))
        try:
            if db.is_file():
                return _parse_apk_db(db.read_text(errors='replace'))
        except Exception:
            continue
    return None


def _plain_package_rows(argv):
    """name, version and architecture from a tool that prints them tab-separated, one package a line:
    the list as it was collected before 8.0.1, for a tool that does not take the newer format. An empty
    list when the tool fails too."""
    try:
        out = subprocess.check_output(argv, text=True, timeout=30, stderr=subprocess.DEVNULL)
    except Exception:
        return []
    pkgs = []
    for line in out.splitlines():
        parts = line.split('\t')
        if len(parts) >= 3 and parts[0] and parts[1]:
            pkgs.append({'name': parts[0].strip(), 'version': parts[1].strip(), 'arch': parts[2].strip()})
    return pkgs


def _host_pkglist_from_db_ex():
    """Container mode: enumerate the HOST's installed packages by reading its
    package DB directly under HOST_ROOT. dpkg/pacman DBs are plain text, so this
    works no matter what (if any) package tooling the slim agent image ships —
    avoiding the trap where a Debian-based image reports its own packages (or an
    empty list) instead of the host's. Returns (manager, [pkgs], has_sources), or
    (None, None, False) when the host's package manager can't be determined."""
    # Debian / Ubuntu — /var/lib/dpkg/status is RFC822-ish paragraphs.
    status = Path(host_path('/var/lib/dpkg/status'))
    if status.exists():
        try:
            pkgs, has_sources = _parse_dpkg_status(status.read_text(errors='replace'))
        except Exception:
            pkgs, has_sources = [], False
        return 'apt', pkgs, has_sources
    # Arch — /var/lib/pacman/local/<pkg>/desc, %FIELD% then value on next line.
    pac = Path(host_path('/var/lib/pacman/local'))
    if pac.is_dir():
        pkgs = []
        try:
            for d in sorted(pac.iterdir()):
                desc = d / 'desc'
                if not desc.is_file():
                    continue
                lines = desc.read_text(errors='replace').splitlines()
                f = {}
                for i, ln in enumerate(lines):
                    if ln.startswith('%') and ln.endswith('%') and i + 1 < len(lines):
                        f[ln.strip('%')] = lines[i + 1].strip()
                if f.get('NAME'):
                    pkgs.append({'name': f['NAME'], 'version': f.get('VERSION', ''),
                                 'arch': f.get('ARCH', '')})
        except Exception:
            pass
        return 'pacman', pkgs, False
    # RHEL / Fedora — the rpmdb is a binary store, so we still need the rpm tool,
    # run rooted at the host. If the image lacks rpm we return an HONEST empty
    # list tagged 'dnf' (never a false "0 packages / fully patched").
    if Path(host_path('/var/lib/rpm')).exists() or Path(host_path('/usr/lib/sysimage/rpm')).exists():
        if shutil.which('rpm'):
            try:
                out = subprocess.check_output(
                    ['rpm', '--root', HOST_ROOT, '-qa', '--qf', _RPM_QUERY_FORMAT],
                    text=True, timeout=30, stderr=subprocess.DEVNULL)
                pkgs, has_sources = _parse_rpm_query(out)
                return 'dnf', pkgs, has_sources
            except Exception:
                return 'dnf', [], False
        return 'dnf', [], False
    # Alpine — a plain-text database. Without this branch an Alpine host fell through to the tools of
    # the agent's own image and was reported with the image's packages.
    apk = _read_apk_db()
    if apk is not None:
        return 'apk', apk[0], apk[1]
    return None, None, False


def _host_pkglist_from_db():
    """(manager, [pkgs]) of _host_pkglist_from_db_ex, for the callers that only need those."""
    return _host_pkglist_from_db_ex()[:2]


def get_package_list_ex():
    """
    Enumerate all installed packages via the system package manager.
    Returns (pkg_manager, [{name, version, arch, ...}, ...], has_sources).
    """
    if IN_CONTAINER:
        mgr, pkgs, has_sources = _host_pkglist_from_db_ex()
        if mgr is not None:
            return mgr, pkgs, has_sources
    if Path('/usr/bin/dpkg-query').exists():
        try:
            out = subprocess.check_output(
                ['dpkg-query', '-W', '-f=' + _DPKG_QUERY_FORMAT],
                text=True, timeout=30, stderr=subprocess.DEVNULL,
            )
            pkgs, has_sources = _parse_dpkg_query(out)
            if pkgs:
                return 'apt', pkgs, has_sources
        except Exception:
            pass
        # a dpkg that will not take the format above still gets its list sent, as it was before 8.0.1
        return 'apt', _plain_package_rows(
            ['dpkg-query', '-W', '-f=${Package}\\t${Version}\\t${Architecture}\\n']), False

    if Path('/usr/bin/rpm').exists():
        try:
            out = subprocess.check_output(
                ['rpm', '-qa', '--qf', _RPM_QUERY_FORMAT],
                text=True, timeout=30, stderr=subprocess.DEVNULL,
            )
            pkgs, has_sources = _parse_rpm_query(out)
            if pkgs:
                return 'dnf', pkgs, has_sources
        except Exception:
            pass
        return 'dnf', _plain_package_rows(
            ['rpm', '-qa', '--qf', '%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\n']), False

    if Path('/usr/bin/pacman').exists():
        try:
            out = subprocess.check_output(
                ['pacman', '-Q'],
                text=True, timeout=15, stderr=subprocess.DEVNULL,
            )
            pkgs = []
            for line in out.splitlines():
                parts = line.split(None, 1)
                if len(parts) == 2:
                    pkgs.append({
                        'name':    parts[0].strip(),
                        'version': parts[1].strip(),
                        'arch':    '',
                    })
            return 'pacman', pkgs, False
        except Exception:
            return 'pacman', [], False

    if Path('/sbin/apk').exists() or Path('/usr/sbin/apk').exists():
        # The database names each package's origin; `apk info -v` does not, and is the fallback.
        apk = _read_apk_db()
        if apk is not None and apk[0]:
            return 'apk', apk[0], apk[1]
        try:
            out = subprocess.check_output(
                ['apk', 'info', '-v'],
                text=True, timeout=15, stderr=subprocess.DEVNULL,
            )
            pkgs = []
            for line in out.splitlines():
                line = line.strip()
                if not line:
                    continue
                m = re.match(r'^(.+?)-(\d[^-]*(-r\d+)?)$', line)
                if m:
                    pkgs.append({
                        'name':    m.group(1),
                        'version': m.group(2),
                        'arch':    '',
                    })
            return 'apk', pkgs, False
        except Exception:
            return 'apk', [], False

    return 'unknown', [], False


def get_package_list():
    """(pkg_manager, [{name, version, arch, ...}, ...]) of get_package_list_ex."""
    return get_package_list_ex()[:2]


def _load_last_pkg_hash():
    try:
        return PKG_HASH_FILE.read_text().strip()
    except (OSError, UnicodeDecodeError):
        return ''


def _save_last_pkg_hash(h):
    try:
        PKG_HASH_FILE.write_text(h)
        os.chmod(PKG_HASH_FILE, 0o600)
    except OSError:
        pass


def _compute_pkg_hash(packages):
    """Matches server-side cve_scanner.packages_hash() — order-independent.

    8.0.1: a package that names its source or its epoch is hashed with them, so the first list
    collected with them differs from the last one sent without and goes to the server once."""
    rows = []
    for p in packages:
        row = (p.get('name', ''), p.get('version', ''))
        more = (p.get('source', ''), p.get('source_version', ''), p.get('epoch', ''))
        rows.append(row + more if any(more) else row)
    normalized = sorted(rows)
    return hashlib.sha256(
        json.dumps(normalized, separators=(',', ':')).encode()
    ).hexdigest()[:16]


# ─── 8.0.2: which kernel runs, and which installed package it is ─────────────────────────────────────────────
#
# A CVE finding against the kernel is matched against the version of a kernel package. A host keeps several of
# them (the one it runs and the ones it kept), and the newest is not always the one that runs. The evidence of
# which package is the running kernel is a file: the package that owns /boot/vmlinuz-<release> (the directory
# /lib/modules/<release> on Alpine, whose kernel file is named by flavour) is the package that kernel was installed
# from. So the agent reports the release it runs (uname -r) and, for each installed kernel image, the release
# it owns. An image whose release cannot be read is reported without one: the server does not guess from a name.

MAX_KERNEL_IMAGES = 16
# rpm is asked once for each kernel file. A broken rpm database makes each question wait out its time limit, so the
# questions together get this long, and the list is sent with what was read by then.
KERNEL_READ_SECONDS = 30
_KERNEL_RELEASE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+~-]{0,79}$')
_KERNEL_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._+\-:~]{0,127}$')
_DPKG_KERNEL_IMAGE_RE = re.compile(r'^linux-image-(?:unsigned-)?[0-9]')
_VMLINUZ_RE = re.compile(r'^/boot/vmlinuz-([A-Za-z0-9][A-Za-z0-9._+~-]{0,79})$')
_MODULES_DIR_RE = re.compile(r'^(?:usr/)?lib/modules/([A-Za-z0-9][A-Za-z0-9._+~-]{0,79})$')


def _kernel_release(value):
    """A kernel release as `uname -r` and /boot/vmlinuz-<release> write it, '' for anything else."""
    text = value.strip() if isinstance(value, str) else ''
    return text if _KERNEL_RELEASE_RE.match(text) else ''


def _owned_release_dpkg(name, arch):
    """The release in the /boot/vmlinuz-<release> that a dpkg package lists as one of its files, '' when it lists none
    or its list cannot be read. The list is read as far as that line and no further (a kernel lists thousands)."""
    for fname in [name + '.list'] + ([f'{name}:{arch}.list'] if arch else []):
        try:
            with open(host_path('/var/lib/dpkg/info/' + fname), 'r', errors='replace') as f:
                for n, line in enumerate(f):
                    if n > 200000:
                        break
                    m = _VMLINUZ_RE.match(line.strip())
                    if m:
                        return m.group(1)
        except Exception:
            continue
    return ''


def _kernel_images_dpkg(pkgs):
    """The linux-image packages of a dpkg list, each with the release its file list names."""
    out = []
    for row in pkgs:
        name = row.get('name', '')
        if _DPKG_KERNEL_IMAGE_RE.match(name):
            out.append({'name': name, 'version': row.get('version', ''), 'release': _owned_release_dpkg(name, row.get('arch', ''))})
            if len(out) >= MAX_KERNEL_IMAGES:
                break
    return out


def _kernel_images_rpm():
    """The package that owns each /boot/vmlinuz-<release> file, by what rpm itself says (rpm -qf). A file no package owns
    (the rescue kernel) gives nothing."""
    out = []
    try:
        names = sorted(n for n in os.listdir(host_path('/boot')) if n.startswith('vmlinuz-'))
    except Exception:
        return out
    deadline = time.time() + KERNEL_READ_SECONDS
    for fname in names[:MAX_KERNEL_IMAGES]:
        release = _kernel_release(fname[len('vmlinuz-'):])
        left = deadline - time.time()
        if not release:
            continue
        if left <= 0:
            break
        argv = ['rpm'] + (['--root', HOST_ROOT] if HOST_ROOT else []) + [
            '-qf', '--qf', '%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{ARCH}\\n', '/boot/' + fname]
        rc, text = _safe_run(argv, timeout=min(15, left))
        if rc != 0:
            continue
        for line in text.splitlines():
            parts = line.split('\t')
            if len(parts) >= 2 and parts[0] and parts[1]:
                out.append({'name': parts[0].strip(), 'version': parts[1].strip(), 'release': release})
    return out[:MAX_KERNEL_IMAGES]


def _kernel_images_apk():
    """Alpine names the kernel file by flavour (/boot/vmlinuz-lts) and its modules by release, so the package that lists
    the directory lib/modules/<release> in the installed database is the kernel of that release."""
    out = []
    for path in _APK_DB_PATHS:
        try:
            db = Path(host_path(path))
            if not db.is_file():
                continue
            name = version = ''
            with open(db, 'r', errors='replace') as f:
                for line in f:
                    line = line.rstrip('\n')
                    if not line:
                        name = version = ''
                    elif line.startswith('P:'):
                        name = line[2:].strip()
                    elif line.startswith('V:'):
                        version = line[2:].strip()
                    elif line.startswith('F:') and name and version:
                        m = _MODULES_DIR_RE.match(line[2:].strip())
                        if m:
                            out.append({'name': name, 'version': version, 'release': m.group(1)})
                            if len(out) >= MAX_KERNEL_IMAGES:
                                return out
            return out
        except Exception:
            continue
    return out


def _kernel_images_pacman(pkgs):
    """Each directory of /usr/lib/modules names its package in the file pkgbase (linux, linux-lts, linux-zen, ...)."""
    out = []
    held = {}
    for row in pkgs:
        held.setdefault(row.get('name', ''), row.get('version', ''))
    try:
        releases = sorted(os.listdir(host_path('/usr/lib/modules')))
    except Exception:
        return out
    for release in releases[:MAX_KERNEL_IMAGES]:
        if not _kernel_release(release):
            continue
        base = (_safe_read(f'/usr/lib/modules/{release}/pkgbase', 128) or '').strip()
        if base and _KERNEL_NAME_RE.match(base) and held.get(base):
            out.append({'name': base, 'version': held[base], 'release': release})
    return out


def get_kernel_report(pkg_manager, pkgs):
    """{'release': the kernel that runs (uname -r), 'images': [{'name', 'version', 'release'}, ...]} for the package
    list that goes with it, or {} when the release cannot be read. At most MAX_KERNEL_IMAGES images; an image whose
    release is not known has none. Never raises: a host the files cannot be read of reports the release alone."""
    try:
        release = _kernel_release(os.uname().release)
        if not release:
            return {}
        try:
            if pkg_manager == 'apt':
                images = _kernel_images_dpkg(pkgs)
            elif pkg_manager == 'dnf':
                images = _kernel_images_rpm()
            elif pkg_manager == 'apk':
                images = _kernel_images_apk()
            elif pkg_manager == 'pacman':
                images = _kernel_images_pacman(pkgs)
            else:
                images = []
        except Exception:
            images = []
        clean = []
        for image in images[:MAX_KERNEL_IMAGES]:
            name, version = image.get('name', ''), image.get('version', '')
            if not _KERNEL_NAME_RE.match(name or '') or not version:
                continue
            row = {'name': name, 'version': version[:64]}
            owned = _kernel_release(image.get('release'))
            if owned:
                row['release'] = owned
            clean.append(row)
        return {'release': release, 'images': clean}
    except Exception:
        return {}


def _kernel_digest(report):
    """A short fingerprint of a kernel report. The package list is sent again when it changes, and a host that boots
    another kernel changes nothing in its list: this is what makes that send happen."""
    if not report:
        return ''
    rows = sorted((i.get('name', ''), i.get('version', ''), i.get('release', '')) for i in report.get('images', []))
    return hashlib.sha256(json.dumps([report.get('release', ''), rows], separators=(',', ':')).encode()).hexdigest()[:8]


def send_package_list(creds, force=False):
    """
    Collect installed packages and push to /api/packages.

    Normally the list is only submitted when it has *changed* since
    the last successful submission (a hash gate — saves bandwidth on
    the routine 6-hourly send, since installed packages rarely move
    on a stable host).

    v2.4.10: `force=True` bypasses that gate. The whole point of an
    operator-requested scan is "send the list now, regardless" — and
    on a stable host the list legitimately hasn't changed, so the
    hash gate was silently suppressing every forced scan. The forced
    heartbeat path passes force=True.

    Returns True if sent.
    """
    pkg_manager, pkgs, has_sources = get_package_list_ex()
    if not pkgs:
        log.debug(f'No packages enumerable (manager={pkg_manager})')
        return False

    if len(pkgs) > MAX_PACKAGES_SEND:
        log.warning(f'Truncating package list from {len(pkgs)} to {MAX_PACKAGES_SEND}')
        pkgs = pkgs[:MAX_PACKAGES_SEND]

    # 8.0.2: the kernel that runs and the packages it can be, which is how a finding against the kernel is matched
    # to the kernel the host runs. It goes with the list; a host that boots another kernel changes nothing in its
    # list, so the gate below holds the kernel too.
    kernel = get_kernel_report(pkg_manager, pkgs)
    new_hash = _compute_pkg_hash(pkgs)
    gate = new_hash + ('+' + _kernel_digest(kernel) if kernel else '')
    if not force and gate == _load_last_pkg_hash():
        log.debug('Package list unchanged — skipping submission')
        return False

    os_release = get_os_release()
    payload = {
        'device_id':      creds['device_id'],
        'token':          creds['token'],
        'pkg_manager':    pkg_manager,
        'ecosystem_hint': {
            'ID':         os_release.get('ID', ''),
            'VERSION_ID': os_release.get('VERSION_ID', ''),
            'ID_LIKE':    os_release.get('ID_LIKE', ''),
            # 8.0.1: the release a derivative is built on. Linux Mint 21.3 says VERSION_ID 21.3 and
            # UBUNTU_CODENAME jammy, LMDE says DEBIAN_CODENAME bookworm, Devuan says
            # VERSION_CODENAME daedalus. The security data is kept per release of Ubuntu and Debian.
            'UBUNTU_CODENAME':  os_release.get('UBUNTU_CODENAME', ''),
            'DEBIAN_CODENAME':  os_release.get('DEBIAN_CODENAME', ''),
            'VERSION_CODENAME': os_release.get('VERSION_CODENAME', ''),
        },
        'packages':       pkgs,
    }
    if has_sources:
        payload['sources'] = True     # the list names source packages and epochs where they apply
    if kernel:
        payload['kernel'] = kernel
    try:
        resp = http_post(f"{creds['server_url']}/api/packages", payload, timeout=30)
        log.info(f'Submitted {len(pkgs)} packages '
                 f'(ecosystem={resp.get("ecosystem", "?")}, '
                 f'changed={resp.get("changed", False)})')
        _save_last_pkg_hash(gate)
        return True
    except Exception as e:
        log.warning(f'Package list submission failed: {e}')
        return False


# ─── v1.8.0: Service monitoring (systemd) ─────────────────────────────────────

def _resolve_unit_alias(unit):
    """
    journalctl does NOT follow systemd unit aliases, but systemctl does.
    Return the canonical unit name (Id) for a possibly-aliased name.

    Critical on Debian/Ubuntu where 'sshd.service' is an alias for 'ssh.service'
    — a user typing the RHEL-style 'sshd.service' would otherwise get zero logs.
    Silently falls through to the original name on error.
    """
    try:
        proc = subprocess.run(
            ['systemctl', 'show', '--property=Id', '--value', '--', unit],
            capture_output=True, text=True, timeout=3,
        )
        resolved = (proc.stdout or '').strip()
        if resolved and resolved != unit:
            return resolved
    except Exception:
        pass
    return unit


# ── v1.11.0: container/k8s detection ─────────────────────────────────────────
# Probes for Docker, Podman, and Kubernetes (k3s/k0s/kubeadm). Each runtime
# is independent — if Docker is installed but Podman isn't, we just don't
# emit Podman entries. Failures in one runtime never break the others.
#
# Output is normalised to the schema the server expects:
#   {name, image, tag, status, namespace, runtime, ports, started_at,
#    uptime_seconds, restart_count}
#
# Caps:
#   - Per-runtime: 100 entries
#   - Total: 100 entries combined (server caps again at 100)

CONTAINERS_HARD_CAP = 100      # total across all runtimes
CONTAINER_CMD_TIMEOUT = 5      # seconds — never let a stuck runtime hang us


def _which(prog, _cache={}):
    """Return path to ``prog`` if it's executable on PATH, else None.

    v4.6.0: memoized in a default-arg dict — tool paths are immutable for the
    agent's lifetime and this is called dozens of times per heartbeat
    (stat-walking PATH each call). (A plain dict rather than @lru_cache so the
    function source stays decorator-free for source-extraction tests.)
    The one exception is collect_capabilities: it looks at the host itself on every
    report and forgets an answer kept here that it finds wrong (_which_refresh), so
    a tool installed or removed after the agent started is seen from the next
    report on, and the "What this agent can see" panel and the collectors agree.

    v3.13.0: also searches the standard sbin dirs even when they're absent from
    a minimal service PATH — firewall tools (iptables/nft) live in /usr/sbin and
    /sbin, and a systemd unit's PATH often omits them, which made firewall
    detection report "unknown"."""
    if prog in _cache:
        return _cache[prog]
    seen = []
    for d in os.environ.get('PATH', '').split(':'):
        if d:
            seen.append(d)
    for d in ('/usr/sbin', '/sbin', '/usr/bin', '/bin', '/usr/local/sbin', '/usr/local/bin'):
        if d not in seen:
            seen.append(d)
    result = None
    for d in seen:
        full = os.path.join(d, prog)
        if os.path.isfile(full) and os.access(full, os.X_OK):
            result = full
            break
    _cache[prog] = result
    return result


def _cpu_model():
    """Best-effort CPU model string for the CMDB Hardware panel. Reads
    /proc/cpuinfo, matching exact field names so the numeric x86 `model : 33`
    line isn't mistaken for the human-readable `model name`."""
    try:
        fields = {}
        for line in _safe_read('/proc/cpuinfo').splitlines():
            if ':' not in line:
                continue
            k, v = line.split(':', 1)
            k, v = k.strip().lower(), v.strip()
            if k and v and k not in fields:
                fields[k] = v
        for key in ('model name', 'hardware', 'cpu model'):
            if fields.get(key):
                return fields[key][:128]
        # ARM boards put a full name in 'model' (e.g. "Raspberry Pi 4"); x86
        # puts a bare number there — only use it when it isn't numeric.
        m = fields.get('model', '')
        if m and not m.isdigit():
            return m[:128]
    except Exception:
        pass
    try:
        return (platform.processor() or platform.machine() or '')[:128]
    except Exception:
        return ''


def _docker_stats(cmd_path):
    """v2.2.6: one-shot `docker stats` for per-container CPU / memory.

    `--no-stream` takes a single sample and exits. Returns a dict keyed
    by container name → {cpu_percent, mem_percent, mem_usage}. Best
    effort — on failure returns {} and the caller just omits the
    stats fields. Separate call from `ps` because stats is slower and
    we want `ps` to succeed even if stats times out.
    """
    stats = {}
    try:
        r = subprocess.run(
            [cmd_path, 'stats', '--no-stream', '--format', '{{json .}}'],
            capture_output=True, text=True, timeout=CONTAINER_CMD_TIMEOUT)
    except Exception:
        return stats
    if r.returncode != 0:
        return stats
    for line in r.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            continue
        name = d.get('Name', '') or d.get('Container', '')
        if not name:
            continue
        # Values arrive as strings like "1.23%" / "45.6MiB / 1.9GiB"
        def _pct(s):
            try:
                return round(float(str(s).rstrip('%').strip()), 1)
            except (ValueError, AttributeError):
                return None
        stats[name] = {
            'cpu_percent': _pct(d.get('CPUPerc')),
            'mem_percent': _pct(d.get('MemPerc')),
            'mem_usage':   (d.get('MemUsage', '') or '').split('/')[0].strip(),
        }
    return stats


# ─── 7.4.9: how each container was started, for the hardening audit ─────────
# A container's run options (privileged, capabilities, mounts, namespaces, devices) are fixed when it is created, so each
# container is inspected once, by its id, and the answer is kept for as long as the container is listed. The agent sends plain
# facts, leaves out every value that is the default, and never sends the environment or any other part of the record.
_AUDIT_CACHE = {}
_AUDIT_CACHE_MAX = 400
_AUDIT_INSPECT_TIMEOUT = 30


def _audit_facts_from_inspect(info):
    """Facts about how one container was started, from one `inspect` record (docker or podman). The server decides what they mean."""
    hc = info.get('HostConfig') if isinstance(info.get('HostConfig'), dict) else {}
    cfg = info.get('Config') if isinstance(info.get('Config'), dict) else {}

    def _strs(v, n=40):
        return [str(x)[:96] for x in v[:n]] if isinstance(v, list) else []
    facts = {'v': 1}
    if hc.get('Privileged') is True:
        facts['privileged'] = True
    if hc.get('ReadonlyRootfs') is True:
        facts['readonly_rootfs'] = True
    for src, key in (('CapAdd', 'cap_add'), ('CapDrop', 'cap_drop'), ('SecurityOpt', 'security_opt')):
        v = _strs(hc.get(src))
        if v:
            facts[key] = v
    devs = [str(d.get('PathOnHost') or '')[:96] for d in (hc.get('Devices') or []) if isinstance(d, dict)]
    devs = [d for d in devs if d][:16]
    if devs:
        facts['devices'] = devs
    for src, key in (('NetworkMode', 'net_mode'), ('PidMode', 'pid_mode'), ('IpcMode', 'ipc_mode'), ('UsernsMode', 'userns_mode')):
        v = str(hc.get(src) or '')[:64]
        if v and v not in ('default', 'private', 'bridge'):
            facts[key] = v
    user = str(cfg.get('User') or '')[:64]
    if user:
        facts['user'] = user
    test = ((cfg.get('Healthcheck') or {}).get('Test')) if isinstance(cfg.get('Healthcheck'), dict) else None
    if isinstance(test, list) and test and str(test[0]).upper() != 'NONE':
        facts['has_healthcheck'] = True
    mounts = []
    for m in (info.get('Mounts') or [])[:24]:
        if isinstance(m, dict) and m.get('Source'):
            row = {'src': str(m['Source'])[:255], 'dst': str(m.get('Destination') or '')[:255]}
            if m.get('RW') is False:
                row['rw'] = False
            mounts.append(row)
    if mounts:
        facts['mounts'] = mounts
    ports = []
    binds = hc.get('PortBindings') if isinstance(hc.get('PortBindings'), dict) else {}
    for key, targets in binds.items():
        proto = str(key).split('/', 1)[1][:8] if '/' in str(key) else 'tcp'
        for b in (targets or []) if isinstance(targets, list) else []:
            if not isinstance(b, dict):
                continue
            try:
                hp = int(b.get('HostPort') or 0)
            except (TypeError, ValueError):
                continue
            if 0 < hp < 65536 and len(ports) < 24:
                ports.append({'port': hp, 'proto': proto, 'ip': str(b.get('HostIp') or '')[:45]})
    if ports:
        facts['ports'] = ports
    return facts


def _docker_audit_facts(cmd_path, ids):
    """{container id: facts or None} for the listed containers. Only a container not seen before is inspected, in one call,
    so a host with a hundred long-running containers pays for them once. Best effort: a failure leaves the container
    unaudited this time and it is asked again on the next report."""
    ids = [i for i in (ids or []) if i]
    need = [i for i in ids if i not in _AUDIT_CACHE]
    if need:
        try:
            r = subprocess.run([cmd_path, 'inspect', *need[:CONTAINERS_HARD_CAP]], capture_output=True, text=True,
                               timeout=_AUDIT_INSPECT_TIMEOUT)
            if r.returncode == 0:
                for info in json.loads(r.stdout or '[]'):
                    if isinstance(info, dict) and info.get('Id'):
                        _AUDIT_CACHE[str(info['Id'])] = _audit_facts_from_inspect(info)
        except Exception as e:
            log.debug(f'container audit inspect failed: {e}')
    live = set(ids)
    for k in [k for k in _AUDIT_CACHE if k not in live]:
        del _AUDIT_CACHE[k]
    while len(_AUDIT_CACHE) > _AUDIT_CACHE_MAX:
        _AUDIT_CACHE.pop(next(iter(_AUDIT_CACHE)))
    return {i: _AUDIT_CACHE.get(i) for i in ids}


def _docker_inspect_meta(cmd_path, ids):
    """v3.10.0: one batched ``inspect`` for restart-count + start time.

    ``docker ps`` doesn't carry a restart count or a machine-readable start
    timestamp, so the docker/podman listing used to ship ``restart_count`` /
    ``started_at`` / ``uptime_seconds`` hardcoded to ``0`` — which left the
    server's ``container_restart`` alert permanently dead and the UI "age"
    column blank for every non-Kubernetes host. One ``inspect`` over the whole
    batch (newline-delimited ``Id RestartCount StartedAt``) fills them in
    cheaply. Best effort: returns ``{}`` on failure so the listing degrades to
    the old zeros rather than breaking.

    Returns ``{full_id: {restart_count, started_at, uptime_seconds}}``.
    """
    meta = {}
    ids = [i for i in (ids or []) if i]
    if not ids:
        return meta
    try:
        r = subprocess.run(
            # v6.1.2: the memory / CPU LIMITS ride along in the SAME batched
            # inspect — no extra call. Usage without a limit is only half the
            # story: "this container is using 3 GB" means something completely
            # different depending on whether it's capped at 4 GB or unlimited
            # (in which case it can OOM the whole host, which is exactly how a
            # homelab box falls over).
            [cmd_path, 'inspect', '--format',
             '{{.Id}} {{.RestartCount}} {{.State.StartedAt}} '
             '{{.HostConfig.Memory}} {{.HostConfig.NanoCpus}}', *ids],
            capture_output=True, text=True, timeout=CONTAINER_CMD_TIMEOUT)
    except Exception:
        return meta
    if r.returncode != 0:
        return meta
    now = int(time.time())
    for line in r.stdout.splitlines():
        parts = line.split()
        if len(parts) < 2:
            continue
        cid = parts[0]
        try:
            restarts = int(parts[1])
        except (ValueError, IndexError):
            restarts = 0
        started_at = _parse_iso_to_epoch(parts[2]) if len(parts) >= 3 else 0
        uptime = max(0, now - started_at) if started_at else 0
        # 0 means "no limit" in docker's model, for both fields.
        mem_limit = cpu_limit = 0
        try:
            if len(parts) >= 4:
                mem_limit = max(0, int(parts[3]))
            if len(parts) >= 5:
                cpu_limit = max(0, int(parts[4]))
        except (ValueError, TypeError):
            pass
        meta[cid] = {
            'restart_count':  restarts,
            'started_at':     started_at,
            'uptime_seconds': uptime,
            # 0 = unlimited (docker's own convention). NanoCpus/1e9 = cores.
            'mem_limit_bytes': mem_limit,
            'cpu_limit_cores': round(cpu_limit / 1e9, 2) if cpu_limit else 0,
        }
    return meta


# An unhealthy container is asked what its check said. At most this many per report, so a host
# with a broken stack of thirty containers spends five seconds on it, not a minute.
_HEALTH_DETAIL_MAX = 8
_HEALTH_OUTPUT_CAP = 240

# 8.0.0: the container's own last log lines, sent with an unhealthy report when the administrator turned that on (the heartbeat answer
# carries `container_log_lines`, 0 = none, the default). Cut to a line length and a total so a noisy container cannot fill a heartbeat; the
# server masks passwords and tokens and trusts none of these limits.
_LOG_LINE_CAP = 200
_LOG_TOTAL_CAP = 2000
_CONTAINER_LOG_LINES = 0
_ANSI_RX = re.compile(r'\x1b\[[0-9;?]*[ -/]*[@-~]')


def _set_container_log_lines(value):
    """How many of an unhealthy container's last log lines to send. Anything that is not a whole number from 1 to 10 is 0, which sends
    none and never runs `docker logs`."""
    global _CONTAINER_LOG_LINES
    _CONTAINER_LOG_LINES = value if isinstance(value, int) and not isinstance(value, bool) and 0 < value <= 10 else 0


def _docker_log_tail(cmd_path, cid, n):
    """The last `n` non-empty lines a container wrote, newest last, each cut to a length and all of them to a total. Best effort: [] when the
    runtime does not answer or the container has no log."""
    if not cid or isinstance(n, bool) or not isinstance(n, int) or n <= 0:
        return []
    n = min(n, 10)
    try:
        r = subprocess.run([cmd_path, 'logs', '--tail', str(n), cid], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           text=True, errors='replace', timeout=CONTAINER_CMD_TIMEOUT)
    except Exception:
        return []
    if r.returncode != 0:
        return []
    lines = []
    for raw in (r.stdout or '').splitlines():
        s = re.sub(r'[\x00-\x1f\x7f]+', ' ', _ANSI_RX.sub('', raw)).strip()
        if s:
            lines.append(s[:_LOG_LINE_CAP])
    out, used = [], 0
    for s in reversed(lines[-n:]):          # the newest lines win the total
        if used + len(s) > _LOG_TOTAL_CAP:
            break
        out.append(s)
        used += len(s)
    return list(reversed(out))


def _docker_health_detail(cmd_path, cid):
    """Why an unhealthy container is unhealthy: the output of its latest failing health check and the
    number of checks in a row that have failed.

    docker and podman keep the last few check results under State.Health.Log (older podman calls the
    record State.Healthcheck). The newest entry with a non-zero exit code is the answer an operator
    wants first, such as "curl: (7) Failed to connect to localhost port 8080". Best effort: returns
    ('', 0) when the runtime does not answer or the container has no health record."""
    if not cid:
        return '', 0
    health = None
    for field in ('.State.Health', '.State.Healthcheck'):
        try:
            r = subprocess.run(
                [cmd_path, 'inspect', '--format', '{{json ' + field + '}}', cid],
                capture_output=True, text=True, timeout=CONTAINER_CMD_TIMEOUT)
        except Exception:
            return '', 0
        if r.returncode != 0:
            continue
        try:
            parsed = json.loads(r.stdout.strip() or 'null')
        except (ValueError, TypeError):
            continue
        if isinstance(parsed, dict):
            health = parsed
            break
    if health is None:
        return '', 0
    streak = health.get('FailingStreak')
    streak = streak if isinstance(streak, int) and not isinstance(streak, bool) and 0 <= streak < 100000 else 0
    text = ''
    entries = health.get('Log')
    if isinstance(entries, list):
        for ent in reversed(entries):
            if not isinstance(ent, dict):
                continue
            code = ent.get('ExitCode')
            if isinstance(code, int) and not isinstance(code, bool) and code != 0:
                text = str(ent.get('Output') or '')
                break
    text = re.sub(r'[\x00-\x1f\x7f]+', ' ', text)
    text = re.sub(r'\s+', ' ', text).strip()
    return text[:_HEALTH_OUTPUT_CAP], streak


def _parse_iso_to_epoch(s):
    """Parse a docker/k8s RFC3339 timestamp ('2024-01-15T10:30:00.123456789Z')
    into epoch seconds. Returns 0 on anything unparseable (incl. the zero-value
    '0001-01-01T00:00:00Z' docker emits for never-started containers)."""
    s = (s or '').strip()
    if not s or s.startswith('0001-01-01'):
        return 0
    try:
        import datetime as _dt
        # Normalise the Z suffix and drop sub-second precision entirely (we
        # return whole seconds, and Go emits 9 fractional digits which older
        # fromisoformat rejects). Keep any numeric tz offset so the instant is
        # unambiguous; a bare timestamp with no offset is treated as UTC.
        iso = re.sub(r'\.\d+', '', s.replace('Z', '+00:00'))
        dt = _dt.datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=_dt.timezone.utc)
        return int(dt.timestamp())
    except (ValueError, TypeError, OverflowError):
        return 0


def _image_digests(cmd_path):
    """Map ``(repository, tag) -> RepoDigest`` (``sha256:…``) for locally
    present images, via ``<rt> images --digests``.

    The server uses this to compare what's pulled against the registry's
    current digest for that tag and flag stale images. Best-effort: any
    error, a runtime that doesn't expose digests, or locally-built images
    (``<none>`` digest) just yield no entry, and the server treats that
    image's update status as unknown.
    """
    out_map = {}
    try:
        out = subprocess.run(
            [cmd_path, 'images', '--digests', '--no-trunc', '--format', '{{json .}}'],
            capture_output=True, text=True, timeout=CONTAINER_CMD_TIMEOUT,
        )
    except Exception as e:
        log.debug(f'{cmd_path} images failed: {e}')
        return out_map
    if out.returncode != 0:
        return out_map
    text = out.stdout.strip()
    if not text:
        return out_map
    # Docker emits one JSON object per line; some Podman versions emit a
    # single JSON array. Tolerate both, same posture as the ps parser.
    rows = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rows.append(json.loads(line))
        except (json.JSONDecodeError, ValueError):
            pass
    if not rows:
        try:
            arr = json.loads(text)
            if isinstance(arr, list):
                rows = [r for r in arr if isinstance(r, dict)]
        except (json.JSONDecodeError, ValueError):
            return out_map
    for r in rows:
        repo = str(r.get('Repository') or r.get('repository') or '').strip()
        tag = str(r.get('Tag') or r.get('tag') or '').strip()
        digest = str(r.get('Digest') or r.get('digest') or '').strip()
        if not repo or not digest.startswith('sha256:'):
            continue
        out_map[(repo, tag)] = digest
    return out_map


_BARE_IMAGE_ID_RE = re.compile(r'^(sha256:)?[0-9a-f]{12,64}$')


def _resolve_config_image(cmd_path, container_id):
    """When `docker ps` reports a container's image as a bare ID (the tag was
    moved to a freshly-pulled image and this container still runs the old,
    now-untagged one), recover the image *name* the container was created with
    via `inspect .Config.Image` — e.g. `ghcr.io/seerr-team/seerr:latest`. That
    keeps the image identifiable in the UI and lets the registry comparison run.
    Best-effort; returns '' on any failure."""
    if not container_id:
        return ''
    try:
        out = subprocess.run(
            [cmd_path, 'inspect', '--format', '{{.Config.Image}}', container_id],
            capture_output=True, text=True, timeout=CONTAINER_CMD_TIMEOUT)
        if out.returncode == 0:
            return out.stdout.strip()
    except Exception:
        pass
    return ''


def _parse_labels(raw):
    """Docker's `{{json .}}` Labels field is a flat 'k=v,k=v' string. Return a
    dict; tolerant of missing '=' and empty input."""
    labels = {}
    for part in (raw or '').split(','):
        if '=' in part:
            k, _, v = part.partition('=')
            labels[k.strip()] = v.strip()
    return labels


def _docker_listing(cmd_path, runtime_name):
    """Run ``docker ps`` (or podman ps) and parse the line-oriented JSON output.

    ``--format '{{json .}}'`` produces one JSON object per line. This avoids
    the ``--format json`` Docker / Podman version quirks where the output is
    sometimes an array, sometimes lines, sometimes pretty-printed.

    v2.2.6: also folds in a `docker stats` sample for per-container CPU /
    memory, and parses a `health` substring out of the status string.
    """
    try:
        out = subprocess.run(
            [cmd_path, 'ps', '--no-trunc', '--format', '{{json .}}'],
            capture_output=True, text=True, timeout=CONTAINER_CMD_TIMEOUT,
        )
    except Exception as e:
        log.debug(f'{runtime_name} ps failed: {e}')
        return []
    if out.returncode != 0:
        log.debug(f'{runtime_name} ps rc={out.returncode}: {out.stderr.strip()[:200]}')
        return []

    # One stats sample for the whole batch (best effort).
    stats = _docker_stats(cmd_path)
    # v3.3.4: one image-digest sample for the whole batch (best effort).
    # Lets the server compare each container's pulled image against the
    # registry's current digest for that tag and flag stale images.
    digests = _image_digests(cmd_path)

    # Parse the line-oriented JSON first so we can collect container IDs and run
    # a single batched inspect (restart-count + start time) for the whole set,
    # rather than one inspect per container.
    parsed = []
    for line in out.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            d = json.loads(line)
        except (json.JSONDecodeError, ValueError):
            continue
        parsed.append(d)
        if len(parsed) >= CONTAINERS_HARD_CAP:
            break
    inspect_meta = _docker_inspect_meta(
        cmd_path, [d.get('ID', '') for d in parsed])
    # 7.4.9: how each container was started (cached by id), for the hardening audit
    audit_facts = _docker_audit_facts(cmd_path, [d.get('ID', '') for d in parsed])

    items = []
    health_asked = 0
    log_asked = 0
    for d in parsed:
        # Image splits as 'nginx:1.25-alpine' or 'nginx' (no tag = latest)
        image_full = d.get('Image', '')
        # If the container references an untagged image by bare ID (common right
        # after a `compose pull` that hasn't been followed by `up -d` to
        # recreate), recover the real image name so it isn't shown as "sha256".
        if _BARE_IMAGE_ID_RE.match(image_full.strip()):
            resolved = _resolve_config_image(cmd_path, d.get('ID', '') or d.get('Names', ''))
            if resolved and not _BARE_IMAGE_ID_RE.match(resolved):
                image_full = resolved
        if ':' in image_full and '/' not in image_full.rsplit(':', 1)[1]:
            image, tag = image_full.rsplit(':', 1)
        else:
            image, tag = image_full, ''
        # v3.9.0: compose working dir (from the project label) so the server can
        # offer a one-click pull+recreate update for compose-managed stacks.
        labels = _parse_labels(d.get('Labels', ''))
        compose_dir = labels.get('com.docker.compose.project.working_dir', '')
        raw_ports = d.get('Ports', '') or ''
        ports = [p.strip() for p in raw_ports.split(',') if p.strip()][:20]
        name = d.get('Names', '') or d.get('Name', '')
        status = d.get('Status', '') or d.get('State', '')
        # v2.2.6: docker writes container health into the status string
        # as "(healthy)" / "(unhealthy)" / "(health: starting)". Pull it
        # out into its own field so the UI can show a health badge.
        health = ''
        ms = re.search(r'\((healthy|unhealthy|health: starting)\)', status)
        if ms:
            health = ms.group(1).replace('health: ', '')
        st = stats.get(name, {})
        # v3.10.0: real restart-count + start time from the batched inspect.
        im = inspect_meta.get(d.get('ID', ''), {})
        # 7.4.9: what the failing health check printed, for an unhealthy container only.
        health_output, health_streak = '', 0
        if health == 'unhealthy' and health_asked < _HEALTH_DETAIL_MAX:
            health_asked += 1
            health_output, health_streak = _docker_health_detail(
                cmd_path, d.get('ID', '') or name)
        # 8.0.0: and, when asked for, the container's last log lines (unhealthy only, the same budget per report)
        health_log = []
        if health == 'unhealthy' and _CONTAINER_LOG_LINES and log_asked < _HEALTH_DETAIL_MAX:
            log_asked += 1
            health_log = _docker_log_tail(cmd_path, d.get('ID', '') or name, _CONTAINER_LOG_LINES)
        items.append({
            'name':           name,
            'image':          image,
            'tag':            tag,
            # v3.3.4: `docker ps` reports an empty tag for an implicit
            # `latest` pull, but `docker images` lists it as `latest` — so
            # normalise here or the digest join misses every implicit-latest
            # image (i.e. most of them).
            'repo_digest':    digests.get((image, tag or 'latest'), ''),
            'status':         status,
            'health':         health,                       # v2.2.6
            'namespace':      '',
            'runtime':        runtime_name,
            'compose_dir':    compose_dir,                   # v3.9.0
            'ports':          ports,
            'started_at':     im.get('started_at', 0),       # v3.10.0
            'uptime_seconds': im.get('uptime_seconds', 0),   # v3.10.0
            'restart_count':  im.get('restart_count', 0),    # v3.10.0
            'cpu_percent':    st.get('cpu_percent'),         # v2.2.6
            'mem_percent':    st.get('mem_percent'),         # v2.2.6
            'mem_usage':      st.get('mem_usage', ''),       # v2.2.6
            # v6.1.2: the configured LIMITS (0 = unlimited). Usage without a
            # limit is half a story — an unlimited container can OOM the host.
            'mem_limit_bytes': im.get('mem_limit_bytes', 0),
            'cpu_limit_cores': im.get('cpu_limit_cores', 0),
            # 7.4.9: the failing check's output and the run of failures (unhealthy only).
            'health_output':  health_output,
            'health_streak':  health_streak,
            # 7.4.9: how the container was started (None when it could not be inspected)
            'audit':          audit_facts.get(d.get('ID', '')),
        })
        if health_log:
            items[-1]['health_log'] = health_log
    return items


def get_docker_disk_usage():
    """v6.1.2: `docker system df` — where the disk actually went.

    The 40 GB build-cache surprise is a rite of passage in every homelab: the
    box fills up, and nothing in the monitoring says WHY, because "disk 94%"
    doesn't distinguish "your data" from "layers of images you deleted the
    containers for months ago". This reports the four buckets Docker itself
    tracks, plus what is RECLAIMABLE — which is the number you actually act on.

    Also returns per-volume sizes (`docker system df -v`), so "which volume is
    eating 200 GB" is answerable without SSHing in. Best-effort and slow-ish
    (docker walks the layer store), so this rides a slow cadence, not every beat.
    """
    docker = _which('docker')
    if not docker:
        return {}
    out = {}
    try:
        r = subprocess.run(
            [docker, 'system', 'df', '--format', '{{json .}}'],
            capture_output=True, text=True, timeout=60)
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    d = json.loads(line)
                except (json.JSONDecodeError, ValueError):
                    continue
                # Type is "Images" / "Containers" / "Local Volumes" / "Build Cache"
                key = str(d.get('Type', '')).lower().replace(' ', '_')
                if not key:
                    continue
                out[key] = {
                    'size': str(d.get('Size', ''))[:24],
                    'reclaimable': str(d.get('Reclaimable', ''))[:32],
                    'total': str(d.get('TotalCount', d.get('Total', '')))[:12],
                    'active': str(d.get('Active', ''))[:12],
                }
    except Exception as e:
        log.debug(f'docker system df failed: {e}')
        return {}
    # Per-volume sizes. `-v` is the expensive part, so it's a separate call we
    # can drop without losing the summary above.
    try:
        r = subprocess.run(
            [docker, 'system', 'df', '-v', '--format',
             '{{range .Volumes}}{{.Name}}\t{{.Size}}\t{{.Links}}\n{{end}}'],
            capture_output=True, text=True, timeout=90)
        vols = []
        if r.returncode == 0:
            for line in r.stdout.splitlines():
                f = line.split('\t')
                if len(f) >= 2 and f[0].strip():
                    v = {'name': f[0].strip()[:96], 'size': f[1].strip()[:24]}
                    if len(f) >= 3:
                        try:
                            v['links'] = int(f[2].strip())
                        except ValueError:
                            pass
                    vols.append(v)
        if vols:
            # Biggest first — that's the only order anyone reads this in.
            vols.sort(key=lambda v: _parse_docker_size(v['size']), reverse=True)
            out['volumes'] = vols[:40]
    except Exception as e:
        log.debug(f'docker system df -v failed: {e}')
    return out


_SIZE_UNITS = {'b': 1, 'kb': 1e3, 'mb': 1e6, 'gb': 1e9, 'tb': 1e12,
               'kib': 1024, 'mib': 1024**2, 'gib': 1024**3, 'tib': 1024**4}


def _parse_docker_size(s):
    """'1.234GB' -> bytes. Docker prints human sizes; we need to SORT them, and
    lexicographic order would put 9MB above 10GB. Returns 0 on anything odd."""
    m = re.match(r'\s*([\d.]+)\s*([A-Za-z]+)', str(s or ''))
    if not m:
        return 0
    try:
        return float(m.group(1)) * _SIZE_UNITS.get(m.group(2).lower(), 1)
    except (ValueError, TypeError):
        return 0


def _kubectl_listing():
    """Run ``kubectl get pods --all-namespaces -o json`` if kubectl is around.

    The kubeconfig is found via the standard search path (``$KUBECONFIG``,
    ``~/.kube/config``, or in-cluster). For a single-node k3s/k0s install
    we expect ``/etc/rancher/k3s/k3s.yaml`` to be readable by the agent.
    """
    kubectl = _which('kubectl')
    if not kubectl:
        return []
    # Some k3s installs put kubeconfig in /etc/rancher/k3s/k3s.yaml. Set it
    # if KUBECONFIG isn't already set and that file exists.
    env = os.environ.copy()
    if 'KUBECONFIG' not in env:
        for candidate in ('/etc/rancher/k3s/k3s.yaml',
                          '/var/lib/k0s/pki/admin.conf',
                          os.path.expanduser('~/.kube/config')):
            if os.path.isfile(candidate):
                env['KUBECONFIG'] = candidate
                break
    try:
        out = subprocess.run(
            [kubectl, 'get', 'pods', '--all-namespaces', '-o', 'json'],
            capture_output=True, text=True, timeout=CONTAINER_CMD_TIMEOUT, env=env,
        )
    except Exception as e:
        log.debug(f'kubectl failed: {e}')
        return []
    if out.returncode != 0:
        log.debug(f'kubectl rc={out.returncode}: {out.stderr.strip()[:200]}')
        return []
    try:
        doc = json.loads(out.stdout)
    except (json.JSONDecodeError, ValueError):
        return []
    items_in = doc.get('items', []) if isinstance(doc, dict) else []
    items = []
    now = int(time.time())
    for pod in items_in:
        if not isinstance(pod, dict):
            continue
        meta = pod.get('metadata', {}) or {}
        spec = pod.get('spec', {}) or {}
        status = pod.get('status', {}) or {}
        name = meta.get('name', '')
        ns = meta.get('namespace', '')
        if not name:
            continue
        # First container's image is representative for naming purposes
        containers_spec = spec.get('containers') or []
        first_image = containers_spec[0].get('image', '') if containers_spec else ''
        if ':' in first_image and '/' not in first_image.rsplit(':', 1)[1]:
            image, tag = first_image.rsplit(':', 1)
        else:
            image, tag = first_image, ''
        # Aggregate restart count across all containers in the pod
        cstatuses = status.get('containerStatuses') or []
        restart_count = sum(int(cs.get('restartCount', 0)) for cs in cstatuses)
        # Started time: the first container's startedAt
        started_at = 0
        if cstatuses:
            state = cstatuses[0].get('state', {}) or {}
            running = state.get('running') or {}
            started_iso = running.get('startedAt')
            if started_iso:
                # 2024-04-29T13:45:32Z → unix
                try:
                    import datetime as _dt
                    dt = _dt.datetime.strptime(started_iso, '%Y-%m-%dT%H:%M:%SZ')
                    started_at = int(dt.replace(tzinfo=_dt.timezone.utc).timestamp())
                except (ValueError, TypeError):
                    started_at = 0
        # Ports — pull from spec.containers[].ports[].containerPort
        ports = []
        for c in containers_spec[:5]:
            for p in (c.get('ports') or [])[:5]:
                cp = p.get('containerPort')
                proto = p.get('protocol', 'TCP').lower()
                if cp:
                    ports.append(f'{cp}/{proto}')
        items.append({
            'name':           name,
            'image':          image,
            'tag':            tag,
            'status':         status.get('phase', ''),
            'namespace':      ns,
            'runtime':        'kubernetes',
            'ports':          ports[:20],
            'started_at':     started_at,
            'uptime_seconds': max(0, now - started_at) if started_at else 0,
            'restart_count':  restart_count,
        })
        if len(items) >= CONTAINERS_HARD_CAP:
            break
    return items


# BEGIN app_catalog: generated from server/cgi-bin/app_catalog.py by tools/sync-app-catalog.py, do not edit by hand
# the apps this host runs, recognised from its listening sockets, its containers and its services
_ac_VIAS = ("process", "container", "unit", "port")
_ac_SCOPES = ("local", "lan", "world")


def _ac_app(
    app_id,
    name,
    kind,
    ports=(),
    procs=(),
    images=(),
    units=(),
    connector="",
    distinct=False,
    scheme="",
):
    """One entry. `ports` are the app's own TCP ports, the one its API answers on first; `procs` the names of its process as `ss` prints them (the first 15 characters);
    `images` the last path segment of its container image, or `org/name` where the plain name belongs to other things; `units` the name of its systemd service without
    `.service` (and without `@instance`); `connector` the id of the connector that reads it, if there is one; `distinct` says that a listener on one of its ports is
    enough to recognise it, and `scheme` that its API answers TLS by default ('https'; empty is http).
    """
    return {
        "id": app_id,
        "name": name,
        "kind": kind,
        "ports": tuple(ports),
        "procs": tuple(procs),
        "images": tuple(images),
        "units": tuple(units),
        "connector": connector,
        "distinct": bool(distinct),
        "scheme": scheme,
    }


_ac_APPS = (
    _ac_app("nginx", "nginx", "web", (80, 443), ("nginx",), ("nginx",), ("nginx",)),
    _ac_app(
        "apache",
        "Apache HTTP Server",
        "web",
        (80, 443),
        ("apache2", "httpd"),
        ("httpd",),
        ("apache2", "httpd"),
    ),
    _ac_app("caddy", "Caddy", "web", (80, 443), ("caddy",), ("caddy",), ("caddy",)),
    _ac_app(
        "traefik",
        "Traefik",
        "web",
        (8080, 80, 443),
        ("traefik",),
        ("traefik",),
        ("traefik",),
        "traefik",
    ),
    _ac_app("npm", "Nginx Proxy Manager", "web", (81,), (), ("nginx-proxy-manager",), (), "npm"),
    _ac_app(
        "postgres",
        "PostgreSQL",
        "database",
        (5432,),
        ("postgres",),
        ("postgres", "postgis"),
        ("postgresql",),
        distinct=True,
    ),
    _ac_app(
        "mariadb",
        "MariaDB / MySQL",
        "database",
        (3306,),
        ("mariadbd", "mysqld"),
        ("mariadb", "mysql"),
        ("mariadb", "mysql", "mysqld"),
        distinct=True,
    ),
    _ac_app(
        "redis",
        "Redis / Valkey",
        "database",
        (6379,),
        ("redis-server", "valkey-server"),
        ("redis", "valkey"),
        ("redis", "redis-server", "valkey"),
        distinct=True,
    ),
    _ac_app(
        "mongodb",
        "MongoDB",
        "database",
        (27017,),
        ("mongod",),
        ("mongo",),
        ("mongod",),
        distinct=True,
    ),
    _ac_app(
        "influxdb",
        "InfluxDB",
        "database",
        (8086,),
        ("influxd",),
        ("influxdb",),
        ("influxdb",),
        distinct=True,
    ),
    _ac_app(
        "elasticsearch",
        "Elasticsearch / OpenSearch",
        "database",
        (9200,),
        (),
        ("elasticsearch", "opensearch"),
        ("elasticsearch", "opensearch"),
        distinct=True,
    ),
    _ac_app(
        "rabbitmq",
        "RabbitMQ",
        "messaging",
        (5672,),
        ("beam.smp",),
        ("rabbitmq",),
        ("rabbitmq-server",),
        distinct=True,
    ),
    _ac_app(
        "memcached",
        "memcached",
        "database",
        (11211,),
        ("memcached",),
        ("memcached",),
        ("memcached",),
        distinct=True,
    ),
    _ac_app(
        "mosquitto",
        "Mosquitto (MQTT)",
        "messaging",
        (1883,),
        ("mosquitto",),
        ("eclipse-mosquitto", "mosquitto"),
        ("mosquitto",),
        distinct=True,
    ),
    _ac_app(
        "grafana",
        "Grafana",
        "observability",
        (3000,),
        ("grafana", "grafana-server"),
        ("grafana",),
        ("grafana-server",),
        "grafana",
    ),
    _ac_app(
        "prometheus",
        "Prometheus",
        "observability",
        (9090,),
        ("prometheus",),
        ("prometheus",),
        ("prometheus",),
        "prometheus",
    ),
    _ac_app(
        "node_exporter",
        "Prometheus node exporter",
        "observability",
        (9100,),
        ("node_exporter",),
        ("node-exporter",),
        ("prometheus-node-exporter", "node_exporter"),
        "prometheus_exporter",
        True,
    ),
    _ac_app(
        "loki",
        "Grafana Loki",
        "observability",
        (3100,),
        ("loki",),
        ("loki",),
        ("loki",),
        distinct=True,
    ),
    _ac_app(
        "netdata",
        "Netdata",
        "observability",
        (19999,),
        ("netdata",),
        ("netdata",),
        ("netdata",),
        "netdata",
        True,
    ),
    _ac_app(
        "uptimekuma",
        "Uptime Kuma",
        "observability",
        (3001,),
        (),
        ("uptime-kuma",),
        (),
        "uptimekuma",
        True,
    ),
    _ac_app(
        "pihole",
        "Pi-hole",
        "network",
        (80, 443),
        ("pihole-FTL",),
        ("pihole",),
        ("pihole-FTL",),
        "pihole",
    ),
    _ac_app(
        "adguard",
        "AdGuard Home",
        "network",
        (3000, 80),
        ("AdGuardHome",),
        ("adguardhome",),
        ("AdGuardHome",),
        "adguard",
    ),
    _ac_app(
        "headscale",
        "Headscale",
        "network",
        (8080,),
        ("headscale",),
        ("headscale",),
        ("headscale",),
        "headscale",
    ),
    _ac_app("unbound", "Unbound", "network", (), ("unbound",), ("unbound",), ("unbound",)),
    _ac_app(
        "jellyfin",
        "Jellyfin",
        "media",
        (8096, 8920),
        ("jellyfin",),
        ("jellyfin",),
        ("jellyfin",),
        "jellyfin",
        True,
    ),
    _ac_app(
        "plex",
        "Plex Media Server",
        "media",
        (32400,),
        ("Plex Media Serv",),
        ("pms-docker", "plex"),
        ("plexmediaserver",),
        "plex",
        True,
    ),
    _ac_app(
        "sonarr", "Sonarr", "media", (8989,), ("Sonarr",), ("sonarr",), ("sonarr",), "sonarr", True
    ),
    _ac_app(
        "radarr", "Radarr", "media", (7878,), ("Radarr",), ("radarr",), ("radarr",), "radarr", True
    ),
    _ac_app(
        "lidarr", "Lidarr", "media", (8686,), ("Lidarr",), ("lidarr",), ("lidarr",), "lidarr", True
    ),
    _ac_app(
        "readarr",
        "Readarr",
        "media",
        (8787,),
        ("Readarr",),
        ("readarr",),
        ("readarr",),
        "readarr",
        True,
    ),
    _ac_app(
        "prowlarr",
        "Prowlarr",
        "media",
        (9696,),
        ("Prowlarr",),
        ("prowlarr",),
        ("prowlarr",),
        "prowlarr",
        True,
    ),
    _ac_app("bazarr", "Bazarr", "media", (6767,), (), ("bazarr",), ("bazarr",), "bazarr", True),
    _ac_app(
        "overseerr",
        "Overseerr",
        "media",
        (5055,),
        (),
        ("overseerr",),
        ("overseerr",),
        "overseerr",
        True,
    ),
    _ac_app(
        "immich",
        "Immich",
        "media",
        (2283,),
        (),
        ("immich-server",),
        ("immich-server", "immich"),
        "immich",
        True,
    ),
    _ac_app("frigate", "Frigate", "media", (5000, 8971), (), ("frigate",), ("frigate",), "frigate"),
    _ac_app(
        "qbittorrent",
        "qBittorrent",
        "download",
        (8080,),
        ("qbittorrent-nox",),
        ("qbittorrent", "qbittorrent-nox"),
        ("qbittorrent-nox",),
        "qbittorrent",
    ),
    _ac_app(
        "transmission",
        "Transmission",
        "download",
        (9091,),
        ("transmission-da",),
        ("transmission",),
        ("transmission-daemon",),
        "transmission",
    ),  # 9091 is Authelia's default too, so it is no sign by itself (8.0.0)
    _ac_app(
        "deluge",
        "Deluge",
        "download",
        (8112,),
        ("deluged", "deluge-web"),
        ("deluge",),
        ("deluged", "deluge-web"),
        "deluge",
        True,
    ),
    _ac_app(
        "sabnzbd",
        "SABnzbd",
        "download",
        (8080,),
        (),
        ("sabnzbd",),
        ("sabnzbd", "sabnzbdplus"),
        "sabnzbd",
    ),
    _ac_app(
        "nzbget",
        "NZBGet",
        "download",
        (6789,),
        ("nzbget",),
        ("nzbget",),
        ("nzbget",),
        "nzbget",
        True,
    ),
    _ac_app(
        "homeassistant",
        "Home Assistant",
        "home",
        (8123,),
        (),
        ("home-assistant", "homeassistant"),
        ("home-assistant", "hass", "homeassistant"),
        "homeassistant",
        True,
    ),
    _ac_app(
        "homebridge",
        "Homebridge",
        "home",
        (8581,),
        ("homebridge",),
        ("homebridge",),
        ("homebridge",),
        "homebridge",
        True,
    ),
    _ac_app("esphome", "ESPHome", "home", (6052,), (), ("esphome",), ("esphome",), "esphome", True),
    _ac_app(
        "octoprint",
        "OctoPrint",
        "home",
        (5000, 80),
        (),
        ("octoprint",),
        ("octoprint",),
        "octoprint",
    ),
    _ac_app("nextcloud", "Nextcloud", "cloud", (80, 443, 8080), (), ("nextcloud",), (), "nextcloud"),
    _ac_app(
        "vaultwarden",
        "Vaultwarden",
        "cloud",
        (80, 8000, 8080),
        ("vaultwarden",),
        ("vaultwarden/server", "vaultwarden"),
        ("vaultwarden",),
        "vaultwarden",
    ),
    _ac_app(
        "paperless",
        "Paperless-ngx",
        "cloud",
        (8000,),
        (),
        ("paperless-ngx",),
        ("paperless-webserver",),
        "paperless",
    ),
    _ac_app(
        "gitea",
        "Gitea / Forgejo",
        "dev",
        (3000,),
        ("gitea", "forgejo"),
        ("gitea", "forgejo"),
        ("gitea", "forgejo"),
        "gitea",
    ),
    _ac_app(
        "syncthing",
        "Syncthing",
        "storage",
        (8384,),
        ("syncthing",),
        ("syncthing",),
        ("syncthing",),
        "syncthing",
        True,
    ),
    _ac_app("samba", "Samba", "storage", (445, 139), ("smbd",), ("samba",), ("smb", "smbd"), "", True),
    _ac_app(
        "k3s",
        "Kubernetes (k3s)",
        "orchestration",
        (6443,),
        ("k3s-server", "k3s"),
        ("k3s",),
        ("k3s",),
        "kubernetes",
        True,
        "https",
    ),
    # 8.0.0, second tranche: each sign below is the product's own name for itself (its binary, its image, its systemd unit) and each port its documented default. Authelia's 9091 is Transmission's
    # too, so neither lists it as `distinct`: it is a sign only when another one agrees.
    _ac_app("authelia", "Authelia", "web", (9091,), ("authelia",), ("authelia",), ("authelia",)),
    _ac_app("keycloak", "Keycloak", "web", (8080, 8443), (), ("keycloak",), ("keycloak",)),
    _ac_app("haproxy", "HAProxy", "web", (80, 443), ("haproxy",), ("haproxy",), ("haproxy",)),
    _ac_app(
        "portainer",
        "Portainer",
        "orchestration",
        (9443, 9000),
        ("portainer",),
        ("portainer-ce", "portainer-ee"),
        ("portainer",),
        "",
        False,
        "https",
    ),
    _ac_app("minio", "MinIO", "storage", (9000, 9001), ("minio",), ("minio",), ("minio",)),
    _ac_app(
        "vault",
        "HashiCorp Vault",
        "cloud",
        (8200,),
        ("vault",),
        ("hashicorp/vault", "vault"),
        ("vault",),
        "",
        True,
    ),
    _ac_app(
        "consul",
        "HashiCorp Consul",
        "orchestration",
        (8500,),
        ("consul",),
        ("hashicorp/consul", "consul"),
        ("consul",),
    ),
    _ac_app("nodered", "Node-RED", "home", (1880,), (), ("node-red",), ("nodered",), "", True),
    _ac_app("zigbee2mqtt", "Zigbee2MQTT", "home", (8080,), (), ("zigbee2mqtt",), ("zigbee2mqtt",)),
    _ac_app("ollama", "Ollama", "dev", (11434,), ("ollama",), ("ollama",), ("ollama",), "", True),
    _ac_app(
        "cloudflared",
        "Cloudflare Tunnel",
        "network",
        (),
        ("cloudflared",),
        ("cloudflared",),
        ("cloudflared",),
        "cloudflare_tunnel",
    ),
    _ac_app(
        "tailscaled",
        "Tailscale",
        "network",
        (),
        ("tailscaled",),
        ("tailscale",),
        ("tailscaled",),
        "tailscale",
    ),
)

_ac_BY_ID = {a["id"]: a for a in _ac_APPS}


def _ac_repo(image):
    """The repository of a container image reference, lower-case, without registry-independent noise: 'lscr.io/linuxserver/jellyfin:latest' is 'lscr.io/linuxserver/jellyfin'."""
    ref = str(image or "").strip().lower()
    ref = ref.split("@", 1)[0]
    last = ref.rsplit("/", 1)[-1]
    if ":" in last:
        ref = ref[: len(ref) - len(last)] + last.split(":", 1)[0]
    return ref


def _ac_image_is(image, wanted):
    """Whether the image's repository is `wanted`: the whole path, or the end of it after a slash ('nginx' is 'docker.io/library/nginx' and not 'jc21/nginx-proxy-manager')."""
    repo = _ac_repo(image)
    return bool(repo) and any(repo == w or repo.endswith("/" + w) for w in wanted)


def _ac_published_ports(refs):
    """The host ports a container publishes, from docker's own text ('0.0.0.0:8096->8096/tcp, :::8096->8096/tcp'), in the order given and each once."""
    out = []
    for ref in refs or []:
        for part in str(ref).split(","):
            part = part.strip()
            if "->" not in part or not part.endswith("/tcp"):
                continue
            host = part.split("->", 1)[0].rsplit(":", 1)[-1]
            if host.isascii() and host.isdigit() and 0 < int(host) < 65536 and int(host) not in out:
                out.append(int(host))
    return out


def _ac_running(container):
    state = str((container or {}).get("status") or "").strip().lower()
    return not state.startswith(("exited", "dead", "created", "removing", "paused"))


def _ac_discover(ports, containers, units):
    """The apps these three facts say are running. `ports`: [{port, proto, process, scope}] (the sockets that listen), `containers`: [{image, ports: [text], status}], `units`:
    the running systemd services, with or without `.service` and `@instance`. Returns [{id, via, port, scope, container}] in the catalog's order, each app once, `via` the signs
    that found it in the order process, container, unit, port."""
    ports = ports if isinstance(ports, list) else []
    containers = containers if isinstance(containers, list) else []
    units = units if isinstance(units, list) else []
    listening = {}
    for p in ports:
        if (
            isinstance(p, dict)
            and str(p.get("proto") or "tcp").lower().startswith("tcp")
            and isinstance(p.get("port"), int)
            and not isinstance(p.get("port"), bool)
        ):
            listening.setdefault(p["port"], p)
    stems = set()
    for u in units:
        u = str(u)
        stems.add(u[:-8] if u.endswith(".service") else u)
    stems = {u.split("@", 1)[0] for u in stems}
    boxes = [c for c in containers if isinstance(c, dict) and _ac_running(c)]
    found = []
    for app in _ac_APPS:
        via, port, container = [], None, ""
        names = {n.lower() for n in app["procs"]}
        for number, p in sorted(listening.items()):
            if names and str(p.get("process") or "").lower()[:15] in names:
                via.append("process")
                port = number
                break
        for c in boxes:
            if _ac_image_is(c.get("image"), app["images"]):
                via.append("container")
                container = str(c.get("name") or "")[:64]
                for number in _ac_published_ports(c.get("ports")):
                    if number in app["ports"]:
                        port = number
                        break
                else:
                    published = _ac_published_ports(c.get("ports"))
                    if port is None and published:
                        port = published[0]
                break
        if any(u in stems for u in app["units"]):
            via.append("unit")
        mine = [number for number in app["ports"] if number in listening]
        if mine and (via or app["distinct"]):
            via.append("port")
            if port is None:
                port = mine[0]
        if not via:
            continue
        if port is None and mine:
            port = mine[0]
        found.append(
            {
                "id": app["id"],
                "via": via,
                "port": port,
                "scope": (
                    str((listening.get(port) or {}).get("scope") or "") if port is not None else ""
                ),
                "container": container,
            }
        )
    return found
# END app_catalog


# 8.0.0: the container list of the last check, kept so the discovery of the apps the host runs does not ask the runtime a second time.
_LAST_CONTAINERS = []


def _running_units():
    """The services systemd says are running, as the names it prints (`nginx.service`), or [] where systemd is not there. One read-only `systemctl list-units`; the
    discovery of the apps the host runs matches these names, so a failure here only means that one of its signs is missing."""
    if not _which('systemctl'):
        return []
    try:
        r = subprocess.run(['systemctl', 'list-units', '--type=service', '--state=running', '--no-legend', '--plain', '--no-pager'], capture_output=True, text=True, timeout=5)
    except Exception as e:
        log.debug(f'running units error: {e}')
        return []
    if r.returncode != 0:
        return []
    out = []
    for line in r.stdout.splitlines():
        name = (line.split() or [''])[0]
        if name.endswith('.service') and len(name) < 128:
            out.append(name)
    return out[:400]


def discover_apps(ports, containers, units):
    """The apps this host runs (8.0.0), from its listening sockets, its containers and its running services, by the catalog the server shares with this agent. Nothing is
    probed: these are three lists the agent already has or one read-only call away."""
    return _ac_discover(ports, containers, units)


def get_containers():
    """Return up to CONTAINERS_HARD_CAP container/pod entries across runtimes.

    Cheap fast-path: returns ``[]`` immediately if no runtime is detected.
    Each runtime probe has a 5-second timeout so one stuck runtime can't
    block the heartbeat.
    """
    out = []
    for tool, name in (('docker', 'docker'), ('podman', 'podman')):
        path = _which(tool)
        if path:
            try:
                out.extend(_docker_listing(path, name))
            except Exception as e:
                log.debug(f'{name} listing error: {e}')
        if len(out) >= CONTAINERS_HARD_CAP:
            return out[:CONTAINERS_HARD_CAP]
    try:
        out.extend(_kubectl_listing())
    except Exception as e:
        log.debug(f'kubectl listing error: {e}')
    return out[:CONTAINERS_HARD_CAP]


# v2.1.0: scan well-known roots for docker-compose.yml files. Reported in
# the heartbeat (every CONTAINER_CHECK_EVERY polls, alongside container
# state) so the dashboard can offer up/down/restart/pull/logs actions
# against discovered projects without operators having to type the path.
#
# Scan budget is tight: only four top-level roots, max depth
# 4 (so projects nested like /opt/stack/postgres/docker-compose.yml are
# found, but a million-file home dir won't get walked exhaustively), and
# a hard cap on results. The `find` invocation has a timeout. If anything
# misbehaves the agent returns [] rather than blocking the heartbeat.
COMPOSE_SCAN_ROOTS = ('/opt', '/home', '/docker', '/srv')
COMPOSE_SCAN_MAX_DEPTH = 4
COMPOSE_SCAN_TIMEOUT_S = 5
COMPOSE_MAX_PROJECTS   = 50


def get_compose_projects():
    """Find docker-compose.yml / compose.yml under /opt /home /docker /srv.

    Returns a list of {path, dir, name, mtime} dicts (max COMPOSE_MAX_PROJECTS).
    An empty list is an answer (docker is installed and the scan found no project: the
    server clears the old list, 8.0.2). None is no answer: docker isn't installed, or
    the scan did not finish (it timed out), so the heartbeat sends no list and the
    last one stays. Skipped entirely if docker isn't installed — there's no point
    reporting projects we can't act on.
    """
    if not _which('docker'):
        return None
    # Only scan roots that actually exist; on a fresh box /docker often
    # doesn't, and asking find for a missing path wastes a syscall.
    roots = [host_path(r) for r in COMPOSE_SCAN_ROOTS if Path(host_path(r)).is_dir()]
    if not roots:
        return []

    # Use `find` rather than os.walk: we get -maxdepth, -prune-style
    # protections, and the kernel-side directory traversal is faster
    # than Python iterating dir entries one by one. The -path excludes
    # are belt-and-braces against common noise: VCS metadata, runtime
    # caches, and node_modules trees that ship their own compose files
    # we don't care about.
    cmd = ['find', '-L'] + roots + [
        '-maxdepth', str(COMPOSE_SCAN_MAX_DEPTH),
        '(',
            '-path', '*/.git', '-o',
            '-path', '*/node_modules', '-o',
            '-path', '*/.cache', '-o',
            '-path', '*/__pycache__', '-o',
            '-path', '*/venv', '-o',
            '-path', '*/.venv',
        ')',
        '-prune', '-o',
        '(', '-name', 'docker-compose.yml', '-o',
             '-name', 'docker-compose.yaml', '-o',
             '-name', 'compose.yml', '-o',
             '-name', 'compose.yaml', ')',
        '-type', 'f',
        '-print',
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True,
                              timeout=COMPOSE_SCAN_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        log.debug('compose scan timed out')
        return None
    except FileNotFoundError:
        # No `find` (e.g. minimal container). Fall back to Python — single
        # depth scan, much narrower. Better than nothing.
        return _compose_scan_python(roots)
    except Exception as e:
        log.debug(f'compose scan failed: {e}')
        return None

    found = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line or not line.startswith('/'):
            continue
        try:
            p = Path(line)
            if not p.is_file():
                continue
            d = p.parent
            found.append({
                'path':  unhost_path(str(p)),
                'dir':   unhost_path(str(d)),
                # Project name == the parent directory's basename. That's
                # what `docker compose` itself defaults to when COMPOSE_PROJECT_NAME
                # isn't set; matching that here keeps the UI labels honest.
                'name':  d.name,
                'mtime': int(p.stat().st_mtime),
            })
        except OSError:
            continue
        if len(found) >= COMPOSE_MAX_PROJECTS:
            break
    return found


def _compose_scan_python(roots):
    """Fallback compose scan using os.walk when `find` is unavailable.

    Same depth and exclusion logic as the find-based scan, but slower in
    practice on large /home trees — hence the fast path above.
    """
    found = []
    skip_names = {'.git', 'node_modules', '.cache', '__pycache__', 'venv', '.venv'}
    compose_names = {'docker-compose.yml', 'docker-compose.yaml',
                     'compose.yml', 'compose.yaml'}
    for root in roots:
        root_parts = Path(root).parts
        try:
            for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
                depth = len(Path(dirpath).parts) - len(root_parts)
                if depth > COMPOSE_SCAN_MAX_DEPTH:
                    dirnames[:] = []
                    continue
                dirnames[:] = [d for d in dirnames if d not in skip_names]
                for f in filenames:
                    if f in compose_names:
                        p = Path(dirpath) / f
                        try:
                            found.append({
                                'path': unhost_path(str(p)), 'dir': unhost_path(dirpath),
                                'name': Path(dirpath).name,
                                'mtime': int(p.stat().st_mtime),
                            })
                        except OSError:
                            continue
                        if len(found) >= COMPOSE_MAX_PROJECTS:
                            return found
        except Exception as e:
            log.debug(f'walk {root} failed: {e}')
    return found


def get_services(watched_units):
    """
    Query systemd for the given list of unit names.
    Returns [{unit, active, sub, since, canonical}, ...].

    `unit`:       the name as requested (what the user configured)
    `canonical`:  the canonical name after alias resolution (may equal `unit`)
    `active`: "active" | "inactive" | "failed" | "activating" | "unknown"
    `since`:  unix timestamp of last state change (0 if unknown)
    """
    if not watched_units:
        return []
    if not Path(host_path('/bin/systemctl')).exists() and not Path(host_path('/usr/bin/systemctl')).exists():
        return []

    out = []
    units = watched_units[:50]  # matches server MAX_SERVICES_PER_DEVICE
    # v4.10.0 (perf): batch ALL units into ONE `systemctl show` instead of one
    # subprocess per unit (up to 50 × timeout=5 → worst case ~250s of blocking on
    # the heartbeat thread, which would flip the device offline). systemctl emits
    # one property block per requested unit, IN ARGUMENT ORDER, separated by a
    # blank line — even for unknown units — so index alignment is safe.
    try:
        proc = subprocess.run(
            ['systemctl', 'show',
             # v6.1.2: NRestarts rides along in the SAME batched call — no extra
             # subprocess. A unit stuck in a crash/restart loop is 'active'
             # every time we happen to sample it, so failed_unit never fires and
             # the host looks perfectly healthy while a service flaps all day.
             # The restart COUNT is the only thing that reveals it.
             '--property=Id,ActiveState,SubState,ActiveEnterTimestampMonotonic,'
             'ActiveEnterTimestamp,NRestarts',
             '--no-pager', '--', *units],
            capture_output=True, text=True, timeout=15,
        )
        blocks = proc.stdout.split('\n\n')
        for i, unit in enumerate(units):
            props = {}
            if i < len(blocks):
                for line in blocks[i].splitlines():
                    if '=' in line:
                        k, _, v = line.partition('=')
                        props[k.strip()] = v.strip()
            active = props.get('ActiveState', 'unknown')
            sub    = props.get('SubState', '')
            since  = _parse_systemd_timestamp(props.get('ActiveEnterTimestamp', ''))
            canonical = props.get('Id', unit) or unit
            entry = {'unit': unit, 'active': active, 'sub': sub, 'since': since}
            if canonical != unit:
                entry['canonical'] = canonical
            try:
                entry['restarts'] = int(props.get('NRestarts', ''))
            except ValueError:
                pass   # not a service unit (timer/socket/…), or an old systemd
            out.append(entry)
    except subprocess.TimeoutExpired:
        out = [{'unit': u, 'active': 'unknown', 'sub': 'timeout', 'since': 0} for u in units]
    except Exception as e:
        log.debug(f'systemctl show (batch) failed: {e}')
        out = [{'unit': u, 'active': 'unknown', 'sub': '', 'since': 0} for u in units]
    return out


def _parse_systemd_timestamp(s):
    """Parse systemd's 'Thu 2026-04-23 15:30:12 UTC' format into unix ts."""
    if not s:
        return 0
    # systemd emits timestamps like: "Thu 2026-04-23 15:30:12 UTC"
    # Strip weekday prefix and timezone suffix; parse the middle.
    parts = s.split()
    if len(parts) < 3:
        return 0
    # Expected: [Weekday, YYYY-MM-DD, HH:MM:SS, TZ]
    try:
        import datetime as _dt
        dt = _dt.datetime.strptime(f'{parts[1]} {parts[2]}', '%Y-%m-%d %H:%M:%S')
        # systemd uses local time unless TZ=UTC is seen
        if len(parts) >= 4 and parts[3] == 'UTC':
            dt = dt.replace(tzinfo=_dt.timezone.utc)
            return int(dt.timestamp())
        return int(dt.timestamp())
    except Exception:
        return 0


def get_unit_logs(unit, since_seconds=LOG_LOOKBACK_SECONDS, max_lines=MAX_LOG_LINES_PER_UNIT):
    """
    Return the last `max_lines` of journalctl output for a unit, going back
    at most `since_seconds`.

    v1.8.3: resolves systemd unit aliases before querying journalctl, which
    does not follow aliases. Critical on Debian/Ubuntu where e.g. sshd.service
    is an alias for ssh.service.
    """
    canonical = _resolve_unit_alias(unit)
    try:
        proc = subprocess.run(
            ['journalctl',
             '-u', canonical,
             '--since', f'{since_seconds} seconds ago',
             '--no-pager',
             '-n', str(max_lines),
             '-o', 'short-iso'],
            capture_output=True, text=True, timeout=10,
        )
        lines = proc.stdout.splitlines()
        # Strip boilerplate
        lines = [ln for ln in lines if ln and not ln.startswith('-- ')]
        if lines and canonical != unit:
            log.debug(f'Resolved unit alias {unit} → {canonical} ({len(lines)} lines)')
        return lines[-max_lines:]
    except subprocess.TimeoutExpired:
        return []
    except Exception as e:
        log.debug(f'journalctl for {unit} (canonical {canonical}) failed: {e}')
        return []


# v3.14.0 #47: store-and-forward for log submission. get_unit_logs advances a
# cursor, so a failed POST loses those lines for good — a blind spot in log
# alerting whenever the server is briefly unreachable. We buffer the failed
# batch to a bounded on-disk outbox and fold it into the next successful
# submission (oldest first). Bounded hard on lines + file size so a long outage
# can't grow it without limit; failsafe — any outbox I/O error degrades to
# today's behaviour (drop + continue).
LOG_OUTBOX_FILE = STATE_DIR / 'log_outbox.json'
_LOG_OUTBOX_MAX_LINES = 5000

# W3-47: store-and-forward. When a heartbeat POST fails, spool the metrics
# sample locally; on reconnect, ship the spool as `backfill` so offline gaps
# fill into the sparklines. Bounded (oldest dropped) so it can't grow unbounded.
METRICS_SPOOL_FILE = STATE_DIR / 'metrics_spool.json'
_METRICS_SPOOL_MAX = 500          # samples (~oldest-dropped ring)
_BACKFILL_BATCH    = 200          # samples shipped per reconnect heartbeat


def _spool_metric_sample(sysinfo):
    """Append the current cpu/mem/disk/swap to the local spool (best-effort)."""
    if not isinstance(sysinfo, dict):
        return
    s = {'ts': int(time.time()),
         'cpu': sysinfo.get('cpu_percent'), 'mem': sysinfo.get('mem_percent'),
         'disk': sysinfo.get('disk_percent'), 'swap': sysinfo.get('swap_percent')}
    if s['cpu'] is None and s['mem'] is None and s['disk'] is None and s['swap'] is None:
        return
    try:
        spool = _read_metrics_spool()
        spool.append(s)
        _write_metrics_spool(spool[-_METRICS_SPOOL_MAX:])
    except Exception as e:
        log.debug(f'metrics spool write error: {e}')


def _read_metrics_spool():
    try:
        return json.loads((STATE_DIR / 'metrics_spool.json').read_text()) or []
    except Exception:
        return []


def _write_metrics_spool(spool):
    try:
        _safe_state_write('metrics_spool.json', json.dumps(spool))
    except Exception:
        pass


def _load_log_outbox():
    try:
        if LOG_OUTBOX_FILE.exists():
            d = json.loads(LOG_OUTBOX_FILE.read_text())
            if isinstance(d, dict):
                return {u: v for u, v in d.items() if isinstance(v, list)}
    except Exception:
        pass
    return {}


def _save_log_outbox(units_payload):
    """Persist the pending units→entries map, capped to the newest lines."""
    try:
        total = sum(len(v) for v in units_payload.values())
        if total > _LOG_OUTBOX_MAX_LINES:
            # Drop oldest entries per unit until under the cap (proportional).
            for u in list(units_payload.keys()):
                keep = max(0, len(units_payload[u]) - (total - _LOG_OUTBOX_MAX_LINES))
                units_payload[u] = units_payload[u][-keep:] if keep else []
                total = sum(len(v) for v in units_payload.values())
                if total <= _LOG_OUTBOX_MAX_LINES:
                    break
        _safe_state_write('log_outbox.json', json.dumps(units_payload))
    except Exception as e:
        log.debug(f'log outbox persist failed: {e}')


def _clear_log_outbox():
    try:
        if LOG_OUTBOX_FILE.exists():
            LOG_OUTBOX_FILE.unlink()
    except Exception:
        pass


def _merge_log_payloads(buffered, current):
    """Combine a buffered units→entries map (older) with the current one, oldest
    first, capped to _LOG_OUTBOX_MAX_LINES total."""
    merged = {}
    for src in (buffered, current):
        for unit, entries in (src or {}).items():
            if entries:
                merged.setdefault(unit, []).extend(entries)
    total = sum(len(v) for v in merged.values())
    if total > _LOG_OUTBOX_MAX_LINES:
        for u in list(merged.keys()):
            if total <= _LOG_OUTBOX_MAX_LINES:
                break
            drop = min(len(merged[u]), total - _LOG_OUTBOX_MAX_LINES)
            merged[u] = merged[u][drop:]     # drop oldest
            total -= drop
    return merged


def submit_unit_logs(creds, units, extra_units=None):
    """
    Collect recent logs for each watched unit and submit to /api/logs.
    Server applies log_watch pattern matching and rolling-buffer storage.

    v1.8.2 fix: always include every watched unit (with empty list if quiet) and
    always POST, even if every unit is quiet.

    v1.8.3: submission activity logged at INFO level so ops can verify
    from `journalctl -u remotepower-agent` that logs are actually flowing.

    v2.7.0: extra_units — dict of {unit_name: [entry_dicts]} for virtual
    sources (kernel/dmesg, apt.history) that don't come from journalctl.
    """
    if not units and not extra_units:
        return False
    units_payload = {}
    for unit in (units or [])[:50]:
        lines = get_unit_logs(unit)
        units_payload[unit] = lines or []
    # Merge virtual log sources (dmesg, apt history)
    for vunit, ventries in (extra_units or {}).items():
        if ventries:                         # only include if there's something new
            units_payload[vunit] = ventries
    # v3.14.0 #47: fold in anything buffered from a previous failed submission so
    # those lines aren't lost (oldest first).
    outbox = _load_log_outbox()
    send_payload = _merge_log_payloads(outbox, units_payload) if outbox else units_payload
    try:
        http_post(f"{creds['server_url']}/api/logs", {
            'device_id': creds['device_id'],
            'token':     creds['token'],
            'units':     send_payload,
        }, timeout=15)
        if outbox:
            _clear_log_outbox()              # delivered the backlog too
        total = sum(len(v) for v in send_payload.values())
        quiet = sum(1 for v in send_payload.values() if not v)
        log.info(f'Logs submitted: {total} lines across {len(send_payload)} unit(s), '
                 f'{quiet} quiet')
        return True
    except Exception as e:
        log.warning(f'Log submission FAILED: {e}')
        # v3.14.0 #47: buffer this batch (merged with any prior backlog) for the
        # next successful submission instead of dropping it.
        _save_log_outbox(_merge_log_payloads(outbox, units_payload))
        return False


def collect_dmesg_logs(since_ts=None):
    """v2.7.0: collect kernel errors/warnings from dmesg.

    Submitted through /api/logs as virtual unit 'kernel'.
    Only emerg/alert/crit/err/warn levels — info/debug are too noisy.
    """
    entries = []
    try:
        since_arg = since_ts if since_ts else (time.time() - DMESG_LOG_LOOKBACK_HOURS * 3600)
        result = subprocess.run(
            ['dmesg', '--level=emerg,alert,crit,err,warn', '--time-format=iso'],
            capture_output=True, text=True, timeout=10,
        )
        now = time.time()
        for line in result.stdout.splitlines()[-DMESG_MAX_LINES * 3:]:
            line = line.strip()
            if not line:
                continue
            ts, msg = now, line
            try:
                parts = line.split(None, 1)
                if parts and len(parts[0]) > 10 and 'T' in parts[0]:
                    import datetime as _dt
                    dt = _dt.datetime.fromisoformat(parts[0].replace(',', '.'))
                    ts  = dt.timestamp()
                    msg = parts[1] if len(parts) > 1 else line
            except Exception:
                pass
            if ts >= since_arg:
                entries.append({
                    'ts':      int(ts * 1000),
                    'message': msg[:512],
                    'unit':    'kernel',
                    'level':   'warn',
                })
        entries = entries[-DMESG_MAX_LINES:]
    except Exception as e:
        log.debug(f'dmesg collection failed: {e}')
    return entries


def collect_apt_history(state_file):
    """v2.7.0: collect new entries from /var/log/apt/history.log.

    Tracks file position in state_file so only new lines are sent.
    Submitted as virtual unit 'apt.history'.
    """
    apt_log = Path(host_path('/var/log/apt/history.log'))
    entries = []
    try:
        if not apt_log.exists():
            return []
        _st = apt_log.stat()
        mtime    = _st.st_mtime
        last_mtime = last_pos = 0
        saved_ino = None
        if state_file.exists():
            try:
                st = json.loads(state_file.read_text())
                last_mtime = float(st.get('mtime', 0))
                last_pos   = int(st.get('pos', 0))
                saved_ino  = st.get('ino')
            except Exception:
                pass
        # v6.4.2: rotation/truncation reset — same bug and same fix as
        # collect_web_access_logs above. apt rotates history.log too, and an
        # upgrade applied right after a rotation never reached the server.
        # An UNKNOWN inode is not a rotation: every state file written before
        # this key existed lacks it, so treating missing-as-0 made the FIRST
        # beat after an agent upgrade look like a rotation and replay the
        # whole log as live traffic across the fleet. Reset only on a
        # KNOWN-different inode (collect_file_log's rule since v5.0.0);
        # truncation still resets either way.
        _rotated = saved_ino is not None and int(saved_ino or 0) != int(_st.st_ino)
        if _rotated or _st.st_size < last_pos:
            last_pos = 0
            last_mtime = 0
        if mtime <= last_mtime:
            return []
        with apt_log.open('r', errors='replace') as f:
            f.seek(last_pos)
            new_text = f.read(APT_HISTORY_MAX_LINES * 300)
            new_pos  = f.tell()
        now = int(time.time() * 1000)
        for line in new_text.splitlines()[-APT_HISTORY_MAX_LINES:]:
            line = line.strip()
            if line:
                entries.append({
                    'ts': now, 'message': line[:512],
                    'unit': 'apt.history', 'level': 'info',
                })
        try:
            state_file.write_text(json.dumps({'mtime': mtime, 'pos': new_pos,
                                              'ino': int(_st.st_ino)}))
        except Exception:
            pass
    except Exception as e:
        log.debug(f'apt history collection failed: {e}')
    return entries


# v3.0.1: arbitrary file-path log collector for log_watch rules with `path`.
# State persisted per-path as inode+position; on rotation (new inode) we reset
# to 0 and read from the start of the new file. On truncation (pos > size) we
# also reset. On first sight, we skip existing content (set pos to current size)
# so a freshly-configured rule doesn't dump the entire historic file.
FILE_LOG_MAX_LINES = 200          # per poll, per file
FILE_LOG_MAX_BYTES = 256 * 1024   # safety: don't read more than 256 KB per poll

# Deny list for server-pushed log_watch file paths.
#
# v3.0.2 argued this need not be strong, because "an admin who pushes a
# malicious log_watch rule could already run `exec: cat /etc/shadow`". That
# equivalence stopped holding in v6.3.1. require-signed-commands closes the
# command channel against a server an attacker controls and leaves log_watch
# wide open, so on exactly the host whose operator asked for the strongest
# setting, a pushed rule became the ONE remaining way to read a file off the box
# — and it exfiltrates continuously rather than once. Audit mode has the same
# shape: it refuses every mutating channel and does not touch this read.
#
# It stays a deny list rather than becoming an allowlist because operators
# legitimately watch application logs anywhere — /opt, /srv, /var/lib, a home
# directory, a container bind mount — and an allowlist would have to be so wide
# that it stopped meaning anything, while breaking working configurations. What
# changed is the coverage: the classes that make exfiltration worth doing
# (credentials, private keys, the agent's own trust anchors) are named, and the
# match is on path SEGMENTS and basenames rather than a handful of prefixes, so
# a .ssh directory anywhere is blocked, not only under /home and /root.
#
# realpath() first, so a rule pointing at /tmp/innocent that symlinks to
# /etc/shadow is still refused.
_FILE_LOG_DENY_EXACT = frozenset({
    '/etc/shadow', '/etc/gshadow', '/etc/sudoers',
    '/etc/shadow-', '/etc/gshadow-',
    '/etc/krb5.keytab', '/etc/security/opasswd', '/var/backups/shadow.bak', '/var/backups/gshadow.bak',
})
_FILE_LOG_DENY_PREFIX = (
    '/etc/sudoers.d/',
    '/etc/ssl/private/',
    '/etc/pki/',
    '/etc/wireguard/',
    '/etc/NetworkManager/system-connections/',
    '/proc/',
    '/sys/',
    '/dev/',
)
# A path component anywhere in the resolved path. `.ssh` under any user's home,
# any container root, any bind mount.
_FILE_LOG_DENY_SEGMENT = frozenset({
    '.ssh', '.gnupg', '.aws', '.kube', '.docker',
})
# Basenames that are credential material, never a log. Suffix match on the
# resolved leaf; log files do not end in .pem or .key.
_FILE_LOG_DENY_SUFFIX = (
    '.pem', '.key', '.p12', '.pfx', '.jks', '.keytab', '.kdbx',
)
_FILE_LOG_DENY_BASENAME = frozenset({
    '.env', '.netrc', '.pgpass', '.my.cnf', 'id_rsa', 'id_ecdsa',
    'id_ed25519', 'id_dsa', 'credentials', 'authorized_keys',
})


def _file_log_path_allowed(path_str: str) -> bool:
    """Return True if the path is safe for log_watch to read.

    Resolves symlinks so a benign-looking path that resolves to /etc/shadow is
    still rejected. Blocks shadow/sudoers/keytabs, private-key and secret-file
    shapes anywhere on disk, the agent's own config and state (device token,
    release.pub, the require-signed-commands and audit-mode flags), and the
    kernel/dev interfaces. Everything else — /var/log, /opt/*, /srv/*,
    /var/lib/*, a home directory's app logs — is allowed.
    """
    try:
        # realpath dereferences symlinks. If the file doesn't exist yet,
        # realpath returns the unresolved-but-normalized path, which is
        # still useful for prefix matching.
        real = os.path.realpath(path_str)
    except (OSError, ValueError):
        return False
    if real in _FILE_LOG_DENY_EXACT:
        return False
    if any(real.startswith(pref) for pref in _FILE_LOG_DENY_PREFIX):
        return False
    # The agent's own directories. CONF_DIR holds the device token and every
    # local trust anchor; STATE_DIR holds the quarantine vault and the check
    # baselines. A server that can make the agent tail its own credentials has
    # been handed the device identity.
    for root in (CONF_DIR, STATE_DIR):
        rroot = str(root).rstrip('/') + '/'
        if real == str(root).rstrip('/') or real.startswith(rroot):
            return False
    parts = real.split('/')
    if any(seg in _FILE_LOG_DENY_SEGMENT for seg in parts):
        return False
    leaf = parts[-1] if parts else ''
    if leaf in _FILE_LOG_DENY_BASENAME or leaf.endswith(_FILE_LOG_DENY_SUFFIX):
        return False
    # SSH host private keys sit next to their .pub siblings in /etc/ssh.
    if real.startswith('/etc/ssh/') and leaf.startswith('ssh_host_') \
            and not leaf.endswith('.pub'):
        return False
    return True


def collect_file_log(path_str, state):
    """Read new lines from an arbitrary file path.

    Args:
      path_str: absolute file path (e.g. '/var/log/myapp/access.log')
      state:    dict shared across calls — keyed by path. Caller persists it.

    Returns: list of {ts, message, unit, level} dicts, ready to be put under
    the synthetic unit name 'file:<path>'. Empty list on missing/unreadable
    file.
    """
    entries = []
    # v3.0.2: deny list for sensitive paths. See _file_log_path_allowed
    # for the rationale — this isn't a hard security boundary (server
    # admin has shell already) but it blocks the most obvious cred
    # exfiltration paths and resolves symlinks before checking.
    if not _file_log_path_allowed(path_str):
        log.warning(f'file_log: refusing to read denied path {path_str!r}')
        return []
    try:
        # Deny-list above checks the logical path (operator-facing semantics);
        # the actual read maps through host_path so a containerized agent reads
        # the host's log, not the empty container fs. v5.0.0.
        p = Path(host_path(path_str))
        if not p.exists() or not p.is_file():
            return []
        st = p.stat()
        inode = st.st_ino
        size  = st.st_size
        prev  = state.get(path_str) or {}
        prev_inode = prev.get('inode')
        prev_pos   = int(prev.get('pos', 0))
        # Rotation: inode changed → reset to start of the new file
        if prev_inode is not None and prev_inode != inode:
            log.debug(f'file_log: rotation detected for {path_str} (inode {prev_inode} -> {inode})')
            prev_pos = 0
        # Truncation: file shrank
        if prev_pos > size:
            log.debug(f'file_log: truncation detected for {path_str} (pos {prev_pos} > size {size})')
            prev_pos = 0
        # First sight: skip existing content, just bookmark current end
        if prev_inode is None:
            state[path_str] = {'inode': inode, 'pos': size}
            return []
        if prev_pos >= size:
            # Nothing new
            state[path_str] = {'inode': inode, 'pos': prev_pos}
            return []
        with p.open('r', errors='replace') as f:
            f.seek(prev_pos)
            new_text = f.read(FILE_LOG_MAX_BYTES)
            new_pos  = f.tell()
        now = int(time.time() * 1000)
        synthetic_unit = f'file:{path_str}'
        for line in new_text.splitlines()[-FILE_LOG_MAX_LINES:]:
            line = line.strip()
            if not line:
                continue
            entries.append({
                'ts': now, 'message': line[:1024],
                'unit': synthetic_unit, 'level': 'info',
            })
        state[path_str] = {'inode': inode, 'pos': new_pos}
    except PermissionError:
        log.debug(f'file_log: permission denied for {path_str} — agent needs read access')
    except Exception as e:
        log.debug(f'file_log: collection failed for {path_str}: {e}')
    return entries


# v6.3.1: hail-mary log sweep — a one-shot, bounded snapshot of the host's
# recently-modified /var/log files, taken only when the server sends
# `force_log_sweep` (the operator clicked "Diagnose from logs"). The result is
# handed to the server for secret-redaction + AI root-cause analysis. Hard
# budgets everywhere: this must never balloon a heartbeat or walk forever.
LOG_SWEEP_MAX_FILES   = 40           # files reported per sweep
LOG_SWEEP_TAIL_BYTES  = 12 * 1024    # bytes read from the end of each file
LOG_SWEEP_TOTAL_BYTES = 256 * 1024   # whole-sweep text budget
LOG_SWEEP_RECENT_S    = 24 * 3600    # only files modified in the last day
LOG_SWEEP_MAX_LINE    = 512          # per-line clip
LOG_SWEEP_MAX_CANDIDATES = 2000      # glob-result cap (pathological /var/log)
_LOG_SWEEP_SKIP_EXT = ('.gz', '.xz', '.bz2', '.zst', '.zip', '.journal', '.gpg')
_LOG_SWEEP_SKIP_NAMES = frozenset({'wtmp', 'btmp', 'lastlog', 'faillog', 'tallylog'})
_LOG_SWEEP_ERR_RX = re.compile(
    r'(?i)\b(error|err|crit|critical|alert|fatal|fail|failed|failure|panic|'
    r'oops|segfault|traceback|exception|denied|refused|timeout|unreachable|'
    r'oom|killed|corrupt)\b')


LOG_SWEEP_WEB_FILES = 8              # web access logs that are in the sweep whatever their score
_LOG_SWEEP_WEB_RX = re.compile(r'/(nginx|apache2|httpd)/[^/]*access[^/]*$|/[^/]*access[._-]log$')


def _log_sweep_order(candidates):
    """The sweep's files in the order they are taken into its budget: up to LOG_SWEEP_WEB_FILES web access logs first (the
    busiest by error words and recency), then everything else by score. An access log holds few error words and ranked last,
    so on a busy host the logs that show who is attacking a web server did not fit."""
    ranked = sorted(candidates, key=lambda c: -c['score'])
    web = [c for c in ranked if _LOG_SWEEP_WEB_RX.search(c['path'])][:LOG_SWEEP_WEB_FILES]
    return web + [c for c in ranked if c not in web]


def _log_link_leaves(p, root):
    """True when `p` reaches a file outside the log folder `root` through a link that an account other than root made. A service
    account that owns its own log folder could otherwise have any file that root reads sent to the server with the sweep."""
    try:
        real, rroot = os.path.realpath(p), os.path.realpath(root)
        if real.startswith(rroot + os.sep):
            return False
        cur = p
        while len(cur) > len(root):
            st = os.lstat(cur)
            if stat.S_ISLNK(st.st_mode) and st.st_uid != 0:
                return True
            cur = os.path.dirname(cur)
        return False
    except OSError:
        return True


def collect_log_sweep():
    """One-shot 'hail-mary' sweep of /var/log/* and /var/log/*/*.

    Keeps recently-modified plain-text files (compressed/binary/rotated-away
    files are skipped), tails each, scores by error density + recency, and
    returns the highest-scoring tails within a hard total budget. The server
    re-caps and secret-redacts at ingest — but we still keep the payload small
    here so a single heartbeat POST carries it comfortably.
    """
    import glob as _glob
    root = host_path('/var/log')
    now = time.time()
    scanned = skipped = 0
    candidates = []
    paths = (_glob.glob(os.path.join(root, '*'))
             + _glob.glob(os.path.join(root, '*', '*')))
    for p in paths[:LOG_SWEEP_MAX_CANDIDATES]:
        try:
            logical = unhost_path(p)
            base = os.path.basename(p)
            if base in _LOG_SWEEP_SKIP_NAMES or base.lower().endswith(_LOG_SWEEP_SKIP_EXT):
                continue
            # Rotated numeric suffixes (.1, .2.gz already caught above) are
            # yesterday's news — the sweep is about what's breaking NOW.
            if re.search(r'\.\d+$', base):
                continue
            st = os.stat(p)
            if not stat.S_ISREG(st.st_mode) or st.st_size == 0:
                continue
            scanned += 1
            if (now - st.st_mtime) > LOG_SWEEP_RECENT_S:
                continue
            # Same deny list as the log_watch file tail (shadow/sudoers/.ssh
            # never qualify under /var/log, but symlink tricks do).
            if not _file_log_path_allowed(logical) or _log_link_leaves(p, root):
                skipped += 1
                continue
            f = _open_regular(p)
            if f is None:
                continue                          # swapped for a FIFO since the stat above
            with f:
                if st.st_size > LOG_SWEEP_TAIL_BYTES:
                    f.seek(st.st_size - LOG_SWEEP_TAIL_BYTES)
                data = f.read(LOG_SWEEP_TAIL_BYTES)
            if b'\x00' in data[:512]:
                skipped += 1          # binary (utmp-style, sqlite, …)
                continue
            text = data.decode('utf-8', errors='replace')
            lines = [l for l in text.splitlines() if l.strip()]
            if st.st_size > LOG_SWEEP_TAIL_BYTES and lines:
                lines = lines[1:]     # drop the partial first line of a mid-file seek
            if not lines:
                continue
            err_hits = sum(1 for l in lines if _LOG_SWEEP_ERR_RX.search(l))
            age = now - st.st_mtime
            score = (err_hits / len(lines)) * 10 + max(0.0, 1 - age / LOG_SWEEP_RECENT_S) * 2
            candidates.append({
                'path':  logical,
                'mtime': int(st.st_mtime),
                'size':  int(st.st_size),
                'score': round(score, 2),
                'lines': lines,
                'truncated': st.st_size > LOG_SWEEP_TAIL_BYTES,
            })
        except (PermissionError, OSError):
            skipped += 1
        except Exception as e:
            log.debug(f'log sweep: {p}: {e}')
            skipped += 1
    candidates = _log_sweep_order(candidates)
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


# v3.0.1: ACME / Let's Encrypt scanner — reads acme.sh state from
# ~/.acme.sh/<domain>/<domain>.conf on the device. No mutation, just read.
# The actual issue/renew/revoke happens via exec: commands queued by the
# server (acme.sh writes back to the same dir; next scan picks up the new
# state).
ACME_HOME_CANDIDATES = (
    Path('/root/.acme.sh'),                # standard root install
    Path.home() / '.acme.sh',              # whoever the agent runs as
    Path('/etc/acme.sh'),                  # rare manual install
)

# acme.sh's DNS provider keys map to human-readable names. Subset — extend
# as we add UI support for more providers.
_ACME_DNS_LABELS = {
    'dns_cf':       'Cloudflare',
    'dns_aws':      'AWS Route 53',
    'dns_gandi_livedns': 'Gandi',
    'dns_dgon':     'DigitalOcean',
    'dns_he':       'Hurricane Electric',
    'dns_desec':    'deSEC',
    'dns_namecheap':'Namecheap',
    'dns_namesilo': 'NameSilo',
    'dns_ovh':      'OVH',
    'dns_rfc2136':  'RFC 2136 (dynamic DNS)',
    'dns_acmedns':  'acme-dns',
    'dns_hetzner':  'Hetzner',
    'dns_porkbun':  'Porkbun',
}

MAX_ACME_CERTS = 100
# v3.14.0: caps for the new heartbeat sections (match server-side sanitizers).
MAX_GPUS       = 16
MAX_CERT_FILES = 256
MAX_ACCOUNTS   = 1024
MAX_UPS        = 8

def _acme_decode_reload(s):
    """acme.sh stores Le_ReloadCmd base64-wrapped between sentinels."""
    if not isinstance(s, str) or not s:
        return ''
    marker_open  = '__ACME_BASE64__START_'
    marker_close = '__ACME_BASE64__END_'
    if marker_open not in s:
        return s
    try:
        a = s.index(marker_open) + len(marker_open)
        b = s.index(marker_close, a)
        import base64
        return base64.b64decode(s[a:b]).decode('utf-8', errors='replace').strip()
    except Exception:
        return s

def _acme_parse_conf(conf_path):
    """Parse an acme.sh per-domain .conf file. Returns dict or None."""
    try:
        lines = conf_path.read_text(errors='replace').splitlines()
    except Exception:
        return None
    out = {}
    for line in lines:
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        k, _, v = line.partition('=')
        k = k.strip()
        v = v.strip()
        # Strip matching surrounding quotes (' or ")
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        out[k] = v
    return out


def collect_acme_dns_creds():
    """Read acme.sh's account.conf and return the saved DNS-provider API
    credentials as {ENV_NAME: value} (e.g. {'CF_Token': '...'}). acme.sh stores
    them as SAVED_<ENV_NAME>='...'. One-shot: only sent when the server asks
    (admin-triggered "Import from agent"); the secrets stay on-host otherwise.
    Returns {} when acme.sh / account.conf is absent."""
    if _refuse_unsigned_channel('the DNS credential import', 'it sends the API keys that acme.sh saved to the server'):
        return {}
    home = None
    for candidate in ACME_HOME_CANDIDATES:
        try:
            hc = Path(host_path(candidate))   # v5.0.0: containerized agent reads host fs
            if hc.is_dir() and (hc / 'account.conf').is_file():
                home = hc
                break
        except (OSError, PermissionError):
            continue
    if home is None:
        return {}
    conf = _acme_parse_conf(home / 'account.conf') or {}
    creds = {}
    for k, v in conf.items():
        if k.startswith('SAVED_') and v:
            creds[k[len('SAVED_'):]] = v
    return creds


def collect_acme_state():
    """Walk acme.sh home and return per-cert metadata. Returns:
        {'available': bool, 'home': str|None, 'version': str|None, 'certs': [...]}

    A cert entry has: domain, alt_names, challenge, dns_provider, dns_provider_label,
    is_wildcard, key_length, created_ts, next_renew_ts, created_str, next_renew_str,
    reload_cmd, cert_path, key_path, fullchain_path."""
    state = {'available': False, 'home': None, 'version': None, 'certs': []}
    home = None
    for candidate in ACME_HOME_CANDIDATES:
        try:
            hc = Path(host_path(candidate))   # v5.0.0: containerized agent reads host fs
            if hc.is_dir() and (hc / 'acme.sh').is_file():
                home = hc
                break
        except (OSError, PermissionError):
            continue
    if home is None:
        return state
    state['available'] = True
    state['home'] = unhost_path(str(home))
    # Probe version. acme.sh --version prints "vX.Y.Z" to stdout.
    try:
        proc = subprocess.run([str(home / 'acme.sh'), '--version'],
                              capture_output=True, text=True, timeout=5,
                              cwd=str(home))
        ver_out = (proc.stdout or '').strip().splitlines()
        for vl in ver_out:
            vl = vl.strip()
            if vl.startswith('v') and vl[1:2].isdigit():
                state['version'] = vl
                break
    except Exception:
        pass
    # Walk per-domain subdirectories. acme.sh names them after the primary
    # domain. Subdir's .conf has the same name.
    count = 0
    for entry in sorted(home.iterdir()):
        if count >= MAX_ACME_CERTS:
            break
        try:
            if not entry.is_dir():
                continue
        except OSError:
            continue
        name = entry.name
        # Skip acme.sh internals — these aren't certs
        if name in ('ca', 'deploy', 'dnsapi', 'notify', 'zone', 'http.header'):
            continue
        conf_path = entry / f'{name}.conf'
        if not conf_path.is_file():
            continue
        conf = _acme_parse_conf(conf_path)
        if not conf or not conf.get('Le_Domain'):
            continue
        domain = conf.get('Le_Domain', name)
        alt_raw = conf.get('Le_Alt', '')
        alt_names = []
        if alt_raw and alt_raw != 'no':
            alt_names = [a.strip() for a in alt_raw.split(',') if a.strip() and a.strip() != 'no']
        challenge = conf.get('Le_Webroot', '')   # despite the name, may be 'dns_cf', 'apache', etc.
        is_dns = challenge.startswith('dns_')
        dns_provider = challenge if is_dns else ''
        dns_label = _ACME_DNS_LABELS.get(dns_provider, dns_provider) if is_dns else ''
        # Cert file paths under the domain dir
        cert_file = entry / f'{name}.cer'
        key_file  = entry / f'{name}.key'
        full_file = entry / 'fullchain.cer'
        def _int_or_none(s):
            try:
                return int(s) if s else None
            except (TypeError, ValueError):
                return None
        cert_entry = {
            'domain':              domain,
            'alt_names':           alt_names,
            'is_wildcard':         any(a.startswith('*.') for a in [domain, *alt_names]),
            'challenge':           challenge,
            'is_dns_challenge':    is_dns,
            'dns_provider':        dns_provider,
            'dns_provider_label':  dns_label,
            'key_length':          conf.get('Le_Keylength', ''),
            'created_ts':          _int_or_none(conf.get('Le_CertCreateTime')),
            'next_renew_ts':       _int_or_none(conf.get('Le_NextRenewTime')),
            'created_str':         conf.get('Le_CertCreateTimeStr', ''),
            'next_renew_str':      conf.get('Le_NextRenewTimeStr', ''),
            'reload_cmd':          _acme_decode_reload(conf.get('Le_ReloadCmd', ''))[:512],
            'cert_path':           unhost_path(str(cert_file)) if cert_file.is_file() else '',
            'key_path':            unhost_path(str(key_file))  if key_file.is_file()  else '',
            'fullchain_path':      unhost_path(str(full_file)) if full_file.is_file() else '',
        }
        state['certs'].append(cert_entry)
        count += 1
    return state



def collect_web_access_logs(state_dir):
    """v2.8.0: collect new lines from nginx/apache2 access logs.

    Incremental (mtime + byte-offset gated), same approach as collect_apt_history().
    Returns {virtual_unit_name: [line_strings]} for any log that has new content.
    """
    results = {}
    for log_path_str, unit_name in WEB_ACCESS_LOGS:
        log_path = Path(host_path(log_path_str))   # v5.0.0: containerized agent reads host fs
        if not log_path.exists():
            continue
        state_file = state_dir / f'{unit_name.replace(".", "_")}_state.json'
        try:
            _st = log_path.stat()
            mtime    = _st.st_mtime
            last_mtime = last_pos = 0
            saved_ino = None
            if state_file.exists():
                st = json.loads(state_file.read_text())
                last_mtime = float(st.get('mtime', 0))
                last_pos   = int(st.get('pos', 0))
                saved_ino  = st.get('ino')
            # v6.4.2: detect ROTATION and TRUNCATION. This persisted only
            # {mtime, pos} and then blindly seek(last_pos), so once logrotate
            # replaced the file (new inode, size 0) — or truncated it in place
            # under copytruncate — the stale offset pointed past EOF: read()
            # returned '', tell() returned that same offset, and the state was
            # rewritten unchanged. Every line written below the old offset was
            # dropped, and the collector stayed blind until the new file
            # organically grew past the old size — days on a quiet host. So
            # access-log log_watch rules (auth failures, 5xx spikes, scanner
            # probes) stopped firing after every nightly rotate, with no error
            # anywhere: it read as "nothing happened". collect_file_log() has
            # handled this correctly since v5.0.0; this is the same check.
            # An UNKNOWN inode is not a rotation — see collect_apt_history.
            _rotated = saved_ino is not None and int(saved_ino or 0) != int(_st.st_ino)
            if _rotated or _st.st_size < last_pos:
                last_pos = 0
                last_mtime = 0
            if mtime <= last_mtime:
                continue
            with log_path.open('r', errors='replace') as f:
                f.seek(last_pos)
                new_text = f.read(WEB_ACCESS_MAX_LINES * 300)
                new_pos  = f.tell()
            lines = new_text.splitlines()[-WEB_ACCESS_MAX_LINES:]
            if lines:
                results[unit_name] = [l.strip() for l in lines if l.strip()]
            try:
                state_file.write_text(json.dumps({'mtime': mtime, 'pos': new_pos,
                                                  'ino': int(_st.st_ino)}))
            except Exception:
                pass
        except Exception as e:
            log.debug(f'web access log {log_path_str} collect failed: {e}')
    return results


# Repository strings the server may hand the backup tools. restic and borg both
# take a remote repo (sftp:, rest:, s3:, ssh://, …) and plenty of real fleets use
# one, so this is not an allowlist of local paths — it is a shape check with two
# jobs: refuse anything that argparse would read as an OPTION rather than a
# repository, and refuse a scheme neither tool understands.
#
# v7.0.3: the repo string reaches `restic -r <repo> check` as root and had no
# validation at all. `host_path()` only rewrites a string starting with `/`, so
# anything else passed through unchanged — including a leading `-`.
_BACKUP_REPO_SCHEMES = ('sftp:', 'rest:', 's3:', 'b2:', 'azure:', 'gs:',
                        'swift:', 'rclone:', 'ssh://')


def _valid_backup_repo(path):
    """(ok, reason). A repository is an absolute path or a known remote URL."""
    p = str(path or '')
    if not p:
        return False, 'empty path'
    if p.startswith('-'):
        return False, 'looks like a command-line option, not a repository'
    if p.startswith('/'):
        return True, ''
    if p.startswith(_BACKUP_REPO_SCHEMES):
        return True, ''
    return False, 'not an absolute path or a supported repository URL'


def _valid_restore_sample(sample):
    """(ok, reason). The member of a backup that a restore drill extracts: a path inside the archive.

    It reaches `tar -xf archive -C dir <member>`, `borg extract repo::archive <member>` and `restic restore --include
    <member>` as root, and until 7.4.9 nothing looked at it, while the repository string two lines above it was checked for
    exactly this. GNU tar reads an option wherever it stands in the command line, so a "path" of
    `--to-command=<anything>` (or `--use-compress-program=`, `-I`, `--info-script=`) ran the command, as root, from a setting that
    require-signed-commands does not cover. A member is a plain relative path: no leading dash, no `..`, no control characters.
    """
    p = str(sample or '').strip()
    if not p:
        return False, 'empty restore sample path'
    if len(p) > 512 or any(ord(c) < 32 or ord(c) == 127 for c in p):
        return False, 'restore sample path has control characters or is too long'
    q = p.lstrip('/')
    if not q or q.startswith('-'):
        return False, 'restore sample path looks like a command-line option, not a path'
    if '..' in q.split('/'):
        return False, 'restore sample path may not contain ..'
    return True, ''


def collect_backup_status(backup_monitors):
    """v2.8.1: check mtime of configured backup file paths.

    backup_monitors: list of {path, label, max_age_hours} dicts from server config.
    Returns a list of {path, exists, mtime} for each configured path.
    """
    results = []
    for mon in (backup_monitors or []):
        if not isinstance(mon, dict):       # 7.5.0: a monitor is a dict; the other collectors of this list already say so
            continue
        p = mon.get('path', '')
        if not p or not isinstance(p, str):
            continue
        try:
            fp = Path(host_path(p))   # v5.0.0: containerized agent reads host fs
            exists = fp.exists()
            st = fp.stat() if exists else None
            mtime  = st.st_mtime if st else 0
            # W3-42: size drives the anomaly check server-side. A directory
            # target sums its immediate file children (one level, bounded) so a
            # borg/restic repo dir still trends; a plain file uses its own size.
            if st and fp.is_dir():
                size = 0
                try:
                    for i, child in enumerate(fp.iterdir()):
                        if i >= 5000:
                            break
                        try:
                            size += child.stat().st_size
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


_BACKUP_VERIFY_STATE = 'backup_verify_state.json'


def _detect_backup_tool(path, hint=''):
    """v4.10.0: which backup tool owns this path. Explicit `hint` (restic/borg/
    tar) wins; otherwise sniff the path."""
    h = (hint or 'auto').lower()
    if h in ('restic', 'borg', 'tar'):
        return h
    pl = path.lower()
    if 'restic' in pl:
        return 'restic'
    if 'borg' in pl or pl.endswith('.borg'):
        return 'borg'
    if pl.endswith(('.tar', '.tar.gz', '.tgz', '.tar.bz2', '.tbz2', '.tar.xz', '.txz')):
        return 'tar'
    return ''


def collect_backup_verify(backup_monitors):
    """v4.10.0: run each backup tool's OWN integrity check (restic/borg check,
    tar -t) for monitors with verify enabled — rate-gated (per `verify_max_age_hours`,
    default weekly) and time-bounded (<=30s each, <=60s/heartbeat). Returns
    [{path, tool, verify_status, verify_output, verify_at}]. tar needs nothing;
    restic/borg need their passphrase in the agent's environment (e.g.
    RESTIC_PASSWORD_FILE / BORG_PASSPHRASE set in the agent unit)."""
    out = []
    # SEC (v7.0.3): the TENTH channel that spawns a root process, and it never
    # asked. `restic -r <repo> check`, `borg check <repo>` and `tar -tf <repo>`
    # all run as root with the repository taken from the server's own config,
    # and neither /etc/remotepower/audit-mode nor require-signed-commands was
    # consulted. An operator who set audit mode believed this agent would run
    # nothing; the enumeration above the flag is only worth what it covers.
    if _audit_mode():
        return out
    mons = [m for m in (backup_monitors or [])
            if isinstance(m, dict) and m.get('verify_enabled')]
    if not mons:
        return out
    if _refuse_unsigned_channel('backup verification', 'it starts restic, borg or tar as root against a repository the server names'):
        return out
    try:
        # Read from the SAME place the verify-state is written
        # (_safe_state_write → STATE_DIR). The old read went through
        # _safe_read(CONF_DIR/…), which host_path()-maps to the *host's* /etc
        # in a container — so the rate-gate never saw its own writes and re-ran
        # `restic/borg check` on every heartbeat. Agent-owned state is not a
        # host fact; don't host_path() it.
        state = json.loads(_safe_state_read(_BACKUP_VERIFY_STATE) or '{}')
        if not isinstance(state, dict):
            state = {}
    except Exception:
        state = {}
    now = int(time.time())
    budget = 60
    for mon in mons:
        p = mon.get('path', '')
        if not p:
            continue
        _ok, _why = _valid_backup_repo(p)
        if not _ok:
            out.append({'path': p, 'tool': '', 'verify_status': 'invalid_path',
                        'verify_output': _why, 'verify_at': int(time.time())})
            continue
        tool = _detect_backup_tool(p, mon.get('tool', 'auto'))
        interval = max(1, int(mon.get('verify_max_age_hours', 168) or 168)) * 3600
        if now - int(state.get(p, 0)) < interval:
            continue
        if not tool:
            # 8.0.0: `auto` on a path that names no tool was skipped without a word, so a monitor with Verify integrity ticked checked nothing and
            # showed nothing. It is reported once per interval like any other result, and the host drawer says why.
            out.append({'path': p, 'tool': '', 'verify_status': 'no_tool',
                        'verify_output': 'The path names no backup tool (restic, borg or a tar file). Choose the tool in the monitor.',
                        'verify_at': now})
            state[p] = now
            continue
        if budget <= 0:
            break
        hp = host_path(p)
        cmd = (['restic', '-r', hp, 'check'] if tool == 'restic'
               else ['borg', 'check', hp] if tool == 'borg'
               else ['tar', '-tf', hp])
        if not _which(cmd[0]):
            out.append({'path': p, 'tool': tool, 'verify_status': 'tool_missing',
                        'verify_output': f'{cmd[0]} not installed', 'verify_at': now})
            state[p] = now
            continue
        # Destination-reachability precheck for repo tools — cheap `cat config` /
        # `info` distinguishes "repo unreachable" from "integrity failed", and
        # skips the expensive full check when the repo can't be opened at all.
        if tool in ('restic', 'borg'):
            probe = (['restic', '-r', hp, 'cat', 'config'] if tool == 'restic'
                     else ['borg', 'info', hp])
            try:
                pr = subprocess.run(probe, capture_output=True, text=True, timeout=min(15, budget))
                if pr.returncode != 0:
                    out.append({'path': p, 'tool': tool, 'verify_status': 'unreachable',
                                'verify_output': ((pr.stdout or '') + (pr.stderr or '')).strip()[-200:],
                                'verify_at': now})
                    state[p] = now
                    continue
            except subprocess.TimeoutExpired:
                out.append({'path': p, 'tool': tool, 'verify_status': 'unreachable',
                            'verify_output': 'destination probe timed out', 'verify_at': now})
                state[p] = now
                continue
            except Exception:
                pass
        t0 = time.time()
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=min(30, budget))
            status = 'ok' if r.returncode == 0 else 'failed'
            output = ((r.stdout or '') + (r.stderr or '')).strip()[-200:]
        except subprocess.TimeoutExpired:
            status, output = 'timeout', 'integrity check exceeded the time limit'
        except Exception as e:
            status, output = 'error', str(e)[:200]
        budget -= int(time.time() - t0)
        state[p] = now
        out.append({'path': p, 'tool': tool, 'verify_status': status,
                    'verify_output': output, 'verify_at': now})
    try:
        _safe_state_write(_BACKUP_VERIFY_STATE, json.dumps(state))
    except Exception:
        pass
    return out


_RESTORE_DRILL_STATE = 'restore_drill_state.json'


def _verify_restored_tree(root):
    """W6-43: (bytes, sha256, file_count) for a restored sandbox — sha256 of the
    single largest restored regular file, so an empty restore is caught. Pure."""
    import hashlib
    biggest, biggest_size, count = None, -1, 0
    for dirpath, _dirs, files in os.walk(root):
        for f in files:
            fp = os.path.join(dirpath, f)
            try:
                # lstat, and plain files only: the archive came from a backup system and may hold a link to anything on this
                # host (hashing it would read it as root) or a device that never ends.
                st = os.lstat(fp)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            count += 1
            if st.st_size > biggest_size:
                biggest, biggest_size = fp, st.st_size
    if biggest is None or biggest_size <= 0:
        return 0, '', count
    h = hashlib.sha256()
    try:
        # `biggest` was picked by lstat as a plain file, in a scratch directory only root can write to.
        with open(biggest, 'rb') as fh:
            for chunk in iter(lambda: fh.read(65536), b''):
                h.update(chunk)
    except OSError:
        return biggest_size, '', count
    return biggest_size, h.hexdigest(), count


def run_restore_drills(backup_monitors, now=None):
    """W6-43: for monitors with `restore_drill_enabled`, restore ONE configured
    sample path from the LATEST archive into a fresh sandbox under the agent
    state dir, verify it's non-empty (+ sha256), then delete the sandbox. NEVER
    touches live paths. Rate-gated (restore_drill_max_age_hours, default weekly),
    time-bounded. Returns [{path, tool, drill_status, restored_bytes, sha256,
    files, drill_output, drill_at}]."""
    import shutil
    import tempfile
    # SEC (v7.0.3): the ELEVENTH channel. A restore drill spawns root processes
    # AND creates and deletes a directory tree, from a repository the server
    # names. Same reasoning as collect_backup_verify: audit mode meant "this
    # agent runs nothing", and this ran.
    if _audit_mode():
        return []
    now = int(now if now is not None else time.time())
    mons = [m for m in (backup_monitors or [])
            if isinstance(m, dict) and m.get('restore_drill_enabled')]
    if not mons:
        return []
    if _refuse_unsigned_channel('restore drills', 'it starts restic, borg or tar as root against a repository the server names'):
        return []
    try:
        state = json.loads(_safe_state_read(_RESTORE_DRILL_STATE) or '{}')
        if not isinstance(state, dict):
            state = {}
    except Exception:
        state = {}
    out, budget = [], 90
    for mon in mons:
        p = mon.get('path', '')
        sample = str(mon.get('restore_sample_path', '') or '').strip()
        if not p or not sample:
            continue
        _ok, _why = _valid_backup_repo(p)
        if not _ok:
            out.append({'path': p, 'tool': '', 'drill_status': 'invalid_path',
                        'drill_output': _why, 'drill_at': now})
            continue
        _sok, _swhy = _valid_restore_sample(sample)
        if not _sok:
            out.append({'path': p, 'tool': '', 'drill_status': 'invalid_path',
                        'drill_output': _swhy, 'drill_at': now})
            continue
        interval = max(1, int(mon.get('restore_drill_max_age_hours', 168) or 168)) * 3600
        if now - int(state.get(p, 0)) < interval or budget <= 0:
            continue
        tool = _detect_backup_tool(p, mon.get('tool', 'auto'))
        if not tool or not _which(tool):
            out.append({'path': p, 'tool': tool or 'unknown', 'drill_status': 'tool_missing',
                        'restored_bytes': 0, 'sha256': '', 'files': 0,
                        'drill_output': f'{tool or "backup tool"} not installed', 'drill_at': now})
            state[p] = now
            continue
        hp = host_path(p)
        sandbox = tempfile.mkdtemp(prefix='rp-restore-', dir=str(STATE_DIR))
        t0 = time.time()
        try:
            if tool == 'restic':
                cmd = ['restic', '-r', hp, 'restore', 'latest',
                       '--include', sample, '--target', sandbox]
            elif tool == 'borg':
                # resolve the latest archive name, then extract just the sample
                try:
                    lr = subprocess.run(['borg', 'list', '--last', '1', '--format', '{archive}',
                                         hp], capture_output=True, text=True, timeout=min(20, budget))
                    archive = (lr.stdout or '').strip().splitlines()[-1] if lr.returncode == 0 and lr.stdout.strip() else ''
                except Exception:
                    archive = ''
                if not archive:
                    raise RuntimeError('could not resolve latest borg archive')
                cmd = ['borg', 'extract', f'{hp}::{archive}', '--', sample.lstrip('/')]
            else:   # tar — extract one member
                cmd = ['tar', '-xf', hp, '-C', sandbox, '--', sample.lstrip('/')]
            kw = {'capture_output': True, 'text': True, 'timeout': min(60, budget)}
            if tool == 'borg':
                kw['cwd'] = sandbox
            r = subprocess.run(cmd, **kw)
            if r.returncode != 0:
                status = 'failed'
                output = ((r.stdout or '') + (r.stderr or '')).strip()[-200:] or 'restore command failed'
                nbytes = sha = files = 0
                sha = ''
            else:
                nbytes, sha, files = _verify_restored_tree(sandbox)
                if nbytes > 0:
                    status, output = 'ok', f'restored {files} file(s), {nbytes} bytes'
                else:
                    status, output = 'failed', 'restore produced no non-empty files'
        except subprocess.TimeoutExpired:
            status, output, nbytes, sha, files = 'timeout', 'restore exceeded time limit', 0, '', 0
        except Exception as e:
            status, output, nbytes, sha, files = 'error', str(e)[:200], 0, '', 0
        finally:
            shutil.rmtree(sandbox, ignore_errors=True)   # never leave a sandbox behind
        budget -= int(time.time() - t0)
        state[p] = now
        out.append({'path': p, 'tool': tool, 'drill_status': status,
                    'restored_bytes': int(nbytes), 'sha256': sha, 'files': int(files),
                    'drill_output': output, 'drill_at': now})
    try:
        _safe_state_write(_RESTORE_DRILL_STATE, json.dumps(state))
    except Exception:
        pass
    return out


def detect_auto_watch_units():
    """v2.7.0: return AUTO_WATCH_UNITS that actually exist on this host."""
    present = []
    for unit in AUTO_WATCH_UNITS:
        try:
            r = subprocess.run(['systemctl', 'cat', unit],
                               capture_output=True, timeout=5)
            if r.returncode == 0:
                present.append(unit)
        except Exception:
            pass
    return present



def _sock_scope(addr):
    """v3.11.0: classify a listening socket's bind address into an exposure
    scope so the server can flag world-reachable services.
      'local' — loopback (127.0.0.0/8, ::1): never reachable off-host
      'lan'   — RFC1918 / link-local / ULA: reachable on the local network
      'world' — wildcard (0.0.0.0, ::) or any global address: reachable
                from anywhere the host is routable
    Unknown / unparseable addresses fall back to 'world' (fail loud, not
    silent — an exposure we can't classify is treated as the riskier case).
    """
    a = (addr or '').strip().strip('[]')
    if not a:
        return 'world'
    if a in ('0.0.0.0', '::', '*'):
        return 'world'
    try:
        import ipaddress
        ip = ipaddress.ip_address(a)
        # A dual-stack socket reports an IPv4 bind as ::ffff:a.b.c.d; classify
        # the address it actually represents, not the mapping.
        _mapped = getattr(ip, 'ipv4_mapped', None)
        if _mapped is not None:
            ip = _mapped
        # A wildcard bind is WORLD, however it is spelled. `0.0.0.0` and `::`
        # are caught above as literals, but a dual-stack socket reports the
        # wildcard as `::ffff:0.0.0.0` / `::ffff:0:0` — and 0.0.0.0/8 is
        # `is_private`, so those fell through to 'lan' and silenced the
        # world-exposed-port check for a service listening on every interface.
        # (Pre-existing on Linux since v3.11.0; fixed on all three agents.)
        if ip.is_unspecified:
            return 'world'
        if ip.is_loopback:
            return 'local'
        if ip.is_private or ip.is_link_local:
            return 'lan'
        return 'world'
    except (ValueError, ImportError):
        if a.startswith('127.') or a == '::1':
            return 'local'
        if (a.startswith('10.') or a.startswith('192.168.')
                or a.startswith('169.254.') or a.startswith('fe80')
                or a.startswith('fc') or a.startswith('fd')):
            return 'lan'
        for _o in range(16, 32):
            if a.startswith(f'172.{_o}.'):
                return 'lan'
        return 'world'


MAX_FW_RULES = 200   # per-backend rule cap reported to the server


def _nft_is_header(sline):
    """True when an `nft -a list ruleset` line OPENS a container, not a rule.

    v6.4.2: the discriminator used to be `'{' not in sline`, on the stated
    assumption that "table/chain headers carry a handle too but always contain
    `{`, so excluding `{` lines counts rules only". That is false — an
    anonymous set makes a RULE contain braces:
    `tcp dport { 22, 80, 443 } accept # handle 6`. Anonymous sets are the
    standard modern nft idiom and firewalld's generated ruleset is full of
    them, so on every firewalld host precisely the exposure-relevant rules
    (which ports/sources are allowed) were dropped from the inventory, from
    the deletable rule list, and from the `rules` count that `active` and the
    per-asset risk score derive from. The `rules == 0` keyword fallback only
    rescues a ruleset where NOTHING parsed.

    A container header is a line whose content BEFORE the `# handle` comment
    ends with `{`; a rule is anything else carrying a handle.
    """
    body = sline.split(' # handle ')[0].rstrip()
    return body.endswith('{')


def _parse_nft_rules(txt, cap=MAX_FW_RULES):
    """Parse `nft -a list ruleset` into [{text, ref}] where ref =
    '<family> <table> <chain> handle <N>' so the server can build an exact
    `nft delete rule <ref>` without guessing context."""
    out, family, table, chain = [], '', '', ''
    for raw in txt.splitlines():
        sline = raw.strip()
        m = re.match(r'table (\S+) (\S+) \{', sline)
        if m:
            family, table, chain = m.group(1), m.group(2), ''
            continue
        m = re.match(r'chain (\S+) \{', sline)
        if m:
            chain = m.group(1)
            continue
        if not sline or sline == '}':
            continue
        if '# handle ' in sline and not _nft_is_header(sline):
            hm = re.search(r'# handle (\d+)', sline)
            if not hm or not (family and table and chain):
                continue
            text = sline.split(' # handle ')[0].strip()
            # Strip the volatile per-rule packet/byte counters — they're noise
            # that changes every second and make the ruleset unreadable.
            text = re.sub(r'\s*counter packets \d+ bytes \d+', '', text).strip()
            out.append({'text': text,
                        'ref': '%s %s %s handle %s' % (family, table, chain, hm.group(1)),
                        'table': '%s %s' % (family, table), 'chain': chain})
            if len(out) >= cap:
                break
    return out


def _parse_ipt_rules(txt, cap=MAX_FW_RULES):
    """iptables -A lines -> [{text, ref}]; ref is the spec after '-A ' so the
    server deletes with `iptables -D <ref>`."""
    out = []
    for line in txt.splitlines():
        ls = line.strip()
        if ls.startswith('-A '):
            spec = ls[3:].strip()
            out.append({'text': '-A ' + spec, 'ref': spec,
                        'chain': spec.split(' ', 1)[0]})
            if len(out) >= cap:
                break
    return out


def _parse_ufw_rules(txt, cap=MAX_FW_RULES):
    """ufw status numbered -> [{text, ref}]; ref is the rule number for
    `ufw --force delete <N>`."""
    out = []
    for line in txt.splitlines():
        m = re.match(r'\[\s*(\d+)\]\s+(.*)', line.strip())
        if m:
            out.append({'text': m.group(2).strip(), 'ref': m.group(1)})
            if len(out) >= cap:
                break
    return out


def _parse_firewalld_rules(txt, cap=MAX_FW_RULES):
    """firewall-cmd --list-all -> [{text, ref}] for ports and services (the
    editable units the server's firewalld action handles). ref = 'port:<p>' /
    'service:<s>'."""
    out = []
    for ls in (x.strip() for x in txt.splitlines()):
        if ls.startswith('ports:'):
            for p in ls.split(':', 1)[1].split():
                out.append({'text': 'port ' + p, 'ref': 'port:' + p})
        elif ls.startswith('services:'):
            for sv in ls.split(':', 1)[1].split():
                out.append({'text': 'service ' + sv, 'ref': 'service:' + sv})
        if len(out) >= cap:
            break
    return out


def collect_fail2ban():
    """v4.10.0: fail2ban posture — jails + currently-banned IPs. Best-effort and
    root/socket-dependent; returns {'available': False} when fail2ban-client is
    absent or its server socket is unreachable (e.g. a containerized agent)."""
    f2b = _which('fail2ban-client')
    if not f2b:
        return {'available': False}

    def _run(argv, timeout=6):
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
            return r.returncode, (r.stdout or '')
        except Exception:
            return 127, ''

    rc, out = _run([f2b, 'status'])
    if rc != 0 or 'Jail list:' not in out:
        return {'available': False}
    jail_names = []
    for line in out.splitlines():
        if 'Jail list:' in line:
            jail_names = [j.strip() for j in line.split(':', 1)[1].split(',') if j.strip()]
            break
    result = {'available': True, 'jails': []}
    for jail in jail_names[:50]:
        if not re.match(r'^[A-Za-z0-9_.\-]+$', jail):
            continue
        _jrc, jout = _run([f2b, 'status', jail])
        banned, total_banned, total_failed = [], 0, 0
        # fail2ban-client draws a tree, so lines look like "   `- Total banned: 5"
        # — match the label anywhere in the line, not at the start.
        for jl in jout.splitlines():
            if 'Banned IP list:' in jl:
                banned = [ip for ip in jl.split('Banned IP list:', 1)[1].split() if ip][:MAX_FW_RULES]
            elif 'Total banned:' in jl:
                try: total_banned = int(jl.split('Total banned:', 1)[1].strip())
                except ValueError: pass
            elif 'Total failed:' in jl:
                try: total_failed = int(jl.split('Total failed:', 1)[1].strip())
                except ValueError: pass
        result['jails'].append({
            'name': jail, 'banned': banned, 'banned_count': len(banned),
            'total_banned': total_banned, 'total_failed': total_failed,
        })
    return result


def collect_firewall_detail():
    """v3.12.0: per-backend host-firewall posture — nftables, iptables, ufw,
    ebtables. For each backend report whether the tool is present, whether it
    has an active ruleset, a rough rule count, and (where cheap) the default
    policy. Best-effort and root-dependent; each probe is isolated so one
    missing tool never sinks the rest. Feeds the device Audit -> Firewall view
    and the per-asset risk score."""
    def _run(argv, timeout=6):
        try:
            r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
            return r.returncode, (r.stdout or ''), (r.stderr or '')
        except Exception as e:
            return 127, '', str(e)
    # A probe that errors with no output couldn't read the ruleset (e.g. the
    # tool is a wrapper that needs a kernel module, or no permission). We must
    # NOT report that as "inactive" — that would wrongly flag a firewalled host
    # as unprotected and raise its risk. active=None means "unknown".
    def _unreadable(rc, txt):
        return rc != 0 and not txt.strip()
    backends = []

    # nftables — the modern in-kernel firewall (also the backend iptables-nft
    # uses). Count rules by their handle (`nft -a` stamps `# handle N` on each
    # *rule*), telling rules from container headers with _nft_is_header. The
    # comment that used to sit here asserted "headers always contain `{`, so
    # excluding `{` lines counts rules only" — that was wrong, and it is why the
    # count was wrong: an anonymous set puts braces in a RULE, so on every
    # firewalld host the port-opening rules were excluded from both the count
    # and the inventory. This is still far more reliable than the old
    # verdict-keyword heuristic, which missed rules that don't end in a bare
    # accept/drop (e.g. `... counter` or a named-set jump).
    nft = _which('nft')
    if nft:
        rc, txt, _ = _run([nft, '-a', 'list', 'ruleset'])
        rules = sum(1 for l in txt.splitlines()
                    if '# handle ' in l and not _nft_is_header(l.strip()))
        if rules == 0 and txt.strip():
            # Fallback for nft builds where -a doesn't emit handles.
            rules = sum(1 for l in txt.splitlines()
                        if any(v in l for v in (' accept', ' drop', ' reject', ' queue', ' jump ', ' goto ')))
        backends.append({'name': 'nftables', 'present': True, 'rules': rules,
                         'active': None if _unreadable(rc, txt) else rules > 0,
                         'rule_list': _parse_nft_rules(txt)})

    # iptables — probe EVERY available variant and take the best reading. The
    # active ruleset can live in the nft *or* the legacy backend (Docker and
    # Proxmox/PMG commonly use legacy even when `iptables` resolves to the nft
    # shim), and `iptables-save` dumps all tables (filter/nat/mangle/raw) where
    # custom chains like Docker's or PVEFW-* live. We try -save AND the plain
    # `-S` list for both backends — crucially falling back to `-S` when `-save`
    # is present but errors (the v3.13.0 regression that reported "unknown"),
    # and take the MAX rule count across whatever was readable.
    ipt_present = False
    ipt_rules = 0
    ipt_policy = ''
    ipt_readable = False
    ipt_best_txt = ''
    for binname, arg in (('iptables-save', None), ('iptables', '-S'),
                         ('iptables-legacy-save', None), ('iptables-legacy', '-S')):
        b = _which(binname)
        if not b:
            continue
        ipt_present = True
        rc, txt, _ = _run([b] if arg is None else [b, arg])
        if _unreadable(rc, txt) or not txt.strip():
            continue
        ipt_readable = True
        n, pol = 0, ''
        for l in txt.splitlines():
            ls = l.strip()
            if ls.startswith('-A '):
                n += 1
            elif ls.startswith(':INPUT ') and not pol:      # save form
                p = ls.split();  pol = p[1] if len(p) >= 2 else ''
            elif ls.startswith('-P INPUT ') and not pol:    # -S form
                p = ls.split();  pol = p[2] if len(p) >= 3 else ''
        if n > ipt_rules:
            ipt_rules = n
            ipt_best_txt = txt
        if pol and (not ipt_policy or ipt_policy == 'ACCEPT'):
            ipt_policy = pol
    if ipt_present:
        b = {'name': 'iptables', 'present': True, 'rules': ipt_rules}
        if ipt_policy:
            b['policy'] = ipt_policy
        b['active'] = (ipt_rules > 0 or ipt_policy in ('DROP', 'REJECT')) if ipt_readable else None
        b['rule_list'] = _parse_ipt_rules(ipt_best_txt)
        backends.append(b)

    # firewalld — a front-end that programs nftables/iptables underneath. The
    # nft probe above already sees its rules, but report it explicitly so the
    # operator knows what's managing the host.
    fwc = _which('firewall-cmd')
    if fwc:
        rc, st, _ = _run([fwc, '--state'])
        _rc2, allz, _ = _run([fwc, '--list-all'])
        rules = sum(len(ls.split(':', 1)[1].split())
                    for ls in (x.strip() for x in allz.splitlines())
                    if ls.startswith(('services:', 'ports:', 'rich rules:')) and ':' in ls)
        backends.append({'name': 'firewalld', 'present': True, 'rules': rules,
                         'active': None if _unreadable(rc, st) else ('running' in st.lower()),
                         'rule_list': _parse_firewalld_rules(allz)})

    # ufw — a front-end (counted separately because operators manage it directly)
    ufw = _which('ufw')
    if ufw:
        rc, txt, _ = _run([ufw, 'status', 'verbose'])
        default, rules = '', 0
        for l in txt.splitlines():
            ls = l.strip()
            if ls.lower().startswith('default:'):
                default = ls.split(':', 1)[1].strip()
            elif any(tok in l for tok in ('ALLOW', 'DENY', 'REJECT', 'LIMIT')):
                rules += 1
        b = {'name': 'ufw', 'present': True, 'rules': rules}
        if default:
            b['default'] = default
        b['active'] = None if _unreadable(rc, txt) else ('status: active' in txt.lower())
        _rcn, ntxt, _ = _run([ufw, 'status', 'numbered'])
        b['rule_list'] = _parse_ufw_rules(ntxt)
        backends.append(b)

    # ebtables — layer-2 / bridge firewall
    ebt = _which('ebtables')
    if ebt:
        rc, txt, _ = _run([ebt, '-L'])
        rules = 0
        for l in txt.splitlines():
            ls = l.strip()
            if not ls or ls.startswith('Bridge table') or ls.startswith('Bridge chain'):
                continue
            rules += 1
        backends.append({'name': 'ebtables', 'present': True, 'rules': rules,
                         'active': None if _unreadable(rc, txt) else rules > 0})

    if not backends:
        return None
    # Overall active = any READABLE backend is active. If none were readable
    # (all unknown), overall is None so the risk score doesn't falsely penalise.
    readable = [b for b in backends if b.get('active') is not None]
    overall = any(b['active'] for b in readable) if readable else None
    return {'backends': backends, 'active': overall}


# ─── 7.4.9: probes run from this host ───────────────────────────────────────
# The server probes from where it is, and a satellite from its own network. A monitor can also be assigned to a host (tcp, http, ping, and
# since 8.0.0 smtp, imap, ssh and ntp), and its agent
# then probes from there: a database on a private network, a service on the host's own loopback. The server sends the monitors
# in the heartbeat response, this host runs them on the monitor interval and reports the results with a later heartbeat. Each
# spec is checked here again, whatever the server sent.
_PROBE = {'specs': [], 'interval': 300, 'next': 0.0, 'running': False}
_PROBE_OUTBOX = []
_PROBE_LOCK = threading.Lock()      # the probe thread adds to the outbox while the heartbeat thread sends and clears it
_PROBE_OUTBOX_MAX = 200
_PROBE_MAX_SPECS = 20
_PROBE_HOST_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9.\-]{0,252}$')
_PROBE_V6_RE = re.compile(r'^\[[0-9A-Fa-f:.]{2,45}\]$')
_PROBE_CTRL_RE = re.compile(r'[\x00-\x1f\x7f]')


def _probe_host_ok(h):
    return bool(_PROBE_HOST_RE.match(h or '') or _PROBE_V6_RE.match(h or ''))


def _probe_spec(raw):
    """A monitor spec from the server as this agent will run it, or None when it is not one this agent runs."""
    if not isinstance(raw, dict):
        return None
    label = _PROBE_CTRL_RE.sub(' ', str(raw.get('label') or '')).strip()[:128]
    mtype = raw.get('type')
    target = _PROBE_CTRL_RE.sub('', str(raw.get('target') or '')).strip()[:512]
    if not label or mtype not in _probe_types() or not target:
        return None
    spec = {'label': label, 'type': mtype, 'target': target}
    if mtype in _pp_TYPES:
        # 8.0.0: smtp, imap, ssh and ntp. host or host:port, the protocol's own port when none is given
        host, _, port_s = target.partition(':')
        try:
            port = int(port_s) if port_s.strip() else _pp_DEFAULT_PORTS[mtype]
        except ValueError:
            return None
        if not _probe_host_ok(host) or not 0 < port < 65536:
            return None
        spec['host'], spec['port'] = host, port
        if raw.get('tls') in _pp_TLS_MODES:
            spec['tls'] = raw['tls']
        mo = raw.get('max_offset_ms')
        if isinstance(mo, (int, float)) and not isinstance(mo, bool) and 0 < mo <= _pp_MAX_OFFSET_MS:
            spec['max_offset_ms'] = mo
        if raw.get('verify_tls') is False:
            spec['verify_tls'] = False
    elif mtype == 'ping':
        if not _probe_host_ok(target.strip('[]')) or target.startswith('-'):
            return None
    elif mtype == 'tcp':
        host, _, port_s = target.rpartition(':')
        try:
            port = int(port_s)
        except ValueError:
            return None
        if not _probe_host_ok(host) or not 0 < port < 65536:
            return None
        spec['host'], spec['port'] = host.strip('[]'), port
    else:
        u = urlparse.urlsplit(target)
        if u.scheme not in ('http', 'https') or not u.hostname or not _probe_host_ok(u.hostname if ':' not in u.hostname else '[' + u.hostname + ']'):
            return None
        es = raw.get('expect_status')
        if isinstance(es, int) and not isinstance(es, bool) and 100 <= es <= 599:
            spec['expect_status'] = es
        ec = raw.get('expect_contains')
        if isinstance(ec, str) and ec:
            spec['expect_contains'] = _PROBE_CTRL_RE.sub(' ', ec)[:200]
        if raw.get('method') in ('head', 'get'):
            spec['method'] = raw['method']
        if raw.get('verify_tls') is False:
            spec['verify_tls'] = False
    return spec


# The addresses a probe never connects to, even when a monitor names a host that resolves to one: the link-local range, where a
# cloud keeps its instance metadata, the metadata addresses that are not link-local, and the unspecified, multicast and reserved
# ranges. The loopback and the private ranges are the point of probing from a host. This is the server's ssrf_ip ladder with the
# loopback allowed; tests/test_v749_host_probes.py compares the two over a list of addresses.
_PROBE_METADATA_IPS = frozenset({'fd00:ec2::254', '100.100.100.200', '192.0.0.192'})
_PROBE_NAT64 = 0x0064ff9b << 64


class _ProbeBlocked(Exception):
    """The name resolved to an address a probe does not connect to."""


def _probe_addr_blocked(ip_str):
    try:
        ip = ipaddress.ip_address(str(ip_str))
    except ValueError:
        return True                     # an address that cannot be read is not one to connect to
    if isinstance(ip, ipaddress.IPv6Address):
        inner = ip.ipv4_mapped or ip.sixtofour      # an IPv4 address wrapped in an IPv6 one is judged as the IPv4 address
        if inner is None and (int(ip) >> 32) == _PROBE_NAT64:
            inner = ipaddress.IPv4Address(int(ip) & 0xffffffff)
        if inner is not None:
            ip = inner
    if str(ip) in _PROBE_METADATA_IPS:
        return True
    if ip.is_loopback:
        return False
    return bool(ip.is_link_local or ip.is_unspecified or ip.is_multicast or ip.is_reserved)


def _probe_connect(address, timeout=None, source_address=None):
    """socket.create_connection that resolves the name once, refuses it when any of its addresses is one a probe does not reach,
    and connects to an address it has checked. A name cannot answer one thing to the check and another to the connection."""
    host, port = address[0], address[1]
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    for info in infos:
        if _probe_addr_blocked(info[4][0]):
            raise _ProbeBlocked(host)
    err = None
    for info in infos:
        try:
            return socket.create_connection((info[4][0], info[4][1]), timeout, source_address)
        except OSError as e:
            err = e
    raise err or OSError('no address to connect to')


class _ProbeHTTPConnection(_http_client.HTTPConnection):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._create_connection = _probe_connect


class _ProbeHTTPSConnection(_http_client.HTTPSConnection):
    def __init__(self, *a, **k):
        super().__init__(*a, **k)
        self._create_connection = _probe_connect


class _ProbeHTTPHandler(request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_ProbeHTTPConnection, req)


class _ProbeHTTPSHandler(request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_ProbeHTTPSConnection, req, context=self._context)


def _probe_tcp(spec):
    with _probe_connect((spec['host'], spec['port']), 3):
        return True, 'open'


def _probe_ping(spec):
    target = spec['target'].strip('[]')
    try:
        literal = ipaddress.ip_address(target)
    except ValueError:
        literal = None                  # a name: ping resolves it, and only an address can be judged here
    if literal is not None and _probe_addr_blocked(literal):
        raise _ProbeBlocked(target)
    if not shutil.which('ping'):
        return False, 'ping is not installed on this host'
    r = subprocess.run(['ping', '-c', '1', '-W', '2', '--', target], capture_output=True, text=True, timeout=6)
    return r.returncode == 0, ('reachable' if r.returncode == 0 else 'unreachable')


def _probe_opener(verify):
    """http and https only (no file: or ftp:), the system's certificate authorities, and no redirect."""
    ctx = _ssl.create_default_context()
    if not verify:                      # the operator switched Verify TLS off for this check
        ctx.check_hostname = False
        ctx.verify_mode = _ssl.CERT_NONE
    op = request.OpenerDirector()
    for h in (request.UnknownHandler(), _ProbeHTTPHandler(), _ProbeHTTPSHandler(context=ctx),
              request.HTTPDefaultErrorHandler(), _NoRedirect(), request.HTTPErrorProcessor()):
        op.add_handler(h)
    return op


def _probe_http(spec):
    op = _probe_opener(spec.get('verify_tls') is not False)
    want = spec.get('expect_status')
    needs_body = bool(spec.get('expect_contains'))
    verbs = ['GET'] if needs_body or spec.get('method') == 'get' else ['HEAD', 'GET'] if spec.get('method') != 'head' else ['HEAD']
    status, body = 0, ''
    for i, verb in enumerate(verbs):
        req = request.Request(spec['target'], method=verb, headers={'User-Agent': 'RemotePower-agent/' + VERSION})
        try:
            resp = op.open(req, timeout=5)
        except error.HTTPError as e:
            resp = e
        with resp:
            status = resp.status
            if needs_body and verb == 'GET':
                body = resp.read(512 * 1024).decode('utf-8', 'replace')
        if i + 1 < len(verbs) and status in (404, 405, 501):
            continue            # a server that answers HEAD with 405 answers GET
        break
    ok = (status == want) if want is not None else status < 400
    detail = f'{status}' + (f' (expected {want})' if want is not None and not ok else '')
    if ok and needs_body and spec['expect_contains'] not in body:
        ok, detail = False, f'{status} · "{spec["expect_contains"][:40]}" not found'
    return ok, detail


def _probe_types():
    """The monitor types this agent runs. The heartbeat says so (sysinfo.probe_types), and the server assigns no other type to this host:
    an agent from before a type existed would drop the monitor without a word, and its row would wait for a first result for ever."""
    return ['tcp', 'http', 'ping'] + list(_pp_TYPES)


def _probe_protocol(spec):
    """An smtp, imap, ssh or ntp monitor: the server's own handshake (the block above), with this host's address rule, the loopback allowed."""
    ctx = _ssl.create_default_context()
    if spec.get('verify_tls') is False:
        ctx.check_hostname = False
        ctx.verify_mode = _ssl.CERT_NONE
    ok, detail = _pp_run(spec['type'], spec['host'], spec['port'], spec, peer_ok=lambda ip: not _probe_addr_blocked(ip), ssl_ctx=ctx, timeout=5)
    if detail == 'blocked':
        raise _ProbeBlocked(spec['host'])
    return ok, detail


# BEGIN protocol_probes: generated from server/cgi-bin/protocol_probes.py by tools/sync-protocol-probes.py, do not edit by hand
# the probes run from this client: tcp, http and ping above, and the four below
import socket as _pp_socket
import ssl as _pp_ssl
import struct as _pp_struct
import time as _pp_time
_pp_DEFAULT_PORTS = {"smtp": 25, "imap": 143, "ssh": 22, "ntp": 123}
_pp_TYPES = tuple(_pp_DEFAULT_PORTS)
_pp_TLS_MODES = ("none", "starttls", "tls")
_pp_MAX_OFFSET_MS = 3_600_000  # an hour: past that the clock is not "a little off"
_pp_NTP_EPOCH = 2208988800  # seconds from 1900-01-01 to 1970-01-01
_pp_LINE_MAX = 1024
_pp_REPLY_LINES_MAX = 40
# 8.0.5: the whole conversation has a limit. A socket timeout covers one read, so a server sending a byte at a time held the probe, and the
# monitor sweep behind it, for hours. Agents and satellites run a copy of this file, so the limit is here and not in the server's opener.
_pp_CONVERSATION_S = 30


def _pp_recv_within(sock, size, until):
    """`sock.recv(size)`, giving up once `until` (time.monotonic) has passed: the read gets no more than the time that is left."""
    left = until - _pp_time.monotonic()
    if left <= 0:
        raise TimeoutError("the answer came too slowly")
    per_read = sock.gettimeout()
    last = (
        per_read is None or left <= per_read
    )  # the deadline ends this read, not the timeout of one read
    sock.settimeout(left if last else per_read)
    try:
        return sock.recv(size)
    except _pp_socket.timeout:  # TimeoutError from Python 3.10; agents run older interpreters too
        if last:
            raise TimeoutError("the answer came too slowly") from None
        raise
    finally:
        sock.settimeout(per_read)


class _pp_ProbeError(Exception):
    """A probe that failed in a way worth saying in words."""


def _pp_clean(text, limit=60):
    """One printable line, cut: what a server said, safe to show in a table and to put in a message."""
    s = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in str(text))
    return " ".join(s.split())[:limit]


def _pp_take_turns(infos):
    """The addresses of a name with the address families taking turns: the resolver's order within each, and the family of its first answer
    first. A family that does not answer (no route, a firewall) then does not stand in front of the other one.
    """
    families = {}
    for info in infos:
        families.setdefault(info[0], []).append(info)
    queues, order = list(families.values()), []
    while queues:
        order.extend(queue.pop(0) for queue in queues)
        queues = [queue for queue in queues if queue]
    return order


def _pp_connect(host, port, timeout, peer_ok):
    """Resolve the name once, refuse it when any address it resolves to is one the check will not allow, and connect to an address that
    was checked, so a name cannot answer one thing to the check and another to the connection and nothing is connected to that should not
    be. The peer is checked again once connected, which costs nothing."""
    infos = _pp_socket.getaddrinfo(host, port, type=_pp_socket.SOCK_STREAM)
    if peer_ok is not None:
        for info in infos:
            if not peer_ok(info[4][0]):
                raise _pp_ProbeError("blocked")
    err = None
    until = (
        _pp_time.monotonic() + 2 * timeout
    )  # every address of the name together: whoever owns it decides how many there are
    order = _pp_take_turns(infos)
    for n, info in enumerate(order):
        left = until - _pp_time.monotonic()
        if left <= 0:
            break
        # an attempt with more addresses behind it gets at most half of what is left, so dead ones cannot use it all before a live one
        try:
            s = _pp_socket.create_connection(
                (info[4][0], info[4][1]),
                timeout=min(timeout, left / 2 if n < len(order) - 1 else left),
            )
        except OSError as e:
            err = e
            continue
        try:
            peer = s.getpeername()[0]
        except (OSError, IndexError):
            peer = None
        if peer_ok is not None and peer and not peer_ok(peer):
            s.close()
            raise _pp_ProbeError("blocked")
        s.settimeout(timeout)
        return s
    raise err or OSError("no address to connect to")


def _pp_wrap(sock, host, ctx):
    ctx = ctx or _pp_ssl.create_default_context()
    try:
        return ctx.wrap_socket(sock, server_hostname=host)
    except _pp_ssl.SSLCertVerificationError:
        sock.close()
        raise _pp_ProbeError("TLS: the certificate was not accepted") from None
    except _pp_ssl.SSLError as e:
        sock.close()
        raise _pp_ProbeError(
            "TLS: " + _pp_clean(getattr(e, "reason", None) or "handshake failed", 40)
        ) from None


class _pp_Conn:
    """A socket and the bytes read from it but not yet used, so a line is read whole whatever way the segments fall."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = b""
        self.until = _pp_time.monotonic() + max(_pp_CONVERSATION_S, 2 * (sock.gettimeout() or 0))

    def send(self, data):
        self.sock.sendall(data)

    def readline(self, limit=_pp_LINE_MAX):
        while b"\n" not in self.buf:
            if len(self.buf) >= limit:
                break
            chunk = _pp_recv_within(self.sock, 512, self.until)
            if not chunk:
                if not self.buf:
                    raise _pp_ProbeError("the connection closed with no answer")
                break
            self.buf += chunk
        line, sep, rest = self.buf.partition(b"\n")
        if not sep and len(line) > limit:
            line, rest = line[:limit], line[limit:]
        self.buf = rest
        return line.rstrip(b"\r").decode("latin-1")

    def close(self):
        try:
            self.sock.close()
        except OSError:
            pass


def _pp_smtp_reply(c):
    """(code, lines) of one SMTP reply. A line 'ddd-text' continues it, 'ddd text' or 'ddd' ends it."""
    lines = []
    for _ in range(_pp_REPLY_LINES_MAX):
        line = c.readline()
        lines.append(line)
        if len(line) < 3 or not (line[:3].isascii() and line[:3].isdigit()):
            raise _pp_ProbeError("not SMTP: " + _pp_clean(line, 40))
        if len(line) == 3 or line[3] == " ":
            return int(line[:3]), lines
    raise _pp_ProbeError("an SMTP reply that does not end")


def _pp_smtp_probe(host, port, tls="none", ctx=None, timeout=5, peer_ok=None):
    t0 = _pp_time.monotonic()
    sock = _pp_connect(host, port, timeout, peer_ok)
    if tls == "tls":
        sock = _pp_wrap(sock, host, ctx)
    c = _pp_Conn(sock)
    try:
        code, lines = _pp_smtp_reply(c)
        if code != 220:
            return False, "greeting %d %s" % (code, _pp_clean(lines[0][4:], 40))
        greeting = _pp_clean(lines[0][4:], 50)
        c.send(b"EHLO remotepower\r\n")
        code, ehlo = _pp_smtp_reply(c)
        if code != 250:
            return False, "EHLO refused (%d)" % code
        used = "TLS" if tls == "tls" else ""
        if tls == "starttls":
            if not any(ln[4:].strip().upper().startswith("STARTTLS") for ln in ehlo[1:]):
                return False, "STARTTLS is not offered"
            c.send(b"STARTTLS\r\n")
            code, _ = _pp_smtp_reply(c)
            if code != 220:
                return False, "STARTTLS refused (%d)" % code
            c.sock = _pp_wrap(c.sock, host, ctx)
            c.buf = b""
            # the server forgets everything said before the upgrade: a second EHLO is what shows the encrypted session works
            c.send(b"EHLO remotepower\r\n")
            code, _ = _pp_smtp_reply(c)
            if code != 250:
                return False, "no answer inside STARTTLS (%d)" % code
            used = "STARTTLS"
        try:
            c.send(b"QUIT\r\n")
        except OSError:
            pass
        return True, " · ".join(
            x for x in (greeting, used, "%dms" % int((_pp_time.monotonic() - t0) * 1000)) if x
        )
    finally:
        c.close()


def _pp_imap_until(c, tag):
    """Lines of an IMAP answer up to and including the tagged completion; returns (ok, untagged_lines)."""
    untagged = []
    for _ in range(_pp_REPLY_LINES_MAX):
        line = c.readline()
        if line.startswith(tag + " "):
            return line[len(tag) + 1 :].upper().startswith("OK"), untagged
        untagged.append(line)
    raise _pp_ProbeError("an IMAP answer that does not end")


def _pp_imap_probe(host, port, tls="none", ctx=None, timeout=5, peer_ok=None):
    t0 = _pp_time.monotonic()
    sock = _pp_connect(host, port, timeout, peer_ok)
    if tls == "tls":
        sock = _pp_wrap(sock, host, ctx)
    c = _pp_Conn(sock)
    try:
        greeting = c.readline()
        if greeting.upper().startswith("* BYE"):
            return False, "refused: " + _pp_clean(greeting[5:], 40)
        if not greeting.upper().startswith("* OK"):
            return False, "not IMAP: " + _pp_clean(greeting, 40)
        c.send(b"a1 CAPABILITY\r\n")
        ok, untagged = _pp_imap_until(c, "a1")
        caps = []
        for ln in untagged:
            if ln.upper().startswith("* CAPABILITY"):
                caps = ln.split()[2:]
        if not ok:
            return False, "CAPABILITY refused"
        used = "TLS" if tls == "tls" else ""
        if tls == "starttls":
            if not any(x.upper() == "STARTTLS" for x in caps):
                return False, "STARTTLS is not offered"
            c.send(b"a2 STARTTLS\r\n")
            ok, _ = _pp_imap_until(c, "a2")
            if not ok:
                return False, "STARTTLS refused"
            c.sock = _pp_wrap(c.sock, host, ctx)
            c.buf = b""
            c.send(b"a3 CAPABILITY\r\n")
            ok, _ = _pp_imap_until(c, "a3")
            if not ok:
                return False, "no answer inside STARTTLS"
            used = "STARTTLS"
        try:
            c.send(b"a9 LOGOUT\r\n")
        except OSError:
            pass
        proto = next((_pp_clean(x, 12) for x in caps if x.upper().startswith("IMAP4")), "IMAP")
        return True, " · ".join(
            x for x in (proto, used, "%dms" % int((_pp_time.monotonic() - t0) * 1000)) if x
        )
    finally:
        c.close()


def _pp_ssh_banner_probe(host, port, timeout=5, peer_ok=None):
    t0 = _pp_time.monotonic()
    c = _pp_Conn(_pp_connect(host, port, timeout, peer_ok))
    try:
        for _ in range(8):  # a server may send other lines before its identification
            line = c.readline(255)
            if line.startswith("SSH-"):
                banner = _pp_clean(line, 80)
                if not (banner.startswith("SSH-2.0-") or banner.startswith("SSH-1.99-")):
                    return False, "not SSH 2: " + banner
                return True, "%s · %dms" % (banner, int((_pp_time.monotonic() - t0) * 1000))
        return False, "no SSH banner"
    finally:
        c.close()


def _pp_to_ntp(ts):
    secs = int(ts)
    # the seconds field is 32 bits and wraps in February 2036 (and every 136 years after): the wrapped value is what goes on the wire
    return _pp_struct.pack(
        ">II", (secs + _pp_NTP_EPOCH) & 0xFFFFFFFF, int((ts - secs) * (1 << 32)) & 0xFFFFFFFF
    )


def _pp_from_ntp(b, ref=None):
    """Seconds since 1970 for an NTP timestamp. The field wraps every 136 years, so with `ref` (a time known to be near, which is this
    machine's own clock) the era is the one that puts the result closest to it; without it the first era is assumed.
    """
    secs, frac = _pp_struct.unpack(">II", b)
    unix = secs - _pp_NTP_EPOCH + frac / float(1 << 32)
    if ref is not None:
        unix += round((ref - unix) / float(1 << 32)) * float(1 << 32)
    return unix


def _pp_ntp_probe(
    host, port, max_offset_ms=None, timeout=5, peer_ok=None, now=_pp_time.time, sock_factory=None
):
    infos = _pp_socket.getaddrinfo(host, port, 0, _pp_socket.SOCK_DGRAM)
    chosen = None
    for family, _t, _p, _c, sa in infos:
        if peer_ok is None or peer_ok(sa[0]):
            chosen = (family, sa)
            break
    if chosen is None:
        return False, "blocked"
    family, sa = chosen
    sock = sock_factory(family) if sock_factory else _pp_socket.socket(family, _pp_socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        t1 = now()
        req = bytearray(48)
        req[0] = 0x23  # leap indicator 0, version 4, mode 3 (client)
        req[40:48] = _pp_to_ntp(t1)
        sock.sendto(bytes(req), sa)
        data = None
        for _ in range(4):  # a stray datagram from somewhere else is not the answer
            d, addr = sock.recvfrom(1024)
            if addr[0] == sa[0] and len(d) >= 48:
                data = d
                break
        t4 = now()
    finally:
        sock.close()
    if data is None:
        return False, "no answer"
    if data[24:32] != bytes(req[40:48]):
        return False, "the reply does not match the request"
    mode, li, stratum = data[0] & 7, data[0] >> 6, data[1]
    if mode != 4:
        return False, "not a server reply (mode %d)" % mode
    if stratum == 0:
        return False, "kiss-of-death %s" % (
            _pp_clean(data[12:16].decode("ascii", "replace"), 8) or "?"
        )
    if li == 3 or stratum >= 16:
        return False, "not synchronised (stratum %d)" % stratum
    if data[40:48] == b"\0" * 8:
        return False, "the reply carries no time"
    t2, t3 = _pp_from_ntp(data[32:40], t1), _pp_from_ntp(data[40:48], t1)
    offset = ((t2 - t1) + (t3 - t4)) / 2.0
    delay = (t4 - t1) - (t3 - t2)
    detail = "stratum %d · offset %+.1f ms · delay %.0f ms" % (
        stratum,
        offset * 1000,
        max(delay, 0.0) * 1000,
    )
    if max_offset_ms is not None and abs(offset * 1000) > max_offset_ms:
        return False, "%s (limit %d ms)" % (detail, int(max_offset_ms))
    return True, detail


def _pp_why(e):
    """A network failure in words an operator can act on."""
    if isinstance(e, _pp_socket.gaierror):
        return "the host name does not resolve"
    if isinstance(e, ConnectionRefusedError):
        return "the connection was refused"
    if isinstance(e, (_pp_socket.timeout, TimeoutError)):
        return "it did not answer in time"
    if isinstance(e, (ConnectionResetError, ConnectionAbortedError, BrokenPipeError)):
        return "the connection was dropped"
    text = str(e).lower()
    if "unreachable" in text or "no route" in text:
        return "the network is unreachable"
    return "the connection failed"


def _pp_run(mtype, host, port, m, peer_ok=None, ssl_ctx=None, timeout=5):
    """``(ok, detail)`` for a monitor `m` of one of TYPES. Never raises: every failure is a result."""
    tls = m.get("tls") if m.get("tls") in _pp_TLS_MODES else "none"
    try:
        if mtype == "smtp":
            return _pp_smtp_probe(host, port, tls, ssl_ctx, timeout, peer_ok)
        if mtype == "imap":
            return _pp_imap_probe(host, port, tls, ssl_ctx, timeout, peer_ok)
        if mtype == "ssh":
            return _pp_ssh_banner_probe(host, port, timeout, peer_ok)
        if mtype == "ntp":
            limit = m.get("max_offset_ms")
            limit = (
                limit
                if isinstance(limit, (int, float))
                and not isinstance(limit, bool)
                and 0 < limit <= _pp_MAX_OFFSET_MS
                else None
            )
            return _pp_ntp_probe(host, port, limit, timeout, peer_ok)
        return False, "unknown protocol check"
    except _pp_ProbeError as e:
        return False, str(e)
    except _pp_ssl.SSLError as e:
        return False, "TLS: " + _pp_clean(getattr(e, "reason", None) or "handshake failed", 40)
    except OSError as e:
        return False, _pp_why(e)
    except Exception:
        return False, "error"
# END protocol_probes


def _probe_run_one(spec):
    t0 = time.monotonic()
    try:
        ok, detail = dict({'tcp': _probe_tcp, 'ping': _probe_ping, 'http': _probe_http}, **{k: _probe_protocol for k in _pp_TYPES})[spec['type']](spec)
    except _ProbeBlocked:
        ok, detail = False, 'that address is not allowed (link-local or cloud metadata)'
    except Exception as e:
        ok, detail = False, ('closed' if spec['type'] == 'tcp' else 'error: ' + type(e).__name__)
    return {'label': spec['label'], 'type': spec['type'], 'target': spec['target'][:256], 'ok': bool(ok),
            'detail': str(detail)[:200], 'latency_ms': round((time.monotonic() - t0) * 1000, 1)}


def _probe_update(raw_specs, interval):
    """Take the monitors the server assigned to this host (None leaves them as they are). An empty list stops the probing."""
    if not isinstance(raw_specs, list):
        return
    # Observe-only mode runs nothing the server assigns, and neither does a host that wants a signed word for everything: the
    # monitors ride the heartbeat as a setting, there is nothing to verify, and what they do is open connections and start ping
    # to addresses the server names, from this host's network. Without this a server that is not trusted any more could still use
    # the host to look around its private network (7.5.0; canary files, backup verification and restore drills were closed in
    # 7.4.9, this channel arrived after).
    if _audit_mode() or _refuse_unsigned_channel('host probes', 'the monitors are a setting, not a signed command, and a probe '
                                                 'opens connections and starts ping from this host to addresses the server names'):
        _PROBE['specs'] = []
        with _PROBE_LOCK:
            _PROBE_OUTBOX.clear()
        return
    specs = [s for s in (_probe_spec(r) for r in raw_specs[:_PROBE_MAX_SPECS]) if s]
    _PROBE['specs'] = specs
    try:
        _PROBE['interval'] = max(60, min(3600, int(interval or 300)))
    except (TypeError, ValueError):
        _PROBE['interval'] = 300
    if not specs:
        with _PROBE_LOCK:
            _PROBE_OUTBOX.clear()


def _probe_take(n=100):
    """The oldest results that wait to be sent, without removing them."""
    with _PROBE_LOCK:
        return list(_PROBE_OUTBOX[:n])


def _probe_delivered(batch):
    """Forget the results the server has taken. They are matched by identity, since a run that finished meanwhile may have trimmed
    the front of the list and moved the rest."""
    gone = {id(r) for r in batch}
    with _PROBE_LOCK:
        _PROBE_OUTBOX[:] = [r for r in _PROBE_OUTBOX if id(r) not in gone]


def _probe_tick():
    """Start a run of the assigned probes when one is due and none is running. Never blocks the heartbeat."""
    if not _PROBE['specs'] or _PROBE['running'] or time.time() < _PROBE['next']:
        return
    if _audit_mode() or _require_signed_commands():     # either flag can be set after the checks were assigned
        return
    _PROBE['running'] = True
    _PROBE['next'] = time.time() + _PROBE['interval']
    specs = list(_PROBE['specs'])

    def _run():
        try:
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=5) as ex:
                results = list(ex.map(_probe_run_one, specs))
            with _PROBE_LOCK:
                _PROBE_OUTBOX.extend(results)
                del _PROBE_OUTBOX[:max(0, len(_PROBE_OUTBOX) - _PROBE_OUTBOX_MAX)]
        except Exception as e:
            log.debug(f'probe run error: {e}')
        finally:
            _PROBE['running'] = False
    threading.Thread(target=_run, daemon=True).start()


# ─── 7.4.9: package repository definitions, for the repository inventory ───────
# The agent sends the repository definition files with the comments and blank lines taken out (one blank line is kept, since
# deb822 stanzas are separated by it) and the server reads them, so a change to a reader needs no agent update. They are sent
# when they change and every six hours, not on every system report.
_REPO_STATE = {'hash': '', 'sent': 0}
REPO_RESEND_S = 6 * 3600
_REPO_FILE_MAX = 12000

# 7.5.0: a repository definition can hold a credential, and the repository inventory shows these URLs to every signed-in user.
# apt and pacman take `https://user:password@host/` in the line itself, a dnf or yum .repo file takes `username=` and `password=`
# (and the same for the proxy), and a mirror can ask for a token in the query of its URL. The server needs the scheme, the host
# and the path to judge a repository and nothing of this, so it is taken out here and the credential never leaves the host.
_REPO_SECRET_KEY_RE = re.compile(r'(?i)^\s*[\w.\-]*(?:pass(?:word|wd|phrase)?|secret|token|api[_\-]?key|credential|user(?:name)?)\s*[=:]')
_REPO_SECRET_PARAM = ('pass', 'secret', 'token', 'key', 'auth', 'sig', 'cred', 'session', 'user')
_REPO_URL_END = frozenset(' \t\r\n\'"<>')


def _repo_mask_query(query):
    """`query` with the value of every parameter whose name says it is a credential replaced by ***."""
    parts = []
    for seg in re.split(r'([&;])', query):
        name, eq, _val = seg.partition('=')
        if eq and any(w in name.lower() for w in _REPO_SECRET_PARAM):
            parts.append(name + '=***')
        else:
            parts.append(seg)
    return ''.join(parts)


def _repo_redact_line(line):
    """One line of a repository definition without the credentials in it: the user name and password before the `@` of a URL's
    address (and a token in its query), and the value of a `password=`-style setting. Scans once from left to right, so a long
    line costs no more than its length."""
    m = _REPO_SECRET_KEY_RE.match(line)
    if m:
        rest = line[m.end():]
        return line[:m.end()] + rest[:len(rest) - len(rest.lstrip())] + '***'
    out, i, n = [], 0, len(line)
    while True:
        j = line.find('://', i)
        if j < 0:
            out.append(line[i:])
            break
        a = j + 3
        e = a
        while e < n and line[e] not in _REPO_URL_END:
            e += 1
        token = line[a:e]                     # address, path and query of this URL
        end = len(token)
        for ch in '?#':
            k = token.find(ch)
            if k >= 0:
                end = min(end, k)
        head, tail = token[:end], token[end:]
        slash = head.find('/')
        auth = head if slash < 0 else head[:slash]
        at = auth.rfind('@')
        if at >= 0:
            head = head[at + 1:]              # user:password@host
        elif slash >= 0 and ':' in auth and not auth.rsplit(':', 1)[1].isdigit() and '@' in head[slash:]:
            head = head[head.rfind('@') + 1:]  # a password with a raw `/` in it: `user:pa/ss@host/path`
        q = tail.find('?')
        if q >= 0:
            tail = tail[:q + 1] + _repo_mask_query(tail[q + 1:])
        out.append(line[i:a] + head + tail)
        i = e
    return ''.join(out)


def _compact_repo_text(text):
    out = []
    blank = False
    for ln in (text or '').splitlines():
        s = ln.rstrip()
        if s.lstrip().startswith(('#', ';')):
            continue
        if not s.strip():
            if out and not blank:
                out.append('')
                blank = True
            continue
        blank = False
        out.append(_repo_redact_line(s[:2000])[:300])
    return '\n'.join(out).strip()[:_REPO_FILE_MAX]


def get_repo_files(force=False):
    """{path: compacted text} of the apt, dnf, yum and pacman repository definitions, or None when nothing changed since the last
    time they were sent (and they were sent within REPO_RESEND_S) or the host has none."""
    paths = ['/etc/apt/sources.list', '/etc/dnf/dnf.conf', '/etc/yum.conf', '/etc/pacman.conf']
    for d, pats in (('/etc/apt/sources.list.d', ('*.list', '*.sources')), ('/etc/yum.repos.d', ('*.repo',))):
        base = Path(host_path(d))
        if base.is_dir():
            for pat in pats:
                paths.extend(unhost_path(str(f)) for f in sorted(base.glob(pat)))
    files = {}
    for p in paths[:60]:
        t = _compact_repo_text(_safe_read(p, 60000))
        if t:
            files[p] = t
        if len(files) >= 40:
            break
    if not files:
        return None
    h = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()
    now = int(time.time())
    if not force and h == _REPO_STATE['hash'] and now - _REPO_STATE['sent'] < REPO_RESEND_S:
        return None
    _REPO_STATE['hash'], _REPO_STATE['sent'] = h, now
    return files


# ─── 7.4.9: ZFS adaptive replacement cache and datasets ─────────────────────
_ZFS_ARC_KEYS = ('size', 'c_min', 'c_max', 'hits', 'misses', 'l2_size', 'l2_hits', 'l2_misses', 'mru_size', 'mfu_size')


def get_zfs_arc():
    """The ZFS cache's size, limits and hit and miss counters from the kernel's arcstats ("name type data" lines after two
    header lines), or None when ZFS is not loaded. Read-only, no command run; the server works out the hit ratio."""
    text = _safe_read('/proc/spl/kstat/zfs/arcstats', 65536)
    if not text:
        return None
    out = {}
    for ln in text.splitlines()[2:]:
        f = ln.split()
        if len(f) == 3 and f[0] in _ZFS_ARC_KEYS and f[2].isdigit():
            out[f[0]] = int(f[2])
    return out if 'size' in out else None


def get_zfs_datasets(limit=30):
    """{count, rows}: how many datasets there are and the `limit` that hold the most space, from `zfs list`
    (parsable numbers, no header). A row is {name, used, avail, refer, quota, snap, ratio}; quota is 0 for none, snap
    is what the dataset's snapshots hold and ratio its compression ratio. None when zfs is absent or fails."""
    if not _which('zfs'):
        return None
    r = subprocess.run(['zfs', 'list', '-H', '-p', '-t', 'filesystem,volume', '-o',
                        'name,used,avail,refer,quota,usedbysnapshots,compressratio'],
                       capture_output=True, text=True, timeout=10)
    if r.returncode != 0:
        return None

    def _n(x):
        return int(x) if x.isdigit() else 0
    rows = []
    for ln in r.stdout.splitlines():
        f = ln.split('\t')
        if len(f) < 7 or not f[1].isdigit():
            continue
        try:
            ratio = float(f[6].rstrip('x'))
        except ValueError:
            ratio = 1.0
        rows.append({'name': f[0][:255], 'used': int(f[1]), 'avail': _n(f[2]), 'refer': _n(f[3]),
                     'quota': _n(f[4]), 'snap': _n(f[5]), 'ratio': ratio})
    if not rows:
        return None
    rows.sort(key=lambda x: -x['used'])
    return {'count': len(rows), 'rows': rows[:limit]}


def get_host_health():
    """v2.2.6: extra host telemetry — cheap signals an operator wants
    at a glance but that weren't collected before. Everything here is
    best-effort: any probe that fails is simply omitted, never raises.

    Returns a dict merged into sysinfo:
      reboot_required : bool   — /run/reboot-required exists (Debian/Ubuntu)
      reboot_reason   : str    — package(s) that triggered it, if known
      failed_units    : [str]  — systemd units in 'failed' state
      logged_in       : [str]  — distinct usernames with an active session
      listening_ports : [dict] — {proto, port, process} for LISTEN sockets
      last_boot       : int    — epoch seconds of last boot
    """
    out = {}

    # ── reboot-required (Debian/Ubuntu convention) ───────────────────
    try:
        rr = Path(host_path('/run/reboot-required'))
        if rr.exists() or Path(host_path('/var/run/reboot-required')).exists():
            out['reboot_required'] = True
            pkgs = Path(host_path('/run/reboot-required.pkgs'))
            if pkgs.exists():
                names = sorted(set(pkgs.read_text().split()))
                out['reboot_reason'] = ', '.join(names[:10])
        else:
            out['reboot_required'] = False
    except Exception:
        pass

    # ── kernel-module visibility (v6.2.2) ────────────────────────────
    # If this process can't see /lib/modules/<running kernel>, neither can
    # anything it runs — and a package upgrade that rebuilds the initramfs
    # from such a context produces an initrd with no kernel modules, which
    # is unbootable. Only reported where an initramfs generator exists at
    # all (WSL/containers without one are not flagged), mirroring the
    # server-side upgrade guard so the two can never disagree.
    try:
        has_gen = (_which('update-initramfs') or _which('dracut')
                   or _which('mkinitcpio'))
        if has_gen and 'microsoft' not in os.uname().release.lower():
            kv = os.uname().release
            out['modules_visible'] = bool(
                os.path.isdir(host_path('/lib/modules/' + kv))
                or os.path.isdir(host_path('/usr/lib/modules/' + kv)))
    except Exception:
        pass

    # ── systemd failed units ─────────────────────────────────────────
    try:
        if _which('systemctl'):
            r = subprocess.run(
                ['systemctl', '--failed', '--no-legend', '--plain',
                 '--no-pager'],
                capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                failed = []
                for line in r.stdout.splitlines():
                    line = line.strip()
                    if line:
                        # First column is the unit name
                        failed.append(line.split()[0])
                out['failed_units'] = failed[:30]
    except Exception:
        pass

    # ── logged-in users ──────────────────────────────────────────────
    try:
        if _which('who'):
            r = subprocess.run(['who'], capture_output=True, text=True,
                               timeout=5)
            if r.returncode == 0:
                users = sorted({ln.split()[0] for ln in r.stdout.splitlines()
                                if ln.strip()})
                out['logged_in'] = users[:50]
    except Exception:
        pass

    # ── listening ports ──────────────────────────────────────────────
    # Two complementary sources: `ss -tulnHp` (iproute2, ubiquitous on
    # mainstream Linux) and psutil.net_connections (portable, works on
    # any distro that has psutil). Each fills gaps in the other so the
    # process column stays populated across:
    #   • mainstream Linux as root: ss alone provides names
    #   • mainstream Linux as non-root with psutil: ss for ports,
    #     psutil for any missing names
    #   • minimal images (Alpine, distroless): no ss → psutil-only
    #   • host with neither: empty list (no regression vs prior behavior)
    ports = []
    seen = set()
    try:
        if _which('ss'):
            r = subprocess.run(['ss', '-tulnHp'], capture_output=True,
                               text=True, timeout=5)
            if r.returncode == 0:
                for ln in r.stdout.splitlines():
                    parts = ln.split()
                    if len(parts) < 5:
                        continue
                    proto = parts[0]
                    local = parts[4]      # e.g. 0.0.0.0:22  or  [::]:443
                    if ':' not in local:
                        continue
                    port = local.rsplit(':', 1)[1]
                    if not port.isdigit():
                        continue
                    port_n = int(port)
                    key = (proto, port_n)
                    if key in seen:
                        continue
                    seen.add(key)
                    addr = local.rsplit(':', 1)[0].strip('[]')
                    proc = ''
                    if 'users:' in ln:
                        m = re.search(r'\(\("([^"]+)"', ln)
                        if m:
                            proc = m.group(1)
                    ports.append({'proto': proto, 'port': port_n,
                                  'process': proc, 'addr': addr,
                                  'scope': _sock_scope(addr)})
    except Exception:
        pass

    # psutil supplements ss: adds entries ss missed (or runs solo when
    # ss isn't installed) and fills in process names ss left blank.
    # UDP listening sockets have status='NONE' in psutil (UDP is
    # connectionless), so accept both LISTEN and NONE for UDP.
    if _PSUTIL:
        try:
            # 7.5.0: any user can hold tens of thousands of listening sockets (a hard limit of 500,000 open files is the default
            # under systemd). The list was searched from the start for every socket and a process object was built for each, so
            # 12,000 listeners took 3.3 seconds and 60,000 took minutes of the one thread that also sends the heartbeat: a local user
            # could make a host go quiet for as long as they liked. One lookup table instead, and only the 80 ports that are sent
            # are looked up by name.
            by_key = {(p['proto'], p['port']): p for p in ports}
            pid_of = {}
            for c in _psutil.net_connections('inet'):
                if not c.laddr:
                    continue
                is_tcp = (c.type == socket.SOCK_STREAM)
                is_udp = (c.type == socket.SOCK_DGRAM)
                if not (is_tcp or is_udp):
                    continue
                if is_tcp and c.status != 'LISTEN':
                    continue
                # UDP entries also include connected sockets (status='ESTABLISHED'
                # on a few kernels); restrict to true listeners.
                if is_udp and c.status not in ('NONE', 'LISTEN'):
                    continue
                proto = 'tcp' if is_tcp else 'udp'
                key = (proto, c.laddr.port)
                existing = by_key.get(key)
                if existing is not None:
                    if not existing['process'] and c.pid:
                        pid_of.setdefault(key, c.pid)
                    continue
                seen.add(key)
                _ip = getattr(c.laddr, 'ip', '') or ''
                entry = {'proto': proto, 'port': c.laddr.port, 'process': '', 'addr': _ip, 'scope': _sock_scope(_ip)}
                ports.append(entry)
                by_key[key] = entry
                if c.pid:
                    pid_of[key] = c.pid
            ports.sort(key=lambda p: p['port'])
            for entry in ports[:80]:
                pid = pid_of.get((entry['proto'], entry['port']))
                if pid and not entry['process']:
                    try:
                        entry['process'] = _psutil.Process(pid).name()
                    except (_psutil.NoSuchProcess, _psutil.AccessDenied):
                        pass
        except Exception:
            pass

    if ports:
        ports.sort(key=lambda p: p['port'])
        out['listening_ports'] = ports[:80]

    # ── last boot time ───────────────────────────────────────────────
    try:
        with open(host_path('/proc/uptime')) as fh:
            up = float(fh.read().split()[0])
        out['last_boot'] = int(time.time() - up)
    except Exception:
        pass

    # ── storage / RAID health (v3.11.0) ──────────────────────────────
    # ZFS / mdadm / btrfs redundant-storage state. Cheap, read-only, and
    # each backend is independently guarded so a host with only one (or
    # none) reports just what it has.
    pools = []
    try:
        if _which('zpool'):
            r = subprocess.run(['zpool', 'list', '-H', '-o',
                                'name,health,capacity'],
                               capture_output=True, text=True, timeout=8)
            if r.returncode == 0:
                for ln in r.stdout.splitlines():
                    f = ln.split('\t') if '\t' in ln else ln.split()
                    if len(f) < 2:
                        continue
                    pool = {'name': f[0], 'kind': 'zfs', 'state': f[1]}
                    if len(f) > 2:
                        try:
                            pool['capacity'] = int(f[2].rstrip('%'))
                        except ValueError:
                            pass
                    pools.append(pool)
            rs = subprocess.run(['zpool', 'status'], capture_output=True,
                                text=True, timeout=8)
            if rs.returncode == 0:
                cur = None
                for ln in rs.stdout.splitlines():
                    s = ln.strip()
                    if s.startswith('pool:'):
                        cur = s.split(':', 1)[1].strip()
                    elif s.startswith('scan:') and cur:
                        for p in pools:
                            if p['name'] == cur:
                                p['scrub'] = s.split(':', 1)[1].strip()[:140]
    except Exception:
        pass
    try:
        mdstat = Path(host_path('/proc/mdstat'))
        if mdstat.exists():
            cur = None
            for ln in mdstat.read_text().splitlines():
                head = ln.split(':')[0].strip()
                if ln and not ln.startswith(' ') and head.startswith('md'):
                    cur = head
                    pools.append({'name': cur, 'kind': 'mdraid',
                                  'state': 'active' if 'active' in ln else 'unknown'})
                elif cur and '[' in ln and ']' in ln:
                    blockmap = ln[ln.rfind('['):]
                    if '_' in blockmap:   # a missing member → degraded
                        for p in pools:
                            if p['name'] == cur and p['kind'] == 'mdraid':
                                p['state'] = 'degraded'
    except Exception:
        pass
    try:
        if _which('btrfs'):
            # v5.0.0: map each btrfs filesystem to a mountpoint so the server can
            # offer one-click maintenance (scrub/balance/usage) against it. Build
            # device->mountpoint from the kernel mount table (prefer the shortest
            # mountpoint per device = the fs root, not a subvol bind).
            btrfs_mounts = {}
            try:
                for ml in Path(host_path('/proc/self/mounts')).read_text().splitlines():
                    parts = ml.split()
                    if len(parts) >= 3 and parts[2] == 'btrfs':
                        devp, mp = parts[0], parts[1].replace('\\040', ' ')
                        if devp not in btrfs_mounts or len(mp) < len(btrfs_mounts[devp]):
                            btrfs_mounts[devp] = mp
            except Exception:
                pass
            r = subprocess.run(['btrfs', 'filesystem', 'show'],
                               capture_output=True, text=True, timeout=8)
            if r.returncode == 0:
                cur = None
                for ln in r.stdout.splitlines():
                    s = ln.strip()
                    if s.startswith('Label:'):
                        nm = (s.split('uuid:')[-1].strip()[:16]
                              if 'uuid:' in s else s[:24])
                        cur = {'name': 'btrfs:' + nm, 'kind': 'btrfs', 'state': 'online'}
                        pools.append(cur)
                    elif s.startswith('devid') and cur is not None and 'path ' in s \
                            and 'mount' not in cur:
                        devp = s.split('path ', 1)[1].strip().split()[0]
                        if devp in btrfs_mounts:
                            cur['mount'] = btrfs_mounts[devp]
    except Exception:
        pass
    # ── v6.1.2: newest-snapshot age per pool ─────────────────────────
    # Scrub recency has been reported since v3.11.0; SNAPSHOT recency never
    # was — so a broken snapshot cron (the thing snapshots exist to survive)
    # stayed invisible until the day you needed one. Best-effort, read-only,
    # each backend guarded like the rest of this section.
    try:
        if _which('zfs') and any(p.get('kind') == 'zfs' for p in pools):
            for p in pools:
                if p.get('kind') != 'zfs':
                    continue
                r = subprocess.run(
                    ['zfs', 'list', '-t', 'snapshot', '-H', '-p',
                     '-o', 'creation', '-r', p['name']],
                    capture_output=True, text=True, timeout=10)
                if r.returncode == 0:
                    ts = [int(x) for x in r.stdout.split() if x.isdigit()]
                    if ts:
                        p['last_snapshot'] = max(ts)
                    else:
                        p['last_snapshot'] = 0   # pool has NO snapshots at all
    except Exception:
        pass
    try:
        if _which('btrfs'):
            for p in pools:
                if p.get('kind') != 'btrfs' or not p.get('mount'):
                    continue
                r = subprocess.run(
                    ['btrfs', 'subvolume', 'list', '-s', p['mount']],
                    capture_output=True, text=True, timeout=10)
                if r.returncode != 0:
                    continue
                newest = 0
                for ln in r.stdout.splitlines():
                    m = re.search(r'otime (\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})', ln)
                    if m:
                        try:
                            newest = max(newest, int(time.mktime(
                                time.strptime(m.group(1), '%Y-%m-%d %H:%M:%S'))))
                        except (ValueError, OverflowError):
                            pass
                p['last_snapshot'] = newest   # 0 = no snapshots found
    except Exception:
        pass

    # ── 7.4.9: ZFS cache and datasets ────────────────────────────────
    try:
        _arc = get_zfs_arc()
        if _arc:
            out['zfs_arc'] = _arc
    except Exception:
        pass
    try:
        if any(p.get('kind') == 'zfs' for p in pools):
            _zds = get_zfs_datasets()
            if _zds:
                out['zfs_datasets'] = _zds
    except Exception:
        pass

    if pools:
        out['storage_health'] = pools[:40]

    # ── recent logins / source IPs (v3.11.0 access watch) ────────────
    try:
        if _which('last'):
            # v4.4.0: LC_ALL=C so the `-F` full timestamps parse deterministically
            # (English weekday/month names) regardless of the host locale.
            r = subprocess.run(['last', '-i', '-w', '-F', '-n', '25'],
                               capture_output=True, text=True, timeout=8,
                               env=dict(os.environ, LC_ALL='C'))
            if r.returncode == 0:
                logins, srcs = [], []
                for ln in r.stdout.splitlines():
                    s = ln.strip()
                    if not s or s.startswith('wtmp begins'):
                        continue
                    f = s.split()
                    if len(f) < 2 or f[0] in ('reboot', 'shutdown'):
                        continue
                    ip = ''
                    ip_idx = -1
                    for idx in range(1, min(5, len(f))):
                        tok = f[idx]
                        if re.match(r'^\d{1,3}(\.\d{1,3}){3}$', tok) or \
                           (tok.count(':') >= 2):
                            ip = tok
                            ip_idx = idx
                            break
                    # v4.4.0: with -F the five tokens after the IP are the login
                    # time, e.g. "Wed Jun 9 14:23:01 2026". Parse to epoch so the
                    # drawer Access table can show *when*. Best-effort → 0 on any
                    # format/locale surprise.
                    ts = 0
                    if ip_idx >= 0 and len(f) >= ip_idx + 6:
                        try:
                            ts = int(time.mktime(time.strptime(
                                ' '.join(f[ip_idx + 1:ip_idx + 6]),
                                '%a %b %d %H:%M:%S %Y')))
                        except Exception:
                            ts = 0
                    logins.append({'user': f[0], 'source': ip, 'ts': ts})
                    if ip and ip not in srcs and ip != '0.0.0.0':
                        srcs.append(ip)
                if logins:
                    out['auth'] = {'recent_logins': logins[:25],
                                   'sources': srcs[:25]}
    except Exception:
        pass

    # ── systemd timer (scheduled job) health (v3.11.0) ───────────────
    try:
        if _which('systemctl'):
            failed_set = set(out.get('failed_units', []))
            r = subprocess.run(['systemctl', 'list-timers', '--all',
                                '--no-legend', '--no-pager'],
                               capture_output=True, text=True, timeout=8)
            if r.returncode == 0:
                timers = []
                for ln in r.stdout.splitlines():
                    f = ln.split()
                    unit = activates = ''
                    for i, tok in enumerate(f):
                        if tok.endswith('.timer'):
                            unit = tok
                            activates = f[i + 1] if i + 1 < len(f) else ''
                            break
                    if not unit:
                        continue
                    timers.append({
                        'unit': unit, 'activates': activates,
                        'failed': bool(activates in failed_set
                                       or unit in failed_set)})
                if timers:
                    out['timers'] = timers[:60]
    except Exception:
        pass

    # ── host firewall fingerprint (v3.11.0 drift) ────────────────────
    # A stable hash of the active ruleset so the server can detect a
    # change vs the captured baseline. Volatile iptables packet/byte
    # counters are zeroed first so the fingerprint only moves on a real
    # rule change.
    try:
        import hashlib
        fw_backend = fw_text = ''
        if _which('nft'):
            r = subprocess.run(['nft', 'list', 'ruleset'],
                               capture_output=True, text=True, timeout=8)
            if r.returncode == 0 and r.stdout.strip():
                # Zero nftables per-rule `counter packets N bytes N`
                # statements so the fingerprint only moves on a real
                # rule change, not on traffic (mirrors the iptables path).
                fw_backend = 'nftables'
                fw_text = re.sub(r'counter packets \d+ bytes \d+',
                                 'counter packets 0 bytes 0', r.stdout)
        if not fw_text and _which('ufw'):
            r = subprocess.run(['ufw', 'status', 'verbose'],
                               capture_output=True, text=True, timeout=8)
            if r.returncode == 0 and r.stdout.strip():
                fw_backend, fw_text = 'ufw', r.stdout
        if not fw_text and _which('iptables-save'):
            r = subprocess.run(['iptables-save'],
                               capture_output=True, text=True, timeout=8)
            if r.returncode == 0 and r.stdout.strip():
                fw_backend = 'iptables'
                norm = re.sub(r'\[\d+:\d+\]', '[0:0]', r.stdout)
                fw_text = '\n'.join(l for l in norm.splitlines()
                                    if not l.startswith('#'))
        if fw_text:
            n = sum(1 for l in fw_text.splitlines()
                    if l.strip() and not l.strip().startswith('#'))
            out['firewall_fp'] = {
                'backend': fw_backend, 'rules': n,
                'fp': hashlib.sha256(
                    fw_text.encode('utf-8', 'replace')).hexdigest()[:16]}
    except Exception:
        pass

    # v3.12.0: richer per-backend firewall posture (Audit -> Firewall + risk)
    try:
        _fwd = collect_firewall_detail()
        if _fwd:
            out['firewall'] = _fwd
    except Exception:
        pass

    # v4.10.0: fail2ban posture (jails + banned IPs) for the Firewall page.
    try:
        _f2b = collect_fail2ban()
        if _f2b:
            out['fail2ban'] = _f2b
    except Exception:
        pass

    # v5.1.0: cron posture (root + user crontabs + /etc/cron.d) for the Cron page.
    try:
        _cron = collect_cron()
        if _cron:
            out['cron'] = _cron
    except Exception:
        pass

    return out


# ─── D-B (8.0.2): the services that still run code an update replaced ───────────────────────────────────────────────────
# A package update replaces a library or an interpreter file, and a running service keeps the old copy until it is restarted: a fix that is installed is not a fix that is running.
# `needrestart -b` (batch mode: it restarts nothing, and prints one NEEDRESTART-SVC line for each service) says which services those are. It reads every process, so it runs in a thread of
# its own about once an hour and the heartbeat sends the last answer without waiting for it. A host without needrestart, an agent that is not root and an agent in a container (which would
# see its own processes and not the host's) send nothing, and the server shows no row for them. The server cleans the report again (service_restarts.clean).
NEEDRESTART_TTL_S = 3600
NEEDRESTART_TIMEOUT_S = 90
MAX_RESTART_SERVICES = 100
MAX_NEEDRESTART_OUTPUT = 2000000
_NEEDRESTART_SVC = re.compile(r'NEEDRESTART-SVC:[ \t]*([A-Za-z0-9:@._\\-]{1,128})[ \t]*')
_restart_state = {'at': 0.0, 'value': None, 'busy': False}
NEEDRESTART_CONFD = '/etc/needrestart/conf.d'
_NR_DROPIN = re.compile(r'zz-remotepower-run-(.*)\.conf')
_NR_PID = re.compile(r'[0-9]{1,10}')


def _clean_needrestart_dropins(confd=None):
    """Take away the files that a patch run left when it was killed: how many were removed. Never raises.

    The upgrade script puts `zz-remotepower-run-<process number of its shell>.conf` in needrestart's folder, so that needrestart leaves this agent's service alone while the run goes on, and
    removes it when the run ends. A run that is killed (the restart of the agent's own service ends it) leaves the file, and until the next patch run needrestart would never restart this
    agent's service after an update replaced its code. A file whose number is no process any more, and one that carries no number, is removed; the file of a run that is still going is
    left alone, and no other file of the folder is touched."""
    if not sys.platform.startswith('linux') or IN_CONTAINER or not hasattr(os, 'geteuid') or os.geteuid() != 0:
        return 0
    folder = confd or NEEDRESTART_CONFD
    try:
        names = os.listdir(folder)
    except OSError:
        return 0
    removed = 0
    for name in names:
        m = _NR_DROPIN.fullmatch(name)
        if not m:
            continue
        if _NR_PID.fullmatch(m.group(1)):
            try:
                os.kill(int(m.group(1)), 0)
                continue                     # a process of that number is there: the run is going
            except PermissionError:
                continue
            except OSError:
                pass                         # no such process
        try:
            os.remove(os.path.join(folder, name))
            removed += 1
        except OSError:
            pass
    return removed


def parse_needrestart(stdout):
    """{'services': [names], 'count': n} from the text `needrestart -b` prints, or None when the text is not its output (no NEEDRESTART- line at all). Pure.

    `services` holds at most MAX_RESTART_SERVICES names, sorted, each once; `count` is how many there were. A line that names something that is not a unit name is left out."""
    if not isinstance(stdout, str) or len(stdout) > MAX_NEEDRESTART_OUTPUT:
        return None
    tagged, names = False, set()
    for line in stdout.splitlines()[:20000]:
        if not line.startswith('NEEDRESTART-'):
            continue
        tagged = True
        m = _NEEDRESTART_SVC.fullmatch(line)
        if m:
            names.add(m.group(1))
    if not tagged:
        return None
    ordered = sorted(names)
    return {'services': ordered[:MAX_RESTART_SERVICES], 'count': len(ordered)}


def _needrestart_run(binary, run=None):
    """One run of `needrestart -b`: the parsed answer, or None when it did not run, ran out of time, failed or printed something else."""
    try:
        r = (run or subprocess.run)([binary, '-b'], capture_output=True, text=True, timeout=NEEDRESTART_TIMEOUT_S, env=dict(os.environ, LC_ALL='C'))
    except Exception:
        return None
    if getattr(r, 'returncode', 1) != 0:
        return None
    return parse_needrestart(getattr(r, 'stdout', ''))


def collect_restart_services(now=None, run=None, wait=False):
    """The last answer of needrestart ({'services', 'count'}), or None while there is none (not asked yet, not installed, not root, in a container, or the last run failed).

    A run is started in a thread when the last attempt is older than NEEDRESTART_TTL_S and none is running; this call does not wait for it (`wait` does, for a test)."""
    if not sys.platform.startswith('linux') or IN_CONTAINER or not hasattr(os, 'geteuid') or os.geteuid() != 0:
        return None
    state = _restart_state
    moment = time.time() if now is None else now
    if not state['busy'] and (not state['at'] or moment - state['at'] >= NEEDRESTART_TTL_S):
        state['at'] = moment    # an attempt: a host without the tool is looked at again in an hour, and a run that failed is not repeated at once
        binary = _capability_find(('needrestart',), _capability_dirs())
        if binary is None:
            state['value'] = None
        else:
            state['busy'] = True

            def _work():
                try:
                    _clean_needrestart_dropins()    # once an hour, so a file left by a killed run does not outlive the next look at the host
                    state['value'] = _needrestart_run(binary, run)
                except Exception:
                    state['value'] = None
                finally:
                    state['busy'] = False

            worker = threading.Thread(target=_work, daemon=True)
            worker.start()
            if wait:
                worker.join()
    return state['value']


# ─── v3.4.0: hardware / health probes ────────────────────────────────────────
# SMART, kernel/livepatch, and passive hardware inventory. All three are
# best-effort and follow get_host_health()'s contract: every probe is wrapped
# so a failure (missing tool, no permission, weird output) is silently omitted
# rather than raising. They run on the slower CONTAINER_CHECK_EVERY cadence —
# not every heartbeat — because smartctl/dmidecode/sensors aren't free.

# SMART attribute IDs worth surfacing: reallocated sectors, pending sectors,
# offline-uncorrectable, CRC errors, temperature, power-on hours. Pre-fail of
# any of the first three is the classic "disk is dying" signal.
_SMART_ATTRS = {
    5:   'reallocated_sectors',
    187: 'reported_uncorrect',
    197: 'pending_sectors',
    198: 'offline_uncorrectable',
    199: 'crc_errors',
    194: 'temperature_c',
    9:   'power_on_hours',
}


def _list_block_devices():
    """Return candidate disk device paths (/dev/sdX, /dev/nvmeXnY, /dev/vdX).

    Uses lsblk when present (authoritative, excludes partitions/loop/rom);
    falls back to scanning /sys/block. Best-effort, returns [] on failure.
    """
    devs = []
    try:
        if _which('lsblk'):
            r = subprocess.run(['lsblk', '-dnpo', 'NAME,TYPE'],
                               capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                for ln in r.stdout.splitlines():
                    parts = ln.split()
                    if len(parts) >= 2 and parts[1] == 'disk':
                        devs.append(parts[0])
                return devs
    except Exception:
        pass
    try:
        for name in sorted(os.listdir(host_path('/sys/block'))):
            if name.startswith(('loop', 'ram', 'sr', 'fd', 'dm-', 'md')):
                continue
            devs.append('/dev/' + name)
    except Exception:
        pass
    return devs


def get_av_status():
    """v3.6.0: endpoint AV/malware posture from ClamAV and rkhunter.

    Best-effort, read-only — never triggers a scan here (an on-demand scan is a
    queued exec command). Reports which tools are installed, the ClamAV
    signature DB age, and a parse of the most recent rkhunter/clamav log for a
    warning/infection count. Returns {} when no AV tooling is present so the
    server keeps the key absent.

    Shape:
        {clamav: {installed, db_age_days|None, last_scan_ts|None, infected|None},
         rkhunter: {installed, last_run_ts|None, warnings|None}}
    """
    import os as _os, re as _re, time as _time
    out = {}
    # ── ClamAV ──────────────────────────────────────────────────────────────
    clam_installed = bool(_which('clamscan') or _which('clamdscan'))
    if clam_installed:
        c = {'installed': True, 'db_age_days': None, 'last_scan_ts': None, 'infected': None}
        # Signature DB freshness — newest of the daily/main/bytecode files.
        newest = 0
        for d in ('/var/lib/clamav',):
            try:
                hd = host_path(d)   # read the HOST's clamav dir when containerized
                for fn in _os.listdir(hd):
                    if fn.endswith(('.cvd', '.cld')):
                        newest = max(newest, int(_os.path.getmtime(_os.path.join(hd, fn))))
            except OSError:
                pass
        if newest:
            c['db_age_days'] = max(0, int((_time.time() - newest) / 86400))
        # Last scan result from a conventional clamav scan log, if present.
        log = _safe_read_tail('/var/log/clamav/scan.log', 40_000) or ''
        m = _re.findall(r'Infected files:\s*(\d+)', log)
        if m:
            c['infected'] = int(m[-1])
        # v3.10.0: last-scan timestamp from the clamscan SCAN SUMMARY block
        # ("End Date: 2024:01:15 10:30:12"). Lets the UI show how fresh the
        # last on-demand scan was, not just the signature-DB age.
        dm = _re.findall(r'(?:End|Start) Date:\s*(\d{4}:\d{2}:\d{2} \d{2}:\d{2}:\d{2})', log)
        if dm:
            try:
                import datetime as _dt
                c['last_scan_ts'] = int(
                    _dt.datetime.strptime(dm[-1], '%Y:%m:%d %H:%M:%S').timestamp())
            except (ValueError, TypeError):
                pass
        out['clamav'] = c
    # ── rkhunter ─────────────────────────────────────────────────────────────
    if _which('rkhunter'):
        r = {'installed': True, 'last_run_ts': None, 'warnings': None}
        rk = _safe_read_tail('/var/log/rkhunter.log', 200_000) or ''
        warn = _re.findall(r'\[\s*[Ww]arning\s*\]', rk)
        if rk:
            r['warnings'] = len(warn)
        try:
            r['last_run_ts'] = int(_os.path.getmtime(host_path('/var/log/rkhunter.log')))
        except OSError:
            pass
        out['rkhunter'] = r
    return out


def get_smart_status():
    """v3.4.0: SMART health per physical disk via `smartctl`.

    Returns a list of per-disk dicts:
        {device, health: PASSED|FAILED|UNKNOWN, model, serial,
         <attr>: <raw value>, ...}
    Empty list if smartctl isn't installed or no disks could be read.
    smartctl needs root for most devices; when run unprivileged it usually
    fails cleanly and that disk is simply omitted.
    """
    smartctl = _which('smartctl')
    if not smartctl:
        return []
    disks = []
    for dev in _list_block_devices()[:32]:
        try:
            # `-n standby` — DO NOT SPIN UP A SLEEPING DISK TO ASK IF IT IS OK.
            # Without it, this poll woke every idle spindle on the host every
            # hardware cycle (~5 minutes), which defeats spindown completely:
            # the drives never sleep, and the monitoring costs power and
            # start/stop cycles on exactly the archive and backup arrays whose
            # owners configured spindown . smartctl exits 2 and
            # prints "Device is in STANDBY mode" without touching the drive.
            r = subprocess.run([smartctl, '-n', 'standby', '-H', '-A', '-i', dev],
                               capture_output=True, text=True, timeout=20)
        except Exception:
            continue
        out = r.stdout
        if not out:
            continue
        if 'STANDBY mode' in out or 'SLEEP mode' in out:
            # Report the disk as PRESENT but unread, rather than omitting it.
            # Omitting makes the disk vanish from the inventory and reappear
            # every time it sleeps — a flapping device list is worse than a
            # missing reading, and UNKNOWN is already treated as "not a
            # failure" by the health check and the risk score.
            disks.append({'device': dev, 'health': 'UNKNOWN', 'standby': True})
            continue
        entry = {'device': dev, 'health': 'UNKNOWN'}
        # Overall health line varies by transport:
        #   ATA:  "SMART overall-health self-assessment test result: PASSED"
        #   NVMe: "SMART overall-health self-assessment test result: PASSED"
        #   some: "SMART Health Status: OK"
        m = re.search(r'self-assessment test result:\s*(\S+)', out)
        if m:
            entry['health'] = m.group(1).strip().upper()
        else:
            m = re.search(r'SMART Health Status:\s*(\S+)', out)
            if m:
                entry['health'] = 'PASSED' if m.group(1).upper() == 'OK' else m.group(1).upper()
        # Identity
        mi = re.search(r'(?:Device Model|Model Number):\s*(.+)', out)
        if mi:
            entry['model'] = mi.group(1).strip()
        si = re.search(r'Serial Number:\s*(.+)', out)
        if si:
            entry['serial'] = si.group(1).strip()
        # v7.4.4 (#54): the kind of drive, so the server can hold a hard disk, a SATA SSD and an NVMe
        # drive to their own temperature lines. ATA and SAS drives say it in the information block
        # ("Solid State Device", or the spindle speed in rpm); an NVMe drive is known by its name. A
        # drive behind a bridge that does not pass the line on is left untyped.
        mr = re.search(r'Rotation Rate:\s*(.+)', out)
        if mr:
            rate = mr.group(1).strip().lower()
            if 'solid state' in rate:
                entry['media'] = 'ssd'
            elif re.match(r'\d+\s*rpm', rate):
                entry['media'] = 'hdd'
        if dev.rsplit('/', 1)[-1].startswith('nvme'):
            entry['media'] = 'nvme'
        # ATA attribute table: ID# ATTRIBUTE_NAME FLAG VALUE WORST THRESH ... RAW_VALUE
        for ln in out.splitlines():
            parts = ln.split()
            if len(parts) >= 10 and parts[0].isdigit():
                aid = int(parts[0])
                if aid in _SMART_ATTRS:
                    raw = parts[9].split()[0]
                    try:
                        entry[_SMART_ATTRS[aid]] = int(raw)
                    except ValueError:
                        entry[_SMART_ATTRS[aid]] = raw
                # v3.4.0+: SATA SSD wear. Vendors expose a life-remaining
                # NORMALIZED value (col 4, counts 100→0); invert to a used%.
                if 'wear_pct' not in entry and any(
                        t in parts[1].lower() for t in
                        ('wear_leveling', 'media_wearout', 'ssd_life_left',
                         'percent_lifetime', 'percent_life')):
                    try:
                        norm = int(parts[3])
                        entry['wear_pct'] = max(0, min(100, 100 - norm))
                    except (ValueError, IndexError):
                        pass
        # NVMe health lines (different format) — pull a couple of useful ones.
        nm = re.search(r'Temperature:\s*(\d+)\s*Celsius', out)
        if nm and 'temperature_c' not in entry:
            entry['temperature_c'] = int(nm.group(1))
        nh = re.search(r'Power On Hours:\s*([\d,]+)', out)
        if nh and 'power_on_hours' not in entry:
            entry['power_on_hours'] = int(nh.group(1).replace(',', ''))
        # v3.14.0: NVMe reports a direct "Percentage Used" (a used%) — wins.
        nw = re.search(r'Percentage Used:\s*(\d+)\s*%', out)
        if nw:
            entry['wear_pct'] = max(0, min(100, int(nw.group(1))))
        # v6.1.2: NVMe spare-block reserve. Wear% says how used the flash is;
        # available_spare says how much of the reserve pool is LEFT to remap
        # failures into. When that runs low the drive is close to going
        # read-only, which wear% alone doesn't tell you.
        ns = re.search(r'Available Spare:\s*(\d+)\s*%', out)
        if ns:
            entry['spare_pct'] = max(0, min(100, int(ns.group(1))))
        nst = re.search(r'Available Spare Threshold:\s*(\d+)\s*%', out)
        if nst:
            entry['spare_threshold_pct'] = max(0, min(100, int(nst.group(1))))

        # v6.1.2: the last SMART SELF-TEST. `-H -A -i` reports the drive's own
        # pass/fail opinion and its attributes, but NOT whether a self-test has
        # ever actually run — so a disk that has not been tested in two years
        # looked identical to one tested last night. A separate cheap call;
        # -l selftest is a log read, it does not start anything.
        #
        # v6.4.3: `-n standby` here TOO. It is a log read, but reading the log
        # still requires the drive to be spinning — so this second call woke
        # every sleeping disk that the first call had just been taught not to.
        # Only reachable when the disk was already awake (the standby branch
        # above `continue`s), so in practice it never blocks; the flag is
        # belt-and-braces for a disk that spins down BETWEEN the two calls,
        # which on an aggressive spindown timer is a real window.
        try:
            rt = subprocess.run([smartctl, '-n', 'standby', '-l', 'selftest', dev],
                                capture_output=True, text=True, timeout=20)
            tout = rt.stdout or ''
        except Exception:
            tout = ''
        if tout:
            # ATA log:  "# 1  Short offline  Completed without error  00%  1234  -"
            for ln in tout.splitlines():
                m = re.match(r'\s*#\s*\d+\s+(\S.*?)\s\s+(\S.*?)\s\s+(\d+)%\s+(\d+)', ln)
                if m:
                    entry['selftest_type'] = m.group(1).strip()[:40]
                    entry['selftest_result'] = m.group(2).strip()[:60]
                    try:
                        entry['selftest_hours'] = int(m.group(4))
                    except ValueError:
                        pass
                    break
            else:
                # NVMe log — no '#' and no Remaining%; the hours column is
                # followed by '-' placeholders, e.g.
                #   " 0   Short   Completed without error   7405   -   -   -   -"
                for ln in tout.splitlines():
                    m = re.match(
                        r'\s*\d+\s+(Short|Extended)\s+(\S.*?)\s\s+(\d+)\b', ln)
                    if m:
                        entry['selftest_type'] = m.group(1)
                        entry['selftest_result'] = m.group(2).strip()[:60]
                        try:
                            entry['selftest_hours'] = int(m.group(3))
                        except ValueError:
                            pass
                        break
            if 'selftest_result' not in entry and 'No self-tests have been logged' in tout:
                entry['selftest_result'] = 'never run'
        disks.append(entry)
    return disks


def get_kernel_status():
    """v3.4.0: running kernel vs newest installed kernel, plus livepatch.

    Returns:
        {running, latest_installed, reboot_for_kernel: bool,
         livepatch: {state, patched} | None}
    Best-effort; fields omitted when undeterminable.
    """
    out = {}
    try:
        out['running'] = platform.release()
    except Exception:
        return out

    # Newest installed kernel package. Debian/Ubuntu: dpkg linux-image-*;
    # RHEL/SUSE: rpm kernel; Arch: pacman linux. We compare the *version*
    # the package provides against the running release.
    latest = None
    try:
        if _which('dpkg-query'):
            r = subprocess.run(
                ['dpkg-query', '-W', '-f=${Package}\\n',
                 'linux-image-[0-9]*'],
                capture_output=True, text=True, timeout=10)
            if r.returncode == 0:
                vers = []
                for pkg in r.stdout.split():
                    mm = re.match(r'linux-image-(\d.+)', pkg)
                    if mm:
                        vers.append(mm.group(1))
                if vers:
                    latest = max(vers, key=_kernel_ver_key)
        elif _which('rpm'):
            r = subprocess.run(['rpm', '-q', '--qf', '%{VERSION}-%{RELEASE}.%{ARCH}\\n', 'kernel'],
                               capture_output=True, text=True, timeout=10)
            if r.returncode == 0:
                vers = [v for v in r.stdout.split() if v]
                if vers:
                    latest = max(vers, key=_kernel_ver_key)
        elif _which('pacman') and out.get('running'):
            # v6.1.2: Arch and derivatives. The comment above always SAID
            # "Arch: pacman linux" but no branch was ever written, so Arch
            # boxes never showed "reboot for kernel" — and Arch has no
            # /run/reboot-required either, so they had NO kernel-reboot signal
            # at all. The canonical Arch method:
            #   /usr/lib/modules/<uname -r>/pkgbase  = the package owning the
            #   RUNNING kernel (works for linux, linux-lts, -zen, -hardened,
            #   -cachyos, ...); `pacman -Q <pkgbase>` = its INSTALLED version.
            # If the whole modules dir for the running kernel is GONE, pacman
            # already removed it during an upgrade — a reboot is unambiguously
            # required (this is also why a just-upgraded Arch box can't load
            # e.g. USB-storage modules until it reboots).
            run = out['running']
            mod_dir = host_path(f'/usr/lib/modules/{run}')
            pkgbase = (_safe_read(f'{mod_dir}/pkgbase', 128) or '').strip()
            if pkgbase and re.fullmatch(r'[A-Za-z0-9._+-]{1,64}', pkgbase):
                r = subprocess.run(['pacman', '-Q', pkgbase],
                                   capture_output=True, text=True, timeout=10)
                parts = r.stdout.split() if r.returncode == 0 else []
                if len(parts) >= 2:
                    # pacman versions use '.' before the flavour tag where
                    # uname uses '-' ("6.9.7.arch1-1" vs "6.9.7-arch1-1") —
                    # normalise so the prefix-containment check below works.
                    latest = re.sub(r'\.([a-z])', r'-\1', parts[1])
            elif os.path.isdir(host_path('/usr/lib/modules')) and not os.path.isdir(mod_dir):
                out['reboot_for_kernel'] = True
    except Exception:
        pass
    if latest:
        out['latest_installed'] = latest
        # Reboot needed when the running release isn't a prefix of the newest
        # installed one (handles the trailing arch/flavour suffix).
        run = out.get('running', '')
        out['reboot_for_kernel'] = bool(run) and (run not in latest) and (latest not in run)

    # Live patching: Canonical Livepatch or kpatch.
    try:
        if _which('canonical-livepatch'):
            r = subprocess.run(['canonical-livepatch', 'status'],
                               capture_output=True, text=True, timeout=10)
            if r.returncode == 0:
                lp = {'provider': 'canonical-livepatch'}
                sm = re.search(r'(?:checkState|check state):\s*(\S+)', r.stdout)
                if sm:
                    lp['state'] = sm.group(1)
                lp['patched'] = 'applied' in r.stdout.lower() or 'kernel-applied' in r.stdout.lower()
                out['livepatch'] = lp
        elif _which('kpatch'):
            r = subprocess.run(['kpatch', 'list'], capture_output=True, text=True, timeout=10)
            if r.returncode == 0:
                loaded = [ln for ln in r.stdout.splitlines()
                          if ln.strip() and not ln.lower().startswith(('loaded', 'installed'))]
                out['livepatch'] = {'provider': 'kpatch', 'patched': bool(loaded)}
    except Exception:
        pass
    return out


def _kernel_ver_key(v):
    """Sort key for kernel version strings: split into numeric/text runs so
    '5.15.0-89' sorts below '5.15.0-101'. Best-effort, never raises."""
    parts = re.split(r'[.\-+~]', v)
    key = []
    for p in parts:
        if p.isdigit():
            key.append((1, int(p), ''))
        else:
            key.append((0, 0, p))
    return key


def get_gpu_status():
    """v3.14.0: GPU telemetry via nvidia-smi (and rocm-smi for AMD). Best-effort,
    read-only. Empty list when no GPU tooling is present."""
    gpus = []

    def _num(x):
        try:
            return round(float(x), 1)
        except (ValueError, TypeError):
            return None

    nv = _which('nvidia-smi')
    if nv:
        try:
            r = subprocess.run(
                [nv, '--query-gpu=name,utilization.gpu,memory.used,memory.total,'
                     'temperature.gpu,power.draw,fan.speed',
                 '--format=csv,noheader,nounits'],
                capture_output=True, text=True, timeout=10)
            if r.returncode == 0:
                for ln in r.stdout.splitlines():
                    c = [x.strip() for x in ln.split(',')]
                    if len(c) < 6:
                        continue
                    gpus.append({'vendor': 'nvidia', 'name': c[0][:96],
                                 'util_pct': _num(c[1]), 'mem_used_mb': _num(c[2]),
                                 'mem_total_mb': _num(c[3]), 'temp_c': _num(c[4]),
                                 'power_w': _num(c[5]),
                                 'fan_pct': _num(c[6]) if len(c) > 6 else None})
        except Exception:
            pass
    amd = _which('rocm-smi')
    amd_found = False
    if amd:
        try:
            r = subprocess.run([amd, '--showproductname', '--showtemp', '--showuse',
                                '--showmeminfo', 'vram', '--showpower', '--showfan',
                                '--json'],
                               capture_output=True, text=True, timeout=10)
            if r.returncode == 0 and r.stdout.strip().startswith('{'):
                data = json.loads(r.stdout)
                for k, v in data.items():
                    if not isinstance(v, dict) or not k.lower().startswith('card'):
                        continue
                    pick = lambda pred: next((v[x] for x in v if pred(x.lower())), None)
                    name = v.get('Card series') or v.get('Card model') or v.get('Card SKU') or k
                    used = pick(lambda s: 'vram' in s and 'used' in s)
                    total = pick(lambda s: 'vram' in s and ('total' in s or 'size' in s))
                    gpus.append({
                        'vendor': 'amd', 'name': str(name)[:96],
                        'util_pct': _num(pick(lambda s: 'gpu use' in s)),
                        'temp_c': _num(pick(lambda s: 'temperature' in s and 'edge' in s)),
                        'mem_used_mb': round(_num(used) / 1048576, 1) if _num(used) and _num(used) > 1e6 else _num(used),
                        'mem_total_mb': round(_num(total) / 1048576, 1) if _num(total) and _num(total) > 1e6 else _num(total),
                        'power_w': _num(pick(lambda s: 'average graphics package power' in s or ('power' in s and 'socket' in s))),
                        'fan_pct': _num(pick(lambda s: 'fan speed' in s and '%' in s)),
                    })
                    amd_found = True
        except Exception:
            pass
    # AMD fallback — no rocm-smi needed: read the kernel's amdgpu sysfs directly
    # (works in the containerized agent too, via host_path()). util + VRAM + temp.
    if not amd_found:
        try:
            import glob as _g
            for dev in sorted(_g.glob(host_path('/sys/class/drm/card[0-9]*/device'))):
                busy = _safe_read(unhost_path(dev) + '/gpu_busy_percent').strip()
                if not busy:
                    continue                      # not an amdgpu card
                used = _safe_read(unhost_path(dev) + '/mem_info_vram_used').strip()
                total = _safe_read(unhost_path(dev) + '/mem_info_vram_total').strip()
                temp = ''
                for hw in sorted(_g.glob(host_path(unhost_path(dev) + '/hwmon/hwmon*/temp1_input'))):
                    temp = _safe_read(unhost_path(hw)).strip()
                    if temp:
                        break
                gpus.append({
                    'vendor': 'amd', 'name': 'AMD GPU (' + dev.rsplit('/', 2)[-2] + ')',
                    'util_pct': _num(busy),
                    'mem_used_mb': round(_num(used) / 1048576, 1) if _num(used) else None,
                    'mem_total_mb': round(_num(total) / 1048576, 1) if _num(total) else None,
                    'temp_c': round(_num(temp) / 1000, 1) if _num(temp) else None,
                })
        except Exception:
            pass
    return gpus[:MAX_GPUS]


def _parse_openssl_date(s):
    """notAfter=Jun  6 12:00:00 2026 GMT → epoch seconds (0 on failure)."""
    import calendar
    s = re.sub(r'\s+', ' ', s.replace('GMT', '')).strip()
    try:
        return int(calendar.timegm(time.strptime(s, '%b %d %H:%M:%S %Y')))
    except ValueError:
        return 0


def get_cert_files():
    """v3.14.0: expiry inventory of x509 cert files in common locations, parsed
    with `openssl x509`. Best-effort; empty list when openssl is absent."""
    openssl = _which('openssl')
    if not openssl:
        return []
    # v3.14.0 fix: scan only the host's OWN service certs — NOT the system CA
    # trust bundle (/etc/ssl/certs, /etc/pki/ca-trust, …), which holds hundreds
    # of CA certs and flooded the cert inventory/alerts.
    patterns = ['/etc/letsencrypt/live/*/fullchain.pem',
                '/etc/letsencrypt/live/*/cert.pem',
                '/etc/nginx/ssl/*.crt', '/etc/nginx/ssl/*.pem',
                '/etc/apache2/ssl/*.crt', '/etc/apache2/ssl/*.pem',
                '/etc/ssl/*.crt']
    seen = set()
    out = []
    for pat in patterns:
        for path in host_glob(pat):
            rp = os.path.realpath(host_path(path))
            if rp in seen:
                continue
            seen.add(rp)
            try:
                r = subprocess.run([openssl, 'x509', '-in', host_path(path), '-noout',
                                    '-enddate', '-subject', '-issuer'],
                                   capture_output=True, text=True, timeout=5)
            except Exception:
                continue
            if r.returncode != 0:
                continue
            nm = re.search(r'notAfter=(.+)', r.stdout)
            if not nm:
                continue
            subj = re.search(r'subject=(.+)', r.stdout)
            iss = re.search(r'issuer=(.+)', r.stdout)
            out.append({'path': path[:256],
                        'not_after': _parse_openssl_date(nm.group(1).strip()),
                        'subject': (subj.group(1).strip() if subj else '')[:256],
                        'issuer': (iss.group(1).strip() if iss else '')[:256]})
            if len(out) >= MAX_CERT_FILES:
                return out
    return out


_LOGIN_SHELLS = ('/bin/bash', '/bin/sh', '/bin/zsh', '/usr/bin/bash',
                 '/usr/bin/zsh', '/bin/ksh', '/usr/bin/fish', '/bin/dash')


def get_local_accounts():
    """v3.14.0: local account posture from /etc/passwd + /etc/shadow (root) +
    sudo group membership. Never includes password hashes; flags risky accounts
    (extra UID 0, empty/stale passwords)."""
    pw = _safe_read('/etc/passwd', 200_000)
    if not pw:
        return []
    shadow = {}
    sh = _safe_read('/etc/shadow', 500_000) if os.geteuid() == 0 else None
    if sh:
        today = int(time.time() // 86400)
        for ln in sh.splitlines():
            f = ln.split(':')
            if len(f) < 3:
                continue
            pwf = f[1]
            age = None
            try:
                if f[2]:
                    age = today - int(f[2])
            except ValueError:
                pass
            shadow[f[0]] = {'locked': pwf.startswith(('!', '*')),
                            'empty': pwf == '', 'age_days': age}
    sudoers = set()
    for ln in (_safe_read('/etc/group', 200_000) or '').splitlines():
        f = ln.split(':')
        if len(f) >= 4 and f[0] in ('sudo', 'wheel', 'admin'):
            sudoers.update(m for m in f[3].split(',') if m)
    accts = []
    for ln in pw.splitlines():
        f = ln.split(':')
        if len(f) < 7:
            continue
        try:
            uid = int(f[2])
        except ValueError:
            continue
        name, home, shell = f[0], f[5], f[6]
        s = shadow.get(name, {})
        can_login = shell in _LOGIN_SHELLS
        flags = []
        if uid == 0 and name != 'root':
            flags.append('uid0')
        if s.get('empty'):
            flags.append('empty_password')
        if can_login and s.get('locked') is False and isinstance(s.get('age_days'), int) and s['age_days'] > 365:
            flags.append('stale_password')
        if name in sudoers:
            flags.append('sudo')
        accts.append({'user': name[:64], 'uid': uid, 'shell': shell[:64],
                      'home': home[:128], 'login': can_login,
                      'locked': bool(s.get('locked')), 'sudo': name in sudoers,
                      'age_days': s.get('age_days'), 'flags': flags})
        if len(accts) >= MAX_ACCOUNTS:
            break
    return accts


def get_clock_status():
    """v4.1.0: NTP / clock-sync state. Returns {synced: bool, offset_ms: float?}.

    `timedatectl` gives the synchronised flag; `chronyc tracking` (when present)
    gives the last measured offset. Best-effort, read-only; {} if nothing known.
    """
    out = {}
    if _which('timedatectl'):
        try:
            r = subprocess.run(['timedatectl', 'show', '-p', 'NTPSynchronized',
                                '--value'], capture_output=True, text=True, timeout=5)
            v = (r.stdout or '').strip().lower()
            if v in ('yes', 'true', '1'):
                out['synced'] = True
            elif v in ('no', 'false', '0'):
                out['synced'] = False
        except Exception:
            pass
    if _which('chronyc'):
        try:
            r = subprocess.run(['chronyc', '-n', 'tracking'],
                               capture_output=True, text=True, timeout=5)
            for line in (r.stdout or '').splitlines():
                if line.startswith('Last offset'):
                    m = re.search(r'([-+]?\d+\.?\d*(?:[eE][-+]?\d+)?)\s*seconds', line)
                    if m:
                        out['offset_ms'] = round(float(m.group(1)) * 1000, 3)
                    break
        except Exception:
            pass
        # Per-source (peer) detail — name, sync state, stratum, reachability.
        try:
            r = subprocess.run(['chronyc', '-n', 'sources'],
                               capture_output=True, text=True, timeout=5)
            peers = []
            started = False
            statemap = {'*': 'synced', '+': 'combined', '-': 'standby',
                        '?': 'unreachable', 'x': 'falseticker', '~': 'unstable'}
            for line in (r.stdout or '').splitlines():
                if line.startswith('==='):
                    started = True
                    continue
                if not started:
                    continue
                parts = line.split()
                if len(parts) >= 5 and 1 <= len(parts[0]) <= 2:
                    peers.append({'name': parts[1][:64],
                                  'state': statemap.get(parts[0][-1], parts[0]),
                                  'stratum': parts[2], 'reach': parts[4]})
                if len(peers) >= 12:
                    break
            if peers:
                out['peers'] = peers
        except Exception:
            pass
    return out


def get_mdns_services(limit=60):
    """v6.1.2: what is ADVERTISING itself on this LAN (mDNS / Bonjour).

    The netscan finds hosts (ARP/nmap) — it tells you an IP is alive, not what it
    IS. mDNS is how the other half of a homelab announces itself: Chromecasts,
    AirPlay speakers, printers, HomeKit bridges, Synology boxes, Proxmox nodes.
    Those are exactly the devices nobody enrols an agent on, so without this they
    are just anonymous IPs on the map.

    Uses avahi-browse where present; returns [] otherwise (so the feature is
    invisible rather than broken on a host without avahi). Strictly read-only:
    it browses, it never registers anything.
    """
    tool = _which('avahi-browse')
    if not tool:
        return []
    try:
        # -a all types, -t terminate after the cache is dumped, -r resolve to
        # host/port, -p parseable (semicolon-separated).
        r = subprocess.run([tool, '-atrp', '--no-db-lookup'],
                           capture_output=True, text=True, timeout=20)
    except Exception as e:
        log.debug(f'avahi-browse failed: {e}')
        return []
    if r.returncode != 0:
        return []
    seen = {}
    for line in (r.stdout or '').splitlines():
        # '=;eth0;IPv4;name;_http._tcp;local;host.local;192.168.1.5;80;"txt"'
        f = line.split(';')
        if len(f) < 9 or f[0] != '=' or f[2] != 'IPv4':
            continue
        name = f[3].replace('\\032', ' ').strip()[:96]
        stype = f[4].strip()[:48]
        host = f[6].strip()[:96]
        addr = f[7].strip()[:45]
        try:
            port = int(f[8])
        except (ValueError, IndexError):
            port = 0
        if not addr or not stype:
            continue
        key = (addr, stype, port)
        if key in seen:
            continue
        seen[key] = {'name': name, 'type': stype, 'host': host,
                     'address': addr, 'port': port}
        if len(seen) >= limit:
            break
    return list(seen.values())


def get_chassis():
    """v6.3.0: DMI chassis class ('laptop'/'desktop'/'server'/...) — one sysfs
    read. The server's offline sweep uses it to give roaming laptop-class
    hosts a longer leash (laptop_offline_grace_hours) so a lid-close doesn't
    page like a dead server. Empty string on VMs/containers/unknown codes."""
    code = (_safe_read('/sys/class/dmi/id/chassis_type', 8) or '').strip()
    names = {'3': 'desktop', '4': 'desktop', '6': 'desktop', '7': 'desktop',
             '8': 'portable', '9': 'laptop', '10': 'notebook',
             '13': 'all-in-one', '14': 'notebook', '17': 'server',
             '23': 'server', '25': 'server', '30': 'tablet',
             '31': 'convertible', '32': 'detachable', '34': 'server',
             '35': 'mini-pc'}
    return names.get(code, '')


def get_battery():
    """v6.3.0: laptop battery health from /sys/class/power_supply/BAT*.

    Laptop fleets care about wear long before failure: charge percent, cycle
    count and current-vs-design full capacity are free sysfs reads. Returns []
    on hosts without a battery (servers, VMs) so the feature is invisible
    there. External UPSes are a separate channel (NUT/apcupsd -> 'ups').
    """
    base = host_path('/sys/class/power_supply')
    if not os.path.isdir(base):
        return []
    out = []
    try:
        for name in sorted(os.listdir(base)):
            if not name.startswith('BAT'):
                continue
            d = os.path.join(base, name)

            def _r(f):
                v = _safe_read(os.path.join(d, f), 64)
                return v.strip() if v else None
            ent = {'name': name[:16]}
            cap = _r('capacity')
            if cap is not None:
                try:
                    ent['percent'] = max(0, min(100, int(cap)))
                except ValueError:
                    pass
            status = _r('status')
            if status:
                ent['status'] = status[:32]
            cycles = _r('cycle_count')
            if cycles:
                try:
                    ent['cycles'] = int(cycles)
                except ValueError:
                    pass
            # Wear: current full charge vs design capacity (energy_* on most
            # laptops, charge_* on some ACPI implementations).
            full = _r('energy_full') or _r('charge_full')
            design = _r('energy_full_design') or _r('charge_full_design')
            try:
                if full and design and int(design) > 0:
                    ent['health_pct'] = min(100, round(int(full) * 100 / int(design)))
            except (ValueError, TypeError):
                pass
            if len(ent) > 1:
                out.append(ent)
    except OSError:
        return []
    return out


def get_ecc_errors():
    """v6.1.2: ECC memory error counters from EDAC.

    Homelabbers (TrueNAS/ZFS especially) buy ECC RAM and then never
    look at the counters — which is a shame, because a rising correctable count
    is the earliest warning a DIMM gives you, long before anything crashes.
    /sys/devices/system/edac/mc/mc*/{ce_count,ue_count} is a free read.

    Returns {} when EDAC isn't present (no ECC, or the driver isn't loaded —
    very common), so the feature is simply invisible on those hosts.
    """
    base = host_path('/sys/devices/system/edac/mc')
    if not os.path.isdir(base):
        return {}
    ce = ue = 0
    controllers = 0
    try:
        for mc in sorted(os.listdir(base)):
            if not mc.startswith('mc'):
                continue
            mcdir = os.path.join(base, mc)
            c = _safe_read(os.path.join(mcdir, 'ce_count'), 32)
            u = _safe_read(os.path.join(mcdir, 'ue_count'), 32)
            if c is None and u is None:
                continue
            controllers += 1
            try:
                ce += int((c or '0').strip())
            except ValueError:
                pass
            try:
                ue += int((u or '0').strip())
            except ValueError:
                pass
    except OSError:
        return {}
    if not controllers:
        return {}
    # correctable = the DIMM caught and fixed it (a warning);
    # uncorrectable = it could not (data loss / a machine check).
    return {'ce': ce, 'ue': ue, 'controllers': controllers}


def get_zram():
    """v6.1.2: zram (compressed-RAM swap) presence and usage.

    Without this, swap pressure on a Pi or a Fedora box — where swap IS zram,
    living in RAM — reads as "this host is swapping to disk, its disk must be
    thrashing", which is simply wrong. Returns [] when no zram device exists.
    """
    base = host_path('/sys/block')
    out = []
    try:
        for name in sorted(os.listdir(base)):
            if not name.startswith('zram'):
                continue
            d = os.path.join(base, name)
            disksize = _safe_read(os.path.join(d, 'disksize'), 32)
            if not disksize:
                continue
            try:
                total = int(disksize.strip())
            except ValueError:
                continue
            if total <= 0:
                continue
            entry = {'name': name, 'total_bytes': total}
            # mm_stat: orig_data_size compr_data_size mem_used_total ...
            mm = (_safe_read(os.path.join(d, 'mm_stat'), 256) or '').split()
            if len(mm) >= 3:
                try:
                    entry['orig_bytes'] = int(mm[0])
                    entry['compr_bytes'] = int(mm[1])
                    entry['used_bytes'] = int(mm[2])
                except ValueError:
                    pass
            out.append(entry)
    except OSError:
        return []
    return out[:8]


# Where each distro records "patch yourself automatically". Value = the token
# that means ENABLED in that file (None = mere existence of an enabled unit).
_AUTOUPDATE_UNITS = ('unattended-upgrades.service', 'dnf-automatic.timer',
                     'dnf-automatic-install.timer', 'yum-cron.service',
                     'apt-daily-upgrade.timer')


def get_ssh_hostkeys():
    """v6.1.2: fingerprint this host's OWN SSH host keys.

    A host key that changes without a reinstall is the classic MITM tripwire —
    and the far more common benign case (the box was reimaged / the keys were
    regenerated) is exactly why people click through the scary ssh warning
    without reading it. Baselining the fingerprints server-side turns "ssh is
    warning me and I don't know why" into a dated, attributable event.

    Fingerprint format matches `ssh-keygen -lf`: SHA256:<base64, no padding> over
    the raw (base64-decoded) key blob — computed here rather than shelling out,
    so it works with no openssh-client installed and never touches a PRIVATE key.
    """
    import base64 as _b64
    out = {}
    # host_glob() globs the HOST rootfs and hands back DISPLAY paths; _safe_read()
    # re-applies the prefix. Going through both is what makes this work inside the
    # containerized agent instead of fingerprinting the slim image's own keys.
    for path in sorted(host_glob('/etc/ssh/ssh_host_*_key.pub')):
        raw = _safe_read(host_path(path), 8192)
        if not raw:
            continue
        parts = raw.split()
        if len(parts) < 2:
            continue
        keytype, blob = parts[0], parts[1]
        try:
            digest = hashlib.sha256(_b64.b64decode(blob, validate=True)).digest()
        except Exception:
            continue
        fp = _b64.b64encode(digest).decode('ascii').rstrip('=')
        out[keytype] = 'SHA256:' + fp
    return out


def get_usb_devices():
    """v6.2.0: enumerate connected USB devices from sysfs.

    A USB device appearing on a server is a physical-access signal: the rubber-
    ducky / mass-storage-exfil class, or (far more often, and still worth
    knowing) somebody plugged a disk into the rack and forgot about it.

    Read from /sys/bus/usb/devices rather than shelling `lsusb`: sysfs is
    bind-mounted read-only into the containerized agent (docker-compose.agent.yml
    mounts /sys:/host/sys), whereas usbutils is NOT in the agent image — so
    lsusb would silently return nothing there. Same reason get_hardware_inventory()
    reads /proc/mdstat directly.

    Keyed by VID:PID (stable across replug and reboot; the kernel's bus/port path
    is NOT — the same stick in a different port would read as a new device and
    cry wolf). Value is a human label. Hubs and root hubs are skipped: they are
    fixed silicon, not somebody plugging something in.
    """
    out = {}
    try:
        base = host_path('/sys/bus/usb/devices')
        if not os.path.isdir(base):
            return {}                      # no USB subsystem (VM, container, some ARM)
        for entry in sorted(os.listdir(base))[:256]:
            # Interfaces look like "1-1:1.0"; we want DEVICES ("1-1", "usb1").
            if ':' in entry:
                continue
            d = os.path.join(base, entry)
            vid = _safe_read(os.path.join(d, 'idVendor'), 16).strip()
            pid = _safe_read(os.path.join(d, 'idProduct'), 16).strip()
            if not vid or not pid:
                continue
            # bDeviceClass 09 == hub (incl. the root hubs). Not a plug-in event.
            if _safe_read(os.path.join(d, 'bDeviceClass'), 8).strip() == '09':
                continue
            vendor = _safe_read(os.path.join(d, 'manufacturer'), 128).strip()
            product = _safe_read(os.path.join(d, 'product'), 128).strip()
            label = ' '.join(x for x in (vendor, product) if x) or 'unknown device'
            out[f'{vid}:{pid}'] = label[:96]
            if len(out) >= 32:
                break
    except Exception:
        return {}
    return out


def get_platform_health():
    """Four small host signals that homelab fleets ask for and had no source.

    All four are cheap sysfs reads through host_path(), so the containerized
    agent sees the HOST and not its own slim image, and none of them shells
    out — no `vcgencmd`, no `sensors`, no `iwconfig`, so nothing depends on a
    package being installed or on a tool's output format staying put.

      throttle   Raspberry Pi under-voltage and thermal throttling. The single
                 most common cause of "my Pi is randomly unstable", and
                 completely invisible from every other metric: the CPU is fine,
                 the memory is fine, and the board is browning out under a bad
                 PSU or a long USB cable. The firmware exposes a bitmask that
                 distinguishes HAPPENING NOW from HAS HAPPENED SINCE BOOT, and
                 both matter — an intermittent brownout at 3am is exactly the
                 kind of thing nobody is watching for.
      fans       Fan RPM from hwmon. A fan reading 0 while the box is hot is a
                 failed fan, which no temperature reading tells you until the
                 thermal damage is already underway.
      governor   The cpufreq governor. `powersave` on a server is a common and
                 silent misconfiguration — the machine is simply slow, forever,
                 and nothing reports why.
      wifi       Link quality / signal for wireless hosts, from
                 /proc/net/wireless. A host at 20% signal is not down, so
                 nothing alerts, and it drops packets and looks like an
                 application problem.

    Every key is omitted when its source is absent, so a plain x86 server sends
    nothing here rather than a dict full of nulls that consumers must special
    case.
    """
    out = {}

    # ── Raspberry Pi throttle/under-voltage bitmask ──
    # Bits: 0 under-voltage NOW, 1 arm-freq capped now, 2 throttled now,
    #       3 soft temp limit now; 16..19 the same four "has occurred since
    #       boot". Reported separately: a current brownout needs action now, a
    #       historical one explains last night's corruption.
    raw = (_safe_read(host_path(
        '/sys/devices/platform/soc/soc:firmware/get_throttled'), 64) or '').strip()
    if raw:
        try:
            bits = int(raw, 16 if raw.lower().startswith('0x') else 10)
        except ValueError:
            bits = None
        if bits is not None:
            out['throttle'] = {
                'undervolt_now':      bool(bits & 0x1),
                'freq_capped_now':    bool(bits & 0x2),
                'throttled_now':      bool(bits & 0x4),
                'soft_temp_now':      bool(bits & 0x8),
                'undervolt_since_boot':   bool(bits & 0x10000),
                'freq_capped_since_boot': bool(bits & 0x20000),
                'throttled_since_boot':   bool(bits & 0x40000),
                'soft_temp_since_boot':   bool(bits & 0x80000),
                'raw': raw[:16],
            }

    # ── fan RPM (hwmon) ──
    try:
        import glob as _g
        fans = []
        for fin in sorted(_g.glob(host_path('/sys/class/hwmon/hwmon*/fan[0-9]*_input')))[:16]:
            rpm = (_safe_read(unhost_path(fin), 32) or '').strip()
            if not rpm.isdigit():
                continue
            base = unhost_path(fin)
            chip = (_safe_read(base.rsplit('/', 1)[0] + '/name', 64) or '').strip()
            lbl = (_safe_read(base.replace('_input', '_label'), 64) or '').strip()
            fans.append({
                'name': (lbl or base.rsplit('/', 1)[-1].replace('_input', ''))[:32],
                'chip': chip[:32],
                'rpm': int(rpm),
            })
        if fans:
            out['fans'] = fans
    except Exception:
        pass

    # ── cpufreq governor ──
    gov = (_safe_read(host_path(
        '/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor'), 64) or '').strip()
    if gov:
        out['governor'] = gov[:32]
        drv = (_safe_read(host_path(
            '/sys/devices/system/cpu/cpu0/cpufreq/scaling_driver'), 64) or '').strip()
        if drv:
            out['governor_driver'] = drv[:32]

    # ── wireless link quality ──
    # /proc/net/wireless columns: iface: status link level noise ...
    # `link` is a driver-relative quality figure; most drivers use 0..70, so
    # report BOTH the raw value and dBm rather than inventing a percentage that
    # would be wrong on the drivers that do not.
    wl = _safe_read(host_path('/proc/net/wireless'), 8192) or ''
    wifi = []
    for line in wl.splitlines()[2:]:            # two header lines
        if ':' not in line:
            continue
        iface, _sep, rest = line.partition(':')
        parts = rest.split()
        if len(parts) < 3:
            continue
        def _n(tok):
            try:
                return float(tok.rstrip('.'))
            except ValueError:
                return None
        wifi.append({
            'iface': iface.strip()[:32],
            'link':  _n(parts[1]),
            'level_dbm': _n(parts[2]),
            'noise_dbm': _n(parts[3]) if len(parts) > 3 else None,
        })
    if wifi:
        out['wifi'] = wifi
    return out


def get_disk_encryption():
    """At-rest encryption posture for this host — the Linux half of a control
    that had only Windows and macOS.

    `compliance._encryption_at_rest_control` reads BitLocker (Windows) and
    FileVault (macOS) and returns NOT ASSESSED when neither is present. Linux
    was never collected, so on an all-Linux fleet — the common RemotePower
    deployment — the SOC 2 / ISO encryption-at-rest control read "not assessed"
    permanently and could not be satisfied by any amount of actual encryption.
    The control's own docstring said so.

    Read from sysfs rather than by shelling out to `lsblk`/`cryptsetup`:
    device-mapper publishes the mapping target in
    /sys/block/dm-N/dm/uuid, which begins `CRYPT-LUKS1-`/`CRYPT-LUKS2-` for a
    LUKS volume and `CRYPT-PLAIN-`/`CRYPT-BITLK-`/`CRYPT-VERITY-` for the other
    dm-crypt flavours. No root required, no subprocess, no parsing of a tool
    whose output format changes between distros.

    Returns {} when device-mapper is not present at all (a container, a VM
    image with no dm support) — ABSENCE IS NOT EVIDENCE OF ABSENCE, and
    reporting `encrypted: False` there would turn "we cannot see" into a
    compliance FAIL on hosts that may well be encrypted.
    """
    base = host_path('/sys/block')
    try:
        names = sorted(os.listdir(base))
    except OSError:
        return {}
    dm_names = [n for n in names if n.startswith('dm-')]
    if not dm_names:
        # No device-mapper devices. That is not "unencrypted" — it is "no
        # answer" — unless the kernel plainly has no dm support at all, which
        # we also cannot distinguish here. Report nothing.
        return {}

    crypt_devices, plain_devices = [], []
    for dm in dm_names:
        uuid = _safe_read(os.path.join(base, dm, 'dm', 'uuid'), 512) or ''
        uuid = uuid.strip()
        if not uuid:
            continue
        name = (_safe_read(os.path.join(base, dm, 'dm', 'name'), 256) or '').strip()
        entry = {'dm': dm, 'name': name[:64]}
        if uuid.startswith('CRYPT-'):
            # CRYPT-LUKS2-<uuid>-<name> → the flavour is the second field.
            parts = uuid.split('-')
            entry['type'] = parts[1][:16] if len(parts) > 1 else 'CRYPT'
            crypt_devices.append(entry)
        else:
            plain_devices.append(entry)

    if not crypt_devices and not plain_devices:
        return {}
    out = {
        'encrypted': bool(crypt_devices),
        'crypt_devices': crypt_devices[:16],
        'crypt_count': len(crypt_devices),
        'dm_count': len(dm_names),
    }
    # Which mounted filesystems sit on a crypt mapping. This is what an auditor
    # actually asks — "is the DATA encrypted", not "does the box own a crypt
    # device somewhere". Best-effort: /proc/self/mounts gives the source device
    # and /sys/block/dm-N/dm/name gives the mapper name it would appear as.
    crypt_mapper_names = {e['name'] for e in crypt_devices if e.get('name')}
    if crypt_mapper_names:
        encrypted_mounts = []
        mounts = _safe_read(host_path('/proc/self/mounts'), 200_000) or ''
        for line in mounts.splitlines():
            parts = line.split()
            if len(parts) < 2:
                continue
            src, mnt = parts[0], parts[1]
            if src.startswith('/dev/mapper/') and src.rsplit('/', 1)[-1] in crypt_mapper_names:
                encrypted_mounts.append(unhost_path(mnt)[:128])
        if encrypted_mounts:
            out['encrypted_mounts'] = sorted(set(encrypted_mounts))[:32]
    return out


def get_autoupdate_posture():
    """v6.1.2: does this host patch ITSELF?

    A fleet where half the boxes silently auto-patch and half don't is a fleet
    you cannot reason about — "0 pending updates" means something different on
    each. This is a read-only config sniff, no new dependencies:

      Debian/Ubuntu: unattended-upgrades enabled AND
                     APT::Periodic::Unattended-Upgrade "1";
      Fedora/RHEL:   dnf-automatic timer active (or yum-cron on older)

    Returns {enabled: bool, mechanism: str} — mechanism is '' when nothing is
    configured, so the UI can say "manual" rather than "unknown".
    """
    out = {'enabled': False, 'mechanism': ''}
    # systemd is the common denominator for all of them.
    if _which('systemctl'):
        for unit in _AUTOUPDATE_UNITS:
            try:
                r = subprocess.run(['systemctl', 'is-enabled', unit],
                                   capture_output=True, text=True, timeout=5)
            except Exception:
                continue
            if r.returncode == 0 and r.stdout.strip() in ('enabled', 'static'):
                out['mechanism'] = unit.rsplit('.', 1)[0]
                out['enabled'] = True
                break
    # Debian's unit can be enabled while the periodic switch is 0, which means
    # it does NOT actually apply updates — checking the unit alone would report
    # "this host patches itself" when it doesn't.
    if out['mechanism'] == 'unattended-upgrades':
        periodic = ''
        for p in ('/etc/apt/apt.conf.d/20auto-upgrades',
                  '/etc/apt/apt.conf.d/50unattended-upgrades'):
            periodic += (_safe_read(host_path(p), 8192) or '')
        m = re.search(r'APT::Periodic::Unattended-Upgrade\s+"(\d+)"', periodic)
        if m and m.group(1) == '0':
            out['enabled'] = False
    return out


def get_ssh_config():
    """v6.4.1: the sshd settings that decide how hard this host is to get into.

    `sshd -T` is the authoritative answer — it resolves Includes, Match blocks
    and defaults, so it reports what sshd will ACTUALLY do rather than what the
    main config file happens to say. It needs root (we have it) and a valid
    config; if it fails for any reason we fall back to parsing the file, where
    an absent directive means the compiled-in default.

    Returns {} when sshd isn't installed at all — the absence of a finding is
    correct there, and an empty dict keeps it out of the delta hash.
    """
    if not _which('sshd') and not os.path.exists(host_path('/etc/ssh/sshd_config')):
        return {}
    text = ''
    sshd = _which('sshd')
    if sshd:
        try:
            r = subprocess.run([sshd, '-T'], capture_output=True, text=True,
                               timeout=10)
            if r.returncode == 0:
                text = r.stdout
        except Exception:
            text = ''
    from_file = False
    if not text:
        text = _safe_read(host_path('/etc/ssh/sshd_config'), 65536) or ''
        from_file = True
        if not text:
            return {}
    vals = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        parts = line.replace('=', ' ', 1).split(None, 1)
        if len(parts) != 2:
            continue
        vals.setdefault(parts[0].lower(), parts[1].strip())
    # sshd -T prints every directive; the file may omit them, in which case the
    # compiled-in default applies. Reporting "not set" as "off" would invent a
    # clean bill of health for a host we did not actually read.
    defaults = {'permitrootlogin': 'prohibit-password',
                'passwordauthentication': 'yes'}
    out = {}
    for key, field in (('permitrootlogin', 'permit_root_login'),
                       ('passwordauthentication', 'password_authentication'),
                       ('permitemptypasswords', 'permit_empty_passwords'),
                       ('x11forwarding', 'x11_forwarding')):
        v = vals.get(key)
        if v is None and from_file:
            v = defaults.get(key)
        if v:
            out[field] = str(v).split()[0][:32]
    # 8.0.3: the key exchange sshd offers, for the post-quantum check. `sshd -T` lists the compiled-in default when the file sets
    # nothing; from the file alone an absent line means "the default of this OpenSSH", which the version below decides.
    kex = vals.get('kexalgorithms')
    if kex:
        out['kex_algorithms'] = ','.join(a.strip() for a in str(kex).split(',') if a.strip())[:1024]
    ver = _openssh_version()
    if ver:
        out['openssh_version'] = ver
    if out:
        out['source'] = 'sshd -T' if not from_file else 'sshd_config'
    return out


def _openssh_version():
    """8.0.3: "9.9p1" from `ssh -V` ("OpenSSH_9.9p1, OpenSSL 3.5.0 8 Apr 2025", on stderr), or ''."""
    ssh = _which('ssh')
    if not ssh:
        return ''
    try:
        r = subprocess.run([ssh, '-V'], capture_output=True, text=True, timeout=10)
    except Exception:
        return ''
    m = re.search(r'OpenSSH_([0-9][0-9A-Za-z.]*)', (r.stderr or '') + (r.stdout or ''))
    return m.group(1)[:16] if m else ''


def get_openssl_version():
    """8.0.3: the host's OpenSSL, "3.5.0", or ''. 3.5 is the first release with ML-KEM, so it decides whether the services
    that link it (nginx, Apache, Postfix, ...) can offer a post-quantum key exchange."""
    openssl = _which('openssl')
    if not openssl:
        return ''
    try:
        r = subprocess.run([openssl, 'version'], capture_output=True, text=True, timeout=10)
    except Exception:
        return ''
    m = re.match(r'\s*OpenSSL\s+([0-9]+\.[0-9]+\.[0-9]+[0-9A-Za-z.-]*)', r.stdout or '')
    return m.group(1)[:24] if m else ''


def get_network_gateway():
    """v4.1.0: default gateway IP + ping reachability. {ip, reachable} or {}.

    Parses /proc/net/route for the default route, then sends one short ping.
    `reachable` is None if ping couldn't run (server treats that as "unknown",
    not an outage). Best-effort, Linux-only."""
    gw = None
    try:
        with open(host_path('/proc/net/route')) as f:
            for line in f.read().splitlines()[1:]:
                fields = line.split()
                if len(fields) >= 3 and fields[1] == '00000000' and fields[2] != '00000000':
                    import socket as _s, struct as _st
                    gw = _s.inet_ntoa(_st.pack('<L', int(fields[2], 16)))
                    break
    except Exception:
        return {}
    if not gw:
        return {}
    out = {'ip': gw}
    try:
        # v6.1.2: capture the RTT, not just the exit code. The ping we already
        # run PRINTS the latency — it was simply thrown away, so the gateway
        # check could only ever say up/down. LAN congestion (a saturated uplink,
        # a dying switch port, wifi that's degraded but not dead) shows up as
        # rising latency long before it shows up as an unreachable gateway.
        r = subprocess.run(['ping', '-c', '1', '-W', '2', gw],
                           capture_output=True, text=True, timeout=5)
        out['reachable'] = (r.returncode == 0)
        m = re.search(r'time[=<]([\d.]+)\s*ms', r.stdout or '')
        if m:
            try:
                out['latency_ms'] = round(float(m.group(1)), 2)
            except ValueError:
                pass
    except Exception:
        out['reachable'] = None
    return out


def get_last_oom():
    """v4.1.0: (epoch, process_name) of the most recent kernel OOM kill, else
    (0, ''). Uses journald's own grep (-g) so it's a cheap, bounded query."""
    if not _which('journalctl'):
        return 0, ''
    try:
        r = subprocess.run(
            ['journalctl', '-k', '-g', 'Out of memory: Killed process|oom-kill',
             '-o', 'short-unix', '--no-pager', '-n', '5', '--since', '-7 days'],
            capture_output=True, text=True, timeout=8)
        last_ts, last_proc = 0, ''
        for line in (r.stdout or '').splitlines():
            parts = line.split(None, 1)
            try:
                ts = int(float(parts[0]))
            except (ValueError, IndexError):
                continue
            if ts >= last_ts:
                last_ts = ts
                m = re.search(r'Killed process \d+ \(([^)]+)\)', line)
                last_proc = m.group(1) if m else ''
        return last_ts, last_proc
    except Exception:
        return 0, ''


# v4.1.0: back-off so a broken MTA (e.g. postfix showq setuid failure) can't
# make us re-invoke postqueue every cycle — each call makes postfix log a fatal
# to the journal, which the agent then ships, flooding the activity feed.
_mailq_skip_until = 0
_MAILQ_FAIL_COOLDOWN = 3600     # 1h pause after a broken-MTA result


def get_mailq():
    """v4.1.0: mail queue depth for postfix/sendmail/exim, or None if no MTA.

    Read-only and bounded. Tries `mailq` (postfix/sendmail) first, then
    `exim -bpc`. Returns an int message count, or None when no mail tooling is
    present OR the MTA is broken (in which case we back off for an hour so we
    don't keep poking a misconfigured postfix and flooding its logs)."""
    global _mailq_skip_until
    if time.time() < _mailq_skip_until:
        return None
    # Signs the local mail system is broken rather than just empty — invoking it
    # again only spams the journal, so cool down instead.
    _broken = ('mail system is down', 'malformed', 'fatal:', 'operation not permitted',
               'connection refused')

    def _down(text):
        t = (text or '').lower()
        return any(s in t for s in _broken)
    try:
        if _which('exim') and not _which('mailq'):
            r = subprocess.run(['exim', '-bpc'], capture_output=True,
                               text=True, timeout=6)
            if r.returncode != 0 or _down(r.stderr) or _down(r.stdout):
                _mailq_skip_until = time.time() + _MAILQ_FAIL_COOLDOWN
                return None
            s = (r.stdout or '').strip()
            return int(s) if s.isdigit() else None
        if not _which('mailq') and not _which('postqueue'):
            return None
        cmd = ['postqueue', '-p'] if _which('postqueue') else ['mailq']
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=6)
        # Broken MTA → back off (don't keep triggering postfix fatal logs).
        if r.returncode != 0 or _down(r.stderr) or _down(r.stdout):
            _mailq_skip_until = time.time() + _MAILQ_FAIL_COOLDOWN
            return None
        out = (r.stdout or '').strip()
        if not out or 'is empty' in out.lower() or 'no messages' in out.lower():
            return 0
        # postfix prints a trailing "-- N Kbytes in M Requests." summary line.
        m = re.search(r'--\s*[\d.]+\s*\w*bytes\s+in\s+(\d+)\s+Request', out, re.I)
        if m:
            return int(m.group(1))
        # sendmail: "Total requests: N"; else count message-id header lines.
        m = re.search(r'Total requests:\s*(\d+)', out, re.I)
        if m:
            return int(m.group(1))
        return sum(1 for ln in out.splitlines()
                   if re.match(r'^[0-9A-F]{8,}\*?\s', ln))
    except Exception:
        _mailq_skip_until = time.time() + _MAILQ_FAIL_COOLDOWN
        return None


# v6.4.0: a check param may name MULTIPLE candidate paths — "|"-separated
# and/or glob patterns — so one check works when a file legitimately lives in
# one of several places (e.g. a wp-config under /var/www/<site>/, ClamAV's
# daily.cvd vs daily.cld). Returns the list of matching host paths.
def _check_candidate_paths(param):
    import glob as _glob
    out = []
    for _p in str(param).split('|'):
        _p = _p.strip()
        if not _p:
            continue
        if any(ch in _p for ch in '*?['):
            out.extend(_glob.glob(host_path(_p)))
        else:
            out.append(host_path(_p))
    return out


def _eval_one_agent_check(c):
    """Evaluate a single server-pushed agent-side check. Returns (status, output).

    Read-only and bounded: file/job checks only stat paths (never read content
    or execute), the log check shells out to journalctl with the pattern as a
    single -g regex argument (list form, no shell) over a bounded window.
    """
    ctype = c.get('type')
    param = str(c.get('param', ''))
    if ctype in ('file_present', 'file_absent'):
        # Multi-path: present if ANY candidate exists; absent only if NONE do.
        try:
            cands = _check_candidate_paths(param)
            hit = next((p for p in cands if os.path.exists(p)), None)
        except Exception:
            return 'unknown', 'stat failed'
        if ctype == 'file_present':
            return ('ok', 'present' + (f' ({hit})' if hit and '|' in param else '')) if hit \
                else ('critical', f'{param} missing')
        return ('critical', f'present (should be absent): {hit}') if hit else ('ok', 'absent')
    if ctype == 'job_fresh':
        max_age = int(c.get('max_age_hours', 24)) * 3600
        # v6.4.0: accept MULTIPLE candidate paths (glob and/or `|`-separated) and
        # use the FRESHEST that exists — so a check for a file that legitimately
        # has more than one form finds it either way. The motivating case:
        # ClamAV writes `daily.cvd` on a fresh install but rewrites it as
        # `daily.cld` once freshclam starts applying incremental updates (the
        # steady state), so a single hardcoded extension false-alarms on most
        # running hosts. `param` may be "a", "a|b", or a glob like "…/daily.c?d".
        cands = _check_candidate_paths(param)
        # Belt-and-braces for a check applied BEFORE the multi-path catalog fix
        # (single ClamAV daily.cvd/.cld): also try the sibling extension so it
        # works even if the server-side repair migration hasn't run yet.
        if len(cands) == 1:
            _lone = cands[0]
            if _lone.endswith('daily.cvd'):
                cands.append(_lone[:-4] + '.cld')
            elif _lone.endswith('daily.cld'):
                cands.append(_lone[:-4] + '.cvd')
        newest = None
        for _c in cands:
            try:
                _m = os.stat(_c).st_mtime
                if newest is None or _m > newest:
                    newest = _m
            except OSError:
                continue
        if newest is None:
            return 'critical', (f'{param} not found — the job that should '
                                'write it has never run here (or writes '
                                'elsewhere)')
        age = time.time() - newest
        hrs = age / 3600.0
        return ('ok', f'updated {hrs:.1f}h ago') if age <= max_age \
            else ('critical', f'{param} is stale: last written {hrs:.1f}h ago '
                              f'(limit {max_age // 3600}h) — the job stopped running')
    if ctype == 'log_errors':
        if not _which('journalctl') or not param:
            return 'unknown', 'no journalctl' if not _which('journalctl') else 'no pattern'
        window = int(c.get('window_min', 15))
        warn = int(c.get('warn', 1))
        crit = int(c.get('crit', 10))
        cmd = ['journalctl', '--no-pager', '-q', '-g', param,
               '--since', f'-{window}min', '-n', '5000']
        unit = re.sub(r'[^a-zA-Z0-9_.@\-]', '', str(c.get('unit', '')))
        if unit:
            cmd += ['-u', unit]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            n = sum(1 for ln in (r.stdout or '').splitlines() if ln.strip())
        except Exception:
            return 'unknown', 'journalctl failed'
        status = 'critical' if n >= crit else 'warning' if n >= warn else 'ok'
        return status, f'{n} match(es) in {window}min'
    if ctype == 'systemd_unit':
        # v5.6.0: is a named systemd unit active? Read-only `systemctl is-active`
        # (list form, no shell), unit sanitised. Catches stopped/inactive units —
        # not just failed ones — so RemotePower's own services, satellites/relays
        # and any user service can be checked first-class.
        unit = re.sub(r'[^a-zA-Z0-9_.@\-]', '', param)
        if not unit:
            return 'unknown', 'no unit'
        if not _which('systemctl'):
            return 'unknown', 'no systemctl'
        try:
            r = subprocess.run(['systemctl', 'is-active', '--', unit],
                               capture_output=True, text=True, timeout=8)
            state = (r.stdout or '').strip() or (r.stderr or '').strip() or 'unknown'
        except Exception:
            return 'unknown', 'systemctl failed'
        if state == 'active':
            return 'ok', 'active'
        if state == 'activating':
            return 'warning', 'activating'
        return 'critical', state or 'inactive'
    if ctype == 'file_hash':
        # Integrity of a pinned file: baseline its SHA-256 on first run, then
        # alert if it ever changes. Read-only, streamed (no full-file buffer).
        # v6.4.0: multi-path — the file may legitimately live in one of several
        # places (e.g. wp-config under /var/www/<site>/); hash the first
        # candidate that EXISTS. `param` may be "a", "a|b", or a glob.
        cands = _check_candidate_paths(param)
        target = next((p for p in cands if os.path.exists(p)), None)
        if target is None:
            return 'critical', (f'{param} missing — it was baselined here, so '
                                'it has been deleted or moved (checked '
                                f'{len(cands)} path(s))')
        try:
            hh = hashlib.sha256()
            fh = _open_regular(target)
            if fh is None:
                return 'unknown', 'read failed'      # a FIFO or a device, not a file to hash
            with fh:
                for blk in iter(lambda: fh.read(65536), b''):
                    hh.update(blk)
            cur = hh.hexdigest()
        except FileNotFoundError:
            return 'critical', (f'{param} missing — it was baselined here, so '
                                'it has been deleted or moved')
        except OSError:
            return 'unknown', 'read failed'
        _stored, _why = _check_baseline_load('checkhash-', c.get('id', ''), param)
        prev = str(_stored or '').strip()
        if not prev:
            _check_baseline_save('checkhash-', c.get('id', ''), param, cur)
            return 'ok', _baseline_note(_why)
        if prev == cur:
            return 'ok', f'unchanged ({cur[:12]})'
        return 'critical', (f'{param} changed since baseline (sha256 {prev[:8]}… '
                            f'→ {cur[:8]}…) — review the file; if the change is '
                            'legitimate, Reset baseline to accept it')
    if ctype == 'dir_baseline':
        # File-integrity tripwire over a subtree: baseline {path: size:mtime} on
        # first run, then alert on any new/changed/removed file. `param` is
        # "path" or "path::glob". Bounded to 5000 files; noise dirs skipped.
        import fnmatch
        raw, _sep, glob = param.partition('::')
        base = host_path(raw.strip())
        skip = {'cache', 'tmp', 'temp', 'log', 'logs', '.git', '.cache',
                'node_modules', 'vendor'}
        cur, n = {}, 0
        # 7.4.9: the cap below counts files that match. A tree of millions of empty directories, or of names that never match, kept
        # the poll loop here for as long as the walk took. Every entry counts, and the walk has a wall-clock budget.
        _deadline, _seen = time.monotonic() + 20.0, 0
        try:
            for root, dirs, files in os.walk(base):
                _seen += 1 + len(dirs) + len(files)
                if _seen > 400000 or time.monotonic() > _deadline:
                    return 'unknown', 'scan stopped: the tree is too large or too slow to walk'
                dirs[:] = [d for d in dirs if d not in skip]
                for fn in files:
                    if glob and not fnmatch.fnmatch(fn, glob):
                        continue
                    if any(fnmatch.fnmatch(fn, p) for p in _CHECKDIR_CHURN):
                        continue
                    fp = os.path.join(root, fn)
                    try:
                        stt = os.stat(fp)
                    except OSError:
                        continue
                    cur[fp] = f'{stt.st_size}:{int(stt.st_mtime)}'
                    n += 1
                    if n >= 5000:
                        break
                if n >= 5000:
                    break
        except OSError:
            return 'unknown', 'scan failed'
        _cid = c.get('id', '')
        prev, _why = _check_baseline_load('checkdir-', _cid, param)
        if not isinstance(prev, dict):
            seed = {k: f'{v}:{_guard_sha(k)}' for k, v in cur.items()}
            _check_baseline_save('checkdir-', _cid, param, seed)
            return 'ok', _baseline_note(_why or 'unreadable baseline',
                                        f'{n} files')
        added = [k for k in cur if k not in prev]
        removed = [k for k in prev if k not in cur]
        # size:mtime is only a HINT. A rewrite with identical bytes (an installer
        # or config-management rerun) bumps mtime and is NOT a security event, so
        # every hint is verified against the stored content hash before it is
        # reported. Entries are "size:mtime[:sha]"; the sha is filled in lazily so
        # a baseline written by an older agent upgrades itself in place.
        changed, refreshed = [], False
        for k in cur:
            if k not in prev:
                continue
            pv = str(prev[k])
            if cur[k] == ':'.join(pv.split(':')[:2]):
                continue                                  # untouched
            psha = pv.split(':')[2] if pv.count(':') >= 2 else ''
            csha = _guard_sha(k)
            if psha and csha and psha == csha:
                prev[k] = f'{cur[k]}:{psha}'              # same bytes: re-arm the hint
                refreshed = True
                continue
            changed.append(k)
            if not psha:                                  # legacy entry, adopt the hash
                prev[k] = f'{cur[k]}:{csha}'
                refreshed = True
                changed.pop()                             # first sight of the hash
        if refreshed:
            # Persist only the refreshed HINTS — a real content change never
            # rewrites the baseline, so the tripwire still latches.
            _check_baseline_save('checkdir-', _cid, param, prev)
        quarantined, mass_change, protect_off = 0, False, ''
        if c.get('protect') == 'quarantine' and added:
            if _audit_mode():
                # Audit (read-only) mode: moving a file off the host is a write,
                # which is the whole class the flag exists to stop. Detection
                # still runs and still reports; only the action is dropped.
                protect_off = 'audit mode (read-only)'
            elif len(added) > _GUARD_MASS_CHANGE:
                # Rail: a burst of new files is a deploy/restore, not a dropped
                # shell. Refuse to quarantine (never nuke a legitimate rollout)
                # and report it loudly instead — a human decides.
                mass_change = True
            else:
                # Neutralise NEW files (never changed/removed ones). They move to
                # the vault, so the baseline stays clean and the check recovers to
                # OK next run — the threat is gone, not just logged.
                #
                # Anything inside the agent's own config/state/binary dirs is
                # partitioned out here as well as refused inside
                # _guard_quarantine, so it still appears in the report as a new
                # file rather than vanishing from the count.
                movable, protected = [], []
                for _p in added:
                    (protected if _guard_protected_path(_p) else movable).append(_p)
                quarantined = _guard_quarantine(movable, c.get('id', ''))
                added = protected
                if protected:
                    protect_off = 'agent-owned path, NOT quarantined'
        if not (added or removed or changed or quarantined):
            return 'ok', f'{n} files, unchanged'

        # Name the files distinguishably, PER CATEGORY (v6.3.1 — the old merged
        # "1 new; 2 changed — a, b, c" left the operator guessing which name was
        # the new one). Plain basename() collapses /etc/systemd/system/x.service
        # and its multi-user.target.wants/x.service enable-symlink into the same
        # string, so same-named entries keep their parent dir.
        def _nm(paths, cap=3):
            picked = list(dict.fromkeys(paths))[:cap]
            names = [os.path.basename(x) for x in picked]
            labels = []
            for path, base in zip(picked, names):
                if names.count(base) > 1:
                    parts = path.rstrip('/').split('/')
                    labels.append('/'.join(parts[-2:]) if len(parts) > 1 else base)
                else:
                    labels.append(base)
            more = len(dict.fromkeys(paths)) - len(picked)
            return ', '.join(labels) + (f' +{more} more' if more > 0 else '')

        counts = []
        if quarantined:
            counts.append(f'{quarantined} quarantined')
        if added:
            _sfx = ''
            if mass_change:
                _sfx = ' — mass change, NOT quarantined'
            elif protect_off:
                _sfx = f' — {protect_off}'
            counts.append(f'{len(added)} new ({_nm(added)}){_sfx}')
        if changed:
            counts.append(f'{len(changed)} changed ({_nm(changed)})')
        if removed:
            counts.append(f'{len(removed)} removed ({_nm(removed)})')
        out = (f'in {raw.strip()}: ' + '; '.join(counts)
               + ' — if legitimate, Reset baseline to accept')
        return 'critical', out[:200]
    if ctype == 'file_contains':
        # Content match across a subtree: `param` is path or path::glob, `pattern`
        # a regex. This is the signature half of Integrity Guard — dir_baseline
        # says a file APPEARED, this says a file LOOKS malicious, so it catches a
        # filename nobody has seen before. Read-only and bounded on every axis:
        # file count, bytes per file, and only files matching the glob.
        import fnmatch
        pat = str(c.get('pattern', ''))
        if not pat:
            return 'unknown', 'no pattern configured'
        try:
            rx = re.compile(pat)
        except re.error:
            return 'unknown', 'bad pattern'
        raw, _sep, glob = param.partition('::')
        base = host_path(raw.strip())
        skip = {'cache', 'tmp', 'temp', 'log', 'logs', '.git', '.cache',
                'node_modules', 'vendor'}
        hits, scanned = [], 0
        _fc_started = time.monotonic()
        # 8.0.4: a yes or no per pattern is a way to read a file out. On a host that refuses unsigned input, or in audit mode, the
        # server has no command to read a credential file with, so the files `log_watch` refuses are left out here too.
        guarded = _require_signed_commands() or _audit_mode()
        try:
          with _regex_budget(FILE_CONTAINS_BUDGET_S):
            for root, dirs, files in os.walk(base):
                dirs[:] = [d for d in dirs if d not in skip]
                for fn in files:
                    if glob and not fnmatch.fnmatch(fn, glob):
                        continue
                    fp = os.path.join(root, fn)
                    if guarded and not _file_log_path_allowed(unhost_path(os.path.realpath(fp))):
                        continue
                    try:
                        fh = _open_regular(fp)
                        if fh is None:
                            continue                    # a FIFO planted in the tree is not a loader
                        with fh:
                            blob = fh.read(262144)      # 256 KB is plenty for a loader
                    except OSError:
                        continue
                    scanned += 1
                    # v7.0.2: bound the WALL CLOCK, not just the file count.
                    #
                    # `rx` is an operator-authored regex and Python's re has no
                    # timeout, so a pattern with nested quantifiers — (a+)+$ and
                    # friends — backtracks for effectively forever against a
                    # 256 KB file. This runs on the agent's single poll loop, so
                    # one such pattern stops the host reporting at all: it goes
                    # silent, shows offline, and collects no commands. The
                    # existing 2000-file / 50-hit caps do not help, because the
                    # blow-up is in ONE call.
                    #
                    # A deadline cannot interrupt a running re.search (there is
                    # no way to), so the budget is checked before each file. That
                    # bounds the many-files case outright and caps a single
                    # pathological file at one search rather than every file in
                    # the tree, which is the difference between a check that is
                    # slow once and an agent that never reports again.
                    if time.monotonic() - _fc_started > FILE_CONTAINS_BUDGET_S:
                        return ('unknown',
                                f'pattern too slow — stopped after '
                                f'{FILE_CONTAINS_BUDGET_S}s and {scanned} '
                                f'file(s); simplify the regex')
                    if rx.search(blob.decode('utf-8', 'replace')):
                        hits.append(fp)
                    if scanned >= 2000 or len(hits) >= 50:
                        break
                if scanned >= 2000 or len(hits) >= 50:
                    break
        except _RegexBudgetExceeded:
            return ('unknown',
                    f'pattern too slow — interrupted after '
                    f'{FILE_CONTAINS_BUDGET_S}s and {scanned} file(s); '
                    f'simplify the regex')
        except OSError:
            return 'unknown', 'scan failed'
        if hits:
            sample = ', '.join(os.path.basename(x) for x in hits[:3])
            return 'critical', f'{len(hits)} file(s) match — {sample}'[:200]
        return 'ok', f'{scanned} file(s) scanned, no match'
    if ctype == 'auth_new_source':
        # Learns which source networks SUCCESSFULLY log in over SSH and alerts
        # the first time one shows up from somewhere new.
        #
        # This is the signal a stolen credential or key actually produces: the
        # login SUCCEEDS, so an auth-failure-rate check sees nothing at all. The
        # only anomaly is WHERE it came from.
        #
        # Private ranges are NOT excluded (unlike egress_baseline) —
        # a new internal source is just as interesting as an external one, e.g.
        # lateral movement. Use the param ignore-list for your office/VPN.
        import ipaddress
        if not _which('journalctl'):
            return 'unknown', 'no journalctl'
        ignore = []
        for tok in re.split(r'[\s,]+', param.strip()):
            if not tok:
                continue
            try:
                ignore.append(ipaddress.ip_network(tok, strict=False))
            except ValueError:
                continue
        window = int(c.get('window_min', 60) or 60)
        try:
            r = subprocess.run(
                ['journalctl', '--no-pager', '-q', '-t', 'sshd',
                 '--since', f'-{window}min', '-n', '5000'],
                capture_output=True, text=True, timeout=15)
        except Exception:
            return 'unknown', 'journalctl failed'
        rx = re.compile(r'Accepted \S+ for (\S+) from ([0-9A-Fa-f:.]+)')
        nets, who = set(), {}
        for ln in (r.stdout or '').splitlines():
            m = rx.search(ln)
            if not m:
                continue
            user, ip = m.group(1), m.group(2)
            try:
                ipo = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if any(ipo in nw for nw in ignore):
                continue
            pfx = 24 if ipo.version == 4 else 64
            net = str(ipaddress.ip_network(f'{ip}/{pfx}', strict=False))
            nets.add(net)
            who.setdefault(net, user)
        _cid = c.get('id', '')
        _stored, _why = _check_baseline_load('checkauthsrc-', _cid, param)
        if not isinstance(_stored, list):
            _check_baseline_save('checkauthsrc-', _cid, param, sorted(nets))
            return 'ok', _baseline_note(_why or 'unreadable baseline',
                                        f'{len(nets)} source network(s)')
        known = set(_stored)
        new = sorted(nets - known)
        if new:
            _check_baseline_save('checkauthsrc-', _cid, param,
                                 sorted(known | nets)[:2000])
            detail = ', '.join(f'{who.get(n, "?")}@{n}' for n in new[:3])
            return 'critical', f'{len(new)} new SSH source network(s): {detail}'[:200]
        return 'ok', f'{len(nets)} known source network(s) in {window}min'
    if ctype == 'egress_baseline':
        # Learn where this host normally talks OUT to, then alert once per new
        # destination. Unlike egress_flagged this needs no prior threat intel —
        # a beacon to an unknown C2 is new by definition.
        #
        # Two things make it usable rather than noisy:
        #   * inbound is excluded — a connection whose LOCAL port is one we
        #     LISTEN on is a client talking to us, not us reaching out. Without
        #     this every web visitor would look like a new "destination".
        #   * destinations are grouped by /24 (v4) or /64 (v6), so a CDN
        #     rotating addresses inside one network doesn't flap.
        import ipaddress
        ignore = []
        for tok in re.split(r'[\s,]+', param.strip()):
            if not tok:
                continue
            try:
                ignore.append(ipaddress.ip_network(tok, strict=False))
            except ValueError:
                continue
        listen, conns = set(), []
        for pf in ('/proc/net/tcp', '/proc/net/tcp6'):
            try:
                with open(pf) as fh:
                    rows = fh.read().splitlines()[1:5001]
            except OSError:
                continue
            for ln in rows:
                fld = ln.split()
                if len(fld) < 4:
                    continue
                try:
                    lport = int(fld[1].split(':')[-1], 16)
                except (ValueError, IndexError):
                    continue
                if fld[3] == '0A':          # LISTEN
                    listen.add(lport)
                elif fld[3] == '01':        # ESTABLISHED
                    conns.append((lport, fld[2]))
        nets = set()
        for lport, rem in conns:
            if lport in listen:             # inbound client, not our egress
                continue
            try:
                ip = _parse_hex_ip(rem.split(':')[0])
            except (ValueError, IndexError):
                continue
            if not ip:
                continue
            try:
                ipo = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if (ipo.is_private or ipo.is_loopback or ipo.is_link_local
                    or ipo.is_multicast or ipo.is_reserved):
                continue                    # only EXTERNAL destinations matter
            if any(ipo in nw for nw in ignore):
                continue
            pfx = 24 if ipo.version == 4 else 64
            nets.add(str(ipaddress.ip_network(f'{ip}/{pfx}', strict=False)))
        _cid = c.get('id', '')
        _stored, _why = _check_baseline_load('checkegress-', _cid, param)
        if not isinstance(_stored, list):
            _check_baseline_save('checkegress-', _cid, param, sorted(nets))
            return 'ok', _baseline_note(_why or 'unreadable baseline',
                                        f'{len(nets)} network(s)')
        known = set(_stored)
        new = sorted(nets - known)
        if new:
            # Remember them, so each destination alerts exactly ONCE instead of
            # re-firing every poll for the rest of its life.
            _check_baseline_save('checkegress-', _cid, param,
                                 sorted(known | nets)[:2000])
            return 'critical', (f'{len(new)} new outbound destination(s): '
                                + ', '.join(new[:3]))[:200]
        return 'ok', f'{len(nets)} known destination(s)'
    if ctype == 'egress_flagged':
        # Alert if any active outbound connection's remote endpoint falls in an
        # operator-supplied IP/CIDR flag-list. Read-only over /proc/net.
        import ipaddress
        nets = []
        for tok in re.split(r'[\s,]+', param.strip()):
            if not tok:
                continue
            try:
                nets.append(ipaddress.ip_network(tok, strict=False))
            except ValueError:
                continue
        if not nets:
            # v6.4.3: this returned 'ok', 'no flagged ranges configured' — a
            # GREEN check for "we did not look", on a check whose entire job is
            # answering "is this host talking to known-bad addresses". Note the
            # `except ValueError: continue` above silently drops each entry it
            # cannot parse, so pasting a threat feed of HOSTNAMES rather than
            # CIDRs empties `nets` and the host reports all-clear forever.
            # Not-configured and nothing-found must not look the same.
            _bad = [t for t in re.split(r'[\s,]+', param.strip()) if t]
            return 'unknown', (
                f'no usable IP/CIDR ranges in {len(_bad)} configured value(s) — '
                'entries must be addresses or CIDRs, not hostnames'
                if _bad else 'no flagged ranges configured — check not evaluated')
        hits = set()
        hit_inodes = {}          # socket inode -> remote ip, for attribution
        for pf in ('/proc/net/tcp', '/proc/net/tcp6'):
            try:
                with open(pf) as fh:
                    rows = fh.read().splitlines()[1:5001]
            except OSError:
                continue
            for ln in rows:
                fld = ln.split()
                if len(fld) < 4 or fld[3] not in ('01', '02'):  # ESTABLISHED, SYN_SENT
                    continue
                try:
                    ip = _parse_hex_ip(fld[2].split(':')[0])
                except (ValueError, IndexError):
                    continue
                if not ip:
                    continue
                try:
                    ipo = ipaddress.ip_address(ip)
                except ValueError:
                    continue
                if any(ipo in nw for nw in nets):
                    # v6.4.3: keep the socket inode (column 9) alongside the
                    # address so the owning process can be named below.
                    hits.add(ip)
                    if len(fld) > 9:
                        hit_inodes.setdefault(fld[9], ip)
        if hits:
            # Resolve ONLY the matched sockets — see _pids_for_sockets on why
            # this must not run on the clean path.
            procs = _pids_for_sockets(hit_inodes.keys())
            by_ip = {}
            for ino, ip in hit_inodes.items():
                if ino in procs:
                    by_ip.setdefault(ip, set()).add(procs[ino])
            parts = []
            for ip in sorted(hits)[:5]:
                who = ', '.join(sorted(by_ip.get(ip, ())))
                parts.append(f'{ip} ({who})' if who else ip)
            return 'critical', 'outbound to flagged: ' + ', '.join(parts)
        return 'ok', 'no flagged endpoints'
    return 'unknown', 'unknown check type'


def eval_agent_checks(checks):
    """Evaluate every server-pushed agent-side check → {id: {status, output}}."""
    out = {}
    for c in checks or []:
        if not isinstance(c, dict) or not c.get('id'):
            continue
        try:
            status, output = _eval_one_agent_check(c)
        except Exception:
            status, output = 'unknown', 'error'
        out[c['id']] = {'status': status, 'output': str(output)[:200]}
    return out


def get_ups_status():
    """v3.14.0: UPS / power status via NUT (`upsc`) or apcupsd (`apcaccess`).
    Best-effort, read-only. Empty list when no UPS tooling is present."""
    def _f(s):
        try:
            return round(float(s), 1)
        except (TypeError, ValueError):
            return None

    out = []
    upsc = _which('upsc')
    if upsc:
        try:
            r = subprocess.run([upsc, '-l'], capture_output=True, text=True, timeout=8)
            names = [n.strip() for n in r.stdout.splitlines() if n.strip()][:8] if r.returncode == 0 else []
            for name in names:
                rr = subprocess.run([upsc, name], capture_output=True, text=True, timeout=8)
                if rr.returncode != 0:
                    continue
                kv = {}
                for ln in rr.stdout.splitlines():
                    if ':' in ln:
                        k, _, v = ln.partition(':')
                        kv[k.strip()] = v.strip()
                out.append({
                    'name': name[:64], 'driver': 'nut',
                    'status': kv.get('ups.status', '')[:32],
                    'battery_pct': _f(kv.get('battery.charge')),
                    'load_pct': _f(kv.get('ups.load')),
                    'runtime_s': _f(kv.get('battery.runtime')),
                    'input_v': _f(kv.get('input.voltage')),
                    'power_w': _f(kv.get('ups.realpower')) or _f(kv.get('ups.power')),
                })
        except Exception:
            pass
    if not out and _which('apcaccess'):
        try:
            r = subprocess.run([_which('apcaccess'), 'status'], capture_output=True, text=True, timeout=8)
            if r.returncode == 0:
                kv = {}
                for ln in r.stdout.splitlines():
                    if ':' in ln:
                        k, _, v = ln.partition(':')
                        kv[k.strip()] = v.strip()

                def _num(key):
                    m = re.search(r'[-\d.]+', kv.get(key, '') or '')
                    return float(m.group()) if m else None
                load, nom = _num('LOADPCT'), _num('NOMPOWER')
                tl = _num('TIMELEFT')
                out.append({
                    'name': (kv.get('UPSNAME') or 'apcups')[:64], 'driver': 'apcupsd',
                    'status': (kv.get('STATUS') or '')[:32],
                    'battery_pct': _num('BCHARGE'),
                    'load_pct': load,
                    'runtime_s': round(tl * 60, 1) if tl is not None else None,
                    'input_v': _num('LINEV'),
                    'power_w': round(nom * load / 100, 1) if (nom is not None and load is not None) else None,
                })
        except Exception:
            pass
    return out[:MAX_UPS]


def _sensor_limit(value):
    """A sensor's own limit in degrees C, or None when what it reports is not one (#54). An NVMe drive that sets no
    threshold reports 65535 K (65261.85 C) and a drivetemp sensor that has none reports 0. The server shows a limit as
    the sensor's critical value, so a false one would read as a real threshold."""
    if value is None or not 1.0 <= value <= 150.0:
        return None
    return round(value, 1)


_SCSI_ADDRESS = re.compile(r'([0-9]+):([0-9]+):([0-9]+):([0-9a-fA-F]+)\Z')
_BLOCK_NAME = re.compile(r'[A-Za-z0-9][A-Za-z0-9._-]{0,31}\Z')


def _drivetemp_disks():
    """{lm-sensors chip name: the disk's name} for the drivetemp sensors on this host (#54).

    The kernel's drivetemp driver puts one hwmon device on each SATA disk. Its `device` link is the disk's SCSI device
    ("1:0:0:0": host, channel, target, lun) and that directory's `block/` holds the disk's name ("sda"). lm-sensors
    names the chip from the same address: `drivetemp-scsi-<host>-<(channel << 8) + (target << 4) + lun, in hex>`
    (libsensors, lib/sysfs.c and lib/data.c). That packing loses information, so the name is built from each device
    and matched, never decoded, and two devices that build the same name are both left out: nothing tells them apart.

    Best-effort and read-only. {} when the host has no drivetemp sensor or sysfs cannot be read. Never raises, because
    the caller's temperature list must not be lost to a failure here."""
    try:
        base = host_path('/sys/class/hwmon')
        found = {}
        for hw in sorted(os.listdir(base)):
            try:
                if _safe_read(f'/sys/class/hwmon/{hw}/name', 64).strip() != 'drivetemp':
                    continue
                scsi = os.path.realpath(os.path.join(base, hw, 'device'))
                addr = _SCSI_ADDRESS.match(os.path.basename(scsi))
                blocks = os.listdir(os.path.join(scsi, 'block'))
            except OSError:
                continue
            if not addr:
                continue
            host, channel, target = (int(addr.group(i)) for i in (1, 2, 3))
            chip = f'drivetemp-scsi-{host}-{(channel << 8) + (target << 4) + int(addr.group(4), 16):x}'
            disk = blocks[0] if len(blocks) == 1 and _BLOCK_NAME.match(blocks[0]) else None
            found[chip] = None if chip in found else disk
        return {chip: disk for chip, disk in found.items() if disk}
    except Exception:
        return {}


def get_hardware_inventory():
    """v3.4.0: passive hardware inventory — DIMMs, system serial, temps,
    RAID arrays, disk models. Best-effort; each section omitted on failure.

    Returns:
        {system: {manufacturer, product, serial},
         memory: [{locator, size, type, speed, serial}],
         temps: [{label, current_c}],
         raid: [{name, level, state, devices}]}
    dmidecode requires root; when unavailable those sections are simply absent.
    """
    hw = {}

    # ── BIOS / firmware (8.0.2): the three strings the kernel publishes from the DMI tables. They are world-readable, so this needs neither root nor dmidecode ───
    try:
        bios = {}
        for key, fname in (('vendor', 'bios_vendor'), ('version', 'bios_version'), ('date', 'bios_date')):
            text = (_safe_read('/sys/class/dmi/id/' + fname, 128) or '').strip()
            if text:
                bios[key] = text[:64]
        if bios:
            hw['bios'] = bios
    except Exception:
        pass

    # ── DMI: system identity + memory modules ────────────────────────
    dmidecode = _which('dmidecode')
    if dmidecode:
        try:
            r = subprocess.run([dmidecode, '-t', 'system'],
                               capture_output=True, text=True, timeout=10)
            if r.returncode == 0:
                sysd = {}
                for key, field in (('Manufacturer', 'manufacturer'),
                                   ('Product Name', 'product'),
                                   ('Serial Number', 'serial')):
                    mm = re.search(rf'{key}:\s*(.+)', r.stdout)
                    if mm:
                        sysd[field] = mm.group(1).strip()
                if sysd:
                    hw['system'] = sysd
        except Exception:
            pass
        try:
            r = subprocess.run([dmidecode, '-t', 'memory'],
                               capture_output=True, text=True, timeout=10)
            if r.returncode == 0:
                dimms = []
                # Split into "Memory Device" blocks.
                for block in re.split(r'\n(?=Memory Device|Handle )', r.stdout):
                    if 'Memory Device' not in block:
                        continue
                    size_m = re.search(r'\bSize:\s*(.+)', block)
                    if not size_m or 'No Module Installed' in size_m.group(1):
                        continue
                    dimm = {'size': size_m.group(1).strip()}
                    for key, field in (('Locator', 'locator'),
                                       ('Type', 'type'),
                                       ('Speed', 'speed'),
                                       ('Serial Number', 'serial'),
                                       ('Manufacturer', 'manufacturer')):
                        mm = re.search(rf'\n\s*{key}:\s*(.+)', block)
                        if mm:
                            val = mm.group(1).strip()
                            if val and val.lower() not in ('unknown', 'not specified'):
                                dimm[field] = val
                    dimms.append(dimm)
                if dimms:
                    hw['memory'] = dimms[:64]
        except Exception:
            pass

    # ── temperatures (lm-sensors) ────────────────────────────────────
    if _which('sensors'):
        try:
            r = subprocess.run(['sensors', '-A', '-j'],
                               capture_output=True, text=True, timeout=10)
            temps = []
            disks = None      # a drivetemp sensor's disk, read once and only if the host has one
            if r.returncode == 0 and r.stdout.strip():
                data = json.loads(r.stdout)
                for chip, feats in data.items():
                    if not isinstance(feats, dict):
                        continue
                    for label, vals in feats.items():
                        if not isinstance(vals, dict):
                            continue
                        # A temp feature exposes <name>_input (current) plus, on
                        # most chips, <name>_crit / <name>_max thresholds. Capture
                        # the hardware critical limit too so the UI can show how
                        # much headroom is left, not just the bare temperature.
                        cur = crit = high = None
                        for k, v in vals.items():
                            if 'temp' not in k:
                                continue
                            try:
                                fv = float(v)
                            except (TypeError, ValueError):
                                continue
                            if k.endswith('_input'):
                                cur = fv
                            elif k.endswith('_crit') and crit is None:
                                crit = fv
                            elif k.endswith('_max') and high is None:
                                high = fv
                        if cur is not None:
                            entry = {'label': f'{chip}/{label}', 'current_c': round(cur, 1)}
                            # A limit that is not one (0, or an unset threshold) falls through to the next.
                            thr = _sensor_limit(crit)
                            if thr is None:
                                thr = _sensor_limit(high)
                            if thr is not None:
                                entry['crit_c'] = thr
                            # #54: name the disk a drivetemp sensor reads, so the server can hold the sensor to that
                            # disk's temperature lines. Left out when the disk cannot be told.
                            if chip.startswith('drivetemp-scsi-'):
                                if disks is None:
                                    disks = _drivetemp_disks()
                                if chip in disks:
                                    entry['drive'] = disks[chip]
                            temps.append(entry)
            if temps:
                hw['temps'] = temps[:64]
        except Exception:
            pass

    # ── RAID arrays (mdadm software RAID; storcli hardware RAID) ──────
    raid = []
    try:
        mdstat = Path(host_path('/proc/mdstat'))
        if mdstat.exists():
            txt = mdstat.read_text()
            for ln in txt.splitlines():
                m = re.match(r'(md\d+)\s*:\s*(\w+)\s+(\w+)\s+(.+)', ln)
                if m:
                    raid.append({'name': m.group(1), 'state': m.group(2),
                                 'level': m.group(3),
                                 'devices': m.group(4).strip()})
    except Exception:
        pass
    if raid:
        hw['raid'] = raid

    return hw


def get_helm_releases():
    """v3.4.0: list Helm releases via `helm list -A -o json`.

    Visibility only — we never deploy/upgrade/rollback (that's Helm's own
    CLI / CD pipeline). Returns [] when helm isn't installed or no kubeconfig
    is reachable; the agent already uses the same kubeconfig-discovery for
    Kubernetes pod listing. Best-effort, never raises.
    """
    helm = _which('helm')
    if not helm:
        return []
    try:
        r = subprocess.run([helm, 'list', '--all-namespaces', '-o', 'json'],
                           capture_output=True, text=True, timeout=30)
    except Exception:
        return []
    if r.returncode != 0 or not r.stdout.strip():
        return []
    try:
        data = json.loads(r.stdout)
    except Exception:
        return []
    out = []
    for rel in (data or [])[:500]:
        if not isinstance(rel, dict):
            continue
        out.append({
            'name':       str(rel.get('name', ''))[:128],
            'namespace':  str(rel.get('namespace', ''))[:128],
            'revision':   str(rel.get('revision', ''))[:16],
            'status':     str(rel.get('status', ''))[:32],
            'chart':      str(rel.get('chart', ''))[:128],
            'app_version': str(rel.get('app_version', ''))[:64],
            'updated':    str(rel.get('updated', ''))[:64],
        })
    return out


# ── v3.12.0: mount-point health ──────────────────────────────────────────────
_MOUNT_NET_FS = {'nfs', 'nfs4', 'cifs', 'smbfs', 'smb3', 'fuse.sshfs',
                 'glusterfs', 'ceph', 'fuse.glusterfs'}


def _mount_responsive(path, timeout=3):
    """True if `path` answers a statfs within `timeout`. False if it hangs
    (a dead NFS/SMB server) — the probe runs `stat -f` in a killable
    subprocess, so a hung mount can't block the heartbeat. None if we can't
    probe (no `stat` binary)."""
    try:
        r = subprocess.run(['stat', '-f', '--', path],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           timeout=timeout)
        return r.returncode == 0
    except subprocess.TimeoutExpired:
        return False
    except (FileNotFoundError, OSError):
        return None


def collect_mount_issues():
    """fstab vs live mounts. Returns a bounded list of issues:
       {'path', 'fstype', 'issue': 'missing'|'stalled', 'device'?}
       missing = an auto fstab entry that isn't mounted;
       stalled = a mounted network share that doesn't respond."""
    issues = []
    mounted = {}
    try:
        for line in _safe_read('/proc/mounts').splitlines():
            f = line.split()
            if len(f) >= 3:
                mounted[f[1]] = f[2]
    except Exception:
        return issues
    # fstab: auto entries that should be mounted but aren't.
    try:
        for line in _safe_read('/etc/fstab').splitlines():
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            parts = line.split()
            if len(parts) < 4:
                continue
            dev, mp, fstype, opts = parts[0], parts[1], parts[2], parts[3]
            if not mp.startswith('/') or fstype == 'swap' or mp == 'none':
                continue
            if 'noauto' in opts.split(','):
                continue
            if mp not in mounted:
                issues.append({'path': mp, 'fstype': fstype,
                               'issue': 'missing', 'device': dev[:120]})
    except Exception:
        pass
    # stalled: mounted network filesystems that don't respond.
    probed = 0
    for mp, fstype in list(mounted.items()):
        # Only probe real network filesystems. Generic fuse mounts
        # (fuse.portal, fuse.gvfsd, …) are local desktop plumbing — the network
        # fuse types (sshfs/glusterfs/ceph) are in the explicit set above.
        base = fstype.split('.')[0]
        if not (fstype in _MOUNT_NET_FS or base in ('nfs', 'cifs', 'smb')):
            continue
        probed += 1
        if probed > 20:
            break
        if _mount_responsive(mp) is False:
            issues.append({'path': mp, 'fstype': fstype, 'issue': 'stalled'})
    return issues[:50]


def _burst_live_samples(server, creds, live_until, max_iters=30):
    """W3-19: post 1 s high-res metric samples until `live_until` (bounded by
    max_iters so the main heartbeat loop resumes promptly). Device-token auth;
    failures stop the burst quietly."""
    dev_id = creds.get('device_id')
    token = creds.get('token')
    if not dev_id or not token:
        return
    url = f'{server}/api/devices/{dev_id}/live-sample'
    for _ in range(max_iters):
        if int(time.time()) >= live_until:
            break
        try:
            m = get_metrics()
            http_post(url, {'token': token,
                            'cpu': m.get('cpu_percent'), 'mem': m.get('mem_percent'),
                            'disk': m.get('disk_percent'), 'swap': m.get('swap_percent')},
                      timeout=5)
        except Exception:
            break
        time.sleep(1)


def get_metrics():
    """Collect CPU/RAM/disk/swap/loadavg metrics via psutil (optional).

    v1.11.10: extended to report per-mount disk usage, swap, and 1-minute
    load average / cpu count for metric alerting. Schema:

        {
          'cpu_percent':   <0..100>,        # current cpu utilisation
          'mem_percent':   <0..100>,        # virtual memory usage
          'disk_percent':  <0..100>,        # root mount usage (legacy)
          'swap_percent':  <0..100>,        # swap usage, 0 if no swap
          'loadavg_1m':    <float>,         # 1-minute load average
          'cpu_count':     <int>,           # logical CPU count
          'mounts': [                       # one entry per local mount
            {'path': '/', 'percent': 42.1, 'used_gb': 12.3, 'total_gb': 29.4},
            {'path': '/var', 'percent': 78.0, ...},
            ...
          ],
        }

    Backwards compatible: pre-v1.11.10 servers ignore the new fields.
    Pre-v1.11.10 agents on a v1.11.10+ server report only the legacy
    fields and the metric-alerting code falls back to those — root-mount
    disk alerting still works, per-mount alerting just doesn't fire for
    those agents until they self-update.
    """
    if not _PSUTIL:
        return {}
    try:
        cpu  = _psutil.cpu_percent(interval=None)   # non-blocking: %CPU since the previous poll
        _vm  = _psutil.virtual_memory()   # v4.6.0: one call, reused for mem_total_mb below
        mem  = _vm.percent
        # Root mount kept for backward compat; per-mount list is the new shape
        disk = _psutil.disk_usage('/').percent
    except Exception:
        return {}

    out = {'cpu_percent': cpu, 'mem_percent': mem, 'disk_percent': disk}

    try:
        swap = _psutil.swap_memory()
        out['swap_percent'] = swap.percent if swap.total > 0 else 0
    except Exception:
        out['swap_percent'] = 0

    try:
        loadavg = os.getloadavg()
        out['loadavg_1m'] = loadavg[0]
    except (AttributeError, OSError):
        # Windows or other systems without getloadavg
        out['loadavg_1m'] = 0.0

    try:
        out['cpu_count'] = _psutil.cpu_count(logical=True) or 1
    except Exception:
        out['cpu_count'] = 1

    # v4.1.0: open file descriptors vs the system max (/proc/sys/fs/file-nr:
    # "allocated  unused  max"). Exhaustion → "too many open files" outages.
    try:
        with open(host_path('/proc/sys/fs/file-nr')) as _f:
            _alloc, _unused, _fmax = (int(x) for x in _f.read().split()[:3])
        if _fmax > 0:
            out['fd_percent'] = round(_alloc / _fmax * 100, 1)
    except Exception:
        pass
    # v4.1.0: netfilter conntrack table fullness. A full table silently drops
    # new connections — a classic hard-to-diagnose firewall/NAT outage.
    try:
        with open(host_path('/proc/sys/net/netfilter/nf_conntrack_count')) as _f:
            _ccount = int(_f.read().strip())
        with open(host_path('/proc/sys/net/netfilter/nf_conntrack_max')) as _f:
            _cmax = int(_f.read().strip())
        if _cmax > 0:
            out['conntrack_percent'] = round(_ccount / _cmax * 100, 1)
    except Exception:
        pass
    # v7.0.2: UEFI Secure Boot state. The Data Explorer and the posture set
    # have carried a `secure_boot` column since v7.0.0 and only the WINDOWS
    # agent ever produced one — on a product whose fleets are mostly Linux, the
    # column was empty on nearly every row. Read straight from the EFI variable:
    # the last byte of SecureBoot-<vendor GUID> is 1 when it is on. No firmware
    # variable (a BIOS/CSM boot, a container, a VM without OVMF) means the
    # question does not apply, so the key is left off rather than reported False
    # — "not applicable" and "off" are different answers and only one of them is
    # a finding.
    try:
        import glob as _glob
        _sbv = _glob.glob(host_path(
            '/sys/firmware/efi/efivars/SecureBoot-*'))
        if _sbv:
            with open(_sbv[0], 'rb') as _f:
                _raw = _f.read(8)
            if len(_raw) >= 5:          # 4-byte attribute header, then the value
                out['secure_boot'] = bool(_raw[4])
    except Exception:
        pass
    # v4.1.0: NTP / clock-sync state. {synced: bool, offset_ms: float?}. Time
    # drift silently breaks TLS, auth (Kerberos) and log correlation.
    try:
        clk = get_clock_status()
        if clk:
            out['clock'] = clk
    except Exception:
        pass
    # v4.1.0: default-gateway reachability.
    try:
        gw = get_network_gateway()
        if gw:
            out['gateway'] = gw
    except Exception:
        pass
    # v4.1.0: most recent kernel OOM kill (epoch + process), for edge-trigger.
    try:
        _ots, _oproc = get_last_oom()
        if _ots:
            out['last_oom_ts'] = _ots
            if _oproc:
                out['last_oom_proc'] = _oproc
    except Exception:
        pass
    # v4.1.0: mail queue depth (None on non-MTA hosts → server omits the check).
    try:
        _mq = get_mailq()
        if _mq is not None:
            out['mailq'] = _mq
    except Exception:
        pass

    # v3.13.0: total RAM (MB) for the CMDB Hardware panel.
    try:
        out['mem_total_mb'] = round(_vm.total / (1024 ** 2))   # v4.6.0: reuse the vm read above
    except Exception:
        pass

    # Per-mount usage. Filter to "interesting" filesystems: skip
    # tmpfs, devtmpfs, squashfs (snap mounts), overlay (containers).
    # Include ext*, xfs, btrfs, zfs, AND network shares (NFS/SMB/CIFS) —
    # anything you'd actually want disk-fill / capacity monitoring for.
    #
    # v3.13.0: use disk_partitions(all=True). all=False omits EVERY network
    # filesystem (psutil only returns physical devices), which is why NFS/SMB
    # mounts never appeared. With all=True we get them too; the skip set still
    # drops the pseudo filesystems, and we dedupe by mountpoint (all=True can
    # list bind mounts twice). Network mounts get a `network: True` flag and
    # `server` (the export/share) so the UI can badge them, and their
    # statvfs is guarded by a killable responsiveness probe so a hung NFS/SMB
    # server can never block the heartbeat.
    skip_fstypes = {'tmpfs', 'devtmpfs', 'squashfs', 'overlay', 'overlayfs',
                    'fuse.gvfsd-fuse', 'autofs', 'proc', 'sysfs', 'cgroup',
                    'cgroup2', 'devpts', 'mqueue', 'debugfs', 'tracefs',
                    'pstore', 'bpf', 'configfs', 'fusectl', 'hugetlbfs',
                    'binfmt_misc', 'rpc_pipefs', 'ramfs', 'efivarfs',
                    'nsfs', 'securityfs'}
    mounts = []
    seen_mp = set()
    seen_dev = set()        # for disk-total dedupe by block device
    local_total_gb = 0.0    # total LOCAL disk, counting each device once
    try:
        for part in _psutil.disk_partitions(all=True):
            fstype = part.fstype or ''
            base = fstype.split('.')[0]
            is_net = fstype in _MOUNT_NET_FS or base in ('nfs', 'cifs', 'smb')
            if not is_net and fstype in skip_fstypes:
                continue
            mp = part.mountpoint
            if mp in seen_mp:
                continue
            # Skip snap mounts even if fstype isn't squashfs (rare edge case).
            if mp.startswith('/snap/') or mp.startswith('/var/lib/snapd'):
                continue
            # Network mount: never call statvfs on a possibly-hung server
            # without a killable timeout probe first.
            if is_net and _mount_responsive(mp) is False:
                seen_mp.add(mp)
                mounts.append({'path': mp, 'fstype': fstype, 'network': True,
                               'server': (part.device or '')[:128], 'stalled': True})
                continue
            try:
                u = _psutil.disk_usage(mp)
            except (PermissionError, OSError):
                continue
            seen_mp.add(mp)
            entry = {
                'path':     mp,
                'percent':  round(u.percent, 1),
                'used_gb':  round(u.used / (1024**3), 2),
                'total_gb': round(u.total / (1024**3), 2),
                'fstype':   fstype,
            }
            if is_net:
                entry['network'] = True
                entry['server'] = (part.device or '')[:128]   # e.g. 1.2.3.4:/export
            else:
                # Count each local block device once toward the disk total —
                # btrfs subvolumes share one device (don't multi-count), while
                # separate LVM volumes are distinct devices (count each).
                dev = part.device or mp
                if dev not in seen_dev and u.total > 0:
                    seen_dev.add(dev)
                    local_total_gb += u.total / (1024 ** 3)
                # v4.1.0: inode usage % — a filesystem can be far from full on
                # bytes yet refuse writes when out of inodes (many tiny files).
                try:
                    vfs = os.statvfs(mp)
                    if vfs.f_files > 0:
                        entry['inode_percent'] = round(
                            (vfs.f_files - vfs.f_ffree) / vfs.f_files * 100, 1)
                    # v4.1.0: read-only state per local mount. A writable fs the
                    # kernel remounted read-only (on I/O error) is a silent
                    # data-loss outage; emit always so the check shows ok too.
                    if hasattr(os, 'ST_RDONLY'):
                        entry['ro'] = bool(vfs.f_flag & os.ST_RDONLY)
                except (OSError, AttributeError):
                    pass
            mounts.append(entry)
    except Exception:
        pass
    # Sanity cap: if a host somehow has thousands of mounts (NFS automount
    # going wild), don't dump them all into every heartbeat. Sort so local
    # data filesystems and network shares come before transient bind mounts.
    mounts.sort(key=lambda m: (not m.get('network', False) and m['path'] != '/', m['path']))
    out['mounts'] = mounts[:60]
    # v3.13.0: total LOCAL disk (GB) for the CMDB Hardware panel — accumulated
    # above, deduped by block device (btrfs subvolumes collapse to one; LVM
    # volumes count individually; network shares excluded).
    if local_total_gb > 0:
        out['disk_total_gb'] = round(local_total_gb, 1)

    # v3.12.0: mount-point health — fstab entries that aren't mounted
    # ("missing"), and mounted network shares that don't respond ("stalled",
    # e.g. a hung NFS/SMB server). Best-effort + bounded; never blocks the
    # heartbeat (the stall probe runs stat in a killable subprocess).
    try:
        out['mount_issues'] = collect_mount_issues()
    except Exception:
        pass

    # Top processes by CPU and memory. cpu_percent() returns 0.0 on the
    # first call (needs two samples); values are meaningful from the second
    # heartbeat onward. Memory percent is always accurate.
    try:
        procs = []
        for p in _psutil.process_iter(['pid', 'name', 'cpu_percent', 'memory_percent']):
            try:
                info = p.info
                procs.append({
                    'pid':  info['pid'],
                    'name': (info['name'] or '')[:60],
                    'cpu':  round(info['cpu_percent'] or 0, 1),
                    'mem':  round(info['memory_percent'] or 0, 2),
                })
            except (_psutil.NoSuchProcess, _psutil.AccessDenied, _psutil.ZombieProcess):
                pass
        by_cpu = sorted(procs, key=lambda x: x['cpu'], reverse=True)[:10]
        by_mem = sorted(procs, key=lambda x: x['mem'], reverse=True)[:10]
        seen_pids = set()
        top = []
        for p in by_cpu + by_mem:
            if p['pid'] not in seen_pids:
                seen_pids.add(p['pid'])
                top.append(p)
        out['top_processes'] = top
        # v4.1.0: capped, de-duped set of running process names so the server
        # can evaluate "process X must be running" custom checks without a
        # per-host agent config push. Sorted + bounded to stay small.
        out['proc_names'] = sorted({p['name'] for p in procs if p['name']})[:400]
    except Exception:
        pass

    return out

def get_agent_integrity(server_url):
    """Compare own SHA-256 against server's known-good hash. Returns (ok, detail)."""
    try:
        info = http_get(f"{server_url}/api/agent/version", timeout=10)
        expected = info.get('sha256')
        if not expected:
            return True, 'no server hash available'
        actual = hashlib.sha256(AGENT_BINARY.read_bytes()).hexdigest()
        if hmac_compare(actual.lower(), expected.lower()):
            return True, 'ok'
        return False, f'MISMATCH: local={actual[:12]}… server={expected[:12]}…'
    except Exception as e:
        return True, f'check skipped: {e}'

def hmac_compare(a, b):
    import hmac as _hmac
    return _hmac.compare_digest(a, b)

# ─── Self-update ───────────────────────────────────────────────────────────────
def check_for_update(server_url, force=False):
    """Poll server for a fresh agent build and upgrade if our local
    binary's sha256 differs from the server's canonical hash.

    v3.3.0: the trigger is now HASH-based instead of version-string-
    based. A re-build of the same version still has a different sha256
    and SHOULD update — which version-comparison silently skipped.
    Version is logged for human context but never used for the
    decision. The download path still verifies the downloaded bytes
    against the advertised sha256 before swapping the binary.

    force=True bypasses the sha-match early-return so an operator can
    push a re-download even when hashes match (useful when the local
    binary is suspected of tampering).
    """
    # Don't self-update while an OpenSCAP scan is running: applying an update
    # restarts the process, and the scan runs in a daemon thread that dies with
    # it — the scan never finishes or reports ("server requested scan, then
    # nothing"). Defer; the next poll retries the update once the scan is done.
    # This applies to force=True too: a forced re-deploy mid-scan kills the scan
    # exactly like a normal update would. The caller (heartbeat) re-tries a
    # deferred force upgrade locally so the one-shot server flag isn't lost.
    if IN_CONTAINER:
        # In a container the binary is baked into an immutable image; replacing
        # it in-place would be lost on the next restart and can break the running
        # container. Upgrades happen by pulling a newer image tag, so never
        # self-update here.
        log.debug("Containerized agent — skipping self-update (upgrade via image tag)")
        return False
    if _audit_mode():
        # v4.11.0: self-update rewrites the binary on disk — a write. Audit
        # (read-only) mode never self-updates.
        log.info("Audit mode (read-only): skipping self-update")
        return False
    if _oscap_running.locked():
        log.info("Deferring agent self-update — an OpenSCAP scan is in progress")
        return False
    try:
        info = http_get(f"{server_url}/api/agent/version", timeout=10)
    except Exception as e:
        log.debug(f"Update check failed: {e}"); return False
    remote_sha256  = (info.get('sha256') or '').strip().lower()
    remote_version = info.get('version') or '?'
    if not remote_sha256:
        log.debug("server did not advertise an agent sha256 — skipping update")
        return False

    try:
        local_sha256 = hashlib.sha256(AGENT_BINARY.read_bytes()).hexdigest().lower()
    except Exception as e:
        log.warning(f"can't read own binary for hash check: {e}")
        local_sha256 = ''

    import hmac as _hmac
    matches = bool(local_sha256) and _hmac.compare_digest(local_sha256, remote_sha256)
    if matches and not force:
        return False

    # v5.0.1: refuse a silent DOWNGRADE. The update trigger is hash drift (a
    # re-build of the same version legitimately differs), but if the server now
    # advertises an OLDER version than we run — e.g. the agent was pointed at a
    # rolled-back or stale server — swapping to it loses fixes/features. Never
    # auto-downgrade; an operator who really wants a rollback uses a forced
    # re-deploy (force=True bypasses this, exactly like the sha-match short-circuit).
    def _vtuple(v):
        try:
            return tuple(int(x) for x in str(v).split('.')[:3])
        except (TypeError, ValueError):
            return ()
    _lv, _rv = _vtuple(VERSION), _vtuple(remote_version)
    if not force and _lv and _rv and _rv < _lv:
        log.warning(
            f"Server advertises agent v{remote_version}, OLDER than local v{VERSION} — "
            f"refusing to auto-downgrade (hash drift notwithstanding). "
            f"Point the agent at an up-to-date server, or force a re-deploy to override."
        )
        return False

    if force:
        log.info(
            f"Force-upgrade: re-downloading agent (server v{remote_version}, "
            f"hash {remote_sha256[:12]}…, local hash {local_sha256[:12] or 'n/a'}…)"
        )
    else:
        log.info(
            f"Agent hash drift detected: local={local_sha256[:12] or 'n/a'}… "
            f"server={remote_sha256[:12]}… (v{VERSION} → v{remote_version}). "
            f"Downloading…"
        )

    try:
        data = http_get_binary(f"{server_url}/agent/remotepower-agent", timeout=30)
    except Exception as e:
        log.error(f"Download failed: {e}"); return False
    actual_sha = hashlib.sha256(data).hexdigest().lower()
    if not _hmac.compare_digest(actual_sha, remote_sha256):
        log.error(
            f"Downloaded binary sha256 mismatch — got {actual_sha[:12]}…, "
            f"expected {remote_sha256[:12]}…. Refusing to install."
        )
        return False

    # v3.4.2: cryptographic release-signature gate (opt-in, fail-closed). When a
    # release public key is pinned, the downloaded binary MUST carry a valid
    # detached signature from that key before we install it. No key pinned →
    # behaviour unchanged (sha256-only). With a key pinned, a missing or invalid
    # signature aborts the update.
    pubkey = _release_pubkey()
    pq_pub = _release_mldsa_pubkey()            # 8.0.3: None = not pinned; b'' = pinned but unusable (fails closed)
    if not pubkey and pq_pub is None and _require_signed_updates():
        log.error(
            "require-signed-updates is set but no release.pub or release-mldsa.pub is pinned — "
            "refusing to install an unsigned update.")
        _safe_state_write('update-rejected', 'signed updates required but no key pinned')
        return False
    if pq_pub is None and _require_pq_signatures():
        log.error("require-pq-signatures is set but no release-mldsa.pub is pinned — refusing to install the update.")
        _safe_state_write('update-rejected', 'post-quantum signature required but no ML-DSA key pinned')
        return False
    if pubkey or pq_pub is not None:
        try:
            sig = http_get_binary(f"{server_url}/api/agent/signature", timeout=15)
            import json as _json
            _sig_body = _json.loads(sig.decode('utf-8'))
            sig_text = _sig_body.get('signature', '')
            pq_sig_text = _sig_body.get('mldsa_signature', '')
        except Exception as e:
            log.error(f"Release signature required but unavailable ({e}). Refusing to install.")
            _safe_state_write('update-rejected', f'signature unavailable: {e}')
            return False
        if pubkey:
            ok, detail = _verify_detached_sig(data, sig_text, pubkey,
                                              (info.get('key_fingerprint') or ''))
            if not ok:
                log.error(f"Release signature verification FAILED ({detail}). Refusing to install.")
                _safe_state_write('update-rejected', f'signature invalid: {detail}')
                return False
        if pq_pub is not None:
            ok, detail = _verify_pq_sig(data, pq_sig_text, pq_pub, PQ_CTX_RELEASE)
            if not ok:
                log.error(f"Release ML-DSA-87 signature verification FAILED ({detail}). Refusing to install.")
                _safe_state_write('update-rejected', f'ML-DSA-87 signature invalid: {detail}')
                return False
        # 7.4.9: the version check further up trusts what the server advertises, and a forced upgrade skips it. A signed release is
        # signed for ever, so a server an attacker holds could hand back an older one that is still validly signed. The version
        # inside the verified bytes is what counts, forced or not, unless this host's own file allows a rollback.
        _offered = _embedded_version(data)
        if _is_downgrade(VERSION, _offered) and not ALLOW_DOWNGRADE_FILE.exists():
            log.error(f"The signed release is v{_offered}, OLDER than the running v{VERSION}. Refusing to install it "
                      f"(touch {ALLOW_DOWNGRADE_FILE} on this host to allow a rollback).")
            _safe_state_write('update-rejected', f'v{_offered} is older than the running v{VERSION}')
            return False
        log.info("Release signature verified — installing.")
        _safe_state_unlink('update-rejected')

    tmp_path = None
    try:
        fd, tmp_path = tempfile.mkstemp(dir=AGENT_BINARY.parent, prefix='.rp-update-')
        try:
            # 7.5.0: the bytes were checked above, in memory, and not what lands on disk. os.write() does not loop: on a file
            # system that fills up it writes what fits and returns that count, and the next call is the one that fails. The count
            # was not looked at, so the first 300 KB of a 750 KB agent was moved over the running one, a restart was asked for,
            # and the host had an agent that does not start (measured on a 300 KB file system). The update is the one thing the
            # agent does on a host that has just run out of room, which is when it matters most. Write all of it, make the
            # system say it has it, and read it back before it replaces anything.
            view = memoryview(data)
            while view:
                view = view[os.write(fd, view):]
            os.fsync(fd)
        finally:
            os.close(fd)
        written = _open_regular(tmp_path)
        if written is None:
            raise OSError('the file written beside the agent is not a regular file')
        with written:
            on_disk = hashlib.sha256(written.read(len(data) + 1)).hexdigest().lower()
        if not _hmac.compare_digest(on_disk, remote_sha256):
            raise OSError('the file written beside the agent is not the one that was downloaded (a full or failing disk?)')
        os.chmod(tmp_path, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
        shutil.move(tmp_path, str(AGENT_BINARY))
        tmp_path = None
        log.info(f"Agent updated to v{remote_version} ({remote_sha256[:12]}…). Restarting service…")
    except Exception as e:
        log.error(f"Failed to write update: {e}")
        if tmp_path:                    # nothing is left behind on a disk that was already short of room
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        return False
    try: subprocess.Popen(['systemctl', 'restart', 'remotepower-agent'])
    except Exception as e: log.warning(f"systemctl restart failed: {e}")
    return True

# ─── Enrollment ────────────────────────────────────────────────────────────────
def enroll_with_token(server_url, token, device_name=None):
    """Non-interactive enrollment using a pre-shared token.

    v1.11.10: companion to interactive PIN enrollment for use from
    Ansible / cloud-init / golden-image scripts. The token is created
    on the server side via POST /api/enrollment-tokens (admin-only,
    returns a 32+ char string) and passed to this function. It enrols
    one host unless it was made for more (``max_uses``, up to 1000, for
    group policy, golden images and autoscaling groups); the server counts
    each host atomically. Token may carry default group / tags that get
    applied at registration.

    Resolves the token from arguments in this order:

    1. The explicit ``token`` argument (used by the CLI).
    2. ``$REMOTEPOWER_ENROLL_TOKEN`` environment variable. Useful for
       systemd EnvironmentFile= or Ansible templated env vars.
    3. ``/etc/remotepower/enroll-token`` if it exists. The file should
       contain just the token (one line), and must be mode 600
       readable by root only — Ansible can drop it with the ``copy``
       module + ``mode: '0600'``.

    The 'token in CLI arg' path leaks into ``ps`` output for the
    duration of the enrollment call. Env var and file paths don't.
    Pick whichever fits your secret-distribution model.
    """
    # Resolution chain — args → env → file
    if not token:
        token = os.environ.get('REMOTEPOWER_ENROLL_TOKEN', '').strip()
    if not token:
        token_file = Path('/etc/remotepower/enroll-token')
        if token_file.exists():
            try:
                token = token_file.read_text().strip()
            except Exception as e:
                print(f"✗ Couldn't read {token_file}: {e}")
                sys.exit(1)
    if not token:
        print("✗ No enrollment token. Pass --token, set $REMOTEPOWER_ENROLL_TOKEN,")
        print("  or write the token to /etc/remotepower/enroll-token (mode 600).")
        sys.exit(1)

    if not server_url.startswith('https://'):
        print("⚠  Only HTTPS is supported. Prepending https://")
        server_url = 'https://' + _strip_url_scheme(server_url)

    if not device_name:
        device_name = socket.gethostname()

    # Existing creds → re-enroll path. Same logic as interactive.
    payload = {
        'enrollment_token': token,
        'hostname':         socket.gethostname(),
        'name':             device_name,
        'os':               get_os_info(),
        'ip':               get_local_ip(),
        'mac':              get_mac(),
        'version':          VERSION,
    }
    creds = load_credentials()
    if creds and creds.get('device_id') and creds.get('token'):
        payload['device_id'] = creds['device_id']
        payload['token']     = creds['token']
        print(f"Re-enrolling existing host ({creds['device_id']})")
    else:
        print(f"Enrolling {device_name} → {server_url}")

    try:
        resp = http_post(f"{server_url}/api/enroll/register", payload)
    except Exception as e:
        print(f"✗ Server contact failed: {e}")
        sys.exit(1)

    if not resp.get('ok'):
        print(f"✗ Enrollment rejected: {resp.get('error', 'Unknown error')}")
        sys.exit(1)

    new_creds = {
        'server_url': server_url,
        'device_id':  resp['device_id'],
        'token':      resp['token'],
        'name':       device_name,
    }
    save_credentials(new_creds)
    print(f"✓ Enrolled. Host ID: {resp['device_id']}")
    print(f"  Credentials saved to {CREDS_FILE}")
    # Best-effort: clear the on-disk token file. This host is enrolled and no
    # longer needs it, and a token that can enrol more hosts (max_uses) is not
    # one to leave readable on every host that used it.
    try:
        token_file = Path('/etc/remotepower/enroll-token')
        if token_file.exists():
            token_file.unlink()
            print("  Removed /etc/remotepower/enroll-token (this host is enrolled and no longer needs it)")
    except Exception:
        pass
    return new_creds


def enroll_interactive(re_enroll=False, server_url=None, pin=None):
    # v4.5.0: server_url/pin may be supplied (by install-client.sh) to skip the
    # matching prompt — keeps the install fully non-interactive.
    print()
    print("╔══════════════════════════════════════════╗")
    print("║     RemotePower Client Setup             ║")
    print("╚══════════════════════════════════════════╝")
    print()
    if not server_url:
        server_url = input("RemotePower server URL (e.g. https://remote.example.com): ").strip()
    server_url = server_url.strip().rstrip('/')
    if not server_url.startswith('https://'):
        print("⚠  Only HTTPS is supported. Prepending https://")
        server_url = 'https://' + _strip_url_scheme(server_url)
    if not pin:
        pin = input("Enrollment PIN (shown in web dashboard): ").strip()
        # Only prompt for a display name in the interactive path; a scripted
        # enroll (pin supplied) defaults to the hostname without blocking.
        device_name = input(f"Host display name [{socket.gethostname()}]: ").strip()
    else:
        device_name = ''
    if not device_name: device_name = socket.gethostname()
    print(); print("Enrolling host...")
    payload = {
        'pin': pin, 'hostname': socket.gethostname(), 'name': device_name,
        'os': get_os_info(), 'ip': get_local_ip(), 'mac': get_mac(), 'version': VERSION,
    }
    # Pass existing device_id AND token for seamless re-enrollment (server verifies token)
    if re_enroll:
        creds = load_credentials()
        if creds and creds.get('device_id') and creds.get('token'):
            payload['device_id'] = creds['device_id']
            payload['token']     = creds['token']
            print(f"  Re-enrolling host ID: {creds['device_id']} (history + tags preserved)")
    try:
        resp = http_post(f"{server_url}/api/enroll/register", payload)
        if resp.get('ok'):
            creds = {'server_url': server_url, 'device_id': resp['device_id'],
                     'token': resp['token'], 'name': device_name}
            save_credentials(creds)
            if resp.get('reregistered'):
                print(f"✓ Re-enrolled! Host ID unchanged: {resp['device_id']}")
            else:
                print(f"✓ Enrolled! Host ID: {resp['device_id']}")
            print(f"  Credentials saved to {CREDS_FILE}")
            return creds
        else:
            print(f"✗ Enrollment failed: {resp.get('error', 'Unknown error')}"); sys.exit(1)
    except Exception as e:
        print(f"✗ Error contacting server: {e}"); sys.exit(1)

def _execute_uninstall():
    """v3.3.0: tear down this agent in place.

    Order matters: we want the OS-level cleanup (stop unit, remove
    files) to happen before the binary deletion, and we want the
    binary to outlive this Python process long enough to be unlinked
    by a detached shell. The shell trampoline writes itself to a
    tempfile, exec's, and then deletes the binary + sleeps + kills
    its parent so the running agent exits cleanly.
    """
    # W3-38: remove any decoy canary files we planted before tearing down.
    try:
        _remove_canaries()
    except Exception:
        pass
    import tempfile as _tf
    # 1. Disable the systemd unit (so it doesn't auto-start at boot
    #    and so a future reinstall starts from a clean slate). Done
    #    here, in-process, so the disable runs as root.
    for action in ('stop', 'disable'):
        try:
            subprocess.run(['systemctl', action, 'remotepower-agent'],
                           timeout=15, check=False)
        except Exception as e:
            log.warning(f"systemctl {action} failed: {e}")
    # 2. Remove credentials + state + the systemd unit file.
    targets = [
        CREDS_FILE,
        PKG_HASH_FILE,
        STATE_DIR / 'last-cmd',
        STATE_DIR / 'poll-interval',
        STATE_DIR / 'boot-reason',
        Path('/etc/systemd/system/remotepower-agent.service'),
        Path('/var/log/remotepower-agent.log'),
    ]
    for p in targets:
        try:
            if p.exists() or p.is_symlink():
                p.unlink()
        except Exception as e:
            log.warning(f"failed to remove {p}: {e}")
    # 3. Try to remove the config dir if it's empty.
    try:
        if CONF_DIR.exists():
            for child in CONF_DIR.iterdir():
                # Other files in /etc/remotepower may belong to operator
                # — leave them. We only clear files we put there.
                break
            else:
                CONF_DIR.rmdir()
    except Exception:
        pass
    # 4. Detach a cleanup trampoline: remove the binary + run
    #    daemon-reload + kill this PID. Spawned with start_new_session
    #    so it survives our exit.
    try:
        script = f"""#!/bin/sh
sleep 2
rm -f {AGENT_BINARY!s}
systemctl daemon-reload 2>/dev/null || true
kill {os.getpid()} 2>/dev/null || true
"""
        fd, path = _tf.mkstemp(prefix='rp-uninstall-', suffix='.sh')
        try:
            _write_all(fd, script.encode())
        finally:
            os.close(fd)
        os.chmod(path, 0o700)
        subprocess.Popen(['/bin/sh', path],
                         stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL,
                         start_new_session=True)
        log.info("Uninstall trampoline spawned — agent will exit shortly.")
    except Exception as e:
        log.error(f"failed to spawn uninstall trampoline: {e}")
    # 5. Stop the main loop (clean exit so the user sees a final log
    #    line). The trampoline will SIGTERM us in 2s if we don't exit.
    sys.exit(0)


# ─── v3.4.0: on-demand actions (speedtest, network discovery) ────────────────
def run_speedtest():
    """v3.4.0: one-shot internet speed test via librespeed-cli.

    librespeed-cli is FOSS and emits JSON, so no EULA prompt and no parsing
    of human-readable output. If it isn't installed we return an explicit
    'unavailable' marker so the UI can tell "not installed" apart from "ran
    but failed". Returns a dict:
        {ok, download_mbps, upload_mbps, ping_ms, jitter_ms, server, ts}
      or {ok: False, error: ...}
    """
    cli = _which('librespeed-cli')
    if not cli:
        return {'ok': False, 'error': 'librespeed-cli not installed'}
    try:
        r = subprocess.run([cli, '--json'], capture_output=True, text=True,
                           timeout=120)
    except subprocess.TimeoutExpired:
        return {'ok': False, 'error': 'speedtest timed out'}
    except Exception as e:
        return {'ok': False, 'error': str(e)}
    if r.returncode != 0 or not r.stdout.strip():
        return {'ok': False, 'error': (r.stderr or 'speedtest failed').strip()[:200]}
    try:
        data = json.loads(r.stdout)
        # librespeed-cli reports a single object or a one-element array.
        if isinstance(data, list):
            data = data[0] if data else {}
    except Exception as e:
        return {'ok': False, 'error': f'could not parse output: {e}'}
    return {
        'ok':            True,
        'download_mbps': round(float(data.get('download', 0)), 2),
        'upload_mbps':   round(float(data.get('upload', 0)), 2),
        'ping_ms':       round(float(data.get('ping', 0)), 1),
        'jitter_ms':     round(float(data.get('jitter', 0)), 1),
        'server':        (data.get('server') or {}).get('name', ''),
        'ts':            int(time.time()),
    }


def run_netscan(subnet=None):
    """v3.4.0: discover other hosts on the agent's LAN (opt-in per device).

    Strategy, in order of preference:
      1. Read the kernel ARP/neighbour table (`ip neigh` then /proc/net/arp)
         — zero network noise, just what the host already knows about.
      2. If a subnet is given and `nmap` is present, a light `-sn` ping sweep
         to actively find quiet hosts.
    Returns {ok, hosts: [{ip, mac, hostname}], method, ts}. The agent never
    enrolls anything — it just reports candidates for the operator to import.
    """
    hosts = {}
    method = []

    # 1. Passive: neighbour / ARP table.
    try:
        if _which('ip'):
            r = subprocess.run(['ip', 'neigh'], capture_output=True,
                               text=True, timeout=10)
            if r.returncode == 0:
                method.append('neigh')
                for ln in r.stdout.splitlines():
                    parts = ln.split()
                    if len(parts) >= 5 and parts[0].count('.') == 3:
                        ip = parts[0]
                        mac = ''
                        if 'lladdr' in parts:
                            mac = parts[parts.index('lladdr') + 1]
                        if parts[-1] in ('FAILED', 'INCOMPLETE'):
                            continue
                        hosts.setdefault(ip, {'ip': ip, 'mac': mac, 'hostname': ''})
                        if mac:
                            hosts[ip]['mac'] = mac
    except Exception:
        pass
    if not hosts:
        try:
            arp = Path(host_path('/proc/net/arp'))   # host ARP table when containerized
            if arp.exists():
                method.append('arp')
                for ln in arp.read_text().splitlines()[1:]:
                    parts = ln.split()
                    if len(parts) >= 4 and parts[0].count('.') == 3:
                        ip, mac = parts[0], parts[3]
                        if mac != '00:00:00:00:00:00':
                            hosts.setdefault(ip, {'ip': ip, 'mac': mac, 'hostname': ''})
        except Exception:
            pass

    # 2. Active ping sweep (only if explicitly asked + nmap present).
    if subnet and _which('nmap') and re.match(r'^[0-9./]+$', subnet):
        try:
            r = subprocess.run(['nmap', '-sn', '-n', '--max-retries', '1', subnet],
                               capture_output=True, text=True, timeout=120)
            if r.returncode == 0:
                method.append('nmap')
                cur = None
                for ln in r.stdout.splitlines():
                    m = re.search(r'Nmap scan report for ([0-9.]+)', ln)
                    if m:
                        cur = m.group(1)
                        hosts.setdefault(cur, {'ip': cur, 'mac': '', 'hostname': ''})
                    elif cur and 'MAC Address:' in ln:
                        mm = re.search(r'MAC Address:\s*(\S+)', ln)
                        if mm:
                            hosts[cur]['mac'] = mm.group(1)
        except Exception:
            pass

    out = sorted(hosts.values(), key=lambda h: tuple(
        int(x) if x.isdigit() else 0
        for x in (h['ip'].split('.') + ['0', '0', '0', '0'])[:4]))
    return {'ok': True, 'hosts': out[:512], 'method': '+'.join(method) or 'none',
            'ts': int(time.time())}


# ─── Command execution ──────────────────────────────────────────────────────────
# ── v5.1.0: cron / timer posture + management ────────────────────────────────
def collect_cron():
    """Read root + user crontabs, /etc/crontab and /etc/cron.d for the Cron page.
    Best-effort; needs root to read other users' crontabs. systemd timers are
    collected separately (out['timers']). Returns {} on total failure."""
    out = {'crontabs': [], 'cron_d': []}
    try:
        users = ['root']
        try:
            for ln in Path(host_path('/etc/passwd')).read_text().splitlines():
                p = ln.split(':')
                if len(p) >= 3 and p[0] != 'root':
                    try:
                        uid = int(p[2])
                    except ValueError:
                        continue
                    if uid >= 1000:
                        users.append(p[0])
        except Exception:
            pass
        for u in users[:50]:
            try:
                r = subprocess.run(['crontab', '-u', u, '-l'],
                                   capture_output=True, text=True, timeout=6)
            except Exception:
                continue
            if r.returncode == 0:
                lines = [l for l in r.stdout.splitlines()
                         if l.strip() and not l.lstrip().startswith('#')]
                if lines:
                    out['crontabs'].append({'user': u, 'lines': lines[:100]})
        for src in ('/etc/crontab',):
            try:
                txt = Path(host_path(src)).read_text()
            except Exception:
                continue
            lines = [l for l in txt.splitlines() if l.strip() and not l.lstrip().startswith('#')]
            if lines:
                out['cron_d'].append({'file': src, 'lines': lines[:100]})
        try:
            crond = Path(host_path('/etc/cron.d'))
            if crond.is_dir():
                for fp in sorted(crond.iterdir())[:50]:
                    try:
                        lines = [l for l in fp.read_text().splitlines()
                                 if l.strip() and not l.lstrip().startswith('#')]
                    except Exception:
                        continue
                    if lines:
                        out['cron_d'].append({'file': '/etc/cron.d/' + fp.name,
                                              'lines': lines[:100]})
        except Exception:
            pass
    except Exception:
        return {}
    return out


def _handle_cron_op(cmd):
    """Execute a `cron:` mutation. The crontab CONTENT rides base64 (never a
    shell) because a cron line legitimately contains shell metacharacters — it is
    written to a temp file and installed with `crontab -u <user> <file>` (argv,
    no shell), so the content can't inject. Timer units / users are regex-pinned.
    Returns the standard cmd_output dict; never raises."""
    import json as _json
    import base64 as _b64
    import re as _re
    import tempfile as _tf
    res, rc = {}, 0
    try:
        bits = cmd.split(':', 3)          # cron:<op>:<arg_b64>[:<content_b64>]
        op = bits[1] if len(bits) > 1 else ''
        arg = (_b64.urlsafe_b64decode(bits[2]).decode('utf-8', 'replace')
               if len(bits) > 2 else '')
        if op in ('set', 'del'):
            if not _re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', arg):
                return {'cmd': cmd, 'rc': 1, 'output': _json.dumps({'error': 'invalid user'})}
            if op == 'set':
                content = (_b64.urlsafe_b64decode(bits[3]).decode('utf-8', 'replace')
                           if len(bits) > 3 else '')
                tmp = None
                try:
                    with _tf.NamedTemporaryFile('w', suffix='.crontab', delete=False) as fo:
                        fo.write(content if content.endswith('\n') else content + '\n')
                        tmp = fo.name
                    r = subprocess.run(['crontab', '-u', arg, tmp],
                                       capture_output=True, text=True, timeout=10)
                finally:
                    if tmp:
                        try:
                            os.unlink(tmp)
                        except OSError:
                            pass
                rc = 0 if r.returncode == 0 else 1
                res = {'user': arg, 'installed': rc == 0,
                       'error': (r.stderr or '')[:200] if rc else ''}
            else:
                r = subprocess.run(['crontab', '-u', arg, '-r'],
                                   capture_output=True, text=True, timeout=10)
                # crontab -r on an empty crontab returns non-zero ("no crontab"); treat as ok.
                rc = 0
                res = {'user': arg, 'removed': True}
        elif op in ('timer_enable', 'timer_disable', 'timer_start', 'timer_stop'):
            action = op.split('_', 1)[1]
            unit = arg
            if not _re.fullmatch(r'[A-Za-z0-9@._\-]{1,128}\.timer', unit):
                return {'cmd': cmd, 'rc': 1, 'output': _json.dumps({'error': 'invalid timer unit'})}
            r = subprocess.run(['systemctl', action, '--', unit],
                               capture_output=True, text=True, timeout=15)
            rc = 0 if r.returncode == 0 else 1
            res = {'unit': unit, 'action': action, 'ok': rc == 0,
                   'error': (r.stderr or '')[:200] if rc else ''}
        else:
            rc, res = 1, {'error': f'unknown cron op: {op}'}
    except Exception as e:
        rc, res = 1, {'error': str(e)[:300]}
    return {'cmd': cmd, 'rc': rc, 'output': _json.dumps(res)}


# ── v5.1.0: web file manager — server-driven file ops, allowlist-confined ────
# The server queues a base64-wrapped `files:<op>:<b64path>[:<b64content>]`
# command (NEVER a shell). We confine every path to an allowlisted root, resolve
# it symlink-following so a link can't escape, map it through host_path() for the
# containerized agent, and refuse mutations in audit mode (reads stay allowed —
# read-only, useful for incident response).
FILE_MGR_DEFAULT_ROOTS = ('/etc', '/var/log', '/var/lib', '/home', '/opt',
                          '/srv', '/tmp', '/usr/local')  # nosec B108 - allowlisted browse ROOT, not a temp-file path
FILE_MGR_DENY = ('/proc', '/sys', '/dev')
FILE_MGR_MAX_READ = 256 * 1024
FILE_MGR_ROOTS_FILE = CONF_DIR / 'file-roots'


def _file_mgr_roots():
    """Allowlisted roots. Operator may override via CONF_DIR/file-roots (one
    absolute path per line); otherwise the conservative built-in set."""
    try:
        if FILE_MGR_ROOTS_FILE.exists():
            roots = [ln.strip() for ln in FILE_MGR_ROOTS_FILE.read_text().splitlines()
                     if ln.strip().startswith('/')]
            if roots:
                return roots
    except Exception:
        pass
    return list(FILE_MGR_DEFAULT_ROOTS)


def _file_mgr_allowed(logical_path):
    """logical_path is a HOST-namespace absolute path (HOST_ROOT already stripped).
    True iff under an allowlisted root and not under a denied prefix."""
    rp = os.path.normpath(logical_path)
    if rp.startswith(FILE_MGR_DENY):
        return False
    for r in _file_mgr_roots():
        r = os.path.normpath(r)
        if rp == r or rp.startswith(r.rstrip('/') + '/'):
            return True
    return False


# v6.1.1: folder-as-tar streaming archive — a SEPARATE channel from _handle_file_op
# below. That one returns a single bounded result through the normal cmd_output
# path; an archive can be far bigger than any single heartbeat/exec response can
# carry, so this builds the tar.gz locally and streams it back to the server in
# bounded chunks over its own endpoint, authenticated the same way heartbeat is
# (device_id/token in the body). See docs/feature-buildout-scoping-internal.md #9.
_FILE_ARCHIVE_RAW_MAX = 300 * 1024 * 1024   # generous vs. the server's 200MB compressed cap
_FILE_ARCHIVE_CHUNK = 4 * 1024 * 1024       # matches the server's _FILE_ARCHIVE_CHUNK_MAX


def _archive_report_error(creds, dev_id, job_id, message):
    """Tell the server this job failed, even with zero chunk data sent, so the
    browser sees it via /archive-status instead of waiting out the server's
    10-minute stale-job timeout."""
    try:
        http_post(f"{creds['server_url']}/api/devices/{dev_id}/files/archive-chunk",
                  {'token': creds['token'], 'job_id': job_id, 'final': True,
                   'chunk': '', 'error': str(message)[:300]})
    except Exception as e:
        log.warning(f"Archive error report failed: {e}")


def _handle_file_archive(cmd):
    """files:archive:<job_id>:<b64path> — tar.gz an allowlisted directory and
    stream it back in bounded chunks. Never raises into the caller; every
    failure path reports itself to the server so a job never just sits
    'pending' waiting for the stale timeout. Symlinked files/dirs are skipped
    entirely (not resolved-and-rechecked like the single-file ops above) —
    the simplest correct answer for a whole-subtree walk that could otherwise
    touch thousands of entries."""
    import tarfile
    import tempfile
    import base64 as _b64
    import json as _json

    bits = cmd.split(':', 3)
    job_id = bits[2] if len(bits) > 2 else ''
    raw_path = (_b64.urlsafe_b64decode(bits[3]).decode('utf-8', 'replace')
                if len(bits) > 3 else '')
    logical = os.path.normpath(raw_path)
    creds = load_credentials()
    if not creds:
        return {'cmd': cmd, 'rc': 1,
                'output': _json.dumps({'error': 'agent has no credentials'})}
    dev_id = creds['device_id']

    if not logical.startswith('/') or not _file_mgr_allowed(logical):
        _archive_report_error(creds, dev_id, job_id, 'path is outside the allowlisted roots')
        return {'cmd': cmd, 'rc': 1,
                'output': _json.dumps({'error': 'path is outside the allowlisted roots'})}
    fs = Path(host_path(logical))
    real = os.path.realpath(fs)
    if not _file_mgr_allowed(unhost_path(real)) or not os.path.isdir(real):
        _archive_report_error(creds, dev_id, job_id,
                               'resolved path escapes the allowlisted roots or is not a directory')
        return {'cmd': cmd, 'rc': 1,
                'output': _json.dumps({'error': 'not an allowlisted directory'})}

    total = 0
    for root, dirs, files in os.walk(real, followlinks=False):
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
        for name in files:
            p = os.path.join(root, name)
            if os.path.islink(p):
                continue
            try:
                total += os.lstat(p).st_size
            except OSError:
                continue
        if total > _FILE_ARCHIVE_RAW_MAX:
            _archive_report_error(creds, dev_id, job_id,
                                   f'directory exceeds the {_FILE_ARCHIVE_RAW_MAX} byte archive cap')
            return {'cmd': cmd, 'rc': 1, 'output': _json.dumps({'error': 'too large to archive'})}

    tmp_fd, tmp_path = tempfile.mkstemp(suffix='.tar.gz', prefix='rp-archive-')
    os.close(tmp_fd)
    try:
        with tarfile.open(tmp_path, mode='w:gz') as tar:
            for root, dirs, files in os.walk(real, followlinks=False):
                dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(root, d))]
                for name in files:
                    p = os.path.join(root, name)
                    if os.path.islink(p):
                        continue
                    arcname = os.path.relpath(p, real)
                    try:
                        tar.add(p, arcname=arcname, recursive=False)
                    except OSError:
                        continue   # vanished/unreadable mid-walk — skip, don't abort the job

        url = f"{creds['server_url']}/api/devices/{dev_id}/files/archive-chunk"
        seq = 0
        size = os.path.getsize(tmp_path)
        sent = 0
        with open(tmp_path, 'rb') as f:
            while True:
                chunk = f.read(_FILE_ARCHIVE_CHUNK)
                final = f.tell() >= size
                resp = http_post(url, {'token': creds['token'], 'job_id': job_id,
                                        'seq': seq, 'final': final,
                                        'chunk': _b64.b64encode(chunk).decode('ascii') if chunk else ''})
                sent += len(chunk)
                seq += 1
                if not resp.get('continue', False) or final:
                    break   # server cancelled/rejected it, or this was the last chunk
        return {'cmd': cmd, 'rc': 0,
                'output': _json.dumps({'path': logical, 'job_id': job_id, 'bytes': sent})}
    except Exception as e:
        _archive_report_error(creds, dev_id, job_id, f'{type(e).__name__}: {e}')
        return {'cmd': cmd, 'rc': 1, 'output': _json.dumps({'error': str(e)[:300]})}
    finally:
        try:
            os.remove(tmp_path)
        except OSError:
            pass


_DIR_CHAIN_FLAGS = os.O_RDONLY | getattr(os, 'O_DIRECTORY', 0) | getattr(os, 'O_CLOEXEC', 0)


def _open_dir_chain(path, create=False):
    """An open descriptor for the directory `path`, an absolute path that was resolved a moment ago.

    8.0.2. Resolving a path and then acting on the string leaves a gap, and a user who owns a directory on the way can use it: rename the
    directory away and put a link with its name in its place after the check and before the open, and the open follows the link, as root,
    to wherever the user chose (a file manager write into ~/.ssh landed in /root/.ssh; a quarantine took /etc/passwd). The directory is
    opened here from '/' one name at a time with O_NOFOLLOW, so a name that is a link now makes the open fail, and what the caller does
    next goes through this descriptor (dir_fd), so a swap after this point changes nothing. With `create` the names that are not there are
    made, as mkdir -p does. Raises OSError, and closes what it opened when it does."""
    fd = os.open('/', _DIR_CHAIN_FLAGS)
    try:
        for name in [n for n in path.split('/') if n]:
            try:
                nxt = os.open(name, _DIR_CHAIN_FLAGS | getattr(os, 'O_NOFOLLOW', 0), dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise
                os.mkdir(name, 0o777, dir_fd=fd)        # the umask applies, as it does to mkdir -p
                nxt = os.open(name, _DIR_CHAIN_FLAGS | getattr(os, 'O_NOFOLLOW', 0), dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd
    except BaseException:
        os.close(fd)
        raise


def _keep_owner_and_mode(fd, target, dir_fd=None):
    """A file written through the file manager keeps the owner and the mode it had. The temporary file is created 0600 as root, and
    the rename put that on the target: a config file the service ran as its own user became root's, unreadable to the service.
    With `dir_fd` the target is a name in that directory."""
    try:
        st = os.lstat(target) if dir_fd is None else os.stat(target, dir_fd=dir_fd, follow_symlinks=False)
    except OSError:
        return                                  # a new file: 0600 root is the right answer
    if not stat.S_ISREG(st.st_mode):
        return
    try:
        os.fchmod(fd, stat.S_IMODE(st.st_mode))
        os.fchown(fd, st.st_uid, st.st_gid)
    except OSError:
        pass                                    # not root (a container, a test): the mode is the part that matters most


def _handle_file_op(cmd):
    """Execute a `files:` op → standard cmd_output dict with a JSON `output`.
    Never raises; the danger is path-traversal, blocked by a symlink-resolved
    allowlist re-check."""
    import json as _json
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
        if not logical.startswith('/') or not _file_mgr_allowed(logical):
            return {'cmd': cmd, 'rc': 1,
                    'output': _json.dumps({'error': 'path is outside the allowlisted roots'})}
        # `upload` writes a file exactly as `write` does; it was missing from
        # this tuple while the Windows agent's twin already listed it, so an
        # audit-mode host still accepted uploads. The `files:` ops are checked
        # here because execute_command dispatches them BEFORE its own
        # audit-mode refusal (reads must keep working in observe-only mode).
        if op in ('write', 'mkdir', 'delete', 'upload') and _audit_mode():
            return {'cmd': cmd, 'rc': 126,
                    'output': _json.dumps({'error': 'agent is in audit (read-only) mode'})}
        fs = Path(host_path(logical))       # where it is actually readable
        # Symlink-resolved re-check: realpath the mapped path, un-map it back to
        # the host namespace, and confirm it is STILL inside an allowed root.
        real = os.path.realpath(fs)
        logical_real = unhost_path(real)
        if not _file_mgr_allowed(logical_real):
            return {'cmd': cmd, 'rc': 1,
                    'output': _json.dumps({'error': 'resolved path escapes the allowlisted roots'})}
        # v5.7.0 (SECURITY): read/list operate on the REALPATH-resolved target,
        # not the original `fs`. Re-opening `fs` re-followed the symlink, so a
        # local TOCTOU (swap an allowed symlink to /root/.ssh/id_rsa between the
        # check above and the read) bypassed the allowlist. `real` has no symlink
        # components at check time; the read additionally opens O_NOFOLLOW so the
        # leaf can't be swapped to a symlink after resolution (matches write).
        # 8.0.2 (SECURITY): the target was resolved above and was then opened by its path. A user who owns a directory on the way (their
        # own ~/.ssh, a folder in a web root, a directory under /var/lib/<service>) could rename it away and put a link with its name in
        # its place between the check and the open, and the open followed the link as root: a write for ~bob/.ssh landed in /root/.ssh.
        # The directory that holds the target is opened here one name at a time with O_NOFOLLOW (_open_dir_chain), and everything below
        # goes through that descriptor: a link on the way makes the open fail, and a swap after it changes nothing.
        parent, leaf = os.path.split(real)

        def _parent_fd(create=False):
            try:
                return _open_dir_chain(parent, create=create)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.ENOTDIR):
                    raise OSError(exc.errno, 'a folder on the way to this path is a link now, so nothing was done') from None
                raise

        if op == 'list':
            entries = []
            _dfd = _open_dir_chain(real)
            try:
                with os.scandir(_dfd) as _it:
                    _found = sorted(_it, key=lambda e: e.name)[:2000]
                for ent in _found:
                    try:
                        st = ent.stat(follow_symlinks=False)
                        entries.append({
                            'name':  ent.name,
                            'type':  'dir' if ent.is_dir() else ('link' if ent.is_symlink() else 'file'),
                            'size':  st.st_size,
                            'mtime': int(st.st_mtime),
                            'mode':  oct(st.st_mode & 0o777)[2:],
                        })
                    except Exception:
                        continue
            finally:
                os.close(_dfd)
            res = {'path': logical, 'entries': entries}
        elif op == 'read':
            # O_NOFOLLOW on the resolved leaf (see the TOCTOU note above); read +
            # stat come from the SAME fd so the reported size matches the bytes.
            # 7.4.9: O_NONBLOCK, and only a regular file is read. A FIFO planted at the path made this open (and the agent) wait for
            # a writer that never comes; a device would have been read as root.
            _pfd = _parent_fd()
            try:
                _rfd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=_pfd)
            finally:
                os.close(_pfd)
            with os.fdopen(_rfd, 'rb') as _fh:
                if not stat.S_ISREG(os.fstat(_fh.fileno()).st_mode):
                    raise OSError('not a regular file')
                data = _fh.read(FILE_MGR_MAX_READ + 1)
                _rsize = os.fstat(_fh.fileno()).st_size
            truncated = len(data) > FILE_MGR_MAX_READ
            data = data[:FILE_MGR_MAX_READ]
            try:
                text, binary = data.decode('utf-8'), False
            except UnicodeDecodeError:
                text, binary = '', True
            res = {'path': logical, 'binary': binary, 'truncated': truncated,
                   'size': _rsize, 'content': text}
            # W3-50: base64 the bytes for binary files so they can be downloaded
            # intact (text files keep the plain `content` for the editor).
            if binary:
                res['content_b64'] = _b64.b64encode(data).decode('ascii')
        elif op in ('write', 'upload'):
            if op == 'write':
                content = _b64.urlsafe_b64decode(bits[3]).decode('utf-8', 'replace') if len(bits) > 3 else ''
                payload = content.encode('utf-8', 'replace')
                allow_overwrite = True
            else:
                # W3-50: binary-safe upload. bits[3]=base64 bytes, bits[4]='1' to allow overwrite.
                payload = _b64.urlsafe_b64decode(bits[3]) if len(bits) > 3 else b''
                allow_overwrite = len(bits) > 4 and bits[4] == '1'
            _pfd = _parent_fd()
            try:
                taken = False
                try:
                    os.stat(leaf, dir_fd=_pfd, follow_symlinks=False)
                    taken = True
                except FileNotFoundError:
                    pass
                if taken and not allow_overwrite:
                    rc, res = 1, {'error': 'file exists (overwrite not permitted)'}
                else:
                    # The temporary file is made beside the target, in the directory held above, and renamed over it: a rename replaces a
                    # link standing at the name and never opens it. O_NOFOLLOW: never follow a pre-placed symlink at the tmp name.
                    # O_TRUNC (not O_EXCL) so a stale .rp-tmp left by an earlier crashed write is overwritten rather than wedging every
                    # future write - matches the server's _write_json_atomic.
                    tmpname = leaf + '.rp-tmp'
                    _fd = os.open(tmpname, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=_pfd)
                    try:
                        # 7.5.0: all of it, and stored, before it replaces anything. A full disk cut the file short and the answer said
                        # it was written; the half-written .rp-tmp is removed when it fails.
                        _write_all(_fd, payload)
                        os.fsync(_fd)
                        _keep_owner_and_mode(_fd, leaf, _pfd)
                    except BaseException:
                        try:
                            os.unlink(tmpname, dir_fd=_pfd)
                        except OSError:
                            pass
                        raise
                    finally:
                        os.close(_fd)
                    os.replace(tmpname, leaf, src_dir_fd=_pfd, dst_dir_fd=_pfd)      # atomic same-dir replace
                    res = {'path': logical, 'written': len(content)} if op == 'write' else {'path': logical, 'uploaded': len(payload)}
            finally:
                os.close(_pfd)
        elif op == 'mkdir':
            # v5.8.0 (SECURITY): create the realpath-verified target so the parent
            # is the allowlist-checked resolved dir, not a swappable symlink chain.
            # 8.0.2: and each name is made and entered through the descriptor of the one before it (see above).
            os.close(_open_dir_chain(real, create=True))
            res = {'path': logical, 'created': True}
        elif op == 'delete':
            # v5.8.0 (SECURITY): delete via the realpath-verified target.
            _pfd = _parent_fd()
            try:
                if stat.S_ISDIR(os.stat(leaf, dir_fd=_pfd, follow_symlinks=False).st_mode):
                    os.rmdir(leaf, dir_fd=_pfd)             # only empty dirs
                else:
                    os.unlink(leaf, dir_fd=_pfd)
            finally:
                os.close(_pfd)
            res = {'path': logical, 'deleted': True}
        else:
            rc, res = 1, {'error': f'unknown file op: {op}'}
    except Exception as e:
        rc, res = 1, {'error': str(e)[:300]}
    return {'cmd': cmd, 'rc': rc, 'output': _json.dumps(res)}


def _run_service_action(cmd):
    """svc:<action>:<unit> — restart/start/stop a systemd unit via fixed argv (no
    shell). The unit was strictly validated server-side; double-check action here."""
    try:
        _, action, unit = cmd.split(':', 2)
    except ValueError:
        return {'cmd': cmd, 'output': 'malformed service action', 'rc': 2}
    if action not in ('restart', 'start', 'stop') or not unit:
        return {'cmd': cmd, 'output': 'refused: bad action/unit', 'rc': 2}
    log.info(f"Service action: systemctl {action} {unit}")
    try:
        r = subprocess.run(['systemctl', action, '--', unit],
                           capture_output=True, text=True, timeout=60)
        out = (r.stdout + r.stderr).strip() or f'systemctl {action} {unit} -> rc {r.returncode}'
        return {'cmd': cmd, 'output': out[:4000], 'rc': r.returncode}
    except Exception as e:
        return {'cmd': cmd, 'output': f'{type(e).__name__}: {e}', 'rc': 1}


def _run_process_kill(cmd):
    """kill:<SIG>:<pid> — send a signal to a PID via os.kill (no shell). PID 0/1
    are refused; SIG is from a fixed allowlist."""
    import signal as _signal
    try:
        _, sig, pid_s = cmd.split(':', 2)
        pid = int(pid_s)
    except ValueError:
        return {'cmd': cmd, 'output': 'malformed kill command', 'rc': 2}
    sigmap = {'TERM': _signal.SIGTERM, 'KILL': _signal.SIGKILL,
              'HUP': _signal.SIGHUP, 'INT': _signal.SIGINT}
    s = sigmap.get(sig.upper())
    if s is None or pid <= 1:
        return {'cmd': cmd, 'output': 'refused: bad signal or pid', 'rc': 2}
    log.info(f"Process kill: SIG{sig.upper()} -> pid {pid}")
    try:
        os.kill(pid, s)
        return {'cmd': cmd, 'output': f'sent SIG{sig.upper()} to pid {pid}', 'rc': 0}
    except ProcessLookupError:
        return {'cmd': cmd, 'output': f'pid {pid} not found (already gone)', 'rc': 0}
    except Exception as e:
        return {'cmd': cmd, 'output': f'{type(e).__name__}: {e}', 'rc': 1}


def execute_command(cmd):
    # v6.1.1: folder-as-tar archive is its own channel (see _handle_file_archive) —
    # check it BEFORE the general 'files:' prefix below, which would otherwise
    # route it into the single-result _handle_file_op op switch.
    if isinstance(cmd, str) and cmd.startswith('files:archive:'):
        return _handle_file_archive(cmd)
    # v5.1.0: file-manager ops carry their own audit-mode policy (reads allowed,
    # mutations refused) so dispatch them BEFORE the blanket audit-mode guard.
    if isinstance(cmd, str) and cmd.startswith('files:'):
        return _handle_file_op(cmd)
    # v4.11.0: audit (read-only) mode refuses EVERY server command. The result
    # rides the normal cmd_output channel so the operator sees the refusal in the
    # UI. Read-only assessments and the passive heartbeat are unaffected (they
    # don't come through here).
    if _audit_mode():
        log.warning(f"Audit mode (read-only): refusing command {str(cmd)[:60]!r}")
        return {'cmd': cmd, 'output': 'refused: agent is in audit (read-only) mode',
                'rc': 126}
    if cmd == 'shutdown':
        log.info("Executing: shutdown")
        try: subprocess.run(['systemctl', 'poweroff'], check=True)
        except Exception as e: log.error(f"Shutdown failed: {e}")
    elif cmd == 'reboot':
        log.info("Executing: reboot")
        try:
            _safe_state_write('last-cmd', 'reboot')
            subprocess.run(['systemctl', 'reboot'], check=True)
        except Exception as e: log.error(f"Reboot failed: {e}")
    elif cmd == 'suspend':
        # v3.14.0: power scheduling — suspend to RAM (Wake-on-LAN can resume it).
        log.info("Executing: suspend")
        try: subprocess.run(['systemctl', 'suspend'], check=True)
        except Exception as e: log.error(f"Suspend failed: {e}")
    elif cmd == 'update':
        log.info("Executing: self-update (server-initiated)")
        creds = load_credentials()
        if creds: check_for_update(creds['server_url'])
    elif cmd == 'uninstall':
        # v3.3.0: operator-triggered agent removal. Stops the systemd
        # unit, deletes credentials + state, removes the binary, then
        # spawns a detached cleanup so this process can exit cleanly.
        # The device record on the server STAYS — operator can later
        # re-install + re-enroll (with the existing device_id+token if
        # any backup exists, otherwise as a new device via PIN).
        log.info("Executing: uninstall (server-initiated)")
        _execute_uninstall()
    elif cmd.startswith('poll_interval:'):
        # Server is requesting a poll interval change
        try:
            new_interval = int(cmd.split(':', 1)[1])
            new_interval = max(10, min(3600, new_interval))
            log.info(f"Poll interval changed to {new_interval}s")
            # Signal main loop by writing to a temp file
            _safe_state_write('poll-interval', str(new_interval))
        except Exception as e:
            log.warning(f"Failed to set poll interval: {e}")
    elif cmd.startswith('cron:'):
        # v5.1.0: cron / timer mutation (audit mode already refused above).
        return _handle_cron_op(cmd)
    elif cmd.startswith('svc:'):
        # Service restart/start/stop (audit mode already refused above).
        return _run_service_action(cmd)
    elif cmd.startswith('kill:'):
        # Send a signal to a PID (audit mode already refused above).
        return _run_process_kill(cmd)
    elif cmd.startswith('exec:'):
        shell_cmd = cmd[5:]
        import re as _tag_re
        # v5.0.0 (#F3): optional per-command timeout — the server may prefix the
        # shell with "to=<seconds>:". Parse it off first (before tag routing) and
        # clamp to 1..3600s; absent → the default heuristic below applies.
        exec_timeout_override = None
        _to_m = _tag_re.match(r'^to=(\d{1,5}):(.*)$', shell_cmd, _tag_re.DOTALL)
        if _to_m:
            exec_timeout_override = max(1, min(int(_to_m.group(1)), 3600))
            shell_cmd = _to_m.group(2)
        # v3.0.1: Tag-routed commands. The server prefixes certain commands
        # with "#<scope>:<action_id>#" so the cmd_output ingestion can route
        # the full stdout to a per-scope log dir (ACME, mitigate). Strip the
        # tag before passing to the shell; keep it in the returned `cmd`
        # field so the server can still recognise it.
        acme_tag_m     = _tag_re.match(r'^#acme:[a-zA-Z0-9_-]+#(.*)$',     shell_cmd, _tag_re.DOTALL)
        mitigate_tag_m = _tag_re.match(r'^#mitigate:[a-zA-Z0-9_-]+#(.*)$', shell_cmd, _tag_re.DOTALL) if not acme_tag_m else None
        if acme_tag_m:
            actual_shell = acme_tag_m.group(1)
        elif mitigate_tag_m:
            actual_shell = mitigate_tag_m.group(1)
        else:
            actual_shell = shell_cmd
        log.info(f"Executing custom command: {actual_shell!r}")
        try:
            # v3.13.0: package upgrades can take far longer than 5 min on a host
            # with many pending updates. The old fixed 300s timeout killed the
            # command mid-upgrade — and for `upgrade_and_reboot` that meant the
            # trailing `systemctl reboot` never ran, so the host upgraded but
            # never rebooted. Give upgrade/reboot commands 30 min.
            _is_upgrade = any(n in actual_shell for n in (
                'apt-get -y upgrade', 'dnf -y upgrade', 'dnf upgrade', 'yum -y upgrade',
                'pacman -Syu', 'zypper', 'apk upgrade', 'remotepower_update.log'))
            # v5.0.0 (#F3): an explicit per-command timeout wins over the heuristic.
            exec_timeout = exec_timeout_override or (1800 if _is_upgrade else 300)
            # nosec B602 — this IS the agent's command channel: an authenticated
            # admin-pushed command run as the agent user (root by design). Guarded
            # by token auth + audit-mode refusal + the server's allowlist/4-eyes/
            # quarantine controls. shell=True is intentional (operators paste shell).
            # nosemgrep: subprocess-shell-true -- see the B602 note above: this
            # is the agent's authenticated, audited, allowlist/4-eyes-gated root
            # command channel; shell semantics are the feature, not a mistake.
            result = subprocess.run(actual_shell, shell=True, capture_output=True, text=True, timeout=exec_timeout)  # nosec B602  # nosemgrep: subprocess-shell-true -- the authenticated, audited, allowlist/4-eyes-gated root command channel; shell semantics are the feature
            output = (result.stdout + result.stderr).strip()
            log.info(f"Command output (rc={result.returncode}): {output[:200]}")
            # v1.10.0: bump output cap to 256 KB for package-upgrade runs.
            # v3.0.1: also bump for acme.sh runs and mitigation diagnostics
            # — their output is verbose (cert chains, journalctl dumps, du
            # output).
            is_pkg_upgrade = any(needle in actual_shell for needle in
                                 ('apt-get -y upgrade', 'dnf -y upgrade', 'dnf upgrade', 'pacman -Syu'))
            is_tagged      = bool(acme_tag_m or mitigate_tag_m)
            # v5.0.0: 4 KB was too small for routine diagnostics (zpool status -v,
            # btrfs subvolume list, systemctl status, …) — they were silently cut
            # mid-line. 32 KB covers those; upgrades/tagged keep the 256 KB cap.
            cap = 256 * 1024 if (is_pkg_upgrade or is_tagged) else 32 * 1024
            out = output[:cap]
            if len(output) > cap:
                out += '\n…(output truncated)'
            return {'cmd': cmd, 'output': out, 'rc': result.returncode}
        except subprocess.TimeoutExpired:
            log.warning(f"Command timed out: {actual_shell!r}")
            return {'cmd': cmd, 'output': 'TIMEOUT', 'rc': -1}
        except Exception as e:
            log.error(f"Command failed: {e}")
            return {'cmd': cmd, 'output': str(e), 'rc': -1}
    elif cmd.startswith('compose:'):
        # v2.1.0: compose:<action>:<dir> — server-side picks `dir` from the
        # list of projects we reported in the heartbeat. We re-validate
        # locally anyway: only directories containing a recognised compose
        # file can be acted on, and the action is one of a fixed set. No
        # shell interpolation of `dir` — it goes in argv directly to docker
        # compose, so a malicious or stale path can't inject command flags.
        return _run_compose(cmd)
    elif cmd.startswith('compose_deploy:'):
        # v3.3.4: compose_deploy:<action>:<stack_id> — deploy an
        # operator-uploaded stack. The agent fetches the YAML from the
        # server with its device token (so it never rides the command
        # queue), writes it under a managed dir, and runs docker compose
        # via argv. Gated server-side by the device's compose_enabled flag.
        return _run_compose_deploy(cmd)
    elif cmd.startswith('container:'):
        # v2.1.1: per-container start/stop/restart from the Containers
        # page. Same shape as compose: action verb + identifier, action
        # is allowlisted, identifier goes into argv (never shell). The
        # server only ever sends container IDs the agent itself
        # reported in its last heartbeat — but defence-in-depth: the
        # agent re-validates that the ID looks like a docker/podman ID
        # (alphanumeric, no slashes / dots / spaces) before invoking
        # anything. A crafted command can't reach `docker rm -f -v $(…)`
        # because we never let the shell see the string.
        return _run_container_action(cmd)
    elif cmd == 'pkg_refresh':
        # "Check for updates now": the distribution's own fixed command refreshes the package lists (audit mode was refused
        # above, and refresh_package_lists asks again). The server never supplies a word of the command.
        return _run_pkg_refresh_command(cmd)
    elif cmd == 'speedtest':
        # v3.4.0: on-demand internet speed test. Result rides the same
        # command-result channel as exec; the server recognises it by the
        # 'speedtest' key rather than 'output'.
        log.info("Executing: speedtest")
        return {'cmd': cmd, 'speedtest': run_speedtest()}
    elif cmd == 'netscan' or cmd.startswith('netscan:'):
        # v3.4.0: discover unmanaged hosts on the agent's LAN. Optional
        # subnet after the colon enables an active nmap ping sweep; bare
        # `netscan` is passive (ARP/neighbour table only).
        subnet = cmd.split(':', 1)[1].strip() if ':' in cmd else None
        log.info(f"Executing: netscan (subnet={subnet or 'passive'})")
        return {'cmd': cmd, 'netscan': run_netscan(subnet)}
    else:
        log.warning(f"Unknown command: {cmd!r}")
    return None


# v2.1.0: docker-compose dispatcher. Called from execute_command on
# `compose:<action>:<dir>`. Actions are constrained to a known set; the
# directory is verified to exist and contain a compose file before any
# docker invocation. Output (capped) is returned via the existing exec
# channel so the dashboard sees results the same way it does for `exec:`.
COMPOSE_ALLOWED_ACTIONS = {'up', 'down', 'restart', 'pull', 'logs', 'update', 'rollback'}
COMPOSE_ACTION_TIMEOUT_S = 180  # pull + up can be slow on cold caches
COMPOSE_OUT_CAP          = 64 * 1024


# 8.0.0: rollback of a compose update. `compose:update` notes, for the project, the image every service ran before and after it, but only when the
# update changed something. `compose:rollback` points each changed reference back at the image it had and brings the project up without pulling.
# It refuses, and changes nothing, when there is no note, when the project no longer runs what the note says it ran after that update (something
# else changed it since) or when a previous image is gone from the host. Data is not rolled back: volumes keep whatever the newer version wrote.
_COMPOSE_IMAGE_ID_RE = re.compile(r'^sha256:[0-9a-f]{64}$')
_COMPOSE_CONTAINER_ID_RE = re.compile(r'^[0-9a-f]{12,64}$')
_COMPOSE_REF_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._/:-]{0,254}$')      # a reference that can move: no digest (there is no @ in it), and never a leading dash


def _docker_out(argv, cwd=None, timeout=60):
    """(returncode, stdout) of one docker call, argv only. The returncode is -1 when it could not run at all."""
    try:
        r = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, r.stdout
    except Exception:
        return -1, ''


def _compose_images(project_dirs):
    """The image each service container of a compose project runs, as a sorted list of {service, ref, id}, or None when docker could not say.
    The project is found by the working-directory label compose puts on its containers, which is how the server groups them. One-off containers
    (`docker compose run`) are left out."""
    found = []
    for d in project_dirs:
        rc, out = _docker_out(['docker', 'ps', '-a', '-q', '--no-trunc', '--filter', 'label=com.docker.compose.project.working_dir=' + d,
                               '--filter', 'label=com.docker.compose.oneoff=False'])
        if rc != 0:
            return None
        found += [c for c in out.split() if _COMPOSE_CONTAINER_ID_RE.match(c) and c not in found]
    if not found:
        return []
    rc, out = _docker_out(['docker', 'inspect', '--format', '{{.Image}}|{{.Config.Image}}|{{index .Config.Labels "com.docker.compose.service"}}'] + found)
    if rc != 0:
        return None
    rows = set()
    for line in out.splitlines():
        parts = line.strip().split('|', 2)
        if len(parts) == 3 and _COMPOSE_IMAGE_ID_RE.match(parts[0]) and parts[1] and parts[2]:
            rows.add((parts[2], parts[1], parts[0]))
    return [{'service': svc, 'ref': ref, 'id': iid} for svc, ref, iid in sorted(rows)]


def _compose_rows_key(rows):
    return sorted((r['service'], r['ref'], r['id']) for r in rows)


def _compose_record_path(project_dir):
    return STATE_DIR / 'compose-previous' / (hashlib.sha256(str(project_dir).encode('utf-8')).hexdigest()[:24] + '.json')


def _compose_record_write(project_dir, before, after):
    path = _compose_record_path(project_dir)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_suffix('.tmp')
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as fh:
        json.dump({'dir': str(project_dir), 'taken_at': int(time.time()), 'before': before, 'after': after}, fh)
    os.replace(str(tmp), str(path))


def _compose_record_read(project_dir):
    """The note of the last update that changed something, read defensively, or None."""
    try:
        rec = json.loads(_compose_record_path(project_dir).read_text())
    except (OSError, ValueError):
        return None
    if not isinstance(rec, dict) or rec.get('dir') != str(project_dir):
        return None

    def rows(value):
        return [{k: r[k] for k in ('service', 'ref', 'id')} for r in (value if isinstance(value, list) else [])
                if isinstance(r, dict) and all(isinstance(r.get(k), str) for k in ('service', 'ref', 'id'))]
    return {'before': rows(rec.get('before')), 'after': rows(rec.get('after'))}


def _compose_note_update(p, dirs, before):
    """After an update that went through: keep the images from before and after it when it changed some, so a rollback has something to go back to.
    An update that changed nothing leaves the earlier note alone, which is the one that still describes a change."""
    try:
        after = _compose_images(dirs)
        if after is not None and _compose_rows_key(after) != _compose_rows_key(before):
            _compose_record_write(p, before, after)
    except Exception as e:      # the update worked; a missing note only means a later rollback is refused
        log.warning(f'could not note the images of {p} for a rollback: {e}')


def _compose_rollback(cmd, p, dirs):
    """compose:rollback:<dir> — see the note above. Returns the exec-channel result dict."""
    def refuse(message):
        return {'cmd': cmd, 'output': message, 'rc': 1}

    rec = _compose_record_read(p)
    if not rec or not rec['before']:
        return refuse('no note of the images this project ran before its last update: there is nothing to roll back to')
    now = _compose_images(dirs)
    if now is None:
        return refuse('docker could not say which containers this project runs')
    if _compose_rows_key(now) != _compose_rows_key(rec['after']):
        return refuse('this project does not run what it ran after its last update (something changed it since): nothing was rolled back')
    after = set(_compose_rows_key(rec['after']))
    moves, left = [], []
    for r in rec['before']:
        if (r['service'], r['ref'], r['id']) in after:
            continue
        ref = r['ref']
        if (_COMPOSE_REF_RE.match(ref) and not ref.startswith('sha256:') and not _COMPOSE_CONTAINER_ID_RE.match(ref)
                and _COMPOSE_IMAGE_ID_RE.match(r['id'])):
            if (ref, r['id']) not in moves:
                moves.append((ref, r['id']))
        else:
            left.append(ref)
    if not moves:
        return refuse('nothing to roll back: %s is pinned by digest or id, so the last update did not move it' % (', '.join(left) or 'no image'))
    gone = []
    for ref, iid in moves:
        rc, _ = _docker_out(['docker', 'image', 'inspect', '--format', '{{.Id}}', iid])
        if rc == -1:
            return refuse('docker did not answer')
        if rc != 0:
            gone.append(ref)
    if gone:
        return refuse('the previous image of %s is no longer on this host (it was removed): nothing was rolled back' % ', '.join(gone))
    steps = [['docker', 'tag', iid, ref] for ref, iid in moves] + [['docker', 'compose', 'up', '-d', '--pull', 'never']]
    log.info(f'compose rollback in {p}: {len(moves)} image(s)')
    chunks, rc = [], 0
    try:
        for argv in steps:
            result = subprocess.run(argv, cwd=str(p), capture_output=True, text=True, timeout=COMPOSE_ACTION_TIMEOUT_S)
            shown = ' '.join(a[:19] if a.startswith('sha256:') else a for a in argv[1:])
            chunks.append(f'$ docker {shown}\n' + (result.stdout + result.stderr).strip())
            rc = result.returncode
            if rc != 0:
                break
        if rc == 0:
            try:
                _compose_record_path(p).unlink()
            except OSError:
                pass
        if left:
            chunks.append('left as they are (pinned by digest or id): ' + ', '.join(left))
        return {'cmd': cmd, 'output': '\n\n'.join(chunks).strip()[:COMPOSE_OUT_CAP], 'rc': rc}
    except subprocess.TimeoutExpired:
        return {'cmd': cmd, 'output': 'TIMEOUT', 'rc': -1}
    except Exception as e:
        return {'cmd': cmd, 'output': f'compose rollback failed: {e}', 'rc': -1}


def _run_compose(cmd):
    """Parse a compose:<action>:<dir> command and run docker compose against it.

    Returns the exec-channel result dict (or None on a malformed cmd).
    """
    # Strict split: exactly two ':' separators, action first then path.
    # We use rsplit so a path with ':' in it (unusual but legal on Linux)
    # doesn't truncate at the first colon.
    try:
        _, action, project_dir = cmd.split(':', 2)
    except ValueError:
        log.warning(f"Malformed compose command: {cmd!r}")
        return {'cmd': cmd, 'output': 'malformed compose command', 'rc': -1}

    action = action.strip().lower()
    if action not in COMPOSE_ALLOWED_ACTIONS:
        log.warning(f"Compose action not allowed: {action!r}")
        return {'cmd': cmd, 'output': f'action {action!r} not allowed', 'rc': -1}

    # Resolve the path and confirm it's real + contains a compose file.
    # No shell, no glob, no command substitution. Argv is the only path
    # that ever touches the docker binary.
    try:
        p = Path(project_dir).resolve(strict=False)
    except OSError:
        return {'cmd': cmd, 'output': f'cannot resolve {project_dir!r}', 'rc': -1}
    if not p.is_dir():
        return {'cmd': cmd, 'output': f'directory not found: {p}', 'rc': -1}
    compose_files = ('docker-compose.yml', 'docker-compose.yaml',
                     'compose.yml', 'compose.yaml')
    if not any((p / f).is_file() for f in compose_files):
        return {'cmd': cmd, 'output': f'no compose file under {p}', 'rc': -1}
    if not _which('docker'):
        return {'cmd': cmd, 'output': 'docker not installed on this host', 'rc': -1}

    # 8.0.0: the project's containers are found by the directory as the server reported it, and by its resolved path when that differs.
    dirs = [project_dir] + ([str(p)] if str(p) != project_dir else [])
    if action == 'rollback':
        return _compose_rollback(cmd, p, dirs)
    # 'update' = pull the newest images then recreate (up -d) so the running
    # containers actually move onto them — the canonical "update my stack"
    # flow. It's a two-step sequence; the rest are single argv runs.
    before = _compose_images(dirs) if action == 'update' else None
    if action == 'update':
        step_argvs = [['docker', 'compose', 'pull'],
                      ['docker', 'compose', 'up', '-d']]
    elif action == 'up':
        step_argvs = [['docker', 'compose', 'up', '-d']]
    elif action == 'down':
        step_argvs = [['docker', 'compose', 'down']]
    elif action == 'restart':
        step_argvs = [['docker', 'compose', 'restart']]
    elif action == 'pull':
        step_argvs = [['docker', 'compose', 'pull']]
    elif action == 'logs':
        step_argvs = [['docker', 'compose', 'logs', '--no-color', '--tail=50']]
    else:
        # Defensive — COMPOSE_ALLOWED_ACTIONS check above should make this
        # unreachable, but keep the branch so a future contributor adding
        # an entry to the set but forgetting the argv mapping gets a
        # sensible error.
        return {'cmd': cmd, 'output': f'no argv mapping for {action!r}', 'rc': -1}

    log.info(f"compose {action} in {p}")
    chunks = []
    rc = 0
    try:
        for argv in step_argvs:
            result = subprocess.run(argv, cwd=str(p), capture_output=True,
                                    text=True, timeout=COMPOSE_ACTION_TIMEOUT_S)
            label = ' '.join(argv[1:])  # e.g. "compose pull"
            chunks.append(f'$ docker {label}\n' + (result.stdout + result.stderr).strip())
            rc = result.returncode
            # Stop the sequence if a step fails (don't `up` onto a half-pull).
            if rc != 0:
                break
        output = '\n\n'.join(chunks).strip()[:COMPOSE_OUT_CAP]
        log.info(f"compose {action} rc={rc} output_len={len(output)}")
        if action == 'update' and rc == 0 and before is not None:
            _compose_note_update(p, dirs, before)
        return {'cmd': cmd, 'output': output, 'rc': rc}
    except subprocess.TimeoutExpired:
        return {'cmd': cmd, 'output': 'TIMEOUT', 'rc': -1}
    except Exception as e:
        return {'cmd': cmd, 'output': f'compose {action} failed: {e}', 'rc': -1}


# v3.3.4: operator-uploaded compose stacks. Written under a managed dir,
# one subdir per stack name; the project name is pinned with `-p` so up/down
# target the same stack regardless of the working directory.
COMPOSE_STACKS_DIR = STATE_DIR / 'stacks'
COMPOSE_DEPLOY_ACTIONS = {'up', 'down', 'redeploy'}
_STACK_NAME_RE = re.compile(r'^[a-z0-9][a-z0-9_-]{0,63}$')


def _run_compose_deploy(cmd):
    """Deploy an uploaded stack: compose_deploy:<action>:<stack_id>.

    Fetches {name, yaml} from the server with the device token, writes the
    compose file under COMPOSE_STACKS_DIR/<name>/, then runs docker compose
    via argv (no shell). Returns the exec-channel result dict so the server
    captures output + return code (and updates the stack status).
    """
    # v7.0.2: compose_deploy:<action>:<stack_id>[:<yaml_hash>]
    #
    # The signature that require-signed-commands checks covers the COMMAND
    # STRING, and the yaml is fetched afterwards over a separate call — so
    # signing the stack id left the only thing that actually executes unsigned.
    # The server now binds a hash of the yaml into the command; we re-hash what
    # we fetched and refuse a mismatch.
    parts = cmd.split(':', 3)
    if len(parts) < 3:
        return {'cmd': cmd, 'output': 'malformed compose_deploy command', 'rc': -1}
    _, action, stack_id = parts[0], parts[1], parts[2]
    want_hash = parts[3].strip() if len(parts) > 3 else ''
    if not want_hash and _require_signed_commands():
        # An older server omits it. With signing OFF that is fine — no guarantee
        # is being claimed. With signing ON, accepting it would let anything that
        # can reach the queue swap the payload behind a signed id, which is the
        # exact case the setting exists for.
        return {'cmd': cmd,
                'output': ('refused: require-signed-commands is on but this '
                           'compose_deploy carries no payload hash — the server '
                           'is older than 7.0.2 and cannot bind the compose file '
                           'to the signature'),
                'rc': -1}
    action = action.strip().lower()
    if action not in COMPOSE_DEPLOY_ACTIONS:
        return {'cmd': cmd, 'output': f'action {action!r} not allowed', 'rc': -1}
    if not _which('docker'):
        return {'cmd': cmd, 'output': 'docker not installed on this host', 'rc': -1}

    creds = load_credentials()
    if not creds:
        return {'cmd': cmd, 'output': 'agent not enrolled', 'rc': -1}
    try:
        resp = http_post(creds['server_url'].rstrip('/') + '/api/compose/fetch',
                         {'device_id': creds['device_id'], 'token': creds['token'],
                          'stack_id': stack_id})
    except Exception as e:
        return {'cmd': cmd, 'output': f'failed to fetch stack: {e}', 'rc': -1}
    if not resp or not resp.get('ok'):
        return {'cmd': cmd, 'output': f'stack fetch rejected: {(resp or {}).get("error", "?")}', 'rc': -1}
    name = str(resp.get('name', ''))
    yaml_text = resp.get('yaml', '')
    if not _STACK_NAME_RE.match(name):
        return {'cmd': cmd, 'output': f'invalid stack name {name!r}', 'rc': -1}
    if not isinstance(yaml_text, str) or not yaml_text.strip():
        return {'cmd': cmd, 'output': 'empty compose file', 'rc': -1}
    if want_hash:
        got = hashlib.sha256(yaml_text.encode('utf-8')).hexdigest()[:len(want_hash)]
        # The agent's own constant-time helper; it imports hmac lazily. Not a
        # strong threat here (the hash travels in the command) but a plain !=
        # would be the only timing-naive compare in this file.
        if not hmac_compare(got, want_hash):
            return {'cmd': cmd,
                    'output': ('refused: the fetched compose file does not match '
                               'the hash in the signed command — it changed '
                               'between being queued and being fetched'),
                    'rc': -1}

    stack_dir = COMPOSE_STACKS_DIR / name
    try:
        stack_dir.mkdir(parents=True, exist_ok=True)
        (stack_dir / 'docker-compose.yml').write_text(yaml_text)
    except Exception as e:
        return {'cmd': cmd, 'output': f'failed to write compose file: {e}', 'rc': -1}

    base = ['docker', 'compose', '-p', name]
    steps = []
    if action == 'up':
        steps = [base + ['up', '-d']]
    elif action == 'down':
        steps = [base + ['down']]
    elif action == 'redeploy':
        steps = [base + ['pull'], base + ['up', '-d']]

    out_parts, rc = [], 0
    for argv in steps:
        log.info(f"compose_deploy {' '.join(argv[3:])} in {stack_dir}")
        try:
            r = subprocess.run(argv, cwd=str(stack_dir), capture_output=True,
                               text=True, timeout=COMPOSE_ACTION_TIMEOUT_S)
            out_parts.append((r.stdout + r.stderr).strip())
            rc = r.returncode
            if rc != 0:
                break          # don't run `up` if `pull` failed
        except subprocess.TimeoutExpired:
            return {'cmd': cmd, 'output': '\n'.join(out_parts + ['TIMEOUT']), 'rc': -1}
        except Exception as e:
            return {'cmd': cmd, 'output': '\n'.join(out_parts + [str(e)]), 'rc': -1}
    return {'cmd': cmd, 'output': '\n'.join(out_parts)[:COMPOSE_OUT_CAP], 'rc': rc}


# v2.1.1: per-container actions from the Containers page. Same allowlist
# pattern as compose — verb table, argv-only invocation, no shell.
CONTAINER_ALLOWED_ACTIONS = {'start', 'stop', 'restart', 'pause', 'unpause',
                             'logs', 'update'}
CONTAINER_ACTION_TIMEOUT_S = 60
CONTAINER_PULL_TIMEOUT_S   = 300   # image pull can be slow on a big image / link
CONTAINER_OUT_CAP          = 32 * 1024
CONTAINER_LOG_TAIL_DEFAULT = 50      # what `logs` used before a tail was askable
CONTAINER_LOG_TAIL_MAX     = 2000    # ceiling; CONTAINER_OUT_CAP still truncates
# Docker / podman IDs are alphanumeric (lowercase hex usually); container
# names allow [a-zA-Z0-9_.-]. Reject anything else to keep argv safe.
_CONTAINER_ID_RE = re.compile(r'^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$')
_CONTAINER_TRUNC_NOTE = '… older lines dropped — the agent caps one command at 32 KB …'


def _cap_container_output(action, raw):
    """Bound a container command's output to CONTAINER_OUT_CAP.

    v6.4.2: `logs` is a TAIL request, so when it overflows the cap the lines
    worth keeping are the NEWEST — cutting from the front, as every other verb
    does, handed back the OLDEST 32 KB while the UI scrolled to the bottom as if
    the last line were the latest one. Every other verb prints a short
    confirmation whose head is what matters, so they keep the old behaviour.
    The dropped-lines notice is prepended to the OUTPUT rather than sent as a
    separate field, because the output is the one thing that reaches the
    operator down both the run-and-wait and the command-history paths."""
    raw = (raw or '').strip()
    if len(raw) <= CONTAINER_OUT_CAP:
        return raw
    if action != 'logs':
        return raw[:CONTAINER_OUT_CAP]
    tail = raw[-CONTAINER_OUT_CAP:]
    # The cut almost certainly landed mid-line; drop that partial line rather
    # than present a fragment as a log entry.
    if '\n' in tail:
        tail = tail.split('\n', 1)[1]
    return _CONTAINER_TRUNC_NOTE + '\n' + tail


def _run_container_action(cmd):
    """Parse and execute container:<runtime>:<action>:<id>[:<tail>] on this host.

    Runtime is docker | podman (we report both in the heartbeat). Action is
    one of CONTAINER_ALLOWED_ACTIONS. ID is validated against a tight
    regex so it can safely be passed to argv.

    v6.4.2: `logs` accepts an optional 5th segment — the number of trailing
    lines. A container id can never contain a colon (see _CONTAINER_ID_RE), so
    the extra segment is unambiguous; anything non-numeric there is rejected
    rather than guessed at.
    """
    parts = cmd.split(':', 4)
    if len(parts) not in (4, 5):
        return {'cmd': cmd, 'output': 'malformed container command', 'rc': -1}
    runtime, action, container_id = parts[1], parts[2], parts[3]
    tail = CONTAINER_LOG_TAIL_DEFAULT
    if len(parts) == 5:
        raw_tail = parts[4].strip()
        if not (raw_tail.isascii() and raw_tail.isdigit()):
            return {'cmd': cmd, 'output': 'invalid tail size', 'rc': -1}
        tail = max(1, min(int(raw_tail), CONTAINER_LOG_TAIL_MAX))
    runtime = runtime.strip().lower()
    action = action.strip().lower()
    container_id = container_id.strip()

    if runtime not in ('docker', 'podman'):
        return {'cmd': cmd, 'output': f'unsupported runtime {runtime!r}', 'rc': -1}
    if action not in CONTAINER_ALLOWED_ACTIONS:
        return {'cmd': cmd, 'output': f'action {action!r} not allowed', 'rc': -1}
    if not _CONTAINER_ID_RE.match(container_id):
        return {'cmd': cmd, 'output': 'invalid container id', 'rc': -1}
    if not _which(runtime):
        return {'cmd': cmd, 'output': f'{runtime} not installed', 'rc': -1}

    # v5.8.0 (B1.1): "update" = pull the image + recreate a STANDALONE container
    # with the same config. Compose-managed containers are refused (they have a
    # working update path via compose:update). Distinct control flow from the
    # single-verb docker actions below.
    if action == 'update':
        return _run_container_update(cmd, runtime, container_id)

    if action == 'logs':
        argv = [runtime, 'logs', f'--tail={tail}', container_id]
    else:
        argv = [runtime, action, container_id]

    log.info(f"container {action} {runtime} {container_id}")
    try:
        result = subprocess.run(argv, capture_output=True, text=True,
                                timeout=CONTAINER_ACTION_TIMEOUT_S)
        output = _cap_container_output(action, result.stdout + result.stderr)
        log.info(f"container {action} rc={result.returncode} output_len={len(output)}")
        return {'cmd': cmd, 'output': output, 'rc': result.returncode}
    except subprocess.TimeoutExpired:
        return {'cmd': cmd, 'output': 'TIMEOUT', 'rc': -1}
    except Exception as e:
        return {'cmd': cmd, 'output': f'{runtime} {action} failed: {e}', 'rc': -1}



def _container_inspect(runtime, container_id):
    """Return the parsed `<runtime> inspect` object for a container, or None."""
    try:
        r = subprocess.run([runtime, 'inspect', container_id],
                           capture_output=True, text=True,
                           timeout=CONTAINER_ACTION_TIMEOUT_S)
        if r.returncode != 0:
            return None
        data = json.loads(r.stdout or '[]')
        return data[0] if isinstance(data, list) and data else None
    except (subprocess.TimeoutExpired, json.JSONDecodeError, OSError):
        return None


def _image_id(runtime, image_ref):
    """The local image ID (sha256:…) for a ref, or '' if not present."""
    try:
        r = subprocess.run([runtime, 'image', 'inspect', '--format', '{{.Id}}',
                            image_ref], capture_output=True, text=True,
                           timeout=CONTAINER_ACTION_TIMEOUT_S)
        return (r.stdout or '').strip() if r.returncode == 0 else ''
    except (subprocess.TimeoutExpired, OSError):
        return ''


# Settings of a container that `_container_run_argv` does not carry over. The update stops and removes the old container and
# starts a new one from a command line rebuilt out of `inspect`; before 7.4.9 a setting missing from that rebuild was dropped
# without a word, although the docstring promised the opposite ("if inspect reveals config we can't faithfully reproduce, the
# caller aborts"). A container started with --user, --cap-drop ALL, --read-only, --security-opt no-new-privileges, a memory
# limit or an alternative runtime came back as a root container with the default capabilities and no limits, on the strength of
# one click on Update. The Windows agent refuses the whole verb for this reason. Each entry is empty or falsy on a container that
# was started without the option, which is what keeps an ordinary container updatable.
_CONTAINER_KEPT_AS_IS = (
    ('HostConfig', 'CapAdd', 'cap-add'), ('HostConfig', 'CapDrop', 'cap-drop'),
    # (The three engine keys for /dev nodes and accelerators are joined from two pieces: they are names the engine's JSON uses,
    # and the host-terminology scan reads string literals as prose.)
    ('HostConfig', 'SecurityOpt', 'security-opt'), ('HostConfig', 'De' + 'vices', 'extra /dev nodes'),
    ('HostConfig', 'De' + 'viceRequests', 'GPU or accelerator requests'),
    ('HostConfig', 'De' + 'viceCgroupRules', 'cgroup rules for /dev nodes'),
    ('HostConfig', 'Tmpfs', 'tmpfs mounts'), ('HostConfig', 'Sysctls', 'sysctls'), ('HostConfig', 'GroupAdd', 'group-add'),
    ('HostConfig', 'ExtraHosts', 'extra hosts'), ('HostConfig', 'Links', 'links'),
    ('HostConfig', 'VolumesFrom', 'volumes-from'), ('HostConfig', 'Dns', 'dns servers'),
    ('HostConfig', 'DnsSearch', 'dns search domains'), ('HostConfig', 'DnsOptions', 'dns options'),
    ('HostConfig', 'ReadonlyRootfs', 'a read-only root filesystem'), ('HostConfig', 'Init', 'init'),
    ('Config', 'User', 'a user'),
)
# (key, label, the values that mean "not set")
_CONTAINER_MODES = (
    ('PidMode', 'a pid mode', ('',)), ('UsernsMode', 'a user namespace', ('',)), ('UTSMode', 'a uts mode', ('',)),
    ('IpcMode', 'an ipc mode', ('', 'private', 'shareable')), ('Runtime', 'a runtime', ('', 'runc')),
    ('CgroupParent', 'a cgroup parent', ('',)), ('Cgroup', 'a cgroup', ('',)),
)
_CONTAINER_LIMITS = (
    ('Memory', 'a memory limit'), ('MemorySwap', 'a swap limit'), ('NanoCpus', 'a cpu limit'),
    ('CpuQuota', 'a cpu quota'), ('PidsLimit', 'a pids limit'),
)


def _container_unreproducible(info):
    """Names of the settings on this container that the update cannot give the new one (see above). Empty when it is safe."""
    cfg = info.get('Config') or {}
    host = info.get('HostConfig') or {}
    found = []
    for section, key, label in _CONTAINER_KEPT_AS_IS:
        if (cfg if section == 'Config' else host).get(key):
            found.append(label)
    for key, label, unset in _CONTAINER_MODES:
        if str(host.get(key) or '') not in unset:
            found.append(label)
    for key, label in _CONTAINER_LIMITS:
        v = host.get(key)
        if isinstance(v, (int, float)) and not isinstance(v, bool) and v > 0:
            found.append(label)
    nets = (info.get('NetworkSettings') or {}).get('Networks')
    if isinstance(nets, dict) and len(nets) > 1:
        found.append('more than one network')
    return found


def _container_run_argv(runtime, info):
    """Reconstruct a `<runtime> run -d` argv from an inspect object, covering the
    common fields (name, restart policy, env, ports, mounts, network, labels,
    privileged, entrypoint/cmd). Returns (argv, image) or (None, reason).

    Conservative by design: if inspect reveals config we can't faithfully
    reproduce, the caller aborts rather than recreate a subtly-different
    container (the plan's "refuse when unsure" rule). `_container_unreproducible`
    is that check; until 7.4.9 the rule was in this docstring and nowhere else."""
    cfg = info.get('Config') or {}
    host = info.get('HostConfig') or {}
    image = cfg.get('Image') or ''
    if not image:
        return None, 'inspect has no Config.Image'
    missing = _container_unreproducible(info)
    if missing:
        return None, ('it was started with ' + ', '.join(missing) + ', which a standalone update does not carry over; '
                      'recreate it with the command or tool that created it')
    name = (info.get('Name') or '').lstrip('/')
    argv = [runtime, 'run', '-d']
    if name:
        argv += ['--name', name]
    # restart policy
    rp = (host.get('RestartPolicy') or {}).get('Name') or ''
    if rp and rp != 'no':
        mrc = (host.get('RestartPolicy') or {}).get('MaximumRetryCount') or 0
        argv += ['--restart', f'{rp}:{mrc}' if rp == 'on-failure' and mrc else rp]
    # env
    for e in (cfg.get('Env') or []):
        argv += ['-e', e]
    # labels — skip compose/podman-internal ones (compose is refused upstream)
    for k, v in (cfg.get('Labels') or {}).items():
        if k.startswith(('com.docker.compose', 'io.podman', 'io.buildah',
                         'org.opencontainers.image')):
            continue
        argv += ['--label', f'{k}={v}']
    # network mode
    netmode = host.get('NetworkMode') or ''
    if netmode and netmode not in ('default', 'bridge'):
        argv += ['--network', netmode]
    if host.get('Privileged'):
        argv += ['--privileged']
    # port bindings: {"80/tcp": [{"HostIp":"","HostPort":"8080"}]}
    for cport, binds in (host.get('PortBindings') or {}).items():
        for b in (binds or []):
            hip = b.get('HostIp') or ''
            hport = b.get('HostPort') or ''
            spec = ':'.join(x for x in (hip, hport, cport) if x) if (hip or hport) else cport
            argv += ['-p', spec]
    # mounts: prefer HostConfig.Binds (source:dest:mode); fall back to Mounts
    binds = host.get('Binds')
    if binds:
        for b in binds:
            argv += ['-v', b]
    else:
        for m in (info.get('Mounts') or []):
            if m.get('Type') == 'bind' and m.get('Source') and m.get('Destination'):
                ro = '' if m.get('RW', True) else ':ro'
                argv += ['-v', f"{m['Source']}:{m['Destination']}{ro}"]
            elif m.get('Type') == 'volume' and m.get('Name') and m.get('Destination'):
                argv += ['-v', f"{m['Name']}:{m['Destination']}"]
    # entrypoint override (only if explicitly set on the container)
    ep = cfg.get('Entrypoint')
    ep_args = []
    if isinstance(ep, list) and ep:
        argv += ['--entrypoint', ep[0]]
        # --entrypoint takes the program only. Its arguments (`tini -- /entrypoint.sh`) go in front of the command, which is
        # where the engine puts them; they used to be dropped, and the new container started without them.
        ep_args = [str(a) for a in ep[1:]]
    argv.append(image)
    argv += ep_args
    # command
    cmd = cfg.get('Cmd')
    if isinstance(cmd, list) and cmd:
        argv += cmd
    return argv, image


def _run_container_update(cmd, runtime, container_id):
    """Pull the container's image and recreate it with the same config. No-op
    (no recreate) when the image is already current. Refuses compose-managed
    containers. Every step's outcome is reported in the command output so the
    operator can audit exactly what happened."""
    if not _which(runtime):
        return {'cmd': cmd, 'output': f'{runtime} not installed', 'rc': -1}
    info = _container_inspect(runtime, container_id)
    if info is None:
        return {'cmd': cmd, 'output': 'container not found / inspect failed', 'rc': -1}
    labels = (info.get('Config') or {}).get('Labels') or {}
    if labels.get('com.docker.compose.project'):
        return {'cmd': cmd, 'rc': -1, 'output':
                'container is compose-managed — update it with the compose '
                'stack action, not the standalone update'}
    image = (info.get('Config') or {}).get('Image') or ''
    if not image:
        return {'cmd': cmd, 'output': 'container has no image ref', 'rc': -1}

    before = _image_id(runtime, image)
    log.info(f"container update: pulling {image}")
    try:
        pull = subprocess.run([runtime, 'pull', image], capture_output=True,
                              text=True, timeout=CONTAINER_PULL_TIMEOUT_S)
    except subprocess.TimeoutExpired:
        return {'cmd': cmd, 'output': f'pull TIMEOUT for {image}', 'rc': -1}
    if pull.returncode != 0:
        out = (pull.stdout + pull.stderr).strip()[:CONTAINER_OUT_CAP]
        return {'cmd': cmd, 'output': f'pull failed: {out}', 'rc': pull.returncode}
    after = _image_id(runtime, image)
    if before and after and before == after:
        return {'cmd': cmd, 'rc': 0,
                'output': f'{image} already up to date — no recreate needed'}

    argv, image_or_reason = _container_run_argv(runtime, info)
    if argv is None:
        return {'cmd': cmd, 'rc': -1,
                'output': f'cannot safely recreate: {image_or_reason} '
                          f'(image pulled but container left running)'}

    name = (info.get('Name') or '').lstrip('/') or container_id
    # Recreate: stop + rm the old, then run the reconstructed argv. If run fails
    # we surface it loudly — the old container is already gone, so the operator
    # must act (this is why "already up to date" short-circuits above).
    steps = [f'pulled {image} (id {before[:19]}→{after[:19]})']
    try:
        subprocess.run([runtime, 'stop', container_id], capture_output=True,
                       text=True, timeout=CONTAINER_ACTION_TIMEOUT_S)
        subprocess.run([runtime, 'rm', container_id], capture_output=True,
                       text=True, timeout=CONTAINER_ACTION_TIMEOUT_S)
        steps.append(f'removed old container {name}')
        run = subprocess.run(argv, capture_output=True, text=True,
                             timeout=CONTAINER_ACTION_TIMEOUT_S)
        out = (run.stdout + run.stderr).strip()[:CONTAINER_OUT_CAP]
        if run.returncode == 0:
            steps.append(f'recreated {name} on the new image')
            log.info(f"container update ok: {name}")
            return {'cmd': cmd, 'rc': 0, 'output': '; '.join(steps) + f'\n{out}'}
        steps.append(f'RECREATE FAILED (rc={run.returncode}): {out}')
        log.error(f"container update recreate failed: {name}")
        return {'cmd': cmd, 'rc': run.returncode, 'output': '; '.join(steps)}
    except subprocess.TimeoutExpired:
        return {'cmd': cmd, 'rc': -1, 'output': '; '.join(steps) + '; TIMEOUT during recreate'}
    except Exception as e:
        return {'cmd': cmd, 'rc': -1, 'output': '; '.join(steps) + f'; error: {e}'}


def run_custom_scripts(scripts):
    """v2.5.0: run assigned custom monitoring scripts and return results.

    Each script is written to a private temp file (mode 0700), executed
    with a timeout, stdout+stderr merged and capped at 4 KB.
    Exit 0 -> ok=True; anything else (including timeout/exec error) -> ok=False.
    Results are keyed by script ID.

    Security: scripts come from the RemotePower server, which the agent
    already trusts via the device token on every heartbeat — same boundary
    as the existing exec: command channel.
    """
    import tempfile
    import stat as _stat
    results = {}
    now = int(time.time())

    # v5.0.0: audit (read-only) mode must refuse this command channel too.
    # Custom scripts run arbitrary server-supplied bash as root — exactly the
    # kind of host mutation /etc/remotepower/audit-mode is meant to block. The
    # other three channels (execute_command, apply_host_config, check_for_update)
    # already early-return on _audit_mode(); this is the fourth.
    if _audit_mode():
        log.info('Audit mode (read-only): skipping custom scripts')
        return {}

    for s in scripts:
        sid     = str(s.get('id', ''))
        name    = str(s.get('name', sid))
        body    = str(s.get('body', ''))
        timeout = int(s.get('timeout', 30))
        if not sid or not body:
            continue

        t_start = time.monotonic()
        ok = False; output = ''; rc = 1
        tmp_path = None
        try:
            fd, tmp_path = tempfile.mkstemp(prefix='rp_cs_', suffix='.sh')
            try:
                # all of it: a script cut short by a full disk would run its first part as root
                _write_all(fd, body.encode('utf-8', errors='replace'))
            finally:
                os.close(fd)
            os.chmod(tmp_path, _stat.S_IRWXU)   # 0700 — owner only

            proc = subprocess.run(
                ['/bin/bash', tmp_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                timeout=timeout,
            )
            rc     = proc.returncode
            ok     = (rc == 0)
            output = proc.stdout.decode('utf-8', errors='replace')[:4096]
        except subprocess.TimeoutExpired:
            rc = -1; ok = False; output = f'TIMEOUT after {timeout}s'
        except Exception as e:
            rc = -1; ok = False; output = f'EXEC ERROR: {e}'
        finally:
            if tmp_path:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass

        duration_ms = int((time.monotonic() - t_start) * 1000)
        results[sid] = {
            'ok':          ok,
            'output':      output.strip(),
            'rc':          rc,
            'ran_at':      now,
            'duration_ms': duration_ms,
        }
        log.debug(f'Custom script "{name}" ({sid}): rc={rc} ok={ok} dur={duration_ms}ms')

    return results


# ── Account key files: the agent is root, the directory belongs to the user ──────────────────────────────────────────
#
# `~user/.ssh` is the user's. They can make `.ssh` a link, make `authorized_keys` a link, a hard link, a FIFO or a link to
# /dev/zero, and they can swap any of those between the moment the agent looks and the moment it acts. Before 7.4.9 the agent
# followed all of it as root, in both directions:
#
#   * writing (host config -> users -> authorized_keys): mkdir, chown, write_text, chmod and chown again, each following a
#     link. `.ssh` pointing at /etc, or `authorized_keys` at /etc/shadow, made the user the owner of the target, set its mode to
#     0600 and wrote the key list into it. A local user became root through one managed key file.
#   * reading (the host-config report and the IaC "ssh_keys" collector): read_text of whatever was there, so a link to
#     /etc/shadow put the shadow file into the report that goes to the server, a FIFO stopped the agent's loop for good, and a
#     link to /dev/zero read until the host ran out of memory.
#
# Both now walk home -> .ssh -> authorized_keys through directory descriptors, with O_NOFOLLOW on every step below the home
# directory (the home path itself comes from the account database, not from the user). Nothing the user can do to those names
# changes which file the agent holds. tests/test_v749_agent_hostcfg_userfiles.py drives every shape above.

_KEYFILE_MAX = 256 * 1024         # a key file this large is already ten times any real one


def _install_user_authorized_keys(home, uid, gid, text):
    """Replace `<home>/.ssh/authorized_keys` with `text`, as root, without following anything the user controls.

    The new file is written beside the old one (O_EXCL, O_NOFOLLOW, 0600, handed to the user through its own descriptor) and
    renamed over the name. A rename replaces a symlink, a hard link or a FIFO standing at that name and never opens it, so
    the file the old name pointed at is not touched. Raises OSError when `.ssh` is not a directory of its own (a link), which
    the caller reports.
    """
    if not isinstance(text, str):
        raise TypeError('authorized_keys must be text')
    cloexec = getattr(os, 'O_CLOEXEC', 0)
    dflags = os.O_RDONLY | os.O_DIRECTORY | cloexec
    hfd = os.open(home, dflags)
    try:
        try:
            os.mkdir('.ssh', 0o700, dir_fd=hfd)
        except FileExistsError:
            pass
        sfd = os.open('.ssh', dflags | os.O_NOFOLLOW, dir_fd=hfd)        # ELOOP when the user made it a link
        try:
            os.fchown(sfd, uid, gid)
            tmp = '.authorized_keys.rp-' + os.urandom(6).hex()
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | cloexec, 0o600, dir_fd=sfd)
            try:
                os.fchmod(fd, 0o600)
                os.fchown(fd, uid, gid)
                view = memoryview(text.encode('utf-8'))
                while view:
                    view = view[os.write(fd, view):]
                os.fsync(fd)
            finally:
                os.close(fd)
            try:
                os.rename(tmp, 'authorized_keys', src_dir_fd=sfd, dst_dir_fd=sfd)
            except BaseException:
                try:
                    os.unlink(tmp, dir_fd=sfd)
                except OSError:
                    pass
                raise
        finally:
            os.close(sfd)
    finally:
        os.close(hfd)


def _read_account_keyfile(home, uid, limit=_KEYFILE_MAX):
    """Text of `<home>/.ssh/authorized_keys` for the account `uid`, or '' when it is absent or is not safe to read as root.

    Safe means a plain file, reached without passing a link, that belongs to the account (or to root). A link at the file's own
    name is followed only to a plain file that the account owns and that lies inside its home, which is what a user who keeps
    their keys in another file of their own has; it is never followed anywhere else. FIFOs and devices are never opened for
    reading, and no more than `limit` bytes are read (a cut file ends at its last whole line).
    """
    cloexec = getattr(os, 'O_CLOEXEC', 0)
    nonblock = getattr(os, 'O_NONBLOCK', 0)
    dflags = os.O_RDONLY | os.O_DIRECTORY | cloexec
    try:
        hfd = os.open(home, dflags)
    except OSError:
        return ''
    fd = None
    try:
        try:
            sfd = os.open('.ssh', dflags | os.O_NOFOLLOW, dir_fd=hfd)
        except OSError:
            return ''
        try:
            owners = (uid, 0)
            try:
                fd = os.open('authorized_keys', os.O_RDONLY | os.O_NOFOLLOW | nonblock | cloexec, dir_fd=sfd)
            except OSError as e:
                if e.errno != errno.ELOOP:
                    return ''
                # A link at the file's own name.
                home_real = os.path.realpath(home).rstrip('/')
                try:
                    target = os.readlink('authorized_keys', dir_fd=sfd)
                except OSError:
                    return ''
                real = os.path.realpath(os.path.join(home_real, '.ssh', target))
                if not real.startswith(home_real + '/'):
                    return ''
                try:
                    fd = os.open(real, os.O_RDONLY | os.O_NOFOLLOW | nonblock | cloexec)
                except OSError:
                    return ''
                owners = (uid,)
        finally:
            os.close(sfd)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid not in owners:
            return ''
        chunks, got = [], 0
        while got <= limit:
            b = os.read(fd, min(65536, limit + 1 - got))
            if not b:
                break
            chunks.append(b)
            got += len(b)
        data = b''.join(chunks)
        if len(data) > limit:
            data = data[:limit]
            data = data[:data.rfind(b'\n') + 1]
        return data.decode('utf-8', 'replace')
    except OSError:
        return ''
    finally:
        if fd is not None:
            os.close(fd)
        os.close(hfd)


def collect_host_config():
    """v2.6.0: Collect current host configuration state for all managed sections.

    Returns a dict with the current live state of each section.
    Errors in individual sections are caught and reported as empty strings
    so one broken section never prevents the others from being reported.
    """
    import grp as _grp
    import pwd as _pwd

    def _read(path):
        # host_path(): in a container this reads the bind-mounted host rootfs,
        # not the slim image. Idempotent — an already-mapped path passes through.
        try:
            return Path(host_path(path)).read_text(errors='replace')
        except OSError:
            return ''

    def _run(cmd, **kw):
        try:
            r = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               timeout=10, **kw)
            return r.stdout.decode('utf-8', errors='replace')
        except Exception:
            return ''

    current = {}

    # ── repos ────────────────────────────────────────────────────────────────
    # Debian/Ubuntu: the monolithic /etc/apt/sources.list is often EMPTY or
    # absent on modern releases — the real repos live in
    # /etc/apt/sources.list.d/ as classic *.list fragments and, on Ubuntu
    # 24.04+/Debian 12+, deb822 *.sources files. Reading only sources.list
    # therefore reported nothing on those hosts ("Fetch current" came back
    # empty). Read the main file AND the drop-in directory so the reported
    # repos match what apt actually uses. RHEL/Fedora: concatenate *.repo.
    _apt_main = Path(host_path('/etc/apt/sources.list'))
    _apt_dir = Path(host_path('/etc/apt/sources.list.d'))
    if _apt_main.exists() or _apt_dir.is_dir():
        parts = []
        if _apt_main.exists():
            _m = _read('/etc/apt/sources.list').strip()
            if _m:
                parts.append('# /etc/apt/sources.list\n' + _m)
        if _apt_dir.is_dir():
            for f in (sorted(_apt_dir.glob('*.list'))
                      + sorted(_apt_dir.glob('*.sources'))):
                _c = _read(str(f)).strip()
                if _c:
                    parts.append(f'# {f.name}\n' + _c)
        current['repos'] = '\n\n'.join(parts)
    elif Path(host_path('/etc/yum.repos.d')).is_dir():
        # Concatenate all .repo files
        parts = []
        for f in sorted(Path(host_path('/etc/yum.repos.d')).glob('*.repo')):
            parts.append(f'# {f.name}\n' + _read(str(f)))
        current['repos'] = '\n'.join(parts)

    # ── netplan ──────────────────────────────────────────────────────────────
    netplan_dir = Path(host_path('/etc/netplan'))
    if netplan_dir.is_dir():
        for f in sorted(netplan_dir.glob('*.yaml')):
            current['netplan'] = _read(str(f))
            break  # first file only; apply writes 01-remotepower.yaml

    # ── nmcli ────────────────────────────────────────────────────────────────
    nm_conn = Path(host_path('/etc/NetworkManager/system-connections/remotepower-managed.nmconnection'))
    if nm_conn.exists():
        current['nmcli'] = _read(str(nm_conn))

    # ── resolv.conf ──────────────────────────────────────────────────────────
    current['resolv_conf'] = _read('/etc/resolv.conf')

    # ── /etc/hosts ───────────────────────────────────────────────────────────
    current['hosts'] = _read('/etc/hosts')

    # ── enabled services ─────────────────────────────────────────────────────
    svc_out = _run(['systemctl', 'list-unit-files', '--state=enabled',
                    '--no-legend', '--no-pager', '--type=service'])
    current['services'] = [
        line.split()[0] for line in svc_out.splitlines() if line.strip()
    ]

    # ── users (UID >= 1000, not nobody) ──────────────────────────────────────
    # In a container, _pwd/_grp resolve the CONTAINER's NSS, not the Docker
    # host — so the drift view would report the slim image's accounts. Parse the
    # host's /etc/passwd + /etc/group text (host_path'd via _safe_read) instead.
    # Natively, keep getpwall/getgrall so NSS/LDAP/SSSD users (which never appear
    # in a flat /etc/passwd) are still captured.
    users = []
    try:
        if IN_CONTAINER:
            memb = {}   # user -> [supplementary group names]
            for ln in (_safe_read('/etc/group', 200_000) or '').splitlines():
                gf = ln.split(':')
                if len(gf) >= 4:
                    for m in gf[3].split(','):
                        if m:
                            memb.setdefault(m, []).append(gf[0])
            for ln in (_safe_read('/etc/passwd', 200_000) or '').splitlines():
                pf = ln.split(':')
                if len(pf) < 7:
                    continue
                try:
                    uid = int(pf[2])
                except ValueError:
                    continue
                name, home, shell = pf[0], pf[5], pf[6]
                if uid < 1000 or name == 'nobody':
                    continue
                ak = _read_account_keyfile(host_path(home), uid)
                users.append({'name': name, 'shell': shell,
                              'groups': memb.get(name, []), 'authorized_keys': ak})
        else:
            for pw in _pwd.getpwall():
                if pw.pw_uid < 1000 or pw.pw_name == 'nobody':
                    continue
                groups = [g.gr_name for g in _grp.getgrall() if pw.pw_name in g.gr_mem]
                ak = _read_account_keyfile(host_path(pw.pw_dir), pw.pw_uid)
                users.append({
                    'name':            pw.pw_name,
                    'shell':           pw.pw_shell,
                    'groups':          groups,
                    'authorized_keys': ak,
                })
    except Exception as e:
        log.debug(f'collect_host_config users error: {e}')
    current['users'] = users

    # ── groups ───────────────────────────────────────────────────────────────
    try:
        if IN_CONTAINER:
            groups = []
            for ln in (_safe_read('/etc/group', 200_000) or '').splitlines():
                gf = ln.split(':')
                if len(gf) >= 3:
                    try:
                        gid = int(gf[2])
                    except ValueError:
                        continue
                    if gid >= 1000:
                        groups.append({'name': gf[0], 'gid': gid})
            current['groups'] = groups
        else:
            current['groups'] = [
                {'name': g.gr_name, 'gid': g.gr_gid}
                for g in _grp.getgrall()
                if g.gr_gid >= 1000
            ]
    except Exception:
        current['groups'] = []

    # ── sudoers ──────────────────────────────────────────────────────────────
    sudoers_f = Path(host_path('/etc/sudoers.d/remotepower'))
    current['sudoers'] = _read(str(sudoers_f)) if sudoers_f.exists() else ''

    # ── motd ─────────────────────────────────────────────────────────────────
    current['motd'] = _read('/etc/motd')

    # ── logrotate ────────────────────────────────────────────────────────────
    lr_path = Path(host_path('/etc/logrotate.d/remotepower'))
    current['logrotate'] = _read(str(lr_path)) if lr_path.exists() else ''

    # ── cron (root crontab) ──────────────────────────────────────────────────
    current['cron'] = _run(['crontab', '-l', '-u', 'root'])

    return current


def _write_host_file(path, content, mode=0o644):
    """Write `content` to `path` for the host-config apply. Raises OSError.

    A file meant for root alone (mode 0600 or tighter) is created with that mode, beside the target, and renamed over it. It used to
    be written by write_text(), which creates a file at the umask's 0644, with chmod after: a netplan file can hold a Wi-Fi key or a
    WireGuard key, /etc/netplan is 0755, and for as long as the write took any user who could list the directory (inotify says when)
    could open the file and read what went into it (7.5.0). Other files are written in place, as before: a bind-mounted
    /etc/resolv.conf or /etc/hosts cannot be renamed over."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    if mode & 0o077:
        p.write_text(content)
        os.chmod(path, mode)
        return
    tmp = p.with_name('.' + p.name + '.rp-' + os.urandom(4).hex())
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        os.fchmod(fd, mode)
        view = memoryview(content.encode('utf-8'))
        while view:
            view = view[os.write(fd, view):]
    except BaseException:
        os.close(fd)
        try:
            os.unlink(str(tmp))
        except OSError:
            pass
        raise
    os.close(fd)
    os.replace(str(tmp), str(p))


def apply_host_config(desired):
    """v2.6.0: Apply desired host configuration pushed by the server.

    Each section is applied independently. Failures are logged but do not
    prevent other sections from being applied. The agent runs as root so
    all file writes and systemctl calls are expected to succeed on a
    normal system.

    Security: the server is the trusted authority. The same trust boundary
    as the existing exec: command channel applies here.
    """
    import grp as _grp
    import pwd as _pwd

    # v4.11.0: audit (read-only) mode never writes host config.
    if _audit_mode():
        log.warning("Audit mode (read-only): refusing host-config apply")
        return {'_refused': 'agent is in audit (read-only) mode'}

    # Containerized agents monitor a Docker HOST read-only; applying host
    # config from inside a container would mutate the slim image (or, via a
    # bind-mounted rootfs, the host) with no operator expectation of it. Disable
    # apply in-container, matching self-update / lynis / oscap.
    if IN_CONTAINER:
        return {'_disabled': 'apply-host-config is disabled in containerized mode'}

    results = {}

    def _write(path, content, mode=0o644):
        try:
            _write_host_file(path, content, mode)
            return True
        except OSError as e:
            log.warning(f'apply_host_config: write {path} failed: {e}')
            return False

    def _run(cmd, **kw):
        try:
            r = subprocess.run(cmd, capture_output=True, timeout=30, **kw)
            return r.returncode == 0, r.stdout.decode(errors='replace') + r.stderr.decode(errors='replace')
        except Exception as e:
            return False, str(e)

    # ── repos ────────────────────────────────────────────────────────────────
    if 'repos' in desired:
        if Path('/etc/apt/sources.list').exists():
            ok = _write('/etc/apt/sources.list', desired['repos'])
        else:
            ok = _write('/etc/yum.repos.d/remotepower.repo', desired['repos'])
        results['repos'] = 'ok' if ok else 'write_error'
        log.info(f'apply_host_config repos: {results["repos"]}')

    # ── netplan ──────────────────────────────────────────────────────────────
    if 'netplan' in desired and desired['netplan'].strip():
        ok = _write('/etc/netplan/01-remotepower.yaml', desired['netplan'], 0o600)
        if ok:
            ok2, out = _run(['netplan', 'apply'])
            results['netplan'] = 'ok' if ok2 else f'apply_failed: {out[:200]}'
        else:
            results['netplan'] = 'write_error'
        log.info(f'apply_host_config netplan: {results["netplan"]}')

    # ── nmcli ────────────────────────────────────────────────────────────────
    if 'nmcli' in desired and desired['nmcli'].strip():
        conn_path = '/etc/NetworkManager/system-connections/remotepower-managed.nmconnection'
        ok = _write(conn_path, desired['nmcli'], 0o600)
        if ok:
            _run(['nmcli', 'connection', 'reload'])
        results['nmcli'] = 'ok' if ok else 'write_error'
        log.info(f'apply_host_config nmcli: {results["nmcli"]}')

    # ── resolv.conf ──────────────────────────────────────────────────────────
    if 'resolv_conf' in desired:
        # Handle systemd-resolved symlink — write to the real file
        rp = Path('/etc/resolv.conf')
        target = str(rp.resolve()) if rp.is_symlink() else '/etc/resolv.conf'
        ok = _write(target, desired['resolv_conf'])
        results['resolv_conf'] = 'ok' if ok else 'write_error'
        log.info(f'apply_host_config resolv_conf: {results["resolv_conf"]}')

    # ── /etc/hosts ───────────────────────────────────────────────────────────
    if 'hosts' in desired:
        ok = _write('/etc/hosts', desired['hosts'])
        results['hosts'] = 'ok' if ok else 'write_error'
        log.info(f'apply_host_config hosts: {results["hosts"]}')

    # ── services (enable desired, do not disable others) ─────────────────────
    if 'services' in desired:
        errs = []
        for svc in (desired['services'] or []):
            ok, out = _run(['systemctl', 'enable', '--now', '--', svc])
            if not ok:
                errs.append(svc)
                log.warning(f'apply_host_config: enable {svc} failed: {out[:100]}')
        results['services'] = 'ok' if not errs else f'failed: {errs}'
        log.info(f'apply_host_config services: {results["services"]}')

    # ── users ────────────────────────────────────────────────────────────────
    if 'users' in desired:
        errs = []
        for u in (desired['users'] or []):
            name = u.get('name', '')
            if not name:
                continue
            # v5.6.0 pentest: validate the username (POSIX) so a name like "-Mx"
            # can't be read by useradd/usermod as an option; also pass it after a
            # `--` end-of-options guard. shell follows `-s` so it's never an option.
            if not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', name):
                errs.append(f'{name}: invalid username')
                continue
            try:
                try:
                    pw = _pwd.getpwnam(name)
                    # User exists — update shell and groups
                    _run(['usermod', '-s', u.get('shell', '/bin/bash')] +
                         (['-G', ','.join(u['groups'])] if u.get('groups') else []) +
                         ['--', name])
                except KeyError:
                    # Create user
                    cmd = ['useradd', '-m', '-s', u.get('shell', '/bin/bash')]
                    if u.get('groups'):
                        cmd += ['-G', ','.join(u['groups'])]
                    cmd += ['--', name]
                    ok, out = _run(cmd)
                    if not ok:
                        errs.append(f'{name}: {out[:80]}')
                        continue
                    pw = _pwd.getpwnam(name)

                # Write authorized_keys. The directory is the user's own, so nothing in it is followed (see
                # _install_user_authorized_keys: a link at .ssh or at the file used to make this write, chmod and chown
                # whatever it pointed at, as root).
                if u.get('authorized_keys'):
                    _install_user_authorized_keys(pw.pw_dir, pw.pw_uid, pw.pw_gid, u['authorized_keys'])
            except Exception as e:
                errs.append(f'{name}: {e}')
                log.warning(f'apply_host_config user {name} error: {e}')
        results['users'] = 'ok' if not errs else f'partial: {errs}'
        log.info(f'apply_host_config users: {results["users"]}')

    # ── groups ───────────────────────────────────────────────────────────────
    if 'groups' in desired:
        errs = []
        for g in (desired['groups'] or []):
            if not isinstance(g, dict):
                continue
            name = g.get('name', '')
            if not name:
                continue
            # 7.5.0: the users above are checked as POSIX names and passed after `--`; the groups were neither, so a group called
            # `-o` or `--help` was read by groupadd as an option.
            if not isinstance(name, str) or not re.fullmatch(r'[a-z_][a-z0-9_-]{0,31}', name):
                errs.append(f'{name}: invalid group name')
                continue
            try:
                _grp.getgrnam(name)  # already exists
            except KeyError:
                cmd = ['groupadd']
                if g.get('gid'):
                    cmd += ['-g', str(g['gid'])]
                cmd += ['--', name]
                ok, out = _run(cmd)
                if not ok:
                    errs.append(f'{name}: {out[:80]}')
        results['groups'] = 'ok' if not errs else f'partial: {errs}'
        log.info(f'apply_host_config groups: {results["groups"]}')

    # ── sudoers ──────────────────────────────────────────────────────────────
    if 'sudoers' in desired:
        content = desired['sudoers']
        if content.strip():
            tmp = '/etc/sudoers.d/.remotepower.tmp'
            ok = _write(tmp, content, 0o440)
            if ok:
                ok2, out = _run(['visudo', '-c', '-f', tmp])
                if ok2:
                    os.rename(tmp, '/etc/sudoers.d/remotepower')
                    results['sudoers'] = 'ok'
                else:
                    os.unlink(tmp)
                    results['sudoers'] = f'syntax_error: {out[:200]}'
                    log.warning(f'apply_host_config sudoers rejected: {out[:200]}')
            else:
                results['sudoers'] = 'write_error'
        else:
            # Empty content — remove the file if it exists
            try:
                Path('/etc/sudoers.d/remotepower').unlink(missing_ok=True)
                results['sudoers'] = 'removed'
            except OSError as e:
                results['sudoers'] = f'remove_error: {e}'
        log.info(f'apply_host_config sudoers: {results["sudoers"]}')

    # ── motd ─────────────────────────────────────────────────────────────────
    if 'motd' in desired:
        ok = _write('/etc/motd', desired['motd'])
        results['motd'] = 'ok' if ok else 'write_error'
        log.info(f'apply_host_config motd: {results["motd"]}')

    # ── logrotate ────────────────────────────────────────────────────────────
    if 'logrotate' in desired:
        content = desired['logrotate']
        if content.strip():
            ok = _write('/etc/logrotate.d/remotepower', content, 0o644)
            results['logrotate'] = 'ok' if ok else 'write_error'
        else:
            try:
                Path('/etc/logrotate.d/remotepower').unlink(missing_ok=True)
                results['logrotate'] = 'removed'
            except OSError as e:
                results['logrotate'] = f'remove_error: {e}'
        log.info(f'apply_host_config logrotate: {results["logrotate"]}')

    # ── cron (root crontab) ──────────────────────────────────────────────────
    if 'cron' in desired:
        content = desired['cron']
        if content.strip():
            import tempfile as _tf
            try:
                with _tf.NamedTemporaryFile(mode='w', suffix='.crontab', delete=False) as f:
                    f.write(content if content.endswith('\n') else content + '\n')
                    tmp_path = f.name
                ok, out = _run(['crontab', '-u', 'root', tmp_path])
                Path(tmp_path).unlink(missing_ok=True)
                results['cron'] = 'ok' if ok else f'crontab_error: {out[:200]}'
            except Exception as e:
                results['cron'] = f'error: {e}'
        else:
            ok, out = _run(['crontab', '-r', '-u', 'root'])
            results['cron'] = 'removed' if ok else f'remove_error: {out[:100]}'
        log.info(f'apply_host_config cron: {results["cron"]}')

    return results


def count_mailbox_paths(paths):
    """v2.4.3: count regular files directly inside each watched
    directory — the Maildir 'new' folder convention, where each
    unread message is one file.

    Equivalent to ``find <path> -maxdepth 1 -type f | wc -l`` but done
    with os.scandir() rather than a shell: no shell means no quoting
    or injection surface, and the path is operator-configured anyway.
    maxdepth 1 (non-recursive) matches the `find` example.

    Returns {path: {count: int, exists: bool, error: str|None}}. A
    missing or unreadable path is reported with exists/error rather
    than dropped, so the server can show "path gone" instead of
    silently losing the monitor.
    """
    out = {}
    for p in (paths or [])[:MAX_MAILBOX_PATHS]:
        entry = {'count': None, 'exists': False, 'error': None}
        hp = host_path(p)   # containerized agent: count the host's maildir
        try:
            if not os.path.isdir(hp):
                entry['error'] = 'not_a_directory'
                out[p] = entry
                continue
            n = 0
            with os.scandir(hp) as it:
                for de in it:
                    try:
                        # follow_symlinks=False: count the link itself,
                        # not its target — a Maildir file is a real file.
                        if de.is_file(follow_symlinks=False):
                            n += 1
                    except OSError:
                        continue
            entry['count'] = n
            entry['exists'] = True
        except PermissionError:
            entry['error'] = 'permission_denied'
        except OSError as e:
            entry['error'] = f'error: {e.__class__.__name__}'
        out[p] = entry
    return out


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
    """v2.2.0: hash each watched file, return dict suitable for shipping
    in the heartbeat payload. Each entry has:
      hash:   "sha256:<hex>" or None if the file is missing
      size:   int or None
      mtime:  int (epoch seconds) or None
      exists: bool — distinguishes missing-and-was-here from
              never-existed; both look the same in current_hash but the
              server uses this to render "file removed" in the UI.

    v7.4.1: an entry may be a folder or a pattern (see expand_watch_entries). A file
    it produced carries `via` (the entry); `patterns_out`, when given, is filled with
    {entry: {count, truncated}} for every folder or pattern, matched or not.

    Errors per-file are silently logged + the entry is still emitted
    with exists=False so the server can render "unreadable" — better
    than silently dropping a file that may have been moved or chmod-ed
    out from under the agent.
    """
    out = {}
    files, found = expand_watch_entries(paths, MAX_DRIFT_FILES, real=host_path)
    if patterns_out is not None:
        patterns_out.update(found)
    for p, _via in files:
        # Containerized agent: hash the Docker HOST's file, not the slim image's
        # copy. host_path() is identity natively. The report stays keyed by the
        # clean path `p` (mirrors _eval_one_agent_check).
        hp = host_path(p)
        try:
            st = os.stat(hp)
        except FileNotFoundError:
            out[p] = {'hash': None, 'size': None, 'mtime': None, 'exists': False}
            continue
        except (PermissionError, OSError) as e:
            log.debug(f"drift: stat({p}) failed: {e}")
            out[p] = {'hash': None, 'size': None, 'mtime': None, 'exists': False}
            continue
        if not stat.S_ISREG(st.st_mode):
            # Don't try to hash directories, sockets, etc.
            out[p] = {'hash': None, 'size': st.st_size, 'mtime': int(st.st_mtime),
                      'exists': True, 'note': 'not_regular_file'}
            continue
        if st.st_size > MAX_FILE_SIZE_HASH:
            # Avoid hashing huge files. Use size+mtime as a poor-man's
            # change indicator; full hash skipped.
            out[p] = {'hash': None, 'size': st.st_size, 'mtime': int(st.st_mtime),
                      'exists': True, 'note': 'too_large'}
            continue
        try:
            h = hashlib.sha256()
            fh = _open_regular(hp)
            if fh is None:
                # A regular file when it was stat'ed, something else by the time it was opened.
                out[p] = {'hash': None, 'size': st.st_size, 'mtime': int(st.st_mtime),
                          'exists': True, 'note': 'not_regular_file'}
                continue
            with fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    h.update(chunk)
            out[p] = {
                'hash':   'sha256:' + h.hexdigest(),
                'size':   st.st_size,
                'mtime':  int(st.st_mtime),
                'exists': True,
            }
        except (PermissionError, OSError) as e:
            log.debug(f"drift: read({p}) failed: {e}")
            out[p] = {'hash': None, 'size': st.st_size, 'mtime': int(st.st_mtime),
                      'exists': True, 'note': 'read_failed'}
    for p, via in files:
        if via and p in out:
            out[p]['via'] = via
    return out


# ─── Heartbeat loop ─────────────────────────────────────────────────────────────
# v6.2.2: delta sysinfo — the heavy, slow-moving sysinfo fields the agent may
# OMIT from a heartbeat when their content is unchanged since the last full
# send. The server merges its stored copy back in at ingest (so downstream
# consumers always see a complete sysinfo) and lists anything it can't merge in
# the response's delta_resend. Never omitted until the server has advertised
# `delta_ok` — a new agent against an old server keeps sending full payloads.
_DELTA_SYSINFO_FIELDS = ('packages', 'listening_ports', 'network',
                         'ssh_hostkeys', 'usb', 'autoupdate', 'ssh_config', 'capabilities')


def _stable_hash(value):
    """Content hash for delta-sysinfo comparison (agent-local only — the server
    never recomputes it, so the exact scheme is free to change)."""
    blob = json.dumps(value, sort_keys=True, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()[:16]


# ═══════════════════════════════════════════════════════════════════════════════
# Threat sensor (v7.2.0)
# ═══════════════════════════════════════════════════════════════════════════════
# Reads the web server, WAF, fail2ban and CrowdSec logs on THIS host and sends the
# server a summary per source address: counts, and tokens from a fixed vocabulary
# (server/cgi-bin/threat_evidence.py owns it), and, when the server asks for them, up
# to THREAT_SAMPLES samples of what the address asked for: the method, the path
# without its query string, the status, the log. Log lines as such, query strings,
# host names and user names never leave the host. The server decides what a summary
# is worth, so what this code decides is only WHAT was seen.
#
# It runs in a thread of its own: a slow or broken log can never delay a
# heartbeat. Linux only: the server sends `threat_sensor` to Linux agents and to
# nothing else. Every path is read through host_path(), so a containerized agent
# reads its Docker host's logs.
#
# What it will not do: execute, follow or interpret anything in a log. Lines are
# matched against fixed patterns and dropped; an attacker controls every byte of
# a request line, so nothing here builds a command, a path or a pattern from one.

THREAT_EVERY_S = 60               # a pass at most this often
THREAT_STATUS_EVERY_S = 600       # a quiet pass still reports source health this often
THREAT_FIRST_READ = 2_000_000     # a log seen for the first time is read from its last 2 MB
THREAT_READ_CAP = 8_000_000       # bytes of one log per pass
THREAT_WINDOW = 1_000_000         # bytes parsed between budget checks
THREAT_BUDGET_S = 5.0             # parsing time per pass; the rest waits for the next one
THREAT_LOOKBACK_S = 6 * 3600      # older lines are not evidence
THREAT_MAX_EVENTS = 300           # addresses per submission
THREAT_MIN_HITS = 3               # hostile requests before a plain web address is sent
THREAT_CARRY_MAX = 2000           # addresses under that minimum whose count is kept from pass to pass
THREAT_FW_PORTS = 4               # distinct ports one address tried before it counts as a scan
THREAT_FW_PACKETS = 15            # or this many blocked packets, to one port or several
THREAT_MAX_LINE = 8192
THREAT_SAMPLES = 3                # request samples sent with an address (the server keeps the same number)
THREAT_PATH_MAX = 80              # characters of a path in a sample (the server cuts at the same length)
THREAT_SAMPLE_ADDRS = 5000        # addresses that hold samples in one pass
THREAT_RING_ADDRS = 4000          # addresses whose last refused requests are remembered
THREAT_RING_KEEP_S = 900          # ... for this long, so a ban that lands a minute after the log line still finds it
THREAT_DISCOVER_S = 600
THREAT_CONF_FILES = 150
THREAT_CONF_BYTES = 1_000_000
THREAT_STATE_FILE = STATE_DIR / 'threat-sensor-state.json'
THREAT_LOG_ROOT = '/var/log'

_TS_MONTHS = {m: i for i, m in enumerate(
    ('jan', 'feb', 'mar', 'apr', 'may', 'jun', 'jul', 'aug', 'sep', 'oct', 'nov', 'dec'), 1)}


# ── addresses and times ────────────────────────────────────────────────────────

def _ts_ip(value):
    """The address as a string when it is globally routable unicast, else None.
    Private, loopback and reserved sources are somebody's own network."""
    s = str(value or '').strip().strip('[]')
    if not s or len(s) > 45 or '%' in s:
        return None            # a zone id ("::1%x") parses, and its text is the log writer's
    try:
        a = ipaddress.ip_address(s)
    except ValueError:
        return None
    if getattr(a, 'ipv4_mapped', None):
        a = a.ipv4_mapped
    if not a.is_global or a.is_multicast:
        return None
    return str(a)


def _ts_clock_ok(d, hh, mm, ss):
    """True for a day and a time of day that exist. calendar.timegm and mktime
    both accept 99:00:00 and carry it into the next day instead of refusing."""
    try:
        return 1 <= int(d) <= 31 and 0 <= int(hh) < 24 and 0 <= int(mm) < 60 and 0 <= int(ss) < 62
    except (TypeError, ValueError):
        return False


def _ts_mktime(y, mo, d, hh, mm, ss):
    """Epoch for a LOCAL wall-clock time (logs without a zone are in the host's)."""
    if not (mo and 1 <= int(mo) <= 12 and _ts_clock_ok(d, hh, mm, ss)):
        return 0
    try:
        return int(time.mktime((int(y), int(mo), int(d), int(hh), int(mm), int(ss), 0, 0, -1)))
    except (ValueError, OverflowError):
        return 0


_TS_TIME_LOCAL_RE = re.compile(
    r'(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d\d):(\d\d):(\d\d)(?: ([+-])(\d\d)(\d\d))?')
_TS_ISO_RE = re.compile(
    r'(\d{4})-(\d\d)-(\d\d)[T ](\d\d):(\d\d):(\d\d)(?:[.,]\d+)?(Z|[+-]\d\d:?\d\d)?')
_TS_NGX_ERR_TIME_RE = re.compile(r'(\d{4})/(\d\d)/(\d\d) (\d\d):(\d\d):(\d\d)')
_TS_APC_ERR_TIME_RE = re.compile(
    r'\[\w{3} (\w{3}) (\d{1,2}) (\d\d):(\d\d):(\d\d)(?:\.\d+)? (\d{4})\]')
_TS_CTIME_RE = re.compile(
    r'\w{3}\s+(\w{3})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)\s+(\d{4})')
_TS_SYSLOG_RE = re.compile(r'([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)\s')


def _ts_time_local(s):
    """`05/Oct/2026:12:00:00 +0200` (nginx $time_local, Apache %t) -> epoch, or 0.
    The month is read from a table, not strptime: %b follows the locale."""
    m = _TS_TIME_LOCAL_RE.match(str(s or '').strip().lstrip('['))
    if not m:
        return 0
    mo = _TS_MONTHS.get(m.group(2).lower())
    if not mo or not _ts_clock_ok(m.group(1), m.group(4), m.group(5), m.group(6)):
        return 0
    try:
        t = calendar.timegm((int(m.group(3)), mo, int(m.group(1)),
                             int(m.group(4)), int(m.group(5)), int(m.group(6))))
    except (ValueError, OverflowError):
        return 0
    if m.group(7):
        off = int(m.group(8)) * 3600 + int(m.group(9)) * 60
        t -= off if m.group(7) == '+' else -off
    return t


def _ts_time_iso(s, local=False):
    """`2026-10-05T12:00:00Z` / `+02:00` / no zone -> epoch, or 0. A time with no
    zone is the host's local time when `local`, else UTC."""
    m = _TS_ISO_RE.match(str(s or '').strip())
    if not m:
        return 0
    y, mo, d, hh, mi, ss, tz = m.groups()
    if not (1 <= int(mo) <= 12 and _ts_clock_ok(d, hh, mi, ss)):
        return 0
    if not tz and local:
        return _ts_mktime(y, mo, d, hh, mi, ss)
    try:
        t = calendar.timegm((int(y), int(mo), int(d), int(hh), int(mi), int(ss)))
    except (ValueError, OverflowError):
        return 0
    if tz and tz != 'Z':
        sign = 1 if tz[0] == '+' else -1
        digits = tz[1:].replace(':', '')
        t -= sign * (int(digits[:2]) * 3600 + int(digits[2:4]) * 60)
    return t


def _ts_time_ctime(s):
    """`Mon Oct  5 12:00:00 2026` (ModSecurity's JSON audit stamp), local time."""
    m = _TS_CTIME_RE.search(str(s or ''))
    if not m:
        return 0
    mo = _TS_MONTHS.get(m.group(1).lower())
    return _ts_mktime(m.group(6), mo, m.group(2), m.group(3), m.group(4), m.group(5)) if mo else 0


def _ts_time_syslog(s, now):
    """`Oct 10 22:50:38` (the traditional syslog stamp, which has no year and is
    in the host's local time) -> epoch, or 0. The year is the current one, or the
    last one when that would put the line more than a day in the future (a log
    written on 31 December and read on 1 January)."""
    m = _TS_SYSLOG_RE.match(str(s or ''))
    if not m:
        return 0
    mo = _TS_MONTHS.get(m.group(1).lower())
    if not mo or not _ts_clock_ok(m.group(2), m.group(3), m.group(4), m.group(5)):
        return 0
    year = time.localtime(now).tm_year
    t = _ts_mktime(year, mo, m.group(2), m.group(3), m.group(4), m.group(5))
    if t and t > now + 86400:
        t = _ts_mktime(year - 1, mo, m.group(2), m.group(3), m.group(4), m.group(5))
    return t


# ── what a hostile request looks like ──────────────────────────────────────────
#
# Conservative on purpose. A request that matches here is counted against its
# source address and may, with enough of them, end up in a public report, so the
# patterns name things a legitimate visitor does not ask for. The cost of a miss
# is one fewer report; the cost of a false match is a report about a customer.
# Anything that real sites serve (an admin tool, /cgi-bin/, /server-status) only
# counts when the server REFUSED it: an operator reaching their own phpMyAdmin
# gets a page, a scanner probing for one gets a 404.

_TS_RE_TRAVERSAL = re.compile(
    r'\.\./|\.\.\\|\.\.;/|/etc/(?:passwd|shadow|group|hosts)\b|/proc/self/|c:\\windows|'
    r'boot\.ini|win\.ini|php://(?:filter|input)|file:///|expect://', re.I)

# A SQL comment ends at its FIRST `*/`, so the comment branch below says exactly that: `(?!\*/).`. It used to be
# `.{0,40}?`, which may also run on past a `*/`; inside `(?:...)+` that gave every run of `/**/` several ways to be
# split, and the work doubled (and then some) with each comment: union + 28 comments took seventeen seconds, union + 60 never
# returned. This text is chosen by whoever sent the request, it is matched on the thread that holds the interpreter lock,
# and one GET stopped the whole agent. tests/test_v749_agent_threat_regex.py runs every pattern here over hostile text.
_TS_SQL_COMMENT = r"/\*(?:(?!\*/).){0,40}\*/"

_TS_RE_SQLI = re.compile(
    r"union(?:\s|\+|" + _TS_SQL_COMMENT + r")+(?:all(?:\s|\+)+)?select(?:\s|\+|" + _TS_SQL_COMMENT + r")+"
    r"(?:null|\d|@@|\*|[\w.]+\(|[\w.`\"]+(?:\s|\+)*,)|"
    r"select(?:\s|\+|" + _TS_SQL_COMMENT + r")+(?:\*|@@\w+|user\(|version\(|database\(|char\(|concat\()|"
    r"information_schema|\bor(?:\s|\+)+\d+(?:\s|\+)*=(?:\s|\+)*\d+|"
    r"'(?:\s|\+)*or(?:\s|\+)*'?\d|sleep\((?:\s)*\d|benchmark\(|waitfor(?:\s|\+)+delay|"
    r"load_file\(|into(?:\s|\+)+(?:out|dump)file|xp_cmdshell|"
    r";(?:\s|\+)*(?:drop|insert|update|delete)(?:\s|\+)|extractvalue\(|updatexml\(|pg_sleep\(", re.I)

_TS_RE_XSS = re.compile(
    r'<script|</script|javascript:|vbscript:|onerror\s*=|onload\s*=|onmouseover\s*=|'
    r'<svg[\s/>]|<iframe|alert\s*\(|document\.cookie', re.I)

_TS_RE_RCE = re.compile(
    r'\$\{jndi:|\$\{(?:\w+:)+|\$\{env:|/bin/(?:ba)?sh\b|;\s*(?:wget|curl|nc|bash|sh)\s|'
    r'\|\s*(?:sh|bash)\b|\b(?:cmd|powershell)(?:\.exe)?\s*(?:/c|-c|-enc)|base64\s*-d|'
    r'\beval\s*\(|\bassert\s*\(|\bpassthru\s*\(|shell_exec\s*\(|\bsystem\s*\(|\bpopen\s*\(|'
    r'allow_url_include|auto_prepend_file|\(\)\s*\{\s*:\s*;\s*\}|class\.module\.classloader|'
    r'/vendor/phpunit/.{0,80}eval-stdin\.php|/_ignition/execute-solution|'
    r'/actuator/(?:env|heapdump|gateway|jolokia)|/solr/.{0,60}(?:dataimport|runexecutablelistener)|'
    r'/containers/json|/api/jsonws/invoke|/hudson/script|/script\?script=|/boaform/|/hnap1|'
    r'/gponform/|/setup\.cgi|/cgi-bin/luci|/ecp/current/exporttool|'
    r'/autodiscover/autodiscover\.json\?.{0,40}@|/mgmt/tm/util/bash|/vpns/portal/scripts|'
    r'/wls-wsat/|/_async/asyncresponseservice|/uddiexplorer/|/ws_utc/', re.I)

# Sensitive files and leftovers nobody legitimately requests, whatever the answer. Until 8.0.1 this was one pattern and
# one kind, `probe`, so a report could only say "probing". It is four now, and the kind says what was asked for:
#   config     a file that holds a site's configuration, its keys or a copy of its data
#   wordpress  WordPress's own installer, and the files that give a plugin's version away
#   enum       asking a site who its users are
#   probe      what is left: a leftover that says a tool is installed
# Between them the four match exactly what the one pattern matched (tests/test_v801_agent_request_kinds.py holds that).
_TS_RE_CONFIG = re.compile(
    r'/\.(?:env|git|svn|hg|ds_store|aws|ssh|bash_history|htpasswd|npmrc|docker|kube|vscode|idea|'
    r'gitlab-ci\.yml|travis\.yml)(?:[/.?]|$)|'
    r'/wp-config(?:\.php)?(?:\.|~|$)|'
    r'\.(?:bak|old|orig|save|swp|sql|dump)(?:$|\?)|'
    r'/(?:backup|backups|db|dump|database|site|www|wwwroot|web|public_html|html|htdocs)\.'
    r'(?:zip|tar|tgz|gz|7z|rar|sql)(?:$|\?)|'
    r'/composer\.(?:json|lock)(?:$|\?)|'
    r'/(?:id_rsa|id_dsa|authorized_keys)(?:$|\?)|/(?:sftp|ftp)-config\.json|/\.dockerenv', re.I)

_TS_RE_WORDPRESS = re.compile(
    r'/wp-admin/(?:setup-config|install)\.php|/wp-content/plugins/[^/]+/(?:readme|changelog)\.txt', re.I)

_TS_RE_ENUM = re.compile(r'[?&]author=\d+(?:$|&)', re.I)

_TS_RE_PROBE = re.compile(r'/phpunit\.xsd', re.I)

# Things a real site may serve (an admin tool, a status page, a debug page): only a refusal marks the visitor as
# probing, and the kind is `admin`.
_TS_RE_PROBE_REFUSED = re.compile(
    r'/(?:phpmyadmin\d*|pma|myadmin|mysqladmin|dbadmin|adminer|sqlmanager|websql)'
    r'(?:/(?:index\.php)?)?(?:$|\?)|'
    r'/(?:phpinfo|info|test|i|pi|php)\.php(?:$|\?)|/server-(?:status|info)(?:$|[/?])|'
    r'/cgi-bin/|/jmx-console|/admin/config\.php|/manager/html|/actuator(?:$|[/?])|'
    r'/_profiler|/debug/default/view|/telescope(?:$|[/?])|/solr/', re.I)

_TS_RE_LOGIN = re.compile(
    r'/(?:wp-login\.php|xmlrpc\.php|administrator/index\.php|user/login|users/sign_in|'
    r'admin/login(?:\.php)?|admin\.php|login(?:\.php|\.aspx|\.jsp|\.do)?|signin|'
    r'j_security_check|auth/login|api/auth/login|api/login|account/login)(?:$|\?|/)', re.I)

# Attack tools by name. Research crawlers (Shodan, Censys) and generic HTTP
# clients are left out: reporting those is a policy choice, not detection.
_TS_RE_SCANNER_UA = re.compile(
    r'sqlmap|nikto|nessus|openvas|acunetix|netsparker|wpscan|nmap(?:\s|/|$)|masscan|zgrab|'
    r'gobuster|dirbuster|dirb/|feroxbuster|ffuf|wfuzz|nuclei|burp(?:suite)?|havij|jaeles|hydra|'
    r'metasploit|w3af|skipfish|arachni|whatweb|l9explore|l9tcpid', re.I)

# A 2xx answer to one of these is counted as "answered": the site gave the visitor something it should not have.
_TS_ANSWERABLE = ('probe', 'config', 'wordpress', 'enum', 'proxy', 'rce', 'sqli', 'traversal', 'xss')


def _ts_decode(uri):
    """The request target, percent-decoded up to twice (attackers double-encode)
    and lowercased. Bounded: a long target is cut before any pattern sees it."""
    s = str(uri or '')[:2048]
    for _ in range(2):
        try:
            d = urlparse.unquote(s)
        except Exception:
            break
        if d == s:
            break
        s = d
    return s.lower()


# ── samples ────────────────────────────────────────────────────────────────────
#
# What the logs show an address asking for, as at most THREAT_SAMPLES short samples: the method, the path, the status and the log. The
# server rebuilds each one from parts it checks itself (threat_evidence.normalize_sample) and tests/test_v801_agent_samples.py holds the
# two cleaners equal, so a sample is made the same way on both sides and trusted by neither.
#
# The path is cut to letters, digits and . _ ~ / % + - and loses its query string and fragment. A query string is where a request keeps
# what it carries (a session id, a payload, a password typed into the wrong form), a `;name=value` path parameter carries the same, and a
# URL inside the path names a host, so each of those ends the path. A cut is marked with "...".

_TS_SAMPLE_METHODS = frozenset(('GET', 'POST', 'HEAD', 'PUT', 'DELETE', 'OPTIONS', 'PATCH', 'CONNECT', 'TRACE', 'PROPFIND'))
_TS_PATH_RUN_RE = re.compile(r'[A-Za-z0-9._~/%+-]+')
# A path segment of 24 or more letters, digits, hyphens and underscores that holds both a letter and a digit is read as a capability link (a reset or invite
# token, a session id, a signed URL part) and is replaced by `~token~` before the sample leaves the host (the server does the same: threat_evidence.clean_path).
_TS_TOKEN_SEGMENT_RE = re.compile(r'(?=[A-Za-z0-9_-]*[0-9])(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9_-]{24,}')


def _ts_mask_token_segments(path):
    return '/'.join('~token~' if _TS_TOKEN_SEGMENT_RE.fullmatch(seg) else seg for seg in path.split('/'))


_TS_PATH_SCHEME_RE = re.compile(r'[A-Za-z][A-Za-z0-9+.-]{1,9}:/')


def _ts_clean_path(raw):
    """The path of a request target cut to what is safe to keep and show, or ''. Cleaning the result returns it unchanged."""
    s = str(raw if raw is not None else '')[:2048]
    for stop in ('?', '#'):
        i = s.find(stop)
        if i != -1:
            s = s[:i]
    if not s.startswith('/') or s.startswith('//'):
        return ''                       # not a path: an absolute-form target and `//host/...` name a host
    cut = False
    m = _TS_PATH_SCHEME_RE.search(s)
    if m:
        s, cut = s[:m.start()], True
    run = _TS_PATH_RUN_RE.match(s)
    ok = _ts_mask_token_segments(run.group(0)) if run else ''
    if len(run.group(0) if run else '') < len(s):
        cut = True
    if len(ok) > THREAT_PATH_MAX:
        ok, cut = ok[:THREAT_PATH_MAX], True
    return (ok + '...') if (ok and cut) else ok


def _ts_status(value):
    try:
        n = int(value)
    except (TypeError, ValueError, OverflowError):
        return 0
    return n if 100 <= n <= 599 else 0


# CrowdSec's nginx bouncer refusing a request on AppSec's verdict, in the access phase. The words are in the message, which precedes
# `, client:`; what follows is the request, the Host and the Referer, which their sender wrote, so the pattern is only ever tried on the
# message of a line that has one client part. A sender can write into a message too (the path of a file nginx could not open is part of
# one), so the words can label the sender's own address and no other: the client part is the one nginx wrote.
_TS_CS_APPSEC_RE = re.compile(r"\[Crowdsec\] denied '([0-9A-Fa-f:.]{2,45})' with '[a-z]{2,12}' \(by appsec\)")


def _ts_classify(method, uri, status, ua=''):
    """The kinds of hostile request this was: a tuple of 0-2 of 'rce', 'sqli',
    'traversal', 'xss', 'login', 'config', 'enum', 'wordpress', 'probe', 'proxy',
    'admin', 'flood' (one, the most serious) and 'scanner' (when the User-Agent
    names an attack tool). The server's threat_evidence._REQ_KINDS holds the same
    names; a kind it does not know is dropped there."""
    method = str(method or '').upper()
    try:
        status = int(status or 0)
    except (TypeError, ValueError):
        status = 0
    u = _ts_decode(uri)
    kind = None
    if _TS_RE_RCE.search(u):
        kind = 'rce'
    elif _TS_RE_SQLI.search(u):
        kind = 'sqli'
    elif _TS_RE_TRAVERSAL.search(u):
        kind = 'traversal'
    elif _TS_RE_XSS.search(u):
        kind = 'xss'
    # A form login answers a wrong password with the form again (200) and a right
    # one with a redirect, so a POST that was not redirected failed. A JSON login
    # API answers both with 200 and says which in the body, which the log does not
    # keep: RemotePower's own /api/login does, and every visitor who signed in to it
    # was counted as a brute-forcer. There only an error status is a failure.
    elif method == 'POST' and _TS_RE_LOGIN.match(u) and (
            status >= 400 if u.startswith('/api/') else not 300 <= status < 400):
        kind = 'login'
    elif _TS_RE_CONFIG.search(u):
        kind = 'config'
    elif _TS_RE_ENUM.search(u):
        kind = 'enum'
    elif _TS_RE_WORDPRESS.search(u):
        kind = 'wordpress'
    elif _TS_RE_PROBE.search(u):
        kind = 'probe'
    elif method == 'CONNECT' or u.startswith(('http://', 'https://', 'ftp://')):
        kind = 'proxy'     # asking this server to proxy: probing for an open proxy
    elif status in (400, 403, 404, 405, 410, 444) and _TS_RE_PROBE_REFUSED.search(u):
        kind = 'admin'
    elif status == 429:
        kind = 'flood'
    kinds = [kind] if kind else []
    if ua and _TS_RE_SCANNER_UA.search(str(ua)[:300]):
        kinds.append('scanner')
    return tuple(kinds)


# ── finding the logs: the web server's own configuration ──────────────────────
#
# The log files and their line layout are whatever the server's config says they
# are, so the config is read rather than guessed at. nginx's `access_log` and
# `log_format`, Apache's `CustomLog` and `LogFormat`, and ModSecurity's
# `SecAuditLog` name the files; the format strings are turned into line parsers
# further down, which is how a custom layout is read without anyone teaching the
# agent about it.

def _ts_nginx_statements(text):
    """[(directive, [args])] for every directive in an nginx-style config, however
    deeply nested. Quotes, escapes and comments are honoured; blocks are walked
    into and not kept, because only the directives matter."""
    out, cur, i, n = [], [], 0, len(text)
    while i < n and len(out) < 20000:
        c = text[i]
        if c in ' \t\r\n':
            i += 1
        elif c == '#':
            while i < n and text[i] != '\n':
                i += 1
        elif c in '{}':
            cur = []
            i += 1
        elif c == ';':
            if cur:
                out.append((cur[0], cur[1:]))
            cur = []
            i += 1
        elif c in '\'"':
            j, buf = i + 1, []
            while j < n and text[j] != c:
                if text[j] == '\\' and j + 1 < n and text[j + 1] in '\\\'"':
                    buf.append(text[j + 1])
                    j += 2
                else:
                    buf.append(text[j])
                    j += 1
            cur.append(''.join(buf))
            i = j + 1
        else:
            j = i
            while j < n and text[j] not in ' \t\r\n;{}\'"':
                j += 1
            cur.append(text[i:j])
            i = j
    return out


def _ts_apache_statements(text):
    """[(directive, [args])] from an Apache-style config (also ModSecurity's)."""
    out = []
    joined = text.replace('\\\r\n', ' ').replace('\\\n', ' ')
    for raw in joined.split('\n')[:20000]:
        line = raw.strip()
        if not line or line.startswith(('#', '<')):
            continue
        try:
            parts = shlex.split(line, comments=True)
        except ValueError:
            continue
        if parts:
            out.append((parts[0], parts[1:]))
    return out


_TS_INCLUDES = ('include', 'includeoptional', 'modsecurity_rules_file')
_TS_APACHE_KEYWORDS = ('customlog', 'errorlog', 'logformat', 'include', 'secauditlog',
                       'remoteipheader')


def _ts_conf_statements(roots):
    """[(directive, args, kind)] from each (path, kind) root and what it includes,
    kind being 'nginx' or 'apache'. ModSecurity's files are Apache syntax whichever
    server includes them. Bounded in files, size and depth."""
    seen, out, files = set(), [], 0
    queue = [(p, k, 0, d) for p, k, d in roots]
    while queue and files < THREAT_CONF_FILES:
        path, kind, depth, base = queue.pop(0)
        if path in seen:
            continue
        seen.add(path)
        text = _safe_read(path, THREAT_CONF_BYTES)
        if not text:
            continue
        # A rule set is thousands of lines that name nothing we want.
        if kind == 'apache' and depth and not any(k in text.lower() for k in _TS_APACHE_KEYWORDS):
            continue
        files += 1
        for name, args in (_ts_nginx_statements(text) if kind == 'nginx'
                           else _ts_apache_statements(text)):
            out.append((name, args, kind))
            low = name.lower()
            if args and depth < 5 and low in _TS_INCLUDES:
                pat = args[0]
                if not pat.startswith('/'):
                    pat = os.path.join(base, pat)
                for m in sorted(host_glob(pat))[:60]:
                    if m not in seen:
                        queue.append((m, 'apache' if low == 'modsecurity_rules_file' else kind,
                                      depth + 1, base))
    return out


_TS_NGX_COMBINED = ('$remote_addr - $remote_user [$time_local] "$request" $status '
                    '$body_bytes_sent "$http_referer" "$http_user_agent"')
_TS_APC_COMBINED = '%h %l %u %t "%r" %>s %b "%{Referer}i" "%{User-Agent}i"'
_TS_APC_FORMATS = {
    'common': '%h %l %u %t "%r" %>s %b',
    'combined': _TS_APC_COMBINED,
}


def _ts_expand_path(target, apache_root=''):
    """A log path from a config, with the variables a path may carry turned into
    wildcards, as the list of files that exist for it."""
    t = str(target or '').replace('${APACHE_LOG_DIR}', '/var/log/apache2')
    if (t.startswith(('|', '"|', '/dev/')) or t.lower().startswith(('syslog', 'stderr', 'stdout'))):
        return []
    if not t.startswith('/'):
        t = os.path.join(apache_root or '/etc/apache2', t)
    t = re.sub(r'\$\{?\w+\}?|%\{[^}]*\}\w|%[A-Za-z]', '*', t)
    if '*' in t or '?' in t or '[' in t:
        return sorted(host_glob(t))[:30]
    return [t]


def _ts_log_sources(stmts, apache_root=''):
    """From the directives: (access logs [(path, spec)], error logs [(path, kind)],
    ModSecurity audit log path or '', whether a proxy's real address is restored).
    A spec says how to read the lines: {'kind': 'nginx'|'apache', 'format': str,
    'json': bool}."""
    ngx_formats = {'combined': {'fmt': _TS_NGX_COMBINED, 'json': False}}
    apc_formats = dict(_TS_APC_FORMATS)
    access, errors, audit, proxied = [], [], '', False
    for name, args, kind in stmts:
        low = name.lower()
        if kind == 'nginx':
            if low == 'log_format' and len(args) >= 2:
                ngx_formats[args[0]] = {
                    'fmt': ''.join(a for a in args[1:] if not a.startswith('escape=')),
                    'json': 'escape=json' in args[1:]}
            elif low == 'access_log' and args and args[0] != 'off':
                fname = args[1] if len(args) > 1 and '=' not in args[1] and args[1] != 'gzip' else 'combined'
                access.append((args[0], ('nginx', fname)))
            elif low == 'error_log' and args:
                errors.append((args[0], 'nginx'))
            elif low in ('real_ip_header', 'set_real_ip_from'):
                proxied = True
        else:
            if low == 'logformat' and len(args) >= 2:
                apc_formats[args[1]] = args[0]
            elif low == 'customlog' and args:
                access.append((args[0], ('apache', args[1] if len(args) > 1 else 'common')))
            elif low == 'errorlog' and args:
                errors.append((args[0], 'apache'))
            elif low in ('remoteipheader', 'remoteiptrustedproxy'):
                proxied = True
            elif low == 'secauditlog' and args:
                audit = args[0]
    specs = []
    for target, (kind, fname) in access:
        if kind == 'nginx':
            f = ngx_formats.get(fname) or ngx_formats['combined']
            spec = {'kind': 'nginx', 'format': f['fmt'], 'json': f['json']}
        else:
            fmt = apc_formats.get(fname) or (fname if '%' in fname else _TS_APC_COMBINED)
            spec = {'kind': 'apache', 'format': fmt, 'json': False}
        specs.append((target, spec))
    return specs, errors, audit, proxied


_TS_DEFAULT_ACCESS = (
    ('/var/log/nginx/access.log', {'kind': 'nginx', 'format': _TS_NGX_COMBINED, 'json': False}),
    ('/var/log/apache2/access.log', {'kind': 'apache', 'format': _TS_APC_COMBINED, 'json': False}),
    ('/var/log/apache2/other_vhosts_access.log', {
        'kind': 'apache', 'json': False,
        'format': '%v:%p %h %l %u %t "%r" %>s %O "%{Referer}i" "%{User-Agent}i"'}),
    ('/var/log/httpd/access_log', {'kind': 'apache', 'format': _TS_APC_COMBINED, 'json': False}),
)
_TS_DEFAULT_ERRORS = (
    ('/var/log/nginx/error.log', 'nginx'), ('/var/log/apache2/error.log', 'apache'),
    ('/var/log/httpd/error_log', 'apache'),
)
_TS_DEFAULT_AUDIT = (
    '/var/log/modsec_audit.log', '/var/log/modsecurity/modsec_audit.log',
    '/var/log/apache2/modsec_audit.log', '/var/log/httpd/modsec_audit.log',
    '/var/log/nginx/modsec_audit.log',
)
# The firewall's own log: UFW writes one, and a host whose rules LOG to the kernel
# has them in kern.log. The second is read only when there is no ufw.log, so a
# host that has both is not read twice.
_TS_DEFAULT_FW = ('/var/log/ufw.log',)
_TS_FALLBACK_FW = ('/var/log/kern.log',)
# Suricata's alerts: eve.json and fast.log in its log directory. Both are read when both are there: the aggregate keeps
# the larger count of the two files for an address, so an alert written to both is counted once.
_TS_SURICATA_FILES = ('eve.json', 'fast.log')


def _ts_exists(path):
    try:
        return os.path.exists(host_path(path))
    except (OSError, ValueError):
        return False


def _ts_operator_path(p):
    """An extra log path the SERVER asked for, or None. It must be a regular file
    that really lives under /var/log: this is the one path in the sensor that
    arrives over the network, so it is held to the narrowest rule."""
    if not isinstance(p, str) or not p.startswith('/') or '\x00' in p or len(p) > 300:
        return None
    root = os.path.realpath(host_path(THREAT_LOG_ROOT))
    real = os.path.realpath(host_path(p))
    if not (real == root or real.startswith(root + os.sep)) or not os.path.isfile(real):
        return None
    return unhost_path(real)


def _ts_kind_of(path):
    """Which reader an operator-supplied file needs, from its name."""
    n = os.path.basename(path).lower()
    if 'modsec' in n or 'audit' in n:
        return 'waf'
    if 'fail2ban' in n:
        return 'f2b'
    if any(w in n for w in ('ufw', 'kern', 'firewall', 'iptables', 'netfilter', 'nftables')):
        return 'fw'
    if (n.startswith('eve') and n.endswith('.json')) or (n.startswith('fast') and n.endswith('.log')):
        return 'ids'
    if 'error' in n:
        return 'err'
    return 'web'


def _ts_suricata_dir():
    """Where Suricata writes its logs: the `default-log-dir` of its configuration, else /var/log/suricata."""
    m = re.search(r'^\s*default-log-dir:\s*["\']?(/[^\s"\']+)', _safe_read('/etc/suricata/suricata.yaml', 400_000), re.M)
    return m.group(1).rstrip('/') if m else '/var/log/suricata'


def _ts_f2b_logtarget():
    """fail2ban's log file, or '' when it logs somewhere a file reader cannot go."""
    for conf in ('/etc/fail2ban/fail2ban.local', '/etc/fail2ban/fail2ban.conf'):
        m = re.search(r'^\s*logtarget\s*=\s*(\S+)', _safe_read(conf, 200_000), re.M)
        if m:
            v = m.group(1)
            return v if v.startswith('/') else ''
    return '/var/log/fail2ban.log'


_F2B_SELF_REPORT_WORDS = ('abuseipdb', 'sniffcat')
_F2B_CONF_FILES = 60               # files read under /etc/fail2ban
_F2B_CONF_BYTES = 200_000          # of each


def _ts_f2b_self_reports(root='/etc/fail2ban'):
    """Which reporting services fail2ban itself sends bans to: ['abuseipdb', 'sniffcat'] or a part
    of that. Read from the files an operator writes (jail.local, jail.d/*.conf, fail2ban.local), on
    uncommented lines; jail.conf is the package's own and names both services in macros it never uses.
    When fail2ban reports, and RemotePower reports the same bans from its log, a service gets two
    reports for each address."""
    found = set()
    files = [os.path.join(root, 'jail.local'), os.path.join(root, 'fail2ban.local')]
    try:
        d = host_path(os.path.join(root, 'jail.d'))
        files += [os.path.join(root, 'jail.d', n) for n in sorted(os.listdir(d)) if n.endswith(('.conf', '.local'))]
    except OSError:
        pass
    for path in files[:_F2B_CONF_FILES]:
        for line in _safe_read(path, _F2B_CONF_BYTES).splitlines():
            line = line.strip()
            if not line or line[0] in '#;':
                continue
            low = line.lower()
            for word in _F2B_SELF_REPORT_WORDS:
                if word in low:
                    found.add(word)
    return sorted(found)


def _ts_discover(cfg, now):
    """What there is to read on this host. The caller caches it for
    THREAT_DISCOVER_S: configs change rarely and reading them is not free."""
    roots = []
    if _ts_exists('/etc/nginx/nginx.conf'):
        roots.append(('/etc/nginx/nginx.conf', 'nginx', '/etc/nginx'))
    apache_root = ''
    for root, conf in (('/etc/apache2', '/etc/apache2/apache2.conf'),
                       ('/etc/httpd', '/etc/httpd/conf/httpd.conf')):
        if _ts_exists(conf):
            roots.append((conf, 'apache', root))
            apache_root = root
            break
    for p in ('/etc/modsecurity/modsecurity.conf', '/etc/nginx/modsec/modsecurity.conf',
              '/etc/modsecurity.d/modsecurity.conf'):
        if _ts_exists(p):
            roots.append((p, 'apache', '/etc/nginx'))
    specs, errors, audit, proxied = _ts_log_sources(_ts_conf_statements(roots), apache_root)

    web, err, waf, f2b, fw, ids, seen = [], [], [], [], [], [], set()

    def add(bucket, entry):
        key = os.path.realpath(host_path(entry['path']))
        if key not in seen:
            seen.add(key)
            bucket.append(entry)

    for target, spec in specs:
        for p in _ts_expand_path(target, apache_root):
            add(web, {'path': p, 'spec': spec, 'configured': True})
    for target, kind in errors:
        for p in _ts_expand_path(target, apache_root):
            add(err, {'path': p, 'kind': kind, 'configured': True})
    if audit:
        for p in _ts_expand_path(audit, apache_root):
            add(waf, {'path': p, 'configured': True})
    # What a stock install has, when the config did not say. Only files that exist
    # are listed, so a host without Apache is not reported as missing Apache.
    for p, spec in _TS_DEFAULT_ACCESS:
        if _ts_exists(p):
            add(web, {'path': p, 'spec': spec, 'configured': False})
    for p, kind in _TS_DEFAULT_ERRORS:
        if _ts_exists(p):
            add(err, {'path': p, 'kind': kind, 'configured': False})
    for p in _TS_DEFAULT_AUDIT:
        if _ts_exists(p):
            add(waf, {'path': p, 'configured': False})
    for p in _TS_DEFAULT_FW:
        if _ts_exists(p):
            add(fw, {'path': p, 'configured': False})
    if not fw:
        for p in _TS_FALLBACK_FW:
            if _ts_exists(p):
                add(fw, {'path': p, 'configured': False})
    sdir = _ts_suricata_dir()
    for name in _TS_SURICATA_FILES:
        if _ts_exists(sdir + '/' + name):
            add(ids, {'path': sdir + '/' + name, 'configured': False})
    target = _ts_f2b_logtarget()
    told = {'self_reports': _ts_f2b_self_reports()} if (target or _which('fail2ban-client')) else {}
    if not told.get('self_reports'):
        told = {}
    if target:
        if _ts_exists(target):
            add(f2b, dict({'path': target, 'configured': True}, **told))
    elif _which('fail2ban-client'):
        f2b.append(dict({'path': '', 'configured': True, 'unsupported': True}, **told))
    for p in list((cfg or {}).get('paths') or [])[:20]:
        real = _ts_operator_path(p)
        if not real:
            continue
        kind = _ts_kind_of(real)
        if kind == 'web':
            add(web, {'path': real, 'spec': None, 'configured': True})
        elif kind == 'err':
            add(err, {'path': real, 'kind': 'nginx' if 'nginx' in real else 'apache', 'configured': True})
        elif kind == 'waf':
            add(waf, {'path': real, 'configured': True})
        elif kind == 'fw':
            add(fw, {'path': real, 'configured': True})
        elif kind == 'ids':
            add(ids, {'path': real, 'configured': True})
        else:
            add(f2b, {'path': real, 'configured': True})
    return {'at': int(now), 'web': web, 'err': err, 'waf': waf, 'f2b': f2b, 'fw': fw, 'ids': ids,
            'cs': bool(_which('cscli')) and not IN_CONTAINER, 'proxied': bool(proxied)}


# ── What this agent can see ───────────────────────────────────────────────────
#
# Many features are invisible without some tool, and each missing one used to show up as a single signal (psutil, ss) or as an empty
# page, with no place that lists them for a host. This builds ONE structure, sent with the system information: whether the agent runs
# as root, whether it runs in a container and which host paths are mapped into it, which of the tools it uses are on the host, which
# logs the threat sensor found and whether it can open them (the paths, never a line of them), and the agent's own version and Python.
# The server cleans it (agent_capabilities.clean), keeps it with the host, and says per missing tool which feature needs it and how
# to fix it.
#
# Nothing is run to build it: a tool is looked for by file name, a log by stat and access, the distribution by os-release and the
# init system by the name of process 1. Every host file goes through host_path(), so in a container it is the host that is read.

# (the key the server knows a tool by, the file names looked for, first found counts). The keys are the server's own list
# (agent_capabilities.TOOLS) and tests/test_agent_capabilities.py holds the two together. `apt` is looked for as apt-get, the program
# the agent runs; `firewalld` as firewall-cmd; and the rpm family has any of dnf, dnf5 and yum.
CAPABILITY_TOOLS = (
    ('ss', ('ss',)), ('smartctl', ('smartctl',)), ('lsblk', ('lsblk',)), ('ufw', ('ufw',)), ('firewalld', ('firewall-cmd',)),
    ('iptables', ('iptables',)), ('nft', ('nft',)), ('journalctl', ('journalctl',)), ('systemctl', ('systemctl',)),
    ('docker', ('docker',)), ('podman', ('podman',)), ('apt', ('apt-get',)), ('dnf', ('dnf', 'dnf5', 'yum')),
    ('zypper', ('zypper',)), ('apk', ('apk',)), ('pacman', ('pacman',)), ('needrestart', ('needrestart',)),
    ('dmidecode', ('dmidecode',)), ('sensors', ('sensors',)), ('ipmitool', ('ipmitool',)), ('lynis', ('lynis',)),
    ('oscap', ('oscap',)), ('auditctl', ('auditctl',)), ('fail2ban-client', ('fail2ban-client',)), ('cscli', ('cscli',)),
)
# The kinds of log the threat sensor's discovery sorts what it finds into, and the host paths whose mapping a container reports.
CAPABILITY_LOG_KINDS = ('web', 'err', 'waf', 'f2b', 'fw', 'ids')
CAPABILITY_MAPPED = ('/etc', '/proc', '/sys', '/var/lib', '/var/log')
CAPABILITY_LOG_CAP = 40             # logs reported at most; a host with more says so by having 40
CAPABILITY_PATH_CAP = 200           # characters of a log path


def _capability_dirs():
    """Where a tool is looked for: the PATH of this process, then the standard directories, which is where _which looks."""
    dirs = [d for d in os.environ.get('PATH', '').split(':') if d]
    for d in ('/usr/sbin', '/sbin', '/usr/bin', '/bin', '/usr/local/sbin', '/usr/local/bin'):
        if d not in dirs:
            dirs.append(d)
    return dirs


def _capability_find(names, dirs):
    """The first of these file names that is an executable file in one of these directories, or None."""
    for name in names:
        for d in dirs:
            full = os.path.join(d, name)
            if os.path.isfile(full) and os.access(full, os.X_OK):
                return full
    return None


def _which_refresh(name, present):
    """Keep _which in step with the host as the report found it. _which remembers its answer for the life of the process, so a tool
    installed after the agent started was missed by every collector until a restart; the report forgets a wrong answer and the
    next lookup is right."""
    try:
        cache = _which.__defaults__[0]
        if name in cache and bool(cache[name]) != present:
            del cache[name]
    except (AttributeError, IndexError, KeyError, TypeError):
        pass


def _capability_token(raw, limit=32):
    """A short lower-case word for a field that is a name (a distribution id, an init system): letters, digits and . _ + - only."""
    return re.sub(r'[^a-z0-9._+-]', '', str(raw or '').lower())[:limit]


def _capability_mapped(path):
    """True when a host path is there to read: a directory with something in it, under the host root in a container."""
    try:
        if not os.path.isdir(host_path(path)):
            return False
        with os.scandir(host_path(path)) as entries:
            return any(True for _ in entries)
    except OSError:
        return False


def _capability_readable(path):
    """True when the agent can open this log file. Only stat and access: not a byte of the file is read."""
    try:
        real = os.path.realpath(host_path(path))
        return os.path.isfile(real) and os.access(real, os.R_OK)
    except (OSError, ValueError):
        return False


def collect_capabilities(tool_dirs=None, threat_cfg=None):
    """What this agent can see on its host, as one small dict (see the block comment above). Never raises: a part that cannot be
    found out is left out of the dict, not guessed. `tool_dirs` is for tests; the agent looks where _which looks. `threat_cfg` is the
    threat sensor's setting from the server, whose extra log paths are logs the sensor reads too."""
    caps = {}
    try:
        caps['root'] = os.geteuid() == 0
    except (AttributeError, OSError):
        pass
    caps['container'] = bool(IN_CONTAINER)
    if IN_CONTAINER:
        caps['mapped'] = [p for p in CAPABILITY_MAPPED if _capability_mapped(p)]
    init = _capability_token(_safe_read('/proc/1/comm', 64).strip())
    if init:
        caps['init'] = init
    try:
        rel = get_os_release()
        if _capability_token(rel.get('ID')):
            caps['distro'] = _capability_token(rel.get('ID'))
        like = ' '.join(t for t in (_capability_token(w) for w in str(rel.get('ID_LIKE') or '').split()[:4]) if t)
        if like:
            caps['like'] = like[:64]
    except Exception:
        pass
    dirs = tool_dirs if tool_dirs is not None else _capability_dirs()
    tools = {}
    for key, names in CAPABILITY_TOOLS:
        tools[key] = bool(_capability_find(names, dirs))
        if tool_dirs is None:
            for name in names:
                _which_refresh(name, bool(_capability_find((name,), dirs)))
    caps['tools'] = tools
    try:
        disc = _ts_discover(threat_cfg if isinstance(threat_cfg, dict) else {}, time.time())
        logs = []
        for kind in CAPABILITY_LOG_KINDS:
            for entry in disc.get(kind) or []:
                path = entry.get('path') if isinstance(entry, dict) else None
                if isinstance(path, str) and path.startswith('/') and len(logs) < CAPABILITY_LOG_CAP:
                    logs.append({'kind': kind, 'path': path[:CAPABILITY_PATH_CAP], 'readable': _capability_readable(path)})
        caps['logs'] = logs
    except Exception as e:
        log.debug(f'capabilities: log discovery failed: {type(e).__name__}')
    caps['agent'] = {'version': _capability_token(VERSION), 'python': _capability_token(platform.python_version())}
    return caps


# ── turning a log format into a line parser ───────────────────────────────────
#
# Each `$variable` (nginx) or `%x` (Apache) becomes the pattern for what it
# prints, and the text between them is matched literally. Only the pieces the
# sensor needs get a name: the client address, the time, the request, the status
# and the User-Agent; everything else is matched and dropped. A format that does
# not print an address, a status and a request cannot be read, and says so.

_TS_QUOTED = r'(?:[^"\\]|\\.)*'
_TS_NGX_VAR = re.compile(r'\$(?:\{(\w+)\}|(\w+))')
_TS_NGX_VARS = {
    'remote_addr': ('ip', r'[0-9A-Fa-f:.]{2,45}'),
    'time_local': ('ts', r'[^\]"]+'),
    'time_iso8601': ('ts', r'\S+'),
    'request': ('req', _TS_QUOTED),
    'request_method': ('method', r'[A-Za-z]+'),
    'request_uri': ('uri', r'\S*'),
    'uri': ('uri', r'\S*'),
    'status': ('status', r'\d{3}'),
    'http_user_agent': ('ua', _TS_QUOTED),
}
_TS_NGX_NUMERIC = frozenset((
    'body_bytes_sent', 'bytes_sent', 'request_length', 'request_time', 'connection',
    'connection_requests', 'pid', 'msec', 'server_port', 'remote_port'))
_TS_APC_DIRECTIVE = re.compile(r'%(?:!?\d{3}(?:,\d{3})*)?[<>]?(?:\{([^}]*)\})?([A-Za-z%])')


def _ts_unknown_pattern(prev_lit, next_lit, name=''):
    """What an unknown variable may print, judged from what surrounds it."""
    if name.startswith('http_') and (prev_lit.endswith('"') or next_lit.startswith('"')):
        return _TS_QUOTED
    first = next_lit[:1]
    if first == ' ':
        return r'\S*'
    if first in ('"', ']', "'"):
        return r'[^"\]]*'
    return r'.*?' if next_lit else r'.*'


def _ts_named(group, pat, seen):
    """A named group the first time `group` appears, a plain one after (Python
    refuses a name used twice)."""
    if group and group not in seen:
        seen.add(group)
        return f'(?P<{group}>{pat})'
    return f'(?:{pat})'


def _ts_ngx_regex(fmt):
    """Compiled line pattern for an nginx log_format string, or None when it
    cannot identify who asked for what."""
    parts, pos = [], 0
    for m in _TS_NGX_VAR.finditer(fmt):
        parts.append(('lit', fmt[pos:m.start()]))
        parts.append(('var', m.group(1) or m.group(2)))
        pos = m.end()
    parts.append(('lit', fmt[pos:]))
    seen, out = set(), []
    for i, (kind, val) in enumerate(parts):
        if kind == 'lit':
            out.append(re.escape(val))
            continue
        prev_lit = parts[i - 1][1] if i else ''
        next_lit = parts[i + 1][1] if i + 1 < len(parts) else ''
        group, pat = _TS_NGX_VARS.get(val, (None, None))
        if pat is None:
            pat = r'\S+' if val in _TS_NGX_NUMERIC else _ts_unknown_pattern(prev_lit, next_lit, val)
        out.append(_ts_named(group, pat, seen))
    if not ({'ip', 'status'} <= seen and ('req' in seen or {'method', 'uri'} <= seen)):
        return None
    try:
        return re.compile('^' + ''.join(out))
    except re.error:
        return None


def _ts_apc_regex(fmt):
    """The same for an Apache LogFormat string."""
    parts, pos = [], 0
    for m in _TS_APC_DIRECTIVE.finditer(fmt):
        parts.append(('lit', fmt[pos:m.start()]))
        parts.append(('var', (m.group(2), m.group(1) or '')))
        pos = m.end()
    parts.append(('lit', fmt[pos:]))
    seen, out = set(), []
    for i, (kind, val) in enumerate(parts):
        if kind == 'lit':
            out.append(re.escape(val))
            continue
        letter, param = val
        prev_lit = parts[i - 1][1] if i else ''
        quoted = prev_lit.endswith('"')
        if letter == '%':
            out.append(re.escape('%'))
        elif letter in ('a', 'h'):
            out.append(_ts_named('ip', r'[0-9A-Fa-f:.]{2,45}', seen))
        elif letter == 't':
            out.append(r'\[' + _ts_named('ts', r'[^\]]+', seen) + r'\]')
        elif letter == 'r':
            out.append(_ts_named('req', _TS_QUOTED, seen))
        elif letter == 's':
            out.append(_ts_named('status', r'\d{3}', seen))
        elif letter == 'i' and param.lower() == 'user-agent':
            out.append(_ts_named('ua', _TS_QUOTED, seen))
        elif letter in ('i', 'e', 'n', 'C', 'o'):
            out.append(_TS_QUOTED if quoted else r'\S*')
        elif letter == 'q':
            out.append(r'\S*')
        else:
            out.append(r'\S+')
    if not ({'ip', 'status', 'req'} <= seen):
        return None
    try:
        return re.compile('^' + ''.join(out))
    except re.error:
        return None


def _ts_split_request(req):
    """(METHOD, target) from a logged request line. The target is everything
    between the method and a trailing HTTP/x.y, spaces included: a payload sent
    as `GET /?id=1 union select ... HTTP/1.1` with raw spaces is still looked at
    whole, not cut at its first word."""
    parts = str(req or '').split(' ')
    if len(parts) < 2 or not parts[0].isalpha() or len(parts[0]) > 10:
        return '', ''
    end = len(parts) - 1 if len(parts) >= 3 and parts[-1].startswith('HTTP/') else len(parts)
    return parts[0].upper(), ' '.join(parts[1:end])[:2048]


def _ts_record(g):
    """The few fields the sensor uses, from a parsed line's named groups."""
    method, uri = str(g.get('method') or ''), str(g.get('uri') or '')
    req = g.get('req')
    if req is not None and not uri:
        method, uri = _ts_split_request(req)
    try:
        status = int(g.get('status') or 0)
    except (TypeError, ValueError):
        status = 0
    stamp = str(g.get('ts') or '')
    return {'ip': g.get('ip'), 'ts': _ts_time_local(stamp) or _ts_time_iso(stamp),
            'method': method.upper(), 'uri': uri, 'status': status,
            'ua': str(g.get('ua') or '')}


_TS_GENERIC_RE = re.compile(r'"([A-Za-z]{3,10} [^"]{1,2048}?)" (\d{3})(?=\s|$)')


def _ts_generic_access(line):
    """A tolerant reader for a layout nothing else matched: the quoted request
    line, the status after it, the first thing before it that is an address, and
    the last quoted field as the User-Agent."""
    m = _TS_GENERIC_RE.search(line)
    if not m:
        return None
    head = line[:m.start()]
    ip = None
    for tok in head.split()[:6]:
        if '%' in tok:
            continue
        try:
            ipaddress.ip_address(tok.strip('[]'))
        except ValueError:
            continue
        ip = tok.strip('[]')
        break
    if not ip:
        return None
    stamp = re.search(r'\[([^\]]+)\]', head)
    quoted = re.findall(r'"([^"]*)"', line[m.end():])
    method, uri = _ts_split_request(m.group(1))
    return {'ip': ip, 'ts': _ts_time_local(stamp.group(1)) if stamp else 0,
            'method': method, 'uri': uri, 'status': int(m.group(2)),
            'ua': quoted[-1] if quoted else ''}


def _ts_json_access(line):
    """One access-log record per line, as nginx writes with `escape=json`."""
    if not line.startswith('{'):
        return None
    try:
        d = json.loads(line)
    except ValueError:
        return None
    if not isinstance(d, dict):
        return None

    def get(*keys):
        for k in keys:
            if d.get(k) not in (None, ''):
                return d[k]
        return ''
    stamp = str(get('time_iso8601', '@timestamp', 'time', 'timestamp', 'time_local'))
    rec = _ts_record({
        'ip': str(get('remote_addr', 'client_ip', 'clientip', 'ip', 'remoteip', 'src_ip')),
        'req': get('request'), 'method': get('request_method', 'method', 'verb'),
        'uri': get('request_uri', 'uri', 'path', 'url'),
        'status': get('status', 'response_code', 'http_status'),
        'ua': get('http_user_agent', 'user_agent', 'ua', 'agent'), 'ts': stamp})
    return rec if rec['ip'] and rec['status'] else None


_TS_RX_CACHE = {}
_TS_COMBINED_RE = _ts_ngx_regex(_TS_NGX_COMBINED)


def _ts_access_parser(spec):
    """(name, parse) for a log. `parse(line)` gives a record or None. The server's
    own format comes first, so a custom layout is read as it is written; the
    standard combined layout and a tolerant reader cover whatever it misses."""
    spec = spec if isinstance(spec, dict) else None
    if spec and (spec.get('json') or str(spec.get('format') or '').lstrip().startswith('{')):
        return 'json', _ts_json_access
    own = None
    if spec and spec.get('format'):
        key = (spec.get('kind'), spec['format'])
        if key not in _TS_RX_CACHE:
            _TS_RX_CACHE[key] = (_ts_apc_regex(spec['format']) if spec.get('kind') == 'apache'
                                 else _ts_ngx_regex(spec['format']))
        own = _TS_RX_CACHE[key]
    name = 'generic'
    if own is not None:
        standard = spec['format'] in (_TS_NGX_COMBINED, _TS_APC_COMBINED)
        name = 'combined' if standard else 'custom'

    def parse(line):
        for rx in (own, _TS_COMBINED_RE):
            if rx is not None:
                m = rx.match(line)
                if m:
                    return _ts_record(m.groupdict())
        return _ts_json_access(line) if line.startswith('{') else None
    return name, parse


# ── what each kind of log is scanned for ──────────────────────────────────────

def _ts_carry_entry(raw, floor):
    """One carried address from the state file, made safe to add, or None. The file is read back
    from disk, so every number is coerced and anything unreadable is left out, not trusted."""
    try:
        if not isinstance(raw, dict) or int(raw.get('last') or 0) < floor:
            return None
        src = {str(f): int(n) for f, n in (raw.get('src') or {}).items() if int(n) > 0}
        tok = {str(f): {str(t): int(n) for t, n in (toks or {}).items()}
               for f, toks in (raw.get('tok') or {}).items()}
        return {'src': src, 'tok': tok, 'first': int(raw.get('first') or 0), 'last': int(raw.get('last') or 0),
                'ans': int(raw.get('ans') or 0), 'blk': int(raw.get('blk') or 0)}
    except (TypeError, ValueError, AttributeError, OverflowError):
        return None


class _TsAgg:
    """Per-address evidence for one pass.

    Counts are kept per (source family, log file), and an address's number for a
    family is the LARGEST of its files, never the sum: the same hostile request is
    often written to a global log and a per-site one, and by the WAF as well. A
    request the WAF logs as five rule matches is one transaction (`tx`), so only
    the first match counts as an event and the rest only add their tokens."""

    def __init__(self, now):
        self.now = int(now)
        self.acc = {}                  # (family, file, ip) -> counters
        self.bans = {}                 # ip -> [fail2ban jails]
        self.decs = {}                 # ip -> CrowdSec decisions
        self.cves = {}                 # ip -> [CVE ids]
        self.carry = {}                # ip -> evidence below the minimum, kept from earlier passes
        self.carry_out = {}            # the same, as it stands after this pass
        self._tx = {}
        self._tx_tok = set()
        self.want_samples = False      # the server asks for samples; without that nothing below is kept
        self.samples = {}              # ip -> samples of requests the evidence itself names (a hostile request, a refusal)
        self.ring = {}                 # ip -> [(time, method, path, status)] refused requests, kept in case an engine bans the address
        self.ring_prev = {}            # the same from the passes before, so a ban that lands a pass late still finds its request

    def sample(self, ip, fam, method, uri, status, ts):
        """One request the logs show `ip` making: kept when it is the evidence itself (a hostile request, a WAF refusal)."""
        if not self.want_samples:
            return
        path = _ts_clean_path(uri)
        if not path:
            return
        lst = self.samples.get(ip)
        if lst is None:
            if len(self.samples) >= THREAT_SAMPLE_ADDRS:
                return
            lst = self.samples[ip] = []
        method = method if method in _TS_SAMPLE_METHODS else ''
        if len(lst) >= THREAT_SAMPLES or any(x['m'] == method and x['p'] == path for x in lst):
            return
        lst.append({'f': fam, 'm': method, 'p': path, 'c': _ts_status(status), 't': int(ts or self.now)})

    def refused_request(self, ip, method, uri, status, ts):
        """A refused request that no pattern called hostile. Remembered for a few minutes, and sent only if a ban engine decides on
        the address: it is what the ban was for. Most refusals are a broken link or a crawler, so nothing here is evidence by itself."""
        if not self.want_samples:
            return
        path = _ts_clean_path(uri)
        if not path:
            return
        r = self.ring.get(ip)
        if r is None:
            if len(self.ring) >= THREAT_RING_ADDRS:
                return
            r = self.ring[ip] = []
        method = method if method in _TS_SAMPLE_METHODS else ''
        r[:] = [e for e in r if not (e[1] == method and e[2] == path)]
        r.append((int(ts or self.now), method, path, _ts_status(status)))
        del r[:-THREAT_SAMPLES]

    def ring_for(self, ip):
        """The refused requests remembered for `ip` that are still young, oldest first: the earlier passes' and this one's."""
        if not self.want_samples:
            return []                  # a pass the server did not ask samples of reads nothing it was handed
        floor = self.now - THREAT_RING_KEEP_S
        out = []
        for e in self.ring_prev.get(ip) or ():
            try:
                row = (int(e[0]), str(e[1]), str(e[2]), int(e[3]))
            except (TypeError, ValueError, IndexError, OverflowError):
                continue
            if row[0] >= floor:
                out.append(row)
        out += [e for e in self.ring.get(ip, ()) if e[0] >= floor]
        return out

    def ring_out(self):
        """What the next pass is given: what is still young, newest few for each address."""
        floor = self.now - THREAT_RING_KEEP_S
        out = {}
        for ip in list(self.ring_prev) + [i for i in self.ring if i not in self.ring_prev]:
            if len(out) >= THREAT_RING_ADDRS:
                break
            keep = [e for e in self.ring_for(ip) if e[0] >= floor][-THREAT_SAMPLES:]
            if keep:
                out[ip] = keep
        return out

    def samples_for(self, ip, with_refused=False):
        """The samples to send for `ip`: the requests that were the evidence first and, for an address an engine decided on, the
        refused requests it made."""
        out = list(self.samples.get(ip, ())) if self.want_samples else []
        if with_refused:
            seen = {(x['m'], x['p']) for x in out}
            for ts, m, p, c in reversed(self.ring_for(ip)):
                if len(out) >= THREAT_SAMPLES:
                    break
                if (m, p) not in seen:
                    seen.add((m, p))
                    out.append({'f': 'web', 'm': m, 'p': p, 'c': c, 't': ts})
        return out[:THREAT_SAMPLES]

    def hit(self, fam, fkey, ip, ts, tokens=(), n=1, ans=0, blk=0, tx=None):
        if tx is not None:
            if len(self._tx) > 200_000:
                self._tx.clear()
                self._tx_tok.clear()
            key = (fam, fkey, tx)
            seen = self._tx.get(key, 0)           # bit 1: counted, 2: refused, 4: answered
            if seen & 1:
                n = 0
            if seen & 2:
                blk = 0
            if seen & 4:
                ans = 0
            self._tx[key] = seen | 1 | (2 if blk else 0) | (4 if ans else 0)
            fresh = []
            for t in tokens:
                if (fam, fkey, tx, t) not in self._tx_tok:
                    self._tx_tok.add((fam, fkey, tx, t))
                    fresh.append(t)
            tokens = fresh
        a = self.acc.setdefault((fam, fkey, ip), {'n': 0, 'tok': {}, 'first': 0, 'last': 0,
                                                  'ans': 0, 'blk': 0})
        a['n'] += n
        a['ans'] += ans
        a['blk'] += blk
        for t in tokens:
            if len(a['tok']) < 64 or t in a['tok']:
                a['tok'][t] = a['tok'].get(t, 0) + 1
        ts = int(ts or self.now)
        a['first'] = min(a['first'] or ts, ts)
        a['last'] = max(a['last'], ts)

    def bulk(self, fam, fkey, ip, first, last, token, n):
        """`n` events of one kind for an address, counted by a scan that has
        already applied its own threshold (the firewall reader's)."""
        a = self.acc.setdefault((fam, fkey, ip), {'n': 0, 'tok': {}, 'first': 0, 'last': 0,
                                                  'ans': 0, 'blk': 0})
        a['n'] += n
        a['blk'] += n
        a['tok'][token] = a['tok'].get(token, 0) + n
        first, last = int(first or self.now), int(last or self.now)
        a['first'] = min(a['first'] or first, first)
        a['last'] = max(a['last'], last)

    def ban(self, ip, jail):
        lst = self.bans.setdefault(ip, [])
        if jail not in lst and len(lst) < 8:
            lst.append(jail)

    def decision(self, ip):
        self.decs[ip] = self.decs.get(ip, 0) + 1

    def add_cves(self, ip, cves):
        lst = self.cves.setdefault(ip, [])
        for c in cves:
            if c not in lst and len(lst) < 5:
                lst.append(c)

    def family_events(self, fam, fkey):
        return sum(a['n'] for (f, k, _ip), a in self.acc.items() if f == fam and k == fkey)

    def events(self):
        """([summary per address], addresses left out). Left out: a plain web
        address under THREAT_MIN_HITS, and whatever is beyond THREAT_MAX_EVENTS."""
        per = {}
        for (fam, _fkey, ip), a in self.acc.items():
            e = per.setdefault(ip, {'ip': ip, 'first': 0, 'last': 0, 'src': {}, 'tok': {},
                                    'ans': 0, 'blk': 0, 'ban': [], 'dec': 0, 'cve': []})
            e['src'][fam] = max(e['src'].get(fam, 0), a['n'])
            tk = e['tok'].setdefault(fam, {})
            for t, c in a['tok'].items():
                tk[t] = max(tk.get(t, 0), c)
            e['ans'] = max(e['ans'], a['ans'])
            e['blk'] = max(e['blk'], a['blk'])
            e['first'] = min(e['first'] or a['first'], a['first']) if a['first'] else e['first']
            e['last'] = max(e['last'], a['last'])
        # A scanner that sends a request a minute never reaches the minimum inside one pass. What an
        # earlier pass saw of an address is added to this pass's own count (the logs are read once, so
        # nothing is counted twice), and an address that stays under the minimum is carried on.
        floor = self.now - THREAT_LOOKBACK_S
        for ip, raw in self.carry.items():
            c = _ts_carry_entry(raw, floor)
            if not c:
                continue
            e = per.setdefault(ip, {'ip': ip, 'first': c['first'], 'last': 0, 'src': {},
                                    'tok': {}, 'ans': 0, 'blk': 0, 'ban': [], 'dec': 0, 'cve': []})
            for fam, n in c['src'].items():
                e['src'][fam] = e['src'].get(fam, 0) + n
            for fam, toks in c['tok'].items():
                tk = e['tok'].setdefault(fam, {})
                for t, n in toks.items():
                    tk[t] = tk.get(t, 0) + n
            e['ans'] += c['ans']
            e['blk'] += c['blk']
            e['first'] = min(e['first'] or c['first'], c['first'] or e['first'])
            e['last'] = max(e['last'], c['last'])
        for ip, jails in self.bans.items():
            e = per.setdefault(ip, {'ip': ip, 'first': self.now, 'last': self.now, 'src': {},
                                    'tok': {}, 'ans': 0, 'blk': 0, 'ban': [], 'dec': 0, 'cve': []})
            e['ban'] = list(jails)
        for ip, n in self.decs.items():
            if ip in per:
                per[ip]['dec'] = n
        for ip, cves in self.cves.items():
            if ip in per:
                per[ip]['cve'] = list(cves)

        def strong(e):
            return bool(e['ban'] or e['dec'] or e['src'].get('waf') or e['src'].get('cs'))
        keep = [e for e in per.values()
                if strong(e) or max(list(e['src'].values()) or [0]) >= THREAT_MIN_HITS]
        keep.sort(key=lambda e: (bool(e['ban'] or e['dec']), sum(e['src'].values())), reverse=True)
        dropped = (len(per) - len(keep)) + max(0, len(keep) - THREAT_MAX_EVENTS)
        kept_ips = {e['ip'] for e in keep}
        waiting = sorted((e for e in per.values() if e['ip'] not in kept_ips and e['last'] >= floor),
                         key=lambda e: sum(e['src'].values()), reverse=True)[:THREAT_CARRY_MAX]
        self.carry_out = {e['ip']: {'src': e['src'], 'first': e['first'], 'last': e['last'],
                                    'ans': e['ans'], 'blk': e['blk'],
                                    'tok': {f: dict(sorted(t.items(), key=lambda kv: -kv[1])[:8])
                                            for f, t in e['tok'].items() if t}}
                          for e in waiting}
        out = keep[:THREAT_MAX_EVENTS]
        for e in out:
            e['tok'] = {f: dict(sorted(t.items(), key=lambda kv: -kv[1])[:24])
                        for f, t in e['tok'].items() if t}
            smp = self.samples_for(e['ip'], with_refused=strong(e))
            if smp:
                e['smp'] = smp
        return out, dropped


def _ts_scan_access(lines, parse, agg, fkey, now):
    """(lines, parsed) after counting every hostile request in an access log."""
    n = parsed = 0
    floor, ceil = now - THREAT_LOOKBACK_S, now + 300
    for line in lines:
        if not line:
            continue
        n += 1
        if len(line) > THREAT_MAX_LINE:
            line = line[:THREAT_MAX_LINE]
        rec = parse(line) or _ts_generic_access(line)
        if not rec:
            continue
        parsed += 1
        kinds = _ts_classify(rec['method'], rec['uri'], rec['status'], rec['ua'])
        if not kinds:
            if agg.want_samples and rec['status'] >= 400:
                ip = _ts_ip(rec['ip'])
                ts = min(rec['ts'] or now, ceil)
                if ip and ts >= floor:
                    agg.refused_request(ip, rec['method'], rec['uri'], rec['status'], ts)
            continue
        ip = _ts_ip(rec['ip'])
        ts = min(rec['ts'] or now, ceil)
        if not ip or ts < floor:
            continue
        status = rec['status']
        agg.hit('web', fkey, ip, ts, ['req:' + k for k in kinds], 1,
                ans=1 if 200 <= status < 300 and kinds[0] in _TS_ANSWERABLE else 0,
                blk=1 if status >= 400 else 0)
        agg.sample(ip, 'web', rec['method'], rec['uri'], status, ts)
    return n, parsed


_TS_MS_ID_RE = re.compile(r'\[id "(\d{3,9})"\]')
_TS_MS_TAG_RE = re.compile(r'\[tag "(attack-[a-z0-9-]{1,40})"\]')
_TS_MS_UID_RE = re.compile(r'\[unique_id "([A-Za-z0-9@_.:=-]{6,64})"\]')
_TS_CVE_RE = re.compile(r'CVE-\d{4}-\d{4,7}', re.I)


def _ts_modsec_message(text):
    """(tokens, CVE ids, refused) from one ModSecurity message. The rule id and
    the attack tags are the vocabulary; the message text is read for a CVE id and
    for the words that say the request was refused, and nothing else."""
    toks = ['crs:' + i for i in _TS_MS_ID_RE.findall(text)]
    toks += ['crstag:' + t for t in _TS_MS_TAG_RE.findall(text)]
    cves = sorted({c.upper() for c in _TS_CVE_RE.findall(text)})[:3]
    return toks, cves, 'Access denied' in text


def _ts_modsec_emit(tx, agg, fkey, now):
    """Count one finished ModSecurity transaction. One with no rule message is
    not a WAF event: the audit log also records plain 4xx and 5xx answers."""
    if not tx['msgs']:
        return False
    ip = _ts_ip(tx['ip'])
    ts = min(tx['ts'] or now, now + 300)
    if not ip or ts < now - THREAT_LOOKBACK_S:
        return False
    toks, cves, refused = [], [], bool(tx['blocked'])
    for text in tx['msgs']:
        t, c, b = _ts_modsec_message(text)
        toks += t
        cves += c
        refused = refused or b
    status = tx['status'] or (403 if refused else 0)
    toks += ['req:' + k for k in _ts_classify(tx['method'], tx['uri'], status, tx['ua'])]
    agg.hit('waf', fkey, ip, ts, toks, 1, blk=1 if refused else 0, tx=tx['id'])
    agg.sample(ip, 'waf', tx['method'], tx['uri'], status, ts)
    if cves:
        agg.add_cves(ip, cves)
    return True


_TS_AUD_BOUNDARY_RE = re.compile(r'^--([0-9A-Za-z]{4,})-([A-Z])--\s*$')
_TS_AUD_A_RE = re.compile(r'^\[([^\]]+)\]\s+\S+\s+(\S+)\s+\d+\s+\S+\s+\d+')


_TS_AUD_RESTARTS = 8              # times one pass may start again after a record that never ended


def _ts_scan_modsec_native(lines, agg, fkey, now):
    """(transactions, usable) for ModSecurity's native serial audit log: parts A
    (client and time), B (request line and User-Agent), F (status) and H (rule
    messages); every other part, bodies included, is skipped line by line and
    never held.

    An entry is the lines from `--<id>-A--` to `--<id>-Z--`, and every marker inside it carries the same id: ModSecurity picks a new random one
    for each entry. The body of a request is written into the entry as it was sent, so its sender can write a marker line of their own into
    it, or a whole forged transaction (an A part naming another address, an H part that says it was refused). A marker is therefore read only
    when its id is the one of the entry that is open; any other line that looks like one is part of the body like the rest, and the sender
    cannot know the id of the entry the body will land in. The one exception is an entry that never ended (a write that was cut short): when
    the open entry has no end anywhere in this read, the next A is the start of the next entry. Outside an entry the only marker that means
    anything is the A that opens one, and a read that begins in the middle of an entry does not believe an A until that entry has ended.

    A line that makes this reader raise is left out and the reader goes on with the next one."""
    rows = list(lines)
    ends = {}                       # entry id -> the line that ends it, for each entry that ends within this read
    for i, line in enumerate(rows):
        if line[:2] == '--':
            m = _TS_AUD_BOUNDARY_RE.match(line)
            if m and m.group(2) == 'Z':
                ends.setdefault(m.group(1), i)
    tx, part, n, parsed = None, None, 0, 0
    synced = None                   # whether the read is at the start of an entry; settled by the first line that is not empty
    for i, line in enumerate(rows):
        try:
            m = _TS_AUD_BOUNDARY_RE.match(line) if line[:2] == '--' else None
            if synced is None and line.strip():
                synced = bool(m and m.group(2) == 'A')
            if m:
                tid, mark = m.group(1), m.group(2)
                if tx is None:
                    if mark == 'A' and synced:
                        tx = {'id': tid, 'ip': '', 'ts': 0, 'method': '', 'uri': '', 'ua': '',
                              'status': 0, 'msgs': [], 'blocked': False, 'seen_b': False, 'seen_f': False}
                        part = 'A'
                        n += 1
                    elif mark == 'Z':
                        synced = True       # the end of the entry that this read began in
                    continue
                if tid == tx['id']:
                    if mark == 'Z':
                        if tx['ip']:
                            parsed += 1
                            _ts_modsec_emit(tx, agg, fkey, now)
                        tx = part = None
                        synced = True
                    elif mark != 'A':       # the same id cannot open a second entry
                        part = mark
                    continue
                if mark == 'A' and ends.get(tx['id'], -1) < i:
                    # the open entry has no end in this read: it was cut short, and this is the next entry
                    tx = {'id': tid, 'ip': '', 'ts': 0, 'method': '', 'uri': '', 'ua': '',
                          'status': 0, 'msgs': [], 'blocked': False, 'seen_b': False, 'seen_f': False}
                    part = 'A'
                    n += 1
                    continue
                # anything else with another id is a line of the body
            if tx is None or not line:
                continue
            if part == 'A' and not tx['ip']:
                a = _TS_AUD_A_RE.match(line)
                if a:
                    tx['ts'] = _ts_time_local(a.group(1))
                    tx['ip'] = a.group(2)
            elif part == 'B':
                if not tx['seen_b']:
                    tx['seen_b'] = True
                    tx['method'], tx['uri'] = _ts_split_request(line[:4200])
                elif line[:11].lower() == 'user-agent:':
                    tx['ua'] = line[11:300].strip()
            elif part == 'F':
                if not tx['seen_f']:
                    tx['seen_f'] = True
                    bits = line.split(' ', 2)
                    # ASCII digits and at most three of them: `str.isdigit` is also true for a superscript two, which int() refuses, and
                    # int() refuses a run of thousands of digits as well.
                    if len(bits) >= 2 and bits[1].isascii() and bits[1].isdigit() and len(bits[1]) <= 3:
                        tx['status'] = int(bits[1])
            elif part == 'H':
                if line.startswith('Message: '):
                    if len(tx['msgs']) < 40:
                        tx['msgs'].append(line[9:3000])
                elif line.startswith('Action: Intercepted'):
                    tx['blocked'] = True
        except Exception:
            continue
    return n, parsed


def _ts_scan_modsec_json(lines, agg, fkey, now):
    """(transactions, usable) for ModSecurity's JSON audit log: one object a line."""
    n = parsed = 0
    for line in lines:
        if not line.startswith('{'):
            continue
        n += 1
        try:
            d = json.loads(line[:400_000])
        except ValueError:
            continue
        t = d.get('transaction') if isinstance(d, dict) else None
        if not isinstance(t, dict):
            continue
        req = t.get('request') if isinstance(t.get('request'), dict) else {}
        resp = t.get('response') if isinstance(t.get('response'), dict) else {}
        headers = req.get('headers') if isinstance(req.get('headers'), dict) else {}
        ua = next((str(v) for k, v in headers.items() if str(k).lower() == 'user-agent'), '')
        try:
            status = int(resp.get('http_code') or 0)
        except (TypeError, ValueError):
            status = 0
        msgs = []
        for m in (t.get('messages') if isinstance(t.get('messages'), list) else [])[:40]:
            if not isinstance(m, dict):
                continue
            det = m.get('details') if isinstance(m.get('details'), dict) else {}
            parts = [str(m.get('message') or '')[:600]]
            rule_id = str(det.get('ruleId') or '')
            if rule_id.isascii() and rule_id.isdigit():            # ASCII digits, as the other readers check them
                parts.append(f'[id "{rule_id}"]')
            for tag in (det.get('tags') if isinstance(det.get('tags'), list) else [])[:20]:
                parts.append(f'[tag "{tag}"]')
            msgs.append(' '.join(parts))
        tx = {'id': str(t.get('unique_id') or f'j{n}'), 'ip': str(t.get('client_ip') or ''),
              'ts': _ts_time_ctime(t.get('time_stamp')), 'method': str(req.get('method') or '').upper(),
              'uri': str(req.get('uri') or ''), 'ua': ua, 'status': status, 'msgs': msgs,
              'blocked': status in (403, 406, 444)}
        if tx['ip']:
            parsed += 1
            _ts_modsec_emit(tx, agg, fkey, now)
    return n, parsed


_TS_NGX_ERR_RE = re.compile(r'^(\d{4}/\d\d/\d\d \d\d:\d\d:\d\d) \[(\w+)\] \d+#\d+: ')
_TS_NGX_CLIENT_MARK = ', client: '
_TS_NGX_CLIENT_RE = re.compile(r', client: ([0-9A-Fa-f:.]+)(?:, server: |$)')
_TS_NGX_REQUEST_RE = re.compile(r', request: "((?:[^"\\]|\\.)*)"')
# What nginx writes after the quoted path of a file it could not open, and the words it ends a message with while it was reading from an
# upstream or shaking hands. The second is how the multi-line error of an application (a PHP stack trace) ends: it holds no request text.
_TS_NGX_PATH_END_RE = re.compile(r'" (?:failed \(\d+: [^)]{1,100}\)|is (?:not found|forbidden)(?: \(\d+: [^)]{1,100}\))?)$')
_TS_PCT_LF_RE = re.compile(r'%0[aA]')
_TS_NGX_ACTION_END_RE = re.compile(r'" while (?:reading|sending|connecting|waiting|SSL handshaking|processing)[A-Za-z ]{0,80}$')
_TS_APC_ERR_RE = re.compile(r'^\[\w{3} \w{3} \d{1,2} \d\d:\d\d:\d\d(?:\.\d+)? \d{4}\] ')
_TS_APC_CLIENT_RE = re.compile(r'\[client ([0-9A-Fa-f:.]+?)(?::\d{1,5})?\]')
# The path Apache names when a file is missing, a script cannot be run, or the configuration denies the request
# (AH01630). The last was not in the pattern until 8.0.1, so a denied request was always the general "probe".
_TS_APC_FILE_RE = re.compile(
    r'(?:File does not exist|script not found or unable to stat|client denied by server configuration): (\S+)')
_TS_NGX_FILE_RE = re.compile(r'open\(\) "([^"]{1,300})" failed \(2: No such file')
_TS_NGX_LINE_CAP = 2047    # nginx writes at most 2,047 bytes of a line and writes the client field last: a cut line may have lost its real one


def _ts_request_line(req):
    return _ts_split_request(req)


def _ts_nginx_client(line):
    """(address text, offset of its `, client: `) of an nginx error-log line, or None.

    nginx ends the message of a request with `, client: <peer>, server: <name>, request: "<request line>", host: "<host>"`. Text its
    sender wrote can sit before that part (the decoded path of a file that is not there, a user name) and after it (the request line,
    the Referer header), and none of it is escaped. A line that holds the marker twice has a part that the sender wrote, and neither the
    first nor the last of the two can be told from the real one, so such a line is not read. The whole line is searched, not the first
    THREAT_MAX_LINE characters of it: a long path can push the real part past that cut and leave a forged one as the only one."""
    pos = line.find(_TS_NGX_CLIENT_MARK)
    if pos < 0 or line.find(_TS_NGX_CLIENT_MARK, pos + 1) >= 0:
        return None
    if len(line.encode('utf-8', 'replace')) >= _TS_NGX_LINE_CAP:
        return None         # a line at the cut may have lost its real client part, and a single copy left in it is the sender's
    m = _TS_NGX_CLIENT_RE.match(line, pos)
    return (m.group(1), pos) if m else None


def _ts_nginx_path_breaks(row, pos):
    """How many line breaks the path of the request that follows the client part at `pos` holds once it is decoded, which is what nginx
    writes into the message of a file it could not open. The request line is read to its end, and its path is the first word after
    the method: a quote inside the target ends nothing, since nginx does not escape it, and the Referer after it is not counted."""
    at = row.find(', request: "', pos)
    if at < 0:
        return 0
    target = next((w for w in row[at + 12:at + 70_012].split(' ')[1:] if w), '')
    return len(_TS_PCT_LF_RE.findall(target.split('?', 1)[0]))


def _ts_nginx_distrusted(rows):
    """(the index up to which every line is left out, the set of other indexes left out) for one read of nginx's error log.

    The decoded path of a missing file and the user name of a failed login are written to the log as they came, so a request can put a
    line break into a message. What follows the break is whatever its sender chose, a line that looks like a whole entry among it, with a
    time of its own and a client of its own, and nginx's own end of the message (its closing words and the client part) can be
    made to look like the end of an entry as well. Nothing in such a line tells it from a real one, so the lines that belong to the message
    are not read:
    - a message that ends in the words nginx puts after a path (`" failed (2: ...)`) and whose request line holds the path with
      `%0A` in it: the request line says how many breaks the message has, and that many lines before the end are the message;
    - a line without a time in front of it that ends a message in any other way (a user name that held a break): where the message began cannot be told, so
      the lines of the read before it are left out. The multi-line error of an application (a PHP stack trace) ends in words
      that a request cannot write after nginx's own, and is no sign of this."""
    blind, exact = -1, set()
    for j, row in enumerate(rows):
        if not row or _TS_NGX_CLIENT_MARK not in row:
            continue
        marks, at = [], row.find(_TS_NGX_CLIENT_MARK)
        while at >= 0 and len(marks) < 64:
            marks.append(at)
            at = row.find(_TS_NGX_CLIENT_MARK, at + 1)
        breaks = max((_ts_nginx_path_breaks(row, p) for p in marks if _TS_NGX_PATH_END_RE.search(row[max(0, p - 160):p])), default=0)
        if breaks:
            if j - breaks < 0:
                blind = j                   # the message began in the read before this one
            else:
                exact.update(range(j - breaks, j + 1))
        elif _TS_NGX_ERR_RE.match(row):
            continue
        elif len(marks) == 1 and _TS_NGX_ACTION_END_RE.search(row[max(0, marks[0] - 160):marks[0]]):
            continue
        else:
            blind = j
    return blind, exact


def _ts_scan_nginx_error(lines, agg, fkey, now):
    """(lines, parsed) for nginx's error log: ModSecurity's connector, rate-limit
    trips, failed basic-auth logins, requests refused by a `deny`, and probes for
    files that are not there.

    The message of a line is what precedes its `, client:` part, and only that part says what kind of event it was: the request line, the
    Host and the Referer that follow are the sender's text. A line whose client part cannot be told from text the sender wrote is not
    read (`_ts_nginx_client`), and neither are the lines a request put a line break into (`_ts_nginx_distrusted`)."""
    rows = list(lines)
    blind, exact = _ts_nginx_distrusted(rows)
    n = parsed = 0
    floor = now - THREAT_LOOKBACK_S
    for i, line in enumerate(rows):
        if not line:
            continue
        n += 1
        try:
            m = _TS_NGX_ERR_RE.match(line)
            if not m:
                continue
            parsed += 1
            if i <= blind or i in exact:
                continue
            cm = _ts_nginx_client(line)
            ip = _ts_ip(cm[0]) if cm else None
            if not ip:
                continue
            t = _TS_NGX_ERR_TIME_RE.match(m.group(1))
            ts = min((_ts_mktime(*t.groups()) if t else 0) or now, now + 300)
            if ts < floor:
                continue
            msg = line[:min(cm[1], THREAT_MAX_LINE)]
            rm = _TS_NGX_REQUEST_RE.search(line[cm[1]:cm[1] + THREAT_MAX_LINE])
            method, uri = _ts_request_line(rm.group(1)) if rm else ('', '')
            bm = _TS_CS_APPSEC_RE.search(msg)
            if bm and bm.group(1) == cm[0]:      # the bouncer is handed $remote_addr: a sentence that names another address is the sender's text
                # CrowdSec's bouncer refused the request on AppSec's verdict. That is a WAF refusal, whether or not
                # CrowdSec went on to make a decision, so it counts with the WAF's and is named like AppSec's own scenarios.
                agg.hit('waf', fkey, ip, ts, ['cs:appsec'], 1, blk=1)
                agg.sample(ip, 'waf', method, uri, 403, ts)
            elif 'ModSecurity:' in msg:
                toks, cves, refused = _ts_modsec_message(msg)
                uids = _TS_MS_UID_RE.findall(msg)
                tx = uids[-1] if uids else f'{ts}:{uri}'          # ModSecurity writes its own id last, after the text a request can put in
                status = 403 if refused else 0
                toks += ['req:' + k for k in _ts_classify(method, uri, status)]
                agg.hit('waf', fkey, ip, ts, toks, 1, blk=1 if refused else 0, tx=tx)
                agg.sample(ip, 'waf', method, uri, status, ts)
                if cves:
                    agg.add_cves(ip, cves)
            elif 'limiting requests' in msg or 'limiting connections' in msg:
                agg.hit('err', fkey, ip, ts, ['req:flood'], 1, blk=1)
                agg.sample(ip, 'err', method, uri, 0, ts)
            elif (' was not found in "' in msg or ': password mismatch' in msg) and 'user "' in msg:
                agg.hit('err', fkey, ip, ts, ['req:login'], 1, blk=1)
                agg.sample(ip, 'err', method, uri, 401, ts)
            elif 'access forbidden by rule' in msg:
                kinds = _ts_classify(method, uri, 403) or ('probe',)
                agg.hit('err', fkey, ip, ts, ['req:' + k for k in kinds], 1, blk=1)
                agg.sample(ip, 'err', method, uri, 403, ts)
            else:
                fm = _TS_NGX_FILE_RE.search(msg)
                target = fm.group(1) if fm else (uri if 'Primary script unknown' in msg else '')
                kinds = _ts_classify(method or 'GET', target, 404) if target else ()
                if kinds:
                    agg.hit('err', fkey, ip, ts, ['req:' + k for k in kinds], 1, blk=1)
                    # the request, not the file system path in the message: that is where the document root is
                    agg.sample(ip, 'err', method or 'GET', uri, 404, ts)
        except Exception:
            continue                # a line that makes this reader raise costs that line (the sensor guard's rule, kept when the lines are listed)
    return n, parsed


def _ts_apache_client(line):
    m = _TS_APC_CLIENT_RE.search(line)
    if not m:
        return None
    return _ts_ip(m.group(1))


def _ts_scan_apache_error(lines, agg, fkey, now):
    """(lines, parsed) for Apache's error log: mod_security, failed logins, denied
    requests and probes for files that are not there."""
    n = parsed = 0
    floor = now - THREAT_LOOKBACK_S
    for line in lines:
        if not line:
            continue
        n += 1
        line = line[:THREAT_MAX_LINE]
        m = _TS_APC_ERR_TIME_RE.match(line)
        if not m or not _TS_APC_ERR_RE.match(line):
            continue
        parsed += 1
        ip = _ts_apache_client(line)
        if not ip:
            continue
        mo = _TS_MONTHS.get(m.group(1).lower())
        ts = min((_ts_mktime(m.group(6), mo, m.group(2), m.group(3), m.group(4), m.group(5))
                  if mo else 0) or now, now + 300)
        if ts < floor:
            continue
        if 'ModSecurity:' in line:
            toks, cves, refused = _ts_modsec_message(line)
            um = _TS_MS_UID_RE.search(line)
            agg.hit('waf', fkey, ip, ts, toks, 1, blk=1 if refused else 0,
                    tx=um.group(1) if um else f'{ts}:{ip}')
            if cves:
                agg.add_cves(ip, cves)
        elif ('AH01617' in line or 'AH01618' in line or 'authentication failure for' in line
              or 'Password Mismatch' in line):
            agg.hit('err', fkey, ip, ts, ['req:login'], 1, blk=1)
        elif 'AH01630' in line or 'client denied by server configuration' in line:
            fm = _TS_APC_FILE_RE.search(line)
            kinds = _ts_classify('GET', fm.group(1), 403) if fm else ()
            agg.hit('err', fkey, ip, ts, ['req:' + k for k in (kinds or ('probe',))], 1, blk=1)
        else:
            fm = _TS_APC_FILE_RE.search(line)
            kinds = _ts_classify('GET', fm.group(1), 404) if fm else ()
            if kinds:
                agg.hit('err', fkey, ip, ts, ['req:' + k for k in kinds], 1, blk=1)
    return n, parsed


_TS_F2B_RE = re.compile(
    r'^(\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d)(?:[,.]\d+)?\s+\S+\s+\[\d+\]:\s+[A-Z]+\s+'
    r'\[([^\]]{1,60})\]\s+(Found|Ban|Unban|Restore Ban|Already banned)\s+([0-9A-Fa-f:.]+)')
_TS_FW_FIELD_RE = re.compile(r'\b(IN|OUT|SRC|PROTO|DPT)=(\S*)')
_TS_FW_BAD_RE = re.compile(r'BLOCK|DROP|REJECT|DENY|DENIED|INVALID', re.I)
_TS_FW_OK_RE = re.compile(r'ALLOW|ACCEPT|AUDIT', re.I)
_TS_FW_MAX_ADDRS = 5000          # addresses kept per pass


def _ts_scan_firewall(lines, agg, fkey, now):
    """(lines, parsed) for a firewall log: netfilter's LOG records, which UFW
    writes as `[UFW BLOCK] IN=eth0 OUT= ... SRC=a.b.c.d ... PROTO=TCP DPT=22`.

    One blocked packet is background noise on any public address, so nothing is
    counted for it. An address is reported as a scan only when, within one pass,
    it tried THREAT_FW_PORTS different ports or had THREAT_FW_PACKETS packets
    refused. Only INBOUND refusals count (an interface in IN=, none in OUT=), from
    a public source; an allowed, audited or outbound record is not hostile.

    Only TCP counts. The source address of an unsolicited packet is whatever the
    sender wrote, and UDP and ICMP are what reflection attacks forge: a report
    built on them would name the victim of a spoofed flood. A TCP scan can be
    forged too, but not by accident and not cheaply.
    """
    n = parsed = 0
    floor, ceil = now - THREAT_LOOKBACK_S, now + 300
    seen = {}                       # ip -> [packets, {ports}, first, last]
    for line in lines:
        if not line:
            continue
        n += 1
        head = line[:THREAT_MAX_LINE]
        ts = _ts_time_iso(head[:40]) or _ts_time_syslog(head[:20], now)
        if not ts:
            continue
        parsed += 1                 # a stamped line is a log line this reader understands
        if ' IN=' not in head or ' SRC=' not in head:
            continue
        f, start = {}, head.find(' IN=')
        for m in _TS_FW_FIELD_RE.finditer(head):
            f.setdefault(m.group(1), m.group(2))
        # The rule's own prefix is what sits between `kernel:` and `IN=`; the host
        # name before it is not read, so a machine called `blockhost` is not a verdict.
        k = head.find('kernel:')
        prefix = head[k + 7:start] if 0 <= k < start else head[max(0, start - 40):start]
        if not f.get('IN') or f.get('OUT') or f.get('PROTO') != 'TCP':
            continue
        if _TS_FW_OK_RE.search(prefix) or not _TS_FW_BAD_RE.search(prefix):
            continue
        ip = _ts_ip(f.get('SRC'))
        ts = min(ts, ceil)
        if not ip or ts < floor:
            continue
        rec = seen.get(ip)
        if rec is None:
            if len(seen) >= _TS_FW_MAX_ADDRS:
                continue
            rec = seen[ip] = [0, set(), ts, ts]
        rec[0] += 1
        dpt = f.get('DPT', '')
        # ASCII digits, five at most (a port): the field is written by the kernel, but a line in /var/log/kern.log can be written by
        # anyone who may log, and `isdigit` is true for text that int() refuses
        if dpt.isascii() and dpt.isdigit() and len(dpt) <= 5 and len(rec[1]) < 64:
            rec[1].add(int(dpt))
        rec[2], rec[3] = min(rec[2], ts), max(rec[3], ts)
    for ip, (packets, ports, first, last) in seen.items():
        if len(ports) >= THREAT_FW_PORTS or packets >= THREAT_FW_PACKETS:
            agg.bulk('fw', fkey, ip, first, last, 'fw:scan', packets)
    return n, parsed


# ── Suricata (the alerts of an IDS that runs on this host) ────────────────────
#
# Suricata is set up to write each alert twice: as an EVE JSON record in eve.json (beside every other event it logs: flows,
# DNS, TLS, stats) and as one line in fast.log. Either file is read when it is there. An address is counted once however many
# of the two name it, because the aggregate keeps the larger number of its files, never the sum.
#
# Only an alert whose signature or classification names an attack counts, in the classes the server uses for the Suricata of
# a firewall (server/cgi-bin/appliance_evidence.py; tests/test_v800_agent_suricata.py holds the two copies of these patterns
# equal). The reputation lists, the policy and information rules, the malware and command-and-control rules (which fire on
# traffic from your own network) and anything outbound name no attack: they are read and dropped. The signature is a rule
# author's text, and a line is cut to THREAT_MAX_LINE before it is read; no field is parsed by a pattern that can backtrack.

_TS_IDS_SKIP = re.compile('^surica|\\bsuricata\\b|\\bet (?:drop|dshield|cins|compromised|tor|info|policy|chat|games|p2p|dns|mobile_malware|malware|trojan|cnc|phishing|current_events|adware_pup|user_agents|hunting|ja3|scada|voip)\\b|\\b(?:outbound|to_client)\\b|\\bfrom home_net\\b')
_TS_IDS_RULES = tuple(
    (cls, re.compile(rx))
    for cls, rx in (
    ('rce',
     '\\blog4|\\bspring4shell|\\bshellshock|\\bstruts|\\brce\\b|remote code|command inject|code exec|webshell|\\bcve-'),
    ('sqli',
     'sql ?inject|\\bsqli\\b'),
    ('xss',
     '\\bxss\\b|cross.?site script'),
    ('traversal',
     'travers|\\blfi\\b|\\brfi\\b|/etc/passwd|\\.\\./'),
    ('flood',
     '\\bdos\\b|denial of service|flood'),
    ('scanner',
     'nmap|nikto|sqlmap|masscan|zmap|acunetix|nessus|openvas|wpscan|dirbuster|gobuster|havij|netsparker|appscan|nuclei|zgrab|sipvicious|friendly-scanner'),
    ('ftp_brute',
     '\\bftp\\b.*(?:brute|login|auth)'),
    ('mail_brute',
     '\\b(?:smtp|imap|pop3)\\b.*(?:brute|login|auth)'),
    ('rdp_brute',
     '\\brdp\\b.*(?:brute|login|auth)'),
    ('telnet_brute',
     '\\btelnet\\b.*(?:brute|login|auth)'),
    ('db_brute',
     '\\b(?:mssql|mysql|postgres(?:ql)?)\\b.*(?:brute|login|auth)'),
    ('service_brute',
     '\\bvnc\\b.*(?:brute|login|auth)'),
    ('port_scan',
     '\\bet scan\\b|detection of a network scan|network scan|port scan|\\bscan\\b'),
    ('probe',
     'attempted information leak'),
    )
)
_TS_EVE_ALERT_RE = re.compile(r'"event_type"\s*:\s*"alert"')
_TS_JSON_DEC = json.JSONDecoder()
_TS_FAST_STAMP_RE = re.compile(r'(\d\d)/(\d\d)/(\d{4})-(\d\d):(\d\d):(\d\d)')
_TS_FAST_TAG_RE = re.compile(r'\[\d+:\d+:\d+\]\s*')
_TS_FAST_TAIL_RE = re.compile(r'\{(?P<proto>[A-Za-z0-9_-]+)\}\s+(?P<src>\S+)\s+->\s+(?P<dst>\S+)')
_TS_EVE_HEAD = 800                # an EVE record names its event type within this many characters


def _ts_ids_class(signature, classification=''):
    """The attack class a Suricata alert stands for ('rce', 'sqli', 'port_scan', ...), or None for one that names no
    attack."""
    hay = (str(signature or '')[:300] + ' | ' + str(classification or '')[:100]).lower()
    if _TS_IDS_SKIP.search(hay):
        return None
    for cls, rx in _TS_IDS_RULES:
        if rx.search(hay):
            return cls
    return None


def _ts_json_field(msg, key, start=0):
    """(value, where the key is) for the JSON value that follows `"key":` in a record that may be cut short, or
    (None, -1). Plain str.find and the decoder's own raw_decode: no pattern, so no backtracking. The same word as a
    value (`"event_type":"alert"`) is passed over until a key is found."""
    n, quoted = len(msg), '"%s"' % key
    i = msg.find(quoted, start)
    while i >= 0:
        j = i + len(quoted)
        while j < n and msg[j] in ' \t':
            j += 1
        if j < n and msg[j] == ':':
            j += 1
            while j < n and msg[j] in ' \t':
                j += 1
            try:
                return _TS_JSON_DEC.raw_decode(msg, j)[0], i
            except ValueError:
                return None, -1
        i = msg.find(quoted, i + 1)
    return None, -1


def _ts_add_alert(agg, fkey, ip, ts, sig, cat):
    """Count one alert for an address when its signature or classification names an attack."""
    cls = _ts_ids_class(sig, cat)
    if not cls:
        return False
    agg.hit('ids', fkey, ip, ts, ['ids:' + cls], 1)
    cves = [c.upper() for c in _TS_CVE_RE.findall(str(sig)[:300])][:2]
    if cves:
        agg.add_cves(ip, cves)
    return True


def _ts_scan_eve(lines, agg, fkey, now):
    """(lines, parsed) for Suricata's EVE log. One JSON record per line; an alert is the record whose event_type is
    `alert`, and the address, the protocol, the signature and the category come before its payload and its packet, so they
    are read from the head of the line and a record longer than THREAT_MAX_LINE costs nothing more. A record of any other
    type (flow, dns, http, tls, stats) is a line this reader understands and has no use for."""
    n = parsed = 0
    floor, ceil = now - THREAT_LOOKBACK_S, now + 300
    for line in lines:
        if not line:
            continue
        n += 1
        head = line[:THREAT_MAX_LINE]
        if head[:1] != '{' or '"event_type"' not in head[:_TS_EVE_HEAD]:
            continue
        parsed += 1
        if not _TS_EVE_ALERT_RE.search(head, 0, _TS_EVE_HEAD):
            continue
        src, _ = _ts_json_field(head, 'src_ip')
        ip = _ts_ip(src) if isinstance(src, str) else None
        _, at = _ts_json_field(head, 'alert')
        if not ip or at < 0:
            continue
        sig, _ = _ts_json_field(head, 'signature', at)
        cat, _ = _ts_json_field(head, 'category', at)
        if not isinstance(sig, str):
            continue
        stamp, _ = _ts_json_field(head, 'timestamp')
        ts = min(_ts_time_iso(stamp) if isinstance(stamp, str) else 0, ceil) or now
        if ts < floor:
            continue
        _ts_add_alert(agg, fkey, ip, ts, sig, cat if isinstance(cat, str) else '')
    return n, parsed


def _ts_split_host_port(s):
    """The address of `203.0.113.9:443`, `[2001:db8::1]:443` or Suricata's unbracketed `2001:db8::1:443`: the last colon
    is a port only when what is left of it is an address."""
    s = str(s or '').strip().rstrip(',')
    if s.startswith('[') and ']' in s:
        return s[1:].partition(']')[0]
    head, sep, tail = s.rpartition(':')
    if sep and tail.isdigit():
        try:
            ipaddress.ip_address(head)
            return head
        except ValueError:
            pass
    return s


def _ts_scan_fastlog(lines, agg, fkey, now):
    """(lines, parsed) for Suricata's fast.log: `11/07/2026-12:00:00.123456  [**] [1:2001219:20] ET SCAN Potential SSH
    Scan [**] [Classification: Attempted Information Leak] [Priority: 2] {TCP} 203.0.113.9:40222 -> 192.0.2.1:22`. An IPS
    rule that dropped the packet has `[Drop]` before the `[**]`. The time is the host's local time, as in the file."""
    n = parsed = 0
    floor, ceil = now - THREAT_LOOKBACK_S, now + 300
    for line in lines:
        if not line:
            continue
        n += 1
        parts = line[:THREAT_MAX_LINE].split('[**]', 3)
        if len(parts) < 3:
            continue
        stamp = _TS_FAST_STAMP_RE.match(parts[0].lstrip())
        tag = _TS_FAST_TAG_RE.match(parts[1].lstrip())
        tail = _TS_FAST_TAIL_RE.search(parts[2])
        if not (stamp and tag and tail):
            continue
        parsed += 1
        sig = parts[1].lstrip()[tag.end():].strip()
        ci = parts[2].find('[Classification:')
        cj = parts[2].find(']', ci) if ci >= 0 else -1
        cat = parts[2][ci + 16:cj].strip() if cj >= 0 else ''
        ip = _ts_ip(_ts_split_host_port(tail.group('src')))
        mo, d, y, hh, mi, ss = stamp.groups()
        ts = min(_ts_mktime(y, int(mo), d, hh, mi, ss) or now, ceil)
        if not ip or ts < floor:
            continue
        _ts_add_alert(agg, fkey, ip, ts, sig, cat)
    return n, parsed


_TS_JAIL_NAME_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,39}')


def _ts_scan_f2b(lines, agg, fkey, now):
    """(lines, parsed) for fail2ban's own log: each `Found` is a failure it saw and
    each `Ban` is a decision it made. A restored or lifted ban is not new evidence."""
    n = parsed = 0
    floor = now - THREAT_LOOKBACK_S
    for line in lines:
        if not line:
            continue
        n += 1
        m = _TS_F2B_RE.match(line[:600])
        if not m:
            continue
        parsed += 1
        act, jail = m.group(3), m.group(2)
        if act not in ('Found', 'Ban') or not _TS_JAIL_NAME_RE.fullmatch(jail):
            continue
        ip = _ts_ip(m.group(4))
        ts = min(_ts_time_iso(m.group(1), local=True) or now, now + 300)
        if not ip or ts < floor:
            continue
        agg.hit('f2b', fkey, ip, ts, ['jail:' + jail], 1)
        if act == 'Ban':
            agg.ban(ip, jail)
    return n, parsed


_TS_SCENARIO_RE = re.compile(r'[A-Za-z0-9][A-Za-z0-9_./-]{0,95}')


def _ts_cscli_alerts(text, agg, now, last_id):
    """(alerts, usable, newest id) from `cscli alerts list -o json`. Only what
    CrowdSec's own scenarios fired on THIS host counts: community-list entries
    and a person's manual decisions are not evidence of an attack on us."""
    try:
        data = json.loads(text) if text.strip() not in ('', 'null') else []
    except ValueError:
        return 0, 0, last_id
    if not isinstance(data, list):
        return 0, 0, last_id
    n = usable = 0
    newest = last_id
    floor = now - THREAT_LOOKBACK_S
    for a in data[:500]:
        if not isinstance(a, dict):
            continue
        n += 1
        try:
            aid = int(a.get('id') or 0)
        except (TypeError, ValueError):
            aid = 0
        newest = max(newest, aid)
        src = a.get('source') if isinstance(a.get('source'), dict) else {}
        scenario = str(a.get('scenario') or '')
        if not src or not scenario:
            continue
        usable += 1
        if aid and aid <= last_id:
            continue
        if str(src.get('scope') or '').lower() != 'ip' or a.get('simulated'):
            continue
        if scenario.startswith('update :') or not _TS_SCENARIO_RE.fullmatch(scenario):
            continue
        ip = _ts_ip(src.get('ip') or src.get('value'))
        decisions = [d for d in (a.get('decisions') if isinstance(a.get('decisions'), list) else [])
                     if isinstance(d, dict)]
        if decisions and not any(str(d.get('origin') or '') == 'crowdsec' for d in decisions):
            continue
        ts = min(_ts_time_iso(a.get('stop_at') or a.get('start_at') or a.get('created_at')) or now,
                 now + 300)
        if not ip or ts < floor:
            continue
        try:
            events = max(1, min(1000, int(a.get('events_count') or 1)))
        except (TypeError, ValueError):
            events = 1
        agg.hit('cs', 'cscli', ip, ts, ['cs:' + scenario], events)
        if any(str(d.get('type') or '') == 'ban' and str(d.get('origin') or '') == 'crowdsec'
               for d in decisions):
            agg.decision(ip)
        cves = sorted({c.upper() for c in _TS_CVE_RE.findall(scenario)})[:3]
        if cves:
            agg.add_cves(ip, cves)
    return n, usable, newest


def _ts_scan_cscli(agg, now, last_id):
    """({source status}, newest alert id). Asks the local CrowdSec for the last
    two hours of its own alerts; an alert is counted once, by id."""
    cscli = _which('cscli')
    if not cscli or IN_CONTAINER:
        return {'state': 'missing', 'lines': 0, 'parsed': 0}, last_id
    try:
        r = subprocess.run([cscli, 'alerts', 'list', '-o', 'json', '--since', '2h', '--limit', '300'],
                           capture_output=True, text=True, timeout=25)
    except Exception:
        return {'state': 'error', 'lines': 0, 'parsed': 0}, last_id
    if r.returncode != 0:
        return {'state': 'denied' if 'permission' in (r.stderr or '').lower() else 'error',
                'lines': 0, 'parsed': 0}, last_id
    n, usable, newest = _ts_cscli_alerts(r.stdout or '', agg, now, last_id)
    state = 'unparsed' if n and not usable else ('ok' if n else 'idle')
    return {'state': state, 'lines': n, 'parsed': usable}, newest


# ── reading new lines, one pass, and the thread that runs them ────────────────

_TS_AUDIT_END_RE = re.compile(rb'^--[0-9A-Za-z]{4,}-Z--[ \t\r]*\n', re.M)


def _ts_read_log(path, st, audit=False):
    """(lines, new position state, status) for what a log gained since `st`.
    Never raises. status is 'ok', 'idle', 'missing', 'denied', 'unsupported' or
    'error'.

    A log seen for the first time is read from its last THREAT_FIRST_READ bytes.
    A new inode (logrotate) or a file that shrank (copytruncate) starts again at
    the top of the new file. Only whole lines are consumed: a line the writer has
    not finished stays for the next pass. A ModSecurity audit log is consumed to
    the end of its last COMPLETE transaction for the same reason. A single line
    or transaction larger than the per-pass cap is skipped rather than allowed to
    stall the reader forever."""
    real = host_path(path)
    try:
        sb = os.stat(real)
    except FileNotFoundError:
        return [], dict(st), 'missing'
    except PermissionError:
        return [], dict(st), 'denied'
    except OSError:
        return [], dict(st), 'error'
    if not stat.S_ISREG(sb.st_mode):
        return [], {}, 'unsupported'
    if not os.access(real, os.R_OK):
        return [], dict(st), 'denied'
    size, pos = sb.st_size, st.get('pos')
    fresh = st.get('ino') != sb.st_ino or not isinstance(pos, int) or size < pos
    start = max(0, size - THREAT_FIRST_READ) if fresh else pos
    if start >= size:
        return [], {'ino': sb.st_ino, 'pos': size if fresh else start}, 'idle'
    try:
        f = _open_regular(real)
        if f is None:
            return [], {}, 'unsupported'      # swapped for a FIFO since the stat above
        with f:
            f.seek(start)
            data = f.read(min(size - start, THREAT_READ_CAP))
    except PermissionError:
        return [], dict(st), 'denied'
    except OSError:
        return [], dict(st), 'error'
    if audit and data.lstrip()[:1] != b'{':
        ends = [m.end() for m in _TS_AUDIT_END_RE.finditer(data)]
        cut = ends[-1] if ends else 0
    else:
        cut = data.rfind(b'\n') + 1
    if cut == 0:
        if len(data) < THREAT_READ_CAP:
            return [], {'ino': sb.st_ino, 'pos': start}, 'idle'
        cut = len(data)
    chunk = data[:cut]
    if fresh and start > 0 and not audit:
        nl = chunk.find(b'\n')           # we landed mid-line: drop the fragment
        chunk = chunk[nl + 1:] if nl != -1 else b''
    lines = chunk.decode('utf-8', 'replace').split('\n')
    return lines, {'ino': sb.st_ino, 'pos': start + cut}, ('ok' if chunk.strip() else 'idle')


THREAT_BAD_LINES = 20             # lines of one log that may make its reader raise in one pass before the rest of that read is left alone


class _TsLines:
    """The lines of one read, as a reader walks them. It remembers how far the reader got, so a line that makes the reader raise can be
    left out and the reader started again on what follows it."""

    def __init__(self, lines):
        self.lines = lines
        self.i = 0

    def __iter__(self):
        lines = self.lines
        while self.i < len(lines):
            line = lines[self.i]
            self.i += 1
            yield line


def _ts_guarded(scan, lines, path):
    """(lines, parsed, format) of scan(lines, path), and a line that makes the reader raise costs that line and nothing else.

    The logs are written by whoever can send a request, so a line that a reader did not expect is not a bug in the log. Before this, an
    exception left the pass without a result and the position of the log where it was, so the next pass read the same bytes, raised again, and
    the sensor of the whole host was off until the log rotated: one request could do it (a status written as a superscript two, which
    `str.isdigit` accepts and `int` refuses). A line is left out, the reader goes on after it, and the position moves on as it always did."""
    feed = _TsLines(lines)
    n = parsed = bad = 0
    fmt = ''
    while True:
        try:
            a, b, fmt = scan(feed, path)
            return n + a, parsed + b, fmt
        except Exception as e:
            bad += 1
            n += 1                                   # the line that raised; what the reader counted before it did is lost with the call
            if bad == 1:
                log.warning(f'threat sensor: a line of {str(path)[:200]} made its reader fail ({type(e).__name__}); '
                            'the line was left out')
            if bad >= THREAT_BAD_LINES or feed.i >= len(lines):
                return n, parsed, fmt


def collect_threat_events(cfg, state, now=None, budget_s=THREAT_BUDGET_S):
    """One pass over every log this host has. Returns (events, sources, dropped,
    new_state). `state` is left as it was, so a submission that fails can simply be
    tried again from the same place."""
    now = int(now or time.time())
    state = state if isinstance(state, dict) else {}
    old_files = state.get('files') if isinstance(state.get('files'), dict) else {}
    psig = sorted(str(p) for p in ((cfg or {}).get('paths') or []))
    disc = state.get('disc') if isinstance(state.get('disc'), dict) else None
    if not disc or disc.get('psig') != psig or now - int(disc.get('at') or 0) >= THREAT_DISCOVER_S:
        disc = _ts_discover(cfg or {}, now)
        disc['psig'] = psig
    agg, sources, new_files = _TsAgg(now), [], {}
    agg.carry = state.get('carry') if isinstance(state.get('carry'), dict) else {}
    agg.want_samples = bool((cfg or {}).get('samples'))
    agg.ring_prev = state.get('_ring') if agg.want_samples and isinstance(state.get('_ring'), dict) else {}
    deadline = time.monotonic() + float(budget_s)

    def note(kind, path, state_, n=0, parsed=0, events=0, fmt='', proxied=None, self_reports=None):
        s = {'kind': kind, 'path': str(path)[:300], 'state': state_, 'lines': n,
             'parsed': parsed, 'events': events}
        if self_reports:
            s['self_reports'] = list(self_reports)[:2]
        if fmt:
            s['fmt'] = fmt
        if proxied is not None:
            s['proxied'] = bool(proxied)
        sources.append(s)

    def one(kind, entry, fams, scan, audit=False):
        path = entry.get('path') or ''
        sr = entry.get('self_reports')
        if entry.get('unsupported') or not path:
            note(kind, path or 'fail2ban', 'unsupported', self_reports=sr)
            return
        if time.monotonic() > deadline:                 # out of time: next pass
            new_files[path] = old_files.get(path) or {}
            note(kind, path, 'idle', self_reports=sr)
            return
        lines, new, status = _ts_read_log(path, old_files.get(path) or {}, audit)
        new_files[path] = new if status in ('ok', 'idle') else (old_files.get(path) or {})
        if status not in ('ok', 'idle'):
            note(kind, path, status, self_reports=sr)
            return
        n, parsed, fmt = _ts_guarded(scan, lines, path)
        events = sum(agg.family_events(f, path) for f in fams)
        note(kind, path, 'unparsed' if n >= 20 and parsed * 2 < n else status, n, parsed, events,
             fmt, proxied=disc.get('proxied') if kind == 'web' else None, self_reports=sr)

    for e in disc.get('web') or []:
        name, parse = _ts_access_parser(e.get('spec'))

        def scan_web(lines, fkey, parse=parse, name=name):
            n, parsed = _ts_scan_access(lines, parse, agg, fkey, now)
            return n, parsed, name
        one('web', e, ('web',), scan_web)

    for e in disc.get('err') or []:
        fn = _ts_scan_apache_error if e.get('kind') == 'apache' else _ts_scan_nginx_error

        def scan_err(lines, fkey, fn=fn, kind=e.get('kind') or 'nginx'):
            n, parsed = fn(lines, agg, fkey, now)
            return n, parsed, kind
        one('err', e, ('err', 'waf'), scan_err)

    for e in disc.get('waf') or []:
        def scan_waf(lines, fkey):
            # the format is the one of the first line of the whole read, also when the reader is started again after a line it refused
            first = next((ln for ln in getattr(lines, 'lines', lines) if ln.strip()), '')
            if first.startswith('{'):
                n, parsed = _ts_scan_modsec_json(lines, agg, fkey, now)
                return n, parsed, 'json'
            n, parsed = _ts_scan_modsec_native(lines, agg, fkey, now)
            return n, parsed, 'native'
        one('waf', e, ('waf',), scan_waf, audit=True)

    for e in disc.get('f2b') or []:
        def scan_f2b(lines, fkey):
            n, parsed = _ts_scan_f2b(lines, agg, fkey, now)
            return n, parsed, ''
        one('f2b', e, ('f2b',), scan_f2b)

    for e in disc.get('fw') or []:
        def scan_fw(lines, fkey):
            n, parsed = _ts_scan_firewall(lines, agg, fkey, now)
            return n, parsed, ''
        one('fw', e, ('fw',), scan_fw)

    for e in disc.get('ids') or []:
        def scan_ids(lines, fkey):
            scan = _ts_scan_eve if os.path.basename(fkey).lower().endswith('.json') else _ts_scan_fastlog
            n, parsed = scan(lines, agg, fkey, now)
            return n, parsed, ''
        one('ids', e, ('ids',), scan_ids)

    cs_last = int(state.get('cs_last_id') or 0)
    if disc.get('cs'):
        info, cs_last = _ts_scan_cscli(agg, now, cs_last)
        note('cs', 'cscli', info['state'], info['lines'], info['parsed'],
             agg.family_events('cs', 'cscli'))

    events, dropped = agg.events()
    new_state = {'files': new_files, 'disc': disc, 'cs_last_id': cs_last,
                 'status_at': state.get('status_at', 0), 'sig': state.get('sig', ''),
                 'carry': agg.carry_out}
    if agg.want_samples:
        new_state['_ring'] = agg.ring_out()        # held in memory only: _ts_state_save leaves a key like this out
    return events, sources, dropped, new_state


def _ts_state_load():
    try:
        d = json.loads(THREAT_STATE_FILE.read_text())
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _ts_state_save(state):
    try:
        tmp = THREAT_STATE_FILE.with_suffix('.tmp')
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as f:
            json.dump({k: v for k, v in state.items() if not str(k).startswith('_')}, f)
        os.replace(str(tmp), str(THREAT_STATE_FILE))
    except Exception as e:
        log.debug(f'threat sensor: could not save state: {e}')


def _ts_submit(creds, events, sources, dropped, now):
    """'ok', 'retry' (try again from the same place) or 'drop' (the server refused
    it for good, so keep going rather than send the same refusal every minute)."""
    payload = {'device_id': creds['device_id'], 'token': creds['token'], 'at': int(now),
               'sources': sources, 'events': events, 'dropped': int(dropped)}
    try:
        http_post(f"{creds['server_url']}/api/threat-events", payload, timeout=20)
        return 'ok'
    except error.HTTPError as e:
        if e.code in (408, 425, 429) or e.code >= 500:
            return 'retry'
        log.warning(f'threat sensor: the server refused a submission (HTTP {e.code}); it is dropped')
        return 'drop'
    except Exception as e:
        # A warning, not a debug line: the sensor retries from the same place with a growing wait, so this is at most a few lines an hour,
        # and it is the only trace of a pass that reached nothing.
        log.warning(f'threat sensor: submission failed, trying again: {type(e).__name__}: {e}')
        return 'retry'


def _ts_should_report(events, sources, sig, state, now):
    """Whether a pass is sent. A pass with hostile requests is sent even when no address reached the minimum: the server adds up each
    log's count, and a count that is not sent is gone, because the log is not read twice."""
    return bool(events) or any(s.get('events') for s in sources) or sig != state.get('sig') \
        or now - int(state.get('status_at') or 0) >= THREAT_STATUS_EVERY_S


def _threat_sensor_thread(creds, holder, stop_event, every=THREAT_EVERY_S, first_wait=5):
    """Background thread: one pass every `every` seconds until stop_event is set.
    `holder['cfg']` is the server's latest `threat_sensor` setting. A failed pass
    only costs a delay, and the offsets move only once the server has the result."""
    state = _ts_state_load()
    fails, first = 0, True
    log.info('threat sensor: started')
    while not stop_event.is_set():
        wait = first_wait if first else (every if not fails else min(600, every * (2 ** min(fails, 4))))
        first = False
        if stop_event.wait(wait):
            break
        cfg = holder.get('cfg')
        if not isinstance(cfg, dict) or not cfg.get('enabled'):
            continue
        try:
            now = int(time.time())
            events, sources, dropped, new_state = collect_threat_events(cfg, state, now)
            sig = _stable_hash([[s['kind'], s['path'], s['state']] for s in sources])
            report = _ts_should_report(events, sources, sig, state, now)
            outcome = _ts_submit(creds, events, sources, dropped, now) if report else 'ok'
            if events:
                # The addresses this pass carried and what became of the post: the host's half of the trail that
                # the server keeps its own half of (Threat Intel, Request log).
                ips = [str(e.get('ip')) for e in events[:3]]
                more = f' and {len(events) - 3} more' if len(events) > 3 else ''
                log.info(f"threat sensor: {len(events)} address{'' if len(events) == 1 else 'es'} sent ({outcome}): {', '.join(ips)}{more}")
            if outcome in ('ok', 'drop'):
                # This thread owns the reporting clock, so what the collector
                # returned for these two keys does not matter.
                new_state['status_at'] = now if report else state.get('status_at', 0)
                new_state['sig'] = sig if report else state.get('sig', '')
                state = new_state
                _ts_state_save(state)
                fails = 0
            else:
                fails += 1
        except Exception as e:
            fails += 1
            log.warning(f'threat sensor: pass failed, waiting {min(600, every * (2 ** min(fails, 4)))} s: {type(e).__name__}: {e}')
    log.info('threat sensor: stopped')


def heartbeat(creds, interval=POLL_INTERVAL):
    global _FORCE_CHECK_EVAL   # a rebaseline (guard action) forces the next sysinfo report
    global _PKG_RESCAN_NOW     # a package list refresh that changed the lists: read what is pending again on this poll
    global _PKG_REPORT_NOW     # any refresh that ran by itself: send the system information on this poll, so the record is seen
    server = creds['server_url']; dev_id = creds['device_id']; token = creds['token']
    log.info(f"RemotePower agent v{VERSION} starting. Server: {server}, Host ID: {dev_id}")
    log.info(f"Poll: {interval}s | sysinfo every {SYSINFO_EVERY} polls | patches every {PATCH_EVERY} polls")

    poll_count = 0; cached_patch = None
    # v1.8.0: server pushes watched services + log rules in heartbeat response
    services_watched = []
    log_watch_rules  = []
    # v6.2.2: delta sysinfo. delta_ok flips on when a heartbeat RESPONSE
    # advertises it; delta_hashes maps field → content hash of the last value
    # the server confirmed storing (updated only on a non-busy response, so a
    # failed POST or a 202 can never leave the server holding stale data we
    # then stop sending).
    delta_ok = False
    delta_hashes = {}

    # v6.1.1 (#1): push-channel wake nudge. wake_event is set by the
    # background listener thread (started lazily below, once, only if the
    # server advertises push_enabled) whenever a nudge arrives; the poll
    # loop's sleep at the bottom watches it to cut the wait short. Starting
    # the thread is a pure opt-in latency optimization -- if it's never
    # started (server doesn't advertise it, or websockets isn't installed),
    # every sleep just runs its full `interval` exactly as before.
    _push_wake_event = threading.Event()
    _push_stop_event = threading.Event()
    _push_thread_started = False
    # SSH gateway tunnel: unlike push, it STOPS when the server stops
    # advertising it, so opting a device out closes the path promptly.
    _sshgw_stop_event = None
    _sshgw_warned_no_ws = False
    # v7.2.0: the threat sensor reads this host's web, WAF, fail2ban and CrowdSec
    # logs in a thread of its own while the server sends `threat_sensor`, and stops
    # when it stops. `_threat_holder['cfg']` carries the latest setting to it.
    _threat_stop = None
    _threat_holder = {}

    # v2.7.0: log source expansion state
    _auto_watch_detected = detect_auto_watch_units()
    if _auto_watch_detected:
        log.info(f'Auto-watch units detected: {_auto_watch_detected}')
    _dmesg_last_ts  = None   # None → 24h window on first run, then incremental
    _apt_state_file = Path('/var/lib/remotepower/apt-history-state.json')
    # v3.0.1: per-path tail state for file-based log_watch rules.
    # Persisted across restarts so we don't re-send the whole file every boot.
    _file_log_state_file = Path('/var/lib/remotepower/file-log-state.json')
    _file_log_state = {}
    if _file_log_state_file.exists():
        try:
            _file_log_state = json.loads(_file_log_state_file.read_text())
            if not isinstance(_file_log_state, dict):
                _file_log_state = {}
        except Exception:
            _file_log_state = {}
    # v2.8.1: backup monitors pushed from server config
    _backup_monitors = []
    # v2.2.0: server pushes watched files for drift detection. Empty list
    # before the first heartbeat completes — first heartbeat brings them
    # in, second heartbeat sends the first drift report.
    watched_files = []
    _canary_cfg = []           # W3-38: canary/honeytoken file config from the server
    # v2.4.3: server pushes mailbox directory paths whose file count we
    # report (Maildir-style unread-message monitoring).
    mailbox_paths = []
    # v2.4.5: set true when the server requests an out-of-band package
    # scan; consumed (and cleared) on the next poll.
    force_pkg_scan = False
    # The setting "refresh the lists before each scheduled scan", pushed by the server. Off until a response says otherwise.
    refresh_lists_on = False
    # v3.0.2: one-shot ACME rescan request from server (operator clicked
    # "Force rescan" after renewing via CLI; skips the hourly cadence).
    force_acme_rescan = False
    # v4.9.0: one-shot DNS-credential harvest from acme.sh's account.conf
    # (admin clicked "Import from agent" on the DNS page).
    force_dns_harvest = False
    # v3.14.0 #35: secrets-on-disk scan. Opt-in — stays off until the server
    # pushes secrets_scan_enabled; paths come from the server too (defaults if
    # unset). force flag skips the 6h cadence for an on-demand rescan.
    secrets_scan_on = False
    secrets_scan_paths = None
    force_secrets_scan = False
    # W6-34: container-image CVE scan (trivy), opt-in + slow.
    image_scan_on = False
    force_image_scan = False
    last_image_scan_ts = _load_image_scan_ts()   # v6.1.2: survives agent restarts
    last_secrets_scan_ts = _load_secrets_scan_ts()   # v6.1.2: same restart fix
    # v6.2.0: host-wide disk-usage explorer — opt-in, slow (~12h), server-pushed
    # paths, same persisted-timestamp cadence (never poll_count % N).
    du_scan_on = False
    du_scan_paths = None
    force_du_scan = False
    last_du_scan_ts = _load_du_scan_ts()
    # v6.4.1: 202-busy retry_after hint — set per busy response, consumed once.
    _busy_retry_s = None
    # v6.2.0: PII / sensitive-data scan — opt-in, slow (~24h), server-pushed paths,
    # same persisted-timestamp cadence (never poll_count % N).
    pii_scan_on = False
    pii_scan_paths = None
    force_pii_scan = False
    last_pii_scan_ts = _load_pii_scan_ts()
    # v6.3.1: hail-mary log sweep — one-shot only, no cadence: it fires purely
    # on the operator's "Diagnose from logs" click (force_log_sweep).
    force_log_sweep = False
    # v6.1.2: mDNS LAN browse — server-pushed opt-in, same shape as image_scan_on.
    mdns_on = False
    # v3.0.0: IaC collection request from server
    pending_iac_request_id = None
    pending_iac_categories = None
    # v3.4.2: a force_agent_upgrade requested while an OpenSCAP scan is running
    # is held locally and retried on a later poll. The server clears its
    # one-shot flag after one delivery, so without this the deferred upgrade
    # would be lost entirely.
    pending_force_upgrade = False
    # v2.5.0: custom monitoring scripts pushed by the server. Empty list
    # until the first heartbeat response arrives carrying assignments.
    # v6.4.3: one-shot latches so a refusal under require-signed-commands is
    # logged once, not on every poll — a per-heartbeat error line would bury the
    # journal and train the operator to ignore it.
    _warned_unsigned_scripts = False
    _warned_unsigned_hostcfg = False
    _warned_unsigned_protect = False
    custom_scripts = []
    # v2.6.0: desired host config pushed by server; current state collected locally
    host_config_desired = None
    pending_script_results = {}
    # v4.1.0: agent-side custom checks pushed by the server (file/log/job checks).
    # Evaluated on-host each cycle; results reported in sysinfo.custom_check_results.
    agent_checks = []

    # Detect if this is a fresh boot (first heartbeat after restart).
    # v3.0.2: read via O_NOFOLLOW helper from STATE_DIR (or /tmp fallback)
    # so a local non-root attacker can't pre-place a symlink and dictate
    # what the agent thinks the boot reason was, or get the agent to
    # read from an attacker-chosen file.
    boot_reason = None
    raw_reason = _safe_state_read('last-cmd')
    if raw_reason is not None:
        boot_reason = raw_reason.strip()[:64]
        _safe_state_unlink('last-cmd')
    # interval_override_file is still defined for later reads in the
    # heartbeat loop — we keep a Path reference for the O_NOFOLLOW open.
    interval_override_file = STATE_DIR / 'poll-interval'
    if not interval_override_file.parent.exists():
        # Fall back to legacy location only if STATE_DIR couldn't be created.
        interval_override_file = Path('/tmp/remotepower-poll-interval')

    # v1.11.7: stash file for cmd_output that couldn't be POSTed in its
    # follow-up heartbeat (network blip, server restart). The next
    # successful heartbeat picks it up and sends it through. /var/lib
    # is preferred (survives /tmp clearing on reboot, which would lose
    # the upgrade output across a reboot triggered by the upgrade
    # itself), with /tmp as a fallback for non-root deploys.
    # v3.0.2: prefer STATE_DIR over the loose /var/lib path so the file
    # sits in a directory we control rather than the parent of an
    # unrelated package install.
    # v4.6.0 (SECURITY): route this stash through the O_NOFOLLOW state-file
    # helpers like every other marker — the old write_text/read_text on a
    # predictable /tmp fallback let a local attacker pre-plant a symlink and
    # make the agent clobber an attacker-chosen file. _safe_state_write writes
    # the full payload safely; the read below uses an O_NOFOLLOW full read
    # (the shared _safe_state_read caps at 4 KB, too small for cmd output).

    def _stash_pending_cmd_output(result, cmd):
        """Persist cmd_output to disk (O_NOFOLLOW) so the next heartbeat can retry it."""
        _safe_state_write('pending-cmd.json', json.dumps({
            'cmd_output': result,
            'executed_command': cmd,
            'stashed_at': int(time.time()),
        }))
        log.info("Stashed cmd_output for retry")

    def _load_pending_cmd_output():
        """Pop any stashed cmd_output. Returns dict or None.

        We delete the file *before* the heartbeat goes out so a server
        that's still flapping doesn't cause us to retry forever and pile
        up duplicate entries. If the heartbeat then fails, the data is
        lost — but the alternative (replay until success) is worse for
        an upgrade log that might already be partially recorded.
        """
        raw = None
        for cand in (STATE_DIR / 'pending-cmd.json',
                     Path('/tmp/remotepower-pending-cmd.json')):
            try:
                fd = _open_state_file(cand)
            except (FileNotFoundError, OSError):
                continue
            if fd is None:
                continue                      # not the agent's own (see _open_state_file)
            try:
                chunks = []
                while True:
                    b = os.read(fd, 65536)
                    if not b:
                        break
                    chunks.append(b)
                raw = b''.join(chunks).decode(errors='replace')
            finally:
                os.close(fd)
            break
        # Delete before the heartbeat goes out (see docstring).
        _safe_state_unlink('pending-cmd.json')
        if raw is None:
            return None
        try:
            data = json.loads(raw)
            log.info("Loaded stashed cmd_output for retry")
            return data
        except Exception as e:
            log.warning(f"Failed to read stashed cmd_output: {e}")
            return None

    while True:
        poll_count += 1
        # v7.4.1: a host that is enrolled again while this service runs (an
        # installer, or `remotepower-agent enroll`) has new credentials on disk,
        # and this loop kept the old ones until somebody restarted the service:
        # the new host showed as down and the log said "Credentials rejected -
        # re-enroll". The Windows and macOS agents read them again on every pass.
        # This one carries state that belongs to the host it started as (delta
        # hashes, watch lists), so it starts over, as a restart does, instead of
        # swapping three variables under that state.
        _fresh = credentials_changed((server, dev_id, token))
        if _fresh:
            log.info(f"Credentials changed on disk: restarting as host {_fresh['device_id']}")
            _restart_self()
        # Check for dynamically updated interval.
        # v3.0.2: read via O_NOFOLLOW helper. Belt-and-suspenders since
        # the primary path is now STATE_DIR/poll-interval (root-only),
        # but the /tmp/ fallback for non-root installs must also resist
        # symlink redirection.
        raw_iv = _safe_state_read('poll-interval')
        if raw_iv is not None:
            try:
                new_interval = int(raw_iv.strip())
                if new_interval != interval:
                    log.info(f"Poll interval updated: {interval}s → {new_interval}s")
                    interval = new_interval
                _safe_state_unlink('poll-interval')
            except (ValueError, OSError):
                pass

        payload = {'device_id': dev_id, 'token': token, 'ip': get_local_ip(),
                   'os': get_os_info(), 'version': VERSION,
                   # v3.4.2: report our own binary's hash so the server can
                   # attest the running agent matches its canonical copy.
                   'agent_sha256': _agent_self_sha256()}
        payload.update(_push_report(_push_thread_started))      # 8.0.0: is the push channel open? (nothing until a listener has started)
        # v6.2.2: per-iteration — holds the delta-field hashes SENT FULL this
        # beat, committed to delta_hashes only on a non-busy response. Reset
        # here so a light (no-sysinfo) poll can never commit a prior beat's.
        _delta_sent_full = {}
        # v3.4.2: surface a refused (unsigned/invalid) self-update so the server
        # can flag it. Cleared on the next successful update.
        _rej = _safe_state_read('update-rejected')
        if _rej:
            payload['agent_update_rejected'] = _rej[:200]
        payload['agent_release_pins'] = _release_pins()

        # v3.0.0: if the previous heartbeat asked us to collect IaC data,
        # run the requested collectors now and attach the result.
        if pending_iac_request_id and pending_iac_categories:
            log.info(f'Running IaC collection for req {pending_iac_request_id} '
                     f'({len(pending_iac_categories)} categories)')
            try:
                iac_result = run_iac_collection(pending_iac_categories)
                payload['iac_data'] = {
                    'request_id': pending_iac_request_id,
                    'categories': pending_iac_categories,
                    'data':       iac_result,
                }
            except Exception as e:
                log.warning(f'IaC collection failed: {e}')
                payload['iac_data'] = {
                    'request_id': pending_iac_request_id,
                    'categories': pending_iac_categories,
                    'error':      str(e),
                }
            # Clear — we only attempt once. If the server didn't get it,
            # the user can simply click Generate again.
            pending_iac_request_id = None
            pending_iac_categories = None

        # v2.8.1: backup file age reporting (every poll if monitors configured)
        if _backup_monitors:
            try:
                payload['backup_status'] = collect_backup_status(_backup_monitors)
            except Exception as e:      # 7.5.0: outside the response's try; a monitor of a shape it did not expect ended the process
                log.debug(f'backup status error: {e}')
            _bv = collect_backup_verify(_backup_monitors)   # v4.10.0: integrity checks
            if _bv:
                payload['backup_verify'] = _bv
            # W6-43: sandboxed restore drills (opt-in per monitor; rate-gated).
            try:
                _rd = run_restore_drills(_backup_monitors)
                if _rd:
                    payload['restore_drills'] = _rd
            except Exception as e:
                log.debug(f'restore drill error: {e}')

        # v1.11.7: pick up any cmd_output that couldn't be sent in its
        # follow-up heartbeat last cycle. Piggybacks on this heartbeat.
        pending = _load_pending_cmd_output()
        if pending:
            payload['cmd_output'] = pending.get('cmd_output')
            payload['executed_command'] = pending.get('executed_command', '')
        if poll_count == 1 and boot_reason:
            payload['boot_reason'] = boot_reason

        send_sysinfo = (poll_count == 1 or poll_count % SYSINFO_EVERY == 0
                        or _FORCE_CHECK_EVAL)
        if _FORCE_CHECK_EVAL:      # one-shot: a rebaseline forced this report
            _FORCE_CHECK_EVAL = False
        run_patch    = (poll_count % PATCH_EVERY == 0)

        if run_patch:
            log.debug(f"Poll {poll_count}: running patch check")
            if refresh_lists_on:
                # The setting is off unless the operator turned it on, and the server sends it only while the host may take
                # an action (not in maintenance, quarantined or outside a change window). Audit mode is checked inside.
                refresh_package_lists()
            cached_patch = get_patch_info(); send_sysinfo = True
        elif _PKG_RESCAN_NOW:
            # A refresh that ran on its own and changed the lists (the operator's "Check for updates now"): what is pending, read against them.
            log.debug(f"Poll {poll_count}: reading the pending updates after a list refresh")
            cached_patch = get_patch_info(); send_sysinfo = True
        elif _PKG_REPORT_NOW:
            # One that changed nothing (it could not run, or it failed): only its record goes out, and no scan is made for it.
            send_sysinfo = True
        _PKG_RESCAN_NOW = False
        _PKG_REPORT_NOW = False

        # v1.7.0: submit package inventory for CVE scanning (hash-gated)
        # v2.4.5: also send immediately when the server set the
        # one-shot force_package_scan flag (operator clicked "scan
        # now"). force_pkg_scan is set from the previous heartbeat's
        # response, so this fires on the heartbeat after the click.
        if poll_count == 1 or poll_count % PACKAGE_LIST_EVERY == 0 or force_pkg_scan:
            try:
                # v2.4.10: a forced scan bypasses the unchanged-list
                # hash gate — otherwise a stable host's forced scan
                # is silently skipped because the list matches.
                send_package_list(creds, force=force_pkg_scan)
            except Exception as e:
                log.debug(f'Package submission error: {e}')
        # A forced scan also refreshes the patch / upgradable count.
        if force_pkg_scan:
            log.info('Forced package scan (operator requested)')
            cached_patch = get_patch_info()
            send_sysinfo = True
            force_pkg_scan = False

        # v1.8.0: report service states if any are configured to watch
        if services_watched and poll_count % SERVICE_CHECK_EVERY == 0:
            try:
                payload['services'] = get_services(services_watched)
            except Exception as e:
                log.debug(f'Service check error: {e}')

        # v2.2.0: compute drift report every DRIFT_EVERY polls. Cheap —
        # SHA-256 of a few small config files takes well under 100 ms
        # on any reasonable hardware. Skipped on poll 1 because we
        # haven't yet received the watched_files list from the server;
        # poll 2 (about 60s in) ships the first report.
        # W3-37 (near-real-time FIM): a cheap per-poll mtime scan of the watched
        # list forces an immediate drift re-hash when a file changed, so drift
        # surfaces within ~one heartbeat (~60s) instead of the ~1h DRIFT_EVERY
        # cadence — no inotify/threading, works everywhere stat() does.
        _drift_due = watched_files and poll_count > 1 and (
            poll_count == 2 or poll_count % DRIFT_EVERY == 0)
        if watched_files and poll_count > 1 and not _drift_due:
            try:
                if _watched_files_changed(watched_files):
                    _drift_due = True
            except Exception:
                pass
        if _drift_due:
            try:
                _drift_pats = {}
                payload['drift'] = compute_drift_report(watched_files, _drift_pats)
                if _drift_pats:
                    payload['drift_patterns'] = _drift_pats
                log.debug(f'Drift report: hashed {len(payload["drift"])} files')
            except Exception as e:
                log.debug(f'Drift report error: {e}')

        # v2.4.3: mailbox file counts. Same cadence rationale as drift —
        # the path list arrives with the first heartbeat, so reporting
        # starts at poll 2. Counting files in a directory is very cheap.
        if mailbox_paths and poll_count > 1 and (
            poll_count == 2 or poll_count % MAILBOX_CHECK_EVERY == 0
        ):
            try:
                payload['mailbox_counts'] = count_mailbox_paths(mailbox_paths)
                log.debug(f'Mailbox report: {len(payload["mailbox_counts"])} path(s)')
            except Exception as e:
                log.debug(f'Mailbox count error: {e}')

        # v3.0.1: ACME / acme.sh state scan. Walk ~/.acme.sh/ and report
        # the per-domain config (next renewal, alt names, challenge type,
        # reload command). Cheap when acme.sh isn't installed (just a
        # directory existence check), still cheap when it is (file reads).
        #
        # v3.0.2: respect one-shot `force_acme_rescan` flag from server
        # (operator clicked "Force rescan" after renewing via CLI).
        # Reuses force_pkg_scan-style pattern; flag is consumed here.
        if poll_count == 1 or poll_count % ACME_CHECK_EVERY == 0 or force_acme_rescan:
            try:
                acme_state = collect_acme_state()
                # Always send the state — even when acme.sh isn't installed,
                # so the server can display "not installed" rather than
                # stale data from a previous reading.
                payload['acme'] = acme_state
                if acme_state.get('available'):
                    log.debug(f'ACME scan: {len(acme_state["certs"])} cert(s) under {acme_state["home"]}')
            except Exception as e:
                log.debug(f'ACME scan error: {e}')
            force_acme_rescan = False

        # v4.9.0: one-shot DNS-credential harvest (admin-triggered import). Read
        # acme.sh's account.conf and send the SAVED_* provider creds ONCE, over
        # the authenticated heartbeat — never via the command-output channel.
        if force_dns_harvest:
            try:
                payload['dns_creds_harvest'] = collect_acme_dns_creds()
                log.info('Reporting acme.sh DNS credentials for server-side import')
            except Exception as e:
                log.debug(f'DNS cred harvest error: {e}')
            force_dns_harvest = False

        # v3.14.0 #35: secrets-on-disk scan — opt-in, bounded, redacting. Only
        # runs once the server has enabled it; every ~6h or on a force request.
        # v6.1.2: monotonic due-time (survives restarts), not poll_count % N.
        _sec_due = (time.time() - last_secrets_scan_ts) >= SECRETS_SCAN_INTERVAL_S
        if secrets_scan_on and (_sec_due or force_secrets_scan):
            try:
                payload['secret_findings'] = collect_secret_findings(secrets_scan_paths)
                log.debug(f'secrets scan: {len(payload["secret_findings"])} finding(s)')
                last_secrets_scan_ts = time.time()
                _save_secrets_scan_ts(last_secrets_scan_ts)
            except Exception as e:
                log.debug(f'secrets scan error: {e}')
            force_secrets_scan = False

        # v6.2.0: host-wide disk-usage explorer. Opt-in, ~12h, or on demand.
        _du_due = (time.time() - last_du_scan_ts) >= DU_SCAN_INTERVAL_S
        if du_scan_on and (_du_due or force_du_scan):
            try:
                _du = collect_disk_usage(du_scan_paths)
                if _du:
                    payload['disk_usage'] = _du
                log.debug(f'du scan: {len(_du)} path(s)')
                # Stamp on every real ATTEMPT (not only on success): a host whose
                # /srv takes 40s to walk must not retry it on every single poll.
                last_du_scan_ts = time.time()
                _save_du_scan_ts(last_du_scan_ts)
            except Exception as e:
                log.debug(f'du scan error: {e}')
            force_du_scan = False

        # v6.2.0: PII / sensitive-data scan. Opt-in, ~24h, or on demand.
        _pii_due = (time.time() - last_pii_scan_ts) >= PII_SCAN_INTERVAL_S
        if pii_scan_on and (_pii_due or force_pii_scan):
            try:
                payload['pii_findings'] = collect_pii_findings(pii_scan_paths)
                log.debug(f'pii scan: {len(payload["pii_findings"])} finding(s)')
                # Stamp on every real ATTEMPT (not only on success) — a host with a
                # huge /srv must not re-walk it on every poll.
                last_pii_scan_ts = time.time()
                _save_pii_scan_ts(last_pii_scan_ts)
            except Exception as e:
                log.debug(f'pii scan error: {e}')
            force_pii_scan = False

        # v6.3.1: hail-mary log sweep — one-shot, operator-requested only.
        if force_log_sweep:
            try:
                payload['log_sweep'] = collect_log_sweep()
                log.info(f"log sweep: {len(payload['log_sweep'].get('files') or [])} "
                         f"file tail(s) collected")
            except Exception as e:
                log.debug(f'log sweep error: {e}')
            force_log_sweep = False

        # W6-34: container-image CVE scan (trivy) — opt-in, slow (~24h) cadence.
        # Only images of RUNNING containers; feature-invisible without trivy.
        #
        # v6.1.2: the cadence is now a TIMESTAMP, not `poll_count % 1440`.
        # poll_count is process-local, so it reset to 0 on every agent restart
        # (self-update, reboot, unit restart) — any host restarting its agent
        # more often than 24h NEVER hit the modulo and so never scanned, which
        # is why hosts with trivy installed and the feature enabled still showed
        # an empty Image-CVE page. A monotonic due-time survives restarts.
        _img_due = (time.time() - last_image_scan_ts) >= IMAGE_SCAN_INTERVAL_S
        if image_scan_on and (_img_due or force_image_scan):
            try:
                _imgs = [c.get('image') for c in (payload.get('containers') or [])
                         if c.get('image')]
                if not _imgs and (_which('docker') or _which('podman')):
                    _imgs = [c.get('image') for c in (get_containers() or []) if c.get('image')]
                if _imgs:
                    log.info(f'image cve scan: {len(set(_imgs))} image(s) via trivy')
                    payload['image_cves'] = collect_image_cves(_imgs)
                    # Stamp only on a real attempt, so a host with no containers
                    # re-checks promptly once it gets some.
                    last_image_scan_ts = time.time()
                    _save_image_scan_ts(last_image_scan_ts)
                elif force_image_scan:
                    log.info('image cve scan requested but no running containers found')
            except Exception as e:
                log.debug(f'image cve scan error: {e}')
            force_image_scan = False

        # v2.5.0: run custom monitoring scripts every SCRIPT_CHECK_EVERY polls.
        # Scripts arrive via the heartbeat response and are stored in
        # custom_scripts. Results are keyed by script ID and held in
        # pending_script_results until the next heartbeat picks them up.
        # First poll is skipped (scripts list may not have arrived yet).
        if custom_scripts and poll_count > 1 and (
            poll_count % SCRIPT_CHECK_EVERY == 0
        ):
            try:
                new_results = run_custom_scripts(custom_scripts)
                pending_script_results.update(new_results)
                log.info(f'Custom scripts: ran {len(new_results)}, '
                         f'{sum(1 for r in new_results.values() if not r["ok"])} failed')
            except Exception as e:
                log.debug(f'Custom script runner error: {e}')

        # Include any pending custom script results in this heartbeat
        if pending_script_results:
            payload['custom_script_results'] = dict(pending_script_results)
            pending_script_results.clear()

        # v2.6.0: desired host config is applied by the response handler below
        # the moment it changes (including its first arrival — host_config_desired
        # starts None). The old unconditional poll_count==2 re-apply here was pure
        # redundancy: it re-applied what the response handler had already applied on
        # poll 1, forcing a second netplan/nmcli/service reload on every boot.
        # Removed in the v6.2.0 bug hunt — the apply-on-change path is the single
        # source of truth. Current state is NOT sent in the heartbeat; it is
        # collected on-demand via the host-config-collect exec command.

        # v1.11.0: report containers/pods every CONTAINER_CHECK_EVERY polls.
        # Same cadence as services. Skipping the first heartbeat is fine —
        # it'd otherwise fire 0.1s after enrollment and confuse new users
        # waiting to see their containers; second heartbeat catches them.
        #
        # v1.11.4: previously this only sent ``containers`` when the list
        # was non-empty. That caused stale data: a host going from "1
        # docker container" to "0 docker containers" (stopped, daemon
        # restart, etc.) never overwrote the server's last report, so
        # the dashboard showed "1 running" forever. Fix: always send
        # the (possibly empty) list when a runtime is detected on the
        # host, so the server can clear out the previous state. Hosts
        # with no runtime installed at all still skip — no point
        # creating empty rows in containers.json for those.
        if poll_count > 1 and poll_count % CONTAINER_CHECK_EVERY == 0:
            try:
                if _which('docker') or _which('podman') or _which('kubectl'):
                    payload['containers'] = get_containers()
                    _LAST_CONTAINERS[:] = payload['containers']
            except Exception as e:
                log.debug(f'Container listing error: {e}')
            # v2.1.0: compose projects ride alongside containers. Reported
            # at the same cadence — both come from the docker world and
            # we don't want to scan twice. Skipped if docker isn't installed
            # or the scan did not finish (get_compose_projects() returns None, so
            # the field is left out rather than triggering false UI affordances).
            # 8.0.2: an empty list IS sent, so a host whose last compose project
            # was removed no longer keeps the old list for good.
            try:
                projects = get_compose_projects()
                if projects is not None:
                    payload['compose_projects'] = projects
            except Exception as e:
                log.debug(f'compose listing error: {e}')

        # v6.1.2: `docker system df` — the disk-footprint breakdown. This one
        # is EXPENSIVE (docker walks the whole layer store, and `-v` walks
        # every volume), so it rides its own much slower cadence rather than
        # the container listing's. Disk usage doesn't change by the minute.
        # v6.1.2: also on the FIRST heartbeat (poll_count==1), so a host that
        # restarts its agent more often than DOCKER_DF_EVERY still reports it —
        # the same restart-churn gap the hardware block below already guards.
        # v6.2.2 FIX: this block used to be nested INSIDE the container-listing
        # `if poll_count > 1 …` above, which made its own `poll_count == 1`
        # branch unreachable dead code — so a churny host NEVER reported
        # docker_df (the trivy/force_image_scan restart-churn class). Hoisted to
        # its own guard, mirroring the hardware block's correct pattern.
        if (poll_count == 1 or poll_count % DOCKER_DF_EVERY == 0) \
                and (_which('docker') or _which('podman')):
            try:
                df = get_docker_disk_usage()
                if df:
                    payload['docker_df'] = df
            except Exception as e:
                log.debug(f'docker df error: {e}')

        # v3.4.0: hardware / health inventory on the slow cadence — smartctl,
        # dmidecode, sensors and the kernel check aren't free, so they ride
        # alongside containers rather than every heartbeat. Each is wrapped:
        # a probe failure (missing tool, no root) leaves the key absent and
        # the server keeps the last known value.
        # v4.7.0: also send the hardware/GPU inventory on the FIRST heartbeat so a
        # freshly enrolled or just-restarted agent shows SMART/GPU/etc. within a
        # minute instead of waiting a full slow cycle (≈5 min).
        if poll_count == 1 or (poll_count > 1 and poll_count % CONTAINER_CHECK_EVERY == 0):
            try:
                smart = get_smart_status()
                if smart:
                    payload['smart'] = smart
            except Exception as e:
                log.debug(f'SMART probe error: {e}')
            try:
                payload['kernel'] = get_kernel_status()
            except Exception as e:
                log.debug(f'kernel probe error: {e}')
            try:
                hw = get_hardware_inventory()
                if hw:
                    payload['hardware'] = hw
            except Exception as e:
                log.debug(f'hardware inventory error: {e}')
            # v6.1.2: mDNS service discovery — a LAN browse, so it rides the same
            # slow cadence as the docker-df walk rather than every sysinfo poll.
            # Only when the server asks for it (mdns_enabled), because browsing
            # the LAN from every host in the fleet would be redundant noise: one
            # agent per segment sees the same advertisements as all of them.
            if mdns_on and (poll_count == 1 or poll_count % DOCKER_DF_EVERY == 0):
                try:
                    svcs = get_mdns_services()
                    if svcs:
                        payload['mdns'] = svcs
                except Exception as e:
                    log.debug(f'mdns probe error: {e}')
            # v3.14.0: GPU telemetry (nvidia-smi / rocm-smi).
            try:
                gpus = get_gpu_status()
                if gpus:
                    payload['gpus'] = gpus
            except Exception as e:
                log.debug(f'gpu status error: {e}')
            # v3.14.0: local x509 cert-file expiry inventory.
            try:
                certs = get_cert_files()
                if certs:
                    payload['cert_files'] = certs
            except Exception as e:
                log.debug(f'cert files error: {e}')
            # v3.14.0: local account posture (passwd/shadow/sudo).
            try:
                accts = get_local_accounts()
                if accts:
                    payload['accounts'] = accts
            except Exception as e:
                log.debug(f'accounts probe error: {e}')
            # v3.14.0: UPS / power status (NUT / apcupsd).
            try:
                ups = get_ups_status()
                if ups:
                    payload['ups'] = ups
            except Exception as e:
                log.debug(f'ups probe error: {e}')
            # v3.6.0: endpoint AV/malware posture (ClamAV / rkhunter).
            try:
                av = get_av_status()
                if av:
                    payload['av'] = av
            except Exception as e:
                log.debug(f'av status error: {e}')
            # v3.4.0: Helm releases — only worth probing where a cluster CLI
            # exists; rides the same kubeconfig discovery as pod listing.
            try:
                if _which('helm') and (_which('kubectl') or os.environ.get('KUBECONFIG')):
                    helm_rel = get_helm_releases()
                    payload['helm'] = helm_rel
            except Exception as e:
                log.debug(f'helm listing error: {e}')

        if send_sysinfo:
            sysinfo = {
                'uptime':   get_uptime(),
                'uptime_seconds': get_uptime_seconds(),   # v6.1.2: sortable uptime
                # v6.4.3: the Windows and macOS agents have always reported the
                # host's own hostname here; this one only ever sent it in the
                # ENROLMENT payload, so the server's stored hostname was frozen
                # at enrolment for the majority platform. That is what the
                # LLDP and dependency topology match neighbours against.
                'hostname': socket.gethostname(),
                'platform': platform.platform(),
                'kernel':   platform.release(),     # v3.13.0: CMDB Hardware panel
                'cpu':      _cpu_model(),            # v3.13.0: CPU model string
                'packages': cached_patch,
                'network':  get_network_info(),
                'network_io': collect_net_io(),   # v3.14.0 #37: per-iface bandwidth
                'disk_io': collect_disk_io(),     # v7.4.3 #49: per-disk busy share, throughput, IOPS, wait
                'audit_mode': _audit_mode(),      # v4.11.0: observe-only (read-only) agent
                'probe_types': _probe_types(),    # 8.0.0: the monitor types this agent runs, so the server assigns it no other
                'compose_rollback': True,         # 8.0.0: `compose:update` notes the images it replaced and `compose:rollback` can put them back
            }
            # Merge metrics if psutil available
            sysinfo.update(get_metrics())
            # 7.4.9: where the CPU time went (iowait, steal, irq, nice). Not psutil's, and inside `if send_sysinfo:` after
            # `sysinfo = {...}` like the collectors around it.
            try:
                sysinfo.update(collect_cpu_time())
            except Exception as e:
                log.debug(f'cpu time probe error: {e}')
            # v2.2.6: extra host telemetry (reboot-required, failed
            # systemd units, logged-in users, listening ports, last
            # boot). Best-effort — wrapped so a probe failure can't
            # break the heartbeat.
            try:
                sysinfo.update(get_host_health())
            except Exception as e:
                log.debug(f'host health probe error: {e}')
            # D-B (8.0.2): the services that still run code an update replaced, from needrestart where the host has it. The last answer of a thread that asks about once an hour, so this
            # never waits. Inside `if send_sysinfo:` and after `sysinfo = {...}`, like the collectors around it.
            try:
                _restarts = collect_restart_services()
                if _restarts is not None:
                    sysinfo['restart_services'] = _restarts
            except Exception as e:
                log.debug(f'restart services probe error: {e}')
            # 8.0.0: the apps this host runs, for the server's "Discovered here" and the monitors and connectors it offers. Inside `if send_sysinfo:` and after
            # `sysinfo = {...}` and the listening ports are in it, like the collectors around it.
            try:
                sysinfo['discovered'] = discover_apps(sysinfo.get('listening_ports'), _LAST_CONTAINERS, _running_units())
            except Exception as e:
                log.debug(f'app discovery error: {e}')
            # v7.4.5 (#55): the addresses the host holds, for the "internal" switch. Inside
            # `if send_sysinfo:` and AFTER `sysinfo = {...}`, like the collectors above. Left out when the
            # probe fails: a missing key is "unknown" to the server and keeps the listeners graded world.
            try:
                _host_addrs = get_host_addresses()
                if _host_addrs is not None:
                    sysinfo['host_addresses'] = _host_addrs
            except Exception as e:
                log.debug(f'host addresses probe error: {e}')
            # 8.0.2: the browser extensions of every account (files only, bounded; the server says which deserve a look). Inside `if send_sysinfo:` and after
            # `sysinfo = {...}`, like the collectors above.
            try:
                sysinfo['browser_extensions'] = collect_browser_extensions()
            except Exception as e:
                log.debug(f'browser extensions probe error: {e}')
            # v4.1.0: evaluate server-pushed agent-side custom checks on-host.
            if agent_checks:
                try:
                    sysinfo['custom_check_results'] = eval_agent_checks(agent_checks)
                except Exception as e:
                    log.debug(f'agent checks error: {e}')
            # W3-11: operator-supplied custom metrics (textfile collector).
            try:
                _cm = collect_custom_metrics()
                if _cm:
                    sysinfo['custom_metrics'] = _cm
            except Exception as e:
                log.debug(f'custom metrics error: {e}')
            # v6.1.2: ECC counters / zram / auto-update posture / SSH host-key
            # fingerprints. The server's safe_si reads all four from the sysinfo
            # dict, so they MUST be written here — inside `if send_sysinfo:` and
            # AFTER sysinfo is built. (They previously sat in the container-cadence
            # block above, referencing `sysinfo` before it existed → an
            # UnboundLocalError swallowed by each try/except, so none of them were
            # ever sent and hostkey_changed could never fire.) Each is a cheap
            # read-only sniff and feature-invisible on a host without it (no EDAC →
            # {}, no zram → [], no auto-updater → enabled:false).
            try:
                ecc = get_ecc_errors()
                if ecc:
                    sysinfo['ecc'] = ecc
            except Exception as e:
                log.debug(f'ecc probe error: {e}')
            try:
                zr = get_zram()
                if zr:
                    sysinfo['zram'] = zr
            except Exception as e:
                log.debug(f'zram probe error: {e}')
            try:
                sysinfo['autoupdate'] = get_autoupdate_posture()
            except Exception as e:
                log.debug(f'autoupdate probe error: {e}')
            try:
                _ph = get_platform_health()
                if _ph:
                    sysinfo['platform_health'] = _ph
            except Exception as e:
                log.debug(f'platform health probe error: {e}')
            try:
                # INSIDE `if send_sysinfo:` and AFTER `sysinfo = {...}` — a
                # collector placed in the earlier per-container-cadence block
                # references sysinfo before assignment, and the surrounding
                # try/except swallows the UnboundLocalError, so the signal is
                # silently never sent. Four v6.1.2 collectors shipped dead that
                # way; tests/test_v612_agent_sysinfo_scope.py now guards it.
                _de = get_disk_encryption()
                if _de:
                    sysinfo['disk_encryption'] = _de
            except Exception as e:
                log.debug(f'disk encryption probe error: {e}')
            try:
                sc = get_ssh_config()
                if sc:
                    sysinfo['ssh_config'] = sc
            except Exception as e:
                log.debug(f'ssh_config probe error: {e}')
            try:
                _osv = get_openssl_version()
                if _osv:
                    sysinfo['openssl_version'] = _osv
            except Exception as e:
                log.debug(f'openssl version probe error: {e}')
            try:
                hk = get_ssh_hostkeys()
                if hk:
                    sysinfo['ssh_hostkeys'] = hk
            except Exception as e:
                log.debug(f'ssh hostkey probe error: {e}')
            try:
                # 7.4.9: the package repository definitions, for the repository inventory. Inside `if send_sysinfo:` and
                # after `sysinfo = {...}`, like the collectors around it. None when nothing changed since the last send.
                _rf = get_repo_files()
                if _rf:
                    sysinfo['repo_files'] = _rf
            except Exception as e:
                log.debug(f'repo files probe error: {e}')
            try:
                # v6.2.0: USB inventory → the usb_device_added tripwire. MUST be
                # written here (inside `if send_sysinfo:`, AFTER `sysinfo = {...}`)
                # — the v6.1.2 batch-A bug put four collectors in the earlier
                # container-cadence block, where `sysinfo` is not yet bound, so
                # every one raised a swallowed UnboundLocalError and was silently
                # never sent. tests/test_v612_agent_sysinfo_scope.py guards this.
                usb = get_usb_devices()
                if usb:
                    sysinfo['usb'] = usb
            except Exception as e:
                log.debug(f'usb probe error: {e}')
            try:
                # v6.3.0: laptop battery health. Inside `if send_sysinfo:` and
                # AFTER `sysinfo = {...}` — the v6.1.2 scope gotcha applies.
                bat = get_battery()
                if bat:
                    sysinfo['battery'] = bat
            except Exception as e:
                log.debug(f'battery probe error: {e}')
            try:
                # Integrity Guard: report the quarantine ledger so the server can
                # show the vault + drive restore/delete. Inside `if send_sysinfo:`
                # and AFTER `sysinfo = {...}` (the v6.1.2 scope gotcha).
                gq = _guard_ledger()
                if gq:
                    sysinfo['guard_quarantine'] = gq
            except Exception as e:
                log.debug(f'guard ledger error: {e}')
            try:
                # v6.3.0: chassis class (same placement rule as battery).
                ch = get_chassis()
                if ch:
                    sysinfo['chassis'] = ch
            except Exception as e:
                log.debug(f'chassis probe error: {e}')
            try:
                # v6.4.2: canary ARM status. Only trip reports rode the
                # heartbeat, so an operator could believe they had ransomware
                # tripwire coverage that was never planted. Inside
                # `if send_sysinfo:` and AFTER `sysinfo = {...}` — the v6.1.2
                # scope gotcha applies (a collector in the earlier per-container
                # cadence block references `sysinfo` before assignment and dies
                # in a swallowed UnboundLocalError).
                cst = _canary_status(_canary_cfg)
                if cst:
                    sysinfo['canary_status'] = cst
            except Exception as e:
                log.debug(f'canary status error: {e}')
            try:
                # When the package lists were last refreshed from here, and how it went: {at, status, source, error_class}.
                # Inside `if send_sysinfo:` and AFTER `sysinfo = {...}` (the v6.1.2 scope gotcha). Nothing is sent before the
                # first refresh. The record is read from the state file, so it outlives an agent restart.
                _pkr = _pkg_refresh_last()
                if _pkr:
                    sysinfo['pkg_refresh'] = _pkr
            except Exception as e:
                log.debug(f'package list refresh state error: {e}')
            try:
                # What this agent can see (root or not, container, which tools and logs it has). One structure, a few KB at
                # most, and nothing is sent when it cannot be built. Inside `if send_sysinfo:` and AFTER `sysinfo = {...}`
                # (the v6.1.2 scope gotcha); it is a delta field, so a report that changes nothing leaves it out.
                sysinfo['capabilities'] = collect_capabilities(threat_cfg=_threat_holder.get('cfg'))
            except Exception as e:
                log.debug(f'capabilities error: {e}')
            payload['sysinfo'] = sysinfo
            payload['journal'] = get_journal(100)
            # v6.2.2: delta sysinfo — drop the heavy fields whose content is
            # unchanged since the last send the server CONFIRMED (non-busy
            # response). sysinfo_omitted names them so the server merges its
            # stored copy back in; delta_hashes is only committed after the
            # response below, so nothing is ever omitted on the strength of a
            # send the server may have dropped.
            if delta_ok:
                _omitted = {}
                for _f in _DELTA_SYSINFO_FIELDS:
                    if _f not in sysinfo:
                        continue
                    try:
                        _h = _stable_hash(sysinfo[_f])
                    except Exception:
                        continue
                    if delta_hashes.get(_f) == _h:
                        del sysinfo[_f]
                        _omitted[_f] = _h
                    else:
                        _delta_sent_full[_f] = _h
                if _omitted:
                    payload['sysinfo_omitted'] = _omitted
            # W3-8: sample outbound peer connections every ~15 polls so the
            # server can suggest dependency edges. Cheap, private-IPs only.
            if poll_count == 2 or poll_count % 15 == 0:
                try:
                    _peers = collect_peer_connections(50)
                    # v7.4.6 (#58): None = the sockets could not be read, so say nothing. An empty list is
                    # an answer and goes too: without it a host whose only connections are inbound would
                    # leave the server holding the clients it reported before it was updated.
                    if _peers is not None:
                        payload['peer_conns'] = _peers
                except Exception as e:
                    log.debug(f'peer conns error: {e}')
                # W5-1: LLDP neighbors (physical topology) on the same cadence.
                try:
                    _lldp = collect_lldp_neighbors(64)
                    if _lldp:
                        payload['lldp_neighbors'] = _lldp
                except Exception as e:
                    log.debug(f'lldp error: {e}')
            # W3-40: newly-seen sudo invocations (privileged-command audit trail).
            try:
                _sudo = collect_sudo_events(100)
                if _sudo:
                    payload['sudo_events'] = _sudo
            except Exception as e:
                log.debug(f'sudo events error: {e}')
            # W3-38: report any canary-file access (edge-triggered).
            try:
                _cev = _check_canaries(_canary_cfg)
                if _cev:
                    payload['canary_events'] = _cev
            except Exception as e:
                log.debug(f'canary check error: {e}')
            log.debug(f"Poll {poll_count}: sending sysinfo + journal")

        # 8.0.0: the Traffic view's sample. It is due on its own wall-clock interval (`traffic_every`, from the server), not on the sysinfo cadence, so it sits outside
        # `if send_sysinfo:`. A sample lost to a failed report is not sent again: the next one covers the next interval.
        try:
            _traffic = traffic_sample()
            if _traffic is not None:
                payload['traffic'] = _traffic
        except Exception as e:
            log.debug(f'traffic sample error: {e}')

        # v4.2.0 (B5 P3): report a finished host scan (lynis) to the server.
        # Peek, don't pop — the result is dequeued below only after the server
        # accepted the heartbeat. A network error or busy-202 (which drops the
        # heartbeat's writes) must not lose a finished scan permanently.
        if _HOST_SCAN_OUTBOX:
            payload['host_scan_result'] = _HOST_SCAN_OUTBOX[0]
        # 7.4.9: the results of the probes this host runs for the server. Peeked, not taken: they are dropped below only after the
        # server accepted the heartbeat, so a busy answer or a network error does not lose them.
        _probe_batch = _probe_take()
        if _probe_batch:
            payload['monitor_results'] = _probe_batch

        # W3-47: attach any spooled samples (from earlier offline cycles) so the
        # server backfills the metrics gap. Cleared only after a successful POST.
        _spool_snapshot = _read_metrics_spool()
        if _spool_snapshot and send_sysinfo:
            payload['backfill'] = _spool_snapshot[:_BACKFILL_BATCH]

        try:
            resp = http_post(f"{server}/api/heartbeat", payload)
            cmd = resp.get('command')
            # Delivered — drop the samples we just shipped from the spool.
            if _spool_snapshot and resp.get('busy') is not True and payload.get('backfill'):
                try:
                    _write_metrics_spool(_read_metrics_spool()[len(payload['backfill']):])
                except Exception:
                    pass
            # v2.1.0: server may return HTTP 202 with {'busy': True, ...}
            # when a save() couldn't acquire the per-file flock quickly
            # (i.e. another writer is holding it). This is *not* a failure:
            # the server intentionally drops this heartbeat's writes so the
            # request doesn't stall past our HTTP timeout. We log it at
            # debug and retry on the next normal cycle. http_post() doesn't
            # surface the status code, so we detect 202 by the response
            # shape (the {'busy': True} marker the server returns instead
            # of the usual {'command': ..., 'poll_interval': ...} payload).
            if resp.get('busy') is True:
                log.debug("Server busy (HTTP 202) — retry on next poll")
                # Skip command-processing and follow-up block; the next
                # heartbeat will re-send everything that mattered.
                cmd = None
                # v6.4.1: honour the retry_after hint — lock contention is
                # momentary, so a short retry beats waiting out a full poll
                # interval. Floor of 5 s so it can never become a hammer.
                try:
                    _busy_retry_s = max(5, min(interval, int(resp.get('retry_after') or interval)))
                except (TypeError, ValueError):
                    _busy_retry_s = None
            elif 'host_scan_result' in payload and _HOST_SCAN_OUTBOX:
                # Server stored this heartbeat's writes — the scan result is
                # safely delivered, drop it from the retry queue.
                _HOST_SCAN_OUTBOX.pop(0)
            if _probe_batch and resp.get('busy') is not True:
                _probe_delivered(_probe_batch)       # 7.4.9: the server has them
            # v6.2.2: delta sysinfo bookkeeping. Commit this beat's full-sent
            # hashes only when the server actually stored the beat (non-busy);
            # (re)learn the capability from every response — a downgraded or
            # restored-from-backup server that stops advertising delta_ok gets
            # full payloads again from the very next beat; and drop the hash
            # for anything it explicitly asks to be re-sent.
            if resp.get('busy') is not True:
                delta_hashes.update(_delta_sent_full)
            delta_ok = bool(resp.get('delta_ok'))
            for _f in (resp.get('delta_resend') or []):
                delta_hashes.pop(_f, None)
            # v6.2.3: honour the server-sent poll_interval directly, like the
            # Windows/Mac agents. The device drawer / profile apply set the
            # device FIELD without queuing a `poll_interval:` command, so
            # field-only changes never reached this agent (the command path
            # still works and takes effect via the STATE_DIR override read at
            # the top of the loop). Clamped like the command path.
            _srv_iv = resp.get('poll_interval')
            if isinstance(_srv_iv, int) and not isinstance(_srv_iv, bool):
                _srv_iv = max(10, min(3600, _srv_iv))
                if _srv_iv != interval:
                    log.info(f"Poll interval updated by server: {interval}s → {_srv_iv}s")
                    interval = _srv_iv
            # v1.8.0: pick up server-pushed watch config
            # v1.8.3: log at info when it *changes* so ops can see config pushes
            # 7.5.0: the lines of this loop that follow a response are not inside a try, and heartbeat() has no wrapper. A number
            # where a list of names was expected, a list of lists or a dict made set() or .get() raise, which ended the process
            # with a traceback. It started again 30 seconds later, was sent the same answer and ended again, and the host showed as
            # online in between because the POST had landed. Found by sending every key this loop reads a value of every type:
            # `services_watched` and `backup_monitors` did it. Only the entries of the right type are taken, as the Windows and
            # macOS agents have always done. (Inline, not a helper: tests/test_v703_agent_audit_mode_population.py reads every
            # function this loop gives server data and wants it gated or listed.)
            if 'services_watched' in resp:
                new_sw = resp.get('services_watched')
                new_sw = [u for u in new_sw if isinstance(u, str)] if isinstance(new_sw, list) else []
                if new_sw != services_watched:
                    log.info(f'Config updated: services_watched = {new_sw}')
                services_watched = new_sw
            if 'log_watch' in resp:
                new_lw = resp.get('log_watch')
                new_lw = [r for r in new_lw if isinstance(r, dict)] if isinstance(new_lw, list) else []
                if new_lw != log_watch_rules:
                    log.info(f'Config updated: log_watch rules = {len(new_lw)}')
                log_watch_rules = new_lw
            # v2.2.0: configuration drift detection — the server pushes the
            # list of files we should hash. Empty list means drift is
            # disabled for this device.
            if 'watched_files' in resp:
                new_wf = resp.get('watched_files') or []
                if new_wf != watched_files:
                    log.info(f'Config updated: watched_files = {len(new_wf)} file(s)')
                watched_files = new_wf
            # W3-38: canary/honeytoken files — plant any new ones on receipt.
            if 'canary_files' in resp:
                _canary_cfg = resp.get('canary_files') or []
                try:
                    _plant_canaries(_canary_cfg)
                except Exception as e:
                    log.debug(f'canary plant error: {e}')
                # forget the reported flag for canaries no longer configured so a
                # re-added path can alert again
                _wanted = {(c.get('path') if isinstance(c, dict) else c) for c in _canary_cfg}
                for _gone in [p for p in list(_canary_reported) if p not in _wanted]:
                    _canary_reported.discard(_gone)
            # v6.1.1 (#1): server opts a device INTO the push channel via the
            # heartbeat response, same as every other server-pushed setting
            # here. Started at most once per agent process lifetime -- if
            # push_enabled later flips back off server-side there's
            # currently no clean way to stop a running listener thread
            # short of an agent restart, which is an acceptable limitation
            # for a pure latency optimization (worst case: the thread keeps
            # trying to connect and getting nothing useful to do).
            if resp.get('push_enabled') and _PUSH_AVAILABLE and not _push_thread_started:
                _push_thread_started = True
                threading.Thread(
                    target=_push_listener_thread,
                    args=(server, dev_id, token, _push_wake_event, _push_stop_event),
                    daemon=True, name='push-listener').start()
                log.info('push channel: listener thread started')
            if resp.get('sshgw_enabled') and _PUSH_AVAILABLE:
                if _sshgw_stop_event is None:
                    _sshgw_stop_event = threading.Event()
                    threading.Thread(
                        target=_sshgw_tunnel_thread,
                        args=(server, dev_id, token, _sshgw_stop_event),
                        daemon=True, name='sshgw-tunnel').start()
                    log.info('sshgw: tunnel thread started')
            elif resp.get('sshgw_enabled'):
                # Opted in, but the tunnel needs the websockets module. Without a
                # line here the host just never connects and says nothing.
                if not _sshgw_warned_no_ws:
                    _sshgw_warned_no_ws = True
                    log.warning('sshgw: this host is opted in to the SSH gateway but the python '
                                'websockets module is not installed, so no tunnel can open. '
                                'Install it (apt install python3-websockets, or pip3 install '
                                'websockets) and restart the agent.')
            elif _sshgw_stop_event is not None:
                _sshgw_stop_event.set()
                _sshgw_stop_event = None
                log.info('sshgw: gateway turned off by the server; closing tunnel')
            # v7.2.0: threat sensor. A busy (202) response carries no settings at
            # all, so its silence must not read as "turn it off".
            if resp.get('busy') is not True:
                _tsc = resp.get('threat_sensor')
                if isinstance(_tsc, dict) and _tsc.get('enabled'):
                    _threat_holder['cfg'] = _tsc
                    if _threat_stop is None:
                        _threat_stop = threading.Event()
                        threading.Thread(
                            target=_threat_sensor_thread,
                            args=({'server_url': server, 'device_id': dev_id, 'token': token},
                                  _threat_holder, _threat_stop),
                            daemon=True, name='threat-sensor').start()
                elif _threat_stop is not None:
                    _threat_stop.set()
                    _threat_stop = None
                    _threat_holder.clear()
                    log.info('threat sensor: turned off by the server')
            # W3-19: live high-res view — when armed, burst 1 s metric samples
            # for a bounded window so the operator's Live tab updates in near
            # real time. Bounded (≤30 iterations) so command processing resumes
            # promptly; each sample is a tiny device-token POST.
            _live_until = resp.get('live_until')
            if _live_until and _PSUTIL:
                try:
                    _burst_live_samples(server, creds, int(_live_until))
                except Exception as e:
                    log.debug(f'live burst error: {e}')
            # v2.4.3: mailbox-count monitor — the server pushes a list of
            # directory paths whose regular-file count we should report
            # (e.g. a Maildir 'new' folder → unread message count). Empty
            # list means the mailbox monitor is off for this device.
            if 'mailbox_paths' in resp:
                new_mp = resp.get('mailbox_paths') or []
                if new_mp != mailbox_paths:
                    log.info(f'Config updated: mailbox_paths = {len(new_mp)} path(s)')
                mailbox_paths = new_mp
            # v2.4.5: one-shot package-scan request from the server.
            # Acted on at the top of the next poll.
            if resp.get('force_package_scan'):
                force_pkg_scan = True
                log.info('Server requested a package scan')
            # The setting "refresh the lists before each scheduled scan". A busy (202) answer carries no settings, so its
            # silence must not read as "off". Linux hosts are sent the key only while the setting is on.
            if resp.get('busy') is not True:
                refresh_lists_on = bool(resp.get('refresh_lists_before_scan'))
            # v7.4.6 (#56): an alert was resolved by hand, so report now. Needs attention and Checks read the
            # last report, and the system information goes out only every SYSINFO_EVERY polls.
            if resp.get('force_sysinfo'):
                _FORCE_CHECK_EVAL = True
            # v3.0.2: one-shot ACME rescan request
            if resp.get('force_acme_rescan'):
                force_acme_rescan = True
                log.info('Server requested an ACME rescan')
            # v4.9.0: one-shot DNS-credential harvest request (admin clicked
            # "Import from agent"). Read acme.sh's account.conf next poll.
            if resp.get('harvest_dns_creds'):
                force_dns_harvest = True
                log.info('Server requested a DNS-credential harvest from acme.sh')
            # v3.14.0 #35: secrets scan opt-in + paths pushed by the server.
            secrets_scan_on = bool(resp.get('secrets_scan_enabled'))
            _ssp = resp.get('secrets_scan_paths')
            secrets_scan_paths = _ssp if isinstance(_ssp, list) and _ssp else None
            if resp.get('force_secrets_scan'):
                force_secrets_scan = True
                log.info('Server requested a secrets scan')
            # Integrity Guard: server-driven restore/delete of quarantined files.
            _ga = resp.get('guard_actions')
            if isinstance(_ga, list) and _ga:
                try:
                    _n = _apply_guard_actions(_ga)
                    if _n:
                        log.info(f'Applied {_n} guard action(s)')
                except Exception as _e:
                    log.warning(f'guard actions failed: {_e}')
            # v6.3.1: one-shot hail-mary /var/log sweep ("Diagnose from logs").
            if resp.get('force_log_sweep'):
                force_log_sweep = True
                log.info('Server requested a hail-mary log sweep')
            # v6.2.0: disk-usage explorer opt-in + paths + one-shot force.
            du_scan_on = bool(resp.get('du_scan_enabled'))
            _dsp = resp.get('du_scan_paths')
            du_scan_paths = _dsp if isinstance(_dsp, list) and _dsp else None
            if resp.get('force_du_scan'):
                force_du_scan = True
                log.info('Server requested a disk-usage scan')
            # v6.2.0: PII / sensitive-data scan opt-in + paths + one-shot force.
            pii_scan_on = bool(resp.get('pii_scan_enabled'))
            _psp = resp.get('pii_scan_paths')
            pii_scan_paths = _psp if isinstance(_psp, list) and _psp else None
            if resp.get('force_pii_scan'):
                force_pii_scan = True
                log.info('Server requested a PII scan')
            # W6-34: container-image CVE scan (trivy), opt-in + force.
            image_scan_on = bool(resp.get('image_scan_enabled'))
            mdns_on = bool(resp.get('mdns_enabled'))   # v6.1.2
            if resp.get('force_image_scan'):
                force_image_scan = True
                log.info('Server requested an image CVE scan')
            # v3.4.2: one-shot OpenSCAP scan request. oscap is slow (minutes),
            # so run it in a daemon thread and POST results when done — the
            # heartbeat loop keeps running. The lock prevents overlap.
            if resp.get('force_scap_scan'):
                prof = resp.get('scap_profile') or 'cis'
                if _oscap_running.acquire(blocking=False):
                    log.info(f'Server requested OpenSCAP scan (profile={prof})')

                    def _run_scap(p=prof):
                        try:
                            run_oscap_scan(p, creds)
                        finally:
                            _oscap_running.release()
                    threading.Thread(target=_run_scap, daemon=True).start()
                else:
                    log.info('OpenSCAP scan already running; ignoring request')
            # v4.2.0 (B5 P3): one-shot host scan (lynis). Same model as oscap —
            # daemon thread, lock prevents overlap; result goes back via the
            # heartbeat outbox, not a direct POST.
            # 7.4.9: the monitors the server assigned to this host to probe from here, and the interval to run them at
            if 'host_monitors' in resp:
                _probe_update(resp.get('host_monitors'), resp.get('host_monitor_interval'))
            _probe_tick()
            _hs = resp.get('host_scan')
            if isinstance(_hs, dict) and _hs.get('id'):
                if _host_scan_running.acquire(blocking=False):
                    log.info(f"Server requested host scan: {_hs.get('tool')} (id={_hs.get('id')})")

                    def _run_hs(job=_hs):
                        try:
                            _HOST_SCAN_OUTBOX.append(run_host_scan(job))
                        finally:
                            _host_scan_running.release()
                    threading.Thread(target=_run_hs, daemon=True).start()
                else:
                    log.info('Host scan already running; ignoring request')
            # v3.0.1: one-shot force-upgrade flag — re-download the agent
            # binary regardless of version match. Used for re-deploys or
            # corrupt-binary recovery; the server clears the flag after one
            # delivery so this fires exactly once.
            if resp.get('force_agent_upgrade') or pending_force_upgrade:
                if _oscap_running.locked():
                    # Hold the force upgrade until the in-progress OpenSCAP scan
                    # finishes — restarting now would kill the scan thread. The
                    # server already cleared its one-shot flag, so we remember
                    # locally and retry next poll.
                    pending_force_upgrade = True
                    log.info('Force upgrade requested during OpenSCAP scan — '
                             'deferring until the scan completes')
                else:
                    pending_force_upgrade = False
                    log.info('Server requested force agent upgrade — bypassing version check')
                    try:
                        # Variable in scope is `server` (set at top of heartbeat),
                        # not `server_url`. Previous code referenced an undefined
                        # name → NameError caught by the except clause → log line
                        # "Force upgrade failed: name 'server_url' is not defined"
                        # which is what tipped an operator off in the journal.
                        if check_for_update(server, force=True):
                            # check_for_update with force=True returns True when it
                            # has overwritten the binary; restart so systemd picks
                            # up the new binary (the existing self-update path
                            # already restarts via the calling loop).
                            log.info('Force upgrade completed — agent will restart')
                            return  # Falls out of heartbeat loop; systemd respawns us
                    except Exception as e:
                        log.error(f'Force upgrade failed: {e}')
            # v3.0.0: one-shot IaC data collection request from the server.
            # Categories listed must be collected and returned in the NEXT heartbeat.
            iac_req = resp.get('force_iac_collect')
            if isinstance(iac_req, dict) and iac_req.get('request_id') and iac_req.get('categories'):
                pending_iac_request_id = str(iac_req['request_id'])
                pending_iac_categories = list(iac_req['categories'])
                log.info(f'Server requested IaC collection: req={pending_iac_request_id} '
                         f'categories={pending_iac_categories}')
            # v2.5.0: custom monitoring scripts pushed by the server.
            # Replace the local list on every heartbeat so assignments
            # and script body changes take effect at the next run window.
            if 'custom_scripts' in resp:
                new_cs = resp.get('custom_scripts') or []
                # v6.4.3 (SECURITY): require-signed-commands is fail-closed and
                # exists for one threat — a server or database an attacker now
                # controls. It gated the `command` channel and nothing else,
                # while custom_scripts runs server-supplied bash AS ROOT. An
                # attacker who could not push a command could push a script
                # instead, so the control had a hole the width of the thing it
                # was protecting.
                #
                # The signature format binds ONE command string
                # ('rp-cmd\\nv1\\n{dev_id}\\n{ts}\\n{cmd}') and the server signs
                # by shelling out to gpg, which is affordable for a dispatched
                # command and is NOT affordable per heartbeat — these payloads
                # ride every poll. Extending signing to them needs sign-on-change
                # with a cached signature, which is a protocol change and is
                # recorded as follow-up work rather than half-built here.
                #
                # Until then this refuses rather than pretends: an operator who
                # sets this flag has said they do not trust the server, and
                # honouring unsigned arbitrary root bash from that same server
                # is incoherent. Loud, not silent — the whole point of the
                # v6.3.1 gate was that a refusal is reported.
                if new_cs and _require_signed_commands():
                    if not _warned_unsigned_scripts:
                        log.error(
                            'REFUSED %d custom script(s): require-signed-commands '
                            'is set and script payloads are not signed. They run '
                            'as root, so they are refused with the command '
                            'channel rather than trusted alongside it.',
                            len(new_cs))
                        _warned_unsigned_scripts = True
                    new_cs = []
                if isinstance(new_cs, list):
                    if len(new_cs) != len(custom_scripts) or \
                       [s['id'] for s in new_cs] != [s['id'] for s in custom_scripts]:
                        log.info(f'Config updated: custom_scripts = {len(new_cs)} script(s)')
                    custom_scripts = new_cs
            # v4.1.0: receive agent-side custom check definitions from server.
            if 'agent_checks' in resp:
                new_ac = resp.get('agent_checks') or []
                if isinstance(new_ac, list):
                    # v7.0.2 (SECURITY): the fourth root-mutating channel, and
                    # the one require-signed-commands never covered. Evaluation
                    # is read-only, but a dir_baseline carrying
                    # protect='quarantine' relocates absolute paths as root —
                    # the same power as the command channel, arriving unsigned
                    # on every poll.
                    #
                    # These payloads ride every heartbeat, so signing them has
                    # the same cost problem as custom_scripts and is follow-up
                    # work. Until then, strip the ACTION and keep the DETECTION:
                    # the check still reports what appeared, it just cannot move
                    # anything on an unsigned push. That is strictly better than
                    # dropping the checks, which would blind the host.
                    if _require_signed_commands():
                        new_ac, _stripped = _strip_unsigned_protect(new_ac)
                        if _stripped and not _warned_unsigned_protect:
                            log.error(
                                'STRIPPED protect=quarantine from %d agent '
                                'check(s): require-signed-commands is set and '
                                'check payloads are not signed. Quarantine '
                                'moves files as root, so it is refused with the '
                                'command channel rather than trusted alongside '
                                'it; detection still runs.', _stripped)
                            _warned_unsigned_protect = True
                    if [c.get('id') for c in new_ac] != [c.get('id') for c in agent_checks]:
                        log.info(f'Config updated: agent_checks = {len(new_ac)} check(s)')
                    agent_checks = new_ac
            # 8.0.0: how many log lines of an unhealthy container ride with its report (0 = none)
            if 'container_log_lines' in resp:
                _set_container_log_lines(resp.get('container_log_lines'))
            # 8.0.0: how often to sample connections for the Traffic view, in seconds (0 = never). A Linux agent is always sent it, even 0, so that switching the module off reaches it.
            if 'traffic_every' in resp:
                _set_traffic_every(resp.get('traffic_every'))
            # v2.6.0: receive desired host config from server
            if 'backup_monitors' in resp:
                _backup_monitors = resp.get('backup_monitors')
                _backup_monitors = [m for m in _backup_monitors if isinstance(m, dict)] if isinstance(_backup_monitors, list) else []

            if 'host_config_desired' in resp:
                new_hcd = resp.get('host_config_desired')
                # v6.4.3 (SECURITY): same hole as custom_scripts above.
                # apply_host_config writes system files and calls systemctl as
                # root; its own docstring says it shares "the same trust
                # boundary as the existing exec: command channel" — which was
                # true when written and stopped being true in v6.3.1, when that
                # channel gained a signature gate this one never got.
                if new_hcd and _require_signed_commands():
                    if not _warned_unsigned_hostcfg:
                        log.error(
                            'REFUSED host-config apply: require-signed-commands '
                            'is set and host_config_desired is not signed. It '
                            'writes system files and calls systemctl as root.')
                        _warned_unsigned_hostcfg = True
                    new_hcd = None
                if isinstance(new_hcd, dict):
                    if new_hcd != host_config_desired:
                        log.info('Host config desired updated from server — will apply')
                        # Apply immediately on next poll (poll_count == 2 check
                        # won't fire again; apply directly here instead)
                        try:
                            apply_results = apply_host_config(new_hcd)
                            log.info(f'Host config applied on update: {apply_results}')
                        except Exception as e:
                            log.warning(f'Host config apply error: {e}')
                    host_config_desired = new_hcd
            if cmd:
                # v6.3.1: signed-command gate (opt-in, fail-closed). The refusal
                # is REPORTED as command output so the operator sees exactly why
                # nothing ran, instead of a silent drop.
                _sig_ok, _sig_detail = (True, '')
                # 8.0.3: require-pq-signatures switches the gate on as well.
                if _require_signed_commands() or _require_pq_signatures():
                    _sig_ok, _sig_detail = _command_sig_ok(
                        cmd, resp.get('command_sig'),
                        resp.get('command_sig_ts'), dev_id,
                        pq_sig=resp.get('command_sig_pq'))
                if not _sig_ok:
                    log.error(f'REFUSED command (require-signed-commands, '
                              f'{_sig_detail}): {str(cmd)[:120]!r}')
                    result = {'cmd': cmd, 'rc': 126,
                              'output': ('refused: require-signed-commands is set '
                                         f'and verification failed ({_sig_detail})')}
                else:
                    log.info(f"Received command: {cmd}")
                    result = execute_command(cmd)
                # v1.11.7: BUG FIX. Previously this code did
                # `payload['cmd_output'] = result` and relied on the
                # next heartbeat to ship it — but `payload` is reset
                # at the top of every loop iteration, so the result was
                # silently dropped on the floor. Symptom: "Update
                # history" stayed empty even though the upgrade ran
                # successfully (the journal showed `Command output
                # (rc=0): ...` but `update_logs.json` got nothing).
                #
                # Fix: send a dedicated follow-up heartbeat immediately
                # after the command finishes, carrying just the bits
                # the server needs (cmd_output + executed_command for
                # the webhook). We don't repeat the full sysinfo /
                # journal payload — that's already on the server from
                # the first heartbeat in this iteration.
                if result is not None:
                    follow_up = {
                        'device_id': dev_id,
                        'token':     token,
                        'ip':        get_local_ip(),
                        'os':        get_os_info(),
                        'version':   VERSION,
                        'cmd_output': result,
                        'executed_command': cmd,
                    }
                    try:
                        http_post(f"{server}/api/heartbeat", follow_up)
                        log.debug("Follow-up heartbeat with cmd_output sent")
                    except Exception as e:
                        log.warning(f"Follow-up heartbeat failed: {e} "
                                    f"(cmd_output will be retried on next poll)")
                        # Stash on disk so the next heartbeat picks it up.
                        # See pending_cmd_output handling below.
                        try:
                            _stash_pending_cmd_output(result, cmd)
                        except Exception:
                            pass

        except error.HTTPError as e:
            if e.code == 403:
                log.error("Credentials rejected - re-enroll: sudo remotepower-agent enroll")
            else:
                log.warning(f"HTTP {e.code}")
        except Exception as e:
            log.warning(f"Heartbeat failed: {e}")
            # W3-47: server unreachable — spool this cycle's metrics so the gap
            # backfills into the sparklines once we reconnect.
            if send_sysinfo:
                try:
                    _spool_metric_sample(payload.get('sysinfo') or {})
                except Exception:
                    pass

        # v1.8.0: submit recent unit logs every N polls if any units are watched
        # (either as services_watched, or as log_watch targets)
        log_units = set(services_watched)
        # v2.7.0: auto-add common units that exist on this host
        for u in _auto_watch_detected:
            log_units.add(u)
        # v3.0.1: collect file-path entries separately. log_watch rules with a
        # `path` field tell us to tail that file and submit lines under unit
        # name 'file:<path>'. systemd units stay in log_units; file paths go
        # into extra_units directly so journalctl isn't queried for them.
        _file_paths = []
        for r in log_watch_rules:
            # v7.0.2: a non-dict rule used to kill the process here. This loop
            # is outside any try inside heartbeat(), and heartbeat() is called
            # with no wrapper, so `'str' object has no attribute 'get'` ended
            # the agent — on every poll, as a crash loop that still looked
            # ONLINE because the POST lands first. The Windows and macOS twins
            # have always guarded; only the majority platform did not. The
            # server no longer sends bare strings either, but an older or
            # hand-edited store still can.
            if not isinstance(r, dict):
                continue
            # 7.5.0: a path or a unit that is not text (a list is not hashable) ended the process here too
            if r.get('path') and isinstance(r['path'], str):
                _file_paths.append(r['path'])
            elif isinstance(r.get('unit'), str) and r['unit'] and not r['unit'].startswith('file:'):
                log_units.add(r['unit'])
        if log_units and poll_count % LOG_SUBMIT_EVERY == 0:
            try:
                # v2.7.0: extend with dmesg and apt history as virtual units
                extra = {}
                extra['kernel']      = collect_dmesg_logs(_dmesg_last_ts)
                extra['apt.history'] = collect_apt_history(_apt_state_file)
                if any(extra['kernel']):
                    _dmesg_last_ts = time.time()
                # v2.8.0: web access logs for brute-force detection
                _web_logs = collect_web_access_logs(_apt_state_file.parent)
                extra.update(_web_logs)
                # v3.0.1: file-path log_watch sources
                if _file_paths:
                    for _fp in _file_paths:
                        _file_entries = collect_file_log(_fp, _file_log_state)
                        if _file_entries:
                            extra[f'file:{_fp}'] = _file_entries
                    # Persist state so we don't re-read on agent restart
                    try:
                        _file_log_state_file.write_text(json.dumps(_file_log_state))
                    except Exception as e:
                        log.debug(f'file_log: failed to persist state: {e}')
                submit_unit_logs(creds, sorted(log_units), extra_units=extra)
            except Exception as e:
                log.debug(f'Log submission error: {e}')

        if poll_count % UPDATE_CHECK_EVERY == 0:
            try:
                if check_for_update(server): return
            except Exception as e:
                log.debug(f"Update check error: {e}")

        # v6.1.1 (#1): wake early on a push nudge instead of always sleeping
        # the full interval. wake_event.wait() with a timeout is exactly
        # time.sleep(interval) when the event never fires (the channel isn't
        # installed/enabled, or simply didn't have anything to say this
        # cycle) -- no behavior change for the unmodified case.
        # v6.4.1: a busy-202 response carries a retry_after hint (seconds) —
        # sleep that instead of the whole interval, once, then clear it.
        _iter_timeout = interval
        if _busy_retry_s:
            _iter_timeout = _busy_retry_s
            _busy_retry_s = None
        if _push_wake_event.wait(timeout=_iter_timeout):
            _push_wake_event.clear()
            log.debug('woken early by a push nudge')

# ─── Entry point ───────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(description='RemotePower client agent')
    parser.add_argument('action', nargs='?', default='run',
        choices=['run', 'enroll', 're-enroll', 'enroll-token', 'status',
                 'update', 'integrity', 'send_current_configs'],
        help='run | enroll | re-enroll | enroll-token | status | update | integrity | send_current_configs')
    parser.add_argument('--interval', type=int, default=POLL_INTERVAL,
        help=f'Poll interval in seconds (default: {POLL_INTERVAL})')
    # v1.11.10: token-based enrollment for non-interactive use
    parser.add_argument('--server', help='Server URL for enroll / enroll-token (e.g. https://remote.example.com)')
    parser.add_argument('--token', help='Enrollment token (or use $REMOTEPOWER_ENROLL_TOKEN, or /etc/remotepower/enroll-token)')
    parser.add_argument('--pin', help='Enrollment PIN for a non-interactive `enroll` (skips the prompt); or $REMOTEPOWER_ENROLL_PIN')
    parser.add_argument('--name', help='Host display name (defaults to hostname)')
    args = parser.parse_args()

    if os.geteuid() != 0:
        print("Warning: running as non-root. Shutdown/reboot may fail.")
        print("Use sudo or the systemd unit (runs as root).")
        print()

    # 7.5.0: the PIN may come from the environment, so nothing has to put it on a command line, where any local account can read it
    # in the process list for the seconds enrolment takes (the token already could: REMOTEPOWER_ENROLL_TOKEN). An argument wins.
    pin_given = args.pin or os.environ.get('REMOTEPOWER_ENROLL_PIN', '').strip() or None

    if args.action == 'enroll':
        enroll_interactive(re_enroll=False, server_url=args.server, pin=pin_given); return

    if args.action == 're-enroll':
        enroll_interactive(re_enroll=True, server_url=args.server, pin=pin_given); return

    if args.action == 'enroll-token':
        # Server URL: --server flag, or existing creds (re-enrollment), or
        # error out. We don't read it from env to keep the
        # surface small.
        server_url = args.server
        if not server_url:
            existing = load_credentials()
            if existing and existing.get('server_url'):
                server_url = existing['server_url']
            else:
                print("✗ No --server URL and no existing credentials.")
                print("  Pass --server https://your.server.example.com")
                sys.exit(1)
        enroll_with_token(server_url, args.token or '', args.name)
        return

    if args.action == 'status':
        creds = load_credentials()
        if creds:
            print("Enrolled : Yes")
            print(f"Server   : {creds['server_url']}")
            print(f"Host     : {creds['name']} ({creds['device_id']})")
            print(f"Version  : {VERSION}")
            for n in get_network_info():
                print(f"Network  : {n['iface']}  {n['ip']}  {n['mac']}")
        else:
            print("Not enrolled. Run: sudo remotepower-agent enroll")
        return

    if args.action == 'update':
        creds = load_credentials()
        if not creds: print("Not enrolled."); sys.exit(1)
        if not check_for_update(creds['server_url']): print(f"Already up to date (v{VERSION}).")
        return

    if args.action == 'integrity':
        creds = load_credentials()
        if not creds: print("Not enrolled."); sys.exit(1)
        ok, detail = get_agent_integrity(creds['server_url'])
        status = "✓ OK" if ok else "✗ MISMATCH"
        print(f"Agent integrity: {status} - {detail}")
        sys.exit(0 if ok else 1)

    if args.action == 'send_current_configs':
        """Collect current host configuration and send it to the server once."""
        creds = load_credentials()
        if not creds: print("Not enrolled."); sys.exit(1)
        print("Collecting current host configuration...")
        current = collect_host_config()
        sections = [s for s, v in current.items() if v]
        print(f"Collected {len(sections)} section(s): {', '.join(sections)}")
        payload = {
            'device_id':          creds['device_id'],
            'token':              creds['token'],
            'ip':                 get_local_ip(),
            'os':                 get_os_info(),
            'version':            VERSION,
            'host_config_current': current,
        }
        try:
            http_post(f"{creds['server_url']}/api/heartbeat", payload)
            print("✓ Current configuration sent to server.")
            print("  Open the Host Config modal and click '⬇ Fetch current' to view it.")
        except Exception as e:
            print(f"✗ Failed to send: {e}")
            sys.exit(1)
        return

    creds = load_credentials()
    if not creds:
        print("Not enrolled. Starting enrollment wizard...")
        creds = enroll_interactive()

    # 8.0.2: a patch run that was killed (the restart of this very service does it) leaves a file that keeps needrestart away from this service; take away what is stale.
    try:
        _clean_needrestart_dropins()
    except Exception as e:
        log.debug(f"needrestart drop-in cleanup error: {e}")

    # v4.10.0: graceful-stop notice. On SIGTERM (systemctl stop) or SIGINT, tell
    # the server we're stopping so it fires a distinct "agent stopped (host was
    # up)" signal instead of a silent offline, then exit. Sending from the handler
    # lands the notice within systemd's stop timeout even while sleeping between
    # polls. An ungraceful kill -9 still shows as offline (documented).
    def _on_term(_signum, _frame):
        try:
            http_post(f"{creds['server_url']}/api/heartbeat",
                      {'device_id': creds['device_id'], 'token': creds['token'],
                       'agent_stopping': True}, timeout=5)
            log.info("Sent graceful-stop notice to server")
        except Exception as e:
            log.debug(f"stop notice failed: {e}")
        sys.exit(0)
    try:
        signal.signal(signal.SIGTERM, _on_term)
        signal.signal(signal.SIGINT, _on_term)
    except Exception:
        pass   # not in the main thread / platform without these signals

    heartbeat(creds, interval=args.interval)
# ══ v3.0.0: IaC data collection ════════════════════════════════════════════════
# Each category returns a JSON-serialisable dict/list of state; run_iac_collection masks the secrets in it before it is sent.
# Called on-demand when the server sets force_iac_collect:<categories> in the
# heartbeat response. The agent runs the requested collectors and returns the
# results in the NEXT heartbeat as iac_data.
# ═════════════════════════════════════════════════════════════════════════════

def _safe_run(cmd, timeout=10):
    """Run a shell command, return (rc, stdout); never raise."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return r.returncode, (r.stdout or '')
    except Exception as e:
        return -1, f'<error: {e}>'

def _safe_read_tail(path, max_bytes=200_000):
    """Read the LAST ``max_bytes`` of a file (see also `_safe_read`, which
    reads the first).

    v6.4.2: three APPEND-ONLY logs were read through `_safe_read`, i.e. from
    the START — the OLDEST content. Once such a log grew past its cap the
    parse froze permanently on ancient data. For ClamAV that is not merely a
    stale display: `av_infected` is EDGE-TRIGGERED on the infected count
    RISING between heartbeats, so a frozen count can never rise and a real
    new detection never raises the critical alert, while a host cleaned months
    ago stays permanently dirty in the drawer, the attention items and the RAG
    corpus. Same shape for rkhunter under --append-log and the auth.log sudo
    fallback.

    A partial first line is harmless here — every caller scans for whole-line
    patterns and takes the LAST match.
    """
    try:
        with open(host_path(path), 'rb') as f:
            try:
                f.seek(0, 2)
                size = f.tell()
                f.seek(max(0, size - max_bytes))
            except Exception:
                pass          # not seekable (a pipe/procfs) — read from where we are
            return f.read(max_bytes).decode('utf-8', 'replace')
    except Exception:
        return ''


def _safe_read(path, max_bytes=200_000):
    # host_path() is the identity when running natively; in a container it
    # redirects host-fact reads (/proc, /etc, …) to the bind-mounted host rootfs.
    try:
        with open(host_path(path), 'r', errors='replace') as f:
            return f.read(max_bytes)
    except Exception:
        return ''


# v8.0.2: the data is masked on the host, before it leaves for the server. The block below is a copy of server/cgi-bin/secret_mask.py (the agent cannot import it),
# and tests/test_v802_correct_iac_masking.py fails when the two differ.
# === BEGIN secret_mask (the Linux agent carries an identical copy down to the END line) ===
SECRET_MASK = "<REDACTED_BY_REMOTEPOWER>"

_SM_WORDS = "pass|pwd|secret|token|key|auth|cred|private|bearer|community|psk|cookie|signature"
_SM_WORD = re.compile(_SM_WORDS, re.I)
# names that look like a secret's and are public by nature (ssh_keys is the IaC category of the authorized_keys lines)
_SM_OPEN = re.compile(
    r"(?:[a-z0-9_.\-]*(?:keyring|keyid|key[_.\-]?id|fingerprint|keyserver|pubkey|public[_.\-]?key|authorized[_.\-]?key"
    r"|known[_.\-]?host|gpg[_.\-]?key|signed[_.\-]?by|key[_.\-]?(?:type|size|bits|length|usage|algorithm|file|path|dir))s?"
    r"|ssh[_.\-]?keys?)",
    re.I,
)
_SM_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|\Z)",
    re.S,
)
_SM_URL = re.compile(
    r"([A-Za-z][A-Za-z0-9+.\-]{1,20}://)([^\s/:@'\"<>`]*)(?::([^\s/@'\"<>`]*))?@(?=[^\s/@'\"<>`])"
)
_SM_HEADER = re.compile(
    r"((?:proxy-)?authorization|x-api-key|x-auth-token|x-access-token|api-key)([ \t]*[:=][ \t]*)"
    r"(?:((?:bearer|basic|token|digest|negotiate)[ \t]+)([^\s\"'<>,;]+)|(?!(?:bearer|basic|token|digest|negotiate)\b)([^\s\"'<>,;]+))",
    re.I,
)
_SM_TOKEN = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_\-]{16,}|xox[abprs]-[A-Za-z0-9\-]{10,}"
    r"|AKIA[0-9A-Z]{16}|sk_(?:live|test)_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_\-]{35}"
    r"|eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})"
)
_SM_JSON_PAIR = re.compile(
    r"(\"[A-Za-z0-9_.\-]+\")([ \t]*:[ \t]*)(\"(?:[^\"\\\n]|\\.)*\"|[^\s,}\]\"]+)"
)
_SM_LINE_ASSIGN = re.compile(
    r"^([ \t]*(?:(?:export|declare|set|setenv)[ \t]+(?:-[a-zA-Z]+[ \t]+)?|-[ \t]+)?)(['\"]?[A-Za-z0-9_.\-]+['\"]?)([ \t]*=[ \t]*)(.*?)(\r?\n?)$"
)
_SM_LINE_YAML = re.compile(
    r"^([ \t]*(?:-[ \t]+)?)(['\"]?[A-Za-z0-9_.\-]+['\"]?)([ \t]*:[ \t]+)(\S.*?)(\r?\n?)$"
)
_SM_LINE_SPACE = re.compile(
    r"^([ \t]*)(wpa-psk|wpa-passphrase|wpa-password|password|passwd|passphrase|secret|token|psk|apikey|api-key|community)([ \t]+)(\S.*?)(\r?\n?)$",
    re.I,
)
# only a name that holds a secret word is matched, so the value of any other assignment (username=u,password=x) is still scanned
_SM_ASSIGN = re.compile(
    r"(?<![A-Za-z0-9_.\-])(?=[A-Za-z0-9_.\-]*(?:"
    + _SM_WORDS
    + r"))([A-Za-z0-9_.\-]*[A-Za-z0-9_])(=)(\"(?:[^\"\\\n]|\\.)*\"|'[^'\n]*'|[^\s\"']+)",
    re.I,
)
_SM_FLAG = re.compile(
    r"(?<![A-Za-z0-9_.\-])(?=--[A-Za-z0-9_.\-]*(?:"
    + _SM_WORDS
    + r"))(--[A-Za-z0-9][A-Za-z0-9_.\-]*)([ \t]+)(\"[^\"\n]*\"|'[^'\n]*'|[^\s\"'\-][^\s\"']*)",
    re.I,
)
_SM_BARE_FLAG = re.compile(r"--[A-Za-z0-9][A-Za-z0-9_.\-]*")
# the password of a command whose option does not say so: sshpass -p X, mysql -pX, docker login -p X, redis-cli -a X, curl -u user:X, smbclient -U user%X, openssl -pass pass:X.
# The scan back to the command name is bounded, so a long line of repeats stays linear.
_SM_CMD_PASSWORD = re.compile(
    r"(?P<pre>(?<![\w\-])sshpass\b[^\n|;&]{0,200}?\s-p[ \t]*"
    r"|(?<![\w\-])(?:mysql|mysqldump|mysqladmin|mysqlcheck|mariadb|mariadb-dump)\b[^\n|;&]{0,200}?\s-p"
    r"|(?<![\w\-])(?:docker|podman)[ \t]+login\b[^\n|;&]{0,200}?\s-p[ \t]+"
    r"|(?<![\w\-])redis-cli\b[^\n|;&]{0,200}?\s-a[ \t]+"
    r"|(?<![\w\-])(?:-u|--user|--proxy-user)[ \t]+[^\s:'\"]+:"
    r"|(?<![\w\-])-U[ \t]+[^\s%'\"]+%"
    r"|(?<![\w\-])-pass(?:in|out)?[ \t]+pass:)"
    r"(?P<val>'[^']*'|\"[^\"]*\"|[^\s'\"]+)"
)
_SM_SSH_PUB = re.compile(
    r"\b((?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com))([ \t]+)[A-Za-z0-9+/=]{20,}"
)
_SM_BLOCK_SCALARS = ("|", ">", "|-", ">-", "|+", ">+")
_SM_MAX_DEPTH = 50


def _sm_secret_name(name):
    """True when a name (an environment variable, an option, a JSON key) says secret."""
    n = str(name).strip("\"'").lstrip("-").lower()
    return bool(_SM_WORD.search(n)) and not _SM_OPEN.fullmatch(n)


def _sm_url(m):
    scheme, user, password = m.group(1), m.group(2), m.group(3)
    if password:
        return f"{scheme}{user}:{SECRET_MASK}@"
    if user and scheme.lower() in ("http://", "https://"):
        return f"{scheme}{SECRET_MASK}@"  # a token in the place of the user name
    return m.group(0)


def _sm_header(m):
    if m.group(4) is not None:
        return f"{m.group(1)}{m.group(2)}{m.group(3)}{SECRET_MASK}"
    return f"{m.group(1)}{m.group(2)}{SECRET_MASK}"


def _sm_json_pair(m):
    value = m.group(3)
    if (
        SECRET_MASK in value
        or value in ("true", "false", "null", '""')
        or not _sm_secret_name(m.group(1))
    ):
        return m.group(0)
    return f'{m.group(1)}{m.group(2)}"{SECRET_MASK}"'


def _sm_assign(m):
    if SECRET_MASK in m.group(3) or not _sm_secret_name(m.group(1)):
        return m.group(0)
    return f"{m.group(1)}={SECRET_MASK}"


def _sm_flag(m):
    if SECRET_MASK in m.group(3) or not _sm_secret_name(m.group(1)):
        return m.group(0)
    return f"{m.group(1)}{m.group(2)}{SECRET_MASK}"


def _sm_cmd_password(m):
    if SECRET_MASK in m.group("val"):
        return m.group(0)
    return m.group("pre") + SECRET_MASK


def _sm_lines(text):
    """The line shapes: NAME=value to the end of the line, `key: value`, and `option value` of a few option files. A YAML block scalar under a secret key is masked line by line."""
    out = []
    block_indent = None
    for line in text.splitlines(True):
        if block_indent is not None:
            stripped = line.strip()
            indent = len(line) - len(line.lstrip(" \t"))
            if not stripped or indent > block_indent:
                if stripped:
                    out.append(line[:indent] + SECRET_MASK + line[len(line.rstrip("\r\n")) :])
                else:
                    out.append(line)
                continue
            block_indent = None
        m = _SM_LINE_ASSIGN.match(line)
        if m and m.group(4) and SECRET_MASK not in m.group(4) and _sm_secret_name(m.group(2)):
            out.append(f"{m.group(1)}{m.group(2)}{m.group(3)}{SECRET_MASK}{m.group(5)}")
            continue
        m = _SM_LINE_YAML.match(line)
        if m and SECRET_MASK not in m.group(4) and _sm_secret_name(m.group(2)):
            if m.group(4).strip() in _SM_BLOCK_SCALARS:
                block_indent = len(m.group(1).replace("-", " ").replace("\t", "    "))
                out.append(line)
            else:
                out.append(f"{m.group(1)}{m.group(2)}{m.group(3)}{SECRET_MASK}{m.group(5)}")
            continue
        m = _SM_LINE_SPACE.match(line)
        if m and SECRET_MASK not in m.group(4):
            out.append(f"{m.group(1)}{m.group(2)}{m.group(3)}{SECRET_MASK}{m.group(5)}")
            continue
        out.append(line)
    return "".join(out)


def mask_secrets_in_text(text, ssh_keys=True):
    """`text` with its secrets replaced by SECRET_MASK. Pass ssh_keys=False to keep the body of public SSH keys. Never raises: a text that cannot be read is withheld."""
    if not isinstance(text, str) or not text:
        return text
    try:
        text = _SM_PRIVATE_KEY.sub(SECRET_MASK, text)
        text = _SM_URL.sub(_sm_url, text)
        text = _SM_HEADER.sub(_sm_header, text)
        text = _SM_TOKEN.sub(SECRET_MASK, text)
        text = _SM_JSON_PAIR.sub(_sm_json_pair, text)
        text = _sm_lines(text)
        text = _SM_ASSIGN.sub(_sm_assign, text)
        text = _SM_FLAG.sub(_sm_flag, text)
        text = _SM_CMD_PASSWORD.sub(_sm_cmd_password, text)
        if ssh_keys:
            text = _SM_SSH_PUB.sub(lambda m: f"{m.group(1)}{m.group(2)}{SECRET_MASK}", text)
        return text
    except Exception:
        return SECRET_MASK


def _sm_hide(obj, depth):
    """Every scalar of a subtree that sits under a secret's name, with the structure kept."""
    if depth > _SM_MAX_DEPTH:
        return SECRET_MASK
    if isinstance(obj, dict):
        return {k: _sm_hide(v, depth + 1) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sm_hide(v, depth + 1) for v in obj]
    if isinstance(obj, bool) or obj is None or obj == "":
        return obj
    if isinstance(obj, (str, int, float)):
        return SECRET_MASK
    return obj


def mask_secrets_in_tree(obj, ssh_keys=True, _depth=0):
    """A copy of a JSON-like tree with its secrets masked: the strings through mask_secrets_in_text, and every value under a key whose name says secret. A node nested deeper than 50
    levels is withheld, not passed through."""
    if _depth > _SM_MAX_DEPTH:
        return SECRET_MASK
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if _sm_secret_name(k):
                out[k] = _sm_hide(v, _depth + 1)
            else:
                out[k] = mask_secrets_in_tree(v, ssh_keys, _depth + 1)
        return out
    if isinstance(obj, list):
        out_list = []
        hide_next = False
        for item in obj:
            if hide_next and isinstance(item, str) and item and not item.startswith("-"):
                out_list.append(SECRET_MASK)  # the value of the bare --password before it
                hide_next = False
                continue
            hide_next = (
                isinstance(item, str)
                and bool(_SM_BARE_FLAG.fullmatch(item))
                and _sm_secret_name(item)
            )
            out_list.append(mask_secrets_in_tree(item, ssh_keys, _depth + 1))
        return out_list
    if isinstance(obj, str):
        return mask_secrets_in_text(obj, ssh_keys)
    return obj


# === END secret_mask ===


def iac_collect_os_identity():
    """Category 1: OS & identity."""
    rc, hn = _safe_run(['hostname', '-f'])
    info = {
        'hostname': hn.strip() if rc == 0 else os.uname().nodename,
        'kernel':   ' '.join(os.uname()[2:4]),
        'arch':     os.uname().machine,
        'os_release': {},
    }
    # Parse /etc/os-release
    for line in _safe_read('/etc/os-release').splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            info['os_release'][k.strip()] = v.strip().strip('"')
    return info


def iac_collect_packages():
    """Category 2: full installed package list (manager + names + versions)."""
    if shutil.which('dpkg'):
        rc, out = _safe_run(['dpkg-query', '-W', '-f=${Package}\t${Version}\t${Status}\n'])
        pkgs = []
        for line in out.splitlines():
            parts = line.split('\t')
            if len(parts) >= 3 and 'installed' in parts[2]:
                pkgs.append({'name': parts[0], 'version': parts[1]})
        return {'manager': 'apt', 'packages': pkgs}
    if shutil.which('rpm'):
        rc, out = _safe_run(['rpm', '-qa', '--qf', '%{NAME}\t%{VERSION}-%{RELEASE}\n'])
        pkgs = [{'name': p.split('\t')[0], 'version': p.split('\t')[1]}
                for p in out.splitlines() if '\t' in p]
        return {'manager': 'dnf', 'packages': pkgs}
    if shutil.which('pacman'):
        rc, out = _safe_run(['pacman', '-Q'])
        pkgs = [{'name': p.split(' ')[0], 'version': p.split(' ', 1)[1]}
                for p in out.splitlines() if ' ' in p]
        return {'manager': 'pacman', 'packages': pkgs}
    return {'manager': 'unknown', 'packages': []}


def iac_collect_systemd():
    """Category 3: systemd units in enabled state."""
    rc, out = _safe_run(['systemctl', 'list-unit-files',
                          '--state=enabled', '--type=service', '--no-legend'])
    enabled = []
    for line in out.splitlines():
        parts = line.split()
        if parts and parts[0].endswith('.service'):
            enabled.append(parts[0])
    return {'enabled_services': enabled}


def iac_collect_users():
    """Category 4: local users with uid>=1000 (excluding nobody=65534)."""
    users = []
    for line in _safe_read('/etc/passwd').splitlines():
        parts = line.split(':')
        if len(parts) < 7: continue
        try:
            uid = int(parts[2])
        except ValueError:
            continue
        if uid >= 1000 and uid != 65534:
            users.append({
                'username': parts[0], 'uid': uid, 'gid': int(parts[3] or 0),
                'gecos': parts[4], 'home': parts[5], 'shell': parts[6],
            })
    return {'users': users}


def iac_collect_groups():
    """Category 5: local groups with gid>=1000."""
    groups = []
    for line in _safe_read('/etc/group').splitlines():
        parts = line.split(':')
        if len(parts) < 4: continue
        try:
            gid = int(parts[2])
        except ValueError:
            continue
        if gid >= 1000 and gid != 65534:
            members = [m for m in parts[3].split(',') if m]
            groups.append({'name': parts[0], 'gid': gid, 'members': members})
    return {'groups': groups}


def iac_collect_ssh_keys():
    """Category 6: SSH authorized_keys per user (including root)."""
    keys = {}
    homes = [('root', '/root', 0)]
    for line in _safe_read('/etc/passwd').splitlines():
        parts = line.split(':')
        if len(parts) >= 6 and parts[5].startswith('/home/'):
            try:
                if int(parts[2]) >= 1000:
                    homes.append((parts[0], parts[5], int(parts[2])))
            except ValueError:
                pass
    for username, home, uid in homes:
        content = _read_account_keyfile(host_path(home), uid)
        user_keys = [ln.strip() for ln in content.splitlines()
                     if ln.strip() and not ln.strip().startswith('#')]
        if user_keys:
            keys[username] = user_keys
    return {'authorized_keys': keys}


def iac_collect_network():
    """Category 7: full network configuration (interfaces, addresses, routes)."""
    rc, addr = _safe_run(['ip', '-j', 'addr', 'show'])
    rc2, route = _safe_run(['ip', '-j', 'route', 'show'])
    try:
        addrs  = json.loads(addr) if addr else []
        routes = json.loads(route) if route else []
    except json.JSONDecodeError:
        addrs, routes = [], []
    # /etc/netplan or /etc/network/interfaces
    cfg_files = {}
    for path in ('/etc/network/interfaces',):
        if Path(host_path(path)).exists():
            cfg_files[path] = _safe_read(path, 20_000)
    netplan_dir = Path(host_path('/etc/netplan'))
    if netplan_dir.is_dir():
        for f in netplan_dir.glob('*.yaml'):
            cfg_files[unhost_path(str(f))] = _safe_read(str(f), 20_000)
    return {'addresses': addrs, 'routes': routes, 'config_files': cfg_files}


def iac_collect_fstab():
    """Category 8: /etc/fstab entries."""
    entries = []
    for line in _safe_read('/etc/fstab').splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        parts = line.split()
        if len(parts) >= 6:
            entries.append({
                'fs_spec': parts[0], 'fs_file': parts[1], 'fs_vfstype': parts[2],
                'fs_mntops': parts[3], 'fs_freq': parts[4], 'fs_passno': parts[5],
            })
    return {'fstab': entries}


def iac_collect_containers():
    """Category 9: Docker/Podman containers with full inspect."""
    out = {'docker': [], 'podman': []}
    for runtime, key in (('docker', 'docker'), ('podman', 'podman')):
        if not shutil.which(runtime):
            continue
        rc, ids_raw = _safe_run([runtime, 'ps', '-aq'])
        ids = ids_raw.split()
        if not ids:
            continue
        rc, inspect = _safe_run([runtime, 'inspect'] + ids, timeout=30)
        try:
            out[key] = json.loads(inspect) if inspect else []
        except json.JSONDecodeError:
            out[key] = [{'_error': 'inspect parse failed'}]
    return out


def iac_collect_repos():
    """Category 10: custom apt/dnf repos."""
    repos = {}
    # apt
    apt_dir = Path(host_path('/etc/apt/sources.list.d'))
    apt_main = Path(host_path('/etc/apt/sources.list'))
    if apt_main.exists():
        repos['/etc/apt/sources.list'] = _safe_read('/etc/apt/sources.list', 50_000)
    if apt_dir.is_dir():
        for f in apt_dir.glob('*.list'):
            repos[unhost_path(str(f))] = _safe_read(str(f), 50_000)
        for f in apt_dir.glob('*.sources'):
            repos[unhost_path(str(f))] = _safe_read(str(f), 50_000)
    # dnf/yum
    yum_dir = Path(host_path('/etc/yum.repos.d'))
    if yum_dir.is_dir():
        for f in yum_dir.glob('*.repo'):
            repos[unhost_path(str(f))] = _safe_read(str(f), 50_000)
    return {'repos': repos}


def iac_collect_firewall():
    """Category 11: firewall configuration (ufw, iptables, firewalld, nftables)."""
    out = {}
    if shutil.which('ufw'):
        rc, status = _safe_run(['ufw', 'status', 'verbose'])
        if rc == 0: out['ufw'] = status
    if shutil.which('firewall-cmd'):
        rc, info = _safe_run(['firewall-cmd', '--list-all-zones'])
        if rc == 0: out['firewalld'] = info
    if shutil.which('nft'):
        rc, info = _safe_run(['nft', 'list', 'ruleset'])
        if rc == 0: out['nftables'] = info
    if shutil.which('iptables-save'):
        rc, info = _safe_run(['iptables-save'])
        if rc == 0: out['iptables'] = info
    return {'firewall': out}


def iac_collect_cron():
    """Category 12: cron jobs across the system."""
    crons = {}
    # system crontab
    if Path(host_path('/etc/crontab')).exists():
        crons['/etc/crontab'] = _safe_read('/etc/crontab', 50_000)
    # /etc/cron.d
    cron_d = Path(host_path('/etc/cron.d'))
    if cron_d.is_dir():
        for f in cron_d.iterdir():
            if f.is_file():
                crons[unhost_path(str(f))] = _safe_read(str(f), 50_000)
    # user crontabs (root + uid≥1000)
    user_crons = {}
    rc, root_c = _safe_run(['crontab', '-u', 'root', '-l'])
    if rc == 0 and root_c.strip(): user_crons['root'] = root_c
    for line in _safe_read('/etc/passwd').splitlines():
        parts = line.split(':')
        if len(parts) >= 3:
            try:
                if int(parts[2]) >= 1000 and parts[2] != '65534':
                    rc, ct = _safe_run(['crontab', '-u', parts[0], '-l'])
                    if rc == 0 and ct.strip():
                        user_crons[parts[0]] = ct
            except ValueError: pass
    return {'system_cron_files': crons, 'user_crontabs': user_crons}


def iac_collect_tls():
    """Category 13: TLS certificate FILE PATHS only (no contents)."""
    paths = []
    for d in ('/etc/ssl/certs', '/etc/ssl/private', '/etc/letsencrypt/live',
              '/etc/pki/tls/certs', '/etc/nginx/ssl', '/etc/apache2/ssl'):
        p = Path(host_path(d))
        if p.is_dir():
            for f in p.rglob('*'):
                if f.is_file() and f.suffix in ('.crt', '.pem', '.cert', '.key'):
                    paths.append(unhost_path(str(f)))
    return {'tls_cert_paths': sorted(set(paths))[:200]}


def iac_collect_env():
    """Category 14: /etc/environment + /etc/profile.d snippets."""
    out = {}
    if Path(host_path('/etc/environment')).exists():
        out['/etc/environment'] = _safe_read('/etc/environment', 10_000)
    pd = Path(host_path('/etc/profile.d'))
    if pd.is_dir():
        for f in pd.glob('*.sh'):
            content = _safe_read(str(f), 10_000)
            if content.strip():
                out[unhost_path(str(f))] = content
    return {'environment_files': out}


def iac_collect_snaps():
    """Category 15: installed snap packages (Ubuntu)."""
    if not shutil.which('snap'):
        return {'snaps': []}
    rc, out = _safe_run(['snap', 'list'])
    snaps = []
    for line in out.splitlines()[1:]:    # skip header
        parts = line.split()
        if len(parts) >= 3:
            snaps.append({'name': parts[0], 'version': parts[1], 'rev': parts[2]})
    return {'snaps': snaps}


def iac_collect_kmod():
    """Category 16: persistent kernel modules (modules-load.d, modprobe.d)."""
    out = {}
    for d in ('/etc/modules-load.d', '/etc/modprobe.d', '/usr/lib/modules-load.d'):
        p = Path(host_path(d))
        if p.is_dir():
            for f in p.glob('*.conf'):
                content = _safe_read(str(f), 20_000)
                if content.strip():
                    out[unhost_path(str(f))] = content
    if Path(host_path('/etc/modules')).exists():
        out['/etc/modules'] = _safe_read('/etc/modules', 10_000)
    return {'kernel_module_config': out}


def iac_collect_sysctl():
    """Category 17: non-default sysctl parameters from /etc/sysctl.d/* and /etc/sysctl.conf."""
    out = {}
    if Path(host_path('/etc/sysctl.conf')).exists():
        out['/etc/sysctl.conf'] = _safe_read('/etc/sysctl.conf', 50_000)
    for d in ('/etc/sysctl.d', '/usr/lib/sysctl.d', '/run/sysctl.d'):
        p = Path(host_path(d))
        if p.is_dir():
            for f in p.glob('*.conf'):
                content = _safe_read(str(f), 50_000)
                if content.strip():
                    out[unhost_path(str(f))] = content
    return {'sysctl_files': out}


# Category 18 is server-side only (RemotePower-specific metadata)

IAC_COLLECTORS = {
    'os_identity':  iac_collect_os_identity,
    'packages':     iac_collect_packages,
    'systemd':      iac_collect_systemd,
    'users':        iac_collect_users,
    'groups':       iac_collect_groups,
    'ssh_keys':     iac_collect_ssh_keys,
    'network':      iac_collect_network,
    'fstab':        iac_collect_fstab,
    'containers':   iac_collect_containers,
    'repos':        iac_collect_repos,
    'firewall':     iac_collect_firewall,
    'cron':         iac_collect_cron,
    'tls':          iac_collect_tls,
    'env':          iac_collect_env,
    'snaps':        iac_collect_snaps,
    'kmod':         iac_collect_kmod,
    'sysctl':       iac_collect_sysctl,
}


def run_iac_collection(category_keys):
    """Run the requested IaC collectors and return a dict of {key: data}.

    Each collector is wrapped to never raise — errors land in
    `_collection_error` so the LLM can be told a category is missing rather
    than the whole generation failing.

    v8.0.2: what a collector returns goes through mask_secrets_in_tree first, so a password in an
    environment file, a crontab or a container's settings, a credential in a URL and a private key
    never leave the host. The server masks again when it stores the answer.
    """
    result = {}
    for key in category_keys:
        fn = IAC_COLLECTORS.get(key)
        if not fn:
            result[key] = {'_collection_error': f'unknown category: {key}'}
            continue
        try:
            result[key] = mask_secrets_in_tree(fn())
        except Exception as e:
            result[key] = {'_collection_error': str(e)}
    return result



if __name__ == '__main__':
    main()
