#!/bin/sh
# RemotePower containerized agent entrypoint (v4.7.0).
#
# Makes binding a Docker host to the server trivial: set RP_SERVER + RP_ENROLL_TOKEN
# and start the container. On first boot it enrolls (naming the device after the
# HOST, not the container id) and persists credentials to /etc/remotepower
# (a mounted volume); every later start reuses them and just runs.
set -eu

CREDS=/etc/remotepower/credentials
AGENT=/usr/local/bin/remotepower-agent
HOST_ROOT="${HOST_ROOT:-/host}"

log() { echo "[entrypoint] $*"; }

# Accept either RP_ENROLL_TOKEN (preferred, matches RP_SERVER) or the agent's
# native REMOTEPOWER_ENROLL_TOKEN.
RP_ENROLL_TOKEN="${RP_ENROLL_TOKEN:-${REMOTEPOWER_ENROLL_TOKEN:-}}"

already_enrolled() {
    [ -s "$CREDS" ] && grep -q '"token"' "$CREDS" 2>/dev/null
}

# Optional fingerprint-pinned CA fetch, for servers using the self-signed CA
# (RP_CA_FINGERPRINT). Mirrors install-client.sh: fetch the CA over plain HTTP
# and refuse to trust it unless its SHA-256 fingerprint matches — so a MITM on
# that first, pre-TLS fetch cannot substitute its own CA.
install_ca() {
    [ -n "${RP_CA_FINGERPRINT:-}" ] || return 0
    [ -f /etc/remotepower/ca.crt ] && return 0
    # 8.0.2: the server's own address first, port included, then the plain-HTTP copy on port 80. It asked http://host:port/ca.crt, which is plain HTTP on the TLS port of a
    # server that is published on a custom port (https://rp.internal:8460), so the fetch failed. The fingerprint authenticates the bytes, so the first fetch does not
    # check the certificate (the CA that signed it is what is being fetched), as install-client.sh does.
    case "$RP_SERVER" in
        http://*|https://*) base="${RP_SERVER%/}" ;;
        *)                  base="https://${RP_SERVER%/}" ;;
    esac
    base=$(printf '%s' "$base" | sed -E 's#^(https?://[^/]*)/.*$#\1#')
    host=$(printf '%s' "$base" | sed -E 's#^https?://##; s#:[0-9]+$##')
    log "Fetching CA from $base/ca.crt for fingerprint pinning…"
    # A private temp file, not a fixed /tmp name: the fingerprint is checked on this
    # file and the same file is then installed, so nobody else may be able to swap it.
    ca_tmp=$(mktemp) || return 1
    if ! curl -fsSk "$base/ca.crt" -o "$ca_tmp" 2>/dev/null && ! curl -fsS "http://$host/ca.crt" -o "$ca_tmp"; then
        rm -f "$ca_tmp"
        log "ERROR: could not fetch CA from $base/ca.crt or http://$host/ca.crt"; return 1
    fi
    # Keep only the first certificate of the file, then check and install that same file. `openssl x509`
    # reads the first certificate and ignores the rest, so a file that began with the real CA (which anyone can
    # fetch) and went on with another one used to pass the fingerprint check and be trusted whole.
    ca_one=$(mktemp) || { rm -f "$ca_tmp"; return 1; }
    if openssl x509 -in "$ca_tmp" -out "$ca_one" 2>/dev/null && [ -s "$ca_one" ]; then
        cat "$ca_one" > "$ca_tmp"
        rm -f "$ca_one"
    else
        rm -f "$ca_tmp" "$ca_one"
        log "ERROR: the file fetched for the CA is not a certificate"; return 1
    fi
    got=$(openssl x509 -in "$ca_tmp" -noout -fingerprint -sha256 2>/dev/null \
          | sed 's/^.*=//; s/://g' | tr 'A-F' 'a-f')
    want=$(printf '%s' "$RP_CA_FINGERPRINT" | sed 's/://g' | tr 'A-F' 'a-f')
    if [ -z "$got" ] || [ "$got" != "$want" ]; then
        rm -f "$ca_tmp"
        log "ERROR: CA fingerprint mismatch (got '$got', want '$want') — refusing to trust"
        return 1
    fi
    chmod 644 "$ca_tmp"
    mv "$ca_tmp" /etc/remotepower/ca.crt
    log "CA verified + installed at /etc/remotepower/ca.crt"
}

host_name() {
    # The HOST's hostname (so the device isn't named after the container id).
    if [ -n "${RP_DEVICE_NAME:-}" ]; then
        printf '%s' "$RP_DEVICE_NAME"; return
    fi
    if [ -r "$HOST_ROOT/etc/hostname" ]; then
        head -n1 "$HOST_ROOT/etc/hostname" | tr -d '[:space:]'; return
    fi
    hostname
}

if already_enrolled; then
    log "Already enrolled — reusing $CREDS"
else
    : "${RP_SERVER:?RP_SERVER is required for first-time enrollment (e.g. https://remote.example.com)}"
    : "${RP_ENROLL_TOKEN:?RP_ENROLL_TOKEN (or REMOTEPOWER_ENROLL_TOKEN) is required for first-time enrollment}"
    install_ca
    [ -f /etc/remotepower/ca.crt ] && export RP_CA_BUNDLE="${RP_CA_BUNDLE:-/etc/remotepower/ca.crt}"
    name=$(host_name)
    log "Enrolling '$name' with $RP_SERVER …"
    # SECURITY: pass the token via the env var the agent already reads, NOT as a
    # --token argv flag. With `pid: host` the container's argv (and thus the
    # token) is world-readable on the host via /proc/<pid>/cmdline / ps /
    # `docker top`; a process's environ is only readable by root/same-uid.
    REMOTEPOWER_ENROLL_TOKEN="$RP_ENROLL_TOKEN" \
        "$AGENT" enroll-token --server "$RP_SERVER" --name "$name"
fi

# Self-signed CA also needed by the run loop.
[ -f /etc/remotepower/ca.crt ] && export RP_CA_BUNDLE="${RP_CA_BUNDLE:-/etc/remotepower/ca.crt}"

log "Starting agent (HOST_ROOT=$HOST_ROOT, interval=${RP_INTERVAL:-60}s)…"
# 8.0.2: the enrolment token has done its work (the agent is enrolled, or it was before). It would otherwise stay in the environment of the agent, which runs as root, and of every program the agent starts.
unset RP_ENROLL_TOKEN REMOTEPOWER_ENROLL_TOKEN
exec "$AGENT" run --interval "${RP_INTERVAL:-60}"
