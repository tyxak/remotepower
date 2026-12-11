#!/bin/bash
set -euo pipefail

DATA_DIR="/var/lib/remotepower"
USERS_FILE="$DATA_DIR/users.json"

# ── Who runs what ─────────────────────────────────────────────────────────────
# This script starts as root because the first boot has root-only work to do: it owns
# the data volume, writes the nginx settings and generates the CA. Nothing that answers a
# request needs root, so the app server, the scheduler and every daemon are started through
# APP_DROP and run as www-data, the same user a bare-metal install uses. The nginx master
# stays root, as in the Debian package, and runs its workers as www-data (the `user` line
# of the stock nginx.conf). Without this, a bug in the app server would be root in the
# container with write access to the whole volume.
#
# setpriv comes with util-linux, which every Debian image carries. If it is somehow absent
# the container stops here: starting the app as root without saying so is the one outcome
# this block exists to prevent. HOME is set to what www-data has on a normal host, because
# root's /root is not readable by it.
command -v setpriv >/dev/null 2>&1 || {
    echo "[!] setpriv (util-linux) is missing, so the app server cannot be started as www-data." >&2
    exit 1
}
APP_USER=www-data
APP_DROP=(env HOME=/var/www setpriv --reuid="$APP_USER" --regid="$APP_USER" --init-groups)

chmod 700 "$DATA_DIR"

# The data volume belongs to the app account, so it can leave a symbolic link behind, and this script writes into the volume as root:
# Python's write_text() would follow the link and overwrite whatever it points at. Every read and write of a volume file below goes
# through these two functions, which open the final path component with O_NOFOLLOW and stop with a message instead (7.5.0).
RP_SAFE_IO='
import os, sys

def safe_read(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return None
    except OSError as e:
        sys.exit("[!] %s cannot be opened without following a link (%s). Remove it and start again." % (path, e.strerror))
    with os.fdopen(fd) as f:
        return f.read()

def safe_write(path, text, mode=0o644):
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, mode)
    except OSError as e:
        sys.exit("[!] %s cannot be written without following a link (%s). Remove it and start again." % (path, e.strerror))
    with os.fdopen(fd, "w") as f:
        f.write(text)
'
# python3 - reads the script from stdin: the shared functions first, then the heredoc that follows the call
rp_py() { { printf '%s\n' "$RP_SAFE_IO"; cat; } | python3 -; }

# Write agent version into config.json
rp_py <<'PYEOF'
import json, re
from pathlib import Path

agent = Path('/var/www/remotepower/agent/remotepower-agent').read_text()
m = re.search(r"VERSION\s*=\s*['\"]([^'\"]+)['\"]", agent)
agent_v = m.group(1) if m else 'unknown'

api = Path('/var/www/remotepower/cgi-bin/api.py').read_text()
m = re.search(r"SERVER_VERSION\s*=\s*['\"]([^'\"]+)['\"]", api)
server_v = m.group(1) if m else agent_v

cfg_path = '/var/lib/remotepower/config.json'
cfg = json.loads(safe_read(cfg_path) or '{}')
cfg['agent_version'] = agent_v
cfg['server_version'] = server_v
safe_write(cfg_path, json.dumps(cfg, indent=2))
PYEOF

# ── Does Postgres already have real bootstrap data? ──────────────────────────
# v6.1.0 originally gated admin-bootstrap on `users.json` and Postgres
# migration on a separate `$DATA_DIR/.pg_migrated` marker — both living on
# the app-data volume (`remotepower_data`), which has an INDEPENDENT lifecycle
# from the actual Postgres volume (`remotepower_pg`). Resetting just the data
# volume (e.g. to force-regenerate the admin account) made both files look
# like "first boot" to a Postgres store that still held real users/config/
# satellites — silently overwriting it with a fresh near-empty snapshot, and
# printing a "GENERATED ADMIN CREDENTIALS" banner for credentials that could
# never actually log in (the app was still reading Postgres, unaffected).
# Fix: ask Postgres itself whether it already has bootstrap data, and gate
# BOTH the admin-mint and the migration on that live answer instead of on a
# marker file that can drift out of sync with the store it's meant to guard.
PG_HAS_USERS=""
if [ "${RP_STORAGE_BACKEND:-}" = "postgres" ] && [ -n "${RP_PG_DSN:-}" ]; then
    if RP_PG_DSN="$RP_PG_DSN" python3 - <<'PYEOF'
import os, sys
from pathlib import Path
sys.path.insert(0, '/var/www/remotepower/cgi-bin')
import storage_pg
storage_pg.configure_dsn(os.environ['RP_PG_DSN'])
try:
    storage_pg._connect(None)
    users = storage_pg.load(Path('/var/lib/remotepower/users.json'))
except Exception as e:
    print(f'[!] could not query Postgres for existing users: {e}', file=sys.stderr)
    sys.exit(2)
sys.exit(0 if users else 1)
PYEOF
    then
        PG_HAS_USERS="yes"
    fi
    # exit code 2 (Postgres unreachable) falls through with PG_HAS_USERS
    # unset, same as "no" — the admin-bootstrap/migration blocks below will
    # attempt to proceed and their own error handling covers a down database.
fi

# Create admin user if users.json doesn't exist AND Postgres (when that's the
# backend) doesn't already have real users — otherwise this would mint local
# credentials that can never log in against an already-bootstrapped Postgres.
if [ ! -f "$USERS_FILE" ] && [ "$PG_HAS_USERS" != "yes" ]; then
    RP_ADMIN_USER="${RP_ADMIN_USER:-admin}"
    # v2.2.6: if RP_ADMIN_PASS isn't set, generate a strong random
    # password instead of refusing to start. The password is printed
    # ONCE to the container log with a loud banner — grab it with
    # `docker logs <container>`. This is far better than the old
    # behaviour (either a hard-coded `changeme` default in
    # docker-compose.yml, or no admin user at all).
    GENERATED=""
    if [ -z "${RP_ADMIN_PASS:-}" ]; then
        # 18 url-safe chars from the kernel CSPRNG via Python's secrets
        RP_ADMIN_PASS="$(python3 -c 'import secrets; print(secrets.token_urlsafe(18))')"
        GENERATED="yes"
    fi
    echo "[*] Creating admin user: $RP_ADMIN_USER"
    # Pass credentials via the environment, NOT shell-interpolated into the
    # Python source: a password containing a quote/backslash/newline would
    # otherwise break the literal (container fails to start) or inject Python.
    # The quoted heredoc delimiter ('PYEOF') disables all shell expansion.
    RP_ADMIN_USER="$RP_ADMIN_USER" RP_ADMIN_PASS="$RP_ADMIN_PASS" USERS_FILE="$USERS_FILE" \
        rp_py <<'PYEOF'
import json, time, hashlib, os, secrets
user = os.environ['RP_ADMIN_USER']
pw   = os.environ['RP_ADMIN_PASS']
try:
    import bcrypt
except ImportError:
    bcrypt = None
# bcrypt reads 72 bytes at most (bcrypt 5 refuses more), so a longer password (an `openssl rand -hex 64` in a compose file) gets the salted
# PBKDF2 hash the server also reads, as api.py's hash_password() does. The fallback used to be a bare SHA-256, which the server no longer accepts.
if bcrypt is not None and len(pw.encode()) <= 72:
    pw_hash = bcrypt.hashpw(pw.encode(), bcrypt.gensalt(12)).decode()
else:
    salt = secrets.token_bytes(16)
    iters = 600_000
    pw_hash = f'pbkdf2${iters}${salt.hex()}${hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, iters).hex()}'
path = os.environ['USERS_FILE']
users = {
    user: {
        'password_hash': pw_hash,
        'role': 'admin',
        'created': int(time.time())
    }
}
safe_write(path, json.dumps(users, indent=2))
PYEOF
    chown www-data:www-data "$USERS_FILE"
    echo "[+] Admin user created"
    if [ -n "$GENERATED" ]; then
        echo ""
        echo "  ╔══════════════════════════════════════════════════════════╗"
        echo "  ║  GENERATED ADMIN CREDENTIALS — SAVE THESE NOW             ║"
        echo "  ║  This password is shown ONCE and is not stored anywhere.  ║"
        echo "  ╠══════════════════════════════════════════════════════════╣"
        printf  "  ║  username : %-44s ║\n" "$RP_ADMIN_USER"
        printf  "  ║  password : %-44s ║\n" "$RP_ADMIN_PASS"
        echo "  ╠══════════════════════════════════════════════════════════╣"
        echo "  ║  Change it after first login: Settings, or run            ║"
        echo "  ║  python3 cgi-bin/remotepower-passwd inside the container.  ║"
        echo "  ╚══════════════════════════════════════════════════════════╝"
        echo ""
    fi
    # Don't leave the password sitting in the environment
    unset RP_ADMIN_PASS
fi

# ── Co-located scanner satellite token (v6.1+; default on) ──────────────────
# RP_WITH_SCANNER=1 (default) mints a local scanner-satellite token directly
# into satellites.json (same file-write pattern as the admin user above) and
# drops the plaintext token into a 0600 file for the `scanner` compose service
# to read — satellites.json only ever stores the HASH (see
# handle_satellites_create in api.py), so the plaintext has to go somewhere
# once, same as the generated admin password above. Idempotent across
# restarts: skipped once the token file exists.
SCANNER_TOKEN_FILE="$DATA_DIR/.scanner-token"
if { [ "${RP_WITH_SCANNER:-1}" = "1" ] || [ "${RP_WITH_SCANNER:-1}" = "true" ]; } \
        && [ ! -f "$SCANNER_TOKEN_FILE" ]; then
    echo "[*] RP_WITH_SCANNER set — minting a local scanner satellite token"
    RP_DATA_DIR="$DATA_DIR" rp_py <<'PYEOF'
import json, os, time, secrets, hashlib

data_dir = os.environ['RP_DATA_DIR']
sats_path = os.path.join(data_dir, 'satellites.json')
sats = json.loads(safe_read(sats_path) or '{}')

token = secrets.token_urlsafe(32)
sid = secrets.token_hex(8)
sats[sid] = {
    'name': 'local-scanner',
    'token_hash': hashlib.sha256(token.encode('utf-8')).hexdigest(),
    'created': int(time.time()),
    'last_seen': None,
    'last_ip': '',
    'scanner': True,
}
safe_write(sats_path, json.dumps(sats, indent=2))
safe_write(os.path.join(data_dir, '.scanner-token'), token, 0o600)
PYEOF
    chown www-data:www-data "$DATA_DIR/satellites.json" "$SCANNER_TOKEN_FILE"
    chmod 600 "$SCANNER_TOKEN_FILE"
    echo "[+] Scanner satellite token minted — Security → Pentest is ready once the scanner service is up"
fi

# ── Warn on the default Postgres password ────────────────────────────────────
# docker-compose.yml's RP_PG_PASSWORD default (remotepower-dev-changeme) is
# static and public (it's in the open-source repo) — unlike the admin password,
# it can't be auto-generated here (Postgres already initialized with it by the
# time this container boots; the value has to come from the docker-compose
# invocation itself). Postgres has no host port mapping, so this isn't
# internet-reachable, but warn loudly and repeatedly (every boot) so it
# doesn't go unnoticed, matching the TLS-not-configured warning below.
if [ -n "${RP_PG_DSN:-}" ] && printf '%s' "$RP_PG_DSN" | grep -q 'remotepower-dev-changeme'; then
    echo ""
    echo "  ╔══════════════════════════════════════════════════════════╗"
    echo "  ║  WARNING: DEFAULT POSTGRES PASSWORD IN USE                ║"
    echo "  ║  RP_PG_DSN still has the built-in default password —      ║"
    echo "  ║  it's public (in the open-source repo). Not internet-     ║"
    echo "  ║  reachable (no host port mapping), but set your own:      ║"
    echo "  ║    RP_PG_PASSWORD=<random> docker compose up -d           ║"
    echo "  ╚══════════════════════════════════════════════════════════╝"
    echo ""
fi

# ── Auto-migrate bootstrap data into Postgres (v6.1+ default topology) ──────
# The admin user + scanner token above are written to the JSON files first
# (bcrypt/etc run before any storage backend is chosen). When
# RP_STORAGE_BACKEND=postgres — this container's default per docker-compose.yml
# — that data is invisible to the app until migrated in, so a fresh
# `docker compose up -d` would print an admin password that can't log in.
# Run the same migration Settings → Advanced → Storage backend uses
# (_migrate_storage_pg in api.py) directly, once, before nginx starts serving.
# RP_STORAGE_BACKEND is unset for this one subprocess so `load()` inside the
# migration reads the JSON source data, not (empty) Postgres.
#
# Gated on PG_HAS_USERS (computed above by querying Postgres itself), NOT a
# DATA_DIR marker file — a marker on the app-data volume can't distinguish
# "never migrated" from "the data volume was reset but Postgres still has
# real data," which previously caused this block to blindly overwrite live
# Postgres rows with a freshly re-bootstrapped, near-empty JSON snapshot.
if [ "${RP_STORAGE_BACKEND:-}" = "postgres" ] && [ -n "${RP_PG_DSN:-}" ] \
        && [ "$PG_HAS_USERS" != "yes" ]; then
    echo "[*] RP_STORAGE_BACKEND=postgres — migrating bootstrap data into Postgres"
    if RP_DATA_DIR="$DATA_DIR" RP_PG_DSN="$RP_PG_DSN" \
            env -u RP_STORAGE_BACKEND python3 - <<'PYEOF'
import os
import sys
sys.path.insert(0, '/var/www/remotepower/cgi-bin')
import api
result = api._migrate_storage_pg('postgres', os.environ['RP_PG_DSN'], log=print)
print('[migrate]', result)
sys.exit(0 if result.get('ok') else 1)
PYEOF
    then
        echo "[+] Bootstrap data migrated into Postgres"
    else
        # v6.1.1: this migrates EVERY file in DATA_DIR (devices, alerts, CVE
        # cache, config, everything), not just bootstrap accounts -- and the
        # Settings UI migration is NOT a usable retry here: it 409s as long
        # as RP_STORAGE_BACKEND stays set (which it does, above), and there's
        # no admin session to reach it with anyway when Postgres has no users
        # yet. The real retry is `docker compose up -d` again -- this block
        # re-runs on every boot until PG_HAS_USERS sees real data. Starting
        # the app now regardless (rather than exiting) is intentional: it lets
        # you reach the container's logs/exec to diagnose Postgres without a
        # crash-loop, at the cost of serving an empty/partial DB until fixed.
        echo "[!] Postgres migration failed -- the server is about to start" >&2
        echo "[!] serving an EMPTY OR PARTIAL Postgres database. Your real data is" >&2
        echo "[!] untouched on the volume, in the original JSON files. Fix whatever" >&2
        echo "[!] Postgres error is above, then: docker compose up -d (again) -- this" >&2
        echo "[!] retries automatically on every boot. The Settings UI migration will" >&2
        echo "[!] refuse (409) as long as RP_STORAGE_BACKEND=postgres is set." >&2
    fi
fi

# ── Opt-in self-signed TLS (v4.5.0) ──────────────────────────────────────────
# RP_TLS_SELFSIGNED=1 makes the container terminate TLS itself: generate a CA +
# leaf into the persistent data volume (once) and serve HTTPS on :8443. Prefer a
# real cert / reverse proxy for production — see docs/tls-selfsigned.md.
if [ "${RP_TLS_SELFSIGNED:-}" = "1" ] || [ "${RP_TLS_SELFSIGNED:-}" = "true" ]; then
    TLS_HOST="${RP_TLS_HOST:-localhost}"
    TLS_DIR=/var/lib/remotepower/tls
    if [ ! -f "$TLS_DIR/server.crt" ]; then
        # The volume belongs to the app account, and the generator writes as root: a link left there would be followed.
        if [ -L "$TLS_DIR" ] || [ -n "$(find "$TLS_DIR" -type l 2>/dev/null)" ]; then
            echo "[!] $TLS_DIR holds a symbolic link, so no certificate is written there. Remove it and start again." >&2
            exit 1
        fi
        # v6.1.0: always add "remotepower" as a second SAN — that's the fixed
        # Docker Compose service/container name the co-located `scanner`
        # service connects to (RP_SERVER_URL=https://remotepower:8443 in
        # docker/scanner-entrypoint.sh), which is never the same as
        # RP_TLS_HOST (the operator's external hostname). Without it the
        # scanner's cert-pinned TLS verification fails with a hostname
        # mismatch even though it trusts the right CA. Harmless to include
        # even when the scanner is disabled.
        echo "[*] RP_TLS_SELFSIGNED set — generating self-signed CA + leaf for ${TLS_HOST} (+ remotepower)"
        # mktemp: a fixed /tmp name is writable by the unprivileged nginx/gunicorn user, who
        # could pre-place a symlink and have this root redirect overwrite its target.
        GENCA_LOG="$(mktemp)" || exit 1
        /usr/local/bin/rp-gen-ca --host "$TLS_HOST" --host remotepower --dir "$TLS_DIR" >"$GENCA_LOG" 2>&1 || {
            echo "[!] cert generation failed:"; cat "$GENCA_LOG"; rm -f "$GENCA_LOG"; exit 1; }
        rm -f "$GENCA_LOG"
    fi
    chown -R www-data:www-data "$TLS_DIR" 2>/dev/null || true
    ln -sf /etc/nginx/sites-available/remotepower-tls /etc/nginx/sites-enabled/remotepower
    # The HTTP -> HTTPS redirect has to name the port HTTPS is PUBLISHED on, which only
    # docker-compose.yml knows (RP_HTTPS_PORT -> RP_PUBLIC_HTTPS_PORT). 443 or unset: no port.
    case "${RP_PUBLIC_HTTPS_PORT:-443}" in
        443|"") ;;
        *[!0-9]*) echo "[!] RP_PUBLIC_HTTPS_PORT=${RP_PUBLIC_HTTPS_PORT} is not a port number; the HTTP redirect will not name a port" >&2 ;;
        *) printf 'map $host $rp_https_suffix { default ":%s"; }\n' "$RP_PUBLIC_HTTPS_PORT" \
               > /etc/nginx/conf.d/remotepower-https-port.conf ;;
    esac
    FP="$(openssl x509 -in "$TLS_DIR/ca.crt" -noout -fingerprint -sha256 | sed 's/^.*=//')" || true
    echo ""
    echo "  ╔══════════════════════════════════════════════════════════╗"
    echo "  ║  SELF-SIGNED TLS ENABLED — HTTPS on container :8443       ║"
    echo "  ╠══════════════════════════════════════════════════════════╣"
    echo "  ║  Enroll agents with this CA fingerprint (pin it):         ║"
    echo "  ║  $FP"
    echo "  ║  install-client.sh --server https://${TLS_HOST} --ca-fingerprint <above>"
    echo "  ╚══════════════════════════════════════════════════════════╝"
    echo ""
fi

# ── SSH gateway secret (opt-in: RP_WITH_SSHGW=1) ─────────────────────────────
# The gateway is the one sidecar that listens on a public port, so it is off by
# default. The daemon and the app server share one secret. It is created once in
# the data volume (or taken from RP_SSHGW_SECRET) and exported HERE, before
# gunicorn starts, because the app reads RP_SSHGW_SECRET from its environment.
# The daemon itself starts further down. See docs/sshgw.md.
SSHGW_ON=0
SSHGW_DIR="$DATA_DIR/sshgw"
if [ "${RP_WITH_SSHGW:-0}" = "1" ] || [ "${RP_WITH_SSHGW:-0}" = "true" ]; then
    SSHGW_ON=1
    # As root, in a volume the app account owns: a link here would be read into the secret and written through (see RP_SAFE_IO).
    for p in "$SSHGW_DIR" "$SSHGW_DIR/secret"; do
        if [ -L "$p" ]; then echo "[!] $p is a symbolic link. Remove it and start again." >&2; exit 1; fi
    done
    mkdir -p "$SSHGW_DIR"
    chmod 700 "$SSHGW_DIR"
    if [ -z "${RP_SSHGW_SECRET:-}" ]; then
        if [ ! -s "$SSHGW_DIR/secret" ]; then
            ( umask 077; openssl rand -hex 32 > "$SSHGW_DIR/secret" )
        fi
        RP_SSHGW_SECRET="$(tr -d '[:space:]' < "$SSHGW_DIR/secret")"
    fi
    ( umask 077; printf '%s' "$RP_SSHGW_SECRET" > "$SSHGW_DIR/secret" )
    export RP_SSHGW_SECRET
    echo "[*] SSH gateway enabled (RP_WITH_SSHGW)"
fi

# ── Web terminal + file manager (opt-in: RP_WITH_WEBTERM=1) ──────────────────
# The browser terminal and the SFTP file manager are one WebSocket daemon that
# speaks SSH to the hosts you name; without it the Files page says "WebSocket
# error" (issue #36). It listens on 127.0.0.1:8765 only, and nginx proxies
# /api/webterm/connect to it. It shares a secret with the app, which reads it
# from RP_WEBTERM_SECRET, so the secret is created (once, in the data volume) or
# taken from the environment and exported HERE, before gunicorn starts. Off by
# default because it gives the container an SSH client that an admin can aim at
# any address it can reach. The daemon itself starts further down.
WEBTERM_ON=0
WEBTERM_DIR="$DATA_DIR/webterm"
if [ "${RP_WITH_WEBTERM:-0}" = "1" ] || [ "${RP_WITH_WEBTERM:-0}" = "true" ]; then
    WEBTERM_ON=1
    for p in "$WEBTERM_DIR" "$WEBTERM_DIR/secret" "$DATA_DIR/webterm-sessions"; do
        if [ -L "$p" ]; then echo "[!] $p is a symbolic link. Remove it and start again." >&2; exit 1; fi
    done
    mkdir -p "$WEBTERM_DIR" "$DATA_DIR/webterm-sessions"
    chmod 700 "$WEBTERM_DIR" "$DATA_DIR/webterm-sessions"
    if [ -z "${RP_WEBTERM_SECRET:-}" ]; then
        if [ ! -s "$WEBTERM_DIR/secret" ]; then
            ( umask 077; openssl rand -hex 32 > "$WEBTERM_DIR/secret" )
        fi
        RP_WEBTERM_SECRET="$(tr -d '[:space:]' < "$WEBTERM_DIR/secret")"
    fi
    ( umask 077; printf '%s' "$RP_WEBTERM_SECRET" > "$WEBTERM_DIR/secret" )
    export RP_WEBTERM_SECRET
    echo "[*] Web terminal enabled (RP_WITH_WEBTERM)"
fi

# ── Persistent gunicorn/Flask app tier (v6.1.0+, the only server) ────────────
# server/cgi-bin/wsgi.py is a real Flask app; nginx's shipped location snippets
# (docker/nginx-docker-locations.conf, nginx-docker-tls.conf) already proxy_pass
# to it — no runtime rewrite needed. See docs/wsgi.md.
# Everything above ran as root and may have left root-owned files in the volume (config.json,
# the CA, the daemons' secrets, whatever an older root-run image wrote). The app server and the
# daemons below are not root any more, so hand the volume to them once, here, after the last
# root write and before the first service starts. `chown -R` does not follow symlinks.
chown -R "$APP_USER:$APP_USER" "$DATA_DIR"
chmod 700 "$DATA_DIR"

echo "[*] Starting gunicorn on 127.0.0.1:8090 as $APP_USER..."
cd /var/www/remotepower/cgi-bin
RP_DATA_DIR=/var/lib/remotepower \
  "${APP_DROP[@]}" gunicorn --workers 2 --threads 8 --timeout 120 --keep-alive 75 --max-requests 1000 --max-requests-jitter 100 --bind 127.0.0.1:8090 wsgi:application &
cd /
echo "[+] gunicorn started (pid $!)"

# ── Out-of-band maintenance scheduler (default on, see RP_EXTERNAL_SCHEDULER above) ──
# RP_EXTERNAL_SCHEDULER=1 launches scheduler.py in the background; the app
# server's request path stops running the cadence (gunicorn inherits the env
# var). Unset = the cadence piggy-backs on requests instead.
if [ "${RP_EXTERNAL_SCHEDULER:-}" = "1" ] || [ "${RP_EXTERNAL_SCHEDULER:-}" = "true" ]; then
    echo "[*] RP_EXTERNAL_SCHEDULER set — launching scheduler.py in the background"
    RP_DATA_DIR=/var/lib/remotepower \
        "${APP_DROP[@]}" python3 /var/www/remotepower/cgi-bin/scheduler.py &
    echo "[+] scheduler started (pid $!)"
fi

# ── Agent push (wake-nudge) daemon (default on; RP_WITH_PUSH=0 to skip) ───────
# Tiny idle-until-used WebSocket daemon so the push channel is a single toggle
# (Settings → Advanced → push_enabled). nginx routes /api/push/connect to it on
# 127.0.0.1:8766. It reads device tokens through the active storage backend
# (inherits RP_PG_DSN from the container env under Postgres). See docs/push.md.
if [ "${RP_WITH_PUSH:-1}" = "1" ] || [ "${RP_WITH_PUSH:-1}" = "true" ]; then
    echo "[*] Starting the agent push daemon on 127.0.0.1:8766 (idle until push_enabled)"
    RP_DATA_DIR=/var/lib/remotepower RP_CGI_BIN=/var/www/remotepower/cgi-bin \
        "${APP_DROP[@]}" python3 /usr/local/bin/remotepower-push &
    echo "[+] push daemon started (pid $!)"
fi

# ── SSH gateway daemon (opt-in; the secret was set up above) ─────────────────
# SSH on 0.0.0.0:2222 (publish it with a `ports:` mapping), agent tunnels on
# 127.0.0.1:8767 behind nginx's /api/sshgw/tunnel. The host key lives in the
# data volume, so the fingerprint people verify survives a container rebuild.
if [ "$SSHGW_ON" = "1" ]; then
    echo "[*] Starting the SSH gateway on 0.0.0.0:2222 (agent tunnels on 127.0.0.1:8767)"
    RP_CGI_BIN=/var/www/remotepower/cgi-bin \
    SSHGW_SECRET_FILE="$SSHGW_DIR/secret" \
    SSHGW_HOST_KEY="$SSHGW_DIR/ssh_host_ed25519_key" \
        "${APP_DROP[@]}" python3 /usr/local/bin/remotepower-sshgw --verbose &
    echo "[+] SSH gateway started (pid $!); host key fingerprint is in these logs"
fi

# ── Web terminal daemon (opt-in; the secret was set up above) ────────────────
# Tickets are read through the storage backend (it inherits RP_PG_DSN from the
# container env under Postgres), and the audit and host-key calls go straight to
# gunicorn on loopback: the HTTP server on 8080 redirects everything but /api/health
# to HTTPS when RP_TLS_SELFSIGNED=1.
if [ "$WEBTERM_ON" = "1" ]; then
    echo "[*] Starting the web terminal on 127.0.0.1:8765"
    RP_DATA_DIR=/var/lib/remotepower RP_CGI_BIN=/var/www/remotepower/cgi-bin \
        "${APP_DROP[@]}" python3 /usr/local/bin/remotepower-webterm \
            --host 127.0.0.1 --port 8765 --data-dir /var/lib/remotepower \
            --api-base http://127.0.0.1:8090/api \
            --secret-file "$WEBTERM_DIR/secret" --verbose &
    echo "[+] web terminal started (pid $!)"
fi

# First-greeting to the logs — the address to open.
_scheme=http
if [ "${RP_TLS_SELFSIGNED:-}" = "1" ] || [ "${RP_TLS_SELFSIGNED:-}" = "true" ]; then _scheme=https; fi
echo ""
echo "  ──────────────────────────────────────────────"
echo "   RemotePower is live  →  ${_scheme}://${RP_TLS_HOST:-localhost}"
echo "   Log in as 'admin' (one-time password printed above on first boot)."
echo "  ──────────────────────────────────────────────"
echo ""

# Start nginx in foreground
echo "[*] Starting nginx..."
exec nginx -g 'daemon off;'
