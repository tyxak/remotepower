#!/usr/bin/env bash
# RemotePower — macOS client installer (launchd).
# Run with sudo on each Mac you want in the fleet. Enrolls the agent and starts
# it as a LaunchDaemon so it runs at boot regardless of login.
#
# Usage:
#   sudo bash client/install-macos.sh --server https://rp.example.com --pin 123456
#   sudo bash client/install-macos.sh https://rp.example.com 123456      (positional, as before)
#   sudo bash client/install-macos.sh                                     (asks for both)
#
# Options:
#   --server URL          RemotePower server address (https://...).
#   --pin PIN             Enrollment PIN, from Enroll host in the dashboard.
#   --ca-fingerprint FP   SHA-256 fingerprint of your internal CA. The CA is fetched from
#                         <server>/ca.crt (the server's own port) and verified against
#                         it before it is trusted.
#   --ca PATH|URL         Use this CA certificate instead of <host>/ca.crt.
#   -h, --help            Show this help.
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
info()    { echo -e "${CYAN}[*]${NC} $*"; }
success() { echo -e "${GREEN}[✓]${NC} $*"; }
warn()    { echo -e "${YELLOW}[!]${NC} $*"; }
die()     { echo -e "${RED}[✗]${NC} $*"; exit 1; }

# Positional SERVER / PIN for back-compat; flags add the self-signed CA story.
SERVER=""; PIN=""; CA_FP=""; CA_SRC=""
while [ $# -gt 0 ]; do
  case "$1" in
    --ca-fingerprint) CA_FP="${2:?--ca-fingerprint needs a value}"; shift 2 ;;
    --ca)             CA_SRC="${2:?--ca needs a value}"; shift 2 ;;
    --server)         SERVER="${2:?--server needs a value}"; shift 2 ;;
    --pin)            PIN="${2:?--pin needs a value}"; shift 2 ;;
    -h|--help)        awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit 0 ;;
    -*)               die "unknown option: $1 (try --help)" ;;
    *) if [ -z "$SERVER" ]; then SERVER="$1"; elif [ -z "$PIN" ]; then PIN="$1"; fi; shift ;;
  esac
done

# After the arguments, so that --help and a mistyped option answer without root.
[ "$(id -u)" -eq 0 ] || die "Run as root: sudo bash client/install-macos.sh"
[ "$(uname -s)" = "Darwin" ] || die "This installer is for macOS. Use install-client.sh (Linux) or install-windows.ps1 (Windows)."
command -v python3 >/dev/null || die "python3 not found — install it (e.g. 'xcode-select --install' or Homebrew)."

# ── Where the agent lives ─────────────────────────────────────────────────────
# The daemon runs as root from this file, so nobody but root may be able to replace it. /usr/local/bin belongs to root on a clean
# Mac, but on an Intel Mac Homebrew hands it to the person who installed Homebrew, and anything running as that person could put
# a program of its own where the agent is and be root at the next start. When the directory is not root's alone the agent goes to
# /Library/PrivilegedHelperTools, where macOS keeps the programs a LaunchDaemon runs. `stat -f` is the BSD form; this script runs
# on macOS only.
dir_is_roots() {   # $1: a directory; succeeds when root owns it and neither its group nor others can write to it
  local owner mode
  owner="$(stat -f '%u' "$1" 2>/dev/null)" || return 1
  mode="$(stat -f '%Lp' "$1" 2>/dev/null)" || return 1
  [ "$owner" = "0" ] && [ $(( 8#$mode & 8#022 )) -eq 0 ]
}
pick_agent_dir() { # prints the directory the agent is installed into
  if [ -d /usr/local/bin ]; then
    if dir_is_roots /usr/local/bin; then echo /usr/local/bin; else echo /Library/PrivilegedHelperTools; fi
  elif [ ! -d /usr/local ] || dir_is_roots /usr/local; then
    echo /usr/local/bin      # install -d creates it, as root's
  else
    echo /Library/PrivilegedHelperTools
  fi
}
AGENT_DIR="$(pick_agent_dir)"
AGENT_BIN="$AGENT_DIR/remotepower-agent-mac"
if [ "$AGENT_DIR" != /usr/local/bin ]; then
  warn "/usr/local/bin can be written by a user, so the agent goes to $AGENT_DIR, where only root can replace it."
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SRC="$SCRIPT_DIR/remotepower-agent-mac.py"
[ -f "$SRC" ] || SRC="$SCRIPT_DIR/client/remotepower-agent-mac.py"
[ -f "$SRC" ] || die "cannot find remotepower-agent-mac.py"
if [ -z "$SERVER" ]; then read -r -p "Server URL (https://…): " SERVER; fi
if [ -z "$PIN" ];    then read -r -p "Enrollment PIN (from the dashboard): " PIN; fi
[ -n "$SERVER" ] && [ -n "$PIN" ] || die "server URL and PIN required"

# ── Self-signed CA trust (optional) ───────────────────────────────────────────
norm_fp() { echo "$1" | tr 'a-f' 'A-F' | sed -E 's/.*=//; s/[^0-9A-F]//g'; }
if [ -n "$CA_FP" ] || [ -n "$CA_SRC" ]; then
  command -v openssl >/dev/null 2>&1 || die "openssl required to verify the CA"
  TMPCA="$(mktemp)"; trap 'rm -f "$TMPCA"' EXIT
  # The server's own address, port included. With a fingerprint it is fetched without
  # checking the certificate (the CA that signed it is what is being fetched; the
  # fingerprint compare below is what authenticates the bytes). Without one nothing
  # would, so an address given with --ca alone is fetched with the certificate checked
  # and one that fails the check is refused. http://<host>/ca.crt with the port cut off
  # is the fallback, as it used to be the only way.
  CURL_K=""
  if [ -n "$CA_FP" ]; then CURL_K="-k"; fi
  CA_FALLBACK=""
  if [ -z "$CA_SRC" ]; then
    CA_SRC="${SERVER%/}/ca.crt"
    host="${SERVER#*://}"; host="${host%%/*}"; host="${host%%:*}"
    CA_FALLBACK="http://${host}/ca.crt"
  fi
  info "Fetching CA from ${CA_SRC} …"
  case "$CA_SRC" in
    http://*|https://*)
      curl -fsSL $CURL_K "$CA_SRC" -o "$TMPCA" 2>/dev/null \
        || { [ -n "$CA_FALLBACK" ] && curl -fsSL "$CA_FALLBACK" -o "$TMPCA"; } \
        || die "could not fetch CA from $CA_SRC" ;;
    *)                  [ -f "$CA_SRC" ] || die "CA file not found: $CA_SRC"; cp "$CA_SRC" "$TMPCA" ;;
  esac
  openssl x509 -in "$TMPCA" -noout >/dev/null 2>&1 || die "fetched file is not a valid certificate"
  if [ -n "$CA_FP" ]; then
    got="$(norm_fp "$(openssl x509 -in "$TMPCA" -noout -fingerprint -sha256)")"
    want="$(norm_fp "$CA_FP")"
    [ "$got" = "$want" ] || die "CA FINGERPRINT MISMATCH — refusing to trust (expected $want, got $got)"
    success "CA fingerprint verified ($got)"
    # Install exactly the certificate that was checked: `openssl x509` reads only the first certificate of a
    # file, so a file that began with the real CA and continued with another one passed the check and was
    # then trusted whole.
    ONECA="$(mktemp)"; trap 'rm -f "$TMPCA" "$ONECA"' EXIT
    openssl x509 -in "$TMPCA" -out "$ONECA" 2>/dev/null && [ -s "$ONECA" ] \
      || die "could not extract the verified certificate from the fetched file"
    cp "$ONECA" "$TMPCA"
  else
    warn "No --ca-fingerprint — trusting fetched CA WITHOUT verification (TOFU)."
  fi
  install -d -m 0755 /etc/remotepower
  install -m 0644 "$TMPCA" /etc/remotepower/ca.crt
  success "CA installed → /etc/remotepower/ca.crt"
fi

info "Installing agent to $AGENT_BIN"
install -d -m 0755 "$AGENT_DIR"
install -m 0755 "$SRC" "$AGENT_BIN"
# A copy left in the user-writable directory by an earlier install is not run any more; take it away so nobody mistakes it for the agent.
if [ "$AGENT_DIR" != /usr/local/bin ] && [ -f /usr/local/bin/remotepower-agent-mac ]; then
  rm -f /usr/local/bin/remotepower-agent-mac
fi

info "Enrolling…"
# The PIN goes in the environment, not on the command line, where any local account would read it in the process list.
REMOTEPOWER_ENROLL_PIN="$PIN" RP_CA_BUNDLE=/etc/remotepower/ca.crt /usr/bin/env python3 "$AGENT_BIN" --enroll --server "$SERVER"

# Point the daemon at the CA via the launchd EnvironmentVariables dict when set.
PLIST_ENV=""
if [ -f /etc/remotepower/ca.crt ]; then
  PLIST_ENV='  <key>EnvironmentVariables</key>
  <dict><key>RP_CA_BUNDLE</key><string>/etc/remotepower/ca.crt</string></dict>'
fi

PLIST=/Library/LaunchDaemons/com.remotepower.agent.plist
info "Installing LaunchDaemon $PLIST"
cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.remotepower.agent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/python3</string>
    <string>$AGENT_BIN</string>
    <string>--run</string>
  </array>
$PLIST_ENV
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <!-- v6.4.1: launchd writes to a SEPARATE file. The agent itself owns
       /var/log/remotepower-agent.log through a RotatingFileHandler (5 MB x 5),
       and two writers on one inode would fight: the handler renames on rotate
       while launchd keeps an fd to the old inode, so its output would vanish
       into a file nothing reads. This one only ever catches an interpreter-level
       traceback that escapes Python logging, and the agent truncates it if it
       ever grows past 1 MB. -->
  <key>StandardErrorPath</key><string>/var/log/remotepower-agent-boot.log</string>
  <key>StandardOutPath</key><string>/var/log/remotepower-agent-boot.log</string>
</dict>
</plist>
EOF
chmod 644 "$PLIST"

info "Loading the daemon…"
launchctl unload "$PLIST" 2>/dev/null || true
launchctl load -w "$PLIST"

sleep 2
if launchctl list | grep -q com.remotepower.agent; then
  success "RemotePower agent is running (launchd). It appears in the dashboard within ~60s."
else
  # If it never started, the agent's OWN log may not exist yet — the traceback
  # that explains why lands in launchd's boot log instead.
  warn "Daemon may not have started — check /var/log/remotepower-agent-boot.log"
  warn "(once running, its log is /var/log/remotepower-agent.log)"
fi
echo "  Logs:      tail -f /var/log/remotepower-agent.log   (rotates at 5 MB, 5 kept)"
echo "  Stop:      sudo launchctl unload $PLIST"
echo "  Re-enroll: sudo python3 $AGENT_BIN --enroll --server <url> --pin <pin>"
