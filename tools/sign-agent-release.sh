#!/usr/bin/env bash
# sign-agent-release.sh — cryptographically sign the published agent binaries.
#
# v3.4.2: produces a detached, armored GPG signature next to the served agent
# binary so agents with a pinned release public key can verify the download came
# from you — defending against a compromised server that swaps both the binary
# and its advertised sha256.
#
# Usage:
#   tools/sign-agent-release.sh [-k <gpg-key-id>] [-a <agent-path>]
#
#   -k  GPG key id / fingerprint / email to sign with (default: gpg's default key)
#   -a  path to ONE served agent file to sign
#       (default: all three published agents in /var/www/remotepower/agent:
#        remotepower-agent, remotepower-agent-win.py and remotepower-agent-mac.py;
#        a file that is not published is skipped, the Linux agent is required)
#
# After signing, set the PUBLIC key + fingerprint in RemotePower so the server
# can self-verify and agents know which key to trust:
#   - Settings → ... or POST /api/config:
#       release_pubkey            = <armored public key block>
#       release_key_fingerprint   = <40-hex fingerprint>
#   - Pin the same public key on each agent host at:
#       /etc/remotepower/release.pub (Linux, macOS) or %ProgramData%\RemotePower\release.pub (Windows)
#     (agents only enforce signatures once this file exists — opt-in, fail-closed,
#      so a Windows or macOS host needs its own signature before it pins the key.)
set -euo pipefail

KEY=""
DIR="${RP_AGENT_DIR:-/var/www/remotepower/agent}"
AGENT=""
while getopts "k:a:h" opt; do
  case "$opt" in
    k) KEY="$OPTARG" ;;
    a) AGENT="$OPTARG" ;;
    h) grep '^#' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "see -h for usage" >&2; exit 2 ;;
  esac
done

command -v gpg >/dev/null || { echo "error: gpg not found in PATH" >&2; exit 1; }

# One file when -a names it; otherwise every published agent (Linux first, then Windows and macOS when they are there).
AGENTS=()
if [ -n "$AGENT" ]; then
  AGENTS=("$AGENT")
else
  [ -f "$DIR/remotepower-agent" ] || { echo "error: agent binary not found: $DIR/remotepower-agent" >&2; exit 1; }
  for f in remotepower-agent remotepower-agent-win.py remotepower-agent-mac.py; do
    [ -f "$DIR/$f" ] && AGENTS+=("$DIR/$f")
  done
fi
for a in "${AGENTS[@]}"; do
  [ -f "$a" ] || { echo "error: agent binary not found: $a" >&2; exit 1; }
done

KEYARG=()
[ -n "$KEY" ] && KEYARG=(-u "$KEY")

FPR=""
for a in "${AGENTS[@]}"; do
  SIG="${a}.asc"
  echo "Signing $a ..."
  gpg --batch --yes --armor --detach-sign "${KEYARG[@]}" -o "$SIG" "$a"
  echo "Wrote detached signature: $SIG"
  # Best-effort: show the signing key fingerprint for the config.
  [ -n "$FPR" ] || FPR="$(gpg --verify "$SIG" "$a" 2>&1 | grep -oiE '[0-9A-F]{40}' | head -1 || true)"
done
echo
echo "Detached signature created for ${#AGENTS[@]} file(s). Next:"
echo "  1. Export the PUBLIC key:   gpg --armor --export ${KEY:-<key>} "
echo "  2. Set release_pubkey + release_key_fingerprint${FPR:+ ($FPR)} in RemotePower config."
echo "  3. Pin the release.pub on each agent host to enforce verification."
