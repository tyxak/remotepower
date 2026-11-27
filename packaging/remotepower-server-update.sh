#!/usr/bin/env bash
#
# RemotePower — server self-update script (turnkey).
# ---------------------------------------------------------------------------
# Point Settings → Install → "Guided self-update" at this script (absolute
# path) and the "Run update now" button executes it. The RemotePower API runs
# it DIRECTLY — never through a shell, with NO arguments — as the unprivileged
# user the API runs as (usually `www-data`). Pulling new code and restarting
# the service needs root, so this script re-executes itself under `sudo -n`;
# grant that with a SCOPED, passwordless sudoers drop-in so nothing else opens
# up.
#
# INSTALL (run as root, once):
#   install -m 755 -o root -g root \
#     packaging/remotepower-server-update.sh /usr/local/sbin/remotepower-server-update
#   # Let the API user run THIS ONE script as root, passwordless:
#   printf 'www-data ALL=(root) NOPASSWD: /usr/local/sbin/remotepower-server-update\n' \
#     > /etc/sudoers.d/remotepower-self-update
#   chmod 440 /etc/sudoers.d/remotepower-self-update
#   visudo -cf /etc/sudoers.d/remotepower-self-update   # validate
#   # Then set the path in Settings → Install:
#   #   /usr/local/sbin/remotepower-server-update
#   # (Replace www-data with your API service user if different.)
#
# WHAT IT DOES — auto-detects the install type and updates in place:
#   * git checkout   → fetch + hard-reset to the release ref, run deploy-server.sh
#   * pacman / AUR   → pacman -Sy the remotepower-server package
#   * apt / dpkg     → apt-get install the latest remotepower-server package
#   * container      → refuses (an image must be repulled by the orchestrator)
# then restarts the app server (gunicorn/Flask — the only server since v6.1.0,
# a persistent process that must be restarted to pick up new code) and reloads
# nginx.
#
# TUNE with these settings. Each is read from the environment, then from a NAME=value
# line in /etc/remotepower/api.env, then the default applies (the file is read here, as
# root, because the API's own environment does not reach a script run through sudo or
# through the update path unit). Defaults match a standard install:
#   RP_INSTALL_DIR   the git checkout to update   (default: the checkout that install-server.sh
#                    or deploy-server.sh recorded as RP_SRC in /etc/remotepower/rp.env, when root
#                    owns it; else /var/www/remotepower, which holds a clone only if you made one)
#   RP_API_SERVICE   systemd unit to restart           (default remotepower-wsgi)
#   RP_UPDATE_REF    git ref to update to    (default: latest release TAG, not a
#                    branch tip — set e.g. RP_UPDATE_REF=v5.0.0, or a branch only
#                    if you want unreleased code)
#   RP_PKG_NAME      OS package name                   (default remotepower-server)
#   RP_API_USER      sudoers user (docs only)          (default www-data)
# RP_API_ENV names another environment file. `--show-settings` prints what this script would use and
# exits without changing anything (it needs no root).
# ---------------------------------------------------------------------------

# -h / --help prints the comment block above and exits, before anything is checked or changed (so it needs no root).
for _a in "$@"; do case "$_a" in -h|--help) [ -r "$0" ] && awk 'NR > 1 && /^#/ { sub(/^# ?/, ""); print; next } NR > 1 { exit }' "$0"; exit 0 ;; esac; done

set -euo pipefail

log() { printf '[remotepower-update] %s\n' "$*"; }
die() { printf '[remotepower-update] ERROR: %s\n' "$*" >&2; exit 1; }

# The value of the last NAME=value line of a file (quotes removed); nothing when the file or the line is missing. The file is read, never run.
_file_value() {
  [ -r "$1" ] || return 0
  sed -n "s/^[[:space:]]*$2=[[:space:]]*//p" "$1" | tail -n 1 | sed -e 's/[[:space:]]*$//' -e 's/^"\(.*\)"$/\1/' -e "s/^'\\(.*\\)'\$/\\1/"
}
API_ENV="${RP_API_ENV:-/etc/remotepower/api.env}"
# A setting: the environment, then api.env, then the default.
_setting() {
  local value="${!1:-}"
  [ -n "$value" ] || value="$(_file_value "$API_ENV" "$1")"
  printf '%s' "${value:-$2}"
}

INSTALL_DIR="$(_setting RP_INSTALL_DIR '')"
if [ -z "$INSTALL_DIR" ]; then
  # A standard install is copied out of the checkout it was installed from, and install-server.sh and deploy-server.sh record that checkout as RP_SRC in
  # rp.env. The web root has no .git, so with its path as the only default the git branch below could not run on a standard install. Git refuses a
  # checkout that another account owns once root runs it, so only a checkout that root owns is taken.
  INSTALL_DIR="$(_file_value "$(dirname "$API_ENV")/rp.env" RP_SRC)"
  if [ -z "$INSTALL_DIR" ] || [ ! -d "$INSTALL_DIR/.git" ] || [ "$(stat -c %u "$INSTALL_DIR" 2>/dev/null || echo 1)" != 0 ]; then
    INSTALL_DIR="/var/www/remotepower"
  fi
fi
API_SERVICE="$(_setting RP_API_SERVICE remotepower-wsgi)"
UPDATE_REF="$(_setting RP_UPDATE_REF '')"   # empty → resolve the latest release tag below
PKG_NAME="$(_setting RP_PKG_NAME remotepower-server)"

for _a in "$@"; do
  if [ "$_a" = "--show-settings" ]; then
    printf 'install_dir=%s\napi_service=%s\nupdate_ref=%s\npkg_name=%s\nenv_file=%s\n' "$INSTALL_DIR" "$API_SERVICE" "${UPDATE_REF:-latest release tag}" "$PKG_NAME" "$API_ENV"
    exit 0
  fi
done

# ── Privilege escalation ────────────────────────────────────────────────────
# The API runs us as its unprivileged user. Re-exec as root via passwordless
# sudo (scoped to this script — see the header). `-n` never prompts: if the
# sudoers drop-in is missing it fails fast with a clear message instead of
# hanging the request.
if [ "$(id -u)" -ne 0 ]; then
  command -v sudo >/dev/null 2>&1 || die "not root and sudo not available — install the sudoers drop-in (see this script's header)"
  log "escalating via sudo -n ..."
  exec sudo -n "$0" "$@"
fi

UPDATED=""

# ── Detect the install type and pull the new version ────────────────────────
if [ -f /.dockerenv ] || [ "${RP_IN_CONTAINER:-0}" = "1" ]; then
  die "containerized install — update by pulling a new image and recreating the container (e.g. 'docker compose pull && docker compose up -d'); a container can't update itself from the inside"

elif [ -d "$INSTALL_DIR/.git" ]; then
  command -v git >/dev/null 2>&1 || die "git not found"
  git -C "$INSTALL_DIR" fetch --tags --force --prune origin
  ref="$UPDATE_REF"
  if [ -z "$ref" ]; then
    # Default to the newest RELEASE tag, NOT a branch tip: resetting to a branch
    # like origin/main can land UNRELEASED code on a production server. "Newest" is by version
    # among the tags that are exactly vMAJOR.MINOR.PATCH (git sorts v8.0.10 after v8.0.2, and a
    # pre-release such as v8.0.3-rc1 is not a release). `git describe --tags` is not this: it names
    # the tag nearest the checkout's own HEAD, which is the release it already runs, so the update
    # reset to the version it had and reported success.
    ref="$(git -C "$INSTALL_DIR" tag --list 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname 2>/dev/null | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | head -n 1 || true)"
    [ -n "$ref" ] || die "no release tag found — set RP_UPDATE_REF to a tag (e.g. v5.0.0) or a branch explicitly"
  fi
  prev="$(git -C "$INSTALL_DIR" rev-parse HEAD)"
  log "git checkout at $INSTALL_DIR → updating $prev → $ref"
  git -C "$INSTALL_DIR" reset --hard "$ref"
  if [ -x "$INSTALL_DIR/deploy-server.sh" ]; then
    log "running deploy-server.sh ..."
    if ! "$INSTALL_DIR/deploy-server.sh"; then   # installs files + restarts the worker
      log "deploy FAILED — rolling back to $prev"
      git -C "$INSTALL_DIR" reset --hard "$prev"
      "$INSTALL_DIR/deploy-server.sh" || log "rollback redeploy also failed — manual recovery needed"
      die "update failed; rolled back to $prev"
    fi
    UPDATED="git+deploy"
  else
    UPDATED="git"
  fi

elif command -v pacman >/dev/null 2>&1 && pacman -Qq "$PKG_NAME" >/dev/null 2>&1; then
  log "pacman/AUR package $PKG_NAME → syncing"
  pacman -Sy --noconfirm "$PKG_NAME"
  UPDATED="pacman"

elif command -v apt-get >/dev/null 2>&1 && dpkg -s "$PKG_NAME" >/dev/null 2>&1; then
  log "apt package $PKG_NAME → installing latest"
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y --only-upgrade "$PKG_NAME"
  UPDATED="apt"

else
  die "could not detect a known install type — no .git at $INSTALL_DIR and no $PKG_NAME package. Set RP_INSTALL_DIR / RP_PKG_NAME, or update manually."
fi

# ── Restart the service ─────────────────────────────────────────────────────
# deploy-server.sh already restarts the app server for git installs; the
# package branches do not, so restart here. A restart is idempotent, so this
# is safe either way. The app server is a persistent process (gunicorn) — a
# missing unit means the install is misconfigured, not a valid fallback state.
if command -v systemctl >/dev/null 2>&1; then
  if systemctl list-unit-files 2>/dev/null | grep -q "^${API_SERVICE}\.service"; then
    log "restarting ${API_SERVICE} ..."
    systemctl restart "$API_SERVICE"
  else
    log "WARNING: no ${API_SERVICE}.service unit found — the app server was NOT restarted, it is still running the OLD code. Set RP_API_SERVICE if your unit has a different name." >&2
  fi
  # Sidecar daemons (scheduler, push relay, webterm, scanner satellite) are
  # persistent processes too — after an update they keep running the OLD code
  # until restarted. Git installs that ran deploy-server.sh are already
  # covered (it also refreshes the webterm/scanner file copies); handle the
  # package branches and bare-git installs here. Restart only units that are
  # actually running — never START an optional daemon the operator left off.
  if [ "$UPDATED" != "git+deploy" ]; then
    for svc in remotepower-scheduler remotepower-push remotepower-webterm remotepower-scanner remotepower-syslogd remotepower-flowd remotepower-kmipd; do
      if systemctl is-active --quiet "$svc" 2>/dev/null; then
        log "restarting ${svc} ..."
        systemctl restart "$svc" || log "WARNING: ${svc} restart failed — it is still running the OLD code" >&2
      fi
    done
  fi
  systemctl reload nginx 2>/dev/null || true
fi

log "update complete (${UPDATED})"
