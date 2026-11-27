# Upgrading

## The one command

```bash
cd /path/to/remotepower
git pull origin main
sudo bash install.sh doctor    # optional — see what it detects before touching anything
sudo bash install.sh update
```

From a release tarball, unpack the new release and run the two `install.sh` commands from it.
That is all, whichever release you upgrade from. On a box that already has
the [`rp`](cli.md) CLI you can also just run **`rp deploy`** (updates code + units
+ restarts), and **`sudo rp doctor`** afterwards to confirm the stack is healthy.

`install.sh update` looks at the box and does what it needs:

- **An install that already runs on gunicorn and Flask** gets the new code and a restart.
  This is `deploy-server.sh`, which `install.sh update` calls directly. It saves a snapshot of
  the old code first (see *Rolling back*), copies the new code, pages, docs and agent files,
  refreshes the nginx locations snippet if it is installed, and restarts `remotepower-wsgi`,
  the scheduler, the push daemon and any other RemotePower daemon that is running.
- **An install old enough to run on the retired CGI (fcgiwrap) or SCGI transport** is moved to
  gunicorn and Flask first. The old stack is stopped and removed only after the new app server
  answers a health check, so a failed move leaves the old install as it was.

Either way it also looks for a **demo vhost** (`packaging/install-demo.sh`). A demo that is still on
the old per-request model gets its own app-server process, and its storage backend (PostgreSQL or
flat JSON) is matched to the one the main install uses.

This is an update of the app server and its code, not a change of topology: your storage backend,
scheduler mode and scanner setup stay as they were. It never opts you into PostgreSQL, the
out-of-band scheduler or a co-located scanner.

`sudo bash install.sh doctor` is worth running first. It reports whether it finds no install, an
install on gunicorn and Flask, or one still on the retired transport; the free space on `/var`
(it flags anything under 512 MB); and whether ports 80 and 443 are free. On a box with no install it names
what holds a port. On an existing install it assumes the holder is RemotePower's own nginx.
`install.sh update --dry-run` prints the steps it would take without changing anything, if you
want to see the plan first.

## Rolling back

Every `deploy-server.sh` run (and so `install.sh update` and `rp deploy`) first
saves a copy of the deployed code to `/var/backups/remotepower-deploys/` and keeps
the three newest. If a release misbehaves, run:

```bash
sudo bash deploy-server.sh --rollback
```

That puts back the web root (code, pages, docs and agent files) from the newest snapshot. It
does **not** touch your data, the systemd units or the nginx snippet.
If the newer version migrated the database, also restore the data backup from the
same time (see [self-monitoring.md](self-monitoring.md#restoring-from-a-backup)).
On the SQLite backend the server writes a warning to its error log when it opens a database
whose schema is newer than its code (`database schema vN is NEWER than this server's vM`).
PostgreSQL and the JSON files have no such check, so keep the backup from before the upgrade.

## Other install methods

- **Docker:** `docker compose pull && docker compose up -d` for the published image, or
  `git pull && docker compose up -d --build` from a checkout. A container can't update itself
  from the inside; recreate it from the new image or checkout instead. `install.sh update`
  refuses to run inside a container and tells you this.

  **This only picks up new code.** It does not rewrite your `docker-compose.yml`. An older compose
  file (no `postgres` or `scanner` service, no `RP_STORAGE_BACKEND`) keeps its own topology:
  nothing breaks, and nothing moves to PostgreSQL, the scheduler or the scanner by itself. To move
  onto the current topology, compare the
  repository's `docker-compose.yml` with yours and adopt it by hand, and **back up your data
  volume first**. With `RP_STORAGE_BACKEND: postgres` set, the first start migrates every file in
  `/var/lib/remotepower` into the `postgres` service, once. If that migration fails (the container
  log says so), the app still starts, but on an empty or partial database while your files stay
  untouched on the volume. Fix what the log names (usually Postgres was not ready yet; a slow first
  boot on small hardware can still race Docker's health-check ordering) and run
  `docker compose up -d` again. The migration retries on every start until the database holds users.
  **Settings → Advanced → Storage backend** refuses to migrate (409) while `RP_STORAGE_BACKEND` is
  set in the compose file, so only a container restart re-runs it.
- **Arch (AUR):** `yay -S remotepower-server` upgrades the package files and Python
  dependencies. Its post-upgrade message says what is left. If `remotepower-wsgi` is running, it
  tells you to reload nginx and restart `remotepower-wsgi` and `remotepower-scheduler`. If it is not
  running, it prints the one-time setup block a fresh install gets: copy
  `/usr/share/doc/remotepower-server/remotepower-wsgi.service` into place, enable it, and reload
  nginx (the installed `remotepower-locations.conf` snippet already points at the app server).

Before any upgrade you can flip **Settings → Security → Maintenance mode** to
pause new command dispatch (heartbeats and browsing keep working, so hosts
don't flap offline), then turn it off when you're done.

## Guided self-update from the dashboard

**Settings → Install** has a **Check for updates** button that compares the running version
against the latest published release. When a newer one exists it lists the upgrade commands for
Docker, `install.sh` and the AUR package. For hands-off upgrades, open **Guided self-update
(advanced)** and point it at a server-side **update script** (an absolute path). The
**Run update now** button then executes that script (`POST /api/server/self-update`, admin-only,
audited, run directly rather than through a shell, stopped after 10 minutes). The output is shown
on success or failure. Self-update stays disabled until you set the script path.

A ready-made, install-aware script ships at
`packaging/remotepower-server-update.sh`. It auto-detects the install type
(git checkout, pacman/AUR, or apt), pulls the new version, and restarts the
app server and the other RemotePower daemons that are running. A git checkout is updated to the
latest release tag, not to the branch tip. The script looks for the checkout in `RP_INSTALL_DIR`, then in the checkout that
`install-server.sh` or `deploy-server.sh` recorded in `/etc/remotepower/rp.env` (when root owns it, because git refuses a
checkout of another owner once root runs it), then in `/var/www/remotepower`. `RP_UPDATE_REF` pins a tag. It reads these
settings from its environment and then from `/etc/remotepower/api.env`, and `remotepower-server-update --show-settings` prints
what it would use without changing anything. Its header lists them. In a container it refuses and tells you to pull a new image. It assumes
the app server is already on gunicorn and Flask; if `remotepower-wsgi.service` doesn't exist, it warns
that nothing was restarted instead of guessing, since installing packages and rewriting nginx config
unattended from a web-triggered button should need a human running `install.sh update` once. Because
the API runs unprivileged, the script re-execs itself under scoped passwordless `sudo` —
its header has the setup commands (drop it in `/usr/local/sbin/` and add a
one-line sudoers entry for the API user). Then set the path to
`/usr/local/sbin/remotepower-server-update`.

### Escalation under `NoNewPrivileges=true`

The shipped `remotepower-wsgi.service` sets `NoNewPrivileges=true`, which blocks
`sudo`'s setuid transition **regardless of the sudoers entry** — the same reason
the WireGuard helper runs sudo-free on ambient capabilities. On such a host the
sudo route above cannot work, and the interface says so instead of failing with a bare
sudo error: the **Restart server** section stays hidden when no working escalation route
exists, and **Run update now** answers with an error that names the real cause.

Two ways to enable them:

1. **The systemd route (recommended — keeps the hardening).** Install the path
   units, which watch for a request file the app server can create in its own
   data directory and perform the action as root. `install-server.sh` installs and enables them
   with their helper scripts, and the AUR package installs them and prints the command to enable
   them. `install.sh` and `deploy-server.sh` do not, so on those installs do it by hand:

   ```
   sudo install -m0644 packaging/remotepower-server-restart.path \
                       packaging/remotepower-server-restart-run.service \
                       packaging/remotepower-server-update.path \
                       packaging/remotepower-server-update-run.service \
                       /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now remotepower-server-restart.path \
                               remotepower-server-update.path
   ```

   The units run `/usr/local/sbin/remotepower-server-restart` and
   `/usr/local/sbin/remotepower-server-update`, so install `packaging/remotepower-server-restart.sh`
   and `packaging/remotepower-server-update.sh` there under those names (mode 755, owned by root).
   The app server gains no new privilege: the only thing it can express is
   *which* of the two fixed actions to run, by which empty file it creates.
   Nothing an operator types reaches the unit. Request files are excluded from
   DR archives, so a restore can never queue an action on the host it lands on.

2. **The sudo route.** Add a drop-in with `NoNewPrivileges=false`
   (`systemctl edit remotepower-wsgi`) and keep the sudoers entry. This gives up
   part of the unit's hardening; prefer option 1.

If your data directory is not `/var/lib/remotepower`, edit the `PathExists=` and
`ExecStartPre=` lines in the four unit files to match.

A database schema change is applied on the first start after an upgrade, so there is nothing to
run by hand for it. The one step you may have to do yourself is the move to PostgreSQL on Docker,
described in the Docker item above.

## Agents

The Linux agent checks for a new agent version every 60 polls, which is about an hour at the default
60-second poll interval, and updates itself. The Windows and macOS agents do not check by themselves:
they update when you tell them to. Push the update from the dashboard: open a
host and choose **Update agent**, or select hosts on the **Hosts** page and use **Update agent** in
the bar that appears. A read-only audit-mode agent refuses the self-update, and the containerized
agent upgrades by pulling a new image tag. See [fleet-management.md](fleet-management.md#updating-agents-self-update).

---

← [Back to docs index](README.md) · [Back to main README](../README.md)
