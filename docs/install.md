# Installation

> **Already have RemotePower installed and just want to update it?** See
> [upgrading.md](upgrading.md). `sudo bash install.sh update` is the one
> command: it works out what your install needs and does it.

## Quickest path

**Server — Docker (recommended):**

```bash
docker compose up -d        # self-signed HTTPS on first boot; admin password printed to `docker logs remotepower`
```

**Server — bare-metal wizard:**

```bash
git clone https://github.com/tyxak/remotepower && cd remotepower
sudo bash install.sh        # one wizard: nginx + app + TLS + admin — you never edit an nginx file
```

The wizard asks for the host name, the TLS mode and the admin account, then prints the URL and the
login. The TLS modes are:

- **Self-signed CA** (the default). The wizard makes a CA and a server certificate, and agents pin the CA.
- **Let's Encrypt.** The wizard writes the HTTP site and tells you to run `certbot --nginx -d <host>` afterwards. The name needs public DNS.
- **Bring your own.** Put the certificate and key at `/etc/remotepower/tls/server.crt` and `/etc/remotepower/tls/server.key`.
- **None.** HTTP only, for a server behind your own TLS proxy.

For a run with no questions, add `--unattended` and pass `--host`, `--tls` (`self-signed`, `letsencrypt`, `byo` or `none`),
`--admin-user` and `--admin-pass`. Without `--admin-pass` the wizard makes a password and prints it once. `--dry-run` lists
what an install or an uninstall would do and changes nothing. `--demo` walks through the install steps and changes nothing.
`--port N` sets the HTTPS port of the nginx site that the wizard writes for `--tls self-signed` and `--tls byo`; with `none` or
`letsencrypt` it stops with an error, because the wizard does not write that site. The wizard installs nginx, the app server and TLS. Add `--with-postgres` and
`--with-scheduler` for the PostgreSQL backend and the out-of-band scheduler that [`install-server.sh`](#server-script) sets up
by default. Open the printed URL and log in.

**Add a host — one line, nothing to configure.** In the dashboard, open
**Hosts → Enroll host → Quick install command**, then on the target host:

```bash
# Linux (run as root)
wget -qO- "https://your-server/install?t=<token>" | sudo sh
```

```powershell
# Windows — in an elevated PowerShell (installs Python automatically if missing)
powershell -ExecutionPolicy Bypass -Command "iwr 'https://your-server/install.ps1?t=<token>' -UseBasicParsing | iex"
```

Either downloads the agent from your server, checks it against the SHA-256 checksum the server
publishes, enrols with the token in the link, and the host appears **by its hostname** within
about 60 seconds. The Windows line installs a machine-wide Python first if the host has none.
**Quick install command** hands you both lines with a fresh token that works for 24
hours and enrols one host. To use one command on many hosts, see
[One command for many hosts](#one-command-for-many-hosts). The **Enroll host** window also shows a 6-digit PIN that expires after 10 minutes,
for installers that ask for one (an organisation holds 20 at a time). (Windows details, service control, and the offline
`install-windows.ps1` script: [windows-client.md](windows-client.md). A Mac has its own installer,
under [Client](#client-on-the-host-you-want-to-manage).)

**Guide me.** The **Enroll host** window has a **Guide me** button that asks one thing at a time: the type of host, then a group, tags and the
networks the install may come from, then the command, and it tells you when the host has checked in and what it got. See
[wizards.md](wizards.md).

**A server with its own certificate authority** (the Docker default) has a
certificate no host trusts on its own, and `wget -q` fails without a word. When
the server has its own CA, **Quick install command** adds a second Linux line,
labelled *self-signed certificate*. It fetches the CA, refuses to go on unless the CA matches the
fingerprint in the line, and only then fetches the installer. It needs `curl` and `openssl` on the host. If you
already have the installer on the host, give it the fingerprint yourself:

```bash
sh install --token <token> --ca-fingerprint <sha256 of the CA>
```

It keeps the CA only if the fingerprint matches, and trusts that CA, and nothing
else, for the rest of the install. It works on whatever port the server is
published on. Running the line again on a host that is already enrolled enrols it
again and restarts its agent.

**Push to many hosts over SSH at once.** From the server checkout, name the hosts
to enrol:

```bash
sudo bash install.sh agent push --server https://your-server --token <token> user@host1 [user@host2 ...]
```

Each invocation enrols exactly the hosts you name, signing in to each over SSH to install and
start the agent. The sign-in uses your SSH keys and never asks for a password, and it gives up on
a host after 10 seconds. A token enrols **one** host unless you made it for more, so for several hosts
either mint a token per host, or make one token for that many hosts and pass the same `--token`
to each (see [One command for many hosts](#one-command-for-many-hosts)). Add `--no-sudo` if you connect as root.
`--dry-run` prints the SSH command for each host and runs nothing.

**Uninstall:** `sudo bash install.sh uninstall` (keeps your data; `--purge` to
wipe it) · agent: `wget -qO- https://your-server/install | sudo sh -s -- --uninstall`.

### One command for many hosts

Group policy, Intune, a golden image and an autoscaling group run one install command on many hosts.
A token made for that works for a number of hosts you choose and then stops.

- **Make it.** In **Hosts → Enroll host**, set **Hosts that can use it** (1 to 1000, default 1) before you
  choose **Quick install command** or **Generate Docker compose**. The **Guide me** wizard has the same field on its
  **Settings** step. Through the API it is `max_uses` on `POST /api/enrollment-tokens`; it has to be a whole number from 1 to 1000.
- **What counts as a use.** Each host that enrols with the token. A host that enrols again counts again. A host that is
  refused (the fleet is at its host limit, a tenant is at its share of it, or a known host sent the wrong host token) does not use one up.
  The host limit is **Maximum enrolled hosts** in **Settings → Security** (50,000 by default). It stops every way of
  making a host, an agentless one included. With tenants on, one tenant may hold a fifth of it at most (and never fewer
  than 10), so that one customer cannot fill the installation and leave you and the others no room.
- **How long it lasts.** Until its uses are spent or it expires: 24 hours by default, 7 days at most, as for any token
  (`expires_in` is in seconds, from 60 up to 7 days; the **Guide me** wizard offers 1 hour, 24 hours or 7 days).
  Nothing raises the number later; make another token instead.
- **What each host gets.** The same as from a single-use token: the tenant of the administrator who made it, and its
  group, tags and network limit (`allowed_cidrs`).
- **See it and stop it.** **Enroll host** lists the commands that are still open as *used 2 of 10*, with the time they have
  left and a **Revoke** button. `GET /api/enrollment-tokens` returns `uses`, `max_uses` and `uses_left` for each, and
  never the token. Revoking stops further use at once. The audit log has a line for every host that enrolled, with the
  host's id and the first characters of the token, and never the token. A tenant can have 1000 install commands open at once
  (5000 for the whole installation); past that, making another is refused until you revoke some or they expire.

Anyone who holds the command can enrol that many hosts until it expires, so keep it where only your rollout tooling
can read it, make it for the number of hosts you expect, give it a short life, and limit it to your own networks with
`allowed_cidrs`. The server accepts 10 enrolment attempts a minute from one address. Hosts that start at once behind one
NAT address get a 429 after the tenth, the installer stops, and the refused hosts have not used a use: run it again.

### Hold new hosts for approval

A token that enrols many hosts is the one most worth stealing. Tick **New hosts wait for my approval** in **Enroll host** (or send `require_approval: true` to
`POST /api/enrollment-tokens`; anything but `true` or `false` is refused) and a host that enrols with the command is created and held:

- It shows in the **Hosts** list marked **Waiting for approval**, and a banner above the list says how many wait. **Review** opens a window with **Approve** and **Reject** for
  each, and **Approve all**.
- No command reaches it (it is quarantined), no alert, health score or SLA counts it (it is not monitored), and nothing it reports is kept. Its token opens nothing but the
  heartbeat that tells it to wait: every other route the agent uses refuses it. The only thing that is kept is the time of its last heartbeat, so the list shows that it is alive.
- **Approve** makes it an ordinary host: the quarantine and the unmonitored flag go, and its next heartbeat is the usual one. **Reject** deletes it, as deleting a host does, and its token stops working.
  The routes are `POST /api/devices/{id}/approve` and `POST /api/devices/{id}/reject`, for an administrator of the host's own tenant, and each refuses a host that is not waiting
  with a 409. A host that is not waiting is deleted with the delete route.
- At most 50 hosts wait at once in each tenant (the default tenant counts as one). A new enrolment past that is refused with an error that says so, and it does not use up a use of the token.
- The notification for a new host (`device_enrolled`) says *waiting for approval*, and the audit log has the host's enrolment with `pending_approval=1`, and one line for each approval and rejection.
  Approving a host sends `device_enrolled` again, so an automation rule for a new host runs when you approve it and not while the host waits.
- A host that waits and enrols again, for instance when you run the installer a second time, keeps waiting. A PIN enrolment never waits: you read the PIN on the host yourself.

The setting is on the token, so a command made without the box lets hosts in as before, and a token cannot be changed afterwards. Make another.

**Where the command leaves a copy.** The link holds the token (`/install?t=<token>` and `/install.ps1?t=<token>`), so a copy of it stays
wherever the command ran or passed: in the shell history of each host, and in the log of any proxy or load balancer in front of the
server. The nginx configuration that ships with RemotePower does not write these two requests to its access log (the `location = /install`
and `location = /install.ps1` blocks of `remotepower-locations.conf` have `access_log off`). An update copies that file into place; if you
edited it, add `access_log off;` to the two blocks yourself. A proxy of your own logs the link unless you tell it not to: turn the log
off for those two paths, or have it log the path without the query string. When the rollout is done, revoke the command in
**Enroll host**, so that a copy found later is of no use.

---

## Detailed paths

The sections below cover the individual scripts, the Arch/AUR package, Windows /
macOS clients, advanced TLS and Ansible — reach for them when the quick path
above isn't enough.

### Server (script)

```bash
git clone https://github.com/tyxak/remotepower
cd remotepower
sudo bash install-server.sh        # nginx + gunicorn/Flask + Postgres + scheduler + scanner + Python deps; prompts for the server name and admin credentials
```

**Arch Linux (AUR):** `yay -S remotepower-server` installs the code + deps; then
finish setup as the package prints (enable `remotepower-wsgi.service` and the two
`remotepower-server-restart.path` and `remotepower-server-update.path` units that the Restart and Update buttons need, drop the
sample vhost from `/usr/share/doc/remotepower-server/` into `/etc/nginx/conf.d/`
with your `server_name`/TLS, then sign in as `admin` with the one-time password that the first start
wrote to `/var/lib/remotepower/first-run-admin-password`, or set a password of your own with
`remotepower-passwd`). Or use the Docker image (below).

The installer asks for an admin username and password, then prints the URL. Open it in a browser and log in.

Then run **`sudo rp doctor`** to confirm the whole stack came up healthy (app
server, scheduler, scanner, push, nginx, storage backend), or **`rp tui`** for a
live dashboard. `rp` is the omd/checkmk-style node-control command the installer
sets up — see **[cli.md](cli.md)**.

### TLS — strongly recommended before enrolling any agent

> **Without TLS, session tokens and agent credentials travel in cleartext.**
> Do not expose the server on a network you don't fully control without HTTPS.

The agents speak HTTPS only. Given an `http://` address or a bare host name, an agent uses
`https://` on the same address and port, so a server without TLS cannot enrol hosts.

The fastest path is certbot with the nginx plugin:

```bash
# 1. Install certbot
sudo apt install certbot python3-certbot-nginx   # Debian/Ubuntu
# sudo dnf install certbot python3-certbot-nginx  # RHEL/Fedora
# sudo pacman -S certbot certbot-nginx             # Arch

# 2. Obtain a certificate and let certbot rewrite the nginx config
sudo certbot --nginx -d your.domain.com

# Certbot adds the SSL server block and sets up auto-renewal via a systemd
# timer or cron. Verify with:
sudo certbot renew --dry-run
```

After certbot runs, enable the two commented-out lines in
`/etc/nginx/sites-available/remotepower`:

```nginx
# Uncomment these after certbot has added the SSL block:
return 301 https://$host$request_uri;          # HTTP → HTTPS redirect
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains; preload" always;
```

Then reload nginx: `sudo nginx -t && sudo systemctl reload nginx`.

**Using acme.sh / DNS-01 instead?** RemotePower does not run its own ACME client. It can drive `acme.sh` on a
host through that host's agent (**Security → TLS / DNS → ACME certificates**, see [acme.md](acme.md)): it issues,
renews and revokes certificates with DNS-01 challenges at Cloudflare, Hetzner, Route 53 and others. The host needs
`acme.sh` installed.

**Internal-only / airgapped / no public DNS?** Use the built-in self-signed
**CA**: `sudo make tls-selfsigned HOST=rp.internal NGINX=1` generates a CA + a
server leaf and prints the CA fingerprint; enrol agents with
`install-client.sh --server https://rp.internal --ca-fingerprint <sha256>` so they trust it. Renewing the
server cert never touches the clients, and switching to a real cert later is a
server-only change. Full guide and decision tree:
[`docs/tls-selfsigned.md`](tls-selfsigned.md).

For the security headers, the rate-limit zones and the IP allowlist pattern, read the comments in
`server/conf/remotepower.conf` and `server/conf/remotepower-locations.conf` in the release. The installer copies them to
`/etc/nginx/sites-available/remotepower` and `/etc/nginx/snippets/remotepower-locations.conf`. [security.md](security.md) has the
operator hardening checklist.

### Client (on the host you want to manage)

```bash
sudo bash install-client.sh                                   # Linux: asks for the server URL and the PIN
sudo bash client/install-macos.sh https://your-server 123456  # macOS
powershell -ExecutionPolicy Bypass -File client\install-windows.ps1 -Server https://your-server -Pin 123456   # Windows, elevated
# The PIN is the 6-digit one from Hosts → Enroll host. Done.
```

The Windows script does not ask questions: it needs `-Server` and either `-Pin` or `-Token`. `install-client.sh` also takes `--server`, `--pin`, `--ca-fingerprint` and `--ca` (a CA file or address) so it can run without questions. Running it again
on an enrolled host updates the agent and its unit and keeps the enrolment; `--re-enroll` enrols again. The macOS installer runs the agent as a LaunchDaemon
(`com.remotepower.agent`) and has to run from a checkout or an unpacked release, because it installs the agent file next to it. It takes
`--server`, `--pin` and `--ca-fingerprint` as well.

**Arch Linux (AUR):** `yay -S remotepower-agent`, then enrol + start. For a server with its own CA, save the CA you have
checked against its fingerprint as `/etc/remotepower/ca.crt` first (the agent trusts a CA there on top of the system roots), or use
`install-client.sh --ca-fingerprint` instead:

```bash
remotepower-agent enroll --server https://your-server --pin 123456
sudo systemctl enable --now remotepower-agent
```

The host shows up in the dashboard within ~60 seconds.

> **Bigger / segmented / HA deployment?** See **[deployment.md](deployment.md)**
> for the full map (satellites, app nodes, load balancer, PostgreSQL + HA,
> PgBouncer) and **[scaling.md](scaling.md)** for 1000+ agents.

### Optional but recommended

```bash
sudo bash packaging/install-webterm.sh    # browser-based SSH terminal (separate daemon)
```

It finds the web user (`www-data`, `nginx` or `http`), installs the daemon's Python packages, user, secret and systemd unit, starts the daemon on `127.0.0.1:8765` and prints
the nginx `location = /api/webterm/connect` block. Add that block to your server block and reload nginx; nothing in the install does it for you.
Run it with `--dry-run` first to see what it would do.

#### User management

Add, edit and remove users on the **Users** page (Admin group in the sidebar). See
[admin-guide.md](admin-guide.md) for roles and custom roles.

There is also a command-line tool:

```bash
sudo python3 /var/www/remotepower/cgi-bin/remotepower-passwd
```

It adds users, changes passwords, deletes accounts and lists them, with bcrypt hashes (or salted
PBKDF2-HMAC-SHA256 when bcrypt is missing or the password is longer than 72 bytes). It works on the JSON, SQLite and PostgreSQL
backends: it opens the account store through the server's own storage layer, reads the backend and the PostgreSQL connection string
from `/etc/remotepower/api.env` as the server does, and tells you which backend it opened before it changes anything. Run it as root, or
as the account that owns the data folder. It is the way back in when nobody can sign in, and it asks for no current password.

A server that starts with no accounts creates `admin` with a random one-time password and writes it to `first-run-admin-password` in the data folder
(only the service user and root can read it). The tool tells you when that file still exists, and deletes it when you set a password for `admin` or
delete the account. The same file goes when `admin` changes the password on the sign-in page. Installers and the Docker image create the first
account with a password you give them or one they generate, so they leave no such file.

#### The app server and the out-of-band scheduler

`install-server.sh` sets up a persistent single-node tier by default. `api.py` is served by
**gunicorn** through a Flask app (`server/cgi-bin/wsgi.py`), next to a dedicated, leader-elected
maintenance scheduler that runs the periodic sweeps off the request path (a large drop in request
latency on a networked Postgres backend; [wsgi.md](wsgi.md) says what that figure is and is not).
A scanner satellite for Security → Pentest and the agent push daemon ([push.md](push.md)) are installed on the same node.
`--no-scheduler`, `--no-postgres`, `--no-scanner` and `--no-push` opt back down to a lighter install on flat JSON files
(you can move to SQLite or PostgreSQL later in **Settings → Advanced → Storage backend**). Four more parts stay off until you
ask, because each listens for outside systems: `--with-sshgw` (the SSH gateway, [sshgw.md](sshgw.md)), `--with-syslogd` and
`--with-flowd` (the syslog and NetFlow/IPFIX receivers, [syslog.md](syslog.md) and [flow.md](flow.md)) and `--with-kmip` (the
KMIP key server, [kmip.md](kmip.md)). Tune worker/thread counts in
`server/conf/remotepower-wsgi.service`, then `systemctl daemon-reload &&
systemctl restart remotepower-wsgi` — see **[wsgi.md](wsgi.md)** and
**[scaling.md](scaling.md)**.

### Public demo / sandbox

If you want to host a read-only demo at e.g. `demoremote.example.com` alongside your production install:

```bash
sudo bash packaging/install-demo.sh demoremote.example.com
sudo certbot --nginx -d demoremote.example.com
```

This creates a separate vhost with its own data directory (`/var/lib/remotepower-demo/`) and its own `remotepower-wsgi-demo` gunicorn process on a second port, sharing the app code. `RP_READ_ONLY=1` is set per vhost. Visitors log in as `demo` / `demo` and can browse everything, but changes get a friendly 403 message. Your production install is untouched. The vhost seeds a set of fake homelab hosts that use the unallocated `.lab` TLD, and refreshes them on a timer. Add `--postgres` to give the demo its own PostgreSQL database; without it the demo uses flat JSON. With `--postgres` the refresh timer has nothing to write to, so the hosts are seeded once and read as offline about half an hour later.

The demo opens in the Pilot look with the B612 typeface, so a visitor sees the newer interface first, on the sign-in page too. Visitors can still pick Classic and the system font in My Account, but the demo is read-only, so a choice lasts only until the page is reloaded. Add `--classic` to leave both defaults off.

The refresh timer sets the two defaults each time it runs. It runs `packaging/seed-demo-data.py` from the checkout you installed from, and for `/var/lib/remotepower-demo/` that script picks Pilot and B612 when the unit passes no `--look` or `--typeface`. A demo installed before these defaults changes at its next refresh once that checkout is updated (`git pull`, and the code update you already run); you do not need to run the installer again. Run it again only to change what the unit passes, for example to add `--classic`. An nginx vhost that is already there is kept as it is when you run the installer again, so the 443 block that certbot added stays; add `--rewrite-vhost` to write it again.

Check that the unit exists with `systemctl cat remotepower-demo-seed.service`. A demo installed before the unit was added has none, and nothing re-seeds it. Run the seeder by hand from a whole checkout, as the user the demo's service runs as, for example `sudo -u www-data python3 packaging/seed-demo-data.py --data-dir /var/lib/remotepower-demo --apply --quiet`. The seeder reads `server/cgi-bin/traffic.py` beside it, so it needs the checkout and not a copy of the one file, and that user has to be able to read the checkout. Running the installer once adds the unit too.

To remove the demo, run `sudo bash packaging/install-demo.sh --uninstall`. It stops and removes the demo's units and vhost and deletes the demo data folder, and only if that folder carries the demo marker. A PostgreSQL database that `--postgres` made stays in place; drop it yourself.

### Docker (one-liner alternative)

**Pull the prebuilt image** (published to the GitHub Container Registry on every release; multi-arch — `amd64` and `arm64`, so it runs on x86 servers and ARM SBCs alike):

```bash
docker pull ghcr.io/tyxak/remotepower:latest      # or pin a version: ghcr.io/tyxak/remotepower:<version>
docker run -d --name remotepower -p 443:8443 -p 80:8080 \
  -e RP_TLS_SELFSIGNED=1 -e RP_TLS_HOST=your.host.example \
  -v remotepower-data:/var/lib/remotepower \
  ghcr.io/tyxak/remotepower:latest
```

**Verify it before you run it.** The images are cosign-signed
(keyless, bound to the release workflow's identity):

```bash
cosign verify ghcr.io/tyxak/remotepower:latest \
  --certificate-identity-regexp '^https://github.com/tyxak/remotepower/\.github/workflows/release\.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
```

Both flags are required to make it a check: a bare `cosign verify` accepts a
signature from any identity. See [security.md](security.md#threat-model) for why
the signing is keyless.

The container serves **self-signed HTTPS on 8443** and plain HTTP on 8080
(health, `/ca.crt`, and a redirect to HTTPS). Set `RP_TLS_HOST` to the address
agents and browsers actually use, or the certificate won't match.

**Or build from source** with compose:

```bash
git clone https://github.com/tyxak/remotepower && cd remotepower
docker compose up -d
```

Compose starts the app, PostgreSQL on a private network and a scanner for Security → Pentest; the comments in `docker-compose.yml` say what to remove for a lighter stack.
(To run the published image via compose instead of building, replace `build: .` with `image: ghcr.io/tyxak/remotepower:latest` in `docker-compose.yml`.)

Dashboard at **`https://localhost/`**. Compose publishes host `443` → container `8443` (self-signed HTTPS, on by default) and host `80` → `8080`; remap either with `RP_HTTPS_PORT=8443 RP_HTTP_PORT=8080 docker compose up -d`, and set `RP_TLS_HOST` to the address you actually reach it on (see [tls-selfsigned.md](tls-selfsigned.md)). The port you open the dashboard on is the port the agent installer, the passkey and single sign-on addresses and the HTTP to HTTPS redirect use, so a remapped port needs no other setting. Put a TLS-terminating reverse proxy (Caddy, Traefik, nginx) in front instead if you'd rather it hold the certificate.

**Browser terminal and file manager in Docker.** The terminal and the SFTP file
manager are one daemon that connects to your hosts over SSH. The image has it, but
it stays off until you ask: set `RP_WITH_WEBTERM=1` (uncomment the line in
`docker-compose.yml`, or add `-e RP_WITH_WEBTERM=1`) and restart. It listens inside
the container only, so you publish no port; the browser reaches it through the HTTPS
port. Without it the Files page says "WebSocket error". It is off by default because
it is an SSH client that an admin can point at any address the container can reach.
The secret it shares with the app is created in the data volume on first start, or
taken from `RP_WEBTERM_SECRET`.

### Troubleshooting an install

| Problem | What to check |
| --- | --- |
| Nothing responds after the install | `sudo rp doctor` checks the app server, scheduler, scanner, push, nginx and the storage backend. `sudo bash install.sh doctor` runs the preflight checks only. |
| The one-line install fails with a certificate error | The server uses its own CA, so the host does not trust it yet. Use the **self-signed certificate** line from **Quick install command**, or pass `--ca-fingerprint`. |
| `no enrolment token` | The link has no `?t=` part, or you ran the plain `/install` URL. Copy the line from **Quick install command**, or add `--token`. |
| The PIN is refused | A PIN works once and expires after 10 minutes. Open **Enroll host** again for a new one. |
| The host does not appear within a minute or two | Check that the host can reach the server on its HTTPS port, and read the agent log with `journalctl -u remotepower-agent`. |
| I forgot the admin password | Another admin can reset it on the **Users** page. They are asked to confirm their own password first. On the server you can also use `remotepower-passwd`, which works on every storage backend (see *User management*). |
| An agent needs to be removed from a host | `wget -qO- https://your-server/install \| sudo sh -s -- --uninstall`, then delete the host in the dashboard. |

---

← [Back to docs index](README.md) · [Back to main README](../README.md)
