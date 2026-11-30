# Environment variables

This page lists the environment variables that RemotePower reads, grouped by what they
configure. Most installs need none of them. A few keep a secret out of the data directory,
and the rest tune a sidecar, an installer or a container.

## Where to set them

- **A server installed with `install-server.sh`** reads `/etc/remotepower/api.env`. The app
  server, the scheduler and the push daemon load it as an `EnvironmentFile`, so put one
  `NAME=value` per line there and restart the units. The file can hold secrets, so keep it
  private.
- **The SSH gateway and the KMIP server** read their own files, `/etc/remotepower/sshgw.env`
  and `/etc/remotepower/kmipd.env`.
- **Docker** takes them from the `environment:` block of `docker-compose.yml`, or from an
  `.env` file next to it (compose fills `${NAME}` from there). The compose file lists the
  common ones, commented out.
- **An agent** reads them from the service unit (`Environment=...`), from an environment
  file that the installer writes for it, or from the shell that starts it.

Whatever you set in the environment wins over the same setting in the dashboard, for the
secrets that have both.

## Secrets that stay out of the data directory

These keep a secret out of `config.json`, so a backup or a copy of the data directory does
not carry it. The dashboard then shows only that the secret is set and where it comes from.

| Variable | What it does |
|---|---|
| `RP_CONFIG_KEY` | Turns on encryption at rest (AES-256-GCM) of every secret in the settings: SMTP, OIDC, LDAP and SIEM secrets, ACME DNS credentials, webhook tokens, the AI key and integration secrets. Use a long random value and keep it. Without it the secrets are stored as text. |
| `RP_BACKUP_PASSPHRASE` | Encrypts the scheduled backups (AES-256-GCM, key from PBKDF2). Without it they are plain archives. The S3 copy needs it. Keep it where the backups are not. |
| `RP_BACKUP_S3_SECRET_KEY` | The secret access key of the S3 bucket that holds the off-host copy. It is read only from here, and the Backups tab has no field for it. |
| `RP_SMTP_PASSWORD` | The SMTP password. Takes precedence over the one in **Settings → Notifications**. |
| `RP_LDAP_BIND_PASSWORD` | The LDAP service account password. Takes precedence over the settings. |
| `RP_PROXMOX_TOKEN_SECRET` | The Proxmox API token secret. Takes precedence over the settings. |

`RP_CONFIG_KEY`, `RP_BACKUP_PASSPHRASE` and `RP_BACKUP_S3_SECRET_KEY` also have a `_CMD`
form: `RP_CONFIG_KEY_CMD`, `RP_BACKUP_PASSPHRASE_CMD` and `RP_BACKUP_S3_SECRET_KEY_CMD`. Give
a command and the server runs it once per worker, with a 15-second limit, and uses what it
prints as the secret. Use it to fetch the secret from Vault, a cloud KMS, `pass` or `age`
instead of keeping it in the process environment. The plain variable wins when both are set.

## Server

| Variable | Default | What it does |
|---|---|---|
| `RP_DATA_DIR` | `/var/lib/remotepower` | The data directory. The sidecars and the `rp` command read it too. |
| `RP_STORAGE_BACKEND` | the marker file, then `json` | `json`, `sqlite` or `postgres`. When set, it wins over the choice saved in **Settings → Advanced**, and the dashboard cannot change it. See [storage.md](storage.md). |
| `RP_PG_DSN` | | The PostgreSQL connection string of the primary. It wins over the DSN saved with the migration. |
| `RP_PG_READ_DSN` | | A read replica for read-only queries (see [scaling.md](scaling.md)). Unset, reads use the primary. |
| `RP_READ_ONLY` | off | Any value other than empty, `0`, `false`, `no` or `off` makes the server read-only: people can sign in and look, nothing changes. For a public demo. No page or API turns it off. |
| `RP_DEFAULT_ADMIN_PASSWORD` | unset | The password of the account `admin` that a server with no accounts creates when it starts. Unset, the server picks a random password and writes it to `first-run-admin-password` in the data directory, a file that only the service user and root can read. You sign in with it, choose your own password, and the file is deleted. Set this variable when you want a known password: in development, in tests and in automation. The account still has to change it at its first sign-in. It has no effect once an account exists, and the installers and the Docker image create the first account themselves. |
| `RP_LOG_LEVEL` | `warning` | The level of the structured JSON log lines on stderr: `debug`, `info`, `warning` or `error`. |
| `RP_LOG_HEARTBEATS` | off | `1` writes a line for each heartbeat to the debug log, like **Settings → Backups → Debug logging**. The file is moved aside to `debug.log.1` when it reaches 5 MB, and the older copy is replaced. An administrator's browser may send 200 lines a request; any other account sends 20 lines a request and 20 requests in ten minutes. |
| `RP_LOG_LOCK_WAITS` | off | `1` logs each wait for a store lock that is longer than the slow limit. Slow waits are normal under load, so use it for diagnosis only. |
| `RP_EXTERNAL_SCHEDULER` | `1` in the installer and in Docker | `1` runs the maintenance sweeps in the separate scheduler process, and the request path stops running them. See [wsgi.md](wsgi.md). |
| `RP_SCHEDULER_INTERVAL` | `60` | Seconds between the scheduler's checks of what is due. The lowest value is 5. Each sweep has its own cadence, so a short interval does not run anything more often. |
| `RP_ROW_CACHE_MB` | `64` | How many megabytes of stored text each app worker keeps parsed between requests. It applies to SQLite and PostgreSQL. Most pages read the hosts and other stores from the database on every request, and this keeps the rows that did not change since the last read, so they are not parsed again. A row that changed is read again at once. A full cache takes about six times this much memory in each worker. With 800 hosts the stores a page reads come to about 48 MB. A store is only kept when it is smaller than a quarter of this number, so a fleet with large package lists needs more. `0` turns it off. |
| `RP_GC_THRESHOLD` | `20000,10,10` | How often Python's garbage collector runs in the app and in the scheduler: the first number is how many new objects it waits for before it looks at the young ones, and the other two say how many of those passes come before it looks at the older ones. The interpreter's own first number is 2000, and a fleet of 800 hosts spent about a quarter of the CPU of its heaviest pages in the collector at that setting. One number sets the first and keeps the others. `0` or `off` keeps the interpreter's own. |
| `RP_PRE_AUTH_BODY_LIMIT_MB` | `2` | How many megabytes a request with no session or key may send on a route that is not the restore. The app reads a body over 2 MB only for a request with a session or a key (the restore: its administrator), so a caller who is nobody cannot make a worker hold a large body. Raise it only for a sender such as a syslog or flow batch that posts more than 2 MB at once to an nginx that allows it. A value below 2 or one that is not a number changes nothing. The worker's error log names, once a minute, the requests that were answered without their body. |
| `RP_DOCS_DIR` | `<data dir>/docs` | Where the knowledge index reads the product documents from (see [rag.md](rag.md)). |
| `RP_RESTART_SCRIPT` | `/usr/local/sbin/remotepower-server-restart` | The helper behind **Restart server**. |
| `RP_PRIV_SPOOL` | the data directory | Where the app leaves a request for the privileged helper when it cannot run it itself. |
| `RP_IN_CONTAINER` | | `1` marks the server as containerised, so the page does not offer **Restart server**. The Docker image is detected without it. |
| `RP_WG_DIRECT` | | `1` lets the app run the WireGuard helper directly, because its unit holds `CAP_NET_ADMIN`. The shipped units set it. |
| `RP_WG_DIR` | `/etc/remotepower/wg`, or `<data dir>/wg` when direct | Where the WireGuard keys live. The shipped units set it. |
| `RP_WG_DASHBOARD_PORTS` | `80,443` | The TCP ports of the server host that a WG Access client may open (up to 8, comma separated). Set it when you serve the dashboard on other ports, or the clients lose it (see [wg-access.md](wg-access.md)). |

The server answers the sidecars on a loopback address, which they find through the next group.

## Sidecar daemons

| Variable | Default | What it does |
|---|---|---|
| `RP_CGI_BIN` | the unit sets it | The app's `cgi-bin` folder. The push, SSH gateway, flow and syslog daemons import the server code from it. |
| `RP_PUSH_PORT` | `8766` | The loopback port of the agent push daemon (see [push.md](push.md)). |
| `RP_WEBTERM_SECRET` | | The secret that the web terminal daemon and the app share (see [remote-access.md](remote-access.md)). Docker creates one in the data volume when you do not set it. |
| `RP_WEBTERM_REQUIRE_ASYNCSSH` | off | `1` stops the web terminal daemon when the installed `asyncssh` is older than the supported one, instead of running with a warning. |
| `RP_SSHGW_SECRET` | | The secret that the SSH gateway daemon and the app share (see [sshgw.md](sshgw.md)). |
| `RP_SSHGW_WS_PORT` | `8767` | The loopback port the app checks to show the gateway's state. |
| `RP_SYSLOG_BIND` | `0.0.0.0:5514` | The address of the syslog receiver (UDP). Port 514 needs the capability to bind low ports. See [syslog.md](syslog.md). |
| `RP_SYSLOG_SERVER_URL` | `http://127.0.0.1:8090` | The loopback API the syslog receiver talks to. |
| `RP_FLOW_BIND` | `0.0.0.0:2055` | The address of the NetFlow and IPFIX receiver (UDP). See [flow.md](flow.md). |
| `RP_FLOW_SERVER_URL` | `http://127.0.0.1:8090` | The loopback API the flow receiver talks to. |
| `RP_KMIP_BIND` | `0.0.0.0:5696` | The address of the KMIP key server. See [kmip.md](kmip.md). |
| `RP_KMIP_SERVER_URL` | `http://127.0.0.1:8090` | The loopback API the KMIP server talks to. |
| `RP_KMIP_SECRET` | | The secret that the KMIP server and the app share. The installer writes it to `kmipd.env`. |
| `RP_KMIP_SECRET_FILE` | `/etc/remotepower/kmipd.env` | The file the app reads that secret from. |
| `RP_KMIP_LEGACY_CIPHERS` | off | `1`, `true` or `yes` also accepts older TLS ciphers, for an appliance that cannot connect otherwise. It gives up forward secrecy and allows CBC, so leave it off unless you need it. |

## Installers

`install-server.sh` takes these as flags (`--with-…` and `--no-…`) and as variables, so a
wizard or a script can pass them through. The default for each is shown.

| Variable | Default | What it installs |
|---|---|---|
| `RP_WITH_SCHEDULER` | `1` | The scheduler, and sets `RP_EXTERNAL_SCHEDULER=1` |
| `RP_WITH_POSTGRES` | `1` | A PostgreSQL database and the backend that uses it |
| `RP_WITH_SCANNER` | `1` | A scanner satellite on the same host |
| `RP_WITH_PUSH` | `1` | The agent push daemon |
| `RP_WITH_SSHGW` | `0` | The SSH gateway, which listens on a public port |
| `RP_WITH_SYSLOGD` | `0` | The syslog receiver |
| `RP_WITH_FLOWD` | `0` | The NetFlow and IPFIX receiver |
| `RP_WITH_KMIP` | `0` | The KMIP key server |
| `RP_DB_NAME`, `RP_DB_USER`, `RP_DB_PASS`, `RP_DB_PORT` | `remotepower`, `rp`, generated, detected | The database, the role, its password and the port that the PostgreSQL step creates and uses. |
| `RP_INSTALL_ROOT` | | Installs the agent into another root folder (a staging tree) and waives the root check. |
| `RP_SRC`, `RP_BACKEND` | | Written to `/etc/remotepower/rp.env` so the `rp` command finds the source checkout and the backend name. |
| `RP_CODE_DIR` | `/var/www/remotepower` | The web root that the `rp` command reads. |

## Docker

| Variable | Default | What it does |
|---|---|---|
| `RP_HTTP_PORT` | `80` | The host port that publishes the container's HTTP port (health, `/ca.crt`, the redirect to HTTPS). |
| `RP_HTTPS_PORT` | `443` | The host port that publishes HTTPS. The redirect from HTTP names it. |
| `RP_TLS_SELFSIGNED` | `1` in the compose file | `1` has the container create a certificate authority and a server certificate in the data volume and serve HTTPS itself. See [tls-selfsigned.md](tls-selfsigned.md). |
| `RP_TLS_HOST` | `localhost` | The address that the self-signed certificate names. Set it to the address your agents and browsers use. |
| `RP_PG_PASSWORD` | `remotepower-dev-changeme` | The password of the bundled PostgreSQL service. The entrypoint warns while it is the default, so set your own before the first start. |
| `RP_ADMIN_USER` | `admin` | The name of the first administrator, created on the first start. |
| `RP_ADMIN_PASS` | generated | The first administrator's password. When you do not set it, the container generates one and prints it once in `docker logs`. |
| `RP_INTERVAL` | `60` | The check-in interval of the Docker agent, in seconds. |
| `RP_WITH_SCANNER`, `RP_WITH_PUSH` | `1` | Mint the scanner token for the `scanner` service, and start the push daemon. `0` skips them. |
| `RP_WITH_SSHGW`, `RP_WITH_WEBTERM` | `0` | Start the SSH gateway or the web terminal and file manager. `RP_SSHGW_PORT` (default `2222`) is the host port you publish for the gateway. |

## Agents

| Variable | Default | What it does |
|---|---|---|
| `REMOTEPOWER_ENROLL_TOKEN`, `REMOTEPOWER_ENROLL_PIN` | | The enrolment token or PIN, so that enrolling needs no argument. An argument wins. The environment keeps them out of the process list, which a command-line argument does not. The agent also reads `/etc/remotepower/enroll-token`. |
| `RP_CA_BUNDLE` | | A PEM file with your own CA. The agent trusts it in addition to the system store, never instead of it. The scanner reads it too. |
| `RP_CLIENT_CERT`, `RP_CLIENT_KEY` | | The client certificate and its key (or one combined PEM) that the agent presents when the server requires mutual TLS. |
| `RP_NO_KEEPALIVE` | off | `1` opens a new connection for every request instead of reusing one. |
| `RP_CONTAINER` | | `1` forces container mode, for a container that only reports itself. `HOST_ROOT` (the host's mount point) implies it. |
| `RP_SSHGW_PORT` | `22` | The port of this host's own sshd, which the SSH gateway may reach through the agent. It is never taken from the gateway. |
| `RP_AGENT_LOG` | `/var/log/remotepower-agent.log` | The log file of the macOS agent. |
| `RP_DATA_DIR` | | On Windows and macOS, a folder to use instead of the agent's own. It is meant for tests. |
| `RP_SERVER`, `RP_ENROLL_TOKEN` | | The Docker agent: the server address and the enrolment token, required on the first start. |
| `RP_DEVICE_NAME` | the host's name | The Docker agent: the name to enrol under. |
| `RP_CA_FINGERPRINT` | | The Docker agent: the SHA-256 fingerprint of the server's CA. The container fetches the CA and trusts it only when the fingerprint matches. |

## Satellites and the scanner

| Variable | Default | What it does |
|---|---|---|
| `RP_UPSTREAM` | | The server the satellite relays to, such as `https://remote.example.com`. Required. |
| `RP_SATELLITE_TOKEN` | | The token from **Settings → Integrations → Relay satellites**. Required, for a relay satellite and for the scanner. |
| `RP_LISTEN` | `0.0.0.0:8800` | The address the satellite listens on. |
| `RP_UPSTREAM_INSECURE` | off | `1` skips the TLS check of the upstream server. Use it only with a self-signed server you cannot trust another way. |
| `RP_TLS_CERT`, `RP_TLS_KEY` | | A certificate chain and key. The satellite then listens over HTTPS. |
| `RP_SATELLITE_PROBES` | `1` | `0` stops the satellite running the monitors assigned to it. |
| `RP_SERVER_URL` | | The server the scanner connects to. Required. |
| `RP_SCAN_RUNNER` | `docker` | How the scanner starts a tool: `docker`, `podman`, or `nuclei` to run a local binary. |
| `RP_SCAN_POLL_SECS` | `15` | Seconds between polls when the scanner is idle. |
| `RP_SCAN_RATELIMIT` | `50` | The request rate of nuclei, in requests per second. |
| `RP_SCAN_TIMEOUT` | `900` | The time limit of one scan, in seconds. |
| `RP_SCAN_MAX_FINDINGS` | `200` | The most findings the scanner reports for one scan. |
| `RP_NUCLEI_IMAGE`, `RP_NIKTO_IMAGE`, `RP_WPSCAN_IMAGE`, `RP_NMAP_IMAGE`, `RP_ZAP_IMAGE`, `RP_WAPITI_IMAGE` | the upstream images | The container image of each tool. Pin one to a version or a digest you trust. |
| `RP_WPSCAN_API_TOKEN` | | A WPScan API token. Without it WPScan still lists versions but cannot say which are vulnerable. |
| `RP_SCANNER_BIN`, `RP_HEALTH_URL`, `RP_SERVER_WAIT_SECS` | | The Docker scanner service: its program, the health address it waits on and how long it waits (120 seconds). |

See [satellites.md](satellites.md) and [security-scans.md](security-scans.md).

## The MCP server

The MCP server reads `REMOTEPOWER_URL`, `REMOTEPOWER_TOKEN` and `REMOTEPOWER_VERIFY_SSL`, and
`MCP_CLIENT_NAME` names the AI host. They are described in [mcp.md](mcp.md).

---

[← Back to docs index](README.md)
