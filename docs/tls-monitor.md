# TLS / DNS expiry monitor

A lightweight watchlist of `(hostname, port)` pairs the server probes
periodically. Each probe records cert expiry, issuer, subject, SAN
list, DNS A/AAAA records, and any errors at the DNS / TLS / verify
layers. Threshold-based alerting via the existing webhook plumbing.
It needs no package that RemotePower does not already install: the
certificate is parsed with `cryptography`, and only the optional DANE check also
needs `dnspython`. The same page lists the Let's Encrypt certificates that
RemotePower issues on your hosts (see [acme.md](acme.md)).

---

## Adding a target

On the TLS / DNS page, click **+ Add target**:

- **Hostname** — required, up to 255 characters, normalised to lowercase. It is
  also the name sent as SNI in the handshake.
- **Connect address** — optional, an IP or host name to connect to instead of the
  hostname. Use it for an internal certificate that you reach by address, or to
  probe one server behind a load balancer. The hostname is still sent as SNI.
- **STARTTLS protocol** — **Auto-detect from port** (the default), **None / direct
  TLS**, **SMTP STARTTLS**, **IMAP STARTTLS**, **POP3 STLS** or **LDAP StartTLS**.
  Auto-detect treats ports 25, 587 and 2525 as SMTP, 143 as IMAP, 110 as POP3 and
  389 as LDAP, and every other port as direct TLS.
- **Port** — defaults to 443.
- **Warn (days)** — show as amber when this close to expiry. Default 14, from 0 to 365.
- **Critical (days)** — show as red. Default 3. Cannot exceed warn.
- **Label** — optional, free text up to 128 characters. Used in alert messages.
- **Check DANE / TLSA records** — optional, see [DANE](#dane-tlsa-records).

The watchlist holds up to 200 targets. A hostname or connect address that is a
loopback, link-local or cloud-metadata address is refused when you save it; LAN
addresses are fine. Only administrators can add, edit, delete or scan. Click a row
for the detail, the pencil to edit a target and the bin to delete it.

The target gets an opaque `tls_<hex>` ID. Until the first probe
runs, the row reads "never scanned" and most fields are blank.

Click **Scan now** to run a synchronous probe immediately, or wait
for the next scheduled probe — the server re-probes each target
automatically about every 6 hours (bounded to 10 targets / 15 s per
sweep pass, so large watchlists drain over a few passes).

---

## How probing works

For each target, the server runs:

1. **DNS lookup** — `getaddrinfo` on the connect address, or on the hostname when
   there is none. The resolved A/AAAA addresses are stored. Failures become
   `dns_error` and stop further work for that target. The probe connects to the
   first address that is not link-local, cloud-metadata, unspecified or multicast,
   and a target that resolves only to such addresses ends as an error.
2. **TCP connect** — to that address and the port, with a 5s timeout.
3. **STARTTLS** — for an SMTP, IMAP, POP3 or LDAP target, the plain-text exchange
   that upgrades the connection (SMTP: greeting, `EHLO`, `STARTTLS`; IMAP:
   greeting, `STARTTLS`; POP3: `STLS`; LDAP: the StartTLS extended request). A
   server that refuses it ends as `tls_error` with the server's reply.
4. **TLS handshake** — wrapped socket with `check_hostname=False`,
   `verify_mode=CERT_NONE` so we get the cert even if it doesn't
   match the hostname or has a broken chain. 5s timeout.
5. **Cert parsing** — extract notAfter, issuer, subject, SAN, and the rest of the
   chain when Python exposes it (3.13 and later).
6. **Hostname match** — whether the hostname is in the SAN list, or in the CN when
   there is no SAN. A wildcard covers exactly one label. The detail shows it as
   *matches* or *no match*.
7. **Verification pass** — separate handshake with the system
   trust store. Errors here become `verify_error` (rather than
   `tls_error`) so you can distinguish "cert is expired" from
   "cert is fine but issued by an internal CA."
8. **DANE** — when the target has it switched on, see below.
9. **Post-quantum key exchange** (8.0.3) — one more handshake, made by the
   `openssl` program on the RemotePower server, to the same address. It offers
   the hybrid groups `X25519MLKEM768`, `SecP384r1MLKEM1024` and
   `SecP256r1MLKEM768` first and the classical groups after them, as a current
   browser does, and records the group the server picks. The detail shows
   **Post-quantum key exchange**: *Yes* (a hybrid ML-KEM group), *No* (a
   classical group, or TLS 1.2) or *Unknown* with the reason. The server needs
   OpenSSL 3.5 or later for this; with an older one every target reads
   *Unknown*. The detail also shows the TLS version, the cipher, the
   certificate's key and its signature algorithm.

A server that offers only `SecP384r1MLKEM1024` has no group in common with
Python's TLS library, so steps 4 and 7 fail on it. The certificate is then read
from the openssl handshake instead and the detail says it was not verified.

Each probe is bounded at ~10 seconds in the worst case (5s connect
+ 5s handshake) plus a separate verification pass of similar cost.
For 200 targets that's potentially ~30 minutes synchronously,
which is why the cron model exists — `Scan now` is fine for ad-hoc
checks but you don't want to fire it from the dashboard with a
huge target list.

---

## Statuses

The page displays one of:

- **● ok** (green) — cert valid, more days left than warn threshold
- **● warn** (amber) — within warn but more than crit days
- **● critical** (red) — within crit days
- **● error** (red) — DNS failure, connection failure, or
  unparseable cert
- **— never scanned** — no probe has run yet

A line above the table counts the targets by status. The sparkles button
(*AI: triage this cert*) on an amber or red row asks your AI assistant to triage it.

The verification pass's outcome shows separately as a
`verify_error` field in the detail modal but doesn't change the
overall status — it's possible to have a perfectly valid
self-signed cert with `verify_error: "self signed certificate"`,
and that's fine if you're using internal CAs.

## DANE (TLSA records)

Tick **Check DANE / TLSA records** on a target and the probe also looks up the TLSA
record of `_<port>._tcp.<hostname>` and compares it with the certificate it just
read. It needs `dnspython` and a resolver that validates DNSSEC. Records without a
validated answer are not trusted. The row carries a badge and the detail lists the
records:

| Badge | Meaning |
|---|---|
| **DANE ok** | A record was published, DNSSEC validated it, and one record matches the certificate |
| **DANE mismatch** | Records are published and validated, but none matches the certificate |
| **DANE insecure** | Records were found, but the resolver did not validate them with DNSSEC |
| **DANE missing** | No TLSA records are published |
| **DANE error** | The lookup failed, timed out, or `dnspython` is not installed |
| **DANE pending** | The check is on and no probe has run yet |

---

## API

`GET /api/tls/targets` — joined view, watchlist + last results:

```json
[
  {
    "id": "tls_abc123",
    "host": "remotepower.example.com",
    "port": 443,
    "label": "",
    "warn_days": 14,
    "crit_days": 3,
    "connect_address": "",
    "starttls": "none",
    "dane_check": false,
    "last_check": 1714377550,
    "expires_at": 1722000000,
    "days_left": 88,
    "status": "ok",
    "addresses": ["192.0.2.10"],
    "issuer": "CN=Let's Encrypt R3, O=Let's Encrypt, C=US",
    "subject": "CN=remotepower.example.com",
    "san": ["remotepower.example.com"],
    "hostname_match": true,
    "dns_error": "",
    "tls_error": "",
    "verify_error": "",
    "dane_status": "not_checked",
    "dane_records": [],
    "dane_error": ""
  }
]
```

Sorted by status (critical first, then warning), then alphabetically
by host. Any signed-in user can read it. `status` is `ok`, `warning`, `critical`,
`error` or `unknown`.

`days_left` is `null` when the last probe failed or never ran — there is no
expiry to report. `status` is `error` or `unknown` in that case, and the page
shows `—`. It is negative once the certificate has expired.

`POST /api/tls/targets` (administrators):

```json
{"host": "example.com", "port": 443, "warn_days": 14, "crit_days": 3, "label": "",
 "connect_address": "", "starttls": "auto", "dane_check": false}
```

Returns `{"ok": true, "id": "tls_<hex>"}`. `starttls` is `auto`, `none`, `smtp`,
`imap`, `pop3` or `ldap`. A body without a host, a port outside 1 to 65535, an
unknown `starttls` value, a loopback, link-local or metadata address, or a
201st target is a 400.

`PUT /api/tls/targets/{id}` — change a target with the same body. The ID stays,
and so does the last result.

`DELETE /api/tls/targets/{id}` — removes from the watchlist and
deletes any cached result for that ID.

`POST /api/tls/scan` — probes every target synchronously. Returns
`{"ok": true, "scanned": <int>}`. Admin only because it triggers
N outbound connections from the server. Audit-logged as
`tls_scan` with the target count.

---

## Scheduling

The server schedules probes itself: `run_tls_scan_if_due()` rides the
same maintenance cadence as every other monitor (it runs opportunistically
on request traffic, or from the out-of-band scheduler when that is
enabled). Each target is re-probed once its last result is older than
6 hours; threshold-crossing targets fire the `tls_expiry` webhook/alert
edge-triggered, honouring the per-target warn/critical days: it fires when a
probe crosses a threshold, and also when the first probe of a target already finds
the certificate inside one. A probe that fails (an unreachable host) says nothing
about the certificate and raises no expiry alert. A DANE check that goes from ok, or
from never checked, to a failing state raises it as a warning too. When a probe
finds a certificate back above the warn window (it was renewed), `tls_renewed`
closes the open alert.

No cron entry is required.

## CT watch (certificate-transparency monitoring)

The TLS page also carries a **CT watch** card: a list of domains polled
against [crt.sh](https://crt.sh)'s Certificate-Transparency index (~6h
cadence, same opportunistic scheduling as the expiry probes). It answers a
different question than expiry monitoring: **"was a certificate issued for my
domain that I didn't request?"** — the signal for compromised DNS, a leaked
ACME account, rogue CA issuance, or shadow-IT wildcards.

- One domain per line; empty list = feature off. Saved in config
  (`ct_watch_domains`), no separate store to manage.
- The **first successful check per domain baselines silently** (every
  historical cert is marked seen, no alerts). After that, any unseen
  certificate raises a `ct_new_certificate` alert (medium) carrying the
  domain, issuer, CN and serial.
- crt.sh is slow and occasionally down: a domain that fails 3 checks in a row
  backs off for 24 h, and each sweep polls at most 3 domains inside a strict
  wall-clock budget so the cadence can't stall request traffic.
- Alert storms are capped — a bulk reissue produces at most 20 events per
  sweep; the rest are still recorded as seen.

Expected noise: normal Let's Encrypt renewals appear as new issuance. If a
domain renews often, that's a few alerts per quarter — mute the pair from the
alert if you only care about unexpected issuers.

## Cron / systemd (optional, legacy)

The standalone `remotepower-tls-check` runner predates the built-in
schedule. Keep it only if the server receives zero traffic for long
stretches AND you don't run the out-of-band scheduler. Suggested cron
entry every 6 hours:

```
0 */6 * * * www-data /var/www/remotepower/cgi-bin/remotepower-tls-check
```

Or as a systemd timer in
`/etc/systemd/system/remotepower-tls-check.timer`:

```ini
[Unit]
Description=RemotePower TLS expiry probe

[Timer]
OnBootSec=10min
OnUnitActiveSec=6h
Persistent=true

[Install]
WantedBy=timers.target
```

with the corresponding service unit:

```ini
[Unit]
Description=RemotePower TLS expiry probe
After=network-online.target

[Service]
Type=oneshot
User=www-data
ExecStart=/usr/bin/python3 /var/www/remotepower/cgi-bin/remotepower-tls-check
Environment=RP_DATA_DIR=/var/lib/remotepower
StandardOutput=journal
StandardError=journal
```

Then `systemctl enable --now remotepower-tls-check.timer`.

The script exits 0 on success or partial failure — it logs issues
to stderr but doesn't fail the cron job. Check the journal
(`journalctl -u remotepower-tls-check`) for output.

The runner uses fixed thresholds for its `tls_expiry` events: a warning at 30 days
and critical at 7. It does not read the per-target days from the watchlist, which
only the built-in schedule honours.

---

## Internal vs. external probing

The server probes from its own network position. That works fine
for any target reachable from there — public internet hosts,
cloud-hosted services, anything visible to the RemotePower box.

For internal-only certs (a `.lan` host on a different subnet, an
IPMI cert on a management VLAN the server can't reach), the probe
will fail with a connect error. There is no agent-based probe, so the workaround is
one of these:

- Make the host reachable from the RemotePower server (VLAN
  routing, jump host, whatever)
- Put a separate RemotePower instance on the internal network and
  query its `/api/tls/targets` endpoint from your monitoring
- Run the legacy `remotepower-tls-check` runner on a different machine that
  does have network access. It reads the watchlist through the server's own
  storage code, so that machine needs the RemotePower `cgi-bin` directory and
  a copy of the watchlist (a `tls_targets.json` in its `RP_DATA_DIR` on the JSON
  backend)

---

## Certificate files on your hosts

The TLS monitor probes endpoints from the server. The agent on a Linux host also reads the certificate files its own services use
(`/etc/letsencrypt/live/*`, `/etc/nginx/ssl`, `/etc/apache2/ssl`, `/etc/ssl/*.crt`) and reports their expiry. The system CA bundle is
never read, and the server drops it again if an older agent sends it. The Hosts drawer lists the files.

One setting, **Certificate file expiry** (Settings → Security, on by default), and one window, **Cert-file expiring (days)** under
Settings → Alert parameters (21 days by default), decide everything below:

- **Alert** — *A local certificate file is expiring soon*, one per host, naming the soonest file. It clears when the file is renewed.
- **Checks** — a *Certificate files* row: critical when a file has expired, a warning when one expires inside the window, green
  otherwise. A host that reported no files shows no row.
- **Needs attention** — one item per host with a lapsed or expiring file. You can mute it with the alert's mute.
- **Risk** — an expired file scores per file, capped, with the paths in the detail. A file that is only expiring soon is the alert's
  business and does not score.
- **Compliance** — the TLS control lists `host:path` for each file inside the report's own window (Settings → Alert parameters →
  *Compliance TLS expiring (days)*), and marks the ones that have already expired. A host that reported a file counts as assessed.
- **Security Advisory** — *certificate files expired* (high) and *certificate files expiring* (medium, high at three days or fewer),
  per host. A file on disk does not prove a service presents it, so the wording says "if a service still reads it".
- **Dashboard** — the *Expiring certificates* widget looks 30 days ahead and shows the six soonest, for the hosts you can see.

Turn the setting off and all of these go quiet together *(7.5.0; before this the alert was the only reader)*.

---

## Troubleshooting

**"DNS lookup failed."** Check from the server's command line:
`getent hosts your-target.example.com`. Same view as the probe.

**"connection failed: [Errno 111] Connection refused."** Either
the host is down, the port is wrong (default 443 — non-HTTPS
services need an explicit port), or a firewall is in the way.

**"TLS error:..." but the host works in browsers.** Most often
the host requires SNI for a non-default vhost. The probe sends
SNI by default (passes `server_hostname=host`), so this should
work; if it doesn't, the cert chain might require an
intermediate the system trust store doesn't know about.

**"verification failed: self signed certificate in certificate
chain"** for an internal CA. Expected — the probe still records
the expiry just fine. The page shows green for the expiry status
because the cert is valid; the verification error appears in the
detail modal as a separate amber-coloured note.

**"Days left" is negative.** The cert has expired. The status
should already be `critical`, but the days_left field shows the
actual gap so you know how long it's been. (-3 means three days
ago.)

**Scan timed out from the dashboard.** With many targets, "Scan
now" takes longer than the app server's request timeout (`proxy_read_timeout`,
typically 30-130s depending on the route). Either trigger the cron
script directly via SSH, or split the watchlist and run partial scans.

## With multi-tenancy

The monitored endpoints belong to the organisation that runs the installation. With tenant isolation on, only users of the default tenant can read them, and only the platform operator can change them or replace the server's own certificate.
