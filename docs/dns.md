# DNS

**Access → DNS** is a read/write DNS control plane. You edit zone records through your
provider's API, resolve names live to confirm that changes propagated, and monitor
that the names you care about keep resolving.

## Records

Pick a **provider** and **zone**, and the records table lists Name, Type,
Content, TTL and flags. **+ New record**, and the edit and delete buttons on each row, work
directly against the provider's API. A record can be of type A, AAAA, CNAME, TXT, MX, NS, SRV
or CAA. The record form asks for a type, a name (`@` for the zone apex), the content, a TTL
(`0` leaves it to the provider) and, for MX and SRV, a priority. A delete waits for the undo
window to close before it reaches the provider, so you can take it back. The check icon on a
row tests how far that record has spread (see below). Supported providers:

| Provider | Notes |
| --- | --- |
| **Cloudflare** | proxied flag supported. The token needs Zone:Read and DNS:Edit. |
| **DigitalOcean** | The token needs write scope. |
| **Hetzner** | Uses a Hetzner DNS API token. |
| **deSEC** | A record row is one RRset: several values go on separate lines, and the TTL is at least 3600. |
| **Porkbun** | Needs an API key and a secret API key, with API access switched on for the domain. |

All providers normalise to a common record shape (`{id, type, name, content, ttl,
priority, proxied}`), so the UI is identical whichever you use. Each provider shows
**— no credentials** in the provider list until you store a token for it, and **— vault**
when the token lives only in the vault.

### Credentials

The DNS page reuses the **same scoped API tokens as ACME DNS-01**. Set a provider token once
under **Security → TLS / DNS → ACME certificates → DNS provider credentials** and both
certificate issuance and this page use it (see [acme.md](acme.md)). Without a vault the
tokens sit in the server's configuration, so for stronger handling at rest, set up the
[CMDB](cmdb.md) vault (**Fleet → CMDB**). A bar above the records table then offers:

- **Unlock vault** and **Lock**. While the vault is unlocked, the page sends your vault key with
  each request (the `X-RP-Vault-Key` header). The server never stores it.
- **Import from config**: move a plaintext token into the encrypted vault (AES-GCM) and
  optionally clear the plaintext copy.
- **Enter token manually**: store a token in the vault directly.
- **Import from agent**: search for an enrolled Linux host whose `acme.sh` holds your DNS
  credentials and press the button (the vault has to be set up and unlocked first). On its
  next check-in the host sends the saved credentials once. The server stores what a host sends only
  while you asked for an import from that host (the ask runs out after 15 minutes, and moving the host to a tenant
  ends it) and only for a host of your own organisation; anything else
  that an agent sends is ignored, and the audit log says so (`dns_creds_harvest_ignored`). The page waits up to about five
  minutes, encrypts each provider this page supports into the vault and removes the plaintext
  copy, so keep the page open until the toast appears. If you close it first, the credentials
  stay in the server's configuration like any other token, and **Import from config** moves
  them later.

## Resolve & propagation

- **Resolve** (in the *Resolve / dig* card) asks a name and type live against four public
  resolvers (Cloudflare, Google, Quad9, OpenDNS) and against the zone's authoritative
  nameservers (up to six), so you see a mismatch immediately after an edit. It can resolve A,
  AAAA, CNAME, MX, TXT, NS, SOA, CAA, SRV and PTR. Each query waits at most three seconds.
- **Check propagation** polls the four public resolvers and reports how many already serve the
  value you expect, as "propagated 3/4". The button on the card has no value to compare, so it
  counts a resolver that returns any answer. The check icon on a record row compares each
  answer with that record's content (a substring match, capitals ignored).

Queries are input-validated (RFC-1123 names, an allowlisted record-type set) and
SSRF-guarded — authoritative-nameserver lookups refuse private/loopback/reserved
IPs.

## Resolver health monitor

Register the names that matter (your apex, MX, key A/AAAA records) with **+ Monitor name**:
type the name, pick a record type (the same ten as the resolver) and add a label if you like.
A name and type pair can be registered once, and you can monitor up to 200. The new name is
checked at once. RemotePower then re-resolves each name every 15 minutes at the four public
resolvers, tracking latency, NXDOMAIN and failure counts. Every run, scheduled or by hand,
covers up to 25 names, the longest unchecked first, so a long list takes several runs.
**Check now** runs one at once: it skips a name checked in the last 30 seconds and stops after
20 seconds, so with a longer list press it again.

A name is **Healthy** when all four resolvers answer, **Degraded** when some do and **Not
resolving** when none do. Only a name that is not resolving raises **`resolver_unhealthy`**,
after 2 failed checks in a row, so one blip does not page you. Change the number (1 to 100)
under **Settings → Alert parameters → Reachability → Resolver down after N fails**.
**`resolver_recovered`** resolves it when the name answers again. The table shows health,
latency (the mean, and the slowest in grey), which resolvers answered (one dot each) and the
last-checked time. **Remove** stops monitoring a name, and you can undo it for a few seconds.

## Boundaries

- **ACME** (see [acme.md](acme.md)) uses the same credential store for DNS-01
  certificate issuance (`_acme-challenge` records). This page manages the rest of
  the zone.
- **Email posture** (see [dmarc.md](dmarc.md)) *reads* SPF, DKIM and DMARC records and
  ingests DMARC reports. Edit those records here.
- **Domain and certificate expiry** are watched on **Security → TLS / DNS** (see
  [tls-monitor.md](tls-monitor.md)).

## Permissions

- Everything on the DNS page needs an **administrator**: the providers, zones and records,
  the resolve and propagation queries, the vault and the agent import. Creating, updating
  and deleting records, the vault and agent-import operations and managing resolver-health
  targets are also audit-logged (`dns_record_create`, `dns_record_update`,
  `dns_record_delete`, `dns_vault_credentials_set`, `dns_vault_credentials_import`,
  `dns_import_from_agent_requested`, `resolver_health_add`, `resolver_health_delete`,
  `resolver_health_scan`).
- The list of monitored names and its results are the one read that any signed-in user of
  the default tenant can make (`GET /api/resolver-health/targets`).
- Storing credentials in the vault and importing them takes an administrator of the
  platform operator's own organisation. With tenant isolation on, the DNS routes are closed
  to every other tenant (see the end of this guide).

## API

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/api/dns/providers` | Providers, which have a token (plain or in the vault) and the agent hosts you can import from (admin) |
| GET | `/api/dns/zones` | Zones of a provider (admin) |
| GET | `/api/dns/records` | Records of a zone (admin) |
| POST | `/api/dns/records` | Create a record (admin) |
| POST | `/api/dns/records/update` | Change a record (admin) |
| POST | `/api/dns/records/delete` | Delete a record (admin) |
| GET | `/api/dns/resolve` | Resolve a name and type live (admin) |
| GET | `/api/dns/propagation` | Check how far a value has spread (admin) |
| GET, POST | `/api/resolver-health/targets` | List (any signed-in user) and add (admin) monitored names |
| DELETE | `/api/resolver-health/targets/{id}` | Stop monitoring a name (admin) |
| POST | `/api/resolver-health/scan` | Check all now (admin) |
| POST | `/api/dns/vault-credentials`, `/api/dns/vault-credentials/import` | Store or import a token in the vault (admin) |
| POST | `/api/dns/import-from-agent` | Ask a Linux host to send its `acme.sh` credentials once (admin) |
| GET | `/api/dns/import-from-agent/status` | Whether that host has answered yet (admin) |

## Troubleshooting

| Problem | What to check |
| --- | --- |
| No zone loads and the provider says **— no credentials** | No token is stored yet. Add one under **Security → TLS / DNS → ACME certificates → DNS provider credentials**. A provider marked **— vault** needs the vault unlocked first. |
| A zone list or record list fails | The token may lack the zone-read or DNS-edit scope. Create it with the scopes the provider's docs name for DNS edits. |
| Propagation never completes | Check the record's TTL. Resolvers cache the old value until it expires. |
| *Import from agent* is refused or finds nothing | It works on Linux hosts only. The agent has to be able to read `acme.sh`: in `/root/.acme.sh` (the agent runs as root), in the agent user's own `~/.acme.sh` or in `/etc/acme.sh`, and `account.conf` has to hold saved DNS credentials. Only Cloudflare, DigitalOcean, Hetzner, deSEC and Porkbun credentials reach this page. A host with `require-signed-commands` or `require-pq-signatures` set does not send its credentials. |
| `resolver_unhealthy` for a name that works | The alert needs all four public resolvers to fail. Check that the server can send DNS queries (port 53) to 1.1.1.1, 8.8.8.8, 9.9.9.9 and 208.67.222.222, and that your provider does not rate-limit or block them. The dots in the **Resolvers** column show which ones answered. |

## With multi-tenancy

The DNS providers, their zones and records, and the credentials behind them belong to the organisation that runs the installation. With tenant isolation on, only the platform operator can open or change them.

## See also

[acme.md](acme.md), [tls-monitor.md](tls-monitor.md), [dmarc.md](dmarc.md),
[dns-control.md](dns-control.md), [cmdb.md](cmdb.md).
