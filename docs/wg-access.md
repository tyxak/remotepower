# WG Access — WireGuard road-warrior VPN

**Access → WG Access** is a built-in, light [WireGuard](https://www.wireguard.com/)
VPN. It lets people reach the RemotePower dashboard — and, optionally, the fleet
or the wider internet — over an encrypted tunnel instead of exposing services on
the public internet. WireGuard is silent to anyone without a valid key, so this
*reduces* your attack surface rather than adding to it.

The hub is the **RemotePower server host itself**. It uses the host's in-kernel
WireGuard when there is one and falls back to `wireguard-go`, a userspace
implementation, when there is not (a slim container, for example). There is
nothing to install on the people who connect: they use the stock WireGuard client
on their laptop or phone.

## The model: tunnels → clients

WG Access has two levels. The page shows the **Tunnels** card, and **Clients** on a tunnel
shows the second one.

### Tunnels

A **tunnel** is one WireGuard interface on the server (`rp-wg0`, `rp-wg1`, …), with its
own UDP port, address pool, public endpoint and optional pushed DNS. The tunnel carries
the *policy* every client on it inherits. **Create tunnel** opens the form:

| Setting | What it does |
| --- | --- |
| **Name** | Letters, digits, spaces, `.`, `_` and `-`, starting with a letter or digit, up to 64 characters. |
| **Listen port** *(optional)* | The UDP port the hub interface listens on. Leave blank to auto-assign the next free port, counting up from 51820; set it to pin the tunnel to a specific port (e.g. one you've already opened on the firewall). Must be unique across tunnels, and — like the interface and address pool — is fixed once the tunnel exists. |
| **Allow internet (full tunnel)** | On = the client routes all its **IPv4** traffic out through the hub (road-warrior egress). **IPv6 is not routed** — the hub is IPv4-only, so on a dual-stack client IPv6 keeps using the local connection and does not pass through the tunnel. Off = split tunnel: the client only reaches what the reach scope allows, plus the dashboard. |
| **Reach** | Which fleet hosts the tunnel's clients can reach: **Dashboard only** (`none`), **Entire fleet** (`all`), or **A site**, **A group** or **A tag** (with a **Scope value**). This reuses RemotePower's normal RBAC scope vocabulary and is enforced by per-tunnel firewall rules on the hub. Only hosts with a known IP address can be reached. |
| **DNS** *(optional)* | A resolver IP pushed to the client. |
| **Expires** *(optional)* | Minutes / hours / days / weeks / years after which the tunnel is automatically torn down and deleted (with all its clients). **Never** is the default. |

**Save as default** keeps the full-tunnel switch, the reach and the DNS of the form as
the starting values for the next tunnel you create (a platform operator action). A new
tunnel inherits nothing by itself: you still press **Create**.

Each tunnel takes its own /24 from `10.97.0.0/16`, and the server holds up to 32
tunnels. The public endpoint in a client's config is the tunnel's **Endpoint address**,
with the tunnel's port. Leave the field blank and it is the host name you used to open the
dashboard when you created the tunnel, so either fill it in or open the dashboard by the name
your clients can reach before you create a tunnel. **Save as default** keeps the address for the
next tunnels, and the same value is the `vpn_endpoint_host` setting (`POST /api/config`).
Changing it on a tunnel that exists applies to the clients you add from then on: a config you
issued keeps the address it has.

You can run several tunnels at once — e.g. an "HQ" full-fleet tunnel, a
"Contractors" tunnel scoped to one tag, and an "Internet-only" full-tunnel — each
with its own policy.

The **dashboard is always reachable** on every tunnel: it's the hub, so even a
**Dashboard only** tunnel still gets you to the RemotePower UI. The row of a tunnel shows
its **Reach**, **Clients** (connected / total), **Port** and **Expires**. **Clients** opens
its clients, **Edit** changes the name, the full-tunnel switch, the reach, the DNS and the
expiry (the port is read-only), and the bin deletes the tunnel with every client on it.

### Clients

A **client** is a single WireGuard peer attached to a tunnel; it inherits the
tunnel's policy. Select a tunnel with **Clients** and press **Create client**: give it a
**Name** (the same characters as a tunnel name) and, if you like, an expiry. A tunnel holds
up to 250 clients. When you create one you get, **once**:

- a **QR code** — scan it straight into the WireGuard mobile app, and
- a downloadable **`.conf`** for the desktop client (**Download .conf**, or **Copy**).

The client's **private key is generated in your browser** and never reaches the
server (RemotePower only ever sees the public key). Every client also gets a
**preshared key** by default, which adds a second secret to the handshake. The server
makes it, puts it in the config once and keeps a copy to configure the hub: encrypted at
rest when `RP_CONFIG_KEY` is set (see
[environment variables](environment-variables.md#secrets-that-stay-out-of-the-data-directory)),
as plain text otherwise, and the page warns you when it is the second case. A lock beside a
client's name says it has one. Because the config and QR are shown only at creation time,
treat them like a credential — re-issue a client if they're lost. A client can carry its
own TTL for temporary / contractor access, independent of the tunnel's.

In the table a client shows its **Name**, **Address**, **Status**, **Endpoint**,
**Transfer** and **Expires**. **Edit** renames it, **History** draws the client's received
and sent bytes over the last day or so, and the bin deletes it: its config stops working at
once.

## Reach scopes at a glance

| Tunnel policy | Client can reach |
| --- | --- |
| `none`, internet off | The dashboard only (a "get me to the console" tunnel) |
| `site` / `group` / `tag`, internet off | The dashboard + the in-scope fleet hosts (split tunnel) |
| `all`, internet off | The dashboard + every fleet host |
| internet **on** | The dashboard + the internet (full tunnel); reach scope still gates fleet hosts |

Reach is enforced on the hub with **nftables** rules derived from the scope —
the client-side `AllowedIPs` in a `.conf` is only advisory, so widening it on the
client doesn't grant more access. Dashboard-only (non-forwarding) tunnels install
an explicit drop rule, so a client on one can never route through the hub
regardless of any other tunnel's settings. The hosts in scope are looked up again every
couple of minutes, so a host you add to the group or give an IP is reachable soon after,
and the **Clients** card shows the list a tunnel reaches right now.

The scope limits what a client can reach *through* the hub. Since 8.0.2 it limits the
server host itself too. Each tunnel has input rules for what arrives on its interface. A
client can:

- open the dashboard's TCP ports on the server host (80 and 443, or the ports in
  `RP_WG_DASHBOARD_PORTS`, see [environment-variables.md](environment-variables.md));
- ping it;
- send DNS to the tunnel's resolver, when you set one.

Every other service of the host, such as SSH or a database that listens on all addresses,
is dropped. The one exception is an address that the tunnel's reach names. The server
is a fleet host too, and a reach that names it names it whole. The rules never open
anything that the host's own firewall closes. They do not touch the WireGuard handshake,
which arrives from the internet and not on the tunnel interface. A tunnel that you
delete takes its rules with it.

## Live stats & events

The server reads the hub every two minutes. Stats are surfaced at both levels:

- **Per tunnel** — whether it is enabled, connected / total clients, address-pool
  utilisation (`used/size addresses used`), and aggregate transfer.
- **Per client** — connection status, last-handshake age (hover the status), the source
  address it last connected from (without the port), and bytes transferred. The status is
  **connected** when the last handshake is under 3 minutes old, **idle** under an hour
  and **offline** after that or when there has been none.

Client **connect / disconnect / stale-handshake** transitions raise first-class
events that flow through the alert inbox, the dashboard activity feed and your
webhooks. Which destinations get them is set per kind in **Settings → Alerting →
Channel routing** (**WG Access road-warrior**). The first reading of a client is taken
silently, so a restart does not announce every client again.

| Event | Fires when |
| --- | --- |
| `vpn_client_connected` | A client completes a handshake (also auto-resolves its open disconnect/stale alert) |
| `vpn_handshake_stale` | A connected client has made no handshake for 3 minutes (medium) |
| `vpn_client_disconnected` | A client's last handshake is older than an hour (medium) |

The payload names the client and the tunnel: `client_id`, `client_name`, `tunnel_id`,
`tunnel_name` and `endpoint`.

Tunnel and client expiry are recorded in the audit log (`vpn_tunnel_expired`,
`vpn_client_expired`, no separate event). The Home page has an optional **VPN clients**
widget with the connected and total counts.

## Ask the AI

WG Access posture is one of the assistant's fleet-knowledge (RAG) sources, so you
can ask things like *"who has road-warrior VPN access?"*, *"is anyone connected
right now?"* or *"what can VPN clients reach?"*. There's also a **Remote-access
review** AI advisor (on the AI Insights grid) that flags over-broad reach scopes,
full-tunnel where split would do, stale or never-connected clients to revoke, and
access expiring soon.

## Setup & requirements

The feature needs these on the server host:

1. The **`remotepower-wg-apply`** helper, plus either its scoped `sudoers` drop-in or, in
   the shipped service units, `RP_WG_DIRECT=1` with the `CAP_NET_ADMIN` capability, which
   lets the app server run the helper itself.
2. The **WireGuard command line** (`wg`, from `wireguard-tools`), and `nft` (nftables) and
   `ip` for the rules and the interface.
3. WireGuard itself: the **in-kernel WireGuard** (Linux 5.6 and later carry it), or
   **`wireguard-go`** where there is none.

The server installers and the Arch package put the helper and the `sudoers` rule in place.
The WireGuard packages are yours to install (`apt install wireguard wireguard-tools`, or
`pacman -S wireguard-tools`). The Docker image does not carry the helper. Until it and
`wg` are present, the WG Access page shows a clear **"WG Access not available on the
server"** notice with the reason, and the rest of RemotePower is unaffected — nothing else
depends on it.

You also need the hub's **UDP ports** reachable from where your clients connect
(forward the tunnel's UDP port to the server), and a public **endpoint** hostname
or IP for the client configs: the tunnel's **Endpoint address**, or the name you open the
dashboard by when you create it.

## Nobody can connect

A tunnel whose UDP port is not reaching the host looks **exactly** like one
nobody has got round to connecting to: the config is right, the server is up,
the client imported cleanly, and no handshake ever happens. It is the most
common WG-Access support question.

When the oldest client of an enabled tunnel is more than 30 minutes old and not one
client has **ever** completed a handshake, the tunnel panel says so, names
the UDP port, and points at the port forward. Check, in order:

1. The router forwards **UDP** on that port to this host — TCP is not enough and
   is the usual mistake.
2. No firewall between the client and the host drops it (a cloud security group,
   a CGNAT, an ISP-supplied router in bridge-refusing mode).
3. The client config's `Endpoint` is the address reachable from *outside*, not
   the host's LAN IP.

**A port scan cannot answer this**, which is why the product infers instead of
probing. WireGuard never replies to unauthenticated packets, by design, so an open,
working port and a firewalled one look identical to a scanner. One successful handshake
settles it, and once any client has handshaked the notice does not return: the message is
about whether inbound UDP has *ever* worked, not whether someone is connected right now.

The evidence survives a restart. `wg show dump` reports a last-handshake time of
0 for every peer after the interface comes back, so the page keeps a flag per client that
only ever goes from "never" to "has".

## Permissions & safety

- **Viewing** WG Access needs admin (or auditor) authentication; **all** changes —
  creating, editing or deleting tunnels and clients — are **admin-only** and
  written to the audit log (`vpn_tunnel_create`, `vpn_tunnel_update`, `vpn_tunnel_delete`,
  `vpn_client_create`, `vpn_client_update`, `vpn_client_delete`). **Save as default**
  (`vpn_default_template_set`) is for the platform operator when tenants are in use.
- Client private keys are generated **in the browser** (X25519) and never
  transmitted. The per-tunnel hub key is generated by the helper and kept in a mode 0600
  file in a mode 0700 folder: `/var/lib/remotepower/wg/<interface>/` when the app server
  runs the helper itself (the shipped units), `/etc/remotepower/wg/<interface>/` when it
  runs as root through `sudo`. No API ever returns a private key. A client's preshared key
  is returned once, when you create the client.
- The privileged helper accepts only a **structured JSON spec** and rebuilds the
  `wg` / `nftables` config itself (argv-only, no shell) — no untrusted string is
  ever interpolated into a command. With `sudo`, the one root action is the scoped,
  audited helper invocation. Run directly, the helper runs as the app server's own
  unprivileged user with the `CAP_NET_ADMIN` capability, and the service unit sets
  `NoNewPrivileges`.
- Reach is enforced on the hub (nftables), not on the client, so a tunnel's scope
  is authoritative for traffic through the hub.

### API

All of it needs admin or auditor access to read, and admin to change. The routes under a
tunnel are written relative to `/api/vpn-tunnels/`.

| Route | What it does |
| --- | --- |
| `GET /api/vpn-tunnels`, `POST /api/vpn-tunnels` | List the tunnels (with `available` and the reason when the helper is missing), create one |
| `PATCH /api/vpn-tunnels/{id}`, `DELETE /api/vpn-tunnels/{id}` | Edit a tunnel (also `enabled`, which takes the interface down), delete it with its clients |
| `GET` `{id}/stats` | Pool use, transfer, what the tunnel reaches and the inbound verdict |
| `GET` and `POST` `{id}/clients` | List the clients, add one with `{name, pubkey, expires_at}` |
| `PATCH` and `DELETE` `{id}/clients/{client_id}` | Rename, set the expiry or `enabled`; remove a client |
| `GET` `{id}/clients/{client_id}/stats` and `.../history` | One client's figures, its bytes over time |
| `GET /api/vpn-default-template`, `POST /api/vpn-default-template` | The default for new tunnels |

---

← [Back to docs index](README.md) · [Back to main README](../README.md)
