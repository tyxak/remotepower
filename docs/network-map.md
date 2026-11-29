# Network map

The **Network** page (**Fleet → Network**) draws your fleet as a graph of nodes
and links. You record the links by hand: each host has a `connected_to` field
that says what it plugs into, and the graph follows it. RemotePower can also
suggest links it has seen (LLDP neighbours and observed connections), and you
accept or dismiss each one.

The page has four tabs. **Map** holds the graph and its toolbar. **Dependencies**
holds the suggestions to review and the health of the links you declared.
**Discovery** lists what advertises itself on the LAN and the unmanaged hosts a scan
found. **Watches** holds the internet connection and the jobs that check in. The last
three are described under [Other cards on the page](#other-cards-on-the-page).

---

## What it shows

Every enrolled host and every agentless host you may see appears as a node. Your
role decides which hosts those are, and on an install with tenants your tenant
does too. A node is a circle with a three-letter tag for its type, its name and
its IP address. Hover over a node to read its state in words.

- **Fill.** Green for online, red for offline. An agent host is online while it
  checks in. An agentless host follows its reachability check (a ping by
  default) or the status you set by hand. See
  [Agentless hosts](agentless-devices.md).
- **Outline.** Agent hosts are outlined in the accent colour. Agentless hosts
  (switches, access points and so on) are outlined in amber, so you can see at a
  glance which ones run an agent and which are records you maintain.
- **Unmanaged hosts.** A host that a LAN scan found, but that is not enrolled,
  shows as a muted node with a dashed outline and a dotted line to the host that
  saw it. A scanned address counts as unmanaged when no host record has it as its
  IP address. An unmanaged host has no online or offline state, because it is only
  a sighting.

The links come in four kinds:

| Line | Meaning |
|---|---|
| Solid grey | `connected_to`: what a host plugs into. If host A has `connected_to: B`, a line runs from A to B. |
| Dashed amber | A **tunnel**: a peer link between two hosts, such as a VPN or a site-to-site link. You add it by hand. RemotePower draws it and does not check that the tunnel is up. |
| Dashed violet | `depends_on`: a host needs another host to work. The line turns red when the upstream host is offline, which points at the root cause. |
| Dotted grey | A sighting: an unmanaged host joined to the host whose LAN scan saw it. |

A line is drawn only when both of its ends are on the map. When you delete a
host, RemotePower clears the links that pointed at it, takes it out of every
`depends_on` list and deletes its tunnels. A link to a host outside the scope you
picked, or outside what your role or tenant may see, is not drawn either.

The toolbar ends with a count: `N nodes, N links, N tunnels`. Unmanaged hosts and
their dotted lines are counted too. With a scope picked it reads
`N of M nodes, N links, N tunnels — scoped`, where M is every host you may see.

---

## Setting it up

Once your hosts and agentless hosts are in the system:

1. Click **Edit links**.
2. For each host, pick what it plugs into from the dropdown of the other hosts on
   the map. Leave it on `— none —` for the internet gateway, the root switch or
   the edge router. The same dialog has a **Depends on** list for the hosts a host
   needs. You can pick several (hold Ctrl or Cmd).
3. Click **Save changes**. Only the rows you changed are saved, each as its own
   change. The dialog closes when it is done, and a note says how many links were
   updated and how many failed.

The dialog lists the hosts of the scope you picked. Clear the scope before you
change a **Depends on** list: the list holds only the hosts you can see, so
saving a changed row removes any dependency on a host the scope hides.

Everyone who can sign in can look at the map. Only administrators change links,
dependencies, tunnels and positions, accept or dismiss suggestions, add or delete
check-in jobs and run a LAN scan. A host cannot connect to or depend on itself,
and the API refuses a link to a host you cannot see. RemotePower does **not**
detect cycles (`A → B → A`), because some real setups want them, such as LACP
rings and back-up links. The graph draws them as crossing lines.

While a host that another host depends on is offline, RemotePower holds the
notifications for the dependent host. Its alerts still appear in **Alerts**,
marked as collateral of the upstream host. Only `depends_on` does this, not
`connected_to`.

Other controls on the toolbar:

- **Drag** any node to place it. Positions are stored on the server, so they
  persist across refreshes and browsers. A click without a drag opens the host.
  A click on an unmanaged host shows its address, MAC and name in a note instead,
  because there is no host to open.
  **Reset positions** asks first, then clears the positions of the hosts on the
  map and goes back to the automatic layout.
- **Tunnels** opens a dialog where you pair two hosts. Delete one from the same
  list. You can add up to 200 tunnels. A second tunnel between the same two hosts
  is refused, whichever end you pick first.
- **Scope** has three dropdowns: **Site**, **Group** and **Tag**. Pick one, or
  combine them (a host has to match every one you pick), and the map shows just
  that slice, so you can look at one site's or one customer's topology. Leave them
  on "All" for the whole fleet.
- **AI review** asks the assistant for a *network dependency review*: single
  points of failure, links where a change would affect many hosts, and unmanaged
  hosts to enrol or look into. It needs the AI assistant to be set up and reads
  the map through the **Network map** knowledge source of **Settings → AI
  assistant**, which is on by default.
- **Refresh** reloads the map.

> Looking for throughput rather than topology? The **Network Metrics** page
> (**Monitoring → Network Metrics**) shows per-host RX/TX, for the fleet or rolled
> up by group, tag or site. See [network-metrics.md](network-metrics.md).

---

## Layout

The layout is simple: one row per host type, with the rows in alphabetical order
by type, and nodes spread evenly along each row in name order. A node you have
dragged keeps its saved position. It is deterministic, so the same data always lays out the same
way, and it needs no layout library. It suits the 20 to 30 nodes of a homelab or a
small office. Past a hundred nodes it gets cluttered, and the scope filter is the
way to keep it readable.

---

## API

`GET /api/network-map` returns the whole graph, filtered by role and tenant.
Optional filters: `?site=<site>&group=<group>&tag=<tag>`. Any signed-in user can
call it.

```json
{
  "nodes": [
    {
      "id": "dev-abc123",
      "name": "web-1",
      "hostname": "web-1.lan",
      "ip": "10.0.0.10",
      "os": "Ubuntu 22.04",
      "type": "host",
      "group": "production",
      "agentless": false,
      "online": true,
      "pos_x": null,
      "pos_y": null,
      "depends_on": []
    }
  ],
  "edges": [
    {"from": "dev-abc123", "to": "al_5e3f4a"}
  ],
  "tunnels": [
    {"id": "tun_1a2b3c", "endpoints": ["dev-abc123", "al_5e3f4a"]}
  ],
  "dep_edges": [
    {"from": "dev-abc123", "to": "al_5e3f4a"}
  ],
  "scopes": {"sites": [], "groups": [], "tags": []},
  "scope": {"group": "", "tag": "", "site": ""},
  "total": 1
}
```

`scopes` lists the values the Scope dropdowns offer, `scope` echoes the filter
you sent and `total` counts every host you may see. An unmanaged host is a node
with the type `unmanaged` and an id such as `unmgd:192.0.2.77`. The edge that
joins it to the host that saw it carries `"kind": "discovered"`.

| Request | Purpose |
|---|---|
| `PUT /api/devices/{id}/connected-to` with `{"connected_to": "<device_id>" \| ""}` | Set or clear a link. Empty string clears it. A self-link or an unknown host gets a 400. |
| `PUT /api/devices/{id}/depends-on` with `{"depends_on": ["<device_id>", …]}` | Replace the hosts this one depends on. It reads the first 50 ids, drops duplicates and ids you cannot see, and answers 400 when the list holds the host itself. |
| `PUT /api/network-map/positions` with `{"positions": [{"id", "x", "y"}, …]}` | Save node positions (up to 1,000 in one request, otherwise a 400). A coordinate runs from -10,000 to 10,000, and an entry outside that range is skipped. `null` for both coordinates clears the position. |
| `GET /api/network-map/tunnels` | List tunnels. |
| `POST /api/network-map/tunnels` with `{"endpoints": ["<id>", "<id>"]}` | Add a tunnel. The same host on both ends gets a 400, a tunnel that exists already a 409, and the 201st tunnel a 400. |
| `DELETE /api/network-map/tunnels/{id}` | Remove a tunnel. |

The write requests need an administrator.

---

## Why the links are manual

Working out what is plugged into what is hard to automate:

- ARP tables tell you who is reachable on a subnet, not who is plugged into
  which port.
- LLDP gives neighbour information, but only for managed switches that have it
  enabled, and not all consumer and small-office gear does.
- mDNS and SSDP find services, not topology.

Most homelab and small-office networks have fewer than thirty nodes and do not
move around much, so entering links by hand is fine. RemotePower helps where it
can: Linux agents report the LLDP neighbours that `lldpd` sees and the private
addresses their host connects to, and RemotePower matches both against the hosts
you have. Both turn up as suggestions you accept, never as changes made behind
your back. Accepting an LLDP suggestion replaces the link the host has now, so
check the old one first.

## Why agentless hosts matter here

A switch, an access point or a router cannot run an agent, yet they are the things
that connect everything else. An [agentless host](agentless-devices.md) is a record
for one of them, so it can be a node, and other hosts can plug into it. If you only
want a map of the hosts that run agents, point their `connected_to` at each other.
The graph is not wrong, just less informative.

---

## Other cards on the page

These cards sit on the **Dependencies**, **Discovery** and **Watches** tabs. Each heading
below says which. The three cards on **Dependencies** load when you press their
**Refresh** button. The cards on the other two tabs load when you open the page.

On an install with tenants, the Internet (WAN) card and the job check-ins belong to
the organisation that runs the installation, and users of other tenants get no data
from them. The other cards show a tenant only what its own hosts reported.

### Internet (WAN)

On the **Watches** tab. Shows your public IP address, whether the internet is up, how
many outages the last 30 days held, the 30-day uptime and a table of the last 20
outages (start, end and duration, oldest first). It is off until you switch it on
under **Settings → Security → Internet (WAN) watch**, because it makes an outbound
request to find your public address.

Every 5 minutes the server asks two public IP-echo services (`api.ipify.org`, then
`ifconfig.me`) for its address. If neither answers (each gets 8 seconds), that counts
as an outage seen from the server. The log keeps the last 50 outages, and the uptime
counts from the first check, not from 30 days ago.

- A change of address raises `wan_ip_changed`. The first check only records the
  address. An outage raises `wan_down`, and the return of the connection raises
  `wan_up`.
- **Dynamic DNS** points an A record at the new address when it changes. Under
  **Internet (WAN) watch**, pick a **Provider** (Off or Cloudflare), the **Zone ID**
  and the **Record name**, the full name such as `home.example.com`. Create the A
  record once first: RemotePower updates it and does not create it. The API token
  comes from the stored DNS provider credentials (**Security → TLS / DNS → DNS
  provider credentials**). A token kept in the vault does not work, because a
  background check cannot unlock the vault. The card shows `Dynamic DNS: updated …`
  or `Dynamic DNS: not updated — <reason>`. `wan_ip_changed` fires whether or not
  the update works.

### Job check-ins (dead-man's switch)

On the **Watches** tab. Click the card's title to open it. For cron jobs on things that are
not in the fleet, such as a router's backup script, a VPS or a NAS task. They fail
silently, and you find out months later.
Give the job a name (up to 96 characters), a period and a grace time (the form starts
at a daily period and 60 minutes of grace) and press **Add job** to get a URL. Have the
job `curl` that URL when it finishes. If a check-in does not arrive within
the period plus the grace time, RemotePower raises `ping_missed`, and
`ping_recovered` when the job checks in again.

- The period is 1 to 43,200 minutes and the grace time 1 to 10,080 minutes. A value
  outside the range is moved to the nearest limit, except that a blank or zero grace
  time becomes 10 minutes. You can have up to 100 jobs.
- The table lists each job with its period and grace time, its last check-in, its
  state and its ping URL, and has **Copy** and **Delete** buttons. The state reads
  **waiting** (no check-in yet), **ok** or **late**.
- The clock starts at the first check-in, so a new job does not alert before you
  have added the `curl` line. Every check-in moves the deadline, and `ping_missed`
  fires once when a job turns late, not on every check after that.
- `GET` or `POST /api/ping/<token>` records a check-in. The token in the URL is
  the credential, so it needs no sign-in, and it can only mark a job as healthy.
  It cannot read anything.
- Only administrators add or delete jobs and see the ping URL. Other roles see the
  job without its address, because whoever has the address can report the job as
  alive.
- This is the inverse of the Healthchecks.io pinger, which watches RemotePower
  itself. See [Monitors](monitors.md).

### LAN services (mDNS)

On the **Discovery** tab. Click the card's title to open it. Names the things on your LAN
that advertise themselves: printers, Chromecasts,
AirPlay speakers, HomeKit bridges and NAS boxes. These are the hosts nobody puts an
agent on, so without this they are anonymous IP addresses. It is off by default.
Switch it on under **Settings → Security → LAN service discovery (mDNS)**. Only Linux
agents take part, and each needs `avahi-browse`. One agent per network segment is
enough, because every agent on a segment sees the same advertisements.

- An agent browses once an hour (on every 60th poll, which is an hour at the default
  60-second poll) and reports up to 60 IPv4 services. After you switch it on, the
  first rows can take up to an hour.
- The table shows each service's name, type, host, address and port, and which of
  your hosts saw it. Two hosts that saw the same service make one row.
  **Add as host** opens the agentless host form with the name, host name and address
  filled in.
- Each agent's list is replaced by its next report. An agent that finds nothing sends
  nothing, so its last list stays on the card.

### Suggested dependencies

On the **Dependencies** tab. Edges worked out from the outbound connections your hosts make to each other.
Only Linux agents report them. An agent samples its connections about every 15 polls and
sends the 50 busiest peers, and only private IPv4 addresses that the host connected to
itself. A suggestion needs a peer address that belongs to a host you have, and it is
skipped when that host is already a `depends_on` or `connected_to` link. With tenants
on, a peer address is matched to the hosts of the same organisation only, so a host of
a tenant is never suggested as the upstream of one of yours: a dependency across
organisations is one you declare yourself. **Accept**
adds the upstream to the host's `depends_on` list. **Dismiss** hides the suggestion for
good. To use a dismissed pair later, set the link with **Edit links**.

### Dependency link health

On the **Dependencies** tab. Checks every declared `depends_on` link against the latest traffic that agents and the
NetFlow/IPFIX receiver have seen, in either direction. A report older than 15 minutes
does not count. The card sorts the links worst first and shows, for each, the host,
what it depends on, a status and when traffic was last seen:

| Status | Meaning |
|---|---|
| **Healthy** | The latest reports show traffic between the two hosts. |
| **Broken** | The link carried traffic before, the latest reports show none, and both hosts are online. This is a firewall, route or service failure that the host-offline alert never catches. |
| **Silent** | The link carried traffic before, the latest reports show none, and one of the hosts is offline. The offline alert already covers it. |
| **Unverified** | RemotePower has never seen traffic on the link, because no agent or flow data covers it. It cannot raise an alert. |

The card is always available. To be alerted, switch on **Service-dependency link
alerts** under **Settings → Alerting** (it is off by default). **Silent for
(minutes)** sets how long a link that carried traffic has to stay quiet, from 1 to
1,440 minutes (30 by default). RemotePower checks about every 2 minutes. When the time
is up and both hosts are online, it raises `dependency_missing`, and
`dependency_restored` when traffic returns. See [Flow](flow.md).

### Suggested physical links (LLDP)

On the **Dependencies** tab. Neighbours that Linux hosts running `lldpd` have reported
(about every 15 polls, up to 64 per host), matched to hosts you have, agent or
agentless, by management address or by name. Add your switch as an agentless host with
its management address, and the Linux hosts that see it as a neighbour can suggest the
link. **Accept** sets the host's `connected_to` link and replaces the one it has.
**Dismiss** hides the pair for good. A neighbour that matches no host is not listed.
When there are such neighbours, the card says how many it saw.

### Unmanaged hosts on the LAN

On the **Discovery** tab. Hosts that agents saw during a LAN scan and that no host record has
as its IP address. The table shows each one's IP address, MAC, host name and the hosts
that saw it, and **Add as host** opens the agentless host form with those values filled
in. A tenant sees the hosts that its own agents found.

Only Linux agents scan. Run a scan from a host's **Health & hardware** card (**Scan
LAN**). It reads the host's ARP and neighbour tables, so it finds hosts the host has
talked to recently, and it needs an administrator. A recurring scan is set up under
**Security → Pentest → Schedules → Scheduled LAN discovery**: pick the host with
**Search a host** in the **New scan** card above it, enter a subnet such as
`192.0.2.0/24` and an interval of 15 to 10,080 minutes (60 by default). When `nmap` is
installed on that host, a scheduled scan also sweeps the subnet with a ping scan. A
scan lists up to 512 hosts.

---

## Troubleshooting

**An edge is missing although you set `connected_to`.** Check `GET /api/devices`:
it includes `connected_to` for each host. If it is set there but not on the map,
one end of the link is not on the map: it is outside the scope you picked, or
outside what your role or tenant may see. Clear the Scope dropdowns and look
again. **Edit links** shows `— none —` for a link whose upstream is not on the map.
A host you deleted takes the links that pointed at it with it.

**The layout is cluttered.** That is the layout, not the data. Use the scope
filter, or drag the nodes where you want them.

**A cycle shows up.** Cycles are allowed and drawn as crossing lines. If you have a
back-up link or an LACP ring, that is correct. If it is a mistake, fix one of the
`connected_to` values with **Edit links**.

**A suggestion never appears.** Dependency suggestions need Linux agents to report
their outbound connections, and a connection to the address of a host you have.
LLDP suggestions need `lldpd` on a Linux host and a neighbour that matches a host
record, agent or agentless, by management address or name. Windows and macOS agents
report neither. Press **Refresh** on the card, because the cards on the
**Dependencies** tab do not load by themselves.

## See also

- [Agentless hosts](agentless-devices.md): switches, access points and the like.
- [Network Metrics](network-metrics.md): throughput per host.
- [Flow](flow.md): the NetFlow/IPFIX receiver behind dependency link health.
- [Monitors](monitors.md): checks, watchdogs and inbound endpoints.
