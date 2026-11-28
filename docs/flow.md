# Network flow visibility (NetFlow / IPFIX / sFlow)

RemotePower observes hosts through the agent and appliances through syslog/SNMP;
`remotepower-flowd` adds the **traffic** view for gear that can't run an agent
but can export flow records — routers, firewalls, L3 switches. It answers "what
is talking to what, and how much" per exporter: top talkers, top conversations,
and a protocol breakdown, updated every few seconds. Agentless.

It is the flow sibling of the [syslog receiver](syslog.md): a small UDP sidecar
that maps each exporter's source IP to an enrolled host, aggregates the flow
records, and forwards a compact rollup to the per-host ingest API. Parsing,
storage and the UI all live in the app server — the daemon is a thin shim.

## What it parses

- **NetFlow v5** — fixed-format, no templates. Common on older/edge gear.
- **NetFlow v9** — template-based; templates are cached per exporter and applied
  to data records (a data record whose template hasn't arrived yet is skipped —
  normal at startup, the exporter resends templates periodically).
- **IPFIX (v10)** — the same template model as v9.
- **sFlow v5** — a different, packet-sampling protocol: RemotePower dissects the
  sampled packet headers (Ethernet → IPv4/IPv6 → TCP/UDP) and scales
  bytes/packets by the sampling rate to estimate the flow's contribution.
  Point the switch's sFlow collector at the same udp/2055.

## Setup

1. **Enrol the exporter** as an agentless host in RemotePower with its **`ip`
   set to the address the flow packets will come from** (the router's source
   IP). The daemon maps datagrams to hosts by that IP.
2. **Create a flow token**: Settings → Integrations → Inbound webhooks & syslog →
   **New token**, with Type **NetFlow/IPFIX receiver** (`kind = flow`), pinned to
   that host.
3. **Install + run the receiver.** It is off by default because it opens a listening
   port. `install-server.sh --with-flowd` (or `RP_WITH_FLOWD=1`) installs it, and
   `deploy-server.sh` refreshes the files only when it is already installed. The Docker
   image does not run it. The same steps by hand:
   ```bash
   sudo install -m755 server/flow/remotepower-flowd.py /usr/local/bin/remotepower-flowd
   sudo install -m644 server/flow/flow_parse.py          /usr/local/bin/flow_parse.py
   sudo install -m644 packaging/remotepower-flowd.service /etc/systemd/system/
   sudo systemctl enable --now remotepower-flowd
   ```
   It listens on **udp/2055** by default (the de-facto NetFlow port,
   unprivileged). Override with `RP_FLOW_BIND` in the unit.
4. **Point the exporter at it.** On the router/firewall, configure NetFlow/IPFIX
   export to `<remotepower-host>:2055`. (Cisco: `ip flow-export destination …
   2055` / `flow exporter`; MikroTik: `/ip traffic-flow target`; OPNsense:
   **Reporting ‣ NetFlow**, see [opnsense.md](opnsense.md#send-traffic-records-netflow);
   pfSense: the softflowd package.)

The token is the host scope — no RBAC on the ingest path, exactly like syslog.
Unmapped exporters are dropped and logged (at most once per 10 min each).

**The exporter never holds the token.** It sends plain UDP, and the receiver
finds the token from the exporter's IP address. If you are looking for a place
to paste the token into the router, there is none:
[Inbound tokens](inbound-tokens.md#syslog-and-netflow-where-the-token-goes)
explains why, and [OPNsense](opnsense.md#send-traffic-records-netflow) has the
steps for a firewall. NetFlow carries traffic counts, not logs; for a
firewall's log lines you also need the [syslog receiver](syslog.md).

## Where it shows up

Host drawer → **Network flows** (an action of the drawer, shown for every host; it
opens a window): the latest window's top talkers (by bytes),
top conversations (`src → dst:port/proto`), the protocol split, and totals.
`GET /api/devices/{id}/flows` returns `{latest, latest_age_seconds, stale, history}`
(`history` is a short rolling history of total-bytes/flows for a trend; `stale` is true
when the latest window is more than six hours old, and the window still shows the last
rollup, so you can see what the exporter sent before it stopped). The receiver appears on the
Server-status **Distributed subsystems** card once sources are enrolled.

## Limits & retention

The daemon re-aggregates to the top 20 talkers/conversations every 10 seconds (or sooner
when an exporter has sent 20,000 records), and the
server re-caps every size on ingest (at most 30 of each; it never trusts the sender). Only the **latest
rollup** plus a short (**~4 minutes**, 24 snapshots) history of totals is kept per host —
this is a live traffic view, not a long-term flow archive. For long-term flow
retention, export to a dedicated collector (nfdump/nfcapd, Elastiflow) in
parallel.

Two consequences worth stating plainly, because they decide what can be built
on this and what cannot:

- **The cut is by BYTES.** The top-20 keeps the heaviest conversations, which is
  the right choice for "what is saturating this link" and the wrong one for
  security. A beacon, a lateral SSH hop or a port scan is low-byte by
  construction and will not appear at all. Do not build a detection on this
  data that depends on seeing small flows.
- **Absence of a flow is not absence of traffic.** An exporter sees only
  *routed* traffic, so same-VLAN host-to-host conversations are invisible to it
  no matter how large.

## When an exporter stops (the "export stopped" alert)

A router whose export configuration, capability token or udp/2055 path breaks
used to be **invisible**: the drawer simply kept showing its last window, and
dependency verification slowly degraded into false "link broken" alerts about
links that were fine.

`flow_export_stale` now fires when an enrolled exporter goes quiet, and
`flow_export_resumed` clears it. Two considered properties:

- It only fires for an exporter that has sent **at least once**. A token created
  while you are still configuring the router is a setup in progress, not an
  outage.
- The window defaults to **3 hours**, tunable under *Settings → Alert
  parameters → Flow export silence (seconds)* (300 to 604,800). It is hours, not minutes: the
  daemon skips empty windows, so a standby link that only carries traffic during a
  failover is indistinguishable on the wire from a dead exporter. The check runs every 15 minutes,
  so the alert can come up to 15 minutes after the window ends. A token you switched off is not checked.

Server Status counts silent exporters separately, so one healthy router no
longer hides the rest behind a recent "last export" timestamp — and **names
them** (the first six), because "1 of 3 exporter(s) silent" leaves you to work out
which of three routers it meant. The card always counts an exporter as silent after 3 hours,
whatever the Alert parameters setting says.

### "Never exported" is usually not the router

The exporter does not hold the token — **the sidecar does**. `remotepower-flowd`
maps an incoming datagram to a token by its **source IP**, matched against the
enrolled host's `ip` field. Anything that breaks that lookup drops the token
from the map, and then nothing can ever arrive no matter how correctly the
router is configured:

| What Server Status says | What it means |
| --- | --- |
| `no IP on the host, so the receiver cannot map its packets` | The host this token is scoped to has an empty `ip`. The receiver has nothing to match the datagram's source address against. Set the host's IP to the address the flow packets come *from*. |
| `token disabled` | The token exists but is switched off under Settings → Integrations → Inbound webhooks & syslog. |
| `the host it is scoped to no longer exists` | The host was deleted and the token outlived it. Revoke the token or re-scope it. |
| `never exported` (no reason given) | The mapping is sound, so the silence is upstream: the router isn't sending, or udp/2055 is blocked between it and the receiver. |

The first and the third, a host with no IP and a host that is gone, also raise
**`ingest_source_unmappable`** (cleared by
`ingest_source_mapped`), because a source dropping every packet is data loss and
a card on a page nobody has open during an outage is not a control. It fires per
token, so two dead sources are two alerts and fixing one does not close the
other. A **disabled** token is never alerted on — switching one off
is a decision, and alerting on decisions is how an event earns a mute.

Server Status gives a reason only for a token that has **never** received
anything — a token that used to work and then stopped is a real outage, and
labelling it a misconfiguration would point you at the wrong end of the wire.
The alert has no such condition: it fires whenever a token can no longer be mapped.

## Verifying declared dependencies (the "missing edge" alert)

The flow receiver does more than show traffic — it **verifies service
dependencies**. RemotePower already *suggests* `depends_on` edges from observed
traffic (Network → *Suggested dependencies* → **Accept** promotes one to a real
dependency link; a suggestion points from the host that opened the connection to
the host that accepted it). Once an edge is declared, this feature watches it:

- an edge is **healthy** while traffic between the two hosts is observed (by an
  agent's peer-connection report **or** any exporter's NetFlow/IPFIX flows, in a
  report or window less than 15 minutes old);
- it is **broken** (`dependency_missing` alert) when it was carrying traffic and
  then went silent for the configured window **while both hosts stayed online** —
  a firewall change, a route drop or a crashed listener the host-offline alert
  never catches;
- it **recovers** (`dependency_restored`, auto-resolving the alert) when traffic
  returns;
- an edge with no flow/peer coverage reads **Unverified** and can never fire; an
  edge that went silent because an endpoint is **offline** reads **Silent** (it's
  collateral of the offline alert, not a separate break).

Alerting is **off by default** — enable it under **Settings → Alerting →
Service-dependency link alerts**, where you also set the silence window (**Silent for
(minutes)**, 1 to 1,440, default 30). The check runs about every two minutes. The read-only status view is always available:
`GET /api/dependency-health` and the **Dependency link health** card on the
Network page (it loads when you press its Refresh). Because only edges that were *seen live* can ever fire, turning it
on cannot flood a fleet that has no flow visibility.
