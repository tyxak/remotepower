# Inbound tokens

An inbound token lets one sender, or one host, send data to RemotePower
without logging in. You create them under **Settings → Integrations →
Inbound webhooks & syslog**, and they all start with `rpwi_`.

There are five kinds. Three work the way you would expect: the sender gets a
URL and posts to it. **Syslog** and **NetFlow/IPFIX** from a firewall, switch or
router do not. They arrive as plain UDP, and the token never leaves the
server. If you were looking for the place to paste it into OPNsense, that is
why you could not find one.

## Which kind do you need?

| You want | Kind | What the sender is given | Port | Pinned to a host |
|---|---|---|---|---|
| Logs from a firewall, switch, NAS or printer | Syslog | nothing: it sends plain UDP syslog | UDP 5514 | required |
| Logs from a tool that can POST (rsyslog `omhttp`, fluent-bit, Vector, CrowdSec's HTTP notification) | Syslog | the URL `/api/syslog/in/<token>` | your dashboard's HTTPS port | required |
| Traffic records from a router or firewall | NetFlow/IPFIX | nothing: it exports plain UDP flows | UDP 2055 | required |
| Alerts from Grafana, Alertmanager, Authentik, n8n, Home Assistant | Alert webhook | the URL `/api/webhook/in/<token>` | your dashboard's HTTPS port | optional |
| SNMP traps | SNMP trap receiver | the URL `/api/snmp/trap/<token>`, called by a handler script you write | your dashboard's HTTPS port | required |
| Closing an alert when a ticket closes in Jira, ServiceNow or Zendesk | ITSM callback | the URL `/api/itsm/in/<token>` | your dashboard's HTTPS port | no |

Alert and SNMP trap tokens are covered in [monitors.md](monitors.md), and the
ITSM callback [further down this page](#itsm-callback). The outbound half of the
ticket loop, where an acknowledged alert opens a ticket, is in
[webhooks.md](webhooks.md). Most of this page is about the two kinds that use UDP.

## Syslog and NetFlow: where the token goes

Syslog and NetFlow have no way to carry a password. A firewall sends a UDP
packet and that is all it does. So RemotePower recognises the sender by its
**IP address**, and the token is looked up from there by a small receiver that
runs on the RemotePower server:

```
OPNsense ──UDP──▶ remotepower-syslogd ──▶ RemotePower
 192.0.2.1  :5514   1. reads the packet's source address, 192.0.2.1
                    2. finds the host whose IP is 192.0.2.1
                    3. finds that host's syslog token
                    4. posts the lines to /api/syslog/in/<token>
```

`remotepower-flowd` does the same for NetFlow on UDP 2055. The token is the
link between the host and the receiver. You never type it anywhere else.

That gives you four things that all have to be right:

1. **The receiver is running.** `systemctl status remotepower-syslogd` for logs,
   `remotepower-flowd` for NetFlow. They are not installed by default: add
   `--with-syslogd` or `--with-flowd` to `install-server.sh`, or follow the
   steps in [syslog.md](syslog.md) and [flow.md](flow.md). The Docker image does
   not run them. NetFlow does not carry logs, so a running `remotepower-flowd`
   does nothing for syslog.
2. **The host has the right IP.** Add the firewall under **Hosts → +
   Agentless host** with type *Firewall*, and put in the IP address its
   packets come from. See [Which address?](#which-address-does-the-firewall-send-from)
   below.
3. **The host has a token of the right kind.** A *Syslog* token for logs, a
   *NetFlow/IPFIX* token for traffic, **pinned to that host**. One host can
   have both. A token of another kind does nothing here.
4. **The sender points at the receiver.** The server's address, the receiver's
   UDP port, and UDP rather than TCP.

The token table under **Inbound webhooks & syslog** shows the host's name and IP next to
each token, and says so in amber when a syslog or flow token's host has no IP. The
**Server Status** page has a *Syslog receiver* and a *Flow receiver* row that
say whether the receiver is running and how many of its sources can receive.

## Which address does the firewall send from?

The IP on the host record has to be the **source address of the packets**, and
a firewall often has several addresses. OPNsense does not let you choose one for
a log target: it uses the address of the interface that leads to the server. If
the server is on your LAN, that is the firewall's LAN address; if it is across a
VPN, it is the tunnel address.

You can read the right one off the server instead of working it out. Send a
test line, then look at the receiver's journal:

```
journalctl -u remotepower-syslogd -n 20
```

`dropping syslog from unknown source 192.0.2.1` names the address. Put that on
the host.

An address belongs to one host. If a host of your own organisation (the operator's) holds an
address, the receivers hand every datagram from it to that host, whatever a tenant writes in
its own host's address field. If hosts of two tenants hold the same address, nobody receives
it, because it cannot be told whose it is; give each customer's exporter an address that is
its own, for example the tunnel address of its VPN.

## Reading the symptoms

| What you see | What it means | What to do |
|---|---|---|
| Hits stay at 0 and `systemctl status remotepower-syslogd` says *could not be found* or *inactive* | The receiver is not installed or not running | Install it (point 1 above) |
| Nothing from `sudo tcpdump -ni any udp port 5514` on the server | The packets never arrive | Check the sender's target (UDP, the right port, saved and applied), the server's firewall, and that the sender uses the server's own address, not a hostname behind a proxy such as Cloudflare. UDP does not pass through an HTTP proxy |
| `dropping syslog from unknown source <ip>` in the journal | No host has that IP | Set the host's IP to `<ip>` |
| `the host IS enrolled but has no enabled syslog ingest token` | The host has no enabled token of the right kind | Create a *Syslog* token pinned to it, or enable the one you have |
| `flow from unmapped exporter <ip> dropped` | The same, for NetFlow | Set the IP, and create a *NetFlow/IPFIX* token pinned to the host |
| Amber text on the token: *No IP set: nothing can arrive* | The receiver cannot match any packet to it | Fill in the host's IP |
| Lines arrive but no alert fires | Receiving works; no `log_alert` rule matches | See [log-watch.md](log-watch.md) |

The journal only complains about a source once every ten minutes, and it says
nothing about packets that were accepted. The proof that it works is the token's
**Hits** and **Last seen** moving, and the lines on the host's **Logs** tab
(or the **Network flows** card for NetFlow). Hits counts batches the receiver
forwarded, not single lines.

## Security

The sender's IP address is the only check, and a UDP source address can be
forged by anything on the same network. Syslog over UDP is also readable by
anyone on the path. So use these on a network you control or across a VPN, and
let only the firewall's address reach the receiver's port:

```
sudo ufw allow from 192.0.2.1 to any port 5514 proto udp
```

The receivers drop packets from any address that is not on a host record, and
they cap how much they remember about unknown senders, so a flood of forged
addresses costs bandwidth and not memory.

A token belongs to the organisation that made it, and a token that a key limited to part of
the fleet made carries that key's scope. It stops accepting what is sent to it when its owner may
no longer act on its host: when you move the host to another tenant, or to a group outside the
key's scope. Make a new token for the new owner.

## ITSM callback

An ITSM token closes the loop the other way. When RemotePower opens a ticket in
Jira, ServiceNow or Zendesk for an acknowledged alert ([webhooks.md](webhooks.md)), it
keeps the ticket's reference on the alert. Point that product's issue-updated
webhook at `POST /api/itsm/in/<token>`, and closing the ticket resolves the alert.
The token needs no host pin: **New token**, Type **ITSM callback**.

The call has to name the ticket. Send `{"ticket_ref": "OPS-123"}`, or let the
product send its own payload: RemotePower looks for `ticket_ref`, Jira's
`issue.key` or `key`, Zendesk's `ticket.id`, and ServiceNow's `number` (then
`sys_id`). It reads the status from `status`, `issue.fields.status.name`,
`ticket.status` or `state`.

- A status of closed, resolved, solved, done, complete, completed or fixed (or
  ServiceNow's `6` and `7`) resolves every open alert with that reference. The
  alert shows who closed it as `itsm:<ticket>`.
- Any other status is ignored, and the call answers `200` with `resolved: 0`.
- A call with no status at all counts as closed, for webhooks that only fire
  when a ticket reaches its done state.
- An unknown or disabled token answers `401`, and a token of another kind on
  this URL answers `400`, as does a call that names no ticket. The audit log records
  each call with a closing status as `itsm_callback`, whether or not it found an alert.

## Managing tokens

- A token is shown once, when you create it. To rotate it, revoke it and create
  a new one. The UDP receivers pick the new token up within half a minute.
- **Disable** turns a token off without deleting it. A disabled token is
  dropped by the receivers.
- Deleting the host leaves the token behind, switched off, with nothing to receive
  for; the table flags it. Revoke it.

## See also

- [OPNsense](opnsense.md): the steps for sending an OPNsense firewall's logs and
  traffic.
- [syslog.md](syslog.md) and [flow.md](flow.md): the receivers, their settings
  and the other senders (rsyslog, MikroTik, ESXi, Cisco).
- [Firewall sources](firewall-sources.md): Threat Intel reading a firewall's
  syslog, including the one case where the token does go on the firewall: a
  CrowdSec notification.
- [agentless-devices.md](agentless-devices.md): records for hosts with no
  agent.
