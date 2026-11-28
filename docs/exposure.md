# Exposure

**Security → Exposure** classifies every listening socket across the fleet
by where it can be reached from:

- **World** — bound to a wildcard address (`0.0.0.0` or `::`) or a public one, or to an
  address the agent cannot read. The host cannot tell who can reach it, so every world
  socket that is not muted turns the **World-exposed ports** check to a warning.
- **LAN** — bound to a private or link-local address.
- **Local** — bound to loopback only.

## Using it

- Pick a scope (**All scopes**, **World only**, **LAN only**, **Local only**), or type a host,
  port or process in the filter box. Click a column heading to sort. The line beside the filter
  counts the sockets by scope. **Refresh** reads the list again.
- On a world row, the sparkle button asks the AI assistant whether the service should be
  reachable from the internet and how to lock it down (see [ai.md](ai.md)).
- Only administrators can mute. **Mute** on a row silences that process on every host: the
  *New listening port* and *World-exposed service* alerts stop and the open ones are resolved.
  **Mute host** takes every service of one host out of the **World-exposed ports** check, the
  Advisory and the risk score. A muted socket stays in the list, marked muted. With
  multi-tenancy on, a mute that names no host is for the platform operator.
  **Settings → Security → Listening-port & firewall audit** lists the mutes (up to 200), adds
  one by process, protocol and port, and removes one.
- Pairs with [Firewall](firewall.md) (is it *filtered*?) and
  [Pentest](security-scans.md) (is it *actually* reachable from outside?).
- With the secrets scan switched on (**Settings → Security → Secrets-on-disk scanning**), the page also
  lists redacted findings for keys, tokens and passwords found in files, where you can mute false
  positives. See [secret-scan.md](secret-scan.md).
- The *New listening port*, *World-exposed service* and *Host firewall changed* alerts come from the
  **Listening-port & firewall audit** under **Settings → Security**. It is off by default, because Docker
  publishes every container port on every address. The page lists every socket either way. While the
  audit is off and the fleet has world sockets, a banner on the page says so and opens the setting.

## Hosts behind a NAT firewall

A service that listens on every address (`0.0.0.0` or `::`) is graded **world**, because the host
cannot tell who can reach it. Docker does this for every published port. On a host behind a NAT
firewall with no port forwards, nothing outside your network can reach those services, so the
warning is not an exposure.

Mark such a host **internal**. Click **Treat as internal** beside one of its world sockets on the
Exposure page, or on the **Listening ports** card in the host's drawer (**Audit** tab). Only
administrators can. **Not internal** turns it off again. Its services that listen
on every address are then graded **assumed internal**, which counts as LAN: they no longer raise the
*World-exposed ports* check, a *World-exposed service* alert or risk-score points. The Checks row
says how many services it is not warning about.

The mark holds only while every address the host has is private: 10.0.0.0/8, 172.16.0.0/12,
192.168.0.0/16, 169.254.0.0/16, 100.64.0.0/10 (Tailscale and carrier NAT), and for IPv6 fc00::/7
and fe80::/10. Loopback counts as private too. A public IPv4 address, or any IPv6 address that is
not local, puts the services back to **world**, because a NAT does not protect IPv6. The page then
names the address. An agent that does not report its addresses keeps the grade at world too, and
the page says so. The Linux agent (7.4.6 and later) reports them with its system information,
about every ten minutes. The Windows agent (`Get-NetIPAddress`) and the macOS agent (`ifconfig`)
report them from 8.0.2, so a host of either kind can be marked internal too; an agent that cannot
read them leaves them out, and the host stays at world. A host that holds more than 64 addresses
counts as one that does not report them.

A new listener is still reported, because *New listening port* does not depend on the grade. When
you turn the mark off, the page changes at once. When a marked host gains a public address, the page
changes with the report that carries the address. The alerts follow at the host's next report, and
each service that is world again raises *World-exposed service* as if it had just been opened.

## See also

[firewall.md](firewall.md), [security-scans.md](security-scans.md), [risk.md](risk.md), [checks.md](checks.md), [alert-tuning.md](alert-tuning.md).
