# Power & energy

**Hardware → Power** tracks UPS status and measured power draw across the
fleet. Hosts currently **on battery** are listed first.

- **UPS** — Linux agents read NUT (`upsc`, up to eight UPSes) or apcupsd
  (`apcaccess`, used only when NUT finds none): online or on battery, charge, load
  and runtime estimate. Windows and macOS agents report no UPS. Going on battery
  raises **UPS On Battery**; recovery resolves it.
- **Power draw** — the UPS load in watts when a host reports one (NUT
  `ups.realpower` or `ups.power`; for apcupsd, the nominal power times the load
  percentage), added up over the host's UPSes. A host whose UPS reports no watts,
  or that has no UPS, uses the sum of its GPUs' power draw (NVIDIA and AMD). A host
  with neither shows no power draw. The fleet total is the sum of these figures.
- **The table** — one row per host with a UPS or a power reading: **Host**,
  **UPS status**, **Battery**, **Load**, **Runtime** (in minutes) and **Power**. A
  host with several UPSes shows the first one in the status, battery, load and
  runtime columns, while the power column adds up all of them. A power figure that
  comes from the GPUs is marked **(GPU)**. A battery below 50 percent is amber. The
  server lists hosts on battery first, then the largest draw. The page shows the
  first 200 rows and tells you how many more there are; sort a column to bring the
  one you need to the top.
- **Laptop battery** — for hosts with a battery the agent reports charge %,
  charging status and current-vs-design **health** (current full capacity against
  design capacity). The Linux agent reads the `BAT*` power supplies and also reports
  the cycle count. The macOS agent reads the Mac's smart battery (with the cycle
  count), and the Windows agent the first battery Windows reports (no cycle count).
  The reading shows as the Battery line in the host drawer's System info. Servers
  and VMs are unaffected. External UPSes remain the separate NUT/apcupsd channel
  above.
- **Energy cost** — set your electricity price per kWh on the page to convert
  the fleet total into an estimated cost per day and per month. The price is
  kept in your browser. The page's day figure is the current draw over 24 hours
  and its monthly figure is the day figure times 30.44, the month the cost allocation below uses.
- **Cost allocation (chargeback)** — the card below the table splits the
  monthly estimate by group and by tag: hosts, watts, kWh a month and cost a
  month. A host with no group counts as `ungrouped`, and a host with several tags
  counts under each (up to 20). Hosts you do not monitor are left out of the
  allocation, while the table above still lists them. The cost column is the kWh a
  month times your price, and a month here is 30.44 days, so the fleet total on this
  card is about 1.5 percent above the page's own monthly figure.

The page shows the latest readings. RemotePower keeps no history of power draw,
so [Trends](trends.md) has no power chart. A host's drawer lists its UPS and
GPUs under **Health & hardware**.

## UPS-critical auto-shutdown

Going on battery is one alert; a UPS approaching cutoff is another,
threshold-based one — **UPS Battery Critical**, raised once when the reporting
UPS is on battery and its battery percentage or estimated runtime drops at or
below the configured thresholds (**Settings → Alert parameters → Hardware &
power**: **UPS battery (%)**, default 20 (1 to 99), and **UPS runtime (s, 0=off)**,
default 180 (0 to 3,600)). It auto-resolves the same way `ups_on_battery` does, when
the UPS returns to line power.

Optionally, and **off by default**, crossing into critical can trigger a
graceful shutdown of *other* hosts that depend on that UPS — e.g. a NAS
and a hypervisor sharing one UPS, where the NAS agent is the one that can
actually read `upsc`. Two things must both be true for anything to happen:

1. **Auto-shutdown hosts dependent on a UPS that goes critical** is ticked under
   **Settings → Security → UPS auto-shutdown**, fleet-wide.
2. The dependent host has a **UPS dependency** set (host drawer → UPS
   dependency): under **Powered by**, pick the host that reports the UPS. The
   optional **UPS name** only labels the audit entry. The host depends on the
   reporting host, not on one of its UPSes, so a critical reading from any UPS of
   that host shuts down every host that points at it. Saving with **(none —
   disable)** clears the link. Only administrators can set it.

The shutdown is queued as the same command the manual **Shut down** button
uses, and bypasses change-approval (Settings → Security) — this
is an unattended safety response to a UPS that is about to lose power, not
an operator-initiated change, so parking it for a second admin to approve
would defeat the point. Quarantined and audit-mode hosts are still
skipped, same as every other command path. Nothing is queued while server
[maintenance mode](maintenance.md#maintenance-mode-is-something-else) is on, and
a host whose command queue is full is skipped. Each shutdown is written to the
audit log as `ups_auto_shutdown`, under the actor `ups_auto_shutdown(<UPS
name>)`.

## Laptop battery wear

A laptop battery whose health falls below the limit raises **Battery Health Low**
(**Settings → Alert parameters → Lifecycle → Battery health low (%, 0=off)**,
50 by default). Health is the current full capacity against the design capacity,
not the charge. With several batteries the worst one counts. The alert raises once
and clears with **Battery Health OK** when the battery is back at or above the
limit. A battery that reports no capacity figures has no health and never raises it.

## Power control through a smart plug

When a host hangs and its agent cannot answer, you can cut and restore its power
through a smart plug. In the host drawer, open **Power (PDU)** and fill in the plug:

- **Type**: Tasmota, Shelly (gen 1) or Shelly (gen 2+).
- **Host / IP**: the plug's address, up to 128 characters (letters, digits and `_ . : / -`).
  The RemotePower server has to reach it. A full `http://` or `https://` address works
  too; a bare address is called over `http://`.
- **Outlet** (optional): the relay number, for a plug with more than one (up to eight
  letters or digits). Leave it empty for a single relay, which the server then calls as
  relay 0 (Tasmota: the plain `Power` command).

**Save mapping** stores it (the platform operator only: on an install with tenants, a
tenant's administrator and a key or role limited to part of the fleet are refused,
because the address can be the plug of any host; choosing no type, or leaving the host
empty, removes it). **Power on**, **Power off** and **Power cycle** then send the request from
the server to the plug over HTTP, with an 8 second timeout for each step. A cycle
switches off, waits five seconds and switches on. Each action asks you to confirm first,
and off and cycle warn that they cut power at once. Addresses on your LAN work; loopback
and cloud-metadata addresses are refused. The request carries no password, so a plug
that asks for one cannot be used. The answer lists each step with its HTTP status or its
error, and the page shows an error as a failed toast.

Using it needs the `command` permission for the host, and every use is audited
(`device_power_control`; saving the mapping is `device_pdu_config`). The request goes
from the server to the plug, not through the agent. Quarantine, audit mode and server
maintenance mode do not apply to it: they stop commands to the agent, and cutting the
power is still how you stop a host you no longer trust. Change approval (**Settings →
Security**) does apply: with **Shutdown** among the actions that require approval,
**Power off** is parked for a second admin, and with **Reboot** gated so is **Power
cycle**. **Power on** is never held.

## API

- `GET /api/fleet/power` — the hosts with a UPS or a power reading, the fleet
  total in watts and how many are on battery. Hosts on battery come first. It
  lists the hosts you may see, and unmonitored hosts too.
- `GET /api/fleet/chargeback` — power and kWh a month per group and per tag (a
  month is 30.44 days). The price per kWh is applied in the browser.
- `GET` and `PATCH /api/devices/{id}/pdu` — read, save or clear a host's smart-plug
  mapping (`kind`: `tasmota`, `shelly1` or `shelly2`; `host`; `outlet`). Saving is
  the platform operator's (an administrator with no tenant and no scope).
- `POST /api/devices/{id}/power-control` — `{"action": "on" | "off" | "cycle"}`.
  A request that change approval parks answers 202 with `approval_required` and a
  `confirmation_id`.
- `GET` and `PATCH /api/devices/{id}/ups-dependency` — read, save or clear the UPS a
  host depends on (`source_device_id`, `ups_name`). Saving is admin-only.

## Related

- [GPUs](gpus.md) — GPU power draw counts toward the total when a host has no UPS reading.
- [Alert parameters](alert-parameters.md#hardware--power) — the UPS limits, and the battery wear limit under Lifecycle.
