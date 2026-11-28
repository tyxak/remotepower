# Sites & teams

**Fleet → Sites** groups the fleet one level above host groups: by location,
team or customer. A host belongs to at most one site. Sites then scope reports
and roll-ups across the app (network metrics, billing per customer, the status
board, the customer portal, custom roles and scheduled reports).

The page has three tabs. **Site map** and the sites table are the core. **Groups**
holds the tools that place and configure hosts. **Racks** is for physical layout
and IP planning, see [ipam.md](ipam.md).

## Creating and assigning sites

- **New site** (admin only) takes a name and an optional latitude (-90 to 90) and
  longitude (-180 to 180). Names are unique (not case-sensitive) and up to 64
  characters, and you can keep up to 500 sites. The dialog also has a note box,
  but the server keeps a note only when you save it with **Rename**. The table
  shows each site's name, a slug, its host count and when it was created.
  **Rename** edits the name, note and coordinates. Give both coordinates or none:
  saving with one of them empty removes both and takes the site off the map.
  **Delete** removes the site and leaves its hosts unassigned.
- **Assign a host** with **Assign site** in the host drawer, where you pick the site by name, or in bulk with the **Site** box of the bulk
  **Edit attributes** dialog on the Hosts page, where you type the site's name or its id (see [Typing a site](#typing-a-site)). A site that
  does not exist is refused with `unknown site`, so create the site first. Only admins can assign. Auto-placement rules (below) assign new hosts
  when they enrol.
- **Site report.** The **Report (CSV)**, **Report (Excel)**, **Report (PDF)** and **JSON** buttons on a site's row
  download a posture report for that site alone: hosts, patches, SLA, CVEs and
  health. It is also available as `GET /api/report/site/{id}?format=json|csv|xlsx|pdf`, and
  you can send one to a customer on a schedule by choosing the site in a
  report definition on the Reports page. A role limited to some hosts, groups or
  tags cannot pull a whole-site report. Only a role that covers the site can.

## Typing a site

Where a box asks for a site, type the site's **name**. Its slug works too, and so does its id. Capital letters and spaces around the name do not matter. The box saves the
id of the site, so renaming the site later does not break it. A value that names no site is refused, and nothing is saved.

These are the places that take a typed site:

- the site field of the bulk attributes dialog and the site of an auto-placement rule;
- **Only these sites** in a custom role, and the scope of an API key;
- the site of a maintenance window, of an auto-patch policy and of a ring in a staged rollout (the auto-patch policy's own rings too);
- the scope of a notification destination, of an e-mail route and of your own notification subscription;
- the reach of a VPN tunnel and of the default tunnel template;
- the scope of a scoped credential, and the site rule of a smart group (through the API).

A value that an older version saved as a name still matches no host. Open the box and save it again, and it is stored as the id. If two sites have the same slug, type the name.

## Site map

Sites with coordinates are plotted on a world map. A dot is **green** when every
host at the site is online (a site with no hosts is green too), **amber** when
some are offline, and **red** when all are. Click a dot to filter the table.
Sites without coordinates are listed in the table but not on the map. The
[Status board](status-board.md) draws no map, but it can roll its tiles up by site.

## Where a site is used

- **Network metrics** can roll up by site, so a site that stands for a customer
  doubles as a per-customer throughput view ([network-metrics.md](network-metrics.md)).
- **Billing.** Invoices are raised per site, and each site carries its own rate
  card and fees on the [Billing](time-billing.md) page.
- **Customer portal.** A contact with a site and portal access sees only that
  site's tickets ([customer-portal.md](customer-portal.md)).
- **Custom roles** can be limited to chosen sites. Operators then see and act on
  only those hosts. See [Users & roles](users-and-roles.md).
- **Targeting.** A site can be the target of an auto-patch policy, a ring in a
  staged rollout, a maintenance window, an Ansible run, the scope of a service
  baseline, the scope of a notification destination and the scope of a scheduled
  report.

### Typing a site

A host stores its site as the site's id, a short random string such as
`gN5Wf2-so1M`. A form that gives you a list lets you pick the site by name. A form
that gives you a text box compares what you type with the id, so a name matches no
host. The text boxes are the **Site** box of the bulk **Edit attributes** dialog,
the site of an auto-placement rule, and the site value of a custom role's scope, a
notification scope, a VPN tunnel's reach, a maintenance window, an auto-patch
policy, a rollout ring and an Ansible run. No page shows the id: `GET /api/sites`
returns it as `id`. The bulk dialog refuses a name with `unknown site` and an
Ansible run finds no host. Everything else saves a name without a complaint and
covers no host.

## The Groups tab

**Auto-placement rules.** When a new host enrols, the first matching rule sets its
group, site and tags. A rule matches a hostname (regular expression, up to 200
characters) or an address (CIDR). The address is the one the host reports about
itself when it enrols: the address of the interface it uses to reach the internet,
not the address the server sees the request come from. You can keep up to 100
rules, and a rule can add up to 20 tags. A group from the enrolment token wins
over the rule's group, the rule's tags are added to the token's tags, and the
site comes from the rule alone (type its id, see [Typing a site](#typing-a-site)).
Rules never touch hosts that are already enrolled. See
[fleet-management.md](fleet-management.md).

**Host profiles.** A named bundle of per-host settings: poll interval, watched
units, log watches, drift-watched files and metric thresholds (disk, memory, swap,
CPU load, temperature, SNMP CPU, how busy a disk may be, I/O wait and steal, the
mail queue, drive temperatures and the network error and drop floors). A warning
line has to be below its critical line, or the profile is refused. **Apply…**
copies the fields a profile defines onto the hosts you pick (up to 500 at a time).
It is a one-shot copy, so each host stays editable afterwards. A field the profile
defines replaces the host's own value, except thresholds: they are merged with the
host's own, so per-mount disk overrides survive. You can keep up to 100 profiles.
Only admins manage them.

**Smart groups.** A saved query whose members are re-evaluated about once a
minute. All rules must match (AND). The form offers: group equals, has tag, OS
contains, memory, disk or CPU percent above a value, has configuration drift, and
reboot required. The API also accepts a site (its id), swap percent above a value,
several groups or tags, the agent version, monitored and agentless. A smart group
does not change a host's real group. Use it as a targeting scope: type
`smart:NAME` where a group name is accepted (a custom role's group list, a service
baseline), or pick **smart group** as a ring type in a staged rollout. Names use
lowercase letters, digits, `-` and `_`, up to 48 characters. You can keep up to
100, and only admins manage them. An API key whose host scope names a smart group
(`smart:NAME`) cannot make, change or delete that group, because its scope would
widen when the group's rules do. The key can manage any other smart group, list the
groups, read the members it can see and preview a set of rules.

To see what a rule matches before you save it, press **Preview members** in the
editor. It shows how many hosts match and the first 50 of them, for the rules as
they stand in the form. The count comes from the same check the saved group uses,
over the same hosts: with tenant isolation on, you see only your own tenant's
hosts, and an API key that has a host scope sees only the hosts of that scope, in
the preview, in the list of groups (their member counts and, with `?members=1`,
their ids) and in a group's member list. A preview saves nothing and writes
nothing to the audit log. Change a rule and the answer is cleared, so it never
describes rules it was not made for.

## Role scoping

Custom roles can be restricted to specific sites. In the role editor you type the
sites' ids, see [Typing a site](#typing-a-site). Super-admins always see every
site. The site list itself is shared, but counts only include hosts the viewer is
allowed to see.

## API

| Method | Path | Notes |
|---|---|---|
| GET | `/api/sites` | Sites with their `id` and host counts. Any signed-in user of the default tenant. |
| POST | `/api/sites` | `{name, lat?, lng?}`. Admin. A `note` in the body is ignored. |
| PUT | `/api/sites/{id}` | `{name, note?, lat?, lng?}`: rename or edit the note and coordinates. Admin. |
| DELETE | `/api/sites/{id}` | Admin. Unassigns the site's hosts. |
| GET | `/api/sites/map` | Sites with coordinates and rolled-up health. |
| PATCH | `/api/devices/{id}/site` | `{site}` (the site's id). Assign a host, or `""` to unassign. Admin. |
| GET | `/api/report/site/{id}` | Per-site posture report (`?format=json\|csv\|xlsx\|pdf`). Needs a role that is not limited, or one limited to sites that include this one. |
| GET, POST | `/api/device-profiles`, `/api/smart-groups` | Host profiles and smart groups. Admin. |
| PATCH, DELETE | `/api/device-profiles/{id}`, `/api/smart-groups/{name}` | Change or delete one. Admin. |
| POST | `/api/device-profiles/{id}/apply` | `{device_ids}`, up to 500. Copies the profile onto those hosts. Admin. |
| GET | `/api/smart-groups/{name}/members` | The members of one smart group that you can see. Admin. |
| POST | `/api/smart-groups/preview` | `{rules}`, the shape a smart group is created with. Counts the hosts the rules match and names the first 50: `{count, limit, hosts: [{id, name}]}`. Changes nothing. Admin. |

## With multi-tenancy

The sites belong to the organisation that runs the installation. With tenant isolation on, only users of the default tenant can open or change them, and that covers the site map, the site reports and the report definitions that name a site. Users of every other tenant are refused. Host profiles and smart groups belong to the tenant of the administrator who made them, and a tenant's administrator sees only their own.

See also: [fleet-management.md](fleet-management.md), [ipam.md](ipam.md),
[time-billing.md](time-billing.md), [status-board.md](status-board.md).
