# Tags and groups

**Where to find it:** **Fleet → Tags & Groups**. You set a host's group and tags on the
host itself (its drawer on **Hosts**), and the page lists every tag and group that is in
use, with the number of hosts that carry it.

Tags and groups are how you aim an action at part of the fleet. A **group** is one name
per host, such as `prod` or `staging`. A **tag** is a label, and a host can carry up to
ten of them, such as `web`, `db` or `canary`. Both are used as scopes by:

- [custom roles](users-and-roles.md) and API keys that may only reach some hosts;
- [maintenance windows](maintenance.md), [auto-patch](auto-patch.md) policies and the
  rings of a [rollout](rollouts.md);
- alert routing, smart groups and report scopes.

A **site** is a third label with its own page (**Fleet → Sites**, see
[sites.md](sites.md)). It is not on this page.

## The page

The page shows two tables, **Tags** and **Groups**. Each lists the name and the number of
hosts, with a filter box and sortable columns. A line above them counts the hosts, the
groups and the tags, and how many hosts have no group or no tag. The numbers come from the
hosts you can see, so a tag used only on hosts outside your role or tenant does not show.

A row has these buttons:

- **Show hosts** (the eye) opens **Hosts** filtered to that tag or group.
- **Rename** changes the name on every host that carries it.
- **Merge** moves every host onto another tag or group, and the old name disappears.
- **Delete** (the bin) takes the tag or group off every host. The hosts stay.

Rename, merge and delete are for administrators. Other roles see the tables and the eye.

A name is letters, digits, `_`, `-` and `/`. Anything else is removed. A tag has up to 32
characters and a host keeps up to 10 tags. A group name has up to 64 characters. A name that is
too long is refused in the dialog, with the limit, and not cut. If you rename onto a name that
already exists, the dialog says so and the rename becomes a merge. `GET /api/taxonomy` carries
the limits as `limits`.

## Groups are one atomic change

A group operation is sent to the server as one request. Every host moves together, or none
does, so a group can never end up split between two names. The server reads and changes
only the hosts that you can see: a tenant administrator who renames `prod` renames their
own tenant's `prod` and nothing else.

Roles, alert routing, auto-patch targets, rollout rings, smart groups and saved views name
a group by its text. A rename does not rewrite them. When something still names the old
group, the toast that confirms the change says where, for example *Still referenced in
autopatch_policies (2)*, and you point those at the new name. It checks the roles, the
auto-patch policies, the rollouts, the smart groups and the settings. A tenant administrator
is told about the policies and the rollouts of their own tenant only. Delete a tag and anything scoped to
it stops matching the hosts in the same way.

## Set tags and groups on hosts

- Open a host on **Hosts** and set its **group** and **tags** in the drawer.
- Tick several hosts and use the bulk bar to add or remove tags or set the group for all of
  them (see [bulk-operations.md](bulk-operations.md)).
- **Auto-placement rules** under **Fleet → Sites** place a new host in a group, a site and
  tags when it enrols (see [fleet-management.md](fleet-management.md)). A token can carry a
  default group and tags too.

## API

- `GET /api/taxonomy` returns the tags, groups and sites with their host counts, and the
  number of ungrouped and untagged hosts.
- `POST /api/taxonomy/groups/rename` with `from` and `to`, `POST
  /api/taxonomy/groups/merge` with a list in `from` (up to 50 groups) and `to`, and `POST
  /api/taxonomy/groups/delete` with `group`. Each answers the number of hosts it changed and
  the stores that still name the old group. An unknown group answers `404`.
- `POST /api/devices/bulk-tags` with `device_ids`, `add` and `remove` changes the tags of
  many hosts. Tag operations on this page use it.

Each change is audit-logged as `taxonomy_group_rename`, `taxonomy_group_merge`,
`taxonomy_group_delete` or `devices_bulk_tags`.

---

[← Back to docs index](README.md)
