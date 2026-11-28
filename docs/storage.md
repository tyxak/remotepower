# Storage & hardware

RemotePower surfaces the physical health of your fleet (disks, arrays, GPUs,
temperatures and power) across a set of focused pages, and alerts before things
fail. All of it comes from the agent's hardware inventory. Unmonitored hosts still
appear, so nothing hides, but they raise no alert.

## Storage health (ZFS / mdadm / btrfs)

**Hardware → Storage** lists every pool or array with its Host, Pool, Type, State,
Capacity, Last scrub and Last snapshot, with **degraded or faulted pools first**. The line above
the table counts pools and degraded ones. The table shows the first 200 rows and says how many more
there are. If it is empty, no agent has reported a ZFS, mdadm or btrfs pool yet. Only the Linux
agent reads pools. A pool counts as bad
when its state holds degraded, faulted, offline, unavail, removed, suspended, error or fail.

**Last snapshot** is the time of the newest snapshot on a ZFS pool or a btrfs file system. It reads
*never* for a pool that has none, and a dash for an mdadm array, which has no snapshots.

- `storage_degraded` fires when a pool goes bad, and `storage_recovered` when it
  heals. A pool that is already bad when its host first reports raises nothing: the first report
  only sets the baseline.
- `scrub_overdue` fires when a ZFS scrub is older than the limit (35 days by
  default). Change it under **Settings → Alert parameters → Storage & backup →
  Scrub overdue (days)**. It needs a scrub date that the server can read from the agent's status text.
- `snapshot_stale` fires when the newest snapshot of a pool is older than **Snapshot stale (days,
  0=off)**, in the same section. It is **off by default**. A pool that has never had a snapshot does
  not raise it, only one that had snapshots and went stale. `snapshot_ok` clears it.
- Per physical disk, the agent also runs `smartctl` (SMART health, temperature, key
  attributes). A disk counts as failing when SMART reports anything but passed, when it has
  reallocated, pending or offline-uncorrectable sectors, when an NVMe drive has used up its
  spare reserve, or when its last self-test failed. A health of unknown (a USB bridge, a virtual
  disk) does not count. A disk that newly fails raises `smart_failure`, and `smart_recovered`
  clears it once no disk fails.

### ZFS cache and datasets

A host that has ZFS also reports what its memory cache (the ARC) is doing and which datasets hold the most space. The
Storage page lists both for the whole fleet, under the pools:

- **ZFS cache (ARC)**: the cache's size against its upper limit, how full it is, and its hit ratio. The hit ratio counts
  since the host booted, so a low figure on a host that has just started says little. A cache that sits at its limit while
  the ratio stays low means the data you read does not fit in memory. A second-level cache (L2ARC) is shown when the host has one.
- **ZFS datasets**: the eight datasets that hold the most space on each host, with what is used and available, the share of
  the quota that is used (when the dataset has one), the space its snapshots hold and its compression ratio. Each
  list shows its first 200 rows.

The host drawer shows the cache and up to 30 datasets for that host under **System info**, with a note when the host has more.
Nothing here raises an alert. A dataset that has reached its
quota already shows as full in the host's disk usage, because ZFS reports the quota as the size.

Only the Linux agent reads this. A host without ZFS reports neither, and the tables are not shown when no host has them.

### Maintain a pool

A ZFS pool, or a btrfs file system that is mounted, has a **Maintain…** button. The dialog
queues a fixed command on the host through the audited command queue. mdadm arrays
have no actions. A pool on a host that is offline can still be queued: the command waits
until the host reconnects.

| Type | Actions |
| --- | --- |
| **ZFS** | Scrub, Trim SSDs, Clear errors, Status, List snapshots, and delete a snapshot by name |
| **btrfs** | Scrub, Balance (50%), Usage, **Host stats** (it runs `btrfs device stats`, the error counters of each disk of the file system), List snapshots, and delete a snapshot by name |

Actions that change something (scrub, trim, clear, balance, snapshot delete) ask for
confirmation first. The read-only ones show their output in the dialog, usually
within the host's next check-in (up to about 90 seconds). **List snapshots** turns the
output into a list with a delete button per snapshot. Scrubs and balances run in
the background. The host needs the `zpool`, `zfs` or `btrfs` tools installed.

Every maintenance action, read-only ones included, needs the `command` permission
for the host and is written to the audit log. When **change approval** is on
(Settings → Security), each one waits for a second admin to approve it. A quarantined
host, an agent in audit mode and server maintenance mode refuse the command, as for any other queued command.

(`POST /api/devices/{id}/storage-action` with `{kind, action, target}`, and
`snapshot` for a delete.)

## Guided provisioning: creating storage

The maintenance actions only work on pools and volumes that already exist. **Provision
storage…** on the same page is the counterpart: pick a host, pick a recipe, fill in a
few fields and build the array. The five recipes are **Create RAID array (mdadm)**
(levels 0, 1, 5, 6 and 10, built as `/dev/mdN`: RAID 0 and 1 need two members, RAID 5
three and RAID 6 and 10 four), **LVM: create physical volumes**, **LVM: create volume
group**, **LVM: create logical volume** (a size such as `500G`, `10T` or `100M`, or blank
for all the free space) and **Create filesystem (mkfs)** (ext4, xfs or btrfs; it overwrites
what is on the disk).

It is narrower than a general partition editor, and the limits are the point:

- **Whole-disk devices only**: `/dev/sdX`, `/dev/vdX` and `/dev/nvmeXnY`. No partitions,
  no arbitrary paths, at most 24 members per request, and a longer list is refused rather
  than cut. Partition-level work belongs in the ordinary command channel.
- **Preview first.** **Preview command** returns the exact command with no side
  effects: nothing is queued and nothing is audited. You always see what would run.
- **Type the target to confirm.** After the preview you type the exact identifier of
  the thing being created or overwritten (the `/dev/mdN` array, the volume group or logical
  volume name, the disk for mkfs, the disks of a physical-volume request, one space
  apart), and the server checks it itself. An API caller cannot skip it.
- **Approval is forced.** Every recipe goes through the audited command queue with
  approval required, so it is subject to four-eyes whenever change approval is
  enabled at all.

It needs the `command` permission for the host. (`POST
/api/devices/{id}/storage-provision` with `{recipe, params, confirm, dry_run?}`.)

## Related hardware pages

The rest of the physical-health surface has its own page and guide. Each one draws on
the same agent inventory:

| Page | What it covers | Guide |
| --- | --- | --- |
| **Predictive Health** | Trends SMART wear and sector data into a per-disk failure ETA and reliability score (`disk_predict_fail`). | [disk-health.md](disk-health.md) |
| **GPUs** | Every NVIDIA and AMD GPU: utilisation, memory, temperature, power, fan, trends. | [gpus.md](gpus.md) |
| **Thermal** | CPU, chipset, disk and GPU temperatures in one hottest-first view (`temp_high`). | [thermal.md](thermal.md) |
| **Power** | UPS status, power draw and a per-group energy cost split. A host's smart plug (on, off, cycle) is controlled from its drawer. | [power.md](power.md) |

## Permissions

- Viewing any of these pages needs only a signed-in account, and you see the hosts your
  role and tenant allow. Unmonitored hosts are shown in the inventory views (the thermal
  and GPU pages flag them).
- Storage maintenance and provisioning need the `command` permission for the target
  host and are audit-logged. A viewer can look but not act.

See also: [disk-health.md](disk-health.md), [alert-parameters.md](alert-parameters.md),
[provisioning.md](provisioning.md) for server and cloud provisioning, which is a
different feature.
