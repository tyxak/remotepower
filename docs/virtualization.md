# Virtualization

RemotePower manages virtual machines across several hypervisors from one
**Virtualization** page. Proxmox VE connects through its own client. VMware
vCenter, VMware Cloud Director and OpenShift Virtualization connect as
integration instances and get the same list, power and snapshot controls.

**Where to find it:** the guests are under **Fleet → Virtualization**. The
connections are under **Settings → Virtualization**.

Supported platforms:

| Platform | How it connects | Lifecycle |
|---|---|---|
| **Proxmox VE** | Scoped API token (Settings → Virtualization) | List, start, shutdown, snapshots, create a VM. With **Allow VM/CT lifecycle actions** on: reboot, clone, migrate. LXC containers are on the Containers page, with create and delete |
| **VMware vCenter** | Username + password, vCenter 7 or later REST API | List, power (start / stop / shutdown / reboot / reset / suspend), snapshots |
| **VMware Cloud Director** | Username + password as `user@org`, Cloud Director API | List, power (the same six actions), snapshots |
| **OpenShift Virtualization (KubeVirt)** | ServiceAccount bearer token | List, start / stop / restart, snapshots |

The connector for VMware is labelled **VMware vSphere / ESXi / vCenter** in the
list. Point it at a vCenter: a standalone ESXi host exposes only SOAP, which
RemotePower does not call.

## Configuring a platform

Everything is configured under **Settings → Virtualization**:

- **Proxmox VE connection** — one node, through an API token. Set **Enabled** to
  On, then fill in **Host**, **Node name**, **Token ID** and **Token secret**,
  and press **Save Proxmox settings** and **Test connection**. Leave **Verify
  TLS** on unless the node has its own self-signed certificate. The token needs
  `VM.Audit` and `VM.PowerMgmt`. **Allow VM/CT lifecycle actions** is off by
  default because reboot, clone and migrate act directly on a guest. Turn it on
  only with a token that also holds `VM.Snapshot`, `VM.Clone` and `VM.Migrate`.
  With change approval on, each of those actions waits for a second admin. You can
  keep the token secret out of the settings by setting `RP_PROXMOX_TOKEN_SECRET`
  in the server's environment.
- **VMware / OpenShift / Cloud Director** — pick the platform under **Add
  platform**, press **Add**, fill in the URL, the login or token and **Verify
  TLS**, then press **Save integrations** and **Test**. These platforms are also
  health checks: they show up with the other connectors under **Settings →
  Integrations**, and an unhealthy platform raises an alert. See
  [integrations.md](integrations.md).

All outbound calls go through RemotePower's SSRF-guarded HTTP client: the target
IP is re-validated at connect time (anti-rebinding), redirects are refused, and
loopback / link-local / cloud-metadata addresses are blocked.

## Using the Virtualization page

When more than one platform is configured, a **platform picker** appears at the
top of the page. Pick a platform to list its guests. A Proxmox guest shows its id,
name, node, state, uptime and CPU and memory use. A guest on another platform shows
its name, state, vCPU and memory, and its host (or namespace, for OpenShift).

- **Power** — buttons are filtered to what the platform supports (for example
  OpenShift offers start / stop / restart) and to the guest's state: a stopped
  guest offers Start, a running one the rest. Every power action asks for
  confirmation, and the hard ones (Stop, Reset) are styled as destructive.
- **Snapshots** — open the snapshot dialog to create, revert (you type the guest's
  name to confirm, since revert is destructive) or delete snapshots.
  Platforms differ: on vCenter the dialog uses the REST snapshot endpoints, and a
  vCenter without them answers "snapshots require vCenter 8.x REST or SOAP". Cloud
  Director keeps one snapshot per VM, so Revert goes back to it and Delete removes
  it. On OpenShift the dialog creates and removes `VirtualMachineSnapshot` objects
  and reverts with a `VirtualMachineRestore`.
- **Search** — filter the guest list by name or id.
- **Create VM** — Proxmox only. The dialog asks for a name, VMID, boot ISO, disk
  storage and size, CPU cores, memory, bridge, and whether to start the VM after
  creation and on boot. Delete of a Proxmox LXC container is on the Containers page.
- **Refresh** reloads the list. **AI review** asks the AI assistant for a
  virtualization hygiene review (stale snapshots, orphaned guests) when an AI
  provider is set up.

## Security & permissions

- **Reads** (listing guests and snapshots) are available to any authenticated
  user.
- **Mutations** (power and snapshot actions, and every Proxmox action) require the
  **admin** role. Power and snapshot actions on VMware, Cloud Director and OpenShift
  are written to the audit log as `virt_power` and `virt_snapshot`. Proxmox guest
  actions are written as `proxmox_action`, and its snapshot actions as
  `proxmox_snapshot_create`, `proxmox_snapshot_rollback` and `proxmox_snapshot_delete`.
  The entry names the account, the guest and the action, and never the token.
- VM and snapshot identifiers supplied to the API are reduced to a single
  URL-quoted path segment (OpenShift `namespace/name` is validated as an
  RFC-1123 label pair), so a crafted id can never redirect an authenticated call
  to a different host or API path.

## REST API

| Method & path | Purpose |
|---|---|
| `GET /api/virt/platforms` | Lifecycle-capable platforms for the page picker (no secrets) |
| `GET /api/virt/{id}/vms` | List guests on platform `{id}` |
| `POST /api/virt/{id}/power` | `{vm_id, action}` — power action (admin) |
| `GET /api/virt/{id}/snapshots?vm=<id>` | List snapshots for one guest |
| `POST /api/virt/{id}/snapshot` | `{vm_id, action, name, desc}` — create / revert / delete (admin) |

`{id}` is the integration instance id from `GET /api/virt/platforms`. Proxmox
keeps its own `/api/proxmox/*` endpoints.

## With multi-tenancy

The hypervisor platforms are the operator's own integrations. With tenant isolation on, only users of the default tenant can list them or their machines, and only the platform operator can power a machine on or off or take a snapshot.
