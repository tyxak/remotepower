# App Catalog

**Automation → App Catalog** is one-click deployment of curated,
self-contained applications to a host via **Docker Compose**.

## How it works

- The catalog ships with five apps: Uptime Kuma, IT-Tools, Dozzle, Linkding and
  whoami. A table lists each app with its category, description and port. The box
  above it filters by name, category and description, and the headers sort.
- Pick a target host in the search box (it matches name, address, group and tag,
  and shows 25 hosts at most), then press **Deploy** on an app and confirm.
  RemotePower renders its compose stack and deploys it over the host's existing
  compose path. The last three hosts you used are offered as buttons under the
  search box. Until you pick a host the button reads **Pick a host**.
- The deploy creates a stack named after the app on that host, so it shows under
  **Containers → Compose stacks** (see [containers.md](containers.md)). Deploying
  the same app to the same host again redeploys that stack with the catalog's
  current file.
- The target host must have **compose deploys enabled**, a per-host opt-in that
  is off by default. A deploy to a host without it is refused with "compose
  deploys are disabled on this host". An administrator switches it on with
  **Enable** on that host's row under **Containers → Compose stacks** (add a stack
  for the host first) or with `PATCH /api/devices/{id}/compose_enabled`.
- An admin can add **custom apps** to the shared catalog (**Add app**): a name (up
  to 64 characters), a compose YAML that holds a `services:` block (at most
  128 KB), and optionally a category (up to 32 characters, **Custom** if left
  blank), a description (up to 240) and a port (1 to 65535). Adding one only
  stores a template. Adding a name that is already in the catalog replaces that
  entry, and a name that matches a built-in app gets the id `custom-<name>`.
  Built-in apps cannot be removed. Deploying a custom app still goes through the
  same permission-gated, audited path.
- Each app is **self-contained** (its own compose file and defaults), so a
  deploy is reproducible and easy to remove.

## Safety

- Deploys are **gated on the `containers` permission** and fully **audited**.
- The deploy rides the same audited command pipeline as any other container
  action. A quarantined host, an agent in audit mode and a server in maintenance
  mode refuse it, and the stack goes back to how it was. With change approval on
  and **Compose** among the gated actions, the deploy waits for a second
  administrator.

## Related

- Manage running containers (start / stop / logs, compose stacks) on the
  [Containers](containers.md) page.
- For your *own* infrastructure templates (Terraform / cloud-init / Ansible),
  see [Provisioning](provisioning.md).

## Permissions

Any signed-in user can browse the catalog. Deploying from it requires the
**containers** action permission (or admin), and the target host must have
compose deploys enabled. Adding or deleting a custom app is admin-only. Every
deploy is audit-logged.
