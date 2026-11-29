# Container awareness

Every enrolled Linux agent detects Docker, Podman and Kubernetes pods on its host,
normalises the output across runtimes and posts the list back to the server.
RemotePower's main job here is visibility: what is running and whether it is
healthy. It can also start, stop, restart, pause and update a container, fetch a
log snapshot, clean up Docker disk space and deploy compose stacks (see
[Container actions](#container-actions) and
[Viewing container logs](#viewing-container-logs)). An interactive shell and a live
log follow are not part of it. That is Portainer, k9s and kubectl, and they do it well.

**Where to find it:** **Fleet → Containers**. The page has four tabs.

| Tab | What it holds |
|---|---|
| **Containers** | One row per host with its counts, Docker disk use and last report. **View** opens the host's containers. When a Proxmox node is connected, its LXC containers are listed under the table. |
| **Hardening audit** | How each container was started and what that allows. See [Hardening audit](#hardening-audit). |
| **Image updates** | The images whose registry digest has moved, and the **Automatic updates** card. See [Image updates](#image-updates) and [Automatic image updates](#automatic-image-updates). |
| **Compose stacks** | Compose files you upload and deploy to a host. See [Compose stacks](#compose-stacks). |

The settings that decide when a container alerts are on **Monitoring → Tuning →
Containers** (exclude list, log lines in an alert, CPU and memory lines) and on
**Settings → Alert parameters** (the stale limit and the two restart numbers, see
[Alert parameters](alert-parameters.md#containers--snmp)).

---

## What you'll see

The **Containers** tab lists every host that has reported containers:

- **Host** and **OS**.
- **Total**: every container the agent could see. A note under the number, `N muted`,
  says how many of them have a [mute](#muting-one-container).
- **Running**: a status that contains "running", "Up" or "Ready".
- **Stopped**: exited, stopped, dead or terminated.
- **Restarting (≥5)**: containers whose restart count has reached the **Restart count
  ≥ (restarting)** value on **Settings → Alert parameters** (5 by default), shown in red.
- **Disk**: what `docker system df` reports for images, volumes and build cache, and the
  space the images could give back. See [Docker disk use and clean-up](#docker-disk-use-and-clean-up).
- **Runtimes**: which runtimes contributed to the count.
- **Reported**: when the agent last sent its list. A row whose report is older than the
  [stale limit](#tuning-the-stale-ttl) carries an amber **STALE** tag.

The filter box matches host names and operating systems. Click a column heading to sort.

**View** opens the host's containers in a window. Each entry shows the image and tag
(for example `nginx:1.25-alpine`), the status, the runtime, the published ports and,
for Docker and Podman, CPU and memory with the container's limits (`unlimited` when it
has none). A container that has restarted shows an amber `restart×N` badge, which turns
red at five restarts. A container with a health check shows `healthy`, `starting` or
`unhealthy`. A stale host gets an amber banner at the top that says what stale means and
where to look. The window also holds the Docker disk panel and the **Clear data** button.

The **×** at the end of a row hides the host from the **Containers** and **Hardening
audit** tabs and from the container items of **Needs attention**, after you confirm. Restore
it under **Settings → Ignored items** (**Hosts**).

The host's own drawer (**Hosts**, then the host) has a **Containers** section too. It is a
read-only table with the status, the restarts, the image (with an `update` tag when the
registry has a newer one), CPU and memory with a small trend, the ports and the age.
Buttons on a row fetch the container's logs, or ask the AI to diagnose a container that is
down or unhealthy. Administrators and roles that hold an action permission also see
[Lines for this host](#cpu-and-memory-lines) there.

When a Proxmox node is connected (**Settings → Virtualization**), the **Containers** tab
also lists the node's LXC containers under the table, with **Create container** and a row
of buttons per container. Those actions go to the Proxmox API, not to an agent. See
[virtualization.md](virtualization.md).

---

## How detection works

The Linux agent probes three runtimes independently, each only when its command is on
the host's PATH (`docker`, `podman` or `kubectl`). A host with none of them sends nothing
and has no row.

1. **Docker**: `docker ps --no-trunc --format '{{json .}}'`
2. **Podman**: the same command with `podman`.
3. **Kubernetes**: `kubectl get pods --all-namespaces -o json`. A pod is one row: the
   image is the first container's, and the restart count adds up all its containers.

For Docker and Podman the agent also asks, once for the whole list: `stats` for CPU and
memory, the image digests, and one batched `inspect` for the restart count, the start
time and the limits. How a container was started is read once, when the container first
shows up (see [Hardening audit](#hardening-audit)).

Each probe is wrapped in try/except with a five-second timeout. A stuck or absent runtime
never breaks the heartbeat; it just contributes no entries. If Docker is installed and
Podman is not, you get Docker entries. If both are installed you get both, and each
container is tagged with the runtime that listed it.

For Kubernetes, the agent checks `$KUBECONFIG` first, then falls back to a few common
locations: `/etc/rancher/k3s/k3s.yaml`, `/var/lib/k0s/pki/admin.conf`, `~/.kube/config`.
If none of those work or the agent can't read them, the kubectl listing is silently
skipped. The agent runs as root by default, so the standard single-node k3s setup works
out of the box.

---

## Cadence

The agent reports containers every five polls (`CONTAINER_CHECK_EVERY` in the agent),
which is five minutes at the default 60-second poll interval. The first report comes on
the fifth poll, so a host shows its containers about four minutes after the agent starts.
A host with a longer poll interval reports less often, so keep the stale limit above five
times its interval.

When a runtime is detected on the host, the agent always sends the `containers` field,
even when the list is empty. A host whose last container stopped then shows no containers
instead of a stuck list.

The interval is not a dashboard setting. It is a constant in the agent, and an agent file
you edit by hand is replaced the next time the agent updates itself.

---

## Caps

- 100 entries per host in all. The agent stops at 100 across runtimes, and the server
  cuts the list at 100 again.
- 256 characters per container name, 512 per image, 128 per tag, 20 ports per container.
- 50 compose projects per host (see [compose.md](compose.md)).

---

## Alerts

These events fire on container-state changes. Each respects its toggle under **Settings →
Notifications → Per-event toggles**, defaults to on and goes through the same pipeline as
every other event. **Settings → Alerting → Channel routing** sets which destinations get
them, per kind: **Container alerts** and **Container image updates**. Every one of them
also shows in the activity feed on Home.

| Event | Alert title | Severity | Fires when | Closed by |
|---|---|---|---|---|
| `container_stopped` | Container Stopped | high | a running container disappears or stops | `container_recovered` |
| `container_restarting` | Container Restarting | medium | the restart count climbs | `container_restarting_cleared` |
| `container_unhealthy` | Container Unhealthy | high | the container's own health check keeps failing | `container_healthy` |
| `container_resource_high` | Container Resource High | medium | CPU or memory stays over a line you set | `container_resource_ok` |
| `containers_stale` | Container Data Stale | medium | a host has not reported containers within the stale limit | `containers_current` |
| `image_update_available` | Container Image Update Available | low | an image has a newer digest in its registry | `image_updated` |
| `image_autoupdate_failed` | Automatic Image Update Failed | high | an [automatic update](#automatic-image-updates) did not work | nothing: it records what happened |

### `container_stopped`

Fired when a container that was running on the previous heartbeat is now either gone
entirely or has a non-running status (Exited, Dead, Terminated, etc.). It is detected by
diffing the new heartbeat's container list against the previous one, keyed on
`(runtime, namespace, name)`. Two containers named `nginx` in different Kubernetes
namespaces are tracked separately, and a Docker container and a pod with the same name
don't collide.

Already-stopped containers don't generate noise: if the previous report already had it as
Exited, the next report's continued absence isn't a transition.

Webhook payload:

```json
{
  "device_id": "dev-abc123",
  "name": "web-1",
  "group": "prod",
  "container": "nginx-proxy",
  "runtime": "docker",
  "namespace": "",
  "image": "nginx",
  "previous_status": "Up 2 hours",
  "status": "gone"
}
```

**It closes when the container runs again.** The agent lists the containers that are
running, so a container you stop leaves the list and the alert gives its status as `gone`.
When a container with the same name is running again, the alert closes on that report and
a `container_recovered` event goes out. That holds when the container was removed and
created again under the same name, and when every container on the host was stopped at
once, as a nightly backup often does.

A container that comes back under a different name is a different container, so its old
alert stays open until you resolve it. Mute or exclude the container if it should not
alert at all.

A [maintenance window](maintenance.md) holds this alert and its recovery notice. In the
default mode the alert is still recorded, and it still closes. With **Raise no alerts at
all** it is not recorded.

### `container_restarting`

Fired when a container's `restart_count` has climbed by at least the **Restart delta ≥
(alert)** value since the last report (1 by default; **Settings → Alert parameters →
Containers & SNMP**). `docker ps` doesn't show the restart count, so the agent reads
`RestartCount` and `State.StartedAt` for the whole list with a single batched
`docker inspect` per report, not one command per container.

Webhook payload:

```json
{
  "device_id": "dev-abc123",
  "name": "web-1",
  "group": "prod",
  "container": "api-deployment-7d5f4-xyz",
  "runtime": "kubernetes",
  "namespace": "default",
  "image": "company/api",
  "restart_count": 5,
  "delta": 2
}
```

When a container that raised this alert is still listed and its restart count did not
climb on the next report, `container_restarting_cleared` closes the alert.

### `container_unhealthy` and `container_healthy`

A container can have a health check of its own (`HEALTHCHECK` in the image, or
`healthcheck:` in the compose file). Docker marks the container `unhealthy` once the check
has failed the number of times in a row you configured there. The container is still
running, so it never raised **Container stopped** or **Container restarting**, and the
only sign was the red badge in the list.

**Container unhealthy** fires once for each container that reports `unhealthy`. The alert
says what the failing check printed, so you do not have to open a shell to find out, and
how many checks in a row have failed:

```text
serverbox: container "web" (docker) is unhealthy (3 failed checks in a row)
→ curl: (7) Failed to connect to localhost port 8080
```

**Container healthy** closes it. That happens when a check passes, when the container
stops (where **Container stopped** takes over), when it leaves the list, or when you add
it to the exclude list. A container that is `starting` after a restart keeps its alert
open, because docker resets the health to `starting` on every restart and the container
has not passed a check yet.

- The agent asks `docker inspect` for the output of an unhealthy container only, for
  eight containers per report at most. A host whose containers are healthy runs no extra
  command. Podman works the same way.
- The output text is one line of at most 240 characters. It comes from the container, so
  keep secrets out of what a health check prints.
- The exclude list, a per-container mute and maintenance windows apply as they do to the
  other container alerts, and the host's row on **Needs attention** says how many
  containers are unhealthy.
- An older agent that does not send the output still raises the alert, without the text.
- The **unhealthy** badge on a container in the **View** window carries the same text as a
  tooltip, with the number of failed checks in a row.

**Log lines in the alert** *(8.0.0)* are off by default. The failing check says why the
check failed; the container's own log often says why the program did. Under **Monitoring →
Tuning → Containers → Log lines in an unhealthy container's alert** (or the config key
`container_alert_log_lines`, a whole number from 0 to 10) you choose how many of the
container's last log lines ride with the alert:

```text
serverbox: container "web" (docker) is unhealthy (3 failed checks in a row)
→ curl: (7) Failed to connect to localhost port 8080
Last 3 log lines:
2026-11-07T10:01:02Z error: upstream connect refused 192.0.2.5:5432
2026-11-07T10:01:07Z error: upstream connect refused 192.0.2.5:5432
2026-11-07T10:01:12Z warn: giving up after 3 retries
```

- With 0 the agent runs no `docker logs` and nothing is sent. With a number, the agent
  reads the lines of an unhealthy container only, for eight containers per report at most,
  with `docker logs --tail`. Podman works the same way.
- Lines of 200 characters at most, 1,500 characters in all. Obvious passwords and tokens
  (`password=…`, `Authorization: Bearer …`, the password in a URL) are masked on the
  server. That is a help, not a guarantee: a log can hold other private text, and the lines
  go wherever the notification goes (the chat message, the e-mail, the webhook body, push),
  so look at what your containers log before you turn this on. They are not kept in the
  Alerts list or the activity feed.
- The number comes from the server's setting, not from what an agent sends. An agent that
  sends lines while the setting is 0 has them dropped. Only a Linux agent reads the
  setting; the key is `container_log_lines` in the heartbeat answer.
- The webhook payload of `container_unhealthy` gains `log`, a list of the lines, when the
  setting is above 0. The alert row in the Alerts list keeps `output` and the rest as
  before, and no `log`.

Webhook payload of `container_unhealthy` (`container_healthy` carries the same keys without
`output` and `health_streak`, and adds `reason`: `healthy`, `gone`, `excluded` or
`unchecked`):

```json
{
  "device_id": "dev-abc123",
  "name": "web-1",
  "group": "prod",
  "container": "web",
  "runtime": "docker",
  "namespace": "",
  "image": "acme/web",
  "output": "curl: (7) Failed to connect to localhost port 8080",
  "health_streak": 3
}
```

### `container_resource_high` and `container_resource_ok`

A container that stays over a CPU or memory line you set raises **Container resource
high**, once, and the alert closes with **Container resource normal** when the container
drops under the line, stops, leaves the list or is excluded, or when you turn the line
off. Nothing alerts until you set a line.

#### CPU and memory lines

| Box on the page | Key | What it is | Applies to |
| --- | --- | --- | --- |
| **CPU %** | `cpu_pct` | Docker's own CPU figure: 100 is one core, a container using four reads 400 | every container |
| **Memory, % of the container's limit** | `mem_pct` | Memory in use as a share of the container's memory **limit** | containers that have a limit |
| **Memory in use, MB** | `mem_mb` | Memory in use, in MB | every container |
| **Reports in a row** | `sustain` | How many reports in a row the container has to be at or over the line (1 to 20, default 3) | every container |

0 or empty turns a resource off. A report with no reading for a resource (`docker stats`
timed out) neither counts toward the run nor closes an open alert.

Set the lines for the whole fleet under **Monitoring → Tuning → Containers → Container CPU
and memory lines** (**Save lines**), and for one host under its **Containers** section, in
**Lines for this host** (empty boxes use the fleet's). Overrides name one container, one per
line, in the same way the exclude list does: a name, or `image:` and part of the image, then
any of `cpu=`, `mem=`, `mb=` and `sustain=`. A fleet or a host keeps up to 50 overrides:

```text
jellyfin cpu=400 mb=4096
image:ghcr.io/acme/job cpu=0 mb=0
nextcloud mem=95 sustain=6
```

The most specific line wins: the fleet's lines, then the host's, then the first override of
the fleet that matches the container, then the first override of the host that matches. A
container on the [exclude list](#muting-one-container) is not judged.

The host's **Containers** section colours a reading that is over its line and draws a small
trend for CPU and memory from the container's last 30 reports (the server keeps up to 60,
at most one a minute). `GET /api/devices/{id}/containers` carries `limits`, `res_alerting`
and `hist` for each container. The host's own lines are `GET` and `PUT
/api/devices/{id}/container-thresholds` (`PUT` needs an administrator or a role that holds an
action permission, and is audited as `container_thresholds_set`), and the fleet's are the
`container_thresholds` key of `POST /api/config`. A maintenance window holds both events like
the other container events, and a deleted host takes its samples with it.

Webhook payload of the first:

```json
{
  "device_id": "dev-abc123",
  "name": "nas01",
  "container": "jellyfin",
  "runtime": "docker",
  "image": "jellyfin/jellyfin",
  "metric": "cpu",
  "value": 412.5,
  "threshold": 400,
  "sustain": 3
}
```

`metric` is `cpu`, `memory` (share of the limit) or `memory_mb`. The payload of
`container_resource_ok` has `metric`, `value` (when the container still reports one) and
`reason`: `below`, `off` or `gone`.

### `containers_stale`

Fired when a host hasn't reported container data within `container_stale_ttl` seconds
(default 900s = 15 min). It fires once per stale period. The notification flag is cleared
the moment fresh container data arrives, and `containers_current` closes the alert, so the
next stale event fires a new alert.

Three suppression rules:

- **Skip offline hosts.** If the host is offline (`device_offline` already fired or will
  fire), the staleness of its container data isn't a separate alert. The host is dead, and
  you already know.
- **Skip unmonitored hosts.** Hosts flagged `monitored=false` are ignored by all RemotePower
  alerting, and this follows.
- **Skip hosts that never reported containers.** A host with no container entry probably
  has no runtime.

Webhook payload:

```json
{
  "device_id": "dev-abc123",
  "name": "web-1",
  "hostname": "web1.lan",
  "reported_at": 1714377550,
  "age_seconds": 4231,
  "age_minutes": 70,
  "ttl_minutes": 15
}
```

### Tuning the stale TTL

Set it under **Settings → Alert parameters → Monitors & freshness → Container data stale
(s)**, or through the API:

```bash
curl -X POST https://your-server/api/config \
     -H "X-Token: $TOKEN" \
     -H "Content-Type: application/json" \
     -d '{"container_stale_ttl": 1800}'
```

Range: 300–86400 seconds. The 300s floor is also enforced when the value is read, even if a
lower one is in the stored settings, so a bad value cannot cause an alert storm during
normal poll-interval jitter. 900s (15 min) is the default, which gives comfortable headroom
over the agent's 5-minute report cadence.

---

## Muting one container

A host that runs twenty containers can have one that restarts by design: a sidecar that
exits when its work is done, a stack you are rebuilding. Muting `container_restarting` for
the host would lose the signal for the other nineteen. A container mute silences one
container and leaves its neighbours alone.

Open **Fleet → Containers → View** and press **Mute** on the container (administrators
only). That silences *every* alert naming that container on that host (stopped, restarting,
unhealthy, CPU and memory, and their recovery events) while its neighbours keep alerting
unchanged.

A mute is a decision about **paging**, not about recording:

| | muted container |
|---|---|
| Alerts inbox | no new rows; open ones resolve when you mute |
| Webhooks / e-mail / browser push | silent |
| Needs attention + health score | stops counting |
| Fleet event history | **still recorded** |
| SIEM forwarding | **still forwarded** |
| Containers page counts | **still counted**, with an `N muted` note |

The last three are on purpose. **Monitoring → Tuning** still shows you how often the muted
signal fires, which is what you need to decide whether the mute should become a fix, and the
Containers page is an inventory, so it shows everything and flags what is suppressed rather
than hiding it.

Container mutes live in the same store as per-alert mutes, so they appear in the **Active
mutes** list on the **Silenced** tab of **Monitoring → Tuning**, labelled with the container
name, and lift from either place. Muting and unmuting are undoable from the topbar arrows.

```bash
# mute
curl -X POST https://your-server/api/alert-mutes \
     -H "X-Token: $TOKEN" -H "Content-Type: application/json" \
     -d '{"device_id": "dev-abc", "container": "decluttarr"}'
# lift it (the id comes back from the POST, and rides on each
# container row from GET /api/devices/<id>/containers as mute_id)
curl -X DELETE https://your-server/api/alert-mutes/<mute_id> \
     -H "X-Token: $TOKEN"
```

Add `"hours": 24` (0.25 to 8760) to let the mute lapse on its own. A mute you forget about is
monitoring you have silently stopped doing.

For a fleet-wide rule instead of a per-host one, the config key `container_alert_excludes`
takes a list and suppresses matching containers on every host. An entry is a substring of
the container name. An entry that starts with `image:` is a substring of the image instead,
which is the one to use for helper containers that exit by design and get a random name on
every run.

In the dashboard, open **Monitoring → Tuning → Containers**. The **Container exclude list**
card holds one entry per line, up to 200 entries of 128 characters. **Save exclude list**
stores it. Only an administrator can change the list, and the change is in the audit log.
Each entry also shows in **Everything currently silenced** on the **Silenced** tab. The same
list through the API:

```bash
curl -X POST https://your-server/api/config \
     -H "X-Token: $TOKEN" -H "Content-Type: application/json" \
     -d '{"container_alert_excludes": ["pause", "image:ghcr.io/getarcaneapp/tools"]}'
```

The list you send replaces the one you had, so include the entries you want to keep.
`image:ghcr.io/getarcaneapp/tools` matches that image whatever its tag, and ignores case. Add
a tag to match one tag only (`image:ghcr.io/getarcaneapp/tools:1.2`). A container kept out
this way raises no stopped, restart, health or CPU and memory alert, and it is not counted in
the Needs Attention list or in the dashboard's stopped-containers widget. The Containers page
still lists it. Containers whose name starts with `rp-scan-` (the throwaway containers of
RemotePower's own scans) are always left out.

Two limits worth knowing. A mute is keyed on `(host, container name)` and is
**namespace-blind**, so two Kubernetes pods with the same name in different namespaces on one
node share one mute. The alert-state diff keys on namespace, the mute does not. And the mute
covers alerts *about that container*; an image-update alert is keyed on the image, not the
container, so it is unaffected (use **Ignore** on the **Image updates** tab for that).

---

## Container actions

The **View** window has a row of buttons under each Docker or Podman container:

- **Start** (a stopped container), **Stop** (a running one) and **Restart**. Stop and restart
  ask first.
- **Update** (a running container) pulls the image again and, when it changed, recreates the
  container with the same settings. It works on a standalone container. It refuses one that
  belongs to a compose project (update the project from the **Image updates** tab or the
  **Docker compose** action of the host drawer) and one started with settings it cannot carry
  over; the output says which.
- **Logs** opens the [log viewer](#viewing-container-logs).
- **Mute** or **Unmute**, see [above](#muting-one-container).

The API also takes `pause` and `unpause`. The agent runs the action on its next check-in,
about a minute later. A container has to be in the host's last report, so refresh the listing
after you start something new.

Who can do this: administrators and roles that hold the **containers** permission (see
[users-and-roles.md](users-and-roles.md)). A quarantined host, a host whose agent is in audit mode and
a server in [maintenance mode](maintenance.md#maintenance-mode-is-something-else) refuse every action,
a log request included. When change approval covers **Container action**,
every action waits for a second admin, a log request included. See
[approvals.md](approvals.md).

Platform support:

| | lists containers | start, stop, restart, pause, logs | update (pull and recreate) |
|---|---|---|---|
| Linux (Docker, Podman) | yes | yes | yes |
| Linux (Kubernetes pods) | yes | no | no |
| Windows (Docker Desktop) | yes | yes | no |
| macOS | no | no | no |

The Windows agent lists the containers that `docker ps` shows and runs start, stop, restart,
pause, unpause and logs. It cannot pull and recreate a container, and the server refuses
**Update** for a Windows host. The macOS agent has no container code, and the server refuses
a container action for a Mac rather than queue one that cannot run. Manage containers on a
Mac from the host.

---

## Viewing container logs

**Logs** on a container opens a window that asks the agent to run `docker logs` (or
`podman logs`) on the host and waits for the answer. Agents check in about once a minute, so
the window shows a progress bar and a live elapsed count while it waits, instead of leaving
you unable to tell "still going" from "broken".

- **100 to 2000 lines**: the picker offers 100, 200 (the default), 500, 1000 and 2000.
- **Filter** lines as you type; errors and warnings are coloured.
- **Copy**, **Download** and the AI **Explain logs** button always act on the whole log,
  never the filtered view.
- **Auto** re-fetches every 30 seconds while the window is open.
- The agent caps a single command's output at 32 KB. A log over that keeps the newest lines
  (that is what a tail means) and carries a marker line saying older ones were dropped. A
  log that is cut without saying so looks complete, which is the one thing it must not do.

If the agent has not checked in within the wait window, the request stays queued and the
window keeps watching for the result, giving up after about five minutes with an
explanation. The wait is matched to the exact command queued, so a logs request sitting
behind a queued restart can never render the restart's output as your logs.

An agent older than 6.4.2 cannot be asked for a specific tail size. It returns its own
50-line default and the window says so.

---

## Docker disk use and clean-up

The **Disk** column and the **Docker disk footprint** panel at the top of a host's **View**
window show what `docker system df` reports: images, containers, volumes and build cache,
each with the space a prune would reclaim (amber from 5 GB). The panel also lists the host's
15 largest volumes with how many containers use each one. A volume that no container uses
is marked in amber, because it may be an orphan.

Docker has to walk its layer store to produce these numbers, so the agent reads them on its
first poll and then every 60 polls (about an hour). The figures can be that old. Only hosts
that run Docker report them.

**Prune…** opens a picker with five targets: **Stopped containers**, **Unused images**
(every image no container uses, not only dangling layers), **Build cache**, **Unused
networks** and **Unused volumes**. The first four are ticked. **Unused volumes** deletes the
data in every volume that no running container uses, a stopped stack's volumes included, so
ticking it asks you to type `DELETE VOLUMES`, and the server checks the phrase as well. The
window waits for the agent and then lists the space each target gave back, with the full
output below it.

A clean-up needs the **containers** permission, is audited (`docker_prune`) and goes through
the checks any command goes through: a quarantined host, an agent in audit mode and change
approval all stop or hold it, and the approver is told when it removes volumes.
`POST /api/devices/{id}/docker/prune` takes `targets` (and `confirm` for volumes).

---

## Hardening audit

The **Hardening audit** tab lists how each container was started and what that allows. A
container that runs privileged, shares the host's process or network namespace, holds the
container engine's socket or mounts the host's `/etc` is as exposed as the host, whatever the
image does. The audit reads each container's run options, not what runs inside it.

Each row is a container with its findings, worst first. Click the container's name to see
them with their evidence (the path, the capability, the port). The filter above the table
sets the lowest severity to list (Medium and above is the default); the line next to it
counts every audited container by its worst finding, whatever the filter, with the number
that are clean and the number that are **not audited**. A container is not audited when its
agent has not reported how it was started: an older agent, a runtime that did not answer, a
Kubernetes pod or a Windows host. A host you hid with **×** is left out.

| Severity | Findings |
|---|---|
| Critical | runs privileged; the engine's socket mounted (read-only too: it still gives control of the engine); the host's `/` mounted writable |
| High | a sensitive host directory mounted writable (`/etc`, `/proc`, `/sys`, `/boot`, `/usr`, `/var/lib/docker`, ...); the host's process or network namespace; `SYS_ADMIN`, `SYS_MODULE`, `SYS_PTRACE`, `SYS_RAWIO`, `SYS_BOOT`, `MKNOD`, `BPF`, `DAC_READ_SEARCH` or `ALL` added; seccomp switched off |
| Medium | AppArmor switched off; the host's IPC or user namespace; `NET_ADMIN`, `NET_RAW` and similar capabilities added; disks or memory passed through from the host; a database or admin port (3306, 5432, 6379, 22, 2375, ...) published on all interfaces; `/` mounted read-only |
| Low | a port published on all interfaces; new privileges allowed; runs as root; writable root filesystem; no memory limit; no health check; image tag is `latest` or missing; other host hardware passed through; a sensitive host directory mounted read-only |

A finding says what the container can do, not that it is wrong. A metrics agent mounts `/`, a
manager mounts the socket, a media server passes through a GPU. An administrator can
**Accept** a finding for one container, with a note saying why. It stays in the list, marked
accepted, stops counting towards the container's findings and the header, and **Take back**
undoes it. Every change is audited (`container_audit_accept`, `container_audit_unaccept`), at
most 200 findings can be accepted on one host, and a host's acceptances go when the host is
deleted.

Nothing raises an alert: most containers have some low finding, so an alert would never
clear. The audit is for review.

The agent inspects a container once, when it first shows up, because its run options cannot
change while it exists, and keeps the answer for as long as the container is listed. It sends
facts, not the record: never the environment, the labels or the command. A Kubernetes pod is
not audited. `GET /api/containers/audit` lists the findings (`?min=critical|high|medium|low`,
`?q=` to filter; without `min` it lists everything) and `PUT /api/devices/{id}/container-audit`
accepts or takes back one (administrators).

---

## Image updates

The **Image updates** tab compares the image each container runs with the registry. The agent
reports the digest it pulled for each container. The server asks the image's registry for the
digest it serves for that tag (Docker Hub, GitHub Container Registry, lscr.io, Quay and any
other registry that speaks the v2 API) and flags the images where the two differ. It never
pulls anything itself.

The registry credentials that you save are yours. The server asks without them first and
uses them only for an image that cannot be read without them, and only for images that one
of your own hosts runs. An image that only tenants' hosts run is looked up without them,
and a tenant does not read the digest of an image that needed them: it would say whether a
private image of yours exists.

The check runs every 12 hours by default, on up to 25 images per run (the ones checked
longest ago first), so a large fleet is covered over a few runs. **Scan now**
(administrators) checks up to 50 images at once. **Settings → Security → Container image
scanning** has **Check registries for newer image digests** (on by default) and a cadence box
in hours (1 to 168) for how often the server looks. An image pinned by digest cannot be
compared, and an image with no tag is read as `latest`.

The table has the **Image**, its **Tag**, **Hosts** (how many hosts run it; hover for the
names), a **Status**, the **Registry** and **Last checked**. The status is **Update
available**, **Up to date**, **Local** (an image built or loaded on the host has no registry
digest to compare), **Ignored**, **Unknown** (the registry check failed; hover for the error)
or **Not checked**. A summary above the table counts them.

- **Update** (when an update is available and a host reported a compose project folder for the
  image) pulls and recreates the compose project on those hosts: `docker compose pull`, then
  `up -d`. Expect a brief restart. It needs the **containers** permission. When change approval
  covers **Compose**, each host's update waits for a second admin.
- **Ignore** (administrators) accepts the image's current registry version. The image stops
  alerting until a newer one ships. **Un-ignore** takes it back.

**Container image update available** (low) fires once for each new registry digest of an image
that a host runs behind, and **Container image updated** closes it when every host has caught
up. An ignored image never alerts.

This is about versions. Known vulnerabilities in the images are a separate check (see
[What's not captured](#whats-not-captured)).

---

## Automatic image updates

This is off by default. The **Automatic updates** card under the table of the **Image
updates** tab can pull and recreate the compose projects that run the images you list, and
checks that it worked.

- **Mode.** **Off** is the default and does nothing. **Shadow** records what it would have
  updated and queues nothing, so you can read the receipts for a few days first. **On** queues
  the update.
- **The list.** Nothing is updated unless it matches. **Images that may be updated** takes one
  pattern per line (`ghcr.io/your-org/*`, `linuxserver/*`), compared with the image and tag as
  the table lists them; `*` and `?` match anything and the case does not matter. **Never
  update** wins over it. Each list holds up to 50 patterns of 200 characters. **On** needs at
  least one pattern.
- **A project is updated whole.** One compose project can hold several images, and the command
  pulls all of them. A project with an outdated image that is not on your list is left alone,
  and the card says which image held it back.
- **When.** The sweep looks every five minutes. **Only start inside this time period** takes
  one of the time periods of **Settings → Alerting** (blank means any time; a period that was
  deleted counts as closed). **Hosts per run** (1 to 10, default 2) limits how many projects
  one sweep starts, and a host that is offline, an agentless host, and a host that is in
  maintenance mode or quarantined are skipped and tried again later.
- **Once per release.** A project is updated once for each set of registry digests. If it
  fails, nothing retries it until the registry ships a newer image.
- **Approval.** The command is the one the Update button queues, so it goes through the same
  checks. When change approval covers **Compose**, the update is parked as a confirmation for a
  second admin, asked for once, and followed: approval starts the clock, a rejection or an
  expiry ends it (the receipt says **Declined**).
- **The check.** After **Check the result after** minutes (5 to 120, default 10), and only from
  a container report that came after the update was queued, the sweep looks at the containers
  of the project. **Updated** means they run the new image, are running and are not failing a
  health check or restarting in a loop. Otherwise the receipt says **Not updated** (a container
  still runs the old image), **Unhealthy**, or **Not verified** (no usable report after 30 more
  minutes), and an `image_autoupdate_failed` alert is raised, once, with the host, the images
  and the reason. The container alerts that already exist say that a container is unwell; this
  one says why it happened now.
- **Rolling back** *(a separate option, off by default)*. **Roll back an update that leaves a
  container unhealthy** acts when the check finds the receipt **Unhealthy**: the agent puts the
  project back on the images it ran before and starts it without pulling. The agent notes those
  images each time it runs an update that changes something, so while the option is on, only a
  host whose agent says it can do this is updated, and the card says so for the others. The
  rollback is a command like the update: it waits for a second admin when change approval
  covers **Compose**, and maintenance mode and quarantine refuse it. A refused rollback is not
  tried again: the receipt says **Rollback failed** and an alert is raised. After the same wait
  as for the update, the sweep reads the host's report. **Rolled back** means the containers run
  the image they ran before and are running; **Rollback failed** means they still run the new
  image, the old image fails as well, or the host reported nothing. The update is not tried
  again until the registry ships a newer image. What it cannot do: the old image has to still be
  on the host (`docker image prune` removes it, and the agent then refuses and says so), it does
  nothing when anything else changed the project after the update, it leaves an image pinned by
  digest alone, and it does not roll data back, so a database the new version changed stays
  changed. It points the image's tag back at the old image, so another project on the same host
  that uses that tag gets the old image the next time it is recreated. The same step is a button
  too: **Roll back** in the **Docker compose** dialog of the host drawer puts the project that is
  picked back on the images it ran before its last update, whoever or whatever updated it. It
  asks first, it needs the **containers** permission and goes through approval, maintenance
  mode and quarantine like every compose action, and it is refused when the host's agent does
  not say it can roll back.
- **What the card shows.** **What it would do now** lists each project with *Would update* or
  what holds it back (not on the list, excluded, agentless host, host offline, outside the time
  period, or an agent that cannot roll back), and the last run. **Recent updates** lists the
  latest 50 receipts, newest first, with the state in words (Shadow, Queued, Waiting for
  approval, Updated, Not updated, Unhealthy, Not verified, Declined, Rolling back, Waiting for
  approval to roll back, Rolled back, Rollback failed).
- **Who.** The policy is the platform operator's, because it decides what an unattended loop may
  do to every host. Switching it on, or changing a policy that is on, asks for a fresh sign-in.
  Every save and every update is a line in the audit log (`image_autoupdate_set`,
  `image_autoupdate_queued`, `image_autoupdate_awaiting_approval`, `image_autoupdate_failed`,
  and for a rollback `image_autoupdate_rollback_queued`, `image_autoupdate_rollback_awaiting_approval`
  and `image_autoupdate_rolled_back`).

`GET /api/image-updates/auto` returns the policy, the recent receipts (newest first), what the
policy would do now and the time periods; `POST` saves the policy.

---

## Compose stacks

The **Compose stacks** tab keeps compose files that you upload and deploys them to a host. A
stack is a name, a target host and a `docker-compose.yml`. Deploys go to Linux hosts that run
Docker.

- **New stack** asks for the **Stack name** (lowercase letters, digits, `-` and `_`, starting
  with a letter or digit, up to 64 characters, and unique on its host), the **Target host** and
  the **docker-compose.yml**. The
  file has to contain a `services:` key and be at most 128 KB. A host that is not enabled
  for deploys shows `(deploys off)` in the list of hosts.
- A row shows the **Stack**, its **Host**, the **Status** (**Not deployed**, **Deploying…**,
  **Up**, **Down** or **Error**) and the **Last action** with its age. The filter box matches
  the stack, host or status.
- **Up**, **Down** and **Redeploy** queue the action on the host's next check-in. `up` runs
  `docker compose up -d`, `down` runs `docker compose down` (it asks first), and `redeploy`
  pulls the images and then runs `up -d`. The agent keeps the file in a folder it manages, one
  folder per stack, and names the compose project after the stack. The command carries a hash of
  the file, and the agent refuses a file that does not match it. When change approval covers
  **Compose**, the action waits for a second admin.
- **View** shows the file and the output and exit code of the last action.
- **Delete** removes the stack from RemotePower only. It does not stop its containers, so run
  **Down** first.
- A host takes deploys only after an administrator turns them on: the **Enable** button in the
  row asks first (`PATCH /api/devices/{id}/compose_enabled`). A deploy runs the compose file as
  root, as written. RemotePower does not sandbox it.

Everyone who is signed in sees the list for the hosts in their scope. Creating a stack, opening
its file, deleting it and enabling deploys are administrator actions, and **Up**, **Down** and
**Redeploy** need the **containers** permission. Each of them is audited (`compose_stack_create`,
`compose_stack_action`, `compose_stack_delete`, `device_compose_enabled`).

Apps you deploy from [Automation → App Catalog](app-catalog.md) are stacks too and appear in
this list. The **Docker compose** action in the host drawer is a different thing: it works on
the compose projects the agent found on the host, see [compose.md](compose.md).

---

## What's not captured

- **No history on this page.** The list is overwritten on every report, so the page shows the
  current state. When a container went down is in the **Alerts** list and the activity feed on
  Home, which record the stopped event with its time. CPU and memory keep a short history of
  their own.
- **No exec, and no live log stream.** Start / stop / restart / pause / update and an on-demand
  log *snapshot* are supported (see [Container actions](#container-actions)); an interactive
  shell and a `docker logs -f` style follow are not. Use the host's **Web terminal** or **Agent
  console** for those.
- **Image scanning is separate from package CVEs.** The host CVE scanner runs against installed
  packages. Container images are scanned by Trivy on the agent, about once a day. Switch the
  scan on under **Settings → Security → Container image scanning**. Trivy has to be installed on
  the host; without it the page stays empty. Linux only: the flag that triggers a scan is read by
  the Linux agent alone. **Scan now** in the **Container image CVEs (trivy)** card on the
  **Container images** tab of **Security → CVEs** scans on demand. See
  [cve.md](cve.md#container-image-cves).
- **No restart policy or compose file.** The listing carries the folder of a container's compose
  project, not the file, and it does not include the container's restart policy. Both are
  visible with `docker inspect` on the host.

---

## API

`GET /api/containers`: fleet-wide overview, one entry per host with summary counts. Same shape
used by the Containers page. A host that has reported `docker system df` also carries `df`:

```json
[
  {
    "device_id": "dev-abc123",
    "name": "web-1",
    "os": "Ubuntu 22.04",
    "reported_at": 1714377550,
    "is_stale": false,
    "muted": 0,
    "summary": {
      "total": 12,
      "running": 11,
      "stopped": 1,
      "restarting": 0,
      "unhealthy": 0,
      "by_runtime": {"docker": 12}
    }
  }
]
```

`GET /api/devices/{id}/containers`: full list for one host:

```json
{
  "device_id": "dev-abc123",
  "name": "web-1",
  "reported_at": 1714377550,
  "is_stale": false,
  "stale_ttl": 900,
  "summary": {...},
  "items": [
    {
      "name": "nginx-proxy",
      "image": "nginx",
      "tag": "1.25-alpine",
      "status": "Up 2 days",
      "namespace": "",
      "runtime": "docker",
      "ports": ["443/tcp", "80/tcp"],
      "started_at": 0,
      "uptime_seconds": 0,
      "restart_count": 0
    }
  ]
}
```

Each item also carries `repo_digest`, `compose_dir`, `health`, `cpu_percent`, `mem_percent`,
`mem_usage`, `mem_limit_bytes` and `cpu_limit_cores` for Docker and Podman, and `audit` (the run
options the hardening audit reads). The server adds `limits`, `res_alerting`, `hist`,
`update_available`, `muted` and `mute_id`. The answer also has `df`.

For Docker and Podman, `started_at` and `uptime_seconds` come from the same batched `docker
inspect` that reads the restart count (one command per report, not one per container). If that
command fails, they stay zero. For Kubernetes pods, both fields are populated from the
`containerStatuses[].state.running.startedAt` field.

The other routes of this page:

| Route | Who | What it does |
|---|---|---|
| `DELETE /api/devices/{id}/containers` | administrator | [Clears](#clearing-stored-container-data) a host's stored container data |
| `POST /api/devices/{id}/containers/action` | `containers` permission | `start`, `stop`, `restart`, `pause`, `unpause`, `logs` or `update` for one container: `{runtime, action, container_id}`; `logs` also takes `tail` (10 to 2000) and `wait` |
| `POST /api/devices/{id}/docker/prune` | `containers` permission | The [clean-up](#docker-disk-use-and-clean-up) |
| `GET /api/containers/audit` | signed in | The [hardening audit](#hardening-audit) |
| `PUT /api/devices/{id}/container-audit` | administrator | Accept a finding, or take it back |
| `GET`, `PUT /api/devices/{id}/container-thresholds` | signed in; a write role | The host's [CPU and memory lines](#cpu-and-memory-lines) |
| `GET /api/image-updates` | signed in | The rows of the **Image updates** tab |
| `POST /api/image-updates/scan` | administrator | Check the registries now |
| `POST`, `DELETE /api/image-updates/ignore` | administrator | Ignore an image, or stop ignoring it |
| `GET`, `POST /api/image-updates/auto` | signed in; the platform operator to save | The [automatic update](#automatic-image-updates) policy and receipts |
| `GET`, `POST /api/compose/stacks` | signed in; administrator to create | The [compose stacks](#compose-stacks) |
| `GET`, `DELETE /api/compose/stacks/{id}` | administrator | A stack with its file and last output, or remove it |
| `POST /api/compose/stacks/{id}/action` | `containers` permission | `up`, `down` or `redeploy` |
| `PATCH /api/devices/{id}/compose_enabled` | administrator | Allow or refuse compose deploys on a host |

---

## Clearing stored container data

There are two ways the dashboard's container list gets cleared.

**Automatic (the common case).** Every report, the Linux agent sends the current container
list, including an empty list when nothing is running. The server overwrites the stored entry,
so removing a container with `docker rm` (or stopping the daemon, or anything else that takes
a container off the host) shows up on the dashboard within one report cycle, about five minutes.

**Manual.** Click **Clear data** in the host's **View** window, or call:

```bash
curl -X DELETE https://your-server/api/devices/{id}/containers \
     -H "X-Token: $TOKEN"
```

Administrators only. It removes the host's stored container data and clears the
`containers_stale_notified` flag (so the next time it goes stale, you get a fresh webhook).
The actual containers on the host are not touched; this is a dashboard-state operation only.
It is audited as `containers_clear`.

The agent will repopulate the list on its next report if it's still alive. If the agent is dead
or removed, the entry stays gone. Use this when:

- Decommissioning a host but keeping the host record (for example, converting it to
  agentless).
- You just ran `docker rm` and don't want to wait the five minutes for the next report to
  refresh the dashboard.
- You acknowledged a `containers_stale` webhook and want to re-arm it for the next stale event
  without waiting for fresh data → stale → notified again.

Deleting the entire host via `DELETE /api/devices/{id}` also cleans up the container entry and
the stale-notified flag.

---

## Troubleshooting

**Containers page shows old data that never refreshes.** Check the agent on that host: it
reports containers every five polls while a runtime is installed (a Windows host with Docker Desktop
reports with its system information, about every twelve polls). If the host's
poll interval is long, the stale limit may be shorter than that.

**Containers page is empty.** The agent reports every five polls, so wait about five minutes
after enrolling or updating the agent. Check the agent journal:
`journalctl -u remotepower-agent -e | grep -i container`.

**STALE tag on a host that's clearly online.** The container report is older than the stale
limit while the host itself still checks in. Look at `journalctl -u remotepower-agent`: the
container probes might be hitting their 5-second timeout. A poll interval longer than a fifth
of the stale limit does the same.

**One container is missing.** Most likely the agent's runtime probe hit the 5s timeout. Check
`docker ps` from the host manually: if that hangs or takes more than 5s, the agent skips the
listing entirely that heartbeat and tries again on the next. A host with more than 100
containers shows the first 100.

**Kubernetes pods missing on a known cluster.** Kubectl needs a kubeconfig. Run
`sudo -u root kubectl get pods --all-namespaces` on the host: if that fails, the agent's
listing will too. For single-node k3s, the kubeconfig is at `/etc/rancher/k3s/k3s.yaml` and
only readable by root by default; the agent runs as root, so this is usually fine.

**Restart count is 0 for Docker.** `docker ps` doesn't show it, so the agent reads it with one
batched `docker inspect` per report. If that command fails, the field stays 0 for Docker and
Podman. For Kubernetes pods the field works because Kubernetes exposes it directly.

**Wrong status string.** The agent passes through whatever the runtime returned. Different
Docker versions word the status differently ("Up 2 hours" vs "running" depending on
`--format`). The counts read "running", "Up" and "Ready" as running, and "exited", "stopped",
"dead" and "terminated" as stopped. The raw status string is shown unchanged in the **View**
window.

**`container_stopped` fires when a container restarts.** If a restart happens between
heartbeats and the new instance has the same name (typical for `docker run --name X` and
Kubernetes deployments), the server sees the old one disappear and the new one appear and
fires the alert. In practice this is the alert you want: restarts that aren't expected are
exactly what you wanted to know about. The alert closes on the report that shows the new
instance running. To suppress it for known-flappy containers, disable the event globally under
**Settings → Notifications → Per-event toggles**, or [mute the container](#muting-one-container).

**No `container_stopped` alerts despite restarts I can see.** A container that restarts
between two reports is running in both, so there is no stopped transition. Its restart count
climbs instead, and that raises **Container restarting**. Check that the **Restart delta ≥
(alert)** value on **Settings → Alert parameters** is low enough.

**The Image updates tab is empty.** The agent reports image digests with each container report
(about every five minutes when Docker or Podman is installed), and the server then checks each
unique image against its registry, so a new fleet fills it within the first check. The summary
above the table says `detection disabled` when **Check registries for newer image digests** is
off under **Settings → Security → Container image scanning**.
