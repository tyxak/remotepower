# RemotePower cookbook

Task-shaped recipes: "I want to do X — here are the steps." The rest of the docs
explain *what* each feature is; this page strings them into end-to-end workflows.
Each recipe is self-contained and links to the reference guide for the detail.

- [Monitor a new host end-to-end](#monitor-a-new-host-end-to-end)
- [Watch a service and get paged when it dies](#watch-a-service-and-get-paged-when-it-dies)
- [Set up 3-2-1 backups you can trust](#set-up-3-2-1-backups-you-can-trust)
- [Page me only for real problems (tame the noise)](#page-me-only-for-real-problems)
- [Monitor a Proxmox node and its guests](#monitor-a-proxmox-node-and-its-guests)
- [Watch a switch/printer with no agent (SNMP)](#watch-an-agentless-host-with-snmp)
- [Onboard a segmented site with a satellite](#onboard-a-segmented-site-with-a-satellite)
- [Watch a GitHub repo for new issues](#watch-a-github-repo-for-new-issues)
- [Keep certificates from expiring](#keep-certificates-from-expiring)
- [Roll out a patch or script safely](#roll-out-a-change-safely)
- [Let RemotePower fix things by itself — safely](#let-remotepower-fix-things-by-itself)

---

## Monitor a new host end-to-end

1. **Enrol the agent.** Dashboard → **Hosts → Enroll host**. Copy the
   one-line install command (or generate a PIN) and run it on the target:
   ```bash
   wget -qO- "https://your-server/install?t=<token>" | sudo sh
   ```
   The host appears by hostname within ~60 s.
2. **Confirm it's reporting.** Open the host drawer → **Audit** → **System info**: CPU,
   memory, disk, kernel, top processes. If it's a container host, the
   **Containers** section lists them.
3. **Set thresholds (optional).** Host drawer → **Actions & settings** → **Metric
   thresholds** (warn and critical percentages). Fleet-wide defaults live in **Settings → Alert parameters**.
4. **Add it to a group/site.** Host drawer → tags/group/site — this is what
   scopes reports, SLAs and maintenance windows later.

Reference: [agentless-devices.md](agentless-devices.md), [fleet-management.md](fleet-management.md).

## Watch a service and get paged when it dies

1. **Add the unit to the watch list.** Host drawer → **Actions & settings** →
   **Watched services** → add the systemd unit (e.g. `nginx.service`). Or set a
   fleet default under **Monitoring → Services → Service baselines** so every
   matching host watches it with no per-host editing.
2. **A stop fires `service_down`** — it lands in the Alerts inbox and routes to
   your channels. When it comes back, `service_up` auto-resolves it.
3. **Wire a channel** if you haven't: **Settings → Notifications** → add a webhook
   (Slack/Discord/Teams/ntfy/Telegram/Gotify/Matrix/…) or email/SMTP.
4. **One-click fix.** When a `service_down` alert is open, its row shows a **Fix**
   button → guided diagnostic → optional AI analysis → pre-approved restart.

Reference: [monitors.md](monitors.md), [mitigation.md](mitigation.md).

## Set up 3-2-1 backups you can trust

The rule: **3** copies, on **2** different media/targets, **1** off-site.

1. **Tell RemotePower which paths to watch.** **Settings → Alerting → Backup file
   monitoring** → add each backup destination path + a max-age threshold. The agent
   reports each path's freshness every heartbeat.
2. **Turn on the checks** per monitor: **Verify integrity** runs the tool's own check, and
   **Restore drill** restores a sample file, so a *present* backup is also proven sound and
   *restorable*, not just fresh. Both run on Linux hosts only.
3. **Add an off-site leg.** Watch the path where the off-site copy lands on the host (an NFS
   or SMB mount of the remote store, for example) and put a word such as `offsite`, `s3`, `pbs`
   or `rsync` in the monitor's **Label**. RemotePower reads the off-site leg from those words in
   the label or the tool: a monitor has no target field. Do not give a monitor a remote
   address as its path, because freshness reads local files only and would report the path as
   missing.
4. **Read the score.** Host drawer → **Audit** → **System → Backups**: the **3-2-1 rule** chip row
   shows which legs pass. It's informational — the `backup_stale` /
   `backup_verify_failed` events are what page you.

Reference: [backups.md](backups.md).

## Page me only for real problems

Noise is the #1 reason people stop reading alerts. Tune it:

1. **Mute a specific noisy alert.** On any alert row → **Mute** silences that exact
   (host, event) pair. Lift it later under **Monitoring → Tuning**, which also
   ranks your noisiest alerts.
2. **Route by kind.** **Settings → Alerting → Channel routing**: each event *kind* has
   per-channel toggles (inbox / activity feed / webhook / needs-attention). Turn the
   **Webhook** column off for chatty kinds (new ports, GitHub issues) and keep it for
   outages. Browser push has no column here: it sends only high and critical alerts.
3. **Set up escalation.** **Settings → Alerting → On-call & escalation** — pick the
   severities and the tiers in minutes (for example 15, 60, 240). An alert nobody
   acknowledged is sent again through its channels at each tier.
4. **Quiet the notifications during known work.** Create a **maintenance window** (below) so
   expected churn does not page anyone. By default the alerts are still recorded in the
   inbox; set the window to **Raise no alerts at all** to keep them out of it too. A window
   can cover a host, a group, a **site**, a **tag**, a smart group, or the whole fleet — so
   "all of this customer's hosts on Saturday" is one window, not one per host.

Reference: [alert-tuning.md](alert-tuning.md), [automations.md](automations.md),
[oncall.md](oncall.md).

## Monitor a Proxmox node and its guests

1. **Add the node as a host** (agent install on the PVE host, or agentless).
2. **Add a Proxmox Backup Server integration** — **Settings → Integrations** →
   type **Proxmox Backup Server**, point it at the PBS API with a token. Datastore
   health + fullest-datastore % show as a tile.
3. **Snapshot age alerts.** RemotePower flags Proxmox snapshots older than
   `proxmox_snapshot_warn_days`.
4. **Lifecycle control.** For vSphere/vCenter/OpenShift/Cloud Director, the
   **Virtualization** page lists VMs with power + snapshot actions.

Reference: [integrations.md](integrations.md), [virtualization.md](virtualization.md).

## Watch an agentless host with SNMP

For switches, APs, printers, IPMI/BMC cards, NAS boxes — anything that can't run
the agent.

1. **Add the host** with its IP (**Hosts → + Agentless host**, or **Add as host** from
   the network discovery list on the Network page).
2. **Enable SNMP.** Host drawer → **Actions & settings → SNMP polling** → tick enable.
   - **SNMPv2c:** enter the community string.
   - **SNMPv3:** pick the version, set the user, auth protocol + password
     (MD5/SHA-1/SHA-2) and optional AES privacy. Passwords are write-only.
3. **Poll now** to confirm, then it re-polls every 5 min: sysDescr/uptime,
   CPU/storage tables, and vendor health (Mikrotik/Synology). Failures raise
   `snmp_unreachable`.

Reference: [agentless-devices.md](agentless-devices.md#reachability-and-health).

## Onboard a segmented site with a satellite

When agents can't reach the central server directly (isolated VLAN, remote site):

1. **Register a satellite** on the central server and deploy the relay in the
   segment.
2. **Point that segment's agents at the satellite** — it forwards their traffic to
   the server; the agent's own token still authenticates end-to-end.
3. Optionally let the satellite run **network scans** for its segment.

Reference: [satellites.md](satellites.md).

## Watch a GitHub repo for new issues

1. **Settings → Integrations** → type **GitHub Issues**.
2. **URL** = `https://api.github.com` (or your GitHub Enterprise `/api/v3` root).
3. **Repositories** = `owner/repo, owner/repo` (up to 10). Add a token for private
   repos / to lift the rate limit.
4. A newly opened issue raises `github_new_issue` in the Alerts inbox (PRs
   ignored; the first poll only baselines). To also get paged, turn on the **Webhook**
   column of the **GitHub new issues** row under **Settings → Alerting → Channel routing**.

Reference: [integrations.md](integrations.md).

## Keep certificates from expiring

1. **Add the endpoints.** TLS / DNS page → **Add target** (hostname + port; set
   warn/critical days). DANE and STARTTLS are supported.
2. The server **re-probes every ~6 hours on its own** — no cron needed — and
   raises `tls_expiry` as a target crosses its warn/critical threshold.
3. For certs RemotePower *issues* (ACME), the ACME table on the same page shows each one's next
   renewal. The renewing itself is `acme.sh`'s cron job on the host; **Force renew** is there
   for when you cannot wait.

Reference: [tls-monitor.md](tls-monitor.md), [acme.md](acme.md).

## Roll out a change safely

Whether it's a script, a package upgrade or a config push, don't fan it to the
whole fleet at once:

1. **Use a health-gated rollout** (**Patching → Rollouts**): define rings
   (canary → pilot → broad) and tick **Auto-halt if a dispatched host's health drops
   below**. Each ring dispatches, then RemotePower watches the dispatched hosts' health; if
   any drops below the floor, the rollout **halts** and fires `rollout_halted`.
2. **Gate reboots to a window.** Create a maintenance window (**Scheduling → Maintenance**)
   and tick **Gate command/upgrade execution to this window**, so a reboot waits in the queue
   until the window opens. While the window is open, the notifications for its hosts are
   held back, so the predictable churn does not page anyone.
3. **Require a second admin** for risky actions — under **Settings → Security → Change
   approval (maker-checker)** tick **Require approval for risky actions**, so reboot, shutdown,
   upgrade, uninstall and container actions wait for a second admin on the **Confirmations**
   page. **Requester cannot approve their own change** is ticked by default.

Reference: [rollouts.md](rollouts.md), [maintenance.md](maintenance.md),
[approvals.md](approvals.md), [fleet-management.md](fleet-management.md).

## Let RemotePower fix things by itself

The loop only acts where your fleet has already fixed the same thing before, so
the first weeks are about giving it something to learn from — not about turning
it on.

1. **Leave it off and let it watch.** Set the mode to **Shadow** (Autonomy page → **Rules**
   tab → **Safety envelope**; each tenant has its own). It records what it *would* have done
   and changes nothing.
2. **Fix things the normal way.** Press **Fix** on alerts, let automation rules
   run their remediations. Each fix that clears its alert is recorded as
   precedent — no AI provider needed. Two for the same signature is the
   threshold.
3. **Read the receipts.** They lead the page. For each one ask: would I have
   done that? A receipt says which rule fired, what it decided, and why —
   including a refusal.
4. **Narrow the allow-list.** Tick only the actions you agreed with. Destructive
   ones stay off until you tick them, and ones that need a proven backup stay
   refused until there is one.
5. **Set a blast radius** you are comfortable with, then switch that tenant to
   **enabled**. Keep reading the receipts.

If the page is full of `no_precedent`, that is step 2 not having happened yet —
it is the loop declining to guess, not a fault. `Clear` empties the receipt list
without touching what it learned.

Reference: [autonomy.md](autonomy.md), [alert-tuning.md](alert-tuning.md).
