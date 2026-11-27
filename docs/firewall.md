# Firewall & fail2ban

**Security → Firewall** gives you fleet-wide visibility *and* editing for host
firewalls and [fail2ban](https://www.fail2ban.org/) in one place. It shows what
the Linux agent reports at each check-in. Windows and macOS hosts do not appear
here: they report only whether their firewall is on, and that counts in the risk
score and in the compliance report.

## Host firewalls

The top table lists every host that reports firewall data, one row each:

| Column | Meaning |
| --- | --- |
| **Host** | Host name (unmonitored hosts still show, flagged) |
| **Backends** | Which firewall tools are present — `nftables`, `iptables`, `ufw`, `firewalld`, `ebtables` — with the default policy on hover |
| **State** | `active` / `inactive` / `unknown` (unknown = the agent couldn't read the ruleset without root — never counted as "off") |
| **Rules** | Total rule count across backends |
| **Drift fingerprint** | A short hash of the ruleset; it only changes when a *real* rule changes (volatile packet counters are zeroed first). A change raises a `firewall_changed` alert when **Settings → Security → Listening-port & firewall audit** is on (it is off by default) |

Click **Rules** on a row to see that host's actual ruleset, grouped by backend
(and by table and chain where the backend has them). The view lists at most 200
rules per backend. **AI audit** in the same view asks the AI assistant to review
the ruleset for gaps (see [ai.md](ai.md)).

### Editing rules

The rule view has a **+ Add *backend* rule** button for `nftables`, `iptables`,
`ufw` and `firewalld`, and a trash button on each rule that can be deleted.
`ebtables` is read-only. What each backend takes:

- **ufw** — add a rule that starts with `allow`, `deny`, `reject` or `limit`
  (`allow 22/tcp`). Delete a rule by its number in the list.
- **firewalld** — add one `--add-*` flag (`--add-port=22/tcp`). Delete a port or
  a service.
- **iptables** — add a rule that starts with `-A` or `-I`
  (`-A INPUT -p tcp --dport 22 -j ACCEPT`). Delete a listed rule; it is matched on
  its full text.
- **nftables** — add a rule that starts with `add` or `insert`
  (`add rule inet filter input tcp dport 22 accept`). Delete a listed rule by its
  handle.

ufw deletes by number, and the number is the one in the list you are looking at.
If the rules change before the host checks in, it can point at another rule.

Before anything is queued, the confirm dialog shows the **exact command** that
will run on the host. Where the backend has a native check mode (**ufw**
`--dry-run`, **nftables** `nft -c`), you can optionally run an **on-host
dry-run** first: the check command is sent through the run-and-wait
exec path, waits up to about a minute for the agent, and the host's own verdict
— pass/fail and its output — is added to the confirm dialog before you commit.
The run-and-wait path is for administrators: for any other role the dialog says
the dry-run failed, and you can still queue the change. iptables and firewalld
have no native dry-run, so their preview shows the command only.

Every edit is **queued as a host command**. It applies on the host's next
check-in and is recorded in the audit log. The server refuses to queue it for a
quarantined host, for a host in audit (read-only) mode, or while maintenance mode
is on.

> **Lock-out warning.** Raw firewall edits can lock you out of a host (e.g.
> dropping your own SSH rule). Review rules before deleting, and prefer keeping
> an out-of-band path (console/IPMI) for recovery.

## fail2ban

The second table lists each host's fail2ban jails and how many IPs they have
banned. A host without fail2ban shows **n/a**, and so does one where the agent
cannot reach the fail2ban socket. The containerized agent is one of those, because
it has no access to the host's fail2ban socket. The agent reports up to 50 jails
per host and up to 200 banned addresses per jail.

Click **Manage** to:

- **Ban IP** beside a jail bans an IPv4/IPv6 address in it, and **Unban** beside a
  banned address lifts that ban.
- **Start** or **Stop** a jail (both ask you to confirm).

Like firewall edits, each action is queued as a host command, applies on the
host's next check-in and is recorded in the audit log.

When fail2ban bans a new address, the host raises a `fail2ban_ban` event (medium
severity, "fail2ban banned a new IP address on a host" in **Settings →
Notifications**). The new addresses of one check-in are grouped into one event,
and a host's first report raises nothing.

## Permissions & safety

- **Viewing** firewall and fail2ban posture needs any signed-in role. A role that
  is limited to some hosts sees only those hosts.
- **Editing** (rules, bans, jails) requires the **`command`** permission for the
  target host — a viewer cannot make changes, and administrators always have it.
  A role limited to groups, tags or sites can edit only hosts in its scope.
- Rule specs and references are **strictly validated server-side**, so a rule
  field can never inject a second shell command. A spec you *type* accepts only
  letters, digits, spaces and `_ . : / = , @ % + -`, up to 400 characters, so no
  quotes, semicolons, pipes, braces or `$`. An iptables *delete* reference is the
  host's own `iptables -S` line, so quoted comments
  (`-m comment --comment "kube-proxy service portals"`) and `!` negations are
  kept intact and every argument is shell-quoted before the command runs.
- A firewall edit is a command like any other. It is parked for a second
  administrator when **Settings → Security → Change approval** is on and **Run
  command** is among the actions that need approval, and quarantine, audit mode
  and maintenance mode refuse it as they refuse any command.


## Appliance configuration archive

RemotePower can keep a versioned copy of each **RouterOS** and **OPNsense**
host's running configuration — the RANCID/Oxidized job, done from the
appliance integrations you already configured.

Switch it on under **Settings → Security → Appliance config archive**. It is
off by default: archiving authenticates to every appliance in the fleet and
stores its full configuration, which may embed secrets.

- Runs **daily**, keeps the last **10 revisions per host**, and raises
  **`netconfig_changed`** when a config differs from the last archived copy.
  Quarantined hosts are skipped, and an appliance that does not answer is tried
  again at the next daily run.
- An **identical** config is not archived again — only the "last verified"
  timestamp moves, so a quiet host is distinguishable from a broken poll.
- The **first** archive of a host is a baseline and fires nothing; otherwise
  switching the feature on would alert on every appliance at once.
- Each appliance's drawer gets a **Configuration archive** panel: **Back up
  now**, **View** a revision, **Download** it, or **Diff** it against the one
  before. A manual backup stores a changed config as a new revision too, but only
  the daily run raises `netconfig_changed`.
- A config over **256 KB** is archived as a hash and size only (the panel marks
  it "hash only"). Change detection still works, but there is no body to view or
  diff — a *truncated* config in an archive looks complete and is not, which is
  worse than storing none.
- Reading the archive list needs any signed-in role; reading or downloading a
  configuration **body**, and running a backup, are admin-only.

`GET|POST /api/devices/{id}/netconfig`,
`GET /api/devices/{id}/netconfig/{revision}[?format=download|diff&against=…]`
