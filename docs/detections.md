# Detections

**Detections** are rules that look at what a host does, not at what a threat is called. A signature exists only after somebody has seen the attack. A shell that holds a connection to the Internet, a database that calls an address it never used, or a new open port that a stranger is already using shows the same way whatever exploit started it, so these rules can catch an attack nobody has named yet. They also look again at old connections when Threat Intel learns something new.

They collect nothing of their own. Every five minutes a sweep reads three things the server already has, and raises an alert for each finding:

- the **Traffic** samples of your Linux hosts (the connections each one holds and the addresses it has used);
- the **activity feed** (Recent Activity on Home: a new SSH key, a new open port, a burst of failed logins, a login from a new address), the last 24 hours of it;
- what **Threat Intel** knows about an address.

## Turn it on

Detections is off by default, because it raises alerts.

1. Open **Settings → Advanced → Optional modules** and tick **Detections**. Tick **Traffic** too: five of the six rules read it, and without it only the password-guessing rule can find anything.
2. Save. The first sweep runs within five minutes.
3. Open **Security → Threat Intel → Detections**.

Untick it to stop. The sweep stops, the tab disappears and the Detections API answers 404. Findings already stored stay until you turn the module on again or delete the host.

## The rules

| Rule | What it finds | Severity |
|---|---|---|
| A shell or network tool talks to the Internet | `bash`, `sh`, `dash`, `zsh` or another shell holds an established connection of its own to a public address, or `nc`, `ncat`, `netcat`, `socat` or `telnet` does. That is how a reverse shell looks. | High for a shell, medium for a network tool |
| A database or SSH server connects to a new address | A database, a cache, mail storage or `sshd` calls a public address the host never used before, after the host's first hour. | Medium |
| A host calls an address Threat Intel marks as bad | A host is connected to an address that scores 75 or more at Threat Intel, or that attacked you in the last 14 days. The rule also looks again at every address the host called earlier, so an address that turns bad later is found too. | High while connected, medium for an earlier call |
| A way back in, then a new destination | A new SSH key, an account with no password or a changed firewall, followed within two hours by the host's first connection to a new public address. | High |
| Password guessing, then a login from a new address | A burst of failed logins, followed within an hour by a first login from a new address. | High, critical when the address that guessed is the address that got in |
| A new open port is already used from the Internet | A port that opened in the last six hours already has a public address connected to it. | Medium |

How the rules decide:

- **Called** means the host started the connection. A server is visited by scanners all day, and the brute-force alerts already name them, so a visitor is not counted as a call.
- **New** has the same meaning as on the Traffic tab: the first hour a host reports is its baseline, and after that an address the host first used in the last 24 hours is new.
- **A busy host.** The agent sends the 100 busiest rows of a sample, and a reverse shell moves few bytes. The agent also sends, in a list of its own (up to 100 rows), the rows these rules read that are not among the busiest: a shell, a network tool, a database or a mail service calling out, an address it first saw in the last day, and the visitors of a port it first saw listening in the last day. A host with hundreds of busy connections is judged on them as well. What was there when sampling started is not new, so a restart flags nothing.
- **Public** means an address that is routed on the Internet. Private networks, a carrier's shared address range, link-local, loopback and multicast addresses are not.
- **Marked as bad** means an address on the Threat Intel **Attackers** list: one that has attacked a host here, your edge or a honeypot. It counts when its score (the higher of the AbuseIPDB and SniffCat scores) is at or over the line, or when it last attacked within the number of days you set. An address nobody has seen attack is not on the list, so a high score somewhere else does not make it bad.
- Programs that fetch updates and the time (`apt`, `dnf`, `pacman`, `chronyd` and a few more) do not count as a new destination after a way back in: they reach a new mirror most days.
- Web servers, PHP, DNS and FTP are not in the second rule. They call new addresses every week (certificate checks, upstream calls, recursion).

## What you see

- **Summary.** The number of findings, how many are critical, high and medium, and when the last sweep ran.
- **Findings.** One line for each finding of the last sweep: severity, host, rule, what was found, the address and when the alert was raised. The page lists up to 200 lines, the worst first, and the summary counts them all. A host lists its five worst. A finding stays listed while it is true, and drops off when it is not. The last column is empty for a finding that has no alert: an unmonitored host, or one held back by the limits under [Alerts](#alerts). Select a host to open its host drawer. Type in the box to filter, and select a column heading to sort.
- **Rules.** Each rule with what it means, what it reads and its settings.

A host you marked as unmonitored shows its findings, flagged, and raises no alert.

## Where else you see them

- **The host drawer.** It has a **Detections** section with that host's findings, when it has any.
- **Data Explorer.** The `detections` entity has one row for each finding: [data-explorer.md](data-explorer.md).
- **Fleet Query.** The **Detection** field finds the hosts with a finding whose rule, sentence, address, program or severity contains your text: [fleet-query.md](fleet-query.md).
- **Risk score.** A critical finding scores twice and a high one once, capped. A medium one does not score: [risk.md](risk.md).
- **Compliance.** A detection alert inside the compliance lookback (30 days by default) fails the intrusion control, with the hosts named in its evidence: [compliance.md](compliance.md).
- **Fleet report.** The **Threats & remote access** section counts the hosts with a finding and the findings by severity: [reports.md](reports.md).
- **AI advisors.** They are told when a host has a serious (critical or high) finding, with the rule titles. The assistant's fleet knowledge lists a host's rule titles and severities and never an address, a port, a program or the sentence of a finding.

All of them read only while the module is on, and only for the hosts you can see. Compliance is the one exception to the first part: it reads the alerts that were raised, so a detection alert keeps failing the control until it leaves the lookback window, even after you switch the module off.

## Alerts

Each finding raises one **Detection** alert, in the severity the rule found, with the host, the rule, the address, the port and the program. It works like any other alert: acknowledge it, resolve it, mute it, route it to a channel or put the host in maintenance. In **Settings → Alerting → Channel routing** the event sits under its own kind, **Detections**, and **Settings → Notifications → Per-event toggles** has a toggle for it.

A finding is raised once, and again after a repeat interval while it is still true: six hours for a connection, a day for a new destination, a week for an address that turned bad later. A way back in or a login raises once. The same host, rule, address, port and program is one alert, not a new one each time. A host raises at most five alerts in one sweep and the whole fleet at most a hundred, the worst first; the rest follow with the next sweep, so one address that turns bad cannot flood your inbox. A sixth finding on one host still gets its alert, in a later sweep, although the page lists only five lines for a host.

## Change a rule

Switch a rule off, or change its limits:

| Rule | Setting | Default | Range |
|---|---|---|---|
| A host calls an address Threat Intel marks as bad | Lowest score that counts | 75 | 1 to 100 |
| A host calls an address Threat Intel marks as bad | Days an attack counts | 14 | 1 to 90 |
| A way back in, then a new destination | Hours between the two | 2 | 1 to 24 |
| Password guessing, then a login from a new address | Hours between the two | 1 | 1 to 24 |
| A new open port is already used from the Internet | Hours after the port opened | 6 | 1 to 48 |

Only the platform operator changes the rules, because they belong to the installation, not to an organisation. Everyone else reads them.

## What it does not do

- It reads the Traffic samples: one every 60 seconds by default, which you can set from 30 to 3,600 in the **Watch list** card of the Traffic tab. A connection that opens and closes between two samples is not seen, and only TCP connections are read.
- It reads only Linux hosts. The connection samples and the login sources both come from the Linux agent, so a Windows or macOS host has no finding. Agentless and decommissioned hosts are not read either.
- A host remembers the 300 public addresses it used most recently for the first time. The look back at old connections reaches only those.
- The activity feed keeps the newest 1,000 events. If your fleet makes more than that inside the time a rule looks back, the older event is gone and the rule cannot pair it with the newer one.
- It does not look for a rhythm in connections (beaconing), for a sudden change in volume, or for a chain of steps across hosts.
- It does not block anything. It tells you.

## API

| Request | Answer |
|---|---|
| `GET /api/detections` | The rules with their settings, the findings of the last sweep for the hosts you can see (up to 200, the worst first), the total and the counts. `?host=<host id>` narrows the findings to one host. Any signed-in role. |
| `POST /api/detections/rules` | Body `{"rules": {"<rule id>": {"enabled": false, "min_score": 90}}}`. The platform operator only. A body with an unknown rule or setting, or a value out of range, is refused whole. A change is audit-logged as `detections_rules_set`. |

Both answer 404 while the module is off. The rule ids are `interpreter_egress`, `service_new_destination`, `known_bad_contact`, `persistence_then_egress`, `bruteforce_then_login` and `exposed_port_in_use`.
