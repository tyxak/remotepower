# Software Policy

**Security → Software Policy** checks rules against **every host's installed-package
list**, so you can state what may and may not be installed across the fleet and see
who breaks the rules.

## Rule types

Add a rule at the bottom of the **Policy rules** card: pick a type, enter the package
name (and a minimum version for **min_version**, and tags if the rule should be scoped), and
click **Add rule**.

- **banned** is a package that **must not** be installed (for example `telnet` or
  `teamviewer`). A match is a violation.
- **required** is a package that **must** be present (for example `auditd`, or an EDR
  agent). A host without it is a violation.
- **min_version** is a package that must be installed **at or above** a version you
  enter. A host with an older version is a violation. A host that does not have the
  package at all is not a violation of this rule type, so pair it with a
  **required** rule if the package must exist.

On a Linux host, package names are matched exactly, as the host's package manager spells them
(`httpd` on Red Hat family hosts, `apache2` on Debian family hosts, so write one rule for each).

A Windows or macOS host reports the applications it has, under the titles a person reads (see
[Software inventory](patches.md#software-inventory)). For those hosts:

- Write the name as the **Software center** shows it. It is matched without regard to case, so a
  rule for `teamviewer` finds `TeamViewer`, and the whole name has to match.
- A version is read by the number it starts with, and the words after it come second: `14.38.33130`
  is above `14.9`, and `2.43.0.windows.1` is above `2.9` and below `2.100`. A version with no number
  in front, such as `Beta 3`, is below every version that has one, so a **min_version** rule flags it.
  An empty version is the lowest of all.
- A **required** rule with no tags is checked on Linux hosts only. It was written for the packages
  of a Linux distribution, and every Windows host would otherwise break `auditd` the day its agent
  started to send a list. To require an application on a Windows or macOS host, give the rule a
  tag that host carries. **banned** and **min_version** rules apply to every host that has a list.
- On a Mac, an application that only an account's own `Applications` folder holds does not meet a **required** rule: the
  person who owns that folder can put any bundle in it, so the rule is met by `/Applications` only. A **banned** rule still
  finds the application in either place. For a **min_version** rule, the copy in `/Applications` is the one that is judged
  when both folders hold the application.
- A list the agent says is **cut** (it ran out of its time reading the application folders, or the host has more than 5,000
  rows) cannot show that an application is absent. A **banned** or **min_version** rule that finds nothing in it is a
  violation with *not known* in the Found column and not a pass, and a **required** rule that finds nothing is a violation
  that says the list is cut. A whole list at the next send clears them. See
  [A list that is cut](patches.md#a-list-that-is-cut).
- The **Fix** button on a violation is not offered for them. It installs or removes the package by the
  name in the rule, and the name of a Windows or macOS application is a title, not a package id. A macOS host
  has no install or uninstall command at all, so remove or update the application on the host itself. On a
  Windows host you can install or remove software by its winget or Chocolatey id (see
  [Install & uninstall software](fleet-management.md#install--uninstall-software)).

Each rule can be **scoped to host tags** (comma-separated). A rule with tags applies
only to hosts that carry at least one of them, for example to require a package only on
`prod` servers. A rule with no tags applies to every host.

## How it works

- Rules are checked against the package list that agents already report, so no extra
  scan runs. A host is checked when it sends its list. The agent looks every 360 polls (about
  six hours at the default one-minute poll) and sends the list when it has changed, and it
  sends it whenever you click **Scan packages** for the host, changed or not. A Windows
  or macOS host sends the list of its applications the same way.
- When you save the rules, every host with a known package list is checked again
  straight away, so the **Current violations** table reflects the new rules at once.
- **Current violations** shows Host, Rule (the type), Package, Expected and Found, and you can
  filter by host or package. A violation of a Linux host has a **Fix** button, shown to
  administrators and to roles that hold an action permission. It queues an uninstall for a
  **banned** rule and an install for a **required** or **min_version** rule, which needs the
  `packages` permission, and a quarantined host is skipped. It queues the attempt and does not
  promise the outcome: if your repository has nothing new enough, the violation stays. Follow the
  job under Rollouts → Recent jobs.
- The **Software center** card below the violations lists every package installed across the fleet,
  with the versions in use and how many hosts run each. Use its filter box to find the name to put in a
  rule.
- The page adds a rule and removes a rule, and every change saves the whole list. To change a rule,
  remove it and add it again.
- You can keep up to 500 rules. A package name is cut at 128 characters, a version at 32, a note at 200,
  and a rule carries up to 20 tags of 48 characters. A **min_version** rule with no version never flags
  anything.

## Alerts

When a host starts breaking a rule, RemotePower raises `software_policy_violation`
(medium severity) once for that rule on that host. When the host stops breaking it,
`policy_compliant` closes the alert, so a fix clears itself, except when many rules change at once
(see below). Turn either one off under **Settings → Notifications → Per-event toggles**.

A host that changes many rules at once is told in a few events. When a list change breaks or
clears more than five rules, five of each are sent one by one, in the order of the rule ids, and
one event stands for the rest of the broken ones: one open alert for the host (`(more rules)`).
A summary event closes all of the host's policy alerts, and it is sent only when one list change
clears more than five rules and leaves the host breaking none. If a host recovers in smaller steps,
the `(more rules)` alert and the alert of any rule cleared past the first five stay open. Resolve
them by hand; the **Current violations** table is the truth. A host can cause 40 policy events an
hour. After that, one alert (`(held back)`) says the rest are held back, and nothing more is sent
for that host until the hour has passed. The **Current violations** table always shows everything
the host breaks now.

## Permissions

Everyone who is signed in can read the rules and see the violations on hosts they may
see. Saving the rules (the page adds and removes them, the API replaces the whole list) is
admin-only and is written to the audit log as `software_policy_save`, with the number of rules.

## API

| Method | Path | Notes |
|---|---|---|
| GET | `/api/software-policy` | The rule list. |
| POST | `/api/software-policy` | Admin. Replaces the whole list: `{"rules": [{"type", "package", "version"?, "tags"?, "note"?}]}`. Returns how many violations the new rules produce. |
| GET | `/api/software-policy/violations` | Current violations, limited to the hosts you may see. |

## Related

- Package **vulnerabilities** are on the [CVE Findings](cve.md) page. Software policy is
  about *presence and version*, not CVEs.
- To fix a violation, install or remove packages from the [Patch Report](patches.md), or
  push the change with [Rollouts](rollouts.md).
- SSH key hygiene is covered by the [SSH key audit](security.md).

## With multi-tenancy

There is one software policy, judged against the hosts of every tenant. With tenant isolation on, a tenant reads the policy and the violations on its own hosts, and only the platform operator can change the policy.
