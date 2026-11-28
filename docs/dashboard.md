# Dashboard

The **Dashboard** (the landing page, titled "Fleet at a glance") is a composable overview of
everything that needs your attention. Each widget links to the page behind it.

## What you see first

These are on by default:

- Four tiles: **Hosts online**, **Pending updates**, **Drift events** and **Critical CVEs**
  (plus an **Unread mail** tile once you show a mailbox monitor on the dashboard). They count
  monitored hosts only. A tile is green when all is well, amber when something needs a look and
  red for a critical CVE. A click opens the page behind it, except on the mail tile.
- **Upcoming**: the next three things within 45 days, from the shared [calendar](calendar.md),
  the [scheduled commands](schedule.md) and the [maintenance windows](maintenance.md). Anything
  that is running now comes first.
- **Alerts**: open alerts, and the ones you recently acknowledged.
- **Fleet health**: the 0–100 score explained in [health-score.md](health-score.md). The bar
  fills to the score, with a tick where "good" and "fair" begin. Under it are the critical,
  warning and info counts, a trend line of the last days and the six hosts with the lowest scores
  (a host at 100 is left out). Open a host to see what pulls its score down, and follow its link
  to the host's timeline.
- **Fleet heat map**: one cell per host, from green (healthy) to red (needs attention). Two choices in
  the card header change it. **Group by** cuts the grid into labelled blocks by group, site, OS, host
  type, agent version or status. **Colour by** colours the cells by the health score (the default),
  the worst open finding, the pending updates or the time since the last check-in. Every choice
  except the health score adds a legend. Both are remembered in the browser you use. A cell opens
  the host's timeline. The card stays hidden until two hosts have a score.
- **Needs attention** and **Recent activity**, side by side (see below).
- **Fleet roster**: up to 15 hosts with a 7-day status stripe, the worst first (offline hosts, then
  hosts with the most down days).
- **Quick links**: the cards from the [Links](links.md) page.
- **Ask AI**: a box under the grid. It sends your question to the [AI assistant](ai.md) with fleet
  context.

## Customising it

Click **Customize** (top right) to open the layout panel. There are over 70 widgets. Most of them
(offline hosts, pending updates, OS breakdown, disk-fill ETA, expiring certificates, backup jobs,
on-call, a post-it note and many more) start hidden.

- Use the **S / M / L** buttons to set a widget's width.
- Use the arrows to move a widget up or down, and the remove button to hide it.
- Choose a widget from **Add a widget** to show it.
- **Align** makes every widget on the dashboard medium wide. **Reset** asks, then restores the
  default layout.
- **Share** copies a layout code and **Import** applies one from a teammate.

The layout belongs to your account, so it follows you to another browser. Every change can be
undone with the arrows in the top bar. Two widgets (the checks roll-up and the disk-fill ETA)
are heavy, so the server only computes them while they are on your dashboard. A few widgets
depend on who you are: **VPN clients** shows for administrators and auditors, and **Security
news** shows for the platform operator only. Both say so on the card when you cannot read them.

The **Threat Intel** widget is small. It counts the addresses Threat Intel saw in the last 24
hours, how many of them were reported in that time, the blocks in force and the sources in
trouble (the hosts that have a log source in trouble and, for the platform operator, the edge
feeds that are), for the hosts you can see, and links to the page. It is off until you
add it, and the **Security** layout includes it. When nothing of Threat Intel is switched on it
says so.

## Layouts

A layout is a name and the widgets it shows. You start with one, **My layout**, which is the
dashboard you had before. Open **Customize → Layouts** to keep more: make a new one from a copy of
the layout you are looking at, from a ready-made one (Fleet overview, Security, Patching or
Capacity) or from an empty one, and give it a name. Once you have a named layout, a switcher
appears next to **Customize**, and your choice is remembered.

- Changes in the Customize panel go to the layout you are looking at and to no other. The undo
  arrows in the top bar work in the layout that was changed.
- **Rename** and **Delete** are there for the layouts you made, and deleting one can be undone.
  **My layout** can be neither renamed nor deleted.
- You can keep up to 8 layouts. A name is up to 40 characters and cannot repeat another layout's
  name (capitals do not count). All the layouts together have to fit in a few kilobytes (3,000
  characters) of your account's settings. The page tells you when one does not fit instead of
  losing it.
- **Reset** in a named layout gives it the default widgets.
- **Copy wall display link** (shown once you have a named layout) copies a link that opens the
  dashboard as a wall display and shows each layout in turn, 30 seconds each:
  `https://YOUR-SERVER/?kiosk=1&cycle=30&pages=home&sets=all`. The rotation is not saved to your
  account, and **Esc** leaves it.

## Reading it

- **Needs attention** shows the first ten of what the fleet raises right now: offline monitored
  hosts, critical CVE findings, the patch backlog, drift, mailbox alerts and many more kinds.
  The full list of what can appear is in [attention.md](attention.md), and **See all** opens the
  whole list on the Needs Attention page. The bell button on an item snoozes it for 24 hours, and
  it comes back by itself. Click the **×** on an item to ignore it for good. You can bring ignored
  items back under **Settings → Ignored items**.
- **Recent activity** is the fleet-event stream (host offline, drift detected, CVE found and so
  on). It shows the eight latest distinct events: a repeat of the same event for the same host
  and subject collapses into its newest entry. An entry opens the page or the host it belongs to.
  **Clear** hides everything up to now for your account; newer events still appear.
- **Fleet-wide note**: text you set under **Settings → General → Server identity** shows on the
  dashboard for everyone, for example a maintenance window.

Hosts you switched to unmonitored are left out of the tiles, the roster, alerting and the health
score. They still appear on the Hosts page.

If you choose the **Pilot** look (My Account → Appearance, see [my-account.md](my-account.md)), a
panel above the tiles shows the number of hosts online as a dot-matrix readout, next to one dot per
host (up to 1,500), grouped by host group. A dot is green for a healthy host, amber for a warning,
red for an offline host or a critical finding and an empty ring for an unmonitored host, and a
legend counts each. The readout takes the place of the **Hosts online** tile. It draws from the same figures as
the tiles and changes nothing else.

## Common tasks

| You want to | Do this |
| --- | --- |
| Put a number you check every morning on the front page | **Customize → Add a widget** and pick it, then resize it. |
| Give a teammate your layout | **Customize → Share**, send the code, and they use **Import**. |
| Undo a layout change | Use the undo arrow in the top bar. |
| Mute an alert from the dashboard | Add the **Alerts (ack / resolve)** widget; it has **Mute** and **Resolve** on each row. |
| Keep one dashboard for security and another for patching | **Customize → Layouts**, make a layout from **Security** or **Patching**, and switch between them at the top of the page. |
| Show the dashboard on a wall screen | Use the [Status Board](status-board.md), or copy the wall display link from **Customize → Layouts** to rotate through your layouts. |

## See also

[health-score.md](health-score.md), [attention.md](attention.md), [alerts.md](alerts.md),
[ux.md](ux.md), [my-account.md](my-account.md).
