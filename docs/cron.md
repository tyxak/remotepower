# Cron & timers

**Scheduling → Cron** views and manages a host's **crontabs** and **systemd
timers** directly from RemotePower. It works on Linux hosts: the Windows and
macOS agents have no crontab or timer support, and the queue refuses a cron
change for them.

## How it works

- Pick a host to see what its agent reports: the crontab of root and of every
  user with an ID of 1000 or higher, the entries of `/etc/crontab` and
  `/etc/cron.d` (shown read-only), and the systemd timers with their unit, what
  they activate and whether they failed. The last three hosts you used, in the
  host drawer or here, are offered as buttons under the search box. Without a
  host, `GET /api/cron` returns every host with its job and timer counts.
- **Save crontab** replaces the crontab of the user in the user box (root by
  default, up to 64 KB), and **Remove crontab** deletes it. Each timer row has
  **enable**, **disable**, **start** and **stop** buttons. Changes run through the
  **audited, permission-gated [command queue](agent-commands.md)**, so they reach
  the host on its next check-in.
- A **quarantined** host, a host whose agent is in **audit mode**, and every host
  while the server is in [maintenance mode](maintenance.md#maintenance-mode-is-something-else)
  refuse the change.

## Before you save

The page shows each crontab without its comment lines and blank lines. It shows
at most 100 lines per crontab and cuts a line at 512 characters. **Save crontab**
writes back exactly what is in the box, so a save drops the comments, and a
longer crontab or a longer line is saved cut. Edit such a crontab on the host
instead.

## Safety

- Crontab content travels base64-encoded. The agent writes it to a temp file,
  installs it with `crontab -u <user> <file>` and deletes the file. The content is
  **never assembled through a shell**, so there is no shell-injection surface.
- A user name must be lowercase letters, digits, `_` or `-`, start with a letter
  or `_`, and be at most 32 characters. A timer unit must end in `.timer`. The
  server and the agent both check this.
- Timer changes go through the same audited pipeline and run `systemctl`
  with an argument list, not a shell.

## Cron vs. the other schedulers

- **Cron & timers** — edit the *host's own* recurring jobs in place.
- **[Scheduled Commands](schedule.md)** — a command that RemotePower queues for a
  host at a time you choose, once or on a repeating schedule.
- **[Auto-patch](auto-patch.md)** — recurring package upgrades managed centrally.

## Permissions

Anyone signed in can view the page (within their host scope). Editing crontabs and
timers requires the **command** action permission (or admin); every change is
audit-logged.
