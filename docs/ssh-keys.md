# SSH key audit

**Where to find it:** **Security → SSH Keys**. The page lists every entry of every
`authorized_keys` file that the fleet has reported. To fill it, collect the host
configuration of your hosts first (see below).

SSH keys outlive the people who made them. A key for a contractor, an old laptop or a
retired job stays valid until someone removes it, and a key that sits on thirty hosts is
thirty doors that share a lock. This page shows every key in one table, with the fingerprint
you can compare against what the owner has, and ranks the ones to deal with first.

## Where the keys come from

The agent does not send `authorized_keys` on a timer. The keys come from the **host
configuration** that the agent reports when you ask for it: **Collect all current** in a
host's configuration editor, **Collect all host configs** on the **Security → Drift** page,
or `remotepower-agent send_current_configs` on the host (see
[host-config.md](host-config.md)). Until a host has done that, it has no rows here, and the
page says *No authorized_keys collected yet*. Run the collection again to refresh the list:
the page shows the last keys each host reported.

Only Linux hosts report keys. The page shows the hosts you can see.

## The table

The columns are **Host**, **User**, **Type**, **Comment**, **Fingerprint**, **Hosts** and
**Action**. A line above the table counts the keys, the weak ones and the reused ones.

- **Fingerprint** is the OpenSSH `SHA256:` fingerprint, the same text that `ssh-keygen -lf`
  prints for the key.
- **Type** is the key type, such as `ssh-ed25519` or `ssh-rsa`. A **weak** type (`ssh-dss`
  and the old `rsa1`) is marked in colour. They are the legacy types that current OpenSSH no
  longer accepts by default.
- A line can start with options, such as `from="192.0.2.0/24"`, `command="/usr/bin/backup"`,
  `no-pty`, `restrict` or `cert-authority`. The page reads past them: the type, the comment and
  the fingerprint are those of the key, and the options show when you point at the comment. A key
  with `cert-authority` vouches for other keys, so look at who holds it. Comment lines and blank
  lines of the file are not keys and are not listed.
- **Hosts** counts the hosts that hold the same key. A key on more than one host is a
  button: press it to narrow the table to that fingerprint and see every host, press **Show
  all keys** to come back.
- The table puts the weak keys first, then the keys on the most hosts, then it sorts by
  host and user. Click a column heading to sort another way.

## Revoke a key

**Revoke** on a row removes that key from that user's `authorized_keys` on that host. The
change is queued as a host command, applies on the host's next check-in and is written to
the audit log as `host_user_action`. It needs the `ssh` permission on the host, which
administrators always have.
If the host is quarantined, in audit (read-only) mode or the server is in maintenance mode,
the request is refused. With [change approval](approvals.md) on and **Run command** in the
list, it waits for a second administrator.

Revoking does not touch the same key on other hosts. Use the **Hosts** button to work through
them one by one. Make sure the account has another way in before you remove its last key.

## The alert

When a collection brings a key that was not in the last one, the server raises the **SSH
Key Added to Host** event (`ssh_key_added`, severity high), once for each new key, with the
host, the user and the fingerprint. The first collection of a host sets the baseline and
raises nothing, so the keys a host already has are not announced. A key that appears after
that is, and so are the keys of a user who first shows up in a later collection. Send the event to the places you watch under
**Settings → Notifications**. It comes from the same collection: if you never collect, you
never get it.

## API

`GET /api/ssh-keys` returns `keys` (one row per key with `device_id`, `device`, `user`,
`type`, `comment`, `options`, `cert_authority`, `fingerprint`, `weak` and `hosts`), and the
counts `count`, `weak` and `reused`. Any signed-in role can read it, for the hosts it can see. Revoking is
`POST /api/devices/{id}/user-action` with `{"action": "revokekey", "username": "...",
"fingerprint": "SHA256:..."}`.

---

[← Back to docs index](README.md)
