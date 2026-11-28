# Users and roles

**Where to find it:** **Admin → Users**. The page has three sections: **Accounts**,
**Custom roles** and **Timesheet watchers**. Only administrators can change anything
here.

An account is a person who signs in to the dashboard. Its **role** decides what the
person can see and do. For automated callers use an API key instead (**Admin → API
Keys**, see [api.md](api.md)): a key has a role of its own, and one more that an account
cannot hold.

## Roles

| Role | What it can do |
|---|---|
| **admin** | Everything: run commands, change settings, manage accounts, keys and roles. |
| **viewer** | Read everything it can see. It cannot queue a command, change a setting or open the API keys. |
| **auditor** | Read-only like a viewer, and it can also read the audit log, the evidence pack and the security posture. It runs nothing. |
| **finance** | Read-only like a viewer, and it can also read and export the billing pages: worksheet, invoices and rates. It runs nothing. |
| **mcp** | For API keys that an AI host uses. It is read-only plus a short list of write tools. An account cannot hold it. See [mcp.md](mcp.md). |
| a **custom role** | The actions you tick, on the hosts you choose. See below. |

Only the **admin** role can change settings, accounts, keys and roles. A custom role
never counts as admin, however many actions it holds.

## Accounts

The table lists each account with its **Username**, when it was **Created**, its
**Role**, its **MFA** and its **Source**. Type in the filter box to search by user name
or role.

- **MFA** shows **passkey**, **TOTP** or **none**. People set it up themselves under
  **My Account → Security** (see [my-account.md](my-account.md)). To make it
  mandatory for some roles, use **Settings → Security → Account guardrails**.
- **Source** shows **local** for an account with a password stored here, and **oidc**,
  **saml** or **scim** for an account that came from a sign-in provider. A **disabled**
  badge marks an account that the provider has deactivated over SCIM, and that cannot
  sign in. Providers are set up under **Settings → Integrations**, see
  [sso.md](sso.md).
- The row buttons are **Change password**, **Edit role**, **Preview access** and
  **Delete**.

### Add user

**Add user** opens a dialog with a **Username**, a **Password** and a **Role**. The role
list holds admin, auditor, finance, viewer and each custom role.

- A user name is 2 to 32 characters: letters, digits, `_` and `-`.
- The password has to satisfy the password policy (**Settings → Security → Account
  guardrails**). It can be up to 1,024 characters. Passwords longer than 72 bytes are
  refused.
- A new account has to choose a new password at its first sign-in. Give the person
  the first password over a private channel. The API accepts `must_change_password`
  set to `false` for an automated provisioner that sets a real password out of band.
- Creating an **admin** asks you to confirm your own password or a one-time code first
  (a "step-up", see [settings.md](settings.md)). An API key cannot do this.
- A tenant administrator creates accounts in their own tenant only.

### Change a role

**Edit role** opens a dialog with every role the account can hold: **admin**, **auditor**,
**finance**, **viewer** and your custom roles, with the account's own role selected. Choose another
one and **Save**. Changing an account to admin also asks for your password or a one-time code.
You cannot demote the last admin. The same change is
`PATCH /api/users/{name}` with `{"role": "..."}`.

### Change a password

**Change password** on your own row asks for your current password and the new one. On
the row of another account it needs a fresh confirmation of yours, and the person has to
choose a new password at their next sign-in. Either way the password policy applies, and
the audit log records `password_change` or `password_reset` without the password.

### Preview access

**Preview access** (the eye) opens a dialog that says what an account can do and see,
worked out by the same checks that refuse a request. It shows:

- whether the role can change settings, accounts and keys;
- whether it is read-only;
- what else it can read (the audit log, the evidence pack, the security posture,
  billing);
- the actions it can start and the ones it cannot;
- its scope, and how many of the hosts you can see it reaches, with the first fifteen
  names.

The eye on a custom role previews that role, and the dialog lets you switch to another
role. The API is `GET /api/access/preview?user=...` or `?role=...`.

### Delete an account

**Delete** removes an account after you confirm. You cannot delete your own account or
the last admin. The avatar and the open sessions go with it. Tickets, time entries and
audit entries that name the person stay, because they are business and evidence records.
[compliance.md](compliance.md) describes the data subject request that lists them.

## Custom roles

A custom role gives an account some actions on some hosts. **Add role** opens the
dialog:

- **Name** is 2 to 32 characters: lowercase letters, digits, `_` and `-`. The names
  of the built-in roles are taken: `admin`, `auditor`, `finance`, `viewer` and `mcp`. You cannot rename a
  role later.
- **Permissions** are the actions the role may take. Hover a tick box for the detail.

  | Permission | What it covers |
  |---|---|
  | `command` | Run shell commands, and firewall and backup-run actions |
  | `script` | Run saved scripts and Ansible playbooks |
  | `reboot` | Reboot a host |
  | `shutdown` | Shut a host down |
  | `patch` | Upgrade packages, update the agent, run SCAP scans |
  | `packages` | Install and uninstall packages |
  | `containers` | Start, stop and restart containers and compose stacks |
  | `services` | Manage watched systemd services |
  | `ssh` | Manage host accounts and SSH keys (add, lock, unlock and delete an account, add and revoke an authorised key). It also reaches hosts through the [SSH gateway](sshgw.md), because a role that can put a key on a host can already log in |
  | `sshgw` | Reach hosts through the [SSH gateway](sshgw.md) with your own key, and nothing else. Give this to a support role that only needs to connect: it cannot add or change an account or a key on any host |
  | `mitigate` | Run security investigate and remediate actions and antivirus scans |
  | `scan` | Run and schedule authorised security scans (the Pentest page) |

- **Scope** limits the role to **All hosts**, **Only these groups**, **Only these tags**
  or **Only these sites**. Type the group or tag names, or the site names or ids (see
  [Typing a site](sites.md#typing-a-site)), separated by commas (up to 100). A site that does not exist is refused, so create it first. A scoped
  role sees and acts on those hosts only, and a host outside the scope answers as if it
  did not exist.

A role with no permission ticked is read-only, like a viewer on the hosts in its scope.
You can keep up to 50 custom roles. The row buttons are the preview, **Edit** (the
permissions and the scope) and **Delete**. A role that an account still holds cannot be
deleted: move the accounts first.

An administrator whose API key has a host scope can only make roles and accounts that
reach inside that scope. It deletes, or ends the sessions of, only the accounts, keys and
roles that reach inside it, and it does not demote an administrator. It still moves any other
account into a role inside its scope. It gives a host only a group, tags and a site that its own
scope names, so a key limited to a group cannot tag hosts. Anything else answers 403
`beyond_key_scope`.

## Timesheet watchers

Everyone sees their own timesheet. A **watcher** is an account that may also read the
timesheet of another account or of a team (see [time-billing.md](time-billing.md)).
Choose the **Watcher**, choose **A user** or **A team** under **Can watch**, name the
user or the team and press **Add watcher**. A team is the free-text name each person
types under **My Account → Team** (see [my-account.md](my-account.md)), and a grant to a team
follows its members as they change. A
list below shows the grants, each with a remove button. An account cannot watch itself,
and admins and finance can already read everyone's timesheet.

## What the audit log records

`user_create`, `user_delete`, `user_role_update`, `password_change`, `password_reset`,
`role_create`, `role_update`, `role_delete`, `timesheet_watch_add` and
`timesheet_watch_delete`. See [audit-log.md](audit-log.md).

## API

- `GET /api/users` lists the accounts of the caller's own tenant. An administrator or the
  auditor role gets the whole row (role, second factor, last sign-in, source); any other
  signed-in role gets `username`, `team` and `disabled`, which is what a picker needs. `POST /api/users` creates one, `PATCH /api/users/{name}` changes its role and
  `DELETE /api/users/{name}` removes it. `POST /api/users/passwd` changes a password.
- `GET /api/roles` lists the built-in and custom roles. `POST /api/roles` creates one,
  `PUT /api/roles/{name}` replaces it and `DELETE /api/roles/{name}` removes it.
- `GET /api/timesheet/watchers` and `POST /api/timesheet/watchers` list and add grants,
  and `DELETE /api/timesheet/watchers/{id}` removes one.

---

[← Back to docs index](README.md)
