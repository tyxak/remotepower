# Script library

**Where to find it:** **Automation → Scripts**. You run a saved script from the host
drawer (**Run script**), from the batch bar of the **Hosts** page (**Run script**), from a
[rollout](rollouts.md) or from a [scheduled job](schedule.md) (**Run script…** in its
command picker). An AI host can run one through the MCP `run_saved_script` tool, see
[mcp.md](mcp.md).

Multi-line shell scripts, kept separate from the single-line
[Command Library](command-library.md). Lint with `bash -n` and a dangerous-command sweep
before they leave the dashboard; run on a single host from the host drawer, or on a
multi-select batch from the action bar.

## Why a separate page

The Command Library is for one-liners you pick from the exec modal:
`systemctl status nginx`, `apt-get clean`, `ip a`. Scripts have a different shape:

- **Multi-line.** Up to 65,536 characters of body; a longer body is refused when you
  save, with the limit in the answer. Same execution path as `exec:` — the script body becomes `exec:<body>` when
  queued — so the agent doesn't need any new capability.
- **Validated.** `bash -n` syntax check + a regex sweep for dangerous
  patterns. Both run on save and on demand via the Dry-run button.
- **Audited differently.** Snippets are usually trivial; scripts are
  often runbooks. Every create, update, delete and dispatch writes an
  audit log entry.
- **Multi-select-friendly.** The batch action bar's "Run script" button
  fans the same script out to every selected host with a single click
  and a single audit-log entry.

## Where a script runs

A run queues the body as an `exec:` command, so a script runs the way a command typed
into **Run command** runs, with the same timeout and the same limits.

- On a **Linux** or **macOS** host the agent hands the body to the host's `/bin/sh -c`,
  as the user the agent runs as (root by default). The `#!` line is a comment, so the body
  is not run by bash unless `/bin/sh` is bash. On Debian and Ubuntu `/bin/sh` is dash,
  which has no arrays or `[[ ]]`. A script that needs bash can hand its body to bash itself
  (`bash <<'EOF'` … `EOF`).
- On a **Windows** host the agent runs an `exec:` body in PowerShell, so a shell script
  does nothing useful there. A run skips a Windows host and says so in the job (*Skipped:
  not a Linux host*), and queues the other hosts of the batch. A schedule, an automation
  rule, a rollout and the AI and MCP tools leave a Windows host out the same way: a
  schedule for one is refused when you make it, a rule's attempt is recorded as
  suppressed, and a ring of a rollout says how many Windows hosts it left out.
- An **agentless** host is skipped.
- The agent stops a command after 300 seconds and returns at most 32 KB of its output.
  The batch status window shows the first 8 KiB of it.

## Storage

```
/var/lib/remotepower/scripts.json
```

On the JSON backend this is a single file; on SQLite and PostgreSQL the same
document lives in the database. Shape:

```json
{
 "scripts": [
 {
 "id": "a1b2c3d4e5f6",
 "name": "rotate-nginx-logs",
 "description": "Move /var/log/nginx/*.gz to backup mount",
 "body": "#!/usr/bin/env bash\nset -euo pipefail\n…",
 "created": 1715000000,
 "updated": 1715100000,
 "created_by": "alice",
 "last_lint": {
 "ok": true,
 "syntax_error": null,
 "dangerous": []
 }
 }
 ]
}
```

Limits (`api.py`):

| | |
|---|---|
| Max scripts per server | 500 |
| Max name length | 80 characters (cut when longer) |
| Max description length | 512 characters (cut when longer) |
| Max body length | 65,536 characters (a longer body is refused, not cut) |
| Max hosts in one run | 100 (a longer list is refused, not cut) |

## API

All endpoints require an authenticated session or API key. Creating, changing and
deleting a script, and a dry run, need the **admin** role. Running a script needs the
`command` permission on every target host.

### `GET /api/scripts`

List scripts. Body is omitted to keep the response small on fleets with
long scripts.

```json
[
 {
 "id": "a1b2c3d4e5f6",
 "name": "rotate-nginx-logs",
 "description": "Move /var/log/nginx/*.gz to backup mount",
 "created": 1715000000,
 "updated": 1715100000,
 "created_by": "alice",
 "body_len": 412,
 "dangerous": false,
 "unowned": false
 }
]
```

### `GET /api/scripts/<id>`

Returns the full record, including `body` and `last_lint`. The body goes to an administrator and to a role that may run scripts (the
`command` or the `script` permission). Any other role gets the record with `body` empty and `redacted: true`.

### `POST /api/scripts`

Create. Admin only.

```json
{
 "name": "rotate-nginx-logs",
 "description": "Optional",
 "body": "#!/usr/bin/env bash\nset -e\n…"
}
```

Server returns `201 Created` with `{"ok": true, "script": {…}, "lint": {…}}`: the new
record and its lint result. The save is refused when `name` or `body` is empty (a body
counts as empty after control characters other than `\t` and `\n` are removed) or when
the library already holds 500 scripts, or when the `body` is longer than the limit
(`400`, with the limit in the answer). A longer `name` or `description` is cut to the
limits above.

### `PUT /api/scripts/<id>`

Update. Admin only. Partial: send only the fields you want to change.
If `body` changes, `last_lint` is recomputed.

### `DELETE /api/scripts/<id>`

Delete. Admin only. Audit-logged.

### `POST /api/scripts/<id>/dry-run`

Re-run `bash -n` + the dangerous-command sweep and persist the result
on the record. Admin only. Idempotent.

```json
{
 "ok": true,
 "lint": {
 "ok": true,
 "syntax_error": null,
 "dangerous": []
 }
}
```

Possible `syntax_error` values:

- `null` — clean
- A bash error message (truncated to 2000 chars)
- `"bash -n timed out after 5s"`
- `"__skipped__"` — bash isn't installed on the *server*. The dashboard
 shows an amber "syntax check skipped" banner; the script will still
 run on the agent, which has its own shell.

### `POST /api/exec/batch`

Run a saved script. Needs the `command` permission on every target host.

```json
{
 "script_id": "a1b2c3d4e5f6",
 "device_ids": ["dev-abc123", "dev-def456"],
 "confirm_dangerous": false
}
```

Name the targets with `device_ids` (a list of up to 100), `tag` or `group`. Add
`"confirm_dangerous": true` when the lint found dangerous patterns, and `reason` and
`ticket_ref` for the approver when change approval parks the run. The answer is `202`
with `job_id`, `queued`, `total`, `per_device` and, when hosts wait for approval,
`approval_required` and `parked`. The call is refused with `400` for a script with a
syntax error, a dangerous script without the flag, more than 100 targets or no valid
target, and with `404` for an unknown script.

`GET /api/exec/batch/<job_id>` returns the job with a status and the output for each
host, and `GET /api/exec/batch` lists the recent jobs (they also show in the activity
list of **Patching → Rollouts**).

## Dry run: what gets checked

### `bash -n`

The script body is piped into `bash -n` via stdin (5 s timeout). Catches:

- Unterminated quotes / heredocs
- Missing `fi` / `done` / `esac`
- Mismatched braces
- Other syntactic errors that would fail at parse time

It does **not** catch runtime issues (undefined variables, missing
binaries, permission errors, network failures). For that, set
`set -euo pipefail` at the top of every script that runs under bash and let it fail loud
on the agent.

The check uses bash, and the agent runs the body with the host's `/bin/sh`. A script that
passes `bash -n` can still fail on a host whose `/bin/sh` is not bash (see
[Where a script runs](#where-a-script-runs)).

### Dangerous-command sweep

13 regex patterns flag common foot-guns. The full list lives in
`_DANGEROUS_PATTERNS` in `api.py`; the current set is:

| Pattern | Example match |
|---|---|
| `rm -rf /` | `rm -rf /` |
| `rm -rf /*` | `rm -rf /*` |
| `rm --no-preserve-root /` | `rm -rf --no-preserve-root /` |
| Fork bomb | `:(){:\|:& };:` |
| `dd` to block device | `dd if=/dev/zero of=/dev/sda` |
| `mkfs` against raw device | `mkfs.ext4 /dev/sdb1` |
| `chmod` against `/` | `chmod -R 777 /` |
| `chown -R` against `/` | `chown -R alice:alice /` |
| Redirect to block device | `cat foo > /dev/sda` |
| `shred` against block device | `shred /dev/sdb` |
| `curl … \| bash` | `curl https://example.com/install.sh \| bash` |
| `wget … \| bash` | `wget -O - https://… \| bash` |
| Touches `/etc/shadow` | reads or writes `/etc/shadow` |

False positives are **acceptable**. The lint is a confirmation prompt,
not a block. `echo "rm -rf / is bad"` will flag — that's the regex
doing its job, the operator can override at dispatch time with
`confirm_dangerous: true`.

### What dry-run does **not** do

- It doesn't sandbox-execute the script.
- It doesn't validate `set -euo pipefail` is present (recommended but
 not required).
- It doesn't check that commands referenced in the script actually exist
 on the target hosts — that's the host's responsibility.

## UI

### Scripts page

**Automation → Scripts**. Lists every saved script with a
filter box, name, description, size, last-updated, and a `DANGER`
badge in the **Flags** column if any dangerous patterns were detected on last lint.
Click a column heading to sort.

Each row has:

- **Edit** — opens the editor modal with the full body + last lint
 result.
- **Duplicate** — opens the editor as a new script with this one's body, so saving
 makes a copy and leaves the original alone.
- **Dry run** — re-runs lint and toasts the result. Updates the row's
 badge.
- **Delete** — hides the row and shows an **Undo** toast. The script is removed when
 the toast closes.

The header has a **New script** button which opens the editor with a
shebang + `set -euo pipefail` skeleton pre-filled. The editor has **Dry run** and
**Save**; **Dry run** on a script you have not saved yet saves it first. The editor keeps
an unsaved draft in your browser and offers **Restore draft** when you open the script
again.

### Run modal

Two entry points:

- Host drawer → **Run script**
- Batch action bar → **Run script** (only visible when hosts are
 selected)

Both open the same modal. Pick a script from the dropdown; if it has
dangerous patterns the consent checkbox appears. Click **Queue**. A script with a
syntax error is refused at this point, so fix it or run **Dry run** again first.

The modal closes immediately and a batch-job status modal opens that
polls `/api/exec/batch/<id>` every 10 s. Output appears per-host as
each agent's next heartbeat returns it.

### Batch-job status modal

One row per target host showing:

- Name
- Status pill (`pending`, `rc=0`, `rc=1`, or a reason if skipped:
 `not_found`, `agentless`, `approval_required`, `quarantined`, `audit_mode`,
 `queue_full` or `unsupported`)
- For completed hosts: the script output (the first 8 KiB of it) and the
 finished-at timestamp

Polling stops automatically once every queued host has returned
output. A job is kept for 1 hour; after that its status is gone. **Refresh** reads it now,
and **Close** stops polling.

## Staged rollouts & one-click rollback

When you roll a script out in stages, you can attach a **rollback script** to the
rollout. After it completes, a **Rollback** button appears on the rollout card;
clicking it queues the rollback script on every host the original rollout
reached, so a bad change can be reverted fleet-wide in one click. Rollouts can also
be **health-gated** (opt-in): a canary batch that trips a health check auto-halts
the rollout (`rollout_halted`) before it reaches the rest of the fleet. See
[rollouts.md](rollouts.md).

A script run from the library has no timeout box. The agent stops it after 300 seconds,
so start long work in the background and let the script return. The `exec:to=<seconds>:`
prefix (1 to 3,600 seconds) that **Run command** can add is described in
[agent-commands.md](agent-commands.md).

A scheduled job can run a saved script too. If the script has been deleted by then, that
run is skipped and the job stays. The lint's confirmation and its syntax refusal apply to a
run from the page or from `POST /api/exec/batch`, not to a scheduled firing.

## Security

- **Admin-only** for every change to the library and for dry-run. Any signed-in user can
  list scripts. The body goes to an administrator and to a role that may run scripts; the
  viewer, auditor, finance and MCP roles read the record without it. Keep credentials out of
  a script body all the same: anyone who may run it may read it.
  **Running** a script needs the `command` permission on every target host (an admin
  always has it), within the role's host scope.
- **Tenants.** With multi-tenancy on, a script belongs to the tenant of the admin who saved
  it, and only that tenant sees it. A script saved by the platform operator, or one whose
  author has gone, has no tenant: it belongs to the operator organisation, so only the users of
  the default tenant see and use it, and the list marks it `unowned`. A tenant's users get "not
  found" for it everywhere: the list, the script itself, a run, a schedule, a rollout, the
  assistant's executor catalog and the MCP tool. A schedule or a rollout that a tenant made
  with such a script before 8.0.2 keeps running it until you delete it. A custom (check)
  script that is assigned to no host follows the same rule, by the tenant that created it (for
  one made before 8.0.2, by the tenant of its author).
  **Duplicate** makes a copy that belongs to the tenant of the admin who duplicates it.
- **Change approval parks a library run** when **Run command** is among the actions
  that require approval (**Settings → Security**). Each host the run was meant for
  waits for a second admin, the same as for a command typed into **Run command**,
  and the Confirmations page shows `run script "<name>"`. The run is also refused
  on a quarantined or audit-mode host and while the server is in maintenance mode.
- **No shell interpolation** of the script body. It goes unchanged into
  the agent's `exec:` channel, which runs it through `subprocess.run(…,
  shell=True)` on the agent. That's the same execution surface the
  one-liner exec uses.
- **64 KB body cap** — keeps a queued script bounded so script content
  can't blow up the command queue.
- **Control characters stripped** from the body on save (everything
  below ASCII 0x20 except `\t` and `\n`, so a carriage return goes too). Defends against
  agents that log bodies to a terminal naïvely.
- **Audit log entry** on every create / update / delete / batch dispatch
  (`script_create`, `script_update`, `script_delete`, `script_batch_exec`).

A host's command allowlist does not apply to scripts. The
existing exec allowlist matches exact one-liners; arbitrary script
bodies wouldn't match. If you need a host that can't run scripts,
keep the `command` permission, and the admin role, away from that host's scope.

## Examples

### Save a runbook from the CLI

```bash
curl -X POST https://rp.example.com/api/scripts \
 -H "Authorization: Bearer $API_KEY" \
 -H "Content-Type: application/json" \
 -d '{
 "name": "rotate-nginx-logs",
 "description": "Move /var/log/nginx/*.gz to /mnt/backup",
 "body": "#!/usr/bin/env bash\nset -euo pipefail\nfind /var/log/nginx -name \"*.gz\" -mtime +7 -exec mv {} /mnt/backup/ \\;\n"
 }'
```

### Dispatch via API

```bash
# Get the script ID
SCRIPT_ID=$(curl -s -H "Authorization: Bearer $API_KEY" \
 https://rp.example.com/api/scripts | jq -r '.[0].id')

# Run on a tag
curl -X POST https://rp.example.com/api/exec/batch \
 -H "Authorization: Bearer $API_KEY" \
 -H "Content-Type: application/json" \
 -d "{
 \"script_id\": \"$SCRIPT_ID\",
 \"tag\": \"web\"
 }"
```

### Poll for results

```bash
JOB_ID="..." # from the previous response
curl -s -H "Authorization: Bearer $API_KEY" \
 https://rp.example.com/api/exec/batch/$JOB_ID | jq .
```

## AI integration

The script editor has three buttons across the top of the
textarea when AI is configured (see [ai.md](ai.md)):

### Generate from prompt

Opens a prompt for a natural-language description. The model
returns a complete bash script (starting with `#!/usr/bin/env bash`
and `set -euo pipefail`). Click **Insert into editor** in the
result modal to drop it into the textarea. Any markdown code
fences are stripped automatically — the script will still be
linted with `bash -n` and checked against the dangerous-pattern
detector when you save it.

The system prompt tells the model not to wrap the output in
markdown fences. If a model includes them anyway (some do), the
client strips them before insertion — but if the output looks off,
you'll see it before save.

### Explain

Sends the current script body to the model and returns a
step-by-step walkthrough plus any missing safety nets (no
`set -euo pipefail`, missing error handling, unguarded
assumptions). Useful when inheriting a script and trying to
understand what it actually does before running it.

### Audit for risks

Like Explain but focused on security: destructive commands without
confirmation, command injection vectors, missing input validation,
race conditions, secrets in plaintext, supply-chain risks
(`curl|bash`), and overly broad permissions. Returns a numbered
list of findings ordered by severity, each citing the specific
line.

This is **complementary to** the regex-based dangerous-pattern
detector — the regex catches well-known patterns (rm -rf /, fork
bomb, dd, curl|bash, etc.) deterministically and asks you to confirm before a run. The AI
audit catches context-dependent risks the regex can't see (e.g. an `eval` taking input
from a variable that's set from a URL parameter) but is advisory —
findings don't block saving or running the script.

The standard rule applies: AI-generated and AI-audited scripts go
through the same dry-run + dangerous-pattern detection as any
other script. There is no "AI-trusted" bypass path.

### What gets sent

- **Generate**: just your prompt text.
- **Explain / Audit**: the full script body.

All three go through the same privacy redaction as every other
 button — by default, hostnames and IPs are stripped before
leaving the building. See [ai.md](ai.md#privacy-toggles) for the
full toggle list.
