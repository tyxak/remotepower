# IaC Generator

**Where to find it:** **Automation → IaC Generator**. It needs an AI provider under
**Settings → AI assistant** (see [ai.md](ai.md)). Only administrators can use it.

The IaC Generator reads the live state of one host and has the AI assistant write it as
code you can keep in version control: **Terraform** (HCL), **Ansible** (YAML), **Pulumi**
(Python or TypeScript) or **cloud-init** (YAML). Use it to document a host that grew by
hand, to rebuild one, or to start a playbook from what is really installed.

It is a starting point. A model writes the code, so read it and test it on a spare host
before you rely on it.

This page is not the Terraform provider for RemotePower itself. That is
[terraform-api.md](terraform-api.md).

## Generate code

1. Pick a **Host**. The list shows whether each host is online.
2. Tick the **Categories** to collect. Nothing is ticked at first: a large host produces a
   large request, so start with the parts you need. **Select all** and **Deselect all**
   are there too. The page remembers your choice in this browser.
3. Choose the **Output format**.
4. Add **Extra instructions for the AI** if you want (up to 2,000 characters), such as "use
   variables for every address" or "split into one role per service".
5. Press **Generate IaC**.

The page asks the host's agent to collect the categories and waits for it. The agent does it
on its next check-in, so this takes up to about a minute, and the page gives up after three
minutes. Then the server builds the request, sends it to the AI provider and shows the
code.

The result has two tabs. **Generated code** shows the code, with **Copy** and **Download**
(the file ends in `.tf`, `.yml`, `.py` or `.ts`) and the number of tokens used. **AI
Conversation** shows the system prompt, the request and the model's full answer. The model is
asked to put its code between `<<<BEGIN_IAC>>>` and `<<<END_IAC>>>`. If it does not, the page
warns you that the output may hold reasoning text, and you can press **Re-run AI** to try
again on the data it already collected, without collecting twice. **{ } JSON** downloads
that data.

**Gather RAW JSON** collects the same data and downloads it without calling the AI. Use it to
see exactly what would leave the server, or to feed the state to another tool.

## Categories

| Category | What it holds |
|---|---|
| OS & identity | The operating system and the host's identity |
| Installed packages | The installed packages |
| Systemd services (enabled) | The enabled services |
| Local users, Groups | Accounts and groups with an ID of 1000 or higher |
| SSH authorized_keys | The keys of each account, which the model is told to turn into variables |
| Network configuration, Mounts (fstab) | Addresses, routes, config files and mounts |
| Containers (Docker/Podman) | Containers and their settings |
| Custom repos, Snaps, Kernel modules, Sysctl parameters | Repositories, snaps, persistent modules and non-default sysctl values |
| Firewall, Cron jobs | The firewall rules and the crontabs |
| TLS certificates | Paths only: certificate contents are never sent |
| System environment | Non-default environment settings |
| RemotePower-specific | Group, tags, scripts and the desired host configuration that RemotePower holds for the host |

The agent collects every category except **RemotePower-specific**, which the server reads
from its own records. The agent can do it on Linux hosts only. On a Windows or macOS host
you can generate only the **RemotePower-specific** category, and the page tells you so.

## What leaves the server

The data goes to the AI provider that you set up, so decide what you are willing to send.

- Before the request, the server masks the value of a container environment variable whose
  name contains `PASSWORD`, `SECRET`, `TOKEN`, `KEY`, `PASS`, `AUTH`, `CRED` or `PRIVATE`
  (`DB_PASSWORD=...` becomes `DB_PASSWORD=<REDACTED_BY_REMOTEPOWER>`). It reads each
  `NAME=value` string on its own. A whole file, such as an environment file or a crontab,
  is one string, and it is masked only when its first name is a secret name.
- The AI provider layer then always replaces bearer tokens, AWS access keys and long
  hexadecimal strings. It also replaces host names and IP addresses with placeholders such
  as `<HOST>` and `<IP>`, unless you allow them under **Settings → AI assistant → Privacy**.
  The generated code then holds the placeholders.
- Certificates are sent as paths, never as contents.

Because the masking is pattern-based, press **Gather RAW JSON** first when a host holds
secrets in files, read what it would send and leave out the categories that carry them (the
environment and cron categories are the usual ones).

The request is cut at 120,000 characters. A reply is limited to 8,000 tokens unless you change
the limits of the **IaC Generator** prompt under **Settings → AI assistant → Prompt
customization**, where you can also change its system prompt.

## API

- `POST /api/iac/request` with `device_id` and `categories` starts a collection and returns a
  `request_id`.
- `GET /api/iac/status/{request_id}` answers `pending`, `ready` or `error`.
- `POST /api/iac/generate` with `request_id`, `output_format` (`terraform`, `ansible`,
  `pulumi-python`, `pulumi-ts` or `cloud-init`) and optional `categories` and
  `user_instructions` returns the code and the whole conversation.
- `GET /api/iac/payload/{request_id}` returns the masked data without calling the AI.

---

[← Back to docs index](README.md)
