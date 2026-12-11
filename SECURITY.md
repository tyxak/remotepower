# Security policy

## Supported versions

Security fixes go into the latest release. Update to it before you report, so
the report is about code that still exists. An older release does not get a
backport: the fix ships in the next release, and that release's security review
names what it fixed.

## Reporting a vulnerability

**Please do not open a public issue, pull request or discussion for a security
problem.**

Report it privately with GitHub's
**["Report a vulnerability"](https://github.com/tyxak/remotepower/security/advisories/new)**
form, which you reach from the **Security** tab of the repository. That gives us
a private place to triage and fix it before anyone else can read it.

Please include:

- the version you run (**Admin → About** shows the server version),
- what you found and what it lets someone do,
- the steps to reproduce it,
- and no real tokens, credentials or host names: replace them before you send.

Test against your own installation. Do not probe a server you do not run.

We aim to acknowledge a report within a few days, tell you whether we can
reproduce it, and agree a disclosure date with you. A fix ships in a release. The
security review of that release (`docs/security-review-<version>.md`) lists what
was found and fixed, without a recipe for exploiting it.

## What is in scope

The server (the API, the web UI, the scheduler and the sidecars), the three
agents, the installers, the container images and the web-server configuration
that ships with them.

Some behaviour is by design and is listed under "Known and unchanged" in each
security review, with the advice that goes with it. For example, the `exec:`
command channel runs a command as root on a host, which is what an
administrator uses it for. A report that someone who may not run commands can use
it is in scope. A flaw in another product that RemotePower talks to is that
product's to fix, but a way to make RemotePower misuse it is in scope.

## How the project is tested

Nothing rated Critical, High or Medium ships, and neither does anything that can
be exploited at a lower rating. Every release is reviewed as a whole project,
not as a diff, because most of what a review finds is older than the release it
ships in. A review reads the server, the agents, the sidecars, the installers,
the container image and the shipped web-server configuration. It runs:

- static analysis: CodeQL (the setup in `.github/codeql/codeql-config.yml`,
  which also runs on every push and every week), Bandit against a committed
  baseline, Semgrep, gitleaks (`.gitleaks.toml`) and an undefined-name check
  over the server and the three agents;
- dynamic scans of nginx running the shipped configuration with nmap, Nikto,
  Nuclei and Wapiti;
- the test suite on every storage backend (JSON files, SQLite and PostgreSQL),
  and authorization matrices that drive the real routes as each role and as the
  administrator of a second tenant, to see who is refused and who is not.

The write-up of each review is public and kept for the last three releases. They
are listed in [`docs/security.md`](docs/security.md), together with the controls
and the threat model.

Release tarballs carry a detached GPG signature, and the container images are
signed with cosign in keyless mode. To verify an image, pass both
`--certificate-identity-regexp` and `--certificate-oidc-issuer`: a bare
`cosign verify` shows only that something signed the image, not who.

## Privileges: what runs as root, and why

Scanners often flag RemotePower for `sudo` usage. This section says where
privilege is held.

**The server does not run as root.** The app server, scheduler and push daemon
run as the web-server user (`www-data` on Debian and Ubuntu, `nginx` on RHEL,
`http` on Arch) or a user of their own, under `NoNewPrivileges=true`,
`ProtectHome=true` and `PrivateTmp=true`. `ProtectSystem=full` applies to the app
server and the scheduler, and the stricter `ProtectSystem=strict` to the push
daemon, which needs nothing writable at all. Nothing in the web tier (the API, the
UI, the dashboard you sign in to) holds root.

Two ambient capabilities are the exception, because "unprivileged" does not mean
"no capabilities". The app server and the scheduler hold `CAP_NET_RAW`, which
lets them ping an agentless host for reachability, and `CAP_NET_ADMIN`, which
reads WireGuard peer statistics directly when `RP_WG_DIRECT` is set. An install
that uses neither agentless reachability nor the **Access → WG Access** page can
delete the `AmbientCapabilities=` line from both units and lose nothing else.

**The agent runs as root, by design.** Applying a patch, restarting a unit or
reading SMART data is what the agent is for: `dpkg`, `pacman`, `systemctl` and
`smartctl` cannot be driven usefully without privilege. An unprivileged agent
could monitor but not remediate. The privilege is constrained:

- Every subprocess uses the **argv-list form**, so no shell interpolation and no
  injection surface, with one exception: the `exec:` command channel, which is
  the "run this command on that host" feature. It is authenticated, authorised
  and audit-logged as such.
- Agent state lives in `/var/lib/remotepower/` at mode `0700` and enrolment
  credentials at `0600`. Every read and write uses `O_NOFOLLOW` and is atomic, to
  defeat symlink attacks from local non-root users.
- TLS verification is mandatory (`CERT_REQUIRED` and `check_hostname`). The agent
  never follows HTTP redirects: it posts its own token, so a `3xx` must never
  be replayable to another host.
- Self-updates are SHA-256 verified and applied atomically. If
  `/etc/remotepower/require-signed-updates` exists, the agent fails **closed**: it
  refuses any update that is not signed by a pinned release key. A host can also
  pin an ML-DSA-87 (post-quantum) key, and
  `/etc/remotepower/require-pq-signatures` refuses any update or command without
  a valid signature from it.
- The systemd unit sets `PrivateTmp`, `ProtectKernelTunables` and
  `ProtectControlGroups`. It leaves out `ProtectKernelModules`, because that
  directive hides `/usr/lib/modules` from the unit, and a package upgrade that
  rebuilt the initramfs then produced an image with no kernel modules in it and
  left the host unbootable.

**`sudo` in the install scripts is for installation only.** Creating a service
user, writing unit files and installing packages need it. The running services
do not acquire it again.

Credentials, where they are stored and their file modes are listed in
[`docs/security.md`](docs/security.md).

## Threat model and hardening

The security model, the SSRF protections, the content security policy and the
per-release security reviews are in [`docs/security.md`](docs/security.md). The
threat model by attacker goal is in [`docs/threat-model.md`](docs/threat-model.md).
