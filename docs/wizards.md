# Wizards and step-by-step forms

Guided flows for the things that take several steps, and one switch for long forms. They sit next to the dialogs you already use. Nothing changes until you press a button or
turn the switch on, and the dialogs they sit next to are still there.

| You want to | Open | What you get |
|---|---|---|
| Add a host | **Hosts → Enroll host → Guide me**, the empty Hosts page, or **Settings → Install → Getting started** | A wizard in four steps |
| Add a notification destination | **Settings → Notifications → Webhook destinations → Guide me**, or **Settings → Install → Getting started** | A wizard in four steps |
| Add an integration | **Settings → Integrations → Guide me**, next to **Add** | A wizard in four steps |
| Set up email | **Settings → Notifications → Email notifications (SMTP) → Guide me**, or the **Email (SMTP)** card of the notification wizard | A wizard in five steps |
| Set up single sign-on | **Settings → Integrations → OIDC / OpenID Connect → Guide me** | A wizard in six steps |
| Receive logs from a host | **Settings → Integrations → Inbound webhooks & syslog → Receive logs** | A wizard in four steps |
| Receive network flows from a router | **Settings → Integrations → Inbound webhooks & syslog → Receive flows** | A wizard in four steps |
| Add a relay satellite or a scan worker | **Settings → Integrations → Relay satellites → Guide me**, next to **New satellite** | A wizard in three steps |
| Turn on the agent push channel | **Settings → Advanced → Agent push channel → Guide me** | A wizard in three steps |
| Set up the SSH gateway | **Access → SSH Gateway → Connect tab → Guide me**, or **Settings → Advanced → Optional modules → SSH Gateway → Guide me** | A wizard in four steps |
| Fill in a long form one part at a time | The **Step by step** switch at the top of a form | The same form, a few fields at a time |

Only administrators can make install commands, PINs, notification destinations and integrations, switch the push channel on or set up the SSH gateway. Someone who cannot is shown the server's refusal.

## Add a host

The Enroll dialog shows a PIN, a one-line command and a Docker file on one screen. The wizard asks one thing at a time.

1. **Type.** Linux, Windows, a Docker host, an interactive install that asks for a PIN, or a host that cannot run the agent.
   The last one opens the **Add agentless host** form (a switch, printer, camera or UPS is added by address and checked without an agent).
2. **Settings.** What the host gets when it joins:
   - **Group** and **Tags** are put on the host when it enrols. Groups that exist already are offered as you type.
   - **Only from these networks** limits where the install may connect from, for example `10.0.0.0/24`. The server checks the address the
     install connects from. A command used from somewhere else is refused and stays valid for the right place. Leave it empty to allow any address.
   - **Valid for** is one hour, 24 hours or 7 days.
   - **Hosts that can use it** is how many hosts may enrol with the command, from 1 to 1000. It is 1 by default, and the command works once.
     Above 1 the wizard warns that anyone who holds the command can enrol that many hosts until it expires, and that revoking it stops it.

   A PIN carries none of this, so a PIN install skips this step.
3. **Install.** The command for the type you chose, with a **Copy** button. Below it the wizard waits for the host and says when it
   has checked in. After five minutes without a host it says what to look at: the installer's output on the target, whether the target can reach
   this server, and whether the token was used already.
4. **Done.** What the host got: name, group, tags, OS and address. **Open host** opens its drawer. **Add another host** starts again with the same
   settings and a new command.

Going back and forward with the same settings does not make a second token. The tokens you make here are listed with the label
`guided-add-host`. The group and tags are the token's own defaults, the same ones `POST /api/enrollment-tokens` takes
(`default_group`, `default_tags`, `allowed_cidrs`, `max_uses`).

## Add a notification destination

**Settings → Notifications** has one card for destinations with every service's fields on it. The wizard asks for what the service needs and
shows you the answer to a test before anything real is sent.

1. **Service.** Nineteen services in five groups: chat (Discord, Slack, Mattermost, Rocket.Chat, Google Chat, Microsoft Teams, Telegram, Matrix),
   push (ntfy.sh, Pushover, Gotify), on-call (PagerDuty, Opsgenie), tickets (GitHub issues, Jira, ServiceNow, Zendesk), an Apprise API server and a generic JSON receiver.
2. **Connection.** A name, the URL, and what that service needs beyond them: a Pushover app token and user key, a GitHub, PagerDuty or Opsgenie
   key, an account and token for the ticket services, a Telegram chat ID, a Matrix access token, an optional signing secret for the generic receiver.
   A service with one fixed address has it filled in.
3. **Test.** **Send a test message** saves the destination as a draft that is **switched off** and asks the server to send one message to
   it. The answer is shown here: **Delivered** with the status code, **Not delivered** with the code and what it usually means (a refused request
   is usually a wrong or revoked address or key, a 5xx is the service's own trouble), or the server's own words when it could not connect.
4. **Finish.** The minimum severity it should receive, a summary and **Turn it on**. If the test never delivered, the summary says so.

If you close the wizard before **Turn it on**, a draft that never delivered is removed. A draft that did deliver stays, switched off, and a
message tells you where to turn it on. Destinations that were there before are kept as they were, secrets included, and a secret you typed
is stored and never shown again. Events, scope, request headers and digests stay in the editor on the same page. Email is not a webhook: the **Email (SMTP)** card on the first
step opens the email guide below.

## Set up email

**Settings → Notifications → Email notifications (SMTP)** is a form of about twenty boxes, and email is switched on per event, so a form that is
filled in and tested can still send nothing. The guide asks in order and ends with email on and the events chosen.

1. **Service.** Ten choices in three groups. Mail accounts: Gmail or Google Workspace, Microsoft 365, Fastmail, Proton Mail Bridge. Sending
   services: Brevo, Mailgun, SendGrid, Amazon SES. Your own server: another mail server, or a mail relay on this server. If email is set up already,
   the choice that matches its server is selected and the guide says it replaces those settings.
2. **Connection.** The server, the port and the TLS mode that service documents, then the user name, the password and the From address. A note at
   the top says what to get ready first: an app password for Gmail and Fastmail, the SMTP key (not the API key) for Brevo, the word `apikey` for
   SendGrid, SMTP credentials made in the SES console, the password Bridge shows for Proton. For Microsoft 365 it says what Microsoft announced on 27 January 2026: password sign-in for SMTP is switched off by default in existing tenants at the end of December 2026 (an administrator can switch it back on) and is not available by default in tenants created after that, where OAuth is the supported method; this server signs in with a password only. A final removal date is to be announced in the second half of 2027. Choosing another TLS mode moves the port to its
   usual one (587, 465, 25) while the port is still a usual one. A server that takes mail without a login leaves the user name empty. **Check the
   TLS certificate** is on; turn it off for a server of your own with a self-signed certificate (Proton Mail Bridge starts with it off).
3. **Recipients.** The addresses that get the alerts, separated by commas.
4. **Test.** **Send test email** sends a real message to the first address through what you typed. The server tests these settings without
   saving them, so a wrong password or port never replaces settings that work. **Sent** names the address. **Not sent** shows the server's own
   words and one line on what to check: the login, the TLS mode against the port, the certificate, the server name, a closed port, a sender or
   a recipient the server refuses.
5. **Finish.** A summary, and which events are sent by email: **only the serious events** (what the Alerts page rates critical or high, with their
   recoveries, so a host that went offline and came back both arrive), **every event the webhooks send**, or **only the events you choose in
   Settings**. Events that are ticked already are kept in every case, and select the third choice when some are. **Turn it on** saves.

Email is saved only at **Turn it on**, with the same settings the form saves and with email switched on, so closing the guide earlier changes
nothing. The boxes of the Settings page show what was saved, so pressing **Save settings** there afterwards does not put the old values back.
A password you typed is stored and never shown again. If one is saved, leave the box empty to keep it; it is only kept for the same server and
user name, so a new server asks for the password again. If the server's environment holds `RP_SMTP_PASSWORD`, that password is used and the
box is not needed. The guide is for the platform operator, like the form.

## Set up single sign-on

The OIDC card in **Settings → Integrations** is seven boxes, and what goes in them depends on what you created in your identity provider. The
guide follows that order. It covers OpenID Connect; SAML and LDAP keep their cards.

1. **Provider.** Authentik, Authelia, Keycloak, Pocket ID, Zitadel, or another OpenID Connect provider. If single sign-on is set up already, the
   choice that matches its issuer is selected and the guide says it replaces those settings.
2. **Register.** The values to copy into your provider, each with a **Copy** button: the **redirect address** (`/api/auth/oidc/callback` on the
   address this page is open at) and the scopes (`openid profile email groups`). A note says what to create there and what that provider needs.
   RemotePower sends the client secret in the request body, which is `client_secret_post`, so Authelia is told to set it, Zitadel to choose
   Post, and Keycloak to add a Group Membership mapper with Add to ID token on, because RemotePower reads the groups from the ID token and nowhere
   else. Zitadel sends no claim named `groups` or `roles` by itself, and the note says everyone stays a viewer until an Action adds one. authentik sends the groups with the `profile` scope and puts them in the ID token only when **Include claims in id_token** is on for the provider. Pocket ID lets nobody into a new client until you choose groups, or **All Users**, on its **Access** tab, and its `groups` claim holds the group names, not the display names.
3. **Connection.** The issuer URL, the client ID, the client secret and the scopes (they must include `openid`). The issuer must be an
   `http://` or `https://` address, as the Settings save requires. If a secret is saved, leave the box empty to keep it; it is only kept for the same
   issuer and client ID, so a different provider asks for the secret again.
4. **Roles.** The admin group and the group → role map, one `group=role` per line. The map is the one SAML uses too, and it is kept as it is if you
   do not touch it.
5. **Test.** **Test discovery** asks the server to read the provider's discovery document for the issuer as typed, and saves nothing. **Reachable**
   means the document was read. The test then names what the provider does not offer: scopes you asked for that it does not list (usually
   `groups`), a token request that does not list `client_secret_post`, a missing authorization code flow. It also shows the callback address the
   server itself will send to the provider when it differs from the one on this page, which is what to register if you sit behind a proxy that
   changes the host or the scheme. **Not reachable** shows the server's own words.
6. **Finish.** A summary and **Turn it on**. It saves what the card saves, with OIDC switched on, and puts the values in the card.

Everyone the provider lets in gets an account here, as a viewer, the first time they sign in, and OIDC has no list of allowed groups of its own: limit
who may use the application in the provider. The guide says so on the **Register** and **Finish** steps. Local accounts keep working. To try the
sign-in, open the sign-in page in a private window and keep the window you are in signed in until it works: the session of a sign-in lands in the
browser it happened in.

Nothing is saved before **Turn it on**, so closing the guide earlier changes nothing. The settings are the platform operator's, like the card.

## Add an integration

**Settings → Integrations** adds an integration with a list of every connector and a card to fill in. The wizard asks for the same things in
order.

1. **Service.** Every connector the server has, grouped (Apps, Media, Downloads, Requests, DNS, Proxies, Network, Monitoring, Orchestration,
   Storage, Backup, Security, Your own), with a search box that finds a service by its name or its type. A connector you installed as a plugin is
   in the list too. The virtualization platforms have their own page and are not here.
2. **Connection.** A name and the address (the two cloud services, Tailscale and Cloudflare Tunnel, start with theirs), then the fields that
   connector asks for: an API token, a username, a page name, up to the lines of a Prometheus check. A field that is optional says so. **Check the
   TLS certificate** is on; turn it off for a service on your network with a self-signed certificate. The note of the connector is shown above the
   fields.
3. **Test.** **Test the connection** asks the server to reach the service with what you typed and shows what it said, and saves nothing. A
   service that answers and reports a problem of its own (an Uptime Kuma with a monitor down) is reached, and says so in amber. One that
   does not answer is **Not reachable**, with the reason the server gave.
4. **Finish.** A summary and **Add it**. A test that did not pass does not stop you: the card is where you fix it.

The wizard saves only at **Add it**, so closing it earlier leaves nothing. The list that is saved is the server's own, read a moment before, with
the new integration in it, so the other integrations and their secrets stay as they were. If you have edits on the Settings page that you have not
saved, they are still there afterwards, and the new integration is in the list beside them.

## Receive logs and receive flows

The syslog receiver and the flow receiver know a sender by the address its packets come from, and the token belongs to a host on the server's side, so the sender never holds
it. Getting one working takes three things that the guides ([syslog.md](syslog.md), [flow.md](flow.md)) list: a host that carries the sender's address, a token of the right kind
pinned to it, and the sender's own settings. The wizard does the first two and shows the third.

1. **Sender.** Pick a host that is already here and has an address, or make a new one from a name and an IPv4 address (it is added without an agent, as a firewall, router or
   other host according to what you say it is). Say what the sender is. For logs the choices are OPNsense, pfSense, MikroTik RouterOS, rsyslog, syslog-ng, VMware ESXi or something else; for flows
   they are OPNsense, pfSense, MikroTik RouterOS, Cisco IOS or something else. The wizard writes out the settings for MikroTik, rsyslog, syslog-ng, ESXi and
   Cisco. OPNsense and pfSense are set up in a page, so they get the guide, and so does anything else. The receivers speak IPv4 over UDP only, so an address that is not IPv4 is refused.
2. **Receiver.** Whether the receiver is running on this server (it reads the same state as Server Status), and the address of this server as the sender reaches it, which is
   filled in from the address you opened this page on. If the receiver is not detected here, the step gives the installer line (`sudo ./install-server.sh --with-syslogd` or
   `--with-flowd`) and says to carry on if it runs on another host. Leaving the step finds the token of that kind that is already pinned to the host, or makes one: going back and
   forward, or running the wizard again for the same host, does not make another.
3. **Send.** The sender's settings with this server's address and the port filled in: commands to copy for MikroTik, rsyslog, syslog-ng, ESXi and Cisco, the guide for a sender that is
   set up in a page (OPNsense, pfSense), a test line to send from a Linux or FreeBSD sender, and a wait that turns to **Arriving** when the token's own count goes up. After five
   minutes it says what to check. A token the receiver cannot map (the host has no address, is gone, or the token is off) is said in words.
4. **Done.** What arrived, and **Open host**.

## Add a relay satellite

A relay satellite carries agents in a separate network to this server; a scan worker runs the scans of **Security → Pentest** from that network.

1. **Satellite.** A name, and whether it is a relay or a scan worker.
2. **Install.** The one command to run on the satellite host, with the token and this server's address filled in: `satellite-setup.sh` for a relay (`RP_UPSTREAM`), `scanner-setup.sh` for
   a scan worker (`RP_SERVER_URL`). The token is shown once, so this step has no way back. A satellite connects to its server over https, and the step says so when the page you opened
   is not on https. It waits for the satellite to connect.
3. **Done.** The address it connected from, and the kind.

## Turn on the agent push channel

The push channel is a small daemon on the server that nudges a Linux agent to poll the moment a command is waiting, so a command starts in seconds and not up to a minute later. The
guide is [push.md](push.md).

1. **Daemon.** The wizard asks the server whether the push daemon answers, which is the check behind **Test daemon connection**. If it does not, the step says that the daemon is installed
   with the server unless `install-server.sh` ran with `--no-push` (or the Docker image ran with `RP_WITH_PUSH=0`) and lets you check again. **Next** is blocked until the daemon answers, and
   then switches the channel on.
2. **Agents.** A Linux agent starts using the channel at its next poll if `python3-websockets` is installed on that host (the step shows the command). Windows and macOS agents ignore it. The
   step waits for the first agent to connect, which shows as a small bolt in the host list, and after five minutes says what to check.
3. **Done.** How many hosts use the channel, or that none does yet.

## Set up the SSH gateway

The gateway lets you reach your servers with your own SSH client through one address. The guide is [sshgw.md](sshgw.md).

1. **Address.** The public host name and port people put in their `~/.ssh/config` (2222 unless you changed it). **Next** switches the SSH Gateway module on and saves both.
2. **Service.** Whether the gateway service is connected to this server. If it is not, the step gives the install line (`install-server.sh --with-sshgw`, or `RP_WITH_SSHGW=1` for the Docker
   image) and lets you check again. **Next** is blocked until it is connected.
3. **Access.** The Linux agent hosts, each with a box. The ones you tick are opted in when you press **Next**, and a host that is already in stays in (its box cannot be cleared here). It also
   says how many keys your account has: a key is a standing credential, so it is added on the SSH Gateway page, which asks for your password.
4. **Done.** The public address, how many hosts are opted in and how many keys you have, with the block to put in `~/.ssh/config`.

The wizards were checked against the real receiver and the real satellite: the syslog test sends a real UDP line to `remotepower-syslogd` and reads the token's count rise, and the satellite
test starts `remotepower-satellite.py` from the token the page showed. The flow receiver was not run (it needs NetFlow packets), so its test raises the token's count the way a
forwarded rollup does.

## Step by step

The **Step by step** switch sits at the top of six forms: **New maintenance window**, **Add monitor target**, **New backup job**,
**New auto-patch policy**, **New rollout** and **New host profile**. It is off until you turn it on. The choice is kept in this browser and
applies to all six. The shorter dialogs (a custom role, a scheduled command, an agentless host) show a handful of controls at a time and have
no switch.

With it on, the form is the same form, shown a part at a time under a list of steps:

| Form | Steps |
|---|---|
| New maintenance window | What, When, Effects, Review |
| Add monitor target | What, Target, Checks, Alerting, Review |
| New backup job | What, How, When, Review |
| New auto-patch policy | What, When, Safety, Review |
| New rollout | What, Rings, Safety, Review |
| New host profile | What, Watches, Thresholds, Review |

- **Next** goes on, **Back** goes back, and a step that is done in the list goes back to it. Enter in a text box goes on.
- A step with nothing to show is left out. A ping monitor has no checks to set, so it has no **Checks** step; an HTTP monitor has one.
- A step says what the form itself would refuse, before the last step instead of after: no start time on a one-shot window, a monitor with no
  target, a backup job with no host, a rollout with no ring that has a target. The words are the form's own.
- **Review** lists the choices you made, step by step, and the form's own button (**Create**, **Add** or **Save**) is shown there. It saves exactly
  what the form saves. Editing an existing item opens the same way.
- Turning the switch off puts the form back as it was, with every field showing.

## Keyboard and screen readers

Escape closes a wizard, and focus goes back to where it was. Tab stays inside the dialog. **Ctrl or Cmd with Enter** presses the dialog's
last primary button: **Next** on a step, the form's own save on the review. Each step is announced by name, the step list marks the step you
are on, and a refusal is read out. On a phone only the step you are on keeps its name in the list.

---

← [Back to docs index](README.md) · [Back to main README](../README.md)
