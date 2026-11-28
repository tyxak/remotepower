# Reputation/DMARC monitor

Track your mail-deliverability posture from the **Reputation/DMARC** page (under
**Compliance** in the sidebar). The page has no tabs. It shows four cards in three parts:

- **IP reputation (DNS blocklists)**: add the IPv4 addresses you send mail from and
  RemotePower checks each one against a set of **DNS blocklists** (DNSBLs). It shows which
  lists, if any, name each IP, re-checks every six hours, and raises an **`ip_blacklisted`**
  alert when a monitored IP is confirmed as listed. The alert resolves when the listing clears.
- **DMARC / SPF / DKIM posture**: RemotePower reads each domain's published TXT records
  (`_dmarc`, SPF, and a DKIM selector if you give one) and grades them. The check is fast and
  needs no mailbox.
- **Aggregate reports (RUA)** and **Sending sources** *(optional)*: point RemotePower at the
  mailbox that receives your DMARC aggregate reports. It polls the mailbox on a schedule (and on
  demand), parses the gzip, zip or plain XML reports, and shows each report and the pass/fail
  tallies for each sending source, plus a **mailbox health** line (message and unseen counts).

None of the three sends mail or changes a DNS record. The mailbox is the one place RemotePower
touches: it opens the folder read-write and reads each new report with a normal fetch, so your mail
server marks those messages as read. It never deletes a message. Administrators add and remove
entries and start scans; any signed-in user can read the results (with tenants, see
[With multi-tenancy](#with-multi-tenancy)).

## IP reputation (DNS blocklists)

Click **+ Add IP**, enter an IPv4 address (your MX, smarthost or outbound mail IP), then an
optional label of up to 80 characters, and RemotePower checks it at once. An IPv6 address is
refused, and so is an address that is already on the list. **Check reputation now** re-checks the
IPs that are due: it skips an IP checked in the last minute, checks at most 20 per click (the ones
checked longest ago first) and stops after 20 seconds, and a message says how many it checked.
You can add up to 200 IPs.

RemotePower queries six lists: Spamhaus ZEN, SpamCop, Barracuda, SORBS, UCEPROTECT level 1 and
PSBL. The page names the lists it is checking. The set is built in and the page has no field for it.
A server whose configuration holds an `ip_reputation_dnsbls` list of `{"name": …, "zone": …}`
entries queries those zones instead.

For each IP the table shows a status. Listed IPs come first:

- **Clean** (green): no list names the IP.
- **Clean — N unreachable** (amber): no list that answered names the IP, but N lists could not
  be queried. Hover the amber **N unreachable** chip in the **Blocklists** column to read why. See
  the resolver note below.
- **Listed on N** (red): N lists name the IP. The **Blocklists** column gives each list with its
  return codes, and a hover shows the reason the list gives (often a delisting link).
- **not checked**: the IP has no result until its first check runs.

The table also shows the label and when each IP was last checked. **Remove** on a row stops
monitoring that IP. The row disappears at once, and RemotePower deletes the entry when the *Undo*
message times out, so click **Undo** before then to keep it.

**When an alert fires.** An IP has to be listed on **two scans in a row** before `ip_blacklisted`
fires (**Settings → Alert parameters → Reachability → IP-reputation confirm scans**, default 2),
so one blip does not page you. A scan that leaves some lists unreachable does not reset that
count, and a list that did answer and named the IP still counts toward it. `ip_blacklist_cleared`
fires, and the alert resolves, only after a scan where every list answered and none named the IP. A
scan where some lists could not be queried and none of the others named the IP neither fires an
alert nor clears one. Automatic re-checks run every six hours per IP, up to 20 IPs per run (the
run also stops after 20 seconds). A manual check skips an IP that was checked less than a minute
ago.

Endpoints: `GET /api/reputation/targets`, `POST /api/reputation/targets`,
`DELETE /api/reputation/targets/<id>` and `POST /api/reputation/scan`. The last three need an
administrator.

> **Resolver note (important).** Most public DNSBLs — Spamhaus, Barracuda,
> SpamCop, SORBS, UCEPROTECT — **refuse free queries that arrive via large public
> or shared DNS resolvers** (a cloud VM's default resolver usually forwards to
> one). When that happens the row shows **Clean — N unreachable** with a reason
> like *"query via a public/open resolver"* (Spamhaus code `127.255.255.254`) or
> *"rate-limited / daily query volume exceeded"* (`127.255.255.255`) — these mean
> the **query** was rejected, not that the IP is dirty.
>
> Two things matter, and both are about the **host that runs the scan** (the
> RemotePower server itself):
>
> 1. **It must use a resolver it can actually reach.** A LAN resolver (e.g. an
>    AdGuard/Pi-hole box at a private `10.x`/`192.168.x` address) is unreachable
>    from a cloud server unless you route to it over a VPN/tunnel.
> 2. **That resolver must do its own recursion, not forward to a public resolver.**
>    A *forwarding* resolver — which is what AdGuard Home and Pi-hole are by default
>    (they forward to Cloudflare / Quad9 / Google) — doesn't help: the DNSBL still
>    sees the query arrive from that public upstream and rejects it. DNSSEC doesn't
>    change this; it authenticates answers, it doesn't change who the query comes
>    from.
>
> The reliable fix is a **recursive resolver that talks straight to the
> authoritative nameservers** — e.g. run `unbound` (in recursive mode, *not*
> forwarding) on the RemotePower server and point its `/etc/resolv.conf` /
> systemd-resolved at `127.0.0.1`. You can also point AdGuard at a recursive
> upstream, but the simplest is unbound on the scanning host itself. For Spamhaus
> specifically, the free **Data Query Service (DQS)** works through any resolver:
> sign up for a key and query the `*.dq.spamhaus.net` zones (name them in the
> `ip_reputation_dnsbls` list described above, because the built-in set holds the free
> zones). With recursion in
> place the lists answer normally and rows resolve to Clean / Listed.

### Setting up `unbound` for DNSBL lookups

Run `unbound` as a **recursive, validating** resolver (not a forwarder) and make
the host that runs RemotePower resolve through it. On Debian/Ubuntu
`apt install unbound`, on Arch `pacman -S unbound expat` (then fetch the root
hints / trust anchor as below).

`/etc/unbound/unbound.conf` — minimal recursive + DNSSEC config:

```
server:
    interface: 127.0.0.1
    access-control: 127.0.0.0/8 allow
    # DNSSEC validation (unbound-anchor seeds /var/lib/unbound/root.key)
    auto-trust-anchor-file: "/var/lib/unbound/root.key"
    harden-dnssec-stripped: yes
    prefetch: yes
    hide-identity: yes
    hide-version: yes
    # NOTE: do NOT add a `forward-zone:` — forwarding to a public resolver is
    # exactly what the DNSBLs reject. Unbound must recurse to the roots itself.
```

Enable it and point the host's resolver at it:

```
unbound-anchor -a /var/lib/unbound/root.key   # one-time DNSSEC anchor (ok if it warns)
systemctl enable --now unbound

# If systemd-resolved manages /etc/resolv.conf, stop it forwarding: in
# /etc/systemd/resolved.conf set  DNS=127.0.0.1  and  DNSStubListener=no ,
# then  systemctl restart systemd-resolved
# Otherwise just point resolv.conf straight at unbound:
printf 'nameserver 127.0.0.1\n' > /etc/resolv.conf
```

Verify recursion actually works (Spamhaus publishes a permanent test entry at
`127.0.0.2`, so the reversed query must return a `127.0.0.x` answer):

```
dig +short 2.0.0.127.zen.spamhaus.org @127.0.0.1   # -> 127.0.0.2 (and friends)
```

If it returns an answer, RemotePower's next scan will resolve the rows to
**Clean** or **Listed** instead of *Clean — N unreachable*.

**Already have unbound on another box** (e.g. a LAN resolver)? Point the scanning
host at *that* IP instead of `127.0.0.1` — but the scanning host must be able to
reach it (same LAN, or a VPN/tunnel for a cloud server), and that unbound must
listen on the shared interface and allow the scanner's network:

```
server:
    interface: 0.0.0.0                 # or the specific LAN/tunnel IP
    access-control: 10.0.0.0/24 allow  # the network the scanner is on
```

## What it checks

Click **+ Add domain**, enter a domain name such as `example.com` (RemotePower lowercases it and
drops a trailing dot, and refuses anything that is not a domain name), then a DKIM selector if you
want one checked. On the page, adding a domain also re-checks every domain on the list. You can
watch up to 200 entries. An entry holds one selector, so to check a second selector add the domain
again with it.

The lookups come from the RemotePower server, use its resolver and wait at most five seconds each.
For each domain RemotePower checks:

- **DMARC** — `_dmarc.<domain>`: the policy (`p=none` / `quarantine` / `reject`),
  `pct`, and whether an aggregate-report address (`rua=`) is set. The first `v=DMARC1` record
  is the one that counts.
- **SPF** — `<domain>` TXT `v=spf1 …`: the `all` qualifier (`-all` hard-fail,
  `~all` soft-fail, `?all`/`+all` = effectively no protection). RemotePower looks for a signed
  `all` term and does not follow `include:` or `redirect=`, so a record without one reads as
  having no qualifier.
- **DKIM** *(optional)* — `<selector>._domainkey.<domain>`: only checked when you
  give a selector (e.g. `google`, `default`, `s1`); confirms a public key (`p=`) is
  published. A record with an empty `p=` counts as no key.

A lookup that fails (a timeout or a server failure) counts as a missing record, so the domain reads
**fail** with *no DMARC record* until the next scan finds an answer. The page does not show the
lookup error.

## Grades

| Status | Meaning |
|--------|---------|
| **ok**   | Enforcing (`p=quarantine`/`reject`), `rua` set, `pct` at or above the minimum, SPF `-all`/`~all`, and a published key when you gave a selector. |
| **weak** | Enforcing, but with at least one gap: no `rua`, `pct` below the minimum, no SPF record or one without `-all`/`~all`, or a selector with no key. |
| **fail** | Not enforcing: no DMARC record, or a `p=` value other than `quarantine` or `reject` (`none`, or one that is missing or misspelled). The domain is spoofable. |
| **unknown** | No result is stored for the domain, for example one added through the API and not scanned. |

The minimum is **DMARC min pass %** under **Settings → Alert parameters → Compliance & CIS**
(default 100). Despite the name, RemotePower compares it with the `pct=` value in the domain's DMARC
record, which is the share of mail the policy applies to. It is not a measured pass rate.

The table lists each domain, worst first, with its grade, the DMARC policy, the SPF qualifier, the
DKIM result (*ok*, *missing*, or a dash when you gave no selector), the specific findings and when it
was checked. The filter box narrows the table by domain or status, and **Remove** works as it does
for IPs. **Scan now** re-checks every domain over DNS and answers when the last one is done.
RemotePower does not re-check domains on a schedule, so click **Scan now** after you change a
record. The grades raise no alert of their own, but they feed two controls on the
[Compliance](compliance.md) page: PCI 5.4.1 (phishing protection) and SMB1001 S-email (email
spoofing). Both fail when a domain does not enforce DMARC or enforces it with gaps, and read
*Not assessed* until a domain has been checked.

## Aggregate reports via IMAP

DMARC's value comes from the **aggregate (RUA) reports** that receiving mail
providers send back to the `rua=` address you publish. They are small XML
documents (usually gzip or zip compressed) summarising, per sending source IP, how many
messages passed or failed SPF and DKIM under your policy — the data that tells
you whether your legitimate senders are aligned and whether anyone is spoofing
your domain.

RemotePower can collect and parse those reports for you:

1. Create (or reuse) a mailbox that receives the RUA reports — i.e. the address
   in your `rua=mailto:` tag.
2. Click **IMAP settings** in the *Aggregate reports (RUA)* card and fill in the host, port
   (993 by default), username, password and folder (`INBOX` by default). Tick **Enabled**. A
   blank password field keeps the stored password. The dialog also has **Use SSL/TLS**,
   **Verify TLS certificate** (untick it for an internal server with a self-signed certificate)
   and **Poll interval** (900 seconds by default, 300 at least). An administrator saves these
   settings (with tenants, only an administrator of the default tenant). RemotePower refuses a
   link-local or cloud-metadata address as the host. A mail server on your own network is fine.
3. RemotePower **polls that mailbox once the interval has passed since the last fetch, and when
   you click Fetch reports now**. The scheduled poll runs with the server's regular
   maintenance. Each fetch reads at most 300 new messages, oldest first. It takes every
   attachment whose name ends in `.gz`, `.zip` or `.xml`, unpacks it and parses the XML.

**Use SSL/TLS** is on by default and connects over IMAPS. Without it the connection is upgraded with
STARTTLS before the password is sent, and the port becomes 143 when you leave it at 993. A server that
offers no STARTTLS is refused and the mailbox line says so, unless you untick **Verify TLS certificate**:
unticking it is how you say that the server is internal and may be reached without encryption.

RemotePower skips a report whose ID it already holds, ignores a report that is not valid
aggregate-report XML, and ignores one that declares a DTD or entities. It also ignores a report
that is over 50 MB once unpacked, and counts only the first 5,000 rows of a report.

The page then shows a **Reporter / Domain / Policy / Window / Messages / Pass / Fail** table of
the reports and a **Sending sources** card with a **Source IP / Pass / Fail / From domains / Last
seen** table. A message counts as a pass when the report says SPF or DKIM passed and was aligned
with your From domain (the report's `policy_evaluated` result), and as a fail when neither did.
A **mailbox health** line shows the total messages and the unread count, so you can confirm
reports are arriving. The unread count is taken before the poll reads the new messages. The line
shows the IMAP error instead when the last poll failed, and says *not polled yet* until the first
one.

**Clear reports** empties the reports, the sources and the mailbox status. Your IMAP settings
stay, and the next fetch reads the mailbox again from the start. RemotePower keeps the latest 300
reports, and the page lists the newest 100. The sources table lists the 200 busiest sources and
adds up every report since the last clear, including reports older than the 300 kept.

## Endpoints

| Method | Path | Notes |
|--------|------|-------|
| GET    | `/api/dmarc/targets` | list domains + last result, worst first |
| POST   | `/api/dmarc/targets` | add a domain: `domain`, optional `dkim_selector` and `label`. It is not checked until a scan (admin) |
| DELETE | `/api/dmarc/targets/{id}` | remove a domain and its result (admin) |
| POST   | `/api/dmarc/scan` | re-check all now over DNS; answers `{ok, scanned}` when the last one is done (admin) |
| GET    | `/api/dmarc/reports` | the newest 100 reports, the 200 busiest sources and the mailbox status |
| POST   | `/api/dmarc/fetch` | poll the IMAP mailbox now and ingest reports; answers `{ok, ingested, mailbox}` (admin) |
| GET    | `/api/dmarc/imap` | the IMAP mailbox settings (admin) |
| POST   | `/api/dmarc/imap` | save the IMAP mailbox settings (an administrator of the default tenant with tenants) |
| DELETE | `/api/dmarc/reports` | clear the ingested reports, the sources and the mailbox status (admin) |

`POST /api/dmarc/imap` takes `enabled`, `host`, `port`, `username`, `password`, `folder`, `use_ssl`,
`verify_tls` and `interval`. A blank `password` keeps the stored one. The IMAP password is never
returned. `GET /api/dmarc/imap` only says whether one is set, in `password_set`.

## Troubleshooting

| Problem | What to check |
| --- | --- |
| Every IP shows **Clean — N unreachable** | The server's resolver is a public or forwarding one. See the resolver note above. |
| An IP is listed on one scan but no alert came | By default it has to be listed on two scans in a row (see *When an alert fires*). |
| **Fetch reports now** ingests nothing | The message only says *Fetch failed — check IMAP settings*. Click **Refresh** in the DMARC / SPF / DKIM posture card, then read the mailbox line for the IMAP error. Check the host, port, folder, and whether the certificate verifies. Reports arrive as `.gz`, `.zip` or `.xml` attachments. If you moved or rebuilt the mailbox, click **Clear reports**: RemotePower reads only messages newer than the last one it has seen. |
| The sender list is empty | Reports usually arrive once a day from each provider, so it takes a day or more after you publish a `rua=` address. Check that the mailbox line shows a recent poll. |
| A domain shows **fail** though DMARC is published | `p=none` is monitoring only. Move to `quarantine` or `reject` once the reports show your own mail passing. A `p=` value that is neither of the two (a typo, for example) reads the same. |
| Every domain shows **fail** with *no DMARC record* | The scan could not get an answer from DNS, and a failed lookup counts as a missing record. Click **Scan now** again once the server's resolver works. |
| A domain shows **weak** with *SPF all-qualifier '?'* | The SPF record has no `all` term or ends in `?all`. A record that only uses `redirect=` has none, because RemotePower does not follow the redirect. |

## With multi-tenancy

The monitored IPs and domains, their results, the aggregate reports and the mailbox belong to the organisation that runs the installation. With tenant isolation on, only users of the default tenant can read them, and only the platform operator can change them. A tenant's compliance report does not use these domains.

## See also

[ip-intel.md](ip-intel.md) (reputation of addresses that attack you), [tls-monitor.md](tls-monitor.md)
(certificate and domain expiry), [dns.md](dns.md), [compliance.md](compliance.md).
