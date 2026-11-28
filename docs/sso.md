# Single sign-on & directory integration

RemotePower can hand authentication to your identity provider four ways, all
configured on **Settings → Integrations** (the Connections group):

- **OIDC / OpenID Connect** — browser SSO against Authelia, Authentik,
  Keycloak, Pocket-ID, Google, Entra, …
- **SAML 2.0** — browser SSO against Okta, Azure AD / Entra, OneLogin, Ping,
  ADFS, …
- **LDAP / LDAPS** — password logins verified against a directory (AD,
  OpenLDAP, FreeIPA) through the normal login form.
- **SCIM 2.0** — not a login method: the IdP *pushes* user lifecycle (create,
  role assignment and — crucially — deactivation) into RemotePower.

Local accounts in the users store keep working alongside all of them —
password login is tried locally first, so an emergency local admin never
depends on the IdP being reachable. The login page shows a **Sign in with
SSO** / **Sign in with SAML** button automatically once the matching method is
enabled (the pre-login `GET /api/public-info` exposes only the yes/no flags,
never the IdP config).

---

## How an SSO user becomes a RemotePower account

OIDC and SAML users are **JIT-provisioned**: the first successful sign-in
creates the account with an unusable random password hash (they can only ever
log in via the IdP) and the role resolved from their group memberships.
On later logins a `viewer` is **promoted** to whatever role their groups now
map to — but never auto-demoted (an operator may have changed the role for
cause). With multi-tenancy on, an account of the built-in `default` tenant is not
promoted to `admin` this way, because that would make it the platform operator
(see [Which tenant a new account lands in](#which-tenant-a-new-account-lands-in-multi-tenant-installs)): the audit log records the refusal, and you
promote the account by hand or move it into a tenant first. This holds for OIDC,
SAML and LDAP alike.

Role resolution, shared by OIDC, SAML and LDAP:

1. **Group → role map** (config `sso_group_roles`) — the "Group → role map"
   textarea on the OIDC card, one `group=role` per line. Maps an IdP group to
   *any* builtin or custom role (`admin`, `viewer`, `auditor`, `finance`, a
   custom role, …). `admin` wins when several groups match; an unknown role
   name is ignored (fail-safe).
2. **Legacy admin group** — the per-method "Admin group" field
   (`oidc_admin_group` / `saml_admin_group`): members get `admin`.
3. Neither matches → `viewer`.

On a multi-tenant install `sso_group_roles` is instance-wide (one IdP for the
whole deployment) and only a platform superadmin may change it.

A provider makes administrators of the accounts whose group it names, so the
settings that decide who the provider is are the same kind of step as promoting
an account. Turning OIDC, SAML or LDAP on, and setting the issuer, the client,
the client secret, the provider's entity ID and address, its certificate, the
attributes that name the account and its groups, an admin group, IdP-initiated
sign-in, the address of the LDAP server, the map of groups to roles or the tenant
that new accounts land in, ask you to
confirm your own password or a one-time code first (a "step-up"). An API key
cannot, so it cannot point sign-in at another provider or directory. Turning a
provider off, clearing a value and saving the form again with the values it
already has do not ask, and neither do the other LDAP settings (the service
account, where the users are, the timeout, the check of the certificate, the
group that is needed to sign in and the filter). A change made while the provider
is off asks too, since it would take effect the day somebody turns the provider
on. An administrator who signs in only through the provider has no local
password to confirm with (see [Interaction with local accounts and
MFA](#interaction-with-local-accounts-and-mfa)), so keep an administrator who has
one for this.

**LDAP note**: LDAP group memberships are full **DNs** (what `memberOf`
returns), so a matrix line for an LDAP group is
`cn=ops,ou=groups,dc=example,dc=com=auditor`. LDAP matrix keys, like the
legacy "Admin group DN" field, are matched **case-insensitively** (directory
DN casing rarely survives typing); OIDC/SAML group names stay case-sensitive.

---

## OIDC / OpenID Connect

No extra dependencies — the confidential-client authorization-code flow is
built in (the implicit flow and front-channel id_tokens are not
supported).

**On the IdP**: create a confidential (server-side) client with redirect URI

```
https://<your-server>/api/auth/oidc/callback
```

(the exact value is shown on the Settings card, derived from the request host
and `X-Forwarded-Proto`).

**In RemotePower** (Settings → Integrations → OIDC / OpenID Connect):

| Field | Config key | Notes |
|-------|-----------|-------|
| Enable OIDC sign-in | `oidc_enabled` | Enabling requires issuer + client id + secret to be set. |
| Issuer URL | `oidc_issuer` | Must serve `<issuer>/.well-known/openid-configuration`. |
| Client ID | `oidc_client_id` | |
| Client Secret | `oidc_client_secret` | Write-only — blank on save means "keep current"; never echoed back (`GET /api/config` returns only a `*_set` boolean). |
| Scopes | `oidc_scopes` | Default `openid profile email groups`. |
| Admin group | `oidc_admin_group` | Legacy single admin group (see above). |
| Group → role map | `sso_group_roles` | Shared with SAML. |

Use **Test discovery** (`POST /api/auth/oidc/test`, admin) after saving — it
fetches the discovery document fresh and reports the four key endpoints plus
warnings for the common misconfigurations (missing client id/secret, no
`openid` scope, missing endpoints, a provider that lists token-request
authentication methods and not `client_secret_post`, which is how RemotePower
sends the secret). With an `issuer` in the body the server reads that provider's
document instead and stores nothing; that is the platform operator's, because
the server connects to an address from the request. **Guide me** on the card
sets all of this up in steps, with a note per provider: see
[wizards.md](wizards.md#set-up-single-sign-on).

**Who gets in.** Once OIDC is on, everyone your provider lets sign in to the
application gets an account here on their first sign-in, as a viewer unless a
group maps to another role. There is no allowed-group setting on the OIDC side,
so limit who may use the application in the provider.

Flow details worth knowing:

- `GET /api/auth/oidc/start` stores a state + nonce server-side (10-minute
  TTL) and 302s to the IdP, with a cookie (`rp_oidc`) that ties the sign-in to
  your browser: a sign-in that another browser started cannot be finished in
  yours, so start it again if you see "this sign-in was not started in this
  browser". The callback validates state and nonce, exchanges
  the code over a back-channel POST authenticated with the client secret, and
  requires the id_token's `exp`, `iss` and `aud` claims and checks them (a token
  that leaves one out is turned away). It does not check the
  id_token's signature: the token comes straight from the IdP's token endpoint
  over HTTPS, in a request that only your client secret can make, which is what
  OIDC accepts for the authorization-code flow. The username comes from
  `preferred_username`, then `email`, then `sub`; groups from the `groups`
  (or `roles`) claim. A name makes a new account only when it is made of
  letters, digits and `. _ @ + -`, up to 64 characters (an account that
  exists already keeps signing in under its name), and a longer name is cut at 64.
- The session token is delivered in the URL **hash** fragment, so it never
  appears in server/proxy logs.
- All back-channel fetches are SSRF-guarded (no redirects, link-local/cloud-
  metadata targets rejected) — see [security.md](security.md).
- The start and the callback are rate-limited to 30 attempts/minute per IP each, and
  the server keeps at most 1,000 sign-ins that have started and not finished.

## SAML 2.0

**Prerequisites**: the `pysaml2` Python library **and** the `xmlsec1` binary
on the server (e.g. `pip3 install pysaml2` + your distro's `xmlsec1`/`xmlsec`
package; on Arch the AUR server package lists pysaml2 as an optdepend). Until
both are present the feature reports unavailable and its endpoints return 503
— `GET /api/saml/available` tells you which state you're in.

**In RemotePower** (Settings → Integrations → SAML 2.0), paste three values
from your IdP:

| Field | Config key | Notes |
|-------|-----------|-------|
| Enable SAML sign-in | `saml_enabled` | Enabling requires the entity ID, the SSO URL and the certificate. |
| IdP entity ID | `saml_idp_entity_id` | |
| IdP SSO URL (HTTP-Redirect) | `saml_idp_sso_url` | |
| IdP signing certificate | `saml_idp_x509_cert` | X.509, PEM or bare base64. |
| Username attribute | `saml_attr_username` | Optional; blank = use the SAML NameID. |
| Groups attribute | `saml_attr_groups` | Default `groups`. |
| Admin group | `saml_admin_group` | Legacy single admin group. |
| Allow IdP-initiated sign-in | `saml_allow_unsolicited` | Off is safer — see below. |
| SP entity ID | `saml_sp_entity_id` | Optional; blank = `https://<your-server>/api/saml/metadata`. Set it when your IdP registered another identifier for this server. |

**On the IdP**: hand it the SP metadata from `GET /api/saml/metadata` (the
"View SP metadata" button; public, no auth). The values it contains:

- **ACS URL**: `https://<your-server>/api/auth/saml/acs` (HTTP-POST binding)
- **SP entity ID**: defaults to `https://<your-server>/api/saml/metadata`;
  fill in the **SP entity ID** field on the SAML card when your IdP registered
  another identifier for this server.

Verification posture: pysaml2 enforces signatures (both the response *and*
the assertions must be signed), audience and validity window; RemotePower
adds `InResponseTo` matching against a 10-minute outstanding-request store
with one-time use, so an assertion can't be replayed. That's why
IdP-initiated ("unsolicited") sign-in is off by default — enabling it accepts
responses with no matching request. The sign-in is tied to your browser the
way the OIDC one is: the login route sets a cookie (`rp_saml`, `SameSite=None`
and `Secure`, which a browser sends with the identity provider's POST), and a
response that arrives without it is turned away. Over plain http a browser
would not keep that cookie, so nothing is tied there. The login route and the
ACS share the OIDC rate limit of 30/min/IP, the server keeps at most 1,000
requests that have started and not finished, and a successful login redirects
with the token in the URL hash exactly like OIDC.

## LDAP / LDAPS

**Prerequisite**: the `ldap3` library (`pip3 install ldap3` — pure Python, no
native deps). The container image has it since 8.0.2; before that you added it to
the image yourself, and until you did the LDAP option was hidden.

LDAP is a fallback on the **normal login form**: local users are verified
first, and only when local verification fails is LDAP tried. Flow: bind as a
service account → search for the user → re-bind as the found DN with the
submitted password → group checks.

Settings → Integrations → LDAP / LDAPS authentication:

| Field | Config key | Notes |
|-------|-----------|-------|
| Enable LDAP authentication | `ldap_enabled` | |
| LDAP URL | `ldap_url` | `ldaps://host:636` for TLS (use it). |
| Verify TLS cert | `ldap_tls_verify` | Default on; off only for self-signed CAs. |
| Timeout (s) | `ldap_timeout` | Default 5. |
| Service account DN | `ldap_bind_dn` | Blank = anonymous bind (rarely works). |
| Service account password | `ldap_bind_password` | Blank on save keeps the current one. **Prefer the `RP_LDAP_BIND_PASSWORD` env var** (systemd unit / container env) — it takes precedence, stays out of `config.json` and out of the backup export. |
| User search base | `ldap_user_base` | e.g. `ou=Users,dc=example,dc=com` |
| User filter | `ldap_user_filter` | `{u}` = username. AD: `(sAMAccountName={u})`, OpenLDAP/FreeIPA: `(uid={u})`. A filter matching more than one entry is treated as an error — tighten it. |
| Required group DN | `ldap_required_group` | Blank = anyone with valid creds may log in. |
| Admin group DN | `ldap_admin_group` | Members get `admin`. Finer roles come from the shared group → role map (matrix keys = group DNs, case-insensitive). |

Two test buttons: **Test connection** (`POST /api/ldap/test`) verifies the
service-account bind — the body may override saved config for
try-before-save; **Test user login** (`POST /api/ldap/test-user`) runs the
full authentication path for one user and reports the resolved DN/role
without creating a session. Both are for the platform operator: on a
multi-tenant install a tenant's administrator is refused.

LDAP users are auto-provisioned on first login (placeholder password hash, so
every later login goes back through LDAP) and are promoted on later logins —
to `admin` when they gain the admin group (any non-admin, except an account of the
`default` tenant on a multi-tenant install, which is refused and logged), or from
`viewer` up to their matrix-mapped role — never auto-demoted. Usernames are filter-escaped (RFC
4515), so directory injection via the login form isn't possible.

If LDAP itself is down, logins fall back to local-only and the failure is
recorded in the audit log (`login_ldap_error`) — the client sees a normal
invalid-credentials response, not revealing directory state.

## SCIM 2.0 provisioning

SSO/LDAP only ever *create* accounts on first login. SCIM closes the
offboarding gap: the IdP (Okta, Azure AD, OneLogin, …) can create users ahead
of time, assign roles, and **deactivate** them the moment they're offboarded
— which also kills their live sessions.

Settings → Integrations → SCIM provisioning: enable it (`scim_enabled`) and
set the **Bearer token** the IdP will authenticate with (`scim_token` —
leave blank to auto-generate on enable; shown once). Switching SCIM on, or setting a token, asks you to confirm your own
password or a one-time code first (a "step-up"), because the token can put any account in the admin group. An API key cannot do
it. Switching SCIM off does not ask. A token you type has to be at least 24 characters (the one the server makes has 43), and an
address that sends 20 wrong tokens in five minutes is answered `429` for every request, the right token included, until the five
minutes are over. A token typed before 8.0.2 that is shorter keeps working: replace it. On the IdP, point provisioning at:

```
https://<your-server>/api/scim/v2
```

What's implemented (all under the bearer token; the whole surface returns 404
while SCIM is disabled, so it doesn't advertise itself):

| Method | Path | Notes |
|--------|------|-------|
| GET/POST | `/api/scim/v2/Users` | List (supports `?filter=userName eq "x"`) / create. An email-style `userName` becomes the local part. New users start as **viewer**, JIT-compatible. |
| GET/PUT/PATCH/DELETE | `/api/scim/v2/Users/{id}` | `DELETE` and `active: false` **deactivate** (set `disabled`) rather than hard-delete — the audit trail survives, login and existing sessions die. Refuses to deactivate the last enabled admin. `PUT` and `PATCH` change only `active` (a `PUT` without it counts as `true`); the name, e-mail and role are not changed through them. |
| GET | `/api/scim/v2/Groups` | Groups are RemotePower **roles** 1:1 (built-ins + custom roles). `POST` returns 501 — roles are defined in RemotePower, not by the IdP. |
| GET/PUT/PATCH | `/api/scim/v2/Groups/{role}` | PATCH members add/remove assigns/clears that role (removal reverts the user to `viewer`); refuses to strip the last admin. This is the push-style alternative to the JIT group→role matrix. |
| GET | `/api/scim/v2/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas` | Discovery documents some IdPs require. |

A deactivated account is refused at login even with valid credentials (local
*and* LDAP), and `verify_token` rejects its existing sessions.

---

## Which tenant a new account lands in (multi-tenant installs)

Skip this if you run one organisation on the instance — tenancy is off by
default and none of it applies.

**SSO-provisioned accounts land in the tenant you name** — set
**Settings → Security → Tenant for SSO-provisioned users**
(`sso_default_tenant`). OIDC, SAML, SCIM and LDAP all stamp it.

This matters because a user with `role=admin` in the built-in `default` tenant
is a **platform superadmin**, the account that sees and manages *every*
tenant. An account created by an IdP group that maps to `admin`, with no tenant
named, would silently become one, and there would be no way to say "admin *of*
Acme".

RemotePower refuses to do that by accident. In exactly that situation —
multi-tenancy enforced, `sso_default_tenant` unset, mapped role `admin` — the
account is created as a **viewer** and the audit log records the demotion and
its reason. Set the field (to `default` if a platform operator really is what
you want, or to a tenant id for an admin scoped to it) and the mapped role
applies to a new account. A viewer that already exists in the default tenant is
not promoted to admin by an OIDC, SAML or LDAP group on such an install, whatever
this field says; the audit log records `oidc_role_promotion_refused`,
`saml_role_promotion_refused` or `ldap_role_promotion_refused`. Move the account
into a tenant, or promote it by hand. With multi-tenancy off it changes nothing: everyone already resolves to
the default tenant.

**`POST /api/users` and Admin → Users stamp the creator's tenant**: an account a
platform superadmin creates by hand lands in `default`, and one a tenant admin
creates lands in that admin's tenant. To place an account in another tenant, assign it
explicitly:


```bash
curl -sS -X POST https://rp.example.com/api/tenants/<tenant-id>/users \
  -H "X-Token: $SUPERADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"username":"acme-admin"}'
```

Practical consequences for a federated multi-tenant deployment:

- **One IdP per instance.** `sso_group_roles` (the group→role map) is
  instance-wide, and only a platform superadmin may change it. There is no
  per-tenant IdP and no per-tenant group map.
- **A group that maps to `admin` does not mint superadmins by accident** —
  see above. It still cannot express a PER-GROUP tenant: every JIT-provisioned
  user from this instance's IdP lands in the one tenant `sso_default_tenant`
  names. Federating several customers from one IdP still needs each account
  reconciled to its tenant during onboarding.
- **SCIM carries no tenant of its own.** The IdP can create, role-assign and
  deactivate users; which tenant they land in comes from
  `sso_default_tenant`, not from the SCIM payload. Moving a user between
  tenants stays a superadmin action against `/api/tenants/{id}/users`.
- **API keys do inherit the creating user's tenant**, so a tenant admin's key
  stays confined to that tenant. A key made before 6.1.1 has no stored tenant. The first
  time it is used, the server ties it to the tenant of the account its user label names
  and stores that, so deleting or re-creating the account later does not move the key. On
  a multi-tenant install a key whose label names no account (the default label `api`
  never did) is switched off, with the reason on its row in **Admin → API Keys**. Make a
  new key to replace it.
- **Audit it periodically.** `GET /api/tenants` returns a `user_count` per
  tenant; anything in `default` that is not your own platform staff is an
  unintended superadmin.

The full tenant onboarding workflow — creating tenants, assigning hosts,
per-tenant branding, what is and is not actually isolated — is in
[scaling.md](scaling.md#multi-tenancy--one-instance-several-customers).

---

## Interaction with local accounts and MFA

- **Local passwords stay primary.** The login form always tries the local
  users store first; SSO/LDAP never has to be reachable for a local admin to
  get in.
- **TOTP / passkeys apply to the password login path** — including LDAP
  logins (the second factor lives on the RemotePower user record). SAML and
  OIDC sign-ins mint a session directly from the IdP's assertion and do
  **not** prompt for a local second factor: for federated users, enforce MFA
  at the IdP.
- **SSO-provisioned accounts have no local password.** A few high-impact
  actions (e.g. clearing the audit log) require re-entering a *local* admin
  password — an SSO-only admin must first set one under My Account, or use an
  admin account that has one.
- **SSO-only mode** (Settings → Security, config `sso_only`): refuses
  local-password logins whenever OIDC or SAML is actually enabled — mandate
  IdP auth org-wide. Break-glass: a user record flagged `local_login: true`
  is always exempt; there is **no UI toggle** for that flag — set it on an
  emergency admin in the users store *before* enabling SSO-only, or you can
  lock yourself out. LDAP logins are not blocked by SSO-only (it's treated as
  an IdP path). The safeguard: if no IdP is enabled, `sso_only` does nothing.
- **Admin → Users, Source column**: the user list shows each account's origin
  (`local`, `saml`, `oidc` or `scim`; LDAP accounts show `local`) and MFA
  state, so you can see who is IdP-managed at a glance.
- SSO sessions are ordinary sessions: same TTL, same per-user session cap,
  same My Account → Sessions listing.

## Troubleshooting

- **No SSO button on the login page** — the method isn't (fully) enabled:
  OIDC needs `oidc_enabled` + issuer; SAML needs `saml_enabled` + SSO URL.
  Check `GET /api/public-info`. An old link to an SSO start address answers 404
  while that method is not set up.
- **SAML section says unavailable / endpoints 503** — `pysaml2` or `xmlsec1`
  is missing on the server. `GET /api/saml/available` reports both
  availability and configured state.
- **OIDC misbehaves** — run **Test discovery** first; it flags the usual
  suspects. A `redirect_uri mismatch` at the IdP means the registered URI
  differs from the one on the card (scheme comes from `X-Forwarded-Proto`
  when proxied — make sure nginx sets it).
- **"no outstanding SAML request (replay or unsolicited response)"** — the
  sign-in took longer than the 10-minute request TTL, or the IdP initiated
  the login while "Allow IdP-initiated" is off.
- **429 "Too many SSO attempts"** — the per-IP limit (30/minute) on the
  callback/ACS; wait a minute.
- **LDAP** — use the two test buttons; "filter matches >1 user" means the
  user filter needs tightening. Check the audit log for `login_ldap_error`
  (directory unreachable) — the login form intentionally shows a generic
  failure.
- OIDC token-exchange failures log only the HTTP status and the OAuth error
  code, never the IdP response body (it can echo the client secret) — check
  the IdP's own logs for detail.

Implementation: `server/cgi-bin/api.py` (`handle_oidc_*`, `handle_saml_*`,
`handle_ldap_test*`, `handle_scim_*`, `_role_from_groups`,
`_provision_or_promote_user`, `_sso_only_blocks`);
`server/cgi-bin/saml_auth.py` and `server/cgi-bin/ldap_auth.py` (the pure
protocol modules).

Related: [security.md](security.md) for the crypto/verification posture and
hardening checklist, [threat-model.md](threat-model.md) for the SSO rows in
the STRIDE matrix, [settings.md](settings.md) for the surrounding Settings
tabs, [admin-guide.md](admin-guide.md) for operations.
