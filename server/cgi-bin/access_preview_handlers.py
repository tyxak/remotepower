"""RemotePower — what a role or an account can do and see, worked out by the checks that enforce it (8.0.2)

A bound-module carve-out following the tls_ct_handlers / dmarc_handlers /
rack_ipam_handlers pattern:

  - api.py execs a PRIVATE instance and binds its own ``globals()`` here, so
    every api service is reached as ``A.<name>`` — a DYNAMIC attribute lookup,
    which keeps the test suite's monkeypatching of api.respond / api.save / …
    working, and resolves identically under the CGI (__main__) and
    imported-module (wsgi.py/scheduler.py) models.
  - api.py then from-imports every public + private name back into its own
    globals, so the route tables, main()'s _safe() cadence and scheduler.py's
    CADENCE tuple keep resolving the names unchanged.
  - Calls BETWEEN these functions ALSO go through ``A.`` so a test that patches
    one of them is seen by its caller.

Constants stay in api.py and are read here through A. Pure logic goes in a
sibling module (imported directly, like dmarc_monitor / tls_monitor).
"""


class _ApiNamespace:
    __slots__ = ('_g',)

    def __init__(self, g):
        self._g = g

    def __getattr__(self, name):
        try:
            return self._g[name]
        except KeyError:
            raise AttributeError(f'api namespace has no {name!r}') from None


A = None


def bind(api_globals):
    """Called once by api.py right after importing this module, with
    api's ``globals()``."""
    global A
    A = _ApiNamespace(api_globals)


# ── handlers ─────────────────────────────────────────────────────────────────

PREVIEW_HOSTS_SHOWN = 15  # host names listed under the count

# What a built-in role may read beyond the fleet, as the gates read it: `require_admin_or_auditor_auth` lets the auditor role into the audit log, the evidence pack and the security
# posture, and `require_admin_or_finance_auth` lets the finance role into the billing pages. A custom role has neither, and the administrator reads everything (the answer says `admin`).
_OVERSIGHT = {'auditor': ('audit_log', 'evidence_pack', 'security_posture'), 'finance': ('billing',)}
_BUILTIN_ROLES = ('admin', 'viewer', 'mcp', 'auditor', 'finance')


def _scope_view(scope):
    """The scope of a role as the preview prints it: its kind and up to 50 values, all text."""
    scope = scope if isinstance(scope, dict) else {}
    kind = scope.get('type') if isinstance(scope.get('type'), str) else 'all'
    values = [str(v)[:64] for v in (scope.get('values') if isinstance(scope.get('values'), list) else []) if isinstance(v, (str, int))][:50]
    return {'type': kind[:16], 'values': values}


def access_of(role, username=None):
    """What a person holding `role` is given, worked out with the functions that enforce it and not with a copy of their rules: the permissions of `_resolve_role`, the tenant of the
    account (`_user_tenant`, and the platform operator, an administrator of the built-in tenant, is confined to none when tenancy is on) and `_device_in_scope` for the role's scope.
    The hosts are counted over what the CALLER can see, so the answer never names a host the caller may not: an administrator of a tenant previews inside their own tenant."""
    resolved = A._resolve_role(role)
    scope = resolved['scope'] if isinstance(resolved['scope'], dict) else {'type': 'all'}
    universe = A._scope_filter_devices(A._load_ro(A.DEVICES_FILE) or {})
    gate = None
    if username is not None and A._tenancy_enforced() and not (role == 'admin' and A._user_tenant(username) == A.DEFAULT_TENANT):
        gate = A._user_tenant(username)
    seen = {k: d for k, d in universe.items() if isinstance(d, dict) and (gate is None or A._device_tenant(d) == gate) and A._device_in_scope(scope, d)}
    names = sorted(str(d.get('name') or k) for k, d in seen.items())
    admin = bool(resolved.get('admin'))
    granted = set(resolved['permissions'])
    return {
        'ok': True,
        'role': role,
        'admin': admin,
        'read_only': not admin and not granted,
        'oversight': list(_OVERSIGHT.get(role, ())),
        'permissions': [{'name': p, 'granted': p in granted} for p in A._RBAC_PERMS],
        'scope': _scope_view(scope),
        'tenant': gate,
        'hosts': {'count': len(seen), 'of': len(universe), 'names': names[:PREVIEW_HOSTS_SHOWN], 'more': max(0, len(names) - PREVIEW_HOSTS_SHOWN)},
    }


def handle_access_preview():
    """GET /api/access/preview?user=<account> or ?role=<name> — what an account, or a role on its own, can do and see (8.0.2, admin). The answer is worked out by the same functions that
    refuse a request (see access_of), so it says what would happen and not what the settings page suggests: the action permissions, whether the role is read-only or reads the audit
    and billing pages, the scope, and how many of the caller's own hosts it reaches, with the first few names. An account that the caller may not see and one that does not exist are
    answered alike (404)."""
    A.require_admin_auth()
    if A.method() != 'GET':
        A.respond(405, {'error': 'Method not allowed'})
    qs = A.urllib.parse.parse_qs(A._env('QUERY_STRING', '') or '')
    user = str((qs.get('user') or [''])[0]).strip()[:128]
    role = str((qs.get('role') or [''])[0]).strip()[:64]
    if bool(user) == bool(role):
        A.respond(400, {'error': 'Give either user or role'})
    if user:
        rec = (A._load_ro(A.USERS_FILE) or {}).get(user)
        if not isinstance(rec, dict) or not A._user_tenant_visible(user):
            A.respond(404, {'error': 'User not found'})
        out = access_of(str(rec.get('role') or 'admin'), user)
        out['user'] = user
        A.respond(200, out)
    if role not in _BUILTIN_ROLES and role not in A._custom_role_names():
        A.respond(404, {'error': 'role not found'})
    A.respond(200, access_of(role))
