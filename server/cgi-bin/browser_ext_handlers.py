"""RemotePower — what the browsers of the hosts have installed as extensions, across the fleet (8.0.2)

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


import browser_extensions as BX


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

def handle_browser_extensions():
    """GET /api/browser-extensions?q=<part of an id or a name>&risky=1 -- the extensions the browsers of the hosts hold, one entry for each extension, across the hosts the caller can
    see (8.0.2). Any signed-in role may ask, and only the hosts it can see are read: the set is confined by role scope and tenant (`_scope_filter_devices`) before it is looked at, so a
    tenant's administrator or a scoped role gets its own hosts' extensions and counts nothing else. A host that was decommissioned is left out. Read-only; what the answer holds came from a
    host and was cleaned when it was stored (browser_extensions.clean), and the page writes it as text."""
    A.require_auth()
    if A.method() != 'GET':
        A.respond(405, {'error': 'Method not allowed'})
    qs = A.urllib.parse.parse_qs(A._env('QUERY_STRING', '') or '')
    q = str((qs.get('q') or [''])[0])[:80]
    risky = str((qs.get('risky') or [''])[0]).lower() in ('1', 'true', 'yes')
    devices = {k: d for k, d in A._scope_filter_devices(A._load_ro(A.DEVICES_FILE) or {}).items() if isinstance(d, dict) and not d.get('decommissioned')}
    out = BX.fleet_view(devices, q, risky)
    out['ok'] = True
    out['hosts_total'] = len(devices)
    A.respond(200, out)
