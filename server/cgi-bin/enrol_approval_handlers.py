"""RemotePower — approving or rejecting a host that enrolled with a token that asks for approval (8.0.2)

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
# A token made with require_approval lets a host enrol and then holds it: the host exists in the list, but it is quarantined (no command reaches it), not monitored (no alert, health or SLA
# counts it) and its token opens nothing but the heartbeat that tells it to wait (api.py: _device_token_ok, the first branch of handle_heartbeat). These two routes end the wait.


def handle_device_approve(dev_id):
    """POST /api/devices/<id>/approve — let a host that is waiting for approval in (admin). The host becomes an ordinary one: it can be sent commands and it is monitored. The routes under
    /api/devices/<id>/ are confined to the caller's own hosts and tenant before this runs, so a tenant's administrator approves only their own."""
    actor = A.require_admin_auth()
    if A.method() != 'POST':
        A.respond(405, {'error': 'Method not allowed'})
    if not A._validate_id(dev_id):
        A.respond(404, {'error': 'Host not found'})
    with A._LockedUpdate(A.DEVICES_FILE) as devices:
        dev = devices.get(dev_id)
        if not isinstance(dev, dict):
            A.respond(404, {'error': 'Host not found'})
        if not A._pending_approval(dev):
            A.respond(409, {'error': 'This host is not waiting for approval'})
        # back to what a host that enrolled without approval has: none of the three keys
        for key in ('pending_approval', 'quarantined', 'monitored'):
            dev.pop(key, None)
        name = str(dev.get('name') or dev_id)
        hostname, ip = str(dev.get('hostname') or ''), str(dev.get('ip') or '')
    A.audit_log(actor, 'host_approved', f'dev={dev_id} name={A._log_field(name, 64)}')
    # The enrolment is announced again, now that the host is let in: what it starts (an automation rule on a new host) did not run while it waited.
    A.fire_webhook('device_enrolled', {'device_id': dev_id, 'device_name': name, 'host': hostname, 'ip': ip, 'source': 'approval', 'detail': f'approved by {actor}'})
    A.respond(200, {'ok': True, 'name': name})


def handle_device_reject(dev_id):
    """POST /api/devices/<id>/reject — turn away a host that is waiting for approval (admin): the host and what it sent are deleted, as when a host is deleted, and its token stops working.
    Only a host that is waiting can be rejected here; deleting any other host is the delete route's."""
    actor = A.require_admin_auth()
    if A.method() != 'POST':
        A.respond(405, {'error': 'Method not allowed'})
    if not A._validate_id(dev_id):
        A.respond(404, {'error': 'Host not found'})
    dev = (A._load_ro(A.DEVICES_FILE) or {}).get(dev_id)
    if not isinstance(dev, dict):
        A.respond(404, {'error': 'Host not found'})
    if not A._pending_approval(dev):
        A.respond(409, {'error': 'This host is not waiting for approval'})
    # The host is deleted only if it still waits when the lock is taken: an administrator who approved it a moment after the read above has let it in, and it is not theirs to delete.
    done = A._purge_device(dev_id, only_if=A._pending_approval)
    if done is None:
        A.respond(409, {'error': 'This host is not waiting for approval'})
    if not done:
        A.respond(404, {'error': 'Host not found'})
    # The host is gone after this, so the line says which it was: its name, address and organisation as the list showed them.
    A.audit_log(actor, 'host_rejected', f'dev={dev_id} name={A._log_field(dev.get("name") or dev_id, 64)} ip={A._log_field(dev.get("ip") or "", 45)} tenant={A._log_field(dev.get("tenant") or A.DEFAULT_TENANT, 64)}')
    A.respond(200, {'ok': True})
