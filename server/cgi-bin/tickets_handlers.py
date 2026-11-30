"""RemotePower — helpdesk ticket subsystem (handlers + IMAP/SLA engines).

The PILOT of the bound-module decomposition pattern for api.py's
request-coupled subsystems (distinct from the pure-sibling pattern of
notify.py / checks.py / integrations.py, which cannot host handlers):

  - api.py execs a PRIVATE instance of this module and binds its own
    ``globals()`` here (see api.py's loader block for why), and every api
    service is accessed as ``A.<name>`` — a DYNAMIC attribute lookup, so
    the test suite's monkeypatching of api.respond / api.require_auth /
    api.method keeps working unchanged, and the CGI (__main__) and
    imported-module (wsgi.py/scheduler.py) execution models both resolve
    to the same live namespace.
  - api.py then from-imports every public and private name back into its
    own globals, so the route tables (globals()[name]) and every existing
    internal caller are untouched.
  - Constants (TICKETS_FILE, TICKET_STATUSES, MAX_TICKETS, ...) stay in
    api.py — this module reads them through A. as well.

Calls BETWEEN these functions also go through ``A.`` — in the monolith
every call resolved through the module dict, so tests monkeypatch e.g.
api._tickets_enabled and expect handlers to see it. Adding a ticket
feature: edit here; if it needs a new route, add the row in
api.py's _PATTERN_ROUTE_DEFS / _build_exact_routes as usual.
"""
import os
import re
import secrets
import sys
import time
import urllib

import textfmt

# The api namespace, bound by api.py at import time (see bind()). A dict-backed
# proxy rather than the module object: under the runpy CGI shim the executing
# api namespace is NOT reliably in sys.modules, and the test suite exec's api
# via importlib without registering it — globals() is the ONE live view that
# exists identically under every execution model. Attribute lookups are
# dynamic, so tests monkeypatching api.respond/api.method are seen here
# (a module object's __dict__ IS the same dict).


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

def _tickets_enabled():
    # v6.0.0 made the ticket system standard and hard-coded this True, ignoring
    # the config key entirely. v6.1.2 restores a real switch — but as an OPT-OUT
    # (default ON, so nothing changes for anyone who leaves it alone), because a
    # minimal homelab shouldn't have to carry a helpdesk it never opens.
    # Single source of truth: api._MODULES / api._module_on.
    return A._module_on('tickets')


def _ticket_sla_policy(ttype=None):
    """Per-priority SLA response targets in hours (config override merged on
    defaults). docs/master-improvement-scoping-internal.md #81: an optional
    ttype ('incident'/'request'/'change') resolves against the
    ``ticket_sla_by_type`` config override first -- a type's rule need only
    set the priorities it wants to override; unset priorities fall through to
    the type-agnostic ``ticket_sla`` policy this always returns.

    Reads the config without copying it: the list asks once per ticket, and a
    copy of the whole config three times a ticket made 74 tickets cost 231 copies."""
    raw = (A._config_ro() or {}).get('ticket_sla') or {}
    out = dict(A.TICKET_SLA_DEFAULT_HOURS)
    for k in (1, 2, 3, 4):
        try:
            v = float(raw.get(str(k), raw.get(k)))
            if v > 0:
                out[k] = v
        except (TypeError, ValueError, OverflowError):
            pass
    if ttype and ttype in A.TICKET_TYPES:
        by_type = (A._config_ro() or {}).get('ticket_sla_by_type') or {}
        type_raw = by_type.get(ttype) or {}
        for k in (1, 2, 3, 4):
            try:
                v = float(type_raw.get(str(k), type_raw.get(k)))
                if v > 0:
                    out[k] = v
            except (TypeError, ValueError, OverflowError):
                pass
    return out


def _ticket_auto_route(ttype):
    """docs/master-improvement-scoping-internal.md #81: optional default
    group/assignee for newly-created tickets of a given type, config key
    ``ticket_auto_route`` = {ttype: {'group':.., 'assignee':..}}. Returns
    (group, assignee), either possibly ''. Only applied when the CREATE
    request didn't already specify its own group/assignee -- an explicit
    operator choice always wins."""
    if not ttype or ttype not in A.TICKET_TYPES:
        return '', ''
    rules = (A.load(A.CONFIG_FILE) or {}).get('ticket_auto_route') or {}
    rule = rules.get(ttype) or {}
    if not isinstance(rule, dict):
        return '', ''
    return (A._sanitize_str(str(rule.get('group', '')), 64),
            A._sanitize_str(str(rule.get('assignee', '')), 64))


def _business_hours_cfg():
    """W2-29: business-hours calendar for SLA clocks. {enabled, tz_offset_min,
    weekly: {'0'..'6': [[startMin,endMin],...]}, holidays: ['YYYY-MM-DD']}.
    weekday 0=Monday..6=Sunday. Absent/disabled → wall-clock SLA (unchanged).

    7.4.9: the calendar can be a named time period (Settings → Time periods), which has the same shape and a real time zone. A
    period that has been removed falls back to the calendar typed here."""
    c = (A._config_ro() or {}).get('ticket_business_hours')
    if not (isinstance(c, dict) and c.get('enabled')):
        return None
    if c.get('period'):
        per = A.time_periods_mod.find((A._config_ro() or {}).get('time_periods'), c.get('period'))
        if per is not None:
            return per
    spec = dict(c)
    if spec.get('tz_offset_min') is None:
        spec['tz_offset_min'] = 0       # a calendar typed here without an offset has always been read in UTC
    return spec


def _business_deadline(start_ts, seconds, spec):
    """Pure: wall-clock instant by which `seconds` of BUSINESS time elapse from
    `start_ts`, walking forward through the calendar's open windows only (the
    clock 'pauses' overnight / weekends / holidays). Falls back to wall-clock if
    no windows are configured so a misconfigured calendar can't push a deadline
    to infinity. 7.4.9: the walk is time_periods.business_deadline, the one reading
    of a calendar that quiet hours, after-hours and maintenance windows share."""
    return A.time_periods_mod.business_deadline(start_ts, seconds, spec)


def _ticket_sla(t, policy=None):
    """Return (due_ts, breached) for a ticket from its priority + created_at.
    W2-29: when a business-hours calendar is enabled, the SLA target counts only
    business time (clock pauses outside hours). #81: an explicit `policy` (a
    caller opting into a specific what-if priority->hours dict, e.g. tests) is
    honoured as-is, priority-only, with no type merge; the normal no-`policy`
    path resolves this ticket's own type-aware policy via
    `_ticket_sla_policy(t.get('type'))`."""
    policy = policy or A._ticket_sla_policy(t.get('type'))
    hours = policy.get(A._coerce_priority(t.get('priority', 4)), 72)
    created = int(t.get('created_at') or 0)
    bh = _business_hours_cfg()
    if bh:
        due = _business_deadline(created, int(hours * 3600), bh)
    else:
        due = created + int(hours * 3600)
    open_st = ('ongoing', 'pending_customer', 'pending_internal')
    breached = bool(t.get('status') in open_st and int(time.time()) > due)
    return due, breached


def _ticket_public(t):
    out = {k: t.get(k) for k in ('id', 'number', 'subject', 'type', 'status',
           'device_id', 'device_name', 'alertid', 'to_email', 'parent', 'priority',
           'assignee', 'group', 'affected_devices', 'new_reply', 'created_by',
           'created_at', 'updated_at', 'csat')}
    # W2-29: server-computed SLA due/breached so the list honours the
    # business-hours calendar (the client used to derive it wall-clock).
    due, breached = _ticket_sla(t)
    out['sla_due'] = due
    out['sla_breached'] = breached
    return out


def handle_tickets():
    """GET /api/tickets[?q=&status=&type=] list/search, or POST create."""
    if not A._tickets_enabled():
        A.respond(404, {'error': 'ticket system is disabled'})
    if A.method() == 'GET':
        A.require_auth()
        # 7.4.9: a tenant user lists their tenant's tickets (see api._ticket_tenant), not the whole store.
        tickets = A._visible_tickets((A.load(A.TICKETS_FILE) or {}).get('tickets') or [])
        qs = urllib.parse.parse_qs(A._env('QUERY_STRING', '') or '')
        q = (qs.get('q') or [''])[0].lower().strip()
        st = (qs.get('status') or [''])[0]
        ty = (qs.get('type') or [''])[0]
        out = []
        for t in tickets:
            if st and t.get('status') != st:
                continue
            if ty and t.get('type') != ty:
                continue
            hay = (f"{t.get('number','')} {t.get('subject','')} {t.get('device_name','')} "
                   f"{t.get('group','')} {t.get('assignee','')}").lower()
            if q and q not in hay:
                continue
            out.append(A._ticket_public(t))
        out.sort(key=lambda x: x.get('updated_at') or 0, reverse=True)      # a key that is present and null is not 0
        A.respond(200, {'ok': True, 'tickets': out[:1000]})
    if A.method() != 'POST':
        A.respond(405, {'error': 'Method not allowed'})
    # v5.8.0 (SECURITY): creating a ticket mutates shared helpdesk state, so it
    # must be gated on a write-capable role — bare require_auth() admitted the
    # read-only roles (viewer/mcp/auditor/finance). Same fix as ticket email/delete.
    actor = A.require_write_role('open a ticket')
    body = A.get_json_obj()
    subject = A._sanitize_str(str(body.get('subject', '')), 200).strip()
    ttype = str(body.get('type', 'incident')).strip().lower()
    if ttype not in A.TICKET_TYPES:
        ttype = 'incident'
    device_id = str(body.get('device_id', '')).strip()
    alert_internal = str(body.get('alert_id', '')).strip()
    now = int(time.time())
    # Scope-filtered: `affected_devices` and the primary `device_id` are both
    # validated against this set, and the ticket detail view later resolves
    # those ids to HOSTNAMES. Naming a device the caller cannot see turned the
    # ticket into a cross-tenant name oracle.
    _all_devices = A.load(A.DEVICES_FILE) or {}
    devices = A._scope_filter_devices(_all_devices)
    # 7.4.9: a ticket belongs to the tenant of its host, so naming a host the caller cannot see would put the ticket in another
    # tenant's list. An id that matches no host at all (a host that was removed) is kept as it always was.
    # 8.0.2: except for a caller confined to a tenant: for them an id no host has answers like a host of another tenant, or the two could be told apart.
    if device_id and device_id not in devices and (device_id in _all_devices or A._tenant_gate() is not None):
        A.respond(404, {'error': 'Host not found'})
    dev_name = (devices.get(device_id) or {}).get('name', '') if device_id else ''
    alertid = ''
    number = None
    if alert_internal:
        al = next((a for a in ((A.load(A.ALERTS_FILE) or {}).get('alerts') or [])
                   if a.get('id') == alert_internal), None)
        # SEC (v6.2.3): don't let a cross-tenant alert_id be linked/auto-acked/
        # stamped — 404 to hide its existence (mirrors the alert mutation handlers).
        # 7.4.9: this runs before the lookup below, which would otherwise return another tenant's ticket for that alert.
        # 8.0.2 (the second independent read): and not an alert that the caller's scope does not show (the alert list is narrowed the same way): a key limited to part of the fleet made a ticket
        # on another group's host, with the alert's whole text as its internal note, and the alert was acknowledged in its name.
        if al and (not A._alert_tenant_visible(al) or not A._filter_alerts_for_caller([al])):
            A.respond(404, {'error': 'alert not found'})
        # one ticket per alert — return the existing one if present
        for t in A._visible_tickets((A.load(A.TICKETS_FILE) or {}).get('tickets') or []):
            if t.get('alert_id') == alert_internal:
                A.respond(200, {'ok': True, 'id': t['id'], 'number': t['number'], 'existing': True})
        if al:
            alertid = al.get('alertid', '')
            number = A._alert_seq_num(alertid)   # alert-derived number = alert seq
            ttype = 'incident'                 # alerts are always incidents
            if not subject:
                subject = al.get('title') or al.get('event') or 'Alert'
            if not device_id:
                device_id = al.get('device_id', '')
                dev_name = al.get('device_name', '')
    # priority: alert-derived tickets inherit the alert severity (Major=1 is manual-only);
    # standalone tickets default to Low(4) unless the operator picks one.
    if alert_internal and 'priority' not in body:
        priority = A._severity_to_priority(
            (next((a for a in ((A.load(A.ALERTS_FILE) or {}).get('alerts') or [])
                   if a.get('id') == alert_internal), {}) or {}).get('severity'))
    else:
        priority = A._coerce_priority(body.get('priority', 4))
    if not subject:
        A.respond(400, {'error': 'subject required'})
    # multiple affected devices (validated); primary device_id is included first
    affected = []
    for _d in A.as_list(body.get('affected_devices'), 50):
        _d = str(_d).strip()
        if A._validate_id(_d) and _d in devices and _d not in affected:
            affected.append(_d)
    if device_id and device_id not in affected:
        affected.insert(0, device_id)
    # parent (master) ticket by #RP number
    parent_id = ''
    _pn = re.sub(r'[^0-9]', '', str(body.get('parent_number', '')))
    if _pn:
        try:
            _pnum = int(_pn)
        except (TypeError, ValueError, OverflowError):
            _pnum = None
        if _pnum is not None:
            _pt = next((x for x in A._visible_tickets((A.load(A.TICKETS_FILE) or {}).get('tickets') or [])
                        if int(x.get('number') or 0) == _pnum), None)
            if _pt:
                parent_id = _pt['id']
    # #81: type-based auto-routing default group/assignee -- only fills in
    # what the operator didn't already specify; an explicit choice always wins.
    _route_group, _route_assignee = _ticket_auto_route(ttype)
    # Seed the ticket with the FULL alert detail as an internal note — the alert
    # title (→ subject) only kept the first item + a "(+N more)" count; this
    # expands it from the live source so the ticket stands on its own.
    _seed_msgs = []
    if alert_internal and al:
        _detail = A._alert_ticket_detail(al, (devices or {}).get(device_id) if device_id else None)
        if _detail:
            _seed_msgs = [{'direction': 'note', 'author': 'alert', 'ts': now, 'body': _detail}]
    with A._LockedUpdate(A.TICKETS_FILE) as store:
        tickets = store.setdefault('tickets', [])
        # 8.0.2 (the fifth read): per organisation, and (the seventh) the one that will read the ticket: a key of the operator that is limited to a label that a tenant's hosts carry opens a ticket for a
        # host of the tenant, which counts it, and it was checked against the operator's count and never stopped
        if A._pool_full(tickets, A.MAX_TICKETS, {'device_id': device_id, 'affected_devices': affected, 'created_by': actor, 'tenant_gate': A._tenant_gate()},
                        owner_of=A._ticket_tenant):
            A.respond(400, {'error': f'ticket limit reached (max {A.MAX_TICKETS})'})
        if number is None:
            seq = int(store.get('ticket_seq') or 0) + 1
            store['ticket_seq'] = seq
            number = A.TICKET_STANDALONE_BASE + seq
        tid = A._fresh_id('tk_', 5, tickets)      # 8.0.2 (the eighteenth read): asked of the store that the ticket goes into, under its lock
        tickets.append({
            'id': tid, 'number': number, 'subject': subject, 'type': ttype,
            'status': 'ongoing', 'device_id': device_id, 'device_name': dev_name,
            'alert_id': alert_internal, 'alertid': alertid,
            'to_email': A._sanitize_str(str(body.get('to_email', '')), 200),
            'affected_devices': affected, 'parent': parent_id, 'priority': priority,
            'assignee': A._sanitize_str(str(body.get('assignee') or _route_assignee or actor), 64),
            'group': A._sanitize_str(str(body.get('group') or _route_group), 64),
            'created_by': actor, 'created_at': now, 'updated_at': now,
            'messages': _seed_msgs,
            # 8.0.2 (the fifth read): whose ticket it is when it names no host: the tenant of the caller (None for the operator). The store reads the owner from the host, then from the account that opened
            # it, and a key is no account: a ticket that a tenant's key opened with no host belonged to the operator, which read the tenant's text as its own and left the tenant without its ticket.
            'tenant_gate': A._tenant_gate(),
            'scope_gate': A._caller_scope_stamp(),      # 8.0.2 (the nineteenth read): whose share the ticket counts against, when a scope limits its maker
        })
    # Link the ticket number back onto the source alert (collect-then-write, no nesting)
    if alert_internal:
        may_ack = A._may_touch_alert_state()   # strict-mode guard (no-op ack for viewers)
        try:
            with A._LockedUpdate(A.ALERTS_FILE) as astore:
                for a in (astore.get('alerts') or []):
                    if a.get('id') == alert_internal:
                        a['rp_ticket'] = number
                        a['rp_ticket_id'] = tid
                        # Opening a ticket = taking ownership -> auto-ack the alert
                        # (only if the caller is allowed to mutate alert state).
                        if may_ack and not a.get('resolved_at') and not a.get('acknowledged_at'):
                            a['acknowledged_by'] = actor
                            a['acknowledged_at'] = int(time.time())
                        break
        except Exception:
            pass
    A.audit_log(actor, 'ticket_create', f'#{number} type={ttype} dev={device_id}')
    A.fire_webhook('ticket_opened', {
        'number': number, 'ticket_id': tid, 'subject': subject,
        'priority': priority, 'type': ttype,
        'assignee': body.get('assignee') or _route_assignee or actor,
        'group': str(body.get('group') or _route_group)[:64], 'device_id': device_id,
        'device_name': dev_name, 'source': 'operator'})
    A.respond(200, {'ok': True, 'id': tid, 'number': number})


def handle_ticket_get(tid):
    if not A._tickets_enabled():
        A.respond(404, {'error': 'ticket system is disabled'})
    A.require_auth()
    # 7.4.9: the parent and the children are looked up among the tickets the caller may see too, so a link never names one that
    # belongs to another tenant.
    all_t = A._visible_tickets((A.load(A.TICKETS_FILE) or {}).get('tickets') or [])
    t = next((x for x in all_t if x.get('id') == tid), None)
    if not t:
        A.respond(404, {'error': 'ticket not found'})
    # Opening the ticket clears the "new customer reply" badge (read receipt).
    # Only a write-capable operator clears it — a pure read-only role (viewer/
    # mcp/auditor/finance) peeking must not mutate the shared unread state.
    if t.get('new_reply') and A._caller_can_write():
        try:
            with A._LockedUpdate(A.TICKETS_FILE) as _st:
                _tk = next((x for x in (_st.get('tickets') or []) if x.get('id') == tid), None)
                if _tk:
                    _tk['new_reply'] = False
            t['new_reply'] = False
        except Exception:
            pass
    # Filtered on READ as well as on write: a ticket created before this fix,
    # or by a superadmin, can still name a device this caller cannot see, and
    # resolving it would hand over the hostname. An unresolvable id falls back
    # to the id itself, exactly as it already did for a deleted device.
    devs = A._scope_filter_devices(A.load(A.DEVICES_FILE) or {})
    resp = dict(t)
    resp['affected_devices_resolved'] = [
        {'id': d, 'name': (devs.get(d) or {}).get('name', d)} for d in (t.get('affected_devices') or [])]
    resp['parent_ticket'] = None
    if t.get('parent'):
        _p = next((x for x in all_t if x.get('id') == t['parent']), None)
        if _p:
            resp['parent_ticket'] = {'id': _p['id'], 'number': _p['number'], 'subject': _p.get('subject', '')}
    resp['children'] = [
        {'id': c['id'], 'number': c['number'], 'subject': c.get('subject', ''), 'status': c.get('status', '')}
        for c in all_t if c.get('parent') == t['id']]
    _due, _breached = A._ticket_sla(t)
    resp['sla_due'] = _due
    resp['sla_breached'] = _breached
    A.respond(200, {'ok': True, 'ticket': resp})


def _clean_sla_hours(raw, base_for_defaults=None):
    """Pure: coerce a {'1'..'4': hours} dict to validated floats (6 min..1yr),
    unset/invalid entries fall back to base_for_defaults (or the global
    TICKET_SLA_DEFAULT_HOURS)."""
    base = base_for_defaults or A.TICKET_SLA_DEFAULT_HOURS
    out = {}
    for k in (1, 2, 3, 4):
        try:
            v = float(raw.get(str(k), raw.get(k)))
        except (TypeError, ValueError, OverflowError):
            v = base[k]
        out[str(k)] = max(0.1, min(8760.0, v))   # 6 min .. 1 year
    return out


def handle_ticket_sla():
    """GET/POST /api/tickets/sla — per-priority SLA response targets (hours).

    docs/master-improvement-scoping-internal.md #81: also carries an OPTIONAL
    per-type override, `by_type: {'incident'|'request'|'change': {'1'..'4':
    hours}}`. A type's rule only needs to set the priorities it wants to
    diverge on -- unset priorities fall through to the flat policy above (see
    `_ticket_sla_policy`). Config keys: `ticket_sla` (flat, unchanged shape)
    + `ticket_sla_by_type` (new, additive)."""
    if not A._tickets_enabled():
        A.respond(404, {'error': 'ticket system is disabled'})
    if A.method() == 'GET':
        A.require_auth()
        pol = A._ticket_sla_policy()
        by_type_raw = (A._config_ro().get('ticket_sla_by_type') or {})
        by_type = {}
        for ttype in A.TICKET_TYPES:
            rule = by_type_raw.get(ttype)
            if not isinstance(rule, dict):
                continue
            set_hours = {str(k): rule.get(str(k), rule.get(k)) for k in (1, 2, 3, 4)
                         if str(k) in rule or k in rule}
            if set_hours:
                by_type[ttype] = set_hours
        A.respond(200, {'ok': True, 'sla': {str(k): pol[k] for k in (1, 2, 3, 4)},
                        'by_type': by_type})
    if A.method() != 'POST':
        A.respond(405, {'error': 'Method not allowed'})
    actor = A.require_instance_admin_auth('Ticket SLA targets')
    body = A.get_json_obj()
    out = _clean_sla_hours(body)
    by_type_in = body.get('by_type')
    by_type_out = {}
    if isinstance(by_type_in, dict):
        for ttype, rule in by_type_in.items():
            if ttype not in A.TICKET_TYPES or not isinstance(rule, dict):
                continue
            # only PARTIAL overrides are meaningful here -- a priority the
            # caller didn't send stays unset (falls through to `out` at
            # resolve time), not silently pinned to the global default.
            cleaned = {}
            for k in (1, 2, 3, 4):
                if str(k) not in rule and k not in rule:
                    continue
                try:
                    v = float(rule.get(str(k), rule.get(k)))
                    cleaned[str(k)] = max(0.1, min(8760.0, v))
                except (TypeError, ValueError, OverflowError):
                    continue
            if cleaned:
                by_type_out[ttype] = cleaned
    with A._LockedUpdate(A.CONFIG_FILE) as cfg:
        cfg['ticket_sla'] = out
        cfg['ticket_sla_by_type'] = by_type_out
    A.audit_log(actor, 'ticket_sla_save', detail=f'{out} by_type={by_type_out}')
    A.respond(200, {'ok': True, 'sla': out, 'by_type': by_type_out})


def handle_ticket_templates():
    """GET/POST /api/tickets/templates — canned replies (W1-26).

    Config key ``ticket_templates``: [{'name', 'body'}], ≤50 entries.
    GET is any authenticated user (operators insert them while composing);
    POST replaces the whole list, admin-only. The {ticket_id} / {customer} /
    {assignee} placeholders substitute CLIENT-side at insert time, so the
    stored body is plain text."""
    if not A._tickets_enabled():
        A.respond(404, {'error': 'ticket system is disabled'})
    if A.method() == 'GET':
        A.require_auth()
        tpls = A._config_ro().get('ticket_templates') or []
        A.respond(200, {'ok': True, 'templates': tpls})
    if A.method() != 'POST':
        A.respond(405, {'error': 'Method not allowed'})
    actor = A.require_instance_admin_auth('Ticket templates')
    body = A.get_json_obj()
    raw = body.get('templates')
    if not isinstance(raw, list):
        A.respond(400, {'error': 'templates must be a list'})
    tpls = []
    for t in raw[:50]:
        if not isinstance(t, dict):
            continue
        name = A._no_ctrl(A._sanitize_str(str(t.get('name', '')), 80)).strip()
        tbody = A._sanitize_str(str(t.get('body', '')), 4000)
        if name and tbody.strip():
            tpls.append({'name': name, 'body': tbody})
    with A._LockedUpdate(A.CONFIG_FILE) as cfg:
        cfg['ticket_templates'] = tpls
    A.audit_log(actor, 'ticket_templates_save', detail=f'{len(tpls)} templates')
    A.respond(200, {'ok': True, 'templates': tpls})


def handle_ticket_schedules():
    """GET/POST /api/tickets/schedules — recurring scheduled tickets (W1-27).

    A schedule is {id, subject, body, type, priority, device_id?, assignee?,
    group?, cron, enabled}. The cadence sweep (run_ticket_schedules_if_due)
    opens a real ticket when the 5-field cron matches, deduped per (schedule,
    period). GET any authed user; POST replaces the whole list, admin-only."""
    if not A._tickets_enabled():
        A.respond(404, {'error': 'ticket system is disabled'})
    if A.method() == 'GET':
        A.require_auth()
        scheds = (A.load(A.CONFIG_FILE) or {}).get('ticket_schedules') or []
        A.respond(200, {'ok': True, 'schedules': scheds})
    if A.method() != 'POST':
        A.respond(405, {'error': 'Method not allowed'})
    actor = A.require_instance_admin_auth('Scheduled tickets')
    body = A.get_json_obj()
    raw = body.get('schedules')
    if not isinstance(raw, list):
        A.respond(400, {'error': 'schedules must be a list'})
    out = []
    for s in raw[:100]:
        if not isinstance(s, dict):
            continue
        subject = A._sanitize_str(str(s.get('subject', '')), 200).strip()
        cron = A._sanitize_str(str(s.get('cron', '')), 120).strip()
        if not subject or not cron:
            continue
        if not A._valid_cron(cron):
            A.respond(400, {'error': f'invalid cron in schedule "{subject[:40]}"'})
        ttype = str(s.get('type', 'request')).strip().lower()
        if ttype not in A.TICKET_TYPES:
            ttype = 'request'
        sched = {
            'id': A._sanitize_str(str(s.get('id') or ('ts_' + secrets.token_hex(4))), 32),
            'subject': subject, 'cron': cron, 'type': ttype,
            'priority': A._coerce_priority(s.get('priority', 4)),
            'body': A._sanitize_str(str(s.get('body', '')), 8000),
            'device_id': A._sanitize_str(str(s.get('device_id', '')), 64),
            'assignee': A._sanitize_str(str(s.get('assignee', '')), 64),
            'group': A._sanitize_str(str(s.get('group', '')), 64),
            'enabled': bool(s.get('enabled', True)),
        }
        out.append(sched)
    with A._LockedUpdate(A.CONFIG_FILE) as cfg:
        cfg['ticket_schedules'] = out
    A.audit_log(actor, 'ticket_schedules_save', detail=f'{len(out)} schedules')
    A.respond(200, {'ok': True, 'schedules': out})


def _create_scheduled_ticket(sched):
    """Mint a ticket directly from a schedule (no request context). Returns the
    new ticket dict or None if the store is at capacity. Numbering + record
    shape mirror the standalone path in handle_tickets."""
    now = int(time.time())
    devices = A.load(A.DEVICES_FILE) or {}
    device_id = sched.get('device_id') or ''
    dev_name = (devices.get(device_id) or {}).get('name', '') if device_id else ''
    rec = None
    with A._LockedUpdate(A.TICKETS_FILE) as store:
        tickets = store.setdefault('tickets', [])
        if A._pool_full(tickets, A.MAX_TICKETS, owner_of=A._ticket_tenant, org=A._device_tenant(devices.get(device_id) or {})):      # 8.0.2 (the fifth read): the organisation of the host that the schedule is for
            return None
        seq = int(store.get('ticket_seq') or 0) + 1
        store['ticket_seq'] = seq
        number = A.TICKET_STANDALONE_BASE + seq
        tid = A._fresh_id('tk_', 5, tickets)      # 8.0.2 (the eighteenth read): asked of the store that the ticket goes into, under its lock
        rec = {
            'id': tid, 'number': number, 'subject': sched.get('subject', ''),
            'type': sched.get('type', 'request'), 'status': 'ongoing',
            'device_id': device_id, 'device_name': dev_name,
            'alert_id': '', 'alertid': '', 'to_email': '',
            'affected_devices': [device_id] if device_id else [],
            'parent': '', 'priority': A._coerce_priority(sched.get('priority', 4)),
            'assignee': sched.get('assignee', ''), 'group': sched.get('group', ''),
            'created_by': 'schedule', 'created_at': now, 'updated_at': now,
            'scheduled_by': sched.get('id', ''),
            # 8.0.2 (the eighth read): the organisation of the host it is for (the operator's when it names none), as for a ticket that a rule opens
            'tenant_gate': A._device_tenant(devices.get(device_id) or {}),
            'messages': ([{'direction': 'note', 'author': 'schedule',
                           'ts': now, 'body': sched['body']}]
                         if sched.get('body') else []),
        }
        tickets.append(rec)
    return rec


def run_ticket_schedules_if_due():
    """W1-27: open recurring tickets when their cron matches. Cheap-when-not-due
    (_config_ro on the gate); dedups per (schedule id, cron-minute) so a schedule
    fires at most once per matching minute even across concurrent CGI processes.
    Ticket creation self-locks TICKETS_FILE; the dedup state has its own lock —
    neither nests the other."""
    if not A._tickets_enabled():
        return
    scheds = [s for s in (A._config_ro().get('ticket_schedules') or [])
              if isinstance(s, dict) and s.get('enabled', True) and s.get('cron')]
    if not scheds:
        return
    now = int(time.time())
    # period key = the matched minute, so a schedule fires once per minute max.
    minute_key = now // 60
    # v6.4.2: catch-up window (see _cron_due_since) — needs each schedule's
    # previous claim, so read the state before the cron test.
    _prev_fired = (A.load(A.TICKET_SCHED_STATE_FILE) or {}).get('fired') or {}
    _unseen = [s['id'] for s in scheds if s['id'] not in _prev_fired]
    if _unseen:
        # v6.4.2: seed on first sight so a just-configured schedule's catch-up
        # window starts now, not an hour ago.
        with A._LockedUpdate(A.TICKET_SCHED_STATE_FILE) as st:
            _f = st.setdefault('fired', {})
            for _sid in _unseen:
                _f.setdefault(_sid, minute_key - 1)
        _prev_fired = dict(_prev_fired, **{_sid: minute_key - 1 for _sid in _unseen})
    due = []
    for s in scheds:
        try:
            if A._cron_due_since(s['cron'], now, _prev_fired.get(s['id'])):
                due.append(s)
        except Exception:
            continue
    if not due:
        return
    # Dedup under the schedule-state lock BEFORE creating tickets (collect first).
    to_create = []
    with A._LockedUpdate(A.TICKET_SCHED_STATE_FILE) as st:
        fired = st.setdefault('fired', {})
        for s in due:
            if fired.get(s['id']) == minute_key:
                continue
            fired[s['id']] = minute_key
            to_create.append(s)
        # prune stale dedup markers (older than ~2 minutes) so the map stays small
        for sid in list(fired):
            if minute_key - int(fired.get(sid, 0)) > 2:
                fired.pop(sid, None)
    for s in to_create:
        try:
            _create_scheduled_ticket(s)
        except Exception as e:
            sys.stderr.write(f'[remotepower] scheduled ticket failed {s.get("id")}: {e}\n')


def handle_ticket_update(tid):
    if not A._tickets_enabled():
        A.respond(404, {'error': 'ticket system is disabled'})
    if A.method() not in ('PATCH', 'POST'):
        A.respond(405, {'error': 'Method not allowed'})
    # v5.8.0 (SECURITY): updating a ticket (status/assignee/priority/messages/
    # re-parent) mutates shared state → write-capable role, not bare require_auth().
    actor = A.require_write_role('update a ticket')
    body = A.get_json_obj()
    now = int(time.time())
    ok = False
    resolve_alert_id = None     # set inside the lock; resolved AFTER it (no nested locks)
    resolve_ticket_no = None
    csat_target = None          # (to_email, ticket_snapshot) — CSAT sent AFTER the lock
    with A._LockedUpdate(A.TICKETS_FILE) as store:
        t = next((x for x in (store.get('tickets') or []) if x.get('id') == tid), None)
        if t is not None and not A._ticket_visible(t):
            t = None              # another tenant's ticket answers like one that does not exist
        if t:
            ok = True
            if 'status' in body and str(body['status']).strip().lower() in A.TICKET_STATUSES:
                _prev_status = t.get('status')
                t['status'] = str(body['status']).strip().lower()
                # v5.6.x: fire ticket_resolved on the transition INTO
                # resolved/closed only (re-saving an already-resolved ticket
                # must not re-fire). Auto-deferred until the lock releases.
                if (t['status'] in ('resolved', 'closed')
                        and _prev_status not in ('resolved', 'closed')):
                    A.fire_webhook('ticket_resolved', {
                        'number': t.get('number'), 'ticket_id': t.get('id'),
                        'subject': t.get('subject', ''),
                        'priority': A._coerce_priority(t.get('priority', 4)),
                        'status': t['status'], 'resolved_by': actor,
                        'device_id': t.get('device_id', ''),
                        'device_name': t.get('device_name', '')})
                # Resolving/closing a ticket resolves its linked alert (captured
                # here, applied after this lock — ALERTS_FILE lock must not nest).
                # Suppressed for callers who may not mutate alert state (strict mode).
                if (t['status'] in ('resolved', 'closed') and t.get('alert_id')
                        and A._may_touch_alert_state()):
                    resolve_alert_id = t.get('alert_id')
                    resolve_ticket_no = t.get('number')
                # W1-31: one-time CSAT survey on the FIRST resolve, opt-in.
                if (t['status'] in ('resolved', 'closed')
                        and _prev_status not in ('resolved', 'closed')
                        and _csat_enabled() and not t.get('csat_sent')):
                    _to = (t.get('to_email') or ''
                           or _ticket_contact_email(t.get('device_id')))
                    # The seventh read: the survey is mail from the operator's server, and for a ticket of a tenant the address is text that the tenant typed (`to_email`) or wrote in its own
                    # host record. It goes to a person who wrote to the ticket by mail, as the tenant's own mail does, and to nobody else. The tenth read: the same when the caller who
                    # resolves the ticket is not the operator (a tenant, or a key or a role that a scope limits), whoever's ticket it is: such a caller opens a ticket with a contact of its
                    # own and resolves it. And the links of that survey are not built from the Host header of that caller's request: without a public URL there is no survey.
                    _restricted = ((A._tenancy_enforced() and A._ticket_tenant(t) != A.DEFAULT_TENANT)
                                   or not A._caller_in_operator_org() or A._caller_scope() is not None)
                    if _restricted:
                        _to = next(iter(_heard_addresses(t)), '') if A._public_base_url() else ''
                    if _to and '@' in _to:
                        t['csat_sent'] = True
                        csat_target = (_to, {'id': t.get('id'), 'number': t.get('number')}, _restricted)
            if 'type' in body and str(body['type']).strip().lower() in A.TICKET_TYPES:
                t['type'] = str(body['type']).strip().lower()
            if 'device_id' in body:
                did = str(body['device_id']).strip()
                # 7.4.9: only a host the caller can see. The name was read from the whole fleet, so any id gave back that host's
                # name, and it moves the ticket into that host's tenant.
                if did and did not in A._scope_filter_devices(A.load(A.DEVICES_FILE) or {}):
                    did = ''
                t['device_id'] = did
                t['device_name'] = (A.load(A.DEVICES_FILE).get(did) or {}).get('name', '') if did else ''
            if 'to_email' in body:
                t['to_email'] = A._sanitize_str(str(body['to_email']), 200)
            if 'priority' in body:
                t['priority'] = A._coerce_priority(body['priority'], t.get('priority', 4))
            if 'assignee' in body:
                _asg = A._sanitize_str(str(body['assignee']), 64).strip()
                if _asg == '' or _asg in (A.load(A.USERS_FILE) or {}):
                    t['assignee'] = _asg
            if 'group' in body:
                t['group'] = A._sanitize_str(str(body['group']), 64)
            if 'affected_devices' in body and isinstance(body['affected_devices'], list):
                # Same filter as create — this is the other door to the same
                # field, and it also writes device_name into the ticket.
                _devs = A._scope_filter_devices(A.load(A.DEVICES_FILE) or {})
                _aff = [str(x).strip() for x in body['affected_devices'][:50]
                        if A._validate_id(str(x).strip()) and str(x).strip() in _devs]
                t['affected_devices'] = _aff
                # keep the primary device_id/name in sync with the first affected device
                if _aff:
                    t['device_id'] = _aff[0]
                    t['device_name'] = (_devs.get(_aff[0]) or {}).get('name', '')
                else:
                    t['device_id'] = ''
                    t['device_name'] = ''
            if 'parent_number' in body:
                _pn = re.sub(r'[^0-9]', '', str(body.get('parent_number', '')))
                if not _pn:
                    t['parent'] = ''
                else:
                    try:
                        _pnum = int(_pn)
                    except (TypeError, ValueError, OverflowError):
                        _pnum = None
                    if _pnum is not None:
                        _pt = next((x for x in A._visible_tickets(store.get('tickets') or [])
                                    if int(x.get('number') or 0) == _pnum), None)
                        if _pt and _pt.get('id') != tid:
                            t['parent'] = _pt['id']
            msg = A._sanitize_str(str(body.get('message', '')), 8000).strip()
            if msg:
                if not A._ticket_has_room(t, len(msg)):      # 8.0.2 (the twentieth read): a ticket keeps a bounded number of messages and characters, whoever adds one
                    A.respond(400, {'error': 'this ticket holds as many messages as it can: open a new one'})
                direction = str(body.get('direction', 'note'))
                if direction not in ('note', 'out', 'in'):
                    direction = 'note'
                t.setdefault('messages', []).append({
                    'ts': now, 'author': actor, 'body': msg,
                    'channel': 'web', 'direction': direction})
            t['updated_at'] = now
    if not ok:
        A.respond(404, {'error': 'ticket not found'})
    # Resolve the linked alert AFTER the tickets lock (collect-then-fire: a nested
    # ALERTS_FILE lock inside TICKETS_FILE would OperationalError under SQLite).
    alert_resolved = False
    if resolve_alert_id:
        try:
            with A._LockedAlerts() as astore:
                for a in (astore.get('alerts') or []):
                    if a.get('id') == resolve_alert_id and not a.get('resolved_at'):
                        a['resolved_by'] = actor
                        a['resolved_at'] = now
                        if not a.get('acknowledged_at'):
                            a['acknowledged_by'] = actor
                            a['acknowledged_at'] = now
                        a['resolve_note'] = f'Resolved via ticket #RP{int(resolve_ticket_no or 0):06d}'
                        alert_resolved = True
                        break
        except Exception:
            pass
    # W1-31: send the CSAT survey AFTER the tickets lock (SMTP + no nested lock).
    if csat_target:
        try:
            # The canonical URL when set; else this admin's own request (never for a restricted caller: see where the recipient is chosen).
            _base = A._public_base_url() or (A._request_base_url(A.os.environ) if not csat_target[2] else '')
            if _base:
                _send_ticket_csat(csat_target[0], csat_target[1], _base)
        except Exception as e:
            sys.stderr.write(f'[remotepower] CSAT dispatch failed: {e}\n')
    A.audit_log(actor, 'ticket_update', f'id={tid}')
    if alert_resolved:
        A.audit_log(actor, 'alert_resolve', f'id={resolve_alert_id} via ticket {tid}')
    A.respond(200, {'ok': True, 'alert_resolved': alert_resolved})


def handle_ticket_delete(tid):
    if not A._tickets_enabled():
        A.respond(404, {'error': 'ticket system is disabled'})
    if A.method() != 'DELETE':
        A.respond(405, {'error': 'Method not allowed'})
    actor = A.require_admin_auth()
    found = False
    gone = []
    with A._LockedUpdate(A.TICKETS_FILE) as store:
        ts = store.get('tickets') or []
        kept = [x for x in ts if x.get('id') != tid or not A._ticket_visible(x)]
        gone = [x for x in ts if x.get('id') == tid and A._ticket_visible(x)]
        found = len(kept) != len(ts)
        store['tickets'] = kept
    if not found:
        A.respond(404, {'error': 'ticket not found'})
    # 8.0.2: the confirmation says "permanently", and the files that the messages carried (an e-mail's attachments, the ones a reply sent) stayed in the attachment folder for good:
    # nothing read them any more and nothing removed them, and they counted against the folder's size limit. They go with the ticket.
    for x in gone:
        for m in (x.get('messages') or []):
            for a in ((m or {}).get('attachments') or []):
                blob = A._attach_blob_path((a or {}).get('id'))
                if blob is not None:
                    try:
                        blob.unlink()
                    except OSError:
                        pass
    A.audit_log(actor, 'ticket_delete', f'id={tid}')
    A.respond(200, {'ok': True})


def handle_ticket_hours(tid):
    """GET /api/tickets/{id}/hours — hours logged to a ticket; POST — add hours."""
    A.require_auth()      # before the lookup: a 404 first would say which tickets exist
    if not A._tickets_enabled():
        A.respond(404, {'error': 'ticket system is disabled'})
    t = next((x for x in A._visible_tickets((A.load(A.TICKETS_FILE) or {}).get('tickets') or [])
              if x.get('id') == tid), None)
    if not t:
        A.respond(404, {'error': 'ticket not found'})
    # 7.4.9: time tracking and billing are the operator's business data, and the ledger has no tenant column. A tenant's users do
    # not read it or add to it (the same rule as /api/time-entries, which the dispatcher closes to them).
    if not A._caller_in_operator_org():
        A.respond(403, {'error': 'This belongs to the whole installation and is managed by the platform operator.'})
    if A.method() == 'GET':
        actor = A.require_auth()
        see_all = A._caller_billing_view()
        entries = (A.load(A.TIME_ENTRIES_FILE) or {}).get('entries') or []
        rows = [A._te_public(e) for e in entries
                if e.get('ticket_id') == tid and (see_all or e.get('user') == actor)]
        rows.sort(key=lambda x: x.get('created_at', 0), reverse=True)
        A.respond(200, {'ok': True, 'entries': rows,
                      'total_hours': round(sum(r['hours'] for r in rows), 2),
                      'billable_hours': round(sum(r['hours'] for r in rows if r['billable']), 2)})
    if A.method() != 'POST':
        A.respond(405, {'error': 'Method not allowed'})
    # v5.8.0 (SECURITY): logging billable hours feeds invoices → write-capable
    # role, not bare require_auth() (billing-integrity: read-only roles must not
    # append time entries).
    actor = A.require_write_role('log ticket hours')
    body = A.get_json_obj()
    if 'billable' not in body:
        body['billable'] = True   # ticket work bills by default
    stored = A._te_store(A._te_validate_and_build(actor, body, ticket=t))
    A.audit_log(actor, 'time_entry_add', f"ticket #{t.get('number')} {stored['hours']}h")
    A.respond(200, {'ok': True, 'entry': A._te_public(stored)})


def handle_device_tickets(dev_id):
    """GET /api/devices/{id}/tickets — tickets attached to a device (open+closed)."""
    if not A._tickets_enabled():
        A.respond(404, {'error': 'ticket system is disabled'})
    A.require_auth()
    out = [A._ticket_public(t) for t in A._visible_tickets((A.load(A.TICKETS_FILE) or {}).get('tickets') or [])
           if t.get('device_id') == dev_id or dev_id in (t.get('affected_devices') or [])]
    out.sort(key=lambda x: x.get('updated_at', 0), reverse=True)
    A.respond(200, {'ok': True, 'tickets': out})


def handle_ticket_attachment(tid, aid):
    """GET /api/tickets/{id}/attachments/{aid}[?inline=1] — stream one attachment.
    Access is bound to the ticket: the caller must be authed AND the attachment id
    must appear on a message of THIS ticket (so ids aren't fetchable across
    tickets). Served as a download by default; ?inline=1 previews a small allowlist
    of safe types in-browser (always nosniff)."""
    if not A._tickets_enabled():
        A.respond(404, {'error': 'ticket system is disabled'})
    actor = A.require_auth()
    t = next((x for x in A._visible_tickets((A.load(A.TICKETS_FILE) or {}).get('tickets') or [])
              if x.get('id') == tid), None)
    if not t:
        A.respond(404, {'error': 'ticket not found'})
    meta = None
    for m in (t.get('messages') or []):
        for a in (m.get('attachments') or []):
            if a.get('id') == aid:
                meta = a
                break
        if meta:
            break
    if not meta:
        A.respond(404, {'error': 'attachment not found'})
    path = A._attach_blob_path(aid)
    if not path or not path.exists():
        A.respond(404, {'error': 'attachment blob missing'})
    qs = urllib.parse.parse_qs(A._env('QUERY_STRING', '') or '')
    ct = A._attach_safe_ct(meta.get('content_type'))
    inline = qs.get('inline', ['0'])[0] == '1' and ct in A.ATTACH_INLINE_TYPES
    fname = A._attach_safe_name(meta.get('filename'))
    try:
        data = path.read_bytes()
    except OSError:
        A.respond(404, {'error': 'attachment unreadable'})
    A.audit_log(actor, 'ticket_attachment', f'id={tid} aid={aid}')
    print("Status: 200 OK")
    print(f"Content-Type: {ct if inline else 'application/octet-stream'}")
    print(f'Content-Disposition: {"inline" if inline else "attachment"}; filename="{fname}"')
    print(f"Content-Length: {len(data)}")
    print("Cache-Control: no-store")
    print("X-Content-Type-Options: nosniff")
    print()
    sys.stdout.flush()
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()
    sys.exit(0)


def handle_ticket_autoreply():
    """GET/POST /api/tickets/autoreply — the one-time acknowledgement auto-reply
    sent when a NEW ticket is auto-created from an inbound email. Loop-safe: it is
    stamped Auto-Submitted (so our own poller skips it), sent at most once per
    ticket (only on creation), and never sent to no-reply / mailer-daemon / bounce
    senders. Admin only."""
    if not A._tickets_enabled():
        A.respond(404, {'error': 'ticket system is disabled'})
    if A.method() == 'GET':
        A.require_admin_auth()
        c = A._ticket_autoreply_cfg()
        A.respond(200, {'ok': True, 'enabled': bool(c.get('enabled')),
                      'subject': c.get('subject', ''),
                      'body': c.get('body', '') or A._TICKET_AUTOREPLY_DEFAULT})
    actor = A.require_instance_admin_auth('The ticket auto-reply')
    body = A.get_json_obj()
    with A._LockedUpdate(A.CONFIG_FILE) as cfg:
        cfg['ticket_autoreply'] = {
            'enabled': bool(body.get('enabled')),
            'subject': A._no_ctrl(A._sanitize_str(body.get('subject', ''), 200)),
            'body': A._sanitize_str(str(body.get('body', '')), 4000),
        }
    A.audit_log(actor, 'ticket_autoreply_save', detail=f'enabled={bool(body.get("enabled"))}')
    A.respond(200, {'ok': True})


def handle_ticket_imap_get():
    A.require_admin_auth()
    c = A._ticket_imap_cfg()
    A.respond(200, {'ok': True, 'imap': {
        'enabled': bool(c.get('enabled')), 'host': c.get('host', ''), 'port': c.get('port', 993),
        'username': c.get('username', ''), 'folder': c.get('folder', 'INBOX'),
        'use_ssl': c.get('use_ssl', True) is not False,
        'verify_tls': c.get('verify_tls', True) is not False,
        'interval': c.get('interval', 300), 'password_set': bool(c.get('password')),
    }})


def handle_ticket_imap_save():
    actor = A.require_instance_admin_auth('The helpdesk mailbox')
    if A.method() != 'POST':
        A.respond(405, {'error': 'Method not allowed'})
    body = A.get_json_obj()
    host = A._no_ctrl(A._sanitize_str(body.get('host', ''), 255)).strip()
    _why = A._mail_server_refusal(host)         # 8.0.2: never a link-local or cloud-metadata address
    if _why:
        A.respond(400, {'error': _why})
    try:
        port = int(body.get('port') or 993)
    except (TypeError, ValueError, OverflowError):
        port = 993
    if not (1 <= port <= 65535):
        A.respond(400, {'error': 'port must be 1-65535'})
    try:
        interval = max(120, int(body.get('interval', 300) or 300))
    except (TypeError, ValueError, OverflowError):
        interval = 300
    with A._LockedUpdate(A.CONFIG_FILE) as cfg:
        cur = cfg.get('ticket_imap') if isinstance(cfg.get('ticket_imap'), dict) else {}
        new_pw = body.get('password')
        cfg['ticket_imap'] = {
            'enabled':  bool(body.get('enabled')),
            'host':     host, 'port': port,
            'username': A._no_ctrl(A._sanitize_str(body.get('username', ''), 255)),
            'folder':   A._no_ctrl(A._sanitize_str(body.get('folder', 'INBOX') or 'INBOX', 128)),
            'use_ssl':  body.get('use_ssl', True) is not False,
            'verify_tls': body.get('verify_tls', True) is not False,
            'interval': interval,
            'password': (str(new_pw)[:512] if new_pw else cur.get('password', '')),
        }
    A.audit_log(actor, 'ticket_imap_save', detail=f'host={host} enabled={bool(body.get("enabled"))}')
    A.respond(200, {'ok': True})


def handle_ticket_imap_test():
    """POST /api/tickets/imap/test — connect + login + select the folder using the
    posted form values (blank password falls back to the saved one). Read-only."""
    actor = A.require_admin_auth()
    # The host and the port come from the request and the connection is a plain imaplib one, with no
    # address guard (a local mail server is a normal setup), so this is the platform operator's: under
    # tenancy a tenant admin could otherwise use it to probe any host and port the server can reach
    # (found in the 7.4.3 review).
    A._require_platform_operator('Ticket mailbox settings')
    if A.method() != 'POST':
        A.respond(405, {'error': 'Method not allowed'})
    body = A.get_json_obj()
    saved = A._ticket_imap_cfg()
    host = (A._sanitize_str(str(body.get('host', saved.get('host', ''))), 255) or '').strip()
    if not host:
        A.respond(400, {'error': 'set the IMAP host first'})
    _why = A._mail_server_refusal(host)         # 8.0.2: the test connects to what it is given, so the address is checked here as it is where it is saved
    if _why:
        A.respond(400, {'error': _why})
    use_ssl = body.get('use_ssl', saved.get('use_ssl', True)) is not False
    verify_tls = body.get('verify_tls', saved.get('verify_tls', True)) is not False
    try:
        port = int(body.get('port') or saved.get('port') or (993 if use_ssl else 143))
    except (TypeError, ValueError, OverflowError):
        port = 993 if use_ssl else 143
    username = A._sanitize_str(str(body.get('username', saved.get('username', ''))), 255)
    password = body.get('password') or saved.get('password', '')
    folder = A._sanitize_str(str(body.get('folder', saved.get('folder', 'INBOX')) or 'INBOX'), 128)
    import imaplib
    import ssl as _ssl
    try:
        _ctx = _ssl.create_default_context()
        if not verify_tls:
            _ctx.check_hostname = False
            _ctx.verify_mode = _ssl.CERT_NONE
        M = (imaplib.IMAP4_SSL(host, port, ssl_context=_ctx, timeout=15)
             if use_ssl else imaplib.IMAP4(host, port, timeout=15))
        M.login(username, password)
        typ, _d = M.select(folder, readonly=True)
        try:
            M.logout()
        except Exception:
            pass
    except Exception as e:
        A.respond(200, {'ok': False, 'error': f'IMAP test failed: {str(e)[:200]}'})
    # v6.4.0 (BUG): this respond used to sit INSIDE the try — respond() raises
    # HTTPError, so the except arm above caught it and replaced the precise
    # "folder select failed" message with a mangled "IMAP test failed:
    # <HTTPError>". Respond outside the try (found by the AST error-path gate).
    if typ != 'OK':
        A.respond(200, {'ok': False, 'error': f'login ok but folder "{folder}" select failed'})
    A.audit_log(actor, 'ticket_imap_test', f'host={host}')
    A.respond(200, {'ok': True, 'detail': f'login + select "{folder}" succeeded'})


def handle_ticket_send_email(tid):
    """POST /api/tickets/{id}/email {body, to?} — email the contact + log it.
    Loop-safe: stamps Auto-Submitted so the inbound poller skips our own mail."""
    if not A._tickets_enabled():
        A.respond(404, {'error': 'ticket system is disabled'})
    if A.method() != 'POST':
        A.respond(405, {'error': 'Method not allowed'})
    # v5.7.0 (SECURITY): outbound SMTP relay must not be reachable by pure
    # read-only roles (viewer/mcp/auditor/finance). Bare require_auth() let any
    # token send arbitrary-body/attachment mail from the org mail server to any
    # address (phishing/exfil) and mutate the ticket. Gate on a write-capable
    # role, like every other state-mutating handler.
    actor = A.require_write_role('email a ticket contact')
    body = A.get_json_obj()
    text = A._sanitize_str(str(body.get('body', '')), 8000).strip()
    if not text:
        A.respond(400, {'error': 'message body required'})
    cfg = A.load(A.CONFIG_FILE) or {}
    if not cfg.get('smtp_host'):
        A.respond(400, {'error': 'SMTP is not configured (Settings → Notifications)'})
    t = next((x for x in A._visible_tickets((A.load(A.TICKETS_FILE) or {}).get('tickets') or [])
              if x.get('id') == tid), None)
    if not t:
        A.respond(404, {'error': 'ticket not found'})
    if not A._ticket_has_room(t, len(text)):      # 8.0.2 (the twentieth read): asked before the mail is sent, since a mail that was sent and could not be kept is a message that nobody can read again
        A.respond(400, {'error': 'this ticket holds as many messages as it can: open a new one'})
    to = (A._sanitize_str(str(body.get('to', '')), 200).strip()
          or t.get('to_email') or A._ticket_contact_email(t.get('device_id')))
    if '@' not in to:
        A.respond(400, {'error': 'no recipient — set a To: or add a contact email to the CMDB record'})
    # 8.0.2 (the fifth read): the mail leaves through the operator's mail server, from its address, with any body and attachments, and the recipient was free text. A tenant's administrator sent it
    # to anyone ("your account will be closed, sign in at ..." under the operator's name). A tenant mails the people who wrote to the ticket BY MAIL and no one else. The sixth read: only what the mailbox
    # poller wrote counts as having heard from an address (`channel: email`, `direction: in`): a message that a person adds to the ticket from the page is `web`, with the author the caller's name (a key
    # labelled `victim@evil.example` is `key:victim@evil.example`, which parses as that address), and the contact of the host is text that the tenant writes in its own CMDB record, so neither is an address
    # that the ticket has heard from. The operator mails anyone, as before.
    # The seventh read: "a tenant" is a caller outside the operator's organisation. The test was that the caller has a tenant at all, and the operator's own staff (a role that may patch and
    # command, an administrator who is not the superadmin) have one too, the default tenant: they were refused as if they were a customer. The recipient is read by the same strict reading
    # as the address that wrote (`_sender_address`), and the message goes to that address and to nothing else that the typed text might also name.
    # The ninth read: and a caller that a scope limits to part of the fleet is not the operator either (a key limited to one group mailed any address with a body of its own; the test mail of
    # the settings has refused such a key all along)
    if not A._caller_in_operator_org() or A._caller_scope() is not None:
        _to_addr = _sender_address(to)
        if not _to_addr or _to_addr not in set(_heard_addresses(t)):
            A.respond(403, {'error': 'You can mail only the people who have written to this ticket by e-mail. Ask the platform operator to mail anyone else.'})
        to = _to_addr
    # Per-user signature is stored as HTML (rich vCard-style block). The plain
    # part strips tags; an HTML alternative carries the rich signature.
    sig = (((A.load(A.USERS_FILE) or {}).get(actor) or {}).get('ui_prefs') or {}).get('signature', '')
    sig_text = re.sub(r'<[^<>]+>', '', re.sub(r'<br\s*/?>', '\n', sig)).strip() if sig else ''
    out_body = text + (f"\n\n-- \n{sig_text}" if sig_text else '')
    html_body = None
    if sig:
        import html as _html_mod
        _esc_text = _html_mod.escape(text).replace('\n', '<br>')
        html_body = (f'<div style="font-family:sans-serif;font-size:14px">{_esc_text}</div>'
                     f'<br><div style="border-top:1px solid #ccc;margin-top:12px;padding-top:8px">{sig}</div>')
    # v5.4.1: optional outbound attachments — the client base64-encodes each file
    # and POSTs {filename, content_type, data_b64}. Decode, cap, store a blob, and
    # ride them along on the SMTP message; metadata is logged on the ticket message.
    send_atts = []   # (filename, content_type, bytes) for SMTP
    att_meta = []    # stored metadata for the message record
    raw_atts = body.get('attachments')
    if isinstance(raw_atts, list):
        import base64 as _b64
        for a in raw_atts[:A.MAX_ATTACH_PER_MSG]:
            if not isinstance(a, dict):
                continue
            try:
                blob = _b64.b64decode(str(a.get('data_b64') or ''), validate=True)
            except Exception:
                continue
            if not blob or len(blob) > A.MAX_ATTACH_BYTES:
                continue
            meta = A._ticket_store_attachment(blob, a.get('filename'), a.get('content_type'))
            if meta:
                send_atts.append((meta['filename'], meta['content_type'], blob))
                att_meta.append(meta)
    subject = f"#RP{int(t.get('number') or 0):06d} {t.get('subject', '')}"[:200]
    try:
        A.smtp_notifier.send_email(cfg, [to], subject, out_body, html_body=html_body,
            attachments=send_atts or None, extra_headers={
            'Auto-Submitted': 'auto-generated', 'X-RP-Ticket': str(t.get('number'))})
    except Exception as e:
        A.respond(200, {'ok': False, 'error': f'send failed: {str(e)[:200]}'})
    now = int(time.time())
    with A._LockedUpdate(A.TICKETS_FILE) as st:
        tk = next((x for x in (st.get('tickets') or []) if x.get('id') == tid), None)
        if tk:
            tk.setdefault('messages', []).append({'ts': now, 'author': actor, 'body': text,
                'channel': 'email', 'direction': 'out', 'to': to, 'attachments': att_meta})
            if not tk.get('to_email'):
                tk['to_email'] = to
            tk['updated_at'] = now
    A.audit_log(actor, 'ticket_email', f'id={tid} to={to}')
    A.respond(200, {'ok': True, 'to': to})


def _ticket_contact_email(device_id):
    """Best-effort recipient for a ticket: first email in the device's CMDB
    contacts, then its docs/documentation, then the device notes."""
    if not device_id:
        return ''
    rec = (A.load(A.CMDB_FILE) or {}).get(device_id) or {}
    for c in (rec.get('contacts') or []):
        vals = c.values() if isinstance(c, dict) else [c]
        for v in vals:
            m = A._TICKET_EMAIL_RE.search(str(v)[:2000])
            if m:
                return m.group(0)
    blobs = [str(rec.get('documentation') or '')]
    for d in (rec.get('docs') or [])[:20]:
        if isinstance(d, dict):
            blobs.append(str(d.get('body') or ''))
    dev = (A.load(A.DEVICES_FILE) or {}).get(device_id) or {}
    blobs.append(str(dev.get('notes') or ''))
    for b in blobs:
        # the eleventh read: the text is the host owner's to write (64 KB in each of 51 places), and a pattern that starts at every character of a long run made one request cost seconds: the pattern
        # starts at the start of a run now (api._TICKET_EMAIL_RE), and a contact is looked for in the first 20,000 characters of each text only
        m = A._TICKET_EMAIL_RE.search(b[:20000])
        if m:
            return m.group(0)
    return ''


def _ticket_autoreply_cfg():
    c = (A.load(A.CONFIG_FILE) or {}).get('ticket_autoreply')
    return c if isinstance(c, dict) else {}


def _send_ticket_autoreply(to_email, number, subject):
    """Best-effort: send the one-time acknowledgement to a new ticket's reporter.
    Caller has already confirmed the ticket was freshly auto-created. Returns
    quietly on any gate miss (disabled, no SMTP, automated sender, send error)."""
    c = A._ticket_autoreply_cfg()
    if not c.get('enabled'):
        return
    to = (to_email or '').strip()
    if '@' not in to or A._AUTOREPLY_SKIP_RE.search(to):
        return
    cfg = A.load(A.CONFIG_FILE) or {}
    if not cfg.get('smtp_host'):
        return
    ar_subject = A._no_ctrl(A._sanitize_str(c.get('subject', '') or f'Re: {subject}', 200))
    full_subject = f"#RP{int(number or 0):06d} {ar_subject}"[:200]
    ar_body = (c.get('body') or A._TICKET_AUTOREPLY_DEFAULT)
    try:
        A.smtp_notifier.send_email(cfg, [to], full_subject, ar_body, extra_headers={
            'Auto-Submitted': 'auto-replied', 'X-RP-Ticket': str(number)})
    except Exception as e:
        sys.stderr.write(f'[remotepower] ticket autoreply send failed: {e}\n')


_CSAT_SCORES = {'good': 5, 'ok': 3, 'bad': 1}
_CSAT_LABELS = {'good': 'Good', 'ok': 'Okay', 'bad': 'Bad'}


def _csat_enabled():
    return bool((A.load(A.CONFIG_FILE) or {}).get('ticket_csat_enabled'))


def _csat_sig(tid, rating, exp):
    """HMAC tag binding a (ticket, rating, deadline) into an unguessable
    one-click link. Namespaced with a 'csat:' prefix so a tag can never be
    replayed as another signed artefact (export sig, etc.). Reuses the
    per-install export key.

    v7.0.2: `exp` joined the signed message. The tag was over (ticket, rating)
    alone and never stopped working, and the failure page told the recipient a
    link could "expire". Single use bounds the damage — the first valid click
    wins and later ones only acknowledge — so this is smaller than the alert-act
    twin, but a survey link that still records a rating three years later is not
    what anyone means by a survey, and leaving one of two identical capability
    links hardened is how the next one gets missed.
    """
    msg = f'csat:{tid}:{rating}:{int(exp)}'.encode()
    return A.hmac.new(A._export_signing_key(), msg, A.hashlib.sha256).hexdigest()[:32]


# A satisfaction survey is about a ticket someone just had closed.
CSAT_LINK_TTL = 30 * 86400


def _send_ticket_csat(to_email, ticket, base_url):
    """Best-effort: email a one-click satisfaction survey when a ticket resolves.
    Loop-safe like the autoreply (skips automated senders). Returns quietly on
    any gate miss."""
    to = (to_email or '').strip()
    if '@' not in to or A._AUTOREPLY_SKIP_RE.search(to):
        return
    cfg = A.load(A.CONFIG_FILE) or {}
    if not cfg.get('smtp_host'):
        return
    tid = ticket.get('id')
    number = ticket.get('number')
    links = []
    _csat_exp = int(time.time()) + CSAT_LINK_TTL
    for r in ('good', 'ok', 'bad'):
        url = (f'{base_url}/api/tickets/csat?t={urllib.parse.quote(str(tid))}'
               f'&r={r}&e={_csat_exp}&s={_csat_sig(tid, r, _csat_exp)}')
        links.append(f'{_CSAT_LABELS[r]}: {url}')
    subject = f"#RP{int(number or 0):06d} How did we do?"[:200]
    body = ('Your ticket has been resolved. How was our support? '
            'Click the option that fits — it takes one click:\n\n'
            + '\n\n'.join(links)
            + '\n\nThank you.')
    try:
        A.smtp_notifier.send_email(cfg, [to], subject, body, extra_headers={
            'Auto-Submitted': 'auto-generated', 'X-RP-Ticket': str(number)},
            html_body=A.smtp_notifier.brand_html(cfg, subject, body))
    except Exception as e:
        sys.stderr.write(f'[remotepower] ticket CSAT send failed: {e}\n')


def _csat_page(title, message):
    """Emit the public CSAT result page.

    Delegates to api._public_action_page: this was a byte-identical copy of it,
    including the hardcoded CSP, X-Frame-Options and nosniff headers. Two copies
    of a security-header block is precisely the drift risk this codebase has
    already been bitten by (see the SSRF-guard copies in opnsense/routeros).
    """
    A._public_action_page(title, message)


def handle_ticket_csat():
    """GET /api/tickets/csat?t=&r=&s= — PUBLIC one-click satisfaction rating from
    a resolved-ticket email. No login; the HMAC signature is the capability.
    Single-use: the first valid click records the rating, later clicks just
    acknowledge it. Renders a tiny HTML page (never JSON — it's opened in a
    browser)."""
    if A.method() != 'GET':
        A.respond(405, {'error': 'Method not allowed'})
    qs = urllib.parse.parse_qs(A._env('QUERY_STRING', '') or '')
    tid = (qs.get('t') or [''])[0]
    rating = (qs.get('r') or [''])[0]
    sig = (qs.get('s') or [''])[0]
    if rating not in _CSAT_SCORES or not tid:
        _csat_page('Invalid link', 'This survey link is not valid.')
    try:
        exp = int((qs.get('e') or ['0'])[0])
    except (TypeError, ValueError, OverflowError):
        exp = 0
    # Signature first, then the clock — the other order answers differently for
    # a well-formed expired link and a forged one.
    if not A._ct_token_eq(sig, _csat_sig(tid, rating, exp)):
        _csat_page('Invalid link', 'This survey link is not valid or has expired.')
    if exp <= int(time.time()):
        _csat_page('Survey closed',
                   'This survey link has expired. Thanks all the same.')
    now = int(time.time())
    already = False
    found = False
    with A._LockedUpdate(A.TICKETS_FILE) as store:
        t = next((x for x in (store.get('tickets') or []) if x.get('id') == tid), None)
        if t:
            found = True
            if t.get('csat'):
                already = True
            else:
                t['csat'] = {'rating': rating, 'score': _CSAT_SCORES[rating], 'at': now}
    if not found:
        _csat_page('Not found', 'That ticket no longer exists.')
    if already:
        _csat_page('Already recorded', 'Thanks — we already have your feedback for this ticket.')
    _csat_page('Thank you!', f'Your rating ({_CSAT_LABELS[rating]}) has been recorded. We appreciate it.')


def _ticket_imap_cfg():
    c = (A.load(A.CONFIG_FILE) or {}).get('ticket_imap')
    return c if isinstance(c, dict) else {}


def _ticket_email_text(msg):
    """Plain-text body from an email.message.Message (first text/plain part)."""
    try:
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() == 'text/plain' and 'attachment' not in str(part.get('Content-Disposition') or ''):
                    return (part.get_payload(decode=True) or b'').decode('utf-8', 'replace').strip()
            return ''
        return (msg.get_payload(decode=True) or b'').decode('utf-8', 'replace').strip()
    except Exception:
        return ''


def _ticket_store_attachment(raw, filename, content_type):
    """Persist one attachment blob to TICKET_ATTACH_DIR under an opaque id and
    return its metadata dict, or None if it's empty / over the size cap. The blob
    filename on disk is the id only — never any caller-supplied string."""
    if not raw or len(raw) > A.MAX_ATTACH_BYTES:
        return None
    aid = secrets.token_hex(16)
    sub = A.TICKET_ATTACH_DIR / aid[:2]
    try:
        sub.mkdir(parents=True, exist_ok=True)
        with open(sub / aid, 'wb') as f:
            f.write(raw)
    except OSError as e:
        sys.stderr.write(f'[remotepower] attachment store failed: {e}\n')
        return None
    return {'id': aid, 'filename': A._attach_safe_name(filename),
            'content_type': A._attach_safe_ct(content_type), 'size': len(raw)}


def _attachment_bytes_used():
    """What the attachment folder holds now, in bytes (a walk of the folder; the poll runs every few minutes)."""
    total = 0
    try:
        for root, _dirs, files in os.walk(str(A.TICKET_ATTACH_DIR)):
            for fn in files:
                try:
                    total += os.path.getsize(os.path.join(root, fn))
                except OSError:
                    pass
    except OSError:
        pass
    return total


# 8.0.2 (the seventh and the eighth read): a From line names an address when it is exactly one plain address, bare, in angle brackets, or after a name (a quoted string, or plain words). It is
# read here by a pattern that does not depend on the Python that runs the server, from the WHOLE line, and a line that is not exactly that names none: two addresses, an address inside a name
# that is not quoted, a comma, a colon, a bracket or a comment in a name, an angle bracket that does not close, a control character, a domain with a character that is not in the pattern.
# The mailbox provider's SPF, DKIM and DMARC checks hold for a sender whose domain the provider can read, and a line that a receiver cannot read is a line it cannot check, so such a line is
# not an address that wrote. A line that names none does not write to a ticket.
_FROM_ADDR = r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.(?:[A-Za-z]{2,}|xn--[A-Za-z0-9-]{1,59})"
_FROM_WORD = r'[^\s<>()\[\]:;@\\,"\x00-\x1f\x7f]+'
_FROM_NAME = r'(?:"(?:[^"\\\x00-\x1f\x7f]|\\[^\x00-\x1f\x7f])*"|%s(?: %s)*)' % (_FROM_WORD, _FROM_WORD)
_FROM_LINE = re.compile(r'^(?:%s ?<(?P<a>%s)>|<(?P<b>%s)>|(?P<c>%s))$' % (_FROM_NAME, _FROM_ADDR, _FROM_ADDR, _FROM_ADDR))
_FROM_CTRL = re.compile(r'[\x00-\x08\x0a-\x1f\x7f]')
_HEADER_DEFECTS = frozenset({'MisplacedEnvelopeHeaderDefect', 'MissingHeaderBodySeparatorDefect', 'FirstHeaderLineIsContinuationDefect'})      # the defects of Python's parser that are about where the header block is


def _sender_address(text):
    """The one address that a From line names, lower-cased, or '' when the line names none or more than one (see `_FROM_LINE`). Read from the whole line, never from a cut of it. A control
    character refuses the line BEFORE any white space is collapsed (a vertical tab, a form feed and the file separators are white space to `str.split`, and not to a mail reader), and only
    spaces and tabs are collapsed."""
    s = str(text or '')
    if len(s) > 1000 or _FROM_CTRL.search(s):
        return ''
    s = re.sub(r'[ \t]+', ' ', s).strip(' ')
    if not s:
        return ''
    m = _FROM_LINE.match(s)
    return (m.group('a') or m.group('b') or m.group('c')).lower() if m else ''


def _from_header_of(raw):
    """The value of the one From header of a raw message, read from its bytes, or '' when the message does not have exactly one in a plain header block. The mailbox reads a message with Python's
    parser, which is not what a mail receiver reads: it takes a first line `From : x` for the line that an mbox file starts a message with (no header, no defect), splits a header at a bare
    carriage return, and keeps the last of two From headers apart from the first. So the header block is counted here, on the bytes, with the obsolete spelling that allows white space before the
    colon, and a message that starts with `From ` or has a bare carriage return in its header block has no sender."""
    if not isinstance(raw, (bytes, bytearray)):
        return ''
    cut = re.search(rb'\r?\n\r?\n', raw)
    head = bytes(raw[:cut.start()] if cut else raw)
    if len(head) > 65536 or head[:5] == b'From ' or re.search(rb'\r(?!\n)', head):
        return ''
    values = []
    for line in re.sub(rb'\r?\n(?=[ \t])', b'', head).split(b'\n'):       # unfolded: a line that starts with white space continues the one before
        line = line[:-1] if line.endswith(b'\r') else line
        m = re.match(rb'(?i)from[ \t]*:(.*)\Z', line)
        if m:
            values.append(m.group(1))
    return values[0].decode('utf-8', 'replace') if len(values) == 1 else ''


def _message_address(m):
    """The address that a ticket message came from. The mailbox poller records it (`from_addr`, which is '' when the line named none) from the whole From line. A message from before 8.0.2 has
    only the author text, which was cut at 200 characters before an address was read from it, so it counts only when it is shorter than that cut and so cannot have lost anything."""
    if not isinstance(m, dict):
        return ''
    if 'from_addr' in m:
        a = m.get('from_addr')
        return a.strip().lower() if isinstance(a, str) else ''
    au = str(m.get('author') or '')
    return _sender_address(au) if 0 < len(au) < 200 else ''


def _heard_addresses(t):
    """The addresses that have written to a ticket BY MAIL, in the order they did, as the mailbox poller recorded them. A message that a person adds from the page is `web`, with the caller's
    name as its author, whatever its direction: a key called `victim@evil.example` is `key:victim@evil.example`, and the text of a host's own record is the tenant's to write, so neither counts."""
    out = []
    for m in (t.get('messages') or []) if isinstance(t, dict) else []:
        if isinstance(m, dict) and m.get('direction') == 'in' and m.get('channel') == 'email':
            a = _message_address(m)
            if a and a not in out:
                out.append(a)
    return out


def _reply_may_join(tk, frm_email, staff, tk_tenant):
    """Whether a message from `frm_email` that names ticket `tk` in its subject is added to that ticket. The number is in every mail the ticket sent and is a counter, so it is no
    secret: the sender has to be the requester, an address that has already written to the ticket by mail, or the address of an enabled account of the product (`staff`, address ->
    tenant of the account) that belongs to the ticket's tenant or to the operator's own organisation, which reaches every tenant."""
    who = (frm_email or '').strip().lower()
    if not who:
        return False
    ok = set(m.group(0).lower() for m in A._TICKET_EMAIL_RE.finditer(str(tk.get('to_email') or '')))
    ok.update(_heard_addresses(tk))
    return who in ok or staff.get(who) in (A.DEFAULT_TENANT, tk_tenant)


_MAIL_REFUSED = {}      # organisation -> when this process last wrote that a mail was not made into a ticket because the organisation holds the most it may


def _fetch_ticket_replies():
    """Poll the dedicated ticket mailbox and append replies to their ticket by the
    #RP<number> subject token. LOOP-SAFE: skips auto-submitted / bulk / our own
    outbound (X-RP-Ticket) so nothing bounces back and forth."""
    import imaplib
    import email as _email
    import ssl as _ssl
    c = A._ticket_imap_cfg()
    host = str(c.get('host') or '').strip()
    if not host:
        return
    try:
        port = int(c.get('port') or (993 if c.get('use_ssl', True) else 143))
    except (TypeError, ValueError, OverflowError):
        port = 993
    use_ssl = c.get('use_ssl', True) is not False
    verify_tls = c.get('verify_tls', True) is not False
    folder = (c.get('folder') or 'INBOX').strip() or 'INBOX'
    username = str(c.get('username') or '').strip()
    password = c.get('password') or ''
    last_uid = int((A.load(A.TICKETS_FILE) or {}).get('imap_last_uid', 0) or 0)
    autoreply_jobs = []   # v5.4.1: (to_email, number, subject) for freshly auto-created tickets
    # 8.0.2: anyone can write to this mailbox. A message that names a ticket joins it only from an address that is on it, and what a poll may store is bounded.
    _users = A.load(A.USERS_FILE) or {}
    staff = {}
    for _u, _p in (A.load(A.USER_NOTIFY_FILE) or {}).items():
        _em = str(_p.get('email') or '').strip().lower() if isinstance(_p, dict) else ''
        if _em and isinstance(_users.get(_u), dict) and not _users[_u].get('disabled'):
            # The ninth read: an address held by two accounts was whoever came last, so a tenant's account that typed the address of the operator's staff took it from them (their mail then
            # opened tickets instead of joining them). The operator's account keeps it, and an address that two tenants hold is nobody's.
            _tid, _held = A._user_tenant(_u), staff.get(_em)
            if _held is None or _held == _tid:
                staff[_em] = _tid
            elif _tid == A.DEFAULT_TENANT:
                staff[_em] = _tid
            elif _held != A.DEFAULT_TENANT:
                staff[_em] = ''
    _hosts = A._load_ro(A.DEVICES_FILE) or {}
    budget = {'left': max(0, A.MAX_ATTACH_TOTAL_BYTES - _attachment_bytes_used()), 'skipped': 0}
    try:
        _ctx = _ssl.create_default_context()
        if not verify_tls:
            _ctx.check_hostname = False
            _ctx.verify_mode = _ssl.CERT_NONE
        M = (imaplib.IMAP4_SSL(host, port, ssl_context=_ctx, timeout=20)
             if use_ssl else imaplib.IMAP4(host, port, timeout=20))
        M.login(username, password)
        M.select(folder, readonly=False)
        typ, data = M.uid('search', None, 'ALL')
        uids = [int(x) for x in ((data[0].split() if data and data[0] else [])) if x.isdigit()]
        for uid in [u for u in sorted(uids) if u > last_uid][:200]:
            last_uid = max(last_uid, uid)
            typ, md = M.uid('fetch', str(uid), '(RFC822)')
            raw = next((it[1] for it in (md or []) if isinstance(it, tuple) and len(it) == 2), None)
            if not raw:
                continue
            msg = _email.message_from_bytes(raw)
            auto = str(msg.get('Auto-Submitted') or '').lower()
            if auto and 'no' not in auto:
                continue
            if msg.get('X-RP-Ticket'):
                continue
            if str(msg.get('Precedence') or '').lower() in ('bulk', 'auto_reply', 'list', 'junk'):
                continue
            mt = re.search(r'#RP0*(\d+)', str(msg.get('Subject') or ''))
            number = int(mt.group(1)) if mt else None
            # 8.0.2 (the seventh read): the address that wrote is read ONCE, from the whole line and by a strict reading (`_sender_address`), and is what every later decision uses. The line was cut at 200
            # characters first and an address was found in the cut text with a pattern: `"AAAA..." <x@bank.com.attacker.example>` cut right after `x@bank.com` read as an address of the bank, from a sender
            # whose own domain passes SPF, DKIM and DMARC, and a name in quotes that holds an address came out as that address. A line that does not name exactly one address names none.
            # The eighth read: the From header is read from the bytes of the message (`_from_header_of`: exactly one, in a plain header block), and Python's parser has to agree that there is one
            _raw_from = _from_header_of(raw)
            frm = ' '.join(_raw_from.split())[:200]          # what the page shows as the author: cut AFTER the address was read
            subj = (str(msg.get('Subject') or '').strip()[:200]) or '(no subject)'
            text = A._ticket_email_text(msg)[:8000]
            frm_email = (_sender_address(_raw_from) if _raw_from and len(msg.get_all('From') or []) == 1 and not msg.get_unixfrom()
                         and not any(type(_d).__name__ in _HEADER_DEFECTS for _d in msg.defects) else '')
            # which ticket the subject names, and whether this sender may write to it (read from the store as it is now; the attachments are stored before the lock)
            tk0 = (next((x for x in ((A._load_ro(A.TICKETS_FILE) or {}).get('tickets') or []) if x.get('number') == number), None)
                   if number is not None else None)
            joins = bool(tk0) and _reply_may_join(tk0, frm_email, staff, A._ticket_tenant(tk0, _hosts))
            # 8.0.2 (the twenty-first read): a ticket keeps MAX_TICKET_MESSAGES messages and MAX_TICKET_CHARS characters of them, and a reply past that was dropped: the mail was marked as read, nothing was
            # recorded and nobody was answered (24 replies that quote the thread of 8,000 characters fill it). It opens a ticket of its own, in the organisation of the full one, and the first line says which
            # number it named, as for an address that is not on the ticket; the sender gets the one-time acknowledgement of a new ticket
            full = bool(joins) and not A._ticket_has_room(tk0, len(text))
            if full:
                joins = False
            _org_new = A._ticket_tenant(tk0, _hosts) if full else A.DEFAULT_TENANT      # the organisation that the ticket made from this mail belongs to
            if not joins:
                # 8.0.2 (the twenty-second read): whether that organisation has room for one more ticket is asked BEFORE the attachments are stored and before the audit line says that a ticket was opened:
                # a mail that no ticket could be made of left its attachments on disk with nothing that named them, and a line that said a ticket had been opened. It says so once an hour for an organisation.
                _held_now = (A._load_ro(A.TICKETS_FILE) or {}).get('tickets') or []
                if A._pool_full(_held_now, A.MAX_TICKETS, owner_of=A._ticket_tenant, org=_org_new):
                    if time.time() - _MAIL_REFUSED.get(_org_new, 0) >= 3600:
                        _MAIL_REFUSED[_org_new] = time.time()
                        A.audit_log('email', 'ticket_mail_refused', f'the helpdesk of the organisation {_org_new} holds the most tickets it may: a mail was not made into a ticket')
                    continue
            if full:
                A.audit_log('email', 'ticket_reply_overflow', f'ticket=#RP{number:06d}: the reply opened a ticket of its own')
            budget['skipped'] = 0
            atts = A._email_attachments(msg, budget)   # v5.4.1: store inbound attachments (8.0.2: inside what the folder may still take)
            if budget['skipped']:
                text = (text + '\n\n[%s not stored: the attachment folder is full]' % textfmt.plural(budget['skipped'], 'attachment')).strip()
            if tk0 and not joins:
                text = ('[This message named #RP%06d in its subject, %s]\n\n' % (number, 'and that ticket holds as many messages as it can' if full else 'from an address that is not on that ticket') + text).strip()
            if not text and not atts:
                continue
            now = int(time.time())
            with A._LockedUpdate(A.TICKETS_FILE) as st:
                tk = (next((x for x in (st.get('tickets') or []) if x.get('number') == number), None)
                      if number is not None else None)
                if tk and joins:
                    tk.setdefault('messages', []).append({'ts': now, 'author': frm, 'from_addr': frm_email,
                        'body': text, 'channel': 'email', 'direction': 'in',
                        'attachments': atts})
                    if tk.get('status') == 'pending_customer':
                        tk['status'] = 'pending_internal'
                    tk['new_reply'] = True   # unread customer reply -> list badge
                    tk['updated_at'] = now
                else:
                    # No matching #RP ticket -> AUTO-CREATE a new ticket. Uses the
                    # standalone number band (TICKET_STANDALONE_BASE+seq) so it can
                    # never collide with an alert-derived ticket number. Loop-guard
                    # above already skipped auto-submitted/bulk/our own (X-RP-Ticket)
                    # mail, so we never create a ticket from our own outbound.
                    tickets = st.setdefault('tickets', [])
                    if not A._pool_full(tickets, A.MAX_TICKETS, owner_of=A._ticket_tenant, org=_org_new):      # 8.0.2 (the fifth read): a ticket that comes in by mail is the operator's helpdesk's, and one that a full ticket sends on stays with that ticket's organisation
                        seq = int(st.get('ticket_seq') or 0) + 1
                        st['ticket_seq'] = seq
                        tickets.append({
                            'id': A._fresh_id('tk_', 5, tickets),      # 8.0.2 (the eighteenth read): not one that is taken
                            'number': A.TICKET_STANDALONE_BASE + seq,
                            'subject': re.sub(r'\s*#RP0*\d+\s*', ' ', subj).strip() or subj,
                            'type': 'request', 'status': 'ongoing',
                            'device_id': '', 'device_name': '',
                            'alert_id': '', 'alertid': '',
                            'to_email': frm_email, 'affected_devices': [], 'parent': '',
                            'priority': 4, 'assignee': '', 'group': '', 'new_reply': True,
                            'created_by': 'email', 'created_at': now, 'updated_at': now,
                            # 8.0.2 (the eighth read): the operator's helpdesk. Nobody opened it, and the owner was read from the account named in `created_by`: a tenant's administrator
                            # that made an account called `email` read, changed and deleted every ticket that came in by mail
                            'tenant_gate': (_org_new if _org_new != A.DEFAULT_TENANT else None),
                            'messages': [{'ts': now, 'author': frm, 'from_addr': frm_email, 'body': text,
                                          'channel': 'email', 'direction': 'in',
                                          'attachments': atts}],
                        })
                        # v5.4.1: queue a one-time acknowledgement (sent post-lock).
                        autoreply_jobs.append((frm_email, A.TICKET_STANDALONE_BASE + seq,
                                               re.sub(r'\s*#RP0*\d+\s*', ' ', subj).strip() or subj))
                        # v5.6.x: lifecycle event (auto-deferred until the
                        # lock releases — recorders are nesting-safe now).
                        A.fire_webhook('ticket_opened', {
                            'number': A.TICKET_STANDALONE_BASE + seq,
                            'ticket_id': tickets[-1]['id'],
                            'subject': tickets[-1]['subject'], 'priority': 4,
                            'type': 'request', 'assignee': '', 'group': '',
                            'device_id': '', 'device_name': '',
                            'source': 'email'})
        try:
            M.logout()
        except Exception:
            pass
    except Exception as e:
        sys.stderr.write(f'[remotepower] ticket imap fetch failed: {e}\n')
    try:
        with A._LockedUpdate(A.TICKETS_FILE) as st:
            st['imap_last_uid'] = last_uid
            st['imap_last_fetch'] = int(time.time())
    except Exception:
        pass
    # v5.4.1: send the queued acknowledgement auto-replies AFTER the lock (SMTP is
    # I/O; never inside a _LockedUpdate). Loop-safe by construction — see
    # _send_ticket_autoreply (stamps Auto-Submitted, skips automated senders).
    for _to, _num, _subj in autoreply_jobs:
        A._send_ticket_autoreply(_to, _num, _subj)


def _open_ticket_device_ids():
    """device ids that currently have an OPEN (non-resolved/closed) ticket."""
    open_st = ('ongoing', 'pending_customer', 'pending_internal')
    ids = set()
    for t in A._visible_tickets((A.load(A.TICKETS_FILE) or {}).get('tickets') or []):
        if t.get('status') in open_st:
            if t.get('device_id'):
                ids.add(t['device_id'])
            for d in (t.get('affected_devices') or []):
                ids.add(d)
    # 7.4.9: a ticket can name several hosts; the list holds only the ones the caller can see.
    if A._tenant_gate() is not None or A._caller_scope() is not None:
        ids &= set(A._scope_filter_devices(A._load_ro(A.DEVICES_FILE) or {}))
    return sorted(ids)


def _dashboard_tickets(open_limit=5, acked_limit=5):
    """Open alerts (for quick-ack) + the most recently acknowledged alerts
    (with state + who) for the dashboard Tickets card. Scope-filtered."""
    al = A.load(A.ALERTS_FILE) or {}
    alerts = al.get('alerts') or []
    # v6.3.0 security fix: fold in BOTH role scope AND the tenant gate. The old
    # `if scope is not None` guard skipped filtering entirely for a tenant admin
    # (role scope None), leaking every tenant's alerts onto the dashboard card.
    # _filter_alerts_for_caller is the shared visibility filter (used by the
    # alerts list + summary) and gets tenant isolation right.
    alerts = A._filter_alerts_for_caller(alerts)

    def slim(a):
        return {'id': a.get('id'), 'alertid': a.get('alertid'),
                'title': a.get('title') or a.get('event') or '',
                'severity': a.get('severity') or 'medium',
                'device_name': a.get('device_name') or a.get('device_id') or '',
                'ts': a.get('ts'), 'acknowledged_by': a.get('acknowledged_by'),
                'acknowledged_at': a.get('acknowledged_at'),
                'resolved': bool(a.get('resolved_at'))}

    open_alerts = [a for a in alerts
                   if not a.get('acknowledged_at') and not a.get('resolved_at')]
    open_alerts.sort(key=lambda a: ({'critical': 0, 'high': 1, 'medium': 2,
                                     'low': 3}.get(a.get('severity'), 9),
                                    -A._epoch_or_zero(a.get('ts'))))
    acked = [a for a in alerts if a.get('acknowledged_at')]
    acked.sort(key=lambda a: A._epoch_or_zero(a.get('acknowledged_at')), reverse=True)
    return {'open': [slim(a) for a in open_alerts[:open_limit]],
            'open_total': len(open_alerts),
            'acked': [slim(a) for a in acked[:acked_limit]]}


def run_ticket_imap_if_due():
    if not A._tickets_enabled():
        return
    c = A._ticket_imap_cfg()
    if not c.get('enabled') or not c.get('host'):
        return
    st = A._load_ro(A.TICKETS_FILE) or {}   # v6.3.0 perf: read-only gate
    try:
        interval = max(120, int(c.get('interval', 300) or 300))
    except (TypeError, ValueError, OverflowError):
        interval = 300
    if int(time.time()) - int(st.get('imap_last_fetch', 0) or 0) < interval:
        return
    A._fetch_ticket_replies()


def run_ticket_sla_if_due():
    """v5.3.0: edge-fire `ticket_sla_breached` once when an OPEN ticket passes its
    SLA target (priority-derived hours from creation). Cadence-gated; the
    `sla_breach_fired` flag de-dups so a breach pages once, and is cleared when the
    ticket closes. Collect-then-fire: webhooks go out AFTER the TICKETS_FILE lock."""
    if not A._tickets_enabled():
        return
    now = int(time.time())
    st0 = A._load_ro(A.TICKETS_FILE) or {}   # v6.3.0 perf: read-only gate
    try:
        if now - int(st0.get('sla_last_check', 0) or 0) < A.TICKET_SLA_CHECK_INTERVAL:
            return
    except (TypeError, ValueError, OverflowError):
        pass
    pending = []
    with A._LockedUpdate(A.TICKETS_FILE) as store:
        store['sla_last_check'] = now
        for t in (store.get('tickets') or []):
            # #81: no shared policy passed -- each ticket resolves its own
            # type-aware SLA (load() is request-cached, so this isn't a
            # repeated-I/O concern across the loop).
            _due, breached = A._ticket_sla(t)
            if breached and not t.get('sla_breach_fired'):
                t['sla_breach_fired'] = True
                pending.append({
                    'number': t.get('number'), 'ticket_id': t.get('id'),
                    'subject': t.get('subject', ''),
                    'priority': A._coerce_priority(t.get('priority', 4)),
                    'assignee': t.get('assignee', ''), 'group': t.get('group', ''),
                    'device_id': t.get('device_id', ''),
                    'device_name': t.get('device_name', ''), 'due': _due,
                })
            elif t.get('sla_breach_fired') and t.get('status') in ('resolved', 'closed'):
                t.pop('sla_breach_fired', None)   # allow a future re-open to re-page
    for pay in pending:
        A.fire_webhook('ticket_sla_breached', pay)
