"""RemotePower — provisioning blueprints + health-gated rollouts + terraform exec.

Bound-module decomposition of api.py (same pattern as tickets_handlers.py —
see its module docstring for the full rationale): every api service, and
every call BETWEEN these functions, resolves dynamically through the bound
``A`` namespace proxy so test monkeypatching of api attributes keeps
working; api.py execs a PRIVATE instance per api instance and binds its own
globals(); handler names are bound back into api's globals so the route
tables and all existing callers are untouched. Constants and routes stay in
api.py. Adding a feature here: edit this file; new routes go in api.py's
_PATTERN_ROUTE_DEFS / _build_exact_routes as usual.
"""
import json
import math
import os
import re
import secrets
import sys
import time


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
    """Called once per api instance, with api's ``globals()``."""
    global A
    A = _ApiNamespace(api_globals)


def _blueprints_load():
    data = A.load(A.PROVISION_FILE)
    if not isinstance(data, dict) or 'blueprints' not in data:
        return {'blueprints': []}
    return data


def _provisioning_enabled():
    """Provisioning is always on. It was opt-in (`show_provisioning`, off by default) until 6.0.0 made it a standard module and removed the
    toggle, but this kept reading the key, so a fresh install answered "Provisioning is disabled" to every request while the page, the
    home payload and the docs all said it was available. The stored key is ignored: an install that once saved it as off has no
    toggle left to turn it back on (the same reason `tickets_enabled` is ignored). Running Terraform on the server keeps its own
    switch, `iac_execute_enabled`."""
    return True


def _rollout_advance(roll, devices, cmds, pending=None):
    """Advance a single running rollout by at most one transition. Returns True
    if devices/cmds were mutated (a ring was dispatched). `pending` (a list)
    collects ('event', payload) tuples to fire AFTER the ROLLOUTS_FILE lock —
    fire_webhook takes its own lock, so it must never run inside this one."""
    if pending is None:
        pending = []
    if roll.get('state') != 'running':
        return False
    idx = roll.get('current_ring', 0)
    rings = roll.get('rings') or []
    rs = roll.get('rings_state') or []
    if idx >= len(rings) or idx >= len(rs):
        roll['state'] = 'done'; return False
    rstate = rs[idx]
    now = int(time.time())
    mutated = False
    if rstate.get('state') == 'pending':
        # 8.0.2: server maintenance mode pauses new commands, and a ring is a batch of them: it waits for the mode to end and is dispatched then
        if A._maintenance_active()[0]:
            return False
        dispatched, queued = A._rollout_dispatch_ring(roll, idx, devices, cmds)
        rstate['dispatched_ids'] = dispatched
        rstate['dispatched_at'] = now
        rstate['total'] = len(dispatched)
        rstate['queued'] = queued
        rstate['state'] = 'verifying' if dispatched else 'done'
        A._rollout_log(roll, f'ring {idx+1}/{len(rings)} "{rings[idx].get("name")}" '
                           f'dispatched to {A.plural(len(dispatched), "host", "hosts")}')
        if not dispatched:
            rstate['done_at'] = now
        mutated = True
    if rstate.get('state') == 'verifying':
        ok, failed, total = A._rollout_ring_progress(roll, rstate, devices, cmds)
        rstate['ok_count'] = ok
        rstate['failed_count'] = failed
        elapsed_min = (now - (rstate.get('dispatched_at') or now)) / 60.0
        verify_min = roll.get('verify_minutes', A._ROLLOUT_VERIFY_MIN_DEFAULT)
        # v4.10.0: health gate — auto-halt if a dispatched host's health drops
        # below the floor during the watch window. Baseline captured at dispatch
        # so a pre-existing low score never false-trips; only a DROP halts.
        hg = roll.get('health_gate') or {}
        if hg.get('enabled'):
            try:
                floor = int(hg.get('threshold', 70))
                hb = {d['device_id']: d['score'] for d in (A._fleet_health().get('devices') or [])}
                if not rstate.get('baseline_health'):
                    rstate['baseline_health'] = {did: hb.get(did, 100)
                                                 for did in (rstate.get('dispatched_ids') or [])}
                base = rstate['baseline_health']
                degraded = [did for did in (rstate.get('dispatched_ids') or [])
                            if hb.get(did, 100) < floor and base.get(did, 100) >= floor]
                if degraded:
                    rstate['state'] = 'failed'
                    rstate['health_failures'] = degraded
                    roll['state'] = 'failed'
                    names = ', '.join(devices.get(d, {}).get('name', d) for d in degraded[:3])
                    A._rollout_log(roll, f'ring {idx+1} HALTED — health dropped below {floor} '
                                       f'on {A.plural(len(degraded), "host", "hosts")} ({names}); the rollout has failed and cannot be resumed')
                    pending.append(('rollout_halted', {
                        'rollout_id': roll.get('id'), 'name': roll.get('name'),
                        'ring': idx + 1, 'reason': 'health_gate', 'threshold': floor,
                        'degraded': len(degraded),
                    }))
            except Exception:
                pass
        if rstate.get('state') == 'verifying' and (ok >= total or elapsed_min >= verify_min):
            if total > 0 and ok == 0:
                rstate['state'] = 'failed'
                roll['state'] = 'failed'
                A._rollout_log(roll, f'ring {idx+1} FAILED — 0/{total} verified after '
                                   f'{int(elapsed_min)}m; rollout halted')
                pending.append(('rollout_halted', {
                    'rollout_id': roll.get('id'), 'name': roll.get('name'),
                    'ring': idx + 1, 'reason': 'no_verification',
                }))
            else:
                rstate['state'] = 'done'
                rstate['done_at'] = now
                A._rollout_log(roll, f'ring {idx+1} done — {ok}/{total} verified'
                                   + (f', {failed} stalled' if failed else ''))
                if idx + 1 >= len(rings):
                    roll['state'] = 'done'
                    A._rollout_log(roll, 'rollout complete')
                elif roll.get('auto_promote'):
                    roll['current_ring'] = idx + 1
                    A._rollout_log(roll, f'auto-promoting to ring {idx+2}')
                else:
                    roll['state'] = 'paused'
                    A._rollout_log(roll, f'ring {idx+1} done — awaiting manual promote')
    return mutated


def _rollout_dispatch_ring(roll, idx, devices, cmds):
    """Queue the rollout action onto ring `idx`'s devices. Mutates devices+cmds
    in place (caller saves). Skips quarantined devices. Returns (dispatched_ids,
    queued_command_string)."""
    ring = roll['rings'][idx]
    # SEC (v6.4.0): confine ring resolution to the rollout creator's tenant.
    # `tenant_gate` is stamped at create time (None = superadmin / tenancy off →
    # no restriction; a tenant id = a tenant admin → only their own hosts). This
    # runs in the scheduler context where _tenant_gate() isn't available, so the
    # gate is carried on the rollout itself. Without it, an ids/group/tag
    # selector would resolve against the WHOLE fleet — a cross-tenant command
    # channel (reboot / upgrade / arbitrary exec:). Legacy rollouts with no
    # stamp (.get → None) are unaffected.
    _gate = roll.get('tenant_gate')
    _rdev = devices
    if _gate is not None:
        _rdev = {_d: _v for _d, _v in devices.items()
                 if isinstance(_v, dict) and A._device_tenant(_v) == _gate}
    # The same for the device scope of the key that made the rollout (`scope_gate`): an API key can be given part of the fleet, which
    # confines even an administrator's key, and a ring that names a group, a tag, a smart group, some ids or a share of the hosts
    # resolves against what is left here, so none of them reaches a host outside the key's scope.
    _sgate = roll.get('scope_gate')
    if _sgate:
        _rdev = {_d: _v for _d, _v in _rdev.items() if A._host_in_stamped_scope(_sgate, _v)}
    # v6.4.2: NOT _rollout_resolve_ring on this ring alone — a percent/remaining
    # ring is defined relative to the rings before it, so 0..idx are replayed.
    ids = _rollout_ring_ids(roll.get('rings') or [], idx, _rdev)
    now = int(time.time())
    is_upgrade = roll.get('action') == 'upgrade'
    reboot = bool(roll.get('reboot'))
    if roll.get('action') == 'self-update':
        queued = 'update'   # the agent's own hash-verified self-update command
    elif roll.get('action') == 'reboot':
        queued = 'reboot'   # W2-36: rolling reboot orchestrator (dependency-ordered waves)
    elif not is_upgrade:
        queued = f'exec:{roll.get("_script_body", "")}'
    else:
        queued = 'upgrade'   # representative label for the return value / logging;
        # the ACTUAL command is computed per device below (OS-aware).
    is_script = not is_upgrade and roll.get('action') not in ('self-update', 'reboot')   # the `exec:` branch above
    dispatched = []
    windows_left_out = 0
    actor = roll.get('created_by', 'system')
    for dev_id in ids:
        dev = devices.get(dev_id)
        # 8.0.2: a quarantined host, an audit-mode agent and a host whose agent cannot run the verb are skipped (maintenance mode was asked for the
        # ring). An upgrade is a different command on each platform, so the verb asked about is the one this host is given.
        if not dev or A._command_block_reason(dev, A._upgrade_command_for(dev) if is_upgrade else queued, maintenance=False):
            continue
        # The text of a script of the library is shell, and the agent of a Windows host runs an `exec:` body in PowerShell: the host is left out of the ring.
        if is_script and A._library_script_block(dev):
            windows_left_out += 1
            continue
        cmds.setdefault(dev_id, [])
        if is_upgrade:
            # v6.2.0 (BUG): this queued ONE bash `exec:<upgrade>` for every ring
            # device, so a Windows/macOS host got a shell script (the same class
            # the auto-patch path fixed). Branch per device: Windows/macOS get the
            # bare `upgrade` verb (their agents self-detect), and — since those
            # agents never auto-reboot on upgrade — a reboot-flagged rollout
            # queues `reboot` after it; Linux gets the bash upgrade[+reboot].
            fam = A._device_os_family(dev)
            if fam in ('windows', 'darwin'):
                if 'upgrade' not in cmds[dev_id]:
                    cmds[dev_id].append('upgrade')
                # v6.4.0: conditional verb — "if required" semantics, matching
                # the Linux path's need-check (agent consults pending-reboot).
                if reboot and 'reboot-if-required' not in cmds[dev_id]:
                    cmds[dev_id].append('reboot-if-required')
            else:
                lin = f"exec:{A._linux_upgrade_cmd(dev, 'scheduled_reboot' if reboot else 'manual')}"
                if lin not in cmds[dev_id]:
                    cmds[dev_id].append(lin)
        elif queued not in cmds[dev_id]:
            cmds[dev_id].append(queued)
        if roll.get('action') == 'upgrade':
            dev['upgrade_queued_at'] = now
            dev['upgrade_pending_before'] = ((dev.get('sysinfo') or {}).get('packages') or {}).get('upgradable')
            dev['force_package_scan'] = True
        dispatched.append(dev_id)
        A.log_command(actor, dev_id, dev.get('name', dev_id),
                    f'rollout "{str(roll.get("name",""))[:30]}" ring {str(ring.get("name",""))[:20]}')
    if windows_left_out:
        A._rollout_log(roll, f'ring {idx+1}: {A.plural(windows_left_out, "Windows host", "Windows hosts")} left out (a script of the library is shell text)')
    return dispatched, queued


def _rollout_log(roll, msg):
    h = roll.setdefault('history', [])
    h.append({'ts': int(time.time()), 'msg': str(msg)[:200]})
    roll['history'] = h[-100:]
    roll['updated_at'] = int(time.time())


def _rollout_public(roll):
    """Strip internal (underscore-prefixed) keys for the API."""
    return {k: v for k, v in roll.items() if not k.startswith('_')}


# v6.4.2: ring selectors whose answer depends on the OTHER rings — how much of
# the fleet is left after the earlier ones took their share. `_rollout_ring_ids`
# threads that running set; the flat types ignore it.
_ROLLOUT_POOL_SELECTORS = ('percent', 'count', 'remaining')


def _rollout_resolve_ring(selector, devices, exclude=None):
    """Resolve a ring selector ({'type':'group'|'tag'|'smart'|'site'|'ids'|
    'percent'|'count'|'remaining', 'value'/'ids'}) to a de-duped list of valid
    device ids that currently exist.

    `exclude` is the set of ids earlier rings already claimed. It is what makes
    the canonical staged shape — "canary 1 %, then 10 %, then everything else" —
    expressible at all, and only the pool-relative types read it.

    v6.4.2: before this, the vocabulary was group/tag/ids and `ids` capped at
    500, so that shape could not be written down. On a 4,000-host fleet an admin
    staging an agent self-update had to invent throwaway tags (`ring-canary`,
    `ring-pilot`) and apply them across 420 hosts through a batch bar that
    selects one page at a time — before they could even create the rollout. And
    the final ring had no expression at all: "broad" was whatever group they
    named, silently omitting every host with no group and every host enrolled
    after the rollout was created. docs/rollouts.md had been promising rings
    defined "by group / tag / site / count" the whole time.

    ORDER for the pool-relative types is device id, ascending. Deterministic on
    purpose: a ring re-resolves at dispatch (the fleet may have changed since
    creation), and an unstable order would let a host slip between two rings or
    land in both. The tradeoff is that the same hosts canary every time, which
    is why a percent ring stays a starting point rather than a replacement for
    naming a real canary group.

    v6.4.2: `smart` was the missing one. Smart groups are a real dynamic-segment
    engine — a saved predicate re-evaluated every ~60s — but `smart:<name>`
    resolved in exactly ONE place (`_device_in_scope`), which covers role
    scopes, alert routing, service baselines and report scopes and not this.
    So an operator with `smart:needs-reboot` (agents reporting
    reboot_required) — precisely the set a staged reboot rollout is for — had
    to open Sites, read ~60 hostnames out of the members view, and paste them
    as comma-separated ids into an `ids` ring that caps at 500. A ring is also
    the case where the dynamic part earns the most: `ids` freezes the set at
    creation time, while `smart` re-resolves per ring dispatch, so a host that
    rebooted itself between ring 1 and ring 3 drops out on its own.
    """
    t = (selector or {}).get('type')
    out = []
    if t == 'smart':
        out = A._smart_group_device_ids(str(selector.get('value') or ''), devices)
    elif t == 'ids':
        for d in A.as_list(selector.get('ids'), 500):
            d = str(d).strip()
            if A._validate_id(d) and d in devices:
                out.append(d)
    elif t == 'group':
        g = str(selector.get('value') or '')
        out = [did for did, dev in devices.items()
               if isinstance(dev, dict) and (dev.get('group') or '') == g]
    elif t == 'tag':
        tag = str(selector.get('value') or '')
        out = [did for did, dev in devices.items()
               if isinstance(dev, dict) and tag in (dev.get('tags') or [])]
    elif t == 'site':
        site = str(selector.get('value') or '')
        out = [did for did, dev in devices.items()
               if isinstance(dev, dict) and (dev.get('site') or '') == site]
    elif t in _ROLLOUT_POOL_SELECTORS:
        taken = set(exclude or ())
        pool = sorted(did for did, dev in devices.items()
                      if isinstance(dev, dict) and did not in taken)
        if t == 'remaining':
            out = pool
        else:
            try:
                n = float(selector.get('value') or 0)
            except (TypeError, ValueError, OverflowError):
                n = 0
            if t == 'percent':
                # A percentage of the WHOLE fleet, not of what is left — so
                # 1 % / 10 % / remaining reads the way an operator says it.
                # ceil, because 1 % of 40 hosts must be one host and not a ring
                # that silently dispatches to nobody.
                n = math.ceil(max(0.0, min(100.0, n)) / 100.0 * len(devices or {}))
            out = pool[:max(0, int(n))]
    seen, uniq = set(), []
    for d in out:
        if d not in seen:
            seen.add(d); uniq.append(d)
    return uniq


def _rollout_ring_ids(rings, idx, devices):
    """v6.4.2: ring `idx`'s ids, with the pool-relative types resolved against
    what rings 0..idx-1 claim.

    A `remaining` or `percent` ring cannot be resolved on its own — its answer
    is defined by the rings before it. Every caller that resolves ring N must
    therefore replay 0..N-1 rather than calling `_rollout_resolve_ring`
    directly, or a "10 %" second ring hands back the same hosts the canary
    already took and a "the rest" ring covers the entire fleet a second time.

    Replayed live rather than read from `rings_state[i].dispatched_ids`: the
    fleet moves between rings (that is the whole point of the verify window),
    and a host that was quarantined during ring 1 must not be silently promoted
    into "everything else" just because ring 1 skipped it at dispatch.
    """
    if not (0 <= idx < len(rings or [])):
        return []
    taken = set()
    ids = []
    for i in range(idx + 1):
        ids = _rollout_resolve_ring((rings[i] or {}).get('selector'), devices, taken)
        taken.update(ids)
    return ids


def _rollout_ring_coverage(rings, devices):
    """Every id any ring in `rings` reaches — the union, with pool-relative
    rings resolved in order."""
    taken = set()
    for r in (rings or []):
        taken.update(_rollout_resolve_ring((r or {}).get('selector'), devices, taken))
    return taken


# v6.4.1: how long after dispatch a self-update ring device gets to come back
# on the new version before it counts as stalled — poll interval + download +
# swap + re-exec headroom.
_SELF_UPDATE_GRACE_S = 600


def _rollout_ring_progress(roll, rstate, devices, cmds):
    """(ok, failed, total) for a dispatched ring. For upgrades, ok == verified
    'ok' and failed == 'stalled' (real post-deploy verification). For
    self-update, ok == the device heartbeated after dispatch ON the server's
    current agent version. For scripts we can only confirm delivery, so
    ok == command consumed from the queue."""
    ids = rstate.get('dispatched_ids') or []
    total = len(ids)
    now = int(time.time())
    ok = failed = 0
    if roll.get('action') == 'upgrade':
        for dev_id in ids:
            st = A._upgrade_verify_status(devices.get(dev_id) or {}, now)
            if st == 'ok':
                ok += 1
            elif st == 'stalled':
                failed += 1
    elif roll.get('action') == 'self-update':
        # v6.4.1: delivery-only verification was FALSE SUCCESS here — the queue
        # draining proves the agent PICKED UP the command, not that it survived
        # the binary swap. With auto-promote on, a canary that died on the new
        # agent still counted as verified and the broken update went
        # fleet-wide — the exact failure a canary ring exists to stop.
        # Verified = a heartbeat AFTER dispatch reporting the server's current
        # agent version (the update took and the agent came back). A consumed
        # command past the grace window with no such heartbeat counts as
        # stalled; the 0-verified window halt and health gate apply on top.
        q = rstate.get('queued')
        t0 = int(rstate.get('dispatched_at') or now)
        for dev_id in ids:
            dev = devices.get(dev_id) or {}
            if q and q in (cmds.get(dev_id) or []):
                continue                    # not yet delivered to the agent
            seen = int(dev.get('last_seen') or 0)
            if seen > t0 and dev.get('version') == A.SERVER_VERSION:
                ok += 1
            elif now - t0 > _SELF_UPDATE_GRACE_S:
                failed += 1
    else:
        q = rstate.get('queued')
        for dev_id in ids:
            if q and q not in (cmds.get(dev_id) or []):
                ok += 1
    return ok, failed, total


def _rollout_script_body(script_id, gate=None):
    """Body of a saved script by id, or '' if not found.

    8.0.2: `gate` is the tenant a rollout was made for (`tenant_gate`, None for the operator and for a rollout made before it was stamped). A script that
    tenant may not use (`_script_visible_to`: another tenant's, or the operator organisation's) is answered with None, which the dispatch reads as
    "halt", and not with '' ("deleted"), which runs an empty command."""
    users = A._load_ro(A.USERS_FILE) or {}
    for s in (A.load(A.SCRIPTS_FILE) or {}).get('scripts', []):
        if s.get('id') == script_id:
            if gate is not None and not A._script_visible_to(s, gate, users=users):
                return None
            return s.get('body', '')
    return ''


def _commands_appended(before, after):
    """{host id: [commands]} that the queue `after` holds beyond the queue `before`. A ring dispatch only ever appends to a host's list."""
    out = {}
    for dev_id, lst in (after or {}).items():
        if not isinstance(lst, list):
            continue
        old = (before or {}).get(dev_id) or []
        new = [c for c in lst if c not in old]
        if new:
            out[dev_id] = new
    return out


def _rollout_tick():
    """Advance every running rollout. Cheap early-out when none are running."""
    try:
        rolls = (A.load(A.ROLLOUTS_FILE) or {}).get('rollouts') or []
    except Exception:
        return
    if not any(r.get('state') == 'running' for r in rolls):
        return
    pending = []   # v4.10.0: ('event', payload) tuples fired AFTER the lock
    queued_now = {}   # host id -> the commands the dispatch added, written to the queue once the rollouts lock is released
    try:
        with A._LockedUpdate(A.ROLLOUTS_FILE) as store:
            rolls = store.get('rollouts') or []
            if not any(r.get('state') == 'running' for r in rolls):
                return
            devices = A.load(A.DEVICES_FILE)
            cmds = A.load(A.CMDS_FILE)
            queue_read = {k: list(v) for k, v in cmds.items() if isinstance(v, list)}
            dirty = False
            for roll in rolls:
                if roll.get('state') != 'running':
                    continue
                if roll.get('action') == 'script' and roll.get('script_id'):
                    _body = A._rollout_script_body(roll['script_id'], roll.get('tenant_gate'))
                    if _body is None:
                        # 8.0.2: a rollout that a tenant made with a script it may no longer use (the operator's, before the library was held to the tenant of
                        # its author) does not run it: it is halted, and the history and the event say why
                        roll['state'] = 'failed'
                        A._rollout_log(roll, 'halted: the script is not available to the tenant this rollout was made for')
                        pending.append(('rollout_halted', {
                            'rollout_id': roll.get('id'), 'name': roll.get('name'),
                            'ring': int(roll.get('current_ring') or 0) + 1, 'reason': 'script_unavailable',
                        }))
                        continue
                    roll['_script_body'] = _body
                if A._rollout_advance(roll, devices, cmds, pending):
                    dirty = True
                roll.pop('_script_body', None)
            added = {}
            if dirty:
                # issue #8: this is the ONE permitted bare DEVICES write — it runs
                # while holding _LockedUpdate(ROLLOUTS_FILE), so it can't take a
                # second _LockedUpdate(DEVICES_FILE) (nested BEGIN IMMEDIATE would
                # throw under SQLite). Cross-lock atomicity here is a known residual;
                # the guardrail test allowlists _rollout_tick.
                A.save(A.DEVICES_FILE, devices)
                # The queue is not saved from the snapshot read above: a host that took its commands, or an administrator who queued one, while the
                # rollouts were advanced would be put back or lost. Only what the dispatch added is kept, and it is written to the live queue below.
                added = _commands_appended(queue_read, cmds)
            store['rollouts'] = rolls
        queued_now = added
    except Exception as e:
        sys.stderr.write(f'[remotepower] rollout tick failed: {e}\n')
    if queued_now:
        try:
            with A._LockedUpdate(A.CMDS_FILE) as live:
                for dev_id, new in queued_now.items():
                    queue = live.setdefault(dev_id, [])
                    for c in new:
                        if c not in queue:
                            queue.append(c)
        except Exception as e:
            sys.stderr.write(f'[remotepower] rollout commands not queued: {e}\n')
    for _ev, _pl in pending:   # outside the ROLLOUTS_FILE lock — fire-safe
        try:
            A.fire_webhook(_ev, _pl)
        except Exception:
            pass


def _rollout_tick_if_due():
    now = time.time()
    if now - A._last_rollout_tick[0] < A._ROLLOUT_TICK_INTERVAL:
        return
    A._last_rollout_tick[0] = now
    A._rollout_tick()


def _terraform_available():
    import shutil
    return shutil.which('terraform') is not None


def _terraform_run(bp, op, supplied):
    """Run `terraform <op>` for a blueprint in its persistent workdir. Returns
    (output, returncode). Pure subprocess orchestration — no request access."""
    import subprocess
    workdir = A.IAC_RUNS_DIR / re.sub(r'[^A-Za-z0-9_-]', '_', str(bp['id']))[:64]
    workdir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(workdir, 0o700)   # may hold provider plugins + state
    except OSError:
        pass
    (workdir / 'main.tf').write_text(bp.get('content', ''))
    # declared variables: non-secret → on-disk tfvars; secret → env only.
    tfvars, env = {}, dict(os.environ)
    for v in bp.get('variables', []):
        if not isinstance(v, dict) or not v.get('name'):
            continue
        name = v['name']
        val = supplied.get(name, v.get('default', ''))
        val = '' if val is None else str(val)
        if v.get('secret'):
            env['TF_VAR_' + name] = val
            # Bare env too, for cloud-provider creds (AWS_ACCESS_KEY_ID …). Guard
            # against a variable name that would clobber a critical process env
            # var (PATH/HOME/LD_*/…) and break or subvert the terraform
            # subprocess — TF_VAR_<name> still carries the value regardless.
            if name.upper() not in A._TF_ENV_PROTECTED and \
               not name.upper().startswith(('LD_', 'DYLD_')):
                env[name] = val
        else:
            tfvars[name] = val
    (workdir / 'rp.auto.tfvars.json').write_text(json.dumps(tfvars))
    env['TF_IN_AUTOMATION'] = '1'
    env['TF_INPUT'] = '0'
    parts, rc = [], 0

    def _tf(args, timeout):
        try:
            p = subprocess.run(['terraform', *args], capture_output=True, text=True,  # nosec B603 B607
                               timeout=timeout, cwd=str(workdir), env=env)
            parts.append((p.stdout or '') + (('\n' + p.stderr) if p.stderr else ''))
            return p.returncode
        except subprocess.TimeoutExpired:
            parts.append(f'\n[terraform {args[0]}] timed out')
            return 124
        except FileNotFoundError:
            parts.append('terraform not found')
            return 127

    if not (workdir / '.terraform').exists():
        rc = _tf(['init', '-input=false', '-no-color'], 300)
    if rc == 0:
        if op == 'plan':
            rc = _tf(['plan', '-input=false', '-no-color'], 900)
        elif op == 'apply':
            rc = _tf(['apply', '-input=false', '-auto-approve', '-no-color'], 1800)
        elif op == 'destroy':
            rc = _tf(['destroy', '-input=false', '-auto-approve', '-no-color'], 1800)
    return '\n'.join(parts)[-65536:], rc


def handle_blueprint_create():
    """POST /api/provisioning/blueprints — store a blueprint (admin)."""
    actor = A.require_admin_auth()
    if not A._provisioning_enabled():
        A.respond(403, {'error': 'Provisioning is disabled'})
    if A.method() != 'POST':
        A.respond(405, {'error': 'Method not allowed'})
    body = A.get_json_obj()
    name = A._sanitize_str(body.get('name', ''), 120).strip()
    kind = str(body.get('kind', '')).strip()
    content = body.get('content', '')
    if not name or kind not in A._BLUEPRINT_KINDS or not isinstance(content, str) or not content.strip():
        A.respond(400, {'error': 'name, a valid kind, and content are required'})
    if len(content.encode('utf-8')) > A.MAX_BLUEPRINT_BYTES:
        A.respond(400, {'error': f'blueprint too large (max {A.MAX_BLUEPRINT_BYTES} bytes)'})
    bp = {'id': secrets.token_urlsafe(8), 'name': name, 'kind': kind,
          'folder': A._bp_clean_folder(body.get('folder', '')),
          'content': content, 'variables': A._bp_clean_vars(body.get('variables')),
          'created': int(time.time()), 'updated': int(time.time()),
          'created_by': actor}
    with A._LockedUpdate(A.PROVISION_FILE) as data:     # 8.0.2: the blueprints are read and written under the lock, as the delete and the run already did
        bps = data.setdefault('blueprints', [])
        if len(bps) >= A.MAX_BLUEPRINTS:
            A.respond(400, {'error': f'blueprint limit reached (max {A.MAX_BLUEPRINTS})'})
        bps.append(bp)
    A.audit_log(actor, 'blueprint_create', detail=f'blueprint={bp["id"]} name={name} kind={kind}')
    A.respond(200, {'ok': True, 'id': bp['id']})


def handle_blueprint_delete(bp_id):
    """DELETE /api/provisioning/blueprints/{id} (admin)."""
    actor = A.require_admin_auth()
    if not A._provisioning_enabled():
        A.respond(403, {'error': 'Provisioning is disabled'})
    if A.method() != 'DELETE':
        A.respond(405, {'error': 'Method not allowed'})
    data = A._blueprints_load()
    if not any(b['id'] == bp_id for b in data['blueprints']):
        A.respond(404, {'error': 'blueprint not found'})
    # v5.6.0: don't orphan live infrastructure — a terraform blueprint with
    # resources in its state must be destroyed (Run → Destroy) before deletion.
    safe_id = re.sub(r'[^A-Za-z0-9_-]', '_', str(bp_id))[:64]
    wd = A.IAC_RUNS_DIR / safe_id
    state = wd / 'terraform.tfstate'
    if state.exists():
        try:
            if (json.loads(state.read_text()) or {}).get('resources'):
                A.respond(409, {'error': 'This blueprint has live Terraform state — '
                                       'Run → Destroy first, then delete.'})
        except (ValueError, OSError):
            pass
    # Remove under the store lock (concurrent status writes from another
    # blueprint's run must not be clobbered — see handle_blueprint_run).
    with A._LockedUpdate(A.PROVISION_FILE) as d:
        if isinstance(d, dict):
            d['blueprints'] = [b for b in d.get('blueprints', [])
                               if not (isinstance(b, dict) and b.get('id') == bp_id)]
    # clean up the (now state-free) workdir + lockfile
    import shutil
    shutil.rmtree(wd, ignore_errors=True)
    try:
        (A.IAC_RUNS_DIR / (safe_id + '.lock')).unlink()
    except OSError:
        pass
    A.audit_log(actor, 'blueprint_delete', detail=f'blueprint={bp_id}')
    A.respond(200, {'ok': True})


def handle_blueprint_render(bp_id):
    """POST /api/provisioning/blueprints/{id}/render {vars?, mint_token?, token_ttl?} — substitute ${var}
    placeholders with the supplied values (plus ${rp_*} macros) and return the
    rendered text. Pure string substitution: no eval, no shell, no execution.

    `mint_token: true` (8.0.2) makes an enrollment token for this render, one that enrols one host and then stops working, valid for `token_ttl`
    seconds (3600, 86400 or 604800; a day when it is not given), and puts it in ${rp_enroll_token} and ${rp_agent_install}, so the machine the
    text provisions enrols itself. Nothing but the literal `true` makes a token, and a Terraform blueprint, which is returned unchanged, makes none.
    The answer says when the token expires and its first eight characters (to find it in the list and revoke it) and never repeats it: the
    token is in the rendered text and nowhere else.

    The default of a variable marked secret is the operator's. It fills in for a caller of the operator's own organisation and for every caller when tenant isolation is off; for
    a tenant's administrator the variable stays unfilled and is listed as missing, unless that caller supplies a value in `vars`."""
    actor = A.require_admin_auth()
    if not A._provisioning_enabled():
        A.respond(403, {'error': 'Provisioning is disabled'})
    if A.method() != 'POST':
        A.respond(405, {'error': 'Method not allowed'})
    body = A.get_json_obj()
    bp = next((b for b in A._blueprints_load()['blueprints'] if b['id'] == bp_id), None)
    if not bp:
        A.respond(404, {'error': 'blueprint not found'})
    fname = re.sub(r'[^A-Za-z0-9._-]', '_', bp.get('name', 'blueprint')) or 'blueprint'
    # Terraform owns ${...} for its own HCL interpolation — never rewrite it.
    # Terraform blueprints take their values natively as var.<name> at Run time;
    # Render just returns the HCL unchanged so it copies cleanly.
    if bp.get('kind') == 'terraform':
        A.respond(200, {'ok': True, 'rendered': bp.get('content', ''),
                      'missing': [], 'filename': fname})
    supplied = body.get('vars') if isinstance(body.get('vars'), dict) else {}
    base = A._request_base_url(os.environ)
    # An enrollment token is made only when it is asked for with the literal `true`, and the lifetime is checked before anything is made: a refusal makes no token.
    mint = body.get('mint_token') is True
    ttl = A.DEFAULT_ENROLL_TOKEN_TTL
    if mint and 'token_ttl' in body:
        ttl = body.get('token_ttl')
        if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl not in A.BLUEPRINT_TOKEN_TTLS:
            A.respond(400, {'error': 'token_ttl must be 3600, 86400 or 604800 (an hour, a day or a week)'})
    token_text, minted = '<enrollment-token>', None
    if mint:
        token_text, now = A._mint_enroll_token(actor, ttl, label=A._sanitize_str('Blueprint: ' + str(bp.get('name', '')), 128), source=f'blueprint={bp_id}')
        minted = {'expires': now + ttl, 'max_uses': 1, 'prefix': token_text[:8]}
    # Convenience macros, always available to every blueprint.
    macros = {
        'rp_server_url': base,
        'rp_enroll_token': token_text,
        'rp_agent_install': f'curl -fsSL {base}/install | sudo sh -s -- --token {token_text}',
    }
    values = dict(macros)
    # The default of a secret variable is the operator's: the list of blueprints masks it for everyone, and a caller who belongs to a tenant gets it from nobody, so the render leaves it unfilled
    # (it is reported as missing) unless that caller supplies a value of their own.
    own_library = A._caller_in_operator_org()
    for v in bp.get('variables', []):
        if isinstance(v, dict) and v.get('name'):
            if v.get('secret') and not own_library:
                continue
            values[v['name']] = str(v.get('default', ''))
    for k, val in supplied.items():
        if isinstance(k, str) and A._BLUEPRINT_VAR_RE.fullmatch('${' + k + '}'):
            values[k] = '' if val is None else str(val)[:8192]
    missing = []

    def _sub(mo):
        key = mo.group(1)
        if key in values:
            return values[key]
        missing.append(key)
        return mo.group(0)

    rendered = A._BLUEPRINT_VAR_RE.sub(_sub, bp.get('content', ''))
    out = {'ok': True, 'rendered': rendered, 'missing': sorted(set(missing)), 'filename': fname}
    if minted:
        out['enroll_token'] = minted
    A.respond(200, out)


def handle_blueprint_run(bp_id):
    """POST /api/provisioning/blueprints/{id}/run — execute a TERRAFORM blueprint
    server-side. Body: {op: plan|apply|destroy, vars:{...}}. Admin-only; gated by
    BOTH the provisioning toggle and iac_execute_enabled."""
    actor = A.require_admin_auth()
    # Terraform on the server is the operator's: it runs the operator's blueprint with the operator's secret variables and targets no host of a tenant. The platform gate in main() refuses a
    # tenant's administrator first; this is the same answer from the handler, so the table alone cannot reopen it.
    if A._tenancy_enforced() and not A._caller_is_superadmin():
        A.respond(403, {'error': 'This belongs to the whole installation and is managed by the platform operator.'})
    A._refuse_instance_wide_for_limited_caller()      # 8.0.2: and a key limited to part of the fleet does not run Terraform with the operator's variables
    if not A._provisioning_enabled():
        A.respond(403, {'error': 'Provisioning is disabled'})
    if not A._iac_execute_enabled():
        A.respond(403, {'error': 'Server-side execution is disabled — enable it under Settings → Advanced'})
    if A.method() != 'POST':
        A.respond(405, {'error': 'Method not allowed'})
    if not A._terraform_available():
        A.respond(400, {'error': 'terraform is not installed on the server'})
    body = A.get_json_obj()
    op = str(body.get('op', '')).strip()
    if op not in ('plan', 'apply', 'destroy'):
        A.respond(400, {'error': 'op must be plan, apply or destroy'})
    bp = next((b for b in A._blueprints_load()['blueprints'] if b['id'] == bp_id), None)
    if not bp:
        A.respond(404, {'error': 'blueprint not found'})
    if bp.get('kind') != 'terraform':
        A.respond(400, {'error': 'only terraform blueprints can be executed; the others are render-only'})
    supplied = body.get('vars') if isinstance(body.get('vars'), dict) else {}
    # Per-blueprint exclusive lock: terraform's own state lock guards apply, but
    # serialise here too so two ops on one blueprint can't race init/plan.
    import fcntl
    A.IAC_RUNS_DIR.mkdir(parents=True, exist_ok=True)
    lock_path = A.IAC_RUNS_DIR / (re.sub(r'[^A-Za-z0-9_-]', '_', str(bp_id))[:64] + '.lock')
    lf = open(lock_path, 'w')   # noqa: SIM115
    try:
        try:
            fcntl.flock(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except (OSError, BlockingIOError):
            A.respond(409, {'error': 'a run is already in progress for this blueprint'})
        out, rc = A._terraform_run(bp, op, supplied)
    finally:
        try:
            fcntl.flock(lf, fcntl.LOCK_UN)
            lf.close()
        except Exception:
            pass
    # Status write under the store lock — two runs on DIFFERENT blueprints each
    # hold only their own per-blueprint flock, so a bare load/mutate/save here
    # could lose the other's status badge. (audit_log is self-locking → after.)
    with A._LockedUpdate(A.PROVISION_FILE) as data:
        if isinstance(data, dict):
            for b in data.setdefault('blueprints', []):
                if isinstance(b, dict) and b.get('id') == bp_id:
                    b['last_op'] = op
                    b['last_run'] = int(time.time())
                    b['last_rc'] = rc
                    break
    A.audit_log(actor, 'blueprint_run', detail=f'blueprint={bp_id} op={op} rc={rc}')
    A.respond(200, {'ok': rc == 0, 'op': op, 'rc': rc, 'output': out})


def handle_blueprint_update(bp_id):
    """PUT /api/provisioning/blueprints/{id} (admin)."""
    actor = A.require_admin_auth()
    if not A._provisioning_enabled():
        A.respond(403, {'error': 'Provisioning is disabled'})
    if A.method() != 'PUT':
        A.respond(405, {'error': 'Method not allowed'})
    body = A.get_json_obj()
    with A._LockedUpdate(A.PROVISION_FILE) as data:     # 8.0.2: read and written under the lock
        bp = next((b for b in data.setdefault('blueprints', []) if b['id'] == bp_id), None)
        if not bp:
            A.respond(404, {'error': 'blueprint not found'})
        if 'name' in body:
            bp['name'] = A._sanitize_str(body['name'], 120).strip() or bp['name']
        if 'folder' in body:
            bp['folder'] = A._bp_clean_folder(body['folder'])
        if 'kind' in body and body['kind'] in A._BLUEPRINT_KINDS:
            bp['kind'] = body['kind']
        if 'content' in body:
            c = body['content']
            if not isinstance(c, str) or not c.strip():
                A.respond(400, {'error': 'content must be non-empty'})
            if len(c.encode('utf-8')) > A.MAX_BLUEPRINT_BYTES:
                A.respond(400, {'error': 'blueprint too large'})
            bp['content'] = c
        if 'variables' in body:
            bp['variables'] = A._bp_clean_vars(body['variables'])
        bp['updated'] = int(time.time())
    A.audit_log(actor, 'blueprint_update', detail=f'blueprint={bp_id}')
    A.respond(200, {'ok': True})


def handle_blueprints_list():
    """GET /api/provisioning/blueprints — all blueprints (admin)."""
    A.require_admin_auth()
    if not A._provisioning_enabled():
        A.respond(200, {'ok': True, 'enabled': False, 'blueprints': [],
                      'kinds': list(A._BLUEPRINT_KINDS)})
    bps = [A._bp_public(b) for b in A._blueprints_load()['blueprints']]
    A.respond(200, {'ok': True, 'enabled': True, 'blueprints': bps,
                  'kinds': list(A._BLUEPRINT_KINDS),
                  # v5.6.0: tells the UI whether terraform blueprints can be RUN
                  'execute_enabled': A._iac_execute_enabled(),
                  'terraform_available': A._terraform_available()})


# 7.5.0: what a rollout dispatches, as the command kind change approval knows it. An upgrade, a reboot or an agent update are
# gated by default; a script is an `exec`, which an operator can add to the gated kinds.
_ROLLOUT_KINDS = {'upgrade': 'upgrade', 'reboot': 'reboot', 'self-update': 'update', 'script': 'exec'}


def _rollout_kind(roll):
    return _ROLLOUT_KINDS.get(roll.get('action'), 'upgrade')


def _rollout_park_start(roll, actor, body=None, extra=None):
    """Park the start of a draft rollout for a second admin and answer 202. Must be called outside the rollouts lock: the confirmation
    takes its own, and two stores locked at once is an error on the SQL backends. The confirmation names no host (a rollout picks its
    hosts when each ring is dispatched), so the summary says what it will do and to how many rings."""
    kind = _rollout_kind(roll)
    why, tkt = A._approval_context(body or {})
    rings = len(roll.get('rings') or [])
    cid = A._create_confirmation(
        'rollout_start', '',
        {'rollout_id': roll.get('id'), 'kind': kind,
         'summary': f'start rollout "{str(roll.get("name", ""))[:60]}" ({roll.get("action")}, {A.plural(rings, "ring", "rings")})'},
        actor, None, None, reason=why, ticket_ref=tkt)
    A.respond(202, dict({'ok': True, 'approval_required': True, 'confirmation_id': cid,
                         'detail': 'Parked — a second admin must approve it.'}, **(extra or {})))


def _rollout_start_approved(roll_id, actor):
    """Start a draft rollout whose start a second admin has approved (the executor of the `rollout_start` confirmation)."""
    with A._LockedUpdate(A.ROLLOUTS_FILE) as store:
        roll = next((r for r in (store.get('rollouts') or []) if r.get('id') == roll_id), None)
        if not roll:
            return {'ok': False, 'error': 'the rollout no longer exists'}
        if roll.get('state') != 'draft':
            return {'ok': False, 'error': f'the rollout is {roll.get("state")}, not waiting to start'}
        roll['state'] = 'running'
        A._rollout_log(roll, f'started (approved: {actor})')
    A._rollout_tick()
    return {'ok': True}


# The actions on a rollout. A key that is limited to part of the fleet takes them only for a rollout that stays inside that part. Pausing and cancelling were left open on the ground that
# they only stop one (8.0.2 first version); a key limited to a group then paused the operator's fleet-wide rollout and cancelled it, and a cancelled rollout is not resumed.
_ROLLOUT_REACH_ACTIONS = ('start', 'pause', 'resume', 'cancel', 'promote', 'rollback')


def handle_rollout_action(roll_id, action):
    """POST /api/rollouts/<id>/<start|pause|resume|cancel|promote>."""
    actor = A.require_admin_auth()
    if A.method() != 'POST':
        A.respond(405, {'error': 'Method not allowed'})
    mine = A._caller_scope()     # read before any lock is taken: it checks the token
    if mine is not None and action in _ROLLOUT_REACH_ACTIONS:
        # Asked before the start is parked for an approval below, so a refused key leaves no request behind.
        _r1 = next((r for r in ((A.load(A.ROLLOUTS_FILE) or {}).get('rollouts') or [])
                    if r.get('id') == roll_id and _rollout_visible(r)), None)
        if _r1 is not None:
            A._refuse_object_beyond_scope(_r1, mine)
    if action == 'start':
        # 7.5.0: starting a rollout that has never run is the change change approval is for (an upgrade or a reboot of whole rings),
        # and it ran at once. A paused rollout was approved when it first started, so resuming it asks nothing.
        _r0 = next((r for r in ((A.load(A.ROLLOUTS_FILE) or {}).get('rollouts') or []) if r.get('id') == roll_id), None)
        if _r0 and _rollout_visible(_r0) and _r0.get('state') == 'draft' and A._needs_approval(_rollout_kind(_r0)):
            _rollout_park_start(_r0, actor, A.get_json_obj())
    err_box = [None, None, None]   # [error, new_rollback_id, rollback to park]  (v5.0.0 #F5)
    with A._LockedUpdate(A.ROLLOUTS_FILE) as store:
        rolls = store.get('rollouts') or []
        roll = next((r for r in rolls if r.get('id') == roll_id), None)
        if not roll or not _rollout_visible(roll):
            A.respond(404, {'error': 'rollout not found'})
        if action in _ROLLOUT_REACH_ACTIONS:
            A._refuse_object_beyond_scope(roll, mine)      # again on the copy the lock holds
        st = roll.get('state')
        if action == 'start':
            if st not in ('draft', 'paused'):
                err_box[0] = f'cannot start from state {st}'
            else:
                roll['state'] = 'running'
                A._rollout_log(roll, 'started' if st == 'draft' else 'resumed')
        elif action == 'pause':
            if st != 'running':
                err_box[0] = 'only a running rollout can be paused'
            else:
                roll['state'] = 'paused'; A._rollout_log(roll, 'paused')
        elif action == 'resume':
            if st != 'paused':
                err_box[0] = 'only a paused rollout can be resumed'
            else:
                roll['state'] = 'running'; A._rollout_log(roll, 'resumed')
        elif action == 'cancel':
            if st in ('done', 'cancelled'):
                err_box[0] = f'already {st}'
            else:
                roll['state'] = 'cancelled'; A._rollout_log(roll, 'cancelled')
        elif action == 'promote':
            idx = roll.get('current_ring', 0)
            rs = roll.get('rings_state') or []
            if st not in ('running', 'paused'):
                err_box[0] = f'cannot promote from {st}'
            elif idx >= len(rs) or rs[idx].get('state') != 'done':
                err_box[0] = 'current ring is not done yet'
            elif idx + 1 >= len(roll.get('rings') or []):
                err_box[0] = 'no further ring to promote to'
            else:
                roll['current_ring'] = idx + 1
                roll['state'] = 'running'
                A._rollout_log(roll, f'manually promoted to ring {idx+2}')
        elif action == 'rollback':
            # v5.0.0 (#F5): create + start a NEW script rollout that runs the
            # configured rollback script on exactly the devices this rollout
            # already reached (the union of every ring's dispatched_ids).
            if roll.get('action') != 'script' or not roll.get('rollback_script_id'):
                err_box[0] = ('rollback needs a script rollout with a rollback '
                              'script configured (agent-binary rollback requires a '
                              'reinstall)')
            else:
                hit = []
                for rs in (roll.get('rings_state') or []):
                    for d in (rs.get('dispatched_ids') or []):
                        if d not in hit:
                            hit.append(d)
                if not hit:
                    err_box[0] = 'this rollout has not dispatched to any host yet'
                else:
                    rb = {
                        'id': secrets.token_hex(8),
                        'name': f'Rollback of {roll.get("name", roll_id)}'[:80],
                        'action': 'script',
                        'script_id': roll['rollback_script_id'],
                        'rollback_script_id': '',
                        'rings': [{'name': 'rollback', 'selector': {'type': 'ids', 'ids': hit}}],
                        'rings_state': [{'state': 'pending', 'dispatched_ids': [], 'total': 0,
                                         'ok_count': 0, 'failed_count': 0}],
                        'auto_promote': True,
                        'verify_minutes': roll.get('verify_minutes', A._ROLLOUT_VERIFY_MIN_DEFAULT),
                        'health_gate': {'enabled': False, 'threshold': 70},
                        # 7.5.0: a rollback runs a script on every host the rollout reached, so it waits for a second admin
                        # when `exec` is among the gated kinds (it is parked below, outside this lock)
                        'state': 'draft' if A._needs_approval('exec') else 'running',
                        'current_ring': 0,
                        'history': [],
                        'rolled_back_from': roll_id,
                        # A rollback reaches the hosts the rollout reached, and carries what the rollout carried, so what confines the
                        # dispatch of one confines the other: the creator's tenant and the device scope of the key that made it.
                        'tenant_gate': roll.get('tenant_gate'),
                        'scope_gate': roll.get('scope_gate'),
                        'created_by': actor,
                        'created_at': int(time.time()),
                        'updated_at': int(time.time()),
                    }
                    A._rollout_log(rb, f'rollback of {roll_id} — {A.plural(len(hit), "host", "hosts")}')
                    rolls.append(rb)
                    roll['rolled_back_by'] = rb['id']
                    A._rollout_log(roll, f'rolled back via {rb["id"]}')
                    err_box[1] = rb['id']  # carry the new id out for the response
                    if rb['state'] == 'draft':
                        err_box[2] = rb
        else:
            err_box[0] = 'unknown action'
        store['rollouts'] = rolls
    if err_box[0]:
        A.respond(400, {'error': err_box[0]})
    if err_box[2]:
        A.audit_log(actor, f'rollout_{action}', f'id={roll_id} rollback={err_box[1]} (start parked for approval)')
        _rollout_park_start(err_box[2], actor, extra={'rollback_id': err_box[1]})
    A.audit_log(actor, f'rollout_{action}', f'id={roll_id}')
    A._rollout_tick()   # dispatch/advance immediately so the UI reflects it
    rolls = (A.load(A.ROLLOUTS_FILE) or {}).get('rollouts') or []
    fresh = next((r for r in rolls if r.get('id') == roll_id), None)
    A.respond(200, {'ok': True, 'rollout': A._rollout_public(fresh) if fresh else None,
                  'rollback_id': err_box[1]})


def _rollout_visible(r):
    """7.4.9: a rollout carries the tenant gate of its creator (None for the platform operator, or with tenancy off). A tenant
    administrator sees and changes only rollouts of its own tenant; the platform operator, and an install without tenancy,
    see all of them."""
    gate = A._tenant_gate()
    return gate is None or (isinstance(r, dict) and r.get('tenant_gate') == gate)


def handle_rollout_delete(roll_id):
    """DELETE /api/rollouts/<id>."""
    actor = A.require_admin_auth()
    mine = A._caller_scope()     # read before the lock is taken: it checks the token
    with A._LockedUpdate(A.ROLLOUTS_FILE) as store:
        rolls = store.get('rollouts') or []
        for r in rolls:
            if r.get('id') == roll_id and _rollout_visible(r):
                # 8.0.2: pausing and cancelling stay open to a limited key (they only stop it); removing the record of a rollout that reaches more than the key does not
                A._refuse_object_beyond_scope(r, mine)
        remaining = [r for r in rolls if r.get('id') != roll_id or not _rollout_visible(r)]
        if len(remaining) == len(rolls):
            A.respond(404, {'error': 'rollout not found'})
        store['rollouts'] = remaining
    A.audit_log(actor, 'rollout_delete', f'id={roll_id}')
    A.respond(200, {'ok': True})


def handle_rollouts_create():
    """POST /api/rollouts — create a draft rollout."""
    actor = A.require_admin_auth()
    if A.method() != 'POST':
        A.respond(405, {'error': 'Method not allowed'})
    body = A.get_json_obj()
    name = A._sanitize_str(body.get('name', ''), 80)
    if not name:
        A.respond(400, {'error': 'name required'})
    action = body.get('action') or 'upgrade'
    if action not in ('upgrade', 'script', 'self-update', 'reboot'):
        A.respond(400, {'error': 'action must be upgrade, script, self-update or reboot'})
    script_id = ''
    rollback_script_id = ''
    if action == 'script':
        script_id = A._sanitize_str(body.get('script_id', ''), 64)
        # 8.0.2: a script the caller may see (`_script_by_id` asks `_visible_scripts`); `_rollout_script_body` reads any, for the dispatch of a rollout that was
        # checked when it was made
        if not (A._script_by_id(script_id) or {}).get('body'):
            A.respond(400, {'error': 'script_id not found'})
        # v5.0.0 (#F5): optional rollback script — a one-click "undo" that
        # re-dispatches this script to exactly the devices the rollout reached.
        rollback_script_id = A._sanitize_str(body.get('rollback_script_id', ''), 64)
        if rollback_script_id and not (A._script_by_id(rollback_script_id) or {}).get('body'):
            A.respond(400, {'error': 'rollback_script_id not found'})
    raw_rings = body.get('rings') if isinstance(body.get('rings'), list) else []
    rings = []
    for r in raw_rings[:10]:
        if not isinstance(r, dict):
            continue
        sel = r.get('selector') or {}
        st = sel.get('type')
        if st not in ('group', 'tag', 'smart', 'site', 'ids',
                      'percent', 'count', 'remaining'):
            continue
        clean = {'type': st}
        if st == 'ids':
            clean['ids'] = [str(x).strip() for x in A.as_list(sel.get('ids'), 500)
                            if A._validate_id(str(x).strip())]
            if not clean['ids']:
                continue
        elif st == 'remaining':
            # v6.4.2: the one selector that carries no value — "everything the
            # earlier rings did not take" is fully specified by its position.
            pass
        elif st in ('percent', 'count'):
            # A typo here would otherwise resolve to zero hosts and the rollout
            # would report a ring "done" having dispatched to nobody — 201 and
            # a success toast for a ring that can never do anything.
            try:
                _n = float(sel.get('value'))
            except (TypeError, ValueError, OverflowError):
                A.respond(400, {'error': f'{st} ring needs a number'})
            _hi = 100 if st == 'percent' else 100000
            if not (0 < _n <= _hi):
                A.respond(400, {'error': f'{st} ring must be between 1 and {_hi}'})
            clean['value'] = str(int(_n) if st == 'count' else _n)
        else:
            clean['value'] = A._sanitize_str(sel.get('value', ''), 128)
            if not clean['value']:
                continue
            if st == 'site':
                # 8.0.2: the id or the name of a site, stored as the id; one that names no site is refused, because a ring that reached no host would be reported done
                clean['value'] = A._site_id_or_400(clean['value'])
        rings.append({'name': A._sanitize_str(r.get('name', ''), 40) or f'ring {len(rings)+1}',
                      'selector': clean})
    if not rings:
        A.respond(400, {'error': 'at least one ring with a valid selector required'})
    try:
        vmin = max(1, min(A._ROLLOUT_VERIFY_MIN_MAX,
                          int(body.get('verify_minutes') or A._ROLLOUT_VERIFY_MIN_DEFAULT)))
    except (TypeError, ValueError, OverflowError):
        vmin = A._ROLLOUT_VERIFY_MIN_DEFAULT
    # v4.10.0: optional health gate — auto-halt the rollout if a dispatched host's
    # health score drops below the floor during the verify window. Default OFF.
    _hg_in = body.get('health_gate') or {}
    try:
        _hg_floor = max(1, min(100, int(_hg_in.get('threshold', 70))))
    except (TypeError, ValueError, OverflowError):
        _hg_floor = 70
    health_gate = {'enabled': bool(_hg_in.get('enabled')), 'threshold': _hg_floor}
    roll = {
        'id': secrets.token_hex(8),
        'name': name,
        'action': action,
        'script_id': script_id,
        'rollback_script_id': rollback_script_id,
        'rings': rings,
        'rings_state': [{'state': 'pending', 'dispatched_ids': [], 'total': 0,
                         'ok_count': 0, 'failed_count': 0} for _ in rings],
        'auto_promote': bool(body.get('auto_promote')),
        'verify_minutes': vmin,
        'health_gate': health_gate,
        'state': 'draft',
        'current_ring': 0,
        'history': [],
        'created_by': actor,
        'created_at': int(time.time()),
        'updated_at': int(time.time()),
        # SEC (v6.4.0): stamp the creator's tenant gate — None for a superadmin
        # or when tenancy isn't enforced; the tenant id for a tenant admin. The
        # dispatcher confines ring resolution to this gate so a tenant admin
        # cannot target another tenant's hosts via an ids/group/tag selector
        # (rollouts bypass the _resolve_targets chokepoint entirely).
        'tenant_gate': A._tenant_gate(),
        # And the creator's device scope (None for a person, or a key with no scope), for the same reason: a key that is limited to part
        # of the fleet cannot name a host outside it in a ring and have the scheduler reach it.
        'scope_gate': A._caller_scope_stamp(),
    }
    A._rollout_log(roll, f'created — {action}, {A.plural(len(rings), "ring", "rings")}, '
                       f'{"auto" if roll["auto_promote"] else "manual"} promote')
    with A._LockedUpdate(A.ROLLOUTS_FILE) as store:
        rl = store.setdefault('rollouts', [])
        if A._org_count_new(rl, roll) >= 100 or A._scope_share_reached(rl, 100):      # 8.0.2 (the eighteenth read): the organisation's own count (it was the whole store's), and a fifth for a caller that a scope limits
            A.respond(400, {'error': 'too many rollouts (max 100) — delete old ones'})
        rl.append(roll)
    A.audit_log(actor, 'rollout_create', f'id={roll["id"]} action={action} rings={len(rings)}')
    A.respond(200, {'ok': True, 'rollout': A._rollout_public(roll)})


def handle_rollouts_list():
    """GET /api/rollouts — list rollouts, advancing running ones first."""
    A.require_auth()
    A._rollout_tick()
    rolls = [r for r in ((A.load(A.ROLLOUTS_FILE) or {}).get('rollouts') or []) if _rollout_visible(r)]
    rolls = sorted(rolls, key=lambda r: -(r.get('created_at') or 0))
    A.respond(200, {'rollouts': [A._rollout_public(r) for r in rolls]})
