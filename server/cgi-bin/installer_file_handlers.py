"""RemotePower — installing a Windows installer file (MSI) from an https address, checked against a SHA-256 the operator gives (8.0.2)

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
import secrets
import time

import installer_file as IF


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


def handle_install_file():
    """POST /api/install-file {url, sha256, device_id|device_ids|tag|group} — install an MSI file on Windows hosts (8.0.2).

    `url` is the https address the file is on (installer_file.clean_url: a host name, a plain path that ends in .msi, no query, no user name) and `sha256` the digest the operator says it
    has. The server holds and fetches nothing: each Windows host is sent `pkg_file:msi:<sha256>:<url>`, downloads the file into a folder only SYSTEM and the administrators write to, and
    refuses it unless its digest is the one given. The same gates as every software command apply (the `packages` permission for each host, quarantine, audit mode, maintenance windows,
    change approval: the command is an `exec` to the approval gate, and the line the approver reads names the file, the host it comes from and the start of the digest), the job is followed on
    Rollouts, and the audit line names the file, the digest and the host it comes from (the audit trail holds no more of an address than that). A host that is not a Windows one
    is skipped, with the reason."""
    if A.method() != 'POST':
        A.respond(405, {'error': 'Method not allowed'})
    body = A.get_json_obj()
    url = IF.clean_url(body.get('url'))
    if url is None:
        A.respond(400, {'error': 'The address has to be https://, a host name and a path that ends in .msi, with no user name, no query and no address of a host'})
    sha = IF.clean_sha256(body.get('sha256'))
    if sha is None:
        A.respond(400, {'error': 'The SHA-256 is 64 hexadecimal digits'})
    ids = A._resolve_targets(body)
    if not ids:
        A.respond(400, {'error': 'No valid host targets'})
    actor = A.require_perm('packages', ids)
    devices = A.load(A.DEVICES_FILE)
    now = int(time.time())
    cmd = IF.command(url, sha)
    name = IF.file_name(url)
    per_device, windows_ids = {}, []
    for dev_id in ids:
        dev = devices.get(dev_id)
        if not isinstance(dev, dict):
            per_device[dev_id] = {'queued': False, 'reason': 'not_found'}
        elif A._device_os_family(dev) != 'windows':
            per_device[dev_id] = {'queued': False, 'reason': 'unsupported_pkg', 'name': dev.get('name', dev_id)}
        else:
            windows_ids.append(dev_id)
    _why, _tkt = A._approval_context(body)
    results = A._queue_command_batch(windows_ids, cmd, actor, reason=_why, ticket_ref=_tkt, summary=IF.summary(url, sha)) if windows_ids else {}
    for dev_id in windows_ids:
        r = results.get(dev_id) or {}
        nm = devices[dev_id].get('name', dev_id)
        if r.get('approval_required'):
            per_device[dev_id] = {'queued': False, 'reason': 'approval_required', 'name': nm, 'confirmation_id': r.get('confirmation_id')}
        elif r.get('ok'):
            per_device[dev_id] = {'queued': True, 'name': nm, 'queued_at': now}
        else:
            per_device[dev_id] = {'queued': False, 'reason': A._batch_reason(r.get('error')), 'name': nm}
    parked = sum(1 for p in per_device.values() if p.get('reason') == 'approval_required')
    job_id = secrets.token_hex(8)
    A._add_batch_job({
        'id': job_id, 'kind': 'install', 'label': 'install file ' + name + ' from ' + IF.host_of(url), 'packages': [name], 'match_cmd': cmd, 'actor': actor, 'created': now,
        'targets': [d for d, p in per_device.items() if p.get('queued')], 'per_device': per_device,
    })
    A.audit_log(actor, 'install_file', f'job={job_id} file={name} sha256={sha} from={A._redact_url_to_host(url)} targets={len(ids)}')
    queued = sum(1 for p in per_device.values() if p.get('queued'))
    answer = {'ok': True, 'file': name, 'sha256': sha, 'job_id': job_id, 'queued': queued, 'total': len(ids), 'per_device': per_device, 'approval_required': bool(parked), 'parked': parked}
    if not queued and not parked:
        skipped = sorted(p.get('name') or d for d, p in per_device.items() if p.get('reason') == 'unsupported_pkg')[:20]
        if all(p.get('reason') == 'unsupported_pkg' for p in per_device.values()):
            A.respond(400, {'error': 'An installer file runs on Windows hosts only. Nothing was queued.', **dict(answer, ok=False, skipped=skipped)})
        A.respond(400, {'error': 'No host accepted the command, so nothing was queued. Rollouts → Recent jobs lists the reason for each host.', **dict(answer, ok=False, skipped=skipped)})
    A.respond(202, answer)
