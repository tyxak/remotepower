"""RemotePower — Post-quantum readiness of the fleet: the server's keys, TLS targets, host crypto and pinned keys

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
import ssl

import checks
import tls_monitor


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


# A page of hosts is enough to act on; the counts cover the whole fleet.
_ROWS_MAX = 500


def _pins_state(dev):
    """'mldsa' | 'gpg' | 'none' | 'not_reported' for one host's update keys, and whether it requires PQ signatures."""
    pins = dev.get('agent_release_pins')
    if not isinstance(pins, str):
        return 'not_reported', False
    names = set(pins.split(','))
    if 'mldsa' in names:
        state = 'mldsa'
    elif 'gpg' in names:
        state = 'gpg'
    else:
        state = 'none'
    return state, 'require-pq' in names


def readiness(devices, tls_targets, tls_results, signing):
    """The report, from plain data (pure, so a test can hand it any fleet)."""
    hosts = {'total': 0,
             'update_keys': {'mldsa': 0, 'gpg': 0, 'none': 0, 'not_reported': 0},
             'require_pq': 0,
             'ssh_pq_kex': {'yes': 0, 'no': 0, 'unknown': 0},
             'openssl_mlkem': {'yes': 0, 'no': 0, 'unknown': 0}}
    rows = []
    word = {True: 'yes', False: 'no', None: 'unknown'}
    for did, dev in sorted((devices or {}).items(), key=lambda kv: str((kv[1] or {}).get('name') or kv[0]).lower()):
        if not isinstance(dev, dict):
            continue
        si = dev.get('sysinfo') if isinstance(dev.get('sysinfo'), dict) else {}
        pins, req = _pins_state(dev)
        ssh_ok, ssh_detail = checks.ssh_pq_kex(si.get('ssh_config'))
        ossl_ok, ossl_detail = checks.openssl_pq(si.get('openssl_version'))
        hosts['total'] += 1
        hosts['update_keys'][pins] += 1
        hosts['require_pq'] += 1 if req else 0
        hosts['ssh_pq_kex'][word[ssh_ok]] += 1
        hosts['openssl_mlkem'][word[ossl_ok]] += 1
        if (pins != 'mldsa' or ssh_ok is False or ossl_ok is False) and len(rows) < _ROWS_MAX:
            rows.append({'device_id': did, 'name': str(dev.get('name') or did), 'update_keys': pins, 'require_pq': req,
                         'ssh_pq_kex': word[ssh_ok], 'ssh_detail': ssh_detail,
                         'openssl_mlkem': word[ossl_ok], 'openssl_version': str(si.get('openssl_version') or '')})
    tls = {'total': 0, 'yes': 0, 'no': 0, 'unknown': 0}
    tls_rows = []
    for tid, t in (tls_targets or {}).items():
        if not isinstance(t, dict):
            continue
        r = (tls_results or {}).get(tid) or {}
        v = r.get('pq_kex') if r.get('pq_kex') in ('yes', 'no') else 'unknown'
        tls['total'] += 1
        tls[v] += 1
        if v != 'yes' and len(tls_rows) < _ROWS_MAX:
            tls_rows.append({'id': tid, 'host': str(t.get('host') or ''), 'port': t.get('port', 443),
                             'pq_kex': v, 'kex_group': str(r.get('kex_group') or ''), 'reason': str(r.get('pq_error') or ''),
                             'key_type': str(r.get('key_type') or ''), 'sig_alg': str(r.get('sig_alg') or '')})
    return {'signing': signing, 'hosts': hosts, 'host_rows': rows, 'host_rows_capped': len(rows) >= _ROWS_MAX,
            'tls': tls, 'tls_rows': tls_rows}


def handle_pq_readiness():
    """``GET /api/signing/pq-readiness``: post-quantum readiness of the server's keys, the TLS targets and the hosts.

    Under /api/signing, so a tenant's principal is refused by the operator-organisation gate like the rest of that page;
    the hosts still go through the caller's scope.
    """
    A.require_admin_auth()
    cfg = A.load(A.CONFIG_FILE) or {}
    fpr, _pub = A._signing_key_info()
    pq_pub = A._pq_release_pubkey(cfg)
    agents = {}
    for label, binpath, sig in (('linux', A._AGENT_BINARY_PATH, A._AGENT_SIG_PATH), ('windows', A._AGENT_WIN_PATH, A._AGENT_WIN_SIG_PATH),
                                ('macos', A._AGENT_MAC_PATH, A._AGENT_MAC_SIG_PATH)):
        agents[label] = A._pq_signature_status(binpath, A._pq_sig_path(sig), cfg)
    signing = {
        'gpg_key': bool(fpr),
        'mldsa_key': bool(pq_pub),
        'mldsa_fingerprint': A.pq_sign.fingerprint(pq_pub) if pq_pub else '',
        'agents_mldsa': agents,
        'server_openssl': ssl.OPENSSL_VERSION,
        'server_openssl_mlkem': bool(tls_monitor._openssl_with_mlkem()),
    }
    devices = A._scope_filter_devices(A.load(A.DEVICES_FILE) or {})
    A.respond(200, readiness(devices, A._tls_targets(), A._tls_results(), signing))
