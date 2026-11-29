#!/usr/bin/env python3
"""RemotePower — agentless syslog receiver (v6.3.0).

Network appliances (switches, firewalls, printers, NAS boxes) can't run an
agent but can all speak syslog. This sidecar listens for UDP syslog
datagrams, maps each SOURCE IP to the enrolled device with that IP, and
forwards the raw lines over loopback HTTP to the EXISTING per-device ingest
endpoint (`POST /api/syslog/in/<token>`) — so parsing, the log_watch buffer,
log-alert rule evaluation and token accounting all stay in ONE place
(api.py's handler), and this daemon stays a thin network shim.

Requirements for a source to be accepted (both readable via the same
backend-aware StoreReader the push daemon uses — never raw file reads):
  * an enrolled device whose `ip` equals the datagram's source address, and
  * an enabled inbound-webhook token with kind='syslog' pinned to that
    device (Settings → Integrations → Inbound webhooks).
Unknown sources are dropped and logged at most once per 10 minutes each.

Batching: lines accumulate per source and flush every FLUSH_S seconds or
MAX_BATCH lines, whichever first — one POST per burst, not per datagram.

Environment (systemd unit sets these; defaults suit a standard install):
  RP_SYSLOG_BIND        listen address        (default 0.0.0.0:5514 — an
                        unprivileged port; to use classic 514/udp give the
                        unit AmbientCapabilities=CAP_NET_BIND_SERVICE)
  RP_SYSLOG_SERVER_URL  loopback API base     (default http://127.0.0.1:8090)
  RP_DATA_DIR           shared data dir       (default /var/lib/remotepower)
"""

import json
import logging
import os
import select
import socket
import sys
import time
import urllib.request
from pathlib import Path

log = logging.getLogger('remotepower-syslogd')
logging.basicConfig(level=logging.INFO,
                    format='[remotepower-syslogd] %(levelname)s %(message)s')

DATA_DIR = Path(os.environ.get('RP_DATA_DIR', '/var/lib/remotepower'))
SERVER_URL = (os.environ.get('RP_SYSLOG_SERVER_URL')
              or 'http://127.0.0.1:8090').rstrip('/')
_ENVVAR = 'RP_SYSLOG_SERVER_URL'

# v6.4.3: ENFORCE what the nosec notes below only assert. Each of these
# daemons posts to a base URL taken from a systemd Environment= value and
# every urlopen() call site carries a comment saying "fixed loopback base,
# no file:/ or custom scheme can reach here". That was true by convention and
# by nothing else — urllib honours file://, and a base set to one would turn
# an internal POST into a local file read. A comment is not a control.
if not SERVER_URL.startswith(('http://', 'https://')):
    raise SystemExit(
        f'{_ENVVAR} must be an http(s) URL, got {SERVER_URL!r} — refusing to '
        'start rather than hand a non-HTTP scheme to urlopen()')

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse 3xx.

    v7.0.3: the ingest token rides in the URL PATH here rather than a header,
    so a redirect does not replay a credential — but it would send the ingest
    payload to whatever the 3xx names, and the base URL comes from a systemd
    Environment= value. Every other outbound client in the product refuses
    redirects; the rule is only worth what its enumeration covers.
    """
    def redirect_request(self, *a, **k):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)

BIND = os.environ.get('RP_SYSLOG_BIND', '0.0.0.0:5514')

MAP_TTL_S = 30          # how long the ip→token map is trusted before re-read
FLUSH_S = 2.0           # max seconds a line waits before its batch is POSTed
MAX_BATCH = 200         # lines per source per POST (endpoint caps server-side)
MAX_LINE = 8192         # bytes per datagram we accept
UNKNOWN_LOG_EVERY_S = 600
# v7.0.2: this listener takes UDP from the whole LAN, and a UDP source address
# is a claim, not a fact — anything on the segment can forge one per packet.
# Every per-source dict below therefore needs a ceiling, or a single spoofing
# sender grows the daemon until the box OOMs. `unknown_logged` was the worst of
# the three: it is only ever assigned, never popped, so it kept one entry per
# distinct source address for the life of the process.
MAX_TRACKED_SOURCES = 4096      # distinct src_ips buffered in one flush window
MAX_UNKNOWN_TRACKED = 1024      # distinct unknown src_ips whose complaint we rate-limit


def _find_cgi_bin():
    """Locate the server's cgi-bin dir (storage.py / storage_pg.py) across dev
    AND installed layouts.

    v6.4.3: this walked up from ``__file__`` only. In the repo the daemon sits
    at server/syslog/ so ../cgi-bin resolves — but INSTALLED to /usr/local/bin it
    probed /usr/local/cgi-bin and /usr/cgi-bin, while the app lives at
    /var/www/remotepower/cgi-bin. The import failed, the except swallowed it,
    and the daemon fell back to flat-file reads. Under Postgres — the default
    since v6.1.0 — those files do not exist, so every read returned {} and the
    daemon silently dropped everything while reporting itself healthy.

    The push daemon hit exactly this and was fixed in v6.1.1; this one and its
    sibling were left behind, so the fix's own comment described a bug two
    other daemons still had. Same implementation in all three now, with
    tests/test_v643_sidecar_storage.py holding them together.

    Honor RP_CGI_BIN, then probe the known install roots; return the first dir
    that actually contains storage.py (or None → flat-file fallback)."""
    candidates = []
    env = os.environ.get('RP_CGI_BIN', '').strip()
    if env:
        candidates.append(Path(env))
    candidates += [
        Path(__file__).resolve().parent.parent / 'cgi-bin',   # repo: server/syslog -> server/cgi-bin
        Path('/var/www/remotepower/cgi-bin'),                 # make / AUR-server default
        Path('/usr/share/webapps/remotepower/cgi-bin'),
        Path('/opt/remotepower/cgi-bin'),
    ]
    for c in candidates:
        try:
            if (c / 'storage.py').is_file():
                return c
        except OSError:
            continue
    return None


class StoreReader:
    """Backend-aware reader — same pattern (and reason) as the push daemon's:
    under the default SQLite/Postgres backend the ``*.json`` stores are DB
    rows, not files, so a raw read would return {} and every source would be
    silently rejected. Delegates to the app's own storage layer, flat-file
    fallback for the JSON backend."""

    def __init__(self, data_dir):
        self.data_dir = Path(data_dir)
        self._mod = None
        try:
            cgi = _find_cgi_bin()
            if cgi is not None and str(cgi) not in sys.path:
                sys.path.insert(0, str(cgi))
            import storage as _st
            marker = _st.read_marker(self.data_dir) or {}
            backend = (marker.get('backend') or 'json').lower()
            if backend == 'sqlite':
                self._mod = _st
            elif backend == 'postgres':
                import storage_pg as _pg
                _dsn = marker.get('dsn')
                if _dsn and not os.environ.get('RP_PG_DSN'):
                    _pg.configure_dsn(_dsn)
                self._mod = _pg
        except Exception as e:
            log.warning('storage backend detection failed (%s) — flat-file reads', e)
            self._mod = None

    def load(self, name):
        if self._mod is not None:
            try:
                return self._mod.load(self.data_dir / name) or {}
            except Exception as e:
                log.debug('storage.load(%s) failed: %s', name, e)
                return {}
        try:
            return json.loads((self.data_dir / name).read_text()) or {}
        except (OSError, ValueError):
            return {}


def exporter_hosts(devices):
    """{address -> device id} for the hosts whose `ip` is taken as the address that an exporter sends from.

    8.0.2 (the thirteenth read). The receiver knows a datagram by its source address and finds the host whose `ip` is that address, and `ip` is text that the host's administrator or its agent
    writes: a tenant made an agentless host with the address of the operator's firewall and a token of its own, was the last host to claim it, and read the firewall's log lines and flow records.
    An address that a host of the operator's organisation holds goes to that host, whatever a tenant writes. An address that only tenants hold goes to the host when one tenant holds it, and to nobody
    when hosts of two tenants hold it (it cannot be told whose it is). Inside one organisation the last host to claim an address still wins, as it always did. Kept identical in the syslog
    and flow receivers (a test holds that)."""
    holders = {}
    for dev_id, dev in devices.items():
        ip = str((dev or {}).get('ip') or '').strip().lower()
        if ip:
            holders.setdefault(ip, []).append((dev_id, (dev or {}).get('tenant') or 'default'))
    owners = {}
    for ip, hosts in holders.items():
        operators = [h for h in hosts if h[1] == 'default']
        pool = operators or hosts
        if not operators and len({h[1] for h in pool}) > 1:
            continue
        owners[ip] = pool[-1][0]
    return owners


class SourceMap:
    """source IP → per-device syslog ingest token, TTL-refreshed."""

    def __init__(self, reader):
        self.reader = reader
        self._map = {}
        self.enrolled_ips = set()
        self._at = 0.0

    def _refresh(self):
        devices = self.reader.load('devices.json') or {}
        hooks = self.reader.load('inbound_webhooks.json') or {}
        by_dev = {}
        for t in hooks.get('tokens', []):
            if (t.get('kind') == 'syslog' and t.get('enabled', True)
                    and t.get('scope_device_id') and t.get('token')):
                by_dev[t['scope_device_id']] = t['token']
        m, enrolled = {}, set()
        for dev in devices.values():
            ip = (dev or {}).get('ip')
            if ip:
                # Remember every enrolled IP, not just the ones that resolved, so a
                # drop can say WHICH half is missing. "unknown source" on a device
                # that is plainly enrolled sends people hunting the wrong problem.
                enrolled.add(str(ip))
        for ip, dev_id in exporter_hosts(devices).items():
            tok = by_dev.get(dev_id)
            if tok:
                m[ip] = tok
        self._map = m
        self.enrolled_ips = enrolled
        self._at = time.monotonic()

    def token_for(self, src_ip):
        if time.monotonic() - self._at >= MAP_TTL_S:
            try:
                self._refresh()
            except Exception as e:
                log.warning('source-map refresh failed: %s', e)
                self._at = time.monotonic()   # don't hot-loop a broken refresh
        return self._map.get(src_ip)


def post_lines(token, lines, server_url=SERVER_URL, timeout=10):
    """One batch → the existing ingest endpoint. Returns True on 2xx."""
    req = urllib.request.Request(
        f'{server_url}/api/syslog/in/{token}',
        data=json.dumps({'lines': lines}).encode(),
        headers={'Content-Type': 'application/json',
                 'User-Agent': 'RemotePower-Syslogd'},
        method='POST')
    try:
        # nosec B310 — SERVER_URL is a fixed loopback base from the systemd
        # unit; the path is a literal. No file:/ or custom scheme reaches here.
        with _OPENER.open(req, timeout=timeout) as resp:  # nosec B310  # nosemgrep: dynamic-urllib-use-detected -- http(s) scheme enforced at import; fixed loopback base from the unit
            return 200 <= resp.status < 300
    except Exception as e:
        log.warning('forward failed (%d lines): %s', len(lines), e)
        return False


def serve(bind=BIND, reader=None, once=False):
    host, _, port = bind.rpartition(':')
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    # nosec B104 — binding all interfaces is the FEATURE: appliances send
    # syslog from across the LAN. Pin one interface with RP_SYSLOG_BIND.
    sock.bind((host or '0.0.0.0', int(port)))  # nosec B104
    sock.setblocking(False)
    log.info('listening on udp/%s → %s', bind, SERVER_URL)
    srcmap = SourceMap(reader or StoreReader(DATA_DIR))
    pending = {}          # src_ip -> [lines]
    first_at = {}         # src_ip -> monotonic time of oldest pending line
    unknown_logged = {}   # src_ip -> monotonic time last complained

    def flush(src):
        lines = pending.pop(src, None)
        first_at.pop(src, None)
        if not lines:
            return
        tok = srcmap.token_for(src)
        if not tok:
            now = time.monotonic()
            if now - unknown_logged.get(src, 0) >= UNKNOWN_LOG_EVERY_S:
                # Evict entries whose rate-limit window has already expired
                # before adding another. Without this the dict only grows, and
                # one spoofing sender adds an entry per forged address forever.
                if len(unknown_logged) >= MAX_UNKNOWN_TRACKED:
                    for _ip, _t in list(unknown_logged.items()):
                        if now - _t >= UNKNOWN_LOG_EVERY_S:
                            del unknown_logged[_ip]
                    # Still full => every entry is inside its window, so this is
                    # a flood. Complain about this one but do not remember it;
                    # the cap holds and the log stays rate-limited by the
                    # entries we did keep.
                    if len(unknown_logged) >= MAX_UNKNOWN_TRACKED:
                        log.info('dropping syslog from unknown source %s '
                                 '(unknown-source table full — %d distinct '
                                 'unknown sources; a UDP source address can be '
                                 'forged, so this may be a flood)',
                                 src, len(unknown_logged))
                        return
                unknown_logged[src] = now
                if src in srcmap.enrolled_ips:
                    log.info('dropping syslog from %s: the host IS enrolled but '
                             'has no enabled syslog ingest token. Create one under '
                             'Settings -> Inbound webhooks (kind: syslog) scoped to '
                             'that host, then point the sender here.', src)
                else:
                    log.info('dropping syslog from unknown source %s: no enrolled '
                             'host has this IP. Check the host\'s IP '
                             'matches the address the logs actually arrive from.', src)
            return
        post_lines(tok, lines)

    while True:
        ready, _, _ = select.select([sock], [], [], 0.5)
        if ready:
            try:
                data, (src, _sport) = sock.recvfrom(MAX_LINE)
            except OSError:
                continue
            text = data.decode('utf-8', errors='replace')
            lines = [ln.strip() for ln in text.split('\n') if ln.strip()]
            if lines:
                # Refuse a NEW source once the window is full; sources already
                # buffered keep working. Dropping the newcomer is the right way
                # round — a real appliance that loses one batch retries on its
                # next line, whereas evicting an established source loses the
                # burst that is already buffered.
                if src not in pending and len(pending) >= MAX_TRACKED_SOURCES:
                    continue
                buf = pending.setdefault(src, [])
                first_at.setdefault(src, time.monotonic())
                buf.extend(lines)
                if len(buf) >= MAX_BATCH:
                    flush(src)
        now = time.monotonic()
        for src in [s for s, t0 in first_at.items() if now - t0 >= FLUSH_S]:
            flush(src)
        if once and not ready:
            for src in list(pending):
                flush(src)
            return


def main():
    try:
        serve()
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == '__main__':
    sys.exit(main())
