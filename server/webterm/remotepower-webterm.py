#!/usr/bin/env python3
"""
remotepower-webterm — companion daemon for browser-based SSH terminals
=======================================================================

Why a separate daemon?
----------------------

RemotePower's main API runs over CGI (fcgiwrap), which is request/response.
WebSockets need persistent connections — incompatible with CGI. Rather than
refactor the whole stack onto an asyncio server, this lightweight daemon
handles just the WebSocket+SSH proxy and runs as its own systemd unit.

What it does:
  1. Accepts WebSocket connections on 127.0.0.1:8765 (nginx proxies
     /api/webterm/connect → here over loopback).
  2. Reads a ticket from the WS URL, validates against the shared
     ticket store written by the CGI's /api/webterm/auth endpoint.
  3. After ticket validation, expects the first WS message to be a JSON
     blob with SSH host/user/password (the user typed those into the
     dashboard). Connects via asyncssh.
  4. Pumps bytes between the WS and the SSH channel. Records the session
     to /var/lib/remotepower/webterm-sessions/<session_id>.cast in
     asciinema v2 format (replayable in any asciinema player; also
     readable as plain text JSON for grep/audit).
  5. POSTs session metadata back to the CGI's /api/webterm/audit
     endpoint when the session ends (duration, byte counts, reason).

Security model
--------------

- The ticket is the *only* trust anchor between CGI and daemon. Tickets
  are 32-byte URL-safe random strings (~256 bits of entropy), single-use,
  and expire 60 seconds after issue. The daemon deletes each ticket
  immediately after validating it.

- SSH credentials are never persisted. The user types them into the
  dashboard each session; they live in memory inside this daemon for the
  duration of the SSH connection only. They're never logged.

- The daemon binds to 127.0.0.1 only. nginx is the only thing that should
  reach it, and nginx terminates TLS so the WS hop from browser to nginx
  is over wss. The hop from nginx to daemon is plaintext over loopback,
  which is fine for this threat model.

- The daemon authenticates back to the CGI via a shared secret in
  /etc/remotepower/webterm-secret (mode 600, owned by the daemon's user).
  CGI reads the same secret from config.json. Mismatch → audit POST
  rejected.

Dependencies
------------

- Python 3.8+ (3.9+ recommended for asyncio.to_thread)
- websockets >= 10
- asyncssh >= 2.10

On Debian/Ubuntu: apt install python3-websockets python3-asyncssh
On Fedora/RHEL:   dnf install python3-websockets python3-asyncssh

Both are widely packaged. The daemon refuses to start if either is missing
and prints a useful error message.
"""

import argparse
import asyncio
import base64
import ipaddress
import json
import logging
import os
import re
import secrets
import signal
import socket
import sys
import time
import urllib.parse
import urllib.request
import urllib.error
from pathlib import Path

# Defer the optional-dep imports so we can give a useful error message
# if they're missing instead of crashing with ModuleNotFoundError.
try:
    import websockets
    from websockets.exceptions import ConnectionClosed
    _WS_AVAILABLE = True
except ImportError:
    # Exit from main(), not from module scope. websockets is an OPTIONAL
    # dependency — this sidecar is opt-in — so importing this file must stay
    # safe for anything that only wants the pure parts (TicketStore, the arg
    # parsing). sys.exit() here raises SystemExit through the importer, which
    # takes the whole interpreter down: under `unittest discover` that ends the
    # run with no verdict at all, which reads as a crashed suite rather than a
    # missing optional package. The push daemon already had it this way round.
    _WS_AVAILABLE = False
    ConnectionClosed = Exception   # placeholder so `except ConnectionClosed` still parses

# asyncssh's crypto backend imports ciphers the `cryptography` library has
# deprecated (TripleDES/Blowfish/CAST5/SEED/… kept for legacy-host SSH compat),
# which prints a CryptographyDeprecationWarning to stderr the first time it runs
# — harmless here, but the log monitor picks it up as a recurring "log alert".
# Silence just that ONE category (never a blanket DeprecationWarning filter, which
# would hide our own) before importing asyncssh.
import warnings as _warnings
try:
    from cryptography.utils import CryptographyDeprecationWarning as _CryptoDeprecation
    _warnings.filterwarnings('ignore', category=_CryptoDeprecation)
except Exception:
    pass

# v7.0.2: 2.14.2, not 2.10. Below it asyncssh is an SSH CLIENT with known
# session-hijack and algorithm-downgrade flaws (CVE-2023-46445, CVE-2023-46446
# "Rogue Session", Terrapin prefix truncation) — and this daemon IS that client,
# the operator's interactive gateway into every managed host. The installer's
# printed floor was raised; this message, which is what an operator installing
# by hand actually reads, still said 2.10.
MIN_ASYNCSSH = (2, 14, 2)

try:
    import asyncssh
    _SSH_AVAILABLE = True
except ImportError:
    # Same reason as websockets above: report it from main(), not from module
    # scope. asyncssh is an optional dependency of an opt-in sidecar, and an
    # exit here propagates SystemExit through anything that imports this file.
    asyncssh = None
    _SSH_AVAILABLE = False

try:
    _av = tuple(int(x) for x in str(asyncssh.__version__).split('.')[:3])
except Exception:
    _av = None

ASYNCSSH_OUTDATED = _av is not None and _av < MIN_ASYNCSSH

if ASYNCSSH_OUTDATED:
    # WARN — do not exit.
    #
    # This refused to start when it first shipped, and that took down a working
    # web terminal on Debian 12, which packages python3-asyncssh 2.11. The
    # condition was true on a healthy, supported, fully-patched host: the guard
    # tested "is the library old" and treated it as "is this host broken".
    #
    # Turning a vulnerability into an outage is not a security improvement, and
    # this one needs an attacker already positioned between the gateway and a
    # target host. An operator who cannot see the warning because the service
    # will not start is strictly worse off than one running 2.11 and reading it.
    #
    # Set RP_WEBTERM_REQUIRE_ASYNCSSH=1 to make it fatal where the newer
    # package is available and the policy is worth the downtime.
    _msg = (f"asyncssh {asyncssh.__version__} is older than "
            f"{'.'.join(str(n) for n in MIN_ASYNCSSH)}. CVE-2023-46445 / "
            f"CVE-2023-46446 affect the SSH client this gateway is: an attacker "
            f"already on the network path to a target host can hijack or "
            f"downgrade a session. Upgrade when you can — "
            f"pip install -U 'asyncssh>=2.14.2', or a distro that packages it.")
    # The fatal form is checked in main() so importing this file stays safe.
    if os.environ.get('RP_WEBTERM_REQUIRE_ASYNCSSH') != '1':
        print(f"WARNING: {_msg}", file=sys.stderr)

VERSION = '2.4.13'

# ─── Defaults — overridable via CLI ──────────────────────────────────────────

DEFAULT_BIND_HOST = '127.0.0.1'
DEFAULT_BIND_PORT = 8765
DEFAULT_DATA_DIR = Path('/var/lib/remotepower')
DEFAULT_SECRET_FILE = Path('/etc/remotepower/webterm-secret')
DEFAULT_API_BASE = 'http://127.0.0.1/api'   # CGI accessed via nginx loopback

SSH_CONNECT_TIMEOUT = 10
SSH_KEEPALIVE_INTERVAL = 30
MAX_RECORDING_BYTES = 10 * 1024 * 1024  # 10 MiB cap per session — matches CGI

log = logging.getLogger('webterm')


# ─── Ticket store (shared with CGI via JSON file) ────────────────────────────


def _find_cgi_bin():
    """Locate the server's cgi-bin (storage.py) across dev + installed layouts —
    the webterm daemon runs from server/webterm/ so cgi-bin is at ../cgi-bin in
    the repo. Mirrors the push daemon's resolver."""
    candidates = []
    env = os.environ.get('RP_CGI_BIN', '').strip()
    if env:
        candidates.append(Path(env))
    candidates += [
        Path(__file__).resolve().parent.parent / 'cgi-bin',
        Path('/var/www/remotepower/cgi-bin'),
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


class TicketStore:
    """Validate-and-delete the one-time webterm tickets the CGI's
    /api/webterm/auth issues.

    v6.2.0 (BUG): the ticket store read `webterm_tickets.json` as a raw flat file.
    Under the default Postgres/SQLite backend (v6.1.0+) that file does NOT exist —
    the ticket lives in a DB row — so consume() read {} and EVERY web-terminal
    session was rejected ("Invalid or expired ticket"): the feature was 100% dead
    on the default production backend. This is the exact class fixed for the push
    daemon in v6.1.1. The store is now backend-aware (storage/storage_pg chosen
    from the marker), with a flat-file fallback for the JSON backend. Because
    consume() also DELETES the ticket, the backend write path matters, not just
    the read.
    """

    def __init__(self, path: Path):
        self.path = Path(path)
        self.data_dir = self.path.parent
        self.name = self.path.name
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
            log.warning("ticket_store: backend detection failed (%s) — "
                        "falling back to flat-file reads", e)
            self._mod = None

    def _load(self):
        if self._mod is not None:
            try:
                return self._mod.load(self.data_dir / self.name) or {}
            except Exception as e:
                log.debug("ticket_store: storage.load failed: %s", e)
                return {}
        try:
            with self.path.open('r') as f:
                return json.load(f)
        except (FileNotFoundError, json.JSONDecodeError, OSError):
            return {}

    def _save(self, tickets):
        if self._mod is not None:
            try:
                self._mod.save(self.data_dir / self.name, tickets)
                return
            except Exception as e:
                log.warning("ticket_store: storage.save failed: %s", e)
                return
        try:
            tmp = self.path.with_suffix('.tmp')
            with tmp.open('w') as f:
                json.dump(tickets, f)
            os.replace(tmp, self.path)
        except OSError as e:
            log.warning("ticket_store: persist failed: %s", e)

    def consume(self, ticket: str):
        """Validate-and-delete a ticket. Returns the metadata dict or None.

        v7.0.2: the read and the delete are one locked operation.

        They used to be a bare load / delete / save, and the CGI's
        /api/webterm/auth wrote the same store from a DIFFERENT PROCESS with a
        bare load / add / save of its own. So issuing one ticket while another
        was being consumed wrote back a snapshot taken before the delete, and
        the consumed single-use ticket was live again for the rest of its 60
        second window. A one-time credential that can be used twice is not a
        one-time credential, and opening two terminals at once is ordinary.

        The lock is the storage backend's own, so it is the SAME lock the CGI
        takes — a lock only one of two writers holds is not a lock.
        """
        if not ticket or len(ticket) > 256:
            return None
        now = int(time.time())
        lu = self._locked_update()
        if lu is None:
            # No backend module and no lock primitive: the flat-file fallback.
            # Still better than nothing — the window shrinks to the delete.
            tickets = self._load()
            meta = tickets.get(ticket)
            if not meta or meta.get('expires', 0) < now or meta.get('used'):
                return None
            del tickets[ticket]
            self._save(tickets)
            return meta
        try:
            with lu as tickets:
                meta = tickets.get(ticket)
                if not meta or meta.get('expires', 0) < now or meta.get('used'):
                    # Nothing to publish; the context manager still commits an
                    # unchanged store, which is harmless.
                    return None
                # Delete entirely (not just a used-flag) so it cannot grow
                # forever, and so a replay finds nothing rather than a flag.
                del tickets[ticket]
                return meta
        except Exception as e:
            log.warning("ticket_store: locked consume failed (%s) — refusing "
                        "the ticket rather than risking a double use", e)
            return None

    def _locked_update(self):
        """The backend's LockedUpdate for this store, or None on the flat-file
        path. Same primitive api._LockedUpdate dispatches to, so the CGI and
        this daemon serialise against each other."""
        if self._mod is None:
            return None
        try:
            return self._mod.LockedUpdate(self.data_dir / self.name)
        except Exception:
            return None


# ─── Session recording (asciinema v2) ────────────────────────────────────────


class SessionRecorder:
    """Writes asciinema v2 cast files. Append-only, line-buffered.

    Format (https://docs.asciinema.org/manual/asciicast/v2/):
        First line: header JSON with {version: 2, width, height, timestamp, ...}
        Subsequent lines: [delta_seconds, "o", "output text"]

    We only record output ('o' events) — the user's keystrokes are
    sensitive (could include `sudo SECRET_VALUE`) and recording them
    creates a higher liability surface. If you need keystroke recording
    for compliance, set RECORD_INPUT=1 in the daemon env, but think
    carefully about who can read /var/lib/remotepower/webterm-sessions
    first.
    """

    def __init__(self, path: Path, width=80, height=24, title='', record_input=False):
        self.path = path
        self.start = time.time()
        self.bytes_written = 0
        self.fd = None
        self.record_input = record_input
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fd = open(path, 'w', buffering=1)  # line-buffered
        header = {
            'version':   2,
            'width':     width,
            'height':    height,
            'timestamp': int(self.start),
            'title':     title[:128],
            'env': {'TERM': 'xterm-256color', 'SHELL': '/bin/sh'},
        }
        self._write_line(json.dumps(header))

    def output(self, data: str):
        if self.fd is None:
            return
        delta = round(time.time() - self.start, 6)
        self._write_line(json.dumps([delta, 'o', data]))

    def input(self, data: str):
        if self.fd is None or not self.record_input:
            return
        delta = round(time.time() - self.start, 6)
        self._write_line(json.dumps([delta, 'i', data]))

    def _write_line(self, line: str):
        if self.fd is None:
            return
        # Cap file size — at the cap we stop recording but keep proxying
        # bytes. We log a warning so an admin can investigate why a session
        # produced 10 MiB of output (probably a `cat` of a huge log file).
        if self.bytes_written + len(line) + 1 > MAX_RECORDING_BYTES:
            log.warning("recording for %s hit %d byte cap, stopping", self.path,
                        MAX_RECORDING_BYTES)
            self.close()
            return
        try:
            self.fd.write(line + '\n')
            self.bytes_written += len(line) + 1
        except OSError as e:
            log.warning("recording write failed: %s", e)
            self.close()

    def close(self):
        if self.fd is not None:
            try:
                self.fd.close()
            except OSError:
                pass
            self.fd = None


# ─── Session metadata reporting ──────────────────────────────────────────────


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse 3xx. This client sends the daemon's shared secret, so a redirect
    must never replay it anywhere else. The base URL is a fixed loopback address
    enforced at start, which makes this defence in depth rather than a live
    hole — but it is one line, and every other credential-bearing client in the
    product already refuses 3xx."""
    def redirect_request(self, *a, **k):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def fetch_host_keys(api_base: str, secret: str, device_id: str) -> set:
    """SSH host-key fingerprints RemotePower has on file for a device.

    v7.0.3. Returns an empty set when nothing is known — an agentless host, an
    agent that has not reported yet, or an API that could not be reached. The
    caller treats "nothing known" as unverified rather than as permission, and
    says so in the session audit.
    """
    if not device_id or device_id == '?':
        return set()
    try:
        url = (f"{api_base.rstrip('/')}/webterm/hostkeys"
               f"?device_id={urllib.parse.quote(str(device_id), safe='')}")
        req = urllib.request.Request(url, method='GET')
        req.add_header('X-Webterm-Secret', secret)
        # nosec B310 — api_base's http(s) scheme is enforced in main() before
        # the daemon starts; the path is a literal and the id is URL-quoted.
        with _OPENER.open(req, timeout=5) as resp:  # nosec B310  # nosemgrep: dynamic-urllib-use-detected -- http(s) scheme enforced at start; fixed loopback base from the unit
            data = json.loads(resp.read(65536) or b'{}')
        return {f for f in (data.get('fingerprints') or [])
                if isinstance(f, str) and f.startswith('SHA256:')}
    except (urllib.error.URLError, urllib.error.HTTPError, OSError,
            ValueError) as e:
        log.warning("host-key lookup failed for device=%s: %s", device_id, e)
        return set()


def post_audit(api_base: str, secret: str, payload: dict):
    """Best-effort POST to /api/webterm/audit. Synchronous (called at session end)."""
    try:
        url = f"{api_base.rstrip('/')}/webterm/audit"
        body = json.dumps(payload).encode('utf-8')
        req = urllib.request.Request(url, data=body, method='POST')
        req.add_header('Content-Type', 'application/json')
        req.add_header('X-Webterm-Secret', secret)
        # nosec B310 — api_base's http(s) scheme is enforced in main() before
        # the daemon starts; the path appended here is a literal.
        with _OPENER.open(req, timeout=5) as resp:  # nosec B310  # nosemgrep: dynamic-urllib-use-detected -- http(s) scheme enforced at start; fixed loopback base from the unit
            resp.read()
    except (urllib.error.URLError, urllib.error.HTTPError, OSError) as e:
        # Audit log delivery isn't critical-path. Log and move on.
        log.warning("audit POST failed: %s", e)


# ─── The actual proxy ────────────────────────────────────────────────────────


async def _pin_allowed_host(host: str, allowed) -> str:
    """The address to connect to when the ticket limits the destination (`allowed`, the public addresses of the host that the ticket is for), or '' when `host` is not one of them.

    8.0.2 (the twelfth read). The browser names the SSH host, and the ticket named only the host record, so the holder of a ticket for a host that a tenant administers could reach any address that the
    server can reach. The host is resolved here, every address it resolves to must be one the ticket allows, and the connection goes to the resolved address, not to the name (a name that answers one address
    now and another at the connection is not followed)."""
    try:
        want = {str(ipaddress.ip_address(str(a).strip('[]'))) for a in (allowed or [])}
    except ValueError:
        return ''
    if not want:
        return ''
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(str(host).strip('[]'), None, type=socket.SOCK_STREAM)
        got = [str(ipaddress.ip_address(str(sa[0]).split('%')[0])) for _f, _t, _p, _c, sa in infos]
    except (OSError, UnicodeError, ValueError):
        return ''
    if not got or any(a not in want for a in got):
        return ''
    return next((a for a in got if ':' not in a), got[0])


def _validate_ssh_creds(creds: dict):
    """Sanity-check the SSH connection params. Returns (ok, error_msg)."""
    host = (creds.get('host') or '').strip()
    user = (creds.get('user') or '').strip()
    password = creds.get('password') or ''
    port = creds.get('port', 22)
    if not host:
        return False, 'host required'
    # Hostname/IP check — no fancy regex, just rule out shell-meta and
    # absurdly long values
    if len(host) > 253 or any(c in host for c in ' \t\r\n;|&$`<>"\''):
        return False, 'invalid host'
    if not user:
        return False, 'user required'
    if not re.match(r'^[a-zA-Z0-9._\-]{1,32}$', user):
        return False, 'invalid user'
    if not isinstance(port, int) or not (1 <= port <= 65535):
        return False, 'invalid port'
    if not password:
        return False, 'password required'
    if len(password) > 4096:
        return False, 'password too long'
    return True, ''


class WebtermSession:
    """One browser ↔ SSH session.

    Lifecycle:
      __init__         — set up
      run(websocket)   — main loop, returns when either side closes
    """

    def __init__(self, args, ticket_store):
        self.args = args
        self.ticket_store = ticket_store
        self.session_id = secrets.token_hex(8)
        self.actor = '?'
        self.device_id = '?'
        self.ssh_host = '?'
        self.ssh_user = '?'
        self.bytes_in = 0    # browser → SSH
        self.bytes_out = 0   # SSH → browser
        self.started = time.time()
        self.recorder = None
        self.reason = 'unknown'
        # v7.0.3: what happened at key exchange — 'verified', 'unverified'
        # (nothing on file for this device) or 'mismatch'. It goes into the
        # session audit line, so an operator can see which sessions were
        # actually authenticated to a known host.
        self.host_key_state = 'unknown'
        self.host_key_fp = ''

    async def _expected_host_keys(self):
        """Host keys on file for this session's device, fetched off the loop."""
        return await asyncio.get_running_loop().run_in_executor(
            None, fetch_host_keys, self.args.api_base, self.args.secret,
            self.device_id)

    async def _send_json(self, ws, obj):
        try:
            await ws.send(json.dumps(obj))
        except ConnectionClosed:
            pass

    async def run(self, websocket):
        """Top-level handler. Always reports an audit event when it returns."""
        try:
            await self._run_inner(websocket)
        except Exception as e:
            log.exception("session %s crashed: %s", self.session_id, e)
            self.reason = f'crash: {type(e).__name__}'
            await self._send_json(websocket, {'type': 'error', 'message': str(e)[:200]})
        finally:
            duration = int(time.time() - self.started)
            if self.recorder:
                self.recorder.close()
            log.info("session %s ended: actor=%s device=%s ssh=%s@%s "
                     "duration=%ds in=%d out=%d reason=%s",
                     self.session_id, self.actor, self.device_id,
                     self.ssh_user, self.ssh_host, duration,
                     self.bytes_in, self.bytes_out, self.reason)
            post_audit(self.args.api_base, self.args.secret, {
                'actor':      self.actor,
                'device_id':  self.device_id,
                'ssh_user':   self.ssh_user,
                'ssh_host':   self.ssh_host,
                'session_id': self.session_id,
                'duration_s': duration,
                'bytes_in':   self.bytes_in,
                'bytes_out':  self.bytes_out,
                'host_key_state': self.host_key_state,
                'host_key_fp':    self.host_key_fp,
                'reason':     self.reason,
            })

    async def _run_inner(self, websocket):
        # Step 1: extract ticket from query string
        try:
            qs = urllib.parse.urlparse(websocket.request.path).query
        except AttributeError:
            # Older websockets versions expose .path differently
            qs = urllib.parse.urlparse(getattr(websocket, 'path', '')).query
        params = urllib.parse.parse_qs(qs)
        ticket = (params.get('ticket', [''])[0] or '').strip()
        if not ticket:
            self.reason = 'no ticket'
            await self._send_json(websocket, {'type': 'error', 'message': 'No ticket provided'})
            return

        meta = self.ticket_store.consume(ticket)
        if not meta:
            self.reason = 'invalid ticket'
            await self._send_json(websocket, {'type': 'error', 'message': 'Invalid or expired ticket'})
            return
        self.actor = meta.get('actor', '?')
        self.device_id = meta.get('device_id', '?')

        # Step 2: wait for SSH credentials as the first WS message
        try:
            first = await asyncio.wait_for(websocket.recv(), timeout=30)
        except asyncio.TimeoutError:
            self.reason = 'cred timeout'
            await self._send_json(websocket, {'type': 'error', 'message': 'Timed out waiting for SSH credentials'})
            return

        try:
            creds = json.loads(first)
        except json.JSONDecodeError:
            self.reason = 'bad cred json'
            await self._send_json(websocket, {'type': 'error', 'message': 'First message must be JSON'})
            return

        ok, msg = _validate_ssh_creds(creds)
        if not ok:
            self.reason = f'bad creds: {msg}'
            await self._send_json(websocket, {'type': 'error', 'message': msg})
            return
        self.ssh_host = creds['host']
        self.ssh_user = creds['user']
        ssh_port = creds.get('port', 22)
        # 8.0.2 (the twelfth read): a ticket for a host of a tenant carries the addresses that the terminal may connect to (see _pin_allowed_host); the operator's own hosts carry none
        connect_host = self.ssh_host
        if meta.get('allowed_hosts') is not None:
            connect_host = await _pin_allowed_host(self.ssh_host, meta.get('allowed_hosts'))
            if not connect_host:
                self.reason = 'destination not allowed'
                await self._send_json(websocket, {'type': 'error', 'message': "The terminal of a tenant's host connects to that host's own public address only."})
                return
        cols = int(creds.get('cols', 80)) if isinstance(creds.get('cols'), int) else 80
        rows = int(creds.get('rows', 24)) if isinstance(creds.get('rows'), int) else 24
        # v3.5.0: session mode. 'pty' (default) → interactive shell;
        # 'vnc' → tunnel an RFB stream from the host's loopback VNC server
        # over the same SSH connection (no extra inbound firewall rules).
        mode = (creds.get('mode') or 'pty').strip().lower()
        if mode not in ('pty', 'vnc', 'sftp', 'rdp'):
            mode = 'pty'
        vnc_port = creds.get('vnc_port', 5900)
        if not isinstance(vnc_port, int) or not (1 <= vnc_port <= 65535):
            vnc_port = 5900
        # W6-49: RDP tunnel — same loopback-over-SSH bridge as VNC, to 3389.
        rdp_port = creds.get('rdp_port', 3389)
        if not isinstance(rdp_port, int) or not (1 <= rdp_port <= 65535):
            rdp_port = 3389

        await self._send_json(websocket, {'type': 'connecting'})

        # Step 3: SSH connect, against the host keys RemotePower has on file.
        #
        # v7.0.3 (SECURITY). This used to pass `known_hosts=None` — asyncssh's
        # "accept any host key" — and then authenticate with the operator's SSH
        # password. Password auth happens AFTER the key exchange, so anything
        # able to answer on that address received the password on the first
        # connect: an ARP or DHCP spoof on the management segment, a stale DNS
        # record, a re-provisioned IP, a compromised jump host. There was no
        # setting to turn checking on.
        #
        # The comment that stood here argued the user "typed in this hostname;
        # they know what they're connecting to" — which is the thing host keys
        # exist to refute, since knowing the intended destination is not knowing
        # you reached it — and that a daemon-managed known_hosts file would be
        # theatre. It would not have been needed: the agent already reports
        # `sysinfo.ssh_hostkeys` for every host, the server persists it, and the
        # product fires `hostkey_changed` when it moves. The anchor was there
        # and nothing consulted it.
        #
        # `validate_host_public_key` runs during key exchange, before any
        # authentication. asyncssh only consults it when its trusted-key set is
        # not None, and `known_hosts=None` sets that set to None — so the first
        # version of this fix installed a callback the library never called, a
        # guard that could not fire. Passing an EMPTY trusted set instead
        # (`([], [], [])`: no trusted keys, no CA keys, no revoked keys) leaves
        # the decision entirely to the callback. Measured against a real
        # asyncssh server on loopback: with None the callback runs zero times,
        # with the empty tuple it runs and a mismatch raises
        # HostKeyNotVerifiable with no authentication attempt reaching the
        # server.
        expected = await self._expected_host_keys()
        log.info("session %s connecting: actor=%s device=%s ssh=%s@%s:%d "
                 "known_host_keys=%d",
                 self.session_id, self.actor, self.device_id,
                 self.ssh_user, self.ssh_host, ssh_port, len(expected))

        session = self

        class _PinnedHostKey(asyncssh.SSHClient):
            """Accept only a key RemotePower has already inventoried."""

            def validate_host_public_key(self, host, addr, port, key):
                fp = key.get_fingerprint()
                if not expected:
                    # Nothing on file — an agentless host, or an agent that has
                    # not reported yet. Record what was presented so the first
                    # session establishes the baseline, and say so in the audit
                    # rather than pretending it was verified.
                    session.host_key_state = 'unverified'
                    session.host_key_fp = fp
                    log.warning(
                        "session %s: no host keys on file for device=%s — "
                        "connecting UNVERIFIED, presented %s",
                        session.session_id, session.device_id, fp)
                    return True
                if fp in expected:
                    session.host_key_state = 'verified'
                    session.host_key_fp = fp
                    return True
                session.host_key_state = 'mismatch'
                session.host_key_fp = fp
                log.error(
                    "session %s: HOST KEY MISMATCH for device=%s host=%s — "
                    "presented %s, expected one of %s",
                    session.session_id, session.device_id, session.ssh_host,
                    fp, ', '.join(sorted(expected)))
                return False

        try:
            ssh_conn = await asyncio.wait_for(
                asyncssh.connect(
                    connect_host,
                    port=ssh_port,
                    username=self.ssh_user,
                    password=creds['password'],
                    # An EMPTY trusted set, not None — see above. None
                    # disables validation entirely and the callback below
                    # would never run.
                    known_hosts=([], [], []),
                    client_factory=_PinnedHostKey,
                    keepalive_interval=SSH_KEEPALIVE_INTERVAL,
                ),
                timeout=SSH_CONNECT_TIMEOUT,
            )
        except asyncssh.HostKeyNotVerifiable:
            self.reason = 'host key mismatch'
            await self._send_json(websocket, {
                'type': 'error',
                'message': (
                    'The host presented an SSH key RemotePower does not have '
                    'on file, so the connection was refused before '
                    'your password was sent. If the host was rebuilt or its '
                    'keys were rotated, wait for the agent to report the new '
                    'key, then reconnect.')})
            return
        except asyncio.TimeoutError:
            self.reason = 'ssh connect timeout'
            await self._send_json(websocket, {'type': 'error',
                                              'message': f'SSH connect timed out after {SSH_CONNECT_TIMEOUT}s'})
            return
        except asyncssh.PermissionDenied:
            self.reason = 'ssh auth failed'
            await self._send_json(websocket, {'type': 'error',
                                              'message': 'SSH authentication failed'})
            return
        except (asyncssh.Error, OSError) as e:
            self.reason = f'ssh error: {type(e).__name__}'
            await self._send_json(websocket, {'type': 'error',
                                              'message': f'SSH connection failed: {str(e)[:200]}'})
            return

        # v3.5.0: VNC mode diverges here — instead of a PTY shell we tunnel
        # the host's loopback RFB port over this SSH connection and bridge it
        # raw to the WebSocket (noVNC speaks RFB directly from the first frame).
        if mode == 'vnc':
            self.reason = 'vnc'
            try:
                await self._run_vnc(websocket, ssh_conn, vnc_port)
            finally:
                try:
                    ssh_conn.close()
                except Exception:
                    pass
            return

        # W6-49: RDP mode — bridge the host's loopback 3389 over this SSH
        # connection as a raw byte stream (same mechanism as VNC). A local
        # operator-side bridge exposes it as localhost:<port> for mstsc/Remmina;
        # there is no in-browser RDP client.
        if mode == 'rdp':
            self.reason = 'rdp'
            try:
                await self._run_raw_tunnel(websocket, ssh_conn, rdp_port, 'RDP')
            finally:
                try:
                    ssh_conn.close()
                except Exception:
                    pass
            return

        # v3.6.0: SFTP file manager — request/response JSON over the WS.
        if mode == 'sftp':
            self.reason = 'sftp'
            try:
                await self._run_sftp(websocket, ssh_conn)
            finally:
                try:
                    ssh_conn.close()
                except Exception:
                    pass
            return

        # Step 4: open a PTY shell
        try:
            ssh_proc = await ssh_conn.create_process(
                term_type='xterm-256color',
                term_size=(cols, rows),
            )
        except asyncssh.Error as e:
            self.reason = f'pty fail: {type(e).__name__}'
            await self._send_json(websocket, {'type': 'error',
                                              'message': f'PTY allocation failed: {e}'})
            ssh_conn.close()
            return

        # Step 5: open recording
        try:
            recording_path = (DEFAULT_DATA_DIR / 'webterm-sessions' /
                              f'{self.session_id}.cast')
            self.recorder = SessionRecorder(
                recording_path,
                width=cols, height=rows,
                title=f'{self.actor}@{self.ssh_host} → {self.ssh_user}',
                record_input=bool(os.environ.get('RECORD_INPUT')),
            )
        except OSError as e:
            log.warning("session %s: recording open failed: %s", self.session_id, e)
            self.recorder = None  # carry on without recording

        await self._send_json(websocket, {'type': 'connected', 'session_id': self.session_id})

        # Step 6: byte pump. Two coroutines, whichever finishes first wins
        # and we tear the other down.

        async def ws_to_ssh():
            try:
                async for msg in websocket:
                    # Browser sends text frames only
                    if isinstance(msg, bytes):
                        msg = msg.decode('utf-8', errors='replace')
                    # Special control messages — JSON objects with a 'type' field
                    if msg.startswith('{'):
                        try:
                            obj = json.loads(msg)
                            if obj.get('type') == 'resize':
                                new_cols = int(obj.get('cols', cols))
                                new_rows = int(obj.get('rows', rows))
                                if 1 <= new_cols <= 500 and 1 <= new_rows <= 200:
                                    ssh_proc.change_terminal_size(new_cols, new_rows)
                                continue
                            if obj.get('type') == 'ping':
                                await self._send_json(websocket, {'type': 'pong'})
                                continue
                            # Unknown JSON control — fall through to treat as input
                        except (json.JSONDecodeError, ValueError):
                            pass
                    self.bytes_in += len(msg)
                    if self.recorder:
                        self.recorder.input(msg)
                    ssh_proc.stdin.write(msg)
                self.reason = 'ws closed'
            except ConnectionClosed:
                self.reason = 'ws closed'
            except Exception as e:
                self.reason = f'ws_to_ssh: {type(e).__name__}'
                log.exception("ws_to_ssh in session %s: %s", self.session_id, e)

        async def ssh_to_ws():
            try:
                while True:
                    chunk = await ssh_proc.stdout.read(4096)
                    if not chunk:
                        self.reason = 'ssh eof'
                        break
                    if isinstance(chunk, bytes):
                        chunk = chunk.decode('utf-8', errors='replace')
                    self.bytes_out += len(chunk)
                    if self.recorder:
                        self.recorder.output(chunk)
                    await websocket.send(chunk)
            except ConnectionClosed:
                self.reason = 'ws closed'
            except asyncssh.Error as e:
                self.reason = f'ssh: {type(e).__name__}'
            except Exception as e:
                self.reason = f'ssh_to_ws: {type(e).__name__}'
                log.exception("ssh_to_ws in session %s: %s", self.session_id, e)

        try:
            done, pending = await asyncio.wait(
                [asyncio.create_task(ws_to_ssh()),
                 asyncio.create_task(ssh_to_ws())],
                return_when=asyncio.FIRST_COMPLETED,
            )
            for t in pending:
                t.cancel()
        finally:
            try:
                ssh_proc.close()
            except Exception:
                pass
            try:
                ssh_conn.close()
            except Exception:
                pass

    async def _run_vnc(self, websocket, ssh_conn, vnc_port):
        """v3.5.0: bridge a host-loopback VNC server to the browser over SSH."""
        await self._run_raw_tunnel(websocket, ssh_conn, vnc_port, 'VNC')

    async def _run_raw_tunnel(self, websocket, ssh_conn, vnc_port, _label='VNC'):
        """v3.5.0 / W6-49: bridge a host-loopback TCP service to the WebSocket
        over SSH — a dumb bidirectional byte pump. Used for VNC (noVNC in the
        browser) and RDP (an operator-side bridge exposes localhost:PORT for a
        native RDP client). The service listens on loopback only; the SSH tunnel
        is the sole access path, inheriting SSH's auth + encryption.

        Opens a direct-TCP channel through the existing SSH connection to
        ``127.0.0.1:<vnc_port>`` on the remote host, then pumps raw RFB bytes
        in both directions. The VNC server is expected to listen on loopback
        only — it is never exposed to the network; the SSH tunnel is the sole
        access path, so the connection inherits SSH's auth and encryption.

        noVNC drives the protocol from the browser, so this side stays a dumb
        byte pump (unlike the PTY path, there are no resize/ping control
        frames to interpret — noVNC carries those inside RFB)."""
        try:
            reader, writer = await asyncio.wait_for(
                ssh_conn.open_connection('127.0.0.1', vnc_port),
                timeout=SSH_CONNECT_TIMEOUT,
            )
        except asyncio.TimeoutError:
            self.reason = f'{_label.lower()} connect timeout'
            await self._send_json(websocket, {'type': 'error',
                'message': f'Timed out opening {_label} tunnel to 127.0.0.1:{vnc_port}'})
            return
        except (asyncssh.Error, OSError) as e:
            self.reason = f'{_label.lower()} tunnel fail: {type(e).__name__}'
            await self._send_json(websocket, {'type': 'error',
                'message': f'No {_label} service reachable on the host at 127.0.0.1:{vnc_port} '
                           f'({str(e)[:120]}). Start a loopback-bound {_label} service first.'})
            return

        # Signal readiness so the browser can attach noVNC's RFB to this socket.
        await self._send_json(websocket, {'type': 'connected', 'session_id': self.session_id})

        async def ws_to_vnc():
            try:
                async for msg in websocket:
                    if isinstance(msg, str):
                        # A late JSON control frame (e.g. ping) — answer pong,
                        # otherwise ignore; RFB itself is always binary.
                        if msg.startswith('{'):
                            try:
                                if json.loads(msg).get('type') == 'ping':
                                    await self._send_json(websocket, {'type': 'pong'})
                                    continue
                            except (json.JSONDecodeError, ValueError):
                                pass
                        msg = msg.encode('utf-8', errors='replace')
                    self.bytes_in += len(msg)
                    writer.write(msg)
                    await writer.drain()
                self.reason = 'ws closed'
            except ConnectionClosed:
                self.reason = 'ws closed'
            except (asyncssh.Error, OSError) as e:
                self.reason = f'vnc write: {type(e).__name__}'
            except Exception as e:
                self.reason = f'ws_to_vnc: {type(e).__name__}'
                log.exception("ws_to_vnc in session %s: %s", self.session_id, e)

        async def vnc_to_ws():
            try:
                while True:
                    chunk = await reader.read(65536)
                    if not chunk:
                        self.reason = 'vnc eof'
                        break
                    if isinstance(chunk, str):
                        chunk = chunk.encode('utf-8', errors='replace')
                    self.bytes_out += len(chunk)
                    await websocket.send(chunk)   # binary frame
            except ConnectionClosed:
                self.reason = 'ws closed'
            except (asyncssh.Error, OSError) as e:
                self.reason = f'vnc read: {type(e).__name__}'
            except Exception as e:
                self.reason = f'vnc_to_ws: {type(e).__name__}'
                log.exception("vnc_to_ws in session %s: %s", self.session_id, e)

        try:
            done, pending = await asyncio.wait(
                [asyncio.create_task(ws_to_vnc()),
                 asyncio.create_task(vnc_to_ws())],
                return_when=asyncio.FIRST_COMPLETED,
            )
            for t in pending:
                t.cancel()
        finally:
            try:
                writer.close()
            except Exception:
                pass

    async def _run_sftp(self, websocket, ssh_conn):
        """v3.6.0: file manager over SFTP. The browser sends one JSON request
        per message ({op, ...}); we reply with one JSON response ({ok, ...}).
        Files transfer as base64 in the JSON body, capped at SFTP_MAX_FILE.

        Operations: list, read (download), write (upload), delete, mkdir,
        rename. Everything runs as the SSH user, so the OS enforces
        permissions — there is no path sandbox beyond that, by design (an
        admin opening a root SFTP session is the whole point)."""
        SFTP_MAX_FILE = 32 * 1024 * 1024   # 32 MB cap per transfer
        try:
            sftp = await ssh_conn.start_sftp_client()
        except (asyncssh.Error, OSError) as e:
            await self._send_json(websocket, {'type': 'error',
                'message': f'SFTP subsystem unavailable: {str(e)[:150]}'})
            return
        await self._send_json(websocket, {'type': 'connected', 'session_id': self.session_id})

        async def handle(req):
            op = req.get('op')
            if op == 'list':
                path = req.get('path') or '.'
                names = await sftp.readdir(path)
                entries = []
                for n in names:
                    fn = n.filename
                    if fn in ('.', '..'):
                        continue
                    a = n.attrs
                    perm = a.permissions or 0
                    is_dir = bool(perm & 0o040000)
                    entries.append({'name': fn, 'type': 'dir' if is_dir else 'file',
                                    'size': int(a.size or 0), 'mtime': int(a.mtime or 0)})
                entries.sort(key=lambda e: (e['type'] != 'dir', e['name'].lower()))
                # resolve the absolute path for the breadcrumb
                try:
                    realpath = await sftp.realpath(path)
                except Exception:
                    realpath = path
                return {'op': 'list', 'path': realpath, 'entries': entries}
            if op == 'read':
                path = req['path']
                st = await sftp.stat(path)
                if (st.size or 0) > SFTP_MAX_FILE:
                    return {'error': f'file too large (> {SFTP_MAX_FILE // (1024*1024)} MB)'}
                async with sftp.open(path, 'rb') as f:
                    # 8.0.2: up to the limit and one byte more. The size above is what the host said a moment ago, and the host decides what the read returns.
                    data = await f.read(SFTP_MAX_FILE + 1)
                if len(data) > SFTP_MAX_FILE:
                    return {'error': f'file too large (> {SFTP_MAX_FILE // (1024*1024)} MB)'}
                if isinstance(data, str):
                    data = data.encode('utf-8', 'replace')
                return {'op': 'read', 'name': path.rsplit('/', 1)[-1],
                        'b64': base64.b64encode(data).decode('ascii')}
            if op == 'write':
                path = req['path']
                b64 = req.get('b64', '') or ''
                # v3.8.0: reject by the encoded length BEFORE decoding, so an
                # oversized upload can't force a large in-memory base64 decode.
                if len(b64) > (SFTP_MAX_FILE // 3 + 1) * 4 + 4:
                    return {'error': 'upload too large'}
                raw = base64.b64decode(b64)
                if len(raw) > SFTP_MAX_FILE:
                    return {'error': 'upload too large'}
                async with sftp.open(path, 'wb') as f:
                    await f.write(raw)
                return {'op': 'write', 'path': path}
            if op == 'delete':
                path = req['path']
                if req.get('is_dir'):
                    await sftp.rmdir(path)
                else:
                    await sftp.remove(path)
                return {'op': 'delete', 'path': path}
            if op == 'mkdir':
                await sftp.mkdir(req['path'])
                return {'op': 'mkdir', 'path': req['path']}
            if op == 'rename':
                await sftp.rename(req['src'], req['dst'])
                return {'op': 'rename'}
            return {'error': f'unknown op: {op}'}

        try:
            async for msg in websocket:
                if isinstance(msg, bytes):
                    msg = msg.decode('utf-8', 'replace')
                try:
                    req = json.loads(msg)
                except json.JSONDecodeError:
                    await self._send_json(websocket, {'error': 'bad JSON'})
                    continue
                rid = req.get('rid')
                try:
                    resp = await handle(req)
                except (asyncssh.SFTPError, asyncssh.Error, OSError) as e:
                    resp = {'error': str(e)[:200]}
                except Exception as e:
                    resp = {'error': f'{type(e).__name__}: {str(e)[:160]}'}
                if rid is not None:
                    resp['rid'] = rid
                # account rough transfer volume for the audit line
                self.bytes_out += len(resp.get('b64', '') or '')
                self.bytes_in += len(req.get('b64', '') or '')
                await self._send_json(websocket, resp)
            self.reason = 'ws closed'
        except ConnectionClosed:
            self.reason = 'ws closed'
        finally:
            try:
                sftp.exit()
            except Exception:
                pass


# ─── Daemon entry point ──────────────────────────────────────────────────────


async def main_async(args):
    ticket_store = TicketStore(Path(args.tickets_file))

    async def handler(websocket):
        session = WebtermSession(args, ticket_store)
        await session.run(websocket)

    log.info("remotepower-webterm v%s listening on %s:%d", VERSION, args.host, args.port)
    log.info("api_base=%s tickets=%s", args.api_base, args.tickets_file)

    async with websockets.serve(handler, args.host, args.port,
                                 ping_interval=20, ping_timeout=20,
                                 max_size=64 * 1024):
        # Graceful shutdown via SIGTERM
        stop = asyncio.Event()
        loop = asyncio.get_running_loop()
        for sig in (signal.SIGINT, signal.SIGTERM):
            try:
                loop.add_signal_handler(sig, stop.set)
            except NotImplementedError:
                # Windows
                pass
        await stop.wait()
        log.info("shutting down")


def main():
    if not _SSH_AVAILABLE:
        print("ERROR: asyncssh library not installed.", file=sys.stderr)
        print("  Debian/Ubuntu: apt install python3-asyncssh", file=sys.stderr)
        print("  Fedora/RHEL:   dnf install python3-asyncssh", file=sys.stderr)
        print("  pip:           pip install 'asyncssh>=2.14.2'", file=sys.stderr)
        sys.exit(2)
    if ASYNCSSH_OUTDATED and os.environ.get('RP_WEBTERM_REQUIRE_ASYNCSSH') == '1':
        print(f"ERROR: {_msg}", file=sys.stderr)
        print("  (RP_WEBTERM_REQUIRE_ASYNCSSH=1 makes this fatal.)", file=sys.stderr)
        sys.exit(2)
    if not _WS_AVAILABLE:
        print("ERROR: websockets library not installed.", file=sys.stderr)
        print("  Debian/Ubuntu: apt install python3-websockets", file=sys.stderr)
        print("  Fedora/RHEL:   dnf install python3-websockets", file=sys.stderr)
        print("  pip:           pip install 'websockets>=10'", file=sys.stderr)
        sys.exit(2)

    p = argparse.ArgumentParser(
        description='RemotePower web terminal daemon (browser ↔ SSH proxy)')
    p.add_argument('--host', default=os.environ.get('WEBTERM_HOST', DEFAULT_BIND_HOST))
    p.add_argument('--port', type=int, default=int(os.environ.get('WEBTERM_PORT', DEFAULT_BIND_PORT)))
    p.add_argument('--data-dir', default=os.environ.get('WEBTERM_DATA_DIR', str(DEFAULT_DATA_DIR)))
    p.add_argument('--api-base', default=os.environ.get('WEBTERM_API_BASE', DEFAULT_API_BASE),
                   help='URL prefix for /webterm/audit POSTs back to CGI')
    p.add_argument('--secret-file', default=os.environ.get('WEBTERM_SECRET_FILE', str(DEFAULT_SECRET_FILE)),
                   help='File containing the shared secret CGI uses to authenticate audit POSTs')
    p.add_argument('--tickets-file', default=None,
                   help='Path to webterm_tickets.json (default: <data-dir>/webterm_tickets.json)')
    p.add_argument('--verbose', '-v', action='count', default=0)
    args = p.parse_args()

    # The three sibling sidecars (flowd, kmipd, syslogd) each enforce the scheme
    # of their systemd-supplied base URL; this one did not. urllib honours
    # file://, so a base set to one would turn the audit POST into a local file
    # read. A comment is not a control.
    if not str(args.api_base).startswith(('http://', 'https://')):
        raise SystemExit(
            f'--api-base / WEBTERM_API_BASE must be an http(s) URL, got '
            f'{args.api_base!r} — refusing to start rather than hand a '
            'non-HTTP scheme to urlopen()')

    level = logging.WARNING
    if args.verbose >= 1:
        level = logging.INFO
    if args.verbose >= 2:
        level = logging.DEBUG
    logging.basicConfig(
        level=level,
        format='%(asctime)s [%(levelname)s] %(name)s: %(message)s',
        stream=sys.stderr,
    )

    args.data_dir = Path(args.data_dir)
    if not args.tickets_file:
        args.tickets_file = str(args.data_dir / 'webterm_tickets.json')
    try:
        args.secret = Path(args.secret_file).read_text().strip()
    except OSError as e:
        log.error("Could not read secret file %s: %s", args.secret_file, e)
        log.error("Generate one with: openssl rand -hex 32 > %s && chmod 600 %s",
                  args.secret_file, args.secret_file)
        sys.exit(2)
    if not args.secret:
        log.error("Secret file %s is empty", args.secret_file)
        sys.exit(2)

    asyncio.run(main_async(args))


if __name__ == '__main__':
    main()
