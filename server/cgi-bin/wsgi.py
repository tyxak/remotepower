"""RemotePower — native Flask entry point, served by gunicorn.

Flask owns routing, the WSGI application object, and the gunicorn
integration. ``api.py``'s business logic — the ~500-route dispatcher, every
handler, and the pre-dispatch security pipeline in ``api.main()`` (CSRF,
read-only/demo-mode, IP allowlist, forced password change, MFA enrollment,
device-scope enforcement, satellite auth, the ~30 maintenance-cadence
sweeps) — is UNCHANGED: every request still runs through ``api.main()``
exactly as it always has. Only the transport shell changed: a hand-rolled
WSGI ``application(environ, start_response)`` callable became a Flask view,
and the CGI shim (``api_cgi.py``) + SCGI prefork worker (``api_worker.py``)
are retired in favour of this being the only server path.

The response bridge is UNCHANGED from the pre-Flask version of
this module: ``api.main()`` still writes to a captured, thread-local stdout
proxy — ``respond()``/``HTTPError`` handlers AND the handful of handlers that
write straight to ``sys.stdout.buffer`` then ``sys.exit()`` (file/backup/
export downloads) both work identically, because the capture is transport-
agnostic. ``_parse_cgi_response()`` turns the captured bytes into
``(status, headers, body)``, which this module wraps in a ``flask.Response``
instead of hand-calling ``start_response``. No handler code needed to change
for this cutover.

THREADING: request context + output buffer + storage connections are all
thread-local (``api._RCTX``), so this serves requests **concurrently on
threads**, no process-wide lock. Run with sync workers + threads — NOT
gevent/eventlet (see CLAUDE.md's long-poll / `_LOAD_CACHE` notes, which were
validated against this worker model):

    gunicorn --workers 4 --threads 8 wsgi:application

``application`` is a real ``flask.Flask`` instance (not a bare function)
so gunicorn's existing ``wsgi:application`` target keeps working unchanged.
"""
import io
import os
import posixpath
import re
import sys
import time

from flask import Flask, Response, request

import api  # imported ONCE per worker and reused — the whole point of the persistent tier

# v5.6.x: mark the request tier so /api/self/status can report what's serving.
api._SERVER_TIER = 'wsgi'

# 8.0.2 (perf): the collector looks at the young objects every 20000 allocations instead of every 2000 (RP_GC_THRESHOLD, see api.tune_gc): a quarter of the CPU of the heavy pages at 800 hosts.
api.tune_gc()

# CGI meta-variables (RFC 3875) copied straight from the WSGI environ.
_CGI_META = (
    'REQUEST_METHOD', 'PATH_INFO', 'QUERY_STRING', 'CONTENT_TYPE', 'CONTENT_LENGTH',
    'SERVER_NAME', 'SERVER_PORT', 'SERVER_PROTOCOL', 'REMOTE_ADDR', 'REMOTE_HOST',
    'REMOTE_USER', 'AUTH_TYPE', 'SCRIPT_NAME', 'REQUEST_URI', 'HTTPS', 'GATEWAY_INTERFACE',
)


def _cgi_env_from_wsgi(environ):
    """Project the WSGI environ onto the CGI meta-variables + HTTP_* headers."""
    env = {}
    for k in _CGI_META:
        v = environ.get(k)
        if v is not None:
            env[k] = str(v)
    for k, v in environ.items():
        if k.startswith('HTTP_') and v is not None:
            env[k] = str(v)
    env.setdefault('REQUEST_METHOD', 'GET')
    env.setdefault('PATH_INFO', environ.get('PATH_INFO', '') or '')
    return env


def _parse_cgi_response(raw):
    """Split CGI output (header block + blank line + body) → (status, headers, body)."""
    sep = b'\r\n\r\n' if b'\r\n\r\n' in raw else b'\n\n'
    head, found, body = raw.partition(sep)
    if not found:                      # no separator → the whole thing is the body
        head, body = b'', raw
    status = '200 OK'
    headers = []
    for line in head.replace(b'\r\n', b'\n').split(b'\n'):
        if not line.strip():
            continue
        name, _, val = line.partition(b':')
        name = name.decode('latin-1').strip()
        val = val.decode('latin-1').strip()
        if not name:
            continue
        if name.lower() == 'status':
            status = val or '200 OK'
        else:
            headers.append((name, val))
    if not any(h[0].lower() == 'content-type' for h in headers):
        headers.append(('Content-Type', 'text/html; charset=utf-8'))
    return status, headers, body


# ── Thread-dispatching stdout proxy ──────────────────────────────────────────
# Installed ONCE (process-global) but routes writes to the CURRENT THREAD's
# per-request buffer (api._RCTX.out / .out_text) when one is set, else to the real
# stdout. That removes the per-request sys.stdout SWAP (and the lock it required):
# concurrent request threads each capture into their own buffer.
class _OutProxyBuffer:
    def __init__(self, real_buffer):
        self._real = real_buffer

    def _target(self):
        o = getattr(api._RCTX, 'out', None)
        return o if o is not None else self._real

    def write(self, b):
        return self._target().write(b)

    def flush(self):
        try:
            self._target().flush()
        except Exception:
            pass


class _OutProxy:
    def __init__(self, real):
        self._real = real
        self.buffer = _OutProxyBuffer(getattr(real, 'buffer', real))

    def _target(self):
        o = getattr(api._RCTX, 'out_text', None)
        return o if o is not None else self._real

    def write(self, s):
        return self._target().write(s)

    def flush(self):
        try:
            self._target().flush()
        except Exception:
            pass

    def __getattr__(self, name):      # encoding / isatty / fileno / … → real stdout
        return getattr(self._real, name)


def _ensure_stdout_proxy():
    """Install (or re-install) the capture proxy. Checked at the top of every
    request, not just once at import: if ANYTHING later reassigns
    sys.stdout wholesale (a test harness's stdout capture, a logging/APM
    library that wraps stdout, a REPL) the plain object-identity swap
    silently discards our proxy — every following request's respond()/
    HTTPError output then writes straight to whatever now owns sys.stdout
    instead of the per-request buffer, so `out.getvalue()` comes back EMPTY
    (an empty 200 body) while the real response leaks into that other
    stream. Re-checking here is a cheap isinstance() call per request and
    makes the capture self-healing instead of a one-shot import-time
    assumption that production doesn't happen to violate."""
    if not isinstance(sys.stdout, _OutProxy):
        sys.stdout = _OutProxy(sys.stdout)


# Install once at import (the common case — nothing else touches sys.stdout
# in a plain gunicorn worker), then re-verified per request below.
_ensure_stdout_proxy()


# static_folder=None: Flask registers a `/static/<path:filename>` route by
# default, served by Flask's own handler — a code path that bypasses
# api.main() entirely (no CSRF/auth/read-only/IP-allowlist enforcement). It's
# inert today (no server/cgi-bin/static/ dir, and nginx never proxies /static/
# here anyway — that's served directly from disk), but both of those are
# operational assumptions, not guarantees at the code level. Disabling it
# keeps the catch-all route below the ONLY route, as intended.
application = Flask(__name__, static_folder=None)


# What the shipped nginx files let a request body carry: `client_max_body_size 2m` on every route but one, and 64m on the upload of an archive to POST /api/backup/restore. The whole body
# is read into memory below before the handler asks who is calling, so a caller with no sign-in made a worker hold up to 64 MB for each request it sent (8.0.2). A body over 2 MiB is read
# now only for a request that carries a session or a key, for the operator's administrator on the restore, and for the agent's own upload of a folder's archive in pieces, which carries the
# host's token in the body. Any other caller gets the handler's own answer (401 or 403) without it, and the worker's error log says so once a minute. nginx gives the 64m to the path with its
# slashes merged, its dot segments resolved and its escapes decoded, and hands the application the path as the client wrote it, so the route is read the same way here. What this module
# does not recognise fails closed: a spelling of the agent's route that it does not know is not read.
# An installation that raised the cap of its whole server for a sender that has no session or key (a syslog or flow batch of more than 2 MB) sets the same number in
# RP_PRE_AUTH_BODY_LIMIT_MB. That widens what a caller who is nobody may send to the routes other than the restore, and nothing else.
_PRE_AUTH_BODY_LIMIT = 2 * 1024 * 1024
_RESTORE_ROUTE = '/api/backup/restore'
# The file manager's archive of a folder is sent by the agent in pieces of 4 MiB (`_FILE_ARCHIVE_CHUNK`), as base64 in a JSON body: 5.6 MB with the JSON around it.
_AGENT_CHUNK_BODY_LIMIT = 6 * 1024 * 1024
_AGENT_CHUNK_ROUTE_RE = re.compile(r'^/api/devices/[^/]+/files/archive-chunk$')
_DROPPED = {'at': 0.0, 'n': 0}


def _anonymous_body_limit():
    """What a request with no session or key may send on a route that is not the restore: 2 MiB, or what RP_PRE_AUTH_BODY_LIMIT_MB says (megabytes, never less than 2)."""
    try:
        return max(_PRE_AUTH_BODY_LIMIT, int(os.environ.get('RP_PRE_AUTH_BODY_LIMIT_MB') or 0) * 1024 * 1024)
    except ValueError:
        return _PRE_AUTH_BODY_LIMIT


def _note_a_body_not_read(environ, n):
    """One line a minute in the worker's error log, so that a sender whose body was answered without being read can find out why."""
    _DROPPED['n'] += 1
    now = time.time()
    if now - _DROPPED['at'] < 60:
        return
    count, _DROPPED['n'], _DROPPED['at'] = _DROPPED['n'], 0, now
    sys.stderr.write('[remotepower] requests with a body over %d MiB were answered without it: %d since the last line (the last one: %s, %d bytes). A body that large is read for a request with a '
                     'session or a key, and RP_PRE_AUTH_BODY_LIMIT_MB sets the limit for a request without one\n' % (_PRE_AUTH_BODY_LIMIT >> 20, count, api._log_field(_route_of(environ), 80), n))


def _route_of(environ):
    """The request's path as nginx matches a location on it: slashes merged and `.` and `..` resolved. PATH_INFO is decoded already, and a trailing slash is dropped."""
    p = environ.get('PATH_INFO') or ''
    route = posixpath.normpath('/' + p.lstrip('/')) if p else ''
    # as `api.path_info()` reads it, `/api/v1/*` is the same route as `/api/*`: the restore under the versioned base URL was not the restore here, and was read for any signed-in caller (8.0.2, the third read)
    if route == '/api/v1' or route.startswith('/api/v1/'):
        route = '/api' + route[len('/api/v1'):]
    return route


def _caller_of(environ):
    """(signed in, operator) for the request's token: the operator is an administrator of the installation's own organisation whom nothing limits (the caller that the restore
    admits). Sets the request context from `environ` (the caller sets it again)."""
    api._RCTX.environ = _cgi_env_from_wsgi(environ)
    try:
        user, role = api.verify_token(api.get_token_from_request())
        if not user:
            return False, False
        operator = bool(api._resolve_role(role).get('admin')) and api._caller_scope() is None and api._caller_in_operator_org()
        return True, bool(operator)
    except Exception:
        return False, False


def _large_body_is_read(environ, n):
    """Whether a body of `n` bytes, over `_PRE_AUTH_BODY_LIMIT`, is read before the handler asks who is calling. It never raises (a failure is a body that is not read), and what it
    loaded to find out who is calling is dropped again, so the request starts as any other does."""
    try:
        route = _route_of(environ)
        if environ.get('REQUEST_METHOD') == 'POST' and _AGENT_CHUNK_ROUTE_RE.match(route):
            return n <= _AGENT_CHUNK_BODY_LIMIT
        if route != _RESTORE_ROUTE and n <= _anonymous_body_limit():
            return True
        signed_in, operator = _caller_of(environ)
        return operator if route == _RESTORE_ROUTE else signed_in
    except Exception:
        return False
    finally:
        api._LOAD_CACHE.clear()


def _run_request(environ):
    """Run api.main() against a WSGI environ, exactly as the pre-Flask bridge
    did, and return (status, headers, body) — the CGI-response triple."""
    _ensure_stdout_proxy()
    _span_start_ns = time.time_ns()   # v6.1.1 (#48): OTLP trace span timing
    try:
        n = int(environ.get('CONTENT_LENGTH') or 0)
    except (TypeError, ValueError):
        n = 0
    if n > _PRE_AUTH_BODY_LIMIT and not _large_body_is_read(environ, n):
        _note_a_body_not_read(environ, n)
        n = 0                          # the handler answers without it; the rest of the stream is never read
    body_in = environ['wsgi.input'].read(n) if n > 0 else b''

    out = io.BytesIO()
    out_text = io.TextIOWrapper(out, encoding='utf-8', write_through=True, newline='')
    # Populate api's thread-local request context (read by _env / _read_request_body
    # and the stdout proxy). No process-global swap → safe under concurrent threads.
    api._RCTX.environ = _cgi_env_from_wsgi(environ)
    api._RCTX.stdin = body_in
    api._RCTX.out = out
    api._RCTX.out_text = out_text
    try:
        # api.py's __main__ contract, replicated.
        try:
            with api.sweep_lanes.queueing():   # 8.0.5: what goes to an account's own webhook or browser is not waited for
                api.main()
        except api.HTTPError as e:
            # Pass e.headers so extra response headers survive — above all the
            # portal Set-Cookie (handle_portal_session). The CGI __main__ block
            # renders with headers; this non-CGI path must match, or the portal
            # session cookie is silently dropped → every next request is 401.
            api._render_response(e.status, e.body, getattr(e, 'headers', None))
        except SystemExit:
            pass                       # a streaming handler wrote its body then exited
        except api.LockBusy as e:
            # v6.1.2: a contended non_blocking write is a TRANSIENT condition,
            # not a server fault — it means another writer holds the store's
            # lock right now. It used to fall through to the generic arm below
            # and surface as an opaque 500 (this is what `POST /api/cve/scan`
            # returned in production while the detached scan runner was writing
            # cve_scan_status.json). 503 + Retry-After lets the client retry.
            api._render_response(503, {'error': 'Storage busy, retry shortly',
                                       'busy': str(e)}, [('Retry-After', '2')])
        except Exception:
            import traceback as _tb     # WSGI catches it → log the traceback ourselves
            _tb.print_exc(file=sys.stderr)
            try:
                api._render_response(500, {'error': 'Internal server error'})
            except Exception:
                pass
        try:
            out_text.flush()
        except Exception:
            pass
        status, headers, body = _parse_cgi_response(out.getvalue())
        try:
            # v6.1.1 (#48): one OTLP span per request. Cheap no-op when trace
            # export is off (api._otlp_record_span's own config check), but
            # even the "off" check calls api._config_ro(), which WARMS
            # api._LOAD_CACHE — this must run BEFORE api._end_request()
            # (in `finally` below) clears it, or the cache leaks into the
            # next request (test_v600_wsgi.test_no_load_cache_leak_between_
            # requests caught exactly this on the first draft).
            api._otlp_record_span(environ.get('REQUEST_METHOD', ''),
                                  environ.get('PATH_INFO', '') or '/',
                                  int(status.split(' ', 1)[0]), _span_start_ns)
        except Exception:
            pass
    finally:
        try:
            api._end_request()
        except Exception:
            pass
        try:
            out_text.detach()          # disconnect from `out` so GC won't close it
        except Exception:
            pass
        for _a in ('environ', 'stdin', 'out', 'out_text'):
            try:
                setattr(api._RCTX, _a, None)
            except Exception:
                pass

    return status, headers, body


_ALL_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']


@application.route('/', defaults={'_path': ''}, methods=_ALL_METHODS,
                    provide_automatic_options=False)
@application.route('/<path:_path>', methods=_ALL_METHODS,
                    provide_automatic_options=False)
def _view(_path):
    # `_path` is unused — api.main()/path_info() re-derive the path from
    # api._RCTX.environ (PATH_INFO), same as the pre-Flask bridge and the CGI
    # shim. Flask's routing here exists to make `application` a real Flask
    # app (gunicorn target, error handling, testability), not to re-route.
    return _answer(request.environ)


def _answer(environ):
    """Run the request and wrap the result. 8.0.2: whatever the handler queued with `api._after_response` runs when the server closes the response, after the body has been
    written, in this worker thread (the portal's sign-in mail: its time must not tell an enrolled address from another). A queued job that fails is logged and goes no further."""
    api._AFTER_RESPONSE.pending = []
    try:
        status, headers, out_body = _run_request(environ)
    finally:
        later = api._AFTER_RESPONSE.pending or []
        api._AFTER_RESPONSE.pending = None
    resp = Response(out_body, status=int(status.split(' ', 1)[0]), headers=headers)
    for fn in later:
        resp.call_on_close(_quietly(fn))
    return resp


def _quietly(fn):
    def run():
        try:
            fn()
        except Exception as exc:          # nothing to tell the client: the response has gone
            sys.stderr.write(f'[remotepower] work after the response failed: {type(exc).__name__}\n')
    return run


@application.errorhandler(405)
def _method_not_allowed(_e):
    # The route above only lists 7 methods (Werkzeug requires an explicit
    # list), so any other verb (WebDAV, a custom LB probe, …) would otherwise
    # get a framework-generated, non-JSON 405 before ever reaching
    # api.main() — unlike every prior transport (CGI, the old hand-rolled
    # WSGI bridge), which passed every REQUEST_METHOD through unconditionally
    # and let api.py's own routing/error format decide. Re-run the same
    # request through _run_request so behavior is unchanged for any method.
    return _answer(request.environ)
