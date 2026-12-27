#!/usr/bin/env python3
"""One place that takes urllib's local-file schemes away from an opener and puts a time limit on what it reads.

`urllib.request.build_opener()` ALWAYS installs its default handler set, and
passing custom HTTP/HTTPS handlers replaces only those two. `FileHandler`,
`FTPHandler` and `DataHandler` survive — so an opener built specifically to
constrain where a request may go will still open `file:///etc/shadow`. That was
verified by driving it, not by reading it.

Every outbound client in this codebase builds its own opener with its own
connect-time guards, which is correct — the guards differ per client. What they
were all inheriting for free was three schemes none of them wants. Six call
sites had the same gap, which is why this is a shared function rather than a
sixth copy of the same three lines: a rule applied in five places and missed in
one is this project's most reliable source of security findings.

This is defence in depth. Callers run a pre-flight that rejects such URLs today,
so no reachable path is known. It belongs here anyway, because these openers are
handed to connectors, monitors and integrations that each decide what to fetch,
and defence that depends on every caller remembering a check is defence that
eventually fails.
"""

import contextlib
import functools
import http.client
import io
import socket
import threading
import time
import urllib.request

# 8.0.5: a socket timeout covers one read, or one attempt to connect, so a server that sends a few bytes at a time, or a name with many
# addresses that answer nothing, holds the thread for as long as it likes, and the scheduled sweeps share one thread. So:
# - every address of a name shares twice the request's own timeout for connecting (connect_within);
# - an answer has ANSWER_WAIT_S seconds to arrive (twice the request's timeout when that is longer), and each ANSWER_BYTES_PER_S bytes of
#   its body earn one more, up to ANSWER_MAX_S in all, so a large download on a slow line still comes through. Only the body earns: a
#   chunk's size line and the trailers do not, or padding would buy days with one byte of body;
# - all_within() bounds everything a thread connects and reads through here, whatever the requests' own timeouts say.
ANSWER_WAIT_S = 30
ANSWER_BYTES_PER_S = 16 * 1024
ANSWER_MAX_S = 900
_TOO_SLOW = "the answer came too slowly"
_limit = threading.local()


@contextlib.contextmanager
def all_within(seconds):
    """Everything this thread connects and reads through this module inside the block ends within `seconds` of entering it."""
    outer = getattr(_limit, "until", None)
    until = time.monotonic() + seconds
    _limit.until = until if outer is None else min(outer, until)
    try:
        yield
    finally:
        _limit.until = outer


def _bounded(until):
    """`until`, or the end of the thread's all_within() block when that comes first."""
    limit = getattr(_limit, "until", None)
    if limit is None:
        return until
    return limit if until is None else min(until, limit)


def _take_turns(found):
    """The addresses of a name with the address families taking turns: the resolver's order within each, and the family of its first answer
    first. A family that does not answer (no route, a firewall) then does not stand in front of the other one.
    """
    families = {}
    for info in found:
        families.setdefault(info[0], []).append(info)
    queues, order = list(families.values()), []
    while queues:
        order.extend(queue.pop(0) for queue in queues)
        queues = [queue for queue in queues if queue]
    return order


def connect_within(address, timeout=socket._GLOBAL_DEFAULT_TIMEOUT, source_address=None):
    """`socket.create_connection` with one limit over every address of a name, twice the timeout, instead of one timeout each: whoever owns
    a name decides how many addresses it has. An attempt with more addresses behind it gets at most half of what is left, so addresses that
    do not answer cannot use up the limit before a live one is tried. The name is looked up once and every attempt is at an address that
    lookup gave: a second lookup could answer with other addresses, each of them then waited for in full.
    """
    host, port = address[0], address[1]
    if timeout is socket._GLOBAL_DEFAULT_TIMEOUT:
        timeout = socket.getdefaulttimeout()
    until = _bounded(None if timeout is None else time.monotonic() + 2 * timeout)
    extra = {} if source_address is None else {"source_address": source_address}
    if until is None:
        return socket.create_connection((host, port), timeout=timeout, **extra)
    found = socket.getaddrinfo(
        host, port, type=socket.SOCK_STREAM
    )  # a name that does not resolve raises here, as it did
    several = [(info[4][0], info[4][1]) for info in _take_turns(found)]
    if not several:
        raise OSError("getaddrinfo returns an empty list")
    error = None
    for n, one in enumerate(several):
        left = until - time.monotonic()
        if left <= 0:
            break
        share = left / 2 if n < len(several) - 1 else left
        wait = share if timeout is None else min(timeout, share)
        try:
            sock = socket.create_connection(one, timeout=wait, **extra)
        except OSError as e:
            error = e
            continue
        if getattr(_limit, "until", None) is not None:
            sock.settimeout(
                max(0.001, until - time.monotonic())
            )  # the TLS handshake and the request too
        elif wait != timeout:
            sock.settimeout(timeout)
        return sock
    raise error if error is not None else TimeoutError(_TOO_SLOW)


def recv_within(sock, size, until):
    """`sock.recv(size)`, giving up once `until` (time.monotonic) has passed: the read gets no more than the time that is left."""
    left = until - time.monotonic()
    if left <= 0:
        raise TimeoutError(_TOO_SLOW)
    per_read = sock.gettimeout()
    last = (
        per_read is None or left <= per_read
    )  # the deadline ends this read, not the timeout of one read
    sock.settimeout(left if last else per_read)
    try:
        return sock.recv(size)
    except socket.timeout:  # TimeoutError from Python 3.10
        if last:
            raise TimeoutError(_TOO_SLOW) from None
        raise
    finally:
        sock.settimeout(per_read)


class _PacedReader(io.RawIOBase):
    """A response's reader of its socket, with a deadline that the body pushes forward (earn)."""

    def __init__(self, sock, raw, wait, most):
        super().__init__()
        self._sock, self._raw = sock, raw
        began = time.monotonic()
        self._until = _bounded(began + wait)
        self._most = _bounded(began + max(most, wait))
        self.earning = False  # True once the headers are read

    def earn(self, count):
        if self.earning:
            self._until = min(self._most, self._until + count / ANSWER_BYTES_PER_S)

    def readable(self):
        return True

    def fileno(self):
        return self._raw.fileno()

    def readinto(self, buffer):
        left = self._until - time.monotonic()
        if left <= 0:
            raise TimeoutError(_TOO_SLOW)
        per_read = self._sock.gettimeout()
        last = per_read is None or left <= per_read
        self._sock.settimeout(left if last else per_read)
        try:
            return self._raw.readinto(buffer)
        except socket.timeout:
            if last:
                raise TimeoutError(_TOO_SLOW) from None
            raise
        finally:
            self._sock.settimeout(per_read)

    def close(self):
        if not self.closed:
            self._raw.close()
        super().close()


class _Counted:
    """What http.client reads a response through. What it reads of the body earns the answer more time, and a big read is taken in pieces,
    so the time is earned while the body arrives. A line is part of the body only when the answer is not chunked: in a chunked one, the
    lines read here are the chunk sizes and the trailers."""

    def __init__(self, fp, reader, response):
        self._fp, self._reader, self._response = fp, reader, response

    def read(self, amt=-1):
        left = None if amt is None or amt < 0 else amt
        parts = []
        while left is None or left > 0:
            part = self._fp.read1(65536 if left is None else min(left, 65536))
            if not part:
                break
            self._reader.earn(len(part))
            parts.append(part)
            if left is not None:
                left -= len(part)
        return b"".join(parts)

    def readinto(self, buffer):
        view = memoryview(buffer).cast("B")
        got = 0
        while got < len(view):
            count = self._fp.readinto1(view[got : got + 65536])
            if not count:
                break
            self._reader.earn(count)
            got += count
        return got

    def read1(self, amt=-1):
        part = self._fp.read1(amt)
        self._reader.earn(len(part))
        return part

    def readline(self, limit=-1):
        line = self._fp.readline(limit)
        if not self._response.chunked:
            self._reader.earn(len(line))
        return line

    def peek(self, amt=0):
        return self._fp.peek(amt)

    def flush(self):
        self._fp.flush()

    def fileno(self):
        return self._fp.fileno()

    def close(self):
        self._fp.close()

    @property
    def closed(self):
        return self._fp.closed


class UnreadableAnswer(ConnectionError, http.client.HTTPException):
    """An answer whose headers http.client could not read. Both bases, so a caller's handler for either one catches it;
    http.client's own RemoteDisconnected is built the same way."""


class _PacedResponse(http.client.HTTPResponse):
    def __init__(self, sock, *args, wait=ANSWER_WAIT_S, most=ANSWER_MAX_S, **kwargs):
        super().__init__(sock, *args, **kwargs)
        self._paced = _PacedReader(sock, self.fp.detach(), wait, most)
        self.fp = _Counted(io.BufferedReader(self._paced), self._paced, self)

    def begin(self):
        try:
            super().begin()
        except ValueError as exc:
            # Python 3.14.11 converts a Content-Length made of digits without counting them, and int() refuses more than 4,300.
            # Up to 3.14.10 such a header was passed over. Callers here handle network errors, not ValueError.
            raise UnreadableAnswer("the length of the answer could not be read") from exc
        self._paced.earning = True


def _paced_connection(conn_class, answer_wait, answer_max):
    """What urllib calls in place of the connection class: the same connection, connecting through connect_within and reading its answer
    through _PacedResponse."""

    def make(*args, **kwargs):
        conn = conn_class(*args, **kwargs)
        timeout = (
            conn.timeout if isinstance(conn.timeout, (int, float)) and conn.timeout > 0 else 0
        )  # or socket's default marker
        conn.response_class = functools.partial(
            _PacedResponse,
            wait=max(answer_wait or ANSWER_WAIT_S, 2 * timeout),
            most=answer_max or ANSWER_MAX_S,
        )
        conn._create_connection = connect_within
        return conn

    return make


def pace_answers(opener, answer_wait=None, answer_max=None):
    """A time limit on every connection and answer this opener makes (see ANSWER_WAIT_S), in place. Returns the opener. `answer_wait` is
    for a client whose server takes long on purpose and sends filler meanwhile, `answer_max` for one that downloads more than
    ANSWER_MAX_S allows for."""
    for handler in opener.handlers:
        if isinstance(handler, urllib.request.AbstractHTTPHandler):
            send = handler.do_open

            def do_open(conn_class, req, _send=send, **kwargs):
                return _send(_paced_connection(conn_class, answer_wait, answer_max), req, **kwargs)

            handler.do_open = do_open
    return opener


# DataHandler and CacheFTPHandler are version-dependent; look them up rather
# than assume, so this never raises on a Python that lacks one.
_LOCAL_HANDLERS = tuple(
    h
    for h in (
        getattr(urllib.request, "FileHandler", None),
        getattr(urllib.request, "FTPHandler", None),
        getattr(urllib.request, "CacheFTPHandler", None),
        getattr(urllib.request, "DataHandler", None),
    )
    if h is not None
)

_LOCAL_SCHEMES = ("file", "ftp", "data")


def strip_local_schemes(opener, answer_wait=None, answer_max=None):
    """Remove file/ftp/data support from a built opener, in place, and put time limits on it (pace_answers).

    Returns the same opener so it can wrap a build_opener() call directly:

        return strip_local_schemes(urllib.request.build_opener(...))

    Both the handler list and the dispatch table are cleared. Clearing only the
    list is not enough: `handle_open` is what `open()` actually consults, so a
    handler removed from one and left in the other stays reachable.
    """
    for cls in _LOCAL_HANDLERS:
        for h in [x for x in opener.handlers if isinstance(x, cls)]:
            opener.handlers.remove(h)
    for scheme in _LOCAL_SCHEMES:
        opener.handle_open.pop(scheme, None)
    return pace_answers(opener, answer_wait, answer_max)


class ResponseTooLarge(OSError):
    """A response body is longer than the caller will read. An OSError, so the paths that treat a failed fetch as one (every caller of these reads) handle it as one."""


def read_capped(resp, limit):
    """The body of an HTTP response, at most `limit` bytes (8.0.2).

    `resp.read()` with no size reads until the other side stops, and the timeout of a socket applies to one read at a time, so a server that keeps sending (or an
    endpoint that is somebody else's: an image registry named by a host, an identity provider, a vendor API) holds the worker and grows its memory for as long as it
    likes. A body that is longer than `limit` raises ResponseTooLarge instead of being read to the end; a shorter one is returned whole.
    """
    data = resp.read(limit + 1)
    if len(data) > limit:
        raise ResponseTooLarge("a response of more than %d bytes" % limit)
    return data
