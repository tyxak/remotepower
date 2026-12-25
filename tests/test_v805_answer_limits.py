"""8.0.5: every answer the server reads has a time limit, a slow personal destination is held back, and a host's SNMP poll has a time budget.

A socket timeout covers one read, or one attempt to connect. A server that sends a byte at a time, in the status line, the headers or the body,
or a name with many addresses that answer nothing, held the thread for as long as it liked, and the scheduled sweeps share one thread: a
personal webhook of a read-only account was enough to stop every one of them. The limits are in safe_opener (every HTTP opener goes through it,
and the raw connections too), in the handshake probes, which agents and satellites run too, and in the TLS monitor's STARTTLS. Real sockets
throughout: a fake response would not show what http.client does with a slow one.
"""
import ast
import itertools
import os
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v805-limits-'))
_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_HERE.parent / 'server' / 'cgi-bin'))

import ai_provider  # noqa: E402
import api_guard  # noqa: E402
import opnsense  # noqa: E402
import protocol_probes  # noqa: E402
import safe_opener  # noqa: E402
import snmp  # noqa: E402
import tls_monitor  # noqa: E402
from test_ip_intel import _fresh_api  # noqa: E402

GAP = 0.25


def slow_bytes(head, filler, tail):
    """`head` at once, then `filler` a byte at a time, then `tail`."""
    return [head] + [bytes([c]) for c in filler] + [tail]


#: test_v320 and test_v304 import snmp and ai_provider again and leave that copy in sys.modules, and the product imports them inside functions: while this module runs,
#: sys.modules names the copies the tests patch. `_fresh_api` points RP_DATA_DIR at a folder of its own, which the next module must not inherit.
_OWN = (ai_provider, opnsense, protocol_probes, safe_opener, snmp, tls_monitor)
_BEFORE = {}


def setUpModule():
    api_guard.save(__name__)     # api and storage under their names, and RP_DATA_DIR, which _fresh_api moves
    _BEFORE.update({m.__name__: sys.modules.get(m.__name__) for m in _OWN})
    sys.modules.update({m.__name__: m for m in _OWN})


def tearDownModule():
    for name, module in _BEFORE.items():
        if module is None:
            del sys.modules[name]
        else:
            sys.modules[name] = module
    api_guard.restore(__name__)


class _Slow:
    """A server that answers each connection with `parts`, waiting GAP before each part after the first. `tls` serves them inside TLS."""

    def __init__(self, parts, gap=GAP, tls=None, read_first=True):
        self.parts, self.gap, self.tls, self.read_first = parts, gap, tls, read_first
        self.requests = []
        self.sock = socket.socket()
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.url = '%s://127.0.0.1:%d/x' % ('https' if tls else 'http', self.port)
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._answer, args=(conn,), daemon=True).start()

    def _answer(self, conn):
        try:
            if self.tls:
                conn = self.tls.wrap_socket(conn, server_side=True)
            with conn:
                if self.read_first:
                    self.requests.append(conn.recv(65536))
                for i, part in enumerate(self.parts):
                    if i:
                        time.sleep(self.gap)
                    conn.sendall(part)
        except OSError:
            pass   # the client gave up, which is what is wanted

    def close(self):
        self.sock.close()


class _Served(unittest.TestCase):
    def server(self, parts, **kw):
        server = _Slow(parts, **kw)
        self.addCleanup(server.close)
        return server

    def limits(self, wait=1, per_second=None, most=None):
        patches = [mock.patch.object(safe_opener, 'ANSWER_WAIT_S', wait)]
        if per_second is not None:
            patches.append(mock.patch.object(safe_opener, 'ANSWER_BYTES_PER_S', per_second))
        if most is not None:
            patches.append(mock.patch.object(safe_opener, 'ANSWER_MAX_S', most))
        for p in patches:
            p.start()
            self.addCleanup(p.stop)


HEAD_DRIP = slow_bytes(b'HTTP/1.1 200 OK\r\nX-Slow: ', b'a' * 40, b'\r\nContent-Length: 2\r\n\r\nok')
STATUS_DRIP = slow_bytes(b'HTTP/1.1 ', b'200 ' + b'a' * 40, b'\r\nContent-Length: 2\r\n\r\nok')
BODY_DRIP = slow_bytes(b'HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n', b'a' * 39, b'a')
CHUNKED = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n'


class TestTheGuardedOpener(_Served):
    """The opener of webhooks, push, monitors, integrations, the image registry and the outside feeds."""

    @classmethod
    def setUpClass(cls):
        cls.api = _fresh_api()

    def fetch(self, url, timeout=1, **kw):
        opener = self.api._ssrf_safe_opener(allow_loopback=True, **kw)
        with opener.open(urllib.request.Request(url), timeout=timeout) as resp:
            return resp.status, resp.read()

    def given_up(self, parts, **kw):
        server = self.server(parts)
        began = time.monotonic()
        with self.assertRaises(OSError) as caught:
            self.fetch(server.url, **kw)
        took = time.monotonic() - began
        self.assertLess(took, 6, 'the whole answer takes over ten seconds to arrive')
        self.assertGreater(took, 1.5, 'the limit is twice the timeout, not the timeout')
        self.assertIn('too slowly', str(caught.exception))

    def test_headers_sent_a_byte_at_a_time_end_the_request(self):
        self.limits()
        self.given_up(HEAD_DRIP)

    def test_a_status_line_sent_a_byte_at_a_time_ends_the_request(self):
        self.limits()
        self.given_up(STATUS_DRIP)

    def test_a_body_sent_a_byte_at_a_time_ends_the_read(self):
        self.limits()
        self.given_up(BODY_DRIP)

    def test_padding_a_chunk_line_earns_nothing(self):
        padded = b'1;' + b'a' * 1000 + b'\r\nx\r\n'   # a byte of body in a line of a thousand, which would earn ten seconds
        self.limits(per_second=100)
        self.given_up([CHUNKED] + [padded] * 40)

    def test_the_trailers_earn_nothing(self):
        self.limits(per_second=100)
        self.given_up([CHUNKED + b'1\r\nx\r\n0\r\n'] + [b'X-T: ' + b'a' * 1000 + b'\r\n'] * 40)

    def test_a_body_that_keeps_coming_earns_the_time_it_takes(self):
        parts = [b'HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n'] + [b'b' * 250] * 8
        self.limits(per_second=100)   # 250 bytes earn 2.5 seconds, and arrive every 0.4
        self.assertEqual(self.fetch(self.server(parts, gap=0.4).url), (200, b'b' * 2000))

    def test_and_without_that_it_would_have_been_cut(self):
        parts = [b'HTTP/1.1 200 OK\r\nContent-Length: 2000\r\n\r\n'] + [b'b' * 250] * 8
        self.limits(per_second=10 ** 9)
        with self.assertRaises(OSError):
            self.fetch(self.server(parts, gap=0.4).url)

    def test_a_chunked_body_that_keeps_coming_earns_too(self):
        parts = [CHUNKED] + [b'fa\r\n' + b'b' * 250 + b'\r\n'] * 8 + [b'0\r\n\r\n']
        self.limits(per_second=100)
        self.assertEqual(self.fetch(self.server(parts, gap=0.4).url), (200, b'b' * 2000))

    def test_a_body_read_line_by_line_earns_too(self):
        parts = [b'HTTP/1.0 200 OK\r\n\r\n'] + [b'b' * 249 + b'\n'] * 8
        self.limits(per_second=100)
        opener = self.api._ssrf_safe_opener(allow_loopback=True)
        with opener.open(self.server(parts, gap=0.4).url, timeout=1) as resp:
            self.assertEqual(len(list(resp)), 8)

    def test_the_whole_answer_has_a_ceiling(self):
        parts = [b'HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n'] + [b'b' * 250] * 400   # a body that earns for ever
        self.limits(per_second=100, most=3)
        self.given_up(parts)

    def test_a_silent_server_is_still_given_up_at_the_timeout_of_one_read(self):
        self.limits(wait=30)
        server = self.server([b'HTTP/1.1 200 OK\r\n', b'never'], gap=20)
        began = time.monotonic()
        with self.assertRaises(OSError):
            self.fetch(server.url)
        self.assertLess(time.monotonic() - began, 5)

    def test_an_ordinary_answer_arrives_whole(self):
        chunked = CHUNKED + b'3\r\nabc\r\n0\r\n\r\n'
        counted = b'HTTP/1.1 200 OK\r\nContent-Length: 70000\r\nConnection: close\r\n\r\n' + b'c' * 70000
        to_the_end = b'HTTP/1.0 200 OK\r\n\r\n' + b'to the end' * 20000
        for parts, body in (([chunked], b'abc'), ([counted], b'c' * 70000), ([to_the_end], b'to the end' * 20000)):
            self.assertEqual(self.fetch(self.server(parts).url), (200, body))


class TestEveryOtherOpener(_Served):
    def test_the_shared_strip_puts_the_limit_on_too(self):
        self.limits()
        opener = safe_opener.strip_local_schemes(urllib.request.build_opener(urllib.request.ProxyHandler({})))
        server = self.server(HEAD_DRIP)
        began = time.monotonic()
        with self.assertRaises(OSError):
            opener.open(server.url, timeout=1)
        self.assertLess(time.monotonic() - began, 6)

    def test_a_client_may_ask_for_a_longer_wait(self):
        self.limits()
        opener = safe_opener.strip_local_schemes(urllib.request.build_opener(urllib.request.ProxyHandler({})), answer_wait=20)
        server = self.server(slow_bytes(b'HTTP/1.1 200 OK\r\nX-Slow: ', b'a' * 12, b'\r\nContent-Length: 2\r\n\r\nok'))
        with opener.open(server.url, timeout=1) as resp:
            self.assertEqual(resp.read(), b'ok')

    def test_the_backup_store_asks_for_more(self):
        tree = ast.parse((_HERE.parent / 'server' / 'cgi-bin' / 's3_client.py').read_text())
        asked = [{kw.arg: ast.unparse(kw.value) for kw in n.keywords} for n in ast.walk(tree)
                 if isinstance(n, ast.Call) and ast.unparse(n.func).endswith('strip_local_schemes')]
        self.assertEqual(asked, [{'answer_wait': '900', 'answer_max': '4 * 3600'}])


class TestOneLimitForEverything(_Served):
    """all_within(): a delivery to a destination of an account's own has one limit, whatever the request's timeout says."""

    def setUp(self):
        self.api = _fresh_api()

    def ends_in_time(self, url, **kw):
        opener = self.api._ssrf_safe_opener(allow_loopback=True, **kw)
        began = time.monotonic()
        with safe_opener.all_within(1), self.assertRaises(OSError):
            with opener.open(url, timeout=10) as resp:
                resp.read()
        self.assertLess(time.monotonic() - began, 3)

    def test_the_answer(self):
        self.limits(wait=30)
        self.ends_in_time(self.server(HEAD_DRIP).url)

    def test_a_server_that_says_nothing(self):
        self.ends_in_time(self.server([b'HTTP/1.1 200 OK\r\n', b'never'], gap=20).url)

    def test_a_tls_handshake_that_never_finishes(self):
        server = self.server([b'', b''], gap=20)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        self.ends_in_time('https://127.0.0.1:%d/' % server.port, ssl_ctx=ctx)


def _infos(*addresses):
    return [(socket.AF_INET6 if ':' in ip else socket.AF_INET, socket.SOCK_STREAM, 6, '', (ip, port)) for ip, port in addresses]


class TestANameWithManyAddresses(_Served):
    """The stock connect gives every address of a name the whole timeout, and the name's owner decides how many addresses there are."""

    def setUp(self):
        self.asked, self.waits = [], []
        real_getaddrinfo, self.real_connect = socket.getaddrinfo, socket.create_connection
        self.dead = [('192.0.2.%d' % i, 443) for i in range(1, 7)]
        self.names = {'many.example': _infos(*self.dead)}

        def getaddrinfo(host, port, *a, **k):
            return self.names[host] if host in self.names else real_getaddrinfo(host, port, *a, **k)

        def create_connection(address, timeout=None, **k):
            self.asked.append(address)
            self.waits.append(timeout)
            if address[0].startswith(('192.0.2.', '2001:db8:')):
                time.sleep(timeout)
                raise socket.timeout('timed out')
            return self.real_connect(address, timeout=timeout, **k)

        for name, value in (('getaddrinfo', getaddrinfo), ('create_connection', create_connection)):
            p = mock.patch.object(socket, name, value)
            p.start()
            self.addCleanup(p.stop)

    def given_up(self, attempt):
        began = time.monotonic()
        with self.assertRaises(OSError):
            attempt()
        self.assertLess(time.monotonic() - began, 1.6, 'twice the timeout for all the addresses together')
        self.assertGreaterEqual(len(self.asked), 4, 'each gets a share of it')

    def test_they_share_twice_the_timeout(self):
        self.given_up(lambda: safe_opener.connect_within(('many.example', 443), timeout=0.5))

    def test_two_addresses_are_each_waited_for_as_long_as_one_was(self):
        """The limit of a name is twice the timeout, so a name with two addresses, the usual case, loses nothing against the stock connect."""
        self.names['two.example'] = _infos(('192.0.2.1', 443), ('192.0.2.2', 443))
        for name, connect in (('the guarded connect', lambda: safe_opener.connect_within(('two.example', 443), timeout=0.4)),
                              ('the handshake probes', lambda: protocol_probes._connect('two.example', 443, 0.4, None))):
            with self.subTest(name):
                del self.waits[:]
                with self.assertRaises(OSError):
                    connect()
                self.assertEqual(len(self.waits), 2)
                self.assertGreater(min(self.waits), 0.35)

    def test_through_the_guarded_opener(self):
        opener = _fresh_api()._ssrf_safe_opener(allow_loopback=False)
        self.given_up(lambda: opener.open('http://many.example:443/', timeout=0.5))

    def test_through_the_handshake_probes(self):
        began = time.monotonic()
        try:
            ok = protocol_probes.smtp_probe('many.example', 443, timeout=0.5)[0]
        except OSError:
            ok = False
        self.assertFalse(ok)
        self.assertLess(time.monotonic() - began, 1.6)
        self.assertGreaterEqual(len(self.asked), 4)

    def bounded(self, attempt, most):
        del self.asked[:]
        began = time.monotonic()
        got = attempt()
        self.assertLess(time.monotonic() - began, most)
        self.assertGreaterEqual(len(self.asked), 4, got)
        return got

    def test_through_the_other_connects_of_the_server(self):
        api = _fresh_api()

        def gui_port():
            with self.assertRaises(opnsense.OPNsenseError):
                opnsense._probe('many.example:443', timeout=0.5)

        self.bounded(gui_port, 1.6)
        self.assertEqual(self.bounded(lambda: api._db_health_probe('many.example', 443, 'postgres', timeout=0.5), 1.6),
                         (False, 'unreachable'))
        self.assertFalse(self.bounded(lambda: api._tcp_reach_ping('many.example', timeout=0.5, ports=(443,)), 2.0))
        got = self.bounded(lambda: api._run_one_monitor_check('tcp', 'many.example:443', 'gui', {}), 7.5)
        self.assertEqual((got['ok'], got['detail']), (False, 'closed'))

    def test_a_name_is_looked_up_once_so_a_changed_answer_cannot_add_waits(self):
        server = self.server([b'hello'], read_first=False)
        answers, looked, outer = [_infos(('127.0.0.1', server.port)), _infos(*self.dead)], [], socket.getaddrinfo

        def changing(host, port, *a, **k):
            if host != 'flip.example':
                return outer(host, port, *a, **k)
            looked.append(host)
            return answers[min(len(looked), len(answers)) - 1]

        with mock.patch.object(socket, 'getaddrinfo', changing):
            sock = safe_opener.connect_within(('flip.example', server.port), timeout=0.5)
        self.addCleanup(sock.close)
        self.assertEqual((looked, self.asked), (['flip.example'], [('127.0.0.1', server.port)]))

    def test_a_name_that_does_not_resolve_is_not_tried_again(self):
        def failing(host, port, *a, **k):
            raise socket.gaierror(-2, 'Name or service not known')

        with mock.patch.object(socket, 'getaddrinfo', failing):
            with self.assertRaises(socket.gaierror):
                safe_opener.connect_within(('nowhere.example', 443), timeout=0.5)
        self.assertEqual(self.asked, [], 'no connect, so no second lookup that could answer with addresses')

    def test_a_dead_first_address_leaves_the_next_one_its_try(self):
        server = self.server([b'hello'], read_first=False)
        self.names['two.example'] = _infos(('192.0.2.1', server.port), ('127.0.0.1', server.port))
        sock = safe_opener.connect_within(('two.example', server.port), timeout=0.5)
        self.addCleanup(sock.close)
        self.assertEqual(sock.recv(5), b'hello')
        self.assertEqual(sock.gettimeout(), 0.5)

    def live_after_two_dead(self):
        server = self.server([b'hello'], read_first=False)
        self.names['three.example'] = _infos(('192.0.2.1', server.port), ('192.0.2.2', server.port), ('127.0.0.1', server.port))
        return server.port

    def test_two_dead_addresses_leave_the_third_its_try(self):
        port = self.live_after_two_dead()
        sock = safe_opener.connect_within(('three.example', port), timeout=0.5)
        self.addCleanup(sock.close)
        self.assertEqual(sock.recv(5), b'hello')

    def test_and_inside_a_limit_over_everything(self):
        port = self.live_after_two_dead()
        with safe_opener.all_within(1.0):
            sock = safe_opener.connect_within(('three.example', port), timeout=5)
            self.addCleanup(sock.close)
            self.assertEqual(sock.recv(5), b'hello')

    def test_and_through_the_handshake_probes(self):
        server = self.server([b'220 mail.example ESMTP\r\n', b'250 ok\r\n', b'221 bye\r\n'], read_first=False, gap=0.05)
        self.names['mx.example'] = _infos(('192.0.2.1', server.port), ('192.0.2.2', server.port), ('127.0.0.1', server.port))
        ok, said = protocol_probes.smtp_probe('mx.example', server.port, timeout=0.5)[:2]
        self.assertTrue(ok, said)

    def test_a_family_that_does_not_answer_does_not_stand_in_front_of_the_other(self):
        server = self.server([b'hello'], read_first=False)
        dead6 = [('2001:db8::%d' % i, server.port) for i in (1, 2)]
        self.names['dual.example'] = _infos(*dead6, ('127.0.0.1', server.port))
        sock = safe_opener.connect_within(('dual.example', server.port), timeout=0.5)
        self.addCleanup(sock.close)
        self.assertEqual(self.asked, [dead6[0], ('127.0.0.1', server.port)], 'the families take turns')
        del self.asked[:]
        probe = protocol_probes._connect('dual.example', server.port, 0.5, None)
        self.addCleanup(probe.close)
        self.assertEqual(self.asked, [dead6[0], ('127.0.0.1', server.port)])


@unittest.skipUnless(shutil.which('openssl'), 'needs openssl to make a certificate')
class TestOverTls(_Served):
    @classmethod
    def setUpClass(cls):
        cls.api = _fresh_api()
        tmp = Path(tempfile.mkdtemp(prefix='rp-v805-tls-'))
        cls.addClassCleanup(shutil.rmtree, tmp, True)
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(tmp / 'key'), '-out', str(tmp / 'crt'),
                        '-days', '1', '-subj', '/CN=127.0.0.1'], check=True, capture_output=True)
        cls.serving = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        cls.serving.load_cert_chain(str(tmp / 'crt'), str(tmp / 'key'))
        cls.trusting = ssl.create_default_context()
        cls.trusting.check_hostname = False
        cls.trusting.verify_mode = ssl.CERT_NONE

    def test_a_quick_answer_arrives_and_a_slow_one_ends(self):
        self.limits()
        opener = self.api._ssrf_safe_opener(allow_loopback=True, ssl_ctx=self.trusting)
        quick = self.server([b'HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello'], tls=self.serving)
        with opener.open(quick.url, timeout=2) as resp:
            self.assertEqual(resp.read(), b'hello')
        slow = self.server(HEAD_DRIP, tls=self.serving)
        began = time.monotonic()
        with self.assertRaises(OSError):
            opener.open(slow.url, timeout=1)
        self.assertLess(time.monotonic() - began, 6)


class TestTheHandshakeProbes(_Served):
    """The smtp, imap, ssh and ntp monitors; agents and satellites run a generated copy (test_v800_client_protocol_probes holds it)."""

    def setUp(self):
        p = mock.patch.object(protocol_probes, '_CONVERSATION_S', 1)
        p.start()
        self.addCleanup(p.stop)

    def quickly(self, probe, parts):
        server = self.server(parts, read_first=False)
        began = time.monotonic()
        try:
            ok, _detail = probe('127.0.0.1', server.port, timeout=1)
        except OSError:
            ok = False
        self.assertFalse(ok)
        self.assertLess(time.monotonic() - began, 6, 'the line takes over ten seconds to arrive')

    def test_an_smtp_greeting_sent_a_byte_at_a_time(self):
        self.quickly(protocol_probes.smtp_probe, slow_bytes(b'220 ', b'a' * 48, b'\r\n'))

    def test_an_imap_greeting_sent_a_byte_at_a_time(self):
        self.quickly(protocol_probes.imap_probe, slow_bytes(b'* OK ', b'a' * 48, b'\r\n'))

    def test_an_ssh_banner_sent_a_byte_at_a_time(self):
        self.quickly(protocol_probes.ssh_banner_probe, slow_bytes(b'SSH-2.0-', b'a' * 48, b'\r\n'))


class TestTheWebsocketHandshake(_Served):
    def test_headers_sent_a_byte_at_a_time_end_it(self):
        self.limits(wait=1)
        server = self.server(slow_bytes(b'HTTP/1.1 101 Switching Protocols\r\nX-Slow: ', b'a' * 40, b'\r\n\r\n'))
        began = time.monotonic()
        with self.assertRaises(TimeoutError) as caught:
            ai_provider._ws_rpc(server.url.replace('http://', 'ws://'), ['{}'], timeout=2, allow_loopback=True)
        self.assertIn('too slowly', str(caught.exception))
        self.assertLess(time.monotonic() - began, 4, 'the ten seconds the headers take are not waited out')


class TestTheStarttlsReply(unittest.TestCase):
    def test_a_reply_sent_a_byte_at_a_time_ends(self):
        ours, theirs = socket.socketpair()
        self.addCleanup(ours.close)
        self.addCleanup(theirs.close)
        ours.settimeout(1)

        def drip():
            try:
                for _ in range(60):
                    theirs.sendall(b'a')
                    time.sleep(GAP)
            except OSError:
                pass

        threading.Thread(target=drip, daemon=True).start()
        with mock.patch.object(safe_opener, 'ANSWER_WAIT_S', 1):
            began = time.monotonic()
            with self.assertRaises(OSError):
                tls_monitor._read_until(ours, b'\r\n')
        self.assertLess(time.monotonic() - began, 5)


def _call(api, handler, *args, body=None):
    """What a handler answered to a POST."""
    api._RCTX.environ = {'REQUEST_METHOD': 'POST'}
    try:
        with mock.patch.object(api, '_read_valid', lambda model: body or {}), mock.patch.object(api, 'get_json_obj', lambda: body or {}):
            handler(*args)
    except api.HTTPError as e:
        return e.body
    finally:
        api._RCTX.environ = None
    raise AssertionError('the handler answered nothing')


class TestTheOtherBoundedFetches(_Served):
    def test_the_images_of_one_run_are_looked_up_within_the_run(self):
        api = _fresh_api()
        left = []

        def digest(*a, **k):
            limit = safe_opener._limit.until
            left.append(None if limit is None else limit - time.monotonic())
            time.sleep(1)
            return 'sha256:' + 'a' * 64

        fleet = {ref: {'image': ref.split(':')[0], 'tag': 'latest', 'devices': ['d1'], 'local_digests': set()}
                 for ref in ('nginx:latest', 'redis:latest')}
        with mock.patch.object(api.image_registry_mod, 'remote_digest', digest):
            api._scan_images(sorted(fleet), fleet, {'webhook_block_local': False}, force=True)
        self.assertEqual(len(left), 2)
        self.assertNotIn(None, left)
        self.assertLessEqual(left[0], 30, 'a run that was asked for has 30 seconds')
        self.assertGreater(left[0] - left[1], 0.9, 'for all its images together: the second has what the first left')

    def test_an_intelligence_provider_has_one_limit_for_its_answer(self):
        api = _fresh_api()
        server = self.server(HEAD_DRIP)
        send = api.ip_intel_handlers_mod._ip_intel_http_send
        began = time.monotonic()
        with mock.patch.dict(send.__globals__, {'ANSWER_WITHIN_S': 1}), mock.patch.object(api, '_ip_class_blocked', lambda *a, **k: False):
            status, data = send({'url': server.url, 'method': 'GET', 'timeout': 1})
        self.assertLess(time.monotonic() - began, 5, 'three timeouts of the request, not the ten seconds the answer takes')
        self.assertEqual(status, 0)
        self.assertEqual(len(server.requests), 1)


class _Personal(unittest.TestCase):
    """Small budgets: more than half a second of slow time, or (in one test) of all time, holds an account."""

    ACCOUNTS = ('bob',)

    @classmethod
    def setUpClass(cls):
        cls.api = _fresh_api()

    def setUp(self):
        api = self.api
        api._PERSONAL_SPENT.clear()
        self.addCleanup(api._PERSONAL_SPENT.clear)
        users = api.load(api.USERS_FILE) or {}
        for name in ('bob', 'eve', 'fay', 'gil', 'hal'):
            users[name] = {'password_hash': 'x', 'role': 'viewer'}
        api.save(api.USERS_FILE, users)
        api.save(api.DEVICES_FILE, {'d1': {'name': 'web01', 'hostname': 'web01', 'monitored': True}})
        self.subscribe(*self.ACCOUNTS)
        api.save(api.WEBHOOK_LOG_FILE, {})
        self.patch(PERSONAL_PROMPT_S=0.1, PERSONAL_SLOW_S=0.5)
        self.sent, self.left, self.takes = [], {}, {}

    def patch(self, **values):
        for name, value in values.items():
            p = mock.patch.object(self.api, name, value)
            p.start()
            self.addCleanup(p.stop)

    def subscribe(self, *accounts):
        self.api.save(self.api.USER_NOTIFY_FILE, {u: {'enabled': True, 'webhook_url': 'https://hooks.example.org/' + u, 'events': []}
                                                  for u in accounts})

    def dispatch(self, event, dest, *a, **k):
        who = dest['id'].split(':', 1)[1]
        self.sent.append(who)
        limit = safe_opener._limit.until
        self.left[who] = None if limit is None else limit - time.monotonic()
        time.sleep(self.takes.get(who, 0))

    def alert(self):
        with mock.patch.object(self.api, '_dispatch_one_webhook', self.dispatch):
            self.api._deliver_user_notifications('device_offline', {'device_id': 'd1', 'name': 'web01'}, 'web01 is offline', {})

    def record(self, name='bob', kind='account'):
        return self.api._PERSONAL_SPENT.get((kind, name))

    def held_lines(self):
        return [e for e in (self.api.load(self.api.WEBHOOK_LOG_FILE) or {}).get('entries', []) if e.get('status') == 'suppressed']


class TestAPersonalDestinationThatIsSlow(_Personal):
    """An account's own address may keep the alerting thread waiting only so long, however it spreads it over deliveries."""

    def test_one_slow_delivery_holds_the_account_until_the_hold_is_over(self):
        api = self.api
        self.takes = {'bob': 0.7}
        self.alert()
        self.alert()
        self.alert()
        self.assertEqual(self.sent, ['bob'])
        spent = self.record()
        self.assertEqual(spent.holds, 1)
        self.assertAlmostEqual(spent.until - time.monotonic(), api.PERSONAL_HOLD_S, delta=30)
        spent.until = time.monotonic() - 1   # the hold is over
        self.alert()
        self.assertEqual(len(self.sent), 2)
        self.assertEqual(spent.holds, 2)
        self.assertGreater(spent.until - time.monotonic(), 1.5 * api.PERSONAL_HOLD_S, 'longer the second time in a row')
        lines = self.held_lines()
        self.assertEqual(len(lines), 2, 'one line for each hold, none for what was not sent')
        self.assertIn('account bob', lines[0].get('detail', ''))

    def test_a_destination_that_is_only_a_little_slow_is_held_after_a_few(self):
        self.takes = {'bob': 0.36}
        self.patch(PERSONAL_SLOW_S=1.0)
        for _ in range(8):
            self.alert()
        self.assertEqual(len(self.sent), 4, '0.26 s counts each time, against 1 s in all')

    def test_prompt_deliveries_are_never_held_however_many_there_are(self):
        self.takes = {'bob': 0.2}
        self.patch(PERSONAL_PROMPT_S=1, PERSONAL_SLOW_S=0.3)   # none of them is slow
        for _ in range(8):
            self.alert()
        self.assertEqual((len(self.sent), self.record().holds), (8, 0))

    def test_quick_deliveries_are_never_held(self):
        for _ in range(5):
            self.alert()
        self.assertEqual(len(self.sent), 5)
        self.assertEqual(self.record().holds, 0)
        self.assertEqual(self.record().by, {}, 'and none of their time is slow time')

    def test_one_delivery_has_a_limit_of_its_own(self):
        self.alert()
        self.assertLessEqual(self.left['bob'], self.api.PERSONAL_DELIVERY_S)
        self.assertGreater(self.left['bob'], self.api.PERSONAL_DELIVERY_S - 1)

    def test_the_budget_comes_back_with_time(self):
        api = self.api
        spent = api._Spent(time.monotonic() - api.PERSONAL_WINDOW_S)
        spent.by = {'bob': 0.45}
        api._PERSONAL_SPENT[('account', 'bob')] = spent
        self.takes = {'bob': 0.3}
        self.alert()
        self.assertLess(spent.by['bob'], 0.25)
        self.assertEqual(spent.holds, 0)

    def test_a_quiet_window_after_a_hold_makes_the_next_one_short_again(self):
        api = self.api
        long_ago = time.monotonic() - api.PERSONAL_WINDOW_S - 1
        spent = api._Spent(long_ago)
        spent.until = long_ago
        spent.holds = 3
        api._PERSONAL_SPENT[('account', 'bob')] = spent
        self.takes = {'bob': 0.7}
        self.alert()
        self.assertEqual(spent.holds, 1)
        self.assertAlmostEqual(spent.until - time.monotonic(), api.PERSONAL_HOLD_S, delta=30)

    def test_the_hold_grows_to_a_day_and_no_further(self):
        api = self.api
        spent = api._Spent(time.monotonic())
        spent.holds = 40
        spent.until = time.monotonic() - 1   # the hold has just ended
        api._PERSONAL_SPENT[('account', 'bob')] = spent
        self.takes = {'bob': 0.7}
        self.alert()
        self.assertAlmostEqual(spent.until - time.monotonic(), api.PERSONAL_HOLD_MAX_S, delta=30)

    def test_entries_that_say_nothing_are_forgotten(self):
        api = self.api
        now = time.monotonic()
        longer_ago = now - api.PERSONAL_WINDOW_S - 1
        idle, held = api._Spent(longer_ago), api._Spent(longer_ago)
        idle.until = longer_ago
        held.until, held.holds = now + 600, 1
        api._PERSONAL_SPENT.update({('account', 'eve'): idle, ('account', 'fay'): held})
        self.patch(_personal_swept=longer_ago)
        self.alert()
        self.assertEqual(sorted(name for _kind, name in api._PERSONAL_SPENT), ['bob', 'fay'])

    def test_a_delivery_that_ends_while_held_does_not_lengthen_the_hold(self):
        spent = self.api._Spent(0.0)
        hold, _used = spent.add('bob', 5.0, now=5.0, accounts=1)
        self.assertTrue(hold)
        until = spent.until
        self.assertEqual(spent.add('bob', 5.0, now=6.0, accounts=1), (0, 0.0))
        self.assertEqual((spent.holds, spent.until), (1, until))

    def test_an_assignment_notice_to_a_held_account_is_not_sent(self):
        api = self.api
        spent = api._Spent(time.monotonic())
        spent.until, spent.holds, spent.held = time.monotonic() + 600, 1, frozenset({'bob'})
        api._PERSONAL_SPENT[('account', 'bob')] = spent
        with mock.patch.object(api, '_dispatch_one_webhook', self.dispatch):
            api._notify_assignee('bob', 'alice', {'id': 'a1', 'title': 'disk full', 'device_name': 'web01'})
            self.assertEqual(self.sent, [])
            api._PERSONAL_SPENT.clear()
            api._notify_assignee('bob', 'alice', {'id': 'a1', 'title': 'disk full', 'device_name': 'web01'})
        self.assertEqual(self.sent, ['bob'])


class TestTheAccountsOfATenant(_Personal):
    def setUp(self):
        super().setUp()
        self.patch(_tenancy_enforced=lambda: True, _user_tenant=lambda u: 'acme', _account_may_see=lambda *a, **k: True,
                   PERSONAL_SLOW_S=0.3, PERSONAL_DELIVERY_S=8, PERSONAL_SUSPECT_S=0.6,
                   PERSONAL_TENANT_ACCOUNTS=2.5)   # the third account that uses its own up takes the tenant over

    def test_one_account_cannot_use_up_its_tenant(self):
        self.subscribe('bob', 'eve')
        self.takes = {'bob': 1.5}   # far over its own budget, and over the tenant's if all of it counted
        self.alert()
        self.alert()
        self.assertEqual(self.sent, ['bob', 'eve', 'eve'])
        self.assertEqual(self.record('acme', 'tenant').holds, 0)

    def test_accounts_that_use_it_up_together_are_held_and_no_other(self):
        self.subscribe('bob', 'eve', 'fay', 'gil', 'hal')
        self.takes = {'bob': 0.5, 'eve': 0.5, 'fay': 0.5, 'hal': 0.2}
        self.alert()
        self.assertEqual(self.sent, ['bob', 'eve', 'fay', 'gil', 'hal'])
        tenant = self.record('acme', 'tenant')
        self.assertEqual(tenant.holds, 1)
        self.assertEqual(tenant.held, frozenset({'bob', 'eve', 'fay'}), 'hal was over the prompt time, short of the short limit')
        self.assertGreater(self.left['fay'], 7, 'the delivery that began the hold had the ordinary limit')
        self.assertLessEqual(self.left['gil'], 0.6, 'after it, an account that was not slow has the short one')
        self.takes['gil'] = 0.6      # it runs into the short limit
        self.alert()
        self.assertEqual(self.sent[5:], ['gil', 'hal'], 'one delivery over the prompt time does not silence an account for the whole hold')
        self.assertEqual(tenant.held, frozenset({'bob', 'eve', 'fay', 'gil'}))
        self.assertTrue(any('the accounts of tenant acme' in line.get('detail', '') for line in self.held_lines()))

    def test_without_tenant_isolation_one_account_does_not_hold_another(self):
        self.patch(_tenancy_enforced=lambda: False)
        self.subscribe('bob', 'eve')
        self.takes = {'bob': 0.7}
        self.alert()
        self.alert()
        self.assertEqual(self.sent, ['bob', 'eve', 'eve'])
        self.assertIsNone(self.record('default', 'tenant'))


class TestARealDeliveryToASlowServer(_Personal):
    def test_it_ends_at_the_limit_of_one_delivery(self):
        server = _Slow(HEAD_DRIP)
        self.addCleanup(server.close)
        api = self.api
        api.save(api.USER_NOTIFY_FILE, {'bob': {'enabled': True, 'webhook_url': server.url, 'events': []}})
        self.patch(PERSONAL_DELIVERY_S=1, _ip_class_blocked=lambda *a, **k: False, _url_targets_local_or_meta=lambda *a, **k: False)
        began = time.monotonic()
        api._deliver_user_notifications('device_offline', {'device_id': 'd1', 'name': 'web01'}, 'web01 is offline', {})
        self.assertLess(time.monotonic() - began, 4)
        self.assertEqual(len(server.requests), 1, 'the control: it was sent')


class TestSlowPushEndpoints(_Personal):
    ACCOUNTS = ()

    def setUp(self):
        super().setUp()
        self.patch(_webpush_cfg=lambda: (True, 'pem', 'pub', 'mailto:a@example.org'), _url_targets_local_or_meta=lambda *a, **k: False,
                   _subscription_refused=lambda *a, **k: '')
        api = self.api
        api.save(api.PUSH_SUBS_FILE, {'bob': [{'endpoint': 'https://push.example.org/%d' % i, 'keys': {'p256dh': 'k', 'auth': 'a'}}
                                             for i in range(3)]})
        import webpush
        self.pushed, self.slow = [], 0

        def send(sub, *a, **k):
            self.pushed.append(sub['endpoint'])
            time.sleep(self.slow)
            return 201

        p = mock.patch.object(webpush, 'send', send)
        p.start()
        self.addCleanup(p.stop)

    def test_nothing_more_goes_out_after_a_slow_endpoint(self):
        self.slow = 0.7
        self.api._webpush_send_all('title', 'body')
        self.api._webpush_send_all('title', 'body')
        self.assertEqual(self.pushed, ['https://push.example.org/0'])

    def test_the_time_the_address_check_takes_counts_too(self):
        def slow_lookup(*a, **k):
            time.sleep(0.7)
            return False

        with mock.patch.object(self.api, '_url_targets_local_or_meta', slow_lookup):
            self.api._webpush_send_all('title', 'body')
        self.assertEqual(self.pushed, ['https://push.example.org/0'])
        self.assertEqual(self.record().holds, 1)

    def test_quick_endpoints_all_get_it(self):
        self.assertEqual(self.api._webpush_send_all('title', 'body'), 3)

    def test_the_test_button_has_the_same_limits(self):
        api = self.api
        self.slow = 0.7
        with mock.patch.object(api, 'require_auth', lambda *a, **k: 'bob'):
            first = _call(api, api.handle_push_test)
            again = _call(api, api.handle_push_test)
        self.assertEqual(self.pushed, ['https://push.example.org/0'])
        self.assertEqual((first['sent'], first['paused']), (1, True))
        self.assertEqual((again['sent'], again['paused']), (0, True))

    def test_the_newest_subscriptions_are_the_ones_kept(self):
        api = self.api
        with mock.patch.object(api, 'require_auth', lambda *a, **k: 'bob'):
            for i in range(3, 12):
                _call(api, api.handle_push_subscribe,
                      body={'subscription': {'endpoint': 'https://push.example.org/%d' % i, 'keys': {'p256dh': 'k', 'auth': 'a'}}})
        kept = [s['endpoint'].rsplit('/', 1)[1] for s in api.load(api.PUSH_SUBS_FILE)['bob']]
        self.assertEqual(kept, [str(i) for i in range(2, 12)])


class _SlowAgent:
    """A UDP server that answers anything after GAP, as an SNMP agent that takes its time. `answers` bounds how many it gives."""

    def __init__(self, answers=10 ** 6):
        self.answers = answers
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(('127.0.0.1', 0))
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                _, addr = self.sock.recvfrom(65536)
                if self.answers > 0:
                    self.answers -= 1
                    time.sleep(GAP)
                    self.sock.sendto(b'x', addr)
            except OSError:
                return

    def close(self):
        self.sock.close()


class TestAWalkOfASlowHost(unittest.TestCase):
    """Each request has its own timeout, but a walk is hundreds of requests."""

    ROOT = '1.3.6.1.2.1.1'

    def setUp(self):
        steps = itertools.count(1)
        p = mock.patch.object(snmp, '_parse_response', lambda buf, rid: {'%s.%d' % (self.ROOT, next(steps)): 1})
        p.start()
        self.addCleanup(p.stop)
        self.agent = self.answering()

    def answering(self, answers=10 ** 6):
        agent = _SlowAgent(answers)
        self.addCleanup(agent.close)
        return agent

    def walk(self, **kw):
        kw.setdefault('timeout', 2.0)
        return snmp.snmp_walk('127.0.0.1', 'public', self.ROOT, port=self.agent.port, **kw)

    def cut(self, seconds, **kw):
        began = time.monotonic()
        with self.assertRaises(snmp.SnmpBudgetSpent) as caught, snmp.host_budget(seconds):
            self.walk(**kw)
        return time.monotonic() - began, caught.exception.partial

    def test_a_walk_past_the_time_says_so_with_what_it_read(self):
        took, partial = self.cut(1.0, max_results=40)
        self.assertLess(took, 4)
        self.assertTrue(1 <= len(partial) < 8, partial)

    def test_a_walk_without_retries_says_it_was_cut(self):
        # one try for each step: the request that the time cuts short must not read as the host refusing, or the part is taken for the whole
        _took, partial = self.cut(1.0, max_results=40, retries=0)
        self.assertTrue(1 <= len(partial) < 8, partial)

    def test_a_slow_host_inside_its_time_is_read_whole(self):
        with snmp.host_budget(30):
            self.assertEqual(len(self.walk(max_results=8)), 8)

    def test_without_a_budget_it_goes_on_to_the_end(self):
        self.assertEqual(len(self.walk(max_results=8)), 8)

    def test_nothing_is_asked_once_the_time_is_gone(self):
        with snmp.host_budget(0):
            with self.assertRaises(snmp.SnmpBudgetSpent):
                snmp.snmp_get('127.0.0.1', 'public', self.ROOT, port=self.agent.port)
            with self.assertRaises(snmp.SnmpBudgetSpent):
                self.walk()
            with self.assertRaises(snmp.SnmpBudgetSpent):
                snmp._v3_exchange('127.0.0.1', self.agent.port, b'x', 2.0, 0)

    def test_an_inner_budget_cannot_stretch_an_outer_one(self):
        with snmp.host_budget(0):
            with snmp.host_budget(60):
                with self.assertRaises(snmp.SnmpBudgetSpent):
                    snmp.snmp_get('127.0.0.1', 'public', self.ROOT, port=self.agent.port)

    def test_a_walk_that_must_be_whole_says_when_the_host_stopped(self):
        self.agent = self.answering(3)
        self.assertEqual(len(self.walk(max_results=8, timeout=0.6, retries=0)), 3)
        self.agent = self.answering(3)
        with self.assertRaises(snmp.SnmpError):
            self.walk(max_results=8, timeout=0.6, retries=0, whole=True)

    def test_every_request_to_a_host_is_inside_a_budget(self):
        cgi = _HERE.parent / 'server' / 'cgi-bin'
        calls, outside = [], []

        def visit(node, path, function, inside):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                function, inside = node.name, False
            if isinstance(node, ast.With):
                inside = inside or any(getattr(getattr(i.context_expr, 'func', None), 'attr', '') == 'host_budget' for i in node.items)
            if isinstance(node, ast.Call):
                f = node.func
                asks = (isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id in ('snmp', 'snmp_mod', '_snmp_mod')
                        and (f.attr.startswith('poll_') or f.attr in ('snmp_get', 'snmp_walk')))
                if asks or (isinstance(f, ast.Name) and f.id == '_snmp_collect_within'):
                    calls.append((path.name, function))
                    if not inside and function not in ('_snmp_collect_within', 'extra'):
                        outside.append((path.name, function, node.lineno))
            for child in ast.iter_child_nodes(node):
                visit(child, path, function, inside)

        for path in sorted(cgi.glob('*.py')):
            if path.name != 'snmp.py':
                visit(ast.parse(path.read_text()), path, '', False)
        self.assertGreater(len(calls), 12, calls)
        self.assertEqual(outside, [])


def _get(api, handler, *args):
    """What a handler answered to a GET."""
    api._RCTX.environ = {'REQUEST_METHOD': 'GET'}
    try:
        handler(*args)
    except api.HTTPError as e:
        return e.body
    finally:
        api._RCTX.environ = None
    raise AssertionError('the handler answered nothing')


def _spent(*_a, **_k):
    raise snmp.SnmpBudgetSpent()


class TestARequestTheBudgetCutShort(unittest.TestCase):
    """A request that the host's budget cut off got no answer because nothing waited any longer. That is not the host refusing: the section
    it belongs to is kept from the poll before instead of being read as empty."""

    def silent(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(sock.close)
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]

    def asks(self, port, timeout):
        oid = '1.3.6.1.2.1.1'
        return (('get', lambda: snmp.snmp_get('127.0.0.1', 'public', [oid + '.1.0'], port=port, timeout=timeout, retries=0)),
                ('walk', lambda: snmp.snmp_walk('127.0.0.1', 'public', oid, port=port, timeout=timeout, retries=0)),
                ('v3', lambda: snmp._v3_exchange('127.0.0.1', port, b'x', timeout, 0)))

    def test_every_request_says_the_budget_ran_out(self):
        for name, ask in self.asks(self.silent(), 5):
            with self.subTest(name), snmp.host_budget(0.2), self.assertRaises(snmp.SnmpBudgetSpent):
                ask()

    def test_and_a_silent_host_with_time_left_has_failed_itself(self):
        for name, ask in self.asks(self.silent(), 0.2):
            with self.subTest(name), snmp.host_budget(30), self.assertRaises(snmp.SnmpError):
                ask()


class TestAHostThatAnswersTooSlowlyToBeReadWhole(unittest.TestCase):
    """What the time ran out before keeps the figures of the poll before, and is not measured again from them; a table that was cut short is
    not the whole of it: no alarm, no zero rates."""

    DEV = {'name': 'sw1', 'ip': '192.0.2.9', 'agentless': True, 'monitored': True,
           'snmp': {'enabled': True, 'community': 'public', 'port': 161, 'if_history': True}}
    ROWS = [{'descr': '/', 'size_bytes': 100, 'used_bytes': 40, 'used_pct': 40}]

    def setUp(self):
        self.api = api = _fresh_api()
        api.save(api.DEVICES_FILE, {'sw1': dict(self.DEV)})
        self.events = []
        p = mock.patch.object(api, 'fire_webhook', lambda event, payload=None, **k: self.events.append(event))
        p.start()
        self.addCleanup(p.stop)

    def patch_snmp(self, **values):
        for name, value in values.items():
            p = mock.patch.object(snmp, name, value)
            p.start()
            self.addCleanup(p.stop)

    def host_answers(self, storage=None):
        """A host that answers each section of the poll, `storage` being how it answers that one. Returns the sections asked after it."""
        later = []
        self.patch_snmp(poll_system=lambda *a, **k: {'sysName': 'sw1', 'sysObjectID': '1.3.6.1.4.1.8072.3.2.10'},
                        poll_processors=lambda *a, **k: [{'index': 1, 'load_pct': 7}],
                        poll_hr_storage=storage or (lambda *a, **k: list(self.ROWS)),
                        poll_ucd_snmp=lambda *a, **k: later.append('ucd') or {},
                        poll_synology=lambda *a, **k: later.append('synology') or {})
        return later

    def poll(self):
        api = self.api
        api._do_snmp_poll('sw1', self.DEV)
        api._invalidate_load_cache(api.SNMP_DATA_FILE)
        return api.load(api.SNMP_DATA_FILE)['sw1']

    def state(self):
        api = self.api
        api._invalidate_load_cache(api.DEVICES_FILE)
        return api.load(api.DEVICES_FILE)['sw1'].get('metric_state')

    def table(self, fail=None, error=None):
        """snmp_walk for a switch with one port, `fail` being the column that raises `error`."""
        values = {'2': 'eth0', '3': 6, '4': 1500, '5': 10 ** 9, '6': 'aa', '7': 1, '8': 1, '10': 1000, '14': 7, '16': 2000, '20': 3}

        def walk(host, community, oid, whole=False, **kw):
            column = oid.rsplit('.', 1)[1]
            if fail == column:
                if whole or isinstance(error, snmp.SnmpBudgetSpent):
                    raise error
                return {}   # like the real walk: a table that need not be whole comes back short
            return {oid + '.1': values[column]}
        return walk

    def port_history(self):
        api = self.api
        api.save(api.SNMP_IF_STATE_FILE, {})
        api.run_snmp_if_history_if_due()
        return (api.load(api.SNMP_IF_HIST_FILE) or {}).get('sw1') or {}

    def test_the_port_history_records_a_whole_read(self):
        self.patch_snmp(snmp_walk=self.table())
        self.assertEqual(list(self.port_history()), ['eth0'])

    def test_and_nothing_when_a_column_it_needs_is_cut(self):
        for error in (snmp.SnmpBudgetSpent(), snmp.SnmpError('timeout')):
            with self.subTest(error=type(error).__name__):
                self.patch_snmp(snmp_walk=self.table(fail='8', error=error))   # ifOperStatus: without it the port reads as down
                self.assertEqual(self.port_history(), {})
                self.assertEqual(self.events, [])

    def test_the_time_running_out_after_what_the_history_needs_still_records_it(self):
        self.patch_snmp(snmp_walk=self.table())
        self.assertEqual(list(self.port_history()), ['eth0'])
        self.patch_snmp(snmp_walk=self.table(fail='5', error=snmp.SnmpBudgetSpent()))   # ifSpeed, read after the link state and the counters
        h = self.port_history()['eth0']
        self.assertEqual(len(h['samples']), 2)
        self.assertEqual((h['speed_bps'], h['samples'][-1]['in_errors'], h['samples'][-1]['out_errors']), (10 ** 9, 7, 3),
                         'what was not read this time keeps what was read before')
        self.assertEqual((h['oper'], h['samples'][-1]['in_octets']), ('up', 1000), 'and what the history runs on was read')

    def test_what_the_history_runs_on_is_asked_for_first(self):
        asked, walk = [], self.table()

        def recorded(host, community, oid, **kw):
            asked.append(oid.rsplit('.', 1)[1])
            return walk(host, community, oid, **kw)

        self.patch_snmp(snmp_walk=recorded)
        snmp.poll_interfaces('192.0.2.9', 'public', whole=True)
        self.assertEqual((set(asked[:5]), asked[5]), ({'2', '7', '8', '10', '16'}, '5'), 'link state and counters, then the speed')

    def test_a_column_it_does_not_need_may_fail(self):
        self.patch_snmp(snmp_walk=self.table(fail='4', error=snmp.SnmpError('timeout')))
        self.assertEqual(list(self.port_history()), ['eth0'])

    def test_a_section_the_time_ran_out_before_keeps_the_figures_of_the_poll_before(self):
        api = self.api
        before = {'last_ok': 100, 'consecutive_fails': 0, 'storage': [{'descr': '/', 'used_pct': 41}],
                  'processors': [{'index': 1, 'load_pct': 9}], 'sysName': 'sw1'}
        api.save(api.SNMP_DATA_FILE, {'sw1': before})
        later = self.host_answers(storage=_spent)
        got = self.poll()
        self.assertEqual((got['storage'], got['processors'], got['read_in_part'], got['consecutive_fails'], got['last_error']),
                         (before['storage'], [{'index': 1, 'load_pct': 7}], True, 0, None))
        self.assertGreater(got['last_ok'], 100)
        self.assertEqual(later, [], 'nothing more is asked of a host whose time is gone')
        self.host_answers()
        got = self.poll()
        self.assertNotIn('read_in_part', got)
        self.assertEqual(got['storage'], self.ROWS)
        self.assertEqual(self.events, [])

    def test_the_first_poll_of_such_a_host(self):
        self.host_answers(storage=_spent)
        got = self.poll()
        self.assertEqual((got['storage'], got['processors'], got['read_in_part']), ([], [{'index': 1, 'load_pct': 7}], True))

    def test_what_was_not_read_is_not_measured_again(self):
        api = self.api
        api.save(api.SNMP_DATA_FILE, {'sw1': {'last_ok': 100, 'storage': [{'descr': '/', 'used_pct': 99}], 'sysName': 'sw1'}})
        self.host_answers(storage=_spent)
        recorded = []
        with mock.patch.object(api, '_record_metrics', lambda dev_id, metrics, **k: recorded.append(metrics)):
            self.poll()
        self.assertEqual(self.events, [], 'a disk at 99% in the poll before is not an alarm of this one')
        self.assertEqual([(m['cpu_percent'], m['disk_percent']) for m in recorded], [(7, None)])

    def test_a_disk_alert_is_not_cleared_by_a_section_that_was_not_read(self):
        api = self.api
        api.save(api.DEVICES_FILE, {'sw1': dict(self.DEV, metric_state={'snmp_disk:/var': 'critical'})})
        self.host_answers(storage=_spent)
        self.poll()
        self.assertEqual(self.state(), {'snmp_disk:/var': 'critical'})
        self.host_answers()          # read this time, and /var is gone from it: its state goes
        self.poll()
        self.assertEqual(self.state(), {})

    def test_a_host_that_is_read_in_part_has_recovered(self):
        api = self.api
        for _ in range(2):
            api._do_snmp_poll('sw1', self.DEV, OSError('no route'))
        self.assertEqual(self.events, ['snmp_unreachable'], 'the control: a host that cannot be reached is')
        self.host_answers(storage=_spent)
        self.poll()
        self.assertEqual(self.events, ['snmp_unreachable', 'snmp_recover'])

    def test_the_walk_page_shows_what_was_read_and_says_it_was_cut(self):
        api = self.api

        def cut(host, community, oid, **kw):
            raise snmp.SnmpBudgetSpent({oid + '.1.0': 'x'})

        self.patch_snmp(snmp_walk=cut)
        with mock.patch.object(api, 'require_admin_auth', lambda *a, **k: 'admin'):
            got = _call(api, api.handle_device_snmp_walk, 'sw1', body={'oid': '1.3.6.1.2.1.1'})
        self.assertEqual((got['count'], got['truncated'], got['slow']), (1, True, True), 'the page names the reason, not the row cap')

    def test_the_deep_read_page_says_when_sections_are_missing(self):
        api = self.api
        self.host_answers()
        self.patch_snmp(poll_interfaces=_spent, poll_host_resources=lambda *a, **k: {})
        with mock.patch.object(api, 'require_admin_auth', lambda *a, **k: 'admin'):
            got = _get(api, api.handle_device_snmp_deep, 'sw1')
            self.assertIs(got['slow'], True)
            self.patch_snmp(poll_interfaces=lambda *a, **k: [])
            got = _get(api, api.handle_device_snmp_deep, 'sw1')
        self.assertIs(got['slow'], False)

    def test_what_somebody_waits_for_has_the_short_budget(self):
        api = self.api
        self.patch_snmp(HOST_BUDGET_REQUEST_S=7, HOST_BUDGET_S=1000)
        left = {}

        def measured(name, answer):
            def poll(*a, **k):
                left[name] = snmp._budget.ends - time.monotonic()
                return answer
            return poll

        self.host_answers()
        self.patch_snmp(poll_system=measured('poll', {'sysName': 'sw1'}), snmp_walk=measured('walk', {}),
                        poll_interfaces=measured('deep', []), poll_host_resources=lambda *a, **k: {})
        with mock.patch.object(api, 'require_admin_auth', lambda *a, **k: 'admin'):
            _call(api, api.handle_device_snmp_walk, 'sw1', body={'oid': '1.3.6.1.2.1.1'})
            _get(api, api.handle_device_snmp_deep, 'sw1')
        self.poll()
        self.assertEqual(sorted(left), ['deep', 'poll', 'walk'])
        self.assertTrue(all(5 < v <= 7 for v in left.values()), left)
        api._snmp_collect('192.0.2.9', 'public', 161)
        self.assertGreater(left['poll'], 900, 'the scheduled sweeps have the long one')


if __name__ == '__main__':
    unittest.main()
