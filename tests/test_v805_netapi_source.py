"""8.0.5, issue #66: NetAPI's list of compromised addresses as a third download for the Edge blocklist.

It needs no account, so it is the only source an installation without AbuseIPDB or SniffCat keys can use. It also has no scores, is larger
than a Cloudflare list and comes sorted by address, and a third party decides what is on it. So: off until asked for, last in line, its own
limit, single addresses only, a choice that does not keep the low end of the address space, and an answer that is cut off or is not a list
is a source that failed, never a list that has become shorter.

The sync runs against the small Cloudflare of test_v730_edge_blocklist_sync. The transport runs against a real HTTP client talking to a
socket that cuts the answer off, because a fake response would not show what http.client does with one.
"""
import http.client
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v805-netapi-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import edge_blocklist as eb  # noqa: E402
import ip_intel  # noqa: E402
import safe_opener  # noqa: E402
import ipintel_store  # noqa: E402
from test_ip_intel import _fresh_api  # noqa: E402
from test_v730_edge_blocklist_sync import OFFICE, T, _Lists, ips  # noqa: E402

PLAIN = ['185.220.102.1', '185.220.102.2', '45.155.206.3']


def text(addresses, head=''):
    return head + ''.join(a + '\n' for a in addresses)


class TestTheAnswer(unittest.TestCase):
    def test_one_address_a_line_with_comments(self):
        got = eb.netapi_parse(200, text(PLAIN, head='# compromised\n; another comment\n\n'))
        self.assertEqual(got, {'ok': True, 'ips': PLAIN})

    def test_a_range_is_not_taken_and_private_addresses_are_dropped(self):
        got = eb.netapi_parse(200, text(PLAIN + ['10.0.0.1', '185.220.0.0/16', '185.220.103.1/32', 'fe80::1', '185.220.102.1']))
        self.assertEqual(got['ips'], PLAIN + ['185.220.103.1'], 'a /32 is one address; a /16 is 65,536; a repeat counts once')

    def test_an_error_page_served_with_200_is_not_an_empty_list(self):
        page = '<!DOCTYPE html>\n<html><head><title>Just a moment...</title></head>\n<body></body></html>\n'
        for body in (page, '', '\n\n# nothing here\n', text(PLAIN) + page * 3):
            got = eb.netapi_parse(200, body)
            self.assertFalse(got['ok'], body[:30])
            self.assertEqual(got['error'], "NetAPI's answer was not a list of addresses")

    def test_a_few_lines_that_are_not_addresses_do_not_fail_the_list(self):
        many = ips('185.220', 100)
        got = eb.netapi_parse(200, text(many + ['???', 'not-an-address']))
        self.assertEqual(got['ips'], many)

    def test_a_last_line_without_its_newline_is_left_out(self):
        # an answer cut off where the server did not say how long it was: 185.220.102.2 is another host, not 185.220.102.200
        got = eb.netapi_parse(200, '185.220.102.1\n185.220.102.25\n185.220.102.2')
        self.assertEqual(got['ips'], ['185.220.102.1', '185.220.102.25'])

    def test_an_answer_that_could_not_be_read_whole(self):
        got = eb.netapi_parse(200, None)
        self.assertEqual((got['ok'], got['error']), (False, "NetAPI's answer could not be read whole"))

    def test_more_lines_than_the_list_can_have(self):
        got = eb.netapi_parse(200, '185.220.102.1\n' * (eb.NETAPI_MAX_LINES + 1))
        self.assertFalse(got['ok'])

    def test_the_services_that_fail_are_told_apart(self):
        self.assertTrue(eb.netapi_parse(0, None)['transient'])
        self.assertTrue(eb.netapi_parse(503, None)['transient'])
        self.assertIn('HTTP 403', eb.netapi_parse(403, None)['error'])
        self.assertTrue(eb.netapi_parse(429, None)['rate_limited'])
        for status in (401, 429):   # no key exists, so nothing may be said about one
            self.assertEqual(eb.netapi_parse(status, None)['error'], 'NetAPI refused the download (HTTP %d)' % status)

    def test_the_request_names_neither_the_installation_nor_its_version(self):
        req = eb.netapi_request()
        self.assertEqual((req['method'], req['url'], req['body'], req['text']), ('GET', ip_intel.NETAPI_LIST_URL, None, True))
        self.assertEqual(req['headers'], {'Accept': 'text/plain', 'User-Agent': 'RemotePower'})
        self.assertTrue(req['url'].startswith('https://'))


class TestTheChoice(unittest.TestCase):
    ADDRESSES = sorted(ips('185.220', 1000))   # as the list comes: by address

    def pick(self, attackers=None, limit=100, listable=None, addresses=None):
        return eb.netapi_pick(self.ADDRESSES if addresses is None else addresses, attackers or {}, T, 14, listable, limit)

    def test_it_is_not_the_first_lines_of_a_sorted_list(self):
        got = self.pick()
        self.assertEqual(len(got), 100)
        self.assertNotEqual(sorted(got), self.ADDRESSES[:100])
        ranks = sorted(self.ADDRESSES.index(a) for a in got)
        self.assertGreater(ranks[-1], 900, 'the choice reaches the far end of the list')
        self.assertLess(ranks[0], 100, 'and the near end')

    def test_the_choice_stays_when_the_list_changes_a_little(self):
        before = set(self.pick())
        after = set(self.pick(addresses=self.ADDRESSES[20:] + ['45.155.206.3']))
        self.assertGreaterEqual(len(before & after), 95, 'an hour of change does not rewrite the Cloudflare list')

    def test_what_this_installation_saw_goes_first_strongest_first(self):
        weak, strong = self.ADDRESSES[500], self.ADDRESSES[700]
        attackers = {weak: {'last_seen': T - 60, 'verdict': {'score': 10}}, strong: {'last_seen': T - 3600, 'verdict': {'score': 60}},
                     '203.0.113.9': {'last_seen': T, 'verdict': {'score': 99}}}
        got = self.pick(attackers, limit=3)
        self.assertEqual(got[:2], [strong, weak], 'only addresses of the list are taken')
        self.assertEqual(len(got), 3)

    def test_an_old_sighting_and_one_the_operator_may_not_take_do_not_count(self):
        old, tenant = self.ADDRESSES[500], self.ADDRESSES[700]
        attackers = {old: {'last_seen': T - 30 * 86400, 'verdict': {'score': 90}},
                     tenant: {'last_seen': T, 'verdict': {'score': 90}, 'devices': {'hA': {}}}}
        got = self.pick(attackers, limit=1000, listable=lambda ip, row: 'hA' not in (row.get('devices') or {}))
        self.assertEqual(got, self.pick(limit=1000), 'neither moves to the front')

    def test_an_address_a_provider_lists_as_legitimate_is_left_out(self):
        good = self.ADDRESSES[3]
        got = self.pick({good: {'last_seen': T - 90 * 86400, 'verdict': {'whitelisted': True}}}, limit=2000)
        self.assertNotIn(good, got)
        self.assertEqual(len(got), 999)


class _Socket:
    """One HTTP answer from a real socket: the bytes given, then the connection is closed."""

    def __init__(self, answer):
        self.answer = answer
        self.sock = socket.socket()
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(1)
        self.url = 'http://127.0.0.1:%d/list.txt' % self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        conn, _ = self.sock.accept()
        with conn:
            conn.recv(65536)
            conn.sendall(self.answer)

    def close(self):
        self.thread.join(5)
        self.sock.close()


class _Drip(_Socket):
    """A server that sends its headers at once and then the body a byte at a time."""

    def serve(self):
        conn, _ = self.sock.accept()
        with conn:
            conn.recv(65536)
            try:
                conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 200\r\nConnection: close\r\n\r\n')
                for _ in range(200):
                    conn.sendall(b'1')
                    time.sleep(0.1)
            except OSError:
                pass   # the client gave up, which is what is wanted


class TestTheTransport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = _fresh_api()
        # the guard refuses loopback; the client behind it is the same urllib, with the same time limit on its answers. Put back
        # afterwards: a handler module keeps the api module that bound it last, and a later test must not reach an opener without
        # the guard through it.
        unguarded = mock.patch.object(cls.api, '_ssrf_safe_opener',
                                      lambda **kw: safe_opener.strip_local_schemes(urllib.request.build_opener(urllib.request.ProxyHandler({}))))
        unguarded.start()
        cls.addClassCleanup(unguarded.stop)

    def read(self, answer, **req):
        server = _Socket(answer)
        self.addCleanup(server.close)
        return self.api.ip_intel_handlers_mod._ip_intel_http_send(
            dict({'method': 'GET', 'url': server.url, 'text': True, 'max_bytes': 65536}, **req))

    @staticmethod
    def answer(body, length=None, head=b'200 OK'):
        return (b'HTTP/1.1 ' + head + b'\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: '
                + str(len(body) if length is None else length).encode() + b'\r\n\r\n' + body)

    def test_a_whole_answer_is_text_without_its_byte_order_mark(self):
        self.assertEqual(self.read(self.answer(b'\xef\xbb\xbf185.220.102.1\n')), (200, '185.220.102.1\n'))

    def test_a_connection_that_closes_early_gives_no_text(self):
        # http.client hands the short body over without complaint; the last line here would be another host's address
        self.assertEqual(self.read(self.answer(b'185.220.102.1\n185.220.102.1', length=29)), (200, None))

    def test_a_chunked_answer_cut_off_is_a_service_that_did_not_answer(self):
        cut = b'HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n40\r\n185.220.102.1\n'
        status, body = self.read(cut)
        self.assertEqual(status, 0)
        self.assertIn('unreachable', body['message'])

    def test_an_answer_longer_than_the_cap_gives_no_text(self):
        big = b'185.220.102.1\n' * 5000
        self.assertGreater(len(big), 65536)
        self.assertEqual(self.read(self.answer(big)), (200, None))

    def test_a_length_of_thousands_of_digits_is_not_an_error(self):
        # int() raises on more than 4,300 digits; the raised error stopped the whole sync, every source with it. Up to Python 3.14.10
        # http.client passes the header over and the answer is read to the close. 3.14.11 lets int() raise, and the paced response
        # makes that a network error. Either way the sender returns and takes no text.
        answer = (b'HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nConnection: close\r\nContent-Length: ' + b'9' * 5000
                  + b'\r\n\r\n185.220.102.1\n')
        status, body = self.read(answer)
        if status == 200:
            self.assertIsNone(body)
        else:
            self.assertEqual((status, body), (0, {'message': 'unreachable: UnreadableAnswer'}))

    def test_a_length_the_client_cannot_convert_is_a_service_that_did_not_answer(self):
        # what 3.14.11 does with those digits, on whichever Python runs this
        def refuses(response):
            raise ValueError('Exceeds the limit (4300 digits) for integer string conversion')

        with mock.patch.object(http.client.HTTPResponse, 'begin', refuses):
            got = self.read(self.answer(b'185.220.102.1\n'))
        self.assertEqual(got, (0, {'message': 'unreachable: UnreadableAnswer'}))
        # the two kinds of handler the callers have
        self.assertTrue(issubclass(safe_opener.UnreadableAnswer, OSError))
        self.assertTrue(issubclass(safe_opener.UnreadableAnswer, http.client.HTTPException))

    def test_a_slow_answer_is_given_up_although_no_single_read_waits_long(self):
        mod = self.api.ip_intel_handlers_mod
        server = _Drip(b'')
        self.addCleanup(server.close)
        begun = time.monotonic()
        with mock.patch.object(safe_opener, 'ANSWER_WAIT_S', 1):
            status, body = mod._ip_intel_http_send({'method': 'GET', 'url': server.url, 'text': True, 'timeout': 1})
        self.assertEqual(status, 0)
        self.assertIn('TimeoutError', body['message'])
        self.assertLess(time.monotonic() - begun, 10, 'the whole body takes twenty seconds to arrive')

    def test_a_cut_off_error_answer_keeps_its_status(self):
        # the error's body is read inside the except block, where the clause for a connection closed mid-answer cannot help
        cut = b'HTTP/1.1 503 Service Unavailable\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n40\r\nbusy\n'
        self.assertEqual(self.read(cut), (503, None))
        self.assertEqual(self.read(cut, text=False), (503, {}))

    def test_a_refusal_and_bytes_that_are_not_text(self):
        self.assertEqual(self.read(self.answer(b'no', head=b'404 Not Found')), (404, None))
        self.assertEqual(self.read(self.answer(b'\xff\xfe\x00')), (200, None))

    def test_a_request_that_asks_for_json_still_gets_json(self):
        self.assertEqual(self.read(self.answer(b'{"a": 1}'), text=False), (200, {'a': 1}))


class _Netapi(_Lists):
    def setUp(self):
        super().setUp()
        self.netapi = list(PLAIN)
        self.netapi_status, self.netapi_body = 200, None
        self.netapi_reqs = []
        inner = self.api._ip_intel_http

        def _router(req):
            if req['url'] != ip_intel.NETAPI_LIST_URL:
                return inner(req)
            self.netapi_reqs.append(req)
            if self.netapi_status != 200:
                return self.netapi_status, None
            return 200, self.netapi_body if self.netapi_body is not None else text(self.netapi)
        self.api._ip_intel_http = _router
        self.policy(edgelist_abuseipdb=False, edgelist_sniffcat=False, edgelist_netapi=True)

    def keys(self, **kw):
        cfg = self.api.load(self.api.CONFIG_FILE)
        cfg['abuseipdb_api_key'], cfg['sniffcat_api_key'] = 'a' * 80, 's' * 40
        self.api.save(self.api.CONFIG_FILE, cfg)
        self.policy(**kw)


class TestInTheList(_Netapi):
    def test_off_until_asked_for(self):
        self.assertFalse(ip_intel.DEFAULTS['edgelist_netapi'])
        self.keys(edgelist_netapi=False, edgelist_abuseipdb=True)
        self.tick()
        self.assertEqual(self.netapi_reqs, [])
        self.assertEqual(self.only_list()['items'], self.abuse)

    def test_it_needs_no_key_and_it_names_where_its_addresses_came_from(self):
        cfg = self.api.load(self.api.CONFIG_FILE)
        cfg.pop('abuseipdb_api_key', None)
        cfg.pop('sniffcat_api_key', None)
        self.api.save(self.api.CONFIG_FILE, cfg)
        self.api._LOAD_CACHE.clear()
        el = self.tick()
        self.assertEqual(el['last']['state'], 'ok', el['last'])
        self.assertEqual(sorted(self.only_list()['items']), sorted(PLAIN))
        self.assertIn('netapi', self.only_list()['description'])
        self.assertEqual(el['last']['kept']['netapi'], 3)
        sent = __import__('json').loads([c for c in self.cf if c['method'] == 'PUT' and c['url'].endswith('/items')][0]['body'])
        self.assertEqual({e['comment'] for e in sent}, {'RemotePower: netapi (https://netapi.com/compromised-ips/)'})

    def test_it_goes_in_after_the_sources_that_have_scores(self):
        self.keys(edgelist_abuseipdb=True, edgelist_max=4)
        el = self.tick()
        self.assertEqual(self.only_list()['items'][:3], self.abuse)
        self.assertEqual((el['last']['kept']['netapi'], el['last']['trimmed']), (1, 2))

    def test_the_protections_hold_for_it(self):
        self.netapi = PLAIN + [OFFICE, '104.16.0.1', '10.0.0.5', '151.101.0.7']
        self.policy(never_block=['151.101.0.0/24'])
        el = self.tick()
        self.assertEqual(sorted(self.only_list()['items']), sorted(PLAIN))
        self.assertGreaterEqual(el['last']['dropped']['protected'], 3, 'the office, a Cloudflare address, the never-block list')

    def test_a_lower_limit_applies_to_the_saved_copy_at_once(self):
        self.tick()
        self.policy(edgelist_netapi_limit=1)
        status, data = self.call(self.api.handle_edge_list_preview, at=T + 3700)
        self.assertEqual(status, 200, data)
        self.assertEqual(len(self.netapi_reqs), 1, 'the copy is still fresh')
        result = data['result']
        self.assertEqual((result['kept']['netapi'], result['removed'], result['sources']['netapi']['n']), (1, 2, 1))

    def test_a_higher_limit_downloads_a_copy_that_was_cut(self):
        self.policy(edgelist_netapi_limit=1)
        self.tick()
        self.assertEqual(len(self.only_list()['items']), 1)
        self.policy(edgelist_netapi_limit=5000)
        status, data = self.call(self.api.handle_edge_list_preview, at=T + 3700)
        self.assertEqual(status, 200, data)
        self.assertEqual(len(self.netapi_reqs), 2, 'the saved copy holds one address of three')
        self.assertEqual(data['result']['sources']['netapi']['n'], 3)

    def test_a_copy_of_the_whole_list_is_not_downloaded_for_a_higher_limit(self):
        self.tick()
        self.policy(edgelist_netapi_limit=eb.NETAPI_MAX_LIMIT)
        status, data = self.call(self.api.handle_edge_list_preview, at=T + 3700)
        self.assertEqual(status, 200, data)
        self.assertEqual(len(self.netapi_reqs), 1)

    def test_a_stored_limit_that_is_no_number_leaves_the_other_sources_alone(self):
        self.keys(edgelist_netapi=False, edgelist_abuseipdb=True, edgelist_netapi_limit='lots')
        el = self.tick()
        self.assertEqual(el['last']['state'], 'ok', el['last'])
        self.assertEqual(self.only_list()['items'], self.abuse)

    def test_what_this_installation_saw_is_in_a_short_list(self):
        seen = '185.220.102.2'
        ipintel_store.update(self.api, attackers={seen: {'last_seen': T - 60, 'first_seen': T - 90, 'verdict': {'score': 5}}})
        self.api._LOAD_CACHE.clear()
        self.policy(edgelist_netapi_limit=1)
        self.tick()
        self.assertEqual(self.only_list()['items'], [seen])

    def test_an_answer_that_is_not_the_list_holds_the_sync(self):
        self.netapi_body = '<html>blocked</html>\n'
        el = self.tick()
        self.assertEqual(el['last']['state'], 'held')
        self.assertIn('not a list', el['last']['failed']['netapi'])
        self.assertEqual(self.writes(), [])

    def test_a_download_that_fails_is_read_from_the_copy(self):
        self.tick()
        self.netapi_status = 503
        el = self.tick(at=T + 7 * 3600)
        self.assertEqual(el['last']['state'], 'ok', el['last'])
        self.assertEqual(el['last']['sources']['netapi']['from'], 'copy')
        self.assertIn('NetAPI', el['last']['sources']['netapi']['error'])
        self.assertEqual(sorted(self.only_list()['items']), sorted(PLAIN))
        self.assertEqual(len(self.netapi_reqs), 2)
        self.assertEqual(el['calls']['netapi'], 1, 'a download nothing answered is not one of the day\'s')

    def test_the_settings_keep_the_switch_and_clamp_the_limit(self):
        status, _ = self.call(self.api.handle_ip_intel_settings, {'edgelist_netapi': False, 'edgelist_netapi_limit': '7'})
        self.assertEqual(status, 200)
        pol = self.api.ip_intel_policy()
        self.assertEqual((pol['edgelist_netapi'], pol['edgelist_netapi_limit']), (False, 100))
        self.call(self.api.handle_ip_intel_settings, {'edgelist_netapi': True, 'edgelist_netapi_limit': '999999'})
        pol = self.api.ip_intel_policy()
        self.assertEqual((pol['edgelist_netapi'], pol['edgelist_netapi_limit']), (True, eb.NETAPI_MAX_LIMIT))


if __name__ == '__main__':
    unittest.main()
