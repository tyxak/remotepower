#!/usr/bin/env python3
"""8.0.2 (G20): the download from the NVD, the sweep that runs it, and what happens when it fails -- through the real handlers, with a fake NVD.

The records of the fake NVD are synthetic (ids CVE-2099-nnnn). Nothing here reaches a network: `fetch` is a function that answers a request for a page, in the order the
real one pages, and the opener of `_fetch` is a stand-in that remembers how it was asked. What is held:

* the NVD is asked through the SSRF-safe opener (no redirect, no loopback, the peer checked at connect time), with a timeout, a deadline and a size limit on the answer, a
  User-Agent that holds the product's version and nothing else, and a query that names the vendor and product of the catalog and nothing else: no host, no version, no count;
* the pause between two requests is the one the public limit needs, and the first request waits for nothing;
* a product is downloaded when a Windows host has it with a version that can be read, at most once a day, and a product that failed waits before it is asked again;
* a failed download leaves the answer the product had, says when it failed and why, and ends the run (an NVD that is down is asked once, not once for every product), unless
  the NVD answered and had nothing of use, which is kept as a failure and does not end it;
* the result of a host is worked out again only when its list or the answer for one of its products changed, an installation with no Windows host writes nothing, and the
  sweep that starts all of this claims its slot before it forks.
"""
import contextlib
import io
import json
import os
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.parse
import zipfile
from pathlib import Path
from unittest import mock

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
for _p in (str(_ROOT / 'server' / 'cgi-bin'), str(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)
os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-winappcve-sweep-'))

import winapp_cve as W  # noqa: E402
from request_harness import RequestCase  # noqa: E402
from test_v802_winapp_cve import cpe, config, cve, entry, node, v3  # noqa: E402


def setUpModule():
    import api_guard

    api_guard.save(__name__)


def tearDownModule():
    import api_guard

    api_guard.restore(__name__)


T0 = 1_800_000_000
HOUR = 3600
DAY = 86400
ZIP, CHROME, FIREFOX = '7-zip:7-zip', 'google:chrome', 'mozilla:firefox'


def rec(vendor, product, ident, severity='HIGH', **bounds):
    """A synthetic record of a real catalog product: the one entry of it, with a range."""
    return cve(ident, config(node(entry(cpe('*', vendor=vendor, product=product), **bounds))), metrics=v3(severity))


def http_error(code):
    return urllib.error.HTTPError('https://x', code, 'refused', {}, io.BytesIO(b''))


def win_row(name, version, **kw):
    return {'name': name, 'version': version, 'arch': 'x64', 'manager': 'windows', **kw}


class FakeNvd:
    """The NVD as a function: `records` is {key: [records]}, and a request for a page is answered as the API does, by startIndex and resultsPerPage."""

    def __init__(self):
        self.records = {}
        self.requests = []
        self.fail = {}          # key -> an exception to raise instead of an answer
        self.raw = {}           # key -> bytes to answer instead

    def __call__(self, url):
        parts = urllib.parse.urlsplit(url)
        q = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
        self.requests.append((url, q))
        cpe_ = W.parse_cpe(q['virtualMatchString'][0] + ':*:*:*:*:*:*:*:*')
        key = f'{cpe_.vendor}:{cpe_.product}'
        if key in self.fail:
            raise self.fail[key]
        if key in self.raw:
            return self.raw[key]
        items = self.records.get(key, [])
        start, size = int(q['startIndex'][0]), int(q['resultsPerPage'][0])
        return json.dumps({'totalResults': len(items), 'startIndex': start, 'resultsPerPage': size,
                           'vulnerabilities': [{'cve': r} for r in items[start:start + size]]}).encode()

    def keys(self):
        out = []
        for _url, q in self.requests:
            c = W.parse_cpe(q['virtualMatchString'][0] + ':*:*:*:*:*:*:*:*')
            out.append(f'{c.vendor}:{c.product}')
        return out


class Clock:
    """A clock that moves only when something sleeps, so that a test of the pause waits for nothing."""

    def __init__(self):
        self.t = 1000.0
        self.slept = []

    def __call__(self):
        return self.t

    def sleep(self, seconds):
        self.slept.append(seconds)
        self.t += seconds


class Sweep(RequestCase):
    def setUp(self):
        super().setUp()
        self.mod = self.api.winapp_cve_handlers_mod
        self.nvd = FakeNvd()
        self.clock = Clock()
        self.pacer = self.mod.Pacer(clock=self.clock, sleep=self.clock.sleep)
        self.detached = []
        self.api._run_detached = lambda fn: self.detached.append(fn)        # a request runs the whole cadence: nothing is forked, and nothing reaches the network
        self.devices = {}
        self.packages = {}
        self.t = T0

    # ── the installation ──
    def windows_host(self, dev_id, rows, name=None, manager='windows', **dev):
        self.devices[dev_id] = {'name': name or dev_id, 'os': 'Windows 11 Pro', 'last_seen': self.t, 'pkg_account': {'listed': len(rows), 'not_checked': len(rows)}, **dev}
        self.packages[dev_id] = {'hash': 'h%d-%d' % (len(rows), abs(hash(json.dumps(rows, sort_keys=True))) % 10**8), 'collected_at': self.t, 'ecosystem': '', 'pkg_manager': manager,
                                 'count': len(rows), 'packages': rows}
        self.store()

    def linux_host(self, dev_id):
        self.devices[dev_id] = {'name': dev_id, 'os': 'Debian 12', 'last_seen': self.t}
        self.packages[dev_id] = {'hash': 'x', 'collected_at': self.t, 'ecosystem': 'Debian:12', 'pkg_manager': 'apt', 'count': 1, 'packages': [{'name': 'bash', 'version': '5.2'}]}
        self.store()

    def store(self):
        self.api.save(self.api.DEVICES_FILE, self.devices)
        self.api.save(self.api.PACKAGES_FILE, self.packages)
        self.api._LOAD_CACHE.clear()

    def run_sweep(self, advance=0):
        self.t += advance
        self.api._LOAD_CACHE.clear()
        out = self.mod.poll_once(self.t, fetch=self.nvd, pacer=self.pacer)
        self.api._LOAD_CACHE.clear()
        return out

    # ── what is stored ──
    def results(self):
        self.api._LOAD_CACHE.clear()
        return (self.api.load(self.api.WINAPP_CVES_FILE) or {}) if self.api.backend_exists(self.api.WINAPP_CVES_FILE) else {}

    def cache(self):
        self.api._LOAD_CACHE.clear()
        return (self.api.load(self.api.WINAPP_CVE_CACHE_FILE) or {}) if self.api.backend_exists(self.api.WINAPP_CVE_CACHE_FILE) else {}

    def host(self, dev_id):
        return (self.results().get('hosts') or {}).get(dev_id)

    def zip_chrome(self, zip_version='23.01', chrome_version='120.0.6099.71'):
        self.nvd.records = {
            ZIP: [rec('7-zip', '7-zip', 'CVE-2099-0501', 'HIGH', versionEndExcluding='24.07'), rec('7-zip', '7-zip', 'CVE-2099-0502', 'LOW', versionEndExcluding='20.0')],
            CHROME: [rec('google', 'chrome', 'CVE-2099-0601', 'CRITICAL', versionEndExcluding='158.0.1'), rec('google', 'chrome', 'CVE-2099-0602', 'MEDIUM', versionEndExcluding='99.0')],
            FIREFOX: [rec('mozilla', 'firefox', 'CVE-2099-0701', 'HIGH', versionEndExcluding='200.0')],
        }
        self.windows_host('w1', [win_row('7-Zip %s (x64)' % zip_version, zip_version), win_row('Google Chrome', chrome_version), win_row('Contoso Tool', '1.0')])


class TestTheQuestionAndTheAnswer(Sweep):
    def opener_for(self, body_blocks=(b'{}',), raises=None):
        calls = {}

        class Resp:
            def __init__(self):
                self.blocks = list(body_blocks)

            def read1(self, n):
                calls.setdefault('read_sizes', []).append(n)
                return self.blocks.pop(0) if self.blocks else b''

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        class Opener:
            def open(self, req, timeout=None):
                calls['request'], calls['timeout'] = req, timeout
                if raises:
                    raise raises
                return Resp()

        def build(**kw):
            calls['opener_args'] = kw
            return Opener()
        return build, calls

    def fetch_with(self, blocks=(b'{"ok":1}',), clock=None, **kw):
        build, calls = self.opener_for(blocks)
        self.api._ssrf_safe_opener = build
        self.api._get_ssl_context = lambda: 'ctx'
        self.api._url_targets_local_or_meta = lambda parts, allow_loopback=True: False
        url = self.mod.page_url(W.APP_CPES[0], 0)
        got = self.mod._fetch(url, **({'clock': clock} if clock else {}))
        return got, calls

    def test_the_nvd_is_asked_through_the_safe_opener_with_a_timeout(self):
        got, calls = self.fetch_with()
        self.assertEqual(got, b'{"ok":1}')
        self.assertEqual(calls['opener_args'], {'allow_loopback': False, 'ssl_ctx': 'ctx', 'no_redirect': True, 'enforce_ip': True})
        self.assertEqual(calls['timeout'], self.mod.FETCH_TIMEOUT_S)
        self.assertGreater(self.mod.FETCH_TIMEOUT_S, 0)
        parts = urllib.parse.urlsplit(calls['request'].full_url)
        self.assertEqual((parts.scheme, parts.netloc, parts.path), ('https', 'services.nvd.nist.gov', '/rest/json/cves/2.0'))

    def test_the_user_agent_names_the_product_and_nothing_of_the_installation(self):
        _got, calls = self.fetch_with()
        headers = dict(calls['request'].header_items())
        self.assertEqual(headers['User-agent'], 'RemotePower/' + self.api.SERVER_VERSION)
        self.assertEqual(set(headers), {'User-agent', 'Accept'})
        import socket
        for private in (socket.gethostname(), str(self.api.DATA_DIR), os.environ.get('USER', 'x' * 9), '@'):
            self.assertNotIn(private, json.dumps(headers))

    def test_an_address_that_is_local_is_never_connected_to(self):
        build, calls = self.opener_for()
        self.api._ssrf_safe_opener = build
        self.api._url_targets_local_or_meta = lambda parts, allow_loopback=True: True
        with self.assertRaises(ValueError):
            self.mod._fetch('https://127.0.0.1/rest/json/cves/2.0')
        self.assertNotIn('opener_args', calls, 'no opener was built, so no connection was made')

    def test_an_answer_over_the_limit_fails_and_one_at_the_limit_does_not(self):
        with mock.patch.object(self.mod, 'MAX_ANSWER_BYTES', 100):
            got, _ = self.fetch_with(blocks=(b'x' * 60, b'y' * 40))
            self.assertEqual(len(got), 100)
            with self.assertRaises(ValueError) as caught:
                self.fetch_with(blocks=(b'x' * 60, b'y' * 41))
            self.assertIn('larger than', str(caught.exception))

    def test_an_answer_that_takes_too_long_fails_however_small_each_block_is(self):
        clock = Clock()
        ticks = iter([0.0, 1.0, self.mod.FETCH_DEADLINE_S + 5.0, 1e9, 1e9])
        with self.assertRaises(TimeoutError):
            self.fetch_with(blocks=(b'a', b'b', b'c'), clock=lambda: next(ticks))
        ticks = iter([0.0, 1.0, 2.0, 3.0, 4.0])
        got, _ = self.fetch_with(blocks=(b'a', b'b', b'c'), clock=lambda: next(ticks))
        self.assertEqual(got, b'abc', 'control: the same blocks inside the deadline')
        self.assertGreater(self.mod.FETCH_DEADLINE_S, self.mod.FETCH_TIMEOUT_S)
        del clock

    def test_the_answer_is_read_in_blocks_and_not_all_at_once(self):
        _got, calls = self.fetch_with(blocks=(b'abc', b'def'))
        self.assertTrue(all(0 < n <= 65536 for n in calls['read_sizes']), calls['read_sizes'])

    def test_the_query_names_the_vendor_and_the_product_and_nothing_else(self):
        for e in W.APP_CPES:
            url = self.mod.page_url(e, 1000)
            parts = urllib.parse.urlsplit(url)
            q = urllib.parse.parse_qs(parts.query, keep_blank_values=True)
            with self.subTest(entry=e.key):
                self.assertEqual(set(q), {'virtualMatchString', 'resultsPerPage', 'startIndex', 'noRejected'})
                self.assertEqual(q['startIndex'], ['1000'])
                self.assertEqual(q['resultsPerPage'], [str(self.mod.PAGE_SIZE)])
                self.assertEqual(q['virtualMatchString'], [W.match_string(e)])
        self.assertIn('notepad%5C%2B%5C%2B', self.mod.page_url(next(x for x in W.APP_CPES if x.product == 'notepad++'), 0))

    def test_what_went_wrong_is_said_in_a_sentence_without_an_address(self):
        why = self.mod._why
        with contextlib.closing(http_error(503)) as refused:
            self.assertEqual(why(refused), 'the NVD answered HTTP 503')
        self.assertEqual(why(urllib.error.URLError('[Errno -2] Name or service not known')), 'could not connect ([Errno -2] Name or service not known)')
        self.assertEqual(why(TimeoutError('timed out')), 'the NVD did not answer in time')
        self.assertEqual(why(ValueError('the answer is not JSON')), 'the answer is not JSON')
        self.assertEqual(why(KeyError('x')), 'KeyError')
        self.assertEqual(why(urllib.error.URLError('failed to reach https://services.nvd.nist.gov/rest/x?apiKey=abc')), 'could not connect (failed to reach an address)')
        self.assertEqual(why(OSError('SSRF guard: connection peer 10.1.2.3 is a blocked address')), 'SSRF guard: connection peer an address is a blocked address',
                         'the address of an internal peer is not shown to every reader of the page')
        self.assertEqual(why(urllib.error.URLError('connect to fd00::1:8443 failed')), 'could not connect (connect to an address:8443 failed)'.replace('an address:8443', 'an address'))
        self.assertEqual(why(OSError('[Errno 111] Connection refused')), '[Errno 111] Connection refused', 'control: text with no address is as it was')
        self.assertLessEqual(len(why(ValueError('x' * 900))), self.mod.FEED_ERROR_CHARS)
        self.assertNotIn('\n', why(ValueError('a\nb\x00c')))
        self.assertEqual(why(ValueError('')), 'ValueError')


class TestThePause(Sweep):
    def test_the_first_request_waits_for_nothing_and_the_rest_for_the_gap(self):
        p = self.mod.Pacer(clock=self.clock, sleep=self.clock.sleep)
        for _ in range(4):
            p.wait()
        self.assertEqual(self.clock.slept, [self.mod.REQUEST_GAP_S] * 3)
        self.assertGreaterEqual(self.mod.REQUEST_GAP_S, 6.0, 'five requests in thirty seconds is the limit without a key')

    def test_time_that_passed_by_itself_is_not_slept_again(self):
        p = self.mod.Pacer(clock=self.clock, sleep=self.clock.sleep)
        p.wait()
        self.clock.t += 4.0
        p.wait()
        self.assertEqual(self.clock.slept, [self.mod.REQUEST_GAP_S - 4.0])
        self.clock.t += 100.0
        p.wait()
        self.assertEqual(len(self.clock.slept), 1, 'a gap that has passed is not waited for')

    def test_a_product_of_several_pages_is_asked_one_page_at_a_time_with_the_pause_between(self):
        self.nvd.records = {ZIP: [rec('7-zip', '7-zip', 'CVE-2099-%04d' % i, versionEndExcluding='99.0') for i in range(1, 8)]}
        with mock.patch.object(self.mod, 'PAGE_SIZE', 3):
            got = self.mod.fetch_product(W.APP_CPES[0], self.nvd, self.pacer)
        self.assertEqual((got['total'], len(got['cves'])), (7, 7))
        self.assertEqual([q['startIndex'] for _u, q in self.nvd.requests], [['0'], ['3'], ['6']])
        self.assertEqual(self.clock.slept, [self.mod.REQUEST_GAP_S] * 2)

    def test_the_whole_run_never_asks_faster_than_the_limit(self):
        self.zip_chrome()
        self.run_sweep()
        n = len(self.nvd.requests)
        self.assertGreaterEqual(n, 2)
        self.assertEqual(self.clock.slept, [self.mod.REQUEST_GAP_S] * (n - 1), 'the same pacer paces the products as well as the pages')


class TestOneProduct(Sweep):
    ENTRY = W.APP_CPES[0]

    def test_every_page_is_read_and_each_record_is_reduced_and_kept_once(self):
        recs = [rec('7-zip', '7-zip', 'CVE-2099-0801', versionEndExcluding='2.0'), rec('7-zip', '7-zip', 'CVE-2099-0802', versionEndExcluding='3.0')]
        other = cve('CVE-2099-0803', config(node(entry(cpe('*', vendor='nobody', product='else'), versionEndExcluding='3.0'))))
        self.nvd.records = {ZIP: recs + [other, recs[0]]}                      # a record of another product, and a record that comes twice
        got = self.mod.fetch_product(self.ENTRY, self.nvd, self.pacer)
        self.assertEqual(got['total'], 4)
        self.assertEqual([r['id'] for r in got['cves']], ['CVE-2099-0801', 'CVE-2099-0802'])
        self.assertNotIn('descriptions', got['cves'][0])

    def test_a_page_that_ends_before_the_last_record_is_not_the_answer(self):
        self.nvd.raw[ZIP] = json.dumps({'totalResults': 5, 'vulnerabilities': [{'cve': rec('7-zip', '7-zip', 'CVE-2099-0804', versionEndExcluding='2.0')}]}).encode()
        # the first page holds one record of five; the next holds none
        pages = [self.nvd.raw[ZIP], json.dumps({'totalResults': 5, 'vulnerabilities': []}).encode()]
        with self.assertRaises(ValueError) as caught:
            self.mod.fetch_product(self.ENTRY, lambda url: pages.pop(0), self.pacer)
        self.assertIn('ended before', str(caught.exception))

    def test_more_pages_than_the_limit_is_an_error_and_not_a_part_of_the_product(self):
        self.nvd.records = {ZIP: [rec('7-zip', '7-zip', 'CVE-2099-%04d' % i, versionEndExcluding='99.0') for i in range(1, 12)]}
        with mock.patch.object(self.mod, 'PAGE_SIZE', 2), mock.patch.object(self.mod, 'MAX_PAGES', 3):
            with self.assertRaises(ValueError) as caught:
                self.mod.fetch_product(self.ENTRY, self.nvd, self.pacer)
        self.assertIn('more than', str(caught.exception))
        self.assertEqual(len(self.nvd.requests), 3)
        with mock.patch.object(self.mod, 'PAGE_SIZE', 2), mock.patch.object(self.mod, 'MAX_PAGES', 6):
            self.assertEqual(self.mod.fetch_product(self.ENTRY, self.nvd, self.pacer)['total'], 11, 'control: as many pages as there are')

    def test_a_cache_that_is_too_large_is_an_error(self):
        self.nvd.records = {ZIP: [rec('7-zip', '7-zip', 'CVE-2099-%04d' % i, versionEndExcluding='99.0') for i in range(1, 40)]}
        with mock.patch.object(self.mod, 'MAX_CACHE_BYTES', 500):
            with self.assertRaises(ValueError) as caught:
                self.mod.fetch_product(self.ENTRY, self.nvd, self.pacer)
        self.assertIn('larger than', str(caught.exception))

    def test_an_answer_with_no_record_of_use_is_kept_apart_from_an_nvd_that_is_down(self):
        self.nvd.records = {ZIP: []}
        with self.assertRaises(self.mod.NoRecords):
            self.mod.fetch_product(self.ENTRY, self.nvd, self.pacer)
        self.nvd.records = {ZIP: [cve('CVE-2099-0805', config(node(entry(cpe('*', vendor='nobody', product='else'), versionEndExcluding='3.0'))))]}
        with self.assertRaises(self.mod.NoRecords):
            self.mod.fetch_product(self.ENTRY, self.nvd, self.pacer)
        self.assertTrue(issubclass(self.mod.NoRecords, ValueError))

    def test_what_is_not_an_nvd_answer_fails(self):
        for raw in (b'', b'<html>Service Unavailable</html>', json.dumps({'message': 'Request forbidden by administrative rules.'}).encode(), b'[]'):
            self.nvd.raw[ZIP] = raw
            with self.subTest(raw=raw[:20]):
                with self.assertRaises(ValueError):
                    self.mod.fetch_product(self.ENTRY, self.nvd, self.pacer)


class TestWhichProductsAreAsked(Sweep):
    def test_only_the_products_a_windows_host_has_with_a_version_that_can_be_read(self):
        self.zip_chrome()
        self.windows_host('w2', [win_row('Mozilla Firefox (x64 en-US)', 'Nightly 125'), win_row('WinSCP', '')])        # a version that is none, and one that is empty
        self.linux_host('l1')
        got = self.run_sweep()
        self.assertEqual(sorted(set(self.nvd.keys())), [ZIP, CHROME])
        self.assertEqual((got['wanted'], got['fetched'], got['failed']), (2, 2, 0))
        self.assertEqual(sorted(self.cache()), [ZIP, CHROME])

    def test_the_package_store_is_not_read_for_an_installation_of_linux_hosts(self):
        self.linux_host('l1')
        self.linux_host('l2')
        reads = []
        real = self.api._load_ro
        self.api._load_ro = lambda path: (reads.append(Path(path).name), real(path))[1]
        try:
            self.run_sweep()
        finally:
            self.api._load_ro = real
        self.assertNotIn('packages.json', reads)
        self.assertEqual(self.nvd.requests, [])

    def test_only_a_list_that_is_a_list_of_windows_applications_counts(self):
        self.zip_chrome()
        self.windows_host('mac1', [win_row('Google Chrome', '120.0.6099.71', manager='macos')], manager='macos')
        self.devices['mac1']['os'] = 'macOS 14.5'
        self.store()
        self.run_sweep()
        self.assertEqual(list(self.results()['hosts']), ['w1'], 'a Mac with a list of applications is not a host of this check')

    def test_a_decommissioned_host_is_left_out(self):
        self.zip_chrome()
        self.devices['w1']['decommissioned'] = True
        self.store()
        got = self.run_sweep()
        self.assertEqual((got['hosts'], got['wanted'], self.nvd.requests), (0, 0, []))

    def test_what_the_request_says_of_the_installation_is_the_vendor_and_the_product(self):
        self.zip_chrome()
        self.run_sweep()
        text = json.dumps([u for u, _q in self.nvd.requests])
        for private in ('w1', 'Contoso', '23.01', '120.0', 'Windows', str(self.t)):
            self.assertNotIn(private, text)

    def test_the_products_are_asked_in_the_order_of_never_asked_first_then_the_oldest(self):
        self.nvd.records = {k: [rec(k.split(':')[0], k.split(':')[1], 'CVE-2099-0901', versionEndExcluding='999')] for k in (ZIP, CHROME, FIREFOX)}
        wanted = {e.key: e for e in W.APP_CPES if e.key in (ZIP, CHROME, FIREFOX)}
        cache = {ZIP: {'fetched_at': self.t - 3 * DAY}, CHROME: {'fetched_at': self.t - 2 * DAY}}
        order = [e.key for e in self.mod.due_products(wanted, cache, self.t)]
        self.assertEqual(order, [FIREFOX, ZIP, CHROME])


class TestOnceADay(Sweep):
    def test_a_second_run_asks_for_nothing_and_writes_no_result(self):
        self.zip_chrome()
        self.run_sweep()
        first = self.host('w1')
        n = len(self.nvd.requests)
        evaluated = []
        real = W.evaluate_host
        W.evaluate_host = lambda *a, **k: (evaluated.append(1), real(*a, **k))[1]
        try:
            got = self.run_sweep(advance=HOUR)
        finally:
            W.evaluate_host = real
        self.assertEqual((got['fetched'], len(self.nvd.requests), len(evaluated)), (0, n, 0))
        self.assertEqual(self.host('w1'), first, 'the result stands as it was stored')

    def test_a_product_is_asked_again_after_a_day_and_not_a_second_before(self):
        self.zip_chrome()
        self.run_sweep()
        n = len(self.nvd.requests)
        self.run_sweep(advance=DAY - 1)
        self.assertEqual(len(self.nvd.requests), n)
        got = self.run_sweep(advance=2)
        self.assertEqual(got['fetched'], 2)
        self.assertEqual(self.cache()[ZIP]['fetched_at'], self.t)

    def test_a_product_that_was_never_asked_is_asked_even_when_others_are_not_due(self):
        self.zip_chrome()
        self.run_sweep()
        self.windows_host('w2', [win_row('Mozilla Firefox (x64 en-US)', '125.0.1')])
        before = len(self.nvd.requests)
        self.run_sweep(advance=HOUR)
        self.assertEqual(self.nvd.keys()[before:], [FIREFOX])


class TestWhenTheDownloadFails(Sweep):
    def setUp(self):
        super().setUp()
        self.zip_chrome()

    def test_a_failure_is_kept_with_its_time_and_its_reason_and_ends_the_run(self):
        self.nvd.fail[ZIP] = http_error(503)            # 7-zip is asked first: the keys are in order
        got = self.run_sweep()
        self.assertEqual((got['fetched'], got['failed'], got['error']), (0, 1, 'the NVD answered HTTP 503'))
        self.assertEqual(self.nvd.keys(), [ZIP], 'the first product failed, so the second was not asked: an NVD that is down is asked once')
        row = self.cache()[ZIP]
        self.assertEqual((row['error'], row['tried_at']), ('the NVD answered HTTP 503', self.t))
        self.assertNotIn('fetched_at', row)
        feed = self.results()['feed']
        self.assertEqual((feed['last_error'], feed['last_error_at'], feed['last_run']), ('the NVD answered HTTP 503', self.t, self.t))
        self.assertNotIn('last_ok', feed)

    def test_the_hosts_still_get_a_result_and_it_says_what_was_not_checked(self):
        self.nvd.fail[ZIP] = TimeoutError('timed out')
        self.run_sweep()
        res = self.host('w1')
        self.assertEqual((res['listed'], res['checked'], res['not_checked'], res['reasons']), (3, 0, 3, {'no_feed': 2, 'no_catalog': 1}))
        self.assertEqual(res['findings'], [])
        self.assertEqual({a['state'] for a in res['apps']}, {'no_feed'})

    def test_a_product_that_failed_is_not_asked_again_at_once_and_the_others_are(self):
        self.nvd.fail[ZIP] = urllib.error.URLError('down')
        self.run_sweep()
        del self.nvd.fail[ZIP]
        before = len(self.nvd.requests)
        got = self.run_sweep(advance=HOUR)
        self.assertEqual(self.nvd.keys()[before:], [CHROME], '7-zip waits for the retry time, chrome has not been asked yet')
        self.assertEqual((got['fetched'], got['failed']), (1, 0))
        got = self.run_sweep(advance=self.mod.RETRY_S)
        self.assertEqual(self.nvd.keys()[before + 1:], [ZIP])
        self.assertEqual(got['fetched'], 1)
        self.assertEqual(self.cache()[ZIP]['error'], '')

    def test_a_failure_leaves_the_answer_the_product_had(self):
        self.run_sweep()
        good = json.loads(json.dumps(self.cache()[ZIP]))
        self.assertEqual(good['error'], '')
        self.nvd.fail[ZIP] = http_error(403)
        self.run_sweep(advance=DAY + HOUR)
        row = self.cache()[ZIP]
        self.assertEqual(row['cves'], good['cves'])
        self.assertEqual((row['fetched_at'], row['total']), (good['fetched_at'], good['total']))
        self.assertEqual((row['error'], row['tried_at']), ('the NVD answered HTTP 403', self.t))
        res = self.host('w1')
        self.assertEqual(res['checked'], 2, 'the application is still checked, against the answer that was received')
        zipapp = next(a for a in res['apps'] if a['label'] == '7-Zip')
        self.assertTrue(zipapp['feed_error'])
        self.assertEqual(zipapp['feed_at'], good['fetched_at'])
        self.assertEqual(res['counts']['high'], 1)
        feed = self.results()['feed']
        self.assertEqual(feed['last_error'], 'the NVD answered HTTP 403')

    def test_the_next_answer_clears_the_error(self):
        self.run_sweep()
        self.nvd.fail[ZIP] = TimeoutError('timed out')
        self.run_sweep(advance=DAY + HOUR)
        self.assertEqual(self.results()['feed']['last_error'], 'the NVD did not answer in time')
        del self.nvd.fail[ZIP]
        self.run_sweep(advance=self.mod.RETRY_S + 1)
        self.assertEqual(self.results()['feed']['last_error'], '')
        zipapp = next(a for a in self.host('w1')['apps'] if a['label'] == '7-Zip')
        self.assertNotIn('feed_error', zipapp)

    def test_an_error_stands_until_something_is_downloaded(self):
        self.nvd.fail[CHROME] = TimeoutError('timed out')
        self.run_sweep()                                   # 7-zip works, chrome fails
        self.run_sweep(advance=HOUR)                       # chrome waits for its retry time and 7-zip is not due: nothing is asked
        self.assertEqual(len(self.nvd.requests), 2)
        self.run_sweep(advance=HOUR)
        self.assertEqual(self.results()['feed']['last_error'], 'the NVD did not answer in time', 'an error that was there is not cleared by a run that asked for nothing')

    def test_an_nvd_that_answers_with_nothing_of_use_is_a_failure_that_does_not_end_the_run(self):
        self.nvd.records[ZIP] = []                         # the first product asked has nothing of use, and the second is asked all the same
        got = self.run_sweep()
        self.assertEqual((got['fetched'], got['failed']), (1, 1))
        self.assertEqual(self.nvd.keys(), [ZIP, CHROME], 'the next product was asked')
        row = self.cache()[ZIP]
        self.assertNotIn('fetched_at', row)
        self.assertEqual(row['error'], 'the NVD has no record of use for a product of the catalog')
        self.assertNotIn('google', self.results()['feed']['last_error'], 'what the pages show names no product: which products an installation runs is not for every tenant')
        res = self.host('w1')
        self.assertEqual(res['reasons'].get('no_feed'), 1)
        self.assertEqual(res['checked'], 1, 'chrome, which was downloaded')

    def test_the_run_stops_starting_products_when_its_time_is_up(self):
        with mock.patch.object(self.mod, 'RUN_BUDGET_S', -1):
            got = self.run_sweep()
        self.assertEqual((got['fetched'], got['failed'], self.nvd.requests), (0, 0, []))
        self.assertIsNotNone(self.host('w1'), 'the results are still worked out')
        got = self.run_sweep(advance=HOUR)
        self.assertEqual(got['fetched'], 2, 'the next run does the rest')

    def test_an_error_that_cannot_be_written_does_not_stop_the_results(self):
        self.nvd.fail[CHROME] = TimeoutError('timed out')
        real = self.mod._store_failure
        self.mod._store_failure = lambda *a, **k: (_ for _ in ()).throw(OSError('disk full'))
        try:
            got = self.run_sweep()
        finally:
            self.mod._store_failure = real
        self.assertEqual(got['failed'], 1)
        self.assertIsNotNone(self.host('w1'))


class TestTheResults(Sweep):
    def test_a_host_is_checked_against_what_the_nvd_said(self):
        self.zip_chrome()
        got = self.run_sweep()
        self.assertEqual((got['hosts'], got['wanted'], got['fetched'], got['results']), (1, 2, 2, 1))
        res = self.host('w1')
        self.assertEqual((res['listed'], res['checked'], res['not_checked'], res['reasons']), (3, 2, 1, {'no_catalog': 1}))
        self.assertEqual([(f['id'], f['sev'], f['app'], f['fixed_in']) for f in res['findings']],
                         [('CVE-2099-0601', 'critical', 'Google Chrome', '158.0.1'), ('CVE-2099-0501', 'high', '7-Zip 23.01 (x64)', '24.07')])
        self.assertEqual((res['at'], res['name']), (self.t, 'w1'))
        self.assertEqual(res['feed_at'], self.t)
        self.assertEqual(self.results()['feed']['wanted'], 2)
        self.assertEqual(self.results()['feed']['cached'], 2)

    def test_a_result_is_worked_out_again_only_when_something_it_depends_on_changed(self):
        self.zip_chrome()
        self.run_sweep()
        evaluated = []
        real = W.evaluate_host
        W.evaluate_host = lambda *a, **k: (evaluated.append(1), real(*a, **k))[1]
        try:
            self.run_sweep(advance=HOUR)
            self.assertEqual(len(evaluated), 0)
            self.windows_host('w2', [win_row('7-Zip 19.00 (x64)', '19.00')])
            self.run_sweep(advance=HOUR)
            self.assertEqual(len(evaluated), 1, 'one host is new, the other did not change')
            self.windows_host('w2', [win_row('7-Zip 24.07 (x64)', '24.07')])
            self.run_sweep(advance=HOUR)
            self.assertEqual(len(evaluated), 2, 'a list that changed')
            self.run_sweep(advance=DAY)
            self.assertEqual(len(evaluated), 4, 'both hosts have 7-Zip, and its answer was downloaded again')
        finally:
            W.evaluate_host = real

    def test_a_host_whose_products_did_not_change_is_not_worked_out_again_when_another_product_is(self):
        self.zip_chrome()
        self.windows_host('w2', [win_row('Mozilla Firefox (x64 en-US)', '125.0.1')])
        self.run_sweep()
        evaluated = []
        real = W.evaluate_host
        W.evaluate_host = lambda rows, *a, **k: (evaluated.append(rows[0]['name']), real(rows, *a, **k))[1]
        try:
            self.cache_age(FIREFOX)
            self.run_sweep(advance=HOUR)
        finally:
            W.evaluate_host = real
        self.assertEqual(evaluated, ['Mozilla Firefox (x64 en-US)'])

    def cache_age(self, key):
        c = self.cache()
        c[key]['fetched_at'] = self.t - 2 * DAY
        self.api.save(self.api.WINAPP_CVE_CACHE_FILE, c)
        self.api._LOAD_CACHE.clear()

    def test_the_result_is_worked_out_again_after_an_upgrade_that_changes_the_catalog_or_the_server(self):
        self.zip_chrome()
        self.run_sweep()
        before = self.host('w1')['stamp']
        self.assertIn(self.api.SERVER_VERSION, before)
        self.assertIn(W.CATALOG_STAMP, before)
        with mock.patch.object(W, 'CATALOG_STAMP', 'another'):
            self.run_sweep(advance=HOUR)
        self.assertNotEqual(self.host('w1')['stamp'], before)

    def test_a_host_that_is_gone_or_has_no_windows_list_loses_its_result(self):
        self.zip_chrome()
        self.windows_host('w2', [win_row('7-Zip 19.00 (x64)', '19.00')])
        self.run_sweep()
        self.assertEqual(sorted(self.results()['hosts']), ['w1', 'w2'])
        del self.devices['w2']
        self.packages['w1']['pkg_manager'] = 'apt'
        self.store()
        self.run_sweep(advance=HOUR)
        self.assertEqual(self.results()['hosts'], {})

    def test_an_installation_with_no_windows_host_writes_nothing(self):
        self.linux_host('l1')
        got = self.run_sweep()
        self.assertEqual((got['hosts'], got['wanted'], got['fetched'], got['results']), (0, 0, 0, 0))
        self.assertFalse(self.api.backend_exists(self.api.WINAPP_CVES_FILE))
        self.assertFalse(self.api.backend_exists(self.api.WINAPP_CVE_CACHE_FILE))

    def test_the_hosts_have_a_result_before_the_first_download_and_it_says_nothing_was_checked(self):
        self.zip_chrome()
        self.nvd.fail[ZIP] = TimeoutError('timed out')
        self.run_sweep()
        res = self.host('w1')
        self.assertEqual(res['checked'], 0)
        self.assertEqual(res['findings'], [])

    def test_the_cut_flag_of_a_list_is_kept(self):
        self.zip_chrome()
        self.packages['w1']['cut'] = True
        self.store()
        self.run_sweep()
        self.assertIs(self.host('w1')['cut'], True)


class TestTheSweepThatStartsIt(Sweep):
    def test_a_sweep_that_is_not_due_does_nothing(self):
        self.put(last_winapp_cve_run=int(time.time()))
        before = json.dumps(self.api.load(self.api.CONFIG_FILE), sort_keys=True)
        self.mod.run_winapp_cve_if_due()
        self.assertEqual(self.detached, [])
        self.assertEqual(json.dumps(self.api.load(self.api.CONFIG_FILE), sort_keys=True), before, 'not even the settings document is written')

    def test_a_sweep_that_is_due_claims_its_slot_and_starts_one_run(self):
        self.put()
        self.mod.run_winapp_cve_if_due()
        self.assertEqual([f.__name__ for f in self.detached], ['poll_once'])
        stamp = self.api.load(self.api.CONFIG_FILE)['last_winapp_cve_run']
        self.assertLessEqual(abs(stamp - int(time.time())), 2)
        self.mod.run_winapp_cve_if_due()
        self.assertEqual(len(self.detached), 1, 'the second request finds the slot taken')

    def test_the_slot_is_free_again_after_the_interval(self):
        self.put(last_winapp_cve_run=int(time.time()) - self.mod.EVERY_S - 5)
        self.mod.run_winapp_cve_if_due()
        self.assertEqual(len(self.detached), 1)

    def test_a_stamp_that_is_not_a_time_is_a_slot_that_is_free(self):
        for junk in ('x', True, None, -5, [], {}, int(time.time()) + 10**6):
            self.detached.clear()
            self.put(last_winapp_cve_run=junk)
            with self.subTest(junk=junk):
                self.mod.run_winapp_cve_if_due()
                self.assertEqual(len(self.detached), 1)

    def test_a_request_that_read_the_slot_as_free_looks_again_inside_the_lock(self):
        # two requests find it due together: the other one claimed the slot between this one's cheap read and its turn at the lock
        self.put(last_winapp_cve_run=int(time.time()))
        real = self.api._config_ro
        self.api._config_ro = lambda: {}
        try:
            self.mod.run_winapp_cve_if_due()
        finally:
            self.api._config_ro = real
        self.assertEqual(self.detached, [], 'the second of two requests that both found it due starts nothing')
        self.put()
        self.api._config_ro = lambda: {}
        try:
            self.mod.run_winapp_cve_if_due()
        finally:
            self.api._config_ro = real
        self.assertEqual(len(self.detached), 1, 'the control: with the slot free inside the lock too, the run starts')

    def test_the_slot_is_claimed_before_the_run_is_forked(self):
        order = []
        real = self.api._LockedUpdate
        self.api._run_detached = lambda fn: order.append('detached')

        def spy(path, *a, **k):
            if Path(path).name == 'config.json':
                order.append('claim')
            return real(path, *a, **k)
        self.put()
        self.api._LockedUpdate = spy
        try:
            self.mod.run_winapp_cve_if_due()
        finally:
            self.api._LockedUpdate = real
        self.assertEqual(order, ['claim', 'detached'])

    def test_the_sweep_is_in_both_registries_and_the_request_path(self):
        import scheduler
        self.assertIn('run_winapp_cve_if_due', scheduler.CADENCE)
        src = (_ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8')
        self.assertIn("_safe(run_winapp_cve_if_due, 'run_winapp_cve_if_due')", src)
        self.assertTrue(callable(self.api.run_winapp_cve_if_due))
        self.assertGreaterEqual(self.mod.EVERY_S, 600)
        self.assertGreaterEqual(self.mod.REFRESH_S, DAY, 'a product is not asked more than once a day')


class TestTheStores(Sweep):
    def test_a_deleted_host_takes_its_result_and_the_feed_stays(self):
        self.zip_chrome()
        self.windows_host('w2', [win_row('7-Zip 19.00 (x64)', '19.00')])
        self.run_sweep()
        self.assertTrue(self.api._purge_device('w1'))
        got = self.results()
        self.assertEqual(sorted(got['hosts']), ['w2'])
        self.assertIn('last_run', got['feed'])

    def test_the_rule_is_in_the_table_the_purge_reads(self):
        import host_purge
        self.assertIn('winapp_cves.json', host_purge.STORES)
        doc = {'hosts': {'h1': {'at': 1}, 'h2': {'at': 1}}, 'feed': {'last_run': 5}}
        self.assertEqual(host_purge.apply('winapp_cves.json', doc, 'h1'), 1)
        self.assertEqual(doc, {'hosts': {'h2': {'at': 1}}, 'feed': {'last_run': 5}})
        self.assertNotIn('winapp_cve_cache.json', host_purge.STORES, 'the cache is by product and names no host')

    def test_both_stores_have_a_shape_that_repairs_what_a_hand_edit_leaves(self):
        import store_shapes
        self.assertIn('winapp_cves.json', store_shapes.SHAPES)
        self.assertIn('winapp_cve_cache.json', store_shapes.SHAPES)
        hostile = {'hosts': ['x'], 'feed': 'x'}
        fixed = store_shapes.normalize('winapp_cves.json', json.loads(json.dumps(hostile)))
        self.assertEqual(fixed, {'hosts': {}, 'feed': {}})
        fixed = store_shapes.normalize('winapp_cves.json', {'hosts': {'a': 'x', 'b': 5, 'c': {'at': '12', 'findings': 'x', 'apps': {'a': 1}, 'products': [1, 'p']}}})
        self.assertEqual(list(fixed['hosts']), ['c'], 'a row that is not a map is left out')
        self.assertEqual(fixed['hosts']['c']['at'], 12)
        self.assertEqual((fixed['hosts']['c']['findings'], fixed['hosts']['c']['apps']), ([], []))
        self.assertEqual(store_shapes.normalize('winapp_cve_cache.json', {'k': 'x', 'j': {'cves': 'x', 'fetched_at': 'y'}, 'ok': {'cves': [{'id': 'CVE-2099-0001'}, 5], 'total': 2}}),
                         {'j': {'cves': []}, 'ok': {'cves': [{'id': 'CVE-2099-0001'}], 'total': 2}})
        self.assertEqual(store_shapes.normalize('winapp_cve_cache.json', []), {})

    def test_a_cache_or_a_result_the_sweep_cannot_read_is_worked_around_and_not_a_failure(self):
        self.zip_chrome()
        self.api.save(self.api.WINAPP_CVE_CACHE_FILE, {ZIP: 'x', CHROME: {'cves': 'x'}})
        self.api.save(self.api.WINAPP_CVES_FILE, {'hosts': ['x'], 'feed': 5})
        self.api._LOAD_CACHE.clear()
        got = self.run_sweep()
        self.assertEqual((got['fetched'], got['failed']), (2, 0))
        self.assertEqual(self.host('w1')['checked'], 2)

    def test_the_cache_is_read_by_the_sweep_alone(self):
        for name in ('winapp_cve_handlers.py',):
            src = (_ROOT / 'server' / 'cgi-bin' / name).read_text(encoding='utf-8')
            for fn in ('handle_winapp_cves', 'handle_device_winapp_cves', 'feed_view'):
                body = src[src.index('def %s(' % fn):]
                body = body[:body.index('\ndef ', 10)] if '\ndef ' in body[10:] else body
                self.assertNotIn('WINAPP_CVE_CACHE_FILE', body, f'{fn} must not read the records of the NVD (megabytes): a page is built from the results alone')

    def test_the_export_that_goes_to_support_leaves_out_the_public_records_and_keeps_the_results(self):
        # the records of one large product are 12 MB as the export writes them (indented), and the next sweep downloads them again
        api = self.api
        api.require_admin_auth = lambda *a, **k: 'admin'
        api._run_data_backup = lambda *a, **k: None
        self.zip_chrome()
        self.run_sweep()
        self.assertTrue(self.cache() and (self.results().get('hosts') or {}), 'control: the sweep wrote both stores')
        api._LOAD_CACHE.clear()
        out = io.TextIOWrapper(io.BytesIO(), encoding='utf-8', write_through=True)
        with contextlib.redirect_stdout(out):
            try:
                api.handle_export()
            except SystemExit:
                pass
        head, _, body = out.buffer.getvalue().partition(b'\n\n')
        self.assertIn(b'application/zip', head)
        with zipfile.ZipFile(io.BytesIO(body)) as zf:
            names = set(zf.namelist())
        self.assertIn('winapp_cves.json', names)
        self.assertIn('devices.json', names, 'control: the rest of the export is there')
        self.assertNotIn('winapp_cve_cache.json', names)


class TestNothingIsSentAboutAHostOrAlertedOn(Sweep):
    def test_the_sweep_raises_no_alert_and_adds_nothing_to_the_inbox(self):
        self.zip_chrome()
        self.run_sweep()
        self.assertEqual(self.fired, [], 'no event, no webhook')
        self.assertFalse(self.api.backend_exists(self.api.ALERTS_FILE) and (self.api.load(self.api.ALERTS_FILE) or {}).get('alerts'))
        src = (_ROOT / 'server' / 'cgi-bin' / 'winapp_cve_handlers.py').read_text(encoding='utf-8')
        for call in ('fire_webhook', '_record_alert', '_record_fleet_event', 'audit_log', 'queue_fleet_scan'):
            self.assertNotIn(call, src, 'information only: ' + call)

    def test_the_catalog_pages_show_no_product_the_viewer_may_not_see(self):
        self.zip_chrome()
        self.run_sweep()
        view = self.mod.feed_view(self.results())
        self.assertEqual(set(view), {'every', 'refresh', 'last_run', 'last_ok', 'last_error', 'last_error_at'})
        self.assertNotIn('wanted', view)
        self.assertNotIn('cached', view)


if __name__ == '__main__':
    unittest.main()
