#!/usr/bin/env python3
"""The vendored Swagger UI must draw the API reference, not merely sit on disk with a matching hash.

`tests/test_v643_sri_pins_match.py` holds each pin in `swagger.html` to the bytes of its file. That is half of a Swagger update: the first attempt at the
5.32.6 -> 5.32.13 swap replaced both files, left both hashes stale, and the page rendered completely blank with the only evidence in the console. This file is
the other half, the one every swap had so far done by hand ("booted signed in, in Chromium": VENDORED.md): the page, as served, with its own pins, draws the spec.

WHAT IT DRIVES: the real `swagger.html`, the real `static/` tree (the vendored bundle and stylesheet, `swagger.css`, `swagger-init.js`) over http, and a small spec
served at `/api/openapi.json` for a browser that holds a session token (without one `swagger-init.js` shows a "Not logged in" panel and never reaches the library, which
is how an earlier hand check reported zero operations for the shipped files too). It asserts:

  * the page reports "Loaded" and the version of the spec, and `SwaggerUIBundle` is a function;
  * every operation of the spec is drawn, the stylesheet is applied (its rules are in the page), and an operation opens;
  * "Try it out" sends the request with the session token in `X-Token`: that is the product's one integration point with the library (`requestInterceptor`);
  * the console and the network stay clean;
  * the control: with one pin altered the browser refuses the bundle, nothing is drawn and the console says why. Without it a green run could mean "the pins do
    nothing" as easily as "the page works".
"""
import functools
import http.server
import json
import os
import re
import sys
import tempfile
import threading
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import browser_required

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-swagger-'))

try:
    from playwright.sync_api import sync_playwright
except ImportError:                                     # pragma: no cover
    sync_playwright = None

_HTML = _ROOT / 'server' / 'html'
_TOKEN = 'swagger-boot-token'

_SPEC = {
    'openapi': '3.0.3',
    'info': {'title': 'RemotePower API', 'version': '8.0.2'},
    'tags': [{'name': 'system', 'description': 'Server'}, {'name': 'hosts', 'description': 'Managed hosts'}],
    'paths': {
        '/api/health': {'get': {
            'tags': ['system'], 'summary': 'Health probe',
            'responses': {'200': {'description': 'ok', 'content': {'application/json': {'schema': {'$ref': '#/components/schemas/Health'}}}}}}},
        '/api/devices': {
            'get': {'tags': ['hosts'], 'summary': 'List hosts',
                    'parameters': [{'name': 'limit', 'in': 'query', 'required': False, 'schema': {'type': 'integer'}}],
                    'responses': {'200': {'description': 'the hosts'}}},
            'post': {'tags': ['hosts'], 'summary': 'Add a host',
                     'requestBody': {'content': {'application/json': {'schema': {'type': 'object', 'properties': {'name': {'type': 'string'}}}}}},
                     'responses': {'201': {'description': 'created'}}}},
        '/api/devices/{device_id}': {'get': {
            'tags': ['hosts'], 'summary': 'One host',
            'parameters': [{'name': 'device_id', 'in': 'path', 'required': True, 'schema': {'type': 'string'}}],
            'responses': {'200': {'description': 'the host'}, '404': {'description': 'no such host'}}}},
    },
    'components': {'schemas': {'Health': {'type': 'object', 'properties': {'status': {'type': 'string'}, 'version': {'type': 'string'}}}}},
}
_OPERATIONS = sum(1 for item in _SPEC['paths'].values() for k in item if k in ('get', 'post', 'put', 'patch', 'delete'))

_TYPES = {'.js': 'application/javascript', '.css': 'text/css', '.html': 'text/html; charset=utf-8', '.png': 'image/png', '.ico': 'image/x-icon'}


class _Handler(http.server.BaseHTTPRequestHandler):
    """The real pages and static files, one stub API route, and a record of what the browser sent."""
    tamper = False          # serve swagger.html with the bundle's pin altered
    seen = []               # (path, headers) of every /api request

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype):
        self.send_response(code)
        self.send_header('Content-Type', ctype)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split('?', 1)[0]
        if path.startswith('/api/'):
            type(self).seen.append((path, {k.lower(): v for k, v in self.headers.items()}))
            if path == '/api/openapi.json':
                return self._send(200, json.dumps(_SPEC).encode(), 'application/json')
            if path == '/api/health':
                return self._send(200, b'{"status": "ok", "version": "8.0.2"}', 'application/json')
            return self._send(404, b'{"error": "no such route"}', 'application/json')
        rel = 'swagger.html' if path in ('/', '/swagger.html') else path.lstrip('/')
        f = (_HTML / rel).resolve()
        if _HTML.resolve() not in f.parents or not f.is_file():
            return self._send(404, b'not found', 'text/plain')
        body = f.read_bytes()
        if rel == 'swagger.html' and type(self).tamper:
            text = body.decode()
            m = re.search(r'(swagger-ui-bundle\.min\.js[^>]*?integrity="sha384-)([A-Za-z0-9+/=]+)', text, re.S)
            assert m, 'the bundle tag no longer has a pin: the control would measure nothing'
            flipped = ('A' if m.group(2)[0] != 'A' else 'B') + m.group(2)[1:]
            text = text[:m.start(2)] + flipped + text[m.end(2):]
            body = text.encode()
        return self._send(200, body, _TYPES.get(f.suffix, 'application/octet-stream'))


class _Boot(unittest.TestCase):
    __test__ = False

    @classmethod
    def setUpClass(cls):
        if sync_playwright is None:
            browser_required.skip_or_fail('playwright not installed')
        for rel in ('swagger.html', 'static/vendor/swagger-ui/swagger-ui-bundle.min.js', 'static/vendor/swagger-ui/swagger-ui.min.css',
                    'static/js/swagger-init.js', 'static/css/swagger.css'):
            if not (_HTML / rel).is_file():
                raise unittest.SkipTest(f'{rel} not in this tree')
        cls.srv = http.server.ThreadingHTTPServer(('127.0.0.1', 0), functools.partial(_Handler))
        cls.port = cls.srv.server_address[1]
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls._pw = sync_playwright().start()
        try:
            cls.browser = cls._pw.chromium.launch()
        except Exception as exc:
            cls._pw.stop()
            cls.srv.shutdown()
            browser_required.skip_or_fail(f'chromium not available: {exc}')

    @classmethod
    def tearDownClass(cls):
        for close in (getattr(cls, 'browser', None), getattr(cls, '_pw', None)):
            try:
                close.close() if hasattr(close, 'close') else close.stop()
            except Exception:
                pass
        try:
            cls.srv.shutdown()
            cls.srv.server_close()
        except Exception:
            pass

    def _open(self, tamper=False):
        _Handler.tamper = tamper
        _Handler.seen = []
        self.page = self.browser.new_page()
        self.errors = []
        self.failed = []
        self.page.on('pageerror', lambda e: self.errors.append(str(e)[:300]))
        self.page.on('console', lambda m: self.errors.append('console: ' + m.text[:300]) if m.type == 'error' else None)
        self.page.on('response', lambda r: self.failed.append(f'{r.status} {r.url}') if r.status >= 400 else None)
        self.page.on('requestfailed', lambda r: self.failed.append(f'failed {r.url}'))
        self.page.add_init_script(f"localStorage.setItem('rp_token', '{_TOKEN}')")
        self.page.goto(f'http://127.0.0.1:{self.port}/swagger.html')

    def tearDown(self):
        _Handler.tamper = False
        try:
            self.page.close()
        except Exception:
            pass


class TestVendoredSwaggerBoots(_Boot):
    __test__ = True

    def setUp(self):
        self._open()
        self.page.wait_for_selector('.swagger-ui .opblock', timeout=30000)

    def test_the_page_reports_loaded_and_the_spec_version(self):
        self.assertEqual(self.page.inner_text('#rp-status').strip(), 'Loaded')
        self.assertEqual(self.page.inner_text('#rp-version').strip(), 'v' + _SPEC['info']['version'])
        self.assertEqual(self.page.evaluate('() => typeof window.SwaggerUIBundle'), 'function')
        self.assertEqual(self.page.evaluate('() => typeof window.ui'), 'object', 'swagger-init.js did not keep the ui it built')

    def test_every_operation_of_the_spec_is_drawn(self):
        self.assertEqual(self.page.locator('.swagger-ui .opblock').count(), _OPERATIONS)
        titles = [t.strip() for t in self.page.locator('.swagger-ui .opblock-summary-description').all_inner_texts()]
        for want in ('Health probe', 'List hosts', 'Add a host', 'One host'):
            self.assertIn(want, titles)

    def test_the_stylesheet_is_applied(self):
        """A refused stylesheet leaves the operations drawn as bare text, which a count of nodes does not see."""
        rules = self.page.evaluate("""() => {
          const s = [...document.styleSheets].find(x => (x.href || '').includes('swagger-ui.min.css'));
          return s ? s.cssRules.length : -1;
        }""")
        self.assertGreater(rules, 500, f'swagger-ui.min.css has {rules} rules in the page')
        # The first operation block is a flex row with a coloured border once the sheet applies.
        border = self.page.evaluate("() => getComputedStyle(document.querySelector('.swagger-ui .opblock')).borderTopLeftRadius")
        self.assertNotIn(border, ('0px', ''), 'the operation blocks have no rounded border: the stylesheet did not apply')

    def test_an_operation_opens(self):
        """The second operation takes a query parameter: opening it must draw the parameter table and the responses."""
        self.page.locator('.swagger-ui .opblock-summary').nth(1).click()
        self.page.wait_for_selector('.swagger-ui .opblock.is-open .parameter__name', timeout=10000)
        names = [t.strip() for t in self.page.locator('.swagger-ui .opblock.is-open .parameter__name').all_inner_texts()]
        self.assertTrue(any(n.startswith('limit') for n in names), f'the limit parameter is not drawn: {names}')
        self.assertGreaterEqual(self.page.locator('.swagger-ui .opblock.is-open .responses-table').count(), 1)

    def test_try_it_out_sends_the_session_token(self):
        """The one integration point: swagger-init.js's requestInterceptor adds X-Token to every request.

        swagger-init.js sets `tryItOutEnabled: true`, so an operation opens ready to run: its button already reads Cancel, and pressing "Try it out" again would turn it off.
        """
        self.page.locator('.swagger-ui .opblock-summary').first.click()
        self.page.wait_for_selector('.swagger-ui .opblock.is-open button.try-out__btn.cancel', timeout=10000)
        self.page.locator('.swagger-ui .opblock.is-open button.execute').click()
        self.page.wait_for_selector('.swagger-ui .opblock.is-open .live-responses-table', timeout=15000)
        calls = [h for p, h in _Handler.seen if p == '/api/health']
        self.assertTrue(calls, 'Try it out sent no request to /api/health')
        self.assertEqual(calls[-1].get('x-token'), _TOKEN)

    def test_the_spec_fetch_carries_the_token_too(self):
        spec_calls = [h for p, h in _Handler.seen if p == '/api/openapi.json']
        self.assertTrue(spec_calls)
        self.assertEqual(spec_calls[0].get('x-token'), _TOKEN)

    def test_no_console_error_and_no_failed_request(self):
        self.page.wait_for_timeout(500)
        self.assertEqual(self.errors, [], f'errors while the page booted: {self.errors}')
        self.assertEqual(self.failed, [], f'failed requests while the page booted: {self.failed}')


class TestAnAlteredPinIsRefused(_Boot):
    """The control. A pin that does not match makes the browser refuse the bundle: nothing is drawn, and the console says why."""
    __test__ = True

    def test_a_wrong_pin_draws_nothing_and_says_so(self):
        self._open(tamper=True)
        self.page.wait_for_timeout(2500)
        self.assertEqual(self.page.evaluate('() => typeof window.SwaggerUIBundle'), 'undefined', 'the bundle ran although its pin is wrong')
        self.assertEqual(self.page.locator('.swagger-ui .opblock').count(), 0)
        self.assertTrue(any('integrity' in e.lower() for e in self.errors), f'the console did not name the integrity failure: {self.errors}')


if __name__ == '__main__':
    unittest.main()
