#!/usr/bin/env python3
"""8.0.2: the operations that the dispatcher serves by code are in the OpenAPI document.

The reference says everything shipped is in the OpenAPI document and on the Swagger page, and it is built from the dispatcher's own rows by a line parser. A router that splits the path in
code and calls the handler is not a row, so the parser cannot read it, and the authorization matrix (which lists the routed operations by import and compares them with the document)
found 19 that were missing: the save of a host's form (`POST /api/devices/{id}`), the ACME detail and its actions, the edit and delete of a CMDB document, a rollout's action, a Proxmox
guest's action, a ticket's attachment, a host's metric thresholds and the config revision of a host. `api._OPENAPI_CODE_ROUTES` declares them.

What this holds: each declared operation is in the document the server serves; each is still routed (an operation that nothing serves any more answers the dispatcher's own
`{"error": "Not found"}`, which two paths that no router serves show on the same stack); and the line parser does not read any of them, so the list shrinks the day the parser learns to.
"""
import pathlib
import re
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import real_stack  # noqa: E402

_CGI = real_stack.CGI

_DRIVER = r'''
import json as _json
spec = call('GET', '/api/openapi.json', SESS['admin'])[1] or {}
out['paths'] = sorted((m.upper(), '/api' + p) for p, v in (spec.get('paths') or {}).items() for m in v if m.upper() in ('GET', 'POST', 'PUT', 'PATCH', 'DELETE'))
out['declared'] = [list(t) for t in getattr(api, '_OPENAPI_CODE_ROUTES', ())]
# the parser alone: the declared routes taken out of the sum
saved = getattr(api, '_OPENAPI_CODE_ROUTES', ())
api._OPENAPI_CODE_ROUTES = ()
api._DISPATCHER_ROUTES_CACHE = None
parsed = [list(t) for t in api._dispatcher_routes()]
api._OPENAPI_CODE_ROUTES = saved
api._DISPATCHER_ROUTES_CACHE = None
out['parsed'] = parsed
fill = lambda p: re.sub(r'\{[^}]*\}', lambda m: 'web1' if m.group(0) == '{device_id}' else 'x', p)
rows = []
for m, p in out['declared']:
    r = call(m, fill(p), SESS['admin'], {} if m != 'GET' else None)
    rows.append([m, p, r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None])
for p in ('/api/no-such-route-at-all', '/api/devices/web1/no-such-subroute'):
    r = call('POST', p, SESS['admin'], {})
    rows.append(['CONTROL', p, r[0], (r[1] or {}).get('error') if isinstance(r[1], dict) else None])
out['probe'] = rows
'''
_DRIVER = 'import re\n' + _DRIVER


class TestTheCodeRoutesAreInTheDocument(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.out = real_stack.run(_DRIVER)

    def test_the_list_is_the_19_the_matrix_found(self):
        self.assertEqual(len(self.out['declared']), 19)
        self.assertEqual(len({tuple(t) for t in self.out['declared']}), 19, 'a route is declared twice')

    def test_every_declared_operation_is_in_the_document_the_server_serves(self):
        have = {tuple(t) for t in self.out['paths']}
        missing = [t for t in self.out['declared'] if tuple(t) not in have]
        self.assertEqual(missing, [], 'declared, and not in /api/openapi.json')

    def test_every_declared_operation_is_still_routed(self):
        controls = [r for r in self.out['probe'] if r[0] == 'CONTROL']
        self.assertEqual([c[2:] for c in controls], [[404, 'Not found']] * 2, 'the control: a path that no router serves answers the dispatcher\'s own Not found')
        gone = [r[:2] for r in self.out['probe'] if r[0] != 'CONTROL' and (r[2], r[3]) == (404, 'Not found')]
        self.assertEqual(gone, [], 'declared, and the dispatcher no longer serves it: take it off `_OPENAPI_CODE_ROUTES`')

    def test_the_line_parser_reads_none_of_them(self):
        parsed = {tuple(t) for t in self.out['parsed']}
        already = [t for t in self.out['declared'] if tuple(t) in parsed]
        self.assertEqual(already, [], 'the parser reads these now: take them off `_OPENAPI_CODE_ROUTES`')

    def test_every_row_of_the_api_guide_is_an_operation_of_the_document(self):
        """The guide is a hand-written tour (125 rows with a method and a path at 8.0.2). A row that names a route that does not exist, or a verb it does not answer, sends a reader to a 404."""
        norm = lambda p: re.sub(r'^/api/v1(?=/)', '/api', re.sub(r'\{[^}]*\}|:[A-Za-z_][A-Za-z0-9_]*', '{}', p.rstrip('/')) or '/')
        have = {(m, norm(p)) for m, p in (tuple(t) for t in self.out['paths'])}
        rows = []
        for n, line in enumerate((_CGI.parent.parent / 'docs' / 'api.md').read_text(encoding='utf-8').splitlines(), 1):
            m = re.match(r'^\|\s*`?((?:GET|POST|PUT|PATCH|DELETE)(?:\s*/\s*(?:GET|POST|PUT|PATCH|DELETE))*)`?\s*\|\s*`([^`]+)`\s*\|', line)
            if m:
                rows += [(n, v.strip(), m.group(2).strip()) for v in re.split(r'\s*/\s*', m.group(1))]
        self.assertGreaterEqual(len(rows), 120, 'the guide was not read: %d rows' % len(rows))
        missing = [f'line {n}: {v} {p}' for n, v, p in rows if (v, norm(p.split('?')[0])) not in have]
        self.assertEqual(missing, [], 'rows of docs/api.md that no operation of the OpenAPI document answers')

    def test_the_reference_page_row_for_the_host_form_is_routed_and_documented(self):
        """docs/api.md lists `POST /api/devices/:id`; it is one of the 19, and it was the one row of the page that the document did not hold."""
        text = (_CGI.parent.parent / 'docs' / 'api.md').read_text(encoding='utf-8')
        self.assertTrue(re.search(r'\|\s*`POST`\s*\|\s*`/api/devices/:id`', text))
        self.assertIn(['POST', '/api/devices/{device_id}'], self.out['declared'])


if __name__ == '__main__':
    unittest.main()
