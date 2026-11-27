#!/usr/bin/env python3
"""The Data Explorer is a tool an AI client can call (8.0.2, data binding).

The assistant could search the knowledge index and read one host's page at a time, and it could not ask the question the Data Explorer answers best: which hosts have an operating
system past its end of life, which volumes are more than 90% full, which extensions can read every site. `query_fleet` is the seventeenth read tool of the hosted endpoint and a tool
of the local bridge, with the same description and schema in both. Called with no arguments it lists the entities and their fields; called with an entity and a condition it
returns a page of rows (25 by default, at most 100) for the hosts the key may see. It only reads: the server validates the condition against the fields of the entity and answers a 400
with the reason, which the model reads and corrects.

Held here: the arguments each side builds (the bridge with a stand-in for its one HTTP function, the endpoint with a stand-in for the host's read), and the real thing, `POST /api/mcp` with the keys of the platform operator, a tenant and a read-only role, is in tests/test_v800_mcp_http.py beside the
endpoint's other served tests (`TestQueryFleetIsWhatTheCallerMayRead`), which carry the harness that makes the nested read work.
"""
import importlib.util
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-mcp-query-'))
_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

import mcp_http as M  # noqa: E402

BRIDGE = _ROOT / 'mcp' / 'remotepower-mcp.py'


def rpc(name, arguments, msg_id=1):
    return {'jsonrpc': '2.0', 'id': msg_id, 'method': 'tools/call', 'params': {'name': name, 'arguments': arguments}}


class _Fetch:
    """The host's read, as a table: remembers what it was asked."""

    def __init__(self, table):
        self.table, self.calls = table, []

    def __call__(self, path, method='GET', body=None):
        self.calls.append((method, path, body))
        value = self.table.get('%s %s' % (method, path))
        if isinstance(value, M.FetchError):
            raise value
        if value is None:
            raise M.FetchError(404, 'Not found')
        return value


def answer_text(answer):
    return answer['result']['content'][0]['text']


class TestTheArgumentsOfTheEndpointsTool(unittest.TestCase):

    def call(self, arguments, table=None):
        fetch = _Fetch(table if table is not None else {'POST /api/query': {'ok': True, 'entity': 'volumes', 'rows': [{'a': 1}], 'meta': {'total': 1, 'limit': 25, 'truncated': False}}})
        status, answer = M.handle(rpc('query_fleet', arguments), fetch, 'x')
        self.assertEqual(status, 200)
        return answer, fetch

    def test_without_an_entity_it_lists_the_entities_and_asks_nothing_else(self):
        answer, fetch = self.call({}, {'GET /api/query/fields': {'ok': True, 'entities': {'volumes': ['path'], 'devices': ['name']}}})
        self.assertEqual(json.loads(answer_text(answer)), {'entities': {'volumes': ['path'], 'devices': ['name']}})
        self.assertEqual(fetch.calls, [('GET', '/api/query/fields', None)])
        answer, fetch = self.call({'entity': ''}, {'GET /api/query/fields': {'entities': {}}})
        self.assertEqual(fetch.calls, [('GET', '/api/query/fields', None)])

    def test_with_an_entity_it_posts_the_condition_and_a_small_page(self):
        where = {'field': 'percent', 'op': 'gt', 'value': 90}
        answer, fetch = self.call({'entity': 'volumes', 'where': where, 'sort': 'percent', 'sort_desc': True})
        self.assertEqual(fetch.calls, [('POST', '/api/query', {'entity': 'volumes', 'where': where, 'sort': 'percent', 'sort_desc': True, 'limit': 25})])
        shown = json.loads(answer_text(answer))
        self.assertEqual((shown['entity'], shown['total'], shown['shown'], shown['truncated'], shown['rows']), ('volumes', 1, 1, False, [{'a': 1}]))

    def test_the_page_is_at_most_a_hundred_rows_and_a_limit_that_is_not_a_whole_number_is_the_default(self):
        for given, want in ((500, 100), (100, 100), (7, 7), (0, 1), (-5, 1), (None, 25), ('9', 25), (True, 25), (5.5, 25), ([3], 25)):
            with self.subTest(limit=given):
                _a, fetch = self.call({'entity': 'volumes', 'limit': given})
                self.assertEqual(fetch.calls[0][2]['limit'], want)

    def test_a_direction_is_only_sent_with_a_sort_and_only_true_means_descending(self):
        _a, fetch = self.call({'entity': 'volumes', 'sort_desc': True})
        self.assertNotIn('sort_desc', fetch.calls[0][2])
        for given, want in ((True, True), ('true', False), (1, False), (None, False)):
            _a, fetch = self.call({'entity': 'volumes', 'sort': 'path', 'sort_desc': given})
            self.assertIs(fetch.calls[0][2]['sort_desc'], want)

    def test_an_argument_of_the_wrong_kind_is_refused_before_anything_is_read(self):
        for arguments, words in (({'entity': 5}, "'entity' must be text"), ({'entity': ['volumes']}, "'entity' must be text"), ({'entity': 'volumes', 'where': 'x'}, "'where' must be an object"),
                                 ({'entity': 'volumes', 'where': [1]}, "'where' must be an object")):
            with self.subTest(arguments=arguments):
                answer, fetch = self.call(arguments)
                self.assertTrue(answer['result']['isError'])
                self.assertIn(words, answer_text(answer))
                self.assertEqual(fetch.calls, [])

    def test_a_long_entity_name_is_cut_and_the_servers_refusal_is_the_tools_answer(self):
        answer, fetch = self.call({'entity': 'x' * 500}, {'POST /api/query': M.FetchError(400, "unknown entity: 'xxx'. Choose from: ['devices']")})
        self.assertEqual(len(fetch.calls[0][2]['entity']), 60)
        self.assertEqual((answer['result']['isError'], answer_text(answer)), (True, "HTTP 400: unknown entity: 'xxx'. Choose from: ['devices']"))

    def test_a_big_answer_is_cut_to_what_one_result_may_carry_and_says_so(self):
        rows = [{'device_name': 'web%03d' % i, 'path': '/srv/data/%d' % i, 'note': 'x' * 200} for i in range(300)]
        answer, _f = self.call({'entity': 'volumes', 'limit': 100}, {'POST /api/query': {'entity': 'volumes', 'rows': rows, 'meta': {'total': 300, 'truncated': False}}})
        shown = json.loads(answer_text(answer))
        self.assertTrue(shown.get('truncated'))
        self.assertLess(len(answer_text(answer)), M.MAX_RESULT_CHARS + 200)


class TestTheBridgesTool(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('rp_mcp_bridge_query', BRIDGE)
        cls.bridge = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.bridge)

    def setUp(self):
        self.calls = []
        self.answer = {'ok': True, 'entity': 'volumes', 'rows': [{'a': 1}, {'a': 2}], 'meta': {'total': 40, 'limit': 25, 'truncated': True}}
        self._api = self.bridge._api
        self.bridge._api = lambda method, path, body=None, mcp_prompt=None: (self.calls.append((method, path, body)), self.answer)[1]
        self.addCleanup(setattr, self.bridge, '_api', self._api)

    def test_it_is_a_read_tool_with_the_endpoints_description_and_schema(self):
        tool = self.bridge.TOOLS['query_fleet']
        self.assertEqual((tool['description'], tool['inputSchema']), (M.TOOLS['query_fleet']['description'], M.TOOLS['query_fleet']['inputSchema']))
        self.assertEqual(sorted(tool['inputSchema']['properties']), ['entity', 'limit', 'sort', 'sort_desc', 'where'])
        self.assertNotIn('required', tool['inputSchema'], 'with no entity it lists the entities')

    def test_with_no_entity_it_asks_for_the_fields_and_with_one_it_posts_the_condition(self):
        self.answer = {'ok': True, 'entities': {'volumes': ['path']}}
        self.assertEqual(self.bridge.tool_query_fleet({}), {'entities': {'volumes': ['path']}})
        self.assertEqual(self.calls, [('GET', '/api/query/fields', None)])
        self.answer = {'ok': True, 'entity': 'volumes', 'rows': [{'a': 1}, {'a': 2}], 'meta': {'total': 40, 'limit': 25, 'truncated': True}}
        got = self.bridge.tool_query_fleet({'entity': 'volumes', 'where': {'field': 'percent', 'op': 'gt', 'value': 90}, 'limit': 500})
        self.assertEqual(self.calls[1], ('POST', '/api/query', {'entity': 'volumes', 'where': {'field': 'percent', 'op': 'gt', 'value': 90}, 'limit': 100}))
        self.assertEqual((got['total'], got['shown'], got['truncated'], got['rows']), (40, 2, True, [{'a': 1}, {'a': 2}]))

    def test_the_same_refusals_as_the_endpoint(self):
        for arguments in ({'entity': 5}, {'entity': 'volumes', 'where': 'x'}):
            with self.assertRaises(RuntimeError):
                self.bridge.tool_query_fleet(arguments)
        self.assertEqual(self.calls, [])


if __name__ == '__main__':
    unittest.main()
