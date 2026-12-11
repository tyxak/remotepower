#!/usr/bin/env python3
"""8.0.2: a signed-in role cannot make the server ask the AI provider as often as it likes.

Three routes make the server call the AI provider for any signed-in role: `GET /api/ai/models` (the provider's model list), `GET /api/ai/stats` (its version and loaded models, two requests for a
local provider) and `POST /api/ai/rag/search` (the embedding of the query, a billed request for a cloud provider). The chat, the runbook and the triage ask the daily cap of the account
(`_ai_rate_limit_check`); these three asked nothing, so one account could keep the server calling the provider, or spend its quota, as fast as it could send requests.

The daily cap is the wrong tool for them: the AI page calls the model list and the status on every page open and the command palette asks the knowledge search on every few keystrokes, so a cap
of 100 a day would be spent by ordinary use and then refuse the chat. Each account may make 30 such calls a minute now (`_ai_provider_read_allowed`, one count across the three routes, kept per
account): the model list and the status answer 429 "Too many requests, slow down" past it, and the search still answers from the words alone (`semantic: false`) so the palette is never refused.
Another account is not slowed by it.

The class, read from the code: every function of the server that asks the provider something either asks the daily cap or this limit, or is gated to administrators, or is listed with the reason.
"""
import ast
import os
import pathlib
import sys
import tempfile
import unittest
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-aireads-'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stores_support as S  # noqa: E402

setUpModule, tearDownModule = S.set_up_module, S.tear_down_module
api = S.api
_CGI = pathlib.Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'
LIMIT = 30
SENTENCE = 'Too many requests, slow down'


class _Base(S.Case):
    def setUp(self):
        super().setUp()
        # set_up_module makes every rate limit pass, because twenty sign-ins a minute is for people: these tests are about one of them
        patcher = mock.patch.object(api, '_ip_ratelimit', S._STATE['saved']['_ip_ratelimit'])
        patcher.start()
        self.addCleanup(patcher.stop)
        api.save(api.CONFIG_FILE, {'backup': {'enabled': False}, 'ai': {'enabled': True, 'provider': 'ollama', 'base_url': 'http://localhost:11434/v1', 'rag': {'enabled': True}}})
        api._LOAD_CACHE.clear()
        self.add_user('vic', 'viewer', 'Passw0rd!-vic')
        self.viewer = self.sign_in('vic', 'Passw0rd!-vic')
        self.models_calls, self.stats_calls, self.embed_calls = [], [], []
        for target, name, calls, answer in ((api.ai_provider, 'list_models', self.models_calls, {'ok': True, 'models': [{'name': 'm1'}]}),
                                            (api.ai_provider, 'provider_stats', self.stats_calls, {'ok': True, 'provider': 'ollama', 'reachable': True}),
                                            (api.ai_provider, 'embed', self.embed_calls, {'ok': True, 'vectors': [[0.1, 0.2]]})):
            p = mock.patch.object(target, name, lambda *a, _c=calls, _r=answer, **k: (_c.append(1), _r)[1])
            p.start()
            self.addCleanup(p.stop)


class TestTheModelListAndTheStatusAreLimitedForEachAccount(_Base):
    def test_a_viewer_gets_thirty_calls_a_minute_and_the_provider_is_asked_thirty_times(self):
        for i in range(LIMIT):
            st, body = S.call('GET', '/api/ai/models', token=self.viewer)
            self.assertEqual(st, 200, (i, body))
        self.assertEqual(len(self.models_calls), LIMIT)
        st, body = S.call('GET', '/api/ai/models', token=self.viewer)
        self.assertEqual((st, body), (429, {'error': SENTENCE}))
        self.assertEqual(len(self.models_calls), LIMIT, 'the refused call did not reach the provider')

    def test_the_status_shares_the_count_with_the_model_list(self):
        for i in range(LIMIT // 2):
            self.assertEqual(S.call('GET', '/api/ai/models', token=self.viewer)[0], 200)
            self.assertEqual(S.call('GET', '/api/ai/stats', token=self.viewer)[0], 200)
        self.assertEqual((len(self.models_calls), len(self.stats_calls)), (LIMIT // 2, LIMIT // 2))
        self.assertEqual(S.call('GET', '/api/ai/models', token=self.viewer), (429, {'error': SENTENCE}))
        self.assertEqual(S.call('GET', '/api/ai/stats', token=self.viewer), (429, {'error': SENTENCE}))
        self.assertEqual((len(self.models_calls), len(self.stats_calls)), (LIMIT // 2, LIMIT // 2))

    def test_another_account_is_not_slowed_by_it(self):
        for _ in range(LIMIT + 1):
            S.call('GET', '/api/ai/models', token=self.viewer)
        st, body = S.call('GET', '/api/ai/models', token=self.admin)
        self.assertEqual(st, 200, body)
        self.assertEqual(len(self.models_calls), LIMIT + 1, 'thirty for the viewer and one for the administrator')

    def test_a_disabled_assistant_is_refused_before_anything_is_counted(self):
        api.save(api.CONFIG_FILE, {'ai': {'enabled': False}})
        api._LOAD_CACHE.clear()
        for _ in range(LIMIT + 5):
            st, _body = S.call('GET', '/api/ai/models', token=self.viewer)
            self.assertEqual(st, 400)
        self.assertEqual(self.models_calls, [])
        api.save(api.CONFIG_FILE, {'ai': {'enabled': True, 'provider': 'ollama'}})
        api._LOAD_CACHE.clear()
        self.assertEqual(S.call('GET', '/api/ai/models', token=self.viewer)[0], 200, 'the refusals above used none of the minute')


class TestTheKnowledgeSearchFallsBackToTheWordsAlone(_Base):
    def setUp(self):
        super().setUp()

        class Idx:
            def has_embeddings(self):
                return True

            def search(self, query, top_n=8, query_vec=None):
                return []

        for name, value in (('_rag_embeddings_active', lambda cfg: True), ('_rag_get_index', lambda cfg: Idx())):
            p = mock.patch.object(api, name, value)
            p.start()
            self.addCleanup(p.stop)

    def test_past_the_limit_the_search_answers_without_the_embedding(self):
        sem = []
        for i in range(LIMIT + 3):
            st, body = S.call('POST', '/api/ai/rag/search', {'query': 'zebra'}, token=self.admin)
            self.assertEqual(st, 200, (i, body))
            sem.append(body['semantic'])
        self.assertEqual(sem, [True] * LIMIT + [False] * 3, 'thirty searches are semantic, the rest are answered from the words')
        self.assertEqual(len(self.embed_calls), LIMIT, 'the provider was asked thirty times and not more')


# ── the class, read from the code ─────────────────────────────────────────────────────────────────────────────────────────────────────────

NETWORK = {'chat', 'embed', 'list_models', 'provider_stats'}
ASKS = {'_ai_rate_limit_check', '_ai_provider_read_allowed'}
ADMIN = {'require_admin_auth', 'require_perm', 'require_instance_admin_auth', 'require_write_role'}

# Functions that ask the provider and neither ask the daily cap or the limit nor are gated to administrators in their own body, with the reason.
LISTED = {
    ('aihunt_handlers.py', '_hunt'): 'run by the scheduler, bounded by the daily cap and the least gap of the hunt itself (`run_ai_hunt_if_due`); no caller asks it',
    ('api.py', '_rag_embed_missing'): 'embeds the chunks of a reindex, which an administrator asks for (`handle_ai_rag_reindex`) and the corpus size bounds (`_RAG_MAX_EMBED_PER_RUN`)',
    ('api.py', '_rag_retrieve_pg'): 'a step of the retrieval that `handle_ai_chat` runs after it has asked the daily cap',
    ('api.py', '_rag_retrieve'): 'a step of the retrieval that `handle_ai_chat` runs after it has asked the daily cap',
    ('api.py', '_call_ai_with_prompts'): 'the helper of the prompt tester, which administrators open (`handle_ai_prompts_save`)',
    ('reports_handlers.py', '_build_report_summary'): 'the summary of a scheduled report, built by the server for the schedule an administrator made; no caller asks it',
}


def ai_callers(sources):
    """[(file, function, calls the provider, asks the cap or the limit, gated to administrators)] for every function that calls ai_provider.<network function>."""
    out = []
    for fname, text in sources.items():
        for fn in ast.walk(ast.parse(text)):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            net, asks, admin = False, False, False
            for n in ast.walk(fn):
                if isinstance(n, ast.Call):
                    f = n.func
                    nm = f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else '')
                    base = f.value.id if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) else (f.value.attr if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Attribute) else '')
                    if nm in NETWORK and base in ('ai_provider', 'AP'):
                        net = True
                    asks = asks or nm in ASKS
                    admin = admin or nm in ADMIN
            if net:
                out.append((fname, fn.name, net, asks, admin))
    return out


class TestEveryFunctionThatAsksTheProviderIsLimitedGatedOrListed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sources = {p.name: p.read_text(encoding='utf-8') for p in sorted(_CGI.glob('*.py'))}
        cls.callers = ai_callers(cls.sources)

    def test_the_ratio_is_printed_and_nothing_is_left_over(self):
        asks = [c for c in self.callers if c[3]]
        admin = [c for c in self.callers if c[4] and not c[3]]
        left = [c for c in self.callers if not c[3] and not c[4]]
        print(f'\n  AI provider callers: {len(self.callers)} functions ask the provider; {len(asks)} ask the daily cap or the per-minute limit, {len(admin)} more are gated to administrators, '
              f'{len(left)} are listed with a reason', file=sys.stderr)
        self.assertGreaterEqual(len(self.callers), 10, 'the scan finds the callers: the instrument sees something')
        unlisted = [(f, n) for f, n, _a, _b, _c in left if (f, n) not in LISTED]
        self.assertEqual(unlisted, [], 'these functions make the server ask the AI provider and neither ask the daily cap nor the per-minute limit (`_ai_provider_read_allowed`) nor are '
                                       'gated to administrators: ask one of them, or list the function with the reason')

    def test_a_listed_function_that_asks_now_is_taken_off_the_list(self):
        left = {(f, n) for f, n, _a, asks, admin in self.callers if not asks and not admin}
        self.assertEqual(sorted(k for k in LISTED if k not in left), [], 'listed, but it asks the cap or the limit now (or is gone): take it off LISTED')

    def test_the_three_routes_ask_the_limit(self):
        asking = {n for _f, n, _a, asks, _g in self.callers if asks}
        for name in ('handle_ai_models', 'handle_ai_stats', 'handle_ai_rag_search'):
            self.assertIn(name, asking)

    def test_the_scan_sees_a_caller_of_each_kind(self):
        """Control: the scan has to be able to fail, so it is run over a small source whose answers are known."""
        src = {'x.py': '\n'.join([
            'def bare():\n    return ai_provider.list_models(cfg)',
            'def capped():\n    _ai_rate_limit_check(a, c)\n    return ai_provider.chat(cfg, m)',
            'def limited():\n    _ai_provider_read_allowed(a)\n    return ai_provider.embed(cfg, [q])',
            'def admins():\n    require_admin_auth()\n    return ai_provider.chat(cfg, m)',
            'def unrelated():\n    return other.chat(cfg)',
        ])}
        self.assertEqual(sorted(ai_callers(src)), sorted([('x.py', 'bare', True, False, False), ('x.py', 'capped', True, True, False), ('x.py', 'limited', True, True, False),
                                                           ('x.py', 'admins', True, False, True)]))


if __name__ == '__main__':
    unittest.main()
