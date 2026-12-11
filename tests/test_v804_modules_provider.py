#!/usr/bin/env python3
"""8.0.4 sweep: the Anthropic adapter on current models. The HTTP call is the stand-in; it answers as the API does."""

import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-provider-sweep-'))
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'))

import ai_provider  # noqa: E402

CFG = {'enabled': True, 'provider': 'anthropic', 'api_key': 'k'}


class TestAnthropic(unittest.TestCase):

    def setUp(self):
        self.sent = []
        self.replies = []
        real = ai_provider._http_post_json
        self.addCleanup(setattr, ai_provider, '_http_post_json', real)

        def post(url, headers, body, **kw):
            self.sent.append(dict(body))
            return self.replies.pop(0)
        ai_provider._http_post_json = post

    def chat(self, **kw):
        return ai_provider.chat(CFG, [{'role': 'user', 'content': 'hi'}], **kw)

    def test_no_default_or_listed_model_is_a_retired_one(self):
        retired = ('claude-3', 'claude-sonnet-4-5', 'claude-opus-4-5')
        names = [ai_provider.DEFAULT_MODELS['anthropic']] + ai_provider.CLOUD_MODELS['anthropic']
        self.assertEqual([n for n in names if n.startswith(retired)], [])

    def test_a_model_that_refuses_the_sampling_settings_is_asked_again_without_them(self):
        self.replies = [(400, {'type': 'error', 'error': {'message': '`temperature` is not supported for this model.'}}),
                        (200, {'content': [{'type': 'text', 'text': 'ok'}]})]
        got = self.chat(temperature=0.2)
        self.assertEqual((got.get('ok'), got.get('text')), (True, 'ok'), got)
        self.assertIn('temperature', self.sent[0])
        self.assertNotIn('temperature', self.sent[1])

    def test_an_answer_that_was_all_thinking_says_why_it_is_empty(self):
        self.replies = [(200, {'content': [{'type': 'thinking', 'thinking': ''}], 'stop_reason': 'max_tokens'})]
        got = self.chat()
        self.assertFalse(got['ok'])
        self.assertIn('token limit', got['error'])

    def test_a_refusal_is_said(self):
        self.replies = [(200, {'content': [], 'stop_reason': 'refusal'})]
        got = self.chat()
        self.assertEqual((got['ok'], 'declined' in got.get('error', '')), (False, True), got)


if __name__ == '__main__':
    unittest.main()
