#!/usr/bin/env python3
"""Three AI advisors for what the vendor still supports (8.0.2, gaps): os_lifecycle, sql_lifecycle and browser_extension_review.

The product knew whether an operating system, a SQL Server release or a browser extension needs a look and showed it on five surfaces, and the AI Insights hub had no card for it. Each
card is the four places the hub keeps in lockstep (the prompt in `ai_provider.SYSTEM_PROMPTS`, the row of `AI_INSIGHTS` in app-ai.js, the label in `api._AI_PROMPT_LABELS` and the pinned
count of tests/test_v4100_ai_insights.py) and none needs new data: the assistant's index already holds the fleet roll-ups ("an operating system past its end of life", "SQL Server on a
release that gets no security updates", "browser extensions that deserve a look") and the patch lines of each host. This module holds what the four places do not:

* the card finds those chunks: the message of the card is the retrieval query, so the real chat handler in debug mode (the request without the model call) is asked for each card and the
  chunk it depends on has to be among the sources it retrieved, and a message with other words does not retrieve it (the control that shows the instrument can see nothing);
* what the model gets holds no instance name and no extension name, only releases, dates and counts: the prompts say so and the assembled prompt is read for the names of the hosts' own text;
* the labels and the card descriptions are texts the page translates, and the guide counts the cards.
"""
import os
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-gaps-ai-'))
_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

import ai_provider  # noqa: E402
import browser_extensions as be  # noqa: E402
import sql_server as sq  # noqa: E402
from request_harness import RequestCase  # noqa: E402

KEYS = ('os_lifecycle', 'sql_lifecycle', 'browser_extension_review')
NOW = 0     # taken in setUpModule, when the tests start: a clock read at import is up to an hour old when discover gets to this module


def setUpModule():
    global NOW
    NOW = int(time.time())


_JS = _ROOT / 'server' / 'html' / 'static' / 'js'
_APP_AI = (_JS / 'app-ai.js').read_text(encoding='utf-8')
_I18N = (_JS / 'i18n.js').read_text(encoding='utf-8')
# what each card depends on in the assistant's index: the title of the roll-up chunk its message has to retrieve
CHUNK = {
    'os_lifecycle': 'Fleet: an operating system past its end of life',
    'sql_lifecycle': 'Fleet: SQL Server on a release that gets no security updates',
    'browser_extension_review': 'Fleet: browser extensions that deserve a look',
}
HOST_TEXT = ('MSSQLSERVER', 'Cookie jar', 'Proxy tool')     # an instance name and two extension names: the host's own text, which no prompt may carry


def _field(row, name):
    """The text of one field of a card row, in single or double quotes (a description with an apostrophe is written in double quotes)."""
    m = re.search(r"\b" + name + r": ('(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\")", row)
    return m.group(1)[1:-1].replace("\\'", "'").replace('\\"', '"') if m else None


def cards():
    """{key: {cat, label, desc, msg}} of the rows of AI_INSIGHTS, read from the source of the hub (one row a line)."""
    block = _APP_AI[_APP_AI.index('const AI_INSIGHTS ='):_APP_AI.index('const _AI_CATS')]
    out = {}
    for row in re.findall(r"^\s*\{ key: '[a-z_]+'.*$", block, re.M):
        key = re.match(r"\s*\{ key: '([a-z_]+)'", row).group(1)
        out[key] = {'cat': re.search(r"\bcat: '([a-z]+)'", row).group(1), 'label': _field(row, 'label'), 'desc': _field(row, 'desc'), 'msg': _field(row, 'msg')}
    return out


def ext(i, name, risky=True):
    ident = ('%032x' % i).translate(str.maketrans('0123456789abcdef', 'abcdefghijklmnop'))
    return {'browser': 'chrome', 'user': 'alice', 'profile': 'Default', 'id': ident, 'name': name, 'permissions': ['proxy', 'cookies'] if risky else ['storage'], 'hosts': ['<all_urls>'] if risky else []}


def host(name, os_text, **si):
    return {'name': name, 'os': os_text, 'monitored': True, 'last_seen': NOW, 'sysinfo': si}


class TestThePrompts(unittest.TestCase):

    def test_each_key_has_a_prompt_that_says_what_the_model_does_not_have(self):
        for key in KEYS:
            with self.subTest(key=key):
                text = ai_provider.SYSTEM_PROMPTS[key]
                self.assertGreater(len(text), 900, 'a prompt of three parts and the rules about invention')
                self.assertIn('never invent', text.lower().replace('\n', ' '))
                self.assertIn('Answer in three parts', text)
                self.assertIn('manufacture concerns', text, 'a clean fleet gets one line, not an invented list')

    def test_the_three_parts_are_the_ones_the_card_promises(self):
        want = {'os_lifecycle': ('REPLACE FIRST', 'PLAN NEXT', 'WHAT THIS SUGGESTS'),
                'sql_lifecycle': ('UPGRADE FIRST', 'PLAN NEXT', 'WHAT THIS SUGGESTS'),
                'browser_extension_review': ('WHERE TO LOOK FIRST', 'HOW TO DECIDE', 'WHAT THIS SUGGESTS')}
        for key, parts in want.items():
            for part in parts:
                self.assertIn(part, ai_provider.SYSTEM_PROMPTS[key], f'{key}: {part}')

    def test_the_prompts_name_what_the_index_does_not_hold(self):
        self.assertIn('never by instance name', ai_provider.SYSTEM_PROMPTS['sql_lifecycle'])
        self.assertIn('You do NOT get extension names', ai_provider.SYSTEM_PROMPTS['browser_extension_review'])
        self.assertIn('extended security updates', ai_provider.SYSTEM_PROMPTS['os_lifecycle'])
        self.assertIn('extended-security-update', ai_provider.SYSTEM_PROMPTS['sql_lifecycle'])

    def test_a_prompt_and_a_message_pass_the_redaction_unchanged(self):
        """`ai_provider.redact` takes out the blocks that carry text from a host (a journal, the output of a command) while their switches are off. A prompt or a message that
        loses something to it is carrying such a block, and these three carry none."""
        cs = cards()
        for key in KEYS:
            with self.subTest(key=key):
                self.assertEqual(ai_provider.redact(ai_provider.SYSTEM_PROMPTS[key], {}), ai_provider.SYSTEM_PROMPTS[key])
                self.assertEqual(ai_provider.redact(cs[key]['msg'], {}), cs[key]['msg'])
                self.assertNotIn('[[rp:', ai_provider.SYSTEM_PROMPTS[key])

    def test_the_words_of_the_house_and_the_word_host(self):
        for key in KEYS:
            low = ai_provider.SYSTEM_PROMPTS[key].lower()
            for word in ('genuine', 'verbatim', 'deliberate'):
                self.assertNotIn(word, low, f'{key}: {word}')
            self.assertNotRegex(low, r'\bdevices?\b', f'{key}: a managed machine is a host')


class TestTheCardsAndTheirLabels(RequestCase):

    def test_the_hub_has_the_three_rows_in_the_group_of_advisors(self):
        cs = cards()
        self.assertGreater(len(cs), 30, 'the parse of AI_INSIGHTS found the hub')
        for key in KEYS:
            self.assertIn(key, cs, key)
            self.assertEqual(cs[key]['cat'], 'advisors')
            self.assertNotIn('%s', cs[key]['msg'], 'a card with no input does not ask for one')

    def test_the_label_of_the_card_is_the_label_of_the_prompt(self):
        cs = cards()
        for key in KEYS:
            self.assertEqual(cs[key]['label'], self.api._AI_PROMPT_LABELS[key], key)
            self.assertIn(key, ai_provider.SYSTEM_PROMPTS)

    def test_the_labels_and_the_descriptions_are_translated_into_the_six_languages(self):
        cs = cards()
        texts = [cs[k]['label'] for k in KEYS] + [cs[k]['desc'] for k in KEYS]
        self.assertEqual(len(set(texts)), 6)
        for text in texts:
            with self.subTest(text=text):
                m = re.search(r'^\s*"' + re.escape(text) + r'": \{(.*?)\},?\s*$', _I18N, re.M)
                self.assertIsNotNone(m, 'the text is a key of the dictionary')
                self.assertEqual(sorted(re.findall(r'"(zh|hi|es|ar|de|fr)":', m.group(1))), ['ar', 'de', 'es', 'fr', 'hi', 'zh'])

    def test_the_guide_counts_the_cards_and_names_the_three(self):
        text = ' '.join((_ROOT / 'docs' / 'ai.md').read_text(encoding='utf-8').split())
        m = re.search(r'grid of \*\*AI Insights\*\*: (\d+) one-click reports and advisors', text)
        self.assertIsNotNone(m, 'the guide counts the cards')
        self.assertEqual(int(m.group(1)), len(cards()))
        for name in ('operating system lifecycle', 'SQL Server lifecycle', 'browser extension review'):
            self.assertIn(name, text)


class TestTheCardMeetsTheFleetKnowledge(RequestCase):
    """The real chat handler in debug mode: the system prompt and the chunks the model would get, without the model call."""

    DEVICES = {
        'u1': host('web01', 'Ubuntu 24.10'),                                                                                                      # past its end of life
        'u2': host('web02', 'Debian GNU/Linux 13 (trixie)'),
        'w1': host('win01', 'Windows Server 2022', sql_server=sq.clean({'instances': [{'name': 'MSSQLSERVER', 'edition': 'Standard', 'build': '12.0.2000.8'}]}),
                   browser_extensions=be.clean({'items': [ext(1, 'Cookie jar'), ext(2, 'Proxy tool'), ext(3, 'Dark mode', risky=False)]})),
        'w2': host('win02', 'Windows Server 2022', sql_server=sq.clean({'instances': [{'name': 'SQL2022', 'edition': 'Developer', 'build': '16.0.4125.3'}]})),
    }

    def ask(self, key, message=None):
        msg = message or cards()[key]['msg']
        status, body = self.request('/api/ai/chat', 'POST', body={'messages': [{'role': 'user', 'content': msg}], 'system': key, 'context': 'fleet', 'debug': True})
        self.assertEqual(status, 200, body)
        return body

    def setUp(self):
        super().setUp()
        self.put(self.DEVICES, ai={'enabled': True})

    def test_the_rollups_exist_under_the_names_the_cards_rely_on(self):
        labels = {r['label'] for r in self.api._rag_fleet_rollups()}
        for key, title in CHUNK.items():
            self.assertIn(title.replace('Fleet: ', '', 1), labels, f'{key}: the roll-up the card depends on is not in the index any more')

    def test_the_message_of_each_card_retrieves_the_chunk_it_depends_on(self):
        for key in KEYS:
            with self.subTest(key=key):
                body = self.ask(key)
                self.assertTrue(body['rag_enabled'] and body['caller_full_access'])
                self.assertTrue(any(s.endswith(CHUNK[key]) for s in body['retrieved_sources']), (CHUNK[key], body['retrieved_sources']))

    def test_the_control_other_words_do_not_retrieve_it(self):
        """If the instrument saw every chunk whatever was asked, the test above would pass for any message."""
        for key in KEYS:
            with self.subTest(key=key):
                body = self.ask(key, 'Which invoices are still unpaid, and for which customers?')
                self.assertFalse(any(s.endswith(CHUNK[key]) for s in body['retrieved_sources']), body['retrieved_sources'])

    def test_the_prompt_the_model_gets_names_the_hosts_and_the_releases_and_none_of_their_own_text(self):
        for key in KEYS:
            with self.subTest(key=key):
                body = self.ask(key)
                prompt = body['system_prompt']
                self.assertIn(ai_provider.SYSTEM_PROMPTS[key][:80], prompt)
                for text in HOST_TEXT:
                    self.assertNotIn(text, prompt, 'the name of an instance or of an extension is the host\'s own text')
                self.assertNotIn('[[rp:', prompt)
        body = self.ask('os_lifecycle')
        self.assertIn('web01', body['system_prompt'])
        self.assertIn('Ubuntu 24.10', body['system_prompt'])
        body = self.ask('sql_lifecycle')
        self.assertIn('SQL Server 2014', body['system_prompt'])
        body = self.ask('browser_extension_review')
        self.assertIn('2 deserve a look', body['system_prompt'])

    def test_a_prompt_the_operator_changed_is_the_one_that_is_used(self):
        self.put(self.DEVICES, ai={'enabled': True}, ai_prompt_overrides={'sql_lifecycle': 'Say only: custom sql prompt'})
        body = self.ask('sql_lifecycle')
        self.assertIn('Say only: custom sql prompt', body['system_prompt'])
        self.assertNotIn('You are a database administrator', body['system_prompt'])

    def test_the_backend_under_test_is_the_one_asked_for(self):
        self.assertEqual(self.api._storage_backend(), os.environ.get('RP_STORAGE_BACKEND') or 'json')


class TestThePinnedCount(unittest.TestCase):

    def test_the_pinned_test_lists_the_three_and_counts_the_cards(self):
        text = (_HERE / 'test_v4100_ai_insights.py').read_text(encoding='utf-8')
        for key in KEYS:
            self.assertIn('"%s"' % key, text, key)
        self.assertIn('len(cats), %d' % len(cards()), text)


if __name__ == '__main__':
    unittest.main()
