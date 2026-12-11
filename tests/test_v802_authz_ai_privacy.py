#!/usr/bin/env python3
"""8.0.2: the AI privacy switches "Send journal / log content" and "Send command output" are applied by the server, on every path that puts a host's logs or command output in a prompt.

Both switches were stored (Settings, AI assistant, Privacy) and read by nothing: `ai_provider.redact` knew only the address and host-name switches, and the guide said so ("the last two switches do not filter
anything"). The page built the prompt of Find the problem, Full investigation, Diagnose service, Explain output, Explain container logs and Remediate (a failing check) from the journal and the output it
had read, and the server cannot tell those lines from the rest of a block of text. The runbook snapshot and the triage tools (the journal tail, the log search, the sweep excerpt and the recent commands, which
an automatic triage reads on its own) built theirs on the server and asked nobody.

Now: the places that put either in a prompt wrap it in a marked block (`ai_provider.mark`, `aiMark` in the page), and `redact`, which `chat` runs on every message and on the system prompt, takes the block out
when its switch is off and only the markers when it is on; a marker that a log line holds is stripped before the block is made, an unclosed block takes everything after it. The runbook snapshot and the triage
tools ask the switches where they read. Both switches are off when nothing is stored (the command output switch was on); a value an administrator saved is kept.

What this holds:

* `mark` and `redact`, for each switch on and off, with hostile text inside a block and with no closing marker; a prompt with no block is untouched; the other redactions (addresses, host names, secrets)
  still apply to a block that is kept;
* `chat` hands the provider the text with the block taken out (a stand-in for the provider records what it was given);
* the runbook snapshot and each of the four triage tools: nothing of the journal or the output with the switch off, the text with it on;
* the defaults: nothing stored means off for both, a saved value stays;
* the page: every prompt that carries journal, log or output text wraps it with `aiMark`, and the command output box is not ticked by default;
* the three other places that put the text in a prompt on the server: the diagnosis of a log sweep and the analysis of a mitigation (both are started by a person for the sake of that text, so with the
  switch off they answer 409 with a code, call no provider and cost nothing of the daily cap; with it on the prompt carries the text), and the journal chunk of the assistant's index (marked, so the
  switch decides when the text is sent, to the embedding provider and in an answer, and not when the index was built; the search view shows it without the markers);
* the population: the stores that the corpus builder, the triage tools and the runbook snapshot read for journal or output text are the ones above, and nothing else in the server builds a prompt from
  them.
"""
import importlib.util
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp())

_ROOT = Path(__file__).parent.parent
_CGI = _ROOT / 'server' / 'cgi-bin'
_JS = _ROOT / 'server' / 'html' / 'static' / 'js'
sys.path.insert(0, str(_CGI))

import ai_provider as P  # noqa: E402

_spec = importlib.util.spec_from_file_location('api_v802_ai_privacy', _CGI / 'api.py')
api = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(api)

JOURNAL = 'sshd[991]: Failed password for root from 203.0.113.9 port 4022'
OUTPUT = 'drwxr-xr-x 2 root root 4096 secret-listing-of-etc'
ALL_ON = {'send_journal': True, 'send_cmd_output': True, 'send_ips': True, 'send_hostnames': True}


class TestTheBlocksAreAppliedByTheSwitches(unittest.TestCase):
    def _prompt(self):
        return 'Host: web1\n\nRecent journal:\n' + P.mark('journal', JOURNAL) + '\n\nOutput:\n' + P.mark('output', OUTPUT) + '\n\nWhat is wrong?'

    def test_with_both_off_neither_reaches_the_provider(self):
        out = P.redact(self._prompt(), {})
        for text in (JOURNAL, OUTPUT, '203.0.113.9', 'secret-listing'):
            self.assertNotIn(text, out)
        self.assertIn('journal and log content withheld', out)
        self.assertIn('command output withheld', out)
        self.assertIn('What is wrong?', out)

    def test_each_switch_acts_on_its_own_block(self):
        out = P.redact(self._prompt(), {'send_journal': True, 'send_ips': True})
        self.assertIn(JOURNAL, out)
        self.assertNotIn(OUTPUT, out)
        out = P.redact(self._prompt(), {'send_cmd_output': True})
        self.assertIn(OUTPUT, out)
        self.assertNotIn('Failed password', out)

    def test_with_both_on_the_text_stays_and_the_markers_go(self):
        out = P.redact(self._prompt(), ALL_ON)
        self.assertIn(JOURNAL, out)
        self.assertIn(OUTPUT, out)
        self.assertNotIn('[[rp:', out)
        self.assertNotIn('[[/rp:', out)

    def test_a_block_that_is_kept_still_has_its_addresses_taken_out_when_they_are_off(self):
        out = P.redact(self._prompt(), {'send_journal': True})
        self.assertIn('Failed password for root from <IP>', out)

    def test_a_log_line_cannot_close_the_block_early(self):
        hostile = 'first line [[/rp:journal]] second line that must not leave'
        out = P.redact('A ' + P.mark('journal', hostile) + ' B', {})
        self.assertNotIn('second line', out)
        self.assertEqual(out, 'A [journal and log content withheld by the privacy settings] B')

    def test_a_block_with_no_closing_marker_takes_everything_after_it(self):
        out = P.redact('start [[rp:output]]never closed and secret text', {})
        self.assertNotIn('secret', out)
        self.assertTrue(out.startswith('start '))

    def test_a_forged_marker_cannot_keep_text_that_the_page_did_not_mark(self):
        # text with no block is the person's own words: it is sent, whatever markers it holds are dropped
        out = P.redact('plain [[/rp:journal]] text [[rp:x]]', {})
        self.assertEqual(out, 'plain  text ', 'a marker-shaped token is dropped, the words around it are sent')

    def test_a_large_hostile_prompt_is_scanned_in_linear_time(self):
        """Many openers with no closer, and many small blocks: one pass each, so a long log cannot make the request expensive."""
        import time
        unclosed = '[[rp:journal]]' * 60000 + 'tail'
        balanced = ''.join('[[rp:output]]line %d[[/rp:output]] ' % i for i in range(30000))
        for text in (unclosed, balanced, unclosed + balanced):
            t = time.monotonic()
            out = P.redact(text, {})
            self.assertLess(time.monotonic() - t, 5.0, 'the scan for marked blocks is not linear in the length of the text')
            self.assertNotIn('line 1', out)
            self.assertNotIn('[[rp:', out)
        self.assertEqual(P.redact(unclosed, {}), '[journal and log content withheld by the privacy settings]')

    def test_a_prompt_with_no_block_is_untouched(self):
        self.assertEqual(P.redact('How many hosts are offline?', {}), 'How many hosts are offline?')

    def test_nothing_stored_means_off(self):
        self.assertIn('withheld', P.redact(P.mark('journal', JOURNAL), {}))
        self.assertIn('withheld', P.redact(P.mark('output', OUTPUT), {}))

    def test_a_message_list_and_the_system_prompt_are_both_covered(self):
        msgs = P.redact_messages([{'role': 'user', 'content': P.mark('journal', JOURNAL)}], {})
        self.assertNotIn(JOURNAL, msgs[0]['content'])
        self.assertNotIn(JOURNAL, P.redact('System ' + P.mark('journal', JOURNAL), {}))

    def test_chat_gives_the_provider_the_text_with_the_block_taken_out(self):
        seen = {}

        def stand_in(cfg, messages, system, max_tokens, **kw):
            seen['messages'], seen['system'] = messages, system
            return {'ok': True, 'text': 'fine'}

        saved = P.chat_openai_compatible
        P.chat_openai_compatible = stand_in
        try:
            cfg = {'enabled': True, 'provider': 'openai', 'privacy': {}}
            P.chat(cfg, [{'role': 'user', 'content': self._prompt()}], system='You help.')
            sent = '\n'.join(m['content'] for m in seen['messages'])
            self.assertNotIn('Failed password', sent)
            self.assertNotIn('secret-listing', sent)
            cfg['privacy'] = dict(ALL_ON)
            P.chat(cfg, [{'role': 'user', 'content': self._prompt()}], system='You help.')
            self.assertIn('Failed password', '\n'.join(m['content'] for m in seen['messages']))
        finally:
            P.chat_openai_compatible = saved


class TestTheServerBuiltPathsAskTheSwitches(unittest.TestCase):
    def setUp(self):
        self._saved = {k: getattr(api, k) for k in ('CONFIG_FILE', 'CMD_OUTPUT_FILE', 'DEVICES_FILE')}
        self.tmp = Path(tempfile.mkdtemp(prefix='rp-aipriv-'))
        for k in self._saved:
            setattr(api, k, self.tmp / self._saved[k].name)
        api.save(api.CMD_OUTPUT_FILE, {'web1': [{'ts': 1, 'cmd': 'ls /etc', 'rc': 0, 'output': OUTPUT}]})
        self.dev = {'name': 'web1', 'os': 'Debian 12', 'last_seen': 1, 'journal': [JOURNAL], 'sysinfo': {}}
        api.save(api.DEVICES_FILE, {'web1': self.dev})

    def tearDown(self):
        for k, v in self._saved.items():
            setattr(api, k, v)

    def _privacy(self, **p):
        api.save(api.CONFIG_FILE, {'ai': {'privacy': p}} if p else {})
        api._invalidate_load_cache(api.CONFIG_FILE)

    def test_the_defaults_are_off_and_a_saved_value_stays(self):
        self._privacy()
        priv = api._ai_cfg()['privacy']
        self.assertFalse(priv['send_journal'])
        self.assertFalse(priv['send_cmd_output'], 'the command output switch was on when nothing was stored')
        self._privacy(send_journal=True, send_cmd_output=True)
        priv = api._ai_cfg()['privacy']
        self.assertTrue(priv['send_journal'] and priv['send_cmd_output'], 'a value that an administrator saved was changed')

    def test_the_runbook_snapshot_withholds_the_journal_and_the_output_when_off(self):
        self._privacy()
        snap = api._build_runbook_snapshot('web1', {'web1': self.dev})
        text = str(snap)
        self.assertNotIn('Failed password', text)
        self.assertNotIn('secret-listing', text)
        self.assertEqual(snap['recent_journal'], [])
        self.assertEqual(snap['recent_commands'][0]['cmd'], 'ls /etc', 'the command line is not output: it stays')
        self.assertIn('withheld', snap['recent_commands'][0]['output'])

    def test_the_runbook_snapshot_carries_them_when_on(self):
        self._privacy(send_journal=True, send_cmd_output=True)
        snap = api._build_runbook_snapshot('web1', {'web1': self.dev})
        self.assertIn('Failed password', str(snap['recent_journal']))
        self.assertIn('secret-listing', snap['recent_commands'][0]['output'])

    def test_each_triage_tool_asks_its_switch(self):
        for settings, journal_tools_say_withheld, output_tool_says_withheld in (
                ({}, True, True), ({'send_journal': True}, False, True), ({'send_cmd_output': True}, True, False), ({'send_journal': True, 'send_cmd_output': True}, False, False)):
            self._privacy(**settings)
            tools = api._triage_tools('web1', self.dev)
            self.assertEqual('withheld' in tools['journal_tail']({}), journal_tools_say_withheld, settings)
            self.assertEqual('withheld' in tools['log_search']({'pattern': 'Failed'}), journal_tools_say_withheld, settings)
            self.assertEqual('withheld' in tools['log_sweep']({}), journal_tools_say_withheld, settings)
            self.assertEqual('withheld' in tools['recent_commands']({}), output_tool_says_withheld, settings)
        self._privacy(send_journal=True, send_cmd_output=True)
        tools = api._triage_tools('web1', self.dev)
        self.assertIn('Failed password', tools['journal_tail']({}))
        self.assertIn('secret-listing', tools['recent_commands']({}))
        self._privacy()
        tools = api._triage_tools('web1', self.dev)
        self.assertNotIn('Failed password', tools['journal_tail']({}))
        self.assertNotIn('secret-listing', tools['recent_commands']({}))


# ── the flows a person starts, and the index ─────────────────────────────────────────────────────────────────────────────────────────

class TestTheFlowsAPersonStartsAndTheIndex(unittest.TestCase):
    def setUp(self):
        self._saved = {k: getattr(api, k) for k in ('CONFIG_FILE', 'DEVICES_FILE', 'LOG_SWEEP_FILE', 'MITIGATE_LOGS_DIR', 'audit_log')}
        self._funcs = {k: getattr(api, k) for k in ('require_write_role', '_scope_block_device', 'current_username', '_call_ai_with_prompts')}
        self.tmp = Path(tempfile.mkdtemp(prefix='rp-aipriv2-'))
        for k in ('CONFIG_FILE', 'DEVICES_FILE', 'LOG_SWEEP_FILE'):
            setattr(api, k, self.tmp / self._saved[k].name)
        api.MITIGATE_LOGS_DIR = self.tmp / 'mitigate'
        api.MITIGATE_LOGS_DIR.mkdir()
        api.audit_log = lambda *a, **k: None
        api.require_write_role = lambda *a, **k: 'tester'
        api._scope_block_device = lambda *a, **k: None
        api.current_username = lambda: 'tester'
        api.save(api.DEVICES_FILE, {'web1': {'name': 'web1', 'os': 'Debian 12', 'last_seen': 1}})
        api.save(api.LOG_SWEEP_FILE, {'web1': {'ts': 1000, 'file_count': 1, 'scanned': 3, 'skipped': 0,
                                                'files': [{'path': '/var/log/app.log', 'mtime': 900, 'score': 5, 'lines': ['app: ' + JOURNAL]}]}})
        (api.MITIGATE_LOGS_DIR / 'web1__act1.log').write_text(OUTPUT + '\n')
        (api.MITIGATE_LOGS_DIR / 'web1__act1.meta.json').write_text('{"rc": 0, "kind": "service_down", "target": "nginx"}')
        self.prompts = []

        def fake(system_prompt, user_prompt, prompt_key):
            self.prompts.append(user_prompt)
            return {'ok': True, 'text': 'Root cause: none.\nBEGIN_FIX\nNONE\nEND_FIX'}

        api._call_ai_with_prompts = fake

    def tearDown(self):
        for k, v in self._saved.items():
            setattr(api, k, v)
        for k, v in self._funcs.items():
            setattr(api, k, v)

    def _config(self, **privacy):
        api.save(api.CONFIG_FILE, {'ai': {'enabled': True, 'provider': 'openai', 'privacy': privacy}})
        api._invalidate_load_cache(api.CONFIG_FILE)

    def _run(self, handler, *args):
        try:
            handler(*args)
        except api.HTTPError as e:
            return e.status, e.body
        self.fail('the handler answered nothing')

    def test_the_sweep_diagnosis_is_refused_while_the_journal_switch_is_off(self):
        self._config()
        status, body = self._run(api.handle_log_sweep_diagnose, 'web1')
        self.assertEqual(status, 409)
        self.assertEqual(body.get('code'), 'ai_privacy_switch_off')
        self.assertIn('Send journal / log content', body['error'])
        self.assertEqual(self.prompts, [], 'a provider was called with the switch off')
        self.assertNotIn('ai', api.load(api.LOG_SWEEP_FILE)['web1'], 'a result was stored')

    def test_the_command_output_switch_does_not_open_the_sweep_diagnosis(self):
        self._config(send_cmd_output=True)
        self.assertEqual(self._run(api.handle_log_sweep_diagnose, 'web1')[0], 409)

    def test_the_sweep_diagnosis_sends_the_log_text_while_the_journal_switch_is_on(self):
        self._config(send_journal=True)
        status, body = self._run(api.handle_log_sweep_diagnose, 'web1')
        self.assertEqual(status, 200, body)
        self.assertIn('Failed password', self.prompts[0])
        self.assertIn('[[rp:journal]]', self.prompts[0], 'the prompt carries the block, which `chat` takes out when the switch is off')

    def test_the_mitigation_analysis_is_refused_while_the_output_switch_is_off(self):
        self._config(send_journal=True)
        status, body = self._run(api.handle_mitigate_ai, 'web1', 'act1')
        self.assertEqual(status, 409)
        self.assertEqual(body.get('code'), 'ai_privacy_switch_off')
        self.assertIn('Send command output', body['error'])
        self.assertEqual(self.prompts, [])

    def test_the_mitigation_analysis_sends_the_output_while_the_output_switch_is_on(self):
        self._config(send_cmd_output=True)
        status, body = self._run(api.handle_mitigate_ai, 'web1', 'act1')
        self.assertEqual(status, 200, body)
        self.assertIn('secret-listing', self.prompts[0])
        self.assertIn('[[rp:output]]', self.prompts[0])

    def test_nothing_stored_means_both_flows_are_refused(self):
        api.save(api.CONFIG_FILE, {'ai': {'enabled': True, 'provider': 'openai'}})
        api._invalidate_load_cache(api.CONFIG_FILE)
        self.assertEqual(self._run(api.handle_log_sweep_diagnose, 'web1')[0], 409)
        self.assertEqual(self._run(api.handle_mitigate_ai, 'web1', 'act1')[0], 409)

    def test_the_two_refusals_are_dictionary_keys_in_all_six_languages(self):
        text = (_JS / 'i18n.js').read_text(encoding='utf-8')
        for label in ('Send journal / log content', 'Send command output'):
            sentence = 'The AI privacy setting \u201c%s\u201d is off, so this is not sent to the AI provider. An administrator can turn it on under Settings \u2192 AI assistant \u2192 Privacy.' % label
            row = next((ln for ln in text.splitlines() if ln.lstrip().startswith('"' + sentence + '"')), None)
            self.assertIsNotNone(row, 'the sentence is not a key of the dictionary: ' + sentence)
            for lang in ('zh', 'hi', 'es', 'ar', 'de', 'fr'):
                self.assertIn('"%s":' % lang, row)

    def _index(self, journal_on):
        self._config(**({'send_journal': True} if journal_on else {}))
        cfg = api._ai_cfg()
        cfg['rag'] = dict(cfg['rag'], enabled=True, reindex_min_interval_sec=0)
        cfg['rag']['sources'] = dict(cfg['rag']['sources'], live_state=True, docs=False)
        return api._rag_build_corpus(cfg)

    def test_the_index_holds_the_journal_of_a_host_as_a_marked_block(self):
        api.save(api.DEVICES_FILE, {'web1': {'name': 'web1', 'os': 'Debian 12', 'last_seen': int(__import__('time').time()), 'monitored': True, 'journal': [JOURNAL]}})
        docs = [d for d in self._index(False) if d.get('type') == 'device_journal']
        self.assertEqual(len(docs), 1, 'the control: the instrument sees the journal chunk')
        self.assertIn('[[rp:journal]]', docs[0]['text'])
        self.assertIn('[[/rp:journal]]', docs[0]['text'])
        # what an embedding provider is given, and what an answer carries, follows the switch at the moment of sending
        off = P.redact(docs[0]['text'], {})
        self.assertNotIn('Failed password', off)
        on = P.redact(docs[0]['text'], {'send_journal': True, 'send_ips': True})
        self.assertIn('Failed password', on)
        self.assertNotIn('[[rp:', on)

    def test_the_search_view_shows_the_chunk_without_the_markers(self):
        self.assertEqual(P.strip_marks('web1 journal:\n' + P.mark('journal', JOURNAL)), 'web1 journal:\n' + JOURNAL)
        self.assertEqual(P.strip_marks(None), None)

    def test_the_index_builder_and_the_search_use_the_same_marker_as_the_provider(self):
        src = (_CGI / 'rag_index.py').read_text(encoding='utf-8')
        self.assertIn("ai_provider.mark('journal', body)", src)
        self.assertIn('ai_provider.strip_marks(str(h.get(', (_CGI / 'api.py').read_text(encoding='utf-8'))


# ── the population ───────────────────────────────────────────────────────────────────────────────────────────────────────────────

# Every function of the server that sends a prompt or a text to embed, and what it carries. "host text" means journal lines, log lines or the output of a command.
_COVERED = 'host text, and covered: '
_SENDERS = {
    ('aihunt_handlers.py', '_hunt'): _COVERED + 'the hunt does not run while the journal switch is off (`_blocked_reason`), and the lines are a marked block',
    ('ai_triage_handlers.py', '_run_alert_triage'): _COVERED + 'its evidence tools ask the two switches (`_triage_tools`: journal_tail, log_search, log_sweep, recent_commands)',
    ('ai_triage_handlers.py', 'handle_log_sweep_diagnose'): _COVERED + 'refused while the journal switch is off, and the excerpt is a marked block',
    ('api.py', 'handle_mitigate_ai'): _COVERED + 'refused while the output switch is off, and the diagnostic output is a marked block',
    ('api.py', 'handle_runbook_generate'): _COVERED + 'the snapshot (`_build_runbook_snapshot`) leaves out the journal and the output of commands while their switches are off',
    ('api.py', 'handle_ai_chat'): _COVERED + 'the page marks what it adds from a host (`aiMark`, held by the page ratchet below) and the index chunks come marked',
    ('api.py', '_rag_embed_missing'): _COVERED + 'the journal chunk of the index is a marked block and `ai_provider.embed` redacts every text it is given',
    ('api.py', '_rag_retrieve'): 'the query of the person; embeds it through `ai_provider.embed`, which redacts',
    ('api.py', '_rag_retrieve_pg'): 'the query of the person; embeds it through `ai_provider.embed`, which redacts',
    ('api.py', 'handle_ai_rag_search'): 'the query of the person; embeds it through `ai_provider.embed`, which redacts',
    ('api.py', 'handle_device_runbook'): 'the trigger the person typed and the chunks the index returns (the journal chunk comes marked, and `chat` takes the block out while the switch is off)',
    ('api.py', 'handle_ai_anomaly'): 'one line of figures per host (cpu, memory, disk, load, counts); no log or output text',
    ('api.py', 'handle_ai_cron'): 'the description of a schedule that the person typed',
    ('api.py', 'handle_ai_exec_propose'): 'the problem text that the person typed and the catalogue of saved scripts',
    ('api.py', 'handle_ai_test'): 'a fixed sentence',
    ('api.py', 'handle_device_doc_draft'): 'the observed state of a host (system information, packages, services); no journal and no command output',
    ('api.py', 'handle_iac_generate'): 'configuration categories that the person picked (packages, services, firewall, users, schedules); not logs',
    ('reports_handlers.py', '_build_report_summary'): 'the figures of a report',
}


def _senders(root):
    import ast
    found = {}
    for path in sorted(Path(root).glob('*.py')):
        try:
            tree = ast.parse(path.read_text(encoding='utf-8'))
        except SyntaxError:
            continue
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or fn.name in ('_call_ai_with_prompts', '_ai_run'):
                continue
            for c in ast.walk(fn):
                if not isinstance(c, ast.Call):
                    continue
                f = c.func
                name = f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else '')
                base = ''
                if isinstance(f, ast.Attribute):
                    base = f.value.attr if isinstance(f.value, ast.Attribute) else (f.value.id if isinstance(f.value, ast.Name) else '')
                if name in ('_call_ai_with_prompts', '_ai_run') or (base == 'ai_provider' and name in ('chat', 'embed')):
                    found[(path.name, fn.name)] = name
    return found


class TestEveryFunctionThatSendsAPromptIsClassified(unittest.TestCase):
    def test_the_senders_are_the_ones_listed(self):
        found = _senders(_CGI)
        covered = [k for k, v in _SENDERS.items() if v.startswith(_COVERED)]
        print('\nfunctions that send a prompt or a text to embed: %d, %d carry host text and are covered, %d carry none' % (len(found), len(covered), len(found) - len(covered)), file=sys.stderr)
        self.assertGreaterEqual(len(found), 15, 'the survey found too few senders to be looking at the server')
        self.assertEqual(sorted(set(found) - set(_SENDERS)), [], 'a function sends a prompt and is not classified: say what it carries, and if it carries journal, log or command output text, ask the switch')
        self.assertEqual(sorted(set(_SENDERS) - set(found)), [], 'a listed sender no longer sends a prompt: remove it from the list')

    def test_the_survey_finds_a_planted_sender(self):
        d = Path(tempfile.mkdtemp(prefix='rp-aipriv-plant-'))
        (d / 'planted.py').write_text('def handle_new(dev):\n    return _call_ai_with_prompts("s", "u", "k")\n\ndef quiet():\n    return 1\n', encoding='utf-8')
        self.assertEqual(_senders(d), {('planted.py', 'handle_new'): '_call_ai_with_prompts'})

    def test_the_covered_senders_name_what_covers_them(self):
        src = {'api.py': (_CGI / 'api.py').read_text(encoding='utf-8'), 'ai_triage_handlers.py': (_CGI / 'ai_triage_handlers.py').read_text(encoding='utf-8')}
        self.assertIn("_ai_require_privacy_switch('send_cmd_output')", src['api.py'])
        self.assertIn("_ai_require_privacy_switch('send_journal')", src['ai_triage_handlers.py'])
        self.assertIn("ai_provider.mark('output', captured)", src['api.py'])
        self.assertIn("A.ai_provider.mark('journal', excerpt)", src['ai_triage_handlers.py'])


# ── the page ─────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

HOST_TEXT = re.compile(r'journal|Journal|logs|Logs|[Oo]utput|stdout|stderr')


def prompts():
    """[(file, line, text of the `userMsg` expression)] for every `userMsg:` and `const userMsg =` of the page scripts."""
    out = []
    for p in sorted(_JS.glob('app*.js')):
        text = p.read_text(encoding='utf-8')
        for m in re.finditer(r'userMsg\s*[:=]\s*', text):
            start = m.end()
            depth, i, in_str = 0, start, ''
            while i < len(text):
                c = text[i]
                if in_str:
                    if c == '\\':
                        i += 2
                        continue
                    if c == in_str:
                        in_str = ''
                elif c in '\'"`':
                    in_str = c
                elif c in '([{':
                    depth += 1
                elif c in ')]}':
                    if depth == 0:
                        break
                    depth -= 1
                elif c in ',;' and depth == 0:
                    break
                i += 1
            out.append((p.name, text.count('\n', 0, start) + 1, text[start:i]))
    return out


class TestEveryPromptThatCarriesHostTextMarksIt(unittest.TestCase):
    def test_every_prompt_that_carries_journal_logs_or_output_wraps_it(self):
        found = prompts()
        carrying = [(f, ln, t) for f, ln, t in found if HOST_TEXT.search(re.sub(r'`[^`]*?\$\{', '', t)) and re.search(r'\$\{[^}]*(journal|logs|output|userText)', t)]
        unmarked = [(f, ln) for f, ln, t in carrying if 'aiMark(' not in t]
        print('\nprompts built by the page: %d, %d carry a host\'s journal, log or output text, %d of them mark it' % (len(found), len(carrying), len(carrying) - len(unmarked)), file=sys.stderr)
        self.assertGreaterEqual(len(found), 25, 'the survey found too few prompts to be looking at the page')
        self.assertGreaterEqual(len(carrying), 5, 'the survey no longer finds the prompts that carry host text: %s' % [(f, ln) for f, ln, _ in carrying])
        self.assertEqual(unmarked, [], 'a prompt puts journal, log or output text in a message without `aiMark`: the privacy switch cannot take it out')

    def test_the_investigation_marks_the_output_of_each_command_and_the_journal(self):
        text = (_JS / 'app-ai.js').read_text(encoding='utf-8')
        self.assertIn("aiMark('journal', journal.slice(-30)", text)
        self.assertIn("aiMark('output', (o.output || '')", text)

    def test_the_check_remediation_marks_the_check_output(self):
        self.assertIn("aiMark('output', r.output", (_JS / 'app-checks.js').read_text(encoding='utf-8'))

    def test_the_command_output_box_is_not_ticked_by_default(self):
        html = (_ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
        box = re.search(r'<input type="checkbox" id="ai-priv-cmd-output"[^>]*>', html).group(0)
        self.assertNotIn('checked', box)
        self.assertIn('!!p.send_cmd_output', (_JS / 'app-ai.js').read_text(encoding='utf-8'))

    def test_the_marker_function_is_the_servers_marker(self):
        js = (_JS / 'app-ai.js').read_text(encoding='utf-8')
        self.assertIn("'[[rp:' + kind + ']]'", js)
        self.assertIn("'[[/rp:' + kind + ']]'", js)
        self.assertEqual(P.mark('journal', 'x'), '[[rp:journal]]x[[/rp:journal]]')

    def test_the_survey_finds_a_planted_prompt(self):
        sample = "openAIModal({userMsg: `Host: ${h}\\n${logs.slice(0, 10)}`, context: 'x'})"
        self.assertTrue(re.search(r'\$\{[^}]*(journal|logs|output|userText)', sample))


if __name__ == '__main__':
    unittest.main()
