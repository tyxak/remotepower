#!/usr/bin/env python3
"""8.0.2: the text of stored code goes to an administrator and to a role that may run it, and to no other role.

A script body is code that runs as root, and it is where addresses, variables and credentials end up. The playbook list had carried the rule since 7.5.0 (the YAML to an administrator and to a role with the
`script` permission, `content_hidden` for the rest: "every role got the YAML, including viewer, auditor, finance and the MCP key"). Three other readers of stored code had not been brought along:

    GET /api/scripts/<id>          the body of a saved script: every signed-in role
    GET /api/custom-scripts/<id>   the body of a monitoring script that the agents run as root: every signed-in role
    GET /api/cmd-library           the text of every command snippet: every signed-in role

`_caller_may_read_code_text(*perms)` is the one question now: an administrator, or a role that holds one of the permissions to run what the text is. The playbook list asks it too, with the answer it always gave.
The others get the record without the text: `body: ""` and `redacted: true` for a script (the name, the description, the length and the lint still say what it is for), and a snippet without `cmd`.

What this holds, with real sessions and keys through the real routes, on JSON and on SQLite:

* an administrator reads all four; a custom role with the `command` permission reads the saved script and the snippets (it runs them); a custom role with the `script` permission reads the saved script and the
  playbooks; the viewer, the auditor, the finance account, the MCP key and a role with an unrelated permission read none of the text and the record still answers;
* the custom (monitoring) scripts are the administrators' alone: nobody else edits or runs one;
* the class, read from the syntax tree: every handler that reads a store of code and answers a caller who is only signed in asks the question, or is listed with the reason (it returns no text, or it runs the script).
"""
import ast
import collections
import json
import os
import pathlib
import sys
import tempfile
import unittest

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-codetext-'))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import stores_support as S  # noqa: E402

setUpModule, tearDownModule = S.set_up_module, S.tear_down_module
api = S.api
_CGI = pathlib.Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'

SECRET = 'export DB_PASSWORD=hunter2-for-the-test'


class _Base(S.Case):
    STORES = S.Case.STORES + ('SCRIPTS_FILE', 'CUSTOM_SCRIPTS_FILE', 'CMD_LIBRARY_FILE', 'ANSIBLE_FILE', 'ROLES_FILE')

    def setUp(self):
        super().setUp()
        api.save(api.ROLES_FILE, {'roles': [
            {'name': 'runner', 'permissions': ['command'], 'scope': {'type': 'all'}},
            {'name': 'pbrunner', 'permissions': ['script'], 'scope': {'type': 'all'}},
            {'name': 'rebooter', 'permissions': ['reboot'], 'scope': {'type': 'all'}}]})
        api.save(api.SCRIPTS_FILE, {'scripts': [{'id': 'sc0000000001', 'name': 'rotate', 'description': 'rotates logs', 'body': SECRET, 'created': self.now, 'created_by': 'root',
                                                 'tenant_gate': None}]})
        api.save(api.CUSTOM_SCRIPTS_FILE, {'cs0000000001': {'id': 'cs0000000001', 'name': 'probe', 'description': 'checks', 'body': SECRET, 'assigned_devices': [],
                                                           'created_by': 'root', 'created_at': self.now, 'updated_at': self.now}})
        api.save(api.CMD_LIBRARY_FILE, {'snippets': [{'id': 'sn0000000001', 'name': 'restart', 'cmd': 'systemctl restart nginx ' + SECRET, 'description': 'restarts', 'created': self.now}]})
        api.save(api.ANSIBLE_FILE, {'playbooks': [{'id': 'pb0000000001', 'name': 'site', 'content': '- hosts: all\n  vars: {password: ' + SECRET + '}', 'created': self.now}]})
        self.tok = {'admin': self.admin}
        for name, role in (('vic', 'viewer'), ('ada', 'auditor'), ('fin', 'finance'), ('rune', 'runner'), ('penny', 'pbrunner'), ('rex', 'rebooter')):
            self.add_user(name, role, 'Passw0rd!-' + name)
            self.tok[name] = self.sign_in(name, 'Passw0rd!-' + name)
        st, key = S.call('POST', '/api/apikeys', {'name': 'bot', 'role': 'mcp'}, token=self.admin)
        self.assertIn(st, (200, 201), key)
        self.tok['mcp'] = key['key']

    def get(self, who, path):
        st, body = S.call('GET', path, token=self.tok[who])
        return st, body


class TestTheTextOfStoredCodeGoesToTheRolesThatRunIt(_Base):
    def test_a_saved_script_body(self):
        want = {'admin': True, 'rune': True, 'penny': True, 'vic': False, 'ada': False, 'fin': False, 'mcp': False, 'rex': False}
        for who, sees in want.items():
            with self.subTest(who):
                st, body = self.get(who, '/api/scripts/sc0000000001')
                self.assertEqual(st, 200, (who, body))
                self.assertEqual(body['name'], 'rotate', 'the record still answers')
                self.assertEqual(SECRET in json.dumps(body), sees, who)
                self.assertEqual(bool(body.get('redacted')), not sees, who)

    def test_the_list_of_scripts_never_held_a_body(self):
        for who in self.tok:
            st, rows = self.get(who, '/api/scripts')
            self.assertEqual(st, 200, who)
            self.assertNotIn(SECRET, json.dumps(rows), who)

    def test_a_custom_script_body_is_the_administrators(self):
        for who in self.tok:
            with self.subTest(who):
                st, body = self.get(who, '/api/custom-scripts/cs0000000001')
                self.assertEqual(st, 200, (who, body))
                self.assertEqual(SECRET in json.dumps(body), who == 'admin', who)
                self.assertEqual(body['name'], 'probe')

    def test_a_snippet_text(self):
        want = {'admin': True, 'rune': True, 'penny': False, 'vic': False, 'ada': False, 'fin': False, 'mcp': False, 'rex': False}
        for who, sees in want.items():
            with self.subTest(who):
                st, rows = self.get(who, '/api/cmd-library')
                self.assertEqual(st, 200, (who, rows))
                self.assertEqual([r['name'] for r in rows], ['restart'], who)
                self.assertEqual(SECRET in json.dumps(rows), sees, who)

    def test_the_playbook_list_gives_the_answer_it_always_gave(self):
        want = {'admin': True, 'penny': True, 'rune': False, 'vic': False, 'ada': False, 'fin': False, 'mcp': False, 'rex': False}
        for who, sees in want.items():
            with self.subTest(who):
                st, body = self.get(who, '/api/ansible/playbooks')
                self.assertEqual(st, 200, (who, body))
                self.assertEqual(SECRET in json.dumps(body), sees, who)
                self.assertEqual(bool(body.get('content_hidden')), not sees, who)

    def test_the_administrator_still_edits_what_the_others_cannot_read(self):
        """Control: the editor of the page gets the body to change it, and a viewer's save is refused."""
        st, body = S.call('PUT', '/api/scripts/sc0000000001', {'description': 'changed'}, token=self.tok['admin'])
        self.assertEqual(st, 200, body)
        st, body = S.call('PUT', '/api/scripts/sc0000000001', {'description': 'changed by a viewer'}, token=self.tok['vic'])
        self.assertEqual(st, 403, body)


# ── the class, from the syntax tree ──────────────────────────────────────────────────────────────────────────────────────────────────

CODE = ('SCRIPTS_FILE', 'CUSTOM_SCRIPTS_FILE', 'CMD_LIBRARY_FILE', 'ANSIBLE_FILE', '_ansible_load', '_load_custom_scripts', '_script_by_id', '_visible_scripts')

# (file, handler) -> why it answers a caller who is only signed in without asking the question
LISTED = {
    ('api.py', 'handle_scripts_list'): 'lists the name, the description, the length and the lint of each script and never the body',
    ('api.py', 'handle_custom_scripts_list'): 'lists the name, the description, the hosts and the timeout of each monitoring script and never the body',
    ('api.py', 'handle_custom_scripts_results'): 'the results that the monitoring scripts returned (what they printed), not the scripts',
    ('api.py', 'handle_exec_batch'): 'runs a saved script on hosts (the permission to run it is asked there) and answers with the results of the run, not the body',
    ('api.py', 'handle_exec_batch_status'): 'reads the body only to match the output of a run to its script, and answers with the output',
    ('api.py', 'handle_monitoring_profiles'): 'lists the ids of the monitoring scripts in each bundle',
    ('api.py', 'handle_device_checks'): 'the checks of a host: the results of the monitoring scripts, not the scripts',
    ('api.py', 'handle_fleet_checks'): 'the checks of the fleet: the results of the monitoring scripts, not the scripts',
}


def population(sources=None):
    """{(file, handler): asks?} for every handler that reads a store of code and gates with `require_auth` alone."""
    if sources is None:
        sources = {p.name: p.read_text(encoding='utf-8') for p in sorted(_CGI.glob('*.py'))}
    out = {}
    for fname, text in sources.items():
        for fn in ast.parse(text).body:
            if not isinstance(fn, ast.FunctionDef) or not fn.name.startswith('handle_'):
                continue
            names, calls = set(), collections.Counter()
            for n in ast.walk(fn):
                if isinstance(n, ast.Name):
                    names.add(n.id)
                elif isinstance(n, ast.Attribute):
                    names.add(n.attr)
                if isinstance(n, ast.Call):
                    f = n.func
                    calls[f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else '')] += 1
            if not (names & set(CODE)) or not calls['require_auth']:
                continue
            out[(fname, fn.name)] = bool(calls['_caller_may_read_code_text'])
    return out


class TestEveryReaderOfStoredCodeAsksOrIsListed(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pop = population()

    def test_the_survey_looked_at_the_code(self):
        """Control: a survey that found nothing would make the assertion below pass."""
        self.assertGreaterEqual(len(self.pop), 10, sorted(self.pop))
        self.assertEqual(sorted(n for (_f, n), v in self.pop.items() if v),
                         ['handle_ansible_playbooks_list', 'handle_cmd_library_list', 'handle_custom_script_get', 'handle_scripts_get'])

    def test_every_reader_asks_or_is_listed(self):
        missing = sorted(k for k, v in self.pop.items() if not v and k not in LISTED)
        asking = sum(1 for v in self.pop.values() if v)
        self.assertEqual(missing, [], 'a handler reads a store of code and answers a caller who is only signed in, and does not ask `_caller_may_read_code_text(...)` before it returns the text: '
                                      'ask it, or list the handler in LISTED with the reason it returns no text. %d of %d ask, %d are listed.' % (asking, len(self.pop), len(LISTED)))

    def test_every_listed_handler_is_still_a_reader_that_does_not_ask(self):
        stale = sorted(k for k in LISTED if self.pop.get(k) is not False)
        self.assertEqual(stale, [], 'these handlers ask now, or are gone: remove them from LISTED')

    def test_a_planted_reader_that_returns_the_text_is_found(self):
        src = 'def handle_x():\n    require_auth()\n    respond(200, load(SCRIPTS_FILE))\n'
        self.assertEqual(population({'planted.py': src}), {('planted.py', 'handle_x'): False})

    def test_a_planted_reader_that_asks_is_not(self):
        src = 'def handle_x():\n    require_auth()\n    if _caller_may_read_code_text("command"):\n        respond(200, load(SCRIPTS_FILE))\n'
        self.assertEqual(population({'planted.py': src}), {('planted.py', 'handle_x'): True})

    def test_the_four_readers_ask_the_one_function(self):
        text = (_CGI / 'api.py').read_text(encoding='utf-8')
        self.assertEqual(text.count('def _caller_may_read_code_text('), 1)
        self.assertNotIn("bool(_rd['admin']) or 'script' in _rd['permissions']", text, 'the playbook list keeps a copy of the rule')


if __name__ == '__main__':
    unittest.main()
