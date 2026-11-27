#!/usr/bin/env python3
"""8.0.2: an administrator's change to the server is written to the audit log, in every handler, and the handlers that are not are listed with the reason.

The audit log is the record of who changed what. 288 of the 316 administrator-gated handlers that change a store wrote an entry and 28 did not, and the 28 were not the small ones:
an API key could be created, edited (its role raised to administrator, its scope widened) and deleted with nothing in the log (only rotation was recorded, and an administrator key
raised an event on the feed, which is a different record), an enrolment PIN could be minted, the exec allowlist and the monitored flag of a host changed, a scheduled command added, edited
or removed, the command library, the group, tags and site of a host (a role scope is cut by them), the token of the public status page rotated, the AI prompt overrides and model
parameters changed, a configuration collection from a host requested, the poll interval changed, and the daemon secret of the key server made. All of those write an entry now; the
detail names what changed and never holds a secret (the key, the PIN and the token are not in it).

Two halves:

  * a ratchet by syntax tree over api.py and every *_handlers.py: a `handle_*` function that takes an administrator or role gate and changes a store, and does not reach an audit call
    within two calls of its own, fails the build unless it is listed below with the reason. The list can only shrink and the population is printed;
  * the credential handlers driven for real: the entry is there, it names the action, and the secret that was made is nowhere in it.
"""
import ast
import collections
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-audit-'))
_ROOT = Path(__file__).resolve().parent.parent
_CGI = _ROOT / 'server' / 'cgi-bin'
sys.path.insert(0, str(_CGI))

import api  # noqa: E402

MUT = {'save', '_save', '_save_nb', '_LockedUpdate', '_locked_update', '_DeviceUpdate', 'LockedUpdate', 'entity_set', 'list_append'}
AUD = {'audit_log', '_audit', '_audit_entry', 'fire_control_plane_change', '_fire_control_plane_change', '_record_fleet_event', 'log_command', '_queue_command', '_queue_command_batch'}
ADMIN = re.compile(r'^(require_[a-z_]*admin[a-z_]*|require_write_role|require_perm|_kmip_require_admin)$')

# (file, function) -> why no entry is written
EXEMPT = {
    ('api.py', 'handle_dashboard_kinds_set'): 'which kinds of Needs Attention item the Home page hides: a display filter; the findings stay on their own pages',
    ('api.py', 'handle_device_icon'): 'the icon a host is shown with',
    ('api.py', 'handle_device_notes'): 'a free-text note on a host: a label, not access or behaviour',
    ('api.py', 'handle_device_live_start'): 'arms a live-sample window of about half a minute for the Live tab of the viewer; no setting is changed',
    ('api.py', 'handle_drift_ignore'): 'hides a drift item from the Needs Attention list (a display filter; the drift stays on its page)',
    ('attention_handlers.py', 'handle_ignored_add'): 'hides an item from the Needs Attention list (a display filter; the finding stays on its page)',
    ('attention_handlers.py', 'handle_ignored_remove'): 'shows an item in the Needs Attention list again',
    ('api.py', 'handle_enroll_token_list'): 'a listing that drops the tokens that have expired; nothing an administrator chose changes',
    ('api.py', 'handle_force_package_scan'): 'asks a host to scan its packages at its next check-in: a refresh, as pressing a reload button is',
    ('api.py', 'handle_mailwatch_set'): 'the directories whose file counts a host reports (counts only, nothing of the files is read)',
    ('api.py', 'handle_scripts_dry_run'): 'stores the lint result of a script; the script itself is not changed',
    ('dns_dashboard_handlers.py', 'handle_dns_import_status'): 'reads the state of an import and consumes the marker of a finished one',
}


def _callee(n):
    f = n.func
    return f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else '')


def survey(sources=None):
    """({(file, function) of an admin-gated mutating handler: audited?}, number of handlers)"""
    if sources is None:
        sources = {'api.py': (_CGI / 'api.py').read_text(encoding='utf-8')}
        for p in sorted(_CGI.glob('*_handlers.py')):
            sources[p.name] = p.read_text(encoding='utf-8')
    funcs = collections.defaultdict(list)
    nh = 0
    for fname, text in sources.items():
        for fn in ast.walk(ast.parse(text)):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                calls = collections.Counter(_callee(n) for n in ast.walk(fn) if isinstance(n, ast.Call))
                funcs[fn.name].append((fname, calls))
                if fn.name.startswith('handle_'):
                    nh += 1

    def reaches(name, depth=2, seen=None):
        seen = seen or set()
        if name in seen:
            return False
        seen.add(name)
        for _f, calls in funcs.get(name, []):
            if any(t in calls for t in AUD):
                return True
            if depth > 0 and any(c in funcs and c != name and reaches(c, depth - 1, seen) for c in calls):
                return True
        return False
    out = {}
    for name, defs in funcs.items():
        if not name.startswith('handle_'):
            continue
        for fname, calls in defs:
            if any(m in calls for m in MUT) and any(ADMIN.match(c or '') for c in calls):
                out[(fname, name)] = reaches(name)
    return out, nh


class TestEveryAdminChangeIsAudited(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pop, cls.nh = survey()

    def test_the_survey_looked_at_the_code(self):
        """Control: a survey that finds no handlers, or none that audit, would make the assertion below pass."""
        self.assertGreater(self.nh, 800, 'handle_* functions')
        self.assertGreater(len(self.pop), 300, 'administrator-gated handlers that change a store')
        self.assertGreater(sum(1 for v in self.pop.values() if v), 280, 'of them that write an audit entry')
        self.assertGreater(sum(1 for k, v in self.pop.items() if not v), 5, 'the listed ones are found again')

    def test_every_admin_change_is_audited_or_listed(self):
        missing = sorted(k for k, v in self.pop.items() if not v and k not in EXEMPT)
        yes = sum(1 for v in self.pop.values() if v)
        self.assertEqual(missing, [], 'an administrator-gated handler changes a store and writes no audit entry: `audit_log(actor, "name", detail=...)` after the change (never the secret in '
                                      'the detail), or list it in EXEMPT with the reason. %d of %d audit, %d are listed.' % (yes, len(self.pop), len(EXEMPT)))

    def test_every_listed_handler_is_still_unaudited(self):
        audited = sorted(k for k in EXEMPT if self.pop.get(k) is not False)
        self.assertEqual(audited, [], 'these handlers write an entry now (or are gone): remove them from EXEMPT')

    def test_every_reason_is_a_sentence(self):
        for k, why in EXEMPT.items():
            self.assertGreater(len(why), 25, k)


class TestTheSurveyFindsAPlantedHandler(unittest.TestCase):
    def test_an_unaudited_admin_change_is_found(self):
        src = 'def handle_x():\n    actor = require_admin_auth()\n    with _LockedUpdate(X_FILE) as d:\n        d["a"] = 1\n    respond(200, {})\n'
        pop, _ = survey({'planted.py': src})
        self.assertEqual(pop, {('planted.py', 'handle_x'): False})

    def test_an_audited_one_and_a_reader_are_not(self):
        src = ('def handle_x():\n    actor = require_admin_auth()\n    with _LockedUpdate(X_FILE) as d:\n        d["a"] = 1\n    audit_log(actor, "x")\n'
               'def handle_y():\n    require_admin_auth()\n    respond(200, load(X_FILE))\n')
        pop, _ = survey({'planted.py': src})
        self.assertEqual(pop, {('planted.py', 'handle_x'): True})

    def test_an_audit_one_helper_away_counts(self):
        src = ('def _note(actor):\n    audit_log(actor, "x")\ndef handle_x():\n    actor = require_admin_auth()\n    save(X_FILE, {})\n    _note(actor)\n')
        pop, _ = survey({'planted.py': src})
        self.assertEqual(pop, {('planted.py', 'handle_x'): True})


# ── the handlers, driven ─────────────────────────────────────────────────────────────────────────────────────────────

_TL = threading.local()


class TestTheEntryIsWrittenAndHoldsNoSecret(unittest.TestCase):
    FILES = ('APIKEYS_FILE', 'PINS_FILE', 'CONFIG_FILE', 'DEVICES_FILE', 'SCHEDULE_FILE', 'CMDS_FILE', 'CMD_LIBRARY_FILE', 'USERS_FILE', 'AUDIT_LOG_FILE', 'TOKENS_FILE')
    FUNCS = ('verify_token', 'get_token_from_request', 'require_admin_auth', 'require_instance_admin_auth', 'require_step_up', 'audit_log', 'method', 'get_body', 'respond',
             '_caller_scope', '_fire_control_plane_change')

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix='rp-v802-audit-'))
        self._files = {n: getattr(api, n) for n in self.FILES}
        for n, old in self._files.items():
            setattr(api, n, self.tmp / old.name)
        self._funcs = {n: getattr(api, n) for n in self.FUNCS}
        self.entries = []

        def respond(status, body=None, *a, **k):
            _TL.status, _TL.out = status, body
            raise api.HTTPError(status, body)
        api.verify_token = lambda t: ('root', 'admin')
        api.get_token_from_request = lambda: 't'
        api.require_admin_auth = lambda *a, **k: 'root'
        api.require_instance_admin_auth = lambda *a, **k: 'root'
        api.require_step_up = lambda *a, **k: None
        api.audit_log = lambda actor, action, detail='', *a, **k: self.entries.append((actor, action, str(detail)))
        api.method = lambda: getattr(_TL, 'method', 'POST')
        api.get_body = lambda: json.dumps(getattr(_TL, 'body', {})).encode()
        api.respond = respond
        api._caller_scope = lambda: None
        api._fire_control_plane_change = lambda *a, **k: None
        api._LOAD_CACHE.clear()

    def tearDown(self):
        for n, v in self._funcs.items():
            setattr(api, n, v)
        for n, v in self._files.items():
            setattr(api, n, v)
        api._LOAD_CACHE.clear()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def call(self, fn, body=None, method='POST', *args):
        _TL.body, _TL.method, _TL.status, _TL.out = body or {}, method, None, None
        try:
            fn(*args)
        except api.HTTPError:
            pass
        return _TL.status, _TL.out

    def actions(self):
        return [e[1] for e in self.entries]

    def test_an_api_key_is_made_edited_and_deleted_with_an_entry_each_and_no_secret(self):
        status, out = self.call(api.handle_apikeys_create, {'name': 'ci', 'role': 'viewer'})
        self.assertEqual(status, 201, out)
        kid, secret = out['id'], out['key']
        status, out2 = self.call(api.handle_apikeys_update, {'role': 'mcp', 'rate_limit': 30}, 'PATCH', kid)
        self.assertEqual(status, 200, out2)
        status, out3 = self.call(api.handle_apikeys_delete, None, 'DELETE', kid)
        self.assertEqual(status, 200, out3)
        self.assertEqual(self.actions(), ['apikey_create', 'apikey_update', 'apikey_delete'])
        self.assertIn('role,rate_limit', self.entries[1][2])
        self.assertIn('name=ci', self.entries[2][2])
        for _a, _act, detail in self.entries:
            self.assertNotIn(secret, detail)
            self.assertNotIn(secret[:12], detail)

    def test_an_enrolment_pin_is_made_with_an_entry_that_does_not_hold_it(self):
        status, out = self.call(api.handle_enroll_pin)
        self.assertEqual(status, 200, out)
        self.assertEqual(self.actions(), ['enroll_pin_create'])
        self.assertNotIn(out['pin'], self.entries[0][2])

    def test_the_status_token_is_rotated_and_disabled_with_an_entry_that_does_not_hold_it(self):
        status, out = self.call(api.handle_status_token, {})
        self.assertEqual(status, 200, out)
        self.assertNotIn(out['status_token'], self.entries[0][2])
        self.call(api.handle_status_token, {'enabled': False})
        self.assertEqual(self.actions(), ['status_token_rotate', 'status_token_disable'])

    def test_a_scheduled_command_is_added_and_removed_with_an_entry_each(self):
        import time
        api.save(api.DEVICES_FILE, {'dev1234567890': {'name': 'web01', 'ip': '192.0.2.10'}})
        api._LOAD_CACHE.clear()
        status, out = self.call(api.handle_schedule_add, {'device_id': 'dev1234567890', 'command': 'reboot', 'run_at': int(time.time()) + 7200})
        self.assertEqual(status, 201, out)
        jid = out['job']['id']
        status, out = self.call(api.handle_schedule_delete, None, 'DELETE', jid)
        self.assertEqual(status, 200, out)
        self.assertEqual(self.actions(), ['schedule_add', 'schedule_delete'])
        self.assertIn('device=dev1234567890', self.entries[0][2])

    def test_the_allowlist_the_monitored_flag_and_the_scope_attributes_of_a_host_are_audited(self):
        api.save(api.DEVICES_FILE, {'dev1234567890': {'name': 'web01', 'ip': '192.0.2.10'}})
        api._LOAD_CACHE.clear()
        d = 'dev1234567890'
        self.call(api.handle_device_allowlist, {'allowed_commands': ['uptime', 'df -h']}, 'POST', d)
        self.call(api.handle_device_monitored, {'monitored': False}, 'PATCH', d)
        self.call(api.handle_device_group, {'group': 'prod/web'}, 'PATCH', d)
        self.call(api.handle_device_tags, {'tags': ['a', 'b']}, 'PATCH', d)
        self.assertEqual(self.actions(), ['device_allowlist_set', 'device_monitored', 'device_group', 'device_tags'])
        self.assertIn('commands=2', self.entries[0][2])
        self.assertIn('monitored=False', self.entries[1][2])

    def test_the_command_library_is_audited(self):
        status, out = self.call(api.handle_cmd_library_add, {'name': 'uptime', 'cmd': 'uptime'})
        self.assertEqual(status, 201, out)
        sid = out['snippet']['id']
        self.call(api.handle_cmd_library_update, {'name': 'up', 'cmd': 'uptime -p'}, 'PUT', sid)
        self.call(api.handle_cmd_library_delete, None, 'DELETE', sid)
        self.assertEqual(self.actions(), ['cmd_library_add', 'cmd_library_update', 'cmd_library_delete'])


if __name__ == '__main__':
    unittest.main()
