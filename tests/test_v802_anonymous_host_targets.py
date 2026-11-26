#!/usr/bin/env python3
"""8.0.2: a request with no credentials learns nothing about the host ids it names in the body (a reader's find, the sibling of the routes under /api/devices/<id>/).

With tenant isolation on, install, uninstall, hold, unhold, reboot, shutdown, update, upgrade, exec, the installer file and the others that name their hosts in the body resolved the ids first and asked for a
sign-in afterwards. An id of the default tenant went on to the sign-in (401); an id of another tenant, or of no host, was dropped and answered "No valid host targets" (400). Anyone could tell which
host ids exist. `_resolve_targets` asks for the sign-in before it looks at an id now, so every id, in either spelling of the body, gets the one answer.

The routes are derived from the code: every handler that calls `_resolve_targets` (syntax tree), and the table of routes that names it.
The planted faults are in `<internal docs>/dev-tools/sweep-8.0.2/specs/spec_anontargets.py`.
"""
import ast
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-anontargets-'))
_TESTS = Path(__file__).resolve().parent
_CGI = _TESTS.parent / 'server' / 'cgi-bin'
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_CGI))

from request_harness import RequestCase  # noqa: E402

TENANTS = {'default': {'name': 'Default', 'status': 'active', 'created': 0, 'builtin': True},
           'acme': {'name': 'Acme', 'status': 'active', 'created': 0}, 'globex': {'name': 'Globex', 'status': 'active', 'created': 0}}
# a handler that is reached by a pattern route and not by an exact one: (handler, the path to send)
PATTERN_ROUTES = {'handle_ansible_playbook_run': '/api/ansible/playbooks/pb1/run', 'handle_backup_job_run': '/api/backup-jobs/bj1/run', 'handle_backup_job_update': '/api/backup-jobs/bj1'}
# the wrappers of _handle_pkg_action
WRAPPED = {'_handle_pkg_action': ('/api/install', '/api/uninstall', '/api/packages/hold', '/api/packages/unhold')}


def setUpModule():
    import api_guard
    import env_guard

    api_guard.save(__name__)
    env_guard.save(__name__)


def tearDownModule():
    import api_guard
    import env_guard

    env_guard.restore(__name__)
    api_guard.restore(__name__)


def handlers_that_resolve_targets():
    found = set()
    for path in sorted(_CGI.glob('*.py')):
        for fn in ast.walk(ast.parse(path.read_text(encoding='utf-8'))):
            if isinstance(fn, ast.FunctionDef):
                for node in ast.walk(fn):
                    if isinstance(node, ast.Call):
                        f = node.func
                        if (f.attr if isinstance(f, ast.Attribute) else getattr(f, 'id', '')) == '_resolve_targets':
                            found.add(fn.name)
    return found


class TestAnIdIsNotLookedAtBeforeTheSignIn(RequestCase):
    def setUp(self):
        super().setUp()
        self.api.save(self.api.TENANTS_FILE, TENANTS)
        now = int(time.time())
        devs = {i: {'name': i, 'tenant': t, 'last_seen': now, 'ip': '10.0.0.%d' % n, 'sysinfo': {}} for n, (i, t) in enumerate((('devdef', 'default'), ('devacme', 'acme'), ('devglob', 'globex')), 1)}
        self.put(devs, tenancy_enforced=True)

    def paths(self):
        routes = self.api._build_exact_routes()
        by_name = {}
        for (method, path), handler in routes.items():
            by_name.setdefault(getattr(handler, '__name__', ''), []).append(path)
        out = []
        for name in sorted(handlers_that_resolve_targets()):
            if name in WRAPPED:
                out += list(WRAPPED[name])
            elif name in PATTERN_ROUTES:
                out.append(PATTERN_ROUTES[name])
            else:
                self.assertIn(name, by_name, 'a handler that resolves targets with no route in the table: say where it is reached in PATTERN_ROUTES')
                out += by_name[name][:1]
        return out

    def test_the_derivation_finds_the_routes_there_are(self):
        paths = self.paths()
        self.assertGreaterEqual(len(paths), 16, paths)
        for must in ('/api/install', '/api/reboot', '/api/exec', '/api/install-file', '/api/scap/scan'):
            self.assertIn(must, paths)

    def test_every_id_gets_the_one_answer_in_each_spelling_of_the_body(self):
        shapes = []
        for ident in ('devdef', 'devacme', 'nosuchhost'):
            shapes += [{'device_ids': [ident], 'packages': 'htop', 'command': 'id', 'cmd': 'id', 'url': 'https://files.example.com/a.msi', 'sha256': '0' * 64},
                       {'device_id': ident, 'packages': 'htop', 'command': 'id', 'cmd': 'id', 'url': 'https://files.example.com/a.msi', 'sha256': '0' * 64}]
        answers = {}
        for path in self.paths():
            method = 'PUT' if path == '/api/backup-jobs/bj1' else 'POST'
            answers[path] = [self.request(path, method, token='nobody', body=body)[0] for body in shapes]
        differing = {p: a for p, a in answers.items() if len(set(a)) != 1}
        self.assertEqual(differing, {}, 'a caller with no credentials got different answers for different host ids: this is the oracle')
        self.assertEqual({a[0] for a in answers.values()}, {401}, {p: a[0] for p, a in answers.items() if a[0] != 401})


if __name__ == '__main__':
    unittest.main()
