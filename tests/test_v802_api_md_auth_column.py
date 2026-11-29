#!/usr/bin/env python3
"""8.0.2: the Auth column of docs/api.md says what each handler asks for.

The page tells a reader who may call a route: blank is any signed-in account, `-` is nobody in particular, `admin`, `admin/auditor`, a permission name, `host`, `token`. A reader plans a role,
a key or a firewall rule by it, so a cell that says less than the handler asks for sends them to a 403, and a cell that says more than it asks for hides a route that anyone may call.
No test read both sides: the page was read by hand (about 140 rows) and not checked.

For each documented row this resolves the handler from the route table (the exact routes, the pattern rows, and the few that the dispatcher serves from a code row), reads the
strictest authorization call of its body by syntax tree (following the helpers it hands the decision to, one or two levels), puts it into the vocabulary of the page and compares.

* a row whose handler asks for something the vocabulary has no word for (a fresh step-up, the acknowledgement switch) is listed in ACCEPTED with the sentence of the row that says so;
* a handler that asks for nothing is one the page documents as `-`, `host` or `token` (it checks a token of its own), listed in OPEN_BY_DESIGN; a documented sign-in whose handler lost its
  gate fails here, and so does a listed route that gained one;
* both lists can only shrink: an entry that no longer differs fails.
"""
import ast
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp())
sys.path.insert(0, str(ROOT / 'server' / 'cgi-bin'))
sys.dont_write_bytecode = True
import api  # noqa: E402

# (method, documented path) -> (cell of the page, what the code asks for, the words of the row that carry the difference)
ACCEPTED = {
    ('POST', '/api/users/passwd'): ('', 'require_step_up', 'step-up'),
    ('POST', '/api/totp/setup'): ('', 'require_step_up_session', 'Asks for the step-up'),
    ('POST', '/api/totp/confirm'): ('', 'require_step_up_session', 'Asks for the step-up'),
    ('POST', '/api/webauthn/register/begin'): ('', 'require_step_up_session', 'Asks for the step-up'),
    ('POST', '/api/alerts/:id/assign'): ('ack policy', 'require_admin_auth', 'ack policy'),
    # 8.0.2: a scan of a host asks for `scan`; a scan of a verified external target (or a vhost on a host) is the platform operator's, which the row says in words
    ('POST', '/api/scans'): ('scan', '_require_platform_operator', 'platform operator'),
    ('POST', '/api/scan-schedules'): ('scan', '_require_platform_operator', 'platform operator'),
}
# documented as needing no sign-in or a token of its own, and the handler has no authorization call because it checks that token itself
OPEN_BY_DESIGN = {
    ('POST', '/api/login'): '-', ('POST', '/api/enroll/register'): '-', ('POST', '/api/heartbeat'): 'host', ('GET', '/api/agent/version'): '-',
    ('POST', '/api/webauthn/login/begin'): '-', ('POST', '/api/webauthn/login/complete'): '-', ('GET', '/api/saml/metadata'): '-',
    ('GET', '/api/health'): '-', ('POST', '/api/flow/in/:token'): 'token',
}
# routes that the dispatcher serves from a code row: the handler each row calls (read from the _route_code_N bodies)
CODE_ROUTED = {
    ('DELETE', '/api/devices/X1'): 'handle_device_delete', ('GET', '/api/devices/X1/allowlist'): 'handle_device_allowlist',
    ('POST', '/api/devices/X1/allowlist'): 'handle_device_allowlist', ('GET', '/api/monitor/history'): 'handle_monitor_history',
    ('PATCH', '/api/users/X1'): 'handle_user_update', ('DELETE', '/api/users/X1'): 'handle_user_delete', ('POST', '/api/devices/X1'): 'handle_device_save_bulk',
}

AUTH_NAMES = {'require_auth', 'require_admin_auth', 'require_admin_or_auditor_auth', 'require_admin_or_finance_auth', 'require_write_role', 'require_perm', 'require_step_up',
              'require_step_up_session', 'require_superadmin_auth', '_require_platform_operator', 'require_instance_admin_auth', 'require_satellite_scanner',
              'require_satellite', 'require_mcp_action'}
RANK = {'require_auth': 0, 'require_write_role': 1, 'require_perm': 2, 'require_admin_or_auditor_auth': 3, 'require_admin_or_finance_auth': 3, 'require_step_up': 4,
        'require_step_up_session': 4, 'require_admin_auth': 5, 'require_instance_admin_auth': 6, '_require_platform_operator': 6, 'require_superadmin_auth': 6}

FUNCS = {}
for _p in sorted((ROOT / 'server' / 'cgi-bin').glob('*.py')):
    try:
        _t = ast.parse(_p.read_text(encoding='utf-8'))
    except SyntaxError:
        continue
    for _n in _t.body:
        if isinstance(_n, ast.FunctionDef):
            FUNCS.setdefault(_n.name, _n)


def _callee(node):
    f = node.func
    return f.id if isinstance(f, ast.Name) else (f.attr if isinstance(f, ast.Attribute) else None)


def _gate(fn, depth=0, seen=None):
    """The strictest authorization call in the body of fn, else the one of a helper it calls (two levels), else None."""
    seen = seen or set()
    calls = sorted((c for c in ast.walk(fn) if isinstance(c, ast.Call)), key=lambda c: (c.lineno, c.col_offset))
    found = []
    for c in calls:
        name = _callee(c)
        if name in AUTH_NAMES:
            arg = c.args[0].value if c.args and isinstance(c.args[0], ast.Constant) else None
            kw = {k.arg: (k.value.value if isinstance(k.value, ast.Constant) else None) for k in c.keywords}
            found.append((name, arg, kw))
    if found:
        return max(found, key=lambda g: RANK.get(g[0], 0) + (5 if g[0] == 'require_auth' and g[2].get('require_admin') else 0))
    if depth < 2:
        for c in calls:
            name = _callee(c)
            if name in FUNCS and name not in seen and name.startswith(('_', 'handle_')):
                seen.add(name)
                g = _gate(FUNCS[name], depth + 1, seen)
                if g:
                    return g
    return None


def _vocab(g):
    name, arg, kw = g
    if name == 'require_auth':
        return 'admin' if kw.get('require_admin') else ''
    return {'require_admin_auth': 'admin', 'require_admin_or_auditor_auth': 'admin/auditor', 'require_admin_or_finance_auth': 'admin/finance',
            'require_superadmin_auth': 'operator', '_require_platform_operator': 'operator', 'require_instance_admin_auth': 'operator',
            'require_satellite': 'token', 'require_satellite_scanner': 'token'}.get(name) or (str(arg) if name == 'require_perm' else name)


def _norm(path):
    return re.sub(r':[a-z_]+|<[a-z_]+>|\{[a-z_]+\}', 'X1', path)


_EXACT = api._build_exact_routes()
_PAT = [r for r in api._PATTERN_ROUTE_DEFS if isinstance(r, tuple)]


def _resolve(method, path):
    p = _norm(path.split('?')[0])
    if (method, p) in CODE_ROUTED:
        return CODE_ROUTED[(method, p)]
    h = _EXACT.get((method, p)) or _EXACT.get((None, p))
    if h:
        return getattr(h, '__name__', None)
    best = None
    for row in _PAT:
        if row[0] == 'eq' and row[2] == p and (row[1] is None or method in row[1]):
            return row[4]
        if row[0] == 'pat':
            _k, methods, pre, suf, name, _s = row
            if (methods is None or method in methods) and p.startswith(pre) and p.endswith(suf) and len(p) >= len(pre) + len(suf):
                if best is None or len(pre) + len(suf) > best[0]:
                    best = (len(pre) + len(suf), name)
    return best[1] if best else None


def _rows():
    out = []
    for line in (ROOT / 'docs' / 'api.md').read_text(encoding='utf-8').splitlines():
        m = re.match(r'^\|\s*`([A-Z/]+)`\s*\|\s*`([^`]+)`\s*\|([^|]*)\|', line)
        if m:
            for meth in m.group(1).split('/'):
                out.append((meth, m.group(2), m.group(3).replace('`', '').strip(), line))
    return out


def _classify():
    agree, differ, nogate, unresolved = [], [], [], []
    for meth, path, cell, _line in _rows():
        name = _resolve(meth, path)
        if not name or name not in FUNCS:
            unresolved.append((meth, path, cell, name))
            continue
        g = _gate(FUNCS[name])
        if g is None:
            nogate.append((meth, path, cell, name))
            continue
        v = _vocab(g)
        same = v == cell or (v.startswith('require_write_role') and cell in ('admin', '')) or (v == 'operator' and cell in ('admin', 'operator'))
        (agree if same else differ).append((meth, path, cell, g[0], name))
    return agree, differ, nogate, unresolved


class TestTheAuthColumnIsWhatTheHandlersAsk(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.agree, cls.differ, cls.nogate, cls.unresolved = _classify()

    def test_the_population_is_the_table_and_all_of_it_resolves(self):
        total = len(self.agree) + len(self.differ) + len(self.nogate)
        self.assertGreaterEqual(total, 110, 'the page was read as nearly empty, or the route table as unreadable')
        self.assertEqual(self.unresolved, [], 'a documented route that no handler serves, or that this test cannot map: add it to CODE_ROUTED when it is a code row')

    def test_every_row_agrees_or_is_accepted_with_its_reason(self):
        bad = []
        for meth, path, cell, code, name in self.differ:
            acc = ACCEPTED.get((meth, path))
            if not acc or acc[0] != cell or acc[1] != code:
                bad.append(f'{meth} {path}: the page says {cell!r}, {name} asks for {code}')
        self.assertEqual(bad, [], '\n'.join(bad))

    def test_an_accepted_difference_is_still_a_difference_and_its_words_are_on_the_page(self):
        lines = {(m, p): ln for m, p, _c, ln in _rows()}
        differing = {(m, p) for m, p, *_ in self.differ}
        for key, (cell, code, words) in ACCEPTED.items():
            with self.subTest(key):
                self.assertIn(key, differing, 'no longer differs: take it out of ACCEPTED')
                self.assertIn(words.lower(), lines[key].lower(), 'the row no longer says why the cell is not the whole story')

    def test_a_handler_without_a_gate_is_documented_as_open_or_as_checking_its_own_token(self):
        bad = []
        for meth, path, cell, name in self.nogate:
            want = OPEN_BY_DESIGN.get((meth, path))
            if want is None or want != cell:
                bad.append(f'{meth} {path}: {name} asks for no sign-in and the page says {cell!r}')
        self.assertEqual(bad, [], '\n'.join(bad))
        listed = {(m, p) for m, p, *_ in self.nogate}
        for key in OPEN_BY_DESIGN:
            self.assertIn(key, listed, f'{key} gained a gate or left the page: take it out of OPEN_BY_DESIGN')

    def test_the_control_a_known_admin_route_is_read_as_admin_and_a_known_public_one_as_no_gate(self):
        agree = {(m, p): c for m, p, c, *_ in self.agree}
        self.assertEqual(agree.get(('DELETE', '/api/devices/:id')), 'admin')
        self.assertIn(('GET', '/api/health'), {(m, p) for m, p, *_ in self.nogate})


if __name__ == '__main__':
    unittest.main()
