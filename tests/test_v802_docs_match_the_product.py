#!/usr/bin/env python3
"""The current docs name routes, variables and sidebar pages that exist.

The public docs make three kinds of claim that a rename in the code breaks without
any test noticing, because no test reads both sides:

  * `GET /api/...` paths. The server has 800 paths and the docs name about 1,000
    mentions of them; a route that was renamed or removed stays in the docs.
  * `RP_*` and `REMOTEPOWER_*` environment variables. A variable that the code
    stopped reading is a setting that does nothing, and the doc says it works.
  * `Group -> Page` paths such as "Patching -> Patches". The 8.0.0 sidebar sweep
    moved pages between groups (DNS and WG Access went from Admin to Access, GPUs
    and Predictive Health went to Hardware) and four docs kept the old group.
    `test_v643_settings_doc_pointers` already holds the `Settings -> Tab` paths;
    this holds the sidebar ones.

Five numbers that the docs quote are derived from the code and compared: the paths
of the API, the controls and checks of the compliance page, the tools of the MCP
server, the optional modules and the apps that the Linux agent can find.

The population of each check is derived from the code (the dispatch tables, the
files that read the variables, the sidebar markup), and each check has a control
that fails when the derivation finds nothing. Allow-lists name what is not ours
(another product's API, a vendor's menu) and each entry must still occur in the
doc it excuses, so the lists can only shrink.

The history documents (version notes and security reviews) describe the product as
it was and are not read.
"""
import importlib.util
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_CGI = _ROOT / 'server' / 'cgi-bin'
_HTML = _ROOT / 'server' / 'html' / 'index.html'
os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802docs-'))
sys.path.insert(0, str(_CGI))

_HISTORY = re.compile(r'(v\d+\.\d+\.\d+|security-review-[\w.]+)\.md$')


def setUpModule():
    __import__("sys").path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
    import api_guard
    api_guard.save(__name__)


def tearDownModule():
    import api_guard
    api_guard.restore(__name__)


def _current_docs():
    docs = [p for p in sorted((_ROOT / 'docs').glob('*.md')) if not _HISTORY.search(p.name)]
    docs += [p for p in (_ROOT / 'README.md', _ROOT / 'SECURITY.md', _ROOT / 'CONTRIBUTING.md') if p.exists()]
    return docs


def _text(path):
    return path.read_text(encoding='utf-8')


# ---------------------------------------------------------------- routes

# The WebSocket upgrade paths that nginx hands to a sidecar daemon. They are not in
# the dispatch table because the daemon answers them, so each must be named in a
# web-server configuration that ships.
_PROXIED = ('/api/push/connect', '/api/webterm/connect', '/api/sshgw/tunnel')

# Paths that look like ours and are another product's API, or a template. (doc, path as written).
_NOT_OURS = {
    ('integrations.md', '/api/server/storage'),                 # Immich
    ('integrations.md', '/api/queues'),                         # Immich
    ('integrations.md', '/api/jobs'),                           # Immich
    ('integrations.md', '/api/alertmanager/grafana/api/v2/alerts'),   # Grafana's Alertmanager
    ('integrations.md', '/api/v2.0'),                           # Harbor
    ('integrations.md', '/api/current'),
    ('ai.md', '/api/tags'),                                     # Ollama
    ('webhooks.md', '/api/now/table/incident'),                 # ServiceNow
    ('webhooks.md', '/api/v2/tickets.json'),                    # Zendesk
    ('terraform-api.md', '/api/<resource>'),                    # a template
    ('terraform-api.md', '/api/<resource>/{id}'),
    ('features.md', '/api/taxonomy/groups/{rename'),            # brace shorthand for three routes
}

_PATH = re.compile(r'(?<![A-Za-z0-9_.\-])(/api/[A-Za-z0-9_\-/{}:<>.%~…*]*)')
_PARAM = re.compile(r':[A-Za-z_]+|\{[^}]*\}|<[^>]*>|\.\.\.|…|\*')


def _normalise(raw):
    p = raw.split('?')[0].split('#')[0].rstrip('.,;:)`*\\\'"')
    if p.startswith('/api/v1/'):
        p = '/api/' + p[len('/api/v1/'):]
    return '/'.join('X' if _PARAM.fullmatch(s) else s for s in p.split('/'))


def _load_api():
    spec = importlib.util.spec_from_file_location('api_v802docs', _CGI / 'api.py')
    mod = importlib.util.module_from_spec(spec)
    sys.modules['api_v802docs'] = mod
    try:
        spec.loader.exec_module(mod)
    finally:
        sys.modules.pop('api_v802docs', None)
    return mod


class _Routes:
    """The dispatch tables of the server: the exact routes and the pattern rows."""

    def __init__(self, api):
        self.exact = {}
        for m, p in api._build_exact_routes():
            self.exact.setdefault(p, set()).add(m)
        self.exact_res = [
            re.compile('^' + re.sub(r'\\\{[^/]+?\\\}', '[^/]+', re.escape(p)) + '$') for p in self.exact]
        self.rows = [(k, a, b, src) for (k, _m, a, b, _h, src) in api._PATTERN_ROUTE_DEFS]
        self.code_text = ' '.join(src for k, _a, _b, src in self.rows if k == 'code')

    def knows(self, p):
        if p in self.exact or any(rx.match(p) for rx in self.exact_res):
            return True
        for kind, a, b, _src in self.rows:
            if kind == 'eq' and p == a:
                return True
            if kind == 'pat' and a and p.startswith(a) and p.endswith(b or '') and len(p) > len(a) + len(b or '') - 1:
                return True
        segs = [s for s in p.split('/') if s and s not in ('X', 'api')]
        if segs and all(s in self.code_text for s in segs):     # a bespoke `code` row names every segment
            return True
        q = p.rstrip('/')       # a prefix such as /api/tickets/* or /api/proxmox/
        return bool(q) and (any(x.startswith(q + '/') or x == q for x in self.exact)
                            or any(a and a.rstrip('/').startswith(q) for _k, a, _b, _s in self.rows))


class TestDocsNameRoutesThatExist(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        if not _CGI.exists() or not (_ROOT / 'docs').is_dir():
            raise unittest.SkipTest('excluded from this tree')
        cls.routes = _Routes(_load_api())
        cls.mentions = []       # (doc, line, raw, normalised)
        for doc in _current_docs():
            for ln, line in enumerate(_text(doc).splitlines(), 1):
                for m in _PATH.finditer(line):
                    n = _normalise(m.group(1))
                    if n not in ('/api', '/api/'):
                        cls.mentions.append((doc.name, ln, m.group(1), n))

    def test_the_derivation_is_not_empty(self):
        """Control: a parser that found nothing would pass every check below."""
        self.assertGreater(len(self.mentions), 800, len(self.mentions))
        self.assertGreater(len(self.routes.exact), 400)
        self.assertGreater(len(self.routes.rows), 300)
        self.assertTrue(self.routes.knows('/api/devices'))
        self.assertTrue(self.routes.knows('/api/devices/X/sysinfo'))
        self.assertFalse(self.routes.knows('/api/hosts-that-do-not-exist'))

    def test_every_route_a_doc_names_exists(self):
        proxied = {p for p in _PROXIED}
        missing = []
        for doc, ln, raw, n in self.mentions:
            if n in proxied or (doc, raw.rstrip('.,;:)`*')) in _NOT_OURS or (doc, raw) in _NOT_OURS:
                continue
            if not self.routes.knows(n):
                missing.append(f'{doc}:{ln}: {raw}')
        self.assertEqual([], missing, 'docs name routes that the server does not have')

    def test_every_entry_of_the_not_ours_list_still_occurs(self):
        text = {d.name: _text(d) for d in _current_docs()}
        stale = [(doc, path) for doc, path in sorted(_NOT_OURS) if path not in text.get(doc, '')]
        self.assertEqual([], stale, 'the allow-list excuses a path that its doc no longer holds: delete the entry')

    def test_the_proxied_paths_are_in_a_shipped_web_server_configuration(self):
        confs = ''
        for rel in ('server/conf', 'packaging', 'docker'):
            for p in (_ROOT / rel).rglob('*'):
                if p.is_file() and p.suffix in ('.conf', '.example', '') or p.name.endswith('.conf'):
                    try:
                        confs += p.read_text(encoding='utf-8', errors='replace')
                    except OSError:
                        pass
        for path in _PROXIED:
            self.assertIn(path, confs, path + ' is excused as a sidecar path but no shipped nginx configuration names it')


# ---------------------------------------------------------------- environment variables

_VAR = re.compile(r'\b((?:RP|REMOTEPOWER)_[A-Z0-9_]+)\b')
_SKIP_DIRS = ('docs', 'tests', '.git', 'node_modules', '__pycache__', '.codeql-cache')
_SKIP_EXT = ('.png', '.gif', '.jpg', '.ico', '.woff', '.woff2', '.svg', '.zst', '.gz', '.pyc')


def _code_corpus():
    out = []
    for dirpath, dirnames, filenames in os.walk(_ROOT):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith('.codeql')]
        for fn in filenames:
            if fn.endswith(_SKIP_EXT) or fn == 'CHANGELOG.md' or fn == 'README.md':
                continue
            p = Path(dirpath) / fn
            try:
                if p.stat().st_size > 6_000_000:
                    continue
                out.append(p.read_text(encoding='utf-8', errors='replace'))
            except OSError:
                pass
    return '\n'.join(out)


class TestDocsNameVariablesThatCodeReads(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        if not _CGI.exists() or not (_ROOT / 'docs').is_dir():
            raise unittest.SkipTest('excluded from this tree')
        cls.code_vars = set(_VAR.findall(_code_corpus()))
        cls.in_docs = {}
        for doc in _current_docs():
            for ln, line in enumerate(_text(doc).splitlines(), 1):
                for v in _VAR.findall(line):
                    cls.in_docs.setdefault(v, []).append(f'{doc.name}:{ln}')

    def test_the_derivation_is_not_empty(self):
        self.assertGreater(len(self.code_vars), 100, len(self.code_vars))
        self.assertGreater(len(self.in_docs), 50, len(self.in_docs))
        self.assertIn('RP_DATA_DIR', self.code_vars)
        self.assertIn('RP_DATA_DIR', self.in_docs)

    def test_every_variable_a_doc_names_is_in_the_code(self):
        gone = {v: where[:3] for v, where in sorted(self.in_docs.items()) if v not in self.code_vars}
        self.assertEqual({}, gone, 'docs name variables that no shipped file mentions')


# ---------------------------------------------------------------- sidebar paths

# `Group -> Something` in a doc where the something is not a page of the group.
# (doc, the text that follows the arrow, why).
_NOT_A_PAGE = {
    ('webhooks.md', 'Emails', "osTicket's own menu: Admin -> Emails"),
    ('admin-guide.md', 'Password', 'a section of My Account: Open My Account, then Security -> Password'),
    ('data-retention.md', 'Data subject requests', 'a section of the Compliance page, which is the page of the Compliance group'),
}

_ARROW = re.compile(r'\s*(?:→|->)\s*')


def _sidebar():
    """{group label: [page labels]} from the sidebar of index.html."""
    html = _text(_HTML)
    region = html[: html.index('</aside>')] if '</aside>' in html else html
    groups, cur = {}, None
    tok = re.compile(r'<button class="sidebar-group-toggle"[^>]*>(.*?)</button>|<button class="nav-btn[^"]*"([^>]*)>(.*?)</button>', re.S)

    def label(body):
        body = re.sub(r'<svg.*?</svg>', '', body, flags=re.S)
        body = re.sub(r'<span id="[^"]*badge[^"]*"[^>]*>.*?</span>', '', body, flags=re.S)
        m = re.search(r'<span[^>]*>([^<]*)</span>', body)
        return re.sub(r'\s+', ' ', (m.group(1) if m else '').replace('&amp;', '&')).strip()

    for m in tok.finditer(region):
        if m.group(1) is not None:
            cur = label(m.group(1))
            groups[cur] = []
        elif cur is not None and 'data-page=' in m.group(2):
            groups[cur].append(label(m.group(3)))
    return groups


class TestDocsNameSidebarPagesThatExist(unittest.TestCase):

    @staticmethod
    def _groups_of_the_sidebar():
        return _sidebar()

    @classmethod
    def setUpClass(cls):
        if not _HTML.exists() or not (_ROOT / 'docs').is_dir():
            raise unittest.SkipTest('excluded from this tree')
        cls.groups = _sidebar()
        cls.paths = []      # (doc, line, group, text after the arrow)
        for doc in _current_docs():
            lines = _text(doc).splitlines()
            for i, line in enumerate(lines):
                # a path can wrap anywhere, so read on into the next line (without its blockquote mark)
                nxt = re.sub(r'^[>\s]+', '', lines[i + 1]) if i + 1 < len(lines) else ''
                joined = line + ' ' + nxt
                for g in cls.groups:
                    for m in re.finditer(r'(?<![\w\u2192>-])[*`_]*%s[*`_]*\s*(?:\u2192|->)\s*([*`_]*[^\n]{0,70})' % re.escape(g), joined):
                        if m.start() >= len(line):
                            continue            # it starts in the next line and is found there
                        before = joined[max(0, m.start() - 14): m.start()]
                        if re.search(r'(Settings|Account|Host drawer|drawer|\u2192|->)\s*[*`_]*$', before):
                            continue            # `Settings -> Security -> ...`: Security is a tab there
                        cls.paths.append((doc.name, i + 1, g, m.group(1).lstrip('*`_ ')))

    def test_the_derivation_is_not_empty(self):
        self.assertEqual(12, len(self.groups), sorted(self.groups))
        self.assertIn('Patches', self.groups['Patching'])
        self.assertIn('DNS', self.groups['Access'])
        self.assertIn('GPUs', self.groups['Hardware'])
        self.assertGreater(len(self.paths), 120, len(self.paths))

    def test_every_group_path_ends_at_a_page_of_that_group(self):
        bad = []
        for doc, ln, g, rest in self.paths:
            if any(doc == d and rest.startswith(r) for d, r, _why in _NOT_A_PAGE):
                continue
            if any(rest.startswith(page) for page in self.groups[g]):
                continue
            bad.append(f'{doc}:{ln}: {g} -> {rest[:40]}')
        self.assertEqual([], bad, 'a doc sends the reader to a page the group does not hold (the page moved, or the label changed)')

    def test_the_not_a_page_list_still_occurs(self):
        text = {d.name: _text(d) for d in _current_docs()}
        stale = [(doc, rest) for doc, rest, _why in sorted(_NOT_A_PAGE)
                 if not re.search(r'(→|->)\s*[*`_]*%s' % re.escape(rest), text.get(doc, ''))]
        self.assertEqual([], stale, 'delete the entry: the doc no longer holds that path')


# ---------------------------------------------------------------- numbers

_WORDS = {'ten': 10, 'eleven': 11, 'twelve': 12, 'thirteen': 13, 'fourteen': 14, 'fifteen': 15, 'sixteen': 16, 'seventeen': 17,
          'eighteen': 18, 'nineteen': 19, 'twenty': 20, 'twenty-one': 21, 'twenty-two': 22}


def _quoted(doc, pattern):
    """The groups of the one place where `doc` (a path from the repository root) states a number, as ints. Fails when the sentence moved: a count nobody can find is a
    count nobody keeps."""
    m = re.search(pattern, _text(_ROOT / doc), re.S)
    if not m:
        raise AssertionError(f'{doc}: the sentence that states this number moved or was reworded ({pattern})')
    return tuple(int(g) if g.isdigit() else _WORDS[g] for g in m.groups())


def _module_assignment(path, name):
    """The value of a top-level `name = ...` of a source file, read from its syntax tree (the agent is a script, not importable)."""
    import ast
    tree = ast.parse(_text(path))
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return node.value
    raise AssertionError(f'{path.name} has no top-level {name}')


class TestNumbersTheDocsQuote(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        if not _CGI.exists() or not (_ROOT / 'docs').is_dir():
            raise unittest.SkipTest('excluded from this tree')
        cls.api = _load_api()

    def test_the_paths_of_the_api(self):
        import openapi_spec
        routes = list(self.api._build_exact_routes().keys()) + self.api._dispatcher_routes()
        n = len(openapi_spec.build_spec(self.api.SERVER_VERSION, routes=routes)['paths'])
        self.assertGreater(n, 500, 'the spec holds nothing: the number below means nothing')
        self.assertEqual(_quoted('docs/api.md', r'exposes \*\*(\d+) paths\*\*'), (n,), 'docs/api.md quotes the paths of /api/openapi.json')

    def test_the_controls_and_checks_of_the_compliance_page(self):
        import collections
        import compliance
        rows = compliance._CONTROLS
        self.assertGreater(len(rows), 30)
        by = collections.Counter(r[0] for r in rows)
        want = (len(rows), len({r[3] for r in rows}), by['pci'], by['hipaa'], by['soc2'], by['e8'], by['smb1001'])
        got = _quoted('docs/compliance.md', r'(\d+) controls built from (\d+) checks.*?PCI DSS (\d+), HIPAA (\d+), SOC 2 (\d+), Essential Eight (\d+), SMB1001:2026 (\d+)\)')
        self.assertEqual(got, want, 'docs/compliance.md: controls, checks, then the controls of each framework')

    def test_the_tools_of_the_mcp_server(self):
        tools = _module_assignment(_ROOT / 'mcp' / 'remotepower-mcp.py', 'TOOLS')
        names = [k.value for k in tools.keys]
        self.assertGreater(len(names), 10)
        writes = len(self.api.MCP_ACTION_ALLOWLIST)
        self.assertTrue(set(self.api.MCP_ACTION_ALLOWLIST) <= set(names), 'a write tool the server allows that the MCP server does not offer')
        want = (len(names), len(names) - writes, writes)
        self.assertEqual(_quoted('docs/mcp.md', r'\*\*(\d+) tools — (\d+) read, (\d+) guarded write\.\*\*'), want)
        self.assertEqual(_quoted('docs/features.md', r'MCP server \| (\d+) tools — (\d+) read'), want[:2])
        self.assertEqual(_quoted('docs/README.md', r'(\d+) read \+ (\d+) guarded write tools'), want[1:], 'docs/README.md quotes the read and the write tools')

    def test_the_optional_modules(self):
        n = len(self.api._MODULES)
        self.assertGreater(n, 5)
        self.assertEqual(_quoted('docs/features.md', r'switches (\d+) modules on or off'), (n,))

    def test_the_apps_the_agent_can_find(self):
        apps = _module_assignment(_ROOT / 'client' / 'remotepower-agent', '_ac_APPS')
        n = len(apps.elts)
        self.assertGreater(n, 20)
        self.assertEqual(_quoted('docs/features.md', r'\((\d+) in the catalog'), (n,))

    def test_the_entities_of_the_data_explorer(self):
        n = len(self.api._QE_ENTITIES)
        self.assertGreater(n, 10)
        self.assertEqual(_quoted('docs/features.md', r'reaches \*\*(\d+) entities\*\* in all'), (n,))
        self.assertEqual(_quoted('docs/data-explorer.md', r'## The ([\w-]+) entities'), (n,))
        # the field counts the features table quotes (the hosts entity and the hardware entity)
        self.assertEqual(_quoted('docs/features.md', r'devices` entity exposes \*\*(\d+) fields\*\*'), (len(self.api._QE_ENTITIES['devices'][1]),))
        self.assertEqual(_quoted('docs/features.md', r'with (\d+) fields from what the agents already report'), (len(self.api._QE_ENTITIES['hardware'][1]),))

    def test_the_domains_of_the_sidebar(self):
        groups = TestDocsNameSidebarPagesThatExist._groups_of_the_sidebar()
        self.assertEqual(_quoted('docs/navigation.md', r'grouped into (\w+) domains'), (len(groups),))

    def test_the_points_and_caps_of_the_risk_score(self):
        """docs/risk.md lists every risk factor with its default points and its cap. The rows are read back and compared with the
        registry, so a weight that changes in the code, a factor that is added and a row that is left out each fail here."""
        rows = re.findall(r'^\| [^|]+ \| `(\w+)` \| (\d+) \| [^|]+ \| (\d+|—) \|$', _text(_ROOT / 'docs' / 'risk.md'), re.M)
        self.assertGreater(len(rows), 30, 'the table was not found: the comparison below means nothing')
        listed = [k for k, _p, _c in rows]
        self.assertEqual(sorted(set(listed)), sorted(listed), 'a factor is listed twice in docs/risk.md')
        got = {k: (int(p), None if c == '—' else int(c)) for k, p, c in rows}
        want = {k: (v, self.api._RISK_CAPS.get(k)) for k, v in self.api._RISK_WEIGHTS.items()}
        self.assertEqual(sorted(set(want) - set(got)), [], 'docs/risk.md has no row for a factor the score adds')
        self.assertEqual(sorted(set(got) - set(want)), [], 'docs/risk.md lists a factor the score does not have')
        self.assertEqual({k: v for k, v in got.items() if v != want.get(k)}, {}, 'docs/risk.md: the points or the cap differ from the code')


if __name__ == '__main__':
    unittest.main()
