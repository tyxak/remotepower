#!/usr/bin/env python3
"""8.0.2: no outbound client of the server side can open `file:`, `ftp:` or `data:`, in any of the places that build an opener, and a new one cannot be added without it.

`urllib.request.build_opener()` and `urlopen()` install urllib's default handlers, which include FileHandler, FTPHandler and DataHandler, so an opener built to constrain where a
request may go still opens `file:///etc/shadow` when it is handed such a URL (`tests/test_v643_openers_refuse_local_schemes.py` drives that). The rule was applied through one
shared function, `safe_opener.strip_local_schemes`, and a test that names the five modules that use it. Nothing enumerated the places that build an opener, and the count of 22 sites
shows what that left: the S3 client built a bare opener, the breached-password lookup used the stdlib default (which also follows a redirect to ftp:), and the MCP stdio server was the
one client of the ones that carry a base URL from the environment that did not refuse a base that is not http(s) (the five daemons and the TLS check do, since 6.4.3).

This reads every call of `build_opener` and `urlopen` in the code that runs on the server (server/, mcp/, packaging/) by syntax tree and requires each to be one of:

  * the argument of `strip_local_schemes(...)`;
  * inside a function that removes the handlers itself (`handle_open.pop`), which is what `api._ssrf_safe_opener` does;
  * in a file that refuses a base URL that is not http(s) before it builds the opener (the clients that carry a base URL from the environment: the daemons, the MCP server, the TLS check),
    and the file is named in BASE_CHECKED so that the check cannot be dropped without the entry.

The agents are not in the population: they are checked by their own tests, and their downloads refuse anything that is not https.
"""
import ast
import re
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent

_BASE_CHECK = re.compile(r'startswith\(\s*\(\s*[\'"]http://[\'"]\s*,\s*[\'"]https://[\'"]\s*\)')

# files that carry a base URL from the environment or a command line and refuse one that is not http(s) at start (or before the first request)
BASE_CHECKED = {
    'server/flow/remotepower-flowd.py': 'RP_SERVER_URL',
    'server/kmip/remotepower-kmipd.py': 'RP_SERVER_URL',
    'server/sshgw/remotepower-sshgw.py': '--api-base',
    'server/syslog/remotepower-syslogd.py': 'RP_SERVER_URL',
    'server/webterm/remotepower-webterm.py': '--api-base / WEBTERM_API_BASE',
    'server/cgi-bin/remotepower-tls-check': 'RP_SERVER_URL',
    'mcp/remotepower-mcp.py': 'REMOTEPOWER_URL',
}


def _files():
    out = []
    for top in ('server', 'mcp', 'packaging'):
        for p in sorted((_ROOT / top).rglob('*')):
            if p.is_file() and 'static' not in p.parts and 'html' not in p.parts and 'aur' not in p.parts and (p.suffix == '.py' or p.suffix == '' or p.name.startswith('remotepower-')):
                out.append(p)
    return out


def survey(sources=None):
    """[(file, line, call name, how it is closed or None)] for every build_opener / urlopen call; and the number of files read."""
    if sources is None:
        sources = {}
        for p in _files():
            try:
                sources[str(p.relative_to(_ROOT))] = p.read_text(encoding='utf-8')
            except (OSError, UnicodeDecodeError):
                continue
    rows = []
    for rel, src in sources.items():
        if 'build_opener' not in src and 'urlopen' not in src:
            continue
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue
        parents = {}
        for n in ast.walk(tree):
            for c in ast.iter_child_nodes(n):
                parents[c] = n
        for n in ast.walk(tree):
            if not isinstance(n, ast.Call):
                continue
            f = n.func
            name = f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else '')
            if name not in ('build_opener', 'urlopen'):
                continue
            par = parents.get(n)
            how = None
            if isinstance(par, ast.Call) and getattr(par.func, 'attr', getattr(par.func, 'id', '')) == 'strip_local_schemes':
                how = 'stripped'
            if how is None:
                fn = n
                while fn is not None and not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    fn = parents.get(fn)
                if fn is not None and 'handle_open.pop' in (ast.get_source_segment(src, fn) or ''):
                    how = 'removes the handlers itself'
            if how is None and rel in BASE_CHECKED and _BASE_CHECK.search(src):
                how = 'refuses a base that is not http(s)'
            rows.append((rel, n.lineno, name, how))
    return rows, len(sources)


class TestEveryOpenerRefusesLocalSchemes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows, cls.nfiles = survey()

    def test_the_survey_looked_at_the_code(self):
        """Control: a survey that reads no files, or finds no opener, would make the assertions below pass."""
        self.assertGreater(self.nfiles, 150, 'files read')
        self.assertGreaterEqual(len(self.rows), 14, 'build_opener and urlopen calls found')
        kinds = {r[3] for r in self.rows}
        self.assertIn('stripped', kinds)
        self.assertIn('removes the handlers itself', kinds)
        self.assertIn('refuses a base that is not http(s)', kinds)

    def test_every_opener_is_closed(self):
        open_ = [r[:3] for r in self.rows if r[3] is None]
        counts = {}
        for r in self.rows:
            counts[r[3]] = counts.get(r[3], 0) + 1
        self.assertEqual(open_, [], 'an opener that is not stripped of file:, ftp: and data: (wrap it: `safe_opener.strip_local_schemes(urllib.request.build_opener(...))`, or refuse a base '
                                    'that is not http(s) and list the file in BASE_CHECKED). %d sites: %s' % (len(self.rows), counts))

    def test_every_listed_file_is_still_a_client_that_checks_its_base(self):
        seen = {r[0] for r in self.rows}
        for rel, what in BASE_CHECKED.items():
            self.assertIn(rel, seen, '%s builds no opener any more: remove it from BASE_CHECKED' % rel)
            src = (_ROOT / rel).read_text(encoding='utf-8')
            self.assertRegex(src, _BASE_CHECK, '%s no longer refuses a base (%s) that is not http(s)' % (rel, what))


class TestTheSurveyFailsOnAPlantedOpener(unittest.TestCase):
    def test_a_bare_opener_is_found(self):
        rows, _ = survey({'server/cgi-bin/planted.py': 'import urllib.request\nop = urllib.request.build_opener()\n'})
        self.assertEqual([(r[0], r[2], r[3]) for r in rows], [('server/cgi-bin/planted.py', 'build_opener', None)])

    def test_a_bare_urlopen_is_found(self):
        rows, _ = survey({'server/cgi-bin/planted.py': 'import urllib.request\nurllib.request.urlopen("https://example.com")\n'})
        self.assertEqual([(r[2], r[3]) for r in rows], [('urlopen', None)])

    def test_a_stripped_opener_is_closed(self):
        rows, _ = survey({'server/cgi-bin/planted.py': 'import urllib.request, safe_opener\nop = safe_opener.strip_local_schemes(urllib.request.build_opener())\n'})
        self.assertEqual([r[3] for r in rows], ['stripped'])

    def test_a_file_that_is_not_listed_does_not_get_credit_for_a_base_check(self):
        text = 'import urllib.request\nif not U.startswith((\'http://\', \'https://\')):\n    raise SystemExit\nop = urllib.request.build_opener()\n'
        rows, _ = survey({'server/cgi-bin/planted.py': text})
        self.assertEqual([r[3] for r in rows], [None])
        rows, _ = survey({'mcp/remotepower-mcp.py': text})
        self.assertEqual([r[3] for r in rows], ['refuses a base that is not http(s)'])

    def test_the_shared_function_really_closes_it(self):
        """The rule is worth what the helper does: an opener that went through it refuses a file: URL it would otherwise open."""
        import sys
        sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))
        import urllib.request
        import safe_opener
        probe = _ROOT / 'tests' / 'test_v802_outbound_clients_refuse_local_schemes.py'
        url = probe.resolve().as_uri()
        with urllib.request.build_opener().open(url, timeout=3) as r:
            self.assertTrue(r.read(16), 'control: the default opener opens a local file')
        with self.assertRaises(Exception):
            safe_opener.strip_local_schemes(urllib.request.build_opener()).open(url, timeout=3)


if __name__ == '__main__':
    unittest.main()
