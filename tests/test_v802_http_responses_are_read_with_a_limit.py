#!/usr/bin/env python3
"""8.0.2: the body of an HTTP response is read up to a size in every client of the server, never to the end of whatever the other side sends.

`resp.read()` with no size reads until the other side stops. The timeout of a socket applies to one read at a time, so a server that keeps sending holds the worker and grows its
memory for as long as it likes, and an endpoint that is somebody else's gets to do that: the registry of an image (named by a host's own report), an identity provider, a cloud
API, a vendor API. The AI provider client has capped its reads for a long time (`r.read(2 * 1024 * 1024)`), and the same rule was missed in twelve other places.

`safe_opener.read_capped(resp, limit)` is the one helper: a longer body raises ResponseTooLarge (an OSError, so every caller that treats a failed fetch as one handles it). This
reads every `.read()` with no size, on a name that holds a response (`with <opener>.open(...) as resp`, `except HTTPError as e`), in server/ by syntax tree, and fails on one that is
not listed below with the reason.
"""
import ast
import io
import sys
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

import safe_opener  # noqa: E402

# (file, function) -> why the unsized read is kept
EXEMPT = {
    ('server/flow/remotepower-flowd.py', '_post'): 'the answer of the RemotePower API itself on the loopback address of the same machine',
    ('server/kmip/remotepower-kmipd.py', '_call'): 'the answer of the RemotePower API itself on the loopback address of the same machine',
    ('server/webterm/remotepower-webterm.py', 'post_audit'): 'the answer of the RemotePower API itself on the loopback address of the same machine',
}

_OPEN_NAMES = {'open', 'urlopen', '_open', 'opener', '_opener', 'getresponse'}


def _files():
    return [p for p in sorted((_ROOT / 'server').rglob('*')) if p.is_file() and 'html' not in p.parts and 'static' not in p.parts and '__pycache__' not in p.parts
            and (p.suffix == '.py' or p.name.startswith('remotepower-'))]


def _callee(call):
    f = call.func
    return f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else '')


def survey(sources=None):
    """([(file, line, function, receiver)] of unsized reads on a response, number of responses read at all, number of files)"""
    if sources is None:
        sources = {}
        for p in _files():
            try:
                sources[str(p.relative_to(_ROOT))] = p.read_text(encoding='utf-8')
            except UnicodeDecodeError:
                continue        # a binary that is named like a program
    bad, sized, files = [], 0, 0
    for rel, src in sources.items():
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue
        files += 1
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            names = set()
            for n in ast.walk(fn):
                if isinstance(n, (ast.With, ast.AsyncWith)):
                    for it in n.items:
                        if isinstance(it.context_expr, ast.Call) and isinstance(it.optional_vars, ast.Name):
                            c = _callee(it.context_expr)
                            builtin_open = isinstance(it.context_expr.func, ast.Name) and c == 'open'       # open("path"): a local file, not a response
                            if not builtin_open and (c in _OPEN_NAMES or 'opener' in ast.unparse(it.context_expr.func).lower()):
                                names.add(it.optional_vars.id)
                if isinstance(n, ast.ExceptHandler) and n.name and n.type is not None and 'HTTPError' in ast.unparse(n.type):
                    names.add(n.name)
            for n in ast.walk(fn):
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == 'read' and isinstance(n.func.value, ast.Name) and n.func.value.id in names:
                    if n.args or n.keywords:
                        sized += 1
                    else:
                        bad.append((rel, n.lineno, fn.name, n.func.value.id))
            for n in ast.walk(fn):       # read_capped(resp, N) is a sized read as well
                if isinstance(n, ast.Call) and _callee(n) == 'read_capped':
                    sized += 1
    seen, uniq = set(), []
    for b in bad:        # a nested function is walked from its outer function as well
        if (b[0], b[1]) not in seen:
            seen.add((b[0], b[1]))
            uniq.append(b)
    return uniq, sized, files


class TestNoResponseIsReadToTheEnd(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.bad, cls.sized, cls.files = survey()

    def test_the_survey_looked_at_the_code(self):
        """Control: a survey that reads no files, or finds no response, would make the assertion below pass."""
        self.assertGreater(self.files, 150)
        self.assertGreater(self.sized, 15, 'sized reads of a response found (the AI provider alone has four)')
        self.assertGreaterEqual(len(self.bad) + sum(1 for k in EXEMPT), 3, 'the listed reads are still found')

    def test_every_unsized_read_of_a_response_is_listed(self):
        new = sorted((r[0], r[2]) for r in self.bad if (r[0], r[2]) not in EXEMPT)
        self.assertEqual(new, [], 'a response is read with no size: `safe_opener.read_capped(resp, LIMIT)` reads up to LIMIT bytes and raises ResponseTooLarge on more (%d sized reads, %d unsized '
                                  'listed)' % (self.sized, len(EXEMPT)))

    def test_every_listed_read_is_still_unsized(self):
        found = {(r[0], r[2]) for r in self.bad}
        self.assertEqual(sorted(k for k in EXEMPT if k not in found), [], 'these reads are sized now (or gone): remove them from EXEMPT')


class TestTheSurveyFindsAPlantedRead(unittest.TestCase):
    def test_an_unsized_read_is_found(self):
        src = 'def f(opener, req):\n    with opener.open(req, timeout=3) as resp:\n        return resp.read()\n'
        bad, sized, _ = survey({'planted.py': src})
        self.assertEqual([(b[2], b[3]) for b in bad], [('f', 'resp')])

    def test_an_http_error_body_is_found(self):
        src = 'import urllib.error\ndef f():\n    try:\n        pass\n    except urllib.error.HTTPError as e:\n        return e.read()\n'
        bad, _, _ = survey({'planted.py': src})
        self.assertEqual([(b[2], b[3]) for b in bad], [('f', 'e')])

    def test_a_sized_read_and_a_local_file_are_not(self):
        src = ('def f(opener, req):\n    with opener.open(req) as resp:\n        a = resp.read(1000)\n        b = safe_opener.read_capped(resp, 5)\n'
               '    with open("x") as fh:\n        return fh.read()\n')
        bad, sized, _ = survey({'planted.py': src})
        self.assertEqual(bad, [])
        self.assertEqual(sized, 2)


class _Resp:
    """The part of an HTTP response that read_capped uses."""

    def __init__(self, data):
        self.b = io.BytesIO(data)
        self.asked = []

    def read(self, n=-1):
        self.asked.append(n)
        return self.b.read(n)


class TestReadCapped(unittest.TestCase):
    def test_a_short_body_is_returned_whole(self):
        self.assertEqual(safe_opener.read_capped(_Resp(b'x' * 100), 100), b'x' * 100)
        self.assertEqual(safe_opener.read_capped(_Resp(b''), 10), b'')

    def test_a_longer_body_raises_and_is_not_read_to_the_end(self):
        r = _Resp(b'x' * 3_000_000)
        with self.assertRaises(safe_opener.ResponseTooLarge):
            safe_opener.read_capped(r, 65536)
        self.assertEqual(r.asked, [65537], 'one read of limit + 1 bytes: nothing past it is taken')
        self.assertLess(r.b.tell(), 70000)

    def test_it_is_an_oserror_so_a_failed_fetch_handler_catches_it(self):
        self.assertTrue(issubclass(safe_opener.ResponseTooLarge, OSError))

    def test_a_registry_that_answers_with_a_huge_token_is_refused(self):
        import image_registry as IR

        class _Opener:
            def open(self, req, timeout=None):
                resp = _Resp(b'{"token": "' + b'a' * 3_000_000 + b'"}')
                resp.__enter__ = lambda s=resp: s
                return _Ctx(resp)

        class _Ctx:
            def __init__(self, r):
                self.r = r

            def __enter__(self):
                return self.r

            def __exit__(self, *a):
                return False
        with self.assertRaises(safe_opener.ResponseTooLarge):
            IR._build_auth('Bearer realm="https://auth.registry.example/token",service="registry.example"', None, 5, opener=_Opener(), url_guard=None)
        class _Small(_Opener):
            def open(self, req, timeout=None):
                return _Ctx(_Resp(b'{"token": "abc"}'))
        self.assertEqual(IR._build_auth('Bearer realm="https://auth.registry.example/token",service="registry.example"', None, 5, opener=_Small(), url_guard=None), 'Bearer abc')


if __name__ == '__main__':
    unittest.main()
