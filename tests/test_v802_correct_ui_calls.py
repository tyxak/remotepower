#!/usr/bin/env python3
"""8.0.2: the Bulk actions dialog posts to routes that exist.

`runBulkAction` posted "Upgrade packages" to /api/upgrade, which is not a route: the dispatcher answered 404 and the dialog toasted "Bulk action failed". The Hosts page batch bar posts
the same action to /api/upgrade-device and worked. tests/test_ui_wiring.py matches every `api('POST', '<literal>')` call of the client with a route, and a path held in a variable is not a
literal, so the call was not in its population. This module resolves the paths that the two bulk surfaces keep in variables, and holds the list of the other calls that build a path in a
variable, so a new one has to be looked at.
"""
import importlib.util
import os
import re
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-uicalls-'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from srcpin import js_function  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
CGI = ROOT / 'server' / 'cgi-bin'
JS = ROOT / 'server' / 'html' / 'static' / 'js'


def _strip_comments(text):
    text = re.sub(r'/\*.*?\*/', '', text, flags=re.S)
    return re.sub(r'(?m)(^|[^:\'"`])//[^\n]*', r'\1', text)


class _Routes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('api_v802_ui_calls', CGI / 'api.py')
        cls.api = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.api)
        cls.routes = []
        for (m, p) in list(cls.api._build_exact_routes().keys()) + list(cls.api._dispatcher_routes()):
            rx = re.sub(r'\{[^}]+\}', '[^/]+', re.escape(p).replace(r'\{', '{').replace(r'\}', '}'))
            cls.routes.append((m, re.compile('^' + rx + '$')))

    def served(self, method, path):
        """A route that lists no method (the handler answers 405 itself) serves every method."""
        return any(m in (None, method) and rx.match(path) for m, rx in self.routes)


class TestThePathsOfTheBulkSurfaces(_Routes):

    def dialog_paths(self):
        src = js_function((JS / 'app.js').read_text(encoding='utf-8'), 'runBulkAction')
        paths = re.findall(r"endpoint = '(/[A-Za-z0-9_/-]+)'", src)
        # `endpoint = '/' + action` for the two actions of the array that guards it
        for words in re.findall(r"\[((?:'[a-z_]+',?\s*)+)\]\.includes\(action\)", src):
            paths += ['/' + w for w in re.findall(r"'([a-z_]+)'", words)]
        return sorted(set(paths))

    def batch_paths(self):
        text = (JS / 'app.js').read_text(encoding='utf-8')
        m = re.search(r"const eps = \{([^}]*)\}", text)
        self.assertTrue(m, 'the batch bar keeps its routes in a map named eps')
        return sorted(set(re.findall(r":\s*'(/[A-Za-z0-9_/-]+)'", m.group(1))))

    def test_the_derivations_find_something(self):
        self.assertGreaterEqual(len(self.dialog_paths()), 3, self.dialog_paths())
        self.assertGreaterEqual(len(self.batch_paths()), 4, self.batch_paths())

    def test_the_bulk_dialog_posts_to_routes_that_exist(self):
        unserved = [p for p in self.dialog_paths() if not self.served('POST', '/api' + p)]
        self.assertEqual(unserved, [], 'the Bulk actions dialog posts to a path that is not a route (the dispatcher answers 404)')

    def test_the_batch_bar_posts_to_routes_that_exist(self):
        unserved = [p for p in self.batch_paths() if not self.served('POST', '/api' + p)]
        self.assertEqual(unserved, [])

    def test_the_two_surfaces_upgrade_through_the_same_route(self):
        self.assertIn('/upgrade-device', self.dialog_paths())
        self.assertIn('/upgrade-device', self.batch_paths())

    def test_the_check_can_say_no(self):
        """Control: the path that the dialog used to post to is not served, so the test above would have failed on it."""
        self.assertFalse(self.served('POST', '/api/upgrade'))
        self.assertTrue(self.served('POST', '/api/upgrade-device'))


class TestEveryPathBuiltInAVariableIsKnown(unittest.TestCase):
    """The calls whose second argument is a name, not a string. A new one is a path that no wiring test reads: it is listed here once someone has resolved it."""

    KNOWN = {
        ('app-alerts.py'.replace('.py', '.js'), 'path'): 'GET /alerts?... built with its query string',
        ('app-dns.js', 'url'): 'GET /dns/propagation?... built with its query string',
        ('app.js', 'ep'): 'the batch bar: the eps map, resolved above',
        ('app.js', 'url'): 'GET /timeline?... built with its query string',
        ('app.js', 'endpoint'): 'the Bulk actions dialog, resolved above',
    }

    def test_the_list_is_the_list(self):
        found = set()
        for p in sorted(JS.glob('app*.js')):
            text = _strip_comments(p.read_text(encoding='utf-8'))
            for m in re.finditer(r"api\(\s*'(?:GET|POST|PUT|DELETE|PATCH)'\s*,\s*([A-Za-z_][A-Za-z_0-9]*)\s*[,)]", text):
                found.add((p.name, m.group(1)))
        self.assertGreaterEqual(len(found), 5, 'the scan found nothing')
        self.assertEqual(sorted(found - set(self.KNOWN)), [], 'a call passes a variable as the path: resolve it against the routes and list it')
        self.assertEqual(sorted(set(self.KNOWN) - found), [], 'a listed call is gone: remove it from the list')


if __name__ == '__main__':
    unittest.main()
