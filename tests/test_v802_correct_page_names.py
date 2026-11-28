#!/usr/bin/env python3
"""8.0.2: a page path that a person reads names a page or a tab that exists.

The sidebar has 12 groups of pages, four pages of its own and 14 Settings tabs. Text that names `Group -> Page` or `Settings -> Tab` went stale when a page moved or a tab was renamed:
the in-app documentation described "Settings -> Dashboard" for the tab that is called Alerting, the Security Advisory sent a person to "Security -> SCAP", "Security -> Secrets", "Fleet -> Patches" and
"Fleet -> Commands" (the pages are Compliance -> Compliance, Security -> Exposure, Patching -> Patches and Scheduling -> Schedule), the MCP tools to "Settings -> Scripts" (Automation -> Scripts), and
the customer portal message to a "Customer portal" tab that is a card of the Tickets tab.

The names are derived from index.html (the sidebar and the Settings tabs); the text is what a person reads: the text and attributes of the pages (comments left out), the string literals of the page
scripts (comments blanked), the string constants of the server's modules that are not docstrings, and the MCP bridge's. A reference whose left side is not a group or `Settings` is not asked about.
`ALLOW` lists the references that are right although the sidebar does not have them (another product's own path, a shorthand), each with the reason; a listed pair that no longer occurs fails.
"""
import ast
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HTML = (ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')

# (left, right) -> why it is right. Another product's own path, or a shorthand that the interface keeps in a translated sentence.
ALLOW = {
    ('Settings', 'AI'): 'the shorthand for the AI assistant tab, in three sentences that have six translations',
    ('Settings', 'API'): 'the OctoPrint note names OctoPrint\'s own Settings -> API',
    ('Settings', 'API Keys'): 'the Immich note names Immich\'s own Account Settings -> API Keys',
    ('Settings', 'Web interface / API'): 'the Pi-hole note names Pi-hole\'s own Settings -> Web interface / API',
    ('Settings', 'Users'): 'the SentinelOne note names the management console\'s own Settings -> Users',
    ('Settings', 'Network'): 'the macOS firewall advice names System Settings -> Network -> Firewall',
    ('Settings', 'Privacy & Security'): 'the FileVault advice names System Settings -> Privacy & Security',
}

_low = lambda s: re.sub(r'\s+', ' ', s.replace('&amp;', '&').replace('&rarr;', '→')).strip().lower()   # noqa: E731
_ARROW = r'(?:→|&rarr;|-&gt;|->)'
_REF = re.compile(r'\b([A-Z][A-Za-z]+) ?' + _ARROW + r' ?([A-Z][A-Za-z0-9-]*(?: [A-Za-z0-9&;/-]+){0,3})')


def sidebar():
    """({group label: {page labels}}, {tab and tab group labels of Settings}), lower case."""
    start = HTML.index('<nav class="sidebar">')
    nav = HTML[start:HTML.index('</nav>', start)]
    groups, cur = {}, None
    for t in re.finditer(r'<div class="sidebar-group" data-group="([a-z]+)">\s*<button class="sidebar-group-toggle"[^>]*>.*?<span>([^<]+)</span>|<button class="nav-btn[^"]*"[^>]*>(.*?)</button>', nav, re.S):
        if t.group(1):
            cur = _low(t.group(2))
            groups.setdefault(cur, set())
        elif cur:
            for sm in re.finditer(r'<span[^>]*>([^<]+)</span>', t.group(3)):
                txt = sm.group(1).strip()
                if txt and not txt.isdigit():
                    groups[cur].add(_low(txt))
                    break
    tabs = {_low(m.group(1)) for m in re.finditer(r'<button class="settings-tab[^"]*"[^>]*data-tab="[a-z]+"[^>]*>([^<]+)</button>', HTML)}
    tabs |= {_low(m.group(1)) for m in re.finditer(r'<span class="settings-tab-group-label"[^>]*>([^<]+)</span>', HTML)}
    return groups, tabs


def _blank_js_comments(text):
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if c in '\'"`':
            j = i + 1
            while j < n:
                if text[j] == '\\':
                    j += 2
                    continue
                if text[j] == c:
                    j += 1
                    break
                j += 1
            out.append(text[i:j])
            i = j
        elif c == '/' and text[i + 1:i + 2] == '/' and (i == 0 or text[i - 1] != ':'):
            j = text.find('\n', i)
            j = n if j < 0 else j
            out.append(' ' * (j - i))
            i = j
        elif c == '/' and text[i + 1:i + 2] == '*':
            j = text.find('*/', i)
            j = n if j < 0 else j + 2
            out.append(re.sub(r'[^\n]', ' ', text[i:j]))
            i = j
        else:
            out.append(c)
            i += 1
    return ''.join(out)


def _python_strings(path):
    src = path.read_text(encoding='utf-8', errors='replace')
    if '→' not in src and '->' not in src and '&rarr;' not in src:
        return []
    tree = ast.parse(src)
    doc = set()
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Module)) and n.body and isinstance(n.body[0], ast.Expr) \
                and isinstance(n.body[0].value, ast.Constant) and isinstance(n.body[0].value.value, str):
            doc.add(id(n.body[0].value))
    return [(n.lineno, n.value) for n in ast.walk(tree) if isinstance(n, ast.Constant) and isinstance(n.value, str) and id(n) not in doc]


def reader_text():
    """(label, line number, text) for every line of text a person reads."""
    yield from ((p.name, n, line) for p in [ROOT / 'server' / 'html' / 'index.html'] for n, line in enumerate(re.sub(
        r'<!--.*?-->', lambda m: re.sub(r'[^\n]', ' ', m.group(0)), p.read_text(encoding='utf-8'), flags=re.S).splitlines(), 1))
    for p in sorted((ROOT / 'server' / 'html' / 'static' / 'js').glob('app*.js')):
        for n, line in enumerate(_blank_js_comments(p.read_text(encoding='utf-8')).splitlines(), 1):
            yield p.name, n, line
    for p in sorted((ROOT / 'server' / 'cgi-bin').glob('*.py')) + [ROOT / 'mcp' / 'remotepower-mcp.py']:
        for lineno, s in _python_strings(p):
            for k, line in enumerate(s.splitlines() or [s]):
                yield p.name, lineno + k, line


def unknown_references():
    groups, tabs = sidebar()
    found = {}
    for label, n, line in reader_text():
        if '→' not in line and '->' not in line and '&rarr;' not in line and '-&gt;' not in line:
            continue
        for m in _REF.finditer(line):
            left, right = m.group(1), _low(m.group(2)).strip(' .,;:)(')
            names = tabs if _low(left) == 'settings' else groups.get(_low(left))
            if names is None:
                continue
            if any(right == name or right.startswith(name + ' ') or right.startswith(name + '/') for name in names):
                continue
            found.setdefault((left, re.sub(r'\s+', ' ', m.group(2)).strip(' .,;:)(')), []).append('%s:%d' % (label, n))
    return found


class TestEveryPagePathThatIsReadNamesAPage(unittest.TestCase):

    def test_the_sidebar_is_read_whole(self):
        groups, tabs = sidebar()
        self.assertEqual(len(groups), 12, sorted(groups))
        self.assertGreaterEqual(sum(len(v) for v in groups.values()), 60)
        self.assertIn('library', groups['fleet'])
        self.assertIn('patches', groups['patching'])
        self.assertIn('schedule', groups['scheduling'])
        self.assertIn('exposure', groups['security'])
        self.assertIn('scripts', groups['automation'])
        self.assertIn('alerting', tabs)
        self.assertIn('tickets', tabs)
        self.assertNotIn('dashboard', tabs, 'the tab that was called Dashboard is called Alerting')

    def test_no_text_names_a_page_or_a_tab_that_is_not_there(self):
        found = unknown_references()
        extra = {k: v for k, v in found.items() if k not in ALLOW}
        self.assertEqual(extra, {}, 'a page path that names a page or a tab the sidebar and the Settings tabs do not have: correct the text, or list the pair in ALLOW with the reason')
        stale = sorted(k for k in ALLOW if k not in found)
        self.assertEqual(stale, [], 'an ALLOW entry that no text carries any more: remove it')

    def test_the_check_sees_a_path_that_is_not_there(self):
        """The control: the references this file was written for are found when they are written."""
        groups, tabs = sidebar()
        for left, right in (('Settings', 'Dashboard'), ('Security', 'SCAP'), ('Fleet', 'Patches'), ('Settings', 'Scripts')):
            names = tabs if left == 'Settings' else groups[left.lower()]
            self.assertFalse(any(_low(right) == n or _low(right).startswith(n + ' ') for n in names), '%s -> %s exists' % (left, right))
        for left, right in (('Fleet', 'Library'), ('Patching', 'Patches'), ('Settings', 'Alerting'), ('Settings', 'Tickets'), ('Security', 'Exposure')):
            names = tabs if left == 'Settings' else groups[left.lower()]
            self.assertTrue(any(_low(right) == n for n in names), '%s -> %s is missing' % (left, right))


if __name__ == '__main__':
    unittest.main()
