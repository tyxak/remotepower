"""A scan of server/cgi-bin, by syntax tree, for the limits that are counted without the one helper that asks the whole question (8.0.2, the nineteenth read).

A pool that an organisation shares (its rules, its scripts, its API keys, its tickets) has a limit, and the limit has two parts: the organisation's own rows (`_org_count`, `_org_count_new`), and, for a
caller that a scope limits, a fifth of the limit inside the organisation (`_scope_share_reached`). `_pool_full` asks both. A site that calls `_org_count` or `_org_count_new` itself asks only the first, and
a key limited to one group then fills the pool and refuses everybody else (nine pools did).

The scan lists each call of `_org_count` or `_org_count_new` that is not in the body of one of the helpers themselves. Everything is read from code: a name in a docstring or a comment does not count.

Used by tests/test_v802_pools_ratchet.py.
"""
import ast
from pathlib import Path

CGI = Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'
COUNTS = ('_org_count', '_org_count_new')
HELPERS = ('_org_count', '_org_count_new', '_pool_full')


def _name(call):
    return ast.unparse(call.func).split('.')[-1]


def scan_source(source, filename='snippet.py'):
    """The `file:function` of each function that counts an organisation's rows itself (outside the helpers)."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    owner = {}

    def walk(node, fn):
        for child in ast.iter_child_nodes(node):
            inner = child if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) else fn
            owner[id(child)] = inner
            walk(child, inner)

    walk(tree, None)
    out = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and _name(node) in COUNTS:
            fn = owner.get(id(node))
            if fn is not None and fn.name not in HELPERS:
                out.add('%s:%s' % (filename, fn.name))
    return sorted(out)


def scan_tree(cgi=CGI):
    out = []
    for p in sorted(Path(cgi).glob('*.py')):
        out += scan_source(p.read_text(), p.name)
    return out


def pool_sites(cgi=CGI):
    """Every call of `_pool_full`, as (file, function): for the control that the scan looks at something."""
    out = []
    for p in sorted(Path(cgi).glob('*.py')):
        try:
            tree = ast.parse(p.read_text())
        except SyntaxError:
            continue
        for fn in ast.walk(tree):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn.name not in HELPERS:
                for n in ast.walk(fn):
                    if isinstance(n, ast.Call) and _name(n) == '_pool_full':
                        out.append((p.name, fn.name))
                        break
    return out


def function_source(path, name):
    """The source text of function `name` of server/cgi-bin/`path` (the first one), or None."""
    src = (CGI / path).read_text()
    for fn in ast.walk(ast.parse(src)):
        if isinstance(fn, ast.FunctionDef) and fn.name == name:
            return ast.get_source_segment(src, fn)
    return None
