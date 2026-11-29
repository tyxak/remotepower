"""A scan of server/cgi-bin, by syntax tree, for the limits that count a whole store (8.0.2, the twentieth read).

A pool that several organisations or principals write to has a limit, and a limit that is `if len(rows) >= LIMIT: respond(400, ...)` counts every row of the store: whoever fills it refuses everybody
else. `_pool_full` counts the organisation's own rows and a caller's share of them. The scan lists each function that opens a store with `_LockedUpdate(...) as name` and refuses a request when `len(...)`
of something taken from that store (`name` itself, or a name assigned from it inside the block) reaches or passes a limit: an `if` whose test compares such a `len(...)` with `>=` or `>` and whose body
calls `respond`. A `len(...)` of a request field (a string, a list of ids) is a check of the request and not of a pool, and is not listed. Everything is read from code: a docstring or a comment does
not count.

Used by tests/test_v802_global_caps_ratchet.py.
"""
import ast
from pathlib import Path

CGI = Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'
# the context managers that hold a store for a read-modify-write (the alerts, the hosts and the JSON/SQL helper are stores too)
LOCKS = ('_LockedUpdate', '_locked_update', '_LockedAlerts', '_DeviceUpdate')


def _calls(node, name):
    return any(isinstance(n, ast.Call) and ast.unparse(n.func).split('.')[-1] == name for n in ast.walk(node))


def _names(node):
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}


def _store_names(fn):
    """The names that hold rows of a store this function locks: the `as` of each `_LockedUpdate(...)`, and what is assigned from them (two rounds)."""
    held = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.With):
            for item in n.items:
                if isinstance(item.context_expr, ast.Call) and ast.unparse(item.context_expr.func).split('.')[-1] in LOCKS and isinstance(item.optional_vars, ast.Name):
                    held.add(item.optional_vars.id)
    for _ in range(2):
        for n in ast.walk(fn):
            if isinstance(n, ast.Assign) and _names(n.value) & held:
                for t in n.targets:
                    held |= {x.id for x in ast.walk(t) if isinstance(x, ast.Name)}
    return held


def _counters(fn, held):
    """The names that hold a count of the rows of a locked store: assigned from a `sum(...)`, `len(...)` or `count(...)` over names taken from it."""
    out = set()
    for n in ast.walk(fn):
        if isinstance(n, ast.Assign) and any(isinstance(c, ast.Call) and ast.unparse(c.func).split('.')[-1] in ('sum', 'len', 'count') and _names(c) & held for c in ast.walk(n.value)):
            for target in n.targets:
                out |= {x.id for x in ast.walk(target) if isinstance(x, ast.Name)}
    return out


def _is_limit(node):
    """A limit: a number of ten or more, or a constant of the module (a name in capitals)."""
    if isinstance(node, ast.Constant) and isinstance(node.value, int):
        return node.value >= 10
    return isinstance(node, (ast.Name, ast.Attribute)) and ast.unparse(node).split('.')[-1].isupper()


def _len_cap(test, held, counters=frozenset()):
    """Whether `test` compares the count of the rows of a locked store with `>=` or `>` against a limit: `len(...)` of a name taken from the store, a `sum(...)` over such names, or a name that was
    assigned from one of them (`counters`). A limit under ten (a check of a shape) and a request's own list are not."""
    for n in ast.walk(test):
        if not isinstance(n, ast.Compare) or not any(isinstance(op, (ast.GtE, ast.Gt)) for op in n.ops):
            continue
        limit = n.comparators[0]
        if isinstance(limit, ast.Constant) and isinstance(limit.value, int) and limit.value < 10:
            continue
        left = n.left
        if isinstance(left, ast.Call) and ast.unparse(left.func) == 'len':
            if left.args and _names(left.args[0]) & held:
                return True
        elif _is_limit(limit):
            if isinstance(left, ast.Name) and left.id in counters:
                return True
            if isinstance(left, ast.Call) and ast.unparse(left.func).split('.')[-1] == 'sum' and _names(left) & held:
                return True
    return False


def scan_caps(source, filename='snippet.py'):
    """{`file:function`: the tests of its caps, as the syntax tree prints them} for each function that refuses a request when a `len(...)` of the rows of a store that it locks reaches a limit."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return {}
    out = {}
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        held = _store_names(fn)
        if not held:
            continue
        counters = _counters(fn, held)
        for n in ast.walk(fn):
            if isinstance(n, ast.If) and _len_cap(n.test, held, counters) and any(_calls(stmt, 'respond') for stmt in n.body):
                out.setdefault('%s:%s' % (filename, fn.name), set()).add(ast.unparse(n.test))
    return {k: sorted(v) for k, v in out.items()}


def scan_source(source, filename='snippet.py'):
    """The `file:function` of each function that refuses a request when a `len(...)` of the rows of a store that it locks reaches a limit."""
    return sorted(scan_caps(source, filename))


def scan_tree_caps(cgi=CGI):
    out = {}
    for p in sorted(Path(cgi).glob('*.py')):
        out.update(scan_caps(p.read_text(), p.name))
    return out


def scan_tree(cgi=CGI):
    return sorted(scan_tree_caps(cgi))


def function_node(path, name, cgi=CGI):
    """The syntax tree of the function `name` in server/cgi-bin/`path`, or None."""
    tree = ast.parse((Path(cgi) / path).read_text())
    for fn in ast.walk(tree):
        if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn.name == name:
            return fn
    return None
