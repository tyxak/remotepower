"""A scan of server/cgi-bin, by syntax tree, for the trims of a store that several organisations write to (8.0.2, the twentieth read).

A store that is cut to its newest N rows (`rows = rows[-N:]`, `del rows[:k]`, `rows[:] = rows[-N:]`, `for k in sorted(...)[:len(x) - N]: x.pop(k)`) drops the oldest rows of everybody when one organisation or
one principal adds a lot: the operator's pending approval went out of the ledger of parked changes, and the operator's acknowledged log lines out of the 2,000 that were kept. The scan lists each function
that locks a store with `_LockedUpdate(...) as name` and cuts a `name`, or a name taken from it, in one of those four shapes. A slice of a request's own list, or of a list that is built to be returned, is not
a trim of a store and is not listed. The fourth shape is a map or a list rebuilt from the newest rows of a `sorted(...)` or `list(...)` copy. Everything is read from code: a docstring or a comment does not count.

Used by tests/test_v802_global_trims_ratchet.py.
"""
import ast
from pathlib import Path

import global_caps as G

CGI = G.CGI


def _is_trim_slice(node):
    """`x[-N:]`, `x[:N]` with a name or an expression that is not a tiny literal, or `x[a:b]`: the shapes that cut a list to a size."""
    if not isinstance(node, ast.Subscript) or not isinstance(node.slice, ast.Slice):
        return False
    s = node.slice
    if s.step is not None:
        return False
    lo, hi = s.lower, s.upper
    if lo is not None and isinstance(lo, ast.UnaryOp) and isinstance(lo.op, ast.USub):
        return hi is None                          # x[-N:]
    if lo is None and hi is not None:
        return not (isinstance(hi, ast.Constant) and isinstance(hi.value, int) and hi.value < 10)      # x[:N]
    return False


def _tracked(fn, held):
    """The names that hold rows of a store this function locks (`held`) or a part of it taken by assignment or by a loop."""
    return held


def scan_trims(source, filename='snippet.py'):
    """{`file:function`: the trims, as the syntax tree prints them} for the functions that cut a locked store."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return {}
    out = {}
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        held = G._store_names(fn)
        if not held:
            continue
        for n in ast.walk(fn):
            text = None
            if isinstance(n, ast.Assign) and _is_trim_slice(n.value) and G._names(n.value) & held:
                text = ast.unparse(n)
            elif isinstance(n, ast.Delete) and any(isinstance(t, ast.Subscript) and isinstance(t.slice, ast.Slice) and G._names(t) & held for t in n.targets):
                text = ast.unparse(n)
            elif isinstance(n, ast.Assign) and any(isinstance(s, ast.Subscript) and isinstance(s.slice, ast.Slice) and isinstance(s.value, ast.Call) and ast.unparse(s.value.func) in ('sorted', 'list')
                                                   and G._names(s) & held and _is_trim_slice(s) for s in ast.walk(n.value)):
                text = ast.unparse(n)      # a map or a list rebuilt from the newest rows of a sorted or listed copy
            elif isinstance(n, ast.For) and isinstance(n.iter, ast.Subscript) and isinstance(n.iter.slice, ast.Slice) and isinstance(n.iter.value, ast.Call) \
                    and ast.unparse(n.iter.value.func) == 'sorted' and G._names(n.iter) & held and any(G._calls(s, 'pop') or isinstance(s, ast.Delete) for s in n.body):
                text = ast.unparse(n).split('\n')[0]
            if text:
                out.setdefault('%s:%s' % (filename, fn.name), set()).add(text[:140])
    return {k: sorted(v) for k, v in out.items()}


def scan_tree_trims(cgi=CGI):
    out = {}
    for p in sorted(Path(cgi).glob('*.py')):
        out.update(scan_trims(p.read_text(), p.name))
    return out


HELPER_NAME = ('_trim_', '_prune_', '_evict_', '_cap_')


def scan_helpers(source, filename='snippet.py'):
    """The `file:function` of each function whose name says it cuts a list that it is handed (`_trim_*`, `_prune_*`, `_evict_*`, `_cap_*`). The scan above sees a cut only inside a function that locks the
    store itself; these helpers take the rows as a parameter, so the lock is the caller's and the scan cannot see them (`_trim_alerts` is one)."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    return sorted('%s:%s' % (filename, fn.name) for fn in ast.walk(tree) if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and fn.name.startswith(HELPER_NAME))


def scan_tree_helpers(cgi=CGI):
    out = []
    for p in sorted(Path(cgi).glob('*.py')):
        out += scan_helpers(p.read_text(), p.name)
    return out
