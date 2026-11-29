"""The scanner behind tests/test_v802_row_adders_ratchet.py (8.0.2, the seventeenth read).

A route that adds a row to a store, with no limit in front of it, lets one person fill what every page and sweep reads whole. The fifth read counted the limits of many stores for each organisation; the host store was
missed (the agentless route had no limit at all: 300 hosts in two seconds against a cap of 20), and the seventeenth reader found two more (the inbound webhook tokens and the manual blocks of Threat Intel) and the PIN that
enrols a machine (no count, and a PIN could take the place of another). This lists, from the code, the handlers that add a row to a store that they lock and show no bound in their own code.

What counts as a bound is read from the CODE of the function (never its docstring or its comments): a length that is compared, a `MAX_` constant, a limit helper, a cut of the list after the add, a rate limit, a refusal that says
"limit reached" or "too many". A bound that a callee holds is not seen: such a handler is listed, and read once, and then goes on the list of those that were read with the reason.

The first version of this scan was the reader's of the sixteenth batch. `scan_source(text)` is the scanner, `scan_tree()` runs it over the server.
"""
import ast
import re
from pathlib import Path

CGI = Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'
ADDS = ('append', 'insert', 'setdefault', 'extend')
HINT = re.compile(
    r'\blen\(|MAX_[A-Z_]+|_LIMIT\b|LIMIT_|_org_count|_make_room|ratelimit|_rate_limit|_ip_ratelimit|\[-\d+:\]|\[:\d+\]|\[-[A-Z_]+:\]|\[:[A-Z_]+\]|_cap\b|_CAP\b|too many|limit reached|limit_reached|_host_cap_refusal', re.I)


def _code_text(fn, lines):
    first = fn.body[0] if fn.body else None
    doc = first if isinstance(first, ast.Expr) and isinstance(getattr(first, 'value', None), ast.Constant) and isinstance(first.value.value, str) else None
    out = []
    for i in range(fn.lineno - 1, fn.end_lineno):
        if doc is not None and doc.lineno - 1 <= i <= doc.end_lineno - 1:
            continue
        line = lines[i]
        if line.lstrip().startswith('#'):
            continue
        out.append(line.split('  # ')[0])
    return '\n'.join(out)


def scan_source(source, filename='snippet.py'):
    """['file:function', ...]: the handlers of `source` that add a row to a store that they lock and show no bound in their code."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []
    lines = source.splitlines()
    found = set()
    for fn in ast.walk(tree):
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) or not fn.name.startswith('handle_'):
            continue
        stores = {}      # the local name that a locked store is bound to -> the store
        for node in ast.walk(fn):
            if isinstance(node, ast.With):
                for item in node.items:
                    call = item.context_expr
                    if isinstance(call, ast.Call) and re.search(r'_LockedUpdate$', ast.unparse(call.func)) and call.args and item.optional_vars is not None:
                        stores[ast.unparse(item.optional_vars)] = ast.unparse(call.args[0])
        if not stores:
            continue
        adds = 0
        listvars = set()
        for node in ast.walk(fn):
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Subscript) and ast.unparse(target.value) in stores:        # a new key into the locked store
                        adds += 1
                if len(node.targets) == 1 and isinstance(node.targets[0], ast.Name) and re.split(r'[\[\.(]', ast.unparse(node.value))[0] in stores:
                    listvars.add(node.targets[0].id)                                                       # rows = store.setdefault('x', [])
        for node in ast.walk(fn):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in ADDS:
                root = re.split(r'[\[\.(]', ast.unparse(node.func.value))[0]
                if root in stores or root in listvars:
                    adds += 1
        if adds and not HINT.search(_code_text(fn, lines)):
            found.add(f'{filename}:{fn.name}')
    return sorted(found)


def scan_tree(cgi=CGI):
    """Every such handler of the server's code: ['file.py:function', ...]."""
    out = []
    for path in sorted(Path(cgi).glob('*.py')):
        out += scan_source(path.read_text(), path.name)
    return out
