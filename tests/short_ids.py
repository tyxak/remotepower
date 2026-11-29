"""A scan of server/cgi-bin, by syntax tree, for the functions that make an id, a code or a key from fewer than 64 bits and do not ask whether it is taken (8.0.2, the eighteenth read).

A draw of fewer than 64 bits is `secrets.token_hex(n)`, `token_urlsafe(n)` or `token_bytes(n)` with a literal n under 8, `os.urandom(n)` with a literal n under 8, and `uuid.uuid4().hex[:k]` with a
literal k under 16. A function "asks" when it calls `_fresh_id`, which draws again while the id is in the store that the caller holds under its lock. Everything is read from code: a docstring or a
comment that names `_fresh_id` does not count, and a draw in a nested function belongs to that function and not to the one around it.

Used by tests/test_v802_short_ids_ratchet.py.
"""
import ast
import re
from pathlib import Path

CGI = Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin'
_HEX_CALL = re.compile(r'(^|\.)(token_hex|token_urlsafe|token_bytes)$')


def _small_draw(node):
    """(label, bits) when `node` makes a value of fewer than 64 bits, else None."""
    if isinstance(node, ast.Call):
        f = ast.unparse(node.func)
        a = node.args
        n = a[0].value if a and isinstance(a[0], ast.Constant) and isinstance(a[0].value, int) and not isinstance(a[0].value, bool) else None
        if n is not None and n < 8 and (_HEX_CALL.search(f) or f.endswith('urandom')):
            return ('%s(%d)' % (f.split('.')[-1], n), 8 * n)
    if isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Slice):
        v = node.value
        if isinstance(v, ast.Attribute) and v.attr == 'hex' and isinstance(v.value, ast.Call) and ast.unparse(v.value.func).endswith('uuid4'):
            hi = node.slice.upper
            if isinstance(hi, ast.Constant) and isinstance(hi.value, int) and hi.value < 16:
                return ('uuid4().hex[:%d]' % hi.value, 4 * hi.value)
    return None


def _asks(node):
    return isinstance(node, ast.Call) and ast.unparse(node.func).split('.')[-1] == '_fresh_id'


def scan_source(source, filename='snippet.py'):
    """The `file:function` of each function that draws fewer than 64 bits and never calls `_fresh_id`."""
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
    draws, asked = {}, set()
    for node in ast.walk(tree):
        fn = owner.get(id(node))
        if fn is None:
            continue
        if _small_draw(node):
            draws.setdefault(fn.name, []).append(node.lineno)
        if _asks(node):
            asked.add(fn.name)
    return ['%s:%s' % (filename, name) for name in sorted(draws) if name not in asked]


def scan_tree(cgi=CGI):
    out = []
    for p in sorted(Path(cgi).glob('*.py')):
        out += scan_source(p.read_text(), p.name)
    return out


def draw_sites(cgi=CGI):
    """Every draw of fewer than 64 bits, asked or not, as (file, function): for the control that the scan looks at something."""
    out = []
    for p in sorted(Path(cgi).glob('*.py')):
        try:
            tree = ast.parse(p.read_text())
        except SyntaxError:
            continue
        for fn in ast.walk(tree):
            if isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(_small_draw(n) for n in ast.walk(fn)):
                out.append((p.name, fn.name))
    return out
