"""The route tables of server/cgi-bin/api.py, read by syntax tree (8.0.2, the twentieth read): which handler answers which route, and which routes the dispatcher closes to a tenant.

`_build_exact_routes()` maps (method, path) to a handler; `_PLATFORM_ROUTES` lists the routes that only the platform operator may write (and, with `_OPERATOR_ORG_ROUTES`, what a tenant's users are
refused). Reading them from the file and not from an imported module keeps a test that uses them from running api.py, which writes to the data directory when it is imported.

Used by tests/test_v802_global_caps_ratchet.py.
"""
import ast
from pathlib import Path

API = Path(__file__).resolve().parent.parent / 'server' / 'cgi-bin' / 'api.py'
WRITE_METHODS = ('POST', 'PUT', 'PATCH', 'DELETE')

_TREE = []


def _tree():
    if not _TREE:
        _TREE.append(ast.parse(API.read_text()))
    return _TREE[0]


def _assigned(name):
    for node in ast.walk(_tree()):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == name for t in node.targets):
            return node.value
    raise KeyError(name)


def _literal(node):
    """A tuple or list of literals, with the names of the module's own constants (`_WRITE_METHODS`) read as what they are."""
    if isinstance(node, ast.Name):
        return _literal(_assigned(node.id))
    if isinstance(node, (ast.Tuple, ast.List)):
        return tuple(_literal(e) for e in node.elts)
    return ast.literal_eval(node)


def exact_routes():
    """{(method, path): handler name} of `_build_exact_routes()`."""
    for node in ast.walk(_tree()):
        if isinstance(node, ast.FunctionDef) and node.name == '_build_exact_routes':
            for ret in ast.walk(node):
                if isinstance(ret, ast.Return) and isinstance(ret.value, ast.Dict):
                    out = {}
                    for k, v in zip(ret.value.keys, ret.value.values):
                        if isinstance(k, ast.Tuple) and len(k.elts) == 2 and all(isinstance(e, ast.Constant) for e in k.elts):
                            out[(k.elts[0].value, k.elts[1].value)] = ast.unparse(v)
                    return out
    return {}


def routes_of(handler):
    """The (method, path) pairs that the exact table sends to `handler`."""
    return sorted(k for k, v in exact_routes().items() if v == handler)


def platform_routes():
    """[(prefix, methods or None, open suffixes)] of `_PLATFORM_ROUTES`."""
    return [tuple(row) for row in _literal(_assigned('_PLATFORM_ROUTES'))]


def operator_org_routes():
    """The prefixes of `_OPERATOR_ORG_ROUTES`."""
    return list(_literal(_assigned('_OPERATOR_ORG_ROUTES')))


def platform_covers(method, path):
    """Whether `_PLATFORM_ROUTES` covers the request (the rule of `_platform_route`: prefix, method, and the suffixes that stay open)."""
    for prefix, methods, open_suffixes in platform_routes():
        if not (path == prefix or path.startswith(prefix + '/')):
            continue
        if methods is not None and method not in methods:
            return False
        if prefix == '/api/kmip' and path.startswith('/api/kmip/daemon/'):
            return False
        if any(path.endswith(sfx) for sfx in open_suffixes):
            return False
        return True
    return False


def operator_org_covers(path):
    return any(path == p or path.startswith(p + '/') for p in operator_org_routes())


def platform_open_to_limited(path):
    """Whether `_PLATFORM_ROUTES_OPEN_TO_LIMITED_ADMINS` leaves the path open to an administrator key that is limited to part of the fleet (the other writes of the table are the operator's alone)."""
    return any(path == p or path.startswith(p + '/') for p in _literal(_assigned('_PLATFORM_ROUTES_OPEN_TO_LIMITED_ADMINS')))


def operator_org_open_to_limited(method, path):
    """Whether `_OPERATOR_ORG_ROUTES_OPEN_TO_LIMITED_ADMINS` leaves a write of the operator organisation's open to a caller that a scope limits."""
    return any((path == p or path.startswith(p + '/')) and method in ms for p, ms in _literal(_assigned('_OPERATOR_ORG_ROUTES_OPEN_TO_LIMITED_ADMINS')))
