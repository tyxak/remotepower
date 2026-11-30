"""The tables that a server process keeps in memory, found by syntax tree (8.0.2, the twenty-third read).

A module-level dict, set, list or deque that a function adds to lives as long as the worker does. A table that is keyed by something that a request names (an address, a host id, a query string) and that nothing
ever prunes is a memory leak that a caller can drive: the CSP report route took no sign-in and kept a key for every address that ever posted a report. `scan()` lists every such table of server/cgi-bin and what the
code does to it: how many places add, how many remove (pop, remove, discard, clear, del, a rebinding under `global`) and how many measure its length. A table is seen by NAME (`_cache[k] = v`) and by ATTRIBUTE
(`A._cache[k] = v`, `A._cache.pop(k)`, `len(A._cache)`), because a handler module reaches the tables of api.py through `A`. A bounded deque (`maxlen`) is not a table of this kind. A `defaultdict` grows when it is READ (`d[k]` creates the key), so a read of one counts as an add.

A table can also be held by an OBJECT (`self._t = {}` in a method, added to by another): `scan_objects()` lists those the same way. The daemons (flow, syslog, push, sshgw, kmip, webterm) are processes of their
own with no module-level table at all, and keep what they hold in objects; their files are part of the population of both scans.

`tests/test_v802_process_tables_ratchet.py` holds one READ entry for each table.
"""
import ast
from pathlib import Path

SERVER = Path(__file__).resolve().parent.parent / 'server'
CGI = SERVER / 'cgi-bin'
DAEMONS = ('flow', 'syslog', 'push', 'sshgw', 'kmip', 'webterm')
_KINDS = {'dict': 'dict', 'defaultdict': 'dict', 'OrderedDict': 'dict', 'Counter': 'dict', 'set': 'set', 'list': 'list', 'deque': 'deque'}
_ADD = {'add', 'append', 'extend', 'update', 'insert', 'appendleft', 'setdefault'}
_REM = {'pop', 'remove', 'discard', 'clear', 'popleft', 'popitem'}


def _name_of(n):
    if isinstance(n, ast.Name):
        return n.id
    if isinstance(n, ast.Attribute):
        return n.attr
    return None


def _sources():
    out = {p.name: p.read_text() for p in sorted(CGI.glob('*.py'))}
    for d in DAEMONS:
        for p in sorted((SERVER / d).glob('*.py')):
            out[d + '/' + p.name] = p.read_text()
    return out


def scan(sources=None):
    """{(module, table): {'kind', 'line', 'adds', 'removes', 'len'}} for every module-level table that a function adds to."""
    sources = _sources() if sources is None else sources
    trees = {}
    for name, src in sources.items():
        try:
            trees[name] = ast.parse(src)
        except SyntaxError:
            continue
    defs = {}
    on_read = set()      # defaultdicts: `d[k]` creates the key, so a read is an add
    for mod, tree in trees.items():
        for node in tree.body:
            if isinstance(node, ast.Assign):
                targets, val = node.targets, node.value
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                targets, val = [node.target], node.value
            else:
                continue
            kind = None
            if isinstance(val, ast.Dict):
                kind = 'dict'
            elif isinstance(val, ast.Set):
                kind = 'set'
            elif isinstance(val, ast.List):
                kind = 'list'
            elif isinstance(val, ast.Call):
                fn = ast.unparse(val.func).split('.')[-1]
                kind = _KINDS.get(fn)
                if fn == 'deque' and (any(k.arg == 'maxlen' for k in val.keywords) or len(val.args) >= 2):
                    kind = None
            if kind:
                for t in targets:
                    if isinstance(t, ast.Name):
                        defs.setdefault(t.id, []).append((mod, node.lineno, kind))
                        if isinstance(val, ast.Call) and ast.unparse(val.func).split('.')[-1] == 'defaultdict':
                            on_read.add(t.id)
    uses = {}

    def use(name):
        return uses.setdefault(name, {'adds': 0, 'removes': 0, 'len': 0})

    for tree in trees.values():
        for fn in ast.walk(tree):
            if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            for n in ast.walk(fn):
                if isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Load) and _name_of(n.value) in on_read:
                    use(_name_of(n.value))['adds'] += 1
                if isinstance(n, (ast.Assign, ast.AugAssign)):
                    for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                        if isinstance(t, ast.Subscript) and _name_of(t.value) in defs:
                            use(_name_of(t.value))['adds'] += 1
                        if isinstance(t, ast.Name) and t.id in defs and isinstance(n, ast.AugAssign):
                            use(t.id)['adds'] += 1
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and _name_of(n.func.value) in defs:
                    if n.func.attr in _ADD:
                        use(_name_of(n.func.value))['adds'] += 1
                    if n.func.attr in _REM:
                        use(_name_of(n.func.value))['removes'] += 1
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == 'len' and n.args and _name_of(n.args[0]) in defs:
                    use(_name_of(n.args[0]))['len'] += 1
                if isinstance(n, ast.Delete):
                    for t in n.targets:
                        if isinstance(t, ast.Subscript) and _name_of(t.value) in defs:
                            use(_name_of(t.value))['removes'] += 1
                if isinstance(n, ast.Global):
                    for nm in n.names:
                        if nm in defs:
                            use(nm)['removes'] += 1
    rows = {}
    for name, where in defs.items():
        if name in uses and uses[name]['adds']:
            for mod, line, kind in where:
                rows[(mod, name)] = dict(uses[name], kind=kind, line=line)
    return rows


def scan_objects(sources=None):
    """{(module, 'Class.attr'): {'kind', 'line', 'adds', 'removes', 'len'}} for every container that an object keeps (`self.x = {}`) and that a method of the class adds to. A rebinding of the attribute in a second
    place (`self.x = []` again, outside the first assignment) counts as a removal."""
    sources = _sources() if sources is None else sources
    rows = {}
    for mod, src in sources.items():
        try:
            tree = ast.parse(src)
        except SyntaxError:
            continue
        for cls in [n for n in ast.walk(tree) if isinstance(n, ast.ClassDef)]:
            attrs, assigned, grows_on_read = {}, {}, set()
            for fn in [n for n in cls.body if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]:
                for n in ast.walk(fn):
                    if not isinstance(n, ast.Assign):
                        continue
                    for t in n.targets:
                        if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == 'self':
                            assigned[t.attr] = assigned.get(t.attr, 0) + 1
                            v, kind = n.value, None
                            if isinstance(v, ast.Dict):
                                kind = 'dict'
                            elif isinstance(v, ast.Set):
                                kind = 'set'
                            elif isinstance(v, ast.List):
                                kind = 'list'
                            elif isinstance(v, ast.Call):
                                fnm = ast.unparse(v.func).split('.')[-1]
                                kind = _KINDS.get(fnm)
                                if fnm == 'deque' and (any(k.arg == 'maxlen' for k in v.keywords) or len(v.args) >= 2):
                                    kind = None
                            if kind:
                                attrs.setdefault(t.attr, (kind, n.lineno))
                                if isinstance(v, ast.Call) and ast.unparse(v.func).split('.')[-1] == 'defaultdict':
                                    grows_on_read.add(t.attr)
            if not attrs:
                continue
            use = {a: {'adds': 0, 'removes': max(0, assigned.get(a, 1) - 1), 'len': 0} for a in attrs}

            def mine(x):
                return x.attr if isinstance(x, ast.Attribute) and isinstance(x.value, ast.Name) and x.value.id == 'self' and x.attr in attrs else None

            for n in ast.walk(cls):
                if isinstance(n, ast.Subscript) and isinstance(n.ctx, ast.Load) and mine(n.value) in grows_on_read:
                    use[mine(n.value)]['adds'] += 1
                if isinstance(n, (ast.Assign, ast.AugAssign)):
                    for t in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                        if isinstance(t, ast.Subscript) and mine(t.value):
                            use[mine(t.value)]['adds'] += 1
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and mine(n.func.value):
                    if n.func.attr in _ADD:
                        use[mine(n.func.value)]['adds'] += 1
                    if n.func.attr in _REM:
                        use[mine(n.func.value)]['removes'] += 1
                if isinstance(n, ast.Delete):
                    for t in n.targets:
                        if isinstance(t, ast.Subscript) and mine(t.value):
                            use[mine(t.value)]['removes'] += 1
                if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == 'len' and n.args and mine(n.args[0]):
                    use[mine(n.args[0])]['len'] += 1
            for a, (kind, line) in attrs.items():
                if use[a]['adds']:
                    rows[(mod, cls.name + '.' + a)] = dict(use[a], kind=kind, line=line)
    return rows
