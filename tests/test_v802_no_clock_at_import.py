#!/usr/bin/env python3
"""No test module takes the clock when it is imported.

`unittest discover` imports every test module first and runs the tests afterwards, one module after the other, so a module's tests start minutes to hours after its import (the suite
takes tens of minutes; a run of one slice, up to an hour). A fixture built from `NOW = int(time.time())` at module level is that old when its tests run: a host stored as "seen 3 seconds
ago" is "seen an hour ago" by then, and the product's own windows (a host is offline after 180 seconds, a monitor is stale after a few minutes, a maintenance window that starts in five
minutes is over) read it as another state than the test meant. The alert test of the check-in read failed this way in a run that shared one process; the module took its clock at import and
`core-switch` read as offline by the time the alert looked at it.

The clock of a fixture is taken in `setUpModule` (or `setUp` / `setUpClass`), when the tests start. This test reads every `tests/test_*.py` by syntax tree and fails for a module that runs
a clock at import: an assignment at module scope or in a class body whose value calls `time.time()`, `time.time_ns()`, `time.monotonic()`, `time.perf_counter()`, `datetime.now()`,
`datetime.utcnow()`, `datetime.today()`, `date.today()` or one of those names imported bare, or reads a name that such an assignment bound; and a function whose parameter default does (a
default is evaluated once, when the function is defined).

A module that keeps one on purpose is listed in ALLOWED with the reason. The list only shrinks: a listed module that no longer has one fails, so the entry is removed with the fix.
"""
import ast
import functools
import pathlib
import unittest

_TESTS = pathlib.Path(__file__).resolve().parent

# module stem -> why its clock at import is harmless. One since 8.0.2: every other module takes the clock when its tests start.
ALLOWED = {
    'test_v702_seeder_contracts': 'it runs the demo seeder when it is imported (the seeded folder has to exist before api.py is imported) and records when the seeder finished: the four '
                                  'assertions that age evidence read the seeded data against that moment, and not against the current clock',
}

_CLOCK_ATTRS = {('time', 'time'), ('time', 'time_ns'), ('time', 'monotonic'), ('time', 'perf_counter'), ('_time', 'time')}
_CLOCK_FUNCS = {'time', 'time_ns', 'monotonic', 'perf_counter', 'now', 'utcnow', 'today'}


def _walk_executed(node):
    """The nodes of an expression that run when it is evaluated: a lambda's body does not, until it is called."""
    todo = [node]
    while todo:
        n = todo.pop()
        yield n
        if isinstance(n, ast.Lambda):
            todo.extend(list(n.args.defaults) + [d for d in n.args.kw_defaults if d is not None])      # a default is evaluated with the lambda, the body when it is called
            continue
        todo.extend(ast.iter_child_nodes(n))


def _calls_clock(node, bare):
    for n in _walk_executed(node):
        if isinstance(n, ast.Call):
            f = n.func
            if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and (f.value.id, f.attr) in _CLOCK_ATTRS:
                return True
            if isinstance(f, ast.Attribute) and f.attr in ('now', 'utcnow', 'today') and isinstance(f.value, (ast.Name, ast.Attribute)):
                return True
            if isinstance(f, ast.Name) and f.id in bare:
                return True
    return False


def _import_time_statements(body, in_class=False):
    """(statement, kind): the assignments and the function definitions that run when the module is imported, in blocks and class bodies but never inside a function body."""
    for st in body:
        if isinstance(st, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            yield st, ('class' if in_class else 'module')
        elif isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef)):
            yield st, 'default'
        elif isinstance(st, ast.ClassDef):
            yield from _import_time_statements(st.body, True)
        elif isinstance(st, (ast.If, ast.Try, ast.With, ast.For, ast.While)):
            for attr in ('body', 'orelse', 'finalbody'):
                yield from _import_time_statements(getattr(st, attr, []) or [], in_class)
            for h in getattr(st, 'handlers', []) or []:
                yield from _import_time_statements(h.body, in_class)


def scan_source(src):
    """([(name, line, kind)], tree): what the source binds to the clock when it is imported. `kind` is 'module', 'class' or 'default'."""
    tree = ast.parse(src)
    bare = set()
    for st in ast.walk(tree):
        if isinstance(st, ast.ImportFrom) and st.module in ('time', 'datetime'):
            for a in st.names:
                if a.name in _CLOCK_FUNCS:
                    bare.add(a.asname or a.name)
    found = {}
    for st, kind in _import_time_statements(tree.body):
        if kind == 'default':
            a = st.args
            vals = list(a.defaults) + [d for d in a.kw_defaults if d is not None]
            if any(_calls_clock(v, bare) or any(isinstance(n, ast.Name) and n.id in found for n in _walk_executed(v)) for v in vals):
                found['%s()' % st.name] = (st.lineno, kind)
            continue
        value = getattr(st, 'value', None)
        if value is None:
            continue
        targets = st.targets if isinstance(st, ast.Assign) else [st.target]
        names = [t.id for t in targets if isinstance(t, ast.Name)]
        if not names:
            continue
        reads = any(isinstance(n, ast.Name) and n.id in found for n in _walk_executed(value))
        if _calls_clock(value, bare) or reads:
            for nm in names:
                found[nm] = (st.lineno, kind)
    return [(nm, ln, kind) for nm, (ln, kind) in found.items()], tree


@functools.lru_cache(maxsize=1)
def scan_all():
    """{module stem: [(name, line, kind)]} for every test module that runs a clock at import, and the number of modules read (read once: the three tests below share it)."""
    out, read = {}, 0
    for p in sorted(_TESTS.glob('test_*.py')):
        try:
            found, _ = scan_source(p.read_text())
        except SyntaxError:
            continue
        read += 1
        if found:
            out[p.stem] = found
    return out, read


class TestTheScannerSeesWhatItIsFor(unittest.TestCase):
    """Checked first: every assertion below is produced by it, and a scanner that finds nothing would pass them all."""

    def names(self, src):
        return sorted(n for n, _, _ in scan_source(src)[0])

    def test_a_clock_at_module_level_is_found(self):
        self.assertEqual(self.names('import time\nNOW = int(time.time())\n'), ['NOW'])
        self.assertEqual(self.names('import time\nNOW = time.time()\n'), ['NOW'])
        self.assertEqual(self.names('import time\nT0 = time.monotonic()\n'), ['T0'])
        self.assertEqual(self.names('import time\nT0 = time.time_ns() // 1000\n'), ['T0'])

    def test_the_other_ways_to_read_the_time_are_found(self):
        self.assertEqual(self.names('import datetime\nNOW = datetime.datetime.now()\n'), ['NOW'])
        self.assertEqual(self.names('from datetime import datetime\nNOW = datetime.utcnow()\n'), ['NOW'])
        self.assertEqual(self.names('from datetime import date\nTODAY = date.today()\n'), ['TODAY'])
        self.assertEqual(self.names('from time import time\nNOW = time()\n'), ['NOW'])
        self.assertEqual(self.names('from time import time as clock\nNOW = int(clock())\n'), ['NOW'])

    def test_a_clock_in_a_block_that_runs_at_import_is_found(self):
        self.assertEqual(self.names('import time\nif True:\n    NOW = int(time.time())\n'), ['NOW'])
        self.assertEqual(self.names('import time\ntry:\n    import x\nexcept ImportError:\n    NOW = int(time.time())\n'), ['NOW'])

    def test_a_value_derived_from_the_clock_is_found(self):
        self.assertEqual(self.names('import time\nNOW = int(time.time())\nHOSTS = {"a": {"last_seen": NOW - 5}}\n'), ['HOSTS', 'NOW'])
        self.assertEqual(self.names('import time\nNOW = int(time.time())\nOLD = NOW - 90000\n'), ['NOW', 'OLD'])

    def test_a_class_attribute_is_found(self):
        found = scan_source('import time\nclass T:\n    NOW = int(time.time())\n')[0]
        self.assertEqual([(n, k) for n, _, k in found], [('NOW', 'class')])

    def test_a_default_that_reads_the_clock_is_found(self):
        found = scan_source('import time\ndef f(now=int(time.time())):\n    return now\n')[0]
        self.assertEqual([(n, k) for n, _, k in found], [('f()', 'default')])
        found = scan_source('import time\nclass T:\n    def f(self, *, now=time.time()):\n        return now\n')[0]
        self.assertEqual([(n, k) for n, _, k in found], [('f()', 'default')])

    def test_a_clock_read_when_a_test_runs_is_not_found(self):
        for src in ('import time\ndef helper():\n    return int(time.time())\n',
                    'import time\nclass T:\n    def setUp(self):\n        self.now = int(time.time())\n',
                    'import time\nclass T:\n    @classmethod\n    def setUpClass(cls):\n        cls.now = int(time.time())\n',
                    'import time\ndef setUpModule():\n    global NOW\n    NOW = int(time.time())\n',
                    'import time\nNOW = 0\ndef setUpModule():\n    global NOW\n    NOW = int(time.time())\n',
                    'import time\nCLOCK = lambda: int(time.time())\n',
                    'NOTE = "NOW = int(time.time())"\n',
                    '# NOW = int(time.time())\nX = 1\n',
                    'import time\nSTAMP = 1700000000\n'):
            self.assertEqual(scan_source(src)[0], [], src)

    def test_a_default_that_is_not_a_clock_is_not_found(self):
        self.assertEqual(scan_source('def f(x=1, *, y=None):\n    return x\n')[0], [])


class TestNoTestModuleTakesTheClockAtImport(unittest.TestCase):

    def test_the_population_is_the_whole_suite(self):
        out, read = scan_all()
        self.assertGreater(read, 1000, 'only %d test modules were read: the scan found nothing to judge' % read)

    def test_every_module_that_keeps_a_clock_at_import_is_listed_with_its_reason(self):
        out, _ = scan_all()
        unlisted = {m: v for m, v in out.items() if m not in ALLOWED}
        self.assertEqual(unlisted, {}, 'these modules read the clock when they are imported, which discover does for every module before it runs the first test; take it in setUpModule, '
                                       'setUp or setUpClass (name, line, where): %r' % unlisted)

    def test_a_listed_module_still_has_the_clock_it_is_listed_for(self):
        out, _ = scan_all()
        gone = sorted(m for m in ALLOWED if m not in out)
        self.assertEqual(gone, [], 'remove these from ALLOWED, they no longer take the clock at import')

    def test_every_reason_is_a_sentence(self):
        for m, why in ALLOWED.items():
            self.assertGreater(len(why.split()), 4, m)


if __name__ == '__main__':
    unittest.main()
