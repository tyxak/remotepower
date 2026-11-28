#!/usr/bin/env python3
"""8.0.2 performance: the app server and the scheduler look at young objects every 20000 allocations, not every 2000.

Python's collector runs a pass every 2000 net allocations of containers, and every pass also takes a slice of the old objects. A page that parses or copies 800 hosts allocates hundreds of
thousands of containers, and with the parsed rows of the row cache alive (260 MB at 800 hosts) the collector took 28% of the CPU of a scan of the 141 heaviest routes (6.4 s of 22.9 s). Every
20000 allocations takes 1.4 s of 17.3 s and frees what a request leaves behind just as well: a response is built and freed by reference counts and leaves almost no cycles.

Held here, with the counts the interpreter reports and no clock:

  * `RP_GC_THRESHOLD` reads as it is documented: nothing or a value that is not one to three numbers between 100 and ten million means the default of the server, "5000" sets the first
    threshold and leaves the others, "0" or "off" leaves the interpreter's own;
  * importing api.py changes nothing (a test process or a tool keeps the interpreter's thresholds); wsgi.py sets them when it is imported, and the scheduler's main() calls the same function;
  * the setting is the one that is applied: a process that imports wsgi reports (20000, 10, 10), or what the variable names, or the interpreter's own when it says off;
  * a raised threshold still collects: 400,000 cycles that nothing refers to are freed by the collector alone, without a call to gc.collect().
"""
import ast
import gc
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-perf-gc-'))
_TESTS = Path(__file__).resolve().parent
_CGI = _TESTS.parent / 'server' / 'cgi-bin'
sys.path.insert(0, str(_TESTS))
sys.path.insert(0, str(_CGI))

import api  # noqa: E402


def _child(code, **env):
    """Run `code` in a new interpreter that has server/cgi-bin on its path and a data directory of its own; returns its output."""
    data = tempfile.mkdtemp(prefix='rp-v802-perf-gc-child-')
    full = dict(os.environ, RP_DATA_DIR=data, PYTHONDONTWRITEBYTECODE='1')
    full.pop('RP_GC_THRESHOLD', None)
    full.update(env)
    try:
        p = subprocess.run([sys.executable, '-c', 'import sys; sys.path.insert(0, %r)\n%s' % (str(_CGI), code)], env=full, capture_output=True, text=True, timeout=180)
    finally:
        shutil.rmtree(data, True)
    if p.returncode != 0:
        raise AssertionError('child failed (%s): %s' % (p.returncode, p.stderr[-800:]))
    return p.stdout.strip().splitlines()[-1]


def _plain():
    """What a plain interpreter reports: the first threshold."""
    return int(_child('import gc; print(gc.get_threshold()[0])'))


class TestTheThresholdsAreRead(unittest.TestCase):

    def test_nothing_means_the_default_of_the_server(self):
        for v in (None, '', '   '):
            self.assertEqual(api._gc_thresholds(v), (20000, 10, 10), repr(v))

    def test_off_leaves_the_interpreters_own(self):
        for v in ('0', 'off', 'OFF', ' default ', 'no', 'false'):
            self.assertIsNone(api._gc_thresholds(v), repr(v))

    def test_one_to_three_numbers(self):
        self.assertEqual(api._gc_thresholds('5000'), (5000, 10, 10))
        self.assertEqual(api._gc_thresholds('5000,5'), (5000, 5, 10))
        self.assertEqual(api._gc_thresholds('5000, 5, 7'), (5000, 5, 7))
        self.assertEqual(api._gc_thresholds('100,1000,10000'), (100, 1000, 10000))
        self.assertEqual(api._gc_thresholds('10000000,1,1'), (10000000, 1, 1))

    def test_what_does_not_read_as_numbers_in_range_means_the_default(self):
        for v in ('many', '1,2,x', '50', '99', '99999999999', '10000001', '1,2,3,4', '-5', '5.5', ',', '5000;5;5', '0,0,0', '5000,0,5', '5000,5,10001', '5000,-1,5'):
            self.assertEqual(api._gc_thresholds(v), (20000, 10, 10), repr(v))

    def test_tune_gc_sets_what_it_returns(self):
        saved = gc.get_threshold()
        self.addCleanup(lambda: gc.set_threshold(*saved))
        self.assertEqual(api.tune_gc({'RP_GC_THRESHOLD': '12345,7,9'}), (12345, 7, 9))
        self.assertEqual(gc.get_threshold()[0], 12345)
        self.assertEqual(api.tune_gc({}), (20000, 10, 10))
        self.assertEqual(gc.get_threshold()[0], 20000)
        gc.set_threshold(*saved)
        self.assertIsNone(api.tune_gc({'RP_GC_THRESHOLD': 'off'}))
        self.assertEqual(gc.get_threshold(), saved, 'off must leave what was set')


class TestTheServersApplyIt(unittest.TestCase):

    def test_importing_api_changes_nothing(self):
        self.assertEqual(int(_child('import gc, api; print(gc.get_threshold()[0])')), _plain())

    def test_importing_wsgi_sets_the_default(self):
        self.assertEqual(int(_child('import gc, wsgi; print(gc.get_threshold()[0])')), 20000)

    def test_the_variable_is_read_when_wsgi_is_imported(self):
        self.assertEqual(int(_child('import gc, wsgi; print(gc.get_threshold()[0])', RP_GC_THRESHOLD='5000,5,5')), 5000)
        self.assertEqual(int(_child('import gc, wsgi; print(gc.get_threshold()[0])', RP_GC_THRESHOLD='off')), _plain())

    def test_the_scheduler_calls_it_before_its_loop(self):
        tree = ast.parse((_CGI / 'scheduler.py').read_text())
        main = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == 'main')
        calls = [c for c in ast.walk(main) if isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr == 'tune_gc']
        first_loop = min(n.lineno for n in ast.walk(main) if isinstance(n, ast.While))
        self.assertTrue(calls, 'scheduler.main() does not call api.tune_gc()')
        self.assertLess(calls[0].lineno, first_loop, 'tune_gc() must run before the loop')

    def test_wsgi_calls_it_at_import_and_not_in_a_function(self):
        tree = ast.parse((_CGI / 'wsgi.py').read_text())
        top = [n for n in tree.body if isinstance(n, ast.Expr) and isinstance(n.value, ast.Call) and isinstance(n.value.func, ast.Attribute) and n.value.func.attr == 'tune_gc']
        self.assertEqual(len(top), 1, 'wsgi.py must call api.tune_gc() once at module level')


class TestARaisedThresholdStillCollects(unittest.TestCase):

    def test_cycles_that_nothing_refers_to_are_freed_by_the_collector_alone(self):
        code = '''
import gc, wsgi
freed = [0]

class Node:
    def __del__(self):
        freed[0] += 1

n = 400000
for _ in range(n):
    a = Node(); b = Node()
    a.other = b; b.other = a          # a cycle that only the collector can free
a = b = None
print(gc.get_threshold()[0], freed[0], n * 2)
'''
        out = _child(code).split()
        threshold, freed, made = int(out[0]), int(out[1]), int(out[2])
        self.assertEqual(threshold, 20000)
        self.assertGreaterEqual(freed, made * 0.9, 'the collector freed %d of %d objects that were in cycles: a raised threshold must still collect' % (freed, made))


if __name__ == '__main__':
    unittest.main()
