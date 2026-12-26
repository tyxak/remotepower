"""A browser test may not wait on an async predicate with page.wait_for_function: Playwright tests the promise the function returns,
which is always true, so the test goes on after the first asking whatever the answer was. e2e_harness.wait_until asks until it is true."""
import ast
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent


def waits_on_a_promise(source):
    """(number of wait_for_function calls, line numbers of those whose predicate is written as an async function)."""
    calls, found = 0, []
    for node in ast.walk(ast.parse(source)):
        if not isinstance(node, ast.Call) or getattr(node.func, 'attr', None) != 'wait_for_function':
            continue
        calls += 1
        given = node.args[:1] or [k.value for k in node.keywords if k.arg == 'expression']
        first = given[0] if given else None
        while isinstance(first, ast.BinOp):         # a predicate put together with +
            first = first.left
        if isinstance(first, ast.JoinedStr) and first.values:
            first = first.values[0]
        if isinstance(first, ast.Constant) and isinstance(first.value, str) and first.value.lstrip().startswith('async'):
            found.append(node.lineno)
    return calls, sorted(found)


class TestNoWaitOnAPromise(unittest.TestCase):

    def test_no_browser_test_waits_on_an_async_predicate(self):
        calls, bad = 0, []
        for path in sorted(TESTS.glob('*.py')):
            source = path.read_text(encoding='utf-8')
            if 'wait_for_function' not in source:
                continue
            n, lines = waits_on_a_promise(source)
            calls += n
            bad += ['%s:%d' % (path.name, line) for line in lines]
        self.assertGreater(calls, 200, 'the scan saw hardly any waits: it is looking in the wrong place')
        self.assertEqual(bad, [], 'these go on after one asking, true or not: use e2e_harness.wait_until')

    def test_the_scan_finds_the_shapes_it_is_for(self):
        source = '''
page.wait_for_function("async () => await api('GET', '/x')")
page.wait_for_function(f"async () => {name}", timeout=1)
self.page.wait_for_function("async () => 1" + tail)
other.wait_for_function(expression="async () => 1")
page.wait_for_function("() => window.x")
page.evaluate("async () => 1")
'''
        self.assertEqual(waits_on_a_promise(source), (5, [2, 3, 4, 5]))


if __name__ == '__main__':
    unittest.main()
