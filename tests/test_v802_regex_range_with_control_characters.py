#!/usr/bin/env python3
"""8.0.2: no regular expression of the shipped Python spells a character range with real control characters.

`report_formats.py` held `re.compile("[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\ud800-\\udfff...]")` in a normal string. Python turns each escape into the character itself before `re` sees the
pattern, so the range runs between two control characters, and CodeQL (py/overly-large-range) reports a range written that way. The same set written as escapes in a raw string is not
reported (measured on the CodeQL 2.27.4 the production scan uses: the three normal-string spellings were reported, the three raw spellings were not), and `re` matches the same
2,079 code points either way. This test reads every pattern of the code that CodeQL scans and refuses a hyphen that is followed by a control character: that is the shape of the
range. It runs on the syntax tree, so a comment or a docstring that quotes the pattern is not counted.

A control: the check must fail on the old line and pass on the raw spelling of it, and the population must be large, or a check that read nothing would pass.
"""
import ast
import re
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# The `re` functions that take a pattern first. A pattern held in a variable and compiled later is found where the string is written: every string constant that holds a character class
# with a range is looked at if it is the first argument of one of these calls, or the value of a name whose own use is such a call (the second case is read by name below).
_RE_FUNCS = {'compile', 'search', 'match', 'fullmatch', 'sub', 'subn', 'split', 'findall', 'finditer'}

# A hyphen between two characters of a class whose second one is a control character: `[\x0e-\x1f]` as the string holds it after Python has read the escapes.
_CTRL_RANGE = re.compile(r'(?<!\\)-[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]')

# Code that CodeQL scans (.github/codeql/codeql-config.yml leaves out tests, docs, packaging/aur and the caches).
_SKIP_TOP = ('tests/', 'docs/', 'packaging/aur/', 'dist/', '.codeql-cache/', 'site/', 'design/')
# The programs that have no .py name; the Makefile lists them for ruff for the same reason.
_NO_EXTENSION = ('client/remotepower-agent', 'packaging/remotepower-wg-apply', 'server/remotepower-passwd', 'server/cgi-bin/remotepower-tls-check')


def tracked_python():
    out = subprocess.run(['git', 'ls-files'], cwd=ROOT, capture_output=True, text=True)
    names = [n for n in out.stdout.split('\n') if n] if out.returncode == 0 else []
    if not names:  # a tarball or the staged copy of `make dist`: read the tree
        names = [str(p.relative_to(ROOT)) for p in ROOT.rglob('*.py')]
        names += [n for n in _NO_EXTENSION if (ROOT / n).is_file()]
    return sorted(n for n in names if (n.endswith('.py') or n in _NO_EXTENSION) and not n.startswith(_SKIP_TOP) and (ROOT / n).is_file())


def _patterns(tree):
    """Every string constant that is, or names, a regular expression pattern in this tree: (line, text)."""
    found = []
    named = {}  # name -> (line, text) for `NAME = "..."` strings
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            for t in node.targets:
                if isinstance(t, ast.Name):
                    named[t.id] = (node.value.lineno, node.value.value)
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        f = node.func
        fname = f.attr if isinstance(f, ast.Attribute) else (f.id if isinstance(f, ast.Name) else '')
        if fname not in _RE_FUNCS:
            continue
        a = node.args[0]
        if isinstance(a, ast.Constant) and isinstance(a.value, str):
            found.append((a.lineno, a.value))
        elif isinstance(a, ast.Name) and a.id in named:
            found.append(named[a.id])
    return found


def offenders_in(source):
    return [(line, text) for line, text in _patterns(ast.parse(source)) if _CTRL_RANGE.search(text)]


class TestNoRangeOfControlCharacters(unittest.TestCase):
    def test_the_check_sees_the_old_line_and_not_the_raw_spelling(self):
        old = 'import re\n_X = re.compile("[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\ud800-\\udfff\\ufffe\\uffff]")\n'
        raw = 'import re\n_X = re.compile(r"[\\x00-\\x08\\x0b\\x0c\\x0e-\\x1f\\ud800-\\udfff\\ufffe\\uffff]")\n'
        self.assertEqual([n for n, _ in offenders_in(old)], [2], 'control: the spelling CodeQL reports must be found')
        self.assertEqual(offenders_in(raw), [], 'control: the same class as escapes in a raw string is not a finding')
        self.assertEqual(offenders_in('import re\nre.sub("[a-z-]+", "", s)\nre.compile("[\\t -~]")\n'), [], 'control: a hyphen that is a letter of the class is not a range')
        # a pattern held in a name and compiled in another statement is the same pattern
        held = 'import re\nP = "[\\x0e-\\x1f]"\nQ = re.compile(P)\n'
        self.assertEqual([n for n, _ in offenders_in(held)], [2])

    def test_the_two_spellings_match_the_same_characters(self):
        old = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff￾￿]")
        new = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff￾￿]")
        differ = [cp for cp in range(0x110000) if bool(old.match(chr(cp))) != bool(new.match(chr(cp)))]
        self.assertEqual(differ, [])
        self.assertEqual(sum(1 for cp in range(0x110000) if new.match(chr(cp))), 2079)

    def test_no_pattern_of_the_shipped_code_has_one(self):
        files = tracked_python()
        self.assertGreater(len(files), 100, 'the population is truncated')
        seen = 0
        bad = []
        for name in files:
            try:
                tree = ast.parse((ROOT / name).read_text(encoding='utf-8'))
            except SyntaxError:
                continue
            pats = _patterns(tree)
            seen += len(pats)
            bad += ['%s:%d %r' % (name, line, text[:60]) for line, text in pats if _CTRL_RANGE.search(text)]
        self.assertGreater(seen, 1000, 'fewer patterns were read than the code holds: the walk is broken')
        self.assertEqual(bad, [], 'a pattern spells a range between control characters; write it as escapes in a raw string (r"[\\x0e-\\x1f]"), which is the same set')


if __name__ == '__main__':
    unittest.main()
