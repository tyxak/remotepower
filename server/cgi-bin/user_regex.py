"""RemotePower: look for a pattern a person typed in many lines of text, with a limit on what it may cost (pure; standard library only).

A regular expression that comes from a request can take as long as it likes. Python's engine cannot be interrupted from another thread, a thread that is inside it holds
a worker of the server until it ends, and gunicorn kills the whole worker after its timeout, with every other request that worker was serving. The log search is open to every
signed-in account and takes a pattern of up to 128 characters, so `(a|aa)+$` or a row of wildcards was enough for one account to keep the application down: a line of 45
characters costs minutes, and a pattern that is checked for a nested quantifier at the door (the check for the log rules) lets alternation and plain repetition through.

A pattern of plain characters cannot do that, and is run here. Any other pattern is run in a child process that has the lines on its input, a limit on the CPU time it may use
(`RLIMIT_CPU`), a limit on its memory, and a deadline on the wall clock that ends it whatever it is doing. A pattern that does not finish in time is an answer of its own
(`TooSlow`), so the caller tells the person to write a simpler one. The child runs under `-I -S`: no site directory, no environment, nothing of the server imported.

The same function serves the log search, the log export and the log search of the AI triage, which are the places where a pattern comes from a request or from a model.

A pattern that an administrator saves is another case. It is run in the server, on every line a host submits and on every page a monitor fetches, so it cannot go to a child each
time. `saved` refuses it at the save when its shape is one that the engine takes exponential or high-degree polynomial time on: a repeat inside a repeat whose parts can split the
same text two ways (`(a+)+`, `(\\w+\\s?)+`), three overlapping wildcards in a row (`.*.*.*`), and, by running it once in a child on crafted text, an alternation that two readings
of one text fit (`(a|aa)+$`). `compiled` is what the places that run a saved pattern call: it compiles the pattern, leaves out one whose shape fails the same check (a pattern saved
before the check existed), and remembers the answer. `found_in` is for a long text (a page): a text over a thousand characters is searched in the child, because a pattern that the
shape check let through still takes time that grows with the text.
"""
import functools
import json
import logging
import re
import subprocess
import sys

try:                                    # the parser the engine itself uses; its module was renamed in Python 3.11
    from re import _constants as _sc
    from re import _parser as _sp
except ImportError:                     # pragma: no cover
    import sre_constants as _sc
    import sre_parse as _sp

log = logging.getLogger('remotepower.user_regex')

# CPU seconds a pattern may use for one search, and the wall-clock seconds after which the child is ended whatever it is doing (a loaded machine gives it less CPU than wall).
CPU_SECONDS = 2
WALL_SECONDS = 8
# address space of the child, in bytes: the lines and the pattern fit, and a pattern that builds a huge state does not take the machine's memory
MEMORY_BYTES = 1 << 30
# lines handed to one search at most: the newest part of a very large buffer is what a person is looking for
MAX_LINES = 200_000
MAX_PATTERN = 128

# a pattern with none of these characters is a plain text: the engine matches it in a time that grows with the line and nothing else
_META = re.compile(r'[\\.^$*+?{}\[\]|()]')

_CHILD = r'''
import json, re, resource, sys
cpu, mem = int(sys.argv[1]), int(sys.argv[2])
resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
try:
    resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
except (ValueError, OSError):
    pass
job = json.loads(sys.stdin.buffer.read())
rx = re.compile(job['pattern'], job['flags'])
found = []
for i, line in enumerate(job['lines']):
    if rx.search(line):
        found.append(i)
        if len(found) >= job['limit']:
            break
sys.stdout.write(json.dumps(found))
'''


class PatternError(ValueError):
    """The text is not a regular expression; the message is the engine's."""


class TooSlow(RuntimeError):
    """The pattern did not finish on these lines within its allowance."""


def is_plain(pattern):
    """Whether the pattern has no character that means anything to the engine."""
    return isinstance(pattern, str) and _META.search(pattern) is None


def check(pattern, flags=re.IGNORECASE, max_pattern=MAX_PATTERN):
    """Raise PatternError when the text is not a regular expression. The compile runs here, in the server, and is cheap: it does not match anything."""
    if not isinstance(pattern, str) or not pattern or len(pattern) > max_pattern:
        raise PatternError('the pattern is empty or longer than %d characters' % max_pattern)
    try:
        re.compile(pattern, flags)
    except re.error as e:
        raise PatternError(str(e)) from None
    except (RecursionError, OverflowError, MemoryError, ValueError) as e:
        raise PatternError('the pattern is too complex (%s)' % type(e).__name__) from None


def matching(pattern, lines, limit=None, flags=re.IGNORECASE, cpu=None, wall=None, max_pattern=MAX_PATTERN):
    """The positions in `lines` (text) of the first `limit` lines that contain a match, in order.

    Raises PatternError for text that is not a pattern and TooSlow for a pattern that used up its allowance (`cpu` CPU seconds, `wall` seconds on the clock)."""
    check(pattern, flags, max_pattern)
    lines = list(lines)[:MAX_LINES]
    limit = len(lines) if limit is None else max(0, int(limit))
    if not lines or limit == 0:
        return []
    if is_plain(pattern):
        rx = re.compile(pattern, flags)
        found = []
        for i, line in enumerate(lines):
            if rx.search(line):
                found.append(i)
                if len(found) >= limit:
                    break
        return found
    cpu = CPU_SECONDS if cpu is None else cpu
    wall = WALL_SECONDS if wall is None else wall
    job = json.dumps({'pattern': pattern, 'flags': int(flags), 'lines': [str(x) for x in lines], 'limit': limit}).encode('utf-8', 'surrogatepass')
    try:
        done = subprocess.run([sys.executable, '-I', '-S', '-c', _CHILD, str(int(cpu)), str(MEMORY_BYTES)], input=job, capture_output=True, timeout=wall, check=False)
    except subprocess.TimeoutExpired:
        raise TooSlow('the pattern took longer than %s seconds' % wall) from None
    except OSError as e:
        # no interpreter to start (an embedded one has no path of its own): the pattern is not run in this process instead, and the caller says it could not be done
        log.warning('user_regex: the search process could not be started: %s', e)
        raise TooSlow('the search could not be started') from None
    if done.returncode != 0:
        # a signal (SIGXCPU or SIGKILL from the limits, or the memory limit) is a pattern that went over; anything else is not this module's to explain
        raise TooSlow('the pattern went over its allowance') from None
    try:
        found = json.loads(done.stdout.decode('utf-8'))
    except ValueError:
        raise TooSlow('the pattern did not answer') from None
    return [i for i in found if isinstance(i, int) and 0 <= i < len(lines)][:limit]


# ── a pattern that an administrator saves, run later in this process on text that a host or a remote server sends ──────────────────────────────────────

# The one sentence a person is given when a pattern is refused for its shape. It is a server message, so the dictionary of the page holds it in the six languages.
RISKY = 'the pattern is a ReDoS risk, it can take far too long on some text: avoid a repeat inside a repeat, three wildcards in a row and an alternation that fits one text in two ways, and write a simpler one'

NESTED = 'a repeat inside a repeat'
WILDCARDS = 'wildcards in a row'
ALTERNATION = 'it did not finish on crafted text'
COMPLEX = 'the pattern is too complex to check'

_WIDE = 32              # a repeat that may take 32 more items than its minimum counts as unbounded in the checks below
_MANY = 3               # a repeat that can go round this often is a loop for the check of a repeat inside a repeat
_RUN = 3                # overlapping unbounded repeats in a row: three cost n to the fourth power on a line of n characters, because the search starts at every position
_MAX_NODES = 600        # parts of one pattern that the check will look at
_MAX_SAVED = 512        # characters of a saved pattern that the check will take (the places that save one cut it at 128 to 256 first)
_INLINE_CHARS = 1024    # a text this long or shorter is searched in this process (a log line is cut at 1,024 characters)
_PROBE_CHARS = 1000     # length of the crafted texts of the probe
_PROBE_TEXTS = 24       # how many of them
_PROBE_CPU = 3          # CPU seconds the probe may use in all, and the seconds on the clock after which it is ended
_PROBE_WALL = 8
_PREFERRED = 'aA0 x.-_,:/'      # the characters the probe prefers when it needs one from a set

_LOOPS = (_sc.MAX_REPEAT, _sc.MIN_REPEAT)
_POSSESSIVE = getattr(_sc, 'POSSESSIVE_REPEAT', None)       # absent before Python 3.11
_ATOMIC = getattr(_sc, 'ATOMIC_GROUP', None)
# what the log rules were screened with before the parse was read: a group with an unbounded repeat inside, itself repeated without a bound
_LEGACY = re.compile(r'\([^()]*[+*][^()]*\)\s*(?:[+*]|\{\d*,\})')

_PROBE_CHILD = r'''
import json, re, resource, sys
cpu, mem = int(sys.argv[1]), int(sys.argv[2])
resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
try:
    resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
except (ValueError, OSError):
    pass
job = json.loads(sys.stdin.buffer.read())
rx = re.compile(job['pattern'], job['flags'])
for text in job['texts']:
    rx.search(text)
sys.stdout.write('done')
'''


class Risky(PatternError):
    """The text is a regular expression, and has a shape that the engine takes far too long on for some text. `why` names the shape; the message is the sentence for a person."""

    def __init__(self, why):
        super().__init__(RISKY)
        self.why = why


class _Shape:
    """What the engine's own parse of a pattern says about it: which characters can start each part, and where one text can be read in two ways inside a repeat."""

    def __init__(self, pattern, flags):
        self.tree = _sp.parse(pattern, flags)
        state_flags = self.tree.state.flags
        self.icase = bool(state_flags & re.IGNORECASE)
        self.ascii = bool(state_flags & re.ASCII)
        # the characters that sets are compared on: Latin-1, one of each kind of character beyond it (a letter, a digit, a space, an ideograph) and every character the pattern names
        self.codes = set(range(256)) | {0x100, 0x3A9, 0x663, 0x2003, 0x4E2D}
        self.nodes = 0
        self._collect(self.tree.data)
        self.everything = frozenset(self.codes)
        self.bodies = []                # the body of every repeat that can go round, for the probe
        self._sets = {}
        self._firsts = {}

    def walk(self):
        self._walk(self.tree.data, frozenset(), False)

    # ── the characters ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

    def _collect(self, seq):
        for op, av in seq:
            self.nodes += 1
            if self.nodes > _MAX_NODES:
                raise Risky(COMPLEX)
            if op == _sc.LITERAL or op == _sc.NOT_LITERAL:
                self.codes.add(av)
            elif op == _sc.IN:
                for o, a in av:
                    if o == _sc.LITERAL:
                        self.codes.add(a)
                    elif o == _sc.RANGE:
                        self.codes.update((a[0], a[1]))
            elif op == _sc.SUBPATTERN:
                self._collect(av[-1])
            elif op == _sc.BRANCH:
                for alt in av[1]:
                    self._collect(alt)
            elif op in _LOOPS or op == _POSSESSIVE:
                self._collect(av[2])
            elif op == _ATOMIC:
                self._collect(av)
            elif op in (_sc.ASSERT, _sc.ASSERT_NOT):
                self._collect(av[1])
            elif op == _sc.GROUPREF_EXISTS:
                self._collect(av[1])
                self._collect(av[2] or [])

    def _same(self, a, b):
        if a == b:
            return True
        if not self.icase:
            return False
        x, y = chr(a), chr(b)
        return x.lower() == y.lower() or x.upper() == y.upper()

    def _category(self, category, code):
        name = getattr(category, 'name', str(category))
        ch = chr(code)
        if 'DIGIT' in name:
            hit = '0' <= ch <= '9' if self.ascii else ch.isdecimal()
        elif 'SPACE' in name:
            hit = ch in ' \t\n\r\f\v' if self.ascii else ch.isspace()
        elif 'WORD' in name:
            hit = ch == '_' or ('0' <= ch <= '9' or 'a' <= ch <= 'z' or 'A' <= ch <= 'Z' if self.ascii else ch.isalnum())
        elif 'LINEBREAK' in name:
            hit = ch == '\n'
        else:
            return True                 # a category that this check does not know: it matches anything
        return not hit if 'NOT' in name else hit

    def _in(self, items, code):
        negate = any(op == _sc.NEGATE for op, _ in items)
        hit = False
        for op, av in items:
            if op == _sc.LITERAL:
                hit = self._same(av, code)
            elif op == _sc.RANGE:
                hit = av[0] <= code <= av[1]
                if not hit and self.icase:
                    hit = any(len(f) == 1 and av[0] <= ord(f) <= av[1] for f in (chr(code).lower(), chr(code).upper()))
            elif op == _sc.CATEGORY:
                hit = self._category(av, code)
            if hit:
                break
        return hit != negate

    def _set(self, op, av):
        key = (int(op), repr(av))
        got = self._sets.get(key)
        if got is None:
            if op == _sc.LITERAL:
                got = frozenset(c for c in self.codes if self._same(av, c))
            elif op == _sc.NOT_LITERAL:
                got = frozenset(c for c in self.codes if not self._same(av, c))
            elif op == _sc.ANY:
                got = self.everything
            else:
                got = frozenset(c for c in self.codes if self._in(av, c))
            self._sets[key] = got
        return got

    # ── what can start a part of the pattern ──────────────────────────────────────────────────────────────────────────────────────────────────────

    def _first(self, seq):
        """(the characters that can start a non-empty match of the sequence, whether the sequence can match the empty text)"""
        chars = set()
        for node in seq:
            c, empty = self._first_node(node)
            chars |= c
            if not empty:
                return frozenset(chars), False
        return frozenset(chars), True

    def _first_node(self, node):
        key = id(node)
        got = self._firsts.get(key)
        if got is None:
            got = self._firsts[key] = self._first_of(node)
        return got

    def _first_of(self, node):
        op, av = node
        if op in (_sc.LITERAL, _sc.NOT_LITERAL, _sc.ANY, _sc.IN):
            return self._set(op, av), False
        if op == _sc.SUBPATTERN:
            return self._first(av[-1])
        if op == _ATOMIC:
            return self._first(av)
        if op == _sc.BRANCH:
            chars, empty = set(), False
            for alt in av[1]:
                c, e = self._first(alt)
                chars |= c
                empty = empty or e
            return frozenset(chars), empty
        if op in _LOOPS or op == _POSSESSIVE:
            c, e = self._first(av[2])
            return c, av[0] == 0 or e
        if op in (_sc.AT, _sc.ASSERT, _sc.ASSERT_NOT):
            return frozenset(), True
        return self.everything, True    # a back-reference or a condition: anything, and possibly nothing

    @staticmethod
    def _wide(node):
        op, av = node
        return op in _LOOPS and (av[1] == _sc.MAXREPEAT or av[1] - av[0] >= _WIDE)

    def _flat(self, seq):
        """The nodes of a sequence with the groups opened (a group that is not repeated is no obstacle between two wildcards)."""
        for node in seq:
            if node[0] == _sc.SUBPATTERN:
                yield from self._flat(node[1][-1])
            else:
                yield node

    # ── the two shapes ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

    def _walk(self, seq, follow, loop):
        """Look at a sequence. `follow` is what can come right after it, and `loop` whether it sits in a repeat that can go round at least three times."""
        tails = [frozenset()] * len(seq)
        after = frozenset(follow)
        for i in range(len(seq) - 1, -1, -1):
            tails[i] = after
            chars, empty = self._first_node(seq[i])
            after = (after | chars) if empty else chars
        # unbounded repeats next to each other, with nothing between them that has to consume a character: where the end of one can slide into the next (they share characters)
        # the engine tries every split, so each such pair adds a power. A repeat that has to take at least one character and shares none with what came before pins the boundary
        run = []
        for node in self._flat(seq):
            if self._wide(node):
                chars, _ = self._first(node[1][2])
                degree = 1
                for c, d, mandatory in reversed(run):
                    if c & chars:
                        degree = max(degree, d + 1)
                    if mandatory:
                        break
                run.append((chars, degree, node[1][0] >= 1))
                if degree >= _RUN:
                    raise Risky(WILDCARDS)
            elif not self._first_node(node)[1]:
                run = []
        for i, node in enumerate(seq):
            self._visit(node, tails[i], loop)

    def _visit(self, node, after, loop):
        op, av = node
        if op in _LOOPS:
            lo, hi, body = av
            chars, _ = self._first(body)
            # an unbounded repeat inside one that goes round: when what follows it (the rest of the round, the next round or the end of the loop) can start with a character that
            # the repeat itself takes, the same text splits between the two in many ways, and a failure later makes the engine try them all
            if loop and self._wide(node) and chars & after:
                raise Risky(NESTED)
            if hi > 1:
                self.bodies.append(body)
            self._walk(body, (chars | after) if hi > 1 else after, loop or hi >= _MANY)
        elif op == _POSSESSIVE:
            self._walk(av[2], after, False)             # the engine never goes back into it
        elif op == _sc.SUBPATTERN:
            self._walk(av[-1], after, loop)
        elif op == _ATOMIC:
            self._walk(av, after, False)
        elif op == _sc.BRANCH:
            for alt in av[1]:
                self._walk(alt, after, loop)
        elif op in (_sc.ASSERT, _sc.ASSERT_NOT):
            self._walk(av[1], self.everything, False)
        elif op == _sc.GROUPREF_EXISTS:
            for branch in (av[1], av[2] or []):
                self._walk(branch, after, loop)

    # ── texts for the probe ───────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

    def _leaves(self, seq):
        for node in seq:
            op, av = node
            if op in (_sc.LITERAL, _sc.NOT_LITERAL, _sc.ANY, _sc.IN):
                yield node
            elif op == _sc.SUBPATTERN:
                yield from self._leaves(av[-1])
            elif op == _sc.BRANCH:
                for alt in av[1]:
                    yield from self._leaves(alt)
            elif op in _LOOPS or op == _POSSESSIVE:
                yield from self._leaves(av[2])
            elif op == _ATOMIC:
                yield from self._leaves(av)

    def _char(self, chars):
        for c in _PREFERRED:
            if ord(c) in chars:
                return c
        printable = sorted(c for c in chars if 32 < c < 127)
        return chr(printable[0] if printable else (min(chars) if chars else 97))

    def sample(self, seq, pick=0):
        """A short text that the sequence matches, taking alternative number `pick` (modulo how many there are) at every alternation."""
        out = []
        for op, av in seq:
            if op == _sc.LITERAL:
                out.append(chr(av))
            elif op in (_sc.NOT_LITERAL, _sc.ANY, _sc.IN):
                out.append(self._char(self._set(op, av)))
            elif op == _sc.SUBPATTERN:
                out.append(self.sample(av[-1], pick))
            elif op == _ATOMIC:
                out.append(self.sample(av, pick))
            elif op == _sc.BRANCH:
                out.append(self.sample(av[1][pick % len(av[1])], pick))
            elif op in _LOOPS or op == _POSSESSIVE:
                out.append(self.sample(av[2], pick) * max(1, min(av[0], 3)))
            elif op == _sc.GROUPREF_EXISTS:
                out.append(self.sample(av[1], pick))
        return ''.join(out)[:200]

    def corpus(self):
        """Crafted texts for the pattern: each repeated part of it, written out over and over, with a character at the end that nothing matches, so that the search fails and the
        engine has to try every way it has to read the text; and runs of each character the pattern names."""
        texts, seen = [], set()

        def add(text):
            if text and text not in seen and len(texts) < _PROBE_TEXTS:
                seen.add(text)
                texts.append(text)

        tail = '\x01'
        units = []
        for pick in (0, 1, 2):
            units.append(self.sample(self.tree.data, pick))
            units.extend(self.sample(body, pick) for body in self.bodies[:8])
        for unit in units:
            if unit:
                add(unit * max(1, _PROBE_CHARS // len(unit)) + tail)
        chars = []
        for op, av in self._leaves(self.tree.data):
            c = chr(av) if op == _sc.LITERAL else self._char(self._set(op, av))
            if c not in chars:
                chars.append(c)
        chars = chars[:6]
        for c in chars:
            add(c * _PROBE_CHARS + tail)
        for a, b in zip(chars, chars[1:3]):
            add((a + b) * (_PROBE_CHARS // 2) + tail)
        return texts


_GENERIC_TEXTS = ['a' * _PROBE_CHARS + '\x01', ' ' * _PROBE_CHARS + '\x01', '0' * _PROBE_CHARS + '\x01', ('a ' * (_PROBE_CHARS // 2)) + '\x01']


def _analyse(pattern, flags):
    """The check of the shape: the parse of the pattern, read. None when the parse could not be read (the old screen has been applied instead)."""
    try:
        shape = _Shape(pattern, flags)
        shape.walk()
        return shape
    except PatternError:
        raise
    except re.error as e:
        raise PatternError(str(e)) from None
    except RecursionError:
        raise Risky(COMPLEX) from None
    except Exception as e:      # the inside of the parser is not a public interface: if it has changed, the screen the log rules had is what is left
        log.warning('user_regex: the parse could not be read (%s), the old screen is used', type(e).__name__)
        if _LEGACY.search(pattern):
            raise Risky(NESTED) from None
        return None


def screen(pattern, flags=0):
    """Raise PatternError for text that is not a regular expression and Risky for one with a shape that the engine takes far too long on. It reads the parse and matches nothing."""
    check(pattern, flags, _MAX_SAVED)
    _analyse(pattern, flags)


def probe(pattern, flags=0, shape=None):
    """Run the pattern once over crafted text in a child process that has a limit on the CPU time and the memory it may use, and raise Risky when it does not finish."""
    texts = shape.corpus() if shape is not None else _GENERIC_TEXTS
    if not texts:
        return
    job = json.dumps({'pattern': pattern, 'flags': int(flags), 'texts': texts}).encode('utf-8', 'surrogatepass')
    try:
        done = subprocess.run([sys.executable, '-I', '-S', '-c', _PROBE_CHILD, str(_PROBE_CPU), str(MEMORY_BYTES)], input=job, capture_output=True, timeout=_PROBE_WALL, check=False)
    except subprocess.TimeoutExpired:
        raise Risky(ALTERNATION) from None
    except OSError as e:
        log.warning('user_regex: the probe could not be started (%s): the shape check stands alone', e)
        return
    if done.returncode != 0 or done.stdout != b'done':
        raise Risky(ALTERNATION)


def saved(pattern, flags=0):
    """What an administrator's pattern has to pass to be saved: a regular expression (PatternError), a shape that the engine does not take far too long on (Risky), and, for a pattern
    of more than plain characters, one run over crafted text in a child process (Risky)."""
    check(pattern, flags, _MAX_SAVED)
    shape = _analyse(pattern, flags)
    if not is_plain(pattern):
        probe(pattern, flags, shape)


@functools.lru_cache(maxsize=1024)
def _compiled(pattern, flags):
    try:
        screen(pattern, flags)
        return re.compile(pattern, flags)
    except Risky as e:
        log.warning('user_regex: a saved pattern is left out, it has %s: %r', e.why, pattern[:80])
    except PatternError:
        pass
    return None


def compiled(pattern, flags=0):
    """The compiled pattern, or None when the text is not a pattern or has a shape that fails the check (a pattern saved before the check existed). The answer is remembered."""
    return _compiled(pattern, flags) if isinstance(pattern, str) else None


def found_in(pattern, text, flags=0):
    """Whether the pattern matches somewhere in the text. A short text is searched here; a long one (a page that a monitor fetched) in the child process with its limits.
    Raises PatternError for text that is not a pattern, Risky for one with a shape that fails the check, and TooSlow for a pattern that did not finish."""
    if len(text) <= _INLINE_CHARS:
        rx = compiled(pattern, flags)
        if rx is None:
            screen(pattern, flags)              # says why: PatternError (not a pattern) or Risky (a shape the engine can take far too long on)
            raise PatternError('the pattern cannot be used')
        return rx.search(text) is not None
    return bool(matching(pattern, [text], 1, flags, max_pattern=_MAX_SAVED))


_EXTRACT_CHILD = r'''
import json, re, resource, sys
cpu, mem = int(sys.argv[1]), int(sys.argv[2])
resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
try:
    resource.setrlimit(resource.RLIMIT_AS, (mem, mem))
except (ValueError, OSError):
    pass
job = json.loads(sys.stdin.buffer.read())
mo = re.compile(job['pattern'], job['flags']).search(job['text'])
sys.stdout.write(json.dumps(None if mo is None else mo.group(mo.lastindex or 0)))
'''


def extract(pattern, text, flags=0):
    """The text that the pattern matches in `text` (its last group when it has one), or None. The same rules as `found_in`: a short text is searched here, a long one in the child process."""
    if len(text) <= _INLINE_CHARS:
        rx = compiled(pattern, flags)
        if rx is None:
            screen(pattern, flags)
            raise PatternError('the pattern cannot be used')
        mo = rx.search(text)
        return None if mo is None else mo.group(mo.lastindex or 0)
    check(pattern, flags, _MAX_SAVED)
    job = json.dumps({'pattern': pattern, 'flags': int(flags), 'text': text}).encode('utf-8', 'surrogatepass')
    try:
        done = subprocess.run([sys.executable, '-I', '-S', '-c', _EXTRACT_CHILD, str(CPU_SECONDS), str(MEMORY_BYTES)], input=job, capture_output=True, timeout=WALL_SECONDS, check=False)
    except subprocess.TimeoutExpired:
        raise TooSlow('the pattern took longer than %s seconds' % WALL_SECONDS) from None
    except OSError as e:
        log.warning('user_regex: the search process could not be started: %s', e)
        raise TooSlow('the search could not be started') from None
    if done.returncode != 0:
        raise TooSlow('the pattern went over its allowance')
    try:
        found = json.loads(done.stdout.decode('utf-8'))
    except ValueError:
        raise TooSlow('the pattern did not answer') from None
    return found if isinstance(found, str) else None
