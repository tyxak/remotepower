#!/usr/bin/env python3
"""8.0.2: the fixed English texts that the scripts hand to a dialog, a label, a placeholder or a text assignment are translated.

The older gates read markup (buttons, options, headers, labels, page subtitles), the first argument of `toast()`, and `message:` up to 140 characters that starts with a capital. A text
the scripts put on the screen in any other shape was read by nothing, and the rendered census cannot reach it when it sits behind a click (a confirm dialog of a row action, the undo
label of a delete, a card of the AI shortcuts). A scan of `app*.js` at 8.0.2 found 1,117 distinct fixed texts in these shapes and 58 of them had no entry (the 34 AI shortcut cards, 27
confirm sentences, 110 dialog titles and buttons, 79 undo and widget labels were found by earlier, narrower scans of the same idea; this one reads them all).

What it reads. The value after a sink is parsed, not matched by a regex over a line, so a text the script builds from several literals (`'a ' + 'b'`, across lines), a template literal
with no `${`, a double-quoted text and both branches of `cond ? 'A' : 'B'` are each one fixed text, and a value with a variable in it is not a fixed text and is left alone. The sinks are

  * a property of an object literal: title, message, confirmText, cancelText, okText, label, desc, hint, tip, text, description, input, placeholder, emptyMsg;
  * an assignment: `.textContent`, `.innerText`, `.title`, `.placeholder`;
  * `setAttribute('title' | 'placeholder' | 'aria-label', ...)`;
  * the first argument of `uiConfirm`, `uiPrompt` and `uiAlert`.

A text counts when it starts with a capital letter, a digit, a quote or one of a few symbols, has three letters in a row and holds no markup and no code. Each one must be translated: an
entry in DICT with the six languages (an entry that equals the English in one language, such as "Diagonal" in Spanish, is an entry), or a text the real engine changes through the
number or prefix templates, or a line of `KEPT_ENGLISH` with its reason (a product name, a command, the word a person types to confirm).

A message of two paragraphs is one text node with a newline in it. The engine looks the text up as it stands and then, when it has a newline, with every newline run read as one space, so the
key is written on one line and the translation carries its own "\\n\\n" (the confirm dialog shows a newline as a line break). Before that second lookup 14 such texts could never be
translated, whatever the dictionary held; the control below shows the engine without it.

Planted faults (run by hand, recorded here, each file put back byte for byte): with the entry of the first AI shortcut card deleted the main test names "Daily fleet briefing"; with the
second lookup cut out of the engine three tests fail (the main test names the 14 messages that have a paragraph break, the engine test sees English, the detector test finds nothing to cut);
a new `confirmText: 'Zzz brand new button'` appended to app-ai.js is named by the main test.
"""
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from i18n_engine import I18N_JS, LANGS, dict_rows, unchanged_by_engine  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
JS_DIR = ROOT / 'server' / 'html' / 'static' / 'js'
NODE = shutil.which('node')

# the texts that stay English, with the reason
KEPT_ENGLISH = {
    'ERROR': 'a log-level word the PIN box shows as data, the way the log pages do',
    'ClientID': 'the field name of an OAuth provider, written as the provider writes it',
    "Get-Service | Where-Object Status -eq 'Stopped'": 'a PowerShell line the person copies and runs',
    'Compose down': 'the name of a docker compose command, shown on the button that runs it',
    'OPNsense': 'a product name',
    'RouterOS (MikroTik)': 'a product name',
    'Synology (DSM)': 'a product name',
    'RESTORE': 'the word a person types to confirm a restore; the server compares it',
}

PROP = re.compile(r"""(?<![\w.$])(?:title|message|confirmText|cancelText|okText|label|desc|hint|tip|text|description|input|placeholder|emptyMsg)\s*:\s*""")
ASSIGN = re.compile(r"""\.(?:textContent|innerText|title|placeholder)\s*=(?!=)\s*""")
SETATTR = re.compile(r"""setAttribute\(\s*['"](?:title|placeholder|aria-label)['"]\s*,\s*""")
CALL = re.compile(r"""(?<![\w.$])(?:uiConfirm|uiPrompt|uiAlert)\(\s*""")
SINKS = (('property', PROP), ('assignment', ASSIGN), ('setAttribute', SETATTR), ('call', CALL))

_ESC = {'n': '\n', 't': ' ', 'r': ' ', '\\': '\\', "'": "'", '"': '"', '`': '`', '$': '$'}


def _read_literal(src, i):
    """(text, end) of the string literal that starts at i; None for anything else, a template literal with `${` included."""
    q = src[i] if i < len(src) else ''
    if q not in '\'"`':
        return None
    j, buf = i + 1, []
    while j < len(src) and src[j] != q:
        c = src[j]
        if c == '\\' and j + 1 < len(src):
            buf.append(_ESC.get(src[j + 1], src[j + 1]))
            j += 2
            continue
        if c == '\n' and q != '`':
            return None
        if q == '`' and c == '$' and src.startswith('${', j):
            return None
        buf.append(c)
        j += 1
    if j >= len(src):
        return None
    return ''.join(buf), j + 1


def _skip_ws(src, i):
    while i < len(src):
        if src[i] in ' \t\r\n':
            i += 1
        elif src.startswith('//', i):
            k = src.find('\n', i)
            i = len(src) if k < 0 else k
        elif src.startswith('/*', i):
            k = src.find('*/', i)
            i = len(src) if k < 0 else k + 2
        else:
            break
    return i


def _read_value(src, i):
    """The fixed text of the expression at i (literals joined by +), or None when anything else is part of it."""
    parts = []
    while True:
        i = _skip_ws(src, i)
        lit = _read_literal(src, i)
        if lit is None:
            return None
        parts.append(lit[0])
        i = _skip_ws(src, lit[1])
        if src.startswith('+', i) and not src.startswith('++', i) and not src.startswith('+=', i):
            i += 1
            continue
        if i >= len(src) or src[i] in ',;)}]\n':
            return ''.join(parts)
        return None


def _read_ternary(src, i):
    """Both branches of `cond ? 'A' : 'B'` when the expression at i is such a ternary of two literals; else []."""
    k, depth = i, 0
    while k < len(src) and k < i + 160:
        c = src[k]
        if c in '([{':
            depth += 1
        elif c in ')]}':
            if depth == 0:
                return []
            depth -= 1
        elif c == '?' and depth == 0 and not src.startswith('?.', k) and not src.startswith('??', k):
            first = _read_literal(src, _skip_ws(src, k + 1))
            if first is None:
                return []
            e = _skip_ws(src, first[1])
            if not src.startswith(':', e):
                return []
            second = _read_value(src, e + 1)
            return [t for t in (first[0], second) if t]
        elif c in ';\n' and depth == 0:
            return []
        k += 1
    return []


def _prose(text):
    """The text as the node holds it (newlines kept), or None when it is not something a person reads."""
    import html as _html
    raw = _html.unescape(text).strip()
    flat = re.sub(r'\s+', ' ', raw)
    if len(flat) < 3 or not re.search(r'[A-Za-z]{3}', flat):
        return None
    if '<' in flat or '${' in flat or re.search(r'[{}=;]|=>|\\', flat):
        return None
    if re.fullmatch(r'[a-z0-9_./:#\-\[\]]+', flat):
        return None
    if not re.match('[A-Z0-9"\u201c(\u2026\u2713\u2717]', flat):
        return None
    return raw


def fixed_texts(sources):
    """{text: (file, line, sink)} for every fixed text the sources hand to one of the sinks."""
    found = {}
    for name, src in sources:
        for sink, rx in SINKS:
            for m in rx.finditer(src):
                value = _read_value(src, m.end())
                texts = [value] if value is not None else _read_ternary(src, m.end())
                for t in texts:
                    t = _prose(t)
                    if t is not None and t not in found:
                        found[t] = (name, src.count('\n', 0, m.start()) + 1, sink)
    return found


def _one_line(text):
    return re.sub(r'\s*\n\s*', ' ', text)


def untranslated(texts, rows, kept=()):
    """The texts that no dictionary entry with the six languages and no engine template turns into the language of the person."""
    # a text with a newline is not settled by an entry: the engine's second lookup has to find it, so the real engine decides those
    todo = sorted(t for t in texts if t not in kept and ('\n' in t or not set(LANGS) <= rows.get(t, set())))
    if not todo:
        return []
    left = unchanged_by_engine(todo)
    if left is None:                                       # no node: the dictionary alone decides
        return todo
    still = set()
    for lang_list in left.values():
        still |= set(lang_list)
    return [t for t in todo if t in still]


_TRANSLATE_RUN = r'''
const store = {};
global.localStorage = { getItem: k => (k in store ? store[k] : null), setItem: (k, v) => { store[k] = String(v); } };
const stub = () => ({ setAttribute(){}, getAttribute(){ return null; }, hasAttribute(){ return false; },
  querySelectorAll(){ return []; }, addEventListener(){}, appendChild(){}, dataset: {},
  classList: { contains(){ return false; } }, value: '', style: {} });
global.document = { readyState: 'complete', documentElement: stub(), body: null, createElement: stub,
  createTreeWalker: null, getElementById(){ return null; }, querySelectorAll(){ return []; }, addEventListener(){} };
global.window = global;
global.fetch = () => ({ catch(){} });
require(process.argv[2]);
const strings = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const out = {};
for (const lang of window.RPi18n.langs) {
  if (lang === 'en') continue;
  window.RPi18n.setLang(lang, false);
  out[lang] = strings.map(s => window.RPi18n.t(s));
}
console.log(JSON.stringify(out));
'''


def engine_says(strings, src_path=None):
    """{lang: [what RPi18n.t gives for each string]}: the lookup `translateTextNode` makes for a text node."""
    work = Path(tempfile.mkdtemp(prefix='rp-i18n-'))
    try:
        (work / 'run.js').write_text(_TRANSLATE_RUN, encoding='utf-8')
        r = subprocess.run([NODE, str(work / 'run.js'), str(src_path or I18N_JS)], input=json.dumps(list(strings)), capture_output=True, text=True, timeout=120)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    if r.returncode != 0:
        raise AssertionError('node could not load i18n.js: ' + r.stderr[-800:])
    return json.loads(r.stdout)


def sources():
    return [(p.name, p.read_text(encoding='utf-8')) for p in sorted(JS_DIR.glob('app*.js'))]


@unittest.skipUnless(NODE, 'node is not installed')
class TestScriptTextsAreTranslated(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.found = fixed_texts(sources())
        cls.rows = dict_rows()

    def test_the_scan_reads_the_four_sinks_and_the_literal_shapes(self):
        planted = (
            "uiConfirm({ title: 'Zzz plain title', message: 'Zzz first half ' + 'and second half', confirmText: `Zzz template`, cancelText: \"Zzz double quoted\" });\n"
            "el.textContent = 'Zzz assigned'; el.title = flag ? 'Zzz one branch' : 'Zzz other branch';\n"
            "el.setAttribute('aria-label', 'Zzz attribute'); uiPrompt('Zzz direct argument');\n"
            "const row = { label: 'Zzz label', desc: 'Zzz two\\n\\nparagraphs' };\n"
            "el.textContent = 'Zzz glued ' + name; el.textContent = `Zzz ${x} hole`; el.title = 'zzz lower case id'; el.title = x;\n")
        got = fixed_texts([('planted.js', planted)])
        self.assertEqual(sorted(got), sorted([
            'Zzz plain title', 'Zzz first half and second half', 'Zzz template', 'Zzz double quoted', 'Zzz assigned', 'Zzz one branch', 'Zzz other branch',
            'Zzz attribute', 'Zzz direct argument', 'Zzz label', 'Zzz two\n\nparagraphs']),
            'control: each literal shape is one fixed text; a text with a variable, a hole or a lower-case first letter is not')

    def test_the_population_is_not_empty(self):
        self.assertGreater(len(self.found), 900, 'the scripts hold about a thousand fixed texts in these shapes (%d)' % len(self.found))
        by_sink = {}
        for _text, (_f, _l, sink) in self.found.items():
            by_sink[sink] = by_sink.get(sink, 0) + 1
        for sink, _rx in SINKS:
            self.assertGreater(by_sink.get(sink, 0), 10, 'the %s sink found almost nothing: %r' % (sink, by_sink))
        for known in ('Daily fleet briefing', 'Delete client', 'Delete this ticket permanently?', 'Alert acknowledged', 'Pick a host first.'):
            self.assertIn(known, self.found, 'a text of the 8.0.2 tranche is in the scan: ' + known)

    def test_a_text_without_an_entry_is_named(self):
        rows = dict(self.rows)
        planted = {'Zzz brand new dialog title': ('x.js', 1, 'property'), 'Delete client': ('x.js', 2, 'property')}
        self.assertEqual(untranslated(planted, rows), ['Zzz brand new dialog title'], 'control: the planted text has no entry, the real one has')

    def test_every_fixed_text_is_translated_or_kept(self):
        missing = untranslated(self.found, self.rows, kept=KEPT_ENGLISH)
        self.assertEqual(missing, [], '%d fixed texts that the scripts show have no entry with all six languages (add one to DICT in i18n.js, or list the text in KEPT_ENGLISH '
                         'with the reason; a text with a newline is keyed with the newlines read as single spaces):\n%s' % (
                             len(missing), '\n'.join('  %s  [%s:%d]' % ((t[:110].replace('\n', ' '),) + self.found[t][:2]) for t in missing[:40])))

    def test_a_kept_text_is_still_in_the_scripts(self):
        gone = sorted(t for t in KEPT_ENGLISH if t not in self.found)
        self.assertEqual(gone, [], 'these texts are listed as kept in English but no script hands them to a sink any more: delete them from KEPT_ENGLISH')


@unittest.skipUnless(NODE, 'node is not installed')
class TestAMessageOfTwoParagraphs(unittest.TestCase):
    """The text node of a confirm message holds its blank line; the key is the one-line form."""

    TEXT = ('Run database maintenance now?\n\nThis purges records older than your retention limits (resolved alerts only — open alerts are kept) and compacts the database. '
            'Pruned data cannot be recovered.')

    @classmethod
    def setUpClass(cls):
        cls.found = fixed_texts(sources())

    def test_the_message_is_one_of_the_fixed_texts_with_a_newline(self):
        self.assertIn(self.TEXT, self.found, 'the scripts still pass this message with its blank line')
        with_newline = [t for t in self.found if '\n' in t]
        self.assertGreater(len(with_newline), 10, 'a dozen confirm messages have a paragraph break (%d)' % len(with_newline))

    def test_the_engine_translates_it_and_keeps_the_paragraph_break(self):
        said = engine_says([self.TEXT])
        for lang in LANGS:
            self.assertNotEqual(said[lang][0], self.TEXT, '%s: the message is translated' % lang)
            self.assertIn('\n\n', said[lang][0], '%s: the translation keeps the two paragraphs apart' % lang)
        self.assertIn(_one_line(self.TEXT), dict_rows(), 'the entry is keyed on one line')

    def test_the_detector_sees_an_engine_without_the_second_lookup(self):
        src = I18N_JS.read_text(encoding='utf-8')
        cut = re.sub(r"\n    if \(src\.indexOf\('\\n'\) >= 0\) \{.*?\n    \}", '', src, count=1, flags=re.S)
        self.assertNotEqual(cut, src, 'the second lookup was found in the engine and cut from the copy')
        self.assertNotIn("src.indexOf('\\n')", cut)
        work = Path(tempfile.mkdtemp(prefix='rp-i18n-old-'))
        try:
            old = work / 'i18n.js'
            old.write_text(cut, encoding='utf-8')
            said = engine_says([self.TEXT], src_path=old)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        for lang in LANGS:
            self.assertEqual(said[lang][0], self.TEXT, '%s: the engine without the second lookup leaves the message in English' % lang)


if __name__ == '__main__':
    unittest.main()
