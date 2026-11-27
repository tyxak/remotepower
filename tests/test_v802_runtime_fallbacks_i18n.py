#!/usr/bin/env python3
"""8.0.2: the texts a failed action falls back on are translated.

`tests/test_v430_i18n_gate.py` holds the toast, empty-state and confirm texts at zero, and its patterns stop at three shapes and at a capital first letter. Two shapes slipped past
them: the text a failure toast shows when the server sent no message of its own (`failToast(r, 'Failed to save')`, `toast(data.error || 'Invalid code', 'error')`), and a toast
that starts with a digit (`toast('2FA enabled!')`). A scan of the scripts at 8.0.2 found 118 of them with no dictionary entry: a person who chose German read English every time a save,
a queue or a delete failed without a reason, and again when two-factor was turned on. 109 have all six languages now.

The population is read from the scripts, any first character, and the rule is the gate's: an entry in DICT with all six languages, or the text is listed here as kept in English with
the reason. Nine texts are: the default messages of the log-rule form carry the `{device}` variable that the server reads, and become the text of an alert it writes.
"""

import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from i18n_engine import LANGS, dict_rows  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
HTML = ROOT / 'server' / 'html'

# the shapes the gate does not read: a failure toast's fallback, the `|| 'text', 'error'` form of a toast, any toast / empty state / confirm text whatever its first character
PATTERNS = (
    r"failToast\(\s*[^,()]*,\s*'([^'\\]{4,140})'",
    r"\|\|\s*'([^'\\]{4,100})'\s*,\s*'(?:error|success|info|warning)'",
    r"toast\(\s*'([^'\\]{4,140})'",
    r"toast\(\s*\"([^\"\\]{4,140})\"",
    r"emptyMsg:\s*'([^'\\]{4,140})'",
    r"message:\s*'([^'\\]{4,160})'",
)

# texts that stay English, with the reason
KEPT_ENGLISH = {
    '{device}: a member was added to Administrators. {sample0}': 'a log-rule default message: the {device} variable is read by the server and the text becomes an alert',
    '{device}: a program you watch for ended. {sample0}': 'a log-rule default message with the {device} variable',
    '{device}: a program you watch for was started. {sample0}': 'a log-rule default message with the {device} variable',
    '{device}: a scheduled task was created. {sample0}': 'a log-rule default message with the {device} variable',
    '{device}: a service was installed. {sample0}': 'a log-rule default message with the {device} variable',
    '{device}: a user account was created. {sample0}': 'a log-rule default message with the {device} variable',
    '{device}: an account was locked out. {sample0}': 'a log-rule default message with the {device} variable',
    '{device}: the audit log was cleared. {sample0}': 'a log-rule default message with the {device} variable',
    '{device}: {count} failed logons in one report. Latest: {sample0}': 'a log-rule default message with the {device} variable',
}


def sources():
    out = [(HTML / 'index.html').read_text(encoding='utf-8')]
    out += [p.read_text(encoding='utf-8') for p in sorted((HTML / 'static' / 'js').glob('app*.js'))]
    return out


def fallback_texts(texts):
    """The fixed texts the scripts pass to a toast, a failure toast or an empty state, whatever their first character."""
    found = set()
    for src in texts:
        for pat in PATTERNS:
            for m in re.finditer(pat, src):
                t = m.group(1).strip()
                if '${' in t or '<' in t or len(t) < 4 or not re.search(r'[A-Za-z]{3}', t):
                    continue
                if m.group(1) != m.group(1).rstrip():          # glued to the next literal: half a sentence, never rendered on its own
                    continue
                found.add(t)
    return found


class TestRuntimeFallbacks(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.rows = dict_rows()
        cls.texts = fallback_texts(sources())

    def test_the_scan_sees_the_shapes_the_gate_does_not(self):
        planted = ("failToast(r, 'Zzz fallback failed'); toast(data?.error || 'Zzz invalid code', 'error'); toast('9zz enabled!', 'success'); toast('Zzz fine');\n"
                   "toast(`Zzz ${n} rows`); failToast(r, 'Zzz ' + x); toast('Zzz glued ' + x);")
        self.assertEqual(sorted(fallback_texts([planted])), ['9zz enabled!', 'Zzz fallback failed', 'Zzz fine', 'Zzz invalid code'],
                         'control: a fallback, a digit-first toast and a plain one are seen; an interpolated, a concatenated and a glued text are not')

    def test_the_population_is_not_empty(self):
        self.assertGreater(len(self.texts), 300, 'the scripts hold several hundred fixed toast and failure texts (%d)' % len(self.texts))
        self.assertTrue(set(KEPT_ENGLISH) <= self.texts, 'a kept-English text no longer exists in the scripts: delete it from KEPT_ENGLISH')

    def test_the_failure_fallbacks_of_8_0_2_are_in_the_scan(self):
        for known in ('Failed to save', 'Could not add the key', '2FA enabled!', 'Invalid code', 'Upload failed'):
            self.assertIn(known, self.texts, known)

    def test_every_fixed_text_has_all_six_languages_or_is_kept_in_english(self):
        missing = sorted(t for t in self.texts if t not in KEPT_ENGLISH and not set(LANGS) <= self.rows.get(t, set()))
        self.assertEqual(missing, [], '%d texts that a toast shows have no entry with all six languages in DICT (add one, or list the text in KEPT_ENGLISH with the reason):\n%s' % (
            len(missing), '\n'.join('  ' + t for t in missing[:40])))


if __name__ == '__main__':
    unittest.main()
