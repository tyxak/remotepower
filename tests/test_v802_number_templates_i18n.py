#!/usr/bin/env python3
"""8.0.2: a text that carries a number is translated through a template (NUMDICT in i18n.js).

The engine reads a whole text node and looks it up exactly, so "15 hosts offline" could never be a key: the count changes, and the lines that
state a count ("2 hosts affected", "0 of 14 selected", "3 CVEs fixable") are the most common English text on a translated page. The engine now
cuts the numbers out in order ("{1} hosts offline"), looks the rest up in NUMDICT and fills the same digits into the translation. This file holds the
shape of that table:

  * it is not empty (a table that failed to parse would pass every check below);
  * a key is the normal form of a text: no digit left outside a {n} slot, the slots numbered 1, 2, 3 in order of appearance (the engine numbers
    them that way, so a key that is not in this form is never found);
  * each entry has the six languages, and each translation uses the same slots as the key (a slot dropped or added prints a wrong number or a
    stray brace; the translation may put them in another order);
  * the words a language may not use for a host (the managed-machine rule) and the informal address of Spanish, German and French do not appear.

The browser side (the engine finds the template, fills the digits and leaves a text without a template alone) is in
tests/test_v802_attribute_writes_i18n_e2e.py. The register and terms tests read this table too (their loaders add it as '[num] ...').
"""
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
JS = ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js'
NODE = shutil.which('node')
LANGS = ('zh', 'hi', 'es', 'ar', 'de', 'fr')

_EXTRACT = r"""
const fs = require('fs'), vm = require('vm');
const src = fs.readFileSync(process.argv[1], 'utf8');
const m = new RegExp('^\\s*var ' + process.argv[2] + ' = \\{', 'm').exec(src);
if (!m) { process.stdout.write('null'); process.exit(0); }
let i = m.index + m[0].length - 1, depth = 0, q = null, end = -1;
for (let j = i; j < src.length; j++) {
  const c = src[j];
  if (q) { if (c === '\\') j++; else if (c === q) q = null; continue; }
  if (c === '"' || c === "'" || c === '`') { q = c; continue; }
  if (c === '/' && src[j + 1] === '/') { j = src.indexOf('\n', j); if (j < 0) break; continue; }
  if (c === '{') depth++;
  else if (c === '}') { depth--; if (depth === 0) { end = j; break; } }
}
process.stdout.write(JSON.stringify(vm.runInNewContext('(' + src.slice(i, end + 1) + ')', {}, {timeout: 20000})));
"""

# a word that names a managed machine wrongly in a language (the product says host); fleet words are not listed
_DEVICE_WORDS = {
    'zh': re.compile(r'设备(?!群)'),
    'ar': re.compile(r'جهاز|أجهزة'),
    'de': re.compile(r'\bGerät'),
    'fr': re.compile(r'\bappareil', re.I),
    'es': re.compile(r'\bdispositivo', re.I),
    'hi': re.compile(r'डिवाइस|उपकरण'),
}
# the informal address, as the register test spells it (it reads the same table)
_INFORMAL = {
    'de': re.compile(r'\b(?:du|dein\w*|dich|dir|deine[mnrs]?)\b'),
    'fr': re.compile(r'\b(?:tu|ton|ta|tes|toi|te)\b', re.I),
    'es': re.compile(r'\b(?:tú|tu|tus|ti|contigo)\b'),
}
_SLOT = re.compile(r'\{(\d+)\}')
# a template the language writes exactly as English does (the French minute, the Spanish and French word info, the Spanish word host): the text is the same, the entry is there so the table is complete
SAME_AS_ENGLISH = {('{1} minutes', 'fr'), ('{1} minute', 'fr'), ('{1} info', 'es'), ('{1} info', 'fr'), ('{1} hosts', 'es'), ('{1} host', 'es')}


def load(name='NUMDICT'):
    if not NODE:
        raise unittest.SkipTest('node is not installed')
    out = subprocess.run([NODE, '-e', _EXTRACT, str(JS), name], capture_output=True, text=True, timeout=60)
    if out.returncode != 0:
        raise AssertionError('node could not evaluate %s: %s' % (name, out.stderr[-400:]))
    table = json.loads(out.stdout)
    if table is None:
        raise AssertionError('%s is gone from i18n.js: the templates are not there' % name)
    return table


def problems(table):
    """[(key, what)] for every entry that is not in the shape the engine needs."""
    bad = []
    for key, row in table.items():
        slots = [int(n) for n in _SLOT.findall(key)]
        if not slots:
            bad.append((key, 'a key without a slot is a plain text: it belongs in DICT'))
            continue
        if slots != list(range(1, len(slots) + 1)):
            bad.append((key, 'the slots must be numbered 1, 2, 3 in order of appearance, they are %s' % slots))
        if re.search(r'\d', _SLOT.sub('', key)):
            bad.append((key, 'a digit outside a slot: the engine cuts every number out, so this key can never be found'))
        if set(row) != set(LANGS):
            bad.append((key, 'languages %s, want %s' % (sorted(row), sorted(LANGS))))
            continue
        for lang in LANGS:
            text = row[lang]
            if not isinstance(text, str) or not text.strip():
                bad.append((key, '%s is empty' % lang))
                continue
            if sorted(_SLOT.findall(text)) != sorted(_SLOT.findall(key)):
                bad.append((key, '%s uses the slots %s, the key has %s' % (lang, _SLOT.findall(text), _SLOT.findall(key))))
            if re.search(r'[{}]', _SLOT.sub('', text)):
                bad.append((key, '%s holds a stray brace' % lang))
            if text == key and (key, lang) not in SAME_AS_ENGLISH:
                bad.append((key, '%s is the English template unchanged' % lang))
    return bad


@unittest.skipUnless(NODE, 'node is not installed')
class TestNumberTemplates(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.table = load()

    def test_the_table_is_not_empty(self):
        # shrink-only in spirit: a first tranche is in, and an empty parse must not read as green
        self.assertGreaterEqual(len(self.table), 40, 'NUMDICT holds %d templates; the first tranche had 40 or more' % len(self.table))

    def test_every_entry_is_in_the_shape_the_engine_needs(self):
        bad = problems(self.table)
        self.assertEqual(bad, [], '%d problems:\n%s' % (len(bad), '\n'.join('  %s: %s' % (k[:70], w) for k, w in bad[:25])))

    def test_the_shape_check_sees_a_planted_fault_of_each_kind(self):
        six = {l: 'x {1}' for l in LANGS}
        planted = {
            'plain text': dict(six),                                           # no slot in the key
            '{2} before {1}': dict(six),                                        # not numbered in order
            'at 5 {1}': dict(six),                                              # a digit outside a slot
            '{1} hosts': {**six, 'de': '{1} und {2} Hosts'},                    # a slot added
            '{1} of {2}': {**six, 'fr': '{1} sur'},                             # a slot dropped
            '{1} fine': {l: 'ok {1}' for l in LANGS[:5]},                       # a language missing
            '{1} unchanged': {**six, 'es': '{1} unchanged'},                   # the English left in a language
        }
        seen = {k for k, _ in problems(planted)}
        self.assertEqual(seen, set(planted), 'the shape check misses: %s' % sorted(set(planted) - seen))

    def test_no_text_uses_a_word_the_product_does_not_use_for_a_host(self):
        hits = []
        for key, row in self.table.items():
            if re.search(r'\bdevices?\b', key, re.I):
                hits.append((key, 'en', 'device'))
            for lang, rx in _DEVICE_WORDS.items():
                m = rx.search(row.get(lang, ''))
                if m:
                    hits.append((key, lang, m.group(0)))
        self.assertEqual(hits, [], 'a managed machine is a host:\n%s' % '\n'.join('  %s %s: %s' % (k[:50], l, w) for k, l, w in hits[:20]))

    def test_no_text_addresses_the_reader_with_the_informal_pronoun(self):
        hits = []
        for key, row in self.table.items():
            for lang, rx in _INFORMAL.items():
                m = rx.search(row.get(lang, ''))
                if m:
                    hits.append((key, lang, m.group(0)))
        self.assertEqual(hits, [], 'the product writes Sie, usted and vous:\n%s' % '\n'.join('  %s %s: %s' % (k[:50], l, w) for k, l, w in hits[:20]))


if __name__ == '__main__':
    unittest.main()
