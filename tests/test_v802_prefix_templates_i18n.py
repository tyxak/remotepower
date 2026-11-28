#!/usr/bin/env python3
"""8.0.2: a text that is a fixed label followed by a name is translated by its label (PREFDICT in i18n.js).

The title of a dialog about one host reads "CVE Findings: gitea.lab", "Containers — nginx.lab" or "Edit role — ops-oncall": the label is fixed English and the name
is data, so the whole text can never be a dictionary key. The engine takes the label with its separator (": " or " — ") as the key, replaces it with the
translation and keeps the rest as it is, or translates the rest from DICT when it is a known text ("Investigate: CVE findings"). This file holds the shape of
the table; the browser behaviour is in tests/test_v802_number_templates_e2e.py.

  * the table is not empty (an empty parse would pass every check below);
  * a key is a label that ends in exactly one separator, ": " or " — ", and has none before it (the engine reads the first one in the first 60 characters);
  * each entry has the six languages, a translation ends in a space (the name is joined to it; Chinese may end in a full-width colon) and holds no brace;
  * the host rule and the formal address of the languages hold, as for the number templates.
"""
import re
import sys
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
if str(_HERE) not in sys.path:
    sys.path.insert(0, str(_HERE))

import test_v802_number_templates_i18n as nt  # noqa: E402

_SEPS = (': ', ' — ')
# A label that a language writes exactly as English does (Webhook is the word in Spanish and in German): the entry exists for the languages that write it differently, and
# these two stay the same on purpose. A pair listed here has to still be identical, or it is deleted (test_a_same_label_allowance_is_still_the_same).
_SAME_OK = {('Webhook: ', 'es'), ('Webhook: ', 'de')}


def problems(table):
    bad = []
    for key, row in table.items():
        ends = [s for s in _SEPS if key.endswith(s)]
        if not ends:
            bad.append((key, 'a key ends in ": " or " — " (the label and its separator)'))
            continue
        head = key[:-len(ends[0])]
        if any(s in head for s in _SEPS):
            bad.append((key, 'a second separator inside the label: the engine reads the first one'))
        if not 2 <= len(head) <= 58:
            bad.append((key, 'the label is %d characters, the engine reads a separator between 2 and 60' % len(head)))
        if re.search(r'[{}]', key):
            bad.append((key, 'a brace in the key'))
        if set(row) != set(nt.LANGS):
            bad.append((key, 'languages %s, want %s' % (sorted(row), sorted(nt.LANGS))))
            continue
        for lang in nt.LANGS:
            text = row[lang]
            if not isinstance(text, str) or not text.strip():
                bad.append((key, '%s is empty' % lang))
                continue
            if not (text.endswith((' ', '\u00a0')) or (lang == 'zh' and text.endswith('\uff1a'))):
                bad.append((key, '%s does not end in a space (Chinese: or a full-width colon), so the name would be glued to it' % lang))
            if re.search(r'[{}]', text):
                bad.append((key, '%s holds a brace' % lang))
            if text == key and (key, lang) not in _SAME_OK:
                bad.append((key, '%s is the English label unchanged' % lang))
    return bad


class TestPrefixTemplates(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.table = nt.load('PREFDICT')

    def test_the_table_is_not_empty(self):
        self.assertGreaterEqual(len(self.table), 12, 'PREFDICT holds %d labels; the first tranche had 12 or more' % len(self.table))

    def test_every_entry_is_in_the_shape_the_engine_needs(self):
        bad = problems(self.table)
        self.assertEqual(bad, [], '%d problems:\n%s' % (len(bad), '\n'.join('  %r: %s' % (k, w) for k, w in bad[:25])))

    def test_the_shape_check_sees_a_planted_fault_of_each_kind(self):
        six = {l: 'x: ' for l in nt.LANGS}
        planted = {
            'No separator': dict(six),
            'Two: separators — here: ': dict(six),
            'Glued: ': {**six, 'de': 'x:'},                    # the name would be glued to the translation
            'Brace {1}: ': dict(six),
            'Missing: ': {l: 'x: ' for l in nt.LANGS[:5]},
            'Unchanged: ': {**six, 'es': 'Unchanged: '},
            'A — ': {l: 'x — ' for l in nt.LANGS},           # a label of one character
        }
        seen = {k for k, _ in problems(planted)}
        self.assertEqual(seen, set(planted), 'the shape check misses: %s' % sorted(set(planted) - seen))

    def test_a_same_label_allowance_is_still_the_same(self):
        stale = [(key, lang) for key, lang in sorted(_SAME_OK) if self.table.get(key, {}).get(lang) != key]
        self.assertEqual(stale, [], 'these pairs are listed as the same as English but are not (or the label is gone): delete them from _SAME_OK')
        six = {l: 'x: ' for l in nt.LANGS}
        self.assertEqual([k for k, _ in problems({'Webhook: ': {**six, 'es': 'Webhook: ', 'de': 'Webhook: '}})], [], 'control: the two listed languages may keep the English label')
        self.assertEqual([k for k, _ in problems({'Webhook: ': {**six, 'fr': 'Webhook: '}})], ['Webhook: '], 'control: any other language that keeps it is named')

    def test_no_label_uses_a_word_the_product_does_not_use_for_a_host(self):
        hits = []
        for key, row in self.table.items():
            if re.search(r'\bdevices?\b', key, re.I):
                hits.append((key, 'en', 'device'))
            for lang, rx in nt._DEVICE_WORDS.items():
                m = rx.search(row.get(lang, ''))
                if m:
                    hits.append((key, lang, m.group(0)))
        self.assertEqual(hits, [], 'a managed machine is a host: %s' % hits[:10])

    def test_no_label_addresses_the_reader_informally(self):
        hits = [(k, l, m.group(0)) for k, row in self.table.items() for l, rx in nt._INFORMAL.items() for m in [rx.search(row.get(l, ''))] if m]
        self.assertEqual(hits, [], 'the product writes Sie, usted and vous: %s' % hits[:10])


if __name__ == '__main__':
    unittest.main()
