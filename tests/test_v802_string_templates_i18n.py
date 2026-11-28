#!/usr/bin/env python3
"""8.0.2: a text that mixes English words with a value the page was given is translated through a template (STRDICT in i18n.js).

The engine reads a whole text node and looks it up exactly. A tooltip such as "Disable this check on nginx.lab" or a line such as "device_offline · resolved by alice" carries a host
name, an event or a user the server sent, so it can never be a key, and the rendered census found hundreds of them in English on every translated page (one template, 17 hosts: 17 rows).
The numbers got their own table in 8.0.2 (NUMDICT, "{1}") and the labels that start a text got PREFDICT. This is the third: the key marks each value with a slot, `{s1}` for text,
`{w1}` for one word with no space in it (a short key such as "Select {w1}" must not match a sentence) and `{n1}` for a number, numbered in order of appearance for each
kind; the translation holds the same slots and may put them in another order. The engine reads a text with a template only after DICT,
NUMDICT and PREFDICT found nothing, and a text value is looked up on its own before it is put back ("Pending updates: warning" gets a translated label; a host name has no entry and
stays as it is).

This file holds the shape of the table:

  * it is not empty (a table that failed to parse would pass every check below);
  * a key has at least one slot, slots are numbered 1, 2, 3 in order of appearance (per kind), two slots are never next to each other (the split would be a guess), and the text
    around the slots holds at least four letters and six characters (a key of a short word and a slot would match half the page);
  * each entry has the six languages, each translation uses the same slots as the key (a slot dropped or added prints a stray brace or loses a name) and is not the key itself;
  * the words a language may not use for a host and the informal address of Spanish, German and French do not appear.

The engine side (the template is found, the slots are filled, a label in a slot is translated, a text without a template and a text that only starts like one are left alone) is read
from the real engine through node below, and the detector is shown an engine without the lookup. The register and terms tests read this table too (their loaders add it as '[str] ...').
"""
import json
import re
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_v802_number_templates_i18n as nt  # noqa: E402
from i18n_engine import I18N_JS  # noqa: E402
from test_v802_script_text_i18n import engine_says  # noqa: E402

NODE = shutil.which('node')
LANGS = nt.LANGS
SLOT = re.compile(r'\{([snw])(\d)\}')
# A word that a language writes exactly as English does (Webhook is the word in Spanish and in German): the entry is there for the languages that write it differently. A pair listed here has to
# still be identical (test_a_same_word_allowance_is_still_the_same), so the list only shrinks.
_SAME_OK = {('{s1}: Webhook', 'es'), ('{s1}: Webhook', 'de'), ('Accent {w1}', 'fr')}


def slots_of(text):
    return [m.group(1) + m.group(2) for m in SLOT.finditer(text)]


def problems(table):
    """[(key, what is wrong)] for every entry that the engine could not read or would read wrongly."""
    bad = []
    for key, row in table.items():
        slots = slots_of(key)
        if not slots:
            bad.append((key, 'no slot: a text without a value belongs in DICT'))
            continue
        for kind in 'snw':
            ids = [s for s in slots if s[0] == kind]
            if ids != [kind + str(i + 1) for i in range(len(ids))]:
                bad.append((key, 'the %s slots are not numbered 1, 2, 3 in order: %s' % (kind, ids)))
        if re.sub(r'\{[snw]\d\}', '', key).count('{') or re.sub(r'\{[snw]\d\}', '', key).count('}'):
            bad.append((key, 'a stray brace'))
        parts = SLOT.split(key)
        literals = parts[0::3]
        if any(not lit.strip(' ') for lit in literals[1:-1]):
            bad.append((key, 'two slots are next to each other (or only a space apart): the engine cannot tell where one ends'))
        fixed = ''.join(literals)
        if len(re.findall(r'[A-Za-z]', fixed)) < 4 or len(fixed.strip()) < 6:
            bad.append((key, 'too little fixed text around the slots (four letters and six characters at least): it would match half the page'))
        missing = [l for l in LANGS if not (isinstance(row.get(l), str) and row[l].strip())]
        if missing:
            bad.append((key, 'languages missing: %s' % missing))
            continue
        for lang in LANGS:
            value = row[lang]
            if sorted(slots_of(value)) != sorted(slots):
                bad.append((key, '%s uses the slots %s, the key has %s' % (lang, sorted(slots_of(value)), sorted(slots))))
            if value == key and (key, lang) not in _SAME_OK:
                bad.append((key, '%s is the English text: leave the key out instead' % lang))
            if value != value.strip():
                bad.append((key, '%s has edge whitespace' % lang))
    return bad


@unittest.skipUnless(NODE, 'node is not installed')
class TestStringTemplates(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.table = nt.load('STRDICT')
        cls.dict = nt.load('DICT')

    def test_the_table_is_not_empty(self):
        self.assertGreaterEqual(len(self.table), 20, 'STRDICT holds %d templates; the first tranche had 20 or more' % len(self.table))

    def test_every_entry_is_in_the_shape_the_engine_needs(self):
        bad = problems(self.table)
        self.assertEqual(bad, [], '%d problems:\n%s' % (len(bad), '\n'.join('  %r: %s' % (k, w) for k, w in bad[:25])))

    def test_the_shape_check_sees_a_planted_fault_of_each_kind(self):
        six = {l: 'x {s1}' for l in LANGS}
        planted = {
            'No slot at all in this key': {l: 'x' for l in LANGS},
            'Slots out of order {s2} and {s1}': {l: 'x {s1} {s2}' for l in LANGS},
            'Two next to each other {s1}{s2} here': {l: 'x {s1}{s2}' for l in LANGS},
            'A {s1} b': six,                                    # six letters of fixed text are not there
            'Brace { stray {s1} and more text': six,
            'Missing a language {s1} here': {l: 'x {s1}' for l in LANGS[:5]},
            'Dropped slot for {s1} here': {**six, 'es': 'sin nombre'},
            'Same as the key {s1} here': {**six, 'de': 'Same as the key {s1} here'},
        }
        seen = {k for k, _ in problems(planted)}
        self.assertEqual(seen, set(planted), 'the shape check misses: %s' % sorted(set(planted) - seen))

    def test_a_same_word_allowance_is_still_the_same(self):
        stale = [(key, lang) for key, lang in sorted(_SAME_OK) if self.table.get(key, {}).get(lang) != key]
        self.assertEqual(stale, [], 'these pairs are listed as the same as English but are not (or the template is gone): delete them from _SAME_OK')
        base = {'zh': '{s1}：Webhook', 'hi': '{s1}: वेबहुक', 'ar': '{s1}: خطاف ويب', 'fr': '{s1} : Webhook', 'es': '{s1}: Webhook', 'de': '{s1}: Webhook'}
        self.assertEqual(problems({'{s1}: Webhook': base}), [], 'control: the two listed languages may keep the English text')
        self.assertEqual([k for k, _ in problems({'{s1}: Webhook': {**base, 'fr': '{s1}: Webhook'}})], ['{s1}: Webhook'], 'control: any other language that keeps the English text is named')

    def test_a_good_entry_passes(self):
        good = {'Disable this check on {s1}': {l: 'x {s1} y' for l in LANGS}, 'Revoke this key from {s1}@{s2}': {l: '{s2} {s1} y' for l in LANGS}}
        self.assertEqual(problems(good), [], 'control: a template with a reordered pair of slots is fine')

    def test_no_template_uses_a_word_the_product_does_not_use_for_a_host(self):
        hits = []
        for key, row in self.table.items():
            if re.search(r'\bdevices?\b', key, re.I):
                hits.append((key, 'en', 'device'))
            for lang, rx in nt._DEVICE_WORDS.items():
                m = rx.search(row.get(lang, ''))
                if m:
                    hits.append((key, lang, m.group(0)))
        self.assertEqual(hits, [], 'a managed machine is a host: %s' % hits[:10])

    def test_no_template_addresses_the_reader_informally(self):
        hits = [(k, l, m.group(0)) for k, row in self.table.items() for l, rx in nt._INFORMAL.items() for m in [rx.search(row.get(l, ''))] if m]
        self.assertEqual(hits, [], 'the product writes Sie, usted and vous: %s' % hits[:10])


@unittest.skipUnless(NODE, 'node is not installed')
class TestTheEngineFillsTheSlots(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.table = nt.load('STRDICT')
        cls.dict = nt.load('DICT')

    def _fill(self, key, lang, **values):
        out = self.table[key][lang]
        for slot, v in values.items():
            out = out.replace('{%s}' % slot, v)
        return out

    def test_a_host_name_goes_into_the_translation(self):
        key = 'Disable this check on {s1}'
        said = engine_says(['Disable this check on nginx.lab', 'Disable this check on nginx2.example.com'])
        for lang in LANGS:
            self.assertEqual(said[lang][0], self._fill(key, lang, s1='nginx.lab'), lang)
            self.assertEqual(said[lang][1], self._fill(key, lang, s1='nginx2.example.com'), '%s: a name with a digit is kept as it is' % lang)
            self.assertNotEqual(said[lang][0], 'Disable this check on nginx.lab', '%s: the text is translated' % lang)

    def test_two_slots_are_filled_in_the_order_of_the_translation(self):
        key = 'Revoke this key from {s1}@{s2}'
        said = engine_says(['Revoke this key from root@gitea.lab'])
        for lang in LANGS:
            self.assertEqual(said[lang][0], self._fill(key, lang, s1='root', s2='gitea.lab'), lang)

    def test_a_word_slot_takes_one_word_and_not_a_sentence(self):
        """`Select {w1}` is a short key; its slot is one word with no space, so it translates a host name and leaves a sentence alone."""
        key = 'Select {w1}'
        said = engine_says(['Select ap-living', 'Select a host to see its metrics', 'Show only Critical items'])
        for lang in LANGS:
            self.assertEqual(said[lang][0], self._fill(key, lang, w1='ap-living'), '%s: a host name fits the slot' % lang)
            self.assertEqual(said[lang][1], 'Select a host to see its metrics', '%s: a sentence does not' % lang)
            self.assertEqual(said[lang][2], self._fill('Show only {w1} items', lang, w1=self.dict['Critical'][lang]), '%s: a word in a slot is looked up on its own' % lang)

    def test_the_fixed_text_is_read_literally(self):
        """Parentheses, a dot, a slash, an arrow and a plus in the fixed text are characters, not regular-expression syntax."""
        cases = {
            'Mute: silence this exact alert ({s1}) from this host. Lift it under Monitoring → Tuning.': {'s1': 'backup_stale'},
            'Mute new-port / world-exposed alerts for {s1}': {'s1': 'sshd'},
            'Remove this applied check ({s1}) — it stops evaluating there': {'s1': 'tag: windows'},
        }
        said = engine_says([key.replace('{s1}', v['s1']) for key, v in cases.items()])
        for lang in LANGS:
            for i, (key, v) in enumerate(cases.items()):
                self.assertEqual(said[lang][i], self._fill(key, lang, **v), '%s: %s' % (lang, key[:50]))
        near = 'Mute: silence this exact alert (backup_stale) from this host- Lift it under Monitoring → Tuning.'        # the "." of the key is a full stop, not any character
        said = engine_says([near])
        for lang in LANGS:
            self.assertEqual(said[lang][0], near, '%s: a "." in the key is not a wildcard' % lang)

    def test_a_label_in_a_slot_is_translated_and_a_name_is_not(self):
        key = '{s1}: warning'
        label = 'Pending updates'
        self.assertIn(label, self.dict, 'the label of this check has an entry')
        said = engine_says([label + ': warning', 'nginx.lab: warning'])
        for lang in LANGS:
            self.assertEqual(said[lang][0], self._fill(key, lang, s1=self.dict[label][lang]), '%s: the label is looked up on its own' % lang)
            self.assertEqual(said[lang][1], self._fill(key, lang, s1='nginx.lab'), '%s: a name has no entry and stays' % lang)

    def test_a_text_without_a_template_and_a_text_that_only_starts_like_one_stay_english(self):
        same = ['Disable this check', 'Disable this check on', 'Zzz nothing in the dictionary matches this sentence on nginx.lab', 'Please disable this check on nginx.lab now']
        said = engine_says(same)
        for lang in LANGS:
            for i, text in enumerate(same):
                self.assertEqual(said[lang][i], text, '%s: %r is left as written' % (lang, text))

    def test_the_template_with_more_fixed_text_wins(self):
        """Two templates can match one text; the one that pins down more of it is the one meant (a copy of the engine gets a short template first and a long one second)."""
        src = I18N_JS.read_text(encoding='utf-8')
        rows = {'Zzz open {s1}': 'short:{s1}', 'Zzz open {s1} on host {s2}': 'long:{s2}/{s1}'}
        block = ''.join('\n    %s: {%s},' % (json.dumps(k), ', '.join('"%s": %s' % (l, json.dumps(v)) for l in LANGS)) for k, v in rows.items())
        planted = src.replace('var STRDICT = {', 'var STRDICT = {' + block, 1)
        self.assertNotEqual(planted, src, 'the planted templates were added to the copy')
        work = Path(tempfile.mkdtemp(prefix='rp-i18n-two-'))
        try:
            copy = work / 'i18n.js'
            copy.write_text(planted, encoding='utf-8')
            said = engine_says(['Zzz open a on host b', 'Zzz open c'], src_path=copy)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        for lang in LANGS:
            self.assertEqual(said[lang], ['long:b/a', 'short:c'], '%s: the longer template takes the text it fits, the short one the rest' % lang)

    def test_a_long_text_is_not_matched(self):
        long = 'Disable this check on ' + 'x' * 260
        said = engine_says([long])
        for lang in LANGS:
            self.assertEqual(said[lang][0], long, lang)

    def test_the_detector_sees_an_engine_without_the_template_lookup(self):
        src = I18N_JS.read_text(encoding='utf-8')
        cut = src.replace(' || _translateSlots(src)', '', 1)
        self.assertNotEqual(cut, src, 'the template lookup was found in translate() and cut from the copy')
        work = Path(tempfile.mkdtemp(prefix='rp-i18n-old-'))
        try:
            old = work / 'i18n.js'
            old.write_text(cut, encoding='utf-8')
            said = engine_says(['Disable this check on nginx.lab'], src_path=old)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        for lang in LANGS:
            self.assertEqual(said[lang][0], 'Disable this check on nginx.lab', '%s: without the lookup the text stays English' % lang)


if __name__ == '__main__':
    unittest.main()
