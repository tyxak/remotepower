#!/usr/bin/env python3
"""8.0.2: one word for one concept in each language, and Hindi sentences without ordinary English nouns in Latin letters.

A read of the whole dictionary at 8.0.2 counted the words each language uses for the same English concept and found four places where one concept had two words, with the menu
using one of them:

  * Chinese wrote the fleet as 设备群 in the menu and 170 texts, and as 主机群, 机群 or 全群 in 68 others;
  * French wrote it as le parc in the menu and 153 texts, and as la flotte in 49 others;
  * Hindi spelled फ़्लीट with the nukta 192 times and without it 67 times (and ड्रिफ़्ट, फ़ोर्स and four more words the same way);
  * Hindi left ordinary English nouns (scan, command, event, script, package, site, snapshot ...) in Latin letters inside a Devanagari sentence 348 times, where the dictionary
    already spells every one of them in Devanagari (स्कैन, कमांड, इवेंट, स्क्रिप्ट, पैकेज, साइट, स्नैपशॉट).

Those four are fixed and held at zero by `ONE_TERM` and `hindi_nouns_in_latin`. Three more are recorded, not fixed, because the choice between the words is a call about the
product's own voice and each side is good German: `RECORDED` pins how many entries use each variant today and only shrinks (a lower count fails until the number is lowered
here), so a new entry cannot add to the split. The Hindi check is deliberately narrow: only a word the dictionary itself spells in Devanagari, only in running text (not in
code, a bold literal, a link, a quoted word, a `word:` key or next to another Latin word), so a command line, a path or a product name is never touched.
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

_EXTRACT = r"""
const fs = require('fs'), vm = require('vm');
const src = fs.readFileSync(process.argv[1], 'utf8');
function literal(name) {
  const m = new RegExp('^\\s*var ' + name + ' = \\{', 'm').exec(src);
  let i = m.index + m[0].length - 1, depth = 0, q = null, end = -1;
  for (let j = i; j < src.length; j++) {
    const c = src[j];
    if (q) { if (c === '\\') j++; else if (c === q) q = null; continue; }
    if (c === '"' || c === "'" || c === '`') { q = c; continue; }
    if (c === '/' && src[j + 1] === '/') { j = src.indexOf('\n', j); if (j < 0) break; continue; }
    if (c === '/' && src[j + 1] === '*') { j = src.indexOf('*/', j) + 1; continue; }
    if (c === '{') depth++;
    else if (c === '}') { depth--; if (depth === 0) { end = j; break; } }
  }
  return vm.runInNewContext('(' + src.slice(i, end + 1) + ')', {}, {timeout: 20000});
}
process.stdout.write(JSON.stringify({DICT: literal('DICT'), HTMLDICT: literal('HTMLDICT'), NUMDICT: literal('NUMDICT'), PREFDICT: literal('PREFDICT'), STRDICT: literal('STRDICT')}));
"""

# (language, the concept, an English key that is about it, a translation of it that the menu does not use). Held at zero.
ONE_TERM = (
    ('zh', 'fleet is 设备群, as the menu says', r'fleet', re.compile(r'主机群|(?<!设备)机群|(?<!设备)(?<!主机)(?<!机)全群')),
    ('fr', 'fleet is le parc, as the menu says', r'fleet', re.compile(r'\b[Ff]lottes?\b')),
    # the nukta of f, d-r-i-f-t and so on: the spelling the dictionary uses more than three times as often
    ('hi', 'one spelling of फ़्लीट, ड्रिफ़्ट, फ़ोर्स, नोटिफ़िकेशन, कतार, बाकी, आख़िरी', r'.', re.compile(r'(?<![ऀ-ॿ])(?:फ्लीट|ड्रिफ्ट|फोर्स|नोटिफिकेशन|क़तार|बाक़ी|आखिरी)(?![ऀ-ॿ])')),
)

# (language, the concept, English key regex, the variant): how many entries use the variant at 8.0.2. The number only goes down.
RECORDED = {
    # the Settings tab 'Alert parameters' is Alarmparameter in the menu itself, and the palette row built from it repeats the word: 147
    ('de', 'an alert is a Warnung in the menu and an Alarm in other texts', r'alert', r'Alarm'): 147,
    ('de', 'credentials are Anmeldedaten in the menu and Zugangsdaten in other texts', r'credential', r'Zugangsdaten'): 58,
    ('de', 'findings are Funde in the menu (Befund for one) and Befunde in other texts', r'finding', r'Befunde'): 17,
}

_MAP = {
    'scan': 'स्कैन', 'scans': 'स्कैन', 'command': 'कमांड', 'commands': 'कमांड', 'webhook': 'वेबहुक', 'webhooks': 'वेबहुक', 'package': 'पैकेज', 'packages': 'पैकेज',
    'site': 'साइट', 'sites': 'साइट', 'event': 'इवेंट', 'events': 'इवेंट्स', 'script': 'स्क्रिप्ट', 'scripts': 'स्क्रिप्ट', 'disk': 'डिस्क', 'disks': 'डिस्क',
    'audit': 'ऑडिट', 'window': 'विंडो', 'token': 'टोकन', 'tokens': 'टोकन', 'profile': 'प्रोफ़ाइल', 'profiles': 'प्रोफ़ाइल', 'monitor': 'मॉनिटर', 'monitors': 'मॉनिटर',
    'kernel': 'कर्नेल', 'query': 'क्वेरी', 'queries': 'क्वेरी', 'dashboard': 'डैशबोर्ड', 'process': 'प्रोसेस', 'metrics': 'मेट्रिक्स', 'system': 'सिस्टम', 'stack': 'स्टैक',
    'shell': 'शेल', 'sensor': 'सेंसर', 'sensors': 'सेंसर', 'port': 'पोर्ट', 'ports': 'पोर्ट', 'image': 'इमेज', 'images': 'इमेज', 'pattern': 'पैटर्न', 'patterns': 'पैटर्न',
    'upgrade': 'अपग्रेड', 'runbook': 'रनबुक', 'log': 'लॉग', 'logs': 'लॉग', 'output': 'आउटपुट', 'network': 'नेटवर्क', 'software': 'सॉफ़्टवेयर', 'snapshot': 'स्नैपशॉट',
    'snapshots': 'स्नैपशॉट', 'host': 'होस्ट', 'hosts': 'होस्ट', 'agent': 'एजेंट', 'agents': 'एजेंट', 'container': 'कंटेनर', 'containers': 'कंटेनर', 'offline': 'ऑफ़लाइन',
    'online': 'ऑनलाइन', 'drift': 'ड्रिफ़्ट', 'baseline': 'बेसलाइन', 'schedule': 'शेड्यूल', 'vault': 'वॉल्ट', 'test': 'टेस्ट', 'push': 'पुश', 'power': 'पावर',
}
_TAGS = re.compile(r'(<[^>]+>)')
_WORD = re.compile(r'(?<![A-Za-z0-9_./\\:@#%=+~-])(' + '|'.join(sorted(map(re.escape, _MAP), key=len, reverse=True)) + r')(?![A-Za-z0-9_./\\:@#%=+~-])')
_DEVANAGARI = re.compile(r'[ऀ-ॿ]')


def _literal_open(tag):
    name = re.match(r'<\s*([a-zA-Z0-9]+)', tag).group(1).lower()
    cls = re.search(r'class="([^"]*)"', tag)
    cls = cls.group(1) if cls else ''
    return name in ('code', 'strong', 'kbd', 'samp', 'pre', 'a', 'b') or (name == 'span' and re.search(r'\b(fw-600|ff-mono|mono|mono-12|c-accent)\b', cls) is not None)


def hindi_nouns_in_latin(value):
    """The ordinary English nouns of `_MAP` that a Hindi value spells in Latin letters in running text."""
    if not _DEVANAGARI.search(value):
        return []
    found = []
    stack = []
    for part in _TAGS.split(value):
        if _TAGS.fullmatch(part):
            if part.startswith('</'):
                if stack:
                    stack.pop()
            elif not part.endswith('/>') and not re.match(r'<\s*(br|hr|img|input|wbr)\b', part, re.I):
                stack.append(_literal_open(part))
            continue
        if any(stack):
            continue
        for m in _WORD.finditer(part):
            if m.start() > 0 and part[m.start() - 1] in '"\'“”‘’`':
                continue
            rest = part[m.end():]
            if re.match(r'^\s*[:=]', rest):
                continue
            before = re.search(r'(\S+)\s+$', part[:m.start()])
            after = re.match(r'^\s+(\S+)', rest)
            if any(re.search(r'[A-Za-z0-9_]', nb) and not _DEVANAGARI.search(nb) for nb in (before.group(1) if before else '', after.group(1) if after else '')):
                continue
            found.append(m.group(1))
    return found


def load():
    out = subprocess.run([NODE, '-e', _EXTRACT, str(JS)], capture_output=True, text=True, timeout=60)
    if out.returncode != 0:
        raise AssertionError('node could not evaluate DICT: ' + out.stderr[-500:])
    both = json.loads(out.stdout)
    rows = [(k, v) for k, v in both['DICT'].items()] + [('[html] ' + k, v) for k, v in both['HTMLDICT'].items()] + [('[num] ' + k, v) for k, v in both['NUMDICT'].items()] + [('[pref] ' + k, v) for k, v in both['PREFDICT'].items()] + [('[str] ' + k, v) for k, v in both['STRDICT'].items()]
    return rows


def _plain(text):
    return re.sub(r'<[^>]+>', ' ', text)


def variant_hits(rows, lang, key_rx, variant):
    """The English keys that are about the concept and whose translation carries the variant."""
    krx = re.compile(key_rx, re.I)
    vrx = variant if hasattr(variant, 'search') else re.compile(variant)
    return [k for k, v in rows if krx.search(_plain(k)) and vrx.search(_plain(v.get(lang, '') or ''))]


@unittest.skipUnless(NODE, 'node is not installed')
class TestTranslationTerms(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.rows = load()

    def test_the_scan_sees_a_second_word_for_a_concept(self):
        planted = [('Fleet overview', {'zh': '主机群概览', 'fr': 'Vue de la flotte'}), ('Whole fleet', {'zh': '整个机群', 'fr': 'Toute la flotte'}), ('Fleet-wide', {'zh': '全群', 'fr': 'Flotte'}),
                   ('Fleet health', {'zh': '设备群健康', 'fr': 'Santé du parc'})]
        for lang, _label, key_rx, rx in ONE_TERM[:2]:
            hits = variant_hits(planted, lang, key_rx, rx)
            self.assertEqual(hits, ['Fleet overview', 'Whole fleet', 'Fleet-wide'], 'control: %s: the second word is seen and the menu word passes' % lang)
        self.assertEqual(variant_hits([('x', {'hi': 'फ्लीट देखें'}), ('y', {'hi': 'फ़्लीट देखें'})], 'hi', '.', ONE_TERM[2][3]), ['x'], 'control: the spelling without the nukta is seen')

    def test_the_hindi_scan_sees_a_noun_in_latin_and_leaves_a_literal_alone(self):
        self.assertEqual(hindi_nouns_in_latin('अंतिम scan देखें'), ['scan'])
        self.assertEqual(hindi_nouns_in_latin('सभी commands और events को देखें'), ['commands', 'events'])
        for literal in ('<code>scan</code> चलाएँ', 'gated on <span class="fw-600">command</span> अनुमति', '“scan” लिखें', 'scan: नाम', 'apt-get upgrade चलाएँ', 'docker compose pull चलाएँ',
                        '<a href="x">scan</a> देखें', 'पथ /var/log/scan.log', 'अंतिम स्कैन देखें'):
            self.assertEqual(hindi_nouns_in_latin(literal), [], 'control: %r is a literal, a link or Devanagari already' % literal)

    def test_each_concept_has_one_word(self):
        for lang, label, key_rx, rx in ONE_TERM:
            hits = variant_hits(self.rows, lang, key_rx, rx)
            self.assertEqual(hits, [], '%s: %s; %d texts use another word:\n%s' % (lang, label, len(hits), '\n'.join('  ' + k[:90] for k in hits[:20])))

    def test_the_fleet_has_texts_in_both_languages(self):
        for lang in ('zh', 'fr'):
            n = len(variant_hits(self.rows, lang, r'fleet', re.compile('设备群' if lang == 'zh' else r'\bparc\b')))
            self.assertGreater(n, 150, '%s: the fleet word is used in the menu and in many texts (%d)' % (lang, n))

    def test_a_hindi_text_keeps_no_ordinary_english_noun_in_latin_letters(self):
        found = [(k, hindi_nouns_in_latin(v.get('hi', '') or '')) for k, v in self.rows]
        found = [(k, w) for k, w in found if w]
        self.assertEqual(found, [], '%d Hindi texts spell an ordinary noun in Latin letters where the dictionary has the Devanagari:\n%s' % (
            len(found), '\n'.join('  %s: %s' % (k[:70], ', '.join(w)) for k, w in found[:25])))

    def test_every_mapped_hindi_word_is_the_dictionary_own_spelling(self):
        keys = {k: v for k, v in self.rows}
        for word, hi in _MAP.items():
            forms = [f for f in (word.capitalize(), word, word.rstrip('s').capitalize(), word.rstrip('s')) if f in keys]
            if not forms:
                continue
            self.assertTrue(any(hi in (keys[f].get('hi') or '') for f in forms), '%s: the dictionary does not spell it %s' % (word, hi))

    def test_a_recorded_split_does_not_grow_and_the_record_does_not_go_stale(self):
        for (lang, label, key_rx, variant), recorded in RECORDED.items():
            n = len(variant_hits(self.rows, lang, key_rx, variant))
            self.assertLessEqual(n, recorded, '%s: %s: %d entries now, %d recorded; a new text should use the menu word' % (lang, label, n, recorded))
            self.assertEqual(n, recorded, '%s: %s: %d entries now, %d recorded; lower the number in RECORDED' % (lang, label, n, recorded))


if __name__ == '__main__':
    unittest.main()
