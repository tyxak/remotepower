#!/usr/bin/env python3
"""8.0.2: an HTMLDICT value is its key's markup with the text in another language.

HTMLDICT translates a whole element by its innerHTML (a page subtitle, and since 8.0.2 any paragraph marked `data-i18n-html`), and the engine writes the translation back with
`innerHTML`. Every tag and attribute of the key therefore has to be in each of the six values: a link that lost its `data-page` goes nowhere, a `<strong>` that is not closed bolds the rest of
the card, a `<code>` that was dropped puts the path in the sentence as plain text. Before 8.0.2 one entry (the Exposure subtitle) was checked for this; the other 204 were not.

The test reads each key and each value with the standard HTML parser and compares the start tags (name and attributes) and the end tags as multisets. The text is not compared: that is
what the translation is for. Two controls follow: the population is the size of the table, and the comparison itself fails for a dropped tag, a changed attribute and an extra link.
"""
import html.parser
import sys
import unittest
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_v802_number_templates_i18n as nt  # noqa: E402

LANGS = nt.LANGS


class _Tags(html.parser.HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=False)
        self.starts = Counter()
        self.ends = Counter()

    def handle_starttag(self, tag, attrs):
        self.starts[(tag, tuple(sorted(attrs)))] += 1

    def handle_startendtag(self, tag, attrs):
        self.starts[(tag, tuple(sorted(attrs)))] += 1

    def handle_endtag(self, tag):
        self.ends[tag] += 1


def tags_of(markup):
    p = _Tags()
    p.feed(markup)
    p.close()
    return p.starts, p.ends


def differences(table):
    """[(key, lang, what)] for every value whose tags are not the key's."""
    out = []
    for key, row in table.items():
        sk, ek = tags_of(key)
        for lang in LANGS:
            value = row.get(lang)
            if not isinstance(value, str):
                continue
            sv, ev = tags_of(value)
            for tag, n in (sk - sv).items():
                out.append((key, lang, 'missing %d x <%s %s>' % (n, tag[0], ' '.join('%s="%s"' % a for a in tag[1]))))
            for tag, n in (sv - sk).items():
                out.append((key, lang, 'extra %d x <%s %s>' % (n, tag[0], ' '.join('%s="%s"' % a for a in tag[1]))))
            if ek != ev:
                out.append((key, lang, 'closing tags differ: key %s, value %s' % (dict(ek), dict(ev))))
    return out


class TestHtmldictKeepsTheMarkup(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.table = nt.load('HTMLDICT')

    def test_the_table_is_read_in_full(self):
        self.assertGreater(len(self.table), 200, 'HTMLDICT holds about two hundred entries (%d read)' % len(self.table))
        self.assertTrue(any('<code>' in k for k in self.table), 'the control entries with inline code are read')
        self.assertTrue(any('data-action-btn' in k for k in self.table), 'the control entries with a link that carries data-* attributes are read')

    def test_every_value_has_the_tags_and_attributes_of_its_key(self):
        bad = differences(self.table)
        self.assertEqual(bad, [], '%d values differ from their key in markup (a translation changes the words, not the tags or the attributes):\n%s' % (
            len(bad), '\n'.join('  %s | %s | %s' % (lang, key[:70], what[:120]) for key, lang, what in bad[:20])))

    def test_the_comparison_sees_a_dropped_tag_a_changed_attribute_and_an_extra_link(self):
        key = 'Open <a href="#" data-page="users" class="c-accent">Users</a> and <strong>save</strong> the <code>file</code>.'
        good = dict.fromkeys(LANGS, 'Ouvrir <a href="#" data-page="users" class="c-accent">Utilisateurs</a> et <strong>enregistrer</strong> le <code>fichier</code>.')
        self.assertEqual(differences({key: good}), [], 'control: a value with the same tags passes')
        dropped = dict(good, de='Öffnen Sie <a href="#" data-page="users" class="c-accent">Benutzer</a> und <strong>speichern</strong> die Datei.')
        self.assertTrue(any(w.startswith('missing') for _k, _l, w in differences({key: dropped})), 'a dropped <code> is named')
        unclosed = dict(good, es='Abra <a href="#" data-page="users" class="c-accent">Usuarios</a> y <strong>guarde el <code>archivo</code>.')
        self.assertTrue(any('closing tags differ' in w for _k, _l, w in differences({key: unclosed})), 'a <strong> that is not closed is named')
        moved = dict(good, fr=good['fr'].replace('data-page="users"', 'data-page="user"'))
        self.assertTrue(any(w.startswith('missing') for _k, _l, w in differences({key: moved})), 'a changed attribute is named')
        extra = dict(good, ar=good['ar'] + ' <a href="https://example.test/">more</a>')
        self.assertTrue(any(w.startswith('extra') for _k, _l, w in differences({key: extra})), 'an extra link is named')


if __name__ == '__main__':
    unittest.main()
