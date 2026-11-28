#!/usr/bin/env python3
"""8.0.2: the API Keys page does not call its keys non-expiring.

The Create API key dialog has an optional Expires date and the table an Expires column, so a key does not expire unless you set a date. The page subtitle, the sidebar tooltip, the
documentation card and a dashboard tip all said "non-expiring"; they say the expiry is optional now, and the dictionary entries follow in the six languages.
"""
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from i18n_engine import LANGS, dict_rows  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
HTML = (ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
APP = (ROOT / 'server' / 'html' / 'static' / 'js' / 'app.js').read_text(encoding='utf-8')
I18N = (ROOT / 'server' / 'html' / 'static' / 'js' / 'i18n.js').read_text(encoding='utf-8')

SUBTITLE = 'Named keys for scripts and CI pipelines, with an optional expiry'
TOOLTIP = 'Named API keys for scripts and CI pipelines, with an optional expiry'
CARD = '(Admin) — tokens for automation, with an optional expiry'
CARD_FULL = 'API Keys page (Admin) — tokens for automation, with an optional expiry'
TIP = 'A full REST API with named keys lets you wire RemotePower into the rest of your tooling.'
OLD = ('Named non-expiring keys for scripts and CI pipelines', 'Named non-expiring API keys for scripts and CI pipelines', '(Admin) — non-expiring tokens for automation',
       'API Keys page (Admin) — non-expiring tokens for automation', 'A full REST API with named, non-expiring keys lets you wire RemotePower into the rest of your tooling.')


class TestThePageTexts(unittest.TestCase):

    def test_the_subtitle_says_the_expiry_is_optional(self):
        m = re.search(r'<div class="page-title">API Keys</div><div class="page-subtitle">(.*?)</div>', HTML)
        self.assertIsNotNone(m, 'the API Keys page header was not found')
        self.assertTrue(m.group(1).startswith(SUBTITLE + ' <a href="docs/api.md"'), m.group(1))

    def test_the_sidebar_tooltip_the_card_and_the_tip_say_so_too(self):
        self.assertIn('data-page="apikeys" title="' + TOOLTIP + '"', HTML)
        self.assertIn('<strong>API Keys page</strong> ' + CARD + '</summary>', HTML)
        self.assertIn('"' + TIP + '"', APP)

    def test_nothing_on_the_page_calls_the_keys_non_expiring(self):
        self.assertNotIn('non-expiring', HTML.replace('Leave blank for a non-expiring key', ''))
        self.assertNotIn('non-expiring', APP)

    def test_the_dialog_still_has_the_optional_date_the_texts_name(self):
        # from the dialog's own element to its label, and no further than the next dialog (a window of a fixed length would be a guess: tests/test_srcpin_ratchet.py)
        self.assertRegex(HTML, r'(?s)id="apikey-create-modal"(?:(?!class="modal-overlay").)*?<label class="form-label">Expires \(optional\)</label><input type="date" id="apikey-expires"')


class TestTheDictionary(unittest.TestCase):

    def test_each_new_text_has_all_six_languages(self):
        rows = dict_rows()
        for key in (SUBTITLE, TOOLTIP, CARD, CARD_FULL, TIP):
            self.assertEqual(sorted(set(LANGS) - rows.get(key, set())), [], key)

    def test_the_text_with_the_documentation_link_is_translated_too(self):
        key = SUBTITLE + ' <a href=\\"docs/api.md\\" class=\\"c-accent\\">Documentation</a>'
        i = I18N.index('"' + key + '"')
        row = I18N[i:I18N.index('\n', i)]
        for lang in LANGS:
            self.assertIn('"' + lang + '":', row, lang)

    def test_the_old_sentences_are_gone_from_the_dictionary(self):
        rows = dict_rows()
        for old in OLD:
            self.assertNotIn(old, rows, old)
            self.assertNotIn('"' + old, I18N)


if __name__ == '__main__':
    unittest.main()
