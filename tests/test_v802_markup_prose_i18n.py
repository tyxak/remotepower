#!/usr/bin/env python3
"""8.0.2: the prose in index.html has a translation, at ceiling zero.

The older gates read the markup by category (buttons, options, table headers, labels, section titles, page subtitles, and the placeholder, title and aria-label of an element). A sentence
that sits in a `<p class="hint">`, a `<div>` empty state or a `<li>` belonged to none of them, so 120 such texts had no entry at 8.0.2: "Checking vault status…", "No credentials
yet.", "Click Refresh to load findings.", the hints under the fields of a dialog. This test reads every text node of index.html the way the engine does (the text between tags, one node at a
time, outside code, pre, script, style, a page subtitle, a paragraph marked data-i18n-html, the Documentation page and the app name) and asks for a translation in all six languages:
an entry in DICT, or a text the engine itself turns into the language (a number template such as "{1} maintenance windows active", a label prefix, a name slot).

What counts as prose: three letters in a row, two words or more, a capital letter, a digit or a quote first, and no code in it. A product or standard name is listed in `KEPT_ENGLISH` with
its reason. The 120 texts of 8.0.2 are all closed: a sentence that goes on around a code span or a link is a paragraph marked `data-i18n-html` (HTMLDICT holds it whole, in the order each language
needs), a label in front of a name that a script fills in is a DICT entry of its own. A text that comes back fails by name.

A second population holds the pieces: every text node with four letters in a row that the first population does not read (the continuation after a code span or a link, a dash that opens the
rest of a sentence, an option that is a name). The engine translates a text node by its whole text, so a paragraph whose first node has an entry and whose rest has none reads half in one
language. Each piece is translated, listed in `KEPT_FRAGMENTS` (a name or a keyword, with its reason) or in `RECORDED_FRAGMENTS` (a script writes a value into the middle of the sentence, so a
template in the source has to come first; each entry says where, and leaves the list when it is translated or gone).

Planted faults (run by hand, recorded here, each failed the test and the file was put back byte for byte): a new `<p class="hint">Zzz ...</p>` in index.html is named by the main test; a name in
KEPT_ENGLISH that is not in the markup is named by the kept test; a new continuation piece with no entry, a stale kept fragment, a recorded piece that got an entry and the mark of a paragraph taken
off are named by the fragment tests.
"""
import html.parser
import re
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from i18n_engine import LANGS, dict_rows, unchanged_by_engine  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
INDEX = ROOT / 'server' / 'html' / 'index.html'

# names and standards, spelled the same in every language, each with the reason
KEPT_ENGLISH = {
    'ANSSI BP-028': 'the name of a hardening guide',
    'AWS EC2': 'a product name',
    'Anthropic (Claude)': 'a provider name',
    'Bearer <token>': 'the shape of an HTTP header a person types',
    'CIS / PCI-DSS / STIG / OSPP': 'the names of compliance profiles',
    'ECDSA P-384': 'an algorithm name',
    'Essential Eight': 'the name of a framework',
    'Google Cloud': 'a provider name',
    'Grafana Loki': 'a product name',
    'Grafana legacy alerting': 'a product feature name',
    'Hetzner Cloud': 'a provider name',
    'Home Assistant': 'a product name',
    'Lenovo ClientID': 'the field name the vendor uses',
    'Nagios / Icinga': 'product names',
    'OpenAI (ChatGPT)': 'a provider name',
    'PCI DSS': 'the name of a standard',
    'Prometheus Alertmanager (also Grafana unified alerting)': 'product names',
    'RSA 2048': 'an algorithm name',
    'RemotePower — Linux Fleet Manager': 'the product name with its tagline, the title of the sign-in page',
    'SOC 2': 'the name of a standard',
    'Server Camp': 'a product name',
    'Splunk HEC': 'a product name',
    'Uptime Kuma (JSON)': 'a product name and a format',
    'Zabbix (XML)': 'a product name and a format',
    '5 fields: min hour dom mon dow': 'the names of the five cron fields, as a person types them',
}

# The second population: a piece of a sentence, one text node that is not a whole sentence of two words that starts with a capital: the continuation after a code span or a link ("and you paste
# that URL into it."), a bracket or a dash that opens one ("— traffic records ..."), an option that is a name ("Cloudflare"). The engine translates a text node by its whole text, so a paragraph
# whose first node has an entry and whose rest has none reads half in one language, which the first population cannot see. A name or a keyword is listed with its reason.
KEPT_FRAGMENTS = {
    'AbuseIPDB': 'a service name', 'Authentik': 'a product name', 'Azure': 'a provider name', 'Chocolatey': 'a product name', 'Cloudflare': 'a provider name', 'DKIM': 'a standard', 'Debian': 'a distribution name',
    'Debian/Ubuntu': 'distribution names', 'DeepSeek': 'a provider name', 'DigitalOcean': 'a provider name', 'Elasticsearch': 'a product name', 'GitHub': 'a service name',
    'HEAD': 'an HTTP method', 'HIPAA': 'the name of a standard', 'Lenovo': 'a vendor name', 'MTTR': 'a standard metric abbreviation', 'OPNsense': 'a product name', 'OpenAI': 'a provider name',
    'PKCS#12': 'a file format', 'PostgreSQL': 'a product name', 'PowerShell': 'a product name', 'Pushgateway': 'a product name', 'RHEL/Fedora': 'distribution names', 'RemotePower': 'the product name',
    'RouterOS': 'a product name', 'SQLite': 'a product name', 'SniffCat': 'a service name', 'Syslog': 'a protocol name', 'Terraform': 'a product name', 'Ubuntu': 'a distribution name',
    'Windows': 'a product name', 'iPXE': 'a product name',
    'become (sudo)': 'the Ansible keyword of the checkbox, written as the playbook writes it', 'docker compose': 'a command a person types',
    'plan / apply / destroy': 'the Terraform verbs a person types', '· FreeIPA:': 'a product name in a list of filter examples', '· OpenLDAP:': 'a product name in a list of filter examples',
    'openclaw — local (WebSocket gateway)': 'a product name with the kind of server it is', 'opencode — local (agent server)': 'a product name with the kind of server it is',
}
# Pieces that are split by a value a script writes into the middle of the sentence (a time, a count, a path): a text node cannot carry the slot, so each needs a template in the source
# (a one-line hunk in the script that writes the value) before it can be translated. Each entry leaves this list when it is translated or gone; a new piece never joins it silently.
RECORDED_FRAGMENTS = {
    'ℹ Showing live data from agent (collected': 'host configuration banner: a time is written into the sentence (app-hostconfig.js, hc-info-ts)',
    ') — no desired config saved yet. Edit any section and click': 'host configuration banner, after the time',
    'to set it as desired.': 'host configuration banner, after the Save button name',
    'package-upgrade runs from this host. Output is captured by the agent and sent on the next heartbeat after the run completes.': 'the upgrade log subtitle: a count is written into the sentence (update-logs-capacity)',
    'of month, at': 'the schedule builder: the words around two selects and a time input',
}

VOID = {'br', 'hr', 'img', 'input', 'meta', 'link', 'wbr', 'area', 'base', 'col', 'embed', 'source', 'track'}
SKIP_TAGS = {'script', 'style', 'code', 'pre', 'kbd', 'samp', 'textarea', 'svg', 'noscript'}


class _Walk(html.parser.HTMLParser):
    def __init__(self, relaxed=False):
        super().__init__(convert_charrefs=True)
        self.stack = []
        self.found = []
        self.relaxed = relaxed

    def handle_starttag(self, tag, attrs):
        if tag in VOID:
            return
        a = dict(attrs)
        cls = (a.get('class') or '').split()
        skip = (tag in SKIP_TAGS or 'page-subtitle' in cls or 'logo-text' in cls or 'data-i18n-html' in a or 'data-no-i18n' in a or 'data-i18n-park' in a
                or a.get('id') == 'page-docs')
        self.stack.append((tag, skip))

    def handle_endtag(self, tag):
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                del self.stack[i:]
                break

    def handle_data(self, data):
        if any(skip for _tag, skip in self.stack):
            return
        text = re.sub(r'\s+', ' ', data).strip()
        if self.relaxed:
            if len(text) < 4 or not re.search(r'[A-Za-z]{4}', text):
                return
            if re.search(r'[{}]|\$\{|=>', text) or re.fullmatch(r'[a-z0-9_./:#\-\[\]]+', text):
                return
            self.found.append(text)
            return
        if len(text) < 3 or not re.search(r'[A-Za-z]{3}', text) or len(text.split()) < 2:
            return
        if re.search(r'[{}]|\$\{|=>', text) or re.fullmatch(r'[a-z0-9_./:#\-\[\]]+', text):
            return
        if not re.match('[A-Z0-9"“(…✓✗]', text):
            return
        self.found.append(text)


def prose_nodes(markup):
    walk = _Walk()
    walk.feed(markup)
    return set(walk.found)


def fragment_nodes(markup):
    """The text nodes with four letters in a row that the first population does not hold: the pieces of a sentence, single words, options that are names."""
    walk = _Walk(relaxed=True)
    walk.feed(markup)
    return set(walk.found) - prose_nodes(markup)


def english_somewhere(nodes):
    """The texts the engine leaves in English in at least one of the six languages (None without node). A text counts as translated when DICT holds it in all six languages or when the
    engine turns it into another text in all six (a number template, a label prefix, a name slot): '0 maintenance windows active' has no DICT entry of its own and reads German."""
    left = unchanged_by_engine(sorted(nodes))
    if left is None:
        return None
    return {s for lang in LANGS for s in left.get(lang, [])}


def untranslated(nodes, rows, english, kept=None):
    kept = KEPT_ENGLISH if kept is None else kept
    return sorted(t for t in nodes if t not in kept and not (set(LANGS) <= rows.get(t, set()) or t not in english))


class TestMarkupProse(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        markup = INDEX.read_text(encoding='utf-8')
        cls.nodes = prose_nodes(markup)
        cls.fragments = fragment_nodes(markup)
        cls.rows = dict_rows()
        cls.english = english_somewhere(cls.nodes | cls.fragments)
        if cls.english is None:
            raise unittest.SkipTest('node is not installed: the engine cannot be run')

    def test_the_predicate_counts_a_dict_entry_or_an_engine_translation_and_names_the_rest(self):
        full = {'Has an entry': set(LANGS), 'Half an entry': {'de'}}
        english = {'Has an entry', 'Half an entry', 'Nothing at all', 'Gone in one language'}
        nodes = {'Has an entry', 'Half an entry', 'Nothing at all', 'Gone in one language', 'The engine translates this', 'Product Name'}
        got = untranslated(nodes, full, english)
        self.assertEqual(got, ['Gone in one language', 'Half an entry', 'Nothing at all'],
                         'control: an entry in all six languages and a text the engine changes in every language pass (not in `english`); a half entry and a text the engine leaves in one language are named')

    def test_the_walk_reads_prose_and_leaves_the_rest(self):
        planted = ('<div id="page-docs"><p>Zzz documentation prose stays out</p></div>'
                   '<p class="hint">Zzz a plain hint</p><code>zzz code text here</code><div class="page-subtitle">Zzz a subtitle</div>'
                   '<p data-i18n-html>Zzz a <strong>marked paragraph</strong></p><script>var zzz = "Zzz in a script";</script>'
                   '<span>zzz lower case</span><span>OK</span><li><strong>Zzz first</strong> and the second piece</li><template><p>Zzz in a template</p></template>')
        got = prose_nodes(planted)
        self.assertEqual(got, {'Zzz a plain hint', 'Zzz first', 'Zzz in a template'},
                         'control: only prose outside the excluded containers is read (a node that starts with a lower-case letter is a fragment and is not read)')

    def test_the_population_is_not_empty(self):
        self.assertGreater(len(self.nodes), 2500, 'index.html holds about three thousand prose text nodes (%d)' % len(self.nodes))
        self.assertIn('Checking vault status…', self.nodes)

    def test_every_prose_text_of_index_html_is_translated_or_a_kept_name(self):
        new = untranslated(self.nodes, self.rows, self.english)
        self.assertEqual(new, [], '%d English texts in index.html are not translated in all six languages (add an entry to DICT in i18n.js; a sentence that goes on around a code span or a link '
                         'is a paragraph: mark the element data-i18n-html and add its markup to HTMLDICT; a product or standard name goes into KEPT_ENGLISH with its reason):\n%s' % (
                             len(new), '\n'.join('  ' + t[:140] for t in new[:30])))

    def test_the_fragment_walk_reads_pieces_and_leaves_the_sentences_to_the_first_population(self):
        planted = ('<p>Zzz a whole sentence of words <code>x</code> and the piece after the code that goes on</p><li><strong>Zzz Label</strong> — a dash that opens the rest of it</li>'
                   '<option>Zzzname</option><span>(ok)</span><div class="page-subtitle">zzz inside a subtitle</div><p data-i18n-html>zzz a marked paragraph piece</p><code>zzzz in code only</code>')
        got = fragment_nodes(planted)
        self.assertEqual(got, {'and the piece after the code that goes on', '— a dash that opens the rest of it', 'Zzzname'},
                         'control: the second population is the pieces, the sentence that starts with a capital belongs to the first, and what sits in code, a subtitle or a marked paragraph is left out')

    def test_the_second_population_is_not_empty(self):
        self.assertGreater(len(self.fragments), 900, 'index.html holds about 1,100 pieces of this kind (%d)' % len(self.fragments))
        self.assertIn('Cloudflare', self.fragments)
        self.assertIn('of month, at', self.fragments)

    def test_every_piece_of_a_sentence_is_translated_a_kept_name_or_recorded(self):
        new = [t for t in untranslated(self.fragments, self.rows, self.english, kept=KEPT_FRAGMENTS) if t not in RECORDED_FRAGMENTS]
        self.assertEqual(new, [], '%d pieces of index.html are English in at least one language (a sentence that goes on after a code span or a link is a paragraph: mark the element '
                         'data-i18n-html and add its markup to HTMLDICT; a short label or option gets a DICT entry; a name goes into KEPT_FRAGMENTS with its reason):\n%s' % (
                             len(new), '\n'.join('  ' + t[:140] for t in new[:30])))

    def test_a_kept_fragment_is_still_in_the_markup_and_a_recorded_one_still_needs_work(self):
        gone = sorted(t for t in list(KEPT_FRAGMENTS) + list(RECORDED_FRAGMENTS) if t not in self.fragments)
        self.assertEqual(gone, [], 'these are listed but no piece of index.html reads like that any more: delete them from KEPT_FRAGMENTS or RECORDED_FRAGMENTS')
        done = sorted(t for t in RECORDED_FRAGMENTS if t not in untranslated({t}, self.rows, self.english, kept={}))
        self.assertEqual(done, [], 'these recorded pieces have a translation now: delete them from RECORDED_FRAGMENTS')
        both = sorted(t for t in KEPT_FRAGMENTS if set(LANGS) <= self.rows.get(t, set()))
        self.assertEqual(both, [], 'these names have a DICT entry in six languages and are listed as kept in English too: delete them from KEPT_FRAGMENTS')

    def test_a_kept_name_is_still_in_the_markup(self):
        gone = sorted(t for t in KEPT_ENGLISH if t not in self.nodes)
        self.assertEqual(gone, [], 'these names are listed as kept in English but no text node reads like that any more: delete them from KEPT_ENGLISH')

    def test_a_kept_name_is_not_also_translated(self):
        both = sorted(t for t in KEPT_ENGLISH if set(LANGS) <= self.rows.get(t, set()))
        self.assertEqual(both, [], 'these names have a DICT entry in six languages and are listed as kept in English too: delete them from KEPT_ENGLISH')


if __name__ == '__main__':
    unittest.main()
