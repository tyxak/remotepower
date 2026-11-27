"""8.0.2 — a "Documentation" pointer names a document that is about the thing it sits beside, and a `#section` is a real heading.

`test_v702_doc_pointers` holds that every page has a pointer and that none dangles. It cannot tell a pointer to the right document from
one to a document that merely exists. Read against their cards at 8.0.1, 20 of the 285 pointers of index.html named a document that does not cover the page or card
they sit in: the File manager pointed at the host-configuration guide, the Command Queue at the agent's command-line guide (the queue has
its own section in the fleet guide), Release Signing at the general security notes, Storage backend at the page about disk health, the
Internet (WAN) watch at the network metrics guide, and the Scripts page at the guide to monitoring scripts. Each reads as help and sends a
reader to a page that does not answer the question.

Three holds:

1. Every `#section` of a pointer in index.html is a heading of the document it names (the in-app viewer's own slug rule). Without it the
   viewer opens the top of the document and the pointer reads as broken.
2. The pointers fixed in 8.0.2 stay where they were put (`PAGE_POINTERS`, `SECTION_POINTERS`). A table, not a rule: each line says what the
   page or card is and why the document answers it, so a later edit that moves a pointer has to say why.
3. A pointer's document uses at least one word of the title of the card or page it sits in (`_title_words_found`), unless the pair is in
   `NO_BETTER_DOC` with the reason. It is a coarse rule, chosen because it is robust: a document that never uses one word of the title
   cannot be about it, and a document edit rarely removes the last one. It sees the Internet (WAN) watch pointing at the network metrics
   guide, Wake-on-LAN at the remote access guide, Debug logging at the troubleshooting guide and Process thresholds at the monitors guide,
   and it cannot see the others of the list above (the File manager and the host-configuration guide share the words "file" and "manager"):
   those are held by the two tables, which are decisions, not derivations. The control below plants the pointers the rule can see.

When a new document is written for a page, add its name to that page's set in `PAGE_POINTERS` and point the page at it.
"""
import re
import sys
import unittest
from html.parser import HTMLParser
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_v710_docs_internal_links import _slug, anchors   # noqa: E402  (the viewer's own slug rule)

_ROOT = Path(__file__).resolve().parent.parent
_HTML = _ROOT / 'server' / 'html' / 'index.html'
_DOCS = _ROOT / 'docs'

# ── what a page's pointer is held to ─────────────────────────────────────────────────────────────────────────────────────────────────
# page id -> (documents the page's subtitle may point at, why). A page not listed here is held only by holds 1 and 3.
# The documents named in brackets are planned for 8.0.2 by the documentation work (users-and-roles, tags-and-groups, ssh-keys,
# iac-generator, audit-log, approvals, command-history): they are allowed here so that pointing a page at one is not a second edit.
PAGE_POINTERS = {
    'files': ({'remote-access.md'}, 'its section "Remote file manager" describes this page; host-config.md is the desired-state editor'),
    'iac': ({'ai.md', 'iac-generator.md'}, 'the generator needs the AI provider and says what it masks; terraform-api.md is about driving RemotePower from Terraform and says it is not about this page'),
    'history': ({'bulk-operations.md', 'command-history.md'}, 'bulk-operations.md#audit-trail is the one place that describes the rows of the Recent commands list; agent-commands.md is the agent command line'),
    'cmdqueue': ({'fleet-management.md'}, 'its section "Command queue" is this page'),
    'ssh-keys': ({'remote-access.md', 'ssh-keys.md'}, 'revoking a key found by the audit is the drawer action that remote-access.md describes; security.md does not mention the audit'),
    'signing': ({'fleet-management.md'}, 'its section "Release signing" is this page; signed commands are linked from the card that explains them'),
    'confirmations': ({'mcp.md', 'approvals.md'}, 'mcp.md "Approving a request" is the page'),
    'taxonomy': ({'sites.md', 'tags-and-groups.md'}, 'sites.md describes groups, smart groups and tags in use; fleet-management.md does not'),
    'users': ({'access-review.md', 'users-and-roles.md'}, 'access-review.md reads the Users page row by row; admin-guide.md has one sentence about roles'),
    'audit': ({'security.md', 'audit-log.md'}, 'security.md names the hash-chained audit log and the posture check of this page; no better document exists until audit-log.md'),
    'scripts': ({'scripts.md'}, 'the Script library; custom-scripts.md is the monitoring scripts of the Monitoring page'),
}

# Settings card title -> (documents it may point at, why).
SECTION_POINTERS = {
    'Internet (WAN) watch': ({'network-map.md'}, 'the "Internet (WAN)" card of the Network map is where the watch is read'),
    'Service-dependency link alerts': ({'network-map.md'}, '"Dependency link health" is the card these alerts come from'),
    'Storage backend': ({'scaling.md'}, 'moving the data between JSON, SQLite and PostgreSQL; storage.md is about disk health'),
    'Wake-on-LAN': ({'fleet-management.md'}, '"Reboot, shutdown, Wake-on-LAN"'),
    'Reboot / shutdown blast-radius guardrail': ({'fleet-management.md'}, 'the same section explains the refusal and "Proceed anyway"'),
    'After-hours activity detection': ({'time-periods.md'}, 'the period that defines business hours'),
    'Incident auto-promotion': ({'status-board.md'}, '"Incidents" says what an automatic incident looks like'),
    'Debug logging': ({'settings.md'}, 'the only document that mentions it (Backups); troubleshooting.md does not'),
    'Process thresholds': ({'settings.md'}, 'the only document that mentions them (Alerting)'),
    'GitOps (config from Git)': ({'settings.md'}, 'the only document that mentions it (Integrations)'),
}

# (where, title, document) -> why a pointer whose document uses no word of the title is right anyway. `where` is `page` for a
# subtitle pointer and `card` for a Settings card. A line whose pair no longer exists, or that now passes, fails the test.
NO_BETTER_DOC = {
    ('page', 'Host Control', 'fleet-management.md'): 'the Hosts page is named "Host Control" and the fleet guide is its guide; the title is a name, not a topic',
    ('card', 'Getting started', 'install.md'): 'the checklist links to the install steps; the guide has no section of that name',
    ('card', 'Optional modules', 'autonomy.md'): 'one pointer per module, each to the guide of that module',
}

_STOP = set('the and for with from your this that all any are not can per new its into onto via off out one two use used using has have how what why when who '
            'which page pages host hosts server servers settings setting list lists view views log logs status data info check checks rules rule policy policies'.split())


def _words(s):
    return [w for w in dict.fromkeys(re.findall(r'[a-z][a-z0-9]{2,}', s.lower())) if w not in _STOP]


def _section_text(doc, frag, cache={}):
    """The text of `doc`, or of the section `frag` names when there is one (a heading to the next of the same or a higher level)."""
    if doc not in cache:
        cache[doc] = (_DOCS / doc).read_text(encoding='utf-8', errors='replace')
    txt = cache[doc]
    if not frag:
        return txt
    lines, start, level, seen = txt.split('\n'), None, 0, {}
    for i, ln in enumerate(lines):
        m = re.match(r'(#{1,6})\s+(.*?)\s*#*\s*$', ln)
        if not m:
            continue
        s = _slug(m.group(2))
        n = seen.get(s, 0)
        seen[s] = n + 1
        if (s if n == 0 else '%s-%d' % (s, n)) == frag:
            start, level = i, len(m.group(1))
            break
    if start is None:
        return txt
    out = [lines[start]]
    for ln in lines[start + 1:]:
        m = re.match(r'(#{1,6})\s+', ln)
        if m and len(m.group(1)) <= level:
            break
        out.append(ln)
    return '\n'.join(out)


class _Points(HTMLParser):
    """Every `href="docs/x.md[#frag]"` of index.html with where it sits: the page, the page title, the card (a `.settings-section`) and its title."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = []
        self.page = self.page_title = ''
        self.card = None
        self.cap = None
        self.buf = ''
        self.points = []           # dicts: page, in_subtitle, card_title, doc, frag
        self.cards = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        cls = (a.get('class') or '').split()
        self.stack.append((tag, 'settings-section' in cls, 'page-subtitle' in cls))
        if tag == 'div' and a.get('id', '').startswith('page-') and 'page' in cls:
            self.page, self.page_title = a['id'][5:], ''
        if tag == 'div' and 'page-title' in cls:
            self.cap, self.buf = 'page', ''
        if tag == 'div' and 'settings-section' in cls:
            self.card = {'title': '', 'depth': len(self.stack)}
        if tag == 'div' and 'section-title' in cls and self.card is not None and not self.card['title']:
            self.cap, self.buf = 'card', ''
        if tag == 'a' and (a.get('href') or '').startswith('docs/'):
            m = re.match(r'docs/([A-Za-z0-9._-]+\.md)(?:#([^"]*))?$', a['href'])
            if m:
                self.points.append({'page': self.page, 'page_title': self.page_title, 'in_subtitle': any(s[2] for s in self.stack),
                                    'card': self.card['title'] if self.card else None, 'doc': m.group(1), 'frag': m.group(2) or '',
                                    'line': self.getpos()[0]})

    def handle_endtag(self, tag):
        if self.cap and tag == 'div':
            t = ' '.join(self.buf.split())
            if self.cap == 'page':
                self.page_title = t
            elif self.card is not None:
                self.card['title'] = t
            self.cap = None
        depth = len(self.stack)
        for i in range(len(self.stack) - 1, -1, -1):
            if self.stack[i][0] == tag:
                depth = i + 1
                del self.stack[i:]
                break
        if self.card is not None and depth <= self.card['depth']:
            self.card = None

    def handle_data(self, data):
        if self.cap:
            self.buf += data


def _read():
    p = _Points()
    p.feed(_HTML.read_text(encoding='utf-8'))
    return p.points


def _title_words_found(title, doc, frag):
    """(words of the title, words of it that the document, or the named section, uses)."""
    tw = _words(title)
    body = _section_text(doc, frag).lower()
    return tw, [w for w in tw if w in body]


class TestDocPointerTargets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if not _HTML.exists():
            raise unittest.SkipTest('index.html excluded from this tree')
        cls.points = _read()

    def test_the_reader_finds_the_pointers(self):
        """Control of every hold below: they all pass on an empty list."""
        self.assertGreater(len(self.points), 240)
        self.assertGreater(sum(1 for p in self.points if p['in_subtitle']), 80)
        self.assertGreater(sum(1 for p in self.points if p['card']), 120)
        self.assertGreater(sum(1 for p in self.points if p['frag']), 30)

    def test_every_section_a_pointer_names_is_a_heading(self):
        bad = []
        for p in self.points:
            if not p['frag']:
                continue
            f = _DOCS / p['doc']
            if f.exists() and p['frag'] not in anchors(f.read_text(encoding='utf-8')):
                bad.append('L%d %s#%s' % (p['line'], p['doc'], p['frag']))
        self.assertEqual(bad, [], 'pointers to a section that is not a heading of the document')

    def test_the_pages_fixed_in_8_0_2_point_where_they_were_put(self):
        seen = {}
        for p in self.points:
            if p['in_subtitle'] and p['page'] in PAGE_POINTERS:
                seen.setdefault(p['page'], set()).add(p['doc'])
        for page, (docs, why) in PAGE_POINTERS.items():
            with self.subTest(page=page):
                self.assertIn(page, seen, 'page %s lost its pointer' % page)
                self.assertTrue(seen[page] <= docs, '%s points at %s; allowed %s (%s)' % (page, sorted(seen[page]), sorted(docs), why))

    def test_the_cards_fixed_in_8_0_2_point_where_they_were_put(self):
        seen = {}
        for p in self.points:
            if p['card'] in SECTION_POINTERS:
                seen.setdefault(p['card'], set()).add(p['doc'])
        for title, (docs, why) in SECTION_POINTERS.items():
            with self.subTest(card=title):
                self.assertIn(title, seen, 'the card %r has no pointer (renamed or removed?)' % title)
                self.assertTrue(seen[title] <= docs, '%r points at %s; allowed %s (%s)' % (title, sorted(seen[title]), sorted(docs), why))

    def test_a_pointer_names_a_document_that_uses_a_word_of_its_title(self):
        bad, pairs = [], set()
        for p in self.points:
            if p['page'] == 'docs' or not (p['card'] or p['in_subtitle']):
                continue
            where, title = ('card', p['card']) if p['card'] else ('page', p['page_title'])
            if not (_DOCS / p['doc']).exists():
                continue
            tw, hit = _title_words_found(title, p['doc'], p['frag'])
            if tw and not hit:
                pairs.add((where, title, p['doc']))
                if (where, title, p['doc']) not in NO_BETTER_DOC:
                    bad.append('L%d %s %r -> %s%s' % (p['line'], where, title, p['doc'], '#' + p['frag'] if p['frag'] else ''))
        self.assertEqual(bad, [], 'the document uses no word of the title it is pointed at from: point at one that does, or add the pair to '
                                  'NO_BETTER_DOC with the reason')
        stale = sorted(k for k in NO_BETTER_DOC if k not in pairs)
        self.assertEqual(stale, [], 'NO_BETTER_DOC lines whose pair now passes or no longer exists: delete them')

    def test_the_rule_sees_a_planted_wrong_pointer(self):
        """Control: the rule that passes the pointers above fails four of the 8.0.1 pointers that it can see."""
        for title, doc in (('Internet (WAN) watch', 'network-metrics.md'), ('Wake-on-LAN', 'remote-access.md'), ('Debug logging', 'troubleshooting.md'),
                           ('Process thresholds', 'monitors.md')):
            with self.subTest(title=title):
                tw, hit = _title_words_found(title, doc, '')
                self.assertTrue(tw and not hit, '%r should find no word in %s: %s' % (title, doc, hit))
        tw, hit = _title_words_found('Internet (WAN) watch', 'network-map.md', 'internet-wan')
        self.assertTrue(hit, 'the right pointer finds a word')


if __name__ == '__main__':
    unittest.main()
