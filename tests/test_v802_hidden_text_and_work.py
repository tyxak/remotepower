#!/usr/bin/env python3
"""8.0.2: two things the independent readers of the release found in the pure text helpers, each run again before it was fixed.

  * a news feed of 2 MB stalled the poll for two minutes. The markup stripper of the feed reader was `<[^>]*>`, which reads from every `<` to the end of the text when there is no `>`, and
    `&lt;` is four bytes of feed for one `<`: time grew with the square of the text. The stripper cannot match across a `<` now, and an element is looked at up to 100,000 characters;
  * the characters that hide or reorder text were taken out of three of the eight text paths only. The feed reader's text, the name of a host in a news alert and the directory of the Agent
    console had none of it (the console refuses a path that holds one, since taking it out would name another folder), and the tag characters of U+E0000 to U+E007F, which print as nothing and
    spell text no reader sees, were in none of them.
The planted faults are in `<scratchpad>/spec_hidden.py`.
"""
import re
import sys
import threading
import time
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

import console_cwd  # noqa: E402
import news_watch  # noqa: E402
import sanitize  # noqa: E402

RLO, ZWSP, TAG_A, TAG_CANCEL = '\u202e', '\u200b', '\U000e0041', '\U000e007f'


def within(seconds, fn):
    """fn() in a thread that is given `seconds`: its result, or a failed test when it is still running (an old, quadratic reader would run for minutes and keep the whole test run waiting)."""
    out = {}
    t = threading.Thread(target=lambda: out.update(got=fn()), daemon=True)
    t0 = time.monotonic()
    t.start()
    t.join(seconds)
    if t.is_alive():
        raise AssertionError('still running after %d seconds' % seconds)
    out['seconds'] = time.monotonic() - t0
    return out


def rss(title='t', description='d', extra=''):
    return ('<?xml version="1.0"?><rss version="2.0"><channel><title>%s</title><item><title>%s</title><link>https://example.org/a</link><guid>g1</guid>'
            '<description>%s</description></item>%s</channel></rss>' % (title, title, description, extra)).encode('utf-8')


class TestTheTagCharactersAreHidden(unittest.TestCase):
    def test_tag_characters_are_taken_out(self):
        self.assertEqual(sanitize.strip_hidden('a' + TAG_A + 'b' + TAG_CANCEL + 'c'), 'abc')
        self.assertEqual(sanitize.strip_hidden(chr(0xE0001) + ''.join(chr(0xE0000 + n) for n in range(0x20, 0x80)) + 'x'), 'x', 'every assigned character of the block: the language tag, the space to the tilde, the cancel tag')
        self.assertEqual(sanitize._sanitize_str('ho' + TAG_A + 'st', 20), 'host')

    def test_what_is_kept_is_kept(self):
        """The joiners and the variation selectors spell Persian, Hindi and emoji, and the block next to the tags is the supplement of variation selectors."""
        for text in ('\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645', 'क्\u200dष', '\u2764\ufe0f', '\U0001f468\u200d\U0001f4bb', 'x\U000e0100y', 'plain', 'Zoë 中文'):
            self.assertEqual(sanitize.strip_hidden(text), text, repr(text))

    def test_the_old_set_is_still_taken_out(self):
        self.assertEqual(sanitize.strip_hidden(RLO + 'a' + ZWSP + 'b\ufeff\u2028'), 'ab')


class TestTheFeedReaderIsLinearAndCleanCleans(unittest.TestCase):
    def test_a_run_of_less_than_signs_costs_the_length_of_the_run(self):
        for n in (60_000, 120_000):
            out = within(10, lambda n=n: news_watch._clean('the visible words ' + '<' * n, 200))
            self.assertEqual(out['got'], 'the visible words ' + '<' * (200 - len('the visible words ')))
            self.assertLess(out['seconds'], 2.0, 'it was minutes for the run a 2 MB feed can spell')

    def test_a_feed_of_two_megabytes_of_escaped_less_than_signs_is_read_in_a_moment(self):
        data = rss(description='&lt;' * 450_000 + 'tail')
        self.assertLess(len(data), news_watch.MAX_FEED_BYTES)
        out = within(20, lambda: news_watch.parse_feed(data))
        feed = out['got']
        self.assertLess(out['seconds'], 3.0)
        self.assertEqual(len(feed['items']), 1)
        self.assertLessEqual(len(feed['items'][0]['summary']), news_watch.TEXT_LEN)

    def test_a_long_run_in_the_title_and_the_guid_too(self):
        data = rss(title='&lt;' * 100_000 + 'T')
        self.assertLess(within(20, lambda: news_watch.parse_feed(data))['seconds'], 3.0)

    def test_markup_is_still_taken_out_and_entities_read(self):
        self.assertEqual(news_watch._clean('<p>Tom &amp; <b>Jerry</b></p>', 50), 'Tom & Jerry')
        self.assertEqual(news_watch._clean('a &lt;b&gt;c&lt;/b&gt; d', 50), 'a c d')
        self.assertEqual(news_watch._clean('x <script>alert(1)</script> y', 50), 'x alert(1) y')

    def test_an_opening_sign_that_opens_no_tag_is_text(self):
        self.assertEqual(news_watch._clean('1 < 2', 50), '1 < 2')
        self.assertEqual(news_watch._clean('3 > 2', 50), '3 > 2')
        self.assertEqual(news_watch._clean('a <b <i>c</i>', 50), 'a <b c', 'the tag that is closed goes, the sign before it that never was one stays')

    def test_what_is_looked_at_is_bounded_and_a_long_markup_head_still_leaves_the_text(self):
        head = '<img src="data:image/png;base64,' + 'A' * 90_000 + '">'
        self.assertEqual(news_watch._clean(head + 'the words', 50), 'the words', 'ninety thousand characters of markup before the text')
        self.assertEqual(news_watch._clean('<' + 'x' * (news_watch.MAX_CLEAN_INPUT + 10) + '> late', 50), '<' + 'x' * 49, 'beyond the bound nothing is read: a tag not closed inside it stays as the text it is')

    def test_text_that_hides_or_reorders_is_taken_out_of_every_field(self):
        data = rss(title='Bad' + RLO + 'news' + TAG_A, description='<p>sum' + ZWSP + 'mary' + TAG_A + '</p>')
        feed = news_watch.parse_feed(data)
        self.assertEqual(feed['title'], 'Badnews')
        self.assertEqual((feed['items'][0]['title'], feed['items'][0]['summary']), ('Badnews', 'summary'))

    def test_the_name_of_a_host_in_an_alert_is_one_clean_line(self):
        self.assertEqual(news_watch._host_name('d1', {'name': 'web' + RLO + '01' + TAG_A + '\n'}), 'web01')
        self.assertEqual(news_watch._host_name('d1', {'name': RLO + TAG_A}), 'd1', 'a name that is only hidden is no name')
        self.assertEqual(news_watch._host_name('d1', {'name': 'x' * 80}), 'x' * 64)

    def test_no_server_module_strips_markup_with_a_pattern_that_reads_to_the_end(self):
        """A population guard over the whole server: `<[^>]*>` and `<[^>]+>` are quadratic on a run of `<`. The linear form excludes the opening sign too."""
        bad = []
        for path in sorted((_ROOT / 'server').rglob('*.py')):
            text = path.read_text(encoding='utf-8')
            for m in re.finditer(r'''<\[\^>\][*+]>''', text):
                bad.append('%s:%d' % (path.relative_to(_ROOT), text.count('\n', 0, m.start()) + 1))
        self.assertEqual(bad, [])
        self.assertGreater(len(list((_ROOT / 'server').rglob('*.py'))), 100, 'the population is the server')

    def test_the_guard_sees_the_old_pattern(self):
        self.assertTrue(re.search(r'''<\[\^>\][*+]>''', 'x = re.compile(r"<[^>]*>")'))
        self.assertTrue(re.search(r'''<\[\^>\][*+]>''', "re.sub(r'<[^>]+>', '', s)"))
        self.assertFalse(re.search(r'''<\[\^>\][*+]>''', 'x = re.compile(r"<[^<>]*>")'))


class TestTheConsoleDirectoryIsRefusedWhenItHides(unittest.TestCase):
    def test_a_path_that_hides_or_reorders_text_is_refused_and_not_edited(self):
        for bad in ('/home/a' + RLO + 'b', '/home/a' + ZWSP, '/tmp/' + TAG_A + 'x', 'C:\\Users\\a\u2066b'):
            for shell in ('sh', 'ps'):
                self.assertIsNone(console_cwd.clean_cwd(bad, shell), repr(bad))

    def test_what_was_accepted_is_accepted(self):
        for ok in ('/home/zoë/中文', 'C:\\Users\\Zoë', '/srv/my dir', '', None):
            self.assertEqual(console_cwd.clean_cwd(ok, 'sh'), ok or '', repr(ok))
        self.assertEqual(console_cwd.clean_cwd('\u0645\u06cc\u200c\u062e', 'sh'), '\u0645\u06cc\u200c\u062e', 'a zero-width non-joiner is part of a Persian name')


if __name__ == '__main__':
    unittest.main()
