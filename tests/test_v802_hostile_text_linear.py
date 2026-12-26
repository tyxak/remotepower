#!/usr/bin/env python3
"""8.0.2: four readers of text that somebody else chooses took time in proportion to the square of the text, and now read it once.

Found by timing every constant regular expression of the shipped code against hostile text (a run of blanks, of line breaks, of one letter, of quotes) and then the functions that
call the ones that were slow, with the caps the ingest paths really have. Each is a reader that a party outside the operator's own team feeds:

  * the secret scrubber of the RAG corpus (`rag_index._scrub_script_body`): its indentation was `\\s*`, which also ran over the blank lines before the line, so a run of line breaks
    was read again by every line of it. A ticket that came in by e-mail carries up to 8,000 characters: 8,000 line breaks took 2.3 seconds, for every rebuild of the index;
  * the challenge of an image registry (`image_registry._parse_challenge`): a name was looked for from every letter of a long word, so a header of 64 KB (what the HTTP client keeps)
    took 22 seconds. The registry is somebody else's server, and the host that runs an image chooses which one;
  * the three web patterns of the brute-force detector: the first word of the line was tried again for each shorter word, 1.8 ms for a line of 1,024 characters and one pattern, for
    the 100 lines of a unit and two web units a request of a host that chooses its log lines;
  * the log prefix of a RouterOS firewall line (`appliance_evidence._ros_prefix`): 19 ms for a line of 1,861 characters, so nearly 4 seconds for the 200 lines of one syslog post;
  * the options of an apt source line (`repo_inventory._OPT_RE`): a name was looked for from every letter of a long word, 0.1 s for 8,000 letters of a repository file a host reports
    (the file is cut at 12 KB, ten of them are kept: about a second of one heartbeat);
  * the pointer sentence of a Cloudflare error (`edge_evidence._cf_error`): a run of blanks in the message was read again from each of them.

Time is the CPU time of this process, so a busy machine does not fail the test. Each test also holds the new reading to the old one: the old pattern is written out here and the two
give the same answer on random text (the web patterns differ only for a line that glues the quoted request to its first word, which no web server writes).
"""
import ast
import os
import random
import re
import sys
import tempfile
import time
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_CGI = _ROOT / 'server' / 'cgi-bin'
sys.path.insert(0, str(_CGI))
os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-linear-'))

sys.path.insert(0, str(Path(__file__).resolve().parent))
from cpu_timing import no_collection  # noqa: E402
import appliance_evidence as AE  # noqa: E402
import edge_evidence as EE  # noqa: E402
import image_registry as IR  # noqa: E402
import rag_index as RAG  # noqa: E402
import repo_inventory as RI  # noqa: E402


def cpu(fn, *args):
    with no_collection():
        t0 = time.process_time()
        out = fn(*args)
        return time.process_time() - t0, out


class TestTheScrubberOfTheIndex(unittest.TestCase):
    OLD = re.compile(
        r'(?im)^(\s*(?:export\s+)?[A-Za-z0-9_]*'
        r'(?:password|passwd|secret|token|api[_-]?key|apikey|passphrase|'
        r'private[_-]?key|access[_-]?key|client[_-]?secret|bearer|credential)'
        r'[A-Za-z0-9_]*)\s*([:=])\s*\S.*$')

    def test_a_run_of_line_breaks_is_read_once(self):
        for text in ('\n' * 8000, ' \n' * 4000, '\n'.join(['  '] * 4000), '\r\n' * 4000):
            secs, out = cpu(RAG._scrub_script_body, text)
            self.assertLess(secs, 0.5, 'a text of %d characters took %.2f s (it took 2.3 s before)' % (len(text), secs))
            self.assertEqual(out, text, 'nothing in it is a secret')

    def test_a_secret_is_still_taken_out_wherever_its_line_stands(self):
        for text, secret in (('\n\n\n  export DB_PASSWORD=hunter2\n', 'hunter2'), ('x=1\n\tapi_key: abc123def\n', 'abc123def'), ('TOKEN=\n\nPASSWORD=hunter2\n', 'hunter2'),
                             ('  SECRET = s3cret\n', 's3cret'), ('a\n' * 3000 + 'passphrase=zzzz1\n', 'zzzz1'), ('\n' * 3000 + 'client_secret: qq9\n', 'qq9')):
            out = RAG._scrub_script_body(text)
            self.assertNotIn(secret, out, repr(text[:60]))
            self.assertIn('<REDACTED-SECRET>', out)

    def test_the_new_pattern_gives_the_old_answer_on_random_text(self):
        rng = random.Random(7)
        toks = ['\n', '\n', '\r\n', ' ', '  ', '\t', ' ', ' ', '\x0b', '\x0c', 'export ', 'export\t', 'export\n', 'PASSWORD', 'db_password', 'token', 'TOKEN', 'api_key', 'API-KEY',
                'secret', 'x', 'foo', '=', ':', ' = ', '= ', ':\n', '=\n', 'value', 'abc123', '#', '"', "'", '$', 'AUTH_TOKEN', 'path', 'author', 'Bearer abc', '\n\n\n']
        new = RAG._SCRIPT_SECRET_ASSIGN_RE
        self.assertNotEqual(new.pattern, self.OLD.pattern, 'control: the two are different patterns')
        differ = []
        for _ in range(30000):
            s = ''.join(rng.choice(toks) for _ in range(rng.randint(0, 24)))
            if self.OLD.sub(r'\1\2 <REDACTED-SECRET>', s) != new.sub(r'\1\2 <REDACTED-SECRET>', s):
                differ.append(s)
        self.assertEqual(differ[:3], [])


class TestTheChallengeOfARegistry(unittest.TestCase):
    OLD = re.compile(r'(\w+)="([^"]*)"')

    def test_a_long_word_is_not_read_again_from_each_letter(self):
        for header in ('a' * 65536 + '!', 'Bearer ' + 'a' * 8000 + '!', 'x' * 8192):
            secs, params = cpu(IR._parse_challenge, header)
            self.assertLess(secs, 0.05, 'a header of %d characters took %.2f s (22 s for 64 KB before)' % (len(header), secs))
            self.assertEqual(params, {})

    def test_a_real_challenge_is_read(self):
        h = 'Bearer realm="https://auth.docker.io/token",service="registry.docker.io",scope="repository:library/nginx:pull"'
        self.assertEqual(IR._parse_challenge(h), {'realm': 'https://auth.docker.io/token', 'service': 'registry.docker.io', 'scope': 'repository:library/nginx:pull'})
        self.assertEqual(IR._parse_challenge(None), {})
        # what is past the limit is not read: a challenge never has the size
        far = 'Bearer ' + ' ' * IR._CHALLENGE_MAX + 'realm="https://far.example/token"'
        self.assertEqual(IR._parse_challenge(far), {})

    def test_the_new_pattern_gives_the_old_answer_on_random_headers(self):
        rng = random.Random(3)
        toks = ['Bearer ', 'Basic ', 'realm', 'service', 'scope', '=', '"', '"x"', ',', ' ', 'a', 'é', '_', '-', '1', '\t', ':', '/']
        differ = []
        for _ in range(30000):
            s = ''.join(rng.choice(toks) for _ in range(rng.randint(0, 20)))
            if dict(self.OLD.findall(s)) != IR._parse_challenge(s):
                differ.append(s)
        self.assertEqual(differ[:3], [])


def _web_patterns():
    """The three patterns of _BRUTE_PATTERNS['web'] in api.py, read from the syntax tree (the module is not imported: it takes seconds and a data directory)."""
    tree = ast.parse((_CGI / 'api.py').read_text(encoding='utf-8'))
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == '_BRUTE_PATTERNS' for t in node.targets) and isinstance(node.value, ast.Dict):
            for k, v in zip(node.value.keys, node.value.values):
                if isinstance(k, ast.Constant) and k.value == 'web':
                    out = []
                    for call in v.elts:
                        flags = re.I if any(isinstance(a, ast.Attribute) and a.attr == 'I' for a in call.args[1:]) else 0
                        out.append(re.compile(ast.literal_eval(call.args[0]), flags))
                    return out
    raise AssertionError('_BRUTE_PATTERNS["web"] was not found in api.py')


class TestTheWebPatternsOfTheBruteForceDetector(unittest.TestCase):
    OLD = [re.compile(r'^(\S+).*"POST /wp-login\.php', re.I), re.compile(r'^(\S+).*"POST /xmlrpc\.php', re.I), re.compile(r'^(\S+).*" 40[13] ')]

    def test_a_line_of_one_long_word_costs_next_to_nothing(self):
        pats = _web_patterns()
        self.assertEqual(len(pats), 3, 'control: the three web patterns were found')
        # 100 lines, the number a unit keeps. The first shape is the dear one: a line that is one word of quotes was tried again for each shorter word (1.8 ms a line and pattern).
        quotes = ['"' * 1024] * 100
        secs, _ = cpu(lambda: [p.search(s) for s in quotes for p in pats])
        self.assertLess(secs, 0.1, '100 lines of one word of quotes took %.2f s (0.5 s before)' % secs)
        mixed = ['a' * 1024, '1.2.3.4 ' + '"' * 1000, ('a" 40' * 205)[:1024], '"' * 1024] * 25
        secs, _ = cpu(lambda: [p.search(s) for s in mixed for p in pats])
        self.assertLess(secs, 0.1, '100 mixed hostile lines took %.2f s' % secs)

    def test_real_log_lines_give_the_address(self):
        pats = _web_patterns()
        wp = '203.0.113.9 - - [10/Oct/2026:13:55:36 +0000] "POST /wp-login.php HTTP/1.1" 200 1234 "-" "Mozilla/5.0"'
        xm = '2001:db8::7 - - [10/Oct/2026:13:55:36 +0000] "POST /xmlrpc.php HTTP/1.1" 200 12'
        ok = '198.51.100.4 - bob [10/Oct/2026:13:55:36 +0000] "GET /admin HTTP/1.1" 401 55'
        self.assertEqual(pats[0].search(wp).group(1), '203.0.113.9')
        self.assertEqual(pats[1].search(xm).group(1), '2001:db8::7')
        self.assertEqual(pats[2].search(ok).group(1), '198.51.100.4')
        self.assertIsNone(pats[0].search(ok))

    def test_the_new_patterns_give_the_old_answer_except_for_a_quote_glued_to_the_first_word(self):
        rng = random.Random(5)
        toks = ['1.2.3.4', '-', ' ', '  ', '\t', '"', '"POST /wp-login.php', '"POST /xmlrpc.php', '" 401 ', '" 403 ', '" 404 ', 'POST', '/wp-login.php', 'HTTP/1.1',
                '[10/Oct/2026:13:55:36 +0000]', 'x', 'GET /', 'a"b', '2001:db8::1']
        pats = _web_patterns()
        for k in range(3):
            self.assertNotEqual(pats[k].pattern, self.OLD[k].pattern, 'control: the pattern was changed')
        odd = []
        for _ in range(30000):
            s = ''.join(rng.choice(toks) for _ in range(rng.randint(0, 10)))
            for o, n in zip(self.OLD, pats):
                mo, mn = o.search(s), n.search(s)
                if (mo.group(1) if mo else None) != (mn.group(1) if mn else None) and not re.match(r'^\S*"', s):
                    odd.append(s)
        self.assertEqual(odd[:3], [], 'the readings may differ only when the first word holds a quote')


class TestTheRouterOsPrefix(unittest.TestCase):
    OLD = re.compile(r'^(?P<prefix>.*?)\s*(?P<chain>[A-Za-z0-9_.-]+): in:')
    TAIL = ' proto TCP (SYN), 1.2.3.4:5->6.7.8.9:80, len 60'

    def test_a_line_of_blanks_is_read_once(self):
        lines = ['firewall,info ' + ' ' * 1800 + self.TAIL] * 50
        secs, got = cpu(lambda: [AE.parse_routeros_firewall(x) for x in lines])
        self.assertLess(secs, 0.2, '50 hostile lines took %.2f s (about 1 s before)' % secs)
        self.assertTrue(all(g and g['src'] == '1.2.3.4' for g in got), 'the packet is read all the same')

    def test_a_real_line_gives_its_prefix(self):
        r = AE.parse_routeros_firewall('firewall,info DROP-WAN forward: in:ether1 out:(unknown 0), proto TCP (SYN), 203.0.113.9:44123->198.51.100.2:22, len 60')
        self.assertEqual((r['prefix'], r['action'], r['dport']), ('drop-wan', 'block', 22))
        t = AE.parse_routeros_firewall('firewall,info %s-ssh input: in:ether1 out:(unknown 0), proto TCP (SYN), 203.0.113.9:1->198.51.100.2:22, len 60' % AE.TRAP_MARK)
        self.assertTrue(t['trap'], 'a prefix that holds the decoy mark is a decoy')
        self.assertFalse(r['trap'], 'control: a plain refusal prefix is not')

    def test_the_new_reader_gives_the_old_prefix_on_random_text(self):
        rng = random.Random(11)
        toks = [' ', '  ', '\t', '\n', '\r', ' ', '\x1c', 'forward', 'input', 'DROP', 'drop-wan', 'trap_ssh', ': in:', ': in:', 'in:', ':', ' :', 'a-b', 'x.y', '_', 'ether1', 'ab', 'Z9', '-', '.',
                'é', ':in:', ': in', '[', ']', ',', 'firewall', '\n\n', '   ']
        differ = []
        for _ in range(50000):
            s = ''.join(rng.choice(toks) for _ in range(rng.randint(0, 18)))
            m = self.OLD.match(s)
            if (m.group('prefix') if m else '').strip().lower() != AE._ros_prefix(s).strip().lower():
                differ.append(s)
        self.assertEqual(differ[:3], [])


class TestTheOptionsOfAnAptSource(unittest.TestCase):
    OLD = re.compile(r'([A-Za-z-]+)=(\S+)')

    def test_a_long_word_in_the_brackets_is_read_once(self):
        for opts in ('a' * 12000, 'arch ' * 2400, '-' * 12000, 'x=' + 'a' * 12000 + ' ' + 'b' * 12000):
            line = 'deb [%s] http://deb.example.com/debian bookworm main' % opts
            secs, rows = cpu(RI._parse_apt_list, '/etc/apt/sources.list', line)
            self.assertLess(secs, 0.05, 'a line of %d characters took %.3f s (0.2 s before)' % (len(line), secs))
            self.assertEqual(len(rows), 1)

    def test_real_options_are_read(self):
        rows = RI._parse_apt_list('/etc/apt/sources.list.d/x.list', 'deb [arch=amd64 signed-by=/usr/share/keyrings/x.gpg] https://deb.example.com/debian bookworm main contrib')
        self.assertEqual(len(rows), 1)
        self.assertTrue(rows[0]['signed'])
        unsigned = RI._parse_apt_list('/etc/apt/sources.list', 'deb [trusted=yes] https://deb.example.com/debian bookworm main')
        self.assertFalse(unsigned[0]['signed'])

    def test_the_new_pattern_gives_the_old_answer_on_random_options(self):
        rng = random.Random(13)
        toks = ['arch', '=', 'amd64', 'signed-by', '/usr/share/keyrings/x.gpg', ' ', ' ', '  ', 'trusted', 'yes', 'a-b', '-', '1', '=', 'x', ',', '\t', 'é', 'check-valid-until', 'no']
        new = RI._OPT_RE
        self.assertNotEqual(new.pattern, self.OLD.pattern, 'control: the two are different patterns')
        differ = []
        for _ in range(40000):
            s = ''.join(rng.choice(toks) for _ in range(rng.randint(0, 18)))
            if self.OLD.findall(s) != new.findall(s):
                differ.append(s)
        self.assertEqual(differ[:3], [])


class TestTheCloudflareErrorMessage(unittest.TestCase):
    def test_a_message_of_blanks_costs_next_to_nothing(self):
        for msg in (' ' * 400000, '\t' * 400000, 'a' + ' ' * 400000):
            secs, out = cpu(EE._cf_error, 400, {'errors': [{'message': msg}]})
            self.assertLess(secs, 0.1, 'a message of %d characters took %.2f s' % (len(msg), secs))
            self.assertIs(out['ok'], False)

    def test_the_pointer_sentence_is_still_dropped(self):
        out = EE._cf_error(400, {'errors': [{'message': 'The query is not valid. Refer to this page for more details. https://developers.cloudflare.com/x'}]})
        self.assertEqual(out['error'].strip(), 'The query is not valid.')


if __name__ == '__main__':
    unittest.main()
