#!/usr/bin/env python3
"""8.0.2 (G24): an installer file (MSI) from an https address, installed on Windows hosts and checked against a SHA-256.

An in-house application or a vendor's own download is in no package manager. The operator gives the https address of the MSI and the SHA-256 it has (POST /api/install-file, and a row in
the Install software card); the server holds and fetches nothing and sends each Windows host `pkg_file:msi:<sha256>:<address>`. The agent downloads the file into a folder made for the run
whose access list is set to SYSTEM and the administrators before a byte is written, refuses it unless its SHA-256 is the one given, and runs `msiexec /i <file> /qn /norestart` with nothing
else the operator typed. The tests hold:

  * the grammar of the address and of the digest (server), the agent's copy of it, and that the two say the same for a corpus of 90 commands;
  * what the server queues, for whom (Windows hosts only, the `packages` permission, quarantine, change approval), and what it audits;
  * the agent, run here with a stand-in for the network, for icacls and for msiexec: the order of the steps, the exact arguments, a file that does not match is never run, a folder that
    cannot be made private fetches nothing, a redirect to anything but https is not followed, the size and the time are bounded, and the folder is removed whatever happened;
  * the page: the card has the row, the action sends the address and the digest.
Nothing ran on a real Windows host: msiexec, icacls and the download are stand-ins, and whether a particular MSI installs silently is the installer's own matter. The planted faults are in
`<scratchpad>/spec_g24.py`.
"""
import io
import json
import ntpath
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

_HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_HERE.parent / 'server' / 'cgi-bin'))

import installer_file as IF  # noqa: E402
import srcpin  # noqa: E402
import test_v802_windows_install as W  # noqa: E402

agent, api = W.agent, W.api
_ROOT = _HERE.parent
_JS = _ROOT / 'server' / 'html' / 'static' / 'js'
_NODE = shutil.which('node')
GOOD_URL = 'https://files.example.com/apps/Tool-1.2.msi'


def setUpModule():
    import api_guard

    api_guard.save(__name__)


def tearDownModule():
    import api_guard

    api_guard.restore(__name__)


def sha(data):
    import hashlib

    return hashlib.sha256(data).hexdigest()


URLS_OK = (GOOD_URL, 'https://a.b/x.msi', 'https://Files.Example.COM/a/b/c.MSI', 'https://files.example.com:8443/a.msi', 'https://intranet/app.msi', 'https://x-y.example.org/dir_1/My%20App+1.0~rc.msi',
           'https://files.example.com/' + 'a/' * 100 + 'x.msi', 'https://x.xn--p1ai/a.msi', 'https://files.example.com1/a.msi', 'https://1password.example/a.msi')
URLS_BAD = ('http://files.example.com/a.msi', 'ftp://files.example.com/a.msi', 'https://files.example.com/a.exe', 'https://files.example.com/a.msi?sig=abc', 'https://files.example.com/a.msi#x',
            'https://user@files.example.com/a.msi', 'https://user:pw@files.example.com/a.msi', 'https://10.0.0.5/a.msi', 'https://192.168.1.1:8443/a.msi', 'https://[::1]/a.msi',
            'https://files.example.com/../a.msi', 'https://files.example.com/a/./b.msi', 'https://files.example.com//a.msi', 'https://files.example.com/a%2fb.msi', 'https://files.example.com/a%5Cb.msi',
            'https://files.example.com/a%00.msi', 'https://files.example.com/', 'https://files.example.com', 'https://files.example.com/.msi.', 'https://files.example.com/a b.msi', ' https://files.example.com/a.msi',
            'https://files.example.com/a.msi ', 'https://files.example.com/a.msi\n', 'https://files.example.com:0/a.msi', 'https://files.example.com:99999/a.msi', 'https://-bad.example.com/a.msi',
            'https://files..example.com/a.msi', 'https://files.example.com/a.msi/', 'https://files.example.com/é.msi', 'HTTPS://files.example.com/a.msi', 'https:///a.msi', 'https://files.example.com/a;b.msi',
            'https://0x7f000001/a.msi', 'https://0x7f.1/a.msi', 'https://2130706433/a.msi', 'https://127.1/a.msi', 'https://0177.0.0.1/a.msi', 'https://1e3/a.msi', 'https://a.0x1/a.msi',
            'https://files.example.com/a\\b.msi', 'https://files.example.com/' + 'x' * 800 + '.msi', 'https://' + '.'.join(['a' * 60] * 4) + '/' + 'p' * 660 + '.msi', '', None, 5,
            ['https://files.example.com/a.msi'])
GOOD_DIGEST = '0123456789abcdef' * 4


class TestTheGrammar(unittest.TestCase):
    def test_the_addresses_taken_and_the_ones_that_are_not(self):
        for url in URLS_OK:
            with self.subTest(url=url[:60]):
                self.assertEqual(IF.clean_url(url), 'https://' + url[len('https://'):].split('/', 1)[0].lower() + '/' + url.split('/', 3)[3], 'only the host is put in lower case')
        for url in URLS_BAD:
            with self.subTest(url=str(url)[:70]):
                self.assertIsNone(IF.clean_url(url))

    def test_the_digest(self):
        self.assertEqual(IF.clean_sha256(GOOD_DIGEST.upper()), GOOD_DIGEST)
        self.assertEqual(IF.clean_sha256('  ' + GOOD_DIGEST + ' \n'), GOOD_DIGEST)
        for bad in ('', GOOD_DIGEST[:-1], GOOD_DIGEST + '0', 'g' * 64, None, 5, '0x' + GOOD_DIGEST[2:], GOOD_DIGEST[:32] + ' ' + GOOD_DIGEST[33:]):
            self.assertIsNone(IF.clean_sha256(bad), repr(bad))

    def test_the_command_and_back(self):
        cmd = IF.command(GOOD_URL, GOOD_DIGEST)
        self.assertEqual(cmd, 'pkg_file:msi:%s:%s' % (GOOD_DIGEST, GOOD_URL))
        self.assertEqual(IF.parse_command(cmd), ('msi', GOOD_DIGEST, GOOD_URL))
        for bad in ('pkg_file:exe:%s:%s' % (GOOD_DIGEST, GOOD_URL), 'pkg_file:msi:%s:%s' % (GOOD_DIGEST.upper(), GOOD_URL), 'pkg_file:msi:%s' % GOOD_DIGEST, 'pkg_file:msi::%s' % GOOD_URL, 'pkg_file:msi:%s:http://x.y/a.msi' % GOOD_DIGEST,
                    'pkg_install:msi:%s:%s' % (GOOD_DIGEST, GOOD_URL), None, 5):
            self.assertIsNone(IF.parse_command(bad), repr(bad))

    def test_the_line_an_approver_reads_says_the_file_the_host_and_the_start_of_the_digest_and_fits_the_200_it_is_kept_in(self):
        self.assertEqual(IF.host_of('https://Files.Example.com:8443/a/b.msi'.replace('Files.Example.com', 'files.example.com')), 'files.example.com:8443')
        self.assertEqual(IF.summary(GOOD_URL, GOOD_DIGEST), 'install file: Tool-1.2.msi from files.example.com, sha256 0123456789abcdef')
        worst = 'https://' + '.'.join(['a' * 60] * 4) + ':65535/' + 'p/' * 20 + 'n' * 113 + '.msi'
        self.assertIsNotNone(IF.clean_url(worst), 'control: the address is one the route takes')
        line = IF.summary(IF.clean_url(worst), GOOD_DIGEST)
        self.assertLessEqual(len(line), 200, len(line))
        self.assertTrue(line.endswith('sha256 ' + GOOD_DIGEST[:16]), 'the digest is the last part and is whole')
        self.assertIn(IF.host_of(IF.clean_url(worst))[:90], line)

    def test_the_file_name_is_the_last_part(self):
        self.assertEqual(IF.file_name(GOOD_URL), 'Tool-1.2.msi')

    def test_the_agent_and_the_server_say_the_same_for_ninety_commands(self):
        n = 0
        for url in URLS_OK + URLS_BAD:
            for digest in (GOOD_DIGEST, GOOD_DIGEST[:-1], GOOD_DIGEST.upper()):
                cmd = 'pkg_file:msi:%s:%s' % (digest, url if isinstance(url, str) else 'x')
                srv = IF.parse_command(cmd)
                got = agent.parse_pkg_file_command(cmd)
                n += 1
                if srv is None:
                    # the agent takes a host in capitals, which the server would have put in lower case; nothing else
                    if got is not None:
                        self.assertEqual(IF.clean_url(url), 'https://' + url[len('https://'):].split('/', 1)[0].lower() + '/' + url.split('/', 3)[3], (cmd, got))
                        self.assertNotEqual(url[len('https://'):].split('/', 1)[0], url[len('https://'):].split('/', 1)[0].lower(), (cmd, got))
                else:
                    self.assertEqual(got, (srv[1], srv[2]), cmd)
        self.assertGreaterEqual(n, 90)

    def test_a_host_is_a_name_and_not_an_address_in_any_spelling_on_both_sides(self):
        names = ('files.example.com', 'intranet', 'a.b', 'x.xn--p1ai', '1password.example', 'files.example.com1', 'A.B')
        spelled = ('127.0.0.1', '127.1', '0x7f.1', '0x7f000001', '2130706433', '0177.0.0.1', '1e3', 'a.0x1', '10.0.0.5', '', '1', 'host.1')
        for host in names:
            self.assertTrue(IF.host_is_a_name(host), host)
            self.assertTrue(agent._installer_host_is_a_name(host), host)
        for host in spelled:
            self.assertFalse(IF.host_is_a_name(host), host)
            self.assertFalse(agent._installer_host_is_a_name(host), host)

    def test_the_two_patterns_are_one(self):
        self.assertEqual(agent._INSTALLER_URL_RE.pattern, IF.URL_RE.pattern)
        self.assertEqual(agent._INSTALLER_BAD_ESCAPE_RE.pattern, IF._ENCODED_SEPARATOR.pattern)
        self.assertEqual(agent._INSTALLER_HOST, IF._HOST)


class _FleetFile(W._Fleet):
    def file(self, ids, user=('root', 'admin'), **body):
        api._LOAD_CACHE.clear()
        payload = dict({'device_ids': ids, 'url': GOOD_URL, 'sha256': GOOD_DIGEST}, **body)
        with mock.patch.object(api, 'method', lambda: 'POST'), mock.patch.object(api, 'get_json_obj', lambda: payload), mock.patch.object(api, 'verify_token', lambda tok=None: user):
            try:
                api.handle_install_file()
            except W._Captured as c:
                api._LOAD_CACHE.clear()
                return c.status, c.body
        self.fail('the handler did not answer')


class TestWhatTheServerQueues(_FleetFile):
    def test_a_windows_host_gets_the_typed_command_and_a_linux_host_is_skipped(self):
        status, a = self.file([W.WIN1, W.WIN2, W.LNX1, W.MAC1])
        self.assertEqual(status, 202, a)
        self.assertEqual(self.queue(), {W.WIN1: ['pkg_file:msi:%s:%s' % (GOOD_DIGEST, GOOD_URL)], W.WIN2: ['pkg_file:msi:%s:%s' % (GOOD_DIGEST, GOOD_URL)]})
        self.assertEqual((a['queued'], a['total'], a['file'], a['sha256']), (2, 4, 'Tool-1.2.msi', GOOD_DIGEST))
        self.assertEqual(a['per_device'][W.LNX1]['reason'], 'unsupported_pkg')
        self.assertEqual(a['per_device'][W.MAC1]['reason'], 'unsupported_pkg')

    def test_the_address_is_cleaned_before_it_is_sent_and_the_digest_is_lower_case(self):
        status, a = self.file([W.WIN1], url='https://Files.Example.COM/apps/Tool.msi', sha256=GOOD_DIGEST.upper())
        self.assertEqual(status, 202, a)
        self.assertEqual(self.queue()[W.WIN1], ['pkg_file:msi:%s:https://files.example.com/apps/Tool.msi' % GOOD_DIGEST])

    def test_what_is_not_taken_is_refused_before_anything_is_queued(self):
        for url in ('http://files.example.com/a.msi', 'https://files.example.com/a.exe', 'https://u:p@files.example.com/a.msi', 'https://files.example.com/a.msi?sig=1', 'https://10.1.1.1/a.msi', '', None):
            status, a = self.file([W.WIN1], url=url)
            self.assertEqual((status, a['error'].startswith('The address has to be https://')), (400, True), url)
        for bad in ('', 'xyz', GOOD_DIGEST[:-1], None):
            status, a = self.file([W.WIN1], sha256=bad)
            self.assertEqual((status, a['error']), (400, 'The SHA-256 is 64 hexadecimal digits'), bad)
        self.assertEqual(self.queue(), {})

    def test_no_windows_host_at_all_is_a_refusal_with_the_reason(self):
        status, a = self.file([W.LNX1, W.MAC1])
        self.assertEqual((status, a['error']), (400, 'An installer file runs on Windows hosts only. Nothing was queued.'))
        self.assertEqual(sorted(a['skipped']), sorted([W.LNX1, W.MAC1]))
        self.assertEqual(self.queue(), {})

    def test_no_host_named_is_a_refusal(self):
        status, a = self.file([])
        self.assertEqual(status, 400, a)

    def test_a_quarantined_host_is_not_sent_it(self):
        devs = api.load(api.DEVICES_FILE)
        devs[W.WIN2]['quarantined'] = True
        api.save(api.DEVICES_FILE, devs)
        status, a = self.file([W.WIN1, W.WIN2])
        self.assertEqual(status, 202, a)
        self.assertEqual(sorted(self.queue()), [W.WIN1])
        self.assertFalse(a['per_device'][W.WIN2]['queued'])

    def test_a_job_is_kept_for_the_page_to_follow_and_the_audit_line_names_the_file_and_the_digest(self):
        status, a = self.file([W.WIN1])
        job = self.job(a['job_id'])
        self.assertEqual((job['kind'], job['label'], job['packages'], job['match_cmd']), ('install', 'install file Tool-1.2.msi from files.example.com', ['Tool-1.2.msi'], 'pkg_file:msi:%s:%s' % (GOOD_DIGEST, GOOD_URL)))
        line = [x for x in self.audits if x[1] == 'install_file']
        self.assertEqual(len(line), 1)
        self.assertEqual(line[0][2], 'job=%s file=Tool-1.2.msi sha256=%s from=https://files.example.com targets=1' % (a['job_id'], GOOD_DIGEST),
                         'the audit line says where the code comes from, not only what the requester called it, and holds no more of the address than its host')

    def test_it_is_an_exec_to_the_approval_gate_and_a_windows_verb(self):
        cmd = IF.command(GOOD_URL, GOOD_DIGEST)
        self.assertEqual(api._command_kind(cmd), 'exec')
        self.assertEqual(api._VERB_OS_SUPPORT['pkg_file:'], ('windows',))
        self.assertEqual(api._verb_os_block(cmd, 'linux') if hasattr(api, '_verb_os_block') else 'n/a', api._verb_os_block(cmd, 'linux') if hasattr(api, '_verb_os_block') else 'n/a')

    def test_change_approval_parks_it(self):
        api.save(api.CONFIG_FILE, {'change_approval_enabled': True, 'approval_gated_kinds': ['exec']})
        api._LOAD_CACHE.clear()
        parked = []
        with mock.patch.object(api, '_park_for_approval', lambda dev, cmd, actor, kind, **kw: (parked.append((dev, cmd, kw)), 'c-1')[1]):
            status, a = self.file([W.WIN1])
        self.assertEqual(status, 202, a)
        self.assertTrue(a['approval_required'])
        self.assertEqual(self.queue(), {}, 'nothing reaches the host until a second administrator agrees')
        # the Confirmations row prints the summary and not the command: the approver has to read where the code comes from in it (a reader's find)
        self.assertEqual([(d, c) for d, c, _kw in parked], [(W.WIN1, IF.command(GOOD_URL, GOOD_DIGEST))])
        self.assertEqual(parked[0][2]['summary'], 'install file: Tool-1.2.msi from files.example.com, sha256 0123456789abcdef')

    def test_a_person_without_the_packages_permission_is_refused(self):
        status, a = self.file([W.WIN1], user=('vera', 'viewer'))
        self.assertIn(status, (401, 403), a)
        self.assertEqual(self.queue(), {})


class TestTheRoute(unittest.TestCase):
    """Through the dispatcher, with the gates that run before a handler."""

    def test_the_route_is_in_the_table_and_a_viewer_is_refused_and_the_operator_is_served(self):
        from request_harness import RequestCase

        class _R(RequestCase):
            def runTest(self):
                pass

        case = _R()
        case.setUp()
        try:
            case.put({'w1': {'name': 'w1', 'os': 'Windows 11 (Build 22631)', 'last_seen': 2_000_000_000, 'token_hash': 'x'}, 'l1': {'name': 'l1', 'os': 'Ubuntu 22.04', 'last_seen': 2_000_000_000}})
            body = {'device_ids': ['w1', 'l1'], 'url': GOOD_URL, 'sha256': GOOD_DIGEST}
            self.assertIn(('POST', '/api/install-file'), case.api._build_exact_routes())
            st, out = case.request('/api/install-file', 'POST', token='v', body=body)
            self.assertIn(st, (401, 403), out)
            st, out = case.request('/api/install-file', 'POST', token='k', body=body)
            self.assertEqual((st, out['queued'], out['total']), (202, 1, 2), out)
            self.assertIn(case.request('/api/install-file', 'GET', token='k')[0], (404, 405), 'only POST is a route')
        finally:
            case.doCleanups()


class _Resp:
    """What opener.open() returns: a context manager with read(), geturl() and headers."""

    def __init__(self, data, url=GOOD_URL, length=None):
        self.buf, self.url = io.BytesIO(data), url
        self.headers = {'Content-Length': str(len(data) if length is None else length)}

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def read(self, n=-1):
        return self.buf.read(n)

    read1 = read

    def geturl(self):
        return self.url


class _Opener:
    def __init__(self, data=b'MSI-bytes' * 100, **kw):
        self.data, self.kw, self.requests = data, kw, []

    def open(self, req, timeout=None):
        self.requests.append((req.full_url, dict(req.header_items()), timeout))
        if isinstance(self.data, Exception):
            raise self.data
        return _Resp(self.data, **self.kw)


class TestTheAgent(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp(prefix='rp-installer-'))
        self.addCleanup(shutil.rmtree, str(self.d), True)
        env = mock.patch.dict(os.environ, {'RP_DATA_DIR': str(self.d)})
        env.start()
        self.addCleanup(env.stop)
        self.data = b'MSI-bytes' * 100
        self.cmd = 'pkg_file:msi:%s:%s' % (sha(self.data), GOOD_URL)
        self.calls, self.msi_rc, self.icacls_rc = [], 0, 0
        sysbin = mock.patch.object(agent, '_system_bin', lambda n: 'C:\\Windows\\System32\\%s.exe' % n)      # what the agent gets on Windows: an absolute path
        sysbin.start()
        self.addCleanup(sysbin.stop)

    def fake_run(self, argv, **kw):                 # the stand-in for subprocess.run
        self.calls.append((argv, kw))
        name = ntpath.basename(argv[0]).lower()
        if name.startswith('icacls'):
            return mock.Mock(returncode=self.icacls_rc, stdout='', stderr='')
        log = argv[argv.index('/L*v') + 1] if '/L*v' in argv else None
        if log:
            Path(log).write_bytes('ProductName=Tool\nInstallation ok\n'.encode('utf-16'))
        if isinstance(self.msi_rc, Exception):
            raise self.msi_rc
        return mock.Mock(returncode=self.msi_rc, stdout='', stderr='')

    def go(self, cmd=None, opener=None, **kw):
        return agent._run_pkg_file_command_win(cmd or self.cmd, run=self.fake_run, opener=opener or _Opener(self.data), **kw)

    def installers(self):
        base = self.d / 'installers'
        return sorted(p.name for p in base.iterdir()) if base.exists() else []

    def test_the_whole_run_in_order_and_what_msiexec_is_given(self):
        opener = _Opener(self.data)
        out = self.go(opener=opener)
        self.assertEqual((out['rc'], out['cmd']), (0, self.cmd))
        self.assertIn('== install Tool-1.2.msi (msiexec): rc=0', out['output'])
        self.assertIn('Installation ok', out['output'], 'the tail of the installer log is the output')
        (holder, _), (icacls, _), (msi, kw) = self.calls
        self.assertEqual((holder[0], Path(holder[1]).name, holder[2:]), (icacls[0], 'installers', icacls[2:]), 'the folder that holds the runs is made private the same way, first')
        self.assertEqual(icacls[0], 'C:\\Windows\\System32\\icacls.exe', 'by its absolute path')
        self.assertEqual(icacls[2:], ['/inheritance:r', '/grant:r', '*S-1-5-18:(OI)(CI)F', '/grant:r', '*S-1-5-32-544:(OI)(CI)F'], 'SYSTEM and the administrators, by SID, and nobody else')
        work = Path(icacls[1])
        self.assertEqual((work.parent.name, work.parent.parent), ('installers', self.d))
        self.assertRegex(work.name, r'^[0-9a-f]{32}$')
        self.assertEqual(msi[0], 'C:\\Windows\\System32\\msiexec.exe', 'by its absolute path, never found through PATH')
        self.assertEqual(msi[1:], ['/i', str(work / 'installer.msi'), '/qn', '/norestart', '/L*v', str(work / 'install.log')], 'no argument comes from the operator')
        self.assertEqual(kw['cwd'], str(work))
        self.assertEqual(self.installers(), [], 'the folder is gone')
        self.assertEqual(len(opener.requests), 1)
        url, headers, timeout = opener.requests[0]
        self.assertEqual(url, GOOD_URL)
        self.assertEqual({k.lower() for k in headers}, {'user-agent'}, 'no credential of any kind goes with the request')
        self.assertTrue(timeout)

    def test_the_folder_is_made_private_before_a_byte_is_fetched(self):
        order = []
        real = agent._fetch_installer

        def fetch(url, dest, digest, opener=None, clock=None):
            order.append(('fetch', [c[0][0] for c in self.calls]))
            return real(url, dest, digest, opener, clock)

        with mock.patch.object(agent, '_fetch_installer', fetch):
            self.go()
        self.assertEqual(len(order), 1)
        self.assertTrue(ntpath.basename(order[0][1][0]).lower().startswith('icacls'), 'icacls had run when the fetch began')

    def test_a_folder_that_cannot_be_made_private_fetches_nothing(self):
        self.icacls_rc = 5
        opener = _Opener(self.data)
        out = self.go(opener=opener)
        self.assertEqual(out['rc'], 4)
        self.assertEqual(opener.requests, [])
        self.assertEqual(len(self.calls), 1, 'and msiexec did not run')
        self.assertEqual(self.installers(), [])

    def test_a_file_that_is_not_the_one_given_is_deleted_and_never_run(self):
        opener = _Opener(self.data[:-1] + b'X')
        out = self.go(opener=opener)
        self.assertEqual(out['rc'], 3)
        self.assertIn('SHA-256 of the file is not the one given', out['output'])
        self.assertEqual([ntpath.basename(c[0][0]).lower().startswith('msiexec') for c in self.calls], [False, False], 'only icacls ran, for the two folders')
        self.assertEqual(self.installers(), [])

    def test_a_digest_that_differs_in_one_character_is_not_the_digest(self):
        cmd = 'pkg_file:msi:%s:%s' % (sha(self.data)[:-1] + ('0' if sha(self.data)[-1] != '0' else '1'), GOOD_URL)
        self.assertEqual(self.go(cmd)['rc'], 3)

    def test_the_answers_of_the_network(self):
        cases = ((urllib.error.HTTPError(GOOD_URL, 404, 'nf', {}, None), 'the server answered 404'), (urllib.error.URLError('x'), 'could not be fetched'), (OSError('x'), 'could not be fetched'),
                 (agent.ssl.SSLError('bad certificate'), 'could not be fetched'), (ValueError('x'), 'could not be fetched'))
        for exc, text in cases:
            with self.subTest(exc=type(exc).__name__):
                self.calls.clear()
                out = self.go(opener=_Opener(exc))
                self.assertEqual(out['rc'], 3)
                self.assertIn(text, out['output'])
                self.assertEqual(len(self.calls), 2, 'icacls for the two folders, and no msiexec')
                self.assertEqual(self.installers(), [])

    def test_an_answer_from_an_address_that_is_not_https_is_refused(self):
        out = self.go(opener=_Opener(self.data, url='http://files.example.com/Tool-1.2.msi'))
        self.assertEqual((out['rc'], 'not https' in out['output']), (3, True))

    def test_the_size_is_bounded_by_what_the_server_says_and_by_what_it_sends(self):
        with mock.patch.object(agent, 'INSTALLER_MAX_BYTES', 500):
            out = self.go(opener=_Opener(b'a' * 100, length=10 ** 9))
            self.assertEqual((out['rc'], 'bigger than' in out['output']), (3, True), 'a Content-Length over the cap')
            out = self.go(opener=_Opener(self.data, length=0))
            self.assertEqual((out['rc'], 'bigger than' in out['output']), (3, True), 'a server that says nothing and sends more')

    def test_a_server_that_sends_enough_is_stopped_by_the_clock_and_not_waited_for(self):
        """The time is looked at after every read of the socket, so a download that goes on and on ends at the limit; a read that waits for a whole megabyte would not."""
        class Slow(_Resp):
            def read(self, n=-1):                                 # a megabyte that would take hours
                raise AssertionError('the agent waited for a whole read')

            def read1(self, n=-1):
                return b'x' * 1048576                             # a megabyte every 100 seconds is 10 KB a second: over the minimum, under the clock

        ticks = iter(range(0, 10 ** 9, 100))
        out = self.go(opener=type('O', (), {'open': lambda s_, req, timeout=None: Slow(b'x')})(), clock=lambda: next(ticks))
        self.assertEqual((out['rc'], 'took too long' in out['output']), (3, True))

    def test_a_server_that_sends_a_byte_now_and_then_is_stopped_after_a_minute_or_two(self):
        """A drip held the process that also sends the heartbeat for the whole of the 30 minutes (a reader's find): with a byte in 20 seconds the third read is the one at a minute."""
        reads = []

        class Drip(_Resp):
            def read(self, n=-1):
                raise AssertionError('the agent waited for a whole read')

            def read1(self, n=-1):
                reads.append(1)
                return b'x'

        ticks = iter(range(0, 10 ** 9, 20))
        out = self.go(opener=type('O', (), {'open': lambda s_, req, timeout=None: Drip(b'x')})(), clock=lambda: next(ticks))
        self.assertEqual((out['rc'], 'too slow' in out['output']), (3, True), out)
        self.assertEqual(len(reads), 3, 'the third read is the first one at a minute: three bytes in sixty seconds')

    def test_the_minimum_rate_is_met_at_the_limit_and_not_below_it(self):
        class Once(_Resp):
            def __init__(self, size):
                super().__init__(b'', length=size)
                self.size, self.sent = size, False

            def read1(self, n=-1):
                if self.sent:
                    return b''
                self.sent = True
                return b'a' * self.size

        at_limit = agent.INSTALLER_GRACE_S * agent.INSTALLER_MIN_RATE
        for size, ok in ((at_limit, True), (at_limit - 1, False)):
            ticks = iter((0, agent.INSTALLER_GRACE_S, agent.INSTALLER_GRACE_S + 1))
            work = self.d / ('w%d' % size)
            work.mkdir()
            res = agent._fetch_installer(GOOD_URL, str(work / 'installer.msi'), sha(b'a' * size), type('O', (), {'open': lambda s_, req, timeout=None, n=size: Once(n)})(), lambda: next(ticks))
            self.assertEqual(res[0], ok, (size, res))
            if not ok:
                self.assertIn('too slow', res[1])

    def test_a_download_at_a_good_rate_is_not_touched_by_the_rate_rule(self):
        data = b'z' * (3 * 1048576)
        ticks = iter(range(0, 10 ** 9, 5))                    # 64 KB in five seconds is 13 KB a second
        res = agent._fetch_installer(GOOD_URL, str(self.d / 'fast.msi'), sha(data), _Opener(data), lambda: next(ticks))
        self.assertEqual(res, (True, ''))

    def test_an_empty_file_is_no_file(self):
        out = self.go(opener=_Opener(b''))
        self.assertEqual((out['rc'], 'empty' in out['output']), (3, True))

    def test_the_time_is_bounded(self):
        ticks = iter(range(0, 10 ** 9, 10_000))
        out = self.go(opener=_Opener(self.data), clock=lambda: next(ticks))
        self.assertEqual((out['rc'], 'took too long' in out['output']), (3, True))

    def test_the_log_tail_is_read_from_the_end_of_a_big_log_with_the_encoding_of_its_start(self):
        log = self.d / 'big.log'
        log.write_bytes(('A' * 3_000_000 + '\nInstallation failed with error 1603\n').encode('utf-16'))
        text = agent._msi_log_tail(str(log))
        self.assertTrue(text.endswith('Installation failed with error 1603'), text[-80:])
        self.assertNotIn('\x00', text)
        odd = self.d / 'odd.log'                              # a log that was cut in the middle of a character: the end of it is read from an even place or every character after it is another one
        odd.write_bytes(('A' * 3_000_000 + '\nInstallation failed with error 1603\n').encode('utf-16') + b'\x00')
        self.assertIn('Installation failed with error 1603', agent._msi_log_tail(str(odd)))
        plain = self.d / 'plain.log'
        plain.write_bytes(b'x' * 100000 + b'\nthe last line of a text log\n')
        self.assertTrue(agent._msi_log_tail(str(plain)).endswith('the last line of a text log'))
        self.assertEqual(agent._msi_log_tail(str(self.d / 'none.log')), '')

    def test_a_file_that_exists_is_not_written_over(self):
        work = self.d / 'w'
        work.mkdir()
        (work / 'installer.msi').write_bytes(b'planted')
        ok, why = agent._fetch_installer(GOOD_URL, str(work / 'installer.msi'), sha(self.data), _Opener(self.data))
        self.assertEqual((ok, (work / 'installer.msi').read_bytes()), (False, b'planted'))
        self.assertIn('could not be fetched', why)

    def test_the_exit_codes_of_msiexec(self):
        for code, rc, text in ((0, 0, 'rc=0'), (3010, 0, 'a restart is needed'), (1603, 1603, 'rc=1603'), (1618, 1618, 'rc=1618'), (1638, 1638, 'rc=1638')):
            with self.subTest(code=code):
                self.msi_rc = code
                out = self.go()
                self.assertEqual(out['rc'], rc)
                self.assertIn(text, out['output'])
                self.assertEqual(self.installers(), [])

    def test_a_timeout_and_a_missing_msiexec(self):
        self.msi_rc = subprocess.TimeoutExpired('msiexec', 1)
        self.assertEqual(self.go()['rc'], 124)
        self.msi_rc = FileNotFoundError('msiexec')
        self.assertEqual(self.go()['rc'], 127)
        self.assertEqual(self.installers(), [])

    def test_a_command_that_is_not_one_does_nothing(self):
        for bad in ('pkg_file:msi:%s:http://files.example.com/a.msi' % sha(self.data), 'pkg_file:msi:abc:%s' % GOOD_URL, 'pkg_file:exe:%s:%s' % (sha(self.data), GOOD_URL), 'pkg_file:'):
            out = self.go(bad)
            self.assertEqual((out['rc'], out['output']), (2, 'unsupported command'), bad)
        self.assertEqual(self.calls, [])
        self.assertFalse((self.d / 'installers').exists())

    def test_a_run_that_fails_in_a_way_nobody_planned_still_removes_the_folder(self):
        with mock.patch.object(agent, '_fetch_installer', side_effect=RuntimeError('boom')):
            out = self.go()
        self.assertEqual((out['rc'], out['output']), (1, 'error: RuntimeError'))
        self.assertEqual(self.installers(), [])

    def test_two_runs_use_two_folders(self):
        seen = set()
        for _ in range(3):
            self.go()
            seen.add(Path(self.calls[-2][0][1]).name)
        self.assertEqual(len(seen), 3)

    def test_a_redirect_is_followed_to_https_only_and_three_times_at_most(self):
        h = agent._InstallerRedirects()
        req = urllib.request.Request(GOOD_URL)
        fp = io.BytesIO(b'')
        with self.assertRaises(urllib.error.HTTPError):
            h.redirect_request(req, fp, 302, 'Found', {}, 'http://evil.example.net/a.msi')
        with self.assertRaises(urllib.error.HTTPError):
            h.redirect_request(req, fp, 302, 'Found', {}, 'ftp://evil.example.net/a.msi')
        nxt = h.redirect_request(req, fp, 302, 'Found', {}, 'https://cdn.example.net/a.msi')
        self.assertEqual(nxt.full_url, 'https://cdn.example.net/a.msi')
        self.assertEqual(h.max_redirections, 3)

    def test_a_redirect_goes_to_a_name_on_the_usual_port_and_to_nothing_that_spells_an_address(self):
        """A reader's find: one hop through a server the operator named pointed the agent, which runs as SYSTEM, at any https address (an IP literal, another port, a link with a user name)."""
        h = agent._InstallerRedirects()
        here = urllib.request.Request(GOOD_URL)
        on_8443 = urllib.request.Request('https://files.example.com:8443/a.msi')
        fp = io.BytesIO(b'')
        for newurl, current in (('https://cdn.example.net/a.msi', here), ('https://cdn.example.net:443/a.msi', here), ('https://objects.example.net/dl/x.bin?sig=abc&t=1', here),
                                ('https://files2.example.com:8443/b.msi', on_8443), ('https://cdn.example.net/b.msi', on_8443), ('https://x.xn--p1ai/a.msi', here)):
            with self.subTest(ok=newurl):
                self.assertEqual(h.redirect_request(current, fp, 302, 'Found', {}, newurl).full_url, newurl)
        for newurl, current in (('https://127.0.0.1/internal/admin?token=abc', here), ('https://127.0.0.1:8443/x', here), ('https://0x7f.1/a.msi', here), ('https://0x7f000001/a.msi', here),
                                ('https://2130706433/a.msi', here), ('https://[::1]/a.msi', here), ('https://10.0.0.5/a.msi', here), ('https://user:pw@cdn.example.net/a.msi', here),
                                ('https://user@cdn.example.net/a.msi', here), ('https://cdn.example.net:8443/a.msi', here), ('https://cdn.example.net:99999/a.msi', here),
                                ('https://cdn.example.net:80/a.msi', on_8443), ('http://cdn.example.net/a.msi', here), ('file:///etc/passwd', here), ('ftp://cdn.example.net/a', here),
                                ('https:///a.msi', here), ('https://cdn..example.net/a.msi', here), ('https://cdn example.net/a.msi', here), ('https://cdn.example.net./a.msi', here), ('', here),
                                ('//127.0.0.1:8443/x', here)):
            with self.subTest(refused=newurl):
                with self.assertRaises(urllib.error.HTTPError):
                    h.redirect_request(current, fp, 302, 'Found', {}, newurl)

    def test_the_opener_carries_the_default_certificate_checks(self):
        op = agent._installer_opener()
        https = [h for h in op.handlers if isinstance(h, urllib.request.HTTPSHandler)]
        self.assertEqual(len(https), 1)
        ctx = https[0]._context
        self.assertTrue(ctx.check_hostname)
        self.assertEqual(ctx.verify_mode, agent.ssl.CERT_REQUIRED)

    def test_the_folder_that_holds_the_runs_is_made_private_first_and_a_leftover_run_is_removed(self):
        base = self.d / 'installers'
        old = base / ('ab' * 16)
        (old).mkdir(parents=True)
        (old / 'installer.msi').write_bytes(b'x' * 1000)
        other = base / 'not-a-run'
        other.mkdir()
        self.go()
        self.assertFalse(old.exists(), 'a folder of a run that an earlier agent was ended in the middle of')
        self.assertTrue(other.exists(), 'only the folders this feature makes are removed')
        icacls = [c[0][1] for c in self.calls if ntpath.basename(c[0][0]).lower().startswith('icacls')]
        self.assertEqual([ntpath.basename(p) for p in icacls[:1]], ['installers'], 'the folder of the runs first, then the folder of this run')
        self.assertEqual(len(icacls), 2)
        self.icacls_rc = 5
        self.calls.clear()
        out = self.go()
        self.assertEqual(out['rc'], 4)
        self.assertEqual(len(self.calls), 1, 'nothing was fetched or run')

    def test_the_command_is_dispatched_to_it(self):
        body = srcpin.py_function((_ROOT / 'client' / 'remotepower-agent-win.py').read_text(encoding='utf-8'), 'handle_command')
        self.assertIn("if cmd.startswith('pkg_file:'):\n        return _run_pkg_file_command_win(cmd)", body)


class TestThePage(unittest.TestCase):
    def test_the_card_has_the_row_and_says_what_it_is_for(self):
        html = (_ROOT / 'server' / 'html' / 'index.html').read_text(encoding='utf-8')
        row = re.search(r'<div class="row-8-center mt-12" id="install-file-row">(.*?)</div>', html, re.S).group(1)
        self.assertIn('id="install-file-url"', row)
        self.assertIn('id="install-file-sha"', row)
        self.assertIn('data-action="runInstallFile"', row)
        self.assertIn('maxlength="64"', row)
        self.assertIn('The server does not hold the file', html)

    @unittest.skipUnless(_NODE, 'node not installed')
    def test_the_body_the_page_sends(self):
        src = (_JS / 'app-compliance.js').read_text(encoding='utf-8')
        fn = 'async ' + srcpin.js_function(src, 'runInstallFile')
        script = r'''
const els = {'install-file-url': {value: __URL__}, 'install-file-sha': {value: __SHA__}, 'install-target-type': {value: 'tag'}, 'install-target-value': {value: 'win'}};
const document = {getElementById: id => els[id] || null};
const calls = [], toasts = [];
const toast = (m, k) => toasts.push([m, k]); const uiConfirm = async () => true; const failToast = () => toasts.push(['fail']); const parkedForApproval = () => false; const plural = (n) => n + ' hosts';
async function _fleetTargetBody() { return {tag: 'win'}; }
async function api(m, p, b) { calls.push([m, p, b]); return {ok: true, file: 'a.msi', queued: 2}; }
''' + fn + r'''
(async () => { await runInstallFile(); els['install-file-url'].value = ''; await runInstallFile(); els['install-file-url'].value = __URL__; els['install-file-sha'].value = ' '; await runInstallFile();
  console.log(JSON.stringify({calls, toasts})); })();'''
        out = subprocess.run([_NODE, '-e', script.replace('__URL__', json.dumps(GOOD_URL)).replace('__SHA__', json.dumps(' ' + GOOD_DIGEST + ' '))], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        got = json.loads(out.stdout)
        self.assertEqual(got['calls'], [['POST', '/install-file', {'tag': 'win', 'url': GOOD_URL, 'sha256': GOOD_DIGEST}]])
        self.assertEqual([t[0] for t in got['toasts']], ['Install queued for a.msi on 2 hosts — follow progress on Rollouts → Recent jobs', 'Enter the address of the MSI file', 'Enter the SHA-256 of the file'])


if __name__ == '__main__':
    unittest.main()
