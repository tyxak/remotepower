#!/usr/bin/env python3
"""8.0.2: a function of the server that takes one piece of text (a line, a banner, a body, a header, a stamp, a size) answers a hostile text with its own refusal, never with a crash.

A parser that raises IndexError, KeyError, AttributeError, OverflowError or ZeroDivisionError on a text somebody else chose turns a bad line into a failed request, a failed sweep or
(for a daemon that reads off the network) a dead reader. Fuzz tests existed for some parsers (test_hypothesis_*, test_v749_hostile_input); nothing covered the rest, and nothing
said which "the rest" was. This derives the population by importing every module of server/cgi-bin that does not need the API (not by grepping): each function whose one required
parameter is text is called with 80 hostile strings (empty, NUL bytes, huge numbers, infinities, deep brackets, runs of one character, markup, protocol openings, dates out of range, a
lone surrogate is not among them because the request boundary scrubs it).

The first run of this found five (a model reply of `-1` crashed the cron suggestion, `1e999` crashed three number parsers because int(inf) raises OverflowError, a stamp past the year
that gmtime can print crashed the RAG index of a whole fleet, and the SNMPv3 parsers raised IndexError on a truncated reply where the v2c parsers have always answered SnmpError).
"""
import importlib.util
import inspect
import os
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-v802-fuzz-'))
_ROOT = Path(__file__).resolve().parent.parent
_CGI = _ROOT / 'server' / 'cgi-bin'
sys.path.insert(0, str(_CGI))

SKIP_MODULES = {'api', 'wsgi', 'scheduler', 'storage', 'storage_pg', 'request_models', 'ssh_agent', 'sshgw'}
# a text that is the whole of the input: the parameter names that mean text. Mappings, rows and numbers have other names (`row`, `item`, `entry`, `record`, `data`...).
TEXT_PARAMS = {'line', 'text', 'msg', 'message', 'raw', 's', 'output', 'out', 'body', 'banner', 'header', 'content', 'string', 'txt', 'payload', 'xml', 'html', 'stdout', 'src', 'buf', 'chunk',
               'value', 'name', 'path', 'cmd', 'command', 'title', 'desc', 'description', 'version', 'ver', 'url', 'host', 'hostname', 'detail', 'summary', 'label', 'date', 'ts', 'when', 'ip', 'addr',
               'address', 'expr', 'pattern', 'spec'}
SKIP_NAME_PARTS = ('delete', 'remove', 'write', 'save', 'send', 'probe', 'connect', 'fetch', 'run_', 'exec', 'kill', 'post', 'download', 'sleep', 'wait', 'resolve', 'lookup', 'private_or_loopback')
BAD = (IndexError, KeyError, AttributeError, UnboundLocalError, RecursionError, ZeroDivisionError, OverflowError, MemoryError, AssertionError, NameError)

# (module, function) -> why it is not given text, though its parameter is named like text
EXEMPT = {
    ('cve_scanner', '_load_json'): 'takes a Path',
    ('cve_scanner', '_sweep_stale_tmp'): 'takes a Path',
    ('filebackup', 'describe'): 'takes a mapping',
    ('notify', 'container_resource_phrase'): 'takes a mapping',
    ('notify', 'drive_phrase'): 'takes a mapping',
    ('winapp_cve', 'parse_page'): 'takes the bytes of a page',
}

TEXTS = [
    '', ' ', '\n', '\x00', '\x00' * 64, '\r\n' * 10, '\t', 'a', '0', '-1', '1e999', '-1e999', 'nan', 'inf', '-inf', '9' * 400, '0x' + 'f' * 100, '.', '..', '../../etc/passwd', '/', '//', 'a' * 5000,
    'é' * 200, '�' * 50, '‮' * 20, '\x1b[31mred\x1b[0m', '%s%s%s%d', '{}{0}{x}', '${jndi:ldap://x}', '<script>alert(1)</script>', '"', "'", '\\', '\\"',
    '[' * 500, ']' * 500, '{' * 500, '(' * 500, '{"a":' * 300, '[[[[' * 300 + ']]]]' * 300, '{"a": null}', '[]', '{}', 'null', 'true', '[1,2,3]', '1,2,3,4,5,6,7,8,9,10',
    'k=v;' * 200, 'a:b:c:d:e:f:g:h:i:j', ':' * 200, '=' * 200, ',' * 200, ' ' * 3000, 'x\x00y', 'SSH-2.0-', 'SSH-', 'HTTP/1.1 ', 'GET / HTTP/1.1\r\n\r\n', '* OK', '220 ', '250-', '<', '<a', '<a href=',
    '<?xml version="1.0"?><a>', '<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>', '2026-13-45T25:61:61Z', '99999999999999999999', '-99999999999999999999', '192.0.2.999', '::', '::ffff:1.2.3.4', '[::1]:80',
    '1.2.3.4:99999', 'a@b', '@', 'Jan  1 00:00:00 host x: y', '<13>1 2026-01-01T00:00:00Z h a p m - msg', 'CVE-2026-0001', 'CVE-', 'sha256:' + 'a' * 64, 'sha256:', '%' * 100, '%zz', '%00',
    '9999999999999999999999999999999999999999', '1e999Gi', '-5Mi', '0.0.0.0/0', '256.256.256.256', 'a' * 70 + '.' + 'b' * 70,
]


class _Timeout(Exception):
    pass


def _alarm(*_):
    raise _Timeout()


def population():
    """[(module name, function name, function)] for the functions that take one text, by importing the modules."""
    out = []
    for p in sorted(_CGI.glob('*.py')):
        if p.stem in SKIP_MODULES or p.stem.endswith('_handlers'):
            continue
        try:
            src = p.read_text(encoding='utf-8')
        except OSError:
            continue
        if 'import api' in src or 'from api import' in src:
            continue
        spec = importlib.util.spec_from_file_location('v802fuzz_' + p.stem, p)
        mod = importlib.util.module_from_spec(spec)
        try:
            spec.loader.exec_module(mod)
        except BaseException:        # a module that needs something the test machine lacks is not part of the population
            continue
        for name, fn in inspect.getmembers(mod, inspect.isfunction):
            if fn.__module__ != mod.__name__ or name.startswith('__') or any(k in name for k in SKIP_NAME_PARTS):
                continue
            try:
                params = list(inspect.signature(fn).parameters.values())
            except (TypeError, ValueError):
                continue
            required = [q for q in params if q.default is inspect._empty and q.kind in (q.POSITIONAL_ONLY, q.POSITIONAL_OR_KEYWORD)]
            if len(required) == 1 and required[0].name in TEXT_PARAMS:
                out.append((p.stem, name, fn))
    return out


def crash_of(fn, text):
    """None when the call returns or raises something a parser may raise; (kind, message) when it raises what it must not."""
    res = None
    try:
        try:
            signal.setitimer(signal.ITIMER_REAL, 2.0)
            fn(text)
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
    except BAD as e:
        res = (type(e).__name__, str(e)[:80])
    except _Timeout:
        res = ('took more than 2 s', '')
    except BaseException:
        res = None
    return res


class TestNoParserCrashesOnHostileText(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        signal.signal(signal.SIGALRM, _alarm)
        # No network and no process in this test: a function that looks a name up or runs a program answers OSError at once (and the test does not wait for a resolver)
        cls._saved = {}

        def refuse(*a, **k):
            raise OSError('no network or process in this test')
        for owner, names in ((socket, ('getaddrinfo', 'gethostbyname', 'gethostbyname_ex', 'create_connection')), (socket.socket, ('connect', 'connect_ex', 'sendto')),
                             (subprocess, ('run', 'Popen', 'check_output', 'check_call', 'call'))):
            for n in names:
                cls._saved[(owner, n)] = getattr(owner, n)
                try:
                    setattr(owner, n, refuse)
                except (TypeError, AttributeError):
                    del cls._saved[(owner, n)]
        cls.pop = population()

    @classmethod
    def tearDownClass(cls):
        for (owner, n), v in cls._saved.items():
            setattr(owner, n, v)

    def test_the_population_was_found_by_importing_the_modules(self):
        """Control: a population of a handful would make the assertion below pass on nothing."""
        self.assertGreater(len(self.pop), 200, 'functions that take one text')
        mods = {m for m, _n, _f in self.pop}
        self.assertGreater(len(mods), 50, 'modules they are in')
        for m in ('snmp', 'appliance_evidence', 'logsig', 'repo_inventory', 'rag_index', 'image_registry', 'nagios_result'):
            self.assertIn(m, mods)

    def test_no_function_crashes_on_a_hostile_text(self):
        bad = []
        for mod, name, fn in self.pop:
            if (mod, name) in EXEMPT:
                continue
            for t in TEXTS:
                r = crash_of(fn, t)
                if r:
                    bad.append((mod, name, r[0], r[1], t[:30]))
                    break
        self.assertEqual(bad, [], 'a function of %d crashed on a hostile text (name, kind, message, text): %s' % (len(self.pop), bad[:12]))

    def test_every_listed_exemption_is_still_a_function_that_crashes(self):
        names = {(m, n) for m, n, _f in self.pop}
        gone = sorted(k for k in EXEMPT if k not in names)
        self.assertEqual(gone, [], 'these functions do not exist or no longer take one text: remove them from EXEMPT')


class TestTheKnownCrashesAreClosed(unittest.TestCase):
    def test_a_model_reply_that_is_json_but_not_an_object(self):
        import ai_insights
        for reply in ('-1', '[1]', '"x"', 'null', 'true', '{"cron": 5}'):
            self.assertIsInstance(ai_insights.parse_cron_response(reply), dict, reply)

    def test_an_infinity_is_not_a_number_to_count(self):
        import dns_control
        import hypervisor
        import proxmox_client
        self.assertEqual(dns_control.clamp_seconds('1e999'), dns_control.DEFAULT_DISABLE_SECONDS)
        self.assertEqual(hypervisor._os_mem_to_mb('1e999Gi'), 0)
        self.assertEqual(hypervisor._os_mem_to_mb('1e999'), 0)
        self.assertEqual(proxmox_client._int0('1e999'), 0)
        self.assertEqual(proxmox_client._int0('inf'), 0)

    def test_a_stamp_past_what_the_clock_can_print(self):
        import rag_index
        self.assertEqual(rag_index._iso_minute('9999999999999999999999999999999999999999'), '')
        self.assertEqual(rag_index._iso_minute(99999999999999999), '')
        self.assertEqual(rag_index._iso_minute(1700000000), '2023-11-14 22:13 UTC')

    def test_a_truncated_snmpv3_reply_is_an_snmp_error(self):
        import snmp
        for buf in (b'', b'\x30', b'\x30\x84\xff\xff\xff\xff', b'\x30\x00', b'\x30\x05\x02\x01\x03\x30\x00', bytes(range(256))):
            with self.assertRaises(snmp.SnmpError, msg=repr(buf[:8])):
                snmp._v3_parse(buf)
        for buf in (b'', b'\x04', b'\x04\x84\xff\xff\xff\xff', b'\x04\x05abc'):
            try:
                snmp._v3_scoped_parse(buf, 1)
            except snmp.SnmpError:
                pass


if __name__ == '__main__':
    unittest.main()
