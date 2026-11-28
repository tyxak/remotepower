#!/usr/bin/env python3
"""The Windows and macOS agents report the addresses the host holds (8.0.2, gaps).

A host that an operator marks internal on the Exposure page keeps that grade only while every address it holds is private, and the server cannot check that for a host that does not say what
its addresses are. The Linux agent has said so since 7.4.6 (`host_addresses`); the Windows and macOS agents sent the listening ports and the IPv4 interface list, so a Windows or macOS host
marked internal stayed at world and the Exposure page said "no address data". docs/exposure.md named that as the limit. The interface list cannot stand in for the addresses: it has IPv4
only, and a NAT does not protect IPv6.

NOT RUN ON A REAL HOST. This repository has no Windows or macOS host. The samples below were written by hand from the documented output of `Get-NetIPAddress` and `ifconfig -a`; none was
captured from a real machine. The parsers are pure functions of that text and the runners are driven with a stand-in for `subprocess.run`, so what is held here is the reading of the text, the
rule of which addresses are sent and the rule of "send nothing when unsure", not the behavior of the tools.

The answers are also handed to the real heartbeat handler of the server, with the host marked internal, so what an agent sends is what makes the switch hold.
"""
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-gaps-addr-'))
_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))

import exposure_scope as ex  # noqa: E402
from test_v745_exposure_ingest import _Internal, ports  # noqa: E402
from test_v745_host_addresses import _docker0, _eth0, _lo  # noqa: E402


def setUpModule():
    # The request variables the heartbeat harness writes are put back by tearDownModule, so the next module of the process does not read them (tests/env_guard.py).
    # The seeder is loaded under a name of its own in a function, so what api and storage hold is put back as well (tests/api_guard.py).
    import api_guard
    import env_guard

    api_guard.save(__name__)
    env_guard.save(__name__)


def tearDownModule():
    import api_guard
    import env_guard

    env_guard.restore(__name__)
    api_guard.restore(__name__)


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


WIN = _load('rp_gaps_addr_win_agent', _ROOT / 'client' / 'remotepower-agent-win.py')
MAC = _load('rp_gaps_addr_mac_agent', _ROOT / 'client' / 'remotepower-agent-mac.py')
AGENTS = (('windows', WIN), ('macos', MAC))


class _Run:
    """A stand-in for `subprocess.run`: the answer for each tool by the name of its program, and the calls it was given."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def __call__(self, argv, **kw):
        self.calls.append((list(argv), kw))
        got = self.answers[os.path.basename(argv[0]).lower()]
        if isinstance(got, Exception):
            raise got
        rc, out = got
        return subprocess.CompletedProcess(argv, rc, out, '')


# ── samples, written by hand from the documented formats of the tools ──────────────────────────────────────────────────────────────

# `ifconfig -a` of a Mac: the loopback, a card with a private IPv4 address, two IPv6 addresses of the local network (one of them temporary), the link-local address every interface has, the
# interface of Apple's peer-to-peer wireless with a link-local address only, a tunnel with a point-to-point address, and interfaces with no address at all
IFCONFIG = """\
lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384
\toptions=1203<RXCSUM,TXCSUM,TXSTATUS,SW_TIMESTAMP>
\tinet 127.0.0.1 netmask 0xff000000
\tinet6 ::1 prefixlen 128
\tinet6 fe80::1%lo0 prefixlen 64 scopeid 0x1
\tnd6 options=201<PERFORMNUD,DAD>
gif0: flags=8010<POINTOPOINT,MULTICAST> mtu 1280
stf0: flags=0<> mtu 1280
en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\toptions=6460<TSO4,TSO6,CHANNEL_IO,PARTIAL_CSUM,ZEROINVERT_CSUM>
\tether a4:83:e7:00:11:22
\tinet6 fe80::1c2b:3d4e:5f60:7182%en0 prefixlen 64 secured scopeid 0xc
\tinet 192.168.1.23 netmask 0xffffff00 broadcast 192.168.1.255
\tinet6 fd12:3456:789a:1::17 prefixlen 64 autoconf secured
\tinet6 fd12:3456:789a:1:b9a1:7c2e:44f0:11aa prefixlen 64 autoconf temporary
\tnd6 options=201<PERFORMNUD,DAD>
\tmedia: autoselect
\tstatus: active
awdl0: flags=8943<UP,BROADCAST,RUNNING,PROMISC,SIMPLEX,MULTICAST> mtu 1500
\toptions=6460<TSO4,TSO6,CHANNEL_IO,PARTIAL_CSUM,ZEROINVERT_CSUM>
\tether 3a:11:22:33:44:55
\tinet6 fe80::3811:22ff:fe33:4455%awdl0 prefixlen 64 scopeid 0xe
\tnd6 options=201<PERFORMNUD,DAD>
\tmedia: autoselect (<unknown type>)
\tstatus: active
utun3: flags=8051<UP,POINTOPOINT,RUNNING,MULTICAST> mtu 1380
\tinet 10.8.0.6 --> 10.8.0.5 netmask 0xffffffff
bridge0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500
\tether 82:11:22:33:44:55
\tstatus: inactive
"""
IFCONFIG_ADDRESSES = ['127.0.0.1', '::1', 'fe80::1%lo0', 'fe80::1c2b:3d4e:5f60:7182%en0', '192.168.1.23', 'fd12:3456:789a:1::17', 'fd12:3456:789a:1:b9a1:7c2e:44f0:11aa',
                      'fe80::3811:22ff:fe33:4455%awdl0', '10.8.0.6']
IFCONFIG_SENT = ['192.168.1.23', 'fd12:3456:789a:1::17', 'fd12:3456:789a:1:b9a1:7c2e:44f0:11aa', '10.8.0.6']
# the same Mac with a global IPv6 address from its provider, and a public address that was added to the loopback (reachable, so it counts)
IFCONFIG_PUBLIC = IFCONFIG.replace('\tinet6 fd12:3456:789a:1::17 prefixlen 64 autoconf secured\n', '\tinet6 2001:db8:1::5 prefixlen 64 autoconf secured\n').replace(
    '\tinet6 ::1 prefixlen 128\n', '\tinet6 ::1 prefixlen 128\n\tinet 203.0.113.9 netmask 0xffffffff\n')

# what the script of the Windows agent prints: one address on each line, CRLF, the zone id of a link-local address after a percent sign, the loopback, the address a host gives itself when there
# is no DHCP answer, and an IPv6 address in capitals with a leading zero in a group
PS_ADDRESSES = '\r\n'.join(['fe80::2c3d:4e5f:6071:8293%12', '192.168.1.20', 'fd12:3456:789a:1::14', 'FD12:3456:789A:1:A1B2:C3D4:E5F6:0718', '::1', '127.0.0.1', '169.254.12.7']) + '\r\n'
PS_SENT = ['192.168.1.20', 'fd12:3456:789a:1::14', 'fd12:3456:789a:1:a1b2:c3d4:e5f6:718']
PS_PUBLIC = '\r\n'.join(['fe80::2c3d:4e5f:6071:8293%12', '192.168.1.20', '2001:db8:1::5', '::1', '127.0.0.1']) + '\r\n'


def win_addresses(out):
    """What the Windows agent answers when its script prints `out` (None: the script failed)."""
    with mock.patch.object(WIN.sys, 'platform', 'win32'), mock.patch.object(WIN, '_run_probe_ps', lambda script, timeout: out):
        return WIN.get_host_addresses()


def mac_addresses(text, rc=0):
    """What the macOS agent answers when `ifconfig -a` prints `text`."""
    with mock.patch.object(MAC.sys, 'platform', 'darwin'), mock.patch.object(MAC.subprocess, 'run', _Run({'ifconfig': (rc, text)})):
        return MAC.get_host_addresses()


# ── the rule the two agents share ──────────────────────────────────────────────────────────────────────────────────────────────────

class TestTheSharedRule(unittest.TestCase):

    def test_host_scope_link_scope_zone_ids_and_repeats_are_left_out(self):
        for name, agent in AGENTS:
            with self.subTest(agent=name):
                got = agent._routable_addresses(['127.0.0.1', '127.1.2.3', '::1', '169.254.1.2', 'fe80::1%12', '192.168.1.20', '192.168.1.20', 'FD12:3456::7', ' 2001:db8::5%3 '])
                self.assertEqual(got, ['192.168.1.20', 'fd12:3456::7', '2001:db8::5'], 'in the order they came, in the text form the server reads')

    def test_nothing_left_is_none_and_never_an_empty_list(self):
        for name, agent in AGENTS:
            with self.subTest(agent=name):
                self.assertIsNone(agent._routable_addresses([]))
                self.assertIsNone(agent._routable_addresses(['127.0.0.1', '::1', 'fe80::1%1', '169.254.9.9']), 'a host that lists only local addresses has not told the server where it is')

    def test_a_list_with_something_that_is_not_an_address_is_not_taken_as_the_whole_truth(self):
        for name, agent in AGENTS:
            for bad in ('', 'not an address', 'Get-NetIPAddress : the term is not recognized', '192.168.1', '300.1.1.1', '010.0.0.1', None, '1.2.3.4/24'):
                with self.subTest(agent=name, bad=bad):
                    self.assertIsNone(agent._routable_addresses(['192.168.1.20', bad]))

    def test_at_most_sixty_four_and_repeats_do_not_count(self):
        many = [f'10.0.{i // 250}.{i % 250 + 1}' for i in range(65)]
        for name, agent in AGENTS:
            with self.subTest(agent=name):
                self.assertEqual(agent._routable_addresses(many[:64]), many[:64])
                self.assertIsNone(agent._routable_addresses(many), 'the server reads a longer list as not the whole truth, so it is not sent cut short')
                self.assertEqual(agent._routable_addresses(many[:64] + many[:2]), many[:64])
                self.assertEqual(agent.MAX_HOST_ADDRESSES, ex.MAX_ADDRESSES, 'the two limits are one limit')

    def test_what_is_sent_is_what_the_server_reads_unchanged(self):
        for name, agent in AGENTS:
            with self.subTest(agent=name):
                sent = agent._routable_addresses(['192.168.1.20', 'FD12:3456::7', '2001:db8::5%3'])
                self.assertEqual(ex.clean_addresses(sent), sent, 'the server takes the list as it is and does not drop or change an entry')
                self.assertEqual(ex.assess(sent), ('public', ['2001:db8::5']))

    def test_an_ipv4_address_in_an_ipv6_form_is_sent_as_it_is_and_the_server_reads_the_address_it_carries(self):
        for name, agent in AGENTS:
            with self.subTest(agent=name):
                sent = agent._routable_addresses(['::ffff:10.1.2.3'])
                self.assertEqual(sent, ['::ffff:10.1.2.3'])
                self.assertEqual(ex.assess(sent), ('private', []))


# ── the Windows agent ──────────────────────────────────────────────────────────────────────────────────────────────────────────────

class TestWindowsAddresses(unittest.TestCase):

    def test_the_addresses_of_the_host_in_use_are_sent_without_the_local_ones(self):
        self.assertEqual(win_addresses(PS_ADDRESSES), PS_SENT)

    def test_a_public_address_is_in_the_list_so_the_server_can_refuse_the_grade(self):
        self.assertEqual(win_addresses(PS_PUBLIC), ['192.168.1.20', '2001:db8:1::5'])

    def test_when_the_host_cannot_say_nothing_is_sent(self):
        for name, out in (('the script failed', None), ('no output', ''), ('blank lines', '\r\n\r\n'), ('only local addresses', '::1\r\n127.0.0.1\r\nfe80::1%1\r\n'),
                          ('an error text', 'Get-NetIPAddress : The term is not recognized as the name of a cmdlet.\r\n'), ('an address and an error text', '192.168.1.20\r\nWARNING: partial\r\n'),
                          ('an answer that is not text', b'192.168.1.20'), ('an answer that is too long', '192.168.1.20\r\n' * (WIN.MAX_PROBE_OUTPUT // 10))):
            with self.subTest(name):
                self.assertIsNone(win_addresses(out))

    def test_the_script_runs_with_its_own_time_and_only_reads(self):
        seen = []
        with mock.patch.object(WIN.sys, 'platform', 'win32'), mock.patch.object(WIN, '_run_probe_ps', lambda script, timeout: seen.append((script, timeout)) or PS_ADDRESSES):
            self.assertEqual(WIN.get_host_addresses(), PS_SENT)
        self.assertEqual(seen, [(WIN._ADDR_PS, 20)])
        ps = WIN._ADDR_PS
        for want in ('Get-NetIPAddress', "$ErrorActionPreference='Stop'", "'Preferred'", "'Deprecated'", '$_.IPAddress'):
            self.assertIn(want, ps)
        verbs = set(re.findall(r'\b([A-Z][A-Za-z]*)-[A-Z][A-Za-z]+', ps))
        self.assertEqual(verbs, {'Get', 'Where', 'ForEach'}, 'the script reads and filters: a cmdlet that changes the host is not among its verbs')

    def test_off_windows_nothing_runs(self):
        run = _Run({})
        with mock.patch.object(WIN.subprocess, 'run', run), mock.patch.object(WIN, '_run_probe_ps', mock.Mock(side_effect=AssertionError('ran'))):
            self.assertIsNone(WIN.get_host_addresses())
        self.assertEqual(run.calls, [])


# ── the macOS agent ────────────────────────────────────────────────────────────────────────────────────────────────────────────────

class TestMacAddresses(unittest.TestCase):

    def test_the_words_after_inet_and_inet6_are_the_addresses_in_the_order_of_the_text(self):
        self.assertEqual(MAC._parse_ifconfig(IFCONFIG), IFCONFIG_ADDRESSES)

    def test_other_lines_are_not_addresses(self):
        text = 'en0: flags=8863<UP> mtu 1500\n\tether a4:83:e7:00:11:22\n\tstatus: active\n\tnd6 options=201<PERFORMNUD,DAD>\n\tinet\n\tinets 192.0.2.1\n\tinet6\n'
        self.assertEqual(MAC._parse_ifconfig(text), [])
        self.assertEqual(MAC._parse_ifconfig(''), [])

    def test_an_answer_that_is_not_text_or_is_too_long_is_none(self):
        for bad in (None, b'inet 10.0.0.1', 5, ['inet 10.0.0.1'], 'inet 10.0.0.1\n' * 200000):
            with self.subTest(type=type(bad).__name__):
                self.assertIsNone(MAC._parse_ifconfig(bad))

    def test_the_addresses_that_can_carry_traffic_off_the_link_are_sent(self):
        self.assertEqual(mac_addresses(IFCONFIG), IFCONFIG_SENT)

    def test_a_global_ipv6_address_and_a_public_address_on_the_loopback_are_in_the_list(self):
        got = mac_addresses(IFCONFIG_PUBLIC)
        self.assertEqual(got, ['203.0.113.9', '192.168.1.23', '2001:db8:1::5', 'fd12:3456:789a:1:b9a1:7c2e:44f0:11aa', '10.8.0.6'])

    def test_when_the_mac_cannot_say_nothing_is_sent(self):
        for name, args in (('ifconfig failed', (IFCONFIG, 1)), ('no output', ('', 0)), ('only local addresses', ('lo0: flags=8049<UP>\n\tinet 127.0.0.1 netmask 0xff000000\n\tinet6 ::1 prefixlen 128\n', 0)),
                           ('an address that is not one', ('en0: flags=8863<UP>\n\tinet 192.168.1.23 netmask 0xffffff00\n\tinet banana netmask 0x0\n', 0))):
            with self.subTest(name):
                self.assertIsNone(mac_addresses(*args))
        with mock.patch.object(MAC.sys, 'platform', 'darwin'), mock.patch.object(MAC.subprocess, 'run', _Run({'ifconfig': FileNotFoundError('ifconfig')})):
            self.assertIsNone(MAC.get_host_addresses())
        with mock.patch.object(MAC.sys, 'platform', 'darwin'), mock.patch.object(MAC.subprocess, 'run', _Run({'ifconfig': subprocess.TimeoutExpired('ifconfig', 10)})):
            self.assertIsNone(MAC.get_host_addresses())

    def test_the_tool_is_the_one_of_the_system_with_a_bounded_time(self):
        run = _Run({'ifconfig': (0, IFCONFIG)})
        with mock.patch.object(MAC.sys, 'platform', 'darwin'), mock.patch.object(MAC.subprocess, 'run', run):
            MAC.get_host_addresses()
        (argv, kw), = run.calls
        self.assertEqual(argv, ['/sbin/ifconfig', '-a'], 'the path of the system, not a program found on PATH')
        self.assertTrue(0 < kw['timeout'] <= 10)

    def test_off_macos_nothing_runs(self):
        run = _Run({})
        with mock.patch.object(MAC.subprocess, 'run', run):
            self.assertIsNone(MAC.get_host_addresses())
        self.assertEqual(run.calls, [])


# ── the same host through all three agents ─────────────────────────────────────────────────────────────────────────────────────────

class TestTheThreeAgentsAgree(unittest.TestCase):
    """The Linux agent decides which addresses are told; the other two give the same list for the same host."""

    @classmethod
    def setUpClass(cls):
        from test_v643_smart_standby import _agent
        cls.linux = _agent()

    def test_one_host_in_the_format_of_each_tool(self):
        rows = [_lo(), _eth0({'family': 'inet6', 'local': '2a01:4f8::5', 'prefixlen': 64, 'scope': 'global'}), _docker0()]
        lo = rows[0]['addr_info'] + [{'family': 'inet', 'local': '203.0.113.77', 'prefixlen': 32, 'scope': 'global'}]
        rows[0] = dict(rows[0], addr_info=lo)
        saved = self.linux.subprocess.check_output
        self.linux.subprocess.check_output = lambda argv, *a, **k: json.dumps(rows)
        try:
            linux = self.linux.get_host_addresses()
        finally:
            self.linux.subprocess.check_output = saved
        mac = mac_addresses('lo0: flags=8049<UP,LOOPBACK,RUNNING,MULTICAST> mtu 16384\n\tinet 127.0.0.1 netmask 0xff000000\n\tinet6 ::1 prefixlen 128\n\tinet 203.0.113.77 netmask 0xffffffff\n'
                            'en0: flags=8863<UP> mtu 1500\n\tinet6 fe80::a00:27ff:fe4e:66a1%en0 prefixlen 64 secured scopeid 0xc\n\tinet 192.168.1.20 netmask 0xffffff00 broadcast 192.168.1.255\n'
                            '\tinet6 2a01:4f8::5 prefixlen 64\nbridge100: flags=8863<UP> mtu 1500\n\tinet 172.17.0.1 netmask 0xffff0000 broadcast 172.17.255.255\n')
        win = win_addresses('127.0.0.1\r\n::1\r\n203.0.113.77\r\nfe80::a00:27ff:fe4e:66a1%12\r\n192.168.1.20\r\n2a01:4f8::5\r\n172.17.0.1\r\n')
        self.assertEqual(sorted(linux), ['172.17.0.1', '192.168.1.20', '203.0.113.77', '2a01:4f8::5'], 'the control: the Linux agent answered')
        self.assertEqual((sorted(mac), sorted(win)), (sorted(linux), sorted(linux)))

    def test_all_three_say_none_when_they_have_nothing_to_tell(self):
        saved = self.linux.subprocess.check_output
        self.linux.subprocess.check_output = lambda argv, *a, **k: json.dumps([_lo()])
        try:
            self.assertIsNone(self.linux.get_host_addresses())
        finally:
            self.linux.subprocess.check_output = saved
        self.assertIsNone(mac_addresses('lo0: flags=8049<UP>\n\tinet 127.0.0.1 netmask 0xff000000\n'))
        self.assertIsNone(win_addresses('127.0.0.1\r\n'))


# ── what each agent puts in its system information ─────────────────────────────────────────────────────────────────────────────────

class TestTheSysinfo(unittest.TestCase):

    def test_the_key_is_there_when_the_host_answered_and_not_when_it_did_not(self):
        for name, agent in AGENTS:
            with self.subTest(agent=name):
                with mock.patch.object(agent, 'get_host_addresses', lambda: ['192.168.1.20', '2001:db8::5']):
                    self.assertEqual(agent.collect_sysinfo()['host_addresses'], ['192.168.1.20', '2001:db8::5'])
                with mock.patch.object(agent, 'get_host_addresses', lambda: None):
                    self.assertNotIn('host_addresses', agent.collect_sysinfo())
                with mock.patch.object(agent, 'get_host_addresses', mock.Mock(side_effect=RuntimeError('boom'))):
                    self.assertIn('platform', agent.collect_sysinfo(), 'a probe that raises never takes the rest of the report with it')

    def test_the_key_is_stored_after_the_dict_it_fills_is_built(self):
        """A collector placed before `info = {...}` raises UnboundLocalError inside its try and the key is silently never sent (the v6.1.2 class)."""
        import ast
        for path in ('remotepower-agent-win.py', 'remotepower-agent-mac.py'):
            tree = ast.parse((_ROOT / 'client' / path).read_text(encoding='utf-8'))
            fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == 'collect_sysinfo')
            built = min(n.lineno for n in ast.walk(fn) if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'info' for t in n.targets))
            stores = [n.lineno for n in ast.walk(fn) if isinstance(n, ast.Assign) and any(isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name) and t.value.id == 'info'
                                                                                          and isinstance(t.slice, ast.Constant) and t.slice.value == 'host_addresses' for t in n.targets)]
            self.assertTrue(stores, f'{path}: host_addresses is stored into info')
            self.assertTrue(all(s > built for s in stores), f'{path}: host_addresses is stored before info is built')

    def test_the_three_agents_use_the_same_key(self):
        for path in ('remotepower-agent.py', 'remotepower-agent-win.py', 'remotepower-agent-mac.py'):
            self.assertIn("'host_addresses'", (_ROOT / 'client' / path).read_text(encoding='utf-8'), path)


# ── the Exposure switch holds for these hosts ──────────────────────────────────────────────────────────────────────────────────────

class TestTheSwitchHolds(_Internal):
    """The real heartbeat handler, with the host marked internal and the listeners the agent reports: what the agent answers for its addresses decides the grade."""

    LAN = {443: ('lan', True), 22: ('lan', True), 5432: ('local', False), 53: ('lan', False)}
    WORLD = {443: ('world', False), 22: ('world', False), 5432: ('local', False), 53: ('lan', False)}

    def test_a_windows_host_with_private_addresses_is_assumed_internal(self):
        sent = win_addresses(PS_ADDRESSES)
        self.switch(True)
        self.report({'listening_ports': ports(), 'host_addresses': sent})
        self.assertEqual(self.grades(), self.LAN)
        self.assertEqual(self.stored()['host_addresses'], sent, 'stored as the agent sent it')
        state = ex.host_state(True, self.stored()['host_addresses'])
        self.assertEqual((state['assumed'], state['blocked']), (True, ''))

    def test_a_mac_with_private_addresses_is_assumed_internal(self):
        sent = mac_addresses(IFCONFIG)
        self.switch(True)
        self.report({'listening_ports': ports(), 'host_addresses': sent})
        self.assertEqual(self.grades(), self.LAN)

    def test_a_global_ipv6_address_keeps_the_listeners_at_world_and_the_page_names_it(self):
        for name, sent, public in (('windows', win_addresses(PS_PUBLIC), ['2001:db8:1::5']), ('macos', mac_addresses(IFCONFIG_PUBLIC), ['203.0.113.9', '2001:db8:1::5'])):
            with self.subTest(host=name):
                self.switch(True)
                self.report({'listening_ports': ports(), 'host_addresses': sent})
                self.assertEqual(self.grades(), self.WORLD, 'a NAT does not protect IPv6')
                state = ex.host_state(True, self.stored()['host_addresses'])
                self.assertEqual((state['assumed'], state['blocked'], state['public']), (False, 'public_address', public))

    def test_a_host_that_cannot_say_stays_at_world_and_the_page_says_it_has_no_address_data(self):
        """The case of every Windows and macOS host before 8.0.2, and of one whose probe fails now: the key is left out."""
        for name, sent in (('windows', win_addresses(None)), ('macos', mac_addresses('', 1))):
            with self.subTest(host=name):
                self.assertIsNone(sent)
                self.switch(True)
                self.report({'listening_ports': ports()})
                self.assertEqual(self.grades(), self.WORLD)
                state = ex.host_state(True, self.stored().get('host_addresses'))
                self.assertEqual((state['assumed'], state['blocked']), (False, 'no_address_data'))


# ── the demo ────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

class TestTheDemo(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('rp_gaps_addr_seed', _ROOT / 'packaging' / 'seed-demo-data.py')
        cls.seed = importlib.util.module_from_spec(spec)
        sys.modules['rp_gaps_addr_seed'] = cls.seed
        spec.loader.exec_module(cls.seed)
        cls.devices = cls.seed.build_devices()

    @classmethod
    def tearDownClass(cls):
        sys.modules.pop('rp_gaps_addr_seed', None)

    def test_the_windows_laptop_and_the_mac_report_the_address_of_their_interface(self):
        for key in ('wks01', 'mbp01'):
            with self.subTest(host=key):
                si = self.devices[key]['sysinfo']
                self.assertEqual(si['host_addresses'], [self.devices[key]['ip']])
                self.assertEqual(ex.assess(si['host_addresses'])[0], 'private', 'the demo hosts are on the office network')
                self.assertEqual(si['network'][0]['ip'], si['host_addresses'][0], 'the same address as the interface list')

    def test_the_demo_mac_carries_no_clock_because_its_agent_sends_none(self):
        """The base record gave every host a clock, so the demo Mac showed a Clock / NTP row that no Mac agent produces and the compliance clock control counted it. The Windows laptop keeps the
        one its agent sends (the answer of the Windows Time service, with no offset)."""
        self.assertNotIn('clock', self.devices['mbp01']['sysinfo'])
        self.assertEqual(self.devices['wks01']['sysinfo']['clock'], {'synced': True})
        self.assertFalse(hasattr(MAC, 'get_clock_status'), 'the control: the Mac agent has no clock collector')

    def test_the_linux_hosts_that_had_the_key_keep_it(self):
        self.assertEqual(self.devices['jf01']['sysinfo']['host_addresses'][0], self.devices['jf01']['ip'])


if __name__ == '__main__':
    unittest.main()
