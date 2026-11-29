#!/usr/bin/env python3
"""The Windows and macOS agents send the default gateway, the sessions, the USB devices and (Windows only) the clock (8.0.2, gaps).

The Linux agent has always sent four small facts that the other two did not, so the Checks rows, the gateway alerts, the compliance clock control and the USB tripwire were Linux-only. Each
collector runs one tool that ships with the system and reads it from numbers and fixed words, because the labels of those tools are in the language of the system. A tool that cannot run,
that the host cannot answer or whose text is not the text expected sends nothing: a key that is not sent is not read as "fine" and not as "down".

NOT RUN ON A REAL HOST. This repository has no Windows or macOS host. Every sample below was written by hand from the documented output of the tool (`route print`, `ping`, `quser`,
`w32tm /query /status`, `Get-PnpDevice`, `route -n get default`, `who`, `system_profiler SPUSBDataType -json`), including the localized ones; none was captured from a real machine. The
parsers are pure functions of that text and the runners are driven with a stand-in for `subprocess.run`, so what is held here is the reading of the text and the rule of "send nothing
when unsure", not the behavior of the tools. A first run on a real host is the test this module cannot be.

The collectors are also driven through the real `collect_sysinfo` of each agent and the real heartbeat handler of the server, so what an agent sends is what the server stores.
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-gaps-agents-'))
_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
sys.path.insert(0, str(_HERE))
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


WIN = _load('rp_gaps_win_agent', _ROOT / 'client' / 'remotepower-agent-win.py')
MAC = _load('rp_gaps_mac_agent', _ROOT / 'client' / 'remotepower-agent-mac.py')
# 8.0.2: the Windows collectors start a System32 tool by absolute path and send nothing where the file is absent (no search of PATH). There is no System32 on this machine, so the
# lookup of this private copy of the agent answers as a Windows host does; tests/test_v802_win_agent_absolute_programs.py drives the real lookup.
SYS32 = 'C:\\Windows\\System32\\'
WIN._strict_system_bin = lambda name: SYS32 + (name if name.lower().endswith('.exe') else name + '.exe')


class _Run:
    """A stand-in for `subprocess.run`: the answer for each tool by the name of its program, the calls it was given, and what to raise."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def __call__(self, argv, **kw):
        self.calls.append((list(argv), kw))
        got = self.answers[os.path.basename(argv[0].replace('\\', '/')).lower().replace('.exe', '')]
        if isinstance(got, Exception):
            raise got
        rc, out = got
        return subprocess.CompletedProcess(argv, rc, out, '')


# ── samples, written by hand from the documented formats of the tools ──────────────────────────────────────────────────────────────

ROUTE_PRINT = """\
===========================================================================
Interface List
 12...00 15 5d 01 02 03 ......Microsoft Hyper-V Network Adapter
  1...........................Software Loopback Interface 1
===========================================================================

IPv4 Route Table
===========================================================================
Active Routes:
Network Destination        Netmask          Gateway       Interface  Metric
          0.0.0.0          0.0.0.0      192.0.2.1     192.0.2.50     25
===========================================================================
Persistent Routes:
  Network Address          Netmask  Gateway Address  Metric
          0.0.0.0          0.0.0.0      192.0.2.1  Default
===========================================================================
"""
ROUTE_PRINT_DE = ROUTE_PRINT.replace('Interface List', 'Schnittstellenliste').replace('IPv4 Route Table', 'IPv4-Routentabelle').replace('Active Routes:', 'Aktive Routen:').replace(
    'Network Destination        Netmask          Gateway       Interface  Metric', 'Netzwerkziel    Netzwerkmaske    Gateway    Schnittstelle Metrik').replace('Persistent Routes:', 'Ständige Routen:')
ROUTE_PRINT_TWO = ROUTE_PRINT.replace('          0.0.0.0          0.0.0.0      192.0.2.1     192.0.2.50     25\n',
                                      '          0.0.0.0          0.0.0.0      198.51.100.1  198.51.100.9   50\n          0.0.0.0          0.0.0.0      192.0.2.1     192.0.2.50     25\n')
ROUTE_PRINT_ONLINK = ROUTE_PRINT.replace('192.0.2.1     192.0.2.50     25', 'On-link     192.0.2.50     25')

PING_OK = """\

Pinging 192.0.2.1 with 32 bytes of data:
Reply from 192.0.2.1: bytes=32 time=2ms TTL=64

Ping statistics for 192.0.2.1:
    Packets: Sent = 1, Received = 1, Lost = 0 (0% loss),
Approximate round trip times in milli-seconds:
    Minimum = 2ms, Maximum = 2ms, Average = 2ms
"""
PING_FAST_DE = "Ping wird ausgeführt für 192.0.2.1 mit 32 Bytes Daten:\nAntwort von 192.0.2.1: Bytes=32 Zeit<1ms TTL=64\n"
PING_FR = "Envoi d'une requête 'Ping'  192.0.2.1 avec 32 octets de données :\nRéponse de 192.0.2.1 : octets=32 temps=3 ms TTL=64\n"
PING_RU = "Обмен пакетами с 192.0.2.1 по 32 байт:\nОтвет от 192.0.2.1: число байт=32 время<1мс TTL=64\n"
PING_UNREACHABLE = "\nPinging 192.0.2.1 with 32 bytes of data:\nReply from 192.0.2.50: Destination host unreachable.\n\nPing statistics for 192.0.2.1:\n    Packets: Sent = 1, Received = 1, Lost = 0 (0% loss),\n"
PING_TIMEOUT = "\nPinging 192.0.2.1 with 32 bytes of data:\nRequest timed out.\n\nPing statistics for 192.0.2.1:\n    Packets: Sent = 1, Received = 0, Lost = 1 (100% loss),\n"
PING_GENERAL = "\nPinging 192.0.2.1 with 32 bytes of data:\nPING: transmit failed. General failure.\n"
PING_TTL_EXPIRED = "Pinging 192.0.2.1 with 32 bytes of data:\nReply from 192.0.2.7: TTL expired in transit.\n"


def quser(rows, header=' USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME'):
    """The text `quser` prints: the heading and a row for each (user, session name, id, state, idle, logon time), the user in the 22 characters after the first."""
    lines = [header]
    for current, user, session, ident, state, idle, logon in rows:
        lines.append(('>' if current else ' ') + user.ljust(22) + session.ljust(19) + str(ident).rjust(2) + '  ' + state.ljust(8) + idle.rjust(9) + '   ' + logon)
    return '\n'.join(lines) + '\n'


QUSER = quser([(True, 'alice', 'console', 1, 'Active', 'none', '11/28/2026 8:00 AM'), (False, 'bob', 'rdp-tcp#12', 2, 'Active', '.', '11/28/2026 9:12 AM'),
               (False, 'carol', '', 3, 'Disc', '1:10', '11/27/2026 5:00 PM')])

W32TM = """\
Leap Indicator: 0(no warning)
Stratum: 3 (secondary reference - syncd by (S)NTP)
Precision: -23 (119.209ns per tick)
Root Delay: 0.0312500s
Root Dispersion: 7.8032861s
ReferenceId: 0xC0A80001 (source IP:  192.0.2.1)
Last Successful Sync Time: 11/28/2026 8:00:12 AM
Source: time.example.net,0x8
Poll Interval: 10 (1024s)
"""
W32TM_UNSYNCED = """\
Leap Indicator: 3(not synchronized)
Stratum: 0 (unspecified)
Precision: -23 (119.209ns per tick)
Root Delay: 0.0000000s
Root Dispersion: 0.0000000s
ReferenceId: 0x00000000 (unspecified)
Last Successful Sync Time: unspecified
Source: Local CMOS Clock
Poll Interval: 10 (1024s)
"""
W32TM_DE = W32TM.replace('Leap Indicator: 0(no warning)', 'Schaltsekundenanzeiger: 0(keine Warnung)').replace('Stratum: 3 (secondary reference - syncd by (S)NTP)', 'Stratum: 3 (Sekundärreferenz - synchronisiert über (S)NTP)')
W32TM_FR = W32TM.replace('Leap Indicator: 0(no warning)', 'Indicateur de saut : 0(aucun avertissement)').replace('Stratum: 3', 'Strate : 3')
W32TM_FREE_RUNNING = W32TM.replace('Stratum: 3 (secondary reference - syncd by (S)NTP)', 'Stratum: 1 (primary reference - syncd by radio clock)').replace('Source: time.example.net,0x8', 'Source: Free-running System Clock')
W32TM_STOPPED = "The following error occurred: The service has not been started. (0x80070426)\n"

USB_PS_OUT = json.dumps([
    {'id': 'USB\\VID_046D&PID_C52B\\5&2A5E3D2A&0&2', 'name': 'USB Composite Device', 'desc': 'USB Receiver'},
    {'id': 'USB\\VID_0781&PID_5567\\4C530001230815118043', 'name': 'USB Mass Storage Device', 'desc': None},
    {'id': 'USB\\VID_046D&PID_C52B\\5&2A5E3D2A&0&9', 'name': 'USB Composite Device', 'desc': 'USB Receiver'},          # a second receiver of the same kind
    {'id': 'USB\\VID_046D&PID_C52B&MI_00\\6&1&0&0000', 'name': 'USB Input Device', 'desc': None},                          # an interface of the composite device, which the script leaves out
    {'id': 'USB\\ROOT_HUB30\\4&1&0', 'name': 'USB Root Hub (USB 3.0)', 'desc': None},
    {'id': 'USB\\VID_1D6B&PID_0002\\7&8&0', 'name': None, 'desc': None},
])

MAC_USB_INTEL = json.dumps({'SPUSBDataType': [
    {'_name': 'USB31Bus', 'host_controller': 'AppleUSBXHCITR', '_items': [
        {'_name': 'USB3.1 Hub', 'vendor_id': '0x05e3  (Genesys Logic, Inc.)', 'product_id': '0x0626', '_items': [
            {'_name': 'USB Receiver', 'manufacturer': 'Logitech', 'vendor_id': '0x046d  (Logitech Inc.)', 'product_id': '0xc52b'},
            {'_name': 'SanDisk Cruzer Blade', 'manufacturer': 'SanDisk', 'vendor_id': '0x0781  (SanDisk Corporation)', 'product_id': '0x5567'}]},
        {'_name': 'Apple T2 Controller', 'manufacturer': 'Apple Inc.', 'vendor_id': '0x05ac  (Apple Inc.)', 'product_id': '0x8233', 'Built-in_Device': 'Yes'},
        {'_name': 'Keyboard', 'manufacturer': 'Example', 'vendor_id': '0x5ac', 'product_id': '0x24F'}]},
]})
MAC_USB_ARM = json.dumps({'SPUSBDataType': [
    {'_name': 'USB31Bus', 'host_controller': 'AppleT8103USBXHCI'},
    {'_name': 'USB31Bus', 'host_controller': 'AppleT8103USBXHCI', '_items': [
        {'_name': 'Apple Internal Keyboard / Trackpad', 'vendor_id': 'apple_vendor_id', 'product_id': '0x0291'},
        {'_name': 'YubiKey OTP+FIDO+CCID', 'manufacturer': 'Yubico', 'vendor_id': '0x1050  (Yubico)', 'product_id': '0x0407'}]},
]})

ROUTE_N_GET = """\
   route to: default
destination: default
       mask: default
    gateway: 192.0.2.1
  interface: en0
      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>
 recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire
       0         0         0         0         0         0      1500         0
"""
PING_MAC_OK = """\
PING 192.0.2.1 (192.0.2.1): 56 data bytes
64 bytes from 192.0.2.1: icmp_seq=0 ttl=64 time=2.345 ms

--- 192.0.2.1 ping statistics ---
1 packets transmitted, 1 packets received, 0.0% packet loss
round-trip min/avg/max/stddev = 2.345/2.345/2.345/0.000 ms
"""
WHO = "alice    console  Nov 28 08:00\nalice    ttys000  Nov 28 08:10 (192.0.2.7)\nbob      ttys001  Nov 28 09:12 (198.51.100.4)\n"


def win_run(**answers):
    base = {'route': (0, ROUTE_PRINT), 'ping': (0, PING_OK), 'quser': (0, QUSER), 'w32tm': (0, W32TM)}
    base.update(answers)
    return _Run(base)


def mac_run(**answers):
    base = {'route': (0, ROUTE_N_GET), 'ping': (0, PING_MAC_OK), 'who': (0, WHO), 'system_profiler': (0, MAC_USB_INTEL)}
    base.update(answers)
    return _Run(base)


# ── Windows: the default gateway ───────────────────────────────────────────────────────────────────────────────────────────────────

class TestWindowsGateway(unittest.TestCase):

    def test_the_default_route_is_read_from_its_numbers(self):
        self.assertEqual(WIN._win_default_gateway(ROUTE_PRINT), '192.0.2.1')
        self.assertEqual(WIN._win_default_gateway(ROUTE_PRINT_DE), '192.0.2.1', 'the headings are in the language of the system and are not read')

    def test_the_route_with_the_lowest_metric_is_the_gateway(self):
        self.assertEqual(WIN._win_default_gateway(ROUTE_PRINT_TWO), '192.0.2.1')

    def test_what_is_not_a_gateway_is_not_read(self):
        self.assertEqual(WIN._win_default_gateway(ROUTE_PRINT_ONLINK), '', 'an on-link default route has no address')
        self.assertEqual(WIN._win_default_gateway(''), '')
        self.assertEqual(WIN._win_default_gateway(None), '')
        self.assertEqual(WIN._win_default_gateway('Network Destination Netmask Gateway Interface Metric\n'), '')
        for bad in ('0.0.0.0', '127.0.0.1', '224.0.0.5', '255.255.255.255', '300.1.1.1', '192.0.2'):
            row = '          0.0.0.0          0.0.0.0      %s     192.0.2.50     25\n' % bad
            self.assertEqual(WIN._win_default_gateway(row), '', bad)

    def test_a_metric_that_is_not_a_number_is_not_read(self):
        for metric in ('Default', '2²', '٣'):                          # a word, a superscript two (isdigit says yes, int says no) and an Arabic-Indic three
            row = '          0.0.0.0          0.0.0.0      192.0.2.1     192.0.2.50     %s\n' % metric
            self.assertEqual(WIN._win_default_gateway(row), '', repr(metric))

    def test_the_ping_is_read_from_the_ttl_and_not_from_the_exit_code(self):
        self.assertEqual(WIN._win_ping_result(PING_OK), (True, 2.0))
        self.assertEqual(WIN._win_ping_result(PING_FAST_DE), (True, 0.5), '"Zeit<1ms": under a millisecond')
        self.assertEqual(WIN._win_ping_result(PING_FR), (True, 3.0), 'a space before ms')
        self.assertEqual(WIN._win_ping_result(PING_RU), (True, None), 'a reply, and a unit the pattern does not read')
        for text in (PING_UNREACHABLE, PING_TIMEOUT, PING_GENERAL, PING_TTL_EXPIRED):
            self.assertEqual(WIN._win_ping_result(text), (False, None), text[:40])
        self.assertEqual(WIN._win_ping_result(''), (None, None))
        self.assertEqual(WIN._win_ping_result('  \n\n'), (None, None))
        self.assertEqual(WIN._win_ping_result(None), (None, None))

    def test_the_runner_reports_the_gateway_and_the_time(self):
        run = win_run()
        with mock.patch.object(WIN.sys, 'platform', 'win32'), mock.patch.object(WIN.subprocess, 'run', run):
            got = WIN.get_network_gateway()
        self.assertEqual(got, {'ip': '192.0.2.1', 'reachable': True, 'latency_ms': 2.0})
        self.assertEqual([c[0] for c in run.calls], [[SYS32 + 'route.exe', 'print', '-4', '0.0.0.0'], [SYS32 + 'ping.exe', '-n', '1', '-w', '2000', '192.0.2.1']])
        self.assertTrue(all('creationflags' in c[1] and c[1]['timeout'] > 0 for c in run.calls), 'no console window, and every run is bounded')

    def test_a_gateway_that_does_not_answer_is_not_reachable_whatever_the_exit_code_says(self):
        for text in (PING_UNREACHABLE, PING_TIMEOUT):
            with mock.patch.object(WIN.sys, 'platform', 'win32'), mock.patch.object(WIN.subprocess, 'run', win_run(ping=(0, text))):
                self.assertEqual(WIN.get_network_gateway(), {'ip': '192.0.2.1', 'reachable': False})

    def test_when_the_host_cannot_say_nothing_is_sent(self):
        cases = {'no default route': win_run(route=(0, 'IPv4 Route Table\nActive Routes:\n')), 'route failed': win_run(route=(1, ROUTE_PRINT)),
                 'route did not run': win_run(route=FileNotFoundError('route')), 'ping did not run': win_run(ping=FileNotFoundError('ping')),
                 'ping timed out': win_run(ping=subprocess.TimeoutExpired('ping', 8)), 'ping printed nothing': win_run(ping=(0, ''))}
        for name, run in cases.items():
            with self.subTest(name), mock.patch.object(WIN.sys, 'platform', 'win32'), mock.patch.object(WIN.subprocess, 'run', run):
                self.assertEqual(WIN.get_network_gateway(), {})

    def test_off_windows_nothing_runs(self):
        run = win_run()
        with mock.patch.object(WIN.subprocess, 'run', run):
            self.assertEqual(WIN.get_network_gateway(), {})
        self.assertEqual(run.calls, [])


# ── Windows: the sessions ──────────────────────────────────────────────────────────────────────────────────────────────────────────

class TestWindowsSessions(unittest.TestCase):

    def test_the_names_are_read_from_the_first_column(self):
        self.assertEqual(WIN._win_quser_names(QUSER), ['alice', 'bob', 'carol'])

    def test_the_first_column_is_found_from_the_heading_in_any_language(self):
        es = quser([(True, 'ana', 'console', 1, 'Activo', 'ninguno', '28/11/2026 8:00'), (False, 'José Pérez', 'rdp-tcp#1', 2, 'Activo', '.', '28/11/2026 9:00')],
                   header=' NOMBRE DE USUARIO    NOMBRE DE SESIÓN   ID  ESTADO  TIEMPO IN  HORA DE INICIO')
        self.assertEqual(WIN._win_quser_names(es), ['ana', 'José Pérez'], 'a heading with blanks of its own, and a name with one')
        de = quser([(True, 'anna', 'console', 1, 'Aktiv', 'Keine', '28.11.2026 08:00')], header=' BENUTZERNAME         SITZUNGSNAME       ID  STATUS  LEERLAUF   ANMELDEZEIT')
        self.assertEqual(WIN._win_quser_names(de), ['anna'])

    def test_a_repeat_a_blank_name_and_a_name_that_is_not_text_are_left_out(self):
        text = quser([(False, 'alice', 'console', 1, 'Active', 'none', 'x'), (False, 'alice', 'rdp-tcp#1', 2, 'Active', '.', 'x'), (False, '', 'rdp-tcp#2', 3, 'Active', '.', 'x'),
                      (False, 'bad\x07name', 'rdp-tcp#3', 4, 'Active', '.', 'x')])
        self.assertEqual(WIN._win_quser_names(text), ['alice'])

    def test_text_that_is_not_a_list_of_sessions_is_none(self):
        for text in ('', None, ' USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\n', 'No User exists for *\n', 'one line only'):
            self.assertIsNone(WIN._win_quser_names(text), repr(text))

    def test_the_runner_sorts_and_caps(self):
        many = quser([(False, 'user%03d' % n, 'rdp-tcp#%d' % n, n, 'Active', '.', 'x') for n in range(80)])
        with mock.patch.object(WIN.sys, 'platform', 'win32'), mock.patch.object(WIN.subprocess, 'run', win_run(quser=(0, many))):
            got = WIN.get_logged_in()
        self.assertEqual(got, sorted(got))
        self.assertEqual(len(got), WIN.MAX_LOGGED_IN)
        with mock.patch.object(WIN.sys, 'platform', 'win32'), mock.patch.object(WIN.subprocess, 'run', win_run()):
            self.assertEqual(WIN.get_logged_in(), ['alice', 'bob', 'carol'])

    def test_when_the_host_cannot_say_nothing_is_sent(self):
        """`quser` exits with 1 both when no one is logged in and when it fails, so an exit that is not 0 is no answer."""
        for name, run in {'nobody': win_run(quser=(1, '')), 'failed': win_run(quser=(1, 'something')), 'missing': win_run(quser=FileNotFoundError('quser')),
                          'timed out': win_run(quser=subprocess.TimeoutExpired('quser', 10)), 'garbage': win_run(quser=(0, 'garbage\n'))}.items():
            with self.subTest(name), mock.patch.object(WIN.sys, 'platform', 'win32'), mock.patch.object(WIN.subprocess, 'run', run):
                self.assertIsNone(WIN.get_logged_in())

    def test_off_windows_nothing_runs(self):
        run = win_run()
        with mock.patch.object(WIN.subprocess, 'run', run):
            self.assertIsNone(WIN.get_logged_in())
        self.assertEqual(run.calls, [])


# ── Windows: the clock ─────────────────────────────────────────────────────────────────────────────────────────────────────────────

class TestWindowsClock(unittest.TestCase):

    def test_the_leap_indicator_and_the_stratum_say_whether_the_clock_is_synchronised(self):
        self.assertEqual(WIN._win_w32tm_synced(W32TM), {'synced': True})
        self.assertEqual(WIN._win_w32tm_synced(W32TM_UNSYNCED), {'synced': False})
        self.assertEqual(WIN._win_w32tm_synced(W32TM_FREE_RUNNING), {'synced': True}, 'a free-running clock of stratum 1 is what Windows calls a reliable source')

    def test_the_labels_are_not_read(self):
        self.assertEqual(WIN._win_w32tm_synced(W32TM_DE), {'synced': True})
        self.assertEqual(WIN._win_w32tm_synced(W32TM_FR), {'synced': True})
        self.assertEqual(WIN._win_w32tm_synced('\n\n' + W32TM), {'synced': True}, 'blank lines first')

    def test_text_that_is_not_the_status_is_no_answer(self):
        for text in ('', None, W32TM_STOPPED, 'Leap Indicator: 4(unknown)\nStratum: 3\n', 'Leap Indicator: 0\nStratum: 99\n', 'Leap Indicator: 0\nStratum: x\n', 'Leap Indicator: 0\n',
                     'Leap Indicator: 1234\nStratum: 3\n', 'no colon here\nStratum: 3\n'):
            self.assertEqual(WIN._win_w32tm_synced(text), {}, repr(text))

    def test_the_runner_asks_the_time_service_and_sends_nothing_when_it_cannot(self):
        run = win_run()
        with mock.patch.object(WIN.sys, 'platform', 'win32'), mock.patch.object(WIN.subprocess, 'run', run):
            self.assertEqual(WIN.get_clock_status(), {'synced': True})
        self.assertEqual(run.calls[0][0], [SYS32 + 'w32tm.exe', '/query', '/status'])
        for name, got in {'service stopped': (1, W32TM_STOPPED), 'missing': FileNotFoundError('w32tm'), 'timed out': subprocess.TimeoutExpired('w32tm', 10), 'garbage': (0, 'x\n')}.items():
            with self.subTest(name), mock.patch.object(WIN.sys, 'platform', 'win32'), mock.patch.object(WIN.subprocess, 'run', win_run(w32tm=got)):
                self.assertEqual(WIN.get_clock_status(), {})

    def test_off_windows_nothing_runs(self):
        run = win_run()
        with mock.patch.object(WIN.subprocess, 'run', run):
            self.assertEqual(WIN.get_clock_status(), {})
        self.assertEqual(run.calls, [])


# ── Windows: the USB devices ───────────────────────────────────────────────────────────────────────────────────────────────────────

class TestWindowsUsb(unittest.TestCase):

    def test_a_device_is_its_vendor_and_product_in_lower_case_hex_and_what_it_calls_itself(self):
        got = WIN._parse_usb(USB_PS_OUT)
        self.assertEqual(got, {'046d:c52b': 'USB Receiver', '0781:5567': 'USB Mass Storage Device', '1d6b:0002': 'unknown device'})

    def test_the_first_of_two_with_the_same_ids_wins_and_interfaces_and_hubs_are_not_devices(self):
        got = WIN._parse_usb(USB_PS_OUT)
        self.assertEqual(sorted(got), ['046d:c52b', '0781:5567', '1d6b:0002'])
        self.assertNotIn('USB Input Device', got.values())

    def test_a_single_object_a_bad_list_and_no_answer(self):
        one = json.dumps({'id': 'USB\\VID_046D&PID_C52B\\1', 'name': 'USB Composite Device', 'desc': 'USB Receiver'})
        self.assertEqual(WIN._parse_usb(one), {'046d:c52b': 'USB Receiver'})
        for text in (None, '', 'not json', '{', '"x"', '[]', '[1, 2, "x"]', json.dumps([{'id': 5}, {'name': 'x'}, {'id': 'HID\\VID_046D&PID_C52B\\1'}]), 'x' * (WIN.MAX_PROBE_OUTPUT + 1)):
            self.assertEqual(WIN._parse_usb(text), {}, repr(text)[:40])

    def test_a_label_is_text_without_control_characters_and_is_cut(self):
        row = {'id': 'USB\\VID_046D&PID_C52B\\1', 'name': None, 'desc': 'Evil\x1b[31m Device\x00 ' + 'x' * 300}
        label = WIN._parse_usb(json.dumps([row]))['046d:c52b']
        self.assertLessEqual(len(label), 96)
        self.assertTrue(label.startswith('Evil'))
        self.assertTrue(all(c >= ' ' and c != '\x7f' for c in label))
        self.assertEqual(WIN._parse_usb(json.dumps([{'id': 'USB\\VID_046D&PID_C52B\\1', 'name': '  ', 'desc': '\x07'}])), {'046d:c52b': 'unknown device'})

    def test_at_most_thirty_two_devices_in_the_order_of_their_ids(self):
        rows = [{'id': 'USB\\VID_%04X&PID_0001\\1' % n, 'name': 'Device %d' % n} for n in range(100, 40, -1)]
        got = WIN._parse_usb(json.dumps(rows))
        self.assertEqual(len(got), WIN.MAX_USB_SENT)
        self.assertEqual(list(got), sorted(got))

    def test_the_script_only_reads_and_asks_for_what_the_parser_needs(self):
        ps = WIN._USB_PS
        for want in ('Get-PnpDevice -PresentOnly', 'usbhub', 'ConvertTo-Json -InputObject', 'DEVPKEY_Device_BusReportedDeviceDesc', "$ErrorActionPreference='Stop'"):
            self.assertIn(want, ps)
        import re
        verbs = set(re.findall(r'\b([A-Z][A-Za-z]*)-[A-Z][A-Za-z]+', ps))
        self.assertEqual(verbs, {'Get', 'Where', 'ForEach', 'ConvertTo'}, 'the script reads, filters and converts: a cmdlet that changes the host is not among its verbs')

    def test_the_runner_runs_the_script_and_sends_nothing_when_the_host_cannot_answer(self):
        seen = []
        with mock.patch.object(WIN.sys, 'platform', 'win32'), mock.patch.object(WIN, '_run_probe_ps', lambda script, timeout: seen.append((script, timeout)) or USB_PS_OUT):
            self.assertEqual(sorted(WIN.get_usb_devices()), ['046d:c52b', '0781:5567', '1d6b:0002'])
        self.assertEqual(seen, [(WIN._USB_PS, 20)])
        with mock.patch.object(WIN.sys, 'platform', 'win32'), mock.patch.object(WIN, '_run_probe_ps', lambda script, timeout: None):
            self.assertEqual(WIN.get_usb_devices(), {})
        run = win_run()
        with mock.patch.object(WIN.subprocess, 'run', run):
            self.assertEqual(WIN.get_usb_devices(), {})
        self.assertEqual(run.calls, [], 'off Windows nothing runs')


# ── macOS ──────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────

class TestMacGateway(unittest.TestCase):

    def test_the_gateway_is_the_line_of_that_name(self):
        self.assertEqual(MAC._mac_default_gateway(ROUTE_N_GET), '192.0.2.1')
        for text in ('', None, 'route: writing to routing socket: not in table\n', '    gateway: link#14\n', '    gateway: fe80::1%en0\n', '    gateway: 0.0.0.0\n', '  interface: en0\n'):
            self.assertEqual(MAC._mac_default_gateway(text), '', repr(text))

    def test_the_time_is_the_one_of_the_reply_line(self):
        self.assertEqual(MAC._mac_ping_latency(PING_MAC_OK), 2.35, 'rounded to two places, like the Linux agent')
        self.assertIsNone(MAC._mac_ping_latency('Request timeout for icmp_seq 0\n'))
        self.assertIsNone(MAC._mac_ping_latency(None))

    def test_the_bsd_ping_says_reachable_with_0_and_not_reachable_with_2_and_nothing_else(self):
        for rc, want in ((0, {'ip': '192.0.2.1', 'reachable': True, 'latency_ms': 2.35}), (2, {'ip': '192.0.2.1', 'reachable': False}), (68, {}), (71, {}), (1, {})):
            with self.subTest(rc=rc), mock.patch.object(MAC.sys, 'platform', 'darwin'), mock.patch.object(MAC.subprocess, 'run', mac_run(ping=(rc, PING_MAC_OK if rc == 0 else ''))):
                self.assertEqual(MAC.get_network_gateway(), want)

    def test_the_commands_and_the_bounds(self):
        run = mac_run()
        with mock.patch.object(MAC.sys, 'platform', 'darwin'), mock.patch.object(MAC.subprocess, 'run', run):
            MAC.get_network_gateway()
        self.assertEqual([c[0] for c in run.calls], [['/sbin/route', '-n', 'get', 'default'], ['/sbin/ping', '-c', '1', '-t', '2', '192.0.2.1']])
        self.assertTrue(all(c[1]['timeout'] > 0 for c in run.calls))

    def test_when_the_host_cannot_say_nothing_is_sent(self):
        cases = {'no default route': mac_run(route=(1, 'route: writing to routing socket: not in table\n')), 'vpn': mac_run(route=(0, '    gateway: link#14\n')),
                 'route did not run': mac_run(route=FileNotFoundError('route')), 'ping did not run': mac_run(ping=FileNotFoundError('ping')),
                 'ping timed out': mac_run(ping=subprocess.TimeoutExpired('ping', 8))}
        for name, run in cases.items():
            with self.subTest(name), mock.patch.object(MAC.sys, 'platform', 'darwin'), mock.patch.object(MAC.subprocess, 'run', run):
                self.assertEqual(MAC.get_network_gateway(), {})

    def test_off_macos_nothing_runs(self):
        run = mac_run()
        with mock.patch.object(MAC.subprocess, 'run', run):
            self.assertEqual(MAC.get_network_gateway(), {})
            self.assertIsNone(MAC.get_logged_in())
            self.assertEqual(MAC.get_usb_devices(), {})
        self.assertEqual(run.calls, [])


class TestMacSessions(unittest.TestCase):

    def test_the_names_are_the_users_who_has_listed_once_each_and_sorted(self):
        with mock.patch.object(MAC.sys, 'platform', 'darwin'), mock.patch.object(MAC.subprocess, 'run', mac_run()):
            self.assertEqual(MAC.get_logged_in(), ['alice', 'bob'])

    def test_a_mac_at_the_login_window_sends_an_empty_list_and_a_failure_sends_nothing(self):
        with mock.patch.object(MAC.sys, 'platform', 'darwin'), mock.patch.object(MAC.subprocess, 'run', mac_run(who=(0, ''))):
            self.assertEqual(MAC.get_logged_in(), [])
        for name, got in {'failed': (1, ''), 'missing': FileNotFoundError('who'), 'timed out': subprocess.TimeoutExpired('who', 5)}.items():
            with self.subTest(name), mock.patch.object(MAC.sys, 'platform', 'darwin'), mock.patch.object(MAC.subprocess, 'run', mac_run(who=got)):
                self.assertIsNone(MAC.get_logged_in())

    def test_at_most_fifty_names_each_cut_to_sixty_four(self):
        many = ''.join('user%03d    ttys%03d  Nov 28 08:00\n' % (n, n) for n in range(80)) + 'x' * 100 + '    console  Nov 28 08:00\n'
        with mock.patch.object(MAC.sys, 'platform', 'darwin'), mock.patch.object(MAC.subprocess, 'run', mac_run(who=(0, many))):
            got = MAC.get_logged_in()
        self.assertEqual(len(got), MAC.MAX_LOGGED_IN)
        self.assertTrue(all(len(n) <= 64 for n in got))


class TestMacUsb(unittest.TestCase):

    def test_the_devices_of_an_intel_mac(self):
        got = MAC._parse_mac_usb(MAC_USB_INTEL)
        self.assertEqual(got, {'046d:c52b': 'Logitech USB Receiver', '0781:5567': 'SanDisk SanDisk Cruzer Blade', '05ac:024f': 'Example Keyboard'})

    def test_a_hub_and_a_built_in_device_are_not_plug_in_events_but_what_is_behind_a_hub_is(self):
        got = MAC._parse_mac_usb(MAC_USB_INTEL)
        self.assertFalse(any('Hub' in v or 'T2' in v for v in got.values()), got)
        self.assertIn('046d:c52b', got, 'the receiver is behind a hub')

    def test_the_devices_of_apple_silicon_are_read_by_their_hex_ids_and_the_apple_vendor_word_is_not_one(self):
        self.assertEqual(MAC._parse_mac_usb(MAC_USB_ARM), {'1050:0407': 'Yubico YubiKey OTP+FIDO+CCID'})

    def test_ids_are_four_lower_case_hex_digits(self):
        self.assertEqual(MAC._mac_usb_id('0x046d  (Logitech Inc.)'), '046d')
        self.assertEqual(MAC._mac_usb_id('0x5AC'), '05ac')
        self.assertEqual(MAC._mac_usb_id('0xC52B'), 'c52b')
        for bad in ('apple_vendor_id', '', None, 5, '0x', '0xzzzz', '0x12345', 'x046d'):
            self.assertEqual(MAC._mac_usb_id(bad), '', repr(bad))

    def test_text_that_is_not_the_tree_is_no_answer(self):
        for text in (None, '', 'not json', '[]', '{}', json.dumps({'SPUSBDataType': 'x'}), json.dumps({'SPUSBDataType': []}), json.dumps({'SPUSBDataType': [1, 'x', None]}), 'x' * 2000001):
            self.assertEqual(MAC._parse_mac_usb(text), {}, repr(text)[:40])

    def test_the_walk_is_bounded_in_depth_in_nodes_and_in_what_it_sends(self):
        deep = {'_name': 'leaf', 'vendor_id': '0x0001', 'product_id': '0x0001'}
        for n in range(30):
            deep = {'_name': 'Level %d' % n, '_items': [deep]}
        self.assertEqual(MAC._parse_mac_usb(json.dumps({'SPUSBDataType': [deep]})), {}, 'deeper than the tree of any Mac')
        wide = {'_name': 'Bus', '_items': [{'_name': 'Device %d' % n, 'vendor_id': '0x%04x' % (n + 1), 'product_id': '0x0001'} for n in range(900)]}
        got = MAC._parse_mac_usb(json.dumps({'SPUSBDataType': [wide]}))
        self.assertEqual(len(got), MAC.MAX_USB_SENT)
        self.assertEqual(list(got), sorted(got))

    def test_the_label_is_text_without_control_characters(self):
        row = {'_name': 'Bad\x1b[31m name', 'manufacturer': 'Maker\x00', 'vendor_id': '0x046d', 'product_id': '0xc52b'}
        label = MAC._parse_mac_usb(json.dumps({'SPUSBDataType': [row]}))['046d:c52b']
        self.assertTrue(all(c >= ' ' and c != '\x7f' for c in label))
        self.assertEqual(MAC._parse_mac_usb(json.dumps({'SPUSBDataType': [{'vendor_id': '0x046d', 'product_id': '0xc52b'}]})), {'046d:c52b': 'unknown device'})

    def test_the_runner(self):
        run = mac_run()
        with mock.patch.object(MAC.sys, 'platform', 'darwin'), mock.patch.object(MAC.subprocess, 'run', run):
            self.assertEqual(len(MAC.get_usb_devices()), 3)
        self.assertEqual(run.calls[0][0], ['/usr/sbin/system_profiler', 'SPUSBDataType', '-json'])
        for name, got in {'failed': (1, MAC_USB_INTEL), 'missing': FileNotFoundError('x'), 'timed out': subprocess.TimeoutExpired('x', 30), 'garbage': (0, 'x')}.items():
            with self.subTest(name), mock.patch.object(MAC.sys, 'platform', 'darwin'), mock.patch.object(MAC.subprocess, 'run', mac_run(system_profiler=got)):
                self.assertEqual(MAC.get_usb_devices(), {})


# ── what each agent puts in its system information ─────────────────────────────────────────────────────────────────────────────────

class TestTheSysinfo(unittest.TestCase):

    def test_windows_carries_the_four_keys_that_were_answered_and_none_that_were_not(self):
        with mock.patch.multiple(WIN, get_network_gateway=lambda: {'ip': '192.0.2.1', 'reachable': True}, get_logged_in=lambda: ['alice'], get_clock_status=lambda: {'synced': True},
                                 get_usb_devices=lambda: {'046d:c52b': 'USB Receiver'}):
            info = WIN.collect_sysinfo()
        self.assertEqual((info['gateway'], info['logged_in'], info['clock'], info['usb']), ({'ip': '192.0.2.1', 'reachable': True}, ['alice'], {'synced': True}, {'046d:c52b': 'USB Receiver'}))
        with mock.patch.multiple(WIN, get_network_gateway=lambda: {}, get_logged_in=lambda: None, get_clock_status=lambda: {}, get_usb_devices=lambda: {}):
            info = WIN.collect_sysinfo()
        for key in ('gateway', 'logged_in', 'clock', 'usb'):
            self.assertNotIn(key, info)
        with mock.patch.multiple(WIN, get_network_gateway=mock.Mock(side_effect=RuntimeError('boom')), get_logged_in=mock.Mock(side_effect=RuntimeError('boom')),
                                 get_clock_status=mock.Mock(side_effect=RuntimeError('boom')), get_usb_devices=mock.Mock(side_effect=RuntimeError('boom'))):
            info = WIN.collect_sysinfo()
        self.assertIn('platform', info, 'a probe that raises never takes the rest of the report with it')

    def test_macos_carries_its_three_and_never_a_clock(self):
        with mock.patch.multiple(MAC, get_network_gateway=lambda: {'ip': '192.0.2.1', 'reachable': False}, get_logged_in=lambda: [], get_usb_devices=lambda: {'046d:c52b': 'USB Receiver'}):
            info = MAC.collect_sysinfo()
        self.assertEqual((info['gateway'], info['logged_in'], info['usb']), ({'ip': '192.0.2.1', 'reachable': False}, [], {'046d:c52b': 'USB Receiver'}), 'an empty list of sessions is an answer')
        self.assertNotIn('clock', info)
        with mock.patch.multiple(MAC, get_network_gateway=lambda: {}, get_logged_in=lambda: None, get_usb_devices=lambda: {}):
            info = MAC.collect_sysinfo()
        for key in ('gateway', 'logged_in', 'usb', 'clock'):
            self.assertNotIn(key, info)
        self.assertFalse(hasattr(MAC, 'get_clock_status'), 'the reason is in the comment above the block: there is no read-only answer on macOS')

    def test_the_collectors_are_written_after_the_dict_they_fill_is_built(self):
        """A collector placed before `info = {...}` raises UnboundLocalError inside its try and the key is silently never sent (the v6.1.2 class)."""
        import ast
        for path, keys in (('remotepower-agent-win.py', ('gateway', 'logged_in', 'clock', 'usb')), ('remotepower-agent-mac.py', ('gateway', 'logged_in', 'usb'))):
            tree = ast.parse((_ROOT / 'client' / path).read_text(encoding='utf-8'))
            fn = next(n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == 'collect_sysinfo')
            built = min(n.lineno for n in ast.walk(fn) if isinstance(n, ast.Assign) and any(isinstance(t, ast.Name) and t.id == 'info' for t in n.targets))
            for key in keys:
                stores = [n.lineno for n in ast.walk(fn) if isinstance(n, ast.Assign) and any(isinstance(t, ast.Subscript) and isinstance(t.value, ast.Name) and t.value.id == 'info'
                                                                                              and isinstance(t.slice, ast.Constant) and t.slice.value == key for t in n.targets)]
                self.assertTrue(stores, f'{path}: {key} is stored into info')
                self.assertTrue(all(s > built for s in stores), f'{path}: {key} is stored before info is built')

    def test_the_two_agents_name_the_same_signals_as_the_linux_agent(self):
        linux = (_ROOT / 'client' / 'remotepower-agent.py').read_text(encoding='utf-8')
        for key in ('gateway', 'logged_in', 'clock', 'usb'):
            self.assertIn("'%s'" % key, linux, key)


# ── the server reads what the agents send ───────────────────────────────────────────────────────────────────────────────────────────

class TestTheServerStoresWhatTheAgentsBuild(unittest.TestCase):
    """The real heartbeat handler over the report an agent builds from the samples above: the key that was sent is the key that is stored, in the shape the consumers read."""

    TOKEN = 'a' * 64

    @classmethod
    def setUpClass(cls):
        from test_ip_intel import _fresh_api
        cls.api = _fresh_api()
        import win_host_support as S
        cls.S = S

    def beat(self, dev, os_text, sysinfo):
        now = int(time.time())
        self.api.save(self.api.DEVICES_FILE, {dev: {'name': dev + '-host', 'hostname': dev + '-host', 'os': os_text, 'token': self.TOKEN, 'last_seen': now, 'enrolled': now, 'tags': [], 'group': '',
                                                    'sysinfo': {}, 'agentless': False}})
        self.api._LOAD_CACHE.clear()
        status, body = self.S.beat(self.api, dev, self.TOKEN, sysinfo)
        self.assertEqual(status, 200, body)
        self.api._LOAD_CACHE.clear()
        return self.api.load(self.api.DEVICES_FILE)[dev].get('sysinfo') or {}

    def test_a_windows_report_is_stored_with_its_four_keys(self):
        with mock.patch.object(WIN.sys, 'platform', 'win32'), mock.patch.object(WIN.subprocess, 'run', win_run()), \
                mock.patch.object(WIN, '_run_probe_ps', lambda script, timeout: USB_PS_OUT):
            info = WIN.collect_sysinfo()
        for key in ('gateway', 'logged_in', 'clock', 'usb'):
            self.assertIn(key, info, key)
        stored = self.beat('wk1', 'Windows 11 Pro', info)
        self.assertEqual((stored['gateway']['ip'], stored['gateway']['reachable'], stored['gateway']['latency_ms']), ('192.0.2.1', True, 2.0))
        self.assertEqual(stored['logged_in'], ['alice', 'bob', 'carol'])
        self.assertEqual((stored['clock']['synced'], stored['clock']['skewed']), (True, False))
        self.assertEqual(stored['usb'], {'046d:c52b': 'USB Receiver', '0781:5567': 'USB Mass Storage Device', '1d6b:0002': 'unknown device'})

    def test_a_clock_that_is_not_synchronised_is_a_skewed_clock_for_the_server(self):
        with mock.patch.object(WIN.sys, 'platform', 'win32'), mock.patch.object(WIN.subprocess, 'run', win_run(w32tm=(0, W32TM_UNSYNCED))):
            info = WIN.collect_sysinfo()
        stored = self.beat('wk2', 'Windows 11 Pro', info)
        self.assertEqual((stored['clock']['synced'], stored['clock']['skewed']), (False, True))

    def test_a_mac_report_is_stored_with_its_three_keys_and_no_clock(self):
        with mock.patch.object(MAC.sys, 'platform', 'darwin'), mock.patch.object(MAC.subprocess, 'run', mac_run()):
            info = MAC.collect_sysinfo()
        stored = self.beat('mac1', 'macOS 15.1', info)
        self.assertEqual((stored['gateway']['ip'], stored['gateway']['reachable']), ('192.0.2.1', True))
        self.assertEqual(stored['logged_in'], ['alice', 'bob'])
        self.assertEqual(sorted(stored['usb']), ['046d:c52b', '05ac:024f', '0781:5567'])
        self.assertNotIn('clock', stored)

    def test_the_backend_under_test_is_the_one_asked_for(self):
        self.assertEqual(self.api._storage_backend(), os.environ.get('RP_STORAGE_BACKEND') or 'json')


if __name__ == '__main__':
    unittest.main()
