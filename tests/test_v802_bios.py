#!/usr/bin/env python3
"""8.0.2 (G15b): the BIOS of a host, read by the three agents, kept with its hardware and asked about in the Data Explorer.

The `hardware` entity of the Data Explorer had no BIOS field because no agent reported one, so "which hosts have a BIOS older than three years" could not be asked. The Linux agent now reads
the three strings the kernel publishes from the DMI tables (`/sys/class/dmi/id/bios_vendor`, `bios_version`, `bios_date`: world-readable, so neither root nor dmidecode is needed), the Windows
agent reads the SMBIOS strings Windows keeps in its registry (WMI hands a release date over as a moment in the local time zone), and a Mac, which sent no hardware report at all, sends its model, serial number and the version of its
firmware from system_profiler (a Mac has no release date). The server cleans the report (`bios_info.clean`: a date is stored as YYYY-MM-DD whatever way the host wrote it, SMBIOS writes
mm/dd/yyyy), the Hardware tab of the host shows a `bios` line, the Data Explorer has `bios_vendor`, `bios_version`, `bios_date` and `bios_age_days`, and fleet knowledge names the vendor,
version and release date.

Nothing here runs on a Mac or on Windows: the agents' own functions run on the text a real tool prints, the PowerShell text runs under PowerShell where there is one with stand-ins for the
WMI classes, the payload goes through the real heartbeat handler and the entity is asked through the real dispatcher. The planted faults are in `<scratchpad>/spec_g15b.py`.
"""
import calendar
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

_TMP = []


def _tmp(prefix):
    d = tempfile.mkdtemp(prefix=prefix)
    _TMP.append(d)
    return d


_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
_CGI = _ROOT / "server" / "cgi-bin"
for _p in (str(_CGI), str(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)
os.environ.setdefault("RP_DATA_DIR", _tmp("rp-bios-"))

import bios_info as BI  # noqa: E402
import rag_index  # noqa: E402
import srcpin  # noqa: E402
import win_host_support as S  # noqa: E402
from request_harness import RequestCase  # noqa: E402

import api  # noqa: E402

linux = S.load_agent("rp_bios_linux", _ROOT / "client" / "remotepower-agent.py")
windows = S.load_agent("rp_bios_win", _ROOT / "client" / "remotepower-agent-win.py")
mac = S.load_agent("rp_bios_mac", _ROOT / "client" / "remotepower-agent-mac.py")



def setUpModule():
    import api_guard

    api_guard.save(__name__)


def tearDownModule():
    import api_guard

    api_guard.restore(__name__)
    for d in _TMP:
        if os.environ.get("RP_DATA_DIR") != d:
            shutil.rmtree(d, ignore_errors=True)


def day(text):
    return calendar.timegm(time.strptime(text, "%Y-%m-%d"))


# ── the module ──────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestTheDate(unittest.TestCase):
    def test_the_forms_a_bios_writes_a_date_in(self):
        for text, want in (("03/05/2024", "2024-03-05"), ("3/5/2024", "2024-03-05"), ("12/31/1999", "1999-12-31"), ("2024-03-05", "2024-03-05"), ("20240305", "2024-03-05"), (" 03/05/2024 ", "2024-03-05"),
                           ("03/05/24", "2024-03-05"), ("12/31/99", "1999-12-31"), ("01/01/81", "1981-01-01"), ("02/29/2024", "2024-02-29"), ("06/15/79", "2079-06-15"),
                           ("07/08/2021", "2021-07-08")):
            self.assertEqual(BI.parse_date(text), want, text)

    def test_the_month_comes_first(self):
        self.assertEqual(BI.parse_date("04/05/2024"), "2024-04-05", "SMBIOS: mm/dd/yyyy, so 4 May is not what this says")
        self.assertEqual(BI.parse_date("13/05/2024"), "", "there is no month 13: it is not read as day-first")

    def test_what_is_not_a_date_is_not_one(self):
        bad = [None, 5, 2024, [], {}, "", "x", "03/05", "03-05-2024", "2024/03/05", "03.05.2024", "13/40/2024", "02/30/2024", "02/29/2023", "00/10/2024", "12/00/2024", "12/32/2024", "2024-13-01", "2024-02-30",
               "2024-3-5", "1980-01-01", "1970-01-01", "00/00/00", "03/05/2124", "21240305", "0000-00-00", "03/05/2024 10:00", "2024-03-05T10:00:00", "٠٣/٠٥/٢٠٢٤", "０３/０５/２０２４", "03/05/²024", "March 5, 2024",
               "13/1/00", "03/05/024", "03/05/202", "03/05/20245", "3/5/", "/5/2024", "03//2024"]
        for text in bad:
            self.assertEqual(BI.parse_date(text), "", repr(text))

    def test_the_years_that_are_allowed(self):
        self.assertEqual(BI.parse_date("01/01/1981"), "1981-01-01")
        self.assertEqual(BI.parse_date("12/31/2100"), "2100-12-31")
        self.assertEqual(BI.parse_date("12/31/1980"), "")
        self.assertEqual(BI.parse_date("01/01/2101"), "")

    def test_the_age_in_days(self):
        self.assertEqual(BI.age_days("2024-03-05", day("2024-03-05")), 0)
        self.assertEqual(BI.age_days("2024-03-05", day("2024-03-06") + 3600), 1)
        self.assertEqual(BI.age_days("2021-07-08", day("2026-11-26")), 1967)
        self.assertEqual(BI.age_days("2030-01-01", day("2026-11-26")), 0, "a date in the future is not a negative age")
        for bad in (None, "", "x", "03/05/2024", "2024-3-5", 5, [], "20240305"):
            self.assertIsNone(BI.age_days(bad, day("2026-11-26")), repr(bad))

    def test_a_caller_that_was_not_given_the_time_gets_the_real_one(self):
        self.assertGreater(BI.age_days("2020-01-01", 0), 2000)
        self.assertGreater(BI.age_days("2020-01-01"), 2000)
        self.assertGreater(BI.age_days("2020-01-01", None), 2000)


class TestCleaning(unittest.TestCase):
    def test_a_report_is_kept_with_a_date_that_is_an_iso_date(self):
        self.assertEqual(BI.clean({"vendor": "Dell Inc.", "version": "2.12.2", "date": "07/08/2021"}), {"vendor": "Dell Inc.", "version": "2.12.2", "date": "2021-07-08"})

    def test_each_of_the_three_is_optional_and_a_report_with_none_is_no_report(self):
        self.assertEqual(BI.clean({"version": "1.0"}), {"version": "1.0"})
        self.assertEqual(BI.clean({"vendor": "Apple Inc.", "version": "10151.101.3"}), {"vendor": "Apple Inc.", "version": "10151.101.3"})
        self.assertEqual(BI.clean({"date": "2021-07-08"}), {"date": "2021-07-08"})
        for raw in (None, 5, "x", [], {}, {"vendor": "", "version": "  ", "date": "nonsense"}, {"vendor": None, "version": 5, "date": 20240305}, {"other": "x"}):
            self.assertIsNone(BI.clean(raw), repr(raw))

    def test_a_date_that_is_not_one_leaves_the_other_two(self):
        self.assertEqual(BI.clean({"vendor": "V", "version": "1", "date": "13/40/2024"}), {"vendor": "V", "version": "1"})

    def test_text_is_one_line_and_cut(self):
        got = BI.clean({"vendor": "a\x00\nb‮c" * 100, "version": "v" * 500})
        self.assertEqual((len(got["vendor"]), len(got["version"])), (BI.MAX_TEXT, BI.MAX_TEXT))
        self.assertNotRegex(got["vendor"], r"[\x00-\x1f‮]")

    def test_other_keys_are_not_kept(self):
        self.assertEqual(set(BI.clean({"vendor": "V", "version": "1", "date": "2024-03-05", "serial": "S", "x": "y"})), {"vendor", "version", "date"})


# ── the agents ──────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestTheLinuxAgentReadsSysfs(unittest.TestCase):
    def setUp(self):
        self.root = Path(_tmp("rp-bios-sysfs-"))
        self.dmi = self.root / "sys" / "class" / "dmi" / "id"
        self.dmi.mkdir(parents=True)
        for p in (mock.patch.object(linux, "host_path", lambda path: str(self.root) + path), mock.patch.object(linux, "_which", lambda prog, _c={}: None)):
            p.start()
            self.addCleanup(p.stop)

    def write(self, **files):
        for name, text in files.items():
            (self.dmi / name).write_text(text)

    def test_the_three_strings_of_a_host(self):
        self.write(bios_vendor="Dell Inc.\n", bios_version="2.12.2\n", bios_date="07/08/2021\n")
        self.assertEqual(linux.get_hardware_inventory()["bios"], {"vendor": "Dell Inc.", "version": "2.12.2", "date": "07/08/2021"}, "the agent sends what the kernel says; the server reads the date")

    def test_it_does_not_need_dmidecode(self):
        self.write(bios_version="1.0\n")
        self.assertEqual(linux.get_hardware_inventory(), {"bios": {"version": "1.0"}})

    def test_each_string_is_cut_and_a_missing_one_is_left_out(self):
        self.write(bios_vendor="V" * 500, bios_date="  \n")
        self.assertEqual(linux.get_hardware_inventory(), {"bios": {"vendor": "V" * 64}})

    def test_a_host_with_no_dmi_sends_no_bios(self):
        self.assertEqual(linux.get_hardware_inventory(), {})
        shutil.rmtree(self.dmi)
        self.assertEqual(linux.get_hardware_inventory(), {})

    def test_the_read_goes_through_the_host_path(self):
        src = (_ROOT / "client" / "remotepower-agent.py").read_text(encoding="utf-8")
        body = srcpin.py_function(src, "get_hardware_inventory")
        self.assertIn("_safe_read('/sys/class/dmi/id/' + fname, 128)", body, "_safe_read maps the path to the host's in a container")
        self.assertIn("bios_vendor", body)
        self.assertIn("hw['bios'] = bios", body)

    def test_the_linux_copies_are_the_same_file(self):
        self.assertEqual((_ROOT / "client" / "remotepower-agent").read_bytes(), (_ROOT / "client" / "remotepower-agent.py").read_bytes())


BIOS_KEY = "HARDWARE\\DESCRIPTION\\System\\BIOS"
SZ, MULTI_SZ = S.SZ, 7


def bios_tree(**values):
    return {BIOS_KEY: {k: (v, MULTI_SZ if isinstance(v, list) else SZ) for k, v in values.items()}}


def read_bios(tree):
    fake = S.FakeWinreg(tree)
    with mock.patch.dict(sys.modules, {"winreg": fake}):
        return windows.get_bios(), fake


class TestTheWindowsAgent(unittest.TestCase):
    def test_the_three_strings_windows_keeps(self):
        got, fake = read_bios(bios_tree(BIOSVendor="Dell Inc.", BIOSVersion="2.12.2", BIOSReleaseDate="07/08/2021"))
        self.assertEqual(got, {"vendor": "Dell Inc.", "version": "2.12.2", "date": "07/08/2021"}, "the text SMBIOS has: the server reads the date")
        self.assertEqual(fake.leaked, [], "the key was closed")
        self.assertFalse(fake.wrote)
        self.assertEqual(fake.reached_for, [])

    def test_a_date_is_a_day_and_is_not_moved_by_a_time_zone(self):
        src = (_ROOT / "client" / "remotepower-agent-win.py").read_text(encoding="utf-8")
        self.assertNotIn("bios_date", src, "the release date is not asked of WMI, which turns it into a moment in the local time zone")
        self.assertNotIn("ReleaseDate", windows._HWINV_PS)
        self.assertIn("BIOSReleaseDate", src)

    def test_a_value_that_is_a_list_is_read_as_its_first_line_with_text(self):
        got, _ = read_bios(bios_tree(BIOSVendor="V", BIOSVersion=["", "  ", "N1CET87W (1.60 )", "second"], BIOSReleaseDate=["03/05/2024"]))
        self.assertEqual(got, {"vendor": "V", "version": "N1CET87W (1.60 )", "date": "03/05/2024"})
        got, _ = read_bios(bios_tree(BIOSVersion=["", None, 5, ["x"]]))
        self.assertEqual(got, {})

    def test_a_part_the_host_does_not_have_is_left_out_and_a_value_that_is_not_text_is_nothing(self):
        self.assertEqual(read_bios(bios_tree(BIOSVersion="1.0"))[0], {"version": "1.0"})
        tree = bios_tree(BIOSVendor="V")
        tree[BIOS_KEY]["biosversion"] = (5, S.DWORD)
        tree[BIOS_KEY]["biosreleasedate"] = (b"x", 3)
        self.assertEqual(read_bios(tree)[0], {"vendor": "V"})

    def test_text_is_stripped_and_cut(self):
        got, _ = read_bios(bios_tree(BIOSVendor="  V  ", BIOSVersion="v" * 500, BIOSReleaseDate=" 03/05/2024 "))
        self.assertEqual(got, {"vendor": "V", "version": "v" * 64, "date": "03/05/2024"})

    def test_a_host_with_no_such_key_or_no_registry_says_nothing(self):
        self.assertEqual(read_bios({"SOFTWARE\\Other": {"x": ("1", SZ)}})[0], {})
        with mock.patch.dict(sys.modules, {"winreg": None}):
            self.assertEqual(windows.get_bios(), {})

        class Denied(S.FakeWinreg):
            def OpenKey(self, key, sub_key, reserved=0, access=0x20019):  # noqa: N802
                raise PermissionError(5, "Access is denied")

        with mock.patch.dict(sys.modules, {"winreg": Denied(bios_tree(BIOSVersion="1.0"))}):
            self.assertEqual(windows.get_bios(), {})

    def test_the_hardware_report_carries_it_whether_or_not_wmi_answers(self):
        ok = subprocess.CompletedProcess([], 0, json.dumps({"manufacturer": "Dell Inc.", "product": "R740", "serial": "S1", "memory": []}), "")
        for run in (lambda *a, **k: ok, lambda *a, **k: subprocess.CompletedProcess([], 1, "", "boom"), mock.Mock(side_effect=OSError("no powershell"))):
            with mock.patch.object(windows.sys, "platform", "win32"), mock.patch.object(windows.subprocess, "run", run), mock.patch.object(windows, "_powershell_bin", lambda: "powershell"), \
                    mock.patch.dict(sys.modules, {"winreg": S.FakeWinreg(bios_tree(BIOSVendor="V", BIOSVersion="1.0", BIOSReleaseDate="07/08/2021"))}):
                got = windows.get_hardware_inventory()
            self.assertEqual(got["bios"], {"vendor": "V", "version": "1.0", "date": "07/08/2021"})
        self.assertEqual(got.get("system"), None, "the last of the three: WMI did not answer")

    def test_a_host_with_a_bios_that_cannot_be_read_still_sends_the_rest(self):
        ok = subprocess.CompletedProcess([], 0, json.dumps({"manufacturer": "Dell Inc.", "product": "R740", "serial": "S1", "memory": []}), "")
        with mock.patch.object(windows.sys, "platform", "win32"), mock.patch.object(windows.subprocess, "run", lambda *a, **k: ok), mock.patch.object(windows, "_powershell_bin", lambda: "powershell"), \
                mock.patch.object(windows, "get_bios", mock.Mock(side_effect=RuntimeError("boom"))):
            self.assertEqual(windows.get_hardware_inventory(), {"system": {"manufacturer": "Dell Inc.", "product": "R740", "serial": "S1"}})

    def test_off_windows_there_is_no_report(self):
        self.assertEqual(windows.get_hardware_inventory(), {})


MAC_JSON = json.dumps({"SPHardwareDataType": [{"_name": "hardware_overview", "boot_rom_version": "10151.101.3", "chip_type": "Apple M2", "machine_model": "Mac14,2", "machine_name": "MacBook Air",
                                               "model_number": "MLY33LL/A", "os_loader_version": "10151.101.3", "physical_memory": "16 GB", "platform_UUID": "AAAA", "serial_number": "C02XYZ123"}]})


class TestTheMacAgent(unittest.TestCase):
    def test_what_system_profiler_prints_is_read(self):
        self.assertEqual(mac._parse_mac_hardware(MAC_JSON), {"system": {"manufacturer": "Apple Inc.", "product": "MacBook Air (Mac14,2)", "serial": "C02XYZ123"},
                                                              "bios": {"vendor": "Apple Inc.", "version": "10151.101.3"}})

    def test_an_intel_mac_names_its_boot_rom_and_a_newer_one_its_system_firmware(self):
        for key in ("boot_rom_version", "system_firmware_version"):
            row = {"machine_name": "iMac", "machine_model": "iMac20,1", key: "1554.140.20.0.0"}
            self.assertEqual(mac._parse_mac_hardware(json.dumps({"SPHardwareDataType": [row]}))["bios"]["version"], "1554.140.20.0.0", key)

    def test_a_mac_with_no_firmware_version_or_serial_has_the_rest(self):
        got = mac._parse_mac_hardware(json.dumps({"SPHardwareDataType": [{"machine_name": "Mac mini"}]}))
        self.assertEqual(got, {"system": {"manufacturer": "Apple Inc.", "product": "Mac mini"}})

    def test_text_is_cut_and_a_value_that_is_not_text_is_nothing(self):
        got = mac._parse_mac_hardware(json.dumps({"SPHardwareDataType": [{"machine_name": "n" * 500, "machine_model": 5, "serial_number": ["x"], "boot_rom_version": {"a": 1}}]}))
        self.assertEqual(got, {"system": {"manufacturer": "Apple Inc.", "product": "n" * 64}}, "a name is cut at 64 characters before it is put with the model")

    def test_text_that_is_not_the_answer_is_no_answer(self):
        for text in (None, 5, b"x", "", "not json", "[]", "{}", json.dumps({"SPHardwareDataType": []}), json.dumps({"SPHardwareDataType": "x"}), json.dumps({"SPHardwareDataType": [5]}),
                     json.dumps({"SPHardwareDataType": [[1]]}), "x" * 1000001):
            self.assertEqual(mac._parse_mac_hardware(text), {}, repr(text)[:60])

    def test_an_answer_that_is_valid_but_far_too_long_is_no_answer(self):
        big = json.dumps({"SPHardwareDataType": [{"machine_name": "n", "padding": "x" * 1000001}]})
        self.assertEqual(mac._parse_mac_hardware(big), {})
        small = json.dumps({"SPHardwareDataType": [{"machine_name": "n", "padding": "x" * 1000}]})
        self.assertEqual(mac._parse_mac_hardware(small), {"system": {"manufacturer": "Apple Inc.", "product": "n"}})

    def test_the_command_and_the_ways_it_fails(self):
        ran = []

        def ok(argv, **kw):
            ran.append((argv, kw))
            return subprocess.CompletedProcess(argv, 0, MAC_JSON, "")

        with mock.patch.object(mac.subprocess, "run", ok):
            self.assertEqual(mac.get_hardware_inventory()["bios"]["version"], "10151.101.3")
        self.assertEqual(ran[0][0], ["/usr/sbin/system_profiler", "SPHardwareDataType", "-json"])
        self.assertEqual(ran[0][1]["timeout"], 30)
        with mock.patch.object(mac.subprocess, "run", lambda argv, **kw: subprocess.CompletedProcess(argv, 1, MAC_JSON, "")):
            self.assertEqual(mac.get_hardware_inventory(), {})
        for exc in (OSError("gone"), subprocess.TimeoutExpired(["x"], 30)):
            with mock.patch.object(mac.subprocess, "run", mock.Mock(side_effect=exc)):
                self.assertEqual(mac.get_hardware_inventory(), {})

    def test_the_heartbeat_carries_it_on_the_cadence_of_the_system_information(self):
        calls = []
        with mock.patch.object(mac, "get_hardware_inventory", lambda: calls.append(1) or {"system": {"manufacturer": "Apple Inc."}}), \
                mock.patch.object(mac, "collect_sysinfo", lambda: {"hostname": "m"}), mock.patch.object(mac, "get_local_ip", lambda: "10.0.0.2"), mock.patch.object(mac, "get_os_info", lambda: "macOS"), \
                mock.patch.object(mac, "self_sha256", lambda: "x"):
            seen = {n: ("hardware" in mac.build_heartbeat({"device_id": "d", "token": "t"}, n)) for n in (1, 2, 11, 12, 13, 24)}
        self.assertEqual(seen, {1: True, 2: False, 11: False, 12: True, 13: False, 24: True})
        self.assertEqual(len(calls), 3)

    def test_a_probe_that_raises_does_not_stop_the_heartbeat(self):
        def boom():
            raise RuntimeError("boom")

        with mock.patch.object(mac, "get_hardware_inventory", boom), mock.patch.object(mac, "collect_sysinfo", lambda: {"hostname": "m"}), mock.patch.object(mac, "get_local_ip", lambda: "10.0.0.2"), \
                mock.patch.object(mac, "get_os_info", lambda: "macOS"), mock.patch.object(mac, "self_sha256", lambda: "x"):
            payload = mac.build_heartbeat({"device_id": "d", "token": "t"}, 1)
        self.assertNotIn("hardware", payload)
        self.assertIn("sysinfo", payload)

    def test_an_empty_answer_sends_nothing(self):
        with mock.patch.object(mac, "get_hardware_inventory", lambda: {}), mock.patch.object(mac, "collect_sysinfo", lambda: {"hostname": "m"}), mock.patch.object(mac, "get_local_ip", lambda: "10.0.0.2"), \
                mock.patch.object(mac, "get_os_info", lambda: "macOS"), mock.patch.object(mac, "self_sha256", lambda: "x"):
            self.assertNotIn("hardware", mac.build_heartbeat({"device_id": "d", "token": "t"}, 1))


# ── the server ──────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestTheHeartbeat(unittest.TestCase):
    TOKEN = "token-bios"

    def setUp(self):
        api.save(api.DEVICES_FILE, {"hx": {"name": "bios-host", "hostname": "bios-host", "os": "Ubuntu 24.04", "token": self.TOKEN, "last_seen": int(time.time()), "enrolled": int(time.time()),
                                           "tags": [], "group": "", "sysinfo": {}, "agentless": False}})
        api._LOAD_CACHE.clear()
        self.addCleanup(lambda: (api.save(api.DEVICES_FILE, {}), api._LOAD_CACHE.clear()))

    def stored(self):
        api._LOAD_CACHE.clear()
        return api.load(api.HARDWARE_FILE).get("hx", {}).get("hardware", {})

    def beat(self, hardware):
        status, body = S.beat(api, "hx", self.TOKEN, {"hostname": "bios-host"}, hardware=hardware)
        self.assertEqual(status, 200, body)

    def test_the_bios_is_stored_cleaned_with_the_date_as_an_iso_date(self):
        self.beat({"system": {"manufacturer": "Dell Inc.", "product": "R740", "serial": "S1"}, "bios": {"vendor": "Dell Inc.", "version": "2.12.2", "date": "07/08/2021", "serial": "x"}})
        self.assertEqual(self.stored()["bios"], {"vendor": "Dell Inc.", "version": "2.12.2", "date": "2021-07-08"})
        self.assertEqual(self.stored()["system"]["serial"], "S1")

    def test_a_report_without_a_bios_has_none_and_a_bios_that_is_not_one_is_not_kept(self):
        self.beat({"system": {"manufacturer": "Dell Inc."}})
        self.assertNotIn("bios", self.stored())
        for raw in ("x", 5, [1], {}, {"vendor": "", "date": "junk"}, None):
            self.beat({"system": {"manufacturer": "Dell Inc."}, "bios": raw})
            self.assertNotIn("bios", self.stored(), repr(raw))

    def test_what_a_host_makes_up_is_cleaned(self):
        self.beat({"bios": {"vendor": "<script>alert(1)</script>" * 20, "version": "v" * 9999, "date": "2024-02-30", "extra": "y" * 99999}})
        got = self.stored()["bios"]
        self.assertEqual(set(got), {"vendor", "version"})
        self.assertEqual((len(got["vendor"]), len(got["version"])), (64, 64))

    def test_the_hardware_of_the_drawer_carries_it(self):
        self.beat({"bios": {"version": "1.2", "date": "2024-03-05"}})
        status, body = S.call(api, api.handle_device_hardware, "hx", role="viewer")
        self.assertEqual(status, 200, body)
        self.assertEqual(body["hardware"]["bios"], {"version": "1.2", "date": "2024-03-05"})


class TestTheCorpusKnowsIt(unittest.TestCase):
    def test_the_vendor_the_version_and_the_release_date_are_in_the_inventory_lines(self):
        lines = rag_index.hardware_inventory_lines({"system": {"manufacturer": "Dell Inc.", "product": "R740", "serial": "SECRET-1"}, "bios": {"vendor": "Dell Inc.", "version": "2.12.2", "date": "2021-07-08"}})
        self.assertIn("BIOS: Dell Inc. 2.12.2 (released 2021-07-08)", lines)
        self.assertNotIn("SECRET", " ".join(lines))

    def test_each_part_is_optional_and_the_line_never_says_an_age(self):
        self.assertEqual(rag_index.hardware_inventory_lines({"bios": {"version": "1.2"}}), ["BIOS: 1.2"])
        self.assertEqual(rag_index.hardware_inventory_lines({"bios": {"date": "2021-07-08"}}), ["BIOS: (released 2021-07-08)"])
        self.assertEqual(rag_index.hardware_inventory_lines({"bios": {"vendor": "Apple Inc.", "version": "10151.101.3"}}), ["BIOS: Apple Inc. 10151.101.3"])
        for junk in ("x", 5, [1], {}, {"vendor": "", "version": None}, None):
            self.assertEqual(rag_index.hardware_inventory_lines({"bios": junk}), [], repr(junk))
        for line in rag_index.hardware_inventory_lines({"bios": {"date": "2021-07-08"}}):
            self.assertNotIn("day", line)


class TestTheEntity(RequestCase):
    FIELDS = ["device_id", "device_name", "group", "site", "os", "monitored", "vendor", "model", "serial", "chassis", "bios_vendor", "bios_version", "bios_date", "bios_age_days", "cpu_model", "cpu_count",
              "mem_total_mb", "memory_modules", "memory_installed_mb", "memory_type", "memory_speed", "disk_total_gb", "disk_count", "disk_models", "raid_arrays", "gpu_count", "gpu_models", "reported_at"]

    def setUp(self):
        super().setUp()
        now = int(time.time())
        self.devices = {k: {"name": k, "group": g, "os": "Ubuntu 24.04", "monitored": True, "last_seen": now, "sysinfo": {}, **({"tenant": t} if t else {})}
                        for k, g, t in (("old01", "prod", "acme"), ("new01", "dev", "acme"), ("mac01", "dev", "acme"), ("none01", "dev", "acme"), ("g01", "prod", "globex"))}
        self.put(self.devices)
        for dev_id, bios in (("old01", {"vendor": "Dell Inc.", "version": "2.12.2", "date": "2018-07-08"}), ("new01", {"vendor": "American Megatrends", "version": "3.1", "date": "2025-10-01"}),
                             ("mac01", {"vendor": "Apple Inc.", "version": "10151.101.3"}), ("g01", {"vendor": "Dell Inc.", "version": "9.9", "date": "2010-01-01"})):
            self.api._entity_write_one(self.api.HARDWARE_FILE, dev_id, {"hardware": {"system": {"manufacturer": "X"}, "bios": bios}, "ts": now})
        self.api._entity_write_one(self.api.HARDWARE_FILE, "none01", {"hardware": {"system": {"manufacturer": "X"}}, "ts": now})
        self.api._LOAD_CACHE.clear()

    def rows(self, where=None, token="k", **kw):
        body = {"entity": "hardware", "limit": 2000}
        if where:
            body["where"] = where
        body.update(kw)
        status, out = self.request("/api/query", "POST", token=token, body=body)
        self.assertEqual(status, 200, out)
        return out["rows"]

    def names(self, where=None, token="k"):
        return sorted(r["device_name"] for r in self.rows(where, token))

    def test_the_fields_are_the_ones_of_the_registry_and_include_the_bios(self):
        status, out = self.request("/api/query/fields")
        self.assertEqual(status, 200, out)
        self.assertEqual(sorted(out["entities"]["hardware"]), sorted(self.FIELDS))
        self.assertEqual(sorted(self.api._QE_HARDWARE_FIELDS), sorted(self.FIELDS))

    def test_the_population_is_not_empty(self):
        self.assertEqual(self.names(), ["g01", "mac01", "new01", "none01", "old01"])

    def test_a_row_carries_what_the_host_reported(self):
        rows = {r["device_name"]: r for r in self.rows()}
        old = rows["old01"]
        self.assertEqual((old["bios_vendor"], old["bios_version"], old["bios_date"]), ("Dell Inc.", "2.12.2", "2018-07-08"))
        self.assertGreater(old["bios_age_days"], 2500)
        self.assertEqual(old["bios_age_days"], BI.age_days("2018-07-08", int(time.time())))
        mac_row = rows["mac01"]
        self.assertEqual((mac_row["bios_vendor"], mac_row["bios_version"], mac_row["bios_date"], mac_row["bios_age_days"]), ("Apple Inc.", "10151.101.3", "", None), "a Mac has no date: an empty cell, not zero")
        none_row = rows["none01"]
        self.assertEqual((none_row["bios_vendor"], none_row["bios_version"], none_row["bios_date"], none_row["bios_age_days"]), ("", "", "", None))

    def test_which_hosts_have_a_bios_older_than_three_years(self):
        self.assertEqual(self.names({"field": "bios_age_days", "op": "gt", "value": 1095}), ["g01", "old01"])
        self.assertEqual(self.names({"field": "bios_age_days", "op": "lt", "value": 1095}), ["new01"], "a host with no date is not newer than three years")

    def test_which_hosts_gave_a_date_and_which_a_vendor(self):
        self.assertEqual(self.names({"field": "bios_date", "op": "exists"}), ["g01", "new01", "old01"])
        self.assertEqual(self.names({"field": "bios_vendor", "op": "contains", "value": "Dell"}), ["g01", "old01"])
        self.assertEqual(self.names({"field": "bios_version", "op": "eq", "value": "3.1"}), ["new01"])

    def test_a_sort_by_age(self):
        got = [r["device_name"] for r in self.rows(sort="bios_age_days", sort_desc=True) if r["bios_age_days"] is not None]
        self.assertEqual(got[0], "g01")

    def test_a_tenants_administrator_reads_its_own_hosts_and_no_others(self):
        self.put(self.devices, tenancy_enforced=True)
        self.assertEqual(self.names(token="ta"), ["mac01", "new01", "none01", "old01"])
        self.assertEqual(self.names({"field": "bios_age_days", "op": "gt", "value": 1095}, token="ta"), ["old01"])
        self.assertEqual(self.names(token="tb"), ["g01"])

    def test_an_unknown_field_is_still_a_400(self):
        status, out = self.request("/api/query", "POST", body={"entity": "hardware", "where": {"field": "bios_serial", "op": "exists"}})
        self.assertEqual(status, 400, out)
        self.assertIn("unknown field", out["error"])


class TestTheDrawerAndTheDocs(unittest.TestCase):
    def test_the_hardware_tab_shows_a_bios_line_and_puts_the_text_in_escaped(self):
        js = (_ROOT / "server" / "html" / "static" / "js" / "app.js").read_text(encoding="utf-8")
        self.assertIn("if (inv.system || inv.bios ||", js, "a host that has a BIOS and no system record still has an inventory block")
        i = js.index("if (inv.bios) {")
        block = js[i : js.index("}", js.index("</span></div>`", i)) + 1]
        self.assertIn("escHtml([inv.bios.vendor, inv.bios.version, inv.bios.date].filter(Boolean).join(' · '))", block)
        self.assertIn("bios: ", block)

    def test_the_doc_lists_the_fields_and_no_longer_says_there_is_no_bios(self):
        text = (_ROOT / "docs" / "data-explorer.md").read_text(encoding="utf-8")
        i = text.index("### `hardware`")
        section = text[i : text.index("\n## ", i)]
        for field in ("bios_vendor", "bios_version", "bios_date", "bios_age_days"):
            self.assertIn(field, section)
        self.assertNotIn("No agent reports a BIOS", section)
        self.assertIn("a Mac agent reports the version of its", section.replace("\n", " "))

    def test_the_field_count_of_the_entity_is_the_same_in_the_docs_and_the_code(self):
        n = len(api._QE_HARDWARE_FIELDS)
        self.assertEqual(n, 28)
        for rel in ("docs/features.md", "CHANGELOG.md"):
            self.assertIn("with %d fields" % n, (_ROOT / rel).read_text(encoding="utf-8"), rel)
        self.assertNotIn("with 24 fields", (_ROOT / "docs" / "features.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
