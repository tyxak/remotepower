#!/usr/bin/env python3
"""A Windows host has an end-of-life verdict (8.0.2, data binding).

The end-of-life table of the server held seven Linux distributions, so a Windows host had no verdict at all: not in the risk score (`os_eol`, `os_eol_soon`), not in the
Needs-attention digest, not in the compliance report (the end-of-life control) and not in the advisory (`os.eol`), which all read the one verdict `_device_os_eol`. Windows
10 reached the end of its servicing on 2025-10-14 and the server did not say so on a single host. The Windows agent has sent the build of the host since 8.0.2 (`win_build`),
and the OS text it always sent carries the build number, so the verdict is read from the build, in `windows_host.lifecycle`.

The producer is the agent's own: its registry reader runs on the stand-in registry the other Windows tests share, and the record it builds goes through the server's own
cleaning. The readers are the real ones.
"""
import datetime
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

os.environ.setdefault("RP_DATA_DIR", tempfile.mkdtemp(prefix="rp-oslife-"))

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
for _p in (str(_ROOT / "server" / "cgi-bin"), str(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import advisory  # noqa: E402
import win_host_support as S  # noqa: E402
import windows_host as wh  # noqa: E402

import api  # noqa: E402

agent = S.load_agent("rp_oslife_agent")


def build_of(**over):
    """The record the agent builds from what a host keeps in its registry, as the server stores it."""
    with mock.patch.dict(sys.modules, {"winreg": S.FakeWinreg({S.NT_KEY: S.nt_values(**over)})}):
        return wh.clean_win_build(agent.get_win_build())


def win10(**over):
    values = {"CurrentBuildNumber": ("19045", S.SZ), "CurrentBuild": ("19045", S.SZ), "UBR": (4291, S.DWORD), "DisplayVersion": ("22H2", S.SZ), "ProductName": ("Windows 10 Pro", S.SZ)}
    values.update(over)
    return build_of(**values)


def server(build, product, **over):
    values = {"CurrentBuildNumber": (str(build), S.SZ), "CurrentBuild": (str(build), S.SZ), "ProductName": (product, S.SZ), "EditionID": ("ServerStandard", S.SZ),
              "InstallationType": ("Server", S.SZ), "DisplayVersion": None}
    values.update(over)
    return build_of(**values)


class TestTheTable(unittest.TestCase):

    def test_every_date_is_a_date_and_the_dates_of_a_release_do_not_run_backwards(self):
        self.assertGreater(len(wh._CLIENT_LIFECYCLE), 20)
        self.assertGreater(len(wh._SERVER_LIFECYCLE), 10)
        for build, (family, release, short_end, long_end, ltsc_end) in wh._CLIENT_LIFECYCLE.items():
            with self.subTest(build=build):
                self.assertTrue(family.startswith("Windows "))
                d = [datetime.date.fromisoformat(x) for x in (short_end, long_end) + ((ltsc_end,) if ltsc_end else ())]
                self.assertEqual(d, sorted(d), "Home/Pro ends first, Enterprise/Education later, an LTSC edition last")
        for build, (name, end) in wh._SERVER_LIFECYCLE.items():
            with self.subTest(build=build):
                self.assertTrue(name.startswith("Windows Server"))
                datetime.date.fromisoformat(end)

    def test_the_two_figures_a_client_release_has_are_24_and_36_months_for_the_releases_that_use_them(self):
        """Windows 11 23H2 ships in October 2023: Home and Pro for 24 months, Enterprise and Education for 36."""
        _f, _r, short_end, long_end, _l = wh._CLIENT_LIFECYCLE[22631]
        self.assertEqual((short_end, long_end), ("2025-11-11", "2026-11-10"))


class TestTheLifecycle(unittest.TestCase):

    def test_windows_10_22h2_ends_on_14_october_2025_for_every_edition(self):
        for edition in ("Professional", "Core", "Enterprise", "Education"):
            with self.subTest(edition=edition):
                got = wh.lifecycle(win10(EditionID=(edition, S.SZ)))
                self.assertEqual((got["label"], got["eol_date"]), ("Windows 10 22H2", "2025-10-14"))

    def test_a_client_release_has_the_later_date_for_enterprise_and_education(self):
        pro = wh.lifecycle(build_of())          # the Windows 11 23H2 Pro host of the shared stand-in
        ent = wh.lifecycle(build_of(EditionID=("Enterprise", S.SZ), ProductName=("Windows 10 Enterprise", S.SZ)))
        self.assertEqual((pro["label"], pro["eol_date"]), ("Windows 11 23H2", "2025-11-11"))
        self.assertEqual((ent["label"], ent["eol_date"]), ("Windows 11 23H2", "2026-11-10"))

    def test_an_edition_that_is_not_said_has_the_later_date(self):
        """A host is not called unsupported on a date that may not be its own."""
        got = wh.lifecycle(build_of(EditionID=None))
        self.assertEqual(got["eol_date"], "2026-11-10")
        self.assertEqual(wh.lifecycle(None, "Windows 11 (Build 22631)")["eol_date"], "2026-11-10")

    def test_a_long_term_servicing_edition_has_a_date_of_its_own_or_none(self):
        ltsc = wh.lifecycle(win10(CurrentBuildNumber=("17763", S.SZ), CurrentBuild=("17763", S.SZ), DisplayVersion=("1809", S.SZ), EditionID=("EnterpriseS", S.SZ)))
        self.assertEqual((ltsc["label"], ltsc["eol_date"]), ("Windows 10 1809 LTSC", "2029-01-09"))
        self.assertIsNone(wh.lifecycle(win10(EditionID=("EnterpriseS", S.SZ))), "a long-term edition of a release that has none in the table has no verdict")
        self.assertIsNone(wh.lifecycle(win10(EditionID=("IoTEnterpriseS", S.SZ))), "the IoT long-term editions have dates this table does not hold")

    def test_a_server_has_one_date_for_a_release(self):
        for build, product, label, end in ((14393, "Windows Server 2016 Datacenter", "Windows Server 2016", "2027-01-12"),
                                           (17763, "Windows Server 2019 Standard", "Windows Server 2019", "2029-01-09"),
                                           (20348, "Windows Server 2022 Standard", "Windows Server 2022", "2031-10-14"),
                                           (26100, "Windows Server 2025 Standard", "Windows Server 2025", "2034-10-10"),
                                           (9600, "Windows Server 2012 R2 Standard", "Windows Server 2012 R2", "2023-10-10")):
            with self.subTest(build=build):
                got = wh.lifecycle(server(build, product))
                self.assertEqual((got["label"], got["eol_date"]), (label, end))

    def test_one_build_number_is_a_client_and_a_server_and_the_installation_type_decides(self):
        client = wh.lifecycle(build_of(CurrentBuildNumber=("26100", S.SZ), CurrentBuild=("26100", S.SZ), DisplayVersion=("24H2", S.SZ)))
        srv = wh.lifecycle(server(26100, "Windows Server 2025 Standard"))
        self.assertEqual((client["label"], srv["label"]), ("Windows 11 24H2", "Windows Server 2025"))
        multi = wh.lifecycle(build_of(CurrentBuildNumber=("26100", S.SZ), CurrentBuild=("26100", S.SZ), EditionID=("ServerRdsh", S.SZ), InstallationType=("Client", S.SZ)))
        self.assertEqual(multi["label"], "Windows 11 24H2", "multi-session Windows 11 is a client")

    def test_an_agent_with_no_build_record_is_read_from_the_os_text(self):
        for text, label in (("Windows 10 (Build 19045)", "Windows 10 22H2"), ("Windows 7 (Build 7601)", "Windows 7"), ("Windows 8.1 (build 9600)", "Windows 8.1"),
                            ("Windows 2019Server (Build 17763)", "Windows Server 2019"), ("Windows 2012ServerR2 (Build 9600)", "Windows Server 2012 R2")):
            with self.subTest(text=text):
                self.assertEqual(wh.lifecycle(None, text)["label"], label)

    def test_what_is_not_in_the_table_has_no_verdict(self):
        for args in ((None, ""), (None, None), (None, "Windows 11"), (None, "Windows 11 (Build 99999)"), (None, "Ubuntu 24.04"), ({}, ""), ("x", 5), ([], None),
                     ({"build": "12345"}, ""), (server(12345, "Windows Server 2099"), "")):
            with self.subTest(args=args):
                self.assertIsNone(wh.lifecycle(*args))

    def test_a_record_that_ingest_would_have_refused_is_read_as_ingest_would_have_stored_it(self):
        self.assertEqual(wh.lifecycle({"build": "19045", "edition": "Professional\x00", "ubr": "x"})["eol_date"], "2025-10-14")
        self.assertIsNone(wh.lifecycle({"build": "19O45"}, "Windows 10"), "a build that is not digits is not a build")


class TestTheVerdict(unittest.TestCase):

    def test_a_windows_host_has_a_verdict_in_the_shape_every_reader_takes(self):
        dev = {"os": "Windows 10 (Build 19045)", "sysinfo": {"win_build": win10()}}
        v = api._device_os_eol(dev, {})
        self.assertEqual(set(v), {"distro", "version", "label", "eol_date", "days", "status"})
        self.assertEqual((v["distro"], v["label"], v["eol_date"], v["status"]), ("windows", "Windows 10 22H2", "2025-10-14", "eol"))
        self.assertEqual(v["days"], (datetime.date(2025, 10, 14) - datetime.date.today()).days)

    def test_a_release_that_is_supported_says_ok_and_how_long(self):
        v = api._device_os_eol({"os": "Windows 2025Server (Build 26100)", "sysinfo": {"win_build": server(26100, "Windows Server 2025 Standard")}}, {})
        self.assertEqual((v["status"], v["eol_date"]), ("ok", "2034-10-10"))

    def test_the_os_text_of_an_older_agent_is_enough(self):
        self.assertEqual(api._device_os_eol({"os": "Windows 10 (Build 19045)"}, {})["status"], "eol")

    def test_the_soon_window_is_the_operators(self):
        today = datetime.date.today()
        with mock.patch.dict(wh._SERVER_LIFECYCLE, {17763: ("Windows Server 2019", (today + datetime.timedelta(days=100)).isoformat())}):
            dev = {"os": "Windows 2019Server (Build 17763)", "sysinfo": {"win_build": server(17763, "Windows Server 2019 Standard")}}
            self.assertEqual(api._device_os_eol(dev, {})["status"], "ok")
            with mock.patch.object(api, "_config_ro", lambda: {"os_eol_soon_days": 120}):
                self.assertEqual(api._device_os_eol(dev, {})["status"], "soon")

    def test_the_hint_of_a_package_list_is_not_read_for_a_windows_host(self):
        hint = {"os_id": "ubuntu", "version_id": "16.04"}
        self.assertEqual(api._device_os_eol({"os": "Windows 10 (Build 19045)"}, hint)["distro"], "windows")
        self.assertIsNone(api._device_os_eol({"os": "Windows 11 (Build 99999)"}, hint))

    def test_a_linux_host_is_judged_as_it_always_was(self):
        v = api._device_os_eol({"os": "Ubuntu 18.04"}, {"os_id": "ubuntu", "version_id": "18.04"})
        self.assertEqual((v["distro"], v["version"], v["label"], v["status"]), ("ubuntu", "18.04", "Ubuntu 18.04", "eol"))
        self.assertIsNone(api._device_os_eol({"os": "Ubuntu 99.04"}, {"os_id": "ubuntu", "version_id": "99.04"}))
        self.assertIsNone(api._device_os_eol({"os": "macOS 14.5 (23F79)"}, {}))


class TestTheLinuxTable(unittest.TestCase):
    """The releases that had no row: a host on one of them was told nothing, which reads as "supported"."""

    def test_every_date_is_a_date(self):
        for distro, rows in api._OS_EOL.items():
            for version, end in rows.items():
                with self.subTest(distro=distro, version=version):
                    datetime.date.fromisoformat(end)

    def test_the_interim_releases_after_23_10_are_over(self):
        for version in ("24.10", "25.04", "25.10"):
            with self.subTest(version=version):
                v = api._device_os_eol({"os": f"Ubuntu {version}"}, {"os_id": "ubuntu", "version_id": version})
                self.assertEqual((v["status"], v["label"]), ("eol", f"Ubuntu {version}"))

    def test_the_newest_releases_of_the_families_are_supported(self):
        for distro, version in (("debian", "13"), ("rhel", "10"), ("rocky", "10"), ("almalinux", "10"), ("amzn", "2023")):
            with self.subTest(distro=distro):
                v = api._device_os_eol({"os": distro}, {"os_id": distro, "version_id": version})
                self.assertEqual(v["status"], "ok", v)

    def test_amazon_linux_2_is_over_and_is_found_by_its_name_too(self):
        by_hint = api._device_os_eol({"os": "Amazon Linux 2"}, {"os_id": "amzn", "version_id": "2"})
        by_name = api._device_os_eol({"os": "Amazon Linux 2"}, {})
        self.assertEqual((by_hint["status"], by_hint["eol_date"]), ("eol", "2026-06-30"))
        self.assertEqual(by_name["label"], by_hint["label"])
        self.assertEqual(api._device_os_eol({"os": "Amazon Linux 2023"}, {})["version"], "2023")

    def test_opensuse_leap_by_its_hint(self):
        self.assertEqual(api._device_os_eol({"os": "openSUSE Leap 15.5"}, {"os_id": "opensuse-leap", "version_id": "15.5"})["status"], "eol")


class _Fleet(unittest.TestCase):
    def setUp(self):
        now = int(time.time())

        def host(name, os_text, si=None):
            return {"name": name, "hostname": name, "os": os_text, "token": "t", "last_seen": now, "enrolled": now, "tags": [], "group": "", "sysinfo": si or {}, "agentless": False}

        api.save(api.DEVICES_FILE, {
            "w10": host("wks-10", "Windows 10 (Build 19045)", {"win_build": win10()}),
            "srv": host("srv-2025", "Windows 2025Server (Build 26100)", {"win_build": server(26100, "Windows Server 2025 Standard")}),
            "old": host("srv-2012", "Windows 2012ServerR2 (Build 9600)"),
            "lin": host("lin-18", "Ubuntu 18.04"),
        })
        api.save(api.PACKAGES_FILE, {"lin": {"os_id": "ubuntu", "version_id": "18.04", "packages": []}})
        api._LOAD_CACHE.clear()
        self.devices = api.load(api.DEVICES_FILE)


class TestTheReaders(_Fleet):

    def test_the_risk_score_counts_an_unsupported_windows_host(self):
        risk = api._device_risk("w10", self.devices["w10"], {}, {}, {}, int(time.time()), 180)
        kinds = {f["kind"]: f for f in risk["factors"]}
        self.assertIn("os_eol", kinds)
        self.assertIn("Windows 10 22H2", kinds["os_eol"]["detail"])
        ok = api._device_risk("srv", self.devices["srv"], {}, {}, {}, int(time.time()), 180)
        self.assertNotIn("os_eol", {f["kind"] for f in ok["factors"]})

    def test_the_digest_names_the_host_and_offers_no_linux_playbook_for_it(self):
        items = api._attention_payload(use_cache=False)["items"]
        eol = {i["device"]: i for i in items if i["kind"] == "os_eol"}
        self.assertEqual(set(eol), {"wks-10", "srv-2012", "lin-18"})
        self.assertIn("Windows 10 22H2 reached end-of-life 2025-10-14", eol["wks-10"]["summary"])
        self.assertNotIn("mitigation_kind", eol["wks-10"], "the end-of-life playbook reads /etc/os-release")
        self.assertNotIn("mitigation_kind", eol["srv-2012"])
        self.assertEqual(eol["lin-18"].get("mitigation_kind"), "os_eol", "a Linux host keeps its Investigate button")

    def test_the_compliance_control_fails_on_it(self):
        facts = api._compliance_facts(self.devices)
        self.assertEqual(sorted(facts["eol_os"]), ["lin-18 (Ubuntu 18.04)", "srv-2012 (Windows Server 2012 R2)", "wks-10 (Windows 10 22H2)"])
        status, text = api.compliance._eol_control(facts)
        self.assertEqual(status, api.compliance.FAIL)
        self.assertIn("Windows 10 22H2", text)

    def test_the_advisory_says_so(self):
        eol = {d: api._device_os_eol(dev, {}) or {} for d, dev in self.devices.items()}
        report = advisory.build({d: self.devices[d] for d in ("w10", "srv")}, eol_by_dev=eol)
        group = next(g for g in report["findings"] if g["id"] == "os.eol")
        self.assertEqual([d["device"] for d in group["devices"]], ["wks-10"])
        self.assertIn("Windows 10 (Build 19045) is past end-of-life", group["devices"][0]["title"])

    def test_the_sentence_is_told_for_a_release_that_ended_or_ends_soon_and_for_no_other(self):
        gone = api._os_support_facet(self.devices["w10"], {})
        self.assertEqual(gone, "Windows 10 22H2 reached end of life on 2025-10-14: its vendor issues no more security updates for it")
        self.assertIsNone(api._os_support_facet(self.devices["srv"], {}))
        self.assertIsNone(api._os_support_facet({"os": "Plan 9"}, {}))
        with mock.patch.object(api, "_config_ro", lambda: {"os_eol_soon_days": 36500}):
            soon = api._os_support_facet(self.devices["srv"], {})
        self.assertRegex(soon, r"^Windows Server 2025 reaches end of life on 2034-10-10, in [0-9]+ days$")


if __name__ == "__main__":
    unittest.main()
