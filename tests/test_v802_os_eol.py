#!/usr/bin/env python3
"""The end-of-life table of operating systems knows the releases of today, and a host that the package scan described gets its verdict.

`_OS_EOL` in api.py stopped at Ubuntu 24.04, Debian 12, RHEL 9, Fedora 41 and Rocky and AlmaLinux 9. A host on any later release got no verdict (the table is silent for what it does
not list), so Ubuntu 25.04, which went out of support in January 2026, showed nothing, and neither did Debian 13, RHEL 10 or Fedora 42. It was refreshed on 2026-11-26 from endoflife.date,
and Amazon Linux and Oracle Linux were added.

A second defect sat under the first. The lookup was by the exact version, and os-release writes the minor release of a RHEL-family system into VERSION_ID ("9.4" on RHEL, Rocky Linux,
AlmaLinux and Oracle Linux) while the table is by the release a vendor supports ("9"). A host whose package scan had reported its os-release (the normal case) never matched: only the
fallback that reads the name of the system ("Rocky Linux 8.9") did. The version is cut one part at a time now.

What is held, by running the real function:

  * every release in the table is found from a package scan's os_id and version_id, with and without a minor release behind it, and the verdict carries that release's date;
  * the same hosts are found by name alone, for the distributions that have a name hint;
  * what the table does not list still gives no verdict (a made-up release, a rolling distribution, another operating system);
  * the table names the releases that were missing, so it cannot fall back to the old one unseen.

No test here reads the status of a verdict ("eol", "soon", "ok") for a release whose date is still ahead: that would change on its own when the date passes. The number of days is
computed from today's date, as the function does.
"""
import datetime
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

_TMP = tempfile.mkdtemp(prefix="rp-oseol-")
os.environ.setdefault("RP_DATA_DIR", _TMP)

_CGI = Path(__file__).resolve().parent.parent / "server" / "cgi-bin"
if str(_CGI) not in sys.path:
    sys.path.insert(0, str(_CGI))

import api  # noqa: E402


def tearDownModule():
    # `setdefault` above makes this folder the data directory of the whole process when this module is the first to ask for one, and a module that runs after this one
    # (test_v802_os_lifecycle is one) writes into it: removing it then fails that module with FileNotFoundError. A folder that nobody else uses is removed.
    if os.environ.get("RP_DATA_DIR") != _TMP:
        shutil.rmtree(_TMP, ignore_errors=True)


def _verdict(distro, version_id, os_text=""):
    return api._device_os_eol({"os": os_text}, {"os_id": distro, "version_id": version_id})


class TestEveryListedReleaseIsFound(unittest.TestCase):
    def test_the_table_is_not_empty_and_its_dates_are_dates(self):
        self.assertGreaterEqual(len(api._OS_EOL), 9)
        for distro, rows in api._OS_EOL.items():
            self.assertGreaterEqual(len(rows), 3, distro)
            for version, day in rows.items():
                with self.subTest(distro=distro, version=version):
                    datetime.date.fromisoformat(day)

    def test_a_package_scan_finds_each_release_exactly(self):
        today = datetime.date.today()
        seen = 0
        for distro, rows in api._OS_EOL.items():
            for version, day in rows.items():
                with self.subTest(distro=distro, version=version):
                    v = _verdict(distro, version)
                    self.assertIsNotNone(v, f"{distro} {version} is in the table and gets no verdict")
                    self.assertEqual((v["distro"], v["version"], v["eol_date"]), (distro, version, day))
                    self.assertEqual(v["days"], (datetime.date.fromisoformat(day) - today).days)
                    seen += 1
        self.assertEqual(seen, sum(len(rows) for rows in api._OS_EOL.values()), "the loop skipped some releases")
        self.assertGreaterEqual(seen, 50, "the loop measured too few releases")

    def test_the_minor_release_of_a_rhel_family_host_is_cut(self):
        """VERSION_ID is "9.4" on RHEL, Rocky, AlmaLinux and Oracle Linux; the old exact lookup answered None for all of them."""
        for distro, minor, major in (("rhel", "9.4", "9"), ("rhel", "7.9", "7"), ("rocky", "8.9", "8"), ("rocky", "10.0", "10"), ("almalinux", "9.3", "9"),
                                     ("ol", "8.10", "8"), ("ol", "9.5", "9")):
            with self.subTest(distro=distro, version_id=minor):
                v = _verdict(distro, minor)
                self.assertIsNotNone(v)
                self.assertEqual((v["version"], v["eol_date"]), (major, api._OS_EOL[distro][major]))

    def test_an_exact_key_with_a_dot_is_taken_whole_before_it_is_cut(self):
        """Ubuntu's keys are YEAR.MONTH and Amazon Linux 1's is 2018.03: neither may be shortened to its first part."""
        self.assertEqual(_verdict("ubuntu", "22.04")["version"], "22.04")
        self.assertEqual(_verdict("amzn", "2018.03")["version"], "2018.03")
        self.assertEqual(_verdict("amzn", "2")["eol_date"], api._OS_EOL["amzn"]["2"])
        self.assertEqual(_verdict("amzn", "2023")["eol_date"], api._OS_EOL["amzn"]["2023"])

    def test_the_label_names_the_distribution_as_people_write_it(self):
        self.assertEqual(_verdict("rhel", "9.4")["label"], "RHEL 9")
        self.assertEqual(_verdict("rocky", "8.9")["label"], "Rocky Linux 8")
        self.assertEqual(_verdict("amzn", "2023")["label"], "Amazon Linux 2023")
        self.assertEqual(_verdict("ol", "9.5")["label"], "Oracle Linux 9")
        self.assertEqual(_verdict("ubuntu", "24.04")["label"], "Ubuntu 24.04")
        self.assertEqual(_verdict("centos", "7")["label"], "CentOS 7")


class TestWhatWasMissingIsListed(unittest.TestCase):
    def test_the_releases_the_old_table_did_not_know(self):
        """Ubuntu 24.10 to 26.10, Debian 13, CentOS Stream 9 and 10, RHEL 10, Fedora 42 to 45, Rocky and AlmaLinux 10, Amazon Linux, Oracle Linux."""
        want = {"ubuntu": ("24.10", "25.04", "25.10", "26.04", "26.10"), "debian": ("13",), "centos": ("9", "10"), "rhel": ("10",), "fedora": ("42", "43", "44", "45"),
                "rocky": ("10",), "almalinux": ("10",), "amzn": ("2", "2023"), "ol": ("7", "8", "9", "10")}
        for distro, versions in want.items():
            for version in versions:
                with self.subTest(distro=distro, version=version):
                    self.assertIn(version, api._OS_EOL.get(distro, {}))

    def test_a_release_that_is_out_of_support_is_called_so(self):
        """Dates in the past stay in the past: Ubuntu 25.04 (January 2026), Amazon Linux 2 (June 2026), Debian 11 (August 2026), CentOS 7."""
        for distro, version in (("ubuntu", "25.04"), ("amzn", "2"), ("debian", "11"), ("centos", "7"), ("fedora", "41"), ("ol", "7")):
            with self.subTest(distro=distro, version=version):
                v = _verdict(distro, version)
                self.assertEqual(v["status"], "eol")
                self.assertLess(v["days"], 0)

    def test_a_release_far_ahead_is_in_support(self):
        for distro, version in (("rhel", "10"), ("rocky", "10"), ("almalinux", "10"), ("ubuntu", "26.04")):
            with self.subTest(distro=distro, version=version):
                self.assertGreater(_verdict(distro, version)["days"], 0)


class TestTheNameAloneStillWorks(unittest.TestCase):
    def test_hosts_found_by_the_name_of_their_system(self):
        for text, distro, version in (("Rocky Linux 8.9 (Green Obsidian)", "rocky", "8"), ("Red Hat Enterprise Linux 9.4 (Plow)", "rhel", "9"),
                                      ("AlmaLinux 9.3 (Shamrock Pampas Cat)", "almalinux", "9"), ("CentOS Linux 7 (Core)", "centos", "7"),
                                      ("Ubuntu 22.04.4 LTS", "ubuntu", "22.04"), ("Debian GNU/Linux 13 (trixie)", "debian", "13"),
                                      ("Fedora Linux 42 (Server Edition)", "fedora", "42"), ("Amazon Linux 2023", "amzn", "2023"), ("Amazon Linux 2", "amzn", "2"),
                                      ("Oracle Linux Server 9.4", "ol", "9"), ("openSUSE Leap 15.6", "opensuse-leap", "15.6"),
                                      ("Alpine Linux v3.20", "alpine", "3.20"), ("SUSE Linux Enterprise Server 15 SP5", "sles", "15.5")):
            with self.subTest(os=text):
                v = api._device_os_eol({"os": text}, {})
                self.assertIsNotNone(v)
                self.assertEqual((v["distro"], v["version"]), (distro, version))


class TestWhatTheTableDoesNotListGivesNoVerdict(unittest.TestCase):
    def test_no_verdict_where_there_is_nothing_to_say(self):
        for distro, version in (("ubuntu", "99.04"), ("ubuntu", "22"), ("ubuntu", "22.4"), ("debian", "99"), ("fedora", "9"), ("rhel", "99.1"), ("arch", "2026.11.01"), ("kali", "2025.4"),
                                ("alpine", "99.1"), ("alpine", "3"), ("sles", "99.5"), ("sles", "15.8"), ("sles_sap", "15.99"), ("opensuse-leap", "99.9"), ("", "12"), ("debian", "")):
            with self.subTest(distro=distro, version=version):
                self.assertIsNone(_verdict(distro, version))

    def test_the_table_holds_linux_distributions_only(self):
        """Windows has its own lifecycle table (windows_host.py, held by test_v802_os_lifecycle) and is judged by its build, never by this one; macOS has none."""
        self.assertFalse([d for d in api._OS_EOL if "win" in d.lower() or "mac" in d.lower() or "darwin" in d.lower()])
        self.assertIsNone(api._device_os_eol({"os": "macOS 15.1"}, {}))
        # a package scan that says a Windows host is "ubuntu 22.04" does not make it one
        self.assertNotEqual((api._device_os_eol({"os": "Windows 11 (Build 22631)"}, {"os_id": "ubuntu", "version_id": "22.04"}) or {}).get("distro"), "ubuntu")

    def test_a_windows_host_is_judged_by_its_build_and_never_by_this_table(self):
        """windows_host.lifecycle reads the build (tests/test_v802_os_lifecycle.py holds it); a package scan's os-release hint is not what decides a Windows host."""
        v = api._device_os_eol({"os": "Windows 11 (Build 22631)"}, {"os_id": "ubuntu", "version_id": "20.04"})
        self.assertEqual(v["distro"], "windows")
        self.assertEqual(v["label"], "Windows 11 23H2")


if __name__ == "__main__":
    unittest.main()
