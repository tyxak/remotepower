#!/usr/bin/env python3
"""8.0.2 (G22): a Windows host says which SQL Server instances it runs, which release and build, and whether Microsoft still patches it.

Windows Update does not carry the cumulative updates of SQL Server unless someone switched that on, so a host can be fully patched in the Windows sense and run a database server from
years ago. The Windows agent reads, for every instance of the database engine, what its setup wrote into the registry (the name, the edition, the build the engine runs), in both views
of the registry, and sends it with the system information. The server cleans it (`sql_server.clean`), names the release, says whether Microsoft still issues security updates for it and
whether the instance still runs the build its release shipped with, and shows that as a row of the Checks page, as the `sql_servers` entity of the Data Explorer and as a line of fleet
knowledge.

Nothing here runs on Windows: the agent's function runs on a stand-in for `winreg` that behaves as the real module does (a key that is not there is FileNotFoundError, a handle that was
closed cannot be read, nothing that writes is reachable), the payload goes through the real heartbeat handler, and the entity is asked through the real dispatcher. The planted faults
are in `<scratchpad>/spec_g22.py`.
"""
import calendar
import os
import shutil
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
os.environ.setdefault("RP_DATA_DIR", _tmp("rp-sqlsrv-"))

import checks  # noqa: E402
import rag_index  # noqa: E402
import sql_server as SQ  # noqa: E402
import win_host_support as S  # noqa: E402
from request_harness import RequestCase  # noqa: E402

import api  # noqa: E402

agent = S.load_agent("rp_sql_agent")
SZ, DWORD = S.SZ, S.DWORD
ROOT_KEY = "SOFTWARE\\Microsoft\\Microsoft SQL Server"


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
    """Midnight UTC of a day, as the module reads the end of a release."""
    return calendar.timegm(time.strptime(text, "%Y-%m-%d"))


# ── the module ──────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestBuilds(unittest.TestCase):
    def test_a_build_is_four_numbers_and_a_missing_revision_is_zero(self):
        self.assertEqual(SQ.parse_build("16.0.4135.4"), (16, 0, 4135, 4))
        self.assertEqual(SQ.parse_build(" 16.0.4135.4 "), (16, 0, 4135, 4))
        self.assertEqual(SQ.parse_build("9.0.5000"), (9, 0, 5000, 0))
        self.assertEqual(SQ.parse_build("10.50.6000.34"), (10, 50, 6000, 34))

    def test_what_is_not_a_build_is_not_one(self):
        for bad in (None, 5, [], {}, "", "16", "16.0", "a.b.c", "16.0.x", "16.0.4135.4.1", "160.0.1", "16.100.1", "16.0.123456", "16.0.1.123456", "-1.0.1", "16.0.4135.4\n9", "１６.０.1", "²", "16,0,1"):
            self.assertIsNone(SQ.parse_build(bad), repr(bad))

    def test_each_release_has_its_name(self):
        names = {(9, 0): "SQL Server 2005", (10, 0): "SQL Server 2008", (10, 50): "SQL Server 2008 R2", (11, 0): "SQL Server 2012", (12, 0): "SQL Server 2014", (13, 0): "SQL Server 2016",
                 (14, 0): "SQL Server 2017", (15, 0): "SQL Server 2019", (16, 0): "SQL Server 2022", (17, 0): "SQL Server 2025"}
        for (major, minor), name in names.items():
            self.assertEqual(SQ.product("%d.%d.1000.1" % (major, minor)), name)
        self.assertEqual(sorted(SQ.RELEASES), sorted(names))
        for unknown in ("8.0.2039", "18.0.1000.1", "15.1.1000.1", "junk", None):
            self.assertEqual(SQ.product(unknown), "", unknown)

    def test_the_last_day_of_security_updates_of_each_release(self):
        ends = {"9.0": "2016-04-12", "10.0": "2019-07-09", "10.50": "2019-07-09", "11.0": "2022-07-12", "12.0": "2024-07-09", "13.0": "2026-07-14", "14.0": "2027-10-12", "15.0": "2030-01-08",
                "16.0": "2033-01-11"}
        for release, end in ends.items():
            self.assertEqual(SQ.support_end(release + ".1000.1"), end, release)
        self.assertIsNone(SQ.support_end("17.0.1000.1"), "a release that has no date in the table")
        self.assertIsNone(SQ.support_end("junk"))

    def test_support_is_a_matter_of_the_day(self):
        build = "13.0.5026.0"          # SQL Server 2016: the last day is 2026-07-14
        self.assertEqual(SQ.support(build, day("2025-01-01")), "supported")
        self.assertEqual(SQ.support(build, day("2026-01-15")), "supported", "181 days before the end of the last day")
        self.assertEqual(SQ.support(build, day("2026-01-16")), "soon", "180 days before the end of the last day")
        self.assertEqual(SQ.support(build, day("2026-07-14") + 86399), "soon", "the whole of the last day still counts")
        self.assertEqual(SQ.support(build, day("2026-07-15")), "ended")
        self.assertEqual(SQ.support(build, day("2030-01-01")), "ended")
        self.assertEqual(SQ.support("17.0.1000.1", day("2026-11-25")), "unknown")
        self.assertEqual(SQ.support("junk", day("2026-11-25")), "unknown")

    def test_a_caller_that_was_not_given_the_time_gets_the_real_one(self):
        self.assertEqual(SQ.support("11.0.6020.0", 0), "ended", "0 is what a builder that was not given the time passes: it is not 1970")
        self.assertEqual(SQ.support("11.0.6020.0"), "ended")
        self.assertEqual(SQ.support("16.0.4135.4"), "supported")

    def test_the_build_a_release_shipped_with(self):
        rtm = {"11.0.2100.60": True, "12.0.2000.8": True, "13.0.1601.5": True, "14.0.1000.169": True, "15.0.2000.5": True, "16.0.1000.6": True, "16.0.1000.7": False, "16.0.4135.4": False,
               "15.0.2000.4": False, "13.0.5026.0": False, "10.50.1600.1": False, "17.0.1000.1": False, "junk": False}
        for build, want in rtm.items():
            self.assertIs(SQ.is_rtm(build), want, build)
        self.assertIs(SQ.is_rtm("16.0.1000"), False, "a build without its revision is not the original")


class TestCleaning(unittest.TestCase):
    def inst(self, **kw):
        return dict({"name": "MSSQLSERVER", "build": "16.0.4135.4", "edition": "Standard Edition (64-bit)", "wow64": False}, **kw)

    def test_a_good_report_is_kept(self):
        got = SQ.clean({"instances": [self.inst()]})
        self.assertEqual(got, {"instances": [{"name": "MSSQLSERVER", "build": "16.0.4135.4", "edition": "Standard Edition (64-bit)", "wow64": False}]})

    def test_a_build_is_stored_with_its_four_numbers(self):
        self.assertEqual(SQ.clean({"instances": [self.inst(build="16.0.4135")]})["instances"][0]["build"], "16.0.4135.0")

    def test_a_report_that_is_not_a_report(self):
        for raw in (None, 5, "x", [], {}, {"instances": "x"}, {"instances": None}, {"instances": {"a": 1}}):
            self.assertIsNone(SQ.clean(raw), raw)
        self.assertEqual(SQ.clean({"instances": []}), {"instances": []}, "none is an answer")

    def test_a_row_that_is_not_an_instance_is_left_out(self):
        bad = [None, 5, "x", [], {}, self.inst(name=""), self.inst(name="has space"), self.inst(name="a;b"), self.inst(name="<img>"), self.inst(name="x" * 65), self.inst(name=["a"]),
               self.inst(build="junk"), self.inst(build=None), self.inst(build="16.0"), self.inst(build=[16, 0, 1])]
        good = [self.inst(name="SQLEXPRESS"), self.inst(name="SQL$2019#a@b-c_d")]
        got = SQ.clean({"instances": bad + good})
        self.assertEqual([r["name"] for r in got["instances"]], ["SQL$2019#a@b-c_d", "SQLEXPRESS"])

    def test_a_name_is_kept_once_whatever_its_case_and_the_first_one_wins(self):
        got = SQ.clean({"instances": [self.inst(name="Sql", build="16.0.1000.6"), self.inst(name="SQL", build="15.0.2000.5")]})
        self.assertEqual([(r["name"], r["build"]) for r in got["instances"]], [("Sql", "16.0.1000.6")])

    def test_the_rows_are_in_the_order_of_their_names_and_at_most_sixteen(self):
        got = SQ.clean({"instances": [self.inst(name="inst%02d" % n) for n in range(40, 0, -1)]})
        self.assertEqual(len(got["instances"]), SQ.MAX_INSTANCES)
        self.assertEqual([r["name"] for r in got["instances"]][:3], ["inst01", "inst02", "inst03"])
        mixed = SQ.clean({"instances": [self.inst(name="b"), self.inst(name="A"), self.inst(name="C")]})
        self.assertEqual([r["name"] for r in mixed["instances"]], ["A", "b", "C"], "by name without regard to case, not by the order of the letters")

    def test_text_is_one_line_and_cut(self):
        row = SQ.clean({"instances": [self.inst(edition="Ent\x00er\nprise‮ " * 40)]})["instances"][0]
        self.assertEqual(len(row["edition"]), SQ.MAX_TEXT)
        self.assertNotRegex(row["edition"], r"[\x00-\x1f‮]")
        self.assertEqual(SQ.clean({"instances": [self.inst(edition=5)]})["instances"][0]["edition"], "")
        self.assertEqual(SQ.clean({"instances": [{"name": "A", "build": "16.0.1000.6"}]})["instances"][0]["edition"], "")

    def test_wow64_is_true_or_false_and_nothing_else(self):
        for good in (True, False):
            self.assertIs(SQ.clean({"instances": [self.inst(wow64=good)]})["instances"][0]["wow64"], good)
        for bad in ("yes", 1, 0, None, []):
            self.assertNotIn("wow64", SQ.clean({"instances": [self.inst(wow64=bad)]})["instances"][0], bad)


class TestWhatABuildSays(unittest.TestCase):
    NOW = day("2026-11-25")

    def stored(self, *builds):
        return {"sql_server": SQ.clean({"instances": [{"name": "I%d" % n, "build": b, "edition": "Standard"} for n, b in enumerate(builds)]})}

    def test_describe(self):
        d = SQ.describe({"name": "A", "build": "13.0.1601.5", "edition": "Express"}, self.NOW)
        self.assertEqual((d["product"], d["support"], d["support_end"], d["rtm"]), ("SQL Server 2016", "ended", "2026-07-14", True))
        d = SQ.describe({"name": "A", "build": "17.0.1000.1"}, self.NOW)
        self.assertEqual((d["product"], d["support"], d["support_end"], d["rtm"]), ("SQL Server 2025", "unknown", None, False))

    def test_the_row_is_red_for_a_release_nobody_patches_any_more(self):
        status, text = SQ.row(self.stored("16.0.4135.4", "13.0.5026.0"), self.NOW)
        self.assertEqual(status, "critical")
        self.assertEqual(text, "no security updates any more for I1 SQL Server 2016")

    def test_the_row_is_amber_in_the_half_year_before_and_for_an_instance_that_was_never_updated(self):
        self.assertEqual(SQ.row(self.stored("13.0.5026.0"), day("2026-02-01")), ("warning", "security updates end soon for I0 SQL Server 2016"))
        self.assertEqual(SQ.row(self.stored("15.0.2000.5"), self.NOW), ("warning", "no update installed on I0 SQL Server 2019"))

    def test_the_most_urgent_thing_is_the_one_that_is_said(self):
        self.assertEqual(SQ.row(self.stored("15.0.2000.5", "13.0.5026.0"), self.NOW)[0], "critical")
        self.assertEqual(SQ.row(self.stored("15.0.2000.5", "13.0.5026.0"), day("2026-02-01"))[0], "warning")
        self.assertIn("security updates end soon", SQ.row(self.stored("15.0.2000.5", "13.0.5026.0"), day("2026-02-01"))[1])

    def test_the_row_is_green_for_an_instance_that_is_patched(self):
        self.assertEqual(SQ.row(self.stored("16.0.4135.4"), self.NOW), ("ok", "I0 16.0.4135.4"))
        self.assertEqual(SQ.row(self.stored("16.0.4135.4", "16.0.4195.2"), self.NOW), ("ok", "I0 16.0.4135.4, I1 16.0.4195.2"))

    def test_a_release_with_no_date_and_no_name_is_listed_with_its_build(self):
        self.assertEqual(SQ.row(self.stored("17.0.1000.1"), self.NOW), ("ok", "I0 17.0.1000.1"))
        self.assertEqual(SQ.row({"sql_server": {"instances": [{"name": "A", "build": "8.0.2039.0"}]}}, self.NOW), ("ok", "A 8.0.2039.0"))
        self.assertEqual(SQ.row({"sql_server": {"instances": [{"name": "A", "build": "8.0.2039.0"}]}}, self.NOW)[0], "ok")

    def test_three_instances_are_named_and_no_more(self):
        status, text = SQ.row(self.stored(*["12.0.6024.0"] * 5), self.NOW)
        self.assertEqual(text, "no security updates any more for I0 SQL Server 2014, I1 SQL Server 2014, I2 SQL Server 2014")

    def test_a_host_with_none_and_a_host_that_sent_nothing(self):
        self.assertEqual(SQ.row({"sql_server": {"instances": []}}, self.NOW), ("ok", "no SQL Server instance"))
        for junk in (None, {}, [], 5, "x", {"sql_server": 5}, {"sql_server": {"instances": "x"}}, {"sql_server": {}}):
            self.assertIsNone(SQ.row(junk, self.NOW), junk)

    def test_a_stored_row_that_is_not_an_instance_does_not_stop_the_row(self):
        got = SQ.row({"sql_server": {"instances": [None, 5, "x", {"name": "A"}, {"name": "B", "build": "16.0.4135.4"}]}}, self.NOW)
        self.assertEqual(got, ("ok", "B 16.0.4135.4"))

    def test_the_summary_for_fleet_knowledge(self):
        self.assertEqual(SQ.summary(self.stored("16.0.4135.4")["sql_server"], self.NOW), "1 instance: SQL Server 2022")
        self.assertEqual(SQ.summary(self.stored("16.0.4135.4", "13.0.1601.5")["sql_server"], self.NOW),
                         "2 instances: SQL Server 2022; SQL Server 2016 (security updates ended 2026-07-14), no update installed")
        self.assertEqual(SQ.summary(self.stored("13.0.5026.0")["sql_server"], day("2026-02-01")), "1 instance: SQL Server 2016 (security updates end 2026-07-14)")
        self.assertEqual(SQ.summary({"instances": []}, self.NOW), "no SQL Server instance")
        self.assertEqual(SQ.summary({"instances": [{"name": "A", "build": "8.0.2039.0"}]}, self.NOW), "1 instance: an unknown release")
        for junk in (None, 5, "x", [], {}, {"instances": "x"}):
            self.assertIsNone(SQ.summary(junk, self.NOW), junk)

    def test_the_summary_never_names_an_instance(self):
        got = SQ.summary(SQ.clean({"instances": [{"name": "PAYROLL_PROD", "build": "16.0.4135.4", "edition": "Enterprise"}]}), self.NOW)
        self.assertNotIn("PAYROLL", got)
        self.assertNotIn("Enterprise", got)


class TestTheRowsOfTheExplorer(unittest.TestCase):
    NOW = day("2026-11-25")

    def host(self, name, *instances, **extra):
        return dict({"name": name, "group": "db", "site": "hq", "os": "Windows Server 2022", "monitored": True,
                     "sysinfo": {"sql_server": SQ.clean({"instances": [dict({"edition": "Standard"}, **i) for i in instances]})}}, **extra)

    def test_one_row_for_each_instance_with_what_the_build_says(self):
        devs = {"d1": self.host("sql01", {"name": "MSSQLSERVER", "build": "16.0.4135.4", "wow64": False}, {"name": "SQLEXPRESS", "build": "13.0.1601.5"})}
        rows = SQ.explorer_rows(devs, self.NOW)
        self.assertEqual([(r["instance"], r["product"], r["support"], r["support_end"], r["rtm"]) for r in rows],
                         [("MSSQLSERVER", "SQL Server 2022", "supported", "2033-01-11", False), ("SQLEXPRESS", "SQL Server 2016", "ended", "2026-07-14", True)])
        first = rows[0]
        self.assertEqual((first["device_id"], first["device_name"], first["group"], first["site"], first["os"], first["monitored"], first["edition"], first["wow64"]),
                         ("d1", "sql01", "db", "hq", "Windows Server 2022", True, "Standard", False))
        self.assertIsNone(rows[1]["wow64"], "an agent that did not say is not a 64-bit instance")

    def test_behind_is_a_comparison_with_the_newest_build_of_the_same_release_on_the_hosts_given(self):
        devs = {"d1": self.host("sql01", {"name": "A", "build": "16.0.4135.4"}), "d2": self.host("sql02", {"name": "A", "build": "16.0.4195.2"}),
                "d3": self.host("sql03", {"name": "A", "build": "15.0.4430.1"}), "d4": self.host("sql04", {"name": "A", "build": "16.0.4195.2"})}
        got = {r["device_name"]: (r["behind"], r["newest_build"]) for r in SQ.explorer_rows(devs, self.NOW)}
        self.assertEqual(got, {"sql01": (True, "16.0.4195.2"), "sql02": (False, "16.0.4195.2"), "sql03": (False, "15.0.4430.1"), "sql04": (False, "16.0.4195.2")})

    def test_nothing_outside_the_hosts_given_is_compared(self):
        mine = {"d1": self.host("mine", {"name": "A", "build": "16.0.4135.4"})}
        rows = SQ.explorer_rows(mine, self.NOW)
        self.assertEqual((rows[0]["behind"], rows[0]["newest_build"]), (False, "16.0.4135.4"), "a newer build on a host that is not in the set is not known to it")

    def test_a_release_and_the_next_one_are_not_compared(self):
        devs = {"d1": self.host("a", {"name": "A", "build": "15.0.4430.1"}), "d2": self.host("b", {"name": "A", "build": "16.0.1000.6"}), "d3": self.host("c", {"name": "A", "build": "10.50.6000.34"}),
                "d4": self.host("d", {"name": "A", "build": "10.0.6556.0"})}
        got = {r["device_name"]: r["behind"] for r in SQ.explorer_rows(devs, self.NOW)}
        self.assertEqual(got, {"a": False, "b": False, "c": False, "d": False}, "2008 and 2008 R2 are two releases")

    def test_the_rows_are_in_the_order_of_the_host_names(self):
        devs = {"d1": self.host("Bravo", {"name": "A", "build": "16.0.4135.4"}), "d9": self.host("alpha", {"name": "B", "build": "16.0.4135.4"}, {"name": "A", "build": "16.0.4135.4"})}
        self.assertEqual([(r["device_name"], r["instance"]) for r in SQ.explorer_rows(devs, self.NOW)], [("alpha", "A"), ("alpha", "B"), ("Bravo", "A")], "not the order the hosts were stored in")

    def test_a_host_that_sent_none_or_something_else_has_no_row_and_nothing_stops_the_builder(self):
        devs = {"a": {"name": "none", "sysinfo": {"sql_server": {"instances": []}}}, "b": {"name": "never", "sysinfo": {}}, "c": None, "d": {"sysinfo": None},
                "e": {"name": "wrong", "sysinfo": {"sql_server": 5}}, "f": self.host("ok", {"name": "A", "build": "16.0.4135.4"})}
        self.assertEqual([r["device_name"] for r in SQ.explorer_rows(devs, self.NOW)], ["ok"])
        for junk in (None, [], "x", 5):
            self.assertEqual(SQ.explorer_rows(junk, self.NOW), [])

    def test_a_host_without_a_name_is_listed_by_its_id(self):
        devs = {"d7": {"sysinfo": {"sql_server": SQ.clean({"instances": [{"name": "A", "build": "16.0.4135.4"}]})}}}
        self.assertEqual(SQ.explorer_rows(devs, self.NOW)[0]["device_name"], "d7")

    def test_a_host_that_is_not_monitored_is_flagged_and_still_listed(self):
        devs = {"d1": self.host("quiet", {"name": "A", "build": "16.0.4135.4"}, monitored=False)}
        self.assertIs(SQ.explorer_rows(devs, self.NOW)[0]["monitored"], False)


# ── the agent ───────────────────────────────────────────────────────────────────────────────────────────────────────────


def instance_keys(instance_id="MSSQL16.MSSQLSERVER", name="MSSQLSERVER", current: str | None = "16.0.4135.4", patch: str | None = "16.0.4135.4", version: str | None = "16.0.1000.6", edition="Standard Edition (64-bit)"):
    """What the setup of one instance writes: the name list, the version the engine reports and the setup values."""
    setup = {"PatchLevel": patch, "Version": version, "Edition": edition}
    tree = {ROOT_KEY + "\\" + instance_id + "\\Setup": {k: (v, SZ) for k, v in setup.items() if v is not None}}
    if current is not None:
        tree[ROOT_KEY + "\\" + instance_id + "\\MSSQLServer\\CurrentVersion"] = {"CurrentVersion": (current, SZ)}
    return tree


def names(**pairs):
    return {ROOT_KEY + "\\Instance Names\\SQL": {n: (i, SZ) for n, i in pairs.items()}}


def merged(*trees):
    out = {}
    for t in trees:
        for k, v in t.items():
            out.setdefault(k, {}).update(v)
    return out


def get(tree, tree32=None):
    fake = S.FakeWinreg(tree, tree32=tree32)
    with mock.patch.dict(sys.modules, {"winreg": fake}):
        return agent.get_sql_server(), fake


class TestTheAgentReadsTheRegistry(unittest.TestCase):
    def test_a_default_instance(self):
        got, fake = get(merged(names(MSSQLSERVER="MSSQL16.MSSQLSERVER"), instance_keys()))
        self.assertEqual(got, {"instances": [{"name": "MSSQLSERVER", "build": "16.0.4135.4", "edition": "Standard Edition (64-bit)", "wow64": False}]})
        self.assertEqual(fake.leaked, [], "every key it opened was closed")
        self.assertFalse(fake.wrote)
        self.assertEqual(fake.reached_for, [], "nothing of the registry module was used that this stand-in does not read")

    def test_the_name_keeps_the_case_it_was_written_in(self):
        got, _ = get(merged(names(SqlExpress="MSSQL15.SqlExpress"), instance_keys("MSSQL15.SqlExpress", current="15.0.2000.5")))
        self.assertEqual(got["instances"][0]["name"], "SqlExpress")

    def test_named_instances_are_listed_by_name(self):
        tree = merged(names(SQLEXPRESS="MSSQL15.SQLEXPRESS", MSSQLSERVER="MSSQL16.MSSQLSERVER", ALPHA="MSSQL14.ALPHA"), instance_keys(), instance_keys("MSSQL15.SQLEXPRESS", current="15.0.2000.5"),
                      instance_keys("MSSQL14.ALPHA", current="14.0.3456.2"))
        got, _ = get(tree)
        self.assertEqual([(r["name"], r["build"]) for r in got["instances"]], [("ALPHA", "14.0.3456.2"), ("MSSQLSERVER", "16.0.4135.4"), ("SQLEXPRESS", "15.0.2000.5")])

    def test_the_build_is_the_one_the_engine_reports_and_then_the_patch_level_and_then_the_version(self):
        for current, patch, version, want in (("16.0.4135.4", "16.0.4000.1", "16.0.1000.6", "16.0.4135.4"), (None, "16.0.4000.1", "16.0.1000.6", "16.0.4000.1"),
                                              (None, None, "16.0.1000.6", "16.0.1000.6"), ("junk", "16.0.4000.1", "16.0.1000.6", "16.0.4000.1"), ("", "x", "16.0.1000.6", "16.0.1000.6")):
            with self.subTest(current=current, patch=patch, version=version):
                got, _ = get(merged(names(MSSQLSERVER="MSSQL16.MSSQLSERVER"), instance_keys(current=current, patch=patch, version=version)))
                self.assertEqual(got["instances"][0]["build"], want)

    def test_an_instance_with_no_readable_build_is_left_out(self):
        got, _ = get(merged(names(MSSQLSERVER="MSSQL16.MSSQLSERVER", OTHER="MSSQL16.OTHER"), instance_keys(current="x", patch="y", version="z"), instance_keys("MSSQL16.OTHER")))
        self.assertEqual([r["name"] for r in got["instances"]], ["OTHER"])
        got, _ = get(names(GONE="MSSQL16.GONE"))
        self.assertEqual(got, {"instances": []}, "an instance whose keys are gone")

    def test_a_value_of_the_wrong_kind_is_not_text(self):
        tree = merged(names(MSSQLSERVER="MSSQL16.MSSQLSERVER"), instance_keys(edition=5))
        tree[ROOT_KEY + "\\MSSQL16.MSSQLSERVER\\Setup"]["edition"] = (5, DWORD)
        got, _ = get(tree)
        self.assertEqual(got["instances"][0]["edition"], "")
        tree = merged({ROOT_KEY + "\\Instance Names\\SQL": {"MSSQLSERVER": (7, DWORD), "OK": ("MSSQL16.OK", SZ)}}, instance_keys("MSSQL16.OK"))
        got, _ = get(tree)
        self.assertEqual([r["name"] for r in got["instances"]], ["OK"], "an instance id that is not text is not an id")

    def test_hostile_names_and_ids_are_not_used(self):
        bad = {"has space": "MSSQL16.A", "a;b": "MSSQL16.B", "x" * 65: "MSSQL16.C", "OK": "MSSQL16.D;rm", "OK2": "..\\..\\x", "OK3": "MSSQL16.E" + "x" * 70}
        tree = merged({ROOT_KEY + "\\Instance Names\\SQL": {k: (v, SZ) for k, v in bad.items()}}, *[instance_keys(v) for v in bad.values()])
        got, _ = get(tree)
        self.assertEqual(got, {"instances": []})

    def test_a_32_bit_instance_is_found_in_its_own_view_and_a_name_in_both_views_is_one_instance(self):
        t32 = merged(names(LEGACY="MSSQL12.LEGACY", MSSQLSERVER="MSSQL16.MSSQLSERVER"), instance_keys("MSSQL12.LEGACY", current="12.0.6024.0"), instance_keys(current="16.0.1000.6"))
        t64 = merged(names(MSSQLSERVER="MSSQL16.MSSQLSERVER"), instance_keys())
        got, _ = get(t64, t32)
        self.assertEqual([(r["name"], r["build"], r["wow64"]) for r in got["instances"]], [("LEGACY", "12.0.6024.0", True), ("MSSQLSERVER", "16.0.4135.4", False)], "the 64-bit view wins")
        got, _ = get({}, t32)
        self.assertEqual([r["wow64"] for r in got["instances"]], [True, True])

    def test_a_host_with_no_sql_server_says_none(self):
        for tree in ({}, {ROOT_KEY + "\\Other": {"x": ("1", SZ)}}, {ROOT_KEY + "\\Instance Names\\RS": {"R": ("RS16.R", SZ)}}):
            got, _ = get(tree)
            self.assertEqual(got, {"instances": []}, tree)

    def test_only_the_database_engine_is_listed(self):
        tree = merged(names(MSSQLSERVER="MSSQL16.MSSQLSERVER"), instance_keys(), {ROOT_KEY + "\\Instance Names\\OLAP": {"MSSQLSERVER": ("MSAS16.MSSQLSERVER", SZ)}})
        got, _ = get(tree)
        self.assertEqual([r["name"] for r in got["instances"]], ["MSSQLSERVER"])

    def test_keys_that_cannot_be_read_are_not_none(self):
        class Denied(S.FakeWinreg):
            def OpenKey(self, key, sub_key, reserved=0, access=0x20019):  # noqa: N802
                if "instance names" in sub_key.lower():
                    raise PermissionError(5, "Access is denied")
                return super().OpenKey(key, sub_key, reserved, access)

        with mock.patch.dict(sys.modules, {"winreg": Denied(merged(names(MSSQLSERVER="MSSQL16.MSSQLSERVER"), instance_keys()))}):
            self.assertEqual(agent.get_sql_server(), {}, "could not look is not 'there is none'")

        class OneViewDenied(S.FakeWinreg):
            def OpenKey(self, key, sub_key, reserved=0, access=0x20019):  # noqa: N802
                if "instance names" in sub_key.lower() and access & self.KEY_WOW64_32KEY:
                    raise PermissionError(5, "Access is denied")
                return super().OpenKey(key, sub_key, reserved, access)

        t = merged(names(MSSQLSERVER="MSSQL16.MSSQLSERVER"), instance_keys())
        with mock.patch.dict(sys.modules, {"winreg": OneViewDenied(t, tree32=t)}):
            self.assertEqual([r["name"] for r in agent.get_sql_server()["instances"]], ["MSSQLSERVER"], "what the other view holds is still reported")

    def test_off_windows_there_is_no_registry_and_no_answer(self):
        with mock.patch.dict(sys.modules, {"winreg": None}):
            self.assertEqual(agent.get_sql_server(), {})

    def test_at_most_sixteen_instances(self):
        pairs = {"I%02d" % n: "MSSQL16.I%02d" % n for n in range(40)}
        tree = merged({ROOT_KEY + "\\Instance Names\\SQL": {k: (v, SZ) for k, v in pairs.items()}}, *[instance_keys(v) for v in pairs.values()])
        got, _ = get(tree)
        self.assertEqual(len(got["instances"]), agent.MAX_SQL_INSTANCES)
        self.assertEqual(got["instances"][0]["name"], "I00")

    def test_an_edition_is_cut(self):
        got, _ = get(merged(names(MSSQLSERVER="MSSQL16.MSSQLSERVER"), instance_keys(edition="E" * 500)))
        self.assertEqual(len(got["instances"][0]["edition"]), 80)

    def test_the_agent_and_the_server_say_the_same_about_what_an_instance_is(self):
        self.assertEqual(agent.MAX_SQL_INSTANCES, SQ.MAX_INSTANCES)
        for name in ("MSSQLSERVER", "SQL$2019#a@b-c_d", "x" * 64, "x" * 65, "has space", "a;b", "", "é"):
            self.assertEqual(bool(agent._SQL_NAME.fullmatch(name)), bool(SQ._INSTANCE.fullmatch(name)), name)
        for build in ("16.0.4135.4", "16.0.4135", "16.0", "16.0.123456", "１６.0.1", "a.b.c", "160.0.1", "123456789.0.1", "16.100.1", "16.0.1.123456"):
            self.assertEqual(bool(agent._SQL_BUILD.fullmatch(build)), SQ.parse_build(build) is not None, build)

    def test_the_agent_sends_it_with_the_system_information(self):
        src = (_ROOT / "client" / "remotepower-agent-win.py").read_text(encoding="utf-8")
        self.assertEqual(src.count("info['sql_server'] = sql"), 1)
        i = src.index("info['sql_server'] = sql")
        self.assertIn("get_sql_server()", src[i - 200 : i])
        self.assertGreater(i, src.rindex("def collect_sysinfo", 0, i), "inside collect_sysinfo")
        self.assertLess(src.index("except Exception:", i) - i, 120, "a failed probe does not stop the report")


# ── the server ──────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestTheHeartbeat(unittest.TestCase):
    TOKEN = "token-sql"

    def setUp(self):
        api.save(api.DEVICES_FILE, {"ws": {"name": "sql-host", "hostname": "sql-host", "os": "Windows Server 2022", "token": self.TOKEN, "last_seen": int(time.time()),
                                           "enrolled": int(time.time()), "tags": [], "group": "", "sysinfo": {}, "agentless": False}})
        api._LOAD_CACHE.clear()
        self.addCleanup(lambda: (api.save(api.DEVICES_FILE, {}), api._LOAD_CACHE.clear()))

    def stored(self):
        api._LOAD_CACHE.clear()
        return api.load(api.DEVICES_FILE)["ws"].get("sysinfo") or {}

    def beat(self, **si):
        status, body = S.beat(api, "ws", self.TOKEN, dict({"hostname": "sql-host"}, **si))
        self.assertEqual(status, 200, body)

    def test_the_report_is_stored_cleaned_and_replaced_by_the_next_one(self):
        self.beat(sql_server={"instances": [{"name": "MSSQLSERVER", "build": "16.0.4135", "edition": "Standard"}, {"name": "bad name", "build": "16.0.1.1"}]})
        self.assertEqual(self.stored()["sql_server"], {"instances": [{"name": "MSSQLSERVER", "build": "16.0.4135.0", "edition": "Standard"}]})
        self.beat(sql_server={"instances": []})
        self.assertEqual(self.stored()["sql_server"], {"instances": []})
        self.beat()
        self.assertNotIn("sql_server", self.stored())

    def test_what_a_host_makes_up_is_cleaned(self):
        self.beat(sql_server={"instances": [{"name": "<script>", "build": "16.0.1.1"}] + [{"name": "I%d" % n, "build": "16.0.4135.4", "edition": "E" * 9999} for n in range(100)], "extra": "y" * 99999})
        got = self.stored()["sql_server"]
        self.assertEqual(set(got), {"instances"})
        self.assertEqual(len(got["instances"]), 16)
        self.assertEqual(len(got["instances"][0]["edition"]), 80)
        for raw in ("x", 5, [1], None, {"instances": "x"}):
            self.beat(sql_server=raw)
            self.assertNotIn("sql_server", self.stored())

    def test_the_hosts_list_still_carries_it_because_it_is_small(self):
        self.beat(sql_server={"instances": [{"name": "A", "build": "16.0.4135.4"}]})
        status, body = S.call(api, api.handle_devices_list)
        self.assertEqual(next(r for r in body if r["id"] == "ws")["sysinfo"]["sql_server"]["instances"][0]["name"], "A")

    def test_the_checks_page_shows_the_row(self):
        self.beat(sql_server={"instances": [{"name": "SQLEXPRESS", "build": "13.0.1601.5"}]})
        status, body = S.call(api, api.handle_device_checks, "ws")
        self.assertEqual(status, 200, body)
        rows = {r["key"]: r for r in (body["checks"] if isinstance(body, dict) else body)}
        self.assertEqual((rows["sql_server"]["name"], rows["sql_server"]["group"]), ("SQL Server", "patch"))
        self.assertEqual(rows["sql_server"]["status"], SQ.row({"sql_server": self.stored()["sql_server"]})[0])
        self.assertIn("SQLEXPRESS SQL Server 2016", rows["sql_server"]["output"])
        self.beat()
        status, body = S.call(api, api.handle_device_checks, "ws")
        self.assertNotIn("sql_server", {r["key"] for r in (body["checks"] if isinstance(body, dict) else body)})

    def test_the_row_is_read_at_the_time_the_page_was_given(self):
        dev = {"last_seen": int(time.time()), "sysinfo": {"sql_server": SQ.clean({"instances": [{"name": "A", "build": "13.0.5026.0"}]})}}
        early = {r["key"]: r for r in checks._host_checks("ws", dev, now=day("2026-02-01"))}["sql_server"]
        late = {r["key"]: r for r in checks._host_checks("ws", dev, now=day("2026-08-01"))}["sql_server"]
        self.assertEqual((early["status"], early["output"]), ("warning", "security updates end soon for A SQL Server 2016"))
        self.assertEqual((late["status"], late["output"]), ("critical", "no security updates any more for A SQL Server 2016"))

    def test_the_row_can_be_switched_off_like_any_other(self):
        dev = {"last_seen": int(time.time()), "sysinfo": {"sql_server": SQ.clean({"instances": [{"name": "A", "build": "16.0.4135.4"}]})}}
        rows = {r["key"]: r for r in checks._host_checks("ws", dev, now=int(time.time()), disabled=["sql_server"])}
        self.assertIs(rows["sql_server"]["enabled"], False)


class TestTheCorpusKnowsIt(unittest.TestCase):
    """tests/test_v643_rag_signal_coverage.py reads a persisted signal that is in no chunk of the corpus as forgotten."""

    def docs(self, **si):
        host = {"id": "w1", "name": "SQL-ONE", "os": "Windows Server 2022", "last_seen": int(time.time()), "monitored": True, "sysinfo": si}
        return {d["id"]: d["text"] for d in rag_index.build_live_state_corpus([host], now=int(time.time()))}

    def test_the_release_and_the_support_are_in_the_patch_chunk_and_no_instance_name_is(self):
        stored = SQ.clean({"instances": [{"name": "PAYROLL_PROD", "build": "11.0.6020.0", "edition": "Enterprise"}]})
        text = self.docs(packages={"manager": "windows-update", "upgradable": 0}, sql_server=stored)["live/w1#patches"]
        self.assertIn("SQL Server: 1 instance: SQL Server 2012 (security updates ended 2022-07-12)", text)
        self.assertNotIn("PAYROLL", text)

    def test_the_line_is_read_at_the_time_the_builder_was_given(self):
        host = {"id": "w1", "name": "SQL-ONE", "os": "Windows Server 2022", "last_seen": day("2026-02-01"), "monitored": True,
                "sysinfo": {"packages": {"manager": "windows-update", "upgradable": 0}, "sql_server": SQ.clean({"instances": [{"name": "A", "build": "13.0.5026.0"}]})}}
        early = {d["id"]: d["text"] for d in rag_index.build_live_state_corpus([host], now=day("2026-02-01"))}["live/w1#patches"]
        late = {d["id"]: d["text"] for d in rag_index.build_live_state_corpus([host], now=day("2026-08-01"))}["live/w1#patches"]
        self.assertIn("SQL Server 2016 (security updates end 2026-07-14)", early)
        self.assertIn("SQL Server 2016 (security updates ended 2026-07-14)", late)

    def test_a_host_that_sent_none_has_no_line_and_no_stored_shape_stops_the_builder(self):
        self.assertNotIn("SQL Server", "\n".join(self.docs(packages={"manager": "windows-update", "upgradable": 1}).values()))
        self.assertIn("SQL Server: no SQL Server instance", self.docs(packages={"manager": "windows-update", "upgradable": 1}, sql_server={"instances": []})["live/w1#patches"])
        for junk in ("x", 5, [1], {}, {"instances": "x"}, {"instances": [None, 5]}):
            with self.subTest(junk=junk):
                docs = self.docs(packages={"manager": "windows-update", "upgradable": 1}, sql_server=junk)
                self.assertGreater(len(docs), 0)


class TestTheEntity(RequestCase):
    BUILD = {"name": "MSSQLSERVER", "edition": "Standard Edition (64-bit)", "wow64": False}

    def host(self, name, tenant=None, group="db", instances=(), os_name="Windows Server 2022"):
        rec = {"name": name, "group": group, "os": os_name, "monitored": True, "last_seen": int(time.time()), "sysinfo": {"sql_server": SQ.clean({"instances": [dict(self.BUILD, **i) for i in instances]})}}
        if tenant:
            rec["tenant"] = tenant
        return rec

    def setUp(self):
        super().setUp()
        self.devices = {
            "a1": self.host("acme-sql1", "acme", "prod", [{"build": "16.0.4135.4"}, {"name": "SQLEXPRESS", "build": "13.0.1601.5"}]),
            "a2": self.host("acme-sql2", "acme", "dev", [{"build": "16.0.4195.2"}]),
            "g1": self.host("globex-sql1", "globex", "prod", [{"build": "16.0.4300.1"}]),
            "lin": dict(self.host("linux1", "acme", "prod", []), os="Ubuntu 24.04", sysinfo={}),
        }
        self.put(self.devices)

    def rows(self, where=None, token="k", **kw):
        body = {"entity": "sql_servers", "limit": 2000}
        if where:
            body["where"] = where
        body.update(kw)
        status, out = self.request("/api/query", "POST", token=token, body=body)
        self.assertEqual(status, 200, out)
        return out["rows"]

    def test_it_is_listed_with_its_fields(self):
        status, out = self.request("/api/query/fields")
        self.assertEqual(status, 200, out)
        self.assertEqual(sorted(out["entities"]["sql_servers"]), sorted(self.api._QE_SQL_FIELDS))
        self.assertEqual(sorted(self.api._QE_SQL_FIELDS), sorted(["device_id", "device_name", "group", "site", "os", "monitored", "instance", "edition", "build", "product", "support", "support_end",
                                                                  "rtm", "wow64", "newest_build", "behind"]))
        self.assertIn("sql_servers", self.api._qe_entity_names())

    def test_the_population_is_not_empty(self):
        """Control: every comparison below passes against an empty row set."""
        self.assertEqual(sorted((r["device_name"], r["instance"]) for r in self.rows()),
                         [("acme-sql1", "MSSQLSERVER"), ("acme-sql1", "SQLEXPRESS"), ("acme-sql2", "MSSQLSERVER"), ("globex-sql1", "MSSQLSERVER")])

    def test_what_the_build_says_is_in_the_row_and_the_rows_are_scalars(self):
        by = {(r["device_name"], r["instance"]): r for r in self.rows()}
        old = by[("acme-sql1", "SQLEXPRESS")]
        self.assertEqual((old["product"], old["support"], old["support_end"], old["rtm"], old["build"]), ("SQL Server 2016", "ended", "2026-07-14", True, "13.0.1601.5"))
        for r in by.values():
            self.assertFalse([k for k, v in r.items() if isinstance(v, (dict, list, tuple, set))], r)

    def test_a_question_about_support_and_about_being_behind(self):
        self.assertEqual(sorted(r["instance"] + "@" + r["device_name"] for r in self.rows({"field": "support", "op": "eq", "value": "ended"})), ["SQLEXPRESS@acme-sql1"])
        self.assertEqual([r["device_name"] for r in self.rows({"field": "rtm", "op": "eq", "value": True})], ["acme-sql1"])
        behind = sorted((r["device_name"], r["instance"], r["newest_build"]) for r in self.rows({"field": "behind", "op": "eq", "value": True}))
        self.assertEqual(behind, [("acme-sql1", "MSSQLSERVER", "16.0.4300.1"), ("acme-sql2", "MSSQLSERVER", "16.0.4300.1")], "the operator sees every host: the newest build is globex's")

    def test_a_tenants_administrator_reads_its_own_hosts_and_compares_against_them_only(self):
        self.put(self.devices, tenancy_enforced=True)
        rows = {(r["device_name"], r["instance"]): r for r in self.rows(token="ta")}
        self.assertEqual(sorted(rows), [("acme-sql1", "MSSQLSERVER"), ("acme-sql1", "SQLEXPRESS"), ("acme-sql2", "MSSQLSERVER")])
        self.assertEqual(rows[("acme-sql1", "MSSQLSERVER")]["newest_build"], "16.0.4195.2", "the globex host's newer build is not known to them")
        self.assertTrue(rows[("acme-sql1", "MSSQLSERVER")]["behind"])
        self.assertNotIn("4300", repr(rows))

    def test_the_other_tenant_sees_its_own(self):
        self.put(self.devices, tenancy_enforced=True)
        self.assertEqual([r["device_name"] for r in self.rows(token="tb")], ["globex-sql1"])

    def test_a_role_scoped_to_a_group_reads_that_group_only(self):
        rows = self.rows(token="ro")
        self.assertEqual(sorted({r["device_name"] for r in rows}), ["acme-sql1", "globex-sql1"], "the group prod, and nothing of the group dev")
        self.assertEqual({r["group"] for r in rows}, {"prod"})
        self.assertEqual({r["newest_build"] for r in rows if r["instance"] == "MSSQLSERVER"}, {"16.0.4300.1"}, "compared with the hosts of the group it can read")


if __name__ == "__main__":
    unittest.main()
