#!/usr/bin/env python3
"""A Windows host's count of security updates (8.0.2, data binding).

`packages.security_updates` is the number of pending updates the platform itself calls security fixes: apt's security pocket, `dnf --security`, arch-audit.
Twenty readers use it (the risk score, the patch control of the compliance report, the Patches page and its CSV and XML, the Fleet Query facet, the Data Explorer, the
checks row, the advisory, the RAG corpus and the AI context), and the Windows agent never sent it, so each of them took a Windows host for one that had not said. The agent
does send, since 8.0.2, what each pending update is: its categories and the severity Microsoft rates it with (`wu_detail`). The server now counts from that: an update in the
category Security Updates, or one that has a severity (only a security bulletin has one).

The producer is the Windows agent's own: its collector runs on the PowerShell answer the search prints (the answer of `test_v802_windows_update_detail`, shaped as Windows Update
writes it), and the dictionary it builds goes through the real heartbeat. The readers are the real ones, each driven on the stored host.
"""
import copy
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path

os.environ.setdefault("RP_DATA_DIR", tempfile.mkdtemp(prefix="rp-winsec-"))

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
for _p in (str(_ROOT / "server" / "cgi-bin"), str(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import rag_index  # noqa: E402
import win_host_support as S  # noqa: E402
import windows_host as wh  # noqa: E402

import api  # noqa: E402
import test_v802_windows_update_detail as D  # noqa: E402  (the agent's search on a canned answer, and the answer)

TOKEN = "token-win-security"


def _row(**kw):
    row = {"title": "an update", "kb": [], "severity": "unspecified", "categories": []}
    row.update(kw)
    return row


class TestTheCount(unittest.TestCase):

    def test_the_category_and_the_severity_are_what_a_security_fix_has(self):
        detail = {"updates": [
            _row(categories=["Security Updates", "Windows 11"]),
            _row(categories=["Update Rollups"]),
            _row(severity="important", categories=["Updates"]),
            _row(categories=["  SECURITY updates "]),
            _row(severity="unspecified", categories=["Critical Updates"]),
            _row(severity="low"),
        ]}
        self.assertEqual(wh.security_count(detail), 4)

    def test_what_is_not_a_report_is_not_a_count(self):
        for junk in (None, {}, 5, "x", [], {"updates": "x"}, {"updates": None}, {"history": []}):
            with self.subTest(junk=junk):
                self.assertIsNone(wh.security_count(junk))
        self.assertEqual(wh.security_count({"updates": []}), 0, "a search that found nothing is a zero")

    def test_a_row_that_is_not_a_map_is_not_an_update(self):
        self.assertEqual(wh.security_count({"updates": [None, 5, "x", ["Security Updates"], _row(severity="critical")]}), 1)

    def test_a_category_that_is_not_text_and_a_severity_that_is_not_a_word_count_for_nothing(self):
        detail = {"updates": [{"categories": [["Security Updates"], 5, None]}, {"categories": "Security Updates"}, {"severity": ["critical"]}, {"severity": "Critical"}, {"severity": "catastrophic"}]}
        self.assertEqual(wh.security_count(detail), 0)

    def test_apply_puts_the_count_beside_the_pending_count_and_never_above_it(self):
        si = {"packages": {"manager": "windows-update", "upgradable": 2, "security_updates": None},
              "wu_detail": {"updates": [_row(severity="critical"), _row(severity="critical"), _row(severity="critical")]}}
        self.assertTrue(wh.apply_security_count(si))
        self.assertEqual(si["packages"]["security_updates"], 2, "the host's own count of pending updates is the ceiling")

    def test_a_number_that_is_there_stands(self):
        for had in (0, 4):
            si = {"packages": {"manager": "windows-update", "upgradable": 9, "security_updates": had}, "wu_detail": {"updates": [_row(severity="critical")]}}
            with self.subTest(had=had):
                self.assertFalse(wh.apply_security_count(si))
                self.assertEqual(si["packages"]["security_updates"], had)

    def test_a_bool_is_not_a_number(self):
        si = {"packages": {"manager": "windows-update", "upgradable": 3, "security_updates": True}, "wu_detail": {"updates": [_row(severity="critical")]}}
        self.assertTrue(wh.apply_security_count(si))
        self.assertEqual(si["packages"]["security_updates"], 1)

    def test_another_manager_and_a_report_with_no_detail_are_left_alone(self):
        for pk in ({"manager": "apt", "upgradable": 3, "security_updates": None}, {"manager": "windows-update", "upgradable": 3, "security_updates": None}):
            si = {"packages": pk, "wu_detail": {"updates": [_row(severity="critical")]}} if pk["manager"] == "apt" else {"packages": pk}
            with self.subTest(manager=pk["manager"]):
                self.assertFalse(wh.apply_security_count(si))
                self.assertIsNone(si["packages"]["security_updates"])
        for si in ({}, {"packages": None}, {"packages": []}, {"packages": "x"}):
            with self.subTest(si=si):
                self.assertFalse(wh.apply_security_count(si))


class _Fleet(unittest.TestCase):
    def setUp(self):
        now = int(time.time())

        def host(name, os_text):
            return {"name": name, "hostname": name, "os": os_text, "token": TOKEN, "last_seen": now, "enrolled": now, "tags": [], "group": "", "sysinfo": {}, "agentless": False}

        api.save(api.DEVICES_FILE, {"win": host("win-host", "Windows 11"), "lin": host("lin-host", "Ubuntu 24.04")})
        api._LOAD_CACHE.clear()

    def beat(self, dev, out, rc=0):
        status, body = S.beat(api, dev, TOKEN, D.collect(out, rc))
        self.assertEqual(status, 200, body)

    def stored(self, dev="win"):
        api._LOAD_CACHE.clear()
        return api.load(api.DEVICES_FILE)[dev]


class TestTheHeartbeat(_Fleet):

    def test_the_agents_own_search_gives_a_windows_host_its_count(self):
        sent = D.collect(D.OUTPUT)
        self.assertIsNone(sent["packages"].get("security_updates"), "the agent sends none: that is the gap")
        self.beat("win", D.OUTPUT)
        pk = self.stored()["sysinfo"]["packages"]
        # the cumulative update is in the category Security Updates; the removal tool is an update rollup; the Defender definition is not a pending update
        self.assertEqual((pk["upgradable"], pk["security_updates"]), (2, 1))

    def test_a_search_that_failed_leaves_the_count_the_last_one_made(self):
        self.beat("win", D.OUTPUT)
        self.beat("win", "RP_WU_ERROR:80070005:PermissionDenied\r\n", rc=3)
        si = self.stored()["sysinfo"]
        self.assertFalse(si["wu_search"]["ok"])
        self.assertEqual(si["packages"]["security_updates"], 1)

    def test_a_search_that_worked_and_found_nothing_is_a_zero(self):
        self.beat("win", D.OUTPUT)
        self.beat("win", "")
        self.assertEqual(self.stored()["sysinfo"]["packages"]["security_updates"], 0)

    def test_a_host_of_another_manager_keeps_what_its_package_manager_said(self):
        sysinfo = {"hostname": "lin-host", "packages": {"manager": "apt", "upgradable": 4, "security_updates": 3}, "wu_detail": {"updates": [_row(severity="critical")] * 9}}
        self.assertEqual(S.beat(api, "lin", TOKEN, sysinfo)[0], 200)
        self.assertEqual(self.stored("lin")["sysinfo"]["packages"]["security_updates"], 3)
        sysinfo["packages"]["security_updates"] = None
        self.assertEqual(S.beat(api, "lin", TOKEN, sysinfo)[0], 200)
        self.assertIsNone(self.stored("lin")["sysinfo"]["packages"]["security_updates"], "an apt host that was not told has none; its detail is not a Windows report")


class TestTheReaders(_Fleet):
    """Each reader of the count, on the host the heartbeat stored."""

    def setUp(self):
        super().setUp()
        self.beat("win", D.OUTPUT)
        self.dev = self.stored()

    def test_the_risk_score_counts_it(self):
        risk = api._device_risk("win", self.dev, {}, {}, {}, int(time.time()), 180)
        kinds = {f["kind"]: f for f in risk["factors"]}
        self.assertIn("security_updates", kinds)
        self.assertIn("1 security update", kinds["security_updates"]["detail"])

    def test_the_patch_control_of_the_compliance_report_counts_the_host_as_assessed(self):
        facts = api._compliance_facts({"win": self.dev})
        self.assertEqual((facts["security_data_devices"], facts["security_pending_hosts"]), (1, 1))

    def test_the_data_explorer_and_the_fleet_query_facet_read_it(self):
        rows = {r["device_id"]: r for r in api._qe_devices_rows()}
        self.assertEqual(rows["win"]["security_updates"], 1)
        self.assertIsNone(rows["lin"]["security_updates"], "a host that never reported is not a zero")

    def test_the_checks_row_says_how_many_are_security_fixes(self):
        rows = {r["key"]: r for r in api.checks_mod._host_checks("win", self.dev, now=int(time.time()))}
        self.assertIn("1 security", rows["patches"]["output"])

    def test_the_patch_report_of_the_host_carries_it(self):
        status, body = S.call(api, api.handle_patch_report_device, "win")
        self.assertEqual(status, 200, body)
        self.assertEqual(body["security_updates"], 1)

    def test_fleet_knowledge_says_it(self):
        text = "\n".join(d.get("text", "") for d in rag_index.build_live_state_corpus([dict(self.dev, id="win")], now=int(time.time())))
        self.assertIn("vendor security updates pending: 1", text)

    def test_a_demo_host_that_never_said_stays_unsaid(self):
        dev = copy.deepcopy(self.dev)
        dev["sysinfo"]["packages"]["security_updates"] = None
        self.assertEqual(api._compliance_facts({"win": dev})["security_data_devices"], 0)


if __name__ == "__main__":
    unittest.main()
