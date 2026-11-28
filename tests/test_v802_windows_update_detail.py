#!/usr/bin/env python3
"""8.0.2 (G13): a Windows host says which updates are pending, how serious they are and what Windows Update has done, and not only how many.

The agent reported a count and the titles (`upgradable`, `upgradable_names`). It now also sends, from the same search, what each pending update is (its KB numbers, the severity
Microsoft gives it, its categories, the size of the download, whether it is downloaded) and the history Windows Update keeps (title, time, result, install or removal), as
`wu_detail`. The server cleans it (`windows_host.clean_wu_detail`), keeps it with the count when a later search fails, leaves it out of the hosts list, and the host drawer
has a Windows Update section that draws it as text.

Nothing here runs on Windows. The search script runs for real under PowerShell where there is one, with a stand-in for the COM object that answers as `Microsoft.Update.Session`
does; the agent's own functions run on what it prints; and the payload goes through the real heartbeat handler. The planted faults are in `<scratchpad>/spec_g13.py`.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

_TMP = tempfile.mkdtemp(prefix="rp-wudetail-")
os.environ.setdefault("RP_DATA_DIR", _TMP)

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
_CGI = _ROOT / "server" / "cgi-bin"
_JS = _ROOT / "server" / "html" / "static" / "js"
for _p in (str(_CGI), str(_HERE)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import rag_index  # noqa: E402
import srcpin  # noqa: E402
import win_host_support as S  # noqa: E402
import windows_host as wh  # noqa: E402

import api  # noqa: E402

agent = S.load_agent("rp_wudetail_agent")
_PWSH = shutil.which("pwsh") or next((p for p in ("/home/alice/.local/bin/pwsh",) if os.path.exists(p)), None)
_NODE = shutil.which("node")


CUMULATIVE = "2026-11 Cumulative Update for Windows 11 Version 23H2 for x64-based Systems (KB5046617)"
MSRT = "Windows Malicious Software Removal Tool x64 - v5.131 (KB890830)"
DEFENDER = "Security Intelligence Update for Microsoft Defender Antivirus - KB2267602 (Version 1.419.2.0)"
FEATURE = "Feature update to Windows 11, version 24H2"

# What the search prints on a host with three offers (one is a definition update) and four entries of history, as PowerShell writes it.
OUTPUT = "\r\n".join([
    json.dumps({"t": CUMULATIVE, "kb": "5046617", "s": "Critical", "c": "Security Updates;Windows 11", "z": 362144000, "d": False}),
    json.dumps({"t": MSRT, "kb": "890830", "s": "", "c": "Update Rollups", "z": 57000000, "d": True}),
    json.dumps({"t": DEFENDER, "kb": "2267602", "s": "", "c": "Definition Updates", "z": 9000000, "d": False}),
    'RP_WU_HIST:' + json.dumps({"t": "2026-10 Cumulative Update for Windows 11 (KB5044285)", "d": "2026-10-09T03:11:22.1234567Z", "r": 2, "o": 1}),
    'RP_WU_HIST:' + json.dumps({"t": DEFENDER, "d": "2026-11-20T03:00:00.0000000Z", "r": 2, "o": 1}),
    'RP_WU_HIST:' + json.dumps({"t": FEATURE, "d": "2026-11-01T10:00:00.0000000Z", "r": 4, "o": 1}),
    'RP_WU_HIST:' + json.dumps({"t": "Update for Windows 11 (KB5012345)", "d": "2026-09-01T10:00:00.0000000Z", "r": 3, "o": 2}),
]) + "\r\n"


class CompletedRun:
    def __init__(self, rc=0, out="", err=""):
        self.returncode, self.stdout, self.stderr = rc, out, err


def fake_run(rc=0, out=""):
    def run(argv, *args, **kwargs):
        return CompletedRun(rc, out, "")
    return run


def search(out, rc=0):
    """The agent's real search on a host that is Windows as far as the agent can tell: (the packages entry, the detail state)."""
    with mock.patch.object(agent.sys, "platform", "win32"), mock.patch.object(agent.subprocess, "run", fake_run(rc, out)), \
            mock.patch.object(agent, "get_winget_updates", lambda: {}):
        agent._wu_search_state = None
        agent._wu_detail_state = None
        pkgs = agent.windows_update_pending()
        return pkgs, agent._wu_detail_state


def collect(out, rc=0):
    """The sysinfo the agent builds on such a host."""
    def real_search():
        with mock.patch.object(agent.sys, "platform", "win32"), mock.patch.object(agent.subprocess, "run", fake_run(rc, out)), \
                mock.patch.object(agent, "get_winget_updates", lambda: {}):
            return orig()
    orig = agent.windows_update_pending
    with mock.patch.object(agent, "windows_update_pending", real_search):
        return agent.collect_sysinfo()


# ── what the agent makes of the answer ───────────────────────────────────────────────────────────────────────────────────

class TestTheAgentReadsTheAnswer(unittest.TestCase):

    def test_a_realistic_answer(self):
        d = agent._parse_wu_detail(OUTPUT)
        self.assertEqual(d["titles"], [CUMULATIVE, MSRT, DEFENDER])
        first, second, third = d["updates"]
        self.assertEqual((first["kb"], first["severity"], first["categories"], first["size"], first["downloaded"]),
                         (["5046617"], "critical", ["Security Updates", "Windows 11"], 362144000, False))
        self.assertEqual((second["severity"], second["downloaded"]), ("unspecified", True), "no severity given is not a severity")
        self.assertEqual(third["categories"], ["Definition Updates"], 'the parser keeps what the search found: the caller decides what counts')
        self.assertEqual([h["title"][:12] for h in d["history"]], ["Security Int", "Feature upda", "2026-10 Cumu", "Update for W"], 'newest first')
        by = {h["title"][:12]: h for h in d["history"]}
        self.assertEqual((by["Feature upda"]["result"], by["Feature upda"]["operation"], by["Feature upda"]["kb"]), ("failed", "install", []))
        self.assertEqual((by["Update for W"]["result"], by["Update for W"]["operation"], by["Update for W"]["kb"]), ("succeeded_with_errors", "uninstall", ["5012345"]))
        self.assertEqual(by["2026-10 Cumu"]["at"], 1791515482, "2026-10-09 03:11:22 UTC; the fraction is not read")

    def test_a_severity_is_one_of_the_four_words_or_unspecified_whatever_the_case(self):
        for said, want in (("Critical", "critical"), ("CRITICAL", "critical"), (" important ", "important"), ("Moderate", "moderate"), ("low", "low"),
                           ("Catastrophic", "unspecified"), ("", "unspecified"), ("critical; drop", "unspecified"), (5, "unspecified"), (None, "unspecified")):
            with self.subTest(said=said):
                (u,) = agent._parse_wu_detail(json.dumps({"t": "an update", "s": said}))["updates"]
                self.assertEqual(u["severity"], want)

    def test_the_line_of_an_error_is_not_read(self):
        d = agent._parse_wu_detail("RP_WU_ERROR:80070005:PermissionDenied\r\n")
        self.assertEqual(d, {"titles": [], "updates": [], "history": []})

    def test_a_title_on_a_line_of_its_own_is_an_update_with_nothing_else_to_say(self):
        d = agent._parse_wu_detail("Plain legacy title (KB5000001)\r\n\r\n")
        self.assertEqual(d["updates"], [{"title": "Plain legacy title (KB5000001)", "kb": ["5000001"], "severity": "unspecified", "categories": []}])

    def test_kb_numbers(self):
        f = agent._wu_kbs
        self.assertEqual(f("5046617"), ["5046617"])
        self.assertEqual(f("KB5046617, 5046618;kb5046619 5046617"), ["5046617", "5046618", "5046619"])
        self.assertEqual(f("", "Update (KB5046617) and KB5046618"), ["5046617", "5046618"], "the title is read when the update lists none")
        self.assertEqual(f("5046617", "KB1111111"), ["5046617"], "and not when it does")
        self.assertEqual(f("1234, 123456789, abc, ²²²²², ٥٠٤٦٦١٧"), [], "five to eight digits, ASCII only (an Arabic-Indic number is not one)")
        self.assertEqual(len(f(",".join(str(1000000 + n) for n in range(20)))), 6)
        for junk in (None, 5, [], {}):
            self.assertEqual(f(junk), [])

    def test_a_row_that_is_not_what_it_should_be(self):
        lines = "\r\n".join([
            '{"t": 5}', '{"t": ""}', '{"t": "ok", "z": true, "s": 7, "c": null, "kb": [1]}', '{"t": "huge", "z": 1e30}', '{"t": "neg", "z": -5}', "{broken",
            'RP_WU_HIST:[1]', 'RP_WU_HIST:{"t": 5}', 'RP_WU_HIST:{"t": "h", "d": "not a date", "r": true, "o": "x"}', 'RP_WU_HIST:{"t": "h2", "d": "9999-99-99T99:99:99Z", "r": 99, "o": 9}',
        ])
        d = agent._parse_wu_detail("[1,2]\r\n" + lines)
        self.assertEqual([u["title"] for u in d["updates"]], ["[1,2]", "ok", "huge", "neg", "{broken"], "a line that does not start with a brace is a title, whatever it holds")
        _list, ok, huge, neg, _broken = d["updates"]
        self.assertNotIn("size", ok, "a boolean is not a size")
        self.assertEqual((ok["severity"], ok["categories"], ok["kb"]), ("unspecified", [], []))
        self.assertNotIn("size", huge)
        self.assertNotIn("size", neg)
        self.assertEqual([(h["title"], h["at"], h["result"], h["operation"]) for h in d["history"]], [("h", 0, "unknown", "other"), ("h2", 0, "unknown", "other")])

    def test_the_text_of_a_row_is_one_line_without_control_characters(self):
        row = json.dumps({"t": "A\tB\x00C\nD" + "x" * 300, "c": "Cat\x07egory;" + "y" * 100 + ";;" + ";".join("c%d" % n for n in range(9))})
        (u,) = agent._parse_wu_detail(row)["updates"]
        self.assertNotRegex(u["title"], r"[\x00-\x1f\x7f]")
        self.assertEqual(len(u["title"]), 200)
        self.assertEqual(len(u["categories"]), 4)
        self.assertTrue(all(len(c) <= 40 and not re.search(r"[\x00-\x1f]", c) for c in u["categories"]))

    def test_the_titles_are_at_most_two_hundred(self):
        d = agent._parse_wu_detail("\r\n".join(json.dumps({"t": f"Update {n} (KB{1000000 + n})"}) for n in range(300)))
        self.assertEqual((len(d["titles"]), len(d["updates"])), (200, 200))

    def test_the_old_title_reader_is_as_it_was(self):
        self.assertEqual(agent._parse_wu_titles("RP_WU_ERROR:8024402C:NotSpecified\nA title\n"), ["A title"])


# ── what the agent sends ─────────────────────────────────────────────────────────────────────────────────────────────────

class TestTheAgentSends(unittest.TestCase):

    def test_a_good_search_sends_the_detail_without_the_definition_updates(self):
        pkgs, state = search(OUTPUT)
        self.assertEqual((pkgs["upgradable"], pkgs["definition_updates"]), (2, 1))
        self.assertEqual([u["title"] for u in state["updates"]], [CUMULATIVE, MSRT])
        self.assertEqual([h["title"][:12] for h in state["history"]], ["Feature upda", "2026-10 Cumu", "Update for W"], "the definition update is not in the history either")

    def test_the_detail_is_cut(self):
        out = "\r\n".join(json.dumps({"t": f"Update {n} (KB{1000000 + n})"}) for n in range(120))
        out += "\r\n" + "\r\n".join("RP_WU_HIST:" + json.dumps({"t": f"Done {n}", "d": "2026-10-09T03:11:22Z", "r": 2, "o": 1}) for n in range(150))
        pkgs, state = search(out)
        self.assertEqual(pkgs["upgradable"], 120, "the count is of all of them")
        self.assertEqual((len(state["updates"]), len(state["history"])), (agent.MAX_WU_UPDATES, agent.MAX_WU_HISTORY))
        self.assertEqual((agent.MAX_WU_UPDATES, agent.MAX_WU_HISTORY), (wh.MAX_UPDATES, wh.MAX_HISTORY), "the agent and the server cut at the same places")

    def test_a_host_with_nothing_pending_says_so_and_keeps_its_history(self):
        pkgs, state = search("RP_WU_HIST:" + json.dumps({"t": FEATURE, "d": "2026-11-01T10:00:00Z", "r": 2, "o": 1}) + "\r\n")
        self.assertEqual(pkgs["upgradable"], 0)
        self.assertEqual((state["updates"], len(state["history"])), ([], 1))

    def test_a_search_that_failed_has_no_detail(self):
        pkgs, state = search("RP_WU_ERROR:80070005:PermissionDenied\r\n", rc=3)
        self.assertEqual((pkgs, state), (None, None))

    def test_collect_sysinfo_sends_it_after_a_good_search_and_never_an_old_one(self):
        info = collect(OUTPUT)
        self.assertEqual(sorted(info["wu_detail"]), ["history", "updates"])
        self.assertEqual(info["packages"]["upgradable"], 2)
        failed = collect("RP_WU_ERROR:80070005:PermissionDenied\r\n", rc=3)
        self.assertNotIn("wu_detail", failed, "a search that failed does not send the detail of the one before it")
        self.assertNotIn("wu_detail", agent.collect_sysinfo(), "and off Windows there is none")
        json.dumps(info)

    def test_the_two_places_that_read_the_definition_rule_agree(self):
        for title in (CUMULATIVE, MSRT, DEFENDER, FEATURE):
            self.assertEqual(agent._is_definition_update(title), wh.is_definition_update(title), title)


@unittest.skipUnless(_PWSH, "PowerShell is not available here")
class TestTheScriptUnderPowerShell(unittest.TestCase):
    """The real script, with a stand-in for the COM object. The stand-in is a compiled .NET class that answers the calls the script makes (CreateUpdateSearcher, Search,
    GetTotalHistoryCount, QueryHistory) with the properties the real ones have, and whose methods raise a COMException when asked to, as a COM call that fails does: that is a
    statement-terminating error, which `$ErrorActionPreference` decides, and a script block written in PowerShell would not stand in for it (it runs with its own preference)."""

    SHIM = r"""
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public class FakeCategory { public string Name; public FakeCategory(string n) { Name = n; } }
public class FakeUpdate {
  public string Title; public string[] KBArticleIDs; public string MsrcSeverity; public FakeCategory[] Categories; public decimal MaxDownloadSize; public bool IsDownloaded;
  public FakeUpdate(string t, string[] kb, string sev, string[] cats, decimal size, bool dl) {
    Title = t; KBArticleIDs = kb; MsrcSeverity = sev; MaxDownloadSize = size; IsDownloaded = dl;
    Categories = new FakeCategory[cats.Length]; for (int i = 0; i < cats.Length; i++) Categories[i] = new FakeCategory(cats[i]); } }
public class FakeEntry { public string Title; public DateTime Date; public int ResultCode; public int Operation;
  public FakeEntry(string t, string d, int r, int o) { Title = t; Date = DateTime.Parse(d).ToUniversalTime(); ResultCode = r; Operation = o; } }
public class FakeResult { public FakeUpdate[] Updates; }
public class FakeSearcher {
  public static bool SearchFails, CountFails, HistoryFails;
  public FakeResult Search(string criteria) {
    if (SearchFails) throw new COMException("offline", unchecked((int)0x80072EE7));
    var r = new FakeResult();
    r.Updates = new FakeUpdate[] {
      new FakeUpdate("2026-11 Cumulative Update for Windows 11 (KB5046617)", new string[] { "5046617" }, "Critical", new string[] { "Security Updates", "Windows 11" }, 362144000m, false),
      new FakeUpdate("Windows Malicious Software Removal Tool x64 - v5.131 (KB890830)", new string[] { "890831" }, "", new string[] { "Update Rollups" }, 57000000m, true),
      new FakeUpdate("Update with \"quotes\", a tab\tand unicode: caf\u00e9", new string[] { }, "Low", new string[] { }, 0m, false) };
    return r; }
  public int GetTotalHistoryCount() { if (CountFails) throw new COMException("x", unchecked((int)0x80240024)); return 2; }
  public FakeEntry[] QueryHistory(int start, int count) {
    if (HistoryFails) throw new COMException("x", unchecked((int)0x80240024));
    return new FakeEntry[] { new FakeEntry("2026-10 Cumulative Update (KB5044285)", "2026-10-09T03:11:22Z", 2, 1), new FakeEntry("Feature update to Windows 11 24H2", "2026-11-01T10:00:00Z", 4, 1) }; } }
public class FakeSession { public FakeSearcher CreateUpdateSearcher() { return new FakeSearcher(); } }
'@
function New-Object { param([string]$ComObject) if ($ComObject -ne 'Microsoft.Update.Session') { throw 'unexpected COM class' } return [FakeSession]::new() }
"""

    def run_script(self, flags=""):
        return subprocess.run([_PWSH, "-NoProfile", "-NonInteractive", "-Command", self.SHIM + flags + agent._WU_PS], capture_output=True, text=True, timeout=180)

    def test_what_it_prints_is_what_the_parser_reads(self):
        out = self.run_script()
        self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
        d = agent._parse_wu_detail(out.stdout)
        self.assertEqual([u["title"][:20] for u in d["updates"]], ["2026-11 Cumulative U", "Windows Malicious So", 'Update with "quotes"'])
        a, b, c = d["updates"]
        self.assertEqual((a["kb"], a["severity"], a["categories"], a["size"], a["downloaded"]), (["5046617"], "critical", ["Security Updates", "Windows 11"], 362144000, False))
        self.assertEqual((b["severity"], b["downloaded"], b["size"], b["kb"]), ("unspecified", True, 57000000, ["890831"]), "the numbers Windows Update lists, not the one in the title")
        self.assertEqual((c["severity"], c["categories"], c["kb"]), ("low", [], []))
        self.assertIn("a tab and unicode", c["title"], "a title with quotes and a tab is still one row")
        self.assertEqual([(h["title"][:12], h["at"], h["result"], h["operation"]) for h in d["history"]],
                         [("Feature upda", 1793527200, "failed", "install"), ("2026-10 Cumu", 1791515482, "succeeded", "install")])

    def test_a_history_that_cannot_be_read_is_not_a_search_that_failed(self):
        for flag in ("[FakeSearcher]::HistoryFails = $true;", "[FakeSearcher]::CountFails = $true;"):
            with self.subTest(flag=flag):
                out = self.run_script(flag)
                self.assertEqual(out.returncode, 0, out.stdout + out.stderr)
                self.assertNotIn(agent._WU_ERROR_MARK, out.stdout)
                d = agent._parse_wu_detail(out.stdout)
                self.assertEqual((len(d["updates"]), d["history"]), (3, []))

    def test_a_search_that_fails_is_still_one_that_failed(self):
        out = self.run_script("[FakeSearcher]::SearchFails = $true;")
        self.assertEqual(out.returncode, 3)
        self.assertEqual(out.stdout.strip().splitlines()[-1], "RP_WU_ERROR:80072EE7:NotSpecified")
        self.assertEqual(agent._wu_error_class(out.stdout), "network")

    def test_the_script_asks_for_more_history_than_it_keeps(self):
        self.assertIn("[Math]::Min($n,%d)" % agent._WU_HISTORY_READ, agent._WU_PS)
        self.assertGreaterEqual(agent._WU_HISTORY_READ, 2 * agent.MAX_WU_HISTORY, "the definition updates among them are dropped, and what is kept should still fill the list")

    def test_the_script_has_one_catch_the_error_tests_read_the_script_at(self):
        self.assertEqual(agent._WU_PS.count("}catch{"), 1)
        self.assertEqual(agent._WU_PS.count("try{"), 1)


# ── what the server makes of it ──────────────────────────────────────────────────────────────────────────────────────────

class TestTheServerCleansIt(unittest.TestCase):

    def clean(self, **kw):
        return wh.clean_wu_detail(dict({"updates": [], "history": []}, **kw))

    def test_a_good_report_is_kept_as_it_is(self):
        raw = {"updates": [{"title": CUMULATIVE, "kb": ["5046617"], "severity": "critical", "categories": ["Security Updates"], "size": 362144000, "downloaded": False}],
               "history": [{"title": FEATURE, "kb": [], "at": 1793527200, "result": "failed", "operation": "install"}]}
        self.assertEqual(wh.clean_wu_detail(raw), raw)

    def test_a_report_that_is_not_one(self):
        for raw in (None, 5, "x", [], {}, {"updates": 5}, {"x": 1}):
            with self.subTest(raw=raw):
                got = wh.clean_wu_detail(raw)
                self.assertTrue(got is None or got == {"updates": [], "history": []}, got)
        self.assertIsNone(wh.clean_wu_detail({}))
        self.assertEqual(wh.clean_wu_detail({"updates": 5}), {"updates": [], "history": []})

    def test_a_word_that_has_to_be_one_of_a_set_is_the_default_when_it_is_not(self):
        got = self.clean(updates=[{"title": "a", "severity": "catastrophic"}, {"title": "b", "severity": 5}, {"title": "c"}],
                         history=[{"title": "h", "at": 5, "result": "great", "operation": "install"}, {"title": "g", "at": 4, "operation": ["x"]}])
        self.assertEqual([u["severity"] for u in got["updates"]], ["unspecified"] * 3)
        self.assertEqual([(h["result"], h["operation"]) for h in got["history"]], [("unknown", "install"), ("unknown", "other")])
        for word in wh.SEVERITIES:
            self.assertEqual(self.clean(updates=[{"title": "a", "severity": word}])["updates"][0]["severity"], word)
        for word in wh.HISTORY_RESULTS:
            self.assertEqual(self.clean(history=[{"title": "a", "result": word}])["history"][0]["result"], word)

    def test_a_definition_update_is_in_neither_list(self):
        got = self.clean(updates=[{"title": DEFENDER}, {"title": CUMULATIVE}], history=[{"title": DEFENDER, "at": 1}, {"title": FEATURE, "at": 2}])
        self.assertEqual(([u["title"] for u in got["updates"]], [h["title"] for h in got["history"]]), ([CUMULATIVE], [FEATURE]))

    def test_kb_numbers_are_digits_and_each_is_there_once(self):
        got = self.clean(updates=[{"title": "a", "kb": ["5046617", "5046617", "KB5046618", "12", "²²²²²", "٥٠٤٦٦١٧", "123456789", 5, None, "5046619"]}])
        self.assertEqual(got["updates"][0]["kb"], ["5046617", "5046619"])
        self.assertEqual(len(self.clean(updates=[{"title": "a", "kb": [str(1000000 + n) for n in range(20)]}])["updates"][0]["kb"]), wh.MAX_KB)
        self.assertEqual(self.clean(updates=[{"title": "a", "kb": "5046617"}])["updates"][0]["kb"], [], "a text is not a list")

    def test_a_size_is_a_whole_number_of_bytes_and_is_left_out_when_it_is_not(self):
        for bad in (True, -1, 2.5, "5", None, wh.MAX_DOWNLOAD + 1, [5]):
            self.assertNotIn("size", self.clean(updates=[{"title": "a", "size": bad}])["updates"][0], bad)
        self.assertEqual(self.clean(updates=[{"title": "a", "size": 0}])["updates"][0]["size"], 0)
        self.assertEqual(self.clean(updates=[{"title": "a", "size": wh.MAX_DOWNLOAD}])["updates"][0]["size"], wh.MAX_DOWNLOAD)

    def test_downloaded_is_kept_only_as_true_or_false(self):
        for bad in ("yes", 1, None, []):
            self.assertNotIn("downloaded", self.clean(updates=[{"title": "a", "downloaded": bad}])["updates"][0])
        self.assertIs(self.clean(updates=[{"title": "a", "downloaded": False}])["updates"][0]["downloaded"], False)

    def test_text_is_one_line_and_cut(self):
        got = self.clean(updates=[{"title": "x\x00\n‮y" * 100, "categories": ["c\x07" * 50, "ok", 5, None, "", "a", "b", "c"]}])
        u = got["updates"][0]
        self.assertEqual(len(u["title"]), 200)
        self.assertNotRegex(u["title"], r"[\x00-\x1f\x7f‮]")
        self.assertEqual(len(u["categories"]), wh.MAX_CATEGORIES)
        self.assertTrue(all(len(c) <= 40 for c in u["categories"]))

    def test_a_row_with_no_title_is_not_a_row(self):
        got = self.clean(updates=[{"kb": ["5046617"]}, {"title": ""}, {"title": "   "}, {"title": 5}, 7, None, "x", {"title": "kept"}], history=[{"at": 5}, {"title": None}, {"title": "kept"}])
        self.assertEqual(([u["title"] for u in got["updates"]], [h["title"] for h in got["history"]]), (["kept"], ["kept"]))

    def test_the_lists_are_cut_and_the_history_is_newest_first(self):
        got = self.clean(updates=[{"title": f"u{n}"} for n in range(200)], history=[{"title": f"h{n}", "at": n + 1} for n in range(200)])
        self.assertEqual((len(got["updates"]), len(got["history"])), (wh.MAX_UPDATES, wh.MAX_HISTORY))
        self.assertEqual(got["history"][0]["title"], "h199", "the newest of all of them, not of the first forty")
        self.assertEqual([h["at"] for h in got["history"]], sorted((h["at"] for h in got["history"]), reverse=True))

    def test_a_time_is_a_time(self):
        got = self.clean(history=[{"title": "a", "at": wh.MAX_STAMP + 1}, {"title": "b", "at": -5}, {"title": "c", "at": True}, {"title": "d", "at": "9"}, {"title": "e", "at": 9}])
        self.assertEqual({h["title"]: h["at"] for h in got["history"]}, {"a": 0, "b": 0, "c": 0, "d": 0, "e": 9})

    def test_the_counts_by_severity(self):
        detail = self.clean(updates=[{"title": "a", "severity": "critical"}, {"title": "b", "severity": "critical"}, {"title": "c"}])
        self.assertEqual(wh.detail_counts(detail), {"critical": 2, "unspecified": 1})
        for junk in (None, {}, 5, "x", {"updates": "x"}, {"updates": None}):
            self.assertIsNone(wh.detail_counts(junk))
        self.assertEqual(wh.detail_counts({"updates": [None, 5, "x", {"severity": "low"}, {"severity": ["critical"]}]}), {"low": 1, "unspecified": 1}, "a row that is not a map is not an update")
        self.assertEqual(wh.detail_counts({"updates": [{"severity": "catastrophic"}, {"severity": "Critical"}, {"severity": ""}, {"severity": "important"}]}), {"important": 1, "unspecified": 3},
                         "a word that is not one of the severities is not a severity")

    def test_a_search_that_failed_keeps_the_detail_with_the_count(self):
        prev = {"packages": {"upgradable": 2}, "pkg_scan_ts": 7, "wu_detail": self.clean(updates=[{"title": "a"}])}
        fresh = {"hostname": "x"}
        self.assertTrue(wh.keep_last_count(fresh, prev))
        self.assertEqual(fresh["wu_detail"], prev["wu_detail"])
        self.assertIsNot(fresh["wu_detail"], prev["wu_detail"], "a copy, so the two records do not share it")
        again = {"wu_detail": {"updates": [], "history": []}}
        wh.keep_last_count(again, prev)
        self.assertEqual(again["wu_detail"], {"updates": [], "history": []}, "a report that has one keeps its own")


# ── the real heartbeat ───────────────────────────────────────────────────────────────────────────────────────────────────

class _Fleet(unittest.TestCase):
    TOKEN = "token-wu-detail"

    def setUp(self):
        now = int(time.time())

        def host(name, os_text):
            return {"name": name, "hostname": name, "os": os_text, "token": self.TOKEN, "last_seen": now, "enrolled": now, "tags": [],
                    "group": "", "sysinfo": {}, "agentless": False}

        api.save(api.DEVICES_FILE, {"win": host("win-host", "Windows 11"), "lin": host("lin-host", "Ubuntu 24.04")})
        api._LOAD_CACHE.clear()

    def beat(self, dev, out, rc=0):
        info = collect(out, rc)
        status, body = S.beat(api, dev, self.TOKEN, info)
        self.assertEqual(status, 200, body)

    def stored(self, dev="win"):
        api._LOAD_CACHE.clear()
        return api.load(api.DEVICES_FILE)[dev].get("sysinfo") or {}


class TestTheHeartbeat(_Fleet):

    def test_the_detail_is_stored_cleaned(self):
        self.beat("win", OUTPUT)
        d = self.stored()["wu_detail"]
        self.assertEqual([u["title"] for u in d["updates"]], [CUMULATIVE, MSRT])
        self.assertEqual(d["updates"][0]["severity"], "critical")
        self.assertEqual(len(d["history"]), 3)
        self.assertEqual(self.stored()["packages"]["upgradable"], 2)

    def test_what_a_host_makes_up_is_cleaned(self):
        S.beat(api, "lin", self.TOKEN, {"hostname": "lin-host", "wu_detail": {
            "updates": [{"title": "<img src=x onerror=alert(1)>", "kb": ["9" * 50, "5046617"], "severity": "<b>", "categories": [{"a": 1}, "ok"], "size": 10 ** 30, "x": "y" * 9999}] * 500,
            "history": [{"title": "h" * 5000, "at": 10 ** 20, "result": "x" * 99, "operation": {"a": 1}}] * 500, "extra": "z" * 100000}})
        d = self.stored("lin")["wu_detail"]
        self.assertEqual(set(d), {"updates", "history"})
        (u,) = [x for x in d["updates"]][:1]
        self.assertEqual((u["severity"], u["kb"], u["categories"]), ("unspecified", ["5046617"], ["ok"]))
        self.assertNotIn("size", u)
        self.assertEqual(len(d["updates"]), wh.MAX_UPDATES)
        self.assertEqual((d["history"][0]["at"], d["history"][0]["result"], d["history"][0]["operation"]), (0, "unknown", "other"))
        self.assertEqual(len(d["history"][0]["title"]), 200)

    def test_a_report_of_the_wrong_kind_is_dropped_and_the_beat_is_taken(self):
        for raw in ("x", 5, [1], None, {}, {"updates": "x"}):
            with self.subTest(raw=raw):
                self.assertEqual(S.beat(api, "lin", self.TOKEN, {"hostname": "lin-host", "wu_detail": raw})[0], 200)
                got = self.stored("lin").get("wu_detail")
                self.assertTrue(got is None or got == {"updates": [], "history": []}, got)

    def test_a_search_that_failed_leaves_the_last_detail_and_the_count(self):
        self.beat("win", OUTPUT)
        before = self.stored()["wu_detail"]
        self.beat("win", "RP_WU_ERROR:80070005:PermissionDenied\r\n", rc=3)
        si = self.stored()
        self.assertEqual(si["wu_detail"], before)
        self.assertEqual(si["packages"]["upgradable"], 2)
        self.assertFalse(si["wu_search"]["ok"])

    def test_a_search_that_worked_and_found_nothing_replaces_the_detail(self):
        self.beat("win", OUTPUT)
        self.beat("win", "")
        self.assertEqual(self.stored()["wu_detail"], {"updates": [], "history": []})
        self.assertEqual(self.stored()["packages"]["upgradable"], 0)

    def test_the_hosts_list_leaves_it_out_and_the_drawer_reads_it_from_the_hosts_own_sysinfo(self):
        self.beat("win", OUTPUT)
        status, body = S.call(api, api.handle_devices_list)
        row = next(r for r in body if r["id"] == "win")
        self.assertNotIn("wu_detail", row["sysinfo"])
        self.assertEqual(row["sysinfo"]["packages"]["upgradable"], 2, "the count stays on the list")
        status, body = S.call(api, api.handle_sysinfo, "win")
        self.assertEqual(status, 200)
        self.assertEqual(len(body["sysinfo"]["wu_detail"]["updates"]), 2)

    def test_a_read_only_user_reads_it_as_an_administrator_does(self):
        self.beat("win", OUTPUT)
        status, body = S.call(api, api.handle_sysinfo, "win", role="viewer")
        self.assertEqual((status, len(body["sysinfo"]["wu_detail"]["history"])), (200, 3))

    def test_a_tenant_administrator_of_another_tenant_gets_no_host_of_this_one(self):
        self.beat("win", OUTPUT)
        with mock.patch.object(api, "_tenant_gate", lambda: "other-tenant"):
            status, body = S.call(api, api.handle_devices_list)
        self.assertEqual(body, [])

    def test_there_is_no_alert_for_it(self):
        for name in api.EVENT_REGISTRY:
            self.assertNotRegex(name, r"wu_detail|windows_update_detail", name)


# ── what the drawer draws ────────────────────────────────────────────────────────────────────────────────────────────────

class TestTheCorpusKnowsThePendingUpdates(unittest.TestCase):
    """The detail of the search is in the patch chunk of the corpus that fleet knowledge is built from, by severity and as counts (tests/test_v643_rag_signal_coverage.py reads a
    signal that is in no chunk as forgotten). Each of these drives the real builder."""

    def docs(self, **si):
        host = {"id": "w1", "name": "WIN-ONE", "os": "Windows 11", "last_seen": int(time.time()), "monitored": True, "sysinfo": si}
        return {d["id"]: d["text"] for d in rag_index.build_live_state_corpus([host], now=int(time.time()))}

    def detail(self, *severities):
        return wh.clean_wu_detail({"updates": [{"title": f"Update {i}", "kb": [str(100000 + i)], "severity": s} for i, s in enumerate(severities)], "history": []})

    def test_the_positive_control_the_builder_emits_the_patch_chunk(self):
        self.assertIn("live/w1#patches", self.docs(packages={"manager": "windows-update", "upgradable": 2}, wu_detail=self.detail("critical", "low")))

    def test_the_counts_are_said_by_severity_in_the_order_of_the_severities(self):
        text = self.docs(packages={"manager": "windows-update", "upgradable": 5}, wu_detail=self.detail("low", "critical", "critical", "moderate", "important"))["live/w1#patches"]
        self.assertIn("pending Windows updates by severity: 2 critical, 1 important, 1 moderate, 1 low", text, "the order Microsoft ranks them in, not the alphabet")

    def test_a_title_a_kb_number_and_a_history_entry_are_not_in_the_corpus(self):
        detail = wh.clean_wu_detail({"updates": [{"title": "Cumulative Update for Windows 11 (KB5046617)", "kb": ["5046617"], "severity": "critical"}],
                                     "history": [{"title": "Secret Internal Hotfix", "at": 1731400000, "result": "succeeded", "operation": "install"}]})
        text = "\n".join(self.docs(packages={"manager": "windows-update", "upgradable": 1}, wu_detail=detail).values())
        for word in ("Cumulative Update", "5046617", "Secret Internal Hotfix"):
            self.assertNotIn(word, text)

    def test_a_host_that_sent_no_detail_has_no_line_and_no_stored_shape_stops_the_builder(self):
        self.assertNotIn("by severity", "\n".join(self.docs(packages={"manager": "apt", "upgradable": 2}).values()))
        for junk in ("x", 5, [1], {}, {"updates": "x"}, {"updates": [None, 5, "x"]}, {"updates": []}):
            with self.subTest(junk=junk):
                docs = self.docs(packages={"manager": "windows-update", "upgradable": 2}, wu_detail=junk)
                self.assertGreater(len(docs), 0)
                self.assertNotIn("by severity", "\n".join(docs.values()), junk)


class TestWiring(unittest.TestCase):

    def test_the_module_is_fetched_when_a_drawer_opens(self):
        app = (_JS / "app.js").read_text(encoding="utf-8")
        lazy = re.search(r"const _LAZY_NON_PAGE_MODULES = \[([^\]]*)\]", app).group(1)
        self.assertIn("'app-winupdates.js'", lazy)
        self.assertEqual(len(re.findall(r"app-winupdates\.js", app)), 3, "the list, its comment and the drawer's call")
        self.assertRegex(app, r"_loadJsModule\('app-winupdates\.js'\)\.then\(\(\) => \{ if \(typeof loadDrawerWinUpdates === 'function'\) loadDrawerWinUpdates\(id\); \}\)")

    def test_the_markup_has_what_the_module_fills(self):
        html = (_ROOT / "server" / "html" / "index.html").read_text(encoding="utf-8")
        src = (_JS / "app-winupdates.js").read_text(encoding="utf-8")
        ids = set(re.findall(r"getElementById\('(drawer-winupdates-[a-z]+)'\)", src))
        self.assertEqual(ids, {"drawer-winupdates-section", "drawer-winupdates-when", "drawer-winupdates-pending", "drawer-winupdates-history"})
        for i in ids:
            self.assertEqual(len(re.findall(r'id="%s"' % i, html)), 1, i)
        self.assertRegex(html, r'id="drawer-winupdates-section" hidden>')
        self.assertIn('<div class="section-title">Windows Update</div>', html)

    def test_the_list_of_hosts_does_not_carry_it(self):
        self.assertIn("'wu_detail'", re.search(r"_ROSTER_SYSINFO_OMIT = frozenset\(\{[^}]*\}\)", (_CGI / "api.py").read_text(encoding="utf-8")).group(0))

    def test_the_words_the_server_sends_are_the_words_the_module_has_a_sentence_for(self):
        src = (_JS / "app-winupdates.js").read_text(encoding="utf-8")

        def keys(name):
            return set(re.findall(r"(\w+): \[", re.search(r"const %s = \{(.*?)\n\};" % name, src, re.S).group(1)))
        self.assertEqual(keys("_WU_SEVERITY"), set(wh.SEVERITIES))
        self.assertEqual(keys("_WU_RESULT"), set(wh.HISTORY_RESULTS))
        why = set(re.findall(r"(\w+): '", re.search(r"const _WU_WHY = \{(.*?)\n\};", src, re.S).group(1)))
        self.assertEqual(why, set(wh.SEARCH_CLASSES))


@unittest.skipUnless(_NODE, "node not installed")
class TestTheDrawerCode(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        app = (_JS / "app.js").read_text(encoding="utf-8")
        one = re.search(r"^function escHtml\(s\) \{.*\}$", app, re.M).group(0)
        helpers = "\n".join([one, srcpin.js_function(app, "_safeHttpHref"), srcpin.js_function(app, "_fmtBytes")])
        cls.script = (
            "const window = {location: {origin: 'https://rp.example'}};\n"
            "const timeAgoHtml = t => '<time>' + t + '</time>';\n"
            "const els = {}; const el = id => els[id] || (els[id] = {hidden: false, innerHTML: ''});\n"
            "const document = {getElementById: el};\n"
            "let answer = null, calls = []; async function api(m, p) { calls.push(p); return answer; }\n"
            "var _drawerDeviceData = {os: 'Windows 11'}; var _drawerDeviceId = 'win1';\n"
            + helpers + "\n" + (_JS / "app-winupdates.js").read_text(encoding="utf-8") + "\n")

    def run_js(self, tail):
        d = Path(tempfile.mkdtemp(prefix="rp-wudetail-js-"))
        try:
            f = d / "run.js"
            f.write_text(self.script + tail)
            r = subprocess.run([_NODE, str(f)], capture_output=True, text=True, timeout=60)
        finally:
            shutil.rmtree(d, ignore_errors=True)
        if r.returncode != 0:
            raise AssertionError("node failed: " + r.stderr[-900:])
        return json.loads(r.stdout)

    DETAIL = {"updates": [{"title": CUMULATIVE, "kb": ["5046617"], "severity": "critical", "categories": ["Security Updates", "Windows 11"], "size": 362144000, "downloaded": True},
                          {"title": MSRT, "kb": ["890830"], "severity": "unspecified", "categories": ["Update Rollups"]}],
              "history": [{"title": FEATURE, "kb": [], "at": 1793527200, "result": "failed", "operation": "install"},
                          {"title": "Update for Windows 11 (KB5012345)", "kb": ["5012345"], "at": 1788256271, "result": "succeeded_with_errors", "operation": "uninstall"}]}

    def drawn(self, sysinfo, tail_extra=""):
        return self.run_js("(async () => { answer = %s; await loadDrawerWinUpdates('win1'); "
                           "console.log(JSON.stringify({sec: el('drawer-winupdates-section'), calls, %s})); })();" % (json.dumps({"sysinfo": sysinfo}), tail_extra))

    def test_the_section_is_drawn_with_the_updates_and_the_history(self):
        got = self.drawn({"wu_detail": self.DETAIL, "wu_search": {"at": 1795143600, "ok": True, "source": "wsus"}})
        self.assertFalse(got["sec"]["hidden"])
        self.assertEqual(got["calls"], ["/devices/win1/sysinfo"])
        when = self.run_js("(async () => { answer = %s; await loadDrawerWinUpdates('win1'); console.log(JSON.stringify([el('drawer-winupdates-when').innerHTML, "
                           "el('drawer-winupdates-pending').innerHTML, el('drawer-winupdates-history').innerHTML])); })();" % json.dumps({"sysinfo": {"wu_detail": self.DETAIL, "wu_search": {"at": 1795143600, "ok": True, "source": "wsus"}}}))
        w, pending, history = when
        self.assertIn("Last search", w)
        self.assertIn("Worked", w)
        self.assertIn("WSUS", w)
        self.assertIn('<span data-no-i18n>1</span> <span>Critical</span>', w)
        self.assertIn('<span class="patch-badge crit">Critical</span>', pending)
        self.assertIn('href="https://support.microsoft.com/help/5046617"', pending)
        self.assertIn(">KB5046617</a>", pending)
        self.assertIn("345.4 MB", pending)
        self.assertIn("<span>Downloaded</span>", pending)
        self.assertIn("Security Updates, Windows 11", pending)
        self.assertIn('<span class="patch-badge crit">Failed</span>', history)
        self.assertIn('<span class="patch-badge warn">Installed with errors</span>', history)
        self.assertIn('<span class="hint">Removed</span>', history)

    def test_hostile_text_never_becomes_markup(self):
        evil = "<img src=x onerror=alert(1)>"
        detail = {"updates": [{"title": evil, "kb": ["5046617", evil, "javascript:alert(1)"], "severity": evil, "categories": [evil], "size": 5}],
                  "history": [{"title": evil, "kb": [evil], "at": 5, "result": evil, "operation": evil}]}
        got = self.run_js("(async () => { answer = %s; await loadDrawerWinUpdates('win1'); console.log(JSON.stringify([el('drawer-winupdates-pending').innerHTML, "
                          "el('drawer-winupdates-history').innerHTML, el('drawer-winupdates-when').innerHTML])); })();" % json.dumps({"sysinfo": {"wu_detail": detail, "wu_search": {"at": 5, "ok": False, "error_class": evil, "source": evil}}}))
        for html in got:
            self.assertNotIn("<img", html)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;", got[0])
        self.assertNotIn("javascript:", got[0], "a KB number that is not digits is not a link")
        self.assertIn("Unspecified", got[0], "a severity that is not one of the words reads as unspecified")
        self.assertIn("Unknown", got[1])
        self.assertIn("Cause not given", got[2])

    def test_a_word_that_every_object_has_is_not_one_of_ours(self):
        """`constructor` and `toString` are keys of every JavaScript object: a table looked up with `in` answers them with a function, and the page stops drawing."""
        for word in ("constructor", "toString", "__proto__", "hasOwnProperty", "valueOf"):
            with self.subTest(word=word):
                detail = {"updates": [{"title": "u", "severity": word}], "history": [{"title": "h", "result": word, "at": 5}]}
                got = self.run_js("(async () => { answer = %s; await loadDrawerWinUpdates('win1'); console.log(JSON.stringify([el('drawer-winupdates-pending').innerHTML, "
                                  "el('drawer-winupdates-history').innerHTML, el('drawer-winupdates-when').innerHTML, el('drawer-winupdates-section').hidden])); })();"
                                  % json.dumps({"sysinfo": {"wu_detail": detail, "wu_search": {"at": 5, "ok": False, "error_class": word}}}))
                self.assertIn("Unspecified", got[0])
                self.assertIn("Unknown", got[1])
                self.assertIn("Cause not given", got[2])
                self.assertFalse(got[3])

    def test_a_failed_search_says_so_and_why(self):
        got = self.run_js("(async () => { answer = %s; await loadDrawerWinUpdates('win1'); console.log(JSON.stringify(el('drawer-winupdates-when').innerHTML)); })();"
                          % json.dumps({"sysinfo": {"wu_detail": self.DETAIL, "wu_search": {"at": 5, "ok": False, "error_class": "network", "source": "windows-update-agent"}}}))
        self.assertIn('<span class="patch-badge crit">Failed</span>', got)
        self.assertIn("Update server not reachable", got)
        self.assertNotIn("WSUS", got)

    def test_nothing_pending_and_no_history_say_so(self):
        got = self.run_js("(async () => { answer = %s; await loadDrawerWinUpdates('win1'); console.log(JSON.stringify([el('drawer-winupdates-pending').innerHTML, el('drawer-winupdates-history').innerHTML])); })();"
                          % json.dumps({"sysinfo": {"wu_detail": {"updates": [], "history": []}}}))
        self.assertEqual(got, ['<div class="hint">No updates are waiting to be installed.</div>', '<div class="hint">Windows Update has no history on record.</div>'])

    def test_the_section_stays_hidden_for_a_host_that_sent_none_and_for_one_that_is_not_windows_and_asks_nothing_then(self):
        for sysinfo in ({}, {"wu_detail": None}, {"wu_detail": "x"}, None):
            got = self.drawn(sysinfo)
            self.assertTrue(got["sec"]["hidden"], sysinfo)
        got = self.run_js("(async () => { _drawerDeviceData = {os: 'Ubuntu 24.04'}; answer = {sysinfo: {wu_detail: %s}}; await loadDrawerWinUpdates('win1'); "
                          "console.log(JSON.stringify({sec: el('drawer-winupdates-section'), calls})); })();" % json.dumps(self.DETAIL))
        self.assertEqual((got["sec"]["hidden"], got["calls"]), (True, []))

    def test_an_answer_that_lands_after_another_host_was_opened_is_dropped(self):
        got = self.run_js("(async () => { answer = {sysinfo: {wu_detail: %s}}; const p = loadDrawerWinUpdates('win1'); _drawerDeviceId = 'other'; await p; "
                          "console.log(JSON.stringify(el('drawer-winupdates-section'))); })();" % json.dumps(self.DETAIL))
        self.assertTrue(got["hidden"])

    def test_an_error_answer_draws_nothing_even_when_it_carries_something_else(self):
        for answer in ({"error": "Host not found"}, {"error": "Host not found", "sysinfo": {"wu_detail": self.DETAIL}}):
            with self.subTest(answer=answer):
                got = self.run_js("(async () => { answer = %s; await loadDrawerWinUpdates('win1'); console.log(JSON.stringify(el('drawer-winupdates-section'))); })();" % json.dumps(answer))
                self.assertTrue(got["hidden"])


def setUpModule():
    import api_guard

    api_guard.save(__name__)


def tearDownModule():
    import api_guard

    api_guard.restore(__name__)
    if os.environ.get("RP_DATA_DIR") != _TMP:      # the data directory of a process belongs to the module that set it first; this one's own is removed, that one is left
        shutil.rmtree(_TMP, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
