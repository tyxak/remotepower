#!/usr/bin/env python3
"""8.0.2 (G27): a Windows host can be watched for a program that starts or ends.

The event rules read events from the Security, System and Application logs of a Windows host and turn each into a line (docs/log-watch.md). Events 4688 (a process started) and 4689 (a process
ended) were not among the ten the agent knows how to write, so a rule on them got a line made of the provider and the first fields. The agent now writes them
(`[4688] process started rid=N pid=0x1a2c program="psexec.exe" image="..." parent="..." user="..." domain="..."`), with the file name of the program on its own because a path is cut at 64
characters and a rule names a program by its file name, and the Add rule dialog has two ready-made rules, **A program started, by name** and **A program ended, by name**, whose pattern holds
PROGRAM for the person to replace. No command line is read.

The agent's functions run on events written the way wevtutil prints them; the patterns are the ones the dialog ships (evaluated out of app-logs.js under node); the report goes through the
real log handler. The planted faults are in `<scratchpad>/spec_g27.py`.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_ROOT = _HERE.parent
for _p in (str(_HERE), str(_ROOT / "server" / "cgi-bin")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
os.environ.setdefault("RP_DATA_DIR", tempfile.mkdtemp(prefix="rp-procevt-"))

import win_event_samples as S  # noqa: E402
import win_events  # noqa: E402
import win_host_support as W  # noqa: E402
from request_harness import RequestCase  # noqa: E402

agent = W.load_agent("rp_procevt_agent")
_NODE = shutil.which("node")
_JS = _ROOT / "server" / "html" / "static" / "js"


def line_of(xml):
    (event,) = agent._winevt_parse(xml)
    return agent._winevt_line(event)


_TEMPLATES = []


def templates():
    if not _TEMPLATES:
        js = (_JS / "app-logs.js").read_text(encoding="utf-8")
        m = re.search(r"const LOG_RULE_TEMPLATES = (\[.*?\n\]);", js, re.S)
        assert m, "LOG_RULE_TEMPLATES is not in app-logs.js"
        out = subprocess.run([str(_NODE), "-e", "console.log(JSON.stringify(eval(process.argv[1])))", m.group(1)], capture_output=True, text=True, timeout=30)
        assert out.returncode == 0, out.stderr
        _TEMPLATES.extend(json.loads(out.stdout))
    return {t["id"]: t for t in _TEMPLATES}


class TestTheLines(unittest.TestCase):
    def test_a_process_that_started(self):
        self.assertEqual(
            line_of(S.process_started()),
            '[4688] process started rid=9001 pid=0x1a2c program="cmd.exe" image="C:\\Windows\\System32\\cmd.exe" parent="C:\\Windows\\explorer.exe" user="bob" domain="CORP"',
        )

    def test_a_process_that_ended(self):
        self.assertEqual(
            line_of(S.process_ended()),
            '[4689] process ended rid=9101 pid=0x1a2c status=0x0 program="cmd.exe" image="C:\\Windows\\System32\\cmd.exe" user="bob" domain="CORP"',
        )

    def test_the_two_events_are_known_to_the_agent_and_to_nobody_else_by_accident(self):
        self.assertEqual(sorted(agent._WINEVT_FORMATS), [1102, 4625, 4688, 4689, 4697, 4698, 4720, 4732, 4740, 7045])
        self.assertEqual(agent._WINEVT_FORMATS[4688][0], "process started")
        self.assertEqual(agent._WINEVT_FORMATS[4689][0], "process ended")
        for unit in ("eventlog.Security.4688", "eventlog.Security.4689"):
            self.assertEqual(agent._winevt_watch_from_rules([{"unit": unit}]), win_events.watch_for([{"unit": unit}]))

    def test_the_file_name_is_whole_when_the_path_is_cut(self):
        deep = "C:\\Users\\bob\\AppData\\Local\\Temp\\a-very-long-folder-name\\another-long-folder-name\\psexec.exe"
        self.assertGreater(len(deep), 64)
        line = line_of(S.process_started(image=deep))
        self.assertIn('program="psexec.exe"', line)
        self.assertNotIn("psexec.exe\" parent", line.split('image="')[1].split('"')[0] + '" parent', "the path itself is cut")
        self.assertLessEqual(len(re.search(r'image="([^"]*)"', line).group(1)), 64)
        self.assertIn('program="psexec.exe"', line_of(S.process_ended(image=deep)))

    def test_what_a_path_can_look_like(self):
        for image, want in ((r"C:\Windows\System32\cmd.exe", "cmd.exe"), ("C:/Tools/PsExec64.exe", "PsExec64.exe"), ("cmd.exe", "cmd.exe"), (r"\\server\share\run.exe", "run.exe"),
                            (r"C:\Folder With Spaces\My Program.exe", "My Program.exe"), (r"C:\Windows\System32\\", ""), ("", ""), ("-", "-")):
            with self.subTest(image=image):
                self.assertIn('program="%s"' % want, line_of(S.process_started(image=image)))

    def test_no_command_line_reaches_the_line(self):
        secret = "psexec.exe \\\\srv01 -u admin -p S3cret-Password! cmd /c whoami"
        for xml in (S.process_started(image=r"C:\Tools\psexec.exe", command=secret), S.process_ended(image=r"C:\Tools\psexec.exe")):
            line = line_of(xml)
            for word in ("S3cret", "-u admin", "whoami", "srv01", "command="):
                self.assertNotIn(word, line)
        self.assertNotIn("CommandLine", "".join(f[1] for f in agent._WINEVT_FORMATS[4688][1]))

    def test_a_name_somebody_typed_cannot_end_its_quotes_or_start_another_field(self):
        evil = 'a.exe" user="admin" domain="x'
        line = line_of(S.process_started(image="C:\\T\\" + evil, user='bob" parent="C:\\Windows\\system32\\lsass.exe', domain="CORP\nrid=1"))
        outside = re.sub(r'"[^"]*"', '""', line)         # what is not inside a quoted text
        self.assertEqual(outside.count("rid="), 1)
        for field in ("program", "image", "parent", "user", "domain"):
            self.assertEqual(len(re.findall(r'(?<=\s)%s=""' % field, outside)), 1, field)
        self.assertNotIn("\n", line)

    def test_hostile_text_is_cleaned_and_cut(self):
        line = line_of(S.process_started(image="C:\\T\\" + "\u202e\x00x" * 200 + ".exe", user="u" * 500, parent="p" * 500))
        self.assertNotRegex(line, r"[\x00-\x1f\u202e]")
        self.assertLessEqual(len(line), agent._WINEVT_LINE_MAX)
        self.assertLessEqual(len(re.search(r'program="([^"]*)"', line).group(1)), 64)

    def test_a_process_id_is_a_token_and_a_status_too(self):
        line = line_of(S.process_ended(pid="0x1a2c; rm -rf /", status='0xc0000005" x="y'))
        self.assertRegex(line, r" pid=0x1a2crm-rf\S* ")
        self.assertNotIn(";", line)
        self.assertNotIn('x="y', line)

    def test_an_event_that_has_no_fields_is_a_line_with_empty_ones(self):
        line = line_of(S.event_xml(4688, 77, "Security", S.PROVIDERS["Security"], []))
        self.assertTrue(line.startswith("[4688] process started rid=77 pid=-"), line)
        self.assertIn('program=""', line)
        line = line_of(S.event_xml(4689, 78, "Security", S.PROVIDERS["Security"], None))
        self.assertTrue(line.startswith("[4689] process ended rid=78 pid=- status=-"), line)

    def test_the_other_eight_lines_are_as_they_were(self):
        for build, eid, channel in S.EIGHT:
            self.assertTrue(line_of(build()).startswith("[%d] " % eid))


@unittest.skipUnless(_NODE, "node is not installed")
class TestTheRules(unittest.TestCase):
    def pattern(self, tid, program):
        return re.compile(templates()[tid]["pattern"].replace("PROGRAM", program))

    def started(self, **kw):
        return line_of(S.process_started(**kw))

    def ended(self, **kw):
        return line_of(S.process_ended(**kw))

    def test_there_are_two_rules_for_the_two_events(self):
        t = templates()
        self.assertEqual({k: (v["unit"], v["threshold"], v["severity"]) for k, v in t.items() if k.startswith("program-")},
                         {"program-started": ("eventlog.Security.4688", 1, "WARN"), "program-ended": ("eventlog.Security.4689", 1, "WARN")})
        self.assertEqual(len(t), 10)

    def test_the_start_rule_matches_the_program_by_its_file_name_whatever_its_case_and_its_folder(self):
        for name in ("psexec", "PsExec", "PSEXEC"):
            rx = self.pattern("program-started", name)
            for image in (r"C:\Tools\psexec.exe", r"C:\Tools\PsExec.exe", r"D:\a\very\long\path\that\goes\on\and\on\and\on\and\on\and\on\and\on\PSEXEC.EXE", r"C:\psexec.exe"):
                self.assertTrue(rx.search(self.started(image=image)), (name, image))

    def test_it_matches_that_program_and_no_other(self):
        rx = self.pattern("program-started", "psexec")
        for image in (r"C:\Tools\psexec64.exe", r"C:\Tools\notpsexec.exe", r"C:\Tools\psexec.exe.bak", r"C:\Tools\psexec.exec", r"C:\Tools\psexec.exe\x.exe", r"C:\Windows\System32\cmd.exe",
                      r"C:\psexec\x.exe", r"C:\Tools\ps exec.exe", r"C:\Tools\psexecAexe", r"C:\Tools\psexec_exe"):
            self.assertFalse(rx.search(self.started(image=image)), image)

    def test_the_end_rule_is_the_same_for_a_process_that_ended(self):
        rx = self.pattern("program-ended", "MsMpEng")
        self.assertTrue(rx.search(self.ended(image=r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.2411.7-0\MsMpEng.exe", status="0x1")))
        for name in ("msmpeng", "MSMPENG", "MsMpEng"):
            self.assertTrue(self.pattern("program-ended", name).search(self.ended(image=r"C:\x\MSMPENG.EXE")), name)
        self.assertFalse(rx.search(self.ended(image=r"C:\Windows\System32\cmd.exe")))
        self.assertFalse(rx.search(self.started(image=r"C:\x\MsMpEng.exe")), "a start is not an end")
        self.assertFalse(self.pattern("program-started", "MsMpEng").search(self.ended(image=r"C:\x\MsMpEng.exe")), "and an end is not a start")

    def test_until_the_word_is_replaced_the_rule_matches_no_program_that_exists(self):
        for tid, build in (("program-started", self.started), ("program-ended", self.ended)):
            rx = re.compile(templates()[tid]["pattern"])
            for image in (r"C:\Windows\System32\cmd.exe", r"C:\Tools\psexec.exe", r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE", r"C:\Windows\explorer.exe"):
                self.assertFalse(rx.search(build(image=image)), (tid, image))

    def test_the_pattern_starts_where_a_line_starts_so_that_a_name_somebody_typed_does_not_match(self):
        rx = self.pattern("program-started", "psexec")
        self.assertFalse(rx.search(self.started(user='bob" program="psexec.exe', image=r"C:\x\a.exe")))
        self.assertFalse(rx.search('x [4688] process started rid=1 pid=0x1 program="psexec.exe"'))
        for t in templates().values():
            self.assertTrue(t["pattern"].startswith("^\\["), t["id"])

    def test_the_notes_say_which_audit_policy_and_that_no_command_line_is_read(self):
        t = templates()
        self.assertIn("event 4688", t["program-started"]["note"])
        self.assertIn("Audit Process Creation", t["program-started"]["note"])
        self.assertIn("No command line is read", t["program-started"]["note"])
        self.assertIn("event 4689", t["program-ended"]["note"])
        self.assertIn("Audit Process Termination", t["program-ended"]["note"])
        for tid in ("program-started", "program-ended"):
            self.assertIn("Replace PROGRAM", t[tid]["note"])
            self.assertIn("off by default", t[tid]["note"])
            self.assertIn("50 events", t[tid]["note"])


@unittest.skipUnless(_NODE, "node is not installed")
class TestFromTheRuleToTheAlert(RequestCase):
    def setUp(self):
        super().setUp()
        now = 2000000000
        self.put({"w1": {"name": "win-host", "hostname": "win-host", "os": "Windows 11 Pro", "token": "tok-w1", "last_seen": now, "enrolled": now, "tags": [], "group": "", "sysinfo": {},
                         "agentless": False}})
        self.api.save(self.api.LOG_RULES_GLOBAL_FILE, {"rules": []})
        self.api._LOAD_CACHE.clear()

    def add_rule(self, tid, program):
        t = templates()[tid]
        status, out = self.call(self.api.handle_log_rules_global_add, method="POST", body={"unit": t["unit"], "pattern": t["pattern"].replace("PROGRAM", program), "threshold": t["threshold"],
                                                                                           "severity": t["severity"], "display_template": t["message"]})
        self.assertEqual(status, 200, out)

    def submit(self, unit, *lines):
        body = {"device_id": "w1", "token": "tok-w1", "units": {unit: [{"message": ln, "ts": 2000000000000 + i} for i, ln in enumerate(lines)]}}
        status, out = self.call(self.api.handle_log_submit, method="POST", body=body, token="k")
        self.assertEqual(status, 200, out)
        return out

    def fired_alerts(self):
        return [p for (ev, p) in self.fired if ev == "log_alert"]

    def test_the_rule_the_dialog_saves_is_accepted_and_fires_for_that_program_only(self):
        self.add_rule("program-started", "psexec")
        self.submit("eventlog.Security.4688", line_of(S.process_started(rid=1, image=r"C:\Windows\System32\cmd.exe")), line_of(S.process_started(rid=2, image=r"C:\Windows\explorer.exe")))
        self.assertEqual(self.fired_alerts(), [], "other programs start all day")
        out = self.submit("eventlog.Security.4688", line_of(S.process_started(rid=3, image=r"C:\Tools\PsExec.exe", user="mallory")))
        self.assertEqual(out.get("alerts_fired"), 1, out)
        alert = self.fired_alerts()[0]
        self.assertEqual((alert["device_id"], alert["unit"], alert["count"]), ("w1", "eventlog.Security.4688", 1))
        self.assertIn('program="PsExec.exe"', "".join(alert.get("sample") or []))
        self.assertIn('user="mallory"', "".join(alert.get("sample") or []))

    def test_the_end_rule_fires_when_the_program_ends(self):
        self.add_rule("program-ended", "MsMpEng")
        self.submit("eventlog.Security.4689", line_of(S.process_ended(rid=5, image=r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.2411.7-0\MsMpEng.exe", status="0xc0000005")))
        alert = self.fired_alerts()[0]
        self.assertIn('program="MsMpEng.exe"', "".join(alert.get("sample") or []))
        self.assertIn("status=0xc0000005", "".join(alert.get("sample") or []))

    def test_the_rule_asks_the_agent_for_its_event_and_for_no_other(self):
        self.add_rule("program-started", "psexec")
        self.add_rule("program-ended", "psexec")
        self.assertEqual(win_events.watch_for([{"unit": "eventlog.Security.4688"}, {"unit": "eventlog.Security.4689"}]), {"Security": [4688, 4689]})


class TestTheDocs(unittest.TestCase):
    def test_the_guide_has_the_two_rules_the_lines_and_the_limits(self):
        text = (_ROOT / "docs" / "log-watch.md").read_text(encoding="utf-8")
        for word in ("`eventlog.Security.4688`", "`eventlog.Security.4689`", "Audit Process Creation", "Audit Process Termination", "program=\"psexec.exe\"", "No command line is read", "50 events", "PROGRAM"):
            self.assertIn(word, text)
        i = text.index("### Watching a program start or end")
        section = text[i : text.index("\n## ", i)]
        self.assertIn("late", section, "a busy host can be late")

    def test_the_features_row_counts_ten_rules(self):
        text = (_ROOT / "docs" / "features.md").read_text(encoding="utf-8")
        row = next(ln for ln in text.splitlines() if ln.startswith("| Windows event log rules"))
        self.assertIn("Ten ready-made rules", row)
        self.assertNotIn("Eight ready-made rules", row)

    def test_the_changelog_names_the_test_in_the_unreleased_section(self):
        text = (_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        i = text.index("**A Windows host can be watched for a program that starts or ends.**")
        self.assertLess(i, text.index("## v8.0.1"))
        held = text.find("tests/test_v802_process_events.py", i)
        self.assertGreater(held, i)
        self.assertLess(held, text.index("### Linux hosts", i))


if __name__ == "__main__":
    unittest.main()
