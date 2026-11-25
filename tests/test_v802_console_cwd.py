#!/usr/bin/env python3
"""8.0.2 (G23): the Agent console keeps its working directory from one command to the next, in PowerShell and in the shell.

The console runs each command as its own process, so a `cd` was lost with the process that ran it. It now keeps a directory of its own: the page sends it with each command, the server puts it
in front of the command (`console_cwd.wrap`) after the allowlist and the change approval have read the command as it was typed, and a `cd` asks the host where it ended up (`report_cwd`: the
last line of the output is the directory, and the server takes it out and says it on its own).

What has to hold is held by running the wrapped text: under PowerShell and under sh, with directories that have spaces, an apostrophe, brackets and the text of an injection, with a directory
that does not exist and with a command that fails. The handler is asked through the real dispatcher with a stand-in for the agent's answer, and the page's functions run under node. The planted
faults are in `<scratchpad>/spec_g23.py`.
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
_JS = _ROOT / "server" / "html" / "static" / "js"
for _p in (str(_HERE), str(_ROOT / "server" / "cgi-bin")):
    if _p not in sys.path:
        sys.path.insert(0, _p)
os.environ.setdefault("RP_DATA_DIR", tempfile.mkdtemp(prefix="rp-concwd-"))

import console_cwd as C  # noqa: E402
import srcpin  # noqa: E402
from request_harness import RequestCase  # noqa: E402

_NODE = shutil.which("node")
_PWSH = shutil.which("pwsh") or next((p for p in ("/home/jaove/.local/bin/pwsh",) if os.path.exists(p)), None)
_SH = shutil.which("sh")


# ── the module ──────────────────────────────────────────────────────────────────────────────────────────────────────────


class TestWhatItIs(unittest.TestCase):
    def test_the_shell_is_the_prefix_of_the_command(self):
        for cmd, want in (("ps:Get-Process", "ps"), ("cmd:dir", "cmd"), ("exec:ls", "sh"), ("ls", ""), ("", ""), ("PS:x", ""), (" ps:x", ""), (None, ""), (5, ""), (["ps:x"], "")):
            self.assertEqual(C.shell_of(cmd), want, repr(cmd))

    def test_a_directory_that_is_accepted(self):
        for shell in ("ps", "sh"):
            for cwd in ("", None, "C:\\Windows", "/var/log", "C:\\Program Files\\App", "O'Brien", "br[ack]ets", "semi;colon", "dollar$HOME", "back`tick", "日本語", " leading and trailing ", "a" * 260):
                got = C.clean_cwd(cwd, shell)
                self.assertEqual(got, cwd or "", (shell, cwd))

    def test_a_directory_that_is_refused(self):
        for shell in ("ps", "sh", "cmd"):
            for cwd in ("a" * 261, "a\nb", "a\rb", "a\x00b", "a\x1bb", "a\x7fb", "a\x85b", "a\u2028b", "a\u2029b", 5, ["a"], {"a": 1}, True, b"x", 1.5):
                self.assertIsNone(C.clean_cwd(cwd, shell), (shell, cwd))

    def test_powershell_has_five_ways_to_end_a_string_and_one_of_them_is_not_doubled(self):
        for quote in "\u2018\u2019\u201a\u201b":
            self.assertIsNone(C.clean_cwd("a" + quote + "b", "ps"), hex(ord(quote)))
            self.assertEqual(C.clean_cwd("a" + quote + "b", "sh"), "a" + quote + "b", "a shell does not care")
        self.assertEqual(C.clean_cwd("O'Brien", "ps"), "O'Brien", "the ASCII quote is doubled")

    def test_the_wrapper_for_powershell(self):
        self.assertEqual(C.wrap("ps:Get-Process", "C:\\Windows"), "ps:Set-Location -LiteralPath 'C:\\Windows' -ErrorAction Stop\nGet-Process")
        self.assertEqual(C.wrap("ps:Get-Process", "O'Brien"), "ps:Set-Location -LiteralPath 'O''Brien' -ErrorAction Stop\nGet-Process")
        self.assertEqual(C.wrap("ps:cd ..", "C:\\a", report=True), "ps:Set-Location -LiteralPath 'C:\\a' -ErrorAction Stop\ncd ..\n(Get-Location).Path")
        self.assertEqual(C.wrap("ps:cd C:\\x", "", report=True), "ps:cd C:\\x\n(Get-Location).Path", "the first cd of a console that has no directory yet")
        self.assertEqual(C.wrap("ps:Get-Process", ""), "ps:Get-Process")

    def test_the_wrapper_for_the_shell(self):
        self.assertEqual(C.wrap("exec:ls -l", "/var/log"), "exec:cd '/var/log' && {\nls -l\n}")
        self.assertEqual(C.wrap("exec:ls", "/it's"), "exec:cd '/it'\\''s' && {\nls\n}")
        self.assertEqual(C.wrap("exec:cd ..", "/var/log", report=True), "exec:cd '/var/log' && {\ncd ..\n}; rc=$?; pwd; exit $rc")
        self.assertEqual(C.wrap("exec:cd /tmp", "", report=True), "exec:{\ncd /tmp\n}; rc=$?; pwd; exit $rc")
        self.assertEqual(C.wrap("exec:ls", ""), "exec:{\nls\n}")

    def test_no_wrapper_for_cmd_for_a_bare_command_or_a_directory_that_is_refused(self):
        for cmd, cwd in (("cmd:dir", "C:\\"), ("cmd:dir", ""), ("ls", "/"), ("", "/"), (None, "/"), ("ps:x", "a\nb"), ("exec:x", "a" * 300), ("ps:x", "a\u2018b")):
            self.assertIsNone(C.wrap(cmd, cwd), (cmd, cwd))

    def test_the_directory_a_command_ended_in_is_the_last_line_and_is_taken_out(self):
        got, cwd = C.take_report({"cmd": "x", "output": "line one\nC:\\Users\\bob\n", "rc": 0}, "ps")
        self.assertEqual((got["output"], cwd, got["rc"], got["cmd"]), ("line one", "C:\\Users\\bob", 0, "x"))
        got, cwd = C.take_report({"cmd": "x", "output": "/var/log\r\n", "rc": None}, "sh")
        self.assertEqual((got["output"], cwd), ("", "/var/log"))
        got, cwd = C.take_report({"cmd": "x", "output": "a\r\nb\r\n/srv", "rc": 0}, "sh")
        self.assertEqual((got["output"], cwd), ("a\nb", "/srv"))

    def test_a_record_that_has_no_directory_to_give_is_left_as_it_is(self):
        for record in ({"output": "x\n/tmp", "rc": 1}, {"output": "x\n/tmp", "rc": "0"}, {"output": 5, "rc": 0}, {"rc": 0}, {"output": "", "rc": 0}, {"output": "x\n" + "a" * 300, "rc": 0},
                       {"output": "x\nbad\x00dir", "rc": 0}, "text", None, 5, [1]):
            got, cwd = C.take_report(record, "sh")
            self.assertEqual((got, cwd), (record, ""), repr(record))

    def test_the_record_is_copied_and_not_changed(self):
        record = {"cmd": "x", "output": "a\n/tmp", "rc": 0}
        got, _ = C.take_report(record, "sh")
        self.assertEqual(record["output"], "a\n/tmp")
        self.assertIsNot(got, record)


# ── what the wrapped text does ──────────────────────────────────────────────────────────────────────────────────────────

NAMES = ("plain", "with space", "O'Brien", "br[acket]s", "semi;colon", "dollar$HOME", "back`tick", "unicode-é-日本", "paren(s)", "amp&ersand", "hash#tag", "percent%PATH%", "tilde~1")


class _Run(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp(prefix="rp-concwd-fs-"))
        self.addCleanup(shutil.rmtree, str(self.root), True)
        self.dirs = {n: self.root / n for n in NAMES}
        for d in self.dirs.values():
            d.mkdir()

    def run_text(self, wrapped):
        raise NotImplementedError


@unittest.skipUnless(_PWSH, "PowerShell is not available here")
class TestUnderPowerShell(_Run):
    def run_text(self, wrapped):
        assert wrapped.startswith("ps:")
        r = subprocess.run([str(_PWSH), "-NoProfile", "-NonInteractive", "-Command", wrapped[3:]], capture_output=True, text=True, timeout=120, cwd=str(self.root))
        return r.returncode, r.stdout, r.stderr

    def test_a_command_runs_in_the_directory_whatever_the_directory_is_called(self):
        for name, d in self.dirs.items():
            with self.subTest(name=name):
                rc, out, err = self.run_text(C.wrap("ps:(Get-Location).ProviderPath", str(d)))
                self.assertEqual((rc, out.strip()), (0, str(d)), err)

    def test_a_directory_that_does_not_exist_runs_nothing(self):
        marker = self.root / "ran.txt"
        rc, out, err = self.run_text(C.wrap("ps:New-Item -ItemType File -Path '%s' | Out-Null" % marker, str(self.root / "gone")))
        self.assertNotEqual(rc, 0)
        self.assertFalse(marker.exists(), "the command ran although the directory is not there")
        self.assertIn("gone", err + out)

    def test_a_command_with_two_parts_runs_neither_when_the_directory_is_not_there(self):
        a, b = self.root / "first.txt", self.root / "second.txt"
        rc, out, err = self.run_text(C.wrap("ps:New-Item -ItemType File -Path '%s' | Out-Null; New-Item -ItemType File -Path '%s' | Out-Null" % (a, b), str(self.root / "gone")))
        self.assertNotEqual(rc, 0)
        self.assertEqual((a.exists(), b.exists()), (False, False))

    def test_the_text_of_an_injection_is_a_name_and_nothing_else(self):
        for evil in ("x'; New-Item -ItemType File pwned-ps; '", "x'\nNew-Item -ItemType File pwned-ps\n'", "$(New-Item -ItemType File pwned-ps)", "x' -ErrorAction Ignore; New-Item pwned-ps #",
                     "`'; New-Item pwned-ps; `'"):
            cwd = evil if "\n" not in evil else None
            if cwd is None:
                self.assertIsNone(C.clean_cwd(evil, "ps"))
                continue
            wrapped = C.wrap("ps:'ran'", cwd)
            self.assertIsNotNone(wrapped, evil)
            rc, out, err = self.run_text(wrapped)
            self.assertNotEqual(rc, 0, evil)
            self.assertNotIn("ran", out, evil)
            self.assertFalse((self.root / "pwned-ps").exists(), evil)
            self.assertFalse(list(Path(".").glob("pwned-ps")), evil)

    def test_the_exit_code_of_the_command_is_the_exit_code(self):
        d = str(self.dirs["plain"])
        for code in (0, 1, 7, 42):
            rc, out, err = self.run_text(C.wrap("ps:exit %d" % code, d))
            self.assertEqual(rc, code, err)

    def test_a_failing_command_fails_as_it_would_without_a_directory(self):
        d = str(self.dirs["plain"])
        rc, out, err = self.run_text(C.wrap("ps:Get-Item -Path does-not-exist -ErrorAction Stop", d))
        self.assertNotEqual(rc, 0)

    def test_a_cd_reports_where_it_ended_up(self):
        a = self.dirs["plain"]
        (a / "sub dir").mkdir()
        rc, out, err = self.run_text(C.wrap("ps:cd 'sub dir'", str(a), report=True))
        self.assertEqual(rc, 0, err)
        got, cwd = C.take_report({"output": out, "rc": rc}, "ps")
        self.assertEqual(cwd, str(a / "sub dir"))
        self.assertEqual(got["output"], "")
        rc, out, err = self.run_text(C.wrap("ps:cd ..", str(a / "sub dir"), report=True))
        self.assertEqual(C.take_report({"output": out, "rc": rc}, "ps")[1], str(a))

    def test_the_first_cd_of_a_console_with_no_directory(self):
        rc, out, err = self.run_text(C.wrap("ps:cd '%s'" % self.dirs["with space"], "", report=True))
        self.assertEqual(C.take_report({"output": out, "rc": rc}, "ps")[1], str(self.dirs["with space"]), err)

    def test_a_cd_that_fails_leaves_the_directory_where_it_was(self):
        a = self.dirs["plain"]
        rc, out, err = self.run_text(C.wrap("ps:cd nowhere-at-all", str(a), report=True))
        self.assertEqual(C.take_report({"output": out, "rc": rc}, "ps")[1], str(a), "the last line is the directory the console was in")

    def test_a_comment_at_the_end_of_the_command_does_not_eat_the_report(self):
        rc, out, err = self.run_text(C.wrap("ps:cd .. # up", str(self.dirs["plain"]), report=True))
        self.assertEqual(C.take_report({"output": out, "rc": rc}, "ps")[1], str(self.root), err)


@unittest.skipUnless(_SH, "sh is not available here")
class TestUnderTheShell(_Run):
    def run_text(self, wrapped):
        assert wrapped.startswith("exec:")
        r = subprocess.run([str(_SH), "-c", wrapped[5:]], capture_output=True, text=True, timeout=60, cwd=str(self.root))
        return r.returncode, r.stdout, r.stderr

    def test_a_command_runs_in_the_directory_whatever_the_directory_is_called(self):
        for name, d in self.dirs.items():
            with self.subTest(name=name):
                rc, out, err = self.run_text(C.wrap("exec:pwd", str(d)))
                self.assertEqual((rc, out.strip()), (0, str(d)), err)

    def test_a_directory_that_does_not_exist_runs_nothing(self):
        marker = self.root / "ran.txt"
        rc, out, err = self.run_text(C.wrap("exec:touch '%s'" % marker, str(self.root / "gone")))
        self.assertNotEqual(rc, 0)
        self.assertFalse(marker.exists())

    def test_a_command_with_two_parts_runs_neither_when_the_directory_is_not_there(self):
        a, b = self.root / "first.txt", self.root / "second.txt"
        rc, out, err = self.run_text(C.wrap("exec:touch '%s'; touch '%s'" % (a, b), str(self.root / "gone")))
        self.assertNotEqual(rc, 0)
        self.assertEqual((a.exists(), b.exists()), (False, False), "the second part ran outside the directory")

    def test_the_text_of_an_injection_is_a_name_and_nothing_else(self):
        for evil in ("x'; touch pwned-sh; '", "x'$(touch pwned-sh)'", "$(touch pwned-sh)", "`touch pwned-sh`", "x' && touch pwned-sh && echo '", "x\\'; touch pwned-sh; echo \\'", "'; touch pwned-sh #"):
            wrapped = C.wrap("exec:echo ran", evil)
            self.assertIsNotNone(wrapped, evil)
            rc, out, err = self.run_text(wrapped)
            self.assertNotEqual(rc, 0, evil)
            self.assertNotIn("ran", out, evil)
            self.assertFalse((self.root / "pwned-sh").exists(), evil)

    def test_the_exit_code_of_the_command_is_the_exit_code(self):
        d = str(self.dirs["plain"])
        for code in (0, 1, 7, 42):
            rc, out, err = self.run_text(C.wrap("exec:exit %d" % code, d))
            self.assertEqual(rc, code, err)
            rc, out, err = self.run_text(C.wrap("exec:(exit %d)" % code, d, report=True))
            self.assertEqual(rc, code, "the exit code is kept when the directory is reported too")

    def test_a_cd_reports_where_it_ended_up_and_a_failing_command_is_not_taken_for_one(self):
        a = self.dirs["plain"]
        (a / "sub dir").mkdir()
        rc, out, err = self.run_text(C.wrap("exec:cd 'sub dir'", str(a), report=True))
        self.assertEqual(C.take_report({"output": out, "rc": rc}, "sh"), ({"output": "", "rc": 0}, str(a / "sub dir")))
        rc, out, err = self.run_text(C.wrap("exec:cd ..", str(a / "sub dir"), report=True))
        self.assertEqual(C.take_report({"output": out, "rc": rc}, "sh")[1], str(a))
        rc, out, err = self.run_text(C.wrap("exec:cd nowhere-at-all", str(a), report=True))
        self.assertNotEqual(rc, 0)
        self.assertEqual(C.take_report({"output": out, "rc": rc}, "sh")[1], "", "a cd that failed has no new directory")

    def test_the_first_cd_of_a_console_with_no_directory(self):
        rc, out, err = self.run_text(C.wrap("exec:cd '%s'" % self.dirs["with space"], "", report=True))
        self.assertEqual(C.take_report({"output": out, "rc": rc}, "sh")[1], str(self.dirs["with space"]), err)

    def test_a_comment_at_the_end_of_the_command_does_not_eat_the_closing_brace(self):
        rc, out, err = self.run_text(C.wrap("exec:pwd # where am I", str(self.dirs["plain"])))
        self.assertEqual((rc, out.strip()), (0, str(self.dirs["plain"])), err)
        rc, out, err = self.run_text(C.wrap("exec:cd .. # up", str(self.dirs["plain"]), report=True))
        self.assertEqual(C.take_report({"output": out, "rc": rc}, "sh")[1], str(self.root), err)

    def test_a_command_with_two_parts_runs_both_in_the_directory(self):
        rc, out, err = self.run_text(C.wrap("exec:pwd; pwd; echo done", str(self.dirs["plain"])))
        self.assertEqual(out.split(), [str(self.dirs["plain"])] * 2 + ["done"])


# ── the handler ─────────────────────────────────────────────────────────────────────────────────────────────────────────


class _Console(RequestCase):
    def setUp(self):
        super().setUp()
        now = 2000000000
        mk = lambda name, os_, **kw: dict({"name": name, "os": os_, "monitored": True, "last_seen": now, "sysinfo": {}}, **kw)   # noqa: E731
        self.hosts = {"w1": mk("win", "Windows 11"), "l1": mk("lin", "Ubuntu 24.04"), "locked": mk("locked", "Windows 11", allowed_commands=["ps:Get-Process"])}
        self.put(self.hosts)
        self.agent_output = {"cmd": "x", "output": "ok", "rc": 0}
        self.seen = []
        self._sleep = self.api.time.sleep

        def agent_answers(_seconds=0):
            """The agent reports at its next heartbeat: here, when the handler first sleeps."""
            lp = self.api.load(self.api.LONGPOLL_FILE)
            for dev_id, slot in list(lp.items()):
                if not slot.get("ready"):
                    self.seen.append((dev_id, list((self.api.load(self.api.CMDS_FILE) or {}).get(dev_id) or [])))
                    slot.update({"ready": True, "output": dict(self.agent_output)})
            self.api.save(self.api.LONGPOLL_FILE, lp)

        self.api.time.sleep = agent_answers
        self.addCleanup(lambda: setattr(self.api.time, "sleep", self._sleep))

    def exec(self, cmd, token="k", dev="w1", **extra):
        return self.request("/api/exec/wait", "POST", token=token, body=dict({"device_id": dev, "cmd": cmd, "timeout": 10}, **extra))

    def queued(self, dev="w1"):
        return list((self.api.load(self.api.CMDS_FILE) or {}).get(dev) or [])


class TestTheHandler(_Console):
    def test_the_positive_control_a_command_without_a_directory_runs_as_it_always_did(self):
        status, out = self.exec("ps:Get-Process")
        self.assertEqual(status, 200, out)
        self.assertEqual(self.queued(), ["ps:Get-Process"])
        self.assertEqual(out["output"]["output"], "ok")
        self.assertNotIn("cwd", out)

    def test_a_directory_is_put_in_front_of_the_command(self):
        status, out = self.exec("ps:Get-Process", cwd="C:\\Users\\bob")
        self.assertEqual(status, 200, out)
        self.assertEqual(self.queued(), ["ps:Set-Location -LiteralPath 'C:\\Users\\bob' -ErrorAction Stop\nGet-Process"])
        self.assertNotIn("cwd", out, "the answer names a directory only when the command was a cd")
        status, out = self.exec("exec:ls", dev="l1", cwd="/var/log")
        self.assertEqual(self.queued("l1"), ["exec:cd '/var/log' && {\nls\n}"])

    def test_a_bare_command_is_a_shell_command_as_before_and_gets_the_directory(self):
        status, out = self.exec("ls", dev="l1", cwd="/srv")
        self.assertEqual(status, 200, out)
        self.assertEqual(self.queued("l1"), ["exec:cd '/srv' && {\nls\n}"])

    def test_a_cd_gets_the_new_directory_back_and_the_output_without_it(self):
        self.agent_output = {"cmd": "x", "output": "Cannot find nothing\nC:\\Users\\bob\\Documents\r\n", "rc": 0}
        status, out = self.exec("ps:cd Documents", cwd="C:\\Users\\bob", report_cwd=True)
        self.assertEqual(status, 200, out)
        self.assertEqual(out["cwd"], "C:\\Users\\bob\\Documents")
        self.assertEqual(out["output"]["output"], "Cannot find nothing")
        self.assertEqual(self.queued(), ["ps:Set-Location -LiteralPath 'C:\\Users\\bob' -ErrorAction Stop\ncd Documents\n(Get-Location).Path"])

    def test_a_cd_that_failed_gives_no_directory(self):
        self.agent_output = {"cmd": "x", "output": "cd: nowhere: No such file\n/home/bob", "rc": 1}
        status, out = self.exec("exec:cd nowhere", dev="l1", cwd="/home/bob", report_cwd=True)
        self.assertEqual(status, 200, out)
        self.assertNotIn("cwd", out)
        self.assertEqual(out["output"]["output"], "cd: nowhere: No such file\n/home/bob", "the output is whole")

    def test_what_an_agent_says_that_is_not_a_directory_is_not_one(self):
        for text in ("done", "a" * 400, "x\x00y", "\n"):
            self.agent_output = {"cmd": "x", "output": "out\n" + text, "rc": 0}
            status, out = self.exec("exec:cd /tmp", dev="l1", report_cwd=True)
            self.assertEqual(status, 200, out)
            self.assertEqual(out.get("cwd", "").strip("\r"), out.get("cwd", ""))
            if text in ("a" * 400, "x\x00y"):
                self.assertNotIn("cwd", out, text)

    def test_a_directory_that_is_refused_queues_nothing(self):
        for cwd in ("a\nb", "a" * 261, ["x"], {"a": 1}, 5, "x\u2018y"):
            status, out = self.exec("ps:Get-Process", cwd=cwd)
            self.assertEqual(status, 400 if not isinstance(cwd, (int,)) else status, (cwd, out))
            if status == 400:
                self.assertEqual(self.queued(), [], cwd)
                self.assertIn("working directory", out["error"])

    def test_a_directory_with_cmd_is_refused_and_cmd_without_one_is_as_before(self):
        status, out = self.exec("cmd:dir", cwd="C:\\")
        self.assertEqual(status, 400, out)
        self.assertIn("not for cmd.exe", out["error"])
        self.assertEqual(self.queued(), [])
        status, out = self.exec("cmd:dir", report_cwd=True)
        self.assertEqual(status, 400, out)
        status, out = self.exec("cmd:dir")
        self.assertEqual(status, 200, out)
        self.assertEqual(self.queued(), ["cmd:dir"])

    def test_the_allowlist_reads_the_command_as_it_was_typed(self):
        status, out = self.exec("ps:Get-Process", dev="locked", cwd="C:\\Windows")
        self.assertEqual(status, 200, out)
        self.assertEqual(self.queued("locked"), ["ps:Set-Location -LiteralPath 'C:\\Windows' -ErrorAction Stop\nGet-Process"])
        status, out = self.exec("ps:Get-Process; calc", dev="locked", cwd="C:\\Windows")
        self.assertEqual(status, 403, out)
        status, out = self.exec("ps:Get-Process", dev="locked", cwd="x'\nGet-Process; calc; '")
        self.assertEqual(status, 400, "a directory cannot carry a second command past the allowlist")

    def test_a_directory_cannot_put_a_command_past_the_allowlist_whatever_it_holds(self):
        for cwd in ("x'; calc; '", "$(calc)", "x' -ErrorAction Ignore; calc #"):
            self.seen.clear()
            status, out = self.exec("ps:Get-Process", dev="locked", cwd=cwd)
            self.assertEqual(status, 200, out)
            queued = self.queued("locked")[-1]
            self.assertEqual(queued, "ps:Set-Location -LiteralPath '%s' -ErrorAction Stop\nGet-Process" % cwd.replace("'", "''"))
            self.assertEqual(queued.count("\n"), 1, "one more line, the command, and nothing a directory wrote")

    def test_change_approval_parks_the_command_with_its_directory(self):
        self.put(self.hosts, change_approval_enabled=True)
        status, out = self.exec("ps:Get-Process", cwd="C:\\Windows")
        self.assertEqual(status, 202, out)
        self.assertTrue(out.get("approval_required"))
        self.assertEqual(self.queued(), [], "nothing runs before a second administrator agrees")
        conf = self.api.load(self.api.CONFIRMATIONS_FILE)
        rows = conf.get("confirmations", conf) if isinstance(conf, dict) else conf
        text = json.dumps(rows)
        self.assertIn("Set-Location -LiteralPath", text)
        self.assertIn("C:\\\\Windows", text)

    def test_only_an_administrator_may_ask(self):
        for token in ("v", "mc", "au", "fi"):
            status, out = self.exec("ps:Get-Process", token=token, cwd="C:\\Windows")
            self.assertIn(status, (401, 403), (token, out))
        self.assertEqual(self.queued(), [])

    def test_a_host_that_is_not_there_is_not_found_and_not_a_directory_error(self):
        status, out = self.exec("ps:Get-Process", dev="nope", cwd="C:\\Windows")
        self.assertEqual(status, 404, out)

    def test_the_report_switch_is_read_as_a_flag(self):
        self.agent_output = {"cmd": "x", "output": "/tmp", "rc": 0}
        for value, want in ((True, True), (1, True), (False, False), ("", False), (None, False), (0, False)):
            status, out = self.exec("exec:cd /tmp", dev="l1", report_cwd=value)
            self.assertEqual(status, 200, (value, out))
            self.assertEqual("cwd" in out, want, repr(value))


# ── the page ────────────────────────────────────────────────────────────────────────────────────────────────────────────

_APP_REMOTE = (_JS / "app-remote.js").read_text(encoding="utf-8")

_HARNESS = r"""
const els = {};
const el = id => els[id] || (els[id] = { id, value: '', textContent: '', innerHTML: '', placeholder: '', children: [], scrollTop: 0, scrollHeight: 0, className: '', style: {},
  appendChild(c) { this.children.push(c); return c; }, remove() {}, focus() {}, classList: { add() {}, remove() {}, toggle() {} } });
const listeners = {};
const document = { getElementById: el, querySelector: () => ({ textContent: '' }), createElement: () => ({ className: '', textContent: '', remove() {} }),
  addEventListener(type, fn) { (listeners[type] = listeners[type] || []).push(fn); } };
const devices = [{ id: 'w1', os: 'Windows 11' }, { id: 'l1', os: 'Ubuntu 24.04' }];
let calls = [];
let answers = [];
async function api(m, p, body) { calls.push({ m, p, body: JSON.parse(JSON.stringify(body)) }); return answers.length ? answers.shift() : { ok: true, output: { output: 'ok', rc: 0 } }; }
function escAttr(s) { return String(s); }
function escHtml(s) { return String(s); }
function openModal() {}
let _agentConDev = null;
"""


def _harness(body):
    names = ("openAgentConsole", "_agentConShowDir", "_agentConAppend", "_agentConBody", "agentConsoleRun")
    parts = []
    for n in names:
        kw = "async " if f"async function {n}(" in _APP_REMOTE else ""
        parts.append(kw + srcpin.js_function(_APP_REMOTE, n))
    consts = re.search(r"const _AGENT_CON_SHELLS = \{.*?\n\};", _APP_REMOTE, re.S).group(0) + "\n" + re.search(r"const _AGENT_CON_CD = \{[^\n]*\};", _APP_REMOTE).group(0)
    consts += "\n" + re.search(r"document\.addEventListener\('change'[^\n]*\n", _APP_REMOTE).group(0)
    code = _HARNESS + consts + "\n" + "\n".join(parts) + "\n(async () => {\n" + body + "\n})().catch(e => { console.error(e); process.exit(1); });\n"
    d = Path(tempfile.mkdtemp(prefix="rp-concwd-js-"))
    try:
        f = d / "run.js"
        f.write_text(code)
        r = subprocess.run([str(_NODE), str(f)], capture_output=True, text=True, timeout=60)
    finally:
        shutil.rmtree(d, ignore_errors=True)
    if r.returncode != 0:
        raise AssertionError("node failed: " + r.stderr[-900:])
    return json.loads(r.stdout)


def _type(command, shell="ps:"):
    return "el('agentcon-shell').value = %s; el('agentcon-input').value = %s; await agentConsoleRun();" % (json.dumps(shell), json.dumps(command))


@unittest.skipUnless(_NODE, "node is not installed")
class TestThePage(unittest.TestCase):
    def test_a_console_starts_in_the_agents_own_directory(self):
        got = _harness("openAgentConsole('w1', 'win'); console.log(JSON.stringify({ dir: el('agentcon-dir').textContent, cwd: _agentConDev.cwd }));")
        self.assertEqual(got, {"dir": "the agent's own directory", "cwd": ""})

    def test_a_command_sends_no_directory_until_there_is_one(self):
        got = _harness("openAgentConsole('w1', 'win'); " + _type("Get-Process") + " console.log(JSON.stringify(calls));")
        self.assertEqual(got, [{"m": "POST", "p": "/exec/wait", "body": {"device_id": "w1", "cmd": "ps:Get-Process", "timeout": 90}}])

    def test_a_cd_asks_for_the_directory_and_the_next_command_starts_there(self):
        got = _harness("""
  openAgentConsole('w1', 'win');
  answers.push({ ok: true, output: { output: '', rc: 0 }, cwd: 'C:\\\\Users\\\\bob' });
  %s
  %s
  console.log(JSON.stringify({ calls, dir: el('agentcon-dir').textContent }));
""" % (_type("cd C:\\Users\\bob"), _type("Get-ChildItem")))
        first, second = got["calls"]
        self.assertEqual(first["body"], {"device_id": "w1", "cmd": "ps:cd C:\\Users\\bob", "timeout": 90, "report_cwd": True})
        self.assertEqual(second["body"], {"device_id": "w1", "cmd": "ps:Get-ChildItem", "timeout": 90, "cwd": "C:\\Users\\bob"})
        self.assertEqual(got["dir"], "C:\\Users\\bob")

    def test_which_commands_are_a_cd(self):
        got = _harness("""
  openAgentConsole('w1', 'win');
  const out = {};
  for (const c of ['cd ..', 'CD ..', 'cd', 'chdir x', 'sl x', 'Set-Location x', 'set-location', 'cdx', 'cd..', 'echo cd x', 'scd x', 'slx', 'Get-Location', 'cd; ls']) {
    calls = [];
    el('agentcon-shell').value = 'ps:'; el('agentcon-input').value = c; await agentConsoleRun();
    out[c] = !!calls[0].body.report_cwd;
  }
  console.log(JSON.stringify(out));
""")
        self.assertEqual(got, {"cd ..": True, "CD ..": True, "cd": True, "chdir x": True, "sl x": True, "Set-Location x": True, "set-location": True, "cdx": False, "cd..": False, "echo cd x": False,
                               "scd x": False, "slx": False, "Get-Location": False, "cd; ls": True})

    def test_the_shell_only_knows_cd(self):
        got = _harness("""
  openAgentConsole('l1', 'lin');
  const out = {};
  for (const c of ['cd /tmp', 'cd', 'chdir x', 'sl x', 'Set-Location x', 'ls']) {
    calls = []; el('agentcon-shell').value = 'exec:'; el('agentcon-input').value = c; await agentConsoleRun(); out[c] = !!calls[0].body.report_cwd;
  }
  console.log(JSON.stringify(out));
""")
        self.assertEqual(got, {"cd /tmp": True, "cd": True, "chdir x": False, "sl x": False, "Set-Location x": False, "ls": False})

    def test_cmd_never_gets_a_directory_and_says_where_it_starts(self):
        got = _harness("""
  openAgentConsole('w1', 'win'); _agentConDev.cwd = 'C:\\\\Users\\\\bob';
  %s
  console.log(JSON.stringify({ body: calls[0].body, cwd: _agentConDev.cwd }));
""" % _type("dir", "cmd:"))
        self.assertEqual(got["body"], {"device_id": "w1", "cmd": "cmd:dir", "timeout": 90}, "the console has a directory and cmd.exe is not told it")
        self.assertEqual(got["cwd"], "C:\\Users\\bob", "and the console keeps it for the shell that can use it")

    def test_the_label_follows_the_shell_that_is_chosen(self):
        got = _harness("""
  openAgentConsole('w1', 'win'); _agentConDev.cwd = 'C:\\\\x';
  const change = (value) => { el('agentcon-shell').value = value; for (const fn of listeners.change || []) fn({ target: el('agentcon-shell') }); return el('agentcon-dir').textContent; };
  const a = change('cmd:'), b = change('ps:');
  for (const fn of listeners.change || []) fn({ target: el('agentcon-input') });          // another control changed: the label stays
  console.log(JSON.stringify([a, b, el('agentcon-dir').textContent, (listeners.change || []).length]));
""")
        self.assertEqual(got, ["cmd.exe starts in the agent's directory each time", "C:\\x", "C:\\x", 1])

    def test_a_directory_in_an_answer_is_taken_only_when_it_is_text_and_there_is_one(self):
        for value in ("null", "5", "['x']", "{a: 1}", "''", "true", "undefined"):
            got = _harness("openAgentConsole('w1', 'win'); _agentConDev.cwd = 'C:\\\\keep'; answers.push({ ok: true, output: { output: '', rc: 0 }, cwd: %s }); %s console.log(JSON.stringify(_agentConDev.cwd));"
                           % (value, _type("cd x")))
            self.assertEqual(got, "C:\\keep", value)
        got = _harness("openAgentConsole('w1', 'win'); _agentConDev.cwd = 'C:\\\\keep'; answers.push({ ok: true, output: { output: '', rc: 0 }, cwd: 'D:\\\\new' }); %s console.log(JSON.stringify(_agentConDev.cwd));" % _type("cd x"))
        self.assertEqual(got, "D:\\new", "control: an answer that is text and not empty is taken")

    def test_a_second_console_starts_again_in_the_agents_directory(self):
        got = _harness("""
  openAgentConsole('w1', 'win'); _agentConDev.cwd = 'C:\\\\x';
  openAgentConsole('l1', 'lin');
  console.log(JSON.stringify({ cwd: _agentConDev.cwd, dir: el('agentcon-dir').textContent }));
""")
        self.assertEqual(got, {"cwd": "", "dir": "the agent's own directory"})


class TestTheMarkupTheDictionaryAndTheDocs(unittest.TestCase):
    def test_the_modal_has_the_directory_line_between_the_output_and_the_input(self):
        html = (_ROOT / "server" / "html" / "index.html").read_text(encoding="utf-8")
        a, b, c = html.index('id="agentcon-out"'), html.index('id="agentcon-dir"'), html.index('id="agentcon-input"')
        self.assertTrue(a < b < c)
        self.assertEqual(html.count('id="agentcon-dir"'), 1)
        self.assertIn("<span>Directory</span>", html)

    def test_the_hint_no_longer_says_that_cd_is_lost(self):
        html = (_ROOT / "server" / "html" / "index.html").read_text(encoding="utf-8")
        i = html.index('id="agent-console-modal"')
        hint = html[i : html.index("</p>", i)]
        self.assertNotIn("does not carry over and interactive", hint)
        self.assertIn("a <code>cd</code> carries over to the next command in PowerShell and in the shell", hint)
        self.assertIn("variables and anything else do not", hint)    # what a person might expect and does not get

    def test_the_word_is_in_the_dictionary_in_every_language(self):
        js = (_JS / "i18n.js").read_text(encoding="utf-8")
        line = next(ln for ln in js.splitlines() if ln.strip().startswith('"Directory":'))
        for lang in ("fr", "de", "zh", "hi", "es", "ar"):
            self.assertIn(f'"{lang}":', line)

    def test_the_guide_says_what_carries_over_and_what_does_not(self):
        text = (_ROOT / "docs" / "remote-access.md").read_text(encoding="utf-8")
        i = text.index("## Agent console")
        section = text[i : text.index("\n## ", i + 5)].replace("\n", " ")
        for word in ("the directory carries over", "Variables, aliases", "cmd.exe starts", "after the allowlist and the change approval"):
            self.assertIn(word, section)
        self.assertNotIn("`cd` does not carry over", section)

    def test_the_handler_wraps_after_the_gates(self):
        src = (_ROOT / "server" / "cgi-bin" / "api.py").read_text(encoding="utf-8")
        body = srcpin.py_function(src, "handle_longpoll_exec")
        i_allow, i_wrap, i_approval = body.index("_check_exec_allowlist("), body.index("console_cwd_mod.wrap("), body.index("change_approval_enabled")
        self.assertLess(i_allow, i_wrap, "the allowlist reads the command as typed")
        self.assertLess(i_wrap, i_approval, "an approver reads the wrapped command")
        self.assertEqual(body.count("console_cwd_mod.wrap("), 1)


if __name__ == "__main__":
    unittest.main()
