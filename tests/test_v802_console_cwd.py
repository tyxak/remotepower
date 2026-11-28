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
_PWSH = shutil.which("pwsh") or next((p for p in ("/home/alice/.local/bin/pwsh",) if os.path.exists(p)), None)
_SH = shutil.which("sh")
MK = "rp-cwd-0123456789abcdef"      # a token of the form the server makes; the tests that need to be sure it is not guessable make their own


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
        tail = '\n"`n' + MK + '$((Get-Location).Path)"'
        self.assertEqual(C.wrap("ps:cd ..", "C:\\a", report=True, marker=MK), "ps:Set-Location -LiteralPath 'C:\\a' -ErrorAction Stop\ncd .." + tail)
        self.assertEqual(C.wrap("ps:cd C:\\x", "", report=True, marker=MK), "ps:cd C:\\x" + tail, "the first cd of a console that has no directory yet")
        self.assertEqual(C.wrap("ps:Get-Process", ""), "ps:Get-Process")

    def test_the_wrapper_for_the_shell(self):
        self.assertEqual(C.wrap("exec:ls -l", "/var/log"), "exec:cd '/var/log' && {\nls -l\n}")
        self.assertEqual(C.wrap("exec:ls", "/it's"), "exec:cd '/it'\\''s' && {\nls\n}")
        tail = "; rc=$?; printf '\\n%s%s\\n' '" + MK + "' \"$PWD\"; exit $rc"
        self.assertEqual(C.wrap("exec:cd ..", "/var/log", report=True, marker=MK), "exec:cd '/var/log' && {\ncd ..\n}" + tail)
        self.assertEqual(C.wrap("exec:cd /tmp", "", report=True, marker=MK), "exec:{\ncd /tmp\n}" + tail)
        self.assertEqual(C.wrap("exec:ls", ""), "exec:{\nls\n}")

    def test_no_wrapper_for_cmd_for_a_bare_command_or_a_directory_that_is_refused(self):
        for cmd, cwd in (("cmd:dir", "C:\\"), ("cmd:dir", ""), ("ls", "/"), ("", "/"), (None, "/"), ("ps:x", "a\nb"), ("exec:x", "a" * 300), ("ps:x", "a\u2018b")):
            self.assertIsNone(C.wrap(cmd, cwd), (cmd, cwd))

    def test_a_report_needs_a_token_of_the_form_the_server_makes(self):
        for bad in ("", "x", "rp-cwd-XYZ", "rp-cwd-0123456789abcdeg", "rp-cwd-0123456789abcde", "rp-cwd-0123456789abcdef0", "RP-CWD-0123456789ABCDEF", None, 5,
                    MK + "'; calc; '", MK + "\n", "\n" + MK, MK + '"`n'):
            for cmd in ("ps:cd ..", "exec:cd .."):
                self.assertIsNone(C.wrap(cmd, "", report=True, marker=bad), (cmd, bad))
        self.assertEqual(C.wrap("ps:ls", "", marker="not a token"), "ps:ls", "no report, no use for a token")
        self.assertEqual(C.wrap("exec:ls", "/x", marker="not a token"), "exec:cd '/x' && {\nls\n}")

    def test_a_new_token_is_of_that_form_and_new_every_time(self):
        tokens = {C.new_marker() for _ in range(300)}
        self.assertEqual(len(tokens), 300)
        for t in tokens:
            self.assertRegex(t, r"\Arp-cwd-[0-9a-f]{16}\Z")

    def test_a_timeout_in_front_of_a_shell_command_stays_in_front_of_the_wrapper(self):
        """The agent reads `to=<seconds>:` off the front of the shell text; behind the wrapper's brace it would be a command."""
        self.assertEqual(C.wrap("exec:to=600:ls", "/srv"), "exec:to=600:cd '/srv' && {\nls\n}")
        self.assertEqual(C.wrap("exec:to=5:cd ..", "", report=True, marker=MK), "exec:to=5:{\ncd ..\n}; rc=$?; printf '\\n%s%s\\n' '" + MK + "' \"$PWD\"; exit $rc")
        for text in ("to=123456:ls", "to=:ls", "to=abc:ls", " to=5:ls", "TO=5:ls", "x to=5:ls"):
            self.assertEqual(C.wrap("exec:" + text, "/srv"), "exec:cd '/srv' && {\n" + text + "\n}", text)
        agent = (_ROOT / "client" / "remotepower-agent.py").read_text(encoding="utf-8")
        pattern = re.search(r"_tag_re\.match\(r'(\^to=\(\\d\{1,5\}\):\(\.\*\)\$)'", agent)
        self.assertIsNotNone(pattern, "the agent still reads the timeout prefix with this pattern")
        wrapped = C.wrap("exec:to=600:ls", "/srv")[len("exec:"):]
        found = re.match(pattern.group(1), wrapped, re.DOTALL)
        self.assertEqual((found.group(1), found.group(2)), ("600", "cd '/srv' && {\nls\n}"))

    def test_the_directory_a_command_ended_in_is_behind_the_token_on_the_last_line_and_is_taken_out(self):
        got, cwd = C.take_report({"cmd": "x", "output": "line one\n" + MK + "C:\\Users\\bob\n", "rc": 0}, "ps", MK)
        self.assertEqual((got["output"], cwd, got["rc"], got["cmd"]), ("line one", "C:\\Users\\bob", 0, "x"))
        got, cwd = C.take_report({"cmd": "x", "output": "\n" + MK + "/var/log\r\n", "rc": None}, "sh", MK)
        self.assertEqual((got["output"], cwd), ("", "/var/log"))
        got, cwd = C.take_report({"cmd": "x", "output": "a\r\nb\r\n\r\n" + MK + "/srv", "rc": 0}, "sh", MK)
        self.assertEqual((got["output"], cwd), ("a\nb", "/srv"))

    def test_output_that_is_not_behind_the_token_is_never_a_directory(self):
        other = "rp-cwd-fedcba9876543210"
        for record in ({"output": "x\n/tmp", "rc": 0},                                   # looks like a directory, has no token
                       {"output": "x\n" + other + "/tmp", "rc": 0},                      # another request's token
                       {"output": MK + "/tmp\nmore", "rc": 0},                           # the token is not on the last line
                       {"output": "x " + MK + "/tmp", "rc": 0},                           # the token is not at the start of the line
                       {"output": "x\n " + MK + "/tmp", "rc": 0},
                       {"output": "x\n" + MK.upper() + "/tmp", "rc": 0},
                       {"output": 5, "rc": 0}, {"rc": 0}, {"output": "", "rc": 0}, {"output": None, "rc": 0}, "text", None, 5, [1]):
            got, cwd = C.take_report(record, "sh", MK)
            self.assertEqual((got, cwd), (record, ""), repr(record))
        for bad in ("", "x", other[:-1], None, 5):
            record = {"output": "x\n" + MK + "/tmp", "rc": 0}
            self.assertEqual(C.take_report(record, "sh", bad), (record, ""), "a token that is not of the form takes nothing: %r" % (bad,))

    def test_a_failed_command_or_an_unusable_directory_gives_none_and_the_token_line_is_still_taken_out(self):
        for rc in (1, 127, -9, "0", 0.5, 2):
            got, cwd = C.take_report({"output": "x\n" + MK + "/tmp", "rc": rc}, "sh", MK)
            self.assertEqual((got["output"], cwd), ("x", ""), rc)
        for where in ("", "a" * 261, "bad\x00dir", "a\x1bb"):
            got, cwd = C.take_report({"output": "x\n" + MK + where, "rc": 0}, "sh", MK)
            self.assertEqual((got["output"], cwd), ("x", ""), repr(where))
        got, cwd = C.take_report({"output": "x\n" + MK + "a\u2018b", "rc": 0}, "ps", MK)
        self.assertEqual(cwd, "", "a typographic quote is not taken for PowerShell")
        got, cwd = C.take_report({"output": "x\n" + MK + "a\u2018b", "rc": 0}, "sh", MK)
        self.assertEqual(cwd, "a\u2018b")

    def test_a_directory_that_holds_the_text_of_the_token_is_all_of_what_follows_it(self):
        got, cwd = C.take_report({"output": "x\n" + MK + "/srv/" + MK, "rc": 0}, "sh", MK)
        self.assertEqual(cwd, "/srv/" + MK)

    def test_nothing_behind_the_token_is_no_directory(self):
        got, cwd = C.take_report({"output": "x\n" + MK, "rc": 0}, "sh", MK)
        self.assertEqual((got["output"], cwd), ("x", ""))

    def test_the_blanks_at_the_ends_of_a_directory_are_part_of_it(self):
        got, cwd = C.take_report({"output": "x\n" + MK + "/srv/odd \r\n", "rc": 0}, "sh", MK)
        self.assertEqual(cwd, "/srv/odd ", "a name that ends in a blank is the name")
        got, cwd = C.take_report({"output": "x\n" + MK + " /srv/odd", "rc": 0}, "sh", MK)
        self.assertEqual(cwd, " /srv/odd")

    def test_the_record_is_copied_and_not_changed(self):
        record = {"cmd": "x", "output": "a\n" + MK + "/tmp", "rc": 0}
        got, _ = C.take_report(record, "sh", MK)
        self.assertEqual(record["output"], "a\n" + MK + "/tmp")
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
        rc, out, err = self.run_text(C.wrap("ps:cd 'sub dir'", str(a), report=True, marker=MK))
        self.assertEqual(rc, 0, err)
        got, cwd = C.take_report({"output": out, "rc": rc}, "ps", MK)
        self.assertEqual(cwd, str(a / "sub dir"))
        self.assertEqual(got["output"], "")
        rc, out, err = self.run_text(C.wrap("ps:cd ..", str(a / "sub dir"), report=True, marker=MK))
        self.assertEqual(C.take_report({"output": out, "rc": rc}, "ps", MK)[1], str(a))

    def test_the_first_cd_of_a_console_with_no_directory(self):
        rc, out, err = self.run_text(C.wrap("ps:cd '%s'" % self.dirs["with space"], "", report=True, marker=MK))
        self.assertEqual(C.take_report({"output": out, "rc": rc}, "ps", MK)[1], str(self.dirs["with space"]), err)

    def test_a_cd_that_fails_leaves_the_directory_where_it_was(self):
        a = self.dirs["plain"]
        rc, out, err = self.run_text(C.wrap("ps:cd nowhere-at-all", str(a), report=True, marker=MK))
        self.assertEqual(C.take_report({"output": out, "rc": rc}, "ps", MK)[1], str(a), "the last line is the directory the console was in")

    def test_the_last_line_of_a_file_is_not_a_directory_when_the_command_stops_early(self):
        a, elsewhere = self.dirs["plain"], self.dirs["with space"]
        notes = a / "notes.txt"
        notes.write_text("hello\n%s\n" % elsewhere, encoding="utf-8")                 # a file whose last line names a directory that exists
        rc, out, err = self.run_text(C.wrap("ps:cd ..; Get-Content -LiteralPath '%s'; exit 0" % notes, str(a), report=True, marker=MK))
        self.assertEqual(rc, 0, err)
        self.assertIn(str(elsewhere), out)
        record = {"output": out, "rc": rc}
        self.assertEqual(C.take_report(record, "ps", MK), (record, ""), "the command ended before the line that names the directory")

    def test_output_with_no_newline_at_its_end_does_not_swallow_the_token(self):
        rc, out, err = self.run_text(C.wrap("ps:cd ..; Write-Host -NoNewline 'glued'", str(self.dirs["plain"]), report=True, marker=MK))
        got, cwd = C.take_report({"output": out, "rc": rc}, "ps", MK)
        self.assertEqual((got["output"], cwd), ("glued", str(self.root)), err)

    def test_a_comment_at_the_end_of_the_command_does_not_eat_the_report(self):
        rc, out, err = self.run_text(C.wrap("ps:cd .. # up", str(self.dirs["plain"]), report=True, marker=MK))
        self.assertEqual(C.take_report({"output": out, "rc": rc}, "ps", MK)[1], str(self.root), err)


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
            rc, out, err = self.run_text(C.wrap("exec:(exit %d)" % code, d, report=True, marker=MK))
            self.assertEqual(rc, code, "the exit code is kept when the directory is reported too")

    def test_a_cd_reports_where_it_ended_up_and_a_failing_command_is_not_taken_for_one(self):
        a = self.dirs["plain"]
        (a / "sub dir").mkdir()
        rc, out, err = self.run_text(C.wrap("exec:cd 'sub dir'", str(a), report=True, marker=MK))
        self.assertEqual(C.take_report({"output": out, "rc": rc}, "sh", MK), ({"output": "", "rc": 0}, str(a / "sub dir")))
        rc, out, err = self.run_text(C.wrap("exec:cd ..", str(a / "sub dir"), report=True, marker=MK))
        self.assertEqual(C.take_report({"output": out, "rc": rc}, "sh", MK)[1], str(a))
        rc, out, err = self.run_text(C.wrap("exec:cd nowhere-at-all", str(a), report=True, marker=MK))
        self.assertNotEqual(rc, 0)
        self.assertEqual(C.take_report({"output": out, "rc": rc}, "sh", MK)[1], "", "a cd that failed has no new directory")

    def test_the_first_cd_of_a_console_with_no_directory(self):
        rc, out, err = self.run_text(C.wrap("exec:cd '%s'" % self.dirs["with space"], "", report=True, marker=MK))
        self.assertEqual(C.take_report({"output": out, "rc": rc}, "sh", MK)[1], str(self.dirs["with space"]), err)

    def test_the_last_line_of_a_file_is_not_a_directory_when_the_command_stops_early(self):
        a, elsewhere = self.dirs["plain"], self.dirs["with space"]
        notes = a / "notes.txt"
        notes.write_text("hello\n%s\n" % elsewhere, encoding="utf-8")                 # a file whose last line names a directory that exists
        rc, out, err = self.run_text(C.wrap("exec:cd ..; cat '%s'; exit 0" % notes, str(a), report=True, marker=MK))
        self.assertEqual(rc, 0, err)
        self.assertTrue(out.rstrip().endswith(str(elsewhere)), out)
        record = {"output": out, "rc": rc}
        self.assertEqual(C.take_report(record, "sh", MK), (record, ""), "the shell ended before the line that names the directory")

    def test_the_last_line_of_a_file_does_not_move_the_console_when_the_cd_comes_first(self):
        a, elsewhere = self.dirs["plain"], self.dirs["with space"]
        notes = a / "notes.txt"
        notes.write_text("hello\n%s\n" % elsewhere, encoding="utf-8")
        rc, out, err = self.run_text(C.wrap("exec:cd ..; cat '%s'" % notes, str(a), report=True, marker=MK))
        got, cwd = C.take_report({"output": out, "rc": rc}, "sh", MK)
        self.assertEqual(cwd, str(self.root), "the directory is where the cd ended, not what the file says")
        self.assertTrue(got["output"].endswith(str(elsewhere)), got)

    def test_output_with_no_newline_at_its_end_does_not_swallow_the_token(self):
        rc, out, err = self.run_text(C.wrap("exec:cd ..; printf glued", str(self.dirs["plain"]), report=True, marker=MK))
        got, cwd = C.take_report({"output": out, "rc": rc}, "sh", MK)
        self.assertEqual((got["output"], cwd), ("glued", str(self.root)), err)

    def test_a_failed_cd_shows_no_token_line_once_the_record_is_read(self):
        a = self.dirs["plain"]
        rc, out, err = self.run_text(C.wrap("exec:cd nowhere-at-all", str(a), report=True, marker=MK))
        self.assertNotEqual(rc, 0)
        self.assertIn(MK, out, "the shell prints the line even when the cd failed")
        got, cwd = C.take_report({"output": out, "rc": rc}, "sh", MK)
        self.assertEqual(cwd, "")
        self.assertNotIn(MK, got["output"], "and the person who typed the cd is not shown it")

    def test_a_comment_at_the_end_of_the_command_does_not_eat_the_closing_brace(self):
        rc, out, err = self.run_text(C.wrap("exec:pwd # where am I", str(self.dirs["plain"])))
        self.assertEqual((rc, out.strip()), (0, str(self.dirs["plain"])), err)
        rc, out, err = self.run_text(C.wrap("exec:cd .. # up", str(self.dirs["plain"]), report=True, marker=MK))
        self.assertEqual(C.take_report({"output": out, "rc": rc}, "sh", MK)[1], str(self.root), err)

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
        self.marks = []        # the token of each request, read from the text that was queued; "<<M>>" in agent_output stands for it
        self._sleep = self.api.time.sleep

        def agent_answers(_seconds=0):
            """The agent reports at its next heartbeat: here, when the handler first sleeps."""
            lp = self.api.load(self.api.LONGPOLL_FILE)
            for dev_id, slot in list(lp.items()):
                if not slot.get("ready"):
                    queued = list((self.api.load(self.api.CMDS_FILE) or {}).get(dev_id) or [])
                    self.seen.append((dev_id, queued))
                    found = re.findall(r"rp-cwd-[0-9a-f]{16}", "\n".join(queued))[-1:]     # the queue keeps earlier requests: the newest one is this request's
                    self.marks.append(found[0] if found else "")
                    answer = dict(self.agent_output)
                    if isinstance(answer.get("output"), str):
                        answer["output"] = answer["output"].replace("<<M>>", found[0] if found else "<<no token was queued>>")
                    slot.update({"ready": True, "output": answer})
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
        self.agent_output = {"cmd": "x", "output": "Cannot find nothing\n\n<<M>>C:\\Users\\bob\\Documents\r\n", "rc": 0}
        status, out = self.exec("ps:cd Documents", cwd="C:\\Users\\bob", report_cwd=True)
        self.assertEqual(status, 200, out)
        self.assertEqual(out["cwd"], "C:\\Users\\bob\\Documents")
        self.assertEqual(out["output"]["output"], "Cannot find nothing")
        self.assertRegex(self.marks[-1], r"\Arp-cwd-[0-9a-f]{16}\Z")
        self.assertEqual(self.queued(), ["ps:Set-Location -LiteralPath 'C:\\Users\\bob' -ErrorAction Stop\ncd Documents\n\"`n" + self.marks[-1] + "$((Get-Location).Path)\""])
        self.assertNotIn(self.marks[-1], json.dumps(out), "the token is not in the answer")

    def test_a_cd_that_failed_gives_no_directory(self):
        self.agent_output = {"cmd": "x", "output": "cd: nowhere: No such file\n\n<<M>>/home/bob", "rc": 1}
        status, out = self.exec("exec:cd nowhere", dev="l1", cwd="/home/bob", report_cwd=True)
        self.assertEqual(status, 200, out)
        self.assertNotIn("cwd", out)
        self.assertEqual(out["output"]["output"], "cd: nowhere: No such file", "what the person is shown is what the command said, without the token line")

    def test_what_an_agent_says_that_is_not_a_directory_is_not_one(self):
        for text, taken in (("a" * 400, False), ("x\x00y", False), ("", False), ("a\x1bb", False), ("/tmp", True), ("done", True)):
            self.agent_output = {"cmd": "x", "output": "out\n<<M>>" + text, "rc": 0}
            status, out = self.exec("exec:cd /tmp", dev="l1", report_cwd=True)
            self.assertEqual(status, 200, out)
            self.assertEqual(out.get("cwd"), text if taken else None, repr(text))

    def test_the_last_line_of_the_output_is_a_directory_only_behind_the_token_of_this_request(self):
        other = "rp-cwd-0000000000000000"
        for output in ("a\n/etc", "a\n" + other + "/etc", "a\n/etc\n<<M>>/real\nmore", "a\n <<M>>/etc"):
            self.agent_output = {"cmd": "x", "output": output, "rc": 0}
            status, out = self.exec("exec:cd /tmp", dev="l1", report_cwd=True)
            self.assertEqual(status, 200, (output, out))
            self.assertNotIn("cwd", out, output)
            self.assertEqual(out["output"]["output"], output.replace("<<M>>", self.marks[-1]), "output that does not end in the token is returned as the host sent it")

    def test_every_request_has_a_token_of_its_own_and_the_client_cannot_choose_it(self):
        self.agent_output = {"cmd": "x", "output": "<<M>>/tmp", "rc": 0}
        for extra in ({}, {"marker": "rp-cwd-0000000000000000"}, {"cwd_marker": "rp-cwd-0000000000000000", "report_token": "rp-cwd-0000000000000000", "report_marker": "rp-cwd-0000000000000000"}):
            status, out = self.exec("exec:cd /tmp", dev="l1", report_cwd=True, **extra)
            self.assertEqual((status, out.get("cwd")), (200, "/tmp"), (extra, out))
        self.assertEqual(len(self.marks), 3)
        self.assertEqual(len(set(self.marks)), 3, "a token is not used twice")
        self.assertNotIn("rp-cwd-0000000000000000", self.marks)

    def test_a_command_that_is_not_a_report_carries_no_token(self):
        status, out = self.exec("exec:ls", dev="l1", cwd="/srv")
        self.assertEqual(status, 200, out)
        self.assertNotIn("rp-cwd-", json.dumps(self.queued("l1")))

    def test_a_token_that_cannot_be_used_refuses_the_request_and_queues_nothing(self):
        real = self.api.console_cwd_mod.new_marker
        self.api.console_cwd_mod.new_marker = lambda: "short"
        self.addCleanup(setattr, self.api.console_cwd_mod, "new_marker", real)
        status, out = self.exec("exec:cd /tmp", dev="l1", report_cwd=True)
        self.assertEqual(status, 400, out)
        self.assertEqual(self.queued("l1"), [])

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

    def test_change_approval_parks_the_typed_command_with_its_directory_and_says_what_it_is(self):
        self.put(self.hosts, change_approval_enabled=True)
        status, out = self.exec("ps:Get-Process", cwd="C:\\Windows")
        self.assertEqual(status, 202, out)
        self.assertTrue(out.get("approval_required"))
        self.assertEqual(self.queued(), [], "nothing runs before a second administrator agrees")
        rows = self._parked()
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["params"], {"command": "ps:Get-Process", "cwd": "C:\\Windows", "summary": "ps:Get-Process  in C:\\Windows"})
        self.assertNotIn("Set-Location", json.dumps(rows), "the wrapper is made when the change is approved")

    def _parked(self):
        conf = self.api.load(self.api.CONFIRMATIONS_FILE)
        rows = conf.get("confirmations", conf) if isinstance(conf, dict) else conf
        return list(rows.values()) if isinstance(rows, dict) else list(rows)

    def test_only_an_administrator_may_ask(self):
        for token in ("v", "mc", "au", "fi"):
            status, out = self.exec("ps:Get-Process", token=token, cwd="C:\\Windows")
            self.assertIn(status, (401, 403), (token, out))
        self.assertEqual(self.queued(), [])

    def test_a_host_that_is_not_there_is_not_found_and_not_a_directory_error(self):
        status, out = self.exec("ps:Get-Process", dev="nope", cwd="C:\\Windows")
        self.assertEqual(status, 404, out)

    def test_the_report_switch_is_read_as_a_flag(self):
        self.agent_output = {"cmd": "x", "output": "<<M>>/tmp", "rc": 0}
        for value, want in ((True, True), (1, True), (False, False), ("", False), (None, False), (0, False)):
            status, out = self.exec("exec:cd /tmp", dev="l1", report_cwd=value)
            self.assertEqual(status, 200, (value, out))
            self.assertEqual("cwd" in out, want, repr(value))


# ── what the three readers of the release found ───────────────────────────────────────────────────────────────────────

_HOSTILE_FOR_PS = "x'; New-Item -ItemType File -Name PWNED_BY_CWD | Out-Null; if($true){ #"     # the reader's construct: sh's way to write a quote ends a PowerShell string


class TestWhichShellReadsTheDirectory(unittest.TestCase):
    def test_the_shell_is_the_one_the_host_has(self):
        for cmd, family, want in (("exec:ls", "linux", "sh"), ("exec:ls", "darwin", "sh"), ("exec:ls", "windows", "ps"), ("ps:x", "windows", "ps"), ("ps:x", "linux", ""),
                                  ("ps:x", "darwin", ""), ("cmd:x", "windows", "cmd"), ("cmd:x", "linux", "cmd"), ("ls", "windows", ""), ("", "linux", ""), (None, "windows", "")):
            self.assertEqual(C.effective_shell(cmd, family), want, (cmd, family))

    def test_exec_for_a_windows_host_is_wrapped_as_powershell_with_exec_in_front(self):
        got = C.wrap("exec:whoami", "C:\\x", shell="ps")
        self.assertEqual(got, "exec:Set-Location -LiteralPath 'C:\\x' -ErrorAction Stop\nwhoami")
        self.assertEqual(C.wrap("exec:to=5:whoami", "C:\\x", shell="ps"), "exec:to=5:Set-Location -LiteralPath 'C:\\x' -ErrorAction Stop\nwhoami")
        self.assertEqual(C.wrap("exec:cd ..", "", True, MK, "ps"), 'exec:cd ..\n"`n' + MK + '$((Get-Location).Path)"')

    def test_only_exec_has_a_timeout_in_front_and_ps_keeps_the_text_as_it_is(self):
        self.assertEqual(C.wrap("ps:to=5:Get-Process", "C:\\x"), "ps:Set-Location -LiteralPath 'C:\\x' -ErrorAction Stop\nto=5:Get-Process")

    def test_a_shell_that_does_not_fit_the_word_in_front_is_refused(self):
        self.assertIsNone(C.wrap("ps:ls", "/x", shell="sh"), "ps: is PowerShell on any host")
        self.assertIsNone(C.wrap("cmd:dir", "C:\\", shell="ps"))
        self.assertIsNone(C.wrap("exec:ls", "/x", shell="cmd"))
        self.assertIsNone(C.wrap("exec:ls", "a\u2018b", shell="ps"), "the typographic quotes are refused for the shell that is used, not for the word in front")
        self.assertEqual(C.wrap("exec:ls", "a\u2018b", shell="sh"), "exec:cd 'a\u2018b' && {\nls\n}")


@unittest.skipUnless(_PWSH, "PowerShell is not available here")
class TestTheReadersConstructUnderPowerShell(unittest.TestCase):
    def test_the_directory_that_was_code_for_a_windows_host_is_a_string_now(self):
        root = Path(tempfile.mkdtemp(prefix="rp-concwd-ps-"))
        self.addCleanup(shutil.rmtree, str(root), True)
        wrapped = C.wrap("exec:Write-Output ran", _HOSTILE_FOR_PS, shell="ps")
        r = subprocess.run([str(_PWSH), "-NoProfile", "-NonInteractive", "-Command", wrapped[len("exec:") :]], capture_output=True, text=True, timeout=120, cwd=str(root))
        self.assertNotEqual(r.returncode, 0, "a directory that is not there stops the command")
        self.assertNotIn("ran", r.stdout)
        self.assertEqual(list(root.iterdir()), [], "nothing was written by the text of a directory")
        old = "exec:cd '" + _HOSTILE_FOR_PS.replace("'", "'\\''") + "' && {\nWrite-Output ran\n}"     # what the shell wrapper made of it
        r = subprocess.run([str(_PWSH), "-NoProfile", "-NonInteractive", "-Command", old[len("exec:") :]], capture_output=True, text=True, timeout=120, cwd=str(root))
        self.assertTrue((root / "PWNED_BY_CWD").exists(), "the control: the shell wrapper IS code for PowerShell, which is why the host's shell is chosen")


class TestTheHostsShellThroughTheHandler(_Console):
    def setUp(self):
        super().setUp()
        self.hosts["wl"] = dict(self.hosts["w1"], name="winlocked", allowed_commands=["exec:whoami"])
        self.put(self.hosts)

    def test_exec_on_a_windows_host_is_quoted_for_powershell(self):
        status, out = self.exec("exec:whoami", dev="w1", cwd=_HOSTILE_FOR_PS)
        self.assertEqual(status, 200, out)
        self.assertEqual(self.queued("w1"), ["exec:Set-Location -LiteralPath '%s' -ErrorAction Stop\nwhoami" % _HOSTILE_FOR_PS.replace("'", "''")])

    def test_the_allowlist_still_reads_the_typed_command_and_a_directory_is_not_a_way_round(self):
        status, out = self.exec("exec:whoami", dev="wl", cwd=_HOSTILE_FOR_PS)
        self.assertEqual(status, 200, out)
        self.assertEqual(self.queued("wl")[-1].count("\n"), 1, "a second line, the command, and nothing a directory wrote")
        status, out = self.exec("exec:whoami; calc", dev="wl", cwd="C:\\x")
        self.assertEqual(status, 403, out)

    def test_a_typographic_quote_is_refused_for_a_windows_host_whatever_the_word_in_front(self):
        for cmd in ("exec:ls", "ps:ls", "ls"):
            status, out = self.exec(cmd, dev="w1", cwd="a\u2018b")
            self.assertEqual(status, 400, (cmd, out))
        status, out = self.exec("exec:ls", dev="l1", cwd="a\u2018b")
        self.assertEqual(status, 200, "for a shell it is a letter of the name")

    def test_the_timeout_in_front_of_exec_stays_in_front_for_a_windows_host(self):
        status, out = self.exec("exec:to=5:whoami", dev="w1", cwd="C:\\x")
        self.assertEqual(status, 200, out)
        self.assertEqual(self.queued("w1"), ["exec:to=5:Set-Location -LiteralPath 'C:\\x' -ErrorAction Stop\nwhoami"])

    def test_a_report_on_a_windows_host_is_read_with_the_powershell_rules(self):
        self.agent_output = {"cmd": "x", "output": "<<M>>C:\\Users\\bob", "rc": 0}
        status, out = self.exec("exec:cd C:\\Users\\bob", dev="w1", report_cwd=True)
        self.assertEqual((status, out.get("cwd")), (200, "C:\\Users\\bob"), out)
        self.assertIn("(Get-Location).Path", self.queued("w1")[-1])
        self.agent_output = {"cmd": "x", "output": "<<M>>a\u2018b", "rc": 0}
        status, out = self.exec("exec:cd x", dev="w1", report_cwd=True)
        self.assertNotIn("cwd", out, "a directory with a typographic quote is not taken for PowerShell")

    def test_ps_for_a_host_that_has_no_powershell_is_refused_by_the_gate_and_nothing_is_queued(self):
        status, out = self.exec("ps:Get-Process", dev="l1", cwd="/srv")
        self.assertEqual(status, 409, out)
        self.assertIn("ps", out["error"])
        self.assertEqual(self.queued("l1"), [])


class TestTheApprovedCommandIsTheCommandThatWasTyped(_Console):
    def setUp(self):
        super().setUp()
        self.hosts["locked"]["allowed_commands"] = ["ps:Get-Process"]
        self.put(self.hosts, change_approval_enabled=True)

    def approve(self, cid, token="ta"):
        return self.request("/api/confirmations/%s/approve" % cid, "POST", token=token, body={})

    def park(self, cmd, dev="w1", **extra):
        status, out = self.exec(cmd, dev=dev, **extra)
        self.assertEqual(status, 202, out)
        return out["confirmation_ids"][0]

    def test_a_ps_command_is_queued_whole_in_its_directory(self):
        cid = self.park("ps:Get-Process", cwd="C:\\Users\\bob")
        status, out = self.approve(cid)
        self.assertEqual(status, 200, out)
        self.assertEqual(self.queued("w1"), ["ps:Set-Location -LiteralPath 'C:\\Users\\bob' -ErrorAction Stop\nGet-Process"], "not exec:ps:...")

    def test_a_ps_or_cmd_command_with_no_directory_is_not_given_an_exec_in_front(self):
        for cmd, dev in (("ps:Get-Process", "w1"), ("cmd:dir", "w1")):
            self.api.save(self.api.CMDS_FILE, {})
            status, out = self.approve(self.park(cmd, dev=dev))
            self.assertEqual(status, 200, out)
            self.assertEqual(self.queued(dev), [cmd])
        self.api.save(self.api.CMDS_FILE, {})
        status, out = self.approve(self.park("ls -l", dev="l1"))
        self.assertEqual(self.queued("l1"), ["exec:ls -l"], "a bare command is an exec: as before")

    def test_the_shell_is_chosen_for_the_host_it_runs_on_when_it_is_approved(self):
        status, out = self.approve(self.park("exec:ls", dev="l1", cwd="/srv"))
        self.assertEqual(self.queued("l1"), ["exec:cd '/srv' && {\nls\n}"])
        status, out = self.approve(self.park("exec:whoami", dev="w1", cwd="C:\\x"))
        self.assertEqual(self.queued("w1"), ["exec:Set-Location -LiteralPath 'C:\\x' -ErrorAction Stop\nwhoami"])

    def test_the_allowlist_is_read_against_the_typed_command_at_approval_too(self):
        cid = self.park("ps:Get-Process", dev="locked", cwd="C:\\Windows")
        status, out = self.approve(cid)
        self.assertEqual(status, 200, "the wrapped text was read against the allowlist before, and always refused: %s" % out)
        self.assertEqual(self.queued("locked"), ["ps:Set-Location -LiteralPath 'C:\\Windows' -ErrorAction Stop\nGet-Process"])
        self.api.save(self.api.CMDS_FILE, {})
        cid = self.park("ps:Get-Process", dev="locked", cwd="C:\\Windows")
        self.hosts["locked"]["allowed_commands"] = ["ps:Other"]
        self.put(self.hosts, change_approval_enabled=True)
        status, out = self.approve(cid)
        self.assertNotEqual(status, 200, "an allowlist that tightened while the change waited is read again")
        self.assertEqual(self.queued("locked"), [])

    def test_a_directory_in_a_parked_row_that_is_not_one_runs_nothing(self):
        for cwd in ("x'\n; calc", "a" * 300, 5, ["x"], {"a": 1}, "a\u2018b"):
            self.api.save(self.api.CMDS_FILE, {})
            result = self.api._mcp_execute("exec_command", "w1", {"command": "ps:Get-Process", "cwd": cwd}, "ta", None, None)
            self.assertFalse(result.get("ok"), (cwd, result))
            self.assertEqual(self.queued("w1"), [], cwd)

    def test_a_ps_command_is_not_approved_for_a_host_that_has_no_powershell(self):
        cid = self.park("ps:Get-Process", dev="w1", cwd="C:\\Users\\bob")
        self.hosts["w1"]["os"] = "Ubuntu 24.04"
        self.put(self.hosts, change_approval_enabled=True)
        status, out = self.approve(cid)
        self.assertNotEqual(status, 200, out)
        self.assertEqual(self.queued("w1"), [], "the host was Windows when it was asked and is not now")

    def test_a_ps_command_with_no_directory_is_not_approved_for_such_a_host_either(self):
        cid = self.park("ps:Get-Process", dev="w1")
        self.hosts["w1"]["os"] = "Ubuntu 24.04"
        self.put(self.hosts, change_approval_enabled=True)
        status, out = self.approve(cid)
        self.assertNotEqual(status, 200, out)
        self.assertEqual(self.queued("w1"), [], "the gate that every queue writer asks sees the verb of the parked command, not only 'exec:'")

    def test_the_directory_is_refused_for_a_host_without_powershell_even_when_the_gate_says_nothing(self):
        real = self.api._command_block_reason
        self.api._command_block_reason = lambda dev, command: None
        self.addCleanup(setattr, self.api, "_command_block_reason", real)
        result = self.api._mcp_execute("exec_command", "l1", {"command": "ps:Get-Process", "cwd": "/srv"}, "ta", None, None)
        self.assertFalse(result.get("ok"), result)
        self.assertEqual(self.queued("l1"), [])

    def test_a_directory_for_cmd_exe_is_refused_at_approval_as_well(self):
        result = self.api._mcp_execute("exec_command", "w1", {"command": "cmd:dir", "cwd": "C:\\"}, "ta", None, None)
        self.assertFalse(result.get("ok"), result)
        self.assertEqual(self.queued("w1"), [])

    def test_the_row_of_the_plain_exec_route_says_what_it_is_too(self):
        status, out = self.request("/api/exec", "POST", body={"device_ids": ["l1"], "cmd": "systemctl restart nginx"})
        self.assertEqual(status, 202, out)
        rows = self._parked()
        self.assertEqual([r["params"]["summary"] for r in rows if r["action"] == "exec_command"], ["systemctl restart nginx"])

    def _parked(self):
        conf = self.api.load(self.api.CONFIRMATIONS_FILE)
        rows = conf.get("confirmations", conf) if isinstance(conf, dict) else conf
        return list(rows.values()) if isinstance(rows, dict) else list(rows)


class TestTheCommandGateOfTheExecRoutes(_Console):
    """The shared gate that every other path that queues a command asks first (a quarantined host, server maintenance mode, an agent in audit mode)."""

    def setUp(self):
        super().setUp()
        self.hosts["q"] = dict(self.hosts["l1"], name="quarantined", quarantined=True)
        self.hosts["a"] = dict(self.hosts["l1"], name="audit", sysinfo={"audit_mode": True})
        self.put(self.hosts)

    def test_the_console_route_queues_nothing_for_a_quarantined_host_or_one_in_audit_mode(self):
        for dev in ("q", "a"):
            status, out = self.exec("exec:ls", dev=dev)
            self.assertEqual(status, 409, (dev, out))
            self.assertEqual(self.queued(dev), [], dev)
        status, out = self.exec("exec:ls", dev="l1")
        self.assertEqual(status, 200, "the control: a healthy host is as before")

    def test_the_console_route_queues_nothing_in_maintenance_mode(self):
        self.put(self.hosts, maintenance_mode=True, maintenance_reason="upgrade")
        status, out = self.exec("exec:ls", dev="l1")
        self.assertEqual(status, 503, out)
        self.assertTrue(out.get("maintenance"))
        self.assertEqual(self.queued("l1"), [])

    def test_the_console_route_keeps_the_queue_of_a_host_to_its_cap(self):
        cap = self.api.MAX_QUEUED_PER_DEVICE
        self.api.save(self.api.CMDS_FILE, {"l1": ["exec:x%d" % i for i in range(cap)]})
        status, out = self.exec("exec:ls", dev="l1")
        self.assertEqual(status, 429, out)
        self.assertEqual(len(self.queued("l1")), cap)
        self.assertEqual(self.api.load(self.api.LONGPOLL_FILE), {}, "no slot is left waiting for an answer that cannot come")

    def test_the_plain_exec_route_names_the_hosts_that_are_refused_and_goes_on_with_the_others(self):
        status, out = self.request("/api/exec", "POST", body={"device_ids": ["q", "l1", "a"], "cmd": "ls"})
        self.assertEqual(status, 200, out)
        res = out["results"]
        self.assertEqual((res["l1"]["ok"], res["q"]["ok"], res["a"]["ok"]), (True, False, False), res)
        self.assertIn("quarantined", res["q"]["error"])
        self.assertEqual((self.queued("q"), self.queued("a"), self.queued("l1")), ([], [], ["exec:ls"]))

    def test_the_plain_exec_route_for_one_refused_host_says_why(self):
        status, out = self.request("/api/exec", "POST", body={"device_ids": ["q"], "cmd": "ls"})
        self.assertEqual(status, 400, out)
        self.assertIn("quarantined", out["error"])
        self.assertEqual(self.queued("q"), [])

    def test_a_refused_host_is_not_parked_for_approval(self):
        self.put(self.hosts, change_approval_enabled=True)
        status, out = self.request("/api/exec", "POST", body={"device_ids": ["q"], "cmd": "ls"})
        self.assertEqual(status, 409, out)
        self.assertEqual(out.get("confirmation_ids", []) if "confirmation_ids" in out else [], [])
        status, out = self.request("/api/exec", "POST", body={"device_ids": ["q", "l1"], "cmd": "ls"})
        self.assertEqual(status, 202, out)
        self.assertEqual(len(out["confirmation_ids"]), 1)
        self.assertIn("q", out["refused"])


class TestTheAuditLineNamesTheDirectory(_Console):
    def test_the_audit_line_of_a_console_command_names_its_directory(self):
        seen = []
        self.api.audit_log = lambda actor, action, detail="", *a, **k: seen.append((actor, action, detail))
        status, out = self.exec("ps:Get-Process", cwd="C:\\Users\\bob")
        self.assertEqual(status, 200, out)
        self.assertIn(("admin", "exec", "w1: ps:Get-Process cwd=C:\\Users\\bob"), seen)
        seen.clear()
        status, out = self.exec("ps:Get-Process")
        self.assertIn(("admin", "exec", "w1: ps:Get-Process"), seen, "no directory, no word about one")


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
