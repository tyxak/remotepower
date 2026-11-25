"""The working directory of the Agent console (pure).

The console runs each command as its own process, so a `cd` was lost with the process that ran it. The console now keeps a directory of its own and sends it with each command; the server
puts it in front of the command, in PowerShell or in the shell. This module is the one place that says what a directory may be (`clean_cwd`), how the command is put in it (`wrap`) and how
the directory a `cd` ended in is read out of the output (`take_report`), so the handler, the page and the tests agree. It reads no storage and no request.

Two things have to hold, and the tests hold them by running the wrapped text under PowerShell and under sh:

* A directory is data and never code. It goes into one single-quoted string (`-LiteralPath '...'`, `cd '...'`), a quote inside it is doubled (PowerShell) or closed and reopened (sh), and a
  directory that holds a control character, or, for PowerShell, one of the typographic single quotes that PowerShell also takes for the end of a string, is refused. The command that
  follows is the one the person typed, which the allowlist and the change approval have already looked at: the server wraps after them, and the allowlist reads the command, not the wrapper.
* The wrapper keeps the exit code of the command, and a directory that does not exist runs nothing.

There is no wrapper for cmd.exe: `&&` and `&` have the same rank there, so a command with a second part would run in the wrong place when the `cd` fails, and that cannot be tried
here. A person who wants a directory in cmd.exe types `cd /d` in the command.
"""

from __future__ import annotations

import re
from typing import Any

MAX_CWD = 260
# PowerShell ends a single-quoted string at any of these five characters, not only at the ASCII one.
_PS_QUOTES = "'\u2018\u2019\u201a\u201b"
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_PREFIXES = (("ps:", "ps"), ("cmd:", "cmd"), ("exec:", "sh"))


def shell_of(command: object) -> str:
    """ "ps", "cmd" or "sh" for a command that starts with `ps:`, `cmd:` or `exec:`; "" for anything else."""
    if not isinstance(command, str):
        return ""
    for prefix, shell in _PREFIXES:
        if command.startswith(prefix):
            return shell
    return ""


def clean_cwd(value: object, shell: str) -> str | None:
    """The directory as it may be passed on: "" for none, the text when it is acceptable, None when it is refused.

    Refused: not text, longer than MAX_CWD, a control character (a line break would end the line the wrapper is on), and for PowerShell one of the five characters that end its quoted strings
    other than the ASCII quote, which is doubled. Blanks at the ends are part of a name on Windows and in a shell, so they are kept.
    """
    if value is None or value == "":
        return ""
    if not isinstance(value, str) or len(value) > MAX_CWD or _CONTROL.search(value):
        return None
    if shell == "ps" and any(c in _PS_QUOTES[1:] for c in value):
        return None
    return value


def wrap(command: str, cwd: str, report: bool = False) -> str | None:
    """`command` (with its `ps:` or `exec:` prefix) run in `cwd`, and with `report` the directory it ended in as the last line of the output; None for cmd.exe and for anything that is not a
    command of the console. The wrapped text is what the agent runs and what an approver reads."""
    shell = shell_of(command)
    if shell not in ("ps", "sh") or (cwd and clean_cwd(cwd, shell) != cwd):
        return None
    if shell == "ps":
        text = command[len("ps:") :]
        out = ""
        if cwd:
            out += "Set-Location -LiteralPath '%s' -ErrorAction Stop\n" % cwd.replace("'", "''")
        out += text
        if report:
            out += "\n(Get-Location).Path"
        return "ps:" + out
    text = command[len("exec:") :]
    body = "{\n%s\n}" % text
    if cwd:
        body = "cd '%s' && %s" % (cwd.replace("'", "'\\''"), body)
    if report:
        body += "; rc=$?; pwd; exit $rc"
    return "exec:" + body


def take_report(output: Any, shell: str) -> tuple[Any, str]:
    """(output without the directory line, the directory) for the record an agent sends ({cmd, output, rc}); (output as it is, "") when the command failed, when there is no text or when the
    last line is not an acceptable directory. The record is copied, never changed."""
    if (
        not isinstance(output, dict)
        or output.get("rc") not in (0, None)
        or not isinstance(output.get("output"), str)
    ):
        return output, ""
    lines = output["output"].rstrip().replace("\r\n", "\n").split("\n")
    last = lines[-1].strip("\r") if lines else ""
    if not last or clean_cwd(last, shell) != last:
        return output, ""
    kept = dict(output)
    kept["output"] = "\n".join(lines[:-1])
    return kept, last
