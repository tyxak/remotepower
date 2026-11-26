"""The working directory of the Agent console (pure).

The console runs each command as its own process, so a `cd` was lost with the process that ran it. The console now keeps a directory of its own and sends it with each command; the server
puts it in front of the command, in PowerShell or in the shell. This module is the one place that says what a directory may be (`clean_cwd`), how the command is put in it (`wrap`) and how
the directory a `cd` ended in is read out of the output (`take_report`), so the handler, the page and the tests agree. It reads no storage and no request.

Two things have to hold, and the tests hold them by running the wrapped text under PowerShell and under sh:

* A directory is data and never code. It goes into one single-quoted string (`-LiteralPath '...'`, `cd '...'`), a quote inside it is doubled (PowerShell) or closed and reopened (sh), and a
  directory that holds a control character, or, for PowerShell, one of the typographic single quotes that PowerShell also takes for the end of a string, is refused. The command that
  follows is the one the person typed, which the allowlist and the change approval have already looked at: the server wraps after them, and the allowlist reads the command, not the wrapper.
* The wrapper keeps the exit code of the command, and a directory that does not exist runs nothing.
* The line that says where a `cd` ended is told apart from the command's own output by a token that the server makes for the request (`new_marker`) and that nothing the command reads
  or prints was written with in mind: the last line of a file, or of a program that exits early, is not taken for a directory. Without the token the last line of any output would
  have moved the console to wherever that line named.

There is no wrapper for cmd.exe: `&&` and `&` have the same rank there, so a command with a second part would run in the wrong place when the `cd` fails, and that cannot be tried
here. A person who wants a directory in cmd.exe types `cd /d` in the command.
"""

from __future__ import annotations

import re
import secrets
from typing import Any

import sanitize

MAX_CWD = 260
# PowerShell ends a single-quoted string at any of these five characters, not only at the ASCII one.
_PS_QUOTES = "'\u2018\u2019\u201a\u201b"
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_PREFIXES = (("ps:", "ps"), ("cmd:", "cmd"), ("exec:", "sh"))
_MARKER = re.compile(r"rp-cwd-[0-9a-f]{16}")
# The agent reads `to=<seconds>:` off the front of a shell command as its timeout; the wrapper has to leave it in front.
_TIMEOUT_PREFIX = re.compile(r"to=[0-9]{1,5}:")


def _is_marker(value: object) -> bool:
    return isinstance(value, str) and _MARKER.fullmatch(value) is not None


def new_marker() -> str:
    """A token for one request: a fixed prefix and 16 random hex digits. The server makes it, the wrapped command prints it in front of the directory, and `take_report` looks for it."""
    return "rp-cwd-" + secrets.token_hex(8)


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

    Refused: not text, longer than MAX_CWD, a control character (a line break would end the line the wrapper is on), a character that hides or reorders the text around it (a path that reads as
    another path in the audit line; it is refused and not removed, since removing it would name another folder), and for PowerShell one of the five characters that end its quoted strings
    other than the ASCII quote, which is doubled. Blanks at the ends are part of a name on Windows and in a shell, so they are kept.
    """
    if value is None or value == "":
        return ""
    if (
        not isinstance(value, str)
        or len(value) > MAX_CWD
        or _CONTROL.search(value)
        or sanitize.strip_hidden(value) != value
    ):
        return None
    if shell == "ps" and any(c in _PS_QUOTES[1:] for c in value):
        return None
    return value


def effective_shell(command: object, family: str) -> str:
    """The language the host reads the text of `command` in, as "ps" or "sh"; "cmd" for cmd.exe; "" when no wrapper fits.

    The word in front says what the SERVER thinks it is, and the agent decides: the Windows agent hands `exec:` to PowerShell (it has no other shell), so on a Windows host an `exec:`
    command is PowerShell and has to be quoted for PowerShell. Quoted for sh it is code: the sh way of writing a quote inside a quote (`'\\''`) ends the string in PowerShell. `ps:` is
    PowerShell on any host, and a host that is not Windows has no such verb ("")."""
    shell = shell_of(command)
    if shell == "sh" and family == "windows":
        return "ps"
    if shell == "ps" and family != "windows":
        return ""
    return shell


def wrap(
    command: str, cwd: str, report: bool = False, marker: str = "", shell: str = ""
) -> str | None:
    """`command` (with its `ps:` or `exec:` prefix) run in `cwd`, and with `report` the directory it ended in as the last line of the output, behind `marker`; None for cmd.exe, for anything
    that is not a command of the console and for a report without a marker of the form `new_marker` makes. `shell` is `effective_shell` of the host (the word in front when it is not given).
    The wrapped text is what the agent runs and what an approver reads."""
    verb = shell_of(command)
    shell = shell or verb
    if verb not in ("ps", "sh") or shell not in ("ps", "sh") or (verb == "ps" and shell != "ps"):
        return None
    if cwd and clean_cwd(cwd, shell) != cwd:
        return None
    if report and not _is_marker(marker):
        return None
    text = command[len("ps:") :] if verb == "ps" else command[len("exec:") :]
    lead = "ps:" if verb == "ps" else "exec:"
    if verb == "sh":
        timeout = _TIMEOUT_PREFIX.match(text)
        if timeout:
            text = text[timeout.end() :]
            lead += timeout.group(0)
    if shell == "ps":
        out = ""
        if cwd:
            out += "Set-Location -LiteralPath '%s' -ErrorAction Stop\n" % cwd.replace("'", "''")
        out += text
        if report:
            # `n puts the token on a line of its own, whatever the command left unfinished
            out += '\n"`n%s$((Get-Location).Path)"' % marker
        return lead + out
    body = "{\n%s\n}" % text
    if cwd:
        body = "cd '%s' && %s" % (cwd.replace("'", "'\\''"), body)
    if report:
        body += "; rc=$?; printf '\\n%s%s\\n' '" + marker + '\' "$PWD"; exit $rc'
    return lead + body


def take_report(output: Any, shell: str, marker: str = "") -> tuple[Any, str]:
    """(record without the line that names the directory, the directory) for the record an agent sends ({cmd, output, rc}).

    The directory is the text behind `marker` on the LAST line, and it is taken only when the command succeeded (rc 0, or none) and the text is acceptable as a directory. The line is taken out of
    the output whether or not the directory is adopted, so a failed `cd` does not show a token. Output whose last line does not start with the marker is returned as it is with no directory: the
    command ended early, was cut, or never ran through the wrapper. The record is copied, never changed.
    """
    if (
        not isinstance(output, dict)
        or not isinstance(output.get("output"), str)
        or not _is_marker(marker)
    ):
        return output, ""
    lines = output["output"].rstrip("\r\n").replace("\r\n", "\n").split("\n")
    if not lines[-1].startswith(marker):
        return output, ""
    where = lines[-1][len(marker) :]
    kept = dict(output)
    kept["output"] = "\n".join(lines[:-1]).rstrip("\n")
    if output.get("rc") not in (0, None) or clean_cwd(where, shell) != where:
        return kept, ""
    return kept, where
