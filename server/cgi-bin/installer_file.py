"""Installer files (8.0.2): the address and the SHA-256 an operator gives, and the typed command a Windows host receives (pure).

An operator who has an MSI file that no package manager carries (an in-house application, a vendor's own download) can have the Windows hosts install it. The server never holds or
fetches the file. It carries two things: the https address the file is on and the SHA-256 the operator says the file has. The agent downloads the file into a folder only SYSTEM and the
administrators can write to, refuses it unless its SHA-256 is the one given, and runs it silently with the arguments of `msiexec /i` that nothing the operator typed can change.

The address is held to a small grammar, because it travels in a command that is stored, shown and audited: https, a host name (never an address, never a user name or password in it),
an optional port, a path of plain characters that ends in .msi, and no query or fragment (a query is where a signed link keeps its secret, and the command would repeat it in every
list of commands). `command` and `parse_command` are the two ends of the one line the agent reads; the agent has its own copy of the grammar, and a test holds the two equal.
"""

from __future__ import annotations

import re

MAX_URL = 900
KINDS = ("msi",)
_HOST = r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?){0,10}"
URL_RE = re.compile(
    r"https://" + _HOST + r"(?::[0-9]{1,5})?/[A-Za-z0-9._~%+@/-]{1,700}\.[Mm][Ss][Ii]"
)
SHA256_RE = re.compile(r"[0-9a-fA-F]{64}")
_ENCODED_SEPARATOR = re.compile(r"%(?:2[fF]|5[cC]|00)")
_IPV4 = re.compile(r"[0-9.]+")
PREFIX = "pkg_file:"


def clean_url(value: object) -> str | None:
    """The address as it is sent, or None when it is not one this feature takes (see the module text). The host is lower-cased."""
    if not isinstance(value, str) or not value or len(value) > MAX_URL:
        return None
    if not URL_RE.fullmatch(value) or _ENCODED_SEPARATOR.search(value):
        return None
    scheme_host, _, path = value.partition("://")[2].partition("/")
    host = scheme_host.rpartition(":")[0] if ":" in scheme_host else scheme_host
    if (
        _IPV4.fullmatch(host)
        or any(seg in ("", ".", "..") for seg in path.split("/")[:-1])
        or path.split("/")[-1] in (".", "..")
    ):
        return None
    port = scheme_host.rpartition(":")[2] if ":" in scheme_host else ""
    if port and not 1 <= int(port) <= 65535:
        return None
    return "https://" + scheme_host.lower() + "/" + path


def clean_sha256(value: object) -> str | None:
    """The 64 hexadecimal digits of a SHA-256, in lower case, or None."""
    if not isinstance(value, str) or not SHA256_RE.fullmatch(value.strip()):
        return None
    return value.strip().lower()


def file_name(url: str) -> str:
    """The last part of the path of a clean address, for the audit line and the job label."""
    return url.rsplit("/", 1)[-1][:120]


def command(url: str, sha256: str, kind: str = "msi") -> str:
    """The command a host is sent: `pkg_file:<kind>:<sha256>:<address>`. Both arguments have to be clean."""
    return "%s%s:%s:%s" % (PREFIX, kind, sha256, url)


def parse_command(cmd: object) -> tuple[str, str, str] | None:
    """(kind, sha256, address) from a command line `command` made, or None."""
    if not isinstance(cmd, str) or not cmd.startswith(PREFIX):
        return None
    kind, sep1, rest = cmd[len(PREFIX) :].partition(":")
    sha, sep2, url = rest.partition(":")
    if (
        not sep1
        or not sep2
        or kind not in KINDS
        or clean_sha256(sha) != sha
        or clean_url(url) != url
    ):
        return None
    return kind, sha, url
