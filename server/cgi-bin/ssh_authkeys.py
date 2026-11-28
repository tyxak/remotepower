"""One reader for a line of an OpenSSH authorized_keys file.

A line is an optional list of options, the key type, the key as base64 and an optional comment:

    ssh-ed25519 AAAAC3Nza... alice@laptop
    from="192.0.2.0/24",command="/usr/bin/backup --all",no-pty ssh-ed25519 AAAAC3Nza... backup job
    cert-authority,principals="deploy" ssh-ed25519 AAAAC3Nza... CA of the build hosts

The SSH Keys page, the alert for a new key, the revoke action and the security advisory each read these lines, and each took the first word for the type and the second for the
key. A line that starts with options broke that: the Type column showed the options, the fingerprint was worked out from the text of the key type, failed, and fell back to
the comment, and a weak key type behind options was never flagged.

The line starts with options unless its first word is a key type. The options run to the first space that is not inside a double-quoted value (a value may hold spaces, commas
and a \\" escape), as sshd reads them. A comment, a blank line, a line with an unterminated quote, a line with no key type and a line with no key are not keys: parse_line()
answers None for them, so a comment in the file is no longer listed as a key or announced as one.

The base64 is not checked against the type: the fingerprint is the SHA-256 of whatever it decodes to, as `ssh-keygen -lf` prints it for a real key, and a body that does not decode
gives no fingerprint (the caller decides what to show instead).

Pure: nothing here reads a file or the clock.
"""

import base64
import binascii
import hashlib
import re

# The legacy types the SSH Keys guide calls weak. The certificate of such a key (`<type>-cert-v01@openssh.com`) is as weak as the key.
WEAK_TYPES = ("ssh-dss", "ssh-rsa1", "rsa1")
CERT_SUFFIX = "-cert-v01@openssh.com"

# A bound on the work for one line. The server keeps 16,384 characters of a user's file (api.py), so a longer line is not one it saw whole and is no key.
MAX_LINE = 16384

# What a key type looks like. No option name starts with ssh-, ecdsa-, sk- or is rsa1, so the first word of a line is a type or it is the options.
_TYPE_RE = re.compile(
    r"^(?:ssh-[a-z0-9-]+|ecdsa-sha2-[a-z0-9]+|sk-[a-z0-9@.-]+|rsa1)(?:-cert-v01@openssh\.com)?$",
    re.I,
)


def is_weak(key_type):
    """True for a legacy key type (or the certificate of one), whatever the case it is written in."""
    t = str(key_type or "").lower()
    if t.endswith(CERT_SUFFIX):
        t = t[: -len(CERT_SUFFIX)]
    return t in WEAK_TYPES


def blob_fingerprint(b64):
    """The OpenSSH-style `SHA256:...` fingerprint of a base64 key body, '' when it does not decode."""
    try:
        raw = base64.b64decode(str(b64 or ""), validate=False)
    except (binascii.Error, ValueError):
        return ""
    if not raw:
        return ""
    return "SHA256:" + base64.b64encode(hashlib.sha256(raw).digest()).decode().rstrip("=")


def _split_options(line):
    """(options, rest) for a line that starts with options: the first field, which runs to the first space outside double quotes, and what follows it.
    None when a quote is never closed."""
    in_quote = False
    i, n = 0, len(line)
    while i < n:
        c = line[i]
        if in_quote:
            if c == "\\" and i + 1 < n:
                i += 2
                continue
            if c == '"':
                in_quote = False
        elif c == '"':
            in_quote = True
        elif c in " \t":
            break
        i += 1
    if in_quote or i == 0:
        return None
    return line[:i], line[i:].strip()


def option_names(options):
    """The lower-case names of an options string, in order: `from="a,b",no-pty` gives ['from', 'no-pty']. A comma inside a quoted value does not split."""
    text = str(options or "")
    fields, buf, in_quote, i = [], [], False, 0
    while i < len(text):
        c = text[i]
        if in_quote:
            buf.append(c)
            if c == "\\" and i + 1 < len(text):
                buf.append(text[i + 1])
                i += 2
                continue
            if c == '"':
                in_quote = False
        elif c == '"':
            in_quote = True
            buf.append(c)
        elif c == ",":
            fields.append("".join(buf))
            buf = []
        else:
            buf.append(c)
        i += 1
    fields.append("".join(buf))
    return [f.split("=", 1)[0].strip().lower() for f in fields if f.strip()]


def parse_line(line):
    """The parts of one authorized_keys line, or None when it is not a key.

    {'options': 'from="192.0.2.0/24",no-pty' or '', 'type': 'ssh-ed25519', 'comment': 'alice@laptop' or '',
     'fingerprint': 'SHA256:...' or '' (what `ssh-keygen -lf` prints, when the key body decodes), 'cert_authority': bool, 'weak': bool}
    """
    text = str(line or "").strip()
    if not text or text[0] == "#" or len(text) > MAX_LINE:
        return None
    options = ""
    parts = text.split(None, 2)
    if not _TYPE_RE.match(parts[0]):
        split = _split_options(text)
        if split is None:
            return None
        options, rest = split
        parts = rest.split(None, 2)
        if not parts or not _TYPE_RE.match(parts[0]):
            return None
    if len(parts) < 2:
        return None
    return {
        "options": options,
        "type": parts[0],
        "comment": parts[2].strip() if len(parts) > 2 else "",
        "fingerprint": blob_fingerprint(parts[1]),
        "cert_authority": "cert-authority" in option_names(options),
        "weak": is_weak(parts[0]),
    }
