"""The browser extensions on a host, and which of them deserve a second look (pure).

An extension runs inside the browser of a person who is signed in to everything, with the permissions its manifest asks for. One that can read every site and the cookies
of every site is a way into an account that no firewall sees. The three agents list what the Chromium browsers (Chrome, Edge, Brave, Chromium, Vivaldi) and Firefox keep in the profile of
each account of the host: the id, the name, the version, whether it is switched on, and the permissions the manifest names. This module is the one place that says what such a
list may hold (`clean`), what a permission means (`flags`, `is_risky`) and how the lists of many hosts are put together (`fleet_view`), so that the host's page, the search
across the fleet and the tests agree. It reads no storage and no request, and it is imported by api.py and by the tests.

All of it comes from a host and none of it is trusted. A type is checked, a text is capped and stripped of control characters, a list is cut, an id has to look like an id, and a
browser is one of a fixed set.
"""

from __future__ import annotations

import json
import re
from typing import Any

import sanitize

MAX_EXTENSIONS = 300  # the rows one host lists; `cut` says that rows were left out
MAX_BYTES = (
    64 * 1024
)  # what one host's list may take as compact JSON (the JSON store writes it with indentation, about half as much again): about what the largest other field of a host takes, so that a host that lists junk cannot make every read of the hosts cost more
MAX_EXAMINED = 1000  # rows of one report that are looked at; a report that has more is cut
MAX_EXAMINED_WORDS = (
    400  # permissions or host patterns of one row that are looked at: what the agents send at most
)
MAX_FLAG_WORDS = 200  # permissions and host patterns of one row that count towards its flags, whatever the page shows of them
MAX_PERMISSIONS = 40
MAX_HOST_PATTERNS = 20
MAX_TEXT = 120
BROWSERS = ("chrome", "edge", "brave", "chromium", "vivaldi", "firefox", "other")
# a Chromium id is 32 letters a to p; a Firefox id is a name@domain or a {uuid}
_EXT_ID = re.compile(r"[A-Za-z0-9@._+{}-]{1,128}")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ]")

# A host pattern that reaches every site.
BROAD_HOSTS = ("<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*/", "file:///*")
# What a permission lets an extension do, in the one word the page prints.
FLAGS = (
    "all_sites",
    "cookies",
    "native_messaging",
    "request_control",
    "debugger",
    "management",
    "history",
)
_BY_PERMISSION = {
    "cookies": "cookies",
    "nativeMessaging": "native_messaging",
    "webRequestBlocking": "request_control",
    "proxy": "request_control",
    "debugger": "debugger",
    "management": "management",
    "history": "history",
}
# Words that are enough to look at an extension whatever else it asks for.
_ALWAYS = frozenset({"native_messaging", "debugger", "management", "request_control"})


def _text(value: object, limit: int) -> str:
    """One line of at most `limit` characters; control characters become spaces and the characters that reorder text are taken out."""
    if not isinstance(value, str):
        return ""
    return _CONTROL.sub(" ", sanitize.strip_hidden(value)).strip()[:limit]


def _list(value: object) -> list[Any]:
    """`value` when it is a list, else nothing: a store that was damaged by hand holds a number or a text where a list should be."""
    return value if isinstance(value, list) else []


def _strings(value: object, limit: int, each: int = 100) -> list[str]:
    out: list[str] = []
    for item in _list(value)[:MAX_EXAMINED_WORDS]:
        text = _text(item, each)
        if text and text not in out:
            out.append(text)
            if len(out) >= limit:
                break
    return out


def clean_row(raw: object) -> dict[str, Any] | None:
    """One extension as it is stored, or None when it is not one (not a map, or an id that is not an id)."""
    if not isinstance(raw, dict):
        return None
    # one more than an id may hold, so that a longer one is not cut into a valid id
    ext_id = _text(raw.get("id"), 129)
    if not _EXT_ID.fullmatch(ext_id):
        return None
    browser = raw.get("browser")
    # the flags are worked out over more than the page shows: a manifest that pads its list with unknown names must not push `debugger` or `<all_urls>` out of the part that is looked at
    all_permissions = _strings(raw.get("permissions"), MAX_FLAG_WORDS)
    all_hosts = _strings(raw.get("hosts"), MAX_FLAG_WORDS)
    row: dict[str, Any] = {
        "browser": browser if isinstance(browser, str) and browser in BROWSERS else "other",
        "user": _text(raw.get("user"), 64),
        "profile": _text(raw.get("profile"), 64),
        "id": ext_id,
        "name": _text(raw.get("name"), MAX_TEXT) or ext_id,
        "version": _text(raw.get("version"), 40),
        "permissions": all_permissions[:MAX_PERMISSIONS],
        "hosts": all_hosts[:MAX_HOST_PATTERNS],
    }
    if isinstance(raw.get("enabled"), bool):
        row["enabled"] = raw["enabled"]
    # what the permissions mean, worked out here and kept with the row, so that the host's page and the search across the fleet say the same and neither has a copy of the rule
    row["flags"] = flags({"permissions": all_permissions, "hosts": all_hosts})
    row["risky"] = is_risky(row["flags"])
    return row


def _size(row: dict[str, Any]) -> int:
    """The bytes a row takes in the store: its JSON, with every non-ASCII character spelled out, which is the most any backend writes."""
    return len(json.dumps(row, separators=(",", ":"))) + 1


def clean(raw: object) -> dict[str, Any] | None:
    """The list a host sends, as it is stored: {items, cut}; None when `raw` is not a list report. A row that is not an extension is left out, and the same extension of the same profile
    listed twice is one. The list is kept to MAX_EXTENSIONS rows and MAX_BYTES bytes, and at most MAX_EXAMINED rows of the report are looked at: when a report is more than that, the
    risky extensions are kept before the others, the rows keep the order the host sent, and `cut` says that rows were left out.
    """
    if not isinstance(raw, dict) or not isinstance(raw.get("items"), list):
        return None
    rows: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()
    cut = raw.get("cut") is True
    for n, row in enumerate(raw["items"]):
        if n >= MAX_EXAMINED:
            cut = True
            break
        got = clean_row(row)
        if got is None:
            continue
        key = (got["browser"], got["user"], got["profile"], got["id"])
        if key in seen:
            continue
        seen.add(key)
        rows.append(got)
    # What is kept: the risky rows first, then the others, each in the order the host sent them. The accounts of the host share the room: each has its own part of the bytes and of the rows
    # first (one account with a hundred fat rows pushed the others out of the list, whatever the agent's own cap for an account), and what is left after that goes to whoever has more.
    order = sorted(range(len(rows)), key=lambda i: (not rows[i]["risky"], i))
    sizes = {i: _size(rows[i]) for i in order}
    accounts = {rows[i]["user"] for i in order}
    share_bytes = MAX_BYTES // max(1, len(accounts))
    share_rows = max(1, MAX_EXTENSIONS // max(1, len(accounts)))
    keep: set[int] = set()
    used = 0
    by_bytes: dict[str, int] = {}
    by_rows: dict[str, int] = {}
    for i in order:
        who = rows[i]["user"]
        if by_bytes.get(who, 0) + sizes[i] <= share_bytes and by_rows.get(who, 0) < share_rows:
            keep.add(i)
            used += sizes[i]
            by_bytes[who] = by_bytes.get(who, 0) + sizes[i]
            by_rows[who] = by_rows.get(who, 0) + 1
    for i in order:
        if i not in keep and len(keep) < MAX_EXTENSIONS and used + sizes[i] <= MAX_BYTES:
            keep.add(i)
            used += sizes[i]
    if len(keep) < len(rows):
        cut = True
    return {"items": [r for i, r in enumerate(rows) if i in keep], "cut": cut}


def flags(row: dict[str, Any]) -> list[str]:
    """What the extension can do that is worth saying, as words of FLAGS in the order of FLAGS."""
    perms = {p for p in _list(row.get("permissions")) if isinstance(p, str)}
    hosts = {h for h in _list(row.get("hosts")) if isinstance(h, str)}
    got = {_BY_PERMISSION[p] for p in perms if p in _BY_PERMISSION}
    if any(h in BROAD_HOSTS for h in hosts | perms):
        got.add("all_sites")
    return [f for f in FLAGS if f in got]


def is_extension_id(text: object) -> bool:
    """True when `text` looks like an extension id: what `clean_row` lets through, so that a reader of the stored list applies the same rule again."""
    return isinstance(text, str) and bool(_EXT_ID.fullmatch(text))


def row_flags(row: dict[str, Any]) -> list[str]:
    """The words of FLAGS of a stored row: the ones `clean_row` worked out over the whole manifest and kept with the row.

    The lists a row keeps (40 permissions, 20 host patterns) are shorter than what was looked at (200 words each), so working the words out again from the row misses a flag whose
    permission stood further down the manifest: a manifest that pads its list with unknown names would hide `debugger` from every reader that did. A row that carries no words, or
    words that are not FLAGS (a list edited by hand), gets them worked out from what it holds."""
    kept = row.get("flags")
    if isinstance(kept, list) and all(isinstance(f, str) and f in FLAGS for f in kept):
        return [f for f in FLAGS if f in kept]
    return flags(row)


def is_risky(flag_words: list[str]) -> bool:
    """True for an extension that can control the traffic of the browser, talk to a program on the host, debug other pages or manage other extensions, or that can read every
    site together with its cookies or the history."""
    f = set(flag_words)
    return bool(f & _ALWAYS) or {"all_sites", "cookies"} <= f or {"all_sites", "history"} <= f


def counts(stored: object) -> tuple[int, int] | None:
    """(extensions, extensions that deserve a look) of the list a host stored, or None when `stored` is not a list report (a host that never sent one)."""
    rows = stored.get("items") if isinstance(stored, dict) else None
    if not isinstance(rows, list):
        return None
    mine = [r for r in rows if isinstance(r, dict) and is_extension_id(r.get("id"))]
    return len(mine), sum(1 for r in mine if is_risky(row_flags(r)))


def fleet_view(
    devices: object, q: str = "", risky_only: bool = False, sample: int = 10, limit: int = 200
) -> dict[str, Any]:
    """The extensions of many hosts put together, one entry for each extension id: its name, the browsers and versions seen, the flags, how many hosts have it, and the first
    `sample` of them. `devices` is the set of hosts the caller may see ({id: record}), which the caller has already confined; `q` is a part of an id or a name, whatever its case.
    {groups (at most `limit`, the most common first), hosts (how many of them reported a list), total (groups before the cut), cut (some host's list was cut)}.
    """
    needle = _text(q, 80).lower()
    groups: dict[str, dict[str, Any]] = {}
    reported, any_cut = 0, False
    for dev_id, dev in devices.items() if isinstance(devices, dict) else ():
        si = dev.get("sysinfo") if isinstance(dev, dict) else None
        stored = si.get("browser_extensions") if isinstance(si, dict) else None
        rows = stored.get("items") if isinstance(stored, dict) else None
        if not isinstance(stored, dict) or not isinstance(rows, list):
            continue
        reported += 1
        any_cut = any_cut or stored.get("cut") is True
        name = _text(dev.get("name"), 64) or str(dev_id)
        for r in rows:
            if not isinstance(r, dict) or not isinstance(r.get("id"), str):
                continue
            if (
                needle
                and needle not in r["id"].lower()
                and needle not in str(r.get("name") or "").lower()
            ):
                continue
            g = groups.setdefault(
                r["id"],
                {
                    "id": r["id"],
                    "name": str(r.get("name") or r["id"]),
                    "browsers": set(),
                    "versions": set(),
                    "flags": set(),
                    "hosts": {},
                    "permissions": [],
                },
            )
            g["browsers"].add(r.get("browser") if r.get("browser") in BROWSERS else "other")
            if r.get("version"):
                g["versions"].add(str(r["version"]))
            g["flags"].update(row_flags(r))
            for p in _list(r.get("permissions")):
                if isinstance(p, str) and p not in g["permissions"] and len(g["permissions"]) < 12:
                    g["permissions"].append(p)
            g["hosts"].setdefault(
                str(dev_id),
                {
                    "device_id": str(dev_id),
                    "name": name,
                    "browser": r.get("browser") if r.get("browser") in BROWSERS else "other",
                    "profile": str(r.get("profile") or ""),
                    "enabled": r.get("enabled") if isinstance(r.get("enabled"), bool) else None,
                    "version": str(r.get("version") or ""),
                },
            )
    out = []
    for g in groups.values():
        f = [w for w in FLAGS if w in g["flags"]]
        risky = is_risky(f)
        if risky_only and not risky:
            continue
        hosts = sorted(
            g["hosts"].values(), key=lambda h: (h["name"].lower(), h["name"], h["device_id"])
        )
        out.append(
            {
                "id": g["id"],
                "name": g["name"],
                "browsers": sorted(g["browsers"]),
                "versions": sorted(g["versions"])[:5],
                "flags": f,
                "risky": risky,
                "permissions": g["permissions"],
                "hosts": len(hosts),
                "sample": hosts[: max(0, sample)],
            }
        )
    out.sort(key=lambda g: (-g["hosts"], g["name"].lower(), g["id"]))
    return {"groups": out[: max(0, limit)], "hosts": reported, "total": len(out), "cut": any_cut}
