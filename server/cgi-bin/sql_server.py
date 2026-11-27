"""The SQL Server instances on a Windows host: which release, which update, and whether Microsoft still patches it (pure).

A database server is the one application on a Windows host that is patched on its own schedule: Windows Update does not carry its cumulative updates unless someone switched that on, so a
host can be fully patched in the Windows sense and run a SQL Server from years ago. The Windows agent reads, for every instance, what the setup of SQL Server wrote into the registry: the
instance name, the edition and the build the engine runs. It reads the registry only: no SQL login, no connection to the server, and nothing is changed. This module is the one place that
says what such a list may hold (`clean`), which release a build belongs to (`product`), whether that release is still supported (`support`), and how the instances of many hosts compare
(`fleet_view`), so the ingest, the host's page, the Data Explorer and the tests agree. It reads no storage and no request.

All of it comes from a host and none of it is trusted: a type is checked, a text is capped and stripped of control characters, a list is cut, and a build has to look like a build.

What this does not know: the number of the newest cumulative update. Microsoft publishes a new one every other month and the product has no feed for it, so "behind" means behind the newest
build of the same release that another host in the fleet runs, and `rtm` means the instance still runs the build the release shipped with.
"""

from __future__ import annotations

import calendar
import re
import time
from typing import Any

import sanitize

MAX_INSTANCES = 16
EXAMINED = 4  # instances of a report that are looked at for each one that is kept (8.0.2)
MAX_TEXT = 80
SOON_DAYS = 180  # a release whose support ends within this many days is "ending soon"
# The release and the day Microsoft stops issuing security updates for it (the end of extended support), by the major and minor number of the engine's version.
# Source: Microsoft's lifecycle pages for SQL Server. A release the table does not know has no name and no end date; the instance is still listed with its build.
RELEASES: dict[tuple[int, int], tuple[str, str | None]] = {
    (9, 0): ("SQL Server 2005", "2016-04-12"),
    (10, 0): ("SQL Server 2008", "2019-07-09"),
    (10, 50): ("SQL Server 2008 R2", "2019-07-09"),
    (11, 0): ("SQL Server 2012", "2022-07-12"),
    (12, 0): ("SQL Server 2014", "2024-07-09"),
    (13, 0): ("SQL Server 2016", "2026-07-14"),
    (14, 0): ("SQL Server 2017", "2027-10-12"),
    (15, 0): ("SQL Server 2019", "2030-01-08"),
    (16, 0): ("SQL Server 2022", "2033-01-11"),
    (17, 0): ("SQL Server 2025", None),
}
# The build each release shipped with, before any service pack or cumulative update.
RTM_BUILDS: dict[tuple[int, int], tuple[int, int]] = {
    (11, 0): (2100, 60),
    (12, 0): (2000, 8),
    (13, 0): (1601, 5),
    (14, 0): (1000, 169),
    (15, 0): (2000, 5),
    (16, 0): (1000, 6),
}
_BUILD = re.compile(r"([0-9]{1,2})\.([0-9]{1,2})\.([0-9]{1,5})(?:\.([0-9]{1,5}))?")
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ]")
_INSTANCE = re.compile(
    r"[A-Za-z0-9_$#@-]{1,64}"
)  # SQL Server instance names: letters, digits and _ $ # @ -


def _text(value: object, limit: int) -> str:
    if not isinstance(value, str):
        return ""
    return _CONTROL.sub(" ", sanitize.strip_hidden(value)).strip()[:limit]


def parse_build(text: object) -> tuple[int, int, int, int] | None:
    """(major, minor, build, revision) from "16.0.4135.4"; None when it is not a build. A build without a revision has revision 0."""
    if not isinstance(text, str):
        return None
    m = _BUILD.fullmatch(text.strip())
    if not m:
        return None
    parts = (int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4) or 0))
    # a version of Windows has four numbers of 16 bits (the pattern holds the first two to two digits): a host that reports more is not reporting a build, and it must not become the newest
    # build every other host is `behind`
    if parts[2] > 65535 or parts[3] > 65535:
        return None
    return parts


def product(build: object) -> str:
    """The name of the release a build belongs to ("SQL Server 2019"), or "" for a build of a release this table does not know."""
    parsed = parse_build(build)
    if parsed is None:
        return ""
    rel = RELEASES.get((parsed[0], parsed[1]))
    return rel[0] if rel else ""


def support_end(build: object) -> str | None:
    """The day (YYYY-MM-DD) Microsoft stops issuing security updates for the release of a build, or None when the table has no date for it."""
    parsed = parse_build(build)
    rel = RELEASES.get((parsed[0], parsed[1])) if parsed else None
    return rel[1] if rel else None


def support(build: object, now: int | None = None) -> str:
    """ "ended" after the last day of security updates, "soon" within SOON_DAYS before it, "supported" before that, "unknown" when the release has no date."""
    end = support_end(build)
    if end is None:
        return "unknown"
    now = now or int(time.time())  # 0 is what a caller that was not given the time passes
    day = 86400
    end_ts = (
        calendar.timegm(time.strptime(end, "%Y-%m-%d")) + day
    )  # the whole of the last day (UTC) still counts
    if now >= end_ts:
        return "ended"
    return "soon" if end_ts - now <= SOON_DAYS * day else "supported"


def is_rtm(build: object) -> bool:
    """True when the build is the one the release shipped with: no service pack and no cumulative update has been installed."""
    parsed = parse_build(build)
    if parsed is None:
        return False
    want = RTM_BUILDS.get((parsed[0], parsed[1]))
    return want is not None and (parsed[2], parsed[3]) == want


def clean_instance(raw: object) -> dict[str, Any] | None:
    """One instance as it is stored, or None when it is not one (not a map, no usable name, or no build)."""
    if not isinstance(raw, dict):
        return None
    # one more than a name may hold, so that a longer one is not cut into a valid name
    name = _text(raw.get("name"), 65)
    parsed = parse_build(raw.get("build"))
    if not _INSTANCE.fullmatch(name) or parsed is None:
        return None
    build = "%d.%d.%d.%d" % parsed
    row: dict[str, Any] = {
        "name": name,
        "build": build,
        "edition": _text(raw.get("edition"), MAX_TEXT),
    }
    if isinstance(raw.get("wow64"), bool):
        row["wow64"] = raw["wow64"]
    return row


def clean(raw: object) -> dict[str, Any] | None:
    """The report a host sends, as it is stored: {instances (at most MAX_INSTANCES, by name, each name once)}; None when `raw` is not a report.

    A host that has no SQL Server sends {"instances": []}, which is an answer ("none"), not a missing one.
    """
    if not isinstance(raw, dict) or not isinstance(raw.get("instances"), list):
        return None
    seen: dict[str, dict[str, Any]] = {}
    for item in raw["instances"][: EXAMINED * MAX_INSTANCES]:
        got = clean_instance(item)
        if got is not None and got["name"].lower() not in seen:
            seen[got["name"].lower()] = got
    rows = sorted(seen.values(), key=lambda r: (r["name"].lower(), r["name"]))
    return {"instances": rows[:MAX_INSTANCES]}


def describe(row: dict[str, Any], now: int | None = None) -> dict[str, Any]:
    """An instance with what the build says about it: product, support, support_end, rtm."""
    build = row.get("build")
    return dict(
        row,
        product=product(build),
        support=support(build, now),
        support_end=support_end(build),
        rtm=is_rtm(build),
    )


def _described(stored: object, now: int | None) -> list[dict[str, Any]] | None:
    """The instances of a stored report with what their builds say, or None when `stored` is not a report. A row without a usable build is left out."""
    if not isinstance(stored, dict) or not isinstance(stored.get("instances"), list):
        return None
    return [
        describe(r, now)
        for r in stored["instances"]
        if isinstance(r, dict) and parse_build(r.get("build"))
    ]


def counts(stored: object, now: int | None = None) -> tuple[int, int] | None:
    """(instances, instances whose release no longer gets security updates) of a stored report, or None when `stored` is not a report (a host that never sent one)."""
    rows = _described(stored, now)
    if rows is None:
        return None
    return len(rows), sum(1 for r in rows if r["support"] == "ended")


def lifecycle(stored: object, now: int | None = None) -> list[dict[str, Any]]:
    """The releases the instances of a stored report run whose security updates ended or end soon, each once: {product, support ("ended" or "soon"), support_end, days, instances}.

    `days` is the days from today to the last day of security updates (negative once it has passed). Only a release the table knows is listed, and one that is still supported says
    nothing. Release names and dates only: an instance name is the host's own text. The ended ones come first. [] when `stored` is not a report.
    """
    now = now or int(time.time())
    rows = _described(stored, now) or []
    out: dict[str, dict[str, Any]] = {}
    for r in rows:
        if r["support"] not in ("ended", "soon") or not r["product"] or not r["support_end"]:
            continue
        days = (calendar.timegm(time.strptime(r["support_end"], "%Y-%m-%d")) - now) // 86400
        g = out.setdefault(
            r["product"],
            {
                "product": r["product"],
                "support": r["support"],
                "support_end": r["support_end"],
                "days": days,
                "instances": 0,
            },
        )
        g["instances"] += 1
    return sorted(out.values(), key=lambda g: (g["support"] != "ended", g["support_end"]))


def row(si: object, now: int | None = None) -> tuple[str, str] | None:
    """(status, text) for the Checks page, or None when the host sent no report. Red when an instance runs a release Microsoft no longer patches, amber when that ends soon or an
    instance has never been updated, ok otherwise."""
    rows = _described(si.get("sql_server") if isinstance(si, dict) else None, now)
    if rows is None:
        return None
    if not rows:
        return ("ok", "no SQL Server instance")
    ended = [r for r in rows if r["support"] == "ended"]
    soon = [r for r in rows if r["support"] == "soon"]
    rtm = [r for r in rows if r["rtm"]]

    def label(r: dict[str, Any]) -> str:
        return "%s %s" % (r["name"], r["product"] or r["build"])

    if ended:
        return (
            "critical",
            "no security updates any more for " + ", ".join(label(r) for r in ended[:3]),
        )
    if soon:
        return ("warning", "security updates end soon for " + ", ".join(label(r) for r in soon[:3]))
    if rtm:
        return ("warning", "no update installed on " + ", ".join(label(r) for r in rtm[:3]))
    return ("ok", ", ".join("%s %s" % (r["name"], r["build"]) for r in rows[:3]))


def summary(stored: object, now: int | None = None) -> str | None:
    """One line for fleet knowledge: the instances with their release and whether it is still patched, or None when `stored` is not a report. Release names and dates only: an
    instance name is the host's own text, and a cloud embedding provider would take it off the box for a question that the release answers.
    """
    rows = _described(stored, now)
    if rows is None:
        return None
    if not rows:
        return "no SQL Server instance"
    parts = []
    for r in rows:
        what = r["product"] or "an unknown release"
        if r["support"] == "ended":
            what += " (security updates ended %s)" % r["support_end"]
        elif r["support"] == "soon":
            what += " (security updates end %s)" % r["support_end"]
        if r["rtm"]:
            what += ", no update installed"
        parts.append(what)
    return "%d %s: %s" % (
        len(rows),
        "instance" if len(rows) == 1 else "instances",
        "; ".join(parts),
    )


def explorer_rows(devices: object, now: int | None = None) -> list[dict[str, Any]]:
    """One row for each (host, instance) of the hosts in `devices` ({id: record}, already confined to what the caller may see), for the Data Explorer. `behind` says another host in
    `devices` runs a newer build of the same release, `newest_build` which one; nothing outside `devices` is read, so one tenant never learns the builds of another.
    """
    rows: list[dict[str, Any]] = []
    for dev_id, dev in devices.items() if isinstance(devices, dict) else ():
        si = dev.get("sysinfo") if isinstance(dev, dict) else None
        described = _described(si.get("sql_server") if isinstance(si, dict) else None, now)
        for inst in described or []:
            rows.append(
                {
                    "device_id": str(dev_id),
                    "device_name": _text(dev.get("name"), 64) or str(dev_id),
                    "group": _text(dev.get("group"), 64),
                    "site": _text(dev.get("site"), 64),
                    "os": _text(dev.get("os"), 80),
                    "monitored": dev.get("monitored", True) is not False,
                    "instance": inst["name"],
                    "edition": inst.get("edition", ""),
                    "build": inst["build"],
                    "product": inst["product"],
                    "support": inst["support"],
                    "support_end": inst["support_end"] or "",
                    "rtm": inst["rtm"],
                    "wow64": inst.get("wow64") if isinstance(inst.get("wow64"), bool) else None,
                }
            )
    newest: dict[tuple[int, int], tuple[int, int, int, int]] = {}
    for r in rows:
        parsed = parse_build(r["build"])
        if parsed is not None:
            key = (parsed[0], parsed[1])
            newest[key] = max(newest.get(key, parsed), parsed)
    for r in rows:
        parsed = parse_build(r["build"])
        top = newest.get((parsed[0], parsed[1])) if parsed is not None else None
        r["newest_build"] = "%d.%d.%d.%d" % top if top else ""
        r["behind"] = bool(parsed is not None and top is not None and parsed < top)
    rows.sort(key=lambda r: (r["device_name"].lower(), r["device_id"], r["instance"].lower()))
    return rows
