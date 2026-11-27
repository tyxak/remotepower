"""When a host crosses a line of support: the events (pure).

Three things move a host from "in line" to "needs a look" without anyone changing a setting: the vendor of its operating system stops issuing security updates (or is about to,
within the window the operator set), an instance of SQL Server runs a release that Microsoft no longer patches, and a browser extension that deserves a look shows up. The Needs
attention digest and the Checks page show each of them while it is true. This module turns the CHANGE into an event. The heartbeat of a host hands it the state that was kept after
the last report and what the host says now; it answers the state to keep and the events to raise, in the order to raise them. It reads no storage and no request.

THE FIRST LOOK IS A BASELINE. A signal with no state yet is looked at once and raises nothing, whatever the host holds: an upgrade brings these signals to hosts that have run for
years, and an alert for each of them on the first report would bury the inbox in what the digest already says. A host that enrols is baselined the same way. Only a change after
that raises. A signal the host has no word for (a release the table has no date for, a host that never sent a SQL Server report or a list of extensions) has no baseline either, and
the first word it gets is the baseline.

EACH SIGNAL KEEPS `alerted`: whether an event of the signal was raised since the host was last in line. A recovery is raised only then. A host that was out of line when it was
baselined and is fixed later has nothing to recover from, and a recovery event for an alert nobody saw is noise in the activity feed and the webhooks.

Events (the registry in api.py holds their labels, severities and routing):
    os_support_ending     the release is inside the "soon" window (level 1)
    os_support_ended      the vendor no longer issues security updates for it (level 2)
    os_support_restored   back to a release the table calls supported, or to one it does not know (recovery of both)
    sql_support_ended     an instance runs a release that Microsoft no longer patches, one that was not on the last list
    sql_support_restored  no instance runs such a release any more (recovery)
    browser_extension_risky   an extension that deserves a look, one that was not on the last list
    browser_extension_cleared no extension deserves a look any more (recovery)
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

import browser_extensions
import sql_server

LEVEL_OK, LEVEL_SOON, LEVEL_ENDED = 0, 1, 2
MAX_RISKY = (
    browser_extensions.MAX_EXTENSIONS
)  # the stored list holds at most this many rows, so no risky extension is left out of the state
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_LEVELS = {"ok": LEVEL_OK, "soon": LEVEL_SOON, "eol": LEVEL_ENDED}

Event = tuple[str, dict[str, Any]]


def _text(value: object, limit: int) -> str:
    """One line of at most `limit` characters from a text a host sent, or nothing."""
    return _CONTROL.sub(" ", value).strip()[:limit] if isinstance(value, str) else ""


def _flag(value: object) -> bool:
    return value is True


def _plural(n: int, one: str, many: str) -> str:
    return "%d %s" % (n, one if n == 1 else many)


def _word_list(value: object, limit: int, each: int) -> list[str]:
    """The texts of a stored list, each cut, at most `limit` of them; a stored value that is no list gives none."""
    out: list[str] = []
    for item in value if isinstance(value, list) else ():
        text = _text(item, each)
        if text and text not in out:
            out.append(text)
            if len(out) >= limit:
                break
    return out


def normalize(prev: object) -> dict[str, dict[str, Any]]:
    """The state that was kept, as far as it is a state: each section is read for what it may hold and left out when it holds something else (a store edited by hand)."""
    out: dict[str, dict[str, Any]] = {}
    if not isinstance(prev, dict):
        return out
    sec = prev.get("os")
    if (
        isinstance(sec, dict)
        and isinstance(sec.get("level"), int)
        and not isinstance(sec.get("level"), bool)
        and sec["level"] in (LEVEL_OK, LEVEL_SOON, LEVEL_ENDED)
    ):
        out["os"] = {"level": sec["level"], "alerted": _flag(sec.get("alerted"))}
    sec = prev.get("sql")
    if isinstance(sec, dict) and isinstance(sec.get("ended"), list):
        out["sql"] = {
            "ended": sorted(_word_list(sec["ended"], 64, 80)),
            "alerted": _flag(sec.get("alerted")),
        }
    sec = prev.get("ext")
    if isinstance(sec, dict) and isinstance(sec.get("risky"), list):
        out["ext"] = {
            "risky": sorted(_word_list(sec["risky"], MAX_RISKY, 16)),
            "alerted": _flag(sec.get("alerted")),
        }
    return out


def _os_level(verdict: object) -> int | None:
    """The level of an operating system verdict (api's `_device_os_eol`): 0 supported, 1 inside the window, 2 ended; None for no verdict (a release the table has no date for)."""
    if not isinstance(verdict, dict):
        return None
    status = verdict.get("status")
    return _LEVELS.get(status) if isinstance(status, str) else None


def _os_events(verdict: dict[str, Any], level: int) -> list[Event]:
    label = _text(verdict.get("label"), 80) or "the operating system"
    date = _text(verdict.get("eol_date"), 10)
    days = verdict.get("days")
    if level == LEVEL_ENDED:
        return [
            (
                "os_support_ended",
                {"label": label, "detail": "%s reached end of life on %s" % (label, date)},
            )
        ]
    left = (
        _plural(days, "day", "days")
        if isinstance(days, int) and not isinstance(days, bool)
        else "a few days"
    )
    return [
        (
            "os_support_ending",
            {
                "label": label,
                "days": days if isinstance(days, int) and not isinstance(days, bool) else None,
                "detail": "%s reaches end of life on %s, in %s" % (label, date, left),
            },
        )
    ]


def step_os(
    section: dict[str, Any] | None, verdict: object
) -> tuple[dict[str, Any] | None, list[Event]]:
    """The operating system: `section` is {level, alerted} or None (never looked at), `verdict` what `_device_os_eol` says now.

    A higher level raises the event of that level. A lower level raises the recovery when an alert was raised, and when it stops at the "soon" level (the table gained a later date for
    a release that had ended) the alert for that level follows. No verdict is level 0 for a host that has a state (a host upgraded to a release the table does not know has left the
    one that was out of line), and no state at all for a host that never had one."""
    level = _os_level(verdict)
    if section is None:
        return (None, []) if level is None else ({"level": level, "alerted": False}, [])
    prev = section["level"]
    cur = level or LEVEL_OK
    if cur == prev:
        return section, []
    alerted = section["alerted"]
    events: list[Event] = []
    if cur > prev:
        events = _os_events(verdict if isinstance(verdict, dict) else {}, cur)
        alerted = True
    else:
        if alerted:
            events.append(("os_support_restored", {}))
            if cur == LEVEL_SOON:
                events += _os_events(verdict if isinstance(verdict, dict) else {}, cur)
            else:
                alerted = False
    return {"level": cur, "alerted": alerted}, events


def _ended_releases(stored: object, now: int) -> dict[str, str] | None:
    """{release: last day of security updates} of the SQL Server releases of a stored report that Microsoft no longer patches; None when `stored` is no report (a host that never sent one)."""
    if sql_server.counts(stored, now) is None:
        return None
    return {
        r["product"]: r["support_end"]
        for r in sql_server.lifecycle(stored, now)
        if r["support"] == "ended"
    }


def step_sql(
    section: dict[str, Any] | None, stored: object, now: int
) -> tuple[dict[str, Any] | None, list[Event]]:
    """SQL Server: `section` is {ended (the releases out of support at the last look), alerted} or None; `stored` is the report the host sent.

    A release that is out of support and was not at the last look raises one event for all of them that are new (at most three named). The recovery comes when none is left and an
    event was raised. A host that sent no report keeps what it had."""
    ended = _ended_releases(stored, now)
    if ended is None:
        return section, []
    cur = sorted(ended)
    if section is None:
        return {"ended": cur, "alerted": False}, []
    new = [p for p in cur if p not in section["ended"]]
    alerted = section["alerted"]
    events: list[Event] = []
    if new:
        shown = new[:3]
        more = len(new) - len(shown)
        events.append(
            (
                "sql_support_ended",
                {
                    "label": ", ".join(shown) + (" and %d more" % more if more else ""),
                    "count": len(new),
                    "detail": "; ".join(
                        "%s reached end of life on %s" % (p, ended[p]) for p in shown
                    )
                    + ("; and %d more" % more if more else ""),
                },
            )
        )
        alerted = True
    elif not cur:
        if alerted:
            events.append(("sql_support_restored", {}))
        alerted = False
    return {"ended": cur, "alerted": alerted}, events


def _risky(stored: object) -> dict[str, tuple[str, str]] | None:
    """{key: (browser, name)} of the extensions in a stored list that deserve a look; None when `stored` is no list report (a host that never sent one).

    The key is a short hash of the browser and the extension id, so the state of a host holds nothing a host wrote and is the same size for every extension. The same extension in two
    profiles or two accounts is one."""
    rows = stored.get("items") if isinstance(stored, dict) else None
    if not isinstance(rows, list):
        return None
    out: dict[str, tuple[str, str]] = {}
    for r in rows:
        if not isinstance(r, dict) or not browser_extensions.is_extension_id(r.get("id")):
            continue
        if not browser_extensions.is_risky(browser_extensions.row_flags(r)):
            continue
        browser = r.get("browser") if r.get("browser") in browser_extensions.BROWSERS else "other"
        key = hashlib.sha256(("%s|%s" % (browser, r["id"])).encode()).hexdigest()[:12]
        out.setdefault(key, (str(browser), _text(r.get("name"), 60) or _text(r.get("id"), 60)))
        if len(out) >= MAX_RISKY:
            break
    return out


def step_ext(
    section: dict[str, Any] | None, stored: object
) -> tuple[dict[str, Any] | None, list[Event]]:
    """Browser extensions: `section` is {risky (keys at the last look), alerted} or None; `stored` is the list the host sent.

    An extension that deserves a look and was not on the last list raises one event for all of them that are new (at most three named, with the browser). The recovery comes when none
    is left and an event was raised. A host that sent no list keeps what it had."""
    risky = _risky(stored)
    if risky is None:
        return section, []
    cur = sorted(risky)
    if section is None:
        return {"risky": cur, "alerted": False}, []
    new = sorted(
        (k for k in cur if k not in section["risky"]),
        key=lambda k: (risky[k][1].lower(), risky[k][1], k),
    )
    alerted = section["alerted"]
    events: list[Event] = []
    if new:
        shown = ["%s (%s)" % (risky[k][1], risky[k][0].capitalize()) for k in new[:3]]
        more = len(new) - len(shown)
        events.append(
            (
                "browser_extension_risky",
                {
                    "count": len(new),
                    "detail": ", ".join(shown) + (" and %d more" % more if more else ""),
                },
            )
        )
        alerted = True
    elif not cur:
        if alerted:
            events.append(("browser_extension_cleared", {}))
        alerted = False
    return {"risky": cur, "alerted": alerted}, events


def step(
    prev: object, os_verdict: object, sql_stored: object, ext_stored: object, now: int
) -> tuple[dict[str, dict[str, Any]], list[Event]]:
    """(the state to keep, the events to raise) for one host.

    `prev` is the state that was kept (anything: it is read for what it may hold), `os_verdict` the dict of api's `_device_os_eol` or None, `sql_stored` and `ext_stored` the reports
    of the host as they are stored. The events come in the order operating system, SQL Server, extensions, and each event is (name, payload) with no host in it: the caller adds the host.
    The state changes only when a signal says something, so a host that has nothing to say keeps no state.
    """
    state = normalize(prev)
    events: list[Event] = []
    for key, result in (
        ("os", step_os(state.get("os"), os_verdict)),
        ("sql", step_sql(state.get("sql"), sql_stored, now)),
        ("ext", step_ext(state.get("ext"), ext_stored)),
    ):
        section, got = result
        if section is None:
            state.pop(key, None)
        else:
            state[key] = section
        events += got
    return state, events
