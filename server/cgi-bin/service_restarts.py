"""The services that still run old code after an update (pure).

A package update replaces a library or an interpreter file. A running service keeps the old copy mapped until it is restarted, so a fix that is installed is not a fix that is running.
`needrestart -b` (batch mode: nothing is restarted, and the answer is machine-readable) lists the systemd services that hold such a file. The Linux agent runs it about once an hour where
needrestart is installed and sends the names with the system information. This module is the one place that says what such a list may hold (`clean`) and what the Checks page says
about it (`row`), so the ingest, the Checks page and the tests agree. It reads no storage and no request.

All of it comes from a host and none of it is trusted: a name has to look like a systemd unit name, a list is cut, and a count is a whole number.
"""

from __future__ import annotations

import re
from typing import Any

MAX_SERVICES = 100  # the names one host lists; `count` still says how many there are
MAX_COUNT = 100000
EXAMINED = 10  # names of a report that are looked at for each name that is kept (8.0.2): what a host sends beyond that costs nothing, and `count` says how many there were
SHOWN = 5  # the names the Checks row spells out
# A systemd unit name: letters, digits and : - _ . @ \ (an escaped name has backslashes), at most 128 characters.
_UNIT = re.compile(r"[A-Za-z0-9:@._\\-]{1,128}")


def _whole(value: object) -> int | None:
    """A whole number from 0 to MAX_COUNT; a bool, a float and a text are not one."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if 0 <= value <= MAX_COUNT else None


def clean(raw: object) -> dict[str, Any] | None:
    """The report a host sends, as it is stored: {services (sorted, each once, at most MAX_SERVICES), count}; None when `raw` is not a report.

    `count` is how many services the agent saw, so a list that was cut still says how long it was; it is never smaller than the number of valid names it was given.
    A host that ran needrestart and found nothing sends {"services": [], "count": 0}, which is an answer ("none"), not a missing one.
    """
    if not isinstance(raw, dict) or not isinstance(raw.get("services"), list):
        return None
    names: set[str] = set()
    for item in raw["services"][: EXAMINED * MAX_SERVICES]:
        if isinstance(item, str) and _UNIT.fullmatch(item):
            names.add(item)
    kept = sorted(names)[:MAX_SERVICES]
    count = _whole(raw.get("count"))
    return {"services": kept, "count": max(len(names), count if count is not None else 0)}


def count(raw: object) -> int | None:
    """How many services a stored report says run old code: the count the agent saw, never less than the names kept. None when `raw` is not a report."""
    if not isinstance(raw, dict) or not isinstance(raw.get("services"), list):
        return None
    names = [n for n in raw["services"] if isinstance(n, str)]
    reported = _whole(raw.get("count"))
    return max(len(names), reported if reported is not None else 0)


def row(si: object) -> tuple[str, str] | None:
    """(status, text) for the Checks page, or None when the host sent no report (needrestart is not installed there, or the agent has not asked yet).

    Amber when a service runs old code, ok when none does."""
    stored = si.get("restart_services") if isinstance(si, dict) else None
    total = count(stored)
    if total is None or not isinstance(stored, dict):
        return None
    if not total:
        return ("ok", "none")
    names = [n for n in stored["services"] if isinstance(n, str)]
    shown = ", ".join(names[:SHOWN])
    more = total - len(names[:SHOWN])
    word = "service" if total == 1 else "services"
    text = f"{total} {word} run code an update replaced"
    if shown:
        text += f": {shown}" + (f" and {more} more" if more > 0 else "")
    return ("warning", text)
