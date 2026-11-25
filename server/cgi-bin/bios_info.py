"""The BIOS (or firmware) of a host: who made it, which version it is and when it was released (pure).

A BIOS is the one piece of software on a host that nobody patches by accident. An old one is a host that misses the fixes for the flaws of the processor, the Trusted Platform Module
and the boot chain, and a fleet that has several makes of it has no other way to find the oldest than to ask each host. The Linux agent reads the three strings the kernel publishes from
the DMI tables (`/sys/class/dmi/id/bios_vendor`, `bios_version`, `bios_date`: world-readable, so no root and no `dmidecode` is needed), the Windows agent reads the same SMBIOS strings from its registry (WMI would move a release date by the time zone), and both
send them with the hardware report. This module is the one place that says what such a report may hold (`clean`), how the date a BIOS writes is read (`parse_date`) and how old it
is (`age_days`), so the ingest, the Data Explorer, fleet knowledge and the tests agree. It reads no storage and no request.

All of it comes from a host and none of it is trusted: a text is capped and stripped of control characters, a date has to be a date, and a report with none of the three is no report.
"""

from __future__ import annotations

import calendar
import re
import time
from typing import Any

import sanitize

MAX_TEXT = 64
MIN_YEAR, MAX_YEAR = 1981, 2100  # the first PC with a BIOS, and a date past which a clock is wrong
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ]")
_ISO = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})")
_COMPACT = re.compile(r"([0-9]{4})([0-9]{2})([0-9]{2})")
_US = re.compile(
    r"([0-9]{1,2})/([0-9]{1,2})/([0-9]{4}|[0-9]{2})"
)  # SMBIOS writes the release date as mm/dd/yyyy or mm/dd/yy


def _text(value: object, limit: int) -> str:
    """One line of at most `limit` characters; control characters become spaces and the characters that reorder text are taken out."""
    if not isinstance(value, str):
        return ""
    return _CONTROL.sub(" ", sanitize.strip_hidden(value)).strip()[:limit]


def parse_date(value: object) -> str:
    """The release date as YYYY-MM-DD, or "" when `value` is not a date.

    Read: 2024-03-05, 20240305 and the form SMBIOS prescribes, 03/05/2024 (month first), also with a year of two digits (80 and over is 19yy, under 80 is 20yy; a year before 1981 is not a date). A date that does not
    exist (13/40/2024, 02/30/2024) and a year outside MIN_YEAR to MAX_YEAR is not a date. ASCII digits only.
    """
    if not isinstance(value, str):
        return ""
    text = value.strip()
    m = _ISO.fullmatch(text) or _COMPACT.fullmatch(text)
    if m:
        year, month, day = int(m.group(1)), int(m.group(2)), int(m.group(3))
    else:
        m = _US.fullmatch(text)
        if not m:
            return ""
        month, day, raw_year = int(m.group(1)), int(m.group(2)), m.group(3)
        year = (
            int(raw_year)
            if len(raw_year) == 4
            else (1900 + int(raw_year) if int(raw_year) >= 80 else 2000 + int(raw_year))
        )
    if not (
        MIN_YEAR <= year <= MAX_YEAR
        and 1 <= month <= 12
        and 1 <= day <= calendar.monthrange(year, month)[1]
    ):
        return ""
    return "%04d-%02d-%02d" % (year, month, day)


def clean(raw: object) -> dict[str, Any] | None:
    """The BIOS a host reports, as it is stored: {vendor, version, date} with the keys it has (date as YYYY-MM-DD); None when `raw` is not a map or holds none of the three."""
    if not isinstance(raw, dict):
        return None
    out: dict[str, Any] = {}
    for key in ("vendor", "version"):
        text = _text(raw.get(key), MAX_TEXT)
        if text:
            out[key] = text
    date = parse_date(raw.get("date"))
    if date:
        out["date"] = date
    return out or None


def age_days(date: object, now: int | None = None) -> int | None:
    """Whole days from a stored release date (YYYY-MM-DD) to `now` (the current time when it is 0 or None); None when `date` is not a date, and 0 for a date in the future."""
    parsed = parse_date(date)
    if not parsed or parsed != date:
        return None
    ts = calendar.timegm(time.strptime(parsed, "%Y-%m-%d"))
    return max(0, ((now or int(time.time())) - ts) // 86400)
