"""Rows for the Data Explorer from lists a host stores with its system information (pure).

Five lists reached a page, a card or a check and were never a question the Data Explorer could ask: the browser extensions of a host (a card finds one by a part of its name, and no
query could ask "which hosts have an extension that reads every site and its cookies"), the Windows updates that are waiting (the host's drawer lists them, no page lists them for the
fleet), the services that still run code an update replaced (a Checks row of one host), the network interfaces of a host (its addresses and what each interface has dropped) and its
volumes. Each is one row for each (host, item), read from what the heartbeat stored on the host's record, for the hosts the caller may see: the caller hands in the set of hosts
it has already confined (role scope and tenant), as it does for every entity, so this module reads no storage, no request and no other host.

Every cell is a scalar (a text, a number, a flag) because the predicate engine compares scalars. A list becomes the words that are in it, joined by a comma and a space. A host
that never reported a list has no row; a host that reported an empty list has none either, and `hosts` of each entity's note in the doc says which it is.

What a host sends is cleaned at ingest, and each reader cleans it once more here: a type is checked, a text is capped and stripped of control characters, a number is finite.
"""

from __future__ import annotations

import math
import re
from typing import Any

import browser_extensions
import sanitize
import service_restarts
import sql_server
import windows_host

MAX_ROWS = 100000  # the Data Explorer stops scanning an entity here and says so (`meta.truncated`)
_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f  ]")

HOST_FIELDS = ("device_id", "device_name", "group", "site", "os", "monitored")

EXTENSION_FIELDS = HOST_FIELDS + (
    "browser",
    "account",
    "profile",
    "extension_id",
    "name",
    "version",
    "enabled",
    "risky",
    "flags",
    "permissions_count",
    "all_sites",
)
UPDATE_FIELDS = HOST_FIELDS + (
    "title",
    "kb",
    "severity",
    "security",
    "categories",
    "size_mb",
    "downloaded",
)
SERVICE_RESTART_FIELDS = HOST_FIELDS + ("unit", "services_listed", "services_total")
INTERFACE_FIELDS = HOST_FIELDS + (
    "iface",
    "ip",
    "mac",
    "rx_bps",
    "tx_bps",
    "rx_errors",
    "tx_errors",
    "rx_drops",
    "tx_drops",
    "errors_delta",
    "drops_delta",
)
VOLUME_FIELDS = HOST_FIELDS + (
    "path",
    "fstype",
    "used_gb",
    "total_gb",
    "free_gb",
    "percent",
    "inode_percent",
    "read_only",
    "network",
    "server",
    "stalled",
)
# The counts of these lists that the `devices` entity carries on the row of each host (a host that never reported a list has an empty cell, not a zero).
HOST_COUNT_FIELDS = (
    "extensions",
    "extensions_risky",
    "restart_services",
    "sql_instances",
    "sql_unsupported",
)


def _text(value: object, cap: int = 128) -> str:
    """A text cell: the text of a string or a number on one line, cut; an empty cell for anything else."""
    if (
        isinstance(value, bool)
        or not isinstance(value, (str, int, float))
        or (isinstance(value, float) and not math.isfinite(value))
    ):
        return ""
    return _CONTROL.sub(" ", sanitize.strip_hidden(str(value))).strip()[:cap]


def _num(value: object) -> int | float | None:
    """A number cell: a finite number, else an empty cell (nothing, a text, a bool)."""
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or (isinstance(value, float) and not math.isfinite(value))
    ):
        return None
    return value


def _flag(value: object) -> bool | None:
    return value if isinstance(value, bool) else None


def _words(value: object, limit: int = 30, each: int = 64) -> str:
    """The words of a list, each once, joined by a comma and a space."""
    out: list[str] = []
    for item in value[: limit * 4] if isinstance(value, list) else []:
        word = _text(item, each)
        if word and word not in out:
            out.append(word)
            if len(out) >= limit:
                break
    return ", ".join(out)


def _hosts(devices: object):
    """(id, record, the cells every row of the host starts with, its sysinfo) for each host that is a map."""
    for dev_id, dev in devices.items() if isinstance(devices, dict) else ():
        if not isinstance(dev, dict):
            continue
        si = dev.get("sysinfo") if isinstance(dev.get("sysinfo"), dict) else {}
        host = {
            "device_id": str(dev_id),
            "device_name": _text(dev.get("name")) or str(dev_id),
            "group": _text(dev.get("group")),
            "site": _text(dev.get("site")),
            "os": _text(dev.get("os")),
            "monitored": dev.get("monitored", True) is not False,
        }
        yield dev_id, dev, host, si


def _list(value: object) -> list[Any]:
    return value if isinstance(value, list) else []


def extension_rows(devices: object) -> list[dict[str, Any]]:
    """One row for each browser extension a host listed: where it is (`browser`, `account`, `profile`), what it is (`extension_id`, `name`, `version`, `enabled`) and what it may do.

    `flags` is the words of what the permissions allow (all_sites, cookies, native_messaging, request_control, debugger, management, history), `risky` the rule of
    browser_extensions on them, `all_sites` whether the extension can read every site, and `permissions_count` how many permissions the manifest names. The words are the ones
    stored with the row (`row_flags`), which the host's page and the search across the fleet read too, so the three cannot say different things.
    """
    out: list[dict[str, Any]] = []
    for _id, _dev, host, si in _hosts(devices):
        stored = si.get("browser_extensions")
        for r in _list(stored.get("items") if isinstance(stored, dict) else None):
            ext_id = (
                _text(r.get("id"), 129)
                if isinstance(r, dict) and isinstance(r.get("id"), str)
                else ""
            )
            if not browser_extensions.is_extension_id(ext_id):
                continue
            words = browser_extensions.row_flags(r)
            browser = r.get("browser")
            out.append(
                dict(
                    host,
                    browser=browser if browser in browser_extensions.BROWSERS else "other",
                    account=_text(r.get("user"), 64),
                    profile=_text(r.get("profile"), 64),
                    extension_id=ext_id,
                    name=_text(r.get("name"), browser_extensions.MAX_TEXT),
                    version=_text(r.get("version"), 40),
                    enabled=_flag(r.get("enabled")),
                    risky=browser_extensions.is_risky(words),
                    flags=", ".join(words),
                    permissions_count=len(
                        [p for p in _list(r.get("permissions")) if isinstance(p, str)]
                    ),
                    all_sites="all_sites" in words,
                )
            )
            if len(out) >= MAX_ROWS:
                return out
    return out


def update_rows(devices: object) -> list[dict[str, Any]]:
    """One row for each update a Windows Update search listed as pending on a host (at most the first fifty of a host: the host's own `upgradable` counts them all).

    `security` is true for an update in the category Security Updates or one that has a severity (the rule of the count of security updates), `severity` is Microsoft's word for it or
    `unspecified`, `kb` the KB numbers, `size_mb` the download in megabytes and `downloaded` whether it is already on the host. A Defender definition update is not an update here, as
    it is in no count."""
    out: list[dict[str, Any]] = []
    for _id, _dev, host, si in _hosts(devices):
        detail = si.get("wu_detail")
        for u in _list(detail.get("updates") if isinstance(detail, dict) else None):
            if not isinstance(u, dict) or not _text(u.get("title"), 200):
                continue
            cats = [c for c in _list(u.get("categories")) if isinstance(c, str)]
            size = _num(u.get("size"))
            sev = u.get("severity")
            out.append(
                dict(
                    host,
                    title=_text(u.get("title"), 200),
                    kb=_words(u.get("kb"), 6, 16),
                    severity=(
                        sev
                        if isinstance(sev, str) and sev in windows_host.SEVERITIES
                        else "unspecified"
                    ),
                    security=windows_host.security_count({"updates": [u]}) == 1,
                    categories=_words(cats, windows_host.MAX_CATEGORIES, 40),
                    size_mb=(
                        round(size / (1024 * 1024), 1) if size is not None and size >= 0 else None
                    ),
                    downloaded=_flag(u.get("downloaded")),
                )
            )
            if len(out) >= MAX_ROWS:
                return out
    return out


def service_restart_rows(devices: object) -> list[dict[str, Any]]:
    """One row for each service that still runs code an update replaced, from the last answer of `needrestart` on the host (a Linux host that has it installed).

    `services_listed` is how many names the host's list holds and `services_total` how many the agent saw, so a list that was cut says it was. A host that reported none has no row.
    """
    out: list[dict[str, Any]] = []
    for _id, _dev, host, si in _hosts(devices):
        stored = si.get("restart_services")
        names = [
            n
            for n in _list(stored.get("services") if isinstance(stored, dict) else None)
            if isinstance(n, str) and n
        ]
        if not names:
            continue
        total = service_restarts.count(stored) or len(names)
        for unit in names:
            out.append(
                dict(host, unit=_text(unit, 128), services_listed=len(names), services_total=total)
            )
            if len(out) >= MAX_ROWS:
                return out
    return out


def interface_rows(devices: object) -> list[dict[str, Any]]:
    """One row for each network interface a host listed: its address and MAC (`network`), and what the interface moves and has dropped (`network_io`, joined by the interface's name).

    `rx_bps` and `tx_bps` are the rates of the last interval; `rx_errors`, `tx_errors`, `rx_drops` and `tx_drops` the counters since the host booted; `errors_delta` and `drops_delta`
    what accrued since the report before (the numbers the NIC alert is judged on). An interface that sent no counters has empty cells for them.
    """
    out: list[dict[str, Any]] = []
    for _id, _dev, host, si in _hosts(devices):
        io = {}
        for row in _list(si.get("network_io")):
            if (
                isinstance(row, dict)
                and isinstance(row.get("iface"), str)
                and row["iface"] not in io
            ):
                io[row["iface"]] = row
        for n in _list(si.get("network"))[:64]:
            if not isinstance(n, dict) or not _text(n.get("iface"), 32):
                continue
            c = io.get(n.get("iface")) or {}
            out.append(
                dict(
                    host,
                    iface=_text(n.get("iface"), 32),
                    ip=_text(n.get("ip"), 64),
                    mac=_text(n.get("mac"), 32),
                    rx_bps=_num(c.get("rx_bps")),
                    tx_bps=_num(c.get("tx_bps")),
                    rx_errors=_num(c.get("rx_err")),
                    tx_errors=_num(c.get("tx_err")),
                    rx_drops=_num(c.get("rx_drop")),
                    tx_drops=_num(c.get("tx_drop")),
                    errors_delta=_num(c.get("errors_delta")),
                    drops_delta=_num(c.get("drops_delta")),
                )
            )
            if len(out) >= MAX_ROWS:
                return out
    return out


def volume_rows(devices: object) -> list[dict[str, Any]]:
    """One row for each mounted volume a host listed: where it is mounted, what it is (`fstype`), how full it is (`percent` of the space, `inode_percent` of the inodes) and the sizes.

    `free_gb` is what is left of `total_gb`. `read_only`, `network` (a share another host serves, with `server` when the host says which) and `stalled` (a share that does not answer)
    are flags the agent sets. A volume that has no usage to report (a stalled share) has empty cells for the figures.
    """
    out: list[dict[str, Any]] = []
    for _id, _dev, host, si in _hosts(devices):
        for m in _list(si.get("mounts")):
            if not isinstance(m, dict) or not _text(m.get("path"), 256):
                continue
            used, total, pct = (
                _num(m.get("used_gb")),
                _num(m.get("total_gb")),
                _num(m.get("percent")),
            )
            if pct is None and not total:
                used = total = (
                    None  # a share that does not answer is stored with sizes of 0 and no percent: that is no figure, and a query for small volumes must not find it
                )
            out.append(
                dict(
                    host,
                    path=_text(m.get("path"), 256),
                    fstype=_text(m.get("fstype"), 32),
                    used_gb=used,
                    total_gb=total,
                    free_gb=(
                        round(total - used, 2)
                        if used is not None and total is not None and total >= used
                        else None
                    ),
                    percent=pct,
                    inode_percent=_num(m.get("inode_percent")),
                    read_only=_flag(m.get("ro")),
                    network=bool(m.get("network")),
                    server=_text(m.get("server"), 128),
                    stalled=bool(m.get("stalled")),
                )
            )
            if len(out) >= MAX_ROWS:
                return out
    return out


def host_counts(si: object, now: int | None = None) -> dict[str, int | None]:
    """How many browser extensions, extensions that deserve a look, services on replaced code, SQL Server instances and instances Microsoft no longer patches a host reported.

    Each is None for a list the host never sent (an agent that does not collect it, or a probe that could not look), so `gt 0` finds hosts with something and a silent host is not read
    as a clean one. The rules are the ones of the entities, the Checks rows and the cards (`counts` of each module), so a number here is the number there.
    """
    si = si if isinstance(si, dict) else {}
    ext = browser_extensions.counts(si.get("browser_extensions"))
    sql = sql_server.counts(si.get("sql_server"), now)
    return {
        "extensions": ext[0] if ext else None,
        "extensions_risky": ext[1] if ext else None,
        "restart_services": service_restarts.count(si.get("restart_services")),
        "sql_instances": sql[0] if sql else None,
        "sql_unsupported": sql[1] if sql else None,
    }
