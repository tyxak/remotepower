"""RemotePower: CVE matching for the Windows applications a host reports (8.0.2).

The agent of a Windows host sends the programs of the Uninstall keys: a name a person reads ("7-Zip 23.01 (x64 edition)"), a version the vendor wrote and, mostly, a
publisher. OSV, which the scan of a Linux host asks, holds nothing filed under such a name. The National Vulnerability Database (NVD) does: it lists each CVE with the
products it affects, written as CPE names with version ranges. This module is the pure half of matching the two. It holds the catalog of applications that can be told
apart with certainty, the reading of a version and the rules that decide whether a CVE record applies to an installed version. It reads no store and makes no request
(winapp_cve_handlers does both).

A name that does not name its product, or a version that is not a version, gives a finding that is not true, and nobody can tell it from a true one. So the module
errs towards saying nothing, and counts what it left out:

* Only an application of APP_CPES is checked. Its display name must match the entry's pattern in full and, when the entry has one, its publisher must match as well. The
  entry names the NVD vendor and product; one that is wrong finds no record and so never a finding.
* The installed version must be a dotted number: the whole of the version, or the part the entry's pattern names. Anything else ("Beta 3", "2.43.0.windows.1", a
  field that is empty) is no version, and the application is not checked.
* A record applies when one of its `cpeMatch` entries is `vulnerable`, names the vendor and product of the entry, and the installed version is inside its range
  (`versionStartIncluding` to `versionEndExcluding`) or is the version the entry names. Never because of the name alone.
* An entry with no version, a bound that is not a dotted number, or a condition this module does not read (an edition, a language, a release channel, a hardware, or a
  record that holds only together with another product) is left out and counted, never read as applying. An entry that names another platform (`target_sw` macos, linux,
  android) is not for a Windows host and is ignored; so is a record that holds only on such a platform.
* A record whose status is Rejected is never a finding.

The counts of what was left out (`conditional`, `unversioned`, `unreadable`) go to the page, which says that those records were not matched. The same goes for
applications: a host says how many of its applications were checked and, for the rest, why not (no entry in the catalog, no usable version, no NVD answer yet).
"""

from __future__ import annotations

import hashlib
import heapq
import itertools
import json
import re
from typing import Any, Mapping, NamedTuple, TypeGuard

import software_inventory as SI

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
NVD_DETAIL = "https://nvd.nist.gov/vuln/detail/"

SEVERITIES = ("critical", "high", "medium", "low", "unknown")
REASONS = ("no_catalog", "no_version", "no_feed")
LEFT_OUT = ("conditional", "unversioned", "unreadable")

MAX_FINDINGS = 300  # findings kept for a host; `findings_total` says how many there are
MAX_APPS = 80  # catalog applications listed for a host
MAX_NAME = 200

_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")
_DOTTED = re.compile(r"[0-9]{1,9}(?:\.[0-9]{1,9}){0,5}")
_LEAD = _DOTTED  # the number a version that carries more than a number starts with (re.match finds it, re.fullmatch the whole)
DEFAULT_VERSION = re.compile(r"([0-9]{1,9}(?:\.[0-9]{1,9}){0,5})")


# ── the catalog ──────────────────────────────────────────────────────────────


class AppCpe(NamedTuple):
    """One application the NVD can be asked about: the display name as the Uninstall key writes it, the publisher it must have (None: any), the NVD vendor and product
    (as the CPE writes them, not escaped), a label for the page, and the pattern that cuts the version out of the field (group 1, or all of it).
    """

    name: re.Pattern[str]
    publisher: re.Pattern[str] | None
    vendor: str
    product: str
    label: str
    version: re.Pattern[str]

    @property
    def key(self) -> str:
        return f"{self.vendor}:{self.product}"


def _app(
    label: str,
    name: str,
    publisher: str | None,
    vendor: str,
    product: str,
    version: str | None = None,
) -> AppCpe:
    return AppCpe(
        re.compile(name, re.IGNORECASE),
        re.compile(publisher, re.IGNORECASE) if publisher else None,
        vendor,
        product,
        label,
        re.compile(version) if version else DEFAULT_VERSION,
    )


_VER = r"(?: [0-9][0-9.]*)?"  # the version some installers put in the name
_DECOR = r"(?: \([^()]{1,30}\))?"  # "(x64)", "(64-bit)", "(x64 edition)": what an installer adds in brackets

# The applications the catalog can tell apart with certainty, and the NVD vendor and product of each (checked against the NVD's CPE dictionary, 2026-11-26: every pair
# below is in it, and each has records that name it with a version range). A display name has to match in full. The names are what the Uninstall keys of the installers
# of these programs write; a name an installer writes otherwise is not matched, and the application is listed as not checked, which is the honest answer.
#
# Left out on purpose, so that nobody adds them back without reading why: the products whose NVD records say which track or channel they are for and whose name does not
# (Adobe Acrobat Reader: continuous or classic; Thunderbird and Firefox ESR: the release channel or ESR), the one that the NVD files under several product names (Zoom),
# those whose version in the Uninstall key is not the one the NVD ranges use (Python writes 3.12.7150.0 for 3.12.7) and those whose display name and version this catalog
# has not seen written (Foxit). OpenVPN and AnyDesk write more than a number in the version field, so their entries say which part of it is the version.
APP_CPES: tuple[AppCpe, ...] = (
    _app("7-Zip", rf"7-Zip{_VER}{_DECOR}", None, "7-zip", "7-zip"),
    _app("Notepad++", rf"Notepad\+\+{_DECOR}", None, "notepad-plus-plus", "notepad++"),
    _app(
        "VLC media player", rf"VLC media player{_VER}{_DECOR}", None, "videolan", "vlc_media_player"
    ),
    _app("PuTTY", rf"PuTTY (?:release|version) [0-9][0-9.]*{_DECOR}", None, "putty", "putty"),
    _app("WinSCP", rf"WinSCP{_VER}", None, "winscp", "winscp"),
    _app(
        "FileZilla Client",
        rf"FileZilla(?: Client)?{_VER}",
        None,
        "filezilla-project",
        "filezilla_client",
    ),
    _app(
        "FileZilla Server",
        rf"FileZilla Server{_VER}",
        None,
        "filezilla-project",
        "filezilla_server",
    ),
    _app("Git for Windows", r"Git", r"The Git Development Community", "git-scm", "git"),
    _app(
        "Mozilla Firefox",
        rf"Mozilla Firefox{_VER} \((?:x64|x86|arm64) [A-Za-z]{{2,3}}(?:-[A-Za-z0-9]{{2,8}})*\)",
        None,
        "mozilla",
        "firefox",
    ),
    _app("Google Chrome", r"Google Chrome", None, "google", "chrome"),
    _app("Microsoft Edge", r"Microsoft Edge", None, "microsoft", "edge_chromium"),
    _app("WinRAR", rf"WinRAR{_VER}{_DECOR}", None, "rarlab", "winrar"),
    _app(
        "Wireshark",
        rf"Wireshark{_VER}(?: (?:x64|x86|arm64|64-bit|32-bit))?{_DECOR}",
        None,
        "wireshark",
        "wireshark",
    ),
    _app(
        "Visual Studio Code",
        r"Microsoft Visual Studio Code(?: \((?:System|User)\))?",
        None,
        "microsoft",
        "visual_studio_code",
    ),
    _app("Docker Desktop", r"Docker Desktop", None, "docker", "docker_desktop"),
    # the number after the version is the build (the revision, for VirtualBox): the NVD names the three parts, and a record that lists exact versions would never meet "7.0.14.161095"
    _app(
        "VirtualBox",
        rf"Oracle (?:VM )?VirtualBox{_VER}",
        None,
        "oracle",
        "vm_virtualbox",
        r"([0-9]+\.[0-9]+\.[0-9]+)(?:\.[0-9]+)?",
    ),
    _app("KeePass", rf"KeePass Password Safe{_VER}", None, "keepass", "keepass"),
    _app(
        "LibreOffice",
        rf"LibreOffice{_VER}",
        None,
        "libreoffice",
        "libreoffice",
        r"([0-9]+\.[0-9]+\.[0-9]+)(?:\.[0-9]+)?",
    ),
    _app("GIMP", rf"GIMP{_VER}{_DECOR}", None, "gimp", "gimp"),
    _app("qBittorrent", rf"qBittorrent{_VER}{_DECOR}", None, "qbittorrent", "qbittorrent"),
    _app("VeraCrypt", rf"VeraCrypt{_VER}", None, "idrix", "veracrypt"),
    _app("Nmap", rf"Nmap{_VER}", None, "nmap", "nmap"),
    _app("TeamViewer", r"TeamViewer", None, "teamviewer", "teamviewer"),
    # the installer's own number follows the version ("2.6.12-I001"), and an arch word may follow the name
    _app(
        "OpenVPN",
        r"OpenVPN(?: [0-9][0-9.]*(?:-I[0-9]{3,4})?(?: (?:amd64|x64|x86|arm64))?)?",
        None,
        "openvpn",
        "openvpn",
        r"([0-9]+(?:\.[0-9]+){1,3})(?:-I[0-9]{3,4})?",
    ),
    # some builds write "ad 8.0.8" in the version field
    _app(
        "AnyDesk",
        rf"AnyDesk{_VER}",
        None,
        "anydesk",
        "anydesk",
        r"(?:ad )?([0-9]+(?:\.[0-9]+){1,3})",
    ),
)


# Changes when the catalog does, so that the stored result of a host is worked out again after an upgrade that adds an application or corrects a name.
CATALOG_STAMP = hashlib.sha256(
    "\n".join(
        f"{e.name.pattern}\0{e.publisher.pattern if e.publisher else ''}\0{e.key}\0{e.version.pattern}"
        for e in APP_CPES
    ).encode()
).hexdigest()[:10]


def catalog_entry(name: Any, publisher: Any = "") -> AppCpe | None:
    """The entry of the catalog a row of an application list belongs to, or None (almost every application of a host). The name must match in full; an entry that names a
    publisher needs the row to have one that matches. The first entry that fits is the one: no name of the catalog fits two (a test holds that).
    """
    text, maker = SI.clean_text(name, MAX_NAME), SI.clean_text(publisher, MAX_NAME)
    if not text:
        return None
    for entry in APP_CPES:
        if not entry.name.fullmatch(text):
            continue
        if entry.publisher is not None and not (maker and entry.publisher.fullmatch(maker)):
            continue
        return entry
    return None


# ── versions ─────────────────────────────────────────────────────────────────


def dotted(text: Any) -> str:
    """The text as a version this module compares, or "": whole numbers of at most nine digits between dots (one to six of them), and not all zeros. A version that carries
    a word, a dash or a letter is not read, whatever it means to its vendor."""
    if not isinstance(text, str) or not _DOTTED.fullmatch(text):
        return ""
    return text if any(int(part) for part in text.split(".")) else ""


def installed_version(raw: Any, entry: AppCpe) -> str:
    """The version of an installed application as the NVD's ranges are compared with it, or "" when the field holds none this module can read."""
    text = SI.clean_text(raw, MAX_NAME)
    found = entry.version.fullmatch(text)
    if not found:
        return ""
    return dotted(found.group(1) if found.re.groups else found.group(0))


def _cmp(a: str, b: str) -> int:
    """-1, 0 or 1: the order the software views use (software_inventory.compare_versions), so that 1.2 is 1.2.0 and 10.0.9 is below 10.0.19045."""
    return SI.compare_versions(a, b)


# ── CPE names ────────────────────────────────────────────────────────────────


class Cpe(NamedTuple):
    part: str
    vendor: str
    product: str
    version: str
    update: str
    edition: str
    language: str
    sw_edition: str
    target_sw: str
    target_hw: str
    other: str


def parse_cpe(text: Any) -> Cpe | None:
    """A CPE 2.3 name as its eleven fields, in lower case and without the backslashes that quote a punctuation mark (`notepad\\+\\+` is `notepad++`), or None when it
    is not one."""
    if not isinstance(text, str) or len(text) > 512:
        return None
    parts: list[str] = []
    current: list[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text):
            current.append(text[i + 1])
            i += 2
            continue
        if ch == ":":
            parts.append("".join(current))
            current = []
        else:
            current.append(ch)
        i += 1
    parts.append("".join(current))
    if len(parts) != 13 or parts[0] != "cpe" or parts[1] != "2.3":
        return None
    return Cpe(*[p.lower() for p in parts[2:]])


def cpe_component(text: str) -> str:
    """A vendor or a product as a CPE 2.3 name writes it: every character that is not a letter, a digit, an underscore, a hyphen or a dot gets a backslash."""
    return "".join(c if (c.isascii() and (c.isalnum() or c in "_-.")) else "\\" + c for c in text)


def match_string(entry: AppCpe) -> str:
    """The `virtualMatchString` that asks the NVD for the records of an entry's product."""
    return f"cpe:2.3:a:{cpe_component(entry.vendor)}:{cpe_component(entry.product)}"


# ── an NVD record ────────────────────────────────────────────────────────────

_VERSION_KEYS = (
    "versionStartIncluding",
    "versionStartExcluding",
    "versionEndIncluding",
    "versionEndExcluding",
)
_ANY = ("*", "-")


def _rejected(cve: Mapping[str, Any]) -> bool:
    status = cve.get("vulnStatus")
    if isinstance(status, str) and status.strip().lower() in ("rejected", "reject"):
        return True
    descriptions = cve.get("descriptions")
    if isinstance(descriptions, list):
        for d in descriptions:
            value = d.get("value") if isinstance(d, dict) else None
            if isinstance(value, str) and value.lstrip().upper().startswith("** REJECT **"):
                return True
    return False


def _entries(node: Any) -> list[dict[str, Any]]:
    found = node.get("cpeMatch") if isinstance(node, dict) else None
    return [e for e in found if isinstance(e, dict)] if isinstance(found, list) else []


def _names_product(entry: Mapping[str, Any], vendor: str, product: str) -> Cpe | None:
    """The CPE of an entry that is vulnerable and names the vendor and product, else None."""
    if entry.get("vulnerable") is not True:
        return None
    cpe = parse_cpe(entry.get("criteria"))
    if cpe is None or cpe.part != "a" or cpe.vendor != vendor or cpe.product != product:
        return None
    return cpe


def _platform(node: Any) -> str:
    """What a node says about the system the product runs on, when it lists only operating systems and none of them vulnerable: 'windows' when Windows as a whole is one of
    them, 'windows_release' when a release of Windows is (and Windows as a whole is not), 'other' when none is a Windows. '' when the node is not of that kind.
    """
    entries = _entries(node)
    if (
        not entries
        or node.get("negate") is True
        or (node.get("operator") == "AND" and len(entries) > 1)
    ):
        return ""
    kind = "other"
    for entry in entries:
        cpe = parse_cpe(entry.get("criteria"))
        if cpe is None or cpe.part != "o" or entry.get("vulnerable") is not False:
            return ""
        if cpe.vendor == "microsoft" and cpe.product == "windows":
            kind = "windows"
        elif cpe.vendor == "microsoft" and cpe.product.startswith("windows") and kind == "other":
            kind = "windows_release"
    return kind


def _config_entries(
    config: Any, vendor: str, product: str
) -> list[tuple[dict[str, Any], Cpe, str]]:
    """(entry, its CPE, how) for each vulnerable entry of a configuration that names the product. `how` is 'simple' (it holds by itself), 'conditional' (it holds only
    together with something this module does not read) or 'other_platform' (it holds only on a system that is not Windows).
    """
    nodes = (
        [n for n in config.get("nodes", []) if isinstance(n, dict)]
        if isinstance(config, dict) and isinstance(config.get("nodes"), list)
        else []
    )
    mine = [n for n in nodes if any(_names_product(e, vendor, product) for e in _entries(n))]
    if not mine or not isinstance(config, dict):
        return []
    operator = config.get("operator")
    if config.get("negate") is True:
        base = "conditional"
    elif len(nodes) == 1 or operator == "OR":
        base = "simple"
    elif operator == "AND" and len(mine) == 1:
        kinds = [_platform(n) for n in nodes if n is not mine[0]]
        if "other" in kinds:
            base = "other_platform"  # every node of an AND has to hold, and a host of Windows is not on a system that is listed without it
        elif "" in kinds or "windows_release" in kinds:
            base = "conditional"  # a release of Windows, or something else the product must be combined with: not read
        else:
            base = "simple"
    else:
        base = "conditional"
    found = []
    for node in mine:
        how = base
        if how == "simple" and (
            node.get("negate") is True
            or (node.get("operator") == "AND" and len(_entries(node)) > 1)
        ):
            how = "conditional"
        for entry in _entries(node):
            cpe = _names_product(entry, vendor, product)
            if cpe is not None:
                found.append((entry, cpe, how))
    return found


def _fields_say(cpe: Cpe) -> str:
    """'applies', 'other_platform' or 'conditional' for what a CPE says beyond its vendor, product and version."""
    if cpe.target_sw not in (*_ANY, "windows"):
        return "other_platform"
    if any(
        value not in _ANY
        for value in (
            cpe.update,
            cpe.edition,
            cpe.language,
            cpe.sw_edition,
            cpe.target_hw,
            cpe.other,
        )
    ):
        return "conditional"
    return "applies"


def _version_part(entry: Mapping[str, Any], cpe: Cpe, installed: str) -> tuple[str, str]:
    """('match', the version that fixes it or ""), ('no', ""), ('unversioned', "") or ('unreadable', "") for the version an entry names, a range or one version."""
    bounds = {k: entry[k] for k in _VERSION_KEYS if entry.get(k) is not None}
    if bounds:
        if (
            cpe.version != "*"
            or ("versionStartIncluding" in bounds and "versionStartExcluding" in bounds)
            or ("versionEndIncluding" in bounds and "versionEndExcluding" in bounds)
        ):
            return (
                "unreadable",
                "",
            )  # a range goes with the wildcard version, and has one bound of each end at most
        unread = False
        for key, value in bounds.items():
            number = dotted(value)
            if not number:
                unread = True  # not read, but another bound may still settle it: a version outside one bound is outside the range
                continue
            order = _cmp(installed, number)
            if (key == "versionStartIncluding" and order < 0) or (
                key == "versionStartExcluding" and order <= 0
            ):
                return "no", ""
            if (key == "versionEndIncluding" and order > 0) or (
                key == "versionEndExcluding" and order >= 0
            ):
                return "no", ""
        if unread:
            return "unreadable", ""
        return "match", dotted(bounds.get("versionEndExcluding"))
    if cpe.version in _ANY:
        return "unversioned", ""
    number = dotted(cpe.version)
    if number:
        return ("match", "") if _cmp(installed, number) == 0 else ("no", "")
    # A version that is not a dotted number ("0.53b", "3.5.5_beta") is a release of its own, and the installed version is a dotted number: they are the same release only
    # when the number they start with is the same, which is the one case this module cannot settle
    lead = _LEAD.match(cpe.version)
    if lead and dotted(lead.group(0)) and _cmp(installed, lead.group(0)) != 0:
        return "no", ""
    return "unreadable", ""


class Result(NamedTuple):
    state: str  # 'match', 'no' or 'left_out'
    why: str  # for 'left_out': one of LEFT_OUT
    fixed_in: str  # for 'match': the version that fixes it, when every entry that matched says one


_LEFT_RANK = {"conditional": 3, "unversioned": 2, "unreadable": 1}


def match_cve(cve: Any, vendor: str, product: str, installed: str) -> Result:
    """Whether an NVD record (as the API sends it, or reduced by `reduce_cve`) applies to the installed version of a product. `installed` is what `installed_version`
    answered: a version that is not a dotted number is not matched against anything."""
    if not isinstance(cve, dict) or _rejected(cve) or not dotted(installed):
        return Result("no", "", "")
    configurations = cve.get("configurations")
    if not isinstance(configurations, list):
        return Result("no", "", "")
    fixes: list[str] = []
    matched = False
    left = ""
    for config in configurations:
        for entry, cpe, how in _config_entries(config, vendor, product):
            fields = _fields_say(cpe)
            if how == "other_platform" or fields == "other_platform":
                continue
            state, fixed = _version_part(entry, cpe, installed)
            if state == "no":
                continue
            if state == "match" and how == "simple" and fields == "applies":
                matched = True
                fixes.append(fixed)
                continue
            why = "conditional" if state == "match" else state
            if _LEFT_RANK[why] > _LEFT_RANK.get(left, 0):
                left = why
    if matched:
        fixed_in = ""
        if all(fixes):
            fixed_in = fixes[0]
            for other in fixes[1:]:
                if _cmp(other, fixed_in) > 0:
                    fixed_in = other
        return Result("match", "", fixed_in)
    return Result("left_out", left, "") if left else Result("no", "", "")


_V3_KEYS = ("cvssMetricV31", "cvssMetricV30")
_V3_SEVERITIES = ("critical", "high", "medium", "low")


def _severity_source(cve: Mapping[str, Any]) -> tuple[str, str, str]:
    """(metric key, type, severity in lower case) of the CVSS v3.x score the severity is read from: 3.1 before 3.0, and NVD's own ("Primary") before another source's."""
    metrics = cve.get("metrics")
    if isinstance(metrics, dict):
        for key in _V3_KEYS:
            rows = metrics.get(key)
            if not isinstance(rows, list):
                continue
            ordered = sorted(
                (r for r in rows if isinstance(r, dict)),
                key=lambda r: 0 if r.get("type") == "Primary" else 1,
            )
            for row in ordered:
                data = row.get("cvssData")
                severity = (
                    str(data.get("baseSeverity") or "").lower() if isinstance(data, dict) else ""
                )
                if severity in _V3_SEVERITIES:
                    return key, str(row.get("type") or "Secondary"), severity
    return "", "", "unknown"


def severity_of(cve: Any) -> str:
    """The CVSS v3.x base severity of a record in lower case, or 'unknown' when it has none (a record NVD has not scored, or scored only with CVSS 2 or 4)."""
    return _severity_source(cve)[2] if isinstance(cve, dict) else "unknown"


def cve_id(cve: Any) -> str:
    """The id of a record, or "" when it is not a CVE id (a page links to it, so it is checked here once)."""
    value = cve.get("id") if isinstance(cve, dict) else None
    return value if isinstance(value, str) and _CVE_ID.fullmatch(value) else ""


def _slim_config(config: Mapping[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    if config.get("operator") in ("AND", "OR"):
        out["operator"] = config["operator"]
    if config.get("negate") is True:
        out["negate"] = True
    nodes = []
    for node in config.get("nodes", []):
        if not isinstance(node, dict):
            continue
        slim: dict[str, Any] = {}
        if node.get("operator") in ("AND", "OR"):
            slim["operator"] = node["operator"]
        if node.get("negate") is True:
            slim["negate"] = True
        slim["cpeMatch"] = [
            {k: v for k, v in e.items() if k in ("vulnerable", "criteria", *_VERSION_KEYS)}
            for e in _entries(node)
        ]
        nodes.append(slim)
    out["nodes"] = nodes
    return out


def reduce_cve(cve: Any, vendor: str, product: str) -> dict[str, Any] | None:
    """What the cache keeps of an NVD record for one product, in the shape the API sends it, or None when the record is of no use: it is not a CVE, it is rejected, or no
    configuration of it names the product as vulnerable. Only the configurations that name the product are kept, with the fields `match_cve` reads and the score the
    severity comes from."""
    ident = cve_id(cve)
    if not ident or _rejected(cve):
        return None
    configurations = cve.get("configurations")
    kept = (
        [_slim_config(c) for c in configurations if _config_entries(c, vendor, product)]
        if isinstance(configurations, list)
        else []
    )
    if not kept:
        return None
    out: dict[str, Any] = {"id": ident, "configurations": kept}
    status = cve.get("vulnStatus")
    if isinstance(status, str):
        out["vulnStatus"] = status[:40]
    key, kind, severity = _severity_source(cve)
    if key:
        out["metrics"] = {key: [{"type": kind, "cvssData": {"baseSeverity": severity.upper()}}]}
    return out


# ── a host ───────────────────────────────────────────────────────────────────


def feed_usable(feed: Any) -> TypeGuard[dict[str, Any]]:
    """Whether the cache holds an answer of the NVD for a product that a host can be checked against: one that was fetched, and that said the product has records. An
    answer of zero records is not read as "nothing is wrong": a vendor and product that no record names is what a wrong entry gets.
    """
    if not isinstance(feed, dict) or not isinstance(feed.get("cves"), list):
        return False
    stamp, total = feed.get("fetched_at"), feed.get("total")
    return all(isinstance(v, int) and not isinstance(v, bool) and v > 0 for v in (stamp, total))


def _count(value: Any) -> int:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else 0


def _id_order(ident: str) -> tuple[int, int]:
    year, _, number = ident[4:].partition("-")
    return -int(year or 0), -int(number or 0)


def _severity_rank(severity: str) -> int:
    return SEVERITIES.index(severity) if severity in SEVERITIES else len(SEVERITIES)


Memo = dict[tuple[str, str], tuple[list[tuple[str, str, str]], dict[str, int]]]


def _check(
    feed: Mapping[str, Any], entry: AppCpe, version: str, memo: Memo
) -> tuple[list[tuple[str, str, str]], dict[str, int]]:
    """([(id, severity, fixed_in), ...], {why: n}) of one product's cached records for one installed version. The answer is kept in `memo` for the next host that runs the
    same version of the same product."""
    key = (entry.key, version)
    if key in memo:
        return memo[key]
    found: list[tuple[str, str, str]] = []
    left = dict.fromkeys(LEFT_OUT, 0)
    for cve in feed["cves"]:
        result = match_cve(cve, entry.vendor, entry.product, version)
        if result.state == "match":
            found.append((cve_id(cve), severity_of(cve), result.fixed_in))
        elif result.state == "left_out":
            left[result.why] += 1
    memo[key] = (found, left)
    return found, left


def evaluate_host(
    packages: Any, feeds: Mapping[str, Any], memo: Memo | None = None
) -> dict[str, Any]:
    """What can be said about the applications of one host's list.

    `packages` is the list as it is stored (rows of a name, a version, a publisher and more), `feeds` the cache by the key of a product (`vendor:product`). `memo` may be
    handed on between hosts of one run, while `feeds` does not change.

    Returns {listed, checked, not_checked, reasons, apps, findings, findings_total, counts, left_out, products}. A row with a name is listed. It is checked when it matches
    an entry of the catalog, has a version this module reads and the cache holds a usable answer for its product (`feed_usable`); otherwise it is not checked, for the first
    of `no_catalog`, `no_version` and `no_feed` that applies. `apps` lists the rows that have an entry, checked or not, `findings` the CVEs of the checked ones (newest and
    most serious first, at most MAX_FINDINGS), and `left_out` counts the records that name an installed application and were not matched (LEFT_OUT).
    """
    memo = {} if memo is None else memo
    rows = packages if isinstance(packages, list) else []
    listed = 0
    reasons = dict.fromkeys(REASONS, 0)
    apps: list[dict[str, Any]] = []
    found: dict[tuple[str, str, str], dict[str, Any]] = {}
    left_out = dict.fromkeys(LEFT_OUT, 0)
    products: set[str] = set()
    checked = 0
    for row in rows:
        if not isinstance(row, dict):
            continue
        name = SI.clean_text(row.get("name"), MAX_NAME)
        if not name:
            continue
        listed += 1
        entry = catalog_entry(name, row.get("publisher"))
        if entry is None:
            reasons["no_catalog"] += 1
            continue
        products.add(entry.key)
        shown = SI.clean_text(
            row.get("version"), 64
        )  # what the host wrote, which is what the page shows
        app: dict[str, Any] = {
            "name": name,
            "label": entry.label,
            "state": "checked",
            "version": shown,
            "cves": 0,
            "left_out": 0,
        }
        version = installed_version(row.get("version"), entry)
        feed = feeds.get(entry.key)
        if not version:
            app["state"] = "no_version"
            reasons["no_version"] += 1
        elif not feed_usable(feed):
            app["state"] = "no_feed"
            reasons["no_feed"] += 1
        else:
            checked += 1
            app["feed_at"] = feed["fetched_at"]
            if feed.get("error"):
                app["feed_error"] = True
            hits, left = _check(feed, entry, version, memo)
            for ident, severity, fixed in hits:
                found.setdefault(
                    (ident, name, shown),
                    {
                        "id": ident,
                        "sev": severity,
                        "app": name,
                        "version": shown,
                        "fixed_in": fixed,
                    },
                )
            app["cves"] = len(hits)
            app["left_out"] = sum(left.values())
            for why, n in left.items():
                left_out[why] += n
        if len(apps) < MAX_APPS:
            apps.append(app)
    findings = sorted(
        found.values(), key=lambda f: (_severity_rank(f["sev"]), _id_order(f["id"]), f["app"])
    )
    counts = dict.fromkeys(SEVERITIES, 0)
    for f in findings:
        counts[f["sev"]] += 1
    return {
        "listed": listed,
        "checked": checked,
        "not_checked": sum(reasons.values()),
        "reasons": {r: n for r, n in reasons.items() if n},
        "apps": apps,
        "findings": findings[:MAX_FINDINGS],
        "findings_total": len(findings),
        "counts": counts,
        "left_out": left_out,
        "products": sorted(products),
    }


# ── the NVD's answer, and what a page is given ───────────────────────────────


def parse_page(raw: bytes) -> tuple[int, list[dict[str, Any]]]:
    """(totalResults, the records) of one page of the NVD's answer. Raises ValueError for anything else: not JSON, not a map, no count, no list of records. A record that is
    not a map is left out."""
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise ValueError("the answer is not JSON") from e
    if not isinstance(doc, dict):
        raise ValueError("the answer is not an NVD answer")
    total, items = doc.get("totalResults"), doc.get("vulnerabilities")
    if (
        isinstance(total, bool)
        or not isinstance(total, int)
        or total < 0
        or not isinstance(items, list)
    ):
        raise ValueError("the answer is not an NVD answer")
    return total, [
        v["cve"] for v in items if isinstance(v, dict) and isinstance(v.get("cve"), dict)
    ]


def _text(value: Any, limit: int) -> str:
    return SI.clean_text(value, limit) if isinstance(value, str) else ""


def _time(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) and value > 0 else None


def _map(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def view_result(rec: Any, with_apps: bool = True) -> dict[str, Any] | None:
    """A stored result of a host as a page or a tool gets it, every field of the right kind and no other, or None when there is none or it is not a map. Counts are whole
    numbers, a state or a severity that is not one of ours is left out, an id that is not a CVE id is left out, and `checked` and `not_checked` add up to `listed`. The list
    of all hosts does not show applications, so it asks for none (`with_apps=False`) and does not read the eighty of each host.
    """
    if not isinstance(rec, dict) or _time(rec.get("at")) is None:
        return None  # a result carries the time it was worked out: a row without one was not written by the sweep
    reasons = {r: _count(_map(rec.get("reasons")).get(r)) for r in REASONS}
    reasons = {r: n for r, n in reasons.items() if n}
    checked = _count(rec.get("checked"))
    not_checked = sum(reasons.values())
    apps: list[dict[str, Any]] = []
    for a in _list(rec.get("apps")) if with_apps else []:
        if len(apps) >= MAX_APPS:
            break
        if not isinstance(a, dict) or not _text(a.get("name"), MAX_NAME):
            continue
        state = a.get("state")
        apps.append(
            {
                "name": _text(a.get("name"), MAX_NAME),
                "label": _text(a.get("label"), 60),
                "state": state if state in ("checked", "no_version", "no_feed") else "no_feed",
                "version": _text(a.get("version"), 64),
                "cves": _count(a.get("cves")),
                "left_out": _count(a.get("left_out")),
                "feed_at": _time(a.get("feed_at")),
                "feed_error": a.get("feed_error") is True,
            }
        )
    findings: list[dict[str, Any]] = []
    for f in _list(rec.get("findings")):
        if len(findings) >= MAX_FINDINGS:
            break
        if (
            not isinstance(f, dict)
            or not isinstance(f.get("id"), str)
            or not _CVE_ID.fullmatch(f["id"])
        ):
            continue
        sev = f.get("sev")
        findings.append(
            {
                "id": f["id"],
                "sev": sev if sev in SEVERITIES else "unknown",
                "app": _text(f.get("app"), MAX_NAME),
                "version": _text(f.get("version"), 64),
                "fixed_in": dotted(f.get("fixed_in")),
            }
        )
    counts_in = _map(rec.get("counts"))
    left_in = _map(rec.get("left_out"))
    return {
        "at": _time(rec.get("at")),
        "feed_at": _time(rec.get("feed_at")),
        "name": _text(rec.get("name"), 120),
        "cut": rec.get("cut") is True,
        "listed": max(_count(rec.get("listed")), checked + not_checked),
        "checked": checked,
        "not_checked": not_checked,
        "reasons": reasons,
        "apps": apps,
        "findings": findings,
        "findings_total": max(_count(rec.get("findings_total")), len(findings)),
        "counts": {s: _count(counts_in.get(s)) for s in SEVERITIES},
        "left_out": {w: _count(left_in.get(w)) for w in LEFT_OUT},
    }


MAX_HOST_ROWS = 1000  # hosts the list of all hosts holds


def summary(rec: Any) -> str | None:
    """The result of a host as one text for fleet knowledge (the corpus the assistant answers from): how many of its programs were checked against the NVD and the CVEs found, worst
    first, as information only (no alert, no score). The names are those the host listed for its programs and CVE ids; nothing of a path or an account. None when the host has no result.
    """
    r = view_result(rec, with_apps=False)
    if r is None:
        return None
    head = (
        "%d of %d programs checked against the NVD (information only: no alert and no score come from it)"
        % (r["checked"], r["listed"])
    )
    found = sorted(r["findings"], key=lambda f: (_severity_rank(f["sev"]), f["id"]))
    if not found:
        return head + ", no CVE found."
    shown = [
        "%s (%s) in %s%s%s"
        % (
            f["id"],
            f["sev"],
            f["app"] or "a program",
            (" " + f["version"]) if f["version"] else "",
            (", fixed in " + f["fixed_in"]) if f["fixed_in"] else "",
        )
        for f in found[:8]
    ]
    more = len(found) - len(shown)
    return "%s, %d CVE%s found: %s%s." % (
        head,
        len(found),
        "" if len(found) == 1 else "s",
        "; ".join(shown),
        (" (and %d more)" % more) if more > 0 else "",
    )


def fleet_view(devices: Mapping[str, Any], results: Mapping[str, Any], cap: int) -> dict[str, Any]:
    """The list of all hosts a caller can see, from the results stored for them: `devices` is the set the caller may see (already confined by role scope and tenant, and
    without the decommissioned), `results` the stored results by host. A host with no result is not in the list. `hosts` has one row for each (the most serious first, at
    most MAX_HOST_ROWS), `findings` the findings of all of them, the most serious first, at most `cap`; the totals are of all of them.
    """
    rows: list[dict[str, Any]] = []
    streams: list[list[tuple[tuple[int, tuple[int, int], str, str], dict[str, Any]]]] = []
    counts = dict.fromkeys(SEVERITIES, 0)
    reasons = dict.fromkeys(REASONS, 0)
    coverage = {"listed": 0, "checked": 0, "not_checked": 0}
    total = 0
    for dev_id in sorted(devices):
        dev = devices[dev_id]
        res = view_result(results.get(dev_id), with_apps=False)
        if res is None or not isinstance(dev, dict):
            continue
        name = _text(dev.get("name"), 120) or dev_id
        rows.append(
            {
                "device_id": dev_id,
                "name": name,
                "group": _text(dev.get("group"), 60),
                "at": res["at"],
                "listed": res["listed"],
                "checked": res["checked"],
                "not_checked": res["not_checked"],
                "reasons": res["reasons"],
                "findings_total": res["findings_total"],
                "counts": res["counts"],
                "left_out": sum(res["left_out"].values()),
                "cut": res["cut"],
            }
        )
        for s in SEVERITIES:
            counts[s] += res["counts"][s]
        total += res["findings_total"]
        for key in coverage:
            coverage[key] += res[key]
        for r, n in res["reasons"].items():
            reasons[r] += n
        streams.append(
            sorted(
                (
                    (
                        (_severity_rank(f["sev"]), _id_order(f["id"]), name, f["app"]),
                        {"device_id": dev_id, "host": name, **f},
                    )
                    for f in res["findings"]
                ),
                key=lambda pair: pair[0],
            )
        )
    rows.sort(
        key=lambda r: (
            -r["counts"]["critical"],
            -r["counts"]["high"],
            -r["findings_total"],
            r["name"].lower(),
            r["device_id"],
        )
    )
    merged = heapq.merge(*streams, key=lambda pair: pair[0])
    findings = [row for _key, row in itertools.islice(merged, max(cap, 0))]
    return {
        "hosts": rows[:MAX_HOST_ROWS],
        "hosts_total": len(rows),
        "findings": findings,
        "findings_total": total,
        "counts": counts,
        "coverage": {**coverage, "reasons": {r: n for r, n in reasons.items() if n}},
    }
