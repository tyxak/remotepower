"""RemotePower — CVE matching for the Windows applications a host reports: the NVD download, the sweep and the two routes (8.0.2)

A bound-module carve-out following the tls_ct_handlers / dmarc_handlers /
rack_ipam_handlers pattern:

  - api.py execs a PRIVATE instance and binds its own ``globals()`` here, so
    every api service is reached as ``A.<name>`` — a DYNAMIC attribute lookup,
    which keeps the test suite's monkeypatching of api.respond / api.save / …
    working, and resolves identically under the CGI (__main__) and
    imported-module (wsgi.py/scheduler.py) models.
  - api.py then from-imports every public + private name back into its own
    globals, so the route tables, main()'s _safe() cadence and scheduler.py's
    CADENCE tuple keep resolving the names unchanged.
  - Calls BETWEEN these functions ALSO go through ``A.`` so a test that patches
    one of them is seen by its caller.

Constants stay in api.py and are read here through A. What a match is, and what the catalog of applications holds, is pure logic in a sibling module (`winapp_cve`).

What this module does. Every EVERY_S seconds the sweep claims the slot, and a detached process does three things. It reads the application lists of the Windows hosts and works
out which products of the catalog they hold (with a version that can be read). It downloads what the NVD says about each of those products, at most once a day each, one request
at a time with a pause between them (the public limit is 5 requests in 30 seconds), through the SSRF-safe opener, with a timeout on every connection, a deadline and a limit on
the size of every answer. A product whose download fails keeps the answer it had and says when it failed and why, and the run stops there, so that an NVD that is down is asked
once and not once for every product. Last, it works out the result of every host whose list or whose products' answers changed, and stores it. Nothing is sent about a host:
the request names the vendor and product of the catalog and nothing else.

The result is for the page and the API only. It raises no alert and puts nothing in the inbox.
"""

import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

import software_inventory as SI
import winapp_cve as W


class _ApiNamespace:
    __slots__ = ("_g",)

    def __init__(self, g):
        self._g = g

    def __getattr__(self, name):
        try:
            return self._g[name]
        except KeyError:
            raise AttributeError(f"api namespace has no {name!r}") from None


A = None


def bind(api_globals):
    """Called once by api.py right after importing this module, with
    api's ``globals()``."""
    global A
    A = _ApiNamespace(api_globals)


EVERY_S = 3600  # seconds between two looks of the sweep at the hosts and at the downloads that are due
REFRESH_S = 86400  # the answer for one product is downloaded at most once in this time
RETRY_S = 6 * 3600  # a product whose last download failed is tried again after this time
REQUEST_GAP_S = 6.5  # between two requests to the NVD: 5 requests in a rolling 30 seconds is the limit without a key
PAGE_SIZE = 500  # records asked for in one request
MAX_PAGES = 40  # requests for one product: 20,000 records, which is more than any product of the catalog has (Chrome has 7,900)
FETCH_TIMEOUT_S = 20  # for each step of a connection
FETCH_DEADLINE_S = 120  # for the whole of one answer, so that a server that sends a byte at a time cannot hold the run
MAX_ANSWER_BYTES = 16_000_000  # one answer; a larger one fails
MAX_CACHE_BYTES = 12_000_000  # what is kept of one product, as JSON (Chrome is 5.5 MB of it); more fails
RUN_BUDGET_S = 1500  # one run stops starting new products after this long; the next run does the rest
FLEET_FINDINGS = 500  # findings the list of all hosts holds; `findings_total` says how many there are
FEED_ERROR_CHARS = 160

_URL_IN_TEXT = re.compile(r"[a-z][a-z0-9+.-]*://[^\s)\]>'\"]+", re.I)
_IP_IN_TEXT = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b|(?<![0-9A-Za-z])[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?![0-9A-Za-z])")


# ── the download ─────────────────────────────────────────────────────────────


def page_url(entry, start):
    """The address of one page of the NVD's records for the product of an entry: only the vendor and the product are asked."""
    query = urllib.parse.urlencode({"virtualMatchString": W.match_string(entry), "resultsPerPage": PAGE_SIZE, "startIndex": start})
    return f"{W.NVD_API}?{query}&noRejected"


def _fetch(url, clock=time.monotonic):
    """The bytes of one answer, at most MAX_ANSWER_BYTES, through the opener that checks the address each connection really reaches. No redirect is followed: the
    address is the same every time. The read is made in blocks against a deadline: a timeout counts the wait for one block, so a server that sends a byte every few seconds
    would otherwise hold the read for as long as it liked."""
    parts = urllib.parse.urlsplit(url)
    if A._url_targets_local_or_meta(parts, allow_loopback=False):
        raise ValueError("this address is a loopback, link-local or unspecified address, which the NVD is not read from")
    opener = A._ssrf_safe_opener(allow_loopback=False, ssl_ctx=A._get_ssl_context(), no_redirect=True, enforce_ip=True)
    req = urllib.request.Request(url, headers={"User-Agent": f"RemotePower/{A.SERVER_VERSION}", "Accept": "application/json"})
    deadline = clock() + FETCH_DEADLINE_S
    chunks, size = [], 0
    with opener.open(req, timeout=FETCH_TIMEOUT_S) as resp:
        read = getattr(resp, "read1", None) or resp.read
        while True:
            block = read(65536)
            if not block:
                break
            size += len(block)
            if size > MAX_ANSWER_BYTES:
                raise ValueError(f"the answer is larger than {MAX_ANSWER_BYTES // 1_000_000} MB")
            if clock() > deadline:
                raise TimeoutError("the answer took too long to arrive")
            chunks.append(block)
    return b"".join(chunks)


def _why(e):
    """A short sentence for a failed download, as the page shows it: no address in it, no markup, at most FEED_ERROR_CHARS characters."""
    if isinstance(e, urllib.error.HTTPError):
        text = f"the NVD answered HTTP {e.code}"
    elif isinstance(e, urllib.error.URLError):
        text = f"could not connect ({e.reason})"
    elif isinstance(e, (TimeoutError, OSError)) and "timed out" in str(e).lower():
        text = "the NVD did not answer in time"
    elif isinstance(e, (ValueError, TimeoutError, OSError)):
        text = str(e) or type(e).__name__
    else:
        text = type(e).__name__
    text = _IP_IN_TEXT.sub("an address", _URL_IN_TEXT.sub("an address", SI.clean_text(text, FEED_ERROR_CHARS * 2)))
    return SI.clean_text(text, FEED_ERROR_CHARS) or "failed"


class Pacer:
    """Keeps the pause between two requests: `wait()` returns when REQUEST_GAP_S seconds have gone by since the one before. The clock and the sleep are handed in, so a test
    runs without waiting."""

    def __init__(self, gap=REQUEST_GAP_S, clock=time.monotonic, sleep=time.sleep):
        self.gap, self.clock, self.sleep, self.last = gap, clock, sleep, None

    def wait(self):
        if self.last is not None:
            remaining = self.gap - (self.clock() - self.last)
            if remaining > 0:
                self.sleep(remaining)
        self.last = self.clock()


class NoRecords(ValueError):
    """The NVD answered, and has no record of use for the product: a vendor and product that no CVE names is what a wrong entry of the catalog gets, and an answer that holds
    nothing must not read as "checked, and clean". It is kept as a failed download, and it does not stop the run, because the NVD is not what is wrong."""


def fetch_product(entry, fetch, pacer):
    """{'total', 'cves'}: what the NVD holds for the product of an entry, every page of it, with each record reduced to what the matching reads. Raises when the answer is not
    complete (more than MAX_PAGES pages, a page that ends early, a cache larger than MAX_CACHE_BYTES), so that a part of a product is never kept as if it were all, and
    NoRecords when no record of it is of use."""
    kept, seen, start, total = [], set(), 0, 0
    for _page in range(MAX_PAGES):
        pacer.wait()
        total, items = W.parse_page(fetch(page_url(entry, start)))
        for cve in items:
            record = W.reduce_cve(cve, entry.vendor, entry.product)
            if record is not None and record["id"] not in seen:
                seen.add(record["id"])
                kept.append(record)
        start += len(items)
        if not items or start >= total:
            break
    else:
        raise ValueError(f"the NVD lists more than {MAX_PAGES * PAGE_SIZE:,} records for one product")
    if start < total:
        raise ValueError("the answer ended before its last record")
    if not kept:
        raise NoRecords("the NVD has no record of use for a product of the catalog")
    if len(json.dumps(kept, separators=(",", ":"))) > MAX_CACHE_BYTES:
        raise ValueError(f"the records of one product are larger than {MAX_CACHE_BYTES // 1_000_000} MB")
    return {"total": total, "cves": kept}


# ── the stores ───────────────────────────────────────────────────────────────


def _dict(value):
    return value if isinstance(value, dict) else {}


def _num(v):
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _read(path):
    """A store as it is now, read-only (the shared object: nothing here changes it), or {} when it was never written."""
    return _dict(A._load_ro(path) if A.backend_exists(path) else {})


def windows_lists():
    """{device id: {'name', 'packages', 'basis'}} for the hosts that have a list of Windows applications. Only a host that holds a list that nothing is matched against (the
    mark `pkg_account` that its list leaves on the host) or says it runs Windows is looked up in the package store, so an installation of Linux hosts does not read that
    store at all. `basis` names the list: its hash, else the time it was collected."""
    devices = _dict(A._load_ro(A.DEVICES_FILE))
    ids = [i for i, d in devices.items() if isinstance(d, dict) and not d.get("decommissioned") and (d.get("pkg_account") or A._device_os_family(d) == "windows")]
    if not ids:
        return {}
    store = _dict(A._load_ro(A.PACKAGES_FILE))
    found = {}
    for dev_id in ids:
        rec = store.get(dev_id)
        if not isinstance(rec, dict) or SI.manager_of(rec.get("pkg_manager")) != "windows" or not isinstance(rec.get("packages"), list):
            continue
        basis = rec.get("hash") if isinstance(rec.get("hash"), str) else f"t{_num(rec.get('collected_at')) or 0}"
        found[dev_id] = {"name": str(devices[dev_id].get("name") or dev_id), "packages": rec["packages"], "basis": basis, "cut": rec.get("cut") is True}
    return found


def wanted_products(lists):
    """{key: entry} of the catalog products that some host holds with a version that can be read: what is worth asking the NVD about."""
    found = {}
    for lst in lists.values():
        for row in lst["packages"]:
            entry = W.catalog_entry(row.get("name"), row.get("publisher")) if isinstance(row, dict) else None
            if entry is not None and entry.key not in found and W.installed_version(row.get("version"), entry):
                found[entry.key] = entry
    return found


def due_products(wanted, cache, now):
    """The entries to download now, those never downloaded first and then the oldest answer first. One is due when it has no answer, or its answer is older than REFRESH_S;
    one whose last try failed waits RETRY_S from that try, however old its answer is."""
    due = []
    for key, entry in wanted.items():
        rec = _dict(cache.get(key))
        fetched, tried = _num(rec.get("fetched_at")) or 0, _num(rec.get("tried_at")) or 0
        if rec.get("error") and tried and now - tried < RETRY_S:
            continue
        if fetched and now - fetched < REFRESH_S:
            continue
        due.append((fetched, key, entry))
    due.sort(key=lambda t: (t[0], t[1]))
    return [e for _f, _k, e in due]


def _store_answer(entry, got, now):
    with A._LockedUpdate(A.WINAPP_CVE_CACHE_FILE) as cache:
        cache[entry.key] = {
            "vendor": entry.vendor,
            "product": entry.product,
            "fetched_at": now,
            "tried_at": now,
            "error": "",
            "total": got["total"],
            "cves": got["cves"],
        }


def _store_failure(entry, why, now):
    """A failed download leaves the answer the product had: only the time of the try and the reason are written."""
    with A._LockedUpdate(A.WINAPP_CVE_CACHE_FILE) as cache:
        rec = cache.get(entry.key)
        rec = rec if isinstance(rec, dict) else {"vendor": entry.vendor, "product": entry.product, "cves": []}
        rec["tried_at"] = now
        rec["error"] = why
        cache[entry.key] = rec


def _feed_token(feed):
    """What a host's stored result depends on in one product's answer: when it was downloaded, and whether the last try failed since."""
    if not W.feed_usable(feed):
        return "0"
    return f"{feed['fetched_at']}{'!' if feed.get('error') else ''}"


def _stamp(lst, cache):
    """What the stored result of a host was worked out from: the list (its hash), the version of the server and of the catalog, and for each catalog product the host has,
    the state of its answer. A result with this stamp is still what the host would get now."""
    keys = sorted({e.key for e in (W.catalog_entry(r.get("name"), r.get("publisher")) for r in lst["packages"] if isinstance(r, dict)) if e is not None})
    return "|".join([lst["basis"], A.SERVER_VERSION, W.CATALOG_STAMP, ",".join(f"{k}@{_feed_token(cache.get(k))}" for k in keys)])


def recompute(lists, cache, now):
    """Work out the result of every host whose list or whose products' answers changed since its stored result, and store them; drop the results of hosts that have no
    Windows list now. The work is done outside the lock of the store: only the write takes it, and only when something changed. Returns how many results were written."""
    stored = _dict(_read(A.WINAPP_CVES_FILE).get("hosts"))
    memo = {}
    fresh = {}
    for dev_id, lst in lists.items():
        stamp = _stamp(lst, cache)
        prev = stored.get(dev_id)
        if isinstance(prev, dict) and prev.get("stamp") == stamp:
            continue
        res = W.evaluate_host(lst["packages"], cache, memo)
        res["at"], res["stamp"], res["cut"] = now, stamp, lst["cut"]
        res["name"] = lst["name"][:120]
        res["feed_at"] = max([_num(_dict(cache.get(k)).get("fetched_at")) or 0 for k in res["products"]] or [0])
        fresh[dev_id] = res
    gone = [k for k in stored if k not in lists]
    if fresh or gone:
        with A._LockedUpdate(A.WINAPP_CVES_FILE) as doc:
            hosts = doc.get("hosts")
            if not isinstance(hosts, dict):
                hosts = doc["hosts"] = {}
            for k in gone:
                hosts.pop(k, None)
            hosts.update(fresh)
    return len(fresh)


def _write_feed(now, wanted, cache, fetched, error):
    """The state of the download the page shows: when the sweep last ran, when a download last worked, and what the last failure said."""
    with A._LockedUpdate(A.WINAPP_CVES_FILE) as doc:
        feed = doc.get("feed")
        feed = feed if isinstance(feed, dict) else {}
        feed["last_run"] = now
        if fetched:
            feed["last_ok"] = now
        if error:
            feed["last_error"] = error
            feed["last_error_at"] = now
        elif fetched or not feed.get("last_error"):
            feed["last_error"] = ""
        feed["wanted"] = len(wanted)
        feed["cached"] = sum(1 for k in wanted if W.feed_usable(cache.get(k)))
        doc["feed"] = feed


def poll_once(now=None, fetch=None, pacer=None):
    """One run of the sweep: download what is due, then work out the results. Returns what happened (hosts, products wanted, fetched, failed, results written, the error).

    The downloads come first and the lists are read once, before them: a list that arrives while a download runs is looked at by the next run. A failure ends the
    downloads of the run and is written to the product that failed."""
    now = int(now if now is not None else time.time())
    fetch = fetch or _fetch
    pacer = pacer or Pacer()
    lists = windows_lists()
    wanted = wanted_products(lists)
    cache = _read(A.WINAPP_CVE_CACHE_FILE)
    summary = {"hosts": len(lists), "wanted": len(wanted), "fetched": 0, "failed": 0, "results": 0, "error": ""}
    started = time.monotonic()
    for entry in due_products(wanted, cache, now):
        if time.monotonic() - started > RUN_BUDGET_S:
            break
        try:
            got = fetch_product(entry, fetch, pacer)
        except Exception as e:
            why = _why(e)
            if isinstance(e, urllib.error.HTTPError):
                e.close()  # the error is also the open response, and nothing reads it
            try:
                _store_failure(entry, why, now)
            except Exception as ex:
                sys.stderr.write(f"[remotepower] winapp cve: the failure of {entry.key} could not be kept: {type(ex).__name__}\n")
            summary["failed"] += 1
            summary["error"] = why
            if isinstance(e, NoRecords):
                continue  # the NVD answered: the next product may be fine
            break
        _store_answer(entry, got, now)
        summary["fetched"] += 1
    if summary["fetched"] or summary["failed"]:
        A._invalidate_load_cache(A.WINAPP_CVE_CACHE_FILE)
        cache = _read(A.WINAPP_CVE_CACHE_FILE)
    summary["results"] = recompute(lists, cache, now)
    if lists or _dict(_read(A.WINAPP_CVES_FILE).get("feed")):  # an installation with no Windows host writes nothing
        _write_feed(now, wanted, cache, summary["fetched"], summary["error"])
    return summary


def run_winapp_cve_if_due():
    """Cadence sweep: every EVERY_S seconds, download what is due and work out the results of the Windows hosts. Cheap when it is not due: one read of the settings document.

    The slot is claimed under the lock of the settings document, with the time looked at again inside it, so two requests that both find it due start one run. The run
    itself is a detached process (it fetches over the network, which must never hold a request). It is claimed on an installation with no Windows host too: the run is what
    finds that out."""
    now = int(time.time())

    def recent(c):
        last = c.get("last_winapp_cve_run")
        return isinstance(last, (int, float)) and not isinstance(last, bool) and 0 <= now - last < EVERY_S

    if recent(A._config_ro()):
        return
    with A._LockedUpdate(A.CONFIG_FILE) as cfg_w:
        if recent(cfg_w):
            return
        cfg_w["last_winapp_cve_run"] = now
    A._run_detached(poll_once)


# ── the routes ───────────────────────────────────────────────────────────────


def feed_view(doc):
    """The state of the download as the pages show it: numbers and a short reason, no product names (which products the installation runs is for the host that runs them)."""
    feed = _dict(_dict(doc).get("feed"))
    err = feed.get("last_error")
    return {
        "every": EVERY_S,
        "refresh": REFRESH_S,
        "last_run": _num(feed.get("last_run")),
        "last_ok": _num(feed.get("last_ok")),
        "last_error": SI.clean_text(err, FEED_ERROR_CHARS) if isinstance(err, str) else "",
        "last_error_at": _num(feed.get("last_error_at")),
    }


def handle_winapp_cves():
    """GET /api/winapp-cves -- the CVEs the NVD lists for the Windows applications of the hosts the caller can see, and how much of each host's list was checked (8.0.2).
    Any signed-in role may ask, and only the hosts it can see are read: the set is confined by role scope and tenant (`_scope_filter_devices`) before a result is looked at,
    so a tenant's administrator or a scoped role gets its own hosts and counts nothing else. A host that was decommissioned is left out. Read-only, and information only: no
    alert and no inbox row come from it. Everything in the answer is read again from the store by `winapp_cve.view_result`, which keeps a field of the wrong kind out."""
    A.require_auth()
    if A.method() != "GET":
        A.respond(405, {"error": "Method not allowed"})
    devices = {k: d for k, d in A._scope_filter_devices(A._load_ro(A.DEVICES_FILE) or {}).items() if isinstance(d, dict) and not d.get("decommissioned")}
    doc = _read(A.WINAPP_CVES_FILE)
    out = W.fleet_view(devices, _dict(doc.get("hosts")), FLEET_FINDINGS)
    out["feed"] = feed_view(doc)
    out["ok"] = True
    A.respond(200, out)


def handle_device_winapp_cves(dev_id):
    """GET /api/devices/<id>/winapp-cves -- the result for one host: the applications of its list that have an entry in the catalog, the CVEs found, how many applications were
    checked and why the others were not (8.0.2).

    Read-only, any signed-in role. The path is under /api/devices/<id>/, so the pre-dispatch gate has already refused a host the caller may not see (another tenant's, or
    outside a scoped role). `state` is 'ready' when a result is stored, 'pending' for a host that has a list of applications and no result yet, and 'none' for a host that has
    no list of Windows applications."""
    A.require_auth()
    if A.method() != "GET":
        A.respond(405, {"error": "Method not allowed"})
    if not A._validate_id(dev_id):
        A.respond(404, {"error": "Host not found"})
    dev = A.device_get(dev_id)
    if not isinstance(dev, dict):
        A.respond(404, {"error": "Host not found"})
    doc = _read(A.WINAPP_CVES_FILE)
    result = W.view_result(_dict(doc.get("hosts")).get(dev_id))
    windows = A._device_os_family(dev) == "windows"
    state = "ready" if result else ("pending" if windows and dev.get("pkg_account") else "none")
    A.respond(200, {"ok": True, "device_id": dev_id, "windows": windows, "state": state, "result": result, "feed": feed_view(doc)})
