"""RemotePower — AI hunt: a language model reads each host's new log lines on a timer, and what it finds becomes an alert (8.0.4)

A bound-module carve-out (the detections_handlers pattern): api.py execs a private instance, binds its ``globals()`` and imports the
names back. Pure logic is in aihunt.py. The page is the AI hunt tab of Threat Intel.

One scheduler tick works on one host: its journal tail, its log-watch buffer and its latest /var/log sweep (a fresh sweep is asked
for when the stored one is older than the run interval). Only lines not read before are sent. A finding raises `ai_hunt_finding`,
so acknowledging, muting, maintenance windows, tenant scope and AI triage work on it as on any alert. With auto-block on, an address
may be blocked on the host, banned at Cloudflare's edge, or both, within the never-block rules Threat Intel already has.

The hunt runs only under remotepower-scheduler: a model call must not hold up a heartbeat.
"""

import secrets
import sys
import threading
import time

import ai_provider
import aihunt as H
import edge_blocklist
import ip_intel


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
    """Called once by api.py right after importing this module, with api's ``globals()``."""
    global A
    A = _ApiNamespace(api_globals)


MIN_GAP_S = 60            # between two model calls
FINDINGS_KEEP = 200
SWEEP_WAIT_S = 900        # how long a requested log sweep is waited for before the hunt reads what it has
KEEP_FINDINGS_S = 30 * 86400
RECENT_S = 7 * 86400     # how long a finding weighs in the risk score and the host's attack flags
LOG_KEEP = 40             # debug log entries kept
LOG_TEXT_CHARS = 3000     # of the prompt and of the answer, in one entry
LOG_WHOLE_ENTRIES = 3     # the newest entries that keep the whole prompt
LOG_WHOLE_CHARS = 30000
LOG_REPEAT_S = 300        # a tick that ends like the last one is written again after this long
CALL_WAIT_S = 20          # how long one tick waits for the model; a slower answer is collected by a later tick
ANSWER_TOKENS = 16000     # thinking counts toward this on current models, and 4000 could end before the answer began

_job = None               # the model call that is still running, if any (one scheduler process)


def _cfg():
    return H.settings((A._config_ro() or {}).get("ai_hunt"))


def _store_ro():
    return (A._load_ro(A.AIHUNT_FILE) or {}) if A.backend_exists(A.AIHUNT_FILE) else {}


def _provider_cfg(cfg):
    """The provider settings of one hunt: the AI assistant's, with the provider, model and key of the hunt laid over them. The
    privacy switches are always the assistant's."""
    base = A._ai_cfg()
    out = dict(base)
    if cfg["provider"] == "claude":
        key = cfg["api_key"] or (base.get("api_key") if base.get("provider") == ai_provider.PROVIDER_ANTHROPIC else "")
        out.update(provider=ai_provider.PROVIDER_ANTHROPIC, base_url="", api_key=key, insecure_ssl=False, reasoning_effort="",
                   model=cfg["model"] or H.CLAUDE_MODEL)
    elif cfg["provider"] == "local":
        out.update(provider=cfg["local_kind"], base_url=cfg["base_url"], api_key=cfg["api_key"], model=cfg["model"])
    elif cfg["model"]:
        out["model"] = cfg["model"]
    if cfg["provider"] != "assistant":
        out["enabled"] = True
    return out


def _blocked_reason(cfg):
    """Why the hunt cannot run, or ''. The page shows it."""
    if not A._external_scheduler_active():
        return "The hunt runs under remotepower-scheduler, which is not active on this server."
    if not (A._ai_cfg().get("privacy") or {}).get("send_journal", False):
        return "Switch on Send journal / log content under Settings → AI assistant → Privacy."
    prov = _provider_cfg(cfg)
    if not prov.get("enabled"):
        return "The AI assistant is switched off. Switch it on, or choose Claude or a local model here."
    ok, err = ai_provider.validate_config(prov)
    if not ok:
        return str(err)
    return ""


def _eligible(cfg, devices, now):
    ttl = A.get_online_ttl()
    wanted = set(cfg["hosts"])
    out = []
    for dev_id, dev in devices.items():
        if not isinstance(dev, dict) or dev.get("agentless") or dev.get("decommissioned") or (wanted and dev_id not in wanted):
            continue
        if dev.get("monitored") is False or now - int(dev.get("last_seen") or 0) >= ttl:
            continue
        out.append(dev_id)
    return out


def _note(outcome, now, dev_id="", why="", **detail):
    """One entry of the debug log the platform operator reads. A tick that ends the same way as the last one moves that entry's
    time, at most every five minutes, so a hunt that cannot run does not fill the log or write the store on every tick."""
    def same(row):
        return not detail and "sent" not in row and (row.get("outcome"), row.get("device_id"), row.get("why")) == (outcome, dev_id, why)

    last = (_store_ro().get("log") or [None])[-1]
    if isinstance(last, dict) and same(last) and now - int(last.get("at") or 0) < LOG_REPEAT_S:
        return
    with A._LockedUpdate(A.AIHUNT_FILE) as st:
        log = [r for r in st.get("log") or [] if isinstance(r, dict)]
        if log and same(log[-1]):
            log[-1]["at"] = now
        else:
            log.append(dict(detail, at=now, since=now, outcome=outcome, device_id=dev_id, why=why))
        for row in [r for r in log if r.get("sent")][:-LOG_WHOLE_ENTRIES]:
            if len(row["sent"]) > LOG_TEXT_CHARS:
                row["sent"], row["cut"] = row["sent"][:LOG_TEXT_CHARS], True
        st["log"] = A._trim_per_org(log, LOG_KEEP)


def _request_sweep(dev_id, now):
    with A._LockedUpdate(A.DEVICES_FILE) as devices:
        if dev_id not in devices:
            return
        devices[dev_id]["force_log_sweep"] = True
    with A._LockedUpdate(A.LOG_SWEEP_FILE) as store:
        rec = store.get(dev_id) or {}
        rec["requested_at"] = now
        store[dev_id] = rec


def _sources(dev_id, dev):
    """[(name, [line])] of what the server holds for this host. Every line goes through the credential redaction."""
    out = [("journal", [A._redact_log_line(str(x)) for x in (dev.get("journal") or [])[-200:]])]
    units = ((A._load_ro(A.LOG_WATCH_FILE) or {}).get(dev_id) or {}).get("units") or {}
    for unit, entries in units.items():
        out.append((str(unit), [A._redact_log_line(str(e.get("line", ""))) for e in entries if isinstance(e, dict)][-200:]))
    rec = (A._load_ro(A.LOG_SWEEP_FILE) or {}).get(dev_id) or {}
    for f in rec.get("files") or []:
        if isinstance(f, dict):
            out.append((str(f.get("path", "")), [str(x) for x in f.get("lines") or []]))     # redacted when it was stored
    return out


def _pick_host(cfg, store, devices, now):
    """The host that has waited longest and can be read now, or None. A host whose log sweep is old is asked for a new one and
    left for a later tick."""
    hosts = store.get("hosts") if isinstance(store.get("hosts"), dict) else {}
    interval = cfg["interval_minutes"] * 60
    sweeps = A._load_ro(A.LOG_SWEEP_FILE) or {}
    due = sorted((int((hosts.get(d) or {}).get("last") or 0), d) for d in _eligible(cfg, devices, now))
    for last, dev_id in due:
        if now - last < interval:
            break
        sweep = sweeps.get(dev_id) or {}
        if now - int(sweep.get("ts") or 0) <= interval:
            return dev_id
        asked = int(sweep.get("requested_at") or 0)
        if now - asked > max(SWEEP_WAIT_S * 2, interval):
            _request_sweep(dev_id, now)
            _note("sweep", now, dev_id, "the stored log sweep is older than the interval, so the host was asked for a new one")
        elif now - asked >= SWEEP_WAIT_S:
            return dev_id
    return None


def run_ai_hunt_if_due():
    """Cadence: at most one host and one model call a tick. Cheap when the hunt is off: one config read."""
    global _job
    cfg = _cfg()
    if _job is not None:
        if _job["thread"].is_alive():
            return                                   # one call at a time
        job, _job = _job, None
        if cfg["enabled"]:
            _hunt(cfg, job)
        return
    if not cfg["enabled"] or not A._external_scheduler_active():
        return
    now = int(time.time())
    today = time.strftime("%Y-%m-%d", time.gmtime(now))
    store = _store_ro()
    if now - int(store.get("last_call") or 0) < MIN_GAP_S:
        return
    if store.get("day") == today and int(store.get("calls") or 0) >= cfg["daily_cap"]:
        _note("capped", now, why=f"the daily cap of {cfg['daily_cap']} model calls is reached")
        return
    blocked = _blocked_reason(cfg)
    if blocked:
        _note("blocked", now, why=blocked)
        return
    devices = A._load_ro(A.DEVICES_FILE) or {}
    dev_id = _pick_host(cfg, store, devices, now)
    if not dev_id:
        if not _eligible(cfg, devices, now):
            _note("idle", now, why="no host can be read: each is offline, unmonitored, agentless or not ticked")
        return
    dev = devices.get(dev_id) or {}
    held = ((store.get("hosts") or {}).get(dev_id) or {}).get("seen") or []
    sources = _sources(dev_id, dev)
    total = sum(len(rows) for _name, rows in sources)
    known = _known_addresses(dev_id)
    lines = H.select_lines(sources, held, known)
    with A._LockedUpdate(A.AIHUNT_FILE) as st:
        host = st.setdefault("hosts", {}).setdefault(dev_id, {})
        if now - int(host.get("last") or 0) < cfg["interval_minutes"] * 60:
            return                                   # another worker took it
        host["last"] = now
        if lines:
            if st.get("day") != today:
                st["day"], st["calls"] = today, 0
            st["calls"] = int(st.get("calls") or 0) + 1
            st["last_call"] = now
    if lines:
        _hunt(cfg, asked=(dev_id, lines, sources, known))
    else:
        _note("nothing", now, dev_id, "every line the server holds for this host was read before" if total else "the server holds no log lines for this host")


def _known_addresses(dev_id):
    """The addresses that Threat Intel's own sources hold for this host, or has blocked on it. The hunt's own do not count."""
    st = A._load_ro(A.IPINTEL_FILE) or {}
    blocks = (st.get("blocks") or {}).get(dev_id) or {}
    out = {ip for ip, row in blocks.items() if not (isinstance(row, dict) and row.get("by") == "ai-hunt")}
    for ip, att in (st.get("attackers") or {}).items():
        row = ((att or {}).get("devices") or {}).get(dev_id)
        if isinstance(row, dict) and row.get("unit") != "ai-hunt":
            out.add(ip)
    return out


def _per_file(sources, lines):
    """[[source, lines sent, lines held]] for the debug log, so a log that gave nothing is seen to be there or not."""
    sent = {}
    for name, _text in lines:
        sent[name] = sent.get(name, 0) + 1
    return [[str(name)[:120], sent.get(str(name)[:80], 0), len(rows)] for name, rows in sources][:60]


def _call(job, ask):
    """The model call, on its own thread so that a slow model does not hold up the other sweeps. It touches no store."""
    started = time.monotonic()
    try:
        job["res"] = ask()
    except Exception as exc:
        job["res"] = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    job["seconds"] = round(time.monotonic() - started, 1)


def _hunt(cfg, job=None, asked=None):
    """One model call and what follows from its answer. `asked` is (dev_id, lines, sources, known) for a new call; `job` is a call that
    outlived CALL_WAIT_S and has answered since. The lines count as read only when the answer could be used."""
    global _job
    if job is None:
        dev_id, lines, sources, known = asked
        tokenised, names = H.tokenise(lines)
        prov = _provider_cfg(cfg)
        body = ai_provider.mark("journal", H.prompt(lines, tokenised, [p for p, addr in names.items() if addr in known]))
        job = {"dev_id": dev_id, "lines": lines, "sources": sources, "tokenised": tokenised, "names": names, "body": body,
               "provider": str(prov.get("provider") or ""), "model": str(prov.get("model") or ""), "res": {}, "seconds": 0}
        job["thread"] = threading.Thread(target=_call, daemon=True, args=(job, lambda: ai_provider.chat(
            prov, [{"role": "user", "content": body}], system=H.SYSTEM, max_tokens=ANSWER_TOKENS)))
        job["thread"].start()
        job["thread"].join(CALL_WAIT_S)
        if job["thread"].is_alive():
            _job = job
            return
    dev_id, lines, sources, res = job["dev_id"], job["lines"], job["sources"], job["res"]
    now = int(time.time())
    devices = A._load_ro(A.DEVICES_FILE) or {}
    dev = devices.get(dev_id)
    if not isinstance(dev, dict):
        return                                       # the host was deleted while the model was reading
    raw = H.parse_answer(res.get("text")) if res.get("ok") else None
    trace = {"provider": job["provider"], "model": str(res.get("model") or job["model"])[:80], "held": sum(len(rows) for _name, rows in sources), "lines": len(lines), "files": _per_file(sources, lines),
             "seconds": job["seconds"], "sent": job["body"][:LOG_WHOLE_CHARS], "answer": str(res.get("text") or "")[:LOG_TEXT_CHARS]}
    if raw is None:
        why = str(res.get("error") or "the answer was not the JSON that was asked for")[:300]
        sys.stderr.write(f"[remotepower] ai hunt failed dev={dev_id}: {why}\n")
        with A._LockedUpdate(A.AIHUNT_FILE) as st:
            st["last_error"] = {"at": now, "device_id": dev_id, "error": why}
        _note("failed", now, dev_id, why, **trace)
        return
    name = dev.get("name") or dev_id
    ignore = ip_intel.parse_cidrs(cfg["ignore"])
    found, blocked_now = [], set()
    for f in H.findings(raw, lines, job["tokenised"], job["names"]):
        if f["ips"] and all(ip_intel.in_any(ip, ignore) for ip in f["ips"]):
            continue                                  # a finding about ignored addresses only is not reported
        f.update(id="h-" + secrets.token_hex(8), ts=now, device_id=dev_id, model=trace["model"])
        f["actions"] = _act(cfg, f, dev_id, dev, devices, ignore, now, blocked_now)
        found.append(f)
    with A._LockedUpdate(A.AIHUNT_FILE) as st:
        host = st.setdefault("hosts", {}).setdefault(dev_id, {})
        host["seen"] = H.remember(host.get("seen") or [], sources, [H.line_key(text) for _s, text in lines])[-H.SEEN_MAX:]
        host["read"] = len(lines)
        kept = [x for x in st.get("findings") or [] if isinstance(x, dict) and now - int(x.get("ts") or 0) < KEEP_FINDINGS_S]
        # oldest first, and cut for each organisation: one tenant's noisy host does not push another's findings out
        st["findings"] = A._trim_per_org(kept + found[::-1], FINDINGS_KEEP)
        st["last_run"] = now
        st.pop("last_error", None)
    _into_attackers(found, dev_id, dev, devices, ignore, now)
    alerts = 0
    for f in found:
        if cfg["alerts"] and H.RANK[f["severity"]] <= H.RANK[cfg["alert_min_severity"]]:
            blocked = [a for a in f["actions"] if a.get("done")]
            detail = f"AI hunt: {f['title']}. {f['why']}"
            if blocked:
                detail += " Blocked: " + ", ".join(f"{a['ip']} ({a['done']})" for a in blocked) + "."
            payload = {"name": name, "device_id": dev_id, "severity": f["severity"], "detail": detail[:400], "label": f["title"]}
            if f["ips"]:
                payload["ip"] = f["ips"][0]
            try:
                A.fire_webhook("ai_hunt_finding", payload)
                alerts += 1
            except Exception as e:
                sys.stderr.write(f"[remotepower] ai hunt alert failed dev={dev_id}: {type(e).__name__}: {e}\n")
    blocks = [{"ip": a["ip"], "done": a["done"], "why": a["why"]} for f in found for a in f["actions"]]
    _note("ok", now, dev_id, reported=len(raw), kept=len(found), alerts=alerts, auto_block=cfg["auto_block"], blocks=blocks[:20], **trace)


def _into_attackers(found, dev_id, dev, devices, ignore, now):
    """Put the addresses of the findings in Threat Intel's attackers table, beside the ones the host's sensors saw. Such a row has
    no reputation score and no log evidence of the sensor's kind, so Threat Intel neither reports it nor lists it at Cloudflare on
    the model's word."""
    seen = {}
    for f in found:
        for ip in f["ips"]:
            seen[ip] = max(seen.get(ip, 0), sum(1 for e in f["evidence"] if ip in e["line"]), 1)
    if not seen:
        return
    th = A.ip_intel_handlers_mod
    protected = th._protected_networks(th._policy(), devices, {A._device_tenant(dev)})
    seen = {ip: n for ip, n in seen.items()
            if ip_intel.is_public(ip) and not ip_intel.in_any(ip, ignore) and not ip_intel.in_any(ip, protected)}
    if not seen:
        return
    with A._LockedUpdate(A.IPINTEL_FILE) as st:
        atts = st.setdefault("attackers", {})
        for ip, n in seen.items():
            att = atts.setdefault(ip, {"first_seen": now, "devices": {}})
            att["last_seen"] = now
            row = att.setdefault("devices", {}).setdefault(dev_id, {"count": n, "unit": "ai-hunt"})
            if row.get("unit") == "ai-hunt":      # a sensor's sighting keeps its own date: that date vouches for a block
                row["at"] = now
        for old in sorted(atts, key=lambda k: int((atts[k] or {}).get("last_seen") or 0))[: max(0, len(atts) - th.ATTACKER_CAP)]:
            atts.pop(old)


def by_address(visible):
    """{address: [{title, severity, at, name}]} of the findings on the hosts the caller sees, newest first, three at most each."""
    out = {}
    for f in reversed(_store_ro().get("findings") or []):
        if not isinstance(f, dict) or f.get("device_id") not in visible:
            continue
        for ip in f.get("ips") or []:
            rows = out.setdefault(ip, [])
            if len(rows) < 3:
                rows.append({"title": f.get("title") or "", "severity": f.get("severity") or "", "at": f.get("ts"),
                             "name": (visible[f["device_id"]] or {}).get("name") or f["device_id"]})
    return out


# ── the other pages ──────────────────────────────────────────────────────────
# The risk score, the Data Explorer, Fleet Query, the fleet report and fleet knowledge read the findings here, beside what the Detections
# rules found. Nothing while the hunt is switched off, as with a module.


def enabled():
    return bool(_cfg()["enabled"])


def current(devices, max_age=KEEP_FINDINGS_S):
    """{host id: [finding]} for the hosts of `devices` (already the caller's), the worst and newest first."""
    if not enabled():
        return {}
    now = int(time.time())
    out = {}
    for f in _store_ro().get("findings") or []:
        if isinstance(f, dict) and f.get("device_id") in devices and now - int(f.get("ts") or 0) < max_age:
            out.setdefault(f["device_id"], []).append(f)
    for rows in out.values():
        rows.sort(key=lambda f: (H.RANK.get(f.get("severity"), 9), -int(f.get("ts") or 0)))
    return out


def risk_rows(findings):
    """One host's findings in the shape the risk score reads."""
    return [{"severity": f.get("severity"), "detail": str(f.get("title") or ""), "source": "ai_hunt"} for f in findings or []]


def explorer_rows(devices):
    """Data Explorer `detections`: one row for each finding, with the columns of a Detections row. `raised_at` is empty for a
    finding below the alert threshold."""
    cfg = _cfg()
    out = []
    for dev_id, rows in current(devices).items():
        dev = devices[dev_id] if isinstance(devices[dev_id], dict) else {}
        for f in rows:
            severity = str(f.get("severity") or "")
            raised = cfg["alerts"] and H.RANK.get(severity, 9) <= H.RANK[cfg["alert_min_severity"]]
            ips = f.get("ips") or []
            out.append(
                {
                    "device_id": dev_id,
                    "device_name": dev.get("name") or dev_id,
                    "rule": "ai_hunt",
                    "rule_title": "AI hunt",
                    "severity": severity,
                    "detail": ("%s. %s" % (f.get("title") or "", f.get("why") or ""))[:400],
                    "address": ips[0] if ips else "",
                    "port": None,
                    "program": "",
                    "raised_at": f.get("ts") if raised else None,
                    "monitored": bool(dev.get("monitored", True)),
                }
            )
    return out


def hosts_detected(devices, needle):
    """Ids of the hosts with a finding whose title, reason, address or severity contains `needle`: Fleet Query `detected`."""
    needle = str(needle or "").strip().lower()
    if not needle:
        return set()
    return {
        dev_id
        for dev_id, rows in current(devices).items()
        if any(needle in " ".join(str(x) for x in ["ai_hunt", "AI hunt", f.get("title"), f.get("why"), f.get("severity"), *(f.get("ips") or [])] if x).lower() for f in rows)
    }


def facets(devices):
    """{host id: one text} for fleet knowledge: how many findings and how severe. A finding's title and reason are written by a model
    from log lines, which an attacker can write into, so they stay out."""
    out = {}
    for dev_id, rows in current(devices).items():
        counts = [(s, sum(1 for f in rows if f.get("severity") == s)) for s in sorted(H.RANK, key=H.RANK.get)]
        out[dev_id] = "AI hunt findings: %d (%s)." % (len(rows), ", ".join("%d %s" % (n, s) for s, n in counts if n) or "unrated")
    return out


def _queue(dev_id, command):
    """The queue's answer for one host. In server maintenance mode the queue refuses by answering the request, and a sweep has
    none to answer, so that is asked first."""
    paused = A._direct_block_reason({}, maintenance=True)      # no host here: only the server-wide refusal
    if paused:
        return {"ok": False, "error": paused[1]}
    return (A._queue_command_batch([dev_id], command, "ai-hunt") or {}).get(dev_id) or {}


def _act(cfg, finding, dev_id, dev, devices, ignore, now, blocked_now):
    """[{ip, done, why}] for the addresses of a finding: what was blocked, and why the rest was not. `blocked_now` holds the
    addresses this run has blocked, so the limit is for the run and not for each finding."""
    if not finding["ips"] or not cfg["auto_block"]:
        return []
    th = A.ip_intel_handlers_mod
    pol = dict(th._policy(), block_ttl_hours=cfg["block_hours"])
    tenancy = bool(A._tenancy_enforced())
    org = A._device_tenant(dev)
    protected = th._protected_networks(pol, devices, {org})
    intel = A.detections_handlers_mod._intel_map(org if tenancy else None, devices)
    # the edge list is the installation's: a tenant's host does not decide what every organisation's visitors may reach
    edge_ok = th._edge_ban_ready(pol) and (not tenancy or org == A.DEFAULT_TENANT)
    proxied = th._web_is_proxied(th._intake_ro().get("sensors"), dev_id)
    host_ok = A._device_os_family(dev) == "linux"
    where = cfg["block_where"]
    if where == "auto":
        where = "edge" if (proxied and edge_ok) else "host"
    out = []
    for ip in finding["ips"]:
        why = H.block_refusal(ip, finding, cfg, ignore, protected, intel, now)
        if not why and ip not in blocked_now and len(blocked_now) >= cfg["max_blocks_per_run"]:
            why = "block limit of this run reached"
        if why:
            out.append({"ip": ip, "done": "", "why": why})
            continue
        done, problems = [], []
        if where in ("edge", "both"):
            if edge_ok:
                key = edge_blocklist.canonical(ip)
                with A._LockedUpdate(A.IPINTEL_FILE) as st:
                    held = key in edge_blocklist.active_bans(st.get("edgeban"), now)
                    th._ban_at_edge(st, pol, ip, now)
                    banned = key in edge_blocklist.active_bans(st.get("edgeban"), now)
                if banned:
                    done.append("Cloudflare edge")
                    if not held:                      # only a ban the hunt made is the hunt's to lift
                        with A._LockedUpdate(A.AIHUNT_FILE) as hs:
                            hs["edge"] = list(dict.fromkeys((hs.get("edge") or []) + [ip]))[-500:]
                else:
                    problems.append("hourly Cloudflare limit reached")
            else:
                problems.append("the Cloudflare edge blocklist is not set up")
        if where in ("host", "both"):
            held_by = (((A._load_ro(A.IPINTEL_FILE) or {}).get("blocks") or {}).get(dev_id) or {}).get(ip)
            if isinstance(held_by, dict) and held_by.get("kind") != "ai":
                problems.append("already blocked")      # someone else's block: not the hunt's to date again, or to lift
            elif where == "host" and proxied:
                problems.append("visitors reach this host through a proxy, so a host firewall rule does not stop them")
            elif not host_ok:
                problems.append("host blocking needs a Linux agent")
            else:
                res = _queue(dev_id, "exec:" + ip_intel.block_command(ip))
                if res.get("ok"):
                    with A._LockedUpdate(A.IPINTEL_FILE) as st:
                        st.setdefault("blocks", {}).setdefault(dev_id, {})[ip] = {
                            "at": now, "until": now + cfg["block_hours"] * 3600, "by": "ai-hunt", "kind": "ai"}
                    done.append("host firewall, awaiting approval" if res.get("approval_required") else "host firewall")
                else:
                    problems.append(str(res.get("error") or "the command was refused"))
        if done:
            blocked_now.add(ip)
            A.audit_log("ai-hunt", "ip_intel_block", f"device={dev_id} ip={ip} hours={cfg['block_hours']} where={'+'.join(done)}")
        out.append({"ip": ip, "done": " and ".join(done), "why": "; ".join(problems)})
    return out


def _lift(ip):
    """(lifted, kept): take back what the hunt blocked for this address, its host rules and its edge ban. A host whose queue
    refuses the unblock keeps its record, since the rule is still on it."""
    blocks = (A._load_ro(A.IPINTEL_FILE) or {}).get("blocks")
    mine = [d for d, per in (blocks if isinstance(blocks, dict) else {}).items()
            if isinstance(per, dict) and isinstance(per.get(ip), dict) and per[ip].get("kind") == "ai"]
    lifted, kept = [], 0
    for dev_id in mine:
        if A.ip_intel_handlers_mod._drop_unrun_block(dev_id, ip) or _queue(dev_id, "exec:" + ip_intel.unblock_command(ip)).get("ok"):
            lifted.append(dev_id)
        else:
            kept += 1
    if lifted:
        with A._LockedUpdate(A.IPINTEL_FILE) as st:
            blocks = st.get("blocks") if isinstance(st.get("blocks"), dict) else {}
            for dev_id in lifted:
                per = blocks.get(dev_id)
                if isinstance(per, dict):
                    per.pop(ip, None)
                    if not per:
                        blocks.pop(dev_id)
    ours = ip in (_store_ro().get("edge") or [])
    if ours:
        with A._LockedUpdate(A.IPINTEL_FILE) as st:
            bans, key = st.get("edgeban") or {}, edge_blocklist.canonical(ip)
            if (bans.get(key) or {}).get("by") == "auto":      # a ban made by hand since then stays
                bans.pop(key)
                st.setdefault("edgelist", {})["attempt"] = 0
        with A._LockedUpdate(A.AIHUNT_FILE) as hs:
            hs["edge"] = [x for x in hs.get("edge") or [] if x != ip]
    return len(lifted) + int(ours), kept


# ── routes ───────────────────────────────────────────────────────────────────


def handle_ai_hunt_get():
    """GET /api/ai-hunt -- the findings for the hosts the caller may see, and for the platform operator the settings (never the key)."""
    A.require_auth()
    if A.method() != "GET":
        A.respond(405, {"error": "Method not allowed"})
    devices = A._scope_filter_devices(A._load_ro(A.DEVICES_FILE) or {})
    store = _store_ro()
    cfg = _cfg()
    operator = A._caller_is_platform_operator()
    rows = []
    for f in reversed(store.get("findings") or []):       # stored oldest first, shown newest first
        if isinstance(f, dict) and f.get("device_id") in devices:
            rows.append(dict(f, name=(devices[f["device_id"]] or {}).get("name") or f["device_id"]))
    out = {"findings": rows, "enabled": cfg["enabled"], "editable": operator, "last_run": store.get("last_run")}
    if operator:
        pol = A.ip_intel_handlers_mod._policy()
        listed = A.edge_list_status(A.ip_intel_handlers_mod._store_ro(), pol).get("last") or {}
        view = dict(cfg)
        view.pop("key_for")
        view["api_key_set"] = bool(view.pop("api_key"))
        today = time.strftime("%Y-%m-%d", time.gmtime())
        out.update(
            settings=view,
            blocked_by=_blocked_reason(cfg),
            edge={
                "ready": A.ip_intel_handlers_mod._edge_ban_ready(pol),
                "list": pol.get("edgelist_name") or "",
                "state": str(listed.get("state") or ""),
                "why": str(listed.get("why") or ""),
                "at": listed.get("at"),
            },
            calls_today=int(store.get("calls") or 0) if store.get("day") == today else 0,
            last_error=store.get("last_error"),
            log=[dict(r, name=(devices.get(r.get("device_id")) or {}).get("name") or r.get("device_id") or "")
                 for r in reversed(store.get("log") or []) if isinstance(r, dict)],      # newest first
            hosts=sorted(({"id": d, "name": v.get("name") or d} for d, v in devices.items() if not v.get("agentless")), key=lambda h: h["name"].lower()),
        )
    A.respond(200, out)


def _post_body():
    if A.method() != "POST":
        A.respond(405, {"error": "Method not allowed"})
    return A._read_valid(A.request_models.AiHuntRequest)


def handle_ai_hunt_settings():
    """POST /api/ai-hunt/settings -- change the hunt's settings. A setting that is not in the body is left as it is."""
    actor = A.require_admin_auth()
    A._require_platform_operator("The AI hunt settings")
    body = _post_body()
    changes = body.get("settings")
    new, err = H.clean_update(changes, (A._config_ro() or {}).get("ai_hunt"))
    if err:
        A.respond(400, {"error": err})
    if new["base_url"]:
        try:
            if A._url_targets_local_or_meta(A.urllib.parse.urlparse(new["base_url"]), allow_loopback=True):
                A.respond(400, {"error": "base_url targets a link-local or metadata address"})
        except ValueError:
            A.respond(400, {"error": "invalid base_url"})
    if new["enabled"] and new["provider"] == "local" and not (new["base_url"] and new["model"]):
        A.respond(400, {"error": "A local model needs its address and its model name"})
    with A._LockedUpdate(A.CONFIG_FILE) as cfg:
        cfg["ai_hunt"] = new
    A.audit_log(actor, "ai_hunt_settings", "changed=%s" % ",".join(sorted(k for k in changes if k in H.DEFAULTS)))
    A.respond(200, {"ok": True})


def handle_ai_hunt_run():
    """POST /api/ai-hunt/run -- make every host due now. The scheduler takes them one at a time."""
    actor = A.require_admin_auth()
    A._require_platform_operator("The AI hunt")
    _post_body()
    cfg = _cfg()
    why = "The AI hunt is switched off" if not cfg["enabled"] else _blocked_reason(cfg)
    if why:
        A.respond(409, {"error": why})
    with A._LockedUpdate(A.AIHUNT_FILE) as st:
        for host in (st.get("hosts") or {}).values():
            host["last"] = 0
        st["last_call"] = 0
    A.audit_log(actor, "ai_hunt_run", "all hosts due")
    _note("requested", int(time.time()), why="Run now was pressed")
    A.respond(200, {"ok": True})


def handle_ai_hunt_ignore():
    """POST /api/ai-hunt/ignore {ip} -- put an address or network on the ignore list, and lift what the hunt had blocked for it."""
    actor = A.require_admin_auth()
    A._require_platform_operator("The AI hunt ignore list")
    body = _post_body()
    entries, err = H.parse_ignore([body.get("ip")])
    if err or not entries:
        A.respond(400, {"error": err or "ip is required"})
    with A._LockedUpdate(A.CONFIG_FILE) as cfg:
        new = H.settings(cfg.get("ai_hunt"))
        merged, err = H.parse_ignore(new["ignore"] + entries)
        if not err:
            new["ignore"] = merged
            cfg["ai_hunt"] = new
    if err:
        A.respond(400, {"error": err})
    lifted, kept = _lift(entries[0]) if "/" not in entries[0] else (0, 0)
    A.audit_log(actor, "ai_hunt_ignore", f"ip={entries[0]} lifted={lifted} kept={kept}")
    A.respond(200, dict({"ok": True, "lifted": lifted}, **({"kept": kept} if kept else {})))


def _forget_addresses(gone, kept):
    """Take out of Threat Intel's attackers table what only the removed findings put there. A row that anything else holds stays."""
    still = {(f.get("device_id"), ip) for f in kept for ip in f.get("ips") or []}
    drop = {(f.get("device_id"), ip) for f in gone for ip in f.get("ips") or []} - still
    if not drop:
        return
    with A._LockedUpdate(A.IPINTEL_FILE) as st:
        atts = st.get("attackers") or {}
        for dev_id, ip in drop:
            att = atts.get(ip)
            row = (att or {}).get("devices", {}).get(dev_id)
            if not isinstance(row, dict) or row.get("unit") != "ai-hunt":
                continue
            att["devices"].pop(dev_id)
            if not att["devices"] and not att.get("verdict") and not att.get("reported"):
                atts.pop(ip)


def _close_alerts(gone, kept, actor):
    """Resolve the open alerts of the removed findings. One that a finding still listed shares stays open."""
    wanted = {(f.get("device_id"), f.get("title")) for f in gone} - {(f.get("device_id"), f.get("title")) for f in kept}
    with A._LockedAlerts() as store:
        now = int(time.time())
        for alert in store.get("alerts", []):
            p = alert.get("payload") or {}
            if alert.get("event") == "ai_hunt_finding" and not alert.get("resolved_at") and (p.get("device_id"), p.get("label")) in wanted:
                alert["resolved_at"], alert["resolved_by"] = now, actor


def handle_ai_hunt_clear():
    """POST /api/ai-hunt/clear {what: findings|log} or {id} -- dismiss one finding, all of them, or empty the debug log. The lines
    stay marked as read, so a dismissed finding is not raised again from them. Blocks stay until they expire; Ignore lifts one."""
    actor = A.require_admin_auth()
    A._require_platform_operator("The AI hunt")
    body = _post_body()
    what, finding_id = str(body.get("what") or ""), str(body.get("id") or "")
    if what not in ("findings", "log") and not finding_id:
        A.respond(400, {"error": "what must be findings or log, or give the id of a finding"})
    gone, kept = [], []
    with A._LockedUpdate(A.AIHUNT_FILE) as st:
        if what == "log":
            st["log"] = []
        else:
            for f in st.get("findings") or []:
                if isinstance(f, dict):
                    (gone if what == "findings" or f.get("id") == finding_id else kept).append(f)
            st["findings"] = kept
    if finding_id and not what and not gone:
        A.respond(404, {"error": "No such finding"})
    _forget_addresses(gone, kept)
    if gone:
        _close_alerts(gone, kept, actor)
    A.audit_log(actor, "ai_hunt_clear", f"what={what or finding_id} findings={len(gone)}")
    A.respond(200, {"ok": True, "findings": len(gone)})
