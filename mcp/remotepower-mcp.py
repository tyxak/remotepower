#!/usr/bin/env python3
"""
RemotePower MCP server — v3.2.0 (Stage 4: write tools)

Implements the Model Context Protocol (Anthropic, Nov 2024; Linux
Foundation stewardship 2025) so AI tools like Claude Desktop, Cursor,
VS Code Copilot, and any other MCP-compatible host can query a
RemotePower fleet through natural language.

Architecture:
    +---------------+         +----------------------+
    | AI host (this |         |   RemotePower server |
    | runs on op's  |◀───────▶|   (HTTPS / API)      |
    | laptop)       |  HTTPS  |                      |
    +---------------+         +----------------------+
            ▲
            │ stdio JSON-RPC 2.0
            ▼
    +-----------------+
    | This MCP server |
    | (stdlib Python) |
    +-----------------+

This script runs on the *operator's* laptop, not on the RemotePower
server. The AI host spawns it as a subprocess and exchanges JSON-RPC
2.0 frames over stdin/stdout. The MCP server in turn makes HTTPS
calls to RemotePower's REST API on behalf of the AI.

Configuration:
    Set environment variables before spawning:
        REMOTEPOWER_URL    — base URL, e.g. https://remote.example.com
        REMOTEPOWER_TOKEN  — API token (create one under Admin → API Keys)
        REMOTEPOWER_VERIFY_SSL — set to '0' for self-signed certs (default 1)

Example Claude Desktop config (claude_desktop_config.json):

    {
      "mcpServers": {
        "remotepower": {
          "command": "python3",
          "args": ["/path/to/remotepower-mcp.py"],
          "env": {
            "REMOTEPOWER_URL":   "https://remotepower.example.com",
            "REMOTEPOWER_TOKEN": "rpk_..."
          }
        }
      }
    }

Security note: v3.2.0 introduces a tight set of write tools, each
gated server-side by MCP_ACTION_ALLOWLIST and (for destructive ones)
the per-host require_confirmation flag. The MCP key must hold the
'mcp' role — admin/viewer cannot call these endpoints. Destructive
actions (reboot, run_saved_script) against confirmation-required
hosts return 202 with a confirmation_id; an operator approves in
the dashboard before the action executes. Non-destructive helpers
(force_package_scan, force_acme_rescan) run immediately. Every call
is audit-logged with the originating AI host name and natural-
language prompt.

Pure stdlib — no pip dependencies. Tested against Python 3.10+.

Protocol version: 2024-11-05 (the version Anthropic stabilised
shortly after the spec was first published; widely supported by
hosts as of mid-2026).
"""

import json
import os
import ssl
import sys
import traceback
import urllib.error
import urllib.parse
import urllib.request


# ── Configuration ──────────────────────────────────────────────────────────

SERVER_NAME    = "remotepower"
SERVER_VERSION = "3.2.0"
PROTOCOL_VER   = "2024-11-05"

# v3.2.0: attribution for audit log. The AI host name lands in the
# X-MCP-Client header; the natural-language prompt (set via env at spawn
# time, or rotated by the host if it supports per-call attribution) lands
# in X-MCP-Prompt. Both are stripped to safe ASCII before transmission.
MCP_CLIENT_NAME = os.environ.get("MCP_CLIENT_NAME", "mcp-client").strip()

API_URL    = (os.environ.get("REMOTEPOWER_URL") or "").rstrip("/")
API_TOKEN  = os.environ.get("REMOTEPOWER_TOKEN") or ""
VERIFY_SSL = os.environ.get("REMOTEPOWER_VERIFY_SSL", "1") != "0"

HTTP_TIMEOUT = 30  # seconds


def _ssl_ctx():
    """Build SSL context. Honours REMOTEPOWER_VERIFY_SSL=0 for self-signed
    deployments — operator's responsibility to know what they're doing."""
    if VERIFY_SSL:
        return ssl.create_default_context()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse 3xx.

    v7.0.3: `_api` sends the RemotePower API token in BOTH `X-Token` and
    `Authorization`, and the default opener follows redirects — replaying both
    headers to wherever the 3xx points. A trailing proxy, a vhost redirect, an
    open redirect in the app or an https->http downgrade hop is enough, and
    `REMOTEPOWER_VERIFY_SSL=0` turns any on-path attacker into a redirect
    source. Every other RemotePower component that carries a credential already
    refuses 3xx; this client was the one that did not.
    """
    def redirect_request(self, *a, **k):
        return None


def _opener():
    return urllib.request.build_opener(
        _NoRedirect, urllib.request.HTTPSHandler(context=_ssl_ctx()))


def _safe_ascii(s, limit=2048):
    """Strip non-ASCII (header-unsafe) characters and cap length."""
    if not s:
        return ""
    return ''.join(c for c in str(s) if 32 <= ord(c) < 127)[:limit]


def _api(method, path, body=None, mcp_prompt=None):
    """Make an authenticated request to RemotePower's REST API. Returns
    the parsed JSON response. Raises on HTTP error.

    All API calls go through this single point so token handling, SSL
    config, and error mapping stay consistent."""
    if not API_URL:
        raise RuntimeError(
            "REMOTEPOWER_URL not set. Add it to the MCP server's env config."
        )
    # 8.0.2: urllib opens file: and ftp: as well, and the token goes with the request. The five daemons and the TLS check refuse a base that is not http(s);
    # this client was the one that did not.
    if not API_URL.lower().startswith(("http://", "https://")):
        raise RuntimeError("REMOTEPOWER_URL must be an http(s) URL.")
    url = f"{API_URL}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Accept", "application/json")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if API_TOKEN:
        # v3.2.0: send both headers. X-Token is the dashboard's primary
        # auth header; we keep Authorization Bearer too for backward
        # compatibility with the original MCP client implementation.
        req.add_header("X-Token", API_TOKEN)
        req.add_header("Authorization", f"Bearer {API_TOKEN}")
    # v3.2.0: MCP attribution headers — populated for write tools so the
    # server's audit log records who triggered the action.
    req.add_header("X-MCP-Client", _safe_ascii(MCP_CLIENT_NAME, 128))
    if mcp_prompt:
        req.add_header("X-MCP-Prompt", _safe_ascii(mcp_prompt, 2048))
    try:
        with _opener().open(req, timeout=HTTP_TIMEOUT) as resp:
            raw = resp.read()
            if not raw:
                return None
            return json.loads(raw)
    except urllib.error.HTTPError as e:
        body_text = ""
        try:
            body_text = e.read().decode("utf-8", errors="replace")[:500]
        except Exception:
            pass
        raise RuntimeError(f"HTTP {e.code} {e.reason}: {body_text}")
    except urllib.error.URLError as e:
        raise RuntimeError(f"Network error reaching {API_URL}: {e.reason}")


def _find_device_by_name(name):
    """Resolve a host name (or partial name match) to a host dict.
    Tools accept names for friendliness — operators say 'pmg01' not
    'WKFB3BZphiohNVVT'."""
    data = _api("GET", "/api/devices")
    devs = data if isinstance(data, list) else (data or {}).get("devices") or []
    if not devs:
        return None
    name_low = name.lower()
    # Exact match first
    for d in devs:
        if (d.get("name") or "").lower() == name_low:
            return d
    # Prefix match
    matches = [d for d in devs if (d.get("name") or "").lower().startswith(name_low)]
    if len(matches) == 1:
        return matches[0]
    # Substring match if still no unique result
    matches = [d for d in devs if name_low in (d.get("name") or "").lower()]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        names = ", ".join(d.get("name", "?") for d in matches[:5])
        raise RuntimeError(
            f"Host name '{name}' is ambiguous. Matches: {names}. "
            f"Provide a more specific name."
        )
    return None


# ── Tool implementations ───────────────────────────────────────────────────
#
# Each tool returns a Python object that will be JSON-serialised into the
# MCP tool result. Tools should be read-only and side-effect-free — the
# whole point of this v1 is that an over-eager LLM can't break the fleet.

def tool_list_devices(args):
    """List all hosts in the fleet with current status."""
    data = _api("GET", "/api/devices")
    devs = data if isinstance(data, list) else (data or {}).get("devices") or []
    # Trim to fields a model actually wants to see — full payload includes
    # ~30 fields per host and would blow context budget.
    return [{
        "name":         d.get("name"),
        "os":           d.get("os"),
        "online":       d.get("online", False),
        "last_seen":    d.get("last_seen"),
        "group":        d.get("group", ""),
        "tags":         d.get("tags", []),
        "ip":           d.get("ip", ""),
        # The list item carries the host's system information, not a top-level pkg_manager (7.5.0: this read the
        # top level and answered an empty string for every host).
        "pkg_manager":  ((d.get("sysinfo") or {}).get("packages") or {}).get("manager", ""),
        "agentless":    d.get("agentless", False),
    } for d in devs]


def tool_get_device(args):
    """Get detailed information about a host by name."""
    name = (args or {}).get("name") or ""
    if not name:
        raise RuntimeError("'name' argument required")
    dev = _find_device_by_name(name)
    if not dev:
        raise RuntimeError(f"No host named '{name}'")
    # Return everything except the auth token
    return {k: v for k, v in dev.items() if k != "token"}


def tool_get_journal(args):
    """Recent journal entries for a host."""
    name = (args or {}).get("name") or ""
    dev = _find_device_by_name(name) if name else None
    if not dev:
        raise RuntimeError(f"No host named '{name}'")
    dev_id = dev.get("id") or dev.get("device_id")
    data = _api("GET", f"/api/devices/{urllib.parse.quote(dev_id)}/sysinfo")
    journal = (data or {}).get("journal") or []
    limit = int((args or {}).get("limit", 30))
    return {"device": dev.get("name"), "journal": journal[-limit:]}


def tool_get_services(args):
    """Watched systemd unit states for a host."""
    name = (args or {}).get("name") or ""
    dev = _find_device_by_name(name) if name else None
    if not dev:
        raise RuntimeError(f"No host named '{name}'")
    dev_id = dev.get("id") or dev.get("device_id")
    # 7.5.0: the device list does not carry service state (this read keys that are not in it and answered an empty list for
    # every host). The per-host endpoint does. Each row keeps its state and restart count; the history and the log tail are left
    # out, because a model does not need hundreds of lines per unit to answer "is nginx up".
    data = _api("GET", f"/api/devices/{urllib.parse.quote(dev_id)}/services") or {}
    rows = [{k: s.get(k) for k in ("unit", "active", "sub", "since", "restarts") if s.get(k) is not None}
            for s in (data.get("services") or []) if isinstance(s, dict)]
    return {"device": dev.get("name"), "updated_at": data.get("updated_at"), "services": rows[:200]}


def tool_get_containers(args):
    """Container state (Docker/Podman) for a host."""
    name = (args or {}).get("name") or ""
    dev = _find_device_by_name(name) if name else None
    if not dev:
        raise RuntimeError(f"No host named '{name}'")
    dev_id = dev.get("id") or dev.get("device_id")
    # 7.5.0: from the per-host endpoint (the device list has no containers). Trimmed to what answers "what is running and is it
    # healthy"; the sparklines and the audit facts are left out.
    data = _api("GET", f"/api/devices/{urllib.parse.quote(dev_id)}/containers") or {}
    keep = ("name", "image", "tag", "status", "health", "restart_count", "runtime", "namespace", "uptime_seconds")
    rows = [{k: c.get(k) for k in keep if c.get(k) not in (None, "")}
            for c in (data.get("items") or []) if isinstance(c, dict)]
    return {"device": dev.get("name"), "reported_at": data.get("reported_at"), "is_stale": data.get("is_stale"),
            "summary": data.get("summary"), "containers": rows[:200]}


def tool_get_cves(args):
    """CVE findings for a host, or fleet-wide."""
    name = (args or {}).get("name") or ""
    if name:
        dev = _find_device_by_name(name)
        if not dev:
            raise RuntimeError(f"No host named '{name}'")
        dev_id = dev.get("id") or dev.get("device_id")
        # 8.0.1: the route is /cve. This asked for /cves, which no route answers.
        data = _api("GET", f"/api/devices/{urllib.parse.quote(dev_id)}/cve") or {}
        listed = data.get("findings") if isinstance(data.get("findings"), list) else []
        out = {"device": dev.get("name"), "findings": listed, "listed": len(listed)}
        if isinstance(data.get("rollup"), dict):
            # a Debian or Ubuntu host: what its scan counted per package and did not list
            out["counted"] = data["rollup"]
        if isinstance(data.get("kernel"), dict):
            # which kernel the host runs, as the scan matched it, and a newer one installed beside it
            out["kernel"] = data["kernel"]
        covered = data.get("covered")
        if isinstance(covered, dict):
            # which of the host's packages were checked and why the others were not (the first 200 of those)
            out["coverage"] = covered
            note = _coverage_note(covered, bool(listed) or isinstance(out.get("counted"), dict))
            if note:
                out["note"] = note
        return out
    # Fleet-wide
    data = _api("GET", "/api/cve/findings")
    return data or {"findings": []}


def _coverage_note(covered, has_findings):
    """One sentence for a model that reads an empty list as a clean host: how much of the host a scan looked at."""
    nums = [covered.get(k) for k in ("listed", "checked", "not_checked")]
    if not all(isinstance(n, int) and not isinstance(n, bool) and n >= 0 for n in nums) or not nums[2]:
        return ""
    listed, checked, missed = nums
    if has_findings:
        return f"{missed} of the {listed} packages were not checked; see coverage.reasons."
    if not checked:
        return f"None found, but none of the {listed} packages could be checked; see coverage.reasons."
    return f"None found in the {checked} packages that could be checked; {missed} were not checked (coverage.reasons)."


def tool_get_drift(args):
    """Configuration drift state for a host or fleet-wide overview."""
    name = (args or {}).get("name") or ""
    if not name:
        data = _api("GET", "/api/drift")
        return data or {"devices": []}
    dev = _find_device_by_name(name)
    if not dev:
        raise RuntimeError(f"No host named '{name}'")
    dev_id = dev.get("id") or dev.get("device_id")
    return _api("GET", f"/api/devices/{urllib.parse.quote(dev_id)}/drift")


def tool_get_recent_commands(args):
    """Recent commands run on a host, with output and return codes."""
    name = (args or {}).get("name") or ""
    dev = _find_device_by_name(name) if name else None
    if not dev:
        raise RuntimeError(f"No host named '{name}'")
    dev_id = dev.get("id") or dev.get("device_id")
    data = _api("GET", f"/api/devices/{urllib.parse.quote(dev_id)}/output")
    outputs = (data or {}).get("outputs") or []
    limit = int((args or {}).get("limit", 10))
    # Trim large outputs so a model isn't drowned by a single 2 MB log dump
    cmds = []
    for c in outputs[-limit:]:
        cmds.append({
            "ts":     c.get("ts"),
            "cmd":    c.get("cmd"),
            "rc":     c.get("rc"),
            "output": (c.get("output") or "")[:2000],
        })
    return {"device": dev.get("name"), "commands": cmds}


def tool_get_runbook(args):
    """AI-generated runbook for a host, if one exists."""
    name = (args or {}).get("name") or ""
    dev = _find_device_by_name(name) if name else None
    if not dev:
        raise RuntimeError(f"No host named '{name}'")
    dev_id = dev.get("id") or dev.get("device_id")
    return _api("GET", f"/api/devices/{urllib.parse.quote(dev_id)}/runbook")


def tool_get_patches(args):
    """Pending OS package updates across the fleet (or one host)."""
    name = (args or {}).get("name") or ""
    # 7.5.0: the patch report has these figures per host. The device list carries none of them (this read patch_status and
    # upgradable off a list item and answered null for one host and an empty fleet).
    data = _api("GET", "/api/patch-report") or {}
    rows = [d for d in (data.get("devices") or []) if isinstance(d, dict)]
    keep = ("name", "pkg_manager", "upgradable", "security_updates", "patch_status", "reboot_required", "online")
    if name:
        dev = _find_device_by_name(name)
        if not dev:
            raise RuntimeError(f"No host named '{name}'")
        dev_id = dev.get("id") or dev.get("device_id")
        row = next((d for d in rows if d.get("device_id") == dev_id), None) or {}
        return {"device": dev.get("name"), **{k: row.get(k) for k in keep if k != "name"}}
    return {
        "fleet": [{k: d.get(k) for k in keep} for d in rows if (d.get("upgradable") or 0) > 0],
        "summary": data.get("summary"),
    }


def tool_get_tls(args):
    """TLS / DNS expiry watchlist status. No arguments — returns the whole list."""
    data = _api("GET", "/api/tls/targets")
    return data or {"targets": []}


def tool_get_snmp_data(args):
    """Latest SNMP poll for an agentless host. Returns the config and
    the last successful sys-group readings (sysDescr, sysName, sysUpTime,
    sysContact, sysLocation, sysObjectID), plus last_error if recent
    polls failed. Returns ok=false with a clear reason when SNMP isn't
    configured on the host."""
    name = (args or {}).get('name') or (args or {}).get('device')
    if not name:
        raise RuntimeError("'name' argument required")
    devs = _api("GET", "/api/devices") or []
    if isinstance(devs, dict) and 'devices' in devs:
        devs = devs['devices']
    target = None
    for d in devs:
        if d.get('name') == name or d.get('id') == name:
            target = d
            break
    if not target:
        # Substring fallback — single match only
        matches = [d for d in devs if name in (d.get('name') or '')]
        if len(matches) == 1:
            target = matches[0]
    if not target:
        return {'ok': False, 'error': f'No host matching "{name}"'}
    return _api("GET", f"/api/devices/{target['id']}/snmp")


def tool_search_devices(args):
    """Search hosts by free-text query (matches name, os, group, tags, notes)."""
    query = ((args or {}).get("query") or "").lower().strip()
    if not query:
        raise RuntimeError("'query' argument required")
    data = _api("GET", "/api/devices")
    devs = data if isinstance(data, list) else (data or {}).get("devices") or []
    matched = []
    for d in devs:
        haystack = " ".join([
            d.get("name") or "", d.get("os") or "", d.get("group") or "",
            d.get("ip") or "", d.get("hostname") or "",
            " ".join(d.get("tags") or []),
            (d.get("notes") or "")[:500],
        ]).lower()
        if query in haystack:
            matched.append({
                "name":    d.get("name"),
                "os":      d.get("os"),
                "online":  d.get("online", False),
                "group":   d.get("group", ""),
                "tags":    d.get("tags", []),
                "ip":      d.get("ip", ""),
            })
    return {"query": query, "matches": matched, "count": len(matched)}


def tool_search_fleet(args):
    """Semantic / keyword retrieval across the whole RAG knowledge index —
    live host state, CMDB, runbooks, recent history, and the product docs.

    This is the broad-question shortcut: instead of calling list_devices and
    then a get_* tool per host and aggregating yourself, ask in one shot
    ("worst CVEs in the fleet", "which hosts need a reboot", "what's listening
    on tviapp01"). Returns ranked chunks with a citation id, the source kind,
    the host (if any), and an excerpt. Fleet-wide rollups (worst CVEs,
    pending updates/reboots, config drift, cert expiry) surface here as single
    chunks. Use the granular get_* tools when you need one host's full,
    structured record."""
    query = ((args or {}).get("query") or "").strip()
    if not query:
        raise RuntimeError("'query' argument required")
    top_n = int((args or {}).get("top_n", 6) or 6)
    data = _api("POST", "/api/ai/rag/search", {"query": query, "top_n": top_n})
    return {
        "query":    query,
        "semantic": (data or {}).get("semantic", False),
        "results":  (data or {}).get("results", []),
    }


def tool_query_fleet(args):
    """The Data Explorer for an AI client: rows of one entity that match a condition, for the hosts the key may see; with no entity, the list of entities and their fields.

    Read-only. The server applies the key's host scope and tenant, validates the condition against the fields of the entity and answers a 400 with the reason, which the
    model reads and corrects. A small page (default 25 rows, at most 100) so that the answer fits what a model can take in one result."""
    a = args or {}
    entity = a.get('entity')
    if entity is None or entity == '':
        data = _api("GET", "/api/query/fields") or {}
        return {"entities": data.get("entities") or {}}
    if not isinstance(entity, str):
        raise RuntimeError("'entity' must be text")
    body = {"entity": entity[:60]}
    where = a.get('where')
    if where is not None:
        if not isinstance(where, dict):
            raise RuntimeError("'where' must be an object")
        body["where"] = where
    sort = a.get('sort')
    if isinstance(sort, str) and sort:
        body["sort"] = sort[:60]
        body["sort_desc"] = a.get('sort_desc') is True
    limit = a.get('limit')
    n = limit if isinstance(limit, int) and not isinstance(limit, bool) else 25
    body["limit"] = max(1, min(n, 100))
    data = _api("POST", "/api/query", body) or {}
    rows = data.get("rows") or []
    meta = data.get("meta") or {}
    return {"entity": data.get("entity") or entity, "total": meta.get("total", len(rows)), "shown": len(rows),
            "truncated": bool(meta.get("truncated")), "rows": rows}


# ── Write tools (v3.2.0 Stage 4) ──────────────────────────────────────────
# Server-side gates:
#   * Token must hold the 'mcp' role.
#   * Action name must be in MCP_ACTION_ALLOWLIST.
#   * For destructive actions (reboot, run_saved_script), if the target
#     host has require_confirmation=True (default for new hosts),
#     the server returns 202 with a confirmation_id. The operator must
#     approve via the dashboard before anything runs.

def _resolve_device_id(name_or_id):
    """Resolve a host name (or ID) to a host id. Uses the same
    auto-disambiguation rules as the read tools: exact > prefix > substring."""
    devs = _api("GET", "/api/devices") or []
    if isinstance(devs, dict) and 'devices' in devs:
        devs = devs['devices']
    # Try exact id first
    for d in devs:
        if d.get('id') == name_or_id:
            return d['id']
    # Exact name
    matches = [d for d in devs if d.get('name') == name_or_id]
    if len(matches) == 1:
        return matches[0]['id']
    # Prefix
    matches = [d for d in devs if (d.get('name') or '').startswith(name_or_id)]
    if len(matches) == 1:
        return matches[0]['id']
    # Substring
    matches = [d for d in devs if name_or_id in (d.get('name') or '')]
    if len(matches) == 1:
        return matches[0]['id']
    if not matches:
        raise RuntimeError(f"No host matching '{name_or_id}'")
    names = ', '.join((d.get('name') or d.get('id') or '?') for d in matches[:5])
    raise RuntimeError(f"Ambiguous host '{name_or_id}' — matches: {names}")


def tool_reboot_device(args):
    """Queue a reboot on a host. If the host has require_confirmation
    set (default for new hosts), returns a confirmation_id and the
    operator must approve in the dashboard. Otherwise reboots on the
    host's next heartbeat (~60s)."""
    name = (args or {}).get('name') or (args or {}).get('device')
    if not name:
        raise RuntimeError("'name' argument required")
    reason = (args or {}).get('reason') or ''
    dev_id = _resolve_device_id(name)
    return _api("POST", "/api/mcp/reboot_device",
                {'device_id': dev_id},
                mcp_prompt=reason or f'reboot {name}')


def tool_run_saved_script(args):
    """Run a server-side pre-vetted script on a host. The script must
    exist in the dashboard's Scripts library (Automation → Scripts) —
    MCP cannot supply arbitrary bash. Subject to require_confirmation."""
    name      = (args or {}).get('name') or (args or {}).get('device')
    script_id = (args or {}).get('script_id')
    if not name or not script_id:
        raise RuntimeError("'name' and 'script_id' arguments required")
    reason = (args or {}).get('reason') or ''
    dev_id = _resolve_device_id(name)
    return _api("POST", "/api/mcp/run_saved_script",
                {'device_id': dev_id, 'script_id': script_id},
                mcp_prompt=reason or f'run script {script_id} on {name}')


def tool_force_package_scan(args):
    """Trigger a one-shot fresh package inventory + patch count from a
    host. Non-destructive — same effect as the dashboard's
    'Scan now' button. Runs immediately (no confirmation gate)."""
    name = (args or {}).get('name') or (args or {}).get('device')
    if not name:
        raise RuntimeError("'name' argument required")
    dev_id = _resolve_device_id(name)
    return _api("POST", "/api/mcp/force_package_scan",
                {'device_id': dev_id},
                mcp_prompt=f'force_package_scan {name}')


def tool_force_acme_rescan(args):
    """Trigger a one-shot ACME inventory refresh from a host. Non-
    destructive — same effect as the per-host 'Force ACME rescan'
    button. Runs immediately."""
    name = (args or {}).get('name') or (args or {}).get('device')
    if not name:
        raise RuntimeError("'name' argument required")
    dev_id = _resolve_device_id(name)
    return _api("POST", "/api/mcp/force_acme_rescan",
                {'device_id': dev_id},
                mcp_prompt=f'force_acme_rescan {name}')


# ── Tool registry ──────────────────────────────────────────────────────────


# ── v6.4.2: the Alerts inbox and Needs-attention ─────────────────────────────
#
# The MCP server exposed 18 tools and a case-insensitive search for "alert"
# across the whole file returned NOTHING. So an assistant could reboot a host
# — a far riskier action — and could not read the Alerts inbox, which is the
# product's own primary triage surface, with severity, ack state, correlation
# and root-cause tagging. Asked "what's on fire right now?", the only honest
# option was to call list_devices and eyeball online flags.
#
# `search_fleet` does retrieve alert TEXT through the RAG, but as ranked prose
# chunks — not structured rows an assistant can count, filter by severity, or
# act on. The endpoints all already exist and are already role-gated; this was
# missing client wiring, nothing more.

def tool_list_alerts(args):
    """Open (and optionally resolved) alerts, newest first."""
    a = args or {}
    qs = []
    status = str(a.get('status') or 'open').lower()
    if status in ('open', 'acknowledged', 'resolved', 'all'):
        qs.append('status=' + status)
    sev = str(a.get('severity') or '').lower()
    if sev in ('critical', 'high', 'medium', 'low'):
        qs.append('severity=' + sev)
    try:
        limit = max(1, min(200, int(a.get('limit') or 50)))
    except (TypeError, ValueError):
        limit = 50
    qs.append('limit=%d' % limit)
    data = _api("GET", "/api/alerts?" + "&".join(qs))
    rows = data if isinstance(data, list) else (data or {}).get('alerts') or []
    # Trim hard: the stored alert carries a full payload and an AI-triage blob,
    # and 50 of those would eat the context this tool exists to save.
    return [{
        'id':          r.get('id'),
        'ref':         r.get('alertid'),
        'severity':    r.get('severity'),
        'event':       r.get('event'),
        'title':       r.get('title'),
        'device':      r.get('device_name') or r.get('device_id') or '',
        'first_seen':  r.get('first_seen') or r.get('ts'),
        'acknowledged_by': r.get('acknowledged_by'),
        'resolved_at': r.get('resolved_at'),
        # The two correlation facts that change what an operator should DO.
        'root_cause':  bool(r.get('_root_cause')),
        'collateral_of': r.get('_collateral_of') or None,
        'incident_id': r.get('incident_id') or None,
    } for r in rows]


def tool_get_attention(args):
    """The Needs-attention digest — what the fleet wants looked at, ranked."""
    data = _api("GET", "/api/attention") or {}
    items = data.get('items') if isinstance(data, dict) else None
    if not isinstance(items, list):
        items = data if isinstance(data, list) else []
    try:
        limit = max(1, min(200, int((args or {}).get('limit') or 50)))
    except (TypeError, ValueError):
        limit = 50
    return [{
        'kind':     i.get('kind'),
        'severity': i.get('severity'),
        'title':    i.get('title') or i.get('label'),
        'detail':   i.get('detail') or '',
        'device':   i.get('device_name') or i.get('device_id') or '',
    } for i in items[:limit] if isinstance(i, dict)]


def tool_acknowledge_alert(args):
    """Acknowledge an alert, optionally with a note saying who is on it.

    A WRITE, and the least destructive one here: acknowledging
    changes who is expected to act, never the fleet. It still rides the same
    audited /api/mcp/ path as every other write, so the originating AI host and
    the natural-language prompt land in the audit log.
    """
    a = args or {}
    alert_id = a.get('alert_id') or a.get('id')
    if not alert_id:
        raise RuntimeError("'alert_id' argument required (from list_alerts)")
    note = str(a.get('note') or '')[:256]
    return _api("POST", "/api/mcp/acknowledge_alert",
                {'alert_id': str(alert_id), 'note': note},
                mcp_prompt=note or f'acknowledge alert {alert_id}')


TOOLS = {
    "list_alerts": {
        "description":
            "The Alerts inbox: open (or acknowledged/resolved) alerts, newest "
            "first, with severity, the host, when it FIRST fired, who acked "
            "it, and the correlation flags — whether it is the root cause on "
            "its host, which upstream it is collateral from, and any declared "
            "incident it belongs to. This is the right first call for "
            "\"what is wrong right now?\" — list_devices only shows "
            "up/down. Filter with status=open|acknowledged|resolved|all and "
            "severity=critical|high|medium|low.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "status": {"type": "string",
                           "description": "open (default), acknowledged, resolved, all"},
                "severity": {"type": "string",
                             "description": "critical, high, medium or low"},
                "limit": {"type": "integer",
                          "description": "max rows, default 50, cap 200"},
            },
        },
        "handler": tool_list_alerts,
    },
    "get_attention": {
        "description":
            "The Needs-attention digest — everything the fleet wants looked "
            "at, ranked, including things that never became an alert (stale "
            "backups, expiring certificates, drifted config, posture gaps). "
            "Broader than list_alerts and the better call for \"what should I "
            "work on?\".",
        "inputSchema": {
            "type": "object",
            "properties": {"limit": {"type": "integer",
                                      "description": "max items, default 50"}},
        },
        "handler": tool_get_attention,
    },
    "acknowledge_alert": {
        "description":
            "Acknowledge an alert and optionally record who is on it. Takes "
            "the `id` from list_alerts. Acknowledging changes who is expected "
            "to act; it does not touch the fleet, and it does not resolve the "
            "alert — resolving stays an operator action in the dashboard.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "alert_id": {"type": "string",
                             "description": "Alert id from list_alerts"},
                "note": {"type": "string",
                         "description": "Optional note, e.g. who is picking it up"},
            },
            "required": ["alert_id"],
        },
        "handler": tool_acknowledge_alert,
    },
    "list_devices": {
        "description":
            "List all hosts in the RemotePower fleet with current online "
            "status, OS, group, tags, IP. Always start here to know which "
            "hosts exist before querying specific ones.",
        "inputSchema": {"type": "object", "properties": {}},
        "handler": tool_list_devices,
    },
    "get_device": {
        "description":
            "Get full detail for one host by name. Includes sysinfo "
            "(uptime, OS, kernel, memory, disks), watched services, "
            "containers, recent journal, tags, group, notes. Use after "
            "list_devices to drill into a specific host.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string",
                                     "description": "Host name (prefix or substring OK)"}},
            "required": ["name"],
        },
        "handler": tool_get_device,
    },
    "get_journal": {
        "description":
            "Recent systemd journal entries from a host. Useful for "
            "debugging service issues or recent errors. The agent ships "
            "the most recent journal lines on each heartbeat.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name":  {"type": "string", "description": "Host name"},
                "limit": {"type": "integer", "description": "Max lines (default 30)"},
            },
            "required": ["name"],
        },
        "handler": tool_get_journal,
    },
    "get_services": {
        "description":
            "List of systemd units being watched on a host, with their "
            "current active/inactive/failed state. Watched units are "
            "configured per-host in the dashboard.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
        "handler": tool_get_services,
    },
    "get_containers": {
        "description":
            "Docker / Podman container state for a host. Returns running "
            "containers with image, state, status, ports.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
        "handler": tool_get_containers,
    },
    "get_cves": {
        "description":
            "CVE findings for a host, or fleet-wide if no name is given. "
            "Returns vulnerability id, severity, affected package, fixed "
            "version, and summary. Backed by OSV.dev. Use to identify "
            "outstanding security issues.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string",
                                     "description": "Host name; omit for fleet-wide"}},
        },
        "handler": tool_get_cves,
    },
    "get_drift": {
        "description":
            "Configuration drift state for a host, or fleet-wide overview "
            "if no name is given. Returns the watched config files whose "
            "current hash diverges from the stored baseline (potential "
            "unauthorised changes).",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string",
                                     "description": "Host name; omit for fleet overview"}},
        },
        "handler": tool_get_drift,
    },
    "get_recent_commands": {
        "description":
            "Recent commands run on a host, with output and exit code. "
            "Useful for 'what was done on this host recently' questions.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name":  {"type": "string"},
                "limit": {"type": "integer", "description": "Max entries (default 10)"},
            },
            "required": ["name"],
        },
        "handler": tool_get_recent_commands,
    },
    "get_runbook": {
        "description":
            "AI-generated operations runbook for a host (v2.1.7+). "
            "Describes purpose, services, exposure, recent activity, "
            "risks, operating notes. Returns exists=false if no runbook "
            "has been generated for this host yet.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
        "handler": tool_get_runbook,
    },
    "get_patches": {
        "description":
            "Pending OS package updates. With a host name returns that "
            "host's patch status and pending count; without a name "
            "returns all hosts with pending updates.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
        },
        "handler": tool_get_patches,
    },
    "get_tls": {
        "description":
            "TLS / DNS expiry watchlist status. Lists hosts being probed "
            "for certificate expiry and DNS resolution, with current "
            "days-until-expiry and warning/critical state.",
        "inputSchema": {"type": "object", "properties": {}},
        "handler": tool_get_tls,
    },
    "get_snmp_data": {
        "description":
            "Latest SNMP poll for an agentless host (switches, APs, "
            "IPMI, printers). Returns sysDescr / sysName / sysUpTime / "
            "sysContact / sysLocation / sysObjectID. Includes last_ok / "
            "last_error so the AI can tell whether the box is currently "
            "reachable. Returns ok=false if SNMP isn't enabled.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string",
                                     "description": "Host name (prefix/substring OK)"}},
            "required": ["name"],
        },
        "handler": tool_get_snmp_data,
    },
    "search_devices": {
        "description":
            "Search hosts by free-text query. Matches name, OS, group, "
            "tags, hostname, IP, and operator notes. Returns a compact "
            "list of matches.",
        "inputSchema": {
            "type": "object",
            "properties": {"query": {"type": "string"}},
            "required": ["query"],
        },
        "handler": tool_search_devices,
    },
    "search_fleet": {
        "description":
            "Search the RAG knowledge index across ALL fleet state, CMDB, "
            "runbooks, recent history, and product docs in one call. Prefer "
            "this for broad or cross-host questions ('worst CVEs in the "
            "fleet', 'which hosts need a reboot', 'what ports are listening "
            "on tviapp01', 'how do I configure X in RemotePower') instead of "
            "calling list_devices + several get_* tools and aggregating "
            "yourself. Returns ranked chunks with citation ids and excerpts; "
            "fleet-wide rollups (worst CVEs, pending updates/reboots, config "
            "drift, cert expiry) come back as single chunks. Use the granular "
            "get_* tools when you need one host's complete structured record.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string",
                          "description": "Natural-language question or keywords"},
                "top_n": {"type": "integer",
                          "description": "Max chunks to return (default 6)"},
            },
            "required": ["query"],
        },
        "handler": tool_search_fleet,
    },
    "query_fleet": {
        "description":
            "Ask the fleet a structured question (the Data Explorer): pick an entity and a condition and get the matching rows, for the hosts the key may see. Call it with no arguments first to get the entities (hosts, CVE findings, packages, listening ports, services, containers, alerts, hardware, browser extensions, Windows updates, services to restart, network interfaces, volumes, SQL Server instances and more) and the fields of each. A condition is {field, op, value} (ops: eq, ne, gt, gte, lt, lte, contains, in, exists), or {and: [conditions]}, {or: [conditions]} or {not: condition}. Prefer this for listing and counting across hosts ('which hosts run an operating system past its end of life', 'volumes more than 90% full', 'extensions that can read every site'); use search_fleet for free-text questions and the get_* tools for one host's full record.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "entity": {"type": "string",
                                 "description": "Entity to list rows of; omit it to get the entities and their fields"},
                "where": {"type": "object",
                                 "description": "Condition: {field, op, value}, or {and: [...]}, {or: [...]}, {not: {...}}"},
                "sort": {"type": "string",
                                 "description": "Field to sort by"},
                "sort_desc": {"type": "boolean",
                                 "description": "Sort descending"},
                "limit": {"type": "integer",
                                 "description": "Max rows, default 25, cap 100"},
            },
        },
        "handler": tool_query_fleet,
    },
    # ── v3.2.0 Stage 4: write tools ──────────────────────────────────────
    "reboot_device": {
        "description":
            "Queue a reboot on a host. If the host has require_confirmation "
            "set (default for new hosts), returns a confirmation_id; the "
            "operator must approve in the dashboard before anything runs. "
            "Otherwise the reboot happens on the host's next heartbeat (~60s).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name":   {"type": "string", "description": "Host name (prefix/substring OK)"},
                "reason": {"type": "string", "description": "Why — recorded in the audit log"},
            },
            "required": ["name"],
        },
        "handler": tool_reboot_device,
    },
    "run_saved_script": {
        "description":
            "Run a pre-vetted script from the RemotePower script library on "
            "a host. The script must already exist in Automation → Scripts; "
            "MCP cannot supply arbitrary bash. Subject to require_confirmation.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "name":      {"type": "string"},
                "script_id": {"type": "string", "description": "ID of the saved script"},
                "reason":    {"type": "string"},
            },
            "required": ["name", "script_id"],
        },
        "handler": tool_run_saved_script,
    },
    "force_package_scan": {
        "description":
            "Trigger a one-shot fresh package inventory + patch-count refresh "
            "on a host. Non-destructive — the host sends new data within "
            "a minute or two. Runs immediately (no confirmation gate).",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
        "handler": tool_force_package_scan,
    },
    "force_acme_rescan": {
        "description":
            "Trigger a one-shot ACME inventory refresh on a host. Non-"
            "destructive — same effect as the per-host 'Force ACME rescan' "
            "button. Runs immediately.",
        "inputSchema": {
            "type": "object",
            "properties": {"name": {"type": "string"}},
            "required": ["name"],
        },
        "handler": tool_force_acme_rescan,
    },
}


# ── JSON-RPC handlers ──────────────────────────────────────────────────────

def handle_initialize(params):
    """The MCP handshake. Returns server info and the protocol version we
    speak. The host then sends `notifications/initialized` (no response
    expected from us)."""
    return {
        "protocolVersion": PROTOCOL_VER,
        "capabilities":    {"tools": {"listChanged": False}},
        "serverInfo":      {"name": SERVER_NAME, "version": SERVER_VERSION},
    }


def handle_tools_list(params):
    """Advertise our tools and their input schemas."""
    return {
        "tools": [{
            "name":        name,
            "description": t["description"],
            "inputSchema": t["inputSchema"],
        } for name, t in TOOLS.items()],
    }


def handle_tools_call(params):
    """Dispatch a tool call to the relevant handler."""
    name = params.get("name") or ""
    args = params.get("arguments") or {}
    tool = TOOLS.get(name)
    if not tool:
        return {
            "content": [{"type": "text", "text": f"Unknown tool: {name}"}],
            "isError": True,
        }
    try:
        result = tool["handler"](args)
    except Exception as e:
        return {
            "content": [{"type": "text", "text": f"Tool error: {e}"}],
            "isError": True,
        }
    # MCP requires tool results to be wrapped in a content array. Text
    # content is the universal currency; some hosts also support image
    # or resource blocks, but read-only fleet queries are always text.
    return {
        "content": [{
            "type": "text",
            "text": json.dumps(result, default=str, indent=2),
        }],
    }


HANDLERS = {
    "initialize":   handle_initialize,
    "tools/list":   handle_tools_list,
    "tools/call":   handle_tools_call,
}


# ── Main loop ──────────────────────────────────────────────────────────────

def main():
    """Read JSON-RPC frames from stdin, dispatch, write responses to
    stdout. Notifications (no `id`) get no response, per spec."""
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except Exception as e:
            # Per JSON-RPC: send a parse error response if we can't read
            # what they sent. We don't know the id, so use null.
            sys.stdout.write(json.dumps({
                "jsonrpc": "2.0", "id": None,
                "error": {"code": -32700, "message": f"Parse error: {e}"},
            }) + "\n")
            sys.stdout.flush()
            continue

        method  = msg.get("method")
        params  = msg.get("params") or {}
        msg_id  = msg.get("id")
        is_notification = (msg_id is None)

        # Notifications get no response (per JSON-RPC 2.0)
        if is_notification:
            # The 'notifications/initialized' that hosts send after the
            # handshake lands here; nothing to do.
            continue

        if method not in HANDLERS:
            response = {
                "jsonrpc": "2.0", "id": msg_id,
                "error": {"code": -32601, "message": f"Method not found: {method}"},
            }
        else:
            try:
                result = HANDLERS[method](params)
                response = {"jsonrpc": "2.0", "id": msg_id, "result": result}
            except Exception as e:
                # Log the traceback to stderr for the operator; return a
                # generic internal-error to the host.
                sys.stderr.write(traceback.format_exc())
                response = {
                    "jsonrpc": "2.0", "id": msg_id,
                    "error": {"code": -32603,
                              "message": f"Internal error: {e}"},
                }

        sys.stdout.write(json.dumps(response) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
