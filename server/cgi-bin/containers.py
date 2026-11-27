"""
RemotePower container awareness — v1.11.0.

Stores container/pod listings reported by agents on heartbeat. This
module is storage-only — it surfaces "is `nginx-proxy` running and how
many times has it restarted" without anyone needing to SSH in. Lifecycle
actions (start / stop / restart / fetch logs, Docker & Podman) queue to
the agent elsewhere (handle_device_container_action); RemotePower still
doesn't build, deploy, or exec into containers — that's Portainer /
k9s / kubectl's job.

Three runtimes supported by detection-on-the-agent-side:
  - Docker  (``docker ps --format '{{json .}}'``)
  - Podman  (``podman ps --format json``)
  - Kubernetes (``kubectl get pods --all-namespaces -o json``)

The agent picks whatever is detected and posts a normalised list in the
heartbeat body under ``containers``. The shape is identical regardless
of runtime — runtime difference is just a tag.

Storage:
  ``/var/lib/remotepower/containers.json``

  ``{device_id -> {ts: <unix>, items: [<container>, ...]}}``

  Last-write-wins. We do NOT keep history — the next heartbeat overwrites
  the previous list. Container state changes too often for a rolling
  buffer to be useful, and "show me when this restarted" is answered
  cheaply by ``restart_count`` deltas.

Per-device cap: 100 items. Some users run a lot of containers; some run
the same image 30 times in different namespaces; either way, the
heartbeat body shouldn't be unbounded. The agent enforces the cap as
well, but the server enforces it again as a defence in depth.
"""

from __future__ import annotations

import re
from typing import Any

import container_audit

# Hard caps applied at the server-side validation layer. The agent applies
# the same caps before posting; we duplicate here so a misbehaving agent
# can't bloat containers.json.
MAX_CONTAINERS_PER_DEVICE = 100
MAX_CONTAINER_NAME_LEN = 256
MAX_CONTAINER_IMAGE_LEN = 512
MAX_CONTAINER_DIGEST_LEN = 256
MAX_CONTAINER_STATUS_LEN = 64
MAX_CONTAINER_NAMESPACE_LEN = 128
MAX_PORT_STRING_LEN = 128
MAX_PORTS_PER_CONTAINER = 20
# What an unhealthy container's failing health check printed (7.4.9). The agent cuts it at 240 as well.
MAX_HEALTH_OUTPUT_LEN = 240
# 8.0.0: a container's own last log lines, sent for an unhealthy one when the administrator asked for them. The agent cuts to these
# limits and they are enforced again here, since the agent's own are not trusted.
MAX_HEALTH_LOG_LINES = 10
MAX_HEALTH_LOG_LINE_LEN = 200

# Allowed runtime tags. Anything else falls through to 'unknown'.
ALLOWED_RUNTIMES = ("docker", "podman", "kubernetes", "unknown")

# v1.11.4: how old a container report can be before we consider it stale
# and surface that in the UI / fire a webhook. 900s = 15 minutes, which
# leaves comfortable headroom over the agent's CONTAINER_CHECK_EVERY=5
# polls (≈5 minutes at default 60s poll). Servers can override via the
# ``container_stale_ttl`` config key.
DEFAULT_STALE_TTL = 900


def is_stale(reported_at: int, now: int, ttl: int = DEFAULT_STALE_TTL) -> bool:
    """Return True if a container report is older than ``ttl`` seconds.

    Args:
        reported_at: Unix timestamp from the last heartbeat that posted
            containers. Zero means "never reported", which counts as stale.
        now: Current Unix time.
        ttl: Threshold in seconds. Reports older than this are stale.

    Returns:
        True if ``reported_at`` is missing or older than ``now - ttl``.
    """
    if not reported_at:
        return True
    try:
        return (int(now) - int(reported_at)) > int(ttl)
    except (TypeError, ValueError):
        return True


def _str(value: Any, cap: int) -> str:
    """Coerce to string, strip, truncate. Returns empty for None/non-str."""
    if value is None:
        return ""
    s = str(value).strip()
    return s[:cap] if len(s) > cap else s


def _clean_text(value: Any, cap: int) -> str:
    """One line of text: control characters become spaces, runs of white space collapse, then the cap."""
    if value is None:
        return ""
    s = "".join(" " if (ord(ch) < 32 or ord(ch) == 127) else ch for ch in str(value))
    s = " ".join(s.split())
    return s[:cap] if len(s) > cap else s


def _clean_lines(value: Any, max_lines: int, cap: int) -> list:
    """A list of short single-line strings: the last `max_lines` non-empty ones, each cleaned like any other text from an agent and cut to
    `cap`. Anything that is not a list is no lines."""
    if not isinstance(value, list):
        return []
    out = [s for s in (_clean_text(v, cap) for v in value if isinstance(v, str)) if s]
    return out[-max_lines:]


def _int_or_zero(value: Any) -> int:
    """Coerce to non-negative int. Anything weird becomes 0.

    NB: int(float('inf')) raises OverflowError, not ValueError — and json.loads
    parses non-standard `Infinity`/`NaN` by default, so a buggy/hostile agent CAN
    send them. Catch OverflowError too, or the whole container normaliser crashes.
    """
    try:
        n = int(value)
        return n if n >= 0 else 0
    except (TypeError, ValueError, OverflowError):
        return 0


def _float_or_zero(value: Any) -> float:
    """v6.1.2: coerce to a non-negative FINITE float. Anything weird — including
    inf/nan (which json.loads accepts as Infinity/NaN) — becomes 0, which is
    docker's own encoding of "no limit", so a bad value degrades to the truthful
    'unlimited' rather than passing inf through as a nonsensical cap."""
    try:
        n = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    # inf and nan are not sane limits. `n == n` is False only for nan; the
    # inequalities reject the infinities. Avoids importing math for one check.
    if n != n or n in (float('inf'), float('-inf')) or n < 0:
        return 0.0
    return n


def _pct_or_none(value: Any, top: float = 100.0):
    """Coerce to a clamped 0-`top` float, or None if absent/unparseable/not finite. Used for
    container cpu_percent / mem_percent, which the agent may omit (no `stats`).

    v7.4.3: NaN and infinity are None. They used to pass through as NaN (the clamp compares
    False both ways), and a NaN in the store is a reading nothing can compare."""
    if value is None:
        return None
    try:
        f = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if f != f or f in (float('inf'), float('-inf')):
        return None
    if f < 0:
        return 0.0
    return top if f > top else f


# docker stats reports CPU per core: a container using four cores reads 400%. The clamp to 100 that
# the memory share needs hid a container pegging two cores from every line an operator could set.
_CPU_PCT_TOP = 6400.0


def _normalize_runtime(runtime: Any) -> str:
    """Map agent-reported runtime string to one of ALLOWED_RUNTIMES."""
    if not runtime:
        return "unknown"
    r = str(runtime).strip().lower()
    if r in ("docker", "podman", "kubernetes", "k8s", "kube"):
        return "kubernetes" if r in ("k8s", "kube") else r
    return "unknown"


_HEALTH_IN_STATUS = re.compile(r"\((healthy|unhealthy|health: starting)\)")


def _from_docker_row(item: dict) -> dict:
    """A row of ``docker ps --format '{{json .}}'`` in the keys of a normalised record.

    The Linux agent reshapes each row before it sends it (``_docker_listing``); the Windows agent sends the rows as the
    docker CLI prints them, with capitalised keys (``Names``, ``Image``, ``Status``, ``Ports``, ``Labels``). Until 8.0.2
    those rows were read for lowercase keys, found no name and were dropped, so a Windows host never listed a container.
    This is the one place that reads the capitalised spelling, and it follows what ``_docker_listing`` does: the image
    splits at its last colon when that colon is not part of a registry port, the ports are the comma separated text
    split up, the health is the word in brackets in the status, and the compose folder comes from the project label."""
    image_full = str(item.get("Image") or "")
    if ":" in image_full and "/" not in image_full.rsplit(":", 1)[1]:
        image, tag = image_full.rsplit(":", 1)
    else:
        image, tag = image_full, ""
    status = str(item.get("Status") or item.get("State") or "")
    found = _HEALTH_IN_STATUS.search(status)
    labels: dict[str, str] = {}
    for pair in str(item.get("Labels") or "").split(","):
        key, eq, value = pair.partition("=")
        if eq and key.strip():
            labels[key.strip()] = value
    return {
        "name": item.get("Names") or item.get("Name") or "",
        "image": image,
        "tag": tag,
        "status": status,
        "health": found.group(1).replace("health: ", "") if found else "",
        "runtime": "docker",
        "compose_dir": labels.get("com.docker.compose.project.working_dir", ""),
        "ports": [p.strip() for p in str(item.get("Ports") or "").split(",") if p.strip()][:MAX_PORTS_PER_CONTAINER],
    }


def _canonical(item: dict) -> dict:
    """The record with the keys a normalised container has: a raw ``docker ps`` row is converted, anything else is left as it is.
    A key that is already in the normalised spelling wins over the one converted from the row."""
    if item.get("name") or not (item.get("Names") or item.get("Name")):
        return item
    return {**_from_docker_row(item), **{k: v for k, v in item.items() if isinstance(k, str) and k[:1].islower()}}


def normalize_container(item: Any) -> dict | None:
    """Validate and normalise a single container record from a heartbeat.

    Returns ``None`` if the input is unusable (caller should skip it
    rather than 400 the whole heartbeat — partial data is better than
    no data).

    The expected shape is loose on purpose: the agent normalises across
    three different runtimes' output formats, and we don't want
    server-side validation to be brittle when the agent has done its
    best with weird Docker JSON.
    """
    if not isinstance(item, dict):
        return None
    item = _canonical(item)
    name = _str(item.get("name"), MAX_CONTAINER_NAME_LEN)
    if not name:
        return None
    image = _str(item.get("image"), MAX_CONTAINER_IMAGE_LEN)
    tag = _str(item.get("tag"), 128)
    repo_digest = _str(item.get("repo_digest"), MAX_CONTAINER_DIGEST_LEN)
    status = _str(item.get("status"), MAX_CONTAINER_STATUS_LEN)
    namespace = _str(item.get("namespace"), MAX_CONTAINER_NAMESPACE_LEN)
    runtime = _normalize_runtime(item.get("runtime"))

    # Ports come as a list of strings ("443/tcp", "80:8080/tcp", etc.)
    raw_ports = item.get("ports") or []
    ports: list[str] = []
    if isinstance(raw_ports, list):
        for p in raw_ports[:MAX_PORTS_PER_CONTAINER]:
            ps = _str(p, MAX_PORT_STRING_LEN)
            if ps:
                ports.append(ps)

    return {
        "name": name,
        "image": image,
        "tag": tag,
        "repo_digest": repo_digest,
        "status": status,
        "namespace": namespace,
        "runtime": runtime,
        # v3.9.0: compose project working dir (from the agent's label parse),
        # so the server can offer a one-click pull+recreate update.
        "compose_dir": _str(item.get("compose_dir"), 512),
        "ports": ports,
        "started_at": _int_or_zero(item.get("started_at")),
        "uptime_seconds": _int_or_zero(item.get("uptime_seconds")),
        "restart_count": _int_or_zero(item.get("restart_count")),
        # v3.4.2: the agent already reports these (docker health substring +
        # `docker stats`), but the normaliser used to drop them so the UI could
        # never show a container's health badge or live CPU/mem. Preserve them.
        "health": _str(item.get("health"), 32),
        # 7.4.9: the output of the latest failing health check and the run of failures, sent for an
        # unhealthy container only. Control characters are removed here too: the text reaches the
        # alert inbox, e-mail and webhook bodies, and a hostile agent could put anything in it.
        "health_output": _clean_text(item.get("health_output"), MAX_HEALTH_OUTPUT_LEN),
        "health_streak": min(_int_or_zero(item.get("health_streak")), 100000),
        "health_log": _clean_lines(item.get("health_log"), MAX_HEALTH_LOG_LINES, MAX_HEALTH_LOG_LINE_LEN),
        "cpu_percent": _pct_or_none(item.get("cpu_percent"), _CPU_PCT_TOP),
        "mem_percent": _pct_or_none(item.get("mem_percent")),
        "mem_usage": _str(item.get("mem_usage"), 48),
        # v6.1.2: the configured LIMITS (0 = unlimited, docker's own convention).
        # Usage without a limit is half a story: "using 3 GB" means something
        # entirely different capped at 4 GB vs uncapped — an uncapped container
        # can OOM the whole host, which is how a homelab box actually falls over.
        # This normaliser is a whitelist; an unlisted key never reaches the UI.
        "mem_limit_bytes": _int_or_zero(item.get("mem_limit_bytes")),
        "cpu_limit_cores": _float_or_zero(item.get("cpu_limit_cores")),
        # 7.4.9: how the container was started, for the hardening audit (container_audit.py); None when the agent could
        # not inspect it. Validated and capped there, because it is data from the host.
        "audit": container_audit.clean_facts(item.get("audit")),
    }


def normalize_listing(items: Any) -> list[dict]:
    """Validate, normalise, and cap a heartbeat's container list.

    Args:
        items: The agent's ``containers`` field. Expected to be a list,
            but we tolerate ``None`` and unexpected types by returning
            an empty list.

    Returns:
        Up to :data:`MAX_CONTAINERS_PER_DEVICE` normalised records,
        ordered as received. Invalid entries are dropped silently.
    """
    if not isinstance(items, list):
        return []
    out: list[dict] = []
    for item in items[:MAX_CONTAINERS_PER_DEVICE]:
        n = normalize_container(item)
        if n is not None:
            out.append(n)
    return out


def summarise(items: list[dict], restarting_min: int = 5) -> dict:
    """Return aggregate counts for the device-list overview.

    Used by the Devices page sidebar / CMDB list to show
    "12 containers (10 running, 2 stopped)" without sending the full
    list. Light enough to compute on every devices-list request.

    Args:
        items: A device's normalised container list.

    Returns:
        Dict with ``total``, ``running``, ``stopped``, ``restarting``,
        ``unhealthy`` (running, with a failing health check) and
        ``by_runtime`` (dict of runtime -> count).
    """
    total = len(items)
    running = 0
    stopped = 0
    restarting = 0
    unhealthy = 0
    by_runtime: dict[str, int] = {}
    for c in items:
        status = str(c.get("status") or "").lower()
        # Status strings vary by runtime — be permissive
        if any(t in status for t in ("running", "up ", "up\t", "ready")):
            running += 1
        elif any(t in status for t in ("exited", "stopped", "dead", "terminated")):
            stopped += 1
        if c.get("restart_count", 0) >= restarting_min:
            restarting += 1
        if c.get("health") == "unhealthy" and not any(t in status for t in ("exited", "stopped", "dead", "terminated")):
            unhealthy += 1
        rt = c.get("runtime") or "unknown"
        by_runtime[rt] = by_runtime.get(rt, 0) + 1
    return {
        "total": total,
        "running": running,
        "stopped": stopped,
        "restarting": restarting,
        "unhealthy": unhealthy,
        "by_runtime": by_runtime,
    }
