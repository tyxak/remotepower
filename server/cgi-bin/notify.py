"""RemotePower — notification-channel payload builders (webhook / push / ITSM).

Pure, side-effect-free formatters carved out of api.py (same model as
integrations.py / hypervisor.py): every function here turns
(event, title, message, payload, dest) into (body, headers, content_type)
for one downstream service — Discord, Slack, Teams, ntfy, GitHub Issues,
PagerDuty, Opsgenie, Pushover, Telegram, Matrix, Mattermost, Rocket.Chat, Google Chat, Gotify, the generic JSON contract,
and the ITSM ticket adapters (Jira / ServiceNow / Zendesk) — plus the
human-readable _webhook_message() renderer they all share.

No storage, no network, no request context: delivery (SSRF-guarded POST,
rate limiting, DLQ, logging) stays in api.py's _dispatch_one_webhook /
_send_webhook_to_url. api.py injects the few registry-derived lookups via
configure() at import time; tests can inject doubles the same way.
Unit-tested in tests/test_notify_module.py and part of the Makefile
LINT + TYPECHECK baseline.
"""

import json
import math
import re
import time
import urllib.parse
from email.header import Header as _EmailHeader

from textfmt import plural

# ── injected by api.configure() ─────────────────────────────────────────────
SERVER_VERSION = "0"  # api.SERVER_VERSION
WEBHOOK_SCHEMA_VERSION = "1"  # api.WEBHOOK_SCHEMA_VERSION (payload contract)
_RECOVER_EVENTS: frozenset = frozenset()  # events that RESOLVE an alert (PagerDuty action)
_tags_fn = lambda event: "bell"  # noqa: E731 — EVENT_REGISTRY tags lookup
_label_fn = lambda event: ""  # noqa: E731 — EVENT_REGISTRY label lookup
_resolves_fn = (
    lambda event: event
)  # noqa: E731 — the firing event a recover event resolves (EVENT_REGISTRY `resolves`, first target)


def configure(
    server_version, schema_version, recover_events, tags_fn, label_fn=None, resolves_fn=None
):
    """Called once by api.py after the EVENT_REGISTRY derivations exist."""
    global SERVER_VERSION, WEBHOOK_SCHEMA_VERSION, _RECOVER_EVENTS, _tags_fn, _label_fn, _resolves_fn
    SERVER_VERSION = server_version
    WEBHOOK_SCHEMA_VERSION = schema_version
    _RECOVER_EVENTS = frozenset(recover_events)
    _tags_fn = tags_fn
    if label_fn is not None:
        _label_fn = label_fn
    if resolves_fn is not None:
        _resolves_fn = resolves_fn


def _incident_key(event, safe_payload):
    """The identity of the incident an event belongs to at an incident tool: the same string for the failure and for the recovery that closes it.

    8.0.2: the key was built from the CURRENT event name, so the trigger of a host that went offline was `remotepower-device_offline-<id>` and the resolve of the same
    host coming back was `remotepower-device_online-<id>`: the resolve named an incident that was never opened and the real one stayed open for ever. A recover event now
    carries the key of the event it resolves (the first target of its `resolves` entry in EVENT_REGISTRY; a compound recovery closes the first one), so trigger and resolve
    meet. PagerDuty's `dedup_key` and Opsgenie's `alias` are both this string."""
    fired = _resolves_fn(event) if event in _RECOVER_EVENTS else event
    p = safe_payload or {}
    return f"remotepower-{fired}-{p.get('device_id', '')}"[:255]


def _auto_detect_format(url):
    """Guess the format from the URL hostname. Used for legacy webhook_url
    entries that don't carry a `format` field. Operators with the new
    multi-webhook UI pick the format explicitly."""
    try:
        host = (urllib.parse.urlparse(url).hostname or "").lower()
    except Exception:
        return "generic"

    def _host_in(*domains):
        # Anchored host match — exact apex or a real subdomain. Substring
        # checks (`'discord.com' in host`) are spoofable by
        # `discord.com.attacker.tld`, so match the apex or a dotted suffix.
        return any(host == d or host.endswith("." + d) for d in domains)

    if _host_in("discord.com", "discordapp.com"):
        return "discord"
    if _host_in("hooks.slack.com", "slack.com"):
        return "slack"
    if _host_in("api.pushover.net", "pushover.net"):
        return "pushover"
    if _host_in("outlook.office.com", "webhook.office.com", "office.com"):
        return "teams"
    if _host_in("ntfy.sh"):
        return "ntfy"
    if _host_in("events.pagerduty.com", "pagerduty.com"):
        return "pagerduty"
    if _host_in("opsgenie.com"):
        return "opsgenie"
    if _host_in("api.telegram.org", "telegram.org"):
        return "telegram"
    if _host_in("chat.googleapis.com"):
        return "googlechat"
    if _host_in("cloud.mattermost.com"):
        return "mattermost"
    if _host_in("rocket.chat"):
        return "rocketchat"
    return "generic"


# Allowed format adapters — anything else falls back to generic.


# RGB colour of an event's notification: Discord takes the integer, the chat services that paint an attachment
# bar (Mattermost, Rocket.Chat) take it as #RRGGBB. An event that is not listed is blue, or green when it is
# the recovery of an alert.
_EVENT_COLORS = {
    "device_offline": 0xEF4444,
    "device_online": 0x22C55E,
    "monitor_down": 0xEF4444,
    "monitor_up": 0x22C55E,
    "service_down": 0xEF4444,
    "service_up": 0x22C55E,
    "patch_alert": 0xF59E0B,
    "command_queued": 0x3B7EFF,
    "command_executed": 0x3B7EFF,
    "test": 0x7C3AED,
    "container_stopped": 0xEF4444,
    "container_restarting": 0xF59E0B,
    "container_unhealthy": 0xEF4444,
    "image_autoupdate_failed": 0xEF4444,
    "traffic_watch": 0xF59E0B,
    "detection_found": 0xEF4444,
    "ai_hunt_finding": 0xEF4444,
    "security_news_critical": 0xEF4444,
    "security_news_feed_failing": 0xF59E0B,
    "containers_stale": 0xF59E0B,
    "cve_found": 0xEF4444,
    "log_alert": 0xF59E0B,
    "brute_force_detected": 0xEF4444,
    "tls_expiry": 0xF59E0B,
}


def _event_color(event):
    c = _EVENT_COLORS.get(event)
    if c is not None:
        return c
    return 0x22C55E if event in _RECOVER_EVENTS else 0x3B7EFF


# ── text that a host chose (7.4.9) ──────────────────────────────────────────
# An alert is written from what the hosts report: a host's name, a container, a service, a line of a log. Whoever runs on
# the host chose those words, and a chat service acts on some words. A mention pings people, and a labelled link sends them
# to an address the label does not show. Each builder for a service that does either passes the title and the message
# through defuse() first, so the words stay readable and none of them is acted on. The builders that need it, and the
# ones that do not and why, are listed in tests/test_v749_chat_text.py, which fails when a new builder is on neither list.
_ZWSP = "\u200b"  # zero-width space: splits a word in two without showing
# an "@" that opens a word: @channel, @here, @all, @name. "ops@example.org" is not
_MENTION = re.compile(r"(?<!\w)@(?=\w)")
# the ways a Markdown link is written: [text](url), [text][ref] and [ref]: url
_MD_LINK = re.compile(r"\](?=[(\[:])")


def defuse(text, fmt):
    """`text` with what the chat service `fmt` would act on made inert. It reads the same and does nothing.

    slack: the three characters Slack asks every sender to escape (& < >), which also ends <!channel>, <@U123> and
    <url|label>. googlechat: <users/all> and <url|label> are written with a "<". mattermost, rocketchat and github: a
    mention is an "@" that opens a word, a link is Markdown. discord and teams: Markdown links (Discord's mentions are
    switched off in the body instead, see _build_discord_body). telegram: an "@name" in a message pings that user.
    apprise: whatever sits behind the key, so every one of the above at once: mentions, Markdown links and "<" are all made inert.
    """
    s = "" if text is None else str(text)
    if fmt == "slack":
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    if fmt == "googlechat":
        return s.replace("<", "<" + _ZWSP)
    if fmt in ("mattermost", "rocketchat"):
        return _MD_LINK.sub("]" + _ZWSP, _MENTION.sub("@" + _ZWSP, s))
    if fmt == "github":
        return _MD_LINK.sub("]" + _ZWSP, _MENTION.sub("@" + _ZWSP, s)).replace("<", "<" + _ZWSP)
    if fmt == "teams":
        return _MD_LINK.sub("]" + _ZWSP, s).replace("<", "<" + _ZWSP)
    if fmt == "discord":
        return _MD_LINK.sub("]" + _ZWSP, s)
    if fmt == "telegram":
        return _MENTION.sub("@" + _ZWSP, s)
    if fmt == "apprise":
        return _MD_LINK.sub("]" + _ZWSP, _MENTION.sub("@" + _ZWSP, s)).replace("<", "<" + _ZWSP)
    return s


def _build_discord_body(event, title, message):
    body = json.dumps(
        {
            "username": "RemotePower",
            # nothing in the text pings anyone: @everyone, @here, <@id> and <@&role> stay text
            "allowed_mentions": {"parse": []},
            "embeds": [
                {
                    "title": defuse(title, "discord"),
                    "description": defuse(message, "discord"),
                    "color": _EVENT_COLORS.get(event, 0x3B7EFF),
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "footer": {"text": f"RemotePower {SERVER_VERSION}"},
                }
            ],
        }
    ).encode()
    return body, {}, "application/json"


def _build_slack_body(event, title, message):
    body = json.dumps({"text": f"*{defuse(title, 'slack')}*\n{defuse(message, 'slack')}"}).encode()
    return body, {}, "application/json"


def _build_mattermost_body(event, title, message):
    """Mattermost incoming webhook: a bold first line (what a phone push shows) and an attachment whose bar takes
    the event's colour. The webhook URL carries the token, as for Slack."""
    title, message = defuse(title, "mattermost"), defuse(message, "mattermost")
    body = json.dumps(
        {
            "username": "RemotePower",
            "text": f"**{title}**",
            "attachments": [
                {
                    "fallback": f"{title}: {message}"[:500],
                    "color": "#%06X" % _event_color(event),
                    "text": (message or "")[:4000],
                    "footer": f"RemotePower {SERVER_VERSION}",
                }
            ],
        }
    ).encode()
    return body, {}, "application/json"


def _build_rocketchat_body(event, title, message):
    """Rocket.Chat incoming webhook: bold title as the text and the message in a coloured attachment."""
    title, message = defuse(title, "rocketchat"), defuse(message, "rocketchat")
    body = json.dumps(
        {
            "alias": "RemotePower",
            "text": f"*{title}*",
            "attachments": [
                {"color": "#%06X" % _event_color(event), "text": (message or "")[:4000]}
            ],
        }
    ).encode()
    return body, {}, "application/json"


def _build_googlechat_body(event, title, message):
    """Google Chat space webhook: a text message, *bold* title first. A message is cut at 4,000 characters (the
    API accepts 4,096)."""
    body = json.dumps(
        {"text": f"*{defuse(title, 'googlechat')}*\n{defuse(message, 'googlechat')}"[:4000]}
    ).encode()
    return body, {}, "application/json"


# Gotify rings at 4 and above and treats 8 and above as high, so the three levels RemotePower sends (3 normal,
# 4 high, 5 urgent) go out as 5, 8 and 10. The generic body would send the 3, 4 and 5 as they are, which Gotify
# shows as quiet messages.
_GOTIFY_PRIORITY = {3: 5, 4: 8, 5: 10}


def _build_gotify_body(event, title, message, priority):
    """Gotify: POST /message?token=<app token> with title, message and priority. The token is in the URL."""
    gp = _GOTIFY_PRIORITY.get(priority, 3 if isinstance(priority, int) and priority < 3 else 5)
    body = json.dumps({"title": title, "message": (message or "")[:4000], "priority": gp}).encode()
    return body, {}, "application/json"


# Apprise puts one URL scheme in front of ninety-odd services and runs as an API server: POST <server>/notify/<key> takes a title, a body and a
# type (info, success, warning or failure) that the receiving service turns into a colour or an icon. RemotePower's three levels (3 normal, 4 high,
# 5 urgent) become info, warning and failure, and the recovery of an alert is a success.
_APPRISE_TYPE = {3: "info", 4: "warning", 5: "failure"}


def _build_apprise_body(event, title, message, priority):
    """Apprise API: POST /notify/<key> with title, body, type and format. The key is in the URL, like a Slack webhook's token."""
    if event in _RECOVER_EVENTS:
        kind = "success"
    else:
        kind = (
            _APPRISE_TYPE.get(priority, "info")
            if isinstance(priority, int) and not isinstance(priority, bool)
            else "info"
        )
    # Apprise forwards the text to whichever services were set up behind the key (Slack, Discord, Telegram, Matrix...), and each of those
    # acts on some words, so the text goes through the strictest cleaning: see defuse()
    title, message = defuse(title, "apprise"), defuse(message, "apprise")
    body = json.dumps(
        {"title": title[:250], "body": message[:4000], "type": kind, "format": "text"}
    ).encode()
    return body, {}, "application/json"


def _build_teams_body(event, title, message):
    """Microsoft Teams uses MessageCard schema. Severity drives the theme color."""
    title, message = defuse(title, "teams"), defuse(message, "teams")
    severity_colors = {
        "device_offline": "EF4444",
        "monitor_down": "EF4444",
        "service_down": "EF4444",
        "cve_found": "EF4444",
        "brute_force_detected": "EF4444",
        "device_online": "22C55E",
        "monitor_up": "22C55E",
        "service_up": "22C55E",
        "patch_alert": "F59E0B",
        "log_alert": "F59E0B",
        "tls_expiry": "F59E0B",
    }
    body = json.dumps(
        {
            "@type": "MessageCard",
            "@context": "https://schema.org/extensions",
            "summary": title,
            "themeColor": severity_colors.get(event, "3B7EFF"),
            "title": title,
            "text": message,
        }
    ).encode()
    return body, {}, "application/json"


def _build_ntfy_body(event, title, message, priority):
    """ntfy.sh takes a plain-text body + headers for title/priority/tags.

    Priority: RemotePower's scale is ntfy's own: 2 (low), 3 (default), 4 (high) and 5 (urgent). A value off that
    scale goes out as the default. Until 8.0.2 a table for an early 0 to 2 scale sat in front of this, and the two
    events that really carry priority 2 (the controller was upgraded, a flow export resumed) reached ntfy as urgent.
    """
    if isinstance(priority, bool) or not isinstance(priority, int):
        ntfy_prio = 3
    else:
        ntfy_prio = priority if 2 <= priority <= 5 else 3
    body = (message or "").encode()
    headers = {
        "Title": _ascii_header(title),
        "Priority": str(ntfy_prio),
        "Tags": _tags_fn(event),
    }
    return body, headers, "text/plain; charset=utf-8"


def _build_github_body(event, title, message, dest, safe_payload):
    """Create a GitHub issue for the alert.

    v3.3.0: target the GitHub REST API at the URL the operator
    configures (https://api.github.com/repos/<owner>/<repo>/issues).
    Auth uses a fine-grained Personal Access Token stored in the
    destination's `token` field. Returns (None, None, None) when
    the token is missing — caller logs an error.

    The PAT scope needs: `issues:write` on the target repo. Operators
    typically create a fine-grained PAT scoped to one repo.

    Body shape (POST application/json):
      {
        "title":  "<event title>",
        "body":   "<details + JSON payload>",
        "labels": ["remotepower", "<event>", "<severity if set>"]
      }
    """
    pat = str(dest.get("token") or "").strip()
    if not pat:
        return None, None, None
    labels = ["remotepower", str(event)[:32]]
    sev = (safe_payload or {}).get("severity")
    if isinstance(sev, str) and sev:
        labels.append(sev[:32])
    # Compose the issue body — operator-readable details on top, then
    # the raw payload in a fenced JSON block for grep/parse downstream.
    body_md = defuse(message, "github").strip()
    body_md += "\n\n---\n\n"
    body_md += "Raised by RemotePower v" + SERVER_VERSION + "\n\n"
    body_md += "<details><summary>Payload</summary>\n\n```json\n"
    try:
        body_md += json.dumps(safe_payload or {}, indent=2, sort_keys=True)[:8000]
    except Exception:
        body_md += "(payload not serialisable)"
    body_md += "\n```\n\n</details>"
    payload = {
        "title": (title or str(event))[:240],
        "body": body_md[:60000],
        "labels": labels,
    }
    return (
        json.dumps(payload).encode(),
        {
            "Authorization": f"Bearer {pat}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        },
        "application/json",
    )


def _build_pagerduty_body(event, title, message, priority, dest, safe_payload):
    """PagerDuty Events API v2 — trigger (or resolve) an incident.

    The routing/integration key comes from the destination's `routing_key`
    field, falling back to the shared `token` field the UI already exposes.
    Recover events (device_online, service_recover, …) send event_action
    'resolve' against a stable dedup_key so the incident closes itself.
    URL: https://events.pagerduty.com/v2/enqueue. Returns (None,…) if no key."""
    key = (dest.get("routing_key") or dest.get("token") or "").strip()
    if not key:
        return None, None, None
    sev = (
        "critical"
        if priority >= 5
        else "error" if priority >= 4 else "warning" if priority >= 3 else "info"
    )
    action = "resolve" if event in _RECOVER_EVENTS else "trigger"
    p = safe_payload or {}
    dedup = _incident_key(event, p)
    body = json.dumps(
        {
            "routing_key": key,
            "event_action": action,
            "dedup_key": dedup,
            "payload": {
                "summary": (title or message or str(event))[:1024],
                "severity": sev,
                "source": p.get("device_name") or p.get("_server_name") or "RemotePower",
                "custom_details": {"message": message, "event": event},
            },
        }
    ).encode()
    return body, {}, "application/json"


def opsgenie_close_url(url, event, safe_payload):
    """The URL that closes the alert a failure opened, for a recover event: `<alerts URL>/<alias>/close?identifierType=alias` (the alias is the incident key, quoted as one path
    segment). For any other event, the destination's own URL: a failure creates an alert there."""
    if event not in _RECOVER_EVENTS:
        return url
    parts = urllib.parse.urlsplit(url)
    path = (
        parts.path.rstrip("/")
        + "/"
        + urllib.parse.quote(_incident_key(event, safe_payload), safe="")
        + "/close"
    )
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, path, "identifierType=alias", ""))


def _build_opsgenie_body(event, title, message, priority, dest, safe_payload):
    """Opsgenie Alerts API v2 — create an alert, or close it. The API key (GenieKey) comes
    from the destination's `api_key`, falling back to the shared `token` field.
    URL: https://api.opsgenie.com/v2/alerts (or the EU endpoint); a recover event goes to
    that URL's `<alias>/close` (see opsgenie_close_url) with a body of its own. Returns
    (None,…) when no key is set.

    8.0.2: a recovery used to create a second alert (its alias named the recover event), and the first stayed open. The alias is the incident key now, the same for the
    failure and its recovery, and the recovery closes it."""
    key = (dest.get("api_key") or dest.get("token") or "").strip()
    if not key:
        return None, None, None
    p = safe_payload or {}
    if event in _RECOVER_EVENTS:
        close = json.dumps(
            {
                "user": "RemotePower",
                "source": "RemotePower",
                "note": (message or title or str(event))[:25000],
            }
        ).encode()
        return close, {"Authorization": f"GenieKey {key}"}, "application/json"
    pri = "P1" if priority >= 5 else "P2" if priority >= 4 else "P3" if priority >= 3 else "P4"
    body = json.dumps(
        {
            "message": (title or message or str(event))[:130],
            "description": (message or "")[:15000],
            "priority": pri,
            "alias": _incident_key(event, p),
            "source": "RemotePower",
            "tags": ["remotepower", str(event)[:48]],
            "details": {"event": event, "device": p.get("device_name", "")},
        }
    ).encode()
    return body, {"Authorization": f"GenieKey {key}"}, "application/json"


# Pushover reads -2 to 2: 0 is a normal message, 1 is high priority (it comes through the user's quiet hours) and 2 is an
# emergency, which needs a retry and an expire time and repeats until somebody acknowledges it. RemotePower's own scale
# is 2 (low) to 5 (urgent), and nearly every event is 3 (normal), so urgent and high go out as 1 and everything else as
# 0. Never 2: an event would page without end. Until 8.0.2 the table read a 0 to 2 scale no event uses, so every event
# went out at 0 and a warning or a critical alert never came through the quiet hours.
def _pushover_priority(priority):
    if isinstance(priority, bool) or not isinstance(priority, int):
        return 0
    return 1 if priority >= 4 else 0


def _build_pushover_body(event, title, message, priority, dest):
    """Pushover API: POST application/x-www-form-urlencoded with
    token + user + message + optional title/priority.

    Reference: https://pushover.net/api

    Priority (RemotePower 2 to 5 -> Pushover 0 or 1, see _pushover_priority):
      5 (urgent), 4 (high)   -> 1  (high: it comes through quiet hours)
      3 (normal), 2 (low)    -> 0
    Never 2: Pushover priority 2 needs retry/expire and escalates to the emergency tier with a mandatory
    acknowledgement.
    """
    token = str(dest.get("pushover_token") or "").strip()
    user = str(dest.get("pushover_user") or "").strip()
    if not token or not user:
        return None, None, None
    form = {
        "token": token,
        "user": user,
        "title": title[:250],
        "message": (message or title)[:1024],
        "priority": str(_pushover_priority(priority)),
    }
    body = urllib.parse.urlencode(form).encode()
    return body, {}, "application/x-www-form-urlencoded"


# ── v5.0.0: lightweight ITSM ticket adapters (Jira / ServiceNow / Zendesk) ───
# These POST a create-ticket payload to the provider's REST API using HTTP Basic
# auth from the destination's `itsm_user` + `itsm_secret`. They're wired to the
# on-ACK opt-in (open a ticket when an operator acknowledges an alert). The
# response is parsed for the new ticket's id/url (see _parse_itsm_response) and
# stored on the alert so the UI can link straight to it.
ITSM_FORMATS = ("jira", "servicenow", "zendesk")


def _itsm_basic(user, secret, zendesk=False):
    import base64

    if not secret:
        return None
    ident = f"{user}/token" if zendesk else user
    return "Basic " + base64.b64encode(f"{ident}:{secret}".encode()).decode()


def _build_jira_body(event, title, message, dest):
    """Jira Cloud/Server: POST <base>/rest/api/2/issue. Needs a project key +
    user(email)/secret(API token). issuetype defaults to Task."""
    proj = str(dest.get("jira_project") or "").strip()
    auth = _itsm_basic(
        str(dest.get("itsm_user") or "").strip(), str(dest.get("itsm_secret") or "").strip()
    )
    if not (proj and auth):
        return None, None, None
    itype = (dest.get("jira_issuetype") or "Task").strip() or "Task"
    body = json.dumps(
        {
            "fields": {
                "project": {"key": proj},
                "summary": (title or str(event))[:250],
                "description": message or "",
                "issuetype": {"name": itype},
            }
        }
    ).encode()
    return body, {"Authorization": auth}, "application/json"


def _build_servicenow_body(event, title, message, dest):
    """ServiceNow: POST <base>/api/now/table/incident. user/secret basic auth."""
    auth = _itsm_basic(
        str(dest.get("itsm_user") or "").strip(), str(dest.get("itsm_secret") or "").strip()
    )
    if not auth:
        return None, None, None
    body = json.dumps(
        {
            "short_description": (title or str(event))[:160],
            "description": message or "",
        }
    ).encode()
    return body, {"Authorization": auth, "Accept": "application/json"}, "application/json"


def _build_zendesk_body(event, title, message, dest):
    """Zendesk: POST <base>/api/v2/tickets.json. email/token basic auth."""
    auth = _itsm_basic(
        str(dest.get("itsm_user") or "").strip(),
        str(dest.get("itsm_secret") or "").strip(),
        zendesk=True,
    )
    if not auth:
        return None, None, None
    body = json.dumps(
        {
            "ticket": {
                "subject": (title or str(event))[:250],
                "comment": {"body": message or ""},
            }
        }
    ).encode()
    return body, {"Authorization": auth}, "application/json"


# ── v6.4.2: closing the loop ────────────────────────────────────────────────
# The adapters above POST a create-ticket call on alert ACK, stamp the new
# ticket's id/url on the alert, and stop. Nothing ever read the ticket's state
# back, commented on it, transitioned it, or deduped a second ticket for the
# same alert. The product already closes this loop for its OWN tickets —
# tickets_handlers resolves the linked alert when an internal ticket moves to
# resolved — so external ITSM was the one ticket path that did not participate.
#
# The orphan case: a patch_alert that auto-heals (RemotePower re-evaluates and
# auto-resolves it) left an open Jira issue nobody would ever close.
#
# A COMMENT is the universal move; a transition is not. Every Jira workflow
# names its transitions differently and they are addressed by numeric id, so
# closing one requires configuration the operator has to supply. Commenting
# always works, always tells the engineer looking at the ticket what happened,
# and never fails because someone renamed a workflow step.


def build_itsm_close(fmt, dest, ticket_ref, ticket_id, message):
    """(method, url_suffix, body, headers) for "this alert resolved", or None.

    `ticket_id` is the provider's ADDRESSABLE id where that differs from the
    human reference (ServiceNow's sys_id vs its INC number) — addressing a
    ServiceNow incident by its number does not work.
    """
    user = str(dest.get("itsm_user") or "").strip()
    secret = str(dest.get("itsm_secret") or "").strip()
    ref = str(ticket_ref or "").strip()
    if not ref:
        return None
    if fmt == "jira":
        auth = _itsm_basic(user, secret)
        if not auth:
            return None
        return (
            "POST",
            f"/rest/api/2/issue/{urllib.parse.quote(ref, safe='')}/comment",
            json.dumps({"body": message}).encode(),
            {"Authorization": auth},
        )
    if fmt == "servicenow":
        auth = _itsm_basic(user, secret)
        sid = str(ticket_id or "").strip()
        if not (auth and sid):
            return None
        # state 6 = Resolved. PATCH rather than a comment: ServiceNow's incident
        # table takes the resolution inline, and leaving an incident open with a
        # work note is not "closed" to anyone reading a queue.
        return (
            "PATCH",
            f"/api/now/table/incident/{urllib.parse.quote(sid, safe='')}",
            json.dumps(
                {"state": "6", "close_notes": message, "close_code": "Resolved by caller"}
            ).encode(),
            {"Authorization": auth, "Accept": "application/json"},
        )
    if fmt == "zendesk":
        auth = _itsm_basic(user, secret, zendesk=True)
        if not auth:
            return None
        return (
            "PUT",
            f"/api/v2/tickets/{urllib.parse.quote(ref, safe='')}.json",
            json.dumps(
                {"ticket": {"status": "solved", "comment": {"body": message, "public": False}}}
            ).encode(),
            {"Authorization": auth},
        )
    return None


def itsm_close_message(alert, by):
    """What the engineer looking at the ticket needs to know."""
    what = alert.get("title") or alert.get("event") or "alert"
    who = f" by {by}" if by and by != "auto" else " automatically"
    host = alert.get("device_name") or alert.get("device_id") or ""
    where = f" on {host}" if host else ""
    return (
        f"RemotePower alert resolved{who}: {what}{where}. "
        f"Reference {alert.get('alertid') or alert.get('id') or '?'}."
    )


def _parse_itsm_response(fmt, url, raw):
    """Extract {ticket_ref, ticket_url} from a provider's create-ticket response."""
    try:
        data = json.loads((raw or b"").decode("utf-8", "replace"))
    except Exception:
        return None
    if not isinstance(data, dict):
        return None
    u = urllib.parse.urlparse(url)
    base = f"{u.scheme}://{u.netloc}"
    try:
        if fmt == "jira":
            key = data.get("key")
            if key:
                return {
                    "ticket_ref": str(key),
                    "ticket_id": str(key),
                    "ticket_url": f"{base}/browse/{key}",
                }
        elif fmt == "servicenow":
            res = data.get("result") or {}
            num, sid = res.get("number"), res.get("sys_id")
            if num:
                link = f"{base}/nav_to.do?uri=incident.do?sys_id={sid}" if sid else ""
                # v6.4.2: sys_id is what the close PATCH addresses; the INC
                # number is only the human reference and cannot be PATCHed.
                return {"ticket_ref": str(num), "ticket_id": str(sid or ""), "ticket_url": link}
        elif fmt == "zendesk":
            t = data.get("ticket") or {}
            tid = t.get("id")
            if tid:
                return {
                    "ticket_ref": str(tid),
                    "ticket_id": str(tid),
                    "ticket_url": t.get("url") or f"{base}/agent/tickets/{tid}",
                }
    except Exception:
        return None
    return None


# ── HTTP header text must be ASCII ───────────────────────────────────────────
# An HTTP header is latin-1 at best, and ntfy/Gotify substitute "?" for
# anything they cannot represent. Our notification titles are full of
# typographic characters — the em dash alone appears ~103 times in the message
# builders — so a perfectly good title arrived on the phone as
# "SIEM audit forwarding recovered ? 12 spooled entries".
#
# The BODY is unaffected (JSON, or text/plain;charset=utf-8) and keeps the real
# typography, which is what email, Slack and the web UI render. Only the header
# copy is folded down to ASCII, and only these characters — the ones actually
# used in this codebase — are transliterated, so the result reads naturally
# instead of losing information:
_HEADER_TRANSLIT = {
    "\u2014": "-",  # — em dash
    "\u2013": "-",  # – en dash
    "\u2026": "...",  # … ellipsis
    "\u2192": "->",  # → rightwards arrow
    "\u2194": "<->",  # ↔ left-right arrow
    "\u2265": ">=",  # ≥
    "\u2264": "<=",  # ≤
    "\u2260": "!=",  # ≠
    "\u00b7": "-",  # · middle dot
    "\u00d7": "x",  # × multiplication sign
    "\u00b0": " deg",  # ° degree
    "\u2018": "'",
    "\u2019": "'",  # curly single quotes
    "\u201c": '"',
    "\u201d": '"',  # curly double quotes
    "\u00a0": " ",  # non-breaking space
}


def _ascii_header(value):
    """A header-safe rendering of `value`.

    Transliterates the typography above, then — only if something non-ASCII
    remains, e.g. a device named in Chinese or a hostname with accents — falls
    back to RFC 2047 encoding, which ntfy documents support for and which is
    lossless. Never silently drops characters, and never emits a bare "?".
    """
    s = "".join(_HEADER_TRANSLIT.get(ch, ch) for ch in str(value))
    # v6.4.3: the function is named for header safety, so make it actually
    # deliver that rather than relying on the caller. http.client already
    # rejects a header value containing CR or LF, so this is not the control
    # that stops header injection — but a function called _ascii_header that
    # hands back an embedded newline is a trap for the next caller, and the
    # RFC 2047 arm below emits its own folding newlines, which would have to
    # be special-cased by anyone reasoning about this.
    s = s.replace("\r", " ").replace("\n", " ")
    try:
        s.encode("ascii")
        return s
    except UnicodeEncodeError:
        # Single-line: the default folds long values across lines, and a header
        # this feeds is set programmatically, not written into a MIME document.
        return _EmailHeader(s, "utf-8").encode(maxlinelen=10000, linesep=" ")


def _build_generic_body(event, title, message, priority, safe_payload):
    """Generic JSON body + push-friendly extension headers. Catches anything
    that isn't a recognised hosted service — your homelab Gotify, an internal
    aggregator, custom scripts via webhook.site, etc."""
    body = json.dumps(
        {
            "schema_version": WEBHOOK_SCHEMA_VERSION,  # v5.4.1 (E4): payload contract version
            "event": str(event)[:64],
            "ts": int(time.time()),
            "title": title,
            "message": message,
            "priority": priority,
            **safe_payload,
        }
    ).encode()
    headers = {
        "X-Title": _ascii_header(title),
        "X-Priority": str(priority),
        "X-Tags": _tags_fn(event),
    }
    return body, headers, "application/json"


def _build_telegram_body(event, title, message, dest):
    """Telegram Bot API: POST https://api.telegram.org/bot<TOKEN>/sendMessage —
    the bot token lives in the destination URL (like a Slack/Discord webhook
    URL); chat_id is a non-secret destination field."""
    chat_id = str(dest.get("telegram_chat_id") or "").strip()
    if not chat_id:
        return None, None, None
    title, message = defuse(title, "telegram"), defuse(message, "telegram")
    text = (f"{title}\n\n{message}" if title else (message or str(event)))[:4000]
    body = json.dumps(
        {
            "chat_id": chat_id,
            "text": text,
            "disable_web_page_preview": True,
        }
    ).encode()
    return body, {}, "application/json"


def _build_matrix_body(event, title, message, dest):
    """Matrix Client-Server API: POST <homeserver>/_matrix/client/v3/rooms/
    <room>/send/m.room.message — the room is in the destination URL; the access
    token is a masked destination field sent as a bearer header."""
    token = str(dest.get("matrix_token") or "").strip()
    if not token:
        return None, None, None
    text = (f"{title}\n\n{message}" if title else (message or str(event)))[:8000]
    # An event that carries "m.mentions" is read for the people it names and for nobody else; without it a client falls
    # back to scanning the text for a name or "@room".
    body = json.dumps({"msgtype": "m.text", "body": text, "m.mentions": {}}).encode()
    return body, {"Authorization": f"Bearer {token}"}, "application/json"


def _num(v):
    """A figure as a person writes it: 100.0 is 100, 412.5 stays, 1536.0 is 1,536."""
    try:
        f = float(v)
    except (TypeError, ValueError, OverflowError):
        return str(v)
    if not math.isfinite(f):
        return str(v)
    return f"{f:,.0f}" if f == int(f) else f"{f:,.1f}"


# 7.4.9: what the share in a metric alert of the kinds iowait and steal is a share of
_CPU_TIME_PHRASE = {"iowait": "went to waiting for storage", "steal": "was taken by the hypervisor"}


def drive_phrase(payload):
    """Which drive an alert is about, for v7.4.4 (#54): 'Pool disk 2 (/dev/sdd, sn WD-1234)' when the
    drive has a name, the device when it has not, and the alert's target (the serial) as a last resort.
    """
    disk = payload.get("disk") or payload.get("target") or "?"
    name = payload.get("disk_name")
    if not name:
        return str(disk)
    serial = payload.get("serial")
    return f"{name} ({disk}, sn {serial})" if serial else f"{name} ({disk})"


def container_resource_phrase(payload):
    """What a container is doing over its line, for container_resource_high (v7.4.3, #50):
    'CPU 412.5% (alert at 100%)', 'memory 94% of its limit (alert at 90%)',
    'memory 1,536 MB (alert at 1,024 MB)'."""
    p = payload or {}
    value, line = _num(p.get("value", "?")), _num(p.get("threshold", "?"))
    metric = p.get("metric")
    if metric == "memory_mb":
        return f"memory {value} MB (alert at {line} MB)"
    if metric == "memory":
        return f"memory {value}% of its limit (alert at {line}%)"
    return f"CPU {value}% (alert at {line}%)"


def news_hosts_phrase(payload):
    """The sentence a critical news alert adds when it names the hosts its software is on (8.0.2): ` Hosts: a, b, c and 4 more.`, or an empty string for an alert that names none.
    The names are the ones the alert carries (at most ten) and `host_count` says how many hosts there are in all; a count that is not a whole number at least as big as the
    list is read as the length of the list."""
    names = payload.get("hosts") if isinstance(payload, dict) else None
    names = (
        [str(n).strip()[:64] for n in names if isinstance(n, str) and n.strip()][:10]
        if isinstance(names, list)
        else []
    )
    if not names:
        return ""
    total = payload.get("host_count")
    total = (
        total
        if isinstance(total, int) and not isinstance(total, bool) and total >= len(names)
        else len(names)
    )
    more = f" and {total - len(names)} more" if total > len(names) else ""
    return f" {'Hosts' if total > 1 else 'Host'}: {', '.join(names)}{more}."


def _webhook_message(event, payload):
    """Build a human-readable message string for push notifications."""
    # Prefer the friendly hostname; only fall back to the internal device_id
    # when neither name nor device_name is present (some events — e.g.
    # drift_detected — carry device_name, not name).
    name = payload.get("name") or payload.get("device_name") or payload.get("device_id", "unknown")
    if event == "device_offline":
        return f'{name} went offline (last seen: {_ts_fmt(payload.get("last_seen", 0))})'
    elif event == "device_online":
        return f"{name} is back online"
    elif event in ("vpn_client_connected", "vpn_client_disconnected", "vpn_handshake_stale"):
        cn = payload.get("client_name") or payload.get("client_id") or "client"
        tn = payload.get("tunnel_name") or "?"
        verbs = {
            "vpn_client_connected": "connected",
            "vpn_client_disconnected": "disconnected",
            "vpn_handshake_stale": "handshake went stale",
        }
        return f'WG Access client "{cn}" on tunnel "{tn}" {verbs.get(event, event)}'
    elif event in ("ticket_opened", "ticket_resolved"):
        # portal/email tickets have no device — never fall through to the
        # generic device-name fallback (it rendered "ticket_opened: unknown")
        who = payload.get("requester") or payload.get("assignee") or ""
        src = payload.get("source") or ""
        verb = "opened" if event == "ticket_opened" else "resolved"
        msg = (
            f'Ticket #RP{int(payload.get("number") or 0):06d} '
            f'"{str(payload.get("subject") or "")[:80]}" {verb}'
        )
        if who:
            msg += f" by {who}"
        if src and src not in ("operator",):
            msg += f" via {src}"
        if payload.get("site_name"):
            msg += f' — site {payload.get("site_name")}'
        elif payload.get("device_name"):
            msg += f' — {payload.get("device_name")}'
        return msg
    elif event == "ticket_sla_breached":
        return (
            f'Ticket #RP{int(payload.get("number") or 0):06d} '
            f'"{str(payload.get("subject") or "")[:80]}" (P{payload.get("priority", 4)}) '
            f"breached its SLA target"
            + (
                f' — assigned to {payload.get("assignee")}'
                if payload.get("assignee")
                else " — unassigned"
            )
        )
    elif event == "command_queued":
        return f'{payload.get("actor", "system")} queued "{payload.get("command", "?")}" on {name}'
    elif event == "command_executed":
        return f'{name} executed "{payload.get("command", "?")}"'
    elif event == "patch_alert":
        return f'{name} has {payload.get("upgradable", "?")} pending updates (threshold: {payload.get("threshold", "?")})'
    elif event == "cve_found":
        sev_summary = f'{payload.get("critical", 0)} critical, {payload.get("high", 0)} high'
        return f'{name}: {payload.get("count", "?")} new CVEs ({sev_summary})'
    elif event == "image_cve_critical":
        return (
            f'{name}: {payload.get("critical", 0)} critical and {payload.get("high", 0)} high CVEs in the images of its '
            f'containers ({payload.get("count", "?")} images with a critical one)'
        )
    elif event == "image_cve_cleared":
        return f"{name}: no critical CVEs left in the images of its containers"
    elif event == "monitor_down":
        return f'Monitor "{payload.get("label", "?")}" ({payload.get("type", "?")}: {payload.get("target", "?")}) is DOWN — {payload.get("detail", "")}'
    elif event == "monitor_up":
        return f'Monitor "{payload.get("label", "?")}" ({payload.get("type", "?")}: {payload.get("target", "?")}) recovered'
    elif event == "service_down":
        return f'{name}: {payload.get("unit", "?")} is {payload.get("active", "down")} (was {payload.get("previous", "active")})'
    elif event == "service_up":
        return f'{name}: {payload.get("unit", "?")} is active again'
    elif event == "custom_check_failed":
        msg = f'{name}: check "{payload.get("check_name", "?")}" failed' + (
            f' — {payload.get("output")}' if payload.get("output") else ""
        )
        # v6.4.0: baseline-holding checks (file_hash / dir_baseline / multi-path
        # file checks / job_fresh) fail because a WATCHED BASELINE changed — the
        # remedy is accepting or resetting it, and operators reported not
        # knowing where that lives. Keep the literal type tuple in sync with
        # checks.BASELINE_CHECK_TYPES (guardrail-tested; notify stays
        # api-import-free by design).
        if payload.get("check_type") in (
            "dir_baseline",
            "file_hash",
            "egress_baseline",
            "auth_new_source",
        ):
            msg += (
                " · If this change is legitimate, accept it as the new "
                "baseline: Monitoring → Checks → this host's row → "
                '"Accept change" (or "Reset baseline").'
            )
        return msg
    elif event == "custom_check_recovered":
        return f'{name}: check "{payload.get("check_name", "?")}" recovered'
    elif event == "log_alert":
        # v2.1.1: include the first matched line in the message. Field
        # report: "pattern matched 1 times" is useless on its own — the
        # operator wants to see WHICH line tripped the rule so they can
        # decide if it's a real alert or noise. We truncate aggressively
        # (200 chars) because Discord/Slack message limits + multi-line
        # journald entries can blow up the embed.
        sample = payload.get("sample") or []
        head = f'{name}/{payload.get("unit", "?")}: pattern "{payload.get("pattern", "")}" matched {plural(payload.get("count", "?"), "time", "times")}'
        if isinstance(sample, list) and sample:
            first = str(sample[0]).strip().replace("\n", " ")
            if len(first) > 200:
                first = first[:200] + "…"
            head += f"\n→ {first}"
            extra = len(sample) - 1
            if extra > 0:
                head += f'\n(+ {extra} more matching line{"s" if extra > 1 else ""})'
        return head
    # ── v1.11.4: container events ──────────────────────────────────────────
    elif event == "container_stopped":
        return (
            f'{name}: container "{payload.get("container", "?")}" '
            f'({payload.get("runtime", "?")}) stopped '
            f'(was {payload.get("previous_status", "?")}, now {payload.get("status", "gone")})'
        )
    elif event == "container_restarting":
        return (
            f'{name}: container "{payload.get("container", "?")}" '
            f'restarted {plural(payload.get("delta", "?"), "time", "times")} since last report '
            f'(total restart_count={payload.get("restart_count", "?")})'
        )
    elif event == "container_unhealthy":
        # 7.4.9: the application behind the container says it does not serve. The failing check's own
        # output is the first thing anyone asks for, so it rides in the message.
        head = f'{name}: container "{payload.get("container", "?")}" ({payload.get("runtime", "?")}) is unhealthy'
        streak = payload.get("health_streak")
        if isinstance(streak, int) and not isinstance(streak, bool) and streak > 0:
            head += f' ({plural(streak, "failed check", "failed checks")} in a row)'
        why = str(payload.get("output") or "").strip()
        if why:
            head += f"\n→ {why[:240]}"
        # 8.0.0: the container's own last log lines, when the administrator asked for them (the server has already masked and capped them)
        log = payload.get("log")
        shown = [str(x)[:200] for x in log[-10:] if str(x).strip()] if isinstance(log, list) else []
        if shown:
            head += f"\nLast {plural(len(shown), 'log line', 'log lines')}:\n" + "\n".join(shown)
        return head
    elif event == "image_autoupdate_failed":
        # 8.0.0: the sweep that follows an automatic image update says which update it was and what it found
        return f'{name}: the automatic update of {payload.get("label", "?")} did not work: {payload.get("detail", "")}'
    elif event == "traffic_watch":
        # 8.0.0: a host's connection matched the Traffic watch list; the detail names the direction, the port and, where it may, the entry
        prog = f' by {payload["process"]}' if payload.get("process") else ""
        return f'{name}: {payload.get("ip", "?")} port {payload.get("port", "?")}{prog}: {payload.get("detail", "")}'
    elif event == "detection_found":
        # 8.0.0: a Detections rule's own sentence names the host and what it saw; the title already says it is a detection
        return str(payload.get("detail") or f"{name}: a detection rule found something")
    elif event == "ai_hunt_finding":
        # 8.0.4: the finding's title, the model's reason and what was blocked
        return f'{name}: {payload.get("detail") or "the AI hunt found something in the logs"}'
    elif event == "security_news_critical":
        # 8.0.2: the headline and where it came from, why it counts, and the link on the end for a channel that shows no fields
        src = f' ({payload["source"]})' if payload.get("source") else ""
        link = f' {payload["url"]}' if payload.get("url") else ""
        return f'{payload.get("title") or "A critical flaw was reported"}{src}: {payload.get("detail", "")}{news_hosts_phrase(payload)}{link}'
    elif event == "container_healthy":
        c = f'{name}: container "{payload.get("container", "?")}"'
        return {
            "gone": f"{c} is no longer running, so its health alert is closed",
            "excluded": f"{c} is excluded from monitoring, so its health alert is closed",
            "unchecked": f"{c} no longer reports a health check, so its alert is closed",
        }.get(payload.get("reason"), f"{c} passes its health check again")
    elif event == "container_resource_high":
        return f'{name}: container "{payload.get("container", "?")}" {container_resource_phrase(payload)}'
    elif event == "container_resource_ok":
        res = {"cpu": "CPU", "memory": "memory", "memory_mb": "memory"}.get(
            payload.get("metric"), "resource"
        )
        c = f'{name}: container "{payload.get("container", "?")}"'
        return {
            "gone": f"{c} is no longer running (or is excluded), so its {res} alert is closed",
            "off": f"{c} has its {res} line switched off, so the alert is closed",
        }.get(payload.get("reason"), f"{c} back under its {res} line")
    elif event == "containers_stale":
        return (
            f'{name}: no container report for {payload.get("age_minutes", "?")} '
            f'minutes (TTL: {payload.get("ttl_minutes", "?")} min). '
            f'Last seen {_ts_fmt(payload.get("reported_at", 0))}.'
        )
    # ── v1.11.10: metric thresholds ────────────────────────────────────────
    elif event in ("metric_warning", "metric_critical"):
        kind = payload.get("kind", "?")
        target = payload.get("target", "")
        sev = "CRITICAL" if event == "metric_critical" else "WARNING"
        # v7.4.3 (#49): how busy a disk is, as a share of the time.
        if kind == "diskio" and target:
            return (
                f"{name}: {sev} — disk {target} busy {_num(payload.get('value', '?'))}% of the time "
                f"(threshold: {_num(payload.get('threshold', '?'))}%)"
            )
        # v7.4.4 (#54): a drive over one of its temperature lines.
        if kind == "drivetemp" and target:
            return (
                f"{name}: {sev} — drive {drive_phrase(payload)} at {_num(payload.get('value', '?'))}°C "
                f"(threshold: {_num(payload.get('threshold', '?'))}°C)"
            )
        # 7.4.9: the share of the CPU time that went to waiting for storage, or to the hypervisor.
        if kind in ("iowait", "steal"):
            return (
                f"{name}: {sev} — {_num(payload.get('value', '?'))}% of the CPU time "
                f"{_CPU_TIME_PHRASE[kind]} (threshold: {_num(payload.get('threshold', '?'))}%)"
            )
        # Disk has a target (mount path); other kinds don't.
        if kind == "disk" and target:
            return (
                f"{name}: {sev} — disk {target} at "
                f'{payload.get("value", "?")}% '
                f'(threshold: {payload.get("threshold", "?")}%)'
            )
        if kind == "cpu":
            return (
                f"{name}: {sev} — load avg "
                f'{payload.get("value", "?")} on {payload.get("cpu_count", "?")} '
                f'CPUs (threshold ratio: {payload.get("threshold", "?")})'
            )
        return (
            f"{name}: {sev} — {kind} at "
            f'{payload.get("value", "?")}% (threshold: {payload.get("threshold", "?")}%)'
        )
    elif event == "metric_recovered":
        kind = payload.get("kind", "?")
        target = payload.get("target", "")
        if kind == "diskio" and target:
            return f"{name}: disk {target} busy share back to {_num(payload.get('value', '?'))}%"
        if kind == "drivetemp" and target:
            return (
                f"{name}: drive {drive_phrase(payload)} back to {_num(payload.get('value', '?'))}°C"
            )
        if kind in ("iowait", "steal"):
            return f"{name}: the share of the CPU time that {_CPU_TIME_PHRASE[kind]} is back to {_num(payload.get('value', '?'))}%"
        if kind == "disk" and target:
            return f"{name}: disk {target} recovered to " f'{payload.get("value", "?")}%'
        if kind == "cpu":
            return f'{name}: cpu load recovered to {payload.get("value", "?")}'
        return f'{name}: {kind} recovered to {payload.get("value", "?")}%'
    elif event == "test":
        return f'This is a test notification from RemotePower ({payload.get("server_version", "?")}). If you see this, webhooks are working!'
    # ── v2.5.0: custom monitoring scripts ─────────────────────────────────
    elif event == "custom_script_fail":
        out = str(payload.get("output", "")).strip()
        snippet = f" — {out[:120]}" if out else ""
        # 7.4.9: a script read as a plugin names its state (WARNING, CRITICAL or UNKNOWN); a two-state script FAILED
        what = (
            str(payload.get("state") or "").upper()
            if payload.get("state") in ("warning", "critical", "unknown")
            else "FAILED"
        )
        return f'{name}: script "{payload.get("script_name", "?")}" {what} (exit {payload.get("rc", "?")}){snippet}'
    elif event == "business_service_down":
        # 7.4.9: a business service is made of parts; the message says which of them are the trouble
        word = "degraded" if payload.get("state") == "warning" else "DOWN"
        parts = payload.get("parts")
        ratio = f' ({payload.get("parts_ok", "?")} of {parts} parts up)' if parts else ""
        why = str(payload.get("detail") or "").strip()
        return f'Business service "{payload.get("service_name") or name}" is {word}{ratio}' + (
            f" — {why[:200]}" if why else ""
        )
    elif event == "business_service_up":
        return f'Business service "{payload.get("service_name") or name}" is up again'
    elif event == "custom_script_recover":
        return f'{name}: script "{payload.get("script_name", "?")}" recovered (OK)'
    elif event == "config_drift":
        sections = payload.get("sections", [])
        sec_str = ", ".join(sections[:5]) if sections else "unknown"
        return f"{name}: host config drift in {sec_str}"
    elif event == "drift_detected":
        verb = (
            "removed"
            if not payload.get("exists", True)
            else "added" if payload.get("reason") == "file_added" else "changed"
        )
        return f'{name}: watched file {payload.get("path", "?")} {verb}'
    elif event == "tls_expiry":
        host = payload.get("host", "?")
        days = payload.get("days_left", "?")
        sev = payload.get("severity", "warning")
        return f'{host}: certificate expires in {days} day{"s" if days != 1 else ""} ({sev})'
    elif event == "reboot_required":
        return f"{name}: pending reboot — /run/reboot-required exists"
    elif event == "snapshot_old":
        vm = payload.get("vm_name", payload.get("vmid", "?"))
        snap = payload.get("snap_name", "?")
        days = payload.get("days_old", "?")
        return f'Proxmox snapshot "{snap}" on {vm} is {days} days old'
    elif event == "new_port_detected":
        port = payload.get("port", "?")
        proto = payload.get("proto", "tcp")
        proc = payload.get("process", "")
        extra = f" ({proc})" if proc else ""
        return f"{name}: new listening port {proto}/{port}{extra}"
    elif event == "ssh_key_added":
        user = payload.get("user", "?")
        fp = payload.get("fingerprint", "")
        extra = f" fingerprint {fp}" if fp else ""
        return f"{name}: SSH key added for user {user}{extra}"
    elif event == "persistence_added":
        sample = payload.get("sample") or []
        first = f" — {sample[0]}" if isinstance(sample, list) and sample else ""
        return f'{name}: {payload.get("detail", "new startup entry")}{first}'
    elif event == "persistence_unread":
        sample = payload.get("sample") or []
        first = f" — {sample[0]}" if isinstance(sample, list) and sample else ""
        return f'{name}: {payload.get("detail", "a startup place was not read whole")}{first}'
    elif event == "os_support_ending":
        return f'{name}: {payload.get("detail", "the support for its operating system ends soon")}'
    elif event == "os_support_ended":
        return (
            f'{name}: {payload.get("detail", "its operating system is out of support")}: '
            "its vendor issues no more security updates for it"
        )
    elif event == "os_support_restored":
        return f"{name}: its operating system is supported again"
    elif event == "sql_support_ended":
        return f'{name}: SQL Server out of support — {payload.get("detail", "a release that gets no more security updates")}'
    elif event == "sql_support_restored":
        return f"{name}: no instance of SQL Server is out of support any more"
    elif event == "browser_extension_risky":
        return (
            f'{name}: browser extension to review — {payload.get("detail", "one deserves a look")}'
        )
    elif event == "browser_extension_cleared":
        return f"{name}: no browser extension deserves a look any more"
    elif event == "brute_force_detected":
        unit = payload.get("unit", "?")
        src_ip = payload.get("source_ip", "?")
        count = payload.get("count", "?")
        return f"{name}: {count} failed login attempts from {src_ip} on {unit}"
    elif event == "backup_stale":
        label = payload.get("label", payload.get("path", "?"))
        age_h = payload.get("age_hours", "?")
        max_h = payload.get("max_age_hours", "?")
        return f'{name}: backup "{label}" is {age_h}h old (threshold: {max_h}h)'
    elif event == "port_exposed_world":
        proc = payload.get("process", "")
        extra = f" ({proc})" if proc else ""
        return (
            f'{name}: {payload.get("proto","tcp")}/{payload.get("port","?")} '
            f"is exposed to the world — bound to "
            # nosec B104 — a DISPLAY default inside the alert TEXT, not a
            # listener address: "…is exposed to the world — bound to 0.0.0.0".
            # (This module is pure formatting; the purity gate in
            # tests/test_notify_module.py enforces that.)
            f'{payload.get("addr","0.0.0.0")}{extra}'  # nosec B104
        )
    elif event == "software_policy_violation":
        return f'{name}: software policy — {payload.get("detail", payload.get("rule","?"))}'
    elif event == "storage_degraded":
        return (
            f'{name}: storage pool {payload.get("pool","?")} is '
            f'{payload.get("state","degraded")} ({payload.get("kind","")})'
        )
    elif event == "storage_recovered":
        return f'{name}: storage pool {payload.get("pool","?")} returned to healthy'
    elif event == "scrub_overdue":
        return (
            f'{name}: pool {payload.get("pool","?")} scrub is '
            f'{payload.get("age_days","?")} days old'
        )
    elif event == "login_new_source":
        return (
            f'{name}: login by {payload.get("user","?")} from new source '
            f'{payload.get("source","?")}'
        )
    elif event == "firewall_changed":
        return (
            f'{name}: host firewall ({payload.get("backend","?")}) ruleset '
            f'changed — now {payload.get("rules","?")} rules'
        )
    elif event == "db_integrity_failed":
        return (
            "SQLite integrity_check failed — the database may be corrupt. "
            f'Restore from a backup. Detail: {payload.get("detail","?")}'
        )
    elif event == "mount_issue":
        _iw = (
            "is stalled (server not responding)"
            if payload.get("issue") == "stalled"
            else "is not mounted"
        )
        return f'{name}: mount {payload.get("path","?")} ' f'({payload.get("fstype","?")}) {_iw}'
    elif event == "timer_failed":
        act = payload.get("activates", "")
        extra = f" → {act}" if act else ""
        return f'{name}: scheduled job {payload.get("unit","?")} failed{extra}'
    elif event == "timer_failed_cleared":
        return f'{name}: scheduled job {payload.get("unit","?")} recovered'
    elif event == "unit_flapping_cleared":
        return f'{name}: unit {payload.get("unit","?")} stopped flapping'
    elif event == "container_restarting_cleared":
        return f'{name}: container {payload.get("container","?")} stopped restart-looping'
    elif event == "snapshot_recovered":
        return f'{name}: {payload.get("vm_name","?")} snapshots now current'
    elif event == "mailbox_recovered":
        return f'{name}: mailbox {payload.get("path","?")} back below threshold'
    elif event == "disk_predict_fail":
        eta = payload.get("eta_days")
        when = f" (~{eta}d to failure)" if isinstance(eta, int) else ""
        return (
            f'{name}: disk {payload.get("disk","?")} predicted to fail{when} — '
            f'{payload.get("reason","SMART trend")}'
        )
    elif event == "ups_on_battery":
        return (
            f'{name}: UPS {payload.get("ups","?")} on battery '
            f'(battery {payload.get("battery_pct","?")}%)'
        )
    elif event == "ups_on_line":
        return f'{name}: UPS {payload.get("ups","?")} back on line power'
    elif event == "temp_high":
        return (
            f'{name}: {payload.get("sensor","sensor")} at {payload.get("temp_c","?")}°C '
            f'(threshold {payload.get("threshold_c","?")}°C)'
        )
    elif event == "temp_normal":
        return f"{name}: temperature back to normal"
    elif event == "clock_skew":
        return f"{name}: clock skew — " + (
            "not synchronised"
            if payload.get("synced") is False
            else f'offset {payload.get("offset_ms","?")}ms'
        )
    elif event == "clock_synced":
        return f"{name}: clock back in sync"
    elif event == "gateway_unreachable":
        return f'{name}: default gateway {payload.get("gateway","?")} not responding'
    elif event == "gateway_reachable":
        return f"{name}: default gateway reachable again"
    elif event == "oom_detected":
        return f"{name}: kernel OOM-killer fired" + (
            f' (killed {payload.get("process")})' if payload.get("process") else ""
        )
    elif event == "cert_file_expiring":
        return (
            f'{name}: certificate {payload.get("path","?")} expires in '
            f'{payload.get("days","?")} days'
        )
    elif event == "rogue_uid0":
        return (
            f'{name}: account {payload.get("user","?")} has UID 0 '
            f"(root-equivalent) — verify it is expected"
        )
    elif event == "empty_password_account":
        # v6.4.2: `detail` already says whether it has a login shell and what to
        # do; the generic fallback would have read "empty_password_account:
        # unknown", which is the whole reason this branch exists.
        return f'{name}: {payload.get("detail") or "an account has a blank password"}'
    elif event == "empty_password_cleared":
        return f"{name}: no blank-password accounts remain"
    elif event == "integration_metric_alert":
        # v6.4.2: fleet-level (no device) — the generic fallback would read
        # "integration_metric_alert: unknown".
        return (
            f'{payload.get("label","?")}: {payload.get("metric","?")} is '
            f'{payload.get("value","?")} ({payload.get("op","gt")} '
            f'{payload.get("threshold","?")})'
        )
    elif event == "integration_metric_recovered":
        return (
            f'{payload.get("label","?")}: {payload.get("metric","?")} is '
            f'back within its threshold ({payload.get("value","?")})'
        )
    elif event in (
        "sweep_failing",
        "sweep_recovered",
        "sidecar_down",
        "sidecar_recovered",
        "mitigation_unverified",
        "notify_dest_failing",
        "notify_dest_recovered",
        "security_news_feed_failing",
        "security_news_feed_recovered",
    ):
        # v6.4.2: control-plane health. Fleet-level, so `name` is the server and
        # the generic fallback would read "sweep_failing: unknown".
        return str(payload.get("detail") or _generic_message(event, payload))
    elif event == "server_upgraded":
        # v6.4.2: fleet-level — `name` is the server, and the generic fallback
        # would read "server_upgraded: unknown".
        return (
            f'RemotePower upgraded from {payload.get("from", "?")} to ' f'{payload.get("to", "?")}'
        )
    elif event == "snmp_trap_received":
        # v6.4.2: the generic fallback rendered "sw-core: Snmp trap received"
        # with no OID and no MIB name at all — an operator woken by this had
        # to go and look up what fired. Lead with the matched rule or the
        # resolved MIB label, whichever exists.
        who = payload.get("rule") or payload.get("oid_label") or ""
        n = payload.get("count", 1)
        head = f"{who} on {name}" if who else f"SNMP trap from {name}"
        return (
            f'{head}: {plural(n, "trap", "traps")}, OID {payload.get("oid", "?")} = '
            f'{payload.get("value", "?")}'
        )
    elif event == "audit_forward_failed":
        # Fleet-level. Lead with the count, because the compliance question is
        # "how much of the audit log is missing from the SIEM", not "is it down".
        n = payload.get("backlog", 0)
        msg = (
            f'{n} audit entr{"y" if n == 1 else "ies"} could not be delivered '
            f"to the SIEM and are spooled for retry"
        )
        if payload.get("dropped"):
            msg += f' — {payload["dropped"]} already dropped past the spool cap'
        if payload.get("error"):
            msg += f' ({payload["error"]})'
        return msg
    elif event == "audit_forward_recovered":
        n = payload.get("delivered", 0)
        return (
            f"SIEM audit forwarding recovered — {n} spooled entr"
            f'{"y" if n == 1 else "ies"} delivered'
        )
    elif event == "priv_group_added":
        return (
            f'{name}: {payload.get("user","?")} gained privileged-group '
            f"membership (sudo/wheel/Administrators) — verify it was intentional"
        )
    elif event == "usb_device_added":
        return f'{name}: {payload.get("detail", "a USB device was connected")}'
    elif event == "integration_down":
        # Integrations carry no device name — title off the integration label,
        # else the message fell through to "integration_down: unknown".
        return f'Integration "{payload.get("label", "?")}" is unhealthy' + (
            f' — {payload.get("detail")}' if payload.get("detail") else ""
        )
    elif event == "integration_recovered":
        return f'Integration "{payload.get("label", "?")}" recovered'
    elif event == "github_new_issue":
        num = payload.get("number")
        return (
            f'New GitHub issue {f"#{num} " if num else ""}in '
            f'{payload.get("repo", "?")}: {payload.get("title", "?")}'
        )
    elif event == "ip_blacklisted":
        return (
            f'IP {payload.get("ip","?")} is listed on '
            f'{plural(payload.get("listed_count","?"), "blocklist", "blocklists")}: {payload.get("blocklists","?")}'
        )
    elif event == "ip_blacklist_cleared":
        return f'IP {payload.get("ip","?")} is no longer blocklisted'
    elif event == "resolver_unhealthy":
        return (
            f'DNS name {payload.get("rtype","?")} {payload.get("target","?")} stopped '
            f'resolving ({payload.get("fail_count",0)} fail / '
            f'{payload.get("nxdomain_count",0)} NXDOMAIN of {payload.get("total",0)})'
        )
    elif event == "resolver_recovered":
        return f'DNS name {payload.get("rtype","?")} {payload.get("target","?")} resolves again'
    elif event == "fail2ban_ban":
        _fn = payload.get("new_count") or 1
        return (
            f'{name}: fail2ban jail {payload.get("jail","?")} banned '
            f'{payload.get("first_ip","?")}'
            + (f" (+{_fn - 1} more new this cycle)" if _fn > 1 else "")
        )
    elif event == "failed_unit":
        _un = payload.get("new_count") or 1
        return f'{name}: systemd unit {payload.get("unit","?")} entered the failed state' + (
            f" (+{_un - 1} more new this cycle)" if _un > 1 else ""
        )
    elif event == "failed_unit_cleared":
        _cn = payload.get("cleared_count") or 1
        return f'{name}: systemd unit {payload.get("unit","?")} left the failed state' + (
            f" (+{_cn - 1} more)" if _cn > 1 else ""
        )
    # v6.2.2 — no hand-written branch: prefer the fire-site's human `detail` over
    # a bare "event: host" so a webhook/push consumer still gets an explanation.
    # (The notification TITLE separately carries the event's registry title.)
    _dtl = payload.get("detail") if isinstance(payload, dict) else None
    if _dtl:
        # `name` above falls back to the word "unknown"; a fleet-level event has no host to name
        _host = payload.get("name") or payload.get("device_name") or payload.get("device_id")
        return f"{_host}: {_dtl}" if _host else str(_dtl)
    # No hand-written branch and no `detail`: say what the event IS, in the words the Settings
    # page and the Alerts inbox already use for it (its registry label, which is also what the
    # dictionary translates), then add up to three facts the payload carries. The raw event id is
    # only a last resort, for an event nobody registered.
    return _generic_message(event, payload)


# What the generic message adds after the event's own description. Keys are tried in this order and
# the first three the payload carries are shown, each worded to read without its key. Facts are
# listed from "what it is about" to "what to judge it by" to "why".
_FACTS = (
    ("unit", "{}"),
    ("service", "{}"),
    ("container", "container {}"),
    ("image", "image {}"),
    ("pool", "pool {}"),
    ("process", "process {}"),
    ("iface", "interface {}"),
    ("mount", "{}"),
    ("path", "{}"),
    ("paths", "{}"),
    ("target", "{}"),
    ("disk", "disk {}"),
    ("disks", "disks {}"),
    ("ups", "UPS {}"),
    ("domain", "{}"),
    ("check_name", 'check "{}"'),
    ("vm_name", "VM {}"),
    ("snap_name", "snapshot {}"),
    ("rule", "rule {}"),
    ("rule_name", 'rule "{}"'),
    ("jail", "jail {}"),
    ("label", '"{}"'),
    ("package", "package {}"),
    ("cve_id", "{}"),
    ("user", "user {}"),
    ("target_user", "user {}"),
    ("tunnel_name", 'tunnel "{}"'),
    ("client_name", 'client "{}"'),
    ("script_name", 'script "{}"'),
    ("site", "site {}"),
    ("tag", "tag {}"),
    ("ip", "{}"),
    ("new_ip", "now {}"),
    ("old_ip", "was {}"),
    ("source_ip", "from {}"),
    ("mac", "{}"),
    ("days_left", "{} days left"),
    ("eta_days", "about {} days left"),
    ("age_hours", "{} h old"),
    ("upgradable", "{} updates pending"),
    ("ce", "{} correctable"),
    ("ue", "{} uncorrectable"),
    ("new_ce", "{} new correctable"),
    ("new_ue", "{} new uncorrectable"),
    ("score", "score {}"),
    ("grade", "grade {}"),
    ("state", "{}"),
    ("status", "{}"),
    ("level", "level {}"),
    ("value", "{}"),
    ("threshold", "threshold {}"),
    ("reason", "{}"),
    ("error", "{}"),
    ("issue", "{}"),
    ("requester", "requested by {}"),
)
_FACT_LIMIT = 3


def _fact_text(v):
    """A payload value as short text, or None if there is nothing to say."""
    if v is None or isinstance(v, bool) or v == "" or v == [] or v == {}:
        return None
    if isinstance(v, (list, tuple)):
        items = [str(x) for x in v[:3] if x not in (None, "")]
        if not items:
            return None
        return ", ".join(items) + ("…" if len(v) > 3 else "")
    if isinstance(v, float):
        return f"{v:g}"
    if isinstance(v, dict):
        return None
    return " ".join(str(v).split())[:80]


def _generic_message(event, payload):
    """`<host>: <what the event is> — <fact> · <fact>` for an event with no branch of its own."""
    payload = payload if isinstance(payload, dict) else {}
    host = payload.get("name") or payload.get("device_name") or payload.get("device_id")
    label = (_label_fn(event) or "").strip() or event.replace("_", " ").capitalize()
    head = f"{host}: {label}" if host else label
    facts, seen = [], {str(host)}
    for key, fmt in _FACTS:
        text = _fact_text(payload.get(key))
        if text is None or text in seen:  # the host's own name, or already said
            continue
        seen.add(text)
        facts.append(fmt.format(text))
        if len(facts) >= _FACT_LIMIT:
            break
    return head + (" — " + " · ".join(facts) if facts else "")


def _ts_fmt(ts):
    """Format a unix timestamp to human-readable string."""
    if not ts:
        return "never"
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(ts)))
    except Exception:
        return str(ts)
