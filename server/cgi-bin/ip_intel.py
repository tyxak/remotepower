"""IP threat intelligence — AbuseIPDB and SniffCat, pure helpers.

When the brute-force detector sees a source address cross its threshold, the
sweep in ip_intel_handlers.py can:

  * LOOK UP the address with AbuseIPDB and SniffCat and keep the answer
    (confidence score, report count, country, network owner);
  * REPORT it back to either service (opt-in, off by default); and
  * BLOCK it on the host that was attacked (opt-in, off by default), for a
    limited time, through the normal guarded command queue.

This module holds everything worth testing without a network: request
building and response parsing for both services, the category mapping, the
report comment, the merged verdict, the never-block rules and the firewall
commands. It is stdlib-only and never opens a socket; the caller passes an
HTTP function in.

API facts this module relies on (checked against each service's docs):

  AbuseIPDB v2   https://api.abuseipdb.com/api/v2
    GET  /check?ipAddress=&maxAgeInDays=     header `Key`
         -> {"data": {"abuseConfidenceScore", "totalReports", "countryCode",
                      "isp", "usageType", "domain", "isWhitelisted", ...}}
    POST /report  form: ip, categories="18,22", comment (<= 1024 chars),
                       timestamp (optional, ISO 8601: when the attack happened)
         The same address may be reported once per 15 minutes; a repeat is
         refused with HTTP 429 and "You can only report the same IP address
         once in 15 minutes."

  SniffCat v1    https://api.sniffcat.com/api/v1
    GET  /check?ip=                          header `X-Secret-Token`
         -> {"success", "status", "abuseConfidenceScore"}
    POST /report  JSON: {ip, categories: [..], comment (>= 10 chars)}
         The same address may be reported once per 20 minutes. A repeat and a
         rate limit share one answer, HTTP 429, so the two cannot be told apart.
         There is no timestamp field.
"""

import ipaddress
import json
import re
import time
import urllib.parse

import threat_evidence

PROVIDERS = ('abuseipdb', 'sniffcat')
PROVIDER_LABELS = {'abuseipdb': 'AbuseIPDB', 'sniffcat': 'SniffCat'}

ABUSEIPDB_BASE = 'https://api.abuseipdb.com/api/v2'
SNIFFCAT_BASE = 'https://api.sniffcat.com/api/v1'
# NetAPI's list of compromised addresses of the last 48 hours (8.0.5, issue #66): plain text, one IPv4 address a line, no account,
# CC BY 4.0, rebuilt every hour. Every entry attacked NetAPI's own honeypot: the list page, privacy policy and terms say so (the last
# two since 2026-12-26). A source of the Edge blocklist only; nothing is looked up or reported there.
NETAPI_LIST_URL = 'https://netapi.com/api2/netapi-compromised-ips.txt'

# What kind of attack the detector saw → each service's category ids.
#   AbuseIPDB: 14 port scan, 15 hacking, 18 brute-force, 21 web app attack, 22 SSH
#   SniffCat:   4 port scan, 11 hacking, 17 brute-force, 18 SSH/SFTP, 21 HTTP/HTTPS
CATEGORIES = {
    'ssh': {'abuseipdb': [18, 22], 'sniffcat': [17, 18]},
    'web': {'abuseipdb': [18, 21], 'sniffcat': [17, 21]},
    'other': {'abuseipdb': [18], 'sniffcat': [17]},
}

# Defaults for the operator-tunable policy (config `ip_intel`).
DOWNLOADS_PER_DAY = 4   # blacklist downloads a day for each service, unless the operator says otherwise (AbuseIPDB's free plan allows five)
LIMIT_KINDS = ('lookups', 'reports', 'downloads')
BUDGET_VERSION = 2     # the day's counts in the store: 2 counts only the requests a service answered (1 also counted the ones it did not)


DEFAULTS = {
    'lookup_enabled': False,
    'report_enabled': False,
    'block_enabled': False,
    'block_min_score': 90,        # merged confidence needed to block
    'block_edge_hosts': False,    # also block edge-found addresses on every Linux agent
    'block_confirmed': False,     # also block an address fail2ban, CrowdSec or a honeypot already banned, whatever its score (8.0.1)
    'block_ttl_hours': 24,        # blocks lift themselves after this
    'block_max_per_hour': 20,     # per host; a cap on a runaway
    'report_min_count': 10,       # failed attempts seen before reporting
    'report_listed_after': 3,     # blocked hits from a reputation-listed address before it is reported (0 = never)
    'report_waf_after': 1,        # WAF refusals on a host before an address is reported
    'cache_hours': 24,            # how long a lookup answer is reused
    'daily_lookup_budget': 900,   # per provider; AbuseIPDB's free tier is 1000
    'daily_report_budget': 900,   # per provider; reports have their own daily limit
    # Limits of one service's own (8.0.1). None uses the general number above (lookups and reports) or DOWNLOADS_PER_DAY, so an
    # installation that sets none behaves as before. Each service says what it allows: AbuseIPDB's free plan is about 1,000
    # lookups and reports and 5 blacklist downloads a day, and another plan or service allows far more.
    'limit_abuseipdb_lookups': None, 'limit_sniffcat_lookups': None,
    'limit_abuseipdb_reports': None, 'limit_sniffcat_reports': None,
    'limit_abuseipdb_downloads': None, 'limit_sniffcat_downloads': None,
    'report_comment': '',         # '' = the default text below
    'report_samples': False,      # end a report about a web attack with up to three of the requests the logs showed (8.0.1)
    'never_block': [],            # extra CIDRs that are never blocked (or reported)
    # What is never REPORTED, and nothing else: an ignored address can still be looked up
    # and blocked, so ignoring can only ever do less in public, never leave a host less
    # protected. `never_block` is the stronger list: it stops both.
    'ignore_addresses': [],       # addresses and networks that are never reported
    'ignore_classes': [],         # attack classes: an address is not reported when this is all it did
    'sensor_enabled': False,      # Linux agents read web server, WAF, fail2ban and CrowdSec logs
    'sensor_paths': [],           # extra log files for them, each under /var/log
    'sensor_samples': True,       # the agents also send up to three samples of what an address asked for (path without its query string, status) (8.0.1)
    'appliance_enabled': False,   # read the syslog of firewalls and routers (v7.4.0)
    # The edge feeds (v7.3.0): the server reads Cloudflare's firewall events and
    # the honeypot Worker's log with a read-only API token and queues what they
    # say like a host's sensor does. Reporting only; nothing here blocks.
    'edge_enabled': False,
    'edge_cf_events': True,       # Cloudflare firewall events (needs Zone: Analytics: Read)
    'edge_trap': True,            # the honeypot Worker's log (needs Workers Observability: Read)
    'edge_account_id': '',        # 32 hex digits; needed for the Worker's log
    'edge_zone_ids': [],          # empty = every zone the token can read
    'edge_workers': ['trap-sink'],
    'edge_poll_minutes': 10,
    'edge_count_list_rules': False,   # count refusals by a rule that also blocks an IP list
    'edge_report_after': 1,       # Cloudflare refusals by an attack mechanism before an address is reported
    'edge_planted_decides': False,    # a planted credential used, or a decoy sign-in, is reported at once
    'edge_bait_decides': True,        # one hit on a bait path (.env, .git, a dump) is reported at once
    # The edge blocklist (v7.3.0): RemotePower keeps one Cloudflare IP list in step with
    # the sources below, with a token of its own that can edit lists. Off until asked for.
    'edgelist_enabled': False,
    'edgelist_name': 'remotepower_blocklist',
    'edgelist_own': True,             # what RemotePower itself found
    'edgelist_own_score': 75,         # ... that scored this or was reported,
    'edgelist_own_days': 14,          # ... and was seen within this many days
    'edgelist_abuseipdb': True,       # AbuseIPDB's blacklist, through the key already saved
    'edgelist_abuseipdb_conf': 75,
    'edgelist_abuseipdb_limit': 8000,
    'edgelist_sniffcat': True,        # SniffCat's blacklist, through the key already saved
    'edgelist_sniffcat_conf': 80,
    'edgelist_sniffcat_limit': 2000,
    'edgelist_netapi': False,         # NetAPI's list: no key, so it is asked for by name; the server downloads it and netapi.com sees its address
    'edgelist_netapi_limit': 5000,    # ... and the most addresses taken from it (the list has tens of thousands and no scores)
    'edgelist_always': [],            # the operator's own addresses and ranges
    'edgelist_hours': 6,              # how often the list is made to match
    'edgelist_max': 10000,            # the most the list may hold; the account's other lists come off it
}

# The edge feeds queue their evidence under these ids, which are not hosts: there
# is nothing to block them on, and only the operator who set the feeds up sees
# them. The `edge:` prefix is not a shape a device id can have.
EDGE_DEVICES = {'edge:cloudflare': 'Cloudflare edge', 'edge:trap': 'Edge honeypot'}

_MAX_COMMENT = 1000
EXAMPLES_MAX = 3              # requests an operator who turned examples on may see at the end of a report
_MIN_COMMENT = 10             # SniffCat refuses anything shorter
_TEMPLATE_MAX = 300

# What a report says unless the operator writes their own. The placeholders are
# counts and the kind of attack, never a host name or a user name, because the
# text is public on both services:
#   {what}     'SSH', 'web login', 'web' ...        (short noun)
#   {count}    attempts seen
#   {minutes}  the time window
#   {attack}   'SQL injection and path traversal'   (fixed phrases only)
#   {seen_by}  'web server log and WAF'             (fixed phrases only)
# One standard text for every report. {attack} names what was seen, so "brute
# force" is in the message only when that is what happened. The address that only
# the brute-force counter knows fills {attack} and {seen_by} from the two tables
# below; one the host's logs described fills them from threat_evidence.
REPORT_COMMENT_DEFAULT = ('{attack}: {count} attempts within {minutes} minutes, '
                          'seen by {seen_by} (reported by RemotePower)')
# Earlier defaults. Each called every report "brute force", which most of what the
# logs find is not. None of them is ever stored (saving a default stores nothing),
# but a Settings page opened before an upgrade can still post one back, and it has
# to read as "the default" rather than become the operator's own wording.
RETIRED_COMMENT_DEFAULTS = (
    '{what} brute force: {count} failed attempts within {minutes} minutes (reported by RemotePower)',
)
COMMENT_PLACEHOLDERS = ('what', 'count', 'minutes', 'attack', 'seen_by')
# The brute-force counter counts failed SSH logins, and on the web it counts POSTs
# to wp-login.php and xmlrpc.php plus ANY 401 or 403, which is not only logins.
_LEGACY_ATTACK = {'ssh': 'SSH brute force', 'web': 'web login attempts and refused requests'}
_LEGACY_SEEN_BY = {'ssh': 'system log', 'web': 'web server log'}
_PLACEHOLDER_RE = re.compile(r'\{(\w+)\}')
_CTRL_RE = re.compile(r'[\x00-\x1f\x7f]+')
_BLOCK_MARKER = 'rp-ipintel'


# ── addresses ──────────────────────────────────────────────────────────────────

def parse_ip(value):
    """Normalised address string, or None. Hostnames are not looked up.

    An IPv6 zone id ("fe80::1%eth0") is refused. `ipaddress` accepts anything
    after the `%` (`2606:4700::1%$(id)` parses), keeps it in `str()`, and the
    address then passes `is_public`. This string is interpolated into the
    firewall command the agent runs as root, so the text after a `%` would be a
    shell command. A zone id also names an interface on the sender's own link,
    so it never belongs to an attacker reachable from the internet."""
    s = str(value or '').strip()
    if '%' in s:
        return None
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def is_public(ip):
    """True only for a globally routable unicast address. Private, loopback,
    link-local, multicast, reserved and documentation ranges are never looked
    up, reported or blocked: they are someone's own network."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if getattr(a, 'scope_id', None):
        return False            # a zone id is link-local metadata, never a public source
    if getattr(a, 'ipv4_mapped', None):
        a = a.ipv4_mapped
    return bool(a.is_global) and not a.is_multicast


def parse_cidrs(values):
    out = []
    for v in values or []:
        try:
            out.append(ipaddress.ip_network(str(v).strip(), strict=False))
        except ValueError:
            continue
    return out


def in_any(ip, networks):
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped is not None:
        a = a.ipv4_mapped       # `::ffff:a.b.c.d` is the visitor a.b.c.d, as a dual-stack socket logs it (is_public and infra_reason read it the same way)
    return any(a.version == n.version and a in n for n in networks)


# ── AbuseIPDB ──────────────────────────────────────────────────────────────────

def abuseipdb_check_request(ip, key, max_age_days=90):
    q = urllib.parse.urlencode({'ipAddress': ip, 'maxAgeInDays': int(max_age_days)})
    return {'method': 'GET', 'url': f'{ABUSEIPDB_BASE}/check?{q}',
            'headers': {'Key': key, 'Accept': 'application/json'}, 'body': None}


def abuseipdb_parse_check(status, body):
    if status != 200:
        return _error(status, body)
    data = (body or {}).get('data') if isinstance(body, dict) else None
    if not isinstance(data, dict):
        return {'ok': False, 'error': 'unexpected response'}
    return {
        'ok': True,
        'score': _clamp_score(data.get('abuseConfidenceScore')),
        'reports': _int(data.get('totalReports')),
        'country': _short(data.get('countryCode'), 2),
        'isp': _short(data.get('isp'), 120),
        'usage': _short(data.get('usageType'), 80),
        'domain': _short(data.get('domain'), 120),
        'whitelisted': bool(data.get('isWhitelisted')),
        'last_reported': _short(data.get('lastReportedAt'), 40),
    }


def iso_utc(epoch, now=None):
    """`2026-10-05T12:00:00+00:00` for a moment in the last day, else None. A
    time in the future or older than a day is left out so the service stamps the
    report itself rather than refusing it."""
    try:
        t = int(epoch)
    except (TypeError, ValueError, OverflowError):
        return None
    now = int(now or time.time())
    if t > now or now - t > 86400:
        return None
    return time.strftime('%Y-%m-%dT%H:%M:%S+00:00', time.gmtime(t))


def abuseipdb_report_request(ip, key, categories, comment, timestamp=None):
    """`timestamp` (epoch seconds) says when the attack happened. It is sent
    only when given and recent; the service stamps the report with its own time
    otherwise."""
    fields = {'ip': ip, 'categories': ','.join(str(int(c)) for c in categories),
              'comment': comment[:_MAX_COMMENT]}
    when = iso_utc(timestamp)
    if when:
        fields['timestamp'] = when
    return {'method': 'POST', 'url': f'{ABUSEIPDB_BASE}/report',
            'headers': {'Key': key, 'Accept': 'application/json',
                        'Content-Type': 'application/x-www-form-urlencoded'},
            'body': urllib.parse.urlencode(fields).encode()}


# AbuseIPDB's refusal of a repeat: 429, "You can only report the same IP address
# (`x`) once in 15 minutes." Its daily limit is also a 429, with a different
# sentence, so the text is what tells them apart.
_DUPLICATE_RE = re.compile(r'once (?:in|every) \d+ minutes', re.I)


def _detail(body):
    """The provider's own sentence for an error, or ''."""
    if not isinstance(body, dict):
        return ''
    errs = body.get('errors')
    msg = ''
    if isinstance(errs, list) and errs and isinstance(errs[0], dict):
        msg = str(errs[0].get('detail') or '')
    return msg or str(body.get('message') or body.get('error') or '')


def abuseipdb_parse_report(status, body):
    if status == 200:
        return {'ok': True}
    if status == 429 and _DUPLICATE_RE.search(_detail(body)):
        # Someone reported it moments ago, often fail2ban on the same host
        # under the same key. The report exists; this is not a failure.
        return {'ok': False, 'duplicate': True, 'rate_limited': True,
                'error': 'already reported a moment ago'}
    return _error(status, body)


# ── SniffCat ───────────────────────────────────────────────────────────────────

def sniffcat_check_request(ip, key):
    q = urllib.parse.urlencode({'ip': ip})
    return {'method': 'GET', 'url': f'{SNIFFCAT_BASE}/check?{q}',
            'headers': {'X-Secret-Token': key, 'Accept': 'application/json'},
            'body': None}


def sniffcat_parse_check(status, body):
    if status != 200 or not isinstance(body, dict) or body.get('success') is False:
        return _error(status, body)
    if 'abuseConfidenceScore' not in body:
        return {'ok': False, 'error': 'unexpected response'}
    return {'ok': True, 'score': _clamp_score(body.get('abuseConfidenceScore')),
            'reports': _int(body.get('count'))}


def sniffcat_report_request(ip, key, categories, comment, timestamp=None):
    """`timestamp` is accepted so both services are called alike and is not
    sent: SniffCat's report has no such field."""
    payload = {'ip': ip, 'categories': [int(c) for c in categories],
               'comment': comment[:_MAX_COMMENT]}
    return {'method': 'POST', 'url': f'{SNIFFCAT_BASE}/report',
            'headers': {'X-Secret-Token': key, 'Accept': 'application/json',
                        'Content-Type': 'application/json'},
            'body': json.dumps(payload).encode()}


def sniffcat_parse_report(status, body):
    if status == 200 and not (isinstance(body, dict) and body.get('success') is False):
        return {'ok': True}
    if status == 429:
        # A repeat says so in words: "You can only report this IP once every 20
        # minutes. Try again in 426 seconds." (copied from a live fail2ban log).
        # It is the same sentence shape AbuseIPDB uses, so the same test reads it.
        if _DUPLICATE_RE.search(_detail(body)):
            return {'ok': False, 'duplicate': True, 'rate_limited': True,
                    'error': 'already reported a moment ago'}
        # Anything else is "Submission rate limit exceeded or repeated report for
        # the same IP": one status for both, so the message says both.
        return {'ok': False, 'rate_limited': True,
                'error': 'rate limited or already reported'}
    return _error(status, body)


# How long to leave an address alone after a service answered 429 to its
# report: a little over the service's repeat window.
REPORT_RETRY_S = {'abuseipdb': 16 * 60, 'sniffcat': 21 * 60}

# A service that did not answer (a network failure or an HTTP 5xx) is not charged to the
# day's allowance. The address is left alone for TRANSIENT_RETRY_S, so a scanner that
# shows up every minute is not tried again every minute, and a service that fails
# TRANSIENT_BREAKER times in one sweep is skipped for the rest of it, so a service that is
# down costs three requests a sweep and not one for every address waiting.
TRANSIENT_RETRY_S = 10 * 60
TRANSIENT_BREAKER = 3


CHECK = {
    'abuseipdb': (abuseipdb_check_request, abuseipdb_parse_check),
    'sniffcat': (sniffcat_check_request, sniffcat_parse_check),
}
REPORT = {
    'abuseipdb': (abuseipdb_report_request, abuseipdb_parse_report),
    'sniffcat': (sniffcat_report_request, sniffcat_parse_report),
}


def _error(status, body):
    msg = _detail(body)
    if status == 429:
        return {'ok': False, 'error': 'rate limited', 'rate_limited': True}
    if status == 401:
        return {'ok': False, 'error': 'API key rejected', 'auth': True}
    if status == 403:
        # A 403 can be the provider refusing the key or its firewall refusing
        # the request, and nothing here can tell which, so it names neither.
        return {'ok': False, 'error': 'refused by the provider (HTTP 403)'}
    if status == 0 or status >= 500:
        # No answer (status 0 is a network failure) or a failure on the service's
        # side: nothing was filed, so it is not charged to the day's allowance and
        # is worth trying again later (see TRANSIENT_RETRY_S).
        return {'ok': False, 'error': _short(msg or f'HTTP {status}', 160), 'transient': True}
    return {'ok': False, 'error': _short(msg or f'HTTP {status}', 160)}


def describe_answer(status, body):
    """(result, note) for the log of requests: what a service's answer came to, in the words the
    page shows, and the service's own sentence (cut and cleaned). Nothing of the request is in it."""
    note = _short(_detail(body), 160)
    if status == 0:
        return 'no answer', note
    if status == 429:
        return ('already reported' if _DUPLICATE_RE.search(note) else 'rate limited'), note
    if status == 401:
        return 'key rejected', note
    if status == 403:
        return 'refused', note
    if status >= 500:
        return 'server error', note
    if status == 200:
        if isinstance(body, dict) and body.get('success') is False:
            return 'refused', note
        return 'ok', ''
    return f'HTTP {status}', note


def _int(v):
    try:
        return max(0, int(v))
    except (TypeError, ValueError):
        return 0


def _clamp_score(v):
    return max(0, min(100, _int(v)))


def _short(v, n):
    if v is None:
        return ''
    return ''.join(ch for ch in str(v) if ch.isprintable())[:n]


# ── verdicts, reports, comments ────────────────────────────────────────────────

def merge(results):
    """One verdict from the per-provider answers: the highest score wins, so a
    service that knows the address is never outvoted by one that does not."""
    ok = {p: r for p, r in (results or {}).items() if isinstance(r, dict) and r.get('ok')}
    if not ok:
        return {'score': None, 'reports': 0, 'providers': {}}
    best = max(ok.values(), key=lambda r: r.get('score') or 0)
    out = {'score': max(r.get('score') or 0 for r in ok.values()),
           'reports': sum(r.get('reports') or 0 for r in ok.values()),
           'providers': {p: {'score': r.get('score'), 'reports': r.get('reports')}
                         for p, r in ok.items()}}
    for k in ('country', 'isp', 'usage', 'domain'):
        val = best.get(k) or next((r.get(k) for r in ok.values() if r.get(k)), '')
        if val:
            out[k] = val
    if any(r.get('whitelisted') for r in ok.values()):
        out['whitelisted'] = True
    return out


def attack_kind(unit):
    u = str(unit or '').lower()
    if 'ssh' in u:
        return 'ssh'
    if any(w in u for w in ('nginx', 'apache', 'httpd', 'caddy', 'traefik', 'web', 'http')):
        return 'web'
    return 'other'


def _render_comment(template, what, count, mins, attack='', seen_by=''):
    values = {'what': what, 'count': str(count), 'minutes': str(mins),
              'attack': attack, 'seen_by': seen_by}
    if template == REPORT_COMMENT_DEFAULT:
        # The standard text is ours, so it can be grammatical: "1 attempt within
        # 1 minute". An operator's own wording is left exactly as they wrote it.
        template = (template.replace('{count} attempts', '{count} attempt' if count == 1
                                     else '{count} attempts')
                    .replace('{minutes} minutes', '{minutes} minute' if mins == 1
                             else '{minutes} minutes'))
    return _PLACEHOLDER_RE.sub(lambda m: values.get(m.group(1), m.group(0)), template)


def clean_comment_template(text):
    """One line, no control characters, trimmed. Applied before the template is
    checked or stored, so what is validated is what is saved."""
    return _CTRL_RE.sub(' ', str(text or '')).strip()


def is_default_comment(text):
    """Blank, the standard text, or a wording that used to be the standard text."""
    t = clean_comment_template(text)
    return not t or t == REPORT_COMMENT_DEFAULT or t in RETIRED_COMMENT_DEFAULTS


# The shortest text each placeholder can ever become, so a template is only
# accepted when even its shortest rendering clears SniffCat's minimum.
_SHORTEST = {
    'what': 'SSH',
    'attack': min((str(c['phrase']) for c in threat_evidence.CLASSES.values()), key=len),
    'seen_by': min(threat_evidence.SOURCE_PHRASE.values(), key=len),
}


def comment_template_error(template):
    """None when the template is usable, else a sentence saying what is wrong."""
    t = clean_comment_template(template)
    if len(t) > _TEMPLATE_MAX:
        return f'The report message can be at most {_TEMPLATE_MAX} characters'
    unknown = sorted({n for n in _PLACEHOLDER_RE.findall(t) if n not in COMMENT_PLACEHOLDERS})
    if unknown:
        return ('Unknown placeholder {' + unknown[0] + '}. You can use '
                + ', '.join('{' + n + '}' for n in COMMENT_PLACEHOLDERS))
    if len(_render_comment(t, _SHORTEST['what'], 1, 1, _SHORTEST['attack'],
                           _SHORTEST['seen_by'])) < _MIN_COMMENT:
        return f'The report message must be at least {_MIN_COMMENT} characters (SniffCat refuses shorter ones)'
    return None


def report_comment(kind, count, window_s, template=None):
    """What a report says. Counts and the kind of attack only: no hostnames,
    usernames, paths or log lines, because the comment is public on both
    services and the attacked machine is ours. `template` is the operator's own
    wording; an unusable one falls back to the default rather than failing a
    report."""
    what = {'ssh': 'SSH', 'web': 'web login'}.get(kind, 'login')
    mins = max(1, int(window_s or 0) // 60)
    t = clean_comment_template(template)
    if is_default_comment(t) or comment_template_error(t):
        t = REPORT_COMMENT_DEFAULT
    return _render_comment(t, what, int(count), mins,
                           _LEGACY_ATTACK.get(kind, 'failed logins'),
                           _LEGACY_SEEN_BY.get(kind, 'system log'))[:_MAX_COMMENT]


def examples_text(ev):
    """'Examples: GET /wp-login.php (404), ...' for the end of a report, or ''. This is the one place a
    request's own text reaches a public report, so it is narrow: only when every class the address was
    seen in is a web one (a request line says nothing about an SSH brute force), at most EXAMPLES_MAX of
    them, and each one is rebuilt here from the stored sample, because a ledger is read back from storage
    and the public text must not depend on what is in it. A path in a sample is letters, digits and
    . _ ~ / % + - only, never a query string, and a method comes from a list of ten."""
    if not threat_evidence.web_only(ev or {}):
        return ''
    smp = threat_evidence.normalize_samples((ev or {}).get('smp'), None, threat_evidence.SOURCES)
    parts = [threat_evidence.sample_text(s) for s in smp[:EXAMPLES_MAX]]
    return ('Examples: ' + ', '.join(parts)) if parts else ''


def evidence_comment(ev, template=None, examples=False):
    """The same for an address the host's logs described. Every word comes from
    threat_evidence's fixed phrases and from numbers, so nothing the attacker
    typed can reach a public report; `template` is the operator's wording.
    The one exception is `examples` (the operator's setting `report_samples`, off by default):
    see examples_text for what it adds and why that is narrow."""
    t = clean_comment_template(template)
    if is_default_comment(t) or comment_template_error(t):
        t = REPORT_COMMENT_DEFAULT
    mins = max(1, threat_evidence.window_seconds(ev) // 60)
    text = _render_comment(t, threat_evidence.what_word(ev), threat_evidence.hostile_count(ev),
                           mins, threat_evidence.attack_phrase(ev), threat_evidence.seen_by(ev))
    if examples:
        extra = examples_text(ev)
        if extra and len(text) + 1 + len(extra) <= _MAX_COMMENT:
            text = f'{text} {extra}'
    return text[:_MAX_COMMENT]


# ── blocking ───────────────────────────────────────────────────────────────────

def limit_for(policy, provider, kind):
    """The most requests of `kind` ('lookups', 'reports' or 'downloads') a day that RemotePower may send to `provider`.
    The service's own setting wins; without one, lookups and reports use the general number and downloads use
    DOWNLOADS_PER_DAY. 0 is a limit: nothing is sent."""
    own = policy.get('limit_%s_%s' % (provider, kind))
    if isinstance(own, int) and not isinstance(own, bool) and own >= 0:
        return own
    if kind == 'lookups':
        return int(policy.get('daily_lookup_budget') or 0)
    if kind == 'reports':
        return int(policy.get('daily_report_budget') or 0)
    return DOWNLOADS_PER_DAY


def block_decision(policy, verdict, local_count, confirmed=''):
    """(True, '') when the policy says to block, else (False, reason).

    `confirmed` is who already decided the address is hostile (threat_evidence.confirmed_by:
    fail2ban, CrowdSec, the edge honeypot, a decoy port), or ''. With the operator's
    `block_confirmed` setting on, that decision is enough and the reputation score is not
    asked: a new scanner has no score yet, and the ban was made by software of theirs. An
    address a provider lists as legitimate is still never blocked. The sweep names a trap
    (the honeypot, a decoy port) here only when something else says the address is hostile
    as well, because a trap is asked by whoever can get a request sent to it."""
    if not policy.get('block_enabled'):
        return False, 'auto-block is off'
    if confirmed and policy.get('block_confirmed') and not (verdict or {}).get('whitelisted'):
        return True, ''
    if not verdict or verdict.get('score') is None:
        return False, 'no reputation answer'
    if verdict.get('whitelisted'):
        return False, 'listed as legitimate by a provider'
    need = int(policy.get('block_min_score', DEFAULTS['block_min_score']))
    if verdict['score'] < need:
        return False, f"score {verdict['score']} is below {need}"
    if int(local_count or 0) < 1:
        return False, 'not seen attacking this host'
    return True, ''


def never_block_reason(ip, protected):
    """Why this address must not be blocked, or ''. `protected` holds the
    networks of the RemotePower server, the fleet, the operator's allow-list
    and the configured never-block list."""
    if not is_public(ip):
        return 'not a public address'
    if threat_evidence.infra_reason(ip):
        # The reason is the constant below, not infra_reason()'s own sentence,
        # so every string this function can return is visible to the test that
        # checks each one has a translation.
        return 'a Cloudflare edge address'
    if in_any(ip, protected):
        return 'on the never-block list'
    return ''


def _rule_family(ip):
    return 'ipv6' if ':' in ip else 'ipv4'


def block_command(ip):
    """Shell command that drops traffic from `ip` with whichever firewall the
    host runs. Only a validated address is interpolated, and every rule carries
    a marker so it can be found and removed again."""
    ip = parse_ip(ip)
    if not ip:
        raise ValueError('invalid address')
    fam = _rule_family(ip)
    ipt = 'ip6tables' if fam == 'ipv6' else 'iptables'
    m = _BLOCK_MARKER
    return (
        'if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then '
        f'ufw insert 1 deny from {ip} comment {m}; '
        'elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then '
        f"firewall-cmd --permanent --add-rich-rule='rule family={fam} source address={ip} drop' "
        '&& firewall-cmd --reload; '
        f'else {ipt} -C INPUT -s {ip} -j DROP -m comment --comment {m} 2>/dev/null '
        f'|| {ipt} -I INPUT -s {ip} -j DROP -m comment --comment {m}; fi')


def unblock_command(ip):
    ip = parse_ip(ip)
    if not ip:
        raise ValueError('invalid address')
    fam = _rule_family(ip)
    ipt = 'ip6tables' if fam == 'ipv6' else 'iptables'
    m = _BLOCK_MARKER
    return (
        'if command -v ufw >/dev/null 2>&1 && ufw status | grep -q "Status: active"; then '
        f'ufw --force delete deny from {ip} comment {m} || ufw --force delete deny from {ip}; '
        'elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then '
        f"firewall-cmd --permanent --remove-rich-rule='rule family={fam} source address={ip} drop' "
        '&& firewall-cmd --reload; '
        f'else while {ipt} -D INPUT -s {ip} -j DROP -m comment --comment {m} 2>/dev/null; '
        'do :; done; fi')


SENSOR_PATH_MAX = 20
_SENSOR_PATH_RE = re.compile(r'^/var/log/[A-Za-z0-9._@+/-]{1,280}$')


IGNORE_MAX = 500              # entries on the address list
IGNORE_MIN_V4_PREFIX = 8      # a /0 typed by mistake would silence every report
IGNORE_MIN_V6_PREFIX = 16

# The brute-force counter's own entries name a kind, not a class; these are the two
# that map onto one. Any other kind is left unmapped on purpose (see ignore_reason's
# caller): an entry that cannot be placed in a class is never suppressed by one.
LEGACY_KIND_CLASS = {'ssh': 'ssh_brute', 'web': 'login_brute'}


def clean_ignore_addresses(raw):
    """(entries, error) for the addresses and networks an operator never wants
    reported: canonical text, in the order given, without duplicates. Each must be
    an address or a network of a width that can still be a decision (a /0 typed by
    mistake would silence every report); a zone id is refused the way every other
    address check here refuses it."""
    items = raw if isinstance(raw, list) else str(raw or '').replace(',', '\n').splitlines()
    out = []
    for it in items[:IGNORE_MAX * 2]:
        text = str(it).strip()
        if not text:
            continue
        if '%' in text:
            return out, f'Not an address or network: {text[:60]}'
        try:
            net = ipaddress.ip_network(text, strict=False)
        except ValueError:
            return out, f'Not an address or network: {text[:60]}'
        floor = IGNORE_MIN_V4_PREFIX if net.version == 4 else IGNORE_MIN_V6_PREFIX
        if net.prefixlen < floor:
            return out, f'Too wide to ignore (narrower than /{floor}): {text[:60]}'
        canon = str(net.network_address) if net.prefixlen == net.max_prefixlen else str(net)
        if canon not in out:
            out.append(canon)
    if len(out) > IGNORE_MAX:
        return out[:IGNORE_MAX], f'At most {IGNORE_MAX} addresses or networks'
    return out, None


def clean_ignore_classes(raw):
    """(ids, error) for the attack classes an operator ignores. Only a class the
    vocabulary has can be named; anything else is refused instead of stored, so a
    typo cannot sit in the list looking like a rule."""
    items = raw if isinstance(raw, list) else str(raw or '').replace(',', '\n').splitlines()
    out = []
    for it in items:
        cid = str(it).strip()
        if not cid:
            continue
        if cid not in threat_evidence.CLASSES:
            return out, f'Not a kind of attack: {cid[:40]}'
        if cid not in out:
            out.append(cid)
    return out, None


def ignore_reason(ip, nets, kinds, ignored):
    """Why this address is not reported because the operator chose to ignore it,
    or ''. `nets` are the networks on the address list; `kinds` the attack classes
    the evidence names (a set, possibly with '?' for something that fits none);
    `ignored` the classes the operator ignores. An address is held back when it is
    on the list, or when EVERYTHING it did is an ignored kind: one other class and
    it is reported as usual. Both are fixed phrases (the page translates them)."""
    if nets and in_any(ip, nets):
        return 'on the ignore list'
    # A general class covers its finer kinds: "probing" was every kind of probing before the kinds had names.
    if ignored and kinds and set(kinds) <= threat_evidence.with_kinds(ignored):
        return 'only attacks you ignore'
    return ''


def clean_sensor_paths(raw):
    """(paths, error) for the extra log files an operator names. Each is an
    absolute path under /var/log with no `..` in it: the agent checks again
    against the real file (a symlink out of /var/log is refused there), so this
    is the first of two walls and the one that gives a useful message."""
    items = raw if isinstance(raw, list) else str(raw or '').replace(',', '\n').splitlines()
    out = []
    for it in items:
        it = str(it).strip()
        if not it:
            continue
        if not _SENSOR_PATH_RE.match(it) or '..' in it.split('/'):
            return out, f'Not a log file under /var/log: {it[:60]}'
        if it not in out:
            out.append(it)
    if len(out) > SENSOR_PATH_MAX:
        return out, f'At most {SENSOR_PATH_MAX} extra log files'
    return out, None


_KEY_RE = re.compile(r'^[A-Za-z0-9._~+/=-]{8,256}$')
_CF_TOKEN_RE = re.compile(r'^[A-Za-z0-9_-]{20,256}$')
_HEX32_RE = re.compile(r'^[0-9a-f]{32}$')
_WORKER_NAME_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$')


def valid_cf_token(token):
    """A Cloudflare API token: letters, digits, `_` and `-`, a plausible length."""
    return isinstance(token, str) and bool(_CF_TOKEN_RE.match(token))


def clean_cf_ids(raw, limit=50):
    """(ids, error) for zone ids typed one per line or separated by commas."""
    items = raw if isinstance(raw, list) else str(raw or '').replace(',', '\n').split()
    out = []
    for it in items:
        it = str(it).strip().lower()
        if not it:
            continue
        if not _HEX32_RE.match(it):
            return out, f'Not a Cloudflare zone id (32 hex digits): {it[:40]}'
        if it not in out:
            out.append(it)
    if len(out) > limit:
        return out, f'At most {limit} zones'
    return out, None


def clean_workers(raw, limit=3):
    """(names, error) for Worker script names, one per line or comma separated."""
    items = raw if isinstance(raw, list) else str(raw or '').replace(',', '\n').split()
    out = []
    for it in items:
        it = str(it).strip()
        if not it:
            continue
        if not _WORKER_NAME_RE.match(it):
            return out, f'Not a Worker name: {it[:40]}'
        if it not in out:
            out.append(it)
    if len(out) > limit:
        return out, f'At most {limit} Workers'
    return out, None


def valid_api_key(key):
    return isinstance(key, str) and bool(_KEY_RE.match(key))
